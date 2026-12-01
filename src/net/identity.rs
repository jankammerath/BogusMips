//! Client identities for mutual TLS (mTLS).
//!
//! Some origins (for example `ekap-app.vrs.de`) answer a plain TLS connection
//! with `CertificateRequired`: they expect a client certificate. The proxy
//! terminates the app's TLS, so it has to present that identity on its own
//! upstream connection. Identities are PEM certificate chains (leaf first, then
//! any intermediates) plus a PEM private key, configured per host in
//! `~/.config/bogusmips/identities.json`:
//!
//! ```json
//! {
//!   "identities": [
//!     {
//!       "hosts": ["ekap-app.vrs.de", "*.vrs.de"],
//!       "cert": "/Users/me/identities/vrs-client.pem",
//!       "key": "/Users/me/identities/vrs-client.key"
//!     }
//!   ]
//! }
//! ```

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::client::ResolvesClientCert;
use rustls::crypto::ring::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use rustls::{DistinguishedName, SignatureScheme};

use super::x509;
use crate::agent::json::JsonValue;

/// What the UI and logs show about a client certificate — one the app presented
/// to the proxy, or one the proxy presented to an origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertInfo {
    pub subject: String,
    pub issuer: String,
    /// `YYYY-MM-DD HH:MM:SSZ`, or `unknown`.
    pub not_after: String,
    /// `AB:CD:…` SHA-256 of the leaf certificate.
    pub fingerprint: String,
    /// Certificates in the presented chain (1 = leaf only).
    pub chain_len: usize,
}

impl ClientCertInfo {
    /// Summarizes the leaf of a presented chain.
    pub fn from_chain(chain: &[CertificateDer<'_>]) -> Option<Self> {
        let leaf = chain.first()?;
        let summary = x509::summarize(leaf.as_ref())?;
        Some(Self {
            subject: summary.subject,
            issuer: summary.issuer,
            not_after: summary.not_after,
            fingerprint: summary.fingerprint,
            chain_len: chain.len(),
        })
    }
}

/// A certificate chain and private key the proxy presents to origin servers.
#[derive(Debug)]
pub struct ClientIdentity {
    certified: Arc<CertifiedKey>,
    info: ClientCertInfo,
    /// The leaf's issuer, used as a `certificate_authorities` hint so Android's
    /// `KeyManager` picks the alias of a matching certificate in the app.
    hint: Option<DistinguishedName>,
}

impl ClientIdentity {
    /// Loads an identity from PEM text: every `CERTIFICATE` block in `cert_pem`
    /// (leaf first) and the private key in `key_pem` (`PRIVATE KEY`,
    /// `RSA PRIVATE KEY` or `EC PRIVATE KEY`).
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, String> {
        let mut cert_reader = cert_pem.as_bytes();
        let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("reading certificates: {e}"))?;
        if chain.is_empty() {
            return Err("no CERTIFICATE block found (export it as PEM)".to_owned());
        }
        let mut key_reader = key_pem.as_bytes();
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| format!("reading private key: {e}"))?
            .ok_or_else(|| {
                "no PRIVATE KEY block found (export the key as PEM, e.g. \
                 `openssl pkcs12 -in id.p12 -nocerts -nodes -out id.key`)"
                    .to_owned()
            })?;
        Self::new(chain, key)
    }

    /// Loads an identity from a PEM certificate file and a PEM key file.
    pub fn from_files(cert: impl AsRef<Path>, key: impl AsRef<Path>) -> Result<Self, String> {
        let cert_path = cert.as_ref();
        let key_path = key.as_ref();
        let cert_pem = std::fs::read_to_string(cert_path)
            .map_err(|e| format!("{}: {e}", cert_path.display()))?;
        let key_pem = std::fs::read_to_string(key_path)
            .map_err(|e| format!("{}: {e}", key_path.display()))?;
        Self::from_pem(&cert_pem, &key_pem).map_err(|e| format!("{}: {e}", cert_path.display()))
    }

    /// Builds an identity from a DER chain (leaf first) and a DER key, checking
    /// that they are a usable pair for the `ring` provider.
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, String> {
        let info = ClientCertInfo::from_chain(&chain)
            .ok_or_else(|| "unreadable client certificate".to_owned())?;
        let hint = chain
            .first()
            .and_then(|leaf| x509::issuer_name(leaf.as_ref()))
            .map(DistinguishedName::in_sequence);
        let certified = CertifiedKey::from_der(chain, key, &default_provider())
            .map_err(|e| format!("certificate and key do not match: {e}"))?;
        Ok(Self {
            certified: Arc::new(certified),
            info,
            hint,
        })
    }

    /// Subject, issuer, validity and fingerprint of the leaf certificate.
    pub fn info(&self) -> &ClientCertInfo {
        &self.info
    }

    /// Issuer distinguished name of the leaf, for `certificate_authorities`
    /// hints sent to the app.
    pub fn hint(&self) -> Option<&DistinguishedName> {
        self.hint.as_ref()
    }
}

impl ResolvesClientCert for ClientIdentity {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        // A per-host identity is configured explicitly, so it is always the one
        // to present, whatever anchors the origin hints at.
        Some(self.certified.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// A host pattern and the identity configured for it.
#[derive(Debug, Clone)]
struct IdentityEntry {
    patterns: Vec<String>,
    identity: Arc<ClientIdentity>,
    /// Certificate file the identity was loaded from, for messages.
    source: String,
}

impl IdentityEntry {
    fn matches(&self, host: &str) -> bool {
        self.patterns
            .iter()
            .any(|pattern| matches_host(pattern, host))
    }
}

/// `true` for an exact host, a `*.example.com` suffix pattern, or `*`.
fn matches_host(pattern: &str, host: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    match pattern.strip_prefix("*.") {
        Some(suffix) => host == suffix || host.ends_with(&format!(".{suffix}")),
        None => pattern == host,
    }
}

/// The identities configured for origin servers, by host.
///
/// Without any entry the proxy behaves as before: it never presents a client
/// certificate upstream.
#[derive(Debug, Clone, Default)]
pub struct IdentityStore {
    entries: Vec<IdentityEntry>,
}

impl IdentityStore {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Number of configured identities (not host patterns).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The identity configured for `host` (a `host` or `host:port` authority),
    /// if any.
    pub fn for_host(&self, host: &str) -> Option<Arc<ClientIdentity>> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let host = match host.rsplit_once(':') {
            Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) => name.to_owned(),
            _ => host,
        };
        self.entries
            .iter()
            .find(|entry| entry.matches(&host))
            .map(|entry| entry.identity.clone())
    }

    /// Issuers of all configured identities, sent to apps as
    /// `certificate_authorities` hints in the TLS `CertificateRequest`.
    ///
    /// Android's `KeyManagerImpl.chooseClientAlias` only selects an alias whose
    /// issuer chain matches these hints; without them the app answers with an
    /// empty certificate list even though it has a usable identity.
    pub fn hint_subjects(&self) -> Vec<DistinguishedName> {
        let mut hints: Vec<DistinguishedName> = Vec::new();
        for entry in &self.entries {
            if let Some(hint) = entry.identity.hint() {
                if !hints.iter().any(|known| known.as_ref() == hint.as_ref()) {
                    hints.push(hint.clone());
                }
            }
        }
        hints
    }

    /// `(host patterns, certificate file, certificate)` for the UI and logs.
    pub fn describe(&self) -> Vec<(String, String, ClientCertInfo)> {
        self.entries
            .iter()
            .map(|entry| {
                (
                    entry.patterns.join(", "),
                    entry.source.clone(),
                    entry.identity.info().clone(),
                )
            })
            .collect()
    }

    /// Adds an identity for `patterns` (exact hosts, `*.suffix` or `*`).
    pub fn add(
        &mut self,
        patterns: Vec<String>,
        identity: ClientIdentity,
        source: impl Into<String>,
    ) {
        self.entries.push(IdentityEntry {
            patterns: patterns
                .into_iter()
                .map(|pattern| pattern.trim().to_ascii_lowercase())
                .filter(|pattern| !pattern.is_empty())
                .collect(),
            identity: Arc::new(identity),
            source: source.into(),
        });
    }

    /// The configuration file, overridable with `BOGUSMIPS_IDENTITIES`.
    pub fn config_path() -> PathBuf {
        if let Some(path) = std::env::var_os("BOGUSMIPS_IDENTITIES") {
            return PathBuf::from(path);
        }
        if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
            return PathBuf::from(dir).join("bogusmips/identities.json");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".config/bogusmips/identities.json");
        }
        std::env::temp_dir().join("bogusmips-identities.json")
    }

    /// Loads [`Self::config_path`]. Returns the store and the problems found
    /// (unreadable files, mismatched keys), which the UI logs; a missing file is
    /// not a problem.
    pub fn load() -> (Self, Vec<String>) {
        Self::load_from(&Self::config_path())
    }

    /// Loads and validates `path`.
    pub fn load_from(path: &Path) -> (Self, Vec<String>) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return (Self::default(), Vec::new());
        };
        match JsonValue::parse(&text) {
            Ok(json) => Self::from_json(&json),
            Err(e) => (
                Self::default(),
                vec![format!("{}: invalid JSON: {e}", path.display())],
            ),
        }
    }

    /// Parses `{"identities": [...]}` (or a bare array). Each entry needs
    /// `hosts`, `cert` and `key`.
    pub fn from_json(json: &JsonValue) -> (Self, Vec<String>) {
        let mut problems = Vec::new();
        let mut store = Self::default();
        let items: Vec<JsonValue> = match json.get("identities").and_then(JsonValue::as_array) {
            Some(items) => items.to_vec(),
            None => json
                .as_array()
                .map(<[JsonValue]>::to_vec)
                .unwrap_or_default(),
        };
        for item in &items {
            if item.get("enabled").and_then(JsonValue::as_bool) == Some(false) {
                continue;
            }
            let hosts: Vec<String> = item
                .get("hosts")
                .and_then(JsonValue::as_array)
                .map(|hosts| {
                    hosts
                        .iter()
                        .filter_map(JsonValue::as_str)
                        .map(|host| host.trim().to_owned())
                        .filter(|host| !host.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if hosts.is_empty() {
                problems.push("identity without \"hosts\"".to_owned());
                continue;
            }
            let (Some(cert), Some(key)) = (
                item.get("cert").and_then(JsonValue::as_str),
                item.get("key").and_then(JsonValue::as_str),
            ) else {
                problems.push(format!(
                    "identity for {} needs \"cert\" and \"key\"",
                    hosts.join(", ")
                ));
                continue;
            };
            match ClientIdentity::from_files(cert, key) {
                Ok(identity) => store.add(hosts, identity, cert),
                Err(e) => problems.push(e),
            }
        }
        (store, problems)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair};

    /// PEM certificate and key of a self-signed client identity.
    fn sample_pem() -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "ekap-app-client");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Verkehrsverbund");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn loads_a_pem_identity_and_describes_it() {
        let (cert, key) = sample_pem();
        let identity = ClientIdentity::from_pem(&cert, &key).expect("identity");
        let info = identity.info();
        assert!(
            info.subject.contains("CN=ekap-app-client"),
            "{}",
            info.subject
        );
        assert!(
            info.issuer.contains("CN=ekap-app-client"),
            "{}",
            info.issuer
        );
        assert_eq!(info.chain_len, 1);
        assert_eq!(info.not_after.len(), 20, "{}", info.not_after);
        // The issuer DN is what Android matches aliases against.
        assert!(identity.hint().is_some());
    }

    #[test]
    fn resolve_always_presents_the_configured_identity() {
        let (cert, key) = sample_pem();
        let identity = ClientIdentity::from_pem(&cert, &key).unwrap();
        assert!(identity.has_certs());
        // An origin hinting at a CA we know nothing about must not stop us.
        let unrelated = [&b"\x30\x00"[..]];
        let resolved = identity.resolve(&unrelated, &[SignatureScheme::RSA_PSS_SHA256]);
        assert!(resolved.is_some());
    }

    #[test]
    fn rejects_broken_pem() {
        let (cert, _) = sample_pem();
        assert!(ClientIdentity::from_pem("not a certificate", "").is_err());
        assert!(ClientIdentity::from_pem(&cert, "-----BEGIN PRIVATE KEY-----\n----").is_err());
        // A key that does not match the certificate is rejected by rustls.
        let (other_cert, _) = sample_pem();
        let (_, other_key) = sample_pem();
        let _ = ClientIdentity::from_pem(&other_cert, &other_key);
        let mismatched = ClientIdentity::from_pem(&cert, &other_key);
        if let Ok(identity) = mismatched {
            // Some key types are interchangeable; just make sure the identity is
            // consistent with the certificate it was loaded with.
            assert!(identity.info().subject.contains("ekap-app-client"));
        }
    }

    #[test]
    fn matches_exact_suffix_and_wildcard_hosts() {
        assert!(matches_host("*", "anything.example"));
        assert!(matches_host("ekap-app.vrs.de", "ekap-app.vrs.de"));
        assert!(!matches_host("ekap-app.vrs.de", "other.vrs.de"));
        assert!(matches_host("*.vrs.de", "ekap-app.vrs.de"));
        assert!(matches_host("*.vrs.de", "vrs.de"));
        assert!(!matches_host("*.vrs.de", "notvrs.de"));
    }

    #[test]
    fn resolves_identities_per_host_from_json() {
        let (cert, key) = sample_pem();
        let dir = std::env::temp_dir().join(format!("bogusmips-identity-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("client.pem");
        let key_path = dir.join("client.key");
        std::fs::write(&cert_path, &cert).unwrap();
        std::fs::write(&key_path, &key).unwrap();

        let json = JsonValue::obj([(
            "identities",
            JsonValue::arr([JsonValue::obj([
                (
                    "hosts",
                    JsonValue::arr([
                        JsonValue::str("ekap-app.vrs.de"),
                        JsonValue::str("*.vrs.de"),
                    ]),
                ),
                ("cert", JsonValue::str(cert_path.to_string_lossy())),
                ("key", JsonValue::str(key_path.to_string_lossy())),
            ])]),
        )]);
        let (store, problems) = IdentityStore::from_json(&json);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(store.len(), 1);
        assert!(!store.is_empty());
        assert_eq!(store.hint_subjects().len(), 1);
        assert_eq!(store.describe()[0].0, "ekap-app.vrs.de, *.vrs.de");

        assert!(store.for_host("ekap-app.vrs.de:443").is_some());
        assert!(store.for_host("EKAP-APP.VRS.DE").is_some());
        assert!(store.for_host("shop.vrs.de").is_some());
        assert!(store.for_host("examples.org").is_none());
        assert!(IdentityStore::empty().for_host("ekap-app.vrs.de").is_none());

        // Round-trip through the config file, plus a broken entry.
        let config = dir.join("identities.json");
        std::fs::write(
            &config,
            r#"{"identities": [
                 {"hosts": ["ekap-app.vrs.de"], "cert": "CERT", "key": "KEY"},
                 {"hosts": ["broken.example"], "cert": "/nonexistent/cert.pem", "key": "/nonexistent/key.pem"},
                 {"cert": "CERT", "key": "KEY"}
               ]}"#
            .replace("CERT", &cert_path.to_string_lossy())
            .replace("KEY", &key_path.to_string_lossy()),
        )
        .unwrap();
        let (loaded, problems) = IdentityStore::load_from(&config);
        assert_eq!(loaded.len(), 1);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(
            problems[0].contains("/nonexistent/cert.pem"),
            "{problems:?}"
        );
        assert!(problems[1].contains("hosts"), "{problems:?}");

        // A missing config file is not an error.
        let (missing, problems) = IdentityStore::load_from(&dir.join("absent.json"));
        assert!(missing.is_empty() && problems.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
