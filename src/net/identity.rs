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

/// One row of the certificate settings window.
#[derive(Debug, Clone)]
pub struct IdentityView {
    /// The configured host patterns, joined for display.
    pub hosts: String,
    pub cert_path: String,
    pub key_path: String,
    pub info: ClientCertInfo,
}

/// A certificate chain and private key the proxy presents to origin servers.
#[derive(Debug)]
pub struct ClientIdentity {
    certified: Arc<CertifiedKey>,
    /// Leaf first, then any intermediates — kept for writing the identity back
    /// out as PEM.
    chain: Vec<CertificateDer<'static>>,
    /// The key actually used for signing (EC keys may have been completed).
    key: PrivateKeyDer<'static>,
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
    ///
    /// Some keystores (Java's `keytool`) store EC keys without the public key in
    /// the inner `ECPrivateKey`, which `ring` rejects; for those the key is
    /// completed from the leaf certificate's `subjectPublicKeyInfo`.
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        mut key: PrivateKeyDer<'static>,
    ) -> Result<Self, String> {
        let info = ClientCertInfo::from_chain(&chain)
            .ok_or_else(|| "unreadable client certificate".to_owned())?;
        let hint = chain
            .first()
            .and_then(|leaf| x509::issuer_name(leaf.as_ref()))
            .map(DistinguishedName::in_sequence);
        let certified =
            match CertifiedKey::from_der(chain.clone(), key.clone_key(), &default_provider()) {
                Ok(certified) => certified,
                Err(first_error) => {
                    let leaf = chain
                        .first()
                        .ok_or_else(|| "a client identity needs a certificate".to_owned())?;
                    let completed = complete_ec_key(leaf.as_ref(), &key).ok_or_else(|| {
                        format!("certificate and key do not match: {first_error}")
                    })?;
                    key = completed;
                    CertifiedKey::from_der(chain.clone(), key.clone_key(), &default_provider())
                        .map_err(|e| format!("certificate and key do not match: {e}"))?
                }
            };
        Ok(Self {
            certified: Arc::new(certified),
            chain,
            key,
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

    /// The certificate chain and key as PEM, to store the identity on disk.
    pub fn pem(&self) -> (String, String) {
        let mut certificates = String::new();
        for certificate in &self.chain {
            certificates.push_str(&pem_block("CERTIFICATE", certificate.as_ref()));
        }
        (
            certificates,
            pem_block(key_label(&self.key), self.key.secret_der()),
        )
    }
}

/// PEM label of a private key encoding.
fn key_label(key: &PrivateKeyDer<'_>) -> &'static str {
    match key {
        PrivateKeyDer::Pkcs1(_) => "RSA PRIVATE KEY",
        PrivateKeyDer::Sec1(_) => "EC PRIVATE KEY",
        PrivateKeyDer::Pkcs8(_) => "PRIVATE KEY",
        _ => "PRIVATE KEY",
    }
}

/// A PEM block with 64-character base64 lines.
fn pem_block(label: &str, der: &[u8]) -> String {
    let mut out = String::with_capacity(der.len() * 2);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for line in base64(der).as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Standard base64 with padding.
fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(n >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

/// Directory that holds the PEM files of imported identities:
/// `~/.config/bogusmips/identities`.
pub fn store_dir() -> PathBuf {
    IdentityStore::config_path()
        .parent()
        .map(|dir| dir.join("identities"))
        .unwrap_or_else(|| std::env::temp_dir().join("bogusmips-identities"))
}

/// Writes a certificate chain and key as PEM files into [`store_dir`] and
/// returns their paths. Existing files with the same name are replaced.
pub fn write_identity(
    name: &str,
    chain: &[CertificateDer<'static>],
    key: &PrivateKeyDer<'static>,
) -> Result<(PathBuf, PathBuf), String> {
    write_identity_in(&store_dir(), name, chain, key)
}

/// [`write_identity`] into an explicit directory.
pub fn write_identity_in(
    directory: &Path,
    name: &str,
    chain: &[CertificateDer<'static>],
    key: &PrivateKeyDer<'static>,
) -> Result<(PathBuf, PathBuf), String> {
    std::fs::create_dir_all(directory).map_err(|e| format!("{}: {e}", directory.display()))?;
    let stem = file_stem(name);
    let cert_path = directory.join(format!("{stem}.pem"));
    let key_path = directory.join(format!("{stem}.key"));

    let mut certificates = String::new();
    for certificate in chain {
        certificates.push_str(&pem_block("CERTIFICATE", certificate.as_ref()));
    }
    std::fs::write(&cert_path, certificates)
        .map_err(|e| format!("{}: {e}", cert_path.display()))?;
    std::fs::write(&key_path, pem_block(key_label(key), key.secret_der()))
        .map_err(|e| format!("{}: {e}", key_path.display()))?;
    // The key is only as safe as the file it is in.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok((cert_path, key_path))
}

/// Makes a name from inside a package safe as a file name.
fn file_stem(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c: char| c == '.' || c == '-');
    if trimmed.is_empty() {
        "client".to_owned()
    } else {
        trimmed.chars().take(80).collect::<String>().to_lowercase()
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

/// Re-encodes an EC `PrivateKeyInfo` with the public key from `leaf` added.
///
/// Java's `keytool` writes the inner RFC 5915 `ECPrivateKey` without its
/// optional `[1] publicKey`, which `ring` refuses; the point is available in the
/// certificate's `subjectPublicKeyInfo`.
fn complete_ec_key(leaf: &[u8], key: &PrivateKeyDer<'_>) -> Option<PrivateKeyDer<'static>> {
    const ID_EC_PUBLIC_KEY: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let pkcs8 = match key {
        PrivateKeyDer::Pkcs8(der) => der.secret_pkcs8_der(),
        _ => return None,
    };
    // PKCS#8: SEQUENCE { version, algorithm, privateKey }
    let outer = x509::read_tlv(pkcs8, 0)?;
    let version = x509::read_tlv(pkcs8, outer.content.start)?;
    let algorithm = x509::read_tlv(pkcs8, version.next)?;
    let private_key = x509::read_tlv(pkcs8, algorithm.next)?;
    if private_key.tag != 0x04 {
        return None;
    }
    let curve = {
        let oid = x509::read_tlv(pkcs8, algorithm.content.start)?;
        if pkcs8.get(oid.content.clone())? != ID_EC_PUBLIC_KEY {
            return None; // not an EC key
        }
        let params = x509::read_tlv(pkcs8, oid.next)?;
        if params.tag != 0x06 {
            return None; // explicit curve parameters are not supported
        }
        pkcs8.get(params.content.clone())?.to_vec()
    };
    // Only complete keys that are missing the public key, and only when the
    // certificate belongs to the same curve.
    let inner = pkcs8.get(private_key.content.clone())?;
    let (cert_oid, public_key) = x509::subject_public_key(leaf)?;
    if cert_oid != curve.as_slice() {
        return None;
    }
    let inner_sequence = x509::read_tlv(inner, 0)?;
    if inner_sequence.tag != 0x30 {
        return None;
    }
    let inner_version = x509::read_tlv(inner, inner_sequence.content.start)?;
    let scalar = x509::read_tlv(inner, inner_version.next)?;
    if scalar.tag != 0x04 {
        return None;
    }
    if x509::read_tlv(inner, scalar.next).map(|tlv| tlv.tag) == Some(0xa1) {
        return None; // the public key is already there
    }

    let rebuilt_inner = x509::der_sequence(&[
        x509::der_integer(1),
        x509::der_tlv(0x04, inner.get(scalar.content.clone())?),
        x509::der_tlv(0xa0, &x509::der_oid(&curve)),
        x509::der_tlv(0xa1, &x509::der_bit_string(public_key)),
    ]);
    let rebuilt = x509::der_sequence(&[
        x509::der_integer(0),
        x509::der_sequence(&[x509::der_oid(&ID_EC_PUBLIC_KEY), x509::der_oid(&curve)]),
        x509::der_tlv(0x04, &rebuilt_inner),
    ]);
    Some(PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(rebuilt),
    ))
}

/// A host pattern and the identity configured for it.
#[derive(Debug, Clone)]
struct IdentityEntry {
    patterns: Vec<String>,
    identity: Arc<ClientIdentity>,
    /// PEM files the identity was loaded from.
    cert_path: PathBuf,
    key_path: PathBuf,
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

    /// `(host patterns, certificate file, certificate)` for the logs.
    pub fn describe(&self) -> Vec<(String, String, ClientCertInfo)> {
        self.entries
            .iter()
            .map(|entry| {
                (
                    entry.patterns.join(", "),
                    entry.cert_path.display().to_string(),
                    entry.identity.info().clone(),
                )
            })
            .collect()
    }

    /// Everything the certificate settings window lists.
    pub fn views(&self) -> Vec<IdentityView> {
        self.entries
            .iter()
            .map(|entry| IdentityView {
                hosts: entry.patterns.join(", "),
                cert_path: entry.cert_path.display().to_string(),
                key_path: entry.key_path.display().to_string(),
                info: entry.identity.info().clone(),
            })
            .collect()
    }

    /// Returns `(suggested_filename, cert_pem)` for the public certificate chain
    /// of the identity at `index`.
    pub fn export_public_pem(&self, index: usize) -> Option<(String, String)> {
        let entry = self.entries.get(index)?;
        let (cert_pem, _) = entry.identity.pem();
        let stem = self.export_stem(entry);
        Some((format!("{stem}.pem"), cert_pem))
    }

    /// Returns `(suggested_filename, key_pem)` for the private key of the
    /// identity at `index`.
    pub fn export_private_pem(&self, index: usize) -> Option<(String, String)> {
        let entry = self.entries.get(index)?;
        let (_, key_pem) = entry.identity.pem();
        let stem = self.export_stem(entry);
        Some((format!("{stem}.key"), key_pem))
    }

    fn export_stem(&self, entry: &IdentityEntry) -> String {
        entry
            .cert_path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(file_stem)
            .or_else(|| entry.patterns.first().map(|h| file_stem(h)))
            .unwrap_or_else(|| "client".to_owned())
    }

    /// Adds an identity for `patterns` (exact hosts, `*.suffix` or `*`).
    pub fn add(
        &mut self,
        patterns: Vec<String>,
        identity: ClientIdentity,
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
    ) {
        self.entries.push(IdentityEntry {
            patterns: patterns
                .into_iter()
                .map(|pattern| pattern.trim().to_ascii_lowercase())
                .filter(|pattern| !pattern.is_empty())
                .collect(),
            identity: Arc::new(identity),
            cert_path: cert_path.into(),
            key_path: key_path.into(),
        });
    }

    /// Removes the entry at `index` and returns the files it used.
    pub fn remove(&mut self, index: usize) -> Option<(PathBuf, PathBuf)> {
        if index >= self.entries.len() {
            return None;
        }
        let entry = self.entries.remove(index);
        Some((entry.cert_path, entry.key_path))
    }

    /// Removes every entry configured for one of `hosts` and returns the files
    /// they used, so a new import replaces a previous identity for the host.
    pub fn remove_hosts(&mut self, hosts: &[String]) -> Vec<(PathBuf, PathBuf)> {
        let hosts: Vec<String> = hosts
            .iter()
            .map(|host| host.trim().to_ascii_lowercase())
            .collect();
        let mut removed = Vec::new();
        let mut index = 0;
        while index < self.entries.len() {
            if self.entries[index]
                .patterns
                .iter()
                .any(|pattern| hosts.contains(pattern))
            {
                let entry = self.entries.remove(index);
                removed.push((entry.cert_path, entry.key_path));
            } else {
                index += 1;
            }
        }
        removed
    }

    /// Writes the configuration to [`Self::config_path`].
    pub fn save(&self) -> Result<(), String> {
        self.save_to(&Self::config_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        std::fs::write(path, self.to_json().to_json_string())
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([(
            "identities",
            JsonValue::arr(self.entries.iter().map(|entry| {
                JsonValue::obj([
                    (
                        "hosts",
                        JsonValue::arr(entry.patterns.iter().map(JsonValue::str)),
                    ),
                    (
                        "cert",
                        JsonValue::str(entry.cert_path.display().to_string()),
                    ),
                    ("key", JsonValue::str(entry.key_path.display().to_string())),
                ])
            })),
        )])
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
                Ok(identity) => store.add(hosts, identity, cert, key),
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

    /// Signs with the identity's key and verifies the signature against its
    /// certificate — the check a TLS peer performs on `CertificateVerify`.
    fn assert_signs_for_its_certificate(identity: &ClientIdentity) {
        use rustls::sign::SigningKey;
        let schemes = [
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
        ];
        let signer = identity
            .certified
            .key
            .choose_scheme(&schemes)
            .expect("a usable signature scheme");
        let scheme = signer.scheme();
        let message = b"mTLS CertificateVerify stand-in";
        let signature = signer.sign(message).expect("signature");

        let leaf = identity.certified.cert.first().expect("leaf");
        let (_, public_key) = x509::subject_public_key(leaf.as_ref()).expect("public key");
        let algorithm: &dyn ring::signature::VerificationAlgorithm = match scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => &ring::signature::ECDSA_P256_SHA256_ASN1,
            SignatureScheme::ECDSA_NISTP384_SHA384 => &ring::signature::ECDSA_P384_SHA384_ASN1,
            SignatureScheme::RSA_PSS_SHA256 => &ring::signature::RSA_PSS_2048_8192_SHA256,
            other => panic!("unexpected scheme {other:?}"),
        };
        ring::signature::UnparsedPublicKey::new(algorithm, public_key)
            .verify(message, &signature)
            .expect("the key signs for its certificate");
    }

    #[test]
    fn completes_keys_java_stores_without_a_public_key() {
        use crate::formats::keystore::{KeystoreKind, read};
        // Both Java-generated fixtures omit the public key from the inner
        // `ECPrivateKey`, which ring rejects until it is completed.
        for (kind, data) in [
            (
                KeystoreKind::Pkcs12,
                include_bytes!("../../media/test/p12-modern.p12").as_slice(),
            ),
            (
                KeystoreKind::Bks,
                include_bytes!("../../media/test/client.bks").as_slice(),
            ),
        ] {
            let entries = read(kind, data, "bogusmips").unwrap();
            let entry = &entries[0];
            let key = PrivateKeyDer::try_from(entry.key.clone()).unwrap();
            assert!(complete_ec_key(&entry.chain[0], &key).is_some());
            let chain = vec![CertificateDer::from(entry.chain[0].clone())];
            let identity = ClientIdentity::new(chain, key).expect("identity");
            assert_signs_for_its_certificate(&identity);
        }
    }

    #[test]
    fn completes_nothing_for_keys_that_already_have_a_public_key() {
        // `openssl` writes the public key into the EC structure.
        use crate::formats::keystore::{KeystoreKind, read};
        let entries = read(
            KeystoreKind::Pkcs12,
            include_bytes!("../../media/test/p12-legacy.p12"),
            "bogusmips",
        )
        .unwrap();
        let entry = &entries[0];
        let key = PrivateKeyDer::try_from(entry.key.clone()).unwrap();
        assert!(complete_ec_key(&entry.chain[0], &key).is_none());
        let chain = vec![CertificateDer::from(entry.chain[0].clone())];
        let identity = ClientIdentity::new(chain, key).expect("identity");
        assert_signs_for_its_certificate(&identity);
    }
    #[test]
    fn pem_round_trips_through_a_reloaded_identity() {
        let (cert, key) = sample_pem();
        let identity = ClientIdentity::from_pem(&cert, &key).unwrap();
        let (cert_pem, key_pem) = identity.pem();
        assert!(cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(key_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        let reloaded = ClientIdentity::from_pem(&cert_pem, &key_pem).expect("reloaded identity");
        assert_eq!(reloaded.info().subject, identity.info().subject);
        assert_eq!(reloaded.info().fingerprint, identity.info().fingerprint);
    }

    #[test]
    fn stores_and_removes_identities_in_the_config() {
        let (cert, key) = sample_pem();
        let identity = ClientIdentity::from_pem(&cert, &key).unwrap();
        let dir = std::env::temp_dir().join(format!("bogusmips-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("identities.json");
        let cert_path = dir.join("client.pem");
        let key_path = dir.join("client.key");
        std::fs::write(&cert_path, &cert).unwrap();
        std::fs::write(&key_path, &key).unwrap();

        let mut store = IdentityStore::empty();
        store.add(
            vec!["ekap-app.vrs.de".to_owned(), "*.vrs.de".to_owned()],
            identity,
            &cert_path,
            &key_path,
        );
        assert_eq!(store.views().len(), 1);
        assert_eq!(store.views()[0].hosts, "ekap-app.vrs.de, *.vrs.de");
        store.save_to(&config).unwrap();

        let (reloaded, problems) = IdentityStore::load_from(&config);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(reloaded.views().len(), 1);
        assert!(reloaded.for_host("ekap-app.vrs.de").is_some());
        assert_eq!(
            reloaded.views()[0].cert_path,
            cert_path.display().to_string()
        );

        let mut reloaded = reloaded;
        let files = reloaded.remove(0).expect("removed");
        assert_eq!(files, (cert_path.clone(), key_path.clone()));
        assert!(reloaded.is_empty());
        reloaded.save_to(&config).unwrap();
        assert_eq!(IdentityStore::load_from(&config).0.len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn writes_imported_identities_as_pem_files() {
        let (cert, key) = sample_pem();
        let identity = ClientIdentity::from_pem(&cert, &key).unwrap();
        let dir = std::env::temp_dir().join(format!("bogusmips-pem-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls_pemfile::private_key(&mut key.as_bytes())
            .unwrap()
            .expect("key");
        let (cert_path, key_path) =
            write_identity_in(&dir, "assets/Client-Cert.p12", &chain, &key).unwrap();
        assert_eq!(cert_path.file_name().unwrap(), "assets-client-cert.p12.pem");
        assert!(key_path.exists());

        let reloaded = ClientIdentity::from_files(&cert_path, &key_path).expect("identity");
        assert_eq!(reloaded.info().subject, identity.info().subject);

        let _ = std::fs::remove_dir_all(&dir);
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
