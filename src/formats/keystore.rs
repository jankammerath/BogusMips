//! Reading client certificates and private keys out of the keystores apps
//! bundle with them.
//!
//! Two formats matter in practice:
//!
//! - **PKCS#12** (`.p12`, `.pfx`): what `openssl pkcs12`, Java's `keytool` and
//!   most enrolment flows produce. Parsed with the `p12-keystore` crate, which
//!   supports both the modern PBES2 (AES-CBC) and the legacy PBES1
//!   (3DES/RC2) encryption.
//! - **BouncyCastle BKS** (`.bks`): Android's `KeyStore.getInstance("BKS")`
//!   format. Implemented here directly, because it is a Java-serialization
//!   layout rather than ASN.1: a header with a salt and iteration count, then
//!   `type`/alias/date/chain records, and finally a 20-byte HMAC (which is not
//!   verified — the entries are decrypted individually).
//!
//! Both return the certificate chain (leaf first) and a PKCS#8 private key per
//! entry, which is exactly what [`crate::net::identity::ClientIdentity`] needs.

use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use sha1::{Digest, Sha1};

/// A keystore format found in a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreKind {
    Pkcs12,
    Bks,
}

impl KeystoreKind {
    /// Detects the format from a file name's extension.
    pub fn for_path(path: &str) -> Option<Self> {
        let ext = path.rsplit('.').next()?.to_ascii_lowercase();
        match ext.as_str() {
            "p12" | "pfx" => Some(Self::Pkcs12),
            "bks" => Some(Self::Bks),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pkcs12 => "PKCS#12",
            Self::Bks => "BouncyCastle BKS",
        }
    }
}

/// One private-key entry: the certificate chain (leaf first) and the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeystoreEntry {
    pub alias: String,
    pub chain: Vec<Vec<u8>>,
    /// PKCS#8 DER.
    pub key: Vec<u8>,
}

/// Reads every private-key entry of a keystore.
pub fn read(kind: KeystoreKind, data: &[u8], password: &str) -> Result<Vec<KeystoreEntry>, String> {
    match kind {
        KeystoreKind::Pkcs12 => read_pkcs12(data, password),
        KeystoreKind::Bks => read_bks(data, password),
    }
}

fn read_pkcs12(data: &[u8], password: &str) -> Result<Vec<KeystoreEntry>, String> {
    let store = KeyStore::from_pkcs12(data, password, Pkcs12ImportPolicy::Relaxed)
        .map_err(|e| format!("not a readable PKCS#12 keystore (wrong password?): {e}"))?;
    let mut entries = Vec::new();
    for (alias, entry) in store.entries() {
        let KeyStoreEntry::PrivateKeyChain(chain) = entry else {
            continue;
        };
        let certs: Vec<Vec<u8>> = chain.certs().iter().map(|c| c.as_der().to_vec()).collect();
        if certs.is_empty() {
            continue;
        }
        entries.push(KeystoreEntry {
            alias: alias.to_owned(),
            chain: certs,
            key: chain.key().as_der().to_vec(),
        });
    }
    Ok(entries)
}

/// Entry types of a BKS store (`BcKeyStoreSpi`).
const BKS_CERTIFICATE: u8 = 1;
const BKS_KEY: u8 = 2;
const BKS_SECRET: u8 = 3;
const BKS_SEALED: u8 = 4;

/// Reads a BouncyCastle BKS store (`KeyStore.getInstance("BKS")` on Android).
fn read_bks(data: &[u8], password: &str) -> Result<Vec<KeystoreEntry>, String> {
    let mut r = Reader { data, pos: 0 };
    let version = r.i32()?;
    if !matches!(version, 0 | 1 | 2) {
        return Err(format!("unsupported BKS version {version}"));
    }
    let salt_len = r.i32()?;
    if !(1..=1024).contains(&salt_len) {
        return Err(format!("invalid BKS salt length {salt_len}"));
    }
    let _store_salt = r.bytes(salt_len as usize)?.to_vec();
    let _store_iterations = r.i32()?;

    let mut entries = Vec::new();
    while let Some(kind) = r.u8() {
        if kind == 0 {
            // End of the entry list; the 20-byte store HMAC follows.
            break;
        }
        let alias = r.java_utf()?;
        let _date = r.i64()?;
        let chain_len = r.i32()?;
        if !(0..=64).contains(&chain_len) {
            return Err(format!("invalid BKS chain length {chain_len}"));
        }
        let mut chain = Vec::new();
        for _ in 0..chain_len {
            // Each certificate is `writeUTF(type)` ("X.509") + length + DER.
            let _cert_type = r.java_utf()?;
            chain.push(r.blob()?.to_vec());
        }
        match kind {
            // A bare certificate (truststore entry) has no private key.
            BKS_CERTIFICATE => {
                let _type = r.java_utf()?;
                let _certificate = r.blob()?;
            }
            BKS_KEY => {
                // `encodeKey`: key type byte, format, algorithm, length, DER.
                let _key_type = r.u8();
                let _format = r.java_utf()?;
                let _algorithm = r.java_utf()?;
                let key = r.blob()?.to_vec();
                entries.push(KeystoreEntry { alias, chain, key });
            }
            BKS_SECRET | BKS_SEALED => {
                // Keytool stores private keys sealed: salt/iterations plus the
                // PKCS#8 key encrypted with `PBEWithSHAAnd3-KeyTripleDES-CBC`.
                let sealed = r.blob()?.to_vec();
                let key = decrypt_sealed_key(&sealed, password)?;
                entries.push(KeystoreEntry { alias, chain, key });
            }
            other => return Err(format!("unknown BKS entry type {other}")),
        }
    }
    // Without a certificate chain the key cannot be paired with an identity.
    Ok(entries
        .into_iter()
        .filter(|entry| !entry.chain.is_empty())
        .collect())
}

/// Decrypts a `SEALED` BKS entry: `int32 saltLength, salt, int32 iterations`,
/// then the 3DES-CBC ciphertext holding `int32 length` + PKCS#8 key.
fn decrypt_sealed_key(sealed: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let mut r = Reader {
        data: sealed,
        pos: 0,
    };
    let salt_len = r.i32()?;
    if !(1..=1024).contains(&salt_len) {
        return Err(format!("invalid BKS key salt length {salt_len}"));
    }
    let salt = r.bytes(salt_len as usize)?;
    let iterations = r.i32()?;
    let ciphertext = r.rest();

    let (key, iv) = pbe_key_and_iv(password, salt, iterations)?;
    let plain = decrypt_3des_cbc(&key, &iv, ciphertext)?;

    let mut r = Reader {
        data: &plain,
        pos: 0,
    };
    // `encodeKey`: a key-type byte, the format ("PKCS#8"), the algorithm
    // ("EC"/"RSA"), the length, then the DER.
    let _key_type = r.u8();
    let _format = r.java_utf()?;
    let _algorithm = r.java_utf()?;
    let len = r.i32()?;
    Ok(r.bytes(len as usize)?.to_vec())
}

/// The PKCS#12 PBE key and IV (`PBEWithSHAAnd3-KeyTripleDES-CBC`): a 24-byte key
/// derived with ID 1 and an 8-byte IV derived with ID 2.
fn pbe_key_and_iv(
    password: &str,
    salt: &[u8],
    iterations: i32,
) -> Result<([u8; 24], [u8; 8]), String> {
    if iterations <= 0 || iterations > 1_000_000 {
        return Err(format!("invalid BKS iteration count {iterations}"));
    }
    let password = pkcs12_password_bytes(password);
    let rounds = iterations as usize;
    let key = pkcs12_kdf(&password, salt, rounds, 1, 24);
    let iv = pkcs12_kdf(&password, salt, rounds, 2, 8);
    Ok((
        key.try_into().expect("24-byte key"),
        iv.try_into().expect("8-byte iv"),
    ))
}

/// The password as PKCS#12 expects it: UTF-16BE with a two-byte terminator.
fn pkcs12_password_bytes(password: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = password
        .encode_utf16()
        .flat_map(|unit| unit.to_be_bytes())
        .collect();
    bytes.extend_from_slice(&[0, 0]);
    bytes
}

/// The PKCS#12 key derivation (RFC 7292, appendix B.2) with SHA-1.
fn pkcs12_kdf(password: &[u8], salt: &[u8], iterations: usize, id: u8, out_len: usize) -> Vec<u8> {
    // SHA-1 output size (`u`) and block size (`v`) in bytes.
    const U: usize = 20;
    const V: usize = 64;

    let pad = |data: &[u8]| -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }
        (0..data.len().div_ceil(V) * V)
            .map(|i| data[i % data.len()])
            .collect()
    };
    let mut state = pad(salt);
    state.extend(pad(password));

    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        // A = H^iterations(D || I), with D being V copies of the id byte.
        let mut hash = Sha1::new();
        hash.update([id; V]);
        hash.update(&state);
        let mut a = hash.finalize();
        for _ in 1..iterations.max(1) {
            a = Sha1::digest(a);
        }
        // B = A repeated to V bytes; each V-byte block of I becomes
        // (block + B + 1) mod 2^(8V) — carries do not cross block boundaries.
        for block in state.chunks_exact_mut(V) {
            let mut carry = 1u16;
            for pos in (0..V).rev() {
                let sum = u16::from(block[pos]) + u16::from(a[pos % U]) + carry;
                block[pos] = sum as u8;
                carry = sum >> 8;
            }
        }
        let take = (out_len - out.len()).min(U);
        out.extend_from_slice(&a[..take]);
    }
    out
}

/// 3DES-EDE3 in CBC mode with PKCS#7 padding.
fn decrypt_3des_cbc(key: &[u8; 24], iv: &[u8; 8], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.is_empty() || data.len() % 8 != 0 {
        return Err("3DES ciphertext is not block aligned".to_owned());
    }
    let decryptor = cbc::Decryptor::<des::TdesEde3>::new(&(*key).into(), &(*iv).into());
    let mut buffer = data.to_vec();
    let plain = decryptor
        .decrypt_padded::<Pkcs7>(&mut buffer)
        .map_err(|e| format!("3DES decryption failed: {e}"))?;
    Ok(plain.to_vec())
}

/// Big-endian reader for the Java serialization layout used by BKS.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(byte)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "truncated keystore".to_owned())?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| "truncated keystore".to_owned())?;
        self.pos = end;
        Ok(slice)
    }

    fn rest(&mut self) -> &'a [u8] {
        let rest = self.data.get(self.pos..).unwrap_or(&[]);
        self.pos = self.data.len();
        rest
    }

    fn i32(&mut self) -> Result<i32, String> {
        let bytes = self.bytes(4)?;
        Ok(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn i64(&mut self) -> Result<i64, String> {
        let mut value = [0u8; 8];
        value.copy_from_slice(self.bytes(8)?);
        Ok(i64::from_be_bytes(value))
    }

    /// `DataInputStream.readUTF`: an unsigned 16-bit length, then modified
    /// UTF-8 (plain UTF-8 for the aliases that occur in practice).
    fn java_utf(&mut self) -> Result<String, String> {
        let len = {
            let bytes = self.bytes(2)?;
            usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
        };
        Ok(String::from_utf8_lossy(self.bytes(len)?).into_owned())
    }

    /// An `int32`-prefixed blob, as used for certificates, keys and secrets.
    fn blob(&mut self) -> Result<&'a [u8], String> {
        let len = self.i32()?;
        if len < 0 {
            return Err("negative length in keystore".to_owned());
        }
        self.bytes(len as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    /// Test keystores generated with `keytool` and `openssl pkcs12 -legacy`;
    /// all three use the password `bogusmips`.
    const PASSWORD: &str = "bogusmips";
    const P12_MODERN: &[u8] = include_bytes!("../../media/test/p12-modern.p12");
    const P12_LEGACY: &[u8] = include_bytes!("../../media/test/p12-legacy.p12");
    const BKS: &[u8] = include_bytes!("../../media/test/client.bks");

    #[test]
    fn reads_every_entry_of_each_format() {
        // Guards against a parser that silently skips entries.
        for (kind, data) in [
            (KeystoreKind::Pkcs12, P12_MODERN),
            (KeystoreKind::Pkcs12, P12_LEGACY),
            (KeystoreKind::Bks, BKS),
        ] {
            let entries = read(kind, data, PASSWORD).unwrap();
            assert_eq!(entries.len(), 1, "{}", kind.label());
        }
    }

    fn subject(entry: &KeystoreEntry) -> String {
        crate::net::x509::summarize(&entry.chain[0])
            .map(|summary| summary.subject)
            .unwrap_or_default()
    }

    /// The key is only usable if it matches the leaf certificate.
    fn assert_key_matches_certificate(entry: &KeystoreEntry) {
        let chain: Vec<CertificateDer<'static>> = entry
            .chain
            .iter()
            .map(|der| CertificateDer::from(der.clone()))
            .collect();
        let key = PrivateKeyDer::try_from(entry.key.clone()).expect("PKCS#8 key");
        let identity = crate::net::identity::ClientIdentity::new(chain, key);
        assert!(identity.is_ok(), "{:?}", identity.err());
    }

    #[test]
    fn reads_a_modern_pkcs12() {
        // PBES2 (AES-256-CBC) with a Java EC key: `keytool` omits the public key
        // from the inner `ECPrivateKey`, which the identity layer completes.
        let entries = read(KeystoreKind::Pkcs12, P12_MODERN, PASSWORD).unwrap();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].alias, "client");
        assert!(
            subject(&entries[0]).contains("CN=bogusmips-client"),
            "{}",
            subject(&entries[0])
        );
        assert_key_matches_certificate(&entries[0]);
    }

    #[test]
    fn reads_a_legacy_pkcs12() {
        // PBES1: 40-bit RC2 for the certificates, 3DES for the key.
        let entries = read(KeystoreKind::Pkcs12, P12_LEGACY, PASSWORD).unwrap();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(
            subject(&entries[0]).contains("CN=bogusmips-legacy"),
            "{}",
            subject(&entries[0])
        );
        assert_key_matches_certificate(&entries[0]);
    }

    #[test]
    fn reads_a_bouncycastle_bks() {
        // Keytool seals BKS keys with PBEWithSHAAnd3-KeyTripleDES-CBC.
        let entries = read(KeystoreKind::Bks, BKS, PASSWORD).unwrap();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].alias, "client");
        assert!(
            subject(&entries[0]).contains("CN=bogusmips-bks"),
            "{}",
            subject(&entries[0])
        );
        assert_key_matches_certificate(&entries[0]);
    }

    #[test]
    fn wrong_passwords_and_foreign_files_are_reported() {
        assert!(read(KeystoreKind::Pkcs12, P12_MODERN, "wrong").is_err());
        assert!(read(KeystoreKind::Bks, BKS, "wrong").is_err());
        assert!(read(KeystoreKind::Pkcs12, b"not a keystore", "").is_err());
        assert!(read(KeystoreKind::Bks, b"not a keystore", "").is_err());
        // A truncated store must not panic.
        for cut in 0..BKS.len() {
            let _ = read(KeystoreKind::Bks, &BKS[..cut], PASSWORD);
        }
    }

    #[test]
    fn detects_keystore_files_by_extension() {
        assert_eq!(
            KeystoreKind::for_path("assets/client.p12"),
            Some(KeystoreKind::Pkcs12)
        );
        assert_eq!(
            KeystoreKind::for_path("res/raw/ID.PFX"),
            Some(KeystoreKind::Pkcs12)
        );
        assert_eq!(
            KeystoreKind::for_path("assets/keystore.bks"),
            Some(KeystoreKind::Bks)
        );
        assert_eq!(KeystoreKind::for_path("assets/client.pem"), None);
        assert_eq!(KeystoreKind::for_path("assets/keystore"), None);
        assert_eq!(KeystoreKind::Pkcs12.label(), "PKCS#12");
    }
}
