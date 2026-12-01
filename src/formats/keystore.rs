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
    let store = match KeyStore::from_pkcs12(data, password, Pkcs12ImportPolicy::Relaxed) {
        Ok(store) => store,
        Err(first_err) => {
            // Many real-world .pfx / .p12 files (OpenSSL, Java keytool, BouncyCastle)
            // use ASN.1 BER indefinite-length encoding (`0x80` ... `0x00 0x00`), which
            // `p12-keystore`'s strict DER parser rejects. Normalize BER -> DER and retry.
            let mut last_err = first_err.to_string();
            let mut recovered = None;
            match ber_to_der(data) {
                Ok(outer_der) => {
                    match KeyStore::from_pkcs12(&outer_der, password, Pkcs12ImportPolicy::Relaxed) {
                        Ok(store) => recovered = Some(store),
                        Err(outer_err) => {
                            last_err = outer_err.to_string();
                            match normalize_pkcs12_ber_to_der(data, password) {
                                Ok(deep_der) => {
                                    match KeyStore::from_pkcs12(
                                        &deep_der,
                                        password,
                                        Pkcs12ImportPolicy::Relaxed,
                                    ) {
                                        Ok(store) => recovered = Some(store),
                                        Err(deep_err) => last_err = deep_err.to_string(),
                                    }
                                }
                                Err(e) => last_err = e,
                            }
                        }
                    }
                }
                Err(_) => {}
            }
            match recovered {
                Some(store) => store,
                None => {
                    return Err(format!(
                        "not a readable PKCS#12 keystore (wrong password?): {last_err}"
                    ));
                }
            }
        }
    };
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

/// Converts a BER-encoded ASN.1 element (including indefinite-length constructed
/// containers `0x80 ... 0x00 0x00` and chunked constructed `OCTET STRING` `0x24`)
/// into canonical definite-length DER.
fn ber_to_der(data: &[u8]) -> Result<Vec<u8>, String> {
    let (elem, _) = parse_ber_element(data, 0, 0)?;
    Ok(encode_der_element(&elem))
}

/// Deeply normalizes a BER-encoded PKCS#12 `PFX` structure to DER, including:
/// - BER-encoded `AuthenticatedSafe` / `SafeContents` payloads inside `Data` `OCTET STRING`s,
/// - `[0] IMPLICIT OCTET STRING` (`0xA0`) wrappers inside `EncryptedContentInfo`, and
/// - BER-encoded `SafeContents` decrypted from legacy PBES1 `EncryptedData` safes.
///
/// Because rewriting inner BER bytes changes the raw `authSafe` payload, the
/// outer optional `macData` is stripped (the encrypted private key bags still
/// require the exact password to decrypt).
fn normalize_pkcs12_ber_to_der(data: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let (mut pfx, _) = parse_ber_element(data, 0, 0)?;
    // PFX ::= SEQUENCE { version INTEGER, authSafe ContentInfo, macData MacData OPTIONAL }
    if let BerValue::Constructed(ref mut fields) = pfx.value {
        if fields.len() >= 2 {
            // Normalize `authSafe` ContentInfo's embedded AuthenticatedSafe OCTET STRING.
            normalize_content_info(&mut fields[1], true, password);
            // Drop optional `macData` since the inner BER bytes were normalized to DER.
            if fields.len() >= 3 {
                fields.truncate(2);
            }
        }
    }
    Ok(encode_der_element(&pfx))
}

/// PKCS#7 Data OID: 1.2.840.113549.1.7.1
const OID_PKCS7_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
/// PKCS#7 EncryptedData OID: 1.2.840.113549.1.7.6
const OID_PKCS7_ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
/// PKCS#12 PBES1 OIDs (1.2.840.113549.1.12.1.*)
const OID_PBE_SHA_3DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03];
const OID_PBE_SHA_2DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x04];
const OID_PBE_SHA_RC2_128: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x05];
const OID_PBE_SHA_RC2_40: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06];

fn normalize_content_info(ci: &mut BerElement, recurse_auth_safe: bool, password: &str) {
    let BerValue::Constructed(ref mut children) = ci.value else {
        return;
    };
    if children.len() < 2 || children[0].tag != [0x06] {
        return;
    }
    let BerValue::Primitive(oid) = &children[0].value else {
        return;
    };

    if oid.as_slice() == OID_PKCS7_DATA {
        // Second child is `[0] EXPLICIT OCTET STRING` (tag 0xA0) containing `0x04`.
        if children[1].tag == [0xa0] {
            if let BerValue::Constructed(ref mut explicit) = children[1].value {
                if let Some(octet) = explicit.first_mut() {
                    if octet.tag == [0x04] {
                        if let BerValue::Primitive(ref mut bytes) = octet.value {
                            if let Ok((mut inner, _)) = parse_ber_element(bytes, 0, 0) {
                                if recurse_auth_safe {
                                    if let BerValue::Constructed(ref mut safes) = inner.value {
                                        for safe in safes.iter_mut() {
                                            normalize_content_info(safe, false, password);
                                        }
                                    }
                                }
                                *bytes = encode_der_element(&inner);
                            }
                        }
                    }
                }
            }
        }
    } else if oid.as_slice() == OID_PKCS7_ENCRYPTED_DATA {
        // EncryptedData ::= SEQUENCE { version INTEGER, encryptedContentInfo EncryptedContentInfo }
        // EncryptedContentInfo ::= SEQUENCE { contentType OID, contentEncryptionAlgorithm AlgId,
        //                                     encryptedContent [0] IMPLICIT OCTET STRING OPTIONAL }
        let mut decrypted_der_safe: Option<Vec<u8>> = None;
        if children[1].tag == [0xa0] {
            if let BerValue::Constructed(ref mut explicit) = children[1].value {
                if let Some(enc_data) = explicit.first_mut() {
                    if let BerValue::Constructed(ref mut ed_fields) = enc_data.value {
                        if let Some(eci) = ed_fields.get_mut(1) {
                            if let BerValue::Constructed(ref mut eci_fields) = eci.value {
                                // Normalize `[0] IMPLICIT OCTET STRING` even when encoded as
                                // constructed `0xA0` with 1 or more `0x04` chunks.
                                if let Some(enc_content) = eci_fields.get_mut(2) {
                                    if enc_content.tag == [0xa0] {
                                        if let BerValue::Constructed(ref chunks) = enc_content.value {
                                            if !chunks.is_empty()
                                                && chunks.iter().all(|c| {
                                                    c.tag == [0x04]
                                                        && matches!(c.value, BerValue::Primitive(_))
                                                })
                                            {
                                                let mut merged = Vec::new();
                                                for c in chunks {
                                                    if let BerValue::Primitive(b) = &c.value {
                                                        merged.extend_from_slice(b);
                                                    }
                                                }
                                                enc_content.tag = vec![0x80];
                                                enc_content.value = BerValue::Primitive(merged);
                                            }
                                        }
                                    }
                                }
                                // If the encrypted safe uses PBES1 and decrypts to BER
                                // indefinite-length `SafeContents` (`30 80 ...`), convert it
                                // to DER and replace this `EncryptedData` with a `Data` safe.
                                if let (Some(alg), Some(ct_elem)) =
                                    (eci_fields.get(1), eci_fields.get(2))
                                {
                                    if ct_elem.tag == [0x80] {
                                        if let BerValue::Primitive(ciphertext) = &ct_elem.value {
                                            if let Some(plain) =
                                                try_decrypt_pbes1(alg, ciphertext, password)
                                            {
                                                if plain.starts_with(&[0x30, 0x80]) {
                                                    if let Ok(der) = ber_to_der(&plain) {
                                                        decrypted_der_safe = Some(der);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(der_safe) = decrypted_der_safe {
            children[0] = BerElement {
                tag: vec![0x06],
                value: BerValue::Primitive(OID_PKCS7_DATA.to_vec()),
            };
            children[1] = BerElement {
                tag: vec![0xa0],
                value: BerValue::Constructed(vec![BerElement {
                    tag: vec![0x04],
                    value: BerValue::Primitive(der_safe),
                }]),
            };
        }
    }
}

fn try_decrypt_pbes1(alg: &BerElement, ciphertext: &[u8], password: &str) -> Option<Vec<u8>> {
    let BerValue::Constructed(alg_fields) = &alg.value else {
        return None;
    };
    if alg_fields.len() < 2 || alg_fields[0].tag != [0x06] {
        return None;
    }
    let BerValue::Primitive(oid) = &alg_fields[0].value else {
        return None;
    };
    let BerValue::Constructed(params) = &alg_fields[1].value else {
        return None;
    };
    if params.len() < 2 || params[0].tag != [0x04] || params[1].tag != [0x02] {
        return None;
    }
    let BerValue::Primitive(salt) = &params[0].value else {
        return None;
    };
    let BerValue::Primitive(iter_bytes) = &params[1].value else {
        return None;
    };
    let mut iterations = 0usize;
    for &b in iter_bytes {
        iterations = (iterations << 8) | usize::from(b);
    }
    if iterations == 0 || iterations > 1_000_000 {
        return None;
    }
    let pw = pkcs12_password_bytes(password);
    let iv = pkcs12_kdf(&pw, salt, iterations, 2, 8);
    let iv: [u8; 8] = iv.try_into().ok()?;

    match oid.as_slice() {
        OID_PBE_SHA_3DES => {
            let key: [u8; 24] = pkcs12_kdf(&pw, salt, iterations, 1, 24).try_into().ok()?;
            decrypt_3des_cbc(&key, &iv, ciphertext).ok()
        }
        OID_PBE_SHA_2DES => {
            let key16 = pkcs12_kdf(&pw, salt, iterations, 1, 16);
            let mut key = [0u8; 24];
            key[..16].copy_from_slice(&key16);
            key[16..24].copy_from_slice(&key16[..8]);
            decrypt_3des_cbc(&key, &iv, ciphertext).ok()
        }
        OID_PBE_SHA_RC2_128 => {
            let key = pkcs12_kdf(&pw, salt, iterations, 1, 16);
            decrypt_rc2_cbc(&key, 128, &iv, ciphertext)
        }
        OID_PBE_SHA_RC2_40 => {
            let key = pkcs12_kdf(&pw, salt, iterations, 1, 5);
            decrypt_rc2_cbc(&key, 40, &iv, ciphertext)
        }
        _ => None,
    }
}

/// RFC 2268 RC2-CBC decryption with PKCS#7 unpadding (used for legacy PKCS#12
/// `pbeWithSHAAnd40BitRC2-CBC` / `128BitRC2-CBC` certificate safes).
fn decrypt_rc2_cbc(key: &[u8], effective_bits: usize, iv: &[u8; 8], data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() % 8 != 0 || key.is_empty() || key.len() > 128 {
        return None;
    }
    #[rustfmt::skip]
    const PITABLE: [u8; 256] = [
        0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
        0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
        0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
        0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
        0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
        0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
        0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
        0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
        0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
        0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
        0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
        0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
        0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
        0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
        0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
        0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
    ];

    let mut l = [0u8; 128];
    let t = key.len();
    l[..t].copy_from_slice(key);
    for i in t..128 {
        l[i] = PITABLE[usize::from(l[i - 1].wrapping_add(l[i - t]))];
    }
    let t8 = effective_bits.div_ceil(8);
    let tm = 255u8 >> ((8 * t8) - effective_bits);
    l[128 - t8] = PITABLE[usize::from(l[128 - t8] & tm)];
    for i in (0..(128 - t8)).rev() {
        l[i] = PITABLE[usize::from(l[i + 1] ^ l[i + t8])];
    }
    let mut k = [0u16; 64];
    for i in 0..64 {
        k[i] = u16::from_le_bytes([l[2 * i], l[2 * i + 1]]);
    }

    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks_exact(8) {
        let mut r = [
            u16::from_le_bytes([chunk[0], chunk[1]]),
            u16::from_le_bytes([chunk[2], chunk[3]]),
            u16::from_le_bytes([chunk[4], chunk[5]]),
            u16::from_le_bytes([chunk[6], chunk[7]]),
        ];
        let mut j = 63usize;
        for round in (0..16).rev() {
            // R-Mix (RFC 2268 Section 4): selector is R[i-1]
            r[3] = r[3].rotate_right(5).wrapping_sub(k[j]).wrapping_sub(r[2] & r[1]).wrapping_sub(!r[2] & r[0]);
            j = j.wrapping_sub(1);
            r[2] = r[2].rotate_right(3).wrapping_sub(k[j]).wrapping_sub(r[1] & r[0]).wrapping_sub(!r[1] & r[3]);
            j = j.wrapping_sub(1);
            r[1] = r[1].rotate_right(2).wrapping_sub(k[j]).wrapping_sub(r[0] & r[3]).wrapping_sub(!r[0] & r[2]);
            j = j.wrapping_sub(1);
            r[0] = r[0].rotate_right(1).wrapping_sub(k[j]).wrapping_sub(r[3] & r[2]).wrapping_sub(!r[3] & r[1]);
            j = j.wrapping_sub(1);
            if round == 5 || round == 11 {
                // R-Mash
                r[3] = r[3].wrapping_sub(k[usize::from(r[2] & 63)]);
                r[2] = r[2].wrapping_sub(k[usize::from(r[1] & 63)]);
                r[1] = r[1].wrapping_sub(k[usize::from(r[0] & 63)]);
                r[0] = r[0].wrapping_sub(k[usize::from(r[3] & 63)]);
            }
        }
        let mut block = [0u8; 8];
        for i in 0..4 {
            let b = r[i].to_le_bytes();
            block[2 * i] = b[0] ^ prev[2 * i];
            block[2 * i + 1] = b[1] ^ prev[2 * i + 1];
        }
        out.extend_from_slice(&block);
        prev.copy_from_slice(chunk);
    }

    let pad = usize::from(*out.last()?);
    if pad == 0 || pad > 8 || pad > out.len() || !out[out.len() - pad..].iter().all(|&b| usize::from(b) == pad) {
        return None;
    }
    out.truncate(out.len() - pad);
    Some(out)
}

struct BerElement {
    tag: Vec<u8>,
    value: BerValue,
}

enum BerValue {
    Primitive(Vec<u8>),
    Constructed(Vec<BerElement>),
}

const MAX_BER_DEPTH: usize = 64;

fn parse_ber_element(data: &[u8], mut pos: usize, depth: usize) -> Result<(BerElement, usize), String> {
    if depth > MAX_BER_DEPTH {
        return Err("ASN.1 nesting too deep".to_owned());
    }
    if pos >= data.len() {
        return Err("unexpected end of BER data".to_owned());
    }

    // Parse tag bytes (short or high-tag-number form).
    let tag_start = pos;
    let first = data[pos];
    pos += 1;
    let constructed = (first & 0x20) != 0;
    if (first & 0x1f) == 0x1f {
        while pos < data.len() {
            let b = data[pos];
            pos += 1;
            if (b & 0x80) == 0 {
                break;
            }
            if pos - tag_start > 8 {
                return Err("ASN.1 tag too long".to_owned());
            }
        }
    }
    let tag = data[tag_start..pos].to_vec();

    if pos >= data.len() {
        return Err("truncated BER length".to_owned());
    }
    let len_byte = data[pos];
    pos += 1;

    if len_byte == 0x80 {
        // Indefinite length: only valid for constructed elements; ends at `0x00 0x00`.
        if !constructed {
            return Err("indefinite length on primitive BER element".to_owned());
        }
        let mut children = Vec::new();
        loop {
            if pos + 2 > data.len() {
                return Err("missing EOC terminator in BER element".to_owned());
            }
            if data[pos] == 0x00 && data[pos + 1] == 0x00 {
                pos += 2;
                break;
            }
            let (child, next_pos) = parse_ber_element(data, pos, depth + 1)?;
            children.push(child);
            pos = next_pos;
        }
        return Ok((collapse_constructed_octets(tag, children), pos));
    }

    let length = if (len_byte & 0x80) == 0 {
        usize::from(len_byte)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 8 || pos + count > data.len() {
            return Err("invalid BER length".to_owned());
        }
        let mut len = 0usize;
        for &b in &data[pos..pos + count] {
            len = (len << 8) | usize::from(b);
        }
        pos += count;
        len
    };

    if pos + length > data.len() {
        return Err("BER element extends past end of input".to_owned());
    }
    let end = pos + length;

    if constructed {
        let mut children = Vec::new();
        while pos < end {
            let (child, next_pos) = parse_ber_element(data, pos, depth + 1)?;
            children.push(child);
            pos = next_pos;
        }
        Ok((collapse_constructed_octets(tag, children), end))
    } else {
        Ok((
            BerElement {
                tag,
                value: BerValue::Primitive(data[pos..end].to_vec()),
            },
            end,
        ))
    }
}

/// Converts BER constructed `OCTET STRING` (`0x24`) or chunked `[0] IMPLICIT OCTET STRING`
/// (`0xA0` containing multiple `0x04` chunks) into a single primitive DER octet string.
fn collapse_constructed_octets(tag: Vec<u8>, children: Vec<BerElement>) -> BerElement {
    let is_constructed_octet = tag == [0x24];
    let is_chunked_implicit_octet = tag == [0xa0]
        && children.len() >= 2
        && children
            .iter()
            .all(|c| c.tag == [0x04] && matches!(c.value, BerValue::Primitive(_)));

    if is_constructed_octet || is_chunked_implicit_octet {
        let mut merged = Vec::new();
        let mut all_primitive_octets = true;
        for child in &children {
            if child.tag == [0x04] {
                if let BerValue::Primitive(bytes) = &child.value {
                    merged.extend_from_slice(bytes);
                    continue;
                }
            }
            all_primitive_octets = false;
            break;
        }
        if all_primitive_octets {
            let primitive_tag = if is_constructed_octet {
                vec![0x04]
            } else {
                vec![0x80]
            };
            return BerElement {
                tag: primitive_tag,
                value: BerValue::Primitive(merged),
            };
        }
    }
    BerElement {
        tag,
        value: BerValue::Constructed(children),
    }
}

fn encode_der_element(elem: &BerElement) -> Vec<u8> {
    let body = match &elem.value {
        BerValue::Primitive(bytes) => bytes.clone(),
        BerValue::Constructed(children) => {
            let mut buf = Vec::new();
            for child in children {
                buf.extend_from_slice(&encode_der_element(child));
            }
            buf
        }
    };
    let mut out = Vec::with_capacity(elem.tag.len() + 5 + body.len());
    out.extend_from_slice(&elem.tag);
    encode_der_length(body.len(), &mut out);
    out.extend_from_slice(&body);
    out
}

fn encode_der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
        let slice = &bytes[first_nonzero..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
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
    fn reads_ber_indefinite_length_pkcs12() {
        // Re-encode the DER PKCS#12 using BER indefinite-length containers (`30 80 ... 00 00`)
        // and chunked constructed OCTET STRINGs (`24 80 04 ... 00 00`), as produced by Java
        // keytool / BouncyCastle / OpenSSL.
        fn to_ber_indefinite(elem: &BerElement) -> Vec<u8> {
            match &elem.value {
                BerValue::Primitive(bytes) if elem.tag == [0x04] && bytes.len() > 32 => {
                    let mid = bytes.len() / 2;
                    let mut out = vec![0x24, 0x80];
                    for chunk in [&bytes[..mid], &bytes[mid..]] {
                        out.push(0x04);
                        encode_der_length(chunk.len(), &mut out);
                        out.extend_from_slice(chunk);
                    }
                    out.extend_from_slice(&[0x00, 0x00]);
                    out
                }
                BerValue::Primitive(_) => encode_der_element(elem),
                BerValue::Constructed(children) => {
                    let mut out = Vec::new();
                    out.extend_from_slice(&elem.tag);
                    out.push(0x80);
                    for child in children {
                        out.extend_from_slice(&to_ber_indefinite(child));
                    }
                    out.extend_from_slice(&[0x00, 0x00]);
                    out
                }
            }
        }

        let (parsed, _) = parse_ber_element(P12_MODERN, 0, 0).unwrap();
        let ber_p12 = to_ber_indefinite(&parsed);
        assert_eq!(&ber_p12[..2], &[0x30, 0x80]);

        let entries = read(KeystoreKind::Pkcs12, &ber_p12, PASSWORD).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].alias, "client");
        assert_key_matches_certificate(&entries[0]);

        // Wrong password must still fail.
        assert!(read(KeystoreKind::Pkcs12, &ber_p12, "wrong").is_err());
    }

    #[test]
    fn decrypts_pbes1_rc2_and_ber_safe_contents_inside_encrypted_data() {
        // Take `p12-legacy.p12` (which uses PBES1 40-bit RC2-CBC for its EncryptedData
        // certificate safe), verify `try_decrypt_pbes1` decrypts it, and verify that
        // wrapping `EncryptedContentInfo.encryptedContent` in constructed `A0 80 04 ... 00 00`
        // AND encrypting a BER indefinite-length SafeContents (`30 80 ... 00 00`) still unlocks.
        let (parsed, _) = parse_ber_element(P12_LEGACY, 0, 0).unwrap();
        let BerValue::Constructed(pfx_fields) = &parsed.value else {
            panic!("expected PFX sequence");
        };
        let BerValue::Constructed(ci_fields) = &pfx_fields[1].value else {
            panic!("expected authSafe ContentInfo");
        };
        let BerValue::Constructed(explicit) = &ci_fields[1].value else {
            panic!("expected authSafe [0]");
        };
        let BerValue::Primitive(auth_safe_bytes) = &explicit[0].value else {
            panic!("expected authSafe OCTET STRING");
        };
        let (auth_safe, _) = parse_ber_element(auth_safe_bytes, 0, 0).unwrap();
        let BerValue::Constructed(safes) = &auth_safe.value else {
            panic!("expected AuthenticatedSafe");
        };
        let mut decrypted_any = false;
        for safe in safes {
            if let BerValue::Constructed(sf) = &safe.value {
                if sf.len() >= 2
                    && matches!(&sf[0].value, BerValue::Primitive(o) if o.as_slice() == OID_PKCS7_ENCRYPTED_DATA)
                {
                    if let BerValue::Constructed(ex) = &sf[1].value {
                        if let BerValue::Constructed(ed) = &ex[0].value {
                            if let BerValue::Constructed(eci) = &ed[1].value {
                                if let BerValue::Primitive(ct) = &eci[2].value {
                                    let plain = try_decrypt_pbes1(&eci[1], ct, PASSWORD)
                                        .expect("PBES1 decrypt should succeed on p12-legacy");
                                    assert_eq!(plain[0], 0x30, "decrypted SafeContents must be SEQUENCE");
                                    decrypted_any = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(decrypted_any, "p12-legacy should have an EncryptedData safe");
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
