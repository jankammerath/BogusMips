//! Minimal X.509 inspection for the certificates the proxy handles: subject and
//! issuer names, end of validity, and the SHA-256 fingerprint.
//!
//! Everything is parsed with bounds-checked TLV walking (the same technique
//! [`super::ca`] uses for trust-anchor hashing), so damaged or hostile input
//! cannot panic and no full X.509 crate is needed.

use std::fmt::Write;
use std::ops::Range;

use sha2::{Digest, Sha256};

/// One DER TLV: its tag, the offset of its first (`tag`) byte, its content
/// range, and the offset just past its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    pub tag: u8,
    pub start: usize,
    pub content: Range<usize>,
    pub next: usize,
}

impl Tlv {
    /// The whole TLV, tag and length bytes included.
    pub fn full<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        data.get(self.start..self.next).unwrap_or(&[])
    }
}

/// Reads the DER TLV at `pos`. Returns `None` for truncated input and for
/// lengths that are not definite (or unreasonably long, i.e. > 4 length bytes).
pub fn read_tlv(data: &[u8], pos: usize) -> Option<Tlv> {
    let tag = *data.get(pos)?;
    let first_len = *data.get(pos + 1)?;
    let (len, header) = if first_len & 0x80 == 0 {
        (first_len as usize, 2)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *data.get(pos + 2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let start = pos + header;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some(Tlv {
        tag,
        start: pos,
        content: start..end,
        next: end,
    })
}

/// The `issuer`, `validity` and `subject` TLVs of a certificate's
/// `tbsCertificate`.
struct Tbs {
    issuer: Tlv,
    validity: Tlv,
    subject: Tlv,
}

fn tbs(cert: &[u8]) -> Option<Tbs> {
    let certificate = read_tlv(cert, 0)?;
    if certificate.tag != 0x30 {
        return None;
    }
    let tbs = read_tlv(cert, certificate.content.start)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let mut pos = tbs.content.start;
    let first = read_tlv(cert, pos)?;
    if first.tag == 0xa0 {
        // version [0] EXPLICIT
        pos = first.next;
    }
    let serial = read_tlv(cert, pos)?; // serialNumber
    let signature = read_tlv(cert, serial.next)?; // signature AlgorithmIdentifier
    let issuer = read_tlv(cert, signature.next)?;
    let validity = read_tlv(cert, issuer.next)?;
    let subject = read_tlv(cert, validity.next)?;
    Some(Tbs {
        issuer,
        validity,
        subject,
    })
}

/// The DER of the certificate's subject `Name`, including its SEQUENCE header —
/// what OpenSSL's `-subject_hash_old` hashes and Android uses for the file name
/// of a system trust anchor.
pub fn subject_der(cert: &[u8]) -> Option<&[u8]> {
    let subject = tbs(cert)?.subject;
    cert.get(subject.start..subject.next)
}

/// The content of the certificate's issuer `Name`: the RDNSequence bytes
/// without their SEQUENCE header, which is what
/// [`rustls::DistinguishedName::in_sequence`] expects.
pub fn issuer_name(cert: &[u8]) -> Option<&[u8]> {
    let issuer = tbs(cert)?.issuer;
    cert.get(issuer.content.clone())
}

/// The certificate's end of validity as `YYYY-MM-DD HH:MM:SSZ`.
pub fn not_after(cert: &[u8]) -> Option<String> {
    let validity = tbs(cert)?.validity;
    let not_before = read_tlv(cert, validity.content.start)?;
    let not_after = read_tlv(cert, not_before.next)?;
    time_string(not_after.tag, cert.get(not_after.content.clone())?)
}

/// The certificate's `subjectPublicKeyInfo` parameters: the named-curve OID and
/// the public key bits.
///
/// Used to complete EC private keys that Java's `keytool` stores without the
/// public key (ring requires it). Returns `None` for explicit curve parameters
/// and for non-EC keys.
pub fn subject_public_key(cert: &[u8]) -> Option<(&[u8], &[u8])> {
    let subject = tbs(cert)?.subject;
    let spki = read_tlv(cert, subject.next)?;
    if spki.tag != 0x30 {
        return None;
    }
    let algorithm = read_tlv(cert, spki.content.start)?;
    if algorithm.tag != 0x30 {
        return None;
    }
    let oid = read_tlv(cert, algorithm.content.start)?;
    if oid.tag != 0x06 {
        return None;
    }
    let params = read_tlv(cert, oid.next)?;
    if params.tag != 0x06 {
        return None;
    }
    let bits = read_tlv(cert, params.next)?;
    if bits.tag != 0x03 {
        return None;
    }
    let bits = cert.get(bits.content.clone())?;
    // The first content byte of a BIT STRING is the number of unused bits.
    let (_, key) = bits.split_first()?;
    Some((cert.get(params.content.clone())?, key))
}

/// DER length encoding.
fn der_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let bytes: Vec<u8> = len
        .to_be_bytes()
        .iter()
        .copied()
        .skip_while(|b| *b == 0)
        .collect();
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend_from_slice(&bytes);
    out
}

/// Wraps `content` in a DER TLV with `tag`.
pub fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_length(content.len()));
    out.extend_from_slice(content);
    out
}

/// A DER `SEQUENCE` of already-encoded elements.
pub fn der_sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let content: Vec<u8> = parts.concat();
    der_tlv(0x30, &content)
}

/// A DER `INTEGER` (small non-negative values only).
pub fn der_integer(value: u8) -> Vec<u8> {
    der_tlv(0x02, &[value])
}

/// A DER `BIT STRING` with no unused bits.
pub fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = vec![0];
    content.extend_from_slice(bytes);
    der_tlv(0x03, &content)
}

/// A DER `OBJECT IDENTIFIER` from the OID's content bytes.
pub fn der_oid(content: &[u8]) -> Vec<u8> {
    der_tlv(0x06, content)
}

/// A short, printable summary of a DER certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertSummary {
    /// `CN=…, O=…` (attribute types we do not know are omitted).
    pub subject: String,
    pub issuer: String,
    /// `YYYY-MM-DD HH:MM:SSZ`, or `unknown` for an unparsable validity.
    pub not_after: String,
    /// SHA-256 over the whole certificate, uppercase hex separated by colons.
    pub fingerprint: String,
}

/// Summarizes `cert`, or returns `None` when it is not a readable certificate.
pub fn summarize(cert: &[u8]) -> Option<CertSummary> {
    let tbs = tbs(cert)?;
    Some(CertSummary {
        subject: name_string(cert, &tbs.subject),
        issuer: name_string(cert, &tbs.issuer),
        not_after: validity_end(cert, &tbs.validity).unwrap_or_else(|| "unknown".to_owned()),
        fingerprint: fingerprint(cert),
    })
}

fn validity_end(cert: &[u8], validity: &Tlv) -> Option<String> {
    let not_before = read_tlv(cert, validity.content.start)?;
    let not_after = read_tlv(cert, not_before.next)?;
    time_string(not_after.tag, cert.get(not_after.content.clone())?)
}

/// `AB:CD:…` SHA-256 fingerprint of the DER certificate.
pub fn fingerprint(cert: &[u8]) -> String {
    let digest = Sha256::digest(cert);
    let mut out = String::with_capacity(digest.len() * 3);
    for (i, byte) in digest.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// Renders a `Name` TLV as `CN=…, O=…`, skipping attribute types we do not
/// know (they carry no diagnostic value here).
fn name_string(cert: &[u8], name: &Tlv) -> String {
    // `name` is the `Name` SEQUENCE; its content is the RDNSequence, a list of
    // SETs, each holding one AttributeTypeAndValue.
    let mut parts: Vec<String> = Vec::new();
    let mut pos = name.content.start;
    while let Some(set) = read_tlv(cert, pos) {
        if set.tag != 0x31 {
            break;
        }
        let mut attr_pos = set.content.start;
        while let Some(attr) = read_tlv(cert, attr_pos) {
            if attr.tag != 0x30 {
                break;
            }
            if let Some(oid) = read_tlv(cert, attr.content.start) {
                if oid.tag == 0x06 {
                    if let Some(value) = read_tlv(cert, oid.next) {
                        let oid = oid_string(cert.get(oid.content.clone()).unwrap_or(&[]));
                        if let (Some(key), Some(text)) =
                            (attribute_short_name(&oid), string_value(cert, &value))
                        {
                            parts.push(format!("{key}={text}"));
                        }
                    }
                }
            }
            attr_pos = attr.next;
        }
        pos = set.next;
    }
    parts.join(", ")
}

/// Decodes the string types that appear in distinguished names. Character
/// string tags outside the common set are skipped rather than guessed.
fn string_value(cert: &[u8], value: &Tlv) -> Option<String> {
    let bytes = cert.get(value.content.clone())?;
    match value.tag {
        // UTF8String, PrintableString, IA5String, VisibleString.
        0x0c | 0x13 | 0x16 | 0x1a => std::str::from_utf8(bytes).ok().map(ToOwned::to_owned),
        // BMPString is UTF-16BE.
        0x1e => {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16(&units).ok()
        }
        // T61String is effectively Latin-1 for the values seen in DNs.
        0x14 => Some(bytes.iter().map(|&b| b as char).collect()),
        _ => None,
    }
}

/// Dotted form of a DER OID value.
fn oid_string(bytes: &[u8]) -> String {
    let Some((first, rest)) = bytes.split_first() else {
        return String::new();
    };
    let mut out = format!("{}.{}", first / 40, first % 40);
    let mut value: u32 = 0;
    for &byte in rest {
        value = (value << 7) | u32::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            let _ = write!(out, ".{value}");
            value = 0;
        }
    }
    out
}

fn attribute_short_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.4" => "SN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "street",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "title",
        "2.5.4.42" => "GN",
        "1.2.840.113549.1.9.1" => "E",
        "0.9.2342.19200300.100.1.25" => "DC",
        _ => return None,
    })
}

/// Formats `UTCTime` (`YYMMDDHHMMSSZ`) and `GeneralizedTime`
/// (`YYYYMMDDHHMMSSZ`); other encodings are reported as unparsable.
fn time_string(tag: u8, bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    let text = text.strip_suffix('Z').unwrap_or(text);
    let digits: String = text.chars().take_while(char::is_ascii_digit).collect();
    match tag {
        // UTCTime, YYMMDDHHMMSS.
        0x17 if digits.len() >= 12 => {
            let year: u32 = digits[0..2].parse().ok()?;
            // RFC 5280 4.1.2.5.1: two-digit years 50..99 mean 19xx.
            let year = if year >= 50 { 1900 + year } else { 2000 + year };
            Some(format!(
                "{year}-{}-{} {}:{}:{}Z",
                &digits[2..4],
                &digits[4..6],
                &digits[6..8],
                &digits[8..10],
                &digits[10..12]
            ))
        }
        // GeneralizedTime, YYYYMMDDHHMMSS.
        0x18 if digits.len() >= 14 => Some(format!(
            "{}-{}-{} {}:{}:{}Z",
            &digits[0..4],
            &digits[4..6],
            &digits[6..8],
            &digits[8..10],
            &digits[10..12],
            &digits[12..14]
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DnType, KeyPair};

    fn sample() -> Vec<u8> {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "ekap-client");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Verkehrsverbund");
        params.distinguished_name.push(DnType::CountryName, "DE");
        params.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn summarizes_subject_issuer_validity_and_fingerprint() {
        let der = sample();
        let summary = summarize(&der).expect("summary");
        assert!(
            summary.subject.contains("CN=ekap-client"),
            "{}",
            summary.subject
        );
        assert!(
            summary.subject.contains("O=Verkehrsverbund"),
            "{}",
            summary.subject
        );
        assert!(summary.subject.contains("C=DE"), "{}", summary.subject);
        // Self-signed, so subject == issuer.
        assert_eq!(summary.issuer, summary.subject);
        assert_eq!(summary.not_after.len(), 20, "{}", summary.not_after);
        assert!(summary.not_after.ends_with('Z'));
        assert_eq!(summary.fingerprint.split(':').count(), 32);
        assert!(
            summary
                .fingerprint
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':')
        );
    }

    #[test]
    fn issuer_name_is_the_rdn_sequence_without_its_header() {
        let der = sample();
        let name = issuer_name(&der).expect("issuer name");
        // The first inner element is an RDN SET, not the Name SEQUENCE again:
        // exactly what `DistinguishedName::in_sequence` wraps.
        assert_eq!(read_tlv(name, 0).map(|tlv| tlv.tag), Some(0x31));
        // The subject hash used for Android trust-anchor file names includes
        // the SEQUENCE header.
        let subject = subject_der(&der).expect("subject name");
        assert_eq!(read_tlv(subject, 0).map(|tlv| tlv.tag), Some(0x30));
        assert!(subject.len() > name.len());
    }

    #[test]
    fn truncated_certificates_do_not_panic() {
        let der = sample();
        for cut in 0..der.len() {
            let part = &der[..cut];
            let _ = summarize(part);
            let _ = subject_der(part);
            let _ = issuer_name(part);
            let _ = not_after(part);
            let _ = fingerprint(part);
        }
        assert!(summarize(&der).is_some());
    }

    #[test]
    fn decodes_oids_and_times() {
        // 2.5.4.3 (CN)
        assert_eq!(oid_string(&[0x55, 0x04, 0x03]), "2.5.4.3");
        // 1.2.840.113549.1.9.1 (emailAddress)
        assert_eq!(
            oid_string(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01]),
            "1.2.840.113549.1.9.1"
        );
        assert_eq!(
            time_string(0x17, b"260112120000Z").as_deref(),
            Some("2026-01-12 12:00:00Z")
        );
        assert_eq!(
            time_string(0x17, b"990112120000Z").as_deref(),
            Some("1999-01-12 12:00:00Z")
        );
        assert_eq!(
            time_string(0x18, b"20500112120000Z").as_deref(),
            Some("2050-01-12 12:00:00Z")
        );
        assert_eq!(time_string(0x17, b"nonsense"), None);
    }
}
