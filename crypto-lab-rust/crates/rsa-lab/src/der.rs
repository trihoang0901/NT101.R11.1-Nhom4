//! Mã hoá và giải mã khoá RSA theo ASN.1 DER và PEM:
//! PKCS#1 (RFC 8017 phụ lục A.1), SubjectPublicKeyInfo (RFC 5280) và PKCS#8 (RFC 5208).

use lab_common::bytes::{from_base64, to_base64};
use num_bigint::BigUint;

use crate::error::{Result, RsaError};
use crate::key::{PrivateKey, PublicKey};

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;

/// OID 1.2.840.113549.1.1.1 (rsaEncryption) đã mã hoá DER.
const RSA_ENCRYPTION_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// Cách đóng gói khoá khi xuất.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyEncoding {
    /// RSA PUBLIC KEY / RSA PRIVATE KEY.
    Pkcs1,
    /// PUBLIC KEY (SPKI) / PRIVATE KEY (PKCS#8).
    Pkcs8,
}

// ---------------------------------------------------------------- mã hoá DER

fn push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    push_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// INTEGER không âm: thêm byte 0x00 khi bit cao nhất bằng 1 để không bị hiểu là số âm.
fn der_integer(x: &BigUint) -> Vec<u8> {
    let mut bytes = x.to_bytes_be();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    tlv(TAG_INTEGER, &bytes)
}

fn der_sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(TAG_SEQUENCE, &parts.concat())
}

fn algorithm_identifier() -> Vec<u8> {
    der_sequence(&[tlv(TAG_OID, &RSA_ENCRYPTION_OID), tlv(TAG_NULL, &[])])
}

/// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
pub fn encode_pkcs1_public(key: &PublicKey) -> Vec<u8> {
    der_sequence(&[der_integer(&key.n), der_integer(&key.e)])
}

/// SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
pub fn encode_spki(key: &PublicKey) -> Vec<u8> {
    let mut bits = vec![0u8];
    bits.extend(encode_pkcs1_public(key));
    der_sequence(&[algorithm_identifier(), tlv(TAG_BIT_STRING, &bits)])
}

/// RSAPrivateKey ::= SEQUENCE { version 0, n, e, d, p, q, dP, dQ, qInv }
pub fn encode_pkcs1_private(key: &PrivateKey) -> Vec<u8> {
    der_sequence(&[
        der_integer(&BigUint::from(0u32)),
        der_integer(&key.n),
        der_integer(&key.e),
        der_integer(&key.d),
        der_integer(&key.p),
        der_integer(&key.q),
        der_integer(&key.dp),
        der_integer(&key.dq),
        der_integer(&key.qinv),
    ])
}

/// PrivateKeyInfo ::= SEQUENCE { version 0, algorithm, privateKey OCTET STRING }
pub fn encode_pkcs8(key: &PrivateKey) -> Vec<u8> {
    der_sequence(&[der_integer(&BigUint::from(0u32)), algorithm_identifier(), tlv(TAG_OCTET_STRING, &encode_pkcs1_private(key))])
}

/// Bọc DER thành PEM với dòng Base64 dài 64 ký tự.
pub fn to_pem(label: &str, der: &[u8]) -> String {
    let b64 = to_base64(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub fn public_pem(key: &PublicKey, encoding: KeyEncoding) -> String {
    match encoding {
        KeyEncoding::Pkcs1 => to_pem("RSA PUBLIC KEY", &encode_pkcs1_public(key)),
        KeyEncoding::Pkcs8 => to_pem("PUBLIC KEY", &encode_spki(key)),
    }
}

pub fn private_pem(key: &PrivateKey, encoding: KeyEncoding) -> String {
    match encoding {
        KeyEncoding::Pkcs1 => to_pem("RSA PRIVATE KEY", &encode_pkcs1_private(key)),
        KeyEncoding::Pkcs8 => to_pem("PRIVATE KEY", &encode_pkcs8(key)),
    }
}

// ---------------------------------------------------------------- giải mã DER

fn der_err<T>(msg: &str) -> Result<T> {
    Err(RsaError::Der(msg.into()))
}

/// Bộ đọc TLV tuần tự trên một vùng byte.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn byte(&mut self) -> Result<u8> {
        let b = *self.data.get(self.pos).ok_or_else(|| RsaError::Der("dữ liệu bị cắt cụt.".into()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_any(&mut self) -> Result<(u8, &'a [u8])> {
        let tag = self.byte()?;
        let first = self.byte()?;
        let len = if first < 0x80 {
            first as usize
        } else if first == 0x80 {
            return der_err("không chấp nhận độ dài không xác định (BER).");
        } else {
            let count = (first & 0x7f) as usize;
            if count > 4 {
                return der_err("trường độ dài quá lớn.");
            }
            let mut len = 0usize;
            for _ in 0..count {
                len = (len << 8) | self.byte()? as usize;
            }
            if len < 0x80 || len >> ((count - 1) * 8) == 0 {
                return der_err("độ dài không ở dạng ngắn nhất (DER).");
            }
            len
        };
        let end =
            self.pos.checked_add(len).filter(|&e| e <= self.data.len()).ok_or_else(|| RsaError::Der("độ dài vượt quá dữ liệu.".into()))?;
        let content = &self.data[self.pos..end];
        self.pos = end;
        Ok((tag, content))
    }

    fn expect(&mut self, tag: u8, what: &str) -> Result<&'a [u8]> {
        let (t, content) = self.read_any()?;
        if t != tag {
            return Err(RsaError::Der(format!("mong đợi {what} (thẻ 0x{tag:02x}) nhưng gặp thẻ 0x{t:02x}.")));
        }
        Ok(content)
    }

    fn integer(&mut self) -> Result<BigUint> {
        let c = self.expect(TAG_INTEGER, "INTEGER")?;
        if c.is_empty() {
            return der_err("INTEGER rỗng.");
        }
        if c[0] & 0x80 != 0 {
            return der_err("thành phần khoá là số âm.");
        }
        if c.len() > 1 && c[0] == 0 && c[1] & 0x80 == 0 {
            return der_err("INTEGER có byte 0 thừa ở đầu.");
        }
        Ok(BigUint::from_bytes_be(c))
    }

    fn sequence(&mut self) -> Result<Reader<'a>> {
        Ok(Reader::new(self.expect(TAG_SEQUENCE, "SEQUENCE")?))
    }

    fn finish(&self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            der_err("có dữ liệu thừa sau cấu trúc.")
        }
    }
}

/// Đọc toàn bộ một SEQUENCE ở cấp ngoài cùng, không cho phép dữ liệu thừa.
fn outer_sequence(der: &[u8]) -> Result<Reader<'_>> {
    let mut outer = Reader::new(der);
    let seq = outer.sequence()?;
    outer.finish()?;
    Ok(seq)
}

fn check_algorithm(r: &mut Reader<'_>) -> Result<()> {
    let mut alg = r.sequence()?;
    if alg.expect(TAG_OID, "OBJECT IDENTIFIER")? != RSA_ENCRYPTION_OID {
        return der_err("thuật toán không phải rsaEncryption (1.2.840.113549.1.1.1).");
    }
    if !alg.is_empty() {
        alg.expect(TAG_NULL, "NULL")?;
    }
    alg.finish()
}

pub fn parse_pkcs1_public(der: &[u8]) -> Result<PublicKey> {
    let mut seq = outer_sequence(der)?;
    let n = seq.integer()?;
    let e = seq.integer()?;
    seq.finish()?;
    PublicKey::new(n, e)
}

pub fn parse_spki(der: &[u8]) -> Result<PublicKey> {
    let mut seq = outer_sequence(der)?;
    check_algorithm(&mut seq)?;
    let bits = seq.expect(TAG_BIT_STRING, "BIT STRING")?;
    seq.finish()?;
    match bits.split_first() {
        Some((0, inner)) => parse_pkcs1_public(inner),
        _ => der_err("BIT STRING của khoá công khai phải có 0 bit thừa."),
    }
}

pub fn parse_pkcs1_private(der: &[u8]) -> Result<PrivateKey> {
    let mut seq = outer_sequence(der)?;
    let version = seq.integer()?;
    if version != BigUint::from(0u32) {
        return der_err("chỉ hỗ trợ khoá hai số nguyên tố (version 0), không hỗ trợ multi-prime.");
    }
    let mut v = Vec::with_capacity(8);
    for _ in 0..8 {
        v.push(seq.integer()?);
    }
    seq.finish()?;
    let [n, e, d, p, q, dp, dq, qinv]: [BigUint; 8] = v.try_into().map_err(|_| RsaError::Der("thiếu thành phần khoá.".into()))?;
    PrivateKey::from_components(n, e, d, p, q, dp, dq, qinv)
}

pub fn parse_pkcs8(der: &[u8]) -> Result<PrivateKey> {
    let mut seq = outer_sequence(der)?;
    let version = seq.integer()?;
    if version > BigUint::from(1u32) {
        return der_err("phiên bản PrivateKeyInfo không được hỗ trợ.");
    }
    check_algorithm(&mut seq)?;
    let inner = seq.expect(TAG_OCTET_STRING, "OCTET STRING")?;
    // Các trường tuỳ chọn [0] attributes, [1] publicKey (PKCS#8 v2) được bỏ qua.
    while !seq.is_empty() {
        let (tag, _) = seq.read_any()?;
        if tag & 0xc0 != 0x80 {
            return der_err("trường không mong đợi trong PrivateKeyInfo.");
        }
    }
    parse_pkcs1_private(inner)
}

// ---------------------------------------------------------------- PEM

/// Khoá đọc được từ PEM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportedKey {
    Public(PublicKey),
    Private(PrivateKey),
}

/// Kết quả nhập PEM kèm tên định dạng nhận diện được.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    pub key: ImportedKey,
    pub format: &'static str,
}

/// Đọc khối PEM đầu tiên trong văn bản và giải mã khoá RSA bên trong.
pub fn parse_pem(text: &str) -> Result<Imported> {
    let pem_err = |m: &str| Err(RsaError::Pem(m.into()));
    let Some(start) = text.find("-----BEGIN ") else {
        return pem_err("không tìm thấy dòng \"-----BEGIN ...-----\".");
    };
    let after = &text[start + 11..];
    let Some(label_end) = after.find("-----") else {
        return pem_err("dòng BEGIN không kết thúc bằng \"-----\".");
    };
    let label = after[..label_end].trim();
    let body_and_rest = &after[label_end + 5..];
    let end_marker = format!("-----END {label}-----");
    let Some(end) = body_and_rest.find(&end_marker) else {
        return Err(RsaError::Pem(format!("thiếu dòng \"{end_marker}\".")));
    };
    let body = &body_and_rest[..end];
    if body.contains(':') || label.contains("ENCRYPTED") {
        return pem_err("khoá được bảo vệ bằng mật khẩu chưa được hỗ trợ; hãy xuất khoá không mã hoá.");
    }
    let der = from_base64(body).map_err(|e| RsaError::Pem(e.to_string()))?;
    if der.is_empty() {
        return pem_err("phần thân Base64 rỗng.");
    }
    let (key, format) = match label {
        "RSA PUBLIC KEY" => (ImportedKey::Public(parse_pkcs1_public(&der)?), "PKCS#1 RSA PUBLIC KEY"),
        "PUBLIC KEY" => (ImportedKey::Public(parse_spki(&der)?), "SPKI PUBLIC KEY"),
        "RSA PRIVATE KEY" => (ImportedKey::Private(parse_pkcs1_private(&der)?), "PKCS#1 RSA PRIVATE KEY"),
        "PRIVATE KEY" => (ImportedKey::Private(parse_pkcs8(&der)?), "PKCS#8 PRIVATE KEY"),
        other => return Err(RsaError::Pem(format!("nhãn \"{other}\" không phải khoá RSA được hỗ trợ."))),
    };
    Ok(Imported { key, format })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn textbook() -> PrivateKey {
        PrivateKey::from_primes(BigUint::from(61u32), BigUint::from(53u32), BigUint::from(17u32)).unwrap()
    }

    #[test]
    fn integer_and_length_encoding() {
        assert_eq!(der_integer(&BigUint::from(0x7fu32)), vec![0x02, 0x01, 0x7f]);
        assert_eq!(der_integer(&BigUint::from(0x80u32)), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(der_integer(&BigUint::from(0u32)), vec![0x02, 0x01, 0x00]);
        let long = tlv(0x04, &[0u8; 300]);
        assert_eq!(&long[..4], &[0x04, 0x82, 0x01, 0x2c]);
        let mid = tlv(0x04, &[0u8; 200]);
        assert_eq!(&mid[..3], &[0x04, 0x81, 200]);
    }

    #[test]
    fn pkcs1_public_known_bytes() {
        // SEQUENCE { INTEGER 3233, INTEGER 17 }
        let der = encode_pkcs1_public(&textbook().public());
        assert_eq!(der, vec![0x30, 0x07, 0x02, 0x02, 0x0c, 0xa1, 0x02, 0x01, 0x11]);
    }

    #[test]
    fn roundtrip_all_formats() {
        let key = textbook();
        let pk = key.public();
        assert_eq!(parse_pkcs1_public(&encode_pkcs1_public(&pk)).unwrap(), pk);
        assert_eq!(parse_spki(&encode_spki(&pk)).unwrap(), pk);
        assert_eq!(parse_pkcs1_private(&encode_pkcs1_private(&key)).unwrap(), key);
        assert_eq!(parse_pkcs8(&encode_pkcs8(&key)).unwrap(), key);
        for enc in [KeyEncoding::Pkcs1, KeyEncoding::Pkcs8] {
            assert_eq!(parse_pem(&public_pem(&pk, enc)).unwrap().key, ImportedKey::Public(pk.clone()));
            assert_eq!(parse_pem(&private_pem(&key, enc)).unwrap().key, ImportedKey::Private(key.clone()));
        }
    }

    #[test]
    fn pem_lines_are_64_chars() {
        let key = textbook();
        let pem = private_pem(&key, KeyEncoding::Pkcs8);
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(pem.ends_with("-----END PRIVATE KEY-----\n"));
        assert!(pem.lines().all(|l| l.len() <= 64 || l.starts_with("-----")));
    }

    #[test]
    fn rejects_bad_input() {
        let key = textbook();
        assert!(matches!(parse_pem("xin chào"), Err(RsaError::Pem(_))));
        assert!(matches!(parse_pem("-----BEGIN PUBLIC KEY-----\nAAAA\n"), Err(RsaError::Pem(_))));
        assert!(matches!(parse_pem("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----"), Err(RsaError::Pem(_))));
        assert!(matches!(
            parse_pem("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMAA=\n-----END ENCRYPTED PRIVATE KEY-----"),
            Err(RsaError::Pem(_))
        ));
        assert!(matches!(parse_pem("-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----"), Err(RsaError::Pem(_))));
        let mut der = encode_pkcs1_private(&key);
        der.push(0);
        assert!(matches!(parse_pkcs1_private(&der), Err(RsaError::Der(_))));
        let der = encode_pkcs1_private(&key);
        assert!(parse_pkcs1_private(&der[..der.len() - 1]).is_err());
        assert!(parse_spki(&encode_pkcs1_public(&key.public())).is_err());
        // Khoá không nhất quán: đổi d thành d + 1.
        let mut bad = key.clone();
        bad.d += 1u32;
        assert!(matches!(parse_pkcs1_private(&encode_pkcs1_private(&bad)), Err(RsaError::InvalidKey(_))));
        // Độ dài không ở dạng ngắn nhất.
        assert!(parse_pkcs1_public(&[0x30, 0x81, 0x07, 0x02, 0x02, 0x0c, 0xa1, 0x02, 0x01, 0x11]).is_err());
        // Số âm.
        assert!(parse_pkcs1_public(&[0x30, 0x06, 0x02, 0x01, 0x81, 0x02, 0x01, 0x11]).is_err());
    }
}
