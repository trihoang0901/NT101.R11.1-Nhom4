//! Chữ ký số RSASSA-PKCS1-v1_5 với SHA-256 (RFC 8017 mục 8.2 và 9.2).

use lab_common::sha256;

use crate::error::{Result, RsaError};
use crate::key::{PrivateKey, PublicKey};
use crate::math::{i2osp, os2ip};

/// Tiền tố DER của DigestInfo cho SHA-256 (RFC 8017 mục 9.2, ghi chú 1):
/// SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.2.1, NULL }, OCTET STRING (32 byte) }.
pub const DIGEST_INFO_SHA256: [u8; 19] =
    [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];

/// EMSA-PKCS1-v1_5: EM = 0x00 ‖ 0x01 ‖ PS (0xFF…, ít nhất 8 byte) ‖ 0x00 ‖ DigestInfo.
pub fn emsa_pkcs1v15_encode(hash: &[u8; 32], k: usize) -> Result<Vec<u8>> {
    let t_len = DIGEST_INFO_SHA256.len() + hash.len();
    if k < t_len + 11 {
        return Err(RsaError::KeyTooSmall { bits: k as u64 * 8, need_bits: (t_len as u64 + 11) * 8 });
    }
    let mut em = Vec::with_capacity(k);
    em.extend_from_slice(&[0x00, 0x01]);
    em.resize(k - t_len - 1, 0xff);
    em.push(0x00);
    em.extend_from_slice(&DIGEST_INFO_SHA256);
    em.extend_from_slice(hash);
    Ok(em)
}

/// Ký thông điệp: s = EM^d mod n (tính bằng CRT, đã kiểm tra chéo s^e = EM).
pub fn sign(key: &PrivateKey, msg: &[u8]) -> Result<Vec<u8>> {
    let k = key.size_bytes();
    let em = emsa_pkcs1v15_encode(&sha256::digest(msg), k)?;
    let s = key.decrypt_int(&os2ip(&em))?;
    i2osp(&s, k).ok_or(RsaError::CrossCheck)
}

/// Kết quả xác minh chi tiết, phục vụ giải thích trên giao diện.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub valid: bool,
    /// EM khôi phục từ chữ ký (s^e mod n).
    pub recovered: Vec<u8>,
    /// EM kỳ vọng dựng lại từ thông điệp.
    pub expected: Vec<u8>,
}

/// Xác minh chữ ký: tính lại EM từ thông điệp và so sánh với s^e mod n.
/// Trả lỗi nếu chữ ký sai độ dài hoặc không nhỏ hơn n.
pub fn verify(key: &PublicKey, msg: &[u8], signature: &[u8]) -> Result<Verification> {
    let k = key.size_bytes();
    if signature.len() != k {
        return Err(RsaError::InvalidParameter(format!(
            "Chữ ký phải dài đúng {k} byte (bằng độ dài modulo), đang có {} byte.",
            signature.len()
        )));
    }
    let s = os2ip(signature);
    if s >= key.n {
        return Err(RsaError::InvalidParameter("Giá trị số của chữ ký không nhỏ hơn n.".into()));
    }
    let recovered = i2osp(&s.modpow(&key.e, &key.n), k).ok_or(RsaError::CrossCheck)?;
    let expected = emsa_pkcs1v15_encode(&sha256::digest(msg), k)?;
    let valid = lab_common::bytes::ct_eq(&recovered, &expected);
    Ok(Verification { valid, recovered, expected })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::generate;
    use crate::prime::GenProgress;
    use num_bigint::BigUint;

    #[test]
    fn digest_info_prefix_and_layout() {
        let h = sha256::digest(b"abc");
        let em = emsa_pkcs1v15_encode(&h, 128).unwrap();
        assert_eq!(em.len(), 128);
        assert_eq!(&em[..2], &[0, 1]);
        assert!(em[2..128 - 52].iter().all(|&b| b == 0xff));
        assert_eq!(em[128 - 52], 0);
        assert_eq!(&em[128 - 51..128 - 32], &DIGEST_INFO_SHA256);
        assert_eq!(&em[128 - 32..], &h);
        assert!(emsa_pkcs1v15_encode(&h, 61).is_err());
        assert!(emsa_pkcs1v15_encode(&h, 62).is_ok());
    }

    #[test]
    fn sign_and_verify() {
        let key = generate(1024, &BigUint::from(65537u32), &GenProgress::default()).unwrap();
        let pk = key.public();
        let sig = sign(&key, b"NT101").unwrap();
        assert_eq!(sig.len(), 128);
        assert!(verify(&pk, b"NT101", &sig).unwrap().valid);
        assert!(!verify(&pk, b"NT102", &sig).unwrap().valid);
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(!verify(&pk, b"NT101", &bad).unwrap().valid);
        assert!(verify(&pk, b"NT101", &sig[1..]).is_err());
        // Chữ ký PKCS#1 v1.5 là tất định.
        assert_eq!(sign(&key, b"NT101").unwrap(), sig);
    }
}
