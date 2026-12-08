//! Lược đồ mã hoá RSA theo RFC 8017: RSAES-OAEP (SHA-256, MGF1-SHA256),
//! RSAES-PKCS1-v1_5 (khối kiểu 02) và RSA thuần (sách giáo khoa, không an toàn).
//! Thông điệp dài được chia thành nhiều khối, mỗi khối bản mã dài đúng k byte.

use lab_common::sha256;

use crate::error::{Result, RsaError};
use crate::key::{PrivateKey, PublicKey};
use crate::math::{i2osp, os2ip};

/// Độ dài đầu ra của SHA-256.
pub const HLEN: usize = 32;

/// Kiểu đệm khi mã hoá.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Padding {
    Oaep,
    Pkcs1v15,
    Raw,
}

impl Padding {
    pub fn label(self) -> &'static str {
        match self {
            Padding::Oaep => "OAEP-SHA256",
            Padding::Pkcs1v15 => "PKCS#1 v1.5",
            Padding::Raw => "RSA thuần",
        }
    }

    /// Số byte đệm tối thiểu mỗi khối.
    pub fn overhead(self) -> usize {
        match self {
            Padding::Oaep => 2 * HLEN + 2,
            Padding::Pkcs1v15 => 11,
            Padding::Raw => 1,
        }
    }
}

/// Số byte thông điệp tối đa trong một khối với modulo dài `k` byte.
pub fn max_message_len(k: usize, padding: Padding) -> Result<usize> {
    let need = padding.overhead() + usize::from(padding != Padding::Raw);
    if k < need {
        return Err(RsaError::KeyTooSmall { bits: k as u64 * 8, need_bits: need as u64 * 8 });
    }
    Ok(k - padding.overhead())
}

/// MGF1 với SHA-256 (RFC 8017 phụ lục B.2.1).
pub fn mgf1(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + HLEN);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut h = sha256::Sha256::new();
        h.update(seed);
        h.update(&counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(len);
    out
}

fn xor_in_place(dst: &mut [u8], mask: &[u8]) {
    for (d, m) in dst.iter_mut().zip(mask) {
        *d ^= m;
    }
}

/// EME-OAEP mã hoá với seed cho trước (dùng trực tiếp trong kiểm thử).
pub fn oaep_encode_with_seed(msg: &[u8], label: &[u8], k: usize, seed: &[u8; HLEN]) -> Result<Vec<u8>> {
    let max = max_message_len(k, Padding::Oaep)?;
    if msg.len() > max {
        return Err(RsaError::MessageTooLong { len: msg.len(), max });
    }
    // DB = lHash ‖ PS (toàn 0x00) ‖ 0x01 ‖ M, dài k − hLen − 1 byte.
    let db_len = k - HLEN - 1;
    let mut db = Vec::with_capacity(db_len);
    db.extend_from_slice(&sha256::digest(label));
    db.resize(db_len - msg.len() - 1, 0);
    db.push(0x01);
    db.extend_from_slice(msg);
    xor_in_place(&mut db, &mgf1(seed, db_len));
    let mut masked_seed = *seed;
    xor_in_place(&mut masked_seed, &mgf1(&db, HLEN));
    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.extend_from_slice(&masked_seed);
    em.extend_from_slice(&db);
    Ok(em)
}

/// EME-OAEP mã hoá với seed ngẫu nhiên 32 byte.
pub fn oaep_encode(msg: &[u8], label: &[u8], k: usize) -> Result<Vec<u8>> {
    let mut seed = [0u8; HLEN];
    lab_common::rng::fill(&mut seed);
    oaep_encode_with_seed(msg, label, k, &seed)
}

/// EME-OAEP giải mã. Mọi lỗi cấu trúc đều trả cùng một lỗi chung và việc duyệt
/// không dừng sớm, để không tạo oracle phân biệt các trường hợp (tấn công Manger).
pub fn oaep_decode(em: &[u8], label: &[u8], k: usize) -> Result<Vec<u8>> {
    if k < 2 * HLEN + 2 || em.len() != k {
        return Err(RsaError::Decryption);
    }
    let (y, rest) = (em[0], &em[1..]);
    let (masked_seed, masked_db) = rest.split_at(HLEN);
    let mut seed = masked_seed.to_vec();
    xor_in_place(&mut seed, &mgf1(masked_db, HLEN));
    let mut db = masked_db.to_vec();
    let db_mask = mgf1(&seed, db.len());
    xor_in_place(&mut db, &db_mask);
    let l_hash = sha256::digest(label);
    let mut bad = y;
    for (a, b) in db[..HLEN].iter().zip(&l_hash) {
        bad |= a ^ b;
    }
    // Tìm byte 0x01 đầu tiên sau chuỗi 0x00; ghi nhận lỗi nếu gặp byte khác trước đó.
    let mut found: u8 = 0;
    let mut index = 0usize;
    for (i, &byte) in db[HLEN..].iter().enumerate() {
        let is_one = u8::from(byte == 1);
        let is_zero = u8::from(byte == 0);
        let first = is_one & (found ^ 1);
        index |= i * usize::from(first);
        bad |= (found ^ 1) & (is_zero ^ 1) & (is_one ^ 1);
        found |= is_one;
    }
    if bad != 0 || found == 0 {
        return Err(RsaError::Decryption);
    }
    Ok(db[HLEN + index + 1..].to_vec())
}

/// EME-PKCS1-v1_5 mã hoá: EM = 0x00 ‖ 0x02 ‖ PS ‖ 0x00 ‖ M, PS gồm ít nhất 8 byte ngẫu nhiên khác 0.
pub fn pkcs1v15_encode(msg: &[u8], k: usize) -> Result<Vec<u8>> {
    let max = max_message_len(k, Padding::Pkcs1v15)?;
    if msg.len() > max {
        return Err(RsaError::MessageTooLong { len: msg.len(), max });
    }
    let ps_len = k - msg.len() - 3;
    let mut em = Vec::with_capacity(k);
    em.extend_from_slice(&[0x00, 0x02]);
    while em.len() < 2 + ps_len {
        let need = 2 + ps_len - em.len();
        em.extend(lab_common::rng::bytes(need + 8).into_iter().filter(|&b| b != 0).take(need));
    }
    em.push(0x00);
    em.extend_from_slice(msg);
    Ok(em)
}

/// EME-PKCS1-v1_5 giải mã, duyệt hết khối và chỉ trả một lỗi chung (chống Bleichenbacher).
pub fn pkcs1v15_decode(em: &[u8]) -> Result<Vec<u8>> {
    if em.len() < 11 {
        return Err(RsaError::Decryption);
    }
    let mut bad = em[0] | (em[1] ^ 0x02);
    let mut found: u8 = 0;
    let mut sep = 0usize;
    for (i, &byte) in em.iter().enumerate().skip(2) {
        let is_zero = u8::from(byte == 0);
        let first = is_zero & (found ^ 1);
        sep |= i * usize::from(first);
        found |= is_zero;
    }
    // PS phải dài ít nhất 8 byte, nên dấu phân cách nằm ở vị trí ≥ 10.
    bad |= u8::from(sep < 10);
    if bad != 0 || found == 0 {
        return Err(RsaError::Decryption);
    }
    Ok(em[sep + 1..].to_vec())
}

/// Mã hoá một khối thông điệp thành đúng k byte bản mã.
pub fn encrypt_block(key: &PublicKey, msg: &[u8], padding: Padding, label: &[u8]) -> Result<Vec<u8>> {
    let k = key.size_bytes();
    let em = match padding {
        Padding::Oaep => oaep_encode(msg, label, k)?,
        Padding::Pkcs1v15 => pkcs1v15_encode(msg, k)?,
        Padding::Raw => {
            let max = max_message_len(k, Padding::Raw)?;
            if msg.len() > max {
                return Err(RsaError::MessageTooLong { len: msg.len(), max });
            }
            msg.to_vec()
        }
    };
    let c = key.encrypt_int(&os2ip(&em))?;
    i2osp(&c, k).ok_or(RsaError::Decryption)
}

/// Giải mã một khối k byte. Với RSA thuần, `raw_len` là độ dài cố định của khối
/// rõ (các khối không phải khối cuối), `None` nghĩa là bỏ các byte 0 ở đầu.
pub fn decrypt_block(key: &PrivateKey, block: &[u8], padding: Padding, label: &[u8], raw_len: Option<usize>) -> Result<Vec<u8>> {
    let k = key.size_bytes();
    if block.len() != k {
        return Err(RsaError::InvalidCiphertext(format!("mỗi khối phải dài đúng {k} byte.")));
    }
    let m = key.decrypt_int(&os2ip(block))?;
    match padding {
        Padding::Oaep => oaep_decode(&i2osp(&m, k).ok_or(RsaError::Decryption)?, label, k),
        Padding::Pkcs1v15 => pkcs1v15_decode(&i2osp(&m, k).ok_or(RsaError::Decryption)?),
        Padding::Raw => match raw_len {
            Some(len) => i2osp(&m, len).ok_or(RsaError::Decryption),
            None => Ok(if m.bits() == 0 { Vec::new() } else { m.to_bytes_be() }),
        },
    }
}

/// Kết quả mã hoá nhiều khối.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encrypted {
    pub ciphertext: Vec<u8>,
    pub blocks: usize,
}

/// Mã hoá thông điệp bất kỳ độ dài: chia thành các khối tối đa `max_message_len` byte.
pub fn encrypt(key: &PublicKey, msg: &[u8], padding: Padding, label: &[u8]) -> Result<Encrypted> {
    let max = max_message_len(key.size_bytes(), padding)?;
    let chunks: Vec<&[u8]> = if msg.is_empty() { vec![msg] } else { msg.chunks(max).collect() };
    let mut ciphertext = Vec::with_capacity(chunks.len() * key.size_bytes());
    for chunk in &chunks {
        ciphertext.extend(encrypt_block(key, chunk, padding, label)?);
    }
    Ok(Encrypted { ciphertext, blocks: chunks.len() })
}

/// Giải mã bản mã gồm một hoặc nhiều khối k byte nối liền.
pub fn decrypt(key: &PrivateKey, ciphertext: &[u8], padding: Padding, label: &[u8]) -> Result<Vec<u8>> {
    let k = key.size_bytes();
    if ciphertext.is_empty() || ciphertext.len() % k != 0 {
        return Err(RsaError::InvalidCiphertext(format!(
            "độ dài {} byte không phải bội số dương của kích thước khối k = {k} byte.",
            ciphertext.len()
        )));
    }
    let blocks: Vec<&[u8]> = ciphertext.chunks(k).collect();
    let mut out = Vec::new();
    for (i, block) in blocks.iter().enumerate() {
        let raw_len = (i + 1 < blocks.len()).then_some(k - 1);
        out.extend(decrypt_block(key, block, padding, label, raw_len)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::PrivateKey;
    use num_bigint::BigUint;

    fn small_key() -> PrivateKey {
        let progress = crate::prime::GenProgress::default();
        crate::key::generate(1024, &BigUint::from(65537u32), &progress).unwrap()
    }

    #[test]
    fn max_lengths() {
        assert_eq!(max_message_len(128, Padding::Oaep).unwrap(), 62);
        assert_eq!(max_message_len(256, Padding::Oaep).unwrap(), 190);
        assert_eq!(max_message_len(256, Padding::Pkcs1v15).unwrap(), 245);
        assert_eq!(max_message_len(256, Padding::Raw).unwrap(), 255);
        assert!(matches!(max_message_len(64, Padding::Oaep), Err(RsaError::KeyTooSmall { .. })));
    }

    #[test]
    fn mgf1_matches_definition() {
        let seed = b"seed";
        let out = mgf1(seed, 70);
        let mut expect = Vec::new();
        for c in 0u32..3 {
            let mut v = seed.to_vec();
            v.extend_from_slice(&c.to_be_bytes());
            expect.extend_from_slice(&sha256::digest(&v));
        }
        assert_eq!(out, expect[..70]);
    }

    #[test]
    fn oaep_roundtrip_and_tamper() {
        let seed = [7u8; HLEN];
        let em = oaep_encode_with_seed(b"xin chao", b"", 128, &seed).unwrap();
        assert_eq!(em.len(), 128);
        assert_eq!(em[0], 0);
        assert_eq!(oaep_decode(&em, b"", 128).unwrap(), b"xin chao");
        assert_eq!(oaep_decode(&em, b"nhan khac", 128), Err(RsaError::Decryption));
        let mut bad = em.clone();
        bad[100] ^= 1;
        assert_eq!(oaep_decode(&bad, b"", 128), Err(RsaError::Decryption));
        let max = oaep_encode_with_seed(&[0xab; 62], b"", 128, &seed).unwrap();
        assert_eq!(oaep_decode(&max, b"", 128).unwrap(), vec![0xab; 62]);
        assert!(matches!(oaep_encode_with_seed(&[0; 63], b"", 128, &seed), Err(RsaError::MessageTooLong { len: 63, max: 62 })));
        assert_eq!(oaep_decode(&oaep_encode_with_seed(b"", b"", 128, &seed).unwrap(), b"", 128).unwrap(), b"");
    }

    #[test]
    fn pkcs1v15_structure() {
        let em = pkcs1v15_encode(b"abc", 64).unwrap();
        assert_eq!(&em[..2], &[0, 2]);
        assert!(em[2..60].iter().all(|&b| b != 0));
        assert_eq!(em[60], 0);
        assert_eq!(pkcs1v15_decode(&em).unwrap(), b"abc");
        let mut short_ps = vec![0u8, 2, 1, 1, 1, 1, 1, 1, 1, 0];
        short_ps.extend_from_slice(b"xyz");
        assert_eq!(pkcs1v15_decode(&short_ps), Err(RsaError::Decryption));
        let mut wrong_type = em.clone();
        wrong_type[1] = 1;
        assert_eq!(pkcs1v15_decode(&wrong_type), Err(RsaError::Decryption));
    }

    #[test]
    fn multi_block_roundtrip_all_paddings() {
        let key = small_key();
        let pk = key.public();
        let msg: Vec<u8> = (0..400u32).map(|i| (i * 37 % 256) as u8).collect();
        for padding in [Padding::Oaep, Padding::Pkcs1v15, Padding::Raw] {
            let enc = encrypt(&pk, &msg, padding, b"").unwrap();
            let max = max_message_len(128, padding).unwrap();
            assert_eq!(enc.blocks, msg.len().div_ceil(max));
            assert_eq!(enc.ciphertext.len(), enc.blocks * 128);
            assert_eq!(decrypt(&key, &enc.ciphertext, padding, b"").unwrap(), msg, "{padding:?}");
        }
        let empty = encrypt(&pk, b"", Padding::Oaep, b"").unwrap();
        assert_eq!(empty.blocks, 1);
        assert_eq!(decrypt(&key, &empty.ciphertext, Padding::Oaep, b"").unwrap(), b"");
    }

    #[test]
    fn raw_is_deterministic_oaep_is_not() {
        let key = small_key();
        let pk = key.public();
        assert_eq!(encrypt(&pk, b"A", Padding::Raw, b"").unwrap(), encrypt(&pk, b"A", Padding::Raw, b"").unwrap());
        assert_ne!(encrypt(&pk, b"A", Padding::Oaep, b"").unwrap(), encrypt(&pk, b"A", Padding::Oaep, b"").unwrap());
        // RSA thuần: c = m^e mod n với m = 0x41.
        let c = encrypt(&pk, b"A", Padding::Raw, b"").unwrap().ciphertext;
        assert_eq!(os2ip(&c), BigUint::from(0x41u32).modpow(&pk.e, &pk.n));
    }

    #[test]
    fn decrypt_errors() {
        let key = small_key();
        let pk = key.public();
        assert!(matches!(decrypt(&key, &[1, 2, 3], Padding::Oaep, b""), Err(RsaError::InvalidCiphertext(_))));
        assert!(matches!(decrypt(&key, &[], Padding::Oaep, b""), Err(RsaError::InvalidCiphertext(_))));
        assert!(matches!(decrypt(&key, &[0xff; 128], Padding::Oaep, b""), Err(RsaError::InvalidCiphertext(_))));
        let mut c = encrypt(&pk, b"hello", Padding::Oaep, b"").unwrap().ciphertext;
        c[5] ^= 0x40;
        assert_eq!(decrypt(&key, &c, Padding::Oaep, b""), Err(RsaError::Decryption));
        let c = encrypt(&pk, b"hello", Padding::Pkcs1v15, b"").unwrap().ciphertext;
        assert_eq!(decrypt(&key, &c, Padding::Oaep, b""), Err(RsaError::Decryption));
        let other = small_key();
        assert!(decrypt(&other, &c, Padding::Pkcs1v15, b"").is_err());
    }
}
