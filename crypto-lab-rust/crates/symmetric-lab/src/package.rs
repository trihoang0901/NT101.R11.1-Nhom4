//! Định dạng gói NT101 tự định nghĩa: phần đầu mô tả thuật toán, chế độ, cách dẫn xuất khoá,
//! salt và IV, theo sau là bản mã. Nhờ vậy khi giải mã chỉ cần mật khẩu (hoặc khoá hex).
//!
//! Bố cục (số nguyên big-endian):
//!
//! ```text
//! "NT101" (5) | phiên bản = 1 (1) | thuật toán (1) | chế độ (1) | KDF (1)
//! | số vòng PBKDF2 (4) | độ dài salt (1) | salt | độ dài IV (1) | IV | bản mã
//! ```
//!
//! KDF = 0: khoá hex nhập trực tiếp (số vòng 0, không có salt); KDF = 1: PBKDF2-HMAC-SHA256.
//! Gói **không có xác thực** (không có MAC): kẻ tấn công có thể sửa bản mã mà không bị phát
//! hiện. Ngoài đời hãy dùng mã hoá có xác thực (AEAD) như AES-GCM hoặc ChaCha20-Poly1305.

use crate::cipher::{Algorithm, Cipher, CryptoError, Mode};
use crate::modes;
use std::io::Read;

pub const MAGIC: &[u8; 5] = b"NT101";
pub const VERSION: u8 = 1;
pub const SALT_LEN: usize = 16;
pub const DEFAULT_ITERATIONS: u32 = 100_000;
/// Giới hạn trên để một gói giả mạo không thể bắt máy chạy PBKDF2 hàng giờ.
pub const MAX_ITERATIONS: u32 = 10_000_000;

/// Cách có được khoá.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kdf {
    /// Khoá hex nhập trực tiếp.
    RawKey,
    /// PBKDF2-HMAC-SHA256 với salt ngẫu nhiên.
    Pbkdf2 { iterations: u32, salt: Vec<u8> },
}

/// Phần đầu của gói.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub algorithm: Algorithm,
    pub mode: Mode,
    pub kdf: Kdf,
    /// IV (CBC) hoặc bộ đếm ban đầu (CTR); rỗng với ECB.
    pub iv: Vec<u8>,
}

/// Bí mật người dùng cung cấp khi giải mã.
#[derive(Debug, Clone, Copy)]
pub enum Secret<'a> {
    Password(&'a str),
    Key(&'a [u8]),
}

fn bad(m: &str) -> CryptoError {
    CryptoError::BadPackage(m.to_string())
}

/// Dẫn xuất khoá đủ độ dài cho thuật toán từ mật khẩu.
pub fn derive_key(password: &str, salt: &[u8], iterations: u32, algorithm: Algorithm) -> Vec<u8> {
    lab_common::sha256::pbkdf2(password.as_bytes(), salt, iterations, algorithm.key_len())
}

/// Dữ liệu có bắt đầu bằng chữ ký "NT101" hay không.
pub fn is_package(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

impl Header {
    /// Tạo phần đầu mới với salt (nếu dùng mật khẩu) và IV ngẫu nhiên khi `iv` là `None`.
    pub fn new(algorithm: Algorithm, mode: Mode, iterations: Option<u32>, iv: Option<Vec<u8>>) -> Self {
        let kdf = match iterations {
            Some(iterations) => Kdf::Pbkdf2 { iterations, salt: lab_common::rng::bytes(SALT_LEN) },
            None => Kdf::RawKey,
        };
        let iv = if mode.needs_iv() { iv.unwrap_or_else(|| lab_common::rng::bytes(algorithm.block_size())) } else { Vec::new() };
        Self { algorithm, mode, kdf, iv }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend([VERSION, self.algorithm.id(), self.mode.id()]);
        match &self.kdf {
            Kdf::RawKey => out.extend([0u8, 0, 0, 0, 0, 0]),
            Kdf::Pbkdf2 { iterations, salt } => {
                out.push(1);
                out.extend(iterations.to_be_bytes());
                out.push(salt.len() as u8);
                out.extend(salt);
            }
        }
        out.push(self.iv.len() as u8);
        out.extend(&self.iv);
        out
    }

    /// Đọc và kiểm tra phần đầu từ một nguồn byte.
    pub fn read_from(r: &mut impl Read) -> Result<Self, CryptoError> {
        let short = || bad("dữ liệu quá ngắn, thiếu phần đầu.");
        let mut fixed = [0u8; 13];
        r.read_exact(&mut fixed).map_err(|_| short())?;
        if &fixed[..5] != MAGIC {
            return Err(bad("không có chữ ký \"NT101\" ở đầu dữ liệu."));
        }
        if fixed[5] != VERSION {
            return Err(bad(&format!("phiên bản {} chưa được hỗ trợ.", fixed[5])));
        }
        let algorithm = Algorithm::from_id(fixed[6]).ok_or_else(|| bad(&format!("mã thuật toán {} không hợp lệ.", fixed[6])))?;
        let mode = Mode::from_id(fixed[7]).ok_or_else(|| bad(&format!("mã chế độ {} không hợp lệ.", fixed[7])))?;
        let iterations = u32::from_be_bytes([fixed[9], fixed[10], fixed[11], fixed[12]]);
        let read_field = |r: &mut dyn Read| -> Result<Vec<u8>, CryptoError> {
            let mut len = [0u8; 1];
            r.read_exact(&mut len).map_err(|_| short())?;
            let mut v = vec![0u8; len[0] as usize];
            r.read_exact(&mut v).map_err(|_| short())?;
            Ok(v)
        };
        let salt = read_field(r)?;
        let kdf = match fixed[8] {
            0 if iterations == 0 && salt.is_empty() => Kdf::RawKey,
            1 if (1..=MAX_ITERATIONS).contains(&iterations) && !salt.is_empty() => Kdf::Pbkdf2 { iterations, salt },
            1 => return Err(bad(&format!("số vòng PBKDF2 phải từ 1 đến {MAX_ITERATIONS} và phải có salt."))),
            k => return Err(bad(&format!("kiểu dẫn xuất khoá {k} không hợp lệ."))),
        };
        let iv = read_field(r)?;
        let expected = if mode.needs_iv() { algorithm.block_size() } else { 0 };
        if iv.len() != expected {
            return Err(bad(&format!("IV dài {} byte, trong khi {} {} cần {} byte.", iv.len(), algorithm.label(), mode.label(), expected)));
        }
        Ok(Self { algorithm, mode, kdf, iv })
    }

    /// Lấy khoá từ bí mật người dùng, kiểm tra bí mật có khớp kiểu của gói không.
    pub fn key_from(&self, secret: Secret) -> Result<Vec<u8>, CryptoError> {
        match (&self.kdf, secret) {
            (Kdf::Pbkdf2 { iterations, salt }, Secret::Password(pw)) => {
                if pw.is_empty() {
                    return Err(bad("gói này được mã hoá bằng mật khẩu; hãy nhập mật khẩu."));
                }
                Ok(derive_key(pw, salt, *iterations, self.algorithm))
            }
            (Kdf::RawKey, Secret::Key(k)) => Ok(k.to_vec()),
            (Kdf::Pbkdf2 { .. }, Secret::Key(_)) => Err(bad("gói này được mã hoá bằng mật khẩu; hãy chọn nguồn khoá là mật khẩu.")),
            (Kdf::RawKey, Secret::Password(_)) => Err(bad("gói này được mã hoá bằng khoá hex; hãy chọn nguồn khoá là khoá hex.")),
        }
    }

    /// Mô tả ngắn để hiển thị.
    pub fn summary(&self) -> String {
        let kdf = match &self.kdf {
            Kdf::RawKey => "khoá hex".to_string(),
            Kdf::Pbkdf2 { iterations, .. } => format!("PBKDF2-HMAC-SHA256, {iterations} vòng"),
        };
        format!("{} {}, {}", self.algorithm.label(), self.mode.label(), kdf)
    }
}

/// Tạo gói: phần đầu ‖ bản mã.
pub fn seal(header: &Header, key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = Cipher::new(header.algorithm, key)?;
    let mut out = header.to_bytes();
    out.extend(modes::encrypt(&cipher, header.mode, &header.iv, plaintext)?);
    Ok(out)
}

/// Mở gói: đọc phần đầu, lấy khoá, giải mã. Trả về phần đầu, khoá và bản rõ.
pub fn open(package: &[u8], secret: Secret) -> Result<(Header, Vec<u8>, Vec<u8>), CryptoError> {
    let mut reader = package;
    let header = Header::read_from(&mut reader)?;
    let key = header.key_from(secret)?;
    let cipher = Cipher::new(header.algorithm, &key)?;
    let plain = modes::decrypt(&cipher, header.mode, &header.iv, reader)?;
    Ok((header, key, plain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip_and_rejections() {
        for algorithm in Algorithm::ALL {
            for mode in Mode::ALL {
                for iterations in [None, Some(1000)] {
                    let h = Header::new(algorithm, mode, iterations, None);
                    let bytes = h.to_bytes();
                    assert_eq!(Header::read_from(&mut &bytes[..]).unwrap(), h);
                    for cut in 0..bytes.len() {
                        assert!(Header::read_from(&mut &bytes[..cut]).is_err());
                    }
                }
            }
        }
        let mut bytes = Header::new(Algorithm::Aes128, Mode::Cbc, Some(10), None).to_bytes();
        bytes[6] = 99;
        assert!(Header::read_from(&mut &bytes[..]).is_err());
    }

    #[test]
    fn seal_open_with_password_and_key() {
        let h = Header::new(Algorithm::Aes256, Mode::Ctr, Some(10), None);
        let Kdf::Pbkdf2 { salt, .. } = &h.kdf else { unreachable!() };
        let key = derive_key("mật khẩu", salt, 10, Algorithm::Aes256);
        let pkg = seal(&h, &key, b"xin chao NT101").unwrap();
        let (h2, _, p) = open(&pkg, Secret::Password("mật khẩu")).unwrap();
        assert_eq!((h2, p.as_slice()), (h, &b"xin chao NT101"[..]));
        assert!(open(&pkg, Secret::Key(&key)).is_err());

        let h = Header::new(Algorithm::TripleDes, Mode::Cbc, None, None);
        let key = [7u8; 24];
        let pkg = seal(&h, &key, b"abc").unwrap();
        assert_eq!(open(&pkg, Secret::Key(&key)).unwrap().2, b"abc");
        assert!(open(&pkg, Secret::Key(&[8u8; 24])).is_err() || open(&pkg, Secret::Key(&[8u8; 24])).unwrap().2 != b"abc");
    }
}
