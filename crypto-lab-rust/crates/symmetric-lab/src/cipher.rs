//! Lớp chung cho các mã khối: chọn thuật toán, chế độ và báo lỗi bằng tiếng Việt.

use crate::aes::Aes;
use crate::des::{Des, TripleDes};
use std::fmt;

/// Thuật toán mã khối được hỗ trợ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    Des,
    TripleDes,
    Aes128,
    Aes192,
    Aes256,
}

impl Algorithm {
    pub const ALL: [Algorithm; 5] = [Algorithm::Des, Algorithm::TripleDes, Algorithm::Aes128, Algorithm::Aes192, Algorithm::Aes256];

    pub fn label(self) -> &'static str {
        match self {
            Algorithm::Des => "DES",
            Algorithm::TripleDes => "3DES",
            Algorithm::Aes128 => "AES-128",
            Algorithm::Aes192 => "AES-192",
            Algorithm::Aes256 => "AES-256",
        }
    }

    /// Kích thước khối tính bằng byte.
    pub fn block_size(self) -> usize {
        match self {
            Algorithm::Des | Algorithm::TripleDes => 8,
            _ => 16,
        }
    }

    /// Độ dài khoá mặc định (khi sinh ngẫu nhiên hoặc dẫn xuất từ mật khẩu).
    pub fn key_len(self) -> usize {
        match self {
            Algorithm::Des => 8,
            Algorithm::TripleDes => 24,
            Algorithm::Aes128 => 16,
            Algorithm::Aes192 => 24,
            Algorithm::Aes256 => 32,
        }
    }

    /// Mô tả các độ dài khoá hợp lệ.
    pub fn key_len_text(self) -> &'static str {
        match self {
            Algorithm::Des => "8 byte (16 ký tự hex)",
            Algorithm::TripleDes => "16 hoặc 24 byte (32 hoặc 48 ký tự hex)",
            Algorithm::Aes128 => "16 byte (32 ký tự hex)",
            Algorithm::Aes192 => "24 byte (48 ký tự hex)",
            Algorithm::Aes256 => "32 byte (64 ký tự hex)",
        }
    }

    pub fn id(self) -> u8 {
        match self {
            Algorithm::Des => 1,
            Algorithm::TripleDes => 2,
            Algorithm::Aes128 => 3,
            Algorithm::Aes192 => 4,
            Algorithm::Aes256 => 5,
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.id() == id)
    }
}

/// Chế độ hoạt động (NIST SP 800-38A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    Ecb,
    Cbc,
    Ctr,
}

impl Mode {
    pub const ALL: [Mode; 3] = [Mode::Ecb, Mode::Cbc, Mode::Ctr];

    pub fn label(self) -> &'static str {
        match self {
            Mode::Ecb => "ECB",
            Mode::Cbc => "CBC",
            Mode::Ctr => "CTR",
        }
    }

    /// ECB và CBC cần đệm PKCS#7; CTR là mã dòng nên không đệm.
    pub fn padded(self) -> bool {
        !matches!(self, Mode::Ctr)
    }

    /// ECB không dùng IV.
    pub fn needs_iv(self) -> bool {
        !matches!(self, Mode::Ecb)
    }

    /// Tên gọi của IV trong chế độ này.
    pub fn iv_name(self) -> &'static str {
        match self {
            Mode::Ctr => "Bộ đếm ban đầu (nonce ‖ counter)",
            _ => "IV",
        }
    }

    pub fn id(self) -> u8 {
        match self {
            Mode::Ecb => 1,
            Mode::Cbc => 2,
            Mode::Ctr => 3,
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.id() == id)
    }
}

/// Lỗi của các thao tác mã hoá; `Display` cho thông điệp tiếng Việt hiển thị thẳng cho người dùng.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    KeyLength { algorithm: Algorithm, got: usize },
    IvLength { expected: usize, got: usize },
    /// Bản mã ECB/CBC phải là bội của kích thước khối và không rỗng.
    CiphertextLength { block: usize, got: usize },
    BadPadding,
    BadPackage(String),
    Io(String),
    Cancelled,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::KeyLength { algorithm, got } => {
                write!(f, "Khoá {} phải dài {}, nhưng đang có {} byte.", algorithm.label(), algorithm.key_len_text(), got)
            }
            CryptoError::IvLength { expected, got } => {
                write!(f, "IV hoặc bộ đếm phải dài đúng {expected} byte (bằng một khối), nhưng đang có {got} byte.")
            }
            CryptoError::CiphertextLength { block, got } => write!(
                f,
                "Bản mã ECB hoặc CBC phải có độ dài là bội số dương của {block} byte, nhưng đang có {got} byte. Có thể đã chọn sai thuật toán hoặc chế độ."
            ),
            CryptoError::BadPadding => f.write_str(
                "Giải mã thất bại: đệm PKCS#7 không hợp lệ. Có thể khoá, mật khẩu, thuật toán hoặc chế độ không đúng, hoặc bản mã đã bị sửa đổi.",
            ),
            CryptoError::BadPackage(m) => write!(f, "Gói NT101 không hợp lệ: {m}"),
            CryptoError::Io(m) => write!(f, "Lỗi đọc hoặc ghi tệp: {m}"),
            CryptoError::Cancelled => f.write_str("Đã huỷ thao tác theo yêu cầu."),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<std::io::Error> for CryptoError {
    fn from(e: std::io::Error) -> Self {
        CryptoError::Io(e.to_string())
    }
}

/// Một mã khối đã nạp khoá.
#[derive(Clone)]
pub enum Cipher {
    Des(Des),
    TripleDes(Box<TripleDes>),
    Aes(Aes),
}

impl Cipher {
    /// Nạp khoá cho thuật toán; kiểm tra độ dài khoá.
    pub fn new(algorithm: Algorithm, key: &[u8]) -> Result<Self, CryptoError> {
        let err = CryptoError::KeyLength { algorithm, got: key.len() };
        match algorithm {
            Algorithm::Des => {
                let k: [u8; 8] = key.try_into().map_err(|_| err)?;
                Ok(Cipher::Des(Des::new(&k)))
            }
            Algorithm::TripleDes => TripleDes::new(key).map(|t| Cipher::TripleDes(Box::new(t))).ok_or(err),
            Algorithm::Aes128 | Algorithm::Aes192 | Algorithm::Aes256 if key.len() == algorithm.key_len() => {
                Aes::new(key).map(Cipher::Aes).ok_or(err)
            }
            _ => Err(err),
        }
    }

    pub fn block_size(&self) -> usize {
        match self {
            Cipher::Aes(_) => 16,
            _ => 8,
        }
    }

    /// Mã hoá tại chỗ một khối (`block.len()` bằng kích thước khối).
    pub fn encrypt_block(&self, block: &mut [u8]) {
        match self {
            Cipher::Des(c) => c.encrypt_block(block),
            Cipher::TripleDes(c) => c.encrypt_block(block),
            Cipher::Aes(c) => c.encrypt_block(block),
        }
    }

    pub fn decrypt_block(&self, block: &mut [u8]) {
        match self {
            Cipher::Des(c) => c.decrypt_block(block),
            Cipher::TripleDes(c) => c.decrypt_block(block),
            Cipher::Aes(c) => c.decrypt_block(block),
        }
    }
}
