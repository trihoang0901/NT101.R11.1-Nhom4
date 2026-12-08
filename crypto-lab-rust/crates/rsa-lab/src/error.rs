//! Lỗi của phần thuật toán RSA; thông điệp tiếng Việt hiển thị thẳng cho người dùng.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RsaError {
    /// Tham số đầu vào không hợp lệ (độ dài khoá, số mũ, số nhỏ trong chế độ học...).
    InvalidParameter(String),
    /// Thông điệp dài hơn dung lượng của một khối.
    MessageTooLong { len: usize, max: usize },
    /// Khoá quá ngắn cho kiểu đệm đã chọn.
    KeyTooSmall { bits: u64, need_bits: u64 },
    /// Bản mã sai độ dài hoặc không nhỏ hơn n.
    InvalidCiphertext(String),
    /// Giải mã thất bại; cố ý không nói rõ lý do để tránh tấn công oracle đệm.
    Decryption,
    /// Kết quả CRT không khớp khi kiểm tra chéo bằng m^e mod n.
    CrossCheck,
    /// Khoá không nhất quán hoặc thiếu phần bí mật.
    InvalidKey(String),
    /// Lỗi cấu trúc ASN.1 DER.
    Der(String),
    /// Lỗi định dạng PEM.
    Pem(String),
    /// Người dùng đã huỷ tác vụ.
    Cancelled,
}

impl fmt::Display for RsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RsaError::InvalidParameter(m) => write!(f, "{m}"),
            RsaError::MessageTooLong { len, max } => {
                write!(f, "Thông điệp dài {len} byte, vượt quá dung lượng tối đa {max} byte của một khối.")
            }
            RsaError::KeyTooSmall { bits, need_bits } => {
                write!(f, "Khoá {bits} bit quá ngắn cho kiểu đệm này; cần modulo ít nhất {need_bits} bit.")
            }
            RsaError::InvalidCiphertext(m) => write!(f, "Bản mã không hợp lệ: {m}"),
            RsaError::Decryption => write!(
                f,
                "Giải mã thất bại: bản mã bị sửa, dùng sai khoá hoặc sai kiểu đệm (lý do cụ thể được giấu để tránh tấn công oracle đệm)."
            ),
            RsaError::CrossCheck => write!(f, "Kiểm tra chéo thất bại: kết quả CRT không khớp với phép luỹ thừa công khai."),
            RsaError::InvalidKey(m) => write!(f, "Khoá không hợp lệ: {m}"),
            RsaError::Der(m) => write!(f, "Cấu trúc ASN.1 DER không hợp lệ: {m}"),
            RsaError::Pem(m) => write!(f, "PEM không hợp lệ: {m}"),
            RsaError::Cancelled => write!(f, "Đã huỷ tác vụ."),
        }
    }
}

impl std::error::Error for RsaError {}

pub type Result<T> = std::result::Result<T, RsaError>;
