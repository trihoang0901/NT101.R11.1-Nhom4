//! Chuyển đổi dữ liệu giữa văn bản UTF-8, hex và Base64.

use std::fmt;

/// Lỗi khi đọc dữ liệu đầu vào; thông điệp tiếng Việt hiển thị thẳng cho người dùng.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// Định dạng biểu diễn dữ liệu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    Text,
    Hex,
    Base64,
}

impl Format {
    pub fn label(self) -> &'static str {
        match self {
            Format::Text => "Văn bản",
            Format::Hex => "Hex",
            Format::Base64 => "Base64",
        }
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 15) as usize] as char);
    }
    out
}

/// Hex có dấu cách giữa các byte, dùng cho phần minh hoạ.
pub fn to_hex_spaced(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

/// Đọc chuỗi hex; chấp nhận khoảng trắng, dấu ':' '-' ',' và tiền tố 0x.
pub fn from_hex(s: &str) -> Result<Vec<u8>, ParseError> {
    let lowered = s.to_ascii_lowercase().replace("0x", "");
    let clean: String = lowered.chars().filter(|c| !c.is_whitespace() && !matches!(c, ':' | '-' | ',')).collect();
    if let Some(bad) = clean.chars().find(|c| !c.is_ascii_hexdigit()) {
        return Err(ParseError(format!("Chuỗi hex chứa ký tự không hợp lệ '{bad}' (chỉ cho phép 0-9, a-f).")));
    }
    if clean.len() % 2 != 0 {
        return Err(ParseError(format!("Chuỗi hex phải có số ký tự chẵn (đang có {}).", clean.len())));
    }
    Ok((0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).expect("đã kiểm tra là chữ số hex"))
        .collect())
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn to_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

/// Đọc Base64 chuẩn hoặc Base64 URL-safe; bỏ qua khoảng trắng.
pub fn from_base64(s: &str) -> Result<Vec<u8>, ParseError> {
    let clean: Vec<u8> = s
        .bytes()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            b'-' => b'+',
            b'_' => b'/',
            other => other,
        })
        .collect();
    let body_len = clean.iter().rposition(|&c| c != b'=').map_or(0, |p| p + 1);
    let pad = clean.len() - body_len;
    let err = || ParseError("Chuỗi Base64 không hợp lệ.".to_string());
    if pad > 2 || body_len % 4 == 1 || (pad > 0 && clean.len() % 4 != 0) {
        return Err(err());
    }
    let mut out = Vec::with_capacity(body_len * 3 / 4);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &c in &clean[..body_len] {
        let v = B64.iter().position(|&x| x == c).ok_or_else(err)? as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Ok(out)
}

pub fn parse(s: &str, format: Format) -> Result<Vec<u8>, ParseError> {
    match format {
        Format::Text => Ok(s.as_bytes().to_vec()),
        Format::Hex => from_hex(s),
        Format::Base64 => from_base64(s),
    }
}

/// Xuất theo định dạng; với `Text` trả lỗi nếu dữ liệu không phải UTF-8 hợp lệ.
pub fn format(bytes: &[u8], format: Format) -> Result<String, ParseError> {
    match format {
        Format::Text => String::from_utf8(bytes.to_vec())
            .map_err(|_| ParseError("Kết quả không phải văn bản UTF-8 hợp lệ; hãy chọn định dạng hex hoặc Base64.".to_string())),
        Format::Hex => Ok(to_hex(bytes)),
        Format::Base64 => Ok(to_base64(bytes)),
    }
}

/// So sánh thời gian hằng số theo độ dài.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip_and_errors() {
        assert_eq!(from_hex("0x00 ff:10-Ab").unwrap(), vec![0, 255, 16, 171]);
        assert_eq!(to_hex(&[0, 255, 16]), "00ff10");
        assert!(from_hex("abc").is_err());
        assert!(from_hex("zz").is_err());
    }

    #[test]
    fn base64_rfc4648_vectors() {
        // RFC 4648 mục 10.
        for (plain, enc) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(to_base64(plain.as_bytes()), enc);
            assert_eq!(from_base64(enc).unwrap(), plain.as_bytes());
        }
        assert!(from_base64("Zg=").is_err());
        assert!(from_base64("Z").is_err());
        assert!(from_base64("Zm9v!").is_err());
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(from_base64(&to_base64(&all)).unwrap(), all);
    }

    #[test]
    fn text_format_rejects_invalid_utf8() {
        assert!(format(&[0xff, 0xfe], Format::Text).is_err());
        assert_eq!(format("chào".as_bytes(), Format::Text).unwrap(), "chào");
    }
}
