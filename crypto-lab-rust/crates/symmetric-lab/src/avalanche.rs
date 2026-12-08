//! Hiệu ứng thác lũ: đảo một bit của bản rõ hoặc khoá rồi đếm số bit trạng thái khác nhau sau mỗi vòng.

use crate::{aes, des};

/// Bit bị đảo nằm ở đâu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlipTarget {
    Plaintext,
    Key,
}

/// Kết quả so sánh hai lần mã hoá.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Avalanche {
    /// Số bit khác nhau của trạng thái sau vòng 0, 1, …, Nr.
    pub per_round: Vec<u32>,
    /// Số bit của một khối (64 hoặc 128).
    pub block_bits: u32,
    pub output_a: Vec<u8>,
    pub output_b: Vec<u8>,
}

impl Avalanche {
    /// Số bit khác nhau của bản mã cuối cùng.
    pub fn output_diff(&self) -> u32 {
        hamming(&self.output_a, &self.output_b)
    }
}

/// Đảo bit thứ `bit` (0 là bit trái nhất của byte đầu). Bỏ qua nếu vượt độ dài.
pub fn flip_bit(bytes: &mut [u8], bit: usize) {
    if let Some(b) = bytes.get_mut(bit / 8) {
        *b ^= 0x80 >> (bit % 8);
    }
}

pub fn hamming(a: &[u8], b: &[u8]) -> u32 {
    a.iter().zip(b).map(|(x, y)| (x ^ y).count_ones()).sum()
}

/// DES: trạng thái mỗi vòng là L ‖ R (vòng 0 là ngay sau IP).
pub fn des(plaintext: [u8; 8], key: [u8; 8], target: FlipTarget, bit: usize) -> Avalanche {
    let (mut p2, mut k2) = (plaintext, key);
    match target {
        FlipTarget::Plaintext => flip_bit(&mut p2, bit),
        FlipTarget::Key => flip_bit(&mut k2, bit),
    }
    let a = des::trace(u64::from_be_bytes(plaintext), u64::from_be_bytes(key));
    let b = des::trace(u64::from_be_bytes(p2), u64::from_be_bytes(k2));
    let per_round = a.rounds.iter().zip(&b.rounds).map(|(x, y)| (x.l ^ y.l).count_ones() + (x.r ^ y.r).count_ones()).collect();
    Avalanche { per_round, block_bits: 64, output_a: a.output.to_be_bytes().to_vec(), output_b: b.output.to_be_bytes().to_vec() }
}

/// AES: trạng thái mỗi vòng là ma trận sau AddRoundKey của vòng đó. Trả `None` nếu khoá sai độ dài.
pub fn aes(plaintext: [u8; 16], key: &[u8], target: FlipTarget, bit: usize) -> Option<Avalanche> {
    let (mut p2, mut k2) = (plaintext, key.to_vec());
    match target {
        FlipTarget::Plaintext => flip_bit(&mut p2, bit),
        FlipTarget::Key => flip_bit(&mut k2, bit),
    }
    let a = aes::trace(&plaintext, key)?;
    let b = aes::trace(&p2, &k2)?;
    let per_round = a.rounds.iter().zip(&b.rounds).map(|(x, y)| hamming(&x.end(), &y.end())).collect();
    Some(Avalanche { per_round, block_bits: 128, output_a: a.output.to_vec(), output_b: b.output.to_vec() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_bit_spreads_to_about_half() {
        let r = aes([0x11; 16], &[0x22; 16], FlipTarget::Plaintext, 5).unwrap();
        assert_eq!(r.per_round.len(), 11);
        assert_eq!(r.per_round[0], 1);
        assert!((40..=88).contains(&r.output_diff()), "{}", r.output_diff());
        let d = des([1; 8], [2; 8], FlipTarget::Plaintext, 0);
        assert_eq!(d.per_round.len(), 17);
        assert_eq!(d.per_round[0], 1);
        assert!((16..=48).contains(&d.output_diff()));
        // Bit cuối của mỗi byte khoá DES là bit chẵn lẻ, không ảnh hưởng gì.
        assert_eq!(des([1; 8], [2; 8], FlipTarget::Key, 7).output_diff(), 0);
    }
}
