//! Chế độ ECB, CBC, CTR (NIST SP 800-38A) và đệm PKCS#7 (RFC 5652 mục 6.3).
//!
//! Mọi thao tác đi qua [`Stream`], xử lý dữ liệu theo từng đoạn để mã hoá được tệp lớn
//! mà không cần nạp cả tệp vào bộ nhớ; [`encrypt`] và [`decrypt`] là cách gọi một lần.

use crate::cipher::{Cipher, CryptoError, Mode};

/// Thêm từ 1 đến `block` byte, mỗi byte mang giá trị bằng số byte được thêm.
pub fn pkcs7_pad(data: &mut Vec<u8>, block: usize) {
    let n = block - data.len() % block;
    data.extend(std::iter::repeat_n(n as u8, n));
}

/// Bỏ đệm có kiểm tra; mọi kiểu sai đều trả cùng một lỗi để không lộ thông tin.
pub fn pkcs7_unpad(data: &mut Vec<u8>, block: usize) -> Result<(), CryptoError> {
    if data.is_empty() || data.len() % block != 0 {
        return Err(CryptoError::BadPadding);
    }
    let n = *data.last().unwrap_or(&0) as usize;
    let tail = &data[data.len() - block..];
    let mut bad = (n == 0 || n > block) as u8;
    for (i, &b) in tail.iter().rev().enumerate() {
        bad |= ((i < n) as u8) & ((b as usize != n) as u8);
    }
    if bad != 0 {
        return Err(CryptoError::BadPadding);
    }
    data.truncate(data.len() - n);
    Ok(())
}

/// Tăng bộ đếm như số nguyên big-endian dài bằng một khối (128 bit với AES, 64 bit với DES).
pub fn increment_counter(ctr: &mut [u8]) {
    for b in ctr.iter_mut().rev() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

/// Bộ xử lý theo luồng cho một chiều (mã hoá hoặc giải mã).
pub struct Stream {
    cipher: Cipher,
    mode: Mode,
    decrypt: bool,
    /// IV (CBC: khối bản mã trước đó) hoặc bộ đếm hiện tại (CTR).
    chain: Vec<u8>,
    /// Phần dữ liệu chưa đủ khối, hoặc khối cuối được giữ lại để bỏ đệm.
    pending: Vec<u8>,
    blocks: u64,
}

impl Stream {
    pub fn new(cipher: Cipher, mode: Mode, iv: &[u8], decrypt: bool) -> Result<Self, CryptoError> {
        let bs = cipher.block_size();
        if mode.needs_iv() && iv.len() != bs {
            return Err(CryptoError::IvLength { expected: bs, got: iv.len() });
        }
        Ok(Self { cipher, mode, decrypt, chain: iv.to_vec(), pending: Vec::new(), blocks: 0 })
    }

    /// Số khối mã khối đã được xử lý.
    pub fn blocks(&self) -> u64 {
        self.blocks
    }

    /// Nạp thêm dữ liệu, trả về phần đầu ra đã sẵn sàng.
    pub fn update(&mut self, data: &[u8]) -> Vec<u8> {
        let bs = self.cipher.block_size();
        self.pending.extend_from_slice(data);
        let mut ready = self.pending.len() / bs * bs;
        // Khi giải mã có đệm phải giữ lại khối cuối cùng cho tới `finish`.
        if self.decrypt && self.mode.padded() && ready == self.pending.len() && ready > 0 {
            ready -= bs;
        }
        let rest = self.pending.split_off(ready);
        let mut out = std::mem::replace(&mut self.pending, rest);
        self.process(&mut out);
        out
    }

    /// Kết thúc: thêm hoặc kiểm tra đệm, xử lý phần dư cuối cùng.
    pub fn finish(&mut self) -> Result<Vec<u8>, CryptoError> {
        let bs = self.cipher.block_size();
        let mut last = std::mem::take(&mut self.pending);
        match (self.mode.padded(), self.decrypt) {
            (true, false) => {
                pkcs7_pad(&mut last, bs);
                self.process(&mut last);
            }
            (true, true) => {
                if last.len() != bs {
                    let got = self.blocks as usize * bs + last.len();
                    return Err(CryptoError::CiphertextLength { block: bs, got });
                }
                self.process(&mut last);
                pkcs7_unpad(&mut last, bs)?;
            }
            (false, _) => self.process(&mut last),
        }
        Ok(last)
    }

    /// Xử lý tại chỗ; độ dài là bội số của khối, trừ đoạn cuối của CTR.
    fn process(&mut self, buf: &mut [u8]) {
        let bs = self.cipher.block_size();
        for block in buf.chunks_mut(bs) {
            self.blocks += 1;
            match (self.mode, self.decrypt) {
                (Mode::Ecb, false) => self.cipher.encrypt_block(block),
                (Mode::Ecb, true) => self.cipher.decrypt_block(block),
                (Mode::Cbc, false) => {
                    block.iter_mut().zip(&self.chain).for_each(|(b, c)| *b ^= c);
                    self.cipher.encrypt_block(block);
                    self.chain.copy_from_slice(block);
                }
                (Mode::Cbc, true) => {
                    let mut saved = [0u8; 16];
                    saved[..bs].copy_from_slice(block);
                    self.cipher.decrypt_block(block);
                    block.iter_mut().zip(&self.chain).for_each(|(b, c)| *b ^= c);
                    self.chain.copy_from_slice(&saved[..bs]);
                }
                (Mode::Ctr, _) => {
                    let mut ks = [0u8; 16];
                    ks[..bs].copy_from_slice(&self.chain);
                    self.cipher.encrypt_block(&mut ks[..bs]);
                    block.iter_mut().zip(&ks).for_each(|(b, k)| *b ^= k);
                    increment_counter(&mut self.chain);
                }
            }
        }
    }
}

/// Mã hoá một lần toàn bộ dữ liệu (ECB/CBC có đệm PKCS#7, CTR không đệm).
pub fn encrypt(cipher: &Cipher, mode: Mode, iv: &[u8], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut s = Stream::new(cipher.clone(), mode, iv, false)?;
    let mut out = s.update(data);
    out.extend(s.finish()?);
    Ok(out)
}

/// Giải mã một lần toàn bộ dữ liệu, kiểm tra đệm với ECB/CBC.
pub fn decrypt(cipher: &Cipher, mode: Mode, iv: &[u8], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut s = Stream::new(cipher.clone(), mode, iv, true)?;
    let mut out = s.update(data);
    out.extend(s.finish()?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_wraps_big_endian() {
        let mut c = [0x00, 0xff, 0xff];
        increment_counter(&mut c);
        assert_eq!(c, [0x01, 0x00, 0x00]);
        let mut c = [0xff; 4];
        increment_counter(&mut c);
        assert_eq!(c, [0; 4]);
    }

    #[test]
    fn padding_rejects_bad_values() {
        for bad in [vec![1u8, 2, 3, 0], vec![5u8; 4], vec![1, 2, 2, 3], vec![1, 2, 3]] {
            let mut v = bad.clone();
            assert_eq!(pkcs7_unpad(&mut v, 4), Err(CryptoError::BadPadding), "{bad:?}");
        }
        let mut ok = vec![9u8, 3, 3, 3];
        pkcs7_unpad(&mut ok, 4).unwrap();
        assert_eq!(ok, vec![9]);
    }
}
