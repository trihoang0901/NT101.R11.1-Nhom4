//! Byte ngẫu nhiên an toàn mật mã lấy từ hệ điều hành (BCryptGenRandom trên Windows).

pub fn fill(buf: &mut [u8]) {
    getrandom::fill(buf).expect("Hệ điều hành không cung cấp được số ngẫu nhiên an toàn");
}

pub fn bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    fill(&mut v);
    v
}

pub fn u64() -> u64 {
    let mut b = [0u8; 8];
    fill(&mut b);
    u64::from_le_bytes(b)
}
