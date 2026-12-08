//! Kiểm tra và sinh số nguyên tố: sàng chia thử các số nguyên tố nhỏ, Miller-Rabin
//! (tất định với số nhỏ, cơ sở ngẫu nhiên với số lớn) và tìm số nguyên tố theo bước
//! tăng dần với sàng cập nhật số dư, có hỗ trợ huỷ và báo tiến độ.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::OnceLock;

use num_bigint::BigUint;
use num_traits::{One, ToPrimitive, Zero};

use crate::error::{Result, RsaError};
use crate::math::{gcd, random_bits, random_range};

/// Giới hạn trên của các số nguyên tố nhỏ dùng để sàng.
const SIEVE_LIMIT: usize = 2000;

/// Danh sách số nguyên tố nhỏ hơn 2000 (sàng Eratosthenes, tính một lần).
pub fn small_primes() -> &'static [u32] {
    static PRIMES: OnceLock<Vec<u32>> = OnceLock::new();
    PRIMES.get_or_init(|| {
        let mut composite = vec![false; SIEVE_LIMIT];
        let mut out = Vec::new();
        for i in 2..SIEVE_LIMIT {
            if !composite[i] {
                out.push(i as u32);
                let mut j = i * i;
                while j < SIEVE_LIMIT {
                    composite[j] = true;
                    j += i;
                }
            }
        }
        out
    })
}

/// Số vòng Miller-Rabin với cơ sở ngẫu nhiên cho số nguyên tố `bits` bit sinh ngẫu nhiên,
/// theo bảng C.1 của FIPS 186-5 (xác suất nhận nhầm hợp số không quá 2^-100).
pub fn mr_rounds(bits: u64) -> usize {
    match bits {
        1536.. => 4,
        1024.. => 5,
        512.. => 7,
        256.. => 16,
        _ => 40,
    }
}

/// Dưới ngưỡng này, Miller-Rabin với 13 cơ sở nguyên tố đầu tiên (2 đến 41) là tất định.
const DETERMINISTIC_LIMIT: &[u8] = b"3317044064679887385961981";

/// Trả về `true` nếu `a` là nhân chứng chứng tỏ `n` là hợp số.
/// Yêu cầu `n - 1 = d·2^s` với `d` lẻ.
fn is_witness(n: &BigUint, n_minus_1: &BigUint, d: &BigUint, s: u64, a: &BigUint) -> bool {
    let mut x = a.modpow(d, n);
    if x.is_one() || &x == n_minus_1 {
        return false;
    }
    for _ in 1..s {
        x = (&x * &x) % n;
        if &x == n_minus_1 {
            return false;
        }
        if x.is_one() {
            return true;
        }
    }
    true
}

fn split_power_of_two(n_minus_1: &BigUint) -> (BigUint, u64) {
    let s = n_minus_1.trailing_zeros().unwrap_or(0);
    (n_minus_1 >> s, s)
}

/// Miller-Rabin với các cơ sở cho trước (cơ sở ngoài đoạn [2, n-2] bị bỏ qua).
/// Yêu cầu `n` lẻ và lớn hơn 3.
pub fn miller_rabin_with_bases(n: &BigUint, bases: &[BigUint]) -> bool {
    let n_minus_1 = n - 1u32;
    let (d, s) = split_power_of_two(&n_minus_1);
    let two = BigUint::from(2u32);
    bases.iter().filter(|a| **a >= two && **a < n_minus_1).all(|a| !is_witness(n, &n_minus_1, &d, s, a))
}

/// Miller-Rabin với `rounds` cơ sở ngẫu nhiên trong [2, n-2]; yêu cầu `n` lẻ, lớn hơn 3.
pub fn miller_rabin_random(n: &BigUint, rounds: usize) -> bool {
    let n_minus_1 = n - 1u32;
    let (d, s) = split_power_of_two(&n_minus_1);
    let two = BigUint::from(2u32);
    (0..rounds).all(|_| {
        let a = random_range(&two, &n_minus_1);
        !is_witness(n, &n_minus_1, &d, s, &a)
    })
}

/// Chia thử: `Some(true)` nếu chắc chắn nguyên tố, `Some(false)` nếu chắc chắn hợp số,
/// `None` nếu chưa kết luận được.
fn trial_division(n: &BigUint) -> Option<bool> {
    if n < &BigUint::from(2u32) {
        return Some(false);
    }
    for &p in small_primes() {
        let pb = BigUint::from(p);
        if n == &pb {
            return Some(true);
        }
        if (n % p).to_u32() == Some(0) {
            return Some(false);
        }
        if &(&pb * &pb) > n {
            return Some(true);
        }
    }
    None
}

/// Kiểm tra nguyên tố: chia thử, rồi Miller-Rabin tất định với số dưới khoảng 3,3·10^24
/// hoặc Miller-Rabin cơ sở 2 cộng thêm các cơ sở ngẫu nhiên với số lớn hơn.
pub fn is_probable_prime(n: &BigUint) -> bool {
    if let Some(answer) = trial_division(n) {
        return answer;
    }
    let limit = BigUint::parse_bytes(DETERMINISTIC_LIMIT, 10).unwrap_or_default();
    if n < &limit {
        let bases: Vec<BigUint> = small_primes()[..13].iter().map(|&p| BigUint::from(p)).collect();
        return miller_rabin_with_bases(n, &bases);
    }
    miller_rabin_with_bases(n, &[BigUint::from(2u32)]) && miller_rabin_random(n, mr_rounds(n.bits()))
}

/// Trạng thái tiến độ chia sẻ giữa luồng sinh khoá và giao diện.
#[derive(Debug, Default)]
pub struct GenProgress {
    /// Tổng số ứng viên lẻ đã xét (kể cả bị loại bởi sàng).
    pub candidates: AtomicU64,
    /// Số ứng viên đã qua sàng và phải chạy Miller-Rabin.
    pub mr_tests: AtomicU64,
    /// Số ứng viên đã xét trong giai đoạn hiện tại.
    pub stage_candidates: AtomicU64,
    /// Giai đoạn: 0 tìm p, 1 tìm q, 2 tính các thành phần khoá, 3 xong.
    pub stage: AtomicU8,
    /// Đặt `true` để yêu cầu huỷ.
    pub cancel: AtomicBool,
}

impl GenProgress {
    pub fn set_stage(&self, stage: u8) {
        self.stage.store(stage, Ordering::Relaxed);
        self.stage_candidates.store(0, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// Ước lượng phần đã hoàn thành (0..1) dựa trên số ứng viên kỳ vọng ≈ ln(2^bits)/2.
    pub fn fraction(&self, prime_bits: u64) -> f32 {
        let stage = self.stage.load(Ordering::Relaxed);
        if stage >= 2 {
            return if stage >= 3 { 1.0 } else { 0.97 };
        }
        let expected = (prime_bits as f64 * std::f64::consts::LN_2 / 2.0).max(1.0);
        let done = self.stage_candidates.load(Ordering::Relaxed) as f64;
        let inside = 1.0 - (-done / expected).exp();
        ((stage as f64 + inside) * 0.48) as f32
    }
}

/// Khoảng bước tối đa trước khi chọn điểm xuất phát ngẫu nhiên mới.
const MAX_DELTA: u32 = 1 << 16;

/// Sinh số nguyên tố đúng `bits` bit với hai bit cao bằng 1 (để tích hai số có đúng 2·bits bit)
/// và thoả `gcd(e, p - 1) = 1`.
pub fn generate_prime(bits: u64, e: &BigUint, progress: &GenProgress) -> Result<BigUint> {
    if bits < 16 {
        return Err(RsaError::InvalidParameter("Số nguyên tố cần ít nhất 16 bit.".into()));
    }
    let primes = small_primes();
    let rounds = mr_rounds(bits);
    loop {
        let mut base = random_bits(bits);
        base.set_bit(bits - 1, true);
        base.set_bit(bits - 2, true);
        base.set_bit(0, true);
        let residues: Vec<u32> = primes.iter().map(|&p| (&base % p).to_u32().unwrap_or(0)).collect();
        let mut delta = 0u32;
        while delta < MAX_DELTA {
            if progress.is_cancelled() {
                return Err(RsaError::Cancelled);
            }
            progress.candidates.fetch_add(1, Ordering::Relaxed);
            progress.stage_candidates.fetch_add(1, Ordering::Relaxed);
            let sieved = primes.iter().zip(&residues).all(|(&p, &r)| (r + delta) % p != 0);
            if sieved {
                let candidate = &base + delta;
                if candidate.bits() != bits {
                    break;
                }
                progress.mr_tests.fetch_add(1, Ordering::Relaxed);
                if miller_rabin_with_bases(&candidate, &[BigUint::from(2u32)])
                    && miller_rabin_random(&candidate, rounds)
                    && gcd(e, &(&candidate - 1u32)).is_one()
                {
                    return Ok(candidate);
                }
            }
            delta += 2;
        }
    }
}

/// Số nguyên tố ngẫu nhiên trong `[low, high)` (dùng cho chế độ học với số nhỏ).
pub fn random_prime_in(low: u64, high: u64) -> Option<u64> {
    if low >= high {
        return None;
    }
    let (lo, hi) = (BigUint::from(low), BigUint::from(high));
    for _ in 0..10_000 {
        let x = random_range(&lo, &hi);
        if is_probable_prime(&x) {
            return x.to_u64();
        }
    }
    None
}

/// Phân tích thừa số nhỏ để giải thích vì sao một số không nguyên tố (chỉ thử ước < 2000).
pub fn small_factor(n: &BigUint) -> Option<u32> {
    if n.is_zero() || n.is_one() {
        return None;
    }
    small_primes().iter().copied().find(|&p| (n % p).to_u32() == Some(0) && n != &BigUint::from(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(x: u64) -> BigUint {
        BigUint::from(x)
    }

    #[test]
    fn small_prime_table() {
        let p = small_primes();
        assert_eq!(&p[..6], &[2, 3, 5, 7, 11, 13]);
        assert_eq!(*p.last().unwrap(), 1999);
        assert_eq!(p.len(), 303);
    }

    #[test]
    fn carmichael_numbers_are_composite() {
        // Các số Carmichael đánh lừa phép thử Fermat nhưng không qua được Miller-Rabin.
        for n in [561u64, 1105, 1729, 2465, 2821, 6601, 8911, 41041, 62745, 825265, 321197185, 5394826801, 232250619601, 9746347772161] {
            assert!(!is_probable_prime(&b(n)), "{n} là số Carmichael");
            if n % 2 == 1 && n > 3 {
                assert!(!miller_rabin_random(&b(n), 20), "{n} phải bị Miller-Rabin loại");
            }
        }
    }

    #[test]
    fn strong_pseudoprimes_are_rejected() {
        // 2047 và 3215031751 là giả nguyên tố mạnh theo một số cơ sở nhỏ.
        for n in [2047u64, 1373653, 25326001, 3215031751, 3825123056546413051] {
            assert!(!is_probable_prime(&b(n)), "{n}");
        }
        assert!(miller_rabin_with_bases(&b(2047), &[b(2)]), "2047 qua được cơ sở 2");
    }

    #[test]
    fn known_primes_are_accepted() {
        for n in [2u64, 3, 5, 61, 53, 1009, 2003, 65537, 2147483647, 1000000007, 999999999989] {
            assert!(is_probable_prime(&b(n)), "{n}");
        }
        for e in [89u32, 107, 127, 521, 607] {
            let m = (BigUint::one() << e) - 1u32;
            assert!(is_probable_prime(&m), "2^{e} - 1 là số nguyên tố Mersenne");
        }
        for e in [67u32, 128, 257] {
            let m = (BigUint::one() << e) - 1u32;
            assert!(!is_probable_prime(&m), "2^{e} - 1 là hợp số");
        }
        assert!(!is_probable_prime(&b(0)) && !is_probable_prime(&b(1)) && !is_probable_prime(&b(1_000_000)));
    }

    #[test]
    fn generated_prime_has_exact_bits() {
        let progress = GenProgress::default();
        let e = b(65537);
        let p = generate_prime(256, &e, &progress).unwrap();
        assert_eq!(p.bits(), 256);
        assert!(p.bit(254) && p.bit(0));
        assert!(is_probable_prime(&p));
        assert!(gcd(&e, &(&p - 1u32)).is_one());
        assert!(progress.candidates.load(Ordering::Relaxed) >= 1);
    }

    #[test]
    fn generation_can_be_cancelled() {
        let progress = GenProgress::default();
        progress.cancel.store(true, Ordering::Relaxed);
        assert_eq!(generate_prime(512, &b(65537), &progress), Err(RsaError::Cancelled));
    }

    #[test]
    fn random_small_prime() {
        for _ in 0..20 {
            let p = random_prime_in(100, 1000).unwrap();
            assert!((100..1000).contains(&p) && is_probable_prime(&b(p)));
        }
        assert_eq!(random_prime_in(24, 29), None);
        assert_eq!(small_factor(&b(91)), Some(7));
        assert_eq!(small_factor(&b(97)), None);
    }
}
