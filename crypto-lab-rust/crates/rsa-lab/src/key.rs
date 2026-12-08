//! Cặp khoá RSA: sinh khoá theo FIPS 186-5 (d tính theo hàm Carmichael λ(n)),
//! dựng khoá từ các thành phần có kiểm tra nhất quán, nguyên thuỷ RSAEP và RSADP
//! (giải mã bằng định lý số dư Trung Hoa, kiểm tra chéo bằng m^e mod n).

use std::sync::atomic::Ordering;

use num_bigint::BigUint;
use num_traits::{One, Zero};

use crate::error::{Result, RsaError};
use crate::math::{gcd, lcm, modinv};
use crate::prime::{generate_prime, is_probable_prime, GenProgress};

/// Các độ dài khoá giao diện cho chọn.
pub const KEY_SIZES: [u64; 5] = [512, 1024, 2048, 3072, 4096];

/// Số mũ công khai mặc định F4 = 2^16 + 1.
pub const DEFAULT_E: u32 = 65537;

/// Khoá công khai (n, e).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub n: BigUint,
    pub e: BigUint,
}

impl PublicKey {
    /// Dựng khoá công khai, kiểm tra n lẻ, n ≥ 15 và 3 ≤ e < n, e lẻ.
    pub fn new(n: BigUint, e: BigUint) -> Result<Self> {
        if n < BigUint::from(15u32) || !n.bit(0) {
            return Err(RsaError::InvalidKey("modulo n phải là số lẻ, không nhỏ hơn 15.".into()));
        }
        if e < BigUint::from(3u32) || !e.bit(0) || e >= n {
            return Err(RsaError::InvalidKey("số mũ công khai e phải lẻ, không nhỏ hơn 3 và nhỏ hơn n.".into()));
        }
        Ok(Self { n, e })
    }

    /// Số bit của n.
    pub fn bits(&self) -> u64 {
        self.n.bits()
    }

    /// k: độ dài của n tính bằng byte (cũng là độ dài mỗi khối bản mã).
    pub fn size_bytes(&self) -> usize {
        self.n.bits().div_ceil(8) as usize
    }

    /// RSAEP: c = m^e mod n, yêu cầu m < n.
    pub fn encrypt_int(&self, m: &BigUint) -> Result<BigUint> {
        if m >= &self.n {
            return Err(RsaError::InvalidParameter("Biểu diễn số của thông điệp phải nhỏ hơn n.".into()));
        }
        Ok(m.modpow(&self.e, &self.n))
    }
}

/// Khoá bí mật đầy đủ theo cấu trúc RSAPrivateKey của PKCS#1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateKey {
    pub n: BigUint,
    pub e: BigUint,
    pub d: BigUint,
    pub p: BigUint,
    pub q: BigUint,
    /// d mod (p − 1)
    pub dp: BigUint,
    /// d mod (q − 1)
    pub dq: BigUint,
    /// q⁻¹ mod p
    pub qinv: BigUint,
}

/// Kiểm tra số mũ công khai do người dùng chọn.
pub fn validate_public_exponent(e: &BigUint) -> Result<()> {
    if e < &BigUint::from(3u32) || !e.bit(0) {
        return Err(RsaError::InvalidParameter("Số mũ công khai e phải là số lẻ và không nhỏ hơn 3.".into()));
    }
    if e.bits() > 256 {
        return Err(RsaError::InvalidParameter("Số mũ công khai e không được dài quá 256 bit (FIPS 186-5).".into()));
    }
    Ok(())
}

impl PrivateKey {
    /// Dựng khoá từ hai số nguyên tố và e; d = e⁻¹ mod λ(n).
    pub fn from_primes(p: BigUint, q: BigUint, e: BigUint) -> Result<Self> {
        if p == q {
            return Err(RsaError::InvalidKey("p và q phải khác nhau.".into()));
        }
        let one = BigUint::one();
        let lambda = lcm(&(&p - &one), &(&q - &one));
        let d = modinv(&e, &lambda).ok_or_else(|| RsaError::InvalidKey("e không nguyên tố cùng nhau với λ(n).".into()))?;
        let qinv = modinv(&q, &p).ok_or_else(|| RsaError::InvalidKey("q không khả nghịch modulo p.".into()))?;
        Ok(Self { n: &p * &q, dp: &d % (&p - &one), dq: &d % (&q - &one), e, d, p, q, qinv })
    }

    /// Dựng khoá từ đủ tám thành phần (khi nhập PEM) và kiểm tra tính nhất quán.
    #[allow(clippy::too_many_arguments)]
    pub fn from_components(
        n: BigUint,
        e: BigUint,
        d: BigUint,
        p: BigUint,
        q: BigUint,
        dp: BigUint,
        dq: BigUint,
        qinv: BigUint,
    ) -> Result<Self> {
        let bad = |m: &str| Err(RsaError::InvalidKey(m.into()));
        let one = BigUint::one();
        if p <= one || q <= one || &p * &q != n {
            return bad("n khác tích p·q.");
        }
        if p == q {
            return bad("p và q trùng nhau.");
        }
        if !is_probable_prime(&p) || !is_probable_prime(&q) {
            return bad("p hoặc q không phải số nguyên tố.");
        }
        PublicKey::new(n.clone(), e.clone())?;
        let lambda = lcm(&(&p - &one), &(&q - &one));
        if d.is_zero() || !((&e * &d) % &lambda).is_one() {
            return bad("e·d không đồng dư 1 modulo λ(n).");
        }
        if dp != &d % (&p - &one) || dq != &d % (&q - &one) {
            return bad("dP hoặc dQ không khớp với d.");
        }
        if !((&q * &qinv) % &p).is_one() {
            return bad("qInv không phải nghịch đảo của q modulo p.");
        }
        Ok(Self { n, e, d, p, q, dp, dq, qinv })
    }

    pub fn public(&self) -> PublicKey {
        PublicKey { n: self.n.clone(), e: self.e.clone() }
    }

    pub fn bits(&self) -> u64 {
        self.n.bits()
    }

    pub fn size_bytes(&self) -> usize {
        self.n.bits().div_ceil(8) as usize
    }

    /// φ(n) = (p − 1)(q − 1).
    pub fn phi(&self) -> BigUint {
        (&self.p - 1u32) * (&self.q - 1u32)
    }

    /// λ(n) = lcm(p − 1, q − 1).
    pub fn lambda(&self) -> BigUint {
        lcm(&(&self.p - 1u32), &(&self.q - 1u32))
    }

    /// RSADP bằng CRT: m1 = c^dP mod p, m2 = c^dQ mod q, h = qInv·(m1 − m2) mod p,
    /// m = m2 + h·q; sau đó kiểm tra chéo m^e mod n = c để phát hiện lỗi tính toán.
    pub fn decrypt_int(&self, c: &BigUint) -> Result<BigUint> {
        if c >= &self.n {
            return Err(RsaError::InvalidCiphertext("giá trị số của bản mã không nhỏ hơn n.".into()));
        }
        let m1 = c.modpow(&self.dp, &self.p);
        let m2 = c.modpow(&self.dq, &self.q);
        let diff = (&m1 + &self.p - (&m2 % &self.p)) % &self.p;
        let h = (&self.qinv * diff) % &self.p;
        let m = m2 + h * &self.q;
        if &m.modpow(&self.e, &self.n) != c {
            return Err(RsaError::CrossCheck);
        }
        Ok(m)
    }
}

/// Sinh cặp khoá `bits` bit với số mũ công khai `e`.
///
/// p, q mỗi số dài một nửa, |p − q| > 2^(bits/2 − 100) để chống phân tích Fermat,
/// gcd(e, p − 1) = gcd(e, q − 1) = 1 và d > 2^(bits/2) theo FIPS 186-5.
pub fn generate(bits: u64, e: &BigUint, progress: &GenProgress) -> Result<PrivateKey> {
    if !(128..=8192).contains(&bits) || bits % 2 != 0 {
        return Err(RsaError::InvalidParameter("Độ dài khoá phải là số chẵn từ 128 đến 8192 bit.".into()));
    }
    validate_public_exponent(e)?;
    let half = bits / 2;
    let min_gap = if half > 100 { BigUint::one() << (half - 100) } else { BigUint::zero() };
    loop {
        progress.set_stage(0);
        let p = generate_prime(half, e, progress)?;
        progress.set_stage(1);
        let q = loop {
            let q = generate_prime(bits - half, e, progress)?;
            let gap = if p > q { &p - &q } else { &q - &p };
            if gap > min_gap {
                break q;
            }
        };
        progress.set_stage(2);
        if progress.is_cancelled() {
            return Err(RsaError::Cancelled);
        }
        debug_assert!(gcd(e, &(&p - 1u32)).is_one());
        let key = PrivateKey::from_primes(p, q, e.clone())?;
        if key.n.bits() == bits && key.d > (BigUint::one() << half) {
            progress.stage.store(3, Ordering::Relaxed);
            return Ok(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(x: u64) -> BigUint {
        BigUint::from(x)
    }

    #[test]
    fn textbook_key_61_53_17() {
        let k = PrivateKey::from_primes(b(61), b(53), b(17)).unwrap();
        assert_eq!(k.n, b(3233));
        assert_eq!(k.phi(), b(3120));
        assert_eq!(k.lambda(), b(780));
        assert_eq!(k.d, b(413));
        assert_eq!(modinv(&b(17), &k.phi()), Some(b(2753)));
        let c = k.public().encrypt_int(&b(65)).unwrap();
        assert_eq!(c, b(2790));
        assert_eq!(k.decrypt_int(&c).unwrap(), b(65));
    }

    #[test]
    fn crt_decrypt_all_small_messages() {
        let k = PrivateKey::from_primes(b(1009), b(2003), b(65537)).unwrap();
        let pk = k.public();
        for m in (0..k.n.clone().try_into().unwrap_or(0u64)).step_by(997) {
            let c = pk.encrypt_int(&b(m)).unwrap();
            assert_eq!(k.decrypt_int(&c).unwrap(), b(m));
        }
        assert!(k.decrypt_int(&k.n).is_err());
        assert!(pk.encrypt_int(&k.n).is_err());
    }

    #[test]
    fn components_are_validated() {
        let k = PrivateKey::from_primes(b(61), b(53), b(17)).unwrap();
        let ok = PrivateKey::from_components(
            k.n.clone(),
            k.e.clone(),
            k.d.clone(),
            k.p.clone(),
            k.q.clone(),
            k.dp.clone(),
            k.dq.clone(),
            k.qinv.clone(),
        );
        assert_eq!(ok.unwrap(), k);
        let wrong_d = PrivateKey::from_components(
            k.n.clone(),
            k.e.clone(),
            b(412),
            k.p.clone(),
            k.q.clone(),
            k.dp.clone(),
            k.dq.clone(),
            k.qinv.clone(),
        );
        assert!(wrong_d.is_err());
        let wrong_n = PrivateKey::from_components(
            b(3235),
            k.e.clone(),
            k.d.clone(),
            k.p.clone(),
            k.q.clone(),
            k.dp.clone(),
            k.dq.clone(),
            k.qinv.clone(),
        );
        assert!(wrong_n.is_err());
        assert!(PrivateKey::from_primes(b(61), b(61), b(17)).is_err());
        assert!(PrivateKey::from_primes(b(61), b(53), b(7)).is_ok());
        assert!(PrivateKey::from_primes(b(61), b(53), b(3)).is_err(), "gcd(3, 780) = 3");
        assert!(PrivateKey::from_primes(b(61), b(53), b(5)).is_err(), "gcd(5, 780) = 5");
    }

    #[test]
    fn generate_1024_bit_key() {
        let progress = GenProgress::default();
        let k = generate(1024, &b(65537), &progress).unwrap();
        assert_eq!(k.bits(), 1024);
        assert_eq!(k.p.bits(), 512);
        assert_eq!(k.q.bits(), 512);
        assert!(((&k.e * &k.d) % k.lambda()).is_one());
        let m = b(0x1234_5678_9abc);
        assert_eq!(k.decrypt_int(&k.public().encrypt_int(&m).unwrap()).unwrap(), m);
        assert_eq!(progress.fraction(512), 1.0);
    }

    #[test]
    fn generate_rejects_bad_parameters() {
        let progress = GenProgress::default();
        assert!(generate(1023, &b(65537), &progress).is_err());
        assert!(generate(1024, &b(4), &progress).is_err());
        assert!(generate(1024, &b(1), &progress).is_err());
    }
}
