//! Số học số lớn dùng cho RSA: ƯCLN, BCNN, nghịch đảo modulo (Euclid mở rộng có
//! ghi lại từng bước), luỹ thừa bình phương-và-nhân có ghi vết, chuyển đổi số–byte
//! theo RFC 8017 (I2OSP, OS2IP) và sinh số ngẫu nhiên từ nguồn của hệ điều hành.

use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::{One, Zero};

/// Ước chung lớn nhất.
pub fn gcd(a: &BigUint, b: &BigUint) -> BigUint {
    a.gcd(b)
}

/// Bội chung nhỏ nhất.
pub fn lcm(a: &BigUint, b: &BigUint) -> BigUint {
    a.lcm(b)
}

/// Một dòng của bảng Euclid mở rộng; luôn thoả bất biến `r = s·a + t·b`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgcdRow {
    /// Thương `q = ⌊r_{i-1} / r_i⌋` dùng để tạo dòng kế tiếp (dòng cuối không có).
    pub quotient: Option<BigUint>,
    pub r: BigUint,
    pub s: BigInt,
    pub t: BigInt,
}

/// Thuật toán Euclid mở rộng trên (a, b), trả về ƯCLN và toàn bộ các dòng (r, s, t).
pub fn egcd_trace(a: &BigUint, b: &BigUint) -> (BigUint, Vec<EgcdRow>) {
    let mut rows = vec![
        EgcdRow { quotient: None, r: a.clone(), s: BigInt::one(), t: BigInt::zero() },
        EgcdRow { quotient: None, r: b.clone(), s: BigInt::zero(), t: BigInt::one() },
    ];
    while !rows[rows.len() - 1].r.is_zero() {
        let len = rows.len();
        let (prev, cur) = (&rows[len - 2], &rows[len - 1]);
        let (q, r) = prev.r.div_rem(&cur.r);
        let qi = BigInt::from(q.clone());
        let next = EgcdRow { quotient: None, r, s: &prev.s - &qi * &cur.s, t: &prev.t - &qi * &cur.t };
        rows[len - 1].quotient = Some(q);
        rows.push(next);
    }
    let g = rows[rows.len() - 2].r.clone();
    (g, rows)
}

/// Đưa số nguyên có dấu về đoạn `[0, m)`.
pub fn mod_floor(x: &BigInt, m: &BigUint) -> BigUint {
    let mi = BigInt::from(m.clone());
    x.mod_floor(&mi).to_biguint().unwrap_or_default()
}

/// Nghịch đảo của `a` modulo `m`; `None` nếu không tồn tại (ƯCLN khác 1 hoặc m ≤ 1).
pub fn modinv(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    if m <= &BigUint::one() {
        return None;
    }
    let (g, rows) = egcd_trace(m, &(a % m));
    if !g.is_one() {
        return None;
    }
    // Dòng có r = ƯCLN là dòng áp chót: g = s·m + t·a  ⇒  a·t ≡ 1 (mod m).
    Some(mod_floor(&rows[rows.len() - 2].t, m))
}

/// Một bước của luỹ thừa bình phương-và-nhân (duyệt bit từ trái sang phải).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqmRow {
    pub bit: bool,
    /// Kết quả sau khi bình phương.
    pub squared: BigUint,
    /// Kết quả sau khi nhân thêm cơ số (chỉ khi bit = 1).
    pub multiplied: Option<BigUint>,
}

/// Tính `base^exp mod m` bằng bình phương-và-nhân, ghi lại từng bit của số mũ.
pub fn square_multiply_trace(base: &BigUint, exp: &BigUint, m: &BigUint) -> (BigUint, Vec<SqmRow>) {
    if m.is_one() {
        return (BigUint::zero(), Vec::new());
    }
    let b = base % m;
    let mut acc = BigUint::one();
    let mut rows = Vec::with_capacity(exp.bits() as usize);
    for i in (0..exp.bits()).rev() {
        let bit = exp.bit(i);
        acc = (&acc * &acc) % m;
        let squared = acc.clone();
        let multiplied = if bit {
            acc = (&acc * &b) % m;
            Some(acc.clone())
        } else {
            None
        };
        rows.push(SqmRow { bit, squared, multiplied });
    }
    (acc, rows)
}

/// I2OSP của RFC 8017: số nguyên thành chuỗi byte big-endian dài đúng `len`.
/// Trả về `None` nếu số quá lớn.
pub fn i2osp(x: &BigUint, len: usize) -> Option<Vec<u8>> {
    let raw = if x.is_zero() { Vec::new() } else { x.to_bytes_be() };
    if raw.len() > len {
        return None;
    }
    let mut out = vec![0u8; len - raw.len()];
    out.extend_from_slice(&raw);
    Some(out)
}

/// OS2IP của RFC 8017: chuỗi byte big-endian thành số nguyên không âm.
pub fn os2ip(bytes: &[u8]) -> BigUint {
    BigUint::from_bytes_be(bytes)
}

/// Số ngẫu nhiên có đúng `bits` bit ngẫu nhiên (có thể nhỏ hơn 2^(bits-1)).
pub fn random_bits(bits: u64) -> BigUint {
    if bits == 0 {
        return BigUint::zero();
    }
    let nbytes = bits.div_ceil(8) as usize;
    let mut buf = lab_common::rng::bytes(nbytes);
    let extra = nbytes as u64 * 8 - bits;
    buf[0] &= 0xffu8 >> extra;
    BigUint::from_bytes_be(&buf)
}

/// Số ngẫu nhiên đều trong đoạn `[low, high)`, lấy mẫu loại bỏ để không lệch phân phối.
pub fn random_range(low: &BigUint, high: &BigUint) -> BigUint {
    assert!(low < high, "khoảng ngẫu nhiên rỗng");
    let span = high - low;
    let bits = span.bits();
    loop {
        let x = random_bits(bits);
        if x < span {
            return low + x;
        }
    }
}

/// Chuyển BigInt có dấu sang chuỗi thập phân (tiện cho bảng hiển thị).
pub fn signed_to_string(x: &BigInt) -> String {
    match x.sign() {
        Sign::Minus => format!("−{}", x.magnitude()),
        _ => x.magnitude().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(x: u64) -> BigUint {
        BigUint::from(x)
    }

    #[test]
    fn gcd_lcm_basic() {
        assert_eq!(gcd(&b(60), &b(52)), b(4));
        assert_eq!(lcm(&b(60), &b(52)), b(780));
    }

    #[test]
    fn modinv_known_values() {
        assert_eq!(modinv(&b(17), &b(3120)), Some(b(2753)));
        assert_eq!(modinv(&b(17), &b(780)), Some(b(413)));
        assert_eq!(modinv(&b(3), &b(11)), Some(b(4)));
        assert_eq!(modinv(&b(6), &b(9)), None);
        assert_eq!(modinv(&b(5), &b(1)), None);
        // Kiểm tra ngẫu nhiên: a·a⁻¹ ≡ 1 (mod m) với m nguyên tố lớn.
        let m = BigUint::parse_bytes(b"170141183460469231731687303715884105727", 10).unwrap();
        for _ in 0..20 {
            let a = random_range(&b(2), &m);
            let inv = modinv(&a, &m).unwrap();
            assert!(((&a * &inv) % &m).is_one());
        }
    }

    #[test]
    fn egcd_rows_keep_invariant() {
        let (a, bb) = (b(780), b(17));
        let (g, rows) = egcd_trace(&a, &bb);
        assert_eq!(g, b(1));
        for row in &rows {
            let lhs = BigInt::from(row.r.clone());
            let rhs = &row.s * BigInt::from(a.clone()) + &row.t * BigInt::from(bb.clone());
            assert_eq!(lhs, rhs);
        }
    }

    #[test]
    fn square_multiply_matches_modpow() {
        for _ in 0..30 {
            let m = random_bits(200) + b(2);
            let base = random_bits(220);
            let exp = random_bits(130);
            let (r, rows) = square_multiply_trace(&base, &exp, &m);
            assert_eq!(r, base.modpow(&exp, &m));
            assert_eq!(rows.len() as u64, exp.bits());
        }
        assert_eq!(square_multiply_trace(&b(65), &b(17), &b(3233)).0, b(2790));
    }

    #[test]
    fn i2osp_os2ip_roundtrip() {
        assert_eq!(i2osp(&b(0x0102), 4).unwrap(), vec![0, 0, 1, 2]);
        assert_eq!(i2osp(&b(0), 2).unwrap(), vec![0, 0]);
        assert!(i2osp(&b(0x010203), 2).is_none());
        assert_eq!(os2ip(&[0, 0, 1, 2]), b(0x0102));
    }

    #[test]
    fn random_range_stays_inside() {
        for _ in 0..200 {
            let x = random_range(&b(10), &b(17));
            assert!(x >= b(10) && x < b(17));
        }
        assert_eq!(random_bits(13).bits().max(13), 13);
    }
}
