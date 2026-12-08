//! Chế độ học: dựng khoá RSA từ các số nhỏ do người dùng chọn và ghi lại từng bước
//! (kiểm tra nguyên tố, n, φ, λ, bảng Euclid mở rộng, bình phương-và-nhân, CRT).

use num_bigint::BigUint;
use num_traits::{One, ToPrimitive};

use crate::math::{egcd_trace, gcd, lcm, mod_floor, modinv, square_multiply_trace, EgcdRow, SqmRow};
use crate::prime::{is_probable_prime, random_prime_in, small_factor};

/// Giới hạn trên của p, q trong chế độ học (10^12) để bảng tính còn đọc được.
pub const LEARN_LIMIT: u64 = 1_000_000_000_000;

/// Các ví dụ có sẵn: (mô tả, p, q, e).
pub const PRESETS: [(&str, u64, u64, u64); 4] = [
    ("p = 61, q = 53, e = 17 (ví dụ kinh điển)", 61, 53, 17),
    ("p = 17, q = 11, e = 7 (sách Stallings)", 17, 11, 7),
    ("p = 3, q = 11, e = 3 (rất nhỏ)", 3, 11, 3),
    ("p = 1009, q = 2003, e = 65537", 1009, 2003, 65537),
];

/// Khoá nhỏ cùng toàn bộ giá trị trung gian.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearnKey {
    pub p: BigUint,
    pub q: BigUint,
    pub e: BigUint,
    pub n: BigUint,
    pub phi: BigUint,
    pub lambda: BigUint,
    /// d = e⁻¹ mod λ(n) (FIPS 186-5).
    pub d: BigUint,
    /// d theo φ(n), để so sánh với sách giáo khoa.
    pub d_phi: BigUint,
    pub dp: BigUint,
    pub dq: BigUint,
    pub qinv: BigUint,
    /// Các dòng Euclid mở rộng trên (λ(n), e): r = s·λ(n) + t·e.
    pub egcd: Vec<EgcdRow>,
}

/// Lỗi theo từng ô nhập để hiển thị ngay dưới trường tương ứng.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldErrors {
    pub p: Option<String>,
    pub q: Option<String>,
    pub e: Option<String>,
}

impl FieldErrors {
    fn any(&self) -> bool {
        self.p.is_some() || self.q.is_some() || self.e.is_some()
    }
}

/// Đọc số nguyên không âm hệ thập phân; cho phép dấu cách và dấu gạch dưới phân nhóm.
pub fn parse_decimal(input: &str, name: &str) -> Result<BigUint, String> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace() && *c != '_').collect();
    if clean.is_empty() {
        return Err(format!("Hãy nhập {name}."));
    }
    if let Some(bad) = clean.chars().find(|c| !c.is_ascii_digit()) {
        return Err(format!("{name} chỉ được chứa chữ số 0-9 (gặp '{bad}')."));
    }
    BigUint::parse_bytes(clean.as_bytes(), 10).ok_or_else(|| format!("{name} không hợp lệ."))
}

fn check_prime(input: &str, name: &str) -> Result<BigUint, String> {
    let x = parse_decimal(input, name)?;
    if x >= BigUint::from(LEARN_LIMIT) {
        return Err(format!("{name} phải nhỏ hơn 10^12 trong chế độ học."));
    }
    if x < BigUint::from(3u32) {
        return Err(format!("{name} phải là số nguyên tố lẻ (≥ 3)."));
    }
    if !is_probable_prime(&x) {
        return Err(match small_factor(&x) {
            Some(f) => format!("{name} = {x} không phải số nguyên tố (chia hết cho {f})."),
            None => format!("{name} = {x} không phải số nguyên tố."),
        });
    }
    Ok(x)
}

/// Dựng khoá nhỏ từ ba chuỗi nhập p, q, e; trả lỗi theo từng ô nếu sai.
pub fn learn_key(p: &str, q: &str, e: &str) -> Result<LearnKey, FieldErrors> {
    let mut errors = FieldErrors::default();
    let p = check_prime(p, "p").map_err(|m| errors.p = Some(m)).ok();
    let q = check_prime(q, "q").map_err(|m| errors.q = Some(m)).ok();
    let e = parse_decimal(e, "e").map_err(|m| errors.e = Some(m)).ok();
    let (Some(p), Some(q), Some(e)) = (p, q, e) else {
        return Err(errors);
    };
    if p == q {
        errors.q = Some("q phải khác p (nếu p = q thì n = p² và φ(n) dễ tính).".into());
    }
    if e < BigUint::from(3u32) {
        errors.e = Some("e phải lớn hơn hoặc bằng 3.".into());
    }
    if errors.any() {
        return Err(errors);
    }
    let one = BigUint::one();
    let (p1, q1) = (&p - &one, &q - &one);
    let lambda = lcm(&p1, &q1);
    let phi = &p1 * &q1;
    // Điều kiện sách giáo khoa 1 < e < φ(n); đồng thời chặn e quá dài làm bảng bình phương-và-nhân phình to.
    if e >= phi {
        errors.e = Some(format!("e phải nhỏ hơn φ(n) = {phi}."));
        return Err(errors);
    }
    let g = gcd(&e, &lambda);
    if !g.is_one() {
        errors.e = Some(format!("gcd(e, λ(n)) = gcd({e}, {lambda}) = {g} ≠ 1 nên e không có nghịch đảo; hãy chọn e khác."));
        return Err(errors);
    }
    let (_, egcd) = egcd_trace(&lambda, &(&e % &lambda));
    let d = mod_floor(&egcd[egcd.len() - 2].t, &lambda);
    let d_phi = modinv(&e, &phi).unwrap_or_default();
    let qinv = modinv(&q, &p).unwrap_or_default();
    Ok(LearnKey { n: &p * &q, dp: &d % &p1, dq: &d % &q1, p, q, e, phi, lambda, d, d_phi, qinv, egcd })
}

/// Chọn ngẫu nhiên p, q trong khoảng [100, 10000) và e nhỏ nhất phù hợp trong {3, 5, 17, 257, 65537}.
pub fn random_small_key() -> (u64, u64, u64) {
    loop {
        let (Some(p), Some(q)) = (random_prime_in(100, 10_000), random_prime_in(100, 10_000)) else {
            continue;
        };
        if p == q {
            continue;
        }
        let lambda = lcm(&BigUint::from(p - 1), &BigUint::from(q - 1));
        if let Some(e) =
            [3u64, 5, 17, 257, 65537].into_iter().find(|&e| gcd(&BigUint::from(e), &lambda).is_one() && BigUint::from(e) < lambda)
        {
            return (p, q, e);
        }
    }
}

/// Đọc thông điệp: số nguyên m < n hoặc đúng một ký tự (lấy mã Unicode).
pub fn parse_message(input: &str, n: &BigUint) -> Result<BigUint, String> {
    let trimmed = input.trim();
    let mut chars = trimmed.chars();
    let m = match (chars.next(), chars.next()) {
        (None, _) => return Err("Hãy nhập một số nguyên hoặc một ký tự.".into()),
        (Some(c), None) if !c.is_ascii_digit() => BigUint::from(c as u32),
        _ => parse_decimal(trimmed, "m").map_err(|_| "Thông điệp phải là số nguyên không âm hoặc đúng một ký tự.".to_string())?,
    };
    if &m >= n {
        return Err(format!("m = {m} phải nhỏ hơn n = {n}; hãy chọn p, q lớn hơn hoặc m nhỏ hơn."));
    }
    Ok(m)
}

/// Các bước giải mã bằng định lý số dư Trung Hoa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrtSteps {
    pub m1: BigUint,
    pub m2: BigUint,
    pub h: BigUint,
    pub m: BigUint,
}

/// Một lượt mã hoá rồi giải mã có ghi vết.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearnCipher {
    pub m: BigUint,
    pub c: BigUint,
    pub decrypted: BigUint,
    pub enc_steps: Vec<SqmRow>,
    pub dec_steps: Vec<SqmRow>,
    pub crt: CrtSteps,
}

pub fn learn_encrypt(key: &LearnKey, m: &BigUint) -> LearnCipher {
    let (c, enc_steps) = square_multiply_trace(m, &key.e, &key.n);
    let (decrypted, dec_steps) = square_multiply_trace(&c, &key.d, &key.n);
    let m1 = c.modpow(&key.dp, &key.p);
    let m2 = c.modpow(&key.dq, &key.q);
    let h = (&key.qinv * ((&m1 + &key.p - (&m2 % &key.p)) % &key.p)) % &key.p;
    let crt_m = &m2 + &h * &key.q;
    LearnCipher { m: m.clone(), c, decrypted, enc_steps, dec_steps, crt: CrtSteps { m1, m2, h, m: crt_m } }
}

/// Mô tả ngắn một số: thêm ký tự tương ứng nếu là mã Unicode in được.
pub fn describe_char(m: &BigUint) -> Option<char> {
    m.to_u32().and_then(char::from_u32).filter(|c| !c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(x: u64) -> BigUint {
        BigUint::from(x)
    }

    #[test]
    fn textbook_example() {
        let k = learn_key("61", "53", "17").unwrap();
        assert_eq!((k.n.clone(), k.phi.clone(), k.lambda.clone()), (b(3233), b(3120), b(780)));
        assert_eq!(k.d, b(413));
        assert_eq!(k.d_phi, b(2753));
        assert_eq!((k.dp.clone(), k.dq.clone(), k.qinv.clone()), (b(53), b(49), b(38)));
        let run = learn_encrypt(&k, &b(65));
        assert_eq!(run.c, b(2790));
        assert_eq!(run.decrypted, b(65));
        assert_eq!(run.crt.m, b(65));
        assert_eq!(run.enc_steps.len(), 5, "17 = 10001₂");
    }

    #[test]
    fn stallings_example() {
        let k = learn_key("17", "11", "7").unwrap();
        assert_eq!(k.n, b(187));
        assert_eq!(k.d_phi, b(23));
        let run = learn_encrypt(&k, &b(88));
        assert_eq!(run.c, b(11));
        assert_eq!(run.decrypted, b(88));
    }

    #[test]
    fn every_message_roundtrips_on_small_keys() {
        for (_, p, q, e) in PRESETS {
            let k = learn_key(&p.to_string(), &q.to_string(), &e.to_string()).unwrap();
            let n: u64 = k.n.clone().try_into().unwrap();
            for m in (0..n).step_by((n / 300).max(1) as usize) {
                let run = learn_encrypt(&k, &b(m));
                assert_eq!(run.decrypted, b(m));
                assert_eq!(run.crt.m, b(m));
            }
        }
    }

    #[test]
    fn clear_errors() {
        let err = learn_key("91", "abc", "17").unwrap_err();
        assert!(err.p.unwrap().contains("chia hết cho 7"));
        assert!(err.q.unwrap().contains("chữ số"));
        let err = learn_key("61", "61", "17").unwrap_err();
        assert!(err.q.is_some());
        let err = learn_key("61", "53", "5").unwrap_err();
        assert!(err.e.unwrap().contains("≠ 1"));
        assert!(learn_key("2", "53", "17").unwrap_err().p.is_some());
        assert!(learn_key("1000000000039", "53", "17").unwrap_err().p.is_some());
        assert!(learn_key("", "53", "17").unwrap_err().p.is_some());
        assert!(learn_key("61", "53", "3121").unwrap_err().e.unwrap().contains("φ(n)"));
        assert!(learn_key("61", "53", &"9".repeat(5000)).unwrap_err().e.is_some());
    }

    #[test]
    fn message_parsing() {
        let n = b(3233);
        assert_eq!(parse_message("65", &n).unwrap(), b(65));
        assert_eq!(parse_message("A", &n).unwrap(), b(65));
        assert_eq!(parse_message("7", &n).unwrap(), b(7));
        assert!(parse_message("3233", &n).is_err());
        assert!(parse_message("ab", &n).is_err());
        assert!(parse_message("", &n).is_err());
        assert!(parse_message("ệ", &n).is_err(), "mã 7879 lớn hơn n");
        assert_eq!(describe_char(&b(65)), Some('A'));
    }

    #[test]
    fn random_key_is_valid() {
        for _ in 0..10 {
            let (p, q, e) = random_small_key();
            assert!(learn_key(&p.to_string(), &q.to_string(), &e.to_string()).is_ok());
        }
    }
}
