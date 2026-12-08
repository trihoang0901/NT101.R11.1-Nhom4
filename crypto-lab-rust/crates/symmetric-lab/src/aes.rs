//! AES-128/192/256 theo FIPS 197, tự cài đặt cho mục đích học tập.
//!
//! Trạng thái 4×4 byte được lưu theo cột như chuẩn: `state[r + 4c]` là hàng `r`, cột `c`.
//! S-box không chép bảng hằng mà sinh từ nghịch đảo nhân trong GF(2⁸) và phép biến đổi affine.

use std::sync::OnceLock;

/// Nhân hai phần tử GF(2⁸) theo đa thức tối giản x⁸ + x⁴ + x³ + x + 1 (0x11b).
pub fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

/// Nghịch đảo nhân trong GF(2⁸): a⁻¹ = a²⁵⁴ (quy ước 0⁻¹ = 0).
pub fn ginv(a: u8) -> u8 {
    // 254 = 0b11111110: bình phương và nhân liên tiếp.
    let mut result = 1u8;
    let mut base = a;
    let mut e = 254u32;
    while e > 0 {
        if e & 1 == 1 {
            result = gmul(result, base);
        }
        base = gmul(base, base);
        e >>= 1;
    }
    if a == 0 {
        0
    } else {
        result
    }
}

/// Phép affine của SubBytes: b ⊕ rotl(b,1) ⊕ rotl(b,2) ⊕ rotl(b,3) ⊕ rotl(b,4) ⊕ 0x63.
fn affine(b: u8) -> u8 {
    b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63
}

/// Các bảng tra được tính một lần khi dùng lần đầu.
pub struct Tables {
    pub sbox: [u8; 256],
    pub inv_sbox: [u8; 256],
    mul: [[u8; 256]; 6],
}

const MUL_FACTORS: [u8; 6] = [2, 3, 9, 11, 13, 14];

pub fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut sbox = [0u8; 256];
        let mut inv_sbox = [0u8; 256];
        for x in 0..=255u8 {
            let s = affine(ginv(x));
            sbox[x as usize] = s;
            inv_sbox[s as usize] = x;
        }
        let mut mul = [[0u8; 256]; 6];
        for (row, &f) in mul.iter_mut().zip(MUL_FACTORS.iter()) {
            for x in 0..=255u8 {
                row[x as usize] = gmul(x, f);
            }
        }
        Tables { sbox, inv_sbox, mul }
    })
}

/// Một khối trạng thái AES.
pub type State = [u8; 16];

pub fn sub_bytes(s: &mut State) {
    let t = tables();
    s.iter_mut().for_each(|b| *b = t.sbox[*b as usize]);
}

pub fn inv_sub_bytes(s: &mut State) {
    let t = tables();
    s.iter_mut().for_each(|b| *b = t.inv_sbox[*b as usize]);
}

/// Hàng r dịch vòng trái r ô.
pub fn shift_rows(s: &mut State) {
    let old = *s;
    for r in 1..4 {
        for c in 0..4 {
            s[r + 4 * c] = old[r + 4 * ((c + r) % 4)];
        }
    }
}

pub fn inv_shift_rows(s: &mut State) {
    let old = *s;
    for r in 1..4 {
        for c in 0..4 {
            s[r + 4 * ((c + r) % 4)] = old[r + 4 * c];
        }
    }
}

/// Nhân mỗi cột với ma trận hệ số; `coef` là chỉ số bảng nhân cho hàng đầu của ma trận vòng.
fn mix_with(s: &mut State, coef: [usize; 4]) {
    let t = tables();
    let m = |k: usize, x: u8| if k == usize::MAX { x } else { t.mul[k][x as usize] };
    for c in 0..4 {
        let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        for r in 0..4 {
            s[4 * c + r] = (0..4).fold(0u8, |acc, j| acc ^ m(coef[(j + 4 - r) % 4], a[j]));
        }
    }
}

const ONE: usize = usize::MAX;

/// MixColumns: hàng đầu ma trận là (2, 3, 1, 1), các hàng sau dịch vòng phải.
pub fn mix_columns(s: &mut State) {
    mix_with(s, [0, 1, ONE, ONE]);
}

/// InvMixColumns: hàng đầu ma trận là (14, 11, 13, 9).
pub fn inv_mix_columns(s: &mut State) {
    mix_with(s, [5, 3, 4, 2]);
}

pub fn add_round_key(s: &mut State, k: &State) {
    s.iter_mut().zip(k).for_each(|(a, b)| *a ^= b);
}

/// KeyExpansion: trả về Nr + 1 khoá vòng 16 byte. Khoá phải dài 16, 24 hoặc 32 byte.
pub fn key_expansion(key: &[u8]) -> Option<Vec<State>> {
    if !matches!(key.len(), 16 | 24 | 32) {
        return None;
    }
    let t = tables();
    let nk = key.len() / 4;
    let nr = nk + 6;
    let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| [c[0], c[1], c[2], c[3]]).collect();
    let mut rcon = 1u8;
    for i in nk..4 * (nr + 1) {
        let mut temp = w[i - 1];
        if i % nk == 0 {
            temp.rotate_left(1);
            temp.iter_mut().for_each(|b| *b = t.sbox[*b as usize]);
            temp[0] ^= rcon;
            rcon = gmul(rcon, 2);
        } else if nk > 6 && i % nk == 4 {
            temp.iter_mut().for_each(|b| *b = t.sbox[*b as usize]);
        }
        let prev = w[i - nk];
        w.push([prev[0] ^ temp[0], prev[1] ^ temp[1], prev[2] ^ temp[2], prev[3] ^ temp[3]]);
    }
    Some(
        w.chunks(4)
            .map(|ws| {
                let mut k = [0u8; 16];
                for (c, word) in ws.iter().enumerate() {
                    k[4 * c..4 * c + 4].copy_from_slice(word);
                }
                k
            })
            .collect(),
    )
}

/// Khoá AES đã mở rộng.
#[derive(Clone)]
pub struct Aes {
    round_keys: Vec<State>,
}

impl Aes {
    /// Trả `None` nếu khoá không dài 16, 24 hoặc 32 byte.
    pub fn new(key: &[u8]) -> Option<Self> {
        key_expansion(key).map(|round_keys| Self { round_keys })
    }

    /// Số vòng Nr (10, 12 hoặc 14).
    pub fn rounds(&self) -> usize {
        self.round_keys.len() - 1
    }

    pub fn round_keys(&self) -> &[State] {
        &self.round_keys
    }

    pub fn encrypt_state(&self, s: &mut State) {
        let nr = self.rounds();
        add_round_key(s, &self.round_keys[0]);
        for round in 1..nr {
            sub_bytes(s);
            shift_rows(s);
            mix_columns(s);
            add_round_key(s, &self.round_keys[round]);
        }
        sub_bytes(s);
        shift_rows(s);
        add_round_key(s, &self.round_keys[nr]);
    }

    pub fn decrypt_state(&self, s: &mut State) {
        let nr = self.rounds();
        add_round_key(s, &self.round_keys[nr]);
        for round in (1..nr).rev() {
            inv_shift_rows(s);
            inv_sub_bytes(s);
            add_round_key(s, &self.round_keys[round]);
            inv_mix_columns(s);
        }
        inv_shift_rows(s);
        inv_sub_bytes(s);
        add_round_key(s, &self.round_keys[0]);
    }

    pub fn encrypt_block(&self, block: &mut [u8]) {
        let mut s = to_state(block);
        self.encrypt_state(&mut s);
        block[..16].copy_from_slice(&s);
    }

    pub fn decrypt_block(&self, block: &mut [u8]) {
        let mut s = to_state(block);
        self.decrypt_state(&mut s);
        block[..16].copy_from_slice(&s);
    }
}

fn to_state(block: &[u8]) -> State {
    let mut s = [0u8; 16];
    s.copy_from_slice(&block[..16]);
    s
}

/// Tên bước con trong một vòng AES.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    SubBytes,
    ShiftRows,
    MixColumns,
    AddRoundKey,
}

impl Step {
    pub fn name(self) -> &'static str {
        match self {
            Step::SubBytes => "SubBytes",
            Step::ShiftRows => "ShiftRows",
            Step::MixColumns => "MixColumns",
            Step::AddRoundKey => "AddRoundKey",
        }
    }
}

/// Một vòng trong bản ghi: trạng thái đầu vòng và trạng thái sau từng bước con.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundTrace {
    pub start: State,
    pub steps: Vec<(Step, State)>,
}

impl RoundTrace {
    pub fn end(&self) -> State {
        self.steps.last().map_or(self.start, |s| s.1)
    }
}

/// Bản ghi toàn bộ quá trình mã hoá một khối AES.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTrace {
    pub round_keys: Vec<State>,
    /// Nr + 1 phần tử: vòng 0 chỉ có AddRoundKey, vòng cuối không có MixColumns.
    pub rounds: Vec<RoundTrace>,
    pub output: State,
}

/// Mã hoá một khối và ghi lại trạng thái sau mỗi bước con. Trả `None` nếu khoá sai độ dài.
pub fn trace(block: &State, key: &[u8]) -> Option<AesTrace> {
    let aes = Aes::new(key)?;
    let nr = aes.rounds();
    let mut s = *block;
    let mut rounds = Vec::with_capacity(nr + 1);
    for round in 0..=nr {
        let start = s;
        let mut steps = Vec::new();
        let mut apply = |step: Step, s: &mut State| {
            match step {
                Step::SubBytes => sub_bytes(s),
                Step::ShiftRows => shift_rows(s),
                Step::MixColumns => mix_columns(s),
                Step::AddRoundKey => add_round_key(s, &aes.round_keys[round]),
            }
            steps.push((step, *s));
        };
        if round > 0 {
            apply(Step::SubBytes, &mut s);
            apply(Step::ShiftRows, &mut s);
            if round < nr {
                apply(Step::MixColumns, &mut s);
            }
        }
        apply(Step::AddRoundKey, &mut s);
        rounds.push(RoundTrace { start, steps });
    }
    Some(AesTrace { round_keys: aes.round_keys, rounds, output: s })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbox_known_entries_and_inverse() {
        let t = tables();
        assert_eq!(t.sbox[0x00], 0x63);
        assert_eq!(t.sbox[0x01], 0x7c);
        assert_eq!(t.sbox[0x53], 0xed);
        assert_eq!(t.sbox[0xff], 0x16);
        for x in 0..256 {
            assert_eq!(t.inv_sbox[t.sbox[x] as usize] as usize, x);
        }
    }

    #[test]
    fn gf_multiplication_examples() {
        // FIPS 197 mục 4.2: {57} • {83} = {c1}, {57} • {13} = {fe}.
        assert_eq!(gmul(0x57, 0x83), 0xc1);
        assert_eq!(gmul(0x57, 0x13), 0xfe);
        for a in 1..=255u8 {
            assert_eq!(gmul(a, ginv(a)), 1);
        }
    }

    #[test]
    fn mix_columns_roundtrip() {
        let mut s: State = core::array::from_fn(|i| (i * 37 + 5) as u8);
        let orig = s;
        mix_columns(&mut s);
        inv_mix_columns(&mut s);
        assert_eq!(s, orig);
        shift_rows(&mut s);
        inv_shift_rows(&mut s);
        assert_eq!(s, orig);
    }

    #[test]
    fn key_expansion_last_word_fips_a1() {
        // FIPS 197 Phụ lục A.1: w43 = b6630ca6.
        let key = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c];
        let rk = key_expansion(&key).unwrap();
        assert_eq!(rk.len(), 11);
        assert_eq!(&rk[10][12..], &[0xb6, 0x63, 0x0c, 0xa6]);
        assert!(key_expansion(&[0; 15]).is_none());
    }
}
