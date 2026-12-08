//! DES (FIPS 46-3) và 3DES EDE (NIST SP 800-67), tự cài đặt cho mục đích học tập.
//!
//! Quy ước đánh số bit giống chuẩn: bit 1 là bit trái nhất (bit có trọng số cao nhất).
//! Khối 64 bit được biểu diễn bằng `u64` big-endian.

use std::sync::OnceLock;

/// Hoán vị đầu IP.
pub const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33,
    25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

/// Hoán vị cuối FP = IP⁻¹.
pub const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12,
    52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

/// Mở rộng E: 32 bit thành 48 bit.
pub const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25,
    26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

/// Hoán vị P sau các S-box.
pub const P: [u8; 32] = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25];

/// Lựa chọn hoán vị PC-1: bỏ 8 bit chẵn lẻ, còn 56 bit.
pub const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7,
    62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
];

/// Lựa chọn hoán vị PC-2: 56 bit thành khoá con 48 bit.
pub const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44,
    49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

/// Số bit dịch vòng trái của C và D ở mỗi vòng.
pub const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

/// Tám S-box, mỗi hộp 4 hàng × 16 cột.
pub const SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15,
        12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1,
        5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11,
        1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13,
        15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15,
        9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7,
        0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14,
        10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0,
        6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

/// Hoán vị tổng quát: bit thứ `i` của đầu ra là bit `table[i]` của đầu vào dài `in_bits` bit.
pub fn permute(input: u64, in_bits: u32, table: &[u8]) -> u64 {
    table.iter().fold(0u64, |out, &p| (out << 1) | ((input >> (in_bits - p as u32)) & 1))
}

/// Tra S-box thứ `i` với 6 bit đầu vào: bit ngoài cùng chọn hàng, 4 bit giữa chọn cột.
pub fn sbox_lookup(i: usize, six: u8) -> u8 {
    let row = ((six >> 4) & 2) | (six & 1);
    let col = (six >> 1) & 0xf;
    SBOX[i][(row * 16 + col) as usize]
}

/// Các giá trị trung gian của hàm f trong một vòng.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FDetail {
    /// E(R), 48 bit.
    pub expanded: u64,
    /// E(R) ⊕ K, 48 bit.
    pub xored: u64,
    /// Ghép 8 đầu ra S-box, 32 bit (trước P).
    pub sbox_out: u32,
    /// Đầu ra f sau hoán vị P.
    pub output: u32,
}

/// Hàm f tính theo đúng định nghĩa chuẩn, trả về mọi bước trung gian.
pub fn f_detailed(r: u32, subkey: u64) -> FDetail {
    let expanded = permute(r as u64, 32, &E);
    let xored = expanded ^ subkey;
    let sbox_out = (0..8).fold(0u32, |acc, i| (acc << 4) | sbox_lookup(i, ((xored >> (42 - 6 * i)) & 0x3f) as u8) as u32);
    let output = permute(sbox_out as u64, 32, &P) as u32;
    FDetail { expanded, xored, sbox_out, output }
}

/// Bảng gộp S-box và P (P tuyến tính theo bit nên P(a | b) = P(a) | P(b)), giúp mã hoá tệp nhanh hơn.
fn sp_tables() -> &'static [[u32; 64]; 8] {
    static SP: OnceLock<[[u32; 64]; 8]> = OnceLock::new();
    SP.get_or_init(|| {
        let mut t = [[0u32; 64]; 8];
        for (i, row) in t.iter_mut().enumerate() {
            for (six, v) in row.iter_mut().enumerate() {
                let s = (sbox_lookup(i, six as u8) as u64) << (28 - 4 * i);
                *v = permute(s, 32, &P) as u32;
            }
        }
        t
    })
}

/// Hàm f bản nhanh, cho kết quả trùng với [`f_detailed`].
fn f_fast(r: u32, subkey: u64, sp: &[[u32; 64]; 8]) -> u32 {
    // Chuỗi 34 bit [b32, b1, …, b32, b1]: nhóm 6 bit thứ i của E(R) bắt đầu ở vị trí 4i.
    let x = ((r as u64 & 1) << 33) | ((r as u64) << 1) | (r as u64 >> 31);
    let mut out = 0u32;
    for (i, table) in sp.iter().enumerate() {
        let six = ((x >> (28 - 4 * i)) ^ (subkey >> (42 - 6 * i))) & 0x3f;
        out |= table[six as usize];
    }
    out
}

/// Sinh 16 khoá con 48 bit từ khoá 64 bit.
pub fn key_schedule(key: u64) -> [u64; 16] {
    let cd = permute(key, 64, &PC1);
    let (mut c, mut d) = ((cd >> 28) as u32, (cd & 0x0fff_ffff) as u32);
    let rot = |v: u32, n: u32| ((v << n) | (v >> (28 - n))) & 0x0fff_ffff;
    let mut keys = [0u64; 16];
    for (k, &s) in keys.iter_mut().zip(SHIFTS.iter()) {
        c = rot(c, s);
        d = rot(d, s);
        *k = permute(((c as u64) << 28) | d as u64, 56, &PC2);
    }
    keys
}

/// Một khoá DES đã lập lịch.
#[derive(Clone)]
pub struct Des {
    subkeys: [u64; 16],
}

impl Des {
    /// Khoá phải dài đúng 8 byte (bit chẵn lẻ bị bỏ qua).
    pub fn new(key: &[u8; 8]) -> Self {
        Self { subkeys: key_schedule(u64::from_be_bytes(*key)) }
    }

    pub fn subkeys(&self) -> &[u64; 16] {
        &self.subkeys
    }

    /// Khoá yếu: 16 khoá con giống hệt nhau nên mã hoá hai lần ra lại bản rõ.
    pub fn is_weak(&self) -> bool {
        self.subkeys.iter().all(|&k| k == self.subkeys[0])
    }

    fn crypt(&self, block: u64, decrypt: bool) -> u64 {
        let sp = sp_tables();
        let ip = permute(block, 64, &IP);
        let (mut l, mut r) = ((ip >> 32) as u32, ip as u32);
        for i in 0..16 {
            let k = if decrypt { self.subkeys[15 - i] } else { self.subkeys[i] };
            let next = l ^ f_fast(r, k, sp);
            l = r;
            r = next;
        }
        permute(((r as u64) << 32) | l as u64, 64, &FP)
    }

    pub fn encrypt_u64(&self, block: u64) -> u64 {
        self.crypt(block, false)
    }

    pub fn decrypt_u64(&self, block: u64) -> u64 {
        self.crypt(block, true)
    }

    pub fn encrypt_block(&self, block: &mut [u8]) {
        let v = self.encrypt_u64(read_u64(block));
        block.copy_from_slice(&v.to_be_bytes());
    }

    pub fn decrypt_block(&self, block: &mut [u8]) {
        let v = self.decrypt_u64(read_u64(block));
        block.copy_from_slice(&v.to_be_bytes());
    }
}

fn read_u64(block: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&block[..8]);
    u64::from_be_bytes(b)
}

/// 3DES EDE: C = E_K3(D_K2(E_K1(P))). Khoá 16 byte dùng K3 = K1 (keying option 2).
#[derive(Clone)]
pub struct TripleDes {
    k1: Des,
    k2: Des,
    k3: Des,
}

impl TripleDes {
    /// Trả `None` nếu khoá không dài 16 hoặc 24 byte.
    pub fn new(key: &[u8]) -> Option<Self> {
        let part = |i: usize| -> Des {
            let mut k = [0u8; 8];
            k.copy_from_slice(&key[i * 8..i * 8 + 8]);
            Des::new(&k)
        };
        match key.len() {
            16 => Some(Self { k1: part(0), k2: part(1), k3: part(0) }),
            24 => Some(Self { k1: part(0), k2: part(1), k3: part(2) }),
            _ => None,
        }
    }

    pub fn encrypt_block(&self, block: &mut [u8]) {
        let v = self.k3.encrypt_u64(self.k2.decrypt_u64(self.k1.encrypt_u64(read_u64(block))));
        block.copy_from_slice(&v.to_be_bytes());
    }

    pub fn decrypt_block(&self, block: &mut [u8]) {
        let v = self.k1.decrypt_u64(self.k2.encrypt_u64(self.k3.decrypt_u64(read_u64(block))));
        block.copy_from_slice(&v.to_be_bytes());
    }
}

/// Trạng thái sau một vòng DES. Vòng 0 là trạng thái ngay sau IP (chưa có f).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DesRound {
    pub l: u32,
    pub r: u32,
    /// Khoá con dùng ở vòng này (0 với vòng 0).
    pub subkey: u64,
    /// Chi tiết hàm f(R_{i-1}, K_i) (mặc định với vòng 0).
    pub f: FDetail,
}

/// Toàn bộ quá trình mã hoá một khối DES.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesTrace {
    pub input: u64,
    pub subkeys: [u64; 16],
    /// Khối sau IP.
    pub ip: u64,
    /// 17 phần tử: vòng 0 (sau IP) đến vòng 16.
    pub rounds: Vec<DesRound>,
    /// R16 ‖ L16 trước hoán vị cuối.
    pub preoutput: u64,
    pub output: u64,
}

/// Mã hoá một khối và ghi lại mọi giá trị trung gian.
pub fn trace(block: u64, key: u64) -> DesTrace {
    let subkeys = key_schedule(key);
    let ip = permute(block, 64, &IP);
    let (mut l, mut r) = ((ip >> 32) as u32, ip as u32);
    let mut rounds = vec![DesRound { l, r, ..Default::default() }];
    for &k in &subkeys {
        let f = f_detailed(r, k);
        let next = l ^ f.output;
        l = r;
        r = next;
        rounds.push(DesRound { l, r, subkey: k, f });
    }
    let preoutput = ((r as u64) << 32) | l as u64;
    DesTrace { input: block, subkeys, ip, rounds, preoutput, output: permute(preoutput, 64, &FP) }
}

/// Khoá con 48 bit dạng 8 nhóm 6 bit, như cách trình bày trong tài liệu.
pub fn subkey_bits(k: u64) -> String {
    (0..8).map(|i| format!("{:06b}", (k >> (42 - 6 * i)) & 0x3f)).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fp_is_inverse_of_ip() {
        for i in 0..64 {
            assert_eq!(IP[FP[i] as usize - 1] as usize, i + 1);
        }
    }

    #[test]
    fn fast_f_matches_definition() {
        let sp = sp_tables();
        let mut x = 0x1234_5678_9abc_def0u64;
        for _ in 0..2000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let r = x as u32;
            let k = x >> 16;
            assert_eq!(f_fast(r, k, sp), f_detailed(r, k).output);
        }
    }

    #[test]
    fn grabbe_subkeys_and_rounds() {
        let t = trace(0x0123_4567_89AB_CDEF, 0x1334_5779_9BBC_DFF1);
        assert_eq!(subkey_bits(t.subkeys[0]), "000110 110000 001011 101111 111111 000111 000001 110010");
        assert_eq!(subkey_bits(t.subkeys[15]), "110010 110011 110110 001011 000011 100001 011111 110101");
        assert_eq!(t.ip, 0xcc00_ccff_f0aa_f0aa);
        assert_eq!(t.rounds[1].r, 0xef4a_6544);
        assert_eq!(t.preoutput, 0x0a4c_d995_4342_3234);
        assert_eq!(t.output, 0x85e8_1354_0f0a_b405);
    }

    #[test]
    fn weak_key_detection() {
        assert!(Des::new(&[0x01; 8]).is_weak());
        assert!(Des::new(&[0xfe; 8]).is_weak());
        assert!(!Des::new(&0x1334_5779_9BBC_DFF1u64.to_be_bytes()).is_weak());
    }
}
