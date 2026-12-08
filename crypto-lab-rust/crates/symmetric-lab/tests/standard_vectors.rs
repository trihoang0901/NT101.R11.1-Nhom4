//! Vector chuẩn: FIPS 197 (Phụ lục B, C), NIST SP 800-38A (F.1, F.2, F.5), DES Grabbe/SP 800-17, 3DES SP 800-67.

use lab_common::bytes::{from_hex, to_hex};
use symmetric_lab::aes::{self, Aes};
use symmetric_lab::cipher::{Algorithm, Cipher, CryptoError, Mode};
use symmetric_lab::des::{self, Des, TripleDes};
use symmetric_lab::modes;

fn h(s: &str) -> Vec<u8> {
    from_hex(s).unwrap()
}

fn block16(s: &str) -> [u8; 16] {
    h(s).try_into().unwrap()
}

#[test]
fn fips197_appendix_c() {
    let pt = "00112233445566778899aabbccddeeff";
    for (key, ct) in [
        ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
        ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"),
    ] {
        let aes = Aes::new(&h(key)).unwrap();
        let mut b = h(pt);
        aes.encrypt_block(&mut b);
        assert_eq!(to_hex(&b), ct, "khoá {key}");
        aes.decrypt_block(&mut b);
        assert_eq!(to_hex(&b), pt);
    }
}

#[test]
fn fips197_appendix_b_trace() {
    let t = aes::trace(&block16("3243f6a8885a308d313198a2e0370734"), &h("2b7e151628aed2a6abf7158809cf4f3c")).unwrap();
    assert_eq!(t.rounds.len(), 11);
    let r1 = &t.rounds[1];
    assert_eq!(to_hex(&r1.start), "193de3bea0f4e22b9ac68d2ae9f84808");
    let names: Vec<_> = r1.steps.iter().map(|s| s.0.name()).collect();
    assert_eq!(names, ["SubBytes", "ShiftRows", "MixColumns", "AddRoundKey"]);
    assert_eq!(to_hex(&r1.steps[0].1), "d42711aee0bf98f1b8b45de51e415230");
    assert_eq!(to_hex(&r1.steps[1].1), "d4bf5d30e0b452aeb84111f11e2798e5");
    assert_eq!(to_hex(&r1.steps[2].1), "046681e5e0cb199a48f8d37a2806264c");
    assert_eq!(to_hex(&t.round_keys[1]), "a0fafe1788542cb123a339392a6c7605");
    assert_eq!(t.rounds[10].steps.len(), 3, "vòng cuối không có MixColumns");
    assert_eq!(to_hex(&t.output), "3925841d02dc09fbdc118597196a0b32");
}

const SP_PLAIN: &str = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
const KEY128: &str = "2b7e151628aed2a6abf7158809cf4f3c";
const KEY256: &str = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";

fn sp800_38a(algorithm: Algorithm, key: &str, mode: Mode, iv: &str, expected: &str) {
    let cipher = Cipher::new(algorithm, &h(key)).unwrap();
    let ct = modes::encrypt(&cipher, mode, &h(iv), &h(SP_PLAIN)).unwrap();
    // ECB và CBC thêm một khối đệm; 64 byte đầu phải trùng vector chuẩn (vốn không đệm).
    assert_eq!(to_hex(&ct[..64]), expected, "{} {}", algorithm.label(), mode.label());
    assert_eq!(ct.len(), if mode.padded() { 80 } else { 64 });
    assert_eq!(to_hex(&modes::decrypt(&cipher, mode, &h(iv), &ct).unwrap()), SP_PLAIN);
}

#[test]
fn sp800_38a_f1_ecb() {
    sp800_38a(Algorithm::Aes128, KEY128, Mode::Ecb, "", "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4");
    sp800_38a(Algorithm::Aes256, KEY256, Mode::Ecb, "", "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870b6ed21b99ca6f4f9f153e7b1beafed1d23304b7a39f9f3ff067d8d8f9e24ecc7");
}

#[test]
fn sp800_38a_f2_cbc() {
    let iv = "000102030405060708090a0b0c0d0e0f";
    sp800_38a(Algorithm::Aes128, KEY128, Mode::Cbc, iv, "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7");
    sp800_38a(Algorithm::Aes256, KEY256, Mode::Cbc, iv, "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b");
}

#[test]
fn sp800_38a_f5_ctr() {
    let ctr = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
    sp800_38a(Algorithm::Aes128, KEY128, Mode::Ctr, ctr, "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee");
    sp800_38a(Algorithm::Aes256, KEY256, Mode::Ctr, ctr, "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6");
}

#[test]
fn des_grabbe_example() {
    // J. Orlin Grabbe, "The DES Algorithm Illustrated".
    let des = Des::new(&h("133457799BBCDFF1").try_into().unwrap());
    let mut b = h("0123456789ABCDEF");
    des.encrypt_block(&mut b);
    assert_eq!(to_hex(&b), "85e813540f0ab405");
    des.decrypt_block(&mut b);
    assert_eq!(to_hex(&b), "0123456789abcdef");
    let t = des::trace(0x0123_4567_89AB_CDEF, 0x1334_5779_9BBC_DFF1);
    assert_eq!(t.rounds.len(), 17);
    assert_eq!(t.rounds[16].l, 0x4342_3234);
    assert_eq!(t.rounds[16].r, 0x0a4c_d995);
}

#[test]
fn des_nist_known_answers() {
    // NIST SP 800-17 Bảng A.1, A.2 và ví dụ "Now is the time for all " của FIPS 81.
    for (k, p, c) in [
        ("0101010101010101", "8000000000000000", "95f8a5e5dd31d900"),
        ("0101010101010101", "4000000000000000", "dd7f121ca5015619"),
        ("0101010101010101", "0000000000000001", "166b40b44aba4bd6"),
        ("8001010101010101", "0000000000000000", "95a8d72813daa94d"),
        ("4001010101010101", "0000000000000000", "0eec1487dd8c26d5"),
        ("0123456789abcdef", "4e6f772069732074", "3fa40e8a984d4815"),
        ("0e329232ea6d0d73", "8787878787878787", "0000000000000000"),
    ] {
        let des = Des::new(&h(k).try_into().unwrap());
        let mut b = h(p);
        des.encrypt_block(&mut b);
        assert_eq!(to_hex(&b), c, "khoá {k}");
        des.decrypt_block(&mut b);
        assert_eq!(to_hex(&b), p);
    }
}

#[test]
fn triple_des_sp800_67_example() {
    // NIST SP 800-67 Rev.1 Phụ lục B: ba khoá khác nhau, chế độ ECB, bản rõ "The qufck brown fox jump".
    let key = h("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123");
    let cipher = Cipher::new(Algorithm::TripleDes, &key).unwrap();
    let ct = modes::encrypt(&cipher, Mode::Ecb, &[], b"The qufck brown fox jump").unwrap();
    assert_eq!(to_hex(&ct[..24]), "a826fd8ce53b855fcce21c8112256fe668d5c05dd9b6b900");
    // K1 = K2 = K3 suy biến thành DES đơn.
    let k = h("133457799BBCDFF1");
    let t = TripleDes::new(&[k.clone(), k.clone(), k].concat()).unwrap();
    let mut b = h("0123456789ABCDEF");
    t.encrypt_block(&mut b);
    assert_eq!(to_hex(&b), "85e813540f0ab405");
}

#[test]
fn wrong_key_and_iv_lengths_are_rejected() {
    for algorithm in Algorithm::ALL {
        for len in [0, 7, 9, 15, 17, 23, 25, 31, 33, 64] {
            let valid = match algorithm {
                Algorithm::TripleDes => len == 16 || len == 24,
                a => len == a.key_len(),
            };
            let r = Cipher::new(algorithm, &vec![0u8; len]);
            assert_eq!(r.is_ok(), valid, "{} dài {len}", algorithm.label());
            if let Err(e) = r {
                assert_eq!(e, CryptoError::KeyLength { algorithm, got: len });
            }
        }
    }
    let c = Cipher::new(Algorithm::Aes128, &[0; 16]).unwrap();
    assert_eq!(modes::encrypt(&c, Mode::Cbc, &[0; 8], b"x"), Err(CryptoError::IvLength { expected: 16, got: 8 }));
    assert!(modes::encrypt(&c, Mode::Ecb, &[], b"x").is_ok(), "ECB bỏ qua IV");
}
