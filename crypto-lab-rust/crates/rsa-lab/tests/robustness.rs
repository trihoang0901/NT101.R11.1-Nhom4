//! Dữ liệu hỏng hoặc ngẫu nhiên phải trả lỗi, không được panic.

use lab_common::rng;
use num_bigint::BigUint;
use rsa_lab::der::{parse_pem, parse_pkcs1_private, parse_pkcs1_public, parse_pkcs8, parse_spki, private_pem, KeyEncoding};
use rsa_lab::key::PrivateKey;
use rsa_lab::padding::{decrypt, Padding};
use rsa_lab::signature::verify;

fn small_key() -> PrivateKey {
    // Khoá 64 bit đủ lớn cho RSA thuần, quá nhỏ cho OAEP/PKCS#1 v1.5 (phải báo lỗi, không panic).
    PrivateKey::from_primes(BigUint::from(4_294_967_291u64), BigUint::from(4_294_967_279u64), BigUint::from(65537u32)).unwrap()
}

#[test]
fn random_der_and_pem_never_panic() {
    for len in 0..200 {
        let der = rng::bytes(len);
        let _ = parse_pkcs1_public(&der);
        let _ = parse_spki(&der);
        let _ = parse_pkcs1_private(&der);
        let _ = parse_pkcs8(&der);
    }
    let good = private_pem(&small_key(), KeyEncoding::Pkcs8);
    for cut in 0..good.len() {
        if good.is_char_boundary(cut) {
            let _ = parse_pem(&good[..cut]);
        }
    }
    for text in ["", "-----BEGIN ", "-----BEGIN -----", "-----BEGIN PRIVATE KEY-----\n@@@\n-----END PRIVATE KEY-----", "-----BEGIN ẞ-----"] {
        assert!(parse_pem(text).is_err(), "{text:?}");
    }
}

#[test]
fn tiny_key_and_garbage_ciphertext_report_errors() {
    let key = small_key();
    let k = key.size_bytes();
    for padding in [Padding::Oaep, Padding::Pkcs1v15, Padding::Raw] {
        assert!(decrypt(&key, &[], padding, b"").is_err());
        assert!(decrypt(&key, &vec![0xff; k], padding, b"").is_err());
        for _ in 0..50 {
            let _ = decrypt(&key, &rng::bytes(k * 2), padding, b"");
        }
    }
    let pk = key.public();
    assert!(rsa_lab::padding::encrypt(&pk, b"x", Padding::Oaep, b"").is_err());
    assert!(verify(&pk, b"m", &[]).map_or(true, |v| !v.valid));
    assert!(verify(&pk, b"m", &rng::bytes(k + 3)).map_or(true, |v| !v.valid));
}
