//! Đối chiếu chéo ngẫu nhiên với RustCrypto (chỉ dùng trong kiểm thử) cho mọi thuật toán, chế độ và độ dài.

use cipher::block_padding::Pkcs7;
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit, KeyIvInit, StreamCipher};
use lab_common::rng;
use symmetric_lab::cipher::{Algorithm, Cipher, CryptoError, Mode};
use symmetric_lab::modes::{self, Stream};

/// Mã hoá bằng RustCrypto theo đúng chế độ, ECB/CBC có PKCS#7.
macro_rules! reference {
    ($block:ty, $ctr:ident, $mode:expr, $key:expr, $iv:expr, $data:expr) => {
        match $mode {
            Mode::Ecb => ecb::Encryptor::<$block>::new_from_slice($key).unwrap().encrypt_padded_vec_mut::<Pkcs7>($data),
            Mode::Cbc => cbc::Encryptor::<$block>::new_from_slices($key, $iv).unwrap().encrypt_padded_vec_mut::<Pkcs7>($data),
            Mode::Ctr => {
                let mut buf = $data.to_vec();
                ctr::$ctr::<$block>::new_from_slices($key, $iv).unwrap().apply_keystream(&mut buf);
                buf
            }
        }
    };
}

/// Giải mã bằng RustCrypto (để kiểm tra chiều ngược lại độc lập).
macro_rules! reference_decrypt {
    ($block:ty, $mode:expr, $key:expr, $iv:expr, $data:expr) => {
        match $mode {
            Mode::Ecb => ecb::Decryptor::<$block>::new_from_slice($key).unwrap().decrypt_padded_vec_mut::<Pkcs7>($data).unwrap(),
            Mode::Cbc => cbc::Decryptor::<$block>::new_from_slices($key, $iv).unwrap().decrypt_padded_vec_mut::<Pkcs7>($data).unwrap(),
            Mode::Ctr => unreachable!(),
        }
    };
}

fn reference_encrypt(algorithm: Algorithm, mode: Mode, key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    match (algorithm, key.len()) {
        (Algorithm::Des, _) => reference!(des::Des, Ctr64BE, mode, key, iv, data),
        (Algorithm::TripleDes, 16) => reference!(des::TdesEde2, Ctr64BE, mode, key, iv, data),
        (Algorithm::TripleDes, _) => reference!(des::TdesEde3, Ctr64BE, mode, key, iv, data),
        (Algorithm::Aes128, _) => reference!(aes::Aes128, Ctr128BE, mode, key, iv, data),
        (Algorithm::Aes192, _) => reference!(aes::Aes192, Ctr128BE, mode, key, iv, data),
        (Algorithm::Aes256, _) => reference!(aes::Aes256, Ctr128BE, mode, key, iv, data),
    }
}

fn reference_plain(algorithm: Algorithm, mode: Mode, key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    match (algorithm, key.len()) {
        (Algorithm::Des, _) => reference_decrypt!(des::Des, mode, key, iv, data),
        (Algorithm::TripleDes, 16) => reference_decrypt!(des::TdesEde2, mode, key, iv, data),
        (Algorithm::TripleDes, _) => reference_decrypt!(des::TdesEde3, mode, key, iv, data),
        (Algorithm::Aes128, _) => reference_decrypt!(aes::Aes128, mode, key, iv, data),
        (Algorithm::Aes192, _) => reference_decrypt!(aes::Aes192, mode, key, iv, data),
        (Algorithm::Aes256, _) => reference_decrypt!(aes::Aes256, mode, key, iv, data),
    }
}

fn key_lengths(algorithm: Algorithm) -> Vec<usize> {
    if algorithm == Algorithm::TripleDes {
        vec![16, 24]
    } else {
        vec![algorithm.key_len()]
    }
}

#[test]
fn every_algorithm_mode_and_length_matches_rustcrypto() {
    for algorithm in Algorithm::ALL {
        let bs = algorithm.block_size();
        for key_len in key_lengths(algorithm) {
            for mode in Mode::ALL {
                for len in (0..=48).chain([100, 257, 1000]) {
                    let key = rng::bytes(key_len);
                    let iv = if mode.needs_iv() { rng::bytes(bs) } else { Vec::new() };
                    let data = rng::bytes(len);
                    let ours = Cipher::new(algorithm, &key).unwrap();
                    let ct = modes::encrypt(&ours, mode, &iv, &data).unwrap();
                    let expected = reference_encrypt(algorithm, mode, &key, &iv, &data);
                    assert_eq!(ct, expected, "{} khoá {key_len} {} độ dài {len}", algorithm.label(), mode.label());
                    assert_eq!(modes::decrypt(&ours, mode, &iv, &ct).unwrap(), data);
                    if mode != Mode::Ctr {
                        assert_eq!(reference_plain(algorithm, mode, &key, &iv, &ct), data);
                    }
                }
            }
        }
    }
}

#[test]
fn ctr_counter_carries_across_the_whole_block() {
    // Bộ đếm gần tràn: phép tăng phải nhớ sang các byte cao giống Ctr128BE / Ctr64BE.
    for algorithm in [Algorithm::Aes128, Algorithm::Des] {
        let bs = algorithm.block_size();
        let key = rng::bytes(algorithm.key_len());
        let mut iv = vec![0xffu8; bs];
        iv[0] = 0x12;
        let data = rng::bytes(bs * 5 + 3);
        let ours = modes::encrypt(&Cipher::new(algorithm, &key).unwrap(), Mode::Ctr, &iv, &data).unwrap();
        assert_eq!(ours, reference_encrypt(algorithm, Mode::Ctr, &key, &iv, &data));
    }
}

#[test]
fn streaming_in_odd_chunks_equals_one_shot() {
    for algorithm in [Algorithm::Aes192, Algorithm::TripleDes] {
        for mode in Mode::ALL {
            let key = rng::bytes(algorithm.key_len());
            let iv = rng::bytes(algorithm.block_size());
            let data = rng::bytes(301);
            let cipher = Cipher::new(algorithm, &key).unwrap();
            let one_shot = modes::encrypt(&cipher, mode, &iv, &data).unwrap();
            for (decrypt, input) in [(false, &data), (true, &one_shot)] {
                let mut s = Stream::new(cipher.clone(), mode, &iv, decrypt).unwrap();
                let mut out = Vec::new();
                for chunk in input.chunks(13) {
                    out.extend(s.update(chunk));
                }
                out.extend(s.finish().unwrap());
                assert_eq!(&out, if decrypt { &data } else { &one_shot });
            }
        }
    }
}

#[test]
fn pkcs7_roundtrip_for_every_length() {
    for bs in [8usize, 16] {
        for len in 0..=48 {
            let original = rng::bytes(len);
            let mut v = original.clone();
            modes::pkcs7_pad(&mut v, bs);
            assert_eq!(v.len() % bs, 0);
            assert!(v.len() > len && v.len() <= len + bs);
            assert!(v[len..].iter().all(|&b| b as usize == v.len() - len));
            modes::pkcs7_unpad(&mut v, bs).unwrap();
            assert_eq!(v, original);
        }
    }
}

#[test]
fn tampered_or_truncated_ciphertext_reports_errors() {
    let key = rng::bytes(16);
    let iv = rng::bytes(16);
    let cipher = Cipher::new(Algorithm::Aes128, &key).unwrap();
    // Bản rõ có đệm đầy đủ 16 byte 0x10; đổi byte cuối của khối áp chót làm hỏng đệm.
    let mut ct = modes::encrypt(&cipher, Mode::Cbc, &iv, &[0u8; 32]).unwrap();
    let n = ct.len();
    ct[n - 17] ^= 0x01;
    assert_eq!(modes::decrypt(&cipher, Mode::Cbc, &iv, &ct), Err(CryptoError::BadPadding));
    assert_eq!(modes::decrypt(&cipher, Mode::Ecb, &[], &ct[..20]), Err(CryptoError::CiphertextLength { block: 16, got: 20 }));
    assert_eq!(modes::decrypt(&cipher, Mode::Cbc, &iv, &[]), Err(CryptoError::CiphertextLength { block: 16, got: 0 }));
    // Khoá sai hầu như luôn cho đệm sai.
    let wrong = Cipher::new(Algorithm::Aes128, &rng::bytes(16)).unwrap();
    let good = modes::encrypt(&cipher, Mode::Ecb, &[], b"bao mat mang").unwrap();
    assert!(modes::decrypt(&wrong, Mode::Ecb, &[], &good).map_or(true, |p| p != b"bao mat mang"));
}
