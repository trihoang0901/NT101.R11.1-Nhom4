//! Gói NT101 hỏng hoặc ngẫu nhiên phải trả lỗi, không được panic.

use lab_common::rng;
use symmetric_lab::cipher::{Algorithm, Mode};
use symmetric_lab::package::{open, seal, Header, Secret};

#[test]
fn truncated_and_random_packages_never_panic() {
    let header = Header::new(Algorithm::Aes128, Mode::Cbc, Some(1), None);
    let key = symmetric_lab::package::derive_key("pw", match &header.kdf {
        symmetric_lab::package::Kdf::Pbkdf2 { salt, .. } => salt,
        symmetric_lab::package::Kdf::RawKey => &[],
    }, 1, Algorithm::Aes128);
    let pkg = seal(&header, &key, b"du lieu thu nghiem NT101").unwrap();
    for cut in 0..pkg.len() {
        assert!(open(&pkg[..cut], Secret::Password("pw")).is_err(), "cắt ở {cut}");
    }
    assert_eq!(open(&pkg, Secret::Password("pw")).unwrap().2, b"du lieu thu nghiem NT101");
    for _ in 0..500 {
        let mut data = b"NT101\x01".to_vec();
        data.extend(rng::bytes((rng::u64() % 80) as usize));
        let _ = open(&data, Secret::Password("pw"));
        let _ = open(&data, Secret::Key(&rng::bytes(16)));
    }
}
