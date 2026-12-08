//! Đối chiếu chéo với crate `rsa` (RustCrypto) chỉ dùng trong kiểm thử: bản mã, chữ ký
//! và khoá PEM do cài đặt của ứng dụng tạo ra phải được `rsa` chấp nhận và ngược lại.

use std::sync::OnceLock;

use num_bigint::BigUint;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::rand_core::OsRng;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{Oaep, Pkcs1v15Encrypt, Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};

use rsa_lab::der::{self, ImportedKey, KeyEncoding};
use rsa_lab::key::{self, PrivateKey};
use rsa_lab::padding::{self, Padding};
use rsa_lab::prime::{is_probable_prime, GenProgress};
use rsa_lab::signature;

fn to_dig(x: &BigUint) -> rsa::BigUint {
    rsa::BigUint::from_bytes_be(&x.to_bytes_be())
}

fn from_dig(x: &rsa::BigUint) -> BigUint {
    BigUint::from_bytes_be(&x.to_bytes_be())
}

/// Khoá do ứng dụng sinh, cùng bản tương ứng của crate `rsa` (dựng từ n, e, d, p, q).
struct Pair {
    ours: PrivateKey,
    theirs: RsaPrivateKey,
}

fn convert(ours: PrivateKey) -> Pair {
    let theirs = RsaPrivateKey::from_components(to_dig(&ours.n), to_dig(&ours.e), to_dig(&ours.d), vec![to_dig(&ours.p), to_dig(&ours.q)])
        .expect("crate rsa chấp nhận khoá");
    theirs.validate().expect("khoá hợp lệ theo crate rsa");
    Pair { ours, theirs }
}

fn our_key(bits: u64) -> &'static Pair {
    static K1024: OnceLock<Pair> = OnceLock::new();
    static K2048: OnceLock<Pair> = OnceLock::new();
    let cell = if bits == 1024 { &K1024 } else { &K2048 };
    cell.get_or_init(|| convert(key::generate(bits, &BigUint::from(65537u32), &GenProgress::default()).unwrap()))
}

/// Khoá do crate `rsa` sinh, nhập vào ứng dụng qua PEM PKCS#8.
fn their_key() -> &'static (RsaPrivateKey, PrivateKey) {
    static KEY: OnceLock<(RsaPrivateKey, PrivateKey)> = OnceLock::new();
    KEY.get_or_init(|| {
        let theirs = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let pem = theirs.to_pkcs8_pem(LineEnding::LF).unwrap();
        let ImportedKey::Private(ours) = der::parse_pem(&pem).unwrap().key else { panic!("phải là khoá bí mật") };
        (theirs, ours)
    })
}

#[test]
fn oaep_ours_encrypt_rsa_decrypt() {
    for bits in [1024, 2048] {
        let pair = our_key(bits);
        for msg in [&b""[..], b"NT101", &vec![0xa5; padding::max_message_len(bits as usize / 8, Padding::Oaep).unwrap()]] {
            let ct = padding::encrypt_block(&pair.ours.public(), msg, Padding::Oaep, b"").unwrap();
            let pt = pair.theirs.decrypt(Oaep::new::<Sha256>(), &ct).unwrap();
            assert_eq!(pt, msg, "{bits} bit");
        }
    }
}

#[test]
fn oaep_rsa_encrypt_ours_decrypt() {
    for bits in [1024, 2048] {
        let pair = our_key(bits);
        let pk = RsaPublicKey::from(&pair.theirs);
        let msg = "Mã hoá OAEP bằng crate rsa, giải mã bằng ứng dụng".as_bytes();
        let ct = pk.encrypt(&mut OsRng, Oaep::new::<Sha256>(), msg).unwrap();
        assert_eq!(padding::decrypt(&pair.ours, &ct, Padding::Oaep, b"").unwrap(), msg);
    }
}

#[test]
fn oaep_with_label_both_directions() {
    let pair = our_key(2048);
    let pk = RsaPublicKey::from(&pair.theirs);
    let ct = pk.encrypt(&mut OsRng, Oaep::new_with_label::<Sha256, _>("nhan"), b"abc").unwrap();
    assert_eq!(padding::decrypt(&pair.ours, &ct, Padding::Oaep, "nhan".as_bytes()).unwrap(), b"abc");
    assert!(padding::decrypt(&pair.ours, &ct, Padding::Oaep, b"").is_err());
    let ct = padding::encrypt_block(&pair.ours.public(), b"xyz", Padding::Oaep, "nhan".as_bytes()).unwrap();
    assert_eq!(pair.theirs.decrypt(Oaep::new_with_label::<Sha256, _>("nhan"), &ct).unwrap(), b"xyz");
}

#[test]
fn pkcs1v15_both_directions() {
    for bits in [1024, 2048] {
        let pair = our_key(bits);
        let pk = RsaPublicKey::from(&pair.theirs);
        let max = padding::max_message_len(bits as usize / 8, Padding::Pkcs1v15).unwrap();
        for msg in [&b"x"[..], &vec![0x42; max]] {
            let ct = padding::encrypt_block(&pair.ours.public(), msg, Padding::Pkcs1v15, b"").unwrap();
            assert_eq!(pair.theirs.decrypt(Pkcs1v15Encrypt, &ct).unwrap(), msg);
            let ct = pk.encrypt(&mut OsRng, Pkcs1v15Encrypt, msg).unwrap();
            assert_eq!(padding::decrypt(&pair.ours, &ct, Padding::Pkcs1v15, b"").unwrap(), msg);
        }
    }
}

#[test]
fn raw_rsa_matches_modpow_of_rsa_crate_key() {
    let (theirs, ours) = their_key();
    let msg = b"textbook";
    let ct = padding::encrypt_block(&ours.public(), msg, Padding::Raw, b"").unwrap();
    let expect = rsa::BigUint::from_bytes_be(msg).modpow(theirs.e(), theirs.n());
    assert_eq!(BigUint::from_bytes_be(&ct), from_dig(&expect));
    assert_eq!(padding::decrypt(ours, &ct, Padding::Raw, b"").unwrap(), msg);
}

#[test]
fn signature_both_directions() {
    let pair = our_key(2048);
    let pk = RsaPublicKey::from(&pair.theirs);
    let msg = b"Chu ky PKCS#1 v1.5 voi SHA-256";
    let hashed = Sha256::digest(msg);
    let ours = signature::sign(&pair.ours, msg).unwrap();
    pk.verify(Pkcs1v15Sign::new::<Sha256>(), &hashed, &ours).expect("crate rsa xác minh chữ ký của ứng dụng");
    let theirs = pair.theirs.sign(Pkcs1v15Sign::new::<Sha256>(), &hashed).unwrap();
    assert_eq!(theirs, ours, "PKCS#1 v1.5 tất định nên hai chữ ký phải trùng nhau");
    assert!(signature::verify(&pair.ours.public(), msg, &theirs).unwrap().valid);
    assert!(!signature::verify(&pair.ours.public(), b"khac", &theirs).unwrap().valid);
}

#[test]
fn our_pem_is_read_by_rsa_crate_byte_exact() {
    let pair = our_key(2048);
    let (sk, pk) = (&pair.ours, pair.ours.public());
    let their_pk = RsaPublicKey::from(&pair.theirs);

    let pem = der::public_pem(&pk, KeyEncoding::Pkcs1);
    assert_eq!(RsaPublicKey::from_pkcs1_pem(&pem).unwrap(), their_pk);
    assert_eq!(their_pk.to_pkcs1_pem(LineEnding::LF).unwrap(), pem);

    let pem = der::public_pem(&pk, KeyEncoding::Pkcs8);
    assert_eq!(RsaPublicKey::from_public_key_pem(&pem).unwrap(), their_pk);
    assert_eq!(their_pk.to_public_key_pem(LineEnding::LF).unwrap(), pem);

    let pem = der::private_pem(sk, KeyEncoding::Pkcs1);
    let parsed = RsaPrivateKey::from_pkcs1_pem(&pem).unwrap();
    assert_eq!(parsed.d(), pair.theirs.d());
    assert_eq!(parsed.to_pkcs1_pem(LineEnding::LF).unwrap().as_str(), pem);

    let pem = der::private_pem(sk, KeyEncoding::Pkcs8);
    let parsed = RsaPrivateKey::from_pkcs8_pem(&pem).unwrap();
    assert_eq!(parsed.primes(), pair.theirs.primes());
    assert_eq!(parsed.to_pkcs8_pem(LineEnding::LF).unwrap().as_str(), pem);
}

#[test]
fn rsa_crate_pem_is_imported_by_us() {
    let (theirs, ours) = their_key();
    assert_eq!(from_dig(theirs.n()), ours.n);
    assert_eq!(from_dig(theirs.d()), ours.d);
    let pk = RsaPublicKey::from(theirs);
    let formats = [
        (theirs.to_pkcs1_pem(LineEnding::CRLF).unwrap().to_string(), true),
        (theirs.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(), true),
        (pk.to_pkcs1_pem(LineEnding::LF).unwrap(), false),
        (pk.to_public_key_pem(LineEnding::CRLF).unwrap(), false),
    ];
    for (pem, private) in formats {
        match der::parse_pem(&pem).unwrap().key {
            ImportedKey::Private(k) => {
                assert!(private);
                assert_eq!(&k, ours);
            }
            ImportedKey::Public(k) => {
                assert!(!private);
                assert_eq!(k, ours.public());
            }
        }
    }
    // Hai thừa số nguyên tố do crate rsa sinh phải được Miller-Rabin của ứng dụng nhận là nguyên tố.
    for p in theirs.primes() {
        assert!(is_probable_prime(&from_dig(p)));
    }
    assert!(!is_probable_prime(&from_dig(theirs.n())));
}

#[test]
fn generated_2048_key_is_well_formed() {
    let k = &our_key(2048).ours;
    assert_eq!(k.bits(), 2048);
    assert_eq!((k.p.bits(), k.q.bits()), (1024, 1024));
    let gap = if k.p > k.q { &k.p - &k.q } else { &k.q - &k.p };
    assert!(gap.bits() > 1024 - 100);
    assert!(k.d.bits() > 1024);
    assert_eq!(&k.d % (&k.p - 1u32), k.dp);
}

#[test]
#[ignore = "sinh khoá 4096 bit mất vài giây đến vài chục giây; chạy bằng cargo test -- --ignored"]
fn generate_4096_bit_key() {
    let pair = convert(key::generate(4096, &BigUint::from(65537u32), &GenProgress::default()).unwrap());
    assert_eq!(pair.ours.bits(), 4096);
    let ct = padding::encrypt_block(&pair.ours.public(), b"4096", Padding::Oaep, b"").unwrap();
    assert_eq!(pair.theirs.decrypt(Oaep::new::<Sha256>(), &ct).unwrap(), b"4096");
}
