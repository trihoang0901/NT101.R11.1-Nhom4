//! Mã hoá và giải mã tệp theo luồng, chạy được trên luồng nền với tiến độ và nút huỷ.
//!
//! Không phụ thuộc giao diện: tiến độ được báo qua các biến nguyên tử trong [`Progress`].

use crate::cipher::{Algorithm, Cipher, CryptoError, Mode};
use crate::modes::Stream;
use crate::package::{Header, Kdf, Secret};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::time::{Duration, Instant};

/// Đuôi tệp đã mã hoá.
pub const EXTENSION: &str = "nt101";
const CHUNK: usize = 1 << 20;

/// Giai đoạn đang chạy.
pub const PHASE_KDF: u8 = 0;
pub const PHASE_CIPHER: u8 = 1;

/// Tiến độ chia sẻ giữa luồng nền và giao diện.
#[derive(Default)]
pub struct Progress {
    pub phase: AtomicU8,
    pub done: AtomicU64,
    pub total: AtomicU64,
    pub cancel: AtomicBool,
}

impl Progress {
    pub fn fraction(&self) -> f32 {
        let total = self.total.load(Ordering::Relaxed);
        if total == 0 {
            0.0
        } else {
            self.done.load(Ordering::Relaxed) as f32 / total as f32
        }
    }
}

/// Kết quả của một lần xử lý tệp.
#[derive(Debug, Clone)]
pub struct FileReport {
    pub output: PathBuf,
    pub header: Header,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub blocks: u64,
    pub kdf_time: Duration,
    pub cipher_time: Duration,
}

/// Tìm đường dẫn chưa tồn tại: thêm " (1)", " (2)"… trước đuôi tệp nếu cần.
pub fn unique_path(desired: PathBuf) -> PathBuf {
    if !desired.exists() {
        return desired;
    }
    let stem = desired.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = desired.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    (1..)
        .map(|i| desired.with_file_name(format!("{stem} ({i}){ext}")))
        .find(|p| !p.exists())
        .expect("dãy số vô hạn luôn có tên chưa dùng")
}

/// Tên tệp đích mong muốn: thêm `.nt101` khi mã hoá; bỏ `.nt101` khi giải (nếu không có thì thêm `.giaima`).
pub fn desired_output(input: &Path, encrypt: bool) -> PathBuf {
    let name = input.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "tep".into());
    let suffix = format!(".{EXTENSION}");
    let out = if encrypt {
        format!("{name}{suffix}")
    } else if name.len() > suffix.len() && name.to_ascii_lowercase().ends_with(&suffix) {
        name[..name.len() - suffix.len()].to_string()
    } else {
        format!("{name}.giaima")
    };
    input.with_file_name(out)
}

fn check_input(input: &Path) -> Result<u64, CryptoError> {
    let meta = std::fs::metadata(input).map_err(|e| CryptoError::Io(format!("không mở được \"{}\": {e}", input.display())))?;
    if !meta.is_file() {
        return Err(CryptoError::Io(format!("\"{}\" không phải là tệp.", input.display())));
    }
    Ok(meta.len())
}

/// Chép dữ liệu qua bộ mã hoá theo từng đoạn 1 MiB.
fn pump(reader: &mut impl Read, writer: &mut impl Write, mut stream: Stream, progress: &Progress) -> Result<(u64, u64), CryptoError> {
    let mut buf = vec![0u8; CHUNK];
    let mut written = 0u64;
    loop {
        if progress.cancel.load(Ordering::Relaxed) {
            return Err(CryptoError::Cancelled);
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let out = stream.update(&buf[..n]);
        writer.write_all(&out)?;
        written += out.len() as u64;
        progress.done.fetch_add(n as u64, Ordering::Relaxed);
    }
    let tail = stream.finish()?;
    writer.write_all(&tail)?;
    writer.flush()?;
    Ok((written + tail.len() as u64, stream.blocks()))
}

/// Tạo tệp đích (không bao giờ ghi đè), chạy `work`, xoá tệp đích nếu có lỗi.
fn with_output<T>(input: &Path, encrypt: bool, work: impl FnOnce(&mut BufWriter<File>) -> Result<T, CryptoError>) -> Result<(PathBuf, T), CryptoError> {
    let output = unique_path(desired_output(input, encrypt));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output)
        .map_err(|e| CryptoError::Io(format!("không tạo được \"{}\": {e}", output.display())))?;
    let mut writer = BufWriter::new(file);
    match work(&mut writer) {
        Ok(v) => Ok((output, v)),
        Err(e) => {
            drop(writer);
            let _ = std::fs::remove_file(&output);
            Err(e)
        }
    }
}

/// Mã hoá tệp bằng mật khẩu, ghi gói NT101 cạnh tệp gốc.
pub fn encrypt_file(input: &Path, password: &str, algorithm: Algorithm, mode: Mode, iterations: u32, progress: &Progress) -> Result<FileReport, CryptoError> {
    let size = check_input(input)?;
    progress.total.store(size, Ordering::Relaxed);
    progress.phase.store(PHASE_KDF, Ordering::Relaxed);
    let t0 = Instant::now();
    let header = Header::new(algorithm, mode, Some(iterations), None);
    let key = header.key_from(Secret::Password(password))?;
    let cipher = Cipher::new(algorithm, &key)?;
    let kdf_time = t0.elapsed();
    progress.phase.store(PHASE_CIPHER, Ordering::Relaxed);
    let t1 = Instant::now();
    let mut reader = BufReader::new(File::open(input)?);
    let (output, (bytes_out, blocks)) = with_output(input, true, |w| {
        let head = header.to_bytes();
        w.write_all(&head)?;
        let stream = Stream::new(cipher, mode, &header.iv, false)?;
        pump(&mut reader, w, stream, progress).map(|(n, b)| (n + head.len() as u64, b))
    })?;
    Ok(FileReport { output, header, bytes_in: size, bytes_out, blocks, kdf_time, cipher_time: t1.elapsed() })
}

/// Giải mã một tệp gói NT101 bằng mật khẩu; thuật toán và chế độ đọc từ phần đầu.
pub fn decrypt_file(input: &Path, password: &str, progress: &Progress) -> Result<FileReport, CryptoError> {
    let size = check_input(input)?;
    progress.total.store(size, Ordering::Relaxed);
    progress.phase.store(PHASE_KDF, Ordering::Relaxed);
    let mut reader = BufReader::new(File::open(input)?);
    let header = Header::read_from(&mut reader)?;
    if header.kdf == Kdf::RawKey {
        return Err(CryptoError::BadPackage("gói này được mã hoá bằng khoá hex; hãy giải mã ở thẻ văn bản với khoá hex.".into()));
    }
    let t0 = Instant::now();
    let key = header.key_from(Secret::Password(password))?;
    let cipher = Cipher::new(header.algorithm, &key)?;
    let kdf_time = t0.elapsed();
    progress.phase.store(PHASE_CIPHER, Ordering::Relaxed);
    progress.done.store(header.to_bytes().len() as u64, Ordering::Relaxed);
    let t1 = Instant::now();
    let (output, (bytes_out, blocks)) = with_output(input, false, |w| {
        let stream = Stream::new(cipher, header.mode, &header.iv, true)?;
        pump(&mut reader, w, stream, progress)
    })?;
    Ok(FileReport { output, header, bytes_in: size, bytes_out, blocks, kdf_time, cipher_time: t1.elapsed() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("symmetric-lab-{tag}-{:016x}", lab_common::rng::u64()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn output_names() {
        assert_eq!(desired_output(Path::new("a/b.pdf"), true), Path::new("a/b.pdf.nt101"));
        assert_eq!(desired_output(Path::new("a/b.pdf.nt101"), false), Path::new("a/b.pdf"));
        assert_eq!(desired_output(Path::new("a/b.bin"), false), Path::new("a/b.bin.giaima"));
    }

    #[test]
    fn file_roundtrip_never_overwrites() {
        let dir = temp_dir("file");
        let src = dir.join("du-lieu.bin");
        let data: Vec<u8> = (0..(CHUNK + 4567)).map(|i| (i * 31 % 251) as u8).collect();
        std::fs::write(&src, &data).unwrap();
        for (algorithm, mode) in [(Algorithm::Aes128, Mode::Cbc), (Algorithm::Des, Mode::Ctr), (Algorithm::Aes256, Mode::Ecb)] {
            let p = Progress::default();
            let enc = encrypt_file(&src, "bí mật", algorithm, mode, 50, &p).unwrap();
            assert!(enc.output.exists());
            assert!(decrypt_file(&enc.output, "sai", &Progress::default()).is_err() || mode == Mode::Ctr);
            let dec = decrypt_file(&enc.output, "bí mật", &Progress::default()).unwrap();
            // Tệp gốc đã tồn tại nên tệp giải mã phải mang hậu tố mới.
            assert_ne!(dec.output, src);
            assert_eq!(std::fs::read(&dec.output).unwrap(), data);
            std::fs::remove_file(&enc.output).unwrap();
            std::fs::remove_file(&dec.output).unwrap();
        }
        let p = Progress::default();
        p.cancel.store(true, Ordering::Relaxed);
        assert_eq!(encrypt_file(&src, "x", Algorithm::Aes128, Mode::Cbc, 1, &p).unwrap_err(), CryptoError::Cancelled);
        assert!(!dir.join("du-lieu.bin.nt101").exists(), "tệp dở dang phải bị xoá khi huỷ");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
