//! Thẻ "Mã hoá văn bản": mã hoá và giải mã dữ liệu nhập tay, chạy trên luồng nền vì PBKDF2 tốn thời gian.

use super::settings::{KeySource, Settings};
use super::{format_bytes, format_speed, Job, Poll};
use crate::cipher::{Algorithm, Cipher, CryptoError, Mode};
use crate::modes;
use crate::package::{self, Header, Kdf, Secret};
use egui::Ui;
use lab_common::bytes::{self, Format};
use lab_common::ui::{self, Tone};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputKind {
    Package,
    Raw,
}

/// Mọi thông tin cần để chạy một thao tác trên luồng nền.
struct Request {
    decrypt: bool,
    algorithm: Algorithm,
    mode: Mode,
    password: Option<(String, u32)>,
    key: Option<Vec<u8>>,
    iv: Option<Vec<u8>>,
    data: Vec<u8>,
    kind: OutputKind,
}

/// Kết quả hiển thị.
struct Outcome {
    decrypt: bool,
    bytes: Vec<u8>,
    input_len: usize,
    blocks: usize,
    kdf_time: Option<Duration>,
    cipher_time: Duration,
    details: Vec<(&'static str, String)>,
    notes: Vec<String>,
}

pub struct TextTab {
    input: String,
    in_format: Format,
    out_format: Format,
    kind: OutputKind,
    job: Option<Job<Result<Outcome, String>>>,
    outcome: Option<Outcome>,
    error: Option<String>,
}

impl Default for TextTab {
    fn default() -> Self {
        Self { input: String::new(), in_format: Format::Text, out_format: Format::Hex, kind: OutputKind::Package, job: None, outcome: None, error: None }
    }
}

impl TextTab {
    pub fn show(&mut self, ui: &mut Ui, settings: &mut Settings) {
        self.poll(ui.ctx());
        let busy = self.job.is_some();
        // two_columns nhận hai bao đóng cùng lúc nhưng gọi lần lượt, nên RefCell không bao giờ bị mượn chồng.
        let settings = std::cell::RefCell::new(settings);
        ui::two_columns(ui, 880.0, 0.42, |ui| settings.borrow_mut().show(ui, false, busy), |ui| self.data_card(ui, &settings.borrow(), busy));
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some(job) = &self.job else { return };
        match job.poll(ctx) {
            Poll::Pending => {}
            Poll::Done(r) => {
                self.job = None;
                match r {
                    Ok(o) => {
                        self.out_format = if o.decrypt { Format::Text } else { Format::Hex };
                        self.outcome = Some(o);
                        self.error = None;
                    }
                    Err(e) => {
                        self.outcome = None;
                        self.error = Some(e);
                    }
                }
            }
            Poll::Crashed => {
                self.job = None;
                self.error = Some("Luồng xử lý kết thúc bất thường.".into());
            }
        }
    }

    fn data_card(&mut self, ui: &mut Ui, settings: &Settings, busy: bool) {
        ui::card(ui, "Dữ liệu", Some("Nhập bản rõ để mã hoá, hoặc dán bản mã (gói NT101 hoặc bản mã thô) để giải mã"), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui::field_label(ui, "Đầu vào");
                ui.add_space(8.0);
                ui::segmented(ui, &mut self.in_format, &[(Format::Text, "Văn bản"), (Format::Hex, "Hex"), (Format::Base64, "Base64")]);
                if ui.small_button("Điền ví dụ").clicked() {
                    self.in_format = Format::Text;
                    self.input = "Bảo mật mạng NT101: DES, 3DES và AES. Bảo mật mạng NT101: DES, 3DES và AES.".into();
                }
            });
            ui::text_area(ui, &mut self.input, "Nhập dữ liệu…", 5, self.in_format != Format::Text);
            let parsed = bytes::parse(&self.input, self.in_format);
            match &parsed {
                Err(e) => ui::field_error(ui, Some(&e.to_string())),
                Ok(d) => ui::hint(ui, &format!("{} byte, {} khối {}.", d.len(), d.len().div_ceil(settings.algorithm.block_size()), settings.algorithm.label())),
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui::field_label(ui, "Kết quả mã hoá");
                ui::segmented(ui, &mut self.kind, &[(OutputKind::Package, "Gói NT101 (kèm phần đầu)"), (OutputKind::Raw, "Chỉ bản mã")]);
            });
            if self.kind == OutputKind::Raw {
                ui::hint(ui, "Bản mã thô không chứa salt và IV: muốn giải mã phải nhập lại khoá hex và IV ở thẻ thiết lập.");
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!busy, |ui| {
                    if ui::primary_button(ui, "🔒 Mã hoá").clicked() {
                        self.start(ui.ctx(), settings, false, parsed.clone().map_err(|e| e.to_string()));
                    }
                    if ui::soft_button(ui, "🔓 Giải mã").clicked() {
                        self.start(ui.ctx(), settings, true, parsed.clone().map_err(|e| e.to_string()));
                    }
                });
                if busy {
                    ui.spinner();
                    ui.label(if settings.key_source == KeySource::Password { "Đang dẫn xuất khoá bằng PBKDF2…" } else { "Đang xử lý…" });
                }
            });
            if let Some(e) = &self.error {
                ui.add_space(6.0);
                ui::alert(ui, Tone::Err, e);
            }
            if self.outcome.is_some() {
                ui.add_space(8.0);
                self.result_view(ui);
            }
        });
    }

    fn start(&mut self, ctx: &egui::Context, s: &Settings, decrypt: bool, data: Result<Vec<u8>, String>) {
        self.error = None;
        let request = (|| -> Result<Request, String> {
            let data = data?;
            let (password, key) = match s.key_source {
                KeySource::Password => {
                    if let Some(e) = s.password_error() {
                        return Err(e.into());
                    }
                    (Some((s.password.clone(), s.iterations)), None)
                }
                KeySource::Hex => (None, Some(s.key_bytes()?)),
            };
            let iv = s.iv_bytes()?;
            Ok(Request { decrypt, algorithm: s.algorithm, mode: s.mode, password, key, iv, data, kind: self.kind })
        })();
        match request {
            Err(e) => self.error = Some(e),
            Ok(req) => self.job = Some(Job::spawn(ctx, move |_| run(req).map_err(|e| e.to_string()))),
        }
    }

    fn result_view(&mut self, ui: &mut Ui) {
        let Some(o) = &self.outcome else { return };
        let out_format = &mut self.out_format;
        ui.horizontal_wrapped(|ui| {
            ui::field_label(ui, if o.decrypt { "Bản rõ" } else { "Bản mã" });
            ui::segmented(ui, out_format, &[(Format::Text, "Văn bản"), (Format::Hex, "Hex"), (Format::Base64, "Base64")]);
        });
        let (text, warn) = match bytes::format(&o.bytes, *out_format) {
            Ok(t) => (t, None),
            Err(e) => (bytes::to_hex(&o.bytes), Some(format!("{e} Đang hiển thị dạng hex."))),
        };
        if let Some(w) = warn {
            ui::alert(ui, Tone::Info, &w);
        }
        ui::mono_output(ui, &text, "", 4);
        let mut swap = false;
        ui.horizontal(|ui| {
            ui::copy_button(ui, &text);
            swap = ui.small_button("⇅ Dùng kết quả làm đầu vào").on_hover_text("Chuyển kết quả lên ô đầu vào để giải mã hoặc mã hoá tiếp").clicked();
        });
        for n in &o.notes {
            ui::alert(ui, Tone::Info, n);
        }
        let total = o.kdf_time.unwrap_or_default() + o.cipher_time;
        let mut stats = vec![
            ("Đầu vào", format_bytes(o.input_len as u64)),
            ("Đầu ra", format_bytes(o.bytes.len() as u64)),
            ("Số khối", o.blocks.to_string()),
            ("Mã khối", ui::format_duration(o.cipher_time)),
            ("Tốc độ", format_speed(o.input_len as u64, o.cipher_time)),
        ];
        if let Some(k) = o.kdf_time {
            stats.insert(3, ("PBKDF2", ui::format_duration(k)));
            stats.push(("Tổng", ui::format_duration(total)));
        }
        ui::stats_row(ui, &stats);
        ui.add_space(4.0);
        egui::CollapsingHeader::new("Chi tiết khoá và tham số").default_open(true).show(ui, |ui| {
            ui::key_values(ui, "symmetric-text-details", &o.details);
        });
        if swap {
            self.input = text;
            self.in_format = self.out_format;
        }
    }
}

/// Thực hiện thao tác (chạy trên luồng nền).
fn run(req: Request) -> Result<Outcome, CryptoError> {
    if req.decrypt {
        decrypt(req)
    } else {
        encrypt(req)
    }
}

fn kdf_details(details: &mut Vec<(&'static str, String)>, header: &Header) {
    if let Kdf::Pbkdf2 { iterations, salt } = &header.kdf {
        details.push(("KDF", format!("PBKDF2-HMAC-SHA256, {iterations} vòng")));
        details.push(("Salt", bytes::to_hex(salt)));
    }
}

fn encrypt(req: Request) -> Result<Outcome, CryptoError> {
    let header = Header::new(req.algorithm, req.mode, req.password.as_ref().map(|p| p.1), req.iv);
    let t0 = Instant::now();
    let key = match (&req.password, &req.key) {
        (Some((pw, _)), _) => header.key_from(Secret::Password(pw))?,
        (None, Some(k)) => k.clone(),
        (None, None) => return Err(CryptoError::KeyLength { algorithm: req.algorithm, got: 0 }),
    };
    let kdf_time = req.password.is_some().then(|| t0.elapsed());
    let cipher = Cipher::new(req.algorithm, &key)?;
    let t1 = Instant::now();
    let ct = modes::encrypt(&cipher, req.mode, &header.iv, &req.data)?;
    let cipher_time = t1.elapsed();
    let blocks = ct.len().div_ceil(req.algorithm.block_size());
    let mut details = vec![("Thuật toán", format!("{} {}", req.algorithm.label(), req.mode.label())), ("Khoá", bytes::to_hex(&key))];
    if req.mode.needs_iv() {
        details.push((if req.mode == Mode::Ctr { "Bộ đếm đầu" } else { "IV" }, bytes::to_hex(&header.iv)));
    }
    kdf_details(&mut details, &header);
    let mut notes = Vec::new();
    let bytes = match req.kind {
        OutputKind::Package => {
            let head = header.to_bytes();
            details.push(("Phần đầu gói", format!("{} byte: {}", head.len(), bytes::to_hex(&head))));
            notes.push("Gói NT101 chứa thuật toán, chế độ, salt và IV nên giải mã chỉ cần mật khẩu hoặc khoá. Gói không có xác thực; ngoài thực tế hãy dùng AEAD như AES-GCM.".into());
            [head, ct].concat()
        }
        OutputKind::Raw => {
            if req.mode.needs_iv() {
                notes.push("Hãy lưu lại IV hoặc bộ đếm đầu ở phần chi tiết; không có nó sẽ không giải mã được bản mã thô.".into());
            }
            ct
        }
    };
    Ok(Outcome { decrypt: false, bytes, input_len: req.data.len(), blocks, kdf_time, cipher_time, details, notes })
}

fn decrypt(req: Request) -> Result<Outcome, CryptoError> {
    let mut notes = Vec::new();
    let t0 = Instant::now();
    let (header, key, body) = if package::is_package(&req.data) {
        let mut reader = &req.data[..];
        let header = Header::read_from(&mut reader)?;
        let secret = match (&req.password, &req.key) {
            (Some((pw, _)), _) => Secret::Password(pw),
            (None, Some(k)) => Secret::Key(k),
            (None, None) => Secret::Key(&[]),
        };
        let key = header.key_from(secret)?;
        if header.algorithm != req.algorithm || header.mode != req.mode {
            notes.push(format!("Đã đọc thiết lập từ phần đầu gói: {} (khác với lựa chọn hiện tại).", header.summary()));
        }
        (header, key, reader)
    } else {
        let Some(key) = req.key.clone() else {
            return Err(CryptoError::BadPackage(
                "dữ liệu không bắt đầu bằng \"NT101\" nên là bản mã thô, không có salt để dẫn xuất khoá từ mật khẩu. Hãy chọn nguồn khoá là khoá hex.".into(),
            ));
        };
        if req.mode.needs_iv() && req.iv.is_none() {
            return Err(CryptoError::BadPackage(format!(
                "bản mã thô ở chế độ {} cần {} đã dùng khi mã hoá; hãy nhập vào thẻ thiết lập.",
                req.mode.label(),
                req.mode.iv_name()
            )));
        }
        let header = Header { algorithm: req.algorithm, mode: req.mode, kdf: Kdf::RawKey, iv: req.iv.clone().unwrap_or_default() };
        (header, key, &req.data[..])
    };
    let kdf_time = matches!(header.kdf, Kdf::Pbkdf2 { .. }).then(|| t0.elapsed());
    let cipher = Cipher::new(header.algorithm, &key)?;
    let t1 = Instant::now();
    let plain = modes::decrypt(&cipher, header.mode, &header.iv, body)?;
    let cipher_time = t1.elapsed();
    let mut details = vec![("Thuật toán", format!("{} {}", header.algorithm.label(), header.mode.label())), ("Khoá", bytes::to_hex(&key))];
    if header.mode.needs_iv() {
        details.push(("IV / bộ đếm", bytes::to_hex(&header.iv)));
    }
    kdf_details(&mut details, &header);
    if header.mode == Mode::Ctr {
        notes.push("CTR không có đệm nên không tự phát hiện được khoá sai: nếu kết quả trông vô nghĩa, có thể khoá hoặc bộ đếm không đúng.".into());
    }
    let blocks = body.len().div_ceil(header.algorithm.block_size());
    Ok(Outcome { decrypt: true, bytes: plain, input_len: req.data.len(), blocks, kdf_time, cipher_time, details, notes })
}
