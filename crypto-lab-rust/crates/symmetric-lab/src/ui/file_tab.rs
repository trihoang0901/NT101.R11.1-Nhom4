//! Thẻ "Mã hoá tệp": nhập đường dẫn hoặc kéo thả tệp, xử lý theo luồng trên luồng nền có tiến độ.

use super::settings::Settings;
use super::{format_bytes, format_speed, Job, Poll};
use crate::file_crypt::{self, FileReport, PHASE_KDF};
use crate::package::{self, Header};
use egui::{CornerRadius, Margin, RichText, Stroke, Ui};
use lab_common::ui::{self, Tone};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

/// Thông tin về tệp đang chọn, chỉ tính lại khi đường dẫn đổi.
struct Inspection {
    path: String,
    result: Result<FileInfo, String>,
}

struct FileInfo {
    size: u64,
    /// `Some` nếu tệp bắt đầu bằng chữ ký NT101; bên trong là phần đầu đọc được hoặc lỗi.
    package: Option<Result<Header, String>>,
}

#[derive(Default)]
pub struct FileTab {
    path: String,
    inspection: Option<Inspection>,
    job: Option<(bool, Job<Result<FileReport, String>>)>,
    report: Option<(bool, FileReport)>,
    error: Option<String>,
}

/// Bỏ khoảng trắng và dấu ngoặc kép (Windows "Copy as path" thêm ngoặc kép).
fn clean_path(raw: &str) -> PathBuf {
    PathBuf::from(raw.trim().trim_matches('"'))
}

fn inspect(path: &Path) -> Result<FileInfo, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("Không mở được tệp: {e}"))?;
    if !meta.is_file() {
        return Err("Đường dẫn này là thư mục, không phải tệp.".into());
    }
    let mut head = Vec::new();
    std::fs::File::open(path).and_then(|f| f.take(5).read_to_end(&mut head)).map_err(|e| format!("Không đọc được tệp: {e}"))?;
    let package = package::is_package(&head).then(|| {
        let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        Header::read_from(&mut std::io::BufReader::new(file)).map_err(|e| e.to_string())
    });
    Ok(FileInfo { size: meta.len(), package })
}

impl FileTab {
    pub fn show(&mut self, ui: &mut Ui, settings: &mut Settings) {
        self.poll(ui.ctx());
        let busy = self.job.is_some();
        let dropped = ui.ctx().input(|i| i.raw.dropped_files.iter().find_map(|f| f.path.clone()));
        if let (Some(p), false) = (dropped, busy) {
            self.path = p.display().to_string();
            self.report = None;
            self.error = None;
        }
        if self.inspection.as_ref().is_none_or(|i| i.path != self.path) {
            let result = if self.path.trim().is_empty() { Err(String::new()) } else { inspect(&clean_path(&self.path)) };
            self.inspection = Some(Inspection { path: self.path.clone(), result });
        }
        // two_columns nhận hai bao đóng cùng lúc nhưng gọi lần lượt, nên RefCell không bao giờ bị mượn chồng.
        let settings = std::cell::RefCell::new(settings);
        ui::two_columns(ui, 880.0, 0.42, |ui| settings.borrow_mut().show(ui, true, busy), |ui| self.file_card(ui, &settings.borrow(), busy));
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some((encrypt, job)) = &self.job else { return };
        let encrypt = *encrypt;
        match job.poll(ctx) {
            Poll::Pending => {}
            Poll::Done(r) => {
                self.job = None;
                self.inspection = None;
                match r {
                    Ok(rep) => self.report = Some((encrypt, rep)),
                    Err(e) => self.error = Some(e),
                }
            }
            Poll::Crashed => {
                self.job = None;
                self.error = Some("Luồng xử lý tệp kết thúc bất thường.".into());
            }
        }
    }

    fn drop_zone(&mut self, ui: &mut Ui, busy: bool) {
        let p = ui::palette(ui);
        let a = ui::accent(ui);
        let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
        egui::Frame::new()
            .fill(if hovering { a.main.gamma_multiply(0.15) } else { p.surface2 })
            .stroke(Stroke::new(if hovering { 2.0 } else { 1.0 }, if hovering { a.main } else { p.border }))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(14, 16))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new(if hovering { "📥 Thả tệp vào đây" } else { "📁 Kéo thả một tệp vào cửa sổ" }).font(ui::bold(15.0)).color(if hovering { a.main } else { p.text2 }));
                    ui::hint(ui, "hoặc dán đường dẫn đầy đủ vào ô bên dưới");
                });
            });
        ui.add_space(6.0);
        ui::field_label(ui, "Đường dẫn tệp");
        ui.add_enabled_ui(!busy, |ui| {
            if ui::text_line(ui, &mut self.path, r"Ví dụ C:\Users\ban\Documents\bao-cao.pdf", true).changed() {
                self.report = None;
                self.error = None;
            }
        });
    }

    fn file_card(&mut self, ui: &mut Ui, settings: &Settings, busy: bool) {
        ui::card(ui, "Tệp", Some("Tệp kết quả được ghi cạnh tệp gốc và không bao giờ ghi đè tệp có sẵn"), |ui| {
            self.drop_zone(ui, busy);
            let (can_encrypt, can_decrypt) = self.inspection_view(ui);
            ui.add_space(6.0);
            let pw_error = settings.password_error();
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled_ui(!busy && can_encrypt && pw_error.is_none(), |ui| {
                    if ui::primary_button(ui, &format!("🔒 Mã hoá thành .{}", file_crypt::EXTENSION)).clicked() {
                        self.start(ui.ctx(), settings, true);
                    }
                });
                ui.add_enabled_ui(!busy && can_decrypt && pw_error.is_none(), |ui| {
                    if ui::soft_button(ui, "🔓 Giải mã").clicked() {
                        self.start(ui.ctx(), settings, false);
                    }
                });
            });
            if let Some(e) = pw_error {
                ui::hint(ui, &format!("{e} Mật khẩu nhập ở thẻ thiết lập."));
            }
            if let Some((encrypt, job)) = &self.job {
                ui.add_space(6.0);
                let pr = &job.progress;
                if pr.phase.load(Ordering::Relaxed) == PHASE_KDF {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Đang dẫn xuất khoá bằng PBKDF2…");
                    });
                } else {
                    let (done, total) = (pr.done.load(Ordering::Relaxed), pr.total.load(Ordering::Relaxed));
                    let verb = if *encrypt { "Đang mã hoá" } else { "Đang giải mã" };
                    ui::progress(ui, pr.fraction(), &format!("{verb} {} / {} ({:.0}%)", format_bytes(done), format_bytes(total), pr.fraction() * 100.0));
                }
                if ui.button("✖ Huỷ").clicked() {
                    pr.cancel.store(true, Ordering::Relaxed);
                }
            }
            if let Some(e) = &self.error {
                ui.add_space(6.0);
                ui::alert(ui, Tone::Err, e);
            }
            self.report_view(ui);
        });
    }

    /// Hiện thông tin tệp; trả về (có thể mã hoá, có thể giải mã).
    fn inspection_view(&self, ui: &mut Ui) -> (bool, bool) {
        let Some(ins) = &self.inspection else { return (false, false) };
        match &ins.result {
            Err(e) if e.is_empty() => {
                ui::hint(ui, "Chưa chọn tệp.");
                (false, false)
            }
            Err(e) => {
                ui::field_error(ui, Some(e));
                (false, false)
            }
            Ok(info) => {
                ui.horizontal_wrapped(|ui| {
                    ui::badge(ui, &format_bytes(info.size), None);
                    match &info.package {
                        Some(Ok(_)) => ui::badge(ui, "Gói NT101", Some(Tone::Ok)),
                        Some(Err(_)) => ui::badge(ui, "Gói NT101 hỏng", Some(Tone::Err)),
                        None => ui::badge(ui, "Tệp thường", Some(Tone::Info)),
                    };
                });
                match &info.package {
                    Some(Ok(h)) => {
                        ui::hint(ui, &format!("Phần đầu gói: {}. Khi giải mã, thuật toán và chế độ được đọc từ gói; chỉ cần mật khẩu.", h.summary()));
                        (true, true)
                    }
                    Some(Err(e)) => {
                        ui::field_error(ui, Some(e));
                        (true, false)
                    }
                    None => (true, false),
                }
            }
        }
    }

    fn start(&mut self, ctx: &egui::Context, s: &Settings, encrypt: bool) {
        self.error = None;
        self.report = None;
        let path = clean_path(&self.path);
        let (password, algorithm, mode, iterations) = (s.password.clone(), s.algorithm, s.mode, s.iterations);
        let job = Job::spawn(ctx, move |progress| {
            let r = if encrypt {
                file_crypt::encrypt_file(&path, &password, algorithm, mode, iterations, progress)
            } else {
                file_crypt::decrypt_file(&path, &password, progress)
            };
            r.map_err(|e| e.to_string())
        });
        self.job = Some((encrypt, job));
    }

    fn report_view(&mut self, ui: &mut Ui) {
        let Some((encrypt, rep)) = &self.report else { return };
        ui.add_space(8.0);
        let out = rep.output.display().to_string();
        ui::alert(ui, Tone::Ok, &format!("{} xong. Đã ghi: {out}", if *encrypt { "Mã hoá" } else { "Giải mã" }));
        let mut use_output = false;
        ui.horizontal_wrapped(|ui| {
            ui::copy_button(ui, &out);
            use_output = ui.small_button("↪ Chọn tệp kết quả").on_hover_text("Đưa tệp vừa tạo vào ô đường dẫn").clicked();
        });
        ui::stats_row(
            ui,
            &[
                ("Tệp vào", format_bytes(rep.bytes_in)),
                ("Tệp ra", format_bytes(rep.bytes_out)),
                ("Số khối", rep.blocks.to_string()),
                ("PBKDF2", ui::format_duration(rep.kdf_time)),
                ("Mã khối", ui::format_duration(rep.cipher_time)),
                ("Tốc độ", format_speed(rep.bytes_in, rep.cipher_time)),
            ],
        );
        ui::key_values(ui, "symmetric-file-report", &[("Thiết lập", rep.header.summary()), ("Tệp kết quả", out.clone())]);
        if *encrypt {
            ui::hint(ui, "Gói không có mã xác thực: nếu tệp bị sửa, việc giải mã vẫn có thể thành công nhưng ra dữ liệu sai. Ngoài thực tế hãy dùng AEAD.");
        }
        if use_output {
            self.path = out;
            self.report = None;
        }
    }
}
