//! Thẻ "Mã hoá / Giải mã": chọn kiểu đệm, định dạng vào/ra, chạy trên luồng nền.

use std::time::Duration;

use egui::Ui;
use lab_common::bytes::{self, Format};
use lab_common::ui::{self as lui, Tone};

use super::keys::KeyMaterial;
use super::widgets::{format_options, take_finished, Job};
use crate::error::RsaError;
use crate::padding::{self, Padding};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Encrypt,
    Decrypt,
}

struct Outcome {
    op: Op,
    bytes: Vec<u8>,
    blocks: usize,
    elapsed: Duration,
}

pub struct CryptPanel {
    op: Op,
    padding: Padding,
    label: String,
    plain_fmt: Format,
    cipher_fmt: Format,
    input: String,
    job: Option<Job<Result<Outcome, RsaError>>>,
    outcome: Option<Outcome>,
    error: Option<String>,
}

impl Default for CryptPanel {
    fn default() -> Self {
        Self {
            op: Op::Encrypt,
            padding: Padding::Oaep,
            label: String::new(),
            plain_fmt: Format::Text,
            cipher_fmt: Format::Base64,
            input: String::new(),
            job: None,
            outcome: None,
            error: None,
        }
    }
}

const EXAMPLE: &str = "Xin chào NT101! Đây là thông điệp bí mật được mã hoá bằng RSA với đệm OAEP-SHA256.";

impl CryptPanel {
    fn input_format(&self) -> Format {
        if self.op == Op::Encrypt {
            self.plain_fmt
        } else {
            self.cipher_fmt
        }
    }

    fn output_text(&self) -> Result<String, String> {
        let Some(o) = &self.outcome else { return Ok(String::new()) };
        let fmt = if o.op == Op::Encrypt { self.cipher_fmt } else { self.plain_fmt };
        bytes::format(&o.bytes, fmt).map_err(|e| e.to_string())
    }

    pub fn ui(&mut self, ui: &mut Ui, key: Option<&KeyMaterial>) {
        if let Some(result) = take_finished(ui, &mut self.job) {
            match result {
                Ok(Ok(o)) => {
                    self.outcome = Some(o);
                    self.error = None;
                }
                Ok(Err(e)) => {
                    self.outcome = None;
                    self.error = Some(e.to_string());
                }
                Err(e) => self.error = Some(e),
            }
        }
        lui::card(
            ui,
            "Mã hoá và giải mã",
            Some("Thông điệp dài được tự động chia thành nhiều khối; mỗi khối bản mã dài đúng k byte."),
            |ui| {
                let Some(km) = key else {
                    lui::alert(ui, Tone::Info, "Chưa có khoá. Hãy sinh khoá mới hoặc nhập khoá PEM ở phần bên cạnh.");
                    return;
                };
                self.controls(ui, km);
            },
        );
        ui.add_space(12.0);
        lui::explain(
            ui,
            "Giải thích thuật toán: mã hoá và đệm",
            &[
                "RSA mã hoá số nguyên m < n thành c = m^e mod n và giải mã m = c^d mod n. Ở đây phép giải mã dùng định lý số dư Trung Hoa với p, q (nhanh hơn khoảng 3 đến 4 lần) rồi kiểm tra chéo bằng m^e mod n để phát hiện lỗi tính toán.",
                "OAEP-SHA256 (RFC 8017 mục 7.1): EM = 0x00 ‖ maskedSeed ‖ maskedDB, với DB = SHA-256(nhãn) ‖ 0x00… ‖ 0x01 ‖ M; mặt nạ sinh bởi MGF1-SHA256 từ seed ngẫu nhiên 32 byte. Mỗi khối chứa tối đa k − 2·32 − 2 byte. Bản mã được ngẫu nhiên hoá và an toàn trước tấn công bản mã chọn lọc (IND-CCA2).",
                "PKCS#1 v1.5 (RFC 8017 mục 7.2): EM = 0x00 ‖ 0x02 ‖ PS ‖ 0x00 ‖ M với PS gồm ít nhất 8 byte ngẫu nhiên khác 0, tối đa k − 11 byte. Dễ bị tấn công Bleichenbacher (1998) nếu máy chủ để lộ việc đệm sai, nên chỉ dùng để tương thích với hệ thống cũ.",
                "RSA thuần (sách giáo khoa): mã hoá trực tiếp, tất định, mỗi khối tối đa k − 1 byte. Cùng thông điệp luôn cho cùng bản mã (đoán được bản rõ ngắn), có tính đồng cấu nhân E(a)·E(b) = E(a·b) và với e nhỏ, thông điệp ngắn có thể bị khôi phục bằng căn bậc e thông thường.",
                "Khi giải mã thất bại, ứng dụng chỉ báo một lỗi chung, không nói rõ byte đệm nào sai, để không trở thành oracle đệm cho kẻ tấn công.",
            ],
        );
    }

    fn controls(&mut self, ui: &mut Ui, km: &KeyMaterial) {
        let k = km.public.size_bytes();
        ui.horizontal_wrapped(|ui| {
            if lui::segmented(ui, &mut self.op, &[(Op::Encrypt, "Mã hoá"), (Op::Decrypt, "Giải mã")]) {
                self.outcome = None;
                self.error = None;
            }
        });
        lui::field_label(ui, "Kiểu đệm");
        if lui::segmented(
            ui,
            &mut self.padding,
            &[(Padding::Oaep, "OAEP-SHA256 (khuyến nghị)"), (Padding::Pkcs1v15, "PKCS#1 v1.5"), (Padding::Raw, "RSA thuần")],
        ) {
            self.outcome = None;
        }
        match self.padding {
            Padding::Raw => lui::alert(
                ui,
                Tone::Warn,
                "RSA thuần không an toàn: tất định, có tính đồng cấu nhân và byte 0x00 ở đầu khối cuối bị mất. Chỉ dùng để minh hoạ.",
            ),
            Padding::Pkcs1v15 => lui::hint(ui, "PKCS#1 v1.5 chỉ nên dùng để tương thích; hệ thống mới nên dùng OAEP."),
            Padding::Oaep => {
                lui::field_label(ui, "Nhãn OAEP (tuỳ chọn, mặc định rỗng)");
                lui::text_line(ui, &mut self.label, "để trống theo mặc định", false);
            }
        }
        let max = padding::max_message_len(k, self.padding);
        if let Err(e) = &max {
            lui::alert(ui, Tone::Err, &e.to_string());
        }
        ui.add_space(4.0);
        let in_fmt = self.input_format();
        lui::field_label(ui, if self.op == Op::Encrypt { "Định dạng thông điệp" } else { "Định dạng bản mã" });
        if self.op == Op::Encrypt {
            lui::segmented(ui, &mut self.plain_fmt, &format_options(true));
        } else {
            lui::segmented(ui, &mut self.cipher_fmt, &format_options(false));
        }
        lui::field_label(ui, if self.op == Op::Encrypt { "Thông điệp" } else { "Bản mã" });
        let hint_text = if self.op == Op::Encrypt {
            "Nhập thông điệp cần mã hoá…"
        } else {
            "Dán bản mã (gồm một hoặc nhiều khối k byte)…"
        };
        lui::text_area(ui, &mut self.input, hint_text, 4, in_fmt != Format::Text);
        let parsed = bytes::parse(&self.input, in_fmt);
        match (&parsed, &max) {
            (Err(e), _) => lui::field_error(ui, Some(&e.to_string())),
            (Ok(data), Ok(max)) if self.op == Op::Encrypt => {
                let blocks = if data.is_empty() { 1 } else { data.len().div_ceil(*max) };
                lui::hint(ui, &format!("{} byte, sẽ chia thành {blocks} khối, bản mã dài {} byte.", data.len(), blocks * k));
            }
            (Ok(data), _) if self.op == Op::Decrypt && !data.is_empty() && data.len() % k != 0 => {
                lui::field_error(ui, Some(&format!("Bản mã dài {} byte, không phải bội số của k = {k} byte.", data.len())));
            }
            _ => {}
        }
        if self.op == Op::Decrypt {
            ui.add_space(2.0);
            lui::field_label(ui, "Định dạng kết quả");
            lui::segmented(ui, &mut self.plain_fmt, &format_options(true));
        } else {
            lui::field_label(ui, "Định dạng bản mã đầu ra");
            lui::segmented(ui, &mut self.cipher_fmt, &format_options(false));
        }
        ui.add_space(6.0);
        let no_private = self.op == Op::Decrypt && km.private.is_none();
        if no_private {
            lui::alert(ui, Tone::Warn, "Khoá hiện tại chỉ có phần công khai nên không giải mã được.");
        }
        ui.horizontal_wrapped(|ui| {
            let ready = parsed.is_ok() && max.is_ok() && self.job.is_none() && !no_private;
            let label = if self.op == Op::Encrypt { "Mã hoá" } else { "Giải mã" };
            if ui.add_enabled_ui(ready, |ui| lui::primary_button(ui, label)).inner.clicked() {
                if let Ok(data) = parsed {
                    self.run(ui.ctx(), km, data);
                }
            }
            if self.op == Op::Encrypt && lui::soft_button(ui, "Điền ví dụ").clicked() {
                self.plain_fmt = Format::Text;
                self.input = EXAMPLE.to_string();
            }
            if self.job.is_some() {
                ui.spinner();
            }
        });
        self.result_ui(ui, k, max.ok());
    }

    fn run(&mut self, ctx: &egui::Context, km: &KeyMaterial, data: Vec<u8>) {
        let (op, padding, label) = (self.op, self.padding, self.label.clone().into_bytes());
        let public = km.public.clone();
        let private = km.private.clone();
        self.error = None;
        self.job = Some(Job::spawn(ctx, move || {
            let start = std::time::Instant::now();
            let (bytes, blocks) = match op {
                Op::Encrypt => {
                    let enc = padding::encrypt(&public, &data, padding, &label)?;
                    (enc.ciphertext, enc.blocks)
                }
                Op::Decrypt => {
                    let sk = private.ok_or_else(|| RsaError::InvalidKey("thiếu khoá bí mật.".into()))?;
                    let blocks = data.len() / sk.size_bytes().max(1);
                    (padding::decrypt(&sk, &data, padding, &label)?, blocks)
                }
            };
            Ok(Outcome { op, bytes, blocks, elapsed: start.elapsed() })
        }));
    }

    fn result_ui(&mut self, ui: &mut Ui, k: usize, max: Option<usize>) {
        if let Some(e) = &self.error {
            lui::alert(ui, Tone::Err, e);
        }
        let Some(o) = &self.outcome else { return };
        ui.separator();
        let output = self.output_text();
        let title = if o.op == Op::Encrypt { "Bản mã" } else { "Thông điệp đã giải mã" };
        let text = output.clone().unwrap_or_default();
        ui.horizontal(|ui| {
            lui::field_label(ui, title);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                lui::copy_button(ui, &text);
            });
        });
        match &output {
            Ok(t) => lui::mono_output(ui, t, "(rỗng)", 4),
            Err(e) => lui::field_error(ui, Some(e)),
        }
        lui::stats_row(
            ui,
            &[
                ("Kích thước khối k", format!("{k} byte")),
                ("Byte tối đa mỗi khối", max.map_or("—".into(), |m| m.to_string())),
                ("Số khối", o.blocks.to_string()),
                ("Thời gian", lui::format_duration(o.elapsed)),
            ],
        );
        let swap_label = if o.op == Op::Encrypt { "Dùng bản mã để giải mã" } else { "Dùng kết quả để mã hoá lại" };
        if output.is_ok() && lui::soft_button(ui, swap_label).clicked() {
            self.input = text;
            self.op = if o.op == Op::Encrypt { Op::Decrypt } else { Op::Encrypt };
            self.outcome = None;
        }
    }
}
