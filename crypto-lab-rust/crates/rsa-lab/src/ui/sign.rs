//! Thẻ "Chữ ký số": ký và xác minh RSASSA-PKCS1-v1_5 với SHA-256.

use std::time::{Duration, Instant};

use egui::Ui;
use lab_common::bytes::{self, Format};
use lab_common::sha256;
use lab_common::ui::{self as lui, Tone};

use super::keys::KeyMaterial;
use super::widgets::{format_options, spaced_hex_preview, take_finished, Job};
use crate::error::RsaError;
use crate::signature::{self, Verification};

/// Kết quả ký: chữ ký và thời gian thực hiện.
type SignOutcome = Result<(Vec<u8>, Duration), RsaError>;

pub struct SignPanel {
    msg_fmt: Format,
    sig_fmt: Format,
    message: String,
    signature: Option<(Vec<u8>, Duration)>,
    sign_error: Option<String>,
    sign_job: Option<Job<SignOutcome>>,
    verify_message: String,
    verify_sig: String,
    verify_result: Option<Result<Verification, String>>,
    verify_job: Option<Job<Result<Verification, RsaError>>>,
}

impl Default for SignPanel {
    fn default() -> Self {
        Self {
            msg_fmt: Format::Text,
            sig_fmt: Format::Base64,
            message: "Tôi đồng ý chuyển 100 điểm cho bạn An. Ký tên: Bình.".into(),
            signature: None,
            sign_error: None,
            sign_job: None,
            verify_message: String::new(),
            verify_sig: String::new(),
            verify_result: None,
            verify_job: None,
        }
    }
}

impl SignPanel {
    pub fn ui(&mut self, ui: &mut Ui, key: Option<&KeyMaterial>) {
        self.poll(ui);
        lui::card(
            ui,
            "Chữ ký số RSASSA-PKCS1-v1_5 (SHA-256)",
            Some("Ký bằng khoá bí mật, ai có khoá công khai cũng xác minh được."),
            |ui| {
                let Some(km) = key else {
                    lui::alert(ui, Tone::Info, "Chưa có khoá. Hãy sinh khoá mới hoặc nhập khoá PEM ở phần bên cạnh.");
                    return;
                };
                ui.horizontal_wrapped(|ui| {
                    lui::field_label(ui, "Định dạng thông điệp");
                    lui::segmented(ui, &mut self.msg_fmt, &format_options(true));
                });
                ui.horizontal_wrapped(|ui| {
                    lui::field_label(ui, "Định dạng chữ ký");
                    lui::segmented(ui, &mut self.sig_fmt, &format_options(false));
                });
                ui.separator();
                self.sign_section(ui, km);
                ui.separator();
                self.verify_section(ui, km);
            },
        );
        ui.add_space(12.0);
        lui::explain(
            ui,
            "Giải thích thuật toán: chữ ký RSA",
            &[
                "Ký (RFC 8017 mục 8.2): băm thông điệp bằng SHA-256, đóng gói thành DigestInfo (ghi rõ OID của hàm băm), đệm EM = 0x00 ‖ 0x01 ‖ 0xFF…0xFF ‖ 0x00 ‖ DigestInfo rồi tính s = EM^d mod n bằng CRT.",
                "Xác minh: tính EM' = s^e mod n bằng khoá công khai và so sánh với EM dựng lại từ thông điệp. Chỉ người giữ d mới tạo được s hợp lệ, nên chữ ký bảo đảm tính xác thực và chống chối bỏ.",
                "Chữ ký PKCS#1 v1.5 là tất định: cùng khoá và thông điệp luôn cho cùng chữ ký. Sau khi ký, ứng dụng kiểm tra s^e mod n = EM để chống tấn công lỗi phần cứng (Boneh-DeMillo-Lipton) làm lộ p, q qua CRT.",
                "Không dùng chung một cặp khoá cho cả mã hoá và ký trong hệ thống thực; lược đồ chữ ký hiện đại được khuyến nghị là RSASSA-PSS.",
            ],
        );
    }

    fn poll(&mut self, ui: &Ui) {
        if let Some(r) = take_finished(ui, &mut self.sign_job) {
            match r {
                Ok(Ok(sig)) => {
                    self.signature = Some(sig);
                    self.sign_error = None;
                }
                Ok(Err(e)) => self.sign_error = Some(e.to_string()),
                Err(e) => self.sign_error = Some(e),
            }
        }
        if let Some(r) = take_finished(ui, &mut self.verify_job) {
            self.verify_result = Some(match r {
                Ok(Ok(v)) => Ok(v),
                Ok(Err(e)) => Err(e.to_string()),
                Err(e) => Err(e),
            });
        }
    }

    fn sign_section(&mut self, ui: &mut Ui, km: &KeyMaterial) {
        ui.label(egui::RichText::new("1. Ký thông điệp").font(lui::bold(15.0)));
        lui::text_area(ui, &mut self.message, "Thông điệp cần ký…", 3, self.msg_fmt != Format::Text);
        let parsed = bytes::parse(&self.message, self.msg_fmt);
        match &parsed {
            Err(e) => lui::field_error(ui, Some(&e.to_string())),
            Ok(data) => lui::hint(ui, &format!("SHA-256: {}", bytes::to_hex(&sha256::digest(data)))),
        }
        if km.private.is_none() {
            lui::alert(ui, Tone::Warn, "Khoá hiện tại chỉ có phần công khai nên chỉ xác minh được, không ký được.");
        }
        ui.horizontal(|ui| {
            let ready = parsed.is_ok() && km.private.is_some() && self.sign_job.is_none();
            if ui.add_enabled_ui(ready, |ui| lui::primary_button(ui, "Ký")).inner.clicked() {
                if let (Ok(data), Some(sk)) = (parsed.clone(), km.private.clone()) {
                    self.sign_job = Some(Job::spawn(ui.ctx(), move || {
                        let start = Instant::now();
                        signature::sign(&sk, &data).map(|s| (s, start.elapsed()))
                    }));
                }
            }
            if self.sign_job.is_some() {
                ui.spinner();
            }
        });
        if let Some(e) = &self.sign_error {
            lui::alert(ui, Tone::Err, e);
        }
        let Some((sig, elapsed)) = &self.signature else { return };
        let text = bytes::format(sig, self.sig_fmt).unwrap_or_default();
        ui.horizontal(|ui| {
            lui::field_label(ui, &format!("Chữ ký ({} byte, {})", sig.len(), lui::format_duration(*elapsed)));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                lui::copy_button(ui, &text);
            });
        });
        lui::mono_output(ui, &text, "", 3);
        if lui::soft_button(ui, "Chuyển sang xác minh").clicked() {
            self.verify_message = self.message.clone();
            self.verify_sig = text;
            self.verify_result = None;
        }
    }

    fn verify_section(&mut self, ui: &mut Ui, km: &KeyMaterial) {
        ui.label(egui::RichText::new("2. Xác minh chữ ký").font(lui::bold(15.0)));
        lui::field_label(ui, "Thông điệp");
        lui::text_area(ui, &mut self.verify_message, "Thông điệp cần kiểm tra…", 2, self.msg_fmt != Format::Text);
        let msg = bytes::parse(&self.verify_message, self.msg_fmt);
        lui::field_error(ui, msg.as_ref().err().map(|e| e.to_string()).as_deref());
        lui::field_label(ui, "Chữ ký");
        lui::text_area(ui, &mut self.verify_sig, "Dán chữ ký…", 2, true);
        let sig = bytes::parse(&self.verify_sig, self.sig_fmt);
        match &sig {
            Err(e) => lui::field_error(ui, Some(&e.to_string())),
            Ok(s) if !s.is_empty() && s.len() != km.public.size_bytes() => {
                lui::field_error(ui, Some(&format!("Chữ ký phải dài {} byte, đang có {} byte.", km.public.size_bytes(), s.len())))
            }
            _ => {}
        }
        ui.horizontal(|ui| {
            let ready = msg.is_ok() && sig.as_ref().is_ok_and(|s| !s.is_empty()) && self.verify_job.is_none();
            if ui.add_enabled_ui(ready, |ui| lui::primary_button(ui, "Xác minh")).inner.clicked() {
                if let (Ok(m), Ok(s)) = (msg, sig) {
                    let pk = km.public.clone();
                    self.verify_job = Some(Job::spawn(ui.ctx(), move || signature::verify(&pk, &m, &s)));
                }
            }
            if self.verify_job.is_some() {
                ui.spinner();
            }
        });
        match &self.verify_result {
            Some(Ok(v)) => {
                if v.valid {
                    lui::alert(ui, Tone::Ok, "Chữ ký hợp lệ: s^e mod n khớp đúng với EM dựng lại từ thông điệp.");
                } else {
                    lui::alert(ui, Tone::Err, "Chữ ký KHÔNG hợp lệ: thông điệp đã bị sửa, chữ ký sai hoặc không khớp khoá công khai.");
                }
                lui::key_values(
                    ui,
                    "rsa-verify-em",
                    &[("EM kỳ vọng", spaced_hex_preview(&v.expected, 24)), ("s^e mod n", spaced_hex_preview(&v.recovered, 24))],
                );
            }
            Some(Err(e)) => lui::alert(ui, Tone::Err, e),
            None => {}
        }
    }
}
