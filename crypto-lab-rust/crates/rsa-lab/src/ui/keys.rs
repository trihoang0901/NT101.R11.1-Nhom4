//! Khu vực quản lý khoá: sinh khoá trên luồng nền (có tiến độ và huỷ), hiển thị
//! các thành phần, xuất PEM theo PKCS#1 hoặc PKCS#8/SPKI và nhập khoá PEM.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use egui::Ui;
use lab_common::ui::{self as lui, Tone};
use num_bigint::BigUint;

use super::widgets::{number_rows, poll_job, take_finished, Job};
use crate::der::{self, ImportedKey, KeyEncoding};
use crate::error::RsaError;
use crate::key::{self, PrivateKey, PublicKey};
use crate::learn::parse_decimal;
use crate::prime::GenProgress;

/// Khoá đang dùng cùng thông tin nguồn gốc.
pub struct KeyMaterial {
    pub public: PublicKey,
    pub private: Option<PrivateKey>,
    pub origin: String,
    pub gen_time: Option<Duration>,
    pub candidates: Option<(u64, u64)>,
}

struct GenJob {
    job: Job<Result<PrivateKey, RsaError>>,
    progress: Arc<GenProgress>,
    bits: u64,
}

pub struct KeyPanel {
    pub key: Option<Arc<KeyMaterial>>,
    bits: u64,
    e_input: String,
    gen: Option<GenJob>,
    gen_message: Option<(Tone, String)>,
    expanded: bool,
    encoding: KeyEncoding,
    pem_input: String,
    import_job: Option<Job<Result<der::Imported, RsaError>>>,
    import_message: Option<(Tone, String)>,
}

impl Default for KeyPanel {
    fn default() -> Self {
        Self {
            key: None,
            bits: 2048,
            e_input: key::DEFAULT_E.to_string(),
            gen: None,
            gen_message: None,
            expanded: false,
            encoding: KeyEncoding::Pkcs8,
            pem_input: String::new(),
            import_job: None,
            import_message: None,
        }
    }
}

const SIZE_LABELS: [(u64, &str); 5] = [(512, "512"), (1024, "1024"), (2048, "2048"), (3072, "3072"), (4096, "4096")];

fn size_hint(bits: u64) -> &'static str {
    match bits {
        512 => "Chỉ để minh hoạ: modulo 512 bit đã bị phân tích công khai từ năm 1999, và quá ngắn cho OAEP-SHA256.",
        1024 => "Không còn được coi là an toàn; dùng để thử nghiệm nhanh.",
        2048 => "Mức tối thiểu khuyến nghị hiện nay (tương đương khoảng 112 bit an toàn).",
        3072 => "Tương đương khoảng 128 bit an toàn, ngang AES-128.",
        _ => "Rất an toàn nhưng sinh khoá có thể mất vài giây đến vài chục giây.",
    }
}

impl KeyPanel {
    /// Bắt đầu sinh khoá với độ dài cho trước (dùng cho nút "sinh nhanh" ở nơi khác).
    pub fn start_generation(&mut self, ctx: &egui::Context, bits: u64) {
        let e = match parse_decimal(&self.e_input, "e").map_err(RsaError::InvalidParameter).and_then(|e| {
            key::validate_public_exponent(&e)?;
            Ok(e)
        }) {
            Ok(e) => e,
            Err(err) => {
                self.gen_message = Some((Tone::Err, err.to_string()));
                return;
            }
        };
        self.bits = bits;
        self.gen_message = None;
        let progress = Arc::new(GenProgress::default());
        let shared = Arc::clone(&progress);
        let job = Job::spawn(ctx, move || key::generate(bits, &e, &shared));
        self.gen = Some(GenJob { job, progress, bits });
    }

    fn cancel_generation(&mut self) {
        if let Some(g) = self.gen.take() {
            g.progress.cancel.store(true, Ordering::Relaxed);
            self.gen_message = Some((Tone::Warn, "Đã huỷ sinh khoá.".into()));
        }
    }

    /// Vẽ thẻ sinh khoá và nhập PEM.
    pub fn controls_ui(&mut self, ui: &mut Ui) {
        self.poll_generation(ui);
        lui::card(
            ui,
            "Sinh cặp khoá mới",
            Some("Chạy trên luồng nền, giao diện không bị đơ; có thể huỷ bất cứ lúc nào."),
            |ui| {
                lui::field_label(ui, "Độ dài modulo n (bit)");
                let mut bits = self.bits;
                ui.add_enabled_ui(self.gen.is_none(), |ui| lui::segmented(ui, &mut bits, &SIZE_LABELS));
                self.bits = bits;
                lui::hint(ui, size_hint(self.bits));
                ui.add_space(4.0);
                lui::field_label(ui, "Số mũ công khai e");
                lui::text_line(ui, &mut self.e_input, "65537", true);
                let e_error = parse_decimal(&self.e_input, "e")
                    .map_err(RsaError::InvalidParameter)
                    .and_then(|e| key::validate_public_exponent(&e))
                    .err()
                    .map(|e| e.to_string());
                lui::field_error(ui, e_error.as_deref());
                if e_error.is_none() && self.e_input.trim() != "65537" {
                    lui::hint(ui, "Khuyến nghị dùng e = 65537: đủ lớn để tránh tấn công số mũ nhỏ mà vẫn mã hoá nhanh.");
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let can_start = self.gen.is_none() && e_error.is_none();
                    if ui.add_enabled_ui(can_start, |ui| lui::primary_button(ui, "Sinh khoá")).inner.clicked() {
                        self.start_generation(ui.ctx(), self.bits);
                    }
                    if self.gen.is_some() && lui::soft_button(ui, "Huỷ").clicked() {
                        self.cancel_generation();
                    }
                });
                if let Some(g) = &self.gen {
                    let prog = &g.progress;
                    let stage = prog.stage.load(Ordering::Relaxed);
                    let text = match stage {
                        0 => format!("Đang tìm số nguyên tố p ({} bit)…", g.bits / 2),
                        1 => format!("Đang tìm số nguyên tố q ({} bit)…", g.bits / 2),
                        _ => "Đang tính n, λ(n), d và các tham số CRT…".to_string(),
                    };
                    ui.add_space(4.0);
                    lui::progress(ui, prog.fraction(g.bits / 2), &text);
                    lui::stats_row(
                        ui,
                        &[
                            ("Thời gian", lui::format_duration(g.job.started.elapsed())),
                            ("Ứng viên đã xét", prog.candidates.load(Ordering::Relaxed).to_string()),
                            ("Chạy Miller-Rabin", prog.mr_tests.load(Ordering::Relaxed).to_string()),
                        ],
                    );
                }
                if let Some((tone, msg)) = &self.gen_message {
                    lui::alert(ui, *tone, msg);
                }
            },
        );
        ui.add_space(12.0);
        self.import_ui(ui);
    }

    fn poll_generation(&mut self, ui: &Ui) {
        let Some(g) = self.gen.take() else { return };
        let Some(result) = poll_job(ui, &g.job) else {
            self.gen = Some(g);
            return;
        };
        let elapsed = g.job.started.elapsed();
        match result {
            Ok(Ok(private)) => {
                let candidates = (g.progress.candidates.load(Ordering::Relaxed), g.progress.mr_tests.load(Ordering::Relaxed));
                self.gen_message =
                    Some((Tone::Ok, format!("Đã sinh khoá {} bit trong {}.", private.bits(), lui::format_duration(elapsed))));
                self.key = Some(Arc::new(KeyMaterial {
                    public: private.public(),
                    private: Some(private),
                    origin: format!("Sinh trong ứng dụng ({} bit)", g.bits),
                    gen_time: Some(elapsed),
                    candidates: Some(candidates),
                }));
            }
            Ok(Err(RsaError::Cancelled)) => self.gen_message = Some((Tone::Warn, "Đã huỷ sinh khoá.".into())),
            Ok(Err(e)) => self.gen_message = Some((Tone::Err, e.to_string())),
            Err(e) => self.gen_message = Some((Tone::Err, e)),
        }
    }

    fn import_ui(&mut self, ui: &mut Ui) {
        if let Some(result) = take_finished(ui, &mut self.import_job) {
            self.import_message = Some(match result {
                Ok(Ok(imported)) => {
                    let (public, private, kind) = match imported.key {
                        ImportedKey::Public(pk) => (pk, None, "khoá công khai"),
                        ImportedKey::Private(sk) => (sk.public(), Some(sk), "khoá bí mật"),
                    };
                    let msg =
                        format!("Đã nhập {kind} {} bit ({}); các thành phần đã được kiểm tra nhất quán.", public.bits(), imported.format);
                    self.key = Some(Arc::new(KeyMaterial {
                        public,
                        private,
                        origin: format!("Nhập từ PEM ({})", imported.format),
                        gen_time: None,
                        candidates: None,
                    }));
                    (Tone::Ok, msg)
                }
                Ok(Err(e)) => (Tone::Err, e.to_string()),
                Err(e) => (Tone::Err, e),
            });
        }
        lui::card(
            ui,
            "Nhập khoá PEM",
            Some("Hỗ trợ RSA PUBLIC KEY, PUBLIC KEY, RSA PRIVATE KEY và PRIVATE KEY (không mật khẩu)."),
            |ui| {
                lui::text_area(ui, &mut self.pem_input, "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----", 5, true);
                ui.horizontal(|ui| {
                    let busy = self.import_job.is_some();
                    if ui
                        .add_enabled_ui(!busy && !self.pem_input.trim().is_empty(), |ui| lui::primary_button(ui, "Nhập khoá"))
                        .inner
                        .clicked()
                    {
                        let text = self.pem_input.clone();
                        self.import_job = Some(Job::spawn(ui.ctx(), move || der::parse_pem(&text)));
                        self.import_message = None;
                    }
                    if busy {
                        ui.spinner();
                        lui::hint(ui, "Đang kiểm tra tính nguyên tố của p, q…");
                    }
                    if lui::soft_button(ui, "Xoá").clicked() {
                        self.pem_input.clear();
                        self.import_message = None;
                    }
                });
                if let Some((tone, msg)) = &self.import_message {
                    lui::alert(ui, *tone, msg);
                }
            },
        );
    }

    /// Vẽ thẻ khoá hiện tại cùng phần xuất PEM.
    pub fn current_ui(&mut self, ui: &mut Ui) {
        lui::card(ui, "Khoá hiện tại", None, |ui| {
            let Some(km) = &self.key else {
                lui::alert(ui, Tone::Info, "Chưa có khoá. Hãy sinh khoá mới hoặc nhập khoá PEM.");
                return;
            };
            ui.horizontal_wrapped(|ui| {
                lui::badge(
                    ui,
                    if km.private.is_some() { "Cặp khoá đầy đủ" } else { "Chỉ khoá công khai" },
                    Some(if km.private.is_some() { Tone::Ok } else { Tone::Info }),
                );
                lui::badge(ui, &km.origin, None);
            });
            let mut stats = vec![("Số bit của n", km.public.bits().to_string()), ("k (byte)", km.public.size_bytes().to_string())];
            if let Some(t) = km.gen_time {
                stats.push(("Thời gian sinh", lui::format_duration(t)));
            }
            lui::stats_row(ui, &stats);
            if let Some((c, mr)) = km.candidates {
                lui::hint(ui, &format!("Đã xét {c} ứng viên lẻ, trong đó {mr} ứng viên qua sàng và phải chạy Miller-Rabin."));
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                lui::field_label(ui, "Các thành phần (hex)");
                let label = if self.expanded { "Thu gọn" } else { "Mở rộng" };
                if lui::soft_button(ui, label).clicked() {
                    self.expanded = !self.expanded;
                }
            });
            let mut rows: Vec<(&str, &str, &BigUint)> = vec![("n", "modulo = p·q", &km.public.n), ("e", "số mũ công khai", &km.public.e)];
            if let Some(sk) = &km.private {
                rows.extend([
                    ("d", "số mũ bí mật = e⁻¹ mod λ(n)", &sk.d),
                    ("p", "thừa số nguyên tố thứ nhất", &sk.p),
                    ("q", "thừa số nguyên tố thứ hai", &sk.q),
                    ("dP", "d mod (p − 1)", &sk.dp),
                    ("dQ", "d mod (q − 1)", &sk.dq),
                    ("qInv", "q⁻¹ mod p", &sk.qinv),
                ]);
            }
            number_rows(ui, &rows, self.expanded);
            ui.separator();
            lui::field_label(ui, "Xuất khoá PEM");
            lui::segmented(ui, &mut self.encoding, &[(KeyEncoding::Pkcs8, "PKCS#8 / SPKI"), (KeyEncoding::Pkcs1, "PKCS#1")]);
            let public_pem = der::public_pem(&km.public, self.encoding);
            pem_block(
                ui,
                if self.encoding == KeyEncoding::Pkcs1 { "Khoá công khai (RSA PUBLIC KEY)" } else { "Khoá công khai (PUBLIC KEY)" },
                &public_pem,
            );
            if let Some(sk) = &km.private {
                let private_pem = der::private_pem(sk, self.encoding);
                pem_block(
                    ui,
                    if self.encoding == KeyEncoding::Pkcs1 { "Khoá bí mật (RSA PRIVATE KEY)" } else { "Khoá bí mật (PRIVATE KEY)" },
                    &private_pem,
                );
                lui::alert(ui, Tone::Warn, "Không chia sẻ khoá bí mật. Khoá sinh ở đây chỉ phục vụ học tập.");
            }
        });
    }
}

fn pem_block(ui: &mut Ui, title: &str, pem: &str) {
    ui.horizontal(|ui| {
        lui::hint(ui, title);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            lui::copy_button(ui, pem);
        });
    });
    egui::ScrollArea::vertical().id_salt(title).max_height(240.0).show(ui, |ui| lui::mono_output(ui, pem, "", 4));
}
