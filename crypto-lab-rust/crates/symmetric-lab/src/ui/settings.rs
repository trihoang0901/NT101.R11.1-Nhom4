//! Thẻ "Thiết lập" dùng chung cho mã hoá văn bản và mã hoá tệp: thuật toán, chế độ, khoá, IV.

use crate::cipher::{Algorithm, Cipher, Mode};
use crate::des::Des;
use crate::package::{DEFAULT_ITERATIONS, MAX_ITERATIONS};
use egui::Ui;
use lab_common::{bytes, rng, ui};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Password,
    Hex,
}

/// Thiết lập thuật toán do người dùng chọn.
pub struct Settings {
    pub algorithm: Algorithm,
    pub mode: Mode,
    pub key_source: KeySource,
    pub key_hex: String,
    pub password: String,
    show_password: bool,
    pub iterations: u32,
    pub iv_hex: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            algorithm: Algorithm::Aes128,
            mode: Mode::Cbc,
            key_source: KeySource::Password,
            key_hex: String::new(),
            password: String::new(),
            show_password: false,
            iterations: DEFAULT_ITERATIONS,
            iv_hex: String::new(),
        }
    }
}

impl Settings {
    /// Khoá hex đã kiểm tra độ dài theo thuật toán.
    pub fn key_bytes(&self) -> Result<Vec<u8>, String> {
        if self.key_hex.trim().is_empty() {
            return Err(format!("Hãy nhập khoá hex {} hoặc bấm \"Sinh khoá ngẫu nhiên\".", self.algorithm.key_len_text()));
        }
        let key = bytes::from_hex(&self.key_hex).map_err(|e| e.to_string())?;
        Cipher::new(self.algorithm, &key).map_err(|e| e.to_string())?;
        Ok(key)
    }

    /// IV người dùng nhập; `None` nghĩa là để trống (sinh ngẫu nhiên khi mã hoá).
    pub fn iv_bytes(&self) -> Result<Option<Vec<u8>>, String> {
        if !self.mode.needs_iv() || self.iv_hex.trim().is_empty() {
            return Ok(None);
        }
        let iv = bytes::from_hex(&self.iv_hex).map_err(|e| e.to_string())?;
        let bs = self.algorithm.block_size();
        if iv.len() != bs {
            return Err(format!("{} phải dài đúng {bs} byte ({} ký tự hex), đang có {} byte.", self.mode.iv_name(), bs * 2, iv.len()));
        }
        Ok(Some(iv))
    }

    pub fn password_error(&self) -> Option<&'static str> {
        self.password.is_empty().then_some("Hãy nhập mật khẩu.")
    }

    /// Vẽ thẻ thiết lập. `file_mode` ẩn phần khoá hex và IV (tệp luôn dùng mật khẩu, IV ngẫu nhiên).
    pub fn show(&mut self, ui: &mut Ui, file_mode: bool, busy: bool) {
        ui::card(ui, "Thiết lập", Some("Thuật toán, chế độ hoạt động và nguồn khoá"), |ui| {
            ui.add_enabled_ui(!busy, |ui| self.controls(ui, file_mode));
        });
    }

    fn controls(&mut self, ui: &mut Ui, file_mode: bool) {
        ui::field_label(ui, "Thuật toán");
        let algos: Vec<(Algorithm, &str)> = Algorithm::ALL.iter().map(|a| (*a, a.label())).collect();
        if ui::segmented(ui, &mut self.algorithm, &algos) {
            self.key_hex.clear();
            self.iv_hex.clear();
        }
        ui::hint(ui, &format!("Khối {} bit, khoá {}.", self.algorithm.block_size() * 8, self.algorithm.key_len_text()));
        ui.add_space(6.0);

        ui::field_label(ui, "Chế độ hoạt động");
        let modes: Vec<(Mode, &str)> = Mode::ALL.iter().map(|m| (*m, m.label())).collect();
        ui::segmented(ui, &mut self.mode, &modes);
        ui::hint(
            ui,
            match self.mode {
                Mode::Ecb => "Mỗi khối mã hoá độc lập, có đệm PKCS#7. Khối giống nhau cho bản mã giống nhau nên lộ mẫu.",
                Mode::Cbc => "Mỗi khối XOR với khối bản mã trước (khối đầu với IV), có đệm PKCS#7.",
                Mode::Ctr => "Mã hoá bộ đếm tăng dần rồi XOR với dữ liệu; không cần đệm, bản mã dài bằng bản rõ.",
            },
        );
        if self.mode == Mode::Ecb {
            ui::alert(ui, ui::Tone::Warn, "ECB không an toàn cho dữ liệu nhiều khối: các khối bản rõ trùng nhau cho khối bản mã trùng nhau.");
        }
        ui.add_space(6.0);

        if file_mode {
            self.key_source = KeySource::Password;
        } else {
            ui::field_label(ui, "Nguồn khoá");
            ui::segmented(ui, &mut self.key_source, &[(KeySource::Password, "Mật khẩu (PBKDF2)"), (KeySource::Hex, "Khoá hex")]);
        }
        match self.key_source {
            KeySource::Password => self.password_controls(ui),
            KeySource::Hex => self.key_controls(ui),
        }

        if !file_mode && self.mode.needs_iv() {
            ui.add_space(6.0);
            ui::field_label(ui, self.mode.iv_name());
            let bs = self.algorithm.block_size();
            ui::text_line(ui, &mut self.iv_hex, &format!("{} ký tự hex; để trống để sinh ngẫu nhiên", bs * 2), true);
            ui.horizontal(|ui| {
                if ui::soft_button(ui, "🎲 IV ngẫu nhiên").clicked() {
                    self.iv_hex = bytes::to_hex(&rng::bytes(bs));
                }
                if !self.iv_hex.is_empty() && ui.small_button("Xoá").clicked() {
                    self.iv_hex.clear();
                }
            });
            ui::field_error(ui, self.iv_bytes().err().as_deref());
            ui::hint(ui, "Khi giải mã gói NT101, IV được đọc từ phần đầu gói nên ô này bị bỏ qua.");
        }
    }

    fn password_controls(&mut self, ui: &mut Ui) {
        ui::field_label(ui, "Mật khẩu");
        ui.horizontal(|ui| {
            let w = (ui.available_width() - 70.0).max(120.0);
            ui.add_sized([w, 30.0], egui::TextEdit::singleline(&mut self.password).password(!self.show_password).hint_text("Nhập mật khẩu"));
            let label = if self.show_password { "Ẩn" } else { "Hiện" };
            if ui.button(label).clicked() {
                self.show_password = !self.show_password;
            }
        });
        ui::field_error(ui, self.password_error());
        ui::field_label(ui, "Số vòng PBKDF2-HMAC-SHA256");
        ui.horizontal(|ui| {
            ui.add(egui::DragValue::new(&mut self.iterations).range(1..=MAX_ITERATIONS).speed(1000.0));
            for (n, label) in [(10_000u32, "10 nghìn"), (100_000, "100 nghìn"), (600_000, "600 nghìn")] {
                if ui.selectable_label(self.iterations == n, label).clicked() {
                    self.iterations = n;
                }
            }
        });
        ui::hint(ui, "Salt ngẫu nhiên 16 byte được sinh mỗi lần mã hoá và lưu trong gói. OWASP khuyến nghị 600 000 vòng cho PBKDF2-HMAC-SHA256.");
    }

    fn key_controls(&mut self, ui: &mut Ui) {
        ui::field_label(ui, &format!("Khoá hex ({})", self.algorithm.key_len_text()));
        ui::text_line(ui, &mut self.key_hex, "Ví dụ 000102030405060708090a0b0c0d0e0f", true);
        ui.horizontal(|ui| {
            if ui::soft_button(ui, "🎲 Sinh khoá ngẫu nhiên").clicked() {
                self.key_hex = bytes::to_hex(&rng::bytes(self.algorithm.key_len()));
            }
            ui::copy_button(ui, &self.key_hex);
        });
        match self.key_bytes() {
            Err(e) => ui::field_error(ui, Some(&e)),
            Ok(key) => {
                if self.algorithm == Algorithm::Des && Des::new(&key.clone().try_into().unwrap_or([0; 8])).is_weak() {
                    ui::alert(ui, ui::Tone::Warn, "Đây là khoá yếu của DES: 16 khoá con giống nhau nên mã hoá hai lần sẽ ra lại bản rõ.");
                }
                if self.algorithm == Algorithm::TripleDes && key.len() == 24 && key[..8] == key[8..16] {
                    ui::alert(ui, ui::Tone::Warn, "K1 = K2 nên 3DES suy biến thành DES đơn với khoá K3.");
                }
            }
        }
    }
}
