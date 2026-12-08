//! Thẻ "Chế độ học": khoá RSA với số nhỏ, bảng Euclid mở rộng và bảng bình phương-và-nhân.

use egui::{RichText, Ui};
use lab_common::ui::{self as lui, Tone};
use num_bigint::BigUint;

use super::widgets::table;
use crate::learn::{self, FieldErrors, LearnCipher, LearnKey, PRESETS};
use crate::math::{signed_to_string, SqmRow};

pub struct LearnPanel {
    preset: Option<usize>,
    p: String,
    q: String,
    e: String,
    key: Option<LearnKey>,
    errors: FieldErrors,
    message: String,
    message_error: Option<String>,
    cipher: Option<LearnCipher>,
}

impl Default for LearnPanel {
    fn default() -> Self {
        let mut s = Self {
            preset: Some(0),
            p: "61".into(),
            q: "53".into(),
            e: "17".into(),
            key: None,
            errors: FieldErrors::default(),
            message: "65".into(),
            message_error: None,
            cipher: None,
        };
        s.compute();
        s.encrypt();
        s
    }
}

impl LearnPanel {
    fn compute(&mut self) {
        match learn::learn_key(&self.p, &self.q, &self.e) {
            Ok(k) => {
                self.key = Some(k);
                self.errors = FieldErrors::default();
            }
            Err(e) => {
                self.key = None;
                self.errors = e;
            }
        }
        self.cipher = None;
        self.message_error = None;
    }

    fn encrypt(&mut self) {
        let Some(k) = &self.key else { return };
        match learn::parse_message(&self.message, &k.n) {
            Ok(m) => {
                self.cipher = Some(learn::learn_encrypt(k, &m));
                self.message_error = None;
            }
            Err(e) => {
                self.cipher = None;
                self.message_error = Some(e);
            }
        }
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        // Bản sao nhỏ để cột phải chỉ đọc trong khi cột trái được phép sửa trạng thái.
        let (key, cipher) = (self.key.clone(), self.cipher.clone());
        lui::two_columns(
            ui,
            900.0,
            0.38,
            |ui| self.inputs_ui(ui),
            |ui| {
                key_steps_ui(ui, key.as_ref());
                ui.add_space(12.0);
                cipher_ui(ui, key.as_ref(), cipher.as_ref());
            },
        );
    }

    fn inputs_ui(&mut self, ui: &mut Ui) {
        lui::card(ui, "Tự chọn p, q, e", Some("Số nhỏ (dưới 10^12) để quan sát từng phép tính."), |ui| {
            lui::field_label(ui, "Ví dụ có sẵn");
            let current = self.preset.map_or("Tự nhập…", |i| PRESETS[i].0);
            let mut chosen = None;
            egui::ComboBox::from_id_salt("rsa-learn-preset").selected_text(current).width(ui.available_width()).show_ui(ui, |ui| {
                for (i, preset) in PRESETS.iter().enumerate() {
                    if ui.selectable_label(self.preset == Some(i), preset.0).clicked() {
                        chosen = Some(i);
                    }
                }
            });
            if let Some(i) = chosen {
                let (_, p, q, e) = PRESETS[i];
                (self.p, self.q, self.e) = (p.to_string(), q.to_string(), e.to_string());
                self.preset = Some(i);
                self.compute();
                self.encrypt();
            }
            let mut edited = false;
            for (name, value, err) in [
                ("p (số nguyên tố)", &mut self.p, &self.errors.p),
                ("q (số nguyên tố, khác p)", &mut self.q, &self.errors.q),
                ("e (số mũ công khai)", &mut self.e, &self.errors.e),
            ] {
                lui::field_label(ui, name);
                edited |= lui::text_line(ui, value, "", true).changed();
                lui::field_error(ui, err.as_deref());
            }
            if edited {
                self.preset = None;
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if lui::primary_button(ui, "Tính khoá từng bước").clicked() {
                    self.compute();
                    self.encrypt();
                }
                if lui::soft_button(ui, "Ngẫu nhiên").clicked() {
                    let (p, q, e) = learn::random_small_key();
                    (self.p, self.q, self.e) = (p.to_string(), q.to_string(), e.to_string());
                    self.preset = None;
                    self.compute();
                    self.encrypt();
                }
            });
        });
        ui.add_space(12.0);
        lui::card(
            ui,
            "Mã hoá một số",
            Some("Nhập số nguyên m < n hoặc đúng một ký tự (dùng mã Unicode của ký tự)."),
            |ui| {
                lui::field_label(ui, "Thông điệp m");
                lui::text_line(ui, &mut self.message, "ví dụ 65 hoặc A", true);
                lui::field_error(ui, self.message_error.as_deref());
                ui.horizontal_wrapped(|ui| {
                    let ready = self.key.is_some();
                    if ui.add_enabled_ui(ready, |ui| lui::primary_button(ui, "Mã hoá rồi giải mã")).inner.clicked() {
                        self.encrypt();
                    }
                    if ui.add_enabled_ui(ready, |ui| lui::soft_button(ui, "Ví dụ: chữ “A”")).inner.clicked() {
                        self.message = "A".into();
                        self.encrypt();
                    }
                });
                if self.key.is_none() {
                    lui::hint(ui, "Hãy sửa p, q, e hợp lệ trước khi mã hoá.");
                }
            },
        );
        ui.add_space(12.0);
        lui::explain(
            ui,
            "Giải thích: RSA hoạt động thế nào",
            &[
                "Sinh khoá: chọn hai số nguyên tố p ≠ q, tính n = p·q. Biết p, q thì dễ tính φ(n) = (p − 1)(q − 1) và λ(n) = lcm(p − 1, q − 1); không biết p, q thì phải phân tích n ra thừa số, bài toán khó khi n đủ lớn (2048 bit trở lên).",
                "Chọn e nguyên tố cùng nhau với λ(n) rồi tính d = e⁻¹ mod λ(n) bằng Euclid mở rộng. Khoá công khai là (n, e), khoá bí mật là d (cùng p, q, dP, dQ, qInv để giải mã nhanh bằng CRT).",
                "Mã hoá c = m^e mod n, giải mã m = c^d mod n. Đúng vì e·d ≡ 1 (mod λ(n)) nên m^(e·d) ≡ m (mod n) theo định lý Euler–Carmichael.",
                "Vì λ(n) chia hết φ(n) nên cả d theo λ và d theo φ đều giải mã đúng, nhưng d theo λ nhỏ hơn hoặc bằng; FIPS 186-5 dùng λ(n).",
            ],
        );
        lui::explain(
            ui,
            "Giải thích: Euclid mở rộng và bình phương-và-nhân",
            &[
                "Euclid mở rộng duy trì các dòng (r, s, t) với bất biến r = s·λ(n) + t·e. Mỗi bước lấy thương q = ⌊r(i−1) / r(i)⌋ và tạo dòng mới bằng dòng trước trừ q lần dòng hiện tại. Khi r = 1 thì 1 ≡ t·e (mod λ(n)) nên d = t mod λ(n).",
                "Bình phương-và-nhân duyệt các bit của số mũ từ trái sang phải: mỗi bit bình phương kết quả, nếu bit bằng 1 thì nhân thêm với cơ số, luôn lấy dư theo n. Số phép nhân tỉ lệ với số bit của số mũ (khoảng 2·log₂ e), không tỉ lệ với giá trị của nó.",
            ],
        );
        lui::explain(
            ui,
            "Vì sao không dùng RSA thuần và cần OAEP",
            &[
                "RSA thuần là tất định: kẻ tấn công đoán được thông điệp ngắn (ví dụ \"có\"/\"không\") chỉ cần mã hoá thử và so sánh bản mã.",
                "RSA thuần có tính đồng cấu nhân: E(a)·E(b) mod n = E(a·b), nên kẻ tấn công biến đổi được bản mã có kiểm soát; với e = 3 và m nhỏ (m³ < n), lấy căn bậc ba thông thường là ra m.",
                "OAEP trộn thông điệp với seed ngẫu nhiên qua hai lớp mặt nạ MGF1 (cấu trúc Feistel hai vòng), khiến mỗi lần mã hoá cho bản mã khác nhau và mọi sửa đổi bản mã đều bị phát hiện khi giải mã; được chứng minh an toàn IND-CCA2 trong mô hình tiên tri ngẫu nhiên.",
            ],
        );
    }
}

fn key_steps_ui(ui: &mut Ui, key: Option<&LearnKey>) {
    lui::card(ui, "Các bước dựng khoá", None, |ui| {
        let Some(k) = key else {
            lui::alert(ui, Tone::Err, "Tham số chưa hợp lệ; xem lỗi dưới từng ô nhập.");
            return;
        };
        let p = lui::palette(ui);
        let step = |ui: &mut Ui, n: u8, text: &str| {
            ui.label(RichText::new(format!("Bước {n}. {text}")).font(lui::bold(14.5)).color(p.text));
        };
        step(ui, 1, "Kiểm tra p, q là số nguyên tố");
        lui::alert(ui, Tone::Ok, &format!("p = {} và q = {} đều là số nguyên tố (Miller-Rabin tất định), p ≠ q.", k.p, k.q));
        step(ui, 2, "Tính n, φ(n) và λ(n)");
        lui::key_values(
            ui,
            "rsa-learn-n",
            &[
                ("n = p·q", format!("{} · {} = {} ({} bit)", k.p, k.q, k.n, k.n.bits())),
                ("φ(n) = (p − 1)(q − 1)", format!("{} · {} = {}", &k.p - 1u32, &k.q - 1u32, k.phi)),
                ("λ(n) = lcm(p − 1, q − 1)", k.lambda.to_string()),
            ],
        );
        step(ui, 3, &format!("Euclid mở rộng trên (λ(n), e mod λ(n)) = ({}, {})", k.lambda, &k.e % &k.lambda));
        lui::hint(ui, "Bất biến mỗi dòng: r = s·λ(n) + t·e. Dòng tô màu có r = 1.");
        let rows: Vec<Vec<String>> = k
            .egcd
            .iter()
            .enumerate()
            .map(|(i, r)| {
                vec![
                    i.to_string(),
                    r.quotient.as_ref().map_or("—".into(), |q| q.to_string()),
                    r.r.to_string(),
                    signed_to_string(&r.s),
                    signed_to_string(&r.t),
                ]
            })
            .collect();
        table(ui, "rsa-learn-egcd", &["i", "q", "r", "s", "t"], &rows, Some(k.egcd.len() - 2));
        step(ui, 4, "Số mũ bí mật và tham số CRT");
        let t = &k.egcd[k.egcd.len() - 2].t;
        lui::key_values(
            ui,
            "rsa-learn-d",
            &[
                ("d = t mod λ(n)", format!("{} mod {} = {}", signed_to_string(t), k.lambda, k.d)),
                ("Kiểm tra e·d mod λ(n)", format!("{} · {} mod {} = {}", k.e, k.d, k.lambda, (&k.e * &k.d) % &k.lambda)),
                ("d theo φ(n)", format!("{} (cũng giải mã đúng)", k.d_phi)),
                ("dP = d mod (p − 1)", k.dp.to_string()),
                ("dQ = d mod (q − 1)", k.dq.to_string()),
                ("qInv = q⁻¹ mod p", k.qinv.to_string()),
            ],
        );
        ui.horizontal_wrapped(|ui| {
            lui::badge(ui, &format!("Khoá công khai (n, e) = ({}, {})", k.n, k.e), Some(Tone::Info));
            lui::badge(ui, &format!("Khoá bí mật d = {}", k.d), None);
        });
    });
}

fn cipher_ui(ui: &mut Ui, key: Option<&LearnKey>, cipher: Option<&LearnCipher>) {
    lui::card(
        ui,
        "Mã hoá và giải mã",
        Some("Luỹ thừa modulo bằng bình phương-và-nhân, giải mã đối chiếu thêm bằng CRT."),
        |ui| {
            let (Some(k), Some(c)) = (key, cipher) else {
                lui::alert(ui, Tone::Info, "Nhập thông điệp m rồi bấm \"Mã hoá rồi giải mã\".");
                return;
            };
            let char_note = |m: &BigUint| learn::describe_char(m).map_or(String::new(), |ch| format!(" (ký tự “{ch}”)"));
            lui::stats_row(
                ui,
                &[
                    ("Bản rõ m", format!("{}{}", c.m, char_note(&c.m))),
                    ("Bản mã c", c.c.to_string()),
                    ("Giải mã lại", format!("{}{}", c.decrypted, char_note(&c.decrypted))),
                ],
            );
            if c.decrypted == c.m && c.crt.m == c.m {
                lui::alert(ui, Tone::Ok, "Giải mã trực tiếp và giải mã CRT đều khôi phục đúng m.");
            } else {
                lui::alert(ui, Tone::Err, "Kết quả giải mã không khớp m.");
            }
            ui.label(RichText::new(format!("Mã hoá: c = m^e mod n = {}^{} mod {}", c.m, k.e, k.n)).font(lui::bold(14.5)));
            lui::hint(ui, &format!("e = {} viết ở hệ nhị phân là {}.", k.e, k.e.to_str_radix(2)));
            sqm_table(ui, "rsa-learn-enc", &c.enc_steps, &c.m);
            ui.add_space(6.0);
            ui.label(RichText::new(format!("Giải mã: m = c^d mod n = {}^{} mod {}", c.c, k.d, k.n)).font(lui::bold(14.5)));
            lui::hint(ui, &format!("d = {} viết ở hệ nhị phân là {}.", k.d, k.d.to_str_radix(2)));
            sqm_table(ui, "rsa-learn-dec", &c.dec_steps, &c.c);
            ui.add_space(6.0);
            ui.label(RichText::new("Giải mã bằng định lý số dư Trung Hoa (CRT)").font(lui::bold(14.5)));
            lui::key_values(
                ui,
                "rsa-learn-crt",
                &[
                    ("m₁ = c^dP mod p", format!("{}^{} mod {} = {}", c.c, k.dp, k.p, c.crt.m1)),
                    ("m₂ = c^dQ mod q", format!("{}^{} mod {} = {}", c.c, k.dq, k.q, c.crt.m2)),
                    ("h = qInv·(m₁ − m₂) mod p", format!("{} · ({} − {}) mod {} = {}", k.qinv, c.crt.m1, c.crt.m2, k.p, c.crt.h)),
                    ("m = m₂ + h·q", format!("{} + {} · {} = {}", c.crt.m2, c.crt.h, k.q, c.crt.m)),
                ],
            );
        },
    );
}

fn sqm_table(ui: &mut Ui, id: &str, steps: &[SqmRow], base: &BigUint) {
    let rows: Vec<Vec<String>> = steps
        .iter()
        .enumerate()
        .map(|(i, s)| {
            vec![
                (i + 1).to_string(),
                if s.bit { "1".into() } else { "0".into() },
                s.squared.to_string(),
                s.multiplied.as_ref().map_or("—".into(), |m| format!("× {base} → {m}")),
                s.multiplied.as_ref().unwrap_or(&s.squared).to_string(),
            ]
        })
        .collect();
    table(ui, id, &["Bước", "Bit", "Bình phương (mod n)", "Nhân cơ số (bit = 1)", "Kết quả"], &rows, rows.len().checked_sub(1));
}
