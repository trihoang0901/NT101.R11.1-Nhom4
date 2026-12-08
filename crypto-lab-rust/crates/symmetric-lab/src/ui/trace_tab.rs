//! Thẻ "Minh hoạ từng vòng": trạng thái DES/AES-128 qua từng vòng và biểu đồ hiệu ứng thác lũ.

use super::trace_view::{avalanche_chart, nibble_row, state_matrix};
use crate::aes::{self, AesTrace, Step};
use crate::avalanche::{self, FlipTarget};
use crate::des::{self, subkey_bits, DesTrace};
use egui::{RichText, Ui};
use lab_common::bytes;
use lab_common::rng;
use lab_common::ui::{self, Tone};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TraceAlgo {
    Des,
    Aes128,
}

impl TraceAlgo {
    fn block(self) -> usize {
        match self {
            TraceAlgo::Des => 8,
            TraceAlgo::Aes128 => 16,
        }
    }

    fn rounds(self) -> usize {
        match self {
            TraceAlgo::Des => 16,
            TraceAlgo::Aes128 => 10,
        }
    }

    /// Ví dụ chuẩn: Grabbe cho DES, FIPS 197 Phụ lục B cho AES-128.
    fn sample(self) -> (&'static str, &'static str) {
        match self {
            TraceAlgo::Des => ("0123456789ABCDEF", "133457799BBCDFF1"),
            TraceAlgo::Aes128 => ("3243f6a8885a308d313198a2e0370734", "2b7e151628aed2a6abf7158809cf4f3c"),
        }
    }
}

enum Traced {
    Des(DesTrace),
    Aes(AesTrace),
}

pub struct TraceTab {
    algo: TraceAlgo,
    pub(super) pt_hex: String,
    key_hex: String,
    round: usize,
    target: FlipTarget,
    bit: usize,
}

impl Default for TraceTab {
    fn default() -> Self {
        let (pt, key) = TraceAlgo::Aes128.sample();
        Self { algo: TraceAlgo::Aes128, pt_hex: pt.into(), key_hex: key.into(), round: 1, target: FlipTarget::Plaintext, bit: 0 }
    }
}

/// Đọc hex có độ dài chính xác.
fn exact_hex(s: &str, len: usize, what: &str) -> Result<Vec<u8>, String> {
    let v = bytes::from_hex(s).map_err(|e| e.to_string())?;
    if v.len() != len {
        return Err(format!("{what} phải dài đúng {len} byte ({} ký tự hex), đang có {} byte.", len * 2, v.len()));
    }
    Ok(v)
}

impl TraceTab {
    pub fn show(&mut self, ui: &mut Ui) {
        let bs = self.algo.block();
        let pt = exact_hex(&self.pt_hex, bs, "Khối bản rõ");
        let key = exact_hex(&self.key_hex, bs, "Khoá");
        let traced = match (&pt, &key) {
            (Ok(p), Ok(k)) => Some(match self.algo {
                TraceAlgo::Des => Traced::Des(des::trace(u64::from_be_bytes(p[..8].try_into().unwrap_or_default()), u64::from_be_bytes(k[..8].try_into().unwrap_or_default()))),
                TraceAlgo::Aes128 => match aes::trace(&p[..16].try_into().unwrap_or_default(), k) {
                    Some(t) => Traced::Aes(t),
                    None => return,
                },
            }),
            _ => None,
        };
        // two_columns nhận hai bao đóng cùng lúc nhưng gọi lần lượt, nên RefCell không bao giờ bị mượn chồng.
        let me = std::cell::RefCell::new(&mut *self);
        ui::two_columns(
            ui,
            900.0,
            0.36,
            |ui| me.borrow_mut().input_card(ui, pt.as_ref().err(), key.as_ref().err(), traced.as_ref()),
            |ui| me.borrow_mut().rounds_card(ui, traced.as_ref()),
        );
        ui.add_space(12.0);
        if let (Ok(p), Ok(k)) = (&pt, &key) {
            self.avalanche_card(ui, p, k);
        }
    }

    fn input_card(&mut self, ui: &mut Ui, pt_err: Option<&String>, key_err: Option<&String>, traced: Option<&Traced>) {
        ui::card(ui, "Đầu vào", Some("Một khối bản rõ và khoá dạng hex"), |ui| {
            ui::field_label(ui, "Thuật toán");
            if ui::segmented(ui, &mut self.algo, &[(TraceAlgo::Des, "DES"), (TraceAlgo::Aes128, "AES-128")]) {
                let (p, k) = self.algo.sample();
                self.pt_hex = p.into();
                self.key_hex = k.into();
                self.round = self.round.min(self.algo.rounds());
                self.bit = 0;
            }
            let bs = self.algo.block();
            ui::field_label(ui, &format!("Khối bản rõ ({bs} byte, {} ký tự hex)", bs * 2));
            ui::text_line(ui, &mut self.pt_hex, "", true);
            ui::field_error(ui, pt_err.map(String::as_str));
            ui::field_label(ui, &format!("Khoá ({bs} byte, {} ký tự hex)", bs * 2));
            ui::text_line(ui, &mut self.key_hex, "", true);
            ui::field_error(ui, key_err.map(String::as_str));
            ui.horizontal_wrapped(|ui| {
                let label = if self.algo == TraceAlgo::Des { "Nạp ví dụ Grabbe" } else { "Nạp ví dụ FIPS 197" };
                if ui::soft_button(ui, label).clicked() {
                    let (p, k) = self.algo.sample();
                    self.pt_hex = p.into();
                    self.key_hex = k.into();
                }
                if ui::soft_button(ui, "🎲 Ngẫu nhiên").clicked() {
                    self.pt_hex = bytes::to_hex(&rng::bytes(bs));
                    self.key_hex = bytes::to_hex(&rng::bytes(bs));
                }
            });
            ui::hint(
                ui,
                if self.algo == TraceAlgo::Des {
                    "Ví dụ của J. Orlin Grabbe cho bản mã 85E813540F0AB405. Bit cuối của mỗi byte khoá là bit chẵn lẻ và bị PC-1 bỏ qua."
                } else {
                    "Ví dụ FIPS 197 Phụ lục B cho bản mã 3925841d02dc09fbdc118597196a0b32."
                },
            );
            if let Some(t) = traced {
                ui.add_space(6.0);
                let output = match t {
                    Traced::Des(d) => format!("{:016x}", d.output),
                    Traced::Aes(a) => bytes::to_hex(&a.output),
                };
                ui::field_label(ui, "Bản mã");
                ui::mono_output(ui, &output, "", 1);
                ui::copy_button(ui, &output);
            }
        });
    }

    fn round_slider(&mut self, ui: &mut Ui) {
        let max = self.algo.rounds();
        ui.horizontal(|ui| {
            if ui.add_enabled(self.round > 0, egui::Button::new("‹ Trước")).clicked() {
                self.round -= 1;
            }
            ui.add(egui::Slider::new(&mut self.round, 0..=max).text("vòng"));
            if ui.add_enabled(self.round < max, egui::Button::new("Sau ›")).clicked() {
                self.round += 1;
            }
        });
    }

    fn rounds_card(&mut self, ui: &mut Ui, traced: Option<&Traced>) {
        ui::card(ui, "Từng vòng", Some("Ô tô màu là giá trị vừa thay đổi so với bước trước"), |ui| {
            let Some(t) = traced else {
                ui::alert(ui, Tone::Info, "Hãy sửa lỗi ở phần đầu vào để xem minh hoạ.");
                return;
            };
            self.round_slider(ui);
            ui.add_space(6.0);
            match t {
                Traced::Aes(a) => aes_round(ui, a, self.round.min(a.rounds.len() - 1)),
                Traced::Des(d) => des_round(ui, d, self.round.min(16)),
            }
        });
    }

    fn avalanche_card(&mut self, ui: &mut Ui, pt: &[u8], key: &[u8]) {
        ui::card(ui, "Hiệu ứng thác lũ", Some("Đảo đúng một bit rồi đếm số bit trạng thái khác nhau sau mỗi vòng"), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui::field_label(ui, "Đảo bit của");
                ui::segmented(ui, &mut self.target, &[(FlipTarget::Plaintext, "Bản rõ"), (FlipTarget::Key, "Khoá")]);
            });
            let bits = self.algo.block() * 8;
            self.bit = self.bit.min(bits - 1);
            ui.horizontal(|ui| {
                ui.add(egui::Slider::new(&mut self.bit, 0..=bits - 1).text("vị trí bit (0 là bit trái nhất)"));
                if ui.small_button("🎲").on_hover_text("Chọn bit ngẫu nhiên").clicked() {
                    self.bit = (rng::u64() % bits as u64) as usize;
                }
            });
            let result = match self.algo {
                TraceAlgo::Des => Some(avalanche::des(pt.try_into().unwrap_or_default(), key.try_into().unwrap_or_default(), self.target, self.bit)),
                TraceAlgo::Aes128 => avalanche::aes(pt.try_into().unwrap_or_default(), key, self.target, self.bit),
            };
            let Some(r) = result else { return };
            if self.algo == TraceAlgo::Des && self.target == FlipTarget::Key && self.bit % 8 == 7 {
                ui::alert(ui, Tone::Info, "Bit này là bit chẵn lẻ của khoá DES, bị PC-1 loại bỏ nên bản mã không đổi chút nào.");
            }
            avalanche_chart(ui, &r.per_round, r.block_bits);
            ui::hint(ui, "Trục ngang là số vòng (0 là trạng thái trước vòng đầu tiên), trục dọc là số bit khác nhau giữa hai lần mã hoá.");
            let diff = r.output_diff();
            ui::stats_row(
                ui,
                &[
                    ("Bit bản mã khác", format!("{diff} / {}", r.block_bits)),
                    ("Tỉ lệ", format!("{:.1} %", diff as f64 * 100.0 / r.block_bits as f64)),
                    ("Vòng đạt ≥ 40 %", r.per_round.iter().position(|&v| v * 5 >= r.block_bits * 2).map_or("—".into(), |i| i.to_string())),
                ],
            );
            ui::key_values(ui, "symmetric-avalanche", &[("Bản mã gốc", bytes::to_hex(&r.output_a)), ("Bản mã sau khi đảo", bytes::to_hex(&r.output_b))]);
        });
    }
}

fn step_hint(step: Step) -> &'static str {
    match step {
        Step::SubBytes => "Thay mỗi byte qua S-box",
        Step::ShiftRows => "Hàng r dịch trái r ô",
        Step::MixColumns => "Nhân mỗi cột trong GF(2⁸)",
        Step::AddRoundKey => "XOR với khoá vòng",
    }
}

fn aes_round(ui: &mut Ui, t: &AesTrace, round: usize) {
    let rt = &t.rounds[round];
    let what = match round {
        0 => "Vòng 0 chỉ có AddRoundKey với khoá gốc.".to_string(),
        r if r == t.rounds.len() - 1 => format!("Vòng {r} là vòng cuối nên bỏ MixColumns."),
        r => format!("Vòng {r}: SubBytes → ShiftRows → MixColumns → AddRoundKey."),
    };
    ui.label(RichText::new(what).color(ui::palette(ui).text2));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::Vec2::new(18.0, 12.0);
        state_matrix(ui, "Đầu vòng", if round == 0 { "Bản rõ" } else { "Kết quả vòng trước" }, &rt.start, None, false);
        let mut prev = rt.start;
        for (step, s) in &rt.steps {
            state_matrix(ui, step.name(), step_hint(*step), s, Some(&prev), false);
            prev = *s;
        }
        state_matrix(ui, &format!("Khoá vòng K{round}"), "Từ KeyExpansion", &t.round_keys[round], None, true);
    });
    ui.add_space(4.0);
    ui::key_values(ui, "symmetric-aes-round", &[("Đầu vòng", bytes::to_hex(&rt.start)), ("Cuối vòng", bytes::to_hex(&rt.end())), ("Khoá vòng", bytes::to_hex(&t.round_keys[round]))]);
}

fn des_round(ui: &mut Ui, t: &DesTrace, round: usize) {
    let p = ui::palette(ui);
    let cur = &t.rounds[round];
    let prev = round.checked_sub(1).map(|i| &t.rounds[i]);
    if round == 0 {
        ui.label(RichText::new("Vòng 0: khối sau hoán vị đầu IP, tách thành L₀ (32 bit trái) và R₀ (32 bit phải).").color(p.text2));
    } else {
        ui.label(RichText::new(format!("Vòng {round}: L{round} = R{}, R{round} = L{} ⊕ f(R{}, K{round}).", round - 1, round - 1, round - 1)).color(p.text2));
    }
    ui.add_space(4.0);
    nibble_row(ui, &format!("L{round}"), cur.l, prev.map(|x| x.l));
    nibble_row(ui, &format!("R{round}"), cur.r, prev.map(|x| x.r));
    ui.add_space(6.0);
    let mut rows = vec![("Đầu vào", format!("{:016x}", t.input)), ("Sau IP", format!("{:016x}", t.ip))];
    if round > 0 {
        let f = &cur.f;
        rows.extend([
            ("Khoá con", format!("{:012x}  ({})", cur.subkey, subkey_bits(cur.subkey))),
            ("E(R)", format!("{:012x}", f.expanded)),
            ("E(R) ⊕ K", format!("{:012x}", f.xored)),
            ("Ra S-box", format!("{:08x}", f.sbox_out)),
            ("f = P(S)", format!("{:08x}", f.output)),
        ]);
    }
    if round == 16 {
        rows.push(("R16 ‖ L16", format!("{:016x}", t.preoutput)));
        rows.push(("Sau FP", format!("{:016x}", t.output)));
    }
    ui::key_values(ui, "symmetric-des-round", &rows);
    ui.add_space(6.0);
    egui::CollapsingHeader::new("Bảng 16 vòng").default_open(false).show(ui, |ui| {
        egui::Grid::new("symmetric-des-table").striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
            for h in ["Vòng", "L", "R", "Khoá con", "f"] {
                ui.label(RichText::new(h).font(ui::bold(13.0)).color(p.text3));
            }
            ui.end_row();
            for (i, r) in t.rounds.iter().enumerate() {
                let color = if i == round { ui::accent(ui).main } else { p.text };
                let cell = |ui: &mut Ui, s: String| ui.label(RichText::new(s).monospace().color(color));
                cell(ui, i.to_string());
                cell(ui, format!("{:08x}", r.l));
                cell(ui, format!("{:08x}", r.r));
                cell(ui, if i == 0 { "—".into() } else { format!("{:012x}", r.subkey) });
                cell(ui, if i == 0 { "—".into() } else { format!("{:08x}", r.f.output) });
                ui.end_row();
            }
        });
    });
}
