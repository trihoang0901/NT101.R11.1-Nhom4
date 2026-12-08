//! Ứng dụng mã hoá PlayFair: lõi thuật toán thuần ([`cipher`]) và giao diện egui minh hoạ từng cặp chữ.

pub mod cipher;
mod fold;
mod view;
mod view_pairs;

use cipher::{Grouping, Matrix, Mode, Outcome, PlayfairError, Variant};
use lab_common::{ui::Accent, LabTab};

/// Tốc độ tự phát từng bước.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Speed {
    Slow,
    Normal,
    Fast,
}

impl Speed {
    fn seconds(self) -> f64 {
        match self {
            Speed::Slow => 1.8,
            Speed::Normal => 1.0,
            Speed::Fast => 0.45,
        }
    }
}

/// Bộ đầu vào dùng để biết khi nào cần tính lại.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Inputs {
    key: String,
    variant: Variant,
    filler: String,
    mode: Mode,
    text: String,
}

/// Kết quả tính từ đầu vào hiện tại.
struct Computed {
    matrix: Result<Matrix, PlayfairError>,
    filler: Result<char, PlayfairError>,
    /// `None` khi khoá hoặc ký tự đệm lỗi (lỗi đã hiện ở trường tương ứng).
    outcome: Option<Result<Outcome, PlayfairError>>,
    /// Bản rõ gợi ý sau khi bỏ ký tự đệm (chỉ khi giải mã thành công) và số ký tự đã bỏ.
    suggestion: Option<(String, usize)>,
}

impl Computed {
    fn from_inputs(i: &Inputs) -> Self {
        let matrix = cipher::build_matrix(&i.key, i.variant);
        let filler = cipher::validate_filler(&i.filler, i.variant);
        let outcome = match (&matrix, &filler) {
            (Ok(m), Ok(f)) => Some(match i.mode {
                Mode::Encrypt => Ok(cipher::encrypt(&i.text, m, *f)),
                Mode::Decrypt => cipher::decrypt(&i.text, m, *f),
            }),
            _ => None,
        };
        let suggestion = match &outcome {
            Some(Ok(o)) if o.mode == Mode::Decrypt => {
                let (text, removed) = cipher::remove_fillers(&o.raw, o.filler, o.alt);
                Some((text, removed.len()))
            }
            _ => None,
        };
        Self { matrix, filler, outcome, suggestion }
    }

    fn steps(&self) -> &[cipher::Step] {
        match &self.outcome {
            Some(Ok(o)) => &o.steps,
            _ => &[],
        }
    }
}

/// Tab PlayFair trong ứng dụng chính.
pub struct PlayfairTab {
    key: String,
    variant: Variant,
    filler: String,
    mode: Mode,
    grouping: Grouping,
    strip_fillers: bool,
    text: String,
    last_inputs: Option<Inputs>,
    computed: Computed,
    selected: Option<usize>,
    playing: bool,
    last_tick: f64,
    speed: Speed,
    /// Đặt khi lựa chọn đổi do bộ phát hoặc nút, để bảng cuộn tới dòng đang chọn.
    scroll_to_selected: bool,
}

impl Default for PlayfairTab {
    fn default() -> Self {
        let mut tab = Self {
            key: "playfair example".to_owned(),
            variant: Variant::MergeIJ,
            filler: "X".to_owned(),
            mode: Mode::Encrypt,
            grouping: Grouping::Plain,
            strip_fillers: true,
            text: "Hide the gold in the tree stump".to_owned(),
            last_inputs: None,
            computed: Computed { matrix: cipher::build_matrix("A", Variant::MergeIJ), filler: Ok('X'), outcome: None, suggestion: None },
            selected: None,
            playing: false,
            last_tick: 0.0,
            speed: Speed::Normal,
            scroll_to_selected: false,
        };
        tab.refresh();
        tab
    }
}

impl PlayfairTab {
    fn inputs(&self) -> Inputs {
        Inputs { key: self.key.clone(), variant: self.variant, filler: self.filler.clone(), mode: self.mode, text: self.text.clone() }
    }

    /// Tính lại khi đầu vào đổi (rẻ: chỉ so sánh chuỗi mỗi khung hình).
    fn refresh(&mut self) {
        let unchanged = self.last_inputs.as_ref().is_some_and(|l| {
            l.key == self.key && l.variant == self.variant && l.filler == self.filler && l.mode == self.mode && l.text == self.text
        });
        if unchanged {
            return;
        }
        let inputs = self.inputs();
        self.computed = Computed::from_inputs(&inputs);
        self.last_inputs = Some(inputs);
        let n = self.computed.steps().len();
        if n == 0 {
            self.selected = None;
            self.playing = false;
        } else if let Some(s) = self.selected {
            self.selected = Some(s.min(n - 1));
        }
    }

    fn select(&mut self, index: Option<usize>) {
        self.selected = index;
        self.scroll_to_selected = true;
    }

    fn step_by(&mut self, delta: isize) {
        let n = self.computed.steps().len();
        if n == 0 {
            return;
        }
        let next = match self.selected {
            None if delta >= 0 => 0,
            None => n - 1,
            Some(s) => s.saturating_add_signed(delta).min(n - 1),
        };
        self.select(Some(next));
    }

    fn toggle_play(&mut self, now: f64) {
        let n = self.computed.steps().len();
        if self.playing || n == 0 {
            self.playing = false;
            return;
        }
        // Đang ở cặp cuối thì phát lại từ đầu.
        if self.selected.is_none_or(|s| s + 1 >= n) {
            self.select(Some(0));
        }
        self.playing = true;
        self.last_tick = now;
    }

    /// Tiến một bước khi đến giờ; trả về thời gian còn lại tới bước kế.
    fn tick(&mut self, now: f64) -> Option<f64> {
        if !self.playing {
            return None;
        }
        let n = self.computed.steps().len();
        let interval = self.speed.seconds();
        if now - self.last_tick >= interval {
            self.last_tick = now;
            match self.selected {
                Some(s) if s + 1 < n => self.select(Some(s + 1)),
                _ => {
                    self.playing = false;
                    return None;
                }
            }
        }
        Some((interval - (now - self.last_tick)).max(0.0))
    }

    /// Nạp một ví dụ mẫu.
    fn load_example(&mut self, key: &str, text: &str, variant: Variant, mode: Mode) {
        self.key = key.to_owned();
        self.text = text.to_owned();
        self.variant = variant;
        self.mode = mode;
        self.filler = "X".to_owned();
        self.playing = false;
        self.selected = None;
    }

    /// Đưa kết quả sang ô đầu vào và đổi chiều xử lý.
    fn swap_direction(&mut self) {
        if let Some(Ok(o)) = &self.computed.outcome {
            self.text = cipher::group(&o.raw, self.grouping);
            self.mode = match self.mode {
                Mode::Encrypt => Mode::Decrypt,
                Mode::Decrypt => Mode::Encrypt,
            };
            self.playing = false;
            self.selected = None;
        }
    }
}

impl LabTab for PlayfairTab {
    fn title(&self) -> &'static str {
        "PlayFair"
    }

    fn accent(&self) -> Accent {
        Accent::PLAYFAIR
    }

    fn ui(&mut self, ui: &mut egui::Ui) {
        self.refresh();
        let now = ui.input(|i| i.time);
        if let Some(wait) = self.tick(now) {
            ui.ctx().request_repaint_after(std::time::Duration::from_secs_f64(wait.max(0.016)));
        }
        view::show(self, ui);
        // Đầu vào có thể đã đổi trong khung hình này; tính lại ngay để khung sau hiển thị đúng.
        self.refresh();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_dinh_tinh_san_vi_du_wikipedia() {
        let tab = PlayfairTab::default();
        match &tab.computed.outcome {
            Some(Ok(o)) => assert_eq!(o.raw, "BMODZBXDNABEKUDMUIXMMOUVIF"),
            _ => panic!("ví dụ mặc định phải mã hoá được"),
        }
    }

    #[test]
    fn bo_phat_tien_tung_buoc_va_dung_o_cuoi() {
        let mut tab = PlayfairTab::default();
        let n = tab.computed.steps().len();
        tab.toggle_play(0.0);
        assert_eq!(tab.selected, Some(0));
        let mut t = 0.0;
        for _ in 0..n + 3 {
            t += tab.speed.seconds();
            tab.tick(t);
        }
        assert_eq!(tab.selected, Some(n - 1));
        assert!(!tab.playing);
        tab.step_by(-100);
        assert_eq!(tab.selected, Some(0));
    }

    /// Vẽ vài khung hình không cửa sổ để chắc giao diện không panic ở mọi trạng thái.
    fn render(tab: &mut PlayfairTab, width: f32) {
        let ctx = egui::Context::default();
        lab_common::ui::install_fonts(&ctx);
        lab_common::ui::apply_theme(&ctx, true, Accent::PLAYFAIR);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 900.0))),
            ..Default::default()
        };
        for _ in 0..3 {
            let _ = ctx.run(input.clone(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| tab.ui(ui));
                });
            });
        }
    }

    #[test]
    fn giao_dien_ve_duoc_o_moi_trang_thai() {
        let mut tab = PlayfairTab::default();
        for width in [760.0, 1320.0] {
            render(&mut tab, width);
            tab.select(Some(3));
            tab.toggle_play(0.0);
            render(&mut tab, width);
            tab.swap_direction();
            render(&mut tab, width);
            tab.text = "BMO".into();
            render(&mut tab, width);
            tab.key = "!!!".into();
            tab.filler = "XY".into();
            render(&mut tab, width);
            tab.load_example("Mật mã", "Hẹn gặp nhau ở cổng trường lúc 7 giờ!", Variant::Six, Mode::Encrypt);
            tab.grouping = Grouping::Blocks5;
            render(&mut tab, width);
            tab.text = "x".repeat(5000);
            render(&mut tab, width);
            tab.text.clear();
            render(&mut tab, width);
        }
    }

    #[test]
    fn doi_chieu_va_loi_khong_lam_hong_trang_thai() {
        let mut tab = PlayfairTab::default();
        tab.swap_direction();
        tab.refresh();
        assert_eq!(tab.mode, Mode::Decrypt);
        assert_eq!(tab.computed.suggestion.as_ref().map(|s| s.0.as_str()), Some("HIDETHEGOLDINTHETREESTUMP"));
        tab.key.clear();
        tab.text = "ABC".into();
        tab.refresh();
        assert!(tab.computed.matrix.is_err() && tab.computed.outcome.is_none() && tab.selected.is_none());
    }
}
