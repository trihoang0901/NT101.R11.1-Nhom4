//! Thành phần vẽ dùng cho phần minh hoạ: ma trận trạng thái AES, dãy nibble DES và biểu đồ thác lũ.

use egui::{Align2, FontId, Pos2, Rect, RichText, Sense, Shape, Stroke, Ui, Vec2};
use lab_common::ui::{self, CellStyle};

const CELL: f32 = 30.0;

/// Ma trận trạng thái 4×4 (lưu theo cột); ô khác `prev` được tô `Changed`.
pub fn state_matrix(ui: &mut Ui, title: &str, subtitle: &str, state: &[u8; 16], prev: Option<&[u8; 16]>, key: bool) {
    ui.vertical(|ui| {
        ui.label(RichText::new(title).font(ui::bold(13.5)));
        ui.label(RichText::new(subtitle).small().color(ui::palette(ui).text3));
        ui.spacing_mut().item_spacing = Vec2::splat(3.0);
        for r in 0..4 {
            ui.horizontal(|ui| {
                for c in 0..4 {
                    let i = r + 4 * c;
                    let changed = prev.is_some_and(|p| p[i] != state[i]);
                    let style = if key {
                        CellStyle::Key
                    } else if changed {
                        CellStyle::Changed
                    } else {
                        CellStyle::Normal
                    };
                    let resp = ui::cell(ui, &format!("{:02x}", state[i]), CELL, style);
                    let tip = match prev {
                        Some(p) if changed => format!("Hàng {r}, cột {c}: {:02x} → {:02x}", p[i], state[i]),
                        _ => format!("Hàng {r}, cột {c}: {:02x}", state[i]),
                    };
                    resp.on_hover_text(tip);
                }
            });
        }
    });
}

/// Một giá trị 32 bit dạng 8 ô hex; ô khác `prev` được tô `Changed`.
pub fn nibble_row(ui: &mut Ui, label: &str, value: u32, prev: Option<u32>) {
    ui.horizontal(|ui| {
        ui.add_sized([34.0, 24.0], egui::Label::new(RichText::new(label).font(ui::bold(13.5))));
        ui.spacing_mut().item_spacing.x = 3.0;
        for i in 0..8 {
            let shift = 28 - 4 * i;
            let nib = (value >> shift) & 0xf;
            let changed = prev.is_some_and(|p| (p >> shift) & 0xf != nib);
            let resp = ui::cell(ui, &format!("{nib:x}"), 26.0, if changed { CellStyle::Changed } else { CellStyle::Normal });
            resp.on_hover_text(format!("Bit {}–{}: {:04b}", 4 * i + 1, 4 * i + 4, nib));
        }
    });
}

/// Biểu đồ cột: số bit khác nhau sau mỗi vòng, có vạch 50 %.
pub fn avalanche_chart(ui: &mut Ui, values: &[u32], max_bits: u32) {
    let p = ui::palette(ui);
    let a = ui::accent(ui);
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 210.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let small = FontId::proportional(11.5);
    let plot = Rect::from_min_max(Pos2::new(rect.left() + 34.0, rect.top() + 18.0), Pos2::new(rect.right() - 6.0, rect.bottom() - 22.0));
    let y_of = |v: f32| plot.bottom() - v / max_bits as f32 * plot.height();
    for (v, label) in [(0.0, "0".to_string()), (max_bits as f32 / 2.0, format!("{}", max_bits / 2)), (max_bits as f32, max_bits.to_string())] {
        let y = y_of(v);
        painter.line_segment([Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)], Stroke::new(1.0, p.border));
        painter.text(Pos2::new(plot.left() - 6.0, y), Align2::RIGHT_CENTER, label, small.clone(), p.text3);
    }
    let half = y_of(max_bits as f32 / 2.0);
    painter.extend(Shape::dashed_line(&[Pos2::new(plot.left(), half), Pos2::new(plot.right(), half)], Stroke::new(1.5, a.second), 6.0, 4.0));
    painter.text(Pos2::new(plot.right(), half - 2.0), Align2::RIGHT_BOTTOM, "50 % — lý tưởng", small.clone(), a.second);
    if values.is_empty() {
        return;
    }
    let slot = plot.width() / values.len() as f32;
    for (i, &v) in values.iter().enumerate() {
        let x0 = plot.left() + slot * i as f32 + slot * 0.18;
        let x1 = x0 + slot * 0.64;
        let top = y_of(v as f32);
        let bar = Rect::from_min_max(Pos2::new(x0, top.min(plot.bottom() - 1.0)), Pos2::new(x1, plot.bottom()));
        let color = if i == 0 { a.main.gamma_multiply(0.55) } else { a.main };
        painter.rect_filled(bar, egui::CornerRadius::same(3), color);
        let cx = (x0 + x1) / 2.0;
        painter.text(Pos2::new(cx, top - 2.0), Align2::CENTER_BOTTOM, v.to_string(), small.clone(), p.text);
        painter.text(Pos2::new(cx, plot.bottom() + 4.0), Align2::CENTER_TOP, i.to_string(), small.clone(), p.text3);
    }
}
