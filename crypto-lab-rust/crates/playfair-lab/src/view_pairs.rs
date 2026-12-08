//! Bảng các cặp chữ: mỗi dòng là một bước, bấm để chọn và tô sáng trên ma trận.

use crate::cipher::{FillKind, Mode, Rule, Step};
use crate::PlayfairTab;
use egui::{Align, CornerRadius, Layout, RichText, Sense, Ui, UiBuilder, Vec2};
use lab_common::ui::{self, Tone};

/// Hàm vẽ nội dung một ô của bảng.
type CellDraw<'a> = Box<dyn FnOnce(&mut Ui) + 'a>;

const ROW_H: f32 = 34.0;
/// Tỉ lệ độ rộng các cột: #, cặp vào, vị trí, quy tắc, cặp ra, ghi chú.
const COLS: [f32; 6] = [0.07, 0.13, 0.25, 0.2, 0.13, 0.22];
const HEADERS: [&str; 6] = ["#", "Cặp vào", "Vị trí vào → ra", "Quy tắc", "Cặp ra", "Ghi chú"];
const MIN_TABLE_W: f32 = 640.0;

fn pair(p: [char; 2]) -> String {
    p.iter().collect()
}

fn cell_pos((r, c): (usize, usize)) -> String {
    format!("H{}C{}", r + 1, c + 1)
}

fn rule_tone(rule: Rule) -> Tone {
    match rule {
        Rule::Row => Tone::Info,
        Rule::Column => Tone::Ok,
        Rule::Rectangle => Tone::Warn,
    }
}

fn fill_note(step: &Step) -> &'static str {
    match step.fill {
        Some(FillKind::Double) => "Đệm tách chữ đôi",
        Some(FillKind::End) => "Đệm cuối (số chữ lẻ)",
        None => "",
    }
}

/// Câu mô tả đầy đủ một bước, hiện dưới ma trận.
pub fn describe(s: &Step, index: usize, mode: Mode) -> String {
    let (a, b) = (s.input[0], s.input[1]);
    let how = match (s.rule, mode) {
        (Rule::Row, Mode::Encrypt) => "nằm cùng hàng nên mỗi chữ được thay bằng chữ bên phải (vòng về đầu hàng)".to_owned(),
        (Rule::Row, Mode::Decrypt) => "nằm cùng hàng nên mỗi chữ được thay bằng chữ bên trái (vòng về cuối hàng)".to_owned(),
        (Rule::Column, Mode::Encrypt) => "nằm cùng cột nên mỗi chữ được thay bằng chữ ngay bên dưới (vòng lên đầu cột)".to_owned(),
        (Rule::Column, Mode::Decrypt) => "nằm cùng cột nên mỗi chữ được thay bằng chữ ngay bên trên (vòng xuống cuối cột)".to_owned(),
        (Rule::Rectangle, _) => format!(
            "tạo thành hình chữ nhật nên {a} lấy chữ cùng hàng ở cột {} và {b} lấy chữ cùng hàng ở cột {}",
            s.pos_in[1].1 + 1,
            s.pos_in[0].1 + 1
        ),
    };
    let note = match s.fill {
        Some(FillKind::Double) => " Ký tự thứ hai là ký tự đệm chèn để tách hai chữ giống nhau.",
        Some(FillKind::End) => " Ký tự thứ hai là ký tự đệm thêm vào cuối vì số chữ lẻ.",
        None => "",
    };
    format!(
        "Cặp {}: {a}{b} ở {} và {} {how}, được {}.{note}",
        index + 1,
        cell_pos(s.pos_in[0]),
        cell_pos(s.pos_in[1]),
        pair(s.output)
    )
}

pub fn pairs_card(tab: &mut PlayfairTab, ui: &mut Ui) {
    ui::card(ui, "Từng cặp chữ", Some("Bấm vào một dòng để tô sáng cặp vào và cặp ra trên ma trận. Vị trí ghi theo hàng (H) và cột (C)."), |ui| {
        let scroll_target = if std::mem::take(&mut tab.scroll_to_selected) { tab.selected } else { None };
        let (current, mode) = (tab.selected, tab.mode);
        let steps = tab.computed.steps();
        if steps.is_empty() {
            ui::hint(ui, "Chưa có cặp nào: hãy nhập văn bản hợp lệ ở bảng điều khiển.");
            return;
        }
        let p = ui::palette(ui);
        let a = ui::accent(ui);
        let mut clicked = None;
        egui::ScrollArea::horizontal().id_salt("pf-pairs-h").show(ui, |ui| {
            let width = ui.available_width().max(MIN_TABLE_W);
            let widths: Vec<f32> = COLS.iter().map(|f| f * width).collect();

            // Hàng tiêu đề.
            let (head, _) = ui.allocate_exact_size(Vec2::new(width, 26.0), Sense::hover());
            let mut x = head.left();
            for (w, h) in widths.iter().zip(HEADERS) {
                ui.painter().text(egui::pos2(x + 8.0, head.center().y), egui::Align2::LEFT_CENTER, h, ui::bold(12.5), p.text3);
                x += w;
            }
            ui.painter().hline(head.x_range(), head.bottom(), egui::Stroke::new(1.0, p.border));

            let mut scroll =
                egui::ScrollArea::vertical().id_salt("pf-pairs-v").max_height(340.0).min_scrolled_width(width).auto_shrink([false, true]);
            if let Some(sel) = scroll_target {
                let row_full = ROW_H + ui.spacing().item_spacing.y;
                scroll = scroll.vertical_scroll_offset((sel as f32 * row_full - 340.0 / 2.0 + ROW_H).max(0.0));
            }
            scroll.show_rows(ui, ROW_H, steps.len(), |ui, range| {
                ui.style_mut().interaction.selectable_labels = false;
                for i in range {
                    let s = &steps[i];
                    let selected = current == Some(i);
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, ROW_H), Sense::click());
                    let fill = if selected {
                        a.main.gamma_multiply(if p.dark { 0.28 } else { 0.16 })
                    } else if resp.hovered() {
                        p.surface2
                    } else {
                        egui::Color32::TRANSPARENT
                    };
                    ui.painter().rect_filled(rect, CornerRadius::same(8), fill);
                    let mut x = rect.left();
                    let cells: [CellDraw<'_>; 6] = [
                        Box::new(move |ui| {
                            ui.label(RichText::new((i + 1).to_string()).color(p.text3));
                        }),
                        Box::new(move |ui| {
                            ui.label(RichText::new(pair(s.input)).monospace().strong());
                        }),
                        Box::new(move |ui| {
                            let t = format!("{} {} → {} {}", cell_pos(s.pos_in[0]), cell_pos(s.pos_in[1]), cell_pos(s.pos_out[0]), cell_pos(s.pos_out[1]));
                            ui.label(RichText::new(t).monospace().small().color(p.text2));
                        }),
                        Box::new(move |ui| {
                            ui::badge(ui, s.rule.label(), Some(rule_tone(s.rule)));
                        }),
                        Box::new(move |ui| {
                            ui.label(RichText::new(pair(s.output)).monospace().strong().color(a.main));
                        }),
                        Box::new(move |ui| {
                            ui.label(RichText::new(fill_note(s)).small().color(p.warn));
                        }),
                    ];
                    for (w, draw) in widths.iter().zip(cells) {
                        let r = egui::Rect::from_min_size(egui::pos2(x + 8.0, rect.top()), Vec2::new((w - 10.0).max(10.0), ROW_H));
                        let mut child = ui.new_child(UiBuilder::new().max_rect(r).layout(Layout::left_to_right(Align::Center)));
                        child.set_clip_rect(r.intersect(ui.clip_rect()));
                        draw(&mut child);
                        x += w;
                    }
                    if resp.clicked() {
                        clicked = Some(i);
                    }
                    if resp.hovered() {
                        resp.on_hover_text(describe(s, i, mode));
                    }
                }
            });
        });
        if let Some(i) = clicked {
            tab.playing = false;
            tab.selected = if tab.selected == Some(i) { None } else { Some(i) };
        }
    });
}
