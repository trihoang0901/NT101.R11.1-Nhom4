//! Giao diện chính: bảng điều khiển, kết quả, ma trận khoá, bộ phát từng bước và phần giải thích.

use crate::cipher::{self, Field, Grouping, Mode, PlayfairError, Variant};
use crate::{view_pairs, PlayfairTab, Speed};
use egui::{Rect, RichText, Stroke, Ui, Vec2};
use lab_common::ui::{self, CellStyle, Tone};

/// Thông báo lỗi nếu nó thuộc đúng trường `field`.
fn error_for(err: Option<&PlayfairError>, field: Field) -> Option<&str> {
    err.filter(|e| e.field == field).map(|e| e.message.as_str())
}

pub fn show(tab: &mut PlayfairTab, ui: &mut Ui) {
    ui::page_header(
        ui,
        "Ứng dụng 1 · Mật mã cổ điển",
        "Mã hoá PlayFair",
        "Mật mã thay thế theo từng cặp chữ trên một ma trận khoá. Kết quả cập nhật ngay khi bạn gõ; chọn một cặp để thấy quy tắc được áp dụng trên ma trận.",
    );
    // Hai cột cùng cần sửa trạng thái nhưng được vẽ lần lượt, nên mượn qua RefCell.
    let shared = std::cell::RefCell::new(&mut *tab);
    ui::two_columns(
        ui,
        900.0,
        0.5,
        |ui| {
            let mut t = shared.borrow_mut();
            controls(&mut t, ui);
            ui.add_space(12.0);
            result(&mut t, ui);
        },
        |ui| {
            let mut t = shared.borrow_mut();
            matrix_card(&mut t, ui);
            ui.add_space(12.0);
            player(&mut t, ui);
        },
    );
    ui.add_space(12.0);
    view_pairs::pairs_card(tab, ui);
    ui.add_space(12.0);
    explain(ui);
    ui.add_space(8.0);
}

fn controls(tab: &mut PlayfairTab, ui: &mut Ui) {
    ui::card(ui, "Bảng điều khiển", Some("Mọi thay đổi được áp dụng ngay, không cần bấm nút."), |ui| {
        ui::field_label(ui, "Chế độ");
        if ui::segmented(ui, &mut tab.mode, &[(Mode::Encrypt, "🔒 Mã hoá"), (Mode::Decrypt, "🔓 Giải mã")]) {
            tab.playing = false;
        }
        ui.add_space(4.0);

        ui::field_label(ui, "Khoá");
        ui::text_line(ui, &mut tab.key, "Ví dụ: playfair example", false);
        match &tab.computed.matrix {
            Ok(m) => ui::hint(ui, &format!("Khoá sau chuẩn hoá và bỏ chữ trùng: {}", m.normalized_key())),
            Err(e) => ui::field_error(ui, Some(&e.message)),
        }
        ui.add_space(4.0);

        ui::field_label(ui, "Ma trận");
        let options: Vec<(Variant, &str)> = Variant::ALL.iter().map(|v| (*v, v.label())).collect();
        ui::segmented(ui, &mut tab.variant, &options);
        ui::hint(
            ui,
            match tab.variant {
                Variant::MergeIJ => "Ma trận 5×5 chuẩn: J được viết như I; chữ số trong văn bản bị bỏ.",
                Variant::DropQ => "Ma trận 5×5 bỏ hẳn chữ Q: mọi chữ Q trong bản rõ bị bỏ; chữ số cũng bị bỏ.",
                Variant::Six => "Ma trận 6×6 chứa đủ 26 chữ cái và 10 chữ số, không cần gộp chữ nào.",
            },
        );
        ui.add_space(4.0);

        ui::field_label(ui, "Ký tự đệm");
        ui.horizontal(|ui| {
            ui.add_sized(
                Vec2::new(64.0, 30.0),
                egui::TextEdit::singleline(&mut tab.filler).font(egui::TextStyle::Monospace).char_limit(3).horizontal_align(egui::Align::Center),
            );
            for quick in ["X", "Q", "Z"] {
                if ui::soft_button(ui, quick).on_hover_text(format!("Dùng {quick} làm ký tự đệm")).clicked() {
                    tab.filler = quick.to_owned();
                }
            }
        });
        match &tab.computed.filler {
            Ok(f) => ui::hint(
                ui,
                &format!(
                    "Chèn {f} giữa hai chữ giống nhau trong một cặp và thêm vào cuối khi số chữ lẻ. Nếu chính chữ bị lặp là {f} thì dùng ký tự đệm phụ {}.",
                    cipher::alt_filler(*f, tab.variant)
                ),
            ),
            Err(e) => ui::field_error(ui, Some(&e.message)),
        }
        ui.add_space(4.0);

        ui::field_label(ui, "Trình bày kết quả");
        ui::segmented(ui, &mut tab.grouping, &[(Grouping::Plain, "Liền khối"), (Grouping::Pairs, "Từng cặp"), (Grouping::Blocks5, "Khối 5 ký tự")]);
        if tab.mode == Mode::Decrypt {
            ui.checkbox(&mut tab.strip_fillers, "Gợi ý bản rõ đã bỏ ký tự đệm (vẫn giữ bản gốc)");
        }
        ui.add_space(4.0);

        ui::field_label(ui, if tab.mode == Mode::Encrypt { "Bản rõ" } else { "Bản mã" });
        let placeholder = if tab.mode == Mode::Encrypt { "Nhập văn bản cần mã hoá (có thể có dấu tiếng Việt)" } else { "Nhập bản mã; khoảng trắng và dấu câu được bỏ qua" };
        ui::text_area(ui, &mut tab.text, placeholder, 4, false);
        let text_err = match &tab.computed.outcome {
            Some(Err(e)) => error_for(Some(e), Field::Text),
            _ => None,
        };
        ui::field_error(ui, text_err);
        ui.add_space(4.0);

        ui.horizontal_wrapped(|ui| {
            let run = if tab.mode == Mode::Encrypt { "▶ Mã hoá và xem từng bước" } else { "▶ Giải mã và xem từng bước" };
            let has_steps = !tab.computed.steps().is_empty();
            if ui::primary_button(ui, run).on_hover_text("Tính lại và chọn cặp đầu tiên trên ma trận").clicked() {
                tab.last_inputs = None;
                tab.refresh();
                tab.playing = false;
                if !tab.computed.steps().is_empty() {
                    tab.select(Some(0));
                }
            }
            let can_swap = has_steps && matches!(tab.computed.outcome, Some(Ok(_)));
            if ui.add_enabled(can_swap, egui::Button::new("⇄ Dùng kết quả làm đầu vào")).on_hover_text("Đưa kết quả sang ô đầu vào và đổi chế độ").clicked() {
                tab.swap_direction();
            }
            if ui.button("✖ Xoá văn bản").clicked() {
                tab.text.clear();
            }
        });
        ui.add_space(6.0);

        ui::field_label(ui, "Ví dụ mẫu");
        ui.horizontal_wrapped(|ui| {
            if ui::soft_button(ui, "Wikipedia").clicked() {
                tab.load_example("playfair example", "Hide the gold in the tree stump", Variant::MergeIJ, Mode::Encrypt);
            }
            if ui::soft_button(ui, "Giải mã Wikipedia").clicked() {
                tab.load_example("playfair example", "BMODZ BXDNA BEKUD MUIXM MOUVI F", Variant::MergeIJ, Mode::Decrypt);
            }
            if ui::soft_button(ui, "Chữ đôi (balloon)").clicked() {
                tab.load_example("monarchy", "balloon", Variant::MergeIJ, Mode::Encrypt);
            }
            if ui::soft_button(ui, "Tiếng Việt 6×6").clicked() {
                tab.load_example("Mật mã", "Hẹn gặp nhau ở cổng trường lúc 7 giờ!", Variant::Six, Mode::Encrypt);
            }
        });
    });
}

fn result(tab: &mut PlayfairTab, ui: &mut Ui) {
    ui::card(ui, "Kết quả", None, |ui| {
        let outcome = match &tab.computed.outcome {
            None => {
                ui::alert(ui, Tone::Warn, "Hãy sửa khoá hoặc ký tự đệm ở bảng điều khiển để xem kết quả.");
                return;
            }
            Some(Err(e)) => {
                ui::alert(ui, Tone::Err, &e.message);
                return;
            }
            Some(Ok(o)) => o,
        };
        let shown = cipher::group(&outcome.raw, tab.grouping);
        ui.horizontal(|ui| {
            ui::field_label(ui, if outcome.mode == Mode::Encrypt { "Bản mã" } else { "Bản rõ (còn ký tự đệm)" });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui::copy_button(ui, &shown);
            });
        });
        ui::mono_output(ui, &shown, "Kết quả sẽ hiện ở đây khi bạn nhập văn bản.", 3);

        if outcome.mode == Mode::Decrypt && tab.strip_fillers {
            if let Some((suggest, _)) = &tab.computed.suggestion {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui::field_label(ui, "Bản rõ gợi ý (đã bỏ ký tự đệm)");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui::copy_button(ui, suggest);
                    });
                });
                ui::mono_output(ui, suggest, "Chưa có gợi ý.", 2);
                ui::hint(
                    ui,
                    &format!(
                        "Chỉ là phỏng đoán: bỏ {} kẹp giữa hai chữ giống nhau (hoặc {} kẹp giữa hai chữ {}) và {} ở cuối, nên có thể bỏ nhầm một chữ thật.",
                        outcome.filler, outcome.alt, outcome.filler, outcome.filler
                    ),
                );
            }
        }
        ui.add_space(6.0);

        let pad_stat = match outcome.mode {
            Mode::Encrypt => ("Ký tự đệm chèn", outcome.inserted().to_string()),
            Mode::Decrypt => ("Ký tự đệm đoán bỏ", tab.computed.suggestion.as_ref().map_or(0, |s| s.1).to_string()),
        };
        ui::stats_row(
            ui,
            &[
                ("Số ký tự", outcome.normalized.chars().count().to_string()),
                ("Số cặp", outcome.steps.len().to_string()),
                pad_stat,
            ],
        );
        ui.add_space(4.0);
        let dash = |s: &str| if s.is_empty() { "—".to_owned() } else { s.to_owned() };
        ui::key_values(
            ui,
            "pf-kv",
            &[("Văn bản chuẩn hoá", dash(&outcome.normalized)), ("Sau khi tách cặp", dash(&cipher::group(&outcome.prepared, Grouping::Pairs)))],
        );
        if !outcome.dropped.is_empty() {
            let mut uniq: Vec<char> = outcome.dropped.clone();
            uniq.sort_unstable();
            uniq.dedup();
            let list: Vec<String> = uniq.iter().map(|c| c.to_string()).collect();
            ui::alert(
                ui,
                Tone::Warn,
                &format!(
                    "Đã bỏ {} ký tự không có trong ma trận ({}): {}.",
                    outcome.dropped.len(),
                    tab.variant.label(),
                    list.join(", ")
                ),
            );
        }
    });
}

fn matrix_card(tab: &mut PlayfairTab, ui: &mut Ui) {
    let size_label = format!("{0}×{0}", tab.variant.size());
    ui::card(ui, "Ma trận khoá", Some("Các ô tô màu là chữ lấy từ khoá; phần còn lại điền theo thứ tự bảng chữ."), |ui| {
        ui.horizontal(|ui| {
            ui::badge(ui, &size_label, None);
            ui::badge(ui, tab.variant.label(), Some(Tone::Info));
        });
        ui.add_space(6.0);
        // Khoá lỗi thì vẫn vẽ bảng chữ gốc ở dạng mờ để bố cục không nhảy.
        let (matrix, valid) = match &tab.computed.matrix {
            Ok(m) => (m.clone(), true),
            Err(_) => match cipher::build_matrix(tab.variant.alphabet(), tab.variant) {
                Ok(m) => (m, false),
                Err(_) => return,
            },
        };
        let step = tab.selected.and_then(|i| tab.computed.steps().get(i)).cloned();
        let n = matrix.size;
        let gap = 6.0;
        let avail = ui.available_width();
        let size = ((avail.min(420.0) - gap * (n as f32 - 1.0)) / n as f32).clamp(34.0, 64.0);
        let total = size * n as f32 + gap * (n as f32 - 1.0);
        let mut rects: Vec<Rect> = Vec::with_capacity(n * n);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing = Vec2::splat(gap);
            for r in 0..n {
                ui.horizontal(|ui| {
                    ui.add_space(((avail - total) / 2.0).max(0.0));
                    for c in 0..n {
                        let ch = matrix.at(r, c);
                        let style = if !valid {
                            CellStyle::Dim
                        } else if step.as_ref().is_some_and(|s| s.pos_out.contains(&(r, c))) {
                            CellStyle::HighlightB
                        } else if step.as_ref().is_some_and(|s| s.pos_in.contains(&(r, c))) {
                            CellStyle::HighlightA
                        } else if matrix.is_key_char(ch) {
                            CellStyle::Key
                        } else {
                            CellStyle::Normal
                        };
                        let resp = ui::cell(ui, &ch.to_string(), size, style);
                        rects.push(resp.rect);
                        resp.on_hover_text(format!("{ch}: hàng {}, cột {}", r + 1, c + 1));
                    }
                });
            }
        });
        if let Some(s) = &step {
            draw_arrows(ui, &rects, n, s, size);
        }
        ui.add_space(6.0);
        legend(ui);
        ui.add_space(4.0);
        match &step {
            Some(s) => ui::alert(ui, Tone::Info, &view_pairs::describe(s, tab.selected.unwrap_or(0), tab.mode)),
            None if valid => ui::hint(ui, "Chọn một cặp trong bảng bên dưới hoặc bấm Phát để xem từng bước trên ma trận."),
            None => ui::alert(ui, Tone::Warn, "Khoá chưa hợp lệ nên ma trận đang hiển thị bảng chữ gốc."),
        }
    });
}

/// Vẽ mũi tên từ mỗi chữ vào tới chữ ra tương ứng.
fn draw_arrows(ui: &Ui, rects: &[Rect], n: usize, s: &cipher::Step, size: f32) {
    let color = ui::accent(ui).second;
    let painter = ui.painter();
    for k in 0..2 {
        let (a, b) = (s.pos_in[k], s.pos_out[k]);
        let (Some(ra), Some(rb)) = (rects.get(a.0 * n + a.1), rects.get(b.0 * n + b.1)) else { continue };
        if a == b {
            continue;
        }
        let from = ra.center();
        let to = rb.center();
        let dir = (to - from).normalized();
        let inset = size * 0.32;
        let start = from + dir * inset;
        let end = to - dir * inset;
        painter.arrow(start, end - start, Stroke::new(2.0, color.gamma_multiply(0.85)));
    }
}

fn legend(ui: &mut Ui) {
    let p = ui::palette(ui);
    ui.horizontal_wrapped(|ui| {
        for (style, label) in [(CellStyle::Key, "Chữ có trong khoá"), (CellStyle::HighlightA, "Cặp vào"), (CellStyle::HighlightB, "Cặp ra")] {
            ui::cell(ui, "", 16.0, style);
            ui.label(RichText::new(label).small().color(p.text2));
            ui.add_space(6.0);
        }
    });
}

fn player(tab: &mut PlayfairTab, ui: &mut Ui) {
    ui::card(ui, "Phát từng bước", Some("Tự chuyển qua từng cặp để quan sát quy tắc trên ma trận."), |ui| {
        let n = tab.computed.steps().len();
        let now = ui.input(|i| i.time);
        ui.add_enabled_ui(n > 0, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.button("⏮ Đầu").clicked() {
                    tab.playing = false;
                    tab.select(Some(0));
                }
                if ui.button("‹ Trước").clicked() {
                    tab.playing = false;
                    tab.step_by(-1);
                }
                let label = if tab.playing { "⏸ Dừng" } else { "▶ Phát" };
                if ui::primary_button(ui, label).clicked() {
                    tab.toggle_play(now);
                }
                if ui.button("Sau ›").clicked() {
                    tab.playing = false;
                    tab.step_by(1);
                }
                if ui.button("Cuối ⏭").clicked() {
                    tab.playing = false;
                    tab.select(n.checked_sub(1));
                }
            });
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui::field_label(ui, "Tốc độ");
            ui::segmented(ui, &mut tab.speed, &[(Speed::Slow, "Chậm"), (Speed::Normal, "Vừa"), (Speed::Fast, "Nhanh")]);
        });
        ui.add_space(4.0);
        let done = tab.selected.map_or(0, |s| s + 1);
        let fraction = if n == 0 { 0.0 } else { done as f32 / n as f32 };
        let text = if n == 0 { "Chưa có cặp nào".to_owned() } else { format!("Cặp {done}/{n}") };
        ui::progress(ui, fraction, &text);
        if tab.playing {
            let elapsed = (now - tab.last_tick) / tab.speed.seconds();
            ui.add(egui::ProgressBar::new(elapsed.clamp(0.0, 1.0) as f32).desired_height(3.0).fill(ui::accent(ui).second.gamma_multiply(0.8)));
        }
    });
}

fn explain(ui: &mut Ui) {
    ui::explain(
        ui,
        "Giải thích thuật toán PlayFair",
        &[
            "1. Tạo ma trận khoá. Bỏ dấu tiếng Việt, viết hoa, bỏ chữ trùng trong khoá rồi viết lần lượt vào ma trận theo từng hàng; các chữ còn lại của bảng chữ điền tiếp theo thứ tự. Ma trận 5×5 chỉ chứa 25 chữ nên phải gộp J vào I (hoặc bỏ Q); ma trận 6×6 chứa đủ 26 chữ cái và 10 chữ số.",
            "2. Tách cặp. Chia văn bản thành từng cặp hai chữ. Nếu hai chữ trong một cặp giống nhau thì chèn ký tự đệm (mặc định X) vào giữa; nếu chính chữ đó là ký tự đệm thì dùng ký tự đệm phụ (Q, hoặc Z khi ma trận không có Q). Số chữ lẻ thì thêm ký tự đệm ở cuối.",
            "3. Quy tắc cùng hàng: thay mỗi chữ bằng chữ ngay bên phải nó, vòng về đầu hàng khi ở mép. Giải mã thì lấy chữ bên trái.",
            "4. Quy tắc cùng cột: thay mỗi chữ bằng chữ ngay bên dưới nó, vòng lên đầu cột khi ở mép. Giải mã thì lấy chữ bên trên.",
            "5. Quy tắc hình chữ nhật: hai chữ là hai góc đối của một hình chữ nhật; mỗi chữ được thay bằng góc cùng hàng với nó nhưng nằm ở cột của chữ kia. Quy tắc này tự đảo ngược nên giải mã làm giống hệt.",
            "6. Giải mã thu được bản rõ còn ký tự đệm. Ứng dụng gợi ý bỏ ký tự đệm kẹp giữa hai chữ giống nhau và ký tự đệm ở cuối, nhưng đó chỉ là phỏng đoán: người đọc vẫn phải dựa vào ngữ cảnh.",
            "Điểm yếu: PlayFair che được tần suất từng chữ đơn nhưng là phép thay thế cố định trên cặp chữ, nên tần suất bộ đôi (bigram) của ngôn ngữ vẫn lộ ra trong bản mã. Ngoài ra một cặp và cặp đảo của nó (AB và BA) luôn cho kết quả đảo nhau, và không chữ nào bị mã thành chính nó. Với vài trăm ký tự bản mã, phân tích tần suất bigram kết hợp leo đồi hoặc mô phỏng tôi luyện khôi phục được khoá trong vài giây. Ứng dụng chỉ phục vụ học tập.",
        ],
    );
}
