//! Chủ đề màu và các thành phần giao diện egui dùng chung cho cả ba ứng dụng.
//!
//! Mỗi tab gọi [`apply_theme`] gián tiếp qua ứng dụng chính; các hàm vẽ ở đây đọc
//! màu nhấn hiện hành bằng [`accent`], nên một tab chỉ cần khai báo màu của mình.

use egui::{
    Align, Color32, CornerRadius, FontFamily, FontId, Layout, Margin, Response, RichText, Sense, Stroke, Ui, Vec2,
};

/// Cặp màu nhấn của một ứng dụng: `main` cho nút và lựa chọn, `second` cho tô sáng phụ.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Accent {
    pub main: Color32,
    pub second: Color32,
}

impl Accent {
    pub const PLAYFAIR: Accent = Accent { main: Color32::from_rgb(0x8b, 0x5c, 0xf6), second: Color32::from_rgb(0xec, 0x48, 0x99) };
    pub const RSA: Accent = Accent { main: Color32::from_rgb(0x10, 0xb9, 0x81), second: Color32::from_rgb(0x06, 0xb6, 0xd4) };
    pub const SYMMETRIC: Accent = Accent { main: Color32::from_rgb(0x3b, 0x82, 0xf6), second: Color32::from_rgb(0xf5, 0x9e, 0x0b) };
    pub const HOME: Accent = Accent { main: Color32::from_rgb(0x63, 0x66, 0xf1), second: Color32::from_rgb(0x0e, 0xa5, 0xe9) };
}

/// Bảng màu nền và chữ theo chế độ sáng/tối.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub bg: Color32,
    pub surface: Color32,
    pub surface2: Color32,
    pub border: Color32,
    pub text: Color32,
    pub text2: Color32,
    pub text3: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub err: Color32,
    pub info: Color32,
}

impl Palette {
    pub fn new(dark: bool) -> Self {
        if dark {
            Self {
                dark,
                bg: Color32::from_rgb(0x0c, 0x0f, 0x17),
                surface: Color32::from_rgb(0x13, 0x18, 0x26),
                surface2: Color32::from_rgb(0x1a, 0x20, 0x32),
                border: Color32::from_rgb(0x28, 0x30, 0x49),
                text: Color32::from_rgb(0xe8, 0xeb, 0xf4),
                text2: Color32::from_rgb(0xb3, 0xba, 0xd0),
                text3: Color32::from_rgb(0x8a, 0x93, 0xab),
                ok: Color32::from_rgb(0x3c, 0xcf, 0x91),
                warn: Color32::from_rgb(0xf2, 0xb8, 0x4b),
                err: Color32::from_rgb(0xff, 0x7a, 0x80),
                info: Color32::from_rgb(0x7a, 0xa7, 0xff),
            }
        } else {
            Self {
                dark,
                bg: Color32::from_rgb(0xf6, 0xf7, 0xfb),
                surface: Color32::WHITE,
                surface2: Color32::from_rgb(0xf1, 0xf3, 0xf8),
                border: Color32::from_rgb(0xdd, 0xe1, 0xea),
                text: Color32::from_rgb(0x14, 0x18, 0x24),
                text2: Color32::from_rgb(0x47, 0x50, 0x69),
                text3: Color32::from_rgb(0x6b, 0x74, 0x89),
                ok: Color32::from_rgb(0x0f, 0x8a, 0x5f),
                warn: Color32::from_rgb(0x9a, 0x62, 0x00),
                err: Color32::from_rgb(0xc0, 0x26, 0x2d),
                info: Color32::from_rgb(0x1d, 0x5f, 0xd6),
            }
        }
    }
}

fn theme_id() -> egui::Id {
    egui::Id::new("lab_common::theme")
}

/// Đặt chủ đề cho toàn ứng dụng; gọi mỗi khung hình trước khi vẽ (rẻ, chỉ ghi khi đổi).
pub fn apply_theme(ctx: &egui::Context, dark: bool, accent: Accent) {
    let current: Option<(bool, Accent)> = ctx.data(|d| d.get_temp(theme_id()));
    if current == Some((dark, accent)) {
        return;
    }
    ctx.data_mut(|d| d.insert_temp(theme_id(), (dark, accent)));
    let p = Palette::new(dark);
    let mut v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    v.panel_fill = p.bg;
    v.window_fill = p.surface;
    v.extreme_bg_color = p.surface2;
    v.faint_bg_color = p.surface2;
    v.override_text_color = Some(p.text);
    v.hyperlink_color = accent.main;
    v.selection.bg_fill = accent.main.gamma_multiply(if dark { 0.55 } else { 0.35 });
    v.selection.stroke = Stroke::new(1.0, accent.main);
    v.window_corner_radius = CornerRadius::same(14);
    v.menu_corner_radius = CornerRadius::same(10);
    for (w, fill) in [
        (&mut v.widgets.noninteractive, p.surface),
        (&mut v.widgets.inactive, p.surface2),
        (&mut v.widgets.hovered, p.surface2),
        (&mut v.widgets.active, p.surface2),
        (&mut v.widgets.open, p.surface2),
    ] {
        w.corner_radius = CornerRadius::same(9);
        w.bg_fill = fill;
        w.weak_bg_fill = fill;
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, accent.main.gamma_multiply(0.7));
    v.widgets.active.bg_stroke = Stroke::new(1.5, accent.main);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text2);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.active.fg_stroke = Stroke::new(1.0, p.text);
    v.text_cursor.stroke = Stroke::new(2.0, accent.main);
    ctx.set_visuals(v);
    ctx.style_mut(|s| {
        s.spacing.item_spacing = Vec2::new(8.0, 8.0);
        s.spacing.button_padding = Vec2::new(12.0, 6.0);
        s.spacing.interact_size.y = 30.0;
        s.text_styles.insert(egui::TextStyle::Body, FontId::new(15.0, FontFamily::Proportional));
        s.text_styles.insert(egui::TextStyle::Button, FontId::new(15.0, FontFamily::Proportional));
        s.text_styles.insert(egui::TextStyle::Monospace, FontId::new(14.0, FontFamily::Monospace));
        s.text_styles.insert(egui::TextStyle::Small, FontId::new(12.5, FontFamily::Proportional));
        s.text_styles.insert(egui::TextStyle::Heading, FontId::new(22.0, FontFamily::Proportional));
    });
}

/// Màu nhấn hiện hành.
pub fn accent(ui: &Ui) -> Accent {
    ui.ctx().data(|d| d.get_temp::<(bool, Accent)>(theme_id())).map_or(Accent::HOME, |t| t.1)
}

/// Bảng màu hiện hành.
pub fn palette(ui: &Ui) -> Palette {
    Palette::new(ui.visuals().dark_mode)
}

/// Nạp phông Segoe UI và Consolas của Windows nếu có, để chữ tiếng Việt hiển thị đẹp.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let candidates = [
        ("ui", FontFamily::Proportional, ["C:/Windows/Fonts/segoeui.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/System/Library/Fonts/SFNS.ttf"]),
        ("mono", FontFamily::Monospace, ["C:/Windows/Fonts/consola.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "/System/Library/Fonts/Menlo.ttc"]),
    ];
    for (name, family, paths) in candidates {
        if let Some(bytes) = paths.iter().find_map(|p| std::fs::read(p).ok()) {
            fonts.font_data.insert(name.to_owned(), std::sync::Arc::new(egui::FontData::from_owned(bytes)));
            fonts.families.entry(family).or_default().insert(0, name.to_owned());
        }
    }
    // Phông ký hiệu làm dự phòng cuối cho các dấu như 🔒 ℹ ⚠ mà Segoe UI không có.
    if let Ok(bytes) = std::fs::read("C:/Windows/Fonts/seguisym.ttf") {
        fonts.font_data.insert("symbols".to_owned(), std::sync::Arc::new(egui::FontData::from_owned(bytes)));
        for family in [FontFamily::Proportional, FontFamily::Monospace] {
            fonts.families.entry(family).or_default().push("symbols".to_owned());
        }
    }
    // Họ chữ đậm kế thừa toàn bộ danh sách dự phòng của phông thường để không mất ký hiệu.
    let mut bold_family = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    if let Ok(bytes) = std::fs::read("C:/Windows/Fonts/segoeuib.ttf") {
        fonts.font_data.insert("ui-bold".to_owned(), std::sync::Arc::new(egui::FontData::from_owned(bytes)));
        bold_family.insert(0, "ui-bold".to_owned());
    }
    fonts.families.insert(FontFamily::Name("bold".into()), bold_family);
    ctx.set_fonts(fonts);
}

/// Phông đậm (Segoe UI Bold nếu có).
pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

/// Tiêu đề trang: dòng nhỏ màu nhấn, tiêu đề lớn và mô tả.
pub fn page_header(ui: &mut Ui, eyebrow: &str, title: &str, description: &str) {
    let p = palette(ui);
    ui.add_space(4.0);
    ui.label(RichText::new(eyebrow.to_uppercase()).font(bold(12.0)).color(accent(ui).main));
    ui.label(RichText::new(title).font(bold(28.0)).color(p.text));
    ui.label(RichText::new(description).color(p.text2));
    ui.add_space(10.0);
}

/// Thẻ nền sáng có viền bo tròn, tiêu đề và phụ đề tuỳ chọn.
pub fn card<R>(ui: &mut Ui, title: &str, subtitle: Option<&str>, add: impl FnOnce(&mut Ui) -> R) -> R {
    let p = palette(ui);
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::same(18))
        .shadow(egui::Shadow { offset: [0, 6], blur: 18, spread: 0, color: Color32::from_black_alpha(if p.dark { 70 } else { 18 }) })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if !title.is_empty() {
                ui.label(RichText::new(title).font(bold(18.0)).color(p.text));
                if let Some(s) = subtitle {
                    ui.label(RichText::new(s).small().color(p.text3));
                }
                ui.add_space(8.0);
            }
            add(ui)
        })
        .inner
}

/// Nhãn của một trường nhập.
pub fn field_label(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).font(bold(13.5)).color(palette(ui).text2));
}

/// Dòng gợi ý nhỏ màu xám.
pub fn hint(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).small().color(palette(ui).text3));
}

/// Thông báo lỗi ngay dưới trường nhập; không vẽ gì khi `None`.
pub fn field_error(ui: &mut Ui, message: Option<&str>) {
    if let Some(m) = message {
        ui.label(RichText::new(format!("⚠ {m}")).small().color(palette(ui).err));
    }
}

/// Nút chọn kiểu phân đoạn; trả về `true` khi giá trị đổi.
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) -> bool {
    let p = palette(ui);
    let a = accent(ui);
    let mut changed = false;
    egui::Frame::new()
        .fill(p.surface2)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(11))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for (v, label) in options {
                    let selected = *value == *v;
                    let text = RichText::new(*label).font(bold(13.5)).color(if selected { a.main } else { p.text2 });
                    let btn = egui::Button::new(text)
                        .fill(if selected { p.surface } else { Color32::TRANSPARENT })
                        .stroke(if selected { Stroke::new(1.0, p.border) } else { Stroke::NONE })
                        .corner_radius(CornerRadius::same(8));
                    if ui.add(btn).clicked() && !selected {
                        *value = *v;
                        changed = true;
                    }
                }
            });
        });
    changed
}

/// Nút chính tô màu nhấn.
pub fn primary_button(ui: &mut Ui, text: &str) -> Response {
    let a = accent(ui);
    ui.add(
        egui::Button::new(RichText::new(text).font(bold(14.5)).color(Color32::WHITE))
            .fill(a.main)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(10))
            .min_size(Vec2::new(0.0, 34.0)),
    )
}

/// Nút phụ nền nhạt màu nhấn.
pub fn soft_button(ui: &mut Ui, text: &str) -> Response {
    let a = accent(ui);
    let p = palette(ui);
    ui.add(
        egui::Button::new(RichText::new(text).font(bold(13.5)).color(a.main))
            .fill(a.main.gamma_multiply(if p.dark { 0.22 } else { 0.12 }))
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(10))
            .min_size(Vec2::new(0.0, 30.0)),
    )
}

/// Nút sao chép nội dung vào bộ nhớ tạm, kèm phản hồi "Đã sao chép".
pub fn copy_button(ui: &mut Ui, text: &str) -> Response {
    let id = ui.next_auto_id();
    let copied_at: Option<f64> = ui.ctx().data(|d| d.get_temp(id));
    let now = ui.input(|i| i.time);
    let recently = copied_at.is_some_and(|t| now - t < 1.5);
    let label = if recently { "✔ Đã sao chép" } else { "📋 Sao chép" };
    let r = ui.add_enabled(!text.is_empty(), egui::Button::new(RichText::new(label).small()).corner_radius(CornerRadius::same(8)));
    if r.clicked() {
        ui.ctx().copy_text(text.to_owned());
        ui.ctx().data_mut(|d| d.insert_temp(id, now));
    }
    if recently {
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(300));
    }
    r.on_hover_text("Sao chép vào bộ nhớ tạm")
}

/// Ô kết quả chữ đơn cách, chỉ đọc nhưng bôi đen và sao chép được.
pub fn mono_output(ui: &mut Ui, text: &str, placeholder: &str, rows: usize) {
    let p = palette(ui);
    let mut shown = text;
    egui::Frame::new()
        .fill(p.surface2)
        .stroke(Stroke::new(1.0, if text.is_empty() { p.border } else { p.ok.gamma_multiply(0.6) }))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if text.is_empty() {
                ui.label(RichText::new(placeholder).color(p.text3));
            } else {
                ui.add(
                    egui::TextEdit::multiline(&mut shown)
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(rows)
                        .desired_width(f32::INFINITY)
                        .frame(false),
                );
            }
        });
}

/// Ô nhập nhiều dòng tiêu chuẩn.
pub fn text_area(ui: &mut Ui, text: &mut String, hint_text: &str, rows: usize, mono: bool) -> Response {
    let mut te = egui::TextEdit::multiline(text).hint_text(hint_text).desired_rows(rows).desired_width(f32::INFINITY).margin(Margin::same(10));
    if mono {
        te = te.font(egui::TextStyle::Monospace);
    }
    ui.add(te)
}

/// Ô nhập một dòng tiêu chuẩn.
pub fn text_line(ui: &mut Ui, text: &mut String, hint_text: &str, mono: bool) -> Response {
    let mut te = egui::TextEdit::singleline(text).hint_text(hint_text).desired_width(f32::INFINITY).margin(Margin::symmetric(10, 7));
    if mono {
        te = te.font(egui::TextStyle::Monospace);
    }
    ui.add(te)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Info,
    Ok,
    Warn,
    Err,
}

fn tone_color(p: &Palette, tone: Tone) -> Color32 {
    match tone {
        Tone::Info => p.info,
        Tone::Ok => p.ok,
        Tone::Warn => p.warn,
        Tone::Err => p.err,
    }
}

/// Hộp thông báo màu theo mức độ.
pub fn alert(ui: &mut Ui, tone: Tone, message: &str) {
    let p = palette(ui);
    let c = tone_color(&p, tone);
    let icon = match tone {
        Tone::Info => "ℹ",
        Tone::Ok => "✔",
        Tone::Warn => "⚠",
        Tone::Err => "✖",
    };
    egui::Frame::new()
        .fill(c.gamma_multiply(if p.dark { 0.16 } else { 0.10 }))
        .stroke(Stroke::new(1.0, c.gamma_multiply(0.35)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(icon).color(c).strong());
                ui.label(RichText::new(message).color(c));
            });
        });
}

/// Nhãn bo tròn nhỏ.
pub fn badge(ui: &mut Ui, text: &str, tone: Option<Tone>) -> Response {
    let p = palette(ui);
    let c = tone.map_or(accent(ui).main, |t| tone_color(&p, t));
    egui::Frame::new()
        .fill(c.gamma_multiply(if p.dark { 0.2 } else { 0.12 }))
        .corner_radius(CornerRadius::same(255))
        .inner_margin(Margin::symmetric(9, 2))
        .show(ui, |ui| ui.label(RichText::new(text).font(bold(12.0)).color(c)))
        .response
}

/// Ô số liệu: nhãn nhỏ viết hoa và giá trị đậm.
pub fn stat(ui: &mut Ui, label: &str, value: &str) {
    let p = palette(ui);
    egui::Frame::new()
        .fill(p.surface2)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_min_width(120.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(label.to_uppercase()).font(bold(11.0)).color(p.text3));
                ui.label(RichText::new(value).font(FontId::new(17.0, FontFamily::Monospace)).strong().color(p.text));
            });
        });
}

/// Hàng các ô số liệu, tự xuống dòng khi hẹp.
pub fn stats_row(ui: &mut Ui, items: &[(&str, String)]) {
    ui.horizontal_wrapped(|ui| {
        for (k, v) in items {
            stat(ui, k, v);
        }
    });
}

/// Cặp khoá–giá trị dạng lưới, giá trị chữ đơn cách có thể bôi đen.
pub fn key_values(ui: &mut Ui, id_salt: &str, rows: &[(&str, String)]) {
    let p = palette(ui);
    egui::Grid::new(id_salt).num_columns(2).spacing([16.0, 6.0]).striped(false).show(ui, |ui| {
        for (k, v) in rows {
            ui.label(RichText::new(*k).font(bold(13.0)).color(p.text3));
            ui.add(egui::Label::new(RichText::new(v).monospace().color(p.text)).wrap().selectable(true));
            ui.end_row();
        }
    });
}

/// Khối "Giải thích thuật toán" có thể thu gọn.
pub fn explain(ui: &mut Ui, title: &str, paragraphs: &[&str]) {
    let p = palette(ui);
    egui::Frame::new()
        .fill(p.surface2)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::CollapsingHeader::new(RichText::new(format!("📖 {title}")).font(bold(14.0)).color(p.text2)).default_open(false).show(ui, |ui| {
                for para in paragraphs {
                    ui.label(RichText::new(*para).color(p.text2));
                    ui.add_space(2.0);
                }
            });
        });
}

/// Kiểu tô của một ô trong ma trận hoặc lưới trạng thái.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellStyle {
    Normal,
    /// Chữ thuộc khoá (nền nhạt màu nhấn).
    Key,
    /// Tô sáng chính (viền màu nhấn).
    HighlightA,
    /// Tô sáng phụ (viền màu nhấn thứ hai).
    HighlightB,
    /// Ô vừa thay đổi so với bước trước.
    Changed,
    Dim,
}

/// Vẽ một ô vuông chứa chữ; trả về `Response` có thể bấm.
pub fn cell(ui: &mut Ui, text: &str, size: f32, style: CellStyle) -> Response {
    let p = palette(ui);
    let a = accent(ui);
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let (fill, stroke, fg) = match style {
        CellStyle::Normal => (p.surface2, Stroke::new(1.0, p.border), p.text),
        CellStyle::Key => (a.main.gamma_multiply(if p.dark { 0.22 } else { 0.13 }), Stroke::new(1.0, a.main.gamma_multiply(0.35)), p.text),
        CellStyle::HighlightA => (a.main.gamma_multiply(if p.dark { 0.35 } else { 0.22 }), Stroke::new(2.5, a.main), p.text),
        CellStyle::HighlightB => (a.second.gamma_multiply(if p.dark { 0.35 } else { 0.22 }), Stroke::new(2.5, a.second), p.text),
        CellStyle::Changed => (a.main.gamma_multiply(if p.dark { 0.30 } else { 0.18 }), Stroke::new(1.5, a.main.gamma_multiply(0.8)), p.text),
        CellStyle::Dim => (p.surface2, Stroke::new(1.0, p.border), p.text3),
    };
    let painter = ui.painter();
    painter.rect(rect, CornerRadius::same(((size * 0.22) as u8).max(4)), fill, stroke, egui::StrokeKind::Inside);
    painter.text(rect.center(), egui::Align2::CENTER_CENTER, text, FontId::new(size * 0.42, FontFamily::Monospace), fg);
    resp
}

/// Thanh tiến độ màu nhấn với chữ phần trăm.
pub fn progress(ui: &mut Ui, fraction: f32, text: &str) {
    ui.add(egui::ProgressBar::new(fraction.clamp(0.0, 1.0)).fill(accent(ui).main).text(text).corner_radius(CornerRadius::same(6)));
}

/// Hai cột co giãn; xếp chồng khi vùng hẹp hơn `breakpoint`.
pub fn two_columns(ui: &mut Ui, breakpoint: f32, left_ratio: f32, left: impl FnOnce(&mut Ui), right: impl FnOnce(&mut Ui)) {
    let w = ui.available_width();
    if w < breakpoint {
        left(ui);
        ui.add_space(12.0);
        right(ui);
        return;
    }
    let gap = 16.0;
    let lw = (w - gap) * left_ratio;
    let rw = w - gap - lw;
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(Vec2::new(lw, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(lw);
            left(ui);
        });
        ui.add_space(gap - ui.spacing().item_spacing.x);
        ui.allocate_ui_with_layout(Vec2::new(rw, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(rw);
            right(ui);
        });
    });
}

/// Định dạng thời gian đo được.
pub fn format_duration(d: std::time::Duration) -> String {
    let ms = d.as_secs_f64() * 1000.0;
    if ms < 1.0 {
        format!("{:.3} ms", ms)
    } else if ms < 1000.0 {
        format!("{:.1} ms", ms)
    } else {
        format!("{:.2} s", ms / 1000.0)
    }
}
