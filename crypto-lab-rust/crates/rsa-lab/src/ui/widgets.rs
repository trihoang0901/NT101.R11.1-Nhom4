//! Thành phần giao diện riêng của ứng dụng RSA: luồng nền, hiển thị số lớn, bảng có tiêu đề.

use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Instant;

use egui::{RichText, Ui};
use lab_common::bytes::Format;
use lab_common::ui::{self as lui, palette};
use num_bigint::BigUint;

/// Tác vụ chạy trên luồng riêng; giao diện hỏi kết quả mỗi khung hình.
pub struct Job<T> {
    rx: Receiver<T>,
    pub started: Instant,
}

impl<T: Send + 'static> Job<T> {
    pub fn spawn(ctx: &egui::Context, work: impl FnOnce() -> T + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = work();
            let _ = tx.send(result);
            ctx.request_repaint();
        });
        Self { rx, started: Instant::now() }
    }

    /// `None` khi chưa xong; `Some(Err)` nếu luồng kết thúc bất thường.
    pub fn poll(&self) -> Option<Result<T, String>> {
        match self.rx.try_recv() {
            Ok(v) => Some(Ok(v)),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err("Luồng xử lý kết thúc bất thường.".into())),
        }
    }
}

/// Lấy kết quả của tác vụ nếu đã xong; giữ tác vụ và yêu cầu vẽ lại nếu chưa.
pub fn take_finished<T: Send + 'static>(ui: &Ui, job: &mut Option<Job<T>>) -> Option<Result<T, String>> {
    let result = poll_job(ui, job.as_ref()?);
    if result.is_some() {
        *job = None;
    }
    result
}

/// Hỏi kết quả của tác vụ; nếu chưa xong thì hẹn vẽ lại để cập nhật tiến độ.
pub fn poll_job<T: Send + 'static>(ui: &Ui, job: &Job<T>) -> Option<Result<T, String>> {
    let result = job.poll();
    if result.is_none() {
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(60));
    }
    result
}

/// Hex rút gọn dạng "a1b2c3…d4e5f6" cho số dài.
pub fn short_hex(x: &BigUint) -> String {
    let hex = x.to_str_radix(16);
    if hex.len() <= 40 {
        hex
    } else {
        format!("{}…{}", &hex[..18], &hex[hex.len() - 18..])
    }
}

/// Danh sách số lớn: nhãn, giá trị hex (rút gọn hoặc đầy đủ), số bit và nút sao chép.
pub fn number_rows(ui: &mut Ui, rows: &[(&str, &str, &BigUint)], expanded: bool) {
    let p = palette(ui);
    for (name, desc, value) in rows {
        let full = value.to_str_radix(16);
        ui.horizontal(|ui| {
            ui.add_sized([46.0, 20.0], egui::Label::new(RichText::new(*name).font(lui::bold(14.0)).color(lui::accent(ui).main)));
            ui.label(RichText::new(*desc).small().color(p.text3));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                lui::copy_button(ui, &full);
                ui.label(RichText::new(format!("{} bit", value.bits())).small().color(p.text3));
            });
        });
        let shown = if expanded { full.clone() } else { short_hex(value) };
        ui.add(egui::Label::new(RichText::new(shown).monospace().color(p.text)).wrap().selectable(true));
        ui.add_space(2.0);
    }
}

/// Bảng có hàng tiêu đề; `highlight` tô đậm một dòng (ví dụ dòng cho ra kết quả).
pub fn table(ui: &mut Ui, id: &str, headers: &[&str], rows: &[Vec<String>], highlight: Option<usize>) {
    let p = palette(ui);
    let a = lui::accent(ui);
    egui::ScrollArea::horizontal().id_salt(id).auto_shrink([false, true]).show(ui, |ui| {
        egui::Grid::new(id).striped(true).num_columns(headers.len()).spacing([18.0, 6.0]).min_col_width(28.0).show(ui, |ui| {
            for h in headers {
                ui.label(RichText::new(*h).font(lui::bold(13.0)).color(p.text3));
            }
            ui.end_row();
            for (i, row) in rows.iter().enumerate() {
                let strong = highlight == Some(i);
                for cell in row {
                    let mut text = RichText::new(cell).monospace();
                    text = if strong { text.color(a.main).strong() } else { text.color(p.text) };
                    ui.add(egui::Label::new(text).selectable(true));
                }
                ui.end_row();
            }
        });
    });
}

/// Nhãn ngắn cho các lựa chọn định dạng.
pub fn format_options(with_text: bool) -> Vec<(Format, &'static str)> {
    let mut v = Vec::with_capacity(3);
    if with_text {
        v.push((Format::Text, "Văn bản UTF-8"));
    }
    v.push((Format::Hex, "Hex"));
    v.push((Format::Base64, "Base64"));
    v
}

/// Hex có dấu cách, rút gọn ở giữa nếu quá dài (dùng cho minh hoạ khối EM).
pub fn spaced_hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.len() <= max_bytes {
        return lab_common::bytes::to_hex_spaced(bytes);
    }
    let half = max_bytes / 2;
    format!("{} … {}", lab_common::bytes::to_hex_spaced(&bytes[..half]), lab_common::bytes::to_hex_spaced(&bytes[bytes.len() - half..]))
}
