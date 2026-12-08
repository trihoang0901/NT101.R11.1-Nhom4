//! Tiện ích dùng chung cho ba ứng dụng mã hoá của NT101 Crypto Lab.
//!
//! - [`bytes`]: chuyển đổi UTF-8, hex, Base64.
//! - [`sha256`]: SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256 tự cài đặt.
//! - [`rng`]: byte ngẫu nhiên an toàn từ hệ điều hành.
//! - [`ui`]: chủ đề màu và các thành phần giao diện egui dùng chung.

pub mod bytes;
pub mod rng;
pub mod sha256;
pub mod ui;

/// Mỗi ứng dụng là một tab trong cửa sổ chính.
pub trait LabTab {
    /// Tên ngắn hiển thị trên thanh tab.
    fn title(&self) -> &'static str;
    /// Màu nhấn riêng của ứng dụng.
    fn accent(&self) -> ui::Accent;
    /// Vẽ toàn bộ nội dung tab vào vùng trung tâm.
    fn ui(&mut self, ui: &mut egui::Ui);
}
