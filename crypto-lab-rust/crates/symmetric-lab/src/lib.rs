//! DES, 3DES và AES tự cài đặt kèm các chế độ ECB, CBC, CTR, định dạng gói NT101,
//! minh hoạ từng vòng và hiệu ứng thác lũ; giao diện egui nằm trong [`ui`].
//!
//! Các module thuật toán (`des`, `aes`, `cipher`, `modes`, `package`, `file_crypt`, `avalanche`)
//! không phụ thuộc egui và có kiểm thử riêng.

pub mod aes;
pub mod avalanche;
pub mod cipher;
pub mod des;
pub mod file_crypt;
pub mod modes;
pub mod package;
mod ui;

use lab_common::{ui::Accent, LabTab};

pub use ui::SymmetricTab;

impl LabTab for SymmetricTab {
    fn title(&self) -> &'static str {
        "DES & AES"
    }
    fn accent(&self) -> Accent {
        Accent::SYMMETRIC
    }
    fn ui(&mut self, ui: &mut egui::Ui) {
        self.show(ui);
    }
}
