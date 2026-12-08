//! Ứng dụng RSA của NT101 Crypto Lab.
//!
//! Phần thuật toán (không phụ thuộc egui, có kiểm thử) tự cài đặt trên `num-bigint`:
//! - [`math`]: ƯCLN, nghịch đảo modulo, Euclid mở rộng và bình phương-và-nhân có ghi vết.
//! - [`prime`]: sàng số nguyên tố nhỏ, Miller-Rabin, sinh số nguyên tố có huỷ và tiến độ.
//! - [`key`]: sinh khoá theo FIPS 186-5, giải mã CRT có kiểm tra chéo.
//! - [`padding`]: OAEP-SHA256, PKCS#1 v1.5, RSA thuần, chia khối.
//! - [`signature`]: chữ ký RSASSA-PKCS1-v1_5 với SHA-256.
//! - [`der`]: ASN.1 DER và PEM cho PKCS#1, SPKI, PKCS#8.
//! - [`learn`]: chế độ học với số nhỏ.

pub mod der;
pub mod error;
pub mod key;
pub mod learn;
pub mod math;
pub mod padding;
pub mod prime;
pub mod signature;
mod ui;

use lab_common::{ui::Accent, LabTab};

/// Tab RSA trong cửa sổ chính.
#[derive(Default)]
pub struct RsaTab {
    view: ui::RsaView,
}

impl LabTab for RsaTab {
    fn title(&self) -> &'static str {
        "RSA"
    }
    fn accent(&self) -> Accent {
        Accent::RSA
    }
    fn ui(&mut self, ui: &mut egui::Ui) {
        self.view.show(ui);
    }
}
