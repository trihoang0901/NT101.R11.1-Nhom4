//! Giao diện egui của ứng dụng RSA: ba thẻ con "Mã hoá / Giải mã", "Chữ ký số", "Chế độ học".

mod crypt;
mod keys;
mod learn;
mod sign;
mod widgets;

use egui::Ui;
use lab_common::ui as lui;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Section {
    #[default]
    Crypt,
    Sign,
    Learn,
}

/// Toàn bộ trạng thái giao diện của tab RSA.
#[derive(Default)]
pub struct RsaView {
    section: Section,
    keys: keys::KeyPanel,
    crypt: crypt::CryptPanel,
    sign: sign::SignPanel,
    learn: learn::LearnPanel,
}

impl RsaView {
    pub fn show(&mut self, ui: &mut Ui) {
        lui::page_header(
            ui,
            "Ứng dụng 2 · Mật mã khoá công khai",
            "Mã hoá RSA",
            "Sinh cặp khoá bằng kiểm tra nguyên tố Miller-Rabin, mã hoá với đệm OAEP-SHA256 hoặc PKCS#1 v1.5 theo RFC 8017, ký số SHA-256, xuất nhập khoá PEM và học từng phép tính với số nhỏ.",
        );
        lui::segmented(
            ui,
            &mut self.section,
            &[(Section::Crypt, "Mã hoá / Giải mã"), (Section::Sign, "Chữ ký số"), (Section::Learn, "Chế độ học")],
        );
        ui.add_space(12.0);
        match self.section {
            Section::Learn => self.learn.ui(ui),
            section => {
                let Self { keys, crypt, sign, .. } = self;
                let key = keys.key.clone();
                lui::two_columns(
                    ui,
                    980.0,
                    0.46,
                    |ui| {
                        keys.controls_ui(ui);
                        ui.add_space(12.0);
                        keys.current_ui(ui);
                    },
                    |ui| {
                        let key = key.as_deref();
                        if section == Section::Crypt {
                            crypt.ui(ui, key);
                        } else {
                            sign.ui(ui, key);
                        }
                    },
                );
                self.keys_explain(ui);
            }
        }
    }

    fn keys_explain(&self, ui: &mut Ui) {
        ui.add_space(12.0);
        lui::explain(
            ui,
            "Giải thích thuật toán: sinh khoá RSA",
            &[
                "Chọn ngẫu nhiên hai số nguyên tố p, q dài bằng nửa số bit của n. Hai bit cao nhất được đặt bằng 1 để tích n có đúng số bit yêu cầu, bit thấp nhất bằng 1 để ứng viên là số lẻ.",
                "Ứng viên được lọc nhanh bằng sàng: tính sẵn số dư của điểm xuất phát cho 303 số nguyên tố nhỏ hơn 2000, rồi tăng dần theo bước 2 và chỉ cập nhật số dư, loại khoảng 85% ứng viên mà không cần phép tính số lớn. Ứng viên còn lại chạy Miller-Rabin cơ sở 2 cộng thêm các cơ sở ngẫu nhiên, số vòng theo bảng C.1 của FIPS 186-5 (4 vòng cho số nguyên tố từ 1536 bit, 5 vòng từ 1024 bit, 7 vòng từ 512 bit), xác suất nhận nhầm hợp số dưới 2^-100.",
                "Yêu cầu p ≠ q, |p − q| > 2^(bit/2 − 100) để chống phân tích Fermat, gcd(e, p − 1) = gcd(e, q − 1) = 1 và d > 2^(bit/2) để chống tấn công Wiener.",
                "Tính n = p·q, λ(n) = lcm(p − 1, q − 1) và d = e⁻¹ mod λ(n) bằng Euclid mở rộng (FIPS 186-5). Tham số CRT: dP = d mod (p − 1), dQ = d mod (q − 1), qInv = q⁻¹ mod p giúp giải mã nhanh khoảng 3 đến 4 lần.",
                "Khoá được lưu theo cấu trúc ASN.1 của RFC 8017 (PKCS#1), RFC 5280 (SPKI) và RFC 5208 (PKCS#8), mã hoá DER rồi Base64 thành PEM. Khi nhập, ứng dụng kiểm tra lại n = p·q, p và q nguyên tố, e·d ≡ 1 (mod λ(n)) và các tham số CRT.",
            ],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Vẽ mọi thẻ con ở nhiều độ rộng cửa sổ (kể cả khi chưa có khoá) để bảo đảm không panic.
    #[test]
    fn renders_every_section_at_several_widths() {
        let ctx = egui::Context::default();
        lui::install_fonts(&ctx);
        let mut view = RsaView::default();
        let sk = crate::key::PrivateKey::from_primes(61u32.into(), 53u32.into(), 17u32.into()).unwrap();
        for with_key in [false, true] {
            if with_key {
                view.keys.key = Some(Arc::new(keys::KeyMaterial {
                    public: sk.public(),
                    private: Some(sk.clone()),
                    origin: "kiểm thử".into(),
                    gen_time: None,
                    candidates: None,
                }));
            }
            for section in [Section::Crypt, Section::Sign, Section::Learn] {
                view.section = section;
                for width in [760.0, 1320.0] {
                    for _ in 0..2 {
                        let input = egui::RawInput {
                            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 900.0))),
                            ..Default::default()
                        };
                        let _ = ctx.run(input, |ctx| {
                            lui::apply_theme(ctx, true, lab_common::ui::Accent::RSA);
                            egui::CentralPanel::default().show(ctx, |ui| {
                                egui::ScrollArea::vertical().show(ui, |ui| view.show(ui));
                            });
                        });
                    }
                }
            }
        }
    }
}
