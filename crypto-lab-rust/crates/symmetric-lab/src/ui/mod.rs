//! Giao diện egui của ứng dụng DES và AES: ba thẻ con và các thành phần dùng chung.

mod file_tab;
mod settings;
mod text_tab;
mod trace_tab;
mod trace_view;

use crate::file_crypt::Progress;
use egui::Ui;
use lab_common::ui;
use std::sync::{mpsc, Arc};
use std::time::Duration;

pub use settings::Settings;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SubTab {
    #[default]
    Text,
    File,
    Trace,
}

/// Trạng thái toàn bộ tab DES và AES.
#[derive(Default)]
pub struct SymmetricTab {
    sub: SubTab,
    settings: Settings,
    text: text_tab::TextTab,
    file: file_tab::FileTab,
    trace: trace_tab::TraceTab,
}

impl SymmetricTab {
    pub fn show(&mut self, ui: &mut Ui) {
        ui::page_header(
            ui,
            "Mã hoá đối xứng",
            "DES, 3DES và AES",
            "Mã hoá văn bản và tệp ở chế độ ECB, CBC, CTR với đệm PKCS#7; khoá nhập trực tiếp hoặc dẫn xuất từ mật khẩu bằng PBKDF2; xem trạng thái thay đổi qua từng vòng và hiệu ứng thác lũ.",
        );
        ui::segmented(ui, &mut self.sub, &[(SubTab::Text, "Mã hoá văn bản"), (SubTab::File, "Mã hoá tệp"), (SubTab::Trace, "Minh hoạ từng vòng")]);
        ui.add_space(10.0);
        match self.sub {
            SubTab::Text => self.text.show(ui, &mut self.settings),
            SubTab::File => self.file.show(ui, &mut self.settings),
            SubTab::Trace => self.trace.show(ui),
        }
        ui.add_space(14.0);
        explanations(ui);
    }
}

/// Kết quả thăm dò một tác vụ nền.
pub(crate) enum Poll<T> {
    Pending,
    Done(T),
    /// Luồng nền kết thúc bất thường (panic) mà không gửi kết quả.
    Crashed,
}

/// Tác vụ nặng chạy trên `std::thread`, báo kết quả qua kênh mpsc và tiến độ qua biến nguyên tử.
pub(crate) struct Job<T> {
    rx: mpsc::Receiver<T>,
    pub progress: Arc<Progress>,
}

impl<T: Send + 'static> Job<T> {
    pub fn spawn(ctx: &egui::Context, work: impl FnOnce(&Progress) -> T + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        let progress = Arc::new(Progress::default());
        let shared = Arc::clone(&progress);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = work(&shared);
            let _ = tx.send(result);
            ctx.request_repaint();
        });
        Self { rx, progress }
    }

    /// Kiểm tra kết quả; trong lúc chờ thì hẹn vẽ lại để thanh tiến độ cập nhật.
    pub fn poll(&self, ctx: &egui::Context) -> Poll<T> {
        match self.rx.try_recv() {
            Ok(v) => Poll::Done(v),
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(80));
                Poll::Pending
            }
            Err(mpsc::TryRecvError::Disconnected) => Poll::Crashed,
        }
    }
}

/// Định dạng số byte dễ đọc.
pub(crate) fn format_bytes(n: u64) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KiB", n as f64 / 1024.0),
        1_048_576..1_073_741_824 => format!("{:.2} MiB", n as f64 / 1_048_576.0),
        _ => format!("{:.2} GiB", n as f64 / 1_073_741_824.0),
    }
}

/// Tốc độ xử lý dạng "x MiB/s".
pub(crate) fn format_speed(bytes: u64, d: Duration) -> String {
    let s = d.as_secs_f64();
    if s <= 0.0 || bytes == 0 {
        "—".to_string()
    } else {
        format!("{}/s", format_bytes((bytes as f64 / s) as u64))
    }
}

fn explanations(ui: &mut Ui) {
    ui::explain(
        ui,
        "DES: mạng Feistel 16 vòng và vì sao khoá 56 bit đã yếu",
        &[
            "DES mã hoá khối 64 bit. Khối đi qua hoán vị đầu IP rồi tách thành hai nửa L và R, mỗi nửa 32 bit. Mỗi vòng tính Lᵢ = Rᵢ₋₁ và Rᵢ = Lᵢ₋₁ ⊕ f(Rᵢ₋₁, Kᵢ). Sau 16 vòng, hai nửa được đổi chỗ và đi qua hoán vị cuối FP = IP⁻¹.",
            "Hàm f mở rộng R từ 32 lên 48 bit bằng bảng E, XOR với khoá con 48 bit, chia thành 8 nhóm 6 bit đưa vào 8 S-box (mỗi hộp cho ra 4 bit), rồi hoán vị P. S-box là thành phần phi tuyến duy nhất, tạo ra tính hỗn loạn (confusion); E và P lan toả từng bit sang nhiều vị trí (diffusion).",
            "Cấu trúc Feistel có ưu điểm là giải mã dùng đúng mạch mã hoá, chỉ đảo thứ tự khoá con; hàm f không cần khả nghịch. Lịch khoá dùng PC-1 bỏ 8 bit chẵn lẻ, dịch vòng trái hai nửa C, D 1 hoặc 2 bit mỗi vòng, rồi chọn 48 bit bằng PC-2.",
            "Khoá thật chỉ có 56 bit, tức khoảng 7,2 × 10¹⁶ khả năng. Năm 1998, máy chuyên dụng Deep Crack của EFF đã tìm ra khoá DES trong khoảng 56 giờ; ngày nay phần cứng FPGA hoặc GPU thuê theo giờ làm việc này trong vòng một ngày. Khối 64 bit cũng quá nhỏ: sau khoảng 2³² khối (32 GiB) cùng một khoá, va chạm khối bắt đầu lộ thông tin (tấn công Sweet32).",
            "3DES (EDE) tính C = E_K3(D_K2(E_K1(P))). Khoá 24 byte dùng ba khoá độc lập (độ an toàn thực tế khoảng 112 bit do tấn công gặp nhau ở giữa); khoá 16 byte dùng K3 = K1. Khi K1 = K2 = K3, 3DES suy biến thành DES đơn để tương thích ngược. NIST đã ngừng cho phép dùng 3DES để mã hoá mới từ năm 2024.",
        ],
    );
    ui.add_space(6.0);
    ui::explain(
        ui,
        "AES: mạng thay thế – hoán vị (SPN) trên ma trận 4 × 4 byte",
        &[
            "AES (Rijndael) mã hoá khối 128 bit, xem như ma trận trạng thái 4 × 4 byte xếp theo cột. Sau bước AddRoundKey ban đầu, mỗi vòng gồm bốn bước: SubBytes, ShiftRows, MixColumns và AddRoundKey; vòng cuối bỏ MixColumns. Số vòng là 10, 12 và 14 cho khoá 128, 192 và 256 bit.",
            "SubBytes thay từng byte bằng S-box. Ứng dụng này không chép bảng S-box mà sinh nó: lấy nghịch đảo nhân của byte trong trường GF(2⁸) với đa thức x⁸ + x⁴ + x³ + x + 1, rồi áp phép biến đổi affine. Đây là bước phi tuyến duy nhất của AES.",
            "ShiftRows dịch vòng hàng r sang trái r ô, đưa các byte của một cột sang bốn cột khác nhau. MixColumns nhân mỗi cột với ma trận cố định (2 3 1 1) trong GF(2⁸), làm mỗi byte đầu ra phụ thuộc cả bốn byte đầu vào. Hai bước này kết hợp khiến sau hai vòng mỗi bit trạng thái đã phụ thuộc vào mọi bit đầu vào.",
            "Khác DES, AES không phải mạng Feistel nên giải mã cần các phép nghịch đảo: InvShiftRows, InvSubBytes, AddRoundKey và InvMixColumns với ma trận (14 11 13 9). KeyExpansion sinh các khoá vòng bằng RotWord, SubWord và hằng số Rcon.",
        ],
    );
    ui.add_space(6.0);
    ui::explain(
        ui,
        "So sánh các chế độ ECB, CBC, CTR và vì sao ECB lộ mẫu",
        &[
            "ECB mã hoá từng khối độc lập với cùng một khoá: hai khối bản rõ giống nhau luôn cho hai khối bản mã giống nhau. Vì vậy cấu trúc dữ liệu bị lộ, ví dụ nổi tiếng là ảnh chim cánh cụt Tux mã hoá bằng ECB vẫn nhìn rõ hình dạng. Không nên dùng ECB cho dữ liệu dài hơn một khối.",
            "CBC XOR mỗi khối bản rõ với khối bản mã trước đó (khối đầu XOR với IV) rồi mới mã hoá. IV phải ngẫu nhiên và không đoán trước được cho mỗi lần mã hoá. Mã hoá CBC phải chạy tuần tự, còn giải mã có thể song song. Cần đệm PKCS#7, và nếu máy chủ để lộ việc đệm sai thì có thể bị tấn công padding oracle.",
            "CTR mã hoá dãy bộ đếm tăng dần (ở đây là cả khối, big-endian: 128 bit với AES, 64 bit với DES) để tạo dòng khoá rồi XOR với bản rõ. CTR biến mã khối thành mã dòng: không cần đệm, mã hoá và giải mã đều song song được. Tuyệt đối không dùng lại cùng một cặp khoá và bộ đếm ban đầu, vì XOR hai bản mã sẽ ra XOR hai bản rõ.",
            "Đệm PKCS#7 luôn thêm từ 1 đến kích thước khối byte, mỗi byte có giá trị bằng số byte được thêm; khi giải mã, ứng dụng kiểm tra toàn bộ phần đệm và báo lỗi nếu sai.",
            "Cả ba chế độ chỉ bảo đảm tính bí mật, không bảo đảm tính toàn vẹn: gói NT101 không có mã xác thực nên bản mã có thể bị sửa mà không bị phát hiện (với CTR, lật một bit bản mã lật đúng bit đó của bản rõ). Ngoài thực tế hãy dùng mã hoá có xác thực (AEAD) như AES-GCM hoặc ChaCha20-Poly1305.",
            "Mật khẩu được biến thành khoá bằng PBKDF2-HMAC-SHA256 với salt ngẫu nhiên 16 byte; số vòng lớn (mặc định 100 000) làm chậm việc dò mật khẩu, còn salt ngăn dùng bảng tính sẵn.",
        ],
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vẽ một khung hình không cần cửa sổ, với chiều rộng cho trước.
    fn frame(ctx: &egui::Context, tab: &mut SymmetricTab, width: f32) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 900.0))),
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            lab_common::ui::apply_theme(ctx, true, lab_common::ui::Accent::SYMMETRIC);
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| tab.show(ui));
            });
        });
    }

    #[test]
    fn every_sub_tab_renders_at_narrow_and_wide_widths() {
        let ctx = egui::Context::default();
        lab_common::ui::install_fonts(&ctx);
        let mut tab = SymmetricTab::default();
        for sub in [SubTab::Text, SubTab::File, SubTab::Trace] {
            tab.sub = sub;
            for width in [760.0, 1000.0, 1320.0] {
                frame(&ctx, &mut tab, width);
            }
        }
        // Dữ liệu sai không được gây panic.
        tab.trace.pt_hex = "zz".into();
        tab.settings.key_source = settings::KeySource::Hex;
        tab.settings.key_hex = "123".into();
        tab.settings.iv_hex = "xyz".into();
        for sub in [SubTab::Text, SubTab::Trace] {
            tab.sub = sub;
            frame(&ctx, &mut tab, 800.0);
        }
    }
}
