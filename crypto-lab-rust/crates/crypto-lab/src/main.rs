//! NT101 Crypto Lab: ứng dụng desktop gồm ba công cụ mã hoá PlayFair, RSA, DES và AES.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use egui::{Color32, CornerRadius, Margin, RichText, Stroke, Vec2};
use lab_common::ui::{self, Accent};
use lab_common::LabTab;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Home,
    App(usize),
}

struct CryptoLab {
    page: Page,
    dark: bool,
    tabs: Vec<Box<dyn LabTab>>,
}

const STORAGE_DARK: &str = "nt101-dark";
const STORAGE_PAGE: &str = "nt101-page";

impl CryptoLab {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        ui::install_fonts(&cc.egui_ctx);
        let dark = cc.storage.and_then(|s| s.get_string(STORAGE_DARK)).map_or(true, |v| v == "1");
        let page = match cc.storage.and_then(|s| s.get_string(STORAGE_PAGE)).and_then(|v| v.parse::<usize>().ok()) {
            Some(i) if i < 3 => Page::App(i),
            _ => Page::Home,
        };
        Self {
            page,
            dark,
            tabs: vec![
                Box::new(playfair_lab::PlayfairTab::default()),
                Box::new(rsa_lab::RsaTab::default()),
                Box::new(symmetric_lab::SymmetricTab::default()),
            ],
        }
    }

    fn accent(&self) -> Accent {
        match self.page {
            Page::Home => Accent::HOME,
            Page::App(i) => self.tabs[i].accent(),
        }
    }

    fn top_bar(&mut self, ctx: &egui::Context) {
        let p = ui::Palette::new(self.dark);
        egui::TopBottomPanel::top("top")
            .frame(egui::Frame::new().fill(p.surface).stroke(Stroke::new(1.0, p.border)).inner_margin(Margin::symmetric(18, 10)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let a = ui::accent(ui);
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(30.0), egui::Sense::hover());
                    ui.painter().rect_filled(rect, CornerRadius::same(9), a.main);
                    ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, "🔐", egui::FontId::proportional(16.0), Color32::WHITE);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new("NT101 Crypto Lab").font(ui::bold(16.0)));
                        ui.label(RichText::new("An toàn mạng máy tính").small().color(p.text3));
                    });
                    ui.add_space(24.0);
                    let mut nav = |ui: &mut egui::Ui, target: Page, label: &str, accent: Accent| {
                        let selected = self.page == target;
                        let text = RichText::new(label).font(ui::bold(14.0)).color(if selected { accent.main } else { p.text2 });
                        let btn = egui::Button::new(text)
                            .fill(if selected { accent.main.gamma_multiply(if self.dark { 0.2 } else { 0.12 }) } else { Color32::TRANSPARENT })
                            .stroke(Stroke::NONE)
                            .corner_radius(CornerRadius::same(255));
                        if ui.add(btn).clicked() {
                            self.page = target;
                        }
                    };
                    nav(ui, Page::Home, "Trang chủ", Accent::HOME);
                    for i in 0..self.tabs.len() {
                        let (title, accent) = (self.tabs[i].title(), self.tabs[i].accent());
                        nav(ui, Page::App(i), title, accent);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let label = if self.dark { "☀ Sáng" } else { "🌙 Tối" };
                        if ui.button(label).on_hover_text("Đổi giao diện sáng/tối").clicked() {
                            self.dark = !self.dark;
                        }
                    });
                });
            });
    }

    fn bottom_bar(&self, ctx: &egui::Context) {
        let p = ui::Palette::new(self.dark);
        egui::TopBottomPanel::bottom("bottom")
            .frame(egui::Frame::new().fill(p.surface).stroke(Stroke::new(1.0, p.border)).inner_margin(Margin::symmetric(18, 6)))
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Đồ án nhóm NT101. Mọi phép tính chạy cục bộ trên máy, không gửi dữ liệu đi đâu.").small().color(p.text3));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new("Mục đích học tập: không dùng để bảo vệ dữ liệu thật.").small().color(p.text3));
                    });
                });
            });
    }

    fn home(&mut self, ui: &mut egui::Ui) {
        ui::page_header(
            ui,
            "Đồ án nhóm · Phần A: Viết ứng dụng",
            "Ba ứng dụng mã hoá viết bằng Rust",
            "Mỗi thuật toán được cài đặt từ đầu, kiểm chứng bằng bộ test vector chuẩn và đối chiếu với thư viện RustCrypto, kèm phần minh hoạ từng bước.",
        );
        let cards: [(&str, &str, Accent, &[&str]); 3] = [
            ("Mã hoá PlayFair", "Mật mã thay thế theo cặp chữ trên ma trận khoá 5×5.", Accent::PLAYFAIR, &[
                "Ma trận khoá trực quan, tô sáng từng cặp chữ",
                "Bảng quy tắc cho mỗi cặp: cùng hàng, cùng cột, hình chữ nhật",
                "Gộp I/J hoặc bỏ Q, ma trận 6×6 có chữ số",
            ]),
            ("Mã hoá RSA", "Mật mã khoá công khai dựa trên bài toán phân tích thừa số.", Accent::RSA, &[
                "Sinh khoá 512 đến 4096 bit bằng Miller-Rabin",
                "Đệm OAEP-SHA256, PKCS#1 v1.5 và RSA thuần",
                "Chế độ học: Euclid mở rộng, bình phương và nhân",
            ]),
            ("Mã hoá DES và AES", "Hai chuẩn mã khối đối xứng FIPS 46-3 và FIPS 197.", Accent::SYMMETRIC, &[
                "DES, 3DES, AES-128/192/256",
                "Chế độ ECB, CBC, CTR với đệm PKCS#7",
                "Xem trạng thái qua từng vòng, mã hoá tệp",
            ]),
        ];
        let p = ui::palette(ui);
        let cols = if ui.available_width() > 900.0 { 3 } else { 1 };
        let mut open = None;
        let mut draw = |ui: &mut egui::Ui, i: usize| {
            let (title, desc, accent, bullets) = &cards[i];
            // Trừ lề trong 20 mỗi bên và viền 1 để thẻ không tràn khỏi cột.
            let inner_w = (ui.available_width() - 42.0).max(120.0);
            {
                {
                    let resp = egui::Frame::new()
                        .fill(p.surface)
                        .stroke(Stroke::new(1.0, p.border))
                        .corner_radius(CornerRadius::same(18))
                        .inner_margin(Margin::same(20))
                        .show(ui, |ui| {
                            ui.set_width(inner_w);
                            ui.set_min_height(250.0);
                            let (rect, _) = ui.allocate_exact_size(Vec2::splat(46.0), egui::Sense::hover());
                            ui.painter().rect_filled(rect, CornerRadius::same(13), accent.main);
                            ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, ["PF", "RSA", "AES"][i], ui::bold(15.0), Color32::WHITE);
                            ui.add_space(6.0);
                            ui.label(RichText::new(*title).font(ui::bold(19.0)));
                            ui.label(RichText::new(*desc).small().color(p.text3));
                            ui.add_space(4.0);
                            for b in bullets.iter() {
                                ui.label(RichText::new(format!("•  {b}")).color(p.text2));
                            }
                            ui.add_space(8.0);
                            ui.label(RichText::new("Mở ứng dụng →").font(ui::bold(14.0)).color(accent.main));
                        })
                        .response
                        .interact(egui::Sense::click());
                    if resp.hovered() {
                        ui.painter().rect_stroke(resp.rect, CornerRadius::same(18), Stroke::new(1.5, accent.main), egui::StrokeKind::Inside);
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if resp.clicked() {
                        open = Some(i);
                    }
                }
            }
        };
        if cols == 3 {
            ui.columns(3, |c| {
                for (i, col) in c.iter_mut().enumerate() {
                    draw(col, i);
                }
            });
        } else {
            for i in 0..3 {
                draw(ui, i);
                ui.add_space(12.0);
            }
        }
        if let Some(i) = open {
            self.page = Page::App(i);
        }
    }
}

impl eframe::App for CryptoLab {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ui::apply_theme(ctx, self.dark, self.accent());
        self.top_bar(ctx);
        self.bottom_bar(ctx);
        let p = ui::Palette::new(self.dark);
        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.bg)).show(ctx, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                egui::Frame::new().inner_margin(Margin::symmetric(28, 20)).show(ui, |ui| {
                    let w = ui.available_width().min(1320.0);
                    ui.set_max_width(w);
                    match self.page {
                        Page::Home => self.home(ui),
                        Page::App(i) => self.tabs[i].ui(ui),
                    }
                });
            });
        });
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        storage.set_string(STORAGE_DARK, if self.dark { "1" } else { "0" }.to_owned());
        let page = match self.page {
            Page::Home => "home".to_owned(),
            Page::App(i) => i.to_string(),
        };
        storage.set_string(STORAGE_PAGE, page);
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("NT101 Crypto Lab: PlayFair, RSA, DES và AES")
            .with_inner_size([1280.0, 860.0])
            .with_min_inner_size([760.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native("NT101 Crypto Lab", options, Box::new(|cc| Ok(Box::new(CryptoLab::new(cc)))))
}
