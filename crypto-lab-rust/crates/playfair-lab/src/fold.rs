//! Bỏ dấu tiếng Việt và các chữ Latinh có dấu, đưa về chữ hoa không dấu.
//!
//! Không dùng thư viện chuẩn hoá Unicode: bảng dưới đây liệt kê các chữ dựng sẵn
//! thường gặp (tiếng Việt và Latin mở rộng A), còn dấu kết hợp đứng riêng (dạng NFD)
//! thì bị bỏ hẳn, nên cả hai cách gõ đều cho cùng kết quả.

/// Mỗi phần tử: chữ gốc không dấu và các dạng có dấu (chữ thường) của nó.
const TABLE: &[(char, &str)] = &[
    ('a', "àáâãäåāăąǎǟǡǻȁȃȧạảấầẩẫậắằẳẵặ"),
    ('c', "çćĉċč"),
    ('d', "ďđ"),
    ('e', "èéêëēĕėęěȅȇȩẹẻẽếềểễệ"),
    ('g', "ĝğġģǧǵ"),
    ('h', "ĥħ"),
    ('i', "ìíîïĩīĭįıǐȉȋỉị"),
    ('j', "ĵǰ"),
    ('k', "ķǩ"),
    ('l', "ĺļľŀł"),
    ('n', "ñńņňǹ"),
    ('o', "òóôõöøōŏőơǒǫȍȏȯọỏốồổỗộớờởỡợ"),
    ('r', "ŕŗřȑȓ"),
    ('s', "śŝşšș"),
    ('t', "ţťŧț"),
    ('u', "ùúûüũūŭůűųưǔǖǘǚǜȕȗụủứừửữự"),
    ('w', "ŵẁẃẅ"),
    ('y', "ýÿŷỳỵỷỹ"),
    ('z', "źżž"),
];

/// Dấu kết hợp (dấu thanh, dấu mũ, dấu móc khi gõ ở dạng tổ hợp).
pub fn is_combining_mark(c: char) -> bool {
    matches!(c as u32, 0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F)
}

/// Đưa một ký tự về dạng chữ hoa không dấu và ghi vào `out`.
///
/// Dấu kết hợp đứng riêng không sinh ra gì; một vài chữ ghép sinh hai chữ (ß thành SS).
pub fn fold_char(c: char, out: &mut String) {
    if is_combining_mark(c) {
        return;
    }
    let lower = c.to_lowercase().next().unwrap_or(c);
    match lower {
        'ß' => out.push_str("SS"),
        'æ' => out.push_str("AE"),
        'œ' => out.push_str("OE"),
        _ => {
            let base = TABLE.iter().find(|(_, forms)| forms.contains(lower)).map_or(c, |(b, _)| *b);
            out.extend(base.to_uppercase());
        }
    }
}

/// Bỏ dấu và viết hoa cả chuỗi (giữ nguyên ký tự không phải chữ cái).
pub fn fold_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        fold_char(c, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bo_dau_tieng_viet_dang_dung_san() {
        assert_eq!(fold_str("Đường đi, Jắc! 123"), "DUONG DI, JAC! 123");
        assert_eq!(fold_str("Hẹn gặp nhau ở cổng trường"), "HEN GAP NHAU O CONG TRUONG");
        assert_eq!(fold_str("ỲỴỶỸ ƠƯ ơư"), "YYYY OU OU");
    }

    #[test]
    fn bo_dau_dang_to_hop_nfd() {
        // "Tiếng Việt" gõ bằng chữ gốc kèm dấu kết hợp.
        let nfd = "Tie\u{0302}\u{0301}ng Vie\u{0302}\u{0323}t";
        assert_eq!(fold_str(nfd), "TIENG VIET");
    }

    #[test]
    fn chu_ghep_va_latin_mo_rong() {
        assert_eq!(fold_str("straße"), "STRASSE");
        assert_eq!(fold_str("žluťoučký"), "ZLUTOUCKY");
    }
}
