//! Kiểm thử lõi PlayFair bằng vector chuẩn, khứ hồi ngẫu nhiên và cài đặt tham chiếu độc lập.

use playfair_lab::cipher::{
    alt_filler, build_matrix, decrypt, encrypt, group, normalize, remove_fillers, run, validate_filler, Field, FillKind,
    Grouping, Mode, Options, Rule, Variant,
};

fn enc(text: &str, key: &str, variant: Variant, filler: &str) -> playfair_lab::cipher::Outcome {
    run(text, key, Options { variant, filler, mode: Mode::Encrypt }).expect("mã hoá phải thành công")
}

fn dec(text: &str, key: &str, variant: Variant, filler: &str) -> Result<playfair_lab::cipher::Outcome, playfair_lab::cipher::PlayfairError> {
    run(text, key, Options { variant, filler, mode: Mode::Decrypt })
}

fn rows(key: &str, variant: Variant) -> Vec<String> {
    build_matrix(key, variant).unwrap().rows().map(|r| r.iter().collect()).collect()
}

// Nguồn: Wikipedia, mục "Playfair cipher", ví dụ khoá "playfair example".
#[test]
fn vector_wikipedia() {
    let r = enc("Hide the gold in the tree stump", "playfair example", Variant::MergeIJ, "X");
    assert_eq!(r.raw, "BMODZBXDNABEKUDMUIXMMOUVIF");
    assert_eq!(r.prepared, "HIDETHEGOLDINTHETREXESTUMP");
    let outs: Vec<String> = r.steps.iter().map(|s| s.output.iter().collect()).collect();
    assert_eq!(outs, ["BM", "OD", "ZB", "XD", "NA", "BE", "KU", "DM", "UI", "XM", "MO", "UV", "IF"]);

    let d = dec("BMODZBXDNABEKUDMUIXMMOUVIF", "playfair example", Variant::MergeIJ, "X").unwrap();
    assert_eq!(d.raw, "HIDETHEGOLDINTHETREXESTUMP");
    assert_eq!(remove_fillers(&d.raw, d.filler, d.alt).0, "HIDETHEGOLDINTHETREESTUMP");
}

#[test]
fn ma_tran_khoa_mau() {
    assert_eq!(rows("playfair example", Variant::MergeIJ), ["PLAYF", "IREXM", "BCDGH", "KNOQS", "TUVWZ"]);
    let m = build_matrix("playfair example", Variant::MergeIJ).unwrap();
    assert_eq!(m.normalized_key(), "PLAYFIREXM");
    assert!(m.is_key_char('X') && !m.is_key_char('B'));
    assert_eq!(rows("monarchy", Variant::MergeIJ), ["MONAR", "CHYBD", "EFGIK", "LPQST", "UVWXZ"]);
    assert_eq!(build_matrix("quick", Variant::DropQ).unwrap().cells.iter().collect::<String>(), "UICKABDEFGHJLMNOPRSTVWXYZ");
    let six = build_matrix("Mật mã", Variant::Six).unwrap();
    assert_eq!(six.key_chars, ['M', 'A', 'T']);
    assert_eq!(six.cells.iter().collect::<String>(), "MATBCDEFGHIJKLNOPQRSUVWXYZ0123456789");
    for v in Variant::ALL {
        let m = build_matrix("khoa bi mat 2024", v).unwrap();
        let mut sorted = m.cells.clone();
        sorted.sort_unstable();
        let mut alpha: Vec<char> = v.alphabet().chars().collect();
        alpha.sort_unstable();
        assert_eq!(sorted, alpha, "ma trận {v:?} phải là hoán vị của bảng chữ");
        assert_eq!(m.cells.len(), m.size * m.size);
    }
}

// Wikipedia: HI hình chữ nhật, DE cùng cột, EX cùng hàng.
#[test]
fn quy_tac_va_vi_tri_tung_buoc() {
    let r = enc("Hide the gold in the tree stump", "playfair example", Variant::MergeIJ, "X");
    let s0 = &r.steps[0];
    assert_eq!((s0.input, s0.output, s0.rule), (['H', 'I'], ['B', 'M'], Rule::Rectangle));
    assert_eq!(s0.pos_in, [(2, 4), (1, 0)]);
    assert_eq!(s0.pos_out, [(2, 0), (1, 4)]);
    assert_eq!(r.steps[1].rule, Rule::Column);
    assert_eq!(r.steps[1].pos_out, [(3, 2), (2, 2)]);
    let ex = r.steps.iter().find(|s| s.input == ['E', 'X']).unwrap();
    assert_eq!((ex.rule, ex.output, ex.fill), (Rule::Row, ['X', 'M'], Some(FillKind::Double)));
}

// Nguồn: W. Stallings, "Cryptography and Network Security", mục 3.2, khoá MONARCHY.
#[test]
fn vector_stallings_balloon() {
    let r = enc("balloon", "monarchy", Variant::MergeIJ, "X");
    let ins: Vec<String> = r.steps.iter().map(|s| s.input.iter().collect()).collect();
    assert_eq!(ins, ["BA", "LX", "LO", "ON"]);
    let rules: Vec<Rule> = r.steps.iter().map(|s| s.rule).collect();
    assert_eq!(rules, [Rule::Column, Rule::Rectangle, Rule::Rectangle, Rule::Row]);
    assert_eq!(r.raw, "IBSUPMNA");
    assert_eq!(r.inserted(), 1);
}

#[test]
fn ma_tran_6x6_va_vong_quanh_mep() {
    let r = enc("AF 49 A4", "A", Variant::Six, "X");
    let got: Vec<(String, Rule, String)> =
        r.steps.iter().map(|s| (s.input.iter().collect(), s.rule, s.output.iter().collect())).collect();
    assert_eq!(
        got,
        [("AF".into(), Rule::Row, "BA".into()), ("49".into(), Rule::Row, "54".into()), ("A4".into(), Rule::Column, "GA".into())]
    );
    assert_eq!(dec(&r.raw, "A", Variant::Six, "X").unwrap().raw, "AF49A4");
}

#[test]
fn chu_trung_chu_le_va_ky_tu_dem() {
    let p = |t: &str, v: Variant, f: &str| enc(t, "k", v, f).prepared;
    assert_eq!(p("LL", Variant::MergeIJ, "X"), "LXLX");
    assert_eq!(p("ABC", Variant::MergeIJ, "X"), "ABCX");
    assert_eq!(p("XX", Variant::MergeIJ, "X"), "XQXQ");
    assert_eq!(p("AX", Variant::MergeIJ, "X"), "AX");
    assert_eq!(p("X", Variant::MergeIJ, "X"), "XQ");
    assert_eq!(p("QQ", Variant::MergeIJ, "q"), "QZQZ");
    // Biến thể bỏ Q: ký tự đệm phụ chuyển sang Z.
    assert_eq!(p("XX", Variant::DropQ, "X"), "XZXZ");
    assert_eq!(p("see", Variant::MergeIJ, "Z"), "SEEZ");
    assert_eq!(p("AAA", Variant::MergeIJ, "X"), "AXAXAX");
    assert_eq!(alt_filler('X', Variant::DropQ), 'Z');
    assert_eq!(alt_filler('Z', Variant::DropQ), 'X');
    assert_eq!(alt_filler('Q', Variant::Six), 'Z');
    let r = enc("ABC", "k", Variant::MergeIJ, "X");
    assert_eq!(r.steps.last().unwrap().fill, Some(FillKind::End));
}

#[test]
fn dau_vao_rong() {
    let r = enc("", "k", Variant::MergeIJ, "X");
    assert!(r.raw.is_empty() && r.steps.is_empty());
    let d = dec("", "k", Variant::MergeIJ, "X").unwrap();
    assert!(d.raw.is_empty() && d.steps.is_empty());
    // Chỉ có dấu câu cũng coi như rỗng.
    assert!(enc(" ,.!? ", "k", Variant::MergeIJ, "X").raw.is_empty());
}

#[test]
fn tieng_viet_co_dau() {
    assert_eq!(normalize("Đường đi, Jắc! 123", Variant::MergeIJ).text.iter().collect::<String>(), "DUONGDIIAC");
    assert_eq!(normalize("Đường đi 123", Variant::Six).text.iter().collect::<String>(), "DUONGDI123");
    let q = normalize("Quả quýt", Variant::DropQ);
    assert_eq!(q.text.iter().collect::<String>(), "UAUYT");
    assert_eq!(q.dropped, ['Q', 'Q']);
    assert_eq!(normalize("Tie\u{0302}\u{0301}ng Vie\u{0302}\u{0323}t", Variant::MergeIJ).text.iter().collect::<String>(), "TIENGVIET");

    let plain = "Hẹn gặp nhau ở cổng trường lúc 7 giờ!";
    let e = enc(plain, "Mật mã", Variant::Six, "X");
    let d = dec(&e.raw, "Mật mã", Variant::Six, "X").unwrap();
    assert_eq!(remove_fillers(&d.raw, d.filler, d.alt).0, "HENGAPNHAUOCONGTRUONGLUC7GIO");
}

#[test]
fn bo_ky_tu_dem_khi_giai() {
    for text in ["balloon", "hello", "XX", "BOX", "AAA", "meet me at noon", "tree"] {
        let e = enc(text, "monarchy", Variant::MergeIJ, "X");
        let d = dec(&e.raw, "monarchy", Variant::MergeIJ, "X").unwrap();
        let want: String = normalize(text, Variant::MergeIJ).text.iter().collect();
        assert_eq!(remove_fillers(&d.raw, 'X', d.alt).0, want, "khôi phục được \"{text}\"");
    }
    // Chỉ là phỏng đoán: X thật ở cuối cũng bị bỏ.
    assert_eq!(remove_fillers("SEAX", 'X', 'Q').0, "SEA");
    assert_eq!(remove_fillers("LXLO", 'X', 'Q').1, [1]);
    assert_eq!(remove_fillers("AXBA", 'X', 'Q').0, "AXBA");
}

#[test]
fn nhom_ket_qua() {
    let r = enc("Hide the gold", "playfair example", Variant::MergeIJ, "X");
    assert_eq!(group(&r.raw, Grouping::Pairs), "BM OD ZB XD NA GE");
    assert_eq!(group(&r.raw, Grouping::Blocks5), "BMODZ BXDNA GE");
    assert_eq!(group(&r.raw, Grouping::Plain), "BMODZBXDNAGE");
    assert_eq!(group("", Grouping::Blocks5), "");
    // Bản mã đã nhóm vẫn giải được vì khoảng trắng bị bỏ.
    assert_eq!(dec("bm-od zb.", "playfair example", Variant::MergeIJ, "X").unwrap().raw, "HIDETH");
}

#[test]
fn loi_khoa_va_ky_tu_dem() {
    let e = build_matrix("", Variant::MergeIJ).unwrap_err();
    assert!(e.field == Field::Key && e.message.contains("nhập khoá"));
    let e = build_matrix("!!! 123", Variant::MergeIJ).unwrap_err();
    assert!(e.field == Field::Key && e.message.contains("không còn chữ nào"));
    assert!(build_matrix("2024", Variant::Six).is_ok());

    for (f, v) in [("", Variant::MergeIJ), ("XY", Variant::MergeIJ), ("J", Variant::MergeIJ), ("Q", Variant::DropQ), ("5", Variant::MergeIJ), ("!", Variant::Six)] {
        assert_eq!(validate_filler(f, v).unwrap_err().field, Field::Filler, "ký tự đệm {f:?} phải bị từ chối");
    }
    assert!(validate_filler("J", Variant::MergeIJ).unwrap_err().message.contains("gộp J vào I"));
    assert_eq!(validate_filler("5", Variant::Six), Ok('5'));
    assert_eq!(validate_filler("ž", Variant::MergeIJ), Ok('Z'));
    assert_eq!(validate_filler("e\u{0301}", Variant::MergeIJ), Ok('E'));
    assert_eq!(validate_filler(" x ", Variant::MergeIJ), Ok('X'));
}

#[test]
fn loi_ban_ma() {
    let k = "playfair example";
    let e = dec("BMO", k, Variant::MergeIJ, "X").unwrap_err();
    assert!(e.field == Field::Text && e.message.contains("số chữ chẵn"));
    let e = dec("BMOO", k, Variant::MergeIJ, "X").unwrap_err();
    assert!(e.field == Field::Text && e.message.contains("hai chữ giống nhau"));
    let e = dec("BM12", k, Variant::MergeIJ, "X").unwrap_err();
    assert!(e.field == Field::Text && e.message.contains("không có trong ma trận"));
    assert_eq!(dec("BMQA", "k", Variant::DropQ, "X").unwrap_err().field, Field::Text);
}

/// Bộ sinh số giả ngẫu nhiên xác định (xorshift64*) để test lặp lại được.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn text(&mut self, alphabet: &[char], len: usize) -> String {
        (0..len).map(|_| alphabet[(self.next() % alphabet.len() as u64) as usize]).collect()
    }
}

#[test]
fn khu_hoi_ngau_nhien_ca_ba_bien_the() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for v in Variant::ALL {
        let alphabet: Vec<char> = v.alphabet().chars().collect();
        let small: Vec<char> = alphabet[..4].iter().copied().chain(['X']).collect();
        for n in 0..300 {
            let key = rng.text(&alphabet, 1 + n % 12);
            // Bảng chữ thu nhỏ để thường xuyên gặp chữ đôi và ký tự đệm.
            let text = rng.text(if n % 3 == 0 { &small } else { &alphabet }, n % 40);
            let filler = if v == Variant::DropQ || n % 2 == 1 { "X" } else { "Q" };
            let e = enc(&text, &key, v, filler);
            assert_eq!(e.raw.len() % 2, 0);
            assert!(e.steps.iter().all(|s| s.input[0] != s.input[1]), "không có cặp vào trùng chữ");
            let d = dec(&e.raw, &key, v, filler).unwrap();
            assert_eq!(d.raw, e.prepared, "giải mã ra đúng văn bản đã tách cặp");
            let (suggest, _) = remove_fillers(&d.raw, e.filler, e.alt);
            if !text.contains(e.filler) && !text.contains(e.alt) {
                assert_eq!(suggest, text);
            }
        }
    }
}

/// Cài đặt tham chiếu viết lại độc lập theo mô tả sách giáo khoa (dùng chỉ số phẳng, không dùng lõi).
fn reference(text: &str, key: &str, v: Variant, filler: char, alt: char, decrypt: bool) -> String {
    let alpha = v.alphabet();
    let n = v.size() as i64;
    let clean = |s: &str| -> Vec<char> {
        s.to_uppercase().chars().map(|c| if v == Variant::MergeIJ && c == 'J' { 'I' } else { c }).filter(|c| alpha.contains(*c)).collect()
    };
    let mut grid: Vec<char> = Vec::new();
    for c in clean(key).into_iter().chain(alpha.chars()) {
        if !grid.contains(&c) {
            grid.push(c);
        }
    }
    let at = |r: i64, c: i64| grid[(((r + n) % n) * n + ((c + n) % n)) as usize];
    let at_of = |ch: char| {
        let k = grid.iter().position(|&x| x == ch).unwrap() as i64;
        (k / n, k % n)
    };
    let t = clean(text);
    let mut pairs = Vec::new();
    let mut i = 0;
    while i < t.len() {
        let a = t[i];
        let b = if decrypt { Some(t[i + 1]) } else { t.get(i + 1).copied().filter(|&b| b != a) };
        match b {
            Some(b) => {
                pairs.push((a, b));
                i += 2;
            }
            None => {
                pairs.push((a, if a == filler { alt } else { filler }));
                i += 1;
            }
        }
    }
    let d = if decrypt { -1 } else { 1 };
    let mut out = String::new();
    for (a, b) in pairs {
        let ((ra, ca), (rb, cb)) = (at_of(a), at_of(b));
        let (x, y) = if ra == rb {
            (at(ra, ca + d), at(rb, cb + d))
        } else if ca == cb {
            (at(ra + d, ca), at(rb + d, cb))
        } else {
            (at(ra, cb), at(rb, ca))
        };
        out.push(x);
        out.push(y);
    }
    out
}

#[test]
fn doi_chieu_voi_cai_dat_tham_chieu() {
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    for v in Variant::ALL {
        let alphabet: Vec<char> = v.alphabet().chars().collect();
        let small: Vec<char> = alphabet[..5].iter().copied().chain(['X', 'Z']).collect();
        for n in 0..300 {
            let key = rng.text(&alphabet, 1 + n % 15);
            let text = rng.text(if n % 2 == 1 { &small } else { &alphabet }, n % 50);
            let m = build_matrix(&key, v).unwrap();
            let e = encrypt(&text, &m, 'X');
            assert_eq!(e.raw, reference(&text, &key, v, 'X', e.alt, false));
            let d = decrypt(&e.raw, &m, 'X').unwrap();
            assert_eq!(d.raw, reference(&e.raw, &key, v, 'X', e.alt, true));
        }
    }
}

#[test]
fn garbage_inputs_never_panic_and_long_text_is_fast() {
    for variant in [Variant::MergeIJ, Variant::DropQ, Variant::Six] {
        for text in ["", "😀", "\u{0301}\u{0302}", "ǅ ﬁ ẞ Ω 中文 ٣", "XXXXXXXXX", "QQQQ", "a\u{0000}b"] {
            for filler in ["X", "Q", "Z", "", "ab", "😀", "\u{0301}"] {
                for mode in [Mode::Encrypt, Mode::Decrypt] {
                    let _ = run(text, text, Options { variant, filler, mode });
                    let _ = run(text, "key", Options { variant, filler, mode });
                }
            }
        }
    }
    // Gợi ý bỏ đệm phải chạy tuyến tính: văn bản dài toàn cặp "AXA..." không được treo giao diện.
    let long = "AXA".repeat(100_000);
    let start = std::time::Instant::now();
    let (text, removed) = remove_fillers(&long, 'X', 'Q');
    assert!(!removed.is_empty() && text.len() < long.len());
    assert!(start.elapsed().as_secs() < 2, "remove_fillers quá chậm");
}
