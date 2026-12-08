//! Lõi mật mã PlayFair thuần, không phụ thuộc giao diện.
//!
//! Hỗ trợ ba bảng chữ ([`Variant`]): 5×5 gộp J vào I, 5×5 bỏ Q, 6×6 gồm A–Z và 0–9.
//! Mã hoá và giải mã trả về danh sách [`Step`] (cặp vào, quy tắc, vị trí, cặp ra)
//! để giao diện minh hoạ được từng bước.

use crate::fold;
use std::fmt;

/// Biến thể ma trận khoá.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Variant {
    /// Ma trận 5×5 chuẩn, J được gộp vào I.
    MergeIJ,
    /// Ma trận 5×5, bỏ hẳn chữ Q.
    DropQ,
    /// Ma trận 6×6 gồm 26 chữ cái và 10 chữ số.
    Six,
}

impl Variant {
    pub const ALL: [Variant; 3] = [Variant::MergeIJ, Variant::DropQ, Variant::Six];

    pub fn size(self) -> usize {
        match self {
            Variant::Six => 6,
            _ => 5,
        }
    }

    /// Bảng chữ theo thứ tự điền vào ma trận.
    pub fn alphabet(self) -> &'static str {
        match self {
            Variant::MergeIJ => "ABCDEFGHIKLMNOPQRSTUVWXYZ",
            Variant::DropQ => "ABCDEFGHIJKLMNOPRSTUVWXYZ",
            Variant::Six => "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Variant::MergeIJ => "5×5, gộp J vào I",
            Variant::DropQ => "5×5, bỏ chữ Q",
            Variant::Six => "6×6, A–Z và 0–9",
        }
    }

    fn contains(self, c: char) -> bool {
        self.alphabet().contains(c)
    }

    /// Ánh xạ một chữ hoa không dấu vào bảng chữ; `None` nếu không thuộc bảng.
    fn map(self, c: char) -> Option<char> {
        let c = if self == Variant::MergeIJ && c == 'J' { 'I' } else { c };
        self.contains(c).then_some(c)
    }
}

/// Chiều xử lý.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    Encrypt,
    Decrypt,
}

/// Quy tắc áp dụng cho một cặp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    Row,
    Column,
    Rectangle,
}

impl Rule {
    pub fn label(self) -> &'static str {
        match self {
            Rule::Row => "Cùng hàng",
            Rule::Column => "Cùng cột",
            Rule::Rectangle => "Hình chữ nhật",
        }
    }
}

/// Lý do chèn ký tự đệm vào một cặp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillKind {
    /// Hai chữ giống nhau đứng cạnh nhau.
    Double,
    /// Văn bản có số chữ lẻ.
    End,
}

/// Trường đầu vào gây lỗi, để giao diện hiện thông báo đúng chỗ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Key,
    Filler,
    Text,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayfairError {
    pub field: Field,
    pub message: String,
}

impl PlayfairError {
    fn new(field: Field, message: impl Into<String>) -> Self {
        Self { field, message: message.into() }
    }
}

impl fmt::Display for PlayfairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PlayfairError {}

/// Văn bản sau chuẩn hoá cùng các chữ/số bị bỏ vì không thuộc bảng chữ.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Normalized {
    pub text: Vec<char>,
    pub dropped: Vec<char>,
}

/// Chuẩn hoá: bỏ dấu, viết hoa, gộp J vào I nếu cần, bỏ ký tự ngoài bảng chữ.
pub fn normalize(input: &str, variant: Variant) -> Normalized {
    let mut out = Normalized::default();
    let mut buf = String::new();
    for c in input.chars() {
        buf.clear();
        fold::fold_char(c, &mut buf);
        for f in buf.chars() {
            match variant.map(f) {
                Some(m) => out.text.push(m),
                None if f.is_alphanumeric() => out.dropped.push(f),
                None => {}
            }
        }
    }
    out
}

/// Ma trận khoá.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matrix {
    pub variant: Variant,
    pub size: usize,
    /// Các ô theo thứ tự hàng.
    pub cells: Vec<char>,
    /// Chữ của khoá sau khi bỏ trùng, theo thứ tự xuất hiện.
    pub key_chars: Vec<char>,
}

impl Matrix {
    pub fn at(&self, row: usize, col: usize) -> char {
        self.cells[row * self.size + col]
    }

    pub fn position(&self, c: char) -> Option<(usize, usize)> {
        self.cells.iter().position(|&x| x == c).map(|i| (i / self.size, i % self.size))
    }

    pub fn is_key_char(&self, c: char) -> bool {
        self.key_chars.contains(&c)
    }

    pub fn rows(&self) -> impl Iterator<Item = &[char]> {
        self.cells.chunks(self.size)
    }

    /// Khoá sau chuẩn hoá và bỏ trùng.
    pub fn normalized_key(&self) -> String {
        self.key_chars.iter().collect()
    }
}

/// Dựng ma trận: chữ của khoá (đã chuẩn hoá, bỏ trùng) điền trước, phần còn lại theo thứ tự bảng chữ.
pub fn build_matrix(key: &str, variant: Variant) -> Result<Matrix, PlayfairError> {
    let norm = normalize(key, variant).text;
    if norm.is_empty() {
        let msg = if key.trim().is_empty() {
            "Hãy nhập khoá (ít nhất một chữ cái).".to_owned()
        } else {
            format!("Sau khi chuẩn hoá, khoá không còn chữ nào thuộc bảng chữ của ma trận ({}).", variant.label())
        };
        return Err(PlayfairError::new(Field::Key, msg));
    }
    let mut key_chars = Vec::new();
    for c in norm {
        if !key_chars.contains(&c) {
            key_chars.push(c);
        }
    }
    let mut cells = key_chars.clone();
    cells.extend(variant.alphabet().chars().filter(|c| !key_chars.contains(c)));
    Ok(Matrix { variant, size: variant.size(), cells, key_chars })
}

/// Kiểm tra ký tự đệm người dùng nhập; trả về chữ hoa không dấu thuộc bảng chữ.
pub fn validate_filler(raw: &str, variant: Variant) -> Result<char, PlayfairError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(PlayfairError::new(Field::Filler, "Hãy nhập một ký tự đệm (ví dụ X)."));
    }
    // Dấu kết hợp không tính là ký tự riêng, để "é" gõ dạng tổ hợp vẫn hợp lệ.
    if raw.chars().filter(|&c| !fold::is_combining_mark(c)).count() != 1 {
        return Err(PlayfairError::new(Field::Filler, "Ký tự đệm chỉ gồm đúng một ký tự."));
    }
    let folded = fold::fold_str(raw);
    let mut it = folded.chars();
    match (it.next(), it.next()) {
        (Some(c), None) if variant.contains(c) => Ok(c),
        (Some('J'), None) if variant == Variant::MergeIJ => Err(PlayfairError::new(
            Field::Filler,
            format!("Ký tự đệm \"{raw}\" không dùng được vì ma trận 5×5 đã gộp J vào I; hãy chọn chữ khác."),
        )),
        _ => Err(PlayfairError::new(
            Field::Filler,
            format!("Ký tự đệm \"{raw}\" không có trong bảng chữ của ma trận ({}).", variant.label()),
        )),
    }
}

/// Ký tự đệm dự phòng, dùng khi chính chữ bị lặp là ký tự đệm: Q, Z hoặc X (chữ đầu tiên thuộc bảng và khác ký tự đệm).
pub fn alt_filler(filler: char, variant: Variant) -> char {
    ['Q', 'Z', 'X'].into_iter().find(|&c| c != filler && variant.contains(c)).unwrap_or('Z')
}

/// Một bước biến đổi một cặp chữ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub input: [char; 2],
    pub output: [char; 2],
    pub rule: Rule,
    /// Vị trí (hàng, cột) của hai chữ vào.
    pub pos_in: [(usize, usize); 2],
    /// Vị trí (hàng, cột) của hai chữ ra.
    pub pos_out: [(usize, usize); 2],
    /// Có ký tự đệm được chèn vào cặp này không, và vì sao.
    pub fill: Option<FillKind>,
}

/// Tách văn bản đã chuẩn hoá thành cặp; trả về các cặp và lý do chèn đệm (nếu có).
pub fn split_pairs(text: &[char], filler: char, alt: char) -> Vec<([char; 2], Option<FillKind>)> {
    let pad = |a: char| if a == filler { alt } else { filler };
    let mut pairs = Vec::with_capacity(text.len() / 2 + 1);
    let mut i = 0;
    while i < text.len() {
        let a = text[i];
        match text.get(i + 1) {
            None => {
                pairs.push(([a, pad(a)], Some(FillKind::End)));
                i += 1;
            }
            Some(&b) if b == a => {
                pairs.push(([a, pad(a)], Some(FillKind::Double)));
                i += 1;
            }
            Some(&b) => {
                pairs.push(([a, b], None));
                i += 2;
            }
        }
    }
    pairs
}

/// Áp dụng quy tắc PlayFair cho một cặp (hai chữ phải khác nhau và thuộc ma trận).
pub fn transform_pair(m: &Matrix, pair: [char; 2], mode: Mode) -> Option<Step> {
    let n = m.size;
    let (ra, ca) = m.position(pair[0])?;
    let (rb, cb) = m.position(pair[1])?;
    let shift = |x: usize| match mode {
        Mode::Encrypt => (x + 1) % n,
        Mode::Decrypt => (x + n - 1) % n,
    };
    let (rule, oa, ob) = if ra == rb {
        (Rule::Row, (ra, shift(ca)), (rb, shift(cb)))
    } else if ca == cb {
        (Rule::Column, (shift(ra), ca), (shift(rb), cb))
    } else {
        (Rule::Rectangle, (ra, cb), (rb, ca))
    };
    Some(Step {
        input: pair,
        output: [m.at(oa.0, oa.1), m.at(ob.0, ob.1)],
        rule,
        pos_in: [(ra, ca), (rb, cb)],
        pos_out: [oa, ob],
        fill: None,
    })
}

/// Kết quả một lần mã hoá hoặc giải mã.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub mode: Mode,
    /// Văn bản đầu vào sau chuẩn hoá.
    pub normalized: String,
    /// Văn bản sau khi tách cặp (đã có ký tự đệm khi mã hoá).
    pub prepared: String,
    /// Kết quả liền khối, chữ hoa.
    pub raw: String,
    pub steps: Vec<Step>,
    pub filler: char,
    pub alt: char,
    /// Chữ/số bị bỏ vì không thuộc bảng chữ.
    pub dropped: Vec<char>,
}

impl Outcome {
    /// Số ký tự đệm đã chèn khi mã hoá.
    pub fn inserted(&self) -> usize {
        self.steps.iter().filter(|s| s.fill.is_some()).count()
    }
}

fn join_pairs(steps: &[Step], pick: impl Fn(&Step) -> [char; 2]) -> String {
    steps.iter().flat_map(pick).collect()
}

/// Mã hoá văn bản bằng ma trận cho trước.
pub fn encrypt(text: &str, m: &Matrix, filler: char) -> Outcome {
    let alt = alt_filler(filler, m.variant);
    let norm = normalize(text, m.variant);
    let steps: Vec<Step> = split_pairs(&norm.text, filler, alt)
        .into_iter()
        .filter_map(|(pair, fill)| transform_pair(m, pair, Mode::Encrypt).map(|s| Step { fill, ..s }))
        .collect();
    Outcome {
        mode: Mode::Encrypt,
        normalized: norm.text.iter().collect(),
        prepared: join_pairs(&steps, |s| s.input),
        raw: join_pairs(&steps, |s| s.output),
        steps,
        filler,
        alt,
        dropped: norm.dropped,
    }
}

/// Giải mã. Từ chối bản mã có chữ/số ngoài bảng chữ, số chữ lẻ hoặc cặp hai chữ giống nhau.
pub fn decrypt(text: &str, m: &Matrix, filler: char) -> Result<Outcome, PlayfairError> {
    let alt = alt_filler(filler, m.variant);
    let norm = normalize(text, m.variant);
    if !norm.dropped.is_empty() {
        let mut uniq: Vec<String> = Vec::new();
        for c in &norm.dropped {
            let s = c.to_string();
            if !uniq.contains(&s) {
                uniq.push(s);
            }
        }
        return Err(PlayfairError::new(
            Field::Text,
            format!("Bản mã chứa ký tự không có trong ma trận ({}): {}.", m.variant.label(), uniq.join(", ")),
        ));
    }
    if norm.text.len() % 2 != 0 {
        return Err(PlayfairError::new(
            Field::Text,
            format!("Bản mã phải có số chữ chẵn (hiện có {} chữ), vì PlayFair luôn mã hoá theo cặp.", norm.text.len()),
        ));
    }
    let mut steps = Vec::with_capacity(norm.text.len() / 2);
    for (i, pair) in norm.text.chunks_exact(2).enumerate() {
        if pair[0] == pair[1] {
            return Err(PlayfairError::new(
                Field::Text,
                format!(
                    "Cặp thứ {} là \"{}{}\" gồm hai chữ giống nhau; bản mã PlayFair hợp lệ không bao giờ có cặp như vậy.",
                    i + 1,
                    pair[0],
                    pair[1]
                ),
            ));
        }
        if let Some(s) = transform_pair(m, [pair[0], pair[1]], Mode::Decrypt) {
            steps.push(s);
        }
    }
    let normalized: String = norm.text.iter().collect();
    Ok(Outcome {
        mode: Mode::Decrypt,
        prepared: normalized.clone(),
        normalized,
        raw: join_pairs(&steps, |s| s.output),
        steps,
        filler,
        alt,
        dropped: Vec::new(),
    })
}

/// Gợi ý bỏ ký tự đệm khỏi bản rõ sau giải mã (chỉ là phỏng đoán).
///
/// Chỉ xét vị trí thứ hai của mỗi cặp: bỏ ký tự đệm kẹp giữa hai chữ giống nhau
/// (ký tự dự phòng nếu hai chữ đó chính là ký tự đệm) và ký tự đệm ở cuối.
/// Trả về văn bản đã bỏ đệm và các chỉ số đã bỏ.
pub fn remove_fillers(text: &str, filler: char, alt: char) -> (String, Vec<usize>) {
    let s: Vec<char> = text.chars().collect();
    let mut removed = Vec::new();
    let mut i = 1;
    while i < s.len() {
        let prev = s[i - 1];
        let expected = if prev == filler { alt } else { filler };
        if s[i] == expected && (i == s.len() - 1 || s[i + 1] == prev) {
            removed.push(i);
        }
        i += 2;
    }
    // `removed` tăng dần nên duyệt song song, tránh `contains` bậc hai với văn bản dài.
    let mut skip = removed.iter().peekable();
    let text = s
        .iter()
        .enumerate()
        .filter(|(i, _)| skip.next_if_eq(&i).is_none())
        .map(|(_, c)| *c)
        .collect();
    (text, removed)
}

/// Cách trình bày chuỗi kết quả.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grouping {
    /// Liền khối.
    Plain,
    /// Cách nhau từng cặp.
    Pairs,
    /// Khối 5 ký tự.
    Blocks5,
}

pub fn group(raw: &str, grouping: Grouping) -> String {
    let n = match grouping {
        Grouping::Plain => return raw.to_owned(),
        Grouping::Pairs => 2,
        Grouping::Blocks5 => 5,
    };
    let chars: Vec<char> = raw.chars().collect();
    chars.chunks(n).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(" ")
}

/// Tuỳ chọn cho [`run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options<'a> {
    pub variant: Variant,
    pub filler: &'a str,
    pub mode: Mode,
}

/// Kiểm tra mọi đầu vào rồi mã hoá hoặc giải mã.
pub fn run(text: &str, key: &str, o: Options<'_>) -> Result<Outcome, PlayfairError> {
    let m = build_matrix(key, o.variant)?;
    let filler = validate_filler(o.filler, o.variant)?;
    match o.mode {
        Mode::Encrypt => Ok(encrypt(text, &m, filler)),
        Mode::Decrypt => decrypt(text, &m, filler),
    }
}
