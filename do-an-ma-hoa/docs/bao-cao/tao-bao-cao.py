# -*- coding: utf-8 -*-
"""Sinh báo cáo đồ án nhóm NT101 (Phần A: viết ứng dụng mã hoá) dạng .docx.

Chạy: python docs/bao-cao/tao-bao-cao.py  (từ thư mục do-an-ma-hoa)
Ảnh minh hoạ lấy từ docs/bao-cao/anh/*.png.
"""
import os
import sys
sys.stdout.reconfigure(encoding="utf-8")
from docx import Document
from docx.shared import Pt, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
IMG = os.path.join(HERE, 'anh')
OUT = os.path.join(ROOT, 'Bao-cao-Do-an-nhom-Ung-dung-ma-hoa.docx')

NAVY = RGBColor(0x1F, 0x3B, 0x73)
GREY = RGBColor(0x59, 0x59, 0x59)

doc = Document()
sec = doc.sections[0]
sec.page_width, sec.page_height = Cm(21), Cm(29.7)
sec.left_margin, sec.right_margin = Cm(3), Cm(2)
sec.top_margin, sec.bottom_margin = Cm(2), Cm(2)
TEXT_WIDTH = Cm(16)


def set_font(style, name, size=None):
    style.font.name = name
    if size:
        style.font.size = Pt(size)
    rpr = style.element.get_or_add_rPr()
    rfonts = rpr.find(qn('w:rFonts'))
    if rfonts is None:
        rfonts = OxmlElement('w:rFonts')
        rpr.append(rfonts)
    for attr in ('w:ascii', 'w:hAnsi', 'w:eastAsia', 'w:cs'):
        rfonts.set(qn(attr), name)
    # Kiểu Heading mặc định gắn phông theo theme; bỏ đi để phông chỉ định có hiệu lực.
    for attr in ('w:asciiTheme', 'w:hAnsiTheme', 'w:eastAsiaTheme', 'w:cstheme'):
        if rfonts.get(qn(attr)) is not None:
            del rfonts.attrib[qn(attr)]


normal = doc.styles['Normal']
set_font(normal, 'Times New Roman', 13)
normal.paragraph_format.line_spacing = 1.3
normal.paragraph_format.space_after = Pt(6)

for lvl, size in ((1, 16), (2, 14), (3, 13)):
    st = doc.styles['Heading %d' % lvl]
    set_font(st, 'Times New Roman', size)
    st.font.bold = True
    st.font.color.rgb = NAVY
    st.paragraph_format.space_before = Pt(18 if lvl == 1 else 12)
    st.paragraph_format.space_after = Pt(6)
    st.paragraph_format.keep_with_next = True
for name in ('List Bullet', 'List Number'):
    set_font(doc.styles[name], 'Times New Roman', 13)


# ---------- Tiện ích trình bày ----------
def shade(cell, fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear'); shd.set(qn('w:color'), 'auto'); shd.set(qn('w:fill'), fill)
    tcPr.append(shd)


def h(text, level=1):
    return doc.add_heading(text, level=level)


def para(text, bold=False, italic=False, align=None, size=None):
    p = doc.add_paragraph()
    r = p.add_run(text); r.bold = bold; r.italic = italic
    if size:
        r.font.size = Pt(size)
    if align is not None:
        p.alignment = align
    else:
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    return p


def rich(parts):
    """Đoạn văn có phần in đậm: parts là danh sách (chuỗi, đậm?)."""
    p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    for text, b in parts:
        r = p.add_run(text); r.bold = b
    return p


def bullet(text, bold_lead=None):
    p = doc.add_paragraph(style='List Bullet')
    if bold_lead:
        p.add_run(bold_lead).bold = True
    p.add_run(text)
    return p


NUM = [0, None]


def numbered(text):
    """Danh sách đánh số tự quản: đánh lại từ 1 khi không liền sau một mục đánh số."""
    last = doc.paragraphs[-1]._p if doc.paragraphs else None
    NUM[0] = NUM[0] + 1 if (NUM[1] is not None and last is NUM[1]) else 1
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.left_indent = Cm(1)
    p.paragraph_format.first_line_indent = Cm(-0.6)
    p.add_run('%d.\t' % NUM[0])
    p.add_run(text)
    p.paragraph_format.tab_stops.add_tab_stop(Cm(1))
    NUM[1] = p._p
    return p


def code(text):
    p = doc.add_paragraph()
    pPr = p._p.get_or_add_pPr()
    shd = OxmlElement('w:shd'); shd.set(qn('w:val'), 'clear'); shd.set(qn('w:color'), 'auto'); shd.set(qn('w:fill'), 'F4F5F8')
    pPr.append(shd)
    bdr = OxmlElement('w:pBdr')
    for edge in ('top', 'left', 'bottom', 'right'):
        e = OxmlElement('w:' + edge); e.set(qn('w:val'), 'single'); e.set(qn('w:sz'), '4'); e.set(qn('w:space'), '4'); e.set(qn('w:color'), 'C5CBD8')
        bdr.append(e)
    pPr.append(bdr)
    p.paragraph_format.line_spacing = 1.0
    p.paragraph_format.space_after = Pt(10)
    lines = text.strip('\n').split('\n')
    for i, line in enumerate(lines):
        r = p.add_run(line)
        r.font.name = 'Consolas'; r.font.size = Pt(9.5)
        r._element.rPr.rFonts.set(qn('w:eastAsia'), 'Consolas')
        if i < len(lines) - 1:
            r.add_break()
    return p


FIG = [0]


def figure(name, caption, width_cm=16):
    path = os.path.join(IMG, name + '.png')
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    doc.add_picture(path, width=Cm(width_cm))
    pic = doc.paragraphs[-1]
    pic.alignment = WD_ALIGN_PARAGRAPH.CENTER
    pic.paragraph_format.keep_with_next = True
    FIG[0] += 1
    p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run('Hình %d. %s' % (FIG[0], caption)); r.italic = True; r.font.size = Pt(11); r.font.color.rgb = GREY
    p.paragraph_format.space_after = Pt(12)


TAB = [0]


def table(headers, rows, widths, caption=None, size=11):
    if caption:
        TAB[0] += 1
        cp = doc.add_paragraph(); cp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = cp.add_run('Bảng %d. %s' % (TAB[0], caption)); r.italic = True; r.font.size = Pt(11); r.font.color.rgb = GREY
        cp.paragraph_format.keep_with_next = True
        cp.paragraph_format.space_after = Pt(4)
    t = doc.add_table(rows=1, cols=len(headers)); t.style = 'Table Grid'; t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, text in enumerate(headers):
        c = t.rows[0].cells[i]; c.text = ''
        run = c.paragraphs[0].add_run(text); run.bold = True; run.font.size = Pt(size); run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        shade(c, '1F3B73')
    for ri, row in enumerate(rows):
        cells = t.add_row().cells
        for i, val in enumerate(row):
            cells[i].text = ''
            para_ = cells[i].paragraphs[0]
            para_.paragraph_format.line_spacing = 1.1
            para_.paragraph_format.space_after = Pt(0)
            run = para_.add_run(str(val)); run.font.size = Pt(size)
            if ri % 2 == 1:
                shade(cells[i], 'F1F3F8')
    for i, w in enumerate(widths):
        for row in t.rows:
            row.cells[i].width = Cm(w)
    # Lặp lại hàng tiêu đề khi bảng sang trang; không tách một hàng qua hai trang;
    # giữ các hàng liền nhau để tiêu đề bảng không bị bỏ lại một mình cuối trang.
    trPr = t.rows[0]._tr.get_or_add_trPr()
    th = OxmlElement('w:tblHeader'); th.set(qn('w:val'), 'true'); trPr.append(th)
    for ri, row in enumerate(t.rows):
        cs = OxmlElement('w:cantSplit'); cs.set(qn('w:val'), 'true'); row._tr.get_or_add_trPr().append(cs)
        if ri < len(t.rows) - 1:
            for c in row.cells:
                for p in c.paragraphs:
                    p.paragraph_format.keep_with_next = True
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


def page_break():
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def field(paragraph, instr):
    r = paragraph.add_run()
    b = OxmlElement('w:fldChar'); b.set(qn('w:fldCharType'), 'begin'); r._r.append(b)
    r2 = paragraph.add_run()
    it = OxmlElement('w:instrText'); it.set(qn('xml:space'), 'preserve'); it.text = instr; r2._r.append(it)
    r3 = paragraph.add_run()
    s = OxmlElement('w:fldChar'); s.set(qn('w:fldCharType'), 'separate'); r3._r.append(s)
    paragraph.add_run('Nhấn chuột phải và chọn Update Field để cập nhật mục lục.' if 'TOC' in instr else '1')
    r5 = paragraph.add_run()
    e = OxmlElement('w:fldChar'); e.set(qn('w:fldCharType'), 'end'); r5._r.append(e)


# Số trang ở chân trang.
fp = sec.footer.paragraphs[0]; fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
field(fp, 'PAGE')
sec.different_first_page_header_footer = True

# =====================================================================
# TRANG BÌA
# =====================================================================
def center(text, size=13, bold=False, color=None, italic=False, after=0):
    p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(text); r.bold = bold; r.italic = italic; r.font.size = Pt(size)
    if color:
        r.font.color.rgb = color
    p.paragraph_format.space_after = Pt(after)
    return p

center('ĐẠI HỌC QUỐC GIA THÀNH PHỐ HỒ CHÍ MINH', 13, True)
center('TRƯỜNG ĐẠI HỌC CÔNG NGHỆ THÔNG TIN', 13, True)
center('KHOA MẠNG MÁY TÍNH VÀ TRUYỀN THÔNG', 13, True, after=6)
center('─────────────', 13)
for _ in range(4):
    doc.add_paragraph()
center('MÔN HỌC: AN TOÀN MẠNG MÁY TÍNH (NT101)', 14, True, after=18)
center('BÁO CÁO ĐỒ ÁN NHÓM', 18, True, NAVY, after=10)
center('PHẦN A: VIẾT ỨNG DỤNG CHO CÁC GIẢI THUẬT MÃ HOÁ', 15, True, after=6)
center('PlayFair, RSA, DES và AES', 15, True, NAVY, after=6)
center('(Bộ ứng dụng web NT101 Crypto Lab)', 13, italic=True)
for _ in range(5):
    doc.add_paragraph()

info = doc.add_table(rows=4, cols=2); info.alignment = WD_TABLE_ALIGNMENT.CENTER
for i, (k, v) in enumerate([
    ('Lớp', 'NT101.R11'),
    ('Giảng viên hướng dẫn', '(điền tên giảng viên)'),
    ('Nhóm thực hiện', 'Xem bảng thành viên bên dưới'),
    ('Thời gian', 'Tháng 11 năm 2026'),
]):
    c = info.rows[i].cells
    c[0].text = ''; c[0].paragraphs[0].add_run(k).bold = True
    c[1].text = v
    c[0].width, c[1].width = Cm(5.5), Cm(8)
doc.add_paragraph()
table(['STT', 'Họ và tên', 'MSSV'], [
    ['1', 'Hoàng Xuân Minh Trí', '24521829'],
    ['2', '(điền tên thành viên)', '(MSSV)'],
    ['3', '(điền tên thành viên)', '(MSSV)'],
], [1.5, 8, 4])
center('TP. Hồ Chí Minh, tháng 11 năm 2026', 13, italic=True)
page_break()

# =====================================================================
# MỤC LỤC
# =====================================================================
center('MỤC LỤC', 16, True, NAVY, after=12)
field(doc.add_paragraph(), 'TOC \\o "1-3" \\h \\z \\u')
page_break()

# =====================================================================
# CHƯƠNG 1
# =====================================================================
h('Chương 1. Giới thiệu đồ án')
h('1.1. Yêu cầu của đề bài', 2)
para('Đề bài đồ án nhóm môn An toàn mạng máy tính cho phép nhóm chọn phần A (viết ứng dụng) hoặc phần B (tạo video bài giảng). '
     'Nhóm chọn phần A, gồm ba nhiệm vụ: viết ứng dụng cho giải thuật mã hoá PlayFair, mã hoá RSA, và mã hoá với DES và AES. '
     'Báo cáo này mô tả lại cơ sở lý thuyết, cách cài đặt, giao diện, cách kiểm thử và kết quả của ba ứng dụng.')

h('1.2. Mục tiêu nhóm đặt ra', 2)
para('Ngoài việc mã hoá và giải mã được, nhóm đặt các mục tiêu chất lượng sau cho cả ba ứng dụng:')
bullet(' tự cài đặt từng thuật toán từ đầu, không gọi thư viện mật mã có sẵn, để thấy và giải thích được mọi bước biến đổi.', 'Cài đặt từ đầu:')
bullet(' kết quả phải khớp với test vector trong tài liệu chuẩn (FIPS 197, NIST SP 800-38A, RFC 8017, các ví dụ kinh điển của DES và PlayFair) và khớp với thư viện crypto của Node.js khi đối chiếu chéo.', 'Đúng chuẩn:')
bullet(' có chế độ minh hoạ từng bước: ma trận khoá PlayFair, bảng Euclid mở rộng và bảng bình phương và nhân của RSA, trạng thái qua từng vòng của DES và AES.', 'Trực quan cho việc học:')
bullet(' dùng đệm OAEP cho RSA, chế độ CBC hoặc CTR với IV ngẫu nhiên cho mã khối, dẫn xuất khoá từ mật khẩu bằng PBKDF2, và cảnh báo rõ khi người dùng chọn cấu hình yếu (RSA thuần, khoá 512 bit, chế độ ECB, khoá yếu của DES).', 'Thực hành an toàn:')
bullet(' giao diện tiếng Việt, có giao diện sáng và tối, dùng được trên điện thoại, thao tác được bằng bàn phím, báo lỗi ngay tại ô nhập.', 'Dễ dùng:')

h('1.3. Công nghệ sử dụng', 2)
para('Ba ứng dụng là trang web tĩnh viết bằng HTML, CSS và JavaScript thuần, không dùng framework hay thư viện ngoài. '
     'Lựa chọn này có ba lý do. Thứ nhất, ứng dụng mở được ngay bằng trình duyệt, không cần cài đặt, kể cả khi không có mạng. '
     'Thứ hai, toàn bộ phép tính chạy cục bộ trên máy người dùng, không gửi khoá hay dữ liệu đi đâu. '
     'Thứ ba, JavaScript có kiểu BigInt cho số nguyên lớn tuỳ ý, đủ để cài đặt RSA đến 4096 bit mà không cần thư viện số lớn.')
para('Phần lõi thuật toán của mỗi ứng dụng là một tệp JavaScript độc lập, không đụng tới giao diện, nên chạy được cả trong trình duyệt lẫn trong Node.js. '
     'Nhờ vậy, cùng một mã nguồn được kiểm thử tự động bằng trình chạy test có sẵn của Node.js (node:test) và được đối chiếu với module crypto của Node.js.')

h('1.4. Cấu trúc mã nguồn', 2)
table(['Thư mục / tệp', 'Vai trò'], [
    ['index.html', 'Trang chủ, giới thiệu và dẫn tới ba ứng dụng.'],
    ['assets/css/theme.css', 'Hệ thiết kế dùng chung: màu, chữ, thẻ, nút, bảng, ô ma trận, giao diện tối.'],
    ['assets/js/bytes.js', 'Chuyển đổi byte: UTF-8, hex, Base64, BigInt, sinh byte ngẫu nhiên an toàn.'],
    ['assets/js/sha256.js', 'SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256 (dùng cho OAEP và dẫn xuất khoá).'],
    ['assets/js/ui.js', 'Khung trang, đổi giao diện sáng/tối, thông báo, sao chép, tab.'],
    ['playfair/playfair.js', 'Lõi PlayFair: chuẩn hoá, ma trận khoá, tách cặp, mã hoá, giải mã.'],
    ['rsa/rsa.js', 'Lõi RSA: số học modulo, Miller-Rabin, sinh khoá, OAEP, PKCS#1 v1.5, PEM/DER.'],
    ['des-aes/des.js, aes.js', 'Lõi DES, 3DES và AES-128/192/256 kèm hàm ghi vết từng vòng.'],
    ['des-aes/modes.js', 'Chế độ ECB, CBC, CTR, đệm PKCS#7, định dạng gói, PBKDF2.'],
    ['*/index.html, */app.js', 'Giao diện và xử lý sự kiện của từng ứng dụng.'],
    ['tests/*.test.js', '68 test tự động (PlayFair 16, RSA 19, DES 12, AES 9, chế độ hoạt động 12).'],
], [5, 11], 'Cấu trúc thư mục dự án do-an-ma-hoa')

h('1.5. Cách chạy ứng dụng và kiểm thử', 2)
numbered('Mở tệp do-an-ma-hoa/index.html bằng trình duyệt (Chrome, Edge hoặc Firefox), rồi chọn ứng dụng ở thanh điều hướng.')
numbered('Hoặc chạy máy chủ tĩnh trong thư mục do-an-ma-hoa bằng lệnh "python -m http.server 5173" rồi mở http://localhost:5173.')
numbered('Để chạy bộ kiểm thử, cài Node.js 18 trở lên và chạy "npm test" (tương đương "node --test") trong thư mục do-an-ma-hoa.')
figure('01-trang-chu', 'Trang chủ NT101 Crypto Lab với ba ứng dụng')

# =====================================================================
# CHƯƠNG 2: PLAYFAIR
# =====================================================================
h('Chương 2. Ứng dụng mã hoá PlayFair')
h('2.1. Cơ sở lý thuyết', 2)
para('PlayFair là mật mã thay thế theo bộ đôi (digraph) do Charles Wheatstone phát minh năm 1854. Thay vì thay từng chữ, PlayFair thay từng cặp chữ dựa trên một ma trận khoá 5×5, nhờ đó phân bố tần suất của bản mã phẳng hơn mật mã thay thế đơn.')
rich([('Dựng ma trận khoá. ', True), ('Viết các chữ của khoá theo thứ tự, bỏ chữ trùng, rồi điền các chữ còn lại của bảng chữ cái. Bảng 26 chữ cần bớt một chữ để vừa 25 ô, cách thông dụng là gộp J vào I. Ứng dụng hỗ trợ thêm biến thể bỏ Q và biến thể 6×6 gồm A–Z và 0–9 để mã hoá được chữ số.', False)])
rich([('Chuẩn bị bản rõ. ', True), ('Bỏ dấu tiếng Việt (Đ thành D), viết hoa, bỏ ký tự ngoài bảng chữ, rồi tách thành từng cặp. Nếu hai chữ trong một cặp giống nhau thì chèn ký tự đệm (mặc định X) vào giữa; nếu bản rõ có số chữ lẻ thì thêm ký tự đệm ở cuối. Khi chính chữ đó là X, ứng dụng dùng ký tự đệm dự phòng Q.', False)])
rich([('Ba quy tắc mã hoá mỗi cặp. ', True), ('', False)])
bullet(' mỗi chữ thay bằng chữ bên phải nó (quay vòng về đầu hàng). Khi giải mã thì lấy chữ bên trái.', 'Cùng hàng:')
bullet(' mỗi chữ thay bằng chữ bên dưới nó (quay vòng về đầu cột). Khi giải mã thì lấy chữ bên trên.', 'Cùng cột:')
bullet(' hai chữ là hai góc đối của một hình chữ nhật; mỗi chữ thay bằng chữ cùng hàng với nó ở góc còn lại (đổi cột). Quy tắc này giống nhau khi mã hoá và giải mã.', 'Hình chữ nhật:')

h('2.2. Ví dụ minh hoạ', 2)
para('Với khoá "playfair example" và bản rõ "Hide the gold in the tree stump" (ví dụ trên Wikipedia), ma trận khoá theo biến thể gộp J vào I là:')
table(['', 'Cột 1', 'Cột 2', 'Cột 3', 'Cột 4', 'Cột 5'], [
    ['Hàng 1', 'P', 'L', 'A', 'Y', 'F'],
    ['Hàng 2', 'I', 'R', 'E', 'X', 'M'],
    ['Hàng 3', 'B', 'C', 'D', 'G', 'H'],
    ['Hàng 4', 'K', 'N', 'O', 'Q', 'S'],
    ['Hàng 5', 'T', 'U', 'V', 'W', 'Z'],
], [2.4, 2.1, 2.1, 2.1, 2.1, 2.1], 'Ma trận khoá của khoá "playfair example"')
para('Bản rõ sau chuẩn hoá là HIDETHEGOLDINTHETREESTUMP. Cặp "EE" trong TREE bị tách bằng ký tự đệm X, nên các cặp là HI DE TH EG OL DI NT HE TR EX ES TU MP. Bảng sau là kết quả từng cặp do ứng dụng tính:')
pairs = [["HI", "rect", "BM"], ["DE", "col", "OD"], ["TH", "rect", "ZB"], ["EG", "rect", "XD"], ["OL", "rect", "NA"], ["DI", "rect", "BE"], ["NT", "rect", "KU"], ["HE", "rect", "DM"], ["TR", "rect", "UI"], ["EX", "row", "XM"], ["ES", "rect", "MO"], ["TU", "row", "UV"], ["MP", "rect", "IF"]]
rule_vi = {'rect': 'Hình chữ nhật', 'col': 'Cùng cột', 'row': 'Cùng hàng'}
table(['#', 'Cặp vào', 'Quy tắc', 'Cặp ra'], [[str(i + 1), a, rule_vi[r], b] for i, (a, r, b) in enumerate(pairs)], [1.5, 3.5, 6, 3.5], 'Mã hoá từng cặp của ví dụ Wikipedia')
para('Ghép lại được bản mã BMODZBXDNABEKUDMUIXMMOUVIF, đúng với kết quả công bố trên Wikipedia. Ví dụ: cặp DE có D ở hàng 3 cột 3 và E ở hàng 2 cột 3, cùng cột nên mỗi chữ dịch xuống một ô, D thành O và E thành D.')

h('2.3. Cài đặt', 2)
para('Lõi playfair.js gồm các hàm normalize (chuẩn hoá văn bản), buildMatrix (dựng ma trận và bảng vị trí), splitPairs (tách cặp, chèn ký tự đệm), encrypt, decrypt và removeFillers (gợi ý bỏ ký tự đệm sau khi giải mã). Mọi biến đổi một cặp đi qua một hàm duy nhất; tham số dir bằng +1 khi mã hoá và −1 khi giải mã:')
code('''function transformPair(a, b, matrix, pos, dir) {
  const n = matrix.size;
  const [ra, ca] = pos[a];
  const [rb, cb] = pos[b];
  let rule, oa, ob;
  if (ra === rb) {            // cùng hàng: dịch ngang
    rule = 'row';
    oa = [ra, (ca + dir + n) % n];
    ob = [rb, (cb + dir + n) % n];
  } else if (ca === cb) {     // cùng cột: dịch dọc
    rule = 'col';
    oa = [(ra + dir + n) % n, ca];
    ob = [(rb + dir + n) % n, cb];
  } else {                    // hình chữ nhật: đổi cột
    rule = 'rect';
    oa = [ra, cb];
    ob = [rb, ca];
  }
  return { out: matrix.rows[oa[0]][oa[1]] + matrix.rows[ob[0]][ob[1]],
           rule, positions: [[ra, ca], [rb, cb]], outPositions: [oa, ob] };
}''')
para('Hàm trả về cả quy tắc đã áp dụng và vị trí các ô, để giao diện tô sáng cặp vào và cặp ra trên ma trận. Khi giải mã, ứng dụng từ chối bản mã có độ dài lẻ, có cặp hai chữ giống nhau hoặc có chữ không nằm trong ma trận, vì những bản mã như vậy không thể do PlayFair sinh ra.')

h('2.4. Giao diện và cách sử dụng', 2)
numbered('Chọn chế độ Mã hoá hoặc Giải mã, nhập khoá, chọn biến thể ma trận và ký tự đệm.')
numbered('Gõ văn bản vào ô bên trái; kết quả và ma trận khoá cập nhật ngay khi gõ. Chữ có trong khoá được tô nền trên ma trận.')
numbered('Chọn cách trình bày kết quả: liền khối, từng cặp, khối 5 ký tự, hoặc giữ nguyên khoảng trắng và chữ hoa thường của đầu vào.')
numbered('Bấm vào một dòng trong bảng "Từng cặp chữ" để xem cặp vào (viền tím) và cặp ra (viền hồng) trên ma trận, hoặc bấm "Phát từng bước" để ứng dụng tự chạy qua các cặp.')
numbered('Khi giải mã, ứng dụng hiện thêm "bản rõ gợi ý" đã bỏ các ký tự X chèn giữa hai chữ giống nhau và X ở cuối, kèm cảnh báo rằng đây chỉ là phỏng đoán.')
figure('02-playfair-ma-tran', 'Mã hoá ví dụ Wikipedia; cặp HI đang được chọn: I, H là cặp vào, B, M là cặp ra')
figure('03-playfair-tung-cap', 'Bảng từng cặp chữ với quy tắc áp dụng và trình phát từng bước')
figure('04-playfair-giai-ma', 'Giải mã bản mã của Wikipedia và bản rõ gợi ý sau khi bỏ ký tự đệm', 11)

h('2.5. Nhận xét về độ an toàn', 2)
para('PlayFair chỉ có giá trị lịch sử và giáo dục. Bản mã vẫn giữ nhiều cấu trúc của bản rõ: một cặp chữ luôn mã hoá thành cùng một cặp, cặp đảo ngược (AB và BA) cho kết quả đảo ngược, và không có cặp nào gồm hai chữ giống nhau. Với vài trăm ký tự bản mã, kẻ tấn công có thể phân tích tần suất các bộ đôi để khôi phục khoá. Vì vậy ứng dụng ghi rõ chỉ dùng cho mục đích học tập.')

# =====================================================================
# CHƯƠNG 3: RSA
# =====================================================================
h('Chương 3. Ứng dụng mã hoá RSA')
h('3.1. Cơ sở lý thuyết', 2)
para('RSA (Rivest, Shamir, Adleman, 1977) là hệ mật khoá công khai. Độ an toàn của RSA dựa trên việc phân tích một số nguyên lớn n = p·q thành thừa số nguyên tố là bài toán khó khi p và q đủ lớn.')
rich([('Sinh khoá. ', True), ('', False)])
numbered('Chọn ngẫu nhiên hai số nguyên tố lớn p ≠ q có cùng độ dài (mỗi số bằng nửa số bit của n).')
numbered('Tính n = p·q, φ(n) = (p − 1)(q − 1) và λ(n) = lcm(p − 1, q − 1).')
numbered('Chọn số mũ công khai e với gcd(e, λ(n)) = 1; giá trị chuẩn là e = 65537.')
numbered('Tính số mũ bí mật d = e⁻¹ mod λ(n) bằng thuật toán Euclid mở rộng. Khoá công khai là (n, e), khoá bí mật là (n, d).')
rich([('Mã hoá và giải mã. ', True), ('Với thông điệp là số nguyên 0 ≤ m < n: c = mᵉ mod n và m = cᵈ mod n. Giáo trình thường tính d theo φ(n); chuẩn PKCS #1 hiện nay dùng λ(n) cho d nhỏ hơn. Cả hai giá trị đều giải mã đúng, và ứng dụng hiển thị cả hai.', False)])
rich([('Giải mã nhanh bằng định lý số dư Trung Hoa (CRT). ', True), ('Tính m₁ = c^dP mod p và m₂ = c^dQ mod q với dP = d mod (p − 1), dQ = d mod (q − 1), rồi ghép m = m₂ + q·(qInv·(m₁ − m₂) mod p). Cách này nhanh hơn khoảng bốn lần so với tính cᵈ mod n trực tiếp.', False)])
rich([('Kiểm tra nguyên tố Miller-Rabin. ', True), ('Viết n − 1 = 2ˢ·r với r lẻ. Với cơ sở a ngẫu nhiên, n vượt qua một vòng nếu aʳ ≡ 1 hoặc a^(2ʲ·r) ≡ −1 (mod n) với một j < s nào đó. Mỗi vòng để lọt hợp số với xác suất không quá 1/4, nên 40 vòng cho xác suất sai không quá 2⁻⁸⁰. Trước Miller-Rabin, ứng dụng loại nhanh các ứng viên chia hết cho số nguyên tố nhỏ hơn 2000.', False)])

h('3.2. Đệm thông điệp', 2)
para('Mã hoá trực tiếp c = mᵉ mod n (RSA thuần, "textbook RSA") không an toàn: cùng một thông điệp luôn cho cùng bản mã, thông điệp nhỏ có thể bị khôi phục bằng căn bậc e, và bản mã có thể bị biến đổi có chủ đích nhờ tính chất nhân. Vì vậy ứng dụng hỗ trợ ba kiểu:')
table(['Kiểu đệm', 'Chuẩn', 'Dung lượng mỗi khối (k = số byte của n)', 'Đánh giá'], [
    ['OAEP với SHA-256 và MGF1', 'RFC 8017 mục 7.1 (PKCS #1 v2.2)', 'k − 66 byte (190 byte với khoá 2048 bit)', 'Khuyến nghị; ngẫu nhiên hoá, chống tấn công bản mã chọn'],
    ['PKCS#1 v1.5', 'RFC 8017 mục 7.2', 'k − 11 byte', 'Chỉ để tương thích; dễ bị tấn công Bleichenbacher'],
    ['RSA thuần', 'Giáo trình', 'nhỏ hơn k byte', 'Không an toàn; chỉ để học'],
], [3.6, 3.6, 4.4, 4.4], 'Ba kiểu đệm RSA trong ứng dụng')
para('OAEP đặt thông điệp vào khối DB = lHash ‖ PS ‖ 0x01 ‖ M, sinh một seed ngẫu nhiên 32 byte, rồi che DB và seed lẫn nhau bằng hàm sinh mặt nạ MGF1. Cài đặt trong rsa.js:')
code('''function oaepEncode(message, k, opts) {
  const mLen = message.length;
  if (mLen > k - 2 * HLEN - 2) throw new Error(`Thông điệp quá dài ...`);
  const lHash = SHA256.digest(labelBytes(opts.label));
  const db = new Uint8Array(k - HLEN - 1);
  db.set(lHash, 0);
  db[k - mLen - HLEN - 2] = 0x01;      // PS là các byte 0 nằm giữa lHash và 0x01
  db.set(message, k - mLen - HLEN - 1);
  const seed = Bytes.randomBytes(HLEN);
  const maskedDB = Bytes.xor(db, mgf1(seed, db.length));
  const maskedSeed = Bytes.xor(seed, mgf1(maskedDB, HLEN));
  return Bytes.concat(new Uint8Array([0]), maskedSeed, maskedDB);
}''')
para('Khi giải mã, mọi lỗi định dạng của OAEP đều trả về cùng một thông báo "Giải mã thất bại", và các phép kiểm tra được gom lại rồi mới quyết định. Cách làm này tránh để lộ thông tin cho tấn công kiểu Manger. Thông điệp dài hơn dung lượng một khối được chia thành nhiều khối, mã hoá từng khối rồi nối các bản mã lại.')

h('3.3. Cài đặt', 2)
bullet(' dùng kiểu BigInt; modPow cài theo phương pháp bình phương và nhân, có chế độ ghi lại từng bước cho số nhỏ; egcd ghi lại bảng các bước của thuật toán Euclid mở rộng.', 'Số học:')
bullet(' sinh ứng viên ngẫu nhiên bằng crypto.getRandomValues, đặt hai bit cao để n đủ số bit và bit thấp để số lẻ. Hàm chạy bất đồng bộ, cứ khoảng 15 ms lại nhường luồng cho trình duyệt nên giao diện không bị đơ; có thanh tiến độ và nút Huỷ (AbortSignal). Ứng dụng kiểm tra p ≠ q, |p − q| đủ lớn và gcd(e, λ(n)) = 1.', 'Sinh khoá:')
bullet(' tự viết bộ mã hoá và giải mã DER (ASN.1) tối giản để xuất và nhập khoá ở định dạng PEM: PKCS#1 ("RSA PUBLIC KEY", "RSA PRIVATE KEY"), SPKI ("PUBLIC KEY") và PKCS#8 ("PRIVATE KEY"). Nhờ đó khoá tạo trong ứng dụng dùng được với OpenSSL và Node.js, và ngược lại. Khi nhập, ứng dụng kiểm tra n = p·q và e·d ≡ 1 (mod λ(n)).', 'Định dạng khoá:')
para('Thời gian sinh khoá đo trên máy thử nghiệm: khoá 2048 bit mất khoảng 0,2 đến 0,3 giây; khoá 4096 bit mất vài giây đến vài chục giây tuỳ may rủi khi tìm số nguyên tố.')

h('3.4. Giao diện và cách sử dụng', 2)
rich([('Tab Sinh khoá. ', True), ('Chọn độ dài modulo (512, 1024, 2048, 3072, 4096 bit) và e, bấm "Sinh khoá". Ứng dụng hiển thị số bit, thời gian, số ứng viên đã thử, các thành phần n, e, d, p, q và khoá PEM có nút sao chép và tải về. Ô "Nhập khoá PEM" cho phép dán khoá có sẵn.', False)])
figure('05-rsa-sinh-khoa', 'Sinh khoá RSA 2048 bit trong trình duyệt')
figure('06-rsa-pem', 'Khoá công khai (SPKI) và khoá bí mật (PKCS#8) ở định dạng PEM', 11)
rich([('Tab Mã hoá / Giải mã. ', True), ('Chọn kiểu đệm và định dạng bản mã (Base64 hoặc hex), nhập thông điệp UTF-8 rồi bấm "Mã hoá". Ứng dụng cho biết dung lượng tối đa mỗi khối, số khối và thời gian. Nút "Hoán đổi" đưa bản mã sang ô đầu vào và chuyển sang chế độ giải mã.', False)])
figure('07-rsa-ma-hoa', 'Mã hoá thông điệp tiếng Việt bằng RSA-OAEP-SHA256')
rich([('Tab Chế độ học. ', True), ('Nhập p, q, e nhỏ (hoặc chọn ví dụ có sẵn) để xem từng bước dựng khoá; sau đó nhập m để xem bảng bình phương và nhân khi mã hoá và giải mã. Với ví dụ kinh điển p = 61, q = 53, e = 17: n = 3233, φ(n) = 3120, λ(n) = 780, d = 413 theo λ(n) (2753 theo φ(n)); m = 65 (chữ "A") cho c = 65¹⁷ mod 3233 = 2790, và 2790⁴¹³ mod 3233 = 65.', False)])
figure('08-rsa-che-do-hoc', 'Chế độ học: các bước dựng khoá và bảng Euclid mở rộng')
figure('09-rsa-binh-phuong-nhan', 'Chế độ học: bảng bình phương và nhân khi mã hoá, giải mã và kiểm chứng bằng CRT', 12)

h('3.5. Nhận xét về độ an toàn', 2)
para('Khoá 512 bit đã bị phân tích thừa số công khai từ năm 1999, nên ứng dụng cảnh báo khi người dùng chọn độ dài này; 2048 bit là mức tối thiểu khuyến nghị hiện nay (NIST SP 800-57). Ngoài ra, cài đặt bằng JavaScript không chạy trong thời gian hằng số, nên có thể bị tấn công kênh kề về thời gian. Đây là hạn chế chấp nhận được với một ứng dụng học tập.')

# =====================================================================
# CHƯƠNG 4: DES VÀ AES
# =====================================================================
h('Chương 4. Ứng dụng mã hoá với DES và AES')
h('4.1. DES và 3DES', 2)
para('DES (Data Encryption Standard, FIPS 46, 1977) là mã khối 64 bit với khoá 64 bit, trong đó 8 bit là bit chẵn lẻ nên độ dài khoá thực là 56 bit. DES dùng cấu trúc Feistel 16 vòng:')
numbered('Hoán vị đầu IP, rồi chia khối thành hai nửa L₀ và R₀, mỗi nửa 32 bit.')
numbered('Mỗi vòng i: Lᵢ = Rᵢ₋₁ và Rᵢ = Lᵢ₋₁ ⊕ f(Rᵢ₋₁, Kᵢ). Hàm f mở rộng 32 bit thành 48 bit (bảng E), XOR với khoá con 48 bit, cho qua 8 hộp S (mỗi hộp biến 6 bit thành 4 bit) rồi hoán vị P.')
numbered('Sau vòng 16, đổi chỗ hai nửa và áp dụng hoán vị cuối FP = IP⁻¹.')
para('16 khoá con được sinh từ khoá bằng PC-1, các phép dịch vòng trái 1 hoặc 2 bit theo lịch, và PC-2. Giải mã dùng đúng thuật toán đó với khoá con theo thứ tự ngược. 3DES (NIST SP 800-67) mã hoá theo dạng EDE: C = E_K3(D_K2(E_K1(P))), với khoá 16 byte (K3 = K1) hoặc 24 byte. Ứng dụng cũng phát hiện 4 khoá yếu và 12 khoá nửa yếu của DES để cảnh báo.')
para('Trong des.js, hàm f được tối ưu bằng cách gộp hộp S và hoán vị P thành 8 bảng tra SP:')
code('''function feistel(R, k) {
  const e = expand(R);              // E: 32 bit thành 8 nhóm 6 bit
  let out = 0;
  for (let j = 0; j < 8; j++) out |= SP[j][e[j] ^ k[j]];   // S-box rồi P
  return out >>> 0;
}''')

h('4.2. AES', 2)
para('AES (Advanced Encryption Standard, FIPS 197, 2001) là mã khối 128 bit với khoá 128, 192 hoặc 256 bit, tương ứng 10, 12 hoặc 14 vòng. AES dùng mạng thay thế và hoán vị (SPN) trên trạng thái 4×4 byte. Mỗi vòng gồm bốn phép biến đổi:')
bullet(' thay mỗi byte qua hộp S, xây dựng từ phép nghịch đảo trong trường GF(2⁸) và một phép biến đổi affine. Ứng dụng tự sinh hộp S theo định nghĩa này và test khẳng định nó khớp bảng trong FIPS 197.', 'SubBytes:')
bullet(' dịch vòng trái hàng r đi r byte.', 'ShiftRows:')
bullet(' nhân mỗi cột với ma trận cố định trong GF(2⁸); vòng cuối bỏ qua bước này.', 'MixColumns:')
bullet(' XOR trạng thái với khoá vòng sinh bởi KeyExpansion.', 'AddRoundKey:')
code('''function encryptState(s, ks) {
  const { w, Nr } = ks;
  addRoundKey(s, w, 0);
  for (let r = 1; r < Nr; r++) {
    subBytes(s); shiftRows(s); mixColumns(s); addRoundKey(s, w, r);
  }
  subBytes(s); shiftRows(s); addRoundKey(s, w, Nr);   // vòng cuối không có MixColumns
}''')

h('4.3. Chế độ hoạt động, đệm và định dạng gói', 2)
para('Mã khối chỉ mã hoá được một khối cố định, nên để mã hoá dữ liệu dài cần chế độ hoạt động (NIST SP 800-38A):')
table(['Chế độ', 'Cách hoạt động', 'Đặc điểm'], [
    ['ECB', 'Mỗi khối mã hoá độc lập', 'Khối giống nhau cho bản mã giống nhau nên lộ mẫu dữ liệu; ứng dụng hiện cảnh báo'],
    ['CBC', 'Cᵢ = E(Pᵢ ⊕ Cᵢ₋₁), C₀ = IV ngẫu nhiên', 'Cần đệm PKCS#7; IV mới cho mỗi lần mã hoá'],
    ['CTR', 'Cᵢ = Pᵢ ⊕ E(nonce + i)', 'Biến mã khối thành mã dòng, không cần đệm, xử lý song song được'],
], [2.2, 6, 7.8], 'Ba chế độ hoạt động được hỗ trợ')
para('Đệm PKCS#7 thêm N byte có giá trị N (1 ≤ N ≤ kích thước khối). Khi bỏ đệm, ứng dụng kiểm tra toàn bộ N byte và báo một thông điệp lỗi chung nếu sai, tránh tạo kênh rò rỉ kiểu padding oracle.')
para('Khoá có thể nhập trực tiếp ở dạng hex (có nút sinh ngẫu nhiên) hoặc dẫn xuất từ mật khẩu bằng PBKDF2-HMAC-SHA256 với muối ngẫu nhiên 16 byte và mặc định 100.000 vòng lặp. Định dạng gói đầu ra như sau:')
bullet(' IV ‖ bản mã (chế độ ECB không có IV).', 'Khoá hex:')
bullet(' "PBK" ‖ phiên bản 0x01 ‖ số vòng lặp (4 byte) ‖ muối (16 byte) ‖ IV ‖ bản mã. Số vòng lặp và muối nằm trong gói nên khi giải mã chỉ cần nhập mật khẩu.', 'Mật khẩu:')

h('4.4. Giao diện và cách sử dụng', 2)
para('Thanh thiết lập bên trái dùng chung cho các tab: chọn thuật toán (DES, 3DES, AES-128, AES-192, AES-256), chế độ (ECB, CBC, CTR) và nguồn khoá. Ứng dụng có bốn tab:')
bullet(' nhập văn bản, hex hoặc Base64; bấm Mã hoá hoặc Giải mã; xem thời gian, kích thước và cấu trúc gói.', 'Văn bản:')
bullet(' kéo thả hoặc chọn tệp (tối đa 32 MB); mã hoá tải về tệp .enc, giải mã tải về tệp gốc; có thanh tiến độ.', 'Tệp:')
bullet(' mã hoá một khối và xem mọi giá trị trung gian. Với DES là bảng 16 vòng gồm khoá con Kᵢ, f(Rᵢ₋₁, Kᵢ), Lᵢ, Rᵢ; với AES là các lưới trạng thái 4×4 sau từng bước, đặt tên theo FIPS 197 Phụ lục C, ô thay đổi được tô sáng. Nút "Nạp ví dụ FIPS" điền vector chuẩn và hiện dấu kiểm khi kết quả khớp.', 'Minh hoạ từng vòng:')
bullet(' bảng so sánh hai chuẩn và thí nghiệm hiệu ứng thác lũ: đảo 1 bit bản rõ rồi đếm số bit bản mã thay đổi sau từng vòng.', 'So sánh DES và AES:')
figure('10-des-aes-van-ban', 'Mã hoá văn bản tiếng Việt bằng AES-128-CBC và cấu trúc gói IV ‖ bản mã', 11)
figure('11-aes-tung-vong', 'Minh hoạ vòng 1 của AES-128 với ví dụ FIPS 197 Phụ lục B, khớp bản mã 3925841d02dc09fbdc118597196a0b32', 15)
figure('12-des-tung-vong', 'Minh hoạ 16 vòng DES với khoá 133457799BBCDFF1, bản rõ 0123456789ABCDEF ra 85E813540F0AB405')
figure('13-tep', 'Tab mã hoá tệp', 11)
figure('14-thac-lu', 'So sánh DES và AES và thí nghiệm hiệu ứng thác lũ', 12.5)

h('4.5. So sánh DES và AES', 2)
table(['Tiêu chí', 'DES', 'AES'], [
    ['Chuẩn', 'FIPS 46 (1977); FIPS 46-3 bị rút lại năm 2005', 'FIPS 197 (2001)'],
    ['Kích thước khối', '64 bit', '128 bit'],
    ['Độ dài khoá', '56 bit hiệu dụng; 3DES 112 hoặc 168 bit', '128, 192 hoặc 256 bit'],
    ['Số vòng', '16 (3DES: 48)', '10, 12 hoặc 14'],
    ['Cấu trúc', 'Mạng Feistel: mỗi vòng chỉ biến đổi một nửa khối', 'SPN: mỗi vòng biến đổi cả khối'],
    ['Tình trạng', 'Không an toàn: bị vét cạn trong 56 giờ năm 1998 (EFF DES Cracker); 3DES bị NIST ngừng cho phép mã hoá sau năm 2023', 'An toàn, là chuẩn hiện hành'],
], [3.2, 6.6, 6.2], 'So sánh DES và AES')
para('Thí nghiệm thác lũ trong ứng dụng cho thấy với cả hai thuật toán, chỉ sau vài vòng khoảng một nửa số bit bản mã đã đổi khi đảo 1 bit bản rõ (với AES-128 thường khoảng 64 trên 128 bit). Đây là tính chất khuếch tán mà một mã khối tốt cần có.')

# =====================================================================
# CHƯƠNG 5: KIỂM THỬ
# =====================================================================
h('Chương 5. Kiểm thử và đánh giá')
h('5.1. Phương pháp', 2)
para('Nhóm kiểm thử theo bốn lớp, từ chặt nhất đến rộng nhất:')
numbered('Test vector chuẩn: so kết quả với các ví dụ trong tài liệu gốc, kể cả giá trị trung gian (khoá con DES, trạng thái từng bước của AES).')
numbered('Đối chiếu chéo với module crypto của Node.js (OpenSSL): mã hoá bằng một bên và giải mã bằng bên kia, với dữ liệu ngẫu nhiên và nhiều độ dài 0, 1, 15, 16, 17, 1000 byte.')
numbered('Kiểm thử khứ hồi ngẫu nhiên: mã hoá rồi giải mã hàng trăm thông điệp ngẫu nhiên phải khôi phục đúng.')
numbered('Kiểm thử đầu vào lỗi: khoá sai độ dài, hex hoặc Base64 sai, đệm sai, bản mã bị sửa, PEM hỏng; mọi trường hợp phải báo lỗi tiếng Việt rõ ràng, không làm hỏng trang.')
para('Sau khi viết xong, mỗi ứng dụng được một người rà soát độc lập đọc lại toàn bộ mã đối chiếu với đặc tả, viết thêm kịch bản kiểm tra (ví dụ so PlayFair với một cài đặt tham chiếu viết riêng trên 15.000 trường hợp, so Miller-Rabin với crypto.checkPrimeSync trên 3.000 số) và sửa các lỗi phát hiện được.')

h('5.2. Kết quả', 2)
table(['Tệp test', 'Số test', 'Nội dung chính'], [
    ['playfair.test.js', '16', 'Ví dụ Wikipedia và Stallings (MONARCHY, "balloon" ra IBSUPMNA); chữ đôi, độ dài lẻ, ký tự đệm trùng; tiếng Việt có dấu; 6×6; khứ hồi ngẫu nhiên; đối chiếu cài đặt tham chiếu'],
    ['rsa.test.js', '19', 'Ví dụ 61/53/17 và Stallings 17/11/7; Miller-Rabin với số Carmichael 561, 41041 và 2¹²⁷ − 1; OAEP và PKCS#1 v1.5 hai chiều với Node; PEM trùng từng byte với Node; đầu vào lỗi'],
    ['des.test.js', '12', 'Vector 133457799BBCDFF1 và khoá con K1, K16; vector NIST; khoá yếu; DES và 3DES khớp Node (des-ede, des-ede3, CBC, ECB)'],
    ['aes.test.js', '9', 'Hộp S và phép nhân GF(2⁸); FIPS 197 Phụ lục A (mở rộng khoá), B (trace vòng 1), C.1 đến C.3 (AES-128/192/256); khớp Node'],
    ['modes.test.js', '12', 'SP 800-38A F.1.1, F.2.1, F.5.1; CTR tràn bộ đếm; AES ở ECB, CBC, CTR khớp Node; PKCS#7; PBKDF2 khớp Node; định dạng gói'],
    ['Tổng', '68', 'Tất cả đạt (lệnh npm test, Node.js 22)'],
], [3.4, 1.8, 10.8], 'Tổng hợp bộ kiểm thử tự động')
para('Một số vector tiêu biểu đã được kiểm chứng:')
table(['Thuật toán', 'Khoá', 'Bản rõ', 'Bản mã'], [
    ['PlayFair', 'playfair example', 'Hide the gold in the tree stump', 'BMODZBXDNABEKUDMUIXMMOUVIF'],
    ['DES', '133457799BBCDFF1', '0123456789ABCDEF', '85E813540F0AB405'],
    ['AES-128', '2b7e151628aed2a6 abf7158809cf4f3c', '3243f6a8885a308d 313198a2e0370734', '3925841d02dc09fb dc118597196a0b32'],
    ['AES-192', '0001…1617', '00112233…eeff', 'dda97ca4864cdfe0 6eaf70a0ec0d7191'],
    ['RSA', 'n = 3233, e = 17', 'm = 65', 'c = 2790'],
], [2.4, 4.4, 4.6, 4.6], 'Một số test vector chuẩn', size=10)

h('5.3. Kiểm tra giao diện', 2)
para('Cả bốn trang được mở thử trên trình duyệt Chromium ở bề rộng màn hình máy tính và bề rộng điện thoại 375 px: không có thanh cuộn ngang, không có lỗi trong console. Các luồng chính đã được thử bằng tay: mã hoá và giải mã PlayFair, sinh khoá RSA 2048 bit rồi mã hoá và giải mã một thông điệp tiếng Việt có emoji, chế độ học RSA, dấu kiểm FIPS cho DES và AES, mã hoá tệp. Giao diện dùng nhãn gắn với ô nhập, vùng kết quả có aria-live để trình đọc màn hình đọc kết quả, và mọi nút dùng được bằng bàn phím.')

# =====================================================================
# CHƯƠNG 6: KẾT LUẬN
# =====================================================================
h('Chương 6. Kết luận')
h('6.1. Kết quả đạt được', 2)
bullet('Hoàn thành đủ ba ứng dụng theo yêu cầu phần A: mã hoá PlayFair, mã hoá RSA, mã hoá với DES và AES.')
bullet('Toàn bộ thuật toán được tự cài đặt và khớp các test vector chuẩn cũng như thư viện OpenSSL qua Node.js; 68 test tự động đều đạt.')
bullet('Mỗi ứng dụng có phần minh hoạ từng bước phục vụ học tập, đồng thời áp dụng các thực hành an toàn hiện đại (OAEP, CBC/CTR với IV ngẫu nhiên, PBKDF2, thông báo lỗi chung khi giải mã).')
bullet('Giao diện tiếng Việt, chạy hoàn toàn cục bộ, có giao diện sáng và tối, dùng được trên điện thoại.')
h('6.2. Hạn chế', 2)
bullet('Cài đặt bằng JavaScript không chạy trong thời gian hằng số, nên không chống được tấn công kênh kề; ứng dụng chỉ dùng cho học tập.')
bullet('Sinh khoá RSA 4096 bit và PBKDF2 với số vòng lặp lớn chạy trên luồng chính của trình duyệt nên có thể mất vài giây.')
bullet('Gói bản mã DES/AES không ghi kèm thuật toán và chế độ, nên khi giải mã phải chọn lại đúng thiết lập đã dùng khi mã hoá. Ở chế độ RSA thuần, byte 0x00 đứng đầu khối cuối bị mất khi giải mã vì không có đệm.')
h('6.3. Hướng phát triển', 2)
bullet('Bổ sung chế độ mã hoá xác thực AES-GCM và chữ ký số RSA-PSS.')
bullet('Chuyển sinh khoá và PBKDF2 sang Web Worker khi ứng dụng được phục vụ qua máy chủ web.')
bullet('Ghi thuật toán và chế độ vào phần đầu gói để giải mã tự nhận diện thiết lập.')

# =====================================================================
# TÀI LIỆU THAM KHẢO
# =====================================================================
h('Tài liệu tham khảo')
for ref in [
    'W. Stallings, Cryptography and Network Security: Principles and Practice, 8th ed., Pearson, 2020.',
    'NIST, FIPS 197: Advanced Encryption Standard (AES), 2001 (cập nhật 2023).',
    'NIST, FIPS 46-3: Data Encryption Standard (DES), 1999 (đã rút lại năm 2005).',
    'NIST, SP 800-38A: Recommendation for Block Cipher Modes of Operation, 2001.',
    'NIST, SP 800-67 Rev. 2: Recommendation for the Triple Data Encryption Algorithm (TDEA) Block Cipher, 2017.',
    'NIST, FIPS 186-5: Digital Signature Standard, 2023 (phụ lục về sinh số nguyên tố).',
    'K. Moriarty và cộng sự, RFC 8017: PKCS #1: RSA Cryptography Specifications Version 2.2, IETF, 2016.',
    'K. Moriarty và cộng sự, RFC 8018: PKCS #5: Password-Based Cryptography Specification Version 2.1, IETF, 2017.',
    'J. O. Grabbe, "The DES Algorithm Illustrated" (ví dụ chạy tay của DES).',
    'Wikipedia, "Playfair cipher" (ví dụ khoá "playfair example").',
    'Bài giảng môn An toàn mạng máy tính (NT101), Trường Đại học Công nghệ Thông tin, ĐHQG-HCM.',
]:
    numbered(ref)

doc.save(OUT)
print('Đã lưu', OUT, '| số hình:', FIG[0], '| số bảng:', TAB[0])
