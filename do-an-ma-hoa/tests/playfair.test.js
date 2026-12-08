// Kiểm thử lõi PlayFair. Chạy: node --test tests/playfair.test.js
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const P = require('../playfair/playfair.js');

// Nguồn: Wikipedia, mục "Playfair cipher", ví dụ khoá "playfair example".
// https://en.wikipedia.org/wiki/Playfair_cipher#Example
test('ví dụ Wikipedia: khoá "playfair example"', () => {
  const r = P.encrypt('Hide the gold in the tree stump', 'playfair example');
  assert.equal(r.output, 'BMODZBXDNABEKUDMUIXMMOUVIF');
  assert.equal(r.prepared, 'HIDETHEGOLDINTHETREXESTUMP');
  assert.deepEqual(r.matrix.rows.map((row) => row.join('')), ['PLAYF', 'IREXM', 'BCDGH', 'KNOQS', 'TUVWZ']);
  assert.deepEqual(r.pairs.map((p) => p.out), ['BM', 'OD', 'ZB', 'XD', 'NA', 'BE', 'KU', 'DM', 'UI', 'XM', 'MO', 'UV', 'IF']);

  const d = P.decrypt('BMODZBXDNABEKUDMUIXMMOUVIF', 'playfair example');
  assert.equal(d.output, 'HIDETHEGOLDINTHETREXESTUMP');
  assert.equal(d.suggestion.text, 'HIDETHEGOLDINTHETREESTUMP');
});

// Wikipedia mô tả từng cặp: HI là hình chữ nhật, DE cùng cột, TH hình chữ nhật, EX cùng hàng.
test('ví dụ Wikipedia: nhận diện đúng quy tắc và vị trí', () => {
  const r = P.encrypt('Hide the gold in the tree stump', 'playfair example');
  assert.deepEqual(r.pairs[0], { in: 'HI', out: 'BM', rule: 'rect', positions: [[2, 4], [1, 0]], outPositions: [[2, 0], [1, 4]] });
  assert.equal(r.pairs[1].rule, 'col');
  assert.deepEqual(r.pairs[1].outPositions, [[3, 2], [2, 2]]);
  const ex = r.pairs.find((p) => p.in === 'EX');
  assert.equal(ex.rule, 'row');
  assert.equal(ex.out, 'XM');
  assert.equal(ex.inserted, true);
  assert.equal(ex.fillKind, 'double');
});

// Nguồn: W. Stallings, "Cryptography and Network Security", mục 3.2, khoá MONARCHY,
// ví dụ "balloon" được tách thành ba lx lo on.
test('ví dụ Stallings: khoá MONARCHY, chữ đôi trong "balloon"', () => {
  const r = P.encrypt('balloon', 'monarchy');
  assert.deepEqual(r.matrix.rows.map((row) => row.join('')), ['MONAR', 'CHYBD', 'EFGIK', 'LPQST', 'UVWXZ']);
  assert.deepEqual(r.pairs.map((p) => p.in), ['BA', 'LX', 'LO', 'ON']);
  assert.deepEqual(r.pairs.map((p) => p.rule), ['col', 'rect', 'rect', 'row']);
  assert.equal(r.output, 'IBSUPMNA');
});

test('chuẩn hoá: bỏ dấu tiếng Việt, Đ thành D, gộp J vào I, bỏ ký tự ngoài bảng chữ', () => {
  assert.equal(P.normalize('Đường đi, Jắc! 123').text, 'DUONGDIIAC');
  assert.equal(P.normalize('Đường đi 123', { variant: '6x6' }).text, 'DUONGDI123');
  assert.equal(P.normalize('Quả quýt', { variant: '5x5-q' }).text, 'UAUYT');
  assert.deepEqual(P.normalize('Quả', { variant: '5x5-q' }).dropped, ['Q']);
  // Dạng tổ hợp (NFD) cũng phải được xử lý như dạng dựng sẵn (NFC).
  assert.equal(P.normalize('Tiếng Việt').text, 'TIENGVIET');
  // Bản đồ vị trí trỏ về đúng ký tự gốc.
  assert.deepEqual(P.normalize('a b').map, [0, 2]);
});

test('ma trận khoá: bỏ trùng, điền phần còn lại theo thứ tự, đánh dấu chữ của khoá', () => {
  const m = P.buildMatrix('Mật mã', { variant: '6x6' });
  assert.equal(m.size, 6);
  assert.deepEqual(m.keyChars, ['M', 'A', 'T']);
  assert.equal(m.rows.flat().join(''), 'MATBCDEFGHIJKLNOPQRSUVWXYZ0123456789');
  const q = P.buildMatrix('quick', { variant: '5x5-q' });
  assert.equal(q.rows.flat().join(''), 'UICKABDEFGHJLMNOPRSTVWXYZ');
  for (const variant of Object.keys(P.VARIANTS)) {
    const mm = P.buildMatrix('khoa bi mat 2024', { variant });
    const flat = mm.rows.flat();
    assert.equal(new Set(flat).size, flat.length, 'không được trùng ô');
    assert.equal(flat.slice().sort().join(''), Array.from(P.VARIANTS[variant].alphabet).sort().join(''));
  }
});

test('6×6: mã hoá chữ số, cùng hàng dịch phải, cùng cột dịch xuống, vòng quanh mép', () => {
  // Khoá rỗng sau bỏ trùng như bảng chữ gốc: hàng 0 = ABCDEF, cột 0 = A G M S Y 4.
  const r = P.encrypt('AF 49 A4', 'A', { variant: '6x6' });
  assert.deepEqual(r.pairs.map((p) => [p.in, p.rule, p.out]), [
    ['AF', 'row', 'BA'], // F ở mép phải quay về A.
    ['49', 'row', '54'],
    ['A4', 'col', 'GA'], // 4 ở hàng cuối quay lên hàng đầu.
  ]);
  assert.equal(P.decrypt(r.output, 'A', { variant: '6x6' }).output, 'AF49A4');
});

test('tách cặp: chữ đôi, độ dài lẻ, ký tự đệm trùng chính nó', () => {
  assert.equal(P.encrypt('LL', 'k').prepared, 'LXLX');
  assert.equal(P.encrypt('ABC', 'k').prepared, 'ABCX');
  // Chữ trùng chính là ký tự đệm X thì dùng đệm dự phòng Q.
  assert.equal(P.encrypt('XX', 'k').prepared, 'XQXQ');
  assert.equal(P.encrypt('AX', 'k').prepared, 'AX');
  assert.equal(P.encrypt('X', 'k').prepared, 'XQ');
  // Đệm là Q thì dự phòng là Z.
  assert.equal(P.encrypt('QQ', 'k', { filler: 'q' }).prepared, 'QZQZ');
  // Biến thể bỏ Q: dự phòng chuyển sang Z.
  assert.equal(P.encrypt('XX', 'k', { variant: '5x5-q' }).prepared, 'XZXZ');
  // Đệm do người dùng chọn.
  assert.equal(P.encrypt('see', 'k', { filler: 'Z' }).prepared, 'SEEZ');
  // "AAA": AX AX AX (mỗi A đứng cạnh A kế tiếp phải được tách).
  assert.equal(P.encrypt('AAA', 'k').prepared, 'AXAXAX');
});

test('gợi ý bỏ ký tự đệm sau giải mã', () => {
  const cases = ['balloon', 'hello', 'XX', 'BOX', 'AAA', 'meet me at noon', 'tree'];
  for (const text of cases) {
    const enc = P.encrypt(text, 'monarchy');
    const dec = P.decrypt(enc.output, 'monarchy');
    assert.equal(dec.suggestion.text, P.normalize(text).text, 'khôi phục được "' + text + '"');
  }
  // Chỉ là phỏng đoán: X thật ở cuối (SEAX) cũng bị bỏ.
  assert.equal(P.removeFillers('SEAX').text, 'SEA');
  assert.deepEqual(P.removeFillers('LXLO').removed, [1]);
  assert.equal(P.removeFillers('AXBA').text, 'AXBA');
});

test('đầu vào tiếng Việt có dấu, giữ định dạng khi mã hoá rồi giải mã', () => {
  const key = 'Mật mã';
  const opts = { variant: '6x6', format: 'preserve' };
  const plain = 'Hẹn gặp nhau ở cổng trường lúc 7 giờ!';
  const enc = P.encrypt(plain, key, opts);
  assert.match(enc.output, /^[A-Za-z0-9 !]+$/);
  assert.equal(enc.output.split(' ').length, plain.split(' ').length, 'giữ nguyên số từ');
  assert.ok(enc.output.endsWith('!'), 'giữ dấu câu');
  assert.ok(enc.output[0] === enc.output[0].toUpperCase() && enc.output[1] === enc.output[1].toLowerCase(), 'giữ chữ hoa/thường');
  assert.equal(enc.raw, P.encrypt(plain, key, { variant: '6x6' }).output);
  const dec = P.decrypt(enc.output, key, opts);
  assert.equal(dec.suggestion.text, 'HENGAPNHAUOCONGTRUONGLUC7GIO');
  assert.equal(dec.output.toUpperCase().replace(/[^A-Z0-9]/g, ''), dec.raw);
});

test('trình bày kết quả theo cặp và khối 5', () => {
  // HIDETHEGOLD có 11 chữ nên cặp cuối là DX (đệm cuối), ra GE.
  const base = { format: 'pairs' };
  assert.equal(P.encrypt('Hide the gold', 'playfair example', base).output, 'BM OD ZB XD NA GE');
  assert.equal(P.encrypt('Hide the gold', 'playfair example', { format: 'blocks5' }).output, 'BMODZ BXDNA GE');
});

function randomText(alphabet, len) {
  const bytes = crypto.randomBytes(len);
  let s = '';
  for (let i = 0; i < len; i++) s += alphabet[bytes[i] % alphabet.length];
  return s;
}

test('khứ hồi ngẫu nhiên cho cả ba biến thể', () => {
  for (const variant of Object.keys(P.VARIANTS)) {
    const alphabet = P.VARIANTS[variant].alphabet;
    for (let n = 0; n < 200; n++) {
      const key = randomText(alphabet, 1 + (n % 12));
      // Thu nhỏ bảng chữ để thường xuyên gặp chữ đôi và ký tự đệm.
      const text = randomText(n % 3 === 0 ? alphabet.slice(0, 4) + 'X' : alphabet, n % 40);
      const filler = variant === '5x5-q' ? 'X' : (n % 2 ? 'X' : 'Q');
      const enc = P.encrypt(text, key, { variant, filler });
      assert.equal(enc.raw.length % 2, 0);
      for (const p of enc.pairs) assert.notEqual(p.in[0], p.in[1], 'không có cặp vào trùng chữ');
      const dec = P.decrypt(enc.output, key, { variant, filler });
      assert.equal(dec.raw, enc.prepared, 'giải mã ra đúng văn bản đã tách cặp');
      assert.equal(dec.suggestion.text.length <= dec.raw.length, true);
      // Bản rõ không chứa ký tự đệm nào thì gợi ý phải khôi phục chính xác.
      if (!text.includes(filler) && !text.includes(enc.alt)) assert.equal(dec.suggestion.text, text);
    }
  }
});

test('lỗi: khoá không hợp lệ', () => {
  assert.throws(() => P.encrypt('abc', ''), (e) => e instanceof P.PlayfairError && e.field === 'key' && /nhập khoá/.test(e.message));
  assert.throws(() => P.encrypt('abc', '!!! 123'), (e) => e.field === 'key' && /không còn chữ nào/.test(e.message));
  // Khoá chỉ có số vẫn hợp lệ ở biến thể 6×6.
  assert.doesNotThrow(() => P.encrypt('abc', '2024', { variant: '6x6' }));
});

test('lỗi: ký tự đệm và tuỳ chọn không hợp lệ', () => {
  assert.throws(() => P.encrypt('abc', 'k', { filler: '' }), (e) => e.field === 'filler');
  assert.throws(() => P.encrypt('abc', 'k', { filler: 'XY' }), (e) => e.field === 'filler' && /đúng một ký tự/.test(e.message));
  assert.throws(() => P.encrypt('abc', 'k', { filler: 'J' }), (e) => e.field === 'filler' && /gộp J vào I/.test(e.message));
  assert.throws(() => P.encrypt('abc', 'k', { filler: 'Q', variant: '5x5-q' }), (e) => e.field === 'filler');
  assert.throws(() => P.encrypt('abc', 'k', { filler: '5' }), (e) => e.field === 'filler');
  assert.doesNotThrow(() => P.encrypt('abc', 'k', { filler: '5', variant: '6x6' }));
  assert.equal(P.encrypt('aa', 'k', { filler: 'ž' }).prepared, 'AZAZ', 'ký tự đệm có dấu được bỏ dấu');
  assert.throws(() => P.encrypt('abc', 'k', { variant: '7x7' }), (e) => e.field === 'options');
  assert.throws(() => P.encrypt('abc', 'k', { format: 'abc' }), (e) => e.field === 'options');
});

test('lỗi: bản mã không hợp lệ', () => {
  assert.throws(() => P.decrypt('BMO', 'playfair example'), (e) => e.field === 'text' && /số chữ chẵn/.test(e.message));
  assert.throws(() => P.decrypt('BMOO', 'playfair example'), (e) => e.field === 'text' && /hai chữ giống nhau/.test(e.message));
  assert.throws(() => P.decrypt('BM12', 'playfair example'), (e) => e.field === 'text' && /không có trong ma trận/.test(e.message));
  assert.throws(() => P.decrypt('BMQA', 'k', { variant: '5x5-q' }), (e) => e.field === 'text');
  // Khoảng trắng và dấu câu trong bản mã được bỏ qua.
  assert.equal(P.decrypt('bm-od zb.', 'playfair example').raw, 'HIDETH');
  // Văn bản rỗng cho kết quả rỗng, không lỗi.
  assert.equal(P.decrypt('', 'k').output, '');
  assert.equal(P.encrypt('', 'k').output, '');
});

// Cài đặt tham chiếu độc lập theo mô tả sách giáo khoa (Stallings, mục 3.2), viết lại từ đầu
// để kiểm tra chéo; Node crypto không có PlayFair nên không so sánh với module đó được.
function referencePlayfair(text, key, variant, filler, alt, dir) {
  const { alphabet, size: n } = P.VARIANTS[variant];
  const clean = (s) => Array.from(s.toUpperCase()).map((c) => (variant === '5x5-ij' && c === 'J' ? 'I' : c)).filter((c) => alphabet.includes(c)).join('');
  const grid = Array.from(new Set(clean(key) + alphabet));
  const at = (r, c) => grid[((r + n) % n) * n + ((c + n) % n)];
  const where = (ch) => { const k = grid.indexOf(ch); return [Math.floor(k / n), k % n]; };
  const t = clean(text);
  const pairs = [];
  if (dir > 0) {
    for (let i = 0; i < t.length;) {
      const a = t[i];
      let b = t[i + 1];
      if (b === undefined || b === a) { b = a === filler ? alt : filler; i += 1; } else i += 2;
      pairs.push([a, b]);
    }
  } else {
    for (let i = 0; i < t.length; i += 2) pairs.push([t[i], t[i + 1]]);
  }
  return pairs.map(([a, b]) => {
    const [ra, ca] = where(a);
    const [rb, cb] = where(b);
    if (ra === rb) return at(ra, ca + dir) + at(rb, cb + dir);
    if (ca === cb) return at(ra + dir, ca) + at(rb + dir, cb);
    return at(ra, cb) + at(rb, ca);
  }).join('');
}

test('kiểm tra chéo với cài đặt tham chiếu độc lập (ngẫu nhiên)', () => {
  for (const variant of Object.keys(P.VARIANTS)) {
    const alphabet = P.VARIANTS[variant].alphabet;
    for (let n = 0; n < 300; n++) {
      const key = randomText(alphabet, 1 + (n % 15));
      const text = randomText(n % 2 ? alphabet.slice(0, 5) + 'XZ' : alphabet, n % 50).replace(variant === '5x5-q' ? /Q/g : /(?!)/, '');
      const enc = P.encrypt(text, key, { variant });
      assert.equal(enc.raw, referencePlayfair(text, key, variant, enc.filler, enc.alt, 1));
      assert.equal(P.decrypt(enc.raw, key, { variant }).raw, referencePlayfair(enc.raw, key, variant, enc.filler, enc.alt, -1));
    }
  }
});

test('lỗi: tuỳ chọn trùng tên thuộc tính có sẵn của Object, tuỳ chọn undefined, ký tự đệm dạng NFD', () => {
  for (const variant of ['toString', '__proto__', 'constructor']) {
    assert.throws(() => P.encrypt('abc', 'k', { variant }), (e) => e instanceof P.PlayfairError && e.field === 'options');
    assert.throws(() => P.decrypt('ab', 'k', { variant }), (e) => e instanceof P.PlayfairError && e.field === 'options');
  }
  // Tuỳ chọn mang giá trị undefined phải nhận giá trị mặc định.
  assert.equal(P.encrypt('abc', 'k', { variant: undefined, format: undefined, filler: undefined }).output, P.encrypt('abc', 'k').output);
  // "é" gõ ở dạng tổ hợp (e + dấu sắc) vẫn là một ký tự đệm hợp lệ, thành E.
  assert.equal(P.encrypt('aa', 'k', { filler: 'é' }).prepared, 'AEAE');
});
