/*
 * Lõi mật mã PlayFair (JS thuần, không đụng DOM).
 * Trình duyệt: window.Playfair. Node: require('./playfair.js').
 *
 * Hỗ trợ ba bảng chữ:
 *   '5x5-ij' : ma trận 5×5 chuẩn, J được gộp vào I.
 *   '5x5-q'  : ma trận 5×5, bỏ hẳn chữ Q khỏi văn bản.
 *   '6x6'    : ma trận 6×6 gồm A–Z và 0–9.
 * Mọi hàm mã hoá/giải mã trả về dữ liệu "trace" (từng cặp, vị trí, quy tắc)
 * để giao diện minh hoạ được từng bước.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.Playfair = api;
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const VARIANTS = {
    '5x5-ij': { size: 5, alphabet: 'ABCDEFGHIKLMNOPQRSTUVWXYZ', label: '5×5, gộp J vào I' },
    '5x5-q': { size: 5, alphabet: 'ABCDEFGHIJKLMNOPRSTUVWXYZ', label: '5×5, bỏ chữ Q' },
    '6x6': { size: 6, alphabet: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', label: '6×6, A–Z và 0–9' },
  };
  const FORMATS = ['plain', 'pairs', 'blocks5', 'preserve'];
  const DEFAULTS = { variant: '5x5-ij', filler: 'X', format: 'plain' };

  /** Lỗi đầu vào có gắn tên trường ('key' | 'filler' | 'text' | 'options') để giao diện hiện đúng chỗ. */
  class PlayfairError extends Error {
    constructor(message, field) {
      super(message);
      this.name = 'PlayfairError';
      this.field = field;
    }
  }

  function getVariant(id) {
    const key = id || DEFAULTS.variant;
    // Chỉ nhận khoá riêng của VARIANTS để tên như "toString" hay "__proto__" không lọt qua.
    const v = Object.prototype.hasOwnProperty.call(VARIANTS, key) ? VARIANTS[key] : null;
    if (!v) throw new PlayfairError('Biến thể ma trận không hợp lệ: "' + id + '".', 'options');
    return v;
  }

  /**
   * Đưa một ký tự (một code point) về dạng không dấu, viết hoa.
   * Có thể trả về chuỗi rỗng (dấu kết hợp đứng riêng) hoặc nhiều ký tự (ví dụ ß thành SS).
   */
  function foldChar(ch) {
    if (ch === 'đ' || ch === 'Đ') return 'D';
    // Bỏ mọi dấu kết hợp (dấu thanh, dấu mũ, dấu móc của tiếng Việt nằm trong khối U+0300–U+036F).
    return ch.normalize('NFD').replace(/\p{M}/gu, '').toUpperCase();
  }

  /** Ánh xạ một chữ đã viết hoa vào bảng chữ của biến thể; trả về null nếu không thuộc bảng. */
  function mapToAlphabet(c, variantId) {
    const id = variantId || DEFAULTS.variant;
    if (id === '5x5-ij' && c === 'J') c = 'I';
    return getVariant(id).alphabet.includes(c) ? c : null;
  }

  /**
   * Chuẩn hoá văn bản: bỏ dấu tiếng Việt (NFD rồi bỏ dấu kết hợp, Đ/đ thành D), viết hoa,
   * gộp J vào I nếu cần, bỏ ký tự không thuộc bảng chữ.
   * Trả về { text, map, dropped }: map[k] là vị trí (theo code point) trong chuỗi gốc của chữ thứ k;
   * dropped liệt kê các chữ/số bị bỏ vì không có trong bảng chữ (khác dấu cách, dấu câu).
   */
  function normalize(input, opts) {
    const variant = (opts && opts.variant) || DEFAULTS.variant;
    getVariant(variant);
    const chars = Array.from(String(input == null ? '' : input));
    let text = '';
    const map = [];
    const dropped = [];
    chars.forEach((ch, i) => {
      const folded = foldChar(ch);
      for (const f of folded) {
        const m = mapToAlphabet(f, variant);
        if (m) { text += m; map.push(i); }
        else if (/[\p{L}\p{N}]/u.test(f)) dropped.push(f);
      }
    });
    return { text, map, dropped };
  }

  /** Ký tự đệm dự phòng: Q (hoặc Z nếu đệm là Q), chọn ký tự đầu tiên thuộc bảng chữ và khác ký tự đệm. */
  function altFiller(filler, variantId) {
    const v = getVariant(variantId);
    const candidates = filler === 'Q' ? ['Z', 'X'] : ['Q', 'Z', 'X'];
    return candidates.find((c) => c !== filler && v.alphabet.includes(c));
  }

  /** Kiểm tra và chuẩn hoá ký tự đệm do người dùng nhập. */
  function validateFiller(filler, variantId) {
    // Đưa về NFC để chữ có dấu gõ ở dạng tổ hợp (ví dụ x + dấu sắc) vẫn tính là một ký tự.
    const raw = String(filler == null ? DEFAULTS.filler : filler).normalize('NFC').trim();
    if (!raw) throw new PlayfairError('Hãy nhập một ký tự đệm (ví dụ X).', 'filler');
    if (Array.from(raw).length !== 1) throw new PlayfairError('Ký tự đệm chỉ gồm đúng một ký tự.', 'filler');
    const folded = foldChar(raw);
    const v = getVariant(variantId);
    if (folded.length !== 1 || !v.alphabet.includes(folded)) {
      if (variantId === '5x5-ij' && folded === 'J') {
        throw new PlayfairError('Ký tự đệm "' + raw + '" không dùng được vì ma trận 5×5 đã gộp J vào I; hãy chọn chữ khác.', 'filler');
      }
      throw new PlayfairError('Ký tự đệm "' + raw + '" không có trong bảng chữ của ma trận (' + v.label + ').', 'filler');
    }
    return folded;
  }

  function resolveOptions(opts) {
    // Bỏ qua tuỳ chọn mang giá trị undefined/null để chúng nhận giá trị mặc định.
    const given = {};
    for (const [k, val] of Object.entries(opts || {})) if (val != null) given[k] = val;
    const o = Object.assign({}, DEFAULTS, given);
    getVariant(o.variant);
    if (!FORMATS.includes(o.format)) throw new PlayfairError('Kiểu trình bày kết quả không hợp lệ: "' + o.format + '".', 'options');
    o.filler = validateFiller(o.filler, o.variant);
    o.alt = altFiller(o.filler, o.variant);
    return o;
  }

  /**
   * Tạo ma trận khoá: chữ của khoá (đã chuẩn hoá, bỏ trùng) điền trước, phần còn lại của bảng chữ điền theo thứ tự.
   * Trả về { size, rows, keyChars, alphabet, variant }.
   */
  function buildMatrix(key, opts) {
    const variant = (opts && opts.variant) || DEFAULTS.variant;
    const v = getVariant(variant);
    const norm = normalize(key, { variant }).text;
    if (!norm) {
      const msg = String(key || '').trim()
        ? 'Sau khi chuẩn hoá, khoá không còn chữ nào thuộc bảng chữ của ma trận (' + v.label + ').'
        : 'Hãy nhập khoá (ít nhất một chữ cái).';
      throw new PlayfairError(msg, 'key');
    }
    const keyChars = [];
    for (const c of norm) if (!keyChars.includes(c)) keyChars.push(c);
    const seq = keyChars.concat(Array.from(v.alphabet).filter((c) => !keyChars.includes(c)));
    const rows = [];
    for (let r = 0; r < v.size; r++) rows.push(seq.slice(r * v.size, (r + 1) * v.size));
    return { size: v.size, rows, keyChars, alphabet: v.alphabet, variant, normalizedKey: norm };
  }

  function positionsOf(matrix) {
    const pos = {};
    matrix.rows.forEach((row, r) => row.forEach((c, col) => { pos[c] = [r, col]; }));
    return pos;
  }

  /**
   * Tách văn bản đã chuẩn hoá thành các cặp. Hai chữ giống nhau trong một cặp thì chèn ký tự đệm
   * (dùng ký tự dự phòng nếu chính chữ đó là ký tự đệm); độ dài lẻ thì thêm đệm cuối.
   * Mỗi phần tử: { a, b, srcA, srcB, inserted, fillKind } với srcA/srcB là chỉ số trong văn bản chuẩn hoá (null nếu là đệm).
   */
  function splitPairs(text, filler, alt) {
    const pairs = [];
    let i = 0;
    while (i < text.length) {
      const a = text[i];
      const b = text[i + 1];
      if (b === undefined) {
        pairs.push({ a, b: a === filler ? alt : filler, srcA: i, srcB: null, inserted: true, fillKind: 'end' });
        i += 1;
      } else if (a === b) {
        pairs.push({ a, b: a === filler ? alt : filler, srcA: i, srcB: null, inserted: true, fillKind: 'double' });
        i += 1;
      } else {
        pairs.push({ a, b, srcA: i, srcB: i + 1, inserted: false });
        i += 2;
      }
    }
    return pairs;
  }

  /** Áp dụng quy tắc PlayFair cho một cặp. dir = 1 khi mã hoá, -1 khi giải mã. */
  function transformPair(a, b, matrix, pos, dir) {
    const n = matrix.size;
    const [ra, ca] = pos[a];
    const [rb, cb] = pos[b];
    let rule, oa, ob;
    if (ra === rb) {
      rule = 'row';
      oa = [ra, (ca + dir + n) % n];
      ob = [rb, (cb + dir + n) % n];
    } else if (ca === cb) {
      rule = 'col';
      oa = [(ra + dir + n) % n, ca];
      ob = [(rb + dir + n) % n, cb];
    } else {
      rule = 'rect';
      oa = [ra, cb];
      ob = [rb, ca];
    }
    return {
      out: matrix.rows[oa[0]][oa[1]] + matrix.rows[ob[0]][ob[1]],
      rule,
      positions: [[ra, ca], [rb, cb]],
      outPositions: [oa, ob],
    };
  }

  /**
   * Trình bày chuỗi kết quả.
   * plain: liền khối; pairs: cách nhau từng cặp; blocks5: khối 5 ký tự;
   * preserve: đặt lại khoảng trắng, dấu câu và chữ hoa/thường của văn bản đầu vào (owner[k] là vị trí
   * trong chuỗi gốc mà ký tự kết quả thứ k bám theo).
   */
  function formatOutput(raw, mode, source, owner) {
    if (mode === 'pairs') return (raw.match(/.{1,2}/g) || []).join(' ');
    if (mode === 'blocks5') return (raw.match(/.{1,5}/g) || []).join(' ');
    if (mode !== 'preserve') return raw;
    const chars = Array.from(String(source || ''));
    const emit = new Map();
    for (let k = 0; k < raw.length; k++) {
      const at = owner[k];
      if (!emit.has(at)) emit.set(at, []);
      emit.get(at).push(raw[k]);
    }
    let out = '';
    chars.forEach((ch, i) => {
      if (emit.has(i)) {
        const lower = ch !== ch.toUpperCase() && ch === ch.toLowerCase();
        const s = emit.get(i).join('');
        out += lower ? s.toLowerCase() : s;
      } else if (!/[\p{L}\p{N}\p{M}]/u.test(ch)) {
        out += ch;
      }
      // Chữ/số không thuộc bảng chữ (bị bỏ khi chuẩn hoá) và dấu kết hợp đứng riêng thì không đưa vào kết quả.
    });
    return out;
  }

  function buildTrace(prepared, matrix, dir, norm) {
    const pos = positionsOf(matrix);
    const owner = [];
    let last = 0;
    const pairs = prepared.map((p) => {
      const t = transformPair(p.a, p.b, matrix, pos, dir);
      const oa = p.srcA != null ? norm.map[p.srcA] : last;
      last = oa;
      const ob = p.srcB != null ? norm.map[p.srcB] : last;
      last = ob;
      owner.push(oa, ob);
      const entry = { in: p.a + p.b, out: t.out, rule: t.rule, positions: t.positions, outPositions: t.outPositions };
      if (p.inserted) { entry.inserted = true; entry.fillKind = p.fillKind; }
      return entry;
    });
    return { pairs, owner };
  }

  /**
   * Mã hoá. Trả về { output, raw, pairs, normalized, prepared, matrix, filler, alt, dropped }.
   * output là chuỗi đã trình bày theo opts.format; raw là chuỗi liền khối.
   */
  function encrypt(text, key, opts) {
    const o = resolveOptions(opts);
    const matrix = buildMatrix(key, o);
    const norm = normalize(text, o);
    const prepared = splitPairs(norm.text, o.filler, o.alt);
    const { pairs, owner } = buildTrace(prepared, matrix, 1, norm);
    const raw = pairs.map((p) => p.out).join('');
    return {
      output: formatOutput(raw, o.format, text, owner),
      raw,
      pairs,
      normalized: norm.text,
      prepared: pairs.map((p) => p.in).join(''),
      matrix,
      filler: o.filler,
      alt: o.alt,
      dropped: norm.dropped,
    };
  }

  /**
   * Giải mã. Từ chối bản mã có chữ/số không thuộc bảng chữ, độ dài lẻ, hoặc có cặp trùng chữ.
   * Trả về cùng cấu trúc với encrypt, thêm suggestion (bản rõ gợi ý sau khi bỏ ký tự đệm).
   */
  function decrypt(text, key, opts) {
    const o = resolveOptions(opts);
    const matrix = buildMatrix(key, o);
    const norm = normalize(text, o);
    if (norm.dropped.length) {
      const uniq = Array.from(new Set(norm.dropped)).join(', ');
      throw new PlayfairError('Bản mã chứa ký tự không có trong ma trận (' + getVariant(o.variant).label + '): ' + uniq + '.', 'text');
    }
    if (norm.text.length % 2 !== 0) {
      throw new PlayfairError('Bản mã phải có số chữ chẵn (hiện có ' + norm.text.length + ' chữ), vì PlayFair luôn mã hoá theo cặp.', 'text');
    }
    const prepared = [];
    for (let i = 0; i < norm.text.length; i += 2) {
      const a = norm.text[i];
      const b = norm.text[i + 1];
      if (a === b) {
        throw new PlayfairError('Cặp thứ ' + (i / 2 + 1) + ' là "' + a + b + '" gồm hai chữ giống nhau; bản mã PlayFair hợp lệ không bao giờ có cặp như vậy.', 'text');
      }
      prepared.push({ a, b, srcA: i, srcB: i + 1, inserted: false });
    }
    const { pairs, owner } = buildTrace(prepared, matrix, -1, norm);
    const raw = pairs.map((p) => p.out).join('');
    return {
      output: formatOutput(raw, o.format, text, owner),
      raw,
      pairs,
      normalized: norm.text,
      prepared: norm.text,
      matrix,
      filler: o.filler,
      alt: o.alt,
      dropped: [],
      suggestion: removeFillers(raw, o),
    };
  }

  /**
   * Gợi ý bỏ ký tự đệm khỏi bản rõ sau giải mã (chỉ là phỏng đoán).
   * Chỉ xét vị trí thứ hai của mỗi cặp: bỏ ký tự đệm kẹp giữa hai chữ giống nhau
   * (ký tự dự phòng nếu hai chữ đó chính là ký tự đệm) và ký tự đệm ở cuối.
   * Trả về { text, removed } với removed là các chỉ số đã bỏ trong chuỗi đầu vào.
   */
  function removeFillers(text, opts) {
    const o = Object.assign({}, DEFAULTS, opts || {});
    const filler = validateFiller(o.filler, o.variant);
    const alt = o.alt || altFiller(filler, o.variant);
    const s = String(text || '');
    const removed = [];
    for (let i = 1; i < s.length; i += 2) {
      const prev = s[i - 1];
      const expected = prev === filler ? alt : filler;
      if (s[i] !== expected) continue;
      const isLast = i === s.length - 1;
      if (isLast || s[i + 1] === prev) removed.push(i);
    }
    const drop = new Set(removed);
    return { text: Array.from(s).filter((_, i) => !drop.has(i)).join(''), removed };
  }

  const RULE_LABELS = { row: 'Cùng hàng', col: 'Cùng cột', rect: 'Hình chữ nhật' };

  return {
    VARIANTS, FORMATS, DEFAULTS, RULE_LABELS, PlayfairError,
    normalize, buildMatrix, splitPairs, validateFiller, altFiller,
    encrypt, decrypt, removeFillers, formatOutput,
  };
});
