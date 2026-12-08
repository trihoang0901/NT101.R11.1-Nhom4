/*
 * DES theo FIPS 46-3 và 3DES (TDEA) kiểu EDE theo NIST SP 800-67.
 * Cài đặt từ đầu, không dùng crypto.subtle, để minh hoạ được từng vòng.
 * Trình duyệt: window.DES. Node: require('./des.js').
 *
 * Quy ước bit: bit 1 là bit cao nhất (bên trái) của khối, đúng như các bảng
 * hoán vị trong FIPS 46-3. Khối 64 bit được giữ thành hai số nguyên 32 bit (hi, lo).
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.DES = api;
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------- Các bảng của FIPS 46-3 ----------
  const IP = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
  ];
  const FP = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
  ];
  const E = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
  ];
  const P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25];
  const PC1 = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
  ];
  const PC2 = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
  ];
  const SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
  const S = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
      4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
      0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
      13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
      10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
      4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
      9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
      1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
      7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
  ];

  // ---------- Tiện ích bit ----------
  /** Lấy bit thứ p (1 là bit trái nhất) của khối 64 bit (hi, lo). */
  function bit64(hi, lo, p) {
    return p <= 32 ? (hi >>> (32 - p)) & 1 : (lo >>> (64 - p)) & 1;
  }

  /** Hoán vị tổng quát: đầu ra có table.length bit, trả về [hi, lo] (bit đầu ở trái hi). */
  function permute(hi, lo, table) {
    let oh = 0, ol = 0;
    for (let i = 0; i < table.length; i++) {
      const b = bit64(hi, lo, table[i]);
      if (i < 32) oh |= b << (31 - i);
      else ol |= b << (63 - i);
    }
    return [oh >>> 0, ol >>> 0];
  }

  /**
   * Bảng SP: gộp S-box thứ j với hoán vị P. SP[j][v] là đóng góp của S_j(v)
   * vào đầu ra hàm f sau khi hoán vị P. Kết quả giống hệt việc tra S rồi hoán vị P.
   */
  const SP = S.map((box, j) => {
    const t = new Uint32Array(64);
    for (let v = 0; v < 64; v++) {
      const row = ((v & 0x20) >> 4) | (v & 1);
      const col = (v >> 1) & 0xf;
      t[v] = permute((box[row * 16 + col] << (28 - 4 * j)) >>> 0, 0, P)[0];
    }
    return t;
  });

  /** Mở rộng E: trả về 8 nhóm 6 bit của E(R) (nhóm j ứng với S-box j+1). */
  function expand(R) {
    const r = ((R >>> 1) | (R << 31)) >>> 0; // R32 R1 R2 ... R31
    const out = new Array(8);
    for (let j = 0; j < 8; j++) {
      const rot = j === 0 ? r : ((r << (4 * j)) | (r >>> (32 - 4 * j))) >>> 0;
      out[j] = rot >>> 26;
    }
    return out;
  }

  /** Hàm f(R, K) của DES: E, XOR khoá con, 8 S-box, P. */
  function feistel(R, k) {
    const e = expand(R);
    let out = 0;
    for (let j = 0; j < 8; j++) out |= SP[j][e[j] ^ k[j]];
    return out >>> 0;
  }

  function toHex32(x) { return (x >>> 0).toString(16).padStart(8, '0'); }

  function checkKey(key, expected) {
    if (!(key instanceof Uint8Array)) throw new Error('Khoá phải là mảng byte (Uint8Array).');
    if (expected.indexOf(key.length) < 0) {
      throw new Error(`Khoá ${expected.length > 1 ? '3DES' : 'DES'} phải dài ${expected.map((n) => n + ' byte (' + n * 2 + ' ký tự hex)').join(' hoặc ')}, nhận được ${key.length} byte.`);
    }
  }

  function checkBlock(block) {
    if (!(block instanceof Uint8Array) || block.length !== 8) throw new Error('Khối DES phải dài đúng 8 byte (64 bit).');
  }

  /**
   * Sinh 16 khoá con 48 bit. Mỗi khoá con là mảng 8 nhóm 6 bit.
   * Bit chẵn lẻ (bit 8, 16, ..., 64) bị PC-1 loại bỏ nên không ảnh hưởng.
   */
  function keySchedule(key) {
    checkKey(key, [8]);
    const hi = ((key[0] << 24) | (key[1] << 16) | (key[2] << 8) | key[3]) >>> 0;
    const lo = ((key[4] << 24) | (key[5] << 16) | (key[6] << 8) | key[7]) >>> 0;
    let C = 0, D = 0;
    for (let i = 0; i < 28; i++) {
      C = (C << 1) | bit64(hi, lo, PC1[i]);
      D = (D << 1) | bit64(hi, lo, PC1[i + 28]);
    }
    const subkeys = [];
    for (let r = 0; r < 16; r++) {
      const s = SHIFTS[r];
      C = ((C << s) | (C >>> (28 - s))) & 0x0fffffff;
      D = ((D << s) | (D >>> (28 - s))) & 0x0fffffff;
      const k = new Uint8Array(8);
      for (let i = 0; i < 48; i++) {
        const p = PC2[i];
        const b = p <= 28 ? (C >>> (28 - p)) & 1 : (D >>> (56 - p)) & 1;
        k[i / 6 | 0] |= b << (5 - (i % 6));
      }
      subkeys.push(k);
    }
    return subkeys;
  }

  /** Khoá con 48 bit dạng hex (12 ký tự) và nhị phân nhóm 6 bit. */
  function subkeyHex(k) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = v * 64 + k[j];
    return v.toString(16).padStart(12, '0');
  }
  function subkeyBinary(k) {
    return Array.from(k, (x) => x.toString(2).padStart(6, '0')).join(' ');
  }

  /** Xử lý một khối với dãy khoá con cho trước; ghi kết quả vào dst tại dOff. */
  function cryptWords(src, sOff, dst, dOff, subkeys, decrypt, trace) {
    const hi = ((src[sOff] << 24) | (src[sOff + 1] << 16) | (src[sOff + 2] << 8) | src[sOff + 3]) >>> 0;
    const lo = ((src[sOff + 4] << 24) | (src[sOff + 5] << 16) | (src[sOff + 6] << 8) | src[sOff + 7]) >>> 0;
    let [L, R] = permute(hi, lo, IP);
    if (trace) {
      trace.ip = toHex32(L) + toHex32(R);
      trace.rounds.push({ round: 0, L: toHex32(L), R: toHex32(R) });
    }
    for (let i = 0; i < 16; i++) {
      const k = subkeys[decrypt ? 15 - i : i];
      const f = feistel(R, k);
      const next = (L ^ f) >>> 0;
      L = R;
      R = next;
      if (trace) trace.rounds.push({ round: i + 1, L: toHex32(L), R: toHex32(R), f: toHex32(f), K: subkeyHex(k), Kbin: subkeyBinary(k) });
    }
    // Đầu ra trước hoán vị cuối là R16 L16 (đổi chỗ hai nửa).
    if (trace) trace.preoutput = toHex32(R) + toHex32(L);
    const [oh, ol] = permute(R, L, FP);
    dst[dOff] = oh >>> 24; dst[dOff + 1] = oh >>> 16; dst[dOff + 2] = oh >>> 8; dst[dOff + 3] = oh;
    dst[dOff + 4] = ol >>> 24; dst[dOff + 5] = ol >>> 16; dst[dOff + 6] = ol >>> 8; dst[dOff + 7] = ol;
  }

  function encryptBlock(block, key) {
    checkBlock(block);
    const out = new Uint8Array(8);
    cryptWords(block, 0, out, 0, keySchedule(key), false, null);
    return out;
  }

  function decryptBlock(block, key) {
    checkBlock(block);
    const out = new Uint8Array(8);
    cryptWords(block, 0, out, 0, keySchedule(key), true, null);
    return out;
  }

  /**
   * Mã hoá (hoặc giải mã) một khối và ghi lại mọi giá trị trung gian:
   * đầu ra IP, (L_i, R_i) cho i = 0..16, khoá con K1..K16, R16L16 và kết quả.
   */
  function traceBlock(block, key, decrypt = false) {
    checkBlock(block);
    const subkeys = keySchedule(key);
    const trace = { ip: '', rounds: [], preoutput: '', output: '' };
    const out = new Uint8Array(8);
    cryptWords(block, 0, out, 0, subkeys, decrypt, trace);
    trace.subkeys = subkeys.map((k, i) => ({ round: i + 1, hex: subkeyHex(k), bin: subkeyBinary(k) }));
    trace.output = Array.from(out, (b) => b.toString(16).padStart(2, '0')).join('');
    trace.outputBytes = out;
    return trace;
  }

  /** Đối tượng mã khối dùng chung với BlockModes (khoá con được sinh một lần). */
  function createCipher(key) {
    const ks = keySchedule(key);
    return {
      name: 'DES', blockSize: 8, keySize: 8,
      encryptInto(src, sOff, dst, dOff) { cryptWords(src, sOff, dst, dOff, ks, false, null); },
      decryptInto(src, sOff, dst, dOff) { cryptWords(src, sOff, dst, dOff, ks, true, null); },
    };
  }

  /**
   * 3DES EDE (SP 800-67): C = E_K3(D_K2(E_K1(P))), P = D_K1(E_K2(D_K3(C))).
   * Khoá 24 byte = K1‖K2‖K3; khoá 16 byte = K1‖K2 với K3 = K1 (tuỳ chọn khoá 2).
   */
  function createTripleCipher(key) {
    checkKey(key, [16, 24]);
    const k1 = keySchedule(key.subarray(0, 8));
    const k2 = keySchedule(key.subarray(8, 16));
    const k3 = key.length === 24 ? keySchedule(key.subarray(16, 24)) : k1;
    const t = new Uint8Array(8);
    return {
      name: '3DES', blockSize: 8, keySize: key.length,
      encryptInto(src, sOff, dst, dOff) {
        cryptWords(src, sOff, t, 0, k1, false, null);
        cryptWords(t, 0, t, 0, k2, true, null);
        cryptWords(t, 0, dst, dOff, k3, false, null);
      },
      decryptInto(src, sOff, dst, dOff) {
        cryptWords(src, sOff, t, 0, k3, true, null);
        cryptWords(t, 0, t, 0, k2, false, null);
        cryptWords(t, 0, dst, dOff, k1, true, null);
      },
    };
  }

  function tripleEncryptBlock(block, key) {
    checkBlock(block);
    const out = new Uint8Array(8);
    createTripleCipher(key).encryptInto(block, 0, out, 0);
    return out;
  }
  function tripleDecryptBlock(block, key) {
    checkBlock(block);
    const out = new Uint8Array(8);
    createTripleCipher(key).decryptInto(block, 0, out, 0);
    return out;
  }

  // ---------- Khoá yếu và nửa yếu (FIPS 74, mục 3.6; NIST SP 800-67 mục 3.3.2) ----------
  const WEAK = ['0101010101010101', 'fefefefefefefefe', 'e0e0e0e0f1f1f1f1', '1f1f1f1f0e0e0e0e'];
  const SEMI_WEAK = [
    ['011f011f010e010e', '1f011f010e010e01'],
    ['01e001e001f101f1', 'e001e001f101f101'],
    ['01fe01fe01fe01fe', 'fe01fe01fe01fe01'],
    ['1fe01fe00ef10ef1', 'e01fe01ff10ef10e'],
    ['1ffe1ffe0efe0efe', 'fe1ffe1ffe0efe0e'],
    ['e0fee0fef1fef1fe', 'fee0fee0fef1fef1'],
  ];

  /** So sánh hai khoá sau khi bỏ bit chẵn lẻ (bit thấp nhất mỗi byte). */
  function sameIgnoringParity(key, hex) {
    for (let i = 0; i < 8; i++) {
      if ((key[i] & 0xfe) !== (parseInt(hex.substr(i * 2, 2), 16) & 0xfe)) return false;
    }
    return true;
  }

  /**
   * Phân loại khoá DES 8 byte: { weak, semiWeak, pair } với pair là khoá nửa yếu
   * đi cặp (mã hoá bằng khoá này rồi bằng khoá kia sẽ ra lại bản rõ).
   */
  function classifyKey(key) {
    checkKey(key, [8]);
    if (WEAK.some((h) => sameIgnoringParity(key, h))) return { weak: true, semiWeak: false, pair: null };
    for (const [a, b] of SEMI_WEAK) {
      if (sameIgnoringParity(key, a)) return { weak: false, semiWeak: true, pair: b };
      if (sameIgnoringParity(key, b)) return { weak: false, semiWeak: true, pair: a };
    }
    return { weak: false, semiWeak: false, pair: null };
  }

  return {
    BLOCK_SIZE: 8,
    TABLES: { IP, FP, E, P, PC1, PC2, SHIFTS, S },
    WEAK_KEYS: WEAK, SEMI_WEAK_PAIRS: SEMI_WEAK,
    keySchedule, subkeyHex, subkeyBinary,
    encryptBlock, decryptBlock, traceBlock, createCipher,
    createTripleCipher, tripleEncryptBlock, tripleDecryptBlock,
    classifyKey,
  };
});
