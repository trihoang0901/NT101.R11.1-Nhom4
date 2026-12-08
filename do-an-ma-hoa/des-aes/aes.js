/*
 * AES-128/192/256 theo FIPS 197. Cài đặt từ đầu theo đúng các phép biến đổi
 * SubBytes, ShiftRows, MixColumns, AddRoundKey (và các phép nghịch) để minh hoạ.
 * Trình duyệt: window.AES. Node: require('./aes.js').
 *
 * Trạng thái 4×4 lưu thành 16 byte theo thứ tự cột: s[r + 4c] = in[r + 4c]
 * (FIPS 197 mục 3.4), r là hàng, c là cột.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.AES = api;
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------- Trường GF(2^8) với đa thức m(x) = x^8 + x^4 + x^3 + x + 1 ----------
  function xtime(b) { return ((b << 1) ^ (b & 0x80 ? 0x1b : 0)) & 0xff; }
  function gmul(a, b) {
    let p = 0;
    while (b) {
      if (b & 1) p ^= a;
      a = xtime(a);
      b >>= 1;
    }
    return p;
  }

  /*
   * Sinh S-box (FIPS 197 mục 5.1.1): lấy nghịch đảo nhân trong GF(2^8)
   * (0 ánh xạ về 0) rồi áp dụng phép biến đổi affine với hằng số 0x63.
   * Dùng bảng log/mũ theo phần tử sinh 3 để tính nghịch đảo.
   */
  const EXP = new Uint8Array(256), LOG = new Uint8Array(256);
  for (let i = 0, x = 1; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x = gmul(x, 3);
  }
  const SBOX = new Uint8Array(256), INV_SBOX = new Uint8Array(256);
  for (let a = 0; a < 256; a++) {
    const inv = a === 0 ? 0 : EXP[(255 - LOG[a]) % 255];
    let s = inv;
    for (let k = 1; k <= 4; k++) s ^= ((inv << k) | (inv >> (8 - k))) & 0xff;
    s ^= 0x63;
    SBOX[a] = s;
    INV_SBOX[s] = a;
  }

  // Bảng nhân sẵn cho MixColumns và InvMixColumns.
  const M2 = new Uint8Array(256), M3 = new Uint8Array(256), M9 = new Uint8Array(256),
    M11 = new Uint8Array(256), M13 = new Uint8Array(256), M14 = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    M2[i] = gmul(i, 2); M3[i] = gmul(i, 3); M9[i] = gmul(i, 9);
    M11[i] = gmul(i, 11); M13[i] = gmul(i, 13); M14[i] = gmul(i, 14);
  }

  // ---------- Các phép biến đổi trên trạng thái (thực hiện tại chỗ) ----------
  function subBytes(s) { for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]]; }
  function invSubBytes(s) { for (let i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]]; }

  /** Hàng r dịch vòng sang trái r vị trí: s'[r][c] = s[r][(c + r) mod 4]. */
  function shiftRows(s) {
    let t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
  }
  function invShiftRows(s) {
    let t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
  }

  /** Mỗi cột nhân với đa thức cố định a(x) = {03}x^3 + {01}x^2 + {01}x + {02}. */
  function mixColumns(s) {
    for (let c = 0; c < 16; c += 4) {
      const a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3];
      s[c] = M2[a0] ^ M3[a1] ^ a2 ^ a3;
      s[c + 1] = a0 ^ M2[a1] ^ M3[a2] ^ a3;
      s[c + 2] = a0 ^ a1 ^ M2[a2] ^ M3[a3];
      s[c + 3] = M3[a0] ^ a1 ^ a2 ^ M2[a3];
    }
  }
  /** Nhân với a^-1(x) = {0b}x^3 + {0d}x^2 + {09}x + {0e}. */
  function invMixColumns(s) {
    for (let c = 0; c < 16; c += 4) {
      const a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3];
      s[c] = M14[a0] ^ M11[a1] ^ M13[a2] ^ M9[a3];
      s[c + 1] = M9[a0] ^ M14[a1] ^ M11[a2] ^ M13[a3];
      s[c + 2] = M13[a0] ^ M9[a1] ^ M14[a2] ^ M11[a3];
      s[c + 3] = M11[a0] ^ M13[a1] ^ M9[a2] ^ M14[a3];
    }
  }

  function addRoundKey(s, w, round) {
    const off = round * 16;
    for (let i = 0; i < 16; i++) s[i] ^= w[off + i];
  }

  // ---------- Mở rộng khoá (FIPS 197 mục 5.2) ----------
  function checkKey(key) {
    if (!(key instanceof Uint8Array)) throw new Error('Khoá phải là mảng byte (Uint8Array).');
    if (key.length !== 16 && key.length !== 24 && key.length !== 32) {
      throw new Error(`Khoá AES phải dài 16, 24 hoặc 32 byte (32, 48 hoặc 64 ký tự hex), nhận được ${key.length} byte.`);
    }
  }

  /** Trả về mảng byte w gồm 4(Nr+1) từ 4 byte; khoá vòng r là w[16r .. 16r+15]. */
  function expandKey(key) {
    checkKey(key);
    const Nk = key.length / 4, Nr = Nk + 6, total = 4 * (Nr + 1);
    const w = new Uint8Array(total * 4);
    w.set(key);
    let rcon = 1;
    const t = new Uint8Array(4);
    for (let i = Nk; i < total; i++) {
      for (let j = 0; j < 4; j++) t[j] = w[(i - 1) * 4 + j];
      if (i % Nk === 0) {
        // RotWord, SubWord, rồi XOR với Rcon[i/Nk] = {rcon, 00, 00, 00}.
        const t0 = t[0];
        t[0] = SBOX[t[1]] ^ rcon; t[1] = SBOX[t[2]]; t[2] = SBOX[t[3]]; t[3] = SBOX[t0];
        rcon = xtime(rcon);
      } else if (Nk > 6 && i % Nk === 4) {
        for (let j = 0; j < 4; j++) t[j] = SBOX[t[j]];
      }
      for (let j = 0; j < 4; j++) w[i * 4 + j] = w[(i - Nk) * 4 + j] ^ t[j];
    }
    return { w, Nr, Nk };
  }

  function checkBlock(block) {
    if (!(block instanceof Uint8Array) || block.length !== 16) throw new Error('Khối AES phải dài đúng 16 byte (128 bit).');
  }

  function encryptState(s, ks) {
    const { w, Nr } = ks;
    addRoundKey(s, w, 0);
    for (let r = 1; r < Nr; r++) {
      subBytes(s); shiftRows(s); mixColumns(s); addRoundKey(s, w, r);
    }
    subBytes(s); shiftRows(s); addRoundKey(s, w, Nr);
  }

  /** Giải mã theo InvCipher (FIPS 197 mục 5.3). */
  function decryptState(s, ks) {
    const { w, Nr } = ks;
    addRoundKey(s, w, Nr);
    for (let r = Nr - 1; r >= 1; r--) {
      invShiftRows(s); invSubBytes(s); addRoundKey(s, w, r); invMixColumns(s);
    }
    invShiftRows(s); invSubBytes(s); addRoundKey(s, w, 0);
  }

  function encryptBlock(block, key) {
    checkBlock(block);
    const s = block.slice();
    encryptState(s, expandKey(key));
    return s;
  }

  function decryptBlock(block, key) {
    checkBlock(block);
    const s = block.slice();
    decryptState(s, expandKey(key));
    return s;
  }

  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

  /**
   * Mã hoá một khối và ghi lại trạng thái sau từng bước, đặt tên như FIPS 197
   * Phụ lục C: round[0] có input, k_sch; round[1..Nr-1] có start, s_box, s_row,
   * m_col, k_sch; round[Nr] có start, s_box, s_row, k_sch, output.
   * Mỗi trạng thái là Uint8Array 16 byte (thứ tự cột).
   */
  function traceBlock(block, key) {
    checkBlock(block);
    const ks = expandKey(key);
    const { w, Nr, Nk } = ks;
    const roundKey = (r) => w.slice(r * 16, r * 16 + 16);
    const s = block.slice();
    const rounds = [{ round: 0, input: s.slice(), k_sch: roundKey(0) }];
    addRoundKey(s, w, 0);
    for (let r = 1; r <= Nr; r++) {
      const step = { round: r, start: s.slice() };
      subBytes(s); step.s_box = s.slice();
      shiftRows(s); step.s_row = s.slice();
      if (r < Nr) { mixColumns(s); step.m_col = s.slice(); }
      step.k_sch = roundKey(r);
      addRoundKey(s, w, r);
      if (r === Nr) step.output = s.slice();
      rounds.push(step);
    }
    const words = [];
    for (let i = 0; i < w.length / 4; i++) words.push(hex(w.subarray(i * 4, i * 4 + 4)));
    return {
      Nk, Nr,
      roundKeys: Array.from({ length: Nr + 1 }, (_, r) => roundKey(r)),
      words,
      rounds,
      output: s.slice(),
    };
  }

  /** Đối tượng mã khối dùng chung với BlockModes (khoá được mở rộng một lần). */
  function createCipher(key) {
    const ks = expandKey(key);
    const s = new Uint8Array(16);
    return {
      name: 'AES-' + key.length * 8, blockSize: 16, keySize: key.length,
      encryptInto(src, sOff, dst, dOff) {
        for (let i = 0; i < 16; i++) s[i] = src[sOff + i];
        encryptState(s, ks);
        dst.set(s, dOff);
      },
      decryptInto(src, sOff, dst, dOff) {
        for (let i = 0; i < 16; i++) s[i] = src[sOff + i];
        decryptState(s, ks);
        dst.set(s, dOff);
      },
    };
  }

  return {
    BLOCK_SIZE: 16,
    SBOX, INV_SBOX,
    gmul, expandKey,
    subBytes, invSubBytes, shiftRows, invShiftRows, mixColumns, invMixColumns,
    encryptBlock, decryptBlock, traceBlock, createCipher,
    toHex: hex,
  };
});
