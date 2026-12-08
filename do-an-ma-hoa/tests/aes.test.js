/*
 * Kiểm thử AES-128/192/256 theo FIPS 197.
 * Chạy: node --test tests/aes.test.js
 */
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const AES = require('../des-aes/aes.js');

const h = (s) => Uint8Array.from(Buffer.from(s.replace(/\s/g, ''), 'hex'));
const x = (b) => Buffer.from(b).toString('hex');

test('S-box sinh ra khớp các giá trị trong FIPS 197 Hình 7 và là hoán vị', () => {
  assert.equal(AES.SBOX[0x00], 0x63);
  assert.equal(AES.SBOX[0x01], 0x7c);
  assert.equal(AES.SBOX[0x53], 0xed); // ví dụ trong FIPS 197 mục 5.1.1
  assert.equal(AES.SBOX[0xff], 0x16);
  assert.equal(new Set(AES.SBOX).size, 256);
  for (let i = 0; i < 256; i++) assert.equal(AES.INV_SBOX[AES.SBOX[i]], i);
});

test('Phép nhân GF(2^8) theo FIPS 197 mục 4.2: {57}·{83} = {c1}, {57}·{13} = {fe}', () => {
  assert.equal(AES.gmul(0x57, 0x83), 0xc1);
  assert.equal(AES.gmul(0x57, 0x13), 0xfe);
});

test('Mở rộng khoá theo FIPS 197 Phụ lục A', () => {
  // A.1: khoá 2b7e151628aed2a6abf7158809cf4f3c, w[4] = a0fafe17, w[43] = b6630ca6.
  const t128 = AES.traceBlock(new Uint8Array(16), h('2b7e151628aed2a6abf7158809cf4f3c'));
  assert.equal(t128.words.length, 44);
  assert.equal(t128.words[4], 'a0fafe17');
  assert.equal(t128.words[43], 'b6630ca6');
  // A.2: khoá 8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b, w[51] = 01002202.
  const t192 = AES.traceBlock(new Uint8Array(16), h('8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b'));
  assert.equal(t192.words.length, 52);
  assert.equal(t192.words[6], 'fe0c91f7');
  assert.equal(t192.words[51], '01002202');
  // A.3: khoá 603deb10...0914dff4, w[8] = 9ba35411, w[59] = 706c631e.
  const t256 = AES.traceBlock(new Uint8Array(16), h('603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4'));
  assert.equal(t256.words.length, 60);
  assert.equal(t256.words[8], '9ba35411');
  assert.equal(t256.words[12], 'a8b09c1a');
  assert.equal(t256.words[59], '706c631e');
});

test('Ví dụ FIPS 197 Phụ lục B: trace vòng 1 và kết quả cuối', () => {
  const t = AES.traceBlock(h('3243f6a8885a308d313198a2e0370734'), h('2b7e151628aed2a6abf7158809cf4f3c'));
  assert.equal(t.Nr, 10);
  assert.equal(x(t.rounds[0].input), '3243f6a8885a308d313198a2e0370734');
  assert.equal(x(t.rounds[0].k_sch), '2b7e151628aed2a6abf7158809cf4f3c');
  const r1 = t.rounds[1];
  assert.equal(x(r1.start), '193de3bea0f4e22b9ac68d2ae9f84808');
  assert.equal(x(r1.s_box), 'd42711aee0bf98f1b8b45de51e415230');
  assert.equal(x(r1.s_row), 'd4bf5d30e0b452aeb84111f11e2798e5');
  assert.equal(x(r1.m_col), '046681e5e0cb199a48f8d37a2806264c');
  assert.equal(x(r1.k_sch), 'a0fafe1788542cb123a339392a6c7605');
  assert.equal(x(t.rounds[2].start), 'a49c7ff2689f352b6b5bea43026a5049');
  assert.equal(x(t.rounds[10].k_sch), 'd014f9a8c9ee2589e13f0cc8b6630ca6');
  assert.equal(t.rounds[10].m_col, undefined, 'vòng cuối không có MixColumns');
  assert.equal(x(t.rounds[10].output), '3925841d02dc09fbdc118597196a0b32');
  assert.equal(x(t.output), '3925841d02dc09fbdc118597196a0b32');
  assert.equal(x(AES.encryptBlock(h('3243f6a8885a308d313198a2e0370734'), h('2b7e151628aed2a6abf7158809cf4f3c'))), '3925841d02dc09fbdc118597196a0b32');
});

test('FIPS 197 Phụ lục C.1, C.2, C.3 (AES-128/192/256)', () => {
  const pt = h('00112233445566778899aabbccddeeff');
  const cases = [
    ['000102030405060708090a0b0c0d0e0f', '69c4e0d86a7b0430d8cdb78070b4c55a', 10],
    ['000102030405060708090a0b0c0d0e0f1011121314151617', 'dda97ca4864cdfe06eaf70a0ec0d7191', 12],
    ['000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', '8ea2b7ca516745bfeafc49904b496089', 14],
  ];
  for (const [k, c, nr] of cases) {
    assert.equal(x(AES.encryptBlock(pt, h(k))), c, `mã hoá với khoá ${k.length * 4} bit`);
    assert.equal(x(AES.decryptBlock(h(c), h(k))), x(pt), `giải mã với khoá ${k.length * 4} bit`);
    const t = AES.traceBlock(pt, h(k));
    assert.equal(t.Nr, nr);
    assert.equal(t.rounds.length, nr + 1);
    assert.equal(t.roundKeys.length, nr + 1);
    assert.equal(x(t.output), c);
  }
});

test('FIPS 197 Phụ lục C.1: các bước của vòng 1', () => {
  const t = AES.traceBlock(h('00112233445566778899aabbccddeeff'), h('000102030405060708090a0b0c0d0e0f'));
  const r1 = t.rounds[1];
  assert.equal(x(r1.start), '00102030405060708090a0b0c0d0e0f0');
  assert.equal(x(r1.s_box), '63cab7040953d051cd60e0e7ba70e18c');
  assert.equal(x(r1.s_row), '6353e08c0960e104cd70b751bacad0e7');
  assert.equal(x(r1.m_col), '5f72641557f5bc92f7be3b291db9f91a');
  assert.equal(x(r1.k_sch), 'd6aa74fdd2af72fadaa678f1d6ab76fe');
  assert.equal(x(t.rounds[2].start), '89d810e8855ace682d1843d8cb128fe4');
});

test('Các phép biến đổi và phép nghịch của chúng triệt tiêu nhau', () => {
  for (let i = 0; i < 50; i++) {
    const s = new Uint8Array(crypto.randomBytes(16));
    const a = s.slice();
    AES.subBytes(a); AES.invSubBytes(a); assert.deepEqual(a, s);
    AES.shiftRows(a); AES.invShiftRows(a); assert.deepEqual(a, s);
    AES.mixColumns(a); AES.invMixColumns(a); assert.deepEqual(a, s);
  }
});

test('Một khối khớp Node crypto (aes-*-ecb) với khoá và dữ liệu ngẫu nhiên', () => {
  for (const bits of [128, 192, 256]) {
    for (let i = 0; i < 40; i++) {
      const key = crypto.randomBytes(bits / 8), pt = crypto.randomBytes(16);
      const c = crypto.createCipheriv(`aes-${bits}-ecb`, key, null).setAutoPadding(false).update(pt);
      assert.equal(x(AES.encryptBlock(new Uint8Array(pt), new Uint8Array(key))), x(c));
      assert.equal(x(AES.decryptBlock(new Uint8Array(c), new Uint8Array(key))), x(pt));
    }
  }
});

test('Khoá sai độ dài và khối sai độ dài bị từ chối', () => {
  for (const n of [0, 8, 15, 17, 20, 31, 33, 64]) {
    assert.throws(() => AES.encryptBlock(new Uint8Array(16), new Uint8Array(n)), /Khoá AES phải dài 16, 24 hoặc 32 byte/);
  }
  assert.throws(() => AES.createCipher(new Uint8Array(10)), /Khoá AES/);
  assert.throws(() => AES.encryptBlock(new Uint8Array(15), new Uint8Array(16)), /Khối AES phải dài đúng 16 byte/);
  assert.throws(() => AES.decryptBlock(new Uint8Array(17), new Uint8Array(16)), /Khối AES/);
  assert.throws(() => AES.encryptBlock(new Uint8Array(16), [1, 2, 3]), /mảng byte/);
});
