/*
 * Kiểm thử DES (FIPS 46-3) và 3DES EDE (NIST SP 800-67).
 * Chạy: node --test tests/des.test.js
 */
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const DES = require('../des-aes/des.js');
const Modes = require('../des-aes/modes.js');

const h = (s) => Uint8Array.from(Buffer.from(s.replace(/\s/g, ''), 'hex'));
const x = (b) => Buffer.from(b).toString('hex');

test('Ví dụ kinh điển: khoá 133457799BBCDFF1, bản rõ 0123456789ABCDEF ra 85E813540F0AB405', () => {
  // Nguồn: J. Orlin Grabbe, "The DES Algorithm Illustrated" (ví dụ chạy tay đầy đủ theo FIPS 46-3).
  const key = h('133457799BBCDFF1');
  const pt = h('0123456789ABCDEF');
  assert.equal(x(DES.encryptBlock(pt, key)), '85e813540f0ab405');
  assert.equal(x(DES.decryptBlock(h('85E813540F0AB405'), key)), '0123456789abcdef');
});

test('Khoá con K1 và K16 cùng các giá trị trung gian của ví dụ Grabbe', () => {
  const t = DES.traceBlock(h('0123456789ABCDEF'), h('133457799BBCDFF1'));
  assert.equal(t.subkeys.length, 16);
  assert.equal(t.subkeys[0].bin, '000110 110000 001011 101111 111111 000111 000001 110010');
  assert.equal(t.subkeys[15].bin, '110010 110011 110110 001011 000011 100001 011111 110101');
  // IP = 1100 1100 0000 0000 1100 1100 1111 1111 1111 0000 1010 1010 1111 0000 1010 1010
  assert.equal(t.ip, 'cc00ccfff0aaf0aa');
  assert.equal(t.rounds[0].L, 'cc00ccff');
  assert.equal(t.rounds[0].R, 'f0aaf0aa');
  // R1 = 1110 1111 0100 1010 0110 0101 0100 0100
  assert.equal(t.rounds[1].R, 'ef4a6544');
  assert.equal(t.rounds[1].L, 'f0aaf0aa');
  // R16 L16 = 00001010 01001100 11011001 10010101 01000011 01000010 00110010 00110100
  assert.equal(t.preoutput, '0a4cd99543423234');
  assert.equal(t.output, '85e813540f0ab405');
  assert.equal(t.rounds.length, 17);
});

test('Các vector NIST cho DES', () => {
  // Nguồn: NIST SP 800-17, Bảng A.1 (Variable Plaintext KAT) và Bảng A.2 (Variable Key KAT),
  // khoá/bản rõ còn lại theo FIPS 81 Phụ lục B ("Now is the time for all ").
  const vectors = [
    ['0101010101010101', '8000000000000000', '95f8a5e5dd31d900'],
    ['0101010101010101', '4000000000000000', 'dd7f121ca5015619'],
    ['0101010101010101', '0000000000000001', '166b40b44aba4bd6'],
    ['8001010101010101', '0000000000000000', '95a8d72813daa94d'],
    ['4001010101010101', '0000000000000000', '0eec1487dd8c26d5'],
    ['0123456789abcdef', '4e6f772069732074', '3fa40e8a984d4815'],
    ['0e329232ea6d0d73', '8787878787878787', '0000000000000000'],
  ];
  for (const [k, p, c] of vectors) {
    assert.equal(x(DES.encryptBlock(h(p), h(k))), c, `khoá ${k}, bản rõ ${p}`);
    assert.equal(x(DES.decryptBlock(h(c), h(k))), p, `giải mã khoá ${k}`);
  }
});

test('Bảng FP là nghịch đảo của IP', () => {
  const { IP, FP } = DES.TABLES;
  for (let i = 0; i < 64; i++) assert.equal(IP[FP[i] - 1], i + 1);
});

test('Bit chẵn lẻ của khoá bị bỏ qua', () => {
  const pt = crypto.randomBytes(8);
  const key = new Uint8Array(crypto.randomBytes(8));
  const flipped = key.map((b) => b ^ 1);
  assert.deepEqual(DES.encryptBlock(pt, key), DES.encryptBlock(pt, flipped));
});

test('Khứ hồi ngẫu nhiên cho DES một khối', () => {
  for (let i = 0; i < 200; i++) {
    const key = new Uint8Array(crypto.randomBytes(8));
    const pt = new Uint8Array(crypto.randomBytes(8));
    assert.deepEqual(DES.decryptBlock(DES.encryptBlock(pt, key), key), pt);
  }
});

test('Phát hiện khoá yếu và nửa yếu', () => {
  for (const w of DES.WEAK_KEYS) {
    const c = DES.classifyKey(h(w));
    assert.equal(c.weak, true, w);
    // Khoá yếu: mã hoá hai lần ra lại bản rõ.
    const pt = new Uint8Array(crypto.randomBytes(8));
    assert.deepEqual(DES.encryptBlock(DES.encryptBlock(pt, h(w)), h(w)), pt);
  }
  // Khoá yếu có bit chẵn lẻ khác vẫn bị phát hiện.
  assert.equal(DES.classifyKey(h('0000000000000000')).weak, true);
  for (const [a, b] of DES.SEMI_WEAK_PAIRS) {
    assert.equal(DES.classifyKey(h(a)).semiWeak, true, a);
    assert.equal(DES.classifyKey(h(a)).pair, b);
    assert.equal(DES.classifyKey(h(b)).pair, a);
    // Cặp nửa yếu: E_k2(E_k1(P)) = P.
    const pt = new Uint8Array(crypto.randomBytes(8));
    assert.deepEqual(DES.encryptBlock(DES.encryptBlock(pt, h(a)), h(b)), pt);
  }
  const normal = DES.classifyKey(h('133457799BBCDFF1'));
  assert.equal(normal.weak || normal.semiWeak, false);
});

test('3DES một khối khớp Node crypto (des-ede3 và des-ede)', () => {
  for (let i = 0; i < 50; i++) {
    const k24 = crypto.randomBytes(24), k16 = crypto.randomBytes(16), pt = crypto.randomBytes(8);
    const c3 = crypto.createCipheriv('des-ede3', k24, null).setAutoPadding(false).update(pt);
    assert.equal(x(DES.tripleEncryptBlock(new Uint8Array(pt), new Uint8Array(k24))), x(c3));
    assert.equal(x(DES.tripleDecryptBlock(new Uint8Array(c3), new Uint8Array(k24))), x(pt));
    const c2 = crypto.createCipheriv('des-ede', k16, null).setAutoPadding(false).update(pt);
    assert.equal(x(DES.tripleEncryptBlock(new Uint8Array(pt), new Uint8Array(k16))), x(c2));
  }
});

test('DES đơn khớp Node crypto (des-ede và des-ede-cbc với K1 = K2 tương đương DES đơn)', () => {
  // OpenSSL 3 không còn bật 'des-ecb' mặc định; với khoá K‖K, EDE tính E_K(D_K(E_K(P))) = E_K(P).
  for (let i = 0; i < 300; i++) {
    const k = crypto.randomBytes(8), pt = crypto.randomBytes(8);
    const c = crypto.createCipheriv('des-ede', Buffer.concat([k, k]), null).setAutoPadding(false).update(pt);
    assert.equal(x(DES.encryptBlock(new Uint8Array(pt), new Uint8Array(k))), x(c));
    assert.equal(x(DES.decryptBlock(new Uint8Array(c), new Uint8Array(k))), x(pt));
  }
  for (const len of [0, 1, 7, 8, 9, 15, 16, 17, 1000]) {
    const k = crypto.randomBytes(8), iv = crypto.randomBytes(8), pt = crypto.randomBytes(len);
    const nc = crypto.createCipheriv('des-ede-cbc', Buffer.concat([k, k]), iv);
    const expected = Buffer.concat([nc.update(pt), nc.final()]).toString('hex');
    const cipher = DES.createCipher(new Uint8Array(k));
    const r = Modes.encrypt(cipher, 'CBC', new Uint8Array(pt), { iv: new Uint8Array(iv) });
    assert.equal(x(r.ciphertext), expected, `DES-CBC độ dài ${len}`);
    assert.equal(x(Modes.decrypt(cipher, 'CBC', r.packet).plaintext), pt.toString('hex'));
  }
});

test('3DES với K1 = K2 = K3 suy biến thành DES đơn', () => {
  const k = h('133457799BBCDFF1');
  const k24 = new Uint8Array([...k, ...k, ...k]);
  assert.equal(x(DES.tripleEncryptBlock(h('0123456789ABCDEF'), k24)), '85e813540f0ab405');
});

test('3DES-CBC và 3DES-ECB khớp Node crypto với nhiều độ dài dữ liệu', () => {
  for (const len of [0, 1, 7, 8, 9, 15, 16, 17, 1000]) {
    const key = crypto.randomBytes(24), iv = crypto.randomBytes(8), pt = crypto.randomBytes(len);
    const cipher = DES.createTripleCipher(new Uint8Array(key));
    const c = crypto.createCipheriv('des-ede3-cbc', key, iv);
    const expected = Buffer.concat([c.update(pt), c.final()]);
    const ours = Modes.encrypt(cipher, 'CBC', new Uint8Array(pt), { iv: new Uint8Array(iv) });
    assert.equal(x(ours.ciphertext), expected.toString('hex'), `CBC độ dài ${len}`);
    assert.equal(x(ours.packet), x(iv) + expected.toString('hex'));
    assert.equal(x(Modes.decrypt(cipher, 'CBC', ours.packet).plaintext), pt.toString('hex'));

    const e = crypto.createCipheriv('des-ede3-ecb', key, null);
    const expEcb = Buffer.concat([e.update(pt), e.final()]);
    assert.equal(x(Modes.encrypt(cipher, 'ECB', new Uint8Array(pt)).packet), expEcb.toString('hex'), `ECB độ dài ${len}`);
  }
});

test('Khoá sai độ dài và khối sai độ dài bị từ chối', () => {
  assert.throws(() => DES.encryptBlock(new Uint8Array(8), new Uint8Array(7)), /Khoá DES phải dài 8 byte/);
  assert.throws(() => DES.createCipher(new Uint8Array(16)), /Khoá DES phải dài 8 byte/);
  assert.throws(() => DES.createTripleCipher(new Uint8Array(8)), /Khoá 3DES phải dài 16 byte .* hoặc 24 byte/);
  assert.throws(() => DES.createTripleCipher(new Uint8Array(32)), /3DES/);
  assert.throws(() => DES.encryptBlock(new Uint8Array(7), new Uint8Array(8)), /Khối DES phải dài đúng 8 byte/);
  assert.throws(() => DES.encryptBlock('0123', new Uint8Array(8)), /Khối DES/);
  assert.throws(() => DES.encryptBlock(new Uint8Array(8), 'abcdefgh'), /mảng byte/);
});
