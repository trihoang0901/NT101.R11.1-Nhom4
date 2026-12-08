/*
 * Kiểm thử chế độ ECB, CBC, CTR (NIST SP 800-38A), đệm PKCS#7 và định dạng gói.
 * Chạy: node --test tests/modes.test.js
 */
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const AES = require('../des-aes/aes.js');
const DES = require('../des-aes/des.js');
const M = require('../des-aes/modes.js');

const h = (s) => Uint8Array.from(Buffer.from(s.replace(/\s/g, ''), 'hex'));
const x = (b) => Buffer.from(b).toString('hex');

// NIST SP 800-38A Phụ lục F: khoá AES-128 và 4 khối bản rõ dùng chung.
const KEY128 = h('2b7e151628aed2a6abf7158809cf4f3c');
const PT = h(`6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
              30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710`);

test('SP 800-38A F.1.1 ECB-AES128', () => {
  const c = AES.createCipher(KEY128);
  const expected = '3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf' +
    '43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4';
  assert.equal(x(M.ecbEncrypt(c, PT)), expected);
  assert.equal(x(M.ecbDecrypt(c, h(expected))), x(PT));
});

test('SP 800-38A F.2.1 CBC-AES128', () => {
  const c = AES.createCipher(KEY128);
  const iv = h('000102030405060708090a0b0c0d0e0f');
  const expected = '7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2' +
    '73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7';
  assert.equal(x(M.cbcEncrypt(c, iv, PT)), expected);
  assert.equal(x(M.cbcDecrypt(c, iv, h(expected))), x(PT));
});

test('SP 800-38A F.5.1 CTR-AES128', () => {
  const c = AES.createCipher(KEY128);
  const ctr0 = h('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');
  const expected = '874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff' +
    '5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee';
  assert.equal(x(M.ctr(c, ctr0, PT)), expected);
  assert.equal(x(M.ctr(c, ctr0, h(expected))), x(PT));
  assert.equal(x(ctr0), 'f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff', 'không được sửa bộ đếm của người gọi');
});

test('Bộ đếm CTR tăng như số nguyên cả khối và tràn về 0', () => {
  const a = h('00000000000000ff');
  M.incrementCounter(a);
  assert.equal(x(a), '0000000000000100');
  const b = h('ffffffffffffffffffffffffffffffff');
  M.incrementCounter(b);
  assert.equal(x(b), '00000000000000000000000000000000');
});

test('AES-128/192/256 với ECB, CBC, CTR khớp Node crypto ở nhiều độ dài', () => {
  for (const bits of [128, 192, 256]) {
    for (const len of [0, 1, 15, 16, 17, 1000]) {
      const key = crypto.randomBytes(bits / 8), iv = crypto.randomBytes(16), pt = crypto.randomBytes(len);
      const cipher = AES.createCipher(new Uint8Array(key));
      for (const [mode, nodeName, nodeIv] of [['ECB', `aes-${bits}-ecb`, null], ['CBC', `aes-${bits}-cbc`, iv], ['CTR', `aes-${bits}-ctr`, iv]]) {
        const nc = crypto.createCipheriv(nodeName, key, nodeIv);
        const expected = Buffer.concat([nc.update(pt), nc.final()]).toString('hex');
        const r = M.encrypt(cipher, mode, new Uint8Array(pt), { iv: new Uint8Array(iv) });
        assert.equal(x(r.ciphertext), expected, `${nodeName} độ dài ${len}`);
        assert.equal(x(r.packet), (mode === 'ECB' ? '' : iv.toString('hex')) + expected, `gói ${nodeName}`);
        assert.equal(x(M.decrypt(cipher, mode, r.packet).plaintext), pt.toString('hex'), `giải mã ${nodeName}`);
        if (mode === 'CTR') assert.equal(r.ciphertext.length, len, 'CTR không đệm');
        else assert.equal(r.ciphertext.length, (Math.floor(len / 16) + 1) * 16, 'PKCS#7 luôn thêm 1..16 byte');
      }
    }
  }
});

test('Xử lý theo đoạn (bất đồng bộ) cho kết quả giống xử lý một lần', async () => {
  const key = new Uint8Array(crypto.randomBytes(32));
  const pt = new Uint8Array(crypto.randomBytes(200000 + 7));
  const iv = new Uint8Array(crypto.randomBytes(16));
  for (const mode of ['ECB', 'CBC', 'CTR']) {
    const cipher = AES.createCipher(key);
    let calls = 0;
    const a = await M.encryptAsync(cipher, mode, pt, { iv }, () => { calls++; });
    const b = M.encrypt(cipher, mode, pt, { iv });
    assert.deepEqual(a.packet, b.packet, mode);
    assert.ok(calls >= 3, 'phải báo tiến độ nhiều lần');
    const d = await M.decryptAsync(cipher, mode, a.packet);
    assert.deepEqual(d.plaintext, pt);
  }
});

test('Khứ hồi ngẫu nhiên cho mọi thuật toán và chế độ, IV ngẫu nhiên mỗi lần', () => {
  const makers = [
    () => DES.createCipher(new Uint8Array(crypto.randomBytes(8))),
    () => DES.createTripleCipher(new Uint8Array(crypto.randomBytes(16))),
    () => DES.createTripleCipher(new Uint8Array(crypto.randomBytes(24))),
    () => AES.createCipher(new Uint8Array(crypto.randomBytes(16))),
    () => AES.createCipher(new Uint8Array(crypto.randomBytes(24))),
    () => AES.createCipher(new Uint8Array(crypto.randomBytes(32))),
  ];
  for (const make of makers) {
    for (const mode of M.MODES) {
      for (let i = 0; i < 10; i++) {
        const cipher = make();
        const pt = new Uint8Array(crypto.randomBytes(Math.floor(Math.random() * 100)));
        const r1 = M.encrypt(cipher, mode, pt);
        assert.equal(r1.iv.length, mode === 'ECB' ? 0 : cipher.blockSize);
        assert.deepEqual(M.decrypt(cipher, mode, r1.packet).plaintext, pt);
        if (mode !== 'ECB') {
          const r2 = M.encrypt(cipher, mode, pt);
          assert.notDeepEqual(r1.iv, r2.iv, 'IV phải khác nhau giữa các lần mã hoá');
        }
      }
    }
  }
});

test('Đệm PKCS#7: thêm đúng và bỏ đệm sai bị từ chối với cùng một thông điệp', () => {
  assert.equal(x(M.pkcs7Pad(h('aabbcc'), 8)), 'aabbcc0505050505');
  assert.equal(x(M.pkcs7Pad(new Uint8Array(0), 8)), '0808080808080808');
  assert.equal(x(M.pkcs7Unpad(h('aabbcc0505050505'), 8)), 'aabbcc');
  const bad = [
    h('aabbcc0505050500'), // byte cuối = 0
    h('aabbcc0505050509'), // lớn hơn kích thước khối
    h('aabbcc0505040505'), // byte đệm không đồng nhất
    h('aabbcc05050505'),   // không phải bội số khối
    new Uint8Array(0),
  ];
  for (const b of bad) {
    assert.throws(() => M.pkcs7Unpad(b, 8), (e) => e.message === M.PADDING_ERROR);
  }
});

test('Giải mã bằng khoá sai hoặc bản mã bị sửa bị từ chối khi đệm sai', () => {
  let rejected = 0;
  for (let i = 0; i < 50; i++) {
    const c1 = AES.createCipher(new Uint8Array(crypto.randomBytes(16)));
    const c2 = AES.createCipher(new Uint8Array(crypto.randomBytes(16)));
    const { packet } = M.encrypt(c1, 'CBC', new Uint8Array(crypto.randomBytes(20)));
    try { M.decrypt(c2, 'CBC', packet); } catch (e) { assert.equal(e.message, M.PADDING_ERROR); rejected++; }
  }
  // Khoá sai cho ra đệm hợp lệ ngẫu nhiên với xác suất khoảng 1/256 mỗi lần.
  assert.ok(rejected >= 45);
});

test('Gói sai độ dài, IV sai độ dài và chế độ lạ bị từ chối', () => {
  const c = AES.createCipher(new Uint8Array(16));
  assert.throws(() => M.decrypt(c, 'CBC', new Uint8Array(10)), /quá ngắn/);
  assert.throws(() => M.decrypt(c, 'CBC', new Uint8Array(16)), /bội số dương của 16 byte/);
  assert.throws(() => M.decrypt(c, 'CBC', new Uint8Array(40)), /bội số dương của 16 byte/);
  assert.throws(() => M.decrypt(c, 'ECB', new Uint8Array(0)), /bội số dương/);
  assert.throws(() => M.encrypt(c, 'CBC', new Uint8Array(3), { iv: new Uint8Array(8) }), /IV phải dài đúng 16 byte/);
  assert.throws(() => M.encrypt(c, 'OFB', new Uint8Array(3)), /không được hỗ trợ/);
  assert.throws(() => M.ecbEncrypt(c, new Uint8Array(17)), /bội số của 16 byte/);
  // CTR chấp nhận gói chỉ có bộ đếm (bản rõ rỗng).
  assert.equal(M.decrypt(c, 'CTR', new Uint8Array(16)).plaintext.length, 0);
});

test('Định dạng mật khẩu: PBKDF2-HMAC-SHA256 khớp Node và gói có tiền tố phiên bản', async () => {
  const salt = new Uint8Array(crypto.randomBytes(16));
  const key = M.deriveKey('mật khẩu bí mật', salt, 1000, 32);
  assert.equal(x(key), crypto.pbkdf2Sync(Buffer.from('mật khẩu bí mật', 'utf8'), salt, 1000, 32, 'sha256').toString('hex'));

  const make = (k) => AES.createCipher(k);
  const pt = new Uint8Array(crypto.randomBytes(33));
  const enc = await M.encryptWithPassword(make, 32, 'CBC', 'mật khẩu bí mật', pt, { iterations: 1000 });
  const p = enc.packet;
  assert.equal(Buffer.from(p.subarray(0, 3)).toString('latin1'), 'PBK');
  assert.equal(p[3], 1);
  assert.equal(Buffer.from(p.subarray(4, 8)).readUInt32BE(0), 1000);
  assert.deepEqual(p.subarray(8, 24), enc.salt);
  assert.deepEqual(p.subarray(24, 40), enc.iv);
  assert.equal(p.length, 24 + 16 + 48);
  // Đối chiếu phần thân với Node: khoá dẫn xuất + AES-256-CBC.
  const nodeKey = crypto.pbkdf2Sync(Buffer.from('mật khẩu bí mật', 'utf8'), enc.salt, 1000, 32, 'sha256');
  const nc = crypto.createCipheriv('aes-256-cbc', nodeKey, enc.iv);
  assert.equal(x(p.subarray(40)), Buffer.concat([nc.update(pt), nc.final()]).toString('hex'));

  const dec = await M.decryptWithPassword(make, 32, 'CBC', 'mật khẩu bí mật', p);
  assert.deepEqual(dec.plaintext, pt);
  assert.equal(dec.iterations, 1000);

  // Mật khẩu sai: hầu như luôn sai đệm; nếu tình cờ đệm hợp lệ (xác suất ~1/256) thì bản rõ phải khác.
  try {
    const wrong = await M.decryptWithPassword(make, 32, 'CBC', 'sai mật khẩu', p);
    assert.notDeepEqual(wrong.plaintext, pt);
  } catch (e) {
    assert.equal(e.message, M.PADDING_ERROR);
  }
  const tampered = p.slice(); tampered[0] = 0x51;
  await assert.rejects(M.decryptWithPassword(make, 32, 'CBC', 'x', tampered), /tiền tố "PBK"/);
  const badVer = p.slice(); badVer[3] = 2;
  await assert.rejects(M.decryptWithPassword(make, 32, 'CBC', 'x', badVer), /Phiên bản định dạng 2/);
  const badIter = p.slice(); badIter.set([0xff, 0xff, 0xff, 0xff], 4);
  await assert.rejects(M.decryptWithPassword(make, 32, 'CBC', 'x', badIter), /ngoài khoảng cho phép/);
  await assert.rejects(M.encryptWithPassword(make, 32, 'CBC', '', pt, { iterations: 10 }), /Mật khẩu không được để trống/);
  await assert.rejects(M.encryptWithPassword(make, 32, 'CBC', 'a', pt, { iterations: 0 }), /Số vòng PBKDF2/);
  await assert.rejects(M.encryptWithPassword(make, 32, 'CBC', 'a', pt, { iterations: 1.5 }), /Số vòng PBKDF2/);
});

test('Mật khẩu với 3DES và CTR: khứ hồi, khoá dẫn xuất đủ 24 byte', async () => {
  const make = (k) => DES.createTripleCipher(k);
  const pt = new Uint8Array(crypto.randomBytes(77));
  const enc = await M.encryptWithPassword(make, 24, 'CTR', 'p@ss', pt, { iterations: 500 });
  assert.equal(enc.key.length, 24);
  assert.equal(enc.packet.length, 24 + 8 + 77);
  const dec = await M.decryptWithPassword(make, 24, 'CTR', 'p@ss', enc.packet);
  assert.deepEqual(dec.plaintext, pt);
});
