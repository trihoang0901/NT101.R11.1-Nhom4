/*
 * Kiểm thử lõi RSA (rsa/rsa.js). Chạy: node --test tests/rsa.test.js
 * Nguồn vector:
 *  - Ví dụ RSA kinh điển (Wikipedia "RSA (cryptosystem)", mục Example): p = 61, q = 53, e = 17,
 *    n = 3233, φ(n) = 3120, d = 2753 (theo φ), λ(n) = 780, d = 413 (theo λ), m = 65 → c = 2790.
 *  - W. Stallings, "Cryptography and Network Security", ví dụ RSA: p = 17, q = 11, e = 7,
 *    n = 187, d = 23, M = 88 → C = 11.
 *  - RFC 8017 (PKCS #1 v2.2) §7.1, §7.2 và Phụ lục A.1: kiểm tra chéo với module crypto của Node (OpenSSL).
 *  - Số Carmichael 561, 1105, 41041 (OEIS A002997); số nguyên tố Mersenne 2^61 − 1, 2^89 − 1, 2^127 − 1.
 */
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const Bytes = require('../assets/js/bytes.js');
const RSA = require('../rsa/rsa.js');

const enc = (s) => Bytes.utf8Encode(s);
const dec = (b) => Bytes.utf8Decode(b);
const bufToU8 = (b) => new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
const b64uToBig = (s) => Bytes.toBigInt(Bytes.fromBase64(s));

// Sinh sẵn một vài khoá để dùng chung (512/1024 bit cho nhanh).
let key1024, key512, key1024Other;
test.before(async () => {
  key1024 = await RSA.generateKeyPair(1024);
  key512 = await RSA.generateKeyPair(512);
  key1024Other = await RSA.generateKeyPair(1024);
});

test('số học: gcd, lcm, modInverse, egcd có trace', () => {
  assert.equal(RSA.gcd(3120n, 17n), 1n);
  assert.equal(RSA.gcd(48, 18), 6n);
  assert.equal(RSA.lcm(60n, 52n), 780n);
  assert.equal(RSA.modInverse(17n, 3120n), 2753n);
  assert.equal(RSA.modInverse(17n, 780n), 413n);
  assert.throws(() => RSA.modInverse(6n, 9n), /nghịch đảo/);
  const r = RSA.egcd(3120n, 17n, { trace: true });
  assert.equal(r.g, 1n);
  assert.equal(3120n * r.x + 17n * r.y, 1n);
  // Mọi dòng của bảng thoả bất biến r_i = s_i·a + t_i·b.
  for (const row of r.steps) assert.equal(row.s * 3120n + row.t * 17n, row.r);
  assert.equal(r.steps[r.steps.length - 1].r, 0n);
});

test('modPow: khớp với trace và với phép luỹ thừa của Node', () => {
  assert.equal(RSA.modPow(65n, 17n, 3233n), 2790n);
  assert.equal(RSA.modPow(2790n, 2753n, 3233n), 65n);
  assert.equal(RSA.modPow(5n, 0n, 7n), 1n);
  assert.equal(RSA.modPow(5n, 3n, 1n), 0n);
  const t = RSA.modPow(65n, 17n, 3233n, { trace: true });
  assert.equal(t.result, 2790n);
  assert.equal(t.bits, '10001');
  assert.equal(t.steps.length, 5);
  for (let i = 0; i < 100; i++) {
    const m = RSA.randomBigInt(256) | 1n;
    const b = RSA.randomBigInt(300);
    const e = RSA.randomBigInt(1 + i * 5);
    assert.equal(RSA.modPow(b, e, m), RSA.modPow(b, e, m, { trace: true }).result);
  }
  assert.throws(() => RSA.modPow(2n, -1n, 5n), /âm/);
  assert.throws(() => RSA.modPow(2n, 3n, 0n), /dương/);
});

test('ví dụ sách giáo khoa p = 61, q = 53, e = 17 (Wikipedia) và p = 17, q = 11, e = 7 (Stallings)', () => {
  const k = RSA.learnKey(61, 53, 17);
  assert.equal(k.n, 3233n);
  assert.equal(k.phi, 3120n);
  assert.equal(k.lambda, 780n);
  assert.equal(k.dPhi, 2753n);
  assert.equal(k.d, 413n);
  assert.equal(RSA.encryptInt(k, 65n), 2790n);
  assert.equal(RSA.decryptInt(k, 2790n), 65n);
  assert.equal(RSA.decryptInt({ n: 3233n, d: 2753n }, 2790n), 65n);
  assert.equal(RSA.verifyCrt(k, 2790n).equal, true);

  const s = RSA.learnKey(17, 11, 7);
  assert.equal(s.n, 187n);
  assert.equal(s.dPhi, 23n);
  assert.equal(RSA.encryptInt(s, 88n), 11n);
  assert.equal(RSA.decryptInt(s, 11n), 88n);
});

test('chế độ học báo lỗi rõ ràng', () => {
  assert.throws(() => RSA.learnKey(91, 53, 17), /không phải số nguyên tố.*7/);
  assert.throws(() => RSA.learnKey(61, 61, 17), /khác nhau/);
  assert.throws(() => RSA.learnKey(61, 53, 15), /gcd/);
  assert.throws(() => RSA.learnKey(61, 53, 1), /e phải/);
  assert.throws(() => RSA.learnKey('abc', 53, 17), /số nguyên/);
  // p = 2 làm dP = 0 nên CRT giải mã sai với c chẵn: phải bị từ chối.
  assert.throws(() => RSA.learnKey(2, 11, 3), /p phải là số nguyên tố lẻ/);
  assert.throws(() => RSA.learnKey(11, 2, 3), /q phải là số nguyên tố lẻ/);
});

test('chế độ học: giải mã CRT và trực tiếp đúng với mọi m < n trên nhiều khoá nhỏ', () => {
  const cases = [[61, 53, 17], [17, 11, 7], [3, 11, 3], [3, 5, 3], [5, 7, 5], [1009, 2003, 65537]];
  for (const [p, q, e] of cases) {
    const k = RSA.learnKey(p, q, e);
    // Mọi dòng của bảng Euclid thoả bất biến r = s·λ(n) + t·(e mod λ(n)).
    for (const row of k.egcd.steps) assert.equal(row.s * k.lambda + row.t * RSA.mod(k.e, k.lambda), row.r);
    const limit = k.n < 5000n ? k.n : 5000n;
    for (let m = 0n; m < limit; m++) {
      const c = RSA.modPow(m, k.e, k.n, { trace: true }).result;
      assert.equal(RSA.decryptInt(k, c), m, `${p},${q},${e}: m = ${m}`);
      assert.equal(RSA.decryptInt(k, c, { crt: false }), m);
    }
  }
});

test('Miller-Rabin: số Carmichael là hợp số, số nguyên tố đã biết được nhận diện', () => {
  for (const c of [561n, 1105n, 1729n, 41041n, 825265n, 321197185n]) assert.equal(RSA.isProbablePrime(c), false, String(c));
  for (const p of [2n, 3n, 1999n, 2003n, (1n << 61n) - 1n, (1n << 89n) - 1n, (1n << 127n) - 1n]) assert.equal(RSA.isProbablePrime(p), true, String(p));
  for (const x of [0n, 1n, 4n, 2001n, (1n << 127n) + 1n, ((1n << 61n) - 1n) * ((1n << 89n) - 1n)]) assert.equal(RSA.isProbablePrime(x), false, String(x));
  // Kiểm tra chéo với crypto.checkPrimeSync trên số ngẫu nhiên.
  for (let i = 0; i < 200; i++) {
    const x = RSA.randomBigInt(64) | 1n;
    assert.equal(RSA.isProbablePrime(x), crypto.checkPrimeSync(x), String(x));
  }
});

test('randomBigInt và randomRange nằm trong khoảng', () => {
  for (let i = 0; i < 200; i++) {
    assert.ok(RSA.randomBigInt(13) < 8192n);
    const r = RSA.randomRange(10n, 20n);
    assert.ok(r >= 10n && r <= 20n);
  }
});

test('sinh khoá: đúng số bit, các thành phần nhất quán', async () => {
  for (const key of [key512, key1024]) {
    const bits = key.bits;
    assert.equal(RSA.bitLength(key.n), bits);
    assert.equal(key.p * key.q, key.n);
    assert.notEqual(key.p, key.q);
    assert.equal(RSA.bitLength(key.p), bits / 2);
    assert.ok(crypto.checkPrimeSync(key.p) && crypto.checkPrimeSync(key.q));
    assert.equal(RSA.mod(key.e * key.d, key.lambda), 1n);
    assert.equal(RSA.mod(key.e * key.dPhi, key.phi), 1n);
    assert.equal(key.dP, key.d % (key.p - 1n));
    assert.equal(key.dQ, key.d % (key.q - 1n));
    assert.equal(RSA.mod(key.qInv * key.q, key.p), 1n);
    const diff = key.p > key.q ? key.p - key.q : key.q - key.p;
    assert.ok(diff > (1n << BigInt(bits / 2 - 100)));
    const c = RSA.randomBigInt(bits - 8);
    assert.equal(RSA.verifyCrt(key, RSA.encryptInt(key, c)).equal, true);
    assert.equal(RSA.decryptInt(key, RSA.encryptInt(key, c), { crt: false }), c);
  }
});

test('sinh khoá: báo tiến độ, huỷ bằng AbortSignal, từ chối tham số sai', async () => {
  const seen = [];
  await RSA.generateKeyPair(512, { onProgress: (p) => seen.push(p.stage) });
  assert.ok(seen.includes('done'));
  const ac = new AbortController();
  const pending = RSA.generateKeyPair(4096, { signal: ac.signal });
  setTimeout(() => ac.abort(), 5);
  await assert.rejects(pending, (err) => err.name === 'AbortError');
  await assert.rejects(RSA.generateKeyPair(1000), /Độ dài khoá/);
  await assert.rejects(RSA.generateKeyPair(512, { e: 4n }), /lẻ/);
  await assert.rejects(RSA.generateKeyPair(512, { e: 1n }), /lớn hơn hoặc bằng 3/);
});

test('MGF1-SHA256 khớp định nghĩa RFC 8017 B.2.1 tính bằng Node', () => {
  const seed = Bytes.randomBytes(32);
  const len = 100;
  const parts = [];
  for (let c = 0; c < 4; c++) {
    const ctr = Buffer.alloc(4); ctr.writeUInt32BE(c);
    parts.push(crypto.createHash('sha256').update(Buffer.concat([Buffer.from(seed), ctr])).digest());
  }
  const expected = bufToU8(Buffer.concat(parts).subarray(0, len));
  assert.deepEqual(RSA.mgf1(seed, len), expected);
});

test('OAEP-SHA256: Node mã hoá → lõi giải mã, lõi mã hoá → Node giải mã', () => {
  const key = key1024;
  const pubPem = RSA.exportPublicPem(key, 'spki');
  const privPem = RSA.exportPrivatePem(key, 'pkcs8');
  for (const msg of ['', 'a', 'Xin chào RSA! 🔐', 'x'.repeat(RSA.maxMessageBytes(key.n, 'oaep'))]) {
    const m = enc(msg);
    const c = crypto.publicEncrypt({ key: pubPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, m);
    assert.equal(dec(RSA.oaepDecrypt(key, bufToU8(c))), msg);
    const c2 = RSA.oaepEncrypt(key, m);
    const back = crypto.privateDecrypt({ key: privPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, c2);
    assert.equal(back.toString('utf8'), msg);
  }
});

test('OAEP với nhãn khác rỗng tương thích Node', () => {
  const key = key1024;
  const label = enc('nhan');
  const c = crypto.publicEncrypt({ key: RSA.exportPublicPem(key), padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256', oaepLabel: Buffer.from(label) }, enc('hi'));
  assert.equal(dec(RSA.oaepDecrypt(key, bufToU8(c), { label })), 'hi');
  assert.throws(() => RSA.oaepDecrypt(key, bufToU8(c)), /^Error: Giải mã thất bại\.$/);
});

test('PKCS#1 v1.5: Node mã hoá → lõi giải mã; lõi mã hoá → kiểm tra cấu trúc EM bằng Node (RSA_NO_PADDING)', () => {
  const key = key1024;
  const k = RSA.byteLength(key.n);
  const pubPem = RSA.exportPublicPem(key, 'pkcs1');
  const privPem = RSA.exportPrivatePem(key, 'pkcs1');
  for (const msg of ['', 'PKCS#1 v1.5', 'y'.repeat(k - 11)]) {
    const c = crypto.publicEncrypt({ key: pubPem, padding: crypto.constants.RSA_PKCS1_PADDING }, enc(msg));
    assert.equal(dec(RSA.pkcs1Decrypt(key, bufToU8(c))), msg);
    // Node 22 chặn privateDecrypt với RSA_PKCS1_PADDING (chống Marvin), nên giải mã thô rồi tự kiểm tra cấu trúc.
    const c2 = RSA.pkcs1Encrypt(key, enc(msg));
    const em = crypto.privateDecrypt({ key: privPem, padding: crypto.constants.RSA_NO_PADDING }, c2);
    assert.equal(em.length, k);
    assert.equal(em[0], 0);
    assert.equal(em[1], 2);
    const sep = em.indexOf(0, 2);
    assert.ok(sep >= 10);
    for (let i = 2; i < sep; i++) assert.notEqual(em[i], 0);
    assert.equal(em.subarray(sep + 1).toString('utf8'), msg);
  }
});

test('RSA thuần khớp với RSA_NO_PADDING của Node', () => {
  const key = key1024;
  const k = RSA.byteLength(key.n);
  const m = Bytes.concat(new Uint8Array([0]), Bytes.randomBytes(k - 1));
  const ours = RSA.encryptInt(key, Bytes.toBigInt(m));
  const node = crypto.publicEncrypt({ key: RSA.exportPublicPem(key), padding: crypto.constants.RSA_NO_PADDING }, m);
  assert.equal(ours, Bytes.toBigInt(bufToU8(node)));
});

test('thông điệp dài được chia khối và khứ hồi ngẫu nhiên với cả ba kiểu đệm', () => {
  const key = key1024;
  const k = RSA.byteLength(key.n);
  for (const padding of ['oaep', 'pkcs1', 'raw']) {
    for (let i = 0; i < 8; i++) {
      const len = Math.floor(Math.random() * 400);
      let m = Bytes.randomBytes(len);
      // RSA thuần không giữ được byte 0x00 ở đầu khối cuối nên tránh trường hợp đó.
      if (padding === 'raw') m = m.map((x) => x || 1);
      const r = RSA.encryptMessage(key, m, { padding });
      const size = RSA.maxMessageBytes(key.n, padding);
      assert.equal(r.blocks, Math.max(1, Math.ceil(len / size)));
      assert.equal(r.ciphertext.length, r.blocks * k);
      const back = RSA.decryptMessage(key, r.ciphertext, { padding });
      assert.deepEqual(back.plaintext, m);
    }
  }
  // Mỗi khối OAEP của Node vẫn giải được khi nối lại.
  const parts = ['khối 1', 'khối 2'].map((s) => bufToU8(crypto.publicEncrypt({ key: RSA.exportPublicPem(key), padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, enc(s))));
  assert.equal(dec(RSA.decryptMessage(key, Bytes.concat(...parts)).plaintext), 'khối 1khối 2');
});

test('đầu vào lỗi: thông điệp quá dài, bản mã sai, sai khoá', () => {
  const key = key1024;
  const k = RSA.byteLength(key.n);
  assert.throws(() => RSA.oaepEncrypt(key, new Uint8Array(k - 65)), /quá dài/);
  assert.throws(() => RSA.pkcs1Encrypt(key, new Uint8Array(k - 10)), /quá dài/);
  assert.throws(() => RSA.encryptInt(key, key.n), /khoảng/);
  assert.throws(() => RSA.encryptMessage(key512, enc('a')), /quá ngắn cho đệm OAEP/);
  const c = RSA.oaepEncrypt(key, enc('bí mật'));
  // Sai khoá → lỗi chung, không lộ nguyên nhân.
  assert.throws(() => RSA.oaepDecrypt(key1024Other, c), /^Error: Giải mã thất bại\.$/);
  const tampered = c.slice(); tampered[5] ^= 1;
  assert.throws(() => RSA.oaepDecrypt(key, tampered), /^Error: Giải mã thất bại\.$/);
  assert.throws(() => RSA.oaepDecrypt(key, c.subarray(1)), /^Error: Giải mã thất bại\.$/);
  const cp = RSA.pkcs1Encrypt(key, enc('x'));
  assert.throws(() => RSA.pkcs1Decrypt(key1024Other, cp), /^Error: Giải mã thất bại\.$/);
  assert.throws(() => RSA.decryptMessage(key, new Uint8Array(k + 3)), /bội số/);
  assert.throws(() => RSA.decryptMessage(key, new Uint8Array(0)), /bội số/);
});

test('PEM: lõi xuất trùng khớp từng byte với bản Node xuất lại (DER chuẩn)', () => {
  const key = key1024;
  for (const [fmt, type] of [['pkcs1', 'pkcs1'], ['pkcs8', 'pkcs8']]) {
    const pem = RSA.exportPrivatePem(key, fmt);
    assert.equal(crypto.createPrivateKey(pem).export({ type, format: 'pem' }), pem);
  }
  for (const fmt of ['pkcs1', 'spki']) {
    const pem = RSA.exportPublicPem(key, fmt);
    assert.equal(crypto.createPublicKey(pem).export({ type: fmt, format: 'pem' }), pem);
  }
  const jwk = crypto.createPrivateKey(RSA.exportPrivatePem(key)).export({ format: 'jwk' });
  assert.equal(b64uToBig(jwk.n), key.n);
  assert.equal(b64uToBig(jwk.d), key.d);
  assert.equal(b64uToBig(jwk.qi), key.qInv);
});

test('PEM: nhập khoá do crypto.generateKeyPairSync tạo (PKCS#1, SPKI, PKCS#8)', () => {
  for (const [pubType, privType] of [['pkcs1', 'pkcs1'], ['spki', 'pkcs8']]) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 1024,
      publicKeyEncoding: { type: pubType, format: 'pem' },
      privateKeyEncoding: { type: privType, format: 'pem' },
    });
    const pub = RSA.importPem(publicKey);
    const priv = RSA.importPem(privateKey);
    assert.equal(pub.type, 'public');
    assert.equal(pub.format, pubType);
    assert.equal(priv.type, 'private');
    assert.equal(priv.format, privType);
    assert.equal(pub.key.n, priv.key.n);
    assert.equal(priv.key.bits, 1024);
    // Mã hoá bằng khoá công khai đã nhập, Node giải mã.
    const c = RSA.oaepEncrypt(pub.key, enc('từ lõi'));
    assert.equal(crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, c).toString(), 'từ lõi');
    // Node mã hoá, lõi giải mã bằng khoá bí mật đã nhập.
    const c2 = crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, enc('từ Node'));
    assert.equal(dec(RSA.oaepDecrypt(priv.key, bufToU8(c2))), 'từ Node');
    // d trong tệp được giữ nguyên; dLambda là d theo λ(n) để giao diện ghi đúng nguồn gốc của d.
    assert.equal(RSA.mod(priv.key.e * priv.key.dLambda, priv.key.lambda), 1n);
    assert.ok(priv.key.dLambda < priv.key.lambda);
    assert.ok(priv.key.d === priv.key.dLambda || priv.key.d === priv.key.dPhi);
    // Xuất lại phải giống hệt bản gốc.
    assert.equal(RSA.exportPrivatePem(priv.key, privType), privateKey);
    assert.equal(RSA.exportPublicPem(pub.key, pubType), publicKey);
  }
});

test('PEM: báo lỗi rõ ràng với dữ liệu sai hoặc khoá không nhất quán', () => {
  assert.throws(() => RSA.importPem('xin chào'), /Không tìm thấy khối PEM/);
  assert.throws(() => RSA.importPem('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----'), /không được hỗ trợ/);
  assert.throws(() => RSA.importPem('-----BEGIN PUBLIC KEY-----\n@@@@\n-----END PUBLIC KEY-----'), /Base64/);
  assert.throws(() => RSA.importPem('-----BEGIN PUBLIC KEY-----\nMAMCAQE=\n-----END PUBLIC KEY-----'), /DER|ASN/);
  assert.throws(() => RSA.importPem('-----BEGIN ENCRYPTED PRIVATE KEY-----\nAA==\n-----END ENCRYPTED PRIVATE KEY-----'), /mật khẩu/);
  // Dữ liệu thừa sau RSAPublicKey nằm trong BIT STRING của SPKI phải bị từ chối (DER chặt chẽ).
  const inner = Bytes.concat(RSA.der.encodeRsaPublicKey(key1024), new Uint8Array([5, 0]));
  assert.throws(() => RSA.der.decodeRsaPublicKey(inner), /dữ liệu thừa/);
  // Dựng SPKI thủ công: AlgorithmIdentifier rsaEncryption (OID 1.2.840.113549.1.1.1, NULL) + BIT STRING chứa dữ liệu thừa.
  const algo = Uint8Array.from([0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]);
  const derLen = (n) => (n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 0xff]);
  const bs = Bytes.concat(Uint8Array.from([0x03, ...derLen(inner.length + 1), 0]), inner);
  const body = Bytes.concat(algo, bs);
  const junkSpki = Bytes.concat(Uint8Array.from([0x30, ...derLen(body.length)]), body);
  const junkPem = `-----BEGIN PUBLIC KEY-----\n${Bytes.toBase64(junkSpki)}\n-----END PUBLIC KEY-----`;
  assert.throws(() => RSA.importPem(junkPem), /dữ liệu thừa/);
  // Khoá EC qua SPKI → sai OID.
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'pem' });
  assert.throws(() => RSA.importPem(ec), /không phải RSA/);
  // Sửa d → e·d không đồng dư 1.
  const bad = Object.assign({}, key1024, { d: key1024.d + 2n });
  assert.throws(() => RSA.importPem(RSA.exportPrivatePem(bad, 'pkcs1')), /λ\(n\)/);
  // Sửa n → n khác p·q.
  const bad2 = Object.assign({}, key1024, { n: key1024.n + 2n });
  assert.throws(() => RSA.importPem(RSA.exportPrivatePem(bad2, 'pkcs1')), /p × q/);
  // Thay p bằng hợp số.
  const bad3 = Object.assign({}, key1024, { p: 15n, q: 7n, n: 105n, e: 11n, d: 11n, dP: 11n, dQ: 5n, qInv: 13n });
  assert.throws(() => RSA.importPem(RSA.exportPrivatePem(bad3, 'pkcs1')), /không phải số nguyên tố/);
});
