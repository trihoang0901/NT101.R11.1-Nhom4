/*
 * Chế độ hoạt động ECB, CBC, CTR (NIST SP 800-38A) dùng chung cho mọi mã khối,
 * đệm PKCS#7 (RFC 5652 mục 6.3) và định dạng gói đầu ra.
 * Trình duyệt: window.BlockModes. Node: require('./modes.js').
 *
 * Mã khối được truyền vào là đối tượng { blockSize, encryptInto, decryptInto }
 * do DES.createCipher, DES.createTripleCipher hoặc AES.createCipher tạo ra.
 *
 * Định dạng gói (mọi số nguyên là big-endian):
 *   Khoá hex:   IV ‖ bản mã              (ECB không có IV: chỉ có bản mã)
 *   Mật khẩu:   "PBK" ‖ 0x01 ‖ số vòng (4 byte) ‖ muối (16 byte) ‖ IV ‖ bản mã
 * IV có độ dài bằng một khối (8 byte với DES/3DES, 16 byte với AES).
 * Với CTR, IV chính là khối bộ đếm ban đầu; bộ đếm tăng như số nguyên cả khối.
 */
(function (root, factory) {
  const isNode = typeof module === 'object' && module.exports;
  const api = isNode
    ? factory(require('../assets/js/bytes.js'), require('../assets/js/sha256.js'))
    : factory(root.Bytes, root.SHA256);
  if (isNode) module.exports = api;
  else root.BlockModes = api;
})(typeof self !== 'undefined' ? self : this, function (Bytes, SHA256) {
  'use strict';

  const MODES = ['ECB', 'CBC', 'CTR'];
  const PADDING_ERROR = 'Giải mã thất bại: dữ liệu sau khi giải mã không có đệm PKCS#7 hợp lệ. Có thể khoá, thuật toán hoặc chế độ không đúng, hoặc bản mã đã bị sửa đổi.';

  const MAGIC = [0x50, 0x42, 0x4b]; // "PBK"
  const VERSION = 1;
  const SALT_LEN = 16;
  const HEADER_LEN = MAGIC.length + 1 + 4 + SALT_LEN; // 24 byte
  const DEFAULT_ITERATIONS = 100000;
  const MIN_ITERATIONS = 1;
  const MAX_ITERATIONS = 2000000;

  function normMode(mode) {
    const m = String(mode || '').toUpperCase();
    if (MODES.indexOf(m) < 0) throw new Error(`Chế độ "${mode}" không được hỗ trợ. Chỉ có ECB, CBC và CTR.`);
    return m;
  }

  // ---------- Đệm PKCS#7 ----------
  /** Luôn thêm từ 1 đến blockSize byte, mỗi byte có giá trị bằng số byte được thêm. */
  function pkcs7Pad(data, blockSize) {
    const n = blockSize - (data.length % blockSize);
    const out = new Uint8Array(data.length + n);
    out.set(data);
    out.fill(n, data.length);
    return out;
  }

  /** Bỏ đệm có kiểm tra; mọi kiểu sai đệm đều báo cùng một thông điệp. */
  function pkcs7Unpad(data, blockSize) {
    if (data.length === 0 || data.length % blockSize !== 0) throw new Error(PADDING_ERROR);
    const n = data[data.length - 1];
    let bad = (n === 0 || n > blockSize) ? 1 : 0;
    // Kiểm tra đủ blockSize byte cuối để thời gian không phụ thuộc vào n.
    for (let i = 1; i <= blockSize; i++) {
      const inPad = i <= n ? 1 : 0;
      bad |= inPad & (data[data.length - i] !== n ? 1 : 0);
    }
    if (bad) throw new Error(PADDING_ERROR);
    return data.slice(0, data.length - n);
  }

  // ---------- Bộ xử lý theo luồng (cho phép chia nhỏ tệp lớn) ----------
  function checkIv(iv, blockSize, mode) {
    if (!(iv instanceof Uint8Array) || iv.length !== blockSize) {
      throw new Error(`${mode === 'CTR' ? 'Bộ đếm ban đầu' : 'IV'} phải dài đúng ${blockSize} byte (bằng kích thước khối).`);
    }
  }

  /** Tăng bộ đếm như một số nguyên big-endian độ dài bằng khối (modulo 2^(8·blockSize)). */
  function incrementCounter(ctr) {
    for (let i = ctr.length - 1; i >= 0; i--) {
      ctr[i] = (ctr[i] + 1) & 0xff;
      if (ctr[i] !== 0) break;
    }
  }

  /**
   * Tạo bộ xử lý cho một chiều (encrypt/decrypt). update(chunk) xử lý tiếp một
   * đoạn dữ liệu; mọi đoạn trừ đoạn cuối phải là bội số của kích thước khối.
   * Với ECB và CBC, mọi đoạn đều phải là bội số của kích thước khối.
   */
  function createProcessor(cipher, mode, direction, iv) {
    const m = normMode(mode);
    const bs = cipher.blockSize;
    const decrypt = direction === 'decrypt';
    if (m !== 'ECB') checkIv(iv, bs, m);
    const prev = m === 'ECB' ? null : iv.slice(); // khối bản mã trước (CBC) hoặc bộ đếm (CTR)
    const tmp = new Uint8Array(bs);
    let finished = false;

    function update(data) {
      if (finished) throw new Error('Bộ xử lý đã nhận đoạn cuối (không trọn khối) nên không thể xử lý tiếp.');
      if (m !== 'CTR' && data.length % bs !== 0) {
        throw new Error(`Dữ liệu cho chế độ ${m} phải có độ dài là bội số của ${bs} byte.`);
      }
      const out = new Uint8Array(data.length);
      if (m === 'ECB') {
        for (let off = 0; off < data.length; off += bs) {
          if (decrypt) cipher.decryptInto(data, off, out, off);
          else cipher.encryptInto(data, off, out, off);
        }
      } else if (m === 'CBC') {
        for (let off = 0; off < data.length; off += bs) {
          if (decrypt) {
            // P_i = D_K(C_i) XOR C_{i-1}
            cipher.decryptInto(data, off, tmp, 0);
            for (let j = 0; j < bs; j++) { out[off + j] = tmp[j] ^ prev[j]; prev[j] = data[off + j]; }
          } else {
            // C_i = E_K(P_i XOR C_{i-1})
            for (let j = 0; j < bs; j++) tmp[j] = data[off + j] ^ prev[j];
            cipher.encryptInto(tmp, 0, out, off);
            prev.set(out.subarray(off, off + bs));
          }
        }
      } else {
        // CTR: O_i = E_K(T_i); C_i = P_i XOR O_i (mã hoá và giải mã giống nhau).
        for (let off = 0; off < data.length; off += bs) {
          cipher.encryptInto(prev, 0, tmp, 0);
          incrementCounter(prev);
          const n = Math.min(bs, data.length - off);
          for (let j = 0; j < n; j++) out[off + j] = data[off + j] ^ tmp[j];
        }
        if (data.length % bs !== 0) finished = true;
      }
      return out;
    }
    return { update };
  }

  // ---------- Các hàm thô theo SP 800-38A (không đệm, dùng để kiểm thử) ----------
  function ecbEncrypt(cipher, data) { return createProcessor(cipher, 'ECB', 'encrypt').update(data); }
  function ecbDecrypt(cipher, data) { return createProcessor(cipher, 'ECB', 'decrypt').update(data); }
  function cbcEncrypt(cipher, iv, data) { return createProcessor(cipher, 'CBC', 'encrypt', iv).update(data); }
  function cbcDecrypt(cipher, iv, data) { return createProcessor(cipher, 'CBC', 'decrypt', iv).update(data); }
  function ctr(cipher, counter, data) { return createProcessor(cipher, 'CTR', 'encrypt', counter).update(data); }

  // ---------- Chạy theo đoạn, nhường luồng giữa các đoạn để giao diện không bị đứng ----------
  const CHUNK = 64 * 1024;
  async function runChunked(proc, data, onProgress) {
    const out = new Uint8Array(data.length);
    for (let off = 0; off < data.length || off === 0; off += CHUNK) {
      const end = Math.min(data.length, off + CHUNK);
      out.set(proc.update(data.subarray(off, end)), off);
      if (onProgress) onProgress(end, data.length);
      if (end >= data.length) break;
      await new Promise((r) => setTimeout(r, 0));
    }
    return out;
  }
  function runSync(proc, data) { return proc.update(data); }

  // ---------- Mã hoá/giải mã có đóng gói IV ----------
  function prepareEncrypt(cipher, mode, plaintext, opts) {
    const m = normMode(mode);
    if (!(plaintext instanceof Uint8Array)) throw new Error('Bản rõ phải là mảng byte (Uint8Array).');
    const bs = cipher.blockSize;
    const iv = m === 'ECB' ? new Uint8Array(0) : (opts && opts.iv ? opts.iv : Bytes.randomBytes(bs));
    const data = m === 'CTR' ? plaintext : pkcs7Pad(plaintext, bs);
    return { m, iv, data, proc: createProcessor(cipher, m, 'encrypt', m === 'ECB' ? null : iv) };
  }

  function prepareDecrypt(cipher, mode, packet) {
    const m = normMode(mode);
    if (!(packet instanceof Uint8Array)) throw new Error('Bản mã phải là mảng byte (Uint8Array).');
    const bs = cipher.blockSize;
    const ivLen = m === 'ECB' ? 0 : bs;
    if (packet.length < ivLen) {
      throw new Error(`Bản mã quá ngắn: chế độ ${m} cần ít nhất ${ivLen} byte IV ở đầu, nhưng chỉ có ${packet.length} byte.`);
    }
    const iv = packet.slice(0, ivLen);
    const body = packet.subarray(ivLen);
    if (m !== 'CTR' && (body.length === 0 || body.length % bs !== 0)) {
      throw new Error(`Bản mã ${m} (sau ${ivLen} byte IV) phải dài một bội số dương của ${bs} byte, nhưng có ${body.length} byte. Hãy kiểm tra thuật toán, chế độ và dữ liệu.`);
    }
    return { m, iv, body, bs, proc: createProcessor(cipher, m, 'decrypt', m === 'ECB' ? null : iv) };
  }

  /** Trả về { iv, ciphertext, packet } với packet = IV ‖ bản mã. */
  function encrypt(cipher, mode, plaintext, opts) {
    const p = prepareEncrypt(cipher, mode, plaintext, opts);
    const ct = runSync(p.proc, p.data);
    return { iv: p.iv, ciphertext: ct, packet: Bytes.concat(p.iv, ct) };
  }
  async function encryptAsync(cipher, mode, plaintext, opts, onProgress) {
    const p = prepareEncrypt(cipher, mode, plaintext, opts);
    const ct = await runChunked(p.proc, p.data, onProgress);
    return { iv: p.iv, ciphertext: ct, packet: Bytes.concat(p.iv, ct) };
  }

  /** Tách IV ở đầu gói, giải mã và bỏ đệm (trừ CTR). Trả về { iv, plaintext }. */
  function decrypt(cipher, mode, packet) {
    const p = prepareDecrypt(cipher, mode, packet);
    const raw = runSync(p.proc, p.body);
    return { iv: p.iv, plaintext: p.m === 'CTR' ? raw : pkcs7Unpad(raw, p.bs) };
  }
  async function decryptAsync(cipher, mode, packet, onProgress) {
    const p = prepareDecrypt(cipher, mode, packet);
    const raw = await runChunked(p.proc, p.body, onProgress);
    return { iv: p.iv, plaintext: p.m === 'CTR' ? raw : pkcs7Unpad(raw, p.bs) };
  }

  // ---------- Dẫn xuất khoá từ mật khẩu ----------
  function checkIterations(n) {
    if (!Number.isInteger(n) || n < MIN_ITERATIONS || n > MAX_ITERATIONS) {
      throw new Error(`Số vòng PBKDF2 phải là số nguyên từ ${MIN_ITERATIONS.toLocaleString('vi-VN')} đến ${MAX_ITERATIONS.toLocaleString('vi-VN')}.`);
    }
  }

  /** PBKDF2-HMAC-SHA256(mật khẩu UTF-8, muối, số vòng) lấy keyLen byte. */
  function deriveKey(password, salt, iterations, keyLen) {
    if (typeof password === 'string') {
      if (password.length === 0) throw new Error('Mật khẩu không được để trống.');
      password = Bytes.utf8Encode(password);
    }
    checkIterations(iterations);
    if (!(salt instanceof Uint8Array) || salt.length !== SALT_LEN) throw new Error(`Muối phải dài đúng ${SALT_LEN} byte.`);
    return SHA256.pbkdf2(password, salt, iterations, keyLen);
  }

  /** Tạo phần đầu gói mật khẩu: "PBK" ‖ phiên bản ‖ số vòng ‖ muối. */
  function buildPasswordHeader(iterations, salt) {
    checkIterations(iterations);
    const h = new Uint8Array(HEADER_LEN);
    h.set(MAGIC, 0);
    h[3] = VERSION;
    h[4] = iterations >>> 24; h[5] = iterations >>> 16; h[6] = iterations >>> 8; h[7] = iterations;
    h.set(salt, 8);
    return h;
  }

  /** Đọc phần đầu gói mật khẩu; trả về { version, iterations, salt, rest }. */
  function parsePasswordHeader(packet) {
    if (!(packet instanceof Uint8Array) || packet.length < HEADER_LEN ||
        packet[0] !== MAGIC[0] || packet[1] !== MAGIC[1] || packet[2] !== MAGIC[2]) {
      throw new Error('Dữ liệu không phải gói mã hoá bằng mật khẩu (thiếu tiền tố "PBK"). Nếu bản mã được tạo bằng khoá hex, hãy chọn chế độ nhập khoá hex.');
    }
    if (packet[3] !== VERSION) throw new Error(`Phiên bản định dạng ${packet[3]} không được hỗ trợ (chỉ hỗ trợ phiên bản ${VERSION}).`);
    const iterations = ((packet[4] << 24) | (packet[5] << 16) | (packet[6] << 8) | packet[7]) >>> 0;
    if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
      throw new Error(`Số vòng PBKDF2 ghi trong gói (${iterations}) nằm ngoài khoảng cho phép; dữ liệu có thể đã hỏng.`);
    }
    return { version: packet[3], iterations, salt: packet.slice(8, 8 + SALT_LEN), rest: packet.subarray(HEADER_LEN) };
  }

  /**
   * Mã hoá bằng mật khẩu: dẫn xuất khoá keyLen byte bằng PBKDF2 với muối ngẫu nhiên,
   * tạo mã khối bằng makeCipher(key) rồi đóng gói "PBK" ‖ 0x01 ‖ số vòng ‖ muối ‖ IV ‖ bản mã.
   * opts: { iterations, salt, iv, onProgress } (salt và iv chỉ nên truyền khi kiểm thử).
   */
  async function encryptWithPassword(makeCipher, keyLen, mode, password, plaintext, opts) {
    const o = opts || {};
    const iterations = o.iterations === undefined ? DEFAULT_ITERATIONS : o.iterations;
    const salt = o.salt || Bytes.randomBytes(SALT_LEN);
    const header = buildPasswordHeader(iterations, salt);
    const key = deriveKey(password, salt, iterations, keyLen);
    const r = await encryptAsync(makeCipher(key), mode, plaintext, { iv: o.iv }, o.onProgress);
    return { salt, iterations, key, iv: r.iv, ciphertext: r.ciphertext, packet: Bytes.concat(header, r.packet) };
  }

  /** Giải mã gói tạo bởi encryptWithPassword; số vòng và muối được đọc từ phần đầu gói. */
  async function decryptWithPassword(makeCipher, keyLen, mode, password, packet, opts) {
    const o = opts || {};
    const h = parsePasswordHeader(packet);
    const key = deriveKey(password, h.salt, h.iterations, keyLen);
    const r = await decryptAsync(makeCipher(key), mode, h.rest, o.onProgress);
    return { salt: h.salt, iterations: h.iterations, key, iv: r.iv, plaintext: r.plaintext };
  }

  return {
    MODES, PADDING_ERROR,
    encryptWithPassword, decryptWithPassword,
    PASSWORD: { MAGIC: 'PBK', VERSION, SALT_LEN, HEADER_LEN, DEFAULT_ITERATIONS, MIN_ITERATIONS, MAX_ITERATIONS },
    pkcs7Pad, pkcs7Unpad, incrementCounter,
    createProcessor,
    ecbEncrypt, ecbDecrypt, cbcEncrypt, cbcDecrypt, ctr,
    encrypt, decrypt, encryptAsync, decryptAsync,
    deriveKey, buildPasswordHeader, parsePasswordHeader, checkIterations,
  };
});
