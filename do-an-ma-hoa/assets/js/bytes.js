/*
 * Tiện ích chuyển đổi byte dùng chung (chạy được trong trình duyệt và Node).
 * Trình duyệt: window.Bytes. Node: require('./bytes.js').
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.Bytes = api;
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const enc = new TextEncoder();
  const dec = new TextDecoder('utf-8', { fatal: true });

  function utf8Encode(str) { return enc.encode(String(str)); }

  /** Giải mã UTF-8; ném lỗi nếu byte không phải UTF-8 hợp lệ. */
  function utf8Decode(bytes) { return dec.decode(bytes); }

  function isValidUtf8(bytes) {
    try { dec.decode(bytes); return true; } catch { return false; }
  }

  function toHex(bytes, sep = '') {
    let out = [];
    for (let i = 0; i < bytes.length; i++) out.push(bytes[i].toString(16).padStart(2, '0'));
    return out.join(sep);
  }

  /** Đọc chuỗi hex, chấp nhận khoảng trắng, dấu ':' và tiền tố 0x. */
  function fromHex(str) {
    const clean = String(str).replace(/0x/gi, '').replace(/[\s:,-]/g, '');
    if (clean.length % 2 !== 0) throw new Error('Chuỗi hex phải có số ký tự chẵn.');
    if (!/^[0-9a-fA-F]*$/.test(clean)) throw new Error('Chuỗi hex chứa ký tự không hợp lệ (chỉ cho phép 0-9, a-f).');
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
    return out;
  }

  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

  function toBase64(bytes) {
    let out = '';
    let i = 0;
    for (; i + 2 < bytes.length; i += 3) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + B64[n & 63];
    }
    const rem = bytes.length - i;
    if (rem === 1) {
      const n = bytes[i] << 16;
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + '==';
    } else if (rem === 2) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + '=';
    }
    return out;
  }

  function fromBase64(str) {
    const clean = String(str).replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/');
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.replace(/=+$/, '').length % 4 === 1) {
      throw new Error('Chuỗi Base64 không hợp lệ.');
    }
    const body = clean.replace(/=+$/, '');
    const out = new Uint8Array(Math.floor(body.length * 3 / 4));
    let buf = 0, bits = 0, j = 0;
    for (const ch of body) {
      buf = (buf << 6) | B64.indexOf(ch);
      bits += 6;
      if (bits >= 8) { bits -= 8; out[j++] = (buf >> bits) & 0xff; }
    }
    return out;
  }

  function randomBytes(n) {
    const out = new Uint8Array(n);
    const c = (typeof globalThis !== 'undefined' && globalThis.crypto) || null;
    if (!c || !c.getRandomValues) throw new Error('Môi trường không hỗ trợ bộ sinh số ngẫu nhiên an toàn (crypto.getRandomValues).');
    // getRandomValues giới hạn 65536 byte mỗi lần gọi.
    for (let i = 0; i < n; i += 65536) c.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
    return out;
  }

  function concat(...arrays) {
    const total = arrays.reduce((s, a) => s + a.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrays) { out.set(a, off); off += a.length; }
    return out;
  }

  function equal(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }

  function xor(a, b) {
    const out = new Uint8Array(a.length);
    for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
    return out;
  }

  /** Chuyển byte sang BigInt (big-endian) và ngược lại; dùng cho RSA. */
  function toBigInt(bytes) {
    if (bytes.length === 0) return 0n;
    return BigInt('0x' + toHex(bytes));
  }

  function fromBigInt(n, length) {
    if (n < 0n) throw new Error('Không hỗ trợ số âm.');
    let hex = n.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    let bytes = fromHex(hex);
    if (length !== undefined) {
      if (bytes.length > length) throw new Error('Số nguyên quá lớn so với độ dài yêu cầu.');
      const out = new Uint8Array(length);
      out.set(bytes, length - bytes.length);
      bytes = out;
    }
    return bytes;
  }

  /** Đọc dữ liệu theo định dạng: 'text' (UTF-8), 'hex', 'base64'. */
  function parse(str, format) {
    if (format === 'hex') return fromHex(str);
    if (format === 'base64') return fromBase64(str);
    return utf8Encode(str);
  }

  /** Xuất dữ liệu theo định dạng; 'text' ném lỗi nếu không phải UTF-8 hợp lệ. */
  function format(bytes, fmt) {
    if (fmt === 'hex') return toHex(bytes);
    if (fmt === 'base64') return toBase64(bytes);
    return utf8Decode(bytes);
  }

  return { utf8Encode, utf8Decode, isValidUtf8, toHex, fromHex, toBase64, fromBase64, randomBytes, concat, equal, xor, toBigInt, fromBigInt, parse, format };
});
