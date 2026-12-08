/*
 * Lõi thuật toán RSA cài đặt từ đầu bằng BigInt (không dùng crypto.subtle).
 * Gồm: số học modulo có trace, Miller-Rabin, sinh khoá bất đồng bộ, CRT,
 * RSAES-OAEP (SHA-256, MGF1-SHA256) và RSAES-PKCS1-v1_5 theo RFC 8017,
 * chế độ RSA thuần, chia khối thông điệp dài, và xuất/nhập khoá PEM
 * (PKCS#1, SPKI, PKCS#8) với bộ mã hoá/giải mã DER ASN.1 tối giản.
 *
 * Không đụng tới DOM. Trình duyệt: window.RSA (cần nạp bytes.js và sha256.js trước).
 * Node: require('./rsa.js').
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('../assets/js/bytes.js'), require('../assets/js/sha256.js'));
  } else {
    root.RSA = factory(root.Bytes, root.SHA256);
  }
})(typeof self !== 'undefined' ? self : this, function (Bytes, SHA256) {
  'use strict';

  if (!Bytes || !SHA256) throw new Error('Cần nạp bytes.js và sha256.js trước rsa.js.');

  const ALLOWED_BITS = [512, 1024, 2048, 3072, 4096];
  const DEFAULT_E = 65537n;
  const HLEN = 32; // Độ dài đầu ra SHA-256 (byte).
  // Số vòng Miller-Rabin mặc định. FIPS 186-5 (Phụ lục B, Bảng B.1) chỉ yêu cầu ít vòng hơn
  // cho ứng viên ngẫu nhiên; dùng 40 vòng với cơ sở ngẫu nhiên giúp xác suất sai không quá 2^-80
  // ngay cả khi số cần kiểm tra do người khác chọn có chủ đích.
  const MR_ROUNDS = 40;

  // ---------------------------------------------------------------------------
  // Số học cơ bản
  // ---------------------------------------------------------------------------

  function toBig(x, name) {
    if (typeof x === 'bigint') return x;
    if (typeof x === 'number') {
      if (!Number.isSafeInteger(x)) throw new Error(`${name || 'Giá trị'} phải là số nguyên.`);
      return BigInt(x);
    }
    if (typeof x === 'string') {
      const s = x.trim();
      if (!/^-?\d+$/.test(s)) throw new Error(`${name || 'Giá trị'} phải là số nguyên thập phân.`);
      return BigInt(s);
    }
    throw new Error(`${name || 'Giá trị'} không phải số nguyên hợp lệ.`);
  }

  /** Phần dư không âm của a chia m. */
  function mod(a, m) {
    const r = a % m;
    return r < 0n ? r + m : r;
  }

  function gcd(a, b) {
    a = toBig(a); b = toBig(b);
    if (a < 0n) a = -a;
    if (b < 0n) b = -b;
    while (b) [a, b] = [b, a % b];
    return a;
  }

  function lcm(a, b) {
    a = toBig(a); b = toBig(b);
    if (a === 0n || b === 0n) return 0n;
    const g = gcd(a, b);
    const r = (a / g) * b;
    return r < 0n ? -r : r;
  }

  /** Số bit của số nguyên không âm (0 có 0 bit). */
  function bitLength(n) {
    n = toBig(n);
    if (n < 0n) n = -n;
    return n === 0n ? 0 : n.toString(2).length;
  }

  function byteLength(n) { return Math.ceil(bitLength(n) / 8); }

  /**
   * Thuật toán Euclid mở rộng: tìm g = gcd(a, b) và x, y sao cho a·x + b·y = g.
   * Trace là bảng các dòng (r, q, s, t) với bất biến r_i = s_i·a + t_i·b,
   * dùng để minh hoạ cách tìm nghịch đảo modulo trong chế độ học.
   */
  function egcd(a, b, opts) {
    a = toBig(a, 'a'); b = toBig(b, 'b');
    if (a < 0n || b < 0n) throw new Error('Euclid mở rộng chỉ nhận số không âm.');
    const trace = !!(opts && opts.trace);
    let r0 = a, r1 = b, s0 = 1n, s1 = 0n, t0 = 0n, t1 = 1n;
    const steps = trace ? [{ i: 0, r: r0, q: null, s: s0, t: t0 }, { i: 1, r: r1, q: null, s: s1, t: t1 }] : null;
    let i = 1;
    while (r1 !== 0n) {
      const q = r0 / r1;
      if (trace) steps[i].q = q;
      [r0, r1] = [r1, r0 - q * r1];
      [s0, s1] = [s1, s0 - q * s1];
      [t0, t1] = [t1, t0 - q * t1];
      i++;
      if (trace) steps.push({ i, r: r1, q: null, s: s1, t: t1 });
    }
    const res = { g: r0, x: s0, y: t0 };
    if (trace) res.steps = steps;
    return res;
  }

  /** Nghịch đảo của a theo modulo m; ném lỗi nếu gcd(a, m) ≠ 1. */
  function modInverse(a, m) {
    a = toBig(a, 'a'); m = toBig(m, 'Modulo');
    if (m <= 1n) throw new Error('Modulo phải lớn hơn 1.');
    const { g, x } = egcd(mod(a, m), m);
    if (g !== 1n) throw new Error(`Không tồn tại nghịch đảo vì gcd(${a}, ${m}) = ${g} khác 1.`);
    return mod(x, m);
  }

  /**
   * Luỹ thừa modulo base^exp mod m bằng thuật toán bình phương và nhân (duyệt bit từ trái sang phải).
   * Với opts.trace = true trả về { result, bits, steps } để hiển thị bảng từng bước (chỉ nên dùng cho số nhỏ).
   */
  function modPow(base, exp, m, opts) {
    base = toBig(base, 'Cơ số'); exp = toBig(exp, 'Số mũ'); m = toBig(m, 'Modulo');
    if (m <= 0n) throw new Error('Modulo phải là số dương.');
    if (exp < 0n) throw new Error('Số mũ không được âm.');
    const trace = !!(opts && opts.trace);
    const bits = exp.toString(2);
    const steps = trace ? [] : null;
    if (m === 1n) return trace ? { result: 0n, bits, steps } : 0n;
    const b = mod(base, m);
    if (!trace && bits.length > 64) return modPowWindow(b, bits, m);
    let r = 1n;
    for (let i = 0; i < bits.length; i++) {
      const prev = r;
      r = (r * r) % m;
      const squared = r;
      const one = bits.charCodeAt(i) === 49;
      if (one) r = (r * b) % m;
      if (trace) steps.push({ index: i, bit: one ? 1 : 0, prev, squared, result: r });
    }
    return trace ? { result: r, bits, steps } : r;
  }

  /**
   * Biến thể cửa sổ cố định 4 bit của bình phương và nhân cho số mũ lớn: vẫn bình phương mỗi bit
   * nhưng chỉ nhân một lần cho mỗi nhóm 4 bit (bảng b^0..b^15 tính trước), nhanh hơn khi sinh khoá.
   */
  function modPowWindow(b, bits, m) {
    const table = [1n, b];
    for (let i = 2; i < 16; i++) table.push((table[i - 1] * b) % m);
    const pad = (4 - (bits.length % 4)) % 4;
    const s = '0'.repeat(pad) + bits;
    let r = 1n;
    for (let i = 0; i < s.length; i += 4) {
      if (i) for (let j = 0; j < 4; j++) r = (r * r) % m;
      const w = parseInt(s.substr(i, 4), 2);
      if (w) r = (r * table[w]) % m;
    }
    return r;
  }

  // ---------------------------------------------------------------------------
  // Số ngẫu nhiên và kiểm tra nguyên tố
  // ---------------------------------------------------------------------------

  /** Số nguyên ngẫu nhiên đều trong [0, 2^bits). */
  function randomBigInt(bits) {
    if (!Number.isInteger(bits) || bits < 1) throw new Error('Số bit phải là số nguyên dương.');
    const nBytes = Math.ceil(bits / 8);
    const buf = Bytes.randomBytes(nBytes);
    const extra = nBytes * 8 - bits;
    buf[0] &= 0xff >> extra;
    return Bytes.toBigInt(buf);
  }

  /** Số nguyên ngẫu nhiên đều trong [min, max] (lấy mẫu loại bỏ). */
  function randomRange(min, max) {
    min = toBig(min); max = toBig(max);
    if (max < min) throw new Error('Khoảng ngẫu nhiên không hợp lệ.');
    const span = max - min + 1n;
    const bits = bitLength(span);
    for (;;) {
      const r = randomBigInt(bits);
      if (r < span) return min + r;
    }
  }

  // Sàng Eratosthenes các số nguyên tố nhỏ hơn 2000 để chia thử nhanh.
  const SMALL_PRIMES = (function () {
    const LIMIT = 2000;
    const sieve = new Uint8Array(LIMIT + 1);
    const out = [];
    for (let i = 2; i <= LIMIT; i++) {
      if (sieve[i]) continue;
      out.push(i);
      for (let j = i * i; j <= LIMIT; j += i) sieve[j] = 1;
    }
    return out;
  })();

  // Gom các số nguyên tố nhỏ thành tích không vượt quá 2^48 để mỗi lần chỉ cần một phép chia BigInt,
  // sau đó kiểm tra từng số nguyên tố bằng phép chia Number nhanh hơn nhiều.
  const PRIME_GROUPS = (function () {
    const groups = [];
    let cur = [], prod = 1;
    for (const p of SMALL_PRIMES) {
      if (prod * p > 2 ** 48) { groups.push({ primes: cur, prod: BigInt(prod) }); cur = []; prod = 1; }
      cur.push(p); prod *= p;
    }
    if (cur.length) groups.push({ primes: cur, prod: BigInt(prod) });
    return groups;
  })();

  /** true nếu n chia hết cho một số nguyên tố nhỏ khác chính nó. */
  function hasSmallFactor(n) {
    for (const g of PRIME_GROUPS) {
      const r = Number(n % g.prod);
      for (const p of g.primes) {
        if (r % p === 0 && n !== BigInt(p)) return true;
      }
    }
    return false;
  }

  /** Một vòng Miller-Rabin với cơ sở a; n − 1 = 2^s · d với d lẻ. */
  function millerRabinRound(n, a, d, s) {
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) return true;
    for (let i = 1; i < s; i++) {
      x = (x * x) % n;
      if (x === n - 1n) return true;
      if (x === 1n) return false;
    }
    return false;
  }

  /**
   * Kiểm tra nguyên tố xác suất: chia thử các số nguyên tố nhỏ rồi chạy Miller-Rabin
   * với cơ sở ngẫu nhiên trong [2, n − 2]. Số nhỏ hơn 2000 được xác định chính xác.
   */
  function isProbablePrime(n, rounds) {
    n = toBig(n, 'Số cần kiểm tra');
    rounds = rounds === undefined ? MR_ROUNDS : rounds;
    if (n < 2n) return false;
    if (n < 2001n) return SMALL_PRIMES.includes(Number(n));
    if ((n & 1n) === 0n || hasSmallFactor(n)) return false;
    let d = n - 1n, s = 0;
    while ((d & 1n) === 0n) { d >>= 1n; s++; }
    for (let i = 0; i < rounds; i++) {
      const a = randomRange(2n, n - 2n);
      if (!millerRabinRound(n, a, d, s)) return false;
    }
    return true;
  }

  /**
   * Ước nguyên tố nhỏ nhất của n bằng chia thử (chỉ dùng cho số nhỏ ở chế độ học, n < 10^12).
   * Trả về n nếu n là số nguyên tố, null nếu n < 2.
   */
  function smallestFactor(n) {
    n = toBig(n);
    if (n < 2n) return null;
    if (n >= 1000000000000n) throw new Error('Chỉ phân tích bằng chia thử với số nhỏ hơn 10^12.');
    const x = Number(n);
    if (x % 2 === 0) return 2n;
    for (let f = 3; f * f <= x; f += 2) if (x % f === 0) return BigInt(f);
    return n;
  }

  // ---------------------------------------------------------------------------
  // Sinh khoá bất đồng bộ
  // ---------------------------------------------------------------------------

  function abortError() {
    const err = new Error('Đã huỷ sinh khoá.');
    err.name = 'AbortError';
    return err;
  }

  /** Nhường luồng cho vòng lặp sự kiện để giao diện kịp vẽ lại. */
  function yieldToEventLoop() {
    if (typeof setImmediate === 'function') return new Promise((r) => setImmediate(r));
    if (typeof MessageChannel === 'function') {
      return new Promise((resolve) => {
        const ch = new MessageChannel();
        ch.port1.onmessage = () => { ch.port1.close(); resolve(); };
        ch.port2.postMessage(0);
      });
    }
    return new Promise((r) => setTimeout(r, 0));
  }

  const now = () => (typeof performance !== 'undefined' && performance.now ? performance.now() : Date.now());

  /**
   * Miller-Rabin bất đồng bộ cho ứng viên lớn (lẻ, đã qua chia thử): nhường luồng giữa các vòng
   * để 40 vòng trên số 2048 bit (hơn một giây) không làm đơ giao diện, và kiểm tra lệnh huỷ.
   */
  async function millerRabinAsync(n, rounds, signal, clock) {
    let d = n - 1n, s = 0;
    while ((d & 1n) === 0n) { d >>= 1n; s++; }
    for (let i = 0; i < rounds; i++) {
      if (!millerRabinRound(n, randomRange(2n, n - 2n), d, s)) return false;
      if (now() - clock.last > 15) {
        await yieldToEventLoop();
        clock.last = now();
        if (signal && signal.aborted) throw abortError();
      }
    }
    return true;
  }

  /**
   * Tìm số nguyên tố ngẫu nhiên đúng `bits` bit, hai bit cao bằng 1, gcd(e, p − 1) = 1.
   * Bất đồng bộ: nhường luồng khoảng mỗi 15 ms (cả giữa các ứng viên lẫn giữa các vòng Miller-Rabin);
   * báo tiến độ qua onCandidate.
   */
  async function generatePrime(bits, e, onCandidate, signal, rounds) {
    const top = (3n << BigInt(bits - 2));
    const clock = { last: now() };
    for (;;) {
      if (signal && signal.aborted) throw abortError();
      const cand = randomBigInt(bits) | top | 1n;
      onCandidate();
      if (!hasSmallFactor(cand) && gcd(e, cand - 1n) === 1n && await millerRabinAsync(cand, rounds, signal, clock)) return cand;
      if (now() - clock.last > 15) {
        await yieldToEventLoop();
        clock.last = now();
      }
    }
  }

  /** Tính các thành phần dẫn xuất (λ, φ, d, dP, dQ, qInv) từ p, q, e. */
  function buildPrivateKey(p, q, e) {
    const p1 = p - 1n, q1 = q - 1n;
    const n = p * q;
    const phi = p1 * q1;
    const lambda = lcm(p1, q1);
    const d = modInverse(e, lambda);
    return {
      n, e, d, p, q,
      dP: d % p1,
      dQ: d % q1,
      qInv: modInverse(q, p),
      phi, lambda,
      dPhi: modInverse(e, phi),
      dLambda: d, // Giữ riêng d theo λ(n) để so sánh khi d được thay bằng giá trị nhập từ PEM.
      bits: bitLength(n),
    };
  }

  /**
   * Sinh cặp khoá RSA (bất đồng bộ).
   * bits ∈ {512, 1024, 2048, 3072, 4096}; options: { e, onProgress, signal, rounds }.
   * onProgress({ stage: 'p' | 'q', candidates, total, expected }) được gọi định kỳ.
   * Đảm bảo: p ≠ q, n đúng `bits` bit, |p − q| > 2^(bits/2 − 100), gcd(e, λ(n)) = 1,
   * d = e^-1 mod λ(n) và d > 2^(bits/2) (theo FIPS 186-5 mục A.1.1).
   */
  async function generateKeyPair(bits, options) {
    const opts = options || {};
    bits = Number(bits === undefined ? 2048 : bits);
    if (!ALLOWED_BITS.includes(bits)) throw new Error('Độ dài khoá phải là một trong ' + ALLOWED_BITS.join(', ') + ' bit.');
    const e = toBig(opts.e === undefined ? DEFAULT_E : opts.e, 'Số mũ công khai e');
    validatePublicExponent(e);
    const { onProgress, signal } = opts;
    const rounds = opts.rounds === undefined ? MR_ROUNDS : opts.rounds;
    const pBits = bits >> 1, qBits = bits - pBits;
    const minDiff = 1n << BigInt(pBits - 100);
    const minD = 1n << BigInt(pBits);
    // Kỳ vọng số ứng viên lẻ cần thử cho mỗi số nguyên tố ≈ ln(2^k) / 2.
    const expected = Math.round(pBits * Math.LN2 / 2);
    let total = 0, lastReport = 0;
    const report = (stage, count) => {
      if (!onProgress) return;
      const t = now();
      if (t - lastReport < 50) return;
      lastReport = t;
      onProgress({ stage, candidates: count, total, expected });
    };
    if (signal && signal.aborted) throw abortError();

    for (;;) {
      let cp = 0, cq = 0;
      const p = await generatePrime(pBits, e, () => { cp++; total++; report('p', cp); }, signal, rounds);
      let q;
      do {
        q = await generatePrime(qBits, e, () => { cq++; total++; report('q', cq); }, signal, rounds);
      } while (q === p || (p > q ? p - q : q - p) <= minDiff);
      const key = buildPrivateKey(p, q, e);
      if (key.bits !== bits) continue; // Không xảy ra vì hai bit cao đã đặt, nhưng kiểm tra cho chắc.
      if (key.d <= minD) continue;
      if (onProgress) onProgress({ stage: 'done', candidates: cq, total, expected });
      key.candidates = total;
      return key;
    }
  }

  function validatePublicExponent(e) {
    if (e < 3n) throw new Error('Số mũ công khai e phải lớn hơn hoặc bằng 3.');
    if ((e & 1n) === 0n) throw new Error('Số mũ công khai e phải là số lẻ.');
    if (e >= (1n << 256n)) throw new Error('Số mũ công khai e phải nhỏ hơn 2^256.');
  }

  // ---------------------------------------------------------------------------
  // Nguyên hàm RSA (RFC 8017 §5.1)
  // ---------------------------------------------------------------------------

  function publicOf(key) { return { n: key.n, e: key.e }; }

  /** RSAEP: c = m^e mod n. */
  function encryptInt(pub, m) {
    m = toBig(m, 'Thông điệp m');
    if (m < 0n || m >= pub.n) throw new Error('Số nguyên thông điệp phải nằm trong khoảng 0 đến n − 1.');
    return modPow(m, pub.e, pub.n);
  }

  /**
   * RSADP: m = c^d mod n. Dùng định lý số dư Trung Hoa (CRT) khi có p, q, dP, dQ, qInv:
   * m1 = c^dP mod p, m2 = c^dQ mod q, h = qInv·(m1 − m2) mod p, m = m2 + h·q.
   * opts.crt = false buộc dùng công thức trực tiếp (để kiểm chứng).
   */
  function decryptInt(priv, c, opts) {
    c = toBig(c, 'Bản mã c');
    if (c < 0n || c >= priv.n) throw new Error('Số nguyên bản mã phải nằm trong khoảng 0 đến n − 1.');
    const useCrt = !(opts && opts.crt === false) && priv.p && priv.q && priv.dP !== undefined && priv.dQ !== undefined && priv.qInv !== undefined;
    if (!useCrt) {
      if (priv.d === undefined) throw new Error('Khoá không có số mũ bí mật d.');
      return modPow(c, priv.d, priv.n);
    }
    const m1 = modPow(c, priv.dP, priv.p);
    const m2 = modPow(c, priv.dQ, priv.q);
    const h = mod(priv.qInv * (m1 - m2), priv.p);
    return m2 + h * priv.q;
  }

  /** Kiểm chứng rằng giải mã CRT và giải mã trực tiếp cho cùng kết quả với một bản mã. */
  function verifyCrt(priv, c) {
    const a = decryptInt(priv, c);
    const b = decryptInt(priv, c, { crt: false });
    return { crt: a, direct: b, equal: a === b };
  }

  // ---------------------------------------------------------------------------
  // Đệm OAEP và PKCS#1 v1.5 (RFC 8017 §7.1, §7.2)
  // ---------------------------------------------------------------------------

  const DECRYPT_FAIL = 'Giải mã thất bại.';
  const OAEP_SHORT = 'Khoá quá ngắn cho đệm OAEP-SHA256 (cần modulo từ 528 bit, tức k ≥ 2·32 + 2 byte). Hãy dùng khoá dài hơn hoặc PKCS#1 v1.5.';
  function decryptError() { return new Error(DECRYPT_FAIL); }

  /** MGF1 với SHA-256 (RFC 8017 Phụ lục B.2.1). */
  function mgf1(seed, maskLen) {
    const out = new Uint8Array(maskLen);
    const block = new Uint8Array(seed.length + 4);
    block.set(seed);
    let off = 0;
    for (let counter = 0; off < maskLen; counter++) {
      block[seed.length] = (counter >>> 24) & 0xff;
      block[seed.length + 1] = (counter >>> 16) & 0xff;
      block[seed.length + 2] = (counter >>> 8) & 0xff;
      block[seed.length + 3] = counter & 0xff;
      const h = SHA256.digest(block);
      const take = Math.min(h.length, maskLen - off);
      out.set(h.subarray(0, take), off);
      off += take;
    }
    return out;
  }

  function labelBytes(label) {
    if (label === undefined || label === null) return new Uint8Array(0);
    return typeof label === 'string' ? Bytes.utf8Encode(label) : label;
  }

  /** Số byte thông điệp tối đa trong một khối với kiểu đệm đã chọn. */
  function maxMessageBytes(n, padding) {
    const k = byteLength(n);
    if (padding === 'oaep') return k - 2 * HLEN - 2;
    if (padding === 'pkcs1') return k - 11;
    if (padding === 'raw') return k - 1;
    throw new Error('Kiểu đệm không hợp lệ.');
  }

  /** EME-OAEP mã hoá: EM = 0x00 ‖ maskedSeed ‖ maskedDB. opts.seed chỉ dùng cho kiểm thử. */
  function oaepEncode(message, k, opts) {
    const o = opts || {};
    const mLen = message.length;
    if (k < 2 * HLEN + 2) throw new Error(OAEP_SHORT);
    if (mLen > k - 2 * HLEN - 2) throw new Error(`Thông điệp quá dài: tối đa ${k - 2 * HLEN - 2} byte cho mỗi khối OAEP.`);
    const lHash = SHA256.digest(labelBytes(o.label));
    const db = new Uint8Array(k - HLEN - 1);
    db.set(lHash, 0);
    db[k - mLen - HLEN - 2] = 0x01; // PS là các byte 0 nằm giữa lHash và 0x01.
    db.set(message, k - mLen - HLEN - 1);
    const seed = o.seed || Bytes.randomBytes(HLEN);
    if (seed.length !== HLEN) throw new Error('Seed OAEP phải dài 32 byte.');
    const maskedDB = Bytes.xor(db, mgf1(seed, db.length));
    const maskedSeed = Bytes.xor(seed, mgf1(maskedDB, HLEN));
    return Bytes.concat(new Uint8Array([0]), maskedSeed, maskedDB);
  }

  /**
   * EME-OAEP giải mã. Mọi lỗi định dạng đều trả về cùng một thông báo chung để không
   * tạo kênh rò rỉ (tấn công Manger); việc kiểm tra được gom lại rồi mới quyết định.
   */
  function oaepDecode(em, k, opts) {
    const o = opts || {};
    if (k < 2 * HLEN + 2 || em.length !== k) throw decryptError();
    const lHash = SHA256.digest(labelBytes(o.label));
    const y = em[0];
    const maskedSeed = em.subarray(1, 1 + HLEN);
    const maskedDB = em.subarray(1 + HLEN);
    const seed = Bytes.xor(maskedSeed, mgf1(maskedDB, HLEN));
    const db = Bytes.xor(maskedDB, mgf1(seed, maskedDB.length));
    let bad = y;
    for (let i = 0; i < HLEN; i++) bad |= db[i] ^ lHash[i];
    // Tìm byte 0x01 đầu tiên sau PS mà không thoát sớm khỏi vòng lặp.
    let sepIndex = 0, found = 0;
    for (let i = HLEN; i < db.length; i++) {
      const isOne = db[i] === 1 ? 1 : 0;
      const isZero = db[i] === 0 ? 1 : 0;
      if (!found && isOne) sepIndex = i;
      if (!found && !isOne && !isZero) bad |= 1;
      found |= isOne;
    }
    if (!found) bad |= 1;
    if (bad) throw decryptError();
    return db.slice(sepIndex + 1);
  }

  /** EME-PKCS1-v1_5 mã hoá: EM = 0x00 ‖ 0x02 ‖ PS (khác 0, ít nhất 8 byte) ‖ 0x00 ‖ M. */
  function pkcs1Encode(message, k) {
    const mLen = message.length;
    if (k < 11) throw new Error('Khoá quá ngắn để dùng đệm PKCS#1 v1.5.');
    if (mLen > k - 11) throw new Error(`Thông điệp quá dài: tối đa ${k - 11} byte cho mỗi khối PKCS#1 v1.5.`);
    const psLen = k - mLen - 3;
    const ps = new Uint8Array(psLen);
    let filled = 0;
    while (filled < psLen) {
      const rnd = Bytes.randomBytes(psLen - filled + 8);
      for (let i = 0; i < rnd.length && filled < psLen; i++) if (rnd[i] !== 0) ps[filled++] = rnd[i];
    }
    return Bytes.concat(new Uint8Array([0, 2]), ps, new Uint8Array([0]), message);
  }

  /** EME-PKCS1-v1_5 giải mã; mọi lỗi trả về thông báo chung (chống tấn công Bleichenbacher). */
  function pkcs1Decode(em, k) {
    if (k < 11 || em.length !== k) throw decryptError();
    let bad = em[0] | (em[1] ^ 2);
    let sep = 0;
    for (let i = 2; i < k; i++) if (sep === 0 && em[i] === 0) sep = i;
    if (sep === 0 || sep < 10) bad |= 1;
    if (bad) throw decryptError();
    return em.slice(sep + 1);
  }

  /** Mã hoá một khối (thông điệp ≤ giới hạn) và trả về bản mã k byte. */
  function encryptBlock(pub, message, padding, opts) {
    const k = byteLength(pub.n);
    let em;
    if (padding === 'oaep') em = oaepEncode(message, k, opts);
    else if (padding === 'pkcs1') em = pkcs1Encode(message, k);
    else if (padding === 'raw') {
      if (message.length > k - 1) throw new Error(`Thông điệp quá dài: tối đa ${k - 1} byte cho mỗi khối RSA thuần.`);
      em = message;
    } else throw new Error('Kiểu đệm không hợp lệ.');
    const c = encryptInt(pub, Bytes.toBigInt(em));
    return Bytes.fromBigInt(c, k);
  }

  /**
   * Giải mã một khối bản mã k byte. Với RSA thuần, fullLength cho biết khối có đủ k − 1 byte hay không
   * (khối cuối được xuất theo độ dài tối thiểu nên mất các byte 0x00 đứng đầu).
   */
  function decryptBlock(priv, block, padding, opts, fullLength) {
    const k = byteLength(priv.n);
    if (block.length !== k) throw (padding === 'raw' ? new Error(`Mỗi khối bản mã phải dài đúng ${k} byte.`) : decryptError());
    const c = Bytes.toBigInt(block);
    if (c >= priv.n) throw (padding === 'raw' ? new Error('Khối bản mã lớn hơn hoặc bằng n.') : decryptError());
    const m = decryptInt(priv, c);
    if (padding === 'raw') {
      if (fullLength) {
        if (bitLength(m) > (k - 1) * 8) throw new Error('Khối giải mã vượt quá k − 1 byte; có thể sai khoá.');
        return Bytes.fromBigInt(m, k - 1);
      }
      return m === 0n ? new Uint8Array(0) : Bytes.fromBigInt(m);
    }
    const em = Bytes.fromBigInt(m, k);
    if (padding === 'oaep') return oaepDecode(em, k, opts);
    if (padding === 'pkcs1') return pkcs1Decode(em, k);
    throw new Error('Kiểu đệm không hợp lệ.');
  }

  function oaepEncrypt(pub, message, opts) { return encryptBlock(pub, message, 'oaep', opts); }
  function oaepDecrypt(priv, cipher, opts) { return decryptBlock(priv, cipher, 'oaep', opts); }
  function pkcs1Encrypt(pub, message) { return encryptBlock(pub, message, 'pkcs1'); }
  function pkcs1Decrypt(priv, cipher) { return decryptBlock(priv, cipher, 'pkcs1'); }

  /**
   * Mã hoá thông điệp tuỳ ý độ dài: chia thành các khối theo giới hạn của kiểu đệm,
   * mã hoá từng khối rồi nối bản mã (mỗi khối k byte).
   */
  function encryptMessage(pub, message, options) {
    const o = options || {};
    const padding = o.padding || 'oaep';
    const k = byteLength(pub.n);
    const size = maxMessageBytes(pub.n, padding);
    if (size < 1) {
      throw new Error(padding === 'oaep'
        ? OAEP_SHORT
        : 'Khoá quá ngắn cho kiểu đệm này.');
    }
    const count = Math.max(1, Math.ceil(message.length / size));
    const out = new Uint8Array(count * k);
    for (let i = 0; i < count; i++) {
      const chunk = message.subarray(i * size, Math.min(message.length, (i + 1) * size));
      out.set(encryptBlock(pub, chunk, padding, o), i * k);
    }
    return { ciphertext: out, blocks: count, blockSize: size, k, padding };
  }

  /** Giải mã bản mã gồm nhiều khối k byte nối liền và ghép lại thông điệp. */
  function decryptMessage(priv, cipher, options) {
    const o = options || {};
    const padding = o.padding || 'oaep';
    const k = byteLength(priv.n);
    if (cipher.length === 0 || cipher.length % k !== 0) {
      throw new Error(`Độ dài bản mã (${cipher.length} byte) phải là bội số dương của ${k} byte (độ dài modulo).`);
    }
    const count = cipher.length / k;
    const parts = [];
    for (let i = 0; i < count; i++) {
      parts.push(decryptBlock(priv, cipher.subarray(i * k, (i + 1) * k), padding, o, i < count - 1));
    }
    return { plaintext: Bytes.concat(...parts), blocks: count, blockSize: maxMessageBytes(priv.n, padding), k, padding };
  }

  // ---------------------------------------------------------------------------
  // DER ASN.1 tối giản
  // ---------------------------------------------------------------------------

  const TAG = { INTEGER: 0x02, BIT_STRING: 0x03, OCTET_STRING: 0x04, NULL: 0x05, OID: 0x06, SEQUENCE: 0x30 };
  const OID_RSA = '1.2.840.113549.1.1.1';

  function derLength(len) {
    if (len < 0x80) return new Uint8Array([len]);
    const bytes = [];
    while (len > 0) { bytes.unshift(len & 0xff); len = Math.floor(len / 256); }
    return new Uint8Array([0x80 | bytes.length, ...bytes]);
  }

  function derTLV(tag, value) { return Bytes.concat(new Uint8Array([tag]), derLength(value.length), value); }

  function derInteger(n) {
    n = toBig(n);
    if (n < 0n) throw new Error('Không hỗ trợ số nguyên âm trong DER.');
    let b = Bytes.fromBigInt(n);
    if (b[0] & 0x80) b = Bytes.concat(new Uint8Array([0]), b); // Thêm 0x00 để giữ số dương.
    return derTLV(TAG.INTEGER, b);
  }

  function derSequence(...items) { return derTLV(TAG.SEQUENCE, Bytes.concat(...items)); }
  function derNull() { return new Uint8Array([TAG.NULL, 0]); }
  function derOctetString(b) { return derTLV(TAG.OCTET_STRING, b); }
  function derBitString(b) { return derTLV(TAG.BIT_STRING, Bytes.concat(new Uint8Array([0]), b)); }

  function derOid(str) {
    const parts = str.split('.').map(Number);
    const out = [40 * parts[0] + parts[1]];
    for (let i = 2; i < parts.length; i++) {
      let v = parts[i];
      const tmp = [v & 0x7f];
      v = Math.floor(v / 128);
      while (v > 0) { tmp.unshift((v & 0x7f) | 0x80); v = Math.floor(v / 128); }
      out.push(...tmp);
    }
    return derTLV(TAG.OID, new Uint8Array(out));
  }

  const ASN_ERR = 'Cấu trúc DER/ASN.1 của khoá không hợp lệ';

  /** Đọc một phần tử TLV tại vị trí off; trả về { tag, value, end }. */
  function derRead(buf, off) {
    if (off + 2 > buf.length) throw new Error(ASN_ERR + ': dữ liệu bị cắt cụt.');
    const tag = buf[off];
    let len = buf[off + 1];
    let p = off + 2;
    if (len & 0x80) {
      const nb = len & 0x7f;
      if (nb === 0) throw new Error(ASN_ERR + ': không hỗ trợ độ dài không xác định.');
      if (nb > 4 || p + nb > buf.length) throw new Error(ASN_ERR + ': độ dài phần tử không hợp lệ.');
      len = 0;
      for (let i = 0; i < nb; i++) len = len * 256 + buf[p + i];
      p += nb;
    }
    if (p + len > buf.length) throw new Error(ASN_ERR + ': độ dài vượt quá dữ liệu.');
    return { tag, value: buf.subarray(p, p + len), end: p + len };
  }

  /** Đọc toàn bộ phần tử con của một SEQUENCE. */
  function derChildren(seq) {
    const out = [];
    let off = 0;
    while (off < seq.length) {
      const el = derRead(seq, off);
      out.push(el);
      off = el.end;
    }
    return out;
  }

  function expectTag(el, tag, what) {
    if (!el || el.tag !== tag) throw new Error(`${ASN_ERR}: thiếu hoặc sai kiểu trường ${what}.`);
    return el;
  }

  function readSequence(buf, what) {
    const el = derRead(buf, 0);
    expectTag(el, TAG.SEQUENCE, what);
    // DER không cho phép dữ liệu thừa sau cấu trúc (kể cả cấu trúc lồng trong BIT STRING/OCTET STRING).
    if (el.end !== buf.length) throw new Error(`${ASN_ERR}: có dữ liệu thừa sau ${what}.`);
    return derChildren(el.value);
  }

  function readInteger(el, what) {
    expectTag(el, TAG.INTEGER, what);
    if (el.value.length === 0) throw new Error(`${ASN_ERR}: số nguyên ${what} rỗng.`);
    if (el.value[0] & 0x80) throw new Error(`${ASN_ERR}: số nguyên ${what} âm.`);
    return Bytes.toBigInt(el.value);
  }

  function decodeOid(bytes) {
    const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
    let v = 0;
    for (let i = 1; i < bytes.length; i++) {
      v = v * 128 + (bytes[i] & 0x7f);
      if (!(bytes[i] & 0x80)) { parts.push(v); v = 0; }
    }
    return parts.join('.');
  }

  // Cấu trúc theo RFC 8017 Phụ lục A.1 (PKCS#1), RFC 5280 §4.1 (SPKI), RFC 5208 §5 (PKCS#8).
  function encodeRsaPublicKey(key) { return derSequence(derInteger(key.n), derInteger(key.e)); }

  function encodeRsaPrivateKey(key) {
    for (const f of ['n', 'e', 'd', 'p', 'q', 'dP', 'dQ', 'qInv']) {
      if (key[f] === undefined) throw new Error(`Khoá bí mật thiếu thành phần ${f}.`);
    }
    return derSequence(derInteger(0n), derInteger(key.n), derInteger(key.e), derInteger(key.d),
      derInteger(key.p), derInteger(key.q), derInteger(key.dP), derInteger(key.dQ), derInteger(key.qInv));
  }

  function algorithmIdentifier() { return derSequence(derOid(OID_RSA), derNull()); }

  function encodeSpki(key) { return derSequence(algorithmIdentifier(), derBitString(encodeRsaPublicKey(key))); }
  function encodePkcs8(key) { return derSequence(derInteger(0n), algorithmIdentifier(), derOctetString(encodeRsaPrivateKey(key))); }

  function decodeRsaPublicKey(der) {
    const c = readSequence(der, 'RSAPublicKey');
    if (c.length !== 2) throw new Error(ASN_ERR + ': RSAPublicKey phải gồm đúng hai số nguyên n và e.');
    return { n: readInteger(c[0], 'n'), e: readInteger(c[1], 'e') };
  }

  function decodeRsaPrivateKey(der) {
    const c = readSequence(der, 'RSAPrivateKey');
    if (c.length < 9) throw new Error(ASN_ERR + ': RSAPrivateKey thiếu thành phần.');
    const version = readInteger(c[0], 'version');
    if (version !== 0n || c.length !== 9) throw new Error('Chỉ hỗ trợ khoá RSA hai số nguyên tố (version = 0, đúng 9 trường).');
    const names = ['n', 'e', 'd', 'p', 'q', 'dP', 'dQ', 'qInv'];
    const key = {};
    names.forEach((nm, i) => { key[nm] = readInteger(c[i + 1], nm); });
    return key;
  }

  function checkAlgorithm(el) {
    expectTag(el, TAG.SEQUENCE, 'AlgorithmIdentifier');
    const a = derChildren(el.value);
    expectTag(a[0], TAG.OID, 'OID thuật toán');
    const oid = decodeOid(a[0].value);
    if (oid !== OID_RSA) throw new Error(`Khoá không phải RSA (OID thuật toán ${oid}, cần ${OID_RSA}).`);
  }

  function decodeSpki(der) {
    const c = readSequence(der, 'SubjectPublicKeyInfo');
    checkAlgorithm(c[0]);
    const bs = expectTag(c[1], TAG.BIT_STRING, 'subjectPublicKey');
    if (bs.value[0] !== 0) throw new Error(ASN_ERR + ': BIT STRING có bit thừa.');
    return decodeRsaPublicKey(bs.value.subarray(1));
  }

  function decodePkcs8(der) {
    const c = readSequence(der, 'PrivateKeyInfo');
    const version = readInteger(c[0], 'version');
    if (version !== 0n && version !== 1n) throw new Error(ASN_ERR + ': phiên bản PKCS#8 không hỗ trợ.');
    checkAlgorithm(c[1]);
    const os = expectTag(c[2], TAG.OCTET_STRING, 'privateKey');
    return decodeRsaPrivateKey(os.value);
  }

  // ---------------------------------------------------------------------------
  // PEM
  // ---------------------------------------------------------------------------

  const PEM_LABELS = {
    'RSA PUBLIC KEY': { type: 'public', format: 'pkcs1', decode: decodeRsaPublicKey },
    'PUBLIC KEY': { type: 'public', format: 'spki', decode: decodeSpki },
    'RSA PRIVATE KEY': { type: 'private', format: 'pkcs1', decode: decodeRsaPrivateKey },
    'PRIVATE KEY': { type: 'private', format: 'pkcs8', decode: decodePkcs8 },
  };

  function toPem(label, der) {
    const b64 = Bytes.toBase64(der);
    const lines = b64.match(/.{1,64}/g) || [];
    return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
  }

  /** Xuất khoá công khai: format 'spki' (PUBLIC KEY, mặc định) hoặc 'pkcs1' (RSA PUBLIC KEY). */
  function exportPublicPem(key, format) {
    return format === 'pkcs1' ? toPem('RSA PUBLIC KEY', encodeRsaPublicKey(key)) : toPem('PUBLIC KEY', encodeSpki(key));
  }

  /** Xuất khoá bí mật: format 'pkcs8' (PRIVATE KEY, mặc định) hoặc 'pkcs1' (RSA PRIVATE KEY). */
  function exportPrivatePem(key, format) {
    return format === 'pkcs1' ? toPem('RSA PRIVATE KEY', encodeRsaPrivateKey(key)) : toPem('PRIVATE KEY', encodePkcs8(key));
  }

  /**
   * Kiểm tra tính nhất quán của khoá. Khoá công khai: n lẻ, đủ lớn, 3 ≤ e < n, e lẻ.
   * Khoá bí mật: thêm n = p·q, p và q nguyên tố, e·d ≡ 1 (mod λ(n)), dP, dQ, qInv khớp.
   */
  function validateKey(key, isPrivate) {
    const { n, e } = key;
    if (n < 15n || (n & 1n) === 0n) throw new Error('Modulo n không hợp lệ (phải là số lẻ đủ lớn).');
    if (e < 3n || (e & 1n) === 0n || e >= n) throw new Error('Số mũ công khai e không hợp lệ (phải lẻ, ≥ 3 và nhỏ hơn n).');
    if (!isPrivate) return;
    const { d, p, q } = key;
    if (p * q !== n) throw new Error('Khoá không hợp lệ: n khác p × q.');
    if (p === q) throw new Error('Khoá không hợp lệ: p trùng q.');
    if (!isProbablePrime(p) || !isProbablePrime(q)) throw new Error('Khoá không hợp lệ: p hoặc q không phải số nguyên tố.');
    const lambda = lcm(p - 1n, q - 1n);
    if (d <= 0n || d >= n) throw new Error('Khoá không hợp lệ: d nằm ngoài khoảng cho phép.');
    if (mod(e * d, lambda) !== 1n) throw new Error('Khoá không hợp lệ: e·d không đồng dư 1 theo modulo λ(n).');
    if (key.dP !== undefined && key.dP !== d % (p - 1n)) throw new Error('Khoá không hợp lệ: dP khác d mod (p − 1).');
    if (key.dQ !== undefined && key.dQ !== d % (q - 1n)) throw new Error('Khoá không hợp lệ: dQ khác d mod (q − 1).');
    if (key.qInv !== undefined && mod(key.qInv * q, p) !== 1n) throw new Error('Khoá không hợp lệ: qInv không phải nghịch đảo của q theo modulo p.');
  }

  /**
   * Nhập khoá từ văn bản PEM. Trả về { type: 'public' | 'private', format, key }.
   * Khoá bí mật được bổ sung phi, lambda, dPhi, bits để hiển thị.
   */
  function importPem(text) {
    const src = String(text || '');
    if (/-----BEGIN ENCRYPTED PRIVATE KEY-----/.test(src) || /Proc-Type:\s*4,ENCRYPTED/.test(src)) {
      throw new Error('Không hỗ trợ khoá bí mật được bảo vệ bằng mật khẩu.');
    }
    const m = src.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/);
    if (!m) throw new Error('Không tìm thấy khối PEM hợp lệ (cần dòng -----BEGIN ...----- và -----END ...----- khớp nhau).');
    const info = PEM_LABELS[m[1]];
    if (!info) throw new Error(`Loại PEM "${m[1]}" không được hỗ trợ. Hỗ trợ: ${Object.keys(PEM_LABELS).join(', ')}.`);
    let der;
    try { der = Bytes.fromBase64(m[2].replace(/\s+/g, '')); } catch { throw new Error('Nội dung Base64 bên trong PEM không hợp lệ.'); }
    if (der.length === 0) throw new Error('Khối PEM rỗng.');
    const outer = derRead(der, 0);
    if (outer.end !== der.length) throw new Error(ASN_ERR + ': có dữ liệu thừa sau cấu trúc khoá.');
    const raw = info.decode(der);
    validateKey(raw, info.type === 'private');
    let key = raw;
    if (info.type === 'private') {
      // Giữ nguyên d trong tệp (OpenSSL thường tính d theo φ(n)); dLambda là d theo λ(n) để so sánh.
      key = Object.assign(buildPrivateKey(raw.p, raw.q, raw.e), { d: raw.d, dP: raw.dP, dQ: raw.dQ, qInv: raw.qInv });
    } else {
      key = { n: raw.n, e: raw.e, bits: bitLength(raw.n) };
    }
    return { type: info.type, format: info.format, key };
  }

  // ---------------------------------------------------------------------------
  // Chế độ học: dựng khoá từ p, q, e nhỏ và trả về toàn bộ các bước
  // ---------------------------------------------------------------------------

  /**
   * Tính khoá RSA từ p, q, e nhỏ (p, q < 10^12) kèm trace từng bước:
   * kiểm tra nguyên tố, n, φ(n), λ(n), gcd(e, λ), bảng Euclid mở rộng tìm d.
   * Ném lỗi tiếng Việt khi đầu vào không hợp lệ.
   */
  function learnKey(pIn, qIn, eIn) {
    const p = toBig(pIn, 'p'), q = toBig(qIn, 'q'), e = toBig(eIn, 'e');
    const LIMIT = 1000000000000n;
    if (p < 2n || p >= LIMIT) throw new Error('p phải là số nguyên trong khoảng 2 đến 10^12 − 1.');
    if (q < 2n || q >= LIMIT) throw new Error('q phải là số nguyên trong khoảng 2 đến 10^12 − 1.');
    const fp = smallestFactor(p), fq = smallestFactor(q);
    if (fp !== p) throw new Error(`p = ${p} không phải số nguyên tố (chia hết cho ${fp}).`);
    if (fq !== q) throw new Error(`q = ${q} không phải số nguyên tố (chia hết cho ${fq}).`);
    // RSA dùng hai số nguyên tố lẻ: với p = 2 thì dP = d mod 1 = 0 và giải mã CRT sai khi c chẵn.
    if (p === 2n) throw new Error('p phải là số nguyên tố lẻ (khác 2) để n lẻ và giải mã CRT đúng.');
    if (q === 2n) throw new Error('q phải là số nguyên tố lẻ (khác 2) để n lẻ và giải mã CRT đúng.');
    if (p === q) throw new Error('p và q phải khác nhau; nếu p = q thì φ(n) dễ tính từ √n.');
    const n = p * q;
    const phi = (p - 1n) * (q - 1n);
    const lambda = lcm(p - 1n, q - 1n);
    if (e <= 1n || e >= phi) throw new Error(`e phải nằm trong khoảng 2 đến φ(n) − 1 = ${phi - 1n}.`);
    const gPhi = gcd(e, phi), gLambda = gcd(e, lambda);
    if (gLambda !== 1n) throw new Error(`gcd(e, λ(n)) = gcd(${e}, ${lambda}) = ${gLambda} khác 1 nên không tồn tại d. Hãy chọn e khác.`);
    const eg = egcd(lambda, mod(e, lambda), { trace: true });
    const d = mod(eg.y, lambda);
    const res = {
      p, q, e, n, phi, lambda, gcdPhi: gPhi, gcdLambda: gLambda,
      egcd: eg, d,
      dPhi: gPhi === 1n ? modInverse(e, phi) : null,
      bits: bitLength(n),
      dP: d % (p - 1n), dQ: d % (q - 1n), qInv: modInverse(q, p),
    };
    return res;
  }

  return {
    ALLOWED_BITS, DEFAULT_E, HLEN, MR_ROUNDS, SMALL_PRIMES, DECRYPT_FAIL,
    toBig, mod, gcd, lcm, egcd, modInverse, modPow, bitLength, byteLength,
    randomBigInt, randomRange, isProbablePrime, smallestFactor,
    generateKeyPair, buildPrivateKey, validatePublicExponent, publicOf,
    encryptInt, decryptInt, verifyCrt,
    mgf1, maxMessageBytes, oaepEncode, oaepDecode, pkcs1Encode, pkcs1Decode,
    oaepEncrypt, oaepDecrypt, pkcs1Encrypt, pkcs1Decrypt,
    encryptMessage, decryptMessage,
    exportPublicPem, exportPrivatePem, importPem, validateKey,
    der: { encodeRsaPublicKey, encodeRsaPrivateKey, encodeSpki, encodePkcs8, decodeRsaPublicKey, decodeRsaPrivateKey, decodeSpki, decodePkcs8 },
    learnKey,
  };
});
