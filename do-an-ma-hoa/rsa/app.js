/*
 * Giao diện ứng dụng RSA: nối các tab với lõi window.RSA.
 * Mọi trình xử lý sự kiện được bọc để lỗi bất ngờ chỉ hiện thông báo, không làm hỏng trang.
 */
(function () {
  'use strict';

  const UI = window.UI;
  const { $, escapeHtml, ICONS, toast, download, bindTabs, radioValue, setFieldError, showAlert, formatMs } = UI;
  const RSA = window.RSA;
  const Bytes = window.Bytes;

  /** Báo lỗi không mong muốn cho người dùng thay vì để trang hỏng. */
  function report(err) {
    if (window.console) console.error(err);
    toast((err && err.message) || 'Đã xảy ra lỗi không mong muốn.', 'err');
  }

  /** Bọc trình xử lý (đồng bộ hoặc bất đồng bộ) để bắt mọi lỗi. */
  function safe(fn) {
    return function (...args) {
      try {
        const r = fn.apply(this, args);
        if (r && typeof r.catch === 'function') r.catch(report);
      } catch (err) { report(err); }
    };
  }

  window.addEventListener('unhandledrejection', (ev) => { ev.preventDefault(); report(ev.reason); });

  const state = {
    key: null,          // Khoá hiện tại (BigInt), có thể chỉ có phần công khai.
    isPrivate: false,
    source: '',
    genMs: null,
    candidates: null,
    controller: null,   // AbortController của lần sinh khoá đang chạy.
    lastCipher: null,   // Bản mã gần nhất (byte) để đổi định dạng hiển thị.
    learn: null,        // Kết quả chế độ học gần nhất.
  };

  const big = (x) => x.toString();
  const plural = (n) => n.toLocaleString('vi-VN');

  // ===========================================================================
  // Tab Sinh khoá
  // ===========================================================================

  function currentBits() { return Number(radioValue('bits')); }

  function updateBitsHint() {
    const bits = currentBits();
    const warn = $('#bits-warn');
    const hint = $('#bits-hint');
    if (bits === 512) {
      showAlert(warn, 'warn', 'Khoá 512 bit KHÔNG an toàn: modulo cỡ này đã bị phân tích thừa số công khai từ năm 1999. Chỉ dùng để học. Khoá 512 bit cũng quá ngắn cho đệm OAEP-SHA256.');
    } else if (bits === 1024) {
      showAlert(warn, 'warn', 'Khoá 1024 bit không còn được khuyến nghị (NIST SP 800-131A đã ngừng chấp nhận). Hãy dùng 2048 bit trở lên cho dữ liệu thật.');
    } else {
      showAlert(warn, 'warn', '');
    }
    hint.textContent = bits >= 3072
      ? 'Khoá lớn có thể mất từ vài giây đến khoảng một phút; bạn có thể huỷ bất cứ lúc nào.'
      : bits === 2048 ? '2048 bit là mức tối thiểu khuyến nghị hiện nay.' : 'Sinh rất nhanh, phù hợp để thử nghiệm.';
  }

  /** Đọc và kiểm tra e; trả về BigInt hoặc null nếu lỗi (đã hiện lỗi tại trường). */
  function readPublicExponent() {
    const input = $('#gen-e');
    const raw = input.value.trim();
    if (!/^\d+$/.test(raw)) { setFieldError(input, 'e phải là số nguyên dương viết bằng chữ số thập phân.'); return null; }
    try {
      const e = BigInt(raw);
      RSA.validatePublicExponent(e);
      setFieldError(input, '');
      return e;
    } catch (err) {
      setFieldError(input, err.message);
      return null;
    }
  }

  function setProgress(pct, running) {
    const bar = $('#gen-progress');
    const v = Math.max(0, Math.min(100, Math.round(pct)));
    bar.setAttribute('aria-valuenow', String(v));
    bar.classList.toggle('running', !!running);
    $('#gen-progress-bar').style.width = v + '%';
  }

  function setGenerating(on) {
    $('#gen-btn').disabled = on;
    $('#gen-cancel').hidden = !on;
    $('#crypt-quickgen').disabled = on;
    document.querySelectorAll('input[name="bits"]').forEach((r) => { r.disabled = on; });
    $('#gen-e').disabled = on;
    $('#gen-btn').textContent = on ? 'Đang sinh khoá…' : 'Sinh khoá';
  }

  async function generate() {
    if (state.controller) return;
    const e = readPublicExponent();
    if (e === null) { $('#gen-e').focus(); return; }
    const bits = currentBits();
    const status = $('#gen-status');
    const controller = new AbortController();
    state.controller = controller;
    setGenerating(true);
    $('#gen-progress-wrap').hidden = false;
    setProgress(2, true);
    status.textContent = `Đang tìm hai số nguyên tố ${bits / 2} bit…`;
    const t0 = performance.now();
    try {
      const key = await RSA.generateKeyPair(bits, {
        e,
        signal: controller.signal,
        onProgress(p) {
          if (p.stage === 'done') return;
          // Tiến độ ước lượng: mỗi số nguyên tố chiếm một nửa thanh, tiệm cận theo số ứng viên kỳ vọng.
          const base = p.stage === 'p' ? 0 : 50;
          setProgress(base + 50 * (1 - Math.exp(-p.candidates / p.expected)), true);
          status.textContent = `Đang tìm ${p.stage}: đã thử ${plural(p.candidates)} ứng viên (tổng ${plural(p.total)}).`;
        },
      });
      const ms = performance.now() - t0;
      setProgress(100, false);
      status.textContent = `Hoàn tất sau ${formatMs(ms)}, đã thử ${plural(key.candidates)} ứng viên.`;
      setKey(key, true, `Sinh trong trình duyệt, e = ${e}.`, { ms, candidates: key.candidates });
      toast(`Đã sinh khoá ${bits} bit.`, 'ok');
    } catch (err) {
      setProgress(0, false);
      if (err && err.name === 'AbortError') {
        status.textContent = 'Đã huỷ sinh khoá.';
        $('#gen-progress-wrap').hidden = true;
      } else {
        status.textContent = '';
        report(err);
      }
    } finally {
      // Nút Huỷ sắp bị ẩn: chuyển tiêu điểm về nút Sinh khoá để người dùng bàn phím không bị mất vị trí.
      const cancelFocused = document.activeElement === $('#gen-cancel');
      state.controller = null;
      setGenerating(false);
      if (cancelFocused) $('#gen-btn').focus();
    }
  }

  /** Đặt khoá hiện tại và cập nhật toàn bộ giao diện phụ thuộc. */
  function setKey(key, isPrivate, source, meta) {
    state.key = key;
    state.isPrivate = isPrivate;
    state.source = source;
    state.genMs = meta && meta.ms !== undefined ? meta.ms : null;
    state.candidates = meta && meta.candidates !== undefined ? meta.candidates : null;
    state.lastCipher = null;
    renderKey();
    // Kết quả cũ thuộc khoá trước nên xoá đi để tránh nhầm lẫn.
    clearCryptResult();
    updateCryptUI();
  }

  function kvRow(name, sub, value) {
    return `<dt>${name}<small>${sub}</small></dt><dd tabindex="0">${escapeHtml(value)}</dd>`;
  }

  function renderKey() {
    const k = state.key;
    const bits = RSA.bitLength(k.n);
    $('#key-badge').textContent = `Khoá ${bits} bit · ${state.isPrivate ? 'có khoá bí mật' : 'chỉ khoá công khai'}`;
    $('#key-source').textContent = state.source;
    $('#key-stats').hidden = false;
    $('#stat-bits').textContent = String(bits);
    $('#stat-time').textContent = state.genMs !== null ? formatMs(state.genMs) : 'Nhập từ PEM';
    $('#stat-cands').textContent = state.candidates !== null ? plural(state.candidates) : '–';
    $('#stat-type').textContent = state.isPrivate ? 'Bí mật' : 'Công khai';

    const rows = [kvRow('n', `${bits} bit`, big(k.n)), kvRow('e', `${RSA.bitLength(k.e)} bit`, big(k.e))];
    // Khoá nhập từ PEM có thể chứa d theo φ(n) (OpenSSL) thay vì theo λ(n).
    const dLambda = k.dLambda !== undefined ? k.dLambda : k.d;
    const dSub = k.d === dLambda ? 'e⁻¹ mod λ(n)' : k.d === k.dPhi ? 'e⁻¹ mod φ(n), từ PEM' : 'từ PEM';
    if (state.isPrivate) {
      rows.push(
        kvRow('d', dSub, big(k.d)),
        kvRow('p', `${RSA.bitLength(k.p)} bit`, big(k.p)),
        kvRow('q', `${RSA.bitLength(k.q)} bit`, big(k.q)),
        kvRow('dP', 'd mod (p − 1)', big(k.dP)),
        kvRow('dQ', 'd mod (q − 1)', big(k.dQ)),
        kvRow('qInv', 'q⁻¹ mod p', big(k.qInv)),
        kvRow('φ(n)', '(p − 1)(q − 1)', big(k.phi)),
        kvRow('λ(n)', 'lcm(p − 1, q − 1)', big(k.lambda)),
      );
      if (k.d !== dLambda) rows.push(kvRow('d theo λ', 'e⁻¹ mod λ(n)', big(dLambda)));
      if (k.d !== k.dPhi) rows.push(kvRow('d theo φ', 'e⁻¹ mod φ(n)', big(k.dPhi)));
    }
    $('#key-kv').innerHTML = rows.join('');
    $('#key-details').hidden = false;
    let note = 'Khoá công khai chỉ gồm n và e: dùng được để mã hoá nhưng không giải mã được.';
    if (state.isPrivate) {
      if (dLambda === k.dPhi) note = 'Ở khoá này d theo λ(n) trùng với d theo φ(n).';
      else if (k.d === dLambda) note = 'd được tính theo λ(n) như FIPS 186-5 khuyến nghị; d theo φ(n) lớn hơn nhưng cũng giải mã đúng vì λ(n) chia hết φ(n).';
      else note = 'Tệp PEM lưu d theo φ(n) (cách làm thường gặp của OpenSSL); d theo λ(n) nhỏ hơn và cũng giải mã đúng vì λ(n) chia hết φ(n).';
      if (k.d !== dLambda && k.d !== k.dPhi) note = 'Giá trị d trong tệp PEM khác cả d theo λ(n) lẫn d theo φ(n) nhưng vẫn thoả e·d ≡ 1 (mod λ(n)) nên giải mã đúng.';
    }
    $('#key-note').textContent = note;
    $('#pem-grid').hidden = false;
    renderPem();
  }

  function renderPem() {
    const k = state.key;
    if (!k) return;
    $('#pem-public').value = RSA.exportPublicPem(k, $('#pub-format').value);
    const priv = $('#pem-private');
    const canPriv = state.isPrivate;
    priv.value = canPriv ? RSA.exportPrivatePem(k, $('#priv-format').value) : '';
    priv.placeholder = canPriv ? '' : 'Khoá hiện tại chỉ có phần công khai.';
    $('#priv-format').disabled = !canPriv;
    $('#dl-private').disabled = !canPriv;
  }

  function downloadPem(which) {
    if (!state.key) { toast('Chưa có khoá để tải về.', 'err'); return; }
    const bits = RSA.bitLength(state.key.n);
    const text = which === 'public' ? $('#pem-public').value : $('#pem-private').value;
    if (!text) { toast('Không có nội dung khoá để tải về.', 'err'); return; }
    download(`rsa-${bits}-${which === 'public' ? 'public' : 'private'}.pem`, text, 'application/x-pem-file');
  }

  async function importKey() {
    const input = $('#import-pem');
    const btn = $('#import-btn');
    const text = input.value.trim();
    if (!text) { setFieldError(input, 'Hãy dán nội dung PEM hoặc chọn tệp .pem.'); input.focus(); return; }
    // Nếu nhập trong lúc đang sinh khoá, khoá vừa sinh xong sẽ ghi đè khoá đã nhập.
    if (state.controller) { setFieldError(input, 'Đang sinh khoá. Hãy chờ sinh xong hoặc bấm Huỷ trước khi nhập khoá.'); return; }
    if (btn.disabled) return;
    // Kiểm tra Miller-Rabin cho p, q của khoá 4096 bit mất vài giây: báo trạng thái và nhường luồng để kịp vẽ lại.
    btn.disabled = true;
    btn.textContent = 'Đang kiểm tra khoá…';
    await new Promise((r) => setTimeout(r, 30));
    try {
      const res = RSA.importPem(text);
      setFieldError(input, '');
      const fmtName = { pkcs1: 'PKCS#1', spki: 'SPKI', pkcs8: 'PKCS#8' }[res.format];
      const isPrivate = res.type === 'private';
      setKey(res.key, isPrivate, `Nhập từ PEM ${fmtName} (${isPrivate ? 'khoá bí mật, đã kiểm tra n = p·q và e·d ≡ 1 mod λ(n)' : 'khoá công khai'}).`);
      toast('Đã nhập khoá thành công.', 'ok');
    } catch (err) {
      setFieldError(input, err.message);
      input.focus();
    } finally {
      btn.disabled = false;
      btn.textContent = 'Nhập khoá';
    }
  }

  async function importFile(ev) {
    const file = ev.target.files && ev.target.files[0];
    if (!file) return;
    // Xoá lựa chọn ngay để chọn lại cùng tệp vẫn phát sinh sự kiện change.
    ev.target.value = '';
    if (file.size > 256 * 1024) { setFieldError($('#import-pem'), 'Tệp quá lớn để là một khoá PEM (giới hạn 256 KB).'); return; }
    const bytes = await UI.readFileBytes(file);
    if (!Bytes.isValidUtf8(bytes)) { setFieldError($('#import-pem'), 'Tệp không phải văn bản PEM (không đọc được dạng UTF-8).'); return; }
    $('#import-pem').value = Bytes.utf8Decode(bytes);
    return importKey();
  }

  // ===========================================================================
  // Tab Mã hoá / Giải mã
  // ===========================================================================

  const PAD_NAMES = { oaep: 'OAEP-SHA256', pkcs1: 'PKCS#1 v1.5', raw: 'RSA thuần' };

  function cryptMode() { return radioValue('mode'); }
  function cryptPadding() { return radioValue('padding'); }
  function cryptFormat() { return radioValue('cfmt'); }

  function updateCryptUI() {
    const mode = cryptMode();
    const pad = cryptPadding();
    const fmt = cryptFormat();
    const k = state.key;
    $('#crypt-nokey').hidden = !!k;
    $('#crypt-run').textContent = mode === 'encrypt' ? 'Mã hoá' : 'Giải mã';
    $('#crypt-in-label').textContent = mode === 'encrypt' ? 'Thông điệp (UTF-8)' : `Bản mã (${fmt === 'hex' ? 'hex' : 'Base64'})`;
    $('#crypt-in').classList.toggle('mono', mode === 'decrypt');

    const warns = [];
    if (pad === 'raw') warns.push('RSA thuần (textbook) KHÔNG an toàn: tất định (cùng thông điệp cho cùng bản mã), có tính đồng cấu nhân và dễ bị tấn công khi thông điệp nhỏ. Chỉ dùng để học. Byte 0x00 ở đầu khối cuối sẽ bị mất khi giải mã.');
    if (pad === 'pkcs1') warns.push('PKCS#1 v1.5 chỉ nên dùng để tương thích với hệ thống cũ; dễ bị tấn công Bleichenbacher nếu bên giải mã để lộ lỗi đệm.');
    if (k && RSA.bitLength(k.n) <= 512) warns.push('Khoá hiện tại chỉ 512 bit hoặc ngắn hơn: rất yếu, có thể bị phân tích thừa số.');
    if (k && pad === 'oaep' && RSA.maxMessageBytes(k.n, 'oaep') < 1) warns.push('Khoá hiện tại quá ngắn cho OAEP-SHA256 (cần modulo từ 528 bit). Hãy chọn PKCS#1 v1.5 hoặc sinh khoá dài hơn.');
    if (k && mode === 'decrypt' && !state.isPrivate) warns.push('Khoá hiện tại chỉ có phần công khai nên không giải mã được. Hãy nhập khoá bí mật.');
    showAlert($('#pad-warn'), 'warn', warns.join(' '));

    updateLimit();
  }

  function updateLimit() {
    const k = state.key;
    const hint = $('#crypt-limit');
    if (!k) { hint.textContent = ''; $('#cs-limit').textContent = '–'; $('#cs-k').textContent = '–'; return; }
    const pad = cryptPadding();
    const size = RSA.maxMessageBytes(k.n, pad);
    const kBytes = RSA.byteLength(k.n);
    $('#cs-limit').textContent = size > 0 ? `${size} B` : 'không dùng được';
    $('#cs-k').textContent = `${kBytes} B`;
    if (cryptMode() === 'encrypt') {
      const len = Bytes.utf8Encode($('#crypt-in').value).length;
      hint.textContent = size > 0
        ? `${PAD_NAMES[pad]}: tối đa ${size} byte mỗi khối. Thông điệp hiện có ${len} byte, sẽ thành ${Math.max(1, Math.ceil(len / size))} khối (${Math.max(1, Math.ceil(len / size)) * kBytes} byte bản mã).`
        : '';
    } else {
      hint.textContent = `Bản mã phải là bội số của ${kBytes} byte (mỗi khối dài bằng n).`;
    }
  }

  function setCryptError(type, msg) { showAlert($('#crypt-error'), type, msg); }

  /** Xoá kết quả và số liệu thống kê đang hiển thị (khi lỗi hoặc đổi khoá). */
  function clearCryptResult() {
    const out = $('#crypt-out');
    out.textContent = '';
    out.classList.remove('ok');
    state.lastCipher = null;
    $('#cs-blocks').textContent = '–';
    $('#cs-time').textContent = '–';
  }

  function runCrypt() {
    const input = $('#crypt-in');
    const out = $('#crypt-out');
    setCryptError('err', '');
    setFieldError(input, '');
    clearCryptResult();
    if (!state.key) {
      setCryptError('err', 'Chưa có khoá. Hãy sinh hoặc nhập khoá ở tab Sinh khoá.');
      return;
    }
    const mode = cryptMode();
    const padding = cryptPadding();
    const fmt = cryptFormat();
    if (mode === 'encrypt') {
      const text = input.value;
      if (!text) { setFieldError(input, 'Hãy nhập thông điệp cần mã hoá.'); input.focus(); return; }
      if (RSA.maxMessageBytes(state.key.n, padding) < 1) { setFieldError(input, 'Khoá quá ngắn cho kiểu đệm này.'); return; }
      const t0 = performance.now();
      let r;
      try {
        r = RSA.encryptMessage(RSA.publicOf(state.key), Bytes.utf8Encode(text), { padding });
      } catch (err) { setCryptError('err', err.message); return; }
      const ms = performance.now() - t0;
      state.lastCipher = r.ciphertext;
      out.textContent = Bytes.format(r.ciphertext, fmt);
      out.classList.add('ok');
      showStats(r, ms);
    } else {
      if (!state.isPrivate) { setCryptError('err', 'Khoá hiện tại chỉ có phần công khai nên không giải mã được.'); return; }
      const text = input.value.trim();
      if (!text) { setFieldError(input, 'Hãy dán bản mã cần giải mã.'); input.focus(); return; }
      let bytes;
      try { bytes = Bytes.parse(text, fmt); } catch (err) {
        setFieldError(input, `${err.message} Kiểm tra lại định dạng bản mã đang chọn (${fmt === 'hex' ? 'hex' : 'Base64'}).`);
        input.focus();
        return;
      }
      const t0 = performance.now();
      let r;
      try {
        r = RSA.decryptMessage(state.key, bytes, { padding });
      } catch (err) {
        setCryptError('err', err.message === RSA.DECRYPT_FAIL
          ? 'Giải mã thất bại. Hãy kiểm tra khoá, kiểu đệm và bản mã.'
          : err.message);
        return;
      }
      const ms = performance.now() - t0;
      state.lastCipher = null;
      if (Bytes.isValidUtf8(r.plaintext)) {
        out.textContent = Bytes.utf8Decode(r.plaintext);
      } else {
        out.textContent = Bytes.toHex(r.plaintext);
        setCryptError('warn', 'Kết quả giải mã không phải văn bản UTF-8 hợp lệ nên được hiển thị dạng hex.');
      }
      out.classList.add('ok');
      showStats(r, ms);
    }
  }

  function showStats(r, ms) {
    $('#cs-limit').textContent = `${r.blockSize} B`;
    $('#cs-blocks').textContent = String(r.blocks);
    $('#cs-k').textContent = `${r.k} B`;
    $('#cs-time').textContent = formatMs(ms);
  }

  function swapCrypt() {
    const out = $('#crypt-out');
    const text = out.textContent;
    if (!text) { toast('Chưa có kết quả để hoán đổi.', 'err'); return; }
    const next = cryptMode() === 'encrypt' ? 'mode-dec' : 'mode-enc';
    $('#' + next).checked = true;
    $('#crypt-in').value = text;
    out.textContent = '';
    out.classList.remove('ok');
    state.lastCipher = null;
    setCryptError('err', '');
    setFieldError($('#crypt-in'), '');
    updateCryptUI();
    $('#crypt-in').focus();
  }

  function sampleCrypt() {
    $('#mode-enc').checked = true;
    $('#crypt-in').value = 'Xin chào NT101! RSA dùng khoá công khai để mã hoá và khoá bí mật để giải mã. 🔐';
    setFieldError($('#crypt-in'), '');
    updateCryptUI();
  }

  function onFormatChange() {
    // Nếu kết quả hiện tại là bản mã thì đổi ngay sang định dạng mới.
    if (state.lastCipher && cryptMode() === 'encrypt') $('#crypt-out').textContent = Bytes.format(state.lastCipher, cryptFormat());
    updateCryptUI();
  }

  function onModeChange() {
    $('#crypt-in').value = '';
    $('#crypt-out').textContent = '';
    $('#crypt-out').classList.remove('ok');
    state.lastCipher = null;
    setCryptError('err', '');
    setFieldError($('#crypt-in'), '');
    updateCryptUI();
  }

  // ===========================================================================
  // Tab Chế độ học
  // ===========================================================================

  const LEARN_FIELDS = ['p', 'q', 'e'];

  function fillExample() {
    const v = $('#learn-example').value;
    if (!v) return;
    const [p, q, e] = v.split(',');
    $('#learn-p').value = p; $('#learn-q').value = q; $('#learn-e').value = e;
    LEARN_FIELDS.forEach((f) => setFieldError($('#learn-' + f), ''));
    runLearn();
  }

  /** Bảng cuộn được; vùng cuộn nhận tiêu điểm bàn phím nên cần nhãn cho trình đọc màn hình. */
  function table(headers, rows, numericCols, label) {
    const th = headers.map((h, i) => `<th scope="col"${numericCols.includes(i) ? ' class="num"' : ''}>${h}</th>`).join('');
    const body = rows.map((r) => `<tr${r.hl ? ' class="hl"' : ''}>${r.cells.map((c, i) => `<td${numericCols.includes(i) ? ' class="num"' : ''}>${c}</td>`).join('')}</tr>`).join('');
    return `<div class="table-wrap" tabindex="0" role="region" aria-label="${escapeHtml(label)}"><table class="table"><thead><tr>${th}</tr></thead><tbody>${body}</tbody></table></div>`;
  }

  function primeLine(name, x) {
    const root = BigInt(Math.floor(Math.sqrt(Number(x))));
    const why = root < 2n
      ? `không có số nào từ 2 đến ⌊√${name}⌋ = ${root} để chia thử`
      : `chia thử mọi số từ 2 đến ⌊√${name}⌋ = ${root} đều không chia hết`;
    return `<p class="ok-line">${name} = ${x} là số nguyên tố (${why}).</p>`;
  }

  function runLearn() {
    const err = $('#learn-error');
    showAlert(err, 'err', '');
    $('#learn-status').textContent = '';
    $('#learn-enc-card').hidden = true;
    state.learn = null;
    let ok = true;
    const vals = {};
    for (const f of LEARN_FIELDS) {
      const input = $('#learn-' + f);
      const v = input.value.trim();
      if (!/^\d+$/.test(v)) { setFieldError(input, `${f} phải là số nguyên dương.`); ok = false; } else { setFieldError(input, ''); vals[f] = BigInt(v); }
    }
    if (!ok) { $('#learn-steps').innerHTML = ''; return; }
    let r;
    try {
      r = RSA.learnKey(vals.p, vals.q, vals.e);
    } catch (e) {
      const msg = e.message;
      const field = /^(p và q|q)/.test(msg) ? 'q' : /^p/.test(msg) ? 'p' : 'e';
      setFieldError($('#learn-' + field), msg);
      showAlert(err, 'err', msg);
      $('#learn-steps').innerHTML = '';
      return;
    }
    state.learn = r;
    const { p, q, e, n, phi, lambda } = r;
    const g = RSA.gcd(p - 1n, q - 1n);
    // e có thể lớn hơn λ(n) (ví dụ e = 65537); Euclid làm việc với e mod λ(n).
    const eMod = RSA.mod(e, lambda);
    const egRows = r.egcd.steps.map((s) => ({
      hl: s.r === 1n,
      cells: [String(s.i), big(s.r), s.q === null ? '' : big(s.q), big(s.s), big(s.t)],
    }));
    // Dòng có r = 1 cho ra nghịch đảo: 1 = s·λ(n) + t·e.
    const oneRow = r.egcd.steps.find((s) => s.r === 1n);
    const steps = [
      `<h3>Kiểm tra p và q là số nguyên tố</h3>${primeLine('p', p)}${primeLine('q', q)}`,
      `<h3>Tính modulo n</h3><p class="math">n = p × q = ${p} × ${q} = ${n}</p><p>n có ${r.bits} bit, nên mọi thông điệp m phải thoả 0 ≤ m &lt; ${n}.</p>`,
      `<h3>Tính hàm Euler φ(n)</h3><p class="math">φ(n) = (p − 1)(q − 1) = ${p - 1n} × ${q - 1n} = ${phi}</p>`,
      `<h3>Tính hàm Carmichael λ(n)</h3><p class="math">λ(n) = lcm(p − 1, q − 1) = (${p - 1n} × ${q - 1n}) / gcd(${p - 1n}, ${q - 1n}) = ${phi} / ${g} = ${lambda}</p>`,
      `<h3>Kiểm tra gcd(e, λ(n)) = 1</h3><p class="math">gcd(${e}, ${lambda}) = ${r.gcdLambda}</p><p class="ok-line">e nguyên tố cùng nhau với λ(n) nên tồn tại d.</p><p class="hint">gcd(e, φ(n)) = gcd(${e}, ${phi}) = ${r.gcdPhi}.</p>`,
      `<h3>Euclid mở rộng tìm d = e⁻¹ mod λ(n)</h3>${eMod !== e ? `<p class="math">e mod λ(n) = ${e} mod ${lambda} = ${eMod}</p>` : ''}<p>Mỗi dòng thoả r = s × ${lambda} + t × ${eMod}; dòng mới = dòng trước − q × dòng hiện tại.</p>`
        + table(['i', 'r', 'q', 's', 't'], egRows, [0, 1, 2, 3, 4], 'Bảng Euclid mở rộng tìm d')
        + (oneRow ? `<p class="math">1 = (${oneRow.s}) × ${lambda} + (${oneRow.t}) × ${eMod}  ⇒  d ≡ ${oneRow.t} (mod ${lambda})</p>` : ''),
      `<h3>Kết quả khoá</h3><p class="math">d = ${oneRow ? oneRow.t : '?'} mod ${lambda} = ${r.d}; kiểm tra e × d mod λ(n) = ${e} × ${r.d} mod ${lambda} = ${RSA.mod(e * r.d, lambda)}</p>`
        + `<p>Khoá công khai (n, e) = (${n}, ${e}); khoá bí mật (n, d) = (${n}, ${r.d}).</p>`
        + (r.dPhi !== null ? `<p class="hint">Nếu tính theo φ(n): d = e⁻¹ mod ${phi} = ${r.dPhi}; giá trị này cũng giải mã đúng.</p>` : '')
        + `<p class="hint">Tham số CRT: dP = d mod (p − 1) = ${r.dP}, dQ = d mod (q − 1) = ${r.dQ}, qInv = q⁻¹ mod p = ${r.qInv}.</p>`
        + (n < 256n ? '<p class="err-line">n nhỏ hơn 256 nên không mã hoá được mọi ký tự ASCII; hãy dùng số nguyên m nhỏ hơn n.</p>' : ''),
    ];
    $('#learn-steps').innerHTML = steps.map((s) => `<li>${s}</li>`).join('');
    $('#learn-status').textContent = `Đã tính khoá: n = ${n}, λ(n) = ${lambda}, d = ${r.d}.`;
  }

  function powTable(base, exp, modulus, label) {
    const t = RSA.modPow(base, exp, modulus, { trace: true });
    const rows = t.steps.map((s) => ({
      hl: false,
      cells: [
        String(s.index + 1),
        `<span class="bit-${s.bit}">${s.bit}</span>`,
        `${s.prev}² mod ${modulus} = ${s.squared}`,
        s.bit ? `${s.squared} × ${base} mod ${modulus} = ${s.result}` : '—',
        big(s.result),
      ],
    }));
    if (rows.length) rows[rows.length - 1].hl = true;
    const bitsHtml = t.bits.split('').map((b) => `<span class="bit-${b}">${b}</span>`).join('');
    return {
      result: t.result,
      html: `<p class="math">${label}: số mũ ${exp} = ${bitsHtml}₂ (${t.bits.length} bit)</p>`
        + table(['Bước', 'Bit', 'Bình phương', 'Nhân (nếu bit = 1)', 'Kết quả'], rows, [0, 4], `Bảng bình phương và nhân: ${label}`),
    };
  }

  function parseLearnMessage(raw, n) {
    const v = raw.trim();
    if (v === '' && raw.length === 0) throw new Error('Hãy nhập số nguyên m hoặc một ký tự.');
    if (/^\d+$/.test(v)) {
      const m = BigInt(v);
      if (m >= n) throw new Error(`m = ${m} phải nhỏ hơn n = ${n}.`);
      return { m, char: null };
    }
    const chars = Array.from(raw);
    if (chars.length !== 1) throw new Error('Nhập một số nguyên không âm hoặc đúng một ký tự.');
    const cp = chars[0].codePointAt(0);
    const m = BigInt(cp);
    if (m >= n) throw new Error(`Mã Unicode của “${chars[0]}” là ${cp}, không nhỏ hơn n = ${n}. Hãy chọn p, q lớn hơn hoặc nhập số nhỏ hơn.`);
    return { m, char: chars[0] };
  }

  function runLearnMessage() {
    // Luôn tính lại khoá từ p, q, e đang nhập: người dùng có thể đã sửa các ô mà chưa bấm "Tính khoá".
    runLearn();
    const r = state.learn;
    if (!r) { toast('Hãy tính khoá hợp lệ trước.', 'err'); return; }
    const input = $('#learn-m');
    const card = $('#learn-enc-card');
    const err = $('#learn-enc-error');
    showAlert(err, 'err', '');
    let parsed;
    try { parsed = parseLearnMessage(input.value, r.n); } catch (e) {
      setFieldError(input, e.message);
      input.focus();
      return;
    }
    setFieldError(input, '');
    const { m, char } = parsed;
    const { n, e, d, p, q } = r;
    const enc = powTable(m, e, n, 'Mã hoá c = m^e mod n');
    const c = enc.result;
    const decr = powTable(c, d, n, 'Giải mã m = c^d mod n');
    const m1 = RSA.modPow(c, r.dP, p);
    const m2 = RSA.modPow(c, r.dQ, q);
    const h = RSA.mod(r.qInv * (m1 - m2), p);
    const crt = m2 + h * q;
    const viaPhi = r.dPhi !== null ? RSA.modPow(c, r.dPhi, n) : null;
    const back = decr.result;
    const charOut = char !== null ? ` = “${escapeHtml(String.fromCodePoint(Number(back)))}”` : '';
    const steps = [
      `<h3>Thông điệp</h3><p class="math">m = ${m}${char !== null ? ` (ký tự “${escapeHtml(char)}”, mã U+${Number(m).toString(16).toUpperCase().padStart(4, '0')})` : ''}</p>`,
      `<h3>Mã hoá bằng khoá công khai (n = ${n}, e = ${e})</h3>${enc.html}<p class="ok-line">Bản mã c = ${c}</p>`,
      `<h3>Giải mã bằng khoá bí mật (d = ${d})</h3>${decr.html}<p class="${back === m ? 'ok-line' : 'err-line'}">Khôi phục m = ${back}${charOut}${back === m ? ', khớp với thông điệp ban đầu.' : ', KHÔNG khớp.'}</p>`,
      `<h3>Kiểm chứng bằng CRT và bằng d theo φ(n)</h3>`
        + `<p class="math">m₁ = c^dP mod p = ${c}^${r.dP} mod ${p} = ${m1}</p>`
        + `<p class="math">m₂ = c^dQ mod q = ${c}^${r.dQ} mod ${q} = ${m2}</p>`
        + `<p class="math">h = qInv × (m₁ − m₂) mod p = ${r.qInv} × (${m1 - m2}) mod ${p} = ${h}</p>`
        + `<p class="math">m = m₂ + h × q = ${m2} + ${h} × ${q} = ${crt}</p>`
        + (viaPhi !== null ? `<p class="math">c^(d theo φ) mod n = ${c}^${r.dPhi} mod ${n} = ${viaPhi}</p>` : '')
        + `<p class="${crt === back && (viaPhi === null || viaPhi === back) ? 'ok-line' : 'err-line'}">${crt === back && (viaPhi === null || viaPhi === back) ? 'Mọi cách giải mã đều cho cùng kết quả.' : 'Các cách giải mã cho kết quả khác nhau.'}</p>`,
    ];
    $('#learn-enc-steps').innerHTML = steps.map((s) => `<li>${s}</li>`).join('');
    card.hidden = false;
    $('#learn-status').textContent = `Mã hoá m = ${m} được c = ${c}; giải mã lại được ${back}.`;
  }

  // ===========================================================================
  // Khởi tạo
  // ===========================================================================

  function init() {
    if (!RSA || !Bytes || !window.SHA256) {
      const main = $('#main');
      const box = document.createElement('div');
      box.className = 'alert err';
      box.textContent = 'Không tải được thư viện RSA (rsa.js, bytes.js hoặc sha256.js). Hãy kiểm tra các tệp của ứng dụng.';
      main.prepend(box);
      return;
    }

    bindTabs($('#rsa-tabs'));

    // Biểu tượng cho các nút chỉ khai báo trong HTML.
    $('#dl-public').innerHTML = ICONS.download + '<span>Tải về</span>';
    $('#dl-private').innerHTML = ICONS.download + '<span>Tải về</span>';
    $('#crypt-swap').innerHTML = ICONS.swap + '<span>Hoán đổi</span>';

    // Sinh khoá
    document.querySelectorAll('input[name="bits"]').forEach((r) => r.addEventListener('change', safe(updateBitsHint)));
    $('#gen-e').addEventListener('input', safe(() => setFieldError($('#gen-e'), '')));
    $('#gen-form').addEventListener('submit', safe((ev) => { ev.preventDefault(); return generate(); }));
    $('#gen-cancel').addEventListener('click', safe(() => { if (state.controller) state.controller.abort(); }));
    $('#import-form').addEventListener('submit', safe((ev) => { ev.preventDefault(); return importKey(); }));
    $('#import-pem').addEventListener('input', safe(() => setFieldError($('#import-pem'), '')));
    $('#import-file').addEventListener('change', safe(importFile));
    $('#pub-format').addEventListener('change', safe(renderPem));
    $('#priv-format').addEventListener('change', safe(renderPem));
    $('#dl-public').addEventListener('click', safe(() => downloadPem('public')));
    $('#dl-private').addEventListener('click', safe(() => downloadPem('private')));

    // Mã hoá / giải mã
    document.querySelectorAll('input[name="mode"]').forEach((r) => r.addEventListener('change', safe(onModeChange)));
    document.querySelectorAll('input[name="padding"]').forEach((r) => r.addEventListener('change', safe(updateCryptUI)));
    document.querySelectorAll('input[name="cfmt"]').forEach((r) => r.addEventListener('change', safe(onFormatChange)));
    $('#crypt-in').addEventListener('input', safe(() => { setFieldError($('#crypt-in'), ''); updateLimit(); }));
    $('#crypt-form').addEventListener('submit', safe((ev) => { ev.preventDefault(); runCrypt(); }));
    $('#crypt-swap').addEventListener('click', safe(swapCrypt));
    $('#crypt-sample').addEventListener('click', safe(sampleCrypt));
    $('#crypt-quickgen').addEventListener('click', safe(() => {
      $('#bits-2048').checked = true;
      updateBitsHint();
      $('#tab-keygen').click();
      return generate();
    }));

    // Chế độ học
    $('#learn-example').addEventListener('change', safe(fillExample));
    LEARN_FIELDS.forEach((f) => $('#learn-' + f).addEventListener('input', safe(() => {
      $('#learn-example').value = '';
      setFieldError($('#learn-' + f), '');
    })));
    $('#learn-form').addEventListener('submit', safe((ev) => { ev.preventDefault(); runLearn(); }));
    $('#learn-msg-form').addEventListener('submit', safe((ev) => { ev.preventDefault(); runLearnMessage(); }));
    $('#learn-m').addEventListener('input', safe(() => setFieldError($('#learn-m'), '')));
    $('#learn-m-sample').addEventListener('click', safe(() => { $('#learn-m').value = 'A'; runLearnMessage(); }));

    updateBitsHint();
    updateCryptUI();
    runLearn();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', safe(init));
  else safe(init)();
})();
