/*
 * Giao diện ứng dụng DES và AES. Dùng window.Bytes, window.SHA256 (qua BlockModes),
 * window.DES, window.AES, window.BlockModes và window.UI.
 */
(function () {
  'use strict';

  const { $, $$, escapeHtml, toast } = window.UI;
  const Bytes = window.Bytes;
  const DES = window.DES;
  const AES = window.AES;
  const Modes = window.BlockModes;

  // Giới hạn kích thước tệp: toàn bộ tệp được giữ trong bộ nhớ và xử lý bằng JavaScript thuần.
  const MAX_FILE = 32 * 1024 * 1024;

  const ALGOS = {
    des: { label: 'DES', block: 8, keyLens: [8], pwKeyLen: 8, rounds: '16 vòng Feistel', make: (k) => DES.createCipher(k) },
    '3des': { label: '3DES', block: 8, keyLens: [24, 16], pwKeyLen: 24, rounds: '3 × 16 vòng (EDE)', make: (k) => DES.createTripleCipher(k) },
    aes128: { label: 'AES-128', block: 16, keyLens: [16], pwKeyLen: 16, rounds: '10 vòng', make: (k) => AES.createCipher(k) },
    aes192: { label: 'AES-192', block: 16, keyLens: [24], pwKeyLen: 24, rounds: '12 vòng', make: (k) => AES.createCipher(k) },
    aes256: { label: 'AES-256', block: 16, keyLens: [32], pwKeyLen: 32, rounds: '14 vòng', make: (k) => AES.createCipher(k) },
  };

  // Khoá mẫu cho nút "Điền ví dụ" (lấy từ các tài liệu chuẩn).
  const SAMPLE_KEYS = {
    des: '133457799bbcdff1',
    '3des': '0123456789abcdef23456789abcdef01456789abcdef0123',
    aes128: '2b7e151628aed2a6abf7158809cf4f3c',
    aes192: '8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b',
    aes256: '603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4',
  };
  const SAMPLE_TEXT = 'Xin chào NT101! Đây là bản rõ mẫu để thử mã hoá khối đối xứng.';
  const SAMPLE_PASSWORD = 'mat-khau-mau-NT101';

  const MODE_INFO = {
    ECB: 'Mỗi khối mã hoá độc lập, không có IV; có đệm PKCS #7.',
    CBC: 'IV ngẫu nhiên một khối; mỗi khối XOR với khối bản mã trước; có đệm PKCS #7.',
    CTR: 'Mã hoá bộ đếm rồi XOR với bản rõ; không cần đệm, bản mã dài bằng bản rõ.',
  };

  const nf = new Intl.NumberFormat('vi-VN');
  const fmtBytes = (n) => {
    if (n < 1024) return nf.format(n) + ' byte';
    if (n < 1024 * 1024) return (n / 1024).toLocaleString('vi-VN', { maximumFractionDigits: 1 }) + ' KB';
    return (n / 1024 / 1024).toLocaleString('vi-VN', { maximumFractionDigits: 2 }) + ' MB';
  };
  const nextPaint = () => new Promise((r) => setTimeout(r, 30));
  const hexOf = (b) => Bytes.toHex(b);

  /** Gắn sự kiện có bắt lỗi: lỗi không mong muốn chỉ hiện thông báo, không làm hỏng trang. */
  function on(el, type, fn) {
    el.addEventListener(type, (e) => {
      try {
        const r = fn(e);
        if (r && typeof r.catch === 'function') r.catch(reportError);
      } catch (err) { reportError(err); }
    });
  }
  function reportError(err) {
    console.error(err);
    toast('Đã xảy ra lỗi: ' + (err && err.message ? err.message : String(err)), 'err');
  }
  window.addEventListener('error', (e) => { if (e.message) toast('Lỗi không mong muốn: ' + e.message, 'err'); });
  window.addEventListener('unhandledrejection', (e) => { reportError(e.reason); });

  const radio = (name) => window.UI.radioValue(name);
  function setRadio(name, value) {
    const el = $(`input[name="${name}"][value="${value}"]`);
    if (el) el.checked = true;
  }
  function setError(input, msg) { window.UI.setFieldError(input, msg); }
  function setAlert(el, type, msg) { window.UI.showAlert(el, type, msg); }

  /** Đọc chuỗi hex có thông báo lỗi tiếng Việt; trả về null nếu sai (đã báo tại trường). */
  function readHexField(input, expectedLens, what) {
    const raw = input.value.trim();
    if (!raw) { setError(input, `Hãy nhập ${what}.`); return null; }
    let bytes;
    try { bytes = Bytes.fromHex(raw); } catch (e) { setError(input, e.message); return null; }
    if (expectedLens.indexOf(bytes.length) < 0) {
      const need = expectedLens.map((n) => `${n * 2} ký tự hex (${n} byte)`).join(' hoặc ');
      setError(input, `${what[0].toUpperCase() + what.slice(1)} cần ${need}, hiện có ${bytes.length} byte.`);
      return null;
    }
    setError(input, '');
    return bytes;
  }

  // =====================================================================
  // Thiết lập dùng chung (thuật toán, chế độ, khoá)
  // =====================================================================
  const keyHex = $('#key-hex');
  const pwInput = $('#password');
  const iterInput = $('#iterations');

  const algo = () => ALGOS[radio('algo')];

  function updateSettingsUi() {
    const a = algo();
    $('#algo-info').textContent = `Khối ${a.block * 8} bit, khoá ${a.keyLens.map((n) => n * 8).join(' hoặc ')} bit, ${a.rounds}.`;
    $('#key-len-hint').textContent = `(${a.keyLens.map((n) => n * 2).join(' hoặc ')} ký tự)`;
    const mode = radio('mode');
    $('#mode-info').textContent = MODE_INFO[mode];
    $('#ecb-warn').hidden = mode !== 'ECB';
    const pw = radio('keysrc') === 'pw';
    $('#key-hex-group').hidden = pw;
    $('#key-pw-group').hidden = !pw;
    if (keyHex.value.trim()) readHexField(keyHex, a.keyLens, 'khoá');
    else setError(keyHex, '');
    updateKeyWarning();
  }

  /** Cảnh báo khoá yếu/nửa yếu của DES (và từng khoá thành phần của 3DES). */
  function updateKeyWarning() {
    const box = $('#key-warn');
    const id = radio('algo');
    let msgs = [];
    let key = null;
    try { key = Bytes.fromHex(keyHex.value.trim()); } catch { key = null; }
    if (key && radio('keysrc') === 'hex' && (id === 'des' || id === '3des') && ALGOS[id].keyLens.indexOf(key.length) >= 0) {
      const parts = [];
      for (let i = 0; i < key.length; i += 8) parts.push(key.subarray(i, i + 8));
      parts.forEach((p, i) => {
        const c = DES.classifyKey(p);
        const name = id === 'des' ? 'Khoá này' : `Khoá thành phần K${i + 1}`;
        if (c.weak) msgs.push(`${name} là khoá yếu của DES: mọi khoá con giống nhau nên mã hoá hai lần sẽ ra lại bản rõ.`);
        else if (c.semiWeak) msgs.push(`${name} là khoá nửa yếu của DES: mã hoá bằng khoá cặp ${c.pair.toUpperCase()} sẽ giải mã được.`);
      });
      if (id === '3des') {
        const same = (a, b) => a.every((v, i) => (v & 0xfe) === (b[i] & 0xfe));
        if (same(parts[0], parts[1]) || (parts[2] && same(parts[1], parts[2]))) {
          msgs.push('Hai khoá thành phần liền nhau trùng nhau (bỏ qua bit chẵn lẻ): 3DES suy biến thành DES đơn 56 bit.');
        }
      }
    }
    box.hidden = msgs.length === 0;
    box.textContent = msgs.join(' ');
  }

  /**
   * Lấy vật liệu khoá đã kiểm tra. Trả về { kind: 'hex', key } hoặc
   * { kind: 'pw', password, iterations }, hoặc null nếu có lỗi (đã báo tại trường).
   */
  function getKeyMaterial() {
    const a = algo();
    if (radio('keysrc') === 'hex') {
      const key = readHexField(keyHex, a.keyLens, 'khoá');
      if (!key) { keyHex.focus(); return null; }
      return { kind: 'hex', key };
    }
    let ok = true;
    if (!pwInput.value) { setError(pwInput, 'Hãy nhập mật khẩu.'); ok = false; } else setError(pwInput, '');
    const iterations = Number(iterInput.value);
    const P = Modes.PASSWORD;
    if (!/^\d+$/.test(iterInput.value.trim()) || iterations < P.MIN_ITERATIONS || iterations > P.MAX_ITERATIONS) {
      setError(iterInput, `Số vòng phải là số nguyên từ ${nf.format(P.MIN_ITERATIONS)} đến ${nf.format(P.MAX_ITERATIONS)}.`);
      ok = false;
    } else setError(iterInput, '');
    if (!ok) { (pwInput.value ? iterInput : pwInput).focus(); return null; }
    return { kind: 'pw', password: pwInput.value, iterations };
  }

  /**
   * Chụp thuật toán và chế độ ngay khi người dùng bấm nút, để việc đổi lựa chọn
   * trong lúc đang đọc tệp hoặc dẫn xuất khoá không làm lẫn thiết lập.
   */
  function snapshotSettings() { return { a: algo(), mode: radio('mode') }; }

  /** Mã hoá dữ liệu với thiết lập đã chụp; trả về thông tin gói để hiển thị. */
  async function runEncrypt(data, km, cfg, onProgress) {
    const { a, mode } = cfg;
    if (km.kind === 'hex') {
      const r = await Modes.encryptAsync(a.make(km.key), mode, data, {}, onProgress);
      return { packet: r.packet, iv: r.iv, bodyLen: r.ciphertext.length, mode, algo: a };
    }
    const r = await Modes.encryptWithPassword(a.make, a.pwKeyLen, mode, km.password, data, { iterations: km.iterations, onProgress });
    return { packet: r.packet, iv: r.iv, salt: r.salt, iterations: r.iterations, derivedKey: r.key, bodyLen: r.ciphertext.length, mode, algo: a };
  }

  async function runDecrypt(packet, km, cfg, onProgress) {
    const { a, mode } = cfg;
    if (km.kind === 'hex') {
      let r;
      try {
        r = await Modes.decryptAsync(a.make(km.key), mode, packet, onProgress);
      } catch (e) {
        // Gói bắt đầu bằng "PBK" 0x01 nhiều khả năng được tạo bằng mật khẩu.
        if (packet.length >= Modes.PASSWORD.HEADER_LEN && packet[0] === 0x50 && packet[1] === 0x42 && packet[2] === 0x4b && packet[3] === Modes.PASSWORD.VERSION) {
          throw new Error(e.message + ' Gói này bắt đầu bằng tiền tố "PBK" nên có lẽ được mã hoá bằng mật khẩu: hãy chọn nguồn khoá "Mật khẩu (PBKDF2)".');
        }
        throw e;
      }
      return { plaintext: r.plaintext, iv: r.iv, mode, algo: a };
    }
    const r = await Modes.decryptWithPassword(a.make, a.pwKeyLen, mode, km.password, packet, { onProgress });
    return { plaintext: r.plaintext, iv: r.iv, salt: r.salt, iterations: r.iterations, derivedKey: r.key, mode, algo: a };
  }

  /** Vẽ sơ đồ các phần của gói: tiền tố, số vòng, muối, IV, bản mã. */
  function renderPacket(el, info, ctLen) {
    const segs = [];
    if (info.salt) {
      segs.push({ cls: 'magic', name: 'PBK‖v1', len: 4 });
      segs.push({ cls: 'magic', name: 'Số vòng', len: 4 });
      segs.push({ cls: 'salt', name: 'Muối', len: info.salt.length });
    }
    if (info.iv && info.iv.length) segs.push({ cls: 'iv', name: info.mode === 'CTR' ? 'IV (bộ đếm)' : 'IV', len: info.iv.length });
    segs.push({ cls: 'ct', name: 'Bản mã', len: ctLen });
    const total = segs.reduce((s, x) => s + x.len, 0);
    el.innerHTML = `<span class="label">Cấu trúc gói (${nf.format(total)} byte)</span>
      <div class="packet-bar" role="img" aria-label="${escapeHtml(segs.map((s) => `${s.name} ${s.len} byte`).join(', '))}">
        ${segs.map((s) => `<div class="packet-seg ${s.cls}"><b>${escapeHtml(s.name)}</b><span>${nf.format(s.len)} B</span></div>`).join('')}
      </div>`;
    el.hidden = false;
  }

  function renderMeta(el, info) {
    const rows = [['Thuật toán', `${info.algo.label}-${info.mode}`]];
    if (info.iv && info.iv.length) rows.push([info.mode === 'CTR' ? 'IV (bộ đếm đầu)' : 'IV', hexOf(info.iv)]);
    else rows.push(['IV', 'Không có (ECB)']);
    if (info.salt) {
      rows.push(['Muối', hexOf(info.salt)]);
      rows.push(['Số vòng PBKDF2', nf.format(info.iterations)]);
      rows.push(['Khoá dẫn xuất', hexOf(info.derivedKey)]);
    }
    el.innerHTML = rows.map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`).join('');
    el.hidden = false;
  }

  // =====================================================================
  // Tab Văn bản
  // =====================================================================
  const textInput = $('#text-input');
  const textOutput = $('#text-output');
  const textAlert = $('#text-alert');
  let lastOut = null; // { value, fmt } của kết quả gần nhất (dùng cho nút hoán đổi)

  function updateInputInfo() {
    const fmt = radio('in-fmt');
    const info = $('#text-input-info');
    try {
      const n = Bytes.parse(fmt === 'text' ? textInput.value : textInput.value.trim(), fmt).length;
      info.textContent = `${nf.format(n)} byte`;
    } catch {
      info.textContent = fmt === 'hex' ? 'Chuỗi hex chưa hợp lệ.' : 'Chuỗi Base64 chưa hợp lệ.';
    }
  }

  function parseTextInput(forDecrypt) {
    const fmt = radio('in-fmt');
    if (forDecrypt && fmt === 'text') {
      setError(textInput, 'Bản mã là dữ liệu nhị phân: hãy chọn định dạng đầu vào Hex hoặc Base64 rồi dán gói bản mã.');
      textInput.focus();
      return null;
    }
    const raw = fmt === 'text' ? textInput.value : textInput.value.trim();
    if (forDecrypt && !raw) { setError(textInput, 'Hãy nhập gói bản mã cần giải mã.'); textInput.focus(); return null; }
    try {
      const bytes = Bytes.parse(raw, fmt);
      setError(textInput, '');
      return bytes;
    } catch (e) {
      setError(textInput, e.message);
      textInput.focus();
      return null;
    }
  }

  function clearTextResult() {
    textOutput.textContent = '';
    textOutput.classList.remove('ok');
    $('#text-packet').hidden = true;
    $('#text-meta').hidden = true;
    lastOut = null;
  }

  const textButtons = () => [$('#btn-encrypt'), $('#btn-decrypt')];
  function setBusy(buttons, busy) { buttons.forEach((b) => { b.disabled = busy; }); }

  async function textCrypt(decrypt) {
    setAlert(textAlert, '', '');
    const data = parseTextInput(decrypt);
    if (!data) return;
    const km = getKeyMaterial();
    if (!km) return;
    const cfg = snapshotSettings();
    clearTextResult();
    setBusy(textButtons(), true);
    if (km.kind === 'pw') {
      textOutput.textContent = `Đang dẫn xuất khoá bằng PBKDF2 (${nf.format(km.iterations)} vòng)…`;
      await nextPaint();
    }
    const t0 = performance.now();
    try {
      if (!decrypt) {
        const info = await runEncrypt(data, km, cfg);
        const fmt = radio('out-fmt');
        const text = Bytes.format(info.packet, fmt);
        const ms = performance.now() - t0;
        textOutput.textContent = text;
        textOutput.classList.add('ok');
        lastOut = { value: text, fmt };
        showStats(ms, data.length, info.packet.length, km);
        renderPacket($('#text-packet'), info, info.bodyLen);
        renderMeta($('#text-meta'), info);
        setAlert(textAlert, 'ok', `Đã mã hoá ${nf.format(data.length)} byte bằng ${info.algo.label}-${info.mode}. Gói đầu ra ở dạng ${fmt === 'hex' ? 'hex' : 'Base64'}.`);
      } else {
        const info = await runDecrypt(data, km, cfg);
        const ms = performance.now() - t0;
        const pt = info.plaintext;
        let text, fmt;
        if (Bytes.isValidUtf8(pt)) {
          text = Bytes.utf8Decode(pt); fmt = 'text';
          setAlert(textAlert, 'ok', `Đã giải mã thành công ${nf.format(pt.length)} byte (hiển thị dạng văn bản UTF-8).`);
        } else {
          text = Bytes.toHex(pt); fmt = 'hex';
          setAlert(textAlert, 'info', `Đã giải mã ${nf.format(pt.length)} byte nhưng dữ liệu không phải văn bản UTF-8 hợp lệ nên được hiển thị dạng hex.${info.mode === 'CTR' ? ' Lưu ý: CTR không có đệm nên khoá sai vẫn cho ra dữ liệu (vô nghĩa) thay vì báo lỗi.' : ''}`);
        }
        textOutput.textContent = text;
        textOutput.classList.add('ok');
        lastOut = { value: text, fmt };
        showStats(ms, data.length, pt.length, km);
        const ctLen = data.length - (info.salt ? Modes.PASSWORD.HEADER_LEN : 0) - info.iv.length;
        renderPacket($('#text-packet'), info, ctLen);
        renderMeta($('#text-meta'), info);
      }
    } catch (e) {
      clearTextResult();
      setAlert(textAlert, 'err', e.message);
    } finally {
      setBusy(textButtons(), false);
    }
  }

  function showStats(ms, inLen, outLen, km) {
    $('#stat-time').textContent = window.UI.formatMs(ms) + (km.kind === 'pw' ? ' *' : '');
    $('#stat-time').title = km.kind === 'pw' ? 'Bao gồm thời gian dẫn xuất khoá PBKDF2.' : '';
    $('#stat-in').textContent = fmtBytes(inLen);
    $('#stat-out').textContent = fmtBytes(outLen);
  }

  function swapText() {
    if (!lastOut) { toast('Chưa có kết quả để đưa lên đầu vào.', 'err'); return; }
    textInput.value = lastOut.value;
    setRadio('in-fmt', lastOut.fmt);
    setError(textInput, '');
    clearTextResult();
    setAlert(textAlert, '', '');
    updateInputInfo();
    textInput.focus();
    toast('Đã đưa kết quả lên ô đầu vào.', 'ok');
  }

  function fillTextSample() {
    const id = radio('algo');
    setRadio('in-fmt', 'text');
    textInput.value = SAMPLE_TEXT;
    setError(textInput, '');
    if (radio('keysrc') === 'hex') {
      keyHex.value = SAMPLE_KEYS[id];
      setError(keyHex, '');
      updateKeyWarning();
    } else {
      pwInput.value = SAMPLE_PASSWORD;
      setError(pwInput, '');
    }
    clearTextResult();
    setAlert(textAlert, '', '');
    updateInputInfo();
  }

  // =====================================================================
  // Tab Tệp
  // =====================================================================
  let currentFile = null;
  let fileBusy = false; // đang xử lý tệp: không cho bấm lại kể cả khi chọn tệp khác
  const fileInput = $('#file-input');
  const dropzone = $('#dropzone');
  const fileAlert = $('#file-alert');
  const fileButtons = () => [$('#file-encrypt'), $('#file-decrypt')];

  $('#file-limit-hint').textContent = `Tối đa ${fmtBytes(MAX_FILE)}. Tệp mã hoá có đuôi .enc; khi giải mã, đuôi .enc được bỏ đi để lấy lại tên gốc.`;

  function selectFile(file) {
    setAlert(fileAlert, '', '');
    $('#file-packet').hidden = true;
    $('#file-meta').hidden = true;
    $('#file-status').textContent = '';
    if (!file) { currentFile = null; $('#file-info').textContent = 'Chưa chọn tệp.'; setBusy(fileButtons(), true); return; }
    if (file.size > MAX_FILE) {
      currentFile = null;
      setBusy(fileButtons(), true);
      $('#file-info').textContent = `${file.name}: ${fmtBytes(file.size)}.`;
      setAlert(fileAlert, 'err', `Tệp quá lớn (${fmtBytes(file.size)}). Giới hạn là ${fmtBytes(MAX_FILE)} vì toàn bộ tệp được xử lý trong bộ nhớ trình duyệt.`);
      return;
    }
    currentFile = file;
    $('#file-info').textContent = `Đã chọn: ${file.name} (${fmtBytes(file.size)}).`;
    setBusy(fileButtons(), fileBusy);
  }

  function outputName(name, decrypt) {
    if (!decrypt) return name + '.enc';
    if (/\.enc$/i.test(name) && name.length > 4) return name.slice(0, -4);
    return name + '.dec';
  }

  async function fileCrypt(decrypt) {
    if (fileBusy) return;
    if (!currentFile) { setAlert(fileAlert, 'err', 'Hãy chọn một tệp trước.'); return; }
    setAlert(fileAlert, '', '');
    const km = getKeyMaterial();
    if (!km) return;
    const file = currentFile;
    const cfg = snapshotSettings();
    const status = $('#file-status');
    const bar = $('#file-progress');
    const wrap = $('#file-progress-wrap');
    fileBusy = true;
    setBusy(fileButtons(), true);
    $('#file-packet').hidden = true;
    $('#file-meta').hidden = true;
    bar.value = 0;
    wrap.hidden = false;
    try {
      status.textContent = 'Đang đọc tệp…';
      const data = await window.UI.readFileBytes(file);
      if (km.kind === 'pw') {
        status.textContent = `Đang dẫn xuất khoá bằng PBKDF2 (${nf.format(km.iterations)} vòng)…`;
        await nextPaint();
      }
      const t0 = performance.now();
      const onProgress = (done, total) => {
        const pct = total ? Math.round((done / total) * 100) : 100;
        bar.value = pct;
        status.textContent = `${decrypt ? 'Đang giải mã' : 'Đang mã hoá'}… ${pct}%`;
      };
      const name = outputName(file.name, decrypt);
      if (!decrypt) {
        const info = await runEncrypt(data, km, cfg, onProgress);
        const ms = performance.now() - t0;
        window.UI.download(name, new Blob([info.packet], { type: 'application/octet-stream' }));
        status.textContent = `Xong trong ${window.UI.formatMs(ms)}.`;
        setAlert(fileAlert, 'ok', `Đã mã hoá ${file.name} (${fmtBytes(data.length)}) và tải về ${name} (${fmtBytes(info.packet.length)}).`);
        renderPacket($('#file-packet'), info, info.bodyLen);
        renderMeta($('#file-meta'), info);
      } else {
        const info = await runDecrypt(data, km, cfg, onProgress);
        const ms = performance.now() - t0;
        window.UI.download(name, new Blob([info.plaintext], { type: 'application/octet-stream' }));
        status.textContent = `Xong trong ${window.UI.formatMs(ms)}.`;
        setAlert(fileAlert, 'ok', `Đã giải mã ${file.name} và tải về ${name} (${fmtBytes(info.plaintext.length)}).`);
        renderMeta($('#file-meta'), info);
      }
      bar.value = 100;
    } catch (e) {
      status.textContent = '';
      setAlert(fileAlert, 'err', e.message || 'Không đọc được tệp.');
    } finally {
      wrap.hidden = true;
      fileBusy = false;
      setBusy(fileButtons(), !currentFile);
    }
  }

  // =====================================================================
  // Tab Minh hoạ từng vòng
  // =====================================================================
  const TRACE = {
    des: { block: 8, key: 8, label: 'DES' },
    aes128: { block: 16, key: 16, label: 'AES-128' },
    aes192: { block: 16, key: 24, label: 'AES-192' },
    aes256: { block: 16, key: 32, label: 'AES-256' },
  };
  // Vector chuẩn cho nút "Nạp ví dụ FIPS".
  const TRACE_VECTORS = {
    des: { pt: '0123456789abcdef', key: '133457799bbcdff1', ct: '85e813540f0ab405', source: 'ví dụ chạy tay của J. Orlin Grabbe (FIPS 46-3 không kèm ví dụ số)' },
    aes128: { pt: '3243f6a8885a308d313198a2e0370734', key: '2b7e151628aed2a6abf7158809cf4f3c', ct: '3925841d02dc09fbdc118597196a0b32', source: 'FIPS 197 Phụ lục B' },
    aes192: { pt: '00112233445566778899aabbccddeeff', key: '000102030405060708090a0b0c0d0e0f1011121314151617', ct: 'dda97ca4864cdfe06eaf70a0ec0d7191', source: 'FIPS 197 Phụ lục C.2' },
    aes256: { pt: '00112233445566778899aabbccddeeff', key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', ct: '8ea2b7ca516745bfeafc49904b496089', source: 'FIPS 197 Phụ lục C.3' },
  };
  const tracePt = $('#trace-pt');
  const traceKey = $('#trace-key');
  let aesTrace = null;
  let aesRound = 0;

  function updateTraceHints() {
    const t = TRACE[radio('trace-algo')];
    $('#trace-pt-hint').textContent = `(${t.block * 2} ký tự)`;
    $('#trace-key-hint').textContent = `(${t.key * 2} ký tự)`;
  }

  const norm = (s) => s.replace(/0x/gi, '').replace(/[\s:,-]/g, '').toLowerCase();

  function runTrace() {
    const id = radio('trace-algo');
    const t = TRACE[id];
    const pt = readHexField(tracePt, [t.block], 'khối bản rõ');
    const key = readHexField(traceKey, [t.key], 'khoá');
    if (!pt || !key) { (pt ? traceKey : tracePt).focus(); return; }
    const out = $('#trace-out');
    let ctHex;
    if (id === 'des') {
      const tr = DES.traceBlock(pt, key);
      ctHex = tr.output;
      renderDesTrace(tr, pt);
      $('#trace-des').hidden = false;
      $('#trace-aes').hidden = true;
    } else {
      aesTrace = AES.traceBlock(pt, key);
      ctHex = hexOf(aesTrace.output);
      $('#trace-des').hidden = true;
      $('#trace-aes').hidden = false;
      const range = $('#round-range');
      range.max = String(aesTrace.Nr);
      renderAesRound(Math.min(aesRound, aesTrace.Nr));
      renderAesKeys();
    }
    out.textContent = ctHex;
    out.classList.add('ok');
    // Dấu kiểm khi đầu vào trùng vector chuẩn.
    const v = TRACE_VECTORS[id];
    const badge = $('#trace-check');
    if (norm(tracePt.value) === v.pt && norm(traceKey.value) === v.key) {
      const match = ctHex === v.ct;
      badge.className = 'badge ' + (match ? 'ok' : 'err');
      badge.textContent = match ? `✓ Khớp ${v.source}` : `✗ Không khớp ${v.source} (mong đợi ${v.ct})`;
      badge.hidden = false;
    } else {
      badge.hidden = true;
    }
  }

  function renderDesTrace(tr, pt) {
    $('#des-summary').innerHTML = [
      ['Bản rõ', hexOf(pt)],
      ['Sau IP (L0 ‖ R0)', tr.ip],
      ['R16 ‖ L16 (trước FP)', tr.preoutput],
      ['Bản mã (sau FP)', tr.output],
    ].map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('');
    $('#des-rounds').innerHTML = tr.rounds.map((r) => `<tr>
        <th scope="row">${r.round === 0 ? '0 (IP)' : r.round}</th>
        <td class="mono">${r.K || '—'}</td>
        <td class="mono">${r.Kbin || '—'}</td>
        <td class="mono">${r.f || '—'}</td>
        <td class="mono">${r.L}</td>
        <td class="mono">${r.R}</td>
      </tr>`).join('');
  }

  const STEP_DESC = {
    input: 'Khối bản rõ đầu vào',
    start: 'Trạng thái đầu vòng',
    s_box: 'Sau SubBytes',
    s_row: 'Sau ShiftRows',
    m_col: 'Sau MixColumns',
    k_sch: 'Khoá vòng',
    add: 'Sau AddRoundKey',
    output: 'Bản mã đầu ra',
  };

  function matrixHtml(bytes, prev, isKey) {
    let html = '<div class="matrix m4" role="img" aria-label="Lưới 4×4: ' + hexOf(bytes) + '">';
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        const i = r + 4 * c;
        const changed = prev && prev[i] !== bytes[i];
        html += `<div class="cell${isKey ? ' key' : ''}${changed ? ' hl-a' : ''}">${bytes[i].toString(16).padStart(2, '0')}</div>`;
      }
    }
    return html + '</div>';
  }

  function stepHtml(name, desc, bytes, prev, isKey) {
    return `<figure class="aes-step" style="margin:0">
      <figcaption><div class="step-name">${name}</div><div class="step-desc">${desc}</div></figcaption>
      ${matrixHtml(bytes, prev, isKey)}
    </figure>`;
  }

  function renderAesRound(r) {
    if (!aesTrace) return;
    aesRound = r;
    const t = aesTrace;
    const range = $('#round-range');
    range.value = String(r);
    const label = r === 0 ? 'Vòng 0: AddRoundKey ban đầu' : r === t.Nr ? `Vòng ${r} (cuối, không có MixColumns)` : `Vòng ${r} / ${t.Nr}`;
    range.setAttribute('aria-valuetext', label);
    $('#round-label').textContent = label;
    $('#round-prev').disabled = r === 0;
    $('#round-next').disabled = r === t.Nr;

    const R = t.rounds[r];
    const after = r < t.Nr ? t.rounds[r + 1].start : t.output;
    const parts = [];
    const arrow = '<span class="aes-arrow" aria-hidden="true">→</span>';
    if (r === 0) {
      parts.push(stepHtml(`round[0].input`, STEP_DESC.input, R.input, null, false));
      parts.push(stepHtml(`round[0].k_sch`, STEP_DESC.k_sch, R.k_sch, null, true));
      parts.push(stepHtml(`round[1].start`, STEP_DESC.add + ' (= đầu vòng 1)', after, R.input, false));
    } else {
      parts.push(stepHtml(`round[${r}].start`, STEP_DESC.start, R.start, null, false));
      parts.push(stepHtml(`round[${r}].s_box`, STEP_DESC.s_box, R.s_box, R.start, false));
      parts.push(stepHtml(`round[${r}].s_row`, STEP_DESC.s_row, R.s_row, R.s_box, false));
      let last = R.s_row;
      if (R.m_col) { parts.push(stepHtml(`round[${r}].m_col`, STEP_DESC.m_col, R.m_col, R.s_row, false)); last = R.m_col; }
      parts.push(stepHtml(`round[${r}].k_sch`, STEP_DESC.k_sch, R.k_sch, null, true));
      parts.push(r < t.Nr
        ? stepHtml(`round[${r + 1}].start`, STEP_DESC.add + ` (= đầu vòng ${r + 1})`, after, last, false)
        : stepHtml(`round[${r}].output`, STEP_DESC.output, after, last, false));
    }
    $('#aes-steps').innerHTML = parts.join(arrow);
    $$('#aes-keys button').forEach((b) => b.setAttribute('aria-current', String(Number(b.dataset.round) === r)));
  }

  function renderAesKeys() {
    $('#aes-keys').innerHTML = aesTrace.roundKeys.map((k, r) =>
      `<li><button type="button" data-round="${r}" aria-current="${r === aesRound}"><span class="badge">K${r}</span>${hexOf(k)}</button></li>`).join('');
  }

  function loadFips() {
    const id = radio('trace-algo');
    const v = TRACE_VECTORS[id];
    tracePt.value = v.pt;
    traceKey.value = v.key;
    setError(tracePt, '');
    setError(traceKey, '');
    aesRound = id === 'des' ? 0 : 1;
    runTrace();
  }

  // =====================================================================
  // Tab So sánh: hiệu ứng thác lũ
  // =====================================================================
  const avPt = $('#av-pt');
  const avBit = $('#av-bit');
  let avKeys = { des: null, aes: null };

  function popcount8(b) { let n = 0; while (b) { n += b & 1; b >>= 1; } return n; }
  function diffBits(a, b) { let n = 0; for (let i = 0; i < a.length; i++) n += popcount8(a[i] ^ b[i]); return n; }
  function flipBit(bytes, pos) { const c = bytes.slice(); c[pos >> 3] ^= 0x80 >> (pos & 7); return c; }

  function randomizeAvalanche() {
    avKeys = { des: Bytes.randomBytes(8), aes: Bytes.randomBytes(16) };
    avPt.value = hexOf(Bytes.randomBytes(16));
    setError(avPt, '');
    runAvalanche();
  }

  function bitsHtml(a, b) {
    let html = '<div class="bits" aria-hidden="true">';
    for (let i = 0; i < a.length * 8; i++) {
      const on = ((a[i >> 3] ^ b[i >> 3]) >> (7 - (i & 7))) & 1;
      html += `<i class="${on ? 'on' : ''}"></i>`;
    }
    return html + '</div>';
  }

  function barsHtml(rows, total) {
    return '<div class="bars">' + rows.map(([label, n]) =>
      `<span>${label}</span><div class="bar" role="img" aria-label="${label}: ${n} trên ${total} bit khác"><span style="width:${(n / total * 100).toFixed(1)}%"></span></div><span class="n">${n}</span>`).join('') + '</div>';
  }

  function avalancheCard(title, ct1, ct2, rows, total) {
    const d = diffBits(ct1, ct2);
    return `<div class="card flat stack">
      <h3>${title}</h3>
      <div><span class="av-big">${d} / ${total}</span> <span class="hint">bit bản mã thay đổi (${(d / total * 100).toFixed(1)}%)</span></div>
      <dl class="kv"><dt>Bản mã gốc</dt><dd>${hexOf(ct1)}</dd><dt>Sau khi đảo bit</dt><dd>${hexOf(ct2)}</dd></dl>
      ${bitsHtml(ct1, ct2)}
      <div><div class="label">Số bit khác nhau sau từng vòng</div>${barsHtml(rows, total)}</div>
    </div>`;
  }

  function runAvalanche() {
    const pt = readHexField(avPt, [16], 'bản rõ');
    const raw = avBit.value.trim();
    const pos = Number(raw);
    let ok = !!pt;
    if (!/^\d+$/.test(raw) || pos > 63) { setError(avBit, 'Vị trí bit phải là số nguyên từ 0 đến 63.'); ok = false; } else setError(avBit, '');
    if (!ok) return;
    if (!avKeys.des) avKeys = { des: Bytes.randomBytes(8), aes: Bytes.randomBytes(16) };
    $('#av-keys').innerHTML = `<dt>Khoá DES</dt><dd>${hexOf(avKeys.des)}</dd><dt>Khoá AES-128</dt><dd>${hexOf(avKeys.aes)}</dd><dt>Bản rõ sau khi đảo bit ${pos}</dt><dd>${hexOf(flipBit(pt, pos))}</dd>`;

    // DES: so sánh L_i ‖ R_i của hai lần chạy sau mỗi vòng.
    const p1 = pt.slice(0, 8), p2 = flipBit(p1, pos);
    const d1 = DES.traceBlock(p1, avKeys.des), d2 = DES.traceBlock(p2, avKeys.des);
    const desRows = d1.rounds.map((r, i) => [i === 0 ? 'Sau IP' : `Vòng ${i}`,
      diffBits(Bytes.fromHex(r.L + r.R), Bytes.fromHex(d2.rounds[i].L + d2.rounds[i].R))]);
    desRows.push(['Bản mã', diffBits(d1.outputBytes, d2.outputBytes)]);

    // AES-128: so sánh trạng thái sau mỗi vòng (sau AddRoundKey).
    const q2 = flipBit(pt, pos);
    const a1 = AES.traceBlock(pt, avKeys.aes), a2 = AES.traceBlock(q2, avKeys.aes);
    const aesRows = [['Bản rõ', 1]];
    for (let r = 0; r <= a1.Nr; r++) {
      const s1 = r < a1.Nr ? a1.rounds[r + 1].start : a1.output;
      const s2 = r < a2.Nr ? a2.rounds[r + 1].start : a2.output;
      aesRows.push([`Vòng ${r}`, diffBits(s1, s2)]);
    }
    $('#av-results').innerHTML =
      avalancheCard('DES (64 bit)', d1.outputBytes, d2.outputBytes, desRows, 64) +
      avalancheCard('AES-128 (128 bit)', a1.output, a2.output, aesRows, 128);
  }

  // =====================================================================
  // Khởi tạo và gắn sự kiện
  // =====================================================================
  function init() {
    // Thiết lập chung
    $$('input[name="algo"], input[name="mode"], input[name="keysrc"]').forEach((el) => on(el, 'change', updateSettingsUi));
    on(keyHex, 'input', () => { setError(keyHex, ''); updateKeyWarning(); });
    on(keyHex, 'blur', () => { if (keyHex.value.trim()) readHexField(keyHex, algo().keyLens, 'khoá'); });
    on($('#key-gen'), 'click', () => {
      keyHex.value = hexOf(Bytes.randomBytes(algo().keyLens[0]));
      setError(keyHex, '');
      updateKeyWarning();
      toast(`Đã sinh khoá ngẫu nhiên ${algo().keyLens[0] * 8} bit.`, 'ok');
    });
    on($('#pw-toggle'), 'click', () => {
      const show = pwInput.type === 'password';
      pwInput.type = show ? 'text' : 'password';
      $('#pw-toggle').textContent = show ? 'Ẩn' : 'Hiện';
      $('#pw-toggle').setAttribute('aria-pressed', String(show));
    });
    on(pwInput, 'input', () => setError(pwInput, ''));
    on(iterInput, 'input', () => setError(iterInput, ''));

    // Văn bản
    $('#btn-swap').innerHTML = window.UI.ICONS.swap + '<span>Đưa lên đầu vào</span>';
    on($('#btn-encrypt'), 'click', () => textCrypt(false));
    on($('#btn-decrypt'), 'click', () => textCrypt(true));
    on($('#btn-swap'), 'click', swapText);
    on($('#text-sample'), 'click', fillTextSample);
    on(textInput, 'input', () => { setError(textInput, ''); updateInputInfo(); });
    on(textInput, 'keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); return textCrypt(false); } });
    $$('input[name="in-fmt"]').forEach((el) => on(el, 'change', () => { setError(textInput, ''); updateInputInfo(); }));

    // Tệp
    on(fileInput, 'change', () => selectFile(fileInput.files[0] || null));
    on(dropzone, 'dragover', (e) => { e.preventDefault(); dropzone.classList.add('drag'); });
    on(dropzone, 'dragleave', () => dropzone.classList.remove('drag'));
    on(dropzone, 'drop', (e) => {
      e.preventDefault();
      dropzone.classList.remove('drag');
      const f = e.dataTransfer && e.dataTransfer.files[0];
      if (f) selectFile(f);
    });
    // Thả tệp lệch ra ngoài vùng kéo thả: chặn trình duyệt mở tệp (sẽ rời trang và mất dữ liệu đang nhập).
    ['dragover', 'drop'].forEach((t) => window.addEventListener(t, (e) => {
      if (!dropzone.contains(e.target)) e.preventDefault();
    }));
    on($('#file-encrypt'), 'click', () => fileCrypt(false));
    on($('#file-decrypt'), 'click', () => fileCrypt(true));

    // Minh hoạ
    $$('input[name="trace-algo"]').forEach((el) => on(el, 'change', () => {
      updateTraceHints();
      setError(tracePt, ''); setError(traceKey, '');
      $('#trace-check').hidden = true;
      $('#trace-out').textContent = '';
      $('#trace-des').hidden = true;
      $('#trace-aes').hidden = true;
      aesTrace = null;
    }));
    on($('#trace-run'), 'click', runTrace);
    on($('#trace-fips'), 'click', loadFips);
    [tracePt, traceKey].forEach((el) => {
      on(el, 'input', () => { setError(el, ''); $('#trace-check').hidden = true; });
      on(el, 'keydown', (e) => { if (e.key === 'Enter') runTrace(); });
    });
    on($('#round-range'), 'input', (e) => renderAesRound(Number(e.target.value)));
    on($('#round-prev'), 'click', () => renderAesRound(Math.max(0, aesRound - 1)));
    on($('#round-next'), 'click', () => aesTrace && renderAesRound(Math.min(aesTrace.Nr, aesRound + 1)));
    on($('#aes-keys'), 'click', (e) => {
      const b = e.target.closest('button[data-round]');
      if (b) renderAesRound(Number(b.dataset.round));
    });

    // So sánh
    on($('#av-random'), 'click', randomizeAvalanche);
    on(avPt, 'change', runAvalanche);
    on(avBit, 'input', runAvalanche);

    // Tab
    let comparedOnce = false;
    window.UI.bindTabs($('#main-tabs'), (id) => {
      $('#crypto-layout').hidden = !(id === 'p-text' || id === 'p-file');
      if (id === 'p-compare' && !comparedOnce) { comparedOnce = true; randomizeAvalanche(); }
      if (id === 'p-trace' && !aesTrace && !$('#trace-out').textContent) loadFips();
    });

    updateSettingsUi();
    updateTraceHints();
    updateInputInfo();
  }

  try {
    init();
  } catch (e) {
    reportError(e);
  }
})();
