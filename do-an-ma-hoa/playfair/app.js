/*
 * Giao diện ứng dụng PlayFair: nối bảng điều khiển với lõi window.Playfair,
 * vẽ ma trận khoá, bảng từng cặp và trình phát từng bước.
 */
(function () {
  'use strict';

  const P = window.Playfair;
  const { $, escapeHtml } = window.UI;

  const el = {
    key: $('#key'),
    variant: $('#variant'),
    filler: $('#filler'),
    altFiller: $('#alt-filler'),
    format: $('#format'),
    input: $('#input'),
    inputLabel: $('#input-label'),
    run: $('#run'),
    clear: $('#clear'),
    swap: $('#swap'),
    alert: $('#alert'),
    output: $('#output'),
    suggestBox: $('#suggest-box'),
    suggest: $('#suggest'),
    normKey: $('#norm-key'),
    matrix: $('#matrix'),
    matrixSize: $('#matrix-size'),
    statLetters: $('#stat-letters'),
    statPairs: $('#stat-pairs'),
    statFill: $('#stat-fill'),
    statFillLabel: $('#stat-fill-label'),
    normalized: $('#normalized'),
    prepared: $('#prepared'),
    dropped: $('#dropped'),
    pairsBody: $('#pairs-body'),
    detail: $('#pair-detail'),
    play: $('#play'),
    prev: $('#prev'),
    next: $('#next'),
  };

  // Bảng từng cặp chỉ vẽ tối đa ngần này dòng để trang không bị treo khi văn bản rất dài.
  const MAX_ROWS = 500;

  const reducedMotion = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : { matches: false };

  const state = {
    mode: 'encrypt',
    matrix: null,
    result: null,
    selected: -1,
    timer: null,
  };

  const EXAMPLES = {
    wiki: { key: 'playfair example', variant: '5x5-ij', format: 'plain', mode: 'encrypt', text: 'Hide the gold in the tree stump' },
    'wiki-dec': { key: 'playfair example', variant: '5x5-ij', format: 'pairs', mode: 'decrypt', text: 'BMODZBXDNABEKUDMUIXMMOUVIF' },
    balloon: { key: 'monarchy', variant: '5x5-ij', format: 'pairs', mode: 'encrypt', text: 'balloon' },
    vi: { key: 'Mật mã', variant: '6x6', format: 'preserve', mode: 'encrypt', text: 'Hẹn gặp nhau ở cổng trường lúc 7 giờ!' },
  };

  // ---------- Tiện ích ----------
  function debounce(fn, ms) {
    let t = null;
    return function () {
      clearTimeout(t);
      t = setTimeout(fn, ms);
    };
  }

  function spacedPairs(s) {
    return (String(s).match(/.{1,2}/g) || []).join(' ');
  }

  function posText(p) {
    return 'h' + (p[0] + 1) + ',c' + (p[1] + 1);
  }

  // ---------- Ma trận ----------
  function renderMatrix(matrix, variantId) {
    const v = P.VARIANTS[variantId];
    const size = v.size;
    const rows = matrix ? matrix.rows : null;
    const keySet = new Set(matrix ? matrix.keyChars : []);
    el.matrix.style.setProperty('--n', size);
    el.matrix.dataset.size = String(size);
    el.matrixSize.textContent = size + '×' + size;
    let html = '';
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        const ch = rows ? rows[r][c] : v.alphabet[r * size + c];
        const cls = 'cell' + (!rows ? ' dim' : keySet.has(ch) ? ' key' : '');
        html += '<div class="' + cls + '" data-r="' + r + '" data-c="' + c + '"><span class="tag"></span>' + escapeHtml(ch) + '</div>';
      }
    }
    el.matrix.innerHTML = html;
    if (rows) {
      el.matrix.setAttribute('aria-label', 'Ma trận khoá ' + size + '×' + size + '. ' +
        rows.map((row, i) => 'Hàng ' + (i + 1) + ': ' + row.join(' ')).join('. ') + '.');
    } else {
      el.matrix.setAttribute('aria-label', 'Chưa có ma trận khoá vì khoá chưa hợp lệ.');
    }
  }

  function cellAt(r, c) {
    return el.matrix.querySelector('[data-r="' + r + '"][data-c="' + c + '"]');
  }

  function clearHighlight() {
    el.matrix.querySelectorAll('.cell').forEach((cell) => {
      cell.classList.remove('hl-a', 'hl-b', 'band', 'pop');
      if (state.matrix) cell.classList.remove('dim');
      cell.firstChild.textContent = '';
    });
  }

  function highlightPair(pair) {
    clearHighlight();
    if (!pair || !state.matrix) return;
    const n = state.matrix.size;
    const [[ra, ca], [rb, cb]] = pair.positions;
    const inBand = (r, c) => {
      if (pair.rule === 'row') return r === ra;
      if (pair.rule === 'col') return c === ca;
      return r >= Math.min(ra, rb) && r <= Math.max(ra, rb) && c >= Math.min(ca, cb) && c <= Math.max(ca, cb);
    };
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        const cell = cellAt(r, c);
        cell.classList.add(inBand(r, c) ? 'band' : 'dim');
      }
    }
    const tags = new Map();
    const addTag = (p, label, cls) => {
      const cell = cellAt(p[0], p[1]);
      cell.classList.remove('dim');
      cell.classList.add(cls);
      const k = p[0] + ',' + p[1];
      tags.set(k, (tags.has(k) ? tags.get(k) + ' ' : '') + label);
      cell.firstChild.textContent = tags.get(k);
    };
    addTag(pair.positions[0], '1', 'hl-a');
    addTag(pair.positions[1], '2', 'hl-a');
    pair.outPositions.forEach((p, i) => {
      addTag(p, (i + 1) + '′', 'hl-b');
      if (!reducedMotion.matches) {
        const cell = cellAt(p[0], p[1]);
        void cell.offsetWidth; // Ép trình duyệt vẽ lại để hiệu ứng chạy lại mỗi lần chọn.
        cell.classList.add('pop');
      }
    });
  }

  // ---------- Bảng từng cặp ----------
  function ruleSentence(pair) {
    const dec = state.mode === 'decrypt';
    if (pair.rule === 'row') return 'hai chữ nằm cùng hàng nên mỗi chữ lấy chữ ngay ' + (dec ? 'bên trái' : 'bên phải') + ' (vòng về ' + (dec ? 'cuối' : 'đầu') + ' hàng nếu ở mép)';
    if (pair.rule === 'col') return 'hai chữ nằm cùng cột nên mỗi chữ lấy chữ ngay ' + (dec ? 'bên trên' : 'bên dưới') + ' (vòng về ' + (dec ? 'cuối' : 'đầu') + ' cột nếu ở mép)';
    return 'hai chữ là hai góc đối của một hình chữ nhật nên mỗi chữ lấy chữ cùng hàng với nó ở cột của chữ kia';
  }

  function describePair(i) {
    const res = state.result;
    if (!res || i < 0 || i >= res.pairs.length) return 'Chưa chọn cặp nào.';
    const p = res.pairs[i];
    let s = 'Cặp ' + (i + 1) + '/' + res.pairs.length + ': <strong>' + escapeHtml(p.in) + '</strong> ' +
      '(' + posText(p.positions[0]) + ' và ' + posText(p.positions[1]) + '), quy tắc ' + P.RULE_LABELS[p.rule] + ': ' +
      ruleSentence(p) + ', ra <strong>' + escapeHtml(p.out) + '</strong>.';
    if (p.inserted) {
      s += p.fillKind === 'end'
        ? ' Chữ ' + escapeHtml(p.in[1]) + ' là ký tự đệm thêm vào cuối vì số chữ lẻ.'
        : ' Chữ ' + escapeHtml(p.in[1]) + ' là ký tự đệm chèn vào vì hai chữ liền nhau giống nhau.';
    }
    return s;
  }

  function renderPairs() {
    const res = state.result;
    if (!res || !res.pairs.length) {
      el.pairsBody.innerHTML = '<tr class="pf-empty"><td colspan="5">Chưa có cặp nào. Hãy nhập văn bản ở bảng điều khiển.</td></tr>';
      return;
    }
    const note = res.pairs.length > MAX_ROWS
      ? '<tr class="pf-empty"><td colspan="5">Chỉ hiển thị ' + MAX_ROWS + ' cặp đầu tiên trên tổng số ' + res.pairs.length + ' cặp; kết quả phía trên vẫn đầy đủ.</td></tr>'
      : '';
    el.pairsBody.innerHTML = res.pairs.slice(0, MAX_ROWS).map((p, i) => {
      const inHtml = p.inserted
        ? escapeHtml(p.in[0]) + '<span class="fill" title="Ký tự đệm">' + escapeHtml(p.in[1]) + '</span>'
        : escapeHtml(p.in);
      return '<tr data-i="' + i + '" tabindex="-1">' +
        '<td>' + (i + 1) + '</td>' +
        '<td class="pf-pair">' + inHtml + (p.inserted ? '<span class="sr-only"> (có ký tự đệm)</span>' : '') + '</td>' +
        '<td class="pf-pos">' + posText(p.positions[0]) + ' · ' + posText(p.positions[1]) + '</td>' +
        '<td><span class="badge ' + (p.rule === 'rect' ? 'accent' : p.rule === 'row' ? 'ok' : 'warn') + '">' + P.RULE_LABELS[p.rule] + '</span></td>' +
        '<td class="pf-pair">' + escapeHtml(p.out) + '</td>' +
        '</tr>';
    }).join('') + note;
  }

  function selectPair(i, opts) {
    const res = state.result;
    const count = shownCount();
    if (!count) i = -1;
    else i = Math.max(-1, Math.min(i, count - 1));
    state.selected = i;
    const rows = el.pairsBody.querySelectorAll('tr[data-i]');
    rows.forEach((tr, k) => {
      const on = k === i;
      tr.classList.toggle('active', on);
      if (on) tr.setAttribute('aria-current', 'step');
      else tr.removeAttribute('aria-current');
      tr.tabIndex = on || (i < 0 && k === 0) ? 0 : -1;
    });
    highlightPair(i >= 0 ? res.pairs[i] : null);
    el.detail.innerHTML = describePair(i);
    const row = rows[i];
    if (row) {
      if (opts && opts.focus) row.focus({ preventScroll: true });
      if (opts && opts.scroll) row.scrollIntoView({ block: 'nearest', behavior: reducedMotion.matches ? 'auto' : 'smooth' });
    }
    updatePlayerButtons();
  }

  // ---------- Trình phát từng bước ----------
  /** Số cặp đang hiện trong bảng (bị giới hạn bởi MAX_ROWS); trình phát và phím tắt chỉ đi trong phạm vi này. */
  function shownCount() {
    return state.result ? Math.min(state.result.pairs.length, MAX_ROWS) : 0;
  }

  function isPlaying() { return state.timer !== null; }

  function updatePlayerButtons() {
    const count = shownCount();
    el.play.disabled = count === 0;
    el.prev.disabled = count === 0 || state.selected <= 0;
    el.next.disabled = count === 0 || state.selected >= count - 1;
    el.play.textContent = isPlaying() ? 'Tạm dừng' : 'Phát từng bước';
  }

  function stopPlay() {
    if (state.timer !== null) clearInterval(state.timer);
    state.timer = null;
    updatePlayerButtons();
  }

  function startPlay() {
    const count = shownCount();
    if (!count) return;
    if (state.selected < 0 || state.selected >= count - 1) selectPair(0, { scroll: true });
    // Người dùng chọn giảm chuyển động thì mỗi bước dừng lâu hơn và không cuộn mượt.
    const delay = reducedMotion.matches ? 2400 : 1400;
    state.timer = setInterval(() => {
      const total = shownCount();
      if (state.selected >= total - 1) { stopPlay(); return; }
      selectPair(state.selected + 1, { scroll: true });
    }, delay);
    updatePlayerButtons();
  }

  // ---------- Chạy thuật toán ----------
  function clearResult() {
    state.result = null;
    el.output.textContent = '';
    el.output.classList.remove('ok');
    el.suggestBox.hidden = true;
    el.suggest.textContent = '';
    el.statLetters.textContent = '0';
    el.statPairs.textContent = '0';
    el.statFill.textContent = '0';
    el.normalized.textContent = '—';
    el.prepared.textContent = '—';
    el.dropped.hidden = true;
    renderPairs();
    selectPair(-1);
  }

  function updateModeLabels() {
    const dec = state.mode === 'decrypt';
    el.inputLabel.textContent = dec ? 'Bản mã' : 'Bản rõ';
    el.run.textContent = dec ? 'Giải mã' : 'Mã hoá';
    el.statFillLabel.textContent = dec ? 'Ký tự đệm gợi ý bỏ' : 'Ký tự đệm chèn';
  }

  function run() {
    stopPlay();
    state.mode = window.UI.radioValue('mode') === 'decrypt' ? 'decrypt' : 'encrypt';
    updateModeLabels();
    window.UI.setFieldError(el.key, '');
    window.UI.setFieldError(el.filler, '');
    window.UI.setFieldError(el.input, '');
    window.UI.showAlert(el.alert, 'err', '');

    const variant = el.variant.value;
    const prevSelected = state.selected;
    try {
      // Ma trận được dựng riêng để vẫn hiện được khi văn bản đang lỗi.
      try {
        state.matrix = P.buildMatrix(el.key.value, { variant });
        el.normKey.textContent = state.matrix.normalizedKey;
      } catch (err) {
        state.matrix = null;
        el.normKey.textContent = '—';
        throw err;
      } finally {
        renderMatrix(state.matrix, variant);
      }

      const filler = P.validateFiller(el.filler.value, variant);
      el.altFiller.textContent = P.altFiller(filler, variant);

      const text = el.input.value;
      if (!text.trim()) { clearResult(); return; }

      const opts = { variant, filler, format: el.format.value };
      const res = state.mode === 'decrypt' ? P.decrypt(text, el.key.value, opts) : P.encrypt(text, el.key.value, opts);
      state.result = res;
      renderResult(res);
      renderPairs();
      selectPair(prevSelected < shownCount() ? prevSelected : -1);
    } catch (err) {
      clearResult();
      if (err instanceof P.PlayfairError && err.field) {
        const target = { key: el.key, filler: el.filler, text: el.input }[err.field];
        if (target) window.UI.setFieldError(target, err.message);
        else window.UI.showAlert(el.alert, 'err', err.message);
      } else {
        window.UI.showAlert(el.alert, 'err', 'Đã xảy ra lỗi không mong đợi: ' + (err && err.message ? err.message : String(err)));
      }
    }
  }

  function renderResult(res) {
    el.output.textContent = res.output;
    el.output.classList.toggle('ok', !!res.output);
    el.statLetters.textContent = String(res.normalized.length);
    el.statPairs.textContent = String(res.pairs.length);
    el.normalized.textContent = res.normalized || '—';
    el.prepared.textContent = spacedPairs(res.prepared) || '—';

    if (state.mode === 'decrypt') {
      el.statFill.textContent = String(res.suggestion.removed.length);
      el.suggest.textContent = res.suggestion.text;
      el.suggestBox.hidden = !res.raw;
    } else {
      el.statFill.textContent = String(res.pairs.filter((p) => p.inserted).length);
      el.suggestBox.hidden = true;
    }

    if (res.dropped.length) {
      const uniq = Array.from(new Set(res.dropped));
      el.dropped.textContent = 'Đã bỏ ' + res.dropped.length + ' ký tự không có trong bảng chữ của ma trận: ' + uniq.join(', ') + '.';
      el.dropped.hidden = false;
    } else {
      el.dropped.hidden = true;
    }
  }

  // ---------- Sự kiện ----------
  const runSoon = debounce(run, 220);
  [el.key, el.filler, el.input].forEach((input) => input.addEventListener('input', runSoon));
  [el.variant, el.format].forEach((select) => select.addEventListener('change', run));
  document.querySelectorAll('input[name="mode"]').forEach((r) => r.addEventListener('change', run));
  el.run.addEventListener('click', run);

  el.clear.addEventListener('click', () => {
    el.input.value = '';
    run();
    el.input.focus();
  });

  el.swap.innerHTML = window.UI.ICONS.swap + '<span>Đưa sang đầu vào</span>';
  el.swap.addEventListener('click', () => {
    if (!state.result || !state.result.output) {
      window.UI.toast('Chưa có kết quả để đưa sang ô đầu vào.', 'err');
      return;
    }
    el.input.value = state.result.output;
    const target = state.mode === 'decrypt' ? 'mode-enc' : 'mode-dec';
    document.getElementById(target).checked = true;
    run();
    el.input.focus();
    window.UI.toast(state.mode === 'decrypt' ? 'Đã chuyển sang giải mã bản mã vừa tạo.' : 'Đã chuyển sang mã hoá văn bản vừa giải mã.', 'ok');
  });

  document.querySelectorAll('[data-example]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const ex = EXAMPLES[btn.dataset.example];
      if (!ex) return;
      el.key.value = ex.key;
      el.variant.value = ex.variant;
      el.format.value = ex.format;
      el.filler.value = 'X';
      document.getElementById(ex.mode === 'decrypt' ? 'mode-dec' : 'mode-enc').checked = true;
      el.input.value = ex.text;
      state.selected = -1;
      run();
      selectPair(0);
    });
  });

  el.pairsBody.addEventListener('click', (e) => {
    const tr = e.target.closest('tr[data-i]');
    if (!tr) return;
    stopPlay();
    selectPair(Number(tr.dataset.i), { focus: true });
  });
  el.pairsBody.addEventListener('keydown', (e) => {
    const tr = e.target.closest('tr[data-i]');
    if (!tr) return;
    const i = Number(tr.dataset.i);
    const count = shownCount();
    let j = null;
    if (e.key === 'Enter' || e.key === ' ') j = i;
    else if (e.key === 'ArrowDown') j = Math.min(i + 1, count - 1);
    else if (e.key === 'ArrowUp') j = Math.max(i - 1, 0);
    else if (e.key === 'Home') j = 0;
    else if (e.key === 'End') j = count - 1;
    if (j === null) return;
    e.preventDefault();
    stopPlay();
    selectPair(j, { focus: true, scroll: true });
  });

  el.play.addEventListener('click', () => (isPlaying() ? stopPlay() : startPlay()));
  el.prev.addEventListener('click', () => selectPair(Math.max(0, state.selected - 1), { scroll: true }));
  el.next.addEventListener('click', () => selectPair(state.selected + 1, { scroll: true }));

  run();
})();
