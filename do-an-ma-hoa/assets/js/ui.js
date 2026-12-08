/*
 * Khung giao diện dùng chung: header/footer, giao diện sáng/tối, thông báo,
 * sao chép, tab, tải tệp. Chỉ dùng trong trình duyệt (window.UI).
 *
 * Trang dùng: <body data-app="rsa" data-root="../"> với
 * <header id="app-header"></header> và <footer id="app-footer"></footer>.
 */
(function () {
  'use strict';

  const THEME_KEY = 'nt101-theme';
  const APPS = [
    { id: 'home', href: 'index.html', label: 'Trang chủ' },
    { id: 'playfair', href: 'playfair/index.html', label: 'PlayFair' },
    { id: 'rsa', href: 'rsa/index.html', label: 'RSA' },
    { id: 'symmetric', href: 'des-aes/index.html', label: 'DES & AES' },
  ];

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  // Áp dụng giao diện sớm để tránh nháy màu khi tải trang.
  function storedTheme() {
    try { return localStorage.getItem(THEME_KEY); } catch { return null; }
  }
  function applyTheme(theme) {
    const t = theme || storedTheme() || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    document.documentElement.dataset.theme = t;
    const btn = $('#theme-toggle');
    if (btn) {
      btn.setAttribute('aria-label', t === 'dark' ? 'Chuyển sang giao diện sáng' : 'Chuyển sang giao diện tối');
      btn.innerHTML = t === 'dark' ? ICONS.sun : ICONS.moon;
    }
  }
  function toggleTheme() {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    try { localStorage.setItem(THEME_KEY, next); } catch { /* chế độ riêng tư: bỏ qua */ }
    applyTheme(next);
  }

  const ICONS = {
    moon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>',
    sun: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
    lock: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
    copy: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
    download: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/></svg>',
    swap: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 16V4M3 8l4-4 4 4M17 8v12M21 16l-4 4-4-4"/></svg>',
  };

  function renderShell() {
    const body = document.body;
    const root = body.dataset.root || '';
    const active = body.dataset.app || 'home';

    if (!$('.skip-link')) {
      const skip = document.createElement('a');
      skip.className = 'skip-link';
      skip.href = '#main';
      skip.textContent = 'Bỏ qua tới nội dung chính';
      body.prepend(skip);
    }

    const header = $('#app-header');
    if (header) {
      header.className = 'app-header';
      header.innerHTML = `
        <div class="inner">
          <a class="brand" href="${root}index.html">
            <span class="brand-mark">${ICONS.lock}</span>
            <span>NT101 Crypto Lab<small>An toàn mạng máy tính</small></span>
          </a>
          <nav class="nav" aria-label="Chọn ứng dụng">
            ${APPS.map((a) => `<a href="${root}${a.href}"${a.id === active ? ' aria-current="page"' : ''}>${a.label}</a>`).join('')}
          </nav>
          <button class="icon-btn" id="theme-toggle" type="button"></button>
        </div>`;
      $('#theme-toggle').addEventListener('click', toggleTheme);
    }

    const footer = $('#app-footer');
    if (footer) {
      footer.className = 'app-footer';
      footer.innerHTML = `
        <div class="inner">
          <span>Đồ án nhóm môn An toàn mạng máy tính (NT101). Toàn bộ thuật toán chạy cục bộ trong trình duyệt, không gửi dữ liệu đi đâu.</span>
          <span>Mục đích học tập: không dùng để bảo vệ dữ liệu thật.</span>
        </div>`;
    }
    applyTheme();
  }

  // ---------- Thông báo nổi ----------
  function toast(message, type = '') {
    let host = $('.toast-host');
    if (!host) {
      host = document.createElement('div');
      host.className = 'toast-host';
      host.setAttribute('role', 'status');
      host.setAttribute('aria-live', 'polite');
      document.body.appendChild(host);
    }
    const el = document.createElement('div');
    el.className = 'toast' + (type ? ' ' + type : '');
    el.textContent = message;
    host.appendChild(el);
    setTimeout(() => el.remove(), type === 'err' ? 5000 : 2600);
  }

  async function copyText(text) {
    if (!text) { toast('Chưa có nội dung để sao chép.', 'err'); return false; }
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Dự phòng khi mở qua file:// hoặc trình duyệt chặn Clipboard API.
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      if (!ok) { toast('Trình duyệt không cho phép sao chép.', 'err'); return false; }
    }
    toast('Đã sao chép vào bộ nhớ tạm.', 'ok');
    return true;
  }

  function download(filename, content, mime = 'text/plain;charset=utf-8') {
    const blob = content instanceof Blob ? content : new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  /**
   * Nút sao chép khai báo: <button data-copy="#outputId">. Lấy value (input/textarea)
   * hoặc textContent của phần tử đích.
   */
  function bindCopyButtons(root = document) {
    $$('[data-copy]', root).forEach((btn) => {
      if (btn.dataset.copyBound) return;
      btn.dataset.copyBound = '1';
      if (!btn.innerHTML.trim()) btn.innerHTML = ICONS.copy + '<span>Sao chép</span>';
      btn.addEventListener('click', () => {
        const target = $(btn.dataset.copy);
        if (!target) return;
        copyText('value' in target && target.tagName !== 'DIV' ? target.value : target.textContent);
      });
    });
  }

  /**
   * Tab có hỗ trợ bàn phím. Cấu trúc:
   * <div class="tabs" role="tablist"><button class="tab" role="tab" aria-controls="p1">...</button></div>
   * <section class="tab-panel" id="p1" role="tabpanel">...</section>
   */
  function bindTabs(tablist, onChange) {
    const tabs = $$('[role="tab"]', tablist);
    function select(tab, focus) {
      tabs.forEach((t) => {
        const on = t === tab;
        t.setAttribute('aria-selected', String(on));
        t.tabIndex = on ? 0 : -1;
        const panel = document.getElementById(t.getAttribute('aria-controls'));
        if (panel) panel.hidden = !on;
      });
      if (focus) tab.focus();
      if (onChange) onChange(tab.getAttribute('aria-controls'));
    }
    tabs.forEach((tab, i) => {
      tab.addEventListener('click', () => select(tab));
      tab.addEventListener('keydown', (e) => {
        let j = null;
        if (e.key === 'ArrowRight') j = (i + 1) % tabs.length;
        else if (e.key === 'ArrowLeft') j = (i - 1 + tabs.length) % tabs.length;
        else if (e.key === 'Home') j = 0;
        else if (e.key === 'End') j = tabs.length - 1;
        if (j !== null) { e.preventDefault(); select(tabs[j], true); }
      });
    });
    select(tabs.find((t) => t.getAttribute('aria-selected') === 'true') || tabs[0]);
    return { select: (id) => select(tabs.find((t) => t.getAttribute('aria-controls') === id)) };
  }

  /** Giá trị đang chọn trong một nhóm radio theo name. */
  function radioValue(name, root = document) {
    const el = $(`input[name="${name}"]:checked`, root);
    return el ? el.value : null;
  }

  /** Đánh dấu trường lỗi và hiện thông điệp ở phần tử [data-error-for=id]. */
  function setFieldError(input, message) {
    input.setAttribute('aria-invalid', message ? 'true' : 'false');
    const box = document.querySelector(`[data-error-for="${input.id}"]`);
    if (box) box.textContent = message || '';
  }

  function showAlert(el, type, message) {
    el.className = 'alert ' + type;
    el.textContent = message;
    el.hidden = !message;
  }

  /** Đọc tệp người dùng chọn thành Uint8Array. */
  function readFileBytes(file) {
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(new Uint8Array(r.result));
      r.onerror = () => reject(r.error);
      r.readAsArrayBuffer(file);
    });
  }

  function formatMs(ms) {
    return ms < 1 ? ms.toFixed(3) + ' ms' : ms < 1000 ? ms.toFixed(1) + ' ms' : (ms / 1000).toFixed(2) + ' s';
  }

  window.UI = { $, $$, escapeHtml, ICONS, toast, copyText, download, bindCopyButtons, bindTabs, radioValue, setFieldError, showAlert, readFileBytes, formatMs, applyTheme };

  applyTheme();
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => { renderShell(); bindCopyButtons(); });
  } else {
    renderShell();
    bindCopyButtons();
  }
})();
