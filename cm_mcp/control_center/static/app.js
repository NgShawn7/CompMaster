window.__CM_CSRF__ = __CSRF_JSON__;
var I18N = __I18N_JSON__;
(function () {
  'use strict';

  var LOCALES = { en: 'en-US', vi: 'vi-VN', zh: 'zh-CN' };
  var ICON_PLAY = '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="6 4 20 12 6 20 6 4"/></svg>';
  var ICON_PAUSE = '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg>';
  var ICONS = {
    overview: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>',
    activity: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>',
    apps: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>',
    skills: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>',
    settings: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>',
    sun: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="4"/><line x1="12" y1="20" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="6.34" y2="6.34"/><line x1="17.66" y1="17.66" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="4" y2="12"/><line x1="20" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="6.34" y2="17.66"/><line x1="17.66" y1="6.34" x2="19.07" y2="4.93"/></svg>',
    download: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
    refresh: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>',
    power: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/></svg>'
  };
  var VIEW_DEFS = {
    overview: { titleKey: 'navOverview', hash: '#overview' },
    activity: { titleKey: 'navActivity', hash: '#activity' },
    apps: { titleKey: 'navApps', hash: '#apps' },
    skills: { titleKey: 'navSkills', hash: '#skills' },
    settings: { titleKey: 'navSettings', hash: '#settings' }
  };

  var lastState = null;
  var lastSkillState = null;
  var lastAppsState = null;
  var lastSystemState = null;
  var activeView = 'overview';
  var activeFilter = 'all';
  var expandedLogKey = null;
  var pendingImport = null;
  var appPolicyDirty = false;
  var inputGapDirty = false;
  var candInputVals = {};
  var paletteItems = [];
  var paletteIndex = 0;
  var toastTimer = null;
  var currentLang = 'en';
  var langInitDone = false;
  var mcpClientFilter = 'detected';

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (m) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m];
    });
  }
  function normalizeLangClient(raw) {
    var s = String(raw == null ? '' : raw).trim().toLowerCase();
    if (s.indexOf('zh') === 0) return 'zh';
    if (s.indexOf('vi') === 0) return 'vi';
    if (s.indexOf('en') === 0) return 'en';
    return 'en';
  }
  function getStoredLang() {
    try {
      var v = localStorage.getItem('cm_cc_lang');
      if (v === 'en' || v === 'vi' || v === 'zh') return v;
    } catch (e) {}
    return null;
  }
  function t(key, vars) {
    var table = I18N[currentLang] || I18N.en;
    var val = Object.prototype.hasOwnProperty.call(table, key) ? table[key] : (I18N.en[key] || key);
    if (vars) {
      Object.keys(vars).forEach(function (k) {
        val = val.replace(new RegExp('\\{' + k + '\\}', 'g'), String(vars[k]));
      });
    }
    return val;
  }
  function locale() { return LOCALES[currentLang] || 'en-US'; }
  function fmtNum(n) { return Number(n || 0).toLocaleString(locale()); }
  function fmtTime(ms) {
    if (!ms) return '-';
    try { return new Date(Number(ms)).toLocaleTimeString(locale(), { hour12: false }); } catch (e) { return '-'; }
  }
  function fmtDateTime(ms) {
    if (!ms) return t('updNever');
    try { return new Date(Number(ms)).toLocaleString(locale(), { hour12: false }); } catch (e) { return '-'; }
  }
  function fmtCountdown(sec) {
    if (sec == null || sec < 0) return '';
    var m = Math.floor(sec / 60), s = Math.floor(sec % 60);
    return String(m).padStart(2, '0') + ':' + String(s).padStart(2, '0');
  }
  function showToast(msg, isError) {
    var node = $('toast');
    if (!node) return;
    node.textContent = String(msg || '');
    node.className = 'toast show' + (isError ? ' error' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { node.className = 'toast'; }, 2800);
  }

  function applyTheme(theme) {
    var th = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', th);
    try { localStorage.setItem('cm_cc_theme', th); } catch (e) {}
    var bd = $('themeDark'), bl = $('themeLight');
    if (bd && bl) {
      bd.classList.toggle('active', th === 'dark');
      bl.classList.toggle('active', th === 'light');
      bd.setAttribute('aria-pressed', th === 'dark' ? 'true' : 'false');
      bl.setAttribute('aria-pressed', th === 'light' ? 'true' : 'false');
    }
  }
  function toggleTheme() {
    applyTheme(document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light');
  }

  function applyLanguage(lang, opts) {
    opts = opts || {};
    currentLang = normalizeLangClient(lang);
    try { localStorage.setItem('cm_cc_lang', currentLang); } catch (e) {}
    document.documentElement.setAttribute('lang', currentLang);
    document.title = t('pageTitle');
    var nodes = document.querySelectorAll('[data-i18n]');
    for (var i = 0; i < nodes.length; i++) {
      var key = nodes[i].getAttribute('data-i18n');
      if (key) nodes[i].textContent = t(key);
    }
    var phs = document.querySelectorAll('[data-i18n-placeholder]');
    for (var j = 0; j < phs.length; j++) {
      var pk = phs[j].getAttribute('data-i18n-placeholder');
      if (pk) phs[j].setAttribute('placeholder', t(pk));
    }
    var arias = document.querySelectorAll('[data-i18n-aria-label]');
    for (var a = 0; a < arias.length; a++) {
      var ak = arias[a].getAttribute('data-i18n-aria-label');
      if (ak) arias[a].setAttribute('aria-label', t(ak));
    }
    var titles = document.querySelectorAll('[data-i18n-title]');
    for (var ti = 0; ti < titles.length; ti++) {
      var tk = titles[ti].getAttribute('data-i18n-title');
      if (tk) titles[ti].setAttribute('title', t(tk));
    }
    var langBtns = document.querySelectorAll('[data-lang-choice]');
    for (var lb = 0; lb < langBtns.length; lb++) {
      var on = String(langBtns[lb].getAttribute('data-lang-choice') || '') === currentLang;
      langBtns[lb].classList.toggle('active', on);
      langBtns[lb].setAttribute('aria-pressed', on ? 'true' : 'false');
    }
    updateViewTitle();
    if (!opts.skipRerender) {
      if (lastState) renderState(lastState);
      if (lastAppsState) renderApps(lastAppsState);
      if (lastSkillState) renderSkillStudio(lastSkillState);
      if (lastSystemState) renderSystem();
      renderInputGapSettings();
      var pal = $('paletteModal');
      if (pal && pal.classList.contains('open')) renderPalette();
    }
  }
  async function syncLanguageToServer(lang) {
    if (lastState && lastState.uiSettings) lastState.uiSettings.language = lang;
    if (lastSystemState && lastSystemState.uiSettings) lastSystemState.uiSettings.language = lang;
    try {
      await fetch('/api/settings/ui', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CM-CSRF': window.__CM_CSRF__ },
        body: JSON.stringify({ language: lang })
      });
    } catch (e) {}
  }
  function setLanguage(lang) {
    var norm = normalizeLangClient(lang);
    applyLanguage(norm);
    syncLanguageToServer(norm);
  }
  function updateViewTitle() {
    var vt = $('viewTitle');
    if (!vt) return;
    var def = VIEW_DEFS[activeView] || VIEW_DEFS.overview;
    vt.textContent = t(def.titleKey);
  }

  function openModal(id) {
    var m = $(id);
    if (!m) return;
    m.classList.add('open');
    m.setAttribute('aria-hidden', 'false');
  }
  function closeModal(id) {
    var m = $(id);
    if (!m) return;
    m.classList.remove('open');
    m.setAttribute('aria-hidden', 'true');
  }
  function closeAllModals() {
    var nodes = document.querySelectorAll('.modal-backdrop.open');
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].classList.remove('open');
      nodes[i].setAttribute('aria-hidden', 'true');
    }
  }
  function openSidebar() {
    var sb = $('sidebar'), sc = $('scrim');
    if (sb) sb.classList.add('open');
    if (sc) sc.classList.add('open');
    var b = $('btnMenu');
    if (b) b.setAttribute('aria-expanded', 'true');
  }
  function closeSidebar() {
    var sb = $('sidebar'), sc = $('scrim');
    if (sb) sb.classList.remove('open');
    if (sc) sc.classList.remove('open');
    var b = $('btnMenu');
    if (b) b.setAttribute('aria-expanded', 'false');
  }

  async function apiPost(path, body, opts) {
    opts = opts || {};
    var data = { ok: false };
    try {
      var res = await fetch(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CM-CSRF': window.__CM_CSRF__ },
        body: JSON.stringify(body || {})
      });
      var parsed = null;
      try { parsed = await res.json(); } catch (e) { parsed = null; }
      data = parsed && typeof parsed === 'object' ? parsed : {};
      if (!res.ok || data.ok === false) {
        var msg = data.detail || data.error || data.status || ('HTTP ' + res.status);
        showToast(t('apiActionFailed', { msg: msg }), true);
      }
    } catch (e) {
      data = { ok: false, error: 'NETWORK_ERROR' };
      showToast(t('networkError'), true);
    }
    if (opts.refreshState !== false) await fetchState();
    return data;
  }

  async function fetchState() {
    try {
      var res = await fetch('/api/state', { cache: 'no-store' });
      if (res.ok) renderState(await res.json());
    } catch (e) {}
  }
  async function fetchApps() {
    try {
      var res = await fetch('/api/apps', { cache: 'no-store' });
      if (res.ok) renderApps(await res.json());
    } catch (e) {}
  }
  async function fetchSkills() {
    try {
      var res = await fetch('/api/skills', { cache: 'no-store' });
      if (res.ok) renderSkillStudio(await res.json());
    } catch (e) {}
  }
  async function fetchSystem() {
    try {
      var res = await fetch('/api/system', { cache: 'no-store' });
      if (res.ok) {
        lastSystemState = await res.json();
        renderSystem();
        renderStatusStrip();
        renderInputGapSettings();
      }
    } catch (e) {}
  }

  function normalizeView(raw) {
    var v = String(raw || '');
    if (v.charAt(0) === '#') v = v.slice(1);
    v = v.toLowerCase();
    if (v === 'monitor' || v === 'overview' || !v) return 'overview';
    if (v === 'activity' || v === 'apps' || v === 'skills' || v === 'settings') return v;
    return 'overview';
  }
  function setView(view, opts) {
    opts = opts || {};
    var v = normalizeView(view);
    activeView = v;
    var sections = document.querySelectorAll('.view');
    for (var i = 0; i < sections.length; i++) sections[i].classList.toggle('active', sections[i].dataset.view === v);
    var navs = document.querySelectorAll('.nav-item[data-view]');
    for (var j = 0; j < navs.length; j++) {
      var on = navs[j].dataset.view === v;
      navs[j].classList.toggle('active', on);
      if (on) navs[j].setAttribute('aria-current', 'page'); else navs[j].removeAttribute('aria-current');
    }
    $('viewTitle').textContent = t(VIEW_DEFS[v].titleKey);
    if (!opts.skipHash) {
      var target = VIEW_DEFS[v].hash;
      if (window.location.hash !== target) {
        try { history.replaceState(null, '', target); } catch (e) { window.location.hash = target; }
      }
    }
    closeSidebar();
    if (v === 'apps') fetchApps();
    if (v === 'skills') fetchSkills();
    if (v === 'settings') { fetchSystem(); renderInputGapSettings(); }
  }

  function renderTimeline(events) {
    var box = $('timelineBox');
    var slice = (events || []).slice(-40);
    if (!slice.length) {
      box.innerHTML = '<div class="empty-state">' + esc(t('timelineEmpty')) + '</div>';
      return;
    }
    var w = 760, h = 200, pl = 48, pr = 12, pt = 12, pb = 24;
    var pw = w - pl - pr, ph = h - pt - pb;
    var maxV = 100;
    for (var k = 0; k < slice.length; k++) {
      var ev0 = slice[k] || {};
      var tot0 = Math.max(0, Number(ev0.totalTokens) || 0);
      var sav0 = Math.max(0, Number(ev0.savedTokensEst) || 0);
      if (tot0 + sav0 > maxV) maxV = tot0 + sav0;
    }
    var slot = pw / slice.length;
    var bw = Math.max(4, Math.min(20, slot * 0.68));
    var svg = '<svg viewBox="0 0 760 200" role="img" aria-label="' + esc(t('timelineAria')) + '" style="width:100%;height:auto;display:block;">';
    var fracs = [0, 0.25, 0.5, 0.75, 1];
    for (var f = 0; f < fracs.length; f++) {
      var y = pt + ph * (1 - fracs[f]);
      svg += '<line class="tl-grid" x1="' + pl + '" y1="' + y.toFixed(1) + '" x2="' + (w - pr) + '" y2="' + y.toFixed(1) + '"></line>';
      svg += '<text class="tl-axis" x="' + (pl - 8) + '" y="' + (y + 4).toFixed(1) + '" text-anchor="end">' + esc(fmtNum(Math.round(maxV * fracs[f]))) + '</text>';
    }
    for (var i = 0; i < slice.length; i++) {
      var ev = slice[i] || {};
      var tot = Math.max(0, Number(ev.totalTokens) || 0);
      var sav = Math.max(0, Number(ev.savedTokensEst) || 0);
      var x = pl + i * slot + (slot - bw) / 2;
      var ht = (tot / maxV) * ph;
      var hs = (sav / maxV) * ph;
      var yt = pt + ph - ht;
      var ys = yt - hs;
      svg += '<rect class="tl-saved" x="' + x.toFixed(1) + '" y="' + ys.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(0, hs).toFixed(1) + '" rx="2"><title>' + esc(t('timelineTooltipSaved', { tool: ev.tool || '', n: fmtNum(sav) })) + '</title></rect>';
      svg += '<rect class="tl-used" x="' + x.toFixed(1) + '" y="' + yt.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(1, ht).toFixed(1) + '" rx="2"><title>' + esc(t('timelineTooltipUsed', { tool: ev.tool || '', n: fmtNum(tot) })) + '</title></rect>';
    }
    svg += '</svg>';
    box.innerHTML = svg;
  }

  function renderToolBars(byTool) {
    var box = $('toolBars');
    var entries = Object.keys(byTool || {}).map(function (name) {
      var d = byTool[name] || {};
      return { name: name, tok: Math.max(0, Number(d.totalTokens) || 0), calls: Math.max(0, Number(d.calls) || 0) };
    }).sort(function (a, b) { return b.tok - a.tok; });
    if (!entries.length) {
      box.innerHTML = '<div class="empty-state">' + esc(t('toolBarsEmpty')) + '</div>';
      return;
    }
    var maxT = 1;
    for (var i = 0; i < entries.length; i++) if (entries[i].tok > maxT) maxT = entries[i].tok;
    box.innerHTML = entries.slice(0, 8).map(function (e) {
      var pct = Math.max(4, Math.min(100, Math.round((e.tok / maxT) * 100)));
      return '<div class="bar-row"><div class="bar-head"><span class="bar-name">' + esc(e.name) + ' <span class="muted-text">' + esc(t('toolBarsCalls', { n: fmtNum(e.calls) })) + '</span></span><span class="mono muted-text">' + esc(fmtNum(e.tok)) + ' tok</span></div><div class="bar-track"><div class="bar-fill" style="width:' + pct + '%"></div></div></div>';
    }).join('');
  }

  function levelBadge(level) {
    var lv = String(level || '');
    if (!lv) return '-';
    var cls = lv === 'L3' ? 'badge-danger' : (lv === 'L2' ? 'badge-warn' : 'badge-neutral');
    return '<span class="badge ' + cls + '">' + esc(lv) + '</span>';
  }
  function statusBadge(ok, status) {
    return '<span class="badge ' + (ok ? 'badge-ok' : 'badge-danger') + '">' + esc(status || (ok ? 'OK' : t('errorLabel'))) + '</span>';
  }
  function kindLabel(kind) {
    return kind === 'policy' ? t('kindPolicy') : t('kindTool');
  }

  function renderRecent() {
    var tbody = $('recentBody');
    if (!lastState) return;
    var rows = (lastState.unifiedLog || []).slice(0, 8);
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="6"><div class="empty-state">' + esc(t('recentEmpty')) + '</div></td></tr>';
      return;
    }
    tbody.innerHTML = rows.map(function (r) {
      var targetTxt = r.target ? ' <span class="muted-text">' + esc(r.target) + '</span>' : '';
      return '<tr>' +
        '<td class="time-cell mono">' + esc(fmtTime(r.tsMs)) + '</td>' +
        '<td>' + esc(kindLabel(r.kind)) + '</td>' +
        '<td><strong>' + esc(r.tool || '-') + '</strong>' + targetTxt + '</td>' +
        '<td>' + levelBadge(r.level) + '</td>' +
        '<td>' + statusBadge(!!r.ok, r.status) + '</td>' +
        '<td class="num mono">' + (r.totalTokens ? esc(fmtNum(r.totalTokens)) : '-') + '</td>' +
        '</tr>';
    }).join('');
  }

  function logRowKey(r, idx) {
    return String(r.tsMs || 0) + '|' + String(r.kind || '') + '|' + String(r.tool || '') + '|' + String(idx);
  }
  function renderLogDetail(r) {
    var elapsed = r.elapsedMs ? Number(r.elapsedMs).toFixed(1) + ' ms' : '-';
    return '<div class="detail-grid">' +
      '<div class="detail-item"><div class="detail-label">' + esc(t('detailSource')) + '</div><div class="detail-value mono">' + esc(r.source || '-') + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">' + esc(t('detailTarget')) + '</div><div class="detail-value mono break">' + esc(r.target || '-') + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">' + esc(t('detailDetail')) + '</div><div class="detail-value break">' + esc(r.detail || '-') + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">' + esc(t('detailLatency')) + '</div><div class="detail-value mono">' + esc(elapsed) + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">' + esc(t('detailTotalTokens')) + '</div><div class="detail-value mono">' + esc(r.totalTokens ? fmtNum(r.totalTokens) : '0') + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">' + esc(t('detailSavedEst')) + '</div><div class="detail-value mono">' + esc(r.savedTokensEst ? fmtNum(r.savedTokensEst) : '0') + '</div></div>' +
      '</div>';
  }
  function renderActivityTable() {
    if (!lastState) return;
    var input = $('logSearch');
    var q = (input ? input.value : '').trim().toLowerCase();
    var rows = (lastState.unifiedLog || []).filter(function (item) {
      if (activeFilter === 'policy' && item.kind !== 'policy') return false;
      if (activeFilter === 'tool' && item.kind === 'policy') return false;
      if (activeFilter === 'blocked' && item.ok) return false;
      if (q) {
        var hay = [item.tool, item.target, item.level, item.status, item.detail, item.source].join(' ').toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
    var tbody = $('logBody');
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="8"><div class="empty-state">' + esc(t('logEmpty')) + '</div></td></tr>';
      return;
    }
    var html = '';
    rows.slice(0, 100).forEach(function (r, idx) {
      var key = logRowKey(r, idx);
      var expanded = expandedLogKey === key;
      var targetTxt = r.target ? ' <span class="muted-text">' + esc(r.target) + '</span>' : '';
      html += '<tr class="clickable" tabindex="0" data-log-key="' + esc(key) + '" aria-expanded="' + (expanded ? 'true' : 'false') + '">' +
        '<td class="time-cell mono">' + esc(fmtTime(r.tsMs)) + '</td>' +
        '<td>' + esc(kindLabel(r.kind)) + '</td>' +
        '<td><strong>' + esc(r.tool || '-') + '</strong>' + targetTxt + '</td>' +
        '<td>' + levelBadge(r.level) + '</td>' +
        '<td>' + statusBadge(!!r.ok, r.status) + '</td>' +
        '<td class="num mono">' + (r.elapsedMs ? esc(Number(r.elapsedMs).toFixed(1)) + ' ms' : '-') + '</td>' +
        '<td class="num mono">' + (r.totalTokens ? esc(fmtNum(r.totalTokens)) : '-') + '</td>' +
        '<td class="num mono">' + (r.savedTokensEst ? '+' + esc(fmtNum(r.savedTokensEst)) : '-') + '</td>' +
        '</tr>';
      if (expanded) html += '<tr class="detail-row"><td colspan="8">' + renderLogDetail(r) + '</td></tr>';
    });
    tbody.innerHTML = html;
    var trs = tbody.querySelectorAll('tr[data-log-key]');
    for (var i = 0; i < trs.length; i++) {
      (function (tr) {
        var activate = function () {
          var k = tr.getAttribute('data-log-key') || '';
          expandedLogKey = (expandedLogKey === k) ? null : k;
          renderActivityTable();
        };
        tr.addEventListener('click', activate);
        tr.addEventListener('keydown', function (ev) {
          if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); activate(); }
        });
      })(trs[i]);
    }
  }

  function isSystemLocked() {
    if (lastSystemState && typeof lastSystemState.systemLocked === 'boolean') return lastSystemState.systemLocked;
    if (lastState && lastState.appConsentSummary && typeof lastState.appConsentSummary.systemLocked === 'boolean') return lastState.appConsentSummary.systemLocked;
    return false;
  }

  function buildClientsPopoverHtml(clients) {
    var list = Array.isArray(clients) ? clients : [];
    var rows = list.length
      ? list.map(function (item) {
          var c = item || {};
          var label = String(c.displayName || c.clientInfoName || c.client || '').trim() || ('PID ' + String(c.pid || '?'));
          var metaParts = [];
          if (c.pid) metaParts.push('PID ' + c.pid);
          if (c.transport) metaParts.push(String(c.transport));
          return '<div class="status-pop-row"><span class="status-pop-name"><span class="status-dot ok"></span>' + esc(label) + '</span><span class="status-pop-meta">' + esc(metaParts.join(' · ')) + '</span></div>';
        }).join('')
      : '<div class="status-pop-empty">' + esc(t('statusClientsNone')) + '</div>';
    return '<div class="status-popover" role="tooltip"><div class="status-pop-title">' + esc(t('statusClients')) + '</div>' + rows + '</div>';
  }

  function buildAppPolicyTile(s) {
    var summary = (s && s.appConsentSummary) ? s.appConsentSummary : {};
    var defAccess = String(summary.defaultAppAccess || 'allow').toLowerCase();
    var policyLabel = defAccess === 'deny' ? t('statusPolicyDeny') : (defAccess === 'prompt' ? t('statusPolicyAsk') : t('statusPolicyAllow'));
    var pending = Number(summary.pendingCount || 0);
    var grants = Number(summary.activeGrantsCount || 0);
    var dot = summary.consentTampered ? 'danger' : (pending > 0 ? 'warn' : (defAccess === 'allow' ? 'ok' : 'warn'));
    var val = pending > 0 ? (policyLabel + ' · ' + t('statusPolicyPending', { n: pending })) : policyLabel;
    var pop = '<div class="status-popover" role="tooltip"><div class="status-pop-title">' + esc(t('statusAppPolicy')) + '</div>'
      + '<div class="status-pop-row"><span class="status-pop-name">' + esc(policyLabel) + '</span><span class="status-pop-meta">' + esc(t('statusPolicyGrants', { n: grants })) + '</span></div>'
      + '<div class="status-pop-row"><span class="status-pop-empty">' + esc(t('statusPolicyPending', { n: pending })) + '</span></div>'
      + '</div>';
    return { label: t('statusAppPolicy'), value: val, dot: dot, popover: pop };
  }

  function renderStatusStrip() {
    var box = $('statusStrip');
    if (!box) return;
    if (!lastState) {
      box.innerHTML = '<div class="status-tile"><span class="skeleton skeleton-block" style="height:16px;"></span></div>'.repeat(5);
      return;
    }
    var s = lastState;
    var pip = lastSystemState && lastSystemState.pip ? lastSystemState.pip : null;
    var pipTxt = pip ? (pip.active ? (t('statusOn') + (pip.mode ? ' · ' + pip.mode : '')) : t('statusOff')) : t('statusChecking');
    var pipDot = pip ? (pip.active ? 'ok' : 'off') : 'off';
    var engineVal = s.daemonRunning ? (t('statusEngineRunning') + (s.daemonPid ? ' · PID ' + s.daemonPid : '')) : t('statusWaiting');
    var activeCount = Number(s.activeClients || (Array.isArray(s.clients) ? s.clients.length : 0));
    var tiles = [
      { label: t('statusEngine'), value: engineVal, dot: s.daemonRunning ? 'ok' : 'off' },
      { label: t('statusGuard'), value: s.guardPid ? ('PID ' + s.guardPid) : t('statusReady'), dot: s.guardPid ? 'ok' : 'off' },
      { label: t('statusClients'), value: String(activeCount), dot: activeCount > 0 ? 'ok' : 'off', popover: buildClientsPopoverHtml(s.clients) },
      buildAppPolicyTile(s),
      { label: t('statusPip'), value: pipTxt, dot: pipDot }
    ];
    box.innerHTML = tiles.map(function (tile) {
      var cls = tile.popover ? 'status-tile has-popover' : 'status-tile';
      var tab = tile.popover ? ' tabindex="0"' : '';
      return '<div class="' + cls + '"' + tab + '><span class="status-dot ' + tile.dot + '"></span><div class="status-body"><div class="status-label">' + esc(tile.label) + '</div><div class="status-value">' + esc(tile.value) + '</div></div>' + (tile.popover || '') + '</div>';
    }).join('');
  }

  function renderState(s) {
    lastState = s;
    if (!langInitDone && s.uiSettings && s.uiSettings.language) {
      langInitDone = true;
      var stored = getStoredLang();
      var srvLang = normalizeLangClient(s.uiSettings.language);
      if (!stored && srvLang !== currentLang) {
        setTimeout(function () { applyLanguage(srvLang); }, 0);
      }
    }
    var prof = s.policyProfile || { mode: 'strict' };
    var mode = prof.mode || 'strict';
    var killed = !!s.killSwitchActive;
    var paused = killed || !!s.pausedForHuman;

    var modeButtons = document.querySelectorAll('.seg-mode button[data-mode]');
    for (var i = 0; i < modeButtons.length; i++) {
      var active = !paused && modeButtons[i].dataset.mode === mode;
      modeButtons[i].classList.toggle('active', active);
      modeButtons[i].setAttribute('aria-pressed', active ? 'true' : 'false');
    }

    var cd = $('countdownPill');
    if (mode === 'unrestricted' && prof.remainingSeconds != null) {
      cd.textContent = t('countdownPrefix', { time: fmtCountdown(prof.remainingSeconds) });
      cd.classList.add('show');
    } else {
      cd.textContent = '';
      cd.classList.remove('show');
    }

    var killBtn = $('btnKill');
    if (paused) {
      killBtn.className = 'btn btn-ok';
      killBtn.innerHTML = ICON_PLAY + '<span id="killLabel" class="kill-label">' + esc(t('resumeOperation')) + '</span>';
      killBtn.setAttribute('aria-label', t('resumeOperation'));
    } else {
      killBtn.className = 'btn btn-danger';
      killBtn.innerHTML = ICON_PAUSE + '<span id="killLabel" class="kill-label">' + esc(t('emergencyPause')) + '</span>';
      killBtn.setAttribute('aria-label', t('emergencyPause'));
    }

    var banner = $('modeBanner');
    var bannerText = $('modeBannerText');
    if (killed) {
      banner.className = 'banner show warn-killed';
      bannerText.textContent = t('bannerKilled');
    } else if (mode === 'unrestricted') {
      banner.className = 'banner show warn-unrestricted';
      bannerText.textContent = t('bannerUnrestricted');
    } else if (mode === 'turbo') {
      banner.className = 'banner show warn-turbo';
      bannerText.textContent = t('bannerTurbo');
    } else {
      banner.className = 'banner';
      bannerText.textContent = '';
    }

    var footEngineDot = $('footEngineDot'), footEngineVal = $('footEngineVal');
    footEngineDot.className = 'foot-dot ' + (s.daemonRunning ? 'ok' : 'off');
    footEngineVal.textContent = s.daemonRunning ? t('footEngineRunning') : t('footEngineIdle');
    var footGuardDot = $('footGuardDot'), footGuardVal = $('footGuardVal');
    footGuardDot.className = 'foot-dot ' + (s.guardPid ? 'ok' : 'off');
    footGuardVal.textContent = s.guardPid ? ('PID ' + s.guardPid) : t('footGuardReady');
    $('footVersion').textContent = 'v' + String(s.version || '');

    renderStatusStrip();

    var m = s.metrics || {};
    var kpiCalls = $('kpiCalls'), kpiUsed = $('kpiUsed'), kpiSaved = $('kpiSaved'), kpiLatency = $('kpiLatency');
    kpiCalls.classList.remove('skeleton');
    kpiUsed.classList.remove('skeleton');
    kpiSaved.classList.remove('skeleton');
    kpiLatency.classList.remove('skeleton');
    kpiCalls.textContent = fmtNum(m.totalCalls);
    kpiUsed.textContent = fmtNum(m.totalTokens);
    $('kpiInOut').textContent = t('kpiInOut', { inTok: fmtNum(m.totalInputTokens), outTok: fmtNum(m.totalOutputTokens) });
    kpiSaved.textContent = fmtNum(m.totalSavedTokensEst);
    $('kpiSavedPct').textContent = t('kpiSavedSub', { pct: (Number(m.savingsPct) || 0).toFixed(1) });
    var sumCalls = 0, sumMs = 0;
    var byTool = m.byTool || {};
    Object.keys(byTool).forEach(function (bk) {
      var bt = byTool[bk] || {};
      var calls = Number(bt.calls) || 0;
      sumCalls += calls;
      sumMs += calls * (Number(bt.avgElapsedMs) || 0);
    });
    var avgMs = sumCalls > 0 ? (sumMs / sumCalls) : 0;
    kpiLatency.textContent = avgMs.toFixed(1) + ' ms';
    $('kpiImg').textContent = t('kpiImgSub', { n: fmtNum(m.totalImageTokens) });

    renderTimeline(m.recentEvents || []);
    renderToolBars(byTool);
    renderRecent();
    renderActivityTable();

    var ss = s.skillSummary || {};
    $('navRecDot').classList.toggle('show', !!ss.recordingActive);
    var skillBadge = $('navSkillsBadge');
    var skillCount = Number(ss.skillCount || 0);
    skillBadge.textContent = String(skillCount);
    skillBadge.classList.add('show');

    var ac = s.appConsentSummary || {};
    var pendingApps = Number(ac.pendingCount || 0);
    var appsBadge = $('navAppsBadge');
    appsBadge.textContent = String(pendingApps);
    appsBadge.classList.toggle('show', pendingApps > 0);

    renderInputGapSettings();
    renderUpdates();
  }

  function verifyBadge(ident) {
    var id = (ident && typeof ident === 'object') ? ident : {};
    if (id.signed === true) {
      var src = String(id.signatureSource || 'embedded').toLowerCase();
      var lbl = src === 'catalog' ? 'Signed · Catalog' : 'Signed · Embedded';
      return '<span class="badge badge-ok">' + esc(lbl) + '</span>';
    }
    return '<span class="badge badge-neutral">' + esc(t('publisherUnsigned')) + '</span>';
  }

  function applyAppsPolicyLock(systemLocked) {
    var ids = ['appDefaultAccess', 'chkAllowPersistent', 'chkAllowUnsigned', 'chkRequireInteractive', 'btnSaveAppPolicy'];
    ids.forEach(function (id) {
      var el = $(id);
      if (el) el.disabled = !!systemLocked;
    });
    var ln = $('appsLockedNotice');
    if (ln) ln.style.display = systemLocked ? 'flex' : 'none';
    var addBtn = $('btnAddRule');
    if (addBtn) addBtn.disabled = !!systemLocked;
    var saveRuleBtn = $('btnSaveRule');
    if (saveRuleBtn) saveRuleBtn.disabled = !!systemLocked;
  }

  function renderApps(st) {
    lastAppsState = st || {};
    var rules = (st && st.appRules && typeof st.appRules === 'object') ? st.appRules : {};
    var allowPersistent = rules.allowPersistentApproval !== false;
    var allowUnsigned = rules.allowUnsignedPersistent === true;
    var requireInteractive = rules.requireInteractiveConsent === true;
    var defAccess = String(rules.defaultAppAccess || 'allow');
    var systemLocked = !!(st && st.systemLocked);
    var statusTxt = String((st && st.status) || 'UNKNOWN');

    var tamper = $('appsTamperBanner');
    if (st && st.consentTampered === true) {
      tamper.textContent = t('tamperBanner', { status: statusTxt });
      tamper.style.display = 'flex';
    } else {
      tamper.textContent = '';
      tamper.style.display = 'none';
    }

    if (!appPolicyDirty) {
      $('appDefaultAccess').value = defAccess;
      $('chkAllowPersistent').checked = allowPersistent;
      $('chkAllowUnsigned').checked = allowUnsigned;
      $('chkRequireInteractive').checked = requireInteractive;
    }
    applyAppsPolicyLock(systemLocked);

    var pending = (st && Array.isArray(st.pending)) ? st.pending : [];
    $('appsPendingCount').textContent = t('pendingCount', { count: pending.length });
    var pendingBox = $('appsPendingBox');
    if (!pending.length) {
      pendingBox.innerHTML = '<div class="empty-state">' + esc(t('pendingEmpty')) + '</div>';
    } else {
      pendingBox.innerHTML = pending.map(function (p, idx) {
        var item = (p && typeof p === 'object') ? p : {};
        var ident = (item.identity && typeof item.identity === 'object') ? item.identity : {};
        var displayName = String(ident.displayName || ident.processName || t('appFallback'));
        var signed = ident.signed === true;
        var publisher = String(ident.publisher || t('publisherUnsigned'));
        var exePath = String(ident.exePath || ident.normalizedExePath || '-');
        var aumid = String(ident.aumid || '').trim();
        var shaShort = String(ident.sha256 || '').slice(0, 16) || '-';
        var action = String(item.action || '-');
        var requestedAt = String(item.requestedAtUtc || '-');
        var persistentDisabled = !allowPersistent || (!signed && !aumid && !allowUnsigned);
        var persistTip = t('persistTipDefault');
        if (!allowPersistent) {
          persistTip = t('persistTipOff');
        } else if (!signed && !aumid && !allowUnsigned) {
          persistTip = t('persistTipUnsigned');
        }
        return '<div class="cand-card">' +
          '<div class="cand-row">' +
            '<div class="cand-info">' +
              '<div class="cand-title"><strong>' + esc(displayName) + '</strong> ' + verifyBadge(ident) +
              '<span class="muted-text">' + esc(publisher) + '</span></div>' +
            '</div>' +
            '<div class="cand-actions">' +
              '<button type="button" class="btn btn-sm" data-pending-idx="' + idx + '" data-decision="deny" data-scope="session">' + esc(t('btnDeny')) + '</button>' +
              '<button type="button" class="btn btn-sm btn-primary" data-pending-idx="' + idx + '" data-decision="allow" data-scope="session">' + esc(t('btnAllowSession')) + '</button>' +
              '<button type="button" class="btn btn-sm btn-ok" data-pending-idx="' + idx + '" data-decision="allow" data-scope="persistent" ' + (persistentDisabled ? 'disabled ' : '') + 'title="' + esc(persistTip) + '">' + esc(t('btnRemember')) + '</button>' +
            '</div>' +
          '</div>' +
          '<div class="muted-text mt-12" style="line-height:1.7;">' +
            '<div>' + esc(t('labelPublisher')) + ': <strong>' + esc(publisher) + '</strong> · SHA-256: <span class="mono">' + esc(shaShort) + '</span></div>' +
            '<div>' + esc(t('labelPath')) + ': <span class="mono break">' + esc(exePath) + '</span></div>' +
            '<div>' + esc(t('labelAumid')) + ': <span class="mono break">' + esc(aumid || '-') + '</span></div>' +
            '<div>' + esc(t('labelAction')) + ': ' + esc(action) + ' · ' + esc(t('labelRequestedAt')) + ': <span class="mono">' + esc(requestedAt) + '</span></div>' +
          '</div>' +
        '</div>';
      }).join('');
      var pbtns = pendingBox.querySelectorAll('button[data-pending-idx]');
      for (var i = 0; i < pbtns.length; i++) {
        (function (btn) {
          btn.addEventListener('click', function () {
            submitAppConsent(Number(btn.dataset.pendingIdx), String(btn.dataset.decision || ''), String(btn.dataset.scope || ''));
          });
        })(pbtns[i]);
      }
    }

    var grants = (st && Array.isArray(st.grants)) ? st.grants : [];
    $('appsGrantCount').textContent = t('grantCount', { count: grants.length });
    var grantsBody = $('appsGrantsBody');
    if (!grants.length) {
      grantsBody.innerHTML = '<tr><td colspan="6"><div class="empty-state">' + esc(t('grantsEmpty')) + '</div></td></tr>';
    } else {
      grantsBody.innerHTML = grants.map(function (g, idx) {
        var grant = (g && typeof g === 'object') ? g : {};
        var ident = (grant.identity && typeof grant.identity === 'object') ? grant.identity : {};
        var displayName = String(ident.displayName || ident.processName || t('appFallback'));
        var publisher = String(ident.publisher || t('publisherUnsigned'));
        var exePath = String(ident.exePath || ident.normalizedExePath || '-');
        var scope = String(grant.scope || '');
        var decision = String(grant.decision || '');
        var grantedBy = String(grant.grantedBy || '-');
        var createdAt = String(grant.createdAtUtc || '-');
        var scopeCls = scope === 'persistent' ? 'badge-warn' : 'badge-neutral';
        var decCls = decision === 'deny' ? 'badge-danger' : 'badge-ok';
        return '<tr>' +
          '<td><strong>' + esc(displayName) + '</strong><div class="muted-text">' + esc(publisher) + '</div><div class="muted-text mono break">' + esc(exePath) + '</div></td>' +
          '<td><span class="badge ' + scopeCls + '">' + esc(scope) + '</span></td>' +
          '<td><span class="badge ' + decCls + '">' + esc(decision) + '</span></td>' +
          '<td>' + esc(grantedBy) + '</td>' +
          '<td class="time-cell mono">' + esc(createdAt) + '</td>' +
          '<td><button type="button" class="btn btn-sm" data-grant-idx="' + idx + '">' + esc(t('btnRevoke')) + '</button></td>' +
        '</tr>';
      }).join('');
      var gbtns = grantsBody.querySelectorAll('button[data-grant-idx]');
      for (var j = 0; j < gbtns.length; j++) {
        (function (btn) {
          btn.addEventListener('click', function () { revokeGrant(Number(btn.dataset.grantIdx)); });
        })(gbtns[j]);
      }
    }

    var ruleList = (Array.isArray(rules.rules)) ? rules.rules : [];
    $('appsRulesCount').textContent = t('rulesCount', { count: ruleList.length });
    var rulesBox = $('appsRulesBox');
    if (!ruleList.length) {
      rulesBox.innerHTML = '<div class="empty-state">' + esc(t('rulesEmpty')) + '</div>';
    } else {
      var rowsHtml = ruleList.map(function (rule, idx) {
        var r = (rule && typeof rule === 'object') ? rule : {};
        var match = (r.match && typeof r.match === 'object') ? r.match : {};
        var parts = [];
        if (match.exe) parts.push('exe: ' + match.exe);
        if (match.publisher) parts.push('publisher: ' + match.publisher);
        if (match.product) parts.push('product: ' + match.product);
        if (match.aumid) parts.push('aumid: ' + match.aumid);
        if (match.sha256) parts.push('sha256: ' + String(match.sha256).slice(0, 16));
        var matchTxt = parts.length ? parts.join(' · ') : '-';
        var access = String(r.access || 'prompt');
        var accessCls = access === 'allow' ? 'badge-ok' : (access === 'deny' ? 'badge-danger' : 'badge-warn');
        var accessLbl = access === 'allow' ? t('accessAllow') : (access === 'deny' ? t('accessDeny') : t('accessPrompt'));
        var launchCls = 'badge-neutral', launchLbl = t('launchDefault');
        if (r.launch === true) { launchCls = 'badge-ok'; launchLbl = t('accessAllow'); }
        else if (r.launch === false) { launchCls = 'badge-danger'; launchLbl = t('launchBlock'); }
        return '<tr>' +
          '<td class="mono">' + esc(r.id || '-') + '</td>' +
          '<td class="mono break">' + esc(matchTxt) + '</td>' +
          '<td><span class="badge ' + accessCls + '">' + esc(accessLbl) + '</span></td>' +
          '<td><span class="badge ' + launchCls + '">' + esc(launchLbl) + '</span></td>' +
          '<td><button type="button" class="btn btn-sm btn-danger-ghost" data-rule-idx="' + idx + '" ' + (systemLocked ? 'disabled' : '') + '>' + esc(t('btnDelete')) + '</button></td>' +
        '</tr>';
      }).join('');
      rulesBox.innerHTML = '<div class="table-wrap"><table><thead><tr><th>' + esc(t('colRuleId')) + '</th><th>' + esc(t('colMatch')) + '</th><th>' + esc(t('colAccess')) + '</th><th>' + esc(t('colLaunch')) + '</th><th>' + esc(t('colAction')) + '</th></tr></thead><tbody>' + rowsHtml + '</tbody></table></div>';
      var rbtns = rulesBox.querySelectorAll('button[data-rule-idx]');
      for (var q = 0; q < rbtns.length; q++) {
        (function (btn) {
          btn.addEventListener('click', function () { deleteRule(Number(btn.dataset.ruleIdx)); });
        })(rbtns[q]);
      }
    }
  }

  async function submitAppConsent(idx, decision, scope) {
    var st = lastAppsState || {};
    var pending = (st && Array.isArray(st.pending)) ? st.pending : [];
    var p = pending[idx];
    if (!p || typeof p !== 'object') return;
    var ident = (p.identity && typeof p.identity === 'object') ? p.identity : {};
    var payload = {
      requestId: String(p.requestId || ''),
      hwnd: String(p.hwnd || ''),
      pid: Number(p.pid || 0),
      exePath: String(ident.exePath || ident.normalizedExePath || ''),
      decision: String(decision || ''),
      scope: String(scope || '')
    };
    var d = await apiPost('/api/apps/consent', payload);
    if (d && d.ok) {
      var lbl = decision === 'deny' ? t('toastConsentDenied') : (scope === 'persistent' ? t('toastConsentRemembered') : t('toastConsentSession'));
      showToast(lbl);
    }
    await fetchApps();
  }

  async function revokeGrant(idx) {
    var st = lastAppsState || {};
    var grants = (st && Array.isArray(st.grants)) ? st.grants : [];
    var g = grants[idx];
    if (!g || typeof g !== 'object') return;
    var ident = (g.identity && typeof g.identity === 'object') ? g.identity : {};
    var payload = {
      grantId: String(g.grantId || ''),
      exe: String(ident.exePath || ident.normalizedExePath || ''),
      aumid: String(ident.aumid || ''),
      publisher: String(ident.publisher || ''),
      allSession: false,
      clearPending: false
    };
    var d = await apiPost('/api/apps/revoke', payload);
    if (d && d.ok) showToast(t('toastRevokeOne', { count: String(Number(d.removedCount || 0)) }));
    await fetchApps();
  }

  async function revokeAllSession() {
    if (!window.confirm(t('confirmRevokeAll'))) return;
    var d = await apiPost('/api/apps/revoke', { allSession: true, clearPending: false });
    if (d && d.ok) showToast(t('toastRevokeAll', { count: String(Number(d.removedCount || 0)) }));
    await fetchApps();
  }

  async function saveAppPolicy() {
    if (isSystemLocked()) return;
    var payload = {
      defaultAppAccess: $('appDefaultAccess').value,
      allowPersistentApproval: $('chkAllowPersistent').checked,
      allowUnsignedPersistent: $('chkAllowUnsigned').checked,
      requireInteractiveConsent: $('chkRequireInteractive').checked
    };
    var d = await apiPost('/api/policy/app-rules', payload);
    if (d && d.ok) {
      appPolicyDirty = false;
      showToast(t('toastPolicySaved'));
    }
    await fetchApps();
  }

  function openRuleModal() {
    if (isSystemLocked()) return;
    ['ruleId', 'ruleExe', 'rulePublisher', 'ruleProduct', 'ruleAumid', 'ruleSha256'].forEach(function (id) { $(id).value = ''; });
    $('ruleAccess').value = 'prompt';
    $('ruleLaunch').value = 'default';
    var saveBtn = $('btnSaveRule');
    if (saveBtn) saveBtn.disabled = isSystemLocked();
    openModal('ruleModal');
  }
  async function saveNewRule() {
    if (isSystemLocked()) return;
    var exe = $('ruleExe').value.trim();
    var publisher = $('rulePublisher').value.trim();
    var product = $('ruleProduct').value.trim();
    var aumid = $('ruleAumid').value.trim();
    var sha256 = $('ruleSha256').value.trim().toLowerCase();
    if (!exe && !publisher && !product && !aumid && !sha256) {
      showToast(t('toastRuleNeedMatch'), true);
      return;
    }
    var rules = (lastAppsState && lastAppsState.appRules && Array.isArray(lastAppsState.appRules.rules)) ? lastAppsState.appRules.rules : [];
    var nextRules = rules.map(function (rule) {
      var r = (rule && typeof rule === 'object') ? rule : {};
      var mt = (r.match && typeof r.match === 'object') ? r.match : {};
      return {
        id: r.id || null,
        match: {
          aumid: mt.aumid || null,
          exe: mt.exe || null,
          publisher: mt.publisher || null,
          product: mt.product || null,
          sha256: mt.sha256 ? String(mt.sha256).toLowerCase() : null
        },
        access: String(r.access || 'prompt'),
        launch: (typeof r.launch === 'boolean') ? r.launch : null
      };
    });
    var launchSel = $('ruleLaunch').value;
    var launch = launchSel === 'allow' ? true : (launchSel === 'block' ? false : null);
    nextRules.push({
      id: $('ruleId').value.trim() || null,
      match: {
        aumid: aumid || null,
        exe: exe || null,
        publisher: publisher || null,
        product: product || null,
        sha256: sha256 || null
      },
      access: $('ruleAccess').value,
      launch: launch
    });
    var d = await apiPost('/api/policy/app-rules', { rules: nextRules });
    if (d && d.ok) {
      appPolicyDirty = false;
      closeModal('ruleModal');
      showToast(t('toastRuleAdded'));
    }
    await fetchApps();
  }
  async function deleteRule(idx) {
    if (isSystemLocked()) return;
    var rules = (lastAppsState && lastAppsState.appRules && Array.isArray(lastAppsState.appRules.rules)) ? lastAppsState.appRules.rules : [];
    if (!rules[idx]) return;
    if (!window.confirm(t('confirmDeleteRule'))) return;
    var nextRules = [];
    for (var i = 0; i < rules.length; i++) {
      if (i === idx) continue;
      var r = rules[i] || {};
      var mt = (r.match && typeof r.match === 'object') ? r.match : {};
      nextRules.push({
        id: r.id || null,
        match: {
          aumid: mt.aumid || null,
          exe: mt.exe || null,
          publisher: mt.publisher || null,
          product: mt.product || null,
          sha256: mt.sha256 ? String(mt.sha256).toLowerCase() : null
        },
        access: String(r.access || 'prompt'),
        launch: (typeof r.launch === 'boolean') ? r.launch : null
      });
    }
    var d = await apiPost('/api/policy/app-rules', { rules: nextRules });
    if (d && d.ok) {
      appPolicyDirty = false;
      showToast(t('toastRuleDeleted'));
    }
    await fetchApps();
  }

  function renderSkillStudio(st) {
    lastSkillState = st || {};
    var s = lastSkillState;
    var recOn = !!s.recordingActive;
    var act = s.activeTrace;
    var btn = $('btnRecToggle');
    var txt = $('recStatusTxt');
    var actBox = $('activeTraceBox');
    if (recOn) {
      btn.className = 'btn btn-danger';
      btn.textContent = t('recStop');
      var actLabel = act ? String(act.label || act.traceId || '') : '';
      var stepCount = act ? Number(act.stepCount || 0) : 0;
      txt.textContent = t('recActive', { label: actLabel, count: stepCount });
      txt.style.color = 'var(--danger-fg)';
    } else {
      btn.className = 'btn btn-primary';
      btn.textContent = t('recStart');
      txt.textContent = t('recIdle');
      txt.style.color = '';
    }
    if (act && Array.isArray(act.stepsPreview) && act.stepsPreview.length) {
      actBox.innerHTML = '<div class="step-chips">' + act.stepsPreview.map(function (p) { return '<span class="step-chip">' + esc(p) + '</span>'; }).join('') + '</div>';
    } else {
      actBox.innerHTML = '';
    }

    var cands = Array.isArray(s.candidates) ? s.candidates : [];
    $('candCountLbl').textContent = t('candidatesCount', { count: cands.length });
    var cBox = $('candidatesBox');
    if (!cands.length) {
      cBox.innerHTML = '<div class="empty-state">' + esc(t('candidatesEmpty')) + '</div>';
    } else {
      cBox.innerHTML = cands.map(function (c, idx) {
        var win = c.targetWindow || {};
        var winLbl = [win.processName, win.title].filter(Boolean).join(' · ') || 'desktop';
        var chips = (c.stepsPreview || []).map(function (p) { return '<span class="step-chip">' + esc(p) + '</span>'; }).join('');
        var sig = String(c.signature || '');
        var val = Object.prototype.hasOwnProperty.call(candInputVals, sig) ? candInputVals[sig] : String(c.suggestedSkillId || '');
        return '<div class="cand-card">' +
          '<div class="cand-row">' +
            '<div class="cand-info">' +
              '<div class="cand-title"><strong>' + esc(winLbl) + '</strong>' +
                '<span class="badge badge-ok">' + esc(t('candidateBadge', { traces: Number(c.traceCount) || 0, steps: Number(c.stepCount) || 0 })) + '</span></div>' +
              '<div class="step-chips">' + chips + '</div>' +
            '</div>' +
            '<div class="cand-actions">' +
              '<input type="text" class="input" data-candidate-sig="' + esc(sig) + '" value="' + esc(val) + '" aria-label="' + esc(t('skillIdAria')) + '" />' +
              '<button type="button" class="btn btn-sm btn-primary" data-candidate-idx="' + idx + '">' + esc(t('compileBtn')) + '</button>' +
            '</div>' +
          '</div>' +
        '</div>';
      }).join('');
      var inputs = cBox.querySelectorAll('input[data-candidate-sig]');
      for (var i = 0; i < inputs.length; i++) {
        (function (inp) {
          inp.addEventListener('input', function () { candInputVals[inp.dataset.candidateSig] = inp.value; });
        })(inputs[i]);
      }
      var cbtns = cBox.querySelectorAll('button[data-candidate-idx]');
      for (var j = 0; j < cbtns.length; j++) {
        (function (b) {
          b.addEventListener('click', function () { compileCandidate(Number(b.dataset.candidateIdx)); });
        })(cbtns[j]);
      }
    }

    var skills = Array.isArray(s.skills) ? s.skills : [];
    $('skillCountLbl').textContent = t('skillsCount', { count: skills.length });
    var tbody = $('skillsBody');
    if (!skills.length) {
      tbody.innerHTML = '<tr><td colspan="7"><div class="empty-state">' + esc(t('skillsEmpty')) + '</div></td></tr>';
    } else {
      tbody.innerHTML = skills.map(function (sk) {
        var slots = (sk.slots || []).map(function (x) { return '$' + x; }).join(', ') || '-';
        var hmacBadge = sk.hmacValid ? '<span class="badge badge-ok">' + esc(t('hmacValid')) + '</span>' : '<span class="badge badge-danger">' + esc(t('hmacInvalid')) + '</span>';
        var lvlBadge = sk.requiresApproval ? ' <span class="badge badge-warn">L2</span>' : ' <span class="badge badge-neutral">L1</span>';
        var stObj = sk.stats || {};
        var runs = Number(stObj.runs || 0);
        var avgTxt = stObj.avgStepMs ? ' · ' + Number(stObj.avgStepMs).toFixed(0) + ' ms' : '';
        var sid = String(sk.skillId || '');
        return '<tr>' +
          '<td class="mono"><strong>' + esc(sid) + '</strong></td>' +
          '<td class="muted-text">' + esc(sk.description || sk.error || '') + '</td>' +
          '<td class="mono">' + esc(slots) + '</td>' +
          '<td class="num mono">' + esc(Number(sk.steps) || 0) + '</td>' +
          '<td>' + hmacBadge + lvlBadge + '</td>' +
          '<td class="num mono">' + esc(runs) + esc(avgTxt) + '</td>' +
          '<td><div class="toolbar">' +
            '<button type="button" class="btn btn-sm" data-export-skill="' + esc(sid) + '" ' + (sk.hmacValid ? '' : 'disabled') + '>' + esc(t('exportFile')) + '</button>' +
            '<button type="button" class="btn btn-sm btn-danger-ghost" data-delete-skill="' + esc(sid) + '">' + esc(t('btnDelete')) + '</button>' +
          '</div></td>' +
        '</tr>';
      }).join('');
      var ebtns = tbody.querySelectorAll('button[data-export-skill]');
      for (var k = 0; k < ebtns.length; k++) {
        (function (b) {
          b.addEventListener('click', function () { exportSkill(String(b.dataset.exportSkill || '')); });
        })(ebtns[k]);
      }
      var dbtns = tbody.querySelectorAll('button[data-delete-skill]');
      for (var q = 0; q < dbtns.length; q++) {
        (function (b) {
          b.addEventListener('click', function () { deleteSkill(String(b.dataset.deleteSkill || '')); });
        })(dbtns[q]);
      }
    }
  }

  async function toggleRecording() {
    var recOn = !!(lastSkillState && lastSkillState.recordingActive);
    if (recOn) {
      var d = await apiPost('/api/skills/trace/stop', {});
      if (d && d.ok) showToast(t('toastTraceSaved', { count: String(Number(d.stepCount || 0)) }));
    } else {
      var label = ($('recLabelInput').value || '').trim();
      var d2 = await apiPost('/api/skills/trace/start', { label: label });
      if (d2 && d2.ok) showToast(t('toastRecordingStarted'));
    }
    await fetchSkills();
  }
  async function compileCandidate(idx) {
    var c = (lastSkillState && Array.isArray(lastSkillState.candidates)) ? lastSkillState.candidates[idx] : null;
    if (!c) return;
    var sig = String(c.signature || '');
    var skillId = '';
    var inputs = document.querySelectorAll('#candidatesBox input[data-candidate-sig]');
    for (var i = 0; i < inputs.length; i++) {
      if (inputs[i].dataset.candidateSig === sig) { skillId = inputs[i].value.trim(); break; }
    }
    if (!skillId) skillId = String(c.suggestedSkillId || '');
    var d = await apiPost('/api/skills/compile', { skillId: skillId, traceIds: c.traceIds });
    if (d && d.ok) {
      candInputVals = {};
      showToast(t('toastCompiled', { id: String((d.skill && d.skill.skillId) || skillId) }));
    }
    await fetchSkills();
  }
  async function mineSkills() {
    var d = await apiPost('/api/skills/mine', { minRuns: 2 });
    if (d && d.ok) showToast(t('toastMined', { count: String((d.compiled || []).length) }));
    await fetchSkills();
  }
  function exportSkill(skillId) {
    window.location.href = '/api/skills/export?id=' + encodeURIComponent(skillId);
  }
  async function deleteSkill(skillId) {
    if (!window.confirm(t('confirmDeleteSkill', { id: skillId }))) return;
    var d = await apiPost('/api/skills/delete', { skillId: skillId });
    if (d && d.ok) showToast(t('toastSkillDeleted', { id: skillId }));
    await fetchSkills();
  }

  function openImportModal() {
    pendingImport = null;
    $('packFileInp').value = '';
    $('packJsonInp').value = '';
    $('importSkillIdInp').value = '';
    $('chkOverwriteSkill').checked = false;
    $('importErrorBox').style.display = 'none';
    $('importPreviewBox').style.display = 'none';
    $('btnConfirmImport').disabled = true;
    openModal('importModal');
  }
  function loadPackFile(inp) {
    var f = inp.files && inp.files[0];
    if (!f) return;
    var reader = new FileReader();
    reader.onload = function () {
      $('packJsonInp').value = String(reader.result || '');
      previewImportPack();
    };
    reader.readAsText(f, 'utf-8');
  }
  async function previewImportPack() {
    pendingImport = null;
    var errBox = $('importErrorBox');
    var prevBox = $('importPreviewBox');
    var confirmBtn = $('btnConfirmImport');
    errBox.style.display = 'none';
    prevBox.style.display = 'none';
    confirmBtn.disabled = true;
    var packObj = null;
    try {
      packObj = JSON.parse($('packJsonInp').value || '');
    } catch (e) {
      errBox.textContent = t('importJsonInvalid', { msg: e.message });
      errBox.style.display = 'block';
      return;
    }
    var overrideId = ($('importSkillIdInp').value || '').trim() || null;
    try {
      var res = await fetch('/api/skills/import/preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CM-CSRF': window.__CM_CSRF__ },
        body: JSON.stringify({ pack: packObj, skillId: overrideId })
      });
      var data = await res.json();
      if (!res.ok || !data.ok) {
        errBox.textContent = t('importRejected', {
          status: String(data.status || res.status),
          detail: String(data.detail || data.error || t('importUnsafe'))
        });
        errBox.style.display = 'block';
        return;
      }
      pendingImport = { pack: packObj, skillId: overrideId, previewHash: data.previewHash };
      var p = data.preview || {};
      var warns = (p.warnings || []).map(function (w) { return '<div class="callout warn">' + esc(w) + '</div>'; }).join('');
      var conflictWarn = data.overwriteConflict
        ? '<div class="callout warn">' + esc(t('importConflictWarn')) + '</div>'
        : '';
      var win = p.targetWindow || {};
      var stepRows = (p.steps || []).map(function (step) {
        var cls = step.policyLevel === 'L2' ? 'badge-warn' : (step.policyLevel === 'L3' ? 'badge-danger' : 'badge-neutral');
        return '<tr><td class="mono">' + esc(step.stepIndex) + '</td><td><span class="badge ' + cls + '">' + esc(step.policyLevel) + '</span></td><td>' + esc(step.summary) + '</td><td class="muted-text">' + esc(step.postcondition || '-') + '</td></tr>';
      }).join('');
      var slotsTxt = (p.slots || []).map(function (x) { return '$' + x; }).join(', ') || t('importNoParams');
      prevBox.innerHTML = warns + conflictWarn +
        '<div class="muted-text mb-16" style="line-height:1.7;">' +
          '<strong>' + esc(p.skillId) + '</strong> · ' + esc(t('importMeta', {
            target: win.processName || win.origin || 'desktop',
            slots: slotsTxt,
            approval: p.requiresApproval ? t('importApprovalYes') : t('importApprovalNo')
          })) +
        '</div>' +
        '<div class="table-wrap"><table><thead><tr><th>' + esc(t('colStepIndex')) + '</th><th>' + esc(t('colStepLevel')) + '</th><th>' + esc(t('colStepAction')) + '</th><th>' + esc(t('colStepPostcondition')) + '</th></tr></thead><tbody>' + stepRows + '</tbody></table></div>';
      prevBox.style.display = 'block';
      confirmBtn.disabled = false;
    } catch (e) {
      errBox.textContent = t('importScanError', { msg: e.message });
      errBox.style.display = 'block';
    }
  }
  async function confirmImportPack() {
    if (!pendingImport) return;
    var overwrite = $('chkOverwriteSkill').checked;
    var d = await apiPost('/api/skills/import/confirm', {
      pack: pendingImport.pack,
      skillId: pendingImport.skillId,
      previewHash: pendingImport.previewHash,
      overwrite: overwrite,
      confirmed: true
    });
    if (d && d.ok) {
      closeModal('importModal');
      showToast(t('toastSkillImported', { id: String(d.skillId || '') }));
      await fetchSkills();
    } else {
      var errBox = $('importErrorBox');
      errBox.textContent = String((d && (d.status || d.error)) || t('errorLabel')) + ': ' + String((d && (d.detail || d.error)) || t('importFailed'));
      errBox.style.display = 'block';
    }
  }

  function renderInputGapSettings() {
    var locked = isSystemLocked();
    var notice = $('inputGapLockedNotice');
    if (notice) notice.style.display = locked ? 'flex' : 'none';
    var ids = ['igEnabled', 'igActivateQuietMs', 'igActivateMaxWaitMs', 'igInputQuietMs', 'igInputMaxWaitMs', 'btnSaveInputGap'];
    ids.forEach(function (id) {
      var el = $(id);
      if (el) el.disabled = locked;
    });
    if (!inputGapDirty && lastState && lastState.policyProfile) {
      var ig = lastState.policyProfile.inputGap || {};
      $('igEnabled').checked = !!ig.enabled;
      $('igActivateQuietMs').value = ig.activateQuietMs != null ? ig.activateQuietMs : 800;
      $('igActivateMaxWaitMs').value = ig.activateMaxWaitMs != null ? ig.activateMaxWaitMs : 3000;
      $('igInputQuietMs').value = ig.inputQuietMs != null ? ig.inputQuietMs : 400;
      $('igInputMaxWaitMs').value = ig.inputMaxWaitMs != null ? ig.inputMaxWaitMs : 1200;
    }
  }
  async function saveInputGap() {
    if (isSystemLocked()) return;
    var payload = {
      enabled: !!$('igEnabled').checked,
      activateQuietMs: Number($('igActivateQuietMs').value) || 0,
      activateMaxWaitMs: Number($('igActivateMaxWaitMs').value) || 0,
      inputQuietMs: Number($('igInputQuietMs').value) || 0,
      inputMaxWaitMs: Number($('igInputMaxWaitMs').value) || 0
    };
    var d = await apiPost('/api/policy/input-gap', payload);
    if (d && d.ok) {
      inputGapDirty = false;
      showToast(t('toastInputGapSaved'));
    }
    renderInputGapSettings();
  }

  function badgeHtml(cls, text) {
    return '<span class="badge ' + cls + '">' + esc(text) + '</span>';
  }

  function renderSystem() {
    var sys = lastSystemState;
    if (!sys) return;
    var auto = sys.autostart || {};
    var supported = auto.supported !== false;
    var chk = $('chkAutostart');
    if (chk) {
      chk.checked = !!auto.enabled && supported;
      chk.disabled = !supported;
    }
    if ($('autostartRegPath')) $('autostartRegPath').textContent = auto.registryPath || 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';
    if ($('autostartCommand')) $('autostartCommand').textContent = auto.command || auto.expectedCommand || '—';
    var noticeTxt = '';
    if (!supported) noticeTxt = t('autostartUnsupported');
    else if (auto.ok === false) noticeTxt = String(auto.detail || t('autostartReadError'));
    else if (auto.enabled) noticeTxt = t('autostartOn');
    else noticeTxt = t('autostartOff');
    if ($('autostartNotice')) $('autostartNotice').textContent = noticeTxt;

    var doc = sys.doctor || {};
    var bins = doc.binaries || {};
    var chrome = doc.chromeNativeHost || {};
    var vlm = doc.groundingVlm || {};
    var worm = sys.wormStatus || {};
    var pip = sys.pip || {};

    var wormBadge = $('wormBadge');
    if (wormBadge) {
      if (worm.ok) {
        wormBadge.className = 'badge badge-ok';
        wormBadge.textContent = t('wormValid');
        wormBadge.title = t('diagRecords', { count: Number(worm.count) || 0 });
      } else {
        wormBadge.className = 'badge badge-danger';
        wormBadge.textContent = t('wormWarning');
        wormBadge.title = String(worm.error || t('wormError'));
      }
    }

    function diagItem(label, valueHtml, subHtml) {
      return '<div class="diag-item"><div class="diag-label">' + esc(label) + '</div><div class="diag-value">' + valueHtml + '</div><div class="diag-sub">' + (subHtml || '') + '</div></div>';
    }
    var items = [];
    items.push(diagItem(t('diagEngineFile'), bins.cmEngineExists ? badgeHtml('badge-ok', t('badgeReady')) : badgeHtml('badge-danger', t('badgeMissingFile')), 'CmEngine'));
    items.push(diagItem(t('diagGuardFile'), bins.cmGuardExists ? badgeHtml('badge-ok', t('badgeReady')) : badgeHtml('badge-danger', t('badgeMissingFile')), 'CmGuard'));
    items.push(diagItem(t('diagEngine'), doc.daemonRunning ? badgeHtml('badge-ok', t('badgeRunning')) : badgeHtml('badge-neutral', t('badgeWaiting')), esc(t('diagIpcLocal'))));
    items.push(diagItem(t('diagEmergencyBrake'), doc.killSwitchActive ? badgeHtml('badge-danger', t('badgeActive')) : badgeHtml('badge-ok', t('badgeNormal')), esc(t('diagHotkeysTray'))));
    items.push(diagItem(t('diagWormChain'), worm.ok ? badgeHtml('badge-ok', t('badgeValid')) : badgeHtml('badge-danger', t('wormWarning')), esc(t('diagRecords', { count: Number(worm.count) || 0 })) + (worm.error ? ' · ' + esc(worm.error) : '')));
    items.push(diagItem(t('diagPip'), pip.active ? badgeHtml('badge-ok', t('diagPipStatusOn')) : badgeHtml('badge-neutral', t('diagPipStatusOff')), pip.active ? (esc(pip.mode || '') + ' · ' + esc(t('diagPipWindows', { count: Number(pip.allowedWindowCount) || 0 }))) : esc(t('diagPipNoSession'))));
    var chromeVal = !chrome.supported ? badgeHtml('badge-neutral', t('badgeUnsupported')) : (chrome.registered ? badgeHtml('badge-ok', t('badgeRegistered')) : badgeHtml('badge-neutral', t('badgeUnregistered')));
    items.push(diagItem(t('diagChromeHost'), chromeVal, chrome.supported ? (chrome.manifestExists ? esc(t('diagManifestReady')) : esc(t('diagManifestMissing'))) : esc(t('diagWindowsOnly'))));
    var vlmVal = vlm.configured ? badgeHtml('badge-ok', t('badgeConfigured')) : badgeHtml('badge-neutral', t('badgeNotConfigured'));
    var vlmSub = '';
    if (vlm.configured) {
      var hostTxt = vlm.endpointHost ? String(vlm.endpointHost) : '-';
      var modelTxt = vlm.model ? String(vlm.model) : '-';
      var scopeTxt = vlm.loopbackOnly ? t('diagLoopbackOnly') : (vlm.allowRemote ? t('diagRemoteAllowed') : t('diagRemoteOff'));
      vlmSub = esc(modelTxt) + ' · ' + esc(hostTxt) + ' · ' + esc(scopeTxt);
    } else {
      vlmSub = vlm.loopbackOnly ? esc(t('diagDefaultLoopback')) : esc(t('diagNotEnabled'));
    }
    items.push(diagItem(t('diagVlm'), vlmVal, vlmSub));
    items.push(diagItem(t('diagVersion'), '<span class="mono">v' + esc(sys.version || '') + '</span>', esc(t('diagCompMasterLocal'))));
    var diagBox = $('diagBox');
    if (diagBox) {
      diagBox.innerHTML =
        '<div class="diag-grid">' + items.join('') + '</div>' +
        '<div class="kv mt-12"><span class="kv-label">' + esc(t('diagStateDir')) + '</span><span class="kv-val mono break">' + esc(sys.stateDir || '-') + '</span></div>';
    }
    renderMcpClients();
    renderUpdates();
  }

  async function onAutostartToggle() {
    var chk = $('chkAutostart');
    if (!chk || chk.disabled) return;
    var desired = !!chk.checked;
    chk.disabled = true;
    var d = await apiPost('/api/settings/autostart', { enabled: desired });
    if (d && d.ok) showToast(desired ? t('toastAutostartOn') : t('toastAutostartOff'));
    await fetchSystem();
  }

  function categoryLabel(cat) {
    var c = String(cat || '').toLowerCase();
    if (c === 'cli') return t('mcpCategoryCli');
    if (c === 'ide') return t('mcpCategoryIde');
    if (c === 'agent') return t('mcpCategoryAgent');
    if (c === 'desktop') return t('mcpCategoryDesktop');
    return c || t('mcpCategoryCli');
  }

  function renderMcpClients() {
    var box = $('mcpClientsBox');
    if (!box) return;
    var sys = lastSystemState;
    var clients = (sys && sys.doctor && Array.isArray(sys.doctor.clients)) ? sys.doctor.clients : [];
    var total = clients.length;
    var btnDet = $('btnMcpFilterDetected');
    var btnAll = $('btnMcpFilterAll');
    if (btnDet) {
      btnDet.textContent = t('mcpFilterDetected');
      btnDet.classList.toggle('active', mcpClientFilter === 'detected');
      btnDet.setAttribute('aria-pressed', mcpClientFilter === 'detected' ? 'true' : 'false');
    }
    if (btnAll) {
      btnAll.textContent = t('mcpFilterAll', { count: total });
      btnAll.classList.toggle('active', mcpClientFilter === 'all');
      btnAll.setAttribute('aria-pressed', mcpClientFilter === 'all' ? 'true' : 'false');
    }
    if (!total) {
      box.innerHTML = '<div class="empty-state">' + esc(t('mcpClientsEmpty')) + '</div>';
      return;
    }
    var filtered = clients.filter(function (c) {
      if (mcpClientFilter === 'all') return true;
      return !!(c && (c.detected || c.configured));
    });
    if (!filtered.length) {
      box.innerHTML = '<div class="empty-state">' + esc(t('mcpClientsEmpty')) + '</div>';
      return;
    }
    var rows = filtered.map(function (c) {
      var name = String(c.name || '');
      var disp = String(c.displayName || name);
      var fmt = String(c.format || '');
      var cat = String(c.category || '');
      var stCls = 'badge-neutral';
      var stKey = 'mcpBadgeNotFound';
      if (c.configured) { stCls = 'badge-ok'; stKey = 'mcpBadgeConfigured'; }
      else if (c.detected) { stCls = 'badge-warn'; stKey = 'mcpBadgeDetected'; }
      var actionBtn = c.configured
        ? '<button type="button" class="btn btn-sm" data-client-remove="' + esc(name) + '">' + esc(t('btnRemove')) + '</button>'
        : '<button type="button" class="btn btn-sm btn-primary" data-client-install="' + esc(name) + '">' + esc(t('btnInstall')) + '</button>';
      var skillSub = '';
      if (c.skillSupported && c.configured) {
        var skillKeyMap = {
          synced: 'skillStatusSynced',
          outdated: 'skillStatusOutdated',
          missing: 'skillStatusMissing',
          custom_modified: 'skillStatusModified'
        };
        var skillKey = skillKeyMap[String(c.skillStatus || '')];
        if (skillKey) {
          skillSub = '<div class="muted-text" data-skill-status="' + esc(String(c.skillStatus || '')) + '">' + esc(t(skillKey)) + '</div>';
        }
      }
      return '<tr>' +
        '<td><strong>' + esc(disp) + '</strong><div class="muted-text">' + esc(categoryLabel(cat)) + ' · ' + esc(name) + '</div></td>' +
        '<td class="mono">' + esc(fmt) + '</td>' +
        '<td><span class="badge ' + stCls + '">' + esc(t(stKey)) + '</span>' + skillSub + '</td>' +
        '<td>' + actionBtn + '</td>' +
      '</tr>';
    }).join('');
    box.innerHTML = '<div class="table-wrap"><table><thead><tr><th>' + esc(t('colApplication')) + '</th><th>' + esc(t('colFormat')) + '</th><th>' + esc(t('colStatus')) + '</th><th>' + esc(t('colAction')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
    var ibtns = box.querySelectorAll('button[data-client-install]');
    for (var i = 0; i < ibtns.length; i++) {
      (function (btn) {
        btn.addEventListener('click', function () { performClientAction(String(btn.dataset.clientInstall || ''), true); });
      })(ibtns[i]);
    }
    var rbtns = box.querySelectorAll('button[data-client-remove]');
    for (var j = 0; j < rbtns.length; j++) {
      (function (btn) {
        btn.addEventListener('click', function () { performClientAction(String(btn.dataset.clientRemove || ''), false); });
      })(rbtns[j]);
    }
  }

  async function performClientAction(name, isInstall) {
    if (!name) return;
    var path = isInstall ? '/api/clients/install' : '/api/clients/uninstall';
    var d = await apiPost(path, { client: name }, { refreshState: false });
    if (d && d.ok) {
      var disp = name;
      var clients = (lastSystemState && lastSystemState.doctor && Array.isArray(lastSystemState.doctor.clients)) ? lastSystemState.doctor.clients : [];
      for (var i = 0; i < clients.length; i++) {
        if (String(clients[i].name || '') === name) { disp = String(clients[i].displayName || name); break; }
      }
      showToast(t(isInstall ? 'toastClientInstalled' : 'toastClientRemoved', { client: disp }));
    }
    await fetchSystem();
  }

  async function syncMcpSkills() {
    var btn = $('btnSyncSkills');
    if (btn) btn.disabled = true;
    var d = await apiPost('/api/clients/sync-skills', {}, { refreshState: false });
    if (d && d.ok) showToast(t('toastSkillsSynced'));
    await fetchSystem();
    if (btn) btn.disabled = false;
  }

  function normalizeCheckedMs(checkedAt) {
    if (checkedAt == null || checkedAt === '') return null;
    var n = Number(checkedAt);
    if (!isFinite(n) || n <= 0) return null;
    return n > 1e12 ? n : n * 1000;
  }

  function renderUpdates() {
    var u = (lastState && lastState.updates) || (lastSystemState && lastSystemState.updates) || {};
    var ui = (lastState && lastState.uiSettings) || (lastSystemState && lastSystemState.uiSettings) || {};
    var curRaw = String(u.currentVersion || (lastState && lastState.version) || '').replace(/^v/i, '');
    var curEl = $('updCurrentVersion');
    if (curEl) curEl.textContent = curRaw ? ('v' + curRaw) : '—';
    var latestTxt = '—';
    if (u.latestTag) latestTxt = String(u.latestTag);
    else if (u.latestVersion) latestTxt = 'v' + String(u.latestVersion).replace(/^v/i, '');
    var latEl = $('updLatestVersion');
    if (latEl) latEl.textContent = latestTxt;
    var statusKey = 'updNotChecked';
    var statusCls = 'badge-neutral';
    if (u.updateAvailable) { statusKey = 'updAvailable'; statusCls = 'badge-ok'; }
    else if (u.status === 'CHECK_FAILED' || u.lastCheckOk === false) { statusKey = 'updCheckFailed'; statusCls = 'badge-danger'; }
    else if (u.latestTag || u.latestVersion) { statusKey = 'updUpToDate'; statusCls = 'badge-ok'; }
    var stEl = $('updStatus');
    if (stEl) stEl.innerHTML = badgeHtml(statusCls, t(statusKey));
    var kind = String(u.installKind || '');
    var kindEl = $('updInstallKind');
    if (kindEl) kindEl.textContent = kind === 'git' ? t('installKindGit') : (kind ? t('installKindZip') : '—');
    var checkedMs = normalizeCheckedMs(u.checkedAt);
    var checkedEl = $('updLastChecked');
    if (checkedEl) checkedEl.textContent = checkedMs ? fmtDateTime(checkedMs) : t('updNever');
    var chkAuto = $('chkAutoCheck');
    if (chkAuto) chkAuto.checked = !!ui.autoCheckUpdates;
    var chkApply = $('chkAutoApply');
    if (chkApply) chkApply.checked = !!ui.autoApplyUpdates;
    var isGit = kind === 'git';
    var btnUpdate = $('btnUpdateNow');
    var btnOpen = $('btnOpenReleases');
    if (btnOpen) {
      btnOpen.href = String(u.releaseUrl || 'https://github.com/NgShawn7/CompMaster/releases');
      btnOpen.style.display = isGit ? '' : 'none';
    }
    if (btnUpdate) {
      btnUpdate.style.display = isGit ? 'none' : '';
      btnUpdate.disabled = !u.updateAvailable;
    }
    var showBadge = !!u.updateAvailable;
    var dot = $('footUpdateDot');
    if (dot) {
      dot.classList.toggle('show', showBadge);
      dot.title = t('updAvailable');
    }
    var row = $('footUpdateRow');
    if (row) row.classList.toggle('show', showBadge);
  }

  async function updateUpdateConfig(payload) {
    var d = await apiPost('/api/updates/config', payload, { refreshState: false });
    if (d && d.ok) showToast(t('toastUpdateConfigSaved'));
    await fetchState();
    await fetchSystem();
  }
  async function checkUpdatesNow() {
    var btn = $('btnCheckUpdates');
    if (btn) btn.disabled = true;
    var d = await apiPost('/api/updates/check', {}, { refreshState: false });
    if (d && d.ok) showToast(t('toastUpdateChecked'));
    await fetchState();
    await fetchSystem();
    if (btn) btn.disabled = false;
  }
  async function confirmUpdateApply() {
    closeModal('updateModal');
    var d = await apiPost('/api/updates/apply', { confirmed: true }, { refreshState: false });
    if (d && d.ok) showToast(t('toastUpdateApplying'));
    await fetchState();
    await fetchSystem();
  }

  async function setMode(mode) {
    var d = await apiPost('/api/mode', { mode: mode });
    if (d && d.ok) {
      if (mode === 'turbo') showToast(t('toastModeTurbo'));
      else showToast(t('toastModeStrict'));
    }
  }
  function openUnrestrictedModal() {
    openModal('unresModal');
  }
  async function confirmUnrestricted() {
    var minutes = Number($('unresDuration').value) || 0;
    var revReboot = !!$('chkRevertReboot').checked;
    closeModal('unresModal');
    var d = await apiPost('/api/mode', { mode: 'unrestricted', autoRevertMinutes: minutes, revertOnReboot: revReboot });
    if (d && d.ok) {
      if (minutes > 0) showToast(t('toastModeUnresTimed', { minutes: minutes }));
      else showToast(t('toastModeUnres'));
    }
  }
  async function toggleKill() {
    if (!lastState) return;
    if (lastState.killSwitchActive || lastState.pausedForHuman) {
      var killSrc = lastState.killSwitch ? String(lastState.killSwitch.source || '').toLowerCase() : '';
      if (killSrc === 'guard' || killSrc === 'watchdog') {
        openModal('guardModal');
        return;
      }
      var d = await apiPost('/api/resume', {});
      if (d && d.ok) showToast(t('toastResumed'));
    } else {
      var d2 = await apiPost('/api/kill', {});
      if (d2 && d2.ok) showToast(t('toastKilled'));
    }
  }
  async function confirmGuardResume() {
    closeModal('guardModal');
    var d = await apiPost('/api/resume', { confirmGuardReset: true });
    if (d && d.ok) showToast(t('toastResumed'));
  }
  async function resetTelemetry() {
    if (!window.confirm(t('confirmResetMetrics'))) return;
    var d = await apiPost('/api/metrics/reset', {});
    if (d && d.ok) showToast(t('toastMetricsReset'));
    await fetchSystem();
  }
  function exportAudit() {
    var a = document.createElement('a');
    a.href = '/api/audit/export';
    a.download = 'compmaster-audit.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    showToast(t('exportAuditToast'));
  }
  function setActiveFilter(f) {
    activeFilter = f;
    var chips = document.querySelectorAll('.chip[data-filter]');
    for (var i = 0; i < chips.length; i++) chips[i].classList.toggle('active', chips[i].dataset.filter === f);
    renderActivityTable();
  }

  async function refreshAll() {
    await fetchState();
    if (activeView === 'apps') await fetchApps();
    if (activeView === 'skills') await fetchSkills();
    await fetchSystem();
    showToast(t('toastRefreshed'));
  }

  function getPaletteCommands() {
    return [
      { label: t('paletteGoOverview'), hint: t('paletteHintNav'), icon: ICONS.overview, run: function () { setView('overview'); } },
      { label: t('paletteGoActivity'), hint: t('paletteHintNav'), icon: ICONS.activity, run: function () { setView('activity'); } },
      { label: t('paletteGoApps'), hint: t('paletteHintNav'), icon: ICONS.apps, run: function () { setView('apps'); } },
      { label: t('paletteGoSkills'), hint: t('paletteHintNav'), icon: ICONS.skills, run: function () { setView('skills'); } },
      { label: t('paletteGoSettings'), hint: t('paletteHintNav'), icon: ICONS.settings, run: function () { setView('settings'); } },
      { label: t('paletteToggleTheme'), hint: t('paletteHintDisplay'), icon: ICONS.sun, run: function () { toggleTheme(); } },
      { label: t('paletteModeStandard'), hint: t('paletteHintMode'), icon: ICONS.overview, run: function () { setMode('strict'); } },
      { label: t('paletteModeFast'), hint: t('paletteHintMode'), icon: ICONS.overview, run: function () { setMode('turbo'); } },
      { label: t('paletteModeExtended'), hint: t('paletteHintMode'), icon: ICONS.overview, run: function () { openUnrestrictedModal(); } },
      { label: t('paletteKillToggle'), hint: t('paletteHintSystem'), icon: ICONS.power, run: function () { toggleKill(); } },
      { label: t('paletteExportAudit'), hint: t('paletteHintData'), icon: ICONS.download, run: function () { exportAudit(); } },
      { label: t('paletteRefresh'), hint: t('paletteHintData'), icon: ICONS.refresh, run: function () { refreshAll(); } },
      { label: t('paletteLangEn'), hint: t('paletteHintLanguage'), icon: ICONS.settings, run: function () { setLanguage('en'); } },
      { label: t('paletteLangVi'), hint: t('paletteHintLanguage'), icon: ICONS.settings, run: function () { setLanguage('vi'); } },
      { label: t('paletteLangZh'), hint: t('paletteHintLanguage'), icon: ICONS.settings, run: function () { setLanguage('zh'); } }
    ];
  }
  function renderPalette() {
    var inp = $('paletteInput');
    var q = (inp ? inp.value : '').trim().toLowerCase();
    var all = getPaletteCommands();
    paletteItems = all.filter(function (c) { return !q || c.label.toLowerCase().indexOf(q) !== -1; });
    if (paletteIndex >= paletteItems.length) paletteIndex = 0;
    var list = $('paletteList');
    if (!paletteItems.length) {
      list.innerHTML = '<div class="palette-empty">' + esc(t('paletteEmpty')) + '</div>';
      return;
    }
    list.innerHTML = paletteItems.map(function (c, idx) {
      return '<button type="button" class="palette-item' + (idx === paletteIndex ? ' active' : '') + '" data-palette-idx="' + idx + '">' +
        '<span class="palette-item-left">' + c.icon + '<span class="palette-item-label">' + esc(c.label) + '</span></span>' +
        '<span class="palette-item-hint">' + esc(c.hint) + '</span>' +
      '</button>';
    }).join('');
    var btns = list.querySelectorAll('button[data-palette-idx]');
    for (var i = 0; i < btns.length; i++) {
      (function (b) {
        b.addEventListener('click', function () {
          var idx = Number(b.dataset.paletteIdx);
          runPaletteItem(idx);
        });
      })(btns[i]);
    }
  }
  function runPaletteItem(idx) {
    var cmd = paletteItems[idx];
    if (!cmd) return;
    closeModal('paletteModal');
    try { cmd.run(); } catch (e) {}
  }
  function openPalette() {
    $('paletteInput').value = '';
    paletteIndex = 0;
    renderPalette();
    openModal('paletteModal');
    setTimeout(function () { $('paletteInput').focus(); }, 0);
  }
  function togglePalette() {
    var m = $('paletteModal');
    if (m && m.classList.contains('open')) closeModal('paletteModal');
    else openPalette();
  }

  function bindEvents() {
    var navs = document.querySelectorAll('.nav-item[data-view]');
    for (var i = 0; i < navs.length; i++) {
      (function (b) { b.addEventListener('click', function () { setView(b.dataset.view); }); })(navs[i]);
    }
    $('btnMenu').addEventListener('click', openSidebar);
    $('scrim').addEventListener('click', closeSidebar);
    $('btnKill').addEventListener('click', toggleKill);
    $('btnPalette').addEventListener('click', openPalette);
    $('btnTheme').addEventListener('click', toggleTheme);
    $('btnViewAllLog').addEventListener('click', function () { setView('activity'); });
    $('btnConfirmUnres').addEventListener('click', confirmUnrestricted);
    $('btnConfirmGuard').addEventListener('click', confirmGuardResume);
    $('btnConfirmUpdate').addEventListener('click', confirmUpdateApply);

    var modeBtns = document.querySelectorAll('.seg-mode button[data-mode]');
    for (var j = 0; j < modeBtns.length; j++) {
      (function (b) {
        b.addEventListener('click', function () {
          var mode = String(b.dataset.mode || 'strict');
          if (mode === 'unrestricted') openUnrestrictedModal();
          else setMode(mode);
        });
      })(modeBtns[j]);
    }
    var themeBtns = document.querySelectorAll('[data-theme-choice]');
    for (var tIdx = 0; tIdx < themeBtns.length; tIdx++) {
      (function (b) { b.addEventListener('click', function () { applyTheme(String(b.dataset.themeChoice || 'dark')); }); })(themeBtns[tIdx]);
    }
    var langBtns = document.querySelectorAll('[data-lang-choice]');
    for (var lIdx = 0; lIdx < langBtns.length; lIdx++) {
      (function (b) { b.addEventListener('click', function () { setLanguage(String(b.dataset.langChoice || 'en')); }); })(langBtns[lIdx]);
    }

    var chips = document.querySelectorAll('.chip[data-filter]');
    for (var c = 0; c < chips.length; c++) {
      (function (b) { b.addEventListener('click', function () { setActiveFilter(String(b.dataset.filter || 'all')); }); })(chips[c]);
    }
    $('logSearch').addEventListener('input', renderActivityTable);
    $('btnExportAudit').addEventListener('click', exportAudit);
    $('btnResetMetrics').addEventListener('click', resetTelemetry);

    ['appDefaultAccess', 'chkAllowPersistent', 'chkAllowUnsigned', 'chkRequireInteractive'].forEach(function (id) {
      var el = $(id);
      if (el) el.addEventListener('change', function () { appPolicyDirty = true; });
    });
    $('btnSaveAppPolicy').addEventListener('click', saveAppPolicy);
    $('btnRevokeAll').addEventListener('click', revokeAllSession);
    $('btnRefreshApps').addEventListener('click', function () { fetchApps(); });
    $('btnAddRule').addEventListener('click', openRuleModal);
    $('btnSaveRule').addEventListener('click', saveNewRule);

    $('btnRecToggle').addEventListener('click', toggleRecording);
    $('btnMineSkills').addEventListener('click', mineSkills);
    $('btnOpenImport').addEventListener('click', openImportModal);
    $('btnPreviewImport').addEventListener('click', previewImportPack);
    $('btnConfirmImport').addEventListener('click', confirmImportPack);
    $('packFileInp').addEventListener('change', function () { loadPackFile(this); });
    $('recLabelInput').addEventListener('keydown', function (ev) { if (ev.key === 'Enter') toggleRecording(); });

    ['igEnabled', 'igActivateQuietMs', 'igActivateMaxWaitMs', 'igInputQuietMs', 'igInputMaxWaitMs'].forEach(function (id) {
      var el = $(id);
      if (el) {
        el.addEventListener('input', function () { inputGapDirty = true; });
        el.addEventListener('change', function () { inputGapDirty = true; });
      }
    });
    $('btnSaveInputGap').addEventListener('click', saveInputGap);
    $('chkAutostart').addEventListener('change', onAutostartToggle);

    $('btnMcpFilterDetected').addEventListener('click', function () {
      mcpClientFilter = 'detected';
      renderMcpClients();
    });
    $('btnMcpFilterAll').addEventListener('click', function () {
      mcpClientFilter = 'all';
      renderMcpClients();
    });
    $('btnSyncSkills').addEventListener('click', syncMcpSkills);
    $('chkAutoCheck').addEventListener('change', function () {
      updateUpdateConfig({ autoCheckUpdates: !!$('chkAutoCheck').checked });
    });
    $('chkAutoApply').addEventListener('change', function () {
      updateUpdateConfig({ autoApplyUpdates: !!$('chkAutoApply').checked });
    });
    $('btnCheckUpdates').addEventListener('click', checkUpdatesNow);
    $('btnUpdateNow').addEventListener('click', function () { openModal('updateModal'); });

    $('btnRefreshSystem').addEventListener('click', async function () {
      await fetchSystem();
      showToast(t('toastDiagRefreshed'));
    });

    var closes = document.querySelectorAll('[data-close]');
    for (var q = 0; q < closes.length; q++) {
      (function (b) { b.addEventListener('click', function () { closeModal(String(b.dataset.close || '')); }); })(closes[q]);
    }
    var modals = document.querySelectorAll('.modal-backdrop');
    for (var k = 0; k < modals.length; k++) {
      (function (m) {
        m.addEventListener('mousedown', function (ev) { if (ev.target === m) closeModal(m.id); });
      })(modals[k]);
    }

    $('paletteInput').addEventListener('input', function () { paletteIndex = 0; renderPalette(); });
    $('paletteInput').addEventListener('keydown', function (ev) {
      if (ev.key === 'ArrowDown') {
        ev.preventDefault();
        if (paletteItems.length) { paletteIndex = (paletteIndex + 1) % paletteItems.length; renderPalette(); }
      } else if (ev.key === 'ArrowUp') {
        ev.preventDefault();
        if (paletteItems.length) { paletteIndex = (paletteIndex - 1 + paletteItems.length) % paletteItems.length; renderPalette(); }
      } else if (ev.key === 'Enter') {
        ev.preventDefault();
        runPaletteItem(paletteIndex);
      }
    });

    document.addEventListener('keydown', function (ev) {
      if ((ev.ctrlKey || ev.metaKey) && String(ev.key || '').toLowerCase() === 'k') {
        ev.preventDefault();
        togglePalette();
        return;
      }
      if (ev.key === 'Escape') {
        var pal = $('paletteModal');
        if (pal && pal.classList.contains('open')) { closeModal('paletteModal'); return; }
        if (document.querySelector('.modal-backdrop.open')) { closeAllModals(); return; }
        closeSidebar();
      }
    });
    window.addEventListener('hashchange', function () {
      setView(normalizeView(window.location.hash), { skipHash: true });
    });
  }

  function init() {
    var stored = getStoredLang();
    if (stored) langInitDone = true;
    applyLanguage(stored || 'en', { skipRerender: true });
    applyTheme(document.documentElement.getAttribute('data-theme') || 'dark');
    bindEvents();
    setView(normalizeView(window.location.hash), { skipHash: true });
    fetchState();
    fetchSystem();
    if (normalizeView(window.location.hash) === 'apps') fetchApps();
    if (normalizeView(window.location.hash) === 'skills') fetchSkills();
    setInterval(function () {
      fetchState();
      if (activeView === 'skills') fetchSkills();
      if (activeView === 'apps') fetchApps();
    }, 2000);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();

