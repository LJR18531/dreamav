/* DreamAV 日志中心：多来源结构化日志的检索、详情、导出与安全清空 */
(function () {
  'use strict';

  const PREFS_KEY = 'dreamav.logcenter.v1';
  const LINE_OPTIONS = [200, 500, 1000, 3000];
  const LEVELS = ['critical', 'error', 'warn', 'info'];
  const LEVEL_LABELS = { critical: '严重', error: '错误', warn: '警告', info: '信息' };
  const VALID_LEVELS = ['', 'critical', 'error', 'warn', 'info'];
  const RANGE_LABELS = {
    '': '全部时间', '900': '最近 15 分钟', '3600': '最近 1 小时', '86400': '最近 24 小时',
    '604800': '最近 7 天', '2592000': '最近 30 天', 'today': '今天', 'yesterday': '昨天',
    'custom': '自定义时间',
  };
  const DEFAULT_SIZE_PRESETS = [32, 64, 128, 256, 512];
  const MIN_SIZE_MB = 4;
  const MAX_SIZE_MB = 4096;
  const SOURCE_META_DEFAULT = [
    { key: 'security', label: '安全日志' },
    { key: 'guard', label: '主动防御' },
    { key: 'app', label: '运行日志' },
    { key: 'scan', label: '扫描日志' },
    { key: 'ops', label: '操作审计' },
    { key: 'network', label: '网络控制' },
  ];
  const SOURCE_ICONS = {
    security: 'i-shield',
    guard: 'i-shield-alert',
    app: 'i-monitor',
    scan: 'i-search',
    ops: 'i-history',
    network: 'i-network',
  };
  const POLL_MS = 2000;
  const QUERY_DEBOUNCE_MS = 240;
  const PRESET_KEY = 'dreamav.log.presets.v1';
  const MAX_PRESETS = 8;
  const PRESET_NAME_MAX = 24;
  const EXPORT_FORMAT_ITEMS = [
    ['csv', '表格 · Excel 可直接打开'],
    ['txt', '纯文本清单'],
    ['html', '自包含可视化报告'],
    ['json', '结构化原始数据'],
  ];
  const EXPORT_FORMATS = EXPORT_FORMAT_ITEMS.map(([key]) => key);
  const ORDER_VALUES = ['desc', 'asc'];
  const EXPORT_FORMAT_LABELS = { txt: 'TXT', json: 'JSON', csv: 'CSV', html: 'HTML' };

  const state = {
    bound: false,
    started: false,
    timer: null,
    queryTimer: null,
    source: 'security',
    lines: 500,
    level: '',
    category: '',
    range: '',
    customStart: '',
    customEnd: '',
    scanFile: '',
    query: '',
    live: true,
    wrap: true,
    order: 'desc',
    exportFormat: 'txt',
    settings: null,
    settingsBusy: false,
    rev: '',
    tokens: [],
    records: [],
    stats: null,
    categories: [],
    sourcesMeta: [],
    scanFiles: [],
    byId: new Map(),
    expanded: new Set(),
    selecting: false,
    selected: new Set(),
    seq: 0,
    loading: false,
    exporting: false,
    batchBusy: false,
    batchSources: new Set(),
    lastRefreshAt: 0,
    sourceTouched: false,
    fallbackTried: false,
    lastPayload: null,
  };
  let logPresets = [];

  function byId(id) {
    return document.getElementById(id);
  }

  function bridge() {
    return window.DreamAVBridge || {};
  }

  function invokeApi(...args) {
    const b = bridge();
    const fn = (typeof window.callApi === 'function' && window.callApi)
      || (typeof b.callApi === 'function' ? b.callApi : null);
    if (!fn) return Promise.reject(new Error('界面桥接尚未就绪'));
    return fn(...args);
  }

  function escapeValue(value) {
    const raw = String(value == null ? '' : value);
    const b = bridge();
    if (typeof b.escapeHtml === 'function') return b.escapeHtml(raw);
    if (typeof window.escapeHtml === 'function') return window.escapeHtml(raw);
    return raw.replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  }

  function showToast(message, tone) {
    const b = bridge();
    if (typeof window.toast === 'function') { window.toast(message, tone); return; }
    if (typeof b.toast === 'function') b.toast(message, tone);
  }

  function confirmAction(title, message, confirmText, danger) {
    if (typeof window.secureConfirm === 'function') return window.secureConfirm(title, message, confirmText, danger);
    const b = bridge();
    if (typeof b.secureConfirm === 'function') return b.secureConfirm(title, message, confirmText, danger);
    return Promise.resolve(window.confirm(`${title}\n${message}`));
  }

  function sourceLabel(key) {
    const meta = (state.sourcesMeta || []).find((item) => item.key === key);
    const fallback = SOURCE_META_DEFAULT.find((item) => item.key === key);
    return (meta && meta.label) || (fallback && fallback.label) || key || '日志';
  }

  function escapeRegExp(text) {
    return String(text).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function highlight(text, tokens) {
    const raw = String(text == null ? '' : text);
    const esc = escapeValue;
    const list = Array.isArray(tokens) ? tokens.filter(Boolean).map(String) : [];
    if (!list.length) return esc(raw);
    const pattern = list.sort((a, b) => b.length - a.length).map(escapeRegExp).join('|');
    if (!pattern) return esc(raw);
    let regex = null;
    try { regex = new RegExp(pattern, 'gi'); } catch { return esc(raw); }
    let out = '';
    let last = 0;
    let match;
    while ((match = regex.exec(raw)) !== null) {
      if (!match[0]) { regex.lastIndex += 1; continue; }
      out += esc(raw.slice(last, match.index));
      out += `<mark class="log-hit">${esc(match[0])}</mark>`;
      last = match.index + match[0].length;
    }
    return out + esc(raw.slice(last));
  }

  function formatBytes(value) {
    const bytes = Number(value) || 0;
    if (bytes <= 0) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    const units = ['KB', 'MB', 'GB'];
    let size = bytes / 1024;
    let index = 0;
    while (size >= 1024 && index < units.length - 1) { size /= 1024; index += 1; }
    return `${size >= 100 ? Math.round(size) : size.toFixed(1)} ${units[index]}`;
  }

  function pad2(value) {
    return String(value).padStart(2, '0');
  }

  function formatClock(ts) {
    const num = Number(ts) || 0;
    if (num <= 0) return '—';
    const d = new Date(num * 1000);
    return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  }

  function formatFullTime(rec) {
    const ts = Number(rec && rec.ts);
    if (Number.isFinite(ts) && ts > 0) {
      const d = new Date(ts * 1000);
      return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
    }
    return (rec && rec.time) || '—';
  }

  function normalizeLevel(level) {
    const value = String(level || '').toLowerCase();
    return LEVELS.includes(value) ? value : 'info';
  }

  function levelLabel(level) {
    return LEVEL_LABELS[normalizeLevel(level)] || '信息';
  }

  function datetimeLocalFromDate(date) {
    const d = date instanceof Date ? date : new Date(date);
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`
      + `T${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  }

  function parseDateInput(text) {
    const raw = String(text || '').trim();
    const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(raw);
    if (!match) return null;
    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    const hour = Number(match[4]);
    const minute = Number(match[5]);
    const second = Number(match[6] || 0);
    const date = new Date(year, month - 1, day, hour, minute, second, 0);
    if (Number.isNaN(date.getTime()) || date.getFullYear() !== year || date.getMonth() !== month - 1
      || date.getDate() !== day || date.getHours() !== hour || date.getMinutes() !== minute) return null;
    return {
      ts: date.getTime() / 1000,
      endTs: date.getTime() / 1000 + (match[6] === undefined ? 59.999 : 0),
      hasSeconds: match[6] !== undefined,
      date,
    };
  }

  function startOfLocalDay(date) {
    const d = new Date(date instanceof Date ? date.getTime() : Date.now());
    d.setHours(0, 0, 0, 0);
    return d;
  }

  function currentTimeFilter() {
    if (state.range === 'custom') {
      const start = parseDateInput(state.customStart);
      const end = parseDateInput(state.customEnd);
      return { since: start && start.ts > 0 ? start.ts : 0, before: end ? end.endTs : 0 };
    }
    if (state.range === 'today' || state.range === 'yesterday') {
      const today = startOfLocalDay(new Date());
      if (state.range === 'today') return { since: today.getTime() / 1000, before: 0 };
      const yesterday = new Date(today.getTime() - 86400000);
      return { since: yesterday.getTime() / 1000, before: today.getTime() / 1000 - 0.001 };
    }
    if (state.range) {
      const seconds = Number(state.range);
      if (Number.isFinite(seconds) && seconds > 0) {
        return { since: Math.max(0, Math.floor(Date.now() / 1000) - seconds), before: 0 };
      }
    }
    return { since: 0, before: 0 };
  }

  function hasActiveTimeFilter() {
    const tf = currentTimeFilter();
    return Boolean(tf.since > 0 || tf.before > 0);
  }

  function formatRangePoint(parsed, fallbackText) {
    if (!parsed) return fallbackText || '';
    const d = parsed.date;
    const head = `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
    return parsed.hasSeconds && d.getSeconds() ? `${head}:${pad2(d.getSeconds())}` : head;
  }

  function describeTimeFilter() {
    if (!state.range) return '';
    if (state.range === 'custom') {
      const start = parseDateInput(state.customStart);
      const end = parseDateInput(state.customEnd);
      if (!start && !end) return '自定义时间';
      if (start && end) return `${formatRangePoint(start)} → ${formatRangePoint(end)}`;
      if (start) return `${formatRangePoint(start)} 起`;
      return `截至 ${formatRangePoint(end)}`;
    }
    return RANGE_LABELS[state.range] || state.range;
  }

  function setTimeHint(message, isError) {
    const hint = byId('log-time-hint');
    if (!hint) return;
    hint.textContent = message || '';
    hint.classList.toggle('is-error', Boolean(isError));
  }

  function fillQuickCustomRange(kind) {
    const now = new Date();
    const today = startOfLocalDay(now);
    let start = null;
    let end = null;
    if (kind === 'today') {
      start = today;
      end = now;
    } else if (kind === 'yesterday') {
      start = new Date(today.getTime() - 86400000);
      end = new Date(today.getTime() - 1000);
    } else if (kind === 'week') {
      start = new Date(today.getTime() - 6 * 86400000);
      end = now;
    }
    const startInput = byId('log-time-start');
    const endInput = byId('log-time-end');
    if (startInput) startInput.value = start ? datetimeLocalFromDate(start) : '';
    if (endInput) endInput.value = end ? datetimeLocalFromDate(end) : '';
  }

  function applyCustomTime(options = {}) {
    const startInput = byId('log-time-start');
    const endInput = byId('log-time-end');
    const startText = String(startInput ? startInput.value : state.customStart || '').trim();
    const endText = String(endInput ? endInput.value : state.customEnd || '').trim();
    const start = parseDateInput(startText);
    const end = parseDateInput(endText);
    if (!start && !end) {
      setTimeHint('请选择开始或结束时间', true);
      return Promise.resolve(false);
    }
    if (start && end && start.ts > end.endTs) {
      setTimeHint('开始时间不能晚于结束时间', true);
      return Promise.resolve(false);
    }
    state.range = 'custom';
    state.customStart = startText;
    state.customEnd = endText;
    state.rev = '';
    if (state.queryTimer) { clearTimeout(state.queryTimer); state.queryTimer = null; }
    setTimeHint('');
    savePrefs();
    syncControls();
    clearExportResult();
    if (options.keepPanel !== false) {
      const panel = byId('log-time-panel');
      if (panel) panel.hidden = false;
    }
    return refresh({ force: true, resetScroll: true });
  }

  function clearTimeFilter() {
    state.range = '';
    state.customStart = '';
    state.customEnd = '';
    const startInput = byId('log-time-start');
    const endInput = byId('log-time-end');
    if (startInput) startInput.value = '';
    if (endInput) endInput.value = '';
    setTimeHint('');
    state.rev = '';
    savePrefs();
    syncControls();
    clearExportResult();
    return refresh({ force: true, resetScroll: true });
  }

  function ensureCustomTimeDefaults() {
    if (state.customStart || state.customEnd) return;
    const now = new Date();
    state.customStart = datetimeLocalFromDate(startOfLocalDay(now));
    state.customEnd = datetimeLocalFromDate(now);
  }

  function loadPrefs() {
    let saved = null;
    try { saved = JSON.parse(window.localStorage.getItem(PREFS_KEY) || 'null'); } catch { saved = null; }
    if (!saved || typeof saved !== 'object') return;
    if (SOURCE_META_DEFAULT.some((item) => item.key === saved.source)) state.source = saved.source;
    if (LINE_OPTIONS.includes(Number(saved.lines))) state.lines = Number(saved.lines);
    if (VALID_LEVELS.includes(String(saved.level || ''))) state.level = String(saved.level || '');
    if (Object.prototype.hasOwnProperty.call(RANGE_LABELS, String(saved.range || ''))) {
      state.range = String(saved.range || '');
    }
    if (typeof saved.customStart === 'string') state.customStart = saved.customStart;
    if (typeof saved.customEnd === 'string') state.customEnd = saved.customEnd;
    if (state.range === 'custom' && !state.customStart && !state.customEnd) state.range = '';
    if (typeof saved.live === 'boolean') state.live = saved.live;
    if (typeof saved.wrap === 'boolean') state.wrap = saved.wrap;
    if (ORDER_VALUES.includes(String(saved.order || ''))) state.order = String(saved.order);
    if (EXPORT_FORMATS.includes(String(saved.exportFormat || ''))) state.exportFormat = String(saved.exportFormat);
  }

  function savePrefs() {
    try {
      window.localStorage.setItem(PREFS_KEY, JSON.stringify({
        source: state.source,
        lines: state.lines,
        level: state.level,
        range: state.range,
        customStart: state.customStart,
        customEnd: state.customEnd,
        live: state.live,
        wrap: state.wrap,
        order: state.order,
        exportFormat: state.exportFormat,
      }));
    } catch { /* 本地存储不可用时静默降级 */ }
  }

  function htmlEscape(value) {
    return escapeValue(value);
  }

  /* ------------------------------------------------------------ 筛选预设收藏 */
  function sanitizeLogPreset(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const name = String(raw.name || '').trim().replace(/\s+/g, ' ').slice(0, PRESET_NAME_MAX);
    if (!name) return null;
    const rawSource = String(raw.source || '');
    const source = SOURCE_META_DEFAULT.some((item) => item.key === rawSource) ? rawSource : 'security';
    const level = VALID_LEVELS.includes(String(raw.level || '')) ? String(raw.level || '') : '';
    const rawRange = String(raw.range || '');
    const range = Object.prototype.hasOwnProperty.call(RANGE_LABELS, rawRange) ? rawRange : '';
    const lines = LINE_OPTIONS.includes(Number(raw.lines)) ? Number(raw.lines) : 500;
    return {
      id: String(raw.id || `lp_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`),
      name,
      source,
      query: String(raw.query || '').trim().slice(0, 200),
      level,
      category: String(raw.category || '').slice(0, 80),
      range,
      customStart: range === 'custom' ? String(raw.customStart || '') : '',
      customEnd: range === 'custom' ? String(raw.customEnd || '') : '',
      scanFile: source === 'scan' ? String(raw.scanFile || '') : '',
      lines,
    };
  }

  function loadLogPresets() {
    let parsed = null;
    try { parsed = JSON.parse(window.localStorage.getItem(PRESET_KEY) || '[]'); } catch { return []; }
    const rawList = Array.isArray(parsed) ? parsed : (Array.isArray(parsed && parsed.items) ? parsed.items : []);
    const seen = new Set();
    const out = [];
    for (const raw of rawList) {
      const item = sanitizeLogPreset(raw);
      if (!item) continue;
      const key = item.name.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(item);
      if (out.length >= MAX_PRESETS) break;
    }
    return out;
  }

  function persistLogPresets() {
    try {
      window.localStorage.setItem(PRESET_KEY, JSON.stringify({ version: 1, items: logPresets }));
      return true;
    } catch {
      return false;
    }
  }

  function categoryLabel(key) {
    const found = (state.categories || []).find((item) => item.key === key);
    return (found && (found.label || found.key)) || key || '';
  }

  function presetSummary(preset) {
    const parts = [sourceLabel(preset.source)];
    if (preset.level) parts.push(levelLabel(preset.level));
    if (preset.category) parts.push(`分类：${categoryLabel(preset.category)}`);
    if (preset.range) {
      if (preset.range === 'custom') {
        parts.push(`自定义时间${preset.customStart || preset.customEnd ? `：${preset.customStart || '…'} ~ ${preset.customEnd || '…'}` : ''}`);
      } else {
        parts.push(RANGE_LABELS[preset.range] || '时间筛选');
      }
    }
    if (preset.scanFile) parts.push(`批次：${preset.scanFile}`);
    if (preset.query) parts.push(`搜索：${preset.query}`);
    parts.push(`载入 ${preset.lines} 条`);
    return parts.join(' · ');
  }

  function renderPresetRow() {
    const chips = byId('log-preset-chips');
    const form = byId('log-preset-form');
    const saveBtn = byId('log-preset-save');
    if (!chips) return;
    if (!logPresets.length) {
      chips.innerHTML = '<span class="log-preset-empty">还没有收藏。调整筛选条件后点击右侧收藏，便于一键回到常用视图。</span>';
    } else {
      chips.innerHTML = logPresets.map((preset) => {
        const id = escapeValue(preset.id);
        const name = escapeValue(preset.name);
        const summary = escapeValue(presetSummary(preset));
        return `<span class="log-preset-item">
          <button class="log-preset-chip" type="button" data-log-preset-apply="${id}" title="套用筛选预设：${summary}">${name}</button>
          <button class="log-preset-remove" type="button" data-log-preset-del="${id}" title="删除预设「${name}」" aria-label="删除预设 ${name}">×</button>
        </span>`;
      }).join('');
    }
    if (saveBtn) saveBtn.hidden = Boolean(form && !form.hidden);
  }

  function currentPresetSnapshot() {
    return {
      source: state.source,
      query: String(state.query || '').trim(),
      level: state.level,
      category: state.category,
      range: state.range,
      customStart: state.customStart,
      customEnd: state.customEnd,
      scanFile: state.source === 'scan' ? state.scanFile : '',
      lines: state.lines,
    };
  }

  function openPresetForm() {
    if (logPresets.length >= MAX_PRESETS) {
      notify(`最多收藏 ${MAX_PRESETS} 个筛选预设，请先删除不用的预设`, 'warn');
      return;
    }
    const form = byId('log-preset-form');
    const input = byId('log-preset-name');
    const saveBtn = byId('log-preset-save');
    if (!form || !input) return;
    form.hidden = false;
    if (saveBtn) saveBtn.hidden = true;
    input.value = String(state.query || '').trim().slice(0, PRESET_NAME_MAX);
    try { input.focus(); input.select(); } catch { /* 忽略 */ }
  }

  function closePresetForm() {
    const form = byId('log-preset-form');
    const input = byId('log-preset-name');
    const saveBtn = byId('log-preset-save');
    if (form) form.hidden = true;
    if (input) input.value = '';
    if (saveBtn) saveBtn.hidden = false;
    renderPresetRow();
  }

  function submitPresetForm() {
    const input = byId('log-preset-name');
    const name = input ? String(input.value || '').trim().replace(/\s+/g, ' ').slice(0, PRESET_NAME_MAX) : '';
    if (!name) {
      notify('请填写预设名称', 'warn');
      try { if (input) input.focus(); } catch { /* 忽略 */ }
      return;
    }
    const snapshot = currentPresetSnapshot();
    const index = logPresets.findIndex((item) => item.name.toLowerCase() === name.toLowerCase());
    let updated = false;
    if (index >= 0) {
      logPresets[index] = sanitizeLogPreset({ ...logPresets[index], ...snapshot, name });
      updated = true;
    } else {
      if (logPresets.length >= MAX_PRESETS) {
        notify(`最多收藏 ${MAX_PRESETS} 个筛选预设，请先删除不用的预设`, 'warn');
        return;
      }
      const saved = sanitizeLogPreset({ ...snapshot, name });
      if (saved) logPresets.push(saved);
    }
    if (!persistLogPresets()) notify('浏览器本地存储不可用，预设只在本次会话内有效', 'warn');
    closePresetForm();
    renderPresetRow();
    notify(updated ? `已更新筛选预设「${name}」` : `已收藏筛选预设「${name}」`);
  }

  function deleteLogPreset(id) {
    const target = logPresets.find((item) => item.id === id);
    if (!target) return;
    logPresets = logPresets.filter((item) => item.id !== id);
    persistLogPresets();
    renderPresetRow();
    notify(`已删除筛选预设「${target.name}」`);
  }

  async function applyLogPreset(id) {
    const preset = logPresets.find((item) => item.id === id);
    if (!preset) return;
    const snapshot = sanitizeLogPreset(preset);
    if (!snapshot) return;
    state.source = snapshot.source;
    state.sourceTouched = true;
    state.fallbackTried = true;
    state.query = snapshot.query;
    state.level = snapshot.level;
    state.category = snapshot.category;
    state.range = snapshot.range;
    state.customStart = snapshot.customStart;
    state.customEnd = snapshot.customEnd;
    state.scanFile = snapshot.scanFile;
    state.lines = snapshot.lines;
    state.rev = '';
    state.expanded.clear();
    if (state.queryTimer) { clearTimeout(state.queryTimer); state.queryTimer = null; }
    const cat = byId('log-category');
    if (cat) { cat.dataset.sig = ''; cat.value = state.category; }
    const scan = byId('log-scan-file');
    if (scan) { scan.dataset.sig = ''; }
    syncControls();
    applySourceTabs();
    savePrefs();
    clearExportResult();
    const loaded = await reload({ resetScroll: true });
    if (loaded !== false) notify(`已套用筛选预设「${snapshot.name}」`);
  }

  logPresets = loadLogPresets();

  loadPrefs();

  function applyWrap() {
    const center = byId('log-center');
    if (center) center.classList.toggle('is-no-wrap', !state.wrap);
  }

  function exportFormatLabel(value) {
    return EXPORT_FORMAT_LABELS[value] || 'TXT';
  }

  function updateExportButtonTitle() {
    const btn = byId('btn-log-export');
    if (btn) btn.title = `按 ${exportFormatLabel(state.exportFormat)} 格式导出当前筛选结果`;
  }

  function orderedRecords(records) {
    const list = (Array.isArray(records) ? records : (state.records || [])).slice();
    return state.order === 'asc' ? list : list.reverse();
  }

  function syncControls() {
    const tabs = byId('log-source-tabs');
    if (tabs) {
      tabs.querySelectorAll('[data-log-source]').forEach((btn) => {
        const active = btn.dataset.logSource === state.source;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
      });
    }
    const lines = byId('log-lines');
    if (lines) lines.value = String(state.lines);
    const level = byId('log-level');
    if (level) level.value = state.level;
    const range = byId('log-range');
    if (range) range.value = Object.prototype.hasOwnProperty.call(RANGE_LABELS, state.range) ? state.range : '';
    const timePanel = byId('log-time-panel');
    const showTimePanel = state.range === 'custom';
    if (timePanel) timePanel.hidden = !showTimePanel;
    if (showTimePanel) {
      const startInput = byId('log-time-start');
      const endInput = byId('log-time-end');
      if (startInput && startInput.value !== (state.customStart || '')) startInput.value = state.customStart || '';
      if (endInput && endInput.value !== (state.customEnd || '')) endInput.value = state.customEnd || '';
      setTimeHint('');
    }
    const live = byId('log-live');
    if (live) live.checked = Boolean(state.live);
    const wrap = byId('log-wrap');
    if (wrap) wrap.checked = Boolean(state.wrap);
    const order = byId('log-order');
    if (order) order.value = ORDER_VALUES.includes(state.order) ? state.order : 'desc';
    const exportFormat = byId('log-export-format');
    if (exportFormat) exportFormat.value = EXPORT_FORMATS.includes(state.exportFormat) ? state.exportFormat : 'txt';
    updateExportButtonTitle();
    const search = byId('log-search');
    if (search && search.value !== state.query) search.value = state.query;
    const clear = byId('log-search-clear');
    if (clear) clear.hidden = !state.query;
    applyWrap();
    updateLiveIndicator();
    updateSettingsLabel();
    syncSelectUi();
  }

  function updateLiveIndicator() {
    const el = document.querySelector('#log-stats-bar .log-stats-live');
    if (!el) return;
    const active = Boolean(state.live && state.started);
    el.classList.toggle('is-paused', !active);
    el.textContent = active ? '实时更新' : '实时已暂停';
  }

  function applySourceTabs() {
    const tabs = byId('log-source-tabs');
    if (!tabs) return;
    const sources = state.sourcesMeta || [];
    const sig = sources.map((s) => `${s.key}:${s.available ? 1 : 0}:${s.size || 0}`).join(',') + '|' + state.source;
    if (tabs.dataset.sig === sig) return;
    tabs.dataset.sig = sig;
    tabs.querySelectorAll('[data-log-source]').forEach((btn) => {
      const key = btn.dataset.logSource;
      const meta = sources.find((item) => item.key === key);
      const fallback = SOURCE_META_DEFAULT.find((item) => item.key === key);
      const label = (meta && meta.label) || (fallback && fallback.label) || key;
      const active = key === state.source;
      const empty = Boolean(meta && !meta.available);
      btn.classList.toggle('is-active', active);
      btn.classList.toggle('is-empty', empty);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      const bits = [label];
      if (meta && meta.description) bits.push(meta.description);
      if (meta && meta.detail) bits.push(meta.detail);
      if (meta && meta.path) bits.push(meta.path);
      btn.title = bits.join(' · ');
      const sizeText = meta && meta.size > 0 ? formatBytes(meta.size) : '';
      const iconId = SOURCE_ICONS[key] || 'i-log';
      btn.innerHTML = `<svg class="icon log-tab-icon" aria-hidden="true"><use href="#${iconId}"/></svg>`
        + `<span class="log-tab-label">${htmlEscape(label)}</span>`
        + (sizeText ? `<span class="log-tab-size">${htmlEscape(sizeText)}</span>` : '');
    });
  }

  function updateScanSelect() {
    const sel = byId('log-scan-file');
    if (!sel) return;
    const isScan = state.source === 'scan';
    const files = state.scanFiles || [];
    if (!isScan) {
      sel.hidden = true;
      return;
    }
    if (state.scanFile && !files.some((item) => item.name === state.scanFile)) state.scanFile = '';
    sel.hidden = !files.length;
    if (!files.length) {
      sel.innerHTML = '';
      sel.dataset.sig = '';
      return;
    }
    const sig = files.map((item) => `${item.name}:${item.size || 0}`).join('|') + '::' + state.scanFile;
    if (sel.dataset.sig === sig) return;
    sel.dataset.sig = sig;
    sel.innerHTML = '<option value="">最新批次</option>' + files.map((item) => {
      const label = item.label || item.name;
      return `<option value="${htmlEscape(item.name)}">${htmlEscape(label)} · ${htmlEscape(formatBytes(item.size))}</option>`;
    }).join('');
    sel.value = state.scanFile;
  }

  function updateCategories() {
    const sel = byId('log-category');
    if (!sel) return;
    const cats = state.categories || [];
    if (state.category && !cats.some((item) => item.key === state.category)) state.category = '';
    const sig = cats.map((item) => `${item.key}:${item.count || 0}`).join('|') + '::' + state.category;
    if (sel.dataset.sig === sig) return;
    sel.dataset.sig = sig;
    sel.innerHTML = '<option value="">全部分类</option>' + cats.map((item) => {
      const label = item.label || item.key;
      return `<option value="${htmlEscape(item.key)}">${htmlEscape(label)}（${Number(item.count) || 0}）</option>`;
    }).join('');
    sel.value = state.category;
    sel.disabled = !cats.length;
  }

  function applySourceMeta(payload) {
    state.sourcesMeta = Array.isArray(payload.sources) ? payload.sources : state.sourcesMeta;
    state.scanFiles = Array.isArray(payload.scan_files) ? payload.scan_files : state.scanFiles;
    applySourceTabs();
    updateScanSelect();
    const meta = (state.sourcesMeta || []).find((item) => item.key === (payload.source || state.source));
    const desc = byId('log-source-desc');
    if (desc) {
      if (meta) {
        desc.textContent = `${meta.description || ''}${meta.detail ? ` · ${meta.detail}` : ''}`;
      } else {
        desc.textContent = `${sourceLabel(payload.source || state.source)}`;
      }
    }
    const pathEl = byId('log-path');
    if (pathEl) {
      const path = payload.path || (meta && meta.path) || '';
      pathEl.innerHTML = path
        ? `<svg class="icon log-path-icon" aria-hidden="true"><use href="#i-folder"/></svg><span class="log-path-text">当前文件：${htmlEscape(path)}</span>`
        : '<span class="log-path-text">当前来源尚未生成日志文件</span>';
      pathEl.title = path || '';
    }
  }

  function renderStats() {
    const bar = byId('log-stats-bar');
    if (!bar) return;
    const stats = state.stats || {};
    const loaded = Number(stats.loaded) || 0;
    const matched = Number(stats.matched) || 0;
    const timeActive = hasActiveTimeFilter();
    const filtersActive = Boolean(state.query || state.level || state.category || timeActive || state.scanFile);
    const countText = filtersActive
      ? `命中 <strong>${matched}</strong> 条 <span class="log-stats-sep">/</span> 载入 ${loaded} 条`
      : `显示 <strong>${matched}</strong> 条`;
    const parts = [`<span class="log-stats-main">${countText}</span>`];

    const byLevel = stats.by_level || {};
    const pills = LEVELS.filter((lv) => Number(byLevel[lv]) > 0).map((lv) => {
      const active = state.level === lv;
      return `<button type="button" class="log-stat-pill${active ? ' is-active' : ''}" data-level="${lv}" data-log-level-jump="${lv}" aria-pressed="${active ? 'true' : 'false'}" `
        + `title="点击只看${levelLabel(lv)}级别日志">${levelLabel(lv)} ${Number(byLevel[lv])}</button>`;
    });
    if (pills.length) parts.push(`<span class="log-stats-pills">${pills.join('')}</span>`);

    if (timeActive) {
      const pill = state.range === 'custom' ? describeTimeFilter() : (RANGE_LABELS[state.range] || '时间筛选');
      parts.push(`<button type="button" class="log-stat-chip is-filter is-clearable" data-log-clear-filter="time" title="点击清除时间筛选（${htmlEscape(describeTimeFilter())}）">时间：${htmlEscape(pill)}<svg class="icon" aria-hidden="true"><use href="#i-close"/></svg></button>`);
    }
    if (state.category) parts.push(`<button type="button" class="log-stat-chip is-filter is-clearable" data-log-clear-filter="category" title="点击清除分类筛选（${htmlEscape(state.category)}）">分类：${htmlEscape(state.category)}<svg class="icon" aria-hidden="true"><use href="#i-close"/></svg></button>`);
    if (filtersActive) parts.push('<button type="button" class="log-stat-reset" data-log-reset-filters="1" title="清除全部筛选条件">重置筛选</button>');
    const metaParts = [];
    if (stats.size) metaParts.push(`<span class="log-stat-chip" title="当前日志文件大小">${htmlEscape(formatBytes(stats.size))}</span>`);
    if (stats.mtime) metaParts.push(`<span class="log-stat-chip" title="日志文件最后更新于 ${htmlEscape(formatClock(stats.mtime))}">更新 ${htmlEscape(formatClock(stats.mtime))}</span>`);
    if (stats.truncated) metaParts.push('<span class="log-stats-note">文件较大，仅载入末尾</span>');
    if (Number(stats.parse_errors) > 0) metaParts.push(`<span class="log-stats-note">跳过 ${Number(stats.parse_errors)} 行异常</span>`);
    const liveActive = Boolean(state.live && state.started);
    metaParts.push(`<span class="log-stats-live${liveActive ? '' : ' is-paused'}">${liveActive ? '实时更新' : '实时已暂停'}</span>`);
    parts.push(`<span class="log-stats-meta">${metaParts.join('')}</span>`);
    bar.innerHTML = parts.join('');
  }

  function fieldValueText(value) {
    if (value == null) return '';
    if (typeof value === 'string') return value;
    if (typeof value === 'number' || typeof value === 'boolean') return String(value);
    try { return JSON.stringify(value); } catch { return String(value); }
  }

  function looksMono(key) {
    return /路径|进程|文件|命令行|哈希|SHA|PID|规则|批次|来源|模块|路径|命令|ID/i.test(String(key || ''));
  }

  function detailPairs(rec) {
    const fields = rec.fields && typeof rec.fields === 'object' ? rec.fields : {};
    const hasKey = (names) => names.some((name) => Object.prototype.hasOwnProperty.call(fields, name));
    const pairs = [];
    Object.keys(fields).forEach((key) => {
      const text = fieldValueText(fields[key]);
      if (text) pairs.push({ label: key, text, mono: looksMono(key) });
    });
    const basePairs = [
      ['进程', rec.process, ['进程', '操作进程', '进程名'], true],
      ['PID', rec.pid ? String(rec.pid) : '', ['PID', '进程ID'], true],
      ['路径', rec.path, ['路径', '文件路径'], true],
      ['规则', rec.rule, ['规则'], true],
      ['动作', rec.action, ['动作'], false],
      ['结论', rec.verdict, ['结论', '判定', '结果', '判定结果'], false],
    ];
    basePairs.forEach(([label, value, aliases, mono]) => {
      if (!value || hasKey(aliases)) return;
      pairs.push({ label, text: String(value), mono });
    });
    return pairs;
  }

  function detailRowHtml(pair, tokens) {
    const text = String(pair.text == null ? '' : pair.text);
    const long = text.length > 56 || /[\r\n]/.test(text);
    const label = htmlEscape(pair.label);
    const copyValue = encodeURIComponent(text);
    return `<div class="log-detail-row${long ? ' is-long' : ''}">`
      + `<span class="log-detail-key"><span class="log-detail-key-text">${label}</span>`
      + `<button class="log-field-copy" type="button" data-log-copy-field="${copyValue}" data-log-copy-label="${label}" title="复制「${label}」" aria-label="复制 ${label}">复制</button></span>`
      + `<span class="log-detail-val${pair.mono ? ' mono' : ''}">${highlight(text, tokens)}</span>`
      + '</div>';
  }

  function blockTarget(rec) {
    const fields = rec && rec.fields && typeof rec.fields === 'object' ? rec.fields : {};
    const preferred = ['拦截地址', '恶意地址', '远端地址', '外联地址', '目标地址', '地址', '域名', '网址', 'URL', '主机', 'address', 'domain', 'host', 'url'];
    for (const key of preferred) {
      if (fields[key]) return String(fields[key]).trim();
    }
    for (const key of Object.keys(fields)) {
      if (/地址|域名|网址|URL|主机|远端|外联|address|domain|host|url|remote|target/i.test(key) && fields[key]) return String(fields[key]).trim();
    }
    const raw = String((rec && (rec.raw || rec.detail)) || '');
    const url = raw.match(/https?:\/\/[^\s"'<>]+/i);
    if (url) return url[0];
    const host = raw.match(/\b[a-z0-9][a-z0-9.-]{2,}\.(?:com|cn|net|org|io|top|xyz|info|ru|cc|me|pw|biz|tk|site|online|club)(?::\d+)?\b/i);
    return host ? host[0] : '';
  }

  async function cancelAutoBlock(target) {
    const address = String(target || '').trim();
    if (!address) { notify('未识别到可取消的拦截地址', 'warn'); return; }
    const ok = await confirmAction(
      '取消自动拦截',
      `将取消「${address}」的自动拦截规则并记录一条放行；不会删除历史日志。确认继续？`,
      '取消自动拦截',
      false,
    );
    if (!ok) return;
    try {
      const result = await invokeApi('advanced_action', 'logs', 'cancel_auto_block', { address, add_allow: true });
      if (result && result.ok) {
        notify(`已取消自动拦截：${address}`);
        refresh({ force: true, silent: true });
      } else {
        notify(`取消失败：${(result && result.error) || '未找到对应的自动拦截规则'}`, 'warn');
      }
    } catch (error) {
      notify(`取消失败：${(error && error.message) || '未知错误'}`, 'warn');
    }
  }

  function buildExtraHtml(rec) {
    const tokens = state.tokens || [];
    const rows = detailPairs(rec).map((pair) => detailRowHtml(pair, tokens));
    const raw = rec.raw || rec.detail || rec.title || '';
    const rawBlock = raw ? '<pre class="log-raw">' + highlight(raw, tokens) + '</pre>' : '<p class="panel-note">该条日志没有可显示的原文。</p>';
    const target = blockTarget(rec);
    const blockActions = target
      ? '<div class="log-detail-actions"><button class="mini-btn log-unblock-btn" type="button" '
        + `data-log-cancel-block="${encodeURIComponent(target)}" title="取消「${htmlEscape(target)}」的自动拦截并加入放行">取消该地址自动拦截</button>`
        + '<span class="log-detail-action-hint">若弹窗或通知来自该地址的自动拦截，可在此一键取消并放行。</span></div>'
      : '';
    return (rows.length ? `<div class="log-detail-grid">${rows.join('')}</div>` : '')
      + '<div class="log-raw-head"><span>原始日志</span><span class="log-raw-actions">'
      + `<button class="mini-btn" type="button" data-log-copy-fields="${htmlEscape(rec.id)}">复制全部字段</button>`
      + `<button class="mini-btn" type="button" data-log-copy-raw="${htmlEscape(rec.id)}">复制原文</button>`
      + `<button class="mini-btn log-one-export-btn" type="button" data-log-export-one="${htmlEscape(rec.id)}" aria-haspopup="menu" aria-expanded="false" title="导出这条日志（CSV / TXT / HTML / JSON）">导出本条 ▾</button>`
      + '</span></div>'
      + rawBlock + blockActions;
  }

  function fillDetail(item, rec) {
    const extra = item.querySelector('.log-item-extra');
    if (!extra) return;
    if (!extra.dataset.filled) {
      extra.innerHTML = buildExtraHtml(rec);
      extra.dataset.filled = '1';
    }
    extra.hidden = false;
    item.classList.add('is-open');
    item.setAttribute('aria-expanded', 'true');
  }

  function recordSummary(rec, titleText) {
    const detail = String(rec.detail || '').replace(/\s+/g, ' ').trim();
    if (!detail || detail === titleText) return '';
    if (titleText.includes(detail)) return '';
    if (String(rec.detail || '').split(/\r?\n/).length > 2) return '';
    if (detail.length > 260) return '';
    return detail;
  }

  function recordCard(rec) {
    const tokens = state.tokens || [];
    const lv = normalizeLevel(rec.level);
    const id = String(rec.id || '');
    const timeText = rec.time || formatFullTime(rec);
    const titleText = rec.title || String(rec.raw || '').split('\n')[0] || '日志记录';
    const summary = recordSummary(rec, titleText);
    const categoryHtml = rec.category
      ? `<span class="log-item-category" title="分类：${htmlEscape(rec.category)}">${highlight(rec.category, tokens)}</span>`
      : '<span class="log-item-category"></span>';
    return `<article class="log-item${state.selected.has(id) ? ' is-picked' : ''}" data-id="${htmlEscape(id)}" data-level="${lv}" tabindex="0" role="button" aria-expanded="false">`
      + `<label class="log-item-pick" title="勾选这条日志"><input type="checkbox" data-log-pick="${htmlEscape(id)}"${state.selected.has(id) ? ' checked' : ''} aria-label="选择这条日志" /></label>`
      + '<span class="log-item-rail" aria-hidden="true"></span>'
      + '<div class="log-item-main">'
      + '<div class="log-item-head">'
      + `<span class="log-level-badge" data-level="${lv}">${levelLabel(lv)}</span>`
      + `<span class="log-item-time" title="${htmlEscape(formatFullTime(rec))}">${htmlEscape(timeText)}</span>`
      + categoryHtml
      + `<span class="log-item-title" title="${htmlEscape(titleText)}">${highlight(titleText, tokens)}</span>`
      + '</div>'
      + (summary ? `<div class="log-item-summary" title="${htmlEscape(summary)}">${highlight(summary, tokens)}</div>` : '')
      + '</div>'
      + '<button class="log-item-toggle" type="button" data-log-toggle="1" aria-label="展开日志详情" title="展开详情">'
      + '<span class="log-chevron" aria-hidden="true">›</span></button>'
      + '<div class="log-item-extra" hidden></div>'
      + '</article>';
  }

  function renderLoading() {
    const list = byId('log-list');
    if (list) {
      list.innerHTML = '<div class="log-loading-row"><span class="log-loading-dot" aria-hidden="true"></span>正在读取日志…</div>';
    }
    const bar = byId('log-stats-bar');
    if (bar) bar.textContent = '正在读取日志…';
  }

  function renderError(message) {
    const list = byId('log-list');
    if (!list) return;
    const text = String(message || '读取日志失败');
    list.innerHTML = '<div class="log-error-box" role="alert">'
      + '<div class="log-empty-icon"><svg class="icon"><use href="#i-shield-alert"/></svg></div>'
      + '<div class="log-empty-title">读取日志失败</div>'
      + `<p class="log-empty-text">${htmlEscape(text)}</p>`
      + '<div class="log-empty-actions">'
      + '<button class="btn btn-sm" type="button" data-log-retry="1"><svg class="icon"><use href="#i-refresh"/></svg>重新读取</button>'
      + '<button class="btn btn-sm" type="button" data-log-reset-filters="1"><svg class="icon"><use href="#i-close"/></svg>清空筛选后重试</button>'
      + '</div></div>';
    const bar = byId('log-stats-bar');
    if (bar) bar.textContent = `读取失败 · ${sourceLabel(state.source)}`;
    const jump = byId('log-jump-latest');
    if (jump) jump.hidden = true;
  }

  function renderEmpty(payload) {
    const list = byId('log-list');
    if (!list) return;
    const key = payload.source || state.source;
    const label = sourceLabel(key);
    const meta = (state.sourcesMeta || []).find((item) => item.key === key);
    const filtersActive = Boolean(state.query || state.level || state.category || hasActiveTimeFilter() || state.scanFile);
    const hasFile = Boolean(meta && meta.available);
    let title = '没有匹配的日志';
    let text = '当前筛选条件下没有结果，可以清空搜索词或调整级别、分类与时间范围。';
    if (!hasFile) {
      title = `暂无${label}`;
      const desc = (meta && meta.description) || '该来源尚未生成日志文件';
      const path = (payload && payload.path) || (meta && meta.path) || '';
      text = key === 'scan' && !(state.scanFiles || []).length
        ? '完成一次图形界面扫描后，逐文件扫描明细会出现在这里。'
        : `${desc}。${path ? `当前文件：${path}` : '该来源尚未生成日志文件。'}`;
    }
    const actions = [];
    if (filtersActive) actions.push('<button class="btn btn-sm" type="button" data-log-reset-filters="1"><svg class="icon"><use href="#i-close"/></svg>清空筛选</button>');
    if (!hasFile) {
      (state.sourcesMeta || []).filter((item) => item.available && item.key !== key).slice(0, 2).forEach((item) => {
        actions.push(`<button class="btn btn-sm" type="button" data-log-switch-source="${htmlEscape(item.key)}"><svg class="icon"><use href="#i-log"/></svg>查看${htmlEscape(item.label)}</button>`);
      });
    }
    actions.push('<button class="btn btn-sm" type="button" data-log-retry="1"><svg class="icon"><use href="#i-refresh"/></svg>重新读取</button>');
    list.innerHTML = '<div class="log-empty">'
      + '<div class="log-empty-icon"><svg class="icon"><use href="#i-log"/></svg></div>'
      + `<div class="log-empty-title">${htmlEscape(title)}</div>`
      + `<p class="log-empty-text">${htmlEscape(text)}</p>`
      + `<div class="log-empty-actions">${actions.join('')}</div>`
      + '</div>';
    const jump = byId('log-jump-latest');
    if (jump) jump.hidden = true;
  }

  function updateJumpButton() {
    const list = byId('log-list');
    const btn = byId('log-jump-latest');
    if (!list || !btn) return;
    btn.hidden = list.scrollTop < 160;
  }

  function renderRecords(payload, opts) {
    const list = byId('log-list');
    if (!list) return;
    closeExportOneMenu();
    const records = state.records || [];
    if (!records.length) {
      renderEmpty(payload);
      syncSelectUi();
      return;
    }
    let anchor = null;
    const preserve = Boolean(opts && (opts.silent || opts.preserveScroll) && list.scrollTop > 80);
    if (preserve) {
      const boxTop = list.getBoundingClientRect().top;
      const items = list.querySelectorAll('.log-item');
      for (const item of items) {
        const rect = item.getBoundingClientRect();
        if (rect.bottom > boxTop + 4) {
          anchor = { id: item.dataset.id, delta: rect.top - boxTop };
          break;
        }
      }
    }
    const ordered = orderedRecords(records);
    list.innerHTML = ordered.map(recordCard).join('');
    if (state.expanded.size) {
      for (const id of Array.from(state.expanded)) {
        if (!state.byId.has(id)) { state.expanded.delete(id); continue; }
        const item = findItemEl(list, id);
        if (item) fillDetail(item, state.byId.get(id));
      }
    }
    if (!preserve) {
      list.scrollTop = 0;
    } else if (anchor) {
      const item = findItemEl(list, anchor.id);
      if (item) {
        const boxTop = list.getBoundingClientRect().top;
        const delta = item.getBoundingClientRect().top - boxTop;
        list.scrollTop += (delta - anchor.delta);
      }
    }
    updateJumpButton();
    syncSelectUi();
  }

  function findItemEl(list, id) {
    if (!list) return null;
    const items = list.querySelectorAll('.log-item');
    for (const item of items) {
      if (item.dataset.id === id) return item;
    }
    return null;
  }

  function notify(message, tone) {
    showToast(message, tone);
  }

  function clearExportResult() {
    const el = byId('log-export-result');
    if (!el) return;
    el.hidden = true;
    el.classList.remove('is-error');
    el.innerHTML = '';
  }

  function showExportResult(ok, payload, message) {
    const el = byId('log-export-result');
    if (!el) return;
    el.hidden = false;
    el.classList.toggle('is-error', !ok);
    if (!ok) {
      el.innerHTML = `<span>导出失败：${htmlEscape(message || '未知错误')}</span>`;
      return;
    }
    const path = String((payload && payload.path) || '');
    const count = Number((payload && payload.count) || 0);
    const label = (payload && payload.label) || sourceLabel(state.source);
    const isBatch = Boolean(payload && payload.source === 'batch');
    const format = String((payload && payload.format) || '').toUpperCase();
    const mode = payload && payload.mode === 'zip' ? 'ZIP 包'
      : (payload && payload.mode === 'merged' ? '合并文件' : '');
    const bytes = Number((payload && payload.bytes) || 0);
    const sha = String((payload && payload.sha256) || '');
    const summary = `已导出 ${count} 条${isBatch ? ` · ${htmlEscape(label)}` : htmlEscape(label)}`
      + `${format ? ` · ${htmlEscape(format)}` : ''}${mode ? ` · ${htmlEscape(mode)}` : ''}`
      + `${bytes > 0 ? ` · ${htmlEscape(formatBytes(bytes))}` : ''}`;
    el.innerHTML = `<span>${summary} →</span>`
      + `<span class="log-export-path" title="${htmlEscape(path)}">${htmlEscape(path)}</span>`
      + `<button class="mini-btn" type="button" data-log-copy-path="${htmlEscape(path)}">复制路径</button>`
      + (sha
        ? `<span class="log-export-hash" title="SHA-256：${htmlEscape(sha)}">SHA-256 ${htmlEscape(sha.slice(0, 12))}…</span>`
          + `<button class="mini-btn" type="button" data-log-copy-hash="${htmlEscape(sha)}" title="复制完整 SHA-256 校验值">复制校验值</button>`
        : '');
  }

  function applyPayload(payload, opts) {
    state.lastPayload = payload;
    state.rev = payload.rev || '';
    state.tokens = Array.isArray(payload.tokens) ? payload.tokens : [];
    state.records = Array.isArray(payload.records) ? payload.records : [];
    state.stats = payload.stats || {};
    state.categories = Array.isArray(payload.categories) ? payload.categories : [];
    state.byId = new Map(state.records.map((rec) => [String(rec.id || ''), rec]));
    for (const id of Array.from(state.expanded)) {
      if (!state.byId.has(id)) state.expanded.delete(id);
    }
    if (state.selected.size) {
      state.selected = new Set([...state.selected].filter((id) => state.byId.has(id)));
    }
    applySourceMeta(payload);
    updateCategories();
    renderStats();
    renderRecords(payload, opts);
  }

  async function refresh(options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    if (!state.bound) { bindOnce(); syncControls(); }
    if (opts.force || opts.manual) state.rev = '';
    const seq = ++state.seq;
    const timeFilter = currentTimeFilter();
    const hasTime = Boolean(timeFilter.since > 0 || timeFilter.before > 0);
    const useRev = (opts.force || hasTime) ? '' : state.rev;
    const since = timeFilter.since;
    const before = timeFilter.before;
    const scanArg = state.source === 'scan' ? state.scanFile : '';
    const refreshBtn = byId('btn-log-refresh');
    const list = byId('log-list');
    if (refreshBtn) refreshBtn.classList.add('is-loading');
    if (list && !opts.silent) list.setAttribute('aria-busy', 'true');
    if (!state.lastPayload && !opts.silent) renderLoading();
    state.loading = true;
    try {
      const payload = await invokeApi('log_query', state.source, state.lines, state.query,
        state.level, state.category, since, before, scanArg, useRev);
      if (seq !== state.seq) return false;
      if (!payload || payload.ok === false) throw new Error((payload && payload.error) || '读取日志失败');
      if (!state.sourceTouched && !state.fallbackTried && Array.isArray(payload.sources)) {
        const cur = payload.sources.find((item) => item.key === state.source);
        if (cur && !cur.available) {
          const alt = payload.sources.find((item) => item.available && item.key !== state.source);
          if (alt) {
            state.fallbackTried = true;
            state.source = alt.key;
            state.category = '';
            state.scanFile = '';
            state.rev = '';
            state.loading = false;
            if (refreshBtn) refreshBtn.classList.remove('is-loading');
            if (list) list.removeAttribute('aria-busy');
            syncControls();
            applySourceTabs();
            updateScanSelect();
            savePrefs();
            return refresh({ force: true, silent: opts.silent, resetScroll: true });
          }
        }
        state.fallbackTried = true;
      }
      state.lastRefreshAt = Math.floor(Date.now() / 1000);
      if (payload.changed === false) {
        state.rev = payload.rev || state.rev;
        applySourceMeta(payload);
        renderStats();
        return true;
      }
      applyPayload(payload, opts);
      return true;
    } catch (error) {
      if (seq !== state.seq) return false;
      renderError((error && error.message) || String(error) || '读取日志失败');
      return false;
    } finally {
      if (seq === state.seq) {
        state.loading = false;
        if (refreshBtn) refreshBtn.classList.remove('is-loading');
        if (list) list.removeAttribute('aria-busy');
      }
    }
  }

  function reload(options = {}) {
    state.rev = '';
    return refresh(Object.assign({ force: true, resetScroll: true }, options));
  }

  function clearTimer() {
    if (state.timer) {
      clearInterval(state.timer);
      state.timer = null;
    }
  }

  function ensureTimer() {
    clearTimer();
    if (!state.started || !state.live) return;
    state.timer = setInterval(() => {
      if (!state.started || !state.live || document.hidden || state.loading || state.selecting) return;
      refresh({ silent: true });
    }, POLL_MS);
  }

  function ensureStarted(withRefresh) {
    const first = !state.bound;
    if (first) {
      bindOnce();
      const searchBox = document.querySelector('.log-search-box');
      if (searchBox && !searchBox.querySelector('.log-search-kbd')) {
        const kbd = document.createElement('kbd');
        kbd.className = 'log-search-kbd';
        kbd.setAttribute('aria-hidden', 'true');
        kbd.textContent = 'Ctrl+Shift+F';
        searchBox.appendChild(kbd);
      }
      const searchInput = byId('log-search');
      if (searchInput) searchInput.title = '按 Ctrl+Shift+F 快速聚焦搜索';
    }
    state.started = true;
    if (first) syncControls();
    applyWrap();
    ensureTimer();
    updateLiveIndicator();
    if (withRefresh) return refresh({ force: false });
    return Promise.resolve(true);
  }

  function start() {
    renderPresetRow();
    const started = ensureStarted(true);
    loadLogSettings(true);
    return started;
  }

  function stop() {
    state.started = false;
    clearTimer();
    if (state.queryTimer) {
      clearTimeout(state.queryTimer);
      state.queryTimer = null;
    }
    updateLiveIndicator();
  }

  function resetFilters() {
    state.query = '';
    state.level = '';
    state.category = '';
    state.range = '';
    state.customStart = '';
    state.customEnd = '';
    state.scanFile = '';
    if (state.queryTimer) { clearTimeout(state.queryTimer); state.queryTimer = null; }
    syncControls();
    const cat = byId('log-category');
    if (cat) cat.value = '';
    const scan = byId('log-scan-file');
    if (scan) scan.value = '';
    savePrefs();
    clearExportResult();
    return reload({ resetScroll: true });
  }

  function switchSource(key, opts = {}) {
    if (!SOURCE_META_DEFAULT.some((item) => item.key === key)) return Promise.resolve(false);
    if (key === state.source && !opts.force) return Promise.resolve(true);
    state.source = key;
    state.category = '';
    state.scanFile = '';
    state.rev = '';
    state.expanded.clear();
    state.selected.clear();
    state.fallbackTried = true;
    if (opts.user !== false) state.sourceTouched = true;
    if (state.queryTimer) { clearTimeout(state.queryTimer); state.queryTimer = null; }
    syncControls();
    applySourceTabs();
    updateScanSelect();
    const cat = byId('log-category');
    if (cat) { cat.value = ''; cat.dataset.sig = ''; }
    savePrefs();
    clearExportResult();
    return reload({ resetScroll: true });
  }

  function toggleExpanded(item) {
    if (!item || !item.dataset) return;
    const id = String(item.dataset.id || '');
    const rec = state.byId.get(id);
    if (!rec) return;
    const extra = item.querySelector('.log-item-extra');
    const toggle = item.querySelector('.log-item-toggle');
    if (state.expanded.has(id)) {
      state.expanded.delete(id);
      item.classList.remove('is-open');
      item.setAttribute('aria-expanded', 'false');
      if (extra) extra.hidden = true;
      if (toggle) toggle.setAttribute('aria-label', '展开日志详情');
    } else {
      state.expanded.add(id);
      fillDetail(item, rec);
      item.setAttribute('aria-expanded', 'true');
      if (toggle) toggle.setAttribute('aria-label', '收起日志详情');
    }
  }

  /* ---------------- 日志批量导出：选择模式 ---------------- */
  /* 导出按钮文案随选择模式变化：选择模式下导出所选，否则导出当前筛选全部 */
  function exportButtonLabel() {
    if (!state.selecting) return '导出';
    const count = state.selected.size;
    return count > 0 ? `导出所选（${count}）` : '导出所选';
  }

  function syncSelectUi() {
    const center = byId('log-center');
    if (center) center.classList.toggle('is-select-mode', Boolean(state.selecting));
    const bar = byId('log-select-bar');
    if (bar) bar.hidden = !state.selecting;
    const btn = byId('btn-log-select');
    if (btn) {
      const active = Boolean(state.selecting);
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      const label = btn.querySelector('span');
      if (label) label.textContent = active ? '选择中' : '选择';
    }
    const total = (state.records || []).length;
    const info = byId('log-select-info');
    if (info) info.textContent = `已选 ${state.selected.size} 条 / 当前 ${total} 条`;
    // 导出按钮在选择模式下切换为「导出所选（N）」，不另设第二个导出入口
    const expBtn = byId('btn-log-export');
    if (expBtn && !expBtn.classList.contains('is-loading')) {
      const expLabel = expBtn.querySelector('span');
      if (expLabel) expLabel.textContent = exportButtonLabel();
      expBtn.title = state.selecting
        ? (state.selected.size > 0
          ? `把已选的 ${state.selected.size} 条日志导出为文件`
          : '请先勾选要导出的日志，再点这里导出所选')
        : '导出当前筛选结果到所选目录';
    }
    const list = byId('log-list');
    if (list) {
      list.querySelectorAll('.log-item').forEach((item) => {
        const id = String(item.dataset.id || '');
        const picked = state.selected.has(id);
        item.classList.toggle('is-picked', picked);
        const box = item.querySelector('[data-log-pick]');
        if (box) box.checked = picked;
      });
    }
  }

  function setSelecting(on) {
    const next = Boolean(on);
    if (!next) state.selected.clear();
    state.selecting = next;
    syncSelectUi();
    if (next && !(state.records || []).length) notify('当前没有可勾选的日志', 'warn');
  }

  function toggleRecordSelected(id, checked) {
    const key = String(id || '');
    if (!key) return;
    const next = checked === undefined ? !state.selected.has(key) : Boolean(checked);
    if (next) state.selected.add(key); else state.selected.delete(key);
    syncSelectUi();
  }

  function recordRawText(rec) {
    if (!rec) return '';
    if (rec.raw) return String(rec.raw);
    return `[${rec.time || '—'}] [${levelLabel(rec.level)}] ${rec.title || ''}${rec.detail ? `\n${rec.detail}` : ''}`;
  }

  async function copyString(text, okMessage) {
    if (!text) { notify('没有可复制的内容', 'warn'); return false; }
    try {
      const copyFn = (typeof window.copyText === 'function' && window.copyText)
        || (typeof bridge().copyText === 'function' ? bridge().copyText : null);
      if (copyFn) {
        await copyFn(text, okMessage || '已复制');
        return true;
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        notify(okMessage || '已复制');
        return true;
      }
      notify('当前环境不支持自动复制', 'warn');
      return false;
    } catch (error) {
      notify(`复制失败：${(error && error.message) || '未知错误'}`, 'warn');
      return false;
    }
  }

  function copyRecordRaw(id) {
    const rec = state.byId.get(String(id));
    if (!rec) return Promise.resolve(false);
    return copyString(recordRawText(rec), '已复制日志原文');
  }

  function copyRecordFields(id) {
    const rec = state.byId.get(String(id));
    if (!rec) return Promise.resolve(false);
    const text = detailPairs(rec).map((pair) => `${pair.label}：${pair.text}`).join('\n');
    return copyString(text, '已复制全部字段');
  }

  function copyVisible() {
    const ordered = orderedRecords(state.records);
    if (!ordered.length) {
      notify('当前没有可复制的日志', 'warn');
      return Promise.resolve(false);
    }
    const orderText = state.order === 'asc' ? '最早在前' : '最新在前';
    const header = `# DreamAV 日志 · ${sourceLabel(state.source)}（${ordered.length} 条，${orderText}）`;
    const text = [header].concat(ordered.map(recordRawText)).join('\n\n');
    return copyString(text, `已复制 ${ordered.length} 条日志`);
  }

  let exportOneMenu = null;
  let exportOneAnchor = null;
  let exportOneDocHandler = null;

  function closeExportOneMenu() {
    if (exportOneAnchor) exportOneAnchor.setAttribute('aria-expanded', 'false');
    if (exportOneMenu) exportOneMenu.remove();
    if (exportOneDocHandler) {
      document.removeEventListener('click', exportOneDocHandler, true);
      exportOneDocHandler = null;
    }
    exportOneMenu = null;
    exportOneAnchor = null;
  }

  function openExportOneMenu(anchor, recordId) {
    if (!anchor || !recordId) return;
    const same = exportOneAnchor === anchor && exportOneMenu;
    closeExportOneMenu();
    if (same) return;
    const menu = document.createElement('div');
    menu.className = 'trace-export-menu log-one-export-menu';
    menu.setAttribute('role', 'menu');
    menu.dataset.recordId = recordId;
    menu.innerHTML = EXPORT_FORMAT_ITEMS
      .map(([fmt, desc]) => `<button type="button" role="menuitem" data-export-one-fmt="${fmt}"><b>${fmt.toUpperCase()}</b><span>${desc}</span></button>`)
      .join('');
    menu.style.position = 'fixed';
    menu.style.zIndex = '3000';
    menu.style.right = 'auto';
    menu.style.top = '0';
    menu.style.left = '0';
    menu.style.visibility = 'hidden';
    menu.hidden = false;
    document.body.appendChild(menu);
    const rect = anchor.getBoundingClientRect();
    const mw = menu.offsetWidth || 236;
    const mh = menu.offsetHeight || 180;
    let left = rect.right - mw;
    if (left + mw > window.innerWidth - 8) left = Math.max(8, window.innerWidth - mw - 8);
    if (left < 8) left = 8;
    let top = rect.bottom + 6;
    if (top + mh > window.innerHeight - 8) top = Math.max(8, rect.top - mh - 6);
    menu.style.left = `${Math.round(left)}px`;
    menu.style.top = `${Math.round(top)}px`;
    menu.style.visibility = '';
    exportOneMenu = menu;
    exportOneAnchor = anchor;
    anchor.setAttribute('aria-expanded', 'true');
    menu.addEventListener('click', (event) => {
      const item = event.target.closest('[data-export-one-fmt]');
      if (!item) return;
      const fmt = String(item.dataset.exportOneFmt || 'txt');
      const id = menu.dataset.recordId || '';
      closeExportOneMenu();
      exportLogs(fmt, { recordId: id });
    });
    exportOneDocHandler = (event) => {
      if (!exportOneMenu) return;
      if (exportOneMenu.contains(event.target)) return;
      if (exportOneAnchor && exportOneAnchor.contains(event.target)) return; // 交给按钮自己切换
      closeExportOneMenu();
    };
    document.addEventListener('click', exportOneDocHandler, true);
  }

  /* 统一导出入口（全部 / 所选 / 单条共用一套目录选择、调用与提示）：
     opts.recordId 有值 → 导出该单条；否则选择模式 → 导出所选；否则 → 导出当前筛选全部 */
  async function exportLogs(fmt = 'txt', opts = {}) {
    if (state.exporting) return;
    const recordId = String(opts.recordId || '').trim();
    const mode = recordId ? 'one' : (state.selecting ? 'selected' : 'all');
    const picked = mode === 'selected'
      ? (state.records || []).slice().reverse().filter((rec) => state.selected.has(String(rec.id || '')))
      : [];
    if (mode === 'selected' && !picked.length) { notify('请先勾选要导出的日志', 'warn'); return; }
    if (mode === 'all' && !(state.records || []).length) {
      notify('当前筛选条件下没有可导出的日志', 'warn');
      return;
    }
    state.exporting = true;
    const btn = byId('btn-log-export');
    const label = btn ? btn.querySelector('span') : null;
    if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
    if (label) label.textContent = '导出中…';
    try {
      let directory = '';
      const hasHost = Boolean(window.chrome && window.chrome.webview);
      if (hasHost) {
        // 桌面宿主有目录选择框：用户取消（返回空）就直接中止
        let pickedDirs = [];
        try {
          pickedDirs = await invokeApi('pick_folders');
        } catch { pickedDirs = []; }
        if (!Array.isArray(pickedDirs) || !pickedDirs.length) return;
        directory = pickedDirs[0];
      }
      const timeFilter = currentTimeFilter();
      const scanArg = state.source === 'scan' ? state.scanFile : '';
      const pickedFormat = String(fmt || '').toLowerCase();
      const format = EXPORT_FORMATS.includes(pickedFormat)
        ? pickedFormat
        : (EXPORT_FORMATS.includes(state.exportFormat) ? state.exportFormat : 'txt');
      const ids = mode === 'selected'
        ? picked.map((rec) => String(rec.id || '')).filter(Boolean)
        : [];
      const result = await invokeApi('log_export', state.source, state.lines, state.query,
        state.level, state.category, timeFilter.since, timeFilter.before, scanArg, format,
        directory, recordId, ids);
      if (!result || result.ok === false) throw new Error((result && result.error) || '导出失败');
      showExportResult(true, result);
      const upper = format.toUpperCase();
      notify(mode === 'one'
        ? `已导出单条日志（${upper}）`
        : (mode === 'selected'
          ? `已导出所选 ${Number(result.count) || picked.length} 条日志（${upper}）`
          : `日志已导出（${upper}，${Number(result.count) || 0} 条）`));
    } catch (error) {
      const message = (error && error.message) || String(error) || '导出失败';
      showExportResult(false, null, message);
      notify(mode === 'one'
        ? `导出单条日志失败：${message}`
        : (mode === 'selected' ? `导出所选日志失败：${message}` : `导出失败：${message}`), 'warn');
    } finally {
      state.exporting = false;
      if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
      if (label) label.textContent = exportButtonLabel();
    }
  }

  function batchFilterHint() {
    const parts = [`每源最多 ${state.lines} 条`];
    if (state.query) parts.push(`关键词「${String(state.query).slice(0, 48)}」`);
    if (state.level) parts.push(`级别：${levelLabel(state.level)}${state.level === 'error' ? '（含严重）' : ''}`);
    if (state.category) parts.push(`分类：${state.category}`);
    if (hasActiveTimeFilter()) parts.push(`时间：${describeTimeFilter()}`);
    if (state.source === 'scan' || state.scanFile) parts.push(`扫描批次：${state.scanFile || '最新批次'}`);
    return `沿用当前筛选条件：${parts.join(' · ')}`;
  }

  function renderBatchSources() {
    const box = byId('log-batch-sources');
    if (!box) return;
    const sources = (state.sourcesMeta || []).length
      ? state.sourcesMeta
      : SOURCE_META_DEFAULT.map((item) => ({ ...item, available: true, size: 0 }));
    const selectable = new Set(sources.filter((item) => item.available !== false).map((item) => item.key));
    Array.from(state.batchSources).forEach((key) => { if (!selectable.has(key)) state.batchSources.delete(key); });
    box.innerHTML = sources.map((item) => {
      const available = item.available !== false;
      const checked = available && state.batchSources.has(item.key);
      const sizeText = item.size > 0 ? formatBytes(item.size)
        : (item.exists === false ? '暂无日志' : (item.exists === true ? '已清空' : '大小未知'));
      const desc = item.description || item.label || item.key;
      return `<label class="log-batch-source${available ? '' : ' is-disabled'}" title="${htmlEscape(desc)}">`
        + `<input type="checkbox" data-log-batch-source="${htmlEscape(item.key)}" value="${htmlEscape(item.key)}"${checked ? ' checked' : ''}${available ? '' : ' disabled'} />`
        + `<span class="log-batch-source-main"><span class="log-batch-source-name">${htmlEscape(item.label || item.key)}</span>`
        + `<span class="log-batch-source-meta">${htmlEscape(sizeText)}</span></span></label>`;
    }).join('');
    updateBatchConfirmState();
  }

  function updateBatchConfirmState() {
    const box = byId('log-batch-sources');
    const total = box ? box.querySelectorAll('[data-log-batch-source]:not(:disabled)').length : 0;
    const selected = state.batchSources.size;
    const countEl = byId('log-batch-count');
    if (countEl) countEl.textContent = selected ? `已选 ${selected} / 可选 ${total} 个来源` : `未选择来源（可选 ${total} 个）`;
    const confirm = byId('btn-log-batch-confirm');
    if (confirm) {
      confirm.disabled = state.batchBusy || selected === 0;
      const span = confirm.querySelector('span');
      if (span) span.textContent = state.batchBusy ? '批量导出中…' : '开始批量导出';
    }
  }

  async function loadExportHistory() {
    const box = byId('log-batch-history');
    if (!box) return;
    box.innerHTML = '<div class="log-batch-empty">正在读取导出记录…</div>';
    try {
      const result = await invokeApi('log_export_history', 12);
      if (!result || result.ok === false) throw new Error((result && result.error) || '读取失败');
      const modal = byId('log-batch-modal');
      if (!modal || modal.hidden) return;
      const items = Array.isArray(result.items) ? result.items : [];
      if (!items.length) {
        box.innerHTML = '<div class="log-batch-empty">暂无导出记录</div>';
        return;
      }
      box.innerHTML = items.map((item) => {
        const isBatch = item.kind === 'batch';
        const modeText = item.mode === 'zip' ? 'ZIP' : (item.mode === 'merged' ? '合并' : '');
        const kindText = isBatch ? `批量${modeText ? ` · ${modeText}` : ''}` : '单条';
        const title = isBatch
          ? `${(item.sources || []).length} 个来源`
          : (item.label || item.source || '日志');
        const meta = `${kindText} · ${String(item.format || '').toUpperCase()} · ${Number(item.count) || 0} 条`
          + `${item.bytes ? ` · ${formatBytes(item.bytes)}` : ''}${item.exists === false ? ' · 文件已不存在' : ''}`;
        const timeText = item.generated_at ? ` · ${item.generated_at}` : '';
        const path = String(item.path || '');
        return `<div class="log-batch-history-row${item.exists === false ? ' is-missing' : ''}">`
          + `<div class="log-batch-history-main"><span class="log-batch-history-name" title="${htmlEscape(path)}">${htmlEscape(title)}</span>`
          + `<span class="log-batch-history-meta">${htmlEscape(meta + timeText)}</span>`
          + `<span class="log-batch-history-path" title="${htmlEscape(path)}">${htmlEscape(path)}</span></div>`
          + `<button class="mini-btn" type="button" data-log-copy-path="${htmlEscape(path)}" title="复制导出路径">复制路径</button>`
          + '</div>';
      }).join('');
    } catch {
      const modal = byId('log-batch-modal');
      if (modal && !modal.hidden) box.innerHTML = '<div class="log-batch-empty">读取导出记录失败</div>';
    }
  }

  function openBatchModal() {
    if (state.batchBusy) return;
    const modal = byId('log-batch-modal');
    if (!modal) return;
    const sources = (state.sourcesMeta || []).length
      ? state.sourcesMeta
      : SOURCE_META_DEFAULT.map((item) => ({ ...item, available: true, size: 0 }));
    const availableKeys = sources.filter((item) => item.available !== false).map((item) => item.key);
    state.batchSources = new Set(availableKeys.length ? availableKeys : [state.source]);
    const formatSelect = byId('log-batch-format');
    if (formatSelect) formatSelect.value = EXPORT_FORMATS.includes(state.exportFormat) ? state.exportFormat : 'txt';
    const merged = byId('log-batch-merged');
    if (merged) merged.checked = false;
    const hint = byId('log-batch-filter-hint');
    if (hint) hint.textContent = batchFilterHint();
    const error = byId('log-batch-error');
    if (error) { error.hidden = true; error.textContent = ''; }
    renderBatchSources();
    modal.hidden = false;
    loadExportHistory();
    const confirm = byId('btn-log-batch-confirm');
    if (confirm && !confirm.disabled) { try { confirm.focus(); } catch { /* 忽略 */ } }
  }

  function closeBatchModal() {
    if (state.batchBusy) return;
    const modal = byId('log-batch-modal');
    if (modal) modal.hidden = true;
  }

  async function submitBatchExport() {
    if (state.batchBusy) return;
    const box = byId('log-batch-sources');
    const selected = [];
    box?.querySelectorAll('[data-log-batch-source]').forEach((input) => {
      if (input.checked && !input.disabled) selected.push(String(input.dataset.logBatchSource || ''));
    });
    const error = byId('log-batch-error');
    const showError = (message) => {
      if (!error) return;
      error.hidden = !message;
      error.textContent = message || '';
    };
    if (!selected.length) {
      showError('请至少选择一个有日志的来源');
      return;
    }
    const formatValue = String((byId('log-batch-format') || {}).value || 'txt');
    const format = EXPORT_FORMATS.includes(formatValue) ? formatValue : 'txt';
    const merged = Boolean((byId('log-batch-merged') || {}).checked);
    state.batchBusy = true;
    updateBatchConfirmState();
    showError('');
    try {
      const timeFilter = currentTimeFilter();
      const result = await invokeApi('log_export_batch', selected, state.lines, state.query,
        state.level, state.category, timeFilter.since, timeFilter.before, state.scanFile || '', format, merged);
      if (!result || result.ok === false) throw new Error((result && result.error) || '批量导出失败');
      state.batchBusy = false;
      updateBatchConfirmState();
      closeBatchModal();
      showExportResult(true, result);
      notify(`批量导出完成（${Number(result.count) || 0} 条 · ${selected.length} 个来源）`);
    } catch (err) {
      const message = (err && err.message) || String(err) || '批量导出失败';
      showError(message);
      notify(`批量导出失败：${message}`, 'warn');
    } finally {
      state.batchBusy = false;
      updateBatchConfirmState();
    }
  }

  async function clearCurrent() {
    const key = state.source;
    const label = sourceLabel(key);
    const meta = (state.sourcesMeta || []).find((item) => item.key === key);
    const files = state.scanFiles || [];
    if (key === 'scan') {
      if (!files.length) { notify('暂无可清空的扫描日志', 'warn'); return; }
    } else if (!meta || !meta.exists) {
      notify(`当前${label}尚未生成日志文件`, 'warn');
      return;
    }
    const scanName = key === 'scan' ? (state.scanFile || (files[0] && files[0].name) || '') : '';
    const title = `清空${label}${scanName ? `（${scanName}）` : ''}`;
    const message = '将清空当前来源的日志文件及轮转备份，操作不可恢复。';
    let confirmed = false;
    confirmed = await confirmAction(title, message, '清空日志', true);
    if (!confirmed) return;
    const btn = byId('btn-log-clear');
    const btnLabel = btn ? btn.querySelector('span') : null;
    if (btn) btn.disabled = true;
    if (btnLabel) btnLabel.textContent = '清空中…';
    try {
      const result = await invokeApi('clear_log', key, scanName);
      if (!result || result.ok === false) throw new Error((result && result.error) || '清空日志失败');
      const freed = Number(result.freed) || 0;
      notify(`已清空${label}${freed > 0 ? `，释放 ${formatBytes(freed)}` : ''}`);
      state.expanded.clear();
      state.rev = '';
      state.category = '';
      clearExportResult();
      await reload({ resetScroll: true });
      loadLogSettings(true);
    } catch (error) {
      notify(`清空失败：${(error && error.message) || '未知错误'}`, 'warn');
    } finally {
      if (btn) btn.disabled = false;
      if (btnLabel) btnLabel.textContent = '清空';
    }
  }

  function updateSettingsLabel() {
    const label = byId('btn-log-settings-label');
    if (!label) return;
    const settings = state.settings;
    label.textContent = settings && settings.max_total_mb ? `日志 ${settings.max_total_mb} MB` : '日志大小';
  }

  async function loadLogSettings(force) {
    if (state.settings && !force) {
      updateSettingsLabel();
      return state.settings;
    }
    try {
      const result = await invokeApi('log_settings');
      if (result && result.ok !== false) {
        state.settings = result;
        updateSettingsLabel();
        return result;
      }
    } catch { /* 设置读取失败不阻塞日志主流程 */ }
    return state.settings;
  }

  function syncSizeSelection() {
    const input = byId('log-size-input');
    const value = input ? Number(input.value) : NaN;
    if (input) {
      const raw = String(input.value || '').trim();
      const min = Number(input.min) || MIN_SIZE_MB;
      const max = Number(input.max) || MAX_SIZE_MB;
      const invalid = Boolean(raw) && (!Number.isInteger(value) || value < min || value > max);
      input.classList.toggle('is-invalid', invalid);
      if (raw) input.setAttribute('aria-invalid', invalid ? 'true' : 'false');
      else input.removeAttribute('aria-invalid');
    }
    const presets = byId('log-size-presets');
    if (!presets) return;
    presets.querySelectorAll('[data-log-size-preset]').forEach((btn) => {
      const mb = Number(btn.dataset.logSizePreset);
      btn.classList.toggle('is-active', Number.isInteger(value) && value === mb);
    });
  }

  function renderSettingsModal(settings) {
    if (settings) state.settings = settings;
    const s = state.settings || {};
    const usage = s.usage || {};
    const total = Number(usage.total_bytes) || 0;
    const limitMb = Number(s.max_total_mb) || 0;
    const limitBytes = limitMb * 1048576;
    const valueEl = byId('log-usage-value');
    if (valueEl) valueEl.textContent = `${formatBytes(total)} / ${limitMb} MB`;
    const bar = byId('log-usage-bar');
    const track = bar ? bar.parentElement : null;
    const pct = limitBytes > 0 ? Math.min(100, Math.max(0, Math.round((total / limitBytes) * 100))) : 0;
    if (bar) bar.style.width = `${pct}%`;
    if (track) {
      track.classList.toggle('is-high', pct >= 85 && pct < 100);
      track.classList.toggle('is-over', pct >= 100);
    }
    const sourcesEl = byId('log-usage-sources');
    if (sourcesEl && Array.isArray(usage.sources)) {
      sourcesEl.innerHTML = usage.sources.map((item) => (
        `<div class="log-usage-source"><span>${htmlEscape(item.label || item.key)}</span>`
        + `<span>${htmlEscape(formatBytes(item.bytes))}</span></div>`
      )).join('');
    }
    const presetsEl = byId('log-size-presets');
    if (presetsEl) {
      const presets = Array.isArray(s.presets_mb) && s.presets_mb.length ? s.presets_mb : DEFAULT_SIZE_PRESETS;
      const sig = presets.join(',');
      if (presetsEl.dataset.sig !== sig) {
        presetsEl.dataset.sig = sig;
        presetsEl.innerHTML = presets.map((mb) => (
          `<button type="button" class="log-size-preset" data-log-size-preset="${Number(mb)}">${Number(mb)} MB</button>`
        )).join('');
      }
    }
    const input = byId('log-size-input');
    if (input) {
      input.min = String(Number(s.min_mb) || MIN_SIZE_MB);
      input.max = String(Number(s.max_mb) || MAX_SIZE_MB);
      if (document.activeElement !== input && limitMb > 0) input.value = String(limitMb);
    }
    syncSizeSelection();
  }

  function openSettingsModal() {
    const modal = byId('log-settings-modal');
    if (!modal) return;
    modal.hidden = false;
    const input = byId('log-size-input');
    if (state.settings) {
      renderSettingsModal(state.settings);
      if (input) input.value = String(state.settings.max_total_mb || '');
    } else {
      const valueEl = byId('log-usage-value');
      if (valueEl) valueEl.textContent = '读取中…';
    }
    loadLogSettings(true).then((settings) => {
      if (!settings || modal.hidden) return;
      if (input) input.value = String(settings.max_total_mb || '');
      renderSettingsModal(settings);
      if (input) { try { input.focus(); input.select(); } catch { /* 忽略聚焦失败 */ } }
    });
    setTimeout(() => {
      if (input && !modal.hidden) { try { input.focus(); input.select(); } catch { /* 忽略 */ } }
    }, 0);
  }

  function closeSettingsModal() {
    const modal = byId('log-settings-modal');
    if (modal) modal.hidden = true;
    const input = byId('log-size-input');
    if (input && state.settings) input.value = String(state.settings.max_total_mb || '');
    syncSizeSelection();
  }

  async function saveLogSettings() {
    if (state.settingsBusy) return;
    const input = byId('log-size-input');
    const raw = String(input ? input.value : '').trim();
    const value = Number(raw);
    if (!raw || !Number.isInteger(value) || value < MIN_SIZE_MB || value > MAX_SIZE_MB) {
      if (input) input.classList.add('is-invalid');
      notify(`请输入 ${MIN_SIZE_MB}–${MAX_SIZE_MB} 之间的整数（单位 MB）`, 'warn');
      if (input) { try { input.focus(); input.select(); } catch { /* 忽略 */ } }
      return;
    }
    const btn = byId('btn-log-size-save');
    const label = btn ? btn.textContent : '';
    state.settingsBusy = true;
    if (btn) { btn.disabled = true; btn.textContent = '保存中…'; }
    try {
      const result = await invokeApi('set_log_settings', value);
      if (!result || result.ok === false) throw new Error((result && result.error) || '保存日志大小设置失败');
      state.settings = result;
      updateSettingsLabel();
      renderSettingsModal(result);
      closeSettingsModal();
      const freed = Number(result.freed) || 0;
      notify(`日志大小上限已设为 ${result.max_total_mb} MB${freed > 0 ? `，释放 ${formatBytes(freed)}` : ''}`);
      state.rev = '';
      clearExportResult();
      await reload({ resetScroll: true, silent: false });
    } catch (error) {
      notify(`保存失败：${(error && error.message) || '未知错误'}`, 'warn');
    } finally {
      state.settingsBusy = false;
      if (btn) { btn.disabled = false; btn.textContent = label || '保存设置'; }
    }
  }

  async function clearAllLogs() {
    if (state.settingsBusy) return;
    const confirmed = await confirmAction(
      '清空全部日志',
      '将清空安全日志、主动防御、运行日志、扫描日志、操作审计和网络控制的全部记录与轮转备份，操作不可恢复。',
      '清空全部', true,
    );
    if (!confirmed) return;
    const btn = byId('btn-log-clear-all');
    const label = btn ? btn.querySelector('span') : null;
    state.settingsBusy = true;
    if (btn) btn.disabled = true;
    if (label) label.textContent = '清空中…';
    try {
      const result = await invokeApi('clear_log', 'all');
      if (!result || result.ok === false) throw new Error((result && result.error) || '清空全部日志失败');
      const freed = Number(result.freed) || 0;
      notify(`已清空全部日志${freed > 0 ? `，释放 ${formatBytes(freed)}` : ''}`);
      state.expanded.clear();
      state.rev = '';
      state.category = '';
      clearExportResult();
      const settings = await loadLogSettings(true);
      if (settings) renderSettingsModal(settings);
      await reload({ resetScroll: true });
    } catch (error) {
      notify(`清空失败：${(error && error.message) || '未知错误'}`, 'warn');
    } finally {
      state.settingsBusy = false;
      if (btn) btn.disabled = false;
      if (label) label.textContent = '清空全部日志';
    }
  }

  async function focus(payload) {
    const data = payload && typeof payload === 'object' ? payload : {};
    const nextSource = SOURCE_META_DEFAULT.some((item) => item.key === data.source) ? data.source : state.source;
    if (!state.bound) bindOnce();
    if (!state.started) await ensureStarted(false);
    else ensureTimer();
    state.source = nextSource;
    state.sourceTouched = true;
    state.fallbackTried = true;
    state.category = '';
    state.scanFile = '';
    state.level = '';
    state.range = '';
    state.customStart = '';
    state.customEnd = '';
    state.query = String(data.query || '').trim();
    state.rev = '';
    state.expanded.clear();
    if (data.record_id) state.expanded.add(String(data.record_id));
    if (state.queryTimer) { clearTimeout(state.queryTimer); state.queryTimer = null; }
    const cat = byId('log-category');
    if (cat) { cat.value = ''; cat.dataset.sig = ''; }
    syncControls();
    applySourceTabs();
    updateScanSelect();
    savePrefs();
    clearExportResult();
    await reload({ resetScroll: true, silent: false });
    const recordId = String(data.record_id || '');
    if (recordId) {
      const list = byId('log-list');
      const item = findItemEl(list, recordId);
      if (item) {
        if (!item.classList.contains('is-open')) toggleExpanded(item);
        try { item.scrollIntoView({ block: 'center' }); } catch { /* 忽略滚动失败 */ }
        item.classList.add('is-focus-flash');
        setTimeout(() => item.classList.remove('is-focus-flash'), 1600);
      } else {
        notify('未在当前日志窗口中找到该条记录', 'warn');
      }
    }
    return true;
  }

  function focusSearch() {
    const input = byId('log-search');
    if (!input) return;
    try { input.focus({ preventScroll: false }); input.select(); } catch { input.focus(); }
  }

  function isPanelOpen() {
    const view = document.querySelector('.panel-view-log');
    return Boolean(view && !view.hidden);
  }

  function clearSearch() {
    const search = byId('log-search');
    if (search) { search.value = ''; search.focus(); }
    const clear = byId('log-search-clear');
    if (clear) clear.hidden = true;
    if (state.queryTimer) { clearTimeout(state.queryTimer); state.queryTimer = null; }
    if (!state.query) return Promise.resolve(false);
    state.query = '';
    state.rev = '';
    clearExportResult();
    return refresh({ force: true, resetScroll: true });
  }

  function bindPresetEvents() {
    const row = byId('log-preset-row');
    if (!row) return;
    row.addEventListener('click', (event) => {
      const applyBtn = event.target.closest('[data-log-preset-apply]');
      if (applyBtn) { void applyLogPreset(applyBtn.dataset.logPresetApply || ''); return; }
      const delBtn = event.target.closest('[data-log-preset-del]');
      if (delBtn) {
        event.preventDefault();
        event.stopPropagation();
        deleteLogPreset(delBtn.dataset.logPresetDel || '');
        return;
      }
      if (event.target.closest('#log-preset-save')) { event.preventDefault(); openPresetForm(); return; }
      if (event.target.closest('#log-preset-cancel')) { event.preventDefault(); closePresetForm(); }
    });
    const form = byId('log-preset-form');
    form?.addEventListener('submit', (event) => {
      event.preventDefault();
      submitPresetForm();
    });
    const input = byId('log-preset-name');
    input?.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        closePresetForm();
      }
    });
  }

  function bindOnce() {
    if (state.bound) return;
    state.bound = true;
    bindPresetEvents();
    renderPresetRow();

    const tabs = byId('log-source-tabs');
    if (tabs) {
      tabs.addEventListener('click', (event) => {
        const btn = event.target.closest('[data-log-source]');
        if (!btn) return;
        switchSource(btn.dataset.logSource, { user: true });
      });
    }

    const search = byId('log-search');
    if (search) {
      search.addEventListener('input', () => {
        const clearBtn = byId('log-search-clear');
        if (clearBtn) clearBtn.hidden = !search.value;
        if (state.queryTimer) clearTimeout(state.queryTimer);
        state.queryTimer = setTimeout(() => {
          state.queryTimer = null;
          const next = search.value.trim();
          if (next === state.query) return;
          state.query = next;
          state.rev = '';
          clearExportResult();
          refresh({ force: true, resetScroll: true });
        }, QUERY_DEBOUNCE_MS);
      });
      search.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') {
          event.preventDefault();
          if (state.queryTimer) { clearTimeout(state.queryTimer); state.queryTimer = null; }
          const next = search.value.trim();
          state.query = next;
          state.rev = '';
          clearExportResult();
          refresh({ force: true, resetScroll: true });
        } else if (event.key === 'Escape' && search.value) {
          event.preventDefault();
          clearSearch();
        }
      });
    }
    byId('log-search-clear')?.addEventListener('click', () => { clearSearch(); });

    const level = byId('log-level');
    level?.addEventListener('change', () => {
      const value = String(level.value || '');
      state.level = VALID_LEVELS.includes(value) ? value : '';
      state.rev = '';
      savePrefs();
      clearExportResult();
      refresh({ force: true, resetScroll: true });
    });
    const category = byId('log-category');
    category?.addEventListener('change', () => {
      state.category = String(category.value || '');
      state.rev = '';
      clearExportResult();
      refresh({ force: true, resetScroll: true });
    });
    const range = byId('log-range');
    range?.addEventListener('change', () => {
      const value = String(range.value || '');
      state.range = Object.prototype.hasOwnProperty.call(RANGE_LABELS, value) ? value : '';
      state.rev = '';
      savePrefs();
      clearExportResult();
      if (state.range === 'custom') {
        ensureCustomTimeDefaults();
        syncControls();
        setTimeHint('选择起止时间后点击“应用”', false);
        refresh({ force: true, resetScroll: true });
        const startInput = byId('log-time-start');
        if (startInput) { try { startInput.focus(); } catch { /* 忽略 */ } }
        return;
      }
      syncControls();
      refresh({ force: true, resetScroll: true });
    });
    const scan = byId('log-scan-file');
    scan?.addEventListener('change', () => {
      state.scanFile = String(scan.value || '');
      state.rev = '';
      clearExportResult();
      refresh({ force: true, resetScroll: true });
    });
    const lines = byId('log-lines');
    lines?.addEventListener('change', () => {
      const value = Number(lines.value);
      if (!LINE_OPTIONS.includes(value)) return;
      state.lines = value;
      state.rev = '';
      savePrefs();
      clearExportResult();
      refresh({ force: true, resetScroll: true });
    });
    const live = byId('log-live');
    live?.addEventListener('change', () => {
      state.live = Boolean(live.checked);
      savePrefs();
      updateLiveIndicator();
      ensureTimer();
      if (state.live && state.started) refresh({ silent: true });
    });
    const wrap = byId('log-wrap');
    wrap?.addEventListener('change', () => {
      state.wrap = Boolean(wrap.checked);
      savePrefs();
      applyWrap();
    });
    const order = byId('log-order');
    order?.addEventListener('change', () => {
      const value = String(order.value || '');
      state.order = ORDER_VALUES.includes(value) ? value : 'desc';
      savePrefs();
      if (!state.records || !state.records.length) return;
      renderRecords(state.lastPayload || {}, {});
      const list = byId('log-list');
      if (list) list.scrollTop = 0;
      updateJumpButton();
    });
    const exportFormat = byId('log-export-format');
    exportFormat?.addEventListener('change', () => {
      const value = String(exportFormat.value || 'txt');
      state.exportFormat = EXPORT_FORMATS.includes(value) ? value : 'txt';
      savePrefs();
      updateExportButtonTitle();
    });

    byId('btn-log-refresh')?.addEventListener('click', () => {
      refresh({ force: true, manual: true, resetScroll: false, preserveScroll: true });
    });
    byId('btn-log-copy')?.addEventListener('click', () => { copyVisible(); });
    byId('btn-log-export')?.addEventListener('click', (event) => {
      event.stopPropagation();
      const menu = byId('log-export-menu');
      const btn = byId('btn-log-export');
      if (!menu || !btn) return;
      const open = menu.hidden;
      menu.hidden = !open;
      btn.setAttribute('aria-expanded', String(open));
    });
    byId('log-export-menu')?.addEventListener('click', (event) => {
      const item = event.target.closest('[data-export-log]');
      if (!item) return;
      const menu = byId('log-export-menu');
      const btn = byId('btn-log-export');
      if (menu) menu.hidden = true;
      if (btn) btn.setAttribute('aria-expanded', 'false');
      exportLogs(item.dataset.exportLog);
    });
    document.addEventListener('click', (event) => {
      if (!event.target.closest('#log-export-dropdown')) {
        const menu = byId('log-export-menu');
        const btn = byId('btn-log-export');
        if (menu && !menu.hidden) menu.hidden = true;
        if (btn) btn.setAttribute('aria-expanded', 'false');
      }
    });
    byId('btn-log-export-batch')?.addEventListener('click', () => { openBatchModal(); });
    byId('btn-log-select')?.addEventListener('click', () => { setSelecting(!state.selecting); });
    byId('btn-log-select-exit')?.addEventListener('click', () => { setSelecting(false); });
    byId('btn-log-select-all')?.addEventListener('click', () => {
      (state.records || []).forEach((rec) => state.selected.add(String(rec.id || '')));
      syncSelectUi();
    });
    byId('btn-log-select-invert')?.addEventListener('click', () => {
      const next = new Set();
      (state.records || []).forEach((rec) => {
        const id = String(rec.id || '');
        if (id && !state.selected.has(id)) next.add(id);
      });
      state.selected = next;
      syncSelectUi();
    });
    byId('btn-log-select-clear')?.addEventListener('click', () => {
      state.selected.clear();
      syncSelectUi();
    });
    byId('btn-log-clear')?.addEventListener('click', () => { clearCurrent(); });

    const timePanel = byId('log-time-panel');
    timePanel?.addEventListener('click', (event) => {
      const quick = event.target.closest('[data-log-time-quick]');
      if (quick) {
        fillQuickCustomRange(String(quick.dataset.logTimeQuick || ''));
        setTimeHint('已填入时间，点击“应用”筛选', false);
      }
    });
    const timeStart = byId('log-time-start');
    const timeEnd = byId('log-time-end');
    [timeStart, timeEnd].forEach((input) => {
      if (!input) return;
      input.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') {
          event.preventDefault();
          applyCustomTime();
        }
      });
    });
    byId('btn-log-time-apply')?.addEventListener('click', () => { applyCustomTime(); });
    byId('btn-log-time-clear')?.addEventListener('click', () => { clearTimeFilter(); });

    byId('btn-log-settings')?.addEventListener('click', () => { openSettingsModal(); });
    byId('btn-log-settings-close')?.addEventListener('click', () => { closeSettingsModal(); });
    byId('btn-log-settings-cancel')?.addEventListener('click', () => { closeSettingsModal(); });
    const settingsModal = byId('log-settings-modal');
    settingsModal?.addEventListener('click', (event) => {
      if (event.target === settingsModal) closeSettingsModal();
    });
    const sizePresets = byId('log-size-presets');
    sizePresets?.addEventListener('click', (event) => {
      const preset = event.target.closest('[data-log-size-preset]');
      if (!preset) return;
      const input = byId('log-size-input');
      if (input) input.value = String(preset.dataset.logSizePreset || '');
      syncSizeSelection();
    });
    const sizeInput = byId('log-size-input');
    sizeInput?.addEventListener('input', () => { syncSizeSelection(); });
    sizeInput?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        saveLogSettings();
      }
    });
    byId('btn-log-size-save')?.addEventListener('click', () => { saveLogSettings(); });
    byId('btn-log-clear-all')?.addEventListener('click', () => { clearAllLogs(); });
    byId('log-jump-latest')?.addEventListener('click', () => {
      const list = byId('log-list');
      if (!list) return;
      if (typeof list.scrollTo === 'function') list.scrollTo({ top: 0, behavior: 'smooth' });
      else list.scrollTop = 0;
      updateJumpButton();
    });

    const statsBar = byId('log-stats-bar');
    statsBar?.addEventListener('click', (event) => {
      const reset = event.target.closest('[data-log-reset-filters]');
      if (reset) { resetFilters(); return; }
      const clearFilter = event.target.closest('[data-log-clear-filter]');
      if (clearFilter) {
        const kind = String(clearFilter.dataset.logClearFilter || '');
        if (kind === 'time') { clearTimeFilter(); return; }
        if (kind === 'category') {
          state.category = '';
          const catSel = byId('log-category');
          if (catSel) catSel.value = '';
          state.rev = '';
          savePrefs();
          clearExportResult();
          refresh({ force: true, resetScroll: true });
          return;
        }
      }
      const pill = event.target.closest('[data-log-level-jump]');
      if (!pill) return;
      const lv = String(pill.dataset.logLevelJump || '');
      if (!LEVELS.includes(lv)) return;
      const next = state.level === lv ? '' : lv;
      state.level = next;
      const select = byId('log-level');
      if (select) select.value = next;
      state.rev = '';
      savePrefs();
      clearExportResult();
      refresh({ force: true, resetScroll: true });
    });

    const list = byId('log-list');
    if (list) {
      list.addEventListener('click', (event) => {
        const retry = event.target.closest('[data-log-retry]');
        if (retry) { refresh({ force: true, resetScroll: true }); return; }
        const reset = event.target.closest('[data-log-reset-filters]');
        if (reset) { resetFilters(); return; }
        const switcher = event.target.closest('[data-log-switch-source]');
        if (switcher) { switchSource(switcher.dataset.logSwitchSource, { user: true }); return; }
        const exportOne = event.target.closest('[data-log-export-one]');
        if (exportOne) { openExportOneMenu(exportOne, exportOne.dataset.logExportOne); return; }
        const copyRaw = event.target.closest('[data-log-copy-raw]');
        if (copyRaw) { copyRecordRaw(copyRaw.dataset.logCopyRaw); return; }
        const cancelBlock = event.target.closest('[data-log-cancel-block]');
        if (cancelBlock) {
          let target = '';
          try { target = decodeURIComponent(String(cancelBlock.dataset.logCancelBlock || '')); }
          catch { target = String(cancelBlock.dataset.logCancelBlock || ''); }
          cancelAutoBlock(target);
          return;
        }
        const copyFields = event.target.closest('[data-log-copy-fields]');
        if (copyFields) { copyRecordFields(copyFields.dataset.logCopyFields); return; }
        const copyField = event.target.closest('[data-log-copy-field]');
        if (copyField) {
          let value = '';
          try { value = decodeURIComponent(String(copyField.dataset.logCopyField || '')); }
          catch { value = String(copyField.dataset.logCopyField || ''); }
          copyString(value, `已复制「${copyField.dataset.logCopyLabel || '字段'}」`);
          return;
        }
        if (state.selecting && !event.target.closest('.log-item-pick')
          && !event.target.closest('.log-item-extra') && !event.target.closest('.log-item-toggle')) {
          const pickedItem = event.target.closest('.log-item');
          if (pickedItem) { toggleRecordSelected(pickedItem.dataset.id); return; }
        }
        if (event.target.closest('.log-item-extra')) return;
        const item = event.target.closest('.log-item');
        if (item) toggleExpanded(item);
      });
      list.addEventListener('change', (event) => {
        const pick = event.target.closest('[data-log-pick]');
        if (!pick) return;
        toggleRecordSelected(pick.dataset.logPick, pick.checked);
      });
      list.addEventListener('keydown', (event) => {
        if (event.key !== 'Enter' && event.key !== ' ') return;
        const item = event.target.closest('.log-item');
        if (!item || event.target !== item) return;
        event.preventDefault();
        toggleExpanded(item);
      });
      let scrollRaf = 0;
      list.addEventListener('scroll', () => {
        if (scrollRaf) return;
        scrollRaf = window.requestAnimationFrame(() => {
          scrollRaf = 0;
          updateJumpButton();
        });
      }, { passive: true });
    }

    const exportBox = byId('log-export-result');
    exportBox?.addEventListener('click', (event) => {
      const hashBtn = event.target.closest('[data-log-copy-hash]');
      if (hashBtn) {
        copyString(String(hashBtn.dataset.logCopyHash || ''), 'SHA-256 校验值已复制');
        return;
      }
      const btn = event.target.closest('[data-log-copy-path]');
      if (!btn) return;
      copyString(String(btn.dataset.logCopyPath || ''), '导出路径已复制');
    });

    byId('btn-log-batch-close')?.addEventListener('click', () => { closeBatchModal(); });
    byId('btn-log-batch-cancel')?.addEventListener('click', () => { closeBatchModal(); });
    byId('btn-log-batch-confirm')?.addEventListener('click', () => { submitBatchExport(); });
    const batchModal = byId('log-batch-modal');
    batchModal?.addEventListener('click', (event) => {
      if (event.target === batchModal) { closeBatchModal(); return; }
      const btn = event.target.closest('[data-log-copy-path]');
      if (!btn) return;
      copyString(String(btn.dataset.logCopyPath || ''), '导出路径已复制');
    });
    const batchSources = byId('log-batch-sources');
    batchSources?.addEventListener('change', (event) => {
      const input = event.target.closest('[data-log-batch-source]');
      if (!input) return;
      const key = String(input.dataset.logBatchSource || '');
      if (!SOURCE_META_DEFAULT.some((item) => item.key === key)) return;
      if (input.checked) state.batchSources.add(key);
      else state.batchSources.delete(key);
      updateBatchConfirmState();
    });
    const selectAllBatchSources = (checked) => {
      const box = byId('log-batch-sources');
      if (!box) return;
      state.batchSources = new Set();
      if (checked) {
        box.querySelectorAll('[data-log-batch-source]:not(:disabled)').forEach((input) => {
          state.batchSources.add(String(input.dataset.logBatchSource || ''));
        });
      }
      renderBatchSources();
    };
    byId('btn-log-batch-all')?.addEventListener('click', () => { selectAllBatchSources(true); });
    byId('btn-log-batch-none')?.addEventListener('click', () => { selectAllBatchSources(false); });

    // 捕获阶段拦截 Esc：只关闭日志弹窗，避免触发全局“关闭侧边面板”的快捷键。
    document.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape') return;
      const batchModalEl = byId('log-batch-modal');
      if (batchModalEl && !batchModalEl.hidden) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        closeBatchModal();
        return;
      }
      if (exportOneMenu) {
        event.preventDefault();
        event.stopPropagation();
        closeExportOneMenu();
        return;
      }
      const modal = byId('log-settings-modal');
      if (modal && !modal.hidden) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        closeSettingsModal();
        return;
      }
      const presetForm = byId('log-preset-form');
      if (presetForm && !presetForm.hidden) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        closePresetForm();
      }
    }, true);

    document.addEventListener('keydown', (event) => {
      if (!(event.ctrlKey || event.metaKey) || event.shiftKey || event.altKey) return;
      if (String(event.key || '').toLowerCase() !== 'f') return;
      if (!state.started || !isPanelOpen()) return;
      event.preventDefault();
      focusSearch();
    });
  }

  window.DreamAVLogCenter = {
    start,
    stop,
    refresh,
    focus,
    reload,
    focusSearch,
    getState: () => ({ source: state.source, lines: state.lines, live: state.live, wrap: state.wrap }),
  };
})();