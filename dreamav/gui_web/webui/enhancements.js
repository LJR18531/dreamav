/* DreamAV · 跨模块增强界面（隔离区 / 启动项 / 信任区 / 网络外联 / 规则统计 / 时间线标记 / 定时报告 / 配置备份 / 扫描误报 / 应急处置剧本 / 全局命令面板）
 * 约束：不引用任何外部资源；所有数据来自本地 API；自动清理保存设置绝不删除文件。
 */
(() => {
  'use strict';

  const Bridge = window.DreamAVBridge;
  if (!Bridge) {
    console.error('[DreamAV] DreamAVBridge 未就绪，增强界面未加载');
    return;
  }
  const { callApi, toast, secureConfirm, state, copyText } = Bridge;

  /* ------------------------------------------------------------ 工具 */
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const esc = (value) => String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const clampNum = (value, min, max, fallback) => {
    const n = Number(value);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, n));
  };
  const fmtSize = (bytes) => {
    let n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    const units = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do { n /= 1024; i += 1; } while (n >= 1024 && i < units.length - 1);
    return `${n.toFixed(n >= 100 ? 0 : n >= 10 ? 1 : 2)} ${units[i]}`;
  };
  const fmtTime = (value) => {
    if (!value) return '—';
    if (typeof value === 'string') return value;
    const ts = Number(value);
    if (!Number.isFinite(ts) || ts <= 0) return '—';
    const date = new Date((ts > 1e11 ? ts : ts * 1000));
    return date.toLocaleString('zh-CN', { hour12: false });
  };
  const fmtClock = (value) => {
    const ts = Number(value);
    if (!Number.isFinite(ts) || ts <= 0) return '—';
    return new Date(ts * 1000).toLocaleTimeString('zh-CN', { hour12: false });
  };
  const baseName = (path) => {
    const text = String(path || '');
    if (!text) return '';
    const parts = text.split(/[\\/]/);
    return parts[parts.length - 1] || text;
  };
  const dirName = (path) => {
    const text = String(path || '');
    const idx = Math.max(text.lastIndexOf('\\'), text.lastIndexOf('/'));
    return idx > 0 ? text.slice(0, idx) : text;
  };
  const debounce = (fn, ms = 280) => {
    let timer = null;
    return (...args) => {
      clearTimeout(timer);
      timer = setTimeout(() => fn(...args), ms);
    };
  };
  const errorText = (error) => (error && error.message) ? error.message : String(error || '未知错误');
  const waitFor = async (check, timeout = 2500, interval = 80) => {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      try { if (check()) return true; } catch { /* ignore */ }
      await sleep(interval);
    }
    return false;
  };
  const riskLabel = (level) => ({
    critical: '严重', high: '高危', medium: '中危', low: '低危', none: '无明显风险',
  }[level] || level || '未知');
  const riskBadge = (level, text, score) => {
    const lv = ['critical', 'high', 'medium', 'low', 'none'].includes(level) ? level : 'none';
    const label = text || riskLabel(lv);
    const scoreText = score === undefined || score === null ? '' : ` ${Number(score) || 0}`;
    return `<span class="enh-risk is-${lv}">${esc(label)}${scoreText}</span>`;
  };
  const statusChip = (text, tone = '') => `<span class="enh-chip ${tone}">${esc(text)}</span>`;

  const enh = {
    panel: null,
    modals: [],
    fpMap: new Map(),
    q: { items: [], selected: new Set(), cfg: null, days: 30, seq: 0, loading: false, preview: null },
    t: { items: [], selected: new Set(), seq: 0, loading: false, stats: {} },
    s: { items: [], allItems: [], selected: new Set(), seq: 0, loading: false, stats: {}, snapshot: null },
    net: { items: [], seq: 0, loading: false, timer: null, loaded: false },
    rules: { data: null, loaded: false, observer: null, busy: false },
    reports: { loaded: false, busy: false, schedule: null, backups: [], comparison: null },
    scan: { sort: 'default', observer: null, decorating: false, syncingDetail: false },
    cobra: { loaded: false, loading: false, busy: false, data: null, bound: false },
    fp: { result: null, busy: false, bound: false },
  };

  /* ------------------------------------------------------------ 通用弹窗 */
  function modalRoot() {
    let root = $('#enh-modal-root');
    if (!root) {
      root = document.createElement('div');
      root.id = 'enh-modal-root';
      document.body.appendChild(root);
    }
    return root;
  }

  function openModal({ title = '', subtitle = '', size = 'md', body = '', onClose = null }) {
    const overlay = document.createElement('div');
    overlay.className = 'enh-modal-overlay';
    overlay.innerHTML = `<div class="enh-modal enh-modal-${size}" role="dialog" aria-modal="true">
      <div class="enh-modal-head">
        <div class="enh-modal-heading">
          <div class="enh-modal-title">${esc(title)}</div>
          ${subtitle ? `<div class="enh-modal-sub">${esc(subtitle)}</div>` : ''}
        </div>
        <button class="icon-btn enh-modal-close" type="button" aria-label="关闭">
          <svg class="icon"><use href="#i-close"/></svg>
        </button>
      </div>
      <div class="enh-modal-body"></div>
    </div>`;
    const bodyEl = overlay.querySelector('.enh-modal-body');
    if (body instanceof Node) bodyEl.appendChild(body);
    else bodyEl.innerHTML = body;
    let closed = false;
    const close = () => {
      if (closed) return;
      closed = true;
      overlay.classList.remove('is-open');
      enh.modals = enh.modals.filter((item) => item !== overlay);
      setTimeout(() => overlay.remove(), 140);
      if (typeof onClose === 'function') { try { onClose(); } catch { /* ignore */ } }
    };
    overlay._enhClose = close;
    overlay.querySelector('.enh-modal-close').addEventListener('click', close);
    overlay.addEventListener('mousedown', (event) => { if (event.target === overlay) close(); });
    modalRoot().appendChild(overlay);
    enh.modals.push(overlay);
    requestAnimationFrame(() => overlay.classList.add('is-open'));
    return { overlay, body: bodyEl, close };
  }

  function closeTopModal() {
    const top = enh.modals[enh.modals.length - 1];
    if (top && typeof top._enhClose === 'function') top._enhClose();
    return Boolean(top);
  }

  function enhPrompt({ title, message = '', placeholder = '', value = '', multiline = false,
                       confirmText = '确定', danger = false }) {
    return new Promise((resolve) => {
      const wrap = document.createElement('div');
      wrap.className = 'enh-prompt';
      wrap.innerHTML = `${message ? `<p class="enh-prompt-msg">${esc(message)}</p>` : ''}
        <textarea class="enh-textarea" rows="${multiline ? 4 : 1}" maxlength="300" spellcheck="false"></textarea>
        <div class="enh-modal-actions">
          <button class="btn btn-sm btn-ghost enh-prompt-cancel" type="button">取消</button>
          <button class="btn btn-sm ${danger ? 'btn-danger' : 'btn-primary'} enh-prompt-ok" type="button">${esc(confirmText)}</button>
        </div>`;
      const input = wrap.querySelector('textarea');
      input.placeholder = placeholder;
      input.value = value || '';
      let settled = false;
      let modal = null;
      const finish = (result) => {
        if (settled) return;
        settled = true;
        if (modal) modal.close();
        resolve(result);
      };
      modal = openModal({
        title, size: 'sm', body: wrap,
        onClose: () => { if (!settled) { settled = true; resolve(null); } },
      });
      wrap.querySelector('.enh-prompt-cancel').addEventListener('click', () => finish(null));
      wrap.querySelector('.enh-prompt-ok').addEventListener('click', () => finish(input.value));
      input.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' && (!multiline || event.ctrlKey || event.metaKey)) {
          event.preventDefault();
          finish(input.value);
        }
      });
      setTimeout(() => { input.focus(); input.select(); }, 60);
    });
  }

  /* ------------------------------------------------------------ 面板切换钩子 */
  function onPanelOpen(name) {
    enh.panel = name;
    if (name === 'quarantine') {
      void loadQuarantineEnh({ syncAuto: true });
      return true;
    }
    if (name === 'trust') {
      void loadTrustEnh();
      return true;
    }
    if (name === 'startup') {
      void loadStartupEnh();
      return true;
    }
    if (name === 'cobra') {
      bindCobraEvents();
      void loadCobraEnh();
      return true;
    }
    if (name === 'fingerprint') {
      bindFingerprintEvents();
      return true;
    }
    if (name === 'settings') {
      // 主动防御配置卡片在设置页：联网/规则增强数据在这里预取
      setupGuardEnh();
      void loadNetworkEnh();
      void loadRuleStatsEnh(7);
      return false;
    }
    return false;
  }

  function onPanelShown(name) {
    enh.panel = name;
    if (name === 'guard' || name === 'settings') {
      setupGuardEnh();
      syncNetAutoTimer();
      void loadNetworkEnh();
      void loadRuleStatsEnh(7);
    } else if (name === 'reports') {
      void loadReportsEnh();
    } else if (name === 'timeline') {
      stopLooseTimers();
    } else if (name === 'about') {
      bindDiagnosticsEvents();
      void loadDiagnosticsEnh(true);
    }
  }

  function onPanelClose() {
    enh.panel = null;
    stopNetAuto();
    stopLooseTimers();
    while (enh.modals.length) closeTopModal();
  }

  function stopLooseTimers() {
    if (enh.net.timer) { clearInterval(enh.net.timer); enh.net.timer = null; }
  }

  /* ============================================================ 扫描结果：排序 + 误报标记 */
  function resultIndex(row) {
    return Number(row && row.dataset ? row.dataset.index : -1);
  }

  function resultForRow(row) {
    const idx = resultIndex(row);
    return Number.isInteger(idx) && idx >= 0 ? state.results[idx] : null;
  }

  function isFalsePositive(result) {
    if (!result) return false;
    if (result.false_positive) return true;
    const sha = String(result.sha256 || '').toLowerCase();
    return Boolean(sha && enh.fpMap.has(sha));
  }

  function fpNoteFor(result) {
    if (!result) return '';
    const sha = String(result.sha256 || '').toLowerCase();
    return result.false_positive_note || (enh.fpMap.get(sha) || {}).note || '';
  }

  async function loadFpMap() {
    try {
      const data = await callApi('scan_fp_list');
      if (data && data.ok && data.items) {
        enh.fpMap = new Map(Object.entries(data.items).map(([sha, info]) => [String(sha).toLowerCase(), info || {}]));
        decorateResultRows();
        syncDetailFp();
      }
    } catch { /* 误报列表读取失败不影响扫描 */ }
  }

  function sortResultRows() {
    const tbody = $('#result-table tbody');
    if (!tbody) return;
    const rows = $$('tr[data-index]', tbody);
    if (rows.length < 2) return;
    const mode = $('#enh-result-sort') ? $('#enh-result-sort').value : 'default';
    if (enh.scan.decorating) return;
    const rank = { malicious: 0, suspicious: 1, error: 2, clean: 3 };
    const keyOf = (row) => {
      const idx = resultIndex(row);
      const result = resultForRow(row) || {};
      const score = Number(result.score) || 0;
      switch (mode) {
        case 'verdict': return [rank[result.verdict] ?? 9, -score, idx];
        case 'risk-desc': return [-score, rank[result.verdict] ?? 9, idx];
        case 'risk-asc': return [score, rank[result.verdict] ?? 9, idx];
        case 'name': return [baseName(result.path).toLowerCase(), idx];
        case 'size-desc': return [-(Number(result.size) || 0), idx];
        case 'elapsed-desc': return [-(Number(result.elapsed_ms) || 0), idx];
        default: return [idx];
      }
    };
    const sorted = [...rows].sort((a, b) => {
      const ka = keyOf(a); const kb = keyOf(b);
      for (let i = 0; i < Math.max(ka.length, kb.length); i += 1) {
        const va = ka[i]; const vb = kb[i];
        if (va === vb) continue;
        if (typeof va === 'string' || typeof vb === 'string') return String(va).localeCompare(String(vb));
        return Number(va) - Number(vb);
      }
      return 0;
    });
    const changed = sorted.some((row, i) => row !== rows[i]);
    if (!changed) return;
    enh.scan.decorating = true;
    try {
      const fragment = document.createDocumentFragment();
      sorted.forEach((row) => fragment.appendChild(row));
      tbody.appendChild(fragment);
    } finally {
      enh.scan.decorating = false;
    }
  }

  function decorateResultRows() {
    if (enh.scan.decorating) return;
    enh.scan.decorating = true;
    try {
      $$('#result-table tbody tr[data-index]').forEach((row) => {
        const result = resultForRow(row);
        if (!result) return;
        const fp = isFalsePositive(result);
        row.classList.toggle('is-false-positive', fp);
        const nameBox = row.querySelector('.file-name');
        if (!nameBox) return;
        const existing = nameBox.querySelector('.enh-fp-badge');
        if (fp) {
          const note = fpNoteFor(result);
          if (!existing) {
            const badge = document.createElement('span');
            badge.className = 'enh-fp-badge';
            badge.textContent = '已标误报';
            if (note) badge.title = `误报备注：${note}`;
            nameBox.appendChild(badge);
          } else {
            existing.title = note ? `误报备注：${note}` : '已标记为误报';
          }
        } else if (existing) {
          existing.remove();
        }
      });
      sortResultRows();
      syncDetailFp();
    } finally {
      enh.scan.decorating = false;
    }
  }

  function scheduleDecorateResults() {
    if (enh.scan.scheduled) return;
    enh.scan.scheduled = true;
    requestAnimationFrame(() => {
      enh.scan.scheduled = false;
      decorateResultRows();
    });
  }

  function syncDetailFp() {
    if (enh.scan.syncingDetail) return;
    enh.scan.syncingDetail = true;
    try {
      const result = state.results[state.selectedIndex];
      const actions = $('#detail-actions');
      const body = $('#detail-body');
      if (!result || !actions || !body) return;
      let btn = $('#enh-detail-fp-btn');
      if (!btn) {
        btn = document.createElement('button');
        btn.id = 'enh-detail-fp-btn';
        btn.type = 'button';
        btn.className = 'btn btn-ghost btn-sm';
        actions.appendChild(btn);
        btn.addEventListener('click', async () => {
          const current = state.results[state.selectedIndex];
          if (!current || !current.sha256) { toast('该结果没有 SHA256，无法标记误报'); return; }
          const next = !isFalsePositive(current);
          let note = '';
          if (next) {
            const input = await enhPrompt({
              title: '标记为误报', message: `将把 ${baseName(current.path) || '该文件'} 标记为误报（仅记录在本机，用于人工复核与筛选，不会自动加入信任）。可填写原因：`,
              placeholder: '例如：内部工具 / 已知测试样本', confirmText: '标记误报',
            });
            if (input === null) return;
            note = input || '';
          } else if (!await secureConfirm('取消误报标记', `取消 ${baseName(current.path) || '该文件'} 的误报标记？`, '取消标记', false)) {
            return;
          }
          await markScanFalsePositive([current.sha256], next, note);
        });
      }
      const fp = isFalsePositive(result);
      const disabled = !result.sha256;
      const text = fp ? '取消误报标记' : '标记误报';
      if (btn.textContent !== text) btn.textContent = text;
      if (btn.disabled !== disabled) btn.disabled = disabled;
      btn.classList.toggle('is-fp-active', fp);
      const note = fpNoteFor(result);
      let noteEl = $('#enh-detail-fp-note');
      if (!noteEl) {
        noteEl = document.createElement('div');
        noteEl.id = 'enh-detail-fp-note';
        noteEl.className = 'enh-detail-fp-note';
        const hero = body.querySelector('.detail-hero');
        if (hero && hero.nextSibling) body.insertBefore(noteEl, hero.nextSibling);
        else body.prepend(noteEl);
      }
      if (fp) {
        const html = `<b>已标记为误报</b>${note ? ` · ${esc(note)}` : ' · 未填写备注'}<span class="enh-muted">（仅本机复核标记，不影响判定分数）</span>`;
        if (noteEl.dataset.html !== html) { noteEl.innerHTML = html; noteEl.dataset.html = html; }
        if (noteEl.hidden) noteEl.hidden = false;
        if (noteEl.dataset.sha !== String(result.sha256 || '')) noteEl.dataset.sha = String(result.sha256 || '');
      } else if (!noteEl.hidden) {
        noteEl.hidden = true;
      }
    } finally {
      enh.scan.syncingDetail = false;
    }
  }

  async function markScanFalsePositive(hashes, marked, note = '') {
    const valid = (hashes || []).map((x) => String(x || '').toLowerCase()).filter(Boolean);
    if (!valid.length) { toast('没有可标记的有效 SHA256'); return false; }
    try {
      const res = await callApi('scan_mark_false_positive', valid, Boolean(marked), note || '');
      if (!res || !res.ok) { toast((res && res.error) || '标记失败', 'error'); return false; }
      const set = new Set(valid);
      valid.forEach((sha) => {
        if (marked) enh.fpMap.set(sha, { false_positive: true, note: note || '' });
        else enh.fpMap.delete(sha);
      });
      state.results.forEach((item) => {
        if (item && item.sha256 && set.has(String(item.sha256).toLowerCase())) {
          item.false_positive = Boolean(marked);
          item.false_positive_note = marked ? (note || '') : '';
        }
      });
      decorateResultRows();
      syncDetailFp();
      toast(marked ? `已标记 ${res.count || valid.length} 个误报` : `已取消 ${res.count || valid.length} 个误报标记`);
      return true;
    } catch (error) {
      toast(`标记误报失败：${errorText(error)}`, 'error');
      return false;
    }
  }

  function buildScanSummaryText() {
    const results = Array.isArray(state.results) ? state.results : [];
    if (!results.length && !(Number(state.scanScanned) > 0)) return '';
    const counts = state.counts || {};
    const modeLabels = { quick: '快速扫描', full: '全盘扫描', custom: '自定义扫描' };
    const verdictLabels = { malicious: '恶意', suspicious: '可疑', clean: '安全', error: '错误' };
    const intensityLabels = { fast: '快速', deep: '深度', ultra: '极深', custom: '自定义' };
    const snap = state.lastScan && typeof state.lastScan === 'object' ? state.lastScan : null;
    const scanMode = snap ? snap.mode : state.mode;
    const scanIntensity = snap ? snap.intensity : state.intensity;
    const targets = snap && Array.isArray(snap.targets)
      ? snap.targets
      : (Array.isArray(state.targets) ? state.targets : []);
    const rawCategories = snap && Array.isArray(snap.categories)
      ? snap.categories
      : (state.categories instanceof Map
        ? Array.from(state.categories.entries()).map(([id, info]) => ({
          id, label: info && info.label, count: info && info.count,
        }))
        : []);
    const categories = rawCategories.map((item) => ({
      label: String((item && item.label) || (item && item.id) || '').trim(),
      count: Number(item && item.count) || 0,
    })).filter((item) => item.label);
    const lines = [];
    lines.push('DreamAV 扫描摘要');
    lines.push(`版本: v${(state.status && state.status.version) || '—'}`);
    lines.push(`生成时间: ${new Date().toLocaleString('zh-CN', { hour12: false })}`);
    lines.push(`模式: ${modeLabels[scanMode] || scanMode || '—'} · 强度: ${intensityLabels[scanIntensity] || scanIntensity || '—'}`);
    if (targets.length) {
      lines.push(`扫描目标: ${targets.slice(0, 5).join('；')}${targets.length > 5 ? ` 等 ${targets.length} 项` : ''}`);
    }
    if (categories.length) {
      const summary = categories.slice(0, 5)
        .map((item) => `${item.label}${item.count ? `（${item.count} 个位置）` : ''}`).join('；');
      lines.push(`系统项目: ${summary}${categories.length > 5 ? ` 等 ${categories.length} 项` : ''}`);
    }
    const malicious = Number(counts.malicious) || 0;
    const suspicious = Number(counts.suspicious) || 0;
    const clean = Number(counts.clean) || 0;
    const errors = Number(counts.error) || 0;
    const scanned = Math.max(Number(state.scanScanned) || 0, malicious + suspicious + clean + errors, results.length);
    const errorPart = errors ? ` | 错误 ${errors}` : '';
    lines.push(`统计: 已扫描 ${scanned} 个文件 | 恶意 ${malicious} | 可疑 ${suspicious} | 安全 ${clean}${errorPart}`);
    const threats = results
      .filter((row) => ['malicious', 'suspicious', 'error'].includes(row.verdict) || Number(row.score) >= 0.5)
      .sort((a, b) => (Number(b.score) || 0) - (Number(a.score) || 0) || String(a.path || '').localeCompare(String(b.path || '')));
    if (threats.length) {
      lines.push('');
      lines.push(`重点关注（按风险分排序，最多 20 条，共 ${threats.length} 条）:`);
      threats.slice(0, 20).forEach((row, idx) => {
        const verdict = verdictLabels[row.verdict] || String(row.verdict || '未知');
        const score = (Number(row.score) || 0).toFixed(4);
        const detection = row.detection || (Array.isArray(row.reasons) && row.reasons.length ? row.reasons[0] : '');
        lines.push(`${idx + 1}. [${verdict}] ${score} ${row.path || '—'}${detection ? ` · ${detection}` : ''}`);
      });
      if (threats.length > 20) lines.push(`… 其余 ${threats.length - 20} 条请使用「导出 CSV」查看。`);
    } else {
      lines.push('');
      lines.push('未发现恶意或可疑项。');
    }
    return lines.join('\n');
  }

  function bindScanEnh() {
    const sort = $('#enh-result-sort');
    if (sort) {
      sort.addEventListener('change', () => {
        enh.scan.sort = sort.value;
        decorateResultRows();
      });
    }
    const summaryButtons = [$('#enh-result-summary-btn'), $('#enh-result-summary-empty-btn')];
    summaryButtons.forEach((summaryBtn) => {
      if (!summaryBtn) return;
      summaryBtn.addEventListener('click', async () => {
        const text = buildScanSummaryText();
        if (!text) { toast('当前没有可复制的扫描结果', 'warn'); return; }
        await copyText(text, '已复制扫描摘要');
      });
    });
    const fpBtn = $('#enh-result-fp-btn');
    if (fpBtn) {
      fpBtn.addEventListener('click', async () => {
        const hashes = Bridge.selectedHashes ? Bridge.selectedHashes() : [];
        const unique = [...new Set(hashes)];
        if (!unique.length) { toast('请先勾选要标记为误报的结果'); return; }
        const note = await enhPrompt({
          title: '批量标记误报',
          message: `将把选中的 ${unique.length} 个结果标记为误报（仅本机复核记录，不修改信任库）。可选填原因：`,
          placeholder: '例如：业务软件被规则误杀',
          confirmText: '标记误报',
        });
        if (note === null) return;
        await markScanFalsePositive(unique, true, note || '');
      });
    }
    const fpFbBtn = $('#enh-result-fp-feedback');
    if (fpFbBtn) {
      fpFbBtn.addEventListener('click', async () => {
        const st = Bridge.state || {};
        const picked = Array.from(st.selected || [])
          .map((idx) => (st.results || [])[idx])
          .filter(Boolean);
        if (!picked.length) { toast('请先勾选要反馈的结果'); return; }
        try {
          const res = await callApi('scan_fp_feedback_export', picked);
          if (!res || res.ok === false) throw new Error((res && res.error) || '导出失败');
          toast(`已导出误报反馈包（${res.count} 条）：${res.path}`);
        } catch (error) {
          toast(`导出误报反馈包失败：${error.message}`);
        }
      });
    }
    const tbody = $('#result-table tbody');
    if (tbody && typeof MutationObserver !== 'undefined') {
      const observer = new MutationObserver(() => scheduleDecorateResults());
      observer.observe(tbody, { childList: true });
      enh.scan.observer = observer;
    }
    const detail = $('#detail');
    if (detail && typeof MutationObserver !== 'undefined') {
      const observer = new MutationObserver(() => {
        if (enh.scan.syncingDetail) return;
        scheduleDecorateResults();
      });
      observer.observe(detail, { childList: true, subtree: true });
    }
    // 扫描开始时刷新误报列表（可能在其他窗口/终端修改过）。
    let lastScanning = false;
    setInterval(() => {
      const scanning = Boolean(state.scanning);
      if (scanning !== lastScanning) {
        lastScanning = scanning;
        if (scanning) void loadFpMap();
      }
    }, 1200);
    document.addEventListener('change', (event) => {
      if (event.target && (event.target.id === 'settings-show-clean' || event.target.id === 'opt-show-all')) scheduleDecorateResults();
    });
  }

  /* ============================================================ 隔离区 */
  function qSelectedHashes() {
    return [...enh.q.selected];
  }

  function updateQSelectionUI() {
    const hashes = qSelectedHashes();
    const shown = enh.q.items.map((item) => item.sha256);
    const checked = hashes.filter((sha) => shown.includes(sha));
    const all = $('#enh-q-select-all');
    if (all) {
      const valid = enh.q.items.length;
      all.checked = valid > 0 && checked.length >= valid;
      all.indeterminate = checked.length > 0 && checked.length < valid;
    }
    const info = $('#enh-q-selected');
    if (info) info.textContent = `已选 ${checked.length} 项`;
    const restore = $('#enh-q-restore');
    const del = $('#enh-q-delete');
    if (restore) restore.disabled = checked.length === 0;
    if (del) del.disabled = checked.length === 0;
  }

  function renderQAutoCard(cfg) {
    if (!cfg) return;
    enh.q.cfg = cfg;
    const enabled = Boolean(cfg.enabled);
    const days = Number(cfg.days) || 30;
    enh.q.days = days;
    const info = $('#enh-q-expire-info');
    if (info) info.textContent = `当前保留天数 ${days} 天（在「设置 → 隔离设置」中修改）`;
    const pill = $('#enh-q-auto-state');
    if (pill) {
      pill.textContent = enabled ? `自动清理已开启 · ${days} 天` : '自动清理未开启';
      pill.classList.toggle('is-on', enabled);
      pill.classList.toggle('is-off', !enabled);
    }
    const note = $('#enh-q-auto-note');
    if (note) {
      const last = cfg.last_result || {};
      const lastText = cfg.last_run_at
        ? `上次清理：${cfg.last_run_text || fmtTime(cfg.last_run_at)} · 删除 ${Number(last.deleted) || 0} 条${Number(last.failed && last.failed.length) ? ` · 失败 ${last.failed.length} 条` : ''}`
        : '尚无自动清理记录';
      note.innerHTML = enabled
        ? `自动清理已开启（阈值 ${days} 天，在「设置 → 隔离设置」中配置）。后台每小时最多检查一次，<b>只会清理开启之后新隔离且超过 ${days} 天的条目</b>；开启前已存在的旧条目受保护，需手动确认清理。<span class="enh-muted">${esc(lastText)}</span>`
        : `自动清理未开启（开关在「设置 → 隔离设置」）。<b>开启前已隔离的旧条目不会被自动删除</b>；下方「预览过期项 / 清理过期项」为手动操作，确认后才会删除。<span class="enh-muted">${esc(lastText)}</span>`;
    }
  }

  function renderQuarantineStats(data) {
    const box = $('#enh-q-stats');
    if (!box) return;
    const st = data.stats || {};
    const cfg = data.auto_clean || {};
    const cards = [
      ['隔离条目', `${st.total || 0}`, `当前显示 ${st.shown || 0} 条`, 'is-strong'],
      ['已过期', `${st.expired || 0}`, `按 ${Number(data.days) || cfg.days || 30} 天阈值`, st.expired ? 'is-warn' : ''],
      ['自动清理候选', `${st.auto_eligible || 0}`, cfg.enabled ? '开启后新隔离且过期' : '自动清理未开启', st.auto_eligible ? 'is-danger' : ''],
      ['开启前受保护', `${st.arm_protected || 0}`, '不会自动清理，需手动确认', st.arm_protected ? 'is-protect' : ''],
      ['占用空间', fmtSize(st.total_size || 0), `${st.pq || 0} 条 PQ · ${st.legacy || 0} 条旧格式`, ''],
    ];
    box.innerHTML = cards.map(([label, value, sub, tone]) => `
      <div class="enh-stat ${tone}">
        <div class="enh-stat-label">${esc(label)}</div>
        <div class="enh-stat-value">${esc(value)}</div>
        <div class="enh-stat-sub">${esc(sub)}</div>
      </div>`).join('');
  }

  function renderQuarantineList() {
    const box = $('#enh-q-list');
    if (!box) return;
    const items = enh.q.items || [];
    if (!items.length) {
      box.innerHTML = '<div class="enh-empty">没有匹配的隔离条目。<br />被隔离的文件会以加密形式保存在本机，可在确认安全后还原。</div>';
      updateQSelectionUI();
      return;
    }
    box.innerHTML = items.map((item) => {
      const sha = String(item.sha256 || '').toLowerCase();
      const checked = enh.q.selected.has(sha) ? 'checked' : '';
      const verdict = ['malicious', 'suspicious', 'clean'].includes(item.verdict) ? item.verdict : 'malicious';
      const vlabel = item.verdict_label || ({ malicious: '恶意', suspicious: '可疑', clean: '安全' }[verdict] || item.verdict || '未知');
      const name = baseName(item.original_path || '') || `${sha.slice(0, 16)}…`;
      const badges = [];
      badges.push(`<span class="enh-verdict is-${verdict}">${esc(vlabel)}</span>`);
      if (item.expired) badges.push(`<span class="enh-chip is-danger">已过期 · ${Number(item.age_days) || 0} 天</span>`);
      if (item.auto_eligible) badges.push('<span class="enh-chip is-danger">自动清理候选</span>');
      if (item.arm_protected) badges.push('<span class="enh-chip is-protect">开启前旧条目 · 仅手动清理</span>');
      if (!item.expired) badges.push(`<span class="enh-chip">未过期 · ${Number(item.age_days) || 0} 天</span>`);
      if (item.encryption_label) badges.push(`<span class="enh-chip">${esc(item.encryption_label)}</span>`);
      return `<label class="enh-row ${item.expired ? 'is-expired' : ''} ${item.arm_protected ? 'is-protected' : ''}">
        <input type="checkbox" class="enh-q-check" data-sha="${esc(sha)}" ${checked} />
        <div class="enh-row-main">
          <div class="enh-row-title" title="${esc(item.original_path || '')}">${esc(name)}</div>
          <div class="enh-row-sub mono" title="${esc(item.original_path || '')}">${esc(item.original_path || '（无原始路径记录）')}</div>
          <div class="enh-row-meta">${badges.join('')}</div>
          <div class="enh-row-foot">隔离时间：${esc(item.quarantined_at || '—')} · 大小 ${esc(fmtSize(item.size))} · SHA256 <span class="mono" title="${esc(sha)}">${esc(sha.slice(0, 20))}…</span>
            <button class="mini-btn enh-hash-copy" type="button" data-enh-q-copy="${esc(sha)}" title="复制完整 SHA-256（不改变勾选状态）">复制哈希</button>
          </div>
        </div>
      </label>`;
    }).join('');
    box.querySelectorAll('.enh-q-check').forEach((checkbox) => {
      checkbox.addEventListener('change', () => {
        const sha = checkbox.dataset.sha;
        if (checkbox.checked) enh.q.selected.add(sha); else enh.q.selected.delete(sha);
        updateQSelectionUI();
      });
    });
    updateQSelectionUI();
  }

  function qExpireDays() {
    const raw = Number(enh.q.days);
    return Number.isFinite(raw) && raw >= 1 && raw <= 365 ? Math.floor(raw) : 30;
  }

  function renderQuarantinePreview(preview, { title = '' } = {}) {
    const pane = $('#enh-q-preview');
    if (!pane) return;
    pane.hidden = false;
    const candidates = Array.isArray(preview.candidates) ? preview.candidates : [];
    const autoList = Array.isArray(preview.auto_candidates) ? preview.auto_candidates : [];
    const rows = candidates.slice(0, 80).map((item) => {
      const badge = item.auto_eligible
        ? '<span class="enh-chip is-danger">自动清理候选</span>'
        : '<span class="enh-chip is-protect">开启前旧条目 · 需手动确认</span>';
      return `<div class="enh-preview-row">
        <span class="enh-preview-name" title="${esc(item.original_path || '')}">${esc(baseName(item.original_path || '') || item.sha256.slice(0, 16))}</span>
        ${badge}
        <span class="enh-muted">${Number(item.age_days) || 0} 天前隔离 · ${esc(fmtSize(item.size))}</span>
      </div>`;
    }).join('');
    pane.innerHTML = `<div class="enh-preview-head">
        <div><b>${esc(title || '过期项预览')}</b> · 阈值 ${Number(preview.days) || enh.q.days} 天 · 过期共 <b>${candidates.length}</b> 条（自动可清理 ${autoList.length} 条，开启前受保护 ${Number(preview.protected_count) || 0} 条）</div>
        <button class="mini-btn" type="button" data-enh-preview-close>收起</button>
      </div>
      <div class="enh-preview-note">${esc(preview.note || '')} 预览不会删除任何文件。</div>
      ${rows || '<div class="enh-empty enh-empty-sm">没有超过当前天数的隔离条目。</div>'}
      ${candidates.length > 80 ? `<div class="enh-muted">仅显示前 80 条，共 ${candidates.length} 条。</div>` : ''}`;
    const close = pane.querySelector('[data-enh-preview-close]');
    if (close) close.addEventListener('click', () => { pane.hidden = true; });
  }

  async function loadQuarantineEnh({ syncAuto = false, silent = false } = {}) {
    const seq = ++enh.q.seq;
    enh.q.loading = true;
    const list = $('#enh-q-list');
    if (list && !silent && !enh.q.items.length) list.innerHTML = '<div class="enh-empty">正在读取隔离区…</div>';
    try {
      const query = ($('#enh-q-search') && $('#enh-q-search').value.trim()) || '';
      const verdict = ($('#enh-q-verdict') && $('#enh-q-verdict').value) || '';
      const sort = ($('#enh-q-sort') && $('#enh-q-sort').value) || 'newest';
      const data = await callApi('quarantine_enhanced', query, verdict, sort, null);
      if (seq !== enh.q.seq) return;
      if (!data || !data.ok) throw new Error((data && data.error) || '读取隔离区失败');
      const items = Array.isArray(data.items) ? data.items : [];
      enh.q.items = items;
      const valid = new Set(items.map((x) => x.sha256));
      enh.q.selected = new Set([...enh.q.selected].filter((sha) => valid.has(sha)));
      enh.q.days = Number(data.days) || (data.auto_clean && data.auto_clean.days) || 30;
      renderQuarantineStats(data);
      if (data.auto_clean) renderQAutoCard(data.auto_clean);
      renderQuarantineList();
    } catch (error) {
      if (seq !== enh.q.seq) return;
      if (list) list.innerHTML = `<div class="enh-empty is-error">读取隔离区失败：${esc(errorText(error))}</div>`;
    } finally {
      if (seq === enh.q.seq) enh.q.loading = false;
    }
  }

  async function runQuarantineBatch(action) {
    const hashes = qSelectedHashes();
    if (!hashes.length) { toast('请先勾选隔离条目'); return; }
    if (action === 'restore') {
      const ok = await secureConfirm('批量还原隔离文件',
        `将还原 ${hashes.length} 条隔离记录并先解密校验；目标位置若已存在同名文件会拒绝覆盖并列出失败明细。请确认来源已核实安全。`,
        '还原所选', true);
      if (!ok) return;
    } else if (!await secureConfirm('永久删除隔离文件',
      `将永久删除 ${hashes.length} 条隔离记录及其隔离副本，删除后无法恢复。`, '永久删除', true)) {
      return;
    }
    try {
      const res = await callApi('quarantine_batch', action, hashes, true);
      if (!res) { toast('操作失败：无响应', 'error'); return; }
      if (action === 'restore') {
        const failed = Array.isArray(res.failed) ? res.failed : [];
        toast(failed.length ? `已还原 ${res.restored || 0} 个，${failed.length} 个失败：${failed[0].error || ''}` : `已还原 ${res.restored || 0} 个文件`, failed.length ? 'warn' : 'success');
      } else {
        const failed = Array.isArray(res.failed) ? res.failed : [];
        toast(failed.length ? `已删除 ${res.deleted || 0} 条，${failed.length} 条失败` : `已删除 ${res.deleted || 0} 条隔离记录`, failed.length ? 'warn' : 'success');
      }
      enh.q.selected.clear();
      const preview = $('#enh-q-preview');
      if (preview) preview.hidden = true;
      await loadQuarantineEnh({ syncAuto: true });
    } catch (error) {
      toast(`批量操作失败：${errorText(error)}`, 'error');
    }
  }

  function bindQuarantineEvents() {
    $('#enh-q-list')?.addEventListener('click', (event) => {
      const copyBtn = event.target.closest ? event.target.closest('[data-enh-q-copy]') : null;
      if (!copyBtn) return;
      event.preventDefault();
      event.stopPropagation();
      void copyText(copyBtn.dataset.enhQCopy || '', '已复制完整 SHA-256');
    });
    const search = $('#enh-q-search');
    if (search) {
      const reload = debounce(() => { void loadQuarantineEnh(); }, 260);
      search.addEventListener('input', reload);
    }
    ['#enh-q-verdict', '#enh-q-sort'].forEach((selector) => {
      $(selector)?.addEventListener('change', () => { enh.q.selected.clear(); void loadQuarantineEnh(); });
    });
    $('#enh-q-refresh')?.addEventListener('click', () => void loadQuarantineEnh({ syncAuto: true }));
    $('#enh-q-verify')?.addEventListener('click', async () => {
      const btn = $('#enh-q-verify');
      const note = $('#enh-q-verify-note');
      if (btn) btn.disabled = true;
      try {
        const res = await callApi('quarantine_verify');
        const failed = Array.isArray(res && res.failed) ? res.failed : [];
        if (!res || res.ok === false) {
          const first = failed[0] || {};
          const detail = failed.length
            ? `：${String(first.sha256 || '').slice(0, 12)}… ${String((first.errors || [])[0] || '')}`
            : `：${(res && res.error) || '未知错误'}`;
          if (note) {
            note.hidden = false;
            note.textContent = `隔离区校验发现 ${Number(res && res.failed_count) || failed.length || 1} 条异常${detail}`;
          }
          toast(`隔离区校验未通过${detail}`, 'warn');
          return;
        }
        const checked = Number(res.checked) || 0;
        if (note) {
          note.hidden = false;
          note.textContent = `完整性校验通过：${checked} 条隔离项的密文、元数据、解密内容与 SHA-256 均正常（${res.checked_at || ''}）。`;
        }
        toast(`隔离区完整性校验通过：${checked} 条`, 'success');
      } catch (error) {
        toast(`隔离区校验失败：${errorText(error)}`, 'error');
      } finally {
        if (btn) btn.disabled = false;
      }
    });
    $('#enh-q-export')?.addEventListener('click', async () => {
      try {
        const res = await callApi('export_quarantine_csv');
        if (!res || res.ok === false) throw new Error((res && res.error) || '导出失败');
        toast(`已导出 ${res.count || 0} 条隔离记录：${res.path || ''}`);
      } catch (error) { toast(`导出隔离清单失败：${errorText(error)}`, 'error'); }
    });
    const selectAll = $('#enh-q-select-all');
    if (selectAll) {
      selectAll.addEventListener('change', () => {
        if (selectAll.checked) enh.q.items.forEach((item) => enh.q.selected.add(item.sha256));
        else enh.q.selected.clear();
        $$('.enh-q-check', $('#enh-q-list') || document).forEach((box) => { box.checked = selectAll.checked; });
        updateQSelectionUI();
      });
    }
    $('#enh-q-restore')?.addEventListener('click', () => void runQuarantineBatch('restore'));
    $('#enh-q-delete')?.addEventListener('click', () => void runQuarantineBatch('delete'));

    $('#enh-q-preview-btn')?.addEventListener('click', async () => {
      const days = qExpireDays();
      try {
        const res = await callApi('quarantine_auto_clean_preview', days, true);
        if (!res || !res.ok) { toast((res && res.error) || '预览失败', 'error'); return; }
        enh.q.preview = res;
        renderQuarantinePreview(res, { title: '全部过期项预览（含开启前旧条目）' });
        toast(`预览完成：${res.count || 0} 条已过期，${res.auto_count || 0} 条属于自动清理候选（未删除）`);
      } catch (error) { toast(`预览失败：${errorText(error)}`, 'error'); }
    });

    $('#enh-q-manual-run')?.addEventListener('click', async () => {
      const days = qExpireDays();
      try {
        const preview = await callApi('quarantine_auto_clean_run', true, false, days, 'manual');
        if (!preview || !preview.ok) { toast((preview && preview.error) || '预览失败', 'error'); return; }
        renderQuarantinePreview(preview, { title: `手动清理预览（阈值 ${days} 天）` });
        if (!preview.count) { toast(`没有超过 ${days} 天的隔离条目`); return; }
        const protectedCount = Number(preview.protected_count) || 0;
        const ok = await secureConfirm('手动清理全部过期项',
          `将永久删除 ${preview.count} 条隔离时间超过 ${days} 天的条目${protectedCount ? `（其中 ${protectedCount} 条是开启自动清理前已存在的旧条目/受保护项，仅此手动流程可清理）` : ''}。\n此操作不依赖自动清理开关，删除后无法恢复，请核对预览后再确认。`,
          '永久删除', true);
        if (!ok) return;
        const res = await callApi('quarantine_auto_clean_run', false, true, days, 'manual');
        if (!res || !res.ok) {
          toast(`清理完成但存在失败：删除 ${res?.deleted || 0} 条，失败 ${(res?.failed || []).length} 条`, 'warn');
        } else {
          toast(`已手动清理 ${res.deleted || 0} 条过期隔离条目`);
        }
        await loadQuarantineEnh({ syncAuto: true });
      } catch (error) { toast(`手动清理失败：${errorText(error)}`, 'error'); }
    });
  }

  /* ============================================================ 启动项 */
  function updateSSelectionUI() {
    const all = $('#enh-s-select-all');
    const selectable = enh.s.items.filter((item) => item.can_disable);
    const selected = selectable.filter((item) => enh.s.selected.has(item.id));
    if (all) {
      all.checked = selectable.length > 0 && selected.length >= selectable.length;
      all.indeterminate = selected.length > 0 && selected.length < selectable.length;
    }
    const info = $('#enh-s-selected');
    const selectedItems = enh.s.items.filter((item) => item.can_disable && enh.s.selected.has(item.id));
    if (info) {
      const on = selectedItems.filter((item) => item.enabled).length;
      const off = selectedItems.length - on;
      info.textContent = selectedItems.length ? `已选 ${selectedItems.length} 项（启用 ${on} · 已禁用 ${off}）` : '已选 0 项';
    }
    const enableBtn = $('#enh-s-enable');
    const disableBtn = $('#enh-s-disable');
    if (enableBtn) enableBtn.disabled = !selectedItems.some((item) => !item.enabled);
    if (disableBtn) disableBtn.disabled = !selectedItems.some((item) => item.enabled);
  }

  function renderStartupStats(stats, allItems = []) {
    const box = $('#enh-s-stats');
    if (!box) return;
    const s = stats || {};
    const missing = (allItems || []).filter((item) => item && !item.exists).length;
    const broken = s.broken !== undefined ? s.broken : missing;
    const cards = [
      ['启动项总数', `${s.total || 0}`, `启用 ${s.enabled || 0} · 已禁用 ${s.disabled || 0}`, 'is-strong'],
      ['有风险', `${s.risky || 0}`, '中危 / 高危 / 严重（不含失效项）', s.risky ? 'is-danger' : ''],
      ['严重', `${s.critical || 0}`, '风险评分 ≥ 70', s.critical ? 'is-danger' : ''],
      ['高危', `${s.high || 0}`, '风险评分 45–69', s.high ? 'is-warn' : ''],
      ['启动项失效', `${broken || 0}`, '目标文件缺失，仅作清理提示，不计风险', broken ? 'is-warn' : ''],
    ];
    box.innerHTML = cards.map(([label, value, sub, tone]) => `
      <div class="enh-stat ${tone}">
        <div class="enh-stat-label">${esc(label)}</div>
        <div class="enh-stat-value">${esc(value)}</div>
        <div class="enh-stat-sub">${esc(sub)}</div>
      </div>`).join('');
  }

  function renderStartupList(data) {
    const box = $('#enh-s-list');
    if (!box) return;
    const items = data.items || [];
    if (!items.length) {
      box.innerHTML = `<div class="enh-empty">${data.filtered ? '没有匹配筛选条件的启动项。' : '没有找到启动项。'}</div>`;
      updateSSelectionUI();
      return;
    }
    box.innerHTML = items.map((item) => {
      const id = String(item.id || '');
      const enabled = Boolean(item.enabled);
      const exists = Boolean(item.exists);
      const broken = Boolean(item.broken);
      const level = ['critical', 'high', 'medium', 'low', 'none'].includes(item.risk_level) ? item.risk_level : 'none';
      const tags = Array.isArray(item.risk_tags) ? item.risk_tags : [];
      const checked = enh.s.selected.has(id) ? 'checked' : '';
      const disabledCheck = !item.can_disable ? 'disabled' : '';
      const sigStatus = String(item.signature_status || '').toLowerCase();
      const signedOk = Boolean(item.trusted_publisher || item.signature_verified
        || ['valid', 'trusted', 'signed'].includes(sigStatus));
      const trustLabel = item.trust_label || (item.trusted_publisher ? '可信发布者签名'
        : (signedOk ? '已签名（证书链有效）' : (exists ? '未签名/无法验证' : '')));
      const trustClass = (item.trusted_publisher || signedOk) ? 'is-ok' : (exists ? 'is-warn' : '');
      const badges = [
        `<span class="enh-verdict is-${enabled ? 'on' : 'off'}">${enabled ? '已启用' : '已禁用'}</span>`,
        broken ? '<span class="enh-chip is-warn">启动项损坏 · 目标不存在（非风险）</span>' : riskBadge(level, item.risk_label, item.risk_score),
        item.source ? `<span class="enh-chip">${esc(item.source)}</span>` : '',
        !broken && item.user_writable ? `<span class="enh-chip ${signedOk ? '' : 'is-warn'}">用户可写目录</span>` : '',
        trustLabel && !broken ? `<span class="enh-chip ${trustClass}">${esc(trustLabel)}</span>` : '',
        item.company ? `<span class="enh-chip">${esc(item.company)}</span>` : '',
      ].filter(Boolean).join('');
      const tagHtml = tags.length && !broken
        ? `<div class="enh-tags">${tags.map((tag) => `<span class="enh-tag">${esc(tag)}</span>`).join('')}</div>` : '';
      const actions = [];
      if (exists && item.path) {
        actions.push(`<button class="btn btn-sm btn-secondary" type="button" data-enh-s-scan="${esc(id)}">扫描</button>`);
      }
      if (item.path || item.lnk_path) {
        actions.push(`<button class="btn btn-sm btn-ghost" type="button" data-enh-s-locate="${esc(id)}">定位</button>`);
      }
      if (item.can_disable) {
        actions.push(enabled
          ? `<button class="btn btn-sm btn-danger-ghost" type="button" data-enh-s-toggle="${esc(id)}" data-enh-s-next="disable">禁用</button>`
          : `<button class="btn btn-sm btn-primary" type="button" data-enh-s-toggle="${esc(id)}" data-enh-s-next="enable">启用</button>`);
      }
      return `<div class="enh-row enh-startup-row ${enabled ? '' : 'is-off'} ${!broken && (level === 'critical' || level === 'high') ? 'is-risky' : ''}">
        <input type="checkbox" class="enh-s-check" data-id="${esc(id)}" ${checked} ${disabledCheck} title="${item.can_disable ? '选择此启动项' : '该启动项不支持批量启停'}" />
        <div class="enh-row-main">
          <div class="enh-row-title"><span class="enh-risk-dot is-${broken ? 'none' : level}"></span>${esc(item.name || item.command || '未命名启动项')}</div>
          <div class="enh-row-sub mono" title="${esc(item.command || item.path || '')}">${esc(item.command || item.path || '—')}</div>
          <div class="enh-row-meta">${badges}</div>
          ${tagHtml}
        </div>
        <div class="enh-row-actions">${actions.join('')}</div>
      </div>`;
    }).join('');

    box.querySelectorAll('.enh-s-check').forEach((checkbox) => {
      checkbox.addEventListener('change', () => {
        const id = checkbox.dataset.id;
        if (checkbox.checked) enh.s.selected.add(id); else enh.s.selected.delete(id);
        updateSSelectionUI();
      });
    });
    updateSSelectionUI();
  }

  async function loadStartupEnh({ silent = false } = {}) {
    const seq = ++enh.s.seq;
    enh.s.loading = true;
    const box = $('#enh-s-list');
    if (box && !silent) box.innerHTML = '<div class="enh-empty">正在读取启动项并评估风险…</div>';
    try {
      const query = ($('#enh-s-search') && $('#enh-s-search').value.trim()) || '';
      const status = ($('#enh-s-status') && $('#enh-s-status').value) || 'all';
      const risk = ($('#enh-s-risk') && $('#enh-s-risk').value) || 'all';
      const sort = ($('#enh-s-sort') && $('#enh-s-sort').value) || 'risk';
      const data = await callApi('startup_enhanced', query, status, risk, sort);
      if (seq !== enh.s.seq) return;
      if (!data || !data.ok) throw new Error((data && data.error) || '读取启动项失败');
      enh.s.items = Array.isArray(data.items) ? data.items : [];
      enh.s.allItems = Array.isArray(data.all_items) ? data.all_items : enh.s.items;
      enh.s.stats = data.stats || {};
      const valid = new Set(enh.s.items.filter((x) => x.can_disable).map((x) => x.id));
      enh.s.selected = new Set([...enh.s.selected].filter((id) => valid.has(id)));
      renderStartupStats(data.stats, enh.s.allItems);
      renderStartupList(data);
      const note = $('#enh-s-note');
      if (note) {
        note.textContent = `${data.admin ? '管理员权限：系统级启动项也可操作。' : '普通用户权限：仅当前用户启动项可启停，系统级项目需要管理员。'}`
          + (data.note ? ` ${data.note}` : '') + (data.filtered ? ` 当前筛选显示 ${data.shown || 0} / ${(data.all_items || []).length} 项。` : '');
      }
      void loadStartupSnapshot({ silent: true });
    } catch (error) {
      if (seq !== enh.s.seq) return;
      if (box) box.innerHTML = `<div class="enh-empty is-error">读取启动项失败：${esc(errorText(error))}</div>`;
    } finally {
      if (seq === enh.s.seq) enh.s.loading = false;
    }
  }

  function renderStartupSnapshotStatus(data) {
    const meta = $('#enh-s-snapshot-meta');
    const restoreBtn = $('#enh-s-snapshot-restore');
    const delBtn = $('#enh-s-snapshot-delete');
    const snapshot = data && data.snapshot;
    enh.s.snapshot = snapshot || null;
    const current = (data && data.current) || {};
    const hasCurrent = Object.prototype.hasOwnProperty.call(current, 'total');
    const curText = hasCurrent ? `当前 ${current.total || 0} 项（启用 ${current.enabled || 0} · 禁用 ${current.disabled || 0}）` : '';
    if (!snapshot) {
      if (meta) {
        meta.textContent = data && data.error ? `快照不可用：${data.error}` : `尚未备份${curText ? ` · ${curText}` : ''}`;
        meta.title = data && data.error ? data.error : '点击“备份当前状态”记录当前启动项的启用 / 禁用状态。';
      }
      if (restoreBtn) restoreBtn.disabled = true;
      if (delBtn) delBtn.disabled = true;
      return;
    }
    const counts = snapshot.counts || {};
    if (meta) {
      meta.textContent = `已备份 ${snapshot.saved_at_text || '—'} · ${counts.total || 0} 项（启用 ${counts.enabled || 0} / 禁用 ${counts.disabled || 0}）${curText ? ` · ${curText}` : ''}`;
      meta.title = '恢复前会先预览差异；只修改仍存在、目标文件存在且支持启停的项；快照后新增的启动项不受影响。';
    }
    if (restoreBtn) restoreBtn.disabled = false;
    if (delBtn) delBtn.disabled = false;
  }

  async function loadStartupSnapshot({ silent = false } = {}) {
    const meta = $('#enh-s-snapshot-meta');
    if (meta && !silent && !enh.s.snapshot) meta.textContent = '正在读取快照…';
    try {
      const data = await callApi('startup_snapshot_status');
      if (!data || data.ok === false) {
        if (meta) meta.textContent = `快照状态不可用：${(data && data.error) || '读取失败'}`;
        const restoreBtn = $('#enh-s-snapshot-restore');
        const delBtn = $('#enh-s-snapshot-delete');
        if (restoreBtn) restoreBtn.disabled = true;
        if (delBtn) delBtn.disabled = true;
        return;
      }
      renderStartupSnapshotStatus(data);
    } catch (error) {
      if (meta) meta.textContent = `快照状态读取失败：${errorText(error)}`;
    }
  }

  async function saveStartupSnapshot() {
    const btn = $('#enh-s-snapshot-save');
    if (btn) btn.disabled = true;
    try {
      const res = await callApi('startup_snapshot_save');
      if (!res || !res.ok) { toast((res && res.error) || '保存启动项快照失败', 'error'); return; }
      await loadStartupSnapshot({ silent: true });
      const counts = (res.snapshot && res.snapshot.counts) || {};
      toast(`已备份启动项状态：${counts.total || 0} 项（启用 ${counts.enabled || 0} / 禁用 ${counts.disabled || 0}）`);
    } catch (error) {
      toast(`保存启动项快照失败：${errorText(error)}`, 'error');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function deleteStartupSnapshot() {
    const ok = await secureConfirm('删除启动项快照',
      '将删除已保存的启动项状态快照；不会改变当前任何启动项的启用 / 禁用状态。',
      '删除快照', true);
    if (!ok) return;
    try {
      const res = await callApi('startup_snapshot_delete');
      if (!res || !res.ok) { toast((res && res.error) || '删除启动项快照失败', 'error'); return; }
      await loadStartupSnapshot({ silent: true });
      toast(res.deleted ? '已删除启动项快照' : '当前没有已保存的启动项快照');
    } catch (error) {
      toast(`删除启动项快照失败：${errorText(error)}`, 'error');
    }
  }

  function startupSnapshotPreviewText(res) {
    const plan = Array.isArray(res.plan) ? res.plan : [];
    const skipped = Array.isArray(res.skipped) ? res.skipped : [];
    const lines = [`将按快照恢复 ${plan.length} 个启动项（启用 ${res.to_enable || 0} 项，禁用 ${res.to_disable || 0} 项）：`];
    plan.slice(0, 8).forEach((row) => {
      lines.push(`• ${row.action === 'enable' ? '启用' : '禁用'}：${row.name || row.id}`);
    });
    if (plan.length > 8) lines.push(`… 其余 ${plan.length - 8} 个同批执行`);
    lines.push('', `与快照一致 ${res.unchanged || 0} 项，跳过 ${skipped.length} 项。`);
    skipped.slice(0, 3).forEach((row) => {
      lines.push(`• 跳过 ${row.name || row.id}：${row.reason || '当前不可操作'}`);
    });
    if (skipped.length > 3) lines.push(`… 另有 ${skipped.length - 3} 项跳过`);
    if (res.new_count) lines.push(`快照之后新增的 ${res.new_count} 项不受影响。`);
    lines.push('', '执行前会再次校验当前状态，失败项会单独列出；不会删除或新建启动项。');
    return lines.join('\n');
  }

  async function restoreStartupSnapshot() {
    if (enh.s.snapshotBusy) return;
    enh.s.snapshotBusy = true;
    const restoreBtn = $('#enh-s-snapshot-restore');
    if (restoreBtn) restoreBtn.disabled = true;
    try {
      const preview = await callApi('startup_snapshot_restore', true, false);
      if (!preview || !preview.ok) { toast((preview && preview.error) || '读取恢复预览失败', 'error'); return; }
      if (!preview.apply_count) {
        const extra = preview.skipped_count ? `，另有 ${preview.skipped_count} 项因缺失或不可操作跳过` : '';
        const added = preview.new_count ? `；快照后新增的 ${preview.new_count} 项不受影响` : '';
        toast(`当前启动项状态与快照一致，无需恢复${extra}${added}`, preview.skipped_count ? 'warn' : 'success');
        return;
      }
      const ok = await secureConfirm('按快照恢复启动项状态',
        startupSnapshotPreviewText(preview), '恢复快照', true);
      if (!ok) return;
      const res = await callApi('startup_snapshot_restore', false, true);
      if (!res || !res.ok) { toast((res && res.error) || '恢复启动项快照失败', 'error'); return; }
      const failed = Array.isArray(res.failed) ? res.failed : [];
      if (failed.length) {
        toast(`已恢复 ${res.succeeded || 0} 个，失败 ${failed.length} 个：${failed[0].error || '操作失败'}`, 'warn');
      } else {
        toast(`已按快照恢复 ${res.succeeded || 0} 个启动项${res.skipped_count ? `，跳过 ${res.skipped_count} 项` : ''}`);
      }
      enh.s.selected.clear();
      await loadStartupEnh();
    } catch (error) {
      toast(`恢复启动项快照失败：${errorText(error)}`, 'error');
    } finally {
      enh.s.snapshotBusy = false;
      if (restoreBtn) restoreBtn.disabled = !enh.s.snapshot;
    }
  }

  async function runStartupBatch(action) {
    const byId = new Map(enh.s.items.map((item) => [String(item.id), item]));
    const ids = [...enh.s.selected].filter((id) => {
      const item = byId.get(String(id));
      if (!item || !item.can_disable) return false;
      return action === 'disable' ? Boolean(item.enabled) : !item.enabled;
    });
    if (!ids.length) { toast(action === 'disable' ? '请先勾选已启用的启动项' : '请先勾选已禁用的启动项'); return; }
    if (action === 'disable') {
      const ok = await secureConfirm('批量禁用启动项',
        `将备份并禁用 ${ids.length} 个启动项。可在本面板重新启用；系统级项目需要管理员权限，失败项会单独列出。`,
        '批量禁用', true);
      if (!ok) return;
    }
    try {
      const res = await callApi('startup_batch', action, ids);
      if (!res) { toast('批量操作失败：无响应', 'error'); return; }
      const failed = Array.isArray(res.failed) ? res.failed : [];
      if (failed.length) {
        toast(`${action === 'disable' ? '禁用' : '启用'}成功 ${res.succeeded || 0} 个，失败 ${failed.length} 个：${failed[0].error || ''}`, 'warn');
      } else {
        toast(`已${action === 'disable' ? '禁用' : '启用'} ${res.succeeded || 0} 个启动项`);
      }
      enh.s.selected.clear();
      await loadStartupEnh();
    } catch (error) {
      toast(`批量操作失败：${errorText(error)}`, 'error');
    }
  }

  function bindStartupEvents() {
    const search = $('#enh-s-search');
    if (search) {
      const reload = debounce(() => void loadStartupEnh(), 240);
      search.addEventListener('input', reload);
    }
    ['#enh-s-status', '#enh-s-risk', '#enh-s-sort'].forEach((selector) => {
      $(selector)?.addEventListener('change', () => void loadStartupEnh());
    });
    $('#enh-s-refresh')?.addEventListener('click', () => void loadStartupEnh());
    $('#enh-s-snapshot-save')?.addEventListener('click', () => void saveStartupSnapshot());
    $('#enh-s-snapshot-restore')?.addEventListener('click', () => void restoreStartupSnapshot());
    $('#enh-s-snapshot-delete')?.addEventListener('click', () => void deleteStartupSnapshot());
    const selectAll = $('#enh-s-select-all');
    if (selectAll) {
      selectAll.addEventListener('change', () => {
        const ids = enh.s.items.filter((item) => item.can_disable).map((item) => item.id);
        if (selectAll.checked) ids.forEach((id) => enh.s.selected.add(id));
        else ids.forEach((id) => enh.s.selected.delete(id));
        $$('.enh-s-check', $('#enh-s-list') || document).forEach((box) => {
          if (!box.disabled) box.checked = selectAll.checked;
        });
        updateSSelectionUI();
      });
    }
    $('#enh-s-enable')?.addEventListener('click', () => void runStartupBatch('enable'));
    $('#enh-s-disable')?.addEventListener('click', () => void runStartupBatch('disable'));
    $('#enh-s-clean-broken')?.addEventListener('click', async () => {
      const broken = (enh.s.allItems || []).filter((item) => item && item.broken && item.enabled);
      if (!broken.length) { toast('没有已启用的失效启动项'); return; }
      const ok = await secureConfirm('清理失效启动项',
        `将禁用并备份 ${broken.length} 个目标文件不存在的启动项（失效项仅作清理，不计风险）。\n注册表项会移除并保存原值，启动目录文件会移入备份区，可在本面板重新启用；系统级项目需要管理员权限，失败项会单独列出。`,
        '清理', true);
      if (!ok) return;
      try {
        const res = await callApi('startup_batch', 'disable', broken.map((item) => item.id));
        if (!res) { toast('清理失败：无响应', 'error'); return; }
        const failed = Array.isArray(res.failed) ? res.failed : [];
        if (failed.length) toast(`已清理 ${res.succeeded || 0} 个，失败 ${failed.length} 个：${failed[0].error || ''}`, 'warn');
        else toast(`已清理 ${res.succeeded || 0} 个失效启动项`);
        await loadStartupEnh();
      } catch (error) { toast(`清理失效项失败：${errorText(error)}`, 'error'); }
    });
    $('#enh-s-scan')?.addEventListener('click', () => {
      const paths = (enh.s.allItems || []).filter((item) => item.enabled && item.exists && item.path).map((item) => item.path);
      if (!paths.length) { toast('没有可扫描的启动项目标'); return; }
      const added = Bridge.addCustomTargets(paths);
      Bridge.closePanel();
      toast(added ? `已加入 ${added} 个启动项目标，点「开始扫描」检查` : '这些启动项目标已在扫描列表中');
    });

    $('#enh-s-list')?.addEventListener('click', async (event) => {
      const scanBtn = event.target.closest('[data-enh-s-scan]');
      if (scanBtn) {
        const item = enh.s.items.find((x) => String(x.id) === scanBtn.dataset.enhSScan);
        if (!item || !item.path) return;
        const added = Bridge.addCustomTargets([item.path]);
        toast(added ? `已加入扫描：${baseName(item.path)}` : '该路径已在扫描列表中');
        return;
      }
      const locateBtn = event.target.closest('[data-enh-s-locate]');
      if (locateBtn) {
        const item = enh.s.items.find((x) => String(x.id) === locateBtn.dataset.enhSLocate);
        if (!item || (!item.path && !item.lnk_path)) return;
        const locateTarget = item.lnk_path || item.path;
        try {
          const res = await callApi('open_path', dirName(locateTarget) || locateTarget);
          if (res && res.ok === false) toast(res.error || '无法打开', 'error');
        } catch (error) { toast(`无法打开：${errorText(error)}`, 'error'); }
        return;
      }
      const toggleBtn = event.target.closest('[data-enh-s-toggle]');
      if (toggleBtn) {
        const item = enh.s.items.find((x) => String(x.id) === toggleBtn.dataset.enhSToggle);
        if (!item) return;
        const action = toggleBtn.dataset.enhSNext;
        if (action === 'disable') {
          const ok = await secureConfirm('禁用启动项', `将禁用启动项「${item.name}」。\n\n注册表项会先备份原值，启动目录文件会移入备份区，可在本面板重新启用。`, '禁用', true);
          if (!ok) return;
        }
        try {
          const res = await callApi('startup_batch', action, [item.id]);
          if (!res || !res.ok) {
            const err = res && res.failed && res.failed[0] ? res.failed[0].error : (res && res.error) || '操作失败';
            toast(err, 'error');
            return;
          }
          toast(action === 'disable' ? '已禁用，可随时恢复' : '已恢复启动');
          await loadStartupEnh();
        } catch (error) { toast(`操作失败：${errorText(error)}`, 'error'); }
      }
    });
  }

  /* ============================================================ 信任区 */
  function trustKey(item) {
    if (!item) return '';
    return String(item.key || item.sha256 || (item.exclusion_id ? `path:${item.exclusion_id}` : '') || '');
  }

  function trustSelectedHashes() {
    return [...enh.t.selected];
  }

  function updateTrustSelectionUI() {
    const shown = new Set(enh.t.items.map((item) => trustKey(item)));
    const selected = [...enh.t.selected].filter((key) => shown.has(key));
    const all = $('#enh-t-select-all');
    if (all) {
      all.checked = enh.t.items.length > 0 && selected.length >= enh.t.items.length;
      all.indeterminate = selected.length > 0 && selected.length < enh.t.items.length;
    }
    const btn = $('#enh-t-remove');
    if (btn) btn.disabled = selected.length === 0;
  }

  function renderTrustStats(stats) {
    const box = $('#enh-t-stats');
    if (!box) return;
    const s = stats || {};
    const cards = [
      ['信任总数', `${s.total || 0}`, `当前显示 ${s.shown || 0} 条`, 'is-strong'],
      ['文件信任', `${s.file || 0}`, '记录来源路径，可检测失效/变化', ''],
      ['目录豁免', `${s.dir || 0}`, '整个目录跳过手动 / 定时扫描', ''],
      ['仅哈希', `${s.hash || 0}`, '历史导入或只按内容哈希匹配', ''],
      ['临时信任', `${s.temporary || 0}`, '到期后自动撤销并写审计', s.temporary ? 'is-warn' : ''],
      ['路径失效 / 变化', `${s.invalid || 0}`, '可一键清理失效条目', s.invalid ? 'is-danger' : ''],
    ];
    box.innerHTML = cards.map(([label, value, sub, tone]) => `
      <div class="enh-stat ${tone}">
        <div class="enh-stat-label">${esc(label)}</div>
        <div class="enh-stat-value">${esc(value)}</div>
        <div class="enh-stat-sub">${esc(sub)}</div>
      </div>`).join('');
  }

  function renderTrustList() {
    const box = $('#enh-t-list');
    if (!box) return;
    const items = enh.t.items || [];
    if (!items.length) {
      box.innerHTML = '<div class="enh-empty">没有匹配的信任条目。</div>';
      updateTrustSelectionUI();
      return;
    }
    box.innerHTML = items.map((item) => {
      const key = trustKey(item);
      const isPath = Boolean(item.is_path);
      const sha = String(item.sha256 || '').toLowerCase();
      const checked = enh.t.selected.has(key) ? 'checked' : '';
      const invalid = item.status === 'missing' || item.status === 'changed';
      const statusTone = invalid ? 'is-danger'
        : item.status === 'expired' ? 'is-warn'
          : item.status === 'hash_only' ? '' : 'is-ok';
      const path = item.path || '仅哈希（无路径记录）';
      const titleText = isPath ? path : sha;
      const subText = isPath
        ? (item.kind === 'dir' ? '目录信任 · 整个目录跳过手动 / 定时扫描' : '文件路径豁免 · 该文件跳过手动 / 定时扫描')
        : path;
      const badges = [
        `<span class="enh-verdict is-kind">${esc(item.kind_label || item.kind || '信任')}</span>`,
        `<span class="enh-chip ${statusTone}">${esc(item.status_label || item.status || '有效')}</span>`,
        item.temporary ? `<span class="enh-chip is-warn">临时信任${item.expires_at_text ? ` · 至 ${esc(item.expires_at_text)}` : ''}</span>` : '<span class="enh-chip">永久</span>',
        item.note ? `<span class="enh-chip">备注：${esc(item.note)}</span>` : '',
      ].filter(Boolean).join('');
      const foot = isPath
        ? `来源 ${esc(item.source || 'trust')} · 加入 ${esc(fmtTime(item.created))}${item.reason ? ` · ${esc(item.reason)}` : ''}`
        : `来源 ${esc(item.source || '未知')} · 最近使用 ${esc(fmtTime(item.last_seen || item.created))}${item.reason ? ` · ${esc(item.reason)}` : ''} · 大小 ${esc(fmtSize(item.size))}`;
      return `<label class="enh-row enh-trust-row ${invalid ? 'is-invalid' : ''}">
        <input type="checkbox" class="enh-t-check" data-key="${esc(key)}" data-sha="${esc(isPath ? '' : sha)}" ${checked} />
        <div class="enh-row-main">
          <div class="enh-row-title mono" title="${esc(titleText)}">${esc(titleText)}</div>
          <div class="enh-row-sub ${item.path ? 'mono' : ''}" title="${esc(path)}">${esc(subText)}</div>
          <div class="enh-row-meta">${badges}</div>
          <div class="enh-row-foot">${foot}</div>
        </div>
      </label>`;
    }).join('');
    box.querySelectorAll('.enh-t-check').forEach((checkbox) => {
      checkbox.addEventListener('change', () => {
        const key = checkbox.dataset.key || checkbox.dataset.sha;
        if (checkbox.checked) enh.t.selected.add(key); else enh.t.selected.delete(key);
        updateTrustSelectionUI();
      });
    });
    updateTrustSelectionUI();
  }

  async function loadTrustEnh({ silent = false } = {}) {
    const seq = ++enh.t.seq;
    enh.t.loading = true;
    const box = $('#enh-t-list');
    const note = $('#enh-t-note');
    if (note) note.textContent = '正在读取信任库（174,000+ 条时首次读取约需 1–2 秒）…';
    if (box && !silent && !enh.t.items.length) box.innerHTML = '<div class="enh-empty">正在读取信任库（条目较多时首次读取约需 1–2 秒）…</div>';
    try {
      const query = ($('#enh-t-search') && $('#enh-t-search').value.trim()) || '';
      const kind = ($('#enh-t-kind') && $('#enh-t-kind').value) || 'all';
      const status = ($('#enh-t-status') && $('#enh-t-status').value) || 'all';
      const sort = ($('#enh-t-sort') && $('#enh-t-sort').value) || 'newest';
      const data = await callApi('trust_enhanced', query, kind, status, sort, 200);
      if (seq !== enh.t.seq) return;
      if (!data || !data.ok) throw new Error((data && data.error) || '读取信任区失败');
      enh.t.items = Array.isArray(data.items) ? data.items : [];
      enh.t.stats = data.stats || {};
      const valid = new Set(enh.t.items.map((x) => trustKey(x)));
      enh.t.selected = new Set([...enh.t.selected].filter((key) => valid.has(key)));
      renderTrustStats(data.stats);
      renderTrustList();
      if (note) {
        const total = Number(data.total) || 0;
        const shown = Number(data.shown) || enh.t.items.length;
        note.textContent = `信任库共 ${total} 条，当前显示 ${shown} 条（最多 200 条；筛选与排序在服务端执行）。临时信任到期后会在读取时自动撤销。`;
      }
    } catch (error) {
      if (seq !== enh.t.seq) return;
      if (note) note.textContent = `读取信任库失败：${errorText(error)}`;
      if (box) box.innerHTML = `<div class="enh-empty is-error">读取信任库失败：${esc(errorText(error))}</div>`;
    } finally {
      if (seq === enh.t.seq) enh.t.loading = false;
    }
  }

  function openTrustAddModal() {
    const wrap = document.createElement('div');
    wrap.className = 'enh-form-modal';
    wrap.innerHTML = `<div class="enh-field">
        <label class="enh-label">文件或目录路径</label>
        <div class="enh-input-row">
          <input class="enh-input mono" id="enh-ta-path" type="text" placeholder="例如：C:\\Tools\\tool.exe 或 D:\\VM\\vms" spellcheck="false" />
          <button class="btn btn-sm btn-secondary" type="button" id="enh-ta-browse">选择文件…</button>
          <button class="btn btn-sm btn-secondary" type="button" id="enh-ta-browse-dir">选择目录…</button>
        </div>
        <div class="enh-hint">单个文件：按 SHA256 校验后加入信任，文件仍交给引擎扫描、命中后快速返回。整个目录：该目录下所有文件不参与手动 / 定时扫描（R3 主动防御不受影响）。</div>
      </div>
      <div class="enh-field">
        <label class="enh-label">有效期</label>
        <select class="select" id="enh-ta-ttl">
          <option value="0">永久信任</option>
          <option value="1">临时 · 1 小时</option>
          <option value="24">临时 · 24 小时</option>
          <option value="168">临时 · 7 天</option>
          <option value="custom">自定义小时数…</option>
        </select>
        <input class="enh-input" id="enh-ta-custom" type="number" min="1" max="8760" step="1" placeholder="自定义小时数（1–8760）" hidden />
        <div class="enh-hint">仅对单个文件生效：临时信任到期后自动从信任库移除并写入操作审计；填 0 表示永久。目录信任始终永久生效。</div>
      </div>
      <div class="enh-field">
        <label class="enh-label">备注（可选）</label>
        <input class="enh-input" id="enh-ta-note" type="text" maxlength="120" placeholder="例如：公司内部工具，临时放行 24 小时" />
      </div>
      <div class="enh-modal-actions">
        <span class="enh-muted" id="enh-ta-status"></span>
        <span class="spacer"></span>
        <button class="btn btn-sm btn-ghost" type="button" data-enh-modal-cancel>取消</button>
        <button class="btn btn-sm btn-primary" id="enh-ta-submit" type="button">加入信任</button>
      </div>`;
    const modal = openModal({ title: '添加信任', subtitle: '单个文件按内容哈希信任；整个目录加入后跳过手动 / 定时扫描', size: 'md', body: wrap });
    const pathInput = $('#enh-ta-path', wrap);
    const ttlSelect = $('#enh-ta-ttl', wrap);
    const custom = $('#enh-ta-custom', wrap);
    const noteInput = $('#enh-ta-note', wrap);
    const status = $('#enh-ta-status', wrap);
    wrap.querySelector('[data-enh-modal-cancel]').addEventListener('click', modal.close);
    ttlSelect.addEventListener('change', () => { custom.hidden = ttlSelect.value !== 'custom'; });
    wrap.querySelector('#enh-ta-browse').addEventListener('click', async () => {
      try {
        const picked = await callApi('pick_files');
        const list = Array.isArray(picked) ? picked : [];
        if (list.length) pathInput.value = list[0];
        else if (picked && picked.ok === false && picked.error) toast(picked.error, 'warn');
      } catch (error) { toast(`打开文件选择框失败：${errorText(error)}`, 'error'); }
    });
    wrap.querySelector('#enh-ta-browse-dir').addEventListener('click', async () => {
      try {
        const picked = await callApi('pick_folders');
        const list = Array.isArray(picked) ? picked : [];
        if (list.length) pathInput.value = list[0];
        else if (picked && picked.ok === false && picked.error) toast(picked.error, 'warn');
      } catch (error) { toast(`打开目录选择框失败：${errorText(error)}`, 'error'); }
    });
    wrap.querySelector('#enh-ta-submit').addEventListener('click', async () => {
      const path = pathInput.value.trim().replace(/^"|"$/g, '');
      if (!path) { status.textContent = '请填写或选择文件 / 目录路径'; pathInput.focus(); return; }
      let ttl = 0;
      if (ttlSelect.value === 'custom') {
        const raw = String(custom.value || '').trim();
        if (!/^\d+$/.test(raw) || Number(raw) < 1 || Number(raw) > 8760) {
          status.textContent = '自定义小时数应为 1–8760 的整数'; custom.focus(); return;
        }
        ttl = Number(raw);
      } else {
        ttl = Number(ttlSelect.value) || 0;
      }
      const btn = wrap.querySelector('#enh-ta-submit');
      btn.disabled = true; status.textContent = '正在校验路径并加入信任…';
      try {
        const res = await callApi('trust_add_path', path, ttl, noteInput.value.trim());
        if (!res || !res.ok) throw new Error((res && res.error) || '添加失败');
        modal.close();
        if (res.kind === 'dir') {
          toast('已加入目录信任：该目录不参与手动 / 定时扫描');
        } else {
          toast(ttl > 0 ? `已加入临时信任（${ttl} 小时后自动撤销）` : '已加入永久信任');
        }
        await loadTrustEnh();
      } catch (error) {
        status.textContent = `添加失败：${errorText(error)}`;
        btn.disabled = false;
      }
    });
    setTimeout(() => pathInput.focus(), 80);
  }

  function openTrustCleanupModal() {
    const wrap = document.createElement('div');
    wrap.className = 'enh-form-modal';
    wrap.innerHTML = `<div class="enh-field">
        <label class="enh-label">清理范围</label>
        <select class="select" id="enh-tc-scope">
          <option value="invalid">路径失效 / 内容变化（推荐）</option>
          <option value="expired">已过期临时信任（读取信任区时通常已自动撤销）</option>
          <option value="all">以上全部</option>
        </select>
        <div class="enh-hint">仅移除信任库中的哈希记录，不删除磁盘上的文件。一次最多处理 5,000 条，结果写入操作审计。</div>
      </div>
      <div class="enh-tc-preview" id="enh-tc-preview"><div class="enh-empty enh-empty-sm">先点「预览」查看将被清理的条目，不会移除任何内容。</div></div>
      <div class="enh-modal-actions">
        <span class="enh-muted" id="enh-tc-status"></span>
        <span class="spacer"></span>
        <button class="btn btn-sm btn-ghost" type="button" data-enh-modal-cancel>关闭</button>
        <button class="btn btn-sm btn-secondary" id="enh-tc-preview-btn" type="button">预览</button>
        <button class="btn btn-sm btn-danger-ghost" id="enh-tc-apply" type="button" disabled>确认清理</button>
      </div>`;
    const modal = openModal({ title: '清理失效 / 过期信任', subtitle: '先预览，再明确确认；不会删除任何文件', size: 'md', body: wrap });
    const scope = $('#enh-tc-scope', wrap);
    const previewBox = $('#enh-tc-preview', wrap);
    const status = $('#enh-tc-status', wrap);
    const applyBtn = $('#enh-tc-apply', wrap);
    let preview = null;
    wrap.querySelector('[data-enh-modal-cancel]').addEventListener('click', modal.close);
    scope.addEventListener('change', () => { preview = null; applyBtn.disabled = true; previewBox.innerHTML = '<div class="enh-empty enh-empty-sm">范围已改变，请重新预览。</div>'; });
    wrap.querySelector('#enh-tc-preview-btn').addEventListener('click', async () => {
      const btn = wrap.querySelector('#enh-tc-preview-btn');
      btn.disabled = true; status.textContent = '正在扫描信任库…';
      try {
        preview = await callApi('trust_cleanup', scope.value, true, false);
        if (!preview || !preview.ok) throw new Error((preview && preview.error) || '预览失败');
        const items = Array.isArray(preview.items) ? preview.items : [];
        previewBox.innerHTML = `<div class="enh-preview-head"><b>${esc(preview.note || '仅预览')}</b> · 将清理 <b>${preview.count || 0}</b> 条</div>`
          + (items.length ? `<div class="enh-preview-list">${items.slice(0, 60).map((item) => `<div class="enh-preview-row">
              <span class="enh-preview-name mono" title="${esc(item.is_path ? (item.path || '') : (item.sha256 || ''))}">${item.is_path ? esc(item.kind_label || '路径') : `${esc(String(item.sha256 || '').slice(0, 16))}…`}</span>
              <span class="enh-chip ${item.status === 'expired' ? 'is-warn' : 'is-danger'}">${esc(item.status_label || item.status)}</span>
              <span class="enh-preview-path" title="${esc(item.path || '')}">${esc(item.path || '仅哈希')}</span>
            </div>`).join('')}</div>${items.length > 60 ? `<div class="enh-muted">仅显示前 60 条，共 ${items.length} 条。</div>` : ''}`
            : '<div class="enh-empty enh-empty-sm">没有需要清理的条目。</div>');
        applyBtn.disabled = !(preview.count > 0);
        status.textContent = '';
      } catch (error) {
        status.textContent = `预览失败：${errorText(error)}`;
      } finally { btn.disabled = false; }
    });
    applyBtn.addEventListener('click', async () => {
      if (!preview || !preview.count) return;
      const ok = await secureConfirm('清理信任条目',
        `将永久移除 ${preview.count} 条${scope.value === 'invalid' ? '路径失效 / 内容变化' : scope.value === 'expired' ? '已过期' : '失效或过期'}的信任记录。\n只移除信任记录，不删除文件；移除后对应文件会重新接受扫描。`,
        '确认清理', true);
      if (!ok) return;
      applyBtn.disabled = true; status.textContent = '正在清理…';
      try {
        const res = await callApi('trust_cleanup', scope.value, false, true);
        if (!res || !res.ok) throw new Error((res && (res.error || (res.errors && res.errors[0]))) || '清理失败');
        modal.close();
        toast(`已清理 ${res.removed || 0} 条信任记录${(res.errors || []).length ? `，${res.errors.length} 条失败` : ''}`);
        await loadTrustEnh();
      } catch (error) {
        status.textContent = `清理失败：${errorText(error)}`;
        applyBtn.disabled = false;
      }
    });
  }

  function bindTrustEvents() {
    const search = $('#enh-t-search');
    if (search) {
      const reload = debounce(() => { enh.t.selected.clear(); void loadTrustEnh(); }, 420);
      search.addEventListener('input', reload);
    }
    ['#enh-t-kind', '#enh-t-status', '#enh-t-sort'].forEach((selector) => {
      $(selector)?.addEventListener('change', () => { enh.t.selected.clear(); void loadTrustEnh(); });
    });
    $('#enh-t-refresh')?.addEventListener('click', () => void loadTrustEnh());
    $('#enh-t-add')?.addEventListener('click', openTrustAddModal);
    $('#enh-t-cleanup')?.addEventListener('click', openTrustCleanupModal);
    $('#enh-t-export')?.addEventListener('click', async () => {
      try {
        const res = await callApi('export_trust_csv');
        if (!res || res.ok === false) throw new Error((res && res.error) || '导出失败');
        toast(`已导出 ${res.count || 0} 条信任记录：${res.path || ''}`);
      } catch (error) { toast(`导出信任清单失败：${errorText(error)}`, 'error'); }
    });
    const selectAll = $('#enh-t-select-all');
    if (selectAll) {
      selectAll.addEventListener('change', () => {
        if (selectAll.checked) enh.t.items.forEach((item) => enh.t.selected.add(trustKey(item)));
        else enh.t.selected.clear();
        $$('.enh-t-check', $('#enh-t-list') || document).forEach((box) => { box.checked = selectAll.checked; });
        updateTrustSelectionUI();
      });
    }
    $('#enh-t-remove')?.addEventListener('click', async () => {
      const keys = trustSelectedHashes().filter((key) => enh.t.items.some((item) => trustKey(item) === key));
      const pathIds = keys.filter((key) => key.startsWith('path:')).map((key) => key.slice(5));
      const hashes = keys.filter((key) => /^[0-9a-f]{64}$/i.test(key));
      if (!keys.length) { toast('请先勾选要移除的信任条目'); return; }
      const parts = [];
      if (hashes.length) parts.push(`${hashes.length} 条哈希信任`);
      if (pathIds.length) parts.push(`${pathIds.length} 条目录 / 文件路径豁免`);
      const ok = await secureConfirm('移除信任条目', `将移除 ${parts.join(' 与 ')}；只移除信任记录，不删除文件。`, '移除所选', true);
      if (!ok) return;
      try {
        if (hashes.length) {
          const res = await callApi('trust_remove', hashes);
          if (!res || !res.ok) throw new Error((res && res.error) || '移除失败');
        }
        if (pathIds.length) {
          const res = await callApi('trust_remove_paths', pathIds);
          if (!res || !res.ok) throw new Error((res && res.error) || (res && res.errors && res.errors[0]) || '移除失败');
        }
        toast(`已移除 ${keys.length} 条信任记录`);
        enh.t.selected.clear();
        await loadTrustEnh();
      } catch (error) { toast(`移除失败：${errorText(error)}`, 'error'); }
    });
  }

  /* ============================================================ 主动防御：网络外联 + 规则统计 */
  function stopNetAuto() {
    if (enh.net.timer) { clearInterval(enh.net.timer); enh.net.timer = null; }
  }

  function renderNetworkStats(stats) {
    const box = $('#enh-net-stats');
    if (!box) return;
    const s = stats || {};
    const cards = [
      ['当前连接', `${s.total || 0}`, 'TCP / UDP 外联与监听', 'is-strong'],
      ['有风险', `${s.risky || 0}`, '中危 / 高危 / 严重（评分 ≥ 30）', s.risky ? 'is-warn' : ''],
      ['严重', `${s.critical || 0}`, '评分 ≥ 80', s.critical ? 'is-danger' : ''],
      ['高危', `${s.high || 0}`, '评分 55–79', s.high ? 'is-warn' : ''],
      ['已有阻断规则', `${s.blocked || 0}`, '需显式读取 WFP 状态时标记', ''],
    ];
    box.innerHTML = cards.map(([label, value, sub, tone]) => `
      <div class="enh-stat ${tone}">
        <div class="enh-stat-label">${esc(label)}</div>
        <div class="enh-stat-value">${esc(value)}</div>
        <div class="enh-stat-sub">${esc(sub)}</div>
      </div>`).join('');
  }

  function renderNetworkList(data) {
    const box = $('#enh-net-list');
    if (!box) return;
    const items = data.connections || [];
    enh.net.items = items;
    if (!items.length) {
      box.innerHTML = '<div class="enh-empty">没有匹配筛选条件的连接。</div>';
      return;
    }
    box.innerHTML = items.map((item, index) => {
      const level = ['critical', 'high', 'medium', 'low', 'none'].includes(item.risk_level) ? item.risk_level : 'low';
      const tags = Array.isArray(item.risk_tags) ? item.risk_tags : [];
      const remote = item.remote || '—';
      const host = item.remote_host || '';
      const port = Number(item.remote_port) || 0;
      const loopback = Boolean(item.loopback);
      const isPrivate = Boolean(item.private_remote);
      const sigStatus = String(item.signature_status || '').toLowerCase();
      const sigBadge = item.trusted_publisher
        ? '<span class="enh-chip is-ok">可信签名</span>'
        : (['valid', 'ok', 'trusted', 'signed', 'catalog', 'catalog-valid'].includes(sigStatus)
          ? '<span class="enh-chip is-ok">有效签名</span>'
          : (sigStatus === 'unsigned'
            ? '<span class="enh-chip is-warn">未签名</span>'
            : ((sigStatus.includes('invalid') || sigStatus.includes('mismatch') || sigStatus.includes('tamper'))
              ? '<span class="enh-chip is-danger">签名异常</span>' : '')));
      const badges = [
        riskBadge(level, `${item.risk_label || riskLabel(level)}（${Number(item.risk_score) || 0}）`),
        `<span class="enh-chip">${esc(item.protocol || item.type || 'TCP')}</span>`,
        item.status ? `<span class="enh-chip">${esc(item.status)}</span>` : '',
        sigBadge,
        item.user_writable ? '<span class="enh-chip is-warn">用户可写目录</span>' : '',
        item.blocked ? '<span class="enh-chip is-danger">已有阻断规则</span>' : '',
        isPrivate ? '<span class="enh-chip">内网地址</span>' : '',
      ].filter(Boolean).join('');
      const tagsHtml = tags.length ? `<div class="enh-tags">${tags.map((tag) => `<span class="enh-tag">${esc(tag)}</span>`).join('')}</div>` : '';
      const actions = [];
      actions.push(`<button class="btn btn-sm btn-ghost" type="button" data-enh-net-act="copy" data-enh-net-idx="${index}" title="复制连接详情（进程、PID、地址、协议、风险与路径）">复制</button>`);
      if (item.exe) actions.push(`<button class="btn btn-sm btn-ghost" type="button" data-enh-net-act="locate" data-enh-net-idx="${index}">定位</button>`);
      if (host && !loopback && host !== 'localhost') {
        actions.push(`<button class="btn btn-sm btn-danger-ghost" type="button" data-enh-net-act="block-ip" data-enh-net-idx="${index}" title="通过 WFP 添加出站阻断规则">封禁 IP${port ? `:${port}` : ''}</button>`);
      }
      if (item.exe) actions.push(`<button class="btn btn-sm btn-danger-ghost" type="button" data-enh-net-act="block-prog" data-enh-net-idx="${index}" title="阻止该程序所有出站连接">封禁程序</button>`);
      if (item.pid) actions.push(`<button class="btn btn-sm btn-danger-ghost" type="button" data-enh-net-act="kill" data-enh-net-idx="${index}">结束进程</button>`);
      const score = Math.max(0, Math.min(100, Number(item.risk_score) || 0));
      return `<div class="enh-row enh-net-row is-${level}">
        <div class="enh-score-ring is-${level}" title="风险评分 ${score}/100"><b>${score}</b><small>风险</small></div>
        <div class="enh-row-main">
          <div class="enh-row-title">${esc(item.process || baseName(item.exe || '') || '未知进程')} <span class="enh-pid">PID ${esc(item.pid || '—')}</span></div>
          <div class="enh-row-sub mono" title="${esc(item.local || '')} → ${esc(remote)}">${esc(item.local || '—')} → ${esc(remote)}</div>
          <div class="enh-row-meta">${badges}</div>
          ${tagsHtml}
          <div class="enh-row-foot mono" title="${esc(item.exe || '')}">${esc(item.exe || '路径不可见（权限不足）')}${item.publisher ? ` · ${esc(item.publisher)}` : ''}</div>
        </div>
        <div class="enh-row-actions">${actions.join('')}</div>
      </div>`;
    }).join('');
  }

  async function loadNetworkEnh({ silent = false } = {}) {
    const seq = ++enh.net.seq;
    enh.net.loading = true;
    const box = $('#enh-net-list');
    if (box && !silent && !enh.net.loaded) box.innerHTML = '<div class="enh-empty">正在读取网络连接并计算风险评分…</div>';
    const summary = $('#enh-net-summary');
    if (summary && !silent) summary.textContent = '读取中…';
    try {
      const query = ($('#enh-net-search') && $('#enh-net-search').value.trim()) || '';
      const risk = ($('#enh-net-risk') && $('#enh-net-risk').value) || 'all';
      const sort = ($('#enh-net-sort') && $('#enh-net-sort').value) || 'risk';
      const data = await callApi('network_enhanced', query, risk, sort, 300, false, false);
      if (seq !== enh.net.seq) return;
      if (!data || !data.ok) throw new Error((data && data.error) || '读取网络连接失败');
      enh.net.loaded = true;
      renderNetworkStats(data.stats);
      renderNetworkList(data);
      if (summary) {
        summary.textContent = `共 ${data.total || 0} 条${(data.total || 0) > (data.shown || 0) ? ` · 显示 ${data.shown || 0} 条` : ''}` +
          ' · 低误报评分 v2（普通外联/非常用端口不加分，未验证签名保持中性）' +
          (data.note ? ` · ${data.note}` : '');
        summary.title = data.scoring_note || '';
      }
    } catch (error) {
      if (seq !== enh.net.seq) return;
      if (summary) summary.textContent = '读取失败';
      if (box) box.innerHTML = `<div class="enh-empty is-error">读取网络连接失败：${esc(errorText(error))}</div>`;
    } finally {
      if (seq === enh.net.seq) enh.net.loading = false;
    }
  }

  function networkConnectionText(item) {
    const level = ['critical', 'high', 'medium', 'low', 'none'].includes(item.risk_level) ? item.risk_level : 'low';
    const tags = Array.isArray(item.risk_tags) ? item.risk_tags : [];
    const lines = [
      `进程：${item.process || '未知'}（PID ${item.pid == null || item.pid === '' ? '—' : item.pid}）`,
      `本地：${item.local || '—'}`,
      `远端：${item.remote || '—'}`,
      `协议：${item.protocol || item.type || 'TCP'} · 状态：${item.status || '—'}`,
      `风险：${item.risk_label || riskLabel(level)}（${Number(item.risk_score) || 0}/100）${tags.length ? ` · ${tags.join('、')}` : ''}`,
      `程序：${item.exe || '路径不可见（权限不足）'}`,
    ];
    if (item.publisher) lines.push(`发布者：${item.publisher}`);
    if (item.signature_status) lines.push(`签名状态：${item.signature_status}`);
    if (item.blocked) lines.push('已有阻断规则：是');
    return lines.join('\n');
  }

  async function handleNetworkAction(act, index) {
    const item = enh.net.items[index];
    if (!item) return;
    if (act === 'copy') {
      await copyText(networkConnectionText(item), '已复制连接详情');
      return;
    }
    if (act === 'locate') {
      try {
        const res = await callApi('open_path', dirName(item.exe) || item.exe);
        if (res && res.ok === false) toast(res.error || '无法打开', 'error');
      } catch (error) { toast(`打开位置失败：${errorText(error)}`, 'error'); }
      return;
    }
    if (act === 'kill') {
      const pid = Number(item.pid);
      const processName = item.process || '该进程';
      if (!pid) return;
      const ok = await secureConfirm('结束进程',
        `结束 ${processName}（PID ${pid}）？\n这会中断该进程的所有工作，且不会自动恢复。请确认不是系统关键进程。`,
        '结束进程', true);
      if (!ok) return;
      try {
        const res = await callApi('network_terminate', pid, processName, item.exe || '');
        if (!res || res.ok === false) throw new Error((res && res.error) || '结束失败');
        toast(`已结束 ${res.name || processName}（PID ${pid}）`);
        await loadNetworkEnh();
      } catch (error) { toast(`结束进程失败：${errorText(error)}`, 'error'); }
      return;
    }
    if (act === 'block-ip') {
      const host = item.remote_host || '';
      const port = Number(item.remote_port) || 0;
      const protocol = ['TCP', 'UDP', 'ANY'].includes(String(item.protocol || '').toUpperCase()) ? String(item.protocol).toUpperCase() : 'TCP';
      if (!host) { toast('该连接没有可封禁的远端地址', 'warn'); return; }
      const ok = await secureConfirm('快速封禁远端地址',
        `将通过 WFP 防火墙过滤添加出站阻断规则：\n${host}${port ? `:${port}` : ''}（${protocol}）\n\n不修改 Windows 防火墙设置；退出 DreamAV 不会自动撤销规则，可在「WFP 防火墙过滤」中清理。`,
        '添加阻断', true);
      if (!ok) return;
      try {
        const res = await callApi('network_quick_block', host, port || '', protocol, 'Outbound', '', `DreamAV 封禁 ${host}:${port || '*'}`.slice(0, 80));
        if (!res || !res.ok) throw new Error((res && res.error) || (res && res.result && res.result.error) || '封禁失败');
        toast(`已添加阻断规则：${host}${port ? `:${port}` : ''}（${protocol} 出站）`);
        await loadNetworkEnh({ silent: true });
      } catch (error) { toast(`封禁失败：${errorText(error)}`, 'error'); }
      return;
    }
    if (act === 'block-prog') {
      const exe = item.exe || '';
      if (!exe) return;
      const ok = await secureConfirm('快速封禁程序联网',
        `将通过 WFP 添加出站阻断规则，阻止该程序所有出站连接：\n${exe}\n\n不修改 Windows 防火墙设置，可在「WFP 防火墙过滤」中清理。`,
        '阻止该程序出网', true);
      if (!ok) return;
      try {
        const res = await callApi('network_quick_block', '', '', 'ANY', 'Outbound', exe, `DreamAV 禁用联网 ${baseName(exe)}`.slice(0, 80));
        if (!res || !res.ok) throw new Error((res && res.error) || (res && res.result && res.result.error) || '封禁失败');
        toast(`已阻止程序出站：${baseName(exe)}`);
        await loadNetworkEnh({ silent: true });
      } catch (error) { toast(`封禁程序失败：${errorText(error)}`, 'error'); }
    }
  }

  async function loadRuleStatsEnh(days = 7) {
    const box = $('#enh-rule-stats');
    if (box && !enh.rules.data) box.innerHTML = '<span class="enh-muted">正在统计规则命中情况…</span>';
    try {
      const data = await callApi('guard_rule_stats', days);
      if (!data || !data.ok) {
        if (box) box.innerHTML = `<span class="enh-muted">规则命中统计暂不可用：${esc((data && data.error) || '未知错误')}</span>`;
        return;
      }
      enh.rules.data = data;
      enh.rules.loaded = true;
      renderRuleStatsBar(data);
      decorateRuleCards();
    } catch (error) {
      if (box) box.innerHTML = `<span class="enh-muted">规则命中统计失败：${esc(errorText(error))}</span>`;
    }
  }

  function renderRuleStatsBar(data) {
    const box = $('#enh-rule-stats');
    if (!box) return;
    const s = data.summary || {};
    const all = [...(data.rules || []), ...(data.extra_rules || [])]
      .filter((rule) => rule.hits > 0).sort((a, b) => b.hits - a.hits).slice(0, 4);
    box.innerHTML = `<div class="enh-rule-stats-head">
        <span class="enh-chip is-strong">近 ${data.days || 7} 天命中 ${s.total_hits || 0}</span>
        <span class="enh-chip">拦截 ${s.blocked || 0}</span>
        <span class="enh-chip">告警 ${s.alerted || 0}</span>
        <span class="enh-chip">放行 ${s.allowed || 0}</span>
        <span class="enh-chip">命中规则 ${s.rules_with_hits || 0} / ${s.rule_count || 0}</span>
        ${s.false_positive ? `<span class="enh-chip is-warn">已标误报 ${s.false_positive}</span>` : ''}
        <span class="enh-muted">来源 guard.jsonl · 生成于 ${esc(data.generated_at || '')}</span>
      </div>
      ${all.length ? `<div class="enh-rule-top">${all.map((rule) => `<span class="enh-chip ${rule.false_positive ? 'is-warn' : ''}" title="${esc(rule.last_detail || '')}">${esc(rule.name || rule.id)} × ${rule.hits}${rule.false_positive ? '（误报）' : ''}</span>`).join('')}</div>` : ''}`;
  }

  function bindRuleObserver() {
    const rulesBox = $('#guard-rules');
    if (!rulesBox || typeof MutationObserver === 'undefined' || enh.rules.observer) return;
    const observer = new MutationObserver(() => {
      if (enh.rules.busy) return;
      scheduleRuleDecorate();
    });
    observer.observe(rulesBox, { childList: true, subtree: true });
    enh.rules.observer = observer;
  }

  let ruleDecorateScheduled = false;
  function scheduleRuleDecorate() {
    if (ruleDecorateScheduled) return;
    ruleDecorateScheduled = true;
    requestAnimationFrame(() => {
      ruleDecorateScheduled = false;
      decorateRuleCards();
    });
  }

  function decorateRuleCards() {
    const data = enh.rules.data;
    if (!data) return;
    const rulesBox = $('#guard-rules');
    if (!rulesBox) return;
    const observer = enh.rules.observer;
    enh.rules.busy = true;
    if (observer) observer.disconnect();
    try {
      const byId = new Map();
      [...(data.rules || []), ...(data.extra_rules || [])].forEach((rule) => byId.set(String(rule.id), rule));
      $$('.guard-rule', rulesBox).forEach((card) => {
        const toggle = card.querySelector('[data-rule-toggle]');
        const id = toggle ? String(toggle.dataset.ruleToggle || '') : '';
        if (!id) return;
        card.querySelectorAll('.enh-rule-extra, .enh-rule-stat').forEach((node) => node.remove());
        const st = byId.get(id);
        if (!st) return;
        const meta = card.querySelector('.rule-meta');
        if (meta && st.hits > 0) {
          const chip = document.createElement('span');
          chip.className = `enh-rule-stat ${st.false_positive ? 'is-fp' : st.hits > 0 ? 'is-hit' : ''}`;
          chip.textContent = ` · 近${data.days || 7}天命中 ${st.hits}${st.false_positive ? ' · 已标误报' : ''}`;
          chip.title = [st.last_time ? `最近：${st.last_time}` : '', st.last_detail || '', st.last_path || ''].filter(Boolean).join('\n');
          meta.appendChild(chip);
        }
        const actions = card.querySelector('.rule-actions');
        if (actions) {
          const extra = document.createElement('span');
          extra.className = 'enh-rule-extra';
          extra.innerHTML = `<button class="btn btn-ghost btn-sm" type="button" data-enh-rule-fp="${esc(id)}" title="${st.false_positive ? '取消误报标记' : '把该规则标记为误报（仅本机反馈记录，不自动停用规则）'}">${st.false_positive ? '取消误报' : '标记误报'}</button>`
            + `<button class="btn btn-ghost btn-sm" type="button" data-enh-rule-trace="${esc(id)}" title="在威胁溯源中搜索该规则">关联溯源</button>`;
          actions.insertBefore(extra, actions.firstChild);
        }
      });
    } finally {
      enh.rules.busy = false;
      if (observer) observer.observe(rulesBox, { childList: true, subtree: true });
    }
  }

  function setupGuardEnh() {
    bindRuleObserver();
    if (!enh.rules.loaded) void loadRuleStatsEnh(7);
    if (!enh.net.loaded) void loadNetworkEnh();
  }

  function syncNetAutoTimer() {
    stopNetAuto();
    const auto = $('#enh-net-auto');
    if (auto && auto.checked) {
      enh.net.timer = setInterval(() => {
        if (enh.panel === 'guard' || enh.panel === 'settings') {
          if (!document.hidden && !enh.net.loading) void loadNetworkEnh({ silent: true });
        }
      }, 5000);
    }
  }

  async function gotoGuardRule(ruleId, { clear = false } = {}) {
    Bridge.setGuardTab('rules');
    const input = $('#guard-rule-filter');
    if (input && (ruleId || clear)) {
      input.value = ruleId || '';
      input.dispatchEvent(new Event('input', { bubbles: true }));
    }
    await waitFor(() => Boolean(state.guardRulesData), 2500);
    if (input && (ruleId || clear)) input.dispatchEvent(new Event('input', { bubbles: true }));
  }

  async function gotoGuardNetwork() {
    Bridge.setGuardTab('network');
    await waitFor(() => Boolean($('#network-enh-card') && !$('#network-enh-card').hidden), 1200);
    void loadNetworkEnh();
  }

  function bindGuardEvents() {
    $('#enh-net-refresh')?.addEventListener('click', () => void loadNetworkEnh());
    $('#enh-net-export')?.addEventListener('click', async () => {
      try {
        const res = await callApi('network_export');
        if (!res || res.ok === false) throw new Error((res && res.error) || '导出失败');
        toast(`已导出 ${res.count || 0} 条网络连接：${res.path || ''}`);
      } catch (error) { toast(`导出网络连接失败：${errorText(error)}`, 'error'); }
    });
    const search = $('#enh-net-search');
    if (search) {
      search.addEventListener('input', debounce(() => { if (enh.panel === 'guard' || enh.panel === 'settings') void loadNetworkEnh({ silent: true }); }, 260));
    }
    ['#enh-net-risk', '#enh-net-sort'].forEach((selector) => {
      $(selector)?.addEventListener('change', () => { if (enh.panel === 'guard' || enh.panel === 'settings') void loadNetworkEnh({ silent: true }); });
    });
    const auto = $('#enh-net-auto');
    if (auto) {
      auto.addEventListener('change', () => {
        syncNetAutoTimer();
      });
    }
    $('#enh-net-list')?.addEventListener('click', (event) => {
      const btn = event.target.closest('[data-enh-net-act]');
      if (!btn) return;
      void handleNetworkAction(btn.dataset.enhNetAct, Number(btn.dataset.enhNetIdx));
    });
    // 规则中心按钮事件委托（持久容器 #guard-rules-card）
    const rulesCard = $('#guard-rules-card');
    if (rulesCard) {
      rulesCard.addEventListener('click', async (event) => {
        const fpBtn = event.target.closest('[data-enh-rule-fp]');
        if (fpBtn) {
          const id = fpBtn.dataset.enhRuleFp;
          const current = (enh.rules.data && [...(enh.rules.data.rules || []), ...(enh.rules.data.extra_rules || [])]
            .find((rule) => String(rule.id) === String(id))) || null;
          const next = !(current && current.false_positive);
          let note = '';
          if (next) {
            const input = await enhPrompt({
              title: '标记规则误报', message: `把规则 ${id} 标记为误报反馈（仅记录在本机，不会自动停用该规则）。可填写原因：`,
              placeholder: '例如：正常运维脚本被拦截', confirmText: '标记误报',
            });
            if (input === null) return;
            note = input || '';
          } else if (!await secureConfirm('取消误报反馈', `取消规则 ${id} 的误报标记？`, '取消标记', false)) {
            return;
          }
          try {
            const res = await callApi('guard_rule_feedback', id, next, note);
            if (!res || !res.ok) throw new Error((res && res.error) || '保存失败');
            toast(next ? '已记录规则误报反馈' : '已取消误报反馈');
            await loadRuleStatsEnh(enh.rules.data?.days || 7);
          } catch (error) { toast(`保存失败：${errorText(error)}`, 'error'); }
          return;
        }
        const traceBtn = event.target.closest('[data-enh-rule-trace]');
        if (traceBtn) {
          const id = traceBtn.dataset.enhRuleTrace;
          if (state.panel !== 'trace') Bridge.openPanel('trace');
          try { if (typeof Bridge.showTraceList === 'function') Bridge.showTraceList(); } catch { /* ignore */ }
          const input = $('#trace-search');
          if (input) {
            input.value = id;
            input.dispatchEvent(new Event('input', { bubbles: true }));
            input.dispatchEvent(new Event('change', { bubbles: true }));
          }
          await sleep(160);
          try { await Bridge.loadTraceList({ silent: true }); } catch { /* ignore */ }
          toast(`已在威胁溯源中搜索规则：${id}`);
        }
      });
    }
    // 切换设置页的主动防御子标签到网络/规则时确保有数据
    document.addEventListener('click', (event) => {
      const tab = event.target.closest('[data-settings-guard-tab]');
      if (!tab) return;
      if (tab.dataset.settingsGuardTab === 'network' && !enh.net.loaded) void loadNetworkEnh();
      if (tab.dataset.settingsGuardTab === 'rules' && !enh.rules.loaded) void loadRuleStatsEnh(7);
    });
  }

  /* ============================================================ 时间线关键标记 */
  async function doTimelineMark(eventId, fingerprint, marked, note) {
    try {
      const res = await callApi('timeline_mark', eventId || null, fingerprint || '', Boolean(marked), note || '');
      if (!res || !res.ok) { toast((res && res.error) || '标记失败', 'error'); return; }
      toast(marked ? '已标记为关键事件' : '已取消关键标记');
      await Bridge.loadTimeline();
    } catch (error) { toast(`标记失败：${errorText(error)}`, 'error'); }
  }

  function bindTimelineEvents() {
    document.addEventListener('click', async (event) => {
      const btn = event.target.closest('#timeline-list [data-enh-mark]');
      if (!btn) return;
      event.preventDefault();
      event.stopPropagation();
      const marked = btn.dataset.enhMarked === '1';
      const eventId = btn.dataset.enhMark || '';
      const fp = btn.dataset.enhFp || '';
      if (marked) {
        const ok = await secureConfirm('取消关键标记', '取消这条时间线事件的关键标记？', '取消标记', false);
        if (!ok) return;
        await doTimelineMark(eventId, fp, false, '');
      } else {
        const note = await enhPrompt({
          title: '标记关键事件',
          message: '给这条时间线事件添加备注（可选，最多 300 字），之后可用「仅看关键标记」快速筛选。',
          placeholder: '例如：疑似初始执行点 / 需复核外联', confirmText: '标记关键',
        });
        if (note === null) return;
        await doTimelineMark(eventId, fp, true, note || '');
      }
    }, true);
    $('#timeline-marked-only')?.addEventListener('change', () => {
      if (state.panel === 'timeline') void Bridge.loadTimeline();
    });
  }

  /* ============================================================ 报告：定时报告 / 配置备份 / 审计 */
  function renderScheduleEnh(schedule) {
    enh.reports.schedule = schedule;
    const enabled = Boolean(schedule && schedule.enabled);
    const frequency = schedule && schedule.frequency === 'weekly' ? 'weekly' : 'daily';
    const pill = $('#enh-report-state');
    if (pill) {
      pill.textContent = enabled ? '已启用' : '未启用';
      pill.classList.toggle('is-on', enabled);
      pill.classList.toggle('is-off', !enabled);
    }
    const toggle = $('#enh-report-enabled');
    const freq = $('#enh-report-frequency');
    const time = $('#enh-report-time');
    const weekday = $('#enh-report-weekday');
    const weekdayField = $('#enh-report-weekday-field');
    if (toggle) toggle.checked = enabled;
    if (freq) freq.value = frequency;
    if (time) time.value = (schedule && schedule.time) || '09:00';
    if (weekday) weekday.value = String(Number(schedule && schedule.weekday) || 0);
    if (weekdayField) weekdayField.hidden = frequency !== 'weekly';
    const status = $('#enh-report-status');
    if (status) {
      const lastText = schedule && schedule.last_run
        ? `上次运行：${schedule.last_run}`
        : '尚未运行过定时报告';
      status.innerHTML = enabled
        ? `<b>下次运行：</b>${esc(schedule.next_run || '—')}（${esc(schedule.frequency_label || (frequency === 'weekly' ? '每周' : '每天'))} ${esc(schedule.time || '09:00')}） · ${esc(lastText)}`
        : `定时报告未启用。${esc(lastText)}`;
    }
  }

  function renderReportComparison(comp) {
    const box = $('#enh-report-compare');
    if (!box) return;
    if (!comp) { box.hidden = true; return; }
    box.hidden = false;
    if (!comp.has_previous) {
      box.innerHTML = `<div class="enh-compare-head"><b>周期对比</b><span class="enh-chip">首次生成</span></div><div class="enh-muted">${esc(comp.note || '首次生成，暂无上期对比')}</div>`;
      return;
    }
    const rows = Array.isArray(comp.changes) ? comp.changes : [];
    box.innerHTML = `<div class="enh-compare-head"><b>周期对比</b><span class="enh-muted">对比 ${esc(comp.previous_at || '上期')} · 共 ${rows.length} 项数据变化</span></div>
      <div class="enh-compare-grid">${rows.map((row) => {
        const d = Number(row.delta) || 0;
        const tone = d === 0 ? '' : (row.key === 'trust' ? (d > 0 ? 'is-ok' : 'is-warn') : (d > 0 ? 'is-warn' : 'is-ok'));
        return `<div class="enh-compare-cell"><span>${esc(row.label || row.key)}</span><b>${row.before} → ${row.after}</b><small class="${tone}">${d > 0 ? '+' : ''}${d}</small></div>`;
      }).join('')}</div>`;
  }

  function renderReportHistory(items) {
    const box = $('#enh-report-history');
    const meta = $('#enh-report-history-meta');
    if (meta) meta.textContent = items.length ? `共 ${items.length} 条` : '';
    if (!box) return;
    if (!items.length) {
      box.innerHTML = '<div class="enh-empty enh-empty-sm">暂无报告快照。点击「立即生成并对比」或等待定时任务运行。</div>';
      return;
    }
    box.innerHTML = items.map((item, idx) => `<div class="enh-history-row">
      <span class="enh-history-time">${esc(item.generated_at || '—')}</span>
      <span class="enh-history-metrics">隔离 ${Number(item.quarantine) || 0} · 信任 ${Number(item.trust) || 0} · 外联 ${Number(item.network) || 0} · 启动项 ${Number(item.startup) || 0}</span>
      ${idx === 0 ? '<span class="enh-chip is-strong">最新</span>' : ''}
    </div>`).join('');
  }

  async function loadReportScheduleEnh() {
    try {
      const schedule = await callApi('report_schedule_get');
      if (!schedule || !schedule.ok) throw new Error((schedule && schedule.error) || '读取定时报告设置失败');
      renderScheduleEnh(schedule);
    } catch (error) {
      const status = $('#enh-report-status');
      if (status) status.textContent = `读取定时报告设置失败：${errorText(error)}`;
    }
  }

  async function loadReportHistoryEnh() {
    try {
      const data = await callApi('report_history', 12);
      renderReportHistory((data && data.items) || []);
    } catch (error) {
      const box = $('#enh-report-history');
      if (box) box.innerHTML = `<div class="enh-empty is-error">读取报告历史失败：${esc(errorText(error))}</div>`;
    }
  }

  function renderBackupsEnh(items) {
    enh.reports.backups = items || [];
    const box = $('#enh-backup-list');
    const count = $('#enh-backup-count');
    if (count) count.textContent = `${enh.reports.backups.length} 份`;
    if (!box) return;
    if (!enh.reports.backups.length) {
      box.innerHTML = '<div class="enh-empty enh-empty-sm">暂无配置备份。点击「导出配置备份」创建第一份备份。</div>';
      return;
    }
    box.innerHTML = enh.reports.backups.map((item, idx) => `<div class="enh-backup-row ${item.valid ? '' : 'is-invalid'}">
      <div class="enh-backup-main">
        <div class="enh-row-title">${esc(item.label || '配置备份')} <span class="enh-chip">${item.valid ? '校验通过' : '清单异常'}</span></div>
        <div class="enh-row-sub mono" title="${esc(item.path || '')}">${esc(item.name || '')}</div>
        <div class="enh-row-foot">${esc(item.created_at_text || fmtTime(item.mtime))} · ${Number(item.file_count) || 0} 个文件 · ${esc(fmtSize(item.size))}${item.error ? ` · ${esc(item.error)}` : ''}</div>
      </div>
      <div class="enh-row-actions">
        <button class="btn btn-sm btn-ghost" type="button" data-enh-backup-preview="${idx}" ${item.valid ? '' : 'disabled'}>预览</button>
        <button class="btn btn-sm btn-secondary" type="button" data-enh-backup-restore="${idx}" ${item.valid ? '' : 'disabled'}>恢复…</button>
      </div>
    </div>`).join('');
    box.querySelectorAll('[data-enh-backup-preview]').forEach((btn) => {
      btn.addEventListener('click', () => void previewBackupEnh(enh.reports.backups[Number(btn.dataset.enhBackupPreview)]));
    });
    box.querySelectorAll('[data-enh-backup-restore]').forEach((btn) => {
      btn.addEventListener('click', () => void restoreBackupEnh(enh.reports.backups[Number(btn.dataset.enhBackupRestore)]));
    });
  }

  function renderBackupPreview(info) {
    const pane = $('#enh-backup-preview');
    if (!pane) return;
    pane.hidden = false;
    if (!info || info.ok === false) {
      pane.innerHTML = `<div class="enh-preview-head"><b>备份校验失败</b><button class="mini-btn" type="button" data-enh-backup-preview-close>收起</button></div>
        <div class="enh-preview-note is-error">${esc((info && info.error) || (info && info.tampered && info.tampered.join('；')) || '备份校验失败')}</div>`;
    } else {
      const files = Array.isArray(info.files) ? info.files : [];
      pane.innerHTML = `<div class="enh-preview-head"><div><b>${esc(info.name || '备份预览')}</b> · ${esc(info.created_at_text || '')}${info.label ? ` · ${esc(info.label)}` : ''} · 校验通过</div>
          <button class="mini-btn" type="button" data-enh-backup-preview-close>收起</button></div>
        <div class="enh-preview-note">恢复时将覆盖以下白名单配置文件；与当前配置不同的文件 ${info.changed.length} 个，相同 ${info.unchanged_count} 个。恢复前会自动保存当前配置备份。</div>
        <div class="enh-preview-list">${files.map((file) => `<div class="enh-preview-row">
          <span class="enh-chip ${file.changed ? 'is-warn' : ''}">${file.changed ? '有变化' : '相同'}</span>
          <span class="enh-preview-name">${esc(file.label || file.name)}</span>
          <span class="enh-preview-path mono" title="${esc(file.name)}">${esc(file.name)}</span>
          <span class="enh-muted">${esc(fmtSize(file.size))}</span>
        </div>`).join('')}</div>`;
    }
    pane.querySelector('[data-enh-backup-preview-close]')?.addEventListener('click', () => { pane.hidden = true; });
    pane.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  async function previewBackupEnh(item) {
    if (!item || !item.name) return null;
    try {
      const info = await callApi('config_backup_preview', item.name);
      renderBackupPreview(info);
      if (!info || info.ok === false) toast((info && (info.error || (info.tampered || []).join('；'))) || '备份校验失败', 'error');
      return info;
    } catch (error) {
      renderBackupPreview({ ok: false, error: errorText(error) });
      toast(`预览备份失败：${errorText(error)}`, 'error');
      return null;
    }
  }

  async function restoreBackupEnh(item) {
    if (!item || !item.name) return;
    const info = await previewBackupEnh(item);
    if (!info || !info.ok || !info.safe) return;
    const changed = Array.isArray(info.changed) ? info.changed : [];
    const labelOf = new Map((info.files || []).map((file) => [file.name, file.label || file.name]));
    const changedLabels = changed.map((name) => labelOf.get(name) || name);
    const message = `将从备份「${item.name}」恢复 ${Number((info.files || []).length)} 个配置文件。\n`
      + (changed.length ? `以下 ${changed.length} 个配置与当前不同，将被覆盖：\n${changedLabels.slice(0, 8).join('\n')}${changed.length > 8 ? '\n…' : ''}\n` : '备份内容与当前配置一致。\n')
      + `\n恢复前会自动导出一份当前配置的安全备份；恢复后部分界面/引擎缓存会在刷新或重启后生效。`;
    const ok = await secureConfirm('恢复配置备份', message, '确认恢复', true);
    if (!ok) return;
    try {
      const res = await callApi('config_backup_restore', item.name, true);
      if (!res || !res.ok) {
        const detail = res && res.failed && res.failed.length ? `：${res.failed[0].name} ${res.failed[0].error}` : '';
        throw new Error(((res && res.error) || `恢复失败${detail}`));
      }
      toast(`已恢复 ${res.count || 0} 个配置文件${res.safety_backup ? `；恢复前安全备份：${res.safety_backup.name || ''}` : ''}`);
      await Promise.all([loadBackupsEnh(), loadAuditEnh(), loadReportScheduleEnh()]);
    } catch (error) {
      toast(`恢复配置失败：${errorText(error)}`, 'error');
    }
  }

  async function loadBackupsEnh() {
    try {
      const data = await callApi('config_backup_list');
      if (!data || !data.ok) throw new Error((data && data.error) || '读取配置备份列表失败');
      renderBackupsEnh(data.items || []);
    } catch (error) {
      const box = $('#enh-backup-list');
      if (box) box.innerHTML = `<div class="enh-empty is-error">读取配置备份失败：${esc(errorText(error))}</div>`;
    }
  }

  async function loadAuditEnh() {
    const box = $('#enh-audit-list');
    if (!box) return;
    try {
      const data = await callApi('ops_audit', 40);
      const items = (data && data.items) || [];
      if (!items.length) {
        box.innerHTML = '<div class="enh-empty enh-empty-sm">暂无运维审计记录。</div>';
        return;
      }
      box.innerHTML = items.slice().reverse().map((item) => `<div class="enh-audit-row ${item.ok === false ? 'is-fail' : ''}">
        <span class="enh-audit-time">${esc(item.time || fmtTime(item.ts))}</span>
        <span class="enh-chip">${esc(item.category || '')}</span>
        <span class="enh-audit-action">${esc(item.action || '')}</span>
        <span class="enh-audit-detail" title="${esc(item.detail || '')}">${esc(item.detail || '')}</span>
      </div>`).join('');
    } catch (error) {
      box.innerHTML = `<div class="enh-empty is-error">读取操作审计失败：${esc(errorText(error))}</div>`;
    }
  }

  async function loadReportsEnh() {
    if (enh.reports.busy) return;
    enh.reports.busy = true;
    try {
      await Promise.all([loadReportScheduleEnh(), loadReportHistoryEnh(), loadBackupsEnh(), loadAuditEnh()]);
    } finally {
      enh.reports.busy = false;
    }
  }

  function bindReportsEvents() {
    const freq = $('#enh-report-frequency');
    freq?.addEventListener('change', () => {
      const field = $('#enh-report-weekday-field');
      if (field) field.hidden = freq.value !== 'weekly';
    });
    $('#enh-report-save')?.addEventListener('click', async () => {
      const enabled = Boolean($('#enh-report-enabled')?.checked);
      const frequency = $('#enh-report-frequency')?.value || 'daily';
      const time = ($('#enh-report-time')?.value || '09:00').trim();
      const weekday = Number($('#enh-report-weekday')?.value || 0);
      if (!/^\d{2}:\d{2}$/.test(time)) { toast('时间格式应为 HH:MM（例如 09:00）', 'warn'); return; }
      const btn = $('#enh-report-save');
      if (btn) btn.disabled = true;
      try {
        const res = await callApi('report_schedule_set', enabled, frequency, time, weekday);
        if (!res || !res.ok) throw new Error((res && res.error) || '保存失败');
        renderScheduleEnh(res);
        toast(enabled ? `定时报告已启用：${res.frequency_label} ${res.time}，下次 ${res.next_run || '—'}` : '定时报告已关闭');
      } catch (error) {
        toast(`保存定时报告计划失败：${errorText(error)}`, 'error');
      } finally { if (btn) btn.disabled = false; }
    });
    $('#enh-report-run')?.addEventListener('click', async () => {
      const btn = $('#enh-report-run');
      const oldText = btn ? btn.textContent : '';
      if (btn) { btn.disabled = true; btn.textContent = '正在生成报告…'; }
      try {
        const res = await callApi('report_schedule_run_now');
        if (!res || !res.ok) throw new Error((res && res.error) || '生成安全报告失败');
        toast(`安全体检报告已生成${res.comparison && res.comparison.has_previous ? `（${res.comparison.note || ''}）` : ''}`);
        if (res.schedule) renderScheduleEnh(res.schedule);
        renderReportComparison(res.comparison);
        await Promise.all([loadReportHistoryEnh(), loadAuditEnh()]);
      } catch (error) {
        toast(`生成定时安全报告失败：${errorText(error)}`, 'error');
      } finally { if (btn) { btn.disabled = false; btn.textContent = oldText || '立即生成并对比'; } }
    });
    $('#enh-backup-export')?.addEventListener('click', async () => {
      const btn = $('#enh-backup-export');
      if (btn) btn.disabled = true;
      try {
        const label = ($('#enh-backup-label')?.value || '').trim();
        const res = await callApi('config_backup_export', label);
        if (!res || !res.ok) throw new Error((res && res.error) || '导出失败');
        const input = $('#enh-backup-label');
        if (input) input.value = '';
        toast(`配置备份已导出：${res.name}（${res.file_count || 0} 个文件，${fmtSize(res.size)}）`);
        await Promise.all([loadBackupsEnh(), loadAuditEnh()]);
      } catch (error) { toast(`导出配置备份失败：${errorText(error)}`, 'error'); }
      finally { if (btn) btn.disabled = false; }
    });
    $('#enh-backup-refresh')?.addEventListener('click', () => void loadBackupsEnh());
    $('#enh-audit-refresh')?.addEventListener('click', () => void loadAuditEnh());
  }

  /* ============================================================ 威胁溯源：一键应急处置剧本 */
  function renderPlaybookModal(modal, preview, traceId) {
    const target = preview.target || {};
    const actions = Array.isArray(preview.actions) ? preview.actions : [];
    const defaults = new Set(preview.default_selected || []);
    const history = Array.isArray(preview.history) ? preview.history.slice().reverse().slice(0, 5) : [];
    const targetRows = [
      ['案件', `${target.trace_title || traceId || '—'}${target.trace_severity ? ` · ${target.trace_severity}` : ''}`],
      ['进程', `${target.process || '—'}${target.pid ? ` · PID ${target.pid}` : ''}`],
      ['样本文件', target.path || '—'],
      ['外联 IP', target.remote_address || '—'],
      ['关联启动项', target.startup_name ? `${target.startup_name}${target.startup_enabled ? '' : '（已禁用）'}` : '未匹配到启动项'],
      ['当前案件状态', target.decision_label || '—'],
    ];
    modal.body.innerHTML = `<div class="enh-playbook">
      <div class="enh-target-grid">${targetRows.map(([label, value]) => `<div class="enh-target-cell"><span>${esc(label)}</span><b title="${esc(value)}">${esc(value)}</b></div>`).join('')}</div>
      <div class="enh-subhead">选择要执行的处置动作 <span class="enh-muted">按「证据 → 挂起 → 结束 → 隔离 → 封禁 → 禁用启动项 → 更新案件」固定顺序执行；不可用动作已说明原因</span></div>
      <div class="enh-playbook-actions">${actions.map((action) => {
        const disabled = !action.available;
        const checked = !disabled && defaults.has(action.id);
        return `<label class="enh-playbook-action ${disabled ? 'is-disabled' : ''} ${action.danger ? 'is-danger' : ''}">
          <input type="checkbox" class="enh-pb-check" value="${esc(action.id)}" ${checked ? 'checked' : ''} ${disabled ? 'disabled' : ''} />
          <div class="enh-playbook-action-main">
            <div class="enh-playbook-action-title">${esc(action.label || action.id)} ${action.danger ? '<span class="enh-chip is-danger">高风险</span>' : ''}${action.id === 'evidence' ? '<span class="enh-chip">推荐</span>' : ''}</div>
            <div class="enh-playbook-action-desc">${esc(action.description || '')}</div>
            ${disabled ? `<div class="enh-playbook-reason">不可用：${esc(action.reason || '当前条件不满足')}</div>` : ''}
          </div>
        </label>`;
      }).join('')}</div>
      <div class="enh-field">
        <label class="enh-label">处置备注（可选，写入案件备注与操作审计）</label>
        <input class="enh-input" id="enh-pb-note" type="text" maxlength="200" placeholder="例如：已隔离样本、封禁外联并标记为处理中" />
      </div>
      <div class="enh-modal-actions">
        <span class="enh-muted" id="enh-pb-status"></span>
        <span class="spacer"></span>
        <button class="btn btn-sm btn-ghost" type="button" data-enh-pb-close>关闭</button>
        <button class="btn btn-sm btn-primary" id="enh-pb-exec" type="button" ${preview.ready ? '' : 'disabled'}>执行所选动作</button>
      </div>
      ${history.length ? `<div class="enh-subhead">最近处置记录</div><div class="enh-pb-history">${history.map((item) => `<div class="enh-history-row">
          <span class="enh-history-time">${esc(item.at_text || fmtTime(item.at))}</span>
          <span class="enh-chip ${item.failed ? 'is-warn' : 'is-ok'}">成功 ${Number(item.success) || 0}${item.failed ? ` · 失败 ${item.failed}` : ''}</span>
          <span class="enh-history-metrics">${esc((item.actions || []).map((a) => a.label || a.id).join('、'))}</span>
        </div>`).join('')}</div>` : ''}
    </div>`;
    modal.body.querySelector('[data-enh-pb-close]')?.addEventListener('click', modal.close);
    const execBtn = modal.body.querySelector('#enh-pb-exec');
    execBtn?.addEventListener('click', async () => {
      const selected = $$('.enh-pb-check', modal.body).filter((box) => box.checked && !box.disabled).map((box) => box.value);
      if (!selected.length) { toast('请至少勾选一个处置动作', 'warn'); return; }
      const dangerSelected = actions.some((action) => selected.includes(action.id) && action.danger);
      const labels = actions.filter((action) => selected.includes(action.id)).map((action) => action.label || action.id);
      const ok = await secureConfirm('执行应急处置剧本',
        `将对案件 ${target.trace_title || traceId} 按顺序执行：\n${labels.map((x, i) => `${i + 1}. ${x}`).join('\n')}\n`
        + (dangerSelected ? '\n包含结束进程 / 隔离样本等高风险动作，可能丢失未保存数据；退出或还原后不会自动恢复。\n' : '\n')
        + '证据包只包含时间线、目标信息与哈希清单，不打包文件内容。是否继续？',
        '执行剧本', dangerSelected);
      if (!ok) return;
      execBtn.disabled = true;
      const status = modal.body.querySelector('#enh-pb-status');
      if (status) status.textContent = '正在按顺序执行…';
      try {
        const res = await callApi('incident_playbook_execute', traceId,
          target.pid === undefined ? null : target.pid, target.path || '', target.process || '',
          target.exe || '', selected, ($('#enh-pb-note', modal.body)?.value || '').trim(),
          target.startup_id || '', target.remote_address || '', target.program || '');
        if (!res) throw new Error('无响应');
        renderPlaybookResult(modal, res, traceId);
      } catch (error) {
        if (status) status.textContent = `执行失败：${errorText(error)}`;
        execBtn.disabled = false;
      }
    });
  }

  function renderPlaybookResult(modal, res, traceId) {
    const actions = Array.isArray(res.actions) ? res.actions : [];
    const ok = Boolean(res.ok);
    modal.body.innerHTML = `<div class="enh-playbook-result ${ok ? 'is-ok' : 'is-partial'}">
      <div class="enh-result-head">
        <div>
          <div class="enh-result-title">${ok ? '应急处置已完成' : (res.error ? '处置未执行' : '部分动作失败')}</div>
          <div class="enh-result-sub">${res.playbook_id ? `记录编号 ${esc(res.playbook_id)} · ` : ''}成功 ${Number(res.success) || 0} / 共 ${Number(res.total) || actions.length} 个动作${Number(res.failed) ? ` · 失败 ${res.failed}` : ''}</div>
        </div>
        <span class="enh-pill ${ok ? 'is-on' : 'is-warn'}">${ok ? '全部成功' : '需复核'}</span>
      </div>
      ${res.error ? `<div class="enh-preview-note is-error">${esc(res.error)}</div>` : ''}
      <div class="enh-pb-results">${actions.map((item) => `<div class="enh-pb-result-row ${item.ok ? 'is-ok' : 'is-fail'}">
        <span class="enh-pb-result-icon">${item.ok ? '✓' : '✕'}</span>
        <div class="enh-pb-result-main">
          <div class="enh-pb-result-title">${esc(item.label || item.id)}</div>
          ${item.error ? `<div class="enh-pb-result-error">${esc(item.error)}</div>` : ''}
        </div>
      </div>`).join('')}</div>
      ${res.evidence_path ? `<div class="enh-preview-note">证据包：<span class="mono">${esc(res.evidence_path)}</span></div>` : ''}
      <div class="enh-modal-actions">
        <span class="spacer"></span>
        <button class="btn btn-sm btn-primary" type="button" data-enh-pb-done>完成并刷新案件</button>
      </div>
    </div>`;
    modal.body.querySelector('[data-enh-pb-done]')?.addEventListener('click', async () => {
      modal.close();
      if (state.panel !== 'trace') Bridge.openPanel('trace');
      if (traceId) { try { await Bridge.openTraceDetail(traceId); } catch { /* ignore */ } }
      try { await Bridge.loadTraceList({ silent: true }); } catch { /* ignore */ }
    });
  }

  async function openPlaybookModal() {
    const trace = state.trace && state.trace.current;
    if (!trace || !trace.id) { toast('请先打开一个威胁溯源案件', 'warn'); return; }
    const traceId = String(trace.id);
    const modal = openModal({
      title: '一键应急处置剧本',
      subtitle: `案件：${trace.title || traceId} · 先预览可用动作与目标，再勾选确认执行`,
      size: 'lg',
      body: '<div class="enh-empty">正在分析案件目标与可执行处置动作…</div>',
    });
    try {
      const preview = await callApi('incident_playbook_preview', traceId);
      if (!preview || !preview.ok) throw new Error((preview && preview.error) || '读取处置剧本失败');
      renderPlaybookModal(modal, preview, traceId);
    } catch (error) {
      modal.body.innerHTML = `<div class="enh-empty is-error">读取处置剧本失败：${esc(errorText(error))}</div>`;
    }
  }

  /* ============================================================ 全局命令面板 */
  const PALETTE_RECENT_KEY = 'dreamav.paletteRecent.v1';
  const palette = { open: false, items: [], active: 0, seq: 0, timer: null, overlay: null, input: null, list: null, previousFocus: null };

  function readPaletteRecent() {
    try {
      const raw = JSON.parse(localStorage.getItem(PALETTE_RECENT_KEY) || '[]');
      return Array.isArray(raw) ? raw.filter((item) => typeof item === 'string' && item).slice(0, 5) : [];
    } catch { return []; }
  }

  function rememberPaletteCommand(title) {
    if (!title) return;
    try {
      const next = [title, ...readPaletteRecent().filter((item) => item !== title)].slice(0, 5);
      localStorage.setItem(PALETTE_RECENT_KEY, JSON.stringify(next));
    } catch { /* 忽略本地偏好读写失败 */ }
  }

  function gotoPanel(name) {
    if (state.panel === name) return;
    Bridge.openPanel(name);
  }

  /* 原「高级防护中心」已迁入「设置 → 高级设置」折叠分组：跳到设置页并展开对应分组 */
  function openSettingsAdvGroup(detailsId, focusId) {
    Bridge.openWorkspace('settings');
    const reveal = () => {
      const group = document.getElementById(detailsId);
      if (!group) return;
      group.open = true;
      const target = (focusId && document.getElementById(focusId)) || group;
      if (target && typeof target.scrollIntoView === 'function') target.scrollIntoView({ block: 'start', behavior: 'smooth' });
    };
    setTimeout(reveal, 260);
  }

  /* 命令面板里的「设置」分组条目不再手写：按设置页实际 DOM 的折叠分组与卡片生成，
     分组标题、卡片归属或顺序调整后会自动跟随，不需要再同步维护静态文案。 */
  const SETTINGS_GROUP_KEYWORDS = {
    heuristic: '高启发 扫描范围', zeroday: '0日 自动化 攻击链', accel: 'NPU 推理加速',
    memory: '内存 自适应 优化', oem: 'OEM 外部引擎', install: '软件安装 拦截',
    driver: '驱动控制 驱动例外', exec: '程序执行控制', sensitive: '敏感数据 权限',
    zerotrust: '零信任 勒索防护', logs: '智能安全日志 系统事件', pwdguard: '密码保护',
    brute: '爆破防护', traffic: '流量内容 抓取', capture: '抓包工具', encrypted: '加密流量 后量子 证书',
    web: 'Web 扫描 排除项', passwords: '密码管理器', identity: '身份泄漏监控',
    cleaner: '隐私清理', extensions: '浏览器插件', i18n: '界面语言 多语言 language locale',
  };

  /* 例如设置页「程序与安装控制」折叠组生成的条目：title: '高级防护 · 程序与安装控制' */
  function collectSettingsGroupCommands() {
    const suite = window.DreamAVAdvancedSuite;
    if (suite && typeof suite.build === 'function') {
      try { suite.build(); } catch { /* 骨架构建失败时退回现有 DOM */ }
    }
    const view = document.querySelector('.panel-view[data-view="settings"]') || document;
    const out = [];
    view.querySelectorAll('details.settings-group').forEach((group) => {
      if (!group.id) return;
      const titleEl = group.querySelector('.settings-group-title-text');
      const title = ((titleEl && titleEl.textContent) || '').trim();
      if (!title) return;
      const inAdv = Boolean(group.closest('#settings-adv-wrap'));
      const cards = [];
      const extra = [];
      const own = (el) => {
        const host = el.closest('details.settings-group');
        return !host || host === group;
      };
      group.querySelectorAll('.enh-card-title, .card-title').forEach((el) => {
        if (!own(el) || el.closest('.settings-guard-group')) return;
        const label = (el.textContent || '').trim();
        if (label && !cards.includes(label)) cards.push(label);
      });
      group.querySelectorAll('.enh-card-sub, .panel-note').forEach((el) => {
        if (!own(el) || el.closest('.settings-guard-group')) return;
        const sub = (el.textContent || '').trim();
        if (sub) extra.push(sub);
      });
      group.querySelectorAll('.adv-card[data-domain]').forEach((el) => {
        if (!own(el)) return;
        const domain = el.dataset.domain || '';
        const kw = SETTINGS_GROUP_KEYWORDS[domain] || domain;
        if (kw) extra.push(kw);
      });
      if (title.includes('界面语言') || cards.some((c) => c.includes('界面语言'))) extra.push('language i18n locale 多语言');
      const subtitle = cards.length ? `包含：${cards.join('、')}` : '展开查看相关设置';
      const search = [title, ...cards, ...extra, inAdv ? '高级设置 高级防护中心' : '设置'].join(' ');
      out.push({
        group: '设置',
        title: inAdv ? `高级防护 · ${title}` : title,
        subtitle,
        hint: inAdv ? `advanced 高级防护中心 ${title}` : `settings 设置 ${title}`,
        search,
        command: true,
        run: () => openSettingsAdvGroup(group.id),
      });
    });
    return out;
  }

  /* 命令列表顺序：入口 → （设置页实际分组）→ 页面 → 动作 */
  function paletteCommands() {
    const head = LOCAL_COMMANDS.filter((item) => item.group === '入口');
    const tail = LOCAL_COMMANDS.filter((item) => item.group !== '入口');
    return [...head, ...collectSettingsGroupCommands(), ...tail];
  }

  const LOCAL_COMMANDS = [
    { group: '入口', title: '工具箱', subtitle: '常用工具、防护与隐私、深度分析', hint: 'toolbox 工具', run: () => Bridge.openWorkspace('toolbox') },
    { group: '入口', title: '设置与关于', subtitle: '界面模式、主题、AI 配置助手与关于', hint: 'settings 设置', run: () => Bridge.openWorkspace('settings') },
    { group: '页面', title: '安全体验中心', subtitle: '场景与效率、数据与隐私', hint: 'suite 安全体验', run: () => gotoPanel('suite') },
    { group: '页面', title: '威胁溯源', subtitle: '攻击链还原、案件处置状态与证据包', hint: 'trace', run: () => gotoPanel('trace') },
    { group: '页面', title: '主动防御 · 规则中心', subtitle: '规则管理、近 7 天命中统计与误报反馈', hint: 'rules', run: () => gotoGuardRule('', { clear: true }) },
    { group: '页面', title: '主动防御 · 网络外联封禁', subtitle: '带风险评分的网络连接、快捷封禁 IP / 程序', hint: 'network', run: () => gotoGuardNetwork() },
    { group: '页面', title: '隔离区 · 批量管理与自动清理', subtitle: '手动开关与天数、过期预览、批量还原 / 删除', hint: 'quarantine', run: () => gotoPanel('quarantine') },
    { group: '页面', title: '信任区 · 分类与临时信任', subtitle: '文件 / 仅哈希 / 临时信任、失效路径清理', hint: 'trust', run: () => gotoPanel('trust') },
    { group: '页面', title: '启动项 · 风险标签与批量启停', subtitle: '启动项风险评分、批量启用 / 禁用与扫描', hint: 'startup', run: () => gotoPanel('startup') },
    { group: '页面', title: '安全时间线 · 关键标记', subtitle: '事件摘要、仅看关键标记与备注', hint: 'timeline', run: () => gotoPanel('timeline') },
    { group: '页面', title: '报告 · 定时报告与配置备份', subtitle: '定时安全体检报告、周期对比、配置备份恢复', hint: 'reports', run: () => gotoPanel('reports') },
    { group: '页面', title: '安全加固', subtitle: '只读巡检服务、Hosts、计划任务、启动项与系统加固面', hint: 'hardening 安全加固 加固 hosts', run: () => gotoPanel('hardening') },
    { group: '页面', title: '恶意网址库', subtitle: '本地网址库导入与公开源更新', hint: 'urls', run: () => gotoPanel('urls') },
    { group: '页面', title: '沙箱与 AI 助手', subtitle: '云镜 Pro、本地深入分析与 MCP', hint: 'sandbox', run: () => gotoPanel('sandbox') },
    { group: '页面', title: '日志中心 · 多源检索与导出', subtitle: '运行日志、安全日志、主动防御、扫描与操作审计的统一检索', hint: 'log', run: () => gotoPanel('log') },
    { group: '页面', title: '文件保护', subtitle: '受保护目录与文件访问控制', hint: 'fileprotect 文件保护', run: () => gotoPanel('fileprotect') },
    { group: '动作', title: '切换标准 / 专家模式', subtitle: '标准模式简洁，专家模式展开全部高级选项', hint: 'mode 标准 专家', run: () => { const c = window.DreamAVClarity; if (c) c.setMode(c.getMode() === 'expert' ? 'standard' : 'expert'); } },
    { group: '动作', title: '开始快速扫描', subtitle: '回到扫描主页并开始一次快速扫描', hint: 'scan', run: () => { if (state.panel) Bridge.closePanel(); if (typeof window.__dreamavQuickScan === 'function') window.__dreamavQuickScan(); } },
  ];

  function ensurePalette() {
    if (palette.overlay) return;
    const overlay = document.createElement('div');
    overlay.className = 'enh-palette-overlay';
    overlay.id = 'enh-palette';
    overlay.innerHTML = `<div class="enh-palette" role="dialog" aria-modal="true" aria-label="全局搜索与命令面板">
      <div class="enh-palette-input-row">
        <svg class="icon" aria-hidden="true"><use href="#i-search"/></svg>
        <input id="enh-palette-input" type="search" placeholder="搜索威胁溯源 / 规则 / 启动项 / 隔离区 / 日志，或输入页面命令…" autocomplete="off" spellcheck="false" />
        <kbd>Esc</kbd>
      </div>
      <div class="enh-palette-list" id="enh-palette-list"></div>
      <div class="enh-palette-foot"><span><kbd>↑</kbd><kbd>↓</kbd> 选择</span><span><kbd>Enter</kbd> 打开</span><span><kbd>Ctrl</kbd>+<kbd>K</kbd> 随时唤起</span></div>
    </div>`;
    document.body.appendChild(overlay);
    palette.overlay = overlay;
    palette.input = overlay.querySelector('#enh-palette-input');
    palette.list = overlay.querySelector('#enh-palette-list');
    overlay.addEventListener('mousedown', (event) => { if (event.target === overlay) closePalette(); });
    palette.input.addEventListener('input', () => {
      clearTimeout(palette.timer);
      palette.timer = setTimeout(() => void searchPalette(palette.input.value), 180);
    });
    palette.input.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown') { event.preventDefault(); movePalette(1); }
      else if (event.key === 'ArrowUp') { event.preventDefault(); movePalette(-1); }
      else if (event.key === 'Enter') { event.preventDefault(); runPaletteActive(); }
      else if (event.key === 'Escape') { event.preventDefault(); closePalette(); }
    });
  }

  function openPalette(prefill = '') {
    ensurePalette();
    if (!palette.open) palette.previousFocus = document.activeElement;
    palette.open = true;
    palette.overlay.classList.add('is-open');
    palette.input.value = prefill || '';
    palette.active = 0;
    void searchPalette(palette.input.value);
    setTimeout(() => { palette.input.focus(); palette.input.select(); }, 40);
  }

  function closePalette() {
    if (!palette.overlay) return;
    const wasOpen = palette.open;
    palette.open = false;
    palette.overlay.classList.remove('is-open');
    const target = palette.previousFocus;
    palette.previousFocus = null;
    if (wasOpen && target && target !== document.body && document.contains(target)
        && typeof target.focus === 'function') {
      try { target.focus({ preventScroll: true }); } catch { /* 忽略焦点恢复失败 */ }
    }
  }

  function mapTraceAction(id) {
    return async () => {
      if (state.panel !== 'trace') Bridge.openPanel('trace');
      await sleep(60);
      await Bridge.openTraceDetail(id);
    };
  }

  function mapApiResults(results) {
    return (results || []).map((item) => {
      const action = item.action || item.type;
      const payload = item.payload || {};
      if (action === 'trace') {
        return { group: item.group || '威胁溯源', title: item.title || item.id, subtitle: item.subtitle || '', badge: '溯源', run: mapTraceAction(item.id) };
      }
      if (action === 'rule') {
        return { group: item.group || '规则中心', title: item.title || item.id, subtitle: item.subtitle || '', badge: '规则', run: () => gotoGuardRule(item.id) };
      }
      if (action === 'log') {
        const payload = item.payload || {};
        return {
          group: item.group || '日志', title: item.title || '日志事件', subtitle: item.subtitle || '', badge: '日志',
          run: async () => {
            gotoPanel('log');
            await waitFor(() => Boolean(window.DreamAVLogCenter && typeof window.DreamAVLogCenter.focus === 'function'), 1200);
            if (window.DreamAVLogCenter && typeof window.DreamAVLogCenter.focus === 'function') {
              window.DreamAVLogCenter.focus(payload);
            }
          },
        };
      }
      if (action === 'startup') {
        return {
          group: item.group || '启动项', title: item.title || '启动项', subtitle: item.subtitle || '', badge: '启动项',
          run: async () => {
            gotoPanel('startup');
            await waitFor(() => Boolean($('#enh-s-list') && !enh.s.loading), 1600);
            const input = $('#enh-s-search');
            if (input) { input.value = item.title || ''; await loadStartupEnh(); }
            const first = $('#enh-s-list .enh-row');
            if (first) { first.classList.add('is-flash'); setTimeout(() => first.classList.remove('is-flash'), 1600); first.scrollIntoView({ block: 'nearest' }); }
          },
        };
      }
      if (action === 'quarantine') {
        const sha = payload.sha256 || item.id || '';
        return {
          group: item.group || '隔离区', title: item.title || sha, subtitle: item.subtitle || '', badge: '隔离区',
          run: async () => {
            gotoPanel('quarantine');
            await waitFor(() => Boolean($('#enh-q-list') && !enh.q.loading), 1200);
            const input = $('#enh-q-search');
            if (input) { input.value = sha; await loadQuarantineEnh(); }
          },
        };
      }
      return null;
    }).filter(Boolean);
  }

  function renderPaletteItems(items) {
    palette.items = items;
    if (palette.active >= items.length) palette.active = 0;
    if (!palette.list) return;
    if (!items.length) {
      palette.list.innerHTML = '<div class="enh-palette-empty">没有匹配的结果。可尝试搜索威胁名称、规则 ID、启动项路径或隔离文件 SHA256。</div>';
      return;
    }
    let lastGroup = '';
    palette.list.innerHTML = items.map((item, index) => {
      const head = item.group !== lastGroup ? `<div class="enh-palette-group">${esc(item.group || '结果')}</div>` : '';
      lastGroup = item.group;
      return `${head}<button class="enh-palette-item ${index === palette.active ? 'is-active' : ''}" type="button" data-enh-pal-idx="${index}">
        <span class="enh-palette-badge">${esc(item.badge || '')}</span>
        <span class="enh-palette-copy"><b>${esc(item.title || '')}</b><small>${esc(item.subtitle || '')}</small></span>
        ${item.hint ? `<kbd>${esc(item.hint)}</kbd>` : ''}
      </button>`;
    }).join('');
    palette.list.querySelectorAll('[data-enh-pal-idx]').forEach((btn) => {
      btn.addEventListener('mouseenter', () => {
        palette.active = Number(btn.dataset.enhPalIdx) || 0;
        palette.list.querySelectorAll('.enh-palette-item').forEach((node, i) => node.classList.toggle('is-active', i === palette.active));
      });
      btn.addEventListener('click', () => { palette.active = Number(btn.dataset.enhPalIdx) || 0; runPaletteActive(); });
    });
    const activeEl = palette.list.querySelector('.enh-palette-item.is-active');
    if (activeEl) activeEl.scrollIntoView({ block: 'nearest' });
  }

  function movePalette(step) {
    if (!palette.items.length) return;
    palette.active = (palette.active + step + palette.items.length) % palette.items.length;
    const buttons = $$('.enh-palette-item', palette.list);
    buttons.forEach((node, i) => node.classList.toggle('is-active', i === palette.active));
    const activeEl = buttons[palette.active];
    if (activeEl) activeEl.scrollIntoView({ block: 'nearest' });
  }

  function runPaletteActive() {
    const item = palette.items[palette.active];
    if (!item) return;
    if (item.command || LOCAL_COMMANDS.some((command) => command.title === item.title)) {
      rememberPaletteCommand(item.title);
    }
    closePalette();
    setTimeout(() => { try { const r = item.run(); if (r && typeof r.catch === 'function') r.catch((error) => toast(errorText(error), 'error')); } catch (error) { toast(errorText(error), 'error'); } }, 20);
  }

  async function searchPalette(rawQuery) {
    const query = String(rawQuery || '').trim();
    const lower = query.toLowerCase();
    const seq = ++palette.seq;
    const local = paletteCommands()
      .filter((item) => !lower || `${item.title} ${item.subtitle} ${item.hint || ''} ${item.search || ''}`.toLowerCase().includes(lower))
      .map((item) => ({ ...item, badge: item.group === '动作' ? '执行' : '跳转' }));
    if (!query) {
      const recent = readPaletteRecent();
      const recentItems = recent
        .map((title) => local.find((item) => item.title === title))
        .filter(Boolean)
        .map((item) => ({ ...item, group: '最近使用', badge: '最近' }));
      const recentTitles = new Set(recentItems.map((item) => item.title));
      const rest = local.filter((item) => !recentTitles.has(item.title));
      renderPaletteItems([...recentItems, ...rest]);
      return;
    }
    renderPaletteItems(local.length ? local : [{ group: '搜索', title: `正在搜索「${query}」…`, subtitle: '查询威胁溯源 / 规则 / 启动项 / 隔离区', badge: '…', run: () => {} }]);
    try {
      const res = await callApi('global_search', query, 32);
      if (seq !== palette.seq || !palette.open) return;
      const apiItems = mapApiResults((res && res.results) || []);
      renderPaletteItems([...apiItems, ...local]);
    } catch (error) {
      if (seq !== palette.seq) return;
      renderPaletteItems([...local, { group: '搜索', title: '全局搜索失败', subtitle: errorText(error), badge: '!', run: () => {} }]);
    }
  }

  function bindPalette() {
    $('#enh-palette-btn')?.addEventListener('click', () => openPalette(''));
  }

  function bindGlobalKeys() {
    document.addEventListener('keydown', (event) => {
      // 应用统一确认框在最上层时，把 Esc / 快捷键留给它自己处理。
      if (document.querySelector('.confirm-overlay')) return;
      if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        if (palette.open) closePalette(); else openPalette('');
        return;
      }
      if (event.key === 'Escape') {
        if (enh.modals.length) { event.preventDefault(); event.stopPropagation(); closeTopModal(); return; }
        if (palette.open) { event.preventDefault(); event.stopPropagation(); closePalette(); }
      }
    }, true);
  }

  /* ============================================================ 烛龙 反病毒引擎（内部 key 兼容 cobra） */
  function cobraStat(label, value, sub, tone = '') {
    return `<div class="enh-stat ${tone}">
      <div class="enh-stat-label">${esc(label)}</div>
      <div class="enh-stat-value">${esc(value)}</div>
      <div class="enh-stat-sub">${esc(sub)}</div>
    </div>`;
  }

  function renderCobraFamilies(families) {
    const box = $('#cobra-family-list');
    if (!box) return;
    const rows = Array.isArray(families) ? families : [];
    if (!rows.length) {
      box.innerHTML = '<p class="enh-empty">DNA 库为空；输入一个已确认恶意的样本路径并按家族学习后，示例会出现在这里。</p>';
      return;
    }
    box.innerHTML = rows.map((fam) => {
      const builtin = fam.source === 'builtin';
      const names = Array.isArray(fam.sample_names) ? fam.sample_names.filter(Boolean).slice(0, 3).join('、') : '';
      return `<div class="enh-cobra-family" data-family="${esc(fam.name)}">
        <div class="enh-cobra-family-main">
          <div class="enh-cobra-family-name">${esc(fam.name)}
            ${builtin ? '<span class="enh-chip">内置</span>' : '<span class="enh-chip is-ok">已学习</span>'}
          </div>
          <div class="enh-cobra-family-meta">${Number(fam.fragments) || 0} 个 DNA 片段 · ${Number(fam.samples) || 0} 个样本${names ? ` · ${esc(names)}` : ''}</div>
          ${fam.note ? `<div class="enh-cobra-family-note">${esc(fam.note)}</div>` : ''}
        </div>
        <button class="btn btn-sm btn-danger-ghost" type="button" data-cobra-del="${esc(fam.name)}">删除</button>
      </div>`;
    }).join('');
  }

  function renderCobraEnh(data) {
    enh.cobra.data = data;
    enh.cobra.loaded = true;
    const statePill = $('#cobra-engine-state');
    if (statePill) {
      statePill.textContent = data.engine_loaded ? '已接入扫描' : (data.engine_enabled ? '已加载（面板）' : '仅面板可用');
      statePill.className = `enh-pill ${data.engine_loaded ? 'is-on' : ''}`;
    }
    const capBox = $('#cobra-cap-grid');
    if (capBox) {
      const obj = data.object_id || {};
      const hvm = data.hvm || {};
      const dna = data.dna || {};
      const cleaner = data.cleaner || {};
      capBox.innerHTML = [
        cobraStat('对象类型识别', obj.ready ? '就绪' : '不可用', '内容优先 · 扩展名错配 / 内嵌 PE', obj.ready ? 'is-strong' : 'is-warn'),
        cobraStat('HVM 虚拟脱壳', hvm.available ? '就绪' : '缺依赖', hvm.available ? 'unicorn 指令沙盘 · 强壳按需' : (hvm.missing || []).join(', ') || '不可用', hvm.available ? 'is-protect' : 'is-warn'),
        cobraStat('核心调度器', (data.dispatcher || {}).ready ? '就绪' : '不可用', `${((data.dispatcher || {}).cores || []).length} 个核心：对象/宏/脚本/格式/壳/HVM/感染修复/DNA/清理`),
        cobraStat('清除副本', cleaner.ready ? '就绪' : '不可用', 'PE 感染修复宿主 · OOXML 剥离 VBA · 可疑 overlay 剥离', cleaner.ready ? 'is-strong' : ''),
      ].join('');
    }
    const dnaStats = $('#cobra-dna-stats');
    const dna = data.dna || {};
    if (dnaStats) {
      dnaStats.innerHTML = [
        cobraStat('DNA 家族', `${Number(dna.families) || 0}`, `已学习 ${Number(dna.learned_families) || 0} · 内置 ${Number(dna.builtin_families) || 0}`, 'is-strong'),
        cobraStat('DNA 片段', `${Number(dna.fragments) || 0}`, `窗口 ${Number(dna.window) || 12} 字节 · 单次上限 ${fmtSize(dna.max_scan_bytes || 0)}`),
        cobraStat('样本记录', `${Number(dna.samples) || 0}`, dna.exists ? '已持久化到本机 DNA 库' : '尚未写入本机 DNA 文件'),
      ].join('');
    }
    const pill = $('#cobra-dna-pill');
    if (pill) pill.textContent = `${Number(dna.families) || 0} 家族 · ${Number(dna.fragments) || 0} 片段`;
    renderCobraFamilies(data.families || []);
  }

  async function loadCobraEnh(force = false) {
    if (enh.cobra.loading) return;
    if (enh.cobra.loaded && !force) return;
    enh.cobra.loading = true;
    try {
      const res = await callApi('cobra_status');
      if (res && res.ok) renderCobraEnh(res);
      else {
        const pill = $('#cobra-engine-state');
        if (pill) { pill.textContent = '不可用'; pill.className = 'enh-pill is-danger'; }
        toast((res && res.error) || '烛龙状态读取失败', 'error');
      }
    } catch (error) {
      toast(`烛龙状态读取失败：${errorText(error)}`, 'error');
    } finally {
      enh.cobra.loading = false;
    }
  }

  function setPreview(boxSel, html, visible = true) {
    const box = $(boxSel);
    if (!box) return;
    box.innerHTML = html;
    box.hidden = !visible;
  }

  async function cobraInspectAction() {
    if (enh.cobra.busy) return;
    const input = $('#cobra-inspect-path');
    const path = (input && input.value || '').trim();
    if (!path) { toast('请填写要识别的文件路径', 'error'); return; }
    enh.cobra.busy = true;
    const btn = $('#cobra-inspect-btn');
    if (btn) btn.disabled = true;
    setPreview('#cobra-inspect-out', '<span class="enh-muted">正在识别对象并调度扫描核心…</span>');
    try {
      const res = await callApi('cobra_inspect', path);
      if (!res || !res.ok) {
        setPreview('#cobra-inspect-out', `<div class="enh-preview-error">${esc((res && res.error) || '识别失败')}</div>`);
        return;
      }
      const a = res.analysis || {};
      const obj = a.object || {};
      const attrs = obj.attributes || {};
      const cores = a.cores || {};
      const dna = cores.dna || {};
      const hvm = cores.hvm || {};
      const repair = a.repair || {};
      const dispatch = Array.isArray(a.dispatch) ? a.dispatch : [];
      const flags = [];
      if (attrs.extension_mismatch) flags.push(`扩展名错配 ${attrs.declared_extension || ''} → ${attrs.content_family || ''}`);
      if (attrs.has_embedded_pe) flags.push('内嵌 PE');
      if (attrs.macro_capable) flags.push('宏容器');
      if (attrs.overlay_size) flags.push(`overlay ${fmtSize(attrs.overlay_size)}`);
      if (attrs.dotnet) flags.push('.NET');
      const fams = Array.isArray(dna.families) ? dna.families : [];
      setPreview('#cobra-inspect-out', `
        <div class="enh-cobra-result-head">
          <b>${esc(obj.label || obj.kind || '未知对象')}</b>
          <span class="enh-chip">${esc(obj.kind || '')}</span>
          <span class="enh-chip">${esc(obj.platform || 'unknown')}</span>
          <span class="enh-chip">置信度 ${((Number(obj.confidence) || 0) * 100).toFixed(0)}%</span>
          <span class="enh-chip ${a.verdict === 'malicious' ? 'is-danger' : a.verdict === 'suspicious' ? 'is-warn' : 'is-ok'}">${esc(a.verdict || 'clean')} · ${Number(a.score) || 0}</span>
        </div>
        ${flags.length ? `<div class="enh-chip-row">${flags.map((f) => `<span class="enh-chip is-warn">${esc(f)}</span>`).join('')}</div>` : ''}
        <div class="enh-cobra-dispatch">${dispatch.map((step) => `<span class="enh-chip ${step.status === 'error' ? 'is-danger' : step.status === 'skipped' || step.status === 'not_needed' ? '' : 'is-ok'}" title="${esc(step.detail || '')}">${esc(step.core)} · ${esc(step.status)}</span>`).join('')}</div>
        <ul class="enh-cobra-bullets">
          <li>HVM：${hvm.attempted ? (hvm.error ? `失败 ${esc(hvm.error)}` : `候选 ${Number(hvm.candidate_count) || 0} 个`) : '未触发（仅强壳 PE 且提供隔离运行器时触发）'}</li>
          <li>DNA：${dna.matched ? `命中 ${esc(fams.map((f) => f.family).join('、'))}（${Number(dna.score) || 0}）` : `未命中（${Number(dna.fragments_total) || 0} 个片段 / ${Number(dna.evaluated_families) || 0} 个家族）`}</li>
          <li>清毒副本：${repair.available ? `${esc(repair.label || repair.strategy)}（需在下方显式生成，原文件不变）` : '当前对象无需/不支持清理副本'}</li>
        </ul>`);
    } catch (error) {
      setPreview('#cobra-inspect-out', `<div class="enh-preview-error">${esc(errorText(error))}</div>`);
    } finally {
      enh.cobra.busy = false;
      if (btn) btn.disabled = false;
    }
  }

  async function cobraLearnAction() {
    if (enh.cobra.busy) return;
    const path = (($('#cobra-learn-path') || {}).value || '').trim();
    const family = (($('#cobra-learn-family') || {}).value || '').trim();
    const note = (($('#cobra-learn-note') || {}).value || '').trim();
    if (!path) { toast('请填写已确认恶意的样本路径', 'error'); return; }
    if (!family) { toast('请填写 DNA 家族名称', 'error'); return; }
    enh.cobra.busy = true;
    const btn = $('#cobra-learn-btn');
    if (btn) btn.disabled = true;
    setPreview('#cobra-learn-result', '<span class="enh-muted">正在提取 DNA 片段并写入本机 DNA 库…</span>');
    try {
      const res = await callApi('cobra_dna_learn', path, family, note);
      if (!res || !res.ok) {
        setPreview('#cobra-learn-result', `<div class="enh-preview-error">${esc((res && res.error) || '学习失败')}</div>`);
        return;
      }
      setPreview('#cobra-learn-result', `<b>已学习家族 ${esc(res.family)}</b>：样本 ${Number(res.sample_fragments) || 0} 个片段，新增 ${Number(res.added_fragments) || 0} 个，共 ${Number(res.total_fragments) || 0} 个片段（样本 ${Number(res.samples) || 0} 个）。`);
      if (res.families) renderCobraFamilies(res.families);
      if (res.stats) {
        const dnaStats = $('#cobra-dna-stats');
        if (dnaStats) dnaStats.innerHTML = [
          cobraStat('DNA 家族', `${Number(res.stats.families) || 0}`, `已学习 ${Number(res.stats.learned_families) || 0} · 内置 ${Number(res.stats.builtin_families) || 0}`, 'is-strong'),
          cobraStat('DNA 片段', `${Number(res.stats.fragments) || 0}`, `窗口 ${Number(res.stats.window) || 12} 字节 · 单次上限 ${fmtSize(res.stats.max_scan_bytes || 0)}`),
          cobraStat('样本记录', `${Number(res.stats.samples) || 0}`, '已持久化到本机 DNA 库'),
        ].join('');
        const pill = $('#cobra-dna-pill');
        if (pill) pill.textContent = `${Number(res.stats.families) || 0} 家族 · ${Number(res.stats.fragments) || 0} 片段`;
      }
      toast(`已学习 DNA 家族 ${res.family}`);
    } catch (error) {
      setPreview('#cobra-learn-result', `<div class="enh-preview-error">${esc(errorText(error))}</div>`);
    } finally {
      enh.cobra.busy = false;
      if (btn) btn.disabled = false;
    }
  }

  async function cobraCleanAction() {
    if (enh.cobra.busy) return;
    const path = (($('#cobra-clean-path') || {}).value || '').trim();
    if (!path) { toast('请填写宏文档或 PE 文件路径', 'error'); return; }
    enh.cobra.busy = true;
    const btn = $('#cobra-clean-btn');
    if (btn) btn.disabled = true;
    setPreview('#cobra-clean-result', '<span class="enh-muted">正在生成并校验清毒副本（原文件保持不变）…</span>');
    try {
      const res = await callApi('cobra_clean', path);
      if (!res || !res.ok) {
        setPreview('#cobra-clean-result', `<div class="enh-preview-error">${esc((res && (res.error || res.reason)) || '清理失败')}</div>`);
        return;
      }
      const strategy = String(res.strategy || '');
      const isPeClean = strategy === 'strip-overlay-copy';
      const isPeInfection = strategy === 'repair-pe-infection';
      const ver = res.verification && typeof res.verification === 'object' ? res.verification : {};
      const verKeys = Array.isArray(res.verification_required) && res.verification_required.length
        ? res.verification_required
        : ['pe_valid', 'hook_restored', 'injected_code_cleared', 'infection_absent', 'header_consistent', 'checksum_valid'];
      const verOk = verKeys.every((k) => Boolean(ver[k]));
      let detailLine = `移除 ${fmtSize(res.removed_bytes || 0)} · 保留 ${Number(res.preserved_entries) || 0} 个文档部件并逐字节校验 · 原文件未改动`;
      let extraHtml = '';
      if (isPeInfection) {
        const sec = res.section_repair && typeof res.section_repair === 'object' ? res.section_repair : {};
        if (res.repair_mode === 'truncate_reloc_payload' || ['A', 'B', 'C'].includes(res.variant)) {
          detailLine = `修复 ${res.variant_label || res.hook_label || 'PE 感染型载荷变种'} · 剥离感染载荷 ${fmtSize(res.removed_bytes || res.payload_removed_bytes || 0)}`
            + ` · 保留合法重定位块 ${Number(res.reloc_blocks_preserved || sec.reloc_blocks || 0)} 个`
            + ` · 末节恢复为 ${sec.section_name_after || sec.section_name || '.reloc'}（截断 ${fmtSize(sec.truncated_bytes || res.removed_bytes || 0)}）`
            + ` · 完整性校验${verOk ? '全部通过' : '存在异常'} · 原文件未改动`;
        } else if (res.repair_mode === 'truncate_rsrc_payload' || res.variant === 'D') {
          detailLine = `修复 ${res.variant_label || res.hook_label || 'PE 感染型变种 D'} · 剥离 .rsrc 尾部载荷 ${fmtSize(res.removed_bytes || res.payload_removed_bytes || 0)}`
            + ` · 保留资源数据项 ${Number(res.resource_leaves_preserved || sec.resource_leaves || 0)} 个`
            + ` · 恢复 .rsrc（RawSize ${fmtSize(res.restored_rsrc_raw_size || sec.orig_raw_size || 0)}，截断 ${fmtSize(sec.truncated_bytes || 0)}）`
            + ` · 完整性校验${verOk ? '全部通过' : '存在异常'} · 原文件未改动`;
        } else if (res.repair_mode === 'remove_appended_rsrc_section' || res.variant === 'E') {
          detailLine = `修复 ${res.variant_label || res.hook_label || 'PE 感染型变种 E'} · 移除追加同名 .rsrc 节 ${fmtSize(res.removed_bytes || res.payload_removed_bytes || 0)}`
            + ` · 保留原有 ${Number(res.remaining_sections || sec.remaining_sections || 0)} 个节及资源目录数据项 ${Number(res.resource_leaves_preserved || 0)} 个`
            + ` · 完整性校验${verOk ? '全部通过' : '存在异常'} · 原文件未改动`;
        } else {
          detailLine = `修复 ${res.hook_label || res.hook_type || 'PE 感染劫持'} · 清除注入代码 ${fmtSize(res.cleared_code_bytes || 0)}`
            + (Number(res.decoy_jumps_removed) ? ` / 诱饵跳转 ${Number(res.decoy_jumps_removed)}` : '')
            + ` · 末节恢复为 ${sec.section_name_after || sec.section_name || '原始节'}（截断 ${fmtSize(sec.truncated_bytes || res.removed_bytes || 0)}）`
            + ` · 完整性校验${verOk ? '全部通过' : '存在异常'} · 原文件未改动`;
        }
        const reasonList = Array.isArray(res.reasons) ? res.reasons.slice(0, 4) : [];
        const warningList = Array.isArray(res.warnings) ? res.warnings : [];
        if (reasonList.length || warningList.length) {
          extraHtml = '<ul class="enh-cobra-clean-notes">'
            + reasonList.map((r) => `<li>${esc(r)}</li>`).join('')
            + warningList.map((w) => `<li class="is-warn">注意：${esc(w)}</li>`).join('')
            + '</ul>';
        }
      } else if (isPeClean) {
        detailLine = `剥离 ${fmtSize(res.removed_bytes || 0)} 可疑 overlay · PE 本体校验通过 · 原文件未改动`;
      }
      const strategyLabel = isPeInfection ? 'PE 感染修复' : (isPeClean ? '剥离附加数据' : strategy || 'clean');
      setPreview('#cobra-clean-result', `
        <div class="enh-cobra-result-head"><b>清毒副本已生成</b><span class="enh-chip is-ok">${esc(strategyLabel)}</span></div>
        <div class="enh-cobra-out-path">${esc(res.output_path || '')}</div>
        <div class="enh-muted">${esc(detailLine)}</div>${extraHtml}`);
      toast('清毒副本已生成（原文件未改动）');
    } catch (error) {
      setPreview('#cobra-clean-result', `<div class="enh-preview-error">${esc(errorText(error))}</div>`);
    } finally {
      enh.cobra.busy = false;
      if (btn) btn.disabled = false;
    }
  }

  async function cobraRemoveFamily(family) {
    if (!family || enh.cobra.busy) return;
    const ok = await secureConfirm('删除 DNA 家族',
      `将从本机 DNA 库删除家族「${family}」的全部片段与样本记录；已生成的清毒副本不受影响。`, '删除家族', true);
    if (!ok) return;
    enh.cobra.busy = true;
    try {
      const res = await callApi('cobra_dna_remove', family);
      if (!res || !res.ok) { toast((res && res.error) || '删除失败', 'error'); return; }
      if (res.families) renderCobraFamilies(res.families);
      const st = res.stats || {};
      const dnaStats = $('#cobra-dna-stats');
      if (dnaStats) dnaStats.innerHTML = [
        cobraStat('DNA 家族', `${Number(st.families) || 0}`, `已学习 ${Number(st.learned_families) || 0} · 内置 ${Number(st.builtin_families) || 0}`, 'is-strong'),
        cobraStat('DNA 片段', `${Number(st.fragments) || 0}`, `窗口 ${Number(st.window) || 12} 字节 · 单次上限 ${fmtSize(st.max_scan_bytes || 0)}`),
        cobraStat('样本记录', `${Number(st.samples) || 0}`, '已持久化到本机 DNA 库'),
      ].join('');
      const pill = $('#cobra-dna-pill');
      if (pill) pill.textContent = `${Number(st.families) || 0} 家族 · ${Number(st.fragments) || 0} 片段`;
      toast(`已删除 DNA 家族 ${family}`);
    } catch (error) {
      toast(errorText(error), 'error');
    } finally {
      enh.cobra.busy = false;
    }
  }

  function bindCobraEvents() {
    if (enh.cobra.bound) return;
    enh.cobra.bound = true;
    $('#cobra-refresh-btn')?.addEventListener('click', () => void loadCobraEnh(true));
    $('#cobra-inspect-btn')?.addEventListener('click', () => void cobraInspectAction());
    $('#cobra-learn-btn')?.addEventListener('click', () => void cobraLearnAction());
    $('#cobra-clean-btn')?.addEventListener('click', () => void cobraCleanAction());
    $('#cobra-inspect-path')?.addEventListener('keydown', (event) => { if (event.key === 'Enter') { event.preventDefault(); void cobraInspectAction(); } });
    $('#cobra-learn-path')?.addEventListener('keydown', (event) => { if (event.key === 'Enter') { event.preventDefault(); void cobraLearnAction(); } });
    $('#cobra-clean-path')?.addEventListener('keydown', (event) => { if (event.key === 'Enter') { event.preventDefault(); void cobraCleanAction(); } });
    $('#cobra-family-list')?.addEventListener('click', (event) => {
      const btn = event.target && event.target.closest ? event.target.closest('[data-cobra-del]') : null;
      if (!btn) return;
      void cobraRemoveFamily(btn.dataset.cobraDel || '');
    });
  }

  /* ============================================================ 文件指纹校验 */
  function fpAlgorithmLabel(algo) {
    return { md5: 'MD5', sha1: 'SHA-1', sha256: 'SHA-256', sha512: 'SHA-512' }[algo] || String(algo || '').toUpperCase();
  }

  function normalizeFpExpected(raw) {
    const text = String(raw == null ? '' : raw).trim();
    if (!text) return { provided: false, algorithm: '', label: '', value: '', matched: null, error: '' };
    let compact = text.replace(/^\s*(?:md5|sha[-\s]?1|sha[-\s]?256|sha[-\s]?512)\s*[:=]\s*/i, '');
    compact = compact.replace(/[\s:\-]/g, '').toLowerCase();
    if (!compact || !/^[0-9a-f]+$/.test(compact)) {
      return { provided: true, algorithm: '', label: '', value: text.slice(0, 200), matched: null,
        error: '期望值不是有效的十六进制摘要（仅支持 MD5 / SHA-1 / SHA-256 / SHA-512）' };
    }
    const algorithm = { 32: 'md5', 40: 'sha1', 64: 'sha256', 128: 'sha512' }[compact.length] || '';
    if (!algorithm) {
      return { provided: true, algorithm: '', label: '', value: compact.slice(0, 200), matched: null,
        error: `无法识别摘要长度（${compact.length} 位）；支持 32 / 40 / 64 / 128 位` };
    }
    return { provided: true, algorithm, label: fpAlgorithmLabel(algorithm), value: compact, matched: null, error: '' };
  }

  function matchFingerprintHashes(hashes, expected) {
    const match = normalizeFpExpected(expected);
    if (match.provided && !match.error) {
      match.matched = String((hashes || {})[match.algorithm] || '').toLowerCase() === match.value;
    }
    return match;
  }

  function renderFingerprintResult(res) {
    const box = $('#enh-fp-result');
    if (!box) return;
    if (!res || !res.ok) {
      box.hidden = false;
      box.innerHTML = `<div class="enh-fp-error">${esc((res && res.error) || '计算文件指纹失败')}</div>`;
      return;
    }
    const hashes = res.hashes || {};
    const match = res.match && res.match.provided ? res.match : { provided: false };
    let matchHtml = '<div class="enh-fp-match"><span class="enh-chip">未比对</span><span>未填写期望摘要；粘贴官方 MD5 / SHA-1 / SHA-256 / SHA-512 摘要后会自动比对</span></div>';
    if (match.provided && match.error) {
      matchHtml = `<div class="enh-fp-match is-warn"><span class="enh-chip is-warn">期望值无法识别</span><span>${esc(match.error)}</span></div>`;
    } else if (match.provided && match.matched === true) {
      matchHtml = `<div class="enh-fp-match is-ok"><span class="enh-chip is-ok">校验一致</span><span>与期望的 ${esc(match.label || fpAlgorithmLabel(match.algorithm))} 摘要完全一致</span></div>`;
    } else if (match.provided && match.matched === false) {
      matchHtml = `<div class="enh-fp-match is-danger"><span class="enh-chip is-danger">校验不一致</span><span>当前文件与期望的 ${esc(match.label || fpAlgorithmLabel(match.algorithm))} 摘要不一致，请确认文件版本或来源</span></div>`;
    }
    const rows = ['sha256', 'sha1', 'md5', 'sha512'].map((algo) => {
      const value = String(hashes[algo] || '');
      const primary = algo === 'sha256';
      return `<div class="enh-fp-hash-row${primary ? ' is-primary' : ''}">
        <span class="enh-fp-algo">${esc(fpAlgorithmLabel(algo))}${primary ? '<small>推荐</small>' : ''}</span>
        <code class="enh-fp-hash mono">${esc(value)}</code>
        <button class="mini-btn" type="button" data-enh-fp-copy="${algo}" title="复制 ${esc(fpAlgorithmLabel(algo))} 摘要">复制</button>
      </div>`;
    }).join('');
    box.hidden = false;
    box.innerHTML = `<div class="enh-fp-result-head">
        <div class="enh-fp-result-title">
          <div class="enh-fp-result-name" title="${esc(res.path || '')}">${esc(res.name || baseName(res.path || '') || '文件')}</div>
          <div class="enh-fp-result-meta">${esc(fmtSize(res.size))} · 修改时间 ${esc(res.mtime || '—')} · 耗时 ${Number(res.elapsed_ms || 0).toFixed(1)} ms</div>
        </div>
        <span class="enh-chip is-strong">指纹已计算</span>
      </div>
      <div class="enh-fp-result-path mono" title="${esc(res.path || '')}"><span>${esc(res.path || '')}</span><button class="mini-btn" type="button" data-enh-fp-copy-path="1" title="复制文件路径">复制路径</button></div>
      ${matchHtml}
      <div class="enh-fp-hashes">${rows}</div>`;
  }

  function refreshFingerprintExpected() {
    const res = enh.fp.result;
    const box = $('#enh-fp-result');
    if (!res || !res.ok || !box || box.hidden) return;
    const expected = ($('#enh-fp-expected') && $('#enh-fp-expected').value) || '';
    const next = { ...res, match: matchFingerprintHashes(res.hashes || {}, expected) };
    enh.fp.result = next;
    renderFingerprintResult(next);
  }

  async function runFingerprint() {
    if (enh.fp.busy) return;
    const pathInput = $('#enh-fp-path');
    const path = pathInput ? String(pathInput.value || '').trim() : '';
    if (!path) {
      toast('请先填写文件路径，或把文件拖到下方区域', 'warn');
      try { if (pathInput) pathInput.focus(); } catch { /* ignore */ }
      return;
    }
    const expected = ($('#enh-fp-expected') && $('#enh-fp-expected').value) || '';
    enh.fp.busy = true;
    const btn = $('#enh-fp-run');
    const resultBox = $('#enh-fp-result');
    if (btn) { btn.disabled = true; btn.textContent = '计算中…'; }
    if (resultBox) {
      resultBox.hidden = false;
      resultBox.innerHTML = '<div class="enh-fp-loading">正在读取并计算文件指纹（大文件可能需要几秒）…</div>';
    }
    try {
      const res = await callApi('file_fingerprint', path, expected);
      if (!res || !res.ok) {
        const message = (res && res.error) || '计算文件指纹失败';
        enh.fp.result = null;
        if (resultBox) resultBox.innerHTML = `<div class="enh-fp-error">${esc(message)}</div>`;
        toast(message, 'error');
        return;
      }
      enh.fp.result = res;
      renderFingerprintResult(res);
    } catch (error) {
      const message = errorText(error);
      enh.fp.result = null;
      if (resultBox) resultBox.innerHTML = `<div class="enh-fp-error">${esc(message)}</div>`;
      toast(`计算文件指纹失败：${message}`, 'error');
    } finally {
      enh.fp.busy = false;
      if (btn) { btn.disabled = false; btn.textContent = '计算指纹'; }
    }
  }

  function clearFingerprint() {
    const pathInput = $('#enh-fp-path');
    const expected = $('#enh-fp-expected');
    const box = $('#enh-fp-result');
    enh.fp.result = null;
    if (pathInput) pathInput.value = '';
    if (expected) expected.value = '';
    if (box) { box.hidden = true; box.innerHTML = ''; }
    try { if (pathInput) pathInput.focus(); } catch { /* ignore */ }
  }

  async function handleFingerprintDrop(event) {
    event.preventDefault();
    event.stopPropagation();
    const drop = $('#enh-fp-drop');
    if (drop) drop.classList.remove('is-over');
    const transfer = event.dataTransfer;
    if (!transfer) return;
    const files = Array.from(transfer.files || []);
    const texts = [];
    for (const type of ['text/uri-list', 'text/plain']) {
      try {
        const value = transfer.getData(type);
        if (value) texts.push(value);
      } catch { /* 某些拖拽源不提供 */ }
    }
    let paths = [];
    texts.join('\n').split(/\r?\n/).forEach((line) => {
      const text = String(line || '').trim().replace(/^file:\/\/\//i, '');
      if (/^[a-zA-Z]:[\\/]/.test(text) || /^\\\\[^\\]+\\/.test(text)) paths.push(text);
    });
    if (files.length && typeof Bridge.hostDropPaths === 'function') {
      try { paths = paths.concat(await Bridge.hostDropPaths(files)); } catch { /* ignore */ }
    }
    for (const file of files) {
      if (file && typeof file.path === 'string' && file.path) paths.push(file.path);
    }
    paths = [...new Set(paths.filter(Boolean))];
    if (!paths.length) {
      toast('当前环境拿不到拖入文件的绝对路径：请在 DreamAV 桌面窗口内拖放，或直接粘贴文件路径', 'warn');
      const input = $('#enh-fp-path');
      try { if (input) input.focus(); } catch { /* ignore */ }
      return;
    }
    if (paths.length > 1) toast('一次只校验一个文件，已选择第一个');
    const input = $('#enh-fp-path');
    if (input) input.value = paths[0];
    await runFingerprint();
  }

  function bindFingerprintEvents() {
    if (enh.fp.bound) return;
    enh.fp.bound = true;
    $('#enh-fp-run')?.addEventListener('click', () => void runFingerprint());
    $('#enh-fp-clear')?.addEventListener('click', clearFingerprint);
    const pathInput = $('#enh-fp-path');
    const expectedInput = $('#enh-fp-expected');
    pathInput?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); void runFingerprint(); }
    });
    expectedInput?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); void runFingerprint(); }
    });
    expectedInput?.addEventListener('input', refreshFingerprintExpected);
    $('#enh-fp-result')?.addEventListener('click', (event) => {
      const copyBtn = event.target.closest ? event.target.closest('[data-enh-fp-copy]') : null;
      if (copyBtn) {
        const algo = copyBtn.dataset.enhFpCopy || '';
        const value = (enh.fp.result && enh.fp.result.hashes && enh.fp.result.hashes[algo]) || '';
        if (!value) return;
        void copyText(String(value), `已复制 ${fpAlgorithmLabel(algo)} 摘要`);
        const label = copyBtn.textContent;
        copyBtn.textContent = '已复制';
        setTimeout(() => { if (copyBtn.isConnected) copyBtn.textContent = label || '复制'; }, 1200);
        return;
      }
      const pathBtn = event.target.closest ? event.target.closest('[data-enh-fp-copy-path]') : null;
      if (pathBtn) {
        const path = (enh.fp.result && enh.fp.result.path) || '';
        if (!path) return;
        void copyText(path, '已复制文件路径');
        const label = pathBtn.textContent;
        pathBtn.textContent = '已复制';
        setTimeout(() => { if (pathBtn.isConnected) pathBtn.textContent = label || '复制路径'; }, 1200);
      }
    });
    const drop = $('#enh-fp-drop');
    if (drop) {
      drop.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          try { if (pathInput) pathInput.focus(); } catch { /* ignore */ }
        }
      });
      ['dragenter', 'dragover'].forEach((type) => {
        drop.addEventListener(type, (event) => {
          event.preventDefault();
          event.stopPropagation();
          if (event.dataTransfer) event.dataTransfer.dropEffect = 'copy';
          drop.classList.add('is-over');
        });
      });
      ['dragleave', 'dragend'].forEach((type) => {
        drop.addEventListener(type, (event) => {
          event.preventDefault();
          drop.classList.remove('is-over');
        });
      });
      drop.addEventListener('drop', (event) => { void handleFingerprintDrop(event); });
    }
  }

  /* ============================================================ 运行环境诊断（关于页） */
  enh.diag = { loading: false, data: null, bound: false };

  function diagBytes(value) {
    let n = Number(value) || 0;
    if (n < 1024) return `${Math.round(n)} B`;
    const units = ['KB', 'MB', 'GB', 'TB'];
    for (let i = 0; i < units.length; i += 1) {
      n /= 1024;
      if (n < 1024 || i === units.length - 1) return `${n.toFixed(1)} ${units[i]}`;
    }
    return `${n.toFixed(1)} TB`;
  }

  function renderDiagnosticsEnh(data) {
    const pill = $('#enh-diag-pill');
    const summary = $('#enh-diag-summary');
    const checksBox = $('#enh-diag-checks');
    const copyBtn = $('#enh-diag-copy');
    if (!data || data.ok === false) {
      const err = (data && data.error) || '生成诊断摘要失败';
      if (pill) { pill.className = 'enh-pill is-danger'; pill.textContent = '检查失败'; }
      if (summary) summary.textContent = err;
      if (checksBox) checksBox.innerHTML = `<div class="enh-diag-check is-error"><span class="enh-diag-dot"></span><div><b>无法读取运行环境</b><small>${esc(err)}</small></div></div>`;
      if (copyBtn) copyBtn.disabled = true;
      return;
    }
    const summaryInfo = data.summary || {};
    const status = summaryInfo.status || 'ok';
    const pillClass = status === 'ok' ? 'is-on' : (status === 'warn' ? 'is-warn' : 'is-danger');
    if (pill) { pill.className = `enh-pill ${pillClass}`; pill.textContent = summaryInfo.label || '已检查'; }
    const app = data.app || {};
    const storage = data.storage || {};
    const counts = data.counts || {};
    const diskText = Number(storage.disk_total_bytes) > 0 ? diagBytes(storage.disk_free_bytes) : '—';
    if (summary) {
      summary.innerHTML = `正常 <b>${Number(summaryInfo.ok) || 0}</b> · 提醒 <b>${Number(summaryInfo.warn) || 0}</b> · 异常 <b>${Number(summaryInfo.error) || 0}</b>`
        + `<span class="enh-diag-meta">DreamAV ${esc(app.version || '—')} · ${app.frozen ? '冻结包' : '源码运行'}`
        + ` · ${app.admin ? '管理员' : '标准权限'} · 磁盘可用 ${esc(diskText)}`
        + ` · 日志 ${esc(diagBytes(counts.log_bytes))} · 隔离区 ${Number((storage.quarantine || {}).count) || 0} 项`
        + ` · 生成于 ${esc(data.generated_at || '—')}</span>`;
    }
    if (checksBox) {
      const checks = Array.isArray(data.checks) ? data.checks : [];
      checksBox.innerHTML = checks.map((item) => {
        const lvl = item.level === 'ok' ? 'ok' : (item.level === 'warn' ? 'warn' : 'error');
        return `<div class="enh-diag-check is-${lvl}">
          <span class="enh-diag-dot" aria-hidden="true"></span>
          <div class="enh-diag-check-main">
            <b>${esc(item.title || '')}</b>
            <small>${esc(item.detail || '')}</small>
            ${item.advice ? `<small class="enh-diag-advice">建议：${esc(item.advice)}</small>` : ''}
          </div>
        </div>`;
      }).join('');
    }
    if (copyBtn) copyBtn.disabled = !(data.text || '').trim();
  }

  async function loadDiagnosticsEnh(force = false) {
    if (enh.diag.loading) return;
    if (enh.diag.data && !force) { renderDiagnosticsEnh(enh.diag.data); return; }
    enh.diag.loading = true;
    const refreshBtn = $('#enh-diag-refresh');
    const copyBtn = $('#enh-diag-copy');
    if (refreshBtn) { refreshBtn.disabled = true; refreshBtn.textContent = '检查中…'; }
    // 重新检查期间旧数据即将过期，禁用复制直到新结果返回，避免复制到陈旧摘要。
    if (copyBtn) copyBtn.disabled = true;
    try {
      const data = await callApi('diagnostics_report');
      enh.diag.data = data && data.ok !== false ? data : null;
      renderDiagnosticsEnh(data);
      if (data && data.ok === false) toast((data && data.error) || '生成诊断摘要失败', 'error');
    } catch (error) {
      enh.diag.data = null;
      renderDiagnosticsEnh({ ok: false, error: errorText(error) });
      toast(`读取运行诊断失败：${errorText(error)}`, 'error');
    } finally {
      enh.diag.loading = false;
      if (refreshBtn) { refreshBtn.disabled = false; refreshBtn.textContent = '重新检查'; }
    }
  }

  function bindDiagnosticsEvents() {
    if (enh.diag.bound) return;
    enh.diag.bound = true;
    $('#enh-diag-refresh')?.addEventListener('click', () => {
      enh.diag.data = null;
      void loadDiagnosticsEnh(true);
    });
    $('#enh-diag-copy')?.addEventListener('click', async () => {
      const text = (enh.diag.data && enh.diag.data.text) || '';
      if (!text.trim()) { toast('请先完成一次运行诊断', 'warn'); return; }
      await copyText(text, '已复制运行诊断信息');
    });
  }

  /* ============================================================ 沙箱 / 深入分析报告复制与导出 */
  enh.reportTools = { bound: false, observers: [] };

  function reportStamp() {
    const now = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    return `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  }

  function downloadTextFile(text, filename) {
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  }

  function syncReportActions(preSelector, actionsSelector) {
    const pre = $(preSelector);
    const actions = $(actionsSelector);
    if (!pre || !actions) return;
    const hasText = !pre.hidden && Boolean((pre.textContent || '').trim());
    actions.hidden = !hasText;
  }

  function bindReportPair(preSelector, actionsSelector, copySelector, exportSelector, opts) {
    const pre = $(preSelector);
    const actions = $(actionsSelector);
    if (!pre || !actions) return;
    $(copySelector)?.addEventListener('click', async () => {
      const text = (pre.textContent || '').trim();
      if (!text) { toast(opts.emptyText, 'warn'); return; }
      await copyText(pre.textContent || '', opts.copiedText);
    });
    $(exportSelector)?.addEventListener('click', () => {
      const raw = pre.textContent || '';
      if (!raw.trim()) { toast(opts.emptyText, 'warn'); return; }
      const filename = `${opts.prefix}-${reportStamp()}.txt`;
      try {
        downloadTextFile(raw, filename);
        toast(`已导出${opts.label}：${filename}`);
      } catch (error) {
        toast(`导出${opts.label}失败：${errorText(error)}`, 'error');
      }
    });
    syncReportActions(preSelector, actionsSelector);
    if (typeof MutationObserver !== 'undefined') {
      const observer = new MutationObserver(() => syncReportActions(preSelector, actionsSelector));
      observer.observe(pre, { attributes: true, attributeFilter: ['hidden'], childList: true, characterData: true, subtree: true });
      enh.reportTools.observers.push(observer);
    }
  }

  function initSandboxReportTools() {
    if (enh.reportTools.bound) return;
    enh.reportTools.bound = true;
    bindReportPair('#deep-report', '#deep-report-actions', '#deep-report-copy', '#deep-report-export', {
      label: '深入分析报告', copiedText: '已复制深入分析报告', emptyText: '还没有可复制的深入分析报告', prefix: 'dreamav-deep-report',
    });
    bindReportPair('#sandbox-ai-output', '#sandbox-ai-actions', '#sandbox-ai-copy', '#sandbox-ai-export', {
      label: 'AI 解读', copiedText: '已复制 AI 解读', emptyText: '还没有可复制的 AI 解读', prefix: 'dreamav-sandbox-ai',
    });
  }

  /* ============================================================ 初始化 */
  function bindTracePlaybook() {
    const btn = $('#trace-playbook-btn');
    if (!btn || btn.dataset.enhBound === '1') return;
    btn.dataset.enhBound = '1';
    btn.addEventListener('click', () => void openPlaybookModal());
  }

  function init() {
    bindScanEnh();
    bindQuarantineEvents();
    bindTrustEvents();
    bindStartupEvents();
    bindFingerprintEvents();
    initSandboxReportTools();
    bindGuardEvents();
    bindTimelineEvents();
    bindReportsEvents();
    bindPalette();
    bindGlobalKeys();
    bindTracePlaybook();
    bindCobraEvents();
    void loadFpMap();
  }

  window.DreamAVEnhance = { onPanelOpen, onPanelShown, onPanelClose, openPlaybookModal };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
  else init();
})();