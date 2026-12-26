/* 隐私设备/个人数据权限只读审计：不写注册表、不阻止设备、不落盘使用记录。 */
(() => {
  'use strict';

  const $ = (selector) => document.querySelector(selector);
  const bridge = window.DreamAV;
  if (!bridge || typeof bridge.api !== 'function') return;
  const state = { busy: false, loaded: false };

  const PERMISSION_LABELS = {
    Allow: '允许', Deny: '拒绝', Prompt: '每次询问', Unknown: '未知/其他',
  };

  function permission(value) {
    return PERMISSION_LABELS[value] || '未设置';
  }

  function status(text, tone) {
    const box = $('#privacy-status');
    if (!box) return;
    box.textContent = text || '';
    if (tone) box.dataset.tone = tone;
  }

  function formatWhen(epoch) {
    const value = Number(epoch) || 0;
    if (!value) return '无使用时间记录';
    try { return new Date(value * 1000).toLocaleString(); } catch { return '无使用时间记录'; }
  }

  function renderSummary(data) {
    const box = $('#privacy-summary');
    if (!box) return;
    const s = data.summary || {};
    box.innerHTML = `<span class="stat-chip is-strong">${data.capabilities.length} 项能力</span>` +
      `<span class="stat-chip">应用条目 ${s.apps || 0}</span>` +
      `<span class="stat-chip">有效允许 ${s.allowed_apps || 0}</span>` +
      `<span class="stat-chip">近 30 天有记录 ${s.recent_allowed || 0}</span>` +
      `<span class="stat-chip">询问 ${s.prompt_apps || 0}</span>` +
      `<span class="stat-chip">拒绝 ${s.denied_apps || 0}</span>`;
  }

  function renderObservations(data) {
    const box = $('#privacy-observations');
    if (!box) return;
    const items = Array.isArray(data.observations) ? data.observations : [];
    if (!items.length) { box.innerHTML = ''; return; }
    box.innerHTML = '<div class="privacy-observations"><div class="privacy-obs-title">只读提示</div>' +
      items.map((item) => `<div class="privacy-obs-item">${bridge.escapeHtml(item.message || '')}</div>`).join('') +
      '</div>';
  }

  function renderCapability(cap) {
    const c = cap.counts || {};
    const apps = Array.isArray(cap.apps) ? cap.apps : [];
    const allowed = apps.filter((app) => app.effective === 'Allow');
    const open = cap.sensitive && ['webcam', 'microphone', 'location'].includes(cap.id);
    const appRows = allowed.slice(0, 80).map((app) => {
      const kind = app.kind === 'desktop' ? '桌面应用' : '打包应用';
      const recent = app.recent_30d ? ' · 近 30 天有记录' : '';
      const hint = app.in_use_hint ? ' · 可能仍在使用（未记录停止时间）' : '';
      return `<div class="privacy-app">` +
        `<span class="privacy-kind">${kind}</span>` +
        `<div class="privacy-app-main"><div class="privacy-app-name">${bridge.escapeHtml(app.name || '未命名应用')}</div>` +
        `<div class="privacy-app-meta">上次使用：${bridge.escapeHtml(formatWhen(app.last_used))}${recent}${hint}</div></div></div>`;
    }).join('');
    const moreAllowed = allowed.length > 80 ? `<p class="panel-note">仅显示最近使用的 80 个允许应用，共 ${allowed.length} 个。</p>` : '';
    const errorText = (cap.errors || []).length
      ? `<p class="panel-note">读取提示：${bridge.escapeHtml(cap.errors.join('；'))}</p>` : '';
    const truncNote = cap.truncated ? '<p class="panel-note">应用条目超过读取上限，当前只显示前面部分；请以 Windows 设置为准。</p>' : '';
    return `<details class="panel-card privacy-cap" ${open ? 'open' : ''}>` +
      `<summary class="privacy-cap-summary"><b>${bridge.escapeHtml(cap.label || cap.id)}</b>` +
      `<span class="privacy-pill allow">允许 ${c.Allow || 0}</span>` +
      `<span class="privacy-pill">近 30 天 ${cap.recent_allowed || 0}</span>` +
      (cap.sensitive ? '<span class="privacy-pill sensitive">敏感能力</span>' : '') +
      `</summary>` +
      `<div class="privacy-cap-body">` +
      `<div class="privacy-kv"><span>桌面应用默认同意</span><b>${bridge.escapeHtml(permission(cap.desktop_default))}</b></div>` +
      `<div class="privacy-kv"><span>Windows 用户总开关</span><b>${bridge.escapeHtml(permission(cap.user_root))}</b></div>` +
      `<div class="privacy-kv"><span>桌面应用总开关</span><b>${bridge.escapeHtml(permission(cap.user_nonpackaged))}</b></div>` +
      `<div class="privacy-kv"><span>机器范围策略值</span><b>${bridge.escapeHtml(permission(cap.machine_root))}${cap.machine_nonpackaged ? ` / 桌面 ${bridge.escapeHtml(permission(cap.machine_nonpackaged))}` : ''}</b></div>` +
      `<div class="privacy-counts"><span>允许 ${c.Allow || 0}</span><span>每次询问 ${c.Prompt || 0}</span><span>拒绝 ${c.Deny || 0}</span><span>未知 ${c.Unknown || 0}</span></div>` +
      (allowed.length ? `<div class="privacy-allowed-title">有效允许的应用</div><div class="privacy-app-list">${appRows}</div>${moreAllowed}` : '<p class="panel-note">没有显示为“允许”的应用条目。</p>') +
      errorText + truncNote +
      `</div></details>`;
  }

  function render(data) {
    renderSummary(data);
    renderObservations(data);
    const box = $('#privacy-caps');
    if (box) {
      const caps = Array.isArray(data.capabilities) ? data.capabilities : [];
      box.innerHTML = caps.length ? caps.map(renderCapability).join('')
        : '<div class="panel-card"><p class="panel-note">没有可显示的隐私权限条目。</p></div>';
    }
  }

  async function refresh() {
    if (state.busy) return;
    state.busy = true;
    const button = $('#privacy-refresh');
    if (button) button.disabled = true;
    status('正在只读读取 Windows ConsentStore…', 'info');
    try {
      const data = await bridge.api('privacy_audit');
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取隐私权限失败');
      if (!data.supported) {
        renderSummary({ capabilities: [], summary: {} });
        if ($('#privacy-observations')) $('#privacy-observations').innerHTML = '';
        if ($('#privacy-caps')) $('#privacy-caps').innerHTML = `<div class="panel-card"><p class="panel-note">${bridge.escapeHtml(data.note || '当前平台不支持')}</p></div>`;
        status('当前平台不支持 Windows 隐私权限只读审计。', 'info');
        return;
      }
      render(data);
      const s = data.summary || {};
      status(`只读快照已更新（${new Date((Number(data.generated_at) || 0) * 1000).toLocaleTimeString()}）：${s.capabilities || 0} 项能力，${s.allowed_apps || 0} 个有效允许应用条目。未修改任何系统设置。`, 'info');
      state.loaded = true;
    } catch (error) {
      status(`读取隐私权限失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      if (button) button.disabled = false;
    }
  }

  async function openSettings() {
    try {
      const data = await bridge.api('privacy_open_settings');
      if (!data || !data.ok) throw new Error((data && data.error) || '无法打开 Windows 隐私设置');
      status('已请求打开 Windows 隐私设置主页；请在该系统界面核对/修改具体设备权限。DreamAV 未修改注册表。', 'info');
    } catch (error) {
      status(`打开 Windows 隐私设置失败：${error.message || error}`, 'error');
    }
  }

  function wire() {
    $('#privacy-refresh')?.addEventListener('click', () => { void refresh(); });
    $('#privacy-open-settings')?.addEventListener('click', () => { void openSettings(); });
    document.querySelectorAll('[data-panel="privacy"]').forEach((button) => {
      button.addEventListener('click', () => { setTimeout(() => { void refresh(); }, 60); });
    });
    // 不在应用启动时自动读取；只有用户打开隐私面板或点击“重新读取”才查询。
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire, { once: true });
  else wire();
})();
