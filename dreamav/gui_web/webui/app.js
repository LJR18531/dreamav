/* DreamAV · WebView2 浅色主界面
 *
 * 与 Python 的桥接契约完全沿用现有后端：
 *   POST /api/<方法名>  body: {"args": [...]}  ->  方法返回值的 JSON
 * 前端只做展示层，不假设任何后端字段之外的数据。
 *
 * 设计原则：
 *  - 主界面三块：顶部引擎状态、中央扫描动作、结果表 + 右侧详情抽屉；
 *  - 隔离区 / 信任区 / 日志 / 报告 / 引擎详情放在左侧图标导航的次级面板里，默认收起；
 *  - 结果流式刷新走 setInterval 轮询 + requestAnimationFrame 批量插入 DOM，避免整页刷新与卡顿；
 *  - 没有任何外部 CDN、字体或图片依赖；图标全部来自 index.html 里的内联 SVG sprite。
 */

(() => {
  'use strict';

  /* ---------------------------------------------------------------- 工具 */
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  const ICON = (id, cls = 'icon') => `<svg class="${cls}" aria-hidden="true"><use href="#${id}"/></svg>`;

  const ESCAPE_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, (ch) => ESCAPE_MAP[ch]);
  }

  /* 引擎开关：与后端 dreamav/engines.py 的 AVAILABLE_ENGINES 对齐 */
  const ENGINE_KEYS = [
    'tree', 'cnn', 'yara', 'hashes', 'packers', 'enzyme', 'knn',
    'openset', 'modern', 'scripts', 'fpguard', 'receptor', 'vision', 'sandbox',
  ];
  const DEFAULT_ENGINE_KEYS = ENGINE_KEYS.filter((key) => key !== 'vision' && key !== 'sandbox');
  const PREFS_KEY = 'dreamav.prefs.v1';
  const FRESH_VIEW = new URLSearchParams(location.search).has('fresh');

  function readPrefs() {
    if (FRESH_VIEW) return null;
    try {
      const data = JSON.parse(localStorage.getItem(PREFS_KEY) || 'null');
      return data && typeof data === 'object' ? data : null;
    } catch {
      return null;
    }
  }

  function savePrefs() {
    if (!state.prefsReady || FRESH_VIEW) return;
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify({
        mode: state.mode,
        intensity: state.intensity,
        engines: selectedEngines(),
        depth: Number(($('#opt-depth') || {}).value || 0),
        showClean: Boolean($('#opt-show-clean') && $('#opt-show-clean').checked),
      }));
    } catch { /* localStorage 不可用时忽略 */ }
  }

  function applySavedPrefs(prefs) {
    if (!prefs) return;
    if (prefs.showClean && $('#opt-show-clean')) $('#opt-show-clean').checked = true;
    if (Array.isArray(prefs.engines) && prefs.engines.length) {
      setEngineSelection(prefs.engines.filter((key) => ENGINE_KEYS.includes(key)));
    }
    if (prefs.intensity && INTENSITY[prefs.intensity]) {
      applyIntensity(prefs.intensity);
    }
    if (Number.isFinite(Number(prefs.depth))) {
      const depth = Math.max(0, Math.min(4, Number(prefs.depth)));
      if ($('#opt-depth')) $('#opt-depth').value = String(depth);
      if ($('#depth-value')) $('#depth-value').textContent = String(depth);
    }
  }

  function selectedEngines() {
    return ENGINE_KEYS.filter((key) => {
      const box = $(`#opt-${key}`);
      return box ? box.checked : false;
    });
  }

  function setEngineSelection(keys) {
    const wanted = new Set(keys);
    ENGINE_KEYS.forEach((key) => {
      const box = $(`#opt-${key}`);
      if (box) box.checked = wanted.has(key);
    });
  }

  /* 扫描强度预设：与后端 dreamav/gui_web/api.py 的 SCAN_PROFILES 对齐。
     自定义扫描默认「极深」；快速/全盘默认「快速」，手动选深度/极深会提示很慢。 */
  const INTENSITY = {
    fast: {
      label: '快速',
      engines: ['tree', 'cnn', 'yara', 'hashes', 'knn', 'openset', 'modern', 'scripts', 'fpguard', 'receptor'],
      depth: 0,
      hint: '只跑快速引擎、不拆包；适合快速/全盘，可跳过未变化的文件',
    },
    deep: {
      label: '深度',
      engines: ['tree', 'cnn', 'yara', 'hashes', 'knn', 'openset', 'modern', 'scripts', 'fpguard', 'receptor', 'packers', 'enzyme'],
      depth: 2,
      hint: '加壳识别 + 拆包深度 2；比快速慢，覆盖安装器/自解压',
    },
    ultra: {
      label: '极深',
      engines: ['tree', 'cnn', 'yara', 'hashes', 'knn', 'openset', 'modern', 'scripts', 'fpguard', 'receptor', 'packers', 'enzyme', 'vision'],
      depth: 4,
      hint: '全部引擎 + 拆解深度 4 + 不复用缓存；最慢，但结论最独立',
    },
  };

  function intensityForMode(mode) {
    return mode === 'custom' ? 'ultra' : 'fast';
  }

  function applyIntensity(level, { announce = false } = {}) {
    const preset = INTENSITY[level];
    if (!preset) return;
    state.intensity = level;
    setEngineSelection(preset.engines);
    const slider = $('#opt-depth');
    if (slider) {
      slider.value = String(preset.depth);
      $('#depth-value').textContent = String(preset.depth);
    }
    $$('.seg-btn[data-intensity]').forEach((button) => {
      const active = button.dataset.intensity === level;
      button.classList.toggle('is-active', active);
      button.setAttribute('aria-pressed', String(active));
    });
    const slow = level !== 'fast' && (state.mode === 'quick' || state.mode === 'full');
    const hint = $('#intensity-hint');
    if (hint) {
      hint.textContent = preset.hint + (slow ? '。全盘用这个会明显变慢。' : '');
      hint.classList.toggle('is-warn', slow);
    }
    if (slow && announce) {
      toast(`${preset.label}扫描会明显变慢：全盘可能要几十分钟，建议先用快速扫描`);
    }
  }

  function markCustomEngines() {
    state.intensity = '';
    $$('.seg-btn[data-intensity]').forEach((button) => {
      button.classList.remove('is-active');
      button.setAttribute('aria-pressed', 'false');
    });
    const hint = $('#intensity-hint');
    if (hint) {
      hint.textContent = '自定义引擎组合（不再跟随强度预设）';
      hint.classList.remove('is-warn');
    }
  }

  function basename(path) {
    const text = String(path || '');
    const parts = text.split(/[\\/]+/).filter(Boolean);
    return parts.length ? parts[parts.length - 1] : text || '—';
  }

  function dirname(path) {
    const text = String(path || '');
    const index = Math.max(text.lastIndexOf('\\'), text.lastIndexOf('/'));
    return index > 1 ? text.slice(0, index) : '';
  }

  function humanSize(bytes) {
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let value = Number(bytes) || 0;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
    return `${unit === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[unit]}`;
  }

  function humanMs(value) {
    const ms = Number(value) || 0;
    return ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${Math.round(ms)} ms`;
  }

  function formatElapsed(seconds) {
    const total = Math.max(0, Number(seconds) || 0);
    return total >= 60 ? `${Math.floor(total / 60)} 分 ${Math.round(total % 60)} 秒` : `${total.toFixed(1)} 秒`;
  }

  const VERDICT_LABEL = { malicious: '恶意', suspicious: '可疑', clean: '安全', error: '无法判定' };
  const VERDICT_ORDER = ['malicious', 'suspicious', 'clean', 'error'];
  const ENGINE_LABEL = { tree: '树模型', cnn: '字节 CNN', yara: 'YARA 规则' };
  const ENGINE_STATUS_LABEL = {
    ready: '已加载', partial: '部分可用', unavailable: '未加载', disabled: '已停用', error: '加载失败',
  };

  const FALLBACK_ENGINES = [
    { key: 'genome', display: 'Genome', role: '静态特征引擎', status: 'unavailable', loaded: false, note: '未连接本地服务' },
    { key: 'neuron', display: 'Neuron', role: '静态机器学习引擎', status: 'unavailable', loaded: false, note: '未连接本地服务' },
    { key: 'motif', display: 'Motif', role: '静态语义启发引擎', status: 'unavailable', loaded: false, note: '未连接本地服务' },
    { key: 'enzyme', display: 'Enzyme', role: '静态仿真拆解引擎', status: 'unavailable', loaded: false, note: '未连接本地服务' },
    { key: 'receptor', display: 'Receptor', role: '动态行为防护引擎', status: 'unavailable', loaded: false, note: '未实现' },
    { key: 'zerosta', display: 'Zerosta', role: '云鉴定引擎', status: 'disabled', loaded: false, note: '未接入云端' },
  ];

  const PANELS = {
    guard: { title: '主动防御', topbar: '主动防御（R3）' },
    network: { title: '网络控制', topbar: '网络控制' },
    startup: { title: '启动项', topbar: '启动项管理' },
    schedule: { title: '计划与历史', topbar: '计划扫描与历史' },
    quarantine: { title: '隔离区', topbar: '隔离区' },
    vault: { title: '加密保险库', topbar: '用户加密保险库' },
    trust: { title: '信任区', topbar: '信任区' },
    urls: { title: '恶意网址库', topbar: '恶意网址库' },
    mail: { title: '邮件附件', topbar: '邮件附件防护' },
    privacy: { title: '隐私权限', topbar: '隐私设备与权限审计' },
    log: { title: '日志', topbar: '日志' },
    timeline: { title: '安全时间线', topbar: '事件时间线' },
    reports: { title: '报告', topbar: '报告' },
    engines: { title: '引擎详情', topbar: '引擎详情' },
    sandbox: { title: 'SandboxCatch', topbar: '沙箱联动' },
    about: { title: '关于', topbar: '关于' },
  };

  const state = {
    mode: 'quick',
    prefsReady: false,
    targets: [],
    customTargets: [],
    // 系统项目（启动项/服务/进程等）：id -> {label, count}；扫描时由后端重新解析
    categories: new Map(),
    cache: { quick: null, full: null },
    status: null,
    engines: [],
    connected: false,
    scanning: false,
    scanState: 'idle',
    results: [],
    resultPaths: new Set(),
    counts: { malicious: 0, suspicious: 0, clean: 0, error: 0 },
    selected: new Set(),
    selectedIndex: -1,
    pendingRows: [],
    renderedRows: 0,
    renderScheduled: false,
    pollTimer: null,
    netTimer: null,
    pollBusy: false,
    scanElapsed: 0,
    scanTotal: 0,
    scanScanned: 0,
    scanThreats: 0,
    lastScanLog: '',
    intensity: 'fast',
    startedAt: 0,
    lastReport: null,
    panel: null,
    logTimer: null,
    logLoading: false,
    maxRows: 4000,
    optionsOpen: false,
    resultFilter: '',
    verdictFilter: '',
    lastScanStatusAt: 0,
    dragging: false,
    sandbox: null,
    sandboxAiJob: '',
    sandboxAiTimer: null,
  };

  /* ---------------------------------------------------------------- 后端传输 */
  const HTTP_MODE = /^https?:$/.test(location.protocol);
  const SESSION_WRITES = new Set(['r0_file_start', 'r0_file_set_gate', 'r0_file_set_protected_root', 'r0_file_stop',
  'r0_protect_self', 'r0_protect_system_processes', 'amsi_start', 'amsi_stop',
    'wfp_block', 'wfp_unblock', 'wfp_clear', 'guard_start', 'guard_stop', 'guard_memory_configure', 'guard_clear_events', 'guard_decide', 'guard_release_temp_block',
    'guard_decoys_enable', 'guard_decoys_disable', 'guard_decoys_repair', 'guard_rule_add', 'guard_rule_update', 'guard_rule_remove',
    'guard_rule_toggle', 'guard_rule_reload', 'guard_protected_add', 'guard_protected_remove', 'backend_set',
    'wesp_start', 'wesp_stop', 'wesp_set_file_events', 'wesp_set_scan_strength',
    'access_configure', 'access_verify_password', 'access_verify_windows', 'access_revoke_tokens',
    'network_control_apply', 'network_control_disable', 'network_control_restore', 'network_control_pick_program',
    'ai_rules_save_config', 'ai_rules_propose', 'ai_rules_confirm', 'ai_rules_reject',
    'url_allowlist_add', 'url_allowlist_update', 'url_allowlist_remove',
    'user_vault_status', 'user_vault_initialize', 'user_vault_unlock', 'user_vault_lock',
    'user_vault_list', 'user_vault_pick_file', 'user_vault_add', 'user_vault_extract',
    'user_vault_remove', 'user_vault_set_quota', 'user_vault_change_passphrase',
    'user_vault_backups_status', 'user_vault_backup_pick_folder',
    'user_vault_backup_add', 'user_vault_backup_update',
    'user_vault_backup_remove', 'user_vault_backup_run',
    'user_vault_snapshot_pick_folder', 'user_vault_snapshot_export',
    'user_vault_snapshot_verify',
    'mail_capabilities', 'mail_pick_file', 'mail_scan', 'privacy_audit', 'privacy_open_settings']);
  const r0Session = readR0Session();
  const ACCESS_TOKEN_KEY = 'dreamav.access.token';
  let accessToken = readAccessToken();
  let accessGatePromise = null;
  let accessGateResolve = null;

  function readR0Session() {
    if (!HTTP_MODE) return '';
    const key = 'dreamav.r0.session';
    const match = /^#r0-session=([A-Za-z0-9_-]{43})$/.exec(location.hash);
    if (match) {
      try {
        sessionStorage.setItem(key, match[1]);
        history.replaceState(history.state, '', location.pathname + location.search);
      } catch { /* 存储不可用时，本页仍可使用启动凭据。 */ }
      return match[1];
    }
    try { return sessionStorage.getItem(key) || ''; } catch { return ''; }
  }

  function readAccessToken() {
    if (!HTTP_MODE) return '';
    try { return sessionStorage.getItem(ACCESS_TOKEN_KEY) || ''; } catch { return ''; }
  }

  function saveAccessToken(token) {
    accessToken = String(token || '');
    try {
      if (accessToken) sessionStorage.setItem(ACCESS_TOKEN_KEY, accessToken);
      else sessionStorage.removeItem(ACCESS_TOKEN_KEY);
    } catch { /* 存储不可用时只保留在当前页面内存 */ }
  }

  async function fetchApi(name, args) {
    if (!r0Session) throw new Error('请从 DreamAV 启动界面打开这个页面');
    const headers = { 'Content-Type': 'application/json', 'X-DreamAV-R0-Session': r0Session };
    if (accessToken) headers['X-DreamAV-Auth'] = accessToken;
    return fetch(`/api/${name}`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ args }),
    });
  }

  function closeAccessGate(ok) {
    const gate = $('#access-gate');
    if (gate) gate.hidden = true;
    const resolve = accessGateResolve;
    accessGateResolve = null;
    accessGatePromise = null;
    if (resolve) resolve(Boolean(ok));
  }

  function ensureAccessToken(message) {
    if (!HTTP_MODE) return Promise.resolve(false);
    if (accessGatePromise) return accessGatePromise;
    accessGatePromise = new Promise((resolve) => {
      accessGateResolve = resolve;
    });
    (async () => {
      let status = { ok: true, enabled: false, method: 'windows_secure' };
      try {
        const response = await fetchApi('access_status', []);
        status = await response.json();
      } catch { /* 状态读不到时交给验证请求报错 */ }
      if (!status || status.ok === false) {
        toast((status && status.error) || '无法读取访问保护状态');
        closeAccessGate(false);
        return;
      }
      if (!status.enabled) {
        closeAccessGate(true);
        return;
      }
      const method = status.method || 'windows_secure';
      const gate = $('#access-gate');
      const msg = $('#access-gate-message');
      const win = $('#access-gate-windows');
      const pwd = $('#access-gate-password');
      const err = $('#access-gate-error');
      const input = $('#access-gate-input');
      const submit = $('#access-gate-submit');
      const winBtn = $('#access-gate-win');
      if (!gate) { closeAccessGate(false); return; }
      if (msg) msg.textContent = message || '这一步需要验证。';
      if (err) err.textContent = '';
      if (input) input.value = '';
      win.hidden = method !== 'windows_secure';
      pwd.hidden = method !== 'app_password';
      gate.hidden = false;
      const fail = (text) => {
        if (!err) return;
        const value = text || '验证未通过';
        err.textContent = value;
        err.dataset.tone = value.startsWith('请在弹出的') ? 'info' : 'error';
      };
      const finishOk = (result) => {
        if (!result || !result.ok || !result.token) {
          fail((result && result.error) || '验证未通过');
          return;
        }
        saveAccessToken(result.token);
        closeAccessGate(true);
      };
      const runWindows = async () => {
        if (winBtn) winBtn.disabled = true;
        fail('请在弹出的 Windows 安全桌面中输入当前 Windows 账户密码…');
        try {
          const response = await fetchApi('access_verify_windows', ['验证后继续']);
          const result = await response.json().catch(() => null);
          if (!result || !result.ok) {
            fail((result && result.error) || 'Windows 安全桌面验证未通过');
            return;
          }
          finishOk(result);
        } catch (error) {
          fail(error.message || 'Windows 安全桌面验证失败');
        } finally {
          if (winBtn) winBtn.disabled = false;
        }
      };
      const runPassword = async () => {
        const password = (input && input.value) || '';
        if (!password) { fail('请输入访问密码'); return; }
        if (submit) submit.disabled = true;
        try {
          const response = await fetchApi('access_verify_password', [password]);
          const result = await response.json().catch(() => null);
          if (!result || !result.ok) {
            fail((result && result.error) || '访问密码不正确');
            return;
          }
          finishOk(result);
        } catch (error) {
          fail(error.message || '验证失败');
        } finally {
          if (submit) submit.disabled = false;
        }
      };
      if (winBtn) winBtn.onclick = runWindows;
      if (submit) submit.onclick = runPassword;
      if (input) {
        input.onkeydown = (event) => { if (event.key === 'Enter') { event.preventDefault(); runPassword(); } };
        setTimeout(() => input.focus(), 30);
      }
      if (method === 'windows_secure') setTimeout(() => runWindows(), 30);
    })();
    return accessGatePromise;
  }

  async function callApi(name, ...args) {
    const writesPolicy = SESSION_WRITES.has(name);
    if (!writesPolicy && window.pywebview && window.pywebview.api && typeof window.pywebview.api[name] === 'function') {
      return window.pywebview.api[name](...args);
    }
    if (!HTTP_MODE) throw new Error('请通过 DreamAV 本地服务打开界面');
    let response = await fetchApi(name, args);
    let data = await response.json().catch(() => null);
    if (response.status === 403 && data && data.needs_auth) {
      saveAccessToken('');
      const verified = await ensureAccessToken(data.error || '这一步需要验证访问密码。');
      if (!verified) throw new Error('已取消验证');
      response = await fetchApi(name, args);
      data = await response.json().catch(() => null);
    }
    if (!response.ok) {
      throw new Error((data && data.error) || `${name} 返回 HTTP ${response.status}`);
    }
    return data;
  }

  /* ---------------------------------------------------------------- 提示 */
  let toastTimer = null;
  const TOAST_ICONS = {
    success: 'i-check-circle',
    error: 'i-alert',
    warn: 'i-alert',
    info: 'i-info',
  };

  function inferToastTone(message) {
    const text = String(message || '');
    if (/失败|出错|错误|无法|异常|拒绝|未通过|不存在/.test(text)) return 'error';
    if (/已(完成|启动|停止|保存|启用|禁用|删除|清空|隔离|导出|复制|添加|恢复|应用|生成|打开|提交|更新|修复|拒绝)|完成|成功/.test(text)) return 'success';
    if (/请先|不能|注意|警告|跳过|未选择|没有可|还没有|尚未|未就绪|不可用/.test(text)) return 'warn';
    return 'info';
  }

  function toast(message, tone) {
    const box = $('#toast');
    if (!box) return;
    const kind = TOAST_ICONS[tone] ? tone : inferToastTone(message);
    const icon = $('#toast-icon');
    const text = $('#toast-text');
    box.dataset.tone = kind;
    if (icon) icon.innerHTML = ICON(TOAST_ICONS[kind] || 'i-info', 'icon icon-12');
    if (text) text.textContent = message;
    else box.textContent = message;
    box.classList.remove('is-visible');
    // 连续提示时强制重排，让弹入动画重新播放。
    void box.offsetWidth;
    box.classList.add('is-visible');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => box.classList.remove('is-visible'), 2800);
  }

  /* ---------------------------------------------------------------- 顶部引擎胶囊 */
  function engineStatusText(engine) {
    if (engine.loaded) return '已加载';
    return ENGINE_STATUS_LABEL[engine.status] || '未加载';
  }

  function renderEnginePills(engines, connected = true) {
    const list = Array.isArray(engines) && engines.length ? engines : (connected ? [] : FALLBACK_ENGINES);
    state.engines = list;
    const container = $('#engine-pills');
    if (!list.length) {
      container.innerHTML = '<span class="engine-pill is-skeleton"><span class="skeleton-bar"></span></span>';
      return;
    }
    const loaded = list.filter((engine) => engine.loaded).length;
    const names = list.map((engine) =>
      `${engine.display}${engine.loaded ? ' ✓' : ' ✕'}`).join('、');
    const summary = `引擎 ${loaded}/${list.length} 可用：${names}`;
    container.innerHTML = `<button type="button" class="engine-pill ${loaded === list.length ? 'is-on' : 'is-off'}" data-engine="summary" title="${escapeHtml(summary)}" aria-label="${escapeHtml(summary)}">${ICON(loaded === list.length ? 'i-check' : 'i-minus')}引擎 ${loaded}/${list.length}</button>`;
    $$('.engine-pill', container).forEach((pill) => {
      pill.addEventListener('click', () => openPanel('engines'));
    });
  }

  function renderEngineSummary() {
    const engines = state.engines.length ? state.engines : (state.connected ? [] : FALLBACK_ENGINES);
    const loaded = engines.filter((engine) => engine.loaded).length;
    const total = engines.length || 6;
    if (!state.connected) {
      $('#backend-status').classList.add('is-error');
      $('#backend-status').classList.remove('is-busy');
      $('#backend-status-text').textContent = '本地服务未连接';
      $('#foot-status').textContent = '本地服务未连接，功能不可用';
      $('#foot-dot').classList.add('is-error');
      $('#foot-dot').classList.remove('is-busy');
      return;
    }
    $('#backend-status').classList.remove('is-error');
    $('#foot-dot').classList.remove('is-error');
    if (state.scanning) {
      $('#backend-status-text').textContent = '正在扫描';
      $('#foot-status').textContent = '扫描进行中 · 数据不离开本机';
      $('#foot-dot').classList.add('is-busy');
      return;
    }
    $('#backend-status').classList.remove('is-busy');
    $('#foot-dot').classList.remove('is-busy');
    $('#backend-status-text').textContent = '本机引擎已就绪';
    $('#foot-status').textContent = `${loaded} / ${total} 引擎可用 · 扫描数据不离开本机`;
  }

  function applyStatus(status) {
    const firstStatus = !state.status;
    state.status = status;
    state.connected = true;
    $('#engine-detail-btn').disabled = false;
    $('#about-version').textContent = status.version ? `v${status.version}` : '—';
    $('#foot-meta').textContent = status.version ? `v${status.version}` : '';
    if (status.thresholds) {
      $('#threshold-malicious').textContent = `≥ ${Number(status.thresholds.malicious ?? 0).toFixed(2)}`;
      $('#threshold-suspicious').textContent = `≥ ${Number(status.thresholds.suspicious ?? 0).toFixed(2)}`;
    }
    if (status.models) {
      const parts = [];
      if (status.models.tree) parts.push('树模型');
      if (status.models.cnn) parts.push('CNN');
      $('#model-state').textContent = parts.length ? `${parts.join(' + ')} 已加载` : '未找到模型';
    }
    if (status.log_file) $('#log-path').textContent = status.log_file;
    if (status.reports_dir) $('#report-dir').textContent = status.reports_dir;
    if (status.root) $('#about-root').textContent = status.root;
    if (status.log_file) $('#about-log').textContent = status.log_file;
    if (status.reports_dir) $('#about-reports').textContent = status.reports_dir;
    renderEnginePills(status.engines || [], true);
    renderEngineSummary();
    // 复选框状态以服务端为准（config engines.enabled / 发布包默认），
    // 只在首次拿状态时同步一次，之后用户手动改动不会被覆盖。
    if (firstStatus && status.engine_selection && Array.isArray(status.engine_selection.enabled)) {
      setEngineSelection(status.engine_selection.enabled);
    }
  }

  /* ---------------------------------------------------------------- 扫描模式与目标 */
  function applyModeUI() {
    $$('.mode').forEach((button) => button.classList.toggle('is-active', button.dataset.mode === state.mode));
    $('#path-add').hidden = state.mode !== 'custom';
    const dropzone = $('#dropzone');
    if (dropzone) dropzone.hidden = state.mode !== 'custom';
    $('#dz-hint').textContent = state.mode === 'custom'
      ? '或点击这里粘贴路径 · 自定义扫描'
      : '或点击这里添加自定义路径';
    document.body.dataset.mode = state.mode;
  }

  function targetSummary() {
    const count = state.targets.length;
    if (state.mode === 'quick') {
      return {
        title: count ? `已选择 ${count} 个扫描位置` : '没有可用的快速扫描位置',
        sub: '临时目录、启动项、下载、桌面等常用位置',
      };
    }
    if (state.mode === 'full') {
      const drives = state.targets.map((drive) => drive.replace(/\\$/, '')).join(' ');
      return {
        title: count ? `已选择 ${count} 个磁盘` : '没有检测到本地磁盘',
        sub: drives ? `本地磁盘：${drives}` : '无法枚举磁盘',
      };
    }
    return {
      title: count || state.categories.size
        ? `已选择 ${count + state.categories.size} 个位置`
        : '尚未添加扫描位置',
      sub: state.categories.size
        ? `${count} 个路径 + ${state.categories.size} 个系统项目`
        : (count ? '拖入或粘贴文件 / 文件夹路径' : '在下方粘贴路径，或拖入文件'),
    };
  }

  function renderTargets() {
    const summary = targetSummary();
    $('#target-title').textContent = summary.title;
    $('#target-sub').textContent = summary.sub;

    const chips = $('#target-chips');
    const showCategories = state.mode === 'custom' && state.categories.size > 0;
    if (!state.targets.length && !showCategories) {
      chips.innerHTML = '<span class="chips-empty">还没有扫描目标</span>';
    } else {
      const categoryChips = showCategories
        ? Array.from(state.categories.entries()).map(([id, info]) => {
          const label = info.label || id;
          const count = Number(info.count) || 0;
          const remove = `<button class="chip-remove" type="button" data-remove-cat="${escapeHtml(id)}" title="移除" aria-label="移除系统项目 ${escapeHtml(label)}">×</button>`;
          return `<span class="chip chip-category" title="系统项目：${escapeHtml(label)}">${ICON('i-shield')}<span class="chip-path">${escapeHtml(label)}${count ? `（${count} 个位置）` : ''}</span>${remove}</span>`;
        }).join('')
        : '';
      const pathChips = state.targets.map((path, index) => {
        const icon = /\.[a-z0-9]{1,8}$/i.test(basename(path)) ? 'i-file' : 'i-folder';
        const remove = state.mode === 'custom'
          ? `<button class="chip-remove" type="button" data-remove="${index}" title="移除" aria-label="移除 ${escapeHtml(path)}">×</button>`
          : '';
        return `<span class="chip" title="${escapeHtml(path)}">${ICON(icon)}<span class="chip-path">${escapeHtml(path)}</span>${remove}</span>`;
      }).join('');
      chips.innerHTML = categoryChips + pathChips;
    }
    $$('#target-chips .chip-remove').forEach((button) => {
      button.addEventListener('click', (event) => {
        event.stopPropagation();
        if (state.scanning) { toast('扫描进行中，无法修改扫描目标'); return; }
        if (button.dataset.removeCat) {
          state.categories.delete(button.dataset.removeCat);
          renderTargets();
          return;
        }
        const index = Number(button.dataset.remove);
        state.customTargets.splice(index, 1);
        state.targets = [...state.customTargets];
        renderTargets();
        updateStartButton();
      });
    });
    updateStartButton();
  }

  function updateStartButton() {
    const start = $('#start-scan');
    const hasTargets = state.targets.length > 0
      || (state.mode === 'custom' && state.categories.size > 0);
    start.disabled = state.scanning || !hasTargets;
    start.hidden = state.scanning;
    $('#stop-scan').hidden = !state.scanning;
  }

  async function setMode(mode) {
    if (state.scanning) { toast('扫描进行中，请先停止或等待完成'); return; }
    state.mode = mode;
    applyModeUI();
    applyIntensity(intensityForMode(mode));
    try {
      if (mode === 'quick') {
        if (!state.cache.quick) state.cache.quick = await callApi('quick_targets');
        state.targets = [...(state.cache.quick || [])];
      } else if (mode === 'full') {
        if (!state.cache.full) state.cache.full = await callApi('list_drives');
        state.targets = [...(state.cache.full || [])];
      } else {
        state.targets = [...state.customTargets];
        const input = $('#path-input');
        if (input) setTimeout(() => input.focus(), 30);
      }
    } catch (error) {
      toast(`读取扫描目标失败：${error.message}`);
      state.targets = [];
    }
    renderTargets();
    savePrefs();
  }

  function normalizeTarget(raw) {
    let text = String(raw || '').trim();
    if (!text) return '';
    text = text.replace(/^["']|["']$/g, '').trim();
    if (/^file:\/\//i.test(text)) {
      let decoded = text.replace(/^file:\/\/\/?/i, '');
      try { decoded = decodeURIComponent(decoded); } catch { /* 保持原样 */ }
      decoded = decoded.replace(/\//g, '\\');
      if (/^[a-zA-Z]:/.test(decoded)) text = decoded;
    }
    if (!/^([a-zA-Z]:[\\/]|\\\\)/.test(text)) return '';
    return text.replace(/\//g, '\\');
  }

  function splitPaths(raw) {
    return String(raw || '')
      .split(/[\r\n]+/)
      .map((line) => normalizeTarget(line))
      .filter(Boolean);
  }

  function addCustomTargets(paths) {
    let added = 0;
    for (const item of paths) {
      const path = normalizeTarget(item);
      if (!path) continue;
      if (!state.customTargets.includes(path)) {
        state.customTargets.push(path);
        added += 1;
      }
    }
    if (state.mode !== 'custom' && added) {
      state.mode = 'custom';
      applyModeUI();
    }
    state.targets = [...state.customTargets];
    renderTargets();
    return added;
  }

  function commitPathInput() {
    if (state.scanning) { toast('扫描进行中，无法修改扫描目标'); return; }
    const input = $('#path-input');
    const raw = input.value.trim();
    if (!raw) return;
    const paths = splitPaths(raw);
    if (!paths.length) {
      toast('请输入绝对路径，例如 C:\\Windows\\System32\\notepad.exe');
      input.focus();
      return;
    }
    const added = addCustomTargets(paths);
    input.value = '';
    input.focus();
    if (added) toast(`已添加 ${added} 个扫描位置`);
  }

  /* ---------------------------------------------------------------- 拖入文件 */
  function parseDroppedText(text) {
    const out = [];
    for (const line of String(text || '').split(/[\r\n]+/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const path = normalizeTarget(trimmed);
      if (path) out.push(path);
    }
    return out;
  }

  function countEntries(entries, limit = 3000) {
    return new Promise((resolve) => {
      let files = 0;
      let folders = 0;
      let stop = false;
      const walk = (entry) => new Promise((done) => {
        if (stop || !entry) { done(); return; }
        if (entry.isFile) {
          files += 1;
          if (files >= limit) stop = true;
          done();
          return;
        }
        if (entry.isDirectory) {
          folders += 1;
          const reader = entry.createReader();
          const readBatch = () => {
            reader.readEntries((batch) => {
              if (!batch.length || stop) { done(); return; }
              Promise.all(batch.map(walk)).then(readBatch);
            }, () => done());
          };
          readBatch();
          return;
        }
        done();
      });
      Promise.all(entries.map(walk)).then(() => resolve({ files, folders }));
    });
  }

  function showDropNote(html) {
    const note = $('#drop-note');
    note.innerHTML = html;
    note.hidden = false;
  }

  /* WebView2 官方通道：网页读不到 File.path，但宿主的 AdditionalObjects 能拿到。
     网页把 File 对象交给宿主 → 宿主回传 CoreWebView2File.Path → 这里拿到绝对路径。
     纯浏览器打开时 window.chrome.webview 不存在，直接返回空并走粘贴路径的兜底。 */
  function webviewBridge() {
    const bridge = window.chrome && window.chrome.webview;
    return bridge && typeof bridge.postMessageWithAdditionalObjects === 'function' ? bridge : null;
  }

  function hostDropPaths(files, timeoutMs = 2000) {
    const bridge = webviewBridge();
    if (!bridge || !files || !files.length) return Promise.resolve([]);
    const requestId = `drop-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    return new Promise((resolve) => {
      let settled = false;
      const finish = (paths) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { bridge.removeEventListener('message', onMessage); } catch { /* 忽略 */ }
        resolve(paths);
      };
      const timer = setTimeout(() => finish([]), timeoutMs);
      const onMessage = (event) => {
        const data = event && event.data;
        if (!data || data.type !== 'dreamav.drop.response' || data.requestId !== requestId) return;
        finish(Array.isArray(data.paths)
          ? data.paths.filter((path) => typeof path === 'string' && path)
          : []);
      };
      try {
        bridge.addEventListener('message', onMessage);
      } catch { finish([]); return; }
      try {
        bridge.postMessageWithAdditionalObjects(
          JSON.stringify({ type: 'dreamav.drop.request', requestId }),
          files,
        );
      } catch { finish([]); }
    });
  }

  async function handleDrop(event) {
    event.preventDefault();
    const zone = $('#dropzone');
    zone.classList.remove('is-over');
    state.dragging = false;
    if (state.scanning) { toast('扫描进行中，完成后再添加文件'); return; }

    const transfer = event.dataTransfer;
    if (!transfer) return;
    const texts = [];
    for (const type of ['text/uri-list', 'text/plain']) {
      try {
        const value = transfer.getData(type);
        if (value) texts.push(value);
      } catch { /* 某些拖拽源不提供 */ }
    }
    const droppedFiles = Array.from(transfer.files || []);
    // items/entry 必须在 await 之前取：拖拽事件结束后 DataTransfer 会被浏览器作废。
    const items = Array.from(transfer.items || []).filter((item) => item.kind === 'file');
    const entries = items.map((item) => {
      try { return item.webkitGetAsEntry ? item.webkitGetAsEntry() : null; } catch { return null; }
    }).filter(Boolean);
    const hasDirectory = entries.some((entry) => entry && entry.isDirectory);

    let paths = parseDroppedText(texts.join('\n'));
    // WebView2 官方通道：宿主把拖入 File 的真实绝对路径发回来。
    paths = paths.concat(await hostDropPaths(droppedFiles));
    // 少数宿主（Electron 等）会直接给 File.path，有就当作补充。
    for (const file of droppedFiles) {
      if (file && typeof file.path === 'string' && file.path) paths.push(file.path);
    }
    paths = Array.from(new Set(paths));

    if (paths.length) {
      const added = addCustomTargets(paths);
      showDropNote(`已识别 <b>${paths.length}</b> 个绝对路径，其中 <b>${added}</b> 个加入本次扫描目标。`
        + (hasDirectory ? ' 文件夹请用「选择文件夹」按钮添加（拖拽只带目录句柄，没有绝对路径）。' : ''));
      toast(added ? `已添加 ${added} 个扫描位置` : '这些路径已在扫描列表中');
      return;
    }

    if (!entries.length) {
      showDropNote('没有识别到文件。当前环境拿不到绝对路径：浏览器直接打开时网页读不到，'
        + '请在 DreamAV 桌面窗口里拖入，或把路径粘贴到下方输入框。');
      return;
    }

    const stats = await countEntries(entries);
    showDropNote(
      `已拖入 <b>${entries.length}</b> 项，共 <b>${stats.files}${stats.files >= 3000 ? '+' : ''}</b> 个文件，`
      + `其中 <b>${stats.folders}</b> 个文件夹。没有取到绝对路径：桌面宿主未连接（浏览器直接打开）`
      + '或拖入的是文件夹。请用「选择文件夹」按钮，或把路径粘贴到下方输入框。',
    );
    const input = $('#path-input');
    if (!input.hidden) input.focus();
  }

  /* ---------------------------------------------------------------- 目录树多选 */
  const dirPicker = {
    open: false,
    selected: new Set(),
    expanded: new Set(),
    cache: new Map(),
    roots: [],
    presets: [],
    categories: [],
    categorySelection: new Set(),
    categoryInfo: new Map(),
    categoryBusy: new Set(),
    loading: new Set(),
  };

  function trimDirPath(path) {
    const text = String(path || '');
    if (/^[a-zA-Z]:[\\/]$/.test(text)) {
      // 盘符根必须保留 "C:\"，否则 normalizeTarget 会把它当成非法路径丢弃。
      return text.slice(0, 2) + '\\';
    }
    return text.replace(/[\\/]+$/, '');
  }

  function dirKey(path) {
    const text = trimDirPath(path).toLowerCase();
    return text.endsWith('\\') ? text.slice(0, -1) : text;
  }

  function hasSelectedDescendant(path) {
    const prefix = dirKey(path) + '\\';
    for (const selected of dirPicker.selected) {
      if (dirKey(selected).startsWith(prefix)) return true;
    }
    return false;
  }

  function hasSelectedAncestor(path) {
    const key = dirKey(path);
    for (const selected of dirPicker.selected) {
      const parent = dirKey(selected);
      if (key === parent || key.startsWith(parent + '\\')) return true;
    }
    return false;
  }

  function dedupeSelection() {
    const paths = Array.from(dirPicker.selected)
      .map((path) => trimDirPath(path))
      .filter(Boolean);
    paths.sort((a, b) => a.length - b.length);
    const out = [];
    const keys = [];
    for (const path of paths) {
      const key = dirKey(path);
      if (keys.some((parent) => key === parent || key.startsWith(parent + '\\'))) continue;
      out.push(path);
      keys.push(key);
    }
    return out;
  }

  function updateDirCount() {
    const el = $('#dp-count');
    if (el) {
      const manual = dedupeSelection().length;
      const cats = dirPicker.categorySelection.size;
      el.textContent = cats
        ? `已选 ${manual} 个位置 + ${cats} 个系统项目`
        : `已选 ${manual} 个位置`;
    }
  }

  const CATEGORY_ICONS = {
    boot: 'i-shield',
    processes: 'i-scan',
    autostart: 'i-play',
    services: 'i-sliders',
    components: 'i-engines',
    critical: 'i-lock',
  };

  function renderCategories() {
    const box = $('#dp-cats');
    if (!box) return;
    box.innerHTML = '';
    for (const cat of dirPicker.categories) {
      const selected = dirPicker.categorySelection.has(cat.id);
      const busy = dirPicker.categoryBusy.has(cat.id);
      const info = dirPicker.categoryInfo.get(cat.id);
      let metaText = cat.desc;
      if (busy) metaText = '正在解析…';
      else if (selected) metaText = info && info.count ? `${info.count} 个位置` : '已选择';
      else if (!cat.available) metaText = cat.reason || '暂不可用';
      const label = document.createElement('label');
      label.className = 'dp-cat' + (cat.available ? '' : ' is-disabled');
      label.innerHTML = `<input type="checkbox" data-cat="${escapeHtml(cat.id)}"${selected ? ' checked' : ''}${cat.available ? '' : ' disabled'} />
        <span class="dp-cat-icon">${ICON(CATEGORY_ICONS[cat.id] || 'i-folder')}</span>
        <span class="dp-cat-label">${escapeHtml(cat.label)}</span>
        <em class="dp-cat-meta" title="${escapeHtml(metaText)}">${escapeHtml(metaText)}</em>`;
      box.appendChild(label);
    }
  }

  async function toggleCategory(cat, checked) {
    if (!cat.available) return;
    if (!checked) {
      dirPicker.categorySelection.delete(cat.id);
      dirPicker.categoryInfo.delete(cat.id);
      renderCategories();
      updateDirCount();
      return;
    }
    dirPicker.categorySelection.add(cat.id);
    dirPicker.categoryBusy.add(cat.id);
    renderCategories();
    updateDirCount();
    try {
      const result = await callApi('resolve_scan_category', cat.id);
      if (!result || !result.ok) throw new Error((result && result.error) || '解析失败');
      if (!result.available) {
        dirPicker.categorySelection.delete(cat.id);
        toast(result.note || '该项暂不可用');
        return;
      }
      dirPicker.categoryInfo.set(cat.id, {
        label: result.label || cat.label,
        count: Number(result.count) || 0,
      });
      toast(result.note || `已解析 ${result.count || 0} 个位置`);
    } catch (error) {
      dirPicker.categorySelection.delete(cat.id);
      toast(`读取${cat.label}失败：${error.message}`);
    } finally {
      dirPicker.categoryBusy.delete(cat.id);
      renderCategories();
      updateDirCount();
    }
  }

  function renderDirNode(node, depth) {
    const wrap = document.createElement('div');
    wrap.className = 'dp-node';
    const expanded = dirPicker.expanded.has(node.path);
    const checked = dirPicker.selected.has(node.path);
    const partial = !checked && hasSelectedDescendant(node.path);
    const row = document.createElement('div');
    row.className = 'dp-row' + (node.hidden || node.system ? ' is-dim' : '');
    row.style.setProperty('--depth', String(depth));
    row.dataset.path = node.path;
    const badges = [];
    if (node.hidden) badges.push('<span class="dp-badge">隐藏</span>');
    if (node.system) badges.push('<span class="dp-badge">系统</span>');
    row.innerHTML = `
      <button class="dp-arrow${expanded ? ' is-open' : ''}" type="button" data-dp-toggle aria-expanded="${expanded}" aria-label="展开 ${escapeHtml(node.name)}">${ICON('i-chevron-right')}</button>
      <label class="dp-check"><input type="checkbox" data-dp-check${checked ? ' checked' : ''} aria-label="选择 ${escapeHtml(node.name)}" /><span></span></label>
      ${ICON('i-folder')}
      <button class="dp-name" type="button" data-dp-check title="${escapeHtml(node.path)}">${escapeHtml(node.name)}</button>
      ${badges.join('')}`;
    const box = row.querySelector('input[data-dp-check]');
    if (box) box.indeterminate = partial;
    wrap.appendChild(row);
    if (expanded) {
      const children = dirPicker.cache.get(node.path);
      const container = document.createElement('div');
      container.className = 'dp-children';
      if (!children) {
        container.innerHTML = '<div class="dp-note">正在读取…</div>';
      } else if (!children.length) {
        container.innerHTML = '<div class="dp-note">没有子目录</div>';
      } else {
        for (const child of children) container.appendChild(renderDirNode(child, depth + 1));
      }
      wrap.appendChild(container);
    }
    return wrap;
  }

  function renderDirTree() {
    const tree = $('#dp-tree');
    if (!tree) return;
    tree.innerHTML = '';
    if (!dirPicker.roots.length) {
      tree.innerHTML = '<div class="dp-note">没有可显示的磁盘。</div>';
      updateDirCount();
      return;
    }
    for (const root of dirPicker.roots) tree.appendChild(renderDirNode(root, 0));
    updateDirCount();
  }

  function renderPresets() {
    const box = $('#dp-presets');
    if (!box) return;
    box.innerHTML = '';
    for (const group of dirPicker.presets) {
      const paths = group.paths || [];
      const checkedCount = paths.filter((path) => dirPicker.selected.has(path)).length;
      const all = paths.length > 0 && checkedCount === paths.length;
      const label = document.createElement('label');
      label.className = 'dp-preset';
      label.innerHTML = `<input type="checkbox"${all ? ' checked' : ''} />
        <span>${escapeHtml(group.label)}</span><em>${paths.length} 个位置</em>`;
      const input = label.querySelector('input');
      input.indeterminate = checkedCount > 0 && !all;
      input.addEventListener('change', () => {
        for (const path of paths) {
          if (input.checked) dirPicker.selected.add(path);
          else dirPicker.selected.delete(path);
        }
        renderDirTree();
        renderPresets();
      });
      box.appendChild(label);
    }
  }

  async function loadDirChildren(path) {
    if (dirPicker.cache.has(path) || dirPicker.loading.has(path)) return;
    dirPicker.loading.add(path);
    try {
      const result = await callApi('list_dirs', path);
      dirPicker.cache.set(path, (result && result.entries) || []);
      if (result && result.error) toast(`读取目录失败：${result.error}`);
      if (result && result.truncated) toast('该目录项目过多，只显示前 600 个');
    } catch (error) {
      dirPicker.cache.set(path, []);
      toast(`读取目录失败：${error.message}`);
    } finally {
      dirPicker.loading.delete(path);
    }
  }

  async function toggleDirNode(path) {
    if (dirPicker.expanded.has(path)) {
      dirPicker.expanded.delete(path);
      renderDirTree();
      return;
    }
    dirPicker.expanded.add(path);
    renderDirTree();
    if (!dirPicker.cache.has(path)) {
      await loadDirChildren(path);
      renderDirTree();
    }
  }

  function toggleDirSelection(path, checked) {
    if (checked) {
      if (hasSelectedAncestor(path)) {
        toast('该目录已被上层选中，直接扫上层即可');
        renderDirTree();
        return;
      }
      dirPicker.selected.add(path);
    } else {
      dirPicker.selected.delete(path);
      const prefix = dirKey(path) + '\\';
      for (const selected of Array.from(dirPicker.selected)) {
        if (dirKey(selected).startsWith(prefix)) dirPicker.selected.delete(selected);
      }
    }
    renderDirTree();
    renderPresets();
  }

  async function openDirPicker() {
    if (state.scanning) { toast('扫描进行中，完成后再添加目录'); return; }
    const box = $('#dirpicker');
    if (!box) return;
    dirPicker.open = true;
    dirPicker.selected = new Set(state.customTargets);
    dirPicker.expanded = new Set();
    dirPicker.cache = new Map();
    dirPicker.loading = new Set();
    dirPicker.categorySelection = new Set(state.categories.keys());
    dirPicker.categoryInfo = new Map(state.categories);
    dirPicker.categoryBusy = new Set();
    box.hidden = false;
    $('#dp-tree').innerHTML = '<div class="dp-note">正在读取磁盘…</div>';
    $('#dp-presets').innerHTML = '';
    $('#dp-cats').innerHTML = '';
    updateDirCount();
    try {
      const [roots, presets, categories] = await Promise.all([
        callApi('list_dirs', ''),
        callApi('scan_presets'),
        callApi('scan_categories'),
      ]);
      dirPicker.roots = (roots && roots.entries) || [];
      dirPicker.presets = Array.isArray(presets) ? presets : [];
      dirPicker.categories = Array.isArray(categories) ? categories : [];
    } catch (error) {
      dirPicker.roots = [];
      dirPicker.presets = [];
      dirPicker.categories = [];
      toast(`读取系统项目失败：${error.message}`);
    }
    renderCategories();
    renderPresets();
    renderDirTree();
    setTimeout(() => { const ok = $('#dp-ok'); if (ok) ok.focus(); }, 40);
  }

  function closeDirPicker() {
    dirPicker.open = false;
    const box = $('#dirpicker');
    if (box) box.hidden = true;
  }

  function applyDirPicker() {
    const picks = dedupeSelection();
    const categories = new Map();
    for (const id of dirPicker.categorySelection) {
      const meta = dirPicker.categories.find((item) => item.id === id) || {};
      const info = dirPicker.categoryInfo.get(id) || {};
      categories.set(id, {
        label: info.label || meta.label || id,
        count: Number(info.count) || 0,
      });
    }
    if (!picks.length && !categories.size) { toast('还没有勾选目录或系统项目'); return; }
    const added = picks.length ? addCustomTargets(picks) : 0;
    const categoryChanged = categories.size !== state.categories.size
      || Array.from(categories.keys()).some((id) => !state.categories.has(id));
    if (categories.size && state.mode !== 'custom') {
      state.mode = 'custom';
      applyModeUI();
    }
    state.categories = categories;
    state.targets = [...state.customTargets];
    renderTargets();
    closeDirPicker();
    if (!added && !categoryChanged) {
      toast('这些目标已在扫描列表中');
      return;
    }
    toast(`已更新扫描目标：${state.targets.length} 个位置 + ${state.categories.size} 个系统项目`);
  }

  async function nativeDirDialog() {
    try {
      const picked = await callApi('pick_folders');
      let added = 0;
      for (const path of picked || []) {
        if (!dirPicker.selected.has(path)) {
          dirPicker.selected.add(path);
          added += 1;
        }
      }
      renderPresets();
      renderDirTree();
      toast(added ? `已勾选 ${added} 个位置` : '没有新增目录');
    } catch (error) {
      toast(`系统对话框失败：${error.message}`);
    }
  }

  /* ---------------------------------------------------------------- 扫描生命周期 */
  function resetResults() {
    state.results = [];
    state.resultPaths = new Set();
    state.counts = { malicious: 0, suspicious: 0, clean: 0, error: 0 };
    state.selected = new Set();
    state.selectedIndex = -1;
    state.pendingRows = [];
    state.renderedRows = 0;
    state.scanElapsed = 0;
    state.scanTotal = 0;
    state.scanScanned = 0;
    state.scanThreats = 0;
    state.lastScanLog = '';
    state.resultFilter = '';
    state.verdictFilter = '';
    $$('.mini-count[data-verdict-filter]').forEach((button) => {
      const active = String(button.dataset.verdictFilter || '') === '';
      button.classList.toggle('is-active', active);
      button.setAttribute('aria-pressed', String(active));
    });
    $('#result-table tbody').innerHTML = '';
    const filter = $('#result-filter');
    if (filter) { filter.hidden = true; filter.classList.remove('is-empty'); filter.title = ''; }
    const filterInput = $('#result-filter-input');
    if (filterInput) filterInput.value = '';
    $('#count-malicious').textContent = '0';
    $('#count-suspicious').textContent = '0';
    $('#count-clean').textContent = '0';
    $('#verdict-counts').hidden = true;
    $('#section-actions').hidden = true;
    $('#empty-state').hidden = false;
    $('#empty-state').classList.remove('is-busy');
    $('#empty-state h3').textContent = '正在扫描';
    $('#empty-state p').textContent = '边发现边扫描：只列出恶意/可疑文件，完整明细写入扫描日志。';
    $('#empty-state').classList.add('is-busy');
    $('#table-wrap').hidden = true;
    $('#table-foot').hidden = true;
    $('#table-foot-text').textContent = '';
    $('#cap-note').hidden = true;
    $('#select-all-results').checked = false;
    $('#select-all-results').indeterminate = false;
    $('#result-meta').textContent = '正在扫描';
    const bar = $('#progress-bar');
    if (bar) { bar.classList.remove('is-done', 'is-indeterminate'); bar.style.width = '0%'; }
    document.body.dataset.results = '0';
  }

  function setScanning(scanning) {
    state.scanning = scanning;
    document.body.dataset.scanState = scanning ? 'scanning' : state.scanState;
    updateStartButton();
    const chip = $('#backend-status');
    chip.classList.toggle('is-busy', scanning);
    if (scanning) {
      $('#backend-status-text').textContent = '正在扫描';
      $('#foot-status').textContent = '扫描进行中 · 数据不离开本机';
      $('#foot-dot').classList.add('is-busy');
    } else {
      $('#backend-status-text').textContent = state.connected ? '本机引擎已就绪' : '本地服务未连接';
      $('#foot-dot').classList.remove('is-busy');
      renderEngineSummary();
    }
  }

  function showProgressBlock() {
    $('#progress-block').hidden = false;
    $('#progress-bar').style.width = '0%';
    $('#progress-bar').classList.remove('is-done');
    $('#progress-phase').textContent = '正在加载引擎…';
    $('#progress-stats').textContent = '';
  }

  function sendScanStatus(scanState, info = {}) {
    const bridge = window.chrome && window.chrome.webview;
    if (!bridge || typeof bridge.postMessage !== 'function') return;
    const now = performance.now();
    if (scanState === 'running') {
      if (state.lastScanStatusAt && now - state.lastScanStatusAt < 400) return;
      state.lastScanStatusAt = now;
    } else {
      state.lastScanStatusAt = 0;
    }
    try {
      bridge.postMessage(JSON.stringify({
        type: 'dreamav.scan',
        state: scanState,
        percent: Number.isFinite(Number(info.percent)) ? Number(info.percent) : -1,
        scanned: Number(info.scanned) || 0,
        threats: Number(info.threats) || 0,
      }));
    } catch { /* 宿主不可用时忽略 */ }
  }

  function updateProgress(progress, elapsed) {
    const total = Number(progress.total) || 0;
    const done = Number(progress.done) || 0;
    const threats = Number(progress.threats) || 0;
    state.scanElapsed = Number(elapsed) || state.scanElapsed;
    state.scanTotal = total;
    state.scanScanned = done;
    state.scanThreats = threats;
    if (state.scanning) {
      sendScanStatus('running', { percent: total ? done / total : -1, scanned: done, threats });
    }
    const phase = progress.phase || (state.scanning ? '正在扫描…' : '就绪');
    $('#progress-phase').textContent = phase;
    const counts = `已扫描 ${done} 个文件 · ${threats} 个威胁`;
    $('#progress-stats').textContent = total
      ? `${done} / ${total} 个文件 · ${threats} 个威胁 · ${formatElapsed(state.scanElapsed)}`
      : `${counts} · ${formatElapsed(state.scanElapsed)}`;
    const bar = $('#progress-bar');
    if (total) {
      bar.classList.remove('is-indeterminate');
      bar.style.width = `${Math.min(100, (done / total) * 100)}%`;
    } else if (state.scanning) {
      // 流式扫描没有预先枚举，总数未知：走不确定进度条，只显示已扫描数。
      bar.classList.add('is-indeterminate');
      bar.style.width = '100%';
    }
    $('#result-meta').textContent = state.scanning
      ? `${counts} · 扫描中`
      : `${counts} · 用时 ${formatElapsed(state.scanElapsed)}`;
    if (total) {
      $('#target-sub').textContent = `${state.targets.length} 个位置 · 共 ${total} 个文件`;
    } else if (state.scanning) {
      $('#target-sub').textContent = `${state.targets.length} 个位置 · 边发现边扫描`;
    }
  }

  async function startScan() {
    if (state.scanning) return;
    if (!state.targets.length) { toast('请先选择扫描目标'); return; }
    const engines = selectedEngines();
    if (!engines.length) { toast('至少选择一个引擎'); return; }
    const payload = {
      mode: state.mode,
      targets: [...state.targets],
      categories: state.mode === 'custom' ? Array.from(state.categories.keys()) : [],
      options: {
        engines,
        depth: Number($('#opt-depth').value),
        profile: state.intensity || (state.mode === 'custom' ? 'ultra' : 'fast'),
        show_all: Boolean(
          ($('#opt-show-clean') && $('#opt-show-clean').checked) ||
          ($('#opt-show-all') && $('#opt-show-all').checked)
        ),
      },
    };
    const button = $('#start-scan');
    button.disabled = true;
    button.textContent = '正在启动…';
    let response = null;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        response = await callApi('start_scan', payload);
      } catch (error) {
        response = { ok: false, error: error.message };
      }
      // done 事件与旧线程收尾之间有几毫秒窗口；自动等一次，避免用户点“下次扫描”被吞。
      if (response && response.ok) break;
      if (!response || !/收尾/.test(response.error || '') || attempt === 1) break;
      await new Promise((resolve) => setTimeout(resolve, 350));
    }
    button.textContent = '';
    button.innerHTML = `${ICON('i-play')}开始扫描`;
    if (!response || !response.ok) {
      button.disabled = false;
      toast((response && response.error) || '启动扫描失败');
      return;
    }

    resetResults();
    state.startedAt = performance.now();
    setScanning(true);
    state.scanState = 'scanning';
    document.body.dataset.scanState = 'scanning';
    showProgressBlock();
    sendScanStatus('running', { percent: 0, scanned: 0, threats: 0 });
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(pollEvents, 320);
    pollEvents();
  }

  async function stopScan() {
    if (!state.scanning) return;
    try {
      await callApi('stop_scan');
      $('#progress-phase').textContent = '正在停止…';
      sendScanStatus('paused', { percent: -1, scanned: state.scanScanned, threats: state.scanThreats });
      toast('正在停止扫描…');
    } catch (error) {
      toast(`停止失败：${error.message}`);
    }
  }

  async function pollEvents() {
    if (state.pollBusy) return;
    state.pollBusy = true;
    try {
      const data = await callApi('poll_events');
      const progress = data.progress || {};
      updateProgress(progress, data.elapsed);

      let doneEvent = null;
      let errorEvent = null;
      for (const event of data.events || []) {
        if (event.type === 'result') queueResult(event.payload);
        else if (event.type === 'engine') {
          if (event.payload && Array.isArray(event.payload.engines)) {
            renderEnginePills(event.payload.engines, true);
            renderEngineSummary();
          }
        } else if (event.type === 'phase') {
          $('#progress-phase').textContent = event.phase || '';
        } else if (event.type === 'done') {
          doneEvent = event;
        } else if (event.type === 'schedule') {
        const info = event.payload || {};
        toast(info.ok ? `定时任务「${info.name || '扫描'}」已启动` : `定时任务启动失败：${info.error || '未知原因'}`);
        if (state.panel === 'schedule') loadSchedule();
      } else if (event.type === 'url_feeds') {
        const info = event.payload || {};
        if (state.panel === 'urls') loadUrlLibrary();
        if (info.ok) toast(`公开网址源已更新：${info.count || 0} 条`);
      } else if (event.type === 'removable') {
        const info = event.payload || {};
        if (info.action === 'arrived') {
          toast(`检测到可移动盘 ${info.drive || ''}${info.label ? `（${info.label}）` : ''}，可在「计划与历史」中加入扫描`);
        } else if (info.action === 'removed') {
          toast(`可移动盘 ${info.drive || ''} 已移除`);
        }
        if (state.panel === 'schedule') loadSchedule();
      } else if (event.type === 'removable_auto') {
        const info = event.payload || {};
        if (info.queued) toast(`可移动盘 ${info.drive} 已排队，当前扫描结束后自动扫描`);
        else toast(info.ok ? `已自动扫描 ${info.drive}` : `自动扫描 ${info.drive} 未启动：${info.error || '未知原因'}`);
      } else if (event.type === 'cloudmirror') {
        const info = event.payload || {};
        if (info.action !== 'health' && info.message) toast(info.message);
        if (state.panel === 'sandbox') loadCloudmirrorCenter();
      } else if (event.type === 'error') {
          errorEvent = event;
        }
      }

      if (errorEvent) {
        finishScan(null, errorEvent.message);
        return;
      }
      if (doneEvent) {
        finishScan(doneEvent, null);
        return;
      }
      if (!progress.running && state.scanning) {
        finishScan(null, null);
      }
    } catch (error) {
      // 轮询失败不立即终止扫描，只提示一次；后端继续跑，下一次轮询会补上事件。
      if (!state._pollErrorShown) {
        state._pollErrorShown = true;
        toast(`读取扫描进度失败：${error.message}`);
        setTimeout(() => { state._pollErrorShown = false; }, 4000);
      }
    } finally {
      state.pollBusy = false;
    }
  }

  function finishScan(doneEvent, errorMessage) {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    // 把剩余待渲染结果同步刷完，保证「完成」时表格是完整的
    while (state.pendingRows.length) flushRows(300);
    updateSummary();

    state.scanState = errorMessage ? 'error' : 'done';
    document.body.dataset.scanState = state.scanState;
    setScanning(false);
    updateSelectionUI();

    const stats = (doneEvent && doneEvent.stats) || {};
    const scanned = Number((doneEvent && doneEvent.scanned) ?? stats.scanned ?? state.scanScanned) || 0;
    const threats = Number((doneEvent && doneEvent.threats)
      ?? (Number(stats.malicious || 0) + Number(stats.suspicious || 0))
      ?? state.scanThreats) || 0;
    state.scanScanned = scanned;
    state.scanThreats = threats;
    sendScanStatus(errorMessage ? 'error' : 'done', {
      percent: 100, scanned, threats,
    });
    state.counts = {
      malicious: Number(stats.malicious ?? state.counts.malicious) || 0,
      suspicious: Number(stats.suspicious ?? state.counts.suspicious) || 0,
      clean: Number(stats.clean ?? state.counts.clean) || 0,
      error: Number(stats.errors ?? state.counts.error) || 0,
    };
    if (doneEvent && doneEvent.log) {
      state.lastScanLog = doneEvent.log;
      console.info('[DreamAV] 扫描明细日志:', doneEvent.log);
    }
    const listed = state.results.length;
    document.body.dataset.results = String(listed);
    const bar = $('#progress-bar');
    bar.classList.remove('is-indeterminate');
    updateSummary();

    if (errorMessage) {
      $('#progress-phase').textContent = '扫描出错';
      $('#progress-stats').textContent = errorMessage;
      toast(`扫描出错：${errorMessage}`);
      $('#empty-state').classList.remove('is-busy');
      if (!listed) {
        $('#empty-state h3').textContent = '扫描没有完成';
        $('#empty-state p').textContent = errorMessage;
      }
      return;
    }

    bar.style.width = '100%';
    bar.classList.add('is-done');
    $('#progress-phase').textContent = '扫描完成';
    $('#progress-stats').textContent = `${scanned} 个文件 · ${threats} 个威胁 · ${formatElapsed(state.scanElapsed)}`;
    $('#result-meta').textContent = scanned
      ? `${scanned} 个文件 · ${threats} 个威胁 · 用时 ${formatElapsed(state.scanElapsed)}`
      : '未发现可扫描文件';

    if (!listed) {
      $('#empty-state').classList.remove('is-busy');
      if (scanned > 0) {
        $('#empty-state h3').textContent = '未发现威胁';
        $('#empty-state p').textContent =
          `已扫描 ${scanned} 个文件，没有发现恶意或可疑文件；完整明细已写入扫描日志。`;
      } else {
        $('#empty-state h3').textContent = '没有可扫描的文件';
        $('#empty-state p').textContent = '目标位置为空，或当前账户无权读取。请换一个扫描位置再试。';
      }
      $('#section-actions').hidden = true;
    } else {
      const counts = state.counts;
      const parts = [];
      if (counts.malicious) parts.push(`${counts.malicious} 个恶意`);
      if (counts.suspicious) parts.push(`${counts.suspicious} 个可疑`);
      const usedCategories = Array.isArray(doneEvent && doneEvent.categories)
        ? doneEvent.categories : [];
      const categoryPart = usedCategories.length ? ` · ${usedCategories.length} 个系统项目` : '';
      toast(`扫描完成：${scanned} 个文件${categoryPart}${parts.length ? ` · ${parts.join(' · ')}` : ' · 未发现威胁'}`);
    }
    updateSummary();
    updateReportCount();
    void refreshOverview();
  }

  /* ---------------------------------------------------------------- 结果渲染 */
  function wantsCleanResults() {
    return Boolean(
      ($('#opt-show-clean') && $('#opt-show-clean').checked) ||
      ($('#opt-show-all') && $('#opt-show-all').checked) ||
      state.verdictFilter === 'clean'
    );
  }

  function queueResult(payload, counted = true) {
    if (!payload || typeof payload !== 'object') return;
    const pathKey = String(payload.path || '').toLowerCase();
    if (pathKey) {
      if (state.resultPaths.has(pathKey)) return;
      state.resultPaths.add(pathKey);
    }
    payload.__index = state.results.length;
    state.results.push(payload);
    if (counted && payload.verdict in state.counts) state.counts[payload.verdict] += 1;
    state.pendingRows.push(payload);
    document.body.dataset.results = String(state.results.length);
    scheduleFlush();
  }

  function scheduleFlush() {
    if (state.renderScheduled) return;
    state.renderScheduled = true;
    requestAnimationFrame(() => {
      state.renderScheduled = false;
      flushRows(80);
    });
  }

  function resultRowHtml(result, index) {
    const verdict = VERDICT_ORDER.includes(result.verdict) ? result.verdict : 'error';
    const label = result.verdict_label || VERDICT_LABEL[verdict] || verdict;
    const score = Math.max(0, Math.min(1, Number(result.score) || 0));
    const name = basename(result.path);
    const dir = dirname(result.path) || result.path;
    return `<tr data-index="${index}" data-verdict="${escapeHtml(verdict)}">
      <td class="col-check"><label class="checkbox"><input type="checkbox" class="row-check" data-index="${index}" aria-label="选择 ${escapeHtml(name)}" /><span></span></label></td>
      <td><div class="file-name" title="${escapeHtml(result.path)}">${escapeHtml(name)}</div><div class="file-dir" title="${escapeHtml(dir)}">${escapeHtml(dir)}</div></td>
      <td><span class="badge ${verdict}"><i></i>${escapeHtml(label)}</span></td>
      <td><div class="score-cell"><span class="score-value">${score.toFixed(4)}</span><span class="meter"><span class="${verdict}" style="width:${(score * 100).toFixed(1)}%"></span></span></div></td>
      <td class="col-detect" title="${escapeHtml(result.detection || '')}">${escapeHtml(result.detection || '—')}</td>
      <td class="col-num">${escapeHtml(humanSize(result.size))}</td>
      <td class="col-num">${escapeHtml(humanMs(result.elapsed_ms))}</td>
    </tr>`;
  }

  function setVerdictFilter(value) {
    state.verdictFilter = String(value || '');
    $$('.mini-count[data-verdict-filter]').forEach((button) => {
      const active = String(button.dataset.verdictFilter || '') === state.verdictFilter;
      button.classList.toggle('is-active', active);
      button.setAttribute('aria-pressed', String(active));
    });
    applyResultFilter();
  }

  function applyResultFilter() {
    const input = $('#result-filter-input');
    const needle = String(state.resultFilter || '').trim().toLowerCase();
    const verdictFilter = String(state.verdictFilter || '');
    const rows = $$('#result-table tbody tr');
    let shown = 0;
    const allowClean = wantsCleanResults();
    rows.forEach((row) => {
      const verdictMatch = !verdictFilter || row.dataset.verdict === verdictFilter;
      const cleanMatch = allowClean || row.dataset.verdict !== 'clean';
      const match = cleanMatch && verdictMatch && (!needle || row.textContent.toLowerCase().includes(needle));
      row.classList.toggle('is-filtered', !match);
      if (!match) {
        const box = row.querySelector('.row-check');
        if (box && box.checked) {
          box.checked = false;
          state.selected.delete(Number(box.dataset.index));
        }
      }
      if (match) shown += 1;
    });
    const wrap = $('#result-filter');
    if (wrap) {
      wrap.classList.toggle('is-empty', Boolean(needle) && shown === 0);
      wrap.title = needle ? `筛选：${shown}/${rows.length} 条` : '';
    }
    if (input && !needle) wrap?.classList.remove('is-empty');
    updateSelectionUI();
  }

  function flushRows(limit = 80) {
    if (!state.pendingRows.length) { updateSummary(); return; }
    const chunk = state.pendingRows.splice(0, limit);
    const tbody = $('#result-table tbody');
    let html = '';
    for (const result of chunk) {
      if (result.__index >= state.maxRows) continue;
      html += resultRowHtml(result, result.__index);
      state.renderedRows += 1;
    }
    if (html) {
      tbody.insertAdjacentHTML('beforeend', html);
      const filter = $('#result-filter');
      if (filter) filter.hidden = false;
      if ($('#empty-state').hidden === false) {
        $('#empty-state').hidden = true;
        $('#table-wrap').hidden = false;
        $('#table-foot').hidden = false;
        $('#section-actions').hidden = false;
      }
      applyResultFilter();
    }
    if (state.results.length > state.maxRows) $('#cap-note').hidden = false;
    updateSummary();
    if (state.pendingRows.length) scheduleFlush();
  }

  function updateSummary() {
    const listed = state.results.length;
    const counts = state.counts;
    $('#count-malicious').textContent = String(counts.malicious);
    $('#count-suspicious').textContent = String(counts.suspicious);
    $('#count-clean').textContent = String(counts.clean);
    $('#verdict-counts').hidden = listed === 0 && state.scanScanned === 0;
    $('#section-actions').hidden = listed === 0;
    if (!state.scanning && state.scanState === 'done') {
      $('#result-meta').textContent = state.scanScanned
        ? `${state.scanScanned} 个文件 · ${state.scanThreats} 个威胁 · 用时 ${formatElapsed(state.scanElapsed)}`
        : '未发现可扫描文件';
    }
    if (listed > 0) {
      const selected = state.selected.size;
      const hasNonThreat = state.results.some(
        (result) => result.verdict !== 'malicious' && result.verdict !== 'suspicious');
      $('#table-foot-text').textContent =
        `共 ${listed} ${hasNonThreat ? '个文件' : '个威胁'}${selected ? ` · 已选 ${selected} 项` : ''}`;
      if (listed > state.maxRows) {
        $('#cap-note').hidden = false;
        $('#cap-note').textContent = `条目较多，仅渲染前 ${state.maxRows} 条；统计与导出仍包含全部 ${listed} 条。`;
      }
    }
  }

  function updateSelectionUI() {
    const checkboxes = $$('#result-table .row-check').filter(
      (box) => !box.closest('tr')?.classList.contains('is-filtered'));
    const visible = checkboxes.length;
    const selected = state.selected.size;
    const all = $('#select-all-results');
    all.checked = visible > 0 && selected >= visible;
    all.indeterminate = selected > 0 && selected < visible;
    $$('#result-table tbody tr').forEach((row) => {
      const index = Number(row.dataset.index);
      row.classList.toggle('is-selected', state.selected.has(index));
    });
    $('#btn-quarantine').disabled = selected === 0;
    $('#btn-trust').disabled = selected === 0;
    if ($('#btn-quarantine-all')) {
      $('#btn-quarantine-all').disabled = !state.results.some(
        (result) => result.verdict === 'malicious' && result.sha256);
    }
    const current = state.results[state.selectedIndex];
    $('#detail-quarantine').disabled = !current || !current.sha256;
    $('#detail-trust').disabled = !current || !current.sha256;
  }

  function toggleSelectAll(checked) {
    $$('#result-table .row-check').forEach((box) => {
      if (box.closest('tr')?.classList.contains('is-filtered')) return;
      box.checked = checked;
      const index = Number(box.dataset.index);
      if (checked) state.selected.add(index); else state.selected.delete(index);
    });
    updateSelectionUI();
    updateSummary();
  }

  function bindResultTable() {
    $('#result-table tbody').addEventListener('click', (event) => {
      if (event.target.closest('.checkbox')) return;
      const row = event.target.closest('tr[data-index]');
      if (!row) return;
      openDetail(Number(row.dataset.index));
    });
    $('#result-table tbody').addEventListener('change', (event) => {
      const box = event.target.closest('.row-check');
      if (!box) return;
      const index = Number(box.dataset.index);
      if (box.checked) state.selected.add(index); else state.selected.delete(index);
      updateSelectionUI();
      updateSummary();
    });
    $('#select-all-results').addEventListener('change', (event) => toggleSelectAll(event.target.checked));
  }

  /* ---------------------------------------------------------------- 详情抽屉 */
  function metric(label, value) {
    return `<div class="metric"><span>${escapeHtml(label)}</span><b title="${escapeHtml(value)}">${escapeHtml(value)}</b></div>`;
  }

  function detailSection(title, body) {
    return `<section class="detail-section"><h4>${escapeHtml(title)}</h4>${body}</section>`;
  }

  function renderDetail(result) {
    const verdict = VERDICT_ORDER.includes(result.verdict) ? result.verdict : 'error';
    const label = result.verdict_label || VERDICT_LABEL[verdict] || verdict;
    const score = Math.max(0, Math.min(1, Number(result.score) || 0));
    $('#detail-title').textContent = basename(result.path);
    $('#detail-actions').hidden = false;
    $('#detail-quarantine').disabled = !result.sha256;
    $('#detail-trust').disabled = !result.sha256;

    const engineScores = Object.entries(result.engines || {}).filter(([, value]) => value !== null && value !== undefined);
    const engineHtml = engineScores.length
      ? `<div class="engine-scores">${engineScores.map(([key, value]) => {
          const numeric = Math.max(0, Math.min(1, Number(value) || 0));
          return `<div class="engine-score"><span>${escapeHtml(ENGINE_LABEL[key] || key)}</span><span class="meter"><span style="width:${(numeric * 100).toFixed(1)}%;background:#4f46e5"></span></span><b>${numeric.toFixed(4)}</b></div>`;
        }).join('')}</div>`
      : '<p class="panel-note">该结果没有分引擎分数（例如规则直接命中的场景）。</p>';

    const reasons = Array.isArray(result.reasons) ? result.reasons.filter(Boolean) : [];
    // 安全文件上的“跳过 PE 特征树模型”这类说明是中性信息，用告警图标会误导成有风险。
    const reasonIcon = result.verdict === 'clean' ? 'i-info' : 'i-alert';
    const reasonClass = result.verdict === 'clean' ? 'reason-list is-neutral' : 'reason-list';
    const reasonHtml = reasons.length
      ? `<ul class="${reasonClass}">${reasons.map((reason) => `<li>${ICON(reasonIcon)}<span>${escapeHtml(reason)}</span></li>`).join('')}</ul>`
      : '<ul class="plain-list"><li>没有额外判定依据</li></ul>';

    const yaraHits = Array.isArray(result.yara_hits) ? result.yara_hits : [];
    const yaraHtml = yaraHits.length
      ? `<ul class="plain-list">${yaraHits.slice(0, 8).map((hit) => {
          const tags = Array.isArray(hit.tags) && hit.tags.length ? `（${hit.tags.join(', ')}）` : '';
          return `<li>${escapeHtml(hit.rule || '未知规则')} · ${escapeHtml(hit.severity || 'medium')}${escapeHtml(tags)}</li>`;
        }).join('')}</ul>`
      : '';

    const packer = result.packer && result.packer.name
      ? detailSection('壳识别', `<div class="kv-list"><div class="kv-row"><span>识别到的壳</span><b>${escapeHtml(result.packer.name)}</b></div>${result.packer.source ? `<div class="kv-row"><span>来源</span><code>${escapeHtml(result.packer.source)}</code></div>` : ''}</div>`)
      : '';

    const candidates = result.unpacked && Array.isArray(result.unpacked.candidates) ? result.unpacked.candidates : [];
    const unpackedHtml = candidates.length
      ? detailSection('Enzyme 拆解', `<ul class="plain-list">${candidates.map((candidate) => `<li>${escapeHtml(candidate.kind)} · ${escapeHtml(humanSize(candidate.size))} · 深度 ${escapeHtml(candidate.depth)}${candidate.note ? ` · ${escapeHtml(candidate.note)}` : ''}</li>`).join('')}</ul>`)
      : (result.unpacked && result.unpacked.failed ? detailSection('Enzyme 拆解', '<p class="panel-note">尝试拆解失败或未找到可拆内容。</p>') : '');

    const installers = result.unpacked && Array.isArray(result.unpacked.installers)
      ? result.unpacked.installers : [];
    const innerScan = result.unpacked && Array.isArray(result.unpacked.inner_scan)
      ? result.unpacked.inner_scan : [];
    const scanByName = new Map(innerScan.map((item) => [String(item.name || ''), item]));
    const innerFiles = [];
    for (const installer of installers) {
      const list = Array.isArray(installer.entry_list) ? installer.entry_list : [];
      for (const entry of list) {
        innerFiles.push({
          ...entry,
          format: installer.label || installer.format || '安装包',
          scan: scanByName.get(String(entry.name || '')),
        });
      }
    }
    const innerTotal = installers.reduce(
      (sum, installer) => sum + Number(installer.entry_list_total || installer.entries || 0), 0);
    const innerFileHtml = innerFiles.length ? detailSection(
      `安装包内层文件（${innerTotal || innerFiles.length}）`,
      `<div class="inner-file-list">${innerFiles.slice(0, 300).map((entry) => {
        const path = entry.inner_path || entry.name || '';
        const scan = entry.scan || {};
        const verdict = VERDICT_ORDER.includes(scan.verdict) ? scan.verdict : '';
        const verdictText = verdict ? (VERDICT_LABEL[verdict] || verdict) : '';
        return `<div class="inner-file" title="${escapeHtml(entry.format || '')}">
          <span class="inner-path">${escapeHtml(path)}</span>
          <span class="inner-meta">${escapeHtml(humanSize(entry.size || 0))}`
          + (verdict ? ` · <b class="inner-verdict ${verdict}">${escapeHtml(verdictText)}</b>` : '')
          + `</span></div>`;
      }).join('')}${innerFiles.length > 300
        ? `<p class="panel-note">仅显示前 300 个，共 ${innerTotal || innerFiles.length} 个内层文件。</p>`
        : ''}</div>`,
    ) : '';

    const heuristics = Array.isArray(result.heuristics) ? result.heuristics : [];
    const heuristicsHtml = heuristics.length
      ? detailSection('结构线索', `<ul class="plain-list">${heuristics.slice(0, 10).map((item) => `<li>${escapeHtml(item.note || item.kind || '线索')}</li>`).join('')}</ul>`)
      : '';

    const errorHtml = result.error
      ? detailSection('错误', `<p class="panel-note" style="color:var(--red)">${escapeHtml(result.error)}</p>`)
      : '';

    $('#detail-body').innerHTML = `
      <div class="detail-hero">
        <div class="detail-hero-top">
          <span class="badge ${verdict}"><i></i>${escapeHtml(label)}</span>
          <span class="section-meta">${result.cached ? '命中缓存' : '本机静态扫描'}</span>
        </div>
        <div class="detail-score"><b class="${verdict}">${score.toFixed(4)}</b><span>风险分（0 – 1）</span></div>
        ${result.detection ? `<div class="detail-detection">${escapeHtml(result.detection)}</div>` : ''}
        <div class="detail-path"><span>${escapeHtml(result.path)}</span><button class="mini-btn" type="button" data-copy-path title="复制完整路径">复制路径</button></div>
      </div>
      ${detailSection('文件信息', `<div class="metrics">${metric('大小', humanSize(result.size))}${metric('耗时', humanMs(result.elapsed_ms))}${metric('判定', label)}${metric('缓存', result.cached ? '是' : '否')}</div>`)}
      ${detailSection('分引擎分数', engineHtml)}
      ${detailSection('判定依据', reasonHtml)}
      ${yaraHtml ? detailSection('YARA 命中', yaraHtml) : ''}
      ${packer}${unpackedHtml}${innerFileHtml}${heuristicsHtml}${errorHtml}
      ${detailSection('SHA256', `<div class="code-block"><span>${escapeHtml(result.sha256 || '—')}</span><button class="mini-btn" type="button" data-copy-sha>复制</button></div>`)}`;

    const copyButton = $('#detail-body [data-copy-sha]');
    if (copyButton) copyButton.addEventListener('click', () => copyText(result.sha256 || '', 'SHA256 已复制'));
    const copyPathButton = $('#detail-body [data-copy-path]');
    if (copyPathButton) copyPathButton.addEventListener('click', () => copyText(result.path || '', '路径已复制'));
    updateSelectionUI();
  }

  async function copyText(text, message = '已复制') {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      toast(message);
    } catch {
      const area = document.createElement('textarea');
      area.value = text;
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      try { document.execCommand('copy'); toast(message); }
      catch { toast('复制失败，请手动选择'); }
      area.remove();
    }
  }

  function openDetail(index) {
    const result = state.results[index];
    if (!result) return;
    state.selectedIndex = index;
    renderDetail(result);
    const drawer = $('#detail');
    const scrim = $('#detail-scrim');
    scrim.hidden = false;
    drawer.classList.add('is-open');
    drawer.setAttribute('aria-hidden', 'false');
    requestAnimationFrame(() => scrim.classList.add('is-visible'));
    setTimeout(() => drawer.focus({ preventScroll: true }), 60);
    updateSelectionUI();
  }

  function closeDetail() {
    const drawer = $('#detail');
    const scrim = $('#detail-scrim');
    if (!drawer.classList.contains('is-open')) return;
    drawer.classList.remove('is-open');
    drawer.setAttribute('aria-hidden', 'true');
    scrim.classList.remove('is-visible');
    setTimeout(() => {
      if (!drawer.classList.contains('is-open')) scrim.hidden = true;
    }, 200);
  }

  /* ---------------------------------------------------------------- 结果批量操作 */
  function selectedHashes() {
    return Array.from(state.selected)
      .map((index) => state.results[index] && state.results[index].sha256)
      .filter(Boolean);
  }

  async function quarantineSelected() {
    const hashes = selectedHashes();
    if (!hashes.length) { toast('请先勾选要隔离的文件'); return; }
    try {
      const response = await callApi('quarantine_add', hashes);
      if (!response.ok) { toast(response.error || '隔离失败'); return; }
      const failed = Array.isArray(response.failed) && response.failed.length ? ` · ${response.failed.length} 个失败` : '';
      toast(`已隔离 ${response.added} 个文件${failed}`);
    } catch (error) {
      toast(`隔离失败：${error.message}`);
    }
  }

  async function exportResultsCsv() {
    try {
      const response = await callApi('export_results_csv');
      if (!response || response.ok === false) throw new Error((response && response.error) || '导出失败');
      toast(`已导出 ${response.count || 0} 条扫描结果：${response.path || ''}`);
    } catch (error) {
      toast(`导出 CSV 失败：${error.message}`);
    }
  }

  async function quarantineAllMalicious() {
    const results = state.results.filter((item) => item.verdict === 'malicious' && item.sha256);
    const hashes = [...new Set(results.map((item) => item.sha256))];
    if (!hashes.length) { toast('本次扫描没有可隔离的恶意文件'); return; }
    if (!await uiConfirm('隔离恶意文件',
      `本次扫描发现 ${hashes.length} 个恶意文件。\n文件会移入隔离区，可在隔离区恢复；不会自动删除。请确认不是误报。`,
      '移入隔离区', true)) return;
    const button = $('#btn-quarantine-all');
    if (button) button.disabled = true;
    try {
      const response = await callApi('quarantine_add', hashes);
      if (!response.ok) throw new Error(response.error || '隔离失败');
      const failed = Array.isArray(response.failed) && response.failed.length
        ? `，${response.failed.length} 个失败` : '';
      toast(`已隔离 ${response.added} 个恶意文件${failed}`);
    } catch (error) {
      toast(`批量隔离失败：${error.message}`);
    } finally {
      updateSummary();
    }
  }

  async function trustSelected() {
    const hashes = selectedHashes();
    if (!hashes.length) { toast('请先勾选文件'); return; }
    try {
      const response = await callApi('trust_add', hashes);
      if (!response.ok) { toast(response.error || '加入信任失败'); return; }
      toast(`已加入信任 ${hashes.length} 个文件`);
    } catch (error) {
      toast(`加入信任失败：${error.message}`);
    }
  }

  async function quarantineCurrent() {
    const result = state.results[state.selectedIndex];
    if (!result) return;
    try {
      const response = await callApi('quarantine_add', [result.sha256]);
      if (!response.ok) { toast(response.error || '隔离失败'); return; }
      toast(`已隔离 ${basename(result.path)}`);
      closeDetail();
    } catch (error) {
      toast(`隔离失败：${error.message}`);
    }
  }

  async function trustCurrent() {
    const result = state.results[state.selectedIndex];
    if (!result) return;
    try {
      const response = await callApi('trust_add', [result.sha256]);
      if (!response.ok) { toast(response.error || '加入信任失败'); return; }
      toast(`已把 ${basename(result.path)} 加入信任`);
      closeDetail();
    } catch (error) {
      toast(`加入信任失败：${error.message}`);
    }
  }

  async function cloudmirrorCurrent() {
    const result = state.results[state.selectedIndex];
    if (!result || !result.path) { toast('没有可分析的文件'); return; }
    const button = $('#detail-cloudmirror');
    if (button) { button.disabled = true; button.textContent = '云镜 Pro 分析中…'; }
    toast('云镜 Pro：正在把样本送进 VM 沙箱…');
    try {
      const response = await callApi('cloudmirror_scan', result.path, false);
      const body = $('#detail-body');
      if (!body) return;
      const card = document.createElement('div');
      card.style.cssText = 'margin-top:12px;padding:10px 12px;border:1px solid var(--border, #333);border-radius:10px;font-size:12px;line-height:1.65;';
      const title = document.createElement('div');
      title.textContent = '云镜 Pro（VM SandboxCatch）';
      title.style.fontWeight = '600';
      title.style.marginBottom = '6px';
      card.appendChild(title);
      const rows = [
        ['状态', response.status || 'unknown'],
        ['结论', response.verdict || 'unknown'],
        ['风险', `${response.risk_level || '—'} · ${response.total_risk ?? '—'}/100`],
        ['模式', response.mode || '—'],
        ['传输', response.transport || '—'],
        ['建议', response.recommended_action || '—'],
      ];
      const derivativeSummary = response.artifact_summary || {};
      if (Number(derivativeSummary.count) > 0) {
        rows.push(['衍生物风险',
          `${response.derivative_risk_level || 'NONE'} · ${Number(response.derivative_risk_score || 0).toFixed(2)}`]);
      }
      for (const [key, value] of rows) {
        const row = document.createElement('div');
        row.textContent = `${key}：${value}`;
        card.appendChild(row);
      }
      if (Number(derivativeSummary.count) > 0) {
        const head = document.createElement('div');
        head.textContent = `衍生物（${derivativeSummary.count}）：可执行 ${derivativeSummary.executable || 0}`
          + ` · 路径关联 ${derivativeSummary.path_matched_process || 0}`
          + ` · 本机可读 ${derivativeSummary.local_files || 0}`
          + ` · 已复核 ${derivativeSummary.analyzed || 0}`;
        head.style.marginTop = '6px';
        head.style.fontWeight = '600';
        card.appendChild(head);
        const intelLabels = {
          blacklisted: '黑名单', whitelisted: '白名单',
          unknown: '名单未命中', unhashed: '无哈希',
        };
        for (const item of (response.artifacts || []).slice(0, 8)) {
          const row = document.createElement('div');
          const parts = [`· ${item.name || '(未命名)'}`];
          if (item.type) parts.push(`[${item.type}]`);
          if (item.size_text) parts.push(item.size_text);
          const intel = (item.intel || {}).status;
          if (intel) parts.push(`哈希:${intelLabels[intel] || intel}`);
          const analysis = item.analysis || {};
          if (analysis.verdict) {
            const score = Number(analysis.score);
            parts.push(`本地:${analysis.verdict}${Number.isFinite(score) ? `(${score.toFixed(2)})` : ''}`);
          }
          if (item.local && item.local.available === false && item.local.reason) {
            parts.push(item.local.reason);
          }
          if (item.path) parts.push(item.path);
          row.textContent = parts.join(' ');
          if (intel === 'blacklisted' || analysis.verdict === 'malicious') {
            row.style.color = '#d9534f';
          } else if (analysis.verdict === 'suspicious') {
            row.style.color = '#e0a030';
          }
          card.appendChild(row);
        }
        if ((response.artifacts || []).length > 8) {
          const more = document.createElement('div');
          more.textContent = `… 另有 ${response.artifacts.length - 8} 个衍生物，见下方报告`;
          card.appendChild(more);
        }
      }
      if (Array.isArray(response.processes) && response.processes.length) {
        const head = document.createElement('div');
        head.textContent = `进程事件（${response.processes.length}）`;
        head.style.marginTop = '6px';
        card.appendChild(head);
        for (const item of response.processes.slice(0, 6)) {
          const row = document.createElement('div');
          const parent = item.ppid ? ` ← ${item.ppid}` : '';
          row.textContent = `· PID ${item.pid}${parent} ${item.title || item.detail || ''}`;
          card.appendChild(row);
        }
      }
      if (response.error) {
        const error = document.createElement('div');
        error.textContent = `错误：${response.error}`;
        error.style.color = '#d9534f';
        card.appendChild(error);
      }
      if (response.note) {
        const note = document.createElement('div');
        note.textContent = `说明：${response.note}`;
        card.appendChild(note);
      }
      if (Array.isArray(response.behaviors) && response.behaviors.length) {
        const head = document.createElement('div');
        head.textContent = `证据（${response.behaviors.length}）`;
        head.style.marginTop = '6px';
        card.appendChild(head);
        for (const item of response.behaviors.slice(0, 6)) {
          const row = document.createElement('div');
          row.textContent = `· [${item.source || ''}] ${item.category || ''} ${item.detail || ''}`;
          card.appendChild(row);
        }
      }
      if (response.report_json) {
        const row = document.createElement('div');
        row.textContent = `报告：${response.report_json}`;
        card.appendChild(row);
      }
      body.appendChild(card);
      toast(`云镜 Pro：${response.status || 'unknown'} · ${response.verdict || 'unknown'}`);
    } catch (error) {
      toast(`云镜 Pro 分析失败：${error.message}`);
    } finally {
      if (button) { button.disabled = false; button.textContent = '云镜 Pro 分析'; }
    }
  }

  /* ---------------------------------------------------------------- 导出报告 */
  function renderReportOutput() {
    const output = $('#report-output');
    if (!state.lastReport) { output.hidden = true; output.innerHTML = ''; return; }
    output.hidden = false;
    output.innerHTML = [
      { label: 'HTML 报告', path: state.lastReport.html },
      { label: 'JSON 数据', path: state.lastReport.json },
      { label: '安全体检 Markdown', path: state.lastReport.markdown },
    ].filter((item) => item.path).map((item) => `
      <div class="report-row">
        <div class="report-row-head"><span>${escapeHtml(item.label)}</span><button class="mini-btn" type="button" data-open="${escapeHtml(item.path)}">打开</button></div>
        <div class="report-path">${escapeHtml(item.path)}</div>
      </div>`).join('');
    $$('#report-output [data-open]').forEach((button) => {
      button.addEventListener('click', async () => {
        try {
          const response = await callApi('open_path', button.dataset.open);
          if (!response.ok) toast(response.error || '无法打开');
        } catch (error) {
          toast(`无法打开：${error.message}`);
        }
      });
    });
  }

  function updateReportCount() {
    const total = state.results.length;
    $('#report-count').textContent = `${total} 个文件`;
    $('#btn-export').disabled = total === 0;
  }

  async function exportReport() {
    try {
      const response = await callApi('export_report');
      if (!response.ok) { toast(response.error || '导出失败'); return false; }
      state.lastReport = { html: response.html, json: response.json };
      renderReportOutput();
      toast('报告已导出');
      return true;
    } catch (error) {
      toast(`导出失败：${error.message}`);
      return false;
    }
  }

  async function extractReportedFiles() {
    try {
      const picked = await callApi('pick_folders');
      const target = (Array.isArray(picked) && picked[0]) || '';
      if (!target) { toast('未选择目标文件夹'); return; }
      const response = await callApi('extract_reported_files', target, true);
      if (!response || response.ok === false) throw new Error((response && response.error) || '提取失败');
      const note = $('#extract-threats-note');
      if (note) {
        note.textContent = `已复制 ${response.copied} 个，跳过 ${response.skipped} 个，缺失 ${response.missing} 个；清单：${response.manifest}`;
      }
      toast(`已提取 ${response.copied} 个报毒文件到 ${response.target}`);
    } catch (error) {
      toast(`提取报毒文件失败：${error.message}`);
    }
  }

  async function generateSecurityReport() {
    try {
      const response = await callApi('security_report');
      if (!response || response.ok === false) throw new Error((response && response.error) || '生成失败');
      state.lastReport = { markdown: response.markdown, json: response.json };
      renderReportOutput();
      toast(`安全体检报告已生成：${response.score || 0} 分 · ${response.grade || ''}`);
    } catch (error) {
      toast(`生成安全体检报告失败：${error.message}`);
    }
  }

  /* ---------------------------------------------------------------- 次级面板 */
  function stopLogPolling() {
    if (state.logTimer) {
      clearInterval(state.logTimer);
      state.logTimer = null;
    }
  }

  const WINDOW_PANEL_MAP = {
    settings: "guard",
    logs: "log",
    trust: "trust",
    quarantine: "quarantine",
  };

  let confirmSeq = 0;

  function webSecureConfirm(title, message, confirmText = "继续", danger = true, options = {}) {
    return new Promise((resolve) => {
      const uid = `confirm-${++confirmSeq}`;
      const overlay = document.createElement("div");
      overlay.className = "confirm-overlay" + (danger ? " is-danger" : "");
      const card = document.createElement("div");
      card.className = "confirm-card";
      card.setAttribute("role", "alertdialog");
      card.setAttribute("aria-modal", "true");
      card.setAttribute("aria-labelledby", `${uid}-title`);
      card.setAttribute("aria-describedby", `${uid}-body`);

      const head = document.createElement("div");
      head.className = "confirm-head";
      const icon = document.createElement("span");
      icon.className = "confirm-icon";
      icon.setAttribute("aria-hidden", "true");
      icon.innerHTML = ICON(danger ? "i-shield-alert" : "i-shield", "icon");
      const headCopy = document.createElement("div");
      headCopy.className = "confirm-head-copy";
      const heading = document.createElement("div");
      heading.className = "confirm-heading";
      heading.textContent = options.heading || (danger ? "安全确认 · 需要你确认" : "操作确认");
      const titleEl = document.createElement("div");
      titleEl.className = "confirm-title";
      titleEl.id = `${uid}-title`;
      titleEl.textContent = title;
      headCopy.append(heading, titleEl);
      head.append(icon, headCopy);

      const body = document.createElement("p");
      body.className = "confirm-body";
      body.id = `${uid}-body`;
      body.textContent = message;

      const foot = document.createElement("div");
      foot.className = "confirm-foot";
      const hint = document.createElement("span");
      hint.className = "confirm-keyhint";
      hint.textContent = "Enter 确认 · Esc 取消";
      const actions = document.createElement("div");
      actions.className = "confirm-actions";
      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "btn btn-ghost";
      cancel.textContent = options.cancelText || "取消";
      const ok = document.createElement("button");
      ok.type = "button";
      ok.className = "btn btn-primary" + (danger ? " is-danger" : "");
      ok.textContent = confirmText;
      actions.append(cancel, ok);
      foot.append(hint, actions);

      card.append(head, body, foot);
      overlay.appendChild(card);
      document.body.appendChild(overlay);
      requestAnimationFrame(() => overlay.classList.add("is-open"));
      let settled = false;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        document.removeEventListener("keydown", onKey);
        overlay.classList.add("is-closing");
        overlay.style.pointerEvents = "none";
        setTimeout(() => overlay.remove(), 180);
        resolve(value);
      };
      const onKey = (event) => {
        if (event.key === "Escape") { event.preventDefault(); finish(false); }
        if (event.key === "Enter") { event.preventDefault(); finish(true); }
      };
      cancel.addEventListener("click", () => finish(false));
      ok.addEventListener("click", () => finish(true));
      overlay.addEventListener("click", (event) => { if (event.target === overlay) finish(false); });
      document.addEventListener("keydown", onKey);
      setTimeout(() => ok.focus(), 30);
    });
  }

  /** 页面内操作确认框：始终使用统一样式的弹窗，不走系统桌面切换，适合普通确认。 */
  function uiConfirm(title, message, confirmText = "确认", danger = false) {
    return webSecureConfirm(title, message, confirmText, Boolean(danger));
  }

  function secureConfirm(title, message, confirmText = "继续", danger = true) {
    return new Promise((resolve) => {
      try {
        const bridge = window.chrome && window.chrome.webview;
        if (!bridge || typeof bridge.postMessage !== "function") {
          resolve(webSecureConfirm(title, message, confirmText, danger));
          return;
        }
        const requestId = `confirm-${Date.now()}-${Math.random().toString(16).slice(2)}`;
        let settled = false;
        const finish = (ok) => {
          if (settled) return;
          settled = true;
          try { bridge.removeEventListener("message", onMessage); } catch { /* ignore */ }
          resolve(Boolean(ok));
        };
        const onMessage = (event) => {
          const data = event && event.data;
          if (data && data.type === "dreamav.confirm.result" && data.requestId === requestId) {
            finish(data.ok);
          }
        };
        bridge.addEventListener("message", onMessage);
        bridge.postMessage({ type: "dreamav.confirm", requestId, title, message, confirmText, danger });
      } catch {
        resolve(webSecureConfirm(title, message, confirmText, danger));
      }
    });
  }

  function openNativeWindow(name) {
    const key = String(name || "").toLowerCase();
    if (!WINDOW_PANEL_MAP[key]) return;
    try {
      const bridge = window.chrome && window.chrome.webview;
      if (bridge && typeof bridge.postMessage === "function") {
        bridge.postMessage({ type: "dreamav.window", window: key });
        return;
      }
    } catch { /* fall through */ }
    const url = new URL(location.href);
    url.search = `?window=${encodeURIComponent(key)}`;
    window.open(url.toString(), `dreamav-${key}`, "width=1040,height=820");
  }

  function applyWindowMode() {
    let mode = "";
    try { mode = new URLSearchParams(location.search).get("window") || ""; } catch { /* ignore */ }
    if (!WINDOW_PANEL_MAP[mode]) return false;
    document.body.classList.add("window-mode");
    document.body.dataset.windowMode = mode;
    const titles = { settings: "DreamAV · 设置", logs: "DreamAV · 日志",
      trust: "DreamAV · 信任区", quarantine: "DreamAV · 隔离区" };
    document.title = titles[mode] || "DreamAV";
    return mode;
  }

  function openPanel(name) {
    if (!PANELS[name]) return;
    if (state.panel === name) { closePanel(); return; }
    state.panel = name;
    $$('.rail-btn').forEach((button) => button.classList.toggle('is-active', button.dataset.panel === name));
    $$('.panel-view').forEach((view) => { view.hidden = view.dataset.view !== name; });
    $('#panel-title').textContent = PANELS[name].title;
    $('#topbar-section').textContent = PANELS[name].topbar;
    const panel = $('#side-panel');
    panel.classList.add('is-open');
    panel.setAttribute('aria-hidden', 'false');
    document.body.classList.add('panel-open');
    if (window.__dreamavStopCloudmirrorCenterPolling) window.__dreamavStopCloudmirrorCenterPolling();
    if (name === 'sandbox' && window.__dreamavStartCloudmirrorCenterPolling) {
      window.__dreamavStartCloudmirrorCenterPolling();
    }
    loadPanel(name);
  }

  function closePanel() {
    if (!state.panel) return;
    state.panel = null;
    stopLogPolling();
    stopSandboxAiPoll();
    stopGuardPolling();
    stopR0FilePolling();
    if (window.__dreamavStopCloudmirrorCenterPolling) window.__dreamavStopCloudmirrorCenterPolling();
    const panel = $('#side-panel');
    panel.classList.remove('is-open');
    panel.setAttribute('aria-hidden', 'true');
    document.body.classList.remove('panel-open');
    $$('.rail-btn').forEach((button) => button.classList.toggle('is-active', button.dataset.panel === ''));
    $('#topbar-section').textContent = '安全扫描';
  }

  async function loadPanel(name) {
    if (name === 'guard') {
      await Promise.all([loadGuard(), loadOnboarding(false), loadAccess(), loadR0File(), loadWesp(), loadWfp(), loadEtw()]);
      try { setGuardTab(localStorage.getItem('dreamav.guardTab.v1') || 'overview'); } catch { setGuardTab('overview'); }
      startGuardPolling();
      startR0FilePolling();
    } else if (name === 'network') await loadNetworkControl();
    else if (name === 'startup') await loadStartup();
    else if (name === 'schedule') await loadSchedule();
    else if (name === 'quarantine') await loadQuarantine();
    else if (name === 'trust') await loadTrust();
    else if (name === 'urls') await loadUrlLibrary();
    else if (name === 'log') startLogPolling();
    else if (name === 'timeline') await loadTimeline();
    else if (name === 'reports') {
      updateReportCount();
      if (state.status && state.status.reports_dir) $('#report-dir').textContent = state.status.reports_dir;
      renderReportOutput();
    } else if (name === 'engines') await loadEngines();
    else if (name === 'sandbox') { await loadSandbox(); loadCloudmirrorCenter(); }
    else if (name === 'about') loadAbout();
  }

  function setOverviewTone(id, tone) {
    const node = $(id);
    if (node && node.closest('.overview-item')) {
      node.closest('.overview-item').dataset.tone = tone;
    }
  }

  async function refreshOverview() {
    const trust = (state.status && state.status.signature_trust) || {};
    if ($('#overview-signatures')) {
      $('#overview-signatures').textContent = trust.organizations
        ? `${trust.organizations} 条` : '—';
      setOverviewTone('#overview-signatures', trust.organizations ? 'accent' : 'muted');
    }
    // 一次取齐评分/防御/历史/网址库，避免首页同时打 3~4 个重复接口。
    const overview = await callApi('overview').catch(() => null);
    const guard = (overview && overview.guard) || null;
    const history = overview && overview.history
      ? { summary: overview.history.summary || {}, items: overview.history.items || [] }
      : null;
    if ($('#overview-guard')) {
      const running = Boolean(guard && guard.running);
      $('#overview-guard').textContent = running
        ? (guard.mode === 'protect' ? '防护中' : '监控中') : '未启动';
      $('#overview-guard').style.color = running ? 'var(--green)' : '';
      setOverviewTone('#overview-guard', running ? 'ok' : 'muted');
    }
    const summary = (history && history.summary) || {};
    if ($('#overview-threats')) {
      $('#overview-threats').textContent = `${summary.threats || 0} 个`;
      $('#overview-threats').style.color = Number(summary.threats || 0) > 0 ? 'var(--red)' : '';
      setOverviewTone('#overview-threats', Number(summary.threats || 0) > 0 ? 'danger' : 'ok');
    }
    const latest = (history && Array.isArray(history.items) && history.items[0]) || null;
    if ($('#overview-last')) {
      $('#overview-last').textContent = latest
        ? String(latest.finished_at || latest.started_at || '—').slice(5)
        : '—';
      setOverviewTone('#overview-last', latest ? 'accent' : 'muted');
    }
    if ($('#overview-last-sub')) {
      $('#overview-last-sub').textContent = latest
        ? `${latest.stats && latest.stats.scanned || 0} 个文件 · ${humanDuration(latest.duration_s)}`
        : '还没有记录';
    }
  }

  async function ensureStatus() {
    if (state.status) return state.status;
    try {
      const status = await callApi('get_status');
      if (status.ok) applyStatus(status);
      return status;
    } catch (error) {
      return { ok: false, error: error.message };
    }
  }

  /* ---------------------------------------------------------------- 启动项管理 */
  let startupItems = [];

  async function loadStartup() {
    const box = $('#startup-list');
    if (box) box.innerHTML = '<p class="panel-note">正在读取启动项…</p>';
    try {
      const data = await callApi('startup_items');
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取启动项失败');
      renderStartup(data);
    } catch (error) {
      if (box) box.innerHTML = `<p class="panel-note">读取启动项失败：${escapeHtml(error.message)}</p>`;
      toast(`读取启动项失败：${error.message}`);
    }
  }

  function startupBadge(text, tone = '') {
    return `<span class="startup-badge ${tone}">${escapeHtml(text)}</span>`;
  }

  function renderStartup(data) {
    startupItems = Array.isArray(data.items) ? data.items : [];
    const active = startupItems.filter((item) => item.enabled).length;
    const disabled = startupItems.length - active;
    if ($('#startup-count')) $('#startup-count').textContent = String(active);
    if ($('#startup-summary')) {
      $('#startup-summary').textContent =
        `${active} 个启用${disabled ? ` · ${disabled} 个已禁用` : ''} · ${data.admin ? '管理员' : '普通用户'}`;
    }
    if ($('#startup-note')) $('#startup-note').textContent = data.note || '';
    const box = $('#startup-list');
    if (!box) return;
    if (!startupItems.length) {
      box.innerHTML = '<p class="panel-note">没有找到启动项。</p>';
      return;
    }
    box.innerHTML = startupItems.map((item) => {
      const name = String(item.name || item.command || '未命名');
      const path = String(item.path || '');
      const exists = Boolean(item.exists);
      const enabled = Boolean(item.enabled);
      const badges = [
        startupBadge(item.source || '未知位置'),
        enabled ? '' : startupBadge('已禁用', 'is-warn'),
        exists ? '' : startupBadge('目标不存在', 'is-warn'),
        item.user_writable ? startupBadge('用户可写', 'is-warn') : '',
        item.trusted_publisher ? startupBadge('签名白名单', 'is-ok') : '',
      ].filter(Boolean).join('');
      const actions = [];
      if (exists && path) {
        actions.push(`<button class="btn btn-secondary" type="button" data-startup-scan="${escapeHtml(item.id)}">扫描</button>`);
        actions.push(`<button class="btn btn-ghost" type="button" data-startup-locate="${escapeHtml(item.id)}">定位</button>`);
      }
      if (item.can_disable) {
        actions.push(enabled
          ? `<button class="btn btn-danger-ghost" type="button" data-startup-toggle="${escapeHtml(item.id)}">禁用</button>`
          : `<button class="btn btn-primary" type="button" data-startup-toggle="${escapeHtml(item.id)}">启用</button>`);
      }
      return `<div class="entry startup-item ${enabled ? '' : 'is-disabled'}">
        <div class="entry-main startup-copy">
          <div class="entry-title" title="${escapeHtml(name)}">${escapeHtml(name)}</div>
          <div class="entry-sub mono" title="${escapeHtml(item.command || '')}">${escapeHtml(item.command || path)}</div>
          <div class="entry-meta">${badges}${item.company ? `<span>${escapeHtml(item.company)}</span>` : ''}</div>
        </div>
        <div class="startup-actions">${actions.join('')}</div>
      </div>`;
    }).join('');
    box.querySelectorAll('[data-startup-scan]').forEach((button) => {
      button.addEventListener('click', () => {
        const item = startupItems.find((entry) => entry.id === button.dataset.startupScan);
        if (!item || !item.path) return;
        const added = addCustomTargets([item.path]);
        toast(added ? `已加入扫描：${basename(item.path)}` : '该路径已在扫描列表中');
      });
    });
    box.querySelectorAll('[data-startup-locate]').forEach((button) => {
      button.addEventListener('click', async () => {
        const item = startupItems.find((entry) => entry.id === button.dataset.startupLocate);
        if (!item || !item.path) return;
        try {
          const folder = dirname(item.path) || item.path;
          const response = await callApi('open_path', folder);
          if (response && response.ok === false) toast(response.error || '无法打开');
        } catch (error) {
          toast(`无法打开：${error.message}`);
        }
      });
    });
    box.querySelectorAll('[data-startup-toggle]').forEach((button) => {
      button.addEventListener('click', async () => {
        const item = startupItems.find((entry) => entry.id === button.dataset.startupToggle);
        if (!item) return;
        if (item.enabled) {
          const ok = await uiConfirm('禁用启动项',
            `将禁用启动项「${item.name}」。\n\n会先备份原注册表值，可在本面板重新启用。`,
            '禁用', false);
          if (!ok) return;
        }
        try {
          const response = item.enabled
            ? await callApi('startup_disable', item.id)
            : await callApi('startup_enable', item.id);
          if (!response || response.ok === false) throw new Error((response && response.error) || '操作失败');
          toast(item.enabled ? '已禁用，可随时恢复' : '已恢复启动');
          await loadStartup();
        } catch (error) {
          toast(`操作失败：${error.message}`);
        }
      });
    });
  }

  function scanAllStartup() {
    const paths = startupItems.filter((item) => item.enabled && item.exists && item.path).map((item) => item.path);
    if (!paths.length) { toast('没有可扫描的启动项目标'); return; }
    const added = addCustomTargets(paths);
    closePanel();
    toast(added ? `已加入 ${added} 个启动项目标，点「开始扫描」检查` : '这些启动项目标已在扫描列表中');
  }

  /* ---------------------------------------------------------------- 计划扫描与历史 */
  let scheduleItems = [];
  let scheduleHistory = [];

  function humanDuration(seconds) {
    const value = Number(seconds || 0);
    if (!Number.isFinite(value) || value <= 0) return '—';
    if (value < 60) return `${value.toFixed(value < 10 ? 1 : 0)} 秒`;
    const minutes = Math.floor(value / 60);
    const rest = Math.round(value % 60);
    return rest ? `${minutes} 分 ${rest} 秒` : `${minutes} 分`;
  }

  function scheduleModeText(mode) {
    if (mode === 'full') return '全盘深度';
    if (mode === 'custom') return '指定目录';
    return '快速';
  }

  function scheduleText(item) {
    const every = item.kind === 'weekly'
      ? `每周 ${(item.weekday_labels || []).join('、') || '每天'}`
      : '每天';
    return `${every} ${item.time} · ${scheduleModeText(item.mode)}${item.mode === 'custom'
      ? `（${(item.targets || []).length} 个路径）` : ''}`;
  }

  async function loadSchedule() {
    try {
      const [data, removable, exclusions] = await Promise.all([
        callApi('scan_schedules'),
        callApi('removable_drives').catch(() => ({ ok: false, drives: [] })),
        callApi('exclusions_status').catch(() => ({ ok: false, items: [] })),
      ]);
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取计划失败');
      scheduleItems = Array.isArray(data.schedules) ? data.schedules : [];
      scheduleHistory = Array.isArray(data.history) ? data.history : [];
      renderSchedule(data);
      renderRemovable(removable);
      renderExclusions(exclusions);
    } catch (error) {
      if ($('#schedule-list')) {
        $('#schedule-list').innerHTML =
          `<p class="panel-note">读取计划失败：${escapeHtml(error.message)}</p>`;
      }
      toast(`读取计划失败：${error.message}`);
    }
  }

  function renderSchedule(data) {
    const active = scheduleItems.filter((item) => item.enabled);
    const summary = (data && data.history_summary) || {};
    const nextItem = active
      .filter((item) => item.next_run_ts)
      .sort((a, b) => a.next_run_ts - b.next_run_ts)[0];
    if ($('#schedule-next')) $('#schedule-next').textContent = nextItem ? nextItem.next_run : '未安排';
    if ($('#schedule-active')) $('#schedule-active').textContent = String(active.length);
    if ($('#history-runs')) $('#history-runs').textContent = String(summary.runs || 0);
    if ($('#history-threats')) $('#history-threats').textContent = String(summary.threats || 0);
    if ($('#schedule-count')) $('#schedule-count').textContent = String(scheduleItems.length);
    if ($('#schedule-note')) $('#schedule-note').textContent = (data && data.note) || '';

    const list = $('#schedule-list');
    if (list) {
      if (!scheduleItems.length) {
        list.innerHTML = '<p class="panel-note">还没有定时计划。设置一个每天/每周的快速扫描即可。</p>';
      } else {
        list.innerHTML = scheduleItems.map((item) => {
          const enabled = Boolean(item.enabled);
          const next = enabled
            ? (item.next_run ? `下一次 ${item.next_run}` : '未计算下一次')
            : '已暂停';
          const last = item.last_run
            ? `上次 ${item.last_run}${item.last_result === 'error' ? ` · 失败：${item.last_error || '未知原因'}` : ''}`
            : '尚未运行';
          return `<div class="schedule-item ${enabled ? '' : 'is-off'}" data-schedule-id="${escapeHtml(item.id)}">
            <div class="schedule-copy">
              <div class="schedule-title">${escapeHtml(item.name || '定时扫描')}</div>
              <div class="schedule-meta">${escapeHtml(scheduleText(item))} · ${escapeHtml(next)}</div>
              <div class="schedule-meta">${escapeHtml(last)}${item.runs ? ` · 已运行 ${item.runs} 次` : ''}</div>
            </div>
            <div class="schedule-actions">
              <button class="btn btn-secondary" type="button" data-schedule-run="${escapeHtml(item.id)}">立即运行</button>
              <button class="btn btn-ghost" type="button" data-schedule-toggle="${escapeHtml(item.id)}">${enabled ? '暂停' : '启用'}</button>
              <button class="btn btn-danger-ghost" type="button" data-schedule-remove="${escapeHtml(item.id)}">删除</button>
            </div>
          </div>`;
        }).join('');
      }
      list.querySelectorAll('[data-schedule-run]').forEach((button) => {
        button.addEventListener('click', () => runScheduleNow(button.dataset.scheduleRun));
      });
      list.querySelectorAll('[data-schedule-toggle]').forEach((button) => {
        button.addEventListener('click', () => toggleSchedule(button.dataset.scheduleToggle));
      });
      list.querySelectorAll('[data-schedule-remove]').forEach((button) => {
        button.addEventListener('click', () => removeSchedule(button.dataset.scheduleRemove));
      });
    }
    renderHistory();
  }

  function renderRemovable(data) {
    const box = $('#removable-list');
    if (!box) return;
    if ($('#removable-auto')) $('#removable-auto').checked = Boolean(data && data.auto_scan);
    const drives = Array.isArray(data && data.drives) ? data.drives : [];
    if (!drives.length) {
      box.innerHTML = '<p class="panel-note">未检测到可移动盘。插入 U 盘/移动硬盘后这里会自动出现。</p>';
      return;
    }
    box.innerHTML = drives.map((drive) => {
      const letter = String(drive.drive || drive.letter || '');
      const label = String(drive.label || '可移动盘');
      const total = Number(drive.total_gb || 0);
      const free = Number(drive.free_gb || 0);
      const space = total ? `剩余 ${free.toFixed(1)} / ${total.toFixed(1)} GB` : '容量未知';
      return `<div class="removable-item">
        <div class="removable-copy">
          <div class="removable-title">${escapeHtml(letter)} <span class="startup-badge">${escapeHtml(label)}</span></div>
          <div class="removable-meta">${escapeHtml(space)} · 可手动扫描或按开关自动扫描</div>
        </div>
        <button class="btn btn-primary" type="button" data-removable-scan="${escapeHtml(letter)}">扫描</button>
        <button class="btn btn-ghost" type="button" data-removable-eject="${escapeHtml(letter)}">安全弹出</button>
      </div>`;
    }).join('');
    box.querySelectorAll('[data-removable-scan]').forEach((button) => {
      button.addEventListener('click', async () => {
        if (state.scanning) { toast('扫描进行中，请先停止当前扫描'); return; }
        addCustomTargets([button.dataset.removableScan]);
        closePanel();
        toast(`开始扫描 ${button.dataset.removableScan}`);
        await startScan();
      });
    });
    box.querySelectorAll('[data-removable-eject]').forEach((button) => {
      button.addEventListener('click', async () => {
        const drive = button.dataset.removableEject;
        if (!await uiConfirm(`安全弹出 ${drive}`,
          '请先保存盘内文件；有程序占用时系统会拒绝。',
          '安全弹出', false)) return;
        try {
          const response = await callApi('removable_eject', drive);
          if (!response || response.ok === false) throw new Error((response && response.error) || '弹出失败');
          toast(response.still_present
            ? '已请求弹出；盘符仍存在，可能仍有文件占用'
            : '已请求安全弹出');
          await loadSchedule();
        } catch (error) {
          toast(`安全弹出失败：${error.message}`);
        }
      });
    });
  }

  function renderExclusions(data) {
    const box = $('#exclusion-list');
    const items = Array.isArray(data && data.items) ? data.items : [];
    if ($('#exclusion-count')) $('#exclusion-count').textContent = String(items.length);
    if (!box) return;
    if (!items.length) {
      box.innerHTML = '<p class="panel-note">还没有排除项。</p>';
      return;
    }
    box.innerHTML = items.map((item) => `<div class="entry">
      <div class="entry-main">
        <div class="entry-title mono">${escapeHtml(item.path || '')}</div>
        <div class="entry-meta">${item.kind === 'dir' ? '目录' : '文件'} · ${escapeHtml(item.created_at || '')}</div>
      </div>
      <button class="btn btn-ghost btn-sm" type="button" data-exclusion-remove="${escapeHtml(item.id)}">移除</button>
    </div>`).join('');
    box.querySelectorAll('[data-exclusion-remove]').forEach((button) => {
      button.addEventListener('click', async () => {
        try {
          const response = await callApi('exclusions_remove', button.dataset.exclusionRemove);
          if (!response || response.ok === false) throw new Error((response && response.error) || '移除失败');
          await loadSchedule();
        } catch (error) {
          toast(`移除失败：${error.message}`);
        }
      });
    });
  }

  async function addExclusion() {
    const input = $('#exclusion-input');
    const value = (input && input.value.trim()) || '';
    if (!value) { toast('请输入要排除的绝对路径'); return; }
    try {
      const response = await callApi('exclusions_add', value);
      if (!response || response.ok === false) throw new Error((response && response.error) || '添加失败');
      if (input) input.value = '';
      toast('已添加扫描排除项');
      await loadSchedule();
    } catch (error) {
      toast(`添加失败：${error.message}`);
    }
  }

  function renderHistory() {
    const box = $('#history-list');
    if (!box) return;
    if (!scheduleHistory.length) {
      box.innerHTML = '<p class="panel-note">还没有扫描历史。完成一次扫描后会在这里出现摘要。</p>';
      return;
    }
    const maxThreats = Math.max(1, ...scheduleHistory.map((row) => {
      const rowStats = row.stats || {};
      return Number(rowStats.malicious || 0) + Number(rowStats.suspicious || 0);
    }));
    box.innerHTML = scheduleHistory.map((row) => {
      const stats = row.stats || {};
      const threats = Number(stats.malicious || 0) + Number(stats.suspicious || 0);
      const width = Math.max(2, Math.round((threats / maxThreats) * 100));
      const source = row.source === 'schedule' ? '定时' : '手动';
      return `<div class="history-item">
        <div class="history-head">
          <span>${escapeHtml(row.finished_at || row.started_at || '—')} · ${escapeHtml(row.profile_label || row.profile || '扫描')} · ${source}</span>
          <span class="mono">${humanDuration(row.duration_s)}</span>
        </div>
        <div class="history-stats">
          <span>扫描 <b>${stats.scanned || 0}</b></span>
          <span>恶意 <b>${stats.malicious || 0}</b></span>
          <span>可疑 <b>${stats.suspicious || 0}</b></span>
          <span>缓存 <b>${stats.cached || 0}</b></span>
          ${threats ? `<span>威胁 <b>${threats}</b></span>` : '<span>无威胁</span>'}
        </div>
        <div class="history-bar"><i style="width:${width}%"></i></div>
      </div>`;
    }).join('');
  }

  async function addSchedule() {
    const name = ($('#schedule-name') && $('#schedule-name').value.trim()) || '';
    const kind = ($('#schedule-kind') && $('#schedule-kind').value) || 'daily';
    const time = ($('#schedule-time') && $('#schedule-time').value) || '09:00';
    const mode = ($('#schedule-mode') && $('#schedule-mode').value) || 'quick';
    const weekdays = kind === 'weekly'
      ? $$('#schedule-weekdays input:checked').map((input) => Number(input.value))
      : [];
    const targets = mode === 'custom'
      ? (($('#schedule-targets') && $('#schedule-targets').value) || '')
        .split(/[;\n]+/).map((item) => item.trim()).filter(Boolean)
      : [];
    if (mode === 'custom' && !targets.length) {
      toast('「指定目录」模式至少填一个路径');
      return;
    }
    try {
      const response = await callApi('schedule_add', { name, kind, time, mode, weekdays, targets });
      if (!response || response.ok === false) throw new Error((response && response.error) || '添加失败');
      if ($('#schedule-name')) $('#schedule-name').value = '';
      toast('计划已添加');
      await loadSchedule();
    } catch (error) {
      toast(`添加计划失败：${error.message}`);
    }
  }

  async function toggleSchedule(id) {
    const item = scheduleItems.find((row) => row.id === id);
    if (!item) return;
    try {
      const response = await callApi('schedule_toggle', id, !item.enabled);
      if (!response || response.ok === false) throw new Error((response && response.error) || '操作失败');
      toast(item.enabled ? '计划已暂停' : '计划已启用');
      await loadSchedule();
    } catch (error) {
      toast(`操作失败：${error.message}`);
    }
  }

  async function removeSchedule(id) {
    const item = scheduleItems.find((row) => row.id === id);
    if (!item) return;
    if (!await uiConfirm('删除计划', `删除计划「${item.name}」？`, '删除', true)) return;
    try {
      const response = await callApi('schedule_remove', id);
      if (!response || response.ok === false) throw new Error((response && response.error) || '删除失败');
      toast('计划已删除');
      await loadSchedule();
    } catch (error) {
      toast(`删除失败：${error.message}`);
    }
  }

  async function runScheduleNow(id) {
    try {
      const response = await callApi('schedule_run_now', id);
      if (!response || response.ok === false) throw new Error((response && response.error) || '启动失败');
      toast('计划已启动，正在返回扫描页');
      closePanel();
      await probeRunningScan();
    } catch (error) {
      toast(`启动失败：${error.message}`);
    }
  }

  async function clearHistory() {
    if (!await uiConfirm('清空扫描历史', '清空全部扫描历史摘要？扫描日志文件不会被删除。', '清空', true)) return;
    try {
      const response = await callApi('scan_history_clear');
      if (!response || response.ok === false) throw new Error((response && response.error) || '清空失败');
      scheduleHistory = [];
      toast('扫描历史已清空');
      await loadSchedule();
    } catch (error) {
      toast(`清空失败：${error.message}`);
    }
  }

  /* ---------------------------------------------------------------- 主动防御（R3） */
  let guardTimer = null;
  let guardRulesLoaded = false;
  let guardRuleEditingId = '';
  let guardControlsSynced = false;
  let guardSnapshot = { details_pending: true };
  let guardRefreshId = 0;
  let guardLoading = false;
  let guardStarting = false;
  let guardStopping = false;
  let r0FileTimer = null;
  let r0FileSnapshot = null;
  let r0FileRead = null;
  let r0FileAction = null;
  let r0FileActionError = '';

  const GUARD_KIND_LABELS = {
    file: '文件', process: '进程', autostart: '自启动', registry: '注册表',
    browser: '浏览器', service: '服务', task: '计划任务', self: '自我保护',
    memory: '内存', system: '系统', prompt: '询问',
  };
  const GUARD_ACTION_LABELS = {
    observed: '观察', quarantined: '已隔离', partial: '部分隔离', suspended: '已挂起',
    terminated: '已终止', cleared: '已清除', removed: '已删除', restored: '已还原', blocked: '已阻止',
    failed: '失败', allowed: '已放行', ask: '待处置', started: '启动', stopped: '停止',
    error: '错误', waiting: '等待', overflow: '溢出重扫', monitoring: '开始监控',
    memory_policy: '策略更新',
    prompt: '询问', decided: '已决定', timeout: '超时', remembered: '已记住', auto: '自动',
    tampered: '诱饵被改写',
  };
  const GUARD_TARGET_LABELS = { file: '文件', registry: '注册表', process: '进程', command: '命令行' };
  const GUARD_NOTIFY_LABELS = { default: '默认通知', fold: '同类折叠通知', log_only: '仅记录不弹通知' };
  const GUARD_ACTION_NAMES = {
    restore: '还原', alert: '只告警', block_new: '禁止新增可执行', quarantine: '隔离',
    suspend: '挂起', terminate: '终止', remove: '移除自启动', delete_service: '删除服务',
    delete_task: '删除计划任务', allow: '信任（不扫描/不处置）',
  };
  // 与 dreamav/guard/rules.py 的 TARGET_ACTIONS 保持一致：R3 不能把不适用的
  // 动作伪装成生效（例如文件规则没有打开前拦截，就没有 block_new）。
  const GUARD_RULE_ACTIONS = {
    file: ['allow', 'alert', 'quarantine'],
    registry: ['allow', 'alert', 'restore'],
    process: ['allow', 'alert'],
  };

  function syncGuardRuleActions() {
    const targetSelect = $('#guard-rule-target');
    const actionSelect = $('#guard-rule-action');
    if (!targetSelect || !actionSelect) return;
    const target = targetSelect.value || 'file';
    const previous = actionSelect.value;
    const actions = GUARD_RULE_ACTIONS[target] || ['alert'];
    actionSelect.replaceChildren(...actions.map((action) => {
      const option = document.createElement('option');
      option.value = action;
      option.textContent = GUARD_ACTION_NAMES[action] || action;
      return option;
    }));
    actionSelect.value = actions.includes(previous) ? previous : 'alert';
  }

  /* ---------------------------------------------------------------- R3 桌面弹窗 */
  // 低级别警告 → 右下角；紧急事件/待处置询问 → 屏幕正中红色弹窗。
  // 桌面窗口由 C# WebView2 宿主绘制；浏览器打开时退回页面内 fixed 元素。
  let guardAlertTimer = null;
  let guardAlertBaselineTs = 0;
  let guardAlertInitialized = false;
  let guardAlertPageBaselineDone = false;
  const guardWarningBuckets = new Map();
  const GUARD_QUIET_KEY = 'dreamav.guardQuiet.v1';
  let guardQuietMode = 'off';
  let guardQuietActive = false;
  let guardQuietSuppressed = 0;
  let guardQuietEnv = null;
  const guardAlertSeen = new Set();
  const guardAlertPromptSeen = new Set();

  function clearPendingGuardWarnings(markSuppressed = false) {
    let cancelled = 0;
    for (const bucket of guardWarningBuckets.values()) {
      clearTimeout(bucket.timer);
      cancelled += Number(bucket.count) || 0;
    }
    guardWarningBuckets.clear();
    if (markSuppressed) guardQuietSuppressed += cancelled;
  }

  function updateGuardQuietStatus() {
    const box = $('#guard-quiet-status');
    if (!box) return;
    const countText = guardQuietSuppressed ? `；已静默 ${guardQuietSuppressed} 条低优先级警告（仍保留在日志）` : '';
    let text;
    if (guardQuietMode === 'off') {
      text = guardQuietSuppressed
        ? `通知正常：免打扰期间曾静默 ${guardQuietSuppressed} 条低优先级警告（已保留日志）。`
        : '通知正常：紧急事件立即提醒，低优先级警告同类折叠。';
    } else if (guardQuietMode === 'manual') {
      text = `手动免打扰中：低优先级警告仅写日志${countText}；待处置询问、恶意/隔离/阻断等紧急事件仍会提醒。`;
    } else if (!guardQuietEnv) {
      text = '自动免打扰已启用：等待检测全屏/游戏/演示/系统勿扰状态…（检测失败时按正常提醒）';
    } else if (guardQuietEnv.ok === false) {
      text = `自动免打扰探测失败，当前按正常提醒：${guardQuietEnv.error || '未知错误'}`;
    } else if (!guardQuietEnv.supported) {
      text = `自动免打扰不可用，当前按正常提醒：${guardQuietEnv.note || '仅支持 Windows'}`;
    } else if (guardQuietEnv.quiet) {
      const proc = guardQuietEnv.foreground_process ? ` · 前台 ${guardQuietEnv.foreground_process}` : '';
      text = `自动免打扰中：${guardQuietEnv.state_label || guardQuietEnv.state || '系统勿扰'}${proc}${countText}；低优先级警告仅写日志，紧急事件仍提醒。`;
    } else {
      const proc = guardQuietEnv.foreground_process ? ` · 前台 ${guardQuietEnv.foreground_process}` : '';
      text = `自动免打扰已启用：当前${guardQuietEnv.state_label || '可接收通知'}${proc}，提醒正常。`;
    }
    box.textContent = text;
  }

  function applyGuardQuietMode(value, { persist = false } = {}) {
    const mode = ['off', 'auto', 'manual'].includes(value) ? value : 'off';
    const changed = mode !== guardQuietMode;
    guardQuietMode = mode;
    if (changed) guardQuietSuppressed = 0;
    if (mode !== 'auto') guardQuietEnv = null;
    if (mode === 'manual') {
      if (!guardQuietActive) clearPendingGuardWarnings(true);
      guardQuietActive = true;
    } else if (mode === 'off') {
      guardQuietActive = false;
    } else {
      // auto：保留上次结果直到本轮环境探测返回，避免闪烁；每次轮询重新计算。
      guardQuietActive = false;
    }
    if (persist) {
      try { localStorage.setItem(GUARD_QUIET_KEY, mode); } catch { /* localStorage 不可用时仅本次生效 */ }
    }
    updateGuardQuietStatus();
    if (mode === 'auto') void pollGuardAlerts();
  }

  const GUARD_URGENT_ACTIONS = new Set([
    'quarantined', 'terminated', 'suspended', 'blocked', 'removed',
    'failed', 'partial', 'ask', 'prompt',
  ]);

  function guardEventKey(event) {
    return [
      Number(event.ts) || 0, event.kind || '', event.action || '',
      event.rule || '', event.path || '', event.prompt_id || '',
    ].join('|');
  }

  function guardAlertLevel(event) {
    if (event.notify_mode === 'log_only') return '';
    const action = String(event.action || '');
    const severity = String(event.severity || '').toLowerCase();
    const verdict = String(event.verdict || '');
    if (event.kind === 'prompt' || GUARD_URGENT_ACTIONS.has(action)) return 'urgent';
    if (verdict === 'malicious') return 'urgent';
    if (event.action === 'detected' && severity === 'critical') return 'urgent';
    if (['critical', 'high', 'medium'].includes(severity)) return 'warning';
    if (verdict === 'suspicious' && action !== 'allowed') return 'warning';
    if (action === 'error') return 'warning';
    return '';
  }

  function guardAlertText(event) {
    const kind = GUARD_KIND_LABELS[event.kind] || event.kind || '事件';
    const action = GUARD_ACTION_LABELS[event.action] || event.action || '发生';
    const parts = [];
    if (event.rule) parts.push(`规则：${event.rule}`);
    if (event.correlation) parts.push(`关联：${event.correlation}`);
    if (event.pid) parts.push(`进程 PID：${event.pid}${event.target_pid ? ` → ${event.target_pid}` : ''}`);
    if (event.path) parts.push(String(event.path));
    if (event.detail) parts.push(String(event.detail));
    return {
      title: `${kind} · ${action}`,
      message: parts.join('\n') || '主动防御发现需要关注的事件',
    };
  }

  function showInPageAlert(packet) {
    const host = $('#desktop-alerts');
    if (!host) return;
    const urgent = packet.level === 'urgent';
    const box = document.createElement('div');
    box.className = `desktop-alert ${urgent ? 'urgent' : 'warning'}`;
    box.setAttribute('role', urgent ? 'alertdialog' : 'status');
    box.setAttribute('aria-live', urgent ? 'assertive' : 'polite');

    const kicker = document.createElement('div');
    kicker.className = 'desktop-alert-kicker';
    kicker.textContent = urgent ? '紧急提醒 · 需要你处置' : '主动防御提醒';

    const icon = document.createElement('span');
    icon.className = 'desktop-alert-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.innerHTML = ICON(urgent ? 'i-shield-alert' : 'i-alert', 'icon');

    const main = document.createElement('div');
    main.className = 'desktop-alert-main';
    const title = document.createElement('div');
    title.className = 'desktop-alert-title';
    title.textContent = packet.title || 'DreamAV 主动防御';
    const body = document.createElement('div');
    body.className = 'desktop-alert-body';
    body.textContent = packet.message || '';
    main.append(kicker, title, body);

    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'desktop-alert-close';
    close.setAttribute('aria-label', '关闭提醒');
    close.innerHTML = ICON('i-close', 'icon icon-12');
    close.addEventListener('click', (event) => {
      event.stopPropagation();
      box.remove();
    });

    const content = document.createElement('div');
    content.className = 'desktop-alert-content';
    content.append(icon, main);
    box.append(content, close);

    if (urgent) {
      const actions = document.createElement('div');
      actions.className = 'desktop-alert-actions';
      const dismiss = document.createElement('button');
      dismiss.type = 'button';
      dismiss.className = 'btn btn-secondary btn-sm';
      dismiss.textContent = '关闭';
      dismiss.addEventListener('click', () => box.remove());
      actions.appendChild(dismiss);
      const details = document.createElement('button');
      details.type = 'button';
      details.className = 'btn btn-ghost btn-sm';
      details.textContent = '查看详情';
      details.addEventListener('click', () => {
        box.remove();
        openPanel('guard');
      });
      actions.appendChild(details);
      for (const item of packet.actions || []) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-primary btn-sm' + (item.action === 'block' || item.action === 'quarantine' || item.action === 'deny' ? ' is-danger' : '');
        button.textContent = item.label || item.action;
        button.addEventListener('click', async () => {
          box.remove();
          await decideGuardPromptFromAlert(packet.promptId, item.action);
        });
        actions.appendChild(button);
      }
      box.appendChild(actions);
    } else {
      const timerBar = document.createElement('span');
      timerBar.className = 'desktop-alert-timer';
      timerBar.setAttribute('aria-hidden', 'true');
      box.appendChild(timerBar);
      setTimeout(() => box.remove(), 8000);
    }
    host.appendChild(box);
  }

  function dispatchDesktopAlert(packet) {
    const bridge = window.chrome && window.chrome.webview;
    if (bridge && typeof bridge.postMessage === 'function') {
      try {
        bridge.postMessage(JSON.stringify(packet));
        return;
      } catch { /* 宿主不可用时退回页面内弹窗 */ }
    }
    showInPageAlert(packet);
  }

  function flushGuardWarning(groupKey) {
    const bucket = guardWarningBuckets.get(groupKey);
    if (!bucket) return;
    guardWarningBuckets.delete(groupKey);
    const packet = { ...bucket.packet };
    if (bucket.count > 1) {
      packet.title = `${packet.title}（${bucket.count} 条同类事件已折叠）`;
      packet.message = `${packet.message}\n…另外 ${bucket.count - 1} 条同类事件已折叠；完整明细可在主动防御日志查看`;
    }
    dispatchDesktopAlert(packet);
  }

  function sendDesktopAlert(payload, options = {}) {
    const packet = {
      type: 'dreamav.alert',
      level: payload.level === 'urgent' ? 'urgent' : 'warning',
      title: String(payload.title || 'DreamAV 主动防御').slice(0, 120),
      message: String(payload.message || '').slice(0, 1200),
      promptId: payload.promptId || '',
      actions: Array.isArray(payload.actions)
        ? payload.actions.slice(0, 4).map((item) => ({
          action: String(item.action || ''),
          label: String(item.label || item.action || '').slice(0, 24),
        }))
        : [],
    };
    if (packet.level === 'urgent') {
      // 紧急事件优先：丢掉还没发出的折叠摘要，避免过时警告干扰处置。
      clearPendingGuardWarnings(false);
      dispatchDesktopAlert(packet);
      return;
    }
    if (options.coalesce) {
      const groupKey = String(options.groupKey || 'guard-warning');
      const folded = options.notifyMode === 'fold';
      const existing = guardWarningBuckets.get(groupKey);
      if (existing) {
        existing.packet = packet;
        existing.count += 1;
      } else {
        const bucket = {
          packet, count: 1, folded,
          timer: setTimeout(() => flushGuardWarning(groupKey), folded ? 5000 : 1200),
        };
        guardWarningBuckets.set(groupKey, bucket);
      }
      return;
    }
    dispatchDesktopAlert(packet);
  }

  async function decideGuardPromptFromAlert(promptId, action, remember = false) {
    if (!promptId || !action) return;
    try {
      const result = await callApi('guard_decide', promptId, action, Boolean(remember));
      if (result?.ok) toast('决定已提交，处置结果见守卫事件');
      else toast(result?.error || '处置未提交');
    } catch (error) {
      toast(`处置失败：${error.message}`);
    }
    if (state.panel === 'guard') loadGuard();
  }

  async function pollGuardAlerts() {
    try {
      const status = await callApi('guard_status');
      if (!status || !status.running) {
        guardAlertInitialized = false;
        return;
      }
      const [eventsResp, promptsResp] = await Promise.all([
        callApi('guard_events', 80),
        callApi('guard_prompts'),
      ]);
      const events = (eventsResp && Array.isArray(eventsResp.events)) ? eventsResp.events : [];
      const prompts = (promptsResp && Array.isArray(promptsResp.prompts)) ? promptsResp.prompts : [];
      let quietNow = guardQuietMode === 'manual';
      if (guardQuietMode === 'auto') {
        try {
          const env = await callApi('notify_environment');
          guardQuietEnv = env && typeof env === 'object' ? env : null;
          quietNow = Boolean(env && env.ok && env.supported && env.quiet);
        } catch (error) {
          guardQuietEnv = { ok: false, error: error.message || String(error) };
          quietNow = false;  // 探测失败 fail-open：不能因探测异常长期静音
        }
      }
      if (quietNow && !guardQuietActive) clearPendingGuardWarnings(true);
      guardQuietActive = quietNow;
      updateGuardQuietStatus();
      if (!guardAlertInitialized) {
        guardAlertInitialized = true;
        if (!guardAlertPageBaselineDone) {
          // 页面刚打开时已有的历史事件不弹窗，但已有的待处置询问仍然要弹。
          guardAlertPageBaselineDone = true;
          guardAlertBaselineTs = events.reduce((max, item) => Math.max(max, Number(item.ts) || 0), 0);
          for (const event of events) guardAlertSeen.add(guardEventKey(event));
        } else {
          // 从「未运行」切到「运行」：只补弹本次启动后产生的事件。
          const startedAt = Number(status.started_at) || 0;
          guardAlertBaselineTs = Math.max(0, startedAt - 1);
        }
      } else if (events.length) {
        let suppressedThisPoll = 0;
        for (const event of events) {
          const ts = Number(event.ts) || 0;
          if (ts <= guardAlertBaselineTs) continue;
          const key = guardEventKey(event);
          if (guardAlertSeen.has(key)) continue;
          guardAlertSeen.add(key);
          const level = guardAlertLevel(event);
          if (!level) continue;
          if (level === 'warning' && guardQuietActive) {
            // 免打扰只抑制低优先级桌面警告；事件已在上方写入 seen，日志/审计未受影响。
            guardQuietSuppressed += 1;
            suppressedThisPoll += 1;
            continue;
          }
          const text = guardAlertText(event);
          const groupKey = [event.kind || '', event.rule || event.correlation || event.action || '', event.action || ''].join('|');
          sendDesktopAlert(
            { level, title: text.title, message: text.message },
            { coalesce: level === 'warning', groupKey, notifyMode: event.notify_mode || 'default' },
          );
        }
        if (suppressedThisPoll) updateGuardQuietStatus();
        guardAlertBaselineTs = Math.max(
          guardAlertBaselineTs,
          ...events.map((item) => Number(item.ts) || 0),
        );
      }
      for (const prompt of prompts) {
        if (!prompt || !prompt.id || guardAlertPromptSeen.has(prompt.id)) continue;
        guardAlertPromptSeen.add(prompt.id);
        sendDesktopAlert({
          level: 'urgent',
          title: prompt.title || '主动防御需要你决定',
          message: [prompt.subject, prompt.detail].filter(Boolean).join('\n') || '发现威胁行为，请选择处置方式',
          promptId: prompt.id,
          actions: (prompt.options || []).map((item) => ({
            action: item.action, label: item.label || item.action,
          })),
        });
      }
      if (guardAlertSeen.size > 600) {
        const keep = new Set(Array.from(guardAlertSeen).slice(-300));
        guardAlertSeen.clear();
        keep.forEach((key) => guardAlertSeen.add(key));
      }
      if (guardAlertPromptSeen.size > 300) {
        guardAlertPromptSeen.clear();
        prompts.forEach((prompt) => {
          if (prompt && prompt.id) guardAlertPromptSeen.add(prompt.id);
        });
      }
    } catch {
      // 监控失败不能影响正常界面；下一次轮询会重试。
    }
  }

  function startGuardAlertMonitor() {
    if (guardAlertTimer) return;
    guardAlertTimer = setInterval(pollGuardAlerts, 2000);
    setTimeout(pollGuardAlerts, 400);
  }

  // 宿主托盘“快速扫描”入口。
  window.__dreamavQuickScan = () => {
    closePanel();
    setMode('quick').then(() => {
      const start = $('#start-scan');
      if (start && !start.disabled) start.click();
      else toast('快速扫描目标还没准备好');
    }).catch((error) => toast(`快速扫描启动失败：${error.message}`));
  };
  // 宿主“查看详情/处置”回调 & 浏览器冒烟测试入口。
  window.__dreamavOpenGuard = () => { openPanel('guard'); };
  window.__dreamavGuardDecide = (promptId, action, remember = false) =>
    decideGuardPromptFromAlert(promptId, action, remember);
  window.__dreamavAlertLevel = guardAlertLevel;
  window.__dreamavAlertTest = (level, title, message, actions) =>
    sendDesktopAlert({ level, title, message, actions });

  function renderR0FileStatus() {
    const status = r0FileSnapshot || {};
    const filter = status.filter || {};
    const counts = status.counts || {};
    const running = Boolean(status.running);
    const starting = Boolean(status.starting) || r0FileAction === 'r0_file_start';
    const stopping = Boolean(status.stopping) || r0FileAction === 'r0_file_stop';
    const connected = running && Boolean(status.connected && filter.available && filter.connected);
    const gate = connected && Boolean(filter.gate_enabled);
    const ready = Boolean(r0Session && status.ok) && !r0FileAction && !starting;
    const editable = ready && connected && !stopping;
    const message = r0FileActionError || status.last_error || status.warmup_error || filter.error;
    const chip = $('#r0-file-state');
    chip.classList.toggle('is-on', connected && !starting && !stopping);
    chip.classList.toggle('is-busy', starting || stopping);
    chip.classList.toggle('is-error', Boolean(message) || (running && !connected));
    chip.classList.toggle('is-off', !running && !starting && !stopping);
    $('#r0-file-state-text').textContent = starting ? '启动中' : stopping ? '停止中'
      : !status.ok ? '状态未确认' : !running ? '未启动'
        : !connected ? '过滤器未连接' : gate ? '执行门控已启用' : '运行中，执行门控关闭';
    $('#r0-filter-status').textContent = !filter.available ? '状态端口不可用'
      : connected ? '已连接' : filter.connected ? '当前会话未连接' : '过滤器在线，broker 未连接';
    $('#r0-file-counts').textContent = status.counts
      ? `放行 ${counts.allowed}，阻止 ${counts.blocked}，扫描 ${counts.scanned}，缓存 ${counts.cache_hits}/${counts.cache_misses}` : '—';
    $('#r0-filter-errors').textContent = filter.available ? `超时 ${filter.timeouts}，错误 ${
      (counts.errors || 0) + filter.broker_errors + filter.invalid_replies + filter.send_errors + filter.name_errors}` : '—';

    const chosen = status.selected_protected_root || '';
    const protectedRoot = filter.protected_root_enabled;
    $('#r0-root-state').textContent = r0FileAction === 'pick-root' ? '等待目录选择'
      : r0FileAction === 'clear-root' ? '解除中'
        : !filter.available || (protectedRoot && (!connected || stopping)) ? '未确认'
          : protectedRoot ? '已启用' : '未启用';
    $('#r0-root-path-row').hidden = !chosen;
    $('#r0-root-path').textContent = chosen;
    $('#r0-root-counts').textContent = filter.available
      ? `${filter.protected_writes_blocked} / ${filter.protected_name_errors}` : '—';
    const errorNode = $('#r0-file-error');
    errorNode.textContent = message || (!r0Session ? '请从 DreamAV 启动界面后再修改 R0 策略。'
      : running ? `引擎预热 ${status.warmup_ms || 0} ms；门控超时 ${status.gate_timeout_ms || 0} ms，异常时放行。` : '—');
    errorNode.classList.toggle('is-error-text', Boolean(message));
    const gateInput = $('#r0-file-gate');
    gateInput.checked = gate;
    gateInput.disabled = !editable;
    $('#r0-file-start').disabled = !ready || stopping || running || Boolean(status.stop_available);
    $('#r0-file-stop').disabled = !ready || Boolean(status.stop_in_progress) || !(running || status.stop_available);
    $('#r0-root-pick').disabled = !editable;
    $('#r0-root-clear').disabled = !editable || !protectedRoot;
    if ($('#r0-protect-self')) $('#r0-protect-self').disabled = !editable;
    if ($('#r0-unprotect-self')) $('#r0-unprotect-self').disabled = !editable;
    renderR0FileEvents(status.events || []);
  }

  function renderR0FileEvents(items) {
    const box = $('#r0-file-events');
    if (!box) return;
    if (!items.length) {
      box.innerHTML = '<p class="panel-note">还没有事件。</p>';
      return;
    }
    box.innerHTML = items.slice(-50).reverse().map((event) => {
      const error = event.verdict === 'error' || event.action === 'error';
      const blocked = event.decision === 'block' || event.action === 'blocked';
      const verdict = error ? 'error' : blocked ? 'malicious' : 'info';
      const label = error ? '错误' : blocked ? '已阻止' : (event.verdict || event.action || '已放行');
      const path = event.path || event.detail || event.error || '—';
      const detail = event.path ? (event.detail || event.error || '') : '';
      return `<div class="guard-event"><span class="g-time">${escapeHtml((event.time || '').slice(11) || '—')}</span>` +
        `<span class="g-badge ${verdict}">${escapeHtml(label)}</span>` +
        `<span class="g-body"><div class="g-path">${escapeHtml(path)}</div>` +
        (detail ? `<div class="g-detail">${escapeHtml(detail)}</div>` : '') +
        `</span></div>`;
    }).join('');
  }

  function loadR0File() {
    if (!r0FileRead) {
      r0FileRead = callApi('r0_file_status').then((status) => {
        r0FileSnapshot = status;
      }).catch((error) => {
        r0FileSnapshot = { last_error: `状态读取失败：${error.message}` };
      }).finally(() => {
        r0FileRead = null;
        renderR0FileStatus();
      });
    }
    return r0FileRead;
  }

  function stopR0FilePolling() {
    if (r0FileTimer) { clearInterval(r0FileTimer); r0FileTimer = null; }
  }

  function startR0FilePolling() {
    stopR0FilePolling();
    r0FileTimer = setInterval(() => {
      if (state.panel === 'guard') loadR0File();
    }, 1500);
  }

  async function changeR0FilePolicy(name, failure, ...args) {
    if (r0FileAction) return;
    r0FileAction = name === 'r0_file_set_protected_root' ? (args[0] ? 'pick-root' : 'clear-root') : name;
    r0FileActionError = '';
    renderR0FileStatus();
    try {
      const response = await callApi(name, ...args);
      if (!response.ok) throw new Error(response.error || '操作未获确认');
      if (response.warning) r0FileActionError = response.warning;
    } catch (error) {
      r0FileActionError = `${failure}：${error.message}`;
    } finally {
      // 写入前发出的轮询不能作为写入后的状态确认。
      await r0FileRead;
      await loadR0File();
      r0FileAction = null;
      renderR0FileStatus();
    }
  }

  function guardModuleText(modules) {
    const labels = {
      file: '文件', autostart: '自启动', process: '进程', memory: '内存', registry: '注册表',
      services: '服务', tasks: '计划任务', hardening: '加固', browser: '浏览器',
      self: '自我保护', self_ppl: 'self-PPL', etw_ti: 'ETW-TI', correlation: '行为关联',
      vulnerable_driver: '漏洞驱动拦截', r0_block: 'R0 阻止',
      r0_registry: 'R0 注册表写前阻断',
      key_process: '关键进程句柄保护', sensitive_action: '敏感动作阻断',
      lateral: '横向渗透防护', bruteforce: '暴破防护',
    };
    const on = Object.keys(labels).filter((key) => modules && modules[key]).map((key) => labels[key]);
    return on.length ? on.join(' / ') : '未启用';
  }

  function renderDecoys(data, running = false) {
    const decoys = data || {};
    const enabled = Boolean(decoys.enabled) && Number(decoys.count || 0) > 0;
    if ($('#guard-decoy-state-text')) {
      $('#guard-decoy-state-text').textContent = enabled ? '已开启' : '未开启';
    }
    if ($('#guard-decoy-state')) {
      $('#guard-decoy-state').classList.toggle('is-on', enabled);
      $('#guard-decoy-state').classList.toggle('is-off', !enabled);
    }
    if ($('#guard-decoy-root')) $('#guard-decoy-root').textContent = decoys.root || '—';
    if ($('#guard-decoy-counts')) {
      $('#guard-decoy-counts').textContent =
        `${decoys.count || 0} / ${decoys.missing || 0} / ${decoys.changed || 0}`;
    }
    if ($('#guard-decoy-alerts')) $('#guard-decoy-alerts').textContent = String(decoys.alerts || 0);
    if ($('#guard-decoy-note')) {
      let note = decoys.note || '开启后自动纳入文件监控。';
      if (!running) note = '请先启动主动防御，再开启勒索诱饵。';
      else if (decoys.missing || decoys.changed) {
        note = `检测到 ${decoys.missing || 0} 个缺失、${decoys.changed || 0} 个被改写；可点「修复诱饵」重建，并检查安全事件。`;
      }
      $('#guard-decoy-note').textContent = note;
    }
    ['#guard-decoy-enable', '#guard-decoy-repair', '#guard-decoy-disable'].forEach((selector) => {
      const button = $(selector);
      if (button) button.disabled = !running;
    });
  }

  function memoryBackendLabel(mem, running = false) {
    const kernel = (mem && mem.kernel) || {};
    if (mem && mem.backend === 'kernel') {
      const version = kernel.driver_version_text ? ` ${kernel.driver_version_text}` : '';
      return `内核驱动${version}`;
    }
    if (mem && mem.backend === 'user') {
      const reason = mem.fallback_reason ? ` · ${mem.fallback_reason}` : '';
      return `用户态回退${reason}`;
    }
    return running ? '检测中…' : '未启动';
  }

  function renderMemoryStatus(status, running = false) {
    const mem = (status && status.memory) || {};
    const enabled = Boolean(mem.enabled || (status && status.modules && status.modules.memory));
    const active = enabled && Boolean(mem.running || running);
    const sensitivity = { low: '低', medium: '适中', high: '高' }[mem.sensitivity] || '—';
    const summary = $('#memory-summary');
    if (summary) {
      summary.textContent = !enabled ? '未开启' : active ? `防护中 · ${sensitivity}` : '已配置 · 未启动';
      summary.classList.toggle('is-warn', Boolean(mem.error));
    }
    const backend = $('#memory-backend');
    if (backend) {
      backend.textContent = memoryBackendLabel(mem, active);
      backend.style.color = mem.backend === 'user' ? '#b54708' : '';
      const kernel = mem.kernel || {};
      const bits = [];
      if (kernel.scanner_version) bits.push(`scanner v${kernel.scanner_version}`);
      if (kernel.last_scan_elapsed_ms) bits.push(`最近 ${kernel.last_scan_elapsed_ms}ms`);
      if (mem.fallback_reason) bits.push(mem.fallback_reason);
      backend.title = bits.join(' · ');
    }
    const last = $('#memory-last');
    if (last) {
      const counts = mem.counts || {};
      const when = mem.last_scan_at ? new Date(mem.last_scan_at * 1000).toLocaleString() : '—';
      last.textContent = `${when} · 扫描 ${mem.scans || 0} 次 / 命中 ${mem.findings || 0}` +
        ` · 清除 ${counts.cleared || 0} / 隔离备份 ${counts.quarantined || 0}` +
        `${mem.error ? ` · ${mem.error}` : ''}`;
      last.style.color = mem.error ? '#b54708' : '';
    }
    const save = $('#memory-save');
    if (save) {
      save.disabled = !running;
      save.title = running ? '保存并应用内存防护策略' : '启动主动防御后保存；当前设置会在下次启动时提交';
    }
  }

  function renderMemoryEvents(items) {
    const box = $('#memory-results');
    if (!box) return;
    const rows = (Array.isArray(items) ? items : [])
      .filter((item) => item && item.kind === 'memory').slice(-50).reverse();
    if (!rows.length) {
      box.innerHTML = '<p class="panel-note">还没有内存防护事件。</p>';
      return;
    }
    box.innerHTML = rows.map((item) => {
      const action = GUARD_ACTION_LABELS[item.action] || item.action || '事件';
      const sev = String(item.severity || 'info');
      const cls = item.verdict === 'malicious' || item.action === 'failed' ? 'is-warn' : '';
      const address = item.memory_address ? ` · ${escapeHtml(item.memory_address)}` : '';
      const pid = item.pid ? `PID ${escapeHtml(item.pid)}` : '';
      return `<div class="entry">
        <div class="entry-main">
          <div class="entry-title">${escapeHtml(item.name || item.path || '内存防护')}
            <span class="startup-badge ${cls}">${escapeHtml(action)}</span>
          </div>
          <div class="entry-sub mono">${pid}${address} · ${escapeHtml(item.signature || '')}</div>
          <div class="entry-meta">${escapeHtml(item.detail || '')}${sev !== 'info' ? ` · ${escapeHtml(sev)}` : ''}</div>
        </div>
      </div>`;
    }).join('');
  }

  async function saveMemoryPolicy() {
    const enabled = Boolean($('#memory-enabled') && $('#memory-enabled').checked);
    const action = ($('#memory-action') && $('#memory-action').value) || 'record';
    const options = {
      enabled,
      sensitivity: ($('#memory-sensitivity') && $('#memory-sensitivity').value) || 'medium',
      action,
      quarantine_backup: Boolean($('#memory-quarantine') && $('#memory-quarantine').checked),
    };
    if (enabled && action === 'auto') {
      const ok = await secureConfirm('开启内存自动清除',
        '命中高置信内存注入线索时会结束对应进程，并可按勾选备份进程映像。JIT/无文件业务程序可能被误伤；确认开启？',
        '开启自动处理', true);
      if (!ok) return;
    }
    if (!enabled) {
      const ok = await secureConfirm('关闭内存防护', '关闭后不再周期检查进程内存。确认关闭？', '关闭', true);
      if (!ok) return;
    }
    try {
      const response = await callApi('guard_memory_configure', options);
      if (!response || response.ok !== true) throw new Error(response?.error || '保存失败');
      if (response.persist_error) toast(`内存防护已应用，但策略保存失败：${response.persist_error}`);
      else toast(enabled ? '内存防护已保存并应用' : '内存防护已关闭');
      await loadGuard();
    } catch (error) {
      toast(`内存防护保存失败：${error.message}`);
    }
  }

  async function runMemoryScan(deep = false) {
    const box = $('#memory-results');
    if (box) box.innerHTML = '<p class="panel-note">正在检查进程私有可执行内存…</p>';
    try {
      const data = await callApi('memory_scan', deep, 0, false, true);
      if (!data || data.ok === false) throw new Error((data && data.error) || '检查失败');
      const findings = Array.isArray(data.findings) ? data.findings : [];
      const backend = data.backend === 'kernel' ? '内核驱动' : '用户态回退';
      if ($('#memory-summary')) {
        $('#memory-summary').textContent = findings.length
          ? `${findings.length} 条线索`
          : `已查 ${data.scanned_processes || 0} 个进程`;
        $('#memory-summary').classList.toggle('is-warn', findings.length > 0);
      }
      if ($('#memory-backend')) {
        $('#memory-backend').textContent = backend;
        $('#memory-backend').style.color = data.backend === 'user' ? '#b54708' : '';
        $('#memory-backend').title = data.fallback_reason || '';
      }
      if (!box) return;
      if (!findings.length) {
        box.innerHTML = `<p class="panel-note">未发现私有可执行内存中的 MZ/PE 头（${escapeHtml(backend)}；已查 ${data.scanned_processes || 0} 个进程，拒绝访问 ${data.denied || 0} 个；${data.elapsed_ms || 0}ms）。</p>`;
        return;
      }
      box.innerHTML = findings.map((item) => `<div class="entry">
        <div class="entry-main">
          <div class="entry-title">${escapeHtml(item.name || '未知进程')} <span class="startup-badge ${item.confidence === 'high' ? 'is-warn' : ''}">${escapeHtml(item.signature)}</span></div>
          <div class="entry-sub mono">PID ${item.pid} · ${escapeHtml(item.protection)} · ${humanSize(item.size)} · 0x${Number(item.address || 0).toString(16)}${item.model_score != null ? ` · CNN ${Number(item.model_score).toFixed(3)}` : ''}</div>
          <div class="entry-meta">${escapeHtml(item.note || '')}${item.path ? ` · ${escapeHtml(item.path)}` : ''}${item.model_note ? ` · ${escapeHtml(item.model_note)}` : ''} · ${escapeHtml(backend)}</div>
        </div>
      </div>`).join('');
    } catch (error) {
      if (box) box.innerHTML = `<p class="panel-note">检查失败：${escapeHtml(error.message)}</p>`;
      toast(`内存检查失败：${error.message}`);
    }
  }

  async function loadNetwork() {
    const box = $('#net-results');
    const button = $('#net-refresh');
    if (box) box.innerHTML = '<p class="panel-note">正在读取连接…</p>';
    if ($('#net-summary')) $('#net-summary').dataset.base = '';
    if (button) button.disabled = true;
    try {
      const data = await callApi('network_connections', 200, false, true);
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取失败');
      const rows = Array.isArray(data.connections) ? data.connections : [];
      if ($('#net-summary')) {
        $('#net-summary').textContent = `共 ${data.total || 0} 条${data.truncated ? '（已截断）' : ''}，显示 ${rows.length} 条`;
      }
      if (!box) return;
      if (!rows.length) {
        box.innerHTML = '<p class="panel-note">没有可显示的外联连接。</p>';
        return;
      }
      box.innerHTML = rows.map((item) => `<div class="entry net-entry" data-net-text="${escapeHtml([item.process, item.pid, item.remote].join(' '))}">
        <div class="entry-main">
          <div class="entry-title">${escapeHtml(item.process || '未知进程')} <span class="startup-badge">${escapeHtml(item.status)}</span>${item.trusted_publisher
            ? '<span class="startup-badge is-ok">白名单签名</span>'
            : item.user_writable
              ? '<span class="startup-badge is-warn">用户可写路径</span>'
              : ['ok', 'valid'].includes(item.signature_status)
                ? '<span class="startup-badge is-ok">已签名</span>'
                : item.signature_status === 'unsigned'
                  ? '<span class="startup-badge is-warn">未签名</span>'
                  : item.signature_status && item.signature_status !== 'unknown'
                    ? '<span class="startup-badge is-warn">未验证签名</span>'
                    : ''}</div>
          <div class="entry-sub mono">PID ${item.pid || '—'} · ${escapeHtml(item.type || 'TCP')} ${escapeHtml(item.family || '')} · ${escapeHtml(item.local || '')} → ${escapeHtml(item.remote || '')}</div>
          <div class="entry-meta">${item.exe ? escapeHtml(item.exe) : '路径不可见（权限不足）'}${item.publisher ? ` · ${escapeHtml(item.publisher)}` : ''}</div>
        </div>
        <div class="net-actions">
          ${item.exe ? `<button class="btn btn-ghost btn-sm" type="button" data-net-open="${escapeHtml(item.exe)}">定位</button>` : ''}
          ${item.pid ? `<button class="btn btn-danger-ghost btn-sm" type="button" data-net-kill="${item.pid}" data-net-name="${escapeHtml(item.process || '')}" data-net-exe="${escapeHtml(item.exe || '')}">结束进程</button>` : ''}
        </div>
      </div>`).join('');
      box.querySelectorAll('[data-net-open]').forEach((button) => {
        button.addEventListener('click', async () => {
          try {
            const response = await callApi('open_path', button.dataset.netOpen);
            if (response && response.ok === false) throw new Error(response.error || '打开失败');
          } catch (error) {
            toast(`打开位置失败：${error.message}`);
          }
        });
      });
      applyNetFilter();
      box.querySelectorAll('[data-net-kill]').forEach((button) => {
        button.addEventListener('click', async () => {
          const pid = Number(button.dataset.netKill);
          const processName = button.dataset.netName || '该进程';
          if (!pid) return;
          if (!await uiConfirm('结束进程',
            `结束 ${processName}（PID ${pid}）？\n这会中断该进程的所有工作，且不会自动恢复。请确认不是系统关键进程。`,
            '结束进程', true)) return;
          button.disabled = true;
          try {
            const response = await callApi('network_terminate', pid, processName, button.dataset.netExe || '');
            if (!response || response.ok === false) throw new Error((response && response.error) || '结束失败');
            toast(`已结束 ${response.name || processName}（PID ${pid}）`);
            await loadNetwork();
          } catch (error) {
            button.disabled = false;
            toast(`结束进程失败：${error.message}`);
          }
        });
      });
    } catch (error) {
      if ($('#net-summary')) $('#net-summary').textContent = '读取失败';
      if (box) box.innerHTML = `<p class="panel-note">读取失败：${escapeHtml(error.message)}</p>`;
    } finally {
      if (button) button.disabled = false;
    }
  }

  async function exportNetwork() {
    try {
      const response = await callApi('network_export');
      if (!response || response.ok === false) throw new Error((response && response.error) || '导出失败');
      toast(`已导出 ${response.count || 0} 条网络连接：${response.path || ''}`);
    } catch (error) {
      toast(`导出网络连接失败：${error.message}`);
    }
  }

  function applyNetFilter() {
    const needle = String(($('#net-filter') && $('#net-filter').value) || '').trim().toLowerCase();
    let shown = 0;
    $$('#net-results .net-entry').forEach((row) => {
      const match = !needle || String(row.dataset.netText || '').toLowerCase().includes(needle);
      row.hidden = !match;
      if (match) shown += 1;
    });
    if ($('#net-summary') && needle && !$('#net-summary').dataset.base) {
      $('#net-summary').dataset.base = $('#net-summary').textContent;
    }
    if ($('#net-summary') && needle) {
      $('#net-summary').textContent = `${$('#net-summary').dataset.base || ''} · 筛选 ${shown}`;
    } else if ($('#net-summary') && $('#net-summary').dataset.base) {
      $('#net-summary').textContent = $('#net-summary').dataset.base;
    }
  }

  function startNetAutoRefresh() {
    if (state.netTimer) clearInterval(state.netTimer);
    state.netTimer = setInterval(() => {
      if (state.panel === 'guard' && $('#net-auto') && $('#net-auto').checked) {
        void loadNetwork();
      }
    }, 5000);
  }

  function renderGuardStatus() {
    const status = guardSnapshot;
    const unknown = typeof status.running !== 'boolean';
    const failure = [status.shutdown_error, status.wesp_stop_error].filter(Boolean).join('；');
    const stopping = guardStopping || status.stopping || status.retry_stop;
    const starting = guardStarting || status.starting;
    const running = status.running && !starting && !stopping;
    const phase = failure ? '清理未确认' : stopping ? '停止中' : starting ? '启动中'
      : unknown ? '状态未确认' : running ? '运行中' : '未启动';
    $('#guard-state-text').textContent = phase;
    $('#guard-state').classList.toggle('is-on', Boolean(running && !failure));
    $('#guard-running').textContent = running && !failure
      ? `是（${status.mode === 'protect' ? '防护' : '监控'}）` : phase;
    $('#guard-start').disabled = Boolean(unknown || running || starting || stopping || failure);
    $('#guard-stop').disabled = guardStopping || !(unknown || running || starting || stopping || failure);
    $('#guard-stop').textContent = !guardStopping && (stopping || failure) ? '重试停止' : '停止';
    const note = $('#guard-note');
    if (failure) note.textContent = `清理未确认：${failure}`;
    else if (stopping) note.textContent = '已请求停止，正在确认后台监控、处置或 WESP 已退出。';
    else if (starting) note.textContent = '正在启动主动防御。';
    else if (unknown) note.textContent = status.error || '正在读取主动防御状态。';
    else if (status.details_pending) note.textContent = '详细状态暂不可用，等待刷新。';
    else if (running) {
      const ti = status.threat_intel || {};
      const corr = status.correlation || {};
      const tiText = ti.active
        ? `ETW-TI 活动（${Number(ti.events) || 0} 条告警）`
        : (ti.enabled ? 'ETW-TI 不可用' : 'ETW-TI 关闭');
      const corrText = Number(corr.detections) > 0
        ? `行为关联 ${Number(corr.detections)} 条判定` : '';
      const extra = [];
      const drv = status.vulnerable_driver || {};
      if (drv.enabled) {
        extra.push(drv.supported
          ? `驱动拦截 ${Number(drv.block_count) || 0} 条名单`
          : '驱动拦截不可用');
      }
      if (status.r0_block?.enabled) {
        extra.push(`R0 阻止 ${Number(status.r0_block.count) || 0} 个映像`);
      }
      if (status.lateral?.active) {
        extra.push(`横向检测 ${Number(status.lateral.detections) || 0} 条`);
      }
      if (status.bruteforce?.active) {
        extra.push(`暴破检测 ${Number(status.bruteforce.detections) || 0} 条`);
      }
      const extraText = extra.length ? `；${extra.join('；')}` : '';
      note.textContent = `运行中：${guardModuleText(status.modules)}；加固 ${status.hardening}；${tiText}${corrText ? `；${corrText}` : ''}${extraText}；磁盘事件日志 ${status.log_path || '—'}`;
    }
    else note.textContent = '未启动。protect 模式会真实隔离文件、回滚注册表；进程仅告警，请确认后再开启。';
    renderMemoryStatus(status, running);
    if (status?.rules?.policy) renderGuardRulePolicy(status.rules.policy);
    if (starting || stopping) $('#guard-prompts').textContent = '启停期间不提交处置决定。';
    if (status.details_pending || unknown) {
      for (const selector of ['#guard-scanned', '#guard-mal', '#guard-actioned', '#guard-modules',
        '#guard-policy', '#guard-queue', '#guard-perf', '#guard-watchers', '#guard-warnings',
        '#guard-log', '#guard-log-stat', '#guard-pending-count', '#guard-decoy-root', '#guard-decoy-counts',
        '#guard-decoy-alerts', '#guard-decoy-state-text', '#guard-decoy-note', '#guard-r0', '#guard-admin']) {
        $(selector).textContent = '—';
      }
      for (const selector of ['#guard-decoy-enable', '#guard-decoy-repair', '#guard-decoy-disable']) {
        $(selector).disabled = true;
      }
      $('#guard-prompts').textContent = '等待主动防御状态确认。';
      return;
    }
    renderDecoys(status.decoys, running);
    if ($('#guard-r0')) {
      const r0 = (status && status.r0) || {};
      if (r0.available) {
        const allow = Number(r0.allowed_processes || 0);
        $('#guard-r0').textContent = `已加载（${r0.mode === 'block' ? '阻止' : '监测'}` +
          `${allow ? ` · allow ${allow}` : ''}）`;
        $('#guard-r0').style.color = r0.mode === 'block' ? '#b54708' : '';
      } else {
        $('#guard-r0').textContent = '未加载（可选内核驱动）';
        $('#guard-r0').style.color = '#667085';
      }
    }
    if ($('#guard-admin')) {
      const admin = (status && status.admin) || {};
      $('#guard-admin').textContent = admin.elevated ? '是' : '否（HKLM 修改/服务删除受限）';
      $('#guard-admin').style.color = admin.elevated ? '' : '#b54708';
    }
    const counts = (status && status.counts) || {};
    if ($('#guard-scanned')) $('#guard-scanned').textContent = counts.scanned || 0;
    if ($('#guard-mal')) $('#guard-mal').textContent = `${counts.malicious || 0} / ${counts.suspicious || 0}`;
    if ($('#guard-actioned')) {
      $('#guard-actioned').textContent =
        `隔离 ${counts.quarantined || 0} · 还原 ${counts.restored || 0} · 删项 ${counts.removed || 0}`;
    }
    if ($('#guard-modules')) $('#guard-modules').textContent = guardModuleText(status && status.modules);
    if ($('#guard-policy')) {
      const hardening = { off: '关闭', alert: '只告警', restore: '自动回滚' }[status && status.hardening] || '—';
      $('#guard-policy').textContent = `${hardening} / ${status && status.ask ? '弹窗询问' : '自动处置'}`;
    }
    const scan = (status && status.scan) || {};
    if ($('#guard-queue')) {
      $('#guard-queue').textContent = `${scan.queue || 0} 待扫 / 缓存命中 ${(scan.counts || {}).cache_hits || 0} 次`;
    }
    const perf = (status && status.performance) || {};
    if ($('#guard-perf')) {
      $('#guard-perf').textContent = `CPU ${perf.cpu_percent || 0}% · 内存 ${perf.rss_mb || 0} MB · 线程 ${perf.threads || 0}`;
    }
    const watchers = (status && status.watchers) || {};
    const fileWatch = watchers.file || {};
    const regWatch = watchers.registry || {};
    if ($('#guard-watchers')) {
      const roots = (fileWatch.roots || []).length;
      const degraded = Object.keys(fileWatch.degraded || {}).length;
      const process = watchers.process || {};
      $('#guard-watchers').textContent =
        `文件 ${roots} 根${degraded ? ` / 降级 ${degraded}` : ''} · 注册表 ${regWatch.active || 0}/${regWatch.keys || 0}` +
        ` · 进程每 ${process.interval || '—'}s`;
    }
    if ($('#guard-warnings')) {
      const warnings = (status && status.warnings) || [];
      $('#guard-warnings').textContent = warnings.length ? warnings.join('；') : '无';
      $('#guard-warnings').style.color = warnings.length ? '#b54708' : '';
    }
    if ($('#guard-log') && status && status.log_path) $('#guard-log').textContent = status.log_path;
    if ($('#guard-log-stat')) {
      const audit = (status && status.audit) || {};
      const mode = { important: '仅安全相关', all: '全部事件', off: '不写盘' }[audit.log_mode] || audit.log_mode || '—';
      $('#guard-log-stat').textContent = audit.log_mode
        ? `${mode} · 已写 ${audit.log_lines || 0} 条 / 待写 ${audit.log_pending || 0} / 过滤 ${audit.log_filtered || 0} · ${((audit.log_size || 0) / 1024 / 1024).toFixed(1)} MB`
        : '—';
    }
    if ($('#guard-pending-count')) $('#guard-pending-count').textContent = status.prompts?.pending || 0;
    if (running && !guardControlsSynced) syncGuardControls(status);
  }

  function syncGuardControls(status) {
    const set = (selector, value) => { const el = $(selector); if (el && value !== undefined) el.value = value; };
    const check = (selector, value) => { const el = $(selector); if (el) el.checked = Boolean(value); };
    if (status && status.modules) {
      check('#guard-file', status.modules.file);
      check('#guard-autostart', status.modules.autostart);
      check('#guard-process', status.modules.process);
      check('#guard-registry', status.modules.registry);
      check('#guard-services', status.modules.services);
      check('#guard-tasks', status.modules.tasks);
      check('#guard-browser', status.modules.browser);
      check('#guard-self', status.modules.self);
    }
    set('#guard-mode', status && status.mode);
    set('#guard-hardening', status && status.hardening);
    set('#guard-log-events', status && status.audit_mode);
    check('#guard-ask', status && status.ask);
    check('#guard-system', status && status.include_system_processes);
    check('#guard-behavior', !status?.behavior || status.behavior.enabled);
    check('#guard-self-ppl', !status?.self_ppl || status.self_ppl.enabled);
    check('#guard-etw-ti', !status?.threat_intel || status.threat_intel.enabled);
    check('#guard-vulnerable-driver', !!status?.vulnerable_driver?.enabled);
    check('#guard-r0-block', !!status?.r0_block?.enabled);
    check('#guard-r0-registry', !!status?.r0_registry?.enabled);
    check('#guard-key-process', !!status?.key_process_protection?.enabled);
    check('#guard-lateral', !!status?.lateral?.enabled);
    check('#guard-lateral-block', !!status?.lateral?.block);
    check('#guard-bruteforce', !!status?.bruteforce?.enabled);
    check('#guard-bruteforce-block', !!status?.bruteforce?.block);
    set('#guard-behavior-action', status?.behavior?.action || 'alert');
    set('#guard-sensitive-action', status?.sensitive_action?.action || 'alert');
    const memory = status?.memory || {};
    check('#memory-enabled', memory.enabled ?? status?.modules?.memory);
    set('#memory-sensitivity', memory.sensitivity || 'medium');
    set('#memory-action', memory.action || 'auto');
    check('#memory-quarantine', memory.quarantine_backup !== false);
    guardControlsSynced = true;
  }

  function activeTemporaryBlockIps() {
    const ips = new Set();
    const status = guardSnapshot || {};
    for (const item of ((status.lateral && status.lateral.blocked_ips) || [])) {
      const ip = typeof item === 'string' ? item : (item && item.ip);
      if (ip) ips.add(String(ip));
    }
    for (const ip of ((status.bruteforce && status.bruteforce.blocked_ips) || [])) {
      if (typeof ip === 'string' && ip) ips.add(ip);
    }
    return ips;
  }

  async function releaseGuardTempBlock(ip) {
    if (!ip) return;
    if (!await secureConfirm('解除临时 IP 封禁',
      `即将解除主动防御对 ${ip} 的临时入站封禁，并清理其短时计数/冷却。\n\n仅影响 Guard 记录的临时封禁，不影响手工 WFP/网络控制规则；再次触发规则可能重新封禁。`,
      '解除封禁', true)) return;
    try {
      const response = await callApi('guard_release_temp_block', ip);
      if (!response || !response.ok) { toast((response && response.error) || '解除临时封禁失败'); return; }
      toast(response.already_released ? `临时封禁 ${ip} 已解除` : `已解除临时封禁 ${ip}`);
      await loadGuard();
    } catch (error) {
      toast(`解除临时封禁失败：${error.message || error}`);
    }
  }

  function renderGuardEvents(items) {
    const box = $('#guard-events');
    if (!box) return;
    const filter = ($('#guard-filter') && $('#guard-filter').value) || '';
    const query = ($('#guard-event-search') && $('#guard-event-search').value || '').trim().toLowerCase();
    const terms = query.split(/\s+/).filter(Boolean);
    const all = items || [];
    const list = all.filter((event) => {
      if (filter && event.kind !== filter) return false;
      if (!terms.length) return true;
      let haystack = '';
      try { haystack = JSON.stringify(event).toLowerCase(); } catch { haystack = String(event.detail || '').toLowerCase(); }
      return terms.every((term) => haystack.includes(term));
    });
    const count = $('#guard-event-count');
    if (count) count.textContent = (filter || terms.length) ? `匹配 ${list.length} / ${all.length}` : `${all.length} 条`;
    const activeBlockIps = activeTemporaryBlockIps();
    if (!list.length) {
      box.innerHTML = all.length
        ? '<p class="panel-note">没有匹配当前搜索/筛选条件的事件。</p>'
        : '<p class="panel-note">还没有事件。</p>';
      return;
    }
    box.innerHTML = list.slice(-200).map((event) => {
      const verdict = String(event.verdict || 'info');
      const severity = String(event.severity || 'info');
      const severityText = { critical: '严重', high: '高危', medium: '中危', low: '低危' }[severity] || '';
      let cls = verdict === 'malicious' || verdict === 'error' ? 'malicious'
        : verdict === 'suspicious' ? 'suspicious' : 'info';
      const kind = GUARD_KIND_LABELS[event.kind] || event.kind || '—';
      const action = GUARD_ACTION_LABELS[event.action] || event.action || '';
      const subject = [event.path, event.name && `进程 ${event.name}${event.pid ? ` (PID ${event.pid})` : ''}`,
        event.target_pid && `目标 PID ${event.target_pid}`].filter(Boolean).join(' · ');
      const pathText = subject || event.detail || '';
      const details = [event.detail, event.rule && `规则 ${event.rule}`, event.correlation && `关联 ${event.correlation}`,
        event.operation && `操作 ${event.operation}`, event.technique && `ATT&CK ${event.technique}`,
        event.source && `来源 ${event.source}`, Array.isArray(event.steps) && event.steps.length && `步骤 ${event.steps.join(' → ')}`]
        .filter(Boolean).join(' · ');
      const score = event.score ? ` · ${Number(event.score).toFixed(2)}` : '';
      const confidenceText = verdict === 'malicious' ? '恶意判定' : verdict === 'suspicious' ? '可疑判定'
        : verdict === 'error' ? '错误' : '观察';
      const rule = (state.guardRules || []).find((item) => item.id === event.rule && item.source === 'user');
      let ruleActions = '';
      if (rule) {
        const ruleId = escapeHtml(rule.id);
        const mode = rule.notify_mode || 'default';
        if (rule.enabled === false) {
          ruleActions = `<div class="g-rule-actions"><span class="g-rule-hint">自定义规则「${escapeHtml(rule.name || rule.id)}」已停用，后续命中不再告警或处置。</span></div>`;
        } else {
          const buttons = [];
          if (mode !== 'log_only') buttons.push(`<button class="btn btn-ghost btn-sm" type="button" data-rule-quick="log_only" data-rule-id="${ruleId}" title="保留检测/处置与日志，只关闭此规则的桌面弹窗">仅记录此规则</button>`);
          if (mode !== 'fold') buttons.push(`<button class="btn btn-ghost btn-sm" type="button" data-rule-quick="fold" data-rule-id="${ruleId}" title="同一规则的告警聚合为一条摘要">折叠通知</button>`);
          if (mode !== 'default') buttons.push(`<button class="btn btn-ghost btn-sm" type="button" data-rule-quick="default" data-rule-id="${ruleId}" title="恢复此规则的默认弹窗">默认通知</button>`);
          buttons.push(`<button class="btn btn-ghost btn-sm g-rule-disable" type="button" data-rule-quick="disable" data-rule-id="${ruleId}" title="停用整条规则；之后不再检测或处置此规则">停用规则</button>`);
          ruleActions = `<div class="g-rule-actions"><span class="g-rule-hint">事件来自自定义规则「${escapeHtml(rule.name || rule.id)}」 · 当前${escapeHtml(GUARD_NOTIFY_LABELS[mode] || mode)}</span>${buttons.join('')}</div>`;
        }
      }
      let tempBlockActions = '';
      if (event.kind === 'network' && event.action === 'blocked' && event.ip
          && (event.rule === 'lateral.block_ip' || event.source === 'bruteforce')
          && activeBlockIps.has(String(event.ip))) {
        tempBlockActions = `<div class="g-rule-actions"><span class="g-rule-hint">主动防御临时封禁中（来源 IP ${escapeHtml(String(event.ip))}）</span>` +
          `<button class="btn btn-ghost btn-sm g-rule-disable" type="button" data-release-temp-ip="${escapeHtml(String(event.ip))}" title="仅解除 Guard 记录的临时封禁；不影响手工 WFP/网络控制规则">解除临时封禁</button></div>`;
      }
      return `<div class="guard-event">` +
        `<span class="g-time">${escapeHtml((event.time || '').slice(11) || '—')}</span>` +
        `<span class="g-badge ${cls}">${escapeHtml(`${kind} ${action} · ${confidenceText}${severityText ? ' · 严重度 ' + severityText : ''}`)}</span>` +
        `<span class="g-body"><div class="g-path">${escapeHtml(pathText)}</div>` +
        (details ? `<div class="g-detail">${escapeHtml(details + score)}</div>` : '') +
        ruleActions + tempBlockActions + `</span></div>`;
    }).join('');
    box.querySelectorAll('[data-rule-quick]').forEach((button) => {
      button.addEventListener('click', (event) => {
        event.preventDefault();
        event.stopPropagation();
        void quickGuardRuleAction(button.dataset.ruleId, button.dataset.ruleQuick);
      });
    });
    box.querySelectorAll('[data-release-temp-ip]').forEach((button) => {
      button.addEventListener('click', (event) => {
        event.preventDefault();
        event.stopPropagation();
        void releaseGuardTempBlock(button.dataset.releaseTempIp);
      });
    });
  }

  async function quickGuardRuleAction(ruleId, mode) {
    const rule = (state.guardRules || []).find((item) => item.id === ruleId && item.source === 'user');
    if (!rule) { toast('只有可编辑的自定义规则支持此操作'); return; }
    let fields;
    let successText;
    if (mode === 'disable') {
      if (!await secureConfirm('停用自定义规则',
        `停用「${rule.name || rule.id}」后，后续命中将不再检测、告警或处置；已有规则文件仍保留，可在规则列表重新启用。`, '停用规则', true)) return;
      fields = { enabled: false };
      successText = '自定义规则已停用';
    } else if (['default', 'fold', 'log_only'].includes(mode)) {
      fields = { notify_mode: mode };
      successText = mode === 'log_only' ? '此规则已设为仅记录：检测/处置不变，后续只写入事件日志'
        : mode === 'fold' ? '此规则已设为同类折叠通知' : '此规则已恢复默认通知';
    } else {
      return;
    }
    try {
      const response = await callApi('guard_rule_update', ruleId, fields);
      if (!response || !response.ok) { toast((response && response.error) || '更新规则失败'); return; }
      toast(successText);
      await refreshGuardRules();
      renderGuardEvents(state.guardEvents || []);
    } catch (error) {
      toast(`更新规则失败：${error.message || error}`);
    }
  }

  function renderGuardPrompts(items) {
    const box = $('#guard-prompts');
    if (!box) return;
    if (!items || !items.length) {
      box.innerHTML = '<p class="panel-note">没有待处理事件。</p>';
      if ($('#guard-pending-count')) $('#guard-pending-count').textContent = '0';
      return;
    }
    if ($('#guard-pending-count')) $('#guard-pending-count').textContent = String(items.length);
    box.innerHTML = items.map((prompt) => {
      const options = (prompt.options || []).map((option) =>
        `<button class="btn btn-sm ${option.action === prompt.default ? 'btn-primary' : 'btn-secondary'}" ` +
        `type="button" data-guard-prompt="${escapeHtml(prompt.id)}" data-action="${escapeHtml(option.action)}">` +
        `${escapeHtml(option.label || GUARD_ACTION_NAMES[option.action] || option.action)}</button>`
      ).join('');
      return `<div class="guard-prompt" data-prompt="${escapeHtml(prompt.id)}">` +
        `<div class="prompt-title">${escapeHtml(prompt.title || '待处理事件')}` +
        ` <span class="guard-tag warn">${prompt.remaining_s || 0}s</span></div>` +
        `<div class="prompt-subject">${escapeHtml(prompt.subject || '')}</div>` +
        `<div class="prompt-detail">${escapeHtml(prompt.detail || '')}</div>` +
        `<div class="prompt-actions">${options}` +
        `<label class="check"><input type="checkbox" class="guard-remember" /> <span>记住选择</span></label>` +
        `</div></div>`;
    }).join('');
    box.querySelectorAll('[data-guard-prompt]').forEach((button) => {
      button.addEventListener('click', () => decideGuardPrompt(button.dataset.guardPrompt, button.dataset.action));
    });
  }

  function renderGuardRulePolicy(policy) {
    const box = $('#guard-rule-reload-status');
    if (!box || !policy) return;
    const disk = {not_written: '本会话未写入', saved: '已保存', read: '已读取', rejected: '校验失败', unconfirmed: '未确认保存'};
    const subscriptions = {ready: '已就绪', pending: '等待就绪', degraded: '降级', offline: '未启动', stopping: '正在停止'};
    const baselines = {recorded: '已核对', not_approved: '未确认', no_content: '没有规则文件', disabled: '未启用', not_checked: '未检查', error: '失败'};
    const error = policy.source_error || policy.disk_error || policy.subscription_error || policy.baseline?.error;
    const baseline = policy.baseline?.error ? '失败' : baselines[policy.baseline?.state];
    const text = `活动规则代次 ${policy.active_generation} · 磁盘 ${disk[policy.disk] || '未知'}` +
      ` · 订阅 ${subscriptions[policy.subscriptions] || '未知'} · 规则基线 ${baseline || '未检查'}` +
      (error ? `；${error}` : '');
    if (box.textContent !== text) box.textContent = text;
  }

  const SEVERITY_LABELS = { low: '低', medium: '中', high: '高', critical: '严重' };

  function renderGuardRules(data) {
    renderGuardRulePolicy(data?.policy);
    const rulesBox = $('#guard-rules');
    const protectedBox = $('#guard-protected');
    if (data) state.guardRulesData = data;
    if (rulesBox) {
      const allRules = (data && data.rules) || [];
      state.guardRules = allRules;
      const query = ($('#guard-rule-filter')?.value || '').trim().toLowerCase();
      const filters = {
        target: ($('#guard-rule-target-filter')?.value || '').toLowerCase(),
        severity: ($('#guard-rule-severity-filter')?.value || '').toLowerCase(),
        source: '',
        enabled: null,
      };
      const terms = [];
      const boolValue = (value) => ['true', 'on', 'yes', '1'].includes(value)
        ? true : ['false', 'off', 'no', '0'].includes(value) ? false : null;
      for (const token of query.split(/\s+/).filter(Boolean)) {
        const sepal = token.indexOf(':');
        if (sepal > 0) {
          const key = token.slice(0, sepal);
          const value = token.slice(sepal + 1);
          if (key === 'target' || key === 'severity' || key === 'source') {
            filters[key] = value;
            continue;
          }
          if (key === 'enabled') {
            const parsed = boolValue(value);
            if (parsed !== null) { filters.enabled = parsed; continue; }
          }
        }
        terms.push(token);
      }
      const rules = allRules.filter((rule) => {
        if (filters.target && String(rule.target || '').toLowerCase() !== filters.target) return false;
        if (filters.severity && String(rule.severity || '').toLowerCase() !== filters.severity) return false;
        if (filters.source && String(rule.source || '').toLowerCase() !== filters.source) return false;
        if (filters.enabled !== null && Boolean(rule.enabled) !== filters.enabled) return false;
        if (!terms.length) return true;
        const haystack = `${rule.name || ''} ${rule.id || ''} ${rule.pattern || ''} ${rule.category || ''} ${rule.note || ''} ${rule.target || ''} ${rule.severity || ''} ${rule.source || ''} ${rule.provenance || ''}`.toLowerCase();
        return terms.every((term) => haystack.includes(term));
      });
      const summary = $('#guard-rules-summary');
      if (summary) {
        const enabledCount = rules.filter((item) => item.enabled !== false).length;
        const commandCount = rules.filter((item) => item.target === 'command').length;
        const registryCount = rules.filter((item) => item.target === 'registry').length;
        const fileCount = rules.filter((item) => item.target === 'file').length;
        const filtered = Boolean(query || filters.target || filters.severity);
        summary.innerHTML =
          `<span class="stat-chip is-strong">${filtered ? `${rules.length} / ${allRules.length}` : allRules.length} 条</span>` +
          `<span class="stat-chip">启用 ${enabledCount}</span>` +
          `<span class="stat-chip">命令行 ${commandCount}</span>` +
          `<span class="stat-chip">注册表 ${registryCount}</span>` +
          `<span class="stat-chip">文件 ${fileCount}</span>`;
      }
      if (!rules.length) {
        rulesBox.innerHTML = '<p class="panel-note">暂无规则。</p>';
      } else {
        const groups = new Map();
        rules.forEach((rule) => {
          const target = GUARD_TARGET_LABELS[rule.target] || rule.target || '其他';
          const category = rule.category || '未分类';
          const key = `${target}\u0000${category}`;
          if (!groups.has(key)) groups.set(key, []);
          groups.get(key).push(rule);
        });
        const renderRule = (rule) => {
          const enabled = rule.enabled !== false;
          const source = rule.source === 'builtin' ? '内置' : '自定义';
          const provenance = rule.source === 'user' && rule.provenance === 'ai' ? ' · AI 提案（已人工确认）'
            : rule.source === 'user' && rule.provenance === 'import' ? ' · 导入' : '';
          const target = GUARD_TARGET_LABELS[rule.target] || rule.target;
          const action = GUARD_ACTION_NAMES[rule.action] || rule.action;
          const hitText = rule.source === 'user' ? ` · 命中 ${rule.hits || 0}` : '';
          const notifyText = rule.source === 'user' && rule.notify_mode && rule.notify_mode !== 'default'
            ? ` · ${GUARD_NOTIFY_LABELS[rule.notify_mode] || rule.notify_mode}` : '';
          const remove = rule.source === 'user'
            ? `<button class="btn btn-ghost btn-sm" type="button" data-rule-remove="${escapeHtml(rule.id)}">删除</button>` : '';
          const edit = rule.source === 'user' && GUARD_RULE_ACTIONS[rule.target]
            ? `<button class="btn btn-ghost btn-sm" type="button" data-rule-edit="${escapeHtml(rule.id)}">编辑</button>` : '';
          return `<div class="guard-rule">` +
            `<input type="checkbox" data-rule-toggle="${escapeHtml(rule.id)}" ${enabled ? 'checked' : ''} title="启用/停用" />` +
            `<div class="rule-main"><div class="rule-name">${escapeHtml(rule.name)}</div>` +
            `<div class="rule-meta">${escapeHtml(`${source}${provenance} · ${target} · ${action} · ${SEVERITY_LABELS[rule.severity] || rule.severity || '中'}${hitText}${notifyText}`)}</div>` +
            `<div class="rule-pattern">${escapeHtml(rule.pattern || '')}</div>` +
            (rule.note ? `<div class="rule-meta">${escapeHtml(`备注：${rule.note}`)}</div>` : '') + `</div>` +
            `<div class="rule-actions">${edit}${remove}</div></div>`;
        };
        rulesBox.innerHTML = [...groups.entries()].map(([key, items], index) => {
          const [target, category] = key.split('\u0000');
          return `<details class="rule-group"${index === 0 ? ' open' : ''}>` +
            `<summary>${escapeHtml(target)} · ${escapeHtml(category)} <b>${items.length}</b></summary>` +
            `${items.map(renderRule).join('')}</details>`;
        }).join('');
      }
      rulesBox.querySelectorAll('[data-rule-toggle]').forEach((checkbox) => {
        checkbox.addEventListener('change', () => toggleGuardRule(checkbox.dataset.ruleToggle, checkbox.checked));
      });
      rulesBox.querySelectorAll('[data-rule-remove]').forEach((button) => {
        button.addEventListener('click', () => removeGuardRule(button.dataset.ruleRemove));
      });
      rulesBox.querySelectorAll('[data-rule-edit]').forEach((button) => {
        button.addEventListener('click', () => editGuardRule(button.dataset.ruleEdit));
      });
    }
    if (protectedBox) {
      const items = (data && data.protected) || [];
      if (!items.length) {
        protectedBox.innerHTML = '<p class="panel-note">暂无自定义保护项。</p>';
      } else {
        protectedBox.innerHTML = items.map((item) => {
          const kind = item.kind === 'dir' ? '目录' : '文件';
          return `<div class="guard-item"><div class="guard-item-head">` +
            `<span class="guard-tag">${kind}</span>` +
            `<span class="grow"><code>${escapeHtml(item.path)}</code></span>` +
            `<span class="guard-tag">${escapeHtml(GUARD_ACTION_NAMES[item.action] || item.action)}</span>` +
            `<button class="btn btn-ghost btn-sm" type="button" data-prot-remove="${escapeHtml(item.id)}">移除</button>` +
            `</div></div>`;
        }).join('');
        protectedBox.querySelectorAll('[data-prot-remove]').forEach((button) => {
          button.addEventListener('click', () => removeGuardProtected(button.dataset.protRemove));
        });
      }
    }
  }

  async function loadWesp() {
    try {
      const [backend, status, events] = await Promise.all([
        callApi('backend_get'),
        callApi('wesp_status'),
        callApi('wesp_events', 50),
      ]);
      if ($('#backend-select') && backend && backend.backend) {
        $('#backend-select').value = backend.backend;
        $('#backend-select').dataset.previous = backend.backend;
      }
      if ($('#wesp-file-events') && status && status.file_events !== undefined) {
        $('#wesp-file-events').checked = Boolean(status.file_events);
      }
      if ($('#wesp-scan-strength') && status && status.scan_strength) {
        $('#wesp-scan-strength').value = status.scan_strength;
      }
      const badge = $('#wesp-badge');
      const text = $('#wesp-status-text');
      const state = (status && status.state) || 'unknown';
      if (badge) {
        const labels = { monitoring: '已订阅', connected: '已连接', starting: '启动中',
          stopping: '停止中', degraded: '订阅降级', error: '出错' };
        badge.textContent = labels[state] || (!status || !status.installed ? '不可用'
          : status.admin ? '待连接' : '需管理员');
        badge.classList.toggle('is-ok', state === 'monitoring');
        badge.classList.toggle('is-warn', state === 'error' || state === 'degraded');
      }
      if (text) {
        if (!status || status.ok === false) {
          text.textContent = `读取失败：${(status && status.error) || '未知错误'}`;
        } else if (!status.installed) {
          text.textContent = '本机没有 WESP 运行时（espclient.dll / wesp.sys）';
        } else {
          const { dropped = 0, decode_errors: decodeErrors = 0 } = status.metrics || {};
          text.textContent = `运行时已安装，管理员：${status.admin ? '是' : '否'}，事件缓冲：${status.events || 0} 条`
            + `，队列丢弃：${dropped}，解码失败：${decodeErrors}，守卫转发失败：${status.callback_errors || 0}`
            + (status.callback_error ? `（最近一次：${status.callback_error}）` : '')
            + (status.metrics?.notification_release_deferred ? '。通知所有权尚未确认，未显式释放' : '')
            + (status.error ? `。${status.error}` : '');
        }
      }
      const diagnostics = $('#wesp-diagnostics');
      if (diagnostics && status) {
        const subscriptions = new Map((status.subscriptions || []).map((row) => [row.event_type, row]));
        const { counts = {}, fields = {}, field_errors: fieldErrors = {} } = status.metrics || {};
        const stages = { capabilities: '能力查询', property_config: '配置属性', create: '创建规则', update: '提交规则' };
        const fieldNames = { path: '映像路径', registry_path: '注册表路径', publisher: '发布者',
          issuer: '颁发者', volume_nt_path: 'NT 卷路径', volume_dos_path: 'DOS 卷路径' };
        const supportLabels = { supported: '支持', unsupported: '不支持', unknown: '未知' };
        const hr = (value) => value == null ? '' : `HRESULT 0x${(value >>> 0).toString(16).padStart(8, '0').toUpperCase()}`;
        const fieldList = (names) => names == null ? '原配置' : names.length
          ? names.map((name) => fieldNames[name] || name).join('、') : '仅元数据';
        const details = [
          [3001, '文件系统 3001'], [4000, '挂载卷 4000'], [4001, '卸载卷 4001'],
          [4002, '卷控制 4002'], [9000, '启动驱动 9000'],
        ].map(([type, title]) => {
          const row = subscriptions.get(type);
          const stats = counts[type] || {};
          let detail = status.running ? '未请求或正在准备' : '未订阅';
          if (row?.published) {
            detail = `${status.running ? '规则已发布' : '上次规则已发布'}，` + (stats.received
              ? `收到 ${stats.received} 条（有路径 ${stats.path_observed || 0}，仅其他字段 ${stats.fields_observed || 0}，字段未提供 ${stats.path_missing || stats.fields_missing || 0}，无参数 ${stats.parameters_missing || 0}，仅元数据 ${stats.metadata_only || 0}，未解码 ${stats.undecoded || 0}）`
              : '尚未收到事件，字段未验证');
            if (row.requested_fields) detail += `。${row.reduced_fields ? '降级配置' : '字段配置'}：${fieldList(row.requested_fields)}`;
          } else if (row?.state === 'preparing') {
            detail = status.running ? '正在准备订阅' : '订阅未完成';
          } else if (row?.state) {
            detail = [`${row.state === 'unsupported' ? '无法订阅' : '订阅失败'}（${stages[row.stage] || '未知阶段'}）`,
              hr(row.hresult), row.error].filter(Boolean).join('，');
          }
          const properties = Object.entries(row?.property_support || {}).map(([name, info]) =>
            `${fieldNames[name] || name}：${supportLabels[info.state] || '未知'} ${hr(info.hresult)}`.trim());
          if (properties.length) detail += `。属性查询：${properties.join('，')}`;
          const failures = (row?.attempts || []).filter((attempt) => !attempt.published).map((attempt) =>
            [fieldList(attempt.requested_fields), stages[attempt.stage], hr(attempt.hresult) || attempt.error,
              attempt.cleanup_error ? `清理失败 ${hr(attempt.cleanup_hresult) || attempt.cleanup_error}` : ''].filter(Boolean).join(' / '));
          if (failures.length) detail += `。失败尝试：${failures.join('；')}`;
          const observed = Object.entries(fields[type] || {}).map(([name, counts]) => {
            const error = hr(fieldErrors[type]?.[name]);
            return `${fieldNames[name] || name}：收到 ${counts.observed || 0}，未提供 ${counts.not_provided || 0}，报错 ${counts.error || 0}，未请求 ${counts.not_requested || 0}${error ? `（最近错误 ${error}）` : ''}`;
          });
          if (observed.length) detail += `。字段计数：${observed.join('；')}`;
          return `<li>${title}：${escapeHtml(detail)}</li>`;
        });
        diagnostics.innerHTML = details.join('');
        const policy = status.policy || { generation: 0 };
        $('#wesp-policy-status').textContent = policy.error
          ? `命令规则未更新，仍使用第 ${policy.generation} 代：${policy.error}`
          : `命令规则：第 ${policy.generation} 代（第 0 代为内置规则）`;
      }
      const box = $('#wesp-events');
      if (box) {
        const items = (events && events.events) || [];
        box.innerHTML = items.length
          ? items.slice(-20).reverse().map((item) => {
            const type = item.event_type;
            const kind = type >= 3000 && type <= 3011 ? '文件系统事件'
              : type === 4000 ? '挂载卷'
              : type === 4001 ? '卸载卷'
              : type === 4002 ? '卷控制'
              : type === 9000 ? '启动驱动'
              : type >= 7000 && type <= 7014 ? '注册表事件'
              : item.event?.startsWith('file_') ? '文件事件'
              : item.event?.startsWith('process_') ? '进程事件' : 'WESP 事件';
            const subject = item.path || item.image || '无对象路径';
            const extra = [item.pid ? `PID ${item.pid}` : '', item.rule_label, item.command_line,
              item.control_code != null ? `FSCTL 0x${item.control_code.toString(16).toUpperCase()}` : '',
              item.registry_path, item.publisher].filter(Boolean).join('，');
            return `<div class="entry">
              <div class="entry-main">
                <div class="entry-title">${kind} ${escapeHtml(String(type || ''))}：${escapeHtml(subject)}</div>
                <div class="entry-sub mono">${escapeHtml(extra || '无附加信息')}</div>
              </div>
            </div>`;
          }).join('')
          : '<p class="panel-note">尚无 WESP 事件。</p>';
      }
    } catch (error) {
      if ($('#wesp-status-text')) $('#wesp-status-text').textContent = `WESP 状态读取失败：${error.message}`;
    }
  }

  async function startWesp() {
    if (!await secureConfirm('启动 WESP 监控', '这会启动内核事件消费者并改变主动防御数据源。', '启动', false)) return;
    try {
      const response = await callApi('wesp_start', 0);
      if (!response || response.ok === false) throw new Error((response && response.error) || '启动失败');
      toast('WESP worker 已启动；若未授权会在状态中显示 HRESULT');
      await loadWesp();
    } catch (error) {
      toast(`连接 WESP 失败：${error.message}`);
    }
  }

  async function stopWesp() {
    if (!await secureConfirm('停止 WESP 监控', '停止后文件/进程/注册表事件会中断。', '停止', true)) return;
    try {
      const response = await callApi('wesp_stop');
      if (response?.ok !== true || response.state !== 'stopped') {
        throw new Error(response?.error || '未确认 WESP 已停止');
      }
      toast('WESP worker 已停止');
    } catch (error) {
      toast(`停止 WESP 失败：${error.message}`);
    } finally {
      await loadWesp();
    }
  }

  async function loadEtw() {
    const text = $('#etw-status-text');
    try {
      const data = await callApi('etw_status');
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取失败');
      const providers = data.providers || {};
      const ti = providers['etw-ti'] || {};
      const sidecar = data.sidecar || {};
      if (text) {
        text.textContent = `管理员：${data.admin ? '是' : '否'} · 测试签名：${data.test_signing ? '是' : '否'}`
          + ` · ETW-TI 可用：${ti.available ? '是' : '否'}`
          + ` · 实时进程源：${sidecar.available ? (sidecar.admin ? '已就绪' : '需管理员') : '未随包'}`
          + `${data.session && data.session.error ? ` · ${data.session.error}` : ''}`;
      }
      const events = await callApi('etw_events', 50);
      const box = $('#etw-events');
      if (box) {
        const rows = (events && events.events) || [];
        box.innerHTML = rows.length
          ? rows.slice(-20).reverse().map((item) => `<div class="guard-item"><div class="guard-item-head">
              <span class="guard-tag">ETW</span><code class="grow">${escapeHtml(item.provider || '')} #${escapeHtml(item.event_id || '')}</code>
            </div></div>`).join('')
          : '<p class="panel-note">尚无 ETW 事件。</p>';
      }
    } catch (error) {
      if (text) text.textContent = `ETW 状态读取失败：${error.message}`;
    }
  }

  async function startEtw() {
    try {
      const provider = ($('#etw-provider') && $('#etw-provider').value) || 'etw-ti';
      const response = await callApi('etw_start', provider);
      if (!response || response.ok === false) throw new Error((response && response.error) || '启动失败');
      toast('ETW 捕获已开始');
      await loadEtw();
    } catch (error) {
      toast(`ETW 启动失败：${error.message}`);
    }
  }

  async function stopEtw() {
    try {
      const response = await callApi('etw_stop');
      if (!response || response.ok === false) throw new Error((response && response.error) || '停止失败');
      toast(`ETW 已停止，解析 ${response.events || 0} 条事件`);
      await loadEtw();
    } catch (error) {
      toast(`ETW 停止失败：${error.message}`);
    }
  }

  const wfpBackendLabels = { 'dreamav-wfp-callout': 'DreamAVWfp', 'windows-firewall/wfp': 'Windows 防火墙' };
  let wfpBackend = '';

  async function loadWfp() {
    const box = $('#wfp-rules');
    if (!box) return;
    const status = $('#wfp-status-text');
    const block = $('#wfp-block');
    const clear = $('#wfp-clear');
    wfpBackend = '';
    block.disabled = clear.disabled = true;
    try {
      const data = await callApi('wfp_status');
      if (!data || data.ok === false) throw new Error(data?.error || data?.driver_status?.error || '读取失败');
      wfpBackend = data.backend;
      const driver = data.driver_status;
      status.textContent = data.fallback
        ? `回退中：Windows 防火墙${driver.error ? `（${driver.error}）` : ''}`
        : `自定义 callout 已就绪，版本 ${driver.version}，ABI ${driver.abi}，${driver.rule_count} 条规则`;
      if (data.error) status.textContent += `。${data.error}`;
      block.disabled = clear.disabled = !r0Session;
      const rules = data.rules || [];
      box.innerHTML = rules.length
        ? rules.map((item, index) => `<div class="guard-item"><div class="guard-item-head">
            <span class="guard-tag">${escapeHtml(wfpBackendLabels[item.backend] || '')}</span>
            <span class="grow">${escapeHtml(item.DisplayName || '')}</span>
            ${item.managed_by === 'network-control' ? '<span class="guard-tag">由网络面板管理</span>' : `<button class="btn btn-ghost btn-sm" type="button" data-wfp-remove="${index}" ${r0Session ? '' : 'disabled'}>删除</button>`}
          </div></div>`).join('')
        : '<p class="panel-note">当前没有 DreamAV 网络规则。</p>';
      box.querySelectorAll('[data-wfp-remove]').forEach((button) => {
        button.addEventListener('click', async () => {
          try {
            const response = await callApi('wfp_unblock', rules[Number(button.dataset.wfpRemove)].key);
            if (!response?.ok) throw new Error(response?.error || '删除失败');
          } catch (error) {
            toast(`删除网络规则失败：${error.message}`);
          }
          await loadWfp();
        });
      });
    } catch (error) {
      status.textContent = `网络后端读取失败：${error.message}`;
      box.replaceChildren();
    }
  }

  async function blockWfp() {
    const address = ($('#wfp-address') && $('#wfp-address').value.trim()) || '';
    const port = ($('#wfp-port') && $('#wfp-port').value.trim()) || '';
    const program = ($('#wfp-program') && $('#wfp-program').value.trim()) || '';
    if (!address && !port && !program) { toast('至少填写远端 IP、端口或程序'); return; }
    if (!await secureConfirm('添加网络阻断规则', `将对 ${address || '任意地址'}:${port || '任意端口'} 添加阻断规则。`, '添加阻断', true)) return;
    try {
      const response = await callApi('wfp_block', address, port,
        ($('#wfp-protocol') && $('#wfp-protocol').value) || 'TCP',
        ($('#wfp-direction') && $('#wfp-direction').value) || 'Outbound',
        program, ($('#wfp-name') && $('#wfp-name').value.trim()) || '', wfpBackend);
      if (!response || response.ok === false) throw new Error((response && response.error) || '添加失败');
      toast('WFP 阻断规则已添加');
      await loadWfp();
    } catch (error) {
      toast(`添加 WFP 规则失败：${error.message}`);
    }
  }

  const GUARD_SECTIONS = {
    overview: ["#guard-policy-card", "#guard-pending-card"],
    defense: ["#memory-card"],
    driver: ["#wesp-card", "#r0-file-panel", "#self-ppl-card", "#guard-decoy-card"],
    network: ["#guard-network-card", "#etw-card", "#wfp-card"],
    rules: ["#guard-protected-card", "#guard-rules-card"],
  };

  function setGuardTab(name) {
    const selected = GUARD_SECTIONS[name] ? name : "overview";
    try { localStorage.setItem("dreamav.guardTab.v1", selected); } catch { /* ignore */ }
    document.querySelectorAll("[data-guard-tab]").forEach((button) => {
      button.classList.toggle("is-active", button.dataset.guardTab === selected);
    });
    const cards = new Set(Object.values(GUARD_SECTIONS).flat());
    cards.forEach((selector) => {
      const card = document.querySelector(selector);
      if (card) card.hidden = !GUARD_SECTIONS[selected].includes(selector);
    });
    if (selected === "driver") void refreshSelfProtection();
  }

  async function refreshSelfProtection() {
    const badge = $('#self-ppl-badge');
    const note = $('#self-ppl-note');
    const enable = $('#self-ppl-enable');
    const disable = $('#self-ppl-disable');
    if (!badge) return;
    try {
      const status = await callApi('r0_self_protection_status');
      if (!status || status.ok !== true) throw new Error(status?.error || '内核自保护不可用');
      const applied = Boolean(status.applied);
      badge.textContent = applied ? '已启用（实验性）' : '未启用';
      badge.classList.toggle('is-warn', applied);
      $('#self-ppl-pid').textContent = status.process_id ? `PID ${status.process_id}` : '—';
      $('#self-ppl-values').textContent =
        `${status.protection_hex || '—'} / ${status.signature_level ?? '—'} / ` +
        `${status.section_signature_level ?? '—'}`;
      const elevated = Boolean(guardSnapshot?.admin?.elevated);
      if (enable) enable.disabled = applied || !elevated;
      if (disable) disable.disabled = !applied || !elevated;
      if (note) {
        note.textContent = applied
          ? '已启用实验性 PPL 近似自保护；不是 Microsoft PPL/ELAM，内核驱动仍可修改。'
          : '未启用。需要管理员权限和已加载的 DreamAVKernel 0.13.10。';
      }
    } catch (error) {
      badge.textContent = '不可用';
      badge.classList.remove('is-warn');
      if (enable) enable.disabled = true;
      if (disable) disable.disabled = true;
      if (note) note.textContent = error.message || '内核自保护不可用';
    }
  }

  async function setSelfProtection(enabled) {
    const ok = await secureConfirm(
      enabled ? '启用实验性 PPL 近似自保护' : '关闭实验性自保护',
      enabled
        ? '驱动会直接改写当前 DreamAV 进程的 EPROCESS 保护字节，使其看起来像 PPL。这不是 Microsoft PPL/ELAM 授权；可能影响后续 DLL/动态代码加载，且任何内核驱动都能改回。确认启用？'
        : '将恢复当前进程原来的 Protection / SignatureLevel 字节。确认关闭？',
      enabled ? '启用' : '关闭', enabled);
    if (!ok) return;
    try {
      const response = await callApi('r0_self_protection_set', enabled);
      if (!response || response.ok !== true) throw new Error(response?.error || '设置失败');
      toast(enabled ? '实验性自保护已启用' : '实验性自保护已关闭');
      await refreshSelfProtection();
    } catch (error) {
      toast(`实验性自保护设置失败：${error.message}`);
      await refreshSelfProtection();
    }
  }

  let onboardingPrompted = false;

  async function loadOnboarding(allowPrompt = false) {
    try {
      const data = await callApi('onboarding_status');
      const badge = $('#onboarding-badge');
      const text = $('#onboarding-text');
      if (!badge || !text) return data;
      if (!data?.ok) {
        badge.textContent = '检查失败';
        text.textContent = data?.error || '无法检查防护组件。';
        return data;
      }
      const status = data.status || {};
      const components = status.components || {};
      if (status.ready) {
        badge.textContent = '已就绪';
        const kernel = components.kernel || {};
        text.textContent = `内核组件已经装好并加载（DreamAVKernel ${kernel.driver_version_text || ''}）。启动主动防御后，自我保护、关键进程保护和网络过滤会一起生效。`;
      } else {
        badge.textContent = '未就绪';
        const missing = (status.missing || []).join('、') || '未知';
        text.textContent = `还缺：${missing}${data.declined ? '（已选择暂不，可随时手动安装）' : ''}。点“安装并加载驱动”会请求管理员权限，把缺少的组件装上。测试签名驱动只适合已开启 test signing 的测试机或隔离环境。`;
      }
      if (allowPrompt && data.needs_prompt && !onboardingPrompted) {
        onboardingPrompted = true;
        const yes = await secureConfirm('安装防护组件',
          '还有组件没装好。要用管理员权限安装并加载吗？', '安装并加载', true);
        if (yes) await installOnboarding();
        else {
          await callApi('onboarding_decline');
          await loadOnboarding(false);
        }
      }
      return data;
    } catch (error) {
      const badge = $('#onboarding-badge');
      if (badge) badge.textContent = '检查失败';
      return { ok: false, error: error.message };
    }
  }

  async function installOnboarding() {
    const button = $('#onboarding-install');
    if (button) button.disabled = true;
    try {
      toast('正在安装/加载主动防御驱动（可能需要 UAC 确认）');
      const result = await callApi('onboarding_apply');
      if (result?.ok) {
        const runtime = result.runtime || {};
        if (runtime.ok === false) {
          toast(`驱动已安装，但运行时保护不完整：${(runtime.errors || []).join('；') || '未知原因'}`);
        } else {
          toast('驱动已加载；self-PPL 与关键进程句柄保护已启用');
        }
      } else if (result?.elevation_requested) {
        toast(result.message || '已请求管理员权限（UAC）；完成安装后请点击刷新');
      } else {
        toast(`安装未完成：${result?.error || '未知错误'}`);
      }
    } catch (error) {
      toast(`安装请求失败：${error.message}`);
    } finally {
      if (button) button.disabled = false;
      await loadOnboarding(false);
      await loadGuard();
    }
  }

  async function loadGuard() {
    const refreshId = ++guardRefreshId;
    guardLoading = true;
    try {
      try {
        const status = await callApi('guard_status');
        if (status?.ok !== true) throw new Error(status?.error || '未返回有效状态');
        if (refreshId !== guardRefreshId) return;
        guardSnapshot = status;
      } catch (error) {
        if (refreshId !== guardRefreshId) return;
        guardSnapshot = { details_pending: true, error: `读取主动防御状态失败：${error.message}` };
      }
      renderGuardStatus();
      const events = await callApi('guard_events', 200);
      if (refreshId !== guardRefreshId) return;
      if (events?.ok) {
        state.guardEvents = Array.isArray(events.events) ? events.events : [];
        renderGuardEvents(state.guardEvents);
        renderMemoryEvents(state.guardEvents);
      }
      if (guardSnapshot.details_pending || guardStarting || guardStopping) return;
      const prompts = await callApi('guard_prompts');
      if (refreshId !== guardRefreshId) return;
      if (prompts?.ok && !guardStarting && !guardStopping) renderGuardPrompts(prompts.prompts);
      if (!guardRulesLoaded) {
        const rules = await callApi('guard_rules');
        if (refreshId === guardRefreshId && rules?.ok) {
          guardRulesLoaded = true;
          renderGuardRules(rules);
        }
      }
    } catch (error) {
      if (refreshId === guardRefreshId) $('#guard-warnings').textContent = `详细信息读取失败：${error.message}`;
    } finally {
      if (refreshId === guardRefreshId) guardLoading = false;
    }
    loadAmsiStatus();
  }

  async function loadAmsiStatus() {
    try {
      const status = await callApi('amsi_status');
      const running = Boolean(status && status.running);
      const stateText = $('#amsi-state-text');
      if (stateText) stateText.textContent = running ? 'broker 运行中' : '未启动';
      const note = $('#amsi-note');
      if (note) {
        const counts = (status && status.counts) || {};
        note.textContent = running
          ? `管道 ${status.pipe || '—'} · 扫描 ${counts.scans || 0} · 命中 ${counts.detected || 0} · 错误 ${counts.errors || 0}${status.last_error ? ' · ' + status.last_error : ''}`
          : (status && status.note) || '未启动。安装 Provider 后启动 broker 才会生效。';
      }
      if ($('#amsi-start')) $('#amsi-start').disabled = running;
      if ($('#amsi-stop')) $('#amsi-stop').disabled = !running;
    } catch (error) {
      if ($('#amsi-note')) $('#amsi-note').textContent = `读取 AMSI 状态失败：${error.message}`;
    }
  }

  async function changeAmsi(action) {
    const button = action === 'start' ? $('#amsi-start') : $('#amsi-stop');
    if (button) button.disabled = true;
    try {
      const response = await callApi(action === 'start' ? 'amsi_start' : 'amsi_stop');
      if (!response || response.ok === false) throw new Error(response?.error || '操作失败');
      toast(action === 'start' ? 'AMSI broker 已启动' : 'AMSI broker 已停止');
    } catch (error) {
      toast(`AMSI broker 操作失败：${error.message}`);
    } finally {
      await loadAmsiStatus();
    }
  }

  function stopGuardPolling() {
    if (guardTimer) { clearInterval(guardTimer); guardTimer = null; }
  }

  function startGuardPolling() {
    stopGuardPolling();
    guardTimer = setInterval(() => { if (state.panel === 'guard' && !guardLoading) loadGuard(); }, 1500);
  }

  async function startGuard() {
    const text = ($('#guard-dirs') && $('#guard-dirs').value.trim()) || '';
    const dirs = text ? text.split(/[;\n]+/).map((item) => item.trim()).filter(Boolean) : [];
    const options = {
      mode: ($('#guard-mode') && $('#guard-mode').value) || 'monitor',
      ask: Boolean($('#guard-ask') && $('#guard-ask').checked),
      hardening: ($('#guard-hardening') && $('#guard-hardening').value) || 'alert',
      audit_mode: ($('#guard-log-events') && $('#guard-log-events').value) || 'important',
      file: Boolean($('#guard-file') && $('#guard-file').checked),
      autostart: Boolean($('#guard-autostart') && $('#guard-autostart').checked),
      process: Boolean($('#guard-process') && $('#guard-process').checked),
      registry: Boolean($('#guard-registry') && $('#guard-registry').checked),
      services: Boolean($('#guard-services') && $('#guard-services').checked),
      tasks: Boolean($('#guard-tasks') && $('#guard-tasks').checked),
      browser: Boolean($('#guard-browser') && $('#guard-browser').checked),
      self_protection: Boolean($('#guard-self') && $('#guard-self').checked),
      hardening_enabled: ($('#guard-hardening') && $('#guard-hardening').value) !== 'off',
      include_system_processes: Boolean($('#guard-system') && $('#guard-system').checked),
      behavior_rules: Boolean($('#guard-behavior') && $('#guard-behavior').checked),
      self_ppl: Boolean($('#guard-self-ppl') && $('#guard-self-ppl').checked),
      behavior_action: ($('#guard-behavior-action') && $('#guard-behavior-action').value) || 'alert',
      sensitive_action: ($('#guard-sensitive-action') && $('#guard-sensitive-action').value) || 'alert',
      etw_ti: Boolean($('#guard-etw-ti') && $('#guard-etw-ti').checked) ? 'auto' : 'off',
      vulnerable_driver: Boolean($('#guard-vulnerable-driver') && $('#guard-vulnerable-driver').checked),
      r0_block: Boolean($('#guard-r0-block') && $('#guard-r0-block').checked),
      r0_registry_block: Boolean($('#guard-r0-registry') && $('#guard-r0-registry').checked),
      key_process_protection: Boolean($('#guard-key-process') && $('#guard-key-process').checked),
      lateral_defense: Boolean($('#guard-lateral') && $('#guard-lateral').checked),
      lateral_block: Boolean($('#guard-lateral-block') && $('#guard-lateral-block').checked),
      bruteforce_defense: Boolean($('#guard-bruteforce') && $('#guard-bruteforce').checked),
      bruteforce_block: Boolean($('#guard-bruteforce-block') && $('#guard-bruteforce-block').checked),
      memory_protection: Boolean($('#memory-enabled') && $('#memory-enabled').checked),
      memory_sensitivity: ($('#memory-sensitivity') && $('#memory-sensitivity').value) || 'medium',
      memory_action: ($('#memory-action') && $('#memory-action').value) || 'auto',
      memory_quarantine: Boolean($('#memory-quarantine') && $('#memory-quarantine').checked),
      dirs,
    };
    if (!await secureConfirm('启动主动防御', '启动会改变本机文件、进程和持久化防护状态。确认启动？', '启动', false)) return;
    if (options.mode === 'protect' && !await secureConfirm('切换到防护模式', '防护模式会真实隔离恶意文件、回滚受保护项；行为链默认为只告警。', '启用防护', true)) return;
    if (options.mode === 'protect' && options.behavior_action !== 'alert'
        && !await secureConfirm('启用行为链自动处置',
          '命中 Office/浏览器/脚本宿主拉起 shell 等父子链时，会挂起或结束子进程；可能误伤宏/运维脚本。确认启用？',
          options.behavior_action === 'terminate' ? '结束子进程' : '挂起子进程', true)) return;
    if (options.mode === 'protect' && options.sensitive_action === 'block'
        && !await secureConfirm('启用敏感动作阻断',
          '命中引导区/磁盘/卷挂载点/账户口令/卷影备份等高置信命令规则时，会终止发起进程；属于启动后观察处置而非执行前拦截，可能误伤运维脚本。确认启用？',
          '启用敏感动作阻断', true)) return;
    if (options.memory_protection && options.memory_action === 'auto'
        && !await secureConfirm('启用内存自动清除',
          '内存防护命中高置信无文件攻击线索时会结束对应进程，并可按设置备份进程映像。JIT/业务程序可能被误伤；确认启用？',
          '启用自动处理', true)) return;
    if (options.r0_block && !await secureConfirm('启用 R0 精确阻止',
          '高置信判定会把不可信调用方加入内核进程阻止名单，并启用驱动的 block 模式；名单内程序后续启动会被拒绝。确认启用？',
          '启用 R0 阻止', true)) return;
    if (options.r0_registry_block && !await secureConfirm('启用注册表 R0 写前阻断',
          '命中的系统加固注册表键（Winlogon/Run/服务/Defender 等）会在写入前被内核拒绝；系统更新/安装器写这些位置也会失败。确认启用？',
          '启用 R0 写前阻断', true)) return;
    if (options.key_process_protection && !await secureConfirm('启用关键进程句柄保护',
          '会通过 R0 对象回调削减其他进程对 LSASS 等关键进程的终止、写内存、创建线程等句柄权限，并保护 DreamAV 自身；这不是 PPL，可能与备份/安全软件冲突。确认启用？',
          '启用关键进程保护', true)) return;
    if (options.lateral_block && !await secureConfirm('启用横向渗透自动封禁',
          '命中“远程共享访问 + 服务安装/计划任务创建”时，会通过 Windows 防火墙临时封禁来源 IP；可能误封运维主机。确认启用？',
          '启用自动封禁', true)) return;
    if (options.bruteforce_block && !await secureConfirm('启用暴破自动封禁',
          '同一来源 IP 失败登录超过阈值时，会通过 Windows 防火墙临时封禁该 IP；NAT 后方用户可能被一并封禁。确认启用？',
          '启用自动封禁', true)) return;
    if (options.ask && options.mode !== 'protect') {
      toast('询问模式会按防护动作处置，已自动切到防护模式');
      options.mode = 'protect';
      const modeEl = $('#guard-mode'); if (modeEl) modeEl.value = 'protect';
    }
    if ($('#guard-start').disabled) return;
    guardStarting = true;
    renderGuardStatus();
    try {
      const response = await callApi('guard_start', options);
      if (response?.ok !== true) throw new Error(response?.error || '未确认启动');
      if (!guardStopping) {
        toast(response.wesp?.ok === false ? `主动防御已启动；WESP 未启动：${response.wesp.error}` : '主动防御已启动');
      }
      guardControlsSynced = true;
    } catch (error) {
      toast(`启动未确认：${error.message}`);
    } finally {
      guardStarting = false;
      await loadGuard();
      await loadWesp();
    }
  }

  async function stopGuard() {
    if (!await secureConfirm('停止主动防御', '停止后不再授权新的处置写入；已获准的操作可能仍在完成。确认停止？', '停止', true)) return;
    if ($('#guard-stop').disabled) return;
    guardStopping = true;
    renderGuardStatus();
    try {
      const response = await callApi('guard_stop');
      if (response?.ok === true) toast('主动防御和 WESP 已停止');
      else toast(response?.error || '停止未确认，请重试');
    } catch (error) {
      toast(`停止未确认：${error.message}`);
    } finally {
      guardStopping = false;
      await loadGuard();
      await loadWesp();
    }
  }

  async function clearGuardEvents() {
    try {
      await callApi('guard_clear_events');
      state.guardEvents = [];
      renderGuardEvents([]);
    } catch (error) {
      toast(`清空失败：${error.message}`);
    }
  }

  async function refreshGuardRules() {
    try {
      const rules = await callApi('guard_rules');
      renderGuardRules(rules);
      guardRulesLoaded = true;
    } catch (error) {
      toast(`读取规则失败：${error.message}`);
    }
  }

  async function reloadGuardRules() {
    if (!await secureConfirm('重载防御规则', '请确认磁盘上的规则文件来自可信来源。校验通过后将替换活动规则。', '重载', true)) return;
    const button = $('#guard-rule-reload');
    button.disabled = true;
    try {
      const result = await callApi('guard_rule_reload');
      await refreshGuardRules();
      renderGuardRulePolicy(result.policy);
      toast(result.ok ? (result.changed ? '活动规则已更新' : '活动规则内容未变') : (result.error || '重载失败'));
    } catch (error) {
      toast(`重载失败：${error.message}`);
    } finally {
      button.disabled = false;
    }
  }

  async function addGuardProtected() {
    const kind = ($('#guard-prot-kind') && $('#guard-prot-kind').value) || 'file';
    const path = ($('#guard-prot-path') && $('#guard-prot-path').value.trim()) || '';
    const action = ($('#guard-prot-action') && $('#guard-prot-action').value) || 'restore';
    if (!path) { toast('请填写要保护的路径'); return; }
    const response = await callApi('guard_protected_add', kind, path, action);
    if (!response.ok) { toast(response.error || '添加失败'); return; }
    toast('已加入保护列表');
    if ($('#guard-prot-path')) $('#guard-prot-path').value = '';
    await refreshGuardRules();
  }

  async function addGuardRegistry() {
    const key = ($('#guard-reg-key') && $('#guard-reg-key').value.trim()) || '';
    if (!key) { toast('请填写注册表键'); return; }
    const pattern = key.endsWith('*') ? key : `${key}\\*`;
    const response = await callApi('guard_rule_add', `注册表保护：${key}`, 'registry', pattern, 'restore', 'high', '');
    if (!response.ok) { toast(response.error || '添加失败'); return; }
    toast('已加入注册表保护');
    if ($('#guard-reg-key')) $('#guard-reg-key').value = '';
    await refreshGuardRules();
  }

  async function addGuardRule() {
    const name = ($('#guard-rule-name') && $('#guard-rule-name').value.trim()) || '自定义规则';
    const target = ($('#guard-rule-target') && $('#guard-rule-target').value) || 'file';
    const pattern = ($('#guard-rule-pattern') && $('#guard-rule-pattern').value.trim()) || '';
    const action = ($('#guard-rule-action') && $('#guard-rule-action').value) || 'alert';
    const severity = ($('#guard-rule-severity') && $('#guard-rule-severity').value) || 'medium';
    const note = ($('#guard-rule-note') && $('#guard-rule-note').value.trim()) || '';
    const layer = ($('#guard-rule-layer') && $('#guard-rule-layer').value) || '';
    const notifyMode = ($('#guard-rule-notify') && $('#guard-rule-notify').value) || 'default';
    if (!pattern) { toast('请填写匹配内容'); return; }
    if (guardRuleEditingId) {
      if (!await secureConfirm('修改防御规则', `将更新规则「${name}」的匹配范围或处置方式；未修改字段保持不变。`, '保存', true)) return;
      const response = await callApi('guard_rule_update', guardRuleEditingId,
        { name, target, pattern, action, severity, note, layer, notify_mode: notifyMode });
      if (!response.ok) { toast(response.error || '修改失败'); return; }
      toast('规则已修改并刷新主动防御');
      resetGuardRuleEditor();
      await refreshGuardRules();
      return;
    }
    if (!await secureConfirm('添加防御规则', `规则「${name}」会改变主动防御匹配行为。`, '添加', true)) return;
    const response = await callApi('guard_rule_add', name, target, pattern, action, severity, note, layer, notifyMode);
    if (!response.ok) { toast(response.error || '添加失败'); return; }
    toast('规则已添加');
    resetGuardRuleEditor();
    await refreshGuardRules();
  }

  function resetGuardRuleEditor() {
    guardRuleEditingId = '';
    ['#guard-rule-name', '#guard-rule-pattern', '#guard-rule-note', '#guard-rule-sample'].forEach((selector) => {
      if ($(selector)) $(selector).value = '';
    });
    if ($('#guard-rule-layer')) $('#guard-rule-layer').value = 'prompt';
    if ($('#guard-rule-notify')) $('#guard-rule-notify').value = 'default';
    if ($('#guard-rule-add')) $('#guard-rule-add').textContent = '添加规则';
    if ($('#guard-rule-cancel')) $('#guard-rule-cancel').hidden = true;
  }

  function editGuardRule(ruleId) {
    const rule = (state.guardRules || []).find((item) => item.id === ruleId);
    if (!rule || rule.source !== 'user' || !GUARD_RULE_ACTIONS[rule.target]) {
      toast('只有当前界面支持的自定义规则可以编辑');
      return;
    }
    guardRuleEditingId = rule.id;
    const details = $('#guard-rule-add')?.closest('details');
    if (details) details.open = true;
    if ($('#guard-rule-name')) $('#guard-rule-name').value = rule.name || '';
    if ($('#guard-rule-target')) $('#guard-rule-target').value = rule.target || 'file';
    syncGuardRuleActions();
    if ($('#guard-rule-action')) $('#guard-rule-action').value = rule.action || 'alert';
    if ($('#guard-rule-severity')) $('#guard-rule-severity').value = rule.severity || 'medium';
    if ($('#guard-rule-layer')) $('#guard-rule-layer').value = rule.layer || '';
    if ($('#guard-rule-notify')) $('#guard-rule-notify').value = rule.notify_mode || 'default';
    if ($('#guard-rule-pattern')) $('#guard-rule-pattern').value = rule.pattern || '';
    if ($('#guard-rule-note')) $('#guard-rule-note').value = rule.note || '';
    if ($('#guard-rule-add')) $('#guard-rule-add').textContent = '保存修改';
    if ($('#guard-rule-cancel')) $('#guard-rule-cancel').hidden = false;
    $('#guard-rule-name')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    toast('正在编辑规则；核对后点击“保存修改”');
  }

  async function exportRulePack() {
    try {
      const response = await callApi('guard_rule_pack_export');
      if (!response.ok) { toast(response.error || '导出失败'); return; }
      const text = JSON.stringify(response.pack, null, 2);
      const blob = new Blob([text], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `DreamAV-rules-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 4000);
      toast(`已导出 ${(response.pack.rules || []).length} 条自定义规则`);
    } catch (error) {
      toast(`导出规则包失败：${error.message}`);
    }
  }

  async function importRulePack(event) {
    const input = event.target;
    const file = input.files && input.files[0];
    input.value = '';
    if (!file) return;
    let pack;
    try {
      pack = JSON.parse(await file.text());
    } catch {
      toast('规则包不是合法 JSON');
      return;
    }
    let preview;
    try {
      preview = await callApi('guard_rule_pack_preview', pack);
    } catch (error) {
      toast(`规则包预览失败：${error.message}`);
      return;
    }
    if (!preview.ok) { toast(preview.error || '规则包校验失败'); return; }
    const conflicts = Number(preview.conflict_count) || 0;
    const message = `共 ${preview.count} 条规则，导入后默认停用。`
      + (conflicts ? `与现有规则 ID 冲突 ${conflicts} 条，将跳过。` : '');
    if (!await secureConfirm('导入防御规则包', message, '导入', true)) return;
    try {
      const result = await callApi('guard_rule_pack_import', pack, true);
      if (!result.ok) { toast(result.error || '导入失败'); return; }
      toast(`已导入 ${result.added} 条规则，跳过 ${result.skipped} 条；默认停用`);
      await refreshGuardRules();
    } catch (error) {
      toast(`导入规则包失败：${error.message}`);
    }
  }

  async function testGuardRule() {
    const target = ($('#guard-rule-target') && $('#guard-rule-target').value) || 'file';
    const sample = ($('#guard-rule-sample') && $('#guard-rule-sample').value.trim()) || '';
    if (!sample) { toast('请填写测试样例'); return; }
    const response = await callApi('guard_rule_test', target, sample);
    const box = $('#guard-rule-test-result');
    if (!response.ok) {
      if (box) box.textContent = response.error || '测试失败';
      return;
    }
    const matches = response.matches || [];
    if (!box) return;
    const lines = [];
    if (response.effective) {
      const effective = response.effective;
      lines.push(`最终生效：${effective.name || effective.id} → ` +
        `${GUARD_ACTION_NAMES[effective.action] || effective.action}`);
    }
    if (matches.length) {
      lines.push('命中：' + matches.slice(0, 8).map((rule) =>
        `${rule.name || rule.id} → ${GUARD_ACTION_NAMES[rule.action] || rule.action}` +
        `（${rule.source === 'builtin' ? '内置' : '自定义'}，${rule.severity || 'medium'}）`
      ).join('；'));
    } else {
      lines.push('没有规则命中这个样例。');
    }
    for (const warning of (response.warnings || [])) lines.push(`提示：${warning}`);
    box.textContent = lines.join('\n');
  }

  async function toggleGuardRule(ruleId, enabled) {
    if (!await secureConfirm(enabled ? '启用防御规则' : '停用防御规则',
        '这会改变主动防御的生效范围。', enabled ? '启用' : '停用', true)) {
      await refreshGuardRules();
      return;
    }
    const response = await callApi('guard_rule_toggle', ruleId, Boolean(enabled));
    if (!response.ok) toast(response.error || '切换失败');
    await refreshGuardRules();
    renderGuardRulePolicy(response.policy);
  }

  async function removeGuardRule(ruleId) {
    if (!await secureConfirm('删除防御规则', '删除后需要重新添加才能恢复。', '删除', true)) return;
    const response = await callApi('guard_rule_remove', ruleId);
    if (!response.ok) { toast(response.error || '删除失败'); return; }
    toast('规则已删除');
    await refreshGuardRules();
  }

  async function removeGuardProtected(resourceId) {
    if (!await secureConfirm('移除受保护项', '这会降低对该文件/目录的保护。', '移除', true)) return;
    const response = await callApi('guard_protected_remove', resourceId);
    if (!response.ok) { toast(response.error || '移除失败'); return; }
    toast('已移除');
    await refreshGuardRules();
  }

  async function decideGuardPrompt(promptId, action) {
    const card = document.querySelector(`.guard-prompt[data-prompt="${CSS.escape(promptId)}"]`);
    const remember = Boolean(card && card.querySelector('.guard-remember') && card.querySelector('.guard-remember').checked);
    const response = await callApi('guard_decide', promptId, action, remember);
    if (response?.ok) toast('决定已提交，处置结果见守卫事件');
    else toast(response?.error || '处置未提交');
    await loadGuard();
  }

  /* ---------------------------------------------------------------- 隔离区 */
  function verdictBadge(verdict) {
    const key = VERDICT_ORDER.includes(verdict) ? verdict : 'error';
    return `<span class="badge ${key}"><i></i>${escapeHtml(VERDICT_LABEL[key])}</span>`;
  }

  /* ---------------------------------------------------------------- 恶意网址库 */
  async function loadUrlLibrary() {
    const box = $('#url-sample');
    if (box) box.innerHTML = '<p class="panel-note">正在读取本地网址库…</p>';
    try {
      const data = await callApi('url_library_status');
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取网址库失败');
      renderUrlLibrary(data);
      if ($('#url-auto')) {
        $('#url-auto').checked = Boolean(data.auto && data.auto.enabled);
        $('#url-auto').disabled = false;
      }
    } catch (error) {
      if (box) box.innerHTML = `<p class="panel-note">读取网址库失败：${escapeHtml(error.message)}</p>`;
      toast(`读取网址库失败：${error.message}`);
    }
  }

  function renderUrlLibrary(data) {
    if ($('#url-count')) $('#url-count').textContent = String((data && data.count) || 0);
    if ($('#url-source')) $('#url-source').textContent = (data && data.source) || '未导入';
    if ($('#url-imported')) $('#url-imported').textContent = (data && data.imported_at) || '—';
    const feeds = (data && Array.isArray(data.feeds)) ? data.feeds : [];
    const okFeeds = feeds.filter((feed) => feed.ok).length;
    if ($('#url-feeds-summary')) {
      $('#url-feeds-summary').textContent = feeds.length
        ? `${okFeeds}/${feeds.length} 个源已更新` : '未更新';
    }
    const categories = (data && data.categories) || {};
    if ($('#url-categories')) {
      const labels = {
        phishing: '仿冒/钓鱼', malware: '恶意软件/远控', ransomware: '勒索',
        scam: '诈骗', local: '本地', unknown: '未分类',
      };
      const text = Object.entries(categories)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 4)
        .map(([key, value]) => `${labels[key] || key} ${value}`)
        .join(' · ');
      $('#url-categories').textContent = text || '—';
    }
    if ($('#url-note')) {
      const base = (data && data.note) || '';
      const max = Number((data && data.max_domains) || 0);
      const count = Number((data && data.count) || 0);
      $('#url-note').textContent = max && count >= max
        ? `${base}（已达本地库上限 ${max.toLocaleString()} 条）`
        : `${base}${max ? `（本地库上限 ${max.toLocaleString()} 条）` : ''}`;
    }
    const feedBox = $('#url-feeds-list');
    if (feedBox) {
      feedBox.innerHTML = feeds.length
        ? feeds.map((feed) => `<div class="entry"><div class="entry-main">
            <div class="entry-title">${escapeHtml(feed.name || feed.id || '源')}
              <span class="startup-badge">${escapeHtml(feed.category_label || '未分类')}</span>${feed.ok
              ? `<span class="startup-badge is-ok">${feed.count || 0} 条</span>`
              : '<span class="startup-badge is-warn">失败</span>'}</div>
            <div class="entry-sub mono">${escapeHtml(feed.homepage || feed.url || '')}${feed.error ? ` · ${escapeHtml(feed.error)}` : ''}</div>
          </div></div>`).join('')
        : '<p class="panel-note">还没有更新公开源。点上方「更新公开源」从公开聚合源拉取。</p>';
    }
    const box = $('#url-sample');
    if (!box) return;
    const sample = (data && Array.isArray(data.sample)) ? data.sample : [];
    if (!sample.length) {
      box.innerHTML = '<p class="panel-note">还没有导入记录。可导入本地清单或更新公开源。</p>';
      return;
    }
    box.innerHTML = sample.map((domain) =>
      `<div class="entry"><div class="entry-main"><div class="entry-title mono">${escapeHtml(domain)}</div></div></div>`
    ).join('') + ((data.count || 0) > sample.length
      ? `<p class="panel-note">仅显示前 ${sample.length} 条，共 ${data.count} 条。</p>` : '');
  }

  async function searchUrlLibrary() {
    const input = $('#url-search-input');
    const box = $('#url-search-results');
    const query = ((input && input.value) || '').trim();
    if (!query) { if (box) box.innerHTML = ''; return; }
    if (box) box.innerHTML = '<p class="panel-note">正在搜索…</p>';
    try {
      const data = await callApi('url_search', query, 50);
      if (!data || data.ok === false) throw new Error((data && data.error) || '搜索失败');
      const items = Array.isArray(data.items) ? data.items : [];
      if (!box) return;
      if (!items.length) {
        box.innerHTML = '<p class="panel-note">没有匹配的域名。</p>';
        return;
      }
      box.innerHTML = items.map((item) => {
        const labels = (item.categories || []).join(' / ');
        return `<div class="entry"><div class="entry-main">
          <div class="entry-title mono">${escapeHtml(item.domain || '')}</div>
          <div class="entry-meta">${escapeHtml(labels || '未分类')}${item.sources ? ` · ${escapeHtml(item.sources.join('、'))}` : ''}</div>
        </div></div>`;
      }).join('');
    } catch (error) {
      if (box) box.innerHTML = `<p class="panel-note">搜索失败：${escapeHtml(error.message)}</p>`;
    }
  }

  async function importUrlFile(file) {
    if (!file) return;
    if (file.size > 20 * 1024 * 1024) {
      toast('文件超过 20MB，请只导出恶意网址规则');
      return;
    }
    try {
      const text = await file.text();
      const response = await callApi('url_import_text', text, '本地导入', file.name);
      if (!response || response.ok === false) throw new Error((response && response.error) || '导入失败');
      toast(`已导入 ${response.count} 个域名${response.truncated ? '（超过 5000 条，已截断）' : ''}`);
      await loadUrlLibrary();
    } catch (error) {
      toast(`导入失败：${error.message}`);
    }
  }

  async function updateUrlFeeds(full = false) {
    const button = full ? $('#url-feeds-full') : $('#url-feeds-update');
    if (button) { button.disabled = true; button.textContent = full ? '全量更新中…' : '更新中…'; }
    try {
      const response = await callApi('url_feeds_update', null, Boolean(full));
      if (!response || response.ok === false) throw new Error((response && response.error) || '更新失败');
      const failed = (response.feeds || []).filter((feed) => !feed.ok).length;
      toast(`公开源已更新：${response.count || 0} 条${failed ? `，${failed} 个源失败` : ''}`);
      await loadUrlLibrary();
    } catch (error) {
      toast(`更新公开源失败：${error.message}`);
    } finally {
      if (button) { button.disabled = false; button.textContent = full ? '全量更新' : '更新公开源'; }
    }
  }

  async function exportUrlLibrary(limit = 0) {
    try {
      const response = await callApi('url_export', Number(limit) || 0);
      if (!response || response.ok === false) throw new Error((response && response.error) || '导出失败');
      if (!response.count) { toast('网址库为空'); return; }
      const blob = new Blob([response.text || ''], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = limit ? `dreamav-urls-top${limit}.txt` : 'dreamav-urls.txt';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
      toast(`已导出 ${response.count} 个域名${response.total && response.total > response.count
        ? `（共 ${response.total}）` : ''}`);
    } catch (error) {
      toast(`导出失败：${error.message}`);
    }
  }

  async function clearUrlLibrary() {
    if (!await uiConfirm('清空网址库', '清空本地网址库？已导入和手动添加的域名都会被移除。', '清空', true)) return;
    try {
      const response = await callApi('url_clear');
      if (!response || response.ok === false) throw new Error((response && response.error) || '清空失败');
      toast('网址库已清空');
      await loadUrlLibrary();
    } catch (error) {
      toast(`清空失败：${error.message}`);
    }
  }

  async function loadQuarantine() {
    const list = $('#quarantine-list');
    list.innerHTML = '<div class="entry-empty">正在读取隔离区…</div>';
    try {
      const entries = await callApi('quarantine_list');
      if (!Array.isArray(entries) || !entries.length) {
        list.innerHTML = '<div class="entry-empty">隔离区为空。<br />被隔离的文件会以混淆形式保存在本机，并可随时还原。</div>';
      } else {
        list.innerHTML = entries.map((entry) => `
          <label class="entry">
            <input type="checkbox" class="q-check" data-sha="${escapeHtml(entry.sha256)}" />
            <span class="entry-main">
              <span class="entry-title" title="${escapeHtml(entry.original_path || '')}">${escapeHtml(basename(entry.original_path || ''))}</span>
              <span class="entry-sub" title="${escapeHtml(entry.original_path || '')}">${escapeHtml(entry.original_path || '')}</span>
              <span class="entry-meta">${verdictBadge(entry.verdict || 'malicious')} · ${escapeHtml(entry.quarantined_at || '')} · <span class="mono">${escapeHtml(String(entry.sha256 || '').slice(0, 12))}…</span></span>
            </span>
          </label>`).join('');
      }
      $('#quarantine-summary').textContent = `共 ${Array.isArray(entries) ? entries.length : 0} 条隔离记录`;
    } catch (error) {
      list.innerHTML = `<div class="entry-empty">读取失败：${escapeHtml(error.message)}</div>`;
    }
  }

  async function quarantineAction(kind) {
    const hashes = $$('.q-check:checked').map((box) => box.dataset.sha).filter(Boolean);
    if (!hashes.length) { toast('请先勾选条目'); return; }
    try {
      const response = kind === 'restore'
        ? await callApi('quarantine_restore', hashes)
        : await callApi('quarantine_delete', hashes);
      if (!response.ok) { toast(response.error || '操作失败'); return; }
      toast(kind === 'restore' ? `已还原 ${response.restored} 个文件` : `已删除 ${response.removed} 条隔离记录`);
      await loadQuarantine();
    } catch (error) {
      toast(`操作失败：${error.message}`);
    }
  }

  async function exportQuarantineCsv() {
    try {
      const response = await callApi('export_quarantine_csv');
      if (!response || response.ok === false) throw new Error((response && response.error) || '导出失败');
      toast(`已导出 ${response.count || 0} 条隔离记录：${response.path || ''}`);
    } catch (error) {
      toast(`导出隔离清单失败：${error.message}`);
    }
  }

  async function exportTrustCsv() {
    try {
      const response = await callApi('export_trust_csv');
      if (!response || response.ok === false) throw new Error((response && response.error) || '导出失败');
      toast(`已导出 ${response.count || 0} 条信任记录：${response.path || ''}`);
    } catch (error) {
      toast(`导出信任清单失败：${error.message}`);
    }
  }

  /* ---------------------------------------------------------------- 信任区 */
  async function loadTrust() {
    const list = $('#trust-list');
    list.innerHTML = '<div class="entry-empty">正在读取信任区…</div>';
    try {
      const data = await callApi('trust_entries');
      const entries = (data && data.entries) || [];
      if (!entries.length) {
        list.innerHTML = '<div class="entry-empty">信任库为空。<br />可把确认安全的工具加入信任；文件仍由引擎扫描，信任库只提供内容哈希匹配与来源记录。</div>';
      } else {
        list.innerHTML = entries.map((entry) => {
          const hash = entry.sha256 || '';
          const source = entry.source === 'user' ? '用户添加'
            : (entry.source === 'quarantine' ? '隔离区还原' : entry.source || '未知');
          const path = entry.path || '仅哈希（无路径记录）';
          return `<label class="entry">
            <input type="checkbox" class="t-check" data-sha="${escapeHtml(hash)}" />
            <span class="entry-main">
              <span class="entry-title mono" title="${escapeHtml(hash)}">${escapeHtml(hash)}</span>
              <span class="entry-sub">${escapeHtml(source)} · ${escapeHtml(path)}</span>
            </span>
          </label>`;
        }).join('');
      }
      $('#trust-summary').textContent = `共 ${entries.length} 条信任记录`;
    } catch (error) {
      list.innerHTML = `<div class="entry-empty">读取失败：${escapeHtml(error.message)}</div>`;
    }
  }

  async function removeTrust() {
    const hashes = $$('.t-check:checked').map((box) => box.dataset.sha).filter(Boolean);
    if (!hashes.length) { toast('请先勾选条目'); return; }
    try {
      const response = await callApi('trust_remove', hashes);
      if (!response.ok) { toast(response.error || '移除失败'); return; }
      toast(`已移除 ${hashes.length} 条白名单`);
      await loadTrust();
    } catch (error) {
      toast(`移除失败：${error.message}`);
    }
  }

  async function addTrustFile() {
    try {
      const response = await callApi('trust_add_file');
      if (!response.ok) { toast(response.error || '添加失败'); return; }
      toast('已加入信任');
      await loadTrust();
    } catch (error) {
      toast(`添加失败：${error.message}`);
    }
  }

  /* ---------------------------------------------------------------- 日志 */
  async function refreshLog() {
    if (state.logLoading) return;
    state.logLoading = true;
    try {
      const lines = Number($('#log-lines').value) || 500;
      const text = await callApi('log_tail', lines);
      const view = $('#log-view');
      const nearBottom = view.scrollTop + view.clientHeight >= view.scrollHeight - 32;
      view.textContent = text || '（日志为空）';
      if (nearBottom) view.scrollTop = view.scrollHeight;
      $('#log-path').textContent = (state.status && state.status.log_file) || '';
    } catch (error) {
      $('#log-view').textContent = `读取日志失败：${error.message}`;
    } finally {
      state.logLoading = false;
    }
  }

  function startLogPolling() {
    stopLogPolling();
    refreshLog();
    const live = $('#log-live');
    if (live.checked) {
      state.logTimer = setInterval(() => {
        if (state.panel === 'log' && $('#log-live').checked) refreshLog();
      }, 2000);
    }
  }

  /* ---------------------------------------------------------------- 安全时间线 */
  function timelineTime(event) {
    const ts = Number(event.ts);
    if (!Number.isFinite(ts) || ts <= 0) return event.time || '—';
    return new Date(ts * 1000).toLocaleTimeString('zh-CN', { hour12: false });
  }

  function renderTimeline(data) {
    const box = $('#timeline-list');
    if (!box) return;
    const events = (data && data.events) || [];
    const stats = (data && data.stats) || {};
    if ($('#timeline-stats')) {
      $('#timeline-stats').textContent = `共 ${stats.total || 0} 条 · 当前显示 ${events.length} 条` +
        (data && data.errors && data.errors.length ? ` · ${data.errors.join('；')}` : '');
    }
    if (!events.length) {
      box.innerHTML = '<div class="tl-empty"><div class="tl-empty-icon">'
        + '<svg class="icon"><use href="#i-history"/></svg></div>'
        + '<div class="tl-empty-title">没有匹配的事件</div>'
        + '<p class="tl-empty-text">调整筛选条件，或启动主动防御、执行一次扫描后再看。</p></div>';
      return;
    }
    box.innerHTML = events.map((event) => {
      const kind = escapeHtml(event.kind || 'event');
      const title = escapeHtml(event.process || event.path || event.detail || event.rule_id || '事件');
      const detail = event.detail || event.command || event.path || '';
      const chain = Array.isArray(event.ancestry) && event.ancestry.length
        ? event.ancestry.slice(0, 5).reverse().map((item) => item.name || item.path).filter(Boolean).join(' › ')
        : '';
      const rule = event.rule_id ? `<div class="timeline-rule">${escapeHtml(event.rule_id)}</div>` : '';
      return `<div class="timeline-item">
        <div class="timeline-time">${escapeHtml(timelineTime(event))}</div>
        <div class="timeline-main">
          <div class="timeline-head"><span class="timeline-kind">${kind}</span>
            <span class="timeline-title">${title}</span>
            ${event.pid ? `<button class="mini-btn" type="button" data-tree-pid="${escapeHtml(event.pid)}">进程树</button>` : ''}
            <button class="mini-btn" type="button" data-evidence-pid="${escapeHtml(event.pid || '')}" data-evidence-path="${escapeHtml(event.path || '')}">证据包</button>
            ${event.pid ? `<button class="mini-btn" type="button" data-respond-pid="${escapeHtml(event.pid)}" data-respond-path="${escapeHtml(event.path || '')}">应急响应</button>` : ''}</div>
          ${detail ? `<div class="timeline-detail">${escapeHtml(String(detail).slice(0, 500))}</div>` : ''}
          ${chain ? `<div class="timeline-chain">祖先：${escapeHtml(chain)}</div>` : ''}
          ${rule}
        </div>
      </div>`;
    }).join('');
  }

  function renderTreeNodes(nodes, roots, parent = 0, depth = 0) {
    return roots.map((pid) => {
      const node = nodes.find((item) => Number(item.pid) === Number(pid));
      if (!node) return '';
      const name = escapeHtml(node.name || node.path || `PID ${pid}`);
      return `<div class="timeline-tree-node" style="padding-left:${depth * 18}px">
        └ ${name} <span class="pid">PID ${escapeHtml(String(pid))} · 事件 ${Number(node.events) || 0}</span>
        ${renderTreeNodes(nodes, node.children || [], pid, depth + 1)}
      </div>`;
    }).join('');
  }

  async function loadTimelineTree(pid) {
    const box = $('#timeline-tree');
    if (!box) return;
    box.hidden = false;
    box.innerHTML = '<p class="panel-note">正在构建进程树…</p>';
    try {
      const data = await callApi('timeline_tree', pid);
      if (!data || !data.ok) throw new Error((data && data.error) || '构建失败');
      box.innerHTML = `<div class="panel-note">进程树（PID ${escapeHtml(String(pid))}，按事件祖先快照推测）</div>` +
        (data.nodes && data.nodes.length
          ? renderTreeNodes(data.nodes, data.roots || [], pid)
          : '<p class="panel-note">没有可用的祖先快照。</p>');
    } catch (error) {
      box.innerHTML = `<p class="panel-note is-error-text">${escapeHtml(error.message)}</p>`;
    }
  }

  async function loadTimeline() {
    const box = $('#timeline-list');
    if (box) box.innerHTML = '<p class="panel-note">正在读取时间线…</p>';
    try {
      const query = ($('#timeline-filter') && $('#timeline-filter').value.trim()) || '';
      const kind = ($('#timeline-kind') && $('#timeline-kind').value) || '';
      const severity = ($('#timeline-severity') && $('#timeline-severity').value) || '';
      const data = await callApi('timeline_events', 300, query, kind, severity);
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取失败');
      renderTimeline(data);
    } catch (error) {
      if (box) box.innerHTML = `<p class="panel-note is-error-text">读取时间线失败：${escapeHtml(error.message)}</p>`;
    }
  }

  /* ---------------------------------------------------------------- SandboxCatch MCP */
  function setSandboxConnection(stateText, isError) {
    const chip = $('#sandbox-conn-state');
    if (!chip) return;
    chip.classList.toggle('is-error', Boolean(isError));
    chip.classList.toggle('is-busy', stateText === '连接中');
    $('#sandbox-conn-text').textContent = stateText;
  }

  function renderSandbox(data) {
    const status = (data && data.status) || {};
    const ai = (data && data.ai) || {};
    const connected = Boolean(data && data.ok);
    setSandboxConnection(connected ? '已连接' : '未连接', !connected);
    $('#sandbox-running').textContent = status.running ? (status.stopping ? '停止中' : '运行中') : '空闲';
    $('#sandbox-sample').textContent = status.sample_name || '—';
    $('#sandbox-sample').title = status.sample || '';
    $('#sandbox-mode').textContent = status.mode || '—';
    $('#sandbox-progress').textContent = status.running ? `${status.progress || 0}%` : '—';
    $('#sandbox-risk').textContent = status.result_available
      ? `${status.risk_level || '未知'} · ${status.risk_score ?? 0}`
      : '—';
    const control = Boolean(data && data.allow_control);
    const canControl = Boolean(status.mcp && status.mcp.control_enabled);
    $('#sandbox-start').disabled = !connected || !control || !canControl || Boolean(status.running);
    $('#sandbox-stop').disabled = !connected || !control || !Boolean(status.running);
    $('#sandbox-config-note').textContent = !connected
      ? ((data && data.error) || '无法连接 SandboxCatch MCP；确认沙箱已启动服务器并填入令牌。')
      : `控制：${canControl ? '已允许' : '只读'} · AI：${ai.configured ? `${ai.model || '已配置'} (${ai.protocol_label || ai.protocol || ''})` : '未配置'}`;
    if (ai.configured === false && $('#sandbox-ai-state').textContent === 'AI 未请求。') {
      $('#sandbox-ai-state').textContent = 'SandboxCatch 尚未配置 AI；请在沙箱的 AI 接口设置中保存端点、模型和密钥。';
    }
  }

  async function loadSandbox() {
    if (!state.sandbox) setSandboxConnection('连接中', false);
    try {
      const cfg = await callApi('mcp_config');
      if (cfg.ok) {
        $('#sandbox-endpoint').value = cfg.endpoint || '';
        $('#sandbox-allow-control').checked = Boolean(cfg.allow_control);
        $('#sandbox-token').value = '';
        $('#sandbox-token').placeholder = cfg.token_configured ? '已保存令牌（留空保持）' : '请输入 Bearer 令牌';
      }
      const data = await callApi('mcp_status');
      state.sandbox = data;
      renderSandbox(data);
      const deepCap = await callApi('deep_capabilities');
      if (deepCap && deepCap.ok && !deepBusy) {
        setDeepState(deepCap.available
          ? `本地深入分析可用（行为预算默认 ${deepCap.default_seconds}s）；选好文件后点「开始深入分析」。`
          : '本地深入分析不可用：缺少 unicorn / capstone 依赖。');
      }
    } catch (error) {
      state.sandbox = { ok: false, error: error.message };
      renderSandbox(state.sandbox);
    }
  }

  /* ---------------------------------------------------------------- 本地深入分析（沙箱式） */
  // 只做静态画像 + unicorn 指令级模拟；不执行样本。真机隔离仍走 SandboxCatch。
  let deepJobId = null;
  let deepTimer = null;
  let deepBusy = false;

  function setDeepState(text) {
    const el = $('#deep-state');
    if (el) el.textContent = text;
  }

  function describeApi(item) {
    if (typeof item === 'string') return item;
    if (item && typeof item === 'object') return item.name || item.api || item.func || JSON.stringify(item);
    return String(item);
  }

  function renderDeepReport(job) {
    const el = $('#deep-report');
    if (!el) return;
    const report = job.report || {};
    const lines = [];
    const scan = report.scan || {};
    lines.push(`文件: ${report.path || job.path || '—'}`);
    lines.push(`SHA256: ${report.sha256 || '—'}`);
    lines.push(`大小: ${humanSize(report.size)}   分析耗时: ${humanMs(report.elapsed_ms)}`);
    if (scan.verdict) {
      const label = VERDICT_LABEL[scan.verdict] || scan.verdict;
      lines.push(`本次扫描判定: ${label}  分数 ${Number(scan.score || 0).toFixed(4)}${scan.detection ? `  检测名 ${scan.detection}` : ''}`);
    }
    const staticInfo = report.static || {};
    const pe = staticInfo.pe || {};
    if (pe.available) {
      lines.push(`PE: machine=${pe.machine}  subsystem=${pe.subsystem}  节区=${(pe.sections || []).length}  ` +
        `导入 DLL=${(pe.imports && pe.imports.dlls ? pe.imports.dlls.length : 0)}  函数=${(pe.imports && pe.imports.function_count) || 0}  ` +
        `overlay=${humanSize(pe.overlay_bytes)}`);
      const secs = (pe.sections || []).slice(0, 8)
        .map((s) => `${s.name}(熵${s.entropy}${s.executable ? '/X' : ''}${s.writable ? '/W' : ''})`).join(' ');
      if (secs) lines.push(`节区明细: ${secs}`);
      const sus = (pe.imports && pe.imports.suspicious) || [];
      if (sus.length) lines.push(`高危导入: ${sus.join(', ')}`);
    } else {
      lines.push(`PE: ${pe.reason || '不是有效 PE'}`);
    }
    if (typeof staticInfo.entropy === 'number') lines.push(`文件熵: ${staticInfo.entropy}`);
    const iocs = staticInfo.iocs || {};
    if ((iocs.urls || []).length) lines.push(`URL(${iocs.urls.length}): ${iocs.urls.slice(0, 5).join('  ')}`);
    if ((iocs.ips || []).length) lines.push(`IP(${iocs.ips.length}): ${iocs.ips.slice(0, 5).join('  ')}`);
    if (iocs.note) lines.push(`IOC 口径: ${iocs.note}`);
    const b = report.behavior || {};
    if (b.status === 'skipped' || b.status === 'not_applicable') {
      lines.push(`行为模拟: 未运行 — ${b.reason || b.status}`);
    } else if (b.error) {
      lines.push(`行为模拟: 失败 — ${b.error}`);
    } else {
      lines.push(`行为模拟: emulated=${b.emulated}  评分=${Number(b.score || 0).toFixed(2)}  ` +
        `指令≈${b.insns || 0}${b.insns_lower_bound ? '+' : ''}  API=${b.api_calls || 0}  停止原因=${b.stopped_reason || '—'}`);
      const cats = Object.entries(b.categories || {}).filter(([, v]) => Number(v) > 0);
      if (cats.length) lines.push(`行为类别: ${cats.map(([k, v]) => `${k}=${Number(v).toFixed(2)}`).join('  ')}`);
      const apis = b.top_apis || [];
      if (apis.length) lines.push(`高频 API: ${apis.slice(0, 8).map(describeApi).join(', ')}`);
      const ev = b.evidence || {};
      const evLines = Object.entries(ev).slice(0, 4)
        .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.slice(0, 3).join(' / ') : v}`);
      if (evLines.length) lines.push(`证据: ${evLines.join('  |  ')}`);
    }
    lines.push('');
    lines.push('限制说明:');
    (report.limitations || []).forEach((item) => lines.push(`  - ${item}`));
    el.textContent = lines.join('\n');
    el.hidden = false;
    setTimeout(() => {
      try { el.scrollIntoView({ behavior: 'smooth', block: 'center' }); } catch { /* 老 WebView2 不支持 */ }
    }, 60);
  }

  async function pollDeep(jobId) {
    deepJobId = jobId;
    if (deepTimer) { clearTimeout(deepTimer); deepTimer = null; }
    const tick = async () => {
      try {
        const response = await callApi('deep_poll', jobId);
        if (!response.ok) { setDeepState(`分析任务丢失：${response.error || '未知错误'}`); return; }
        const job = response.job || {};
        if (job.state === 'running') {
          const elapsed = Math.max(1, Math.round(Date.now() / 1000 - Number(job.started || 0)));
          setDeepState(`正在分析…已 ${elapsed}s（行为模拟预算 ${job.seconds}s，在独立子进程里跑）`);
          deepTimer = setTimeout(tick, 800);
          return;
        }
        if (job.state === 'done') {
          deepBusy = false;
          setDeepState('分析完成（本地指令级模拟，不是真机沙箱）。');
          renderDeepReport(job);
        } else {
          deepBusy = false;
          setDeepState(`分析失败：${job.error || '未知错误'}`);
        }
      } catch (error) {
        deepBusy = false;
        setDeepState(`分析轮询失败：${error.message}`);
      }
    };
    tick();
  }

  async function startDeep(path) {
    if (!path) { toast('请先选择文件：结果详情里点「深入分析」会自动带入'); return; }
    const reportEl = $('#deep-report');
    if (reportEl) { reportEl.hidden = true; reportEl.textContent = ''; }
    deepBusy = true;
    setDeepState('正在启动本地深入分析…');
    try {
      const response = await callApi('deep_start', path, 8);
      if (!response.ok) {
        deepBusy = false;
        setDeepState(`无法启动：${response.error || '未知错误'}`);
        toast(response.error || '无法启动深入分析');
        return;
      }
      pollDeep(response.job_id);
    } catch (error) {
      deepBusy = false;
      setDeepState(`无法启动：${error.message}`);
    }
  }

  function deepFromDetail() {
    const result = state.results[state.selectedIndex];
    if (!result) { toast('没有选中的结果'); return; }
    openPanel('sandbox');
    if ($('#deep-path')) $('#deep-path').value = result.path || '';
    if ($('#sandbox-sample-path')) $('#sandbox-sample-path').value = result.path || '';
    startDeep(result.path || '');
  }

  function deepFromPanel() {
    const typed = ($('#deep-path') && $('#deep-path').value.trim()) || '';
    const selected = state.results[state.selectedIndex];
    startDeep(typed || (selected && selected.path) || '');
  }

  async function saveSandboxConfig() {
    const endpoint = $('#sandbox-endpoint').value.trim();
    const token = $('#sandbox-token').value.trim();
    const allow = $('#sandbox-allow-control').checked;
    try {
      const response = await callApi('mcp_save_config', endpoint, token, allow);
      if (!response.ok) { toast(response.error || '保存失败'); return; }
      $('#sandbox-token').value = '';
      toast('SandboxCatch MCP 配置已保存');
      await loadSandbox();
    } catch (error) {
      toast(`保存失败：${error.message}`);
    }
  }

  async function startSandboxScan() {
    const sample = $('#sandbox-sample-path').value.trim();
    const mode = $('#sandbox-mode-select').value;
    const duration = Number($('#sandbox-duration').value) || 30;
    const payload = { mode, duration_s: duration };
    if (sample) payload.sample = sample;
    try {
      const response = await callApi('mcp_start', payload);
      if (!response.ok) { toast(response.error || '启动失败'); return; }
      toast('已请求 SandboxCatch 启动分析');
      $('#sandbox-sample-path').value = '';
      await loadSandbox();
    } catch (error) {
      toast(`启动失败：${error.message}`);
    }
  }

  async function stopSandboxScan() {
    try {
      const response = await callApi('mcp_stop');
      if (!response.ok) { toast(response.error || '停止失败'); return; }
      toast('已请求停止 SandboxCatch 分析');
      await loadSandbox();
    } catch (error) {
      toast(`停止失败：${error.message}`);
    }
  }

  function stopSandboxAiPoll() {
    if (state.sandboxAiTimer) {
      clearInterval(state.sandboxAiTimer);
      state.sandboxAiTimer = null;
    }
  }

  async function pollSandboxAi() {
    if (!state.sandboxAiJob) return;
    try {
      const response = await callApi('mcp_ai_poll', state.sandboxAiJob);
      if (!response.ok) {
        $('#sandbox-ai-state').textContent = response.error || 'AI 任务查询失败';
        stopSandboxAiPoll();
        return;
      }
      const job = response.job || {};
      $('#sandbox-ai-state').textContent = `AI 任务 ${job.status || 'unknown'}${job.error ? `：${job.error}` : ''}`;
      if (job.text) {
        const output = $('#sandbox-ai-output');
        output.hidden = false;
        output.textContent = job.text;
      }
      if (['completed', 'error', 'cancelled'].includes(job.status)) {
        stopSandboxAiPoll();
        state.sandboxAiJob = '';
      }
    } catch (error) {
      $('#sandbox-ai-state').textContent = `AI 任务查询失败：${error.message}`;
      stopSandboxAiPoll();
    }
  }

  async function askSandboxAi(question) {
    if (!question.trim()) { toast('请先输入问题'); return; }
    stopSandboxAiPoll();
    $('#sandbox-ai-state').textContent = '正在提交 AI 任务…';
    $('#sandbox-ai-output').hidden = true;
    try {
      const response = await callApi('mcp_ai', { question });
      if (!response.ok) { $('#sandbox-ai-state').textContent = response.error || 'AI 请求失败'; return; }
      const job = response.job || {};
      state.sandboxAiJob = job.job_id || '';
      $('#sandbox-ai-state').textContent = `AI 任务 ${job.status || 'queued'}…`;
      if (state.sandboxAiJob) state.sandboxAiTimer = setInterval(pollSandboxAi, 1200);
    } catch (error) {
      $('#sandbox-ai-state').textContent = `AI 请求失败：${error.message}`;
    }
  }

  async function cancelSandboxAi() {
    if (!state.sandboxAiJob) { toast('没有进行中的 AI 任务'); return; }
    try {
      await callApi('mcp_ai_cancel', state.sandboxAiJob);
      stopSandboxAiPoll();
      state.sandboxAiJob = '';
      $('#sandbox-ai-state').textContent = 'AI 任务已取消';
    } catch (error) {
      toast(`取消失败：${error.message}`);
    }
  }

  /* ---------------------------------------------------------------- 引擎 / 关于 */
  async function loadEngines() {
    const status = state.status || (await ensureStatus());
    if (!status || !status.ok) {
      $('#engine-list').innerHTML = '<div class="entry-empty">无法读取引擎状态：本地服务未连接。</div>';
      return;
    }
    const engines = Array.isArray(status.engines) && status.engines.length ? status.engines : FALLBACK_ENGINES;
    $('#engine-list').innerHTML = engines.map((engine) => {
      const stateClass = engine.loaded ? 'ok' : (engine.status === 'partial' ? 'warn' : 'off');
      const tagClass = engine.loaded ? 'ok' : (engine.status === 'partial' ? 'warn' : '');
      return `<div class="engine-row">
        <span class="engine-state ${stateClass}">${ICON(engine.loaded ? 'i-check' : (engine.status === 'partial' ? 'i-alert' : 'i-minus'))}</span>
        <div class="engine-copy">
          <div class="engine-name">${escapeHtml(engine.display)}<span class="engine-tag ${tagClass}">${escapeHtml(engineStatusText(engine))}</span></div>
          <div class="engine-role">${escapeHtml(engine.role || '')}</div>
          <div class="engine-note">${escapeHtml(engine.note || '')}</div>
        </div>
      </div>`;
    }).join('');

    const packers = status.packers || null;
    if (packers && Number(packers.recognized_families)) {
      $('#packer-summary').textContent = `识别 ${packers.recognized_families} 个壳家族，其中 ${packers.with_recipe || 0} 个有专用去壳配方。`;
      $('#packer-chips').innerHTML = (packers.families || []).map((family) =>
        `<span class="chip-static ${family.recipe ? 'has-recipe' : ''}" title="${escapeHtml(family.recipe ? `去壳配方：${family.recipe}` : '仅识别')}">${escapeHtml(family.name)}</span>`).join('');
    } else {
      $('#packer-summary').textContent = '壳识别未加载。';
      $('#packer-chips').innerHTML = '';
    }

    const notes = Array.isArray(status.notes) ? status.notes : [];
    $('#engine-notes').innerHTML = notes.length
      ? notes.map((note) => `<li>${escapeHtml(note)}</li>`).join('')
      : '<li>没有加载备注</li>';
    const trust = status.signature_trust || {};
    const trustText = trust.organizations
      ? `签名信任 ${trust.base_organizations || trust.organizations} 个主体 / ${trust.organizations} 条别名 · 校验缓存 ${trust.cache_entries || 0} 条`
      : '';
    const worker = status.unpack_worker || {};
    const workerText = worker.enabled
      ? `拆解 worker ${worker.alive ? '已热' : '待命'}${worker.requests ? ` · 已复用 ${worker.requests} 次` : ''}`
      : '';
    $('#engine-foot').textContent = [
      trustText,
      workerText,
      status.root || '',
      status.version ? `v${status.version}` : '',
    ].filter(Boolean).join(' · ');
    $('#about-version').textContent = status.version ? `v${status.version}` : '—';
  }

  async function loadShellMenu() {
    try {
      const data = await callApi('shell_menu_status');
      const badge = $('#shell-menu-badge');
      const note = $('#shell-menu-status');
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取失败');
      if (badge) {
        badge.textContent = data.available ? (data.enabled ? '已启用' : '未启用') : '不可用';
        badge.classList.toggle('is-ok', Boolean(data.available && data.enabled));
      }
      if (note) {
        note.textContent = data.available
          ? (data.enabled ? `已注册：${data.command || ''}` : '当前未注册右键菜单。')
          : (data.reason || '请使用发布包');
      }
      if ($('#shell-menu-enable')) $('#shell-menu-enable').disabled = !data.available;
      if ($('#shell-menu-disable')) $('#shell-menu-disable').disabled = !data.available || !data.enabled;
    } catch (error) {
      if ($('#shell-menu-badge')) $('#shell-menu-badge').textContent = '读取失败';
      if ($('#shell-menu-status')) $('#shell-menu-status').textContent = error.message;
    }
  }

  async function changeShellMenu(action) {
    try {
      const response = await callApi(action === 'enable' ? 'shell_menu_enable' : 'shell_menu_disable');
      if (!response || response.ok === false) throw new Error((response && response.error) || '操作失败');
      toast(action === 'enable' ? '已启用资源管理器右键扫描' : '已移除右键扫描菜单');
      await loadShellMenu();
    } catch (error) {
      toast(`${action === 'enable' ? '启用' : '移除'}失败：${error.message}`);
    }
  }

  function loadAbout() {
    const status = state.status;
    if (!status) return;
    $('#about-version').textContent = status.version ? `v${status.version}` : '—';
    $('#about-root').textContent = status.root || '—';
    $('#about-log').textContent = status.log_file || '—';
    $('#about-reports').textContent = status.reports_dir || '—';
    void loadShellMenu();
  }

  /* ---------------------------------------------------------------- 扫描选项浮层 */
  /* ---------------------------------------------------------------- 主题 */
  const THEME_PREFS = ['system', 'light', 'dark'];
  const THEME_LABELS = { system: '跟随系统', light: '浅色', dark: '深色' };
  const THEME_ICONS = { system: 'i-monitor', light: 'i-sun', dark: 'i-moon' };
  const themeMedia = window.matchMedia('(prefers-color-scheme: dark)');

  function themePref() {
    return document.documentElement.dataset.themePref || 'system';
  }

  function applyTheme(pref, { persist = true, animate = false } = {}) {
    const next = THEME_PREFS.includes(pref) ? pref : 'system';
    const dark = next === 'dark' || (next === 'system' && themeMedia.matches);
    if (animate) {
      document.documentElement.classList.add('theme-anim');
      setTimeout(() => document.documentElement.classList.remove('theme-anim'), 280);
    }
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    document.documentElement.dataset.themePref = next;
    const button = $('#theme-toggle');
    if (button) {
      button.title = `主题：${THEME_LABELS[next]}（点击切换，Shift+点击跟随系统）`;
      button.setAttribute('aria-label', `主题：${THEME_LABELS[next]}，点击切换`);
      const use = button.querySelector('use');
      if (use) use.setAttribute('href', `#${THEME_ICONS[next]}`);
    }
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.content = dark ? '#0b1017' : '#ffffff';
    // 让 WebView2 宿主同步标题栏/窗口底色/原生告警配色。
    const bridge = window.chrome && window.chrome.webview;
    if (bridge && typeof bridge.postMessage === 'function') {
      try { bridge.postMessage(JSON.stringify({ type: 'dreamav.theme', dark })); } catch { /* 宿主不可用 */ }
    }
    if (persist) {
      try { localStorage.setItem('dreamav.theme', next); } catch { /* 忽略 */ }
    }
  }

  function cycleTheme(event) {
    if (event && event.shiftKey) {
      applyTheme('system', { animate: true });
      toast(`主题：${THEME_LABELS.system}`);
      return;
    }
    const dark = document.documentElement.dataset.theme === 'dark';
    const next = dark ? 'light' : 'dark';
    applyTheme(next, { animate: true });
    toast(`主题：${THEME_LABELS[next]}`);
  }

  function initTheme() {
    applyTheme(themePref(), { persist: false });
    const button = $('#theme-toggle');
    if (button) button.addEventListener('click', cycleTheme);
    themeMedia.addEventListener?.('change', () => {
      if (themePref() === 'system') applyTheme('system', { persist: false, animate: true });
    });
    window.__dreamavSetTheme = (pref) => applyTheme(pref, { animate: true });
  }

  function setOptionsOpen(open) {
    state.optionsOpen = open;
    $('#options').hidden = !open;
    $('#toggle-options').setAttribute('aria-expanded', String(open));
  }

  /* ---------------------------------------------------------------- 初始化 */
  function bindEvents() {
    $$('.mode').forEach((button) => {
      button.addEventListener('click', () => {
        if (state.scanning) { toast('扫描进行中，请先停止或等待完成'); return; }
        setMode(button.dataset.mode);
      });
    });

    const railMore = $('#rail-more-pop');
    const railMoreBtn = $('#rail-more-btn');
    if (railMoreBtn) {
      railMoreBtn.addEventListener('click', (event) => {
        event.stopPropagation();
        if (railMore) {
          railMore.hidden = !railMore.hidden;
          railMoreBtn.setAttribute('aria-expanded', String(!railMore.hidden));
        }
      });
    }
    document.querySelectorAll('[data-rail-panel]').forEach((button) => {
      button.addEventListener('click', () => {
        if (railMore) railMore.hidden = true;
        if (railMoreBtn) railMoreBtn.setAttribute('aria-expanded', 'false');
        openPanel(button.dataset.railPanel);
      });
    });
    document.addEventListener('click', (event) => {
      if (railMore && !railMore.hidden && !event.target.closest('.rail-more-pop')
          && !event.target.closest('#rail-more-btn')) {
        railMore.hidden = true;
        railMoreBtn?.setAttribute('aria-expanded', 'false');
      }
    });
    const windowMenuPop = $('#window-menu-pop');
    $('#window-menu-btn')?.addEventListener('click', (event) => {
      event.stopPropagation();
      if (windowMenuPop) windowMenuPop.hidden = !windowMenuPop.hidden;
    });
    document.querySelectorAll('[data-open-window]').forEach((button) => {
      button.addEventListener('click', () => {
        if (windowMenuPop) windowMenuPop.hidden = true;
        openNativeWindow(button.dataset.openWindow);
      });
    });
    document.addEventListener('click', (event) => {
      if (windowMenuPop && !windowMenuPop.hidden && !event.target.closest('.topbar-menu')) {
        windowMenuPop.hidden = true;
      }
    });
    $('#panel-detach')?.addEventListener('click', () => {
      const key = state.panel === "guard" ? "settings"
        : state.panel === "log" ? "logs" : state.panel;
      if (WINDOW_PANEL_MAP[key]) openNativeWindow(key);
      else toast('当前面板没有独立窗口');
    });
    $('#add-path').addEventListener('click', commitPathInput);
    $('#path-input').addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); commitPathInput(); }
    });
    $('#pick-folders').addEventListener('click', openDirPicker);
    $('#dp-close').addEventListener('click', closeDirPicker);
    $('#dp-cancel').addEventListener('click', closeDirPicker);
    $('#dp-ok').addEventListener('click', applyDirPicker);
    $('#dp-native').addEventListener('click', nativeDirDialog);
    $('#dirpicker').addEventListener('click', (event) => {
      if (event.target === $('#dirpicker')) closeDirPicker();
    });
    $('#dp-cats').addEventListener('change', (event) => {
      const input = event.target.closest('input[data-cat]');
      if (!input) return;
      const cat = dirPicker.categories.find((item) => item.id === input.dataset.cat);
      if (cat) toggleCategory(cat, input.checked);
    });
    $('#dp-tree').addEventListener('click', (event) => {
      const row = event.target.closest('.dp-row');
      if (!row) return;
      const path = row.dataset.path;
      if (event.target.closest('[data-dp-toggle]')) {
        event.preventDefault();
        toggleDirNode(path);
        return;
      }
      if (event.target.closest('input[data-dp-check]')) return; // change 事件统一处理
      if (event.target.closest('[data-dp-check]')) {
        event.preventDefault();
        toggleDirSelection(path, !dirPicker.selected.has(path));
      }
    });
    $('#dp-tree').addEventListener('change', (event) => {
      const input = event.target.closest('input[data-dp-check]');
      if (!input) return;
      const row = input.closest('.dp-row');
      if (row) toggleDirSelection(row.dataset.path, input.checked);
    });

    $('#dropzone').addEventListener('click', async () => {
      if (state.scanning) { toast('扫描进行中，完成后再添加文件'); return; }
      if (state.mode !== 'custom') await setMode('custom');
      $('#path-input').focus();
    });
    const zone = $('#dropzone');
    ['dragenter', 'dragover'].forEach((type) => {
      zone.addEventListener(type, (event) => {
        event.preventDefault();
        event.stopPropagation();
        zone.classList.add('is-over');
      });
    });
    zone.addEventListener('dragleave', () => zone.classList.remove('is-over'));
    zone.addEventListener('drop', handleDrop);
    window.addEventListener('dragover', (event) => { if (event.dataTransfer && Array.from(event.dataTransfer.types || []).includes('Files')) event.preventDefault(); });
    window.addEventListener('drop', (event) => { if (event.target !== zone && !zone.contains(event.target)) event.preventDefault(); });

    $('#start-scan').addEventListener('click', startScan);
    $('#stop-scan').addEventListener('click', stopScan);
    $('#toggle-options').addEventListener('click', (event) => {
      event.stopPropagation();
      setOptionsOpen(!state.optionsOpen);
    });
    document.addEventListener('click', (event) => {
      if (!state.optionsOpen) return;
      if (event.target.closest('#target-bar')) return;
      setOptionsOpen(false);
    });
    $('#opt-depth').addEventListener('input', (event) => {
      $('#depth-value').textContent = event.target.value;
      markCustomEngines();
      savePrefs();
    });
    $$('.seg-btn[data-intensity]').forEach((button) => {
      button.addEventListener('click', () => {
        applyIntensity(button.dataset.intensity, { announce: true });
        savePrefs();
      });
    });
    $$('.engine-grid input').forEach((box) => box.addEventListener('change', () => {
      markCustomEngines();
      savePrefs();
    }));
    const enginesDefault = $('#engines-default');
    if (enginesDefault) enginesDefault.addEventListener('click', () => { setEngineSelection(DEFAULT_ENGINE_KEYS); savePrefs(); });
    const enginesAll = $('#engines-all');
    if (enginesAll) enginesAll.addEventListener('click', () => { setEngineSelection(ENGINE_KEYS); savePrefs(); });

    $('#select-all-results').addEventListener('change', (event) => toggleSelectAll(event.target.checked));
    $('#result-filter-input')?.addEventListener('input', (event) => {
      state.resultFilter = event.target.value;
      applyResultFilter();
    });
    $$('.mini-count[data-verdict-filter]').forEach((button) => {
      button.addEventListener('click', () => {
        const value = String(button.dataset.verdictFilter || '');
        setVerdictFilter(state.verdictFilter === value ? '' : value);
      });
    });
    document.addEventListener('keydown', (event) => {
      const key = String(event.key || '').toLowerCase();
      if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
        const start = $('#start-scan');
        if (start && !start.disabled) {
          event.preventDefault();
          start.click();
        }
      } else if ((event.ctrlKey || event.metaKey) && key === 'k') {
        event.preventDefault();
        const filterInput = $('#result-filter-input');
        if (filterInput && !$('#result-filter').hidden) filterInput.focus();
        else $('#path-input')?.focus();
      } else if ((event.ctrlKey || event.metaKey) && event.shiftKey && key === 'l') {
        event.preventDefault();
        cycleTheme();
      }
    });
    $('#btn-quarantine').addEventListener('click', quarantineSelected);
    $('#btn-quarantine-all')?.addEventListener('click', quarantineAllMalicious);
    $('#btn-export-results-csv')?.addEventListener('click', exportResultsCsv);
    $('#btn-trust').addEventListener('click', trustSelected);
    $('#btn-report').addEventListener('click', async () => {
      const ok = await exportReport();
      if (ok) openPanel('reports');
    });

    $('#detail-close').addEventListener('click', closeDetail);
    $('#detail-scrim').addEventListener('click', closeDetail);
    $('#detail-quarantine').addEventListener('click', quarantineCurrent);
    $('#detail-trust').addEventListener('click', trustCurrent);
    $('#detail-deep').addEventListener('click', deepFromDetail);
    $('#detail-cloudmirror')?.addEventListener('click', cloudmirrorCurrent);
    $('#deep-start').addEventListener('click', deepFromPanel);

    // 键盘：Esc 先关详情抽屉，再关侧边面板。之前只能点 × 或遮罩，键盘用户没路可退。
    document.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape') return;
      if (dirPicker.open) { closeDirPicker(); return; }
      const detail = $('#detail');
      if (detail && detail.classList.contains('is-open')) { closeDetail(); return; }
      if (state.panel) closePanel();
    });

    $$('.rail-btn').forEach((button) => {
      button.addEventListener('click', () => {
        const name = button.dataset.panel;
        if (!name) closePanel();
        else openPanel(name);
      });
    });
    $$('[data-overview]').forEach((button) => {
      button.addEventListener('click', () => {
        const target = button.dataset.overview;
        openPanel(target === 'history' ? 'schedule' : target);
      });
    });
    $('#panel-close').addEventListener('click', closePanel);

    $('#select-all-quarantine').addEventListener('change', (event) => {
      $$('.q-check').forEach((box) => { box.checked = event.target.checked; });
    });
    $('#select-all-trust').addEventListener('change', (event) => {
      $$('.t-check').forEach((box) => { box.checked = event.target.checked; });
    });
    $('#btn-q-refresh').addEventListener('click', loadQuarantine);
    $('#btn-q-export').addEventListener('click', exportQuarantineCsv);
    $('#btn-q-pq')?.addEventListener('click', async () => {
      try {
        const result = await callApi('quarantine_migrate_pq');
        if (!result || result.ok === false) {
          toast(`升级失败：${(result && result.error) || '未知错误'}`);
          return;
        }
        toast(`隔离区 PQ 升级：${result.migrated || 0} 条升级，${result.skipped || 0} 条已是 PQ，${(result.failed || []).length} 条失败`);
        loadQuarantine();
      } catch (error) {
        toast(`升级失败：${error.message}`);
      }
    });
    $('#btn-q-restore').addEventListener('click', () => quarantineAction('restore'));
    $('#btn-q-delete').addEventListener('click', () => quarantineAction('delete'));
    $('#startup-refresh')?.addEventListener('click', loadStartup);
    $('#startup-scan-all')?.addEventListener('click', scanAllStartup);
    $('#schedule-add')?.addEventListener('click', addSchedule);
    $('#schedule-refresh')?.addEventListener('click', loadSchedule);
    $('#removable-refresh')?.addEventListener('click', loadSchedule);
    $('#removable-auto')?.addEventListener('change', async (event) => {
      try {
        const response = await callApi('removable_auto', event.target.checked);
        if (!response || response.ok === false) throw new Error((response && response.error) || '设置失败');
        toast(event.target.checked ? '已开启插入后自动快速扫描' : '已关闭插入后自动扫描');
      } catch (error) {
        event.target.checked = !event.target.checked;
        toast(`设置失败：${error.message}`);
      }
    });
    $('#exclusion-add')?.addEventListener('click', addExclusion);
    $('#exclusion-input')?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); addExclusion(); }
    });
    $('#history-clear')?.addEventListener('click', clearHistory);
    $('#schedule-kind')?.addEventListener('change', (event) => {
      const weekly = event.target.value === 'weekly';
      const box = $('#schedule-weekdays');
      if (box) box.hidden = !weekly;
      if (weekly && box && !$$('#schedule-weekdays input:checked').length) {
        const monday = box.querySelector('input[value="0"]');
        if (monday) monday.checked = true;
      }
    });
    $('#schedule-mode')?.addEventListener('change', (event) => {
      const targets = $('#schedule-targets');
      if (targets) targets.hidden = event.target.value !== 'custom';
    });
    $('#opt-show-clean')?.addEventListener('change', async (event) => {
      savePrefs();
      applyResultFilter();
      try {
        const data = await callApi('scan_set_show_clean', event.target.checked);
        if (data && data.ok && Array.isArray(data.results)) {
          for (const row of data.results) queueResult(row, false);
        }
      } catch (error) {
        toast(`安全文件显示切换失败：${error.message}`);
      }
      applyResultFilter();
    });
    $('#opt-show-all')?.addEventListener('change', () => {
      savePrefs();
      applyResultFilter();
    });
    $('#guard-start').addEventListener('click', startGuard);
    $('#guard-stop').addEventListener('click', stopGuard);
    $('#r0-file-start').addEventListener('click', () => changeR0FilePolicy('r0_file_start', '启动失败'));
    $('#r0-file-stop').addEventListener('click', () => changeR0FilePolicy('r0_file_stop', '停止失败'));
    $('#r0-file-refresh').addEventListener('click', loadR0File);
    $('#r0-file-gate').addEventListener('change', (event) =>
      changeR0FilePolicy('r0_file_set_gate', '门控切换失败', event.target.checked));
    $('#r0-root-pick').addEventListener('click', () =>
      changeR0FilePolicy('r0_file_set_protected_root', '目录保护启用失败', true));
    $('#r0-root-clear').addEventListener('click', () =>
      changeR0FilePolicy('r0_file_set_protected_root', '目录保护解除失败', false));
    $('#r0-protect-self').addEventListener('click', () =>
      changeR0FilePolicy('r0_protect_self', 'DreamAV 自保护启用失败', 'enable'));
    $('#r0-unprotect-self').addEventListener('click', () =>
      changeR0FilePolicy('r0_protect_self', 'DreamAV 自保护解除失败', 'disable'));
    $('#self-ppl-refresh')?.addEventListener('click', refreshSelfProtection);
    $('#self-ppl-enable')?.addEventListener('click', () => setSelfProtection(true));
    $('#self-ppl-disable')?.addEventListener('click', () => setSelfProtection(false));
    $('#guard-refresh').addEventListener('click', loadGuard);
    $('#onboarding-install')?.addEventListener('click', installOnboarding);
    $('#onboarding-decline')?.addEventListener('click', async () => {
      try {
        await callApi('onboarding_decline');
        toast('已跳过首次安装；可随时点击“安装并加载驱动”');
      } catch (error) {
        toast(`保存选择失败：${error.message}`);
      }
      await loadOnboarding(false);
    });
    $('#onboarding-refresh')?.addEventListener('click', () => loadOnboarding(false));
    $('#amsi-start').addEventListener('click', () => changeAmsi('start'));
    $('#amsi-stop').addEventListener('click', () => changeAmsi('stop'));
    $('#amsi-refresh').addEventListener('click', loadAmsiStatus);
    document.querySelectorAll('[data-guard-tab]').forEach((button) => {
      button.addEventListener('click', () => setGuardTab(button.dataset.guardTab));
    });
    $('#guard-rule-filter')?.addEventListener('input', () => {
      if (state.guardRulesData) renderGuardRules(state.guardRulesData);
      else refreshGuardRules();
    });
    ['#guard-rule-target-filter', '#guard-rule-severity-filter'].forEach((selector) => {
      $(selector)?.addEventListener('change', () => {
        if (state.guardRulesData) renderGuardRules(state.guardRulesData);
        else refreshGuardRules();
      });
    });
    $('#wesp-refresh')?.addEventListener('click', loadWesp);
    $('#wesp-scan-strength')?.addEventListener('change', async (event) => {
      try {
        const response = await callApi('wesp_set_scan_strength', event.target.value);
        if (!response || response.ok === false) throw new Error((response && response.error) || '设置失败');
        toast(response.note || '已更新扫描强度');
      } catch (error) {
        toast(`扫描强度设置失败：${error.message}`);
      }
    });
    $('#wesp-file-events')?.addEventListener('change', async (event) => {
      try {
        const response = await callApi('wesp_set_file_events', event.target.checked);
        if (!response || response.ok === false) throw new Error((response && response.error) || '设置失败');
        toast(response.note || '已更新 WESP 文件事件设置');
      } catch (error) {
        toast(`WESP 文件事件设置失败：${error.message}`);
        event.target.checked = !event.target.checked;
      }
    });
    $('#wesp-start')?.addEventListener('click', startWesp);
    $('#wesp-stop')?.addEventListener('click', stopWesp);
    $('#backend-select')?.addEventListener('change', async (event) => {
      const previous = event.target.dataset.previous || 'wesp';
      if (!await secureConfirm('切换内核后端', `将从 ${previous} 切换到 ${event.target.value}，可能改变监控行为。`, '切换', true)) {
        event.target.value = previous;
        return;
      }
      try {
        const response = await callApi('backend_set', event.target.value);
        if (!response || response.ok === false) throw new Error((response && response.error) || '设置失败');
        event.target.dataset.previous = event.target.value;
        toast(event.target.value === 'wesp' ? '已选择 WESP 后端' : '已选择自研驱动（R0）');
      } catch (error) {
        event.target.value = previous;
        toast(`后端设置失败：${error.message}`);
      }
    });
    $('#guard-clear').addEventListener('click', clearGuardEvents);
    $('#net-refresh')?.addEventListener('click', loadNetwork);
    $('#wfp-refresh')?.addEventListener('click', loadWfp);
    $('#etw-refresh')?.addEventListener('click', loadEtw);
    $('#etw-start')?.addEventListener('click', startEtw);
    $('#etw-stop')?.addEventListener('click', stopEtw);
    $('#wfp-block')?.addEventListener('click', blockWfp);
    $('#wfp-clear')?.addEventListener('click', async () => {
      const backend = wfpBackend;
      if (!backend || !await secureConfirm('清理网络规则', `将删除 ${wfpBackendLabels[backend]} 中的 DreamAV 规则。`, '清理', true)) return;
      try {
        const response = await callApi('wfp_clear', backend);
        if (!response?.ok) throw new Error(response?.error || '清理失败');
        toast('已清理当前后端的 DreamAV 规则');
      } catch (error) {
        toast(`清理失败：${error.message}`);
      }
      await loadWfp();
    });
    $('#net-export')?.addEventListener('click', exportNetwork);
    $('#net-filter')?.addEventListener('input', applyNetFilter);
    $('#net-auto')?.addEventListener('change', (event) => {
      if (event.target.checked) {
        startNetAutoRefresh();
        toast('网络连接每 5 秒自动刷新');
      } else if (state.netTimer) {
        clearInterval(state.netTimer);
        state.netTimer = null;
      }
    });
    $('#memory-scan')?.addEventListener('click', () => runMemoryScan(false));
    $('#memory-deep')?.addEventListener('click', () => runMemoryScan(true));
    $('#memory-save')?.addEventListener('click', saveMemoryPolicy);
    $('#guard-decoy-enable')?.addEventListener('click', async () => {
      try {
        const response = await callApi('guard_decoys_enable', 6);
        if (!response || response.ok === false) throw new Error((response && response.error) || '开启失败');
        toast('勒索诱饵已开启');
        await loadGuard();
      } catch (error) {
        toast(`开启失败：${error.message}`);
      }
    });
    $('#guard-decoy-repair')?.addEventListener('click', async () => {
      try {
        const response = await callApi('guard_decoys_repair');
        if (!response || response.ok === false) throw new Error((response && response.error) || '修复失败');
        toast('诱饵已修复');
        await loadGuard();
      } catch (error) {
        toast(`修复失败：${error.message}`);
      }
    });
    $('#guard-decoy-disable')?.addEventListener('click', async () => {
      if (!await uiConfirm('关闭勒索诱饵', '关闭勒索诱饵并删除 DreamAV 创建的诱饵文件？不会动其它文件。', '关闭诱饵', true)) return;
      try {
        const response = await callApi('guard_decoys_disable');
        if (!response || response.ok === false) throw new Error((response && response.error) || '关闭失败');
        toast('勒索诱饵已关闭');
        await loadGuard();
      } catch (error) {
        toast(`关闭失败：${error.message}`);
      }
    });
    if ($('#guard-prot-add')) $('#guard-prot-add').addEventListener('click', addGuardProtected);
    if ($('#guard-reg-add')) $('#guard-reg-add').addEventListener('click', addGuardRegistry);
    if ($('#guard-rule-add')) $('#guard-rule-add').addEventListener('click', addGuardRule);
    if ($('#guard-rule-cancel')) $('#guard-rule-cancel').addEventListener('click', resetGuardRuleEditor);
    if ($('#guard-rule-reload')) $('#guard-rule-reload').addEventListener('click', reloadGuardRules);
    $('#guard-pack-export')?.addEventListener('click', exportRulePack);
    $('#guard-pack-import')?.addEventListener('click', () => $('#guard-pack-file')?.click());
    $('#guard-pack-file')?.addEventListener('change', importRulePack);
    if ($('#guard-rule-test')) $('#guard-rule-test').addEventListener('click', testGuardRule);
    if ($('#guard-rule-target')) $('#guard-rule-target').addEventListener('change', syncGuardRuleActions);
    syncGuardRuleActions();
    if ($('#guard-filter')) $('#guard-filter').addEventListener('change', loadGuard);
    $('#guard-event-search')?.addEventListener('input', () => renderGuardEvents(state.guardEvents || []));
    let savedQuietMode = 'off';
    try { savedQuietMode = localStorage.getItem(GUARD_QUIET_KEY) || 'off'; } catch { savedQuietMode = 'off'; }
    if (!['off', 'auto', 'manual'].includes(savedQuietMode)) savedQuietMode = 'off';
    if ($('#guard-quiet-mode')) $('#guard-quiet-mode').value = savedQuietMode;
    applyGuardQuietMode(savedQuietMode);
    $('#guard-quiet-mode')?.addEventListener('change', (event) => {
      applyGuardQuietMode(event.target.value, { persist: true });
    });
    $('#btn-t-add-file').addEventListener('click', addTrustFile);
    $('#btn-t-remove').addEventListener('click', removeTrust);
    $('#btn-t-export')?.addEventListener('click', exportTrustCsv);
    $('#url-import')?.addEventListener('click', () => $('#url-file')?.click());
    $('#url-file')?.addEventListener('change', async (event) => {
      const file = event.target.files && event.target.files[0];
      event.target.value = '';
      await importUrlFile(file);
    });
    $('#url-search-btn')?.addEventListener('click', searchUrlLibrary);
    $('#url-search-input')?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); searchUrlLibrary(); }
    });
    $('#url-feeds-update')?.addEventListener('click', () => updateUrlFeeds(false));
    $('#url-feeds-full')?.addEventListener('click', () => updateUrlFeeds(true));
    $('#url-auto')?.addEventListener('change', async (event) => {
      try {
        const response = await callApi('url_feeds_auto', event.target.checked, 6);
        if (!response || response.ok === false) throw new Error((response && response.error) || '设置失败');
        toast(event.target.checked ? '公开源自动更新已开启' : '公开源自动更新已关闭');
      } catch (error) {
        event.target.checked = !event.target.checked;
        toast(`设置失败：${error.message}`);
      }
    });
    $('#url-export')?.addEventListener('click', () => exportUrlLibrary(0));
    $('#url-export-ext')?.addEventListener('click', () => exportUrlLibrary(5000));
    $('#url-clear')?.addEventListener('click', clearUrlLibrary);

    $('#btn-log-refresh').addEventListener('click', refreshLog);
    $('#timeline-refresh')?.addEventListener('click', loadTimeline);
    ['#timeline-filter', '#timeline-kind', '#timeline-severity'].forEach((selector) => {
      $(selector)?.addEventListener('input', () => { if (state.panel === 'timeline') loadTimeline(); });
      $(selector)?.addEventListener('change', () => { if (state.panel === 'timeline') loadTimeline(); });
    });
    $('#timeline-list')?.addEventListener('click', async (event) => {
      const treeButton = event.target.closest('[data-tree-pid]');
      if (treeButton) loadTimelineTree(treeButton.dataset.treePid);
      const respondButton = event.target.closest('[data-respond-pid]');
      if (respondButton) {
        if (!await secureConfirm('应急响应', '将挂起进程、隔离关联文件、添加程序网络阻断并生成证据包。请确认不是关键系统进程。', '执行响应', true)) return;
        const result = await callApi('incident_respond',
          Number(respondButton.dataset.respondPid),
          respondButton.dataset.respondPath || '', true, true, true, true);
        if (!result || !result.ok) {
          const failed = (result?.actions || []).filter((item) => !item.ok).map((item) => item.action).join('、');
          toast(`应急响应部分失败${failed ? `：${failed}` : ''}`);
        } else {
          toast('进程已挂起，证据包已生成');
        }
      }
      const evidenceButton = event.target.closest('[data-evidence-pid]');
      if (evidenceButton) {
        if (!await secureConfirm('生成事件证据包', '将收集本次时间线、路径和 SHA256，不会打包文件内容。', '生成证据包', false)) return;
        const result = await callApi('incident_evidence',
          evidenceButton.dataset.evidencePid ? Number(evidenceButton.dataset.evidencePid) : null,
          evidenceButton.dataset.evidencePath || '', '');
        if (!result || !result.ok) { toast(result?.error || '生成失败'); return; }
        toast(`证据包已生成：${result.path}`);
        copyText(result.path || '', '证据包路径已复制');
      }
    });
    $('#timeline-clear')?.addEventListener('click', async () => {
      if (!await secureConfirm('清空时间线索引', '只删除时间线索引，不删除扫描日志、Guard 审计日志或原始文件。', '清空', true)) return;
      const result = await callApi('timeline_clear');
      if (!result || !result.ok) { toast(result?.error || '清空失败'); return; }
      toast('时间线索引已清空');
      await loadTimeline();
    });
    $('#btn-log-clear').addEventListener('click', async () => {
      try {
        await callApi('clear_log');
        toast('日志已清空');
        refreshLog();
      } catch (error) {
        toast(`清空失败：${error.message}`);
      }
    });
    $('#log-lines').addEventListener('change', refreshLog);
    $('#log-live').addEventListener('change', () => {
      if (state.panel === 'log') startLogPolling();
    });

    $('#btn-export').addEventListener('click', exportReport);
    $('#btn-security-report')?.addEventListener('click', generateSecurityReport);
    $('#btn-extract-threats')?.addEventListener('click', extractReportedFiles);
    $('#reset-prefs')?.addEventListener('click', () => {
      try { localStorage.removeItem(PREFS_KEY); } catch { /* 忽略 */ }
      toast('已恢复默认界面设置');
      setTimeout(() => location.reload(), 250);
    });
    $('#shell-menu-enable')?.addEventListener('click', () => changeShellMenu('enable'));
    $('#shell-menu-disable')?.addEventListener('click', () => changeShellMenu('disable'));
    $('#btn-open-report-dir').addEventListener('click', async () => {
      const dir = (state.status && state.status.reports_dir) || $('#report-dir').textContent;
      if (!dir) return;
      try {
        const response = await callApi('open_path', dir);
        if (!response.ok) toast(response.error || '无法打开目录');
      } catch (error) {
        toast(`无法打开目录：${error.message}`);
      }
    });

    $('#engine-detail-btn').addEventListener('click', () => openPanel('engines'));

    async function cloudmirrorConnect() {
      const note = $('#cloudmirror-note');
      const stateText = $('#cloudmirror-state-text');
      if (note) note.textContent = '正在通过 UDP 47101 发现 SandboxCatch…';
      try {
        const response = await callApi('cloudmirror_connect', '', '', 0, false);
        if (!response || response.ok === false) {
          const message = (response && response.error) || '未知错误';
          if (note) note.textContent = `连接失败：${message}`;
          if (stateText) stateText.textContent = '未连接';
          toast(`云镜 Pro 连接失败：${message}`);
          return;
        }
        const agentName = (response.agent && response.agent.name) || 'SandboxCatch';
        if (stateText) stateText.textContent = '已连接';
        if (note) {
          note.textContent = `已连接：${agentName} @ ${response.host || '?'}:${response.port || '?'}` +
            (response.saved ? '（地址已保存）' : '');
        }
        toast('云镜 Pro 已连接');
      } catch (error) {
        if (note) note.textContent = `连接失败：${error.message}`;
        if (stateText) stateText.textContent = '未连接';
        toast(`云镜 Pro 连接失败：${error.message}`);
      }
    }

    async function cloudmirrorDiscover() {
      const note = $('#cloudmirror-note');
      if (note) note.textContent = '正在通过 UDP 47101 发现 SandboxCatch…';
      try {
        const response = await callApi('cloudmirror_discover');
        if (!response || response.ok === false) {
          if (note) note.textContent = `发现失败：${(response && response.error) || '未知错误'}`;
          return;
        }
        const agents = Array.isArray(response.agents) ? response.agents : [];
        if (!agents.length) {
          if (note) note.textContent = '没有发现 agent：确认 VM 正在运行，且 UDP 47101 未被防火墙拦截。';
          return;
        }
        if (note) {
          note.textContent = agents.map((agent) =>
            `${agent.name || 'agent'} @ ${agent.host}:${agent.port}${agent.verified ? '' : '（未验证）'}`
          ).join('；');
        }
      } catch (error) {
        if (note) note.textContent = `发现失败：${error.message}`;
      }
    }

    function cmJobBadgeClass(job) {
      const status = String(job.status || '');
      const verdict = String(job.verdict || '');
      if (verdict === 'malicious' || status === 'error') return 'is-bad';
      if (verdict === 'suspicious' || status === 'incomplete') return 'is-warn';
      if (status === 'completed') return 'is-ok';
      return '';
    }

    function renderCloudmirrorJobs(data) {
      const box = $('#cm-jobs');
      if (!box) return;
      box.innerHTML = '';
      const jobs = Array.isArray(data?.jobs) ? data.jobs : [];
      if (!jobs.length) {
        const empty = document.createElement('p');
        empty.className = 'panel-note';
        empty.textContent = '暂无云镜任务。';
        box.appendChild(empty);
        return;
      }
      for (const job of jobs.slice(0, 20)) {
        const row = document.createElement('div');
        row.className = 'cm-job';
        const head = document.createElement('div');
        head.className = 'cm-job-head';
        const name = document.createElement('span');
        name.className = 'cm-job-name';
        name.textContent = job.name || job.path || '样本';
        const badge = document.createElement('span');
        badge.className = `cm-job-badge ${cmJobBadgeClass(job)}`.trim();
        badge.textContent = String(job.status || 'unknown');
        head.appendChild(name);
        head.appendChild(badge);
        row.appendChild(head);

        const meta = document.createElement('div');
        meta.className = 'cm-job-meta';
        const verdict = job.verdict ? `云镜 ${job.verdict}` : '云镜 —';
        const risk = Number(job.total_risk || 0);
        meta.textContent = `${verdict} · ${job.risk_level || '—'} ${risk}/100`
          + ` · 来源 ${job.source || '—'}`
          + ` · ${job.finished_at || job.created_at || ''}`
          + (job.error ? ` · ${job.error}` : '');
        row.appendChild(meta);

        const actions = document.createElement('div');
        actions.className = 'cm-job-actions';
        const status = String(job.status || '');
        if (['queued', 'running', 'cancelling'].includes(status)) {
          const cancel = document.createElement('button');
          cancel.className = 'btn btn-danger-ghost btn-sm';
          cancel.type = 'button';
          cancel.textContent = '取消';
          cancel.dataset.cmAction = 'cancel';
          cancel.dataset.cmId = job.id || '';
          actions.appendChild(cancel);
        }
        if (['completed', 'error', 'incomplete', 'cancelled'].includes(status)) {
          const retry = document.createElement('button');
          retry.className = 'btn btn-ghost btn-sm';
          retry.type = 'button';
          retry.textContent = '重试';
          retry.dataset.cmAction = 'retry';
          retry.dataset.cmId = job.id || '';
          actions.appendChild(retry);
        }
        if (Array.isArray(job.actions) && job.actions.length) {
          const summary = document.createElement('span');
          summary.className = 'cm-job-meta';
          summary.textContent = job.actions.map((item) =>
            `${item.action === 'quarantine' ? '隔离' : item.action === 'block-hash' ? '拉黑' : item.action}${item.ok ? '✓' : '✗'}`).join(' ');
          actions.appendChild(summary);
        }
        if (actions.childElementCount) row.appendChild(actions);
        box.appendChild(row);
      }
    }

    let cmCenterTimer = null;

    function startCloudmirrorCenterPolling() {
      if (cmCenterTimer) return;
      cmCenterTimer = setInterval(async () => {
        if (state.panel !== 'sandbox') return;
        await loadCloudmirrorCenter();
      }, 2000);
    }

    function stopCloudmirrorCenterPolling() {
      if (cmCenterTimer) {
        clearInterval(cmCenterTimer);
        cmCenterTimer = null;
      }
    }
    // openPanel/closePanel 在 DOMContentLoaded 回调外层，不能直接访问这里的
    // 局部函数；通过 window 钩子暴露，避免打开任意面板时 ReferenceError。
    window.__dreamavStartCloudmirrorCenterPolling = startCloudmirrorCenterPolling;
    window.__dreamavStopCloudmirrorCenterPolling = stopCloudmirrorCenterPolling;

    async function loadCloudmirrorCenter() {
      try {
        const events = await callApi('poll_cloudmirror_events');
        for (const event of (events && events.events) || []) {
          const info = event.payload || {};
          if (info.action !== 'health' && info.message) toast(info.message);
        }
      } catch { /* 事件轮询失败不阻断任务列表 */ }
      try {
        const status = await callApi('cloudmirror_autopilot_status');
        if (status && status.ok) {
          const settings = status.settings || {};
          $('#cm-auto-submit').checked = Boolean(settings.auto_submit);
          $('#cm-auto-quarantine').checked = Boolean(settings.auto_quarantine);
          $('#cm-auto-block').checked = Boolean(settings.auto_block_hash);
          $('#cm-auto-network').checked = Boolean(settings.auto_block_network);
          $('#cm-notify').checked = Boolean(settings.notify);
          const stateText = $('#cm-auto-text');
          if (stateText) stateText.textContent = settings.auto_submit ? '自动送检已开启' : '自动送检未启用';
          const health = status.health || {};
          const counters = status.counters || {};
          const note = $('#cm-auto-note');
          if (note) {
            note.textContent = `队列 ${status.queue || 0} · 完成 ${counters.completed || 0}`
              + ` · 失败 ${counters.errors || 0} · 隔离 ${counters.quarantined || 0}`
              + ` · 拉黑 ${counters.blocked_hashes || 0}`
              + ` · 封禁 IP ${counters.blocked_network || 0}`
              + ` · agent ${health.ok ? '在线' : (health.error || '未检查')}`;
          }
        }
      } catch (error) {
        const note = $('#cm-auto-note');
        if (note) note.textContent = `读取自动送检状态失败：${error.message}`;
      }
      try {
        renderCloudmirrorJobs(await callApi('cloudmirror_jobs', 20));
      } catch (error) {
        const box = $('#cm-jobs');
        if (box) box.textContent = `读取任务失败：${error.message}`;
      }
    }

    async function saveCloudmirrorSettings() {      try {
        const response = await callApi('cloudmirror_set_autopilot', {
          auto_submit: Boolean($('#cm-auto-submit').checked),
          auto_quarantine: Boolean($('#cm-auto-quarantine').checked),
          auto_block_hash: Boolean($('#cm-auto-block').checked),
          auto_block_network: Boolean($('#cm-auto-network').checked),
          notify: Boolean($('#cm-notify').checked),
        });
        if (!response || response.ok === false) {
          toast(`保存云镜设置失败：${(response && response.error) || '未知错误'}`);
          return;
        }
        toast('云镜自动响应设置已保存');
        await loadCloudmirrorCenter();
      } catch (error) {
        toast(`保存云镜设置失败：${error.message}`);
      }
    }

    $('#sandbox-save').addEventListener('click', saveSandboxConfig);
    $('#sandbox-refresh').addEventListener('click', loadSandbox);
    $('#sandbox-start').addEventListener('click', startSandboxScan);
    $('#sandbox-stop').addEventListener('click', stopSandboxScan);
    $('#sandbox-ai-analyze').addEventListener('click', () => askSandboxAi('请用初学者能理解的语言解读当前 SandboxCatch 报告，并给出下一步验证建议。'));
    $('#sandbox-ai-ask').addEventListener('click', () => askSandboxAi($('#sandbox-ai-question').value || ''));
    $('#sandbox-ai-cancel').addEventListener('click', cancelSandboxAi);
    $('#cloudmirror-connect')?.addEventListener('click', cloudmirrorConnect);
    $('#cloudmirror-discover')?.addEventListener('click', cloudmirrorDiscover);
    ['#cm-auto-submit', '#cm-auto-quarantine', '#cm-auto-block',
     '#cm-auto-network', '#cm-notify']
      .forEach((selector) => $(selector)?.addEventListener('change', saveCloudmirrorSettings));
    $('#cm-jobs-refresh')?.addEventListener('click', loadCloudmirrorCenter);
    $('#cm-jobs-clear')?.addEventListener('click', async () => {
      if (!await secureConfirm('清空云镜任务历史', '只删除任务历史 JSONL，不删除报告、原文件或隔离区。', '清空', true)) return;
      const result = await callApi('cloudmirror_jobs_clear');
      if (!result || !result.ok) { toast(result?.error || '清空失败'); return; }
      toast('云镜任务历史已清空');
      await loadCloudmirrorCenter();
    });
    $('#cm-network-clear')?.addEventListener('click', async () => {
      if (!await secureConfirm('解封全部 C2 IP',
        '会删除 DreamAV 创建的 Windows 防火墙封禁规则；不会影响其他程序创建的规则。', '解封', true)) return;
      const result = await callApi('cloudmirror_clear_network_blocks');
      if (!result || !result.ok) {
        const failed = (result?.failed || []).length;
        toast(`解封未全部成功${failed ? `（失败 ${failed} 条）` : ''}：${result?.error || '未知错误'}`);
        return;
      }
      toast(`已解封 ${result.count || 0} 个 IP`);
      await loadCloudmirrorCenter();
    });
    $('#cm-batch-current')?.addEventListener('click', async () => {
      const result = await callApi('cloudmirror_batch_current');
      if (!result || result.ok === false) { toast(result?.error || '批量送检失败'); return; }
      toast(`已入队 ${result.accepted || 0} 个，拒绝 ${result.rejected || 0} 个`);
      await loadCloudmirrorCenter();
    });
    $('#cm-batch-pick')?.addEventListener('click', async () => {
      const picked = await callApi('pick_files');
      if (!Array.isArray(picked) || !picked.length) return;
      const result = await callApi('cloudmirror_batch', picked);
      if (!result || result.ok === false) { toast(result?.error || '批量送检失败'); return; }
      toast(`已入队 ${result.accepted || 0} 个，拒绝 ${result.rejected || 0} 个`);
      await loadCloudmirrorCenter();
    });
    $('#cm-jobs')?.addEventListener('click', async (event) => {
      const button = event.target.closest('[data-cm-action]');
      if (!button) return;
      const jobId = button.dataset.cmId || '';
      const action = button.dataset.cmAction;
      if (!jobId) return;
      button.disabled = true;
      try {
        const result = action === 'cancel'
          ? await callApi('cloudmirror_job_cancel', jobId)
          : await callApi('cloudmirror_job_retry', jobId);
        if (!result || result.ok === false) {
          toast(result?.error || '操作失败');
        } else {
          toast(action === 'cancel' ? '已请求取消云镜任务' : '已重新入队');
          await loadCloudmirrorCenter();
        }
      } catch (error) {
        toast(`操作失败：${error.message}`);
      } finally {
        button.disabled = false;
      }
    });

    document.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape') return;
      if ($('#detail').classList.contains('is-open')) closeDetail();
      else if (state.panel) closePanel();
      else if (state.optionsOpen) setOptionsOpen(false);
    });
  }

  function setEmptyIdle() {
    $('#empty-state').classList.remove('is-busy');
    $('#empty-state h3').textContent = '还没有扫描结果';
    $('#empty-state p').textContent = '选择上方的扫描方式开始检查，结果会逐条出现在这里。';
  }

  async function probeRunningScan() {
    if (state.scanning) return;
    try {
      const data = await callApi('scan_running');
      if (data && data.running) {
        resetResults();
        setScanning(true);
        showProgressBlock();
        state.scanState = 'scanning';
        document.body.dataset.scanState = 'scanning';
        const progress = data.progress || {};
        sendScanStatus('running', {
          percent: progress.total ? progress.done / progress.total : -1,
          scanned: progress.done || 0,
          threats: progress.threats || 0,
        });
        if (data.auto_removable) toast('可移动盘自动扫描已开始');
        if (state.pollTimer) clearInterval(state.pollTimer);
        state.pollTimer = setInterval(pollEvents, 320);
        // 从这次探测开始消费扫描事件；不再用 poll_events 做空转，避免吞掉其它面板事件。
        pollEvents();
      }
    } catch { /* 本地服务不可用时忽略 */ }
  }

  /* ---------------------------------------------------------------- 访问保护 */
  const NET_MODE_LABELS = {
    normal: '正常上网', outbound_only: '只允许出站', inbound_only: '只允许入站',
    lan_only: '仅局域网', whitelist: '仅白名单', blocked: '完全断网',
  };
  let accessStatusCache = { ok: true, enabled: false, method: 'windows_secure', method_label: 'Windows 安全桌面验证' };

  function renderAccess(data) {
    const badge = $('#access-badge');
    const method = $('#access-method');
    const password = $('#access-password');
    const save = $('#access-save');
    const disable = $('#access-disable');
    const note = $('#access-note');
    if (!badge) return;
    if (!data || data.ok === false) {
      badge.textContent = '读取失败';
      if (note) note.textContent = (data && data.error) || '无法读取访问保护状态。';
      return;
    }
    accessStatusCache = data;
    badge.textContent = data.enabled ? (data.method === 'windows_secure' ? '已启用 · 安全桌面' : '已启用 · 访问密码') : '未启用';
    badge.classList.toggle('is-warn', !data.enabled);
    if (method) method.value = data.method || 'windows_secure';
    if (password) {
      password.disabled = !method || method.value !== 'app_password';
      password.value = '';
      password.placeholder = password.disabled
        ? 'Windows 安全桌面验证不需要在这里设置应用密码'
        : '访问密码（至少 6 位）';
    }
    if (save) save.textContent = data.enabled ? '更新访问保护' : '启用访问保护';
    if (disable) disable.disabled = !data.enabled;
    if (note) {
      note.textContent = data.enabled
        ? `当前使用${data.method_label || '访问验证'}。验证一次后 ${Math.round((data.token_ttl_seconds || 300) / 60)} 分钟内不用重复输入；重启后会重新要求验证。`
        : '现在未启用。启用后，停止防护、修改网络、安装驱动、清理隔离/信任项和退出时都会先验证。';
    }
  }

  async function loadAccess() {
    try {
      const data = await callApi('access_status');
      renderAccess(data);
      return data;
    } catch (error) {
      renderAccess({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function syncAccessPasswordField() {
    const method = $('#access-method');
    const password = $('#access-password');
    if (!method || !password) return;
    password.disabled = method.value !== 'app_password';
    password.value = '';
    password.placeholder = password.disabled
      ? 'Windows 安全桌面验证不需要在这里设置应用密码'
      : '访问密码（至少 6 位）';
  }

  async function saveAccess() {
    const method = $('#access-method')?.value || 'windows_secure';
    const password = ($('#access-password')?.value || '').trim();
    if (method === 'app_password') {
      const hasExisting = Boolean(accessStatusCache.enabled && accessStatusCache.method === 'app_password');
      if (!password && !hasExisting) {
        toast('请先填写至少 6 位访问密码');
        return;
      }
    }
    try {
      const result = await callApi('access_configure', method, method === 'app_password' ? password : '', true);
      if (!result || !result.ok) throw new Error((result && result.error) || '设置失败');
      saveAccessToken('');
      const fresh = await callApi('access_status');
      renderAccess(fresh);
      toast('访问保护已启用');
    } catch (error) {
      toast(`访问保护设置失败：${error.message}`);
    }
  }

  async function disableAccess() {
    const ok = await secureConfirm('关闭访问保护',
      '关闭后，停止防护、修改网络、安装驱动和退出程序都不再要求验证。确定关闭？', '关闭保护', true);
    if (!ok) return;
    try {
      const result = await callApi('access_configure', accessStatusCache.method || 'windows_secure', '', false);
      if (!result || !result.ok) throw new Error((result && result.error) || '关闭失败');
      saveAccessToken('');
      renderAccess(await callApi('access_status'));
      toast('访问保护已关闭');
    } catch (error) {
      toast(`关闭访问保护失败：${error.message}`);
    }
  }

  /* ---------------------------------------------------------------- 网络控制 */
  function splitLines(value) {
    return String(value || '').split(/[\r\n]+/).map((item) => item.trim()).filter(Boolean);
  }

  function collectNetworkPolicy() {
    const mode = ($('input[name="net-mode"]:checked') || {}).value || 'normal';
    return {
      mode,
      allow_programs: splitLines($('#net-allow-programs')?.value || ''),
      block_programs: splitLines($('#net-block-programs')?.value || ''),
      allow_addresses: splitLines($('#net-allow-addresses')?.value || '').flatMap((item) => item.split(/[,;]+/).map((v) => v.trim()).filter(Boolean)),
      allow_ports: splitLines($('#net-allow-ports')?.value || '').flatMap((item) => item.split(/[,;]+/).map((v) => v.trim()).filter(Boolean)),
      allow_dns: Boolean($('#net-allow-dns')?.checked),
      allow_dhcp: Boolean($('#net-allow-dhcp')?.checked),
    };
  }

  function fillNetworkForm(policy) {
    const p = policy || {};
    const mode = p.mode || 'normal';
    $$('input[name="net-mode"]').forEach((input) => { input.checked = input.value === mode; });
    if ($('#net-allow-programs')) $('#net-allow-programs').value = (p.allow_programs || []).join('\n');
    if ($('#net-block-programs')) $('#net-block-programs').value = (p.block_programs || []).join('\n');
    if ($('#net-allow-addresses')) $('#net-allow-addresses').value = (p.allow_addresses || []).join('\n');
    if ($('#net-allow-ports')) $('#net-allow-ports').value = (p.allow_ports || []).join('\n');
    if ($('#net-allow-dns')) $('#net-allow-dns').checked = p.allow_dns !== false;
    if ($('#net-allow-dhcp')) $('#net-allow-dhcp').checked = p.allow_dhcp !== false;
  }

  function renderNetworkStatus(data) {
    const badge = $('#net-control-badge');
    const text = $('#net-control-state');
    if (!badge) return;
    if (!data || data.ok === false) {
      badge.textContent = '读取失败';
      if (text) text.textContent = (data && data.error) || '无法读取网络控制状态。';
      return;
    }
    const active = Boolean(data.active);
    const label = active ? (NET_MODE_LABELS[data.policy?.mode] || data.policy?.mode || '已启用') : '未启用';
    const wfp = data.wfp || {};
    const enforced = Boolean(wfp.enforced);
    badge.textContent = label;
    badge.classList.toggle('is-warn', active && (data.policy?.mode !== 'normal' || !enforced));
    const fw = data.firewall || {};
    const fwCount = fw.rules_ok ? (fw.rules || []).length : null;
    const wfpCount = wfp.network_rule_count ?? wfp.owned_rule_count ?? 0;
    if (text) {
      if (data.legacy_firewall) {
        text.textContent = '检测到旧版防火墙策略。请先恢复网络，再应用 WFP 策略。';
      } else if (active && enforced) {
        text.textContent = wfpCount ? `当前策略：${label}。驱动规则已核验（${wfpCount} 条），不依赖 Windows 防火墙开关。` : '当前没有新增网络限制。';
      } else if (active) {
        text.textContent = `当前策略：${label}，但 WFP 内核强制未生效（${wfp.error || '规则不一致或驱动不可用'}）。此时可能被关闭防火墙绕过，请重新应用策略或检查驱动。`;
      } else {
        text.textContent = wfp.available ? '当前没有启用网络控制。' : (wfp.error || '请先安装或升级 DreamAVWfp 驱动。');
      }
    }
    if ($('#net-state-active')) $('#net-state-active').textContent = active ? label : '未启用';
    if ($('#net-wfp-state')) {
      $('#net-wfp-state').textContent = active
        ? (enforced ? (wfpCount ? '已下发并核验' : '无阻断规则') : '未生效')
        : (wfp.available ? '驱动就绪，策略未启用' : '驱动不可用，策略未启用');
    }
    if ($('#net-wfp-driver')) {
      const version = wfp.version ? `v${wfp.version}` : '版本未知';
      $('#net-wfp-driver').textContent = wfp.ready
        ? `${version}（ABI ${wfp.abi ?? '—'}${wfp.capable ? '，支持默认拒绝' : '，不支持默认拒绝'}）`
        : `${version}（${wfp.loaded ? '未就绪' : '未加载'}）`;
    }
    if ($('#net-wfp-rules')) {
      $('#net-wfp-rules').textContent = wfp.owned_rule_count == null ? '—' : `${wfpCount} 条`;
    }
    if ($('#net-fw-service')) $('#net-fw-service').textContent = fw.ok ? (fw.service === 'Running' ? '运行中' : (fw.service || '未知')) : '读取失败';
    const profiles = fw.profiles || [];
    if ($('#net-fw-profiles')) {
      $('#net-fw-profiles').textContent = profiles.length
        ? profiles.map((p) => `${p.name}:${p.enabled ? '开' : '关'}`).join(' / ')
        : '—';
    }
    if ($('#net-fw-rules')) $('#net-fw-rules').textContent = fwCount == null ? '—' : `${fwCount} 条`;
    if ($('#net-fw-warnings')) $('#net-fw-warnings').textContent = (data.warnings || []).join('；');
  }

  async function loadNetworkControl() {
    try {
      const data = await callApi('network_control_status');
      renderNetworkStatus(data);
      if (data && data.ok) {
        const source = data.active ? data.policy : (data.last_saved_policy && data.last_saved_policy.mode ? data.last_saved_policy : data.policy);
        if (source && !state.networkDirty) fillNetworkForm(source);
      }
      return data;
    } catch (error) {
      renderNetworkStatus({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderNetworkPlan(plan) {
    const box = $('#net-plan-preview');
    if (!box) return;
    if (!plan) { box.textContent = '没有可预览的规则。'; return; }
    const lines = [];
    if (plan.resolved_addresses?.length) lines.push(`解析后的地址：${plan.resolved_addresses.join(', ')}`);
    if (plan.wfp) {
      const wfpPlan = plan.wfp;
      lines.push('');
      if (wfpPlan.ok) {
        lines.push(`DreamAVWfp 内核规则：${wfpPlan.rule_count ?? (wfpPlan.rules || []).length} 条`);
        (wfpPlan.rules || []).forEach((rule, index) => {
          const extra = [];
          if (rule.match_all) extra.push('所有地址/端口/程序');
          if (rule.program) extra.push(`程序=${rule.program}`);
          if (rule.remote_address) extra.push(`远端=${rule.remote_address}`);
          if (rule.protocol) extra.push(`协议=${rule.protocol}`);
          if (rule.remote_port) extra.push(`远端端口=${rule.remote_port}`);
          if (rule.local_port) extra.push(`本地端口=${rule.local_port}`);
          lines.push(`  W${index + 1}. ${rule.direction} ${rule.action} ${extra.join(' ')}`);
        });
      } else {
        lines.push(`DreamAVWfp 内核规则生成失败：${wfpPlan.error || '未知错误'}`);
      }
    }
    if (plan.warnings?.length) lines.push('', '注意：', ...plan.warnings);
    box.textContent = lines.join('\n') || '这个策略不产生额外规则。';
  }

  async function previewNetworkControl() {
    try {
      const result = await callApi('network_control_preview', collectNetworkPolicy());
      if (!result || !result.ok) throw new Error((result && result.error) || '预览失败');
      renderNetworkPlan(result.plan);
      const details = $('#net-plan-details');
      if (details) details.open = true;
      toast('已生成 WFP 规则预览，未修改网络规则');
    } catch (error) {
      toast(`预览失败：${error.message}`);
    }
  }

  async function applyNetworkControl() {
    const policy = collectNetworkPolicy();
    if (policy.mode === 'whitelist' && !(policy.allow_programs.length || policy.allow_addresses.length || policy.allow_ports.length)) {
      toast('仅白名单模式至少要允许一个程序、地址或端口');
      return;
    }
    const label = NET_MODE_LABELS[policy.mode] || policy.mode;
    const warning = policy.mode === 'normal'
      ? `将更新 ${policy.block_programs.length} 个程序的 WFP 阻断规则。继续？`
      : `将通过 WFP 启用「${label}」。新建或重连的远程会话可能被拒绝；退出 DreamAV 不会撤销规则。确定应用？`;
    const ok = await secureConfirm('应用网络策略', warning, '应用', policy.mode !== 'normal');
    if (!ok) return;
    try {
      const result = await callApi('network_control_apply', policy);
      if (!result || !result.ok) throw new Error((result && result.error) || '应用失败');
      state.networkDirty = false;
      renderNetworkStatus(result);
      if (result.plan) renderNetworkPlan(result.plan);
      fillNetworkForm(result.policy || policy);
      toast(`网络控制已应用：${label}`);
    } catch (error) {
      toast(`应用网络策略失败：${error.message}`);
    }
  }

  async function disableNetworkControl() {
    const ok = await secureConfirm('关闭网络控制', '将移除网络面板的 WFP 规则，并恢复已保存的旧版防火墙配置（如有）。Guard 的封禁不受影响。继续？', '恢复网络', true);
    if (!ok) return;
    try {
      const result = await callApi('network_control_disable');
      if (!result || !result.ok) throw new Error((result && result.error) || '恢复失败');
      state.networkDirty = false;
      renderNetworkStatus(result);
      fillNetworkForm(result.last_saved_policy || { mode: 'normal' });
      toast('已关闭网络控制');
    } catch (error) {
      toast(`恢复网络失败：${error.message}`);
    }
  }

  async function pickNetworkProgram(targetId) {
    try {
      const result = await callApi('network_control_pick_program');
      if (!result || !result.ok) throw new Error((result && result.error) || '选择失败');
      const paths = result.paths || [];
      const area = $(`#${targetId}`);
      if (!paths.length || !area) return;
      const existing = splitLines(area.value);
      for (const path of paths) { if (!existing.includes(path)) existing.push(path); }
      area.value = existing.join('\n');
      state.networkDirty = true;
    } catch (error) {
      toast(`选择程序失败：${error.message}`);
    }
  }

  function initAccessAndNetwork() {
    $('#access-method')?.addEventListener('change', syncAccessPasswordField);
    $('#access-save')?.addEventListener('click', saveAccess);
    $('#access-disable')?.addEventListener('click', disableAccess);
    $('#access-gate-cancel')?.addEventListener('click', () => closeAccessGate(false));
    $('#access-gate')?.addEventListener('click', (event) => {
      if (event.target === $('#access-gate')) closeAccessGate(false);
    });
    $('#net-control-refresh')?.addEventListener('click', loadNetworkControl);
    $('#net-preview')?.addEventListener('click', previewNetworkControl);
    $('#net-apply')?.addEventListener('click', applyNetworkControl);
    $('#net-disable')?.addEventListener('click', disableNetworkControl);
    $('#net-pick-allow')?.addEventListener('click', () => pickNetworkProgram('net-allow-programs'));
    $('#net-pick-block')?.addEventListener('click', () => pickNetworkProgram('net-block-programs'));
    $$('#network-control-card textarea, #network-control-card input, #network-control-card select')
      .forEach((node) => node.addEventListener('input', () => { state.networkDirty = true; }));
    $$('input[name="net-mode"]').forEach((node) => node.addEventListener('change', () => { state.networkDirty = true; }));
    $('#wizard-close')?.addEventListener('click', () => finishSetupWizard(true));
    $('#wizard-skip')?.addEventListener('click', () => finishSetupWizard(true));
    $('#wizard-back')?.addEventListener('click', () => { wizardState.step = Math.max(0, wizardState.step - 1); renderSetupWizard(); });
    $('#wizard-next')?.addEventListener('click', () => advanceSetupWizard());
    $('#reopen-guide')?.addEventListener('click', () => openSetupWizard());
    $('#reopen-tour')?.addEventListener('click', () => {
      closePanel();
      setTimeout(() => startUiTour(), 140);
    });
  }

  /* ---------------------------------------------------------------- 首次使用向导 */
  const WIZARD_STEPS = [
    { key: 'welcome', title: '认识 DreamAV', short: '功能总览' },
    { key: 'access', title: '访问保护', short: '验证身份' },
    { key: 'network', title: '网络控制', short: '联网策略' },
    { key: 'drivers', title: '防护组件', short: '内核驱动' },
    { key: 'done', title: '完成与上手', short: '开始使用' },
  ];
  const WIZARD_SUBTITLES = {
    welcome: '先用一分钟了解 DreamAV 能做什么，再按需完成 4 项设置。',
    access: '决定在进行敏感操作前，如何确认是你本人。',
    network: '按这台电脑的用途选择联网策略；不确定就先不限制。',
    drivers: '检查内核驱动组件是否就绪；不安装驱动也能正常查杀文件。',
    done: '设置已完成。下面是这次的选择摘要和几条快速上手入口。',
  };
  const TOUR_SEEN_KEY = 'dreamav.tour.seen.v1';
  const wizardState = {
    step: 0, total: WIZARD_STEPS.length, busy: false, installing: false,
    error: '', driverMessage: null,
  };

  async function maybeShowSetupWizard() {
    try {
      const data = await callApi('onboarding_status');
      state.onboardingStatus = data;
      if (data && data.needs_guide) {
        await openSetupWizard();
      }
    } catch { /* 无法读取时不影响正常使用 */ }
  }

  async function openSetupWizard() {
    wizardState.step = 0;
    wizardState.error = '';
    wizardState.busy = false;
    wizardState.installing = false;
    wizardState.driverMessage = null;
    const wizard = $('#setup-wizard');
    if (!wizard) return;
    wizard.hidden = false;
    try { state.onboardingStatus = await callApi('onboarding_status'); } catch { state.onboardingStatus = null; }
    try { accessStatusCache = await callApi('access_status'); } catch { accessStatusCache = { ok: false, enabled: false, method: 'windows_secure' }; }
    try { state.networkStatus = await callApi('network_control_status'); } catch { state.networkStatus = state.networkStatus || null; }
    renderSetupWizard();
  }

  async function finishSetupWizard(skipped = false) {
    const wizard = $('#setup-wizard');
    if (wizard) wizard.hidden = true;
    try { await callApi('onboarding_guide_complete', Boolean(skipped)); } catch { /* 标记失败不阻断关闭 */ }
  }

  function renderWizardSteps() {
    const box = $('#wizard-steps');
    if (!box) return;
    box.innerHTML = WIZARD_STEPS.map((item, index) => {
      const status = index < wizardState.step ? 'is-done' : index === wizardState.step ? 'is-current' : 'is-todo';
      const marker = index < wizardState.step ? ICON('i-check', 'icon icon-12') : String(index + 1);
      return `<li class="wizard-step-item ${status}">
        <button type="button" class="wizard-step-btn" data-wizard-step="${index}"
          ${index > wizardState.step ? 'disabled' : ''}
          ${index === wizardState.step ? 'aria-current="step"' : ''}>
          <span class="wizard-step-num">${marker}</span>
          <span class="wizard-step-copy"><b>${escapeHtml(item.title)}</b><small>${escapeHtml(item.short)}</small></span>
        </button>
      </li>`;
    }).join('');
    $$('.wizard-step-btn', box).forEach((button) => {
      button.addEventListener('click', () => {
        const target = Number(button.dataset.wizardStep);
        if (!Number.isFinite(target) || target >= wizardState.step || wizardState.busy) return;
        wizardState.step = target;
        wizardState.error = '';
        renderSetupWizard();
      });
    });
    const progress = $('#wizard-progress-bar');
    if (progress) {
      const ratio = wizardState.total > 1 ? wizardState.step / (wizardState.total - 1) : 1;
      progress.style.width = `${Math.round(ratio * 100)}%`;
    }
  }

  function wizardAccessMethod() {
    return ($('input[name="wizard-access-method"]:checked') || {}).value || (accessStatusCache.method || 'windows_secure');
  }

  function wizardNetworkMode() {
    return ($('input[name="wizard-network-mode"]:checked') || {}).value || 'normal';
  }

  function setWizardError(message) {
    wizardState.error = message || '';
    $$('#wizard-error').forEach((node) => { node.textContent = message || ''; });
  }

  function passwordStrength(value) {
    const text = String(value || '');
    if (!text) return { level: 0, label: '输入密码后显示强度' };
    if (text.length < 6) return { level: 1, label: `还差 ${6 - text.length} 位（至少 6 位）` };
    let score = 1;
    if (text.length >= 10) score += 1;
    if (/[A-Za-z]/.test(text) && /\d/.test(text)) score += 1;
    if (/[^A-Za-z0-9]/.test(text)) score += 1;
    const level = Math.min(3, score);
    return { level, label: level >= 3 ? '强度：强' : level === 2 ? '强度：中' : '强度：弱，建议混合字母和数字' };
  }

  function bindWizardPasswordFields() {
    const box = $('#wizard-password-box');
    const input = $('#wizard-password');
    const input2 = $('#wizard-password2');
    const strength = $('#wizard-strength');
    const strengthText = $('#wizard-strength-text');
    const match = $('#wizard-match-text');
    const updateStrength = () => {
      const result = passwordStrength(input ? input.value : '');
      if (strength) strength.dataset.level = String(result.level);
      if (strengthText) strengthText.textContent = result.label;
    };
    const updateMatch = () => {
      if (!match || !input || !input2) return;
      if (!input2.value) { match.textContent = ''; match.dataset.tone = ''; return; }
      const same = input.value === input2.value;
      match.textContent = same ? '两次输入一致' : '两次输入不一致';
      match.dataset.tone = same ? 'ok' : 'error';
    };
    if (input) input.addEventListener('input', () => { updateStrength(); updateMatch(); });
    if (input2) input2.addEventListener('input', updateMatch);
    $$('[data-wizard-eye]').forEach((button) => {
      button.addEventListener('click', () => {
        const field = $(`#${button.dataset.wizardEye}`);
        if (!field) return;
        const reveal = field.type === 'password';
        field.type = reveal ? 'text' : 'password';
        button.innerHTML = ICON(reveal ? 'i-eye-off' : 'i-eye', 'icon');
        button.setAttribute('aria-label', reveal ? '隐藏密码' : '显示密码');
      });
    });
    updateStrength();
    if (box) box.hidden = wizardAccessMethod() !== 'app_password';
  }

  function wizardAccessEnabledBody() {
    const label = accessStatusCache && accessStatusCache.method_label || '已启用';
    return `
      <div class="wizard-status-banner is-ok">
        <span class="wizard-status-icon">${ICON('i-check-circle', 'icon')}</span>
        <div><b>访问保护已启用</b><span>当前验证方式：${escapeHtml(label)}</span></div>
      </div>
      <p class="wizard-lead">保护已经生效：下面这些操作会先确认是你本人，再继续执行。</p>
      <ul class="wizard-guard-list">
        <li>${ICON('i-shield', 'icon icon-12')}<span>停止或关闭主动防御、清空防护事件</span></li>
        <li>${ICON('i-download', 'icon icon-12')}<span>安装或加载内核驱动、切换防护后端</span></li>
        <li>${ICON('i-network', 'icon icon-12')}<span>修改、关闭或恢复网络控制策略</span></li>
        <li>${ICON('i-quarantine', 'icon icon-12')}<span>清理隔离区 / 信任区、修改防护规则</span></li>
        <li>${ICON('i-lock', 'icon icon-12')}<span>从托盘菜单真正退出 DreamAV</span></li>
      </ul>
      <p class="wizard-note">${ICON('i-info', 'icon icon-12')}之后可以在「主动防御 → 访问保护」里修改验证方式或关闭访问保护。</p>`;
  }

  function wizardAccessFormBody() {
    const method = (accessStatusCache && accessStatusCache.method) || 'windows_secure';
    return `
      <p class="wizard-lead">启用后，下面这些敏感操作会先验证是你本人，再继续执行：</p>
      <ul class="wizard-guard-list">
        <li>${ICON('i-shield', 'icon icon-12')}<span>停止或关闭主动防御、清空防护事件</span></li>
        <li>${ICON('i-download', 'icon icon-12')}<span>安装或加载内核驱动、切换防护后端</span></li>
        <li>${ICON('i-network', 'icon icon-12')}<span>修改、关闭或恢复网络控制策略</span></li>
        <li>${ICON('i-quarantine', 'icon icon-12')}<span>清理隔离区 / 信任区、修改防护规则</span></li>
        <li>${ICON('i-lock', 'icon icon-12')}<span>从托盘菜单真正退出 DreamAV</span></li>
      </ul>
      <p class="wizard-section-label">选择一种验证方式</p>
      <div class="wizard-method-grid">
        <label class="wizard-method ${method === 'windows_secure' ? 'is-checked' : ''}">
          <input type="radio" name="wizard-access-method" id="wizard-access-method" value="windows_secure" ${method === 'windows_secure' ? 'checked' : ''} />
          <span class="wizard-method-icon">${ICON('i-monitor', 'icon')}</span>
          <span class="wizard-method-body">
            <span class="wizard-method-title"><b>Windows 安全桌面</b><em class="wizard-tag">推荐</em></span>
            <span class="wizard-method-desc">验证时切换到 Windows 自己的安全桌面，输入当前 Windows 账户密码。</span>
            <span class="wizard-method-notes">无需另记密码 · 独立桌面不易被伪造 · 使用系统账户凭据</span>
          </span>
        </label>
        <label class="wizard-method ${method === 'app_password' ? 'is-checked' : ''}">
          <input type="radio" name="wizard-access-method" id="wizard-access-method-app" value="app_password" ${method === 'app_password' ? 'checked' : ''} />
          <span class="wizard-method-icon">${ICON('i-key', 'icon')}</span>
          <span class="wizard-method-body">
            <span class="wizard-method-title"><b>DreamAV 访问密码</b><em class="wizard-tag is-soft">仅本机</em></span>
            <span class="wizard-method-desc">单独设置一个访问密码，只在本机保存加盐哈希，不保存明文。</span>
            <span class="wizard-method-notes">至少 6 位 · 不依赖 Windows 密码 · 更适合个人设备</span>
          </span>
        </label>
      </div>
      <div class="wizard-password-box" id="wizard-password-box" hidden>
        <div class="wizard-field">
          <input class="path-input" id="wizard-password" type="password" autocomplete="new-password" maxlength="128" placeholder="设置访问密码（至少 6 位）" />
          <button class="wizard-eye" type="button" data-wizard-eye="wizard-password" aria-label="显示密码">${ICON('i-eye', 'icon')}</button>
        </div>
        <div class="wizard-field">
          <input class="path-input" id="wizard-password2" type="password" autocomplete="new-password" maxlength="128" placeholder="再输入一次确认" />
          <button class="wizard-eye" type="button" data-wizard-eye="wizard-password2" aria-label="显示密码">${ICON('i-eye', 'icon')}</button>
        </div>
        <div class="wizard-password-meta">
          <div class="wizard-strength" id="wizard-strength" data-level="0">
            <span class="wizard-strength-bars" aria-hidden="true"><i></i><i></i><i></i></span>
            <span id="wizard-strength-text">输入密码后显示强度</span>
          </div>
          <span class="wizard-match" id="wizard-match-text"></span>
        </div>
      </div>
      <p class="wizard-inline-error" id="wizard-error" role="alert"></p>`;
  }

  function wizardNetworkBody() {
    const status = state.networkStatus || {};
    const canApply = Boolean(status.wfp?.available && !status.legacy_firewall);
    const activeMode = canApply && status.active ? (status.policy?.mode || 'normal') : 'normal';
    const activeLabel = NET_MODE_LABELS[activeMode] || activeMode;
    const modes = [
      ['normal', '先不限制', 'i-monitor', '推荐先选', '保持现在的网络设置，不做任何改动。', '适合：第一次使用、不确定选什么。'],
      ['outbound_only', '只允许出站', 'i-upload', '普通客户端', '这台电脑可以访问外面，外面不能主动连进来。', '适合：日常上网、办公电脑、客户端软件。'],
      ['inbound_only', '只允许入站', 'i-download', '服务器', '只接受外部连接，默认不允许主动访问外面。', '适合：只对外提供服务的服务器。'],
      ['lan_only', '仅局域网', 'i-network', '内网设备', '只能和同一局域网内的设备通信，不能访问互联网。', '适合：只在家庭或办公室内网使用。'],
      ['blocked', '拒绝外部连接', 'i-lock', '隔离排障', '拒绝新的外部入站和出站连接；保留本机回环。', '适合：离线取证、隔离排障。'],
    ];
    const banner = canApply
      ? `<div class="wizard-status-banner is-ok">
           <span class="wizard-status-icon">${ICON('i-check-circle', 'icon')}</span>
           <div><b>DreamAVWfp 网络过滤驱动已就绪</b><span>由内核驱动在系统网络栈执行规则${status.active ? `；当前已启用「${escapeHtml(activeLabel)}」` : '；当前未启用任何限制'}。</span></div>
         </div>`
      : `<div class="wizard-status-banner is-warn">
           <span class="wizard-status-icon">${ICON('i-alert', 'icon')}</span>
           <div><b>网络限制暂不可用</b><span>${status.legacy_firewall ? '检测到旧版防火墙配置，请先到「网络控制」面板恢复后再设置。' : '还没检测到可用的 DreamAVWfp 驱动。可以到下一步检查防护组件，稍后在「网络控制」面板设置。'}</span></div>
         </div>`;
    return `
      ${banner}
      <p class="wizard-lead">按这台电脑的用途，选择联网方式：</p>
      <div class="wizard-mode-grid">
        ${modes.map(([value, label, icon, tag, desc, fit]) => `
          <label class="wizard-mode ${value === activeMode ? 'is-checked' : ''}">
            <input type="radio" name="wizard-network-mode" value="${value}" ${value === activeMode ? 'checked' : ''} ${!canApply && value !== 'normal' ? 'disabled' : ''} />
            <span class="wizard-mode-icon">${ICON(icon, 'icon')}</span>
            <span class="wizard-mode-body">
              <span class="wizard-mode-title"><b>${label}</b><em class="wizard-tag is-soft">${tag}</em></span>
              <span class="wizard-mode-desc">${desc}</span>
              <span class="wizard-mode-fit">${fit}</span>
            </span>
          </label>`).join('')}
        <div class="wizard-mode wizard-mode-tip">
          <span class="wizard-mode-icon">${ICON('i-sliders', 'icon')}</span>
          <span class="wizard-mode-body">
            <span class="wizard-mode-title"><b>按程序放行 / 封禁</b><em class="wizard-tag is-soft">之后设置</em></span>
            <span class="wizard-mode-desc">应用后可在「网络控制」面板里为单个程序放行或封禁，并查看当前活动连接。</span>
            <span class="wizard-mode-fit">适合：需要精细控制某个软件联网时。</span>
          </span>
        </div>
      </div>
      <div class="wizard-callout is-warn">
        <span class="wizard-callout-icon">${ICON('i-alert', 'icon')}</span>
        <div><b>远程管理提醒</b><p>应用限制后，新建或重连的远程桌面可能被拒绝。如果正在通过远程桌面操作，建议先选「先不限制」，之后在本机控制台再设置。</p></div>
      </div>
      <p class="wizard-note">${ICON('i-info', 'icon icon-12')}点击「下一步」应用非默认策略时还会再确认一次；之后可在「网络控制」面板改回，或按程序放行。</p>
      <p class="wizard-inline-error" id="wizard-error" role="alert"></p>`;
  }

  function wizardDriversBody() {
    const status = state.onboardingStatus?.status || {};
    const components = status.components || {};
    const comps = [
      { key: 'kernel', icon: 'i-engines', name: 'DreamAVKernel', role: '内核控制驱动',
        desc: '进程 / 注册表阻断、BYOVD 哈希拦截、self-PPL 自保护与关键进程句柄保护。' },
      { key: 'wfp', icon: 'i-network', name: 'DreamAVWfp', role: '网络过滤驱动',
        desc: 'WFP ALE callout，默认拒绝网络策略；需要 1.2.0+（ABI 2，默认拒绝能力）。' },
      { key: 'filter', icon: 'i-file', name: 'DreamAVFilter', role: '文件微过滤器',
        desc: '文件执行门控与文件事件，配合 R0 broker 在程序运行前做检查。' },
    ];
    const missing = Array.isArray(status.missing) ? status.missing : comps.map((item) => item.key);
    const readyCount = comps.filter((item) => components[item.key]?.ready).length;
    const rows = comps.map((item) => {
      const detail = components[item.key] || {};
      const ready = Boolean(detail.ready);
      return `<div class="wizard-comp ${ready ? 'is-ok' : 'is-warn'}">
        <span class="wizard-comp-icon">${ICON(item.icon, 'icon')}</span>
        <div class="wizard-comp-copy">
          <div class="wizard-comp-title"><b>${item.name}</b><span class="wizard-comp-role">${item.role}</span></div>
          <p>${item.desc}</p>
          ${detail.error ? `<p class="wizard-comp-error">${escapeHtml(detail.error)}</p>` : ''}
        </div>
        <span class="wizard-pill ${ready ? 'is-ok' : 'is-warn'}">${ready ? '已就绪' : '未就绪'}</span>
      </div>`;
    }).join('');
    const banner = status.ready
      ? `<div class="wizard-status-banner is-ok">
           <span class="wizard-status-icon">${ICON('i-check-circle', 'icon')}</span>
           <div><b>三个防护组件都已就绪</b><span>内核阻断、网络控制与文件执行门控都可以直接使用。</span></div>
         </div>`
      : `<div class="wizard-status-banner is-warn">
           <span class="wizard-status-icon">${ICON('i-alert', 'icon')}</span>
           <div><b>${missing.length} 个组件未就绪</b><span>可以点下方按钮安装并加载；也可以先跳过，普通文件扫描不依赖这些驱动。</span></div>
         </div>`;
    const message = wizardState.driverMessage
      ? `<div class="wizard-callout is-${wizardState.driverMessage.tone}">
           <span class="wizard-callout-icon">${ICON(wizardState.driverMessage.tone === 'error' ? 'i-alert' : wizardState.driverMessage.tone === 'ok' ? 'i-check-circle' : 'i-info', 'icon')}</span>
           <div><p>${escapeHtml(wizardState.driverMessage.text)}</p></div>
         </div>`
      : '';
    const progress = wizardState.installing
      ? `<div class="wizard-install-progress"><span class="wizard-spinner" aria-hidden="true"></span><span>正在请求管理员权限并安装 / 加载驱动，可能会弹出 UAC 窗口，请稍候…</span></div>`
      : '';
    return `
      ${banner}
      <div class="wizard-comp-list">${rows}</div>
      <div class="wizard-compare">
        <div class="wizard-compare-col">
          <div class="wizard-compare-title">不装驱动也能用</div>
          <ul>
            <li>双引擎 / YARA / 哈希文件查杀</li>
            <li>隔离区、信任区与扫描报告</li>
            <li>安全时间线与日志</li>
          </ul>
        </div>
        <div class="wizard-compare-col is-accent">
          <div class="wizard-compare-title">安装驱动后新增</div>
          <ul>
            <li>内核级进程 / 注册表阻断与自保护</li>
            <li>WFP 网络控制（出站 / 入站 / 按程序放行）</li>
            <li>文件执行门控与实时文件事件</li>
          </ul>
        </div>
      </div>
      <div class="wizard-driver-actions">
        <button class="btn btn-primary btn-sm" type="button" id="wizard-install-drivers" ${status.ready || wizardState.installing ? 'disabled' : ''}>${ICON('i-download', 'icon icon-12')}${status.ready ? `已全部就绪（${readyCount}/3）` : '安装并加载驱动'}</button>
        <button class="btn btn-ghost btn-sm" type="button" id="wizard-refresh-drivers" ${wizardState.installing ? 'disabled' : ''}>${ICON('i-refresh', 'icon icon-12')}重新检查</button>
      </div>
      ${progress}
      ${message}
      <p class="wizard-note">${ICON('i-info', 'icon icon-12')}这些驱动是测试签名版本，只适合已开启 test signing 的测试机或隔离环境；安装失败不影响文件查杀。</p>
      <p class="wizard-inline-error" id="wizard-error" role="alert"></p>`;
  }

  function wizardDoneBody() {
    const a = accessStatusCache || {};
    const n = state.networkStatus || {};
    const o = state.onboardingStatus || {};
    const accessLabel = a.enabled ? (a.method_label || '已启用') : '未启用';
    const netLabel = n.active ? (NET_MODE_LABELS[n.policy?.mode] || '已启用') : '正常上网（未限制）';
    const compMissing = Array.isArray(o.status?.missing) ? o.status.missing.length : 3;
    const compLabel = o.status?.ready ? '三个组件已就绪' : `已就绪 ${3 - compMissing}/3`;
    const rows = [
      ['i-lock', '访问保护', '停止防护、改网络或退出前验证身份', accessLabel, a.enabled, 1],
      ['i-network', '网络控制', '由 WFP 驱动在网络栈执行联网限制', netLabel, !n.active || Boolean(n.policy?.mode && n.policy.mode !== 'normal'), 2],
      ['i-shield', '防护组件', '内核阻断、网络过滤与文件执行门控', compLabel, Boolean(o.status?.ready), 3],
    ].map(([icon, title, desc, value, ok, step]) => `
      <div class="wizard-summary-row">
        <span class="wizard-summary-icon">${ICON(icon, 'icon')}</span>
        <div class="wizard-summary-copy"><b>${title}</b><small>${desc}</small></div>
        <span class="wizard-summary-value ${ok ? 'is-ok' : 'is-warn'}">${escapeHtml(value)}</span>
        <button type="button" class="wizard-edit" data-wizard-goto="${step}">修改</button>
      </div>`).join('');
    return `
      <div class="wizard-done-hero">
        <span class="wizard-done-mark">${ICON('i-check-circle', 'icon')}</span>
        <div>
          <p class="wizard-lead">设置完成，可以开始用了。</p>
          <p>下面是这次的选择摘要，点「修改」可以回到对应步骤；以后也能在界面里随时改。</p>
        </div>
      </div>
      <div class="wizard-summary">${rows}</div>
      <p class="wizard-section-label">接下来可以</p>
      <div class="wizard-next-grid">
        <button type="button" class="wizard-next-card" id="wizard-action-scan">
          <span class="wizard-next-icon">${ICON('i-scan', 'icon')}</span>
          <b>快速扫描一次</b>
          <span>扫描临时目录、启动项、下载与桌面，通常几分钟出结果。</span>
        </button>
        <button type="button" class="wizard-next-card" id="wizard-action-tour">
          <span class="wizard-next-icon">${ICON('i-compass', 'icon')}</span>
          <b>观看界面导览</b>
          <span>用高亮提示走一遍主界面：导航、引擎、扫描方式、结果与防护入口。</span>
        </button>
        <button type="button" class="wizard-next-card" id="wizard-action-guard">
          <span class="wizard-next-icon">${ICON('i-shield', 'icon')}</span>
          <b>打开主动防御</b>
          <span>启动实时防护，管理规则、勒索诱饵与事件处置记录。</span>
        </button>
      </div>
      <p class="wizard-note">${ICON('i-info', 'icon icon-12')}窗口右上角关闭只是收进托盘，真正退出在托盘图标右键菜单里（退出也要验证）。想再看这份引导：左侧「更多工具 → 关于」→「重新打开首次使用向导」。</p>`;
  }

  function bindWizardStepHandlers(step) {
    if (step === 1) {
      bindWizardPasswordFields();
      $$('input[name="wizard-access-method"]').forEach((input) => input.addEventListener('change', () => {
        $$('.wizard-method').forEach((card) => card.classList.toggle('is-checked', Boolean(card.querySelector('input:checked'))));
        const box = $('#wizard-password-box');
        if (box) box.hidden = wizardAccessMethod() !== 'app_password';
        setWizardError('');
      }));
    } else if (step === 2) {
      $$('input[name="wizard-network-mode"]').forEach((input) => input.addEventListener('change', () => {
        $$('.wizard-mode').forEach((card) => card.classList.toggle('is-checked', Boolean(card.querySelector('input:checked'))));
        setWizardError('');
      }));
    } else if (step === 3) {
      $('#wizard-install-drivers')?.addEventListener('click', async () => {
        if (wizardState.busy || wizardState.installing) return;
        wizardState.busy = true;
        wizardState.installing = true;
        wizardState.driverMessage = null;
        setWizardError('');
        await renderSetupWizard();
        try {
          const result = await callApi('onboarding_apply');
          if (result && result.ok) {
            wizardState.driverMessage = { tone: 'ok', text: '驱动已安装并加载完成。' };
          } else if (result && result.elevation_requested) {
            wizardState.driverMessage = { tone: 'info',
              text: result.message || '已请求管理员权限（UAC）。请在弹窗中确认，完成后点「重新检查」。' };
          } else {
            wizardState.driverMessage = { tone: 'error',
              text: (result && (result.error || result.message)) || '安装未完成，请查看组件状态或稍后重试。' };
          }
        } catch (error) {
          wizardState.driverMessage = { tone: 'error', text: `安装失败：${error.message || '未知错误'}` };
        }
        wizardState.busy = false;
        wizardState.installing = false;
        try { state.onboardingStatus = await callApi('onboarding_status'); } catch { /* ignore */ }
        await renderSetupWizard();
      });
      $('#wizard-refresh-drivers')?.addEventListener('click', async () => {
        try {
          state.onboardingStatus = await callApi('onboarding_status');
          wizardState.driverMessage = { tone: 'info', text: '已重新检查组件状态。' };
          await renderSetupWizard();
        } catch (error) {
          setWizardError(error.message || '检查失败');
        }
      });
    } else if (step === 4) {
      $$('[data-wizard-goto]').forEach((button) => button.addEventListener('click', () => {
        const target = Number(button.dataset.wizardGoto);
        if (!Number.isFinite(target)) return;
        wizardState.step = Math.max(0, Math.min(wizardState.total - 1, target));
        wizardState.error = '';
        renderSetupWizard();
      }));
      const closeAndRun = async (action) => {
        await finishSetupWizard(false);
        await Promise.all([loadAccess(), loadOnboarding(false)]);
        try { action?.(); } catch { /* 动作失败不影响关闭 */ }
      };
      $('#wizard-action-scan')?.addEventListener('click', () => closeAndRun(() => {
        if (typeof window.__dreamavQuickScan === 'function') window.__dreamavQuickScan();
      }));
      $('#wizard-action-tour')?.addEventListener('click', () => closeAndRun(() => startUiTour()));
      $('#wizard-action-guard')?.addEventListener('click', () => closeAndRun(() => {
        if (state.panel !== 'guard') openPanel('guard');
      }));
    }
  }

  async function renderSetupWizard() {
    renderWizardSteps();
    const body = $('#wizard-body');
    const title = $('#wizard-title');
    const subtitle = $('#wizard-subtitle');
    const kicker = $('#wizard-kicker');
    const back = $('#wizard-back');
    const next = $('#wizard-next');
    const skip = $('#wizard-skip');
    if (!body || !title) return;
    const step = Math.max(0, Math.min(wizardState.total - 1, wizardState.step));
    const meta = WIZARD_STEPS[step];
    if (back) back.hidden = step === 0;
    if (skip) skip.hidden = step === wizardState.total - 1;
    if (kicker) kicker.textContent = `第 ${step + 1} 步，共 ${wizardState.total} 步 · ${meta.short}`;
    if (subtitle) subtitle.textContent = WIZARD_SUBTITLES[meta.key] || '';
    title.textContent = meta.title;
    if (next) {
      next.disabled = wizardState.busy || wizardState.installing;
      next.textContent = step === wizardState.total - 1 ? '完成，开始使用' : '下一步';
    }
    if (step === 0) {
      const features = [
        ['i-engines', '本地双引擎查杀', '静态特征模型 + 字节级 CNN，配合 YARA 规则与哈希名单，覆盖可执行文件、安装包与恶意脚本。'],
        ['i-shield', '主动防御 R3', '监控文件落地、启动项、进程创建与注册表写入；发现可疑行为时询问你，或按规则自动隔离、终止。'],
        ['i-network', '网络控制', '基于 WFP 驱动的默认拒绝策略：只允许出站、仅入站、仅局域网，或按程序放行与封禁。'],
        ['i-quarantine', '隔离区与信任区', '报毒文件可移入隔离区并随时恢复；确认无害的文件可加入信任区，避免重复误报。'],
        ['i-history', '安全时间线与报告', '把扫描、防护与处置串成时间线，一键生成 HTML 报告与安全体检评分。'],
        ['i-sandbox', '沙箱与 AI 分析', '可选接入 SandboxCatch 与 AI 辅助分析可疑样本行为；是否使用完全由你决定。'],
      ].map(([icon, name, desc]) => `
        <div class="wizard-feature">
          <span class="wizard-feature-icon">${ICON(icon, 'icon')}</span>
          <div><b>${name}</b><span>${desc}</span></div>
        </div>`).join('');
      body.innerHTML = `
        <div class="wizard-hero">
          <span class="wizard-hero-mark">${ICON('i-shield', 'icon')}</span>
          <div>
            <p class="wizard-lead">欢迎使用 DreamAV —— 本地扫描与主动防护工具，扫描、判定都在本机完成，不会上传文件。</p>
            <p class="wizard-hero-sub">接下来帮你完成 4 项设置，每一步都可以跳过，之后随时能改。</p>
          </div>
        </div>
        <div class="wizard-feature-grid">${features}</div>
        <div class="wizard-agenda">
          <span class="wizard-agenda-title">本向导会带你完成</span>
          <ol>
            <li><b>1</b>访问保护</li>
            <li><b>2</b>网络控制</li>
            <li><b>3</b>防护组件</li>
            <li><b>4</b>完成与上手</li>
          </ol>
          <span class="wizard-agenda-time">约 1 分钟</span>
        </div>`;
    } else if (step === 1) {
      const enabled = Boolean(accessStatusCache && accessStatusCache.enabled);
      body.innerHTML = enabled ? wizardAccessEnabledBody() : wizardAccessFormBody();
    } else if (step === 2) {
      body.innerHTML = wizardNetworkBody();
    } else if (step === 3) {
      body.innerHTML = wizardDriversBody();
    } else {
      body.innerHTML = wizardDoneBody();
    }
    bindWizardStepHandlers(step);
  }

  async function advanceSetupWizard() {
    if (wizardState.busy || wizardState.installing) return;
    setWizardError('');
    const step = wizardState.step;
    if (step === 1) {
      if (!accessStatusCache || !accessStatusCache.enabled) {
        const method = wizardAccessMethod();
        const p1 = ($('#wizard-password')?.value || '');
        const p2 = ($('#wizard-password2')?.value || '');
        if (method === 'app_password') {
          if (p1.length < 6) { setWizardError('访问密码至少 6 位'); return; }
          if (p1 !== p2) { setWizardError('两次输入的密码不一样'); return; }
        }
        wizardState.busy = true;
        const next = $('#wizard-next');
        if (next) next.disabled = true;
        try {
          const result = await callApi('access_configure', method, method === 'app_password' ? p1 : '', true);
          if (!result || !result.ok) throw new Error((result && result.error) || '设置访问保护失败');
          saveAccessToken('');
          accessStatusCache = await callApi('access_status');
        } catch (error) {
          wizardState.busy = false;
          if (next) next.disabled = false;
          setWizardError(error.message || '设置访问保护失败');
          return;
        }
        wizardState.busy = false;
        if (next) next.disabled = false;
      }
    } else if (step === 2) {
      const mode = wizardNetworkMode();
      if (mode !== 'normal') {
        const label = NET_MODE_LABELS[mode] || mode;
        const ok = await uiConfirm('应用网络策略',
          `将通过 WFP 启用「${label}」。\n新建或重连的远程会话可能被拒绝，确定现在应用？`,
          '应用', true);
        if (!ok) return;
        wizardState.busy = true;
        if ($('#wizard-next')) $('#wizard-next').disabled = true;
        try {
          const result = await callApi('network_control_apply', { mode });
          if (!result || !result.ok) throw new Error((result && result.error) || '应用网络策略失败');
          state.networkStatus = result;
        } catch (error) {
          wizardState.busy = false;
          if ($('#wizard-next')) $('#wizard-next').disabled = false;
          setWizardError(error.message || '应用网络策略失败');
          return;
        }
        wizardState.busy = false;
        if ($('#wizard-next')) $('#wizard-next').disabled = false;
      }
    }
    if (wizardState.step >= wizardState.total - 1) {
      await finishSetupWizard(false);
      await Promise.all([loadAccess(), loadOnboarding(false)]);
      toast('设置完成，欢迎使用 DreamAV');
      return;
    }
    wizardState.step += 1;
    wizardState.error = '';
    wizardState.driverMessage = null;
    if (wizardState.step === 2) {
      try { state.networkStatus = await callApi('network_control_status'); } catch { state.networkStatus = null; }
    } else if (wizardState.step === 3) {
      try { state.onboardingStatus = await callApi('onboarding_status'); } catch { /* ignore */ }
    }
    await renderSetupWizard();
  }

  /* ---------------------------------------------------------------- 界面导览（聚光灯） */
  const UI_TOUR_STEPS = [
    { target: '.rail', placement: 'right', icon: 'i-compass',
      title: '左侧导航：所有功能都在这里',
      body: '「安全扫描」是主页；盾牌「主动防御」、地球「网络控制」、隔离区、日志、时间线和报告都在这一列。带 ··· 的按钮会展开启动项、计划、信任区、网址库、引擎详情、SandboxCatch 和关于等更多工具，悬停图标可看到名称。' },
    { target: '#engine-pills', placement: 'bottom', icon: 'i-engines',
      title: '顶部：引擎状态一览',
      body: '这里显示当前可用引擎数量（深度特征、天眼、YARA、哈希、容器拆解等）。点一下可以打开引擎详情面板，查看每个引擎的加载状态和模型文件。' },
    { target: '#security-overview', placement: 'bottom', icon: 'i-shield',
      title: '安全概览：四张卡片看全局',
      body: '主动防御是否开启、上次扫描的时间与结果、历史威胁数量、白签名库规模。卡片都可以点击，直接跳到对应面板查看细节。' },
    { target: '#modes', placement: 'bottom', icon: 'i-scan',
      title: '选择扫描方式',
      body: '「快速扫描」检查临时目录、启动项、下载与桌面，适合日常；「全盘扫描」检查所有本地磁盘，耗时较长；「自定义扫描」可以精确指定文件或文件夹，并自动切到更深的引擎组合。' },
    { target: '#target-bar', placement: 'bottom', icon: 'i-folder',
      title: '扫描目标与开始按钮',
      body: '这里显示将要扫描的位置：可以添加或移除目标，也支持把文件/文件夹直接拖进窗口。右侧依次是「安全文件」开关（显示或隐藏判为安全的文件）、「引擎/深度」选项和「开始扫描」。' },
    { target: '#results', placement: 'top', icon: 'i-report',
      title: '扫描结果与证据链',
      body: '扫描完成后，每个文件的判定、引擎来源和耗时都会列在表格里。点击任意一行打开详情：可以看到 SHAP 特征解释、YARA 命中、哈希与签名信息，并在那里执行隔离或加入信任区。' },
    { target: '.rail-btn[data-panel="guard"]', placement: 'right', icon: 'i-shield',
      title: '主动防御：实时监控与处置',
      body: '打开主动防御面板，可以启动实时防护，管理文件 / 进程 / 注册表规则、勒索诱饵、内存防护与内核驱动后端；可疑事件也会在这里询问你怎么处置。' },
    { target: '.rail-btn[data-panel="network"]', placement: 'right', icon: 'i-network',
      title: '网络控制：按程序管理联网',
      body: '基于 DreamAVWfp 驱动执行网络策略：默认拒绝、按程序放行或封禁、查看活动连接。修改前会要求访问验证，并提示可能断开远程桌面的风险。' },
  ];
  let uiTourState = null;

  function stopUiTour() {
    if (!uiTourState) return;
    const { root, onKey, onReposition } = uiTourState;
    document.removeEventListener('keydown', onKey, true);
    window.removeEventListener('resize', onReposition);
    window.removeEventListener('scroll', onReposition, true);
    root?.remove();
    uiTourState = null;
    try { localStorage.setItem(TOUR_SEEN_KEY, '1'); } catch { /* ignore */ }
  }

  function startUiTour() {
    stopUiTour();
    if (state.panel) closePanel();
    const steps = UI_TOUR_STEPS.filter((item) => document.querySelector(item.target));
    if (!steps.length) { toast('当前页面没有可以导览的内容'); return; }
    const root = document.createElement('div');
    root.className = 'ui-tour';
    root.id = 'ui-tour';
    const spot = document.createElement('div');
    spot.className = 'tour-spot';
    const card = document.createElement('div');
    card.className = 'tour-card';
    card.setAttribute('role', 'dialog');
    card.setAttribute('aria-label', '界面导览');
    root.append(spot, card);
    document.body.appendChild(root);

    const stateObj = { root, spot, card, steps, index: 0, onKey: null, onReposition: null };
    uiTourState = stateObj;

    const position = () => {
      const st = uiTourState;
      if (!st) return;
      const step = st.steps[st.index];
      const el = step && document.querySelector(step.target);
      if (!el) return;
      const rect = el.getBoundingClientRect();
      const pad = 6;
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const top = Math.max(6, rect.top - pad);
      const left = Math.max(6, rect.left - pad);
      const width = Math.min(vw - 12, rect.width + pad * 2);
      const height = Math.min(vh - 12, rect.height + pad * 2);
      spot.style.top = `${top}px`;
      spot.style.left = `${left}px`;
      spot.style.width = `${width}px`;
      spot.style.height = `${height}px`;

      const cw = Math.min(370, vw - 28);
      card.style.width = `${cw}px`;
      const ch = card.offsetHeight || 200;
      const gap = 16;
      const spaceBelow = vh - (top + height);
      const spaceAbove = top;
      const spaceRight = vw - (left + width);
      const spaceLeft = left;
      let cLeft = 0;
      let cTop = 0;
      const placeVertical = (below) => {
        cLeft = left + width / 2 - cw / 2;
        cTop = below ? top + height + gap : top - ch - gap;
      };
      const placeSide = (right) => {
        cTop = top + height / 2 - ch / 2;
        cLeft = right ? left + width + gap : left - cw - gap;
      };
      const wanted = step.placement || 'bottom';
      if (wanted === 'right' && spaceRight >= cw + gap) placeSide(true);
      else if (wanted === 'left' && spaceLeft >= cw + gap) placeSide(false);
      else if (wanted === 'top' && spaceAbove >= ch + gap) placeVertical(false);
      else if (wanted === 'bottom' && spaceBelow >= ch + gap) placeVertical(true);
      else if (spaceBelow >= ch + gap) placeVertical(true);
      else if (spaceAbove >= ch + gap) placeVertical(false);
      else if (spaceRight >= cw + gap) placeSide(true);
      else if (spaceLeft >= cw + gap) placeSide(false);
      else { cLeft = (vw - cw) / 2; cTop = vh - ch - 16; }
      cLeft = Math.min(Math.max(12, cLeft), vw - cw - 12);
      cTop = Math.min(Math.max(12, cTop), vh - ch - 12);
      card.style.left = `${Math.round(cLeft)}px`;
      card.style.top = `${Math.round(cTop)}px`;
      card.dataset.placement = wanted;
    };

    let raf = 0;
    stateObj.onReposition = () => {
      if (raf) return;
      raf = requestAnimationFrame(() => { raf = 0; position(); });
    };

    const render = () => {
      const st = uiTourState;
      if (!st) return;
      const step = st.steps[st.index];
      const el = document.querySelector(step.target);
      if (!el) { nextStep(1); return; }
      const rect = el.getBoundingClientRect();
      if (rect.top < 12 || rect.bottom > window.innerHeight - 12 || rect.left < 12 || rect.right > window.innerWidth - 12) {
        el.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'auto' });
      }
      const isLast = st.index === st.steps.length - 1;
      card.innerHTML = `
        <div class="tour-card-head">
          <span class="tour-card-icon">${ICON(step.icon || 'i-compass', 'icon')}</span>
          <div class="tour-card-copy">
            <div class="tour-card-kicker">界面导览 · ${st.index + 1} / ${st.steps.length}</div>
            <h3 class="tour-card-title">${escapeHtml(step.title)}</h3>
          </div>
          <button class="tour-close" type="button" data-tour="skip" aria-label="结束导览">${ICON('i-close', 'icon icon-12')}</button>
        </div>
        <p class="tour-card-body">${escapeHtml(step.body)}</p>
        <div class="tour-card-foot">
          <div class="tour-dots" aria-hidden="true">${st.steps.map((_, i) => `<span class="${i === st.index ? 'is-current' : i < st.index ? 'is-done' : ''}"></span>`).join('')}</div>
          <div class="tour-actions">
            ${st.index > 0 ? '<button class="btn btn-ghost btn-sm" type="button" data-tour="prev">上一步</button>' : ''}
            ${!isLast ? '<button class="btn btn-ghost btn-sm" type="button" data-tour="skip">跳过</button>' : ''}
            <button class="btn btn-primary btn-sm" type="button" data-tour="next">${isLast ? '完成导览' : '下一步'}</button>
          </div>
        </div>`;
      card.querySelector('[data-tour="prev"]')?.addEventListener('click', () => { stateObj.index = Math.max(0, stateObj.index - 1); render(); });
      card.querySelectorAll('[data-tour="skip"]').forEach((button) => button.addEventListener('click', () => {
        stopUiTour();
        toast('已退出界面导览，可在「关于」里重新查看', 'info');
      }));
      card.querySelector('[data-tour="next"]')?.addEventListener('click', () => {
        if (isLast) {
          stopUiTour();
          toast('界面导览结束，开始使用吧', 'success');
          return;
        }
        stateObj.index += 1;
        render();
      });
      requestAnimationFrame(position);
    };

    const nextStep = (delta) => {
      const st = uiTourState;
      if (!st) return;
      const next = st.index + delta;
      if (next < 0) return;
      if (next >= st.steps.length) { stopUiTour(); return; }
      st.index = next;
      render();
    };

    stateObj.onKey = (event) => {
      if (event.key === 'Escape') { event.preventDefault(); stopUiTour(); }
      else if (event.key === 'ArrowRight') { event.preventDefault(); nextStep(1); }
      else if (event.key === 'ArrowLeft') { event.preventDefault(); nextStep(-1); }
    };
    document.addEventListener('keydown', stateObj.onKey, true);
    window.addEventListener('resize', stateObj.onReposition);
    window.addEventListener('scroll', stateObj.onReposition, true);
    render();
  }

  window.__dreamavStartTour = () => startUiTour();
  window.__dreamavStopTour = () => stopUiTour();
  window.__dreamavWizardGo = (step) => {
    wizardState.step = Math.max(0, Math.min(wizardState.total - 1, Number(step) || 0));
    wizardState.error = '';
    wizardState.driverMessage = null;
    return renderSetupWizard();
  };
  window.__dreamavUiConfirm = (title, message, confirmText = '确认', danger = true) =>
    uiConfirm(title, message, confirmText, Boolean(danger));
  window.__dreamavToast = (message, tone) => toast(message, tone);

  async function boot() {
    document.documentElement.dataset.ready = 'false';
    initTheme();
    initAccessAndNetwork();
    bindEvents();
    setOptionsOpen(false);
    bindResultTable();

    try {
      const status = await callApi('get_status');
      if (!status || !status.ok) throw new Error((status && status.error) || '本地引擎未就绪');
      applyStatus(status);
    } catch (error) {
      state.connected = false;
      renderEnginePills([], false);
      renderEngineSummary();
      $('#foot-meta').textContent = '';
      $('#engine-detail-btn').disabled = true;
      $('#empty-state h3').textContent = '本地服务未连接';
      $('#empty-state p').textContent = `无法连接 DreamAV 本地服务：${error.message}`;
      toast('无法连接本地服务，请通过 DreamAV 启动界面');
    }

    if (state.connected) {
      const prefs = readPrefs();
      const savedMode = prefs && ['quick', 'full', 'custom'].includes(prefs.mode)
        ? prefs.mode : 'quick';
      await setMode(savedMode);
      if (prefs) applySavedPrefs(prefs);
      state.prefsReady = true;
      await probeRunningScan();
      updateReportCount();
      await refreshOverview();
      await maybeShowSetupWizard();
      setEmptyIdle();
      startGuardAlertMonitor();
      // 后台自动扫描（U 盘插入等）没有经过 startScan，仍要接入界面。
      setInterval(probeRunningScan, 2000);
    } else {
      $('#target-title').textContent = '本地服务未连接';
      $('#target-sub').textContent = '启动 DreamAV 后刷新界面';
      $('#target-chips').innerHTML = '<span class="chips-empty">没有可用目标</span>';
      updateStartButton();
    }
    const windowMode = applyWindowMode();
    if (windowMode) {
      await openPanel(WINDOW_PANEL_MAP[windowMode]);
    }
    document.body.dataset.scanState = state.scanState;
    document.body.dataset.results = String(state.results.length);
    document.documentElement.dataset.ready = 'true';
    // 诊断/截图入口：打开界面时可直接定位次级面板。
    if (location.hash === '#sandbox') openPanel('sandbox');
  }

  document.addEventListener('click', async (event) => {
    const node = event.target.closest('.detail code, .kv code, .rule-pattern');
    if (!node) return;
    const text = (node.textContent || '').trim();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      toast('已复制到剪贴板');
    } catch {
      const area = document.createElement('textarea');
      area.value = text;
      document.body.appendChild(area);
      area.select();
      document.execCommand('copy');
      area.remove();
      toast('已复制到剪贴板');
    }
  });

  document.addEventListener('keydown', (event) => {
    if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== 'f') return;
    const input = $('#result-filter-input');
    const filter = $('#result-filter');
    if (!input || !filter || filter.hidden) return;
    event.preventDefault();
    input.focus();
    input.select();
  });

  // 独立模块（例如 AI 规则治理 UI）复用现有鉴权/访问密码验证与提示。
  window.DreamAV = Object.freeze({ api: callApi, toast, escapeHtml });
  boot();
})();
