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
    'openset', 'modern', 'scripts', 'fpguard', 'receptor', 'cobra', 'vision', 'sandbox',
  ];
  // 2026-12-19 生产默认：树 leakfree_v1_tree + 证据层 + 烛鉴哈希/指纹扫描（hashes）；无 CNN/vision；
  // 第七个模型（cobra）按用户要求暂不默认加入扫描/融合（仍可手动勾选）。
  const CANDIDATE_A_KEYS = ['hashes', 'tree', 'packers', 'enzyme', 'yara', 'knn', 'openset', 'modern', 'scripts', 'receptor', 'fpguard'];
  const DEFAULT_ENGINE_KEYS = CANDIDATE_A_KEYS.filter((key) => ENGINE_KEYS.includes(key));
  const PREFS_KEY = 'dreamav.prefs.v1';
  const RECENT_PATHS_MAX = 8;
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
        showClean: Boolean(state.showClean),
        recentPaths: Array.isArray(state.recentPaths) ? state.recentPaths.slice(0, RECENT_PATHS_MAX) : [],
        profileOverride: state.profileOverride || '',
      }));
    } catch { /* localStorage 不可用时忽略 */ }
  }

  function applySavedPrefs(prefs) {
    if (!prefs) return;
    if (prefs.showClean) state.showClean = true;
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
    state.profileOverride = ['fast', 'deep', 'ultra'].includes(prefs.profileOverride)
      ? prefs.profileOverride : '';
    if (Array.isArray(prefs.recentPaths)) {
      const seen = new Set();
      state.recentPaths = [];
      for (const raw of prefs.recentPaths) {
        const path = normalizeTarget(raw);
        if (!path || seen.has(path)) continue;
        seen.add(path);
        state.recentPaths.push(path);
        if (state.recentPaths.length >= RECENT_PATHS_MAX) break;
      }
    }
    renderRecentPaths();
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
     自定义扫描默认「深度」并按目标规模自动配速（目标很大自动降为快速）；
     快速/全盘默认「快速」，手动选深度/极深会提示很慢。 */
  const INTENSITY = {
    fast: {
      label: '快速',
      engines: ['tree', 'packers', 'enzyme', 'yara', 'knn', 'openset', 'modern', 'scripts', 'receptor', 'fpguard'],
      depth: 0,
      hint: '候选 A 引擎（无 CNN/hashes/vision）、不拆包；适合快速/全盘，可跳过未变化的文件',
    },
    deep: {
      label: '深度',
      engines: ['tree', 'packers', 'enzyme', 'yara', 'knn', 'openset', 'modern', 'scripts', 'receptor', 'fpguard'],
      depth: 2,
      hint: '候选 A 引擎 + 加壳识别/拆包深度 2；覆盖安装器/自解压',
    },
    ultra: {
      label: '极深',
      engines: ['tree', 'packers', 'enzyme', 'yara', 'knn', 'openset', 'modern', 'scripts', 'receptor', 'fpguard'],
      depth: 4,
      hint: '候选 A 引擎 + 拆解深度 4 + 不复用缓存；最慢，但结论最独立',
    },
  };

  function intensityForMode(mode) {
    return mode === 'custom' ? 'deep' : 'fast';
  }

  function applyIntensity(level, { announce = false } = {}) {
    const preset = INTENSITY[level];
    if (!preset) return;
    state.profileOverride = '';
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
    state.profileOverride = '';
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

  function isVirtualScanPath(value) {
    return /^[a-z][a-z0-9+.-]*:\/\//i.test(String(value || ''));
  }

  function virtualPathParts(value) {
    const text = String(value || '');
    const match = text.match(/^([a-z][a-z0-9+.-]*:\/\/)(.*)$/i);
    if (!match) return null;
    const parts = match[2].split(/[\\/]+/).filter(Boolean);
    const name = parts.length ? parts[parts.length - 1] : match[2];
    const dir = match[1] + (parts.length > 1 ? parts.slice(0, -1).join('/') : '');
    return { name: name || text, dir: dir || match[1] };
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
  const ENGINE_LABEL = {
    tree: '树模型', cnn: '字节 CNN', yara: 'YARA 规则', cobra: '烛龙引擎',
    hashes: '烛鉴哈希', intel_fingerprint: '烛鉴哈希',
    macro: '宏检测', formats: '格式检测', script: '脚本检测',
  };
  const ENGINE_STATUS_LABEL = {
    ready: '已加载', partial: '部分可用', unavailable: '未加载', disabled: '已停用', error: '加载失败',
  };

  const FALLBACK_ENGINES = [
    { key: 'hashes', display: '烛鉴', role: '哈希与指纹扫描引擎', status: 'unavailable', loaded: false, note: '未连接本地服务' },
    { key: 'genome', display: 'Genome', role: '静态特征引擎', status: 'unavailable', loaded: false, note: '未连接本地服务' },
    { key: 'neuron', display: 'Neuron', role: '静态机器学习引擎', status: 'unavailable', loaded: false, note: '未连接本地服务' },
    { key: 'motif', display: 'Motif', role: '静态语义启发引擎', status: 'unavailable', loaded: false, note: '未连接本地服务' },
    { key: 'enzyme', display: 'Enzyme', role: '静态仿真拆解引擎', status: 'unavailable', loaded: false, note: '未连接本地服务' },
    { key: 'receptor', display: 'Receptor', role: '动态行为防护引擎', status: 'unavailable', loaded: false, note: '未连接本地服务' },
    { key: 'cobra', display: '烛龙', role: '反病毒综合引擎', status: 'unavailable', loaded: false, note: '未连接本地服务' },
    { key: 'zerosta', display: 'Zerosta', role: '云鉴定引擎', status: 'disabled', loaded: false, note: '未接入云端' },
  ];

  const PANELS = {
    guard: { title: '主动防御', topbar: '主动防御（R3）' },
    toolbox: { title: '工具箱', topbar: '工具箱' },
    suite: { title: '安全体验中心', topbar: '工具箱 / 安全体验中心' },
    fileprotect: { title: '高级文件保护', topbar: '工具箱 / 高级文件保护' },
    network: { title: '网络控制', topbar: '工具箱 / 网络控制' },
    startup: { title: '启动项管理', topbar: '工具箱 / 启动项管理' },
    hardening: { title: '安全加固', topbar: '工具箱 / 安全加固' },
    quarantine: { title: '隔离区', topbar: '工具箱 / 隔离区' },
    trust: { title: '信任区', topbar: '工具箱 / 信任区' },
    urls: { title: '恶意网址库', topbar: '工具箱 / 恶意网址库' },
    fingerprint: { title: '文件指纹校验', topbar: '工具箱 / 文件指纹校验' },
    log: { title: '日志中心', topbar: '日志与报告 / 日志中心' },
    timeline: { title: '安全时间线', topbar: '日志与报告 / 时间线' },
    trace: { title: '威胁溯源', topbar: '工具箱 / 威胁溯源' },
    reports: { title: '报告', topbar: '设置与关于 / 报告' },
    engines: { title: '引擎详情', topbar: '工具箱 / 引擎详情' },
    cobra: { title: '烛龙引擎', topbar: '工具箱 / 烛龙引擎' },
    sandbox: { title: 'SandboxCatch', topbar: '工具箱 / SandboxCatch' },
    settings: { title: '设置与关于', topbar: '设置与关于' },
    'settings-ai': { title: '设置与关于', topbar: '设置与关于' },
    about: { title: '关于', topbar: '设置与关于 / 关于' },
  };

  // 一级工作区只有五个：安全扫描、主动防御、工具箱、日志与报告、设置与关于。
  // 旧的 openPanel('quarantine') 等入口仍保留，统一路由到所属工作区的二级页。
  const WORKSPACE_META = {
    scan: { title: '安全扫描', label: '安全扫描' },
    guard: { title: '主动防御', label: '主动防御' },
    toolbox: { title: '工具箱', label: '工具箱' },
    logs: { title: '日志与报告', label: '日志与报告' },
    settings: { title: '设置与关于', label: '设置与关于' },
  };
  const WORKSPACE_OF_PANEL = {
    guard: 'guard',
    toolbox: 'toolbox', suite: 'toolbox', fileprotect: 'toolbox',
    network: 'toolbox', startup: 'toolbox', hardening: 'toolbox', quarantine: 'toolbox', trust: 'toolbox',
    urls: 'toolbox', trace: 'toolbox', engines: 'toolbox', cobra: 'toolbox', sandbox: 'toolbox',
    fingerprint: 'toolbox',
    log: 'logs', timeline: 'logs',
    reports: 'settings',
    settings: 'settings', 'settings-ai': 'settings', about: 'settings',
  };
  const WORKSPACE_TABS = {
    logs: [
      { id: 'log', label: '日志中心' },
      { id: 'timeline', label: '时间线' },
    ],
    settings: [
      { id: 'settings', label: '常规' },
      { id: 'settings-ai', label: 'AI 配置助手' },
      { id: 'reports', label: '报告' },
      { id: 'about', label: '关于' },
    ],
  };
  const WORKSPACE_TAB_STORAGE = {
    logs: 'dreamav.logsTab.v1',
    settings: 'dreamav.settingsTab.v1',
  };

  const state = {
    mode: 'quick',
    prefsReady: false,
    targets: [],
    customTargets: [],
    recentPaths: [],
    // 扫描方案（0.52）：后端 data/scan_plans.json 的命名扫描配置
    scanPlans: [],
    scanPlansError: '',
    planFormOpen: false,
    categoryCatalog: null,
    // 精确复现历史/方案时的有效执行预设（fast/deep/ultra）；空表示按模式与强度推导
    profileOverride: '',
    // 系统项目（启动项/服务/进程等）：id -> {label, count}；扫描时由后端重新解析
    categories: new Map(),
    cache: { quick: null, full: null },
    status: null,
    engines: [],
    // 是否把判定为安全的文件也列在结果里（由「设置 → 查杀设置 → 显示安全项目」控制）
    showClean: false,
    // 服务器配置的默认引擎集合（设置 → 高级设置 → 引擎设置）；下次首屏用它同步复选框
    configuredEngines: null,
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
    scanBoardSig: '',
    scanPaused: false,
    scanSpeed: 0,
    scanCurrent: '',
    scanCheckpoint: null,
    lastScanLog: '',
    lastScan: null,
    intensity: 'fast',
    startedAt: 0,
    lastReport: null,
    panel: null,
    logTimer: null,
    logLoading: false,
    timelineSeq: 0,
    timelineLimit: 300,
    timelineEvents: [],
    timelineMeta: {},
    timelineDebounce: null,
    timelineLoading: false,
    maxRows: 4000,
    optionsOpen: false,
    resultFilter: '',
    verdictFilter: '',
    lastScanStatusAt: 0,
    dragging: false,
    sandbox: null,
    sandboxAiJob: '',
    sandboxAiTimer: null,
    // 威胁溯源：列表 / 当前案件 / 选中节点 / 时间线筛选 / 攻击链平移
    trace: {
      list: [], stats: {}, loaded: false, loading: false,
      current: null, selectedId: '', filter: 'all',
      pan: { x: 0, y: 0 }, scale: 1, drag: null, layout: null,
      exportOpen: false, exporting: false, suppressClick: false,
      telemetry: null, settings: {}, lastExportDir: '',
      demoRunning: false, demoPoll: null,
      batchMode: false, checked: new Set(), batchBusy: false, reloadQueued: false,
      sort: 'newest', statusKey: 'all',
      play: { playing: false, timer: null },
    },
  };

  /* ---------------------------------------------------------------- 后端传输 */
  const HTTP_MODE = /^https?:$/.test(location.protocol);
  const SESSION_WRITES = new Set(['r0_file_start', 'r0_file_set_gate', 'r0_file_set_protected_root', 'r0_file_stop',
  'r0_protect_self', 'r0_protect_system_processes', 'amsi_start', 'amsi_stop',
    'wfp_block', 'wfp_unblock', 'wfp_clear', 'guard_start', 'guard_stop', 'guard_memory_configure', 'guard_clear_events', 'guard_decide',
    'guard_containment_rollback', 'guard_policy_snapshot_rollback', 'guard_driver_passport_check',
    'guard_decoys_enable', 'guard_decoys_disable', 'guard_decoys_repair', 'guard_rule_add', 'guard_rule_remove',
    'guard_rule_toggle', 'guard_rule_reload', 'guard_protected_add', 'guard_protected_remove', 'backend_set',
    'wesp_start', 'wesp_stop', 'wesp_set_file_events', 'wesp_set_scan_strength',
    'access_configure', 'access_verify_password', 'access_revoke_tokens', 'access_protection_update', 'request_exit',
    'network_control_apply', 'network_control_disable', 'network_control_restore', 'network_control_pick_program',
    'file_protect_enable', 'file_protect_disable', 'file_protect_add', 'file_protect_remove',
    'file_protect_grant', 'file_protect_revoke', 'file_protect_reapply',
    'file_protect_pick_file', 'file_protect_pick_folder', 'file_protect_pick_program',
    'threat_trace_demo_start', 'threat_trace_act', 'threat_trace_ignore', 'threat_trace_prefs',
    'threat_trace_case', 'threat_trace_batch',
    'quarantine_batch', 'quarantine_auto_clean_set', 'quarantine_auto_clean_run',
    'startup_batch', 'trust_cleanup', 'guard_rule_feedback', 'network_quick_block',
    'timeline_mark', 'report_schedule_set', 'report_schedule_run_now',
    'scan_history_remove',
    'config_backup_export', 'config_backup_restore', 'scan_mark_false_positive',
    'incident_playbook_execute',
    'cobra_dna_learn', 'cobra_dna_remove', 'cobra_clean']);
  const r0Session = readR0Session();
  const ACCESS_TOKEN_KEY = 'dreamav.access.token';
  let accessToken = readAccessToken();
  let accessGatePromise = null;
  let accessGateResolve = null;
  let accessGateCleanup = null;

  function webviewBridge() {
    const bridge = window.chrome && window.chrome.webview;
    return bridge && typeof bridge.postMessage === 'function' && typeof bridge.addEventListener === 'function'
      ? bridge : null;
  }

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
    // Only bound idempotent startup reads, never cancel or repeat a policy change.
    const timeout = name === 'get_status' ? 60000 :
      ['quick_targets', 'list_drives', 'scan_plans_list', 'scan_running', 'overview', 'onboarding_status'].includes(name) ? 10000 : 0;
    const controller = timeout && typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller && setTimeout(() => controller.abort(), timeout);
    try {
      return await fetch(`/api/${name}`, {
        method: 'POST', headers, body: JSON.stringify({ args }), signal: controller?.signal,
      });
    } catch (error) {
      if (controller?.signal.aborted) throw new Error('本地服务响应超时，请稍后重试');
      throw error;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  function closeAccessGate(ok) {
    const gate = $('#access-gate');
    if (gate) gate.hidden = true;
    const cleanup = accessGateCleanup;
    accessGateCleanup = null;
    if (typeof cleanup === 'function') { try { cleanup(); } catch { /* ignore */ } }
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
      const bridge = webviewBridge();
      const gate = $('#access-gate');
      const msg = $('#access-gate-message');
      const win = $('#access-gate-windows');
      const pwd = $('#access-gate-password');
      const err = $('#access-gate-error');
      const input = $('#access-gate-input');
      const submit = $('#access-gate-submit');
      const winBtn = $('#access-gate-win');
      const title = $('#access-gate-title');
      if (!gate) { closeAccessGate(false); return; }
      // 安全桌面验证只在 DreamAV 桌面窗口（WebView2 宿主）内可用；纯浏览器打开时退回页面内密码框。
      const useSecureDesktop = method === 'windows_secure' && Boolean(bridge);
      if (title) title.textContent = useSecureDesktop ? '安全桌面验证' : '输入访问密码';
      if (msg) msg.textContent = message || '这一步需要验证。';
      if (err) err.textContent = '';
      if (input) input.value = '';
      win.hidden = !useSecureDesktop;
      pwd.hidden = useSecureDesktop;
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
      let securePending = false;
      let secureListener = null;
      let secureSettle = null;
      const stopSecureListener = () => {
        if (secureListener && bridge) {
          try { bridge.removeEventListener('message', secureListener); } catch { /* ignore */ }
        }
        secureListener = null;
        const settle = secureSettle;
        secureSettle = null;
        if (settle) settle({ ok: false, cancelled: true });
      };
      accessGateCleanup = stopSecureListener;
      const runSecureDesktop = () => new Promise((resolve) => {
        if (!bridge) {
          resolve({ ok: false, error: '当前不在 DreamAV 桌面窗口内，请在页面里输入访问密码。' });
          return;
        }
        const requestId = `access-${Date.now()}-${Math.random().toString(16).slice(2)}`;
        let settled = false;
        const finish = (result) => {
          if (settled) return;
          settled = true;
          secureSettle = null;
          if (secureListener) {
            try { bridge.removeEventListener('message', secureListener); } catch { /* ignore */ }
            secureListener = null;
          }
          resolve(result || { ok: false, error: '安全桌面验证未通过' });
        };
        secureListener = (event) => {
          const data = event && event.data;
          if (!data || data.type !== 'dreamav.access.verify.result' || data.requestId !== requestId) return;
          if (data.ok) finish({ ok: true, token: data.token });
          else if (data.cancelled) finish({ ok: false, cancelled: true });
          else finish({ ok: false, error: data.error || '安全桌面验证未通过' });
        };
        secureSettle = finish;
        bridge.addEventListener('message', secureListener);
        try {
          bridge.postMessage({ type: 'dreamav.access.verify', requestId, reason: message || '' });
        } catch {
          finish({ ok: false, error: '无法打开安全桌面验证窗口' });
        }
      });
      const runWindows = async () => {
        if (securePending) return;
        securePending = true;
        if (winBtn) winBtn.disabled = true;
        fail('正在打开 DreamAV 独立安全桌面，请在那里输入 DreamAV 访问密码（不是 Windows 账户密码）…');
        try {
          const result = await runSecureDesktop();
          if (result && result.ok) { finishOk(result); return; }
          if (result && result.cancelled) { fail('已取消安全桌面验证'); return; }
          fail((result && result.error) || '安全桌面验证未通过');
        } catch (error) {
          fail(error.message || '安全桌面验证失败');
        } finally {
          securePending = false;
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
      if (useSecureDesktop) setTimeout(() => runWindows(), 40);
      else if (input) setTimeout(() => input.focus(), 40);
    })();
    return accessGatePromise;
  }

  const HOST_PICKER_CALLS = {
    pick_folders: { kind: 'folders', multiple: true, title: '选择文件夹', shape: 'list' },
    pick_files: { kind: 'files', multiple: true, title: '选择文件', shape: 'list' },
    network_control_pick_program: {
      kind: 'files', multiple: true, title: '选择要加入网络控制的程序', shape: 'object',
      filter: '程序 (*.exe;*.com;*.scr)|*.exe;*.com;*.scr|所有文件 (*.*)|*.*',
    },
    file_protect_pick_file: { kind: 'files', multiple: true, title: '选择要保护的文件', shape: 'object' },
    file_protect_pick_folder: { kind: 'folders', multiple: true, title: '选择要保护的文件夹', shape: 'object' },
    file_protect_pick_program: {
      kind: 'files', multiple: false, title: '选择要授权的程序', shape: 'object',
      filter: '程序 (*.exe;*.com;*.scr)|*.exe;*.com;*.scr',
    },
  };

  function hostPickerFromWebHost(spec) {
    const bridge = window.chrome && window.chrome.webview;
    if (!bridge || typeof bridge.postMessage !== 'function' || typeof bridge.addEventListener !== 'function') {
      return Promise.resolve({
        ok: false, cancelled: false, paths: [],
        error: '当前不在 DreamAV 桌面窗口内，无法打开系统选择框；请手动输入完整路径',
      });
    }
    const requestId = `pick-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    return new Promise((resolve) => {
      let settled = false;
      const finish = (result) => {
        if (settled) return;
        settled = true;
        try { bridge.removeEventListener('message', listener); } catch { /* ignore */ }
        resolve(result || { ok: false, cancelled: true, paths: [], error: '' });
      };
      const listener = (event) => {
        const data = event && event.data;
        if (!data || data.type !== 'dreamav.pick.result' || data.requestId !== requestId) return;
        finish({
          ok: Boolean(data.ok), cancelled: Boolean(data.cancelled),
          paths: Array.isArray(data.paths) ? data.paths : [], error: data.error || '',
        });
      };
      bridge.addEventListener('message', listener);
      try {
        bridge.postMessage({
          type: 'dreamav.pick', requestId, kind: spec.kind || 'files',
          multiple: Boolean(spec.multiple), title: spec.title || '',
          filter: spec.filter || '',
        });
      } catch {
        finish({ ok: false, cancelled: false, paths: [], error: '无法打开系统选择框' });
      }
    });
  }

  const requestActivity = { pending: 0, timer: 0 };
  let connectionFailStreak = 0;

  function emitConnection(online) {
    if (online) connectionFailStreak = 0;
    else connectionFailStreak += 1;
    try {
      window.dispatchEvent(new CustomEvent('dreamav:connection', {
        detail: { online: Boolean(online), failStreak: connectionFailStreak },
      }));
    } catch { /* 自定义事件不可用时忽略 */ }
  }

  function emitBusy(active) {
    try {
      window.dispatchEvent(new CustomEvent('dreamav:busy', {
        detail: { pending: requestActivity.pending, active: Boolean(active) },
      }));
    } catch { /* 忽略 */ }
  }

  function noteRequestStart() {
    requestActivity.pending += 1;
    if (requestActivity.pending === 1 && !requestActivity.timer) {
      requestActivity.timer = setTimeout(() => {
        requestActivity.timer = 0;
        if (requestActivity.pending > 0) emitBusy(true);
      }, 280);
    }
  }

  function noteRequestEnd() {
    requestActivity.pending = Math.max(0, requestActivity.pending - 1);
    if (requestActivity.pending === 0) {
      if (requestActivity.timer) {
        clearTimeout(requestActivity.timer);
        requestActivity.timer = 0;
      }
      emitBusy(false);
    }
  }

  function isNetworkFailure(error) {
    return Boolean(error) && (error.name === 'TypeError'
      || /Failed to fetch|NetworkError|Load failed|fetch failed|network/i.test(String(error.message || error)));
  }

  async function callApi(name, ...args) {
    const writesPolicy = SESSION_WRITES.has(name);
    if (!writesPolicy && window.pywebview && window.pywebview.api && typeof window.pywebview.api[name] === 'function') {
      return window.pywebview.api[name](...args);
    }
    if (!HTTP_MODE) throw new Error('请通过 DreamAV 本地服务打开界面');
    const pickerSpec = HOST_PICKER_CALLS[name];
    if (pickerSpec) {
      // 选择框由降权后的 WebView2 宿主进程显示，核心 Python 进程不再创建任何窗口。
      const picked = await hostPickerFromWebHost(pickerSpec);
      if (!picked.ok) {
        if (pickerSpec.shape === 'list') {
          if (picked.error && typeof toast === 'function') toast(picked.error, 'warn');
          return [];
        }
        return { ok: false, paths: [], cancelled: picked.cancelled, error: picked.error || '' };
      }
      if (pickerSpec.shape === 'list') return picked.paths;
      return { ok: true, paths: picked.paths, error: '' };
    }
    if (name === 'r0_file_set_protected_root' && args[0] && Boolean(window.chrome && window.chrome.webview)) {
      const picked = await hostPickerFromWebHost({
        kind: 'folders', multiple: false, title: '选择要保护的目录',
      });
      if (!picked.ok || !picked.paths.length) {
        return { ok: false, cancelled: true, error: picked.error || '已取消选择目录' };
      }
      args = [picked.paths[0]];
    }
    if (name === 'trust_add_file' && Boolean(window.chrome && window.chrome.webview)
        && !String(args[0] || '').trim()) {
      const picked = await hostPickerFromWebHost({
        kind: 'files', multiple: false, title: '选择要加入信任的文件',
      });
      if (!picked.ok || !picked.paths.length) {
        return { ok: false, cancelled: true, error: picked.error || '未选择文件' };
      }
      args = [picked.paths[0], ...args.slice(1)];
    }
    const fetchOnce = async () => {
      noteRequestStart();
      try {
        let response;
        try {
          response = await fetchApi(name, args);
        } catch (error) {
          if (isNetworkFailure(error)) {
            emitConnection(false);
            const wrapped = new Error('本地服务连接中断，请确认 DreamAV 仍在运行');
            wrapped.isNetworkError = true;
            throw wrapped;
          }
          throw error;
        }
        const data = await response.json().catch(() => null);
        emitConnection(true);
        return { response, data };
      } finally {
        noteRequestEnd();
      }
    };
    let result = await fetchOnce();
    if (result.response.status === 403 && result.data && result.data.needs_auth) {
      saveAccessToken('');
      const verified = await ensureAccessToken(result.data.error || '这一步需要验证访问密码。');
      if (!verified) throw new Error('已取消验证');
      result = await fetchOnce();
    }
    if (!result.response.ok) {
      throw new Error((result.data && result.data.error) || `${name} 返回 HTTP ${result.response.status}`);
    }
    return result.data;
  }

  /* ---------------------------------------------------------------- 提示 */
  const TOAST_ICONS = {
    success: 'i-check-circle',
    error: 'i-alert',
    warn: 'i-alert',
    info: 'i-info',
  };
  const TOAST_LIFE = { success: 3200, info: 3400, warn: 4600, error: 6200 };
  const TOAST_MAX = 4;

  function inferToastTone(message) {
    const text = String(message || '');
    if (/失败|出错|错误|无法|异常|拒绝|未通过|不存在/.test(text)) return 'error';
    if (/已(完成|启动|停止|保存|启用|禁用|删除|清空|隔离|导出|复制|添加|恢复|应用|生成|打开|提交|更新|修复|拒绝)|完成|成功/.test(text)) return 'success';
    if (/请先|不能|注意|警告|跳过|未选择|没有可|还没有|尚未|未就绪|不可用/.test(text)) return 'warn';
    return 'info';
  }

  function scheduleToastTimer(item) {
    clearTimeout(item._timer);
    item._started = Date.now();
    item._timer = setTimeout(() => removeToastItem(item), Math.max(400, item._remaining));
  }

  function pauseToastTimer(item) {
    if (!item._timer) return;
    clearTimeout(item._timer);
    item._timer = null;
    item._remaining = Math.max(400, item._remaining - (Date.now() - item._started));
    item.classList.add('is-paused');
  }

  function resumeToastTimer(item) {
    if (item._timer || item.classList.contains('is-leaving')) return;
    item.classList.remove('is-paused');
    scheduleToastTimer(item);
  }

  function removeToastItem(item, instant = false) {
    if (!item || item.classList.contains('is-leaving')) return;
    item.classList.add('is-leaving');
    item.classList.remove('is-visible');
    clearTimeout(item._timer);
    item._timer = null;
    const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (instant || reduce) item.remove();
    else setTimeout(() => item.remove(), 220);
  }

  function toast(message, tone) {
    const stack = $('#toast-stack');
    if (!stack) return;
    const text = String(message ?? '').trim();
    if (!text) return;
    const kind = TOAST_ICONS[tone] ? tone : inferToastTone(text);
    const life = TOAST_LIFE[kind] || TOAST_LIFE.info;
    const existing = [...stack.querySelectorAll('.toast-item:not(.is-leaving)')]
      .find((item) => item.dataset.tone === kind && item.dataset.message === text);
    if (existing) {
      existing._life = life;
      existing._remaining = life;
      clearTimeout(existing._timer);
      existing._timer = null;
      existing.classList.remove('is-paused');
      const bar = existing.querySelector('.toast-progress');
      if (bar) { bar.style.animation = 'none'; void bar.offsetWidth; bar.style.animation = ''; }
      existing.classList.remove('is-bump');
      void existing.offsetWidth;
      existing.classList.add('is-bump');
      scheduleToastTimer(existing);
      return;
    }
    const items = [...stack.querySelectorAll('.toast-item:not(.is-leaving)')];
    if (items.length >= TOAST_MAX) removeToastItem(items[0], true);

    const item = document.createElement('div');
    item.className = 'toast-item';
    item.dataset.tone = kind;
    item.dataset.message = text;
    item.style.setProperty('--toast-life', `${life}ms`);
    item._life = life;
    item._remaining = life;
    item._timer = null;
    item.innerHTML = `<span class="toast-icon" aria-hidden="true">${ICON(TOAST_ICONS[kind] || 'i-info', 'icon icon-12')}</span>
      <span class="toast-text"></span>
      <button class="toast-close" type="button" aria-label="关闭提示" title="关闭提示">×</button>
      <span class="toast-progress" aria-hidden="true"></span>`;
    item.querySelector('.toast-text').textContent = text;
    item.querySelector('.toast-close').addEventListener('click', () => removeToastItem(item));
    item.addEventListener('mouseenter', () => pauseToastTimer(item));
    item.addEventListener('mouseleave', () => resumeToastTimer(item));
    item.addEventListener('focusin', () => pauseToastTimer(item));
    item.addEventListener('focusout', (event) => { if (!item.contains(event.relatedTarget)) resumeToastTimer(item); });
    stack.appendChild(item);
    requestAnimationFrame(() => item.classList.add('is-visible'));
    scheduleToastTimer(item);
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
    if (status.user_desktop) {
      for (const id of ['#onboarding-install', '#onboarding-decline', '#settings-open-driver']) {
        const button = $(id);
        if (button) { button.hidden = true; button.disabled = true; }
      }
      const hint = $('#settings-links-card .enh-card-sub');
      if (hint) hint.textContent = '普通用户模式可直接扫描文件，无需安装驱动或开启测试模式。';
    }
    $('#engine-detail-btn').disabled = false;
    $('#about-version').textContent = status.version ? `v${status.version}` : '—';
    $('#foot-meta').textContent = status.version ? `v${status.version}` : '';
    if (status.thresholds) {
      $('#threshold-malicious').textContent = `≥ ${Number(status.thresholds.malicious ?? 0).toFixed(2)}`;
      $('#threshold-suspicious').textContent = `≥ ${Number(status.thresholds.suspicious ?? 0).toFixed(2)}`;
    }
    if (status.models) {
      const parts = [];
      if (status.models.tree) parts.push(status.models.tree_loaded ? '树模型已加载' : '树模型文件就绪');
      if (status.models.cnn) parts.push(status.models.cnn_loaded ? 'CNN 已加载' : 'CNN 文件就绪');
      $('#model-state').textContent = parts.join(' · ') || '未找到模型';
    }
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

  function rememberRecentPaths(paths) {
    const list = Array.isArray(paths) ? paths : [paths];
    let changed = false;
    for (const raw of list) {
      const path = normalizeTarget(raw);
      if (!path) continue;
      const index = state.recentPaths.indexOf(path);
      if (index !== -1) state.recentPaths.splice(index, 1);
      state.recentPaths.unshift(path);
      changed = true;
    }
    if (state.recentPaths.length > RECENT_PATHS_MAX) state.recentPaths.length = RECENT_PATHS_MAX;
    if (changed) savePrefs();
  }

  function renderRecentPaths() {
    const box = $('#recent-paths');
    if (!box) return;
    const selected = new Set(state.customTargets);
    const items = Array.isArray(state.recentPaths)
      ? state.recentPaths.filter((path) => !selected.has(path))
      : [];
    const show = state.mode === 'custom' && !state.scanning && items.length > 0;
    box.hidden = !show;
    if (!show) { box.innerHTML = ''; return; }
    const buttons = items.map((path) => {
      const name = basename(path) || path;
      const dir = dirname(path) || '';
      return `<button class="ux-recent-path" type="button" data-recent-path="${escapeHtml(path)}" title="添加到扫描目标：${escapeHtml(path)}">`
        + `${ICON('i-history')}<span class="ux-recent-copy"><span class="ux-recent-name">${escapeHtml(name)}</span>`
        + `${dir ? `<span class="ux-recent-dir">${escapeHtml(dir)}</span>` : ''}</span></button>`;
    }).join('');
    box.innerHTML = `<span class="ux-recent-label">${ICON('i-clock')}最近路径</span>${buttons}`
      + `<button class="ux-recent-clear" type="button" data-recent-clear="1" title="清除最近路径记录">清除记录</button>`;
    $$('[data-recent-path]', box).forEach((button) => {
      button.addEventListener('click', () => {
        if (state.scanning) { toast('扫描进行中，无法修改扫描目标'); return; }
        const added = addCustomTargets([button.dataset.recentPath]);
        const input = $('#path-input');
        if (input) input.focus();
        if (added) toast('已把最近路径加入扫描目标');
      });
    });
    const clear = $('[data-recent-clear]', box);
    if (clear) {
      clear.addEventListener('click', () => {
        state.recentPaths = [];
        savePrefs();
        renderTargets();
        const input = $('#path-input');
        if (input) input.focus();
        toast('已清除最近路径记录');
      });
    }
  }

  /* ---------------------------------------------------------------- 扫描方案（0.52） */
  const PLAN_MODES = { quick: '快速', full: '全盘', custom: '自定义' };
  const PLAN_INTENSITIES = { fast: '快速', deep: '深度', ultra: '极深', custom: '自定义引擎' };

  function clampDepth(value, fallback = 0) {
    const number = Number(value);
    if (!Number.isFinite(number)) return fallback;
    return Math.max(0, Math.min(4, Math.round(number)));
  }

  function setDepthControl(value) {
    const depth = clampDepth(value, 0);
    const slider = $('#opt-depth');
    if (slider) slider.value = String(depth);
    const label = $('#depth-value');
    if (label) label.textContent = String(depth);
    return depth;
  }

  function currentShowAll() {
    return Boolean(
      state.showClean
      || ($('#opt-show-all') && $('#opt-show-all').checked)
    );
  }

  /* 安全文件显示开关（扫描页复选框已移除，统一由设置页「显示安全项目」控制）：
     同步设置页复选框、本地偏好、结果过滤，并把开关同步给本次会话的扫描状态。 */
  function syncShowCleanUI() {
    const settingsBox = $('#settings-show-clean');
    if (settingsBox) settingsBox.checked = Boolean(state.showClean);
    savePrefs();
    try { if (typeof applyResultFilter === 'function') applyResultFilter(); } catch { /* 过滤刷新失败不影响开关 */ }
  }

  async function setShowClean(enabled, { notifyServer = true } = {}) {
    state.showClean = Boolean(enabled);
    syncShowCleanUI();
    if (!notifyServer) return;
    try {
      const data = await callApi('scan_set_show_clean', state.showClean);
      if (data && data.ok && Array.isArray(data.results)) {
        for (const row of data.results) queueResult(row, false);
      }
      try { if (typeof applyResultFilter === 'function') applyResultFilter(); } catch { /* ignore */ }
    } catch (error) {
      toast(`安全文件显示切换失败：${error.message}`);
    }
  }

  function buildCurrentScanSpec() {
    const mode = ['quick', 'full', 'custom'].includes(state.mode) ? state.mode : 'quick';
    const intensity = state.intensity && INTENSITY[state.intensity] ? state.intensity : 'custom';
    return {
      mode,
      targets: mode === 'custom' ? [...state.customTargets] : [],
      categories: mode === 'custom' ? Array.from(state.categories.keys()) : [],
      engines: selectedEngines(),
      depth: clampDepth($('#opt-depth') ? $('#opt-depth').value : 0, 0),
      intensity,
      profile: ['fast', 'deep', 'ultra'].includes(state.profileOverride)
        ? state.profileOverride
        : (intensity !== 'custom' ? intensity : intensityForMode(mode)),
      show_all: currentShowAll(),
    };
  }

  function canSaveCurrentPlan() {
    if (state.mode === 'custom') {
      return state.customTargets.length > 0 || state.categories.size > 0;
    }
    return true;
  }

  function planSummary(plan) {
    const bits = [PLAN_MODES[plan.mode] || plan.mode || '快速'];
    if (plan.mode === 'custom') {
      const targetCount = Array.isArray(plan.targets) ? plan.targets.length : 0;
      const categoryCount = Array.isArray(plan.categories) ? plan.categories.length : 0;
      if (targetCount) bits.push(`${targetCount} 个路径`);
      if (categoryCount) bits.push(`${categoryCount} 个系统项目`);
    }
    bits.push(PLAN_INTENSITIES[plan.intensity] || plan.intensity || '快速');
    bits.push(`深度 ${clampDepth(plan.depth, 0)}`);
    return bits.join(' · ');
  }

  function planTooltip(plan) {
    const lines = [
      `套用扫描方案「${plan.name || ''}」`,
      `模式：${PLAN_MODES[plan.mode] || plan.mode || '快速'}`,
      `强度：${PLAN_INTENSITIES[plan.intensity] || plan.intensity || '快速'} · 拆解深度 ${clampDepth(plan.depth, 0)}`,
      `引擎：${(Array.isArray(plan.engines) ? plan.engines.length : 0)} 个${plan.show_all ? ' · 显示全部文件' : ''}`,
    ];
    if (plan.mode === 'custom') {
      const targets = Array.isArray(plan.targets) ? plan.targets : [];
      if (targets.length) {
        lines.push(`路径：${targets.slice(0, 4).join('；')}${targets.length > 4 ? ` 等 ${targets.length} 个` : ''}`);
      }
      const categories = Array.isArray(plan.categories) ? plan.categories : [];
      if (categories.length) lines.push(`系统项目：${categories.join('、')}`);
    }
    return lines.join('\n');
  }

  function renderScanPlans() {
    const chips = $('#scan-plan-chips');
    if (!chips) return;
    const saveButton = $('#scan-plan-save');
    if (saveButton) {
      saveButton.disabled = state.scanning;
      saveButton.textContent = state.planFormOpen ? '收起' : '＋ 保存当前';
      saveButton.setAttribute('aria-expanded', String(Boolean(state.planFormOpen)));
    }
    const form = $('#scan-plan-form');
    if (form && !state.planFormOpen) form.hidden = true;
    if (state.scanPlansError) {
      chips.hidden = false;
      chips.innerHTML = `<span class="ux-plan-empty">读取扫描方案失败：${escapeHtml(state.scanPlansError)}</span>`
        + '<button class="ux-recent-clear" type="button" data-plan-retry="1">重试</button>';
      return;
    }
    const plans = Array.isArray(state.scanPlans) ? state.scanPlans : [];
    if (!plans.length) {
      // 还没有方案时隐藏 chips 区，方案栏只保留「＋ 保存当前」入口
      chips.hidden = true;
      chips.innerHTML = '';
      return;
    }
    chips.hidden = false;
    const disabled = state.scanning ? ' disabled' : '';
    chips.innerHTML = plans.map((plan) => {
      const id = escapeHtml(plan.id);
      const name = escapeHtml(plan.name || '未命名方案');
      return `<span class="ux-plan-item">`
        + `<button class="ux-plan-chip" type="button" data-plan-apply="${id}" aria-label="套用扫描方案 ${name}" title="${escapeHtml(planTooltip(plan))}"${disabled}>`
        + `<span class="ux-plan-name">${name}</span>`
        + `<span class="ux-plan-meta">${escapeHtml(planSummary(plan))}</span>`
        + '</button>'
        + `<button class="ux-plan-del" type="button" data-plan-del="${id}" aria-label="删除扫描方案 ${name}" title="删除方案「${name}」"${disabled}>×</button>`
        + '</span>';
    }).join('');
  }

  async function loadScanPlans({ quiet = true } = {}) {
    try {
      const data = await callApi('scan_plans_list');
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取扫描方案失败');
      state.scanPlans = Array.isArray(data.items) ? data.items : [];
      state.scanPlansError = '';
    } catch (error) {
      state.scanPlansError = error.message || '读取失败';
      if (!quiet) toast(`读取扫描方案失败：${state.scanPlansError}`);
    }
    renderScanPlans();
    return state.scanPlans;
  }

  function openPlanForm({ prefill = '' } = {}) {
    if (state.scanning) { toast('扫描进行中，无法保存扫描方案'); return false; }
    if (!canSaveCurrentPlan()) { toast('当前没有可保存的扫描位置'); return false; }
    const form = $('#scan-plan-form');
    const input = $('#scan-plan-name');
    if (!form || !input) return false;
    state.planFormOpen = true;
    input.value = prefill || '';
    renderScanPlans();
    form.hidden = false;
    setTimeout(() => {
      input.focus();
      input.select();
    }, 20);
    return true;
  }

  function closePlanForm({ clear = true } = {}) {
    state.planFormOpen = false;
    const form = $('#scan-plan-form');
    const input = $('#scan-plan-name');
    if (form) form.hidden = true;
    if (clear && input) input.value = '';
    renderScanPlans();
  }

  async function saveCurrentScanPlan({ name, id } = {}) {
    const input = $('#scan-plan-name');
    const rawName = name !== undefined ? name : (input ? input.value : '');
    const finalName = String(rawName || '').trim().replace(/\s+/g, ' ').slice(0, 40);
    if (!finalName) {
      toast('请先填写方案名称');
      if (input) input.focus();
      return null;
    }
    if (state.scanning) { toast('扫描进行中，无法保存扫描方案'); return null; }
    if (!canSaveCurrentPlan()) { toast('当前没有可保存的扫描位置'); return null; }
    const payload = { ...buildCurrentScanSpec(), name: finalName };
    if (id) payload.id = id;
    const response = await callApi('scan_plans_save', payload);
    if (!response || response.ok === false) {
      throw new Error((response && response.error) || '保存方案失败');
    }
    closePlanForm();
    await loadScanPlans();
    toast(`已保存扫描方案「${finalName}」，下次可在扫描页一键套用`);
    return response.item || null;
  }

  async function applyPlanById(planId) {
    const id = String(planId || '');
    const plan = state.scanPlans.find((row) => String(row.id) === id);
    if (!plan) {
      toast('扫描方案不存在（可能已被删除）');
      await loadScanPlans();
      return false;
    }
    const applied = await applyScanSpec(plan, { quiet: true });
    if (applied) toast(`已套用「${plan.name}」：${planSummary(plan)}`);
    return applied;
  }

  async function deleteScanPlan(planId) {
    if (state.scanning) { toast('扫描进行中，无法删除扫描方案'); return false; }
    const id = String(planId || '');
    const plan = state.scanPlans.find((row) => String(row.id) === id);
    try {
      const response = await callApi('scan_plans_delete', id);
      if (!response || response.ok === false) {
        throw new Error((response && response.error) || '删除方案失败');
      }
      state.scanPlans = state.scanPlans.filter((row) => String(row.id) !== id);
      renderScanPlans();
      toast(`已删除扫描方案「${plan ? plan.name : id}」`);
      return true;
    } catch (error) {
      toast(`删除扫描方案失败：${error.message}`);
      await loadScanPlans();
      return false;
    }
  }

  async function applyScanSpec(spec, { quiet = false } = {}) {
    if (state.scanning) { toast('扫描进行中，无法切换扫描配置'); return false; }
    if (!spec || typeof spec !== 'object') { toast('扫描配置不可用'); return false; }
    const mode = ['quick', 'full', 'custom'].includes(spec.mode) ? spec.mode : 'quick';
    if (mode === 'custom') {
      const nextTargets = [];
      for (const raw of (Array.isArray(spec.targets) ? spec.targets : [])) {
        const path = normalizeTarget(raw);
        if (path && !nextTargets.includes(path)) nextTargets.push(path);
      }
      const ids = [];
      for (const item of (Array.isArray(spec.categories) ? spec.categories : [])) {
        const id = String(item && typeof item === 'object' ? item.id : item || '').trim();
        if (id && !ids.includes(id)) ids.push(id);
      }
      const nextCategories = new Map();
      if (ids.length) {
        try {
          if (!Array.isArray(state.categoryCatalog) || !state.categoryCatalog.length) {
            const meta = await callApi('scan_categories');
            if (Array.isArray(meta)) state.categoryCatalog = meta;
          }
        } catch { /* 标签读取失败时用项目 id 兜底，仍然可以按 id 扫描 */ }
        const lookup = new Map((state.categoryCatalog || []).map((item) => [String(item.id), item]));
        for (const id of ids) {
          const info = lookup.get(id);
          if (info && info.available === false) continue;
          nextCategories.set(id, { label: (info && info.label) || id, count: Number(info && info.count) || 0 });
        }
      }
      state.customTargets = nextTargets;
      state.categories = nextCategories;
      if (!state.customTargets.length && !state.categories.size) {
        toast('该扫描配置没有当前可用的扫描位置');
        return false;
      }
    } else {
      state.categories = new Map();
    }
    await setMode(mode, { focusInput: false });

    const explicitProfile = ['fast', 'deep', 'ultra'].includes(spec.profile) ? spec.profile : '';
    const historyProfile = explicitProfile || '';
    let level = ['fast', 'deep', 'ultra', 'custom'].includes(spec.intensity) ? spec.intensity : '';
    if (!level) {
      const fallback = historyProfile || intensityForMode(mode);
      const preset = INTENSITY[fallback] || INTENSITY[intensityForMode(mode)];
      const wanted = Array.isArray(spec.engines)
        ? spec.engines.filter((key) => ENGINE_KEYS.includes(key)) : [];
      const sameEngines = wanted.length > 0 && wanted.length === preset.engines.length
        && wanted.every((key) => preset.engines.includes(key));
      const rawDepth = Number(spec.depth);
      const sameDepth = Number.isFinite(rawDepth) && clampDepth(rawDepth, 0) === preset.depth;
      level = (sameEngines && sameDepth) ? fallback : 'custom';
    }
    const baseLevel = level === 'custom' ? intensityForMode(mode) : level;
    applyIntensity(baseLevel);
    const wantedEngines = Array.isArray(spec.engines)
      ? spec.engines.filter((key) => ENGINE_KEYS.includes(key)) : [];
    if (wantedEngines.length) setEngineSelection(wantedEngines);
    const appliedDepth = setDepthControl(spec.depth);
    if (level === 'custom') markCustomEngines();
    // 历史记录显式保存了当时实际使用的执行预设（缓存/索引策略）；自定义引擎组合下
    // 仅靠 intensity 无法还原它，因此在与推导值不同时保留覆盖值，保证再次扫描完全一致。
    const derivedProfile = level !== 'custom' ? level : intensityForMode(mode);
    state.profileOverride = explicitProfile && explicitProfile !== derivedProfile ? explicitProfile : '';
    if ($('#opt-show-all')) $('#opt-show-all').checked = Boolean(spec.show_all);
    if (!spec.show_all) {
      state.showClean = false;
      const settingsBox = $('#settings-show-clean');
      if (settingsBox) settingsBox.checked = false;
    }
    renderTargets();
    savePrefs();
    try { if (typeof applyResultFilter === 'function') applyResultFilter(); } catch { /* 过滤刷新失败不影响配置套用 */ }
    if (!quiet) {
      const label = level === 'custom' ? '自定义引擎' : (PLAN_INTENSITIES[level] || level);
      toast(`已套用扫描配置：${PLAN_MODES[mode] || mode} · ${label} · 深度 ${appliedDepth}`);
    }
    return true;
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
    renderRecentPaths();
    updateStartButton();
  }

  function updateStartButton() {
    const start = $('#start-scan');
    const hasTargets = state.targets.length > 0
      || (state.mode === 'custom' && state.categories.size > 0);
    start.disabled = state.scanning || !hasTargets;
    start.hidden = state.scanning;
    $('#stop-scan').hidden = !state.scanning;
    const pause = $('#pause-scan');
    if (pause) {
      pause.hidden = !state.scanning;
      pause.textContent = state.scanPaused ? '继续' : '暂停';
      pause.title = state.scanPaused
        ? '继续扫描（从暂停的位置接着扫）'
        : '暂停后当前文件处理完即停，点「继续」恢复';
    }
  }

  async function setMode(mode, { focusInput = true } = {}) {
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
        if (input && focusInput) setTimeout(() => input.focus(), 30);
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
      .map((line) => {
        const normalized = normalizeTarget(line);
        if (normalized) return normalized;
        // 含环境变量 / ~ 的写法（%TEMP%、~/Downloads）先放行，交给后端展开
        const trimmed = String(line || '').trim().replace(/^["']|["']$/g, '');
        return /[%~]/.test(trimmed) ? trimmed : '';
      })
      .filter(Boolean);
  }

  function addCustomTargets(paths) {
    let added = 0;
    const remembered = [];
    for (const item of paths) {
      const path = normalizeTarget(item);
      if (!path) continue;
      remembered.push(path);
      if (!state.customTargets.includes(path)) {
        state.customTargets.push(path);
        added += 1;
      }
    }
    if (state.mode !== 'custom' && added) {
      state.mode = 'custom';
      applyModeUI();
    }
    if (remembered.length) rememberRecentPaths(remembered);
    state.targets = [...state.customTargets];
    renderTargets();
    return added;
  }

  /* 展开 %VAR% / ~ 等写法；全是绝对路径时直接返回，不请求后端 */
  async function resolvePaths(paths) {
    const list = Array.isArray(paths) ? paths : [paths];
    if (!list.some((item) => /[%~]/.test(item))) return list;
    try {
      const data = await callApi('expand_paths', list);
      if (data && data.ok !== false && Array.isArray(data.paths)) {
        const out = [];
        let missing = 0;
        for (const item of data.paths) {
          if (item && item.exists) out.push(item.expanded);
          else missing += 1;
        }
        if (missing) toast(`${missing} 个路径不存在（环境变量未定义或路径无效），已跳过`);
        return out;
      }
    } catch { /* 展开失败退回原样，由后端扫描时报错 */ }
    return list;
  }

  async function commitPathInput() {
    if (state.scanning) { toast('扫描进行中，无法修改扫描目标'); return; }
    const input = $('#path-input');
    const raw = input.value.trim();
    if (!raw) return;
    const paths = splitPaths(raw);
    if (!paths.length) {
      toast('请输入绝对路径，例如 C:\\Windows\\System32\\notepad.exe（也支持 %TEMP% 这类环境变量）');
      input.focus();
      return;
    }
    const resolved = await resolvePaths(paths);
    if (!resolved.length) { input.focus(); return; }
    const added = addCustomTargets(resolved);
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
    state.lastScan = null;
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
    const emptySummaryBtn = $('#enh-result-summary-empty-btn');
    if (emptySummaryBtn) emptySummaryBtn.hidden = true;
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
    const board = $('#scan-board');
    if (board) board.hidden = !scanning;
    if (scanning) {
      state.planFormOpen = false;
      const form = $('#scan-plan-form');
      if (form) form.hidden = true;
    }
    document.body.dataset.scanState = scanning ? 'scanning' : state.scanState;
    updateStartButton();
    renderRecentPaths();
    renderScanPlans();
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
    resetScanBoard();
  }

  const SCAN_BOARD_ICONS = {
    startup: 'i-play',
    tasks: 'i-clock',
    drivers: 'i-sliders',
    win_temp: 'i-zap',
    user_temp: 'i-folder',
    downloads_desktop: 'i-download',
    boot: 'i-shield',
    processes: 'i-scan',
    autostart: 'i-play',
    services: 'i-sliders',
    components: 'i-engines',
    critical: 'i-lock',
  };
  const SCAN_BOARD_TITLES = {
    quick: '正在进行快速扫描…',
    full: '正在进行全盘扫描…',
    custom: '正在进行自定义扫描…',
  };
  const SCAN_BOARD_STATUS = {
    pending: '等待扫描',
    scanning: '正在扫描…',
    safe: '安全',
    empty: '未发现文件',
    skipped: '已跳过',
    stopped: '已停止',
    error: '读取失败',
  };

  function scanBoardIcon(item) {
    const id = String((item && item.id) || '');
    if (SCAN_BOARD_ICONS[id]) return SCAN_BOARD_ICONS[id];
    const kind = String((item && item.kind) || '');
    if (kind === 'drive') return 'i-drive';
    if (kind === 'category') return 'i-shield';
    return 'i-folder';
  }

  function scanBoardStatusText(item) {
    const status = String((item && item.status) || 'pending');
    if (status === 'threat') {
      const threats = Math.max(1, Number(item && item.threats) || 0);
      return `发现 ${threats} 项风险`;
    }
    return SCAN_BOARD_STATUS[status] || '等待扫描';
  }

  function formatBoardClock(seconds) {
    const total = Math.max(0, Math.floor(Number(seconds) || 0));
    const h = String(Math.floor(total / 3600)).padStart(2, '0');
    const m = String(Math.floor((total % 3600) / 60)).padStart(2, '0');
    const s = String(total % 60).padStart(2, '0');
    return `${h}:${m}:${s}`;
  }

  function shortenScanPath(value) {
    const text = String(value || '');
    const limit = (typeof window !== 'undefined' && window.innerWidth <= 640) ? 46 : 96;
    if (text.length <= limit) return text;
    const parts = text.split(/[\\/]+/).filter(Boolean);
    if (parts.length <= 1) return `…${text.slice(-(limit - 1))}`;
    let tail = parts[parts.length - 1];
    for (let i = parts.length - 2; i >= 0; i -= 1) {
      const next = `${parts[i]}\\${tail}`;
      if (next.length + 1 > limit) break;
      tail = next;
    }
    if (tail.length + 1 > limit) tail = tail.slice(-(limit - 1));
    return `…${tail}`;
  }

  function resetScanBoard() {
    const board = $('#scan-board');
    if (!board) return;
    board.hidden = false;
    const mode = (state.lastScan && state.lastScan.mode) || state.mode || 'quick';
    const title = $('#scan-board-title');
    if (title) title.textContent = SCAN_BOARD_TITLES[mode] || SCAN_BOARD_TITLES.quick;
    const current = $('#scan-board-current');
    if (current) {
      current.textContent = '正在准备扫描…';
      current.title = '';
      current.classList.add('is-phase');
    }
    const phase = $('#scan-board-phase');
    if (phase) phase.textContent = '正在加载引擎…';
    const stats = $('#scan-board-stats');
    if (stats) stats.textContent = '已扫描 0 个文件 · 0 个威胁';
    const elapsed = $('#scan-board-elapsed');
    if (elapsed) elapsed.textContent = '已用时间 00:00:00';
    const bar = $('#scan-board-bar');
    if (bar) {
      bar.classList.remove('is-done', 'is-indeterminate');
      bar.style.width = '0%';
    }
    const stop = $('#scan-board-stop');
    if (stop) stop.disabled = false;
    const grid = $('#scan-board-grid');
    if (grid) grid.innerHTML = '<div class="scan-board-placeholder">正在准备扫描项目…</div>';
    state.scanBoardSig = '';
  }

  function renderScanBoard(progress) {
    const board = $('#scan-board');
    if (!board || board.hidden) return;
    const data = progress && typeof progress === 'object' ? progress : {};
    const mode = (state.lastScan && state.lastScan.mode) || state.mode || 'quick';
    const title = $('#scan-board-title');
    if (title) title.textContent = SCAN_BOARD_TITLES[mode] || SCAN_BOARD_TITLES.quick;
    const phaseText = String(data.phase || '').trim();
    const currentRaw = String(data.current || '').trim();
    const fallback = phaseText && phaseText !== '就绪' && phaseText !== '完成'
      ? phaseText : '正在准备扫描…';
    const displayPath = currentRaw || fallback;
    const currentEl = $('#scan-board-current');
    if (currentEl) {
      currentEl.textContent = shortenScanPath(displayPath);
      currentEl.title = currentRaw || displayPath;
      currentEl.classList.toggle('is-phase', !currentRaw);
    }
    const phaseEl = $('#scan-board-phase');
    if (phaseEl) phaseEl.textContent = phaseText || '正在扫描…';
    const done = Number(data.done) || 0;
    const total = Number(data.total) || 0;
    const threats = Number(data.threats) || 0;
    const statsEl = $('#scan-board-stats');
    if (statsEl) statsEl.textContent = `已扫描 ${done} 个文件 · ${threats} 个威胁`;
    const elapsedEl = $('#scan-board-elapsed');
    if (elapsedEl) elapsedEl.textContent = `已用时间 ${formatBoardClock(state.scanElapsed)}`;
    const bar = $('#scan-board-bar');
    if (bar) {
      if (total) {
        bar.classList.remove('is-indeterminate');
        bar.style.width = `${Math.min(100, (done / total) * 100)}%`;
      } else if (state.scanning) {
        bar.classList.add('is-indeterminate');
        bar.style.width = '100%';
      }
    }
    const grid = $('#scan-board-grid');
    if (!grid) return;
    const items = Array.isArray(data.items) ? data.items : [];
    const sig = items.map((item) => `${item && item.id}:${item && item.label}:${item && item.kind}`).join('|');
    if (sig !== state.scanBoardSig) {
      state.scanBoardSig = sig;
      if (!items.length) {
        grid.innerHTML = '<div class="scan-board-placeholder">正在准备扫描项目…</div>';
      } else {
        grid.innerHTML = items.map((item) => {
          const label = String((item && item.label) || (item && item.id) || '');
          return `<div class="scan-item" role="listitem" data-scan-item="${escapeHtml(String((item && item.id) || ''))}">
            <span class="scan-item-icon">${ICON(scanBoardIcon(item))}</span>
            <span class="scan-item-copy">
              <span class="scan-item-title">${escapeHtml(label)}</span>
              <span class="scan-item-status" data-scan-status></span>
            </span>
            <span class="scan-item-count" data-scan-count hidden></span>
          </div>`;
        }).join('');
      }
    }
    if (items.length) {
      const nodes = grid.querySelectorAll('.scan-item');
      items.forEach((item, index) => {
        const el = nodes[index];
        if (!el) return;
        const status = String((item && item.status) || 'pending');
        el.dataset.status = status;
        el.classList.toggle('is-scanning', status === 'scanning');
        el.classList.toggle('is-safe', status === 'safe');
        el.classList.toggle('is-threat', status === 'threat');
        const statusEl = el.querySelector('[data-scan-status]');
        if (statusEl) statusEl.textContent = scanBoardStatusText(item);
        const countEl = el.querySelector('[data-scan-count]');
        if (countEl) {
          const scanned = Math.max(0, Number(item && item.scanned) || 0);
          if (scanned > 0) {
            countEl.textContent = `${scanned.toLocaleString('zh-CN')} 项`;
            countEl.hidden = false;
          } else {
            countEl.textContent = '';
            countEl.hidden = true;
          }
        }
        const parts = [
          String((item && item.label) || ''),
          String((item && item.desc) || ''),
          String((item && item.note) || ''),
        ].filter(Boolean);
        el.title = parts.join(' · ');
      });
    }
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
    const paused = Boolean(progress.paused);
    const current = String(progress.current || '');
    state.scanElapsed = Number(elapsed) || state.scanElapsed;
    state.scanTotal = total;
    state.scanScanned = done;
    state.scanThreats = threats;
    state.scanCurrent = current;
    if (state.scanning && state.scanPaused !== paused) {
      state.scanPaused = paused;
      updateStartButton();
    }
    if (state.scanning) {
      sendScanStatus(paused ? 'paused' : 'running', { percent: total ? done / total : -1, scanned: done, threats });
    }
    const phase = progress.phase || (state.scanning ? '正在扫描…' : '就绪');
    $('#progress-phase').textContent = state.scanning && paused ? '已暂停（点「继续」恢复扫描）' : phase;
    const counts = `已扫描 ${done} 个文件 · ${threats} 个威胁`;
    $('#progress-stats').textContent = total
      ? `${done} / ${total} 个文件 · ${threats} 个威胁 · ${formatElapsed(state.scanElapsed)}`
      : `${counts} · ${formatElapsed(state.scanElapsed)}`;
    const currentLine = $('#progress-current');
    if (currentLine) {
      const showCurrent = Boolean(current) && state.scanning;
      currentLine.hidden = !showCurrent;
      currentLine.textContent = showCurrent ? `当前：${current}` : '';
    }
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
    renderScanBoard(progress);
  }

  async function startScan(opts = {}) {
    const resume = Boolean(opts && opts.resume);
    if (state.scanning) return;
    let scanIntensity = state.intensity;
    let scanCategories = [];
    let payload;
    if (resume) {
      payload = { resume: true };
    } else {
      const hasCustomCategories = state.mode === 'custom' && state.categories.size > 0;
      if (!state.targets.length && !hasCustomCategories) { toast('请先选择扫描目标'); return; }
      const engines = selectedEngines();
      if (!engines.length) { toast('至少选择一个引擎'); return; }
      scanCategories = state.mode === 'custom'
        ? Array.from(state.categories.entries()).map(([id, info]) => ({
          id,
          label: String((info && info.label) || id),
          count: Number(info && info.count) || 0,
        }))
        : [];
      payload = {
        mode: state.mode,
        targets: [...state.targets],
        categories: state.mode === 'custom' ? Array.from(state.categories.keys()) : [],
        options: {
          engines,
          depth: Number($('#opt-depth').value),
          profile: state.profileOverride || state.intensity || (state.mode === 'custom' ? 'deep' : 'fast'),
          show_all: Boolean(
            state.showClean ||
            ($('#opt-show-all') && $('#opt-show-all').checked)
          ),
        },
      };
    }
    const button = $('#start-scan');
    button.disabled = true;
    button.textContent = resume ? '正在继续…' : '正在启动…';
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
      toast((response && response.error) || (resume ? '继续扫描失败' : '启动扫描失败'));
      if (resume) void loadScanCheckpoint();
      return;
    }

    resetResults();
    if (!resume) {
      state.lastScan = {
        mode: payload.mode,
        intensity: scanIntensity,
        targets: [...payload.targets],
        categories: scanCategories,
      };
    }
    state.scanPaused = false;
    state.startedAt = performance.now();
    setScanning(true);
    state.scanState = 'scanning';
    document.body.dataset.scanState = 'scanning';
    const resumeBar = $('#scan-resume-bar');
    if (resumeBar) resumeBar.hidden = true;
    showProgressBlock();
    sendScanStatus('running', { percent: 0, scanned: 0, threats: 0 });
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(pollEvents, 320);
    pollEvents();
  }

  async function togglePauseScan() {
    if (!state.scanning) return;
    const wantPause = !state.scanPaused;
    try {
      const res = await callApi(wantPause ? 'pause_scan' : 'resume_scan');
      if (!res || res.ok === false) throw new Error((res && res.error) || '操作失败');
      state.scanPaused = Boolean(res.paused);
      updateStartButton();
      $('#progress-phase').textContent = state.scanPaused ? '已暂停（点「继续」恢复扫描）' : '正在继续扫描…';
      sendScanStatus(state.scanPaused ? 'paused' : 'running', {
        percent: -1, scanned: state.scanScanned, threats: state.scanThreats,
      });
      toast(state.scanPaused ? '已暂停扫描，点「继续」可接着扫' : '已继续扫描');
    } catch (error) {
      toast(`${wantPause ? '暂停' : '继续'}失败：${error.message}`);
    }
  }

  async function loadScanCheckpoint() {
    const bar = $('#scan-resume-bar');
    const text = $('#scan-resume-text');
    if (!bar || !text) return;
    try {
      const data = await callApi('scan_checkpoint');
      if (data && data.ok && data.available && !state.scanning) {
        state.scanCheckpoint = data;
        const parts = [];
        if (data.saved_at_text) parts.push(data.saved_at_text);
        parts.push(`已扫描 ${Number(data.scanned) || 0} 个文件`);
        const threats = Number(data.threats) || 0;
        if (threats > 0) parts.push(`已发现 ${threats} 个威胁`);
        text.textContent = `上次扫描被中断：${parts.join(' · ')}`;
        bar.hidden = false;
      } else {
        state.scanCheckpoint = null;
        bar.hidden = true;
      }
    } catch {
      bar.hidden = true;
    }
  }

  async function discardScanCheckpoint() {
    const bar = $('#scan-resume-bar');
    try {
      await callApi('scan_checkpoint_clear');
      state.scanCheckpoint = null;
      if (bar) bar.hidden = true;
      toast('已放弃上次扫描断点');
    } catch (error) {
      toast(`放弃断点失败：${error.message}`);
    }
  }

  async function stopScan() {
    if (!state.scanning) return;
    try {
      await callApi('stop_scan');
      state.scanPaused = false;
      updateStartButton();
      $('#progress-phase').textContent = '正在停止…';
      const boardStop = $('#scan-board-stop');
      if (boardStop) boardStop.disabled = true;
      const boardPhase = $('#scan-board-phase');
      if (boardPhase) boardPhase.textContent = '正在停止…';
      sendScanStatus('paused', { percent: -1, scanned: state.scanScanned, threats: state.scanThreats });
      toast('正在停止扫描，已扫描的进度会保留为断点…');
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
        if (state.panel === 'settings') loadSchedule();
      } else if (event.type === 'url_feeds') {
        const info = event.payload || {};
        if (state.panel === 'urls') loadUrlLibrary();
        if (info.ok) toast(`公开网址源已更新：${info.count || 0} 条`);
      } else if (event.type === 'removable') {
        const info = event.payload || {};
        if (info.action === 'arrived') {
          toast(`检测到可移动盘 ${info.drive || ''}${info.label ? `（${info.label}）` : ''}，可在「设置 → 查杀设置」开启插入后自动快速扫描`);
        } else if (info.action === 'removed') {
          toast(`可移动盘 ${info.drive || ''} 已移除`);
        }
        if (state.panel === 'settings') loadSchedule();
      } else if (event.type === 'removable_auto') {
        const info = event.payload || {};
        if (info.queued) toast(`可移动盘 ${info.drive} 已排队，当前扫描结束后自动扫描`);
        else toast(info.ok ? `已自动扫描 ${info.drive}` : `自动扫描 ${info.drive} 未启动：${info.error || '未知原因'}`);
      } else if (event.type === 'cloudmirror') {
        const info = event.payload || {};
        if (info.action !== 'health' && info.message) toast(info.message);
        if (state.panel === 'sandbox') window.__dreamavLoadCloudmirrorCenter?.();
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
    const usedCategories = Array.isArray(doneEvent && doneEvent.categories)
      ? doneEvent.categories : [];
    const scanUnit = usedCategories.length ? '项' : '个文件';
    const statsThreats = Number(stats.malicious || 0) + Number(stats.suspicious || 0);
    const threats = Number((doneEvent && doneEvent.threats)
      ?? stats.threats
      ?? (statsThreats || state.scanThreats)) || 0;
    state.scanScanned = scanned;
    state.scanThreats = threats;
    state.scanPaused = false;
    const stopped = Boolean(doneEvent && doneEvent.stopped);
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
    if (state.lastScan && doneEvent && Array.isArray(doneEvent.categories)) {
      state.lastScan.categories = doneEvent.categories.map((item) => ({
        id: String((item && item.id) || ''),
        label: String((item && item.label) || (item && item.id) || ''),
        count: Number(item && item.count) || 0,
      })).filter((item) => item.label);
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
      void loadScanCheckpoint();
      return;
    }

    if (stopped) {
      bar.style.width = '100%';
      bar.classList.remove('is-indeterminate');
      $('#progress-phase').textContent = '扫描已停止';
      $('#progress-stats').textContent = `${scanned} 个文件 · ${threats} 个威胁 · ${formatElapsed(state.scanElapsed)}`;
      $('#result-meta').textContent = scanned
        ? `${scanned} 个文件 · ${threats} 个威胁 · 已停止（可继续上次扫描）`
        : '扫描已停止';
      toast(`扫描已停止：已扫描 ${scanned} 个文件${threats ? `，发现 ${threats} 个威胁` : ''}`);
      void loadScanCheckpoint();
      return;
    }

    bar.style.width = '100%';
    bar.classList.add('is-done');
    $('#progress-phase').textContent = '扫描完成';
    $('#progress-stats').textContent = `${scanned} ${scanUnit} · ${threats} 个威胁 · ${formatElapsed(state.scanElapsed)}`;
    $('#result-meta').textContent = scanned
      ? `${scanned} ${scanUnit} · ${threats} 个威胁 · 用时 ${formatElapsed(state.scanElapsed)}`
      : '未发现可扫描项目';

    if (!listed) {
      $('#empty-state').classList.remove('is-busy');
      if (scanned > 0) {
        $('#empty-state h3').textContent = '未发现威胁';
        $('#empty-state p').textContent =
          `已扫描 ${scanned} ${scanUnit}，没有发现恶意或可疑项目；完整明细已写入扫描日志。`;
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
      const categoryPart = usedCategories.length ? ` · ${usedCategories.length} 个系统项目` : '';
      toast(`扫描完成：${scanned} ${scanUnit}${categoryPart}${parts.length ? ` · ${parts.join(' · ')}` : ' · 未发现威胁'}`);
    }
    updateSummary();
    updateReportCount();
    void refreshOverview();
    void loadScanCheckpoint();
  }

  /* ---------------------------------------------------------------- 结果渲染 */
  function wantsCleanResults() {
    return Boolean(
      state.showClean ||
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
    const virtualParts = virtualPathParts(result.path);
    const dir = virtualParts ? virtualParts.dir : (dirname(result.path) || result.path);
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
    const emptySummaryBtn = $('#enh-result-summary-empty-btn');
    if (emptySummaryBtn) {
      emptySummaryBtn.hidden = !(listed === 0 && !state.scanning
        && state.scanState === 'done' && state.scanScanned > 0);
    }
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
    $('#detail-quarantine').disabled = !result.sha256 || isVirtualScanPath(result.path);
    $('#detail-trust').disabled = !result.sha256 || isVirtualScanPath(result.path);
    $('#detail-deep').disabled = isVirtualScanPath(result.path);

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

    const cobra = result.cobra && typeof result.cobra === 'object' ? result.cobra : null;
    let cobraHtml = '';
    if (cobra) {
      const cobraObj = cobra.object && typeof cobra.object === 'object' ? cobra.object : {};
      const cobraAttrs = cobraObj.attributes && typeof cobraObj.attributes === 'object' ? cobraObj.attributes : {};
      const cobraCores = cobra.cores && typeof cobra.cores === 'object' ? cobra.cores : {};
      const cobraDna = cobraCores.dna && typeof cobraCores.dna === 'object' ? cobraCores.dna : {};
      const cobraHvm = cobraCores.hvm && typeof cobraCores.hvm === 'object' ? cobraCores.hvm : {};
      const cobraMacro = cobraCores.macro && typeof cobraCores.macro === 'object' ? cobraCores.macro : {};
      const cobraInfection = cobraCores.infection && typeof cobraCores.infection === 'object' ? cobraCores.infection : {};
      const cobraRepair = cobra.repair && typeof cobra.repair === 'object' ? cobra.repair : {};
      const cobraDispatch = Array.isArray(cobra.dispatch) ? cobra.dispatch : [];
      const cobraFams = Array.isArray(cobraDna.families) ? cobraDna.families : [];
      const coreStatus = {
        ran: '已执行', shared: '复用主扫描', skipped: '跳过', matched: '命中',
        error: '失败', available: '可用', not_needed: '无需',
      };
      const hvmText = cobraHvm.attempted
        ? (cobraHvm.error ? `失败：${cobraHvm.error}` : `候选 ${Number(cobraHvm.candidate_count) || 0} 个${cobraHvm.reused ? '（复用 Enzyme）' : ''}`)
        : '未触发（非强壳或未启用）';
      const dnaText = cobraDna.matched
        ? `命中 ${cobraFams.slice(0, 3).map((f) => `${f.family}（${Number(f.hits) || 0} 片段 / ${(Number(f.confidence || 0) * 100).toFixed(0)}%）`).join('、')}`
        : `未命中（片段 ${Number(cobraDna.fragments_total) || 0} / 家族 ${Number(cobraDna.evaluated_families) || 0}）`;
      const canClean = Boolean(cobraRepair.available && result.path && !isVirtualScanPath(result.path) && !String(result.path).startsWith('<') && !String(result.path).includes('!'));
      const cobraRealtime = cobra.realtime && typeof cobra.realtime === 'object' ? cobra.realtime : null;
      const realtimeText = cobraRealtime
        ? `${cobraRealtime.fast_path === 'pe_infection' ? '感染快速通道（跳过慢速链）' : '完整扫描 + 烛龙复核'}`
          + `${cobraRealtime.hvm_attempted ? ` · HVM 候选 ${Number(cobraRealtime.hvm_candidates) || 0} 个` : (cobraRealtime.hvm_reused ? ' · HVM 复用 Enzyme' : '')}`
          + `${cobraRealtime.repair_available ? ' · 可清毒修复' : ''}`
        : '';
      cobraHtml = detailSection('烛龙引擎', `<div class="cobra-detail">
        <div class="cobra-detail-row"><span>对象识别</span><b>${escapeHtml(cobraObj.label || cobraObj.kind || '—')}</b><em>${escapeHtml(cobraObj.platform || '')}${cobraObj.confidence != null ? ` · 置信度 ${(Number(cobraObj.confidence) * 100).toFixed(0)}%` : ''}</em></div>
        ${cobraAttrs.extension_mismatch ? `<div class="cobra-detail-warn">扩展名错配：声明 ${escapeHtml(cobraAttrs.declared_extension || '—')} / 实际 ${escapeHtml(cobraAttrs.content_family || '—')}</div>` : ''}
        ${cobraRealtime ? `<div class="cobra-detail-row"><span>实时文件扫描</span><b>${escapeHtml(cobraRealtime.display_name || '烛龙实时文件扫描')}</b><em>${escapeHtml(realtimeText)}</em></div>` : ''}
        <div class="cobra-detail-row"><span>HVM 虚拟脱壳</span><b>${escapeHtml(hvmText)}</b></div>
        <div class="cobra-detail-row"><span>自适应 DNA</span><b>${escapeHtml(dnaText)}</b></div>
        ${cobraMacro.verdict ? `<div class="cobra-detail-row"><span>宏核心</span><b>${escapeHtml(cobraMacro.verdict)}</b><em>${escapeHtml((cobraMacro.reasons || []).slice(0, 2).join('；'))}</em></div>` : ''}
        ${cobraInfection.detected ? `<div class="cobra-detail-row"><span>感染修复</span><b>${escapeHtml(cobraInfection.hook_label || cobraInfection.hook_type || 'PE 感染型代码劫持')}</b><em>${escapeHtml(`${cobraInfection.cleanable ? '可清除病毒代码并修复宿主' : '检出但需人工复核'}${cobraInfection.section_repair && cobraInfection.section_repair.section_name_after ? ` · 末节恢复为 ${cobraInfection.section_repair.section_name_after}` : ''}`)}</em></div>` : ''}
                ${canClean ? `<div class="cobra-detail-actions"><button class="btn btn-sm btn-secondary" type="button" data-cobra-clean>${escapeHtml(cobraRealtime ? '生成清毒副本（原文件不变）' : (cobraRepair.label || '生成清毒副本'))}</button><span class="cobra-detail-status" data-cobra-clean-status></span></div>` : ''}
        <div class="cobra-dispatch">${cobraDispatch.map((step) => `<span class="cobra-core is-${escapeHtml(step.status || 'skipped')}" title="${escapeHtml(step.detail || '')}">${escapeHtml(step.core || '')} · ${escapeHtml(coreStatus[step.status] || step.status || '')}</span>`).join('')}</div>
      </div>`);
    }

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
      ${packer}${unpackedHtml}${innerFileHtml}${heuristicsHtml}${cobraHtml}${errorHtml}
      ${detailSection('SHA256', `<div class="code-block"><span>${escapeHtml(result.sha256 || '—')}</span><button class="mini-btn" type="button" data-copy-sha>复制</button></div>`)}`;

    const copyButton = $('#detail-body [data-copy-sha]');
    if (copyButton) copyButton.addEventListener('click', () => copyText(result.sha256 || '', 'SHA256 已复制'));
    const copyPathButton = $('#detail-body [data-copy-path]');
    if (copyPathButton) copyPathButton.addEventListener('click', () => copyText(result.path || '', '路径已复制'));
    const cobraCleanButton = $('#detail-body [data-cobra-clean]');
    if (cobraCleanButton) {
      cobraCleanButton.addEventListener('click', async () => {
        const statusEl = $('#detail-body [data-cobra-clean-status]');
        cobraCleanButton.disabled = true;
        if (statusEl) statusEl.textContent = '正在生成清毒副本…';
        try {
          const res = await callApi('cobra_clean', result.path || '');
          if (res && res.ok) {
            const out = res.output_path ? basename(res.output_path) : '已生成';
            const actionText = res.strategy === 'repair-pe-infection' ? '已清除感染代码并修复宿主' : '已生成';
            if (statusEl) statusEl.textContent = `${actionText}：${out}（原文件未改动）`;
            toast(res.strategy === 'repair-pe-infection' ? '烛龙已清除感染代码并修复宿主（副本）' : '烛龙清毒副本已生成');
          } else {
            const msg = (res && (res.error || res.reason)) || '生成失败';
            if (statusEl) statusEl.textContent = msg;
            toast(msg, 'error');
          }
        } catch (error) {
          const msg = error && error.message ? error.message : String(error || '生成失败');
          if (statusEl) statusEl.textContent = msg;
          toast(msg, 'error');
        } finally {
          cobraCleanButton.disabled = false;
        }
      });
    }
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

  let detailReturnFocus = null;

  function openDetail(index) {
    const result = state.results[index];
    if (!result) return;
    const drawer = $('#detail');
    if (!drawer.classList.contains('is-open')) {
      const active = document.activeElement;
      detailReturnFocus = active && active !== document.body ? active : null;
    }
    state.selectedIndex = index;
    renderDetail(result);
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
    if (drawer.contains(document.activeElement) && detailReturnFocus && document.contains(detailReturnFocus)
        && typeof detailReturnFocus.focus === 'function') {
      try { detailReturnFocus.focus({ preventScroll: true }); } catch { /* 忽略焦点恢复失败 */ }
    }
    detailReturnFocus = null;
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

  /* 扫描页「导出报告」下拉栏：CSV / TXT / HTML / JSON 到用户选择的目录 */
  function setExportMenuOpen(open) {
    const menu = $('#export-results-menu');
    const button = $('#btn-export-results');
    if (!menu || !button) return;
    menu.hidden = !open;
    button.setAttribute('aria-expanded', String(open));
  }

  async function exportScanData(fmt) {
    setExportMenuOpen(false);
    if (!state.results.length) { toast('当前没有扫描结果'); return; }
    let directory = '';
    const hasHost = Boolean(window.chrome && window.chrome.webview);
    if (hasHost) {
      // 桌面宿主有目录选择框：用户取消（返回空）就直接中止
      let picked = [];
      try {
        picked = await callApi('pick_folders');
      } catch { picked = []; }
      if (!Array.isArray(picked) || !picked.length) return;
      directory = picked[0];
    }
    // 浏览器/HTTP 模式拿不到原生选择框：退回默认报告目录
    try {
      const args = directory ? [fmt, directory] : [fmt];
      const response = await callApi('export_scan_data', ...args);
      if (!response || response.ok === false) {
        throw new Error((response && response.error) || '导出失败');
      }
      toast(`已导出 ${response.count || 0} 条结果（${String(fmt).toUpperCase()}）：${response.path || ''}`);
    } catch (error) {
      toast(`导出失败：${error.message}`);
    }
  }

  async function quarantineAllMalicious() {
    const results = state.results.filter((item) => item.verdict === 'malicious' && item.sha256);
    const hashes = [...new Set(results.map((item) => item.sha256))];
    if (!hashes.length) { toast('本次扫描没有可隔离的恶意文件'); return; }
    if (!await secureConfirm('隔离恶意文件',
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
      toast('安全体检报告已生成，可在下方打开 Markdown 与 JSON 文件');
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
    if (window.DreamAVLogCenter && typeof window.DreamAVLogCenter.stop === 'function') {
      try { window.DreamAVLogCenter.stop(); } catch { /* 日志中心尚未初始化 */ }
    }
  }

  const WINDOW_PANEL_MAP = {
    settings: "settings",
    logs: "log",
    trust: "trust",
    quarantine: "quarantine",
  };

  let confirmSeq = 0;

  function webSecureConfirm(title, message, confirmText = "继续", danger = true, options = {}) {
    return new Promise((resolve) => {
      const previousFocus = document.activeElement;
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
        document.removeEventListener("keydown", onKey, true);
        overlay.classList.add("is-closing");
        overlay.style.pointerEvents = "none";
        setTimeout(() => {
          overlay.remove();
          if (previousFocus && previousFocus !== document.body && document.contains(previousFocus)
              && typeof previousFocus.focus === "function") {
            try { previousFocus.focus({ preventScroll: true }); } catch { /* 忽略焦点恢复失败 */ }
          }
        }, 180);
        resolve(value);
      };
      const onKey = (event) => {
        if (event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          finish(false);
          return;
        }
        if (event.key === "Tab") {
          // 弹窗内只有取消 / 确认两个动作，Tab 始终在两者之间循环。
          event.preventDefault();
          const next = event.shiftKey
            ? (document.activeElement === ok ? cancel : ok)
            : (document.activeElement === cancel ? ok : cancel);
          next.focus({ preventScroll: true });
          return;
        }
        if (event.key === "Enter") {
          event.preventDefault();
          event.stopPropagation();
          finish(document.activeElement !== cancel);
        }
      };
      cancel.addEventListener("click", () => finish(false));
      ok.addEventListener("click", () => finish(true));
      overlay.addEventListener("click", (event) => { if (event.target === overlay) finish(false); });
      document.addEventListener("keydown", onKey, true);
      setTimeout(() => ok.focus({ preventScroll: true }), 30);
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

  // ===== Minimal UI：长说明收进悬停提示，保留全部解释与功能 =====
  let minInfoTooltip = null;
  let minInfoOwner = null;

  function minInfoEnsureTooltip() {
    if (minInfoTooltip) return minInfoTooltip;
    const tip = document.createElement('div');
    tip.id = 'min-tooltip';
    tip.setAttribute('role', 'tooltip');
    document.body.appendChild(tip);
    minInfoTooltip = tip;
    return tip;
  }

  function minInfoHide() {
    if (!minInfoTooltip) return;
    minInfoTooltip.classList.remove('is-visible');
    minInfoOwner = null;
  }

  function minInfoShow(anchor) {
    const text = (anchor && anchor.dataset && anchor.dataset.detail || '').trim();
    if (!text) return;
    const tip = minInfoEnsureTooltip();
    minInfoOwner = anchor;
    tip.textContent = text;
    tip.style.left = '0px';
    tip.style.top = '0px';
    const rect = anchor.getBoundingClientRect();
    const pad = 10;
    const tw = tip.offsetWidth;
    const th = tip.offsetHeight;
    let left = rect.left + rect.width / 2 - tw / 2;
    left = Math.max(pad, Math.min(left, window.innerWidth - tw - pad));
    let top = rect.bottom + 8;
    if (top + th > window.innerHeight - pad) top = Math.max(pad, rect.top - th - 8);
    tip.style.left = `${Math.round(left)}px`;
    tip.style.top = `${Math.round(top)}px`;
    tip.classList.add('is-visible');
  }

  function minInfoButton(detail, label = '查看说明') {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'min-info-btn';
    btn.setAttribute('aria-label', label);
    btn.dataset.detail = detail;
    btn.innerHTML = '<span aria-hidden="true">i</span>';
    return btn;
  }

  function initMinimalHints() {
    const flat = (node) => (node && node.textContent || '').replace(/\s+/g, ' ').trim();

    // 1) 卡片内的固定说明段落：收进卡片标题旁的 ⓘ（跳过事件/日志等动态容器）
    $$('.panel-card p.panel-note:not([id])').forEach((p) => {
      if (p.closest('.guard-events, .fp-events, .net-events, .trace-events, .log-body, .result-list, [id$="-results"], [id$="-events"]')) return;
      const card = p.closest('.panel-card');
      const title = card && card.querySelector('.card-title');
      const detail = flat(p);
      if (!title || !detail || detail.length < 12) return;
      p.classList.add('min-desc-hidden');
      if (!title.querySelector('.min-info-btn')) title.appendChild(minInfoButton(detail));
    });

    // 2) 少数带 id 但内容固定的说明
    [
      ['#access-text', '#access-card .card-title'],
      ['#guard-preset-note', '#guard-policy-card .card-title'],
    ].forEach(([src, dst]) => {
      const p = $(src);
      const title = $(dst);
      const detail = flat(p);
      if (!p || !title || !detail) return;
      p.classList.add('min-desc-hidden');
      if (!title.querySelector('.min-info-btn')) title.appendChild(minInfoButton(detail));
    });

    // 3) 防护组件卡片：说明固定收进 ⓘ，正文只保留实时状态
    const onboardingTitle = $('#onboarding-card .card-title');
    const onboardingDetail = '这里会检查 DreamAV 的内核组件有没有安装并加载。没装好时，可以点下面的按钮安装或重新加载。驱动目前是测试签名版本，只适合已开启 test signing 的测试机或隔离环境。';
    if (onboardingTitle && !onboardingTitle.querySelector('.min-info-btn')) {
      onboardingTitle.appendChild(minInfoButton(onboardingDetail));
    }
    const onboardingText = $('#onboarding-text');
    if (onboardingText && flat(onboardingText).startsWith('这里会检查 DreamAV')) {
      onboardingText.textContent = '正在检查防护组件状态…';
    }

    // 4) 各次级面板顶部的说明 / 底部提醒由面板标题旁的 ⓘ 承载
    $$('.panel-view > .panel-desc, .panel-view > p.panel-note:not([id])').forEach((p) => p.classList.add('min-desc-source'));
  }

  function updatePanelInfo(name) {
    const btn = $('#panel-info');
    if (!btn) return;
    const parts = [];
    $$(`.panel-view[data-view="${name}"] > .panel-desc, .panel-view[data-view="${name}"] > p.panel-note:not([id])`).forEach((node) => {
      const text = (node && node.textContent || '').replace(/\s+/g, ' ').trim();
      if (text && !parts.includes(text)) parts.push(text);
    });
    const detail = parts.join('\n\n');
    btn.dataset.detail = detail;
    btn.hidden = !detail;
  }

  function workspaceOf(name) {
    return WORKSPACE_OF_PANEL[name] || (WORKSPACE_META[name] ? name : 'scan');
  }

  function readWorkspaceTab(workspace) {
    const key = WORKSPACE_TAB_STORAGE[workspace];
    const tabs = WORKSPACE_TABS[workspace] || [];
    if (!key || !tabs.length) return '';
    try {
      const saved = localStorage.getItem(key) || '';
      return tabs.some((tab) => tab.id === saved) ? saved : '';
    } catch { return ''; }
  }

  function rememberWorkspaceTab(workspace, name) {
    const key = WORKSPACE_TAB_STORAGE[workspace];
    const tabs = WORKSPACE_TABS[workspace] || [];
    if (!key || !tabs.some((tab) => tab.id === name)) return;
    try { localStorage.setItem(key, name); } catch { /* 忽略 */ }
  }

  function stopPanelTasksFor(nextName) {
    if (nextName !== 'log') stopLogPolling();
    if (nextName !== 'sandbox') {
      stopSandboxAiPoll();
      if (window.__dreamavStopCloudmirrorCenterPolling) window.__dreamavStopCloudmirrorCenterPolling();
    }
    if (nextName !== 'guard') {
      stopGuardPolling();
      stopR0FilePolling();
    }
    if (nextName !== 'fileprotect') stopFileProtectPolling();
    if (nextName !== 'trace') {
      stopTracePolling();
      stopTracePlayback();
      if (state.trace.demoPoll) {
        clearInterval(state.trace.demoPoll);
        state.trace.demoPoll = null;
      }
    }
  }

  function setRailActive(workspace) {
    const active = workspace || 'scan';
    $$('.rail-btn').forEach((button) => {
      const key = button.dataset.workspace || (button.dataset.panel === '' ? 'scan' : button.dataset.panel);
      const on = key === active;
      button.classList.toggle('is-active', on);
      if (on) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    });
  }

  function renderWorkspaceBar(name, workspace) {
    const bar = $('#workspace-bar');
    const eyebrow = $('#panel-eyebrow');
    const meta = WORKSPACE_META[workspace] || WORKSPACE_META.scan;
    const pageTitle = WORKSPACE_TABS[workspace] ? WORKSPACE_META[workspace].title : ((PANELS[name] && PANELS[name].title) || meta.title);
    // 一级入口页的 eyebrow 只保留品牌，避免“工具箱/工具箱”重复；工具箱子页才显示所属工作区。
    if (eyebrow) eyebrow.textContent = meta.label === pageTitle ? 'DreamAV' : meta.label;
    if (!bar) return;
    const tabs = WORKSPACE_TABS[workspace];
    if (tabs) {
      bar.hidden = false;
      bar.dataset.workspace = workspace;
      bar.innerHTML = `<div class="ws-tabs" role="tablist" aria-label="${escapeHtml(meta.title)}分区">${tabs.map((tab) =>
        `<button class="ws-tab${tab.id === name ? ' is-active' : ''}" type="button" role="tab" aria-selected="${tab.id === name}" data-workspace-tab="${escapeHtml(tab.id)}">${escapeHtml(tab.label)}</button>`).join('')}</div>`;
      return;
    }
    if (workspace === 'toolbox' && name !== 'toolbox') {
      bar.hidden = false;
      bar.dataset.workspace = workspace;
      const title = (PANELS[name] && PANELS[name].title) || '';
      bar.innerHTML = `<div class="ws-crumbs"><button class="ws-back" type="button" data-workspace-back="toolbox">← 返回工具箱</button><span class="ws-crumb-sep">/</span><span class="ws-crumb-current">${escapeHtml(title)}</span></div>`;
      return;
    }
    bar.hidden = true;
    bar.innerHTML = '';
    delete bar.dataset.workspace;
  }

  function openWorkspace(name) {
    const key = String(name || '').trim();
    if (!key || key === 'scan') { closePanel(); return; }
    if (!WORKSPACE_META[key] || key === 'scan') return;
    if (key === 'toolbox') { openPanel('toolbox'); return; }
    if (key === 'guard') { openPanel('guard'); return; }
    const tabs = WORKSPACE_TABS[key] || [];
    const current = state.panel && workspaceOf(state.panel) === key ? state.panel : '';
    if (current && tabs.some((tab) => tab.id === current)) {
      openPanel(current);
      return;
    }
    const saved = readWorkspaceTab(key);
    openPanel(saved || (key === 'logs' ? 'log' : 'settings'));
  }

  function openPanel(name) {
    // 原「高级防护中心」页面已整体迁入「设置 → 高级设置」，旧入口/深链统一落到设置页。
    if (name === 'advanced') name = 'settings';
    if (!PANELS[name]) return;
    // 顶部一级入口和页内二级页都只负责打开目标页；重复点击不会把页面收起。
    if (state.panel === name) return;
    stopPanelTasksFor(name);
    state.panel = name;
    const workspace = workspaceOf(name);
    setRailActive(workspace);
    rememberWorkspaceTab(workspace, name);
    $$('.panel-view').forEach((view) => { view.hidden = view.dataset.view !== name; });
    $('#panel-title').textContent = WORKSPACE_TABS[workspace] ? WORKSPACE_META[workspace].title : PANELS[name].title;
    $('#topbar-section').textContent = PANELS[name].topbar || WORKSPACE_META[workspace].title;
    updatePanelInfo(name);
    renderWorkspaceBar(name, workspace);
    const panel = $('#side-panel');
    panel.classList.add('is-open');
    panel.setAttribute('aria-hidden', 'false');
    panel.dataset.workspace = workspace;
    document.body.classList.add('panel-open');
    document.body.dataset.panel = name;
    document.body.dataset.workspace = workspace;
    // 各面板共用 .panel-body 滚动容器；切换页面时回到顶部，避免沿用上一页的底部位置。
    const panelBody = panel.querySelector('.panel-body');
    if (panelBody) {
      panelBody.scrollTop = 0;
      panelBody.scrollLeft = 0;
    }
    if (name === 'sandbox' && window.__dreamavStartCloudmirrorCenterPolling) {
      window.__dreamavStartCloudmirrorCenterPolling();
    }
    const handled = Boolean(window.DreamAVEnhance && typeof window.DreamAVEnhance.onPanelOpen === 'function'
      && window.DreamAVEnhance.onPanelOpen(name));
    if (!handled) loadPanel(name);
    if (window.DreamAVEnhance && typeof window.DreamAVEnhance.onPanelShown === 'function') {
      window.DreamAVEnhance.onPanelShown(name);
    }
    if (window.DreamAVClarity && typeof window.DreamAVClarity.onPanelShown === 'function') {
      try { window.DreamAVClarity.onPanelShown(name); } catch { /* 界面减法层失败不影响功能 */ }
    }
  }

  function closePanel() {
    if (window.DreamAVEnhance && typeof window.DreamAVEnhance.onPanelClose === 'function') {
      try { window.DreamAVEnhance.onPanelClose(); } catch { /* ignore */ }
    }
    if (!state.panel) return;
    state.panel = null;
    stopLogPolling();
    stopSandboxAiPoll();
    stopGuardPolling();
    stopR0FilePolling();
    stopFileProtectPolling();
    stopTracePolling();
    stopTracePlayback();
    if (state.trace.demoPoll) {
      clearInterval(state.trace.demoPoll);
      state.trace.demoPoll = null;
    }
    state.trace.current = null;
    state.trace.selectedId = '';
    state.trace.batchMode = false;
    state.trace.checked.clear();
    setTraceExportMenu(false);
    if (window.__dreamavStopCloudmirrorCenterPolling) window.__dreamavStopCloudmirrorCenterPolling();
    const panel = $('#side-panel');
    panel.classList.remove('is-open');
    panel.setAttribute('aria-hidden', 'true');
    delete panel.dataset.workspace;
    document.body.classList.remove('panel-open');
    delete document.body.dataset.panel;
    delete document.body.dataset.workspace;
    setRailActive('scan');
    if (panel.contains(document.activeElement)) {
      const activeRail = document.querySelector('.rail-btn.is-active');
      if (activeRail && typeof activeRail.focus === 'function') {
        try { activeRail.focus({ preventScroll: true }); } catch { /* 忽略焦点恢复失败 */ }
      }
    }
    const workspaceBar = $('#workspace-bar');
    if (workspaceBar) { workspaceBar.hidden = true; workspaceBar.innerHTML = ''; }
    const panelEyebrow = $('#panel-eyebrow');
    if (panelEyebrow) panelEyebrow.textContent = 'DreamAV';
    $('#topbar-section').textContent = '安全扫描';
  }

  async function loadPanel(name) {
    if (name === 'guard') {
      // 防护页只保留防护状态卡片；旧 setGuardTab 子标签已迁入设置页分区。
      await Promise.all([loadGuard(), loadOnboarding(false), loadAccess(), loadR0File(), loadWesp(), loadWfp(), loadEtw()]);
      startGuardPolling();
      startR0FilePolling();
    } else if (name === 'suite') {
      if (window.DreamAVSecuritySuite && typeof window.DreamAVSecuritySuite.open === 'function') {
        await window.DreamAVSecuritySuite.open();
      }
    } else if (name === 'fileprotect') {
      await loadFileProtect();
      startFileProtectPolling();
    } else if (name === 'network') await loadNetworkControl();
    else if (name === 'startup') await loadStartup();
    else if (name === 'quarantine') await loadQuarantine();
    else if (name === 'trust') { await loadTrust(); }
    else if (name === 'urls') await loadUrlLibrary();
    else if (name === 'log') startLogPolling();
    else if (name === 'timeline') await loadTimeline();
    else if (name === 'trace') await loadTrace();
    else if (name === 'reports') {
      updateReportCount();
      if (state.status && state.status.reports_dir) $('#report-dir').textContent = state.status.reports_dir;
      renderReportOutput();
    } else if (name === 'engines') await loadEngines();
    else if (name === 'sandbox') { await loadSandbox(); window.__dreamavLoadCloudmirrorCenter?.(); }
    else if (name === 'settings-ai') { try { await loadAiAssistant(); } catch { /* AI 助手不可用时保留卡片错误提示 */ } }
    else if (name === 'settings') {
      // 主动防御配置卡片已并入设置页：进入时拉一次配置与状态数据
      await Promise.all([loadGuard(), loadOnboarding(false), loadAccess(), loadR0File(), loadWesp(), loadWfp(), loadEtw()]);
      void loadSettingsQuarantineAuto();
      void loadSettingsAutostart();
      void loadSettingsRemovableAuto();
      // 定时扫描（新建计划 / 我的计划）已迁入查杀设置：进入设置页时同步刷新计划列表与方案下拉
      void loadSchedule();
      // 原「高级防护中心」22 张卡片已迁入设置页折叠分组：首次进入时注入并刷新
      if (window.DreamAVAdvancedSuite && typeof window.DreamAVAdvancedSuite.open === 'function') {
        Promise.resolve(window.DreamAVAdvancedSuite.open()).catch(() => { /* 高级防护卡片刷新失败不影响设置页 */ });
      }
      // 安全文件显示开关：同步当前状态到设置页复选框
      const settingsShowClean = $('#settings-show-clean');
      if (settingsShowClean) settingsShowClean.checked = Boolean(state.showClean);
      // 高级设置 → 引擎设置：读取默认引擎开关
      void loadEngineSettings();
    }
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
          const ok = await secureConfirm('禁用启动项',
            `将禁用启动项「${item.name}」。\n\n会先备份原注册表值，可在本面板重新启用。`,
            '禁用', true);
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
  let schedulePlans = [];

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

  function schedulePlanText(item) {
    if (!item || !item.plan_id) return '';
    if (item.plan_missing) return `方案「${item.plan_name || '已删除'}」`;
    return `方案「${item.plan_name || '未命名'}」${item.plan ? ` · ${planSummary(item.plan)}` : ''}`;
  }

  function scheduleText(item) {
    const every = item.kind === 'weekly'
      ? `每周 ${(item.weekday_labels || []).join('、') || '每天'}`
      : '每天';
    const what = item.plan_id
      ? schedulePlanText(item)
      : `${scheduleModeText(item.mode)}${item.mode === 'custom'
        ? `（${(item.targets || []).length} 个路径）` : ''}`;
    return `${every} ${item.time} · ${what}`;
  }

  function renderScheduleFormOptions() {
    const select = $('#schedule-mode');
    if (!select) return;
    const previous = select.value;
    const options = [
      '<option value="quick">快速扫描</option>',
      '<option value="full">全盘深度扫描</option>',
      '<option value="custom">指定目录</option>',
    ];
    if (schedulePlans.length) {
      options.push('<optgroup label="我的扫描方案">');
      for (const plan of schedulePlans) {
        const id = String(plan.id || '');
        if (!id) continue;
        const name = String(plan.name || '未命名方案');
        options.push(`<option value="plan:${escapeHtml(id)}">${escapeHtml(name)}</option>`);
      }
      options.push('</optgroup>');
    }
    select.innerHTML = options.join('');
    if ([...select.options].some((option) => option.value === previous)) select.value = previous;
    updateScheduleModeFields();
  }

  function updateScheduleModeFields() {
    const select = $('#schedule-mode');
    const value = select ? select.value : 'quick';
    const targets = $('#schedule-targets');
    if (targets) targets.hidden = value !== 'custom';
    const hint = $('#schedule-plan-hint');
    const nameInput = $('#schedule-name');
    const plan = value.startsWith('plan:')
      ? schedulePlans.find((row) => `plan:${row.id}` === value)
      : null;
    if (hint) {
      if (plan) {
        hint.textContent = `将套用扫描方案「${plan.name}」：${planSummary(plan)}`;
        hint.title = planTooltip(plan);
        hint.hidden = false;
      } else {
        hint.textContent = '';
        hint.title = '';
        hint.hidden = true;
      }
    }
    if (nameInput) {
      nameInput.placeholder = plan
        ? `计划名称（例如：每天 ${plan.name}）`
        : '计划名称（例如：每天下班前快扫）';
    }
  }

  async function loadSchedule() {
    try {
      const [data, removable] = await Promise.all([
        callApi('scan_schedules'),
        callApi('removable_drives').catch(() => ({ ok: false, drives: [] })),
      ]);
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取计划失败');
      scheduleItems = Array.isArray(data.schedules) ? data.schedules : [];
      scheduleHistory = Array.isArray(data.history) ? data.history : [];
      schedulePlans = Array.isArray(data.plans) ? data.plans : [];
      renderScheduleFormOptions();
      renderSchedule(data);
      renderRemovable(removable);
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
          const planBadge = item.plan_id
            ? `<span class="schedule-plan-badge${item.plan_missing ? ' is-missing' : ''}"`
              + ` title="${escapeHtml(item.plan_missing
                ? '绑定的扫描方案已删除，此计划无法运行；请删除后重新创建'
                : (item.plan ? planTooltip(item.plan) : '套用扫描方案'))}">`
              + `${item.plan_missing ? '方案已缺失' : '扫描方案'}</span>`
            : '';
          const missingLine = item.plan_id && item.plan_missing
            ? `<div class="schedule-meta is-warn">绑定的扫描方案「${escapeHtml(item.plan_name || '已删除')}」已删除，请删除此计划后重新创建</div>`
            : '';
          const runAttrs = item.plan_missing
            ? ' disabled title="绑定的扫描方案已删除，无法运行"'
            : '';
          return `<div class="schedule-item ${enabled ? '' : 'is-off'}" data-schedule-id="${escapeHtml(item.id)}">
            <div class="schedule-copy">
              <div class="schedule-title">${escapeHtml(item.name || '定时扫描')}${planBadge}</div>
              <div class="schedule-meta">${escapeHtml(scheduleText(item))} · ${escapeHtml(next)}</div>
              <div class="schedule-meta">${escapeHtml(last)}${item.runs ? ` · 已运行 ${item.runs} 次` : ''}</div>
              ${missingLine}
            </div>
            <div class="schedule-actions">
              <button class="btn btn-secondary" type="button" data-schedule-run="${escapeHtml(item.id)}"${runAttrs}>立即运行</button>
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
    if ($('#settings-removable-auto')) $('#settings-removable-auto').checked = Boolean(data && data.auto_scan);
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
      const ar = drive.autorun && drive.autorun.present ? drive.autorun : null;
      const arWarn = ar && (ar.severity === 'high' || ar.severity === 'critical');
      const arLabel = ar ? ({ critical: '严重', high: '高危', medium: '中危', low: '低危' }[ar.severity] || ar.risk || '存在') : '';
      const arLine = ar
        ? `<div class="removable-meta">autorun.inf：<span class="startup-badge${arWarn ? ' is-warn' : ''}">${escapeHtml(arLabel)}</span> ${escapeHtml((ar.reasons || []).join('；'))}</div>`
        : '';
      return `<div class="removable-item">
        <div class="removable-copy">
          <div class="removable-title">${escapeHtml(letter)} <span class="startup-badge">${escapeHtml(label)}</span></div>
          <div class="removable-meta">${escapeHtml(space)} · 可手动扫描或按开关自动扫描</div>
          ${arLine}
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
        if (!await secureConfirm(`安全弹出 ${drive}`,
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

  function renderRemovableAutorun(data) {
    const box = $('#removable-autorun-list');
    if (!box) return;
    if (!data || data.ok === false) {
      box.innerHTML = `<p class="panel-note">autorun.inf 检查失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const findings = Array.isArray(data.findings) ? data.findings : [];
    const policyNote = data.policy && data.policy.supported
      ? (data.policy.removable_autorun_disabled ? ' 系统策略提示：可移动盘自动运行已禁用。' : ' 系统策略提示：未检测到禁用可移动盘自动运行的策略值。')
      : '';
    if (!findings.length) {
      box.innerHTML = `<p class="panel-note">已检查 ${Number(data.checked || 0)} 个可移动盘，未发现 autorun.inf。${escapeHtml(policyNote.trim())}</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危' };
    box.innerHTML = findings.map((item) => {
      const commands = Array.isArray(item.commands) ? item.commands : [];
      const cmdLine = commands.length
        ? commands.map((cmd) => `<div class="removable-meta mono">${escapeHtml(cmd.command || '')}</div>`).join('')
        : '';
      return `<div class="removable-item">
        <div class="removable-copy">
          <div class="removable-title">${escapeHtml(item.drive || '')} <span class="startup-badge is-warn">${escapeHtml(labels[item.severity] || item.risk || '存在')}</span> autorun.inf</div>
          <div class="removable-meta">${escapeHtml((item.reasons || []).join('；'))}</div>
          ${cmdLine}
        </div>
        <button class="btn btn-primary" type="button" data-removable-autorun-scan="${escapeHtml(item.drive || '')}">扫描此盘</button>
      </div>`;
    }).join('') + (policyNote ? `<p class="panel-note">${escapeHtml(policyNote.trim())}</p>` : '');
    box.querySelectorAll('[data-removable-autorun-scan]').forEach((button) => {
      button.addEventListener('click', async () => {
        if (state.scanning) { toast('扫描进行中，请先停止当前扫描'); return; }
        addCustomTargets([button.dataset.removableAutorunScan]);
        closePanel();
        toast(`开始扫描 ${button.dataset.removableAutorunScan}`);
        await startScan();
      });
    });
  }

  async function inspectRemovableAutorun() {
    const box = $('#removable-autorun-list');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查可移动盘 autorun.inf…</p>';
    try {
      const data = await callApi('removable_autorun_audit', false);
      renderRemovableAutorun(data);
      return data;
    } catch (error) {
      renderRemovableAutorun({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderServiceAudit(data) {
    const box = $('#service-audit-list');
    const badge = $('#service-audit-badge');
    const summary = $('#hardening-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">服务巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `服务/驱动配置只读巡检：共检查 ${data.total || 0} 个，风险 ${risky} 个，`
        + `失效/损坏 ${invalid} 个，正常 ${data.clean_count || 0} 个。不启停服务、不修改注册表。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现未加引号路径、用户可写目录或可疑命令等服务配置问题（共检查 ${data.total || 0} 个）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const kind = item.kind === 'driver' ? '驱动' : '服务';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(item.name || '')}${item.display_name && item.display_name !== item.name ? ` · ${escapeHtml(item.display_name)}` : ''}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">${escapeHtml(kind)}${item.start_label ? ` · ${escapeHtml(item.start_label)}` : ''}</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.image_path || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadServiceAudit() {
    const box = $('#service-audit-list');
    const badge = $('#service-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读巡检服务/驱动配置…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('service_audit', 200, false);
      renderServiceAudit(data);
      return data;
    } catch (error) {
      renderServiceAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderHostsAudit(data) {
    const box = $('#hosts-audit-list');
    if (!box) return;
    if (!data || data.ok === false) {
      box.innerHTML = `<p class="panel-note">Hosts 检查失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    if (!data.present && (!data.severity || data.severity === 'none')) {
      box.innerHTML = `<p class="panel-note">未发现 hosts 文件：${escapeHtml(data.path || '')}</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', none: '未发现问题' };
    const label = labels[data.severity] || data.severity || '提示';
    const warn = data.severity && data.severity !== 'none';
    const reasons = Array.isArray(data.reasons) ? data.reasons : [];
    const reasonHtml = reasons.length
      ? `<ul class="panel-note">${reasons.map((reason) => `<li>${escapeHtml(reason)}</li>`).join('')}</ul>`
      : '';
    box.innerHTML = `<div class="guard-item">
      <div class="guard-item-head">
        <span class="guard-tag">${escapeHtml(label)}</span>
        <span class="grow">${escapeHtml(data.path || '')}</span>
        <span class="startup-badge${warn ? ' is-warn' : ''}">${Number(data.entries_count || 0)} 条映射</span>
      </div>
      <div class="guard-item-meta">外部 IP 映射 ${Number(data.external_mappings || 0)} 条，敏感域名重定向 ${Array.isArray(data.sensitive_redirects) ? data.sensitive_redirects.length : 0} 条，无效行 ${Number(data.invalid_count || 0)} 行</div>
      ${reasonHtml}
    </div>`;
  }

  async function loadHostsAudit() {
    const box = $('#hosts-audit-list');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 hosts 映射…</p>';
    try {
      const data = await callApi('hosts_audit');
      renderHostsAudit(data);
      return data;
    } catch (error) {
      renderHostsAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderTaskAudit(data) {
    const box = $('#task-audit-list');
    const badge = $('#task-audit-badge');
    const summary = $('#task-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">计划任务巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    const unreadable = Number(data.unreadable_count || 0);
    const hidden = Number(data.hidden_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险`
        : (invalid ? `${invalid} 个失效` : (unreadable ? `${unreadable} 项未检查` : '未发现问题'));
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `计划任务定义只读巡检：共检查 ${data.total || 0} 个，风险 ${risky} 个，`
        + `失效/损坏 ${invalid} 个，无权限读取/未检查 ${unreadable} 个，隐藏任务 ${hidden} 个，正常 ${data.clean_count || 0} 个。`
        + '不注册、不运行、不删除任务，不调用 schtasks。';
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现可疑命令、用户可写目录动作或失效项（共检查 ${data.total || 0} 个计划任务${unreadable ? `，${unreadable} 个因权限未能读取` : ''}）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const commandLine = [item.command || '', item.arguments || ''].filter(Boolean).join(' ').trim();
      const triggers = Array.isArray(item.triggers) ? item.triggers.join(', ') : '';
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(item.name || '')}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">${escapeHtml(item.user_id || '')}${item.run_level ? ` · ${escapeHtml(item.run_level)}` : ''}${item.hidden ? ' · 隐藏' : ''}${item.enabled === false ? ' · 已禁用' : ''}</span>
        </div>
        ${commandLine ? `<div class="guard-item-meta mono">${escapeHtml(commandLine)}</div>` : ''}
        ${triggers ? `<div class="guard-item-meta">触发器：${escapeHtml(triggers)}</div>` : ''}
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadTaskAudit() {
    const box = $('#task-audit-list');
    const badge = $('#task-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读解析计划任务定义…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('task_audit', 200, false);
      renderTaskAudit(data);
      return data;
    } catch (error) {
      renderTaskAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderHijackAudit(data) {
    const box = $('#hijack-audit-list');
    const badge = $('#hijack-audit-badge');
    const summary = $('#hijack-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">启动劫持巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `注册表启动劫持只读巡检：共检查 ${data.total || 0} 项，风险 ${risky} 项，`
        + `失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改注册表、不加载 DLL、不执行命令。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现 IFEO/Winlogon/AppInit_DLLs/AutoRun 等启动劫持（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(item.kind_label || item.kind || '')}${item.name ? ` · ${escapeHtml(item.name)}` : ''}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadHijackAudit() {
    const box = $('#hijack-audit-list');
    const badge = $('#hijack-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查启动劫持注册表位置…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('startup_hijack_audit', 200, false);
      renderHijackAudit(data);
      return data;
    } catch (error) {
      renderHijackAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderAssocAudit(data) {
    const box = $('#assoc-audit-list');
    const badge = $('#assoc-audit-badge');
    const summary = $('#assoc-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">文件关联巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `文件关联只读巡检：共检查 ${data.total || 0} 项，风险 ${risky} 项，`
        + `失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改注册表、不执行命令。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现文件关联打开命令被篡改或指向可疑目录（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(item.kind_label || item.kind || '')} · ${escapeHtml(item.name || '')}${item.hive ? ` (${escapeHtml(item.hive)})` : ''}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadAssocAudit() {
    const box = $('#assoc-audit-list');
    const badge = $('#assoc-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查文件关联注册表…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('assoc_audit', 200, false);
      renderAssocAudit(data);
      return data;
    } catch (error) {
      renderAssocAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderNetcfgAudit(data) {
    const box = $('#netcfg-audit-list');
    const badge = $('#netcfg-audit-badge');
    const summary = $('#netcfg-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">网络配置巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `网络配置只读巡检：共检查 ${data.total || 0} 项，风险 ${risky} 项，`
        + `失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改代理或网络配置、不加载 DLL、不发网络请求。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现远程/用户可写 PAC、WinHTTP 外部/SOCKS 代理或异常 Winsock LSP（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const headline = item.kind === 'proxy'
        ? `${item.kind_label || ''}${item.proxy_enable ? '（已启用）' : '（未启用）'}`
        : (item.kind === 'winhttp'
          ? `${item.kind_label || ''}${item.target ? ` · ${item.target}` : '（直连/未配置）'}`
          : `${item.kind_label || ''}${item.dll ? ` · ${item.dll}` : ''}`);
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(headline)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadNetcfgAudit() {
    const box = $('#netcfg-audit-list');
    const badge = $('#netcfg-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查代理/PAC、WinHTTP 代理与 Winsock LSP…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('network_config_audit', 200, false, true);
      renderNetcfgAudit(data);
      await loadNetcfgHistory();
      return data;
    } catch (error) {
      renderNetcfgAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderNetcfgHistory(data) {
    const box = $('#netcfg-history-list');
    const badge = $('#netcfg-history-badge');
    const summary = $('#netcfg-history-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">变更记录读取失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    if (badge) {
      badge.textContent = items.length ? `${data.total || items.length} 条变更` : (data.initialized ? '暂无变更' : '未建立基线');
      badge.classList.toggle('is-warn', items.some((item) => item.risky || item.risk_severity === 'high' || item.risk_severity === 'critical'));
    }
    if (summary) {
      summary.textContent = data.initialized
        ? `网络配置变更记录：共 ${data.total || 0} 条，基线 ${data.baseline_at || '未知'}，最近巡检 ${data.last_checked_at || '未知'}。变更者优先来自 Windows 安全日志 4657 / Sysmon 13，未检测到时明确标注未归因。`
        : '尚未建立网络配置基线；点击「检查网络配置」会自动建立基线并开始记录后续变更。';
    }
    if (!items.length) {
      box.innerHTML = '<p class="panel-note">暂无变更记录。每次点击「检查网络配置」会对比上次快照，发现代理/PAC/LSP/NSP/代理环境变量/WinHTTP/DNS/NRPT/默认路由/网关 ARP/hosts 变化时自动写入历史。</p>';
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', none: '提示' };
    box.innerHTML = items.map((entry) => {
      const label = labels[entry.risk_severity] || entry.risk_severity || '提示';
      const warn = entry.risky || entry.risk_severity === 'high' || entry.risk_severity === 'critical';
      const changedBy = entry.changed_by || {};
      const actor = changedBy.attributed
        ? `${changedBy.display || '已归因'}（${changedBy.source_label || changedBy.source || '审核日志'}）`
        : `未归因（${changedBy.note || '未检测到注册表审核事件'}）`;
      const lines = (Array.isArray(entry.changes) ? entry.changes : []).slice(0, 8).map((change) =>
        `<div class="guard-item-meta mono">${escapeHtml(change.category_label || change.category || '')} · ${escapeHtml(change.summary || '')}</div>`).join('');
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(entry.detected_at || '')} · ${escapeHtml(entry.summary || '')}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">变更记录</span>
        </div>
        ${lines}
        <div class="guard-item-meta">变更者：${escapeHtml(actor)}</div>
        <div class="guard-item-meta">巡检账户：${escapeHtml(entry.observed_by || '')}（仅记录巡检执行者，不等同于变更者）</div>
      </div>`;
    }).join('');
  }

  async function loadNetcfgHistory() {
    const box = $('#netcfg-history-list');
    const badge = $('#netcfg-history-badge');
    if (box && !box.querySelector('.guard-item')) box.innerHTML = '<p class="panel-note">正在读取网络配置变更记录…</p>';
    if (badge) { badge.textContent = '读取中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('network_change_history', 50);
      renderNetcfgHistory(data);
      return data;
    } catch (error) {
      renderNetcfgHistory({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderPersistenceAudit(data) {
    const box = $('#persist-audit-list');
    const badge = $('#persist-audit-badge');
    const summary = $('#persist-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">持久化巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `持久化只读巡检：共检查 ${data.total || 0} 项，风险 ${risky} 项，`
        + `失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改注册表、不加载 DLL、不执行命令。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现 LSA 包、凭据提供程序或打印驱动指向可疑位置（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const headline = `${item.kind_label || item.kind || ''} · ${item.name || ''}${item.package ? ` · ${item.package}` : ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(headline)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.target || item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadPersistenceAudit() {
    const box = $('#persist-audit-list');
    const badge = $('#persist-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 LSA/凭据提供程序/打印驱动…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('persistence_audit', 200, false);
      renderPersistenceAudit(data);
      return data;
    } catch (error) {
      renderPersistenceAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderBaselineAudit(data) {
    const box = $('#baseline-audit-list');
    const badge = $('#baseline-audit-badge');
    const summary = $('#baseline-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">安全基线巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 项待加固` : (invalid ? `${invalid} 个失效` : '基线正常');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `安全基线只读巡检：共检查 ${data.total || 0} 项，待加固 ${risky} 项，`
        + `失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改任何系统设置，按建议手动加固。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现需要加固的安全基线项（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(item.kind_label || item.kind || '')} · ${escapeHtml(item.name || '')} = ${escapeHtml(item.value || '')}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
        ${item.advice ? `<div class="guard-item-meta">建议：${escapeHtml(item.advice)}</div>` : ''}
      </div>`;
    }).join('');
  }

  async function loadBaselineAudit() {
    const box = $('#baseline-audit-list');
    const badge = $('#baseline-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查系统安全基线…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('baseline_audit', 200, false);
      renderBaselineAudit(data);
      return data;
    } catch (error) {
      renderBaselineAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderWmiAudit(data) {
    const box = $('#wmi-audit-list');
    const badge = $('#wmi-audit-badge');
    const summary = $('#wmi-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">WMI 事件订阅巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `WMI 事件订阅只读巡检：共检查 ${data.total || 0} 项（过滤器 ${data.filters_count || 0} / 消费者 ${data.consumers_count || 0} / 绑定 ${data.bindings_count || 0}），风险 ${risky} 项，失效 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改/删除订阅、不执行消费者命令或脚本。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现非内置 WMI 事件订阅或高风险消费者（共检查 ${data.total || 0} 项；Windows 内置 SCM 事件日志订阅视为正常）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}${item.consumer_class ? ` (${item.consumer_class})` : ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadWmiAudit() {
    const box = $('#wmi-audit-list');
    const badge = $('#wmi-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读查询 WMI 事件订阅（root/subscription）…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('wmi_audit', 200, false);
      renderWmiAudit(data);
      return data;
    } catch (error) {
      renderWmiAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderPathAudit(data) {
    const box = $('#path-audit-list');
    const badge = $('#path-audit-badge');
    const summary = $('#path-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">PATH/环境变量巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `PATH/环境变量只读巡检：共检查 ${data.total || 0} 项，风险 ${risky} 项，失效 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改注册表或环境变量、不执行命令。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现 PATH、关键环境变量或 App Paths 存在劫持风险（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}${item.scope ? ` (${item.scope === 'system' ? '系统' : '用户'})` : ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadPathAudit() {
    const box = $('#path-audit-list');
    const badge = $('#path-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 PATH、环境变量与 App Paths…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('path_audit', 200, false);
      renderPathAudit(data);
      return data;
    } catch (error) {
      renderPathAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderDnsAudit(data) {
    const box = $('#dns-audit-list');
    const badge = $('#dns-audit-badge');
    const summary = $('#dns-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">DNS/NRPT 巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `DNS/NRPT/DoH 只读巡检：共检查 ${data.total || 0} 项（网卡 ${data.interfaces_count || 0} / NRPT ${data.nrpt_count || 0} / 浏览器 DoH ${data.browser_doh_count || 0}），风险 ${risky} 项，失效 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改注册表或浏览器设置、不发起 DNS/网络请求。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现回环 DNS、全局/组策略 DNS 覆盖、可疑 NRPT 规则或外部浏览器 DoH 配置（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadDnsAudit() {
    const box = $('#dns-audit-list');
    const badge = $('#dns-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 DNS、NRPT 与浏览器安全 DNS…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('dns_audit', 200, false);
      renderDnsAudit(data);
      return data;
    } catch (error) {
      renderDnsAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderRouteAudit(data) {
    const box = $('#route-audit-list');
    const badge = $('#route-audit-badge');
    const summary = $('#route-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">默认路由/ARP 巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `默认路由/ARP 只读巡检：共检查 ${data.total || 0} 项（默认路由 ${data.routes_count || 0} / 邻居 ${data.neighbors_count || 0} / 接口地址 ${data.addresses_count || 0}），风险 ${risky} 项，失效 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改路由表、不发送 ARP 请求、不加载驱动。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现异常默认路由或网关 ARP 冲突线索（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadRouteAudit() {
    const box = $('#route-audit-list');
    const badge = $('#route-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读查询默认路由、接口地址与 ARP 邻居缓存…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('route_audit', 200, false);
      renderRouteAudit(data);
      return data;
    } catch (error) {
      renderRouteAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderStartupRiskAudit(data) {
    const box = $('#startup-risk-list');
    const badge = $('#startup-risk-badge');
    const summary = $('#startup-risk-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">启动项风险巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `启动项风险只读巡检：共检查 ${data.total || 0} 项（注册表 ${data.run_key_count || 0} / 启动目录 ${data.startup_folder_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改或禁用启动项、不执行命令、不加载 DLL。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现可疑启动项（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadStartupRiskAudit() {
    const box = $('#startup-risk-list');
    const badge = $('#startup-risk-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查注册表 Run/RunOnce 与启动目录项…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('startup_risk_audit', 200, false);
      renderStartupRiskAudit(data);
      return data;
    } catch (error) {
      renderStartupRiskAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderBrowserAudit(data) {
    const box = $('#browser-audit-list');
    const badge = $('#browser-audit-badge');
    const summary = $('#browser-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">浏览器策略/扩展巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `浏览器策略/扩展只读巡检：共检查 ${data.total || 0} 项（策略 ${data.policy_count || 0} / 扩展 ${data.extension_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改浏览器设置、不联网、不执行扩展代码。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现浏览器策略强制主页/扩展/代理或可疑扩展（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadBrowserAudit() {
    const box = $('#browser-audit-list');
    const badge = $('#browser-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 Edge/Chrome 策略与扩展配置…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('browser_audit', 200, false);
      renderBrowserAudit(data);
      return data;
    } catch (error) {
      renderBrowserAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderShellexAudit(data) {
    const box = $('#shellex-audit-list');
    const badge = $('#shellex-audit-badge');
    const summary = $('#shellex-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">Shell 扩展/BHO 劫持巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `Shell 扩展/BHO 劫持只读巡检：共检查 ${data.total || 0} 项（处理程序/钩子 ${data.handler_count || 0} / ShellExecuteHooks 与 BHO ${data.hook_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不加载 DLL、不修改注册表。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现 Shell 扩展/BHO 劫持线索（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const aggregate = item.clsid_count ? `（聚合 ${item.clsid_count} 个 CLSID）` : '';
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}${aggregate}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadShellexAudit() {
    const box = $('#shellex-audit-list');
    const badge = $('#shellex-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 Shell 扩展、ShellExecuteHooks 与 BHO 注册项…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('shellex_audit', 200, false);
      renderShellexAudit(data);
      return data;
    } catch (error) {
      renderShellexAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderSmbAudit(data) {
    const box = $('#smb-audit-list');
    const badge = $('#smb-audit-badge');
    const summary = $('#smb-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">SMB 共享与安全设置巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `SMB 共享与安全设置只读巡检：共检查 ${data.total || 0} 项（共享 ${data.share_count || 0} 个：自定义 ${data.custom_share_count || 0} / 内置 ${data.special_share_count || 0}；设置 ${data.setting_count || 0} 项），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改共享/ACL/注册表、不连接远端共享。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现 SMB 共享暴露或安全设置风险（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadSmbAudit() {
    const box = $('#smb-audit-list');
    const badge = $('#smb-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 SMB 共享与 SMB/LSA 安全设置…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('smb_audit', 200, false);
      renderSmbAudit(data);
      return data;
    } catch (error) {
      renderSmbAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderComAudit(data) {
    const box = $('#com-audit-list');
    const badge = $('#com-audit-badge');
    const summary = $('#com-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">COM 劫持巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `COM 服务器注册只读巡检：共检查 ${data.total || 0} 项（按服务器路径/HKLM 对应项聚合），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改注册表、不加载 DLL、不实例化 COM、不执行命令。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现 HKCU 覆盖 HKLM 的 COM 劫持或可疑 COM 服务器（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium' || item.severity === 'low';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadComAudit() {
    const box = $('#com-audit-list');
    const badge = $('#com-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查当前用户 COM 注册与 HKLM 对应项…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('com_hijack_audit', 200, false);
      renderComAudit(data);
      return data;
    } catch (error) {
      renderComAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderFirewallAudit(data) {
    const box = $('#fw-audit-list');
    const badge = $('#fw-audit-badge');
    const summary = $('#fw-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">防火墙/端口转发巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `防火墙/端口转发只读巡检：共检查 ${data.total || 0} 项（规则 ${data.rule_count || 0} / 端口转发 ${data.portproxy_count || 0}；已启用入站允许 ${data.active_inbound_allow_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不调用 netsh、不修改或删除规则、不探测端口。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现高风险入站规则或端口转发配置（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium' || item.severity === 'low';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      const advice = item.advice ? `<div class="guard-item-meta">建议：${escapeHtml(item.advice)}</div>` : '';
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
        ${advice}
      </div>`;
    }).join('');
  }

  async function loadFirewallAudit() {
    const box = $('#fw-audit-list');
    const badge = $('#fw-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查防火墙入站规则与 PortProxy 端口转发…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('firewall_audit', 200, false);
      renderFirewallAudit(data);
      return data;
    } catch (error) {
      renderFirewallAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderPsAudit(data) {
    const box = $('#ps-audit-list');
    const badge = $('#ps-audit-badge');
    const summary = $('#ps-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">PowerShell 配置巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `PowerShell 配置只读巡检：共检查 ${data.total || 0} 项（配置文件 ${data.profile_count || 0} / 日志策略 ${data.logging_count || 0} / 执行策略 ${data.execution_policy_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不运行脚本、不修改配置、不加载 PowerShell 引擎。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现 PowerShell 配置文件恶意指标、日志策略禁用或弱执行策略（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium' || item.severity === 'low';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadPsAudit() {
    const box = $('#ps-audit-list');
    const badge = $('#ps-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 PowerShell 配置文件与策略…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('ps_audit', 200, false);
      renderPsAudit(data);
      return data;
    } catch (error) {
      renderPsAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderLogonAutostartAudit(data) {
    const box = $('#la-audit-list');
    const badge = $('#la-audit-badge');
    const summary = $('#la-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">登录自动执行点巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `登录自动执行点只读巡检：共检查 ${data.total || 0} 项（Active Setup ${data.active_setup_count || 0} / 屏幕保护程序 ${data.screensaver_count || 0} / 组策略脚本 ${data.gpo_script_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不执行命令、不修改注册表或文件。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现 Active Setup 劫持、异常屏幕保护程序或可疑组策略登录/启动脚本（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium' || item.severity === 'low';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadLogonAutostartAudit() {
    const box = $('#la-audit-list');
    const badge = $('#la-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 Active Setup、屏幕保护程序与组策略登录/启动脚本…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('logon_autostart_audit', 200, false);
      renderLogonAutostartAudit(data);
      return data;
    } catch (error) {
      renderLogonAutostartAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderAppCompatAudit(data) {
    const box = $('#ac-audit-list');
    const badge = $('#ac-audit-badge');
    const summary = $('#ac-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">应用兼容性巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `应用兼容性垫片只读巡检：共检查 ${data.total || 0} 项（数据库 ${data.sdb_count || 0} / 垫片引用 ${data.custom_shim_count || 0} / 兼容层 ${data.compat_layer_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不加载 SDB、不修改注册表。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现 HKCU 自定义垫片、异常兼容性数据库路径或可疑兼容层设置（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium' || item.severity === 'low';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadAppCompatAudit() {
    const box = $('#ac-audit-list');
    const badge = $('#ac-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查应用兼容性数据库、垫片引用与兼容层设置…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('appcompat_audit', 200, false);
      renderAppCompatAudit(data);
      return data;
    } catch (error) {
      renderAppCompatAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderSvchostAudit(data) {
    const box = $('#sh-audit-list');
    const badge = $('#sh-audit-badge');
    const summary = $('#sh-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">svchost 服务巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `svchost 托管服务只读巡检：共检查 ${data.total || 0} 项（ServiceDll ${data.service_dll_count || 0} / 宿主服务组配置 ${data.svchost_host_count || 0} / 组成员 ${data.svchost_member_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不加载 DLL、不启停服务。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现 ServiceDll 指向异常目录、服务组缺失或成员托管异常（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium' || item.severity === 'low';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadSvchostAudit() {
    const box = $('#sh-audit-list');
    const badge = $('#sh-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 svchost 托管服务 ServiceDll 与服务组成员清单…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('svchost_audit', 200, false);
      renderSvchostAudit(data);
      return data;
    } catch (error) {
      renderSvchostAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderPendingOpsAudit(data) {
    const box = $('#po-audit-list');
    const badge = $('#po-audit-badge');
    const summary = $('#po-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">待重启文件操作巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `待重启文件操作只读巡检：共 ${data.entry_count || 0} 个队列条目（待删除聚合 ${data.pending_delete_count || 0} 项 / 待移动 ${data.pending_rename_count || 0} 项），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改/清空队列。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">待重启文件队列为空，或未发现高风险删除/替换组合（共 ${data.entry_count || 0} 个条目）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium' || item.severity === 'low';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadPendingOpsAudit() {
    const box = $('#po-audit-list');
    const badge = $('#po-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查待重启文件删除/移动队列…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('pending_ops_audit', 200, false);
      renderPendingOpsAudit(data);
      return data;
    } catch (error) {
      renderPendingOpsAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderFirefoxAudit(data) {
    const box = $('#ff-audit-list');
    const badge = $('#ff-audit-badge');
    const summary = $('#ff-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">Firefox 巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `Firefox 策略与配置只读巡检：共检查 ${data.total || 0} 项（策略 ${data.policy_count || 0} / 配置目录 ${data.profile_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改配置、不启动浏览器。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未检测到 Firefox 或未发现策略/配置劫持指标（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium' || item.severity === 'low';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadFirefoxAudit() {
    const box = $('#ff-audit-list');
    const badge = $('#ff-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 Firefox 策略与配置目录…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('firefox_audit', 200, false);
      renderFirefoxAudit(data);
      return data;
    } catch (error) {
      renderFirefoxAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderCredentialAudit(data) {
    const box = $('#cred-audit-list');
    const badge = $('#cred-audit-badge');
    const summary = $('#cred-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">凭据暴露面巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `凭据暴露面只读巡检：共检查 ${data.total || 0} 项（自动登录 ${data.autologon_count || 0} / WDigest ${data.wdigest_count || 0} / 无人值守残留 ${data.unattend_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。报告与界面不回显任何口令原文。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现自动登录明文口令、WDigest 明文缓存或无人值守残留凭据（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium' || item.severity === 'low';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadCredentialAudit() {
    const box = $('#cred-audit-list');
    const badge = $('#cred-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查自动登录、WDigest 与无人值守残留凭据…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('credential_audit', 200, false);
      renderCredentialAudit(data);
      return data;
    } catch (error) {
      renderCredentialAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderRemoteAccessAudit(data) {
    const box = $('#ra-audit-list');
    const badge = $('#ra-audit-badge');
    const summary = $('#ra-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">远程访问与 OpenSSH 巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `远程访问与 OpenSSH 只读巡检：共检查 ${data.total || 0} 项（RDP ${data.rdp_count || 0} / 远程服务 ${data.remote_service_count || 0} / sshd_config ${data.sshd_config_count || 0} / 授权公钥 ${data.authorized_key_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改配置、不启停服务、不连接远程主机。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现远程访问或 OpenSSH 配置风险（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium' || item.severity === 'low';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadRemoteAccessAudit() {
    const box = $('#ra-audit-list');
    const badge = $('#ra-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 RDP/远程服务与 OpenSSH 配置…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('remote_access_audit', 200, false);
      renderRemoteAccessAudit(data);
      return data;
    } catch (error) {
      renderRemoteAccessAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderNativeMessagingAudit(data) {
    const box = $('#nm-audit-list');
    const badge = $('#nm-audit-badge');
    const summary = $('#nm-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">本机消息宿主巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `浏览器本机消息宿主只读巡检：共检查 ${data.total || 0} 项（按宿主与清单聚合），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改注册表或清单、不执行宿主程序、不启动浏览器、不联网。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现本机消息宿主风险项（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium' || item.severity === 'low';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const browsers = Array.isArray(item.browsers) ? item.browsers.join('/') : (item.browser || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}（${item.hive || ''}${browsers ? ' ' + browsers : ''}）`;
      const origins = Array.isArray(item.origins) && item.origins.length ? item.origins.slice(0, 6).join('；') : '';
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.manifest_path || item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        ${origins ? `<div class="guard-item-meta mono">允许来源：${escapeHtml(origins)}</div>` : ''}
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadNativeMessagingAudit() {
    const box = $('#nm-audit-list');
    const badge = $('#nm-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查浏览器 NativeMessagingHosts 注册与清单…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('native_messaging_audit', 200, false);
      renderNativeMessagingAudit(data);
      return data;
    } catch (error) {
      renderNativeMessagingAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderCertAudit(data) {
    const box = $('#cert-audit-list');
    const badge = $('#cert-audit-badge');
    const summary = $('#cert-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">受信任根证书巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `受信任根证书只读巡检：共检查 ${data.total || 0} 项（本机 ${data.machine_count || 0} / 当前用户 ${data.user_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不导入/导出/删除证书、不修改信任库、不发起网络请求。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现可疑受信任根证书（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadCertAudit() {
    const box = $('#cert-audit-list');
    const badge = $('#cert-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查本机/当前用户受信任根证书…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('cert_audit', 200, false);
      renderCertAudit(data);
      return data;
    } catch (error) {
      renderCertAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderOfficeAudit(data) {
    const box = $('#office-audit-list');
    const badge = $('#office-audit-badge');
    const summary = $('#office-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">Office 宏/加载项巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `Office 宏/受信任位置/加载项只读巡检：共检查 ${data.total || 0} 项（宏设置 ${data.setting_count || 0} / 受信任位置 ${data.trusted_location_count || 0} / 加载项 ${data.addin_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改 Office 设置、不注册/卸载加载项、不执行宏、不加载 DLL。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现 Office 宏/受信任位置/加载项风险（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadOfficeAudit() {
    const box = $('#office-audit-list');
    const badge = $('#office-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 Office 宏安全设置、受信任位置与加载项…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('office_audit', 200, false);
      renderOfficeAudit(data);
      return data;
    } catch (error) {
      renderOfficeAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderDriverAudit(data) {
    const box = $('#driver-audit-list');
    const badge = $('#driver-audit-badge');
    const summary = $('#driver-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">驱动服务巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `驱动服务只读巡检：共检查 ${data.total || 0} 项（内核驱动 ${data.kernel_driver_count || 0} / 文件系统驱动 ${data.filesystem_driver_count || 0} / 识别器驱动 ${data.recognizer_driver_count || 0}），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不加载或卸载驱动、不启动服务、不修改注册表。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现驱动服务路径或启动配置风险（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const display = item.display_name ? `（${item.display_name}）` : '';
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}${display}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadDriverAudit() {
    const box = $('#driver-audit-list');
    const badge = $('#driver-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查内核/文件系统驱动服务注册表配置…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('driver_audit', 200, false);
      renderDriverAudit(data);
      return data;
    } catch (error) {
      renderDriverAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderInjectionAudit(data) {
    const box = $('#injection-audit-list');
    const badge = $('#injection-audit-badge');
    const summary = $('#injection-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">注入与调试配置巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `注入与调试配置只读巡检：共检查 ${data.total || 0} 项（AppCertDlls / AeDebug / WER LocalDumps / BootExecute），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改注册表、不加载 DLL、不执行调试器、不触发崩溃转储。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现注入或崩溃调试配置风险（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadInjectionAudit() {
    const box = $('#injection-audit-list');
    const badge = $('#injection-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 AppCertDlls、AeDebug、WER LocalDumps 与 BootExecute…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('injection_audit', 200, false);
      renderInjectionAudit(data);
      return data;
    } catch (error) {
      renderInjectionAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderUacAudit(data) {
    const box = $('#uac-audit-list');
    const badge = $('#uac-audit-badge');
    const summary = $('#uac-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">UAC 与辅助功能巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : '未发现问题');
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      summary.textContent = `UAC 提权与辅助功能只读巡检：共检查 ${data.total || 0} 项（Shell 命令覆盖 ${data.uac_override_count || 0} 项 / 辅助功能程序 ${data.accessibility_binary_count || 0} 个），风险 ${risky} 项，失效/损坏 ${invalid} 项，正常 ${data.clean_count || 0} 项。不修改注册表、不替换或删除文件、不执行命令。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现 UAC/Shell 命令覆盖或辅助功能程序异常（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = Array.isArray(item.reasons) ? item.reasons.join('；') : (item.risk_reason || '');
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
      </div>`;
    }).join('');
  }

  async function loadUacAudit() {
    const box = $('#uac-audit-list');
    const badge = $('#uac-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查 UAC/Shell 命令覆盖与辅助功能系统程序签名…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('uac_audit', 200, false);
      renderUacAudit(data);
      return data;
    } catch (error) {
      renderUacAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  function renderNetworkStackAudit(data) {
    const box = $('#network-stack-audit-list');
    const badge = $('#network-stack-audit-badge');
    const summary = $('#network-stack-audit-summary');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) { badge.textContent = '读取失败'; badge.classList.remove('is-warn'); }
      box.innerHTML = `<p class="panel-note">网络协议栈与提供程序巡检失败：${escapeHtml((data && data.error) || '未知错误')}</p>`;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const risky = Number(data.risky_count || 0);
    const invalid = Number(data.invalid_count || 0);
    const low = Number(data.low_count || 0);
    const kc = data.kind_counts || {};
    if (badge) {
      badge.textContent = risky ? `${risky} 个风险` : (invalid ? `${invalid} 个失效` : (low ? `${low} 个提示` : '未发现问题'));
      badge.classList.toggle('is-warn', risky > 0);
    }
    if (summary) {
      const llmnrMdns = Number(kc.llmnr || 0) + Number(kc.mdns || 0);
      const netbios = Number(kc.netbios || 0) + Number(kc.netbt_global || 0);
      summary.textContent = `网络协议栈与提供程序只读巡检：共检查 ${data.total || 0} 项（LLMNR/mDNS ${llmnrMdns} 项、NetBIOS 与 NetBT ${netbios} 项、IPv6 过渡 ${Number(kc.ipv6_transition || 0)} 项、网络提供程序 ${Number(kc.network_provider || 0)} 个、Netsh 辅助 DLL ${Number(kc.netsh_helper || 0)} 个），风险 ${risky} 项，失效 ${invalid} 项，低危 ${low} 项，正常 ${data.clean_count || 0} 项。不修改注册表或网络设置、不加载 DLL、不执行 netsh 或任何命令、不发起网络请求。`;
    }
    if (!items.length) {
      box.innerHTML = `<p class="panel-note">未发现网络协议栈或网络提供程序风险（共检查 ${data.total || 0} 项）。</p>`;
      return;
    }
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', invalid: '失效/损坏', none: '正常' };
    box.innerHTML = items.map((item) => {
      const label = labels[item.severity] || item.severity || '提示';
      const warn = item.severity === 'critical' || item.severity === 'high' || item.severity === 'medium';
      const reasons = item.risk_reason || (Array.isArray(item.reasons) ? item.reasons.join('；') : '');
      const advice = item.advice ? `建议：${item.advice}` : '';
      const head = `${item.kind_label || item.kind || ''} · ${item.name || ''}`;
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(head)}</span>
          <span class="startup-badge${warn ? ' is-warn' : ''}">只读</span>
        </div>
        <div class="guard-item-meta mono">${escapeHtml(item.location || '')}</div>
        <div class="guard-item-meta mono">${escapeHtml(item.value || '')}</div>
        <div class="guard-item-meta">${escapeHtml(reasons)}</div>
        ${advice ? `<div class="guard-item-meta">${escapeHtml(advice)}</div>` : ''}
      </div>`;
    }).join('');
  }

  async function loadNetworkStackAudit() {
    const box = $('#network-stack-audit-list');
    const badge = $('#network-stack-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在只读检查网络协议栈、网络提供程序与 Netsh 辅助 DLL…</p>';
    if (badge) { badge.textContent = '巡检中'; badge.classList.remove('is-warn'); }
    try {
      const data = await callApi('network_stack_audit', 200, false);
      renderNetworkStackAudit(data);
      return data;
    } catch (error) {
      renderNetworkStackAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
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
      const threatItems = Array.isArray(row.threats) ? row.threats : [];
      const threatChips = threatItems.slice(0, 3).map((item) => {
        const suspicious = item.verdict === 'suspicious';
        const kind = suspicious ? '可疑' : '恶意';
        const path = String(item.path || '');
        const name = basename(path) || path || '未知文件';
        const reasons = Array.isArray(item.reasons) ? item.reasons.filter(Boolean).join('；') : '';
        const tip = [path, reasons].filter(Boolean).join('\n');
        return `<span class="history-threat${suspicious ? ' is-suspicious' : ''}" title="${escapeHtml(tip)}"><b>${kind}</b>${escapeHtml(name)}</span>`;
      }).join('');
      const hiddenThreats = Math.max(0, threats - threatItems.length);
      const threatMore = hiddenThreats > 0
        ? `<span class="history-threat-more" title="${threatItems.length ? `历史记录只保留前 ${threatItems.length} 项威胁摘要` : '这条旧记录没有保存威胁文件名'}">${threatItems.length ? `另有 ${hiddenThreats} 项` : `共 ${threats} 项威胁（旧记录无摘要）`}</span>`
        : '';
      const threatsBlock = threatChips || threatMore
        ? `<div class="history-threats">${threatChips}${threatMore}</div>` : '';
      const hasSpec = Boolean(row.spec && typeof row.spec === 'object');
      const disabled = hasSpec ? '' : ' disabled';
      const actionTitle = hasSpec
        ? ''
        : ' title="旧记录未保存完整扫描参数；0.52.0 起的新扫描支持复用"';
      const actions = `<div class="history-actions">`
        + `<button class="btn btn-secondary btn-sm" type="button" data-history-rerun="${escapeHtml(row.id)}"${disabled}`
        + `${hasSpec ? ' title="按这条历史的模式、目标、引擎、强度与深度立即重新扫描"' : actionTitle}>再次扫描</button>`
        + `<button class="btn btn-ghost btn-sm" type="button" data-history-plan="${escapeHtml(row.id)}"${disabled}`
        + `${hasSpec ? ' title="把这条历史的配置带入扫描页并保存为命名扫描方案"' : actionTitle}>存为方案</button>`
        + `<button class="btn btn-ghost btn-sm" type="button" data-history-remove="${escapeHtml(row.id)}"`
        + ` title="只移除这一条扫描历史摘要，不删除扫描日志文件">移除</button>`
        + '</div>';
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
        ${threatsBlock}
        ${actions}
      </div>`;
    }).join('');
  }

  function findHistorySpec(id) {
    const row = scheduleHistory.find((item) => String(item.id) === String(id));
    if (!row) { toast('扫描历史不存在（可能已被清空）'); return null; }
    if (!row.spec || typeof row.spec !== 'object') {
      toast('这条旧记录未保存完整扫描参数，无法复用');
      return null;
    }
    return row;
  }

  async function rerunHistoryScan(id) {
    if (state.scanning) { toast('扫描正在进行中，请先等待或停止当前扫描'); return; }
    const row = findHistorySpec(id);
    if (!row) return;
    const applied = await applyScanSpec(row.spec, { quiet: true });
    if (!applied) return;
    if (state.panel) closePanel();
    await startScan();
  }

  async function saveHistoryAsPlan(id) {
    if (state.scanning) { toast('扫描正在进行中，无法保存扫描方案'); return; }
    const row = findHistorySpec(id);
    if (!row) return;
    const applied = await applyScanSpec(row.spec, { quiet: true });
    if (!applied) return;
    if (state.panel) closePanel();
    const rawTime = String(row.finished_at || row.started_at || '').trim();
    const compact = rawTime.replace(/^20\d\d-/, '').replace(/[-:]/g, '').replace(/\s+/g, ' ').slice(0, 11);
    const label = String(row.profile_label || PLAN_INTENSITIES[row.spec.profile] || '扫描');
    const prefill = `${label}配置${compact ? ` ${compact}` : ''}`.slice(0, 40);
    if (openPlanForm({ prefill })) toast('已带入历史扫描配置，确认名称后保存为方案');
  }

  async function addSchedule() {
    const name = ($('#schedule-name') && $('#schedule-name').value.trim()) || '';
    const kind = ($('#schedule-kind') && $('#schedule-kind').value) || 'daily';
    const time = ($('#schedule-time') && $('#schedule-time').value) || '09:00';
    const selected = ($('#schedule-mode') && $('#schedule-mode').value) || 'quick';
    const boundPlanId = selected.startsWith('plan:') ? selected.slice(5) : '';
    const boundPlan = boundPlanId ? schedulePlans.find((plan) => String(plan.id) === boundPlanId) : null;
    if (boundPlanId && !boundPlan) {
      toast('所选扫描方案不存在（可能已被删除），请刷新后重试');
      return;
    }
    const mode = boundPlanId ? (boundPlan.mode || 'quick') : selected;
    const weekdays = kind === 'weekly'
      ? $$('#schedule-weekdays input:checked').map((input) => Number(input.value))
      : [];
    const targets = !boundPlanId && mode === 'custom'
      ? (($('#schedule-targets') && $('#schedule-targets').value) || '')
        .split(/[;\n]+/).map((item) => item.trim()).filter(Boolean)
      : [];
    if (!boundPlanId && mode === 'custom' && !targets.length) {
      toast('「指定目录」模式至少填一个路径');
      return;
    }
    try {
      const payload = { name, kind, time, mode, weekdays, targets };
      if (boundPlanId) payload.plan_id = boundPlanId;
      const response = await callApi('schedule_add', payload);
      if (!response || response.ok === false) throw new Error((response && response.error) || '添加失败');
      if ($('#schedule-name')) {
        $('#schedule-name').value = '';
        $('#schedule-name').placeholder = '计划名称（例如：每天下班前快扫）';
      }
      toast(boundPlan ? `计划已添加，将按方案「${boundPlan.name}」扫描` : '计划已添加');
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

  async function removeHistoryEntry(id) {
    const row = scheduleHistory.find((item) => String(item.id) === String(id));
    if (!row) { toast('扫描历史不存在（可能已被移除）'); return; }
    if (!await uiConfirm('移除扫描历史', '只移除这一条扫描历史摘要？扫描日志文件不会被删除。', '移除', true)) return;
    try {
      const response = await callApi('scan_history_remove', String(id));
      if (!response || response.ok === false) throw new Error((response && response.error) || '移除失败');
      if (!response.removed) { toast('这条扫描历史已不存在'); await loadSchedule(); return; }
      toast('已移除该条扫描历史');
      await loadSchedule();
    } catch (error) {
      toast(`移除失败：${error.message}`);
    }
  }

  /* ---------------------------------------------------------------- 主动防御（R3） */
  let guardTimer = null;
  let guardRulesLoaded = false;
  let guardControlsSynced = false;
  let guardSnapshot = { details_pending: true };
  let guardRefreshId = 0;
  let defensePostureAt = 0;
  let guardLoading = false;
  let guardStarting = false;
  let guardStopping = false;
  let apiDefenseLoaded = false;
  let apiDefenseDirty = false;
  let apiDefenseCatalogKey = '';
  let apiDecisionsLoaded = false;
  let apiDecisionsAt = 0;
  let r0FileTimer = null;
  let r0FileSnapshot = null;
  let r0FileRead = null;
  let r0FileAction = null;
  let r0FileActionError = '';

  const GUARD_KIND_LABELS = {
    file: '文件', process: '进程', autostart: '自启动', registry: '注册表',
    browser: '浏览器', service: '服务', task: '计划任务', self: '自我保护',
    memory: '内存', system: '系统', prompt: '询问', api: 'API 防御',
  };
  const GUARD_ACTION_LABELS = {
    observed: '观察', quarantined: '已隔离', partial: '部分隔离', suspended: '已挂起',
    repaired: '已清毒修复',
    terminated: '已终止', cleared: '已清除', removed: '已删除', restored: '已还原', blocked: '已阻止',
    failed: '失败', allowed: '已放行', ask: '待处置', started: '启动', stopped: '停止',
    error: '错误', waiting: '等待', overflow: '溢出重扫', monitoring: '开始监控',
    memory_policy: '策略更新',
    self_ppl: '自保护', self_handle: '自保护',
    prompt: '询问', decided: '已决定', timeout: '超时', remembered: '已记住', auto: '自动',
    tampered: '诱饵被改写',
    amsi_blocked: 'AMSI 阻断', amsi_error: 'AMSI 错误',
  };
  const GUARD_TARGET_LABELS = { file: '文件', registry: '注册表', process: '进程', command: '命令行' };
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
  let guardWarningPending = null;
  let guardWarningTimer = null;
  const guardAlertSeen = new Set();
  const guardAlertPromptSeen = new Set();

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
    if (event && event.prompt_id && event.kind !== 'prompt') return '';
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

  function flushGuardWarning() {
    const pending = guardWarningPending;
    guardWarningPending = null;
    guardWarningTimer = null;
    if (!pending) return;
    const packet = { ...pending.packet };
    if (pending.count > 1) {
      packet.title = `${packet.title}（${pending.count} 个事件）`;
      packet.message = `${packet.message}\n…另有 ${pending.count - 1} 个同类事件`;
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
      // 紧急事件优先：丢掉还没发出去的低级警告，避免先弹一个马上被覆盖的提示。
      guardWarningPending = null;
      if (guardWarningTimer) clearTimeout(guardWarningTimer);
      guardWarningTimer = null;
      dispatchDesktopAlert(packet);
      return;
    }
    if (options.coalesce) {
      if (!guardWarningPending) {
        guardWarningPending = { packet, count: 1 };
      } else {
        guardWarningPending.packet = packet;
        guardWarningPending.count += 1;
      }
      if (guardWarningTimer) clearTimeout(guardWarningTimer);
      guardWarningTimer = setTimeout(flushGuardWarning, 1200);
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
      if (result?.ok) await loadApiPromptDecisions(true);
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
        for (const event of events) {
          const ts = Number(event.ts) || 0;
          if (ts <= guardAlertBaselineTs) continue;
          const key = guardEventKey(event);
          if (guardAlertSeen.has(key)) continue;
          guardAlertSeen.add(key);
          const level = guardAlertLevel(event);
          if (!level) continue;
          const text = guardAlertText(event);
          sendDesktopAlert(
            { level, title: text.title, message: text.message },
            { coalesce: level === 'warning' },
          );
        }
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
  // 宿主托盘右键菜单入口：打开指定侧栏面板。
  window.__dreamavOpenPanel = (name) => {
    const panel = String(name || '').trim();
    if (!panel || panel === 'scan') { closePanel(); return; }
    if (typeof openPanel === 'function') openPanel(panel);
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
      self: '自我保护', self_ppl: 'self-PPL', self_handle: 'R0 自保护', etw_ti: 'ETW-TI', correlation: '行为关联',
      vulnerable_driver: '漏洞驱动拦截', r0_block: 'R0 阻止',
      r0_registry: 'R0 注册表写前阻断',
      key_process: '关键进程句柄保护', sensitive_action: '敏感动作阻断',
      lateral: '横向渗透防护', bruteforce: '暴破防护', adaptive: '自适应熔断',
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
    const hvmEl = $('#memory-hvm-status');
    if (hvmEl) {
      const hvm = (mem.hvm_recheck && typeof mem.hvm_recheck === 'object') ? mem.hvm_recheck : {};
      const rechecker = (hvm.rechecker && typeof hvm.rechecker === 'object') ? hvm.rechecker : {};
      const outcomes = rechecker.outcomes || {};
      const parts = [
        `复核 ${Number(hvm.checked || 0)}`,
        `租约命中 ${Number(rechecker.lease_hits || 0)}`,
      ];
      Object.entries(outcomes).slice(0, 4).forEach(([key, value]) => parts.push(`${key} ${Number(value || 0)}`));
      if (hvm.errors) parts.push(`错误 ${Number(hvm.errors)}`);
      hvmEl.textContent = hvm.enabled === false ? '已关闭' : parts.join(' · ');
      hvmEl.title = hvm.last_summary && hvm.last_summary.verdict ? `最近复核结论：${hvm.last_summary.verdict}` : '';
    }
    const guardEl = $('#memory-guard-status');
    if (guardEl) {
      const guard = (mem.memory_guard && typeof mem.memory_guard === 'object') ? mem.memory_guard : {};
      const modeLabel = { disabled: '已关闭', monitor: '监控中', block: '阻止中' }[guard.mode] || '已关闭';
      if (guard.error) {
        guardEl.textContent = `${modeLabel} · ${guard.error}`;
        guardEl.style.color = '#b54708';
      } else if (guard.mode && guard.mode !== 'disabled') {
        guardEl.textContent = `${modeLabel} · 观测 ${Number(guard.observed || 0)} / 已阻止 ${Number(guard.reduced || 0)}`;
        guardEl.style.color = '';
      } else {
        guardEl.textContent = guard.supported === false ? '驱动不支持（需 0.18.0+）' : modeLabel;
        guardEl.style.color = '';
      }
      guardEl.title = '监控/阻止其他进程获取目标进程的 PROCESS_VM_WRITE / PROCESS_VM_OPERATION 句柄；已在扫描命中后按策略处置。';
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
      hvm_recheck: Boolean($('#memory-hvm-recheck') && $('#memory-hvm-recheck').checked),
      guard_mode: ($('#memory-guard-mode') && $('#memory-guard-mode').value) || 'disabled',
    };
    if (enabled && action === 'auto') {
      const ok = await secureConfirm('开启内存自动清除',
        '命中高置信内存注入线索时会结束对应进程，并可按勾选备份进程映像。JIT/无文件业务程序可能被误伤；确认开启？',
        '开启自动处理', true);
      if (!ok) return;
    }
    if (enabled && options.guard_mode === 'block') {
      const ok = await secureConfirm('开启内核内存写入阻止',
        '将剥离其他进程对目标进程的 PROCESS_VM_WRITE / PROCESS_VM_OPERATION 句柄权限，可能影响调试器、远程注入类运维/自动化工具。确认开启？',
        '开启写入阻止', true);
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
          if (!await secureConfirm('结束进程',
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

  function renderGuardHealth(health) {
    const card = $('#guard-health-card');
    if (!card) return;
    const summaryEl = $('#guard-health-summary');
    const subEl = $('#guard-health-sub');
    const gradeEl = $('#guard-health-grade');
    const checksEl = $('#guard-health-checks');
    const emblemEl = $('#guard-health-emblem');
    const emblemUse = $('#guard-health-emblem-use');
    const setTone = (tone, href) => {
      card.dataset.tone = tone;
      if (emblemEl) emblemEl.dataset.tone = tone;
      if (emblemUse) emblemUse.setAttribute('href', href);
    };
    if (!health || typeof health.score !== 'number') {
      card.removeAttribute('data-grade');
      setTone('neutral', '#i-shield');
      if (gradeEl) { gradeEl.textContent = '评估中'; gradeEl.dataset.tone = 'neutral'; }
      if (summaryEl) summaryEl.textContent = '等待主动防御状态…';
      if (checksEl) checksEl.innerHTML = '';
      return;
    }
    card.removeAttribute('data-grade');
    const checks = Array.isArray(health.checks) ? health.checks : [];
    const attention = checks.filter((item) => item && ['warn', 'fail'].includes(item.level)).length;
    const hasFail = checks.some((item) => item && item.level === 'fail');
    // 不再展示安全评分/等级，只保留事实状态与逐项建议。
    setTone(!attention ? 'ok' : (hasFail ? 'danger' : 'warn'), !attention ? '#i-check-circle' : '#i-shield-alert');
    if (gradeEl) {
      gradeEl.textContent = attention ? '待完善' : '全部正常';
      gradeEl.dataset.tone = !attention ? 'ok' : (hasFail ? 'danger' : 'warn');
    }
    if (summaryEl) summaryEl.textContent = health.summary || '';
    if (subEl) {
      subEl.textContent = attention
        ? '逐项检查运行状态、后端、模式、内存防护与规则覆盖，处理建议见下方各项'
        : '运行状态、后端、模式、内存防护与规则覆盖均正常';
    }
    if (checksEl) {
      checksEl.innerHTML = checks.map((item) => {
        const level = ['warn', 'fail', 'info', 'ok'].includes(item.level) ? item.level : 'ok';
        return `<div class="health-check is-${level}">` +
          `<span class="health-check-dot"></span>` +
          `<div class="health-check-main">` +
          `<div class="health-check-title">${escapeHtml(item.title || '')}</div>` +
          (item.detail ? `<div class="health-check-detail">${escapeHtml(item.detail)}</div>` : '') +
          (item.hint && level !== 'ok' ? `<div class="health-check-hint">${escapeHtml(item.hint)}</div>` : '') +
          `</div></div>`;
      }).join('');
    }
  }

  function renderDefensePosture(data) {
    const gradeEl = $('#defense-posture-grade');
    const summaryEl = $('#defense-posture-summary');
    const listEl = $('#defense-posture-list');
    if (!gradeEl || !summaryEl || !listEl) return;
    if (!data || data.ok === false) {
      gradeEl.textContent = '不可用';
      gradeEl.dataset.tone = 'neutral';
      summaryEl.textContent = (data && data.error) || '态势数据读取失败。';
      listEl.innerHTML = '';
      return;
    }
    const s = data.summary || {};
    const counts = data.counts || {};
    const domains = Array.isArray(data.domains) ? data.domains : [];
    const active = Number(s.active) || 0;
    const gap = Number(s.gap) || 0;
    gradeEl.textContent = `已生效 ${active} / ${domains.length} 个防护域`;
    gradeEl.dataset.tone = gap > 0 ? 'warn' : (active > 0 ? 'ok' : 'neutral');
    summaryEl.textContent = `已生效 ${active} 项 · 待启动 ${s.standby || 0} 项 · 可选 ${s.available || 0} 项 · 缺口 ${gap} 项。` +
      `情报支撑：行为规则 ${counts.behavior_rules || 0} / 启动画像 ${counts.autorun_profiles || 0} / 风险 PUP ${counts.risk_software || 0} / 驱动黑名单 ${counts.blocked_drivers || 0}。`;
    const levelMap = { active: 'ok', available: 'info', standby: 'warn', gap: 'fail' };
    listEl.innerHTML = domains.map((item) => {
      const level = levelMap[item.state] || 'info';
      return `<div class="health-check is-${level}">` +
        `<span class="health-check-dot"></span>` +
        `<div class="health-check-main">` +
        `<div class="health-check-title">${escapeHtml(item.title || '')} · ${escapeHtml(item.state_label || '')}</div>` +
        `<div class="health-check-detail">${escapeHtml(item.evidence || '')}</div>` +
        (item.action ? `<div class="health-check-hint">${escapeHtml(item.action)}</div>` : '') +
        `</div></div>`;
    }).join('');
  }

  async function loadDefensePosture() {
    try {
      const data = await callApi('defense_posture');
      renderDefensePosture(data);
      defensePostureAt = Date.now();
    } catch (error) {
      renderDefensePosture({ ok: false, error: `读取主动防御态势失败：${error.message}` });
    }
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
    const stateChip = $('#guard-state');
    const isRunning = Boolean(running && !failure);
    stateChip.classList.toggle('is-on', isRunning);
    stateChip.classList.toggle('is-ok', isRunning);
    stateChip.classList.toggle('is-off', !isRunning && !starting && !stopping && !failure && !unknown);
    stateChip.classList.toggle('is-busy', Boolean(starting || stopping));
    stateChip.classList.toggle('is-warn', Boolean(failure || unknown));
    stateChip.title = isRunning
      ? `主动防御运行中（${status.mode === 'protect' ? '防护模式' : '监控模式'}）`
      : failure ? `主动防御清理未确认：${failure}` : `主动防御${phase}`;
    $('#guard-running').textContent = running && !failure
      ? `受保护（${status.mode === 'protect' ? '防护' : '监控'}）` : phase;
    const verdict = $('#guard-status-verdict');
    if (verdict) {
      if (failure) {
        verdict.textContent = `防护退出异常（${failure}），当前无法确认电脑是否受保护。建议点「重试停止」确认清理后再重新启动。`;
        verdict.style.color = '#b54708';
      } else if (stopping) {
        verdict.textContent = '防护正在停止，这段时间电脑可能处于无防护状态。';
        verdict.style.color = '#b54708';
      } else if (starting) {
        verdict.textContent = '防护正在启动，请稍候。';
        verdict.style.color = '';
      } else if (unknown) {
        verdict.textContent = '正在确认防护状态，请稍候。';
        verdict.style.color = '';
      } else if (running) {
        const moduleNames = [
          ['file', '文件监控'], ['autostart', '自启动'], ['process', '进程'],
          ['registry', '注册表'], ['services', '服务'], ['tasks', '计划任务'],
          ['browser', '浏览器设置'], ['self', '自我保护'],
        ];
        const off = moduleNames.filter(([key]) => (status.modules || {})[key] === false)
          .map(([, name]) => name);
        verdict.textContent = off.length
          ? `电脑正在受保护，但「${off.join('、')}」监控没有开启，覆盖有缺口。建议到「设置与关于 → 主动防御配置」补齐后再确认。`
          : '电脑正在受保护：文件落地、注册表修改、进程启动、自启动项等行为都在监控中，发现威胁会按当前策略自动处理。';
        verdict.style.color = off.length ? '#b54708' : '';
      } else {
        verdict.textContent = '当前没有开启主动防护，电脑处于不设防状态。建议点「启动防护」开启，protect 模式会真实隔离文件。';
        verdict.style.color = '#b54708';
      }
    }
    $('#guard-start').disabled = Boolean(unknown || running || starting || stopping || failure);
    $('#guard-stop').disabled = guardStopping || !(unknown || running || starting || stopping || failure);
    $('#guard-stop').textContent = !guardStopping && (stopping || failure) ? '重试停止' : '停止';
    // 主动防御页顶部总开关：与实际运行状态保持一致；启停过程中不可操作
    const master = $('#guard-master-toggle');
    if (master) {
      master.checked = Boolean(isRunning || starting);
      master.disabled = Boolean(guardStarting || guardStopping || starting || stopping || failure || unknown);
      master.setAttribute('aria-checked', master.checked ? 'true' : 'false');
      master.title = failure ? `主动防御清理未确认：${failure}`
        : stopping ? '正在停止主动防御'
          : starting ? '正在启动主动防御'
            : unknown ? '正在确认主动防御状态'
              : master.checked ? '点击关闭主动防御' : '点击开启主动防御';
    }
    const masterChip = $('#guard-master-chip');
    if (masterChip) {
      masterChip.classList.toggle('is-on', Boolean(isRunning));
      masterChip.classList.toggle('is-ok', Boolean(isRunning));
      masterChip.classList.toggle('is-off', !isRunning && !starting && !stopping && !failure && !unknown);
      masterChip.classList.toggle('is-busy', Boolean(starting || stopping));
      masterChip.classList.toggle('is-warn', Boolean(failure || unknown));
    }
    const masterChipText = $('#guard-master-chip-text');
    if (masterChipText) masterChipText.textContent = phase;
    const masterLabel = $('#guard-master-label');
    if (masterLabel) {
      masterLabel.textContent = failure ? '需处理' : stopping ? '停止中…' : starting ? '启动中…'
        : unknown ? '确认中…' : isRunning ? '已开启' : '已关闭';
    }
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
      const rtState = status.realtime_scan || {};
      if (rtState.enabled) {
        extra.push(`实时查毒${rtState.auto_repair ? '·自动清毒' : ''}${rtState.hvm_enabled ? '·HVM' : ''}`);
      }
      const extraText = extra.length ? `；${extra.join('；')}` : '';
      note.textContent = `运行中：${guardModuleText(status.modules)}；加固 ${status.hardening}；${tiText}${corrText ? `；${corrText}` : ''}${extraText}；磁盘事件日志 ${status.log_path || '—'}`;
    }
    else note.textContent = '未启动。protect 模式会真实隔离文件、回滚注册表；进程仅告警，请确认后再开启。';
    renderGuardHealth(status.health);
    renderMemoryStatus(status, running);
    if (status?.rules?.policy) renderGuardRulePolicy(status.rules.policy);
    if (starting || stopping) $('#guard-prompts').textContent = '启停期间不提交处置决定。';
    if (status.details_pending || unknown) {
      for (const selector of ['#guard-scanned', '#guard-mal', '#guard-actioned', '#guard-modules',
        '#guard-policy', '#guard-queue', '#guard-realtime-status', '#guard-perf', '#guard-watchers', '#guard-warnings',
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
      if (r0.available && r0.ready === true && r0.read_only === false && !r0.error) {
        const allow = Number(r0.allowed_processes || 0);
        $('#guard-r0').textContent = `已加载（${r0.mode === 'block' ? '阻止' : '监测'}` +
          `${allow ? ` · allow ${allow}` : ''}）`;
        $('#guard-r0').style.color = r0.mode === 'block' ? '#b54708' : '';
      } else if (r0.available) {
        $('#guard-r0').textContent = r0.read_only ? '只读连接，无法设置保护' : `未就绪 · ${r0.error || '状态未确认'}`;
        $('#guard-r0').style.color = '#b54708';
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
        `隔离 ${counts.quarantined || 0} · 清毒修复 ${counts.repaired || 0} · 还原 ${counts.restored || 0} · 删项 ${counts.removed || 0}`;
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
    if ($('#guard-realtime-status')) {
      const rt = (status && status.realtime_scan) || {};
      const rtEng = rt.engine || {};
      if (!rt.enabled) {
        $('#guard-realtime-status').textContent = '已关闭（按原扫描队列）';
      } else {
        const hvm = rt.hvm_enabled
          ? (rtEng.hvm && rtEng.hvm.available === false ? 'HVM 不可用' : `HVM ${Number(rtEng.hvm_runs) || 0} 次 / 候选 ${Number(rtEng.hvm_candidates) || 0}`)
          : 'HVM 关';
        $('#guard-realtime-status').textContent =
          `${rt.auto_repair ? '自动清毒' : '只查不修'} · ${hvm} · 感染快查 ${Number(rtEng.fast_path_hits) || 0} · 已扫 ${Number(rtEng.scans) || 0}`;
      }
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
      const rustWatch = fileWatch.rust || {};
      let rustNote = '';
      if (rustWatch.alive && typeof rustWatch.rust_handled_share === 'number') {
        const handledPct = Math.max(0, Math.min(100, Math.round(rustWatch.rust_handled_share * 100)));
        const matched = Number((rustWatch.counts || {}).rule_matched_events) || 0;
        rustNote = ` · Rust 过滤 ${handledPct}%${matched ? ` / 规则直通 ${matched}` : ''}`;
      }
      $('#guard-watchers').textContent =
        `文件 ${roots} 根${degraded ? ` / 降级 ${degraded}` : ''} · 注册表 ${regWatch.active || 0}/${regWatch.keys || 0}` +
        ` · 进程每 ${process.interval || '—'}s${rustNote}`;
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
    check('#guard-api-defense', !status?.api_defense || status.api_defense.enabled !== false);
    check('#guard-system', status && status.include_system_processes);
    check('#guard-behavior', !status?.behavior || status.behavior.enabled);
    check('#guard-self-ppl', !status?.self_ppl || status.self_ppl.enabled);
    check('#guard-etw-ti', false);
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
    check('#guard-adaptive', status?.adaptive_defense?.enabled !== false);
    set('#guard-adaptive-action', status?.adaptive_defense?.action || 'alert');
    const memory = status?.memory || {};
    const realtime = status?.realtime_scan || {};
    if (realtime.enabled !== undefined) check('#guard-realtime', realtime.enabled);
    if (realtime.hvm_enabled !== undefined) check('#guard-realtime-hvm', realtime.hvm_enabled);
    if (realtime.auto_repair !== undefined) check('#guard-realtime-repair', realtime.auto_repair);
    check('#memory-enabled', memory.enabled ?? status?.modules?.memory);
    set('#memory-sensitivity', memory.sensitivity || 'medium');
    set('#memory-action', memory.action || 'auto');
    check('#memory-quarantine', memory.quarantine_backup !== false);
    check('#memory-hvm-recheck', (memory.hvm_recheck && typeof memory.hvm_recheck === 'object' && memory.hvm_recheck.enabled !== undefined
      ? memory.hvm_recheck.enabled : memory.hvm_recheck_enabled) !== false);
    set('#memory-guard-mode', memory.guard_mode || 'disabled');
    syncAdvRealtime(status);
    guardControlsSynced = true;
  }

  /* 高级设置卡（设置页）的实时防护开关：与防护策略卡双向镜像。 */
  const ADV_REALTIME_PAIRS = [
    ['adv-realtime', 'guard-realtime'],
    ['adv-realtime-hvm', 'guard-realtime-hvm'],
    ['adv-realtime-repair', 'guard-realtime-repair'],
  ];

  function syncAdvRealtime(status) {
    const realtime = (status && status.realtime_scan) || {};
    const pairs = {
      'adv-realtime': [realtime.enabled, '#guard-realtime'],
      'adv-realtime-hvm': [realtime.hvm_enabled, '#guard-realtime-hvm'],
      'adv-realtime-repair': [realtime.auto_repair, '#guard-realtime-repair'],
    };
    for (const [advId, [value, guardSel]] of Object.entries(pairs)) {
      const adv = document.getElementById(advId);
      if (!adv) continue;
      const guard = $(guardSel);
      if (value !== undefined) adv.checked = Boolean(value);
      else if (guard) adv.checked = guard.checked; // 状态还没来，跟随策略卡当前值
    }
    const line = $('#adv-realtime-status');
    if (line) {
      const running = status && status.running;
      if (typeof running !== 'boolean') line.textContent = '正在读取实时防护状态…';
      else if (!realtime.enabled) line.textContent = '实时防护当前未启用：文件落地不会自动查杀。';
      else line.textContent = `实时防护运行中：${realtime.hvm_enabled ? 'HVM 沙盘开' : 'HVM 沙盘关'} · ${realtime.auto_repair ? '检出后自动清毒' : '只查不修'} · 已扫描 ${Number((realtime.engine || {}).scans) || 0} 个文件。`;
    }
  }

  function bindAdvRealtime() {
    for (const [advId, guardSel] of ADV_REALTIME_PAIRS) {
      const adv = document.getElementById(advId);
      if (!adv || adv.dataset.bound) continue;
      adv.dataset.bound = '1';
      adv.addEventListener('change', () => {
        const guard = $(guardSel);
        if (guard) guard.checked = adv.checked; // startGuard 启动时读取策略卡的值
        const line = $('#adv-realtime-status');
        if (line) line.textContent = '已记录改动：防护运行中时，停止防护后重新启动才会生效。';
      });
    }
  }

  /* 基础设置 → 软件设置：开机自启动（HKCU Run 注册表项）。 */
  async function loadSettingsAutostart() {
    const toggle = $('#settings-autostart-toggle');
    const pill = $('#settings-autostart-pill');
    const note = $('#settings-autostart-note');
    if (!toggle) return;
    try {
      const data = await callApi('autostart_status');
      if (!data || data.ok === false) {
        if (pill) pill.textContent = '读取失败';
        if (note) note.textContent = (data && data.error) || '读取开机自启状态失败';
        return;
      }
      toggle.checked = Boolean(data.enabled);
      toggle.disabled = data.supported === false;
      if (pill) pill.textContent = data.enabled ? '已开启' : '未开启';
      if (note) {
        if (data.supported === false) note.textContent = '仅 Windows 支持开机自启动。';
        else if (data.enabled && data.command) note.textContent = `当前启动项：${data.command}`;
        else note.textContent = data.note || '写入当前用户注册表启动项（HKCU Run），不需要管理员权限。';
      }
    } catch (error) {
      if (pill) pill.textContent = '读取失败';
      if (note) note.textContent = `读取开机自启状态失败：${error.message}`;
    }
  }

  function bindSettingsAutostart() {
    const toggle = $('#settings-autostart-toggle');
    if (!toggle || toggle.dataset.bound) return;
    toggle.dataset.bound = '1';
    toggle.addEventListener('change', async () => {
      const want = Boolean(toggle.checked);
      toggle.disabled = true;
      try {
        const res = await callApi('autostart_set', want);
        if (!res || res.ok === false) throw new Error((res && res.error) || '设置失败');
        toast(want ? '已开启开机自启动：登录 Windows 后自动启动 DreamAV' : '已关闭开机自启动');
      } catch (error) {
        toggle.checked = !want;
        toast(`开机自启设置失败：${error.message}`);
      } finally {
        toggle.disabled = false;
        await loadSettingsAutostart();
      }
    });
  }

  /* 基础设置 → 隔离设置：隔离区自动清理（隔离区页只做过期预览与手动清理，配置统一在这里）。 */
  async function loadSettingsQuarantineAuto() {
    const toggle = $('#settings-q-auto-enabled');
    const daysInput = $('#settings-q-auto-days');
    const pill = $('#settings-q-auto-state');
    const note = $('#settings-q-auto-note');
    if (!toggle) return;
    let cfg = null;
    try {
      const data = await callApi('quarantine_auto_clean_get');
      if (data && data.ok !== false) cfg = data;
    } catch { /* 读取失败保持当前显示 */ }
    if (!cfg) return;
    toggle.checked = Boolean(cfg.enabled);
    if (daysInput) {
      daysInput.max = String(Number(cfg.max_days) || 365);
      daysInput.value = Number(cfg.days) || 30;
    }
    if (pill) {
      pill.textContent = cfg.enabled ? `已开启 · 保留 ${cfg.days} 天` : '未开启';
    }
    if (note) {
      note.textContent = cfg.enabled
        ? (cfg.enabled_at_text
          ? `已于 ${cfg.enabled_at_text} 开启；后台每小时最多检查一次，只处理开启后新隔离且超过 ${cfg.days} 天的条目。开启前的旧条目始终保留。`
          : `自动清理已开启：只处理开启后新隔离且超过 ${cfg.days} 天的条目，开启前的旧条目始终保留。`)
        : '自动清理未开启。开启前已隔离的旧条目始终保留；保留天数可设 1–365 天。预览与手动清理在「工具箱 → 隔离区」。';
    }
  }

  function bindSettingsQuarantineAuto() {
    const save = $('#settings-q-auto-save');
    if (!save || save.dataset.bound) return;
    save.dataset.bound = '1';
    save.addEventListener('click', async () => {
      const enabled = Boolean($('#settings-q-auto-enabled')?.checked);
      const raw = String($('#settings-q-auto-days')?.value || '').trim();
      if (!/^\d+$/.test(raw)) { toast('保留天数必须是 1–365 的整数', 'warn'); return; }
      const days = Number(raw);
      if (days < 1 || days > 365) { toast('保留天数范围应为 1–365 天（最多一年）', 'warn'); return; }
      try {
        const res = await callApi('quarantine_auto_clean_set', enabled, days);
        if (!res || res.ok === false) throw new Error(res?.error || '保存失败');
        toast(enabled ? `隔离区自动清理已开启：保留 ${days} 天（不会立即删除任何文件）` : '隔离区自动清理已关闭');
        await loadSettingsQuarantineAuto();
      } catch (error) {
        toast(`隔离区自动清理保存失败：${error.message}`);
      }
    });
  }

  /* 基础设置 → 查杀设置：扫描结果显示安全项目（统一由这里的开关控制，扫描页不再放复选框）。 */
  function bindSettingsScan() {
    const settingsBox = $('#settings-show-clean');
    if (!settingsBox || settingsBox.dataset.bound) return;
    settingsBox.dataset.bound = '1';
    settingsBox.addEventListener('change', () => {
      void setShowClean(Boolean(settingsBox.checked));
    });
  }

  /* 高级设置 → 引擎设置：默认引擎开关（写入 config.json 的 engines.enabled）。 */
  let engineSettingsState = { items: [], defaultKeys: [], loaded: false };

  async function loadEngineSettings() {
    const grid = $('#settings-engine-grid');
    if (!grid) return;
    try {
      const data = await callApi('engine_settings');
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取失败');
      engineSettingsState = {
        items: Array.isArray(data.items) ? data.items : [],
        defaultKeys: Array.isArray(data.default) ? data.default : [],
        loaded: true,
      };
      renderEngineSettings(data);
    } catch (error) {
      engineSettingsState.loaded = false;
      grid.innerHTML = `<p class="panel-note">读取默认引擎失败：${escapeHtml(error.message)}</p>`;
      const pill = $('#settings-engine-pill');
      if (pill) pill.textContent = '读取失败';
    }
  }

  function renderEngineSettings(data) {
    const grid = $('#settings-engine-grid');
    if (!grid) return;
    const items = engineSettingsState.items;
    const enabled = new Set(Array.isArray(data && data.enabled) ? data.enabled : []);
    if (!items.length) {
      grid.innerHTML = '<p class="panel-note">没有可配置的引擎。</p>';
    } else {
      grid.innerHTML = items.map((item) => `<label class="check" title="${escapeHtml(item.note || '')}">
        <input type="checkbox" data-settings-engine="${escapeHtml(item.key)}" ${enabled.has(item.key) ? 'checked' : ''} />
        <span>${escapeHtml(item.display)}${item.default ? '' : ' <em class="panel-note">（非内置默认）</em>'}</span>
      </label>`).join('');
      grid.querySelectorAll('input[data-settings-engine]').forEach((box) => {
        box.addEventListener('change', () => {
          const on = [...grid.querySelectorAll('input[data-settings-engine]')].filter((b) => b.checked).length;
          const pill = $('#settings-engine-pill');
          if (pill) pill.textContent = `已勾选 ${on} / ${items.length}`;
          const note = $('#settings-engine-note');
          if (note) note.textContent = '有未保存的改动';
        });
      });
    }
    const pill = $('#settings-engine-pill');
    if (pill) pill.textContent = `已启用 ${enabled.size} / ${items.length}`;
    const note = $('#settings-engine-note');
    if (note) {
      note.textContent = data && data.explicit
        ? `已写入 config.json${data.config_file ? `：${data.config_file}` : ''}`
        : '尚未写入 config.json，当前按内置默认/实际加载结果展示';
    }
  }

  function engineSettingsPicked() {
    const grid = $('#settings-engine-grid');
    if (!grid) return [];
    return [...grid.querySelectorAll('input[data-settings-engine]:checked')]
      .map((box) => box.dataset.settingsEngine);
  }

  async function saveEngineSettings(keys, { successText = '' } = {}) {
    const grid = $('#settings-engine-grid');
    const pill = $('#settings-engine-pill');
    const note = $('#settings-engine-note');
    if (!Array.isArray(keys) || !keys.length) { toast('至少保留一个默认引擎'); return false; }
    const saveBtn = $('#settings-engine-save');
    const resetBtn = $('#settings-engine-reset');
    if (saveBtn) saveBtn.disabled = true;
    if (resetBtn) resetBtn.disabled = true;
    if (grid) grid.classList.add('is-busy');
    if (note) note.textContent = '正在保存并重建扫描引擎…';
    try {
      const res = await callApi('engine_settings_save', keys);
      if (!res || res.ok === false) throw new Error((res && res.error) || '保存失败');
      engineSettingsState = {
        items: Array.isArray(res.items) ? res.items : engineSettingsState.items,
        defaultKeys: Array.isArray(res.default) ? res.default : engineSettingsState.defaultKeys,
        loaded: true,
      };
      state.configuredEngines = Array.isArray(res.enabled) ? res.enabled : keys;
      renderEngineSettings(res);
      const saved = Array.isArray(res.enabled) ? res.enabled : keys;
      // 同步扫描页引擎勾选与本地偏好，下一次扫描立即按新的默认组合执行
      try { setEngineSelection(saved.filter((key) => ENGINE_KEYS.includes(key))); savePrefs(); } catch { /* ignore */ }
      if (pill) pill.textContent = `${successText || '已保存'} · 已启用 ${saved.length} / ${engineSettingsState.items.length}`;
      if (note) note.textContent = (res && res.note) || '默认引擎已保存并生效';
      toast(successText || `默认引擎已保存（${saved.length} 个）`);
      // 引擎实例已按新配置重建：刷新一次状态，使引擎药丸与加载状态跟上
      try {
        const status = await callApi('get_status');
        if (status && status.ok) applyStatus(status);
      } catch { /* 状态刷新失败不影响保存结果 */ }
      return true;
    } catch (error) {
      if (note) note.textContent = `保存失败：${error.message}`;
      toast(`保存默认引擎失败：${error.message}`);
      return false;
    } finally {
      if (saveBtn) saveBtn.disabled = false;
      if (resetBtn) resetBtn.disabled = false;
      if (grid) grid.classList.remove('is-busy');
    }
  }

  function bindEngineSettings() {
    const saveBtn = $('#settings-engine-save');
    if (saveBtn && !saveBtn.dataset.bound) {
      saveBtn.dataset.bound = '1';
      saveBtn.addEventListener('click', () => { void saveEngineSettings(engineSettingsPicked()); });
    }
    const resetBtn = $('#settings-engine-reset');
    if (resetBtn && !resetBtn.dataset.bound) {
      resetBtn.dataset.bound = '1';
      resetBtn.addEventListener('click', () => {
        const defaults = engineSettingsState.defaultKeys.slice();
        if (!defaults.length) { toast('尚未读取到内置默认引擎'); return; }
        void saveEngineSettings(defaults, { successText: '已恢复内置默认' });
      });
    }
  }

  /* 基础设置 → 查杀设置：可移动盘插入后自动快速扫描。 */
  async function loadSettingsRemovableAuto() {
    const box = $('#settings-removable-auto');
    if (!box) return;
    try {
      const data = await callApi('removable_drives');
      if (data && data.ok !== false) box.checked = Boolean(data.auto_scan);
    } catch { /* 读取失败保持当前显示 */ }
  }

  function bindSettingsRemovableAuto() {
    const box = $('#settings-removable-auto');
    if (!box || box.dataset.bound) return;
    box.dataset.bound = '1';
    box.addEventListener('change', async () => {
      const want = Boolean(box.checked);
      box.disabled = true;
      try {
        const res = await callApi('removable_auto', want);
        if (!res || res.ok === false) throw new Error((res && res.error) || '设置失败');
        toast(want ? '已开启插入后自动快速扫描' : '已关闭插入后自动扫描');
        const mirror = $('#removable-auto');
        if (mirror && mirror.checked !== want) mirror.checked = want;
      } catch (error) {
        box.checked = !want;
        toast(`设置失败：${error.message}`);
      } finally {
        box.disabled = false;
      }
    });
  }

  function renderEnhancedDefense(status) {
    const card = $('#enhanced-defense-card');
    if (!card) return;
    const data = (status && status.enhanced_defense && typeof status.enhanced_defense === 'object') ? status.enhanced_defense : {};
    const set = (selector, text, title = '') => {
      const el = $(selector);
      if (!el) return;
      if (el.textContent !== text) el.textContent = text;
      el.title = title;
    };
    const hvm = (status && status.hvm_recheck) || data.hvm_recheck || {};
    const hvmRechecker = (hvm.rechecker && typeof hvm.rechecker === 'object') ? hvm.rechecker : {};
    const hvmOutcomes = Object.entries(hvmRechecker.outcomes || {}).map(([k, v]) => `${k}:${v}`).join(' ');
    set('#enh-hvm', hvm.enabled === false ? '已关闭' : `复核 ${hvm.checked || 0} · 租约命中 ${hvmRechecker.lease_hits || 0}${hvmOutcomes ? ' · ' + hvmOutcomes : ''}`,
      (hvm.last_summary && hvm.last_summary.verdict) ? `最近结论：${hvm.last_summary.verdict}` : '');
    const budget = data.event_budget || {};
    set('#enh-budget', `观测 ${budget.observed || 0} · 合并 ${budget.suppressed || 0} · 压制率 ${Number(budget.suppression_rate || 0).toFixed(2)} · 键 ${budget.tracked || 0}`);
    const graph = data.behavior_graph || {};
    set('#enh-graph', `节点 ${graph.nodes || 0} · 边 ${graph.edges || 0} · 事件 ${graph.events || 0}`);
    const confirm = data.evidence_confirmation || {};
    set('#enh-confirm', `复核 ${confirm.checked || 0} · 确认 ${confirm.confirmed || 0} · 削弱 ${confirm.weakened || 0} · 中性 ${confirm.inconclusive || 0}`);
    const snapshot = data.policy_snapshot || {};
    const counts = snapshot.counts || {};
    set('#enh-snapshot', snapshot.snapshot_hash ? `${String(snapshot.snapshot_hash).slice(0, 12)} · WESP ${counts.wesp || 0} / Guard ${counts.guard || 0} / 受保护 ${counts.protected || 0}${snapshot.has_previous ? ' · 可回退' : ''}` : '未编译');
    const passport = data.driver_passport || {};
    set('#enh-passport', `检查 ${passport.checks || 0} · 缓存 ${passport.cache || 0} · 允许 ${passport.allow || 0} / 审计 ${passport.audit || 0} / 拦截 ${passport.block || 0}`);
    const attest = data.self_attestation || {};
    set('#enh-attest', `链长 ${attest.chain_length || 0} · 检查 ${attest.checks || 0} · ${attest.degraded ? '已降级' : '正常'}${attest.degraded_events ? ` · 降级事件 ${attest.degraded_events}` : ''}`,
      (attest.issues || []).join('；'));
    const containment = data.containment || {};
    set('#enh-containment', `条目 ${containment.entries || 0} · 活动可逆 ${containment.active || 0} · 已释放 ${containment.released || 0} · 到期 ${containment.expired || 0} · 失败 ${containment.failed || 0}`);
    const list = $('#enh-containment-list');
    if (list) {
      const recent = Array.isArray(containment.recent) ? containment.recent.filter((x) => x && x.state === 'active') : [];
      list.innerHTML = recent.length ? recent.slice(0, 8).map((item) => {
        const who = item.exe || `PID ${item.pid}`;
        const ttl = ` · ${item.reversible ? '可逆租约' : '不可逆'}`;
        return `<div class="entry"><div class="entry-main"><div class="entry-title">${escapeHtml(who)} <span class="startup-badge">${escapeHtml(item.action || '')}</span></div>` +
          `<div class="entry-sub mono">${escapeHtml(item.tier || '')}${escapeHtml(ttl)}</div></div>` +
          `<button class="btn btn-ghost btn-sm" type="button" data-containment-id="${escapeHtml(item.id || '')}">撤销处置</button></div>`;
      }).join('') : '<p class="panel-note">暂无活动的可逆处置条目。</p>';
    }
  }

  function ruleStudioTime(ts) {
    const value = Number(ts);
    if (!Number.isFinite(value) || value <= 0) return '—';
    try {
      return new Date(value * 1000).toLocaleString('zh-CN', { hour12: false });
    } catch (error) {
      return '—';
    }
  }

  function renderRuleStudio(status, rules) {
    const card = $('#rule-studio-card');
    if (!card) return;
    const data = (status && typeof status === 'object') ? status : {};
    const counts = data.counts || {};
    const lint = data.lint || {};
    const perf = data.performance || {};
    const set = (selector, text, title = '') => {
      const el = $(selector);
      if (!el) return;
      if (el.textContent !== text) el.textContent = text;
      el.title = title;
    };
    set('#rs-summary', `规则 ${Number(data.rules || 0)}（启用 ${Number(data.enabled_rules || 0)}）· 模板 ${Number(data.templates || 0)} · 信任项 ${Number(data.trust_entries || 0)} · 自测用例 ${Number(data.test_cases || 0)}（${Number(data.rules_with_tests || 0)} 条规则）· 命中事件 ${Number(counts.matched_events || 0)}`);
    set('#rs-lint-summary', `错误 ${Number(lint.error || 0)} · 警告 ${Number(lint.warning || 0)} · 提示 ${Number(lint.info || 0)}${data.load_error ? ' · 加载异常' : ''}`, data.load_error || '');
    set('#rs-cache', `决策缓存 ${Number(data.decision_cache || 0)} · 策略摘要 ${String(data.policy_hash || '—')} · 失效规则 ${Number(data.invalid_rules || 0)}`);
    set('#rs-perf',
      `已编译 ${Number(perf.compiled_rules || 0)} · 启用 ${Number(perf.enabled_rules || 0)} · 预筛跳过 ${Number(perf.candidate_skips || 0)} · ` +
      `类型缓存 ${Number(perf.cached_kinds || 0)} · 体检缓存命中 ${Number(perf.lint_cache_hits || 0)}/${Number(perf.lint_cache_hits || 0) + Number(perf.lint_computes || 0)} · ` +
      `修订 #${Number(data.revision || 0)} · 历史 ${Number(data.history_entries || 0)} 条`);
    const list = $('#rs-rules-list');
    if (!list) return;
    const rows = Array.isArray(rules) ? rules : [];
    if (!rows.length) {
      list.innerHTML = '<p class="panel-note">暂无行为规则；可在下方粘贴规则 JSON 导入，或从上方安装原创场景规则包。</p>';
      return;
    }
    list.innerHTML = rows.slice(0, 60).map((rule) => {
      const id = escapeHtml(rule.id || '');
      const name = escapeHtml(rule.name || rule.id || '未命名规则');
      const folder = escapeHtml(rule.folder || '通用');
      const template = escapeHtml(rule.template || 'custom');
      const testCount = Array.isArray(rule.tests) ? rule.tests.length : Number(rule.test_count || 0);
      const actions = (Array.isArray(rule.actions) ? rule.actions : []).map((a) => `<span class="startup-badge">${escapeHtml(a)}</span>`).join(' ');
      const enabled = rule.enabled !== false;
      return `<div class="entry"><div class="entry-main"><div class="entry-title">${name} <span class="startup-badge">${folder}</span> ${actions}</div>` +
        `<div class="entry-sub mono">${escapeHtml(rule.id || '')} · ${template} · 命中 ${Number(rule.hits || 0)} · 信任项 ${Array.isArray(rule.trust) ? rule.trust.length : 0} · 自测 ${testCount} · ${enabled ? '已启用' : '已停用'}</div></div>` +
        `<button class="btn btn-ghost btn-sm" type="button" data-rs-test-rule="${id}">运行自测</button>` +
        `<button class="btn btn-ghost btn-sm" type="button" data-rs-toggle="${id}" data-rs-enabled="${enabled ? '1' : '0'}">${enabled ? '停用' : '启用'}</button>` +
        `<button class="btn btn-ghost btn-sm" type="button" data-rs-delete="${id}">删除</button></div>`;
    }).join('');
  }

  function renderRuleStudioPacks(packsRes) {
    const box = $('#rs-packs-list');
    if (!box) return;
    const packs = (packsRes && Array.isArray(packsRes.packs)) ? packsRes.packs : [];
    if (!packs.length) {
      box.innerHTML = '<p class="panel-note">未读取到内置规则包。</p>';
      return;
    }
    box.innerHTML = packs.map((pack) => {
      const id = escapeHtml(pack.id || '');
      const total = Number(pack.rule_count || 0);
      const installed = Number(pack.installed_count || 0);
      const allInstalled = pack.installed === true || (total > 0 && installed >= total);
      const rules = (Array.isArray(pack.rules) ? pack.rules : []).map((item) =>
        `<span class="startup-badge" title="${escapeHtml(item.description || '')}">${escapeHtml(item.name || item.id || '')}${item.installed ? ' ✓' : ''}</span>`
      ).join(' ');
      return `<div class="entry"><div class="entry-main"><div class="entry-title">${escapeHtml(pack.name || id)} <span class="startup-badge">${escapeHtml(pack.category || '规则包')}</span> ` +
        `<span class="startup-badge">已装 ${installed}/${total}</span></div>` +
        `<div class="entry-sub">${escapeHtml(pack.description || '')}</div>` +
        `<div class="entry-sub">${rules}</div></div>` +
        `<button class="btn btn-secondary btn-sm" type="button" data-rs-pack="${id}" data-rs-pack-overwrite="${allInstalled ? '1' : '0'}">${allInstalled ? '覆盖重装' : '安装缺失规则'}</button></div>`;
    }).join('');
  }

  async function loadRuleStudio() {
    const card = $('#rule-studio-card');
    if (!card) return;
    try {
      const [statusRes, listRes, historyRes, packsRes] = await Promise.all([
        callApi('guard_rule_studio_status'),
        callApi('guard_rule_studio_list'),
        callApi('guard_rule_studio_history', 12).catch(() => null),
        callApi('guard_rule_studio_packs').catch(() => null),
      ]);
      if (statusRes && statusRes.ok === false) throw new Error(statusRes.error || '读取规则状态失败');
      const status = (statusRes && statusRes.rule_studio) || {};
      const rules = (listRes && Array.isArray(listRes.rules)) ? listRes.rules : [];
      renderRuleStudio(status, rules);
      renderRuleStudioHistory(historyRes);
      renderRuleStudioPacks(packsRes);
    } catch (error) {
      const list = $('#rs-rules-list');
      if (list) list.innerHTML = `<p class="panel-note">${escapeHtml(error.message || '读取行为规则失败')}</p>`;
    }
  }

  async function installRuleStudioPack(packId, overwrite) {
    const id = String(packId || '');
    if (!id) return;
    if (overwrite && !await secureConfirm(
      '覆盖重装规则包',
      `将用内置规则包的最新定义覆盖已安装的同 ID 规则（更新规则内容但保留原有信任项与命中统计）。确认继续？`,
      '覆盖重装',
      false
    )) return;
    try {
      const response = await callApi('guard_rule_studio_install_pack', id, !!overwrite);
      if (!response || response.ok !== true) throw new Error(response?.error || '安装规则包失败');
      toast(`规则包《${response.pack_name || id}》安装完成：新增 ${Number(response.added || 0)} · 更新 ${Number(response.updated || 0)} · 跳过 ${Number(response.skipped_existing || response.skipped || 0)}`);
      await loadRuleStudio();
    } catch (error) {
      toast(`安装规则包失败：${error.message}`);
    }
  }

  async function runRuleStudioTests(ruleId) {
    const box = $('#rs-test-result');
    if (box) box.innerHTML = '<p class="panel-note">正在运行规则自测用例…</p>';
    try {
      const response = ruleId
        ? await callApi('guard_rule_studio_run_tests', String(ruleId))
        : await callApi('guard_rule_studio_run_tests');
      if (!response || response.ok !== true) throw new Error(response?.error || '规则自测失败');
      const results = Array.isArray(response.rule_results) ? response.rule_results : [];
      const failedRules = results.filter((item) => Number(item.failed || 0) > 0);
      const total = Number(response.total || 0);
      if (!total) {
        if (box) box.innerHTML = '<p class="panel-note">暂无自测用例：可在规则 JSON 的 tests 字段补充正反事件样例，或安装内置原创场景规则包。</p>';
        toast('暂无自测用例');
        return;
      }
      if (box) {
        box.innerHTML = `<p class="panel-note">自测${response.all_passed ? '全部通过' : '存在失败'}：共 ${total} 个用例 · 通过 ${Number(response.passed || 0)} · 失败 ${Number(response.failed || 0)} · 涉及 ${Number(response.rules_with_tests || 0)} 条规则</p>` +
          failedRules.slice(0, 12).map((item) => {
            const failures = Array.isArray(item.failures) ? item.failures : [];
            return `<div class="guard-event"><span class="g-badge malicious">失败</span><span class="g-body">` +
              `<div class="g-path">${escapeHtml(item.rule_name || item.rule_id || '')} · 通过 ${Number(item.passed || 0)}/${Number(item.total || 0)}</div>` +
              failures.slice(0, 8).map((f) => {
                const expected = f.expected_match ? '应命中' : '应不命中';
                const actual = (f.actual_matched === null || typeof f.actual_matched === 'undefined')
                  ? '执行异常' : (f.actual_matched ? '实际命中' : '实际未命中');
                return `<div class="g-detail">${escapeHtml(f.test_name || f.test_id || '')}：${expected}，${actual}${f.error ? ' · ' + escapeHtml(f.error) : ''}${f.note ? ' · ' + escapeHtml(f.note) : ''}</div>`;
              }).join('') + `</span></div>`;
          }).join('');
      }
      toast(`规则自测完成：通过 ${Number(response.passed || 0)}/${total}`);
    } catch (error) {
      if (box) box.innerHTML = `<p class="panel-note">${escapeHtml(error.message || '规则自测失败')}</p>`;
      toast(`规则自测失败：${error.message}`);
    }
  }

  async function lintRuleStudio() {
    const box = $('#rs-lint-result');
    if (box) box.innerHTML = '<p class="panel-note">正在体检行为规则…</p>';
    try {
      const response = await callApi('guard_rule_studio_lint');
      if (!response || response.ok === false) throw new Error(response?.error || '规则体检发现阻断项');
      const findings = Array.isArray(response.findings) ? response.findings : [];
      const counts = response.counts || {};
      if (box) {
        box.innerHTML = `<p class="panel-note">体检完成：错误 ${Number(counts.error || 0)} · 警告 ${Number(counts.warning || 0)} · 提示 ${Number(counts.info || 0)}</p>` +
          (findings.length ? findings.slice(0, 40).map((item) =>
            `<div class="guard-event"><span class="g-badge ${item.severity === 'error' ? 'malicious' : item.severity === 'warning' ? 'suspicious' : 'info'}">${escapeHtml(item.severity || 'info')}</span>` +
            `<span class="g-body"><div class="g-path">${escapeHtml(item.rule_name || item.rule_id || '全局')} · ${escapeHtml(item.code || '')}</div>` +
            `<div class="g-detail">${escapeHtml(item.message || '')}${item.suggestion ? ' · 建议：' + escapeHtml(item.suggestion) : ''}</div></span></div>`
          ).join('') : '<p class="panel-note">没有发现问题。</p>');
      }
      toast(`规则体检完成：${Number(counts.warning || 0)} 个警告`);
    } catch (error) {
      if (box) box.innerHTML = `<p class="panel-note">${escapeHtml(error.message)}</p>`;
      toast(`规则体检失败：${error.message}`);
    }
  }

  async function exportRuleStudio() {
    try {
      const response = await callApi('guard_rule_studio_export');
      if (!response || response.ok !== true) throw new Error(response?.error || '导出失败');
      const area = $('#rs-import-json');
      if (area) area.value = JSON.stringify({ schema: response.schema, rules: response.rules || [] }, null, 2);
      toast(`已导出 ${(response.rules || []).length} 条规则到文本框`);
    } catch (error) {
      toast(`导出失败：${error.message}`);
    }
  }

  async function importRuleStudio() {
    const area = $('#rs-import-json');
    const mode = ($('#rs-import-mode') && $('#rs-import-mode').value) || 'keep_trust';
    const raw = (area && area.value || '').trim();
    if (!raw) { toast('请先粘贴规则 JSON'); return; }
    let payload;
    try {
      payload = JSON.parse(raw);
    } catch (error) {
      toast(`JSON 解析失败：${error.message}`);
      return;
    }
    if (payload && !Array.isArray(payload) && !Array.isArray(payload.rules)) payload = { rules: [payload] };
    try {
      const response = await callApi('guard_rule_studio_import', payload, mode);
      if (!response || response.ok !== true) throw new Error(response?.error || '导入失败');
      toast(`导入完成：新增 ${Number(response.added || 0)} · 更新 ${Number(response.updated || 0)} · 副本 ${Number(response.duplicated || 0)} · 跳过 ${Number(response.skipped || 0)}`);
      await loadRuleStudio();
    } catch (error) {
      toast(`导入失败：${error.message}`);
    }
  }

  async function toggleRuleStudio(ruleId, enabled) {
    try {
      const response = await callApi('guard_rule_studio_toggle', String(ruleId || ''), !enabled);
      if (!response || response.ok !== true) throw new Error(response?.error || '切换失败');
      await loadRuleStudio();
    } catch (error) {
      toast(`切换规则失败：${error.message}`);
    }
  }

  async function deleteRuleStudio(ruleId) {
    const id = String(ruleId || '');
    if (!id) return;
    if (!await secureConfirm('删除行为规则', `删除规则 ${id}？其信任项与会话缓存会一并清理，磁盘配置立即保存。`, '删除规则', false)) return;
    try {
      const response = await callApi('guard_rule_studio_delete', id);
      if (!response || response.ok !== true) throw new Error(response?.error || '删除失败');
      toast('行为规则已删除');
      await loadRuleStudio();
    } catch (error) {
      toast(`删除规则失败：${error.message}`);
    }
  }

  async function clearRuleStudioCache() {
    try {
      const response = await callApi('guard_rule_studio_clear_decisions');
      if (!response || response.ok !== true) throw new Error(response?.error || '清空失败');
      toast(`已清空 ${Number(response.cleared || 0)} 条规则决策缓存`);
      await loadRuleStudio();
    } catch (error) {
      toast(`清空失败：${error.message}`);
    }
  }

  function renderRuleStudioHistory(historyRes) {
    const box = $('#rs-history-list');
    if (!box) return;
    const entries = (historyRes && Array.isArray(historyRes.entries)) ? historyRes.entries : [];
    if (!entries.length) {
      box.innerHTML = '<p class="panel-note">暂无修订历史；新增、修改、启停、信任项变更与导入都会记录可回滚修订。</p>';
      return;
    }
    const actionLabels = { add: '新增', update: '修改', delete: '删除', toggle: '启停', rollback: '回滚', import: '导入' };
    box.innerHTML = entries.slice(0, 10).map((item) => {
      const rev = Number(item.rev || 0);
      const changed = Array.isArray(item.changed_fields) && item.changed_fields.length
        ? ' · 字段 ' + escapeHtml(item.changed_fields.slice(0, 8).join(', '))
        : '';
      const summary = item.summary ? ' · ' + escapeHtml(item.summary) : '';
      return `<div class="entry"><div class="entry-main"><div class="entry-title">#${rev} · ${escapeHtml(actionLabels[item.action] || item.action || '变更')} · ${escapeHtml(item.rule_name || item.rule_id || '')}</div>` +
        `<div class="entry-sub mono">${escapeHtml(ruleStudioTime(item.ts))} · ${escapeHtml(item.source || 'user')}${changed}${summary}</div></div>` +
        `<button class="btn btn-ghost btn-sm" type="button" data-rs-rollback="${rev}">恢复到此修订前</button></div>`;
    }).join('');
  }

  function parseRuleStudioImportInput() {
    const area = $('#rs-import-json');
    const raw = (area && area.value || '').trim();
    if (!raw) { toast('请先粘贴规则 JSON'); return null; }
    let payload;
    try {
      payload = JSON.parse(raw);
    } catch (error) {
      toast(`JSON 解析失败：${error.message}`);
      return null;
    }
    if (payload && !Array.isArray(payload) && !Array.isArray(payload.rules)) payload = { rules: [payload] };
    return payload;
  }

  async function previewRuleStudioImport() {
    const payload = parseRuleStudioImportInput();
    if (payload === null) return;
    const mode = ($('#rs-import-mode') && $('#rs-import-mode').value) || 'keep_trust';
    const box = $('#rs-import-preview');
    if (box) box.textContent = '正在隔离副本上预检导入结果…';
    try {
      const response = await callApi('guard_rule_studio_preview_import', payload, mode);
      if (!response || response.ok !== true) throw new Error(response?.error || '导入预检失败');
      const changes = Array.isArray(response.changes) ? response.changes : [];
      const labels = { added: '新增', updated: '更新', duplicated: '副本' };
      const changeText = changes.slice(0, 8).map((item) => {
        const fields = Array.isArray(item.changed_fields) && item.changed_fields.length
          ? '[' + item.changed_fields.slice(0, 6).join(', ') + ']'
          : '';
        return `${labels[item.action] || item.action || '变更'}《${item.rule_name || item.rule_id || ''}》${fields}`;
      }).join('；');
      const lintCounts = (response.lint && response.lint.counts) || {};
      const beforeHash = String(response.policy_hash_before || '—').slice(0, 16);
      const afterHash = String(response.policy_hash_after || '—').slice(0, 16);
      if (box) {
        box.innerHTML = `<b>导入预检（未写入，策略${response.policy_changed ? '将变化' : '无变化'}）</b>：` +
          `新增 ${Number(response.added || 0)} · 更新 ${Number(response.updated || 0)} · 副本 ${Number(response.duplicated || 0)} · 跳过 ${Number(response.skipped || 0)} · ` +
          `体检 错误 ${Number(lintCounts.error || 0)} / 警告 ${Number(lintCounts.warning || 0)} / 提示 ${Number(lintCounts.info || 0)} · ` +
          `策略摘要 ${escapeHtml(beforeHash)} → ${escapeHtml(afterHash)}` +
          (changes.length
            ? '<br>变更：' + escapeHtml(changeText) + (changes.length > 8 ? ` 等 ${changes.length} 项` : '')
            : '<br>无规则内容变更');
      }
      toast(`预检完成：新增 ${Number(response.added || 0)} · 更新 ${Number(response.updated || 0)} · 跳过 ${Number(response.skipped || 0)}`);
    } catch (error) {
      if (box) box.textContent = `导入预检失败：${error.message}`;
      toast(`导入预检失败：${error.message}`);
    }
  }

  async function replayRuleStudioRecent() {
    const box = $('#rs-replay-result');
    if (box) box.innerHTML = '<p class="panel-note">正在用当前规则回放最近事件…</p>';
    try {
      const response = await callApi('guard_rule_studio_simulate_recent', 100);
      if (!response || response.ok !== true) throw new Error(response?.error || '回放失败');
      const hits = Object.entries(response.rule_hits || {})
        .map(([id, item]) => ({ id, name: (item && item.name) || id, hits: Number((item && item.hits) || 0) }))
        .filter((item) => item.hits > 0)
        .sort((a, b) => b.hits - a.hits)
        .slice(0, 6);
      const actionCounts = response.action_counts || {};
      const actionText = Object.entries(actionCounts)
        .filter(([, count]) => Number(count) > 0)
        .map(([name, count]) => `${name} ${Number(count)}`)
        .join(' · ') || '无动作命中';
      if (box) {
        box.innerHTML = `<p class="panel-note">最近事件回放：回放 ${Number(response.events || 0)} 个真实行为事件` +
          `（跳过元事件 ${Number(response.skipped_meta_events || 0)}）· 命中事件 ${Number(response.matched_events || 0)} · ` +
          `未命中 ${Number(response.unmatched_events || 0)} · 信任覆盖 ${Number(response.trusted_events || 0)} · 动作统计：${escapeHtml(actionText)}</p>` +
          (hits.length ? hits.map((item) =>
            `<div class="entry"><div class="entry-main"><div class="entry-title">${escapeHtml(item.name)} <span class="startup-badge">命中 ${item.hits}</span></div>` +
            `<div class="entry-sub mono">${escapeHtml(item.id)}</div></div></div>`
          ).join('') : '<p class="panel-note">当前规则未命中最近事件；可结合「规则体检」与「导入预检」调整条件。</p>');
      }
      toast(`回放完成：${Number(response.matched_events || 0)} 个事件命中`);
    } catch (error) {
      if (box) box.innerHTML = `<p class="panel-note">${escapeHtml(error.message || '回放失败')}</p>`;
      toast(`回放失败：${error.message}`);
    }
  }

  async function rollbackRuleStudio(rev) {
    const targetRev = Number(rev || 0);
    if (!targetRev) return;
    if (!await secureConfirm(
      '回滚规则修订',
      `将对应规则恢复到修订 #${targetRev} 之前的配置？回滚会记录为一条新的修订，并同步策略快照。`,
      '确认回滚',
      false
    )) return;
    try {
      const response = await callApi('guard_rule_studio_rollback', targetRev);
      if (!response || response.ok !== true) throw new Error(response?.error || '回滚失败');
      toast(response.noop ? '规则已处于该修订前状态' : `已回滚到修订 #${targetRev} 之前`);
      await loadRuleStudio();
    } catch (error) {
      toast(`回滚失败：${error.message}`);
    }
  }

  /* ------------------------------------------------------------ AI 配置助手 */
  const AI_SESSION_STORAGE_KEY = 'dreamav.ai.session.v1';
  const aiState = {
    loaded: false,
    status: null,
    messages: [],
    plan: null,
    sending: false,
    sessionId: (() => {
      try {
        let id = sessionStorage.getItem(AI_SESSION_STORAGE_KEY);
        if (!id) {
          id = 'webui-' + Math.random().toString(36).slice(2, 10);
          sessionStorage.setItem(AI_SESSION_STORAGE_KEY, id);
        }
        return id;
      } catch (error) {
        return 'webui-default';
      }
    })(),
  };

  function aiSetText(selector, text, title = '') {
    const el = $(selector);
    if (!el) return;
    if (el.textContent !== text) el.textContent = text;
    el.title = title;
  }

  function renderAiStatus(data) {
    const card = $('#ai-assistant-card');
    if (!card) return;
    const info = (data && typeof data === 'object') ? data : {};
    const cfg = (info.config && typeof info.config === 'object') ? info.config : {};
    const stats = (info.stats && typeof info.stats === 'object') ? info.stats : {};
    const schema = Array.isArray(info.settings_schema) ? info.settings_schema : [];
    const actions = Array.isArray(info.actions) ? info.actions : [];
    const standalone = info.standalone === true || info.rule_studio_ready === false;
    const stateParts = [
      info.enabled ? '已启用' : '未启用',
      cfg.model ? `模型 ${cfg.model}` : '未填写模型',
      cfg.manual_confirm_required === false ? '允许自动应用（已禁用）' : '人工确认后应用（强制）',
      `待确认计划 ${Number(info.pending_plans || 0)}`,
      standalone ? '主动防御未启动（仅可配置/测试）' : '规则与设置可应用',
    ];
    aiSetText('#ai-state-summary', stateParts.join(' · '), String(stats.last_error || info.load_error || ''));
    const lastTest = (stats.last_test && typeof stats.last_test === 'object') ? stats.last_test : {};
    const testText = lastTest.at
      ? `最近测试 ${lastTest.ok ? '成功' : '失败'}${lastTest.mode ? '（' + lastTest.mode + '）' : ''}`
      : '尚未测试连接';
    const tools = Array.isArray(info.tools) ? info.tools : [];
    const totalTokens = Number(stats.total_tokens || 0);
    const tokenText = totalTokens > 0 ? ` · 累计 Token ${totalTokens}` : '';
    aiSetText('#ai-scope-summary',
      `可调设置 ${schema.length} 项 · 动作 ${actions.length} 类 · 模板 ${Number(info.rule_templates || 0)} 类 · ` +
      `只读诊断工具 ${tools.length} 个${info.tool_calling === false ? '（已关闭）' : ''} · ` +
      `已应用计划 ${Number(stats.applied || 0)} · 拒绝 ${Number(stats.rejected || 0)} · 错误 ${Number(stats.errors || 0)}` +
      `${tokenText} · ${testText}`);

    const providerSelect = $('#ai-provider');
    if (providerSelect) {
      const providers = Array.isArray(info.providers) ? info.providers : [];
      const currentValue = String(cfg.provider || providerSelect.value || 'openai_compatible');
      const signature = providers.map((p) => `${p.id || ''}:${p.label || ''}`).join('|');
      if (providerSelect.dataset.signature !== signature) {
        providerSelect.innerHTML = providers.map((item) =>
          `<option value="${escapeHtml(item.id || '')}">${escapeHtml(item.label || item.id || '')}</option>`).join('');
        providerSelect.dataset.signature = signature;
      }
      if (currentValue && !Array.from(providerSelect.options).some((opt) => opt.value === currentValue)) {
        const opt = document.createElement('option');
        opt.value = currentValue;
        opt.textContent = currentValue;
        providerSelect.appendChild(opt);
      }
      providerSelect.value = currentValue;
    }

    const setValue = (selector, value) => {
      const el = $(selector);
      if (el && document.activeElement !== el) el.value = value == null ? '' : String(value);
    };
    setValue('#ai-base-url', cfg.base_url || '');
    setValue('#ai-model', cfg.model || '');
    setValue('#ai-temperature', cfg.temperature != null ? cfg.temperature : 0.2);
    setValue('#ai-max-tokens', cfg.max_tokens != null ? cfg.max_tokens : 800);
    setValue('#ai-timeout-s', cfg.timeout_s != null ? cfg.timeout_s : 45);
    setValue('#ai-system-prompt', cfg.system_prompt || '');
    const enabledEl = $('#ai-enabled');
    if (enabledEl) enabledEl.checked = Boolean(cfg.enabled);
    const allowEl = $('#ai-allow-apply');
    if (allowEl) { allowEl.checked = false; allowEl.disabled = true; }
    const ttsEnabledEl = $('#ai-tts-enabled');
    if (ttsEnabledEl) ttsEnabledEl.checked = Boolean(cfg.tts_enabled);
    const ttsAutoEl = $('#ai-tts-auto-read');
    if (ttsAutoEl) ttsAutoEl.checked = cfg.tts_auto_read !== false;
    setValue('#ai-tts-speed', cfg.tts_speed != null ? cfg.tts_speed : 1);
    setValue('#ai-tts-max-chars', cfg.tts_max_chars != null ? cfg.tts_max_chars : 600);
    setValue('#ai-tts-asset-base', cfg.tts_asset_base_url || '');
    const ttsNote = $('#ai-tts-note');
    if (ttsNote) {
      const ttsSupported = Boolean(window.DreamAvLvdouTts && window.DreamAvLvdouTts.supported && window.DreamAvLvdouTts.supported());
      const ttsEngines = Array.isArray(info.tts_engines) ? info.tts_engines : [];
      const engineInfo = ttsEngines.find((item) => item.id === (cfg.tts_engine || 'lvdou')) || ttsEngines[0] || {};
      const localAssets = info.tts_assets || engineInfo.local_assets || {};
      const localReady = localAssets.available === true;
      const localMissing = Array.isArray(localAssets.missing) ? localAssets.missing : [];
      const localInvalid = Array.isArray(localAssets.invalid) ? localAssets.invalid : [];
      const localSize = Number(localAssets.total_bytes || 0);
      const localProblems = [...localMissing, ...localInvalid];
      const localState = localReady
        ? `内置本地资源就绪（${Number(localAssets.file_count || 0)}/${Number(localAssets.expected_count || 4)}，${Math.round(localSize / 1024)} KB）`
        : `内置本地资源异常${localProblems.length ? `：${localProblems.join('、')}` : ''}`;
      if (!ttsSupported) {
        ttsNote.textContent = '当前浏览器不支持 WebAssembly 或 Web Audio，无法启用绿豆 TTS。';
      } else if (cfg.tts_enabled) {
        ttsNote.textContent = `已启用 · ${engineInfo.label || '绿豆 TTS'} · 语速 ${Number(cfg.tts_speed || 1).toFixed(2)}× · ` +
          `最多 ${Number(cfg.tts_max_chars || 600)} 字 · 资源 ${cfg.tts_asset_base_url || '内置本地资源'} · ` +
          `${localState} · 回复${cfg.tts_auto_read === false ? '不' : ''}自动朗读`;
      } else {
        ttsNote.textContent = `可选功能：默认关闭；${localState}。仅在启用后按需加载 89 KB 中文语音模型（浏览器 WebAssembly 本地合成，不发送对话内容）。启用后点击「保存配置」生效。`;
      }
    }

    const keyInput = $('#ai-api-key');
    if (keyInput) {
      if (document.activeElement !== keyInput) keyInput.value = '';
      keyInput.placeholder = cfg.api_key_set
        ? `已保存 ${cfg.api_key_hint || '密钥'}，留空保留当前密钥`
        : '未设置（本地服务可留空）';
    }
    const clearKeyBtn = $('#ai-clear-key');
    if (clearKeyBtn) clearKeyBtn.disabled = !cfg.api_key_set;

    const noteParts = [];
    if (cfg.chat_url) noteParts.push(`对话接口 ${cfg.chat_url}`);
    noteParts.push(cfg.api_key_set ? 'API Key 已保存（不回显明文）' : '未保存 API Key（本地服务可留空）');
    if (info.storage) noteParts.push(`配置位置 ${info.storage}`);
    if (info.load_error) noteParts.push(`配置加载异常：${info.load_error}`);
    if (standalone) noteParts.push('主动防御未启动：可先保存配置并测试连接，启动后才能对话并应用规则/设置');
    const note = $('#ai-config-note');
    if (note) note.textContent = noteParts.join(' · ');
  }

  function applyAiProviderPreset() {
    const select = $('#ai-provider');
    if (!select) return;
    const info = aiState.status || {};
    const templates = Array.isArray(info.providers) ? info.providers : [];
    const preset = templates.find((item) => item.id === select.value);
    if (!preset) return;
    if (preset.base_url) {
      const base = $('#ai-base-url');
      if (base) base.value = preset.base_url;
    }
    if (preset.model) {
      const model = $('#ai-model');
      if (model) model.value = preset.model;
    }
    const note = $('#ai-config-note');
    if (note && preset.hint) {
      note.textContent = `${preset.label || preset.id}：${preset.hint}（修改后请点击「保存配置」）`;
    }
  }

  function aiTtsConfig() {
    const cfg = (aiState.status && aiState.status.config) || {};
    return {
      enabled: Boolean(cfg.tts_enabled),
      engine: String(cfg.tts_engine || 'lvdou'),
      baseUrl: String(cfg.tts_asset_base_url || ''),
      speed: Number(cfg.tts_speed || 1),
      autoRead: cfg.tts_auto_read !== false,
      maxChars: Number(cfg.tts_max_chars || 600),
    };
  }

  function aiTtsSpeak(text, options = {}) {
    const api = window.DreamAvLvdouTts;
    const note = $('#ai-tts-note');
    if (!api || typeof api.speak !== 'function' || !api.supported()) {
      if (options.manual) toast('当前浏览器不支持绿豆 TTS（WebAssembly / Web Audio）');
      return Promise.resolve({ ok: false, error: 'unsupported' });
    }
    const cfg = options.formValues ? options.formValues : aiTtsConfig();
    if (!cfg.enabled && !options.force) {
      if (options.manual) toast('请先勾选「启用语音朗读」并保存配置');
      return Promise.resolve({ ok: false, error: 'tts_disabled' });
    }
    const content = String(text || '').trim();
    if (!content) return Promise.resolve({ ok: false, error: 'empty' });
    api.unlock();
    if (note) note.textContent = '正在加载绿豆 TTS 并按需合成…';
    const seq = (aiState.ttsSeq = Number(aiState.ttsSeq || 0) + 1);
    return api.speak(content, {
      baseUrl: cfg.baseUrl,
      speed: cfg.speed,
      maxChars: cfg.maxChars,
    }).then((result) => {
      if (seq !== aiState.ttsSeq) return result;
      if (result && result.ok) {
        const parts = ['朗读完成'];
        if (result.chars) parts.push(`${result.chars} 字`);
        if (result.seconds) parts.push(`${result.seconds} 秒语音`);
        if (result.synthesis_ms != null) parts.push(`合成 ${result.synthesis_ms} ms`);
        if (result.truncated) parts.push('超出字数上限已截断');
        if (note) note.textContent = parts.join(' · ');
      } else if (result && result.error) {
        if (note) note.textContent = `绿豆 TTS：${result.error}`;
        if (options.manual) toast(`朗读失败：${result.error}`);
      }
      return result;
    });
  }

  function aiTtsReadForm() {
    const numberOr = (selector, fallback) => {
      const el = $(selector);
      if (!el || el.value === '' || el.value == null) return fallback;
      const value = Number(el.value);
      return Number.isFinite(value) ? value : fallback;
    };
    return {
      enabled: Boolean($('#ai-tts-enabled') && $('#ai-tts-enabled').checked),
      baseUrl: String(($('#ai-tts-asset-base') && $('#ai-tts-asset-base').value) || '').trim(),
      speed: numberOr('#ai-tts-speed', 1),
      maxChars: numberOr('#ai-tts-max-chars', 600),
    };
  }

  async function testAiTts() {
    const api = window.DreamAvLvdouTts;
    if (!api || !api.supported()) {
      toast('当前浏览器不支持绿豆 TTS（WebAssembly / Web Audio）');
      return;
    }
    const formValues = { ...aiTtsReadForm(), enabled: true };
    const assets = (aiState.status && aiState.status.tts_assets) || {};
    if (!formValues.baseUrl && assets.available === false) {
      const problems = [
        ...(Array.isArray(assets.missing) ? assets.missing : []),
        ...(Array.isArray(assets.invalid) ? assets.invalid : []),
      ];
      const detail = problems.length ? problems.join('、') : '本地资源缺失';
      const note = $('#ai-tts-note');
      if (note) note.textContent = `内置本地语音资源异常：${detail}`;
      toast(`内置本地语音资源异常：${detail}`);
      return;
    }
    const result = await aiTtsSpeak('主动防御 AI 助手已就绪，绿豆语音合成连接正常。', {
      manual: true,
      force: true,
      formValues,
    });
    if (result && result.ok) toast('绿豆 TTS 试听成功');
  }

  function stopAiTts() {
    aiState.ttsSeq = Number(aiState.ttsSeq || 0) + 1;
    if (window.DreamAvLvdouTts && typeof window.DreamAvLvdouTts.stop === 'function') {
      window.DreamAvLvdouTts.stop();
    }
    const note = $('#ai-tts-note');
    if (note) note.textContent = '已停止朗读。';
  }

  function maybeAutoReadAiReply(text) {
    const cfg = aiTtsConfig();
    if (!cfg.enabled || !cfg.autoRead) return;
    aiTtsSpeak(text, { manual: false }).catch(() => {});
  }

  function renderAiChat() {
    const box = $('#ai-chat-log');
    if (!box) return;
    if (!aiState.messages.length) {
      box.innerHTML = '<p class="panel-note">配置并启用 AI 后，可以在这里用自然语言生成规则或调整设置。例如：「新增一条规则，PowerShell 使用 -enc 编码命令时只记录并通知」「把自适应阈值改为 70」「检查当前规则有没有误报风险」「最近有什么告警？帮我解释命中原因」。</p>';
      return;
    }
    const canSpeak = Boolean(window.DreamAvLvdouTts && window.DreamAvLvdouTts.supported && window.DreamAvLvdouTts.supported());
    box.innerHTML = aiState.messages.map((msg, index) => {
      const role = msg.role === 'user' ? '你' : (msg.role === 'assistant' ? 'AI 助手' : '系统');
      const cls = msg.role === 'user'
        ? 'ai-msg is-user'
        : (msg.pending ? 'ai-msg is-pending' : (msg.error ? 'ai-msg is-error' : 'ai-msg'));
      const speakBtn = canSpeak && msg.role === 'assistant' && !msg.pending && !msg.error
        ? `<button class="btn btn-ghost btn-sm ai-speak-btn" type="button" data-ai-speak="${index}" title="用绿豆 TTS 朗读这条回复">朗读</button>`
        : '';
      return `<div class="${cls}"><div class="ai-msg-role">${escapeHtml(role)}${speakBtn}</div>${escapeHtml(msg.content || '')}</div>`;
    }).join('');
    box.scrollTop = box.scrollHeight;
  }

  function renderAiPlan() {
    const box = $('#ai-plan-box');
    if (!box) return;
    const plan = aiState.plan;
    if (!plan || !plan.id) {
      box.hidden = true;
      box.innerHTML = '';
      return;
    }
    box.hidden = false;
    const status = String(plan.status || (plan.applied ? 'applied' : 'pending'));
    const statusLabel = status === 'applied'
      ? '已应用'
      : (status === 'rejected' ? '已拒绝' : (plan.valid ? '待确认' : '包含无效项'));
    const results = Array.isArray(plan.results) ? plan.results : [];
    const appliedRows = Array.isArray(plan.applied_results) ? plan.applied_results : [];
    const rows = (status === 'applied' && appliedRows.length) ? appliedRows : results;
    const rowsHtml = rows.map((row, index) => {
      const isError = row.status === 'error';
      const isApplied = status === 'applied' && !isError;
      let text = String(row.summary || row.error || row.type || '');
      if (isError && row.error && !text.includes(String(row.error))) {
        text = `${text}（${row.error}）`;
      }
      const tests = (row.tests && typeof row.tests === 'object') ? row.tests : null;
      if (tests && Number(tests.total) > 0 && !text.includes('自测')) {
        text += ` · 自测 ${Number(tests.passed || 0)}/${Number(tests.total || 0)} 通过`;
      }
      return `<div class="ai-plan-row ${isError ? 'is-error' : ''} ${isApplied ? 'is-applied' : ''}">` +
        `<span class="ai-plan-index">#${Number(row.index != null ? row.index : index) + 1}</span>` +
        `<span>${escapeHtml(text || row.type || '动作')}</span></div>`;
    }).join('');
    const lint = (plan.lint && typeof plan.lint === 'object') ? plan.lint : {};
    const findings = Array.isArray(lint.findings) ? lint.findings : [];
    const lintHtml = findings.length
      ? `<div class="ai-plan-lint">规则体检提示：${escapeHtml(findings.slice(0, 6).map((item) =>
          `${item.rule_name || item.rule_id || ''} ${item.code || ''} ${item.message || ''}`.trim()).join('；'))}</div>`
      : '';
    let actionsHtml = '';
    if (status === 'pending') {
      actionsHtml = `<div class="ai-plan-actions">` +
        `<button class="btn btn-primary btn-sm" type="button" data-ai-plan-apply="${escapeHtml(plan.id)}" ${plan.valid ? '' : 'disabled'}>应用计划</button>` +
        `<button class="btn btn-ghost btn-sm" type="button" data-ai-plan-reject="${escapeHtml(plan.id)}">拒绝</button>` +
        `<span class="enh-muted">${plan.valid ? '校验通过；应用后立即写入规则/设置配置' : '存在无效动作，请让 AI 修正后重试'}</span></div>`;
    } else if (status === 'applied') {
      actionsHtml = `<div class="ai-plan-actions"><span class="enh-muted">计划已应用并写入配置。</span></div>`;
    } else if (status === 'rejected') {
      actionsHtml = `<div class="ai-plan-actions"><span class="enh-muted">计划已拒绝${plan.reject_reason ? '：' + escapeHtml(plan.reject_reason) : ''}</span></div>`;
    }
    const errorText = plan.last_error ? `<div class="ai-plan-lint">${escapeHtml(plan.last_error)}</div>` : '';
    box.innerHTML = `<div class="ai-plan">` +
      `<div class="ai-plan-head"><b>AI 操作计划</b><span class="startup-badge">${escapeHtml(statusLabel)}</span>` +
      `<span class="enh-muted mono">${escapeHtml(plan.id || '')} · ${Number((plan.actions || []).length)} 项</span></div>` +
      `<div class="ai-plan-list">${rowsHtml || '<p class="panel-note">计划没有动作。</p>'}</div>` +
      `${errorText}${lintHtml}${actionsHtml}</div>`;
  }

  function readAiConfigForm() {
    const numberOrUndefined = (selector) => {
      const el = $(selector);
      if (!el || el.value === '' || el.value == null) return undefined;
      const value = Number(el.value);
      return Number.isFinite(value) ? value : undefined;
    };
    const patch = {
      provider: String(($('#ai-provider') && $('#ai-provider').value) || 'openai_compatible').trim(),
      base_url: String(($('#ai-base-url') && $('#ai-base-url').value) || '').trim(),
      model: String(($('#ai-model') && $('#ai-model').value) || '').trim(),
      enabled: Boolean($('#ai-enabled') && $('#ai-enabled').checked),
      allow_apply: false,
      manual_confirm_required: true,
      system_prompt: String(($('#ai-system-prompt') && $('#ai-system-prompt').value) || '').slice(0, 2000),
      tts_enabled: Boolean($('#ai-tts-enabled') && $('#ai-tts-enabled').checked),
      tts_auto_read: Boolean($('#ai-tts-auto-read') && $('#ai-tts-auto-read').checked),
      tts_engine: 'lvdou',
      tts_asset_base_url: String(($('#ai-tts-asset-base') && $('#ai-tts-asset-base').value) || '').trim(),
    };
    const ttsSpeed = numberOrUndefined('#ai-tts-speed');
    if (ttsSpeed !== undefined) patch.tts_speed = ttsSpeed;
    const ttsMaxChars = numberOrUndefined('#ai-tts-max-chars');
    if (ttsMaxChars !== undefined) patch.tts_max_chars = ttsMaxChars;
    const temperature = numberOrUndefined('#ai-temperature');
    if (temperature !== undefined) patch.temperature = temperature;
    const maxTokens = numberOrUndefined('#ai-max-tokens');
    if (maxTokens !== undefined) patch.max_tokens = maxTokens;
    const timeoutS = numberOrUndefined('#ai-timeout-s');
    if (timeoutS !== undefined) patch.timeout_s = timeoutS;
    const key = String(($('#ai-api-key') && $('#ai-api-key').value) || '').trim();
    if (key) patch.api_key = key;
    return patch;
  }

  async function refreshAiStatusOnly() {
    try {
      const res = await callApi('guard_ai_status');
      if (res && res.ok !== false) {
        aiState.status = res;
        renderAiStatus(res);
      }
    } catch (error) {
      /* 状态刷新失败不打断当前操作 */
    }
  }

  async function loadAiAssistant(showToast = false) {
    const card = $('#ai-assistant-card');
    if (!card) return;
    aiState.loaded = true;
    try {
      const [statusRes, historyRes, plansRes] = await Promise.all([
        callApi('guard_ai_status'),
        callApi('guard_ai_history', aiState.sessionId),
        callApi('guard_ai_plans'),
      ]);
      if (!statusRes || statusRes.ok === false) throw new Error((statusRes && statusRes.error) || '读取 AI 状态失败');
      aiState.status = statusRes;
      renderAiStatus(statusRes);
      if (historyRes && historyRes.ok && Array.isArray(historyRes.messages) && !aiState.messages.length && !aiState.sending) {
        aiState.messages = historyRes.messages.map((item) => ({
          role: item.role === 'user' ? 'user' : (item.role === 'system' ? 'system' : 'assistant'),
          content: String(item.content || ''),
        }));
        renderAiChat();
      }
      if (plansRes && plansRes.ok && Array.isArray(plansRes.plans) && !aiState.sending) {
        const current = aiState.plan;
        if (!current || !plansRes.plans.some((item) => item.id === current.id)) {
          aiState.plan = plansRes.plans.find((item) => item.status === 'pending') || null;
        }
        renderAiPlan();
      }
      if (showToast) toast('AI 助手状态已刷新');
    } catch (error) {
      const note = $('#ai-config-note');
      if (note) note.textContent = `读取 AI 配置失败：${error.message}`;
      if (showToast) toast(`刷新 AI 助手失败：${error.message}`);
    }
  }

  async function saveAiConfig() {
    const button = $('#ai-save-config');
    if (button) button.disabled = true;
    try {
      const response = await callApi('guard_ai_configure', readAiConfigForm());
      if (!response || response.ok !== true) throw new Error((response && response.error) || '保存失败');
      aiState.status = response;
      renderAiStatus(response);
      const keyInput = $('#ai-api-key');
      if (keyInput) keyInput.value = '';
      toast(response.config && response.config.enabled ? 'AI 配置已保存并启用' : 'AI 配置已保存（未启用）');
    } catch (error) {
      toast(`保存 AI 配置失败：${error.message}`);
    } finally {
      if (button) button.disabled = false;
    }
  }

  async function testAiConnection() {
    const button = $('#ai-test-connection');
    const note = $('#ai-config-note');
    if (button) button.disabled = true;
    if (note) note.textContent = '正在测试 AI 连接…';
    try {
      const response = await callApi('guard_ai_test', readAiConfigForm());
      if (!response || response.ok !== true) throw new Error((response && response.error) || '连接测试失败');
      const parts = [response.message || '连接成功'];
      if (response.latency_ms != null) parts.push(`延迟 ${Number(response.latency_ms)} ms`);
      if (Array.isArray(response.models) && response.models.length) {
        parts.push(`模型：${response.models.slice(0, 5).join(', ')}`);
      }
      if (note) note.textContent = parts.join(' · ');
      toast('AI 连接测试成功');
    } catch (error) {
      if (note) note.textContent = `连接测试失败：${error.message}`;
      toast(`AI 连接测试失败：${error.message}`);
    } finally {
      if (button) button.disabled = false;
    }
  }

  async function clearAiKey() {
    if (!(aiState.status && aiState.status.config && aiState.status.config.api_key_set)) {
      toast('当前没有已保存的 API Key');
      return;
    }
    const confirmed = await secureConfirm('清除 AI 密钥', '将从本机 AI 配置中移除已保存的 API Key，接口地址与模型保持不变。确认清除？', '清除密钥', false);
    if (!confirmed) return;
    try {
      const response = await callApi('guard_ai_configure', { clear_api_key: true });
      if (!response || response.ok !== true) throw new Error((response && response.error) || '清除失败');
      const keyInput = $('#ai-api-key');
      if (keyInput) keyInput.value = '';
      aiState.status = response;
      renderAiStatus(response);
      toast('已清除 AI 密钥');
    } catch (error) {
      toast(`清除 AI 密钥失败：${error.message}`);
    }
  }

  async function sendAiChat() {
    if (aiState.sending) return;
    const input = $('#ai-chat-input');
    const text = String((input && input.value) || '').trim();
    if (!text) {
      toast('请输入要发送给 AI 的内容');
      return;
    }
    const current = aiState.status || {};
    if (!current.enabled) {
      toast('请先填写配置、勾选「启用 AI 助手」并保存');
      return;
    }
    aiState.sending = true;
    const button = $('#ai-chat-send');
    if (button) button.disabled = true;
    if (input) input.value = '';
    if (window.DreamAvLvdouTts && typeof window.DreamAvLvdouTts.unlock === 'function') {
      window.DreamAvLvdouTts.unlock();
    }
    aiState.messages.push({ role: 'user', content: text });
    aiState.messages.push({ role: 'assistant', content: 'AI 正在思考并校验方案…', pending: true });
    renderAiChat();
    try {
      const response = await callApi('guard_ai_chat', text, aiState.sessionId, false);
      aiState.messages = aiState.messages.filter((item) => !item.pending);
      if (!response || response.ok !== true) {
        const message = (response && response.error) || '请求失败';
        aiState.messages.push({ role: 'assistant', content: `请求失败：${message}`, error: true });
        toast(`AI 请求失败：${message}`);
      } else {
        const trace = Array.isArray(response.tool_trace) ? response.tool_trace : [];
        const usedTools = trace.map((item) => String(item && item.name || '')).filter(Boolean);
        const toolNote = usedTools.length ? `\n\n（已调用只读工具：${Array.from(new Set(usedTools)).join('、')}）` : '';
        const replyText = String(response.reply || '（AI 未返回内容）');
        aiState.messages.push({
          role: 'assistant',
          content: replyText + toolNote,
          speakText: String(response.reply || ''),
        });
        if (response.plan) {
          aiState.plan = response.plan;
          renderAiPlan();
          toast(response.plan.valid ? 'AI 已生成待确认计划' : 'AI 返回了包含无效项的计划，请查看详情');
        }
        renderAiChat();
        maybeAutoReadAiReply(replyText);
      }
      renderAiChat();
      await refreshAiStatusOnly();
    } catch (error) {
      aiState.messages = aiState.messages.filter((item) => !item.pending);
      aiState.messages.push({ role: 'assistant', content: `请求失败：${error.message}`, error: true });
      renderAiChat();
      toast(`AI 请求失败：${error.message}`);
    } finally {
      aiState.sending = false;
      if (button) button.disabled = false;
    }
  }

  async function applyAiPlan() {
    const plan = aiState.plan;
    if (!plan || !plan.id) return;
    if (!plan.valid) {
      toast('计划包含无效项，不能应用');
      return;
    }
    const confirmed = await secureConfirm('应用 AI 计划',
      `将应用 AI 计划 ${plan.id} 中的 ${Number((plan.actions || []).length || 0)} 项修改：规则或防护设置会立即写入配置并生效。确认应用？`,
      '应用计划', false);
    if (!confirmed) return;
    try {
      const response = await callApi('guard_ai_apply_plan', plan.id, true);
      if (!response || response.ok !== true) {
        if (response && response.plan) {
          aiState.plan = response.plan;
          renderAiPlan();
        }
        throw new Error((response && response.error) || '应用失败');
      }
      aiState.plan = response.plan || { ...plan, status: 'applied', applied: true };
      renderAiPlan();
      toast(`AI 计划已应用（${Number((response.applied || []).length || 0)} 项）`);
      await loadRuleStudio();
      await refreshAiStatusOnly();
    } catch (error) {
      toast(`应用 AI 计划失败：${error.message}`);
    }
  }

  async function rejectAiPlan() {
    const plan = aiState.plan;
    if (!plan || !plan.id) return;
    try {
      const response = await callApi('guard_ai_reject_plan', plan.id, '用户拒绝');
      if (!response || response.ok !== true) throw new Error((response && response.error) || '拒绝失败');
      aiState.plan = response.plan || { ...plan, status: 'rejected' };
      renderAiPlan();
      toast('已拒绝该 AI 计划');
      await refreshAiStatusOnly();
    } catch (error) {
      toast(`拒绝 AI 计划失败：${error.message}`);
    }
  }

  async function clearAiHistory() {
    try {
      const response = await callApi('guard_ai_clear_history', aiState.sessionId);
      if (!response || response.ok !== true) throw new Error((response && response.error) || '清空失败');
      aiState.messages = [];
      aiState.plan = null;
      renderAiChat();
      renderAiPlan();
      toast('AI 对话已清空');
      await refreshAiStatusOnly();
    } catch (error) {
      toast(`清空 AI 对话失败：${error.message}`);
    }
  }

  async function explainEnhancedBehavior() {
    const input = $('#enh-behavior-query');
    const box = $('#enh-behavior-result');
    const query = (input && input.value || '').trim();
    if (!query) { toast('请输入 PID、进程名、路径或规则'); return; }
    if (box) box.innerHTML = '<p class="panel-note">正在查询行为因果图…</p>';
    try {
      const response = await callApi('guard_behavior_explain', query, 2);
      if (!response || response.ok !== true) throw new Error(response?.error || '查询失败');
      const edges = Array.isArray(response.edges) ? response.edges : [];
      const chains = Array.isArray(response.chains) ? response.chains : [];
      if (!edges.length) {
        if (box) box.innerHTML = `<p class="panel-note">${escapeHtml(response.summary || '未找到相关行为节点')}</p>`;
        return;
      }
      if (box) {
        box.innerHTML = `<p class="panel-note">${escapeHtml(response.summary || '')}</p>` + chains.slice(0, 20).map((chain) =>
          `<div class="guard-event"><span class="g-badge info">${escapeHtml(chain.relation || '关系')}</span>` +
          `<span class="g-body"><div class="g-path">${escapeHtml(chain.from || '')} → ${escapeHtml(chain.to || '')}</div>` +
          `<div class="g-detail">规则 ${escapeHtml(chain.rule || '—')} · 判定 ${escapeHtml(chain.verdict || '—')} · 次数 ${Number(chain.count || 1)}</div></span></div>`
        ).join('');
      }
    } catch (error) {
      if (box) box.innerHTML = `<p class="panel-note">${escapeHtml(error.message)}</p>`;
    }
  }

  async function rollbackPolicySnapshot() {
    const ok = await secureConfirm('回退策略快照', '把当前审计用的策略编译快照切回上一版；不会自动回滚磁盘规则或配置，磁盘规则请通过规则接口另行恢复。确认回退？', '回退快照', false);
    if (!ok) return;
    try {
      const response = await callApi('guard_policy_snapshot_rollback');
      if (!response || response.ok !== true) throw new Error(response?.error || '回退失败');
      toast(`策略快照已回退至 ${String(response.snapshot_hash || '').slice(0, 12)}`);
      await loadGuard();
    } catch (error) {
      toast(`策略快照回退失败：${error.message}`);
    }
  }

  async function rollbackContainment(entryId) {
    const id = String(entryId || '');
    if (!id) return;
    const ok = await secureConfirm('撤销分级处置', '会先核对 PID、进程映像和创建时间，再对仍处于正确身份的挂起进程执行恢复。确认撤销？', '撤销处置', false);
    if (!ok) return;
    try {
      const response = await callApi('guard_containment_rollback', id, 'manual');
      if (!response || response.ok !== true) throw new Error(response?.error || '撤销失败');
      toast('已撤销该分级处置');
      await loadGuard();
    } catch (error) {
      toast(`撤销分级处置失败：${error.message}`);
    }
  }

  function renderGuardEvents(items) {
    const box = $('#guard-events');
    if (!box) return;
    const filter = ($('#guard-filter') && $('#guard-filter').value) || '';
    const list = (items || []).filter((event) => !filter || event.kind === filter);
    if (!list.length) {
      box.innerHTML = '<p class="panel-note">还没有事件。</p>';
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
      const rtInfo = event.realtime && typeof event.realtime === 'object' ? event.realtime : null;
      const rtDetail = rtInfo
        ? (rtInfo.fast_path === 'pe_infection'
          ? '烛龙实时：感染快速通道'
          : `烛龙实时${rtInfo.hvm_attempted ? ` · HVM 候选 ${Number(rtInfo.hvm_candidates) || 0}` : ''}${rtInfo.hvm_reused ? ' · HVM 已复用' : ''}`)
        : '';
      const details = [event.detail, rtDetail, event.rule && `规则 ${event.rule}`, event.correlation && `关联 ${event.correlation}`,
        event.operation && `操作 ${event.operation}`, event.technique && `ATT&CK ${event.technique}`,
        event.source && `来源 ${event.source}`, Array.isArray(event.steps) && event.steps.length && `步骤 ${event.steps.join(' → ')}`]
        .filter(Boolean).join(' · ');
      const score = event.score ? ` · ${Number(event.score).toFixed(2)}` : '';
      const confidenceText = verdict === 'malicious' ? '恶意判定' : verdict === 'suspicious' ? '可疑判定'
        : verdict === 'error' ? '错误' : '观察';
      return `<div class="guard-event">` +
        `<span class="g-time">${escapeHtml((event.time || '').slice(11) || '—')}</span>` +
        `<span class="g-badge ${cls}">${escapeHtml(`${kind} ${action} · ${confidenceText}${severityText ? ' · 严重度 ' + severityText : ''}`)}</span>` +
        `<span class="g-body"><div class="g-path">${escapeHtml(pathText)}</div>` +
        (details ? `<div class="g-detail">${escapeHtml(details + score)}</div>` : '') +
        `</span></div>`;
    }).join('');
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

  function renderGuardRuleAudit(audit) {
    const box = $('#guard-rule-audit');
    if (!box) return;
    if (!audit || typeof audit !== 'object') {
      box.innerHTML = '';
      box.removeAttribute('data-grade');
      box.removeAttribute('data-tone');
      return;
    }
    const findings = Array.isArray(audit.findings) ? audit.findings : [];
    const pending = findings.filter((item) => item && ['risk', 'warn'].includes(item.level)).length;
    const hasRisk = findings.some((item) => item && item.level === 'risk');
    box.removeAttribute('data-grade');
    box.dataset.tone = pending ? (hasRisk ? 'danger' : 'warn') : 'ok';
    const badgeText = pending ? `规则体检 · ${pending} 项待处理` : '规则体检通过';
    box.innerHTML = '<div class="rule-audit-head">' +
      `<span class="rule-audit-badge">${badgeText}</span>` +
      `<span class="rule-audit-summary">${escapeHtml(audit.summary || '')}</span>` +
      '</div>' +
      findings.map((item) => {
        const level = ['risk', 'warn', 'info', 'ok'].includes(item.level) ? item.level : 'info';
        const hint = item.hint ? `<small>${escapeHtml(item.hint)}</small>` : '';
        const body = level === 'ok'
          ? `${escapeHtml(item.detail || item.title || '')}${hint}`
          : `<b>${escapeHtml(item.title || '')}</b>${item.detail ? ' ' + escapeHtml(item.detail) : ''}${hint}`;
        return `<div class="rule-audit-finding is-${level}"><span class="rule-audit-dot"></span><div>` +
          `${body}</div></div>`;
      }).join('');
  }

  function renderGuardRules(data) {
    renderGuardRulePolicy(data?.policy);
    renderGuardRuleAudit(data?.audit);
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
        const haystack = `${rule.name || ''} ${rule.id || ''} ${rule.pattern || ''} ${rule.category || ''} ${rule.note || ''} ${rule.target || ''} ${rule.severity || ''} ${rule.source || ''}`.toLowerCase();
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
          const target = GUARD_TARGET_LABELS[rule.target] || rule.target;
          const action = GUARD_ACTION_NAMES[rule.action] || rule.action;
          const hitText = Number(rule.hits) > 0 ? ` · 命中 ${Number(rule.hits)} 次` : '';
          const remove = rule.source === 'user'
            ? `<button class="btn btn-ghost btn-sm" type="button" data-rule-remove="${escapeHtml(rule.id)}">删除</button>` : '';
          return `<div class="guard-rule">` +
            `<input type="checkbox" data-rule-toggle="${escapeHtml(rule.id)}" ${enabled ? 'checked' : ''} title="启用/停用" />` +
            `<div class="rule-main"><div class="rule-name">${escapeHtml(rule.name)}</div>` +
            `<div class="rule-meta">${escapeHtml(`${source} · ${target} · ${action} · ${SEVERITY_LABELS[rule.severity] || rule.severity || '中'}${hitText}`)}</div>` +
            `<div class="rule-pattern">${escapeHtml(rule.pattern || '')}</div></div>` +
            `<div class="rule-actions">${remove}</div></div>`;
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
      if (backend && backend.ok) {
        state.backendInfo = backend;
        syncDefensePanelInfo(backend);
      }
      if ($('#wesp-file-events') && status && status.file_events !== undefined) {
        $('#wesp-file-events').checked = Boolean(status.file_events);
      }
      if ($('#wesp-scan-strength') && status && status.scan_strength) {
        $('#wesp-scan-strength').value = status.scan_strength;
      }
      const badge = $('#wesp-badge');
      const text = $('#wesp-status-text');
      const wespState = (status && status.state) || 'unknown';
      const osUnsupported = Boolean(status && (status.os_below_windows_11
        || status.os_supported === false || status.reason === 'wesp_requires_windows_11'));
      if (badge) {
        const labels = { monitoring: '已订阅', connected: '已连接', starting: '启动中',
          stopping: '停止中', degraded: '订阅降级', error: '出错' };
        badge.textContent = osUnsupported ? '需 Windows 11'
          : labels[wespState] || (!status || !status.installed ? '不可用'
            : status.admin ? '待连接' : '需管理员');
        badge.classList.toggle('is-ok', wespState === 'monitoring' && !osUnsupported);
        badge.classList.toggle('is-warn', osUnsupported || wespState === 'error' || wespState === 'degraded');
      }
      if (text) {
        if (!status || status.ok === false) {
          text.textContent = `读取失败：${(status && status.error) || '未知错误'}`;
        } else if (osUnsupported) {
          text.textContent = status.error
            || '当前系统低于 Windows 11，WESP 不可用：WESP 仅支持 Windows 11 25H2/26H2 预览版（26200.9818 / 26300.9818+）';
        } else if (!status.installed) {
          text.textContent = status.error
            || '本机没有 WESP 运行时（espclient.dll / wesp.sys）；WESP 仅支持 Windows 11 25H2/26H2 预览版（26200.9818 / 26300.9818+）';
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
          + ` · ETW-TI 提供程序：${ti.available ? '已检测到' : '未检测到'}（采集已停用）`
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
      const provider = $('#etw-provider')?.value;
      if (!provider) throw new Error('请选择 ETW 提供程序');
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
          const rule = rules[Number(button.dataset.wfpRemove)];
          if (!rule) return;
          if (!await secureConfirm('删除网络阻止规则',
            `将删除「${rule.DisplayName || 'DreamAV 规则'}」，对应的外联/入站限制会立即失效。`,
            '删除规则', true)) return;
          try {
            const response = await callApi('wfp_unblock', rule.key);
            if (!response?.ok) throw new Error(response?.error || '删除失败');
            toast('已删除网络阻止规则');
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
    const direction = ($('#wfp-direction') && $('#wfp-direction').value) || 'Outbound';
    const isInbound = direction.toLowerCase() === 'inbound';
    if (!address && !port && !program) { toast('至少填写远端 IP、端口或程序'); return; }
    const targetLabel = isInbound
      ? `本机端口 ${port || '任意'}${address ? `（远端 ${address}）` : ''}`
      : `${address || '任意地址'}:${port || '任意端口'}`;
    if (!await secureConfirm('添加网络阻断规则', `将对 ${targetLabel} 添加阻断规则。`, '添加阻断', true)) return;
    try {
      const response = await callApi('wfp_block', address, isInbound ? '' : port,
        ($('#wfp-protocol') && $('#wfp-protocol').value) || 'TCP',
        direction, program, ($('#wfp-name') && $('#wfp-name').value.trim()) || '',
        wfpBackend, isInbound ? port : '');
      if (!response || response.ok === false) throw new Error((response && response.error) || '添加失败');
      toast(response.fallback_reason || 'WFP 阻断规则已添加');
      await loadWfp();
    } catch (error) {
      toast(`添加 WFP 规则失败：${error.message}`);
    }
  }

  /* 主动防御页只保留「防护体检 + 防护状态」；其余卡片由 clarity.js 搬进
     设置页的「主动防御配置」分区。旧的子标签调用统一深链到对应分区。 */
  const GUARD_TAB_TO_SETTINGS = {
    overview: "policy",
    defense: "defense",
    driver: "driver",
    network: "network",
    rules: "rules",
  };

  function setGuardTab(name) {
    const tab = GUARD_TAB_TO_SETTINGS[name] || "policy";
    document.dispatchEvent(new CustomEvent("dreamav:guard-tab", { detail: { tab } }));
      openWorkspace("settings");
  }



  let onboardingPrompted = false;

  async function loadOnboarding(allowPrompt = false) {
    try {
      const data = await callApi('onboarding_status');
      const badge = $('#onboarding-badge');
      const text = $('#onboarding-text');
      const declineBtn = $('#onboarding-decline');
      if (!badge || !text) return data;
      if (!data?.ok) {
        badge.textContent = '检查失败';
        text.textContent = data?.error || '无法检查防护组件。';
        if (declineBtn) declineBtn.hidden = true;
        return data;
      }
      const status = data.status || {};
      const components = status.components || {};
      if (data.user_desktop) {
        badge.textContent = '普通用户模式';
        text.textContent = '本地扫描可直接使用，无需管理员权限或测试模式。未检查内核组件。';
        if (declineBtn) declineBtn.hidden = true;
        return data;
      }
      if (status.ready) {
        badge.textContent = '已就绪';
        if (declineBtn) declineBtn.hidden = true;
        const kernel = components.kernel || {};
        text.textContent = `内核组件已加载（DreamAVKernel ${kernel.driver_version_text || ''}）。`;
      } else {
        badge.textContent = '未就绪';
        if (declineBtn) declineBtn.hidden = Boolean(data.declined);
        const missing = (status.missing || []).join('、') || '未知';
        text.textContent = `还缺：${missing}${data.declined ? '（已选择暂不，可随时手动安装）' : ''}。`;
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
      const text = $('#onboarding-text');
      if (text) text.textContent = '无法读取防护组件状态，请从 DreamAV 启动界面打开这个页面。';
      const declineBtn = $('#onboarding-decline');
      if (declineBtn) declineBtn.hidden = true;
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
        if (runtime.ok !== true || runtime.key_process?.enabled !== true ||
            runtime.protection_status?.object_callbacks_registered !== true ||
            runtime.protection_status?.enabled !== true || !(runtime.protection_status?.protected_processes > 0)) {
          toast(`安装流程完成，但尚未确认运行时保护：${(runtime.errors || []).join('；') || '缺少有效状态回读'}`);
        } else {
          toast('已确认对象回调和进程句柄保护已启用');
        }
      } else if (result?.elevation_requested) {
        toast(result.message || '已请求管理员权限（UAC）；完成安装后请点击刷新');
      } else {
        toast(`安装未完成：${result?.error || '请查看组件状态或安装日志'}`);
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
      if (guardSnapshot?.api_defense) {
        apiDefenseLoaded = true;
        renderApiDefenseStatus(guardSnapshot.api_defense, { populate: !apiDefenseDirty });
      } else if (!apiDefenseLoaded && !apiDefenseDirty) {
        loadApiDefenseStatus();
      }
      renderEnhancedDefense(guardSnapshot);
      if ($('#rule-studio-card')) loadRuleStudio();
      if ($('#ai-assistant-card') && !aiState.loaded) loadAiAssistant();
      if (Date.now() - defensePostureAt > 30000) loadDefensePosture();
      const events = await callApi('guard_events', 200);
      if (refreshId !== guardRefreshId) return;
      if (events?.ok) renderGuardEvents(events.events);
      if (events?.ok) renderMemoryEvents(events.events);
      if (guardSnapshot.details_pending || guardStarting || guardStopping) return;
      const prompts = await callApi('guard_prompts');
      if (refreshId !== guardRefreshId) return;
      if (prompts?.ok && !guardStarting && !guardStopping) renderGuardPrompts(prompts.prompts);
      if ($('#api-defense-decisions')) loadApiPromptDecisions();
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
        const lastHit = status && status.last_hit && status.last_hit.reason
          ? ` · 最近命中 ${status.last_hit.name || '脚本'}（${status.last_hit.reason}）` : '';
        note.textContent = running
          ? `已响应扫描请求，仅记录风险特征，不保存脚本正文。管道 ${status.pipe || '—'} · 扫描 ${counts.scans || 0} · 命中 ${counts.detected || 0} · 缓存命中 ${counts.cache_hits || 0} · 错误 ${counts.errors || 0}${lastHit}${status.last_error ? ' · ' + status.last_error : ''}`
          : (status && status.note) || '未启动。安装 Provider 后启动 broker 才会生效。';
      }
      if ($('#amsi-start')) $('#amsi-start').disabled = running;
      if ($('#amsi-stop')) $('#amsi-stop').disabled = !running;
    } catch (error) {
      if ($('#amsi-note')) $('#amsi-note').textContent = `读取 AMSI 状态失败：${error.message}`;
    }
  }

  function updateApiDefenseBlockSummary() {
    const box = $('#api-defense-detectors');
    const checked = box ? box.querySelectorAll('input[type="checkbox"]:checked').length : 0;
    const summary = $('#api-defense-block-summary');
    if (summary) summary.textContent = `定向阻断检测器（已选 ${checked} 项）`;
  }

  function renderApiDefenseStatus(status, options = {}) {
    if (!status) return;
    const active = Boolean(status.active);
    const enabled = status.enabled !== false;
    const live = active && enabled;
    const chip = $('#api-defense-state');
    if (chip) {
      chip.classList.toggle('is-on', live);
      chip.classList.toggle('is-ok', live);
      chip.classList.toggle('is-off', !live && !status.error);
      chip.classList.toggle('is-warn', Boolean(status.error));
    }
    if ($('#api-defense-state-text')) {
      $('#api-defense-state-text').textContent = live ? '运行中' : (enabled ? '未启动' : '已停用');
    }
    const guard = status.guard || {};
    const backend = String(guard.backend || '');
    const backendLabel = backend === 'rust' ? 'Rust 原生核心'
      : backend === 'python' ? 'Python 回退' : '等待启动';
    const evaluator = String((status.api_rules || {}).evaluator || '');
    const evaluateMode = String((status.api_rules || {}).evaluate_mode || '');
    const evaluatorLabel = evaluator === 'rust'
      ? (evaluateMode === 'direct-c-abi' ? 'Rust 规则评估（直通 C ABI）' : 'Rust 规则评估')
      : evaluator === 'warming' ? 'Python 规则回退（Rust 预热中）'
        : evaluator === 'python-fallback' ? 'Python 规则回退' : '';
    if ($('#api-defense-backend')) {
      $('#api-defense-backend').textContent = active
        ? `运行中 · 判定核心 ${backendLabel}${evaluatorLabel ? ` · ${evaluatorLabel}` : ''}`
        : '未启动 · 当前显示已保存策略';
    }
    const stats = status.stats || {};
    if ($('#api-defense-stats')) {
      const fuseBlocks = Number(stats.fuse_blocks || 0);
      const chainBlocks = Number(stats.kill_chain_blocks || 0);
      const directedBlocks = Number(stats.block_detector_blocks || 0);
      $('#api-defense-stats').textContent = active
        ? `事件 ${Number(stats.events || 0)} · 命中 ${Number(stats.findings || 0)} · 定向阻断 ${directedBlocks} · 熔断/攻击链阻断 ${fuseBlocks + chainBlocks}`
        : '—';
    }
    const kg = status.kernel_guard || {};
    const kp = status.kernel_policy || {};
    if ($('#api-defense-kernel')) {
      const kernelError = kg.last_error || status.error || '';
      $('#api-defense-kernel').textContent = active
        ? (kg.ready === true && kg.active === true
          ? `${kg.degraded ? '存在异常记录' : '规则已生效'} · 模式 ${kg.mode || '—'}`
          : `${kg.ready ? '已就绪，暂无规则' : '未就绪'}${kg.available === false ? '（不可用）' : ''}${kernelError ? ` · ${kernelError}` : ''}`)
        : `待启动 · 驱动模式 ${kp.mode || 'auto'}（生效 ${kp.effective_mode || 'monitor'}）`;
    }
    const fuse = status.fuse || {};
    const chain = status.kill_chain || {};
    if ($('#api-defense-fuse-chain')) {
      $('#api-defense-fuse-chain').textContent = `熔断 ${status.auto_block_after_critical
        ? `开 · 生效 ${Number(fuse.active || 0)}` : '关'} · 攻击链 ${chain.enabled
        ? `阈值 ${chain.threshold} / ${chain.window_s}s · 活跃 ${Number(chain.active_actors || 0)}` : '关'}`;
    }
    if ($('#api-defense-note') && (options.populate !== false || status.error)) {
      $('#api-defense-note').textContent = status.error
        ? `提示：${status.error}`
        : (active ? '策略运行中；修改后点击“保存并应用”立即热生效。'
          : '主动防御未启动；修改并保存后会在下次启动主动防御时生效。');
    }
    if (options.populate === false || apiDefenseDirty) return;
    const modeEl = $('#api-defense-mode');
    if (modeEl) modeEl.value = guard.mode === 'protect' ? 'protect' : 'monitor';
    const kernelModeEl = $('#api-defense-kernel-mode');
    if (kernelModeEl) {
      const km = String(kp.mode || 'auto');
      kernelModeEl.value = ['auto', 'monitor', 'block'].includes(km) ? km : 'auto';
    }
    if ($('#api-defense-builtin-rules')) {
      $('#api-defense-builtin-rules').checked = status.builtin_api_rules !== false;
    }
    if ($('#api-defense-auto-fuse')) {
      $('#api-defense-auto-fuse').checked = Boolean(status.auto_block_after_critical);
    }
    if ($('#api-defense-chain-threshold')) {
      $('#api-defense-chain-threshold').value = String(chain.threshold ?? 0);
    }
    if ($('#api-defense-chain-window')) {
      $('#api-defense-chain-window').value = String(chain.window_s ?? 300);
    }
    if ($('#api-defense-allow-images')) {
      $('#api-defense-allow-images').value = Array.isArray(guard.allow_images)
        ? guard.allow_images.join('\n') : '';
    }
    const selected = new Set(Array.isArray(status.block_detectors)
      ? status.block_detectors.map(String) : []);
    const catalog = Array.isArray(status.detector_catalog) ? status.detector_catalog : [];
    const box = $('#api-defense-detectors');
    if (box) {
      const key = catalog.map((item) => `${item.name}:${item.label}`).join('|');
      if (key !== apiDefenseCatalogKey || !box.children.length) {
        box.replaceChildren();
        for (const item of catalog) {
          const name = String(item.name || '');
          if (!name) continue;
          const label = document.createElement('label');
          label.className = 'check';
          const input = document.createElement('input');
          input.type = 'checkbox';
          input.value = name;
          input.dataset.apiDefenseDetector = '1';
          const span = document.createElement('span');
          span.textContent = String(item.label || name);
          span.title = name;
          label.append(input, span);
          box.append(label);
        }
        apiDefenseCatalogKey = key;
      }
      box.querySelectorAll('input[type="checkbox"]').forEach((input) => {
        input.checked = selected.has(input.value);
      });
      updateApiDefenseBlockSummary();
    }
  }

  async function loadApiDefenseStatus(force = false) {
    if (force) apiDefenseDirty = false;
    else if (apiDefenseDirty) return;
    try {
      const status = await callApi('api_defense_status');
      if (!status || status.ok !== true) throw new Error(status?.error || '未返回有效策略');
      apiDefenseLoaded = true;
      renderApiDefenseStatus(status, { populate: !apiDefenseDirty });
    } catch (error) {
      if ($('#api-defense-note')) {
        $('#api-defense-note').textContent = `读取 API 主动防御状态失败：${error.message}`;
      }
    }
  }

  function renderApiDefenseSelfTest(result) {
    const box = $('#api-defense-selftest-result');
    if (!box) return;
    if (!result || result.ok === false && !Array.isArray(result.cases)) {
      box.innerHTML = `<p class="panel-note">自检失败：${escapeHtml(result?.error || '未知错误')}</p>`;
      return;
    }
    const cases = Array.isArray(result.cases) ? result.cases : [];
    const head = `<p class="panel-note">${result.ok ? '自检通过' : '自检未全部通过'} · ${Number(result.passed || 0)}/${Number(result.total || cases.length)} 项 · 后端 ${escapeHtml(result.backend || '—')} · 耗时 ${Number(result.duration_ms || 0)} ms</p>`;
    const rows = cases.map((item) => {
      const mark = item.passed ? '通过' : '失败';
      return `<div class="kv"><span>${escapeHtml(item.label || item.id || '检查项')}</span>` +
        `<b>${mark} · ${escapeHtml(item.detail || '')}</b></div>`;
    }).join('');
    box.innerHTML = head + rows +
      `<p class="panel-note">${escapeHtml(result.note || '临时管理器自检，不影响真实防护状态。')}</p>`;
  }

  async function runApiDefenseSelfTest() {
    const button = $('#api-defense-selftest-btn');
    const box = $('#api-defense-selftest-result');
    if (button) button.disabled = true;
    if (box) box.innerHTML = '<p class="panel-note">正在运行主动防御自检…</p>';
    try {
      const result = await callApi('api_defense_self_test');
      renderApiDefenseSelfTest(result);
      if (result && result.ok) toast('API 主动防御自检通过');
      else toast('API 主动防御自检存在未通过项，请查看结果');
    } catch (error) {
      if (box) box.innerHTML = `<p class="panel-note">自检失败：${escapeHtml(error.message)}</p>`;
      toast(`自检失败：${error.message}`);
    } finally {
      if (button) button.disabled = false;
    }
  }

  function renderApiPromptDecisions(decisions) {
    const box = $('#api-defense-decisions');
    if (!box) return;
    const items = Array.isArray(decisions) ? decisions : [];
    const summary = $('#api-defense-decisions-summary');
    if (summary) summary.textContent = `已记住的 API 处置选择（${items.length}）`;
    const clearBtn = $('#api-defense-decisions-clear');
    if (clearBtn) clearBtn.disabled = !items.length;
    if (!items.length) {
      box.innerHTML = '<p class="panel-note">暂无已记住选择；在弹窗中勾选“记住选择”后会出现在这里。</p>';
      return;
    }
    box.innerHTML = items.map((item) => {
      const isBlock = item.action === 'block';
      const actionLabel = item.action_label || (isBlock ? '拦截' : '放行');
      const label = item.label || item.detector || 'API 主动防御';
      const detector = item.detector && item.detector !== label ? `（${item.detector}）` : '';
      const image = item.image || '（未知映像）';
      const stamp = item.created_text ? ` · ${item.created_text}` : '';
      return '<div class="guard-prompt api-decision-row" data-api-decision="' + escapeHtml(item.key || '') + '">' +
        '<div class="prompt-subject">' +
        `<span class="guard-tag ${isBlock ? 'warn' : ''}">${escapeHtml(actionLabel)}</span> ` +
        `<b>${escapeHtml(label)}</b>${escapeHtml(detector)} · ${escapeHtml(image)}${escapeHtml(stamp)}` +
        '</div><div class="prompt-actions">' +
        `<button class="btn btn-ghost btn-sm" type="button" data-forget-api-decision="${escapeHtml(item.key || '')}">忘记</button>` +
        '</div></div>';
    }).join('');
    box.querySelectorAll('[data-forget-api-decision]').forEach((button) => {
      button.addEventListener('click', () => forgetApiPromptDecision(button.dataset.forgetApiDecision));
    });
  }

  async function loadApiPromptDecisions(force = false) {
    const box = $('#api-defense-decisions');
    if (!box) return;
    const now = Date.now();
    if (!force && apiDecisionsLoaded && now - apiDecisionsAt < 5000) return;
    apiDecisionsAt = now;
    try {
      const data = await callApi('guard_prompt_decisions');
      if (!data || data.ok !== true) throw new Error(data?.error || '读取失败');
      apiDecisionsLoaded = true;
      renderApiPromptDecisions(data.decisions);
    } catch (error) {
      if ($('#api-defense-decisions-summary')) {
        $('#api-defense-decisions-summary').textContent = `读取已记住选择失败：${error.message}`;
      }
    }
  }

  async function forgetApiPromptDecision(key) {
    if (!key) return;
    try {
      const ok = await secureConfirm(
        '忘记 API 主动防御选择',
        '忘记后，同一映像与检测器再次命中会重新弹窗询问，请确认这是你期望的。',
        '忘记选择', false
      );
      if (!ok) return;
      const response = await callApi('guard_forget_prompt_decision', key);
      if (!response || response.ok !== true) throw new Error(response?.error || '操作失败');
      toast('已忘记该 API 处置选择');
      await loadApiPromptDecisions(true);
    } catch (error) {
      toast(`忘记选择失败：${error.message}`);
    }
  }

  async function clearApiPromptDecisions() {
    try {
      const ok = await secureConfirm(
        '清空已记住的 API 处置选择',
        '清空后，所有已记住的 API 主动防御选择都会失效，后续命中会重新弹窗询问。',
        '清空全部', true
      );
      if (!ok) return;
      const response = await callApi('guard_clear_prompt_decisions');
      if (!response || response.ok !== true) throw new Error(response?.error || '操作失败');
      toast(`已清空 ${Number(response.removed || 0)} 条 API 处置选择`);
      await loadApiPromptDecisions(true);
    } catch (error) {
      toast(`清空选择失败：${error.message}`);
    }
  }

  function readApiDefensePolicyForm() {
    const thresholdText = String($('#api-defense-chain-threshold')?.value ?? '0').trim();
    const threshold = Number(thresholdText);
    if (!Number.isInteger(threshold) || threshold < 0 || threshold > 10) {
      throw new Error('多阶段攻击链阈值需为 0–10 的整数');
    }
    const windowS = Number(String($('#api-defense-chain-window')?.value ?? '300').trim());
    if (!Number.isFinite(windowS) || windowS < 10 || windowS > 3600) {
      throw new Error('攻击链窗口需为 10–3600 秒');
    }
    const allowImages = String($('#api-defense-allow-images')?.value || '')
      .split(/[\r\n]+/).map((item) => item.trim()).filter(Boolean);
    const blockDetectors = Array.from(
      document.querySelectorAll('#api-defense-detectors input[type="checkbox"]:checked')
    ).map((input) => input.value);
    return {
      mode: $('#api-defense-mode')?.value === 'protect' ? 'protect' : 'monitor',
      kernel_guard_mode: String($('#api-defense-kernel-mode')?.value || 'auto'),
      builtin_api_rules: Boolean($('#api-defense-builtin-rules')?.checked),
      auto_block_after_critical: Boolean($('#api-defense-auto-fuse')?.checked),
      kill_chain_threshold: threshold,
      kill_chain_window_s: windowS,
      block_detectors: blockDetectors,
      allow_images: allowImages,
    };
  }

  function applyRecommendedApiDefensePolicy() {
    const modeEl = $('#api-defense-mode');
    if (modeEl) modeEl.value = 'protect';
    const kernelEl = $('#api-defense-kernel-mode');
    if (kernelEl) kernelEl.value = 'auto';
    const builtinEl = $('#api-defense-builtin-rules');
    if (builtinEl) builtinEl.checked = true;
    const fuseEl = $('#api-defense-auto-fuse');
    if (fuseEl) fuseEl.checked = true;
    const thresholdEl = $('#api-defense-chain-threshold');
    if (thresholdEl) thresholdEl.value = '3';
    const windowEl = $('#api-defense-chain-window');
    if (windowEl) windowEl.value = '300';
    apiDefenseDirty = true;
    const note = $('#api-defense-note');
    if (note) {
      note.textContent = '已填入推荐配置（防护模式、内核自动、内置规则、熔断、攻击链阈值 3/300 秒）；现有白名单与定向阻断保持不变。请点击「保存并应用」并确认后才会生效。';
    }
    toast('已填入推荐配置，请点击「保存并应用」确认生效');
  }

  async function saveApiDefensePolicy() {
    const button = $('#api-defense-save');
    try {
      const patch = readApiDefensePolicyForm();
      const risky = patch.mode === 'protect' || patch.kernel_guard_mode === 'block'
        || patch.block_detectors.length > 0 || patch.auto_block_after_critical;
      if (risky) {
        const ok = await secureConfirm(
          '保存 API 主动防御策略',
          '防护模式/定向阻断会让命中的同步 API 调用返回阻断建议，内核阻断会在调用生效前拦截；可能影响调试器、备份或运维工具。确认保存？',
          '保存并应用', true
        );
        if (!ok) return;
      }
      if (button) button.disabled = true;
      const response = await callApi('api_defense_configure', patch);
      if (!response || response.ok !== true) throw new Error(response?.error || '保存失败');
      apiDefenseDirty = false;
      renderApiDefenseStatus(response, { populate: true });
      toast(response.active
        ? 'API 主动防御策略已保存并热应用'
        : 'API 主动防御策略已保存，下次启动主动防御时生效');
    } catch (error) {
      toast(`保存 API 主动防御策略失败：${error.message}`);
    } finally {
      if (button) button.disabled = false;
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
      api_defense: Boolean($('#guard-api-defense') && $('#guard-api-defense').checked),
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
      realtime_scan: Boolean($('#guard-realtime') && $('#guard-realtime').checked),
      realtime_hvm: Boolean($('#guard-realtime-hvm') && $('#guard-realtime-hvm').checked),
      realtime_repair: Boolean($('#guard-realtime-repair') && $('#guard-realtime-repair').checked),
      self_ppl: Boolean($('#guard-self-ppl') && $('#guard-self-ppl').checked),
      behavior_action: ($('#guard-behavior-action') && $('#guard-behavior-action').value) || 'alert',
      sensitive_action: ($('#guard-sensitive-action') && $('#guard-sensitive-action').value) || 'alert',
      adaptive_defense: Boolean($('#guard-adaptive') && $('#guard-adaptive').checked),
      adaptive_action: ($('#guard-adaptive-action') && $('#guard-adaptive-action').value) || 'alert',
      etw_ti: 'off',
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
      memory_hvm_recheck: Boolean($('#memory-hvm-recheck') && $('#memory-hvm-recheck').checked),
      memory_guard_mode: ($('#memory-guard-mode') && $('#memory-guard-mode').value) || 'disabled',
      dirs,
    };
    let autoSwitched = false;
    if (options.ask && options.mode !== 'protect') {
      options.mode = 'protect';
      autoSwitched = true;
    }
    // 把各项高影响开关合并成一次确认，避免一次启动连续弹出近十个确认框。
    const impacts = [];
    if (autoSwitched) impacts.push('询问模式会按防护动作处置：本次将自动切换到防护模式');
    if (options.mode === 'protect') impacts.push('防护模式：恶意文件会被真实隔离，受保护项会被回滚');
    if (options.mode === 'protect' && options.behavior_action !== 'alert') {
      impacts.push(options.behavior_action === 'terminate'
        ? '行为链自动处置：命中 Office/浏览器/脚本宿主等父子链时会结束子进程（可能误伤宏/运维脚本）'
        : '行为链自动处置：命中 Office/浏览器/脚本宿主等父子链时会挂起子进程（可能误伤宏/运维脚本）');
    }
    if (options.mode === 'protect' && options.adaptive_action && options.adaptive_action !== 'alert') {
      impacts.push(options.adaptive_action === 'terminate'
        ? '自适应熔断：同一对象短时间内累计多个风险信号跨阈值后会结束调用方（可能误伤多步骤运维脚本）'
        : '自适应熔断：同一对象短时间内累计多个风险信号跨阈值后会挂起调用方（可能误伤多步骤运维脚本）');
    }
    if (options.mode === 'protect' && options.sensitive_action === 'block') {
      impacts.push('敏感动作阻断：命中引导区/磁盘/卷挂载点/账户口令/卷影备份等高置信命令规则时会终止发起进程（启动后观察处置，可能误伤运维脚本）');
    }
    if (options.memory_protection && options.memory_action === 'auto') {
      impacts.push('内存自动清除：命中高置信无文件攻击线索时会结束对应进程，并可按设置备份进程映像（JIT/业务程序可能被误伤）');
    }
    if (options.memory_protection && options.memory_guard_mode === 'block') {
      impacts.push('内核内存写入阻止：会剥离跨进程 PROCESS_VM_WRITE / PROCESS_VM_OPERATION 句柄权限（调试器、远程注入类运维工具可能受影响）');
    }
    if (options.r0_block) {
      impacts.push('R0 精确阻止：高置信判定会把不可信调用方加入内核进程阻止名单，名单内程序后续启动会被拒绝');
    }
    if (options.r0_registry_block) {
      impacts.push('注册表 R0 写前阻断：Winlogon/Run/服务/Defender 等系统加固键会在写入前被内核拒绝（系统更新/安装器写入也会失败）');
    }
    if (options.key_process_protection) {
      impacts.push('关键进程句柄保护：削减其他进程对 LSASS 等关键进程及 DreamAV 自身的危险句柄权限（不是 PPL，可能与备份/安全软件冲突）');
    }
    if (options.lateral_block) {
      impacts.push('横向渗透自动封禁：命中“远程共享访问 + 服务安装/计划任务创建”时，会通过 Windows 防火墙临时封禁来源 IP（可能误封运维主机）');
    }
    if (options.bruteforce_block) {
      impacts.push('暴破自动封禁：同一来源 IP 失败登录超过阈值时，会通过 Windows 防火墙临时封禁该 IP（NAT 后方用户可能被一并封禁）');
    }
    const impactMessage = impacts.length
      ? `启动后将同时启用以下高影响能力：\n${impacts.map((line) => `• ${line}`).join('\n')}\n\n确认启用并启动主动防御？`
      : '启动会改变本机文件、进程和持久化防护状态。确认启动？';
    if (!await secureConfirm('启动主动防御', impactMessage, impacts.length ? '启用并启动' : '启动', impacts.length > 0)) return;
    if (autoSwitched) { const modeEl = $('#guard-mode'); if (modeEl) modeEl.value = 'protect'; }
    if ($('#guard-start').disabled) return;
    guardStarting = true;
    renderGuardStatus();
    try {
      const response = await callApi('guard_start', options);
      if (response?.ok !== true) throw new Error(response?.error || '未确认启动');
      if (!guardStopping) {
        if (response.backend_note) {
          toast(`主动防御已启动，但${response.backend_note}`, 'warn');
        } else if (response.wesp?.ok === false) {
          toast(`主动防御已启动；WESP 未启动：${response.wesp.error}`, 'warn');
        } else {
          toast(`主动防御已启动（后端：${defenseBackendLabel(response.backend || 'wesp')}${autoSwitched ? ' · 已自动切换到防护模式' : ''}）`);
        }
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
    if (!pattern) { toast('请填写匹配内容'); return; }
    if (!await secureConfirm('添加防御规则', `规则「${name}」会改变主动防御匹配行为。`, '添加', true)) return;
    const response = await callApi('guard_rule_add', name, target, pattern, action, severity, '');
    if (!response.ok) { toast(response.error || '添加失败'); return; }
    toast('规则已添加');
    if ($('#guard-rule-pattern')) $('#guard-rule-pattern').value = '';
    await refreshGuardRules();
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
    if (response?.ok) await loadApiPromptDecisions(true);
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
      const pack = data && data.intel_pack;
      let packText = '';
      if (pack && pack.available && pack.counts) {
        const pc = pack.counts;
        packText = `；DreamAV 情报库：白指纹 ${Number(pc.fingerprint_white || 0).toLocaleString()} / 黑指纹 ${Number(pc.fingerprint_black || 0).toLocaleString()} / 恶意域名 ${Number(pc.domains || 0).toLocaleString()}`;
      }
      $('#url-note').textContent = (max && count >= max
        ? `${base}（已达本地库上限 ${max.toLocaleString()} 条）`
        : `${base}${max ? `（本地库上限 ${max.toLocaleString()} 条）` : ''}`) + packText;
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
    if (kind === 'restore') {
      if (!await secureConfirm('还原隔离文件',
        `将把 ${hashes.length} 个隔离文件写回原位置。若其中仍有恶意文件，可能被再次运行；请确认已核实来源安全。`,
        '还原文件', true)) return;
    } else if (!await secureConfirm('永久删除隔离文件',
      `将永久删除 ${hashes.length} 条隔离记录及其隔离文件，删除后无法恢复。`, '永久删除', true)) {
      return;
    }
    try {
      const response = kind === 'restore'
        ? await callApi('quarantine_restore', hashes)
        : await callApi('quarantine_delete', hashes);
      if (!response.ok) {
        const detail = Array.isArray(response.failed) && response.failed.length
          ? `：${response.failed[0]}` : '';
        toast((response.error || '操作失败') + detail); return;
      }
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
    if (window.DreamAVLogCenter && typeof window.DreamAVLogCenter.refresh === 'function') {
      await window.DreamAVLogCenter.refresh({ force: true });
    }
  }

  function startLogPolling() {
    stopLogPolling();
    if (window.DreamAVLogCenter && typeof window.DreamAVLogCenter.start === 'function') {
      window.DreamAVLogCenter.start();
    }
  }

  /* ---------------------------------------------------------------- 安全时间线 */
  function timelineTime(event) {
    const ts = Number(event.ts);
    if (!Number.isFinite(ts) || ts <= 0) return event.time || '—';
    const date = new Date(ts * 1000);
    const now = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    const clock = `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
    const sameDay = date.getFullYear() === now.getFullYear()
      && date.getMonth() === now.getMonth() && date.getDate() === now.getDate();
    if (sameDay) return clock;
    const sameYear = date.getFullYear() === now.getFullYear();
    const day = `${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
    return sameYear ? `${day} ${clock.slice(0, 5)}` : `${date.getFullYear()}-${day} ${clock.slice(0, 5)}`;
  }

  function timelineFullTime(event) {
    const ts = Number(event.ts);
    if (!Number.isFinite(ts) || ts <= 0) return event.time || '—';
    return new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false });
  }

  function renderTimelineMore(data) {
    const btn = $('#timeline-more');
    const hint = $('#timeline-more-hint');
    if (!btn) return;
    const events = (data && data.events) || [];
    const stats = (data && data.stats) || {};
    const total = Number(stats.total || 0);
    const limit = Number(state.timelineLimit) || 300;
    const canMore = limit < 1000 && events.length >= limit;
    btn.hidden = !canMore;
    btn.disabled = false;
    btn.textContent = `加载更早的事件（当前 ${events.length} 条）`;
    if (hint) {
      if (canMore) hint.textContent = `下一次将读取最近 ${Math.min(1000, limit * 2)} 条`;
      else if (limit >= 1000 && total > events.length) hint.textContent = '已达到单次显示上限 1000 条，可用筛选缩小范围';
      else hint.textContent = '';
    }
  }

  function syncTimelineExportBtn() {
    const count = Array.isArray(state.timelineEvents) ? state.timelineEvents.length : 0;
    const btn = $('#timeline-export-btn');
    if (btn) {
      btn.disabled = count <= 0;
      btn.title = count > 0
        ? `导出当前筛选的时间线事件（${count} 条）到所选目录`
        : '当前没有可导出的时间线事件';
    }
    const csvBtn = $('#timeline-export-csv');
    if (csvBtn) {
      csvBtn.disabled = count <= 0;
      csvBtn.textContent = count > 0 ? `导出 CSV（${count}）` : '导出 CSV';
    }
  }

  function setTimelineExportMenuOpen(open) {
    const menu = $('#timeline-export-menu');
    const button = $('#timeline-export-btn');
    if (!menu || !button) return;
    menu.hidden = !open;
    button.setAttribute('aria-expanded', String(open));
  }

  function timelineCsvTime(event) {
    const ts = Number(event && event.ts);
    if (!Number.isFinite(ts) || ts <= 0) return String((event && event.time) || '');
    const date = new Date(ts * 1000);
    const pad = (n) => String(n).padStart(2, '0');
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} `
      + `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
  }

  function csvField(value) {
    let text = value == null ? '' : String(value);
    if (text && /^[=+\-@\t\r]/.test(text)) text = `'${text}`;
    return `"${text.replace(/"/g, '""')}"`;
  }

  function exportTimelineCsv() {
    const events = Array.isArray(state.timelineEvents) ? state.timelineEvents : [];
    if (!events.length) { toast('当前没有可导出的时间线事件'); return; }
    const kindLabels = { process: '进程', file: '文件', registry: '注册表', autostart: '自启动', network: '网络', scan: '扫描' };
    const severityLabels = { critical: '严重', high: '高危', medium: '中危', info: '信息' };
    const header = ['时间', '事件ID', '类型', '严重度', '关键标记', '标记备注', '进程', '进程ID', '路径', '规则ID', '详情', '命令行', '祖先链'];
    const rows = [header];
    events.forEach((event) => {
      const chain = Array.isArray(event.ancestry) && event.ancestry.length
        ? event.ancestry.slice(0, 5).reverse().map((item) => (item && (item.name || item.path)) || '').filter(Boolean).join(' > ')
        : '';
      rows.push([
        timelineCsvTime(event),
        event.id || '',
        kindLabels[event.kind] || event.kind || '',
        severityLabels[event.severity] || event.severity || '',
        event.marked ? '是' : '否',
        event.marked ? (event.mark_note || '') : '',
        event.process || '',
        event.pid == null ? '' : String(event.pid),
        event.path || '',
        event.rule_id || '',
        event.detail || '',
        event.command || '',
        chain,
      ]);
    });
    const csv = '\ufeff' + rows.map((row) => row.map(csvField).join(',')).join('\r\n') + '\r\n';
    const now = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
    const filename = `dreamav-timeline-${stamp}.csv`;
    try {
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      link.style.display = 'none';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 4000);
      toast(`已导出 ${events.length} 条时间线事件：${filename}`);
    } catch (error) {
      toast(`导出时间线 CSV 失败：${error.message || error}`);
    }
  }

  async function exportTimelineData(fmt) {
    setTimelineExportMenuOpen(false);
    const events = Array.isArray(state.timelineEvents) ? state.timelineEvents : [];
    if (!events.length) { toast('当前没有可导出的时间线事件'); return; }
    let directory = '';
    const hasHost = Boolean(window.chrome && window.chrome.webview);
    if (hasHost) {
      // 桌面宿主有目录选择框：用户取消（返回空）就直接中止
      let picked = [];
      try {
        picked = await callApi('pick_folders');
      } catch { picked = []; }
      if (!Array.isArray(picked) || !picked.length) return;
      directory = picked[0];
    }
    // 浏览器/HTTP 模式拿不到原生选择框：退回默认报告目录
    try {
      const query = ($('#timeline-filter') && $('#timeline-filter').value.trim()) || '';
      const kind = ($('#timeline-kind') && $('#timeline-kind').value) || '';
      const severity = ($('#timeline-severity') && $('#timeline-severity').value) || '';
      const markedOnly = Boolean($('#timeline-marked-only') && $('#timeline-marked-only').checked);
      const args = directory
        ? [fmt, directory, state.timelineLimit || 300, query, kind, severity, markedOnly]
        : [fmt, '', state.timelineLimit || 300, query, kind, severity, markedOnly];
      const response = await callApi('timeline_export', ...args);
      if (!response || response.ok === false) {
        throw new Error((response && response.error) || '导出失败');
      }
      toast(`已导出 ${response.count || 0} 条时间线事件（${String(fmt).toUpperCase()}）：${response.path || ''}`);
    } catch (error) {
      toast(`导出失败：${error.message}`);
    }
  }

  function renderTimeline(data) {
    const box = $('#timeline-list');
    if (!box) return;
    const events = (data && data.events) || [];
    state.timelineEvents = events;
    state.timelineMeta = {
      total: Number((data && data.stats && data.stats.total) || 0),
      limit: Number(state.timelineLimit) || 300,
      loadedAt: Date.now(),
    };
    syncTimelineExportBtn();
    const stats = (data && data.stats) || {};
    const summary = (data && data.summary) || {};
    const markedCount = Number((data && data.marks_count) || summary.marked || 0);
    if ($('#timeline-stats')) {
      const total = Number(stats.total || 0);
      const limit = Number(state.timelineLimit) || 300;
      const filterActive = Boolean(
        ($('#timeline-filter') && $('#timeline-filter').value.trim())
        || ($('#timeline-kind') && $('#timeline-kind').value)
        || ($('#timeline-severity') && $('#timeline-severity').value)
        || ($('#timeline-marked-only') && $('#timeline-marked-only').checked)
      );
      const countText = filterActive
        ? `共 ${total} 条 · 筛选后显示 ${events.length} 条${events.length >= limit ? `（最近 ${limit} 条范围内）` : ''}`
        : `共 ${total} 条 · 当前显示 ${events.length} 条${total > events.length ? `（最近 ${limit} 条范围内）` : ''}`;
      $('#timeline-stats').textContent = countText +
        ` · 关键标记 ${summary.marked || 0}${markedCount && data && data.marked_only ? ` / 全部 ${markedCount}` : ''}` +
        (data && data.errors && data.errors.length ? ` · ${data.errors.join('；')}` : '');
    }
    const chipsBox = $('#enh-timeline-chips');
    if (chipsBox) {
      const chips = [];
      if (summary.total) {
        chips.push(`<span class="enh-chip is-strong">当前 ${summary.total} 条</span>`);
        chips.push(`<span class="enh-chip is-star">关键标记 ${summary.marked || 0}</span>`);
        const sev = summary.by_severity || {};
        if (sev.critical) chips.push(`<span class="enh-chip is-critical">严重 ${sev.critical}</span>`);
        if (sev.high) chips.push(`<span class="enh-chip is-high">高危 ${sev.high}</span>`);
        if (sev.medium) chips.push(`<span class="enh-chip is-medium">中危 ${sev.medium}</span>`);
        const topRules = Array.isArray(summary.top_rules) ? summary.top_rules.slice(0, 2) : [];
        topRules.forEach((row) => chips.push(`<span class="enh-chip">规则 ${escapeHtml(String(row.id || row.name || ''))} × ${Number(row.count) || 0}</span>`));
        const topProcs = Array.isArray(summary.top_processes) ? summary.top_processes.slice(0, 2) : [];
        topProcs.forEach((row) => chips.push(`<span class="enh-chip">进程 ${escapeHtml(String(row.name || row.id || ''))} × ${Number(row.count) || 0}</span>`));
      }
      chipsBox.innerHTML = chips.join('');
    }
    if (!events.length) {
      box.innerHTML = '<div class="tl-empty"><div class="tl-empty-icon">'
        + '<svg class="icon"><use href="#i-history"/></svg></div>'
        + '<div class="tl-empty-title">没有匹配的事件</div>'
        + '<p class="tl-empty-text">调整筛选条件，或启动主动防御、执行一次扫描后再看。</p></div>';
      renderTimelineMore(data);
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
      const markNote = event.marked && event.mark_note
        ? `<div class="timeline-mark-note">关键备注：${escapeHtml(event.mark_note)}</div>` : '';
      return `<div class="timeline-item ${event.marked ? 'is-marked' : ''}" data-event-id="${escapeHtml(String(event.id || ''))}" data-fingerprint="${escapeHtml(event.fingerprint || '')}">
        <div class="timeline-time" title="${escapeHtml(timelineFullTime(event))}">${escapeHtml(timelineTime(event))}</div>
        <div class="timeline-main">
          <div class="timeline-head"><span class="timeline-kind">${kind}</span>
            <span class="timeline-title">${title}</span>
            <button class="mini-btn enh-mark-btn ${event.marked ? 'is-marked' : ''}" type="button" data-enh-mark="${escapeHtml(String(event.id || ''))}" data-enh-fp="${escapeHtml(event.fingerprint || '')}" data-enh-marked="${event.marked ? '1' : '0'}" title="${event.marked ? '已标记关键事件；点击取消' : '标记为关键事件'}">${event.marked ? '★ 已标记' : '☆ 标记关键'}</button>
            ${event.pid ? `<button class="mini-btn" type="button" data-tree-pid="${escapeHtml(event.pid)}">进程树</button>` : ''}
            <button class="mini-btn" type="button" data-evidence-pid="${escapeHtml(event.pid || '')}" data-evidence-path="${escapeHtml(event.path || '')}">证据包</button>
            ${event.pid ? `<button class="mini-btn" type="button" data-respond-pid="${escapeHtml(event.pid)}" data-respond-path="${escapeHtml(event.path || '')}">应急响应</button>` : ''}</div>
          ${detail ? `<div class="timeline-detail">${escapeHtml(String(detail).slice(0, 500))}</div>` : ''}
          ${chain ? `<div class="timeline-chain">祖先：${escapeHtml(chain)}</div>` : ''}
          ${rule}${markNote}
        </div>
      </div>`;
    }).join('');
    renderTimelineMore(data);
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

  async function loadTimeline(options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    if (opts.resetLimit) state.timelineLimit = 300;
    const limit = Number(state.timelineLimit) || 300;
    const seq = ++state.timelineSeq;
    const box = $('#timeline-list');
    const errBox = $('#timeline-error');
    if (errBox) { errBox.hidden = true; errBox.textContent = ''; }
    const hadContent = Boolean(box && box.querySelector('.timeline-item, .tl-empty'));
    if (box && !hadContent) box.innerHTML = '<p class="panel-note">正在读取时间线…</p>';
    if (box) box.setAttribute('aria-busy', 'true');
    state.timelineLoading = true;
    const moreBtn = $('#timeline-more');
    if (moreBtn && opts.fromMore) { moreBtn.disabled = true; moreBtn.textContent = '正在加载…'; }
    try {
      const query = ($('#timeline-filter') && $('#timeline-filter').value.trim()) || '';
      const kind = ($('#timeline-kind') && $('#timeline-kind').value) || '';
      const severity = ($('#timeline-severity') && $('#timeline-severity').value) || '';
      const markedOnly = Boolean($('#timeline-marked-only') && $('#timeline-marked-only').checked);
      const data = await callApi('timeline_events', limit, query, kind, severity, null, 0, markedOnly);
      if (seq !== state.timelineSeq) return;
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取失败');
      renderTimeline(data);
    } catch (error) {
      if (seq !== state.timelineSeq) return;
      if (errBox) {
        errBox.hidden = false;
        errBox.textContent = `读取时间线失败：${error.message || '未知错误'}`;
      }
      if (box && !hadContent) {
        box.innerHTML = `<p class="panel-note is-error-text">读取时间线失败：${escapeHtml(error.message || '未知错误')}</p>`;
      }
    } finally {
      if (seq === state.timelineSeq) {
        state.timelineLoading = false;
        if (box) box.removeAttribute('aria-busy');
        if (moreBtn && !moreBtn.hidden) {
          moreBtn.disabled = false;
          if (moreBtn.textContent === '正在加载…') {
            const shown = box ? box.querySelectorAll('.timeline-item').length : 0;
            moreBtn.textContent = shown > 0 ? `加载更早的事件（当前 ${shown} 条）` : '加载更早的事件';
          }
        }
      }
    }
  }

  function scheduleTimelineLoad(immediate) {
    if (state.panel !== 'timeline') return;
    clearTimeout(state.timelineDebounce);
    if (immediate) {
      loadTimeline({ resetLimit: true });
      return;
    }
    state.timelineDebounce = setTimeout(() => {
      if (state.panel === 'timeline') loadTimeline({ resetLimit: true });
    }, 220);
  }

  /* ---------------------------------------------------------------- 威胁溯源 */
  const TRACE_NODE_W = 188;
  const TRACE_NODE_H = 100;
  const TRACE_GAP_X = 38;
  const TRACE_GAP_Y = 16;
  const TRACE_PAD = 22;
  let tracePollTimer = null;
  let traceResizeTimer = null;

  function stopTracePolling() {
    if (tracePollTimer) {
      clearInterval(tracePollTimer);
      tracePollTimer = null;
    }
  }

  function startTracePolling() {
    stopTracePolling();
    tracePollTimer = setInterval(() => {
      if (state.panel !== 'trace' || document.hidden) return;
      const listView = $('#trace-list-view');
      if (!listView || listView.hidden) return;
      loadTraceList({ silent: true });
    }, 5000);
  }

  function traceTimeAgo(ts) {
    const value = Number(ts) || 0;
    if (!value) return '—';
    const diff = Math.max(0, Date.now() / 1000 - value);
    if (diff < 60) return '刚刚';
    if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
    if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
    if (diff < 86400 * 2) return '昨天';
    if (diff < 86400 * 7) return `${Math.floor(diff / 86400)} 天前`;
    const date = new Date(value * 1000);
    return `${date.getMonth() + 1} 月 ${date.getDate()} 日`;
  }

  function traceDecisionBadge(label, tone) {
    if (!label) return '';
    return `<span class="trace-badge" data-tone="${escapeHtml(tone || 'muted')}">${escapeHtml(label)}</span>`;
  }

  function renderTraceHero(stats) {
    const s = stats || {};
    if ($('#trace-stat-total')) $('#trace-stat-total').textContent = String(s.total || 0);
    if ($('#trace-stat-blocked')) {
      $('#trace-stat-blocked').textContent = String((Number(s.blocked) || 0) + (Number(s.quarantined) || 0));
    }
    if ($('#trace-stat-blocked-label')) {
      $('#trace-stat-blocked-label').textContent = s.total ? `已处置 · ${Number(s.handled_rate) || 0}%` : '已处置';
    }
    if ($('#trace-stat-alert')) $('#trace-stat-alert').textContent = String(s.alert || 0);
    if ($('#trace-ignore-toggle-label')) {
      $('#trace-ignore-toggle-label').textContent = `显示已忽略${s.ignored ? ` (${s.ignored})` : ''}`;
    }
  }

  function renderTraceTelemetry(telemetry) {
    if (telemetry) state.trace.telemetry = telemetry;
    const pill = $('#trace-telemetry-pill');
    if (!pill) return;
    const info = state.trace.telemetry || {};
    pill.textContent = info.label || '遥测来源按记录标注';
    pill.title = info.reason || info.label || '';
    pill.classList.toggle('is-warn', !info.etw_ti_active);
  }

  function renderTraceInsights(data) {
    const trend = (data && data.trend) || [];
    const bars = $('#trace-trend-bars');
    if (bars) {
      if (!trend.length) {
        bars.innerHTML = '<span class="trace-insight-empty">暂无数据</span>';
      } else {
        const max = Math.max(1, ...trend.map((item) => Number(item.count) || 0));
        bars.innerHTML = trend.map((item, index) => {
          const count = Number(item.count) || 0;
          const blocked = Number(item.blocked) || 0;
          const height = count ? Math.max(12, Math.round((count / max) * 100)) : 4;
          const blockedPct = count ? Math.round((blocked / count) * 100) : 0;
          const isToday = index === trend.length - 1;
          return `<div class="trace-trend-col${isToday ? ' is-today' : ''}" title="${escapeHtml(String(item.date))}：${count} 个威胁，已处置 ${blocked} 个">
            <span class="trace-trend-count">${count || ''}</span>
            <div class="trace-trend-track"><div class="trace-trend-fill" style="height:${height}%"><i style="height:${blockedPct}%"></i></div></div>
            <span class="trace-trend-date">${escapeHtml(String(item.date || ''))}</span>
          </div>`;
        }).join('');
      }
    }
    if ($('#trace-trend-sub')) {
      const total = trend.reduce((sum, item) => sum + (Number(item.count) || 0), 0);
      const handled = trend.reduce((sum, item) => sum + (Number(item.blocked) || 0), 0);
      $('#trace-trend-sub').textContent = total ? `共 ${total} 起 · 已处置 ${handled} 起` : '近 7 天暂无威胁';
    }
    const topBox = $('#trace-top-tech');
    const top = (data && data.top_techniques) || [];
    if (topBox) {
      topBox.innerHTML = top.length
        ? top.map((item) => `<span class="trace-tech-chip"><b>${escapeHtml(String(item.technique || ''))}</b><i>×${escapeHtml(String(item.count || 0))}</i></span>`).join('')
        : '<span class="trace-insight-empty">暂无 ATT&amp;CK 技术统计</span>';
    }
    if ($('#trace-top-sub')) {
      $('#trace-top-sub').textContent = top.length ? '按涉及案件数排序' : '—';
    }
  }

  function renderTraceList(data) {
    const box = $('#trace-list');
    if (!box) return;
    const traces = (data && data.traces) || [];
    const stats = (data && data.stats) || {};
    state.trace.list = traces;
    state.trace.stats = stats;
    state.trace.settings = (data && data.settings) || {};
    // 以界面控件为准，避免旧请求回包把用户刚切换的排序/状态选项改回去
    state.trace.sort = ($('#trace-sort') && $('#trace-sort').value) || (data && data.sort) || 'newest';
    state.trace.statusKey = ($('#trace-status') && $('#trace-status').value) || (data && data.status) || 'all';
    const visibleIds = new Set(traces.map((trace) => String(trace.id || '')));
    state.trace.checked.forEach((id) => { if (!visibleIds.has(id)) state.trace.checked.delete(id); });
    renderTraceHero(stats);
    renderTraceTelemetry(data && data.telemetry);
    renderTraceInsights(data);
    if ($('#trace-fold-duplicates') && typeof state.trace.settings.fold_duplicates === 'boolean') {
      $('#trace-fold-duplicates').checked = state.trace.settings.fold_duplicates;
    }
    const query = ($('#trace-search') && $('#trace-search').value.trim()) || '';
    const decision = ($('#trace-decision') && $('#trace-decision').value) || '';
    const severity = ($('#trace-severity') && $('#trace-severity').value) || '';
    const range = ($('#trace-range') && $('#trace-range').value) || 'all';
    const statusKey = state.trace.statusKey || 'all';
    if (!traces.length) {
      const filtered = Boolean(query || decision || severity || range !== 'all' || statusKey !== 'all');
      box.innerHTML = `<div class="trace-empty">
        <div class="trace-empty-icon"><svg class="icon"><use href="#i-trace"/></svg></div>
        <div class="trace-empty-title">${filtered ? '没有匹配的威胁' : '暂无可溯源的威胁'}</div>
        <p class="trace-empty-text">${filtered
          ? '换一个关键词，或清空裁决 / 严重度 / 时间范围 / 处置状态筛选后再试。'
          : '主动防御、WESP 或扫描引擎检出并记录威胁后，这里会自动还原操作时间线与攻击链；也可以点击「运行样本演练」查看完整演练。'}</p>
      </div>`;
      renderTraceBatchUI();
      return;
    }
    box.innerHTML = traces.map((trace) => {
      const chainSteps = String(trace.summary || '').split(' → ').filter(Boolean).slice(0, 4);
      const chips = chainSteps.map((step) => `<span class="trace-chain-chip">${escapeHtml(step)}</span>`)
        .join('<svg class="icon icon-12 trace-chip-arrow"><use href="#i-chevron-right"/></svg>');
      const proc = trace.process
        ? `<span class="trace-card-proc">${escapeHtml(trace.process)}${trace.pid ? ` · PID ${escapeHtml(String(trace.pid))}` : ''}</span>`
        : '';
      const nodeCount = Number((trace.stats && trace.stats.nodes) || 0);
      const related = Number(trace.related_count) || 0;
      const iocs = Number(trace.ioc_count) || 0;
      const demoTag = trace.demo_telemetry ? '<span class="trace-mini-tag is-demo">演示遥测</span>' : '';
      const ignoredTag = trace.ignored ? '<span class="trace-mini-tag is-ignored">已忽略误报</span>' : '';
      const statusCode = trace.status || 'open';
      const statusTag = `<span class="trace-mini-tag is-case" data-status="${escapeHtml(statusCode)}">${escapeHtml(trace.status_label || '待处理')}</span>`;
      const noteTag = trace.case_note ? `<span class="trace-mini-tag is-note" title="${escapeHtml(String(trace.case_note))}">有备注</span>` : '';
      const checked = state.trace.checked.has(String(trace.id || ''));
      return `<button class="trace-card${trace.ignored ? ' is-ignored' : ''}${checked ? ' is-checked' : ''}" type="button" data-trace-id="${escapeHtml(String(trace.id || ''))}">
        <span class="trace-card-check" aria-hidden="true">${checked ? '✓' : ''}</span>
        <div class="trace-card-head">
          <span class="trace-card-title">${escapeHtml(trace.title || '可疑行为')}</span>
          <span class="trace-card-tags">${demoTag}${statusTag}${noteTag}${ignoredTag}${traceDecisionBadge(trace.decision_label, trace.decision_tone)}</span>
        </div>
        <div class="trace-card-meta">
          <span>${escapeHtml(traceTimeAgo(trace.last_ts))}</span>
          <span>第 ${escapeHtml(String(trace.seq || '—'))} 个威胁</span>
          <span>${escapeHtml(trace.category || '可疑行为')}</span>
          <span>${escapeHtml(trace.severity_label || '')}</span>
          <span>${nodeCount} 个节点</span>
          ${iocs ? `<span>IOC ${iocs}</span>` : ''}
          ${related ? `<span class="trace-card-related">同源 ${related}</span>` : ''}
          ${proc}
        </div>
        <div class="trace-card-chain">${chips || `<span class="trace-card-detail">${escapeHtml(String(trace.detail || '').slice(0, 120))}</span>`}</div>
      </button>`;
    }).join('');
    renderTraceBatchUI();
  }

  function renderTraceBatchUI() {
    const t = state.trace;
    const list = $('#trace-list');
    if (list) list.classList.toggle('is-batch', Boolean(t.batchMode));
    const toggle = $('#trace-batch-toggle');
    if (toggle) {
      toggle.classList.toggle('is-active', Boolean(t.batchMode));
      toggle.textContent = t.batchMode ? '退出批量' : '批量管理';
      toggle.setAttribute('aria-pressed', t.batchMode ? 'true' : 'false');
    }
    const bar = $('#trace-batch-bar');
    if (bar) bar.hidden = !t.batchMode;
    const traces = t.list || [];
    const visibleIds = traces.map((trace) => String(trace.id || ''));
    const checkedIds = visibleIds.filter((id) => t.checked.has(id));
    const info = $('#trace-batch-info');
    if (info) info.textContent = `已选 ${checkedIds.length} / ${visibleIds.length} 个案件`;
    const all = $('#trace-batch-select-all');
    if (all) {
      all.checked = visibleIds.length > 0 && checkedIds.length === visibleIds.length;
      all.indeterminate = checkedIds.length > 0 && checkedIds.length < visibleIds.length;
      all.disabled = !visibleIds.length;
    }
    $$('#trace-batch-bar [data-trace-batch]').forEach((button) => {
      const action = button.dataset.traceBatch || '';
      if (action === 'clear_ignored') {
        button.disabled = Boolean(t.batchBusy) || !(Number((t.stats || {}).ignored) > 0);
      } else {
        button.disabled = Boolean(t.batchBusy) || !checkedIds.length;
      }
    });
  }

  function refreshTraceCardChecks() {
    const t = state.trace;
    $$('#trace-list [data-trace-id]').forEach((card) => {
      const on = t.checked.has(String(card.dataset.traceId || ''));
      card.classList.toggle('is-checked', on);
      const mark = card.querySelector('.trace-card-check');
      if (mark) mark.textContent = on ? '✓' : '';
    });
    renderTraceBatchUI();
  }

  function setTraceBatchMode(enabled) {
    const t = state.trace;
    t.batchMode = Boolean(enabled);
    if (!t.batchMode) t.checked.clear();
    refreshTraceCardChecks();
  }

  function showTraceBatchResult(html) {
    const box = $('#trace-batch-result');
    if (!box) return;
    if (!html) {
      box.hidden = true;
      box.innerHTML = '';
      return;
    }
    box.hidden = false;
    box.innerHTML = html;
  }

  async function runTraceBatch(action) {
    const t = state.trace;
    if (t.batchBusy) return;
    const clicked = ($('#trace-batch-bar button.is-busy'));
    const ids = (t.list || []).map((trace) => String(trace.id || ''))
      .filter((id) => id && t.checked.has(id));
    let confirmTitle = '';
    let confirmText = '';
    let confirmLabel = '执行';
    let includeCommands = true;
    if (action === 'ignore') {
      if (!ids.length) { toast('请先勾选案件'); return; }
      confirmTitle = '批量标记误报';
      confirmText = `把选中的 ${ids.length} 个案件标记为误报并从默认列表隐藏？之后可在「显示已忽略」中恢复。`;
      confirmLabel = '标记误报';
    } else if (action === 'unignore') {
      if (!ids.length) { toast('请先勾选案件'); return; }
      confirmTitle = '恢复所选案件';
      confirmText = `把选中的 ${ids.length} 个案件的误报标记移除，让它们重新出现在默认列表？`;
      confirmLabel = '恢复显示';
    } else if (action === 'clear_ignored') {
      confirmTitle = '清理全部忽略标记';
      confirmText = '清空全部误报忽略标记，让所有被隐藏的案件重新显示？只影响本机展示状态，不会删除原始时间线日志。';
      confirmLabel = '清理标记';
    } else if (action === 'export') {
      includeCommands = Boolean($('#trace-batch-commands') && $('#trace-batch-commands').checked);
      if (ids.length) {
        confirmTitle = '导出证据包 ZIP';
        confirmText = `把选中的 ${ids.length} 个案件导出为证据包 ZIP（JSON / CSV / HTML / SVG / PNG + SHA-256 清单）？`;
      } else {
        const activeCount = Math.max(0, Number((t.stats || {}).total) || 0);
        if (!activeCount) { toast('当前没有可导出的案件'); return; }
        confirmTitle = '导出全部证据包';
        confirmText = `未勾选案件，将把当前全部未忽略案件（${activeCount} 个）打包为一个证据包 ZIP，继续？`;
      }
      confirmLabel = '导出';
    } else {
      return;
    }
    if (!await uiConfirm(confirmTitle, confirmText, confirmLabel, action === 'ignore' || action === 'clear_ignored')) return;
    t.batchBusy = true;
    if (clicked) clicked.classList.add('is-busy');
    renderTraceBatchUI();
    try {
      const args = action === 'export'
        ? ['threat_trace_batch', 'export', ids, includeCommands]
        : (action === 'clear_ignored'
          ? ['threat_trace_batch', 'clear_ignored', []]
          : ['threat_trace_batch', action, ids]);
      const res = await callApi(...args);
      if (!res || !res.ok) throw new Error((res && res.error) || '批量操作失败');
      if (action === 'ignore') {
        ids.forEach((id) => t.checked.delete(id));
        toast(`已批量标记 ${res.count || ids.length} 个案件为误报`);
        await loadTraceList({ silent: true });
      } else if (action === 'unignore') {
        if (res.count) {
          ids.forEach((id) => t.checked.delete(id));
          toast(`已恢复 ${res.count} 个案件的显示`);
          await loadTraceList({ silent: true });
        } else {
          toast(res.message || '所选案件均未被标记为误报');
        }
      } else if (action === 'clear_ignored') {
        t.checked.clear();
        toast(res.count ? `已清理 ${res.count} 个忽略标记` : '当前没有忽略标记需要清理');
        await loadTraceList({ silent: true });
      } else if (action === 'export') {
        t.lastExportDir = res.out_dir || '';
        const missing = Array.isArray(res.missing) && res.missing.length
          ? `<span class="trace-batch-warn">${missing.length} 个已失效案件未导出</span>` : '';
        showTraceBatchResult(`<div class="trace-batch-result-main">
            <span class="trace-batch-result-label">证据包已导出</span>
            <span class="trace-export-result-path mono">${escapeHtml(res.path || res.filename || '')}</span>
            <span class="trace-batch-result-meta">${escapeHtml(String(res.count || 0))} 个案件 · ${escapeHtml(String(res.file_count || 0))} 个文件 · 含 manifest.json SHA-256 清单${missing}</span>
          </div>
          <div class="trace-export-result-actions">
            <button class="btn btn-sm btn-secondary" type="button" data-trace-open="${escapeHtml(res.path || '')}">
              <svg class="icon"><use href="#i-external"/></svg>打开压缩包
            </button>
            ${res.out_dir ? `<button class="btn btn-sm btn-secondary" type="button" data-trace-open-dir="${escapeHtml(res.out_dir)}">打开所在文件夹</button>` : ''}
          </div>`);
        toast(`证据包已导出（${res.count || 0} 个案件）`);
      }
    } catch (error) {
      toast(`批量操作失败：${error.message}`);
    } finally {
      t.batchBusy = false;
      if (clicked) clicked.classList.remove('is-busy');
      renderTraceBatchUI();
    }
  }

  async function loadTraceList(options = {}) {
    if (state.panel !== 'trace') return;
    const t = state.trace;
    if (t.loading) { t.reloadQueued = true; return; }
    t.loading = true;
    const box = $('#trace-list');
    if (!options.silent && !t.loaded && box) {
      box.innerHTML = '<p class="panel-note trace-loading">正在读取本机日志并还原威胁链…</p>';
    }
    try {
      const query = ($('#trace-search') && $('#trace-search').value.trim()) || '';
      const decision = ($('#trace-decision') && $('#trace-decision').value) || '';
      const severity = ($('#trace-severity') && $('#trace-severity').value) || '';
      const range = ($('#trace-range') && $('#trace-range').value) || 'all';
      const includeIgnored = Boolean($('#trace-include-ignored') && $('#trace-include-ignored').checked);
      const sort = ($('#trace-sort') && $('#trace-sort').value) || 'newest';
      const statusKey = ($('#trace-status') && $('#trace-status').value) || 'all';
      const data = await callApi('threat_trace_list', 100, query, decision, severity, range, includeIgnored, sort, statusKey);
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取失败');
      t.loaded = true;
      renderTraceList(data);
    } catch (error) {
      if (box) box.innerHTML = `<p class="panel-note is-error-text">读取威胁溯源失败：${escapeHtml(error.message)}</p>`;
    } finally {
      t.loading = false;
      if (t.reloadQueued) {
        t.reloadQueued = false;
        loadTraceList({ silent: true });
      }
    }
  }

  function setTraceExportMenu(open) {
    state.trace.exportOpen = Boolean(open);
    const menu = $('#trace-export-menu');
    const button = $('#trace-export-btn');
    if (menu) menu.hidden = !state.trace.exportOpen;
    if (button) button.setAttribute('aria-expanded', state.trace.exportOpen ? 'true' : 'false');
  }

  function showTraceList() {
    const t = state.trace;
    stopTracePlayback();
    t.current = null;
    t.selectedId = '';
    t.filter = 'all';
    t.layout = null;
    t.pan = { x: 0, y: 0 };
    t.scale = 1;
    t.drag = null;
    t.lastExportDir = '';
    setTraceExportMenu(false);
    const listView = $('#trace-list-view');
    const detailView = $('#trace-detail-view');
    if (listView) listView.hidden = false;
    if (detailView) detailView.hidden = true;
    const result = $('#trace-export-result');
    if (result) { result.hidden = true; result.innerHTML = ''; }
    const timeline = $('#trace-timeline');
    if (timeline) timeline.innerHTML = '';
    const canvas = $('#trace-chain-canvas');
    if (canvas) {
      canvas.hidden = true;
      canvas.querySelectorAll('.trace-node').forEach((node) => node.remove());
    }
    const edges = $('#trace-chain-edges');
    if (edges) edges.innerHTML = '';
    const empty = $('#trace-chain-empty');
    if (empty) empty.hidden = true;
    const reset = $('#trace-chain-reset');
    if (reset) reset.hidden = true;
    const body = $('#trace-node-body');
    if (body) body.innerHTML = '<p class="panel-note">点击攻击链或时间线中的任意节点查看详情。</p>';
    $$('#trace-filters [data-trace-filter]').forEach((button) => {
      button.classList.toggle('is-active', button.dataset.traceFilter === 'all');
    });
    if (state.panel === 'trace') startTracePolling();
  }

  async function loadTrace() {
    showTraceList();
    await loadTraceList();
    if (state.trace.demoRunning && !state.trace.demoPoll) pollTraceDemoStatus();
  }

  function traceFilteredNodes() {
    const trace = state.trace.current;
    if (!trace) return [];
    const nodes = Array.isArray(trace.nodes) ? trace.nodes : [];
    const filter = state.trace.filter || 'all';
    if (filter === 'all') return nodes.slice();
    return nodes.filter((node) => node.decision === filter);
  }

  function tracePlayIndex() {
    const nodes = traceFilteredNodes();
    return nodes.findIndex((node) => String(node.id) === String(state.trace.selectedId));
  }

  function updateTracePlaybackUI() {
    const nodes = traceFilteredNodes();
    const idx = tracePlayIndex();
    const pos = $('#trace-play-pos');
    if (pos) pos.textContent = nodes.length ? `${idx >= 0 ? idx + 1 : 0} / ${nodes.length}` : '0 / 0';
    const toggle = $('#trace-play-toggle');
    if (toggle) {
      toggle.textContent = state.trace.play.playing ? '⏸ 暂停' : '▶ 播放';
      toggle.classList.toggle('is-playing', state.trace.play.playing);
    }
    ['#trace-play-prev', '#trace-play-next', '#trace-play-toggle'].forEach((selector) => {
      const button = $(selector);
      if (button) button.disabled = !nodes.length;
    });
  }

  function stopTracePlayback() {
    const play = state.trace.play;
    if (play.timer) {
      clearTimeout(play.timer);
      play.timer = null;
    }
    play.playing = false;
    updateTracePlaybackUI();
  }

  function stepTracePlayback(delta) {
    stopTracePlayback();
    const nodes = traceFilteredNodes();
    if (!nodes.length) return;
    let idx = tracePlayIndex();
    if (idx < 0) idx = 0;
    else idx = Math.max(0, Math.min(nodes.length - 1, idx + delta));
    selectTraceNode(nodes[idx].id);
  }

  function tickTracePlayback() {
    const play = state.trace.play;
    if (!play.playing) return;
    const nodes = traceFilteredNodes();
    if (!nodes.length) { stopTracePlayback(); return; }
    const idx = tracePlayIndex();
    if (idx >= nodes.length - 1) { stopTracePlayback(); return; }
    selectTraceNode(nodes[idx + 1].id);
    play.timer = setTimeout(tickTracePlayback, 1500);
  }

  function startTracePlayback() {
    const nodes = traceFilteredNodes();
    if (!nodes.length) return;
    const play = state.trace.play;
    if (play.timer) {
      clearTimeout(play.timer);
      play.timer = null;
    }
    let idx = tracePlayIndex();
    if (idx < 0 || idx >= nodes.length - 1) {
      selectTraceNode(nodes[0].id);
    }
    play.playing = true;
    updateTracePlaybackUI();
    play.timer = setTimeout(tickTracePlayback, 1500);
  }

  function toggleTracePlayback() {
    if (state.trace.play.playing) stopTracePlayback();
    else startTracePlayback();
  }

  function renderTraceTimeline() {
    const box = $('#trace-timeline');
    if (!box) return;
    const nodes = traceFilteredNodes();
    if (!nodes.length) {
      box.innerHTML = '<p class="panel-note trace-tl-empty">当前筛选下没有操作节点。</p>';
      return;
    }
    box.innerHTML = nodes.map((node) => {
      const selected = String(node.id) === String(state.trace.selectedId);
      return `<button class="trace-step${selected ? ' is-selected' : ''}" type="button" data-trace-node="${escapeHtml(String(node.id))}" data-tone="${escapeHtml(node.decision_tone || 'muted')}" title="${escapeHtml(`${node.action_type || ''} · ${node.process || ''}`)}">
        <span class="trace-step-time">${escapeHtml(node.time_hms || '')}</span>
        <span class="trace-step-type">${escapeHtml(node.action_type || '')}</span>
        <span class="trace-step-name">${escapeHtml(node.process || '未知进程')}</span>
        ${traceDecisionBadge(node.decision_label, node.decision_tone)}
      </button>`;
    }).join('');
  }

  function computeTraceLayout(nodes, edges) {
    const indexOf = new Map(nodes.map((node, index) => [String(node.id), index]));
    const incoming = nodes.map(() => []);
    (edges || []).forEach((edge) => {
      const from = indexOf.get(String(edge.from));
      const to = indexOf.get(String(edge.to));
      if (from === undefined || to === undefined || from === to) return;
      incoming[to].push(from);
    });
    const depth = new Array(nodes.length).fill(0);
    for (let i = 0; i < nodes.length; i += 1) {
      incoming[i].forEach((pred) => {
        if (pred < i) depth[i] = Math.max(depth[i], depth[pred] + 1);
      });
    }
    const columns = new Map();
    nodes.forEach((node, index) => {
      const column = depth[index];
      if (!columns.has(column)) columns.set(column, []);
      columns.get(column).push(index);
    });
    const positions = new Map();
    let maxRows = 0;
    columns.forEach((list, column) => {
      maxRows = Math.max(maxRows, list.length);
      list.forEach((index, row) => {
        positions.set(String(nodes[index].id), {
          x: TRACE_PAD + column * (TRACE_NODE_W + TRACE_GAP_X),
          y: TRACE_PAD + row * (TRACE_NODE_H + TRACE_GAP_Y),
          depth: column,
          row,
        });
      });
    });
    const columnsCount = columns.size;
    const width = TRACE_PAD * 2 + (columnsCount ? (columnsCount - 1) * (TRACE_NODE_W + TRACE_GAP_X) + TRACE_NODE_W : 0);
    const height = TRACE_PAD * 2 + (maxRows ? (maxRows - 1) * (TRACE_NODE_H + TRACE_GAP_Y) + TRACE_NODE_H : 0);
    return { positions, width, height };
  }

  function applyTracePan() {
    const canvas = $('#trace-chain-canvas');
    const pan = state.trace.pan || { x: 0, y: 0 };
    const scale = Number(state.trace.scale) || 1;
    if (canvas) canvas.style.transform = `translate(${pan.x}px, ${pan.y}px) scale(${scale})`;
  }

  function centerTracePan() {
    const layout = state.trace.layout;
    const viewport = $('#trace-chain-viewport');
    if (!layout || !viewport) {
      state.trace.pan = { x: 0, y: 0 };
      state.trace.scale = 1;
      applyTracePan();
      return;
    }
    const vw = viewport.clientWidth || 0;
    const vh = viewport.clientHeight || 0;
    const pad = 18;
    const rawW = Math.max(1, layout.width);
    const rawH = Math.max(1, layout.height);
    const fit = Math.min(1, (vw - pad * 2) / rawW, (vh - pad * 2) / rawH);
    const scale = Math.max(0.4, Math.round(fit * 1000) / 1000);
    state.trace.scale = scale;
    state.trace.pan = {
      x: Math.round((vw - rawW * scale) / 2),
      y: Math.round((vh - rawH * scale) / 2),
    };
    applyTracePan();
  }

  function renderTraceChain() {
    const canvas = $('#trace-chain-canvas');
    const svg = $('#trace-chain-edges');
    const empty = $('#trace-chain-empty');
    const reset = $('#trace-chain-reset');
    const trace = state.trace.current;
    if (!canvas || !svg || !trace) return;
    canvas.querySelectorAll('.trace-node').forEach((node) => node.remove());
    const nodes = traceFilteredNodes();
    if (!nodes.length) {
      canvas.hidden = true;
      if (empty) empty.hidden = false;
      if (reset) reset.hidden = true;
      svg.innerHTML = '';
      state.trace.layout = null;
      return;
    }
    if (empty) empty.hidden = true;
    canvas.hidden = false;
    if (reset) reset.hidden = false;
    const visible = new Set(nodes.map((node) => String(node.id)));
    const edges = (trace.edges || [])
      .filter((edge) => visible.has(String(edge.from)) && visible.has(String(edge.to)))
      .map((edge) => ({ from: String(edge.from), to: String(edge.to) }));
    if (nodes.length > 1) {
      const hasIncoming = new Set(edges.map((edge) => edge.to));
      nodes.forEach((node, index) => {
        if (index > 0 && !hasIncoming.has(String(node.id))) {
          edges.push({ from: String(nodes[index - 1].id), to: String(node.id) });
          hasIncoming.add(String(node.id));
        }
      });
    }
    const layout = computeTraceLayout(nodes, edges);
    state.trace.layout = { ...layout, nodes, edges };
    canvas.style.width = `${layout.width}px`;
    canvas.style.height = `${layout.height}px`;
    svg.setAttribute('width', String(layout.width));
    svg.setAttribute('height', String(layout.height));
    svg.setAttribute('viewBox', `0 0 ${layout.width} ${layout.height}`);
    svg.innerHTML = edges.map((edge) => {
      const from = layout.positions.get(edge.from);
      const to = layout.positions.get(edge.to);
      if (!from || !to) return '';
      const x1 = from.x + TRACE_NODE_W;
      const y1 = from.y + TRACE_NODE_H / 2;
      const x2 = to.x;
      const y2 = to.y + TRACE_NODE_H / 2;
      const bend = Math.max(24, Math.abs(x2 - x1) * 0.5);
      const hot = String(edge.from) === String(state.trace.selectedId)
        || String(edge.to) === String(state.trace.selectedId);
      return `<path d="M ${x1} ${y1} C ${x1 + bend} ${y1}, ${x2 - bend} ${y2}, ${x2} ${y2}"${hot ? ' class="is-hot"' : ''}/>`;
    }).join('');
    nodes.forEach((node) => {
      const position = layout.positions.get(String(node.id));
      if (!position) return;
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'trace-node'
        + (String(node.id) === String(state.trace.selectedId) ? ' is-selected' : '')
        + (node.is_anchor ? ' is-anchor' : '');
      button.dataset.tone = node.decision_tone || 'muted';
      button.dataset.traceNode = String(node.id);
      button.style.left = `${position.x}px`;
      button.style.top = `${position.y}px`;
      button.title = `${node.action_type || ''} · ${node.process || ''}`;
      const targetText = String(node.target || node.command || '');
      button.innerHTML = `
        <span class="trace-node-top">
          <span class="trace-node-type">${escapeHtml(node.action_type || '')}</span>
          <span class="trace-badge" data-tone="${escapeHtml(node.decision_tone || 'muted')}">${escapeHtml(node.decision_label || '')}</span>
        </span>
        <span class="trace-node-name">${escapeHtml(node.process || '未知进程')}</span>
        <span class="trace-node-target">${escapeHtml(targetText.slice(0, 90) || '—')}</span>
        <span class="trace-node-time">${escapeHtml(node.time_hms || '')}${node.pid ? ` · PID ${escapeHtml(String(node.pid))}` : ''}</span>`;
      canvas.appendChild(button);
    });
    centerTracePan();
  }

  function traceCopyable(value, extraClass = '') {
    const text = String(value ?? '');
    if (!text) return '<span class="trace-nd-empty">—</span>';
    return `<button type="button" class="trace-copy${extraClass ? ` ${extraClass}` : ''}" data-trace-copy="${escapeHtml(text)}" title="点击复制">${escapeHtml(text)}</button>`;
  }

  function traceClip(value, limit = 80) {
    const text = String(value ?? '').replace(/\s+/g, ' ').trim();
    return text.length > limit ? `${text.slice(0, limit - 1)}…` : text;
  }

  function isTracePath(value) {
    const text = String(value || '').trim();
    return /^[A-Za-z]:[\\/]/.test(text) || text.startsWith('\\\\');
  }

  function isTraceSystemPath(value) {
    const text = String(value || '').replace(/\//g, '\\').toLowerCase();
    return /^[a-z]:\\windows(\\|$)/.test(text)
      || /^[a-z]:\\program files( \(x86\))?(\\|$)/.test(text);
  }

  function traceActionButton(action, label, title, attrs = '', danger = false) {
    return `<button type="button" class="trace-action${danger ? ' is-danger' : ''}" data-trace-act="${escapeHtml(action)}" ${attrs} title="${escapeHtml(title || label)}">${escapeHtml(label)}</button>`;
  }

  function renderTraceNodeDetail() {
    const box = $('#trace-node-body');
    if (!box) return;
    const trace = state.trace.current;
    const node = trace && (trace.nodes || []).find((item) => String(item.id) === String(state.trace.selectedId));
    if (!node) {
      box.innerHTML = '<p class="panel-note">点击攻击链或时间线中的任意节点查看详情。</p>';
      return;
    }
    const rows = [
      ['时间戳', traceCopyable(node.time || '')],
      ['PID', node.pid ? traceCopyable(String(node.pid)) : '<span class="trace-nd-empty">—</span>'],
      ['进程映像', traceCopyable(node.process_path || node.process || '')],
      ['操作类型', `<span class="trace-nd-text">${escapeHtml(node.action_type || '')}</span>`],
      ['操作目标', traceCopyable(node.target || '')],
      ['最终裁决', traceDecisionBadge(node.decision_label, node.decision_tone)],
    ];
    if (node.parent) rows.push(['父进程', traceCopyable(node.parent)]);
    if (node.command) rows.push(['命令行', traceCopyable(node.command, 'is-mono')]);
    if (node.detail) rows.push(['说明', traceCopyable(node.detail)]);
    if (node.rule_id || node.correlation) {
      const ruleId = node.rule_id || node.correlation;
      rows.push(['规则', `<span class="trace-rule-line">${traceCopyable(ruleId, 'is-mono')}${traceActionButton('rule', '查看规则', '在主动防御规则库中查看该规则', `data-rule-id="${escapeHtml(ruleId)}"`)}${traceActionButton('jump-rule', '规则中心', '切换到主动防御 → 规则中心并按该规则筛选', `data-rule-id="${escapeHtml(ruleId)}"`)}</span>`]);
    }
    if (node.technique) rows.push(['ATT&CK', traceCopyable(node.technique, 'is-mono')]);
    if (node.telemetry_label) rows.push(['遥测来源', `<span class="trace-nd-text">${escapeHtml(node.telemetry_label)}</span>`]);
    if (node.source_label) rows.push(['来源', `<span class="trace-nd-text">${escapeHtml(node.source_label)}</span>`]);
    if (node.severity_label) rows.push(['严重度', `<span class="trace-nd-text">${escapeHtml(node.severity_label)}</span>`]);
    if (node.verdict_label) rows.push(['判定', `<span class="trace-nd-text">${escapeHtml(node.verdict_label)}</span>`]);

    const actions = [];
    const pid = Number(node.pid) || 0;
    if (pid > 4) {
      actions.push(traceActionButton(
        'terminate', '终止进程', '结束该进程（需确认，后端校验 PID 与进程名）',
        `data-pid="${escapeHtml(String(pid))}" data-name="${escapeHtml(node.process || '')}" data-exe="${escapeHtml(node.process_path || '')}"`,
        true));
    }
    const filePath = (isTracePath(node.path) ? node.path
      : (node.target_kind === 'file' && isTracePath(node.target) ? node.target
        : (isTracePath(node.process_path) ? node.process_path : '')));
    if (filePath) {
      if (!isTraceSystemPath(filePath)) {
        actions.push(traceActionButton(
          'quarantine', '隔离文件', '把该文件移入隔离区（需确认）',
          `data-path="${escapeHtml(filePath)}" data-kind="file"`, true));
        actions.push(traceActionButton(
          'trust', '加入信任', '把该文件加入信任名单（需确认）',
          `data-path="${escapeHtml(filePath)}" data-kind="file"`));
      }
      actions.push(traceActionButton(
        'open', '打开位置', '在资源管理器中定位该文件或目录',
        `data-path="${escapeHtml(filePath)}" data-kind="file"`));
    }
    if (node.path && node.path !== filePath && isTracePath(node.path)) {
      actions.push(traceActionButton(
        'open', '打开路径', '在资源管理器中定位关联路径',
        `data-path="${escapeHtml(node.path)}" data-kind="file"`));
    }

    let evidenceHtml = '';
    if (node.evidence && typeof node.evidence === 'object') {
      evidenceHtml = `<details class="trace-nd-evidence"><summary>查看原始事件证据</summary><pre class="mono">${escapeHtml(JSON.stringify(node.evidence, null, 2))}</pre></details>`;
    }
    box.innerHTML = `<div class="trace-nd-head">
        <span class="trace-nd-type">${escapeHtml(node.action_type || '')}</span>
        <div class="trace-nd-process">${escapeHtml(node.process || '未知进程')}</div>
      </div>
      ${actions.length ? `<div class="trace-nd-actions">${actions.join('')}</div>` : ''}
      <div class="trace-nd-rows">${rows.map(([label, html]) => `<div class="trace-nd-row"><span class="trace-nd-label">${escapeHtml(label)}</span><span class="trace-nd-value">${html}</span></div>`).join('')}</div>
      <div class="trace-rule-result" id="trace-rule-result" hidden></div>
      ${evidenceHtml}
      <p class="trace-nd-note">记录来自本机拦截与扫描日志，不包含文件内容；带下划线的字段可点击复制，处置动作会先弹窗确认。</p>`;
  }

  function renderTraceExtras(trace) {
    const items = Array.isArray(trace.ioc_items) ? trace.ioc_items : [];
    const count = $('#trace-ioc-count');
    if (count) count.textContent = String(items.length);
    const iocBox = $('#trace-ioc-list');
    if (iocBox) {
      iocBox.innerHTML = items.length
        ? items.map((item) => `<button type="button" class="trace-ioc-chip" data-trace-copy="${escapeHtml(String(item.value ?? ''))}" title="点击复制：${escapeHtml(String(item.value ?? ''))}">
            <span class="trace-ioc-type">${escapeHtml(item.type_label || item.type || '')}</span>
            <span class="trace-ioc-val mono">${escapeHtml(traceClip(item.value, 84))}</span>
            <i>×${escapeHtml(String(item.count || 1))}</i>
          </button>`).join('')
        : '<span class="trace-empty-inline">未提取到结构化 IOC</span>';
    }
    const related = Array.isArray(trace.related_traces) ? trace.related_traces : [];
    const relatedCount = $('#trace-related-count');
    if (relatedCount) relatedCount.textContent = String(trace.related_count ?? related.length);
    const relatedBox = $('#trace-related-list');
    if (relatedBox) {
      relatedBox.innerHTML = related.length
        ? related.map((item) => `<button type="button" class="trace-related-item" data-trace-related="${escapeHtml(String(item.id || ''))}" title="打开同源案件">
            <span class="trace-related-title">#${escapeHtml(String(item.seq ?? '—'))} ${escapeHtml(traceClip(item.title, 34))}</span>
            <span class="trace-related-meta">${escapeHtml(item.decision_label || '')} · 共享 ${escapeHtml(item.reason || '')}</span>
          </button>`).join('')
        : '<span class="trace-empty-inline">暂未发现共享规则 / 路径 / 进程的其他案件</span>';
    }
    const extras = $('#trace-extras');
    if (extras) extras.classList.toggle('has-related', related.length > 0);
  }

  function traceTelemetryText(trace) {
    const items = Array.isArray(trace.telemetry_sources) ? trace.telemetry_sources : [];
    const labels = items.map((item) => item.label || item.code || '').filter(Boolean);
    return labels.length ? labels.join(' / ') : '本机日志';
  }

  function renderTraceDetail(trace) {
    if ($('#trace-detail-title')) $('#trace-detail-title').textContent = trace.title || '威胁溯源';
    const sub = $('#trace-detail-sub');
    if (sub) {
      const parts = [
        `<span>${escapeHtml(traceTimeAgo(trace.last_ts))}</span>`,
        `<span>第 ${escapeHtml(String(trace.seq || '—'))} 个威胁</span>`,
        `<span>${escapeHtml(trace.category || '可疑行为')}</span>`,
        `<span>${escapeHtml(trace.severity_label || '')}</span>`,
        traceDecisionBadge(trace.decision_label, trace.decision_tone),
        `<span class="trace-telemetry-chip${trace.demo_telemetry ? ' is-demo' : ''}">遥测：${escapeHtml(traceTelemetryText(trace))}</span>`,
      ];
      if (trace.ignored) parts.push('<span class="trace-ignored-chip">已忽略误报</span>');
      sub.innerHTML = parts.join(' <i class="trace-dot">·</i> ');
    }
    const fpButton = $('#trace-mark-fp');
    if (fpButton) fpButton.textContent = trace.ignored ? '恢复显示' : '标记误报';
    renderTraceCaseBar(trace);
    renderTraceExtras(trace);
    renderTraceTimeline();
    renderTraceChain();
    renderTraceNodeDetail();
    updateTracePlaybackUI();
  }

  function selectTraceNode(nodeId) {
    if (!state.trace.current) return;
    state.trace.selectedId = String(nodeId);
    $$('#trace-timeline .trace-step').forEach((step) => {
      step.classList.toggle('is-selected', step.dataset.traceNode === state.trace.selectedId);
    });
    $$('#trace-chain-canvas .trace-node').forEach((node) => {
      node.classList.toggle('is-selected', node.dataset.traceNode === state.trace.selectedId);
    });
    const layout = state.trace.layout;
    if (layout && Array.isArray(layout.edges)) {
      const paths = $$('#trace-chain-edges path');
      layout.edges.forEach((edge, index) => {
        const path = paths[index];
        if (!path) return;
        const hot = String(edge.from) === state.trace.selectedId || String(edge.to) === state.trace.selectedId;
        path.classList.toggle('is-hot', hot);
      });
    }
    renderTraceNodeDetail();
    let activeStep = null;
    $$('#trace-timeline .trace-step').forEach((step) => {
      if (step.dataset.traceNode === state.trace.selectedId) activeStep = step;
    });
    const timeline = $('#trace-timeline');
    if (activeStep && timeline) {
      const target = activeStep.offsetLeft - timeline.clientWidth / 2 + activeStep.clientWidth / 2;
      timeline.scrollTo({ left: Math.max(0, target), behavior: 'smooth' });
    }
    updateTracePlaybackUI();
  }

  function setTraceFilter(filter) {
    stopTracePlayback();
    state.trace.filter = filter || 'all';
    $$('#trace-filters [data-trace-filter]').forEach((button) => {
      button.classList.toggle('is-active', button.dataset.traceFilter === state.trace.filter);
    });
    const nodes = traceFilteredNodes();
    if (!nodes.some((node) => String(node.id) === String(state.trace.selectedId))) {
      state.trace.selectedId = nodes.length ? String(nodes[0].id) : '';
    }
    renderTraceTimeline();
    renderTraceChain();
    renderTraceNodeDetail();
    updateTracePlaybackUI();
  }

  async function openTraceDetail(traceId, options = {}) {
    if (!traceId) return;
    const t = state.trace;
    stopTracePolling();
    stopTracePlayback();
    try {
      const data = await callApi('threat_trace_detail', traceId);
      if (!data || !data.ok) {
        toast((data && data.error) || '未找到该威胁溯源记录');
        showTraceList();
        await loadTraceList({ silent: true });
        startTracePolling();
        return;
      }
      if (data.telemetry) renderTraceTelemetry(data.telemetry);
      const trace = data.trace || {};
      t.current = trace;
      t.filter = 'all';
      t.pan = { x: 0, y: 0 };
      t.scale = 1;
      t.drag = null;
      t.exportOpen = false;
      t.lastExportDir = '';
      const first = (trace.nodes || [])[0];
      t.selectedId = first ? String(first.id) : '';
      $$('#trace-filters [data-trace-filter]').forEach((button) => {
        button.classList.toggle('is-active', button.dataset.traceFilter === 'all');
      });
      setTraceExportMenu(false);
      const result = $('#trace-export-result');
      if (result) { result.hidden = true; result.innerHTML = ''; }
      const listView = $('#trace-list-view');
      const detailView = $('#trace-detail-view');
      if (listView) listView.hidden = true;
      if (detailView) detailView.hidden = false;
      renderTraceDetail(trace);
      const panelBody = $('#side-panel .panel-body');
      if (panelBody) panelBody.scrollTop = 0;
      if (options.autoPlay) {
        setTimeout(() => {
          if (state.trace.current === trace && !$('#trace-detail-view').hidden) startTracePlayback();
        }, 750);
      }
    } catch (error) {
      toast(`读取溯源详情失败：${error.message}`);
      startTracePolling();
    }
  }

  async function exportTraceChain(fmt) {
    const trace = state.trace.current;
    if (!trace || state.trace.exporting) return;
    state.trace.exporting = true;
    setTraceExportMenu(false);
    const includeCommands = Boolean($('#trace-export-commands') && $('#trace-export-commands').checked);
    try {
      const response = await callApi('threat_trace_export', trace.id, fmt, includeCommands);
      if (!response || !response.ok) throw new Error((response && response.error) || '导出失败');
      state.trace.lastExportDir = response.out_dir || '';
      toast(`攻击链已导出（${response.label || String(fmt).toUpperCase()}）`);
      const box = $('#trace-export-result');
      if (box) {
        box.hidden = false;
        const extra = fmt === 'zip'
          ? `<span class="trace-export-result-extra">${escapeHtml(String(response.file_count || 0))} 个文件 · 含 SHA-256 完整性清单 manifest.json</span>`
          : (response.integrity && response.integrity.trace_sha256
            ? `<span class="trace-export-result-extra">案件 SHA-256：${escapeHtml(String(response.integrity.trace_sha256).slice(0, 24))}…</span>`
            : '');
        box.innerHTML = `<div class="trace-export-result-main">
            <span class="trace-export-result-label">${escapeHtml(response.label || String(fmt).toUpperCase())} 已导出</span>
            <span class="trace-export-result-path mono">${escapeHtml(response.path || response.filename || '')}</span>
            ${extra}
          </div>
          <div class="trace-export-result-actions">
            <button class="btn btn-sm btn-secondary" type="button" data-trace-open="${escapeHtml(response.path || '')}">
              <svg class="icon"><use href="#i-external"/></svg>打开
            </button>
            ${response.out_dir ? `<button class="btn btn-sm btn-secondary" type="button" data-trace-open-dir="${escapeHtml(response.out_dir)}">打开所在文件夹</button>` : ''}
          </div>`;
      }
    } catch (error) {
      toast(`导出失败：${error.message}`);
    } finally {
      state.trace.exporting = false;
    }
  }

  async function runTraceAction(action, extra = {}) {
    const trace = state.trace.current;
    if (!trace) return;
    const traceId = String(trace.id || '');
    const nodeId = String(state.trace.selectedId || '');
    try {
      if (action === 'terminate') {
        const pid = Number(extra.pid) || 0;
        if (!pid) return;
        if (!await uiConfirm('终止进程', `确定结束进程 ${extra.name || ''} (PID ${pid}) 吗？该进程会被立即终止，可能丢失未保存的数据。`, '终止', true)) return;
        const res = await callApi('threat_trace_act', 'terminate', traceId, nodeId, '', pid, extra.name || '', extra.exe || '', '', '');
        if (res && res.ok) toast(`已终止进程 ${extra.name || ''} (PID ${pid})`);
        else toast((res && res.error) || '终止进程失败');
        return;
      }
      if (action === 'quarantine') {
        const path = String(extra.path || '');
        if (!path) return;
        if (!await uiConfirm('隔离文件', `把文件移入本机隔离区并在原位置移除？\n${path}`, '隔离', true)) return;
        const res = await callApi('threat_trace_act', 'quarantine', traceId, nodeId, path, null, '', '', '', '');
        if (res && res.ok) toast('文件已隔离');
        else toast((res && res.error) || '隔离文件失败');
        return;
      }
      if (action === 'trust') {
        const path = String(extra.path || '');
        if (!path) return;
        if (!await uiConfirm('加入信任', `把该文件加入信任名单？之后扫描与主动防御会信任它的哈希。\n${path}`, '加入信任', false)) return;
        const res = await callApi('threat_trace_act', 'trust', traceId, nodeId, path, null, '', '', '', '');
        if (res && res.ok) toast('已加入信任名单');
        else toast((res && res.error) || '加入信任失败');
        return;
      }
      if (action === 'open') {
        const res = await callApi('threat_trace_act', 'open', traceId, nodeId, String(extra.path || ''), null, '', '', '', '');
        if (!res || res.ok === false) toast((res && res.error) || '无法打开位置');
        return;
      }
      if (action === 'rule') {
        const ruleId = String(extra.ruleId || '');
        if (!ruleId) return;
        const res = await callApi('threat_trace_act', 'rule', traceId, nodeId, '', null, '', '', '', ruleId);
        const box = $('#trace-rule-result');
        if (!box) return;
        box.hidden = false;
        if (res && res.ok && Array.isArray(res.rules) && res.rules.length) {
          box.innerHTML = `<div class="trace-rule-title">规则库命中 ${res.rules.length} 条：</div>` + res.rules.slice(0, 6).map((rule) => {
            const title = rule.label || rule.title || rule.name || rule.category || rule.id || '';
            const pattern = rule.pattern || rule.match || rule.value || rule.description || '';
            const enabled = rule.enabled === false ? '（已停用）' : (rule.enabled === true ? '（启用）' : '');
            return `<div class="trace-rule-item"><b>${escapeHtml(String(rule.id || ruleId))}${enabled}</b>
              <span>${escapeHtml(traceClip(title, 80))}</span>
              ${pattern ? `<code class="mono">${escapeHtml(traceClip(pattern, 160))}</code>` : ''}</div>`;
          }).join('');
        } else {
          box.innerHTML = `<div class="trace-rule-title">${escapeHtml(ruleId)}</div>
            <div class="trace-rule-empty">${res && res.ok ? '规则库中未找到同名规则定义（可能是关联引擎规则、信任规则或旧日志中的规则）。' : escapeHtml((res && res.error) || '查询规则失败')}</div>`;
        }
        return;
      }
    } catch (error) {
      toast(`操作失败：${error.message}`);
    }
  }

  function traceSummaryMarkdown(trace) {
    const telemetry = traceTelemetryText(trace);
    const lines = [
      `# 威胁溯源：${trace.title || '—'}`,
      '',
      `- 案件编号：${trace.id || '—'}（第 ${trace.seq || '—'} 个威胁）`,
      `- 最终裁决：${trace.decision_label || '—'} · ${trace.severity_label || '—'} · ${trace.category || '—'}`,
      `- 时间范围：${trace.first_time || '—'} 至 ${trace.last_time || '—'}`,
      `- 主要进程：${trace.process || '—'}${trace.pid ? ` (PID ${trace.pid})` : ''}`,
      `- 攻击链：${trace.summary || '—'}`,
      `- 命中说明：${trace.detail || '—'}`,
      `- 遥测来源：${telemetry}`,
      `- 处置状态：${trace.status_label || '待处理'}`,
    ];
    if (trace.case_note) lines.push(`- 案件备注：${trace.case_note}`);
    if (trace.ignored) lines.push('- 误报标记：已标记为误报（已忽略）');
    const iocs = Array.isArray(trace.ioc_items) ? trace.ioc_items : [];
    if (iocs.length) {
      lines.push('', '## IOC');
      iocs.slice(0, 30).forEach((item) => lines.push(`- [${item.type_label || item.type}] ${item.value}`));
    }
    const related = Array.isArray(trace.related_traces) ? trace.related_traces : [];
    if (related.length) {
      lines.push('', '## 同源案件');
      related.forEach((item) => lines.push(`- #${item.seq} ${item.title}（${item.decision_label || ''}，共享 ${item.reason || ''}）`));
    }
    return lines.join('\n');
  }

  async function copyTraceSummary() {
    const trace = state.trace.current;
    if (!trace) return;
    await copyText(traceSummaryMarkdown(trace), '案件摘要已复制（Markdown）');
  }

  async function toggleTraceMarked() {
    const trace = state.trace.current;
    if (!trace) return;
    const target = !trace.ignored;
    if (target && !await uiConfirm('标记为误报', `把「${trace.title || '当前案件'}」标记为误报并从默认列表隐藏？之后可在「显示已忽略」中恢复。`, '标记误报', false)) return;
    try {
      const res = await callApi('threat_trace_ignore', trace.id, '在威胁溯源页面标记为误报', target);
      if (!res || !res.ok) throw new Error((res && res.error) || '操作失败');
      trace.ignored = target;
      renderTraceDetail(trace);
      toast(target ? '已标记为误报，已从默认列表隐藏' : '已恢复显示');
      await loadTraceList({ silent: true });
    } catch (error) {
      toast(`操作失败：${error.message}`);
    }
  }

  function setTraceDemoStrip(text, stateName = 'running') {
    const strip = $('#trace-demo-strip');
    if (!strip) return;
    if (!text) {
      strip.hidden = true;
      return;
    }
    strip.hidden = false;
    strip.dataset.state = stateName;
    const label = $('#trace-demo-text');
    if (label) label.textContent = text;
    const spinner = $('#trace-demo-spinner');
    if (spinner) spinner.hidden = stateName !== 'running';
  }

  function resetTraceDemoButton() {
    const button = $('#trace-demo-run');
    if (button) button.disabled = false;
    const label = $('#trace-demo-run-label');
    if (label) label.textContent = '运行样本演练';
  }

  async function pollTraceDemoStatus() {
    const t = state.trace;
    if (t.demoPoll) {
      clearInterval(t.demoPoll);
      t.demoPoll = null;
    }
    const check = async () => {
      try {
        const st = await callApi('threat_trace_demo_status');
        if (st && st.running) {
          t.demoRunning = true;
          const button = $('#trace-demo-run');
          if (button) button.disabled = true;
          const label = $('#trace-demo-run-label');
          if (label) label.textContent = '演练进行中…';
          setTraceDemoStrip(`正在运行样本演练（${Number(st.elapsed) || 0}s）… 演示样本无害，仅在本机隔离沙箱中执行`, 'running');
          return;
        }
        if (t.demoPoll) {
          clearInterval(t.demoPoll);
          t.demoPoll = null;
        }
        t.demoRunning = false;
        resetTraceDemoButton();
        if (st && st.ok && st.success && st.trace_id) {
          setTraceDemoStrip(`演练完成：已还原案件 ${st.trace_id} 的攻击链与阻断链，正在打开…`, 'done');
          toast('样本演练完成，已自动打开攻击链并开始回放');
          if ($('#trace-range')) $('#trace-range').value = 'all';
          if ($('#trace-search')) $('#trace-search').value = '';
          const listView = $('#trace-list-view');
          if (listView && listView.hidden) showTraceList();
          await loadTraceList({ silent: true });
          await openTraceDetail(st.trace_id, { autoPlay: true });
        } else {
          const error = (st && st.error) || '未找到演练案件';
          setTraceDemoStrip(`演练失败：${error}`, 'error');
          toast(`样本演练失败：${error}`);
        }
      } catch (error) {
        if (t.demoPoll) {
          clearInterval(t.demoPoll);
          t.demoPoll = null;
        }
        t.demoRunning = false;
        resetTraceDemoButton();
        setTraceDemoStrip(`读取演练状态失败：${error.message}`, 'error');
      }
    };
    await check();
    if (t.demoRunning && !t.demoPoll) {
      t.demoPoll = setInterval(check, 1000);
    }
  }

  async function startTraceDemo() {
    const t = state.trace;
    if (t.demoRunning) return;
    t.demoRunning = true;
    const button = $('#trace-demo-run');
    if (button) button.disabled = true;
    const label = $('#trace-demo-run-label');
    if (label) label.textContent = '演练进行中…';
    setTraceDemoStrip('正在启动隔离配置的真实 Guard，并运行无害演示样本…', 'running');
    try {
      const res = await callApi('threat_trace_demo_start', 90);
      if (!res || !res.ok) throw new Error((res && res.error) || '无法启动样本演练');
      await pollTraceDemoStatus();
    } catch (error) {
      t.demoRunning = false;
      resetTraceDemoButton();
      setTraceDemoStrip(`启动演练失败：${error.message}`, 'error');
      toast(`启动演练失败：${error.message}`);
    }
  }

  function traceFormatTimestamp(ts) {
    const value = Number(ts) || 0;
    if (!value) return '';
    try {
      return new Date(value * 1000).toLocaleString('zh-CN', { hour12: false });
    } catch {
      return '';
    }
  }

  function renderTraceCaseBar(trace) {
    if (!trace) return;
    const status = trace.status || 'open';
    const chip = $('#trace-case-status-chip');
    if (chip) {
      chip.textContent = trace.status_label || ({ open: '待处理', investigating: '处理中', closed: '已闭环' }[status] || '待处理');
      chip.dataset.status = status;
    }
    const select = $('#trace-case-status');
    if (select) select.value = status;
    const note = $('#trace-case-note');
    if (note) note.value = trace.case_note || '';
    const updated = $('#trace-case-updated');
    if (updated) {
      const stamp = traceFormatTimestamp(trace.case_updated_at);
      updated.textContent = stamp ? `最近更新：${stamp}` : '';
    }
  }

  async function saveTraceCase() {
    const trace = state.trace.current;
    if (!trace || !trace.id) return;
    const button = $('#trace-case-save');
    const status = ($('#trace-case-status') && $('#trace-case-status').value) || 'open';
    const note = (($('#trace-case-note') && $('#trace-case-note').value) || '').trim();
    if (note.length > 500) {
      toast('备注最多 500 字');
      return;
    }
    if (button) button.disabled = true;
    try {
      const res = await callApi('threat_trace_case', trace.id, status, note);
      if (!res || !res.ok) throw new Error((res && res.error) || '保存失败');
      trace.status = res.status || status;
      trace.status_label = res.status_label || trace.status_label;
      trace.case_note = res.case_note !== undefined ? res.case_note : note;
      trace.case_updated_at = res.case_updated_at || trace.case_updated_at;
      renderTraceCaseBar(trace);
      if (res.changed === false) toast('案件状态与备注没有变化');
      else toast('案件状态与备注已保存');
    } catch (error) {
      toast(`保存失败：${error.message}`);
    } finally {
      if (button) button.disabled = false;
    }
  }

  function jumpToGuardRule(ruleId) {
    const rid = String(ruleId || '').trim();
    if (!rid) return;
    if (state.trace.demoRunning) {
      toast('样本演练进行中，完成后再跳转规则中心');
      return;
    }
    stopTracePolling();
    stopTracePlayback();
    // 规则中心在设置页的「主动防御配置」分区；setGuardTab 会打开设置并切到对应分区
    setGuardTab('rules');
    const applyFilter = () => {
      const input = $('#guard-rule-filter');
      if (!input) return;
      input.value = rid;
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const card = input.closest('.panel-card') || input;
      if (card && typeof card.scrollIntoView === 'function') {
        try { card.scrollIntoView({ block: 'center', behavior: 'smooth' }); } catch { /* ignore */ }
      }
    };
    applyFilter();
    setTimeout(applyFilter, 260);
    setTimeout(applyFilter, 900);
    toast(`已在规则中心筛选：${rid}`);
  }

  function bindTraceEvents() {
    const list = $('#trace-list');
    if (list && !list.dataset.bound) {
      list.dataset.bound = '1';
      list.addEventListener('click', (event) => {
        const card = event.target.closest('[data-trace-id]');
        if (!card) return;
        if (state.trace.batchMode) {
          const id = String(card.dataset.traceId || '');
          if (!id) return;
          if (state.trace.checked.has(id)) state.trace.checked.delete(id);
          else state.trace.checked.add(id);
          refreshTraceCardChecks();
          return;
        }
        openTraceDetail(card.dataset.traceId);
      });
    }
    const search = $('#trace-search');
    if (search && !search.dataset.bound) {
      search.dataset.bound = '1';
      let timer = null;
      search.addEventListener('input', () => {
        clearTimeout(timer);
        timer = setTimeout(() => loadTraceList({ silent: true }), 220);
      });
    }
    ['#trace-decision', '#trace-severity', '#trace-range', '#trace-include-ignored', '#trace-sort', '#trace-status'].forEach((selector) => {
      const element = $(selector);
      if (element && !element.dataset.bound) {
        element.dataset.bound = '1';
        element.addEventListener('change', () => loadTraceList({ silent: true }));
      }
    });
    const fold = $('#trace-fold-duplicates');
    if (fold && !fold.dataset.bound) {
      fold.dataset.bound = '1';
      fold.addEventListener('change', async () => {
        try {
          const res = await callApi('threat_trace_prefs', fold.checked);
          if (!res || !res.ok) throw new Error((res && res.error) || '保存失败');
          toast(fold.checked ? '已开启合并重复告警' : '已关闭合并重复告警，保留原始观察/阻断记录');
          await loadTraceList({ silent: true });
          if (state.trace.current) await openTraceDetail(state.trace.current.id);
        } catch (error) {
          fold.checked = !fold.checked;
          toast(`设置失败：${error.message}`);
        }
      });
    }
    const batchToggle = $('#trace-batch-toggle');
    if (batchToggle && !batchToggle.dataset.bound) {
      batchToggle.dataset.bound = '1';
      batchToggle.addEventListener('click', () => setTraceBatchMode(!state.trace.batchMode));
    }
    const batchSelectAll = $('#trace-batch-select-all');
    if (batchSelectAll && !batchSelectAll.dataset.bound) {
      batchSelectAll.dataset.bound = '1';
      batchSelectAll.addEventListener('change', () => {
        const t = state.trace;
        const ids = (t.list || []).map((trace) => String(trace.id || '')).filter(Boolean);
        if (batchSelectAll.checked) ids.forEach((id) => t.checked.add(id));
        else t.checked.clear();
        refreshTraceCardChecks();
      });
    }
    const batchBar = $('#trace-batch-bar');
    if (batchBar && !batchBar.dataset.bound) {
      batchBar.dataset.bound = '1';
      batchBar.addEventListener('click', (event) => {
        const button = event.target.closest('[data-trace-batch]');
        if (button && !button.disabled) runTraceBatch(button.dataset.traceBatch || '');
      });
    }
    const batchResult = $('#trace-batch-result');
    if (batchResult && !batchResult.dataset.bound) {
      batchResult.dataset.bound = '1';
      batchResult.addEventListener('click', async (event) => {
        const dirButton = event.target.closest('[data-trace-open-dir]');
        if (dirButton) {
          try {
            const response = await callApi('open_path', dirButton.dataset.traceOpenDir);
            if (!response || response.ok === false) toast((response && response.error) || '无法打开文件夹');
          } catch (error) {
            toast(`无法打开文件夹：${error.message}`);
          }
          return;
        }
        const button = event.target.closest('[data-trace-open]');
        if (!button) return;
        try {
          const response = await callApi('open_path', button.dataset.traceOpen);
          if (!response || response.ok === false) toast((response && response.error) || '无法打开');
        } catch (error) {
          toast(`无法打开：${error.message}`);
        }
      });
    }
    const caseSave = $('#trace-case-save');
    if (caseSave && !caseSave.dataset.bound) {
      caseSave.dataset.bound = '1';
      caseSave.addEventListener('click', () => saveTraceCase());
    }
    const caseStatus = $('#trace-case-status');
    if (caseStatus && !caseStatus.dataset.bound) {
      caseStatus.dataset.bound = '1';
      caseStatus.addEventListener('change', () => {
        const chip = $('#trace-case-status-chip');
        if (!chip) return;
        chip.dataset.status = caseStatus.value;
        chip.textContent = ({ open: '待处理', investigating: '处理中', closed: '已闭环' }[caseStatus.value] || '待处理');
      });
    }
    const caseNote = $('#trace-case-note');
    if (caseNote && !caseNote.dataset.bound) {
      caseNote.dataset.bound = '1';
      caseNote.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') {
          event.preventDefault();
          saveTraceCase();
        }
      });
    }
    const demoButton = $('#trace-demo-run');
    if (demoButton && !demoButton.dataset.bound) {
      demoButton.dataset.bound = '1';
      demoButton.addEventListener('click', () => startTraceDemo());
    }
    const playToggle = $('#trace-play-toggle');
    if (playToggle && !playToggle.dataset.bound) {
      playToggle.dataset.bound = '1';
      playToggle.addEventListener('click', () => toggleTracePlayback());
    }
    const playPrev = $('#trace-play-prev');
    if (playPrev && !playPrev.dataset.bound) {
      playPrev.dataset.bound = '1';
      playPrev.addEventListener('click', () => stepTracePlayback(-1));
    }
    const playNext = $('#trace-play-next');
    if (playNext && !playNext.dataset.bound) {
      playNext.dataset.bound = '1';
      playNext.addEventListener('click', () => stepTracePlayback(1));
    }
    const copySummary = $('#trace-copy-summary');
    if (copySummary && !copySummary.dataset.bound) {
      copySummary.dataset.bound = '1';
      copySummary.addEventListener('click', () => copyTraceSummary());
    }
    const markFp = $('#trace-mark-fp');
    if (markFp && !markFp.dataset.bound) {
      markFp.dataset.bound = '1';
      markFp.addEventListener('click', () => toggleTraceMarked());
    }
    const extras = $('#trace-extras');
    if (extras && !extras.dataset.bound) {
      extras.dataset.bound = '1';
      extras.addEventListener('click', async (event) => {
        const copy = event.target.closest('[data-trace-copy]');
        if (copy) {
          await copyText(copy.dataset.traceCopy || '');
          return;
        }
        const related = event.target.closest('[data-trace-related]');
        if (related && related.dataset.traceRelated) {
          await openTraceDetail(related.dataset.traceRelated);
        }
      });
    }
    const refresh = $('#trace-refresh');
    if (refresh && !refresh.dataset.bound) {
      refresh.dataset.bound = '1';
      refresh.addEventListener('click', () => loadTraceList());
    }
    const back = $('#trace-back');
    if (back && !back.dataset.bound) {
      back.dataset.bound = '1';
      back.addEventListener('click', () => {
        showTraceList();
        loadTraceList({ silent: true });
      });
    }
    const filters = $('#trace-filters');
    if (filters && !filters.dataset.bound) {
      filters.dataset.bound = '1';
      filters.addEventListener('click', (event) => {
        const button = event.target.closest('[data-trace-filter]');
        if (button) setTraceFilter(button.dataset.traceFilter);
      });
    }
    const timeline = $('#trace-timeline');
    if (timeline && !timeline.dataset.bound) {
      timeline.dataset.bound = '1';
      timeline.addEventListener('click', (event) => {
        const step = event.target.closest('[data-trace-node]');
        if (step) selectTraceNode(step.dataset.traceNode);
      });
    }
    const canvas = $('#trace-chain-canvas');
    if (canvas && !canvas.dataset.bound) {
      canvas.dataset.bound = '1';
      canvas.addEventListener('click', (event) => {
        const node = event.target.closest('.trace-node');
        if (node && !state.trace.suppressClick) selectTraceNode(node.dataset.traceNode);
      });
    }
    const exportButton = $('#trace-export-btn');
    if (exportButton && !exportButton.dataset.bound) {
      exportButton.dataset.bound = '1';
      exportButton.addEventListener('click', (event) => {
        event.stopPropagation();
        setTraceExportMenu(!state.trace.exportOpen);
      });
    }
    const exportMenu = $('#trace-export-menu');
    if (exportMenu && !exportMenu.dataset.bound) {
      exportMenu.dataset.bound = '1';
      exportMenu.addEventListener('click', (event) => {
        const button = event.target.closest('[data-trace-export]');
        if (button) exportTraceChain(button.dataset.traceExport);
      });
    }
    const exportResult = $('#trace-export-result');
    if (exportResult && !exportResult.dataset.bound) {
      exportResult.dataset.bound = '1';
      exportResult.addEventListener('click', async (event) => {
        const dirButton = event.target.closest('[data-trace-open-dir]');
        if (dirButton) {
          try {
            const response = await callApi('open_path', dirButton.dataset.traceOpenDir);
            if (!response || response.ok === false) toast((response && response.error) || '无法打开文件夹');
          } catch (error) {
            toast(`无法打开文件夹：${error.message}`);
          }
          return;
        }
        const button = event.target.closest('[data-trace-open]');
        if (!button) return;
        try {
          const response = await callApi('open_path', button.dataset.traceOpen);
          if (!response || response.ok === false) toast((response && response.error) || '无法打开');
        } catch (error) {
          toast(`无法打开：${error.message}`);
        }
      });
    }
    const nodeBody = $('#trace-node-body');
    if (nodeBody && !nodeBody.dataset.bound) {
      nodeBody.dataset.bound = '1';
      nodeBody.addEventListener('click', async (event) => {
        const actionButton = event.target.closest('[data-trace-act]');
        if (actionButton) {
          const act = actionButton.dataset.traceAct || '';
          if (act === 'terminate') {
            await runTraceAction('terminate', {
              pid: actionButton.dataset.pid, name: actionButton.dataset.name, exe: actionButton.dataset.exe,
            });
          } else if (act === 'rule') {
            await runTraceAction('rule', { ruleId: actionButton.dataset.ruleId });
          } else if (act === 'jump-rule') {
            jumpToGuardRule(actionButton.dataset.ruleId || '');
          } else {
            await runTraceAction(act, { path: actionButton.dataset.path || '' });
          }
          return;
        }
        const button = event.target.closest('[data-trace-copy]');
        if (!button) return;
        await copyText(button.dataset.traceCopy || '');
      });
    }
    const viewport = $('#trace-chain-viewport');
    if (viewport && !viewport.dataset.bound) {
      viewport.dataset.bound = '1';
      viewport.addEventListener('pointerdown', (event) => {
        if (event.button !== 0) return;
        if (event.target.closest('.trace-node, .trace-chain-reset')) return;
        const t = state.trace;
        t.drag = {
          pointerId: event.pointerId, startX: event.clientX, startY: event.clientY,
          panX: t.pan.x, panY: t.pan.y, moved: false,
        };
        t.suppressClick = false;
        viewport.classList.add('is-panning');
        try { viewport.setPointerCapture(event.pointerId); } catch { /* ignore */ }
      });
      viewport.addEventListener('pointermove', (event) => {
        const t = state.trace;
        const drag = t.drag;
        if (!drag || drag.pointerId !== event.pointerId) return;
        const dx = event.clientX - drag.startX;
        const dy = event.clientY - drag.startY;
        if (!drag.moved && Math.hypot(dx, dy) > 4) drag.moved = true;
        if (!drag.moved) return;
        t.suppressClick = true;
        t.pan = { x: drag.panX + dx, y: drag.panY + dy };
        applyTracePan();
      });
      const endDrag = (event) => {
        const t = state.trace;
        const drag = t.drag;
        if (!drag || (event && drag.pointerId !== event.pointerId)) return;
        t.drag = null;
        viewport.classList.remove('is-panning');
        try { viewport.releasePointerCapture(drag.pointerId); } catch { /* ignore */ }
        setTimeout(() => { t.suppressClick = false; }, 0);
      };
      viewport.addEventListener('pointerup', endDrag);
      viewport.addEventListener('pointercancel', endDrag);
      viewport.addEventListener('wheel', (event) => {
        if (!event.shiftKey) return;
        const t = state.trace;
        t.pan = { x: t.pan.x - event.deltaY, y: t.pan.y };
        applyTracePan();
        event.preventDefault();
      }, { passive: false });
    }
    const reset = $('#trace-chain-reset');
    if (reset && !reset.dataset.bound) {
      reset.dataset.bound = '1';
      reset.addEventListener('click', (event) => {
        event.stopPropagation();
        centerTracePan();
      });
    }
    window.addEventListener('resize', () => {
      if (state.panel !== 'trace' || !state.trace.current) return;
      clearTimeout(traceResizeTimer);
      traceResizeTimer = setTimeout(centerTracePan, 90);
    });
    document.addEventListener('click', (event) => {
      if (!state.trace.exportOpen) return;
      if (event.target.closest('#trace-export')) return;
      setTraceExportMenu(false);
    });
    if (!window.__dreamavTraceKeysBound) {
      window.__dreamavTraceKeysBound = true;
      document.addEventListener('keydown', (event) => {
        if (state.panel !== 'trace' || !state.trace.current) return;
        const detailView = $('#trace-detail-view');
        if (!detailView || detailView.hidden) return;
        const target = event.target;
        if (target && target.closest && target.closest('input, textarea, select, [contenteditable="true"]')) return;
        if (event.key === 'Escape') {
          event.preventDefault();
          showTraceList();
          loadTraceList({ silent: true });
          return;
        }
        if (event.key === 'ArrowLeft') {
          event.preventDefault();
          stepTracePlayback(-1);
          return;
        }
        if (event.key === 'ArrowRight') {
          event.preventDefault();
          stepTracePlayback(1);
          return;
        }
        if (event.key === ' ' || event.code === 'Space') {
          if (target && target.closest && target.closest('button, a')) return;
          event.preventDefault();
          toggleTracePlayback();
        }
      });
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

  // 云镜（Receptor）行为类别与停止原因的中文展示（与 dreamav/scan/receptor.py 的 CATEGORY_LABELS 对齐）。
  const RECEPTOR_CATEGORY_LABELS = {
    injection: '进程注入',
    persistence: '持久化',
    download_network: '下载/联网',
    crypto_ransom: '加密/勒索',
    anti_analysis: '反分析/反调试',
    privilege_lateral: '提权/横向',
    dropper: '释放载荷',
    packing_evasion: '动态加载/解包',
    execution: '进程执行',
  };

  function describeStopReason(reason) {
    const raw = String(reason || '');
    if (!raw) return '—';
    if (raw.startsWith('unsupported_runtime:')) {
      const rt = raw.split(':')[1];
      const names = { vb6: 'VB6 运行时（MSVBVMxx.DLL）', dotnet: '.NET/CLR 运行时', mfc: 'MFC 运行时（MFCxx.DLL）' };
      if (rt === 'win9x') return '平台不兼容 · Win9x 固定系统地址（导入表写死 0xBFFxxxxx，当前 NT 模拟环境无该映射）';
      if (rt === 'legacy_nt') return '平台不兼容 · 依赖旧版 Windows 加载器调用方代码布局（模拟器不伪造系统代码字节）';
      return `不支持的运行时 · ${names[rt] || rt}（仅保留进入运行时之前的证据）`;
    }
    if (raw.startsWith('exception')) return `模拟中触发异常（多半依赖未建模的运行时/API）· ${raw}`;
    if (raw.startsWith('fastfail:')) return `样本调用 __fastfail 立即终止进程（绕过 SEH）· ${raw}`;
    if (raw.startsWith('truncated_image')) return `PE 镜像被截断/不完整，模拟提前收尾 · ${raw}`;
    if (raw === 'max_insns') return '指令预算耗尽（还没跑完，证据可能不完整）';
    if (raw === 'max_api_calls') return 'API 调用次数达到上限（证据可能不完整）';
    if (raw === 'max_seconds') return '时间预算耗尽（证据可能不完整）';
    if (raw === 'exit_process') return '样本调用 ExitProcess 正常退出';
    if (raw === 'entry_returned') return '入口函数返回（模拟结束）';
    if (raw === 'cor_exit') return '.NET 启动桩退出（未进入托管代码）';
    if (raw === 'vb6_methods_done') return 'VB6 原生事件过程已依次模拟完成';
    if (raw === 'vb6_no_methods') return 'VB6 ThunRTMain 已拦截，但未解析到可用的原生事件过程';
    if (raw === 'load_error' || raw === 'entry_out_of_range' || raw.startsWith('bad_hook')) {
      return `PE 无法被云镜模拟 · ${raw}`;
    }
    return raw;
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
        `指令≈${b.insns || 0}${b.insns_lower_bound ? '+' : ''}  API=${b.api_calls || 0}  ` +
        `架构=${b.arch || '—'}  耗时=${Number(b.elapsed_ms || 0).toFixed(0)}ms  事件=${b.event_count || 0}`);
      lines.push(`停止原因: ${describeStopReason(b.stopped_reason)}`);
      const cats = Object.entries(b.categories || {}).filter(([, v]) => Number(v) > 0)
        .sort((a, b2) => Number(b2[1]) - Number(a[1]));
      if (cats.length) {
        const active = new Set(Array.isArray(b.active_categories) ? b.active_categories : []);
        lines.push(`行为类别: ${cats.map(([k, v]) => `${RECEPTOR_CATEGORY_LABELS[k] || k}(${k})=${Number(v).toFixed(2)}${active.has(k) ? '✓' : ''}`).join('  ')}`);
      } else {
        lines.push('行为类别: 无（没跑到可归类行为，不代表清白）');
      }
      const chains = Array.isArray(b.chains) ? b.chains : [];
      if (chains.length) {
        lines.push(`行为链（${chains.length}）:`);
        chains.forEach((c) => {
          const steps = (c.steps || []).join(' → ');
          lines.push(`  • ${c.label || c.id}: ${steps}`);
        });
      }
      const timeline = Array.isArray(b.timeline) ? b.timeline : [];
      if (timeline.length) {
        lines.push(`行为时间线（前 ${Math.min(12, timeline.length)} 条，共 ${timeline.length} 条）:`);
        timeline.slice(0, 12).forEach((t) => {
          const detail = String(t.detail || '').replace(/\s+/g, ' ').slice(0, 110);
          lines.push(`  #${t.seq} [${t.type || '•'}] ${t.api || ''} ${t.action || ''}${detail ? ' — ' + detail : ''}`);
        });
      }
      const apis = b.top_apis || [];
      if (apis.length) lines.push(`高频 API: ${apis.slice(0, 8).map(describeApi).join(', ')}`);
      const unmodeled = Object.keys(b.unmodeled_apis || {});
      if (unmodeled.length) {
        lines.push(`未建模 API（${unmodeled.length}）: ${unmodeled.slice(0, 8).join(', ')}` +
          `${unmodeled.length > 8 ? ' …' : ''}（这些调用按默认规则放行，不产生行为证据）`);
      }
      const ev = b.evidence || {};
      const evLines = Object.entries(ev).slice(0, 4)
        .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.slice(0, 3).join(' / ') : v}`);
      if (evLines.length) lines.push(`证据: ${evLines.join('  |  ')}`);
      const notes = Array.isArray(b.notes) ? b.notes : [];
      notes.forEach((n) => lines.push(`备注: ${n}`));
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
    void loadIsolationStatus();
    void loadShellMenu();
  }

  async function loadIsolationStatus() {
    const node = $('#about-isolation');
    if (!node) return;
    try {
      const data = await callApi('isolation_status');
      if (!data || !data.ok) { node.textContent = '未知'; return; }
      if (data.demoted === true) {
        node.textContent = '已降权：界面进程以 explorer 普通用户令牌运行';
      } else if (data.demoted === false) {
        node.textContent = `未降权：${data.message || data.reason || '按当前权限运行'}`;
      } else {
        node.textContent = '无需降权（核心进程未提权）';
      }
      node.title = data.message || '';
    } catch (error) {
      node.textContent = `读取失败：${error.message}`;
    }
  }

  async function checkAppUpdate() {
    const btn = $('#about-update-check');
    const badge = $('#about-update-badge');
    const result = $('#about-update-result');
    if (btn) { btn.disabled = true; btn.textContent = '检查中…'; }
    if (badge) badge.textContent = '检查中';
    if (result) result.textContent = '';
    try {
      const data = await callApi('app_update_check');
      if (!data || data.ok === false) {
        if (badge) badge.textContent = '检查失败';
        if (result) result.textContent = (data && data.error) || '检查更新失败';
        return;
      }
      if (badge) badge.textContent = data.has_update ? `有新版本 v${data.latest}` : '已是最新';
      const published = data.published_at ? ` · 发布于 ${String(data.published_at).slice(0, 10)}` : '';
      if (result) {
        result.textContent = `${data.message || ''}${published}${data.url ? ` · ${data.url}` : ''}`;
      }
      toast(data.has_update
        ? `发现新版本 v${data.latest}（当前 v${data.current}）`
        : `当前已是最新版本 v${data.current}`);
    } catch (error) {
      if (badge) badge.textContent = '检查失败';
      if (result) result.textContent = `检查更新失败：${error.message}`;
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = '检查更新'; }
    }
  }

  /* ---------------------------------------------------------------- 扫描选项浮层 */
  /* ---------------------------------------------------------------- 主题 */
  const THEME_PREFS = ['system', 'light', 'dark'];
  const THEME_LABELS = { system: '跟随系统', light: '白天模式', dark: '黑夜模式' };
  const THEME_ICONS = { system: 'i-monitor', light: 'i-sun', dark: 'i-moon' };
  const themeMedia = window.matchMedia('(prefers-color-scheme: dark)');

  function themePref() {
    return document.documentElement.dataset.themePref || 'light';
  }

  function applyTheme(pref, { persist = true, animate = false } = {}) {
    const next = THEME_PREFS.includes(pref) ? pref : 'light';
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

  function fitOptionsPopover() {
    const box = $('#options');
    if (!box || box.hidden) return;
    box.classList.remove('is-up');
    box.style.maxHeight = 'none';
    const anchor = box.offsetParent || box.parentElement;
    if (!anchor) { box.style.maxHeight = ''; return; }
    const rect = anchor.getBoundingClientRect();
    const below = window.innerHeight - rect.bottom - 20;
    const above = rect.top - 20;
    const natural = box.scrollHeight;
    const useUp = below < natural + 8 && above > below;
    box.classList.toggle('is-up', useUp);
    const room = Math.max(180, Math.floor((useUp ? above : below) - 8));
    box.style.maxHeight = `${Math.min(560, room)}px`;
  }

  function setOptionsOpen(open) {
    state.optionsOpen = open;
    $('#options').hidden = !open;
    $('#toggle-options').setAttribute('aria-expanded', String(open));
    if (open) requestAnimationFrame(fitOptionsPopover);
  }

  /* ---------------------------------------------------------------- 初始化 */
  function bindEvents() {
    const browserExit = $('#browser-exit');
    if (browserExit && HTTP_MODE && r0Session && !webviewBridge()) {
      // No native tray in browser fallback. Use the same server-side confirmation
      // as the tray, never stop protection in response to a tab close or reload.
      browserExit.hidden = false;
      browserExit.addEventListener('click', async () => {
        browserExit.disabled = true;
        try {
          const result = await callApi('request_exit');
          if (!result?.ok) throw new Error(result?.error || '未能确认退出');
          location.replace('about:blank');
        } catch (error) {
          browserExit.disabled = false;
          toast(error.message || '已取消退出', 'warn');
        }
      });
    }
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
    $('#scan-plan-save')?.addEventListener('click', () => {
      if (state.scanning) { toast('扫描进行中，无法保存扫描方案'); return; }
      if (state.planFormOpen) {
        closePlanForm();
        $('#scan-plan-save')?.focus();
        return;
      }
      openPlanForm();
    });
    $('#scan-plan-cancel')?.addEventListener('click', () => {
      closePlanForm();
      $('#scan-plan-save')?.focus();
    });
    $('#scan-plan-form')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (state.scanning) { toast('扫描进行中，无法保存扫描方案'); return; }
      const confirmButton = $('#scan-plan-confirm');
      if (confirmButton) confirmButton.disabled = true;
      try {
        await saveCurrentScanPlan();
      } catch (error) {
        toast(`保存方案失败：${error.message}`);
      } finally {
        if (confirmButton) confirmButton.disabled = false;
      }
    });
    $('#scan-plan-name')?.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        closePlanForm();
        $('#scan-plan-save')?.focus();
      }
    });
    $('#scan-plan-chips')?.addEventListener('click', (event) => {
      const retry = event.target.closest('[data-plan-retry]');
      if (retry) { loadScanPlans({ quiet: false }); return; }
      const applyButton = event.target.closest('[data-plan-apply]');
      if (applyButton) {
        if (!applyButton.disabled) applyPlanById(applyButton.dataset.planApply);
        return;
      }
      const removeButton = event.target.closest('[data-plan-del]');
      if (removeButton) {
        if (!removeButton.disabled) deleteScanPlan(removeButton.dataset.planDel);
      }
    });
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
    const scanBoardStop = $('#scan-board-stop');
    if (scanBoardStop) scanBoardStop.addEventListener('click', stopScan);
    $('#pause-scan')?.addEventListener('click', togglePauseScan);
    $('#resume-scan-btn')?.addEventListener('click', () => startScan({ resume: true }));
    $('#discard-resume-btn')?.addEventListener('click', discardScanCheckpoint);
    void loadScanCheckpoint();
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
    $('#btn-export-results')?.addEventListener('click', (event) => {
      event.stopPropagation();
      const menu = $('#export-results-menu');
      setExportMenuOpen(menu ? menu.hidden : true);
    });
    $('#export-results-menu')?.addEventListener('click', (event) => {
      const item = event.target.closest('[data-export-scan]');
      if (item) exportScanData(item.dataset.exportScan);
    });
    document.addEventListener('click', (event) => {
      if (!event.target.closest('#export-dropdown')) setExportMenuOpen(false);
    });
    $('#btn-trust').addEventListener('click', trustSelected);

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
        openWorkspace(button.dataset.workspace || (button.dataset.panel === '' ? 'scan' : button.dataset.panel));
      });
    });
    $('#workspace-bar')?.addEventListener('click', (event) => {
      const tab = event.target.closest('[data-workspace-tab]');
      if (tab) { openPanel(tab.dataset.workspaceTab); return; }
      const back = event.target.closest('[data-workspace-back]');
      if (back) { openWorkspace(back.dataset.workspaceBack || 'toolbox'); }
    });
    $$('[data-overview]').forEach((button) => {
      button.addEventListener('click', () => openPanel(button.dataset.overview));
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
    $('#removable-autorun-audit')?.addEventListener('click', inspectRemovableAutorun);
    $('#service-audit-refresh')?.addEventListener('click', loadServiceAudit);
    $('#hosts-audit-refresh')?.addEventListener('click', loadHostsAudit);
    $('#task-audit-refresh')?.addEventListener('click', loadTaskAudit);
    $('#hijack-audit-refresh')?.addEventListener('click', loadHijackAudit);
    $('#assoc-audit-refresh')?.addEventListener('click', loadAssocAudit);
    $('#netcfg-audit-refresh')?.addEventListener('click', loadNetcfgAudit);
    $('#netcfg-history-refresh')?.addEventListener('click', loadNetcfgHistory);
    $('#persist-audit-refresh')?.addEventListener('click', loadPersistenceAudit);
    $('#baseline-audit-refresh')?.addEventListener('click', loadBaselineAudit);
    $('#wmi-audit-refresh')?.addEventListener('click', loadWmiAudit);
    $('#path-audit-refresh')?.addEventListener('click', loadPathAudit);
    $('#dns-audit-refresh')?.addEventListener('click', loadDnsAudit);
    $('#route-audit-refresh')?.addEventListener('click', loadRouteAudit);
    $('#startup-risk-refresh')?.addEventListener('click', loadStartupRiskAudit);
    $('#browser-audit-refresh')?.addEventListener('click', loadBrowserAudit);
    $('#shellex-audit-refresh')?.addEventListener('click', loadShellexAudit);
    $('#smb-audit-refresh')?.addEventListener('click', loadSmbAudit);
    $('#driver-audit-refresh')?.addEventListener('click', loadDriverAudit);
    $('#injection-audit-refresh')?.addEventListener('click', loadInjectionAudit);
    $('#uac-audit-refresh')?.addEventListener('click', loadUacAudit);
    $('#network-stack-audit-refresh')?.addEventListener('click', loadNetworkStackAudit);
    $('#com-audit-refresh')?.addEventListener('click', loadComAudit);
    $('#fw-audit-refresh')?.addEventListener('click', loadFirewallAudit);
    $('#nm-audit-refresh')?.addEventListener('click', loadNativeMessagingAudit);
    $('#ra-audit-refresh')?.addEventListener('click', loadRemoteAccessAudit);
    $('#cred-audit-refresh')?.addEventListener('click', loadCredentialAudit);
    $('#ps-audit-refresh')?.addEventListener('click', loadPsAudit);
    $('#la-audit-refresh')?.addEventListener('click', loadLogonAutostartAudit);
    $('#ac-audit-refresh')?.addEventListener('click', loadAppCompatAudit);
    $('#sh-audit-refresh')?.addEventListener('click', loadSvchostAudit);
    $('#po-audit-refresh')?.addEventListener('click', loadPendingOpsAudit);
    $('#ff-audit-refresh')?.addEventListener('click', loadFirefoxAudit);
    $('#cert-audit-refresh')?.addEventListener('click', loadCertAudit);
    $('#office-audit-refresh')?.addEventListener('click', loadOfficeAudit);
    $('#removable-auto')?.addEventListener('change', async (event) => {
      try {
        const response = await callApi('removable_auto', event.target.checked);
        if (!response || response.ok === false) throw new Error((response && response.error) || '设置失败');
        toast(event.target.checked ? '已开启插入后自动快速扫描' : '已关闭插入后自动扫描');
        const settingsMirror = $('#settings-removable-auto');
        if (settingsMirror && settingsMirror.checked !== event.target.checked) settingsMirror.checked = event.target.checked;
      } catch (error) {
        event.target.checked = !event.target.checked;
        toast(`设置失败：${error.message}`);
      }
    });
    $('#history-clear')?.addEventListener('click', clearHistory);
    $('#history-list')?.addEventListener('click', (event) => {
      const rerun = event.target.closest('[data-history-rerun]');
      if (rerun) {
        if (!rerun.disabled) rerunHistoryScan(rerun.dataset.historyRerun);
        return;
      }
      const saveAsPlan = event.target.closest('[data-history-plan]');
      if (saveAsPlan && !saveAsPlan.disabled) {
        saveHistoryAsPlan(saveAsPlan.dataset.historyPlan);
        return;
      }
      const removeEntry = event.target.closest('[data-history-remove]');
      if (removeEntry) removeHistoryEntry(removeEntry.dataset.historyRemove);
    });
    $('#schedule-kind')?.addEventListener('change', (event) => {
      const weekly = event.target.value === 'weekly';
      const box = $('#schedule-weekdays');
      if (box) box.hidden = !weekly;
      if (weekly && box && !$$('#schedule-weekdays input:checked').length) {
        const monday = box.querySelector('input[value="0"]');
        if (monday) monday.checked = true;
      }
    });
    $('#schedule-mode')?.addEventListener('change', updateScheduleModeFields);
    $('#opt-show-all')?.addEventListener('change', () => {
      savePrefs();
      applyResultFilter();
    });
    $('#guard-start').addEventListener('click', startGuard);
    $('#guard-stop').addEventListener('click', stopGuard);
    // 主动防御页总开关：复用启动/停止流程（含确认），结束后按真实状态回显
    $('#guard-master-toggle')?.addEventListener('change', async (event) => {
      const on = Boolean(event.target && event.target.checked);
      if (on) await startGuard(); else await stopGuard();
      renderGuardStatus();
    });
    bindAdvRealtime();
    bindSettingsQuarantineAuto();
    bindSettingsAutostart();
    bindSettingsScan();
    bindEngineSettings();
    bindSettingsRemovableAuto();
    bindFileProtectEvents();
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
    $('#guard-refresh').addEventListener('click', () => {
      loadApiDefenseStatus();
      loadApiPromptDecisions(true);
      loadGuard();
    });
    $('#api-defense-save')?.addEventListener('click', saveApiDefensePolicy);
    $('#api-defense-refresh')?.addEventListener('click', () => {
      loadApiDefenseStatus(true);
      loadApiPromptDecisions(true);
    });
    $('#api-defense-recommend-btn')?.addEventListener('click', applyRecommendedApiDefensePolicy);
    $('#api-defense-selftest-btn')?.addEventListener('click', runApiDefenseSelfTest);
    $('#api-defense-decisions-clear')?.addEventListener('click', clearApiPromptDecisions);
    ['#api-defense-mode', '#api-defense-kernel-mode', '#api-defense-builtin-rules',
      '#api-defense-auto-fuse', '#api-defense-chain-threshold', '#api-defense-chain-window'
    ].forEach((selector) => {
      $(selector)?.addEventListener('change', () => { apiDefenseDirty = true; });
    });
    $('#api-defense-allow-images')?.addEventListener('input', () => { apiDefenseDirty = true; });
    $('#api-defense-detectors')?.addEventListener('change', (event) => {
      if (event.target && event.target.matches && event.target.matches('input[type="checkbox"]')) {
        apiDefenseDirty = true;
        updateApiDefenseBlockSummary();
      }
    });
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
      const next = event.target.value;
      if (!await secureConfirm('切换主动防御后端', `将从「${defenseBackendLabel(previous)}」切换到「${defenseBackendLabel(next)}」，可能改变事件来源与阻断行为。`, '切换', true)) {
        event.target.value = previous;
        return;
      }
      try {
        const response = await callApi('backend_set', next);
        if (!response || response.ok === false) throw new Error((response && response.error) || '设置失败');
        event.target.dataset.previous = next;
        const currentPreset = (state.backendInfo && state.backendInfo.preset)
          || ($('#guard-preset-select') && $('#guard-preset-select').value) || 'balanced';
        state.backendInfo = { ...(state.backendInfo || {}), ok: true, backend: next, preset: currentPreset };
        if (!(typeof guardSnapshot !== 'undefined' && guardSnapshot && guardSnapshot.running)) {
          applyDefensePresetToForm(currentPreset, next);
          state.defenseFormApplied = true;
        }
        try { await loadWesp(); } catch { /* 下一次刷新状态 */ }
        toast((next === 'wesp' ? '已选择 WESP 事件监控后端' : '已选择自研驱动（R0）后端')
          + (response.note ? `；${response.note}` : ''));
      } catch (error) {
        event.target.value = previous;
        toast(`后端设置失败：${error.message}`);
      }
    });
    $('#guard-preset-select')?.addEventListener('change', async (event) => {
      const previous = (state.backendInfo && state.backendInfo.preset) || 'balanced';
      const presetId = event.target.value;
      if (guardSnapshot && guardSnapshot.running) {
        toast('请先停止主动防御，再切换规则档位');
        event.target.value = previous;
        return;
      }
      const backendId = ($('#backend-select') && $('#backend-select').value)
        || (state.backendInfo && state.backendInfo.backend) || 'wesp';
      const nextPreset = defensePresetById(presetId);
      if (!await secureConfirm('切换主动防御档位',
        `将把规则档位切换为「${nextPreset ? nextPreset.label : presetId}」，并同步到防护策略表单；更严格的档位会启用自动回滚、敏感动作阻断等处置。`,
        '切换档位', false)) {
        event.target.value = previous;
        return;
      }
      if (!applyDefensePresetToForm(presetId, backendId)) {
        toast('档位数据尚未加载，请稍后重试');
        event.target.value = previous;
        return;
      }
      state.defenseFormApplied = true;
      const preset = defensePresetById(presetId);
      try {
        const response = await callApi('backend_set', backendId, presetId);
        if (!response || response.ok === false) throw new Error((response && response.error) || '保存失败');
        state.backendInfo = { ...(state.backendInfo || {}), ok: true, backend: backendId, preset: presetId };
        toast(`已套用「${preset.label}」档位并同步到防护策略表单，启动主动防御后生效`);
      } catch (error) {
        event.target.value = previous;
        toast(`档位已套用到表单，但保存失败：${error.message || '未知错误'}`);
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
    $('#enh-defense-refresh')?.addEventListener('click', async () => { await loadGuard(); toast('主动防御增强状态已刷新'); });
    $('#enh-behavior-explain')?.addEventListener('click', explainEnhancedBehavior);
    $('#enh-behavior-query')?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); explainEnhancedBehavior(); }
    });
    $('#enh-policy-rollback')?.addEventListener('click', rollbackPolicySnapshot);
    $('#enh-containment-list')?.addEventListener('click', (event) => {
      const button = event.target && event.target.closest ? event.target.closest('[data-containment-id]') : null;
      if (button) rollbackContainment(button.getAttribute('data-containment-id'));
    });
    $('#rs-refresh')?.addEventListener('click', async () => { await loadRuleStudio(); toast('行为规则工作台已刷新'); });
    $('#rs-run-tests-btn')?.addEventListener('click', () => runRuleStudioTests(''));
    $('#rs-lint-btn')?.addEventListener('click', lintRuleStudio);
    $('#rs-replay-btn')?.addEventListener('click', replayRuleStudioRecent);
    $('#rs-export-btn')?.addEventListener('click', exportRuleStudio);
    $('#rs-preview-import-btn')?.addEventListener('click', previewRuleStudioImport);
    $('#rs-import-btn')?.addEventListener('click', importRuleStudio);
    $('#rs-clear-cache-btn')?.addEventListener('click', clearRuleStudioCache);
    $('#rs-packs-list')?.addEventListener('click', (event) => {
      const target = event.target && event.target.closest ? event.target : null;
      const button = target ? target.closest('[data-rs-pack]') : null;
      if (button) installRuleStudioPack(button.getAttribute('data-rs-pack'), button.getAttribute('data-rs-pack-overwrite') === '1');
    });
    $('#rs-history-list')?.addEventListener('click', (event) => {
      const target = event.target && event.target.closest ? event.target : null;
      const rollback = target ? target.closest('[data-rs-rollback]') : null;
      if (rollback) rollbackRuleStudio(rollback.getAttribute('data-rs-rollback'));
    });
    $('#rs-rules-list')?.addEventListener('click', (event) => {
      const target = event.target && event.target.closest ? event.target : null;
      const test = target ? target.closest('[data-rs-test-rule]') : null;
      if (test) { runRuleStudioTests(test.getAttribute('data-rs-test-rule')); return; }
      const toggle = target ? target.closest('[data-rs-toggle]') : null;
      if (toggle) { toggleRuleStudio(toggle.getAttribute('data-rs-toggle'), toggle.getAttribute('data-rs-enabled') === '1'); return; }
      const del = target ? target.closest('[data-rs-delete]') : null;
      if (del) deleteRuleStudio(del.getAttribute('data-rs-delete'));
    });
    $('#ai-refresh')?.addEventListener('click', () => loadAiAssistant(true));
    $('#ai-provider')?.addEventListener('change', applyAiProviderPreset);
    $('#ai-save-config')?.addEventListener('click', saveAiConfig);
    $('#ai-test-connection')?.addEventListener('click', testAiConnection);
    $('#ai-clear-key')?.addEventListener('click', clearAiKey);
    $('#ai-chat-send')?.addEventListener('click', sendAiChat);
    $('#ai-chat-clear')?.addEventListener('click', clearAiHistory);
    $('#ai-chat-input')?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        if (window.DreamAvLvdouTts && typeof window.DreamAvLvdouTts.unlock === 'function') {
          window.DreamAvLvdouTts.unlock();
        }
        sendAiChat();
      }
    });
    $('#ai-tts-test')?.addEventListener('click', testAiTts);
    $('#ai-tts-stop')?.addEventListener('click', stopAiTts);
    $('#ai-tts-enabled')?.addEventListener('change', (event) => {
      if (event.target && event.target.checked && window.DreamAvLvdouTts
          && typeof window.DreamAvLvdouTts.unlock === 'function') {
        window.DreamAvLvdouTts.unlock();
      }
    });
    $('#ai-chat-log')?.addEventListener('click', (event) => {
      const target = event.target && event.target.closest ? event.target.closest('[data-ai-speak]') : null;
      if (!target) return;
      const index = Number(target.getAttribute('data-ai-speak'));
      const message = Number.isInteger(index) ? aiState.messages[index] : null;
      if (!message) return;
      aiTtsSpeak(message.speakText || message.content, { manual: true });
    });
    $('#ai-plan-box')?.addEventListener('click', (event) => {
      const target = event.target && event.target.closest ? event.target : null;
      if (!target) return;
      if (target.closest('[data-ai-plan-apply]')) { applyAiPlan(); return; }
      if (target.closest('[data-ai-plan-reject]')) rejectAiPlan();
    });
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
      if (!await secureConfirm('关闭勒索诱饵', '关闭勒索诱饵并删除 DreamAV 创建的诱饵文件？不会动其它文件。关闭后对批量加密行为的诱捕能力会下降。', '关闭诱饵', true)) return;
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
    if ($('#guard-rule-reload')) $('#guard-rule-reload').addEventListener('click', reloadGuardRules);
    $('#guard-pack-export')?.addEventListener('click', exportRulePack);
    $('#guard-pack-import')?.addEventListener('click', () => $('#guard-pack-file')?.click());
    $('#guard-pack-file')?.addEventListener('change', importRulePack);
    if ($('#guard-rule-test')) $('#guard-rule-test').addEventListener('click', testGuardRule);
    if ($('#guard-rule-target')) $('#guard-rule-target').addEventListener('change', syncGuardRuleActions);
    syncGuardRuleActions();
    if ($('#guard-filter')) $('#guard-filter').addEventListener('change', loadGuard);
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

    $('#timeline-refresh')?.addEventListener('click', () => loadTimeline());
    $('#timeline-export-csv')?.addEventListener('click', exportTimelineCsv);
    $('#timeline-export-btn')?.addEventListener('click', (event) => {
      event.stopPropagation();
      const menu = $('#timeline-export-menu');
      const button = $('#timeline-export-btn');
      if (!menu || !button) return;
      const open = menu.hidden;
      menu.hidden = !open;
      button.setAttribute('aria-expanded', String(open));
    });
    $('#timeline-export-menu')?.addEventListener('click', (event) => {
      const item = event.target.closest('[data-export-timeline]');
      if (!item) return;
      setTimelineExportMenuOpen(false);
      exportTimelineData(item.dataset.exportTimeline);
    });
    document.addEventListener('click', (event) => {
      if (!event.target.closest('#timeline-export-dropdown')) setTimelineExportMenuOpen(false);
    });
    $('#timeline-filter')?.addEventListener('input', () => scheduleTimelineLoad(false));
    $('#timeline-filter')?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); scheduleTimelineLoad(true); }
    });
    ['#timeline-kind', '#timeline-severity'].forEach((selector) => {
      $(selector)?.addEventListener('change', () => scheduleTimelineLoad(true));
    });
    $('#timeline-more')?.addEventListener('click', () => {
      const current = Number(state.timelineLimit) || 300;
      const next = current < 600 ? 600 : 1000;
      if (next <= current) return;
      state.timelineLimit = next;
      loadTimeline({ fromMore: true });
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
      await loadTimeline({ resetLimit: true });
    });
    // 日志中心的控件事件由 log_center.js 统一绑定，避免与旧日志面板重复触发。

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
    $('#about-update-check')?.addEventListener('click', checkAppUpdate);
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
    window.__dreamavLoadCloudmirrorCenter = loadCloudmirrorCenter;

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
      if (document.querySelector('.confirm-overlay')) return;
      if ($('#detail').classList.contains('is-open')) closeDetail();
      else if (state.panel) closePanel();
      else if (state.optionsOpen) setOptionsOpen(false);
    });
  }

  function setEmptyIdle() {
    $('#empty-state').classList.remove('is-busy');
    $('#empty-state h3').textContent = '还没有扫描结果';
    $('#empty-state p').textContent = '选择上方的扫描方式开始检查，结果会逐条出现在这里。';
    const retry = $('#retry-connection');
    if (retry) retry.hidden = true;
    const emptySummaryBtn = $('#enh-result-summary-empty-btn');
    if (emptySummaryBtn) emptySummaryBtn.hidden = true;
  }

  async function probeRunningScan() {
    if (state.scanning) return;
    try {
      const data = await callApi('scan_running');
      if (data && data.running) {
        resetResults();
        if (data.spec && typeof data.spec === 'object') {
          const rawCategories = Array.isArray(data.spec.categories) ? data.spec.categories : [];
          state.lastScan = {
            mode: data.spec.mode || 'quick',
            intensity: data.spec.intensity || 'fast',
            targets: Array.isArray(data.spec.targets) ? data.spec.targets.map(String) : [],
            categories: rawCategories.map((item) => ({
              id: String((item && item.id) || ''),
              label: String((item && item.label) || (item && item.id) || ''),
              count: Number(item && item.count) || 0,
            })).filter((item) => item.label),
          };
        }
        setScanning(true);
        showProgressBlock();
        state.scanState = 'scanning';
        document.body.dataset.scanState = 'scanning';
        const progress = data.progress || {};
        updateProgress(progress, 0);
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
    normal: '正常上网', outbound_only: '阻止入站 TCP/UDP 新连接', inbound_only: '阻止出站 TCP/UDP 新连接',
    lan_only: 'TCP/UDP 局域网限制', whitelist: 'TCP/UDP 白名单', blocked: '阻止 TCP/UDP 新连接',
  };
  let accessStatusCache = { ok: true, enabled: false, method: 'windows_secure', method_label: '安全桌面验证（DreamAV 密码）' };
  const ACCESS_POLICY_LABELS = {
    enabled: '启用密码保护策略', protect_exit: '退出程序需要密码', protect_quarantine_exit: '离开隔离区需要密码',
    protect_arp_exit: '退出主动防御需要密码', protect_settings: '修改设置需要密码', protect_rule_changes: '修改规则需要密码',
    protect_trust: '修改信任区需要密码', protect_high_risk_actions: '高风险操作需要密码', gray_update_no_password: '灰度覆盖无需密码',
    secure_desktop_for_password: '密码输入使用安全桌面', uninstall_requires_password: '卸载必须密码（强制）',
  };

  function accessPasswordPlaceholder(data) {
    return data && data.has_password
      ? '访问密码（至少 6 位；留空沿用已设置的密码）'
      : '访问密码（至少 6 位）';
  }

  function renderAccessPolicy(data) {
    const cfg = (data && data.protection) || {};
    const u = (data && data.uninstall) || {};
    const enabled = Boolean(data && data.enabled);
    const badge = $('#access-policy-badge');
    if (badge) {
      badge.textContent = cfg.enabled ? '已启用' : '未启用';
      badge.classList.toggle('is-warn', !cfg.enabled);
    }
    const un = $('#access-uninstall');
    if (un) un.textContent = u.requires_password
      ? `卸载要求：需要密码（${u.reason || ''}）`
      : '卸载要求：尚未启用任何密码保护项';
    const wrap = $('#access-policy-options');
    if (wrap) wrap.innerHTML = Object.keys(ACCESS_POLICY_LABELS).map((k) =>
      `<label class="enh-switch"><input type="checkbox" id="ap-${k}" ${cfg[k] ? 'checked' : ''} ${k === 'uninstall_requires_password' ? 'disabled' : ''} /><span class="enh-switch-track"></span><span class="enh-switch-text">${ACCESS_POLICY_LABELS[k]}</span></label>`).join('');
    const save = $('#access-policy-save');
    if (save) save.disabled = !enabled;
    const note = $('#access-policy-note');
    if (note) note.textContent = enabled
      ? '修改策略需要验证 DreamAV 访问密码；“卸载必须密码”由代码强制开启，不可关闭。'
      : '先在上方启用访问保护并设置访问密码，密码保护策略才会生效。';
  }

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
      renderAccessPolicy(null);
      return;
    }
    accessStatusCache = data;
    badge.textContent = data.enabled ? (data.method === 'windows_secure' ? '已启用 · 安全桌面' : '已启用 · 页面密码') : '未启用';
    badge.classList.toggle('is-warn', !data.enabled);
    if (method) method.value = data.method || 'windows_secure';
    if (password) {
      password.disabled = false;
      password.value = '';
      password.placeholder = accessPasswordPlaceholder(data);
    }
    if (save) save.textContent = data.enabled ? '更新访问保护' : '启用访问保护';
    if (disable) disable.disabled = !data.enabled;
    if (note) {
      note.textContent = data.enabled
        ? `当前使用${data.method_label || '访问验证'}。验证时在${data.method === 'app_password' ? '当前页面' : ' DreamAV 独立安全桌面（当前画面模糊暗化背景 + 自绘密码框）'}输入 DreamAV 自己的访问密码（不是 Windows 账户密码），验证一次后 ${Math.round((data.token_ttl_seconds || 300) / 60)} 分钟内不用重复输入；重启后会重新要求验证。`
        : `现在未启用。启用后，停止防护、修改网络、安装驱动、清理隔离/信任项和退出时都会先验证 DreamAV 访问密码${data.has_password ? '（已设置过密码，留空即可沿用）' : ''}。`;
    }
    renderAccessPolicy(data);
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
    const password = $('#access-password');
    if (!password) return;
    password.disabled = false;
    password.value = '';
    password.placeholder = accessPasswordPlaceholder(accessStatusCache);
  }

  async function saveAccess() {
    const method = $('#access-method')?.value || 'windows_secure';
    const password = $('#access-password')?.value || '';
    const hasPassword = Boolean(accessStatusCache && accessStatusCache.has_password);
    if (!password && !hasPassword) {
      toast('请先填写至少 6 位访问密码');
      return;
    }
    if (password && password.length < 6) {
      toast('访问密码至少 6 位');
      return;
    }
    try {
      const result = await callApi('access_configure', method, password, true);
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

  async function saveAccessPolicy() {
    if (!accessStatusCache || !accessStatusCache.enabled) {
      toast('请先启用访问保护并设置访问密码');
      return;
    }
    const password = $('#access-policy-password')?.value || '';
    if (!password) {
      toast('请输入 DreamAV 访问密码以确认修改');
      return;
    }
    const patch = {};
    Object.keys(ACCESS_POLICY_LABELS).forEach((k) => {
      const el = document.getElementById(`ap-${k}`);
      if (el && !el.disabled) patch[k] = el.checked;
    });
    try {
      const res = await callApi('access_protection_update', patch, password);
      if (!res || res.ok === false) throw new Error((res && res.error) || '保存失败');
      const pw = $('#access-policy-password');
      if (pw) pw.value = '';
      renderAccess(await callApi('access_status'));
      toast('密码保护策略已保存');
    } catch (error) {
      toast(`密码保护策略保存失败：${error.message}`);
    }
  }

  /* ---------------------------------------------------------------- 网络控制 */
  function splitLines(value) {
    return String(value || '').split(/[\r\n]+/).map((item) => item.trim()).filter(Boolean);
  }

  function splitTokens(value) {
    return splitLines(value).flatMap((item) => item.split(/[,;]+/).map((v) => v.trim()).filter(Boolean));
  }

  function updateNetPickCounts() {
    const allow = splitLines($('#net-allow-programs')?.value || '').length;
    const block = splitLines($('#net-block-programs')?.value || '').length;
    const allowCount = $('#net-allow-count');
    const blockCount = $('#net-block-count');
    if (allowCount) allowCount.textContent = allow ? `已选 ${allow} 个程序` : '';
    if (blockCount) blockCount.textContent = block ? `已选 ${block} 个程序` : '';
  }

  function collectNetworkPolicy() {
    const mode = ($('input[name="net-mode"]:checked') || {}).value || 'normal';
    return {
      mode,
      allow_programs: splitLines($('#net-allow-programs')?.value || ''),
      block_programs: splitLines($('#net-block-programs')?.value || ''),
      block_addresses: splitTokens($('#net-block-addresses')?.value || ''),
      block_ports: splitTokens($('#net-block-ports')?.value || ''),
      allow_addresses: splitTokens($('#net-allow-addresses')?.value || ''),
      allow_ports: splitTokens($('#net-allow-ports')?.value || ''),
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
    if ($('#net-block-addresses')) $('#net-block-addresses').value = (p.block_addresses || []).join('\n');
    if ($('#net-block-ports')) $('#net-block-ports').value = (p.block_ports || []).join('\n');
    if ($('#net-allow-addresses')) $('#net-allow-addresses').value = (p.allow_addresses || []).join('\n');
    if ($('#net-allow-ports')) $('#net-allow-ports').value = (p.allow_ports || []).join('\n');
    if ($('#net-allow-dns')) $('#net-allow-dns').checked = p.allow_dns !== false;
    if ($('#net-allow-dhcp')) $('#net-allow-dhcp').checked = p.allow_dhcp !== false;
    updateNetPickCounts();
  }

  function renderNetworkStatus(data) {
    const badge = $('#net-control-badge');
    const text = $('#net-control-state');
    if (!badge) return;
    if (!data || data.ok === false) {
      const rawError = String((data && data.error) || '').trim();
      badge.textContent = '读取失败';
      if (text) {
        text.title = rawError;
        text.textContent = /WinError\s*2|找不到指定的文件/.test(rawError)
          ? '未检测到 DreamAVWfp 服务或驱动文件；安装并启动网络过滤组件后即可配置策略。'
          : (rawError || '无法读取网络控制状态。');
      }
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
    const wfpRaw = String(wfp.error || '').trim();
    const wfpNotice = /WinError\s*2|找不到指定的文件/.test(wfpRaw)
      ? '未检测到 DreamAVWfp 服务或驱动文件；安装并启动网络过滤组件后即可配置策略。'
      : (wfpRaw || '请先安装或升级 DreamAVWfp 驱动。');
    if (text) {
      text.title = wfpRaw;
      if (data.legacy_firewall) {
        text.textContent = '检测到旧版防火墙策略。请先恢复网络，再应用 WFP 策略。';
      } else if (active && enforced) {
        text.textContent = wfpCount ? `当前策略：${label}。驱动规则已核验（${wfpCount} 条），不依赖 Windows 防火墙开关。` : '当前没有新增网络限制。';
      } else if (active) {
        text.textContent = `当前策略：${label}，但 WFP 内核强制未生效（${wfpRaw || '规则不一致或驱动不可用'}）。此时不能认为策略正在生效，请重新应用策略或检查驱动。`;
      } else {
        text.textContent = wfp.available ? '当前没有启用网络控制。' : wfpNotice;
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
    if ($('#net-fw-rules')) $('#net-fw-rules').textContent = fwCount == null ? '—' : `${fwCount} 条旧版规则`;
    if ($('#net-fw-warnings')) $('#net-fw-warnings').textContent = (data.warnings || []).join('；');
  }

  /* ---------------------------------------------------------------- 高级文件保护 */
  let fileProtectStatus = null;
  let fileProtectTimer = null;
  let fileProtectLoading = false;
  let fileProtectBusy = false;

  const FILE_PROTECT_ACTION_LABELS = {
    enable: '启用保护',
    disable: '停用保护',
    add_item: '添加路径',
    remove_item: '移除路径',
    grant_process: '授权程序',
    revoke_process: '撤销授权',
    reapply: '重新下发',
  };

  // 文件保护权限位（与驱动 FilterProtocol.h 的 DREAMAV_ACCESS_PERM_* 一致）
  const FP_PERM_DEFS = [
    { key: 'read', bit: 1, label: '读取', desc: '查看内容、列目录、读取属性' },
    { key: 'write', bit: 2, label: '修改', desc: '写入、截断、新建/覆盖、改属性/权限' },
    { key: 'delete', bit: 4, label: '删除', desc: '删除文件/文件夹项' },
    { key: 'rename', bit: 8, label: '重命名', desc: '改名、移动、创建硬链接' },
  ];
  const fpGrantDrafts = new Map();

  function fpPermsFromBits(bits) {
    const mask = Number(bits) || 0;
    return FP_PERM_DEFS.filter((item) => mask & item.bit).map((item) => item.key).join('+');
  }

  function fpPermLabelFromBits(bits) {
    const mask = Number(bits) || 0;
    const labels = FP_PERM_DEFS.filter((item) => mask & item.bit).map((item) => item.label);
    return labels.length ? labels.join('、') : '未授权';
  }

  function fpProcBits(proc) {
    const raw = Number(proc && proc.permission_bits);
    if (Number.isFinite(raw) && raw > 0) return raw;
    const text = String((proc && proc.permissions) || '').trim().toLowerCase();
    if (text === 'write' || text.includes('full') || text === 'all') return 15;
    return 1;
  }

  function fpDraftBits(itemId) {
    const id = String(itemId);
    if (fpGrantDrafts.has(id)) return fpGrantDrafts.get(id);
    const box = document.querySelector(`.fp-grant-bar[data-fp-draft-item="${CSS.escape(id)}"]`);
    if (!box) return 1;
    let bits = 0;
    box.querySelectorAll('[data-fp-draft-perm]').forEach((input) => {
      if (!input.checked) return;
      const def = FP_PERM_DEFS.find((item) => item.key === input.dataset.fpDraftPerm);
      if (def) bits |= def.bit;
    });
    return bits;
  }

  function stopFileProtectPolling() {
    if (fileProtectTimer) { clearInterval(fileProtectTimer); fileProtectTimer = null; }
  }

  function startFileProtectPolling() {
    stopFileProtectPolling();
    fileProtectTimer = setInterval(() => {
      if (state.panel === 'fileprotect' && !fileProtectLoading && !fileProtectBusy) loadFileProtect(true);
    }, 3000);
  }

  function setFileProtectBusy(busy) {
    fileProtectBusy = Boolean(busy);
    const view = document.querySelector('.panel-view[data-view="fileprotect"]');
    if (view) view.classList.toggle('fp-busy', fileProtectBusy);
    syncFileProtectButtons();
  }

  function syncFileProtectButtons() {
    const data = fileProtectStatus;
    const busy = fileProtectBusy || !data;
    const enable = $('#fp-enable');
    const disable = $('#fp-disable');
    const reapply = $('#fp-reapply');
    if (enable) {
      enable.hidden = Boolean(data && data.active);
      enable.disabled = busy;
    }
    if (disable) {
      disable.hidden = !(data && data.enabled);
      disable.disabled = busy;
    }
    if (reapply) reapply.disabled = busy;
    ['fp-add-file', 'fp-add-folder', 'fp-add-manual'].forEach((id) => {
      const button = $('#' + id);
      if (button) button.disabled = busy;
    });
  }

  function renderFileProtectError(message) {
    const alertBox = $('#fp-alert');
    if (alertBox) {
      alertBox.hidden = false;
      alertBox.dataset.tone = 'warn';
      const title = $('#fp-alert-title');
      const text = $('#fp-alert-text');
      if (title) title.textContent = '无法读取高级文件保护状态';
      if (text) text.textContent = message || '请确认 DreamAV 本地服务正在运行后重试。';
    }
    if (!fileProtectStatus) {
      const list = $('#fp-item-list');
      if (list) list.innerHTML = `<p class="panel-note">读取高级文件保护状态失败：${escapeHtml(message || '未知错误')}</p>`;
      syncFileProtectButtons();
    }
  }

  function fileProtectNumber(value) {
    const num = Number(value || 0);
    return Number.isFinite(num) ? num.toLocaleString('zh-CN') : '0';
  }

  function renderFileProtectItem(item, data) {
    const limits = data.limits || {};
    const maxProcs = Number(limits.max_processes || 0);
    const active = Boolean(data.active);
    const itId = escapeHtml(item.id);
    const kind = item.kind === 'directory' ? 'directory' : 'file';
    const processes = Array.isArray(item.processes) ? item.processes : [];
    const procRows = processes.map((proc, index) => {
      const bits = fpProcBits(proc);
      const mutating = Boolean(bits & 14);
      const permToggles = FP_PERM_DEFS.map((def) => {
        const on = Boolean(bits & def.bit);
        return `<button class="fp-perm-toggle${on ? ' is-on' : ''}${def.bit === 1 ? '' : ' is-mutate'}" type="button"
          title="${escapeHtml(def.desc)}（点击${on ? '取消' : '授予'}该权限）"
          aria-pressed="${on ? 'true' : 'false'}"
          data-fp-action="perm-toggle" data-fp-item="${itId}" data-fp-idx="${index}" data-fp-perm="${def.key}">${escapeHtml(def.label)}</button>`;
      }).join('');
      return `<div class="fp-proc">
        <span class="fp-proc-icon" aria-hidden="true"><svg class="icon icon-12"><use href="#i-zap"/></svg></span>
        <div class="fp-proc-main">
          <div class="fp-proc-name">${escapeHtml(proc.name || proc.path)}
            <span class="fp-chip ${mutating ? 'is-write' : 'is-read'}">${escapeHtml(proc.permissions_label || fpPermLabelFromBits(bits))}</span>
            ${proc.exists === false ? '<span class="fp-chip is-missing">程序不存在</span>' : ''}
          </div>
          <div class="fp-proc-path">${escapeHtml(proc.path)}</div>
        </div>
        <div class="fp-proc-actions">
          <span class="fp-perm-pills" aria-label="已授权权限（可点击切换）">${permToggles}</span>
          <button class="btn btn-ghost fp-btn-xs" type="button" data-fp-action="revoke" data-fp-item="${itId}" data-fp-idx="${index}">撤销</button>
        </div>
      </div>`;
    }).join('');
    const procBlock = processes.length
      ? `<div class="fp-procs">
          <div class="fp-procs-title"><span>已授权程序 · 点击权限标签可单独开关</span><span><b>${processes.length}</b>${maxProcs > 0 ? ' / ' + maxProcs : ' 个 · 不限'}</span></div>
          ${procRows}
        </div>`
      : `<div class="fp-noauth">
          <svg class="icon icon-12" aria-hidden="true"><use href="#i-alert"/></svg>
          <span>尚未授权任何程序：启用后包括资源管理器、命令行和您自己在内的所有程序都会被拒绝访问，只能在这里解除保护。</span>
        </div>`;
    const draftBits = fpDraftBits(item.id);
    const draftChecks = FP_PERM_DEFS.map((def) => `<label class="fp-draft-perm${def.bit === 1 ? '' : ' is-mutate'}" title="${escapeHtml(def.desc)}">
        <input type="checkbox" data-fp-draft-perm="${def.key}"${draftBits & def.bit ? ' checked' : ''}>
        <span>${escapeHtml(def.label)}</span>
      </label>`).join('');
    return `<article class="fp-item" data-kind="${kind}" data-protected="${active ? '1' : '0'}" data-missing="${item.exists === false ? '1' : '0'}">
      <div class="fp-item-head">
        <span class="fp-item-icon" aria-hidden="true"><svg class="icon"><use href="#${kind === 'directory' ? 'i-folder' : 'i-file'}"/></svg></span>
        <div class="fp-item-main">
          <div class="fp-item-title-row">
            <span class="fp-item-title">${escapeHtml(item.label || item.name || item.path)}</span>
            <span class="fp-chip ${kind === 'directory' ? 'is-folder' : ''}">${escapeHtml(item.kind_label || (kind === 'directory' ? '文件夹' : '文件'))}</span>
            ${active ? '<span class="fp-chip is-ok">内核保护中</span>' : ''}
            ${item.exists === false ? '<span class="fp-chip is-missing">路径不存在</span>' : ''}
          </div>
          <code class="fp-item-path">${escapeHtml(item.path)}</code>
        </div>
      </div>
      ${procBlock}
      <div class="fp-grant-bar" data-fp-draft-item="${itId}">
        <span class="fp-grant-label">新授权程序的权限</span>
        <span class="fp-draft-perms">${draftChecks}</span>
        <button class="btn btn-secondary fp-btn-xs" type="button" data-fp-action="grant" data-fp-item="${itId}">+ 选择程序并授权…</button>
      </div>
      <div class="fp-item-foot">
        <span class="fp-foot-hint">${active ? '权限变更会立即重新下发到内核并生效；删除/重命名通常还需读取权限来定位路径。' : '启用保护后规则才会下发到内核生效；权限分为读取、修改、删除、重命名，可任意组合。'}</span>
        <button class="btn btn-danger-ghost fp-btn-xs" type="button" data-fp-action="remove" data-fp-item="${itId}">移除保护</button>
      </div>
    </article>`;
  }

  function renderFileProtect(data) {
    if (!data) return;
    const hero = $('#fp-hero');
    if (!hero) return;
    const stateName = data.state === 'active' ? 'active' : (data.state === 'degraded' ? 'degraded' : 'disabled');
    hero.dataset.state = stateName;
    const hasItems = Number(data.item_count || 0) > 0;
    let title = '配置您的第一个受保护路径';
    let sub = '添加要保护的文件或文件夹，为它授权可以访问的程序，然后启用保护。';
    let pill = data.state_label || '未配置';
    if (stateName === 'active') {
      title = '高级文件保护正在生效';
      sub = `${data.item_count} 个受保护路径 · ${data.process_count} 个授权程序；只有被授权的程序可以访问，其他所有程序（包括您自己）都会被内核拒绝。`;
      pill = '保护生效中';
    } else if (stateName === 'degraded') {
      title = '保护尚未生效';
      sub = '策略已保存，但尚未成功下发到内核驱动；请查看提示并点击「重新下发」重试。';
      pill = '保护未生效';
    } else if (hasItems) {
      title = '高级文件保护已停用';
      sub = `${data.item_count} 个受保护路径已保存但未启用；启用后规则才会下发到内核。`;
      pill = '已停用';
    }
    $('#fp-state-title').textContent = title;
    $('#fp-state-sub').textContent = sub;
    $('#fp-state-pill').textContent = pill;

    const alertBox = $('#fp-alert');
    if (alertBox) {
      let alertTitle = '';
      let alertText = '';
      let tone = 'error';
      if (data.enabled && !data.active) {
        alertTitle = '保护未生效';
        alertText = data.last_error || data.driver_error || '策略尚未成功下发到内核驱动，请点击「重新下发」重试。';
        tone = 'error';
      } else if (!data.driver_connected && (data.driver_error || data.last_error)) {
        alertTitle = '内核保护端口未就绪';
        alertText = data.driver_error || data.last_error;
        tone = 'warn';
      }
      if (data.load_error) {
        alertTitle = alertTitle || '策略文件异常';
        alertText = [alertText, data.load_error].filter(Boolean).join('；');
        tone = 'error';
      }
      if (alertText) {
        alertBox.hidden = false;
        alertBox.dataset.tone = tone;
        $('#fp-alert-title').textContent = alertTitle;
        $('#fp-alert-text').textContent = alertText;
      } else {
        alertBox.hidden = true;
      }
    }

    const stats = data.stats || {};
    const blockedOpen = Number(stats.blocked_open || 0) + Number(stats.blocked_query || 0) + Number(stats.blocked_directory || 0);
    const blockedWrite = Number(stats.blocked_write || 0) + Number(stats.blocked_set_info || 0);
    $('#fp-stat-blocked').textContent = fileProtectNumber(stats.blocked_total);
    $('#fp-stat-open').textContent = fileProtectNumber(blockedOpen);
    $('#fp-stat-read').textContent = fileProtectNumber(stats.blocked_read);
    $('#fp-stat-write').textContent = fileProtectNumber(blockedWrite);
    $('#fp-stat-allowed').textContent = fileProtectNumber(stats.allowed_total);

    const limits = data.limits || {};
    $('#fp-count-badge').textContent = `${data.item_count || 0} 项${limits.max_rules ? ' / ' + limits.max_rules : ' · 不限'}`;
    const list = $('#fp-item-list');
    if (list) {
      const items = Array.isArray(data.items) ? data.items : [];
      if (!items.length) {
        list.innerHTML = `<div class="fp-empty">
          <span class="fp-empty-icon" aria-hidden="true"><svg class="icon"><use href="#i-fileprotect"/></svg></span>
          <h4>还没有受保护的路径</h4>
          <p>受保护路径可以是单个敏感文件，也可以是整个文件夹（含所有子项）。只有被授权的 EXE 才能按授权访问，您可以分别控制「读取 / 修改 / 删除 / 重命名」，其余访问一律由内核拒绝。</p>
          <div class="fp-steps">
            <div class="fp-step"><b><span class="fp-step-num">1</span>添加路径</b>选择或粘贴要保护的文件、文件夹，规则条数与授权程序数不设固定上限，仅受系统内存限制。</div>
            <div class="fp-step"><b><span class="fp-step-num">2</span>授权程序</b>按 EXE 完整路径授权，并细分读取、修改、删除、重命名四项权限。</div>
            <div class="fp-step"><b><span class="fp-step-num">3</span>启用保护</b>原子下发到 DreamAVFilter 内核驱动立即生效。</div>
          </div>
        </div>`;
      } else {
        list.innerHTML = items.map((item) => renderFileProtectItem(item, data)).join('');
      }
    }

    const kvState = $('#fp-kv-state');
    if (kvState) {
      kvState.textContent = `${data.state_label || '—'}${data.enabled ? '（已启用）' : '（未启用）'}`;
      kvState.style.color = stateName === 'active' ? 'var(--green)' : (stateName === 'degraded' ? 'var(--amber)' : '');
    }
    const kvDriver = $('#fp-kv-driver');
    if (kvDriver) {
      kvDriver.textContent = data.driver_connected ? '已连接' : '未连接';
      kvDriver.style.color = data.driver_connected ? 'var(--green)' : 'var(--red)';
    }
    const live = data.live || null;
    $('#fp-kv-rules').textContent = live ? `${live.rule_count} 条规则 / ${live.process_count} 个授权程序` : '—';
    $('#fp-kv-procs').textContent = `${data.item_count || 0} 个路径 / ${data.process_count || 0} 个程序`;
    $('#fp-kv-generation').textContent = live ? `#${live.generation}` : '—';
    $('#fp-kv-sync').textContent = data.last_sync_text || '尚未成功同步';
    $('#fp-kv-errors').textContent = `${Number(stats.name_errors || 0)} / ${Number(stats.process_path_errors || 0)}`;
    const kvPid = $('#fp-kv-pid');
    if (kvPid) {
      kvPid.textContent = live && live.controller_connected
        ? `内核保护端口由 DreamAV 后端进程 PID ${live.controller_pid} 持有；退出 DreamAV 后策略自动解除，下次启动会自动重新下发。`
        : '内核保护端口尚未连接；此时受保护路径不会被拦截，请检查驱动与权限。';
    }
    const notes = $('#fp-notes');
    if (notes && Array.isArray(data.notes) && data.notes.length) {
      notes.innerHTML = data.notes.map((note) => `<li>${escapeHtml(note)}</li>`).join('');
    }
    syncFileProtectButtons();
  }

  function renderFileProtectEvents(events) {
    const box = $('#fp-events');
    if (!box) return;
    const list = Array.isArray(events) ? events : [];
    if (!list.length) {
      box.innerHTML = '<p class="panel-note">还没有操作记录。启用、授权、撤销或添加路径后会记录在这里。</p>';
      return;
    }
    box.innerHTML = list.slice().reverse().map((event) => {
      const action = String(event.action || '');
      const label = FILE_PROTECT_ACTION_LABELS[action] || action || '操作';
      const time = String(event.time || '').slice(5) || '—';
      const detail = String(event.detail || event.target || '');
      return `<div class="fp-event">
        <span class="fp-event-time">${escapeHtml(time)}</span>
        <div class="fp-event-body"><span class="fp-event-action">${escapeHtml(label)}</span><span class="fp-event-detail">${escapeHtml(detail)}</span></div>
      </div>`;
    }).join('');
  }

  async function loadFileProtectEvents() {
    const box = $('#fp-events');
    if (!box) return;
    try {
      const data = await callApi('file_protect_events', 30);
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取操作记录失败');
      renderFileProtectEvents(data.events);
    } catch (error) {
      box.innerHTML = `<p class="panel-note">读取操作记录失败：${escapeHtml(error.message)}</p>`;
    }
  }

  async function loadFileProtect(silent = false) {
    if (fileProtectLoading) return;
    fileProtectLoading = true;
    try {
      const data = await callApi('file_protect_status');
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取高级文件保护状态失败');
      fileProtectStatus = data;
      renderFileProtect(data);
      if (!silent) await loadFileProtectEvents();
    } catch (error) {
      renderFileProtectError(error.message);
      if (!silent) toast(`读取高级文件保护状态失败：${error.message}`, 'error');
    } finally {
      fileProtectLoading = false;
    }
  }

  async function fileProtectAction(name, args, successMessage) {
    if (fileProtectBusy) return null;
    setFileProtectBusy(true);
    try {
      const data = await callApi(name, ...(args || []));
      if (data && data.status) {
        fileProtectStatus = data.status;
        renderFileProtect(data.status);
      }
      if (!data || data.ok === false) {
        toast((data && data.error) || '操作失败', 'error');
        await loadFileProtect(true);
        if (state.panel === 'fileprotect') loadFileProtectEvents();
        return data || { ok: false };
      }
      if (data.warning) toast(data.warning, 'warn');
      else if (data.notice) toast(data.notice, 'warn');
      else if (successMessage) toast(successMessage, 'success');
      if (state.panel === 'fileprotect') loadFileProtectEvents();
      setTimeout(() => {
        if (state.panel === 'fileprotect' && !fileProtectBusy) loadFileProtect(true);
      }, 300);
      return data;
    } catch (error) {
      toast(`操作失败：${error.message}`, 'error');
      await loadFileProtect(true);
      return null;
    } finally {
      setFileProtectBusy(false);
      if (fileProtectStatus) renderFileProtect(fileProtectStatus);
    }
  }

  async function enableFileProtect() {
    if (fileProtectBusy) return;
    const data = fileProtectStatus || {};
    if (!Number(data.item_count || 0)) {
      toast('请先添加要保护的文件或文件夹', 'warn');
      return;
    }
    const count = Number(data.item_count || 0);
    const procs = Number(data.process_count || 0);
    const dangerNote = procs === 0
      ? '当前还没有授权任何程序：启用后包括您自己在内，任何程序都无法打开这些路径，只能在 DreamAV 中移除保护或停用保护来解除。'
      : `只有已授权的 ${procs} 个程序可以访问这些路径；其他所有程序（资源管理器、命令行、脚本以及管理员启动的未授权程序）都会被内核拒绝访问。`;
    const ok = await secureConfirm('启用高级文件保护', `将启用对 ${count} 个路径的内核级保护，并立即下发到 DreamAVFilter 驱动。${dangerNote}`, '启用保护', true);
    if (!ok) return;
    await fileProtectAction('file_protect_enable', [], '高级文件保护已启用');
  }

  async function disableFileProtect() {
    if (fileProtectBusy) return;
    const data = fileProtectStatus || {};
    const ok = await secureConfirm('停用高级文件保护', `停用后会立即从内核清除 ${Number(data.item_count || 0)} 条保护规则，所有受保护路径恢复为普通系统权限，任何程序都可以按 NTFS 权限访问。受保护列表会保留，便于之后重新启用。`, '停用保护', true);
    if (!ok) return;
    await fileProtectAction('file_protect_disable', [], '高级文件保护已停用');
  }

  async function reapplyFileProtect() {
    if (fileProtectBusy) return;
    await fileProtectAction('file_protect_reapply', [], '已重新下发高级文件保护策略');
  }

  async function addFileProtectPaths(paths, kind, sourceLabel) {
    if (fileProtectBusy) return { added: 0, errors: ['正在处理其他操作'] };
    const clean = (Array.isArray(paths) ? paths : []).map((p) => String(p || '').trim()).filter(Boolean);
    if (!clean.length) return { added: 0, errors: [] };
    const enabled = Boolean(fileProtectStatus && fileProtectStatus.enabled);
    const kindLabel = kind === 'directory' ? '文件夹' : (kind === 'file' ? '文件' : '路径');
    const preview = clean.length > 2 ? `${clean.slice(0, 2).join('；')}；等共 ${clean.length} 个路径` : clean.join('；');
    const ok = await secureConfirm(
      '添加受保护路径',
      `将把以下${clean.length > 1 ? ` ${clean.length} 个` : ''}${kindLabel}加入高级文件保护：${preview}。${enabled ? '保护已启用，添加成功后立即下发到内核生效。' : '添加后请为它授权可以访问的程序，然后启用保护。'}`,
      '添加', false);
    if (!ok) return { added: 0, errors: [] };
    setFileProtectBusy(true);
    let added = 0;
    const errors = [];
    try {
      for (const path of clean) {
        let res = null;
        try {
          res = await callApi('file_protect_add', path, kind || '', '');
        } catch (error) {
          errors.push(error.message || '添加失败');
          continue;
        }
        if (res && res.status) fileProtectStatus = res.status;
        if (res && res.ok) added += 1;
        else errors.push((res && res.error) || '添加失败');
      }
      if (fileProtectStatus) renderFileProtect(fileProtectStatus);
      if (added && !errors.length) toast(`已添加 ${added} 个受保护${kindLabel === '路径' ? '路径' : kindLabel}`, 'success');
      else if (added) toast(`已添加 ${added} 个，其余失败：${errors[0]}`, 'warn');
      else toast(errors[0] || `添加受保护${kindLabel}失败`, 'error');
      return { added, errors };
    } finally {
      setFileProtectBusy(false);
      if (fileProtectStatus) renderFileProtect(fileProtectStatus);
      if (state.panel === 'fileprotect') loadFileProtectEvents();
    }
  }

  async function pickFileProtectPaths(kind) {
    if (fileProtectBusy) return;
    try {
      const apiName = kind === 'directory' ? 'file_protect_pick_folder' : 'file_protect_pick_file';
      const picked = await callApi(apiName);
      if (!picked || picked.ok === false) throw new Error((picked && picked.error) || '打开选择窗口失败');
      const paths = Array.isArray(picked.paths) ? picked.paths : [];
      if (!paths.length) return;
      await addFileProtectPaths(paths, kind, 'picker');
    } catch (error) {
      toast(`选择受保护路径失败：${error.message}`, 'error');
    }
  }

  async function addFileProtectManual() {
    if (fileProtectBusy) return;
    const input = $('#fp-manual-path');
    const kindEl = $('#fp-manual-kind');
    const path = input ? input.value.trim() : '';
    if (!path) { toast('请输入要保护的文件或文件夹的完整路径', 'warn'); if (input) input.focus(); return; }
    const kind = kindEl ? kindEl.value : '';
    const result = await addFileProtectPaths([path], kind, 'manual');
    if (result && result.added > 0 && input) input.value = '';
  }

  function findFileProtectItem(itemId) {
    const items = (fileProtectStatus && Array.isArray(fileProtectStatus.items)) ? fileProtectStatus.items : [];
    return items.find((item) => String(item.id) === String(itemId)) || null;
  }

  async function grantFileProtectProgram(itemId, bits) {
    if (fileProtectBusy) return;
    const item = findFileProtectItem(itemId);
    if (!item) return;
    const mask = Number(bits) || 0;
    if (!mask) {
      toast('请至少勾选一项权限：读取、修改、删除或重命名', 'warn');
      return;
    }
    let picked = null;
    try {
      picked = await callApi('file_protect_pick_program');
    } catch (error) {
      toast(`选择程序失败：${error.message}`, 'error');
      return;
    }
    if (!picked || picked.ok === false) { toast((picked && picked.error) || '选择程序失败', 'error'); return; }
    const exe = Array.isArray(picked.paths) && picked.paths[0] ? String(picked.paths[0]) : '';
    if (!exe) return;
    const permsText = fpPermsFromBits(mask);
    const label = fpPermLabelFromBits(mask);
    const danger = Boolean(mask & 14);
    const scope = item.kind === 'directory' ? '文件夹（含全部子项）' : '文件';
    const detailList = FP_PERM_DEFS.filter((def) => mask & def.bit)
      .map((def) => `「${def.label}」${def.desc}`).join('；');
    const ok = await secureConfirm(
      `授权程序：${label}`,
      `将授权程序「${exe}」访问受保护${scope}「${item.path}」，权限为：${detailList}。授权按 EXE 完整路径精确匹配，不按程序名、发布者或子进程继承。`,
      `授权 ${label}`, danger);
    if (!ok) return;
    await fileProtectAction('file_protect_grant', [item.id, exe, permsText],
      `已授权程序：${label}`);
  }

  async function revokeFileProtectProgram(itemId, index) {
    if (fileProtectBusy) return;
    const item = findFileProtectItem(itemId);
    if (!item) return;
    const proc = (item.processes || [])[Number(index)];
    if (!proc) return;
    const ok = await secureConfirm('撤销程序授权',
      `将撤销程序「${proc.name || proc.path}」对受保护路径「${item.path}」的访问授权。撤销后该程序将和其他未授权程序一样被内核拒绝访问。`,
      '撤销授权', true);
    if (!ok) return;
    await fileProtectAction('file_protect_revoke', [item.id, proc.path], '已撤销程序授权');
  }

  async function toggleFileProtectProgramBit(itemId, index, permKey) {
    if (fileProtectBusy) return;
    const item = findFileProtectItem(itemId);
    if (!item) return;
    const proc = (item.processes || [])[Number(index)];
    if (!proc) return;
    const def = FP_PERM_DEFS.find((entry) => entry.key === permKey);
    if (!def) return;
    const current = fpProcBits(proc);
    const next = current ^ def.bit;
    if (!next) {
      toast('至少保留一项权限；如需完全禁止该程序，请点击「撤销」', 'warn');
      return;
    }
    const adding = Boolean(next & def.bit);
    const nextLabel = fpPermLabelFromBits(next);
    const prevLabel = fpPermLabelFromBits(current);
    const danger = adding && def.bit !== 1;
    const ok = await secureConfirm(
      adding ? `授予程序「${def.label}」权限` : `收回程序「${def.label}」权限`,
      adding
        ? `将允许程序「${proc.name || proc.path}」对受保护路径「${item.path}」${def.desc}。授权将从「${prevLabel}」变为「${nextLabel}」，请确认该程序可信。`
        : `将收回程序「${proc.name || proc.path}」对「${item.path}」的「${def.label}」权限（${def.desc}）。授权将从「${prevLabel}」变为「${nextLabel}」，之后该程序无法再执行对应操作。`,
      adding ? `授予${def.label}` : `收回${def.label}`, danger);
    if (!ok) return;
    await fileProtectAction('file_protect_grant', [item.id, proc.path, fpPermsFromBits(next)],
      adding ? `已授予程序「${def.label}」权限` : `已收回程序「${def.label}」权限`);
  }

  async function removeFileProtectItem(itemId) {
    if (fileProtectBusy) return;
    const item = findFileProtectItem(itemId);
    if (!item) return;
    const active = Boolean(fileProtectStatus && fileProtectStatus.active);
    const ok = await secureConfirm('移除受保护路径',
      `将移除对「${item.label || item.path}」（${item.path}）的保护，它的所有程序授权也会一并删除。${active ? '保护已启用，移除后立即从内核策略中删除，该路径恢复为本机普通 NTFS 权限。' : ''}`,
      '移除保护', true);
    if (!ok) return;
    await fileProtectAction('file_protect_remove', [item.id], '已移除受保护路径');
  }

  function bindFileProtectEvents() {
    const on = (id, event, handler) => {
      const el = $('#' + id);
      if (el) el.addEventListener(event, handler);
    };
    on('fp-enable', 'click', enableFileProtect);
    on('fp-disable', 'click', disableFileProtect);
    on('fp-reapply', 'click', reapplyFileProtect);
    on('fp-refresh', 'click', async () => {
      await loadFileProtect();
      await loadFileProtectEvents();
    });
    on('fp-add-file', 'click', () => pickFileProtectPaths('file'));
    on('fp-add-folder', 'click', () => pickFileProtectPaths('directory'));
    on('fp-add-manual', 'click', addFileProtectManual);
    on('fp-manual-path', 'keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); addFileProtectManual(); }
    });
    on('fp-events-refresh', 'click', loadFileProtectEvents);
    const list = $('#fp-item-list');
    if (list) {
      list.addEventListener('change', (event) => {
        const input = event.target.closest('[data-fp-draft-perm]');
        if (!input) return;
        const bar = input.closest('.fp-grant-bar');
        if (!bar) return;
        let bits = 0;
        bar.querySelectorAll('[data-fp-draft-perm]').forEach((box) => {
          if (!box.checked) return;
          const def = FP_PERM_DEFS.find((item) => item.key === box.dataset.fpDraftPerm);
          if (def) bits |= def.bit;
        });
        fpGrantDrafts.set(String(bar.dataset.fpDraftItem || ''), bits);
      });
      list.addEventListener('click', (event) => {
        const button = event.target.closest('[data-fp-action]');
        if (!button) return;
        const itemId = button.dataset.fpItem || '';
        const action = button.dataset.fpAction || '';
        if (action === 'grant') grantFileProtectProgram(itemId, fpDraftBits(itemId));
        else if (action === 'remove') removeFileProtectItem(itemId);
        else if (action === 'revoke') revokeFileProtectProgram(itemId, button.dataset.fpIdx);
        else if (action === 'perm-toggle') toggleFileProtectProgramBit(itemId, button.dataset.fpIdx, button.dataset.fpPerm || '');
      });
    }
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
    if (plan.resolved_block_addresses?.length) lines.push(`黑名单解析后的地址：${plan.resolved_block_addresses.join(', ')}`);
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
    const blacklistCount = policy.block_addresses.length + policy.block_ports.length;
    const warning = policy.mode === 'normal'
      ? (policy.block_programs.length || blacklistCount
        ? `将更新 ${policy.block_programs.length} 个程序、${blacklistCount} 条地址/端口黑名单的 WFP 阻断规则。继续？`
        : '当前策略为「正常上网」，不会新增网络限制。继续？')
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

  const PORT_SEVERITY_LABELS = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '本机' };

  function renderPortAudit(data) {
    const box = $('#port-audit-list');
    const badge = $('#port-audit-badge');
    const summary = $('#port-audit-summary');
    const addButton = $('#port-audit-add');
    if (!box) return;
    if (!data || data.ok === false) {
      if (badge) badge.textContent = '读取失败';
      if (summary) summary.textContent = (data && data.error) || '无法读取监听端口。';
      box.innerHTML = '<p class="panel-note">巡检失败，请确认网络组件和权限后重试。</p>';
      if (addButton) addButton.disabled = true;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    state.portAuditItems = items;
    const highRisk = items.filter((item) => item.blockable
      && (item.severity === 'critical' || item.severity === 'high'));
    if (badge) {
      badge.textContent = data.high_risk ? `${data.high_risk} 个高危` : (data.exposed ? `${data.exposed} 个暴露` : '未见暴露');
      badge.classList.toggle('is-warn', Boolean(data.high_risk || data.exposed));
    }
    if (summary) {
      summary.textContent = `巡检到 ${data.total || items.length} 个监听端口：非回环暴露 ${data.exposed || 0} 个，高危 ${data.high_risk || 0} 个。`
        + '加入黑名单只填写上方输入框，点击「应用网络策略」后才会生效；不会自动修改防火墙。';
    }
    if (addButton) addButton.disabled = !highRisk.length;
    if (!items.length) {
      box.innerHTML = '<p class="panel-note">未发现正在监听的 TCP/UDP 端口。</p>';
      return;
    }
    box.innerHTML = items.map((item) => {
      const label = PORT_SEVERITY_LABELS[item.severity] || item.severity || '提示';
      const binds = Array.isArray(item.binds) && item.binds.length
        ? item.binds.join('、') : (item.local || '');
      const proc = item.process || (item.pid ? `PID ${item.pid}` : '未知进程');
      const action = item.blockable
        ? `<button class="btn btn-ghost btn-sm" type="button" data-port-add="${escapeHtml(item.rule_hint || '')}">加入黑名单</button>`
        : '<span class="startup-badge">仅本机</span>';
      return `<div class="guard-item">
        <div class="guard-item-head">
          <span class="guard-tag">${escapeHtml(label)}</span>
          <span class="grow">${escapeHtml(item.rule_hint || '')} · ${escapeHtml(proc)}</span>
          ${action}
        </div>
        <div class="guard-item-meta">${escapeHtml(binds)}${item.exposure_label ? ` · ${escapeHtml(item.exposure_label)}` : ''}</div>
        <div class="guard-item-meta">${escapeHtml(item.risk_reason || '')}</div>
      </div>`;
    }).join('');
  }

  function addPortsToBlocklist(ports) {
    const area = $('#net-block-ports');
    if (!area) return 0;
    const existing = splitTokens(area.value);
    let added = 0;
    for (const item of ports || []) {
      const rule = String(item || '').trim().toUpperCase();
      if (!rule || !/^(TCP|UDP):\d{1,5}$/.test(rule)) continue;
      if (!existing.includes(rule)) {
        existing.push(rule);
        added += 1;
      }
    }
    if (!added) {
      toast('所选端口已在黑名单中');
      return 0;
    }
    area.value = existing.join('\n');
    state.networkDirty = true;
    updateNetPickCounts();
    toast(`已加入 ${added} 个端口，点击「应用网络策略」后生效`);
    area.scrollIntoView({ block: 'center', behavior: 'smooth' });
    area.focus({ preventScroll: true });
    return added;
  }

  async function loadPortAudit() {
    const box = $('#port-audit-list');
    const badge = $('#port-audit-badge');
    if (box) box.innerHTML = '<p class="panel-note">正在巡检本机监听端口…</p>';
    if (badge) badge.textContent = '巡检中';
    try {
      const data = await callApi('network_listening_audit', 200);
      renderPortAudit(data);
      return data;
    } catch (error) {
      renderPortAudit({ ok: false, error: error.message });
      return { ok: false, error: error.message };
    }
  }

  async function pickProgramFiles() {
    const result = await callApi('network_control_pick_program');
    if (!result || !result.ok) throw new Error((result && result.error) || '选择失败');
    return result.paths || [];
  }

  async function pickNetworkProgram(targetId) {
    try {
      const paths = await pickProgramFiles();
      const area = $(`#${targetId}`);
      if (!paths.length || !area) return;
      const existing = splitLines(area.value);
      let added = 0;
      for (const path of paths) { if (!existing.includes(path)) { existing.push(path); added += 1; } }
      area.value = existing.join('\n');
      state.networkDirty = true;
      updateNetPickCounts();
      toast(added ? `已添加 ${added} 个程序文件` : '选中的程序已在列表中');
    } catch (error) {
      toast(`选择程序失败：${error.message}`);
    }
  }

  function initAccessAndNetwork() {
    $('#access-method')?.addEventListener('change', syncAccessPasswordField);
    $('#access-save')?.addEventListener('click', saveAccess);
    $('#access-disable')?.addEventListener('click', disableAccess);
    $('#access-policy-save')?.addEventListener('click', saveAccessPolicy);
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
    $('#port-audit-refresh')?.addEventListener('click', loadPortAudit);
    $('#port-audit-add')?.addEventListener('click', () => {
      const items = Array.isArray(state.portAuditItems) ? state.portAuditItems : [];
      const ports = items.filter((item) => item.blockable
        && (item.severity === 'critical' || item.severity === 'high'))
        .map((item) => item.rule_hint || '');
      addPortsToBlocklist(ports);
    });
    $('#port-audit-list')?.addEventListener('click', (event) => {
      const button = event.target.closest('[data-port-add]');
      if (button) addPortsToBlocklist([button.dataset.portAdd]);
    });
    $$('#network-control-card textarea, #network-control-card input, #network-control-card select')
      .forEach((node) => node.addEventListener('input', () => { state.networkDirty = true; updateNetPickCounts(); }));
    $$('input[name="net-mode"]').forEach((node) => node.addEventListener('change', () => { state.networkDirty = true; }));
    $('#wizard-close')?.addEventListener('click', () => finishSetupWizard(true));
    $('#wizard-skip')?.addEventListener('click', () => finishSetupWizard(true));
    $('#wizard-back')?.addEventListener('click', () => { wizardState.step = Math.max(0, wizardState.step - 1); renderSetupWizard(); });
    $('#wizard-next')?.addEventListener('click', () => advanceSetupWizard());
    $('#reopen-guide')?.addEventListener('click', () => openSetupWizard());
    $('#reopen-guide-settings')?.addEventListener('click', () => openSetupWizard());
    $('#reopen-tour')?.addEventListener('click', () => {
      closePanel();
      setTimeout(() => startUiTour(), 140);
    });
    $('#reopen-tour-settings')?.addEventListener('click', () => {
      closePanel();
      setTimeout(() => startUiTour(), 140);
    });
  }

  /* ---------------------------------------------------------------- 主动防御后端与规则档位 */
  const DEFENSE_PRESET_FALLBACK = [
    { id: 'balanced', label: '标准防护', tag: '推荐', icon: 'i-shield',
      summary: '日常使用首选：监控模块全开，明确恶意的落地文件自动隔离，可疑行为先告警。',
      bullets: ['文件 / 自启动 / 进程 / 注册表 / 服务 / 任务 / 浏览器 / 自我保护全开',
        '行为链、敏感动作与内存防护先告警或记录', '内置规则全部生效'],
      caution: '系统加固保持“只告警”，不会自动回滚注册表。' },
    { id: 'strict', label: '严格防护', tag: '强力', icon: 'i-alert',
      summary: '高强度对抗：自动回滚系统加固项并阻断敏感动作，适合测试机 / 高价值主机。',
      bullets: ['系统加固自动回滚，敏感动作命中即终止发起进程',
        '行为链挂起子进程，内存高置信线索自动处理',
        '启用漏洞驱动拦截、横向渗透与暴破关联分析'],
      caution: '会真实阻止、回滚或结束进程，可能影响系统更新、安装器或运维脚本。' },
    { id: 'monitor', label: '仅监控', tag: '观察', icon: 'i-eye',
      summary: '先看后动：只记录和告警，不隔离文件、不回滚注册表、不结束进程。',
      bullets: ['监控模块与行为规则照常工作，命中只记录事件',
        '防护模式保持 monitor，系统加固与敏感动作只告警',
        '不启用 R0 阻止 / 写前阻断 / 句柄保护'],
      caution: '仅监控不会阻止任何威胁，只适合观察期。' },
  ];
  const DEFENSE_BACKEND_FALLBACK = [
    { id: 'wesp', label: 'WESP 事件监控', tag: '微软平台', icon: 'i-network',
      summary: '使用 Windows 自带的 WESP（espclient.dll / wesp.sys）订阅进程、映像与文件事件。',
      points: ['基于系统组件，不依赖自研驱动', '覆盖进程创建、映像加载、注册表与文件事件',
        '只观察和告警，不做内核阻断；需要管理员权限'] },
    { id: 'r0', label: '自研驱动（DreamAVKernel R0）', tag: '可阻断', icon: 'i-engines',
      summary: '由 DreamAV 自研内核驱动联动 R3 主动防御，规则命中后可直接阻断。',
      points: ['进程阻止名单、注册表写前阻断、漏洞驱动拦截（BYOVD）',
        '关键进程与守护进程的句柄保护（非 PPL）', '规则中心全部规则直接落地'] },
  ];

  function defensePresets() {
    const list = state.backendInfo && Array.isArray(state.backendInfo.presets) && state.backendInfo.presets.length
      ? state.backendInfo.presets : DEFENSE_PRESET_FALLBACK;
    return list;
  }

  function defenseBackends() {
    const list = state.backendInfo && Array.isArray(state.backendInfo.options) && state.backendInfo.options.length
      ? state.backendInfo.options : DEFENSE_BACKEND_FALLBACK;
    return list;
  }

  function defensePresetById(id) {
    const list = defensePresets();
    return list.find((item) => item.id === id) || list[0] || DEFENSE_PRESET_FALLBACK[0];
  }

  function defenseBackendLabel(id) {
    if (id === 'r0') return '自研驱动 R0';
    return 'WESP 事件监控';
  }

  function defenseBackendStatus(id, info) {
    const data = info || state.backendInfo || {};
    const wesp = data.wesp || {};
    const r0 = data.r0 || {};
    if (id === 'r0') {
      if (r0.available && r0.ready === true && r0.read_only === false && !r0.error) {
        return { ok: true, label: '已就绪',
          detail: `DreamAVKernel ${r0.driver_version_text || ''} 已加载${r0.mode ? `（${r0.mode === 'block' ? '阻止模式' : '监测模式'}）` : ''}`.trim() };
      }
      if (r0.available) return { ok: false, label: r0.read_only ? '仅可读取' : '未就绪',
        detail: r0.error || '未能确认驱动版本、权限或回调注册状态' };
      const option = (data.options || []).find((item) => item.id === 'r0') || {};
      const installed = Boolean(r0.driver_version_text || r0.driver_version || option.installed);
      return { ok: false, label: installed ? '未加载' : '未安装',
        detail: installed ? 'DreamAVKernel 已安装但当前无法打开，请重新加载驱动或检查管理员权限'
          : 'DreamAVKernel 驱动未安装或未加载，启动时会回退为 R3 用户态监控' };
    }
    const osUnsupported = Boolean(wesp.os_below_windows_11
      || wesp.os_supported === false || wesp.reason === 'wesp_requires_windows_11');
    if (osUnsupported) return { ok: false, label: '需 Windows 11', requiresWindows11: true,
      detail: wesp.error || '当前系统低于 Windows 11，WESP 不可用；WESP 仅支持 Windows 11 25H2/26H2 预览版（26200.9818 / 26300.9818+）' };
    if (wesp.running) return { ok: true, label: '已订阅', detail: 'WESP 正在接收事件' };
    if (!wesp.installed) return { ok: false, label: '未安装',
      detail: wesp.error || '本机缺少 espclient.dll / wesp.sys；WESP 仅支持 Windows 11 25H2/26H2 预览版（26200.9818 / 26300.9818+）' };
    if (!wesp.loadable) return { ok: false, label: '不可加载', detail: wesp.error || 'WESP 运行时导出不完整' };
    if (wesp.test_mode) return { ok: false, label: '测试模式不可用', detail: '当前系统处于测试模式，WESP 无法连接' };
    if (!wesp.admin) return { ok: false, label: '需管理员', detail: '以管理员身份运行 DreamAV 后才能连接 WESP；当前会跳过 WESP' };
    return { ok: true, label: '已就绪', detail: '启动主动防御后将自动连接 WESP' };
  }

  function summarizeGuardRules(data) {
    const list = Array.isArray(data && data.rules) ? data.rules : [];
    const summary = {
      total: list.length, enabled: 0, disabled: 0, builtin: 0, user: 0,
      byTarget: { command: 0, registry: 0, file: 0, process: 0 },
      bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
      warnings: Array.isArray(data && data.warnings) ? data.warnings.length : 0,
    };
    list.forEach((rule) => {
      if (rule.enabled === false) summary.disabled += 1; else summary.enabled += 1;
      if (rule.source === 'user') summary.user += 1; else summary.builtin += 1;
      const target = String(rule.target || '').toLowerCase();
      if (summary.byTarget[target] !== undefined) summary.byTarget[target] += 1;
      const severity = String(rule.severity || 'medium').toLowerCase();
      if (summary.bySeverity[severity] !== undefined) summary.bySeverity[severity] += 1;
    });
    return summary;
  }

  function applyDefensePresetToForm(presetId, backendId) {
    const preset = defensePresetById(presetId || 'balanced');
    const options = preset && preset.options;
    if (!options) return false;
    const setVal = (selector, value) => { const el = $(selector); if (el && value !== undefined && value !== null) el.value = String(value); };
    const setChk = (selector, value) => { const el = $(selector); if (el) el.checked = Boolean(value); };
    const r0Bonus = backendId === 'r0' && preset.id !== 'monitor' && defenseBackendStatus('r0').ok;
    setVal('#guard-mode', options.mode);
    setChk('#guard-ask', options.ask);
    setChk('#guard-api-defense', options.api_defense !== false);
    setVal('#guard-hardening', options.hardening);
    setVal('#guard-log-events', options.audit_mode);
    [['file', '#guard-file'], ['autostart', '#guard-autostart'], ['process', '#guard-process'],
      ['registry', '#guard-registry'], ['services', '#guard-services'], ['tasks', '#guard-tasks'],
      ['browser', '#guard-browser'], ['self_protection', '#guard-self']].forEach(([key, selector]) => {
      setChk(selector, options[key]);
    });
    setChk('#guard-system', options.include_system_processes);
    setChk('#guard-behavior', options.behavior_rules);
    setChk('#guard-self-ppl', options.self_ppl !== false);
    setChk('#guard-etw-ti', false);
    setChk('#guard-vulnerable-driver', options.vulnerable_driver);
    setChk('#guard-r0-block', Boolean(options.r0_block || r0Bonus));
    setChk('#guard-r0-registry', Boolean(options.r0_registry_block || r0Bonus));
    setChk('#guard-key-process', Boolean(options.key_process_protection || r0Bonus));
    setChk('#guard-lateral', options.lateral_defense);
    setChk('#guard-lateral-block', options.lateral_block);
    setChk('#guard-bruteforce', options.bruteforce_defense);
    setChk('#guard-bruteforce-block', options.bruteforce_block);
    setVal('#guard-behavior-action', options.behavior_action || 'alert');
    setVal('#guard-sensitive-action', options.sensitive_action || 'alert');
    setChk('#guard-adaptive', options.adaptive_defense !== false);
    setVal('#guard-adaptive-action', options.adaptive_action || 'alert');
    setChk('#memory-enabled', options.memory_protection);
    setVal('#memory-sensitivity', options.memory_sensitivity || 'medium');
    setVal('#memory-action', options.memory_action || 'record');
    setChk('#memory-quarantine', options.memory_quarantine !== false);
    setChk('#memory-hvm-recheck', options.memory_hvm_recheck !== false);
    setVal('#memory-guard-mode', options.memory_guard_mode || 'disabled');
    return true;
  }

  function backendHintHtml(info) {
    const data = info || state.backendInfo || {};
    const backend = data.backend || 'wesp';
    const wesp = defenseBackendStatus('wesp', data);
    const r0 = defenseBackendStatus('r0', data);
    const chosen = defenseBackendStatus(backend, data);
    const extras = [];
    const recommendedId = data.recommended || '';
    if (recommendedId && defenseBackendStatus(recommendedId, data).ok) {
      extras.push(`推荐：${defenseBackendLabel(recommendedId)}`);
    }
    if (data.effective && data.effective !== 'none') extras.push(`当前生效：${defenseBackendLabel(data.effective)}`);
    return `<b>当前首选：${escapeHtml(defenseBackendLabel(backend))}（${escapeHtml(chosen.label)}）</b>`
      + `<span>WESP：${escapeHtml(wesp.label)} · 自研驱动 R0：${escapeHtml(r0.label)}${extras.length ? ` · ${escapeHtml(extras.join(' · '))}` : ''}。`
      + `启动主动防御时按首选后端联动事件监控或 R0 阻断。</span>`;
  }

  function syncDefensePanelInfo(info) {
    const data = info && info.ok ? info : state.backendInfo;
    if (!data) return;
    const hint = $('#backend-hint');
    if (hint) hint.innerHTML = backendHintHtml(data);
    const presetSelect = $('#guard-preset-select');
    if (presetSelect && data.preset) presetSelect.value = data.preset;
    const running = Boolean(guardSnapshot && guardSnapshot.running);
    if (!running && !state.defenseFormApplied) {
      applyDefensePresetToForm(data.preset || 'balanced', data.backend || 'wesp');
      state.defenseFormApplied = true;
    }
  }

  /* ---------------------------------------------------------------- 首次使用向导 */
  const WIZARD_STEPS = [
    { key: 'welcome', title: '认识 DreamAV', short: '功能与主题' },
    { key: 'access', title: '访问保护', short: '身份验证' },
    { key: 'network', title: '网络控制', short: '联网策略' },
    { key: 'drivers', title: '防护组件', short: '内核驱动' },
    { key: 'defense', title: '主动防御', short: '后端与规则' },
    { key: 'ai', title: 'AI 助手', short: '配置大模型 API' },
    { key: 'done', title: '完成与上手', short: '开始使用' },
  ];
  const WIZARD_SUBTITLES = {
    welcome: '花 3 分钟了解 DreamAV 能做什么，选好界面主题，再逐项完成 5 项设置。',
    access: '决定进行敏感操作前，如何用 DreamAV 自己的密码确认是你本人。',
    network: '按这台电脑的用途选择联网策略；支持按程序放行 / 封禁与 IP 黑名单。',
    drivers: '检查三个内核驱动组件是否就绪；不装驱动也能正常查杀文件。',
    defense: '选择 WESP 或自研驱动作为主动防御后端，并挑一个规则档位。',
    ai: '可选接入大模型，用自然语言生成规则、调整设置；不配置也能正常使用全部防护能力。',
    done: '设置已完成。下面是这次的选择摘要和几条快速上手入口。',
  };
  const TOUR_SEEN_KEY = 'dreamav.tour.seen.v1';
  const WIZARD_AI_FALLBACK_PROVIDERS = [
    { id: 'openai_compatible', label: 'OpenAI 兼容', base_url: 'https://api.openai.com/v1', model: 'gpt-4o-mini', hint: '适用于 OpenAI 及兼容 /v1/chat/completions 的服务' },
    { id: 'deepseek', label: 'DeepSeek', base_url: 'https://api.deepseek.com/v1', model: 'deepseek-chat', hint: 'OpenAI 兼容协议，中文规则理解好' },
    { id: 'ollama', label: 'Ollama 本地', base_url: 'http://127.0.0.1:11434/v1', model: 'qwen2.5:7b', hint: '本机模型，API Key 可留空' },
    { id: 'custom', label: '自定义兼容接口', base_url: '', model: '', hint: '填写任意 OpenAI 兼容根地址' },
  ];
  const wizardState = {
    step: 0, total: WIZARD_STEPS.length, busy: false, installing: false,
    theme: 'light',
    error: '', driverMessage: null,
    picks: { block: [], allow: [] },
    defense: { backend: '', preset: '' },
    defenseSaved: { backend: '', preset: '' },
    rulesSummary: null,
    aiStatus: null,
    ai: {
      provider: 'openai_compatible', base_url: '', model: '', api_key: '',
      enabled: true, api_key_set: false, configured: false,
      testResult: null, testing: false, saved: null, skipped: false,
    },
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
    wizardState.theme = themePref() === 'dark' ? 'dark' : 'light';
    wizardState.error = '';
    wizardState.busy = false;
    wizardState.installing = false;
    wizardState.driverMessage = null;
    wizardState.picks = { block: [], allow: [] };
    wizardState.defense = { backend: '', preset: '' };
    wizardState.defenseSaved = { backend: '', preset: '' };
    wizardState.rulesSummary = null;
    wizardState.aiStatus = null;
    resetWizardAiFromStatus(null);
    const wizard = $('#setup-wizard');
    if (!wizard) return;
    const box = wizard.querySelector('.wizard-box');
    const hint = $('#wizard-hint');
    const hintBase = hint ? hint.textContent : '';
    // 先立即渲染欢迎步骤，避免等待 network_control_status 等慢接口时出现空白向导。
    wizard.hidden = false;
    wizardState.busy = true;
    if (box) box.classList.add('is-loading');
    if (hint) hint.textContent = '正在读取当前设置…';
    renderSetupWizard();
    try {
      try { state.onboardingStatus = await callApi('onboarding_status'); } catch { state.onboardingStatus = null; }
      try { accessStatusCache = await callApi('access_status'); } catch { accessStatusCache = { ok: false, enabled: false, method: 'windows_secure' }; }
      try { state.networkStatus = await callApi('network_control_status'); } catch { state.networkStatus = state.networkStatus || null; }
      try { state.backendInfo = await callApi('backend_get'); } catch { /* 保留已有信息 */ }
      try { wizardState.rulesSummary = summarizeGuardRules(await callApi('guard_rules')); } catch { wizardState.rulesSummary = null; }
      let aiStatus = null;
      try { aiStatus = await callApi('guard_ai_status'); } catch { aiStatus = null; }
      resetWizardAiFromStatus(aiStatus);
      const info = state.backendInfo || {};
      wizardState.defense = {
        backend: (info && info.backend) || 'wesp',
        preset: (info && info.preset) || 'balanced',
      };
    } finally {
      wizardState.busy = false;
      if (box) box.classList.remove('is-loading');
      if (hint) hint.textContent = hintBase;
      if (!wizard.hidden) renderSetupWizard();
    }
  }

  async function finishSetupWizard(skipped = false) {
    const wizard = $('#setup-wizard');
    if (wizard) wizard.hidden = true;
    // 首次引导里选定的主题在结束时落盘；未改动时保持默认白天模式。
    applyTheme(wizardState.theme === 'dark' ? 'dark' : 'light', { persist: true, animate: false });
    const saved = wizardState.defenseSaved || {};
    try {
      await callApi('onboarding_guide_complete', Boolean(skipped), saved.backend || '', saved.preset || '');
    } catch { /* 标记失败不阻断关闭 */ }
    try { await refreshAiStatusOnly(); } catch { /* 主动防御未启动时沿用本地读取结果 */ }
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
    if (box) box.hidden = false;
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
      <p class="wizard-section-label">选择验证方式，并设置 DreamAV 自己的访问密码（不需要 Windows 账户密码）</p>
      <div class="wizard-method-grid">
        <label class="wizard-method ${method === 'windows_secure' ? 'is-checked' : ''}">
          <input type="radio" name="wizard-access-method" id="wizard-access-method" value="windows_secure" ${method === 'windows_secure' ? 'checked' : ''} />
          <span class="wizard-method-icon">${ICON('i-monitor', 'icon')}</span>
          <span class="wizard-method-body">
            <span class="wizard-method-title"><b>安全桌面验证</b><em class="wizard-tag">推荐</em></span>
            <span class="wizard-method-desc">进入 DreamAV 独立安全桌面（当前画面模糊暗化背景 + DreamAV 自绘密码框），输入 DreamAV 访问密码；不是 Windows 账户密码。</span>
            <span class="wizard-method-notes">Windows 隔离安全桌面 · 只认 DreamAV 密码 · 不黑屏、不弹 Windows 凭据界面</span>
          </span>
        </label>
        <label class="wizard-method ${method === 'app_password' ? 'is-checked' : ''}">
          <input type="radio" name="wizard-access-method" id="wizard-access-method-app" value="app_password" ${method === 'app_password' ? 'checked' : ''} />
          <span class="wizard-method-icon">${ICON('i-key', 'icon')}</span>
          <span class="wizard-method-body">
            <span class="wizard-method-title"><b>页面内输入密码</b><em class="wizard-tag is-soft">快捷</em></span>
            <span class="wizard-method-desc">不切换桌面，直接在界面弹窗里输入同一个 DreamAV 访问密码。</span>
            <span class="wizard-method-notes">更快 · 适合频繁操作 · 只在本机保存加盐哈希</span>
          </span>
        </label>
      </div>
      <div class="wizard-password-box" id="wizard-password-box">
        <div class="wizard-field">
          <input class="path-input" id="wizard-password" type="password" autocomplete="new-password" maxlength="128" placeholder="设置 DreamAV 访问密码（至少 6 位）" />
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
      ['outbound_only', '阻止入站 TCP/UDP 新连接', 'i-upload', '普通客户端', '出站不限制；阻止新的入站 TCP/UDP 连接。', '适合：不需要外部主动连接的客户端。'],
      ['inbound_only', '阻止出站 TCP/UDP 新连接', 'i-download', '服务器', '默认阻止新的出站 TCP/UDP 连接；配置的程序、地址、端口及 DNS/DHCP 例外仍可放行。', '适合：主要提供入站服务的服务器。'],
      ['lan_only', 'TCP/UDP 局域网限制', 'i-network', '内网设备', '新建 TCP/UDP 连接按已连接接口网段放行；其他 IP 协议与既有连接不在此限制范围。', '切换网络后需重新应用。'],
      ['blocked', '阻止 TCP/UDP 新连接', 'i-lock', '隔离排障', '阻止新建的 TCP/UDP 入站和出站连接；保留本机回环。', '不逐包过滤、不覆盖全协议，也不主动切断既有连接。'],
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
        <div class="wizard-mode wizard-mode-tip wizard-pick-card">
          <span class="wizard-mode-icon">${ICON('i-sliders', 'icon')}</span>
          <span class="wizard-mode-body">
            <span class="wizard-mode-title"><b>按程序放行 / 封禁</b><em class="wizard-tag is-soft">可选</em></span>
            <span class="wizard-mode-desc">直接打开文件选择框挑选程序；封禁列表在所有模式生效，放行列表用于白名单模式。</span>
            <span class="wizard-pick-actions">
              <button class="btn btn-ghost btn-sm wizard-pick-btn" type="button" data-wizard-pick="block">${ICON('i-folder', 'icon icon-12')}选择封禁程序…</button>
              <button class="btn btn-ghost btn-sm wizard-pick-btn" type="button" data-wizard-pick="allow">${ICON('i-folder', 'icon icon-12')}选择放行程序…</button>
            </span>
            <span class="wizard-pick-summary" id="wizard-pick-summary">已选：封禁 0 · 放行 0（可多选程序文件）</span>
          </span>
        </div>
      </div>
      <div class="wizard-callout is-warn">
        <span class="wizard-callout-icon">${ICON('i-alert', 'icon')}</span>
        <div><b>远程管理提醒</b><p>应用限制后，新建或重连的远程桌面可能被拒绝。如果正在通过远程桌面操作，建议先选「先不限制」，之后在本机控制台再设置。</p></div>
      </div>
      <p class="wizard-note">${ICON('i-info', 'icon icon-12')}黑名单 IP / 域名 / 端口与程序列表都在「网络控制」面板里设置；点击「下一步」应用非默认策略时还会再确认一次。</p>
      <p class="wizard-inline-error" id="wizard-error" role="alert"></p>`;
  }

  function wizardDriversBody() {
    if (state.status?.user_desktop) {
      return '<p class="wizard-note">普通用户模式不安装或加载驱动。可直接继续使用本地扫描，无需开启测试模式。</p>';
    }
    const status = state.onboardingStatus?.status || {};
    const components = status.components || {};
    const comps = [
      { key: 'kernel', icon: 'i-engines', name: 'DreamAVKernel', role: '内核控制驱动',
        desc: '进程 / 注册表阻断、BYOVD 哈希拦截与关键进程句柄保护。' },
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

  function wizardDefenseNoteHtml(backendId, presetId) {
    const info = state.backendInfo || {};
    const status = defenseBackendStatus(backendId, info);
    const preset = defensePresetById(presetId);
    if (!status.ok) {
      const fallback = backendId === 'r0'
        ? '可返回上一步安装并加载 DreamAVKernel，或改选 WESP；继续使用时会以 R3 用户态监控运行。'
        : status.requiresWindows11
          ? '当前系统低于 Windows 11，WESP 不可用（仅支持 Windows 11 25H2/26H2 预览版）。请改选「自研驱动 R0」，或继续使用 R3 用户态规则监控。'
          : '可返回上一步检查组件，或以管理员身份运行后重启 DreamAV；继续使用时会跳过 WESP 事件源，仅以 R3 用户态规则监控。';
      return `<div class="wizard-callout is-warn">
        <span class="wizard-callout-icon">${ICON('i-alert', 'icon')}</span>
        <div><b>${escapeHtml(defenseBackendLabel(backendId))} 当前未就绪（${escapeHtml(status.label)}）</b>
        <p>${escapeHtml(status.detail || '')}。${fallback}</p></div>
      </div>`;
    }
    if (backendId === 'r0') {
      const bonus = preset.id === 'monitor'
        ? '当前是「仅监控」档位，不会自动打开 R0 阻止类功能，只记录与告警。'
        : `当前是「${preset.label}」档位：启动时会自动启用 R0 精确阻止、注册表写前阻断、关键进程句柄保护，并联动规则中心的命令行 / 注册表 / 文件规则。`;
      return `<div class="wizard-callout is-info">
        <span class="wizard-callout-icon">${ICON('i-engines', 'icon')}</span>
        <div><b>自研驱动已就绪${info.r0?.driver_version_text ? `（DreamAVKernel ${escapeHtml(info.r0.driver_version_text)}）` : ''}</b><p>${bonus}</p></div>
      </div>`;
    }
    return `<div class="wizard-callout is-info">
      <span class="wizard-callout-icon">${ICON('i-network', 'icon')}</span>
      <div><b>WESP 已就绪</b><p>启动主动防御时会自动连接 WESP：用命令行规则匹配进程创建事件，用文件规则筛选文件事件；命中后进入事件列表并按严重度告警。WESP 只观察告警，需要内核阻断时可随时切到自研驱动。</p></div>
    </div>`;
  }

  function wizardPresetDetailHtml(presetId, backendId) {
    const preset = defensePresetById(presetId);
    const tone = preset.id === 'balanced' ? 'is-info' : 'is-warn';
    const icon = preset.id === 'strict' ? 'i-alert' : preset.id === 'monitor' ? 'i-eye' : 'i-shield';
    const r0Line = backendId === 'r0' && preset.id !== 'monitor'
      ? '配合自研驱动 R0：额外启用进程阻止名单、注册表写前阻断与关键进程句柄保护（启动时仍需逐项确认）。'
      : '';
    return `<div class="wizard-callout ${tone}">
      <span class="wizard-callout-icon">${ICON(icon, 'icon')}</span>
      <div><b>${escapeHtml(preset.label)}要点</b><p>${escapeHtml(preset.caution || preset.summary || '')}${r0Line ? ` ${escapeHtml(r0Line)}` : ''}</p></div>
    </div>`;
  }

  function wizardRulesSummaryHtml() {
    const summary = wizardState.rulesSummary;
    if (!summary) {
      return `<div class="wizard-rule-card is-pending">
        <div class="wizard-rule-head"><b>规则库</b><span class="wizard-pill">稍后读取</span></div>
        <p class="wizard-rule-note">规则中心统一管理命令行、注册表、文件与进程规则；可在「主动防御 → 规则中心」查看、测试与导入规则包。</p>
      </div>`;
    }
    const targets = [
      ['command', '命令行', 'i-engines'],
      ['registry', '注册表', 'i-sliders'],
      ['file', '文件', 'i-file'],
    ];
    if (summary.byTarget.process) targets.push(['process', '进程', 'i-play']);
    const chips = targets.map(([key, label, icon]) => `<span class="wizard-rule-chip">${ICON(icon, 'icon icon-12')}<span>${label}</span><b>${summary.byTarget[key] || 0}</b></span>`).join('');
    const sev = summary.bySeverity;
    return `<div class="wizard-rule-card">
      <div class="wizard-rule-head">
        <b>规则库已就绪</b>
        <span class="wizard-pill ${summary.enabled > 0 ? 'is-ok' : 'is-warn'}">启用 ${summary.enabled} / ${summary.total}</span>
      </div>
      <div class="wizard-rule-chips">${chips}</div>
      <div class="wizard-rule-meta">
        <span>严重级别：严重 ${sev.critical} · 高危 ${sev.high} · 中危 ${sev.medium}${sev.low ? ` · 低危 ${sev.low}` : ''}</span>
        <span>内置 ${summary.builtin} 条${summary.user ? ` · 自定义 ${summary.user} 条` : ' · 自定义 0 条'}${summary.disabled ? ` · 已停用 ${summary.disabled} 条` : ''}</span>
      </div>
      <p class="wizard-rule-note">${ICON('i-info', 'icon icon-12')}两种后端共用同一个规则中心：WESP 用命令行规则匹配进程创建事件、用文件规则匹配文件事件；自研驱动 R0 还把规则命中接到进程阻止、注册表写前阻断与关键进程保护。启停或导入规则包后立即生效。</p>
    </div>`;
  }

  function wizardDefenseBody() {
    const info = state.backendInfo || {};
    const presets = defensePresets();
    const backends = defenseBackends();
    const chosenBackend = wizardState.defense.backend || info.backend || 'wesp';
    const chosenPreset = wizardState.defense.preset || info.preset || 'balanced';
    const wespStatus = defenseBackendStatus('wesp', info);
    const r0Status = defenseBackendStatus('r0', info);
    const backendCards = backends.map((item) => {
      const status = item.id === 'r0' ? r0Status : wespStatus;
      const checked = item.id === chosenBackend;
      const recommended = (item.id === (info.recommended || '') || Boolean(item.recommended)) && status.ok;
      const points = Array.isArray(item.points) ? item.points : [];
      return `<label class="wizard-backend-card ${checked ? 'is-checked' : ''}">
        <input type="radio" name="wizard-defense-backend" value="${escapeHtml(item.id)}" ${checked ? 'checked' : ''} />
        <span class="wizard-backend-icon">${ICON(item.icon || 'i-shield', 'icon')}</span>
        <span class="wizard-backend-body">
          <span class="wizard-backend-title">
            <b>${escapeHtml(item.label || defenseBackendLabel(item.id))}</b>
            ${item.tag ? `<em class="wizard-tag ${item.id === 'r0' ? '' : 'is-soft'}">${escapeHtml(item.tag)}</em>` : ''}
            ${recommended ? `<em class="wizard-tag is-rec">${ICON('i-sparkle', 'icon icon-10')}推荐</em>` : ''}
          </span>
          <span class="wizard-backend-summary">${escapeHtml(item.summary || '')}</span>
          ${points.length ? `<ul class="wizard-backend-points">${points.map((point) => `<li>${escapeHtml(point)}</li>`).join('')}</ul>` : ''}
          <span class="wizard-backend-status ${status.ok ? 'is-ok' : 'is-warn'}">
            <i class="wizard-status-dot" aria-hidden="true"></i>
            <b>${escapeHtml(status.label)}</b><span>${escapeHtml(status.detail || '')}</span>
          </span>
        </span>
      </label>`;
    }).join('');
    const presetCards = presets.map((preset) => {
      const checked = preset.id === chosenPreset;
      const bullets = Array.isArray(preset.bullets) ? preset.bullets : [];
      return `<label class="wizard-preset-card ${checked ? 'is-checked' : ''}">
        <input type="radio" name="wizard-defense-preset" value="${escapeHtml(preset.id)}" ${checked ? 'checked' : ''} />
        <span class="wizard-preset-head">
          <span class="wizard-preset-icon">${ICON(preset.icon || 'i-shield', 'icon')}</span>
          <span class="wizard-preset-title"><b>${escapeHtml(preset.label)}</b>
            ${preset.recommended
              ? '<em class="wizard-tag is-rec">推荐</em>'
              : (preset.tag ? `<em class="wizard-tag is-soft">${escapeHtml(preset.tag)}</em>` : '')}</span>
        </span>
        <span class="wizard-preset-summary">${escapeHtml(preset.summary || '')}</span>
        ${bullets.length ? `<ul class="wizard-preset-points">${bullets.map((bullet) => `<li>${escapeHtml(bullet)}</li>`).join('')}</ul>` : ''}
      </label>`;
    }).join('');
    return `
      <p class="wizard-lead">选择由谁提供内核级事件与阻断能力；之后可在「主动防御 → 驱动后端」随时切换。</p>
      <div class="wizard-backend-grid">${backendCards}</div>
      <div id="wizard-defense-note">${wizardDefenseNoteHtml(chosenBackend, chosenPreset)}</div>
      <p class="wizard-section-label">主动防御规则档位（统一接入命令行 / 注册表 / 文件规则与行为链规则）</p>
      <div class="wizard-preset-grid">${presetCards}</div>
      <div id="wizard-preset-detail">${wizardPresetDetailHtml(chosenPreset, chosenBackend)}</div>
      ${wizardRulesSummaryHtml()}
      <p class="wizard-note">${ICON('i-info', 'icon icon-12')}点「下一步」会保存后端与档位，并把档位同步到「主动防御 → 防护策略」表单；启动主动防御时按这套规则策略执行。</p>
      <p class="wizard-inline-error" id="wizard-error" role="alert"></p>`;
  }

  /* ---------------------------------------------------------------- 首次向导 · AI 配置步骤 */
  function wizardAiProviders(status) {
    const list = status && Array.isArray(status.providers) && status.providers.length
      ? status.providers : WIZARD_AI_FALLBACK_PROVIDERS;
    return list.filter((item) => item && item.id).map((item) => ({
      id: String(item.id),
      label: String(item.label || item.id),
      base_url: String(item.base_url || ''),
      model: String(item.model || ''),
      hint: String(item.hint || ''),
    }));
  }

  function wizardAiSignature(ai) {
    const value = ai || {};
    return [value.provider || '', String(value.base_url || '').trim(), String(value.model || '').trim(), value.enabled ? '1' : '0'].join('|');
  }

  function wizardAiHasSaved(status) {
    if (!status || typeof status !== 'object') return false;
    if (typeof status.saved === 'boolean') return status.saved;
    const cfg = status.config || {};
    return Boolean(status.api_key_set || cfg.enabled || cfg.api_key_set);
  }

  function resetWizardAiFromStatus(status) {
    wizardState.aiStatus = status || null;
    const cfg = (status && status.config) || {};
    const providers = wizardAiProviders(status);
    const wanted = String(cfg.provider || 'openai_compatible');
    const provider = providers.some((item) => item.id === wanted) ? wanted : providers[0].id;
    const preset = providers.find((item) => item.id === provider) || {};
    const savedConfig = wizardAiHasSaved(status);
    const next = {
      provider,
      base_url: String(cfg.base_url || preset.base_url || ''),
      model: String(cfg.model || preset.model || ''),
      api_key: '',
      enabled: savedConfig ? cfg.enabled !== false : true,
      api_key_set: Boolean((status && status.api_key_set) || cfg.api_key_set),
      configured: savedConfig,
      testResult: null, testing: false, saved: null, skipped: false,
    };
    next.initialSignature = wizardAiSignature(next);
    wizardState.ai = next;
  }

  function wizardAiNeedsKey(provider) {
    return provider === 'openai_compatible' || provider === 'deepseek';
  }

  function wizardAiBaseHint(provider) {
    if (provider === 'deepseek') return '在 DeepSeek 开放平台创建 API Key 后填入；接口为 OpenAI 兼容协议。';
    if (provider === 'ollama') return '先在本机运行 Ollama 并拉取模型（如 <b>ollama pull qwen2.5:7b</b>），本地服务通常无需密钥。';
    if (provider === 'custom') return '填写到 <b>/v1</b> 为止的根地址，DreamAV 会自动拼接 <b>/chat/completions</b>。';
    return '适用于 OpenAI 及兼容 <b>/v1/chat/completions</b> 的服务；也可换成中转服务地址。';
  }

  function wizardAiKeyHint(provider, keySet) {
    if (keySet) return '本机已保存密钥；留空保持不变，输入新值会覆盖。';
    if (provider === 'ollama') return 'Ollama 本地默认不需要 API Key，可留空。';
    if (provider === 'custom') return '若你的兼容接口需要鉴权再填写；保存后只保存在本机。';
    return '输入时可见（点右侧眼睛切换）；保存后只保存在本机，不回显明文。';
  }

  function wizardAiKeyPlaceholder(provider, keySet) {
    if (keySet) return '已保存（留空保持不变）';
    if (provider === 'ollama') return '可留空';
    if (provider === 'custom') return '可留空';
    return provider === 'deepseek' ? 'sk-…' : 'sk-…';
  }

  function wizardAiProviderIcon(provider) {
    if (provider === 'ollama') return 'i-monitor';
    if (provider === 'custom') return 'i-sliders';
    return 'i-sparkle';
  }

  function wizardAiStatusInfo() {
    const ai = wizardState.ai || {};
    const status = wizardState.aiStatus || {};
    const cfg = status.config || {};
    if (ai.saved && ai.saved.ok) {
      if (ai.saved.enabled) {
        return { tone: 'ok', title: 'AI 助手已保存并启用', text: `模型 ${ai.saved.model || ai.model} · 接口 ${ai.saved.base_url || ai.base_url}` };
      }
      return { tone: 'warn', title: 'AI 配置已保存，但暂未启用', text: '之后可在「主动防御 → AI 配置助手」里打开开关并开始对话。' };
    }
    if (wizardAiHasSaved(status)) {
      const enabled = cfg.enabled !== false;
      if (enabled) {
        return { tone: 'ok', title: '检测到已保存的 AI 助手配置', text: `${cfg.model || ''} · ${cfg.base_url || ''}${cfg.api_key_set ? ' · API Key 已保存' : ''}` };
      }
      return { tone: 'warn', title: '已保存 AI 配置，当前未启用', text: '可以保持现状，也可以补全信息并在下方启用后保存。' };
    }
    return { tone: '', title: '尚未配置大模型 API（可选）', text: '按下面的步骤填写并测试连接；不想现在配置可点「稍后配置」。' };
  }

  function wizardAiTestHtml() {
    const result = wizardState.ai && wizardState.ai.testResult;
    if (!result) return '';
    const icon = result.tone === 'ok' ? 'i-check-circle' : result.tone === 'error' ? 'i-alert' : 'i-info';
    const body = result.text ? `<br><span>${escapeHtml(result.text)}</span>` : '';
    return `${ICON(icon, 'icon')}<div><b>${escapeHtml(result.title || '')}</b>${body}</div>`;
  }

  function updateWizardAiTestBox() {
    const box = $('#wizard-ai-test-result');
    if (!box) return;
    const result = wizardState.ai && wizardState.ai.testResult;
    box.hidden = !result;
    box.className = 'wizard-ai-test' + (result && result.tone ? ` is-${result.tone}` : '');
    box.innerHTML = wizardAiTestHtml();
  }

  function wizardAiReadForm() {
    const ai = wizardState.ai;
    const selected = $('input[name="wizard-ai-provider"]:checked');
    if (selected) ai.provider = selected.value;
    const base = $('#wizard-ai-base-url');
    if (base) ai.base_url = base.value.trim();
    const model = $('#wizard-ai-model');
    if (model) ai.model = model.value.trim();
    const key = $('#wizard-ai-api-key');
    if (key) ai.api_key = key.value.trim();
    const enabled = $('#wizard-ai-enabled');
    if (enabled) ai.enabled = Boolean(enabled.checked);
    return ai;
  }

  function wizardAiPatchFromForm() {
    const ai = wizardAiReadForm();
    const base = String(ai.base_url || '').trim();
    const model = String(ai.model || '').trim();
    if (!/^https?:\/\//i.test(base)) return { error: '接口地址需以 http:// 或 https:// 开头' };
    if (!model) return { error: '请填写模型名称' };
    if (wizardAiNeedsKey(ai.provider) && !ai.api_key_set && !ai.api_key) {
      return { error: '请填写 API Key；如果接口无需密钥，可选择「Ollama 本地」或「自定义兼容接口」并取消密钥要求。' };
    }
    const patch = {
      provider: ai.provider,
      base_url: base,
      model,
      enabled: Boolean(ai.enabled),
      allow_apply: false,
      manual_confirm_required: true,
    };
    if (ai.api_key) patch.api_key = ai.api_key;
    return { ai, patch };
  }

  async function runWizardAiTest() {
    if (wizardState.ai.testing) return;
    setWizardError('');
    const built = wizardAiPatchFromForm();
    if (built.error) {
      wizardState.ai.testResult = { tone: 'error', title: '请先补全配置', text: built.error };
      updateWizardAiTestBox();
      return;
    }
    const button = $('#wizard-ai-test-btn');
    wizardState.ai.testing = true;
    if (button) button.disabled = true;
    wizardState.ai.testResult = { tone: 'info', title: '正在测试连接…', text: '正在请求模型服务，最多等待约 45 秒。' };
    updateWizardAiTestBox();
    try {
      const response = await callApi('guard_ai_test', built.patch);
      if (!response || response.ok !== true) {
        throw new Error((response && response.error) || '连接测试失败');
      }
      const bits = [];
      if (response.message) bits.push(response.message);
      if (response.latency_ms != null && Number.isFinite(Number(response.latency_ms))) bits.push(`耗时 ${Math.round(Number(response.latency_ms))} ms`);
      if (Array.isArray(response.models) && response.models.length) bits.push(`可用模型：${response.models.slice(0, 3).join('、')}`);
      wizardState.ai.testResult = { tone: 'ok', title: '连接成功', text: bits.join(' · ') || '模型服务响应正常。' };
    } catch (error) {
      wizardState.ai.testResult = { tone: 'error', title: '连接失败', text: error.message || '未知错误' };
    } finally {
      wizardState.ai.testing = false;
      const buttonNow = $('#wizard-ai-test-btn');
      if (buttonNow) buttonNow.disabled = false;
      updateWizardAiTestBox();
    }
  }

  async function saveWizardAiStep() {
    const ai = wizardAiReadForm();
    const signature = wizardAiSignature(ai);
    const dirty = Boolean(ai.api_key) || signature !== ai.initialSignature;
    if (!dirty) {
      if (!ai.configured && !ai.skipped) ai.skipped = true;
      return { ok: true, changed: false };
    }
    const built = wizardAiPatchFromForm();
    if (built.error) return { ok: false, error: built.error };
    const response = await callApi('guard_ai_configure', built.patch);
    if (!response || response.ok === false) {
      throw new Error((response && response.error) || '保存 AI 配置失败');
    }
    const cfg = response.config || {};
    wizardState.aiStatus = response;
    ai.configured = typeof response.saved === 'boolean' ? response.saved : true;
    ai.api_key_set = Boolean(response.api_key_set || cfg.api_key_set);
    ai.api_key = '';
    ai.enabled = cfg.enabled !== false;
    ai.saved = { ok: true, enabled: cfg.enabled !== false, model: cfg.model || ai.model, base_url: cfg.base_url || ai.base_url };
    ai.initialSignature = wizardAiSignature(ai);
    ai.skipped = false;
    const keyInput = $('#wizard-ai-api-key');
    if (keyInput) keyInput.value = '';
    if (aiState) aiState.status = response;
    try { renderAiStatus(response); } catch { /* 主面板尚未初始化时忽略 */ }
    return { ok: true, changed: true };
  }

  function wizardAiSummary() {
    const ai = wizardState.ai || {};
    const status = wizardState.aiStatus || {};
    const cfg = status.config || {};
    const desc = '可选接入外部大模型，用自然语言生成规则与调整设置，修改前需人工确认';
    if (ai.saved && ai.saved.ok) {
      return ai.saved.enabled
        ? { value: `已启用 · ${ai.saved.model || 'AI'}`, desc, ok: true }
        : { value: '已保存 · 未启用', desc, ok: false };
    }
    if (wizardAiHasSaved(status)) {
      const enabled = cfg.enabled !== false;
      return enabled
        ? { value: `已启用 · ${cfg.model || 'AI'}`, desc, ok: true }
        : { value: '已保存 · 未启用', desc, ok: false };
    }
    return { value: ai.skipped ? '稍后配置' : '未配置（可选）', desc, ok: false };
  }

  function wizardAiBody() {
    const ai = wizardState.ai || {};
    const providers = wizardAiProviders(wizardState.aiStatus);
    const selected = providers.some((item) => item.id === ai.provider) ? ai.provider : providers[0].id;
    const status = wizardAiStatusInfo();
    const providerCards = providers.map((item) => {
      const checked = item.id === selected;
      return `<label class="wizard-ai-provider ${checked ? 'is-checked' : ''}" data-wizard-ai-provider="${escapeHtml(item.id)}">
        <input type="radio" name="wizard-ai-provider" value="${escapeHtml(item.id)}" ${checked ? 'checked' : ''} />
        <span class="wizard-ai-provider-head">
          <span class="wizard-ai-provider-icon">${ICON(wizardAiProviderIcon(item.id), 'icon icon-12')}</span>
          <b>${escapeHtml(item.label)}</b>
        </span>
        <small>${escapeHtml(item.hint || '')}</small>
        <code>${escapeHtml(item.model || (item.id === 'custom' ? '自定义模型' : ''))}</code>
        <span class="wizard-ai-provider-tick" aria-hidden="true">${ICON('i-check', 'icon icon-12')}</span>
      </label>`;
    }).join('');
    const testBox = wizardState.ai.testResult;
    const keyPlaceholder = escapeHtml(wizardAiKeyPlaceholder(selected, Boolean(ai.api_key_set)));
    return `
      <div class="wizard-ai-status ${status.tone ? `is-${status.tone}` : ''}" id="wizard-ai-status">
        <span class="wizard-status-dot" aria-hidden="true"></span>
        <b>${escapeHtml(status.title)}</b>
        <span>${escapeHtml(status.text)}</span>
      </div>
      <p class="wizard-section-label">1 · 选择服务商预设</p>
      <div class="wizard-ai-providers" role="radiogroup" aria-label="大模型服务预设">${providerCards}</div>
      <div class="wizard-ai-form">
        <div class="wizard-ai-grid">
          <label class="wizard-ai-field">
            <span class="wizard-ai-label">接口地址 Base URL <small>必填</small></span>
            <input class="wizard-ai-input" id="wizard-ai-base-url" type="url" inputmode="url" autocomplete="off" spellcheck="false" placeholder="https://api.example.com/v1" value="${escapeHtml(ai.base_url || '')}" />
            <span class="wizard-ai-hint" id="wizard-ai-base-hint">${wizardAiBaseHint(selected)}</span>
          </label>
          <label class="wizard-ai-field">
            <span class="wizard-ai-label">模型名称 Model <small>必填</small></span>
            <input class="wizard-ai-input" id="wizard-ai-model" type="text" autocomplete="off" spellcheck="false" placeholder="例如 deepseek-chat" value="${escapeHtml(ai.model || '')}" />
            <span class="wizard-ai-hint">填写服务商提供的模型 ID；测试连接时会尝试读取可用模型列表。</span>
          </label>
          <label class="wizard-ai-field is-wide">
            <span class="wizard-ai-label">API Key <small id="wizard-ai-key-badge">${ai.api_key_set ? '本机已保存' : '仅保存在本机'}</small></span>
            <span class="wizard-ai-input-wrap">
              <input class="wizard-ai-input" id="wizard-ai-api-key" type="password" autocomplete="new-password" spellcheck="false" placeholder="${keyPlaceholder}" />
              <button type="button" class="wizard-eye" data-wizard-ai-eye aria-label="显示或隐藏 API Key">${ICON('i-eye', 'icon')}</button>
            </span>
            <span class="wizard-ai-hint wizard-ai-key-hint" id="wizard-ai-key-hint">${escapeHtml(wizardAiKeyHint(selected, Boolean(ai.api_key_set)))}</span>
          </label>
        </div>
        <div class="wizard-ai-switch-row">
          <label class="wizard-ai-toggle">
            <input type="checkbox" id="wizard-ai-enabled" ${ai.enabled ? 'checked' : ''} />
            <span class="wizard-ai-toggle-track" aria-hidden="true"></span>
            <span>保存后启用 AI 配置助手</span>
          </label>
          <div class="wizard-ai-actions">
            <span class="wizard-ai-save-note">填好后点「下一步」保存</span>
            <button type="button" class="btn btn-secondary" id="wizard-ai-test-btn">${ICON('i-sparkle', 'icon icon-12')}测试连接</button>
          </div>
        </div>
        <div class="wizard-ai-test ${testBox && testBox.tone ? `is-${testBox.tone}` : ''}" id="wizard-ai-test-result" ${testBox ? '' : 'hidden'} role="status">${wizardAiTestHtml()}</div>
      </div>
      <div class="wizard-ai-facts">
        <div class="wizard-ai-fact"><b>${ICON('i-sparkle', 'icon icon-12')}能做什么</b><span>用一句话描述需求，例如「拦截未知程序写入启动项」，AI 会生成规则或设置变更计划。</span></div>
        <div class="wizard-ai-fact"><b>${ICON('i-shield', 'icon icon-12')}安全边界</b><span>所有修改都要你预览并手动确认后才会落地；不会自动应用，也不会绕过访问验证。</span></div>
        <div class="wizard-ai-fact"><b>${ICON('i-lock', 'icon icon-12')}数据去向</b><span>只把你的对话和必要设置发给你配置的模型服务；密钥保存在本机，不回显明文。</span></div>
      </div>
      <div class="wizard-ai-skip-line">
        <span>还没准备好 API Key？</span>
        <button type="button" class="wizard-ai-skip-btn" id="wizard-ai-skip">稍后配置，跳过此步 →</button>
        <span>之后可在「主动防御 → AI 配置助手」里配置。</span>
      </div>
      <p class="wizard-inline-error" id="wizard-error" role="alert"></p>`;
  }

  function applyWizardAiProvider(providerId) {
    const providers = wizardAiProviders(wizardState.aiStatus);
    const preset = providers.find((item) => item.id === providerId);
    if (!preset) return;
    const ai = wizardState.ai;
    ai.provider = providerId;
    const base = $('#wizard-ai-base-url');
    const model = $('#wizard-ai-model');
    if (base && preset.base_url) base.value = preset.base_url;
    if (model && preset.model) model.value = preset.model;
    ai.base_url = base ? base.value.trim() : ai.base_url;
    ai.model = model ? model.value.trim() : ai.model;
    ai.testResult = null;
    $$('.wizard-ai-provider').forEach((card) => card.classList.toggle('is-checked', card.dataset.wizardAiProvider === providerId));
    const baseHint = $('#wizard-ai-base-hint');
    if (baseHint) baseHint.innerHTML = wizardAiBaseHint(providerId);
    const keyHint = $('#wizard-ai-key-hint');
    if (keyHint) keyHint.textContent = wizardAiKeyHint(providerId, Boolean(ai.api_key_set));
    const keyInput = $('#wizard-ai-api-key');
    if (keyInput) keyInput.placeholder = wizardAiKeyPlaceholder(providerId, Boolean(ai.api_key_set));
    updateWizardAiTestBox();
    setWizardError('');
  }

  function bindWizardAiEye() {
    $$('[data-wizard-ai-eye]').forEach((button) => {
      if (button.dataset.bound === '1') return;
      button.dataset.bound = '1';
      button.addEventListener('click', () => {
        const field = $('#wizard-ai-api-key');
        if (!field) return;
        const reveal = field.type === 'password';
        field.type = reveal ? 'text' : 'password';
        button.innerHTML = ICON(reveal ? 'i-eye-off' : 'i-eye', 'icon');
        button.setAttribute('aria-label', reveal ? '隐藏 API Key' : '显示 API Key');
      });
    });
  }

  function wizardDoneBody() {
    const a = accessStatusCache || {};
    const n = state.networkStatus || {};
    const o = state.onboardingStatus || {};
    const info = state.backendInfo || {};
    const saved = wizardState.defenseSaved || {};
    const backendId = saved.backend || wizardState.defense.backend || info.backend || 'wesp';
    const presetId = saved.preset || wizardState.defense.preset || info.preset || 'balanced';
    const preset = defensePresetById(presetId);
    const backendStatus = defenseBackendStatus(backendId, info);
    const accessLabel = a.enabled ? (a.method_label || '已启用') : '未启用';
    const netLabel = n.active ? (NET_MODE_LABELS[n.policy?.mode] || '已启用') : '正常上网（未限制）';
    const compMissing = Array.isArray(o.status?.missing) ? o.status.missing.length : 3;
    const compLabel = o.status?.ready ? '三个组件已就绪' : `已就绪 ${3 - compMissing}/3`;
    const rules = wizardState.rulesSummary;
    const rulesDesc = rules
      ? `内置 ${rules.total} 条（命令行 ${rules.byTarget.command} · 注册表 ${rules.byTarget.registry} · 文件 ${rules.byTarget.file}${rules.byTarget.process ? ` · 进程 ${rules.byTarget.process}` : ''}）`
      : '命令行 / 注册表 / 文件规则由规则中心统一管理';
    const defenseDesc = `后端：${defenseBackendLabel(backendId)} · 档位：${preset.label}`;
    const themeNow = themePref() === 'dark' ? 'dark' : 'light';
    const aiSummary = wizardAiSummary();
    const rows = [
      [themeNow === 'dark' ? 'i-moon' : 'i-sun', '界面主题', '首次启动时选择的显示模式，可在右上角随时切换', themeNow === 'dark' ? '黑夜模式' : '白天模式', true, 0],
      ['i-lock', '访问保护', '停止防护、改网络或退出前验证 DreamAV 密码', accessLabel, a.enabled, 1],
      ['i-network', '网络控制', 'WFP 驱动执行联网限制、程序放行 / 封禁与黑名单', netLabel, !n.active || Boolean(n.policy?.mode && n.policy.mode !== 'normal'), 2],
      ['i-engines', '防护组件', 'DreamAVKernel / DreamAVWfp / DreamAVFilter', compLabel, Boolean(o.status?.ready), 3],
      ['i-shield', '主动防御', defenseDesc, backendStatus.ok ? '已保存' : '将回退 R3', backendStatus.ok, 4],
      ['i-log', '防御规则', rulesDesc, rules ? `启用 ${rules.enabled}` : '规则中心', Boolean(rules && rules.enabled > 0), 4],
      ['i-sparkle', 'AI 配置助手', aiSummary.desc, aiSummary.value, aiSummary.ok, 5],
    ].map(([icon, title, desc, value, ok, step]) => `
      <div class="wizard-summary-row">
        <span class="wizard-summary-icon">${ICON(icon, 'icon')}</span>
        <div class="wizard-summary-copy"><b>${title}</b><small>${escapeHtml(desc)}</small></div>
        <span class="wizard-summary-value ${ok ? 'is-ok' : 'is-warn'}">${escapeHtml(value)}</span>
        <button type="button" class="wizard-edit" data-wizard-goto="${step}">修改</button>
      </div>`).join('');
    const defenseNote = backendStatus.ok
      ? `启动主动防御后将以「${defenseBackendLabel(backendId)}」后端运行，档位「${preset.label}」已写入防护策略表单；规则在启动后即时生效。`
      : `${defenseBackendLabel(backendId)} 当前未就绪（${backendStatus.label}），启动主动防御时会回退为 R3 用户态监控；可回到「主动防御」步骤切换后端或先安装驱动。`;
    return `
      <div class="wizard-done-hero">
        <span class="wizard-done-mark">${ICON('i-check-circle', 'icon')}</span>
        <div>
          <p class="wizard-lead">设置完成，可以开始用了。</p>
          <p>下面是这次的选择摘要，点「修改」可以回到对应步骤；以后也能在界面里随时改。</p>
        </div>
      </div>
      <div class="wizard-summary">${rows}</div>
      <div class="wizard-callout ${backendStatus.ok ? 'is-ok' : 'is-warn'} wizard-done-defense-note">
        <span class="wizard-callout-icon">${ICON(backendStatus.ok ? 'i-shield' : 'i-alert', 'icon')}</span>
        <div><b>主动防御后端与规则</b><p>${escapeHtml(defenseNote)}</p></div>
      </div>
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
          <b>启动主动防御</b>
          <span>打开主动防御面板，检查已套用的档位并启动实时防护、管理规则与事件。</span>
        </button>
      </div>
      <p class="wizard-note">${ICON('i-info', 'icon icon-12')}窗口右上角关闭只是收进托盘，真正退出在托盘图标右键菜单里（退出也要验证）。想再看这份引导：左侧「更多工具 → 关于」→「重新打开首次使用向导」。</p>`;
  }

  function renderWizardPicks() {
    const picks = wizardState.picks || { block: [], allow: [] };
    const summary = $('#wizard-pick-summary');
    if (summary) {
      const block = picks.block.length;
      const allow = picks.allow.length;
      summary.textContent = block || allow
        ? `已选：封禁 ${block} · 放行 ${allow}（点「下一步」一并应用）`
        : '已选：封禁 0 · 放行 0（可多选程序文件）';
    }
    $$('[data-wizard-pick]').forEach((button) => {
      const kind = button.dataset.wizardPick;
      button.classList.toggle('is-active', Boolean((picks[kind] || []).length));
      if (kind === 'block') button.title = picks.block.length ? picks.block.join('\n') : '';
      if (kind === 'allow') button.title = picks.allow.length ? picks.allow.join('\n') : '';
    });
  }

  async function pickWizardPrograms(kind) {
    try {
      const paths = await pickProgramFiles();
      if (!paths.length) return;
      const picks = wizardState.picks;
      const list = picks[kind] || (picks[kind] = []);
      let added = 0;
      for (const path of paths) {
        if (!list.includes(path)) { list.push(path); added += 1; }
      }
      renderWizardPicks();
      if (added) toast(kind === 'block' ? `已加入封禁列表：${added} 个程序` : `已加入放行列表：${added} 个程序`);
      else toast('选中的程序已在列表中');
    } catch (error) {
      setWizardError(`选择程序失败：${error.message || '未知错误'}`);
    }
  }

  function bindWizardStepHandlers(step) {
    if (step === 0) {
      $$('input[name="wizard-theme"]').forEach((input) => input.addEventListener('change', () => {
        if (!input.checked) return;
        wizardState.theme = input.value === 'dark' ? 'dark' : 'light';
        $$('.wizard-theme-card').forEach((card) => card.classList.toggle('is-checked', Boolean(card.querySelector('input:checked'))));
        applyTheme(wizardState.theme, { persist: true, animate: true });
      }));
    } else if (step === 1) {
      bindWizardPasswordFields();
      $$('input[name="wizard-access-method"]').forEach((input) => input.addEventListener('change', () => {
        $$('.wizard-method').forEach((card) => card.classList.toggle('is-checked', Boolean(card.querySelector('input:checked'))));
        const box = $('#wizard-password-box');
        if (box) box.hidden = false;
        setWizardError('');
      }));
    } else if (step === 2) {
      $$('input[name="wizard-network-mode"]').forEach((input) => input.addEventListener('change', () => {
        $$('.wizard-mode').forEach((card) => card.classList.toggle('is-checked', Boolean(card.querySelector('input:checked'))));
        setWizardError('');
      }));
      $$('[data-wizard-pick]').forEach((button) => button.addEventListener('click', () => {
        const kind = button.dataset.wizardPick === 'allow' ? 'allow' : 'block';
        pickWizardPrograms(kind);
      }));
      renderWizardPicks();
    } else if (step === 3) {
      $('#wizard-install-drivers')?.addEventListener('click', async () => {
        if (wizardState.busy || wizardState.installing) return;
        if (!await secureConfirm('安装并加载主动防御驱动',
          '将请求管理员权限安装并加载 DreamAV 内核驱动（可能触发 Windows UAC 提示）。测试签名驱动仅适用于已开启测试签名的测试机或隔离环境。',
          '安装并加载', true)) return;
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
          wizardState.driverMessage = { tone: 'error', text: `安装失败：${(error && error.message) || '请求未收到响应，请检查 DreamAV 主进程是否仍在运行'}` };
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
      const refreshDefenseStep = () => {
        $$('.wizard-backend-card').forEach((card) => card.classList.toggle('is-checked', Boolean(card.querySelector('input:checked'))));
        $$('.wizard-preset-card').forEach((card) => card.classList.toggle('is-checked', Boolean(card.querySelector('input:checked'))));
        const backend = wizardState.defense.backend || 'wesp';
        const preset = wizardState.defense.preset || 'balanced';
        const note = $('#wizard-defense-note');
        if (note) note.innerHTML = wizardDefenseNoteHtml(backend, preset);
        const detail = $('#wizard-preset-detail');
        if (detail) detail.innerHTML = wizardPresetDetailHtml(preset, backend);
        setWizardError('');
      };
      $$('input[name="wizard-defense-backend"]').forEach((input) => input.addEventListener('change', () => {
        if (input.checked) wizardState.defense.backend = input.value;
        refreshDefenseStep();
      }));
      $$('input[name="wizard-defense-preset"]').forEach((input) => input.addEventListener('change', () => {
        if (input.checked) wizardState.defense.preset = input.value;
        refreshDefenseStep();
      }));
    } else if (step === 5) {
      $$('input[name="wizard-ai-provider"]').forEach((input) => input.addEventListener('change', () => {
        if (input.checked) applyWizardAiProvider(input.value);
      }));
      bindWizardAiEye();
      $('#wizard-ai-test-btn')?.addEventListener('click', () => { runWizardAiTest(); });
      $('#wizard-ai-skip')?.addEventListener('click', () => {
        const ai = wizardAiReadForm();
        ai.skipped = true;
        ai.testResult = null;
        wizardState.error = '';
        wizardState.step = Math.min(wizardState.total - 1, 6);
        renderSetupWizard();
      });
      ['#wizard-ai-base-url', '#wizard-ai-model', '#wizard-ai-api-key', '#wizard-ai-enabled'].forEach((selector) => {
        const el = $(selector);
        if (!el) return;
        el.addEventListener('input', () => {
          if (wizardState.ai.testResult && wizardState.ai.testResult.tone !== 'info') {
            wizardState.ai.testResult = null;
            updateWizardAiTestBox();
          }
          setWizardError('');
        });
        el.addEventListener('change', () => setWizardError(''));
      });
    } else if (step === 6) {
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
      const summary = wizardState.rulesSummary;
      const ruleText = summary
        ? `内置 ${summary.total} 条命令行 / 注册表 / 文件规则`
        : '内置命令行 / 注册表 / 文件规则';
      const features = [
        ['i-engines', '本地双引擎查杀', '静态特征 + CNN + YARA / 哈希 / 脚本规则，离线查杀可执行文件、安装包与恶意脚本。'],
        ['i-shield', '双后端主动防御', `${ruleText}；可选 WESP 或自研 R0，进程阻止、写前阻断与句柄保护。`],
        ['i-network', '网络控制', 'WFP 驱动控制新建 TCP/UDP 连接；按程序放行 / 封禁，支持 IP / 域名 / 端口黑名单。'],
        ['i-lock', '访问保护', '停止防护或改策略前，进入 Windows 系统安全桌面验证 DreamAV 密码；不问 Windows 账户密码。'],
        ['i-fileprotect', '高级文件保护', '按程序授权指定文件 / 文件夹，细分读取、修改、删除权限；未授权程序（含资源管理器）默认拒绝。'],
        ['i-quarantine', '隔离区与信任区', '报毒文件可隔离与恢复；确认无害的文件可加入信任区，减少重复误报。'],
        ['i-history', '安全时间线与报告', '汇总扫描、防护与处置为时间线与 HTML 报告；勒索诱饵和内存防护守护关键文件。'],
        ['i-sparkle', 'AI 配置助手（可选）', '可选接入外部大模型，用自然语言生成规则与改设置，修改前需你确认；支持联动沙箱分析。'],
      ].map(([icon, name, desc]) => `
        <div class="wizard-feature">
          <span class="wizard-feature-icon">${ICON(icon, 'icon')}</span>
          <div><b>${name}</b><span>${desc}</span></div>
        </div>`).join('');
      const theme = wizardState.theme === 'dark' ? 'dark' : 'light';
      const themeCards = [
        ['light', '白天模式', '明亮清爽，适合白天与办公环境', 'i-sun', true],
        ['dark', '黑夜模式', '低亮度深色界面，夜间使用更舒适', 'i-moon', false],
      ].map(([value, label, desc, icon, isDefault]) => `
        <label class="wizard-theme-card ${theme === value ? 'is-checked' : ''}">
          <input type="radio" name="wizard-theme" value="${value}" ${theme === value ? 'checked' : ''} />
          <span class="wizard-theme-preview is-${value}" aria-hidden="true">
            <span class="wizard-theme-preview-rail"></span>
            <span class="wizard-theme-preview-bar"></span>
            <span class="wizard-theme-preview-card"></span>
          </span>
          <span class="wizard-theme-copy">
            <b>${ICON(icon, 'icon icon-12')}${label}${isDefault ? '<em class="wizard-theme-default">默认</em>' : ''}</b>
            <small>${desc}</small>
          </span>
          <span class="wizard-theme-tick" aria-hidden="true">${ICON('i-check', 'icon icon-12')}</span>
        </label>`).join('');
      body.innerHTML = `
        <div class="wizard-hero">
          <span class="wizard-hero-mark"><svg class="brand-svg" viewBox="0 0 256 256" aria-hidden="true"><use href="#i-brand-mark"/></svg></span>
          <div>
            <p class="wizard-lead">欢迎使用 DreamAV —— 本地扫描与主动防护工具，扫描、判定都在本机完成，不会上传文件。</p>
            <p class="wizard-hero-sub">接下来先选界面主题，再完成 5 项设置：访问保护、网络控制、防护组件、主动防御后端与规则档位、AI 助手（可选）。每一步都能跳过，之后随时能改。</p>
          </div>
        </div>
        <div class="wizard-theme-pick">
          <div class="wizard-theme-head">
            <div>
              <span class="wizard-section-label">界面主题</span>
              <p class="wizard-theme-title">先选一个界面主题</p>
            </div>
            <span class="wizard-theme-note">默认白天模式，之后可在右上角随时切换</span>
          </div>
          <div class="wizard-theme-grid" role="radiogroup" aria-label="界面主题">${themeCards}</div>
        </div>
        <div class="wizard-feature-grid">${features}</div>
        <div class="wizard-agenda">
          <span class="wizard-agenda-title">流程</span>
          <ol>
            <li><b>1</b>界面主题</li>
            <li><b>2</b>访问保护</li>
            <li><b>3</b>网络控制</li>
            <li><b>4</b>防护组件</li>
            <li><b>5</b>主动防御</li>
            <li><b>6</b>AI 助手</li>
            <li><b>7</b>完成与上手</li>
          </ol>
          <span class="wizard-agenda-time">约 3 分钟</span>
        </div>`;
    } else if (step === 1) {
      const enabled = Boolean(accessStatusCache && accessStatusCache.enabled);
      body.innerHTML = enabled ? wizardAccessEnabledBody() : wizardAccessFormBody();
    } else if (step === 2) {
      body.innerHTML = wizardNetworkBody();
    } else if (step === 3) {
      body.innerHTML = wizardDriversBody();
    } else if (step === 4) {
      body.innerHTML = wizardDefenseBody();
    } else if (step === 5) {
      body.innerHTML = wizardAiBody();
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
        if (p1.length < 6) { setWizardError('请设置至少 6 位的 DreamAV 访问密码'); return; }
        if (p1 !== p2) { setWizardError('两次输入的密码不一样'); return; }
        wizardState.busy = true;
        const next = $('#wizard-next');
        if (next) next.disabled = true;
        try {
          const result = await callApi('access_configure', method, p1, true);
          if (!result || !result.ok) throw new Error((result && result.error) || '设置访问保护失败');
          saveAccessToken('');
          accessStatusCache = await callApi('access_status');
          // 刚设置的 DreamAV 密码已由用户本人输入，顺手换取当前会话令牌，
          // 这样向导后面几步（网络策略、主动防御设置）不必反复验证。
          try {
            const verified = await callApi('access_verify_password', p1);
            if (verified && verified.ok && verified.token) saveAccessToken(verified.token);
          } catch { /* 取不到令牌时后续步骤会按需弹出验证 */ }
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
      const picks = wizardState.picks || { block: [], allow: [] };
      const status = state.networkStatus || {};
      const savedPolicy = status.active ? (status.policy || {}) : (status.last_saved_policy || {});
      const activeMode = status.active ? (status.policy?.mode || 'normal') : 'normal';
      const merge = (existing, extra) => {
        const out = [];
        (Array.isArray(existing) ? existing : []).forEach((item) => { if (item && !out.includes(item)) out.push(item); });
        (extra || []).forEach((item) => { if (item && !out.includes(item)) out.push(item); });
        return out;
      };
      const nextPolicy = {
        ...savedPolicy,
        mode,
        block_programs: merge(savedPolicy.block_programs, picks.block),
        allow_programs: merge(savedPolicy.allow_programs, picks.allow),
      };
      const changedMode = mode !== activeMode;
      const hasPicks = picks.block.length > 0 || picks.allow.length > 0;
      if (changedMode || hasPicks) {
        const parts = [];
        if (changedMode) parts.push(`模式「${NET_MODE_LABELS[mode] || mode}」`);
        if (picks.block.length) parts.push(`封禁 ${picks.block.length} 个程序`);
        if (picks.allow.length) parts.push(`放行 ${picks.allow.length} 个程序`);
        const ok = await secureConfirm('应用网络策略',
          `将通过 WFP 应用：${parts.join('、')}。\n新建或重连的远程会话可能被拒绝，确定现在应用？`,
          '应用', true);
        if (!ok) return;
        wizardState.busy = true;
        if ($('#wizard-next')) $('#wizard-next').disabled = true;
        try {
          const result = await callApi('network_control_apply', nextPolicy);
          if (!result || !result.ok) throw new Error((result && result.error) || '应用网络策略失败');
          state.networkStatus = result;
          if (result.policy) fillNetworkForm(result.policy);
        } catch (error) {
          wizardState.busy = false;
          if ($('#wizard-next')) $('#wizard-next').disabled = false;
          setWizardError(error.message || '应用网络策略失败');
          return;
        }
        wizardState.busy = false;
        if ($('#wizard-next')) $('#wizard-next').disabled = false;
      }
    } else if (step === 4) {
      const backend = wizardState.defense.backend || (state.backendInfo && state.backendInfo.backend) || 'wesp';
      const preset = wizardState.defense.preset || (state.backendInfo && state.backendInfo.preset) || 'balanced';
      const presetInfo = defensePresetById(preset);
      if (!await secureConfirm('应用主动防御设置',
        `将保存主动防御后端「${defenseBackendLabel(backend)}」与规则档位「${presetInfo ? presetInfo.label : preset}」，启动主动防御后按此生效。`,
        '保存设置', false)) return;
      wizardState.busy = true;
      if ($('#wizard-next')) $('#wizard-next').disabled = true;
      try {
        const result = await callApi('backend_set', backend, preset);
        if (!result || result.ok === false) throw new Error((result && result.error) || '保存主动防御设置失败');
        const saved = { backend: result.backend || backend, preset: result.preset || preset };
        wizardState.defenseSaved = saved;
        const applied = applyDefensePresetToForm(saved.preset, saved.backend);
        state.defenseFormApplied = applied || state.defenseFormApplied;
        state.backendInfo = {
          ...(state.backendInfo || {}), ok: true,
          backend: saved.backend, preset: saved.preset,
        };
        const backendSelect = $('#backend-select');
        if (backendSelect) {
          backendSelect.value = saved.backend;
          backendSelect.dataset.previous = saved.backend;
        }
        const presetSelect = $('#guard-preset-select');
        if (presetSelect) presetSelect.value = saved.preset;
        if (result.restart_required) toast(result.note || '已保存主动防御设置；请重启主动防御后生效');
      } catch (error) {
        wizardState.busy = false;
        if ($('#wizard-next')) $('#wizard-next').disabled = false;
        if (String(error.message || '').includes('已取消验证')) {
          setWizardError('需要验证 DreamAV 访问密码才能保存主动防御设置；点「下一步」重试并完成验证');
        } else {
          setWizardError(error.message || '保存主动防御设置失败');
        }
        return;
      }
      wizardState.busy = false;
      if ($('#wizard-next')) $('#wizard-next').disabled = false;
    } else if (step === 5) {
      wizardState.busy = true;
      if ($('#wizard-next')) $('#wizard-next').disabled = true;
      try {
        const saved = await saveWizardAiStep();
        if (!saved.ok) {
          wizardState.busy = false;
          if ($('#wizard-next')) $('#wizard-next').disabled = false;
          setWizardError(saved.error || '请检查 API 配置');
          return;
        }
        if (saved.changed) toast(wizardState.ai.enabled ? 'AI 助手配置已保存并启用' : 'AI 助手配置已保存（未启用）');
      } catch (error) {
        wizardState.busy = false;
        if ($('#wizard-next')) $('#wizard-next').disabled = false;
        const message = error.message || '保存 AI 配置失败';
        if (String(message).includes('已取消验证')) {
          setWizardError('需要验证 DreamAV 访问密码才能保存 AI 配置；点「下一步」重试并完成验证');
        } else {
          setWizardError(message);
        }
        return;
      }
      wizardState.busy = false;
      if ($('#wizard-next')) $('#wizard-next').disabled = false;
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
    } else if (wizardState.step === 4) {
      try {
        const info = await callApi('backend_get');
        if (info && info.ok) {
          state.backendInfo = info;
          if (!wizardState.defense.backend) wizardState.defense.backend = info.backend || 'wesp';
          if (!wizardState.defense.preset) wizardState.defense.preset = info.preset || 'balanced';
        }
      } catch { /* 保留已有后端信息 */ }
      try { wizardState.rulesSummary = summarizeGuardRules(await callApi('guard_rules')); } catch { /* 保留已有规则统计 */ }
    } else if (wizardState.step === 5) {
      try {
        const status = await callApi('guard_ai_status');
        if (status) {
          const ai = wizardState.ai;
          const untouched = !ai.saved && !ai.api_key && !ai.testResult && wizardAiSignature(ai) === ai.initialSignature;
          if (untouched) resetWizardAiFromStatus(status);
          else wizardState.aiStatus = status;
        }
      } catch { /* 保留已有 AI 配置快照 */ }
    }
    await renderSetupWizard();
  }

  /* ---------------------------------------------------------------- 界面导览（聚光灯） */
  const UI_TOUR_STEPS = [
    { target: '.rail', placement: 'right', icon: 'i-compass',
      title: '左侧导航：五个一级入口',
      body: '「安全扫描」是主页；「主动防御」管实时防护，「工具箱」收拢隔离区、启动项、网络控制、安全加固与深度分析，「日志与报告」放日志与时间线，「设置与关于」放界面模式、主题、驱动组件以及报告与 AI 配置助手。Alt+1 到 Alt+5 可直接切换。' },
    { target: '#engine-pills', placement: 'bottom', icon: 'i-engines',
      title: '顶部：引擎状态一览',
      body: '这里显示当前可用引擎数量。点一下可以打开工具箱里的引擎详情，查看每个引擎的加载状态和模型文件。' },
    { target: '#security-overview', placement: 'bottom', icon: 'i-shield',
      title: '安全概览：三张卡片看全局',
      body: '主动防御是否开启、上次扫描的时间与结果、历史威胁数量。卡片都可以点击，直接跳到对应页面；专家模式还会显示白签名库规模。' },
    { target: '#modes', placement: 'bottom', icon: 'i-scan',
      title: '选择扫描方式',
      body: '「快速扫描」检查临时目录、启动项、下载与桌面，适合日常；「全盘扫描」检查所有本地磁盘，耗时较长；「自定义扫描」可以精确指定文件或文件夹，并自动切到更深的引擎组合。' },
    { target: '#target-bar', placement: 'bottom', icon: 'i-folder',
      title: '扫描目标与开始按钮',
      body: '这里显示将要扫描的位置：可以添加或移除目标，也支持把文件/文件夹直接拖进窗口。右侧依次是「安全文件」开关（显示或隐藏判为安全的文件）、「引擎/深度」选项和「开始扫描」。' },
    { target: '#results', placement: 'top', icon: 'i-report',
      title: '扫描结果与证据链',
      body: '扫描完成后，每个文件的判定、引擎来源和耗时都会列在表格里。点击任意一行打开详情：可以看到 SHAP 特征解释、YARA 命中、哈希与签名信息，并在那里执行隔离或加入信任区。' },
    { target: '.rail-btn[data-workspace="guard"]', placement: 'right', icon: 'i-shield',
      title: '主动防御：双后端、规则档位与实时处置',
      body: '打开主动防御面板：选择 WESP 或自研驱动 R0 作为后端，切换标准 / 严格 / 仅监控规则档位，管理文件 / 进程 / 注册表规则、勒索诱饵、内存防护与事件处置；可疑事件也会在这里询问你怎么处理。' },
    { target: '.rail-btn[data-workspace="toolbox"]', placement: 'right', icon: 'i-network',
      title: '工具箱：隔离、网络与高级防护都在这里',
      body: '工具箱首页只列出常用工具；点开「防护与隐私」或「深度分析」可找到网络控制、高级文件保护、高级防护中心、安全体验中心、威胁溯源与引擎详情，也可以直接搜索。' },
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

  document.addEventListener('mouseover', (event) => {
    const btn = event.target.closest && event.target.closest('.min-info-btn');
    if (btn) minInfoShow(btn);
  });
  document.addEventListener('mouseout', (event) => {
    const btn = event.target.closest && event.target.closest('.min-info-btn');
    if (btn && !btn.contains(event.relatedTarget)) minInfoHide();
  });
  document.addEventListener('focusin', (event) => {
    const btn = event.target.closest && event.target.closest('.min-info-btn');
    if (btn) minInfoShow(btn);
  });
  document.addEventListener('focusout', (event) => {
    const btn = event.target.closest && event.target.closest('.min-info-btn');
    if (btn) minInfoHide();
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') minInfoHide();
  });
  window.addEventListener('scroll', () => minInfoHide(), true);
  window.addEventListener('resize', () => minInfoHide());

  async function boot() {
    document.documentElement.dataset.ready = 'false';
    const retryConnect = $('#retry-connection');
    if (retryConnect) retryConnect.addEventListener('click', () => location.reload());
    initMinimalHints();
    initTheme();
    initAccessAndNetwork();
    bindEvents();
    bindTraceEvents();
    setOptionsOpen(false);
    bindResultTable();

    let engineError = '';
    const loadingHint = setTimeout(() => {
      $('#backend-status-text').textContent = '正在加载本地模型和规则…';
      $('#foot-status').textContent = '首次加载可能较慢，请稍候，无需重复启动。';
    }, 2500);
    try {
      const status = await callApi('get_status');
      engineError = status?.engine_error || '';
      if (!status || !status.ok) throw new Error((status && status.error) || '本地引擎未就绪');
      applyStatus(status);
    } catch (error) {
      state.connected = false;
      renderEnginePills([], false);
      renderEngineSummary();
      $('#foot-meta').textContent = '';
      $('#engine-detail-btn').disabled = true;
      const reason = engineError ? '本地引擎加载失败' : '本地服务未连接';
      $('#backend-status-text').textContent = reason;
      $('#foot-status').textContent = reason;
      $('#empty-state h3').textContent = reason;
      $('#empty-state p').textContent = error.message || reason;
      if (retryConnect) retryConnect.hidden = false;
      toast(engineError ? '请检查程序是否完整解压，然后重试' : '无法连接本地服务，请通过 DreamAV 启动界面');
    } finally {
      clearTimeout(loadingHint);
    }

    if (state.connected) {
      const prefs = readPrefs();
      const savedMode = prefs && ['quick', 'full', 'custom'].includes(prefs.mode)
        ? prefs.mode : 'quick';
      await setMode(savedMode);
      if (prefs) applySavedPrefs(prefs);
      state.prefsReady = true;
      await loadScanPlans();
      await probeRunningScan();
      updateReportCount();
      // Show the working scan page before any optional component or guard audit.
      refreshOverview().catch(() => {});
      if (!state.status?.user_desktop) maybeShowSetupWizard().catch(() => {});
      setEmptyIdle();
      startGuardAlertMonitor();
      // 后台自动扫描（U 盘插入等）没有经过 startScan，仍要接入界面。
      setInterval(probeRunningScan, 2000);
    } else {
      $('#target-title').textContent = engineError ? '本地引擎加载失败' : '本地服务未连接';
      $('#target-sub').textContent = engineError || '启动 DreamAV 后刷新界面';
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
    if (location.hash === '#trace') openPanel('trace');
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

  window.DreamAVBridge = {
    state, callApi, toast, uiConfirm, secureConfirm, escapeHtml, copyText, hostDropPaths, basename, dirname, humanSize, humanMs, ICON,
    openPanel, closePanel, openWorkspace, openDetail, closeDetail, openTraceDetail, showTraceList, loadTraceList,
    setGuardTab, refreshGuardRules, loadTimeline, loadQuarantine, loadTrust, loadStartup, loadNetwork,
    exportQuarantineCsv, exportTrustCsv, exportNetwork, exportScanData, scanAllStartup,
    addCustomTargets, selectedHashes, updateSelectionUI, updateSummary, applyResultFilter,
    renderReportOutput,
    loadScanPlans, applyScanSpec, applyPlanById, saveCurrentScanPlan, loadSchedule,
  };
  window.__dreamavOpenWorkspace = (name) => openWorkspace(name);
  window.__dreamavOpenPanel = (name) => openPanel(name);
  window.__dreamavOpenGuardTab = (tab) => { openPanel('guard'); setGuardTab(tab); };
  window.__dreamavCurrentPanel = () => state.panel;
  boot().catch(() => {
    document.documentElement.dataset.bootError = 'initialization';
    const retry = $('#retry-connection');
    if (retry) { retry.hidden = false; retry.onclick = () => location.reload(); }
    const status = $('#foot-status');
    if (status) status.textContent = '界面初始化失败，请重试或重新完整解压程序。';
  });
})();
