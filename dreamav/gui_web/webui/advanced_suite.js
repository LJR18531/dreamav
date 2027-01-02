/* DreamAV · 高级防护中心前端
 * 能力：软件安装拦截、驱动控制、程序执行控制、敏感数据防护、零信任勒索、
 * 智能日志（含取消自动拦截）、密码保护策略、爆破询问、流量内容抓取、三类抓包工具、
 * 加密流量/后量子证书、Web 排除项编辑与合并、高启发范围、0 日行为链、NPU 加速、
 * 可选外部引擎、密码管理器、身份泄漏监控、隐私清理、浏览器插件管理、多语言、内存自适应优化。
 * 只调用本地 API：advanced_status / advanced_query / advanced_action / i18n_bundle。
 */
(() => {
  'use strict';

  const Bridge = window.DreamAVBridge;
  if (!Bridge) {
    console.error('[DreamAV] DreamAVBridge 未就绪，高级防护中心未加载');
    return;
  }
  const { callApi, toast, secureConfirm } = Bridge;
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (v) => String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const api = async (name, ...args) => {
    try { return await callApi(name, ...args); }
    catch (e) { return { ok: false, error: (e && e.message) || String(e) }; }
  };
  const query = (domain, action = 'status', payload = {}) => api('advanced_query', domain, action, payload);
  const action = (domain, act, payload = {}) => api('advanced_action', domain, act, payload);
  const val = (id) => { const el = document.getElementById(id); return el ? String(el.value || '').trim() : ''; };
  const checked = (id) => Boolean(document.getElementById(id)?.checked);
  const num = (id, fallback = 0) => { const n = Number(val(id)); return Number.isFinite(n) ? n : fallback; };
  const lines = (id) => val(id).split(/[\n;]+/).map((x) => x.trim()).filter(Boolean);
  const csv = (id) => val(id).split(/[,;\n]+/).map((x) => x.trim()).filter(Boolean);
  const fmtTime = (ts) => {
    const n = Number(ts);
    if (!Number.isFinite(n) || n <= 0) return '—';
    return new Date(n * 1000).toLocaleString('zh-CN', { hour12: false });
  };
  const pretty = (obj) => { try { return JSON.stringify(obj, null, 2); } catch { return String(obj); } };
  const pill = (id, text, tone = '') => {
    const el = document.getElementById(id) || document.getElementById(`adv-pill-${id}`);
    if (!el) return;
    el.textContent = text;
    if (tone) el.dataset.tone = tone; else delete el.dataset.tone;
  };
  const setPre = (id, obj) => { const el = document.getElementById(id); if (el) el.textContent = typeof obj === 'string' ? obj : pretty(obj); };
  const showResult = (res, okMsg, failMsg = '操作失败') => {
    if (res && res.ok) { if (okMsg) toast(okMsg); return true; }
    toast(`${failMsg}：${(res && res.error) || '未知错误'}`);
    return false;
  };

  /* 自动处理 / 安装白名单规则编辑器：带搜索表格与备注列，替代 window.prompt。 */
  function ruleRowHtml(mainHtml, noteHtml, actionsHtml) {
    return `<div class="adv-rule-row"><div class="adv-rule-main">${mainHtml}</div>`
      + `<div class="adv-rule-note">${noteHtml || '<span class="adv-muted">未填写备注</span>'}</div>`
      + `<div class="adv-rule-actions">${actionsHtml || ''}</div></div>`;
  }

  function openRuleEditor({ title, subtitle = '', fields = [], saveText = '保存修改', onSave }) {
    return new Promise((resolve) => {
      const overlay = document.createElement('div');
      overlay.className = 'adv-modal-backdrop';
      const fieldHtml = fields.map((f) => {
        const id = `adv-modal-${f.name}`;
        const value = f.value == null ? '' : String(f.value);
        if (f.type === 'select') {
          const options = (f.options || []).map((opt) => {
            const ov = typeof opt === 'string' ? opt : opt.value;
            const ol = typeof opt === 'string' ? opt : opt.label;
            return `<option value="${esc(ov)}"${String(ov) === value ? ' selected' : ''}>${esc(ol)}</option>`;
          }).join('');
          return `<label class="adv-modal-field" for="${esc(id)}"><span>${esc(f.label || f.name)}</span>`
            + `<select class="select enh-mini-select" id="${esc(id)}" name="${esc(f.name)}">${options}</select></label>`;
        }
        if (f.type === 'textarea') {
          return `<label class="adv-modal-field" for="${esc(id)}"><span>${esc(f.label || f.name)}</span>`
            + `<textarea class="adv-textarea" id="${esc(id)}" name="${esc(f.name)}" rows="3" placeholder="${esc(f.placeholder || '')}" maxlength="${Number(f.maxLength) || 300}">${esc(value)}</textarea></label>`;
        }
        return `<label class="adv-modal-field" for="${esc(id)}"><span>${esc(f.label || f.name)}</span>`
          + `<input class="enh-input" id="${esc(id)}" name="${esc(f.name)}" type="${esc(f.type || 'text')}" value="${esc(value)}" placeholder="${esc(f.placeholder || '')}" maxlength="${Number(f.maxLength) || 512}" autocomplete="off" spellcheck="false" /></label>`;
      }).join('');
      overlay.innerHTML = `<form class="adv-modal" role="dialog" aria-modal="true" aria-label="${esc(title || '编辑规则')}">`
        + '<div class="adv-modal-head"><div>'
        + `<div class="enh-card-title">${esc(title || '编辑规则')}</div>`
        + (subtitle ? `<div class="enh-card-sub">${esc(subtitle)}</div>` : '')
        + '</div><button class="icon-btn adv-modal-close" type="button" aria-label="关闭">×</button></div>'
        + `<div class="adv-modal-body">${fieldHtml}</div>`
        + '<div class="adv-modal-error" role="alert" hidden></div>'
        + '<div class="adv-modal-foot">'
        + `<button class="btn btn-sm btn-secondary" type="button" data-adv-modal-cancel>取消</button>`
        + `<button class="btn btn-sm btn-primary" type="submit">${esc(saveText)}</button>`
        + '</div></form>';
      const form = overlay.querySelector('form');
      const errorBox = overlay.querySelector('.adv-modal-error');
      const submitBtn = overlay.querySelector('button[type="submit"]');
      const onKey = (ev) => {
        if (ev.key === 'Escape') { ev.preventDefault(); ev.stopPropagation(); close(null); }
      };
      let closed = false;
      function close(result) {
        if (closed) return;
        closed = true;
        document.removeEventListener('keydown', onKey, true);
        overlay.remove();
        resolve(result);
      }
      document.addEventListener('keydown', onKey, true);
      overlay.addEventListener('mousedown', (ev) => { if (ev.target === overlay) close(null); });
      overlay.querySelector('.adv-modal-close')?.addEventListener('click', () => close(null));
      overlay.querySelector('[data-adv-modal-cancel]')?.addEventListener('click', () => close(null));
      form.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const values = {};
        fields.forEach((f) => {
          const el = form.querySelector(`[name="${f.name}"]`);
          values[f.name] = el ? String(el.value || '').trim() : '';
        });
        errorBox.hidden = true;
        submitBtn.disabled = true;
        try {
          const ok = await onSave(values);
          if (ok) close(true);
          else {
            errorBox.textContent = '保存失败，请检查填写内容后重试。';
            errorBox.hidden = false;
          }
        } catch (error) {
          errorBox.textContent = `保存失败：${(error && error.message) || String(error)}`;
          errorBox.hidden = false;
        } finally {
          submitBtn.disabled = false;
        }
      });
      document.body.appendChild(overlay);
      overlay.querySelector('input, select, textarea')?.focus();
      overlay.querySelector('input, textarea')?.select?.();
    });
  }

  let built = false;
  let busy = false;
  let installState = null;
  let installSearch = '';
  let execState = null;
  let localeBundle = null;
  let cleanerItems = [];
  let lastExtensions = [];
  let lastIdentity = null;

  /* ============================================================ 卡片骨架 */
  /* 卡片按用途分配到「设置 → 高级设置」下对应的折叠组容器（id 见 index.html）；
     界面语言卡在「设置 → 软件设置」里。 */
  const CARD_GROUPS = [
    ['adv-group-programs', ['install', 'exec', 'driver', 'zerotrust']],
    ['adv-group-account', ['sensitive', 'pwdguard', 'brute', 'passwords', 'identity']],
    ['adv-group-network', ['traffic', 'capture', 'encrypted', 'web']],
    ['adv-group-guard', ['zeroday']],
    ['adv-group-engine', ['accel', 'memory']],
    ['adv-group-engines', ['heuristic', 'oem']],
    ['adv-group-privacy', ['cleaner', 'extensions', 'logs']],
    ['adv-group-software', ['i18n']],
  ];
  const CARDS = [
    ['install', 'adv.card.install', '软件安装拦截', '安装包/UAC 继承/安装白名单/拒绝后删除安装包/捆绑拓扑'],
    ['driver', 'adv.card.driver', '驱动控制', '驱动版本匹配、例外、首次加载未知签名驱动审计与确认'],
    ['exec', 'adv.card.exec', '程序执行控制', '允许/阻止/仅审计规则、备注检索与文件解除占用 30 秒临时规则'],
    ['sensitive', 'adv.card.sensitive', '敏感数据防护', 'Cookies、聊天缓存、截屏、内部录音、剪贴板、位置访问权限'],
    ['zerotrust', 'adv.card.zerotrust', '零信任勒索防护', '无签名程序改写受保护文档默认询问/阻止；隔离区外部访问拦截'],
    ['logs', 'adv.card.logs', '智能安全日志', '按应用/PID/地址检索、重复联网日志合并、一键取消自动拦截'],
    ['pwdguard', 'adv.card.password', '密码保护策略', '退出/隔离区/设置/规则/信任/高风险操作密码保护；卸载必须密码'],
    ['brute', 'adv.card.brute', '爆破防护询问', '爆破处置“询问我”：待处理询问、永久黑名单/永久信任'],
    ['traffic', 'adv.card.traffic', '流量内容抓取', 'HTTP 内容解析、凭据外泄/Cookie 外传/DNS 隧道/明文认证风险标记'],
    ['capture', 'adv.card.capture', '极简抓包工具', '性能与冻结进程、隐私行为、网络通信三类傻瓜式抓包报告'],
    ['encrypted', 'adv.card.tls', '加密流量与后量子证书', 'TLS ClientHello/SNI 解析、后量子算法识别、解析异常自动白名单'],
    ['web', 'adv.card.web', 'Web 扫描与排除项', '排除项编辑/同后缀合并、网址白名单、HTTPS 端口、受信任程序、弹窗开关、内容分类'],
    ['heuristic', 'adv.card.heuristic', '高启发扫描范围', 'U 盘/下载/Web 三处高启发默认全部不勾选；压缩包命中只记录不隔离'],
    ['zeroday', 'adv.card.zeroday', '0 日与自动化攻击防护', '短时批量操作与多阶段攻击链观测告警（仅建议隔离进程）'],
    ['accel', 'adv.card.accel', 'NPU / 推理加速', 'ONNX Runtime NPU/DirectML Provider 选择与 CPU 自动回退'],
    ['memory', 'adv.card.memory', '内存自适应优化', '按 Windows 版本与物理内存预分级，再随实时负载动态调整缓存预算、扫描并发与工作集回收'],
    ['oem', 'adv.card.oem', '可选外部引擎', '两个通用 OEM 外部引擎槽位（本地子进程 JSON 协议，默认不启用）'],
    ['passwords', 'adv.card.passwords', '密码管理器', 'scrypt + AES-256-GCM 加密密码库；锁定、生成、查看、删除'],
    ['identity', 'adv.card.identity', '身份泄漏监控', '邮箱 SHA-1 前 5 位 k-匿名查询；默认离线，只比对本地泄漏指纹'],
    ['cleaner', 'adv.card.cleaner', '隐私清理', '清理缓存/临时/崩溃转储；Cookie、登录数据、历史、书签永不进入清理列表'],
    ['extensions', 'adv.card.extensions', '浏览器插件管理', '扫描 Chromium/Firefox 插件权限风险；卸载为移动到可回退隔离目录'],
    ['i18n', 'adv.card.i18n', '界面语言', '简体中文 / 繁體中文 / English / Deutsch / Português / 日本語 / Español'],
  ];

  function cardShell(key, titleKey, titleFallback, sub) {
    return `<div class="panel-card adv-card" id="adv-card-${key}" data-domain="${key}">
      <div class="enh-card-head"><div><div class="enh-card-title" data-i18n="${titleKey}">${esc(titleFallback)}</div>
      <div class="enh-card-sub">${esc(sub)}</div></div><span class="enh-pill" id="adv-pill-${key}">—</span></div>
      <div id="adv-body-${key}"></div></div>`;
  }

  function buildCards() {
    if (built) return;
    const bodies = {
      install: `
        <div class="adv-checks">
          <label class="enh-switch"><input type="checkbox" id="ip-enabled" /><span class="enh-switch-track"></span><span class="enh-switch-text">启用软件安装拦截</span></label>
          <label class="enh-switch"><input type="checkbox" id="ip-notify-only" /><span class="enh-switch-track"></span><span class="enh-switch-text">仅提示模式</span></label>
          <label class="enh-switch"><input type="checkbox" id="ip-uac-inherit" /><span class="enh-switch-track"></span><span class="enh-switch-text">UAC 授权继承 8 小时</span></label>
          <label class="enh-switch"><input type="checkbox" id="ip-del-on-reject" /><span class="enh-switch-track"></span><span class="enh-switch-text">拒绝时删除安装包</span></label>
          <button class="btn btn-sm btn-primary" type="button" id="ip-save">保存安装拦截设置</button>
        </div>
        <div class="adv-row"><select class="select enh-mini-select" id="ip-wl-kind"><option value="process">发起程序</option><option value="name">安装包名</option><option value="hash">SHA-256</option><option value="signature">签名</option><option value="publisher">发布者</option></select>
          <input class="enh-input" id="ip-wl-value" placeholder="白名单值（支持 * 通配）" /><input class="enh-input" id="ip-wl-note" placeholder="备注" style="max-width:180px" /><button class="btn btn-sm btn-secondary" type="button" id="ip-wl-add">添加安装白名单</button></div>
        <div class="adv-item-main adv-muted">待处理安装询问</div><div class="enh-list enh-compact" id="ip-pending"><div class="enh-empty">暂无待处理</div></div>
        <div class="adv-item-main adv-muted">安装白名单（自动处理规则）</div>
        <div class="adv-row"><input class="enh-input" id="ip-wl-search" type="search" placeholder="搜索自动处理规则：发起程序 / 安装包 / 哈希 / 签名 / 备注" autocomplete="off" spellcheck="false" /><button class="btn btn-sm btn-secondary" type="button" id="ip-wl-search-clear">清空搜索</button><span class="adv-muted" id="ip-wl-count">—</span></div>
        <div class="adv-rule-table" id="ip-wl-list"><div class="enh-empty">暂无白名单</div></div>
        <div class="adv-item-main adv-muted">近期安装事件</div><div class="enh-list enh-compact" id="ip-events"><div class="enh-empty">暂无记录</div></div>
        <div class="adv-item-main adv-muted">捆绑安装拓扑（主程序 → 捆绑/衍生程序 → 行为时间线）</div>
        <div class="enh-list enh-compact" id="ip-topology"><div class="enh-empty">暂无安装拓扑</div></div>`,
      driver: `
        <div class="adv-checks">
          <label class="enh-switch"><input type="checkbox" id="dr-enabled" /><span class="enh-switch-track"></span><span class="enh-switch-text">启用驱动控制</span></label>
          <label class="enh-inline-field"><span>未知驱动动作</span><select class="select enh-mini-select" id="dr-unknown"><option value="notify">仅提示</option><option value="ask">询问</option><option value="block">阻止</option><option value="allow">允许</option></select></label>
          <button class="btn btn-sm btn-primary" type="button" id="dr-save">保存驱动设置</button>
        </div>
        <div class="adv-row"><input class="enh-input" id="dr-ex-value" placeholder="例外路径/签名/发布者/哈希" /><select class="select enh-mini-select" id="dr-ex-type"><option value="path">路径</option><option value="signature">签名</option><option value="publisher">发布者</option><option value="hash">SHA-256</option></select>
          <select class="select enh-mini-select" id="dr-ex-op"><option value="">任意版本</option><option value="=">=</option><option value=">=">≥</option><option value="<=">≤</option><option value=">">&gt;</option><option value="<">&lt;</option><option value="!=">≠</option></select>
          <input class="enh-input" id="dr-ex-ver" placeholder="版本如 2.1.0" style="max-width:120px" /><button class="btn btn-sm btn-secondary" type="button" id="dr-ex-add">添加例外</button></div>
        <div class="adv-item-main adv-muted">驱动例外</div><div class="enh-list enh-compact" id="dr-ex-list"><div class="enh-empty">暂无例外</div></div>
        <div class="adv-item-main adv-muted">首次加载的未知驱动</div><div class="enh-list enh-compact" id="dr-first-list"><div class="enh-empty">暂无记录</div></div>`,
      exec: `
        <div class="adv-row"><input class="enh-input" id="ex-search" placeholder="按名称/匹配内容/备注搜索规则" /><button class="btn btn-sm btn-secondary" type="button" id="ex-search-btn">搜索</button></div>
        <div class="adv-row"><input class="enh-input" id="ex-name" placeholder="规则名称" /><select class="select enh-mini-select" id="ex-type"><option value="path">路径</option><option value="name">程序名</option><option value="sha256">SHA-256</option><option value="signature">签名</option></select>
          <select class="select enh-mini-select" id="ex-action"><option value="block">阻止</option><option value="allow">允许</option><option value="audit">仅审计</option></select></div>
        <div class="adv-row"><input class="enh-input" id="ex-pattern" placeholder="匹配内容（路径支持 * 通配）" /><input class="enh-input" id="ex-note" placeholder="备注" style="max-width:200px" /><button class="btn btn-sm btn-primary" type="button" id="ex-add">添加执行控制规则</button></div>
        <div class="enh-list enh-compact" id="ex-list"><div class="enh-empty">暂无规则</div></div>
        <div class="adv-item-main adv-muted">文件解除占用后的 30 秒临时规则（Guard 真实消费）</div>
        <div class="enh-list enh-compact" id="ex-temp"><div class="enh-empty">暂无临时规则</div></div>
        <div class="adv-row"><button class="btn btn-sm btn-ghost" type="button" id="ex-clear-temp">清除全部临时规则</button></div>`,
      sensitive: `
        <div class="adv-item-main adv-muted">默认权限模式（允许 / 询问 / 拦截 / 仅提示）</div>
        <div class="adv-grid-2" id="sen-modes"></div>
        <div class="adv-row"><button class="btn btn-sm btn-primary" type="button" id="sen-save">保存默认权限</button></div>
        <div class="adv-row"><select class="select enh-mini-select" id="sen-kind"><option value="cookies">Cookies</option><option value="chat_data">聊天工具缓存</option><option value="screen">截屏/屏幕录制</option><option value="audio_capture">内部录音</option><option value="clipboard">剪贴板</option><option value="location">位置</option></select>
          <input class="enh-input" id="sen-process" placeholder="进程名/路径或 *" /><select class="select enh-mini-select" id="sen-action"><option value="ask">询问</option><option value="allow">允许</option><option value="block">拦截</option><option value="notify">仅提示</option></select>
          <input class="enh-input" id="sen-note" placeholder="备注" style="max-width:150px" /><button class="btn btn-sm btn-secondary" type="button" id="sen-add">添加权限规则</button></div>
        <div class="enh-list enh-compact" id="sen-list"><div class="enh-empty">暂无自定义规则</div></div>
        <div class="adv-row"><input class="enh-input" id="sen-test-kind" placeholder="类型如 cookies" /><input class="enh-input" id="sen-test-proc" placeholder="进程路径" /><button class="btn btn-sm btn-secondary" type="button" id="sen-test">检测访问</button></div>
        <pre class="adv-pre" id="sen-result">—</pre>`,
      zerotrust: `
        <div class="adv-checks">
          <label class="enh-switch"><input type="checkbox" id="zt-enabled" /><span class="enh-switch-track"></span><span class="enh-switch-text">启用零信任勒索防护</span></label>
          <label class="enh-inline-field"><span>无签名程序改写动作</span><select class="select enh-mini-select" id="zt-mode"><option value="ask">询问</option><option value="block">阻止</option><option value="notify">仅提示</option><option value="allow">允许</option></select></label>
          <button class="btn btn-sm btn-primary" type="button" id="zt-save">保存零信任设置</button>
        </div>
        <div class="adv-row"><input class="enh-input" id="zt-ext" placeholder="受保护扩展名（空格/逗号分隔），留空保持默认" /><button class="btn btn-sm btn-secondary" type="button" id="zt-ext-save">保存扩展名</button></div>
        <div class="adv-row"><input class="enh-input" id="zt-proc" placeholder="测试进程路径" /><input class="enh-input" id="zt-target" placeholder="目标受保护文件路径，如 C:\\Docs\\a.docx" /><button class="btn btn-sm btn-secondary" type="button" id="zt-test">检测零信任写入</button></div>
        <pre class="adv-pre" id="zt-result">—</pre>
        <div class="adv-muted">隔离区外部访问：外部程序读取、复制或解密隔离区文件时返回 block；由隔离区与主动防御联动消费。</div>`,
      logs: `
        <div class="adv-row sys-events-row">
          <label class="enh-switch"><input type="checkbox" id="se-enabled" /><span class="enh-switch-track"></span><span class="enh-switch-text">记录系统事件日志</span></label>
          <label class="sys-events-check"><input type="checkbox" id="se-process" />进程创建</label>
          <label class="sys-events-check"><input type="checkbox" id="se-driver" />驱动加载（仅审计）</label>
          <label class="sys-events-check"><input type="checkbox" id="se-firewall" />Windows 防火墙变更</label>
          <button class="btn btn-sm btn-primary" type="button" id="se-save">保存系统事件设置</button>
          <span class="adv-muted" id="se-status">—</span>
        </div>
        <div class="adv-row"><input class="enh-input" id="lg-query" placeholder="关键词（详情/路径/规则）" /><input class="enh-input" id="lg-app" placeholder="应用名" style="max-width:150px" /><input class="enh-input" id="lg-pid" placeholder="PID" style="max-width:90px" /><input class="enh-input" id="lg-address" placeholder="远端地址" style="max-width:150px" />
          <select class="select enh-mini-select" id="lg-kind"><option value="">全部类型</option><option value="network">network</option><option value="process">process</option><option value="file">file</option><option value="registry">registry</option><option value="driver">driver</option><option value="install">install</option><option value="system">system</option><option value="firewall">firewall</option></select>
          <button class="btn btn-sm btn-primary" type="button" id="lg-search">检索</button><button class="btn btn-sm btn-secondary" type="button" id="lg-compact">压缩重复联网日志</button></div>
        <div class="adv-muted" id="lg-stats">—</div>
        <div class="enh-list enh-compact" id="lg-list"><div class="enh-empty">点击检索查看安全日志</div></div>`,
      pwdguard: `
        <div class="adv-muted" id="pg-uninstall">卸载要求：读取中…</div>
        <div class="adv-grid-2" id="pg-options"></div>
        <div class="adv-row"><input class="enh-input" id="pg-password" type="password" placeholder="修改需验证 DreamAV 访问密码" /><button class="btn btn-sm btn-primary" type="button" id="pg-save">保存密码保护策略</button></div>
        <pre class="adv-pre" id="pg-result">—</pre>`,
      brute: `
        <div class="adv-row"><label class="enh-inline-field"><span>爆破攻击处置</span><select class="select enh-mini-select" id="br-action"><option value="block">自动阻止</option><option value="ask">询问我</option></select></label>
          <button class="btn btn-sm btn-primary" type="button" id="br-save">保存爆破处置</button>
          <input class="enh-input" id="br-trusted" placeholder="添加永久信任 IP" style="max-width:180px" /><button class="btn btn-sm btn-secondary" type="button" id="br-trusted-add">添加信任</button></div>
        <div class="adv-item-main adv-muted">待处理询问（阻止→永久黑名单；放行→永久信任）</div><div class="enh-list enh-compact" id="br-pending"><div class="enh-empty">暂无待处理询问</div></div>
        <div class="adv-muted" id="br-lists">—</div>`,
      traffic: `
        <div class="adv-checks">
          <label class="enh-switch"><input type="checkbox" id="tr-enabled" /><span class="enh-switch-track"></span><span class="enh-switch-text">启用流量内容抓取</span></label>
          <label class="enh-switch"><input type="checkbox" id="tr-body" /><span class="enh-switch-track"></span><span class="enh-switch-text">抓取正文（截断保存）</span></label>
          <button class="btn btn-sm btn-primary" type="button" id="tr-save">保存流量设置</button><button class="btn btn-sm btn-ghost" type="button" id="tr-clear">清空抓包</button>
        </div>
        <textarea class="adv-textarea" id="tr-raw" placeholder="粘贴 HTTP 请求/响应原文进行内容分析，例如：POST http://example.test/login HTTP/1.1&#10;Host: example.test&#10;Cookie: sid=abc&#10;&#10;username=a&password=b"></textarea>
        <div class="adv-row"><select class="select enh-mini-select" id="tr-direction"><option value="outbound">出站</option><option value="inbound">入站</option></select><button class="btn btn-sm btn-primary" type="button" id="tr-ingest">解析并分析内容</button>
          <input class="enh-input" id="tr-host" placeholder="按主机筛选" /><input class="enh-input" id="tr-flag" placeholder="按标记筛选，如 credential_exposure" style="max-width:180px" /><button class="btn btn-sm btn-secondary" type="button" id="tr-query">查询抓包</button></div>
        <div class="enh-list enh-compact" id="tr-list"><div class="enh-empty">暂无流量内容</div></div>`,
      capture: `
        <div class="adv-row"><button class="btn btn-sm btn-primary" type="button" data-profile="performance">性能与冻结进程抓包</button>
          <button class="btn btn-sm btn-primary" type="button" data-profile="privacy">隐私行为抓包</button>
          <button class="btn btn-sm btn-primary" type="button" data-profile="network">网络通信抓包</button></div>
        <div class="adv-muted" id="cp-meta">点击任一工具生成诊断报告，无需安装第三方抓包软件。</div>
        <pre class="adv-pre" id="cp-result">—</pre>`,
      encrypted: `
        <div class="adv-checks">
          <label class="enh-switch"><input type="checkbox" id="en-enabled" /><span class="enh-switch-track"></span><span class="enh-switch-text">启用加密流量检测</span></label>
          <label class="enh-switch"><input type="checkbox" id="en-auto" /><span class="enh-switch-track"></span><span class="enh-switch-text">解析连续异常自动加入白名单</span></label>
          <input class="enh-input" id="en-threshold" type="number" min="1" max="100" placeholder="异常阈值" style="max-width:100px" /><input class="enh-input" id="en-window" type="number" min="10" max="3600" placeholder="窗口秒" style="max-width:100px" />
          <button class="btn btn-sm btn-primary" type="button" id="en-save">保存加密流量设置</button>
        </div>
        <div class="adv-row"><input class="enh-input" id="en-wl-domain" placeholder="手动白名单域名，如 *.example.com" /><button class="btn btn-sm btn-secondary" type="button" id="en-wl-add">添加扫描白名单</button></div>
        <div class="enh-list enh-compact" id="en-wl-list"><div class="enh-empty">暂无白名单</div></div>
        <div class="adv-row"><input class="enh-input" id="en-cert-domain" placeholder="域名如 example.com" /><input class="enh-input" id="en-cert-hex" placeholder="证书 DER 十六进制（可选）" /><button class="btn btn-sm btn-secondary" type="button" id="en-cert-test">解析并识别后量子证书</button></div>
        <div class="adv-row"><textarea class="enh-input" id="en-cert-pem" rows="2" placeholder="或粘贴 PEM 证书（-----BEGIN CERTIFICATE-----）" style="flex:1;min-height:42px"></textarea></div>
        <div class="adv-row"><span class="adv-muted" id="en-pq-status">后量子后端：检测中…</span><button class="btn btn-sm btn-secondary" type="button" id="en-pq-check">刷新 Rust/后量子状态</button><button class="btn btn-sm btn-secondary" type="button" id="en-pq-sign">生成 ML-DSA-65 自签证书</button><button class="btn btn-sm btn-secondary" type="button" id="en-pq-selftest">运行后量子自检</button></div>
        <div class="adv-row"><span class="adv-muted" id="en-proxy-status">TLS 解密代理：检测中…</span><button class="btn btn-sm btn-secondary" type="button" id="en-proxy-refresh">刷新</button><button class="btn btn-sm btn-primary" type="button" id="en-proxy-start">启动解密代理</button><button class="btn btn-sm btn-secondary" type="button" id="en-proxy-stop">停止</button></div>
        <pre class="adv-pre" id="en-proxy-result">—</pre>
        <pre class="adv-pre" id="en-result">—</pre>`,
      web: `
        <div class="adv-checks">
          <label class="enh-switch"><input type="checkbox" id="wb-popup" /><span class="enh-switch-track"></span><span class="enh-switch-text">恶意网址拦截时弹窗提示</span></label>
          <label class="enh-inline-field"><span>HTTPS 扫描端口</span><input class="enh-input" id="wb-ports" placeholder="443,8443" style="max-width:140px" /></label>
          <button class="btn btn-sm btn-primary" type="button" id="wb-save">保存 Web 设置</button>
        </div>
        <div class="adv-row"><input class="enh-input" id="wb-trusted" placeholder="受信任不扫描进程（逗号分隔），如 msedge.exe, chrome.exe" /><button class="btn btn-sm btn-secondary" type="button" id="wb-trusted-save">保存受信任进程</button></div>
        <div class="adv-checks" id="wb-cats"></div>
        <div class="adv-row"><button class="btn btn-sm btn-secondary" type="button" id="wb-cats-save">保存内容拦截分类</button></div>
        <div class="adv-item-main adv-muted">Web 扫描排除项（可编辑 / 删除 / 合并同后缀随机前缀）</div>
        <div class="adv-row"><input class="enh-input" id="wb-ex-pattern" placeholder="排除项，如 *.dp.example.io 或 https://a.test/*" /><select class="select enh-mini-select" id="wb-ex-kind"><option value="domain">域名</option><option value="url">URL</option></select><input class="enh-input" id="wb-ex-note" placeholder="备注" style="max-width:160px" /><button class="btn btn-sm btn-primary" type="button" id="wb-ex-add">添加排除项</button></div>
        <div class="adv-row"><input class="enh-input" id="wb-merge-suffix" placeholder="合并后缀，如 dp.cleanip.io（随机前缀自动并成 *.dp.cleanip.io）" /><button class="btn btn-sm btn-secondary" type="button" id="wb-merge-btn">合并同后缀</button></div>
        <div class="enh-list enh-compact" id="wb-ex-list"><div class="enh-empty">暂无 Web 排除项</div></div>
        <div class="adv-row"><input class="enh-input" id="wb-wl-pattern" placeholder="网址白名单，如 https://trusted.example/*" /><select class="select enh-mini-select" id="wb-wl-kind"><option value="url">URL</option><option value="domain">域名</option></select><button class="btn btn-sm btn-secondary" type="button" id="wb-wl-add">添加网址白名单</button></div>
        <div class="enh-list enh-compact" id="wb-wl-list"><div class="enh-empty">暂无网址白名单</div></div>
        <div class="adv-row"><input class="enh-input" id="wb-test-url" placeholder="测试网址" /><input class="enh-input" id="wb-test-proc" placeholder="调用进程（可选）" style="max-width:180px" /><button class="btn btn-sm btn-secondary" type="button" id="wb-test">评估网址与内容</button></div>
        <pre class="adv-pre" id="wb-result">—</pre>`,
      heuristic: `
        <div class="adv-checks">
          <label class="enh-switch"><input type="checkbox" id="hh-usb" /><span class="enh-switch-track"></span><span class="enh-switch-text">U 盘/外置存储高启发扫描</span></label>
          <label class="enh-switch"><input type="checkbox" id="hh-download" /><span class="enh-switch-track"></span><span class="enh-switch-text">下载文件高启发扫描</span></label>
          <label class="enh-switch"><input type="checkbox" id="hh-web" /><span class="enh-switch-track"></span><span class="enh-switch-text">Web 下载高启发扫描</span></label>
          <button class="btn btn-sm btn-primary" type="button" id="hh-save">保存高启发范围</button>
        </div>
        <div class="adv-muted">默认全部不勾选；压缩包开启后命中恶意只记录、不隔离。</div>
        <div class="adv-row"><select class="select enh-mini-select" id="hh-source"><option value="usb">U 盘</option><option value="download">下载</option><option value="web">Web</option></select><input class="enh-input" id="hh-file" placeholder="文件名，如 setup.exe" /><label class="enh-switch"><input type="checkbox" id="hh-signed" /><span class="enh-switch-track"></span><span class="enh-switch-text">有效签名</span></label><button class="btn btn-sm btn-secondary" type="button" id="hh-test">判定扫描级别</button></div>
        <pre class="adv-pre" id="hh-result">—</pre>`,
      zeroday: `
        <div class="adv-checks">
          <label class="enh-switch"><input type="checkbox" id="zd-enabled" /><span class="enh-switch-track"></span><span class="enh-switch-text">启用 0 日/自动化攻击行为链防护</span></label>
          <label class="enh-inline-field"><span>爆发窗口秒</span><input class="enh-input" id="zd-burst-window" type="number" min="1" max="300" style="max-width:90px" /></label>
          <label class="enh-inline-field"><span>事件阈值</span><input class="enh-input" id="zd-burst-threshold" type="number" min="2" max="200" style="max-width:90px" /></label>
          <label class="enh-inline-field"><span>攻击链窗口秒</span><input class="enh-input" id="zd-chain-window" type="number" min="10" max="3600" style="max-width:100px" /></label>
          <button class="btn btn-sm btn-primary" type="button" id="zd-save">保存 0 日防护设置</button><button class="btn btn-sm btn-ghost" type="button" id="zd-clear">清空告警</button>
        </div>
        <div class="adv-muted" id="zd-stats">—</div>
        <div class="enh-list enh-compact" id="zd-alerts"><div class="enh-empty">暂无自动化攻击告警</div></div>`,
      accel: `
        <div class="adv-row"><label class="enh-inline-field"><span>推理加速偏好</span><select class="select enh-mini-select" id="ac-pref"><option value="cpu">仅 CPU（最低占用）</option><option value="auto">自动优先 NPU（失败回退 CPU）</option><option value="npu">NPU 优先（失败回退 CPU）</option></select></label></div>
        <div class="adv-row"><button class="btn btn-sm btn-primary" type="button" id="ac-save">保存加速设置</button><button class="btn btn-sm btn-secondary" type="button" id="ac-test">检测 NPU 推理</button><span class="adv-muted" id="ac-runtime">运行时待检测</span></div>
        <div class="adv-muted" id="ac-hardware">硬件探测中…</div>
        <pre class="adv-pre" id="ac-result">—</pre>`,
      memory: `
        <div class="adv-checks">
          <label class="enh-switch"><input type="checkbox" id="mem-enabled" /><span class="enh-switch-track"></span><span class="enh-switch-text">启用自适应内存优化</span></label>
          <label class="enh-switch"><input type="checkbox" id="mem-auto-trim" /><span class="enh-switch-track"></span><span class="enh-switch-text">超过动态阈值时回收自身工作集</span></label>
          <label class="enh-switch"><input type="checkbox" id="mem-gc" /><span class="enh-switch-track"></span><span class="enh-switch-text">回收后轻量 GC</span></label>
          <label class="enh-inline-field"><span>内存分级</span><select class="select enh-mini-select" id="mem-tier"><option value="auto">自动（按系统版本与内存容量）</option><option value="heavy">重度守护（小内存优先）</option><option value="medium">动态均衡</option><option value="light">性能优先（大内存）</option></select></label>
          <label class="enh-inline-field"><span>调度间隔（秒）</span><input class="enh-input" id="mem-interval" type="number" min="5" max="3600" step="5" value="60" style="max-width:96px" /></label>
        </div>
        <div class="adv-row"><button class="btn btn-sm btn-primary" type="button" id="mem-save">保存内存设置</button>
          <button class="btn btn-sm btn-secondary" type="button" id="mem-apply">立即评估并优化</button></div>
        <div class="adv-grid-2" id="mem-metrics"></div>
        <div class="adv-muted" id="mem-summary">—</div>
        <div class="adv-item-main adv-muted">最近采样趋势（随负载动态变化）</div>
        <div class="enh-list enh-compact" id="mem-history"><div class="enh-empty">暂无采样</div></div>
        <pre class="adv-pre" id="mem-result">—</pre>`,
      oem: `
        <div class="adv-row"><span class="adv-muted" id="oem-reference">参考 OEM 引擎检测中…</span><button class="btn btn-sm btn-primary" type="button" id="oem-install-ref">接入 Rust 参考 OEM 引擎</button></div>
        <div id="oem-slots"></div>
        <div class="adv-row"><select class="select enh-mini-select" id="oem-scan-slot"><option value="slot1">槽位 1</option><option value="slot2">槽位 2</option></select><input class="enh-input" id="oem-scan-path" placeholder="待扫描文件路径" /><button class="btn btn-sm btn-secondary" type="button" id="oem-scan">调用外部引擎扫描</button></div>
        <pre class="adv-pre" id="oem-result">—</pre>`,
      passwords: `
        <div class="adv-row" id="pm-init-row"><input class="enh-input" id="pm-init-pwd" type="password" placeholder="设置密码库主密码（至少 6 位）" /><button class="btn btn-sm btn-primary" type="button" id="pm-init">创建密码库</button></div>
        <div class="adv-row" id="pm-unlock-row"><input class="enh-input" id="pm-unlock-pwd" type="password" placeholder="输入主密码解锁" /><button class="btn btn-sm btn-primary" type="button" id="pm-unlock">解锁</button><button class="btn btn-sm btn-secondary" type="button" id="pm-lock">立即锁定</button></div>
        <div id="pm-body" hidden>
          <div class="adv-row"><input class="enh-input" id="pm-name" placeholder="名称，如 GitHub" /><input class="enh-input" id="pm-user" placeholder="用户名/邮箱" /><input class="enh-input" id="pm-pwd" placeholder="密码（可点击生成）" /></div>
          <div class="adv-row"><input class="enh-input" id="pm-url" placeholder="网址（可选）" /><input class="enh-input" id="pm-notes" placeholder="备注（可选）" /><button class="btn btn-sm btn-primary" type="button" id="pm-add">添加条目</button><input class="enh-input" id="pm-gen-len" type="number" min="8" max="128" value="20" style="max-width:80px" /><button class="btn btn-sm btn-secondary" type="button" id="pm-gen">生成强密码</button></div>
          <div class="adv-row"><input class="enh-input" id="pm-search" placeholder="搜索条目" /><button class="btn btn-sm btn-secondary" type="button" id="pm-search-btn">搜索</button></div>
          <div class="enh-list enh-compact" id="pm-list"><div class="enh-empty">暂无密码条目</div></div>
        </div>`,
      identity: `
        <div class="adv-row"><input class="enh-input" id="id-email" placeholder="要监控的邮箱地址" /><input class="enh-input" id="id-note" placeholder="备注（可选）" style="max-width:180px" /><button class="btn btn-sm btn-primary" type="button" id="id-add">添加监控邮箱</button><button class="btn btn-sm btn-secondary" type="button" id="id-check-all">全部离线检查</button></div>
        <div class="enh-list enh-compact" id="id-accounts"><div class="enh-empty">暂无监控邮箱</div></div>
        <div class="adv-row"><input class="enh-input" id="id-hash" placeholder="导入本地泄漏指纹（40 位 SHA-1）" /><button class="btn btn-sm btn-secondary" type="button" id="id-hash-add">添加本地指纹</button></div>
        <pre class="adv-pre" id="id-result">—</pre>
        <div class="adv-item-main adv-muted">最近检查记录</div><div class="enh-list enh-compact" id="id-events"><div class="enh-empty">暂无记录</div></div>`,
      cleaner: `
        <div class="adv-muted" id="cl-default">默认候选目录读取中…</div>
        <textarea class="adv-textarea" id="cl-roots" placeholder="要扫描清理的根目录（每行一个，仅清理其中的缓存/临时/崩溃转储；Cookie/登录数据/历史/书签永不清理）"></textarea>
        <div class="adv-row"><button class="btn btn-sm btn-secondary" type="button" id="cl-save">保存扫描根目录</button><button class="btn btn-sm btn-primary" type="button" id="cl-scan">扫描可清理项</button><button class="btn btn-sm btn-secondary" type="button" id="cl-preview">仅预览清理结果</button><button class="btn btn-sm btn-primary" type="button" id="cl-run">清理选中项</button></div>
        <div class="enh-list enh-compact" id="cl-list"><div class="enh-empty">尚未扫描</div></div>
        <pre class="adv-pre" id="cl-result">—</pre>`,
      extensions: `
        <div class="adv-muted" id="ex-default">默认浏览器插件目录读取中…</div>
        <textarea class="adv-textarea" id="ex-roots" placeholder="自定义插件目录（每行一个；Chromium 的 Extensions 目录或 Firefox 的 extensions 目录）"></textarea>
        <div class="adv-row"><button class="btn btn-sm btn-secondary" type="button" id="ex-save-roots">保存目录</button><button class="btn btn-sm btn-primary" type="button" id="ext-scan">扫描浏览器插件</button></div>
        <div class="enh-list enh-compact" id="ext-list"><div class="enh-empty">点击扫描查看插件权限风险</div></div>
        <pre class="adv-pre" id="ext-result">—</pre>`,
      i18n: `
        <div class="adv-row"><label class="enh-inline-field"><span>界面语言</span><select class="select enh-mini-select" id="i18n-locale"></select></label><button class="btn btn-sm btn-primary" type="button" id="i18n-apply">切换语言</button></div>
        <div class="adv-muted" id="i18n-meta">—</div>`,
    };
    const shells = {};
    CARDS.forEach(([key, titleKey, title, sub]) => {
      const shell = cardShell(key, titleKey, title, sub);
      shells[key] = shell.replace('<div id="adv-body-' + key + '"></div>',
        '<div id="adv-body-' + key + '">' + (bodies[key] || '') + '</div>');
    });
    let mounted = 0;
    for (const [containerId, keys] of CARD_GROUPS) {
      const box = document.getElementById(containerId);
      if (!box) continue;
      box.innerHTML = keys.map((key) => shells[key] || '').join('');
      mounted += keys.length;
    }
    if (!mounted) {
      console.error('[DreamAV] 设置页缺少高级防护折叠组容器，高级防护卡片未渲染');
      return;
    }
    built = true;
    bindAll();
  }

  /* ============================================================ 通用渲染 */
  const itemRow = (title, sub = '', actions = '') => `<div class="adv-item"><div class="adv-item-main"><div class="adv-item-title">${title}</div>${sub ? `<div class="adv-item-sub">${sub}</div>` : ''}</div><div class="adv-item-actions">${actions}</div></div>`;
  const emptyBox = (text) => `<div class="enh-empty">${esc(text)}</div>`;
  const badge = (text, tone = '') => `<span class="adv-badge"${tone ? ` data-tone="${tone}"` : ''}>${esc(text)}</span>`;

  /* ============================================================ 1. 软件安装拦截 */
  const INSTALL_WL_KINDS = { process: '发起程序', name: '安装包名', hash: 'SHA-256', signature: '签名', publisher: '发布者' };
  function installWlMatches(row, q) {
    if (!q) return true;
    const text = [row.kind, INSTALL_WL_KINDS[row.kind] || '', row.value, row.note, row.user_rule === false ? '内置' : '用户规则']
      .join(' ').toLowerCase();
    return q.toLowerCase().split(/\s+/).filter(Boolean).every((token) => text.includes(token));
  }
  function renderInstall(st) {
    if (!st || st.ok === false) return;
    installState = st;
    pill('install', st.enabled ? (st.notify_only ? '仅提示' : '已启用') : '已关闭', st.enabled ? 'ok' : '');
    for (const [id, k] of [['ip-enabled', 'enabled'], ['ip-notify-only', 'notify_only'], ['ip-uac-inherit', 'uac_inherit'], ['ip-del-on-reject', 'delete_installer_on_reject']]) {
      const el = document.getElementById(id); if (el) el.checked = Boolean(st[k]);
    }
    const allRows = st.whitelist || [];
    const rows = allRows.filter((row) => installWlMatches(row, installSearch));
    const count = document.getElementById('ip-wl-count');
    if (count) count.textContent = installSearch
      ? `匹配 ${rows.length} / ${allRows.length} 条`
      : `共 ${allRows.length} 条，支持编辑与备注`;
    const wl = $('#ip-wl-list');
    if (wl) {
      const head = '<div class="adv-rule-head"><span>类型 / 规则</span><span>备注</span><span>操作</span></div>';
      wl.innerHTML = rows.length
        ? head + rows.map((x) => ruleRowHtml(
          `<span class="adv-badge">${esc(INSTALL_WL_KINDS[x.kind] || x.kind || '规则')}</span> <span class="adv-rule-value">${esc(x.value)}</span>${x.user_rule === false ? badge('内置') : badge('用户规则', 'ok')}`,
          x.note ? esc(x.note) : '',
          `<button class="btn btn-sm btn-secondary" type="button" data-ip-wl-edit="${esc(x.id)}">编辑</button><button class="btn btn-sm btn-ghost" type="button" data-ip-wl-remove="${esc(x.id)}">删除</button>`
        )).join('')
        : emptyBox(installSearch ? '没有匹配的自动处理规则' : '暂无白名单');
    }
    const pending = $('#ip-pending');
    if (pending) pending.innerHTML = (st.pending || []).length ? st.pending.map((e) => itemRow(
      `${esc(e.path || e.name || '安装程序')}${badge(e.kind || 'installer')}${e.silent ? badge(`静默：${(e.silent_args || []).join(' ')}`, 'warn') : ''}`,
      `发起：${esc(e.initiator || '—')} · 命令行：${esc((e.cmdline || '').slice(0, 200) || '—')}`,
      `<button class="btn btn-sm btn-primary" type="button" data-ip-decide="allow" data-id="${esc(e.id)}">允许安装</button><button class="btn btn-sm btn-secondary" type="button" data-ip-decide="reject" data-id="${esc(e.id)}">拒绝</button>`)).join('') : emptyBox('暂无待处理安装询问');
    const ev = $('#ip-events');
    if (ev) {
      const rows = (st.events || []).slice(-12).reverse();
      ev.innerHTML = rows.length ? rows.map((e) => itemRow(
        `${esc(e.action || e.status || '事件')} · ${esc(e.name || e.path || '')}`,
        `${esc(e.time || '')} · ${esc(e.detail || '')}`)).join('') : emptyBox('暂无记录');
    }
  }
  const INSTALL_ACTION_LABELS = { registry_write: '注册表写入', disk_write: '磁盘写入', file_modify: '修改文件', dll_inject: 'DLL 注入', scheduled_task: '计划任务', startup_create: '启动项创建', service_create: '服务项创建', process_create: '创建进程', network: '网络通信', other: '其他行为' };
  function renderInstallTopology(data) {
    const box = $('#ip-topology');
    if (!box) return;
    if (!data || data.ok === false) { box.innerHTML = emptyBox((data && data.error) || '拓扑读取失败'); return; }
    const graphs = data.graphs || [];
    if (!graphs.length) { box.innerHTML = emptyBox('暂无安装拓扑（由安装行为监控上报主程序与捆绑程序）'); return; }
    box.innerHTML = graphs.slice(-6).reverse().map((g) => {
      const nodes = g.nodes || [];
      const edges = g.edges || [];
      const root = g.root || (nodes.find((n) => n.role === 'root') || {}).id || '安装程序';
      const bundles = nodes.filter((n) => n.role !== 'root');
      const bundleHtml = bundles.length ? bundles.map((n) => `<span class="adv-badge">${esc(n.id)}${n.actions ? ` · ${esc(n.actions)} 项` : ''}</span>`).join(' ') : '<span class="adv-muted">无捆绑程序记录</span>';
      const behaviors = edges.filter((e) => e.type !== 'installs').slice(-10).reverse();
      const behaviorHtml = behaviors.length ? behaviors.map((e) => `<div class="adv-item-sub">${esc(e.time || '')} · <b>${esc(e.from || '')}</b> → ${esc(INSTALL_ACTION_LABELS[e.type] || e.type || '行为')}：${esc(e.to || '—')}</div>`).join('') : '<div class="adv-item-sub">暂无行为明细</div>';
      return `<div class="adv-item"><div class="adv-item-main"><div class="adv-item-title">${esc(root)} ${badge(`共 ${g.action_count || 0} 条行为`)}</div>`
        + `<div class="adv-item-sub">捆绑/衍生程序：${bundleHtml}</div><div class="adv-item-sub">${behaviorHtml}</div></div></div>`;
    }).join('');
  }
  async function loadInstall() {
    const st = await query('install', 'status');
    if (st.ok === false) { pill('install', '异常'); setPre('ip-events', st); return; }
    renderInstall(st);
    const topo = await query('install', 'topology');
    renderInstallTopology(topo);
  }
  function bindInstall() {
    const card = $('#adv-card-install'); if (!card) return;
    $('#ip-save', card)?.addEventListener('click', async () => {
      const res = await action('install', 'configure', { enabled: checked('ip-enabled'), notify_only: checked('ip-notify-only'), uac_inherit: checked('ip-uac-inherit'), delete_installer_on_reject: checked('ip-del-on-reject') });
      if (showResult(res, '安装拦截设置已保存')) renderInstall(res);
    });
    $('#ip-wl-search', card)?.addEventListener('input', (e) => {
      installSearch = String(e.target.value || '').trim();
      if (installState) renderInstall(installState);
    });
    $('#ip-wl-search-clear', card)?.addEventListener('click', () => {
      installSearch = '';
      const input = $('#ip-wl-search');
      if (input) { input.value = ''; input.focus(); }
      if (installState) renderInstall(installState);
    });
    $('#ip-wl-add', card)?.addEventListener('click', async () => {
      const res = await action('install', 'add_whitelist', { kind: val('ip-wl-kind'), value: val('ip-wl-value'), note: val('ip-wl-note') });
      if (showResult(res, '已添加安装白名单')) { $('#ip-wl-value').value = ''; $('#ip-wl-note').value = ''; loadInstall(); }
    });
    card.addEventListener('click', async (e) => {
      const edit = e.target.closest('[data-ip-wl-edit]');
      if (edit) {
        const row = (installState?.whitelist || []).find((x) => String(x.id) === String(edit.dataset.ipWlEdit));
        if (!row) return;
        await openRuleEditor({
          title: '编辑自动处理规则',
          subtitle: '修改安装白名单的类型、匹配内容与备注；保存后立即生效，无需先删再加。',
          saveText: '保存规则',
          fields: [
            { name: 'kind', label: '规则类型', type: 'select', value: row.kind || 'process', options: Object.keys(INSTALL_WL_KINDS).map((k) => ({ value: k, label: `${INSTALL_WL_KINDS[k]}（${k}）` })) },
            { name: 'value', label: '匹配内容', placeholder: '例如 C:\\Tools\\setup.exe、*万能安装器* 或 64 位 SHA-256', value: row.value || '', maxLength: 512 },
            { name: 'note', label: '备注', type: 'textarea', placeholder: '备注会显示在自动处理列表与日志中，便于识别规则用途', value: row.note || '', maxLength: 200 },
          ],
          onSave: async (values) => {
            const res = await action('install', 'update_whitelist', { item_id: row.id, kind: values.kind, value: values.value, note: values.note });
            if (!showResult(res, '自动处理规则已保存')) return false;
            await loadInstall();
            return true;
          },
        });
        return;
      }
      const rm = e.target.closest('[data-ip-wl-remove]');
      if (rm) { const res = await action('install', 'remove_whitelist', { item_id: rm.dataset.ipWlRemove }); if (showResult(res, '已删除白名单')) loadInstall(); return; }
      const dec = e.target.closest('[data-ip-decide]');
      if (dec) {
        const allow = dec.dataset.ipDecide === 'allow';
        if (!allow) { const ok = await secureConfirm('拒绝安装', '拒绝本次安装；若已开启“拒绝时删除安装包”，安装包会被删除。确认拒绝？', '拒绝', true); if (!ok) return; }
        const res = await action('install', 'decide', { event_id: dec.dataset.id, allow });
        if (showResult(res, allow ? '已允许本次安装' : '已拒绝安装')) loadInstall();
      }
    });
  }

  /* ============================================================ 2. 驱动控制 */
  function renderDriver(st) {
    if (!st || st.ok === false) return;
    pill('driver', `${st.unacknowledged || 0} 未知`, st.unacknowledged ? 'warn' : 'ok');
    const en = $('#dr-enabled'); if (en) en.checked = Boolean(st.enabled);
    const unk = $('#dr-unknown'); if (unk) unk.value = st.unknown_action || 'notify';
    const exList = $('#dr-ex-list');
    if (exList) exList.innerHTML = (st.exceptions || []).length ? st.exceptions.map((x) => itemRow(
      `${esc(x.match_type)} · ${esc(x.value)}${x.version_op ? badge(`${x.version_op} ${x.version || ''}`) : ''}`,
      esc(x.note || ''), `<button class="btn btn-sm btn-ghost" type="button" data-dr-ex-remove="${esc(x.id)}">删除</button>`)).join('') : emptyBox('暂无例外');
    const first = $('#dr-first-list');
    if (first) {
      const rows = (st.first_loads || []).slice().reverse();
      first.innerHTML = rows.length ? rows.map((x) => itemRow(
        `${esc(x.driver_name || x.name || x.driver_path || '未知驱动')}${badge(x.version || '未知版本', 'warn')}`,
        `首次：${esc(x.first_seen_text || x.time || x.first_time || '')} · 次数 ${esc(x.count || 1)} · SHA-256 ${esc((x.sha256 || '').slice(0, 16))}…${x.acknowledged ? ' · 已确认' : ''}`,
        x.acknowledged ? '' : `<button class="btn btn-sm btn-secondary" type="button" data-dr-ack="${esc(x.key || x.id || '')}">确认已知</button>`)).join('') : emptyBox('暂无记录');
    }
  }
  async function loadDriver() {
    const st = await query('driver', 'status');
    if (st.ok === false) { pill('driver', '异常'); return; }
    renderDriver(st);
  }
  function bindDriver() {
    const card = $('#adv-card-driver'); if (!card) return;
    $('#dr-save', card)?.addEventListener('click', async () => {
      const res = await action('driver', 'configure', { enabled: checked('dr-enabled'), unknown_action: val('dr-unknown') });
      if (showResult(res, '驱动控制设置已保存')) renderDriver(res);
    });
    $('#dr-ex-add', card)?.addEventListener('click', async () => {
      const res = await action('driver', 'add_exception', { value: val('dr-ex-value'), match_type: val('dr-ex-type'), version_op: val('dr-ex-op'), version: val('dr-ex-ver') });
      if (showResult(res, '已添加驱动例外')) { $('#dr-ex-value').value = ''; $('#dr-ex-ver').value = ''; loadDriver(); }
    });
    card.addEventListener('click', async (e) => {
      const rm = e.target.closest('[data-dr-ex-remove]');
      if (rm) { const res = await action('driver', 'remove_exception', { exception_id: rm.dataset.drExRemove }); if (showResult(res, '已删除驱动例外')) loadDriver(); return; }
      const ack = e.target.closest('[data-dr-ack]');
      if (ack) { const res = await action('driver', 'acknowledge', { key: ack.dataset.drAck }); if (showResult(res, '已确认未知驱动')) loadDriver(); }
    });
  }

  /* ============================================================ 3. 程序执行控制 */
  const EXEC_MATCH_LABELS = { path: '路径', name: '程序名', sha256: 'SHA-256', signature: '签名' };
  const EXEC_ACTION_LABELS = { block: '阻止', allow: '允许', audit: '仅审计' };
  function renderExec(st, search = '') {
    if (!st || st.ok === false) return;
    execState = st;
    pill('exec', `${st.count || 0} 条规则`);
    const rows = st.items || st.rules || [];
    const list = $('#ex-list');
    if (list) {
      const head = '<div class="adv-rule-head"><span>规则 / 匹配</span><span>备注</span><span>操作</span></div>';
      list.innerHTML = rows.length ? head + rows.map((r) => ruleRowHtml(
        `<div class="adv-rule-title">${esc(r.name)}${badge(EXEC_ACTION_LABELS[r.action] || r.action, r.action === 'block' ? 'bad' : r.action === 'allow' ? 'ok' : 'warn')}${r.enabled === false ? badge('已停用') : ''}</div>`
        + `<div class="adv-rule-sub">${esc(EXEC_MATCH_LABELS[r.match_type] || r.match_type)} · ${esc(r.pattern)}</div>`,
        r.note ? esc(r.note) : '',
        `<button class="btn btn-sm btn-secondary" type="button" data-ex-toggle="${esc(r.id)}" data-enabled="${r.enabled === false ? '1' : '0'}">${r.enabled === false ? '启用' : '停用'}</button>`
        + `<button class="btn btn-sm btn-secondary" type="button" data-ex-edit="${esc(r.id)}">编辑</button>`
        + `<button class="btn btn-sm btn-ghost" type="button" data-ex-remove="${esc(r.id)}">删除</button>`
      )).join('') : emptyBox(search || val('ex-search') ? '没有匹配的执行控制规则' : '暂无规则');
    }
    const temp = $('#ex-temp');
    if (temp) temp.innerHTML = (st.temp_rules || []).length ? st.temp_rules.map((t) => itemRow(
      `${esc(t.process_path || '')}${badge('临时阻止')}`,
      `剩余 ${esc(t.remaining_s == null ? '—' : t.remaining_s)} 秒 · 来源：文件解除占用`)).join('') : emptyBox('暂无临时规则');
  }
  async function loadExec() {
    const q = val('ex-search');
    const st = q ? await query('execution', 'search', { query: q }) : await query('execution', 'status');
    if (st.ok === false) { pill('exec', '异常'); return; }
    if (q) {
      const full = await query('execution', 'status');
      renderExec({ ...(full.ok ? full : {}), items: st.items || [] }, q);
    } else renderExec(st);
  }
  function bindExec() {
    const card = $('#adv-card-exec'); if (!card) return;
    $('#ex-search-btn', card)?.addEventListener('click', loadExec);
    $('#ex-search', card)?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); loadExec(); }
    });
    $('#ex-add', card)?.addEventListener('click', async () => {
      const res = await action('execution', 'add_rule', { name: val('ex-name'), match_type: val('ex-type'), pattern: val('ex-pattern'), action: val('ex-action'), note: val('ex-note') });
      if (showResult(res, '执行控制规则已添加')) { $('#ex-name').value = ''; $('#ex-pattern').value = ''; $('#ex-note').value = ''; loadExec(); }
    });
    $('#ex-clear-temp', card)?.addEventListener('click', async () => {
      const ok = await secureConfirm('清除临时执行控制规则', '清除后，文件解除占用产生的 30 秒临时规则将不再阻止对应程序。确认清除？', '清除', true);
      if (!ok) return;
      const res = await action('execution', 'clear_temp_rules');
      if (showResult(res, '已清除临时规则')) loadExec();
    });
    card.addEventListener('click', async (e) => {
      const rm = e.target.closest('[data-ex-remove]');
      if (rm) {
        const row = (execState?.rules || execState?.items || []).find((r) => String(r.id) === String(rm.dataset.exRemove));
        const ok = await secureConfirm('删除执行控制规则', `删除规则「${row?.name || rm.dataset.exRemove}」后不可恢复，确认删除？`, '删除', true);
        if (!ok) return;
        const res = await action('execution', 'remove_rule', { rule_id: rm.dataset.exRemove });
        if (showResult(res, '规则已删除')) loadExec();
        return;
      }
      const tg = e.target.closest('[data-ex-toggle]');
      if (tg) { const res = await action('execution', 'update_rule', { rule_id: tg.dataset.exToggle, enabled: tg.dataset.enabled !== '1' }); if (showResult(res, '规则状态已更新')) loadExec(); return; }
      const ed = e.target.closest('[data-ex-edit]');
      if (ed) {
        const rows = execState?.rules || execState?.items || [];
        const row = rows.find((r) => String(r.id) === String(ed.dataset.exEdit));
        if (row) {
          await openRuleEditor({
            title: '编辑程序执行控制规则',
            subtitle: '可直接修改规则名称、匹配类型、匹配内容、动作与备注；保存后立即生效。',
            saveText: '保存规则',
            fields: [
              { name: 'name', label: '规则名称', value: row.name || '', maxLength: 120, placeholder: '例如 禁止运行某安装器' },
              { name: 'match_type', label: '匹配类型', type: 'select', value: row.match_type || 'path', options: Object.keys(EXEC_MATCH_LABELS).map((k) => ({ value: k, label: `${EXEC_MATCH_LABELS[k]}（${k}）` })) },
              { name: 'pattern', label: '匹配内容', value: row.pattern || '', maxLength: 1024, placeholder: '路径支持 * 通配；SHA-256 需 64 位十六进制' },
              { name: 'action', label: '执行动作', type: 'select', value: row.action || 'block', options: Object.keys(EXEC_ACTION_LABELS).map((k) => ({ value: k, label: EXEC_ACTION_LABELS[k] })) },
              { name: 'enabled', label: '规则状态', type: 'select', value: row.enabled === false ? '0' : '1', options: [{ value: '1', label: '启用' }, { value: '0', label: '停用（仅保留不生效）' }] },
              { name: 'note', label: '备注', type: 'textarea', value: row.note || '', maxLength: 300, placeholder: '备注会显示在规则列表与日志中' },
            ],
            onSave: async (values) => {
              const res = await action('execution', 'update_rule', {
                rule_id: row.id, name: values.name, match_type: values.match_type,
                pattern: values.pattern, action: values.action,
                enabled: values.enabled === '1', note: values.note,
              });
              if (!showResult(res, '执行控制规则已保存')) return false;
              await loadExec();
              return true;
            },
          });
        }
      }
    });
  }

  /* ============================================================ 4. 敏感数据防护 */
  const SENS_LABELS = { cookies: 'Cookies', chat_data: '聊天工具缓存', screen: '截屏/屏幕录制', audio_capture: '内部录音', clipboard: '剪贴板', location: '位置' };
  function renderSensitive(st) {
    if (!st || st.ok === false) return;
    pill('sensitive', st.enabled ? `${(st.rules || []).length} 条规则` : '已关闭', st.enabled ? 'ok' : '');
    const wrap = $('#sen-modes');
    if (wrap) {
      const modes = st.modes || {};
      wrap.innerHTML = Object.keys(SENS_LABELS).map((k) => `<label class="enh-inline-field"><span>${esc(SENS_LABELS[k])}</span><select class="select enh-mini-select" id="sen-mode-${k}">${['ask', 'allow', 'block', 'notify'].map((m) => `<option value="${m}"${(modes[k] || 'ask') === m ? ' selected' : ''}>${{ ask: '询问', allow: '允许', block: '拦截', notify: '仅提示' }[m]}</option>`).join('')}</select></label>`).join('');
    }
    const list = $('#sen-list');
    if (list) list.innerHTML = (st.rules || []).length ? st.rules.map((r) => itemRow(
      `${esc(SENS_LABELS[r.kind] || r.kind)} · ${esc(r.process)}${badge(r.action)}`, esc(r.note || ''),
      `<button class="btn btn-sm btn-ghost" type="button" data-sen-remove="${esc(r.id)}">删除</button>`)).join('') : emptyBox('暂无自定义规则');
  }
  async function loadSensitive() {
    const st = await query('sensitive', 'status');
    if (st.ok === false) { pill('sensitive', '异常'); return; }
    renderSensitive(st);
  }
  function bindSensitive() {
    const card = $('#adv-card-sensitive'); if (!card) return;
    $('#sen-save', card)?.addEventListener('click', async () => {
      const modes = {};
      Object.keys(SENS_LABELS).forEach((k) => { modes[k] = val(`sen-mode-${k}`); });
      const res = await action('sensitive', 'configure', { modes });
      if (showResult(res, '敏感数据默认权限已保存')) renderSensitive(res);
    });
    $('#sen-add', card)?.addEventListener('click', async () => {
      const res = await action('sensitive', 'add_rule', { kind: val('sen-kind'), process: val('sen-process'), action: val('sen-action'), note: val('sen-note') });
      if (showResult(res, '敏感数据规则已添加')) { $('#sen-process').value = ''; $('#sen-note').value = ''; loadSensitive(); }
    });
    $('#sen-test', card)?.addEventListener('click', async () => {
      const res = await action('sensitive', 'check', { kind: val('sen-test-kind'), process_path: val('sen-test-proc') });
      setPre('sen-result', res);
    });
    card.addEventListener('click', async (e) => {
      const rm = e.target.closest('[data-sen-remove]');
      if (rm) { const res = await action('sensitive', 'remove_rule', { rule_id: rm.dataset.senRemove }); if (showResult(res, '规则已删除')) loadSensitive(); }
    });
  }

  /* ============================================================ 5. 零信任勒索 */
  function renderZeroTrust(st) {
    if (!st || st.ok === false) return;
    pill('zerotrust', st.enabled ? (st.mode === 'ask' ? '询问模式' : st.mode) : '已关闭', st.enabled ? 'ok' : '');
    const en = $('#zt-enabled'); if (en) en.checked = Boolean(st.enabled);
    const mode = $('#zt-mode'); if (mode) mode.value = st.mode || 'ask';
    const ext = $('#zt-ext'); if (ext && document.activeElement !== ext) ext.value = (st.extensions || []).join(', ');
  }
  async function loadZeroTrust() {
    const st = await query('zerotrust', 'status');
    if (st.ok === false) { pill('zerotrust', '异常'); return; }
    renderZeroTrust(st);
  }
  function bindZeroTrust() {
    const card = $('#adv-card-zerotrust'); if (!card) return;
    $('#zt-save', card)?.addEventListener('click', async () => {
      const res = await action('zerotrust', 'configure', { enabled: checked('zt-enabled'), mode: val('zt-mode') });
      if (showResult(res, '零信任设置已保存')) renderZeroTrust(res);
    });
    $('#zt-ext-save', card)?.addEventListener('click', async () => {
      const exts = val('zt-ext').split(/[\s,;]+/).filter(Boolean);
      const res = await action('zerotrust', 'configure', exts.length ? { extensions: exts } : {});
      if (showResult(res, exts.length ? '受保护扩展名已保存' : '扩展名不能为空')) renderZeroTrust(res);
    });
    $('#zt-test', card)?.addEventListener('click', async () => {
      const res = await action('zerotrust', 'check', { process_path: val('zt-proc'), target_path: val('zt-target'), signed: false });
      setPre('zt-result', res);
    });
  }

  /* ============================================================ 6. 智能安全日志 */
  function renderLogs(st) {
    if (!st || st.ok === false) { setPre('lg-stats', st); return; }
    const stats = st.stats || {};
    const statsEl = $('#lg-stats');
    if (statsEl) statsEl.textContent = `共 ${stats.total || 0} 条日志 · 自动拦截地址 ${stats.blocked_addresses || 0} 个`;
    const list = $('#lg-list');
    if (!list) return;
    const rows = st.items || [];
    list.innerHTML = rows.length ? rows.map((r) => {
      const sub = `${esc(r.time || '')} · 进程 ${esc(r.process_name || r.process || '—')}${r.pid != null ? ` (PID ${esc(r.pid)})` : ''}${r.address ? ` · 地址 ${esc(r.address)}` : ''}${r.rule ? ` · 规则 ${esc(r.rule)}` : ''}${r.occurrences > 1 ? ` · 重复 ${esc(r.occurrences)} 次` : ''}`;
      const title = `${esc(r.kind || 'event')} · ${esc(r.action || '')}${r.blocked ? badge('已拦截', 'bad') : ''}${r.auto_block_rule ? badge('自动拦截规则生效中', 'warn') : ''}<div class="adv-muted">${esc(r.detail || r.path || '')}</div>`;
      const btn = r.auto_block_rule ? `<button class="btn btn-sm btn-secondary" type="button" data-lg-cancel="${esc(r.id || '')}" data-lg-address="${esc(r.address || '')}">取消此自动拦截</button>` : '';
      return itemRow(title, sub, btn);
    }).join('') : emptyBox('没有匹配的日志');
  }
  async function loadLogs() {
    const payload = { query: val('lg-query'), app: val('lg-app'), pid: val('lg-pid') || null, address: val('lg-address'), kind: val('lg-kind'), limit: 120 };
    const st = await query('logs', 'search', payload);
    renderLogs(st);
  }
  function renderSystemEvents(st) {
    const card = $('#adv-card-logs'); if (!card) return;
    const cfg = (st && st.settings) || {};
    const on = (id, value) => { const el = $('#' + id, card); if (el) el.checked = Boolean(value); };
    on('se-enabled', cfg.enabled !== false);
    on('se-process', cfg.process_create !== false);
    on('se-driver', cfg.driver_load !== false);
    on('se-firewall', cfg.firewall_change !== false);
    const label = $('#se-status', card);
    if (label) {
      const c = (st && st.counters) || {};
      const err = (st && (st.last_error || st.error)) || '';
      label.textContent = st && st.running
        ? `监控运行中 · 进程创建 ${c.process_create || 0} · 驱动加载 ${c.driver_load || 0} · 防火墙变更 ${c.firewall_change || 0}${err ? ` · 最近错误：${err}` : ''}`
        : (cfg.enabled === false ? '系统事件监控已关闭' : '系统事件监控未运行（主动防御启动后自动开启）');
    }
    if (!st || st.ok === false) return;
  }
  async function loadSystemEvents() {
    const st = await query('logs', 'lifecycle_status');
    renderSystemEvents(st);
  }
  function bindLogs() {
    const card = $('#adv-card-logs'); if (!card) return;
    $('#lg-search', card)?.addEventListener('click', loadLogs);
    $('#se-save', card)?.addEventListener('click', async () => {
      const payload = {
        enabled: Boolean($('#se-enabled', card)?.checked),
        process_create: Boolean($('#se-process', card)?.checked),
        driver_load: Boolean($('#se-driver', card)?.checked),
        firewall_change: Boolean($('#se-firewall', card)?.checked),
      };
      const res = await action('logs', 'configure_system_events', payload);
      if (res && res.ok) {
        renderSystemEvents({ ok: true, ...(res.status || {}), settings: res.settings || (res.status || {}).settings });
        toast('系统事件日志设置已保存');
      } else {
        toast(`保存失败：${(res && res.error) || '未知错误'}`, 'warn');
      }
    });
    loadSystemEvents();
    $('#lg-compact', card)?.addEventListener('click', async () => {
      const res = await action('logs', 'compact'); if (showResult(res, `已合并 ${res.merged ?? 0} 条重复联网日志`)) loadLogs();
    });
    card.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-lg-cancel]');
      if (!btn) return;
      const ok = await secureConfirm('取消自动拦截', '将取消该地址的自动拦截规则，并记录一条放行；不会删除历史日志。确认继续？', '取消自动拦截');
      if (!ok) return;
      const res = await action('logs', 'cancel_auto_block', { event_id: btn.dataset.lgCancel, address: btn.dataset.lgAddress, add_allow: true });
      if (showResult(res, '已取消自动拦截')) loadLogs();
    });
  }

  /* ============================================================ 7. 密码保护策略 */
  const PG_LABELS = {
    enabled: '启用密码保护策略', protect_exit: '退出程序需要密码', protect_quarantine_exit: '离开隔离区需要密码',
    protect_arp_exit: '退出主动防御需要密码', protect_settings: '修改设置需要密码', protect_rule_changes: '修改规则需要密码',
    protect_trust: '修改信任区需要密码', protect_high_risk_actions: '高风险操作需要密码', gray_update_no_password: '灰度覆盖无需密码',
    secure_desktop_for_password: '密码输入使用安全桌面', uninstall_requires_password: '卸载必须密码（强制）',
  };
  function renderPwdGuard(st) {
    if (!st || st.ok === false) { setPre('pg-result', st); return; }
    const cfg = st.config || {};
    pill('pwdguard', cfg.enabled ? '已启用' : '未启用', cfg.enabled ? 'ok' : '');
    const u = st.uninstall || {};
    const un = $('#pg-uninstall');
    if (un) un.textContent = u.requires_password ? `卸载要求：需要密码（${u.reason || ''}）` : '卸载要求：尚未启用任何密码保护项';
    const wrap = $('#pg-options');
    if (wrap) wrap.innerHTML = Object.keys(PG_LABELS).map((k) => `<label class="enh-switch"><input type="checkbox" id="pg-${k}" ${cfg[k] ? 'checked' : ''} ${k === 'uninstall_requires_password' ? 'disabled' : ''} /><span class="enh-switch-track"></span><span class="enh-switch-text">${esc(PG_LABELS[k])}</span></label>`).join('');
  }
  async function loadPwdGuard() {
    const st = await query('password_guard', 'preview');
    renderPwdGuard(st);
  }
  function bindPwdGuard() {
    const card = $('#adv-card-pwdguard'); if (!card) return;
    $('#pg-save', card)?.addEventListener('click', async () => {
      const patch = {};
      Object.keys(PG_LABELS).forEach((k) => { const el = document.getElementById(`pg-${k}`); if (el && !el.disabled) patch[k] = el.checked; });
      const res = await action('password_guard', 'update', { patch, password: val('pg-password') });
      setPre('pg-result', res);
      if (res.ok) { toast('密码保护策略已保存'); $('#pg-password').value = ''; loadPwdGuard(); }
      else toast(`保存失败：${res.error || '未知错误'}`);
    });
  }

  /* ============================================================ 8. 爆破防护询问 */
  function renderBrute(st) {
    if (!st || st.ok === false) return;
    pill('brute', `${(st.pending || []).length} 条待询问`, (st.pending || []).length ? 'warn' : 'ok');
    const sel = $('#br-action'); if (sel) sel.value = st.action || 'block';
    const pend = $('#br-pending');
    if (pend) pend.innerHTML = (st.pending || []).length ? st.pending.map((p) => itemRow(
      `${esc(p.ip)} ${badge(p.protocol || '登录爆破')}<div class="adv-muted">${esc(p.question || '')}</div>`,
      `失败 ${esc(p.count || 0)} 次 · ${esc(p.time || '')} · ${esc((p.detail || '').slice(0, 140))}`,
      `<button class="btn btn-sm btn-primary" type="button" data-br-respond="block" data-id="${esc(p.id)}">阻止并永久拉黑</button><button class="btn btn-sm btn-secondary" type="button" data-br-respond="allow" data-id="${esc(p.id)}">放行并永久信任</button>`)).join('') : emptyBox('暂无待处理询问');
    const lists = $('#br-lists');
    if (lists) lists.textContent = `永久黑名单 ${(st.permanent_blacklist || []).length} 个 · 永久信任 ${(st.permanent_allowlist || []).length} 个 · 信任 IP ${(st.trusted_ips || []).length} 个`;
  }
  async function loadBrute() {
    const st = await query('brute', 'status');
    if (st.ok === false) { pill('brute', '异常'); return; }
    renderBrute(st);
  }
  function bindBrute() {
    const card = $('#adv-card-brute'); if (!card) return;
    $('#br-save', card)?.addEventListener('click', async () => {
      const res = await action('brute', 'configure', { action: val('br-action') });
      if (showResult(res, res.action === 'ask' ? '已切换为“询问我”' : '已切换为自动阻止')) renderBrute(res);
    });
    $('#br-trusted-add', card)?.addEventListener('click', async () => {
      const res = await action('brute', 'add_trusted_ip', { ip: val('br-trusted') });
      if (showResult(res, '已添加永久信任 IP')) { $('#br-trusted').value = ''; loadBrute(); }
    });
    card.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-br-respond]');
      if (!btn) return;
      const choice = btn.dataset.brRespond;
      if (choice === 'block') { const ok = await secureConfirm('永久拉黑爆破来源', '将立即封禁该 IP（若主动防御已启用封禁），并加入永久黑名单。确认？', '永久拉黑', true); if (!ok) return; }
      const res = await action('brute', 'respond', { decision_id: btn.dataset.id, choice });
      if (showResult(res, choice === 'block' ? '已阻止并加入永久黑名单' : '已放行并加入永久信任')) loadBrute();
    });
  }

  /* ============================================================ 9. 流量内容抓取 */
  function renderTraffic(st) {
    const list = $('#tr-list');
    if (!list) return;
    if (!st || st.ok === false) { list.innerHTML = emptyBox((st && st.error) || '读取失败'); return; }
    if (st.config) {
      const en = $('#tr-enabled'); if (en) en.checked = st.config.enabled !== false;
      const body = $('#tr-body'); if (body) body.checked = st.config.capture_body !== false;
    }
    const rows = st.items || [];
    list.innerHTML = rows.length ? rows.map((r) => itemRow(
      `${esc(r.method || r.protocol || '')} ${esc(r.host || r.url || '')}${r.risk_score >= 50 ? badge(`风险 ${r.risk_score}`, 'bad') : r.risk_score > 0 ? badge(`风险 ${r.risk_score}`, 'warn') : ''}${r.recommended_action === 'block' ? badge('建议阻断', 'bad') : ''}`,
      `${esc(r.time || '')} · 进程 ${esc(r.process || '—')} · 标记：${esc((r.flag_labels || r.flags || []).join('、') || '无')}${r.body_preview ? ` · 正文：${esc(String(r.body_preview).slice(0, 120))}` : ''}`)).join('') : emptyBox('暂无流量内容');
  }
  async function loadTraffic() {
    const st = await query('traffic', 'status');
    if (st.ok === false) return;
    pill('traffic', `${st.stats?.total || 0} 条`, st.stats?.flagged ? 'warn' : 'ok');
    renderTraffic({ config: st.config, items: [] });
    const q = await query('traffic', 'query', { host: val('tr-host'), flag: val('tr-flag'), limit: 80 });
    renderTraffic({ config: st.config, items: q.items || [] });
  }
  function bindTraffic() {
    const card = $('#adv-card-traffic'); if (!card) return;
    $('#tr-save', card)?.addEventListener('click', async () => {
      const res = await action('traffic', 'configure', { enabled: checked('tr-enabled'), capture_body: checked('tr-body') });
      if (showResult(res, '流量抓取设置已保存')) loadTraffic();
    });
    $('#tr-clear', card)?.addEventListener('click', async () => {
      const ok = await secureConfirm('清空流量抓包', '将清空当前已抓取的流量内容，不影响配置。确认清空？', '清空', true);
      if (!ok) return;
      const res = await action('traffic', 'clear');
      if (showResult(res, '已清空抓包')) loadTraffic();
    });
    $('#tr-ingest', card)?.addEventListener('click', async () => {
      const raw = val('tr-raw'); if (!raw) { toast('请先粘贴 HTTP 内容'); return; }
      const res = await action('traffic', 'ingest', { raw_http: raw, direction: val('tr-direction') });
      if (showResult(res, res.risk_score >= 50 ? '已分析：高风险，建议阻断' : '已解析并记录')) { loadTraffic(); }
    });
    $('#tr-query', card)?.addEventListener('click', async () => {
      setPre('tr-list', { ok: true, items: [] });
      const q = await query('traffic', 'query', { host: val('tr-host'), flag: val('tr-flag'), limit: 80 });
      renderTraffic({ items: q.items || [] });
    });
  }

  /* ============================================================ 10. 极简抓包工具 */
  async function loadCapture() {
    const st = await query('capture', 'status');
    if (st.ok === false) return;
    pill('capture', `${st.stats?.total || 0} 条流量`);
    const meta = $('#cp-meta');
    if (meta) meta.textContent = st.last_profile?.summary ? `最近报告：${st.last_profile.profile} · ${st.last_profile.summary}（${st.last_profile.generated_text || ''}）` : '点击任一工具生成诊断报告，无需安装第三方抓包软件。';
  }
  function bindCapture() {
    const card = $('#adv-card-capture'); if (!card) return;
    card.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-profile]'); if (!btn) return;
      const res = await action('capture', 'run_profile', { profile: btn.dataset.profile });
      if (res.ok) {
        setPre('cp-result', res.report || res);
        const meta = $('#cp-meta'); if (meta) meta.textContent = `${res.report?.title || btn.dataset.profile} · ${res.report?.summary || ''}（${res.generated_text || ''}）`;
        toast('抓包诊断报告已生成');
        loadCapture();
      } else { toast(`生成失败：${res.error || ''}`); setPre('cp-result', res); }
    });
  }

  /* ============================================================ 11. 加密流量与后量子证书 */
  function renderEncrypted(st) {
    if (!st || st.ok === false) { setPre('en-result', st); return; }
    pill('encrypted', st.enabled ? `白名单 ${(st.whitelist || []).length}` : '已关闭', st.enabled ? 'ok' : '');
    const en = $('#en-enabled'); if (en) en.checked = Boolean(st.enabled);
    const au = $('#en-auto'); if (au) au.checked = st.auto_whitelist_on_error !== false;
    const th = $('#en-threshold'); if (th && document.activeElement !== th) th.value = st.error_threshold || 3;
    const win = $('#en-window'); if (win && document.activeElement !== win) win.value = st.window_s || 300;
    const list = $('#en-wl-list');
    if (list) list.innerHTML = (st.whitelist || []).length ? st.whitelist.map((w) => itemRow(
      `${esc(w.domain)}${badge(w.reason === 'scan_anomaly' ? '异常自动加入' : '手动', w.reason === 'scan_anomaly' ? 'warn' : 'ok')}`,
      `${esc(w.added_text || '')} · ${esc(w.note || '')}`,
      `<button class="btn btn-sm btn-ghost" type="button" data-en-wl-remove="${esc(w.domain)}">移除</button>`)).join('') : emptyBox('暂无白名单');
  }
  function renderPqStatus(st) {
    const el = $('#en-pq-status'); if (!el) return;
    if (!st || st.ok === false) { el.textContent = `后量子后端：不可用${st && st.error ? '（' + st.error + '）' : ''}`; return; }
    const rust = st.rust || {};
    const pq = rust.pq || {};
    const active = st.active || 'unknown';
    el.textContent = active === 'rust'
      ? `后量子后端：Rust 核心 ${rust.version || ''}（${pq.kem || 'ML-KEM-768'} + ${pq.mldsa_scheme || 'ML-DSA-65'}，混合：${pq.hybrid || 'x25519+mlkem768'}）`
      : `后量子后端：${active}（Rust 核心未启用${rust.error ? '：' + rust.error : ''}）`;
  }
  function renderTlsProxy(st) {
    const el = $('#en-proxy-status'); if (!el) return;
    if (!st || st.ok === false) { el.textContent = `TLS 解密代理：不可用${st && st.error ? '（' + st.error + '）' : ''}`; return; }
    const stats = st.stats || {};
    el.textContent = st.running
      ? `TLS 解密代理运行中：${st.proxy_url || ''} · 解密 ${stats.tls_intercepted || 0} · 阻断 ${stats.blocked || 0} · CA：${st.ca?.path || ''}`
      : `TLS 解密代理未启动${st.ca?.exists ? ' · 本地 CA 已生成' : ''}`;
  }
  async function loadEncrypted() {
    const st = await query('encrypted', 'status');
    renderEncrypted(st);
    renderTlsProxy(await query('encrypted', 'proxy_status'));
    renderPqStatus(await query('encrypted', 'pq_status'));
  }
  function bindEncrypted() {
    const card = $('#adv-card-encrypted'); if (!card) return;
    $('#en-save', card)?.addEventListener('click', async () => {
      const res = await action('encrypted', 'configure', { enabled: checked('en-enabled'), auto_whitelist_on_error: checked('en-auto'), error_threshold: num('en-threshold', 3), window_s: num('en-window', 300) });
      if (showResult(res, '加密流量设置已保存')) renderEncrypted(res);
    });
    $('#en-wl-add', card)?.addEventListener('click', async () => {
      const res = await action('encrypted', 'add_whitelist', { domain: val('en-wl-domain') });
      if (showResult(res, '已添加扫描白名单')) { $('#en-wl-domain').value = ''; renderEncrypted(res); }
    });
    $('#en-cert-test', card)?.addEventListener('click', async () => {
      const payload = { domain: val('en-cert-domain') || 'local.test' };
      const hex = val('en-cert-hex').replace(/\s+/g, '');
      const pem = val('en-cert-pem');
      if (hex) payload.cert_hex = hex;
      else if (pem) payload.cert_pem = pem;
      else payload.cert_hex = '3000';
      const res = await action('encrypted', 'inspect_certificate', payload);
      setPre('en-result', res);
    });
    $('#en-pq-check', card)?.addEventListener('click', async () => {
      const st = await query('encrypted', 'pq_status');
      renderPqStatus(st);
      setPre('en-result', st);
    });
    $('#en-pq-sign', card)?.addEventListener('click', async () => {
      const res = await action('encrypted', 'cert_self_sign', { subject: 'DreamAV Local', issuer: 'DreamAV PQ Root', validity_days: 365, include_mlkem: true });
      const summary = res && res.der ? {
        ok: true,
        info: res.info,
        algorithms: res.info ? [res.info.signature_algorithm, res.info.mlkem_public ? 'ML-KEM-768' : null].filter(Boolean) : [],
        mlkem_public: res.info && res.info.mlkem_public ? 'ML-KEM-768（1184 字节）' : null,
        der_bytes: Math.floor(String(res.der || '').length * 3 / 4),
        pem_lines: String(res.pem || '').split('\n').length,
        note: '已由 Rust 核心生成真实 ML-DSA-65 私钥并完成自签；中间证书/私钥仅本次返回，不写入磁盘。',
      } : res;
      setPre('en-result', summary);
    });
    $('#en-pq-selftest', card)?.addEventListener('click', async () => {
      const res = await query('encrypted', 'pq_selftest');
      setPre('en-result', res);
    });
    const refreshProxy = async () => {
      const st = await query('encrypted', 'proxy_status');
      renderTlsProxy(st);
      setPre('en-proxy-result', st);
    };
    $('#en-proxy-refresh', card)?.addEventListener('click', refreshProxy);
    $('#en-proxy-start', card)?.addEventListener('click', async () => {
      const res = await action('encrypted', 'proxy_start');
      if (res.ok) toast(`TLS 解密代理已启动：${res.host}:${res.port}`);
      await refreshProxy();
    });
    $('#en-proxy-stop', card)?.addEventListener('click', async () => {
      const res = await action('encrypted', 'proxy_stop');
      if (res.ok) toast('TLS 解密代理已停止');
      await refreshProxy();
    });
    card.addEventListener('click', async (e) => {
      const rm = e.target.closest('[data-en-wl-remove]');
      if (rm) { const res = await action('encrypted', 'remove_whitelist', { domain: rm.dataset.enWlRemove }); if (showResult(res, '已移除白名单')) renderEncrypted(res); }
    });
  }

  /* ============================================================ 12. Web 扫描与排除项 */
  const WEB_CATS = { gambling: '赌博', adult: '成人', phishing: '钓鱼', malware: '恶意软件', fraud: '诈骗', violence: '暴力恐怖' };
  function renderWeb(st) {
    if (!st || st.ok === false) { setPre('wb-result', st); return; }
    pill('web', `${(st.exclusions || []).length} 排除项`);
    const popup = $('#wb-popup'); if (popup) popup.checked = Boolean(st.popup_for_url_block);
    const ports = $('#wb-ports'); if (ports && document.activeElement !== ports) ports.value = (st.scan_https_ports || [443, 8443]).join(',');
    const tr = $('#wb-trusted'); if (tr && document.activeElement !== tr) tr.value = (st.trusted_processes || []).join(', ');
    const cats = $('#wb-cats');
    if (cats) cats.innerHTML = Object.keys(WEB_CATS).map((c) => `<label class="enh-switch"><input type="checkbox" id="wb-cat-${c}" ${(st.blocked_categories || []).includes(c) ? 'checked' : ''} /><span class="enh-switch-track"></span><span class="enh-switch-text">${esc(WEB_CATS[c])}</span></label>`).join('');
    const exList = $('#wb-ex-list');
    if (exList) exList.innerHTML = (st.exclusions || []).length ? st.exclusions.map((x) => itemRow(
      `${esc(x.pattern)}${badge(x.kind || 'domain')}${(x.merged_from || []).length ? badge(`由 ${x.merged_from.length} 条合并`) : ''}`,
      `${x.note ? esc(x.note) + ' · ' : ''}${esc(x.created_at || '')}`,
      `<button class="btn btn-sm btn-secondary" type="button" data-wb-edit="${esc(x.id)}" data-pattern="${esc(x.pattern)}" data-note="${esc(x.note || '')}">编辑</button><button class="btn btn-sm btn-ghost" type="button" data-wb-remove="${esc(x.id)}">删除</button>`)).join('') : emptyBox('暂无 Web 排除项');
    const wlList = $('#wb-wl-list');
    if (wlList) wlList.innerHTML = (st.url_whitelist || []).length ? st.url_whitelist.map((w) => {
      const pat = typeof w === 'string' ? w : (w.pattern || '');
      return itemRow(esc(pat), esc(typeof w === 'object' ? (w.note || w.kind || '') : ''), `<button class="btn btn-sm btn-ghost" type="button" data-wb-wl-remove="${esc(pat)}">删除</button>`);
    }).join('') : emptyBox('暂无网址白名单');
  }
  async function loadWeb() {
    const st = await query('web', 'status');
    renderWeb(st);
  }
  function bindWeb() {
    const card = $('#adv-card-web'); if (!card) return;
    $('#wb-save', card)?.addEventListener('click', async () => {
      const res = await action('web', 'configure', { popup_for_url_block: checked('wb-popup'), scan_https_ports: val('wb-ports').split(/[,\s]+/).map((x) => Number(x)).filter((n) => Number.isFinite(n) && n > 0) });
      if (showResult(res, 'Web 设置已保存')) renderWeb(res);
    });
    $('#wb-trusted-save', card)?.addEventListener('click', async () => {
      const res = await action('web', 'configure', { trusted_processes: csv('wb-trusted') });
      if (showResult(res, '受信任进程已保存')) renderWeb(res);
    });
    $('#wb-cats-save', card)?.addEventListener('click', async () => {
      const blocked = Object.keys(WEB_CATS).filter((c) => checked(`wb-cat-${c}`));
      const res = await action('web', 'configure', { blocked_categories: blocked });
      if (showResult(res, '内容拦截分类已保存')) renderWeb(res);
    });
    $('#wb-ex-add', card)?.addEventListener('click', async () => {
      const res = await action('web', 'add_exclusion', { pattern: val('wb-ex-pattern'), kind: val('wb-ex-kind'), note: val('wb-ex-note') });
      if (showResult(res, '已添加 Web 排除项')) { $('#wb-ex-pattern').value = ''; $('#wb-ex-note').value = ''; loadWeb(); }
    });
    $('#wb-merge-btn', card)?.addEventListener('click', async () => {
      const res = await action('web', 'merge_exclusions', { suffix: val('wb-merge-suffix') });
      if (showResult(res, `已合并 ${res.replaced ?? 0} 条同后缀排除项为 ${res.pattern || ''}`)) { $('#wb-merge-suffix').value = ''; loadWeb(); }
      else if (res && res.suffix) toast(res.error || '没有可合并条目');
    });
    $('#wb-wl-add', card)?.addEventListener('click', async () => {
      const res = await action('web', 'add_whitelist', { pattern: val('wb-wl-pattern'), kind: val('wb-wl-kind') });
      if (showResult(res, '已添加网址白名单')) { $('#wb-wl-pattern').value = ''; loadWeb(); }
    });
    $('#wb-test', card)?.addEventListener('click', async () => {
      const res = await action('web', 'evaluate_url', { url: val('wb-test-url'), process: val('wb-test-proc'), content: '' });
      setPre('wb-result', res);
    });
    card.addEventListener('click', async (e) => {
      const rm = e.target.closest('[data-wb-remove]');
      if (rm) { const res = await action('web', 'remove_exclusion', { item_id: rm.dataset.wbRemove }); if (showResult(res, '已删除排除项')) loadWeb(); return; }
      const ed = e.target.closest('[data-wb-edit]');
      if (ed) {
        const pattern = window.prompt('编辑排除项（域名/URL，支持 *. 通配）', ed.dataset.pattern || '');
        if (pattern === null) return;
        const note = window.prompt('编辑备注（可留空）', ed.dataset.note || '');
        if (note === null) return;
        const res = await action('web', 'edit_exclusion', { item_id: ed.dataset.wbEdit, pattern, note });
        if (showResult(res, '排除项已更新')) loadWeb();
        return;
      }
      const wl = e.target.closest('[data-wb-wl-remove]');
      if (wl) { const res = await action('web', 'remove_whitelist', { item: wl.dataset.wbWlRemove }); if (showResult(res, '已删除网址白名单')) loadWeb(); }
    });
  }

  /* ============================================================ 13. 高启发扫描范围 */
  function renderHeuristic(st) {
    if (!st || st.ok === false) return;
    const active = ['usb', 'download', 'web'].filter((k) => st[k]);
    pill('heuristic', active.length ? active.join('/') : '全部关闭', active.length ? 'warn' : 'ok');
    for (const k of ['usb', 'download', 'web']) { const el = document.getElementById(`hh-${k}`); if (el) el.checked = Boolean(st[k]); }
  }
  async function loadHeuristic() {
    const st = await query('heuristic', 'status');
    renderHeuristic(st);
  }
  function bindHeuristic() {
    const card = $('#adv-card-heuristic'); if (!card) return;
    $('#hh-save', card)?.addEventListener('click', async () => {
      const res = await action('heuristic', 'configure', { usb: checked('hh-usb'), download: checked('hh-download'), web: checked('hh-web') });
      if (showResult(res, '高启发扫描范围已保存')) renderHeuristic(res);
    });
    $('#hh-test', card)?.addEventListener('click', async () => {
      const res = await action('heuristic', 'evaluate', { source: val('hh-source'), file_name: val('hh-file'), signed: checked('hh-signed') });
      setPre('hh-result', res);
    });
  }

  /* ============================================================ 14. 0 日与自动化攻击防护 */
  function renderZeroDay(st) {
    if (!st || st.ok === false) return;
    pill('zeroday', st.enabled ? `${(st.alerts || []).length} 条告警` : '已关闭', (st.alerts || []).length ? 'warn' : (st.enabled ? 'ok' : ''));
    const en = $('#zd-enabled'); if (en) en.checked = Boolean(st.enabled);
    const map = [['zd-burst-window', st.burst_window_s], ['zd-burst-threshold', st.burst_threshold], ['zd-chain-window', st.chain_window_s]];
    map.forEach(([id, v]) => { const el = document.getElementById(id); if (el && document.activeElement !== el && v != null) el.value = v; });
    const stats = $('#zd-stats');
    if (stats) stats.textContent = `观测事件 ${st.stats?.observed || 0} 条 · 短时自动化告警 ${st.stats?.rapid_automation || 0} 次 · 多阶段攻击链告警 ${st.stats?.multi_stage_chain || 0} 次 · 去重冷却 ${st.dedupe_s || 0} 秒`;
    const list = $('#zd-alerts');
    if (list) list.innerHTML = (st.alerts || []).length ? st.alerts.slice().reverse().map((a) => itemRow(
      `${a.rule === 'multi_stage_chain' ? '多阶段攻击链' : '短时批量自动化'} · ${esc(a.actor || a.process || '—')}${badge(a.severity === 'critical' ? '严重' : '高危', a.severity === 'critical' ? 'bad' : 'warn')}`,
      `${esc(a.time || '')} · ${esc(a.detail || '')}<div class="adv-muted">证据：${esc((a.evidence || []).join('；') || '—')} · 建议：${esc(a.recommended_action === 'isolate_process' ? '隔离进程（需人工确认）' : (a.recommended_action || '—'))}</div>`)).join('') : emptyBox('暂无自动化攻击告警');
  }
  async function loadZeroDay() {
    const st = await query('zeroday', 'status');
    renderZeroDay(st);
  }
  function bindZeroDay() {
    const card = $('#adv-card-zeroday'); if (!card) return;
    $('#zd-save', card)?.addEventListener('click', async () => {
      const res = await action('zeroday', 'configure', { enabled: checked('zd-enabled'), burst_window_s: num('zd-burst-window', 10), burst_threshold: num('zd-burst-threshold', 8), chain_window_s: num('zd-chain-window', 60) });
      if (showResult(res, '0 日/自动化攻击防护设置已保存')) renderZeroDay(res);
    });
    $('#zd-clear', card)?.addEventListener('click', async () => {
      const ok = await secureConfirm('清空自动化攻击告警', '确认清空当前告警列表？统计计数不会清零。', '清空', true);
      if (!ok) return;
      const res = await action('zeroday', 'clear');
      if (showResult(res, '告警已清空')) loadZeroDay();
    });
  }

  /* ============================================================ 15. NPU / 推理加速 */
  function renderAccel(st) {
    if (!st || st.ok === false) { pill('accel', '异常'); setPre('ac-result', st); return; }
    const hw = st.hardware || {};
    const hwNames = (hw.devices || []).map((d) => d.name).filter(Boolean);
    const hwText = $('#ac-hardware');
    const device = st.npu_device || hwNames.join('、');
    if (hwText) {
      hwText.textContent = hwNames.length
        ? `本机检测到加速硬件：${hwNames.join('、')}${st.runtime === 'openvino' ? ' · OpenVINO 运行时已加载' : ''}`
        : (hw.error ? `硬件探测：${hw.error}` : '本机未检测到 NPU/加速硬件');
    }
    const runtime = $('#ac-runtime');
    if (runtime) {
      const test = st.selftest || {};
      if (st.npu_ready) {
        runtime.textContent = `NPU 自检通过：${device || 'NPU'} · 初始化 ${test.init_ms ?? 0} ms · 首次推理 ${test.inference_ms ?? 0} ms`;
      } else if (st.npu_error) {
        runtime.textContent = `NPU 未就绪：${st.npu_error}`;
      } else if (st.hardware_available) {
        runtime.textContent = '已检测 NPU 硬件，但未加载可用的 OpenVINO NPU 运行时';
      } else {
        runtime.textContent = st.ort_installed ? `运行时：${st.runtime || 'cpu'} · ${(st.available_providers || []).join(' / ') || 'CPU'}` : 'ONNX Runtime 未安装';
      }
    }
    let label = 'CPU 模式';
    let tone = '';
    if (st.npu_ready) {
      if ((st.preference === 'auto' || st.preference === 'npu') && st.mode === 'npu') {
        label = `NPU 加速中 · ${device || 'NPU'}`; tone = 'ok';
      } else if (st.preference === 'cpu') {
        label = 'NPU 已就绪 · 当前仅 CPU';
      } else {
        label = 'NPU 已就绪 · 回退 CPU';
      }
    } else if (st.preference === 'npu' && st.hardware_available) {
      label = 'NPU 不可用 · 已回退 CPU'; tone = 'warn';
    } else if (st.hardware_available) {
      label = '已检测 NPU 硬件 · 缺少运行时'; tone = 'warn';
    } else if (st.mode && st.mode !== 'cpu') {
      label = `加速可用 · ${st.mode}`; tone = 'ok';
    }
    pill('accel', label, tone);
    const pref = $('#ac-pref'); if (pref) pref.value = st.preference || 'auto';
    setPre('ac-result', {
      preference: st.preference, mode: st.mode, providers: st.providers,
      npu_available: st.npu_available, npu_ready: st.npu_ready,
      npu_device: st.npu_device, npu_error: st.npu_error, selftest: st.selftest,
      runtime: st.runtime, openvino_libs: st.openvino_libs,
      hardware_available: st.hardware_available, hardware: hw,
      ort_installed: st.ort_installed, available_providers: st.available_providers,
      session_stats: st.session_stats, probe_error: st.probe_error, note: st.note,
    });
  }
  async function loadAccel() {
    const st = await query('acceleration', 'status');
    renderAccel(st);
  }
  function bindAccel() {
    const card = $('#adv-card-accel'); if (!card) return;
    $('#ac-save', card)?.addEventListener('click', async () => {
      const res = await action('acceleration', 'configure', { preference: val('ac-pref') });
      if (res.ok) {
        toast(res.mode === 'npu' ? 'NPU 加速已启用（新加载的模型会话生效）' : '推理加速设置已保存（新加载的模型会话生效）');
        renderAccel(res);
      } else { setPre('ac-result', res); toast(`保存失败：${res.error || ''}`); }
    });
    $('#ac-test', card)?.addEventListener('click', async () => {
      const btn = $('#ac-test', card); if (btn) btn.disabled = true;
      try {
        const res = await action('acceleration', 'selftest', {});
        renderAccel(res);
        toast(res.npu_ready ? `NPU 自检通过：${res.npu_device || 'NPU'}` : `NPU 自检未通过：${res.npu_error || '不可用'}`);
      } finally { if (btn) btn.disabled = false; }
    });
  }

  /* ============================================================ 15b. 自适应内存优化 */
  const MEM_PRESSURE_LABELS = { normal: '负载正常', elevated: '负载偏高', high: '高压力' };
  function renderMemory(st, act = null) {
    if (!st || st.ok === false) { pill('memory', '异常'); setPre('mem-result', st); return; }
    const cfg = st.config || {};
    const eff = st.effective || {};
    const stats = st.stats || {};
    pill('memory', cfg.enabled ? `${eff.profile_label || '自适应'} · ${eff.cache_budget_mb ?? 0} MB 缓存` : '已关闭', cfg.enabled ? (eff.pressure === 'high' ? 'warn' : 'ok') : '');
    for (const [id, key] of [['mem-enabled', 'enabled'], ['mem-auto-trim', 'auto_trim'], ['mem-gc', 'gc_on_trim']]) {
      const el = document.getElementById(id); if (el) el.checked = Boolean(cfg[key]);
    }
    const tier = $('#mem-tier'); if (tier) tier.value = cfg.force_tier || 'auto';
    const interval = $('#mem-interval'); if (interval && document.activeElement !== interval) interval.value = cfg.min_interval_s ?? 60;
    const metrics = $('#mem-metrics');
    if (metrics) {
      const mc = (title, value, sub) => `<div class="adv-item"><div class="adv-item-main"><div class="adv-item-title">${esc(title)}</div><div class="adv-item-sub">${esc(value)} · ${esc(sub)}</div></div></div>`;
      metrics.innerHTML = [
        mc('系统预分级', `${eff.family_label || '未知系统'} · ${eff.total_gb ?? 0} GB`, `${eff.tier_label || '—'}${eff.forced ? '（手动指定）' : ''}`),
        mc('实时内存负载', `${eff.load_percent ?? 0}% · ${MEM_PRESSURE_LABELS[eff.pressure] || eff.pressure || '—'}`, `可用 ${eff.available_gb ?? 0} GB`),
        mc('动态资源预算', `缓存 ${eff.cache_budget_mb ?? 0} MB · 并发 ${eff.scan_workers ?? 1}`, `工作集阈值 ${eff.trim_threshold_mb ?? 0} MB`),
        mc('DreamAV 进程内存', `工作集 ${eff.own_working_set_mb ?? 0} MB`, `私有 ${eff.own_private_mb ?? 0} MB · ${eff.should_trim ? '超过阈值，可回收' : '处于阈值内'}`),
        mc('上次回收', st.last_trim?.time || '尚未回收', st.last_trim?.time ? `${st.last_trim.before_mb ?? 0} → ${st.last_trim.after_mb ?? 0} MB · 释放 ${st.last_trim.freed_mb ?? 0} MB` : '未执行过工作集回收'),
        mc('累计回收', `${stats.trims ?? 0} 次`, `释放约 ${((Number(stats.trimmed_bytes) || 0) / 1048576).toFixed(1)} MB`),
      ].join('');
    }
    const summary = $('#mem-summary');
    if (summary) {
      summary.textContent = `按 ${eff.family_label || '当前系统'} 与物理内存容量预分为「${eff.tier_label || '—'}」，再随实时负载动态缩放预算：缓存 ${eff.cache_budget_mb ?? 0} MB、扫描并发 ${eff.scan_workers ?? 1}、工作集回收阈值 ${eff.trim_threshold_mb ?? 0} MB。只回收 DreamAV 自身工作集，不触碰其他进程。`;
    }
    const hist = $('#mem-history');
    if (hist) {
      const rows = (st.history || []).slice(-8).reverse();
      hist.innerHTML = rows.length ? rows.map((h) => itemRow(
        `${esc(h.time || '')} · ${esc(h.tier || '')} / ${esc(h.profile || '')} · 负载 ${esc(h.load_percent ?? 0)}%`,
        `工作集 ${esc(h.own_working_set_mb ?? 0)} MB · 缓存 ${esc(h.cache_budget_mb ?? 0)} MB · 并发 ${esc(h.scan_workers ?? 1)}`)).join('') : emptyBox('暂无采样（可点击“立即评估并优化”）');
    }
    const out = act ? { action: act, last_trim: st.last_trim || {} } : {
      tier: eff.tier, profile: eff.profile, pressure: eff.pressure,
      cache_budget_mb: eff.cache_budget_mb, scan_workers: eff.scan_workers,
      trim_threshold_mb: eff.trim_threshold_mb, own_working_set_mb: eff.own_working_set_mb,
      last_trim: st.last_trim || {},
    };
    setPre('mem-result', out);
  }
  async function loadMemory() {
    const st = await query('memory', 'status');
    renderMemory(st);
  }
  function bindMemory() {
    const card = $('#adv-card-memory'); if (!card) return;
    $('#mem-save', card)?.addEventListener('click', async () => {
      const res = await action('memory', 'configure', {
        enabled: checked('mem-enabled'), auto_trim: checked('mem-auto-trim'), gc_on_trim: checked('mem-gc'),
        force_tier: val('mem-tier') || 'auto', min_interval_s: num('mem-interval', 60),
      });
      if (showResult(res, '内存自适应设置已保存')) renderMemory(res);
      else setPre('mem-result', res);
    });
    $('#mem-apply', card)?.addEventListener('click', async () => {
      const res = await action('memory', 'apply', { ignore_cooldown: true });
      if (!res.ok) { setPre('mem-result', res); toast(`内存优化失败：${res.error || '未知错误'}`); return; }
      const act = res.action || {};
      if (act.trimmed) toast(`已评估内存并回收自身工作集，释放约 ${((Number(act.freed_bytes) || 0) / 1048576).toFixed(1)} MB`);
      else {
        const reasons = { within_budget: '当前工作集在动态阈值内，无需回收', disabled: '自适应内存优化已关闭', auto_trim_disabled: '自动回收已关闭', cooldown: '距离上次回收时间过短' };
        toast(reasons[act.reason] || `评估完成：${act.reason || '未执行回收'}`);
      }
      await loadMemory();
      setPre('mem-result', { action: act });
    });
  }

  /* ============================================================ 16. 可选外部引擎 */
  function renderOem(st) {
    if (!st || st.ok === false) { setPre('oem-result', st); return; }
    const installed = (st.slots || []).filter((s) => s.enabled && s.installed).length;
    pill('oem', installed ? `${installed} 个槽位已启用` : '未启用');
    const ref = $('#oem-reference');
    if (ref) ref.textContent = st.reference?.available ? `参考 OEM 引擎可用：${st.reference.path || ''}` : `参考 OEM 引擎不可用：${st.reference?.error || '未构建'}`;
    const wrap = $('#oem-slots');
    if (!wrap) return;
    wrap.innerHTML = (st.slots || []).map((s) => `<div class="adv-row" data-oem-row="${esc(s.slot)}">
      <strong>${esc(s.slot === 'slot1' ? '槽位 1' : '槽位 2')}</strong>
      <input class="enh-input" id="oem-label-${esc(s.slot)}" placeholder="显示名称" value="${esc(s.label || '')}" style="max-width:140px" />
      <input class="enh-input" id="oem-cmd-${esc(s.slot)}" placeholder="可执行文件完整路径（及可选参数用空格分隔）" value="${esc((s.command || []).join(' '))}" />
      <label class="enh-switch"><input type="checkbox" id="oem-enabled-${esc(s.slot)}" ${s.enabled ? 'checked' : ''} /><span class="enh-switch-track"></span><span class="enh-switch-text">启用</span></label>
      <input class="enh-input" id="oem-timeout-${esc(s.slot)}" type="number" min="1" max="300" value="${esc(s.timeout_s || 20)}" style="max-width:76px" title="超时秒" />
      <button class="btn btn-sm btn-secondary" type="button" data-oem-probe="${esc(s.slot)}">探测</button>
      <button class="btn btn-sm btn-primary" type="button" data-oem-save="${esc(s.slot)}">保存</button>
      <span class="adv-muted">${s.installed ? '已检测到可执行文件' : '未安装或路径不存在'}</span></div>`).join('');
  }
  async function loadOem() {
    const st = await query('oem', 'status');
    renderOem(st);
  }
  function bindOem() {
    const card = $('#adv-card-oem'); if (!card) return;
    card.addEventListener('click', async (e) => {
      const save = e.target.closest('[data-oem-save]');
      if (save) {
        const slot = save.dataset.oemSave;
        const cmd = val(`oem-cmd-${slot}`);
        const res = await action('oem', 'configure', { slot, label: val(`oem-label-${slot}`), command: cmd, enabled: checked(`oem-enabled-${slot}`), timeout_s: num(`oem-timeout-${slot}`, 20) });
        if (showResult(res, `${slot} 已保存`)) loadOem(); else setPre('oem-result', res);
        return;
      }
      const probe = e.target.closest('[data-oem-probe]');
      if (probe) { const res = await action('oem', 'probe', { slot: probe.dataset.oemProbe }); setPre('oem-result', res); }
    });
    $('#oem-scan', card)?.addEventListener('click', async () => {
      const res = await action('oem', 'scan', { slot: val('oem-scan-slot'), path: val('oem-scan-path') });
      setPre('oem-result', res);
      if (res.ok) toast(`外部引擎裁决：${res.verdict || 'unknown'}`); else toast(`扫描失败：${res.error || ''}`);
    });
    $('#oem-install-ref', card)?.addEventListener('click', async () => {
      const slot = val('oem-scan-slot') || 'slot1';
      const res = await action('oem', 'install_reference', { slot });
      if (showResult(res, `Rust 参考 OEM 引擎已接入 ${slot}`)) loadOem(); else setPre('oem-result', res);
    });
  }

  /* ============================================================ 17. 密码管理器 */
  function renderPasswords(st, entries = null) {
    if (!st || st.ok === false) return;
    pill('passwords', !st.initialized ? '未初始化' : (st.locked ? '已锁定' : `已解锁 · ${st.entries_count ?? 0} 项`), st.unlocked ? 'ok' : '');
    const initRow = $('#pm-init-row'); if (initRow) initRow.hidden = Boolean(st.initialized);
    const unlockRow = $('#pm-unlock-row'); if (unlockRow) unlockRow.hidden = !st.initialized || Boolean(st.unlocked);
    const body = $('#pm-body'); if (body) body.hidden = !st.unlocked;
    if (st.unlocked && entries) {
      const list = $('#pm-list');
      if (list) list.innerHTML = entries.length ? entries.map((e) => itemRow(
        `${esc(e.name)} · ${esc(e.username || '—')}`,
        `${e.url ? esc(e.url) + ' · ' : ''}密码 ${esc(e.password_masked || '••••••••')}（${esc(e.password_length || 0)} 位）${e.notes ? ' · ' + esc(e.notes) : ''}`,
        `<button class="btn btn-sm btn-secondary" type="button" data-pm-reveal="${esc(e.id)}">显示密码</button><button class="btn btn-sm btn-ghost" type="button" data-pm-delete="${esc(e.id)}">删除</button>`)).join('') : emptyBox('暂无密码条目');
    } else if (body && body.hidden) {
      const list = $('#pm-list'); if (list) list.innerHTML = emptyBox('解锁后可查看与添加密码条目');
    }
  }
  async function loadPasswords() {
    const st = await query('passwords', 'status');
    if (st.ok === false) return;
    if (st.unlocked) { const list = await query('passwords', 'list', { query: val('pm-search') }); renderPasswords(st, list.items || []); }
    else renderPasswords(st);
  }
  function bindPasswords() {
    const card = $('#adv-card-passwords'); if (!card) return;
    $('#pm-init', card)?.addEventListener('click', async () => {
      const ok = await secureConfirm('创建密码管理器密码库', '将使用 scrypt 派生密钥并以 AES-256-GCM 加密整个密码清单，主密码无法找回。确认创建？', '创建');
      if (!ok) return;
      const res = await action('passwords', 'initialize', { password: val('pm-init-pwd') });
      if (showResult(res, '密码库已创建并解锁')) { $('#pm-init-pwd').value = ''; loadPasswords(); }
    });
    $('#pm-unlock', card)?.addEventListener('click', async () => {
      const res = await action('passwords', 'unlock', { password: val('pm-unlock-pwd') });
      if (showResult(res, '密码库已解锁')) { $('#pm-unlock-pwd').value = ''; loadPasswords(); }
    });
    $('#pm-lock', card)?.addEventListener('click', async () => {
      const res = await action('passwords', 'lock'); if (showResult(res, '密码库已锁定')) loadPasswords();
    });
    $('#pm-add', card)?.addEventListener('click', async () => {
      const res = await action('passwords', 'add_entry', { name: val('pm-name'), username: val('pm-user'), password: val('pm-pwd'), url: val('pm-url'), notes: val('pm-notes') });
      if (showResult(res, '密码条目已加密保存')) { ['pm-name', 'pm-user', 'pm-pwd', 'pm-url', 'pm-notes'].forEach((id) => { const el = document.getElementById(id); if (el) el.value = ''; }); loadPasswords(); }
    });
    $('#pm-gen', card)?.addEventListener('click', async () => {
      const res = await query('passwords', 'generate', { length: num('pm-gen-len', 20) });
      if (res.ok) { $('#pm-pwd').value = res.password; toast(`已生成强密码（${res.strength?.label || ''}，熵 ${res.strength?.entropy_bits || 0} bit）`); }
      else toast(`生成失败：${res.error || ''}`);
    });
    $('#pm-search-btn', card)?.addEventListener('click', loadPasswords);
    card.addEventListener('click', async (e) => {
      const rv = e.target.closest('[data-pm-reveal]');
      if (rv) {
        const res = await query('passwords', 'reveal', { entry_id: rv.dataset.pmReveal });
        if (res.ok) { window.alert(`条目：${res.item.name}\n用户名：${res.item.username || ''}\n密码：${res.item.password}\n网址：${res.item.url || ''}\n备注：${res.item.notes || ''}`); }
        else toast(`读取失败：${res.error || ''}`);
        return;
      }
      const rm = e.target.closest('[data-pm-delete]');
      if (rm) {
        const ok = await secureConfirm('删除密码条目', '删除后无法恢复。确认删除该密码条目？', '删除', true); if (!ok) return;
        const res = await action('passwords', 'delete_entry', { entry_id: rm.dataset.pmDelete });
        if (showResult(res, '条目已删除')) loadPasswords();
      }
    });
  }

  /* ============================================================ 18. 身份泄漏监控 */
  function renderIdentity(st, result = null) {
    if (!st || st.ok === false) { setPre('id-result', st); return; }
    lastIdentity = st;
    const accounts = st.accounts || [];
    const breached = accounts.filter((a) => a.last_breached).length;
    pill('identity', breached ? `${breached} 个邮箱有泄漏` : `${accounts.length} 个邮箱`, breached ? 'bad' : 'ok');
    const acc = $('#id-accounts');
    if (acc) acc.innerHTML = accounts.length ? accounts.map((a) => itemRow(
      `${esc(a.email)}${a.last_breached === true ? badge('发现泄漏', 'bad') : (a.last_breached === false ? badge('未发现', 'ok') : '')}`,
      `${a.note ? esc(a.note) + ' · ' : ''}上次检查：${esc(a.last_checked || '尚未检查')} · 累计命中 ${esc(a.breach_count || 0)} 次`,
      `<button class="btn btn-sm btn-ghost" type="button" data-id-remove="${esc(a.id)}">删除</button>`)).join('') : emptyBox('暂无监控邮箱');
    const ev = $('#id-events');
    if (ev) {
      const rows = (st.events || []).slice(-20).reverse();
      ev.innerHTML = rows.length ? rows.map((e) => itemRow(
        `${esc(e.email)}${e.breached ? badge('命中泄漏指纹', 'bad') : badge('未命中', 'ok')}${e.source === 'local' ? badge('离线') : badge('在线 k-匿名')}`,
        `${esc(e.time || '')} · SHA-1 前缀 ${esc(e.prefix || '')}${e.error ? ' · ' + esc(e.error) : ''}`)).join('') : emptyBox('暂无检查记录');
    }
    if (result) setPre('id-result', result);
  }
  async function loadIdentity() {
    const st = await query('identity', 'status');
    renderIdentity(st);
  }
  function bindIdentity() {
    const card = $('#adv-card-identity'); if (!card) return;
    $('#id-add', card)?.addEventListener('click', async () => {
      const res = await action('identity', 'add_account', { email: val('id-email'), note: val('id-note') });
      if (showResult(res, '已添加监控邮箱')) { $('#id-email').value = ''; $('#id-note').value = ''; loadIdentity(); }
    });
    $('#id-check-all', card)?.addEventListener('click', async () => {
      const res = await action('identity', 'check_accounts');
      if (res.ok) { toast(`离线检查完成：${res.count} 个邮箱，${res.breached} 个命中本地指纹`); loadIdentity(); setPre('id-result', { count: res.count, breached: res.breached, results: (res.results || []).map((r) => ({ email: r.email, breached: r.breached, source: r.source, recommendation: r.recommendation })) }); }
      else toast(`检查失败：${res.error || ''}`);
    });
    $('#id-hash-add', card)?.addEventListener('click', async () => {
      const res = await action('identity', 'add_local_hash', { hash: val('id-hash') });
      if (showResult(res, `已添加本地泄漏指纹（共 ${res.count ?? 0} 条）`)) $('#id-hash').value = '';
    });
    card.addEventListener('click', async (e) => {
      const rm = e.target.closest('[data-id-remove]');
      if (rm) { const res = await action('identity', 'remove_account', { account_id: rm.dataset.idRemove }); if (showResult(res, '已删除监控邮箱')) loadIdentity(); }
    });
  }

  /* ============================================================ 19. 隐私清理 */
  function renderCleanerScan(st) {
    const list = $('#cl-list');
    if (!st || st.ok === false) { if (list) list.innerHTML = emptyBox((st && st.error) || '扫描失败'); setPre('cl-result', st); return; }
    cleanerItems = st.items || [];
    pill('cleaner', `${st.count || 0} 项 · ${st.total_mb || 0} MB`, st.count ? 'warn' : 'ok');
    if (list) list.innerHTML = cleanerItems.length ? cleanerItems.map((i) => itemRow(
      `${esc(i.name)} <span class="adv-muted">(${esc(i.category)})</span>`,
      `${esc(i.path)} · ${esc((Number(i.size) / 1024).toFixed(1))} KB · ${esc(i.time || '')}`,
      `<label class="enh-switch"><input type="checkbox" data-cl-check="${esc(i.id)}" checked /><span class="enh-switch-track"></span><span class="enh-switch-text">选中</span></label>`)).join('') : emptyBox('没有可清理的缓存/临时文件');
    setPre('cl-result', { count: st.count, total_mb: st.total_mb, by_category: st.by_category, skipped_protected: st.skipped_protected, protected_note: st.protected_note });
  }
  function selectedCleanerIds() {
    return $$('[data-cl-check]').filter((x) => x.checked).map((x) => x.dataset.clCheck);
  }
  async function loadCleaner() {
    const st = await query('cleaner', 'status');
    if (st.ok === false) return;
    pill('cleaner', `${(st.roots || []).length} 个根目录`);
    const roots = $('#cl-roots'); if (roots && document.activeElement !== roots) roots.value = (st.roots || []).join('\n');
    const def = $('#cl-default');
    if (def) def.textContent = (st.default_roots || []).length ? `默认候选目录（不会自动清理）：${st.default_roots.join('；')}` : '未发现默认浏览器缓存目录，请手动填写要扫描的根目录。';
  }
  function bindCleaner() {
    const card = $('#adv-card-cleaner'); if (!card) return;
    $('#cl-save', card)?.addEventListener('click', async () => {
      const res = await action('cleaner', 'configure', { roots: lines('cl-roots') });
      if (showResult(res, '清理根目录已保存')) { const roots = $('#cl-roots'); if (roots) roots.value = (res.roots || []).join('\n'); loadCleaner(); }
    });
    $('#cl-scan', card)?.addEventListener('click', async () => {
      const roots = lines('cl-roots');
      const res = await query('cleaner', 'scan', roots.length ? { roots } : {});
      renderCleanerScan(res);
      if (res.ok) toast(`扫描完成：${res.count} 项，共 ${res.total_mb} MB`);
    });
    const runClean = async (dryRun) => {
      const ids = selectedCleanerIds();
      if (!ids.length && !dryRun) { toast('请先扫描并选择要清理的项'); return; }
      if (!dryRun) { const ok = await secureConfirm('清理选中的缓存/临时文件', `将永久删除 ${ids.length} 项缓存/临时文件；Cookie、登录数据、历史、书签不会进入清理列表。确认清理？`, '清理', true); if (!ok) return; }
      const res = await action('cleaner', 'clean', { item_ids: ids, dry_run: dryRun });
      setPre('cl-result', res);
      if (res.ok) { toast(dryRun ? `预览：可清理 ${res.count} 项，释放 ${res.freed_mb} MB` : `已清理 ${res.count} 项，释放 ${res.freed_mb} MB`); if (!dryRun) { const roots = lines('cl-roots'); const scan = await query('cleaner', 'scan', roots.length ? { roots } : {}); renderCleanerScan(scan); } }
      else toast(`清理失败：${res.error || (res.errors && res.errors[0] && res.errors[0].error) || '未知错误'}`);
    };
    $('#cl-preview', card)?.addEventListener('click', () => runClean(true));
    $('#cl-run', card)?.addEventListener('click', () => runClean(false));
  }

  /* ============================================================ 20. 浏览器插件管理 */
  function renderExtensions(res) {
    const list = $('#ext-list'); if (!list) return;
    if (!res || res.ok === false) { list.innerHTML = emptyBox((res && res.error) || '扫描失败'); return; }
    lastExtensions = res.items || [];
    pill('extensions', `${res.count || 0} 个 · ${res.risky_count || 0} 个有风险`, res.risky_count ? 'warn' : 'ok');
    list.innerHTML = lastExtensions.length ? lastExtensions.map((x) => {
      const tone = x.level === 'high' ? 'bad' : x.level === 'medium' ? 'warn' : 'ok';
      return itemRow(
        `${esc(x.name || x.id)} ${badge(`风险 ${x.score || 0} · ${x.level === 'high' ? '高' : x.level === 'medium' ? '中' : '低'}`, tone)}${badge(x.format || '')}`,
        `${esc(x.id)} · 版本 ${esc(x.version || '—')} · ${esc(x.path || '')}<div class="adv-muted">${esc((x.reasons || []).join('；') || x.description || '')}</div>`,
        `<button class="btn btn-sm btn-secondary" type="button" data-ext-remove="${esc(x.id)}">移出/卸载</button>`);
    }).join('') : emptyBox('未发现浏览器插件（请确认目录后重试）');
    setPre('ext-result', { roots: res.roots || [], count: res.count, risky_count: res.risky_count, skipped: res.skipped, removed: res.removed || [] });
  }
  async function loadExtensions() {
    const st = await query('extensions', 'status');
    if (st.ok === false) return;
    pill('extensions', `${(st.removed || []).length} 条移除记录`);
    const roots = $('#ext-roots'); if (roots && document.activeElement !== roots) roots.value = (st.custom_roots || []).join('\n');
    const def = $('#ex-default');
    if (def) def.textContent = (st.default_roots || []).length ? `默认插件目录：${st.default_roots.join('；')}` : '未发现默认插件目录，请填写自定义目录后扫描。';
  }
  function bindExtensions() {
    const card = $('#adv-card-extensions'); if (!card) return;
    $('#ex-save-roots', card)?.addEventListener('click', async () => {
      const res = await action('extensions', 'configure', { roots: lines('ex-roots') });
      if (showResult(res, '插件目录已保存')) loadExtensions();
    });
    $('#ext-scan', card)?.addEventListener('click', async () => {
      const roots = lines('ex-roots');
      const res = await query('extensions', 'scan', roots.length ? { roots } : {});
      setPre('ext-result', res);
      renderExtensions(res);
      if (res.ok) toast(`扫描完成：${res.count} 个插件，${res.risky_count} 个需关注`);
    });
    card.addEventListener('click', async (e) => {
      const rm = e.target.closest('[data-ext-remove]');
      if (!rm) return;
      const ok = await secureConfirm('移出浏览器插件', '插件目录将被移动到 DreamAV 数据目录的 quarantined_extensions 隔离备份，可手动恢复；重启浏览器后生效。确认移出？', '移出插件', true);
      if (!ok) return;
      const res = await action('extensions', 'remove_extension', { extension_id: rm.dataset.extRemove });
      if (showResult(res, '插件已移至隔离备份')) { const roots = lines('ex-roots'); const scan = await query('extensions', 'scan', roots.length ? { roots } : {}); renderExtensions(scan); }
      else setPre('ext-result', res);
    });
  }

  /* ============================================================ 21. 多语言 */
  const PANEL_TITLES = { '': '安全扫描', suite: '安全体验中心', guard: '主动防御', trace: '威胁溯源', fileprotect: '高级文件保护', network: '网络控制', quarantine: '隔离区', trust: '信任区', urls: '恶意网址库', log: '日志', timeline: '安全时间线', reports: '报告', engines: '引擎详情', cobra: '烛龙引擎', sandbox: 'SandboxCatch', about: '关于' };
  function applyBundle(bundle) {
    if (!bundle || !bundle.ok) return;
    localeBundle = bundle;
    const t = bundle.translations || {};
    $$('[data-i18n]').forEach((el) => { const key = el.dataset.i18n; if (t[key]) el.textContent = t[key]; });
    const setTitle = (sel, key) => { const el = $(sel); if (el) el.textContent = t[key]; };
    const toolSuite = $('.tool-link[data-toolbox-target="suite"]');
    if (toolSuite && t['nav.suite']) {
      const label = toolSuite.querySelector('.tool-link-copy b'); if (label) label.textContent = t['nav.suite'];
      toolSuite.setAttribute('aria-label', t['nav.suite']);
    }
    const moreSuite = $('[data-rail-panel="suite"]'); if (moreSuite && t['nav.suite']) moreSuite.textContent = t['nav.suite'];
    const active = (document.body.dataset.panel || '');
    if (active && PANEL_TITLES[active]) {
      const curTitle = (t['nav.suite'] && active === 'suite') ? t['nav.suite'] : PANEL_TITLES[active];
      const titleEl = $('#panel-title'); if (titleEl) titleEl.textContent = curTitle;
      const topEl = $('#topbar-section'); if (topEl) topEl.textContent = curTitle;
    }
    document.documentElement.lang = bundle.locale || 'zh-CN';
    const sel = $('#i18n-locale');
    if (sel) {
      sel.innerHTML = (bundle.supported || []).map((x) => `<option value="${esc(x.code)}"${x.code === bundle.locale ? ' selected' : ''}>${esc(x.name)}</option>`).join('');
    }
    const meta = $('#i18n-meta');
    if (meta) {
      const tagged = $$('[data-i18n]').length;
      meta.textContent = `当前：${bundle.name || bundle.locale}（${bundle.locale}） · 已翻译 ${(bundle.keys || []).length} 个界面键 · 当前页 ${tagged} 个元素已接入多语言 · 主界面固定文案仍为简体中文 · ${bundle.note || ''}`;
    }
  }
  async function loadI18n(apply = true) {
    const st = await query('i18n', 'status');
    if (st.ok === false) return;
    const bundle = await api('i18n_bundle', '');
    if (bundle && bundle.ok) {
      applyBundle(bundle);
      pill('i18n', bundle.name || bundle.locale, 'ok');
    } else if (st.ok) {
      pill('i18n', st.locale_name || st.locale);
    }
  }
  function bindI18n() {
    const card = $('#adv-card-i18n'); if (!card) return;
    $('#i18n-apply', card)?.addEventListener('click', async () => {
      const code = val('i18n-locale'); if (!code) return;
      const res = await action('i18n', 'set_locale', { locale: code });
      if (res.ok) {
        applyBundle(res);
        pill('i18n', res.name || res.locale, 'ok');
        toast(`界面语言已切换：${res.name || res.locale}`);
      } else toast(`切换失败：${res.error || ''}`);
    });
  }

  /* ============================================================ 总览/加载/绑定 */
  async function loadOverview() {
    const st = await api('advanced_status');
    const pillEl = $('#adv-overview-pill');
    if (!st || st.ok === false) {
      if (pillEl) { pillEl.textContent = '异常'; pillEl.dataset.tone = 'bad'; }
      const meta = $('#adv-overview-meta'); if (meta) meta.textContent = (st && st.error) || '高级防护能力自检不可用';
      const checklist = $('#adv-checklist'); if (checklist) checklist.innerHTML = emptyBox((st && st.error) || '读取失败');
      return;
    }
    if (pillEl) { pillEl.textContent = '运行正常'; pillEl.dataset.tone = 'ok'; }
    const meta = $('#adv-overview-meta');
    if (meta) meta.textContent = `共 ${(st.checklist || []).length} 项能力 · ${(st.checklist || []).filter((x) => x.ready).length} 项就绪`;
    const checklist = $('#adv-checklist');
    if (checklist) checklist.innerHTML = (st.checklist || []).map((x) => itemRow(
      esc(x.label), '', badge(x.ready ? '就绪' : '未就绪', x.ready ? 'ok' : 'warn'))).join('');
  }
  async function refreshAll() {
    if (busy) return;
    busy = true;
    try {
      await loadOverview();
      await Promise.allSettled([
        loadInstall(), loadDriver(), loadExec(), loadSensitive(), loadZeroTrust(), loadLogs(), loadPwdGuard(),
        loadBrute(), loadTraffic(), loadCapture(), loadEncrypted(), loadWeb(), loadHeuristic(), loadZeroDay(),
        loadAccel(), loadMemory(), loadOem(), loadPasswords(), loadIdentity(), loadCleaner(), loadExtensions(), loadI18n(false),
      ]);
    } finally { busy = false; }
  }

  function bindAll() {
    bindInstall(); bindDriver(); bindExec(); bindSensitive(); bindZeroTrust(); bindLogs(); bindPwdGuard();
    bindBrute(); bindTraffic(); bindCapture(); bindEncrypted(); bindWeb(); bindHeuristic(); bindZeroDay();
    bindAccel(); bindMemory(); bindOem(); bindPasswords(); bindIdentity(); bindCleaner(); bindExtensions(); bindI18n();
    $('#adv-refresh-all')?.addEventListener('click', () => { refreshAll(); toast('正在刷新高级防护中心'); });
  }

  let openBound = false;
  async function open() {
    buildCards();
    openBound = true;
    await refreshAll();
  }

  window.DreamAVAdvancedSuite = { open, refresh: refreshAll, query, action, build: buildCards };
})();