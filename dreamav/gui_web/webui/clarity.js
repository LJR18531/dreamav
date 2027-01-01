/* DreamAV 界面减法层（Clarity）
 *
 * 设计目标：保留全部既有能力与 DOM ID，只重排信息架构、收起低频选项：
 *   - 左侧只保留 5 个一级入口；
 *   - 工具箱按常用 / 防护与隐私 / 深度分析分组，可搜索；
 *   - 主动防御概览：关键状态 + 策略 + 组件 + 事件，低频状态收进折叠区；
 *   - 高级防护按 4 个页内标签归类，默认只显示常用防护；
 *   - 标准模式 / 专家模式切换，模式与页内标签记忆到 localStorage。
 */
(() => {
  'use strict';

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const MODE_KEY = 'dreamav.uiMode.v1';
  const SUITE_KEY = 'dreamav.suiteTab.v1';
  const ADV_KEY = 'dreamav.advTab.v1';

  const readStore = (key, fallback = '') => {
    try { return localStorage.getItem(key) || fallback; } catch { return fallback; }
  };
  const writeStore = (key, value) => {
    try { localStorage.setItem(key, value); } catch { /* 隐私模式忽略 */ }
  };

  let uiMode = document.documentElement.dataset.uiMode === 'expert' ? 'expert' : 'standard';
  let applySuiteTab = () => {};
  let applyAdvTab = () => {};
  let applyToolboxFilter = () => {};
  let syncSettingsUI = () => {};
  let syncAdvOverview = () => {};

  /* ------------------------------------------------------------ 被动防御：卡片迁移与高级选项折叠 */
  /* 主动防御页只保留「防护体检 + 防护状态」；其余卡片搬到设置页「主动防御配置」分区。 */
  const SETTINGS_GUARD_GROUPS = {
    policy: { label: '防护配置', cards: ['guard-policy-card', 'access-card', 'onboarding-card', 'settings-guide-card', 'defense-posture-card', 'guard-pending-card', 'guard-events-card'] },
    defense: { label: '病毒防御', cards: ['memory-card', 'api-defense-card', 'amsi-card', 'enhanced-defense-card', 'guard-decoy-card'] },
    driver: { label: '驱动后端', cards: ['wesp-card', 'r0-file-panel', 'self-ppl-card'] },
    network: { label: '网络 / ETW', cards: ['network-enh-card', 'guard-network-card', 'etw-card', 'wfp-card'] },
    rules: { label: '规则中心', cards: ['guard-protected-card', 'guard-rules-card', 'rule-studio-card'] },
  };
  let applySettingsGuardTab = () => {};

  function setupGuardClarity() {
    // 1) 把主动防御卡片搬进设置页对应分组（保留全部 DOM ID 与事件绑定）
    for (const [key, group] of Object.entries(SETTINGS_GUARD_GROUPS)) {
      const body = document.getElementById(`settings-guard-group-${key}`);
      if (!body) continue;
      for (const id of group.cards) {
        const card = document.getElementById(id);
        if (card && card.parentElement !== body) body.appendChild(card);
      }
    }

    // 2) 防护策略卡片：核心开关常驻，高级开关收进“显示高级选项”。
    const policyCard = document.getElementById('guard-policy-card');
    if (policyCard && !document.getElementById('guard-advanced-options')) {
      const modules = policyCard.querySelector('.guard-modules');
      const actions = policyCard.querySelector('.sandbox-actions');
      if (modules && actions) {
        const extra = document.createElement('div');
        extra.className = 'clarity-extra';
        extra.id = 'guard-advanced-options';
        let node = modules.nextElementSibling;
        while (node && node !== actions) {
          const next = node.nextElementSibling;
          extra.appendChild(node);
          node = next;
        }
        const reveal = document.createElement('button');
        reveal.type = 'button';
        reveal.className = 'clarity-reveal';
        reveal.id = 'guard-advanced-toggle';
        reveal.setAttribute('aria-expanded', 'false');
        reveal.innerHTML = '<span class="clarity-reveal-main">显示高级选项</span><span class="clarity-reveal-sub">行为链、R0 联动、自适应熔断、爆破与横向防护、监控目录</span>';
        actions.before(extra, reveal);
        reveal.addEventListener('click', () => {
          const open = extra.classList.toggle('is-open');
          reveal.setAttribute('aria-expanded', String(open));
          const label = reveal.querySelector('.clarity-reveal-main');
          if (label) label.textContent = open ? '收起高级选项' : '显示高级选项';
        });
      }
    }
  }

  /* ------------------------------------------------------------ 设置页：主动防御配置分区 */
  function setupSettingsGuardClarity() {
    const tabs = $('#settings-guard-tabs');
    if (!tabs) return;

    let active = readStore('dreamav.settingsGuardTab.v1', 'policy');
    applySettingsGuardTab = () => {
      if (!SETTINGS_GUARD_GROUPS[active]) active = 'policy';
      $$('#settings-guard-tabs [data-settings-guard-tab]').forEach((button) => {
        const on = button.dataset.settingsGuardTab === active;
        button.classList.toggle('is-active', on);
        button.setAttribute('aria-selected', String(on));
      });
      $$('.settings-guard-group').forEach((group) => {
        group.hidden = group.id !== `settings-guard-group-${active}`;
      });
    };
    tabs.addEventListener('click', (event) => {
      const button = event.target.closest('[data-settings-guard-tab]');
      if (!button) return;
      active = button.dataset.settingsGuardTab;
      writeStore('dreamav.settingsGuardTab.v1', active);
      applySettingsGuardTab();
    });
    applySettingsGuardTab();

    // 旧主动防御子标签的深链（工具箱/威胁溯源等入口）统一落到对应分区
    document.addEventListener('dreamav:guard-tab', (event) => {
      const tab = event.detail && event.detail.tab;
      if (tab && SETTINGS_GUARD_GROUPS[tab]) {
        active = tab;
        writeStore('dreamav.settingsGuardTab.v1', active);
        applySettingsGuardTab();
      }
    });
    window.__dreamavOpenSettingsGuard = (tab) => {
      if (tab && SETTINGS_GUARD_GROUPS[tab]) {
        active = tab;
        writeStore('dreamav.settingsGuardTab.v1', active);
      }
      applySettingsGuardTab();
    };
  }

  /* ------------------------------------------------------------ 安全体验中心：两个二级标签 */
  function setupSuiteClarity() {
    const view = $('.panel-view[data-view="suite"]');
    if (!view) return;
    const groups = {
      efficiency: ['suite-scenario-card', 'suite-unlocker-card', 'suite-netdoctor-card', 'suite-sysrepair-card', 'suite-popup-card', 'suite-notification-card', 'suite-rightclick-card'],
      privacy: ['suite-vault-card', 'suite-mail-card', 'suite-url-card', 'suite-privacy-card', 'suite-shred-card'],
    };
    Object.entries(groups).forEach(([group, ids]) => {
      ids.forEach((id) => {
        const card = document.getElementById(id);
        if (card) card.dataset.suiteGroup = group;
      });
    });
    const saved = readStore(SUITE_KEY, 'efficiency');
    applySuiteTab = (tab) => {
      const current = groups[tab] ? tab : 'efficiency';
      view.dataset.activeTab = current;
      writeStore(SUITE_KEY, current);
      $$('#suite-tabs [data-suite-tab]').forEach((button) => {
        const on = button.dataset.suiteTab === current;
        button.classList.toggle('is-active', on);
        button.setAttribute('aria-selected', String(on));
      });
    };
    $$('#suite-tabs [data-suite-tab]').forEach((button) => {
      button.addEventListener('click', () => applySuiteTab(button.dataset.suiteTab));
    });
    applySuiteTab(saved);
  }

  /* ------------------------------------------------------------ 高级防护中心：四个二级标签 */
  function setupAdvancedClarity() {
    const view = $('.panel-view[data-view="advanced"]');
    if (!view) return;
    const groups = {
      common: ['install', 'exec', 'zerotrust'],
      system: ['driver', 'sensitive', 'logs', 'pwdguard', 'brute', 'heuristic', 'zeroday', 'accel', 'memory', 'oem'],
      network: ['traffic', 'capture', 'encrypted', 'web', 'passwords', 'identity', 'cleaner', 'extensions'],
      ui: ['i18n'],
    };
    const root = $('#adv-cards');
    let current = 'common';

    // 总览卡片里的“21 项能力自检”默认收起，只保留一行状态摘要；专家模式自动展开。
    const overviewCard = $('#adv-overview-card');
    const checklist = $('#adv-checklist');
    if (overviewCard && checklist && !$('#adv-overview-toggle', overviewCard)) {
      const toggle = document.createElement('button');
      toggle.type = 'button';
      toggle.className = 'clarity-reveal';
      toggle.id = 'adv-overview-toggle';
      toggle.setAttribute('aria-expanded', 'false');
      toggle.innerHTML = '<span class="clarity-reveal-main">展开能力自检明细</span><span class="clarity-reveal-sub">逐项查看高级防护能力是否就绪</span>';
      checklist.before(toggle);
      toggle.addEventListener('click', () => {
        const open = overviewCard.classList.toggle('is-open');
        toggle.setAttribute('aria-expanded', String(open));
        const label = toggle.querySelector('.clarity-reveal-main');
        if (label) label.textContent = open ? '收起能力自检明细' : '展开能力自检明细';
      });
      syncAdvOverview = () => {
        const expert = uiMode === 'expert';
        toggle.hidden = expert;
        overviewCard.classList.toggle('is-open', expert);
        toggle.setAttribute('aria-expanded', String(expert));
        const label = toggle.querySelector('.clarity-reveal-main');
        if (label) label.textContent = expert ? '收起能力自检明细' : '展开能力自检明细';
      };
    }

    const syncCards = () => {
      if (!root) return;
      const allowed = new Set(groups[current] || []);
      $$('.adv-card', root).forEach((card) => {
        card.hidden = !allowed.has(card.dataset.domain || '');
      });
    };

    applyAdvTab = (tab) => {
      current = groups[tab] ? tab : 'common';
      view.dataset.activeTab = current;
      writeStore(ADV_KEY, current);
      $$('#adv-tabs [data-adv-tab]').forEach((button) => {
        const on = button.dataset.advTab === current;
        button.classList.toggle('is-active', on);
        button.setAttribute('aria-selected', String(on));
      });
      const overview = $('#adv-overview-card');
      if (overview) overview.hidden = current !== 'common';
      if (root) root.dataset.advGroup = current;
      syncCards();
    };

    $$('#adv-tabs [data-adv-tab]').forEach((button) => {
      button.addEventListener('click', () => applyAdvTab(button.dataset.advTab));
    });
    if (root) {
      const observer = new MutationObserver(() => syncCards());
      observer.observe(root, { childList: true });
    }
    applyAdvTab(readStore(ADV_KEY, 'common'));
  }

  /* ------------------------------------------------------------ 工具箱：搜索、最近使用与折叠分组 */
  function setupToolboxClarity() {
    const view = $('.panel-view[data-view="toolbox"]');
    if (!view) return;
    const search = $('#toolbox-search', view);
    const clear = $('#toolbox-search-clear', view);
    const empty = $('#toolbox-empty', view);
    const groups = $$('.tool-group', view);
    const links = $$('.tool-link', view);
    const toolRecentKey = 'dreamav.toolboxRecent.v1';

    function readToolRecent() {
      try {
        const raw = JSON.parse(localStorage.getItem(toolRecentKey) || '[]');
        return Array.isArray(raw) ? raw.filter((target) => typeof target === 'string' && target).slice(0, 4) : [];
      } catch { return []; }
    }

    const linkByTarget = new Map();
    links.forEach((button) => {
      const target = button.dataset.toolboxTarget;
      if (target) linkByTarget.set(target, button);
    });
    let recentTools = readToolRecent()
      .filter((target, index, list) => linkByTarget.has(target) && list.indexOf(target) === index);

    function openToolboxTarget(target) {
      if (!target) return;
      if (linkByTarget.has(target)) {
        recentTools = [target, ...recentTools.filter((item) => item !== target)].slice(0, 4);
        try { localStorage.setItem(toolRecentKey, JSON.stringify(recentTools)); } catch { /* 忽略 */ }
        renderRecentTools();
      }
      if (window.DreamAVBridge && typeof window.DreamAVBridge.openPanel === 'function') {
        window.DreamAVBridge.openPanel(target);
      }
    }

    links.forEach((button) => {
      button.addEventListener('click', () => openToolboxTarget(button.dataset.toolboxTarget));
    });

    const recentSection = document.createElement('section');
    recentSection.className = 'tool-group tool-recent-group';
    recentSection.id = 'tool-recent-group';
    recentSection.hidden = true;
    recentSection.innerHTML = `<div class="tool-group-head"><h3>最近使用</h3><span>一键回到刚打开过的工具</span></div><div class="tool-grid" id="tool-recent-grid"></div>`;
    const firstGroup = view.querySelector('.tool-group');
    if (firstGroup) firstGroup.before(recentSection);
    else view.appendChild(recentSection);

    function renderRecentTools() {
      const grid = document.getElementById('tool-recent-grid');
      const query = search ? search.value.trim() : '';
      if (!grid) return;
      if (query || !recentTools.length) {
        recentSection.hidden = true;
        grid.innerHTML = '';
        return;
      }
      recentSection.hidden = false;
      grid.innerHTML = '';
      recentTools.forEach((target) => {
        const source = linkByTarget.get(target);
        if (!source) return;
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'tool-recent-link';
        button.dataset.toolboxTarget = target;
        const iconHref = source.querySelector('.tool-link-icon use')?.getAttribute('href') || '#i-tool';
        const title = source.querySelector('.tool-link-copy b')?.textContent || target;
        const subtitle = source.querySelector('.tool-link-copy small')?.textContent || '';
        button.innerHTML = `<span class="tool-link-icon"><svg class="icon" aria-hidden="true"><use href="${iconHref}"/></svg></span>
          <span class="tool-link-copy"><b></b><small></small></span>
          <svg class="icon tool-link-arrow" aria-hidden="true"><use href="#i-chevron-right"/></svg>`;
        button.querySelector('.tool-link-copy b').textContent = title;
        button.querySelector('.tool-link-copy small').textContent = subtitle;
        button.addEventListener('click', () => openToolboxTarget(target));
        grid.appendChild(button);
      });
    }

    const syncFolds = () => {
      if (search && search.value.trim()) return;
      $$('.tool-group-fold', view).forEach((group) => { group.open = uiMode === 'expert'; });
    };

    applyToolboxFilter = () => {
      const query = (search ? search.value : '').trim().toLowerCase();
      if (clear) clear.hidden = !query;
      let visibleTotal = 0;
      groups.forEach((group) => {
        let visibleInGroup = 0;
        $$('.tool-link', group).forEach((link) => {
          const text = `${link.dataset.toolSearch || ''} ${link.textContent || ''}`.toLowerCase();
          const match = !query || text.includes(query);
          link.hidden = !match;
          if (match) visibleInGroup += 1;
        });
        group.hidden = visibleInGroup === 0;
        if (group.tagName === 'DETAILS' && query) group.open = visibleInGroup > 0;
        visibleTotal += visibleInGroup;
      });
      renderRecentTools();
      if (empty) empty.hidden = visibleTotal > 0;
      if (!query) syncFolds();
    };

    search?.addEventListener('input', applyToolboxFilter);
    clear?.addEventListener('click', () => {
      if (!search) return;
      search.value = '';
      search.focus();
      applyToolboxFilter();
    });
    applyToolboxFilter();
  }

  /* ------------------------------------------------------------ 设置：界面模式、主题与快捷入口 */
  function setupSettingsClarity() {
    const aiCard = document.getElementById('ai-assistant-card');
    const aiHome = $('.panel-view[data-view="settings-ai"]');
    if (aiCard && aiHome && aiCard.parentElement !== aiHome) aiHome.appendChild(aiCard);

    $$('[data-ui-mode-set]').forEach((button) => {
      button.addEventListener('click', () => setUiMode(button.dataset.uiModeSet));
    });
    $$('[data-theme-set]').forEach((button) => {
      button.addEventListener('click', () => {
        if (typeof window.__dreamavSetTheme === 'function') window.__dreamavSetTheme(button.dataset.themeSet);
        setTimeout(syncSettingsUI, 20);
      });
    });
    const clickHidden = (selector) => {
      const target = document.querySelector(selector);
      if (target) { target.click(); return true; }
      return false;
    };
    $('#settings-open-guide')?.addEventListener('click', () => {
      if (!clickHidden('#reopen-guide-settings')) clickHidden('#reopen-guide');
    });
    $('#settings-open-tour')?.addEventListener('click', () => {
      if (!clickHidden('#reopen-tour-settings')) clickHidden('#reopen-tour');
    });
    $('#settings-open-driver')?.addEventListener('click', () => {
      const bridge = window.DreamAVBridge;
      if (!bridge) return;
      bridge.setGuardTab('driver');
    });
    // 顶栏主题按钮也同步设置页高亮。
    $('#theme-toggle')?.addEventListener('click', () => setTimeout(syncSettingsUI, 30));
  }

  /* ------------------------------------------------------------ 标准 / 专家模式 */
  function syncModeVisuals() {
    document.documentElement.dataset.uiMode = uiMode;
    const pill = $('#settings-ui-mode-pill');
    if (pill) pill.textContent = uiMode === 'expert' ? '专家模式' : '标准模式';
    $$('[data-ui-mode-set]').forEach((button) => {
      const on = button.dataset.uiModeSet === uiMode;
      button.classList.toggle('is-active', on);
      button.setAttribute('aria-pressed', String(on));
    });
    if (uiMode === 'standard') {
      const extra = document.getElementById('guard-advanced-options');
      const reveal = document.getElementById('guard-advanced-toggle');
      if (extra) extra.classList.remove('is-open');
      if (reveal) {
        reveal.setAttribute('aria-expanded', 'false');
        const label = reveal.querySelector('.clarity-reveal-main');
        if (label) label.textContent = '显示高级选项';
      }
    }
    syncAdvOverview();
    applyToolboxFilter();
  }

  function setUiMode(mode, { persist = true } = {}) {
    uiMode = mode === 'expert' ? 'expert' : 'standard';
    if (persist) writeStore(MODE_KEY, uiMode);
    syncModeVisuals();
    syncSettingsUI();
    document.dispatchEvent(new CustomEvent('dreamav:uimode', { detail: { mode: uiMode } }));
  }

  syncSettingsUI = () => {
    const pill = $('#settings-ui-mode-pill');
    if (pill) pill.textContent = uiMode === 'expert' ? '专家模式' : '标准模式';
    $$('[data-ui-mode-set]').forEach((button) => {
      const on = button.dataset.uiModeSet === uiMode;
      button.classList.toggle('is-active', on);
      button.setAttribute('aria-pressed', String(on));
    });
    const themePref = document.documentElement.dataset.themePref || 'light';
    $$('[data-theme-set]').forEach((button) => {
      const on = button.dataset.themeSet === themePref;
      button.classList.toggle('is-active', on);
      button.setAttribute('aria-pressed', String(on));
    });
  };

  /* ------------------------------------------------------------ 键盘快捷切换（Alt+1..5） */
  function bindShortcuts() {
    document.addEventListener('keydown', (event) => {
      if (!event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
      const target = event.target;
      const tag = target && target.tagName ? target.tagName.toLowerCase() : '';
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || (target && target.isContentEditable)) return;
      const workspace = { '1': 'scan', '2': 'guard', '3': 'toolbox', '4': 'logs', '5': 'settings' }[event.key];
      if (!workspace) return;
      const bridge = window.DreamAVBridge;
      if (!bridge) return;
      event.preventDefault();
      if (workspace === 'scan') bridge.closePanel();
      else if (typeof bridge.openWorkspace === 'function') bridge.openWorkspace(workspace);
    });
  }

  function init() {
    setupGuardClarity();
    setupSettingsGuardClarity();
    setupSuiteClarity();
    setupAdvancedClarity();
    setupToolboxClarity();
    setupSettingsClarity();
    bindShortcuts();
    syncModeVisuals();
    syncSettingsUI();
  }

  window.DreamAVClarity = {
    getMode: () => uiMode,
    setMode: (mode) => setUiMode(mode),
    onPanelShown(name) {
      if (name === 'settings') syncSettingsUI();
      if (name === 'advanced') applyAdvTab(readStore(ADV_KEY, 'common'));
      if (name === 'suite') applySuiteTab(readStore(SUITE_KEY, 'efficiency'));
      if (name === 'toolbox') applyToolboxFilter();
      if (name === 'settings') applySettingsGuardTab();
    },
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
  else init();
})();