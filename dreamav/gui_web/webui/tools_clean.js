/* DreamAV · 工具箱页面减法（第十轮）
 * 保留全部功能、DOM ID 与事件绑定；只收起重复说明、压缩列表密度并按批展开。
 */
(function () {
  'use strict';

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const cleanText = (value) => String(value || '').replace(/\s+/g, ' ').trim();

  function markTip(el, text) {
    const tip = cleanText(text);
    if (!el || !tip) return;
    el.title = tip;
    el.classList.add('tc-help');
  }

  function keepTipInSync(el, target) {
    if (!el || !target) return;
    const sync = () => {
      const tip = cleanText(el.textContent);
      if (tip) target.title = tip;
    };
    sync();
    if (el.dataset.tcTipObserved === '1') return;
    el.dataset.tcTipObserved = '1';
    new MutationObserver(sync).observe(el, { childList: true, characterData: true, subtree: true });
  }

  /* ------------------------------------------------------------ 高级文件保护 */
  function setupFileProtect() {
    const view = $('.panel-view[data-view="fileprotect"]');
    if (!view) return;
    const title = $('#fp-state-title');
    const sub = $('#fp-state-sub');
    if (title && sub) {
      markTip(title, sub.textContent);
      sub.classList.add('tc-hidden-desc');
      sub.setAttribute('aria-hidden', 'true');
    }

    const alert = $('#fp-alert');
    const alertText = $('#fp-alert-text');
    if (alert && alertText) {
      // 把底层端口错误放进悬停提示，正文只保留可操作的中文说明。
      const decorateAlert = () => {
        const full = cleanText(alertText.textContent);
        if (!full) return;
        alert.title = full;
        alert.classList.add('tc-help');
        const cut = full.indexOf('（连接 ');
        const short = cut > 0 ? `${full.slice(0, cut).replace(/[。；，\s]+$/, '')}。` : full;
        alertText.dataset.tcPlain = short;
        if (alertText.textContent !== short) alertText.textContent = short;
      };
      new MutationObserver(() => {
        if (alertText.textContent !== alertText.dataset.tcPlain) decorateAlert();
      }).observe(alertText, { childList: true, characterData: true, subtree: true });
      decorateAlert();
    }

    const list = $('#fp-item-list');
    if (list) {
      const decorateEmpty = () => {
        const empty = list.querySelector('.fp-empty');
        if (!empty) return;
        const p = empty.querySelector(':scope > p');
        if (p) {
          markTip(empty, p.textContent);
          p.classList.add('tc-hidden-desc');
        }
        $$('.fp-step', empty).forEach((step) => {
          const tip = cleanText(step.textContent);
          if (tip) step.title = tip;
        });
      };
      new MutationObserver(decorateEmpty).observe(list, { childList: true });
      decorateEmpty();
    }

    const kvPid = $('#fp-kv-pid');
    if (kvPid) keepTipInSync(kvPid, kvPid);

    const notesCard = view.querySelector('.fp-notes-card');
    if (notesCard && notesCard.dataset.tcFold !== '1') {
      notesCard.dataset.tcFold = '1';
      const notesTitle = notesCard.querySelector(':scope > .card-title');
      if (notesTitle && !notesTitle.querySelector('.tc-fold-btn')) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'tc-fold-btn';
        button.setAttribute('aria-expanded', 'false');
        button.textContent = '展开说明';
        notesTitle.appendChild(button);
        notesTitle.addEventListener('click', () => {
          const open = notesCard.classList.toggle('is-open');
          button.setAttribute('aria-expanded', String(open));
          button.textContent = open ? '收起' : '展开说明';
        });
      }
      const warn = notesCard.querySelector('.fp-selfwarn');
      if (warn) keepTipInSync(warn, warn);
    }
  }

  /* ------------------------------------------------------------ 网络控制 */
  function setupNetworkControl() {
    const view = $('.panel-view[data-view="network"]');
    const card = $('#network-control-card');
    const grid = $('#net-mode-grid');
    const form = card && card.querySelector('.net-form-grid');
    if (!view || !card || !grid || !form) return;

    // 模式卡说明收进悬停；网格下方长说明挂到卡片标题
    $$('.net-mode', grid).forEach((label) => {
      const desc = label.querySelector('span');
      if (!desc) return;
      markTip(label, desc.textContent);
      desc.classList.add('tc-mode-desc');
    });
    const gridNote = grid.querySelector(':scope > .panel-note');
    if (gridNote && !gridNote.dataset.tcHidden) {
      gridNote.dataset.tcHidden = '1';
      const tip = cleanText(gridNote.textContent);
      const cardTitle = card.querySelector(':scope > .card-title');
      if (cardTitle && tip) cardTitle.title = tip;
      gridNote.classList.add('tc-hidden-desc');
      gridNote.setAttribute('aria-hidden', 'true');
    }

    // 每个字段的补充说明放到字段标题的悬停里
    $$(':scope > .net-field', form).forEach((field) => {
      const head = field.querySelector('.net-field-head');
      const hint = field.querySelector('.net-field-hint');
      if (head && hint) {
        markTip(head, hint.textContent);
        hint.classList.add('tc-hidden-desc');
        hint.setAttribute('aria-hidden', 'true');
      }
    });

    const state = $('#net-control-state');
    if (state) keepTipInSync(state, state);

    const footNote = Array.from(view.children).find((el) => el.matches && el.matches(':scope > p.panel-note'));
    if (footNote) markTip(footNote, footNote.textContent);

    // 后 4 项 IP / 域名 / 端口规则收进“展开高级规则”，有数据时自动展开
    const fields = $$(':scope > .net-field', form);
    const advanced = fields.slice(2);
    let button = $('#tc-net-more', card);
    if (!button) {
      button = document.createElement('button');
      button.type = 'button';
      button.id = 'tc-net-more';
      button.className = 'tc-net-more';
      form.appendChild(button);
      card.classList.add('tc-net-adv-closed');
      button.addEventListener('click', () => {
        card.dataset.tcNetUser = '1';
        card.classList.toggle('tc-net-adv-closed');
        syncNetworkAdvanced();
      });
    }
    function syncNetworkAdvanced() {
      if (!button) return;
      const hasData = advanced.some((field) => {
        const input = field.querySelector('textarea');
        return Boolean(input && input.value.trim());
      });
      if (hasData && card.dataset.tcNetUser !== '1') card.classList.remove('tc-net-adv-closed');
      const open = !card.classList.contains('tc-net-adv-closed');
      button.setAttribute('aria-expanded', String(open));
      button.textContent = open
        ? '收起 IP / 域名 / 端口规则'
        : `展开 IP / 域名 / 端口规则（${advanced.length} 项）`;
    }
    card.dataset.tcNetReady = '1';
    syncNetworkAdvanced();

    // 面板打开与异步读取完成后自动同步（用户手动折叠后不再自动展开）
    const laterSync = () => {
      window.setTimeout(syncNetworkAdvanced, 160);
      window.setTimeout(syncNetworkAdvanced, 650);
      window.setTimeout(syncNetworkAdvanced, 1500);
    };
    new MutationObserver(() => {
      if (!view.hidden) laterSync();
    }).observe(view, { attributes: true, attributeFilter: ['hidden'] });
    form.addEventListener('input', () => {
      if (card.dataset.tcNetUser === '1') return;
      syncNetworkAdvanced();
    });
  }

  /* ------------------------------------------------------------ 列表分页（启动项 / 信任区） */
  function setupPaging({ list, rowSelector, initial, step, wrapId, parent, unit = '项', onRows }) {
    if (!list) return null;
    const host = parent || list.parentElement;
    if (!host) return null;
    let wrap = document.getElementById(wrapId);
    if (!wrap) {
      wrap = document.createElement('div');
      wrap.id = wrapId;
      wrap.className = 'tc-more-wrap';
      wrap.hidden = true;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-sm tc-more-btn';
      wrap.appendChild(btn);
      host.insertBefore(wrap, list.nextSibling);
    }
    const button = wrap.querySelector('button');
    let limit = initial;
    const apply = () => {
      const rows = $$(rowSelector, list);
      rows.forEach((row, index) => row.classList.toggle('tc-row-hidden', index >= limit));
      wrap.hidden = rows.length <= limit;
      button.textContent = `显示更多（已显示 ${Math.min(limit, rows.length)} / ${rows.length} ${unit}）`;
      if (onRows) onRows(rows);
    };
    button.addEventListener('click', () => {
      limit += step;
      apply();
    });
    new MutationObserver(apply).observe(list, { childList: true });
    apply();
    return {
      reset() {
        limit = initial;
        apply();
      },
      apply,
    };
  }

  function setupStartupTrust() {
    // 启动项：风险标签并入整行悬停，列表按批展开
    const startupList = $('#enh-s-list');
    const startupPager = setupPaging({
      list: startupList,
      rowSelector: '.enh-startup-row',
      initial: 10,
      step: 15,
      wrapId: 'tc-startup-more',
      parent: $('#enh-startup'),
      onRows(rows) {
        rows.forEach((row) => {
          const tags = row.querySelector('.enh-tags');
          if (tags) {
            const tip = cleanText(tags.textContent);
            if (tip) row.title = tip;
          }
        });
      },
    });
    if (startupPager) {
      const reset = () => startupPager.reset();
      ['#enh-s-search', '#enh-s-status', '#enh-s-risk', '#enh-s-sort'].forEach((selector) => {
        const el = $(selector);
        if (!el) return;
        el.addEventListener('input', reset);
        el.addEventListener('change', reset);
      });
    }

    // 信任区：来源/最近使用并入整行悬停，列表按批展开
    const trustList = $('#enh-t-list');
    const trustPager = setupPaging({
      list: trustList,
      rowSelector: '.enh-trust-row',
      initial: 12,
      step: 24,
      wrapId: 'tc-trust-more',
      parent: $('#enh-trust'),
      onRows(rows) {
        rows.forEach((row) => {
          const foot = row.querySelector('.enh-row-foot');
          if (foot) {
            const tip = cleanText(foot.textContent);
            if (tip) row.title = tip;
          }
          const sub = row.querySelector('.enh-row-sub');
          if (sub && sub.textContent.includes('仅哈希')) {
            row.classList.add('tc-hashonly');
            const title = row.querySelector('.enh-row-title');
            if (title) title.title = `${title.textContent.trim()} · 仅哈希信任（无路径记录）`;
          }
        });
      },
    });
    if (trustPager) {
      const reset = () => trustPager.reset();
      ['#enh-t-search', '#enh-t-kind', '#enh-t-status', '#enh-t-sort'].forEach((selector) => {
        const el = $(selector);
        if (!el) return;
        el.addEventListener('input', reset);
        el.addEventListener('change', reset);
      });
    }
  }

  /* ------------------------------------------------------------ 副标题收进悬停（体验 / 高级防护 / 隔离区等） */
  function collapseOne(sub, view) {
    if (!sub || sub.dataset.tcCollapsed === '1') return;
    if (!view || !view.contains(sub)) return;
    const title = sub.closest('.enh-card-head')?.querySelector('.enh-card-title')
      || sub.closest('.panel-card')?.querySelector('.card-title');
    if (!title) return;
    sub.dataset.tcCollapsed = '1';
    keepTipInSync(sub, title);
    title.classList.add('tc-help');
    sub.classList.add('tc-sub-hidden');
    sub.setAttribute('aria-hidden', 'true');
  }

  function collapseSubtitlesIn(view) {
    $$('.enh-card-sub, .card-sub', view).forEach((sub) => collapseOne(sub, view));
  }

  function collapseToolSubtitles() {
    const views = [
      'quarantine', 'trust', 'suite', 'reports', 'engines', 'sandbox',
      'urls', 'schedule', 'startup', 'fileprotect', 'network', 'cobra', 'about', 'settings-ai',
    ];
    const roots = views.map((name) => $(`.panel-view[data-view="${name}"]`)).filter(Boolean);
    // 高级防护中心已迁入设置页：卡片在「高级设置」折叠组容器里（界面语言卡在软件设置里）
    ['settings-adv-wrap', 'adv-group-software'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) roots.push(el);
    });
    roots.forEach((view) => {
      collapseSubtitlesIn(view);
      if (view.dataset.tcSubObs === '1') return;
      view.dataset.tcSubObs = '1';
      // 高级防护 / 安全体验的卡片由脚本异步渲染，出现新节点后再次收敛副标题
      let scheduled = false;
      new MutationObserver(() => {
        if (scheduled) return;
        scheduled = true;
        window.requestAnimationFrame(() => {
          scheduled = false;
          collapseSubtitlesIn(view);
        });
      }).observe(view, { childList: true, subtree: true });
    });
  }

  /* ------------------------------------------------------------ 威胁溯源：卡片标题限两行后补悬停全文 */
  function setupTraceCards() {
    const list = $('#trace-list');
    if (!list) return;
    const decorate = () => {
      $$('.trace-card-title', list).forEach((title) => {
        const tip = cleanText(title.textContent);
        if (tip) title.title = tip;
      });
    };
    new MutationObserver(decorate).observe(list, { childList: true });
    decorate();
  }

  /* ------------------------------------------------------------ 安全时间线：单行折叠、分批显示 */
  function setupTimeline() {
    const view = $('.panel-view[data-view="timeline"]');
    const list = $('#timeline-list');
    if (!view || !list) return;

    const chipsBox = $('#enh-timeline-chips');
    const statsBox = $('#timeline-stats');
    if (statsBox) {
      const syncSummary = () => {
        const statsText = cleanText(statsBox.textContent);
        const chipText = chipsBox
          ? $$('.enh-chip', chipsBox).map((chip) => cleanText(chip.textContent)).filter(Boolean).join(' · ')
          : '';
        statsBox.title = [statsText, chipText].filter(Boolean).join(' · ');
        statsBox.classList.add('tc-help');
      };
      syncSummary();
      new MutationObserver(syncSummary).observe(statsBox, { childList: true, characterData: true, subtree: true });
      if (chipsBox) {
        new MutationObserver(syncSummary).observe(chipsBox, { childList: true, characterData: true, subtree: true });
      }
    }

    const decorateItem = (item) => {
      if (!item || item.dataset.tcTlReady === '1') return;
      const head = item.querySelector('.timeline-head');
      const main = item.querySelector('.timeline-main');
      if (!head || !main) return;
      item.dataset.tcTlReady = '1';

      const title = head.querySelector('.timeline-title');
      if (title) {
        const tip = cleanText(title.textContent);
        if (tip) title.title = tip;
      }
      const detail = main.querySelector('.timeline-detail');
      if (detail) {
        const tip = cleanText(detail.textContent);
        if (tip) detail.title = tip;
      }
      const mark = head.querySelector('.enh-mark-btn');
      const chain = main.querySelector('.timeline-chain');
      if (chain) {
        const tip = cleanText(chain.textContent);
        if (tip) chain.title = tip;
      }
      const markNote = main.querySelector('.timeline-mark-note');
      if (markNote) {
        const tip = cleanText(markNote.textContent);
        if (tip) markNote.title = tip;
      }

      // 进程树 / 证据包 / 应急响应收进展开区，首行只保留标记和展开按钮
      const extra = document.createElement('div');
      extra.className = 'tc-tl-extra';
      $$(':scope > .mini-btn', head).forEach((btn) => {
        if (btn === mark || btn.classList.contains('tc-tl-toggle')) return;
        extra.appendChild(btn);
      });
      if (extra.children.length) main.appendChild(extra);
      else extra.remove();

      if (!head.querySelector('.tc-tl-toggle')) {
        const toggle = document.createElement('button');
        toggle.type = 'button';
        toggle.className = 'mini-btn tc-tl-toggle';
        toggle.setAttribute('aria-expanded', 'false');
        toggle.textContent = '展开';
        toggle.addEventListener('click', (event) => {
          event.preventDefault();
          event.stopPropagation();
          const open = item.classList.toggle('is-open');
          toggle.setAttribute('aria-expanded', String(open));
          toggle.textContent = open ? '收起' : '展开';
        });
        head.appendChild(toggle);
      }
    };

    const pager = setupPaging({
      list,
      rowSelector: '.timeline-item',
      initial: 12,
      step: 24,
      wrapId: 'tc-timeline-more',
      parent: view,
      unit: '条',
      onRows(rows) {
        rows.forEach(decorateItem);
      },
    });
    const decorateAll = () => $$('.timeline-item', list).forEach(decorateItem);
    new MutationObserver(decorateAll).observe(list, { childList: true });
    decorateAll();

    if (pager) {
      const reset = () => pager.reset();
      ['#timeline-filter', '#timeline-kind', '#timeline-severity', '#timeline-marked-only'].forEach((selector) => {
        const el = $(selector);
        if (!el) return;
        el.addEventListener('input', reset);
        el.addEventListener('change', reset);
      });
      ['#timeline-refresh', '#timeline-more'].forEach((selector) => {
        const el = $(selector);
        if (el) el.addEventListener('click', reset);
      });
    }
  }

  /* ------------------------------------------------------------ 恶意网址库：说明收起、公开源双列 */
  function setupUrls() {
    const view = $('.panel-view[data-view="urls"]');
    if (!view) return;
    const card = view.querySelector('.panel-card');
    const note = $('#url-note');
    if (card && note) {
      const cardTitle = card.querySelector('.card-title');
      if (cardTitle) {
        keepTipInSync(note, cardTitle);
        cardTitle.classList.add('tc-help');
      }
      note.classList.add('tc-hidden-desc');
      note.setAttribute('aria-hidden', 'true');
    }
    if (card) {
      const exportNote = $$(':scope > .panel-note', card).find((p) => p.id !== 'url-note');
      const actions = card.querySelector('.sandbox-actions');
      if (exportNote && actions) {
        markTip(actions, exportNote.textContent);
        const exportBtn = $('#url-export');
        if (exportBtn) exportBtn.title = cleanText(exportNote.textContent);
        exportNote.classList.add('tc-hidden-desc');
        exportNote.setAttribute('aria-hidden', 'true');
      }
    }
    ['#url-source', '#url-imported', '#url-feeds-summary', '#url-categories'].forEach((selector) => {
      const el = $(selector);
      if (!el) return;
      keepTipInSync(el, el);
      el.classList.add('tc-help');
    });
    [['#url-feeds-list', '.entry'], ['#url-sample', '.entry']].forEach(([listSelector, rowSelector]) => {
      const box = $(listSelector);
      if (!box) return;
      const decorate = () => {
        $$(rowSelector, box).forEach((row) => {
          const tip = cleanText(row.textContent);
          if (tip) row.title = tip;
        });
      };
      new MutationObserver(decorate).observe(box, { childList: true });
      decorate();
    });
  }

  /* ------------------------------------------------------------ 隔离区：自动清理提示单行显示 */
  function setupQuarantine() {
    const note = $('#enh-q-auto-note');
    if (!note) return;
    markTip(note, note.textContent);
    keepTipInSync(note, note);
  }

  /* ------------------------------------------------------------ 主动防御：R0 目录保护原始端口报错收进悬停 */
  function setupGuardDriver() {
    const err = $('#r0-file-error');
    if (!err) return;
    const shortText = '内核目录保护未连接：请先启动主动防御，并以管理员身份运行 DreamAV。';
    const decorate = () => {
      const full = cleanText(err.textContent);
      if (!full || !/HRESULT=0x/i.test(full)) return;
      if (!/FilterError|DreamAVFilter|连接/i.test(full)) return;
      err.dataset.tcPlain = shortText;
      err.title = full;
      err.classList.add('tc-help');
      if (err.textContent !== shortText) err.textContent = shortText;
    };
    new MutationObserver(() => {
      if (err.textContent !== err.dataset.tcPlain) decorate();
    }).observe(err, { childList: true, characterData: true, subtree: true });
    decorate();
  }

  /* ------------------------------------------------------------ 高级防护：隐藏占位横杠、长默认目录收进悬停 */
  function setupAdvancedExtras() {
    const view = document.getElementById('settings-adv-wrap');
    if (!view) return;
    const clipDefault = () => {
      const el = $('#cl-default');
      if (el) markTip(el, el.textContent);
    };
    const overviewReveal = view.querySelector('#adv-overview-card .clarity-reveal');
    const overviewSub = overviewReveal && overviewReveal.querySelector('.clarity-reveal-sub');
    if (overviewReveal && overviewSub) keepTipInSync(overviewSub, overviewReveal);
    const hidePlaceholders = () => {
      $$('pre.adv-pre', view).forEach((el) => {
        const text = cleanText(el.textContent);
        el.classList.toggle('tc-placeholder-hidden', !text || text === '—' || text === '–' || text === '-');
      });
      const summary = $('#mem-summary');
      if (summary) {
        const text = cleanText(summary.textContent);
        summary.classList.toggle('tc-placeholder-hidden', !text || text === '—' || text === '–' || text === '-');
      }
    };
    let scheduled = false;
    const decorate = () => {
      if (scheduled) return;
      scheduled = true;
      window.requestAnimationFrame(() => {
        scheduled = false;
        clipDefault();
        hidePlaceholders();
      });
    };
    new MutationObserver(decorate).observe(view, { childList: true, characterData: true, subtree: true });
    decorate();
  }

  /* ------------------------------------------------------------ 主动防御概览：长说明收进悬停，常驻只留结论 */
  function setupGuardOverview() {
    const overview = $('#guard-health-card .health-overview');
    const healthSub = $('#guard-health-sub');
    if (overview && healthSub) keepTipInSync(healthSub, overview);

    const reveal = $('#guard-advanced-toggle');
    const revealSub = reveal && reveal.querySelector('.clarity-reveal-sub');
    if (reveal && revealSub) keepTipInSync(revealSub, reveal);

    const note = $('#guard-policy-card > #guard-note');
    if (note) keepTipInSync(note, note);
  }

  function init() {
    setupFileProtect();
    setupNetworkControl();
    setupStartupTrust();
    collapseToolSubtitles();
    setupTraceCards();
    setupTimeline();
    setupUrls();
    setupQuarantine();
    setupGuardDriver();
    setupAdvancedExtras();
    setupGuardOverview();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
  else init();
})();