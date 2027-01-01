/* DreamAV · 主动防御信息减法（第九轮）
 * 只重组现有节点、补充悬停说明与分页，不改动任何接口、控件 ID 或事件绑定。
 */
(function () {
  'use strict';

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  // 空态占位（还没有/暂无…）与操作前提示（点击「…」/输入对象后…）都先收起，产生结果后再显示。
  const EMPTY_RE = /^(还没有|尚无|暂无|没有|点击「|输入对象后)/;

  function cleanText(value) {
    return String(value || '').replace(/\s+/g, ' ').trim();
  }

  function markHelp(el, text) {
    const tip = cleanText(text);
    if (!el || !tip) return;
    el.title = tip;
    el.classList.add('gc-help');
  }

  /* 1) 静态说明段落收进卡片标题的悬停提示（保留 DOM 与无障碍文本） */
  function collapseStaticGuardNotes() {
    const view = $('.panel-view[data-view="guard"]');
    if (!view) return;
    $$('.panel-card > p.panel-note:not([id])', view).forEach((p) => {
      const card = p.closest('.panel-card');
      const title = card && card.querySelector('.card-title, .enh-card-title');
      const text = cleanText(p.textContent);
      if (title && text) markHelp(title, text);
      p.classList.add('gc-hidden-desc');
      p.setAttribute('aria-hidden', 'true');
    });
    const presetNote = $('#guard-preset-note');
    if (presetNote) {
      const text = cleanText(presetNote.textContent);
      const labelSpan = presetNote.closest('#guard-policy-card')?.querySelector('.guard-preset-field > span');
      if (labelSpan && text) markHelp(labelSpan, text);
      const select = $('#guard-preset-select');
      if (select && text) select.title = text;
      presetNote.classList.add('gc-hidden-desc');
      presetNote.setAttribute('aria-hidden', 'true');
    }
  }

  /* 2) 增强治理 / 网络 / 规则工作台的整段副标题改为标题悬停说明 */
  function collapseEnhSubtitles() {
    const view = $('.panel-view[data-view="guard"]');
    if (!view) return;
    $$('.enh-card-sub', view).forEach((sub) => {
      const title = sub.closest('.enh-card-head')?.querySelector('.enh-card-title');
      const text = cleanText(sub.textContent);
      if (title && text) markHelp(title, text);
      sub.classList.add('gc-collapsed-desc');
      sub.setAttribute('aria-hidden', 'true');
    });
  }

  /* 3) 防护策略：头部放启停操作；基础配置 2×2；模块 4 列胶囊 */
  function setupPolicyLayout() {
    const card = $('#guard-policy-card');
    if (!card || card.dataset.gcReady === '1') return;
    const title = card.querySelector(':scope > .card-title');
    const actions = card.querySelector(':scope > .sandbox-actions');
    if (!title || !actions) return;

    const head = document.createElement('div');
    head.className = 'gc-policy-head';
    card.insertBefore(head, card.firstChild);
    head.append(title, actions);

    const preset = card.querySelector('.guard-preset-field');
    const grid = card.querySelector(':scope > .guard-grid');
    const ask = card.querySelector(':scope > label.check:has(#guard-ask)') || $('#guard-ask')?.closest('label.check');
    const modules = card.querySelector(':scope > .guard-modules');
    const reveal = card.querySelector('#guard-advanced-toggle');
    const extra = card.querySelector('#guard-advanced-options');
    const note = card.querySelector(':scope > #guard-note');

    const fields = document.createElement('div');
    fields.className = 'gc-policy-fields';
    if (preset) fields.appendChild(preset);
    if (grid) {
      Array.from(grid.children).forEach((child) => fields.appendChild(child));
      grid.remove();
    }
    head.after(fields);

    // 统一成：标题+操作 → 基础配置 → 询问 → 模块 → 高级选项 → 运行说明
    if (ask) card.appendChild(ask);
    if (modules) card.appendChild(modules);
    if (reveal) card.appendChild(reveal);
    if (extra) card.appendChild(extra);
    if (note) card.appendChild(note);
    card.dataset.gcReady = '1';
  }

  /* 4) 体检条目悬停显示完整说明与处置建议；副标题不再提示“展开下方建议” */
  function setupHealthHelp() {
    const box = $('#guard-health-checks');
    if (box && !box.dataset.gcObserved) {
      const apply = () => {
        $$('.health-check', box).forEach((item) => {
          const parts = [];
          $$('.health-check-title, .health-check-detail, .health-check-hint', item).forEach((part) => {
            const text = cleanText(part.textContent);
            if (text && !parts.includes(text)) parts.push(text);
          });
          if (parts.length) item.title = parts.join(' · ');
        });
      };
      new MutationObserver(apply).observe(box, { childList: true, subtree: true });
      apply();
      box.dataset.gcObserved = '1';
    }
    const sub = $('#guard-health-sub');
    if (sub && !sub.dataset.gcObserved) {
      const clean = () => {
        const text = sub.textContent || '';
        if (text.includes('展开下方建议')) {
          sub.textContent = text.replace('展开下方建议逐项处理', '建议见下方逐项说明');
        }
      };
      new MutationObserver(clean).observe(sub, { childList: true, characterData: true, subtree: true });
      clean();
      sub.dataset.gcObserved = '1';
    }
  }

  /* 5) 空态收敛：空的 guard-events 直接隐藏；空的“待处理 / 事件”卡片压成一行 */
  function syncEmptyStates() {
    const view = $('.panel-view[data-view="guard"]');
    if (!view) return;
    $$('.guard-events', view).forEach((box) => {
      const onlyNote = box.children.length === 1 && box.firstElementChild.classList.contains('panel-note');
      const empty = onlyNote && EMPTY_RE.test(cleanText(box.textContent));
      box.classList.toggle('gc-empty', Boolean(empty));
    });
    const prompts = $('#guard-prompts');
    const pendingCard = $('#guard-pending-card');
    if (prompts && pendingCard) {
      pendingCard.classList.toggle('gc-empty-card', /^没有待处理事件/.test(cleanText(prompts.textContent)));
    }
    const events = $('#guard-events');
    const eventsCard = $('#guard-events-card');
    if (events && eventsCard) {
      const text = cleanText(events.textContent);
      eventsCard.classList.toggle('gc-empty-card', !text || EMPTY_RE.test(text));
    }
    const r0Error = $('#r0-file-error');
    if (r0Error) {
      const text = cleanText(r0Error.textContent);
      r0Error.classList.toggle('gc-placeholder', !text || text === '—' || text === '-');
    }
  }

  function setupEmptyObserver() {
    const view = $('.panel-view[data-view="guard"]');
    if (!view || view.dataset.gcEmptyObserved) return;
    let queued = false;
    const schedule = () => {
      if (queued) return;
      queued = true;
      requestAnimationFrame(() => { queued = false; syncEmptyStates(); });
    };
    new MutationObserver(schedule).observe(view, { childList: true, characterData: true, subtree: true });
    syncEmptyStates();
    view.dataset.gcEmptyObserved = '1';
  }

  /* 6) 网络连接：默认显示 12 条紧凑行，点击“显示更多”每次再展开 24 条 */
  function setupNetworkPaging() {
    const card = $('#network-enh-card');
    const list = $('#enh-net-list');
    if (!card || !list || card.dataset.gcNetReady === '1') return;
    let limit = 12;
    const more = document.createElement('button');
    more.type = 'button';
    more.id = 'gc-net-more';
    more.hidden = true;
    card.appendChild(more);

    const apply = () => {
      const rows = $$('.enh-net-row', list);
      rows.forEach((row, index) => { row.hidden = index >= limit; });
      if (rows.length > limit) {
        more.hidden = false;
        more.textContent = `显示更多连接（已显示 ${Math.min(limit, rows.length)} / ${rows.length}，再展开 24 条）`;
      } else {
        more.hidden = true;
      }
    };
    more.addEventListener('click', () => { limit += 24; apply(); });
    new MutationObserver(apply).observe(list, { childList: true });
    list.addEventListener('mouseover', (event) => {
      const row = event.target.closest('.enh-net-row');
      if (!row || row.dataset.gcTip === '1') return;
      const main = row.querySelector('.enh-row-main');
      const sub = row.querySelector('.enh-row-sub');
      const foot = row.querySelector('.enh-row-foot');
      const tags = row.querySelector('.enh-tags');
      const parts = [];
      if (sub && sub.title) parts.push(sub.title);
      const footText = foot ? cleanText(foot.textContent) : '';
      if (footText) parts.push(footText);
      const tagsText = tags ? cleanText(tags.textContent) : '';
      if (tagsText) parts.push(tagsText);
      if (main && parts.length) main.title = parts.join(' · ');
      row.dataset.gcTip = '1';
    });
    apply();
    card.dataset.gcNetReady = '1';
  }

  /* 7) 规则列表：原始匹配式默认收起，悬停整行查看 */
  function setupRuleTooltips() {
    const rules = $('#guard-rules');
    if (!rules || rules.dataset.gcTipReady === '1') return;
    rules.addEventListener('mouseover', (event) => {
      const row = event.target.closest('.guard-rule');
      if (!row) return;
      const pattern = row.querySelector('.rule-pattern');
      const text = pattern ? cleanText(pattern.textContent) : '';
      if (text) row.title = text;
    });
    rules.dataset.gcTipReady = '1';
  }

  function init() {
    collapseStaticGuardNotes();
    collapseEnhSubtitles();
    setupPolicyLayout();
    setupHealthHelp();
    setupEmptyObserver();
    setupNetworkPaging();
    setupRuleTooltips();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init, { once: true });
  } else {
    init();
  }
})();