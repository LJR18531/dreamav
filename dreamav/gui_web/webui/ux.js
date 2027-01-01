/* ============================================================
   DreamAV 0.51.0 · 全局体验层（ux.js）
   - 侧面板 / 主视图 / 详情抽屉统一回到顶部
   - 全局请求进度条（慢请求超过 280ms 才出现，避免闪烁）
   - 本地服务断线守护：断线提示、自动重试、手动重试、恢复后刷新
   提示 / 确认框 / 状态徽标在 app.js，命令面板在 enhancements.js，
   工具箱最近使用在 clarity.js。
   ============================================================ */
(() => {
  'use strict';

  const RETRY_DELAY_MS = 5000;
  const $ = (selector, root = document) => root.querySelector(selector);
  const reduceMotion = () => Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  const icon = (id, cls = 'icon') => `<svg class="${cls}" aria-hidden="true"><use href="#${id}"/></svg>`;

  window.DreamAVUx = { version: '0.51.0', retryConnection: null };

  function focusHeading(id) {
    const heading = document.getElementById(id);
    if (!heading) return;
    if (!heading.hasAttribute('tabindex')) heading.setAttribute('tabindex', '-1');
    try { heading.focus({ preventScroll: true }); } catch { heading.focus(); }
  }

  function buildBackTopButton(id, extraClass = '') {
    const button = document.createElement('button');
    button.id = id;
    button.type = 'button';
    button.className = `panel-backtop ${extraClass}`.trim();
    button.tabIndex = -1;
    button.setAttribute('aria-label', '回到顶部');
    button.setAttribute('aria-hidden', 'true');
    button.title = '回到顶部';
    button.innerHTML = `${icon('i-chevron-right', 'icon ux-backtop-icon')}<span>顶部</span>`;
    return button;
  }

  /* 侧面板回到顶部（0.50 引入，0.51 增加点击后焦点回到面板标题） */
  function initPanelBackTop() {
    const panel = document.getElementById('side-panel');
    const body = panel && $('.panel-body', panel);
    if (!panel || !body || document.getElementById('panel-backtop')) return;

    const button = buildBackTopButton('panel-backtop');
    panel.appendChild(button);

    let ticking = false;
    const sync = () => {
      ticking = false;
      const open = Boolean(document.body.dataset.panel);
      const show = open && body.scrollTop > 180;
      button.classList.toggle('is-visible', show);
      button.tabIndex = show ? 0 : -1;
      button.setAttribute('aria-hidden', show ? 'false' : 'true');
    };
    const requestSync = () => {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(sync);
    };

    body.addEventListener('scroll', requestSync, { passive: true });
    button.addEventListener('click', () => {
      if (reduceMotion() || typeof body.scrollTo !== 'function') body.scrollTop = 0;
      else body.scrollTo({ top: 0, behavior: 'smooth' });
      focusHeading('panel-title');
      requestSync();
    });
    if (typeof MutationObserver === 'function') {
      new MutationObserver(requestSync).observe(document.body, { attributes: true, attributeFilter: ['data-panel'] });
    }
    requestSync();
  }

  /* 主扫描页与右侧详情抽屉的回到顶部 */
  function initAuxBackTops() {
    const stage = $('.stage');
    const view = document.getElementById('view-scan');
    const detail = document.getElementById('detail');
    const detailBody = detail ? $('.detail-body', detail) : null;
    const syncFns = [];

    const attach = ({ host, scroller, id, className, headingId, threshold, isOpen }) => {
      if (!host || !scroller || document.getElementById(id)) return null;
      const button = buildBackTopButton(id, className);
      host.appendChild(button);
      let ticking = false;
      const sync = () => {
        ticking = false;
        const show = Boolean(isOpen()) && scroller.scrollTop > threshold;
        button.classList.toggle('is-visible', show);
        button.tabIndex = show ? 0 : -1;
        button.setAttribute('aria-hidden', show ? 'false' : 'true');
      };
      const requestSync = () => {
        if (ticking) return;
        ticking = true;
        requestAnimationFrame(sync);
      };
      scroller.addEventListener('scroll', requestSync, { passive: true });
      button.addEventListener('click', () => {
        if (reduceMotion() || typeof scroller.scrollTo !== 'function') scroller.scrollTop = 0;
        else scroller.scrollTo({ top: 0, behavior: 'smooth' });
        focusHeading(headingId);
        requestSync();
      });
      syncFns.push(requestSync);
      requestSync();
      return requestSync;
    };

    attach({
      host: stage,
      scroller: view,
      id: 'view-backtop',
      className: 'ux-view-backtop',
      headingId: 'scan-title',
      threshold: 360,
      isOpen: () => !document.body.classList.contains('panel-open')
        && !document.body.classList.contains('window-mode')
        && !(detail && detail.classList.contains('is-open')),
    });
    attach({
      host: detail,
      scroller: detailBody,
      id: 'detail-backtop',
      className: 'ux-detail-backtop',
      headingId: 'detail-title',
      threshold: 180,
      isOpen: () => Boolean(detail && detail.classList.contains('is-open')),
    });

    if (typeof MutationObserver === 'function') {
      const all = () => syncFns.forEach((fn) => fn());
      new MutationObserver(all).observe(document.body, { attributes: true, attributeFilter: ['class', 'data-panel'] });
      if (detail) new MutationObserver(all).observe(detail, { attributes: true, attributeFilter: ['class'] });
    }
    window.addEventListener('resize', () => syncFns.forEach((fn) => fn()));
  }

  /* 全局慢请求进度条 */
  function initGlobalProgress() {
    if (document.getElementById('global-progress')) return;
    const bar = document.createElement('div');
    bar.id = 'global-progress';
    bar.className = 'ux-global-progress';
    bar.setAttribute('aria-hidden', 'true');
    bar.innerHTML = '<span></span>';
    document.body.appendChild(bar);
    let hideTimer = 0;
    let shown = false;
    const setActive = (active) => {
      clearTimeout(hideTimer);
      if (active) {
        shown = true;
        bar.classList.add('is-active');
        bar.setAttribute('aria-hidden', 'false');
        return;
      }
      if (!shown) return;
      hideTimer = setTimeout(() => {
        shown = false;
        bar.classList.remove('is-active');
        bar.setAttribute('aria-hidden', 'true');
      }, 120);
    };
    window.addEventListener('dreamav:busy', (event) => {
      const detail = event.detail || {};
      setActive(Boolean(detail.active && Number(detail.pending) > 0));
    });
  }

  /* 本地服务断线守护 */
  function initConnectionGuard() {
    if (document.getElementById('conn-banner')) return;
    const banner = document.createElement('div');
    banner.id = 'conn-banner';
    banner.className = 'ux-conn-banner';
    banner.hidden = true;
    banner.setAttribute('role', 'status');
    banner.setAttribute('aria-live', 'polite');
    banner.innerHTML = '<span class="ux-conn-dot" aria-hidden="true"></span>'
      + '<span class="ux-conn-text" id="conn-banner-text">与本地服务的连接已中断</span>'
      + '<button class="ux-conn-retry" type="button" id="conn-retry">立即重试</button>';
    document.body.appendChild(banner);

    const text = $('#conn-banner-text', banner);
    const retry = $('#conn-retry', banner);
    let offline = false;
    let recovering = false;
    let retryInFlight = false;
    let retryCount = 0;
    let showTimer = 0;
    let retryTimer = 0;

    const clearTimers = () => {
      clearTimeout(showTimer);
      showTimer = 0;
      clearTimeout(retryTimer);
      retryTimer = 0;
    };
    const setRetryBusy = (busy) => {
      retry.disabled = Boolean(busy);
      retry.textContent = busy ? '重试中…' : '立即重试';
    };
    const setText = (value) => { text.textContent = value; };

    const recover = () => {
      if (recovering) return;
      recovering = true;
      offline = false;
      clearTimers();
      setRetryBusy(false);
      banner.hidden = false;
      banner.classList.add('is-visible', 'is-ok');
      banner.classList.remove('is-checking');
      setText('连接已恢复，正在重新加载界面…');
      retry.hidden = true;
      try {
        if (window.DreamAVBridge && typeof window.DreamAVBridge.toast === 'function') {
          window.DreamAVBridge.toast('本地服务连接已恢复', 'success');
        }
      } catch { /* 提示不可用时忽略 */ }
      setTimeout(() => { window.location.reload(); }, 900);
    };

    const scheduleRetry = (delay = RETRY_DELAY_MS) => {
      clearTimeout(retryTimer);
      retryTimer = setTimeout(() => attemptReconnect('auto'), delay);
    };

    const enterOffline = () => {
      if (recovering || offline) return;
      offline = true;
      retryCount = 0;
      banner.hidden = false;
      banner.classList.remove('is-ok', 'is-checking');
      requestAnimationFrame(() => banner.classList.add('is-visible'));
      setText('与本地服务的连接已中断，正在自动重试…');
      setRetryBusy(false);
      scheduleRetry();
    };

    const attemptReconnect = async () => {
      if (retryInFlight || recovering) return;
      const callApi = window.DreamAVBridge && window.DreamAVBridge.callApi;
      if (typeof callApi !== 'function') return;
      clearTimeout(retryTimer);
      retryTimer = 0;
      retryInFlight = true;
      setRetryBusy(true);
      banner.classList.add('is-checking');
      try {
        const status = await callApi('get_status');
        if (!status || status.ok === false) throw new Error((status && status.error) || '本地服务尚未就绪');
        recover();
      } catch (error) {
        // 重试期间后台请求可能已经先一步恢复连接；此时不要用失败文案覆盖恢复态。
        if (recovering) return;
        retryCount += 1;
        banner.classList.remove('is-checking');
        setText(`连接仍未恢复（第 ${retryCount} 次重试），5 秒后继续自动重试…`);
        setRetryBusy(false);
        scheduleRetry();
      } finally {
        retryInFlight = false;
      }
    };

    retry.addEventListener('click', () => { attemptReconnect(); });
    window.addEventListener('dreamav:connection', (event) => {
      const detail = event.detail || {};
      if (detail.online) {
        if (showTimer) {
          clearTimeout(showTimer);
          showTimer = 0;
        }
        if (offline) recover();
        return;
      }
      if (recovering || offline) return;
      if (document.documentElement.dataset.ready !== 'true') return;
      if (!showTimer) {
        showTimer = setTimeout(() => {
          showTimer = 0;
          enterOffline();
        }, 450);
      }
    });
    window.DreamAVUx.retryConnection = () => attemptReconnect();
  }

  function initAll() {
    initPanelBackTop();
    initAuxBackTops();
    initGlobalProgress();
    initConnectionGuard();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initAll, { once: true });
  else initAll();
})();