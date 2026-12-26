/* 保险库定时/自动加密备份计划：仅显式文件夹，锁库时等待解锁。 */
(() => {
  'use strict';

  const $ = (selector) => document.querySelector(selector);
  const bridge = window.DreamAV;
  if (!bridge || typeof bridge.api !== 'function') return;
  const state = { jobs: [], unlocked: false, busy: false, schedulerRunning: false };

  function status(text, tone) {
    const box = $('#vault-backup-status');
    if (!box) return;
    box.textContent = text || '';
    if (tone) box.dataset.tone = tone;
  }

  function formatWhen(seconds) {
    const value = Number(seconds) || 0;
    if (!value) return '—';
    try { return new Date(value * 1000).toLocaleString(); } catch { return '—'; }
  }

  function statusLabel(job) {
    const labels = { never: '尚未运行', ok: '成功', partial: '部分完成/有提示', error: '失败',
      waiting_unlocked: '等待解锁' };
    let text = `${labels[job.last_status] || job.last_status || '尚未运行'}`;
    if (job.last_status !== 'never') {
      text += ` · 新增 ${job.last_added || 0} · 跳过 ${job.last_skipped || 0} · 失败 ${job.last_failed || 0}`;
    }
    return text;
  }

  function render() {
    const box = $('#vault-backup-list');
    if (!box) return;
    if (!state.jobs.length) {
      box.innerHTML = '<p class="panel-note">还没有定时备份计划。选择一个普通文件夹后，可定时增量加密入库。</p>';
      return;
    }
    box.innerHTML = state.jobs.map((job) => `<div class="vault-item" data-vault-job="${bridge.escapeHtml(job.id)}">` +
      `<input type="checkbox" data-backup-toggle="${bridge.escapeHtml(job.id)}" ${job.enabled ? 'checked' : ''} title="启用/停用计划" aria-label="启用备份计划 ${bridge.escapeHtml(job.name)}" />` +
      `<div class="vault-item-main"><div class="vault-item-name">${bridge.escapeHtml(job.name)}</div>` +
      `<div class="vault-item-meta vault-item-mono">${bridge.escapeHtml(job.root)}</div>` +
      `<div class="vault-item-meta">每 ${bridge.escapeHtml(String(job.interval_minutes))} 分钟 · ${job.enabled ? `下次计划 ${bridge.escapeHtml(formatWhen(job.next_run))}` : '已停用'} · 上次：${bridge.escapeHtml(statusLabel(job))}</div>` +
      (job.last_error ? `<div class="vault-item-meta">提示：${bridge.escapeHtml(job.last_error)}</div>` : '') +
      `</div><div class="vault-item-actions">` +
      `<button class="btn btn-secondary btn-sm" type="button" data-backup-run="${bridge.escapeHtml(job.id)}">立即备份</button>` +
      `<button class="btn btn-ghost btn-sm" type="button" data-backup-edit="${bridge.escapeHtml(job.id)}">编辑</button>` +
      `<button class="btn btn-ghost btn-sm" type="button" data-backup-remove="${bridge.escapeHtml(job.id)}">删除计划</button>` +
      `</div></div>`).join('');
    box.querySelectorAll('[data-backup-toggle]').forEach((checkbox) => {
      checkbox.addEventListener('change', () => toggleJob(checkbox.dataset.backupToggle, checkbox.checked));
    });
    box.querySelectorAll('[data-backup-run]').forEach((button) => {
      button.addEventListener('click', () => runJob(button.dataset.backupRun));
    });
    box.querySelectorAll('[data-backup-edit]').forEach((button) => {
      button.addEventListener('click', () => editJob(button.dataset.backupEdit));
    });
    box.querySelectorAll('[data-backup-remove]').forEach((button) => {
      button.addEventListener('click', () => removeJob(button.dataset.backupRemove));
    });
  }

  function rowFor(id) {
    return state.jobs.find((job) => job.id === id) || null;
  }

  async function refresh(announce) {
    try {
      const data = await bridge.api('user_vault_backups_status');
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取备份计划失败');
      state.jobs = Array.isArray(data.jobs) ? data.jobs : [];
      state.schedulerRunning = Boolean(data.scheduler_running);
      state.unlocked = Boolean(data.vault_unlocked);
      render();
      if (announce) status(`已刷新：${state.jobs.length} 个计划，${state.jobs.filter((job) => job.enabled).length} 个启用。`, 'info');
      return true;
    } catch (error) {
      status(`读取备份计划失败：${error.message || error}`, 'error');
      return false;
    }
  }

  async function addJob() {
    if (state.busy) return;
    const root = (($('#vault-backup-root') && $('#vault-backup-root').value) || '').trim();
    const name = (($('#vault-backup-name') && $('#vault-backup-name').value) || '').trim();
    const interval = Number(($('#vault-backup-interval') && $('#vault-backup-interval').value) || 60);
    if (!root) { status('请先选择或输入要定时备份的文件夹路径。', 'error'); return; }
    if (!Number.isFinite(interval) || interval < 5 || interval > 10080 || Math.floor(interval) !== interval) {
      status('备份间隔必须是 5 到 10080 分钟的整数。', 'error');
      return;
    }
    if (!window.confirm(`添加定时加密备份计划？\n\n文件夹：${root}\n间隔：${interval} 分钟\n\n只有保险库已解锁且 DreamAV 运行时才会加密新文件/新版本；不删除原件。`)) return;
    state.busy = true;
    try {
      const result = await bridge.api('user_vault_backup_add', name, root, interval);
      if (!result || result.ok === false) throw new Error((result && result.error) || '添加备份计划失败');
      if ($('#vault-backup-root')) $('#vault-backup-root').value = '';
      if ($('#vault-backup-name')) $('#vault-backup-name').value = '';
      bridge.toast('定时备份计划已添加', 'success');
      status('计划已添加；保险库保持解锁时将在后台到期执行。', 'info');
    } catch (error) {
      status(`添加备份计划失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  async function pickFolder() {
    if (state.busy) return;
    try {
      const result = await bridge.api('user_vault_backup_pick_folder');
      if (!result || result.ok === false) throw new Error((result && result.error) || '无法打开文件夹选择器');
      const path = Array.isArray(result.paths) && result.paths[0];
      if (path) {
        if ($('#vault-backup-root')) $('#vault-backup-root').value = path;
        if ($('#vault-backup-name') && !$('#vault-backup-name').value.trim()) {
          $('#vault-backup-name').value = path.replace(/[\\/]+$/, '').split(/[\\/]/).pop() || '备份目录';
        }
      }
    } catch (error) {
      status(`选择文件夹失败：${error.message || error}`, 'error');
    }
  }

  async function toggleJob(id, enabled) {
    if (state.busy) return;
    const job = rowFor(id);
    if (!job) return;
    if (!enabled && !window.confirm(`停用定时备份计划「${job.name}」？已有安全副本不会被删除。`)) {
      await refresh(false);
      return;
    }
    state.busy = true;
    try {
      const result = await bridge.api('user_vault_backup_update', job.id, null, null, Boolean(enabled), job.revision);
      if (!result || result.ok === false) throw new Error((result && result.error) || '更新备份计划失败');
      status(`计划「${job.name}」已${enabled ? '启用' : '停用'}。`, 'info');
    } catch (error) {
      status(`更新备份计划失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  async function editJob(id) {
    if (state.busy) return;
    const job = rowFor(id);
    if (!job) return;
    const name = window.prompt('备份计划名称：', job.name || '');
    if (name === null) return;
    const intervalText = window.prompt('间隔多少分钟？（5 到 10080）', String(job.interval_minutes || 60));
    if (intervalText === null) return;
    const interval = Number(intervalText);
    if (!Number.isFinite(interval) || interval < 5 || interval > 10080 || Math.floor(interval) !== interval) {
      status('备份间隔必须是 5 到 10080 分钟的整数。', 'error');
      return;
    }
    state.busy = true;
    try {
      const result = await bridge.api('user_vault_backup_update', job.id, name, interval, null, job.revision);
      if (!result || result.ok === false) throw new Error((result && result.error) || '更新备份计划失败');
      bridge.toast('备份计划已更新', 'success');
      status('备份计划已更新；新的间隔将在下一次调度生效。', 'info');
    } catch (error) {
      status(`更新备份计划失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  async function removeJob(id) {
    if (state.busy) return;
    const job = rowFor(id);
    if (!job) return;
    if (!window.confirm(`删除定时备份计划「${job.name}」？\n\n只删除计划，不会删除保险库内已有安全副本，也不会动源文件夹。`)) return;
    state.busy = true;
    try {
      const result = await bridge.api('user_vault_backup_remove', job.id);
      if (!result || result.ok === false) throw new Error((result && result.error) || '删除备份计划失败');
      bridge.toast('备份计划已删除', 'success');
    } catch (error) {
      status(`删除备份计划失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  async function runJob(id) {
    if (state.busy) return;
    const job = rowFor(id);
    if (!job) return;
    if (!window.confirm(`立即加密备份文件夹内新增或变更的文件？\n\n${job.root}\n\n只加密复制，不删除原件；不会绕过锁库口令。`)) return;
    state.busy = true;
    status('正在扫描并流式加密备份（大文件夹可能需要一些时间）…', 'info');
    try {
      const result = await bridge.api('user_vault_backup_run', job.id);
      if (!result || !result.ok) {
        if (result && result.status === 'waiting_unlocked') {
          throw new Error('保险库已锁定，请先解锁后再执行手动备份。');
        }
        if (!result || result.status !== 'partial') {
          throw new Error((result && result.error) || '备份未完全成功');
        }
      }
      const partial = result.status === 'partial';
      bridge.toast(`${partial ? '备份部分完成' : '备份完成'}：新增 ${result.added || 0}，跳过 ${result.skipped || 0}`,
        partial ? 'warn' : 'success');
      status(`${partial ? '备份部分完成' : '备份完成'}：新增 ${result.added || 0}，跳过 ${result.skipped || 0}，失败 ${result.failed || 0}${result.truncated ? '；本次达到文件数上限，其余文件下次继续' : ''}${result.error ? `；${result.error}` : ''}。`, partial ? 'warn' : 'info');
      window.dispatchEvent(new CustomEvent('dreamav:vault-refresh'));
    } catch (error) {
      status(`备份失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  function wire() {
    $('#vault-backup-add')?.addEventListener('click', addJob);
    $('#vault-backup-pick')?.addEventListener('click', pickFolder);
    window.addEventListener('dreamav:vault-state', (event) => {
      const wasUnlocked = state.unlocked;
      state.unlocked = Boolean(event.detail && event.detail.unlocked);
      if (state.unlocked || wasUnlocked) void refresh(false);
    });
    window.addEventListener('dreamav:vault-refresh', () => { void refresh(false); });
    window.addEventListener('focus', () => {
      const view = document.querySelector('[data-view="vault"]');
      if (view && !view.hidden) void refresh(false);
    });
    setInterval(() => {
      const view = document.querySelector('[data-view="vault"]');
      if (view && !view.hidden && !document.hidden && !state.busy) void refresh(false);
    }, 5000);
    // 页面加载即读取一次：重启后若有已启用计划，会启动调度线程（锁库时只等待）。
    void refresh(false);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire, { once: true });
  else wire();
})();
