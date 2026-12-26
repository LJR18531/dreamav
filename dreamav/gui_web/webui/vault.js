/* 用户加密保险库界面：初始化/解锁/锁定、加入/提取/删除、容量与改密。 */
(() => {
  'use strict';

  const $ = (selector) => document.querySelector(selector);
  const bridge = window.DreamAV;
  if (!bridge || typeof bridge.api !== 'function') return;
  const state = { status: null, items: [], busy: false, refreshing: false, quotaDirty: false };

  function status(text, tone) {
    const box = $('#vault-status');
    if (!box) return;
    box.textContent = text || '';
    if (tone) box.dataset.tone = tone;
  }

  function bytesLabel(value) {
    let amount = Number(value) || 0;
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let index = 0;
    while (amount >= 1024 && index < units.length - 1) { amount /= 1024; index += 1; }
    return `${Number.isInteger(amount) ? amount : amount.toFixed(2)} ${units[index]}`;
  }

  function mbLabel(value) {
    const amount = Number(value) || 0;
    return amount >= 1024 && amount % 1024 === 0 ? `${amount / 1024} GB` : `${amount} MB`;
  }

  function toMb(bytes) {
    return Math.max(1, Math.round((Number(bytes) || 0) / (1024 * 1024)));
  }

  function shortHash(value) {
    const text = String(value || '');
    return text.length > 20 ? `${text.slice(0, 12)}…${text.slice(-6)}` : text;
  }

  function formatWhen(value) {
    const seconds = Number(value) || 0;
    if (!seconds) return '—';
    try { return new Date(seconds * 1000).toLocaleString(); } catch { return '—'; }
  }

  function showOnly(id) {
    ['#vault-uninitialized', '#vault-locked', '#vault-unlocked'].forEach((selector) => {
      if ($(selector)) $(selector).hidden = selector !== id;
    });
  }

  function fillQuota(statusData) {
    if (!$('#vault-unlocked') || (state.quotaDirty && $('#vault-unlocked') && !$('#vault-unlocked').hidden)) return;
    if ($('#vault-cap')) $('#vault-cap').value = String(toMb(statusData.capacity_bytes));
    if ($('#vault-file')) $('#vault-file').value = String(toMb(statusData.max_file_bytes));
    if ($('#vault-items-limit')) $('#vault-items-limit').value = String(statusData.max_items || 4096);
  }

  function renderItems() {
    const box = $('#vault-items');
    if ($('#vault-item-count')) $('#vault-item-count').textContent = String(state.items.length);
    if (!box) return;
    if (!state.items.length) {
      box.innerHTML = '<p class="panel-note">还没有加入资料。点击“选择文件…”或输入路径，加密复制到保险库。</p>';
      return;
    }
    box.innerHTML = state.items.map((item) => `<div class="vault-item" data-vault-item="${bridge.escapeHtml(item.id)}">` +
      `<div class="vault-item-main"><div class="vault-item-name">${bridge.escapeHtml(item.name || '未命名')}</div>` +
      `<div class="vault-item-meta">${bridge.escapeHtml(bytesLabel(item.size))} · 加入于 ${bridge.escapeHtml(formatWhen(item.created))} · 密文 ${bridge.escapeHtml(bytesLabel(item.content_bytes + item.meta_bytes))}</div>` +
      `<div class="vault-item-meta">原始路径：${bridge.escapeHtml(item.source_path || '—')}</div>` +
      `<div class="vault-item-meta vault-item-mono" title="${bridge.escapeHtml(item.sha256 || '')}">SHA-256：${bridge.escapeHtml(shortHash(item.sha256))}</div>` +
      `</div><div class="vault-item-actions">` +
      `<button class="btn btn-secondary btn-sm" type="button" data-vault-extract="${bridge.escapeHtml(item.id)}">提取…</button>` +
      `<button class="btn btn-ghost btn-sm" type="button" data-vault-remove="${bridge.escapeHtml(item.id)}">删除</button>` +
      `</div></div>`).join('');
    box.querySelectorAll('[data-vault-extract]').forEach((button) => {
      button.addEventListener('click', () => extractItem(button.dataset.vaultExtract));
    });
    box.querySelectorAll('[data-vault-remove]').forEach((button) => {
      button.addEventListener('click', () => removeItem(button.dataset.vaultRemove));
    });
  }

  function renderStatus(data) {
    if (!data.initialized) {
      if ($('#vault-snapshot-card')) $('#vault-snapshot-card').hidden = true;
      showOnly('#vault-uninitialized');
      status('保险库尚未初始化。请设置独立口令；口令遗失后无法恢复资料。', 'info');
      return;
    }
    if ($('#vault-snapshot-card')) $('#vault-snapshot-card').hidden = false;
    if (!data.unlocked) {
      showOnly('#vault-locked');
      if ($('#vault-locked-summary')) {
        $('#vault-locked-summary').textContent =
          `${data.item_count || 0} 个条目 · 已用 ${bytesLabel(data.used_bytes)} / ${bytesLabel(data.capacity_bytes)} · 单文件上限 ${bytesLabel(data.max_file_bytes)}`;
      }
      if ($('#vault-unlock-pass')) $('#vault-unlock-pass').value = '';
      status('保险库已锁定。条目文件名与原始路径不会在锁定状态显示。', 'info');
      return;
    }
    showOnly('#vault-unlocked');
    if ($('#vault-summary')) {
      $('#vault-summary').textContent =
        `${data.item_count || 0}/${data.max_items || 0} 个条目 · 密文占用 ${bytesLabel(data.used_bytes)} / ${bytesLabel(data.capacity_bytes)} · 单文件上限 ${bytesLabel(data.max_file_bytes)}`;
    }
    fillQuota(data);
    status('保险库已解锁。请在完成后点击“立即锁定”；批量加密告警会自动锁库。', 'info');
  }

  async function loadItems() {
    const data = await bridge.api('user_vault_list');
    if (!data || !data.ok) throw new Error((data && data.error) || '读取保险库条目失败');
    state.items = Array.isArray(data.items) ? data.items : [];
    renderItems();
  }

  async function refresh(announce) {
    if (state.busy || state.refreshing) return;
    state.refreshing = true;
    const wasUnlocked = Boolean(state.status && state.status.unlocked);
    try {
      const data = await bridge.api('user_vault_status');
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取保险库状态失败');
      state.status = data;
      if (!data.unlocked) {
        state.items = [];
        state.quotaDirty = false;
        renderItems();
      }
      renderStatus(data);
      window.dispatchEvent(new CustomEvent('dreamav:vault-state', { detail: { ...data } }));
      if (data.unlocked && !wasUnlocked) {
        state.quotaDirty = false;
        await loadItems();
      }
      if (announce) status(`已刷新：${data.unlocked ? '已解锁' : (data.initialized ? '已锁定' : '未初始化')}。`, 'info');
      return true;
    } catch (error) {
      status(`读取保险库状态失败：${error.message || error}`, 'error');
      return false;
    } finally {
      state.refreshing = false;
    }
  }

  async function initializeVault() {
    if (state.busy) return;
    const pass = ($('#vault-init-pass') && $('#vault-init-pass').value) || '';
    const again = ($('#vault-init-pass2') && $('#vault-init-pass2').value) || '';
    if (pass.length < 12) { status('独立保险库口令至少 12 个字符。', 'error'); return; }
    if (pass !== again) { status('两次输入的保险库口令不一致。', 'error'); return; }
    if (!window.confirm('初始化保险库？\n\n口令遗失后无法恢复库内资料；没有找回后门。容量可以之后调整。')) return;
    const capacity = Number(($('#vault-init-cap') && $('#vault-init-cap').value) || 1024);
    const maxFile = Number(($('#vault-init-file') && $('#vault-init-file').value) || 64);
    const maxItems = Number(($('#vault-init-items') && $('#vault-init-items').value) || 4096);
    state.busy = true;
    status('正在初始化独立加密保险库…', 'info');
    try {
      const created = await bridge.api('user_vault_initialize', pass, capacity, maxFile, maxItems);
      if (!created || created.ok === false) throw new Error((created && created.error) || '初始化保险库失败');
      // 初始化成功后在本次点击内解锁；不保存口令，后续仍需用户知识。
      const unlocked = await bridge.api('user_vault_unlock', pass);
      if (!unlocked || unlocked.ok === false) throw new Error((unlocked && unlocked.error) || '保险库已初始化，但解锁失败');
      if ($('#vault-init-pass')) $('#vault-init-pass').value = '';
      if ($('#vault-init-pass2')) $('#vault-init-pass2').value = '';
      state.status = null;
      state.quotaDirty = false;
      bridge.toast('加密保险库已初始化并解锁', 'success');
      status('保险库已初始化并解锁；请牢记独立口令。', 'info');
    } catch (error) {
      status(`初始化失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  async function unlockVault() {
    if (state.busy) return;
    const input = $('#vault-unlock-pass');
    const pass = (input && input.value) || '';
    if (!pass) { status('请输入保险库口令。', 'error'); if (input) input.focus(); return; }
    state.busy = true;
    status('正在解锁保险库…', 'info');
    try {
      const result = await bridge.api('user_vault_unlock', pass);
      if (input) input.value = '';
      if (!result || result.ok === false) throw new Error((result && result.error) || '解锁失败');
      state.status = null;
      state.quotaDirty = false;
      bridge.toast('保险库已解锁', 'success');
      status('保险库已解锁。', 'info');
    } catch (error) {
      status(`解锁失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  async function lockVault() {
    if (state.busy) return;
    state.busy = true;
    try {
      const result = await bridge.api('user_vault_lock');
      if (!result || result.ok === false) throw new Error((result && result.error) || '锁定失败');
      state.items = [];
      state.status = null;
      bridge.toast('保险库已锁定，内存密钥已清除', 'success');
      status('保险库已锁定。', 'info');
    } catch (error) {
      status(`锁定失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  async function pickVaultFile() {
    if (state.busy) return;
    try {
      const result = await bridge.api('user_vault_pick_file');
      if (!result || result.ok === false) throw new Error((result && result.error) || '无法打开文件选择器');
      const chosen = Array.isArray(result.paths) && result.paths[0];
      if (chosen && $('#vault-source')) $('#vault-source').value = chosen;
    } catch (error) {
      status(`选择文件失败：${error.message || error}`, 'error');
    }
  }

  async function addVaultFile() {
    if (state.busy) return;
    const source = (($('#vault-source') && $('#vault-source').value) || '').trim();
    if (!source) { status('请选择或输入要加入保险库的文件路径。', 'error'); return; }
    if (!window.confirm(`加密复制到保险库？\n\n${source}\n\n原件不会被删除或移动。`)) return;
    state.busy = true;
    status('正在使用 Rust 后端流式加密文件，请勿关闭 DreamAV…', 'info');
    try {
      const result = await bridge.api('user_vault_add', source);
      if (!result || result.ok === false) throw new Error((result && result.error) || '加入保险库失败');
      if ($('#vault-source')) $('#vault-source').value = '';
      bridge.toast('文件已加密加入保险库', 'success');
      status(`已加入「${result.item && result.item.name ? result.item.name : '文件'}」；原件仍在原位置。`, 'info');
      const refreshed = await bridge.api('user_vault_status');
      if (refreshed && refreshed.ok !== false) state.status = refreshed;
      await loadItems();
    } catch (error) {
      status(`加入失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  async function extractItem(id) {
    if (state.busy) return;
    const item = state.items.find((row) => row.id === id);
    if (!item) return;
    const suggested = `${item.source_path || item.name || 'restored'}${item.source_path ? '.restored' : ''}`;
    const destination = window.prompt('提取到新的文件路径（目标必须不存在，避免覆盖现有文件）：', suggested);
    if (destination === null) return;
    if (!destination.trim()) { status('提取路径不能为空。', 'error'); return; }
    state.busy = true;
    status('正在解密并校验内容完整性…', 'info');
    try {
      const result = await bridge.api('user_vault_extract', id, destination.trim());
      if (!result || result.ok === false) throw new Error((result && result.error) || '提取失败');
      bridge.toast('文件已提取并通过 SHA-256 校验', 'success');
      status(`已提取到 ${result.path}。`, 'info');
    } catch (error) {
      status(`提取失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
    }
  }

  async function removeItem(id) {
    if (state.busy) return;
    const item = state.items.find((row) => row.id === id);
    if (!item) return;
    if (!window.confirm(`从保险库删除「${item.name}」？\n\n这会移除库内加密副本，且不会恢复原件；操作不可撤销。`)) return;
    state.busy = true;
    try {
      const result = await bridge.api('user_vault_remove', id);
      if (!result || result.ok === false) throw new Error((result && result.error) || '删除失败');
      bridge.toast('保险库条目已删除', 'success');
      await loadItems();
    } catch (error) {
      status(`删除失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  async function saveQuota() {
    if (state.busy) return;
    const capacity = Number(($('#vault-cap') && $('#vault-cap').value) || 0);
    const maxFile = Number(($('#vault-file') && $('#vault-file').value) || 0);
    const maxItems = Number(($('#vault-items-limit') && $('#vault-items-limit').value) || 0);
    state.busy = true;
    try {
      const result = await bridge.api('user_vault_set_quota', capacity, maxFile, maxItems);
      if (!result || result.ok === false) throw new Error((result && result.error) || '保存容量设置失败');
      state.quotaDirty = false;
      bridge.toast('保险库容量设置已保存', 'success');
      status(`容量 ${mbLabel(result.capacity_bytes / 1048576)}，单文件上限 ${mbLabel(result.max_file_bytes / 1048576)}，条目上限 ${result.max_items}。`, 'info');
    } catch (error) {
      status(`保存容量设置失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  async function changePassphrase() {
    if (state.busy) return;
    const oldPass = ($('#vault-old-pass') && $('#vault-old-pass').value) || '';
    const newPass = ($('#vault-new-pass') && $('#vault-new-pass').value) || '';
    const again = ($('#vault-new-pass2') && $('#vault-new-pass2').value) || '';
    if (!oldPass) { status('请输入当前保险库口令。', 'error'); return; }
    if (newPass.length < 12) { status('新保险库口令至少 12 个字符。', 'error'); return; }
    if (newPass !== again) { status('两次输入的新口令不一致。', 'error'); return; }
    if (!window.confirm('修改保险库口令？旧口令会立即失效；忘记新口令同样无法恢复资料。')) return;
    state.busy = true;
    try {
      const result = await bridge.api('user_vault_change_passphrase', oldPass, newPass);
      if (!result || result.ok === false) throw new Error((result && result.error) || '修改口令失败');
      ['#vault-old-pass', '#vault-new-pass', '#vault-new-pass2'].forEach((selector) => {
        if ($(selector)) $(selector).value = '';
      });
      bridge.toast('保险库口令已修改，旧口令已失效', 'success');
      status('保险库口令已修改；已加密文件无需重新写入。', 'info');
    } catch (error) {
      status(`修改口令失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  function wire() {
    $('#vault-init-btn')?.addEventListener('click', initializeVault);
    $('#vault-unlock-btn')?.addEventListener('click', unlockVault);
    $('#vault-unlock-pass')?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); void unlockVault(); }
    });
    $('#vault-lock-btn')?.addEventListener('click', lockVault);
    $('#vault-pick-file')?.addEventListener('click', pickVaultFile);
    $('#vault-add')?.addEventListener('click', addVaultFile);
    $('#vault-quota-save')?.addEventListener('click', saveQuota);
    $('#vault-change-pass')?.addEventListener('click', changePassphrase);
    ['#vault-cap', '#vault-file', '#vault-items-limit'].forEach((selector) => {
      $(selector)?.addEventListener('input', () => { state.quotaDirty = true; });
    });
    window.addEventListener('focus', () => {
      const view = document.querySelector('[data-view="vault"]');
      if (view && !view.hidden && !state.busy) void refresh(false);
    });
    setInterval(() => {
      const view = document.querySelector('[data-view="vault"]');
      if (view && !view.hidden && !document.hidden && !state.busy) void refresh(false);
    }, 3000);
    void refresh(false);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire, { once: true });
  else wire();
})();
