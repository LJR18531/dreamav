/* Web 永不拦截白名单：原地编辑、启用/停用、通配域名说明。 */
(() => {
  'use strict';

  const $ = (selector) => document.querySelector(selector);
  const bridge = window.DreamAV;
  if (!bridge || typeof bridge.api !== 'function') return;
  const state = { rules: [], editing: null, busy: false };

  function status(text, tone) {
    const box = $('#url-allow-status');
    if (!box) return;
    box.textContent = text || '';
    if (tone) box.dataset.tone = tone;
  }

  function patternValue() {
    return (($('#url-allow-pattern') && $('#url-allow-pattern').value) || '').trim();
  }

  function noteValue() {
    return (($('#url-allow-note') && $('#url-allow-note').value) || '').trim();
  }

  function rowFor(id) {
    return state.rules.find((row) => row.id === id) || null;
  }

  function resetEditor() {
    state.editing = null;
    if ($('#url-allow-pattern')) $('#url-allow-pattern').value = '';
    if ($('#url-allow-note')) $('#url-allow-note').value = '';
    if ($('#url-allow-save')) $('#url-allow-save').textContent = '添加白名单';
    if ($('#url-allow-cancel')) $('#url-allow-cancel').hidden = true;
  }

  function render() {
    const count = state.rules.filter((row) => row.enabled).length;
    if ($('#url-allow-count')) $('#url-allow-count').textContent = String(count);
    const box = $('#url-allow-list');
    if (!box) return;
    const query = (($('#url-allow-search') && $('#url-allow-search').value) || '').trim().toLowerCase();
    const rows = state.rules.filter((row) => !query ||
      `${row.pattern || ''} ${row.note || ''}`.toLowerCase().includes(query));
    if (!rows.length) {
      box.innerHTML = `<p class="panel-note">${state.rules.length ? '没有匹配的白名单条目。' : '还没有白名单规则。'}</p>`;
      return;
    }
    box.innerHTML = rows.map((row) => `<div class="url-allow-rule" data-allow-id="${bridge.escapeHtml(row.id)}">` +
      `<input type="checkbox" data-allow-toggle="${bridge.escapeHtml(row.id)}" ${row.enabled ? 'checked' : ''} title="启用/停用白名单" aria-label="启用白名单 ${bridge.escapeHtml(row.pattern)}" />` +
      `<div class="url-allow-main"><div class="url-allow-pattern">${bridge.escapeHtml(row.pattern)}</div>` +
      `<div class="url-allow-meta">覆盖该域及所有子域 · ${row.enabled ? '生效中' : '已停用'}${row.note ? ` · 备注：${bridge.escapeHtml(row.note)}` : ''}</div></div>` +
      `<div class="url-allow-actions">` +
      `<button class="btn btn-ghost btn-sm" type="button" data-allow-edit="${bridge.escapeHtml(row.id)}">编辑</button>` +
      `<button class="btn btn-ghost btn-sm" type="button" data-allow-remove="${bridge.escapeHtml(row.id)}">移除</button>` +
      `</div></div>`).join('');
    box.querySelectorAll('[data-allow-toggle]').forEach((checkbox) => {
      checkbox.addEventListener('change', () => toggleRule(checkbox.dataset.allowToggle, checkbox.checked));
    });
    box.querySelectorAll('[data-allow-edit]').forEach((button) => {
      button.addEventListener('click', () => editRule(button.dataset.allowEdit));
    });
    box.querySelectorAll('[data-allow-remove]').forEach((button) => {
      button.addEventListener('click', () => removeRule(button.dataset.allowRemove));
    });
  }

  async function refresh(announce) {
    try {
      const data = await bridge.api('url_allowlist_status');
      if (!data || !data.ok) throw new Error((data && data.error) || '读取 Web 白名单失败');
      state.rules = Array.isArray(data.rules) ? data.rules : [];
      if (!state.editing && state.rules.length === 0) resetEditor();
      render();
      if (announce) status(`已刷新：${state.rules.filter((row) => row.enabled).length} 条生效中的白名单。`, 'info');
      return true;
    } catch (error) {
      status(`读取 Web 白名单失败：${error.message || error}`, 'error');
      return false;
    }
  }

  async function saveRule() {
    if (state.busy) return;
    const pattern = patternValue();
    const note = noteValue();
    if (!pattern) {
      status('请填写域名或通配域名，例如 *.dp.cleanip.io。', 'error');
      if ($('#url-allow-pattern')) $('#url-allow-pattern').focus();
      return;
    }
    const editing = state.editing;
    const message = editing
      ? `保存对白名单「${editing.pattern}」的修改？域名及所有子域会被放行。`
      : `添加白名单「${pattern}」？该域及其所有子域将始终不被恶意网址防护拦截。`;
    if (!window.confirm(message)) return;
    state.busy = true;
    if ($('#url-allow-save')) $('#url-allow-save').disabled = true;
    try {
      const data = editing
        ? await bridge.api('url_allowlist_update', editing.id, pattern, note, null, editing.revision)
        : await bridge.api('url_allowlist_add', pattern, note);
      if (!data || !data.ok) throw new Error((data && data.error) || '保存白名单失败');
      bridge.toast(editing ? 'Web 白名单已更新' : 'Web 白名单已添加', 'success');
      resetEditor();
      status('白名单已保存并立即生效。', 'info');
    } catch (error) {
      status(`保存失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      if ($('#url-allow-save')) $('#url-allow-save').disabled = false;
      await refresh(false);
    }
  }

  async function toggleRule(id, enabled) {
    if (state.busy) return;
    const row = rowFor(id);
    if (!row) return;
    if (!window.confirm(`${enabled ? '启用' : '停用'} Web 白名单「${row.pattern}」？`)) {
      await refresh(false);
      return;
    }
    state.busy = true;
    try {
      const data = await bridge.api('url_allowlist_update', row.id, null, null, Boolean(enabled), row.revision);
      if (!data || !data.ok) throw new Error((data && data.error) || '更新白名单状态失败');
      status(`${row.pattern} 已${enabled ? '启用' : '停用'}。`, 'info');
    } catch (error) {
      status(`更新失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  async function removeRule(id) {
    if (state.busy) return;
    const row = rowFor(id);
    if (!row) return;
    if (!window.confirm(`移除 Web 白名单「${row.pattern}」？移除后该域的恶意网址规则会重新生效。`)) return;
    state.busy = true;
    try {
      const data = await bridge.api('url_allowlist_remove', row.id, row.revision);
      if (!data || !data.ok) throw new Error((data && data.error) || '移除白名单失败');
      if (state.editing && state.editing.id === row.id) resetEditor();
      bridge.toast('Web 白名单已移除', 'success');
      status('白名单已移除。', 'info');
    } catch (error) {
      status(`移除失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  function editRule(id) {
    const row = rowFor(id);
    if (!row || !$('#url-allow-pattern')) return;
    state.editing = { id: row.id, revision: row.revision, pattern: row.pattern };
    $('#url-allow-pattern').value = row.pattern;
    if ($('#url-allow-note')) $('#url-allow-note').value = row.note || '';
    if ($('#url-allow-save')) $('#url-allow-save').textContent = '保存修改';
    if ($('#url-allow-cancel')) $('#url-allow-cancel').hidden = false;
    status(`正在编辑「${row.pattern}」。修改后规则会立即生效；取消不会更改原规则。`, 'info');
    $('#url-allow-pattern').focus();
    $('#url-allow-pattern').select();
  }

  function wire() {
    $('#url-allow-save')?.addEventListener('click', saveRule);
    $('#url-allow-cancel')?.addEventListener('click', () => { resetEditor(); status('已取消编辑。', 'info'); });
    $('#url-allow-refresh')?.addEventListener('click', () => refresh(true));
    $('#url-allow-search')?.addEventListener('input', render);
    $('#url-allow-pattern')?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); void saveRule(); }
    });
    window.addEventListener('focus', () => { if (!state.busy) void refresh(false); });
    void refresh(false);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire, { once: true });
  else wire();
})();
