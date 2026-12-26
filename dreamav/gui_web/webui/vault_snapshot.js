/* 保险库加密快照：事务式导出 + 完整性校验；不导出明文/口令，不声称不可变存储。 */
(() => {
  'use strict';

  const $ = (selector) => document.querySelector(selector);
  const bridge = window.DreamAV;
  if (!bridge || typeof bridge.api !== 'function') return;
  const state = { busy: false };

  function bytesLabel(value) {
    const num = Number(value) || 0;
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let amount = num;
    let index = 0;
    while (amount >= 1024 && index < units.length - 1) { amount /= 1024; index += 1; }
    return `${Number.isInteger(amount) ? amount : amount.toFixed(2)} ${units[index]}`;
  }

  function status(text, tone) {
    const box = $('#vault-snapshot-status');
    if (!box) return;
    box.textContent = text || '';
    if (tone) box.dataset.tone = tone;
  }

  function renderResult(html) {
    const box = $('#vault-snapshot-result');
    if (box) box.innerHTML = html || '';
  }

  async function pickFolder() {
    if (state.busy) return;
    try {
      const data = await bridge.api('user_vault_snapshot_pick_folder');
      if (!data || !data.ok) throw new Error((data && data.error) || '无法打开文件夹选择器');
      const chosen = Array.isArray(data.paths) && data.paths[0];
      if (chosen && $('#vault-snapshot-dest')) $('#vault-snapshot-dest').value = chosen;
    } catch (error) {
      status(`选择快照目标失败：${error.message || error}`, 'error');
    }
  }

  async function exportSnapshot() {
    if (state.busy) return;
    const input = $('#vault-snapshot-dest');
    const destination = (input && input.value.trim()) || '';
    if (!destination) { status('请先选择保存快照的独立目标文件夹。', 'error'); if (input) input.focus(); return; }
    if (!window.confirm(`导出加密保险库快照到：\n${destination}\n\n只会复制已加密清单与密文，不导出明文或口令；可在锁库状态执行。默认给快照文件设置只读属性（仅防误改，不是不可变存储）。是否继续？`)) return;
    state.busy = true;
    const button = $('#vault-snapshot-export');
    if (button) button.disabled = true;
    status('正在逐文件复制密文并计算 SHA-256，完成后才原子提交快照目录…', 'info');
    renderResult('');
    try {
      const result = await bridge.api('user_vault_snapshot_export', destination);
      if (!result || !result.ok) throw new Error((result && result.error) || '导出快照失败');
      if ($('#vault-snapshot-verify-path')) $('#vault-snapshot-verify-path').value = result.snapshot_dir || '';
      status(`快照已导出：${result.item_count || 0} 个条目，${bytesLabel(result.total_bytes)}。请将整个快照目录复制到移动盘/另一台机器并保留下线副本。`, 'info');
      renderResult(`<div class="privacy-observations"><div class="privacy-obs-title">已提交的加密快照</div>` +
        `<div class="mail-attachment-meta">目录：${bridge.escapeHtml(result.snapshot_dir || '')}</div>` +
        `<div class="mail-attachment-meta">条目 ${bridge.escapeHtml(String(result.item_count || 0))} · 文件 ${bridge.escapeHtml(String(result.file_count || 0))} · 总计 ${bridge.escapeHtml(bytesLabel(result.total_bytes))} · 只读属性：${result.read_only ? '已尝试设置' : '未设置'}</div>` +
        `<div class="mail-attachment-meta">清单 SHA-256：${bridge.escapeHtml(result.manifest_sha256 || '')}</div>` +
        `<div class="mail-attachment-meta">${bridge.escapeHtml(result.note || '')}</div></div>`);
      bridge.toast('加密保险库快照已导出', 'success');
    } catch (error) {
      status(`导出快照失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      if (button) button.disabled = false;
    }
  }

  async function verifySnapshot() {
    if (state.busy) return;
    const input = $('#vault-snapshot-verify-path');
    const target = (input && input.value.trim()) || '';
    if (!target) { status('请填写要校验的快照目录。', 'error'); if (input) input.focus(); return; }
    state.busy = true;
    const button = $('#vault-snapshot-verify');
    if (button) button.disabled = true;
    status('正在核对完整性清单、逐文件 SHA-256 与保险库密文清单…', 'info');
    try {
      const result = await bridge.api('user_vault_snapshot_verify', target);
      if (!result || !result.ok) {
        const errors = (result && Array.isArray(result.errors) && result.errors.length)
          ? result.errors.join('；') : ((result && result.error) || '校验失败');
        status(`快照校验未通过：${errors}`, 'error');
        renderResult(`<div class="privacy-observations"><div class="privacy-obs-title">校验未通过</div>` +
          `<div class="privacy-obs-item">${bridge.escapeHtml(errors)}</div>` +
          `<div class="mail-attachment-meta">请不要直接使用该快照，改试其他副本，并保留现场排查缺失/损坏/误改。</div></div>`);
        bridge.toast('快照校验未通过', 'error');
        return;
      }
      status(`快照校验通过：${result.item_count || 0} 个条目，${result.file_count || 0} 个文件，${bytesLabel(result.total_bytes)}。`, 'info');
      renderResult(`<div class="privacy-observations"><div class="privacy-obs-title">快照完整性校验通过</div>` +
        `<div class="mail-attachment-meta">条目 ${bridge.escapeHtml(String(result.item_count || 0))} · 文件 ${bridge.escapeHtml(String(result.file_count || 0))} · 总计 ${bridge.escapeHtml(bytesLabel(result.total_bytes))}</div>` +
        `<div class="mail-attachment-meta">${bridge.escapeHtml(result.note || '')}</div></div>`);
      bridge.toast('快照完整性校验通过', 'success');
    } catch (error) {
      status(`校验快照失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      if (button) button.disabled = false;
    }
  }

  function wire() {
    $('#vault-snapshot-pick')?.addEventListener('click', pickFolder);
    $('#vault-snapshot-export')?.addEventListener('click', exportSnapshot);
    $('#vault-snapshot-verify')?.addEventListener('click', verifySnapshot);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire, { once: true });
  else wire();
})();
