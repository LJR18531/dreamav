/* 邮件附件扫描：标准 .eml 内存解码 + 现有引擎，不执行/不落盘附件。 */
(() => {
  'use strict';

  const $ = (selector) => document.querySelector(selector);
  const bridge = window.DreamAV;
  if (!bridge || typeof bridge.api !== 'function') return;
  const state = { busy: false };

  const VERDICT_LABELS = {
    clean: '未发现恶意附件', malicious: '发现恶意附件',
    suspicious: '发现可疑附件', error: '部分附件无法判定', partial: '有附件被跳过，未完整扫描',
  };

  function status(text, tone) {
    const box = $('#mail-status');
    if (!box) return;
    box.textContent = text || '';
    if (tone) box.dataset.tone = tone;
  }

  function formatBytes(value) {
    let amount = Number(value) || 0;
    const units = ['B', 'KB', 'MB', 'GB'];
    let index = 0;
    while (amount >= 1024 && index < units.length - 1) { amount /= 1024; index += 1; }
    return `${Number.isInteger(amount) ? amount : amount.toFixed(2)} ${units[index]}`;
  }

  function shortHash(value) {
    const text = String(value || '');
    return text.length > 22 ? `${text.slice(0, 12)}…${text.slice(-8)}` : text;
  }

  async function loadCapabilities() {
    const box = $('#mail-capabilities');
    if (!box) return;
    try {
      const data = await bridge.api('mail_capabilities');
      if (!data || data.ok === false) throw new Error((data && data.error) || '读取能力范围失败');
      const formats = (data.supported_formats || []).map(bridge.escapeHtml).join('、') || '—';
      const clients = (data.clients || []).map((item) =>
        `<li><b>${bridge.escapeHtml(item.name || '')}</b>：${bridge.escapeHtml(item.mode || '')}</li>`).join('');
      const unsupported = Object.entries(data.unsupported_formats || {}).map(([ext, reason]) =>
        `<li><code>${bridge.escapeHtml(ext)}</code>：${bridge.escapeHtml(reason)}</li>`).join('');
      box.innerHTML = `<p class="panel-note">${bridge.escapeHtml(data.note || '')}</p>` +
        `<div class="kv"><span>支持格式</span><b>${formats}</b></div>` +
        `<div class="kv"><span>大小限制</span><b>邮件 ${bridge.escapeHtml(formatBytes(data.max_message_bytes))} · 单附件 ${bridge.escapeHtml(formatBytes(data.max_attachment_bytes))} · 最多 ${bridge.escapeHtml(String(data.max_attachments || 0))} 个/总 ${bridge.escapeHtml(formatBytes(data.max_total_attachment_bytes))}</b></div>` +
        `<p class="panel-note">常见邮件客户端（需由客户端自身导出标准 .eml，未做原生邮箱数据库/插件接入）：</p>` +
        `<ul class="mail-cap-list">${clients}</ul>` +
        (unsupported ? `<p class="panel-note">暂不支持：</p><ul class="mail-cap-list">${unsupported}</ul>` : '');
    } catch (error) {
      box.innerHTML = `<p class="panel-note">读取能力范围失败：${bridge.escapeHtml(error.message || String(error))}</p>`;
    }
  }

  function renderReport(data) {
    const summary = $('#mail-summary');
    const box = $('#mail-results');
    if (summary) {
      summary.hidden = false;
      summary.dataset.verdict = data.verdict || 'clean';
      const message = data.message || {};
      summary.innerHTML = `<div class="entry-title">${bridge.escapeHtml(VERDICT_LABELS[data.verdict] || data.verdict || '扫描完成')}</div>` +
        `<div class="mail-attachment-meta">${bridge.escapeHtml(message.subject || '（无主题）')} · 发件人：${bridge.escapeHtml(message.from || '—')}</div>` +
        `<div class="mail-attachment-meta">邮件大小 ${bridge.escapeHtml(formatBytes(data.size))} · 解码附件 ${data.attachment_count || 0} 个 · 跳过 ${(data.skipped || []).length} 个</div>` +
        `<div class="mail-attachment-meta">${bridge.escapeHtml(data.note || '')}</div>`;
    }
    if (!box) return;
    const items = Array.isArray(data.attachments) ? data.attachments : [];
    const skipped = Array.isArray(data.skipped) ? data.skipped : [];
    if (!items.length && !skipped.length) {
      box.innerHTML = '<p class="panel-note">这封邮件没有发现 MIME 附件。正文链接与邮件头认证不在本功能扫描范围。</p>';
      return;
    }
    const rows = items.map((item) => `<div class="mail-attachment">` +
      `<div class="mail-attachment-main"><div class="mail-attachment-name">${bridge.escapeHtml(item.filename || '未命名附件')}</div>` +
      `<div class="mail-attachment-meta">${bridge.escapeHtml(item.content_type || 'application/octet-stream')} · ${bridge.escapeHtml(formatBytes(item.size))} · ${bridge.escapeHtml(item.verdict || 'error')}${item.score !== undefined ? ` · 分数 ${bridge.escapeHtml(String(item.score))}` : ''}</div>` +
      `<div class="mail-attachment-meta" title="${bridge.escapeHtml(item.sha256 || '')}">SHA-256：${bridge.escapeHtml(shortHash(item.sha256 || ''))}</div>` +
      ((item.reasons || []).length ? `<div class="mail-attachment-meta">${bridge.escapeHtml(item.reasons.join('；'))}</div>` : '') +
      (item.error ? `<div class="mail-attachment-meta">错误：${bridge.escapeHtml(item.error)}</div>` : '') +
      `</div></div>`).join('');
    const skippedRows = skipped.map((item) => `<div class="mail-attachment"><div class="mail-attachment-main">` +
      `<div class="mail-attachment-name">已跳过：${bridge.escapeHtml(item.filename || '附件')}</div>` +
      `<div class="mail-attachment-meta">${bridge.escapeHtml(item.reason || '超出安全限制')}${item.size ? ` · ${bridge.escapeHtml(formatBytes(item.size))}` : ''}</div>` +
      `</div></div>`).join('');
    box.innerHTML = rows + skippedRows;
  }

  async function scanMail() {
    if (state.busy) return;
    const input = $('#mail-path');
    const path = (input && input.value.trim()) || '';
    if (!path) { status('请选择或输入本地 .eml 文件路径。', 'error'); if (input) input.focus(); return; }
    state.busy = true;
    const button = $('#mail-scan');
    if (button) button.disabled = true;
    status('正在读取邮件、解码附件并交给扫描引擎…', 'info');
    if ($('#mail-results')) $('#mail-results').innerHTML = '';
    if ($('#mail-summary')) $('#mail-summary').hidden = true;
    try {
      const data = await bridge.api('mail_scan', path);
      if (!data || !data.ok) throw new Error((data && data.error) || '邮件扫描失败');
      renderReport(data);
      const verdict = data.verdict || 'clean';
      const tone = verdict === 'malicious' || verdict === 'suspicious' ? 'error' : verdict === 'clean' ? 'info' : 'error';
      status(`${VERDICT_LABELS[verdict] || verdict}：扫描 ${data.attachment_count || 0} 个附件，跳过 ${(data.skipped || []).length} 个。`, tone);
      if (verdict === 'malicious') bridge.toast('邮件附件扫描发现恶意内容', 'error');
    } catch (error) {
      status(`邮件扫描失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      if (button) button.disabled = false;
    }
  }

  async function pickFile() {
    if (state.busy) return;
    try {
      const data = await bridge.api('mail_pick_file');
      if (!data || !data.ok) throw new Error((data && data.error) || '无法打开文件选择器');
      const chosen = Array.isArray(data.paths) && data.paths[0];
      if (chosen && $('#mail-path')) $('#mail-path').value = chosen;
    } catch (error) {
      status(`选择邮件文件失败：${error.message || error}`, 'error');
    }
  }

  function wire() {
    $('#mail-scan')?.addEventListener('click', scanMail);
    $('#mail-pick')?.addEventListener('click', pickFile);
    $('#mail-path')?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); void scanMail(); }
    });
    void loadCapabilities();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire, { once: true });
  else wire();
})();
