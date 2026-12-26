/* DreamAV AI 规则治理界面：只展示提案并收集人工确认，不自动应用任何规则。 */
(() => {
  'use strict';

  const $ = (selector) => document.querySelector(selector);
  const bridge = window.DreamAV;
  if (!bridge || typeof bridge.api !== 'function') return;

  const DEFAULTS = {
    ollama: { endpoint: 'http://127.0.0.1:11434/api/chat', model: 'qwen2.5:7b' },
    openai: { endpoint: 'https://api.openai.com/v1/chat/completions', model: 'gpt-4o-mini' },
  };
  const OP_LABEL = { add: '新增规则', update: '编辑规则', toggle: '启用/停用', delete: '删除规则' };
  const state = { pending: [], config: null, configDirty: false, busy: false };

  function status(text, tone) {
    const box = $('#ai-rules-status');
    if (!box) return;
    box.textContent = text || '';
    if (tone) box.dataset.tone = tone;
  }

  function configStatus(text, tone) {
    const box = $('#ai-config-status');
    if (!box) return;
    box.textContent = text || '';
    if (tone) box.dataset.tone = tone;
  }

  function providerValue() {
    return ($('#ai-provider') && $('#ai-provider').value) || 'ollama';
  }

  function fillConfig(cfg) {
    if (!cfg || !$('#ai-provider')) return;
    $('#ai-provider').value = cfg.provider === 'openai' ? 'openai' : 'ollama';
    if ($('#ai-endpoint')) $('#ai-endpoint').value = cfg.endpoint || DEFAULTS[providerValue()].endpoint;
    if ($('#ai-model')) $('#ai-model').value = cfg.model || DEFAULTS[providerValue()].model;
    if ($('#ai-timeout')) $('#ai-timeout').value = String(cfg.timeout_s || 60);
    if ($('#ai-api-key')) $('#ai-api-key').value = '';
    configStatus(cfg.api_key_configured ? '已保存 API key（出于安全不会回显）。' :
      (providerValue() === 'ollama' ? '本机 Ollama 不需要 API key。' : '尚未配置 API key。'));
    state.configDirty = false;
  }

  function renderConfig(cfg) {
    if (!state.configDirty) fillConfig(cfg);
  }

  function textValue(value) {
    return value === null || value === undefined ? '' : String(value);
  }

  function shortDigest(digest) {
    const value = textValue(digest);
    return value.length > 18 ? `${value.slice(0, 18)}…` : value;
  }

  function proposalDetails(row) {
    if (row.op === 'add') return row.rule || {};
    if (row.op === 'update') return row.changes || {};
    if (row.op === 'toggle') return { enabled: Boolean(row.enabled), rule_id: row.rule_id };
    return { rule_id: row.rule_id };
  }

  function proposalTitle(row) {
    const detail = proposalDetails(row);
    return textValue(detail.name || row.rule_id || row.rule?.id || '未命名规则');
  }

  function proposalWarnings(row) {
    const detail = proposalDetails(row);
    const warnings = [];
    const addsOrChanges = row.op === 'add' || row.op === 'update';
    if (addsOrChanges && detail.enabled) warnings.push('确认后会立即启用这条规则');
    if (addsOrChanges && (detail.layer === 'trust' || detail.action === 'allow')) {
      warnings.push('该规则会让命中对象被信任放行');
    }
    if (addsOrChanges && detail.layer === 'silent') warnings.push('该规则会静默处置，不逐次询问');
    if (addsOrChanges && ['quarantine', 'terminate', 'suspend'].includes(detail.action)) {
      warnings.push('该规则包含可自动处置动作');
    }
    return warnings;
  }

  function renderPending() {
    const count = $('#ai-rules-pending-count');
    if (count) count.textContent = String(state.pending.length);
    const box = $('#ai-rule-proposals');
    if (!box) return;
    if (!state.pending.length) {
      box.innerHTML = '<p class="panel-note">没有待审提案。AI 生成的建议会先出现在这里，确认前不会生效。</p>';
      return;
    }
    box.innerHTML = state.pending.map((row) => {
      const detail = proposalDetails(row);
      const warnings = proposalWarnings(row);
      const evidence = Array.isArray(row.evidence) && row.evidence.length
        ? `证据：${row.evidence.map(textValue).join('；')}` : '证据：未提供';
      return `<article class="ai-rule-proposal" data-proposal-id="${bridge.escapeHtml(row.id)}">` +
        `<div class="ai-rule-proposal-head">` +
        `<span class="ai-rule-proposal-title">${bridge.escapeHtml(OP_LABEL[row.op] || row.op)} · ${bridge.escapeHtml(proposalTitle(row))}</span>` +
        `<span class="guard-count">${row.op === 'add' && detail.enabled ? '确认后启用' : (row.op === 'toggle' && row.enabled ? '确认后启用' : '待确认')}</span>` +
        `</div>` +
        `<div class="panel-note">${bridge.escapeHtml(row.reason || '模型未给出原因')}</div>` +
        `<div class="panel-note">${bridge.escapeHtml(evidence)}</div>` +
        `<pre>${bridge.escapeHtml(JSON.stringify(detail, null, 2))}</pre>` +
        (warnings.length ? `<div class="panel-note ai-rule-proposal-warn">${bridge.escapeHtml(warnings.join('；'))}</div>` : '') +
        `<div class="panel-note ai-rule-digest" title="${bridge.escapeHtml(row.digest)}">确认摘要：${bridge.escapeHtml(shortDigest(row.digest))}</div>` +
        `<div class="ai-rule-proposal-actions">` +
        `<button class="btn btn-primary btn-sm" type="button" data-ai-confirm="${bridge.escapeHtml(row.id)}">核对并确认应用</button>` +
        `<button class="btn btn-ghost btn-sm" type="button" data-ai-reject="${bridge.escapeHtml(row.id)}">拒绝并丢弃</button>` +
        `</div></article>`;
    }).join('');
    box.querySelectorAll('[data-ai-confirm]').forEach((button) => {
      button.addEventListener('click', () => confirmProposal(button.dataset.aiConfirm));
    });
    box.querySelectorAll('[data-ai-reject]').forEach((button) => {
      button.addEventListener('click', () => rejectProposal(button.dataset.aiReject));
    });
  }

  function rowFor(id) {
    return state.pending.find((row) => row.id === id) || null;
  }

  async function refresh(announce) {
    try {
      const data = await bridge.api('ai_rules_status');
      if (!data || !data.ok) throw new Error((data && data.error) || '读取 AI 规则状态失败');
      state.pending = Array.isArray(data.pending) ? data.pending : [];
      state.config = data.config || null;
      renderConfig(state.config);
      renderPending();
      if (announce) status(`已刷新：${state.pending.length} 条待审提案。`, 'info');
      return true;
    } catch (error) {
      if (announce) status(`读取 AI 规则状态失败：${error.message || error}`, 'error');
      else status('AI 规则助手尚未就绪。', 'info');
      return false;
    }
  }

  async function saveConfig() {
    const provider = providerValue();
    const endpoint = ($('#ai-endpoint') && $('#ai-endpoint').value.trim()) || '';
    const model = ($('#ai-model') && $('#ai-model').value.trim()) || '';
    const key = ($('#ai-api-key') && $('#ai-api-key').value) || '';
    const timeout = Number(($('#ai-timeout') && $('#ai-timeout').value) || 60);
    if (!endpoint || !model) {
      configStatus('请填写接口地址和模型名称。', 'error');
      return;
    }
    configStatus('正在保存接口设置…', 'info');
    try {
      const data = await bridge.api('ai_rules_save_config', provider, endpoint, model, key, timeout, false);
      if (!data || !data.ok) throw new Error((data && data.error) || '保存 AI 接口设置失败');
      state.config = data.config;
      if ($('#ai-api-key')) $('#ai-api-key').value = '';
      fillConfig(data.config);
      configStatus((data.note || '已保存。') + (data.config.api_key_configured ? ' 已配置 API key（不会回显）。' : ' 未配置 API key。'), 'info');
      bridge.toast('AI 接口设置已保存', 'success');
    } catch (error) {
      configStatus(`保存失败：${error.message || error}`, 'error');
    }
  }

  async function propose() {
    if (state.busy) return;
    const input = $('#ai-rules-request');
    const request = input ? input.value.trim() : '';
    if (!request) {
      status('请先描述你想新增、修改或停用的规则及原因。', 'error');
      if (input) input.focus();
      return;
    }
    state.busy = true;
    const button = $('#ai-rules-propose');
    if (button) button.disabled = true;
    status('正在请求 AI 生成待审提案；此时尚未修改任何规则…', 'info');
    try {
      const data = await bridge.api('ai_rules_propose', request);
      if (!data || !data.ok) throw new Error((data && data.error) || 'AI 未返回有效提案');
      const created = Array.isArray(data.created) ? data.created.length : 0;
      status(created ? `AI 已生成 ${created} 条待审提案，请逐条核对后确认。` : (data.message || 'AI 没有提出修改建议。'), 'info');
      await refresh(false);
    } catch (error) {
      status(`AI 提案失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      if (button) button.disabled = false;
    }
  }

  async function confirmProposal(id) {
    if (state.busy) return;
    const row = rowFor(id);
    if (!row) return;
    const detail = proposalDetails(row);
    const warnings = proposalWarnings(row);
    const lines = [
      `确认应用这条 AI 规则提案？`,
      `${OP_LABEL[row.op] || row.op}：${proposalTitle(row)}`,
      JSON.stringify(detail, null, 2),
      `确认摘要：${row.digest}`,
      ...(warnings.length ? [`注意：${warnings.join('；')}`] : []),
      '确认后规则会立即写入并刷新主动防御；此操作需要访问保护验证（如已开启）。',
    ];
    if (!window.confirm(lines.join('\n\n'))) return;
    state.busy = true;
    status('正在应用已人工确认的提案…', 'info');
    try {
      const data = await bridge.api('ai_rules_confirm', row.id, row.digest, true);
      if (!data || !data.ok) throw new Error((data && data.error) || '应用失败');
      bridge.toast(`已应用 AI 提案：${OP_LABEL[row.op] || row.op} ${proposalTitle(row)}`, 'success');
      status('提案已应用；变更已写入规则策略并记录审计。', 'info');
    } catch (error) {
      status(`应用失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  async function rejectProposal(id) {
    if (state.busy) return;
    const row = rowFor(id);
    if (!row) return;
    if (!window.confirm(`拒绝并丢弃这条提案？\n\n${OP_LABEL[row.op] || row.op}：${proposalTitle(row)}\n确认摘要：${row.digest}`)) return;
    state.busy = true;
    try {
      const data = await bridge.api('ai_rules_reject', row.id, true);
      if (!data || !data.ok) throw new Error((data && data.error) || '拒绝失败');
      status('提案已拒绝并丢弃，没有修改规则。', 'info');
    } catch (error) {
      status(`拒绝失败：${error.message || error}`, 'error');
    } finally {
      state.busy = false;
      await refresh(false);
    }
  }

  function wire() {
    $('#ai-rules-refresh')?.addEventListener('click', () => refresh(true));
    $('#ai-config-save')?.addEventListener('click', saveConfig);
    $('#ai-rules-propose')?.addEventListener('click', propose);
    ['#ai-provider', '#ai-endpoint', '#ai-model', '#ai-api-key', '#ai-timeout'].forEach((selector) => {
      $(selector)?.addEventListener('input', () => { state.configDirty = true; });
      $(selector)?.addEventListener('change', () => { state.configDirty = true; });
    });
    $('#ai-provider')?.addEventListener('change', () => {
      const provider = providerValue();
      const defaults = DEFAULTS[provider];
      const endpoint = $('#ai-endpoint');
      const model = $('#ai-model');
      const oldEndpoints = Object.values(DEFAULTS).map((item) => item.endpoint);
      const oldModels = Object.values(DEFAULTS).map((item) => item.model);
      if (endpoint && (!endpoint.value || oldEndpoints.includes(endpoint.value))) endpoint.value = defaults.endpoint;
      if (model && (!model.value || oldModels.includes(model.value))) model.value = defaults.model;
      configStatus(provider === 'ollama' ? '本机 Ollama 可不需要 API key。' : '远程接口应使用 HTTPS，并配置 API key。', 'info');
    });
    window.addEventListener('focus', () => { if (!state.busy) refresh(false); });
    refresh(false);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire, { once: true });
  else wire();
})();
