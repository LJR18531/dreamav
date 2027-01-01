/* DreamAV · Aesthetic 6.1：防护体检不再展示安全评分，仅同步事实状态与悬停说明。
 * 只读取现有 DOM，不修改任何业务接口、控件 ID 或事件。
 */
(function () {
  'use strict';

  const card = document.getElementById('guard-health-card');
  if (!card) return;
  const grade = document.getElementById('guard-health-grade');
  const summary = document.getElementById('guard-health-summary');
  const emblem = document.getElementById('guard-health-emblem');
  const emblemUse = document.getElementById('guard-health-emblem-use');

  const ICONS = {
    ok: '#i-check-circle',
    warn: '#i-shield-alert',
    danger: '#i-shield-alert',
    neutral: '#i-shield',
  };

  function sync() {
    const tone = card.dataset.tone || 'neutral';
    if (emblem) emblem.dataset.tone = tone;
    if (emblemUse) emblemUse.setAttribute('href', ICONS[tone] || ICONS.neutral);
    if (grade && summary) {
      const text = (summary.textContent || '').trim();
      if (text) grade.title = text;
      grade.setAttribute('aria-label', `防护体检状态：${(grade.textContent || '').trim()}。${text}`);
    }
  }

  new MutationObserver(sync).observe(card, { attributes: true, attributeFilter: ['data-tone'] });
  if (summary) new MutationObserver(sync).observe(summary, { childList: true, characterData: true, subtree: true });
  if (grade) new MutationObserver(sync).observe(grade, { childList: true, characterData: true, subtree: true });
  sync();
})();
