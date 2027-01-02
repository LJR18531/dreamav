/* DreamAV · 安全体验中心前端（防勒索保险库 / 文件解除占用 / 场景免打扰 /
 * 通知中心 / 恶意网址分类与白名单 / 隐私权限 / 邮件附件 / 右键菜单管理）
 * 只调用本地 API，无外部依赖。
 */
(() => {
  'use strict';

  const Bridge = window.DreamAVBridge;
  if (!Bridge) {
    console.error('[DreamAV] DreamAVBridge 未就绪，安全体验中心未加载');
    return;
  }
  const { callApi, toast, secureConfirm } = Bridge;
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const esc = (value) => String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const fmtSize = (bytes) => {
    let n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    const units = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do { n /= 1024; i += 1; } while (n >= 1024 && i < units.length - 1);
    return `${n.toFixed(n >= 100 ? 0 : n >= 10 ? 1 : 2)} ${units[i]}`;
  };
  const fmtTime = (value) => {
    const ts = Number(value);
    if (!Number.isFinite(ts) || ts <= 0) return '—';
    return new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false });
  };
  const splitList = (value) => String(value || '').split(/[;\n]+/).map((x) => x.trim()).filter(Boolean);
  const splitCsv = (value) => String(value || '').split(/[,;\n]+/).map((x) => x.trim()).filter(Boolean);
  const api = async (name, ...args) => {
    try {
      return await callApi(name, ...args);
    } catch (error) {
      return { ok: false, error: (error && error.message) || String(error) };
    }
  };
  let bound = false;
  let currentSuite = null;
  let vaultUnlocked = false;

  /* ------------------------------------------------------------ 场景 */
  function renderScenario(sc) {
    if (!sc || sc.ok === false) return;
    const pill = $('#suite-scenario-pill');
    if (pill) pill.textContent = `${sc.label || sc.scenario || '日常模式'}${sc.dnd ? ' · 免打扰' : (sc.soft_dnd ? ' · 轻免打扰' : '')}`;
    const enabled = $('#suite-scenario-enabled');
    if (enabled) enabled.checked = sc.detection_enabled !== false;
    const auto = $('#suite-scenario-auto');
    if (auto) auto.checked = sc.auto_dnd_enabled !== undefined ? Boolean(sc.auto_dnd_enabled) : sc.auto_dnd !== false;
    const manual = $('#suite-scenario-manual');
    if (manual) manual.textContent = `手动免打扰：${sc.manual_dnd ? '开' : '关'}`;
    const fillList = (selector, list) => {
      const input = $(selector);
      if (input && document.activeElement !== input) input.value = (list || []).join(', ');
    };
    fillList('#suite-game-apps', sc.configured_game_apps);
    fillList('#suite-office-apps', sc.configured_office_apps);
    fillList('#suite-meeting-apps', sc.configured_meeting_apps);
    const polls = $('#suite-scenario-polls');
    if (polls && document.activeElement !== polls) polls.value = String(sc.confirm_polls || 2);
    const muted = Array.isArray(sc.muted_scenarios) ? sc.muted_scenarios : ['game', 'meeting'];
    [['#suite-mute-game', 'game'], ['#suite-mute-office', 'office'], ['#suite-mute-meeting', 'meeting']].forEach(([selector, key]) => {
      const box = $(selector);
      if (box) box.checked = muted.includes(key);
    });
    const live = $('#suite-scenario-live');
    if (live) {
      const bits = [];
      const fg = sc.foreground ? `${sc.foreground}${sc.foreground_title ? `「${String(sc.foreground_title).slice(0, 80)}」` : ''}` : '—';
      bits.push(`前台窗口：${fg}`);
      if (sc.pending && sc.pending.scenario) bits.push(`待确认：${sc.pending.scenario}（${sc.pending.count || 0}/${sc.confirm_polls || 2} 次轮询）`);
      if (sc.last_checked_at) bits.push(`最近检查：${fmtTime(sc.last_checked_at)}`);
      live.textContent = bits.join(' · ');
    }
    const ev = $('#suite-scenario-evidence');
    if (ev) {
      const parts = [];
      if (sc.foreground) parts.push(`前台：${sc.foreground}`);
      if (sc.foreground_title) parts.push(`窗口标题：${String(sc.foreground_title).slice(0, 60)}`);
      if (sc.evidence && sc.evidence.length) parts.push(sc.evidence.join('；'));
      parts.push(`抑制级别：${(sc.suppress_severities || []).join(' / ') || '无'}（严重事件始终显示）`);
      ev.textContent = parts.join(' · ');
    }
    const sub = $('#suite-scenario-sub');
    if (sub) sub.textContent = '多信号（进程、全屏、窗口标题、会议/启动器上下文）识别，连续轮询确认后才切换；只调整通知展示，不关闭任何实时防护、主动防御或拦截能力。';
  }

  function bindScenario() {
    $('#suite-scenario-detect')?.addEventListener('click', async () => {
      const res = await api('scenario_detect');
      if (res && res.ok) { renderScenario(res); toast(`场景：${res.label || res.scenario}`); }
      else toast(`识别失败：${(res && res.error) || '未知错误'}`);
    });
    $('#suite-scenario-manual')?.addEventListener('click', async () => {
      const cur = currentSuite && currentSuite.scenario ? Boolean(currentSuite.scenario.manual_dnd) : false;
      const res = await api('scenario_configure', { manual_dnd: !cur });
      if (res && res.ok) renderScenario(res);
      else toast(`设置失败：${(res && res.error) || ''}`);
    });
    $('#suite-scenario-save')?.addEventListener('click', async () => {
      const muted = [];
      if ($('#suite-mute-game')?.checked) muted.push('game');
      if ($('#suite-mute-office')?.checked) muted.push('office');
      if ($('#suite-mute-meeting')?.checked) muted.push('meeting');
      const polls = Number($('#suite-scenario-polls')?.value || 2);
      const res = await api('scenario_configure', {
        scenario_detection_enabled: Boolean($('#suite-scenario-enabled')?.checked),
        auto_dnd: Boolean($('#suite-scenario-auto')?.checked),
        custom_game_apps: splitCsv($('#suite-game-apps')?.value),
        custom_office_apps: splitCsv($('#suite-office-apps')?.value),
        custom_meeting_apps: splitCsv($('#suite-meeting-apps')?.value),
        muted_scenarios: muted,
        scenario_confirm_polls: Number.isFinite(polls) ? Math.max(1, Math.min(10, Math.round(polls))) : 2,
      });
      if (res && res.ok) { renderScenario(res); toast('场景设置已保存'); }
      else toast(`保存失败：${(res && res.error) || ''}`);
    });
  }

  /* ------------------------------------------------------------ 保险库 */
  function renderVault(st) {
    if (!st || st.ok === false) {
      toast(`保险库状态读取失败：${(st && st.error) || ''}`);
      return;
    }
    vaultUnlocked = !st.locked && Boolean(st.initialized);
    const pill = $('#suite-vault-pill');
    if (pill) pill.textContent = !st.initialized ? '未初始化' : (st.locked ? '已锁定' : '已解锁');
    const initRow = $('#suite-vault-init-row');
    const lockRow = $('#suite-vault-lock-row');
    const body = $('#suite-vault-body');
    if (initRow) initRow.hidden = Boolean(st.initialized);
    if (lockRow) lockRow.hidden = !st.initialized;
    if (body) body.hidden = !vaultUnlocked;
    const meta = $('#suite-vault-meta');
    if (meta) meta.textContent = st.initialized
      ? `容量 ${st.used_mb} / ${st.quota_mb} MB · ${st.entries_count || 0} 项${vaultUnlocked ? ` · ${st.unlock_remaining_s || 0}s 后自动回锁` : ' · 需要密码解锁'}${st.mount && st.mount.mounted ? ` · 已挂载 ${st.mount.drive}:` : ''}`
      : '尚未创建保险库';
    if (!vaultUnlocked) return;
    const mount = st.mount || {};
    const mountInfo = $('#suite-vault-mount-info');
    if (mountInfo) {
      if (mount.mounted) {
        mountInfo.textContent = `已挂载只读虚拟盘 ${mount.drive}: · ${mount.entries || 0} 个文件 · 盘内修改/删除不会写回保险库${mount.stale ? ' · 库内容已变化，卸载后重新挂载可刷新' : ''}`;
      } else {
        mountInfo.textContent = mount.supported === false ? '当前系统不支持虚拟盘挂载（需要 Windows subst）' : '只读快照挂载：未挂载';
      }
    }
    const mountBtn = $('#suite-vault-mount');
    if (mountBtn) mountBtn.hidden = Boolean(mount.mounted);
    const unmountBtn = $('#suite-vault-unmount');
    if (unmountBtn) unmountBtn.hidden = !mount.mounted;
    const usage = $('#suite-vault-usage');
    if (usage) usage.textContent = `${st.used_mb} / ${st.quota_mb} MB`;
    const cfg = st.config || {};
    const bp = $('#suite-vault-backup-paths');
    if (bp && document.activeElement !== bp) bp.value = (cfg.backup_paths || []).join('; ');
    const interval = $('#suite-vault-interval');
    if (interval && document.activeElement !== interval) interval.value = cfg.interval_hours || 24;
    const auto = $('#suite-vault-auto');
    if (auto) auto.checked = Boolean(cfg.auto_backup_enabled);
    const list = $('#suite-vault-list');
    if (!list) return;
    const entries = st.entries || [];
    if (!entries.length) {
      list.innerHTML = '<div class="enh-empty">保险库为空，添加重要文档或照片开始保护</div>';
      return;
    }
    list.innerHTML = entries.map((entry) => {
      const name = esc(entry.name || 'unnamed');
      const tags = (entry.tags || []).map((t) => `<span class="enh-chip">${esc(t)}</span>`).join(' ');
      return `<div class="enh-row" data-entry="${esc(entry.id)}">` +
        `<div class="enh-row-main"><div class="enh-row-title">${name} <span class="enh-chip">${esc(entry.source || 'manual')}</span> ${tags}</div>` +
        `<div class="enh-row-sub">${fmtSize(entry.size)} · ${fmtTime(entry.added_at)} · 来源：${esc(entry.source_path || '—')}</div></div>` +
        `<div class="enh-row-actions"><button class="btn btn-sm btn-secondary" type="button" data-vault-extract="${esc(entry.id)}" data-name="${name}">恢复</button>` +
        `<button class="btn btn-sm btn-ghost" type="button" data-vault-delete="${esc(entry.id)}">删除</button></div></div>`;
    }).join('');
  }

  async function refreshVault() {
    renderVault(await api('ransom_vault_status'));
  }

  function bindVault() {
    $('#suite-vault-init')?.addEventListener('click', async () => {
      const password = String($('#suite-vault-init-password')?.value || '');
      const quota = Number($('#suite-vault-init-quota')?.value || 512);
      if (password.length < 4) { toast('保险库密码至少 4 位'); return; }
      const ok = await secureConfirm('创建防勒索保险库',
        `将创建独立加密容器，容量上限 ${quota} MB。请牢记密码：忘记密码将无法恢复库内文件。`, '创建', false);
      if (!ok) return;
      const res = await api('ransom_vault_initialize', password, quota);
      if (res && res.ok) {
        $('#suite-vault-init-password').value = '';
        renderVault(res);
        toast('保险库已创建并解锁');
      } else toast(`创建失败：${(res && res.error) || ''}`);
    });
    $('#suite-vault-unlock')?.addEventListener('click', async () => {
      const password = String($('#suite-vault-password')?.value || '');
      const res = await api('ransom_vault_unlock', password);
      if (res && res.ok) {
        $('#suite-vault-password').value = '';
        renderVault(res);
        toast('保险库已解锁');
      } else toast(`解锁失败：${(res && res.error) || ''}`);
    });
    $('#suite-vault-lock')?.addEventListener('click', async () => {
      const res = await api('ransom_vault_lock');
      renderVault(res);
      toast('保险库已锁定，虚拟盘已自动卸载');
    });
    $('#suite-vault-mount')?.addEventListener('click', async () => {
      const res = await api('ransom_vault_mount');
      if (res && res.ok) {
        renderVault(res);
        const mount = res.mount || {};
        toast(mount.mounted ? `已挂载到只读虚拟盘 ${mount.drive}:` : '挂载完成');
      } else toast(`挂载失败：${(res && res.error) || '未知错误'}`, 'error');
    });
    $('#suite-vault-unmount')?.addEventListener('click', async () => {
      const res = await api('ransom_vault_unmount');
      if (res && res.ok) {
        renderVault(res);
        toast('虚拟盘已卸载并清理明文快照');
      } else toast(`卸载失败：${(res && res.error) || '未知错误'}`, 'error');
    });
    $('#suite-vault-add')?.addEventListener('click', async () => {
      const paths = splitList($('#suite-vault-add-paths')?.value);
      if (!paths.length) { toast('请输入要入库的文件或文件夹路径'); return; }
      const res = await api('ransom_vault_add', paths, false, ['manual']);
      if (res && res.ok) {
        toast(`已加密入库 ${(res.added || []).length} 个文件${(res.skipped || []).length ? `，跳过 ${res.skipped.length} 个` : ''}`);
        $('#suite-vault-add-paths').value = '';
        await refreshVault();
      } else toast(`入库失败：${(res && res.error) || ''}`);
    });
    $('#suite-vault-backup-now')?.addEventListener('click', async () => {
      const res = await api('ransom_vault_backup_now');
      if (res && res.ok) {
        toast(res.message || `备份完成：新增 ${(res.added || []).length} 个文件`);
        await refreshVault();
      } else toast(`备份失败：${(res && res.error) || ''}`);
    });
    $('#suite-vault-save-config')?.addEventListener('click', async () => {
      const patch = {
        backup_paths: splitList($('#suite-vault-backup-paths')?.value),
        interval_hours: Number($('#suite-vault-interval')?.value || 24),
        auto_backup_enabled: Boolean($('#suite-vault-auto')?.checked),
      };
      const quota = Number($('#suite-vault-init-quota')?.value || 0);
      if (quota > 0) patch.quota_mb = quota;
      const res = await api('ransom_vault_configure', patch);
      if (res && res.ok) { renderVault(res); toast('保险库配置已保存'); }
      else toast(`保存失败：${(res && res.error) || ''}`);
    });
    $('#suite-vault-list')?.addEventListener('click', async (event) => {
      const extractBtn = event.target.closest('[data-vault-extract]');
      const deleteBtn = event.target.closest('[data-vault-delete]');
      if (extractBtn) {
        const dest = String($('#suite-vault-dest')?.value || '').trim();
        if (!dest) { toast('请先填写恢复目标文件夹'); return; }
        const res = await api('ransom_vault_extract', extractBtn.dataset.vaultExtract, dest, false);
        if (res && res.ok) toast(`已恢复到 ${res.path}`);
        else toast(`恢复失败：${(res && res.error) || ''}`);
      } else if (deleteBtn) {
        const ok = await secureConfirm('删除保险库条目', '删除后密文将从保险库容器移除，无法恢复。确认删除？', '删除', true);
        if (!ok) return;
        const res = await api('ransom_vault_delete', deleteBtn.dataset.vaultDelete);
        if (res && res.ok) { toast('已删除'); await refreshVault(); }
        else toast(`删除失败：${(res && res.error) || ''}`);
      }
    });
  }

  /* ------------------------------------------------------------ 文件解除占用 */
  function renderUnlockerProcesses(data) {
    const list = $('#suite-unlocker-list');
    if (!list) return;
    const procs = (data && data.processes) || [];
    if (!procs.length) {
      list.innerHTML = `<div class="enh-empty">${data && data.locked === false ? '该文件当前未被占用' : '未发现进程'}</div>`;
      return;
    }
    list.innerHTML = procs.map((proc) => {
      const pid = esc(proc.pid);
      const canKill = Boolean(data && data.path && proc.pid);
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(proc.name || proc.title || `PID ${pid}`)} <span class="enh-chip">PID ${pid}</span></div>` +
        `<div class="enh-row-sub mono">${esc(proc.path || '')}${proc.title ? ` · ${esc(proc.title)}` : ''}</div></div>` +
        `<div class="enh-row-actions">${canKill ? `<button class="btn btn-sm btn-danger" type="button" data-kill-pid="${pid}" data-kill-path="${esc(data.path)}">结束进程</button>` : ''}</div></div>`;
    }).join('');
  }

  async function refreshUnlockerTemp() {
    const res = await api('file_unlock_temp_rules');
    const box = $('#suite-unlocker-temp');
    if (!box) return;
    const rules = (res && res.rules) || [];
    box.textContent = rules.length
      ? `临时执行控制规则（${rules.length}）：` + rules.map((r) => `${r.process_name || r.process_path} 剩余 ${r.remaining_s}s`).join('；')
      : '临时执行控制规则：无';
  }

  function bindUnlocker() {
    $('#suite-unlocker-scan')?.addEventListener('click', async () => {
      const path = String($('#suite-unlocker-path')?.value || '').trim();
      if (!path) { toast('请输入文件路径'); return; }
      const res = await api('file_unlock_scan', path);
      if (res && res.ok) {
        renderUnlockerProcesses(res);
        $('#suite-unlocker-pill').textContent = res.locked ? `占用中（${(res.processes || []).length} 个进程）` : '未被占用';
      } else {
        $('#suite-unlocker-list').innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描失败')}</div>`;
      }
    });
    $('#suite-unlocker-hung')?.addEventListener('click', async () => {
      const res = await api('file_unlock_unresponsive');
      if (res && res.ok) {
        renderUnlockerProcesses({ processes: res.processes || [], path: '' });
        $('#suite-unlocker-pill').textContent = `无响应进程 ${res.count || 0} 个`;
      } else toast(`扫描失败：${(res && res.error) || ''}`);
    });
    $('#suite-unlocker-list')?.addEventListener('click', async (event) => {
      const btn = event.target.closest('[data-kill-pid]');
      if (!btn) return;
      const pid = Number(btn.dataset.killPid);
      const path = btn.dataset.killPath || '';
      const ok = await secureConfirm('结束占用进程',
        `将结束 PID ${pid}（占用 ${path}）。解除占用后 30 秒内 DreamAV 会对该程序施加临时程序执行控制，防止服务竞态拉起。确认继续？`, '结束进程', true);
      if (!ok) return;
      const res = await api('file_unlock_terminate', path, pid);
      if (res && res.ok) {
        toast(`已结束进程 ${pid}，已登记 30 秒临时执行控制规则`);
        await refreshUnlockerTemp();
        const scan = await api('file_unlock_scan', path);
        if (scan && scan.ok) renderUnlockerProcesses(scan);
      } else toast(`结束进程失败：${(res && res.error) || ''}`);
    });
  }

  /* ------------------------------------------------------------ 通知 */
  function renderNotifications(data) {
    const list = $('#suite-notification-list');
    const pill = $('#suite-notification-pill');
    if (!data || data.ok === false) return;
    const cfg = data.config || null;
    if (cfg) {
      const desktop = $('#suite-notification-desktop');
      const criticalOnly = $('#suite-notification-critical-only');
      const muted = $('#suite-notification-muted');
      const cats = $('#suite-notification-categories');
      if (desktop && document.activeElement !== desktop) desktop.checked = cfg.desktop_notifications !== false;
      if (criticalOnly && document.activeElement !== criticalOnly) criticalOnly.checked = Boolean(cfg.desktop_critical_only);
      if (muted && document.activeElement !== muted) muted.value = (cfg.muted_apps || []).join(', ');
      if (cats && document.activeElement !== cats) cats.value = (cfg.suppressed_categories || []).join(', ');
    }
    if (pill) pill.textContent = `${data.visible || 0} 条可见${data.suppressed ? ` · ${data.suppressed} 条静默` : ''}`;
    if (!list) return;
    const items = data.items || [];
    if (!items.length) {
      list.innerHTML = '<div class="enh-empty">暂无通知</div>';
      return;
    }
    list.innerHTML = items.map((item) => {
      const sev = esc(item.severity || 'info');
      const suppressed = item.suppressed ? '<span class="enh-chip">静默记录</span>' : '';
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(item.title || '')} <span class="enh-chip">${sev}</span> ${suppressed}${Number(item.count) > 1 ? `<span class="enh-chip">×${Number(item.count)}</span>` : ''}</div>` +
        `<div class="enh-row-sub">${esc(item.body || '')} · ${esc(item.app || '')} · ${fmtTime(item.last_ts || item.ts)}</div></div>` +
        `<div class="enh-row-actions"><button class="btn btn-sm btn-ghost" type="button" data-notify-dismiss="${esc(item.id)}">忽略</button></div></div>`;
    }).join('');
  }

  async function refreshNotifications() {
    const data = await api('notification_center_status', 30, true);
    renderNotifications(data);
    return data;
  }

  function bindNotifications() {
    $('#suite-notification-save')?.addEventListener('click', async () => {
      const res = await api('notification_center_configure', {
        muted_apps: splitCsv($('#suite-notification-muted')?.value),
        suppressed_categories: splitCsv($('#suite-notification-categories')?.value),
        desktop_notifications: Boolean($('#suite-notification-desktop')?.checked),
        desktop_critical_only: Boolean($('#suite-notification-critical-only')?.checked),
      });
      if (res && res.ok) { renderNotifications(res); toast('通知设置已保存'); }
      else toast(`保存失败：${(res && res.error) || ''}`);
    });
    $('#suite-notification-clear')?.addEventListener('click', async () => {
      const res = await api('notification_center_clear');
      if (res && res.ok) { await refreshNotifications(); toast('通知已清空'); }
    });
    $('#suite-notification-list')?.addEventListener('click', async (event) => {
      const btn = event.target.closest('[data-notify-dismiss]');
      if (!btn) return;
      await api('notification_center_dismiss', btn.dataset.notifyDismiss);
      await refreshNotifications();
    });
  }

  /* ------------------------------------------------------------ 网址 */
  function renderUrlWhitelist(list) {
    const box = $('#suite-url-whitelist');
    if (!box) return;
    const rules = list || [];
    if (!rules.length) {
      box.innerHTML = '<div class="enh-empty">暂无白规则</div>';
      return;
    }
    box.innerHTML = rules.map((rule) => `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title mono">${esc(rule)}</div></div>` +
      `<div class="enh-row-actions"><button class="btn btn-sm btn-ghost" type="button" data-url-whitelist-remove="${esc(rule)}">移除</button></div></div>`).join('');
  }

  function renderUrlResult(res) {
    const box = $('#suite-url-result');
    if (!box) return;
    if (!res || res.ok === false) { box.textContent = `失败：${(res && res.error) || '未知错误'}`; return; }
    const lines = [
      `分类：${res.category_label || res.category || '—'}（${res.category || '—'}），风险分 ${res.risk_score ?? 0}，${res.malicious ? '判定恶意' : (res.whitelisted ? '白名单放行' : '未判定恶意')}。`,
      res.reasons && res.reasons.length ? `依据：${res.reasons.join('；')}` : '',
      res.action ? `处置动作：${res.action}${res.presentation ? `（展示方式：${res.presentation}）` : ''}${res.message ? ` · ${res.message}` : ''}` : '',
    ].filter(Boolean);
    box.textContent = lines.join(' ');
  }

  function bindUrl() {
    $('#suite-url-classify')?.addEventListener('click', async () => {
      const url = String($('#suite-url-input')?.value || '').trim();
      if (!url) { toast('请输入网址'); return; }
      const res = await api('url_guard_classify', url);
      renderUrlResult(res);
    });
    $('#suite-url-handle')?.addEventListener('click', async () => {
      const url = String($('#suite-url-input')?.value || '').trim();
      if (!url) { toast('请输入网址'); return; }
      const res = await api('url_guard_handle', url, String($('#suite-url-process')?.value || '').trim());
      renderUrlResult(res);
      if (res && res.ok && res.malicious) await refreshNotifications();
    });
    $('#suite-url-whitelist-btn')?.addEventListener('click', async () => {
      const rule = String($('#suite-url-whitelist-add')?.value || '').trim();
      if (!rule) { toast('请输入白名单规则'); return; }
      const res = await api('url_guard_whitelist_add', rule);
      if (res && res.ok) {
        renderUrlWhitelist(res.whitelist || []);
        $('#suite-url-whitelist-add').value = '';
        toast('白规则已添加');
      } else toast(`添加失败：${(res && res.error) || ''}`);
    });
    $('#suite-url-whitelist')?.addEventListener('click', async (event) => {
      const btn = event.target.closest('[data-url-whitelist-remove]');
      if (!btn) return;
      const res = await api('url_guard_whitelist_remove', btn.dataset.urlWhitelistRemove);
      if (res && res.ok) renderUrlWhitelist(res.whitelist || []);
      else toast(`移除失败：${(res && res.error) || ''}`);
    });
  }

  /* ------------------------------------------------------------ 隐私权限 */
  function renderPrivacy(data) {
    if (!data || data.ok === false) return;
    const list = $('#suite-privacy-list');
    const pill = $('#suite-privacy-pill');
    const rules = data.rules || [];
    if (pill) pill.textContent = `${rules.length} 条规则`;
    const labels = {};
    (data.devices || []).forEach((d) => { labels[d.id] = d.label; });
    const actions = {};
    (data.actions || []).forEach((a) => { actions[a.id] = a.label; });
    if (!list) return;
    if (!rules.length) {
      list.innerHTML = '<div class="enh-empty">暂无隐私规则（默认策略：未签名程序访问高敏感权限时询问）</div>';
      return;
    }
    list.innerHTML = rules.map((rule) => `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(labels[rule.device] || rule.device)} · ${esc(actions[rule.action] || rule.action)}</div>` +
      `<div class="enh-row-sub">程序：${esc(rule.process || '*')}${rule.note ? ` · ${esc(rule.note)}` : ''}</div></div>` +
      `<div class="enh-row-actions"><button class="btn btn-sm btn-ghost" type="button" data-privacy-remove="${esc(rule.id || '')}">删除</button></div></div>`).join('');
  }

  async function refreshPrivacy() {
    const data = await api('privacy_guard_status');
    renderPrivacy(data);
    return data;
  }

  function bindPrivacy() {
    $('#suite-privacy-add')?.addEventListener('click', async () => {
      const device = $('#suite-privacy-device')?.value || 'camera';
      const process = String($('#suite-privacy-process')?.value || '*').trim() || '*';
      const action = $('#suite-privacy-action')?.value || 'ask';
      const res = await api('privacy_guard_set_rule', device, process, action, '');
      if (res && res.ok) { await refreshPrivacy(); toast('隐私规则已保存'); }
      else toast(`保存失败：${(res && res.error) || ''}`);
    });
    $('#suite-privacy-list')?.addEventListener('click', async (event) => {
      const btn = event.target.closest('[data-privacy-remove]');
      if (!btn) return;
      const res = await api('privacy_guard_remove_rule', btn.dataset.privacyRemove, '', '');
      if (res && res.ok) await refreshPrivacy();
    });
  }

  /* ------------------------------------------------------------ 邮件 */
  function parseMailWatchDirs() {
    return String($('#suite-mail-watch-dirs')?.value || '')
      .split(/[;\n；]+/).map((item) => item.trim()).filter(Boolean);
  }

  let mailWatchRunning = false;

  function renderMailWatch(st) {
    const info = $('#suite-mail-watch-info');
    if (!info) return;
    if (!st || st.ok === false) {
      info.textContent = `邮件实时监听：读取失败${st && st.error ? `（${st.error}）` : ''}`;
      return;
    }
    mailWatchRunning = Boolean(st.running);
    const dirs = Array.isArray(st.dirs) ? st.dirs : [];
    const bits = [st.running ? '运行中' : (st.enabled ? '已开启但未运行' : '未开启')];
    bits.push(dirs.length ? `监控 ${dirs.length} 个目录：${dirs.join('；')}` : '未使用目录监控');
    bits.push(`每 ${st.interval_s || 5} 秒轮询 .eml/.msg`);
    if (st.scanned) bits.push(`累计扫描 ${st.scanned} 封`);
    if (st.seen_files) bits.push(`基线 ${st.seen_files} 个邮件文件`);
    if (st.last_error) bits.push(`错误：${st.last_error}`);
    info.textContent = `邮件实时监听：${bits.join(' · ')}`;
    const ol = st.outlook_live || {};
    const olBox = $('#suite-mail-outlook-live');
    if (olBox) olBox.checked = Boolean(st.outlook_live_enabled);
    const olInfo = $('#suite-mail-outlook-info');
    if (olInfo) {
      let txt;
      if (st.outlook_live_enabled) {
        if (ol.running) txt = `运行中 · 已接收 ${ol.received || 0} 封 · 扫描附件 ${ol.scanned_attachments || 0} 个`;
        else if (ol.available === false) txt = `不可用：${ol.reason || '未检测到桌面版 Outlook'}`;
        else txt = `已启用但未运行${ol.last_error ? `（${ol.last_error}）` : ''}`;
      } else {
        txt = ol.available ? '未启用（检测到 Outlook COM）' : `未启用 · ${ol.reason || '未检测到桌面版 Outlook'}`;
      }
      olInfo.textContent = `Outlook 实时事件：${txt}`;
    }
    const toggle = $('#suite-mail-watch-toggle');
    if (toggle) toggle.textContent = st.running ? '停止实时监听' : '开启实时监听';
    const interval = $('#suite-mail-watch-interval');
    if (interval && document.activeElement !== interval) interval.value = String(st.interval_s || 5);
    const dirsInput = $('#suite-mail-watch-dirs');
    if (dirsInput && document.activeElement !== dirsInput && !dirsInput.value.trim()
        && Array.isArray(st.configured_dirs) && st.configured_dirs.length) {
      dirsInput.value = st.configured_dirs.join('; ');
    }
  }

  async function refreshMailWatch() {
    try {
      renderMailWatch(await api('mail_guard_watch_status'));
    } catch (error) {
      renderMailWatch({ ok: false, error: errorText(error) });
    }
  }

  function renderMailWatchResults(res) {
    const box = $('#suite-mail-result');
    if (!box) return;
    const results = Array.isArray(res.results) ? res.results : [];
    if (!results.length) {
      box.innerHTML = `<div class="enh-empty">${esc(res.hint || '监控目录中没有新增或变化的 .eml/.msg 文件')}</div>`;
      return;
    }
    const rows = results.slice(0, 20).map((r) => {
      if (!r.ok) {
        return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(r.path || '邮件文件')} <span class="enh-chip is-warn">解析失败</span></div><div class="enh-row-sub">${esc(r.error || '无法解析')}</div></div></div>`;
      }
      const tone = r.verdict === 'malicious' ? 'is-danger' : (r.verdict === 'suspicious' ? 'is-warn' : 'is-ok');
      const fmt = String(r.format || '').toUpperCase();
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(r.subject || '（无主题）')} <span class="enh-chip ${tone}">${esc(r.verdict || 'clean')}</span>${fmt ? ` <span class="enh-chip">${esc(fmt)}</span>` : ''}</div>` +
        `<div class="enh-row-sub">发件人：${esc(r.from || '—')} · 附件 ${r.attachment_count || 0} 个 · 恶意 ${r.malicious_count || 0} · 可疑 ${r.suspicious_count || 0} · 已隔离 ${r.quarantined_count || 0} · 钓鱼链接 ${r.phishing_link_count || 0}</div>` +
        `<div class="enh-row-sub mono">${esc(r.path || '')}</div></div></div>`;
    });
    if (res.remaining) rows.push(`<div class="enh-empty">还有 ${res.remaining} 封待扫描，请再次点击「立即扫描监控目录」继续。</div>`);
    box.innerHTML = rows.join('');
  }

  let mailQuarantine = null;

  function renderMailQuarantine(st) {
    const info = $('#suite-mail-quarantine-info');
    const box = $('#suite-mail-quarantine-list');
    const toggle = $('#suite-mail-quarantine-enabled');
    mailQuarantine = st || null;
    if (!st || st.ok === false) {
      if (info) info.textContent = `邮件附件隔离区：读取失败${st && st.error ? `（${st.error}）` : ''}`;
      return;
    }
    if (toggle) toggle.checked = st.enabled !== false;
    if (info) {
      const usedMb = (Number(st.total_bytes || 0) / (1024 * 1024)).toFixed(2);
      const limitMb = Math.round(Number(st.max_total_bytes || 0) / (1024 * 1024));
      info.textContent = `邮件附件隔离区：自动隔离${st.enabled !== false ? '已开启' : '已关闭'} · 已隔离 ${st.count || 0} 个 · ${usedMb} / ${limitMb} MB`;
    }
    if (!box) return;
    const entries = Array.isArray(st.entries) ? st.entries : [];
    if (!entries.length) {
      box.innerHTML = '<div class="enh-empty">暂无已隔离的邮件附件</div>';
      return;
    }
    box.innerHTML = entries.slice(0, 50).map((item) => {
      const tone = item.verdict === 'malicious' ? 'is-danger' : 'is-warn';
      const enc = String(item.encryption || '');
      const encLabel = enc.includes('xor') ? '混淆存储' : '后量子加密';
      const encTone = enc.includes('xor') ? 'is-warn' : 'is-ok';
      const refs = Number(item.ref_count || 1) > 1 ? ` · 重复出现 ×${Number(item.ref_count)}` : '';
      const ctx = [item.subject ? `主题：${item.subject}` : '', item.from_addr ? `发件人：${item.from_addr}` : '',
        item.source_path ? `来源邮件：${item.source_path}` : ''].filter(Boolean).join(' · ');
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(item.name || 'attachment.bin')} ` +
        `<span class="enh-chip ${tone}">${esc(item.verdict || 'suspicious')}</span> <span class="enh-chip ${encTone}">${encLabel}</span></div>` +
        `<div class="enh-row-sub">${fmtSize(item.size || 0)} · 风险 ${esc(item.risk_score ?? 0)} · ${esc((item.reasons || []).join('；'))}${esc(refs)}</div>` +
        `<div class="enh-row-sub">${esc(ctx)} · ${esc(item.quarantined_at || '')}</div></div>` +
        `<div class="enh-row-actions"><button class="btn btn-sm btn-secondary" type="button" data-mail-q-restore="${esc(item.id || '')}" data-mail-q-name="${esc(item.name || '')}">恢复副本</button>` +
        `<button class="btn btn-sm btn-ghost" type="button" data-mail-q-delete="${esc(item.id || '')}" data-mail-q-name="${esc(item.name || '')}">删除</button></div></div>`;
    }).join('');
  }

  async function refreshMailQuarantine() {
    try {
      renderMailQuarantine(await api('mail_guard_quarantine_status'));
    } catch (error) {
      renderMailQuarantine({ ok: false, error: errorText(error) });
    }
  }

  function bindMail() {
    $('#suite-mail-scan')?.addEventListener('click', async () => {
      const path = String($('#suite-mail-path')?.value || '').trim();
      if (!path) { toast('请输入 .eml 或 .msg 邮件文件路径'); return; }
      const res = await api('mail_guard_scan', path);
      const box = $('#suite-mail-result');
      if (!box) return;
      if (!res || res.ok === false) {
        box.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描失败')}</div>`;
        return;
      }
      $('#suite-mail-pill').textContent = res.verdict === 'malicious' ? '发现恶意附件' : (res.verdict === 'suspicious' ? '发现可疑内容' : '未发现威胁');
      const rows = [];
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">主题：${esc(res.subject || '（无主题）')} <span class="enh-chip">${esc(String(res.format || 'eml').toUpperCase())}</span></div><div class="enh-row-sub">发件人：${esc(res.from || '—')} · 附件 ${res.attachment_count || 0} 个 · 已隔离 ${res.quarantined_count || 0} 个 · 钓鱼链接 ${res.phishing_link_count || 0} 个</div></div></div>`);
      (res.attachments || []).forEach((att) => {
        const qbit = att.quarantined ? ' · <b>已隔离</b>' : (att.quarantine_error ? ` · 隔离失败：${esc(att.quarantine_error)}` : '');
        const nested = (att.nested_findings || []).length
          ? `<div class="enh-row-sub mono">内嵌发现：${esc((att.nested_findings || []).slice(0, 5).map((f) => `${f.path}（${f.verdict}）`).join('；'))}</div>` : '';
        rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(att.name)} <span class="enh-chip">${esc(att.verdict)}</span>${att.quarantined ? ' <span class="enh-chip is-ok">已隔离</span>' : ''}</div>` +
          `<div class="enh-row-sub">${fmtSize(att.size)} · 风险 ${att.risk_score} · ${esc((att.reasons || []).join('；'))}${qbit}</div>${nested}</div></div>`);
      });
      (res.phishing_links || []).forEach((link) => {
        rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">钓鱼链接 <span class="enh-chip">${esc(link.category_label || link.category)}</span></div><div class="enh-row-sub mono">${esc(link.url)}</div></div></div>`);
      });
      box.innerHTML = rows.join('');
      void refreshMailQuarantine();
    });

    $('#suite-mail-quarantine-enabled')?.addEventListener('change', async (event) => {
      const wanted = Boolean(event.target.checked);
      const res = await api('mail_guard_quarantine_configure', { enabled: wanted });
      if (res && res.ok) {
        renderMailQuarantine(res);
        toast(wanted ? '已开启邮件附件自动隔离' : '已关闭邮件附件自动隔离');
      } else {
        event.target.checked = !wanted;
        toast(`保存自动隔离设置失败：${(res && res.error) || '未知错误'}`, 'error');
        void refreshMailQuarantine();
      }
    });

    $('#suite-mail-quarantine-clear')?.addEventListener('click', async () => {
      const count = Number((mailQuarantine && mailQuarantine.count) || 0);
      if (!count) { toast('邮件附件隔离区已为空'); return; }
      const ok = await secureConfirm('清空邮件附件隔离区',
        `将永久删除 ${count} 个已隔离的邮件附件副本，无法恢复。原邮件不会被修改。确认清空？`, '清空', true);
      if (!ok) return;
      const res = await api('mail_guard_quarantine_clear');
      if (res && res.ok) {
        await refreshMailQuarantine();
        toast(`已清空邮件附件隔离区（释放 ${res.removed || 0} 条）`);
      } else toast(`清空失败：${(res && res.error) || ''}`, 'error');
    });

    $('#suite-mail-quarantine-list')?.addEventListener('click', async (event) => {
      const restoreBtn = event.target.closest('[data-mail-q-restore]');
      const deleteBtn = event.target.closest('[data-mail-q-delete]');
      if (restoreBtn) {
        const dest = String($('#suite-mail-quarantine-dest')?.value || '').trim();
        if (!dest) { toast('请先填写恢复目标文件夹'); return; }
        const ok = await secureConfirm('恢复隔离附件副本',
          `将「${restoreBtn.dataset.mailQName || '附件'}」解密恢复到 ${dest}。恢复的文件可能具有风险，请勿直接打开；原邮件与隔离区条目保持不变。`, '恢复', true);
        if (!ok) return;
        const res = await api('mail_guard_quarantine_restore', restoreBtn.dataset.mailQRestore, dest);
        if (res && res.ok) toast(`已恢复到 ${res.path}`);
        else toast(`恢复失败：${(res && res.error) || ''}`, 'error');
      } else if (deleteBtn) {
        const ok = await secureConfirm('删除邮件隔离条目',
          `将永久删除「${deleteBtn.dataset.mailQName || '附件'}」的隔离副本，无法恢复。确认删除？`, '删除', true);
        if (!ok) return;
        const res = await api('mail_guard_quarantine_delete', deleteBtn.dataset.mailQDelete);
        if (res && res.ok) { await refreshMailQuarantine(); toast('已删除隔离条目'); }
        else toast(`删除失败：${(res && res.error) || ''}`, 'error');
      }
    });

    $('#suite-mail-watch-toggle')?.addEventListener('click', async () => {
      const running = mailWatchRunning;
      const interval = Number($('#suite-mail-watch-interval')?.value || 5);
      const payload = running ? { enabled: false } : {
        enabled: true,
        interval: Number.isFinite(interval) ? Math.max(1, Math.min(300, interval)) : 5,
        dirs: parseMailWatchDirs(),
        outlook_live: Boolean($('#suite-mail-outlook-live')?.checked),
      };
      const res = await api('mail_guard_watch_configure', payload);
      if (res && res.ok) {
        renderMailWatch(res);
        toast(res.running ? '已开启邮件实时监听' : '已停止邮件实时监听');
      } else {
        toast(`邮件监听设置失败：${(res && res.error) || '未知错误'}`, 'error');
        void refreshMailWatch();
      }
    });

    $('#suite-mail-outlook-live')?.addEventListener('change', async (event) => {
      if (!mailWatchRunning) return;
      const interval = Number($('#suite-mail-watch-interval')?.value || 5);
      const res = await api('mail_guard_watch_configure', {
        enabled: true,
        interval: Number.isFinite(interval) ? Math.max(1, Math.min(300, interval)) : 5,
        dirs: parseMailWatchDirs(),
        outlook_live: Boolean(event.target.checked),
      });
      if (res && res.ok) {
        renderMailWatch(res);
        toast(event.target.checked ? '已启用 Outlook 新邮件实时事件监听' : '已关闭 Outlook 实时事件监听');
      } else {
        toast(`Outlook 实时监听设置失败：${(res && res.error) || '未知错误'}`, 'error');
        void refreshMailWatch();
      }
    });

    $('#suite-mail-watch-scan')?.addEventListener('click', async () => {
      const res = await api('mail_guard_watch_scan', false);
      if (!res || res.ok === false) {
        toast(`扫描失败：${(res && res.error) || '未知错误'}`, 'error');
        return;
      }
      renderMailWatchResults(res);
      if (res.scanned) {
        const bad = (res.results || []).filter((r) => r.ok && (r.verdict === 'malicious' || r.verdict === 'suspicious')).length;
        if (bad) $('#suite-mail-pill').textContent = `发现 ${bad} 封可疑/恶意邮件`;
        toast(`已扫描 ${res.scanned} 封邮件${bad ? `，其中 ${bad} 封可疑或恶意` : ''}${res.remaining ? `，剩余 ${res.remaining} 封待继续` : ''}`);
      } else {
        toast(res.hint || '监控目录中没有新增或变化的 .eml/.msg 文件');
      }
      void refreshMailWatch();
      void refreshMailQuarantine();
    });

    void refreshMailWatch();
    void refreshMailQuarantine();
  }

  /* ------------------------------------------------------------ 右键菜单 */
  function renderRightclick(data) {
    const list = $('#suite-rightclick-list');
    const pill = $('#suite-rightclick-pill');
    if (!list) return;
    if (!data || data.ok === false) {
      list.innerHTML = `<div class="enh-empty">${esc((data && data.error) || '扫描失败')}</div>`;
      return;
    }
    if (pill) pill.textContent = `${data.total || 0} 项 · 已停用 ${data.disabled || 0}`;
    const items = data.items || [];
    if (!items.length) {
      list.innerHTML = '<div class="enh-empty">未发现已注册的右键扩展</div>';
      return;
    }
    list.innerHTML = items.map((item) => `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(item.name || item.handler || '')} ${item.disabled ? '<span class="enh-chip">已停用</span>' : ''}</div>` +
      `<div class="enh-row-sub mono">${esc(item.location || '')} · ${esc(item.clsid || '')} · ${esc(item.scope || '')}</div></div>` +
      `<div class="enh-row-actions"><button class="btn btn-sm btn-${item.disabled ? 'secondary' : 'ghost'}" type="button" data-rightclick-toggle="${esc(item.clsid || '')}" data-rightclick-disabled="${item.disabled ? '1' : '0'}" data-rightclick-name="${esc(item.name || '')}">${item.disabled ? '恢复显示' : '停用'}</button></div></div>`).join('');
  }

  async function refreshRightclick() {
    renderRightclick(await api('rightclick_scan'));
  }

  function bindRightclick() {
    $('#suite-rightclick-scan')?.addEventListener('click', refreshRightclick);
    $('#suite-rightclick-list')?.addEventListener('click', async (event) => {
      const btn = event.target.closest('[data-rightclick-toggle]');
      if (!btn) return;
      const wasDisabled = btn.dataset.rightclickDisabled === '1';
      const ok = await secureConfirm(wasDisabled ? '恢复右键菜单项' : '停用右键菜单项',
        `${wasDisabled ? '恢复' : '停用'}「${btn.dataset.rightclickName || btn.dataset.rightclickToggle}」？该操作只修改当前用户级 Shell Extensions\\Blocked，可随时恢复。`,
        wasDisabled ? '恢复' : '停用', !wasDisabled);
      if (!ok) return;
      const res = await api('rightclick_toggle', btn.dataset.rightclickToggle, !wasDisabled, btn.dataset.rightclickName || '');
      if (res && res.ok) { toast(res.message || '已更新'); await refreshRightclick(); }
      else toast(`操作失败：${(res && res.error) || ''}`);
    });
  }

  /* ------------------------------------------------------------ 网络体检与 DHCP 检测 */
  function renderNetworkDoctor(data) {
    const list = $('#suite-netdoctor-list');
    const pill = $('#suite-netdoctor-pill');
    const summary = $('#suite-netdoctor-summary');
    if (!list) return;
    if (!data || data.ok === false) {
      if (pill) pill.textContent = '体检失败';
      if (summary) summary.textContent = (data && data.error) || '网络体检失败';
      list.innerHTML = `<div class="enh-empty">${esc((data && data.error) || '网络体检失败')}</div>`;
      return;
    }
    if (pill) pill.textContent = data.status_label || '已完成';
    if (summary) {
      summary.textContent = `${data.generated_at_text || ''} · 异常 ${data.errors || 0} 项 · 需关注 ${data.warnings || 0} 项 · 安全线索 ${data.security_findings_count || 0} 条。体检本身只读；修复按钮会再次确认。`;
    }
    const rows = (data.checks || []).map((c) => {
      const advice = c.advice ? `<div class="enh-row-sub">建议：${esc(c.advice)}</div>` : '';
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(c.title || c.id || '')} <span class="enh-chip">${esc(c.status_label || c.status || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(c.detail || '')}</div>${advice}</div></div>`;
    });
    const findings = (data.security_findings || []).slice(0, 8).map((f) => {
      const label = { critical: '严重', high: '高危', medium: '中危', low: '低危' }[f.severity] || f.severity || '';
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">安全线索 · ${esc(f.kind_label || f.kind || '')} <span class="enh-chip">${esc(label)}</span></div>` +
        `<div class="enh-row-sub">${esc(f.name || '')}：${esc(f.reason || '')}</div></div></div>`;
    });
    list.innerHTML = (rows.concat(findings).join('')) || '<div class="enh-empty">未发现需要列出的检查项</div>';
  }

  function renderDhcpAudit(data) {
    const list = $('#suite-netdoctor-list');
    const pill = $('#suite-netdoctor-pill');
    const summary = $('#suite-netdoctor-summary');
    if (!list) return;
    if (!data || data.ok === false) {
      if (pill) pill.textContent = 'DHCP 检测失败';
      if (summary) summary.textContent = (data && data.error) || 'DHCP 检测失败';
      list.innerHTML = `<div class="enh-empty">${esc((data && data.error) || 'DHCP 检测失败')}</div>`;
      return;
    }
    const items = data.items || [];
    if (pill) pill.textContent = items.length ? `DHCP 发现 ${items.length} 项` : 'DHCP 正常';
    const bits = [`接口 ${data.interfaces_count || 0} 个（启用 DHCP ${data.dhcp_enabled_count || 0} 个）`];
    if ((data.servers || []).length) bits.push(`服务器：${data.servers.join(', ')}`);
    if (data.probe_sent) bits.push('已发送 DHCPDISCOVER 主动探测（未领取租约）');
    if (data.probe_error) bits.push(`主动探测失败：${data.probe_error}`);
    if (summary) summary.textContent = bits.join(' · ');
    if (!items.length) {
      const extra = data.probe_sent ? '' : '；可点击「主动探测 DHCP 服务器」发现局域网内应答服务器';
      list.innerHTML = `<div class="enh-empty">未发现 DHCP 租约或应答异常${esc(extra)}</div>`;
      return;
    }
    list.innerHTML = items.map((row) => {
      const label = { critical: '严重', high: '高危', medium: '中危', low: '低危' }[row.severity] || row.severity || '';
      const reason = row.risk_reason || (row.reasons || []).join('；') || row.value || '';
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(row.kind_label || row.kind || 'DHCP')} · ${esc(row.name || '')} <span class="enh-chip">${esc(label)}</span></div>` +
        `<div class="enh-row-sub">${esc(reason)}</div></div></div>`;
    }).join('');
  }

  async function runNetworkDoctor() {
    const pill = $('#suite-netdoctor-pill');
    if (pill) pill.textContent = '体检中…';
    const data = await api('network_doctor_report', 20);
    renderNetworkDoctor(data);
  }

  async function runDhcpAudit(active) {
    const pill = $('#suite-netdoctor-pill');
    if (pill) pill.textContent = active ? '正在发送 DHCPDISCOVER…' : '检测中…';
    const data = await api('dhcp_guard_audit', Boolean(active), 3.0);
    renderDhcpAudit(data);
  }

  function bindNetworkDoctor() {
    $('#suite-netdoctor-run')?.addEventListener('click', runNetworkDoctor);
    $('#suite-netdoctor-dhcp')?.addEventListener('click', () => runDhcpAudit(false));
    $('#suite-netdoctor-probe')?.addEventListener('click', () => runDhcpAudit(true));
    $('#suite-netdoctor-flush')?.addEventListener('click', async () => {
      const ok = await secureConfirm('刷新 DNS 缓存', '将执行固定命令 ipconfig /flushdns 清除本机 DNS 解析缓存；不会修改任何持久配置。', '确认刷新', false);
      if (!ok) return;
      const res = await api('network_doctor_repair', 'flush_dns', true, '');
      if (res && res.ok) { toast(res.note || 'DNS 缓存已刷新'); return; }
      toast(`刷新失败：${(res && res.error) || '未知错误'}`, 'error');
    });
    $('#suite-netdoctor-renew')?.addEventListener('click', async () => {
      const adapter = String($('#suite-netdoctor-adapter')?.value || '').trim();
      const target = adapter ? `适配器「${adapter}」` : '全部适配器';
      const ok = await secureConfirm('重新获取 DHCP 租约', `将执行 ipconfig /renew ${adapter ? `"${adapter}"` : ''}（${target}），网络会短暂刷新，可能影响正在进行的下载或远程连接。不会更改静态配置。`, '确认续租', true);
      if (!ok) return;
      const res = await api('network_doctor_repair', 'renew_dhcp', true, adapter);
      if (res && res.ok) { toast(res.note || 'DHCP 租约已刷新'); return; }
      toast(`重新获取 DHCP 失败：${(res && res.error) || '未知错误'}`, 'error');
    });
    $('#suite-netdoctor-reset-proxy')?.addEventListener('click', async () => {
      const ok = await secureConfirm('关闭当前用户代理并清除 PAC', '将先把当前用户代理/PAC 设置备份到 JSON 文件，再关闭当前用户代理并清除 ProxyServer/AutoConfigURL；不会改动机器级 WinHTTP 代理。若你正在使用企业代理/VPN，请先确认。', '确认修改', true);
      if (!ok) return;
      const res = await api('network_doctor_repair', 'reset_proxy', true, '');
      if (res && res.ok) {
        toast(`已关闭当前用户代理${res.backup_path ? '，备份：' + res.backup_path : ''}`);
      } else {
        toast(`重置代理失败：${(res && res.error) || '未知错误'}`, 'error');
      }
    });
  }

  /* ------------------------------------------------------------ 文件粉碎 */
  let shredPlan = null;

  function setShredExecEnabled(enabled) {
    const btn = $('#suite-shred-exec');
    if (btn) btn.disabled = !enabled;
  }

  function clearShredPlan(message) {
    shredPlan = null;
    setShredExecEnabled(false);
    const info = $('#suite-shred-plan-info');
    if (info) info.textContent = message || '尚未生成粉碎计划；不会自动粉碎任何文件。';
    const list = $('#suite-shred-plan-list');
    if (list) list.innerHTML = '<div class="enh-empty">输入路径后生成计划，确认文件清单后再执行</div>';
    const pill = $('#suite-shred-pill');
    if (pill) pill.textContent = '就绪';
  }

  function renderShredPlan(plan) {
    const list = $('#suite-shred-plan-list');
    const info = $('#suite-shred-plan-info');
    const pill = $('#suite-shred-pill');
    if (!list) return;
    if (!plan || plan.ok === false) {
      setShredExecEnabled(false);
      if (pill) pill.textContent = plan && plan.blocked ? '已阻止' : '无法粉碎';
      if (info) info.textContent = ((plan && plan.reasons) || [(plan && plan.error) || '生成计划失败']).join('；');
      list.innerHTML = `<div class="enh-empty">${esc(((plan && (plan.error || (plan.reasons || []).join('；'))) || '生成计划失败'))}</div>`;
      return;
    }
    const kindLabel = plan.kind === 'directory' ? '目录' : '文件';
    if (pill) pill.textContent = plan.kind === 'directory' ? `${plan.file_count || 0} 文件 / ${plan.dir_count || 0} 目录` : `文件 ${plan.total_size_text || ''}`;
    if (info) {
      info.textContent = `计划：${kindLabel} · ${plan.file_count || 0} 个文件 · ${plan.total_size_text || '0 B'} · ${plan.passes || 3} 遍随机覆写` +
        (plan.recursive ? ' · 递归目录' : '') + (plan.warnings && plan.warnings.length ? ` · 注意：${plan.warnings.join('；')}` : '');
    }
    const entries = plan.entries || [];
    const rows = entries.slice(0, 30).map((e) => `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${e.kind === 'dir' ? '目录' : '文件'} · ${esc(e.path || '')}</div>` +
      `<div class="enh-row-sub">${e.kind === 'dir' ? '粉碎完成后删除（仅空目录）' : esc(fmtSize(e.size || 0))}</div></div></div>`);
    if (plan.entries_truncated || entries.length > 30) {
      rows.push(`<div class="enh-empty">仅预览前 30 项，共 ${plan.entries_total || 0} 项</div>`);
    }
    if (!rows.length) rows.push('<div class="enh-empty">空目录：执行后将删除该空目录</div>');
    list.innerHTML = rows.join('');
    setShredExecEnabled(true);
  }

  async function loadShredHistory() {
    const list = $('#suite-shred-history');
    const info = $('#suite-shred-history-info');
    if (!list) return;
    const res = await api('file_shred_history', 5);
    if (!res || res.ok === false) {
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '读取粉碎历史失败')}</div>`;
      return;
    }
    const items = res.items || [];
    if (info) info.textContent = `粉碎历史：最近 ${items.length} 条`;
    if (!items.length) {
      list.innerHTML = '<div class="enh-empty">暂无粉碎记录</div>';
      return;
    }
    list.innerHTML = items.map((row) => {
      const engineLabel = row.engine === 'r0' ? 'R0 内核' : row.engine === 'mixed' ? `R0 ${row.r0_files || 0} / R3 ${row.r3_files || 0}` : row.engine === 'r3' ? 'R3 用户态' : '';
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(row.path || '')} <span class="enh-chip">${esc(row.status === 'shredded' ? '已完成' : row.status === 'partial' ? '部分完成' : '失败')}</span>${engineLabel ? ` <span class="enh-chip">${esc(engineLabel)}</span>` : ''}</div>` +
        `<div class="enh-row-sub">${esc(row.time || '')} · ${row.files || 0} 文件 · ${esc(fmtSize(row.bytes || 0))} · ${row.passes || 0} 遍${row.failed_count ? ` · 失败 ${row.failed_count}` : ''}</div></div></div>`;
    }).join('');
  }

  function readShredForm() {
    const path = String($('#suite-shred-path')?.value || '').trim();
    const passes = Math.max(1, Math.min(7, Number($('#suite-shred-passes')?.value || 3) || 3));
    const recursive = Boolean($('#suite-shred-recursive')?.checked);
    return { path, passes, recursive };
  }

  function bindShred() {
    const invalidate = () => clearShredPlan();
    $('#suite-shred-path')?.addEventListener('input', invalidate);
    $('#suite-shred-passes')?.addEventListener('input', invalidate);
    $('#suite-shred-recursive')?.addEventListener('change', invalidate);
    $('#suite-shred-plan')?.addEventListener('click', async () => {
      const form = readShredForm();
      if (!form.path) { toast('请输入要粉碎的文件或目录绝对路径', 'error'); return; }
      const pill = $('#suite-shred-pill');
      if (pill) pill.textContent = '生成计划中…';
      const plan = await api('file_shred_plan', form.path, form.recursive, form.passes);
      if (plan && plan.ok) {
        shredPlan = { path: plan.path, recursive: form.recursive, passes: form.passes, plan };
      } else {
        shredPlan = null;
      }
      renderShredPlan(plan);
    });
    $('#suite-shred-exec')?.addEventListener('click', async () => {
      if (!shredPlan || !shredPlan.plan) return;
      const pill = $('#suite-shred-pill');
      const info = $('#suite-shred-plan-info');
      const list = $('#suite-shred-plan-list');
      const form = readShredForm();
      if (form.path !== shredPlan.path || form.recursive !== shredPlan.recursive || form.passes !== shredPlan.passes) {
        clearShredPlan('输入已变化，请重新生成粉碎计划');
        toast('输入已变化，请重新生成粉碎计划', 'error');
        return;
      }
      const plan = shredPlan.plan;
      const detail = `即将不可恢复地粉碎：${plan.path}\n` +
        `类型：${plan.kind === 'directory' ? '目录（递归）' : '文件'}；文件数：${plan.file_count || 0}；大小：${plan.total_size_text || '0 B'}；覆写遍数：${plan.passes || 3}。\n` +
        '仅使用用户态引擎。旧版内核粉碎已停用。\n' +
        '执行后将无法恢复。请再次确认这是你要永久删除的内容。';
      const ok = await secureConfirm('确认永久粉碎', detail, '确认粉碎', true);
      if (!ok) return;
      if (pill) pill.textContent = '粉碎中…';
      if (info) info.textContent = '正在执行粉碎（用户态）…';
      const res = await api('file_shred_execute', plan.path, true, form.recursive, form.passes);
      shredPlan = null;
      setShredExecEnabled(false);
      if (res && res.ok) {
        if (pill) pill.textContent = `已粉碎 ${res.files_shredded || 0} 个文件`;
        if (info) info.textContent = res.message || '文件粉碎已完成。';
        if (list) list.innerHTML = '<div class="enh-empty">已执行粉碎；请刷新历史查看记录</div>';
        toast(`已粉碎 ${res.files_shredded || 0} 个文件`);
      } else {
        if (pill) pill.textContent = res && res.executed ? '部分完成/失败' : '未执行';
        if (info) info.textContent = (res && (res.message || res.error)) || '粉碎失败';
        if (list) {
          const errors = (res && (res.failed || [])) || [];
          list.innerHTML = errors.length
            ? errors.slice(0, 10).map((e) => `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(e.path || '')}</div><div class="enh-row-sub">${esc(e.error || '')}</div></div></div>`).join('')
            : `<div class="enh-empty">${esc((res && (res.error || res.message)) || '粉碎失败')}</div>`;
        }
        toast(`粉碎失败：${(res && (res.error || res.message)) || '未知错误'}`, 'error');
      }
      void loadShredHistory();
    });
  }

  /* ------------------------------------------------------------ 系统修复与补丁巡检 */
  const SYSREPAIR_STATUS_LABELS = { ok: '正常', info: '信息', warn: '注意', error: '异常' };

  function renderSystemRepair(data) {
    const pill = $('#suite-sysrepair-pill');
    const summary = $('#suite-sysrepair-summary');
    const list = $('#suite-sysrepair-list');
    const sfcBtn = $('#suite-sysrepair-sfc');
    const dismBtn = $('#suite-sysrepair-dism');
    if (!list) return;
    if (!data || data.ok === false) {
      if (pill) pill.textContent = '巡检失败';
      if (summary) summary.textContent = (data && data.error) || '系统巡检失败';
      list.innerHTML = `<div class="enh-empty">${esc((data && data.error) || '系统巡检失败')}</div>`;
      if (sfcBtn) sfcBtn.disabled = false;
      if (dismBtn) dismBtn.disabled = false;
      return;
    }
    const checks = data.checks || [];
    if (pill) pill.textContent = data.status === 'error' ? '发现异常' : data.status === 'warn' ? `${data.warnings || 0} 项注意` : '状态正常';
    if (summary) {
      const latest = data.latest_hotfix && data.latest_hotfix.installed_on ? `；最新可读补丁 ${data.latest_hotfix.installed_on}` : '';
      summary.textContent = `只读巡检：${checks.length} 项检查，${data.warnings || 0} 项注意、${data.errors || 0} 项异常；已读取补丁记录 ${data.hotfix_count || 0} 条${latest}。`;
    }
    list.innerHTML = checks.map((c) => {
      const st = c.status || 'info';
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(c.label || c.id || '')} <span class="enh-chip">${esc(SYSREPAIR_STATUS_LABELS[st] || st)}</span></div>` +
        `<div class="enh-row-sub">${esc(c.summary || '')}${c.detail ? ' · ' + esc(c.detail) : ''}</div></div></div>`;
    }).join('') || '<div class="enh-empty">未返回检查项</div>';
    if (sfcBtn) sfcBtn.disabled = false;
    if (dismBtn) dismBtn.disabled = false;
  }

  async function runSystemRepairReport() {
    const pill = $('#suite-sysrepair-pill');
    const summary = $('#suite-sysrepair-summary');
    const sfcBtn = $('#suite-sysrepair-sfc');
    const dismBtn = $('#suite-sysrepair-dism');
    if (pill) pill.textContent = '巡检中…';
    if (summary) summary.textContent = '正在读取系统状态与补丁记录；勾选核心文件校验时可能需要数秒…';
    if (sfcBtn) sfcBtn.disabled = true;
    if (dismBtn) dismBtn.disabled = true;
    const includeIntegrity = Boolean($('#suite-sysrepair-integrity')?.checked);
    try {
      const data = await api('system_repair_report', includeIntegrity);
      renderSystemRepair(data);
    } catch (error) {
      renderSystemRepair({ ok: false, error: (error && error.message) || String(error) });
    }
  }

  async function runSystemRepairAction(action) {
    const label = action === 'sfc_scan' ? 'SFC 系统文件扫描修复' : 'DISM 组件存储修复';
    const commandText = action === 'sfc_scan' ? 'sfc /scannow' : 'DISM /Online /Cleanup-Image /RestoreHealth';
    const ok = await secureConfirm(label,
      `将运行固定系统命令 ${commandText}（使用 System32 绝对路径，不经 shell，无其他参数）。\n需要管理员权限，可能耗时数分钟到数十分钟，期间系统可能变慢；不会自动重启。是否继续？`,
      '确认运行', true);
    if (!ok) return;
    const pill = $('#suite-sysrepair-pill');
    const info = $('#suite-sysrepair-action-info');
    const list = $('#suite-sysrepair-list');
    if (pill) pill.textContent = '修复中…';
    if (info) info.textContent = `正在运行 ${commandText}，请耐心等待，不要关闭程序…`;
    const res = await api('system_repair_execute', action, true);
    if (res && res.ok) {
      if (pill) pill.textContent = '修复命令完成';
      if (info) info.textContent = `${label} 已完成（退出码 0，耗时 ${Math.round((res.elapsed_ms || 0) / 1000)} 秒）。${res.note || ''}`;
      toast(`${label} 已完成`);
    } else if (res && res.executed) {
      if (pill) pill.textContent = res.timed_out ? '执行超时' : '修复失败';
      const tail = [res.stdout_tail, res.stderr_tail].filter(Boolean).join('\n').slice(-1800);
      if (info) info.textContent = `${label} 未成功：${res.error || '未知错误'}${res.timed_out ? '（执行超时）' : ''}。${res.note || ''}`;
      if (list && tail) list.innerHTML = `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(label)} 输出末尾</div><div class="enh-row-sub" style="white-space:pre-wrap">${esc(tail)}</div></div></div>`;
      toast(`${label} 未成功：${res.error || '未知错误'}`, 'error');
    } else {
      if (pill) pill.textContent = '未执行';
      if (info) info.textContent = (res && (res.message || res.error)) || '未执行系统修复';
      toast((res && (res.error || res.message)) || '未执行系统修复', 'error');
    }
  }

  /* ---- 官方更新匹配、下载与安装（Windows Update 官方服务） */
  let officialUpdates = [];
  let officialMatchText = '';

  function selectedOfficialUpdateIds() {
    return $$('#suite-sysrepair-updates input[data-update-id]')
      .filter((cb) => cb.checked).map((cb) => cb.getAttribute('data-update-id') || '').filter(Boolean);
  }

  function syncOfficialUpdateButton() {
    const btn = $('#suite-sysrepair-update-install');
    if (btn) btn.disabled = selectedOfficialUpdateIds().length === 0;
  }

  function renderOfficialUpdates(res) {
    const list = $('#suite-sysrepair-updates');
    const info = $('#suite-sysrepair-update-info');
    const scanBtn = $('#suite-sysrepair-update-scan');
    const installBtn = $('#suite-sysrepair-update-install');
    if (scanBtn) scanBtn.disabled = false;
    if (!list) return;
    if (!res || res.ok === false) {
      officialUpdates = [];
      if (installBtn) installBtn.disabled = true;
      if (info) info.textContent = `官方更新检查失败：${(res && res.error) || '未知错误'}`;
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '官方更新检查失败')}</div>`;
      return;
    }
    officialUpdates = res.updates || [];
    officialMatchText = (res.os && (res.os.match_text || res.os.match_key)) || '';
    if (info) {
      info.textContent = `已匹配版本：${officialMatchText || '当前系统'}；来源：${res.source || 'Windows Update 官方服务'}；待安装更新 ${officialUpdates.length} 个，勾选后确认下载安装（不自动重启）。`;
    }
    if (!officialUpdates.length) {
      list.innerHTML = '<div class="enh-empty">当前系统版本在官方更新服务中没有待安装的软件更新。</div>';
      syncOfficialUpdateButton();
      return;
    }
    list.innerHTML = officialUpdates.map((u) => {
      const kb = (u.kb || []).map((k) => `<span class="enh-chip">${esc(k)}</span>`).join(' ');
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title"><label class="enh-check"><input type="checkbox" class="suite-update-check" data-update-id="${esc(u.update_id || '')}" /><span>${esc(u.title || '')}</span></label></div>` +
        `<div class="enh-row-sub">${kb ? kb + ' · ' : ''}${esc(u.size_text || '大小未知')}${u.severity ? ' · 严重级别 ' + esc(u.severity) : ''}${u.reboot_required ? ' · 可能需重启' : ''}${u.is_downloaded ? ' · 已下载' : ''}</div></div></div>`;
    }).join('');
    syncOfficialUpdateButton();
  }

  async function scanOfficialUpdates() {
    const info = $('#suite-sysrepair-update-info');
    const scanBtn = $('#suite-sysrepair-update-scan');
    const installBtn = $('#suite-sysrepair-update-install');
    if (scanBtn) scanBtn.disabled = true;
    if (installBtn) installBtn.disabled = true;
    if (info) info.textContent = '正在匹配当前系统版本并查询 Windows Update 官方服务（只读，不下载）…';
    try {
      const res = await api('system_update_scan');
      renderOfficialUpdates(res);
    } catch (error) {
      renderOfficialUpdates({ ok: false, error: (error && error.message) || String(error) });
    }
  }

  async function installOfficialUpdates() {
    const ids = selectedOfficialUpdateIds();
    if (!ids.length) { toast('请先勾选要安装的官方更新', 'error'); return; }
    const chosen = officialUpdates.filter((u) => ids.includes(String(u.update_id || '')));
    const names = chosen.slice(0, 8).map((u) => `· ${u.kb && u.kb.length ? u.kb.join('/') + ' ' : ''}${u.title || u.update_id}`).join('\n');
    const detail = `将仅通过 Windows Update 官方服务（Microsoft）下载并安装所选 ${ids.length} 个更新（已匹配当前系统：${officialMatchText || '当前版本'}）。\n${names}${chosen.length > 8 ? `\n…其余 ${chosen.length - 8} 个` : ''}\n\n安装过程可能耗时较长并占用系统资源；可能需要重启后才生效，但本工具不会自动重启。是否继续？`;
    const ok = await secureConfirm('下载并安装官方更新', detail, '确认安装', true);
    if (!ok) return;
    const pill = $('#suite-sysrepair-pill');
    const info = $('#suite-sysrepair-update-info');
    const list = $('#suite-sysrepair-updates');
    if (pill) pill.textContent = '安装官方更新中…';
    if (info) info.textContent = `正在从 Windows Update 官方服务下载并安装 ${ids.length} 个更新，请耐心等待，不要关闭程序…`;
    const res = await api('system_update_install', ids, true);
    if (res && res.ok) {
      if (pill) pill.textContent = '官方更新安装完成';
      if (info) info.textContent = `${res.message || '官方更新安装完成'}。${res.note || '不会自动重启。'}`;
      toast('官方更新安装完成');
    } else if (res && res.executed) {
      if (pill) pill.textContent = res.partial ? '官方更新部分完成' : '官方更新未完成';
      if (info) info.textContent = `官方更新未成功：${res.error || '未知错误'}。${res.note || ''}`;
      toast(`官方更新未成功：${res.error || '未知错误'}`, 'error');
    } else {
      if (pill) pill.textContent = '官方更新未执行';
      if (info) info.textContent = (res && (res.message || res.error)) || '官方更新未执行';
      toast((res && (res.error || res.message)) || '官方更新未执行', 'error');
    }
    const results = (res && res.results) || [];
    if (list && results.length) {
      const codeLabel = (c) => c === 2 ? '成功' : c === 3 ? '部分成功' : c === 4 ? '失败' : c === 5 ? '已中止' : `结果码 ${c}`;
      list.innerHTML = results.map((r) => `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(r.title || r.update_id || '')} <span class="enh-chip">${esc(codeLabel(r.result_code))}</span></div>` +
        `<div class="enh-row-sub">${r.reboot_required ? '需要重启后生效' : '无需重启'}</div></div></div>`).join('');
    } else if (list && res && res.executed && !res.ok) {
      const tail = [res.stdout_tail, res.stderr_tail].filter(Boolean).join('\n').slice(-1200);
      if (tail) list.innerHTML = `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">官方更新输出末尾</div><div class="enh-row-sub" style="white-space:pre-wrap">${esc(tail)}</div></div></div>`;
    }
    const scanBtn = $('#suite-sysrepair-update-scan');
    if (scanBtn) scanBtn.disabled = false;
    syncOfficialUpdateButton();
  }

  function bindSystemRepair() {
    $('#suite-sysrepair-run')?.addEventListener('click', runSystemRepairReport);
    $('#suite-sysrepair-sfc')?.addEventListener('click', () => runSystemRepairAction('sfc_scan'));
    $('#suite-sysrepair-dism')?.addEventListener('click', () => runSystemRepairAction('dism_restorehealth'));
    $('#suite-sysrepair-update-scan')?.addEventListener('click', scanOfficialUpdates);
    $('#suite-sysrepair-update-install')?.addEventListener('click', installOfficialUpdates);
    $('#suite-sysrepair-updates')?.addEventListener('change', (event) => {
      if (event.target && event.target.classList && event.target.classList.contains('suite-update-check')) syncOfficialUpdateButton();
    });
  }

  /* ------------------------------------------------------------ 弹窗窗口管控 */
  let popupStatus = null;

  function renderPopupRules(status) {
    popupStatus = status || null;
    const list = $('#suite-popup-rules');
    const pill = $('#suite-popup-pill');
    const applyBtn = $('#suite-popup-apply');
    const rules = (status && status.rules) || [];
    const enabled = (status && status.enabled_rule_count) || 0;
    if (applyBtn) applyBtn.disabled = enabled === 0;
    if (pill) pill.textContent = `${enabled} 条启用`;
    if (!list) return;
    if (!rules.length) {
      list.innerHTML = '<div class="enh-empty">暂无弹窗拦截规则（默认不拦截任何窗口）</div>';
      return;
    }
    list.innerHTML = rules.map((r) => {
      const rid = esc(r.id || '');
      const conds = [r.process ? `进程=${r.process}` : '', r.title ? `标题含“${r.title}”` : '', r.class_name ? `类=${r.class_name}` : ''].filter(Boolean).join(' 且 ');
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(conds)} <span class="enh-chip">${r.enabled ? '已启用' : '已停用'}</span> <span class="enh-chip">${r.notify === false ? '不记录通知' : '记录通知'}</span></div>` +
        `<div class="enh-row-sub">规则 ${rid}</div></div>` +
        `<button class="btn btn-sm btn-secondary" type="button" data-popup-toggle="${rid}" data-enabled="${r.enabled ? '0' : '1'}">${r.enabled ? '停用' : '启用'}</button>` +
        `<button class="btn btn-sm btn-danger-ghost" type="button" data-popup-remove="${rid}">删除</button></div>`;
    }).join('');
  }

  function renderPopupWindows(res) {
    const list = $('#suite-popup-windows');
    const pill = $('#suite-popup-pill');
    const summary = $('#suite-popup-summary');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描窗口失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描窗口失败')}</div>`;
      return;
    }
    const windows = res.windows || [];
    const matched = res.matched || [];
    if (pill) pill.textContent = `${windows.length} 窗口 · ${matched.length} 命中`;
    if (summary) summary.textContent = `只读扫描到 ${windows.length} 个可见有标题顶层窗口，${matched.length} 个匹配已启用规则；未隐藏或关闭任何窗口。`;
    const hitKeys = new Set(matched.map((w) => `${w.hwnd}|${w.pid}`));
    const rows = windows.slice(0, 30).map((w) => {
      const hit = hitKeys.has(`${w.hwnd}|${w.pid}`);
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(w.title || '')} ${hit ? '<span class="enh-chip">命中规则</span>' : ''}</div>` +
        `<div class="enh-row-sub">${esc(w.process_name || '未知进程')}${w.pid ? `（PID ${w.pid}）` : ''} · 类 ${esc(w.class_name || '—')}${w.has_owner ? ' · 有 owner 窗口' : ''}${w.user_writable ? ' · 用户可写路径' : ''}</div></div></div>`;
    });
    if (windows.length > 30) rows.push(`<div class="enh-empty">仅展示前 30 个窗口，共 ${windows.length} 个</div>`);
    list.innerHTML = rows.join('') || '<div class="enh-empty">当前没有可见且有标题的顶层窗口</div>';
  }

  async function refreshPopupRules() {
    const res = await api('popup_guard_status');
    renderPopupRules(res && res.ok ? res : { rules: [], enabled_rule_count: 0 });
  }

  async function scanPopupWindows() {
    const pill = $('#suite-popup-pill');
    if (pill) pill.textContent = '扫描中…';
    const res = await api('popup_guard_scan');
    renderPopupWindows(res);
  }

  function bindPopup() {
    $('#suite-popup-add')?.addEventListener('click', async () => {
      const processName = String($('#suite-popup-process')?.value || '').trim();
      const title = String($('#suite-popup-title')?.value || '').trim();
      const className = String($('#suite-popup-class')?.value || '').trim();
      if (!processName && !title && !className) {
        toast('进程名、标题关键字、窗口类名至少填写一项', 'error');
        return;
      }
      const notify = $('#suite-popup-notify')?.checked !== false;
      const res = await api('popup_guard_add_rule', processName, title, className, '', notify);
      if (res && res.ok) {
        const pe = $('#suite-popup-process'); const te = $('#suite-popup-title'); const ce = $('#suite-popup-class');
        if (pe) pe.value = ''; if (te) te.value = ''; if (ce) ce.value = '';
        renderPopupRules(res.status || {});
        toast(notify ? '弹窗拦截规则已添加；隐藏事件会记录到通知中心并遵循其静音/免打扰设置' : '弹窗拦截规则已添加（不记录通知中心）');
      } else {
        toast(`添加规则失败：${(res && res.error) || '未知错误'}`, 'error');
      }
    });
    $('#suite-popup-rules')?.addEventListener('click', async (event) => {
      const toggleBtn = event.target.closest('[data-popup-toggle]');
      const removeBtn = event.target.closest('[data-popup-remove]');
      if (toggleBtn) {
        const rid = toggleBtn.getAttribute('data-popup-toggle') || '';
        const enabled = toggleBtn.getAttribute('data-enabled') === '1';
        const res = await api('popup_guard_toggle_rule', rid, enabled);
        if (res && res.ok) renderPopupRules(res.status || {});
        else toast(`更新规则失败：${(res && res.error) || '未知错误'}`, 'error');
      } else if (removeBtn) {
        const rid = removeBtn.getAttribute('data-popup-remove') || '';
        const res = await api('popup_guard_remove_rule', rid);
        if (res && res.ok) renderPopupRules(res.status || {});
        else toast(`删除规则失败：${(res && res.error) || '未知错误'}`, 'error');
      }
    });
    $('#suite-popup-scan')?.addEventListener('click', scanPopupWindows);
    $('#suite-popup-apply')?.addEventListener('click', async () => {
      const enabled = (popupStatus && popupStatus.enabled_rule_count) || 0;
      if (!enabled) { toast('请先添加并启用至少一条弹窗规则', 'error'); return; }
      const ok = await secureConfirm('隐藏匹配窗口',
        `将重新枚举当前可见窗口，仅对匹配 ${enabled} 条已启用规则的窗口调用 ShowWindow 隐藏；\n不会结束任何进程，也不修改注册表。启用“记录通知”的规则会把隐藏事件写入通知中心，并遵循通知中心的静音应用/静默分类/免打扰/桌面通知设置。目标程序可能自行重新显示窗口，本工具不会后台循环拦截。是否继续？`,
        '确认隐藏', false);
      if (!ok) return;
      const pill = $('#suite-popup-pill');
      if (pill) pill.textContent = '隐藏中…';
      const res = await api('popup_guard_apply', true);
      const summary = $('#suite-popup-summary');
      if (res && res.executed) {
        const noteCount = (res.notification_center && res.notification_center.delivered) || res.notification_count || 0;
        if (summary) summary.textContent = (res.message || `已隐藏 ${res.hidden_count || 0} 个窗口`) + (noteCount ? `；已记录到通知中心 ${noteCount} 条（静音/免打扰策略可能仅记录不弹窗）` : '') + (res.note ? `；${res.note}` : '');
        toast(res.message || `已隐藏 ${res.hidden_count || 0} 个窗口`, res.ok ? 'success' : 'error');
      } else if (res && res.confirmation_required) {
        if (summary) summary.textContent = res.message || '需要二次确认';
      } else {
        if (summary) summary.textContent = (res && (res.message || res.error)) || '未执行任何操作';
        toast((res && (res.error || res.message)) || '未执行任何操作', 'error');
      }
      await refreshNotifications();
      await scanPopupWindows();
    });
    $('#suite-popup-clear')?.addEventListener('click', async () => {
      const count = (popupStatus && popupStatus.rule_count) || 0;
      if (!count) { toast('当前没有弹窗规则'); return; }
      const ok = await secureConfirm('清空弹窗规则', `将删除全部 ${count} 条弹窗拦截规则；不会影响已经隐藏的窗口。`, '确认清空', true);
      if (!ok) return;
      const res = await api('popup_guard_clear_rules');
      if (res && res.ok) { renderPopupRules(res.status || {}); toast('弹窗规则已清空'); }
      else toast(`清空失败：${(res && res.error) || '未知错误'}`, 'error');
    });
  }

  /* ------------------------------------------------------------ 软件卸载残留清理 */
  let leftoverStale = [];

  function selectedLeftoverKeys() {
    return $$('#suite-leftover-list input[data-leftover-key]')
      .filter((cb) => cb.checked).map((cb) => cb.getAttribute('data-leftover-key') || '').filter(Boolean);
  }

  function syncLeftoverButton() {
    const btn = $('#suite-leftover-clean');
    if (btn) btn.disabled = selectedLeftoverKeys().length === 0;
  }

  function renderLeftover(res) {
    const pill = $('#suite-leftover-pill');
    const summary = $('#suite-leftover-summary');
    const list = $('#suite-leftover-list');
    if (!list) return;
    if (!res || res.ok === false) {
      leftoverStale = [];
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描卸载残留失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描卸载残留失败')}</div>`;
      syncLeftoverButton();
      return;
    }
    leftoverStale = res.stale || [];
    if (pill) pill.textContent = `${res.stale_count || 0} 条残留`;
    if (summary) {
      summary.textContent = `只读检查 ${res.checked_count || 0} 条有效卸载登记：发现 ${res.stale_count || 0} 条残留、${res.incomplete_count || 0} 条无法判定（不提供清理）；清理只删除所选 Uninstall 注册表登记并先备份，不删除磁盘文件。`;
    }
    if (!leftoverStale.length) {
      list.innerHTML = '<div class="enh-empty">未发现可清理的残留卸载登记项</div>';
      syncLeftoverButton();
      return;
    }
    list.innerHTML = leftoverStale.map((e) => {
      const key = esc(e.key_id || '');
      const reasons = (e.reasons || []).join('；');
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title"><label class="enh-check"><input type="checkbox" class="suite-leftover-check" data-leftover-key="${key}" /><span>${esc(e.display_name || '')}</span></label>${e.display_version ? ` <span class="enh-chip">${esc(e.display_version)}</span>` : ''}</div>` +
        `<div class="enh-row-sub">${esc(reasons)}${e.install_location ? ` · 安装目录：${esc(e.install_location)}` : ''}${e.publisher ? ` · 发布者：${esc(e.publisher)}` : ''} · 登记：${key}</div></div></div>`;
    }).join('');
    syncLeftoverButton();
  }

  async function scanLeftover() {
    const pill = $('#suite-leftover-pill');
    const summary = $('#suite-leftover-summary');
    const scanBtn = $('#suite-leftover-scan');
    const cleanBtn = $('#suite-leftover-clean');
    if (pill) pill.textContent = '扫描中…';
    if (summary) summary.textContent = '正在只读检查卸载登记项…';
    if (scanBtn) scanBtn.disabled = true;
    if (cleanBtn) cleanBtn.disabled = true;
    try {
      const res = await api('uninstall_leftover_scan');
      renderLeftover(res);
    } catch (error) {
      renderLeftover({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindLeftover() {
    $('#suite-leftover-scan')?.addEventListener('click', scanLeftover);
    $('#suite-leftover-list')?.addEventListener('change', (event) => {
      if (event.target && event.target.classList && event.target.classList.contains('suite-leftover-check')) syncLeftoverButton();
    });
    $('#suite-leftover-clean')?.addEventListener('click', async () => {
      const keys = selectedLeftoverKeys();
      if (!keys.length) { toast('请先勾选要清理的残留卸载登记项', 'error'); return; }
      const names = leftoverStale.filter((e) => keys.includes(e.key_id)).slice(0, 8)
        .map((e) => `· ${e.display_name || ''}${e.display_version ? ' ' + e.display_version : ''}（${e.key_id}）`).join('\n');
      const ok = await secureConfirm('清理残留卸载登记项',
        `将先把下列 ${keys.length} 个残留 Uninstall 注册表登记项备份为 JSON，再逐个复核并删除：\n${names}${keys.length > 8 ? `\n…其余 ${keys.length - 8} 项` : ''}\n\n只删除注册表登记项，不会删除任何磁盘文件或文件夹；已恢复或无法判定的登记项会被拒绝清理。是否继续？`,
        '确认清理', true);
      if (!ok) return;
      const pill = $('#suite-leftover-pill');
      const summary = $('#suite-leftover-summary');
      if (pill) pill.textContent = '清理中…';
      const res = await api('uninstall_leftover_clean', keys, true);
      let resultNote = '';
      if (res && res.executed) {
        if (pill) pill.textContent = res.ok ? `已清理 ${res.removed_count || 0} 条` : `清理 ${res.removed_count || 0} 条，失败 ${res.failed_count || 0} 条`;
        resultNote = (res.message || '') + (res.backup_path ? ` 备份：${res.backup_path}` : '') +
          (res.rejected && res.rejected.length ? `；${res.rejected.length} 项被拒绝：${res.rejected.map((r) => r.error).join('；')}` : '');
        if (summary) summary.textContent = resultNote;
        toast(res.message || '残留清理完成', res.ok ? 'success' : 'error');
      } else if (res && res.confirmation_required) {
        if (summary) summary.textContent = res.message || '需要二次确认';
      } else {
        if (summary) summary.textContent = (res && (res.error || res.message)) || '残留清理未执行';
        toast((res && (res.error || res.message)) || '残留清理未执行', 'error');
      }
      if (res && res.executed) {
        await scanLeftover();
        if (resultNote && summary) summary.textContent += ` 上次清理：${resultNote}`;
      }
    });
  }

  /* ------------------------------------------------------------ 监听端口与暴露面体检 */
  function renderPortExposure(res) {
    const pill = $('#suite-ports-pill');
    const summary = $('#suite-ports-summary');
    const list = $('#suite-ports-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描监听端口失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描监听端口失败')}</div>`;
      return;
    }
    const listeners = res.listeners || [];
    const findings = res.findings || [];
    const needCount = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = needCount ? `${needCount} 项需关注` : (findings.length ? '仅提示项' : `${res.exposed_count || 0} 个对外监听`);
    if (summary) {
      summary.textContent = `只读扫描 ${res.listener_count || 0} 个监听端点：对外 ${res.exposed_count || 0} 个、仅回环 ${res.loopback_count || 0} 个；高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。不探测端口、不修改防火墙、不结束进程。`;
    }
    const rows = [];
    findings.slice(0, 60).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')} · PID ${esc(f.pid || 0)}${f.process_name ? ' · ' + esc(f.process_name) : ''}</div></div></div>`);
    });
    listeners.slice(0, 80).forEach((l) => {
      const scope = l.address_scope === 'all' ? '所有地址' : l.address_scope === 'loopback' ? '仅回环' : '指定地址';
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(String(l.proto || '').toUpperCase())} ${esc(l.local_address || '')}:${esc(l.local_port || 0)} <span class="enh-chip">${esc(scope)}</span>${l.exposed ? ' <span class="enh-chip">对外监听</span>' : ''}${l.user_writable ? ' <span class="enh-chip">用户可写路径</span>' : ''}</div>` +
        `<div class="enh-row-sub">${esc(l.process_name || '未知进程')}（PID ${esc(l.pid || 0)}）${l.executable_path ? ' · ' + esc(l.executable_path) : ' · 进程路径不可读（可能需管理员权限）'}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">当前没有监听端点</div>';
  }

  async function scanPortExposure() {
    const pill = $('#suite-ports-pill');
    const scanBtn = $('#suite-ports-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderPortExposure(await api('port_exposure_scan'));
    } catch (error) {
      renderPortExposure({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindPortExposure() {
    $('#suite-ports-scan')?.addEventListener('click', scanPortExposure);
  }

  /* ------------------------------------------------------------ 蓝屏与崩溃诊断 */
  function renderCrashDoctor(res) {
    const pill = $('#suite-crash-pill');
    const summary = $('#suite-crash-summary');
    const list = $('#suite-crash-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描崩溃记录失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描崩溃记录失败')}</div>`;
      return;
    }
    const dumps = res.dumps || [];
    const events = res.events || [];
    const codes = res.bugcheck_codes || [];
    if (pill) pill.textContent = events.length || dumps.length ? `${events.length} 事件 · ${res.dump_count || 0} 转储` : '未见崩溃记录';
    if (summary) {
      summary.textContent = `只读检查最近 ${res.days || 30} 天：转储文件 ${res.dump_count || 0} 个、相关事件 ${events.length} 条${codes.length ? '；停止代码 ' + codes.map((c) => c.code).join('、') : ''}。不读取转储内容、不加载调试器。`;
    }
    const rows = [];
    (res.warnings || []).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">诊断提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    codes.forEach((c) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(c.code || '')} ${esc(c.name || '')} <span class="enh-chip">出现 ${esc(c.occurrences || 0)} 次</span></div>` +
        `<div class="enh-row-sub">${esc(c.meaning || '')}${c.advice ? ' 建议：' + esc(c.advice) : ''}</div></div></div>`);
    });
    events.slice(0, 20).forEach((e) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(e.title || '系统事件')} <span class="enh-chip">事件 ${esc(e.id || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(e.time || '时间未知')}${e.provider ? ' · ' + esc(e.provider) : ''}${e.meaning ? ' · ' + esc(e.meaning) : ''}</div>` +
        `${e.message ? `<div class="enh-row-sub">${esc(String(e.message).slice(0, 320))}</div>` : ''}</div></div>`);
    });
    dumps.slice(0, 30).forEach((d) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">转储文件：${esc(d.name || '')} <span class="enh-chip">${esc(d.size_text || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(d.directory_label || '转储目录')} · ${esc(d.modified_at || '')} · ${esc(d.directory || '')}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现最近 30 天内的系统蓝屏/崩溃事件或转储文件</div>';
  }

  async function scanCrashDoctor() {
    const pill = $('#suite-crash-pill');
    const scanBtn = $('#suite-crash-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderCrashDoctor(await api('crash_doctor_scan'));
    } catch (error) {
      renderCrashDoctor({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindCrashDoctor() {
    $('#suite-crash-scan')?.addEventListener('click', scanCrashDoctor);
  }

  /* ------------------------------------------------------------ 垃圾与临时文件清理 */
  let junkItems = [];

  function selectedJunkPaths() {
    return $$('#suite-junk-list input[data-junk-path]')
      .filter((cb) => cb.checked).map((cb) => cb.getAttribute('data-junk-path') || '').filter(Boolean);
  }

  function syncJunkButton() {
    const btn = $('#suite-junk-clean');
    if (btn) btn.disabled = selectedJunkPaths().length === 0;
  }

  function renderJunk(res) {
    const pill = $('#suite-junk-pill');
    const summary = $('#suite-junk-summary');
    const list = $('#suite-junk-list');
    if (!list) return;
    if (!res || res.ok === false) {
      junkItems = [];
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描临时文件失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描临时文件失败')}</div>`;
      syncJunkButton();
      return;
    }
    junkItems = res.items || [];
    if (pill) pill.textContent = `${res.total_count || 0} 项 · ${res.total_size_text || '0 B'}`;
    if (summary) {
      summary.textContent = `只读扫描白名单临时/缓存目录：共 ${res.total_count || 0} 个超过保留时长的普通文件，合计 ${res.total_size_text || '0 B'}${res.truncated ? '（列入项较多，仅展示前 200 项）' : ''}。清理只删除所选文件并先写清单备份，不进回收站、不删除目录。`;
    }
    if (!junkItems.length) {
      list.innerHTML = '<div class="enh-empty">未发现超过保留时长的可清理临时文件</div>';
      syncJunkButton();
      return;
    }
    list.innerHTML = junkItems.map((e) => {
      const p = esc(e.path || '');
      return `<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title"><label class="enh-check"><input type="checkbox" class="suite-junk-check" data-junk-path="${p}" /><span>${esc(e.name || '')}</span></label> <span class="enh-chip">${esc(e.size_text || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(e.root_label || '临时目录')} · 修改于 ${esc(e.modified_at || '')} · ${p}</div></div></div>`;
    }).join('');
    syncJunkButton();
  }

  async function scanJunk() {
    const pill = $('#suite-junk-pill');
    const scanBtn = $('#suite-junk-scan');
    const cleanBtn = $('#suite-junk-clean');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    if (cleanBtn) cleanBtn.disabled = true;
    try {
      renderJunk(await api('junk_cleaner_scan'));
    } catch (error) {
      renderJunk({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindJunk() {
    $('#suite-junk-scan')?.addEventListener('click', scanJunk);
    $('#suite-junk-list')?.addEventListener('change', (event) => {
      if (event.target && event.target.classList && event.target.classList.contains('suite-junk-check')) syncJunkButton();
    });
    $('#suite-junk-clean')?.addEventListener('click', async () => {
      const paths = selectedJunkPaths();
      if (!paths.length) { toast('请先勾选要清理的临时文件', 'error'); return; }
      const chosen = junkItems.filter((e) => paths.includes(e.path));
      const total = chosen.reduce((sum, e) => sum + (Number(e.size) || 0), 0);
      const names = chosen.slice(0, 8).map((e) => `· ${e.size_text || ''} ${e.path}`).join('\n');
      const ok = await secureConfirm('清理所选临时文件',
        `将永久删除下列 ${paths.length} 个临时/缓存文件，合计约 ${fmtSize(total)}（不进入回收站，不删除目录）：\n${names}${paths.length > 8 ? `\n…其余 ${paths.length - 8} 个` : ''}\n\n删除前会先写入 JSON 清理清单（只记录路径/大小/修改时间，不保留文件内容）；仅删除仍在白名单目录内且大小、修改时间未变化的普通文件。是否继续？`,
        '确认清理', true);
      if (!ok) return;
      const pill = $('#suite-junk-pill');
      const summary = $('#suite-junk-summary');
      if (pill) pill.textContent = '清理中…';
      const res = await api('junk_cleaner_clean', paths, true);
      let resultNote = '';
      if (res && res.executed) {
        if (pill) pill.textContent = res.ok ? `已清理 ${res.removed_count || 0} 项` : `清理 ${res.removed_count || 0} 项，失败 ${res.failed_count || 0} 项`;
        resultNote = (res.message || '') + (res.backup_path ? ` 清理清单：${res.backup_path}` : '');
        if (summary) summary.textContent = resultNote;
        toast(res.message || '临时文件清理完成', res.ok ? 'success' : 'error');
      } else if (res && res.confirmation_required) {
        if (summary) summary.textContent = res.message || '需要二次确认';
      } else {
        if (summary) summary.textContent = (res && (res.error || res.message)) || '清理未执行';
        toast((res && (res.error || res.message)) || '清理未执行', 'error');
      }
      if (res && res.executed) {
        await scanJunk();
        if (resultNote && summary) summary.textContent += ` 上次清理：${resultNote}`;
      }
    });
  }

  /* ------------------------------------------------------------ PATH 环境变量安全体检 */
  function renderPathEnv(res) {
    const pill = $('#suite-pathenv-pill');
    const summary = $('#suite-pathenv-summary');
    const list = $('#suite-pathenv-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 PATH 环境变量失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 PATH 环境变量失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const entries = res.entries || [];
    const counts = res.layer_counts || {};
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '未发现风险项');
    if (summary) {
      summary.textContent = `只读检查 PATH 共 ${res.total_entries != null ? res.total_entries : entries.length} 个条目（系统 ${counts.machine || 0}、用户 ${counts.user || 0}）：高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。不修改环境变量或注册表，不执行 PATH 中的程序。`;
    }
    const rows = [];
    (res.errors || res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 80).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span> <span class="enh-chip">${esc(f.layer === 'machine' ? '系统 PATH' : '用户 PATH')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    entries.slice(0, 20).forEach((e) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(e.expanded || e.raw || '')} <span class="enh-chip">${esc(e.layer === 'machine' ? '系统 PATH' : '用户 PATH')}</span>${e.is_absolute === false ? ' <span class="enh-chip">相对路径</span>' : (e.exists === false ? ' <span class="enh-chip">目录不存在</span>' : '')}${e.duplicate ? ' <span class="enh-chip">重复</span>' : ''}${e.quoted ? ' <span class="enh-chip">带引号</span>' : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现 PATH 配置风险线索</div>';
  }

  async function scanPathEnv() {
    const pill = $('#suite-pathenv-pill');
    const scanBtn = $('#suite-pathenv-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderPathEnv(await api('path_env_scan'));
    } catch (error) {
      renderPathEnv({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindPathEnv() {
    $('#suite-pathenv-scan')?.addEventListener('click', scanPathEnv);
  }

  /* ------------------------------------------------------------ 系统证书信任库体检 */
  function renderCertHealth(res) {
    const pill = $('#suite-cert-pill');
    const summary = $('#suite-cert-summary');
    const list = $('#suite-cert-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描证书信任库失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描证书信任库失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const stores = res.store_summary || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '未发现需关注证书');
    if (summary) {
      summary.textContent = `只读检查 ${res.certificate_count || 0} 张证书（${res.store_count || 0} 个 Root/CA 存储）：高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项${res.truncated ? '（证书数量较多，已截断展示）' : ''}。不导入/导出/删除/修改证书，不联网校验吊销状态。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    stores.slice(0, 4).forEach((s) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(s.store_label || s.store || '')} <span class="enh-chip">${esc(s.certificate_count || 0)} 张</span></div>` +
        `<div class="enh-row-sub">已过期 ${esc(s.expired_count || 0)} · 30 天内到期 ${esc(s.expiring_count || 0)} · MD5 弱签名 ${esc(s.md5_count || 0)} · SHA1 ${esc(s.sha1_count || 0)} · 含私钥 ${esc(s.private_key_count || 0)}</div></div></div>`);
    });
    findings.slice(0, 80).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现需关注的证书</div>';
  }

  async function scanCertHealth() {
    const pill = $('#suite-cert-pill');
    const scanBtn = $('#suite-cert-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderCertHealth(await api('cert_health_scan'));
    } catch (error) {
      renderCertHealth({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindCertHealth() {
    $('#suite-cert-scan')?.addEventListener('click', scanCertHealth);
  }

  /* ------------------------------------------------------------ 磁盘健康与空间体检 */
  function renderDiskHealth(res) {
    const pill = $('#suite-disk-pill');
    const summary = $('#suite-disk-summary');
    const list = $('#suite-disk-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描磁盘健康失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描磁盘健康失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const disks = res.disks || [];
    const volumes = res.volumes || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : `${res.volume_count || 0} 个卷 · ${res.disk_count || 0} 块磁盘`);
    if (summary) {
      summary.textContent = `只读检查 ${res.disk_count || 0} 块物理磁盘、${res.volume_count || 0} 个卷：高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。不运行 chkdsk/format/clean，不修改分区或卷。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">查询提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 60).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    disks.slice(0, 20).forEach((d) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">物理磁盘：${esc(d.name || '')} <span class="enh-chip">${esc(d.media_type || '介质未知')}</span> <span class="enh-chip">健康 ${esc(d.health_status || '')}</span> <span class="enh-chip">${esc(d.size_text || '')}</span></div>` +
        `<div class="enh-row-sub">运行状态：${esc(d.operational_status || '')}${d.bus_type ? ' · 总线：' + esc(d.bus_type) : ''}</div></div></div>`);
    });
    volumes.slice(0, 20).forEach((v) => {
      const free = v.free_percent != null ? `${v.free_percent}%` : '未知';
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">卷：${esc(v.label || '')} <span class="enh-chip">${esc(v.file_system || '未知文件系统')}</span> <span class="enh-chip">${esc(v.drive_type || '')}</span> <span class="enh-chip">剩余 ${esc(free)}</span></div>` +
        `<div class="enh-row-sub">剩余 ${esc(v.free_text || '未知')} / 总容量 ${esc(v.size_text || '未知')} · 健康：${esc(v.health_status || '')} · 运行：${esc(v.operational_status || '')}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未读取到物理磁盘或卷信息</div>';
  }

  async function scanDiskHealth() {
    const pill = $('#suite-disk-pill');
    const scanBtn = $('#suite-disk-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderDiskHealth(await api('disk_health_scan'));
    } catch (error) {
      renderDiskHealth({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindDiskHealth() {
    $('#suite-disk-scan')?.addEventListener('click', scanDiskHealth);
  }

  /* ------------------------------------------------------------ 防火墙入站规则与端口转发体检 */
  const FIREWALL_SEV_LABELS = {
    critical: '严重', high: '高关注', medium: '需关注', low: '提示',
    invalid: '失效/损坏', none: '正常',
  };

  function renderFirewallAudit(res) {
    const pill = $('#suite-firewall-pill');
    const summary = $('#suite-firewall-summary');
    const list = $('#suite-firewall-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描防火墙规则失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描防火墙规则失败')}</div>`;
      return;
    }
    const items = res.items || [];
    const by = res.by_severity || {};
    const need = (by.critical || 0) + (by.high || 0) + (by.medium || 0);
    if (pill) {
      if (need) pill.textContent = `${need} 项需关注`;
      else if (by.low) pill.textContent = '仅提示项';
      else if (res.invalid_count) pill.textContent = '含失效/损坏规则';
      else pill.textContent = '未发现风险规则';
    }
    if (summary) {
      summary.textContent = `只读检查 ${res.rule_count || 0} 条防火墙规则与 ${res.portproxy_count || 0} 条端口转发（共 ${res.total || 0} 条记录）：严重 ${by.critical || 0}、高关注 ${by.high || 0}、需关注 ${by.medium || 0}、提示 ${by.low || 0}、失效/损坏 ${res.invalid_count || 0}；已启用入站允许规则 ${res.active_inbound_allow_count || 0} 条。不修改或删除任何规则。`;
    }
    const rows = [];
    items.slice(0, 80).forEach((row) => {
      const sev = row.severity || 'none';
      const reasons = row.risk_reason || (row.reasons || []).join('；');
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(row.name || '未命名规则')} <span class="enh-chip">${esc(FIREWALL_SEV_LABELS[sev] || sev)}</span> <span class="enh-chip">${esc(row.kind_label || row.kind || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(reasons)}${row.advice ? ' 建议：' + esc(row.advice) : ''}</div>` +
        `${row.location ? `<div class="enh-row-sub">位置：${esc(row.location)}</div>` : ''}</div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现需要关注的防火墙入站规则或端口转发配置</div>';
  }

  async function scanFirewallAudit() {
    const pill = $('#suite-firewall-pill');
    const scanBtn = $('#suite-firewall-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderFirewallAudit(await api('firewall_audit'));
    } catch (error) {
      renderFirewallAudit({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindFirewallAudit() {
    $('#suite-firewall-scan')?.addEventListener('click', scanFirewallAudit);
  }

  /* ------------------------------------------------------------ 系统时钟与时间同步体检 */
  function renderClockSync(res) {
    const pill = $('#suite-clock-pill');
    const summary = $('#suite-clock-summary');
    const list = $('#suite-clock-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描时间同步配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描时间同步配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const servers = res.ntp_servers || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '校时配置正常');
    if (summary) {
      summary.textContent = `只读检查：时间服务 ${res.service_start_label || '未知'} · 同步类型 ${res.sync_type_label || '未知'} · NTP 服务器 ${servers.join('、') || '未配置'} · 时区 ${res.timezone_name || '未知'}；需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 40).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    if (!rows.length) rows.push('<div class="enh-empty">时间服务与同步配置未发现风险项</div>');
    list.innerHTML = rows.join('');
  }

  async function scanClockSync() {
    const pill = $('#suite-clock-pill');
    const scanBtn = $('#suite-clock-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderClockSync(await api('clock_sync_scan'));
    } catch (error) {
      renderClockSync({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindClockSync() {
    $('#suite-clock-scan')?.addEventListener('click', scanClockSync);
  }

  /* ------------------------------------------------------------ 固件与启动安全体检 */
  function renderPlatformSecurity(res) {
    const pill = $('#suite-platform-pill');
    const summary = $('#suite-platform-summary');
    const list = $('#suite-platform-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描固件与启动安全失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描固件与启动安全失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const platform = res.platform || {};
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '未发现需关注项');
    if (summary) {
      summary.textContent = `只读检查：安全启动 ${res.secure_boot_label || '未知'} · VBS ${res.vbs_label || '未知'} · 内存完整性 ${res.hvci_label || '未知'} · LSA 保护 ${res.lsa_ppl_label || '未知'}；需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    if (platform.manufacturer || platform.product || platform.bios_version) {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">设备：${esc([platform.manufacturer, platform.product].filter(Boolean).join(' ') || '未知')} <span class="enh-chip">BIOS ${esc(platform.bios_version || '未知')}</span></div>` +
        `<div class="enh-row-sub">BIOS 日期：${esc(platform.bios_date || '未知')}</div></div></div>`);
    }
    findings.slice(0, 40).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现固件与启动安全加固项</div>';
  }

  async function scanPlatformSecurity() {
    const pill = $('#suite-platform-pill');
    const scanBtn = $('#suite-platform-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderPlatformSecurity(await api('platform_security_scan'));
    } catch (error) {
      renderPlatformSecurity({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindPlatformSecurity() {
    $('#suite-platform-scan')?.addEventListener('click', scanPlatformSecurity);
  }

  /* ------------------------------------------------------------ USB 存储设备与写保护策略体检 */
  function renderUsbStorage(res) {
    const pill = $('#suite-usb-pill');
    const summary = $('#suite-usb-summary');
    const list = $('#suite-usb-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 USB 存储记录失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 USB 存储记录失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const devices = res.devices || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) {
      if (need) pill.textContent = `${need} 项需关注`;
      else if (res.low_count) pill.textContent = '仅提示项';
      else if (res.device_count) pill.textContent = `${res.device_count} 条历史记录`;
      else pill.textContent = '未发现历史记录';
    }
    if (summary) {
      summary.textContent = `只读枚举 ${res.device_count || 0} 条历史 USB 存储设备记录（${res.class_count || 0} 个设备类${res.truncated ? '，已截断' : ''}）：需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项；写保护策略：${res.write_protect_label || '未知'}；可移动存储策略：${res.removable_policy_label || '未知'}。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 20).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    devices.slice(0, 40).forEach((d) => {
      const meta = [d.vendor, d.product, d.revision ? 'Rev ' + d.revision : ''].filter(Boolean).join(' · ');
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(d.label || 'USB 存储设备')} <span class="enh-chip">${esc(d.device_kind || 'USB')}</span>${d.service ? ` <span class="enh-chip">服务 ${esc(d.service)}</span>` : ''}</div>` +
        `<div class="enh-row-sub">${meta ? '型号：' + esc(meta) + ' · ' : ''}序列号：${esc(d.serial || '未知')}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">注册表中没有 USB 存储设备历史记录</div>';
  }

  async function scanUsbStorage() {
    const pill = $('#suite-usb-pill');
    const scanBtn = $('#suite-usb-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderUsbStorage(await api('usb_storage_scan'));
    } catch (error) {
      renderUsbStorage({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindUsbStorage() {
    $('#suite-usb-scan')?.addEventListener('click', scanUsbStorage);
  }

  /* ------------------------------------------------------------ 本地账户与管理员组体检 */
  function renderLocalAccounts(res) {
    const pill = $('#suite-accounts-pill');
    const summary = $('#suite-accounts-summary');
    const list = $('#suite-accounts-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描本地账户失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描本地账户失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const users = res.users || [];
    const admins = res.admin_members || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '未发现需关注项');
    const adminNames = admins.map((a) => a.name || a.sid || '').filter(Boolean);
    if (summary) {
      summary.textContent = `只读检查：本地账户 ${res.user_count || 0} 个（启用 ${res.enabled_count || 0} 个${res.truncated ? '，仅展示前 200 个' : ''}）· 管理员组 ${res.admin_count || 0} 人${adminNames.length ? '（' + adminNames.join('、') + '）' : ''}；需关注 ${res.medium_count || 0} 项。`;
    }
    const adminKeys = new Set();
    admins.forEach((a) => { if (a.sid) adminKeys.add(String(a.sid).toLowerCase()); if (a.name) adminKeys.add('n:' + String(a.name).toLowerCase()); });
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 20).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    users.slice(0, 30).forEach((u) => {
      const isAdmin = (u.sid && adminKeys.has(String(u.sid).toLowerCase())) || adminKeys.has('n:' + String(u.name || '').toLowerCase());
      const state = u.enabled === true ? '已启用' : (u.enabled === false ? '已禁用' : '状态未知');
      const pwd = u.password_required === true ? '需要密码' : (u.password_required === false ? '未要求密码' : '密码要求未知');
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(u.name || '未知账户')} <span class="enh-chip">${esc(state)}</span>${isAdmin ? ' <span class="enh-chip">管理员组</span>' : ''}${u.builtin_administrator ? ' <span class="enh-chip">内置管理员</span>' : ''}${u.builtin_guest ? ' <span class="enh-chip">内置来宾</span>' : ''}</div>` +
        `<div class="enh-row-sub">${esc(pwd)}${u.last_logon ? ' · 最近登录 ' + esc(u.last_logon) : ''}${u.description ? ' · ' + esc(u.description) : ''}</div></div></div>`);
    });
    if (users.length > 30) {
      rows.push(`<div class="enh-empty">另有 ${users.length - 30} 个账户未展示</div>`);
    }
    list.innerHTML = rows.join('') || '<div class="enh-empty">未读取到本地账户信息</div>';
  }

  async function scanLocalAccounts() {
    const pill = $('#suite-accounts-pill');
    const scanBtn = $('#suite-accounts-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderLocalAccounts(await api('local_account_scan'));
    } catch (error) {
      renderLocalAccounts({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindLocalAccounts() {
    $('#suite-accounts-scan')?.addEventListener('click', scanLocalAccounts);
  }

  /* ------------------------------------------------------------ 活动网络连接与进程外联体检 */
  function renderConnections(res) {
    const pill = $('#suite-conns-pill');
    const summary = $('#suite-conns-summary');
    const list = $('#suite-conns-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描活动连接失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描活动连接失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const processes = res.processes || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) {
      if (need) pill.textContent = `${need} 项需关注`;
      else if (res.process_count) pill.textContent = `${res.process_count} 个进程有外联`;
      else pill.textContent = '未发现已建立外联';
    }
    if (summary) {
      summary.textContent = `只读解析：已建立 TCP ${res.total_established_count || 0} 条（回环 ${res.loopback_count || 0} 条），非回环外联 ${res.connection_count || 0} 条（公网 ${res.public_count || 0}、内网 ${res.private_count || 0}），涉及 ${res.process_count || 0} 个进程；需关注 ${res.medium_count || 0} 项、高关注 ${res.high_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 20).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    const ordered = processes.slice().sort((a, b) => Number(Boolean(b.staging)) - Number(Boolean(a.staging)) || (b.connections || 0) - (a.connections || 0));
    ordered.slice(0, 15).forEach((p) => {
      const scopes = [`公网 ${p.public_count || 0}`, `内网 ${p.private_count || 0}`];
      if (p.unknown_count) scopes.push(`未知 ${p.unknown_count}`);
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(p.process_name || '未知进程')} <span class="enh-chip">PID ${esc(p.pid)}</span>${p.staging ? ' <span class="enh-chip">暂存目录</span>' : ''}</div>` +
        `<div class="enh-row-sub">${esc(p.connections || 0)} 条外联（${esc(scopes.join('、'))}）${(p.remote_samples || []).length ? ' · 远端示例：' + esc(p.remote_samples.slice(0, 3).join('、')) : ''}</div>` +
        `${p.executable_path ? `<div class="enh-row-sub">路径：${esc(p.executable_path)}</div>` : (p.path_available === false ? '<div class="enh-row-sub">路径：读取受限或进程已退出</div>' : '')}</div></div>`);
    });
    if (processes.length > 15) rows.push(`<div class="enh-empty">另有 ${processes.length - 15} 个进程未展示</div>`);
    list.innerHTML = rows.join('') || '<div class="enh-empty">当前没有已建立的非回环 TCP 外联</div>';
  }

  async function scanConnections() {
    const pill = $('#suite-conns-pill');
    const scanBtn = $('#suite-conns-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderConnections(await api('connection_scan'));
    } catch (error) {
      renderConnections({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindConnections() {
    $('#suite-conns-scan')?.addEventListener('click', scanConnections);
  }

  /* ------------------------------------------------------------ 系统日志服务与审计可见性体检 */
  function renderEventLog(res) {
    const pill = $('#suite-eventlog-pill');
    const summary = $('#suite-eventlog-summary');
    const list = $('#suite-eventlog-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描事件日志配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描事件日志配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const logs = res.logs || [];
    const cleared = res.cleared_events || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '日志配置正常');
    if (summary) {
      summary.textContent = `只读检查：EventLog 服务 ${res.service_start_label || '未知'} · 读取到 ${res.log_count || 0} 个关键日志${logs.length ? '（' + logs.map((l) => l.label || l.name).join('、') + '）' : ''} · 近 30 天清空事件 ${res.cleared_count || 0} 条；需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 20).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    logs.forEach((l) => {
      const state = l.enabled === true ? '已启用' : (l.enabled === false ? '已禁用' : '状态未知');
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(l.label || l.name || '事件日志')} <span class="enh-chip">${esc(state)}</span>${l.mode ? ` <span class="enh-chip">${esc(l.mode)}</span>` : ''}</div>` +
        `<div class="enh-row-sub">最大容量 ${esc(l.max_size_text || '未知')} · 记录数 ${esc(l.record_count || 0)}${l.file_size_text ? ' · 当前文件 ' + esc(l.file_size_text) : ''}</div></div></div>`);
    });
    cleared.slice(0, 10).forEach((c) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">日志清空事件 <span class="enh-chip">${esc(c.log || '')} / ${esc(c.id || '')}</span></div>` +
        `<div class="enh-row-sub">时间：${esc(c.time || '未知')}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">事件日志服务与关键日志未发现需关注项</div>';
  }

  async function scanEventLog() {
    const pill = $('#suite-eventlog-pill');
    const scanBtn = $('#suite-eventlog-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderEventLog(await api('eventlog_scan'));
    } catch (error) {
      renderEventLog({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindEventLog() {
    $('#suite-eventlog-scan')?.addEventListener('click', scanEventLog);
  }

  /* ------------------------------------------------------------ TLS 与 .NET 强加密配置体检 */
  function renderTlsSecurity(res) {
    const pill = $('#suite-tls-pill');
    const summary = $('#suite-tls-summary');
    const list = $('#suite-tls-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 TLS 配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 TLS 配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const protocols = res.protocols || [];
    const dotnet = res.dotnet || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : 'TLS 配置正常');
    if (summary) {
      summary.textContent = `只读检查：Schannel 协议配置 ${res.protocol_count || 0} 项（旧协议显式默认启用 ${res.legacy_enabled_count || 0} 项）· .NET 运行时 ${res.dotnet_count || 0} 个；需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 20).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    protocols.slice(0, 20).forEach((p) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(p.protocol || '协议')} · ${esc(p.side_label || p.side || '')} <span class="enh-chip">${esc(p.state_label || p.state || '')}</span></div>` +
        `<div class="enh-row-sub">Enabled=${esc(p.enabled === null || p.enabled === undefined ? '未配置' : p.enabled)} · DisabledByDefault=${esc(p.disabled_by_default === null || p.disabled_by_default === undefined ? '未配置' : p.disabled_by_default)}</div></div></div>`);
    });
    dotnet.slice(0, 12).forEach((d) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">.NET ${esc(d.view_label || '')} ${esc(d.runtime || '')} <span class="enh-chip">${esc(d.state_label || d.state || '')}</span></div>` +
        `<div class="enh-row-sub">SchUseStrongCrypto=${esc(d.sch_use_strong_crypto === null || d.sch_use_strong_crypto === undefined ? '未配置' : d.sch_use_strong_crypto)} · SystemDefaultTlsVersions=${esc(d.system_default_tls_versions === null || d.system_default_tls_versions === undefined ? '未配置' : d.system_default_tls_versions)}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未检测到显式覆盖的 TLS/Schannel 或 .NET 强加密配置（使用系统默认）</div>';
  }

  async function scanTlsSecurity() {
    const pill = $('#suite-tls-pill');
    const scanBtn = $('#suite-tls-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderTlsSecurity(await api('tls_security_scan'));
    } catch (error) {
      renderTlsSecurity({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindTlsSecurity() {
    $('#suite-tls-scan')?.addEventListener('click', scanTlsSecurity);
  }

  /* ------------------------------------------------------------ 打印服务与 Point-and-Print 策略体检 */
  function renderPrintSecurity(res) {
    const pill = $('#suite-print-pill');
    const summary = $('#suite-print-summary');
    const list = $('#suite-print-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描打印安全配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描打印安全配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '未发现弱化策略');
    if (summary) {
      const state = res.spooler_present === false ? '未检测到' : `${res.spooler_start_label || '未知'}（${res.spooler_state_label || '状态未知'}）`;
      summary.textContent = `只读检查：Spooler ${state} · RPC 认证隐私 ${res.rpc_privacy_label || '未配置'} · 驱动安装限制 ${res.restrict_driver_installation_label || '未配置'}；需关注 ${res.medium_count || 0} 项、高关注 ${res.high_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 20).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    const policies = res.policies || {};
    const policyLabels = [
      ['restrict_driver_installation_to_admins', '打印驱动安装限制'],
      ['no_warning_no_elevation_on_install', '驱动安装警告与提权'],
      ['update_prompt_settings', '驱动更新警告与提权'],
      ['rpc_privacy_enabled', '打印 RPC 认证隐私'],
      ['disable_web_pnp_download', 'Web PnP 驱动下载'],
    ];
    policyLabels.forEach(([key, title]) => {
      const p = policies[key] || {};
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(title)} <span class="enh-chip">${esc(p.label || '未配置')}</span></div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">打印服务与 Point-and-Print 策略未发现需关注项</div>';
  }

  async function scanPrintSecurity() {
    const pill = $('#suite-print-pill');
    const scanBtn = $('#suite-print-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderPrintSecurity(await api('print_security_scan'));
    } catch (error) {
      renderPrintSecurity({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindPrintSecurity() {
    $('#suite-print-scan')?.addEventListener('click', scanPrintSecurity);
  }

  /* ------------------------------------------------------------ 系统还原与卷影副本恢复能力体检 */
  function renderRecoveryReadiness(res) {
    const pill = $('#suite-recovery-pill');
    const summary = $('#suite-recovery-summary');
    const list = $('#suite-recovery-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描恢复能力失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描恢复能力失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '恢复能力正常');
    if (summary) {
      const vss = res.vss_present === false ? '未检测到' : `${res.vss_start_label || '未知'}`;
      const swprv = res.swprv_present === false ? '未检测到' : `${res.swprv_start_label || '未知'}`;
      summary.textContent = `只读检查：VSS ${vss} · swprv ${swprv} · 系统还原 ${res.system_restore_label || '未知'} · Windows 恢复环境 ${res.winre_present ? '已检测到' : '未检测到'}；需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 20).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">系统还原、卷影副本与恢复环境未发现需关注项</div>';
  }

  async function scanRecoveryReadiness() {
    const pill = $('#suite-recovery-pill');
    const scanBtn = $('#suite-recovery-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderRecoveryReadiness(await api('recovery_readiness_scan'));
    } catch (error) {
      renderRecoveryReadiness({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindRecoveryReadiness() {
    $('#suite-recovery-scan')?.addEventListener('click', scanRecoveryReadiness);
  }

  /* ------------------------------------------------------------ Wi-Fi 与 WLAN 配置安全体检 */
  function renderWifiSecurity(res) {
    const pill = $('#suite-wifi-pill');
    const summary = $('#suite-wifi-summary');
    const list = $('#suite-wifi-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 Wi-Fi 配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 Wi-Fi 配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const profiles = res.profiles || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (res.profiles_dir_present === false && !profiles.length) {
      if (pill) pill.textContent = '未检测到 WLAN 配置';
      if (summary) summary.textContent = '未检测到 WLAN 配置目录（可能没有无线网卡，或系统从未保存 Wi-Fi 配置）。';
      list.innerHTML = '<div class="enh-empty">未检测到已保存的 WLAN 配置文件</div>';
      return;
    }
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : 'WLAN 配置正常');
    if (summary) {
      summary.textContent = `只读检查：去重后 WLAN 配置 ${res.profile_count || 0} 个（读取文件 ${res.file_count || 0} 个）· 自动连接 ${res.auto_connect_count || 0} 个 · 开放网络 ${res.open_count || 0} 个（自动连接 ${res.open_auto_count || 0}）· WEP ${res.wep_count || 0} 个；需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 10).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    profiles.slice(0, 20).forEach((p) => {
      const catLabel = p.category === 'open' ? '开放网络' : (p.category === 'wep' ? 'WEP 旧加密' : (p.category === 'wpa3' ? 'WPA3' : (p.category === 'unknown' ? '认证未知' : '加密网络')));
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(p.ssid || p.name || '未知网络')} <span class="enh-chip">${esc(p.authentication || '未知')} / ${esc(p.encryption || '未知')}</span></div>` +
        `<div class="enh-row-sub">${esc(p.connection_mode_label || '连接模式未知')} · ${esc(catLabel)}${p.use_one_x ? ' · 802.1X' : ''}</div></div></div>`);
    });
    const hidden = Math.max(0, profiles.length - 20);
    if (hidden) rows.push(`<div class="enh-empty">其余 ${hidden} 个 WLAN 配置未在列表中展示</div>`);
    list.innerHTML = rows.join('') || '<div class="enh-empty">未检测到已保存的 WLAN 配置文件</div>';
  }

  async function scanWifiSecurity() {
    const pill = $('#suite-wifi-pill');
    const scanBtn = $('#suite-wifi-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderWifiSecurity(await api('wifi_security_scan'));
    } catch (error) {
      renderWifiSecurity({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindWifiSecurity() {
    $('#suite-wifi-scan')?.addEventListener('click', scanWifiSecurity);
  }

  /* ------------------------------------------------------------ Windows Installer 提权与更新源策略体检 */
  function renderInstallerUpdate(res) {
    const pill = $('#suite-installer-pill');
    const summary = $('#suite-installer-summary');
    const list = $('#suite-installer-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描安装与更新源策略失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描安装与更新源策略失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '未发现弱化策略');
    const val = (v) => (v === null || v === undefined ? '未配置' : v);
    if (summary) {
      summary.textContent = `只读检查：AlwaysInstallElevated ${res.always_install_elevated_label || '未同时启用'}（HKLM=${val(res.always_install_elevated_hklm)} · HKCU=${val(res.always_install_elevated_hkcu)}）· 更新源：${res.wu_source_label || '使用 Windows Update 默认'}；需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 12).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">Windows Installer 提权策略</div>` +
      `<div class="enh-row-sub">HKLM AlwaysInstallElevated=${esc(val(res.always_install_elevated_hklm))} · HKCU AlwaysInstallElevated=${esc(val(res.always_install_elevated_hkcu))} · EnableUserControl=${esc(val(res.enable_user_control))}（${esc(res.enable_user_control_label || '未配置')}）</div></div></div>`);
    rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">Windows Update 更新源策略</div>` +
      `<div class="enh-row-sub">WUServer=${esc(res.wu_server || '未配置')} · WUStatusServer=${esc(res.wu_status_server || '未配置')} · UseWUServer=${esc(val(res.use_wu_server))}</div></div></div>`);
    rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">Windows Update 访问与自动更新策略</div>` +
      `<div class="enh-row-sub">DisableWindowsUpdateAccess=${esc(val(res.disable_wu_access))} · NoAutoUpdate=${esc(val(res.no_auto_update))} · DoNotConnectToWindowsUpdateInternetLocations=${esc(val(res.do_not_connect_internet_locations))} · AUOptions=${esc(val(res.au_options))}</div></div></div>`);
    list.innerHTML = rows.join('');
  }

  async function scanInstallerUpdate() {
    const pill = $('#suite-installer-pill');
    const scanBtn = $('#suite-installer-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderInstallerUpdate(await api('installer_update_scan'));
    } catch (error) {
      renderInstallerUpdate({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindInstallerUpdate() {
    $('#suite-installer-scan')?.addEventListener('click', scanInstallerUpdate);
  }

  /* ------------------------------------------------------------ 系统漏洞利用缓解配置体检 */
  function renderExploitMitigation(res) {
    const pill = $('#suite-mitigation-pill');
    const summary = $('#suite-mitigation-summary');
    const list = $('#suite-mitigation-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描漏洞利用缓解配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描漏洞利用缓解配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const protections = res.protections || [];
    if (res.available === false) {
      if (pill) pill.textContent = '组件不可用';
      const msg = (res.warnings && res.warnings[0]) || '当前系统未提供 Get-ProcessMitigation';
      if (summary) summary.textContent = msg;
      list.innerHTML = `<div class="enh-empty">${esc(msg)}</div>`;
      return;
    }
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '系统缓解配置正常');
    if (summary) {
      summary.textContent = `只读检查：系统漏洞利用缓解 ${res.protection_count || 0} 项 · 显式关闭 ${res.explicitly_disabled_count || 0} 项（核心 ${res.core_disabled_count || 0} 项）· 显式启用 ${res.explicitly_enabled_count || 0} 项 · 未覆盖（系统默认）${res.unconfigured_count || 0} 项；需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 12).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    protections.slice(0, 20).forEach((p) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(p.label || p.key || '缓解项')} <span class="enh-chip">${esc(p.state_label || p.state || '')}</span></div>` +
        `<div class="enh-row-sub">${p.core ? '核心默认防护' : '可选加固项'} · 状态：${esc(p.state || '')}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未读取到系统漏洞利用缓解配置</div>';
  }

  async function scanExploitMitigation() {
    const pill = $('#suite-mitigation-pill');
    const scanBtn = $('#suite-mitigation-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderExploitMitigation(await api('exploit_mitigation_scan'));
    } catch (error) {
      renderExploitMitigation({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindExploitMitigation() {
    $('#suite-mitigation-scan')?.addEventListener('click', scanExploitMitigation);
  }

  /* ------------------------------------------------------------ Microsoft Defender 配置与排除项体检 */
  function renderDefenderAudit(res) {
    const pill = $('#suite-defender-pill');
    const summary = $('#suite-defender-summary');
    const list = $('#suite-defender-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 Defender 配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 Defender 配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '配置正常');
    if (summary) {
      const present = res.defender_present === false ? '未检测到 Defender 主配置' : '已检测到 Defender 配置';
      summary.textContent = `只读检查：${present} · WinDefend 服务：${res.service_start_label || '未知'} · 排除项 ${res.exclusion_count || 0} 条 · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现 Defender 配置风险线索</div>';
  }

  async function scanDefenderAudit() {
    const pill = $('#suite-defender-pill');
    const scanBtn = $('#suite-defender-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderDefenderAudit(await api('defender_audit_scan'));
    } catch (error) {
      renderDefenderAudit({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindDefenderAudit() {
    $('#suite-defender-scan')?.addEventListener('click', scanDefenderAudit);
  }

  /* ------------------------------------------------------------ 远程桌面（RDP）安全配置体检 */
  function renderRdpSecurity(res) {
    const pill = $('#suite-rdp-pill');
    const summary = $('#suite-rdp-summary');
    const list = $('#suite-rdp-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 RDP 配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 RDP 配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (res.rdp_enabled === false) {
      if (pill) pill.textContent = '未启用';
    } else if (res.rdp_enabled === null || res.rdp_enabled === undefined) {
      if (pill) pill.textContent = need ? `${need} 项需关注` : '状态未知';
    } else {
      if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '配置正常');
    }
    if (summary) {
      const enabled = res.rdp_enabled === false ? '未启用' : (res.rdp_enabled === true ? '已启用' : '状态未知');
      const nla = res.nla_required === true ? '已要求' : (res.nla_required === false ? '未要求' : '未配置/未知');
      summary.textContent = `只读检查：远程桌面${enabled} · 端口 ${res.port || 3389}（${res.port_source === 'configured' ? '已配置' : '默认'}）· NLA ${nla} · 安全层 ${res.security_layer_label || '未知'} · 最小加密 ${res.min_encryption_label || '未知'} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现 RDP 弱配置风险线索</div>';
  }

  async function scanRdpSecurity() {
    const pill = $('#suite-rdp-pill');
    const scanBtn = $('#suite-rdp-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderRdpSecurity(await api('rdp_security_scan'));
    } catch (error) {
      renderRdpSecurity({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindRdpSecurity() {
    $('#suite-rdp-scan')?.addEventListener('click', scanRdpSecurity);
  }

  /* ------------------------------------------------------------ Microsoft Office 宏安全体检 */
  function renderOfficeMacro(res) {
    const pill = $('#suite-officemacro-pill');
    const summary = $('#suite-officemacro-summary');
    const list = $('#suite-officemacro-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 Office 宏安全失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 Office 宏安全失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const settings = res.settings || [];
    const locations = res.trusted_locations || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '宏安全配置正常');
    if (summary) {
      const versions = (res.versions || []).join('、') || '未检测到';
      summary.textContent = `只读检查：Office 版本 ${versions} · 配置项 ${settings.length} 个 · 受信任位置 ${res.trusted_location_count || 0} 个${res.truncated ? '（已截断）' : ''} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    settings.slice(0, 12).forEach((s) => {
      const internet = s.block_internet === 0 ? '放行' : (s.block_internet === 1 ? '阻止' : '默认');
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(s.version || '')} ${esc(s.app || '')} <span class="enh-chip">宏：${esc(s.vba_warnings_label || '未配置')}</span></div>` +
        `<div class="enh-row-sub">Internet 宏：${esc(internet)} · 程序化访问 VBA：${s.access_vbom === 1 ? '允许' : '未开启'} · 来源：${esc(s.vba_warnings_source || 'default')}</div></div></div>`);
    });
    locations.slice(0, 8).forEach((loc) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">受信任位置 ${esc(loc.version || '')}/${esc(loc.app || '')} <span class="enh-chip">${esc(loc.scope === 'policy' ? '策略' : '用户')}</span></div>` +
        `<div class="enh-row-sub">${esc(loc.path || '')}${loc.allow_subfolders ? ' · 含子目录' : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现 Office 宏安全风险线索</div>';
  }

  async function scanOfficeMacro() {
    const pill = $('#suite-officemacro-pill');
    const scanBtn = $('#suite-officemacro-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderOfficeMacro(await api('office_macro_scan'));
    } catch (error) {
      renderOfficeMacro({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindOfficeMacro() {
    $('#suite-officemacro-scan')?.addEventListener('click', scanOfficeMacro);
  }

  /* ------------------------------------------------------------ Windows 凭据保护配置体检 */
  function renderCredentialSecurity(res) {
    const pill = $('#suite-credential-pill');
    const summary = $('#suite-credential-summary');
    const list = $('#suite-credential-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描凭据保护配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描凭据保护配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '凭据配置正常');
    if (summary) {
      const tri = (v) => (v === null || v === undefined ? '未配置/默认' : String(v));
      const wd = res.wdigest_use_logon_credential === 1 ? '开启（明文缓存）' : tri(res.wdigest_use_logon_credential);
      const ppl = res.lsa_ppl === null || res.lsa_ppl === undefined ? '未配置/默认' : String(res.lsa_ppl);
      const auto = res.autologon_enabled === 1 ? '已启用' : (res.autologon_enabled === 0 ? '未启用' : '未配置/默认');
      const credssp = res.credssp_oracle === null || res.credssp_oracle === undefined ? '未配置/默认' : String(res.credssp_oracle);
      summary.textContent = `WDigest 明文缓存：${wd} · LSA PPL：${ppl}${res.lsa_ppl_boot !== null && res.lsa_ppl_boot !== undefined ? ` / Boot ${res.lsa_ppl_boot}` : ''} · 自动登录：${auto}${res.default_password_present ? '（检测到 DefaultPassword 存在值）' : ''} · CredSSP Oracle：${credssp} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现凭据保护弱配置风险线索</div>';
  }

  async function scanCredentialSecurity() {
    const pill = $('#suite-credential-pill');
    const scanBtn = $('#suite-credential-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderCredentialSecurity(await api('credential_security_scan'));
    } catch (error) {
      renderCredentialSecurity({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindCredentialSecurity() {
    $('#suite-credential-scan')?.addEventListener('click', scanCredentialSecurity);
  }

  /* ------------------------------------------------------------ AppLocker / WDAC 与漏洞驱动阻止列表体检 */
  function renderAppControl(res) {
    const pill = $('#suite-appcontrol-pill');
    const summary = $('#suite-appcontrol-summary');
    const list = $('#suite-appcontrol-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描应用控制配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描应用控制配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const types = res.applocker_types || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '应用控制正常');
    if (summary) {
      const applocker = res.applocker_configured
        ? types.map((t) => `${t.type}：${t.mode_label || '未知'}`).join('、')
        : '未配置';
      const vdb = res.vulnerable_driver_blocklist === 0
        ? '已关闭'
        : (res.vulnerable_driver_blocklist === 1 ? '已启用' : '未配置/默认');
      summary.textContent = `AppLocker：${applocker} · WDAC 活动策略 ${res.wdac_active_policy_count || 0} 个 · AppIDSvc ${res.app_idsvc_label || '未知'} · 漏洞驱动阻止列表：${vdb} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    types.slice(0, 8).forEach((t) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">AppLocker ${esc(t.type || '')} <span class="enh-chip">${esc(t.mode_label || '未知')}</span></div>` +
        `<div class="enh-row-sub">EnforcementMode=${t.enforcement_mode === null || t.enforcement_mode === undefined ? '未配置' : esc(String(t.enforcement_mode))}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现应用控制弱配置风险线索</div>';
  }

  async function scanAppControl() {
    const pill = $('#suite-appcontrol-pill');
    const scanBtn = $('#suite-appcontrol-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderAppControl(await api('app_control_scan'));
    } catch (error) {
      renderAppControl({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindAppControl() {
    $('#suite-appcontrol-scan')?.addEventListener('click', scanAppControl);
  }

  /* ------------------------------------------------------------ UAC 与管理员令牌策略体检 */
  function renderUacSecurity(res) {
    const pill = $('#suite-uac-pill');
    const summary = $('#suite-uac-summary');
    const list = $('#suite-uac-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 UAC 配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 UAC 配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : 'UAC 配置正常');
    if (summary) {
      const tri = (v) => (v === null || v === undefined ? '未配置/默认' : String(v));
      const uac = res.enable_lua === 1 ? '已开启' : (res.enable_lua === 0 ? '已关闭' : '未配置/默认');
      const prompt = res.consent_prompt_behavior_admin_label || '未配置/默认';
      const desktop = res.prompt_on_secure_desktop === 1 ? '已启用' : (res.prompt_on_secure_desktop === 0 ? '已关闭' : '未配置/默认');
      const token = res.local_account_token_filter_policy === 1 ? '已启用（1）' : tri(res.local_account_token_filter_policy);
      summary.textContent = `UAC：${uac} · 管理员提升提示：${prompt} · 安全桌面：${desktop} · 远程令牌过滤策略：${token} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现 UAC 与管理员令牌策略弱配置风险线索</div>';
  }

  async function scanUacSecurity() {
    const pill = $('#suite-uac-pill');
    const scanBtn = $('#suite-uac-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderUacSecurity(await api('uac_security_scan'));
    } catch (error) {
      renderUacSecurity({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindUacSecurity() {
    $('#suite-uac-scan')?.addEventListener('click', scanUacSecurity);
  }

  /* ------------------------------------------------------------ SMB 协议、签名与空会话安全体检 */
  function renderSmbProtocol(res) {
    const pill = $('#suite-smb-pill');
    const summary = $('#suite-smb-summary');
    const list = $('#suite-smb-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 SMB 协议配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 SMB 协议配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : 'SMB 配置正常');
    if (summary) {
      const sig = (v) => (v === 1 ? '要求签名' : (v === 0 ? '未要求签名' : '未配置/默认'));
      const guest = res.allow_insecure_guest_auth === 1
        ? `允许（来源：${res.allow_insecure_guest_auth_source || '默认'}）`
        : (res.allow_insecure_guest_auth === 0 ? '已禁用' : '未配置/默认');
      const smb1Server = res.server_smb1_enabled === 1 ? '已启用' : '未启用/未配置';
      const smb1Client = res.smb1_client_start === null || res.smb1_client_start === undefined
        ? '未配置/未知'
        : `${res.smb1_client_label || '未知'}（Start=${res.smb1_client_start}）`;
      summary.textContent = `服务端 SMB 签名：${sig(res.server_require_signature)} · 客户端 SMB 签名：${sig(res.workstation_require_signature)} · 不安全的来宾登录：${guest} · SMB1 服务端：${smb1Server} · SMB1 客户端：${smb1Client} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现 SMB 协议与签名弱配置风险线索</div>';
  }

  async function scanSmbProtocol() {
    const pill = $('#suite-smb-pill');
    const scanBtn = $('#suite-smb-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderSmbProtocol(await api('smb_protocol_scan'));
    } catch (error) {
      renderSmbProtocol({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindSmbProtocol() {
    $('#suite-smb-scan')?.addEventListener('click', scanSmbProtocol);
  }

  /* ------------------------------------------------------------ Windows 防火墙配置文件开关体检 */
  function renderFirewallProfile(res) {
    const pill = $('#suite-firewallprofile-pill');
    const summary = $('#suite-firewallprofile-summary');
    const list = $('#suite-firewallprofile-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描防火墙配置文件失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描防火墙配置文件失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '防火墙配置正常');
    if (summary) {
      const state = (row) => {
        if (row.firewall_enabled === 1) return '已启用';
        if (row.firewall_enabled === 0) return `已关闭（来源：${row.firewall_enabled_source || '未知'}）`;
        return '未配置/默认';
      };
      const parts = (res.profiles || []).map((row) => `${row.label || row.profile}：${state(row)}`);
      summary.textContent = `${parts.join(' · ') || '未读取到配置文件'} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现防火墙配置文件弱配置风险线索</div>';
  }

  async function scanFirewallProfile() {
    const pill = $('#suite-firewallprofile-pill');
    const scanBtn = $('#suite-firewallprofile-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderFirewallProfile(await api('firewall_profile_scan'));
    } catch (error) {
      renderFirewallProfile({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindFirewallProfile() {
    $('#suite-firewallprofile-scan')?.addEventListener('click', scanFirewallProfile);
  }

  /* ------------------------------------------------------------ 远程访问服务与 WinRM 配置体检 */
  function renderRemoteAccess(res) {
    const pill = $('#suite-remoteaccess-pill');
    const summary = $('#suite-remoteaccess-summary');
    const list = $('#suite-remoteaccess-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描远程访问配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描远程访问配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? '仅提示项' : '远程访问配置正常');
    if (summary) {
      const svc = (present, label) => (present ? (label || '未知') : '未安装');
      summary.textContent = `WinRM：${svc(res.winrm_present, res.winrm_start_label)} · RemoteRegistry：${svc(res.remote_registry_present, res.remote_registry_start_label)} · Telnet：${svc(res.telnet_present, res.telnet_start_label)} · sshd：${svc(res.sshd_present, res.sshd_start_label)} · WSMan：${res.wsman_accessible ? '可读' : '不可访问/默认'} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现非 RDP 远程访问服务弱配置风险线索</div>';
  }

  async function scanRemoteAccess() {
    const pill = $('#suite-remoteaccess-pill');
    const scanBtn = $('#suite-remoteaccess-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderRemoteAccess(await api('remote_access_scan'));
    } catch (error) {
      renderRemoteAccess({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindRemoteAccess() {
    $('#suite-remoteaccess-scan')?.addEventListener('click', scanRemoteAccess);
  }

  /* ------------------------------------------------------------ Netlogon 安全通道与域控 LDAP 体检 */
  function renderNetlogonLdap(res) {
    const pill = $('#suite-netlogonldap-pill');
    const summary = $('#suite-netlogonldap-summary');
    const list = $('#suite-netlogonldap-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 Netlogon/LDAP 配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 Netlogon/LDAP 配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : 'Netlogon/LDAP 配置正常';
    if (summary) {
      const flag = (v) => (v === null || v === undefined ? '未配置' : String(v));
      summary.textContent = `Netlogon：签名/加密=${flag(res.require_sign_or_seal)}/${flag(res.sign_secure_channel)}/${flag(res.seal_secure_channel)} · 强密钥=${flag(res.require_strong_key)} · 禁止改密=${flag(res.disable_password_change)} · 域控 NTDS：${res.ntds_present ? `LDAP 签名=${flag(res.ldap_server_integrity)}、通道绑定=${flag(res.ldap_enforce_channel_binding)}` : '未检测到'} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现 Netlogon 安全通道与域控 LDAP 加固风险线索</div>';
  }

  async function scanNetlogonLdap() {
    const pill = $('#suite-netlogonldap-pill');
    const scanBtn = $('#suite-netlogonldap-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderNetlogonLdap(await api('netlogon_ldap_scan'));
    } catch (error) {
      renderNetlogonLdap({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindNetlogonLdap() {
    $('#suite-netlogonldap-scan')?.addEventListener('click', scanNetlogonLdap);
  }

  /* ------------------------------------------------------------ PowerShell 日志与执行策略体检 */
  function renderPowershellPolicy(res) {
    const pill = $('#suite-powershellpolicy-pill');
    const summary = $('#suite-powershellpolicy-summary');
    const list = $('#suite-powershellpolicy-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 PowerShell 策略失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 PowerShell 策略失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    if (pill) pill.textContent = (res.medium_count || 0) ? `${res.medium_count} 项需关注` : ((res.low_count || 0) ? `提示 ${res.low_count} 项` : 'PowerShell 策略正常');
    if (summary) {
      const mark = (v) => (v === 1 ? '开' : (v === 0 ? '关' : '—'));
      const products = (res.products || []).map((p) => {
        const name = p.product === 'WindowsPowerShell' ? 'WinPS 5.1' : 'PS 7';
        return `${name}[脚本块:${mark(p.script_block_logging)} 模块:${mark(p.module_logging)} 转录:${mark(p.transcription)}]`;
      });
      const ep = res.execution_policy_effective
        ? `${res.execution_policy_effective}（来源：${res.execution_policy_source}）`
        : '未显式配置';
      summary.textContent = `${products.join(' · ')} · 执行策略：${ep} · 需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现 PowerShell 日志策略与执行策略弱配置风险线索</div>';
  }

  async function scanPowershellPolicy() {
    const pill = $('#suite-powershellpolicy-pill');
    const scanBtn = $('#suite-powershellpolicy-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderPowershellPolicy(await api('powershell_policy_scan'));
    } catch (error) {
      renderPowershellPolicy({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindPowershellPolicy() {
    $('#suite-powershellpolicy-scan')?.addEventListener('click', scanPowershellPolicy);
  }

  /* ------------------------------------------------------------ Defender 攻击面缩减体检 */
  function renderAttackSurface(res) {
    const pill = $('#suite-attacksurface-pill');
    const summary = $('#suite-attacksurface-summary');
    const list = $('#suite-attacksurface-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描攻击面缩减配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描攻击面缩减配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? `提示 ${res.low_count} 项` : '攻击面缩减配置正常');
    if (summary) {
      const val = (v) => (v === null || v === undefined ? '未配置' : (v === 0 ? '关闭(0)' : (v === 1 ? '阻止(1)' : (v === 2 ? '审核(2)' : String(v)))));
      const src = (s) => (s === 'policy' ? '策略' : (s === 'local' ? '本地' : '—'));
      summary.textContent = `受控文件夹访问：${val(res.cfa_effective)}（${src(res.cfa_source)}） · 网络保护：${val(res.network_protection_effective)}（${src(res.network_protection_source)}） · ASR 全局=${res.asr_global === null || res.asr_global === undefined ? '未配置' : res.asr_global}、规则 ${res.asr_rule_count || 0} 条（禁用 ${res.asr_disabled_count || 0}、仅审核 ${res.asr_audit_count || 0}） · 需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现 Defender 攻击面缩减配置风险线索</div>';
  }

  async function scanAttackSurface() {
    const pill = $('#suite-attacksurface-pill');
    const scanBtn = $('#suite-attacksurface-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderAttackSurface(await api('attack_surface_scan'));
    } catch (error) {
      renderAttackSurface({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindAttackSurface() {
    $('#suite-attacksurface-scan')?.addEventListener('click', scanAttackSurface);
  }

  /* ------------------------------------------------------------ Winlogon 登录链完整性体检 */
  function renderWinlogonIntegrity(res) {
    const pill = $('#suite-winlogonintegrity-pill');
    const summary = $('#suite-winlogonintegrity-summary');
    const list = $('#suite-winlogonintegrity-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 Winlogon 登录链失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 Winlogon 登录链失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : 'Winlogon 登录链正常';
    if (summary) {
      summary.textContent = `Shell=${res.shell || '未配置'} · Userinit=${res.userinit || '未配置'} · Notify 子键 ${res.notify_count || 0} 个 · 高关注 ${res.high_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现 Winlogon 登录链篡改线索</div>';
  }

  async function scanWinlogonIntegrity() {
    const pill = $('#suite-winlogonintegrity-pill');
    const scanBtn = $('#suite-winlogonintegrity-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderWinlogonIntegrity(await api('winlogon_integrity_scan'));
    } catch (error) {
      renderWinlogonIntegrity({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindWinlogonIntegrity() {
    $('#suite-winlogonintegrity-scan')?.addEventListener('click', scanWinlogonIntegrity);
  }

  /* ------------------------------------------------------------ SmartScreen 与 Web 内容信誉体检 */
  function renderSmartscreen(res) {
    const pill = $('#suite-smartscreen-pill');
    const summary = $('#suite-smartscreen-summary');
    const list = $('#suite-smartscreen-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 SmartScreen 配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 SmartScreen 配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? `提示 ${res.low_count} 项` : 'SmartScreen 配置正常');
    if (summary) {
      const state = (v) => ({ disabled: '已关闭', block: '阻止', warn: '仅警告', enabled: '已启用', unknown: '未配置/未知' }[v] || String(v || '未知'));
      const src = (s) => ({ policy: '策略', explorer: 'Explorer', apphost: 'AppHost' }[s] || '—');
      const flag = (v) => (v === null || v === undefined ? '未配置' : String(v));
      summary.textContent = `生效状态：${state(res.effective_state)}（${src(res.effective_source)}） · 策略 EnableSmartScreen=${flag(res.policy_enable_smartscreen)}、级别=${res.policy_shell_level || '未配置'} · Explorer=${res.explorer_smartscreen_enabled || '未配置'} · AppHost=${flag(res.apphost_enable_web_content_evaluation)} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现 SmartScreen 配置风险线索</div>';
  }

  async function scanSmartscreen() {
    const pill = $('#suite-smartscreen-pill');
    const scanBtn = $('#suite-smartscreen-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderSmartscreen(await api('smartscreen_scan'));
    } catch (error) {
      renderSmartscreen({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindSmartscreen() {
    $('#suite-smartscreen-scan')?.addEventListener('click', scanSmartscreen);
  }

  /* ------------------------------------------------------------ 名称解析安全体检 */
  function renderNameResolution(res) {
    const pill = $('#suite-nameresolution-pill');
    const summary = $('#suite-nameresolution-summary');
    const list = $('#suite-nameresolution-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描名称解析配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描名称解析配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? `提示 ${res.low_count} 项` : '名称解析配置正常');
    if (summary) {
      const st = (v) => ({ disabled: '已禁用', enabled: '已启用', invalid: '取值异常', not_configured: '未配置' }[v] || String(v || '未知'));
      summary.textContent = `LLMNR：${st(res.llmnr_state)} · mDNS：${st(res.mdns_state)} · NetBIOS 接口：显式启用 ${res.netbios_enabled_count || 0}、禁用 ${res.netbios_disabled_count || 0}、默认 ${res.netbios_default_count || 0} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现名称解析配置风险线索</div>';
  }

  async function scanNameResolution() {
    const pill = $('#suite-nameresolution-pill');
    const scanBtn = $('#suite-nameresolution-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderNameResolution(await api('name_resolution_scan'));
    } catch (error) {
      renderNameResolution({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindNameResolution() {
    $('#suite-nameresolution-scan')?.addEventListener('click', scanNameResolution);
  }

  /* ------------------------------------------------------------ 网络发现与 WebDAV 客户端服务体检 */
  function renderNetworkDiscovery(res) {
    const pill = $('#suite-networkdiscovery-pill');
    const summary = $('#suite-networkdiscovery-summary');
    const list = $('#suite-networkdiscovery-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描网络发现服务失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描网络发现服务失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? `提示 ${res.low_count} 项` : '网络发现服务正常');
    if (summary) {
      const st = (v) => ({ automatic: '自动', manual: '手动', disabled: '已禁用', absent: '未安装/未配置', unexpected: '异常取值', invalid: '非法值' }[v] || String(v || '未知'));
      const flag = (v) => (v === null || v === undefined ? '未配置' : String(v));
      summary.textContent = `WebClient：${st(res.webclient_state)}（Start=${flag(res.webclient_start)}） · SSDP=${flag(res.ssdpsrv_start)}、UPnP=${flag(res.upnphost_start)}、FDResPub=${flag(res.fdrespub_start)}、fdPHost=${flag(res.fdphost_start)} · 自动发现服务 ${res.discovery_auto_count || 0} 个 · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现网络发现服务风险线索</div>';
  }

  async function scanNetworkDiscovery() {
    const pill = $('#suite-networkdiscovery-pill');
    const scanBtn = $('#suite-networkdiscovery-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderNetworkDiscovery(await api('network_discovery_scan'));
    } catch (error) {
      renderNetworkDiscovery({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindNetworkDiscovery() {
    $('#suite-networkdiscovery-scan')?.addEventListener('click', scanNetworkDiscovery);
  }

  /* ------------------------------------------------------------ IFEO 与 SilentProcessExit 劫持配置体检 */
  function renderIfeoSecurity(res) {
    const pill = $('#suite-ifeosecurity-pill');
    const summary = $('#suite-ifeosecurity-summary');
    const list = $('#suite-ifeosecurity-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描 IFEO 配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描 IFEO 配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? `提示 ${res.low_count} 项` : 'IFEO 配置正常');
    if (summary) {
      summary.textContent = `已配置映像 ${res.entry_count || 0} 个（Debugger ${res.debugger_count || 0}、VerifierDlls ${res.verifier_dll_count || 0}、SilentProcessExit ${res.silent_exit_count || 0}） · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现 IFEO 劫持配置风险线索</div>';
  }

  async function scanIfeoSecurity() {
    const pill = $('#suite-ifeosecurity-pill');
    const scanBtn = $('#suite-ifeosecurity-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderIfeoSecurity(await api('ifeo_security_scan'));
    } catch (error) {
      renderIfeoSecurity({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindIfeoSecurity() {
    $('#suite-ifeosecurity-scan')?.addEventListener('click', scanIfeoSecurity);
  }

  /* ------------------------------------------------------------ WinINET 代理与 PAC 自动配置体检 */
  function renderProxySecurity(res) {
    const pill = $('#suite-proxysecurity-pill');
    const summary = $('#suite-proxysecurity-summary');
    const list = $('#suite-proxysecurity-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描代理与 PAC 配置失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描代理与 PAC 配置失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? `提示 ${res.low_count} 项` : '代理与 PAC 配置正常');
    if (summary) {
      const src = (v) => ({ policy_hklm: 'HKLM 组策略', policy_hkcu: 'HKCU 组策略', user: '用户级', machine: '机器级' }[v] || String(v || '未配置'));
      const enabled = res.proxy_enable === null || res.proxy_enable === undefined ? '未配置' : String(res.proxy_enable);
      summary.textContent = `ProxyEnable：${enabled} · PAC：${res.auto_config_url || '未配置'}（来源：${src(res.auto_config_url_source)}） · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现代理与 PAC 配置风险线索</div>';
  }

  async function scanProxySecurity() {
    const pill = $('#suite-proxysecurity-pill');
    const scanBtn = $('#suite-proxysecurity-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderProxySecurity(await api('proxy_security_scan'));
    } catch (error) {
      renderProxySecurity({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindProxySecurity() {
    $('#suite-proxysecurity-scan')?.addEventListener('click', scanProxySecurity);
  }

  /* ------------------------------------------------------------ Windows 脚本宿主与脚本文件关联体检 */
  function renderScriptHost(res) {
    const pill = $('#suite-scripthost-pill');
    const summary = $('#suite-scripthost-summary');
    const list = $('#suite-scripthost-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描脚本宿主关联失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描脚本宿主关联失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? `提示 ${res.low_count} 项` : '脚本宿主配置正常');
    if (summary) {
      summary.textContent = `已识别脚本扩展名 ${res.extension_count || 0} 个（命令 ${res.command_count || 0} 个、用户级覆盖 ${res.user_override_count || 0} 个） · WSH ${res.wsh_disabled ? '已禁用' : '未禁用'} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现脚本宿主与文件关联风险线索</div>';
  }

  async function scanScriptHost() {
    const pill = $('#suite-scripthost-pill');
    const scanBtn = $('#suite-scripthost-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderScriptHost(await api('script_host_scan'));
    } catch (error) {
      renderScriptHost({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindScriptHost() {
    $('#suite-scripthost-scan')?.addEventListener('click', scanScriptHost);
  }

  /* ------------------------------------------------------------ 自动播放与自动运行策略体检 */
  function renderAutorunPolicy(res) {
    const pill = $('#suite-autorunpolicy-pill');
    const summary = $('#suite-autorunpolicy-summary');
    const list = $('#suite-autorunpolicy-list');
    if (!list) return;
    if (!res || res.ok === false) {
      if (pill) pill.textContent = '扫描失败';
      if (summary) summary.textContent = (res && res.error) || '扫描自动播放策略失败';
      list.innerHTML = `<div class="enh-empty">${esc((res && res.error) || '扫描自动播放策略失败')}</div>`;
      return;
    }
    const findings = res.findings || [];
    const need = (res.high_count || 0) + (res.medium_count || 0);
    if (pill) pill.textContent = need ? `${need} 项需关注` : ((res.low_count || 0) ? `提示 ${res.low_count} 项` : '自动播放策略正常');
    if (summary) {
      const fmt = (v) => (v === null || v === undefined ? '未配置' : String(v));
      summary.textContent = `NoAutorun：${fmt(res.no_autorun)} · NoDriveTypeAutoRun：${fmt(res.no_drive_type_autorun)} · 可移动介质自动运行：${res.autorun_removable_disabled ? '已禁用' : '未禁用'} · 自动播放加固：${res.autoplay_policy_disabled ? '已配置' : '未配置'} · 高关注 ${res.high_count || 0} 项、需关注 ${res.medium_count || 0} 项、提示 ${res.low_count || 0} 项。`;
    }
    const rows = [];
    (res.warnings || []).slice(0, 5).forEach((w) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">读取提示 <span class="enh-chip">注意</span></div><div class="enh-row-sub">${esc(w)}</div></div></div>`);
    });
    findings.slice(0, 15).forEach((f) => {
      rows.push(`<div class="enh-row"><div class="enh-row-main"><div class="enh-row-title">${esc(f.title || '')} <span class="enh-chip">${esc(f.severity_label || f.severity || '')}</span></div>` +
        `<div class="enh-row-sub">${esc(f.detail || '')}${f.advice ? ' 建议：' + esc(f.advice) : ''}</div></div></div>`);
    });
    list.innerHTML = rows.join('') || '<div class="enh-empty">未发现自动播放与自动运行策略风险线索</div>';
  }

  async function scanAutorunPolicy() {
    const pill = $('#suite-autorunpolicy-pill');
    const scanBtn = $('#suite-autorunpolicy-scan');
    if (pill) pill.textContent = '扫描中…';
    if (scanBtn) scanBtn.disabled = true;
    try {
      renderAutorunPolicy(await api('autorun_policy_scan'));
    } catch (error) {
      renderAutorunPolicy({ ok: false, error: (error && error.message) || String(error) });
    }
    if (scanBtn) scanBtn.disabled = false;
  }

  function bindAutorunPolicy() {
    $('#suite-autorunpolicy-scan')?.addEventListener('click', scanAutorunPolicy);
  }

  /* ------------------------------------------------------------ 总刷新/入口 */
  async function refreshAll() {
    const status = await api('security_center_status', true);
    if (status && status.ok) {
      currentSuite = status;
      renderScenario(status.scenario || {});
      renderNotifications(status.notifications ? await refreshNotifications() : null);
      renderPrivacy(status.privacy || {});
      renderUrlWhitelist(status.url_guard_whitelist || []);
      const mailClients = (status.mail && status.mail.clients) || [];
      const mc = $('#suite-mail-clients');
      if (mc) mc.textContent = '支持的邮件客户端：' + (mailClients.map((c) => `${c.name}${c.detected ? '（已检测到）' : ''}`).join('、') || '—');
    }
    await Promise.all([refreshVault(), refreshUnlockerTemp(), refreshMailQuarantine(), loadShredHistory(), refreshPopupRules()]);
  }

  function bindOnce() {
    if (bound) return;
    bound = true;
    bindScenario();
    bindVault();
    bindUnlocker();
    bindNotifications();
    bindUrl();
    bindPrivacy();
    bindMail();
    bindRightclick();
    bindNetworkDoctor();
    bindShred();
    bindSystemRepair();
    bindPopup();
    bindLeftover();
    bindPortExposure();
    bindCrashDoctor();
    bindJunk();
    bindPathEnv();
    bindCertHealth();
    bindDiskHealth();
    bindFirewallAudit();
    bindClockSync();
    bindPlatformSecurity();
    bindUsbStorage();
    bindLocalAccounts();
    bindConnections();
    bindEventLog();
    bindTlsSecurity();
    bindPrintSecurity();
    bindRecoveryReadiness();
    bindWifiSecurity();
    bindInstallerUpdate();
    bindExploitMitigation();
    bindDefenderAudit();
    bindRdpSecurity();
    bindOfficeMacro();
    bindCredentialSecurity();
    bindAppControl();
    bindUacSecurity();
    bindSmbProtocol();
    bindFirewallProfile();
    bindRemoteAccess();
    bindNetlogonLdap();
    bindPowershellPolicy();
    bindAttackSurface();
    bindWinlogonIntegrity();
    bindSmartscreen();
    bindNameResolution();
    bindNetworkDiscovery();
    bindIfeoSecurity();
    bindProxySecurity();
    bindScriptHost();
    bindAutorunPolicy();
  }

  window.DreamAVSecuritySuite = {
    async open() {
      bindOnce();
      await refreshAll();
    },
    refresh: refreshAll,
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bindOnce);
  else bindOnce();
})();
