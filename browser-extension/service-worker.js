const RULE_ID_BASE = 1000;
const RULE_ID_MIN = 1000;
const RULE_ID_LIMIT = 5999;
const ALLOW_ID_BASE = 6000;
const ALLOW_ID_LIMIT = 6999;
const MAX_ALLOW_RULES = ALLOW_ID_LIMIT - ALLOW_ID_BASE + 1;
const STORAGE_KEY = "blockedDomains";

function normalizeDomain(input) {
  const value = input.trim().replace(/^\*\./, "").replace(/\.$/, "").toLowerCase();
  if (!value || value.length > 253 || value.includes("/") || value.includes(":")) {
    throw new Error("请输入不带协议、端口或路径的域名。");
  }
  const labels = value.split(".");
  const fileSuffixes = new Set([
    "txt", "exe", "dll", "sys", "bin", "dat", "db", "json", "xml", "csv",
    "log", "ini", "cfg", "zip", "7z", "rar", "cab", "msi", "py", "js",
    "doc", "docx", "xls", "xlsx", "pdf", "png", "jpg", "jpeg", "gif", "mp4"
  ]);
  if (labels.length < 2 || fileSuffixes.has(labels[labels.length - 1]) ||
      labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new Error("域名格式无效。");
  }
  return value;
}

function ruleForDomain(domain, id) {
  return {
    id,
    priority: 1,
    action: {
      type: "redirect",
      redirect: { extensionPath: "/blocked.html" }
    },
    condition: {
      requestDomains: [domain],
      resourceTypes: ["main_frame"]
    }
  };
}

async function getDomains() {
  const stored = await chrome.storage.local.get(STORAGE_KEY);
  return Array.isArray(stored[STORAGE_KEY]) ? stored[STORAGE_KEY] : [];
}

async function syncRules(domains) {
  const oldRules = await chrome.declarativeNetRequest.getDynamicRules();
  const ownedRules = oldRules.filter((rule) => rule.id >= RULE_ID_MIN && rule.id <= RULE_ID_LIMIT);
  const rules = domains.map((domain, index) => ruleForDomain(domain, RULE_ID_BASE + index));
  if (rules.some((rule) => rule.id > RULE_ID_LIMIT)) {
    throw new Error("域名规则数量已达上限。");
  }
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: ownedRules.map((rule) => rule.id),
    addRules: rules
  });
}

// 本地 DreamAV 白名单同步为更高优先级的 DNR allow 规则；requestDomains
// 同时覆盖该域与其子域，因此 *.dp.cleanip.io 能覆盖随机前缀 URL。
function ruleForAllowDomain(domain, id) {
  return {
    id,
    priority: 2,
    action: { type: "allow" },
    condition: {
      requestDomains: [domain],
      resourceTypes: ["main_frame"]
    }
  };
}

async function syncAllowPatterns(patterns) {
  const domains = [];
  for (const raw of Array.isArray(patterns) ? patterns : []) {
    try {
      const domain = normalizeDomain(String(raw || ""));
      if (domain && !domains.includes(domain)) domains.push(domain);
    } catch {
      // 服务端已校验；对单条异常容错，不阻断其它白名单。
    }
    if (domains.length >= MAX_ALLOW_RULES) break;
  }
  const oldRules = await chrome.declarativeNetRequest.getDynamicRules();
  const ownedRules = oldRules.filter((rule) => rule.id >= ALLOW_ID_BASE && rule.id <= ALLOW_ID_LIMIT);
  const rules = domains.map((domain, index) => ruleForAllowDomain(domain, ALLOW_ID_BASE + index));
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: ownedRules.map((rule) => rule.id),
    addRules: rules
  });
  return domains;
}

async function addDomain(input) {
  const domain = normalizeDomain(input);
  const domains = await getDomains();
  if (domains.includes(domain)) {
    return { domains };
  }
  if (domains.length >= RULE_ID_LIMIT - RULE_ID_BASE + 1) {
    throw new Error("域名规则数量已达上限。");
  }

  const updated = [...domains, domain].sort();
  await syncRules(updated);
  await chrome.storage.local.set({ [STORAGE_KEY]: updated });
  return { domains: updated };
}

async function removeDomain(input) {
  const domain = normalizeDomain(input);
  const domains = await getDomains();
  const updated = domains.filter((item) => item !== domain);
  await syncRules(updated);
  await chrome.storage.local.set({ [STORAGE_KEY]: updated });
  return { domains: updated };
}

const MAX_DOMAINS = RULE_ID_LIMIT - RULE_ID_BASE + 1;

async function importDomains(rawDomains, { replace = false } = {}) {
  const incoming = [];
  for (const raw of Array.isArray(rawDomains) ? rawDomains : []) {
    try {
      const domain = normalizeDomain(String(raw || ""));
      if (domain && !incoming.includes(domain)) incoming.push(domain);
    } catch {
      // 单条格式不合法不阻断整个导入
    }
    if (incoming.length >= MAX_DOMAINS) break;
  }
  if (!incoming.length) throw new Error("文件里没有有效域名。");
  const existing = replace ? [] : await getDomains();
  const updated = [...new Set([...existing, ...incoming])].sort();
  if (updated.length > MAX_DOMAINS) {
    throw new Error(`导入后超过 ${MAX_DOMAINS} 条动态规则上限，请分批导入或先清空。`);
  }
  await syncRules(updated);
  await chrome.storage.local.set({ [STORAGE_KEY]: updated });
  return { domains: updated, imported: incoming.length, total: updated.length };
}

const BRIDGE_KEY = "localBridge";
const BRIDGE_DEFAULT = "http://127.0.0.1:17890";
const bridgeCache = new Map();
const ALLOW_SYNC_TTL_MS = 15000;
let allowSyncAt = 0;
let allowSyncPromise = null;

async function refreshAllowPatterns(config, force = false) {
  if (!config?.enabled) return [];
  if (!force && Date.now() - allowSyncAt < ALLOW_SYNC_TTL_MS) return [];
  if (allowSyncPromise) return allowSyncPromise;
  allowSyncPromise = (async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1800);
    try {
      const response = await fetch(`${config.url}/api/url_allowlist`, {
        cache: "no-store", signal: controller.signal
      });
      if (!response.ok) return [];
      const data = await response.json().catch(() => null);
      if (!data || !data.ok || !Array.isArray(data.patterns || data.domains)) return [];
      const patterns = Array.isArray(data.patterns) ? data.patterns : data.domains;
      const synced = await syncAllowPatterns(patterns);
      allowSyncAt = Date.now();
      return synced;
    } catch {
      // DreamAV 未运行/暂时离线时保留上次有效的 allow 规则；导航仍会实时查询。
      return [];
    } finally {
      clearTimeout(timer);
      allowSyncPromise = null;
    }
  })();
  return allowSyncPromise;
}

async function getBridgeConfig() {
  const stored = await chrome.storage.local.get(BRIDGE_KEY);
  const value = stored[BRIDGE_KEY] || {};
  return {
    enabled: Boolean(value.enabled),
    url: String(value.url || BRIDGE_DEFAULT).replace(/\/+$/, "")
  };
}

async function setBridgeConfig(config) {
  const value = {
    enabled: Boolean(config.enabled),
    url: String(config.url || BRIDGE_DEFAULT).replace(/\/+$/, "")
  };
  await chrome.storage.local.set({ [BRIDGE_KEY]: value });
  if (value.enabled) {
    await refreshAllowPatterns(value, true);
  } else {
    await syncAllowPatterns([]);
    allowSyncAt = 0;
  }
  return value;
}

function domainFromUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (!/^https?:$/.test(parsed.protocol)) return "";
    const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
    if (!host.includes(".") || host === "localhost") return "";
    return host;
  } catch {
    return "";
  }
}

async function lookupLocalBridge(domain, config) {
  const now = Date.now();
  const cached = bridgeCache.get(domain);
  const ttl = cached ? (cached.allowed ? 5000 : cached.found ? 600000 : 60000) : 0;
  if (cached && now - cached.at < ttl) {
    return { found: cached.found, allowed: Boolean(cached.allowed) };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1500);
  try {
    const response = await fetch(
      `${config.url}/api/url_lookup?domain=${encodeURIComponent(domain)}`,
      { cache: "no-store", signal: controller.signal }
    );
    if (!response.ok) return { found: false, allowed: false };
    const data = await response.json();
    const found = Boolean(data && data.ok && data.found) && !Boolean(data && data.allowed);
    const allowed = Boolean(data && data.ok && data.allowed);
    bridgeCache.set(domain, { found, allowed, at: now });
    while (bridgeCache.size > 1200) {
      bridgeCache.delete(bridgeCache.keys().next().value);
    }
    return { found, allowed };
  } catch {
    return { found: false, allowed: false };
  } finally {
    clearTimeout(timer);
  }
}

async function handleBridgeNavigation(details) {
  if (!details || details.frameId !== 0 || details.tabId < 0) return;
  if (!/^https?:/i.test(details.url || "")) return;
  const config = await getBridgeConfig();
  if (!config.enabled) return;
  const domain = domainFromUrl(details.url);
  if (!domain) return;
  await refreshAllowPatterns(config);
  const lookup = await lookupLocalBridge(domain, config);
  if (lookup.allowed) return;
  if (lookup.found) {
    try {
      await chrome.tabs.update(details.tabId, {
        url: chrome.runtime.getURL(`blocked.html?domain=${encodeURIComponent(domain)}`)
      });
    } catch {
      // tab 已关闭或没有权限；下一层 DNR 规则仍然有效。
    }
  }
}

if (chrome.webNavigation?.onBeforeNavigate) {
  chrome.webNavigation.onBeforeNavigate.addListener((details) => {
    void handleBridgeNavigation(details);
  });
}

chrome.runtime.onInstalled.addListener(async () => {
  await syncRules(await getDomains());
  const current = await chrome.storage.local.get(BRIDGE_KEY);
  if (!current[BRIDGE_KEY]) {
    await setBridgeConfig({ enabled: false, url: BRIDGE_DEFAULT });
  } else if (current[BRIDGE_KEY].enabled) {
    await refreshAllowPatterns(current[BRIDGE_KEY], true);
  }
});

if (chrome.runtime.onStartup?.addListener) {
  chrome.runtime.onStartup.addListener(async () => {
    const config = await getBridgeConfig();
    if (config.enabled) await refreshAllowPatterns(config, true);
  });
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "bridge_config") {
    setBridgeConfig(message.config || {}).then(sendResponse)
      .catch((error) => sendResponse({ error: error.message }));
    return true;
  }
  if (message?.type === "bridge_status") {
    getBridgeConfig()
      .then(async (config) => {
        if (!config.enabled) return { enabled: false, online: false, url: config.url };
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 1800);
        try {
          const response = await fetch(`${config.url}/health`, {
            cache: "no-store", signal: controller.signal
          });
          const data = await response.json().catch(() => ({}));
          return { enabled: true, online: Boolean(response.ok && data.ok), url: config.url };
        } catch {
          return { enabled: true, online: false, url: config.url };
        } finally {
          clearTimeout(timer);
        }
      })
      .then(sendResponse)
      .catch((error) => sendResponse({ error: error.message }));
    return true;
  }
  const operation = message?.type === "add" ? addDomain(message.domain)
    : message?.type === "remove" ? removeDomain(message.domain)
      : message?.type === "import" ? importDomains(message.domains, { replace: Boolean(message.replace) })
        : message?.type === "list" ? getDomains().then((domains) => ({ domains }))
          : null;
  if (!operation) {
    return false;
  }
  operation.then(sendResponse).catch((error) => sendResponse({ error: error.message }));
  return true;
});
