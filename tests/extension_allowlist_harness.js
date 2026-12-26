/* Node 离线夹具：加载真实 MV3 service-worker，验证白名单 DNR 同步与导航行为。 */
'use strict';
const assert = require('node:assert').strict;
const fs = require('node:fs');
const vm = require('node:vm');

const source = fs.readFileSync(process.argv[2], 'utf8');
let now = 1_000_000;
class FakeDate extends Date {
  static now() { return now; }
}
const storage = {};
let dynamicRules = [];
const tabUpdates = [];
let installedListener;
let startupListener;
let messageListener;
let navigationListener;
let allowResponse = { ok: true, patterns: [] };
let lookup = {};

function json(payload) {
  return { ok: true, status: 200, json: async () => payload };
}

const chrome = {
  storage: {
    local: {
      get: async (key) => (key ? { [key]: storage[key] } : { ...storage }),
      set: async (values) => Object.assign(storage, values),
    },
  },
  declarativeNetRequest: {
    getDynamicRules: async () => dynamicRules.map((rule) => JSON.parse(JSON.stringify(rule))),
    updateDynamicRules: async ({ removeRuleIds = [], addRules = [] }) => {
      const removed = new Set(removeRuleIds);
      dynamicRules = dynamicRules.filter((rule) => !removed.has(rule.id))
        .concat(addRules.map((rule) => JSON.parse(JSON.stringify(rule))));
    },
  },
  runtime: {
    onInstalled: { addListener: (fn) => { installedListener = fn; } },
    onStartup: { addListener: (fn) => { startupListener = fn; } },
    onMessage: { addListener: (fn) => { messageListener = fn; } },
    getURL: (path) => `chrome-extension://test/${path}`,
  },
  webNavigation: { onBeforeNavigate: { addListener: (fn) => { navigationListener = fn; } } },
  tabs: { update: async (tabId, value) => { tabUpdates.push({ tabId, ...value }); } },
};
const fetchCalls = [];
const context = {
  chrome,
  URL,
  AbortController,
  Date: FakeDate,
  console,
  setTimeout,
  clearTimeout,
  fetch: async (url) => {
    fetchCalls.push(String(url));
    if (String(url).endsWith('/api/url_allowlist')) return json(allowResponse);
    if (String(url).startsWith('http://127.0.0.1:17890/api/url_lookup?domain=')) {
      const domain = decodeURIComponent(String(url).split('domain=')[1]);
      return json(lookup[domain] || { ok: true, found: false });
    }
    if (String(url).endsWith('/health')) return json({ ok: true });
    throw new Error(`unexpected fetch: ${url}`);
  },
};
vm.createContext(context);
vm.runInContext(source, context, { filename: 'service-worker.js' });

function send(message) {
  return new Promise((resolve, reject) => {
    let answered = false;
    const returned = messageListener(message, {}, (value) => { answered = true; resolve(value); });
    if (returned !== true && !answered) resolve(undefined);
    setTimeout(() => { if (!answered) reject(new Error(`message not answered: ${message.type}`)); }, 1000);
  }).then((value) => {
    if (value && value.error) throw new Error(value.error);
    return value;
  });
}

function wait(ms = 40) { return new Promise((resolve) => setTimeout(resolve, ms)); }

(async () => {
  assert.equal(typeof installedListener, 'function');
  assert.equal(typeof navigationListener, 'function');
  await installedListener();
  // 启用本地查询会立刻拉取白名单并生成高优先级 DNR allow 规则。
  allowResponse = { ok: true, patterns: ['*.dp.cleanip.io', 'example.com'] };
  await send({ type: 'bridge_config', config: { enabled: true, url: 'http://127.0.0.1:17890' } });
  let allows = dynamicRules.filter((rule) => rule.id >= 6000 && rule.id <= 6999);
  assert.deepEqual(allows.map((rule) => rule.condition.requestDomains[0]).sort(),
    ['dp.cleanip.io', 'example.com']);
  assert.ok(allows.every((rule) => rule.action.type === 'allow' && rule.priority === 2));

  // 本地仍可保存屏蔽域名（不超过 5000 时 DNR redirect）；allow 规则保留且优先级更高。
  await send({ type: 'add', domain: 'f10.7899.dp.cleanip.io' });
  const redirects = dynamicRules.filter((rule) => rule.id >= 1000 && rule.id <= 5999);
  assert.equal(redirects.length, 1);
  assert.equal(redirects[0].action.type, 'redirect');
  assertsAllowRulesUnchanged();
  function assertsAllowRulesUnchanged() {
    allows = dynamicRules.filter((rule) => rule.id >= 6000 && rule.id <= 6999);
    assert.equal(allows.length, 2);
  }

  // 导航到随机前缀子域：服务端返回 allowed；不能跳到告警页。
  lookup['f10.x.dp.cleanip.io'] = { ok: true, found: false, allowed: true };
  navigationListener({ url: 'https://f10.x.dp.cleanip.io/path', frameId: 0, tabId: 5 });
  await wait();
  assert.equal(tabUpdates.length, 0);

  // 改白名单后（下一个同步周期）旧规则被移除，旧域名重新按黑名单拦截。
  now += 20_000;
  allowResponse = { ok: true, patterns: ['*.partner.example.net'] };
  lookup['f10.x.dp.cleanip.io'] = { ok: true, found: true, allowed: false };
  lookup['x.partner.example.net'] = { ok: true, found: false, allowed: true };
  navigationListener({ url: 'https://f10.x.dp.cleanip.io/path', frameId: 0, tabId: 5 });
  await wait();
  allows = dynamicRules.filter((rule) => rule.id >= 6000 && rule.id <= 6999);
  assert.deepEqual(allows.map((rule) => rule.condition.requestDomains[0]), ['partner.example.net']);
  assert.equal(tabUpdates.length, 1);
  assert.match(tabUpdates[0].url, /blocked\.html\?domain=f10\.x\.dp\.cleanip\.io/);

  // 新白名单子域被允许，不跳转。
  now += 1000;
  navigationListener({ url: 'https://x.partner.example.net/', frameId: 0, tabId: 6 });
  await wait();
  assert.equal(tabUpdates.length, 1);

  // 当前查询桥不可达时不能清掉上次有效的 allow 规则。
  const offlineFetch = context.fetch;
  context.fetch = async () => { throw new Error('offline'); };
  now += 20_000;
  await send({ type: 'bridge_config', config: { enabled: true, url: 'http://127.0.0.1:17890' } });
  allows = dynamicRules.filter((rule) => rule.id >= 6000 && rule.id <= 6999);
  assert.equal(allows.length, 1);
  context.fetch = offlineFetch;

  // 关闭本地查询会移除 allow 规则（静态黑名单仍保留）；不能留下永久本地豁免。
  await send({ type: 'bridge_config', config: { enabled: false, url: 'http://127.0.0.1:17890' } });
  assert.equal(dynamicRules.filter((rule) => rule.id >= 6000 && rule.id <= 6999).length, 0);
  assert.equal(dynamicRules.filter((rule) => rule.id >= 1000 && rule.id <= 5999).length, 1);
  assert.ok(fetchCalls.some((url) => url.endsWith('/api/url_allowlist')));
  // 测试中不触发真实网络。
  process.stdout.write('extension-allowlist-runtime-ok\n');
})().catch((error) => {
  console.error(error && error.stack ? error.stack : error);
  process.exitCode = 1;
});
