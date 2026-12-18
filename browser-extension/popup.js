const form = document.querySelector("#add-form");
const input = document.querySelector("#domain");
const list = document.querySelector("#domains");
const status = document.querySelector("#status");
const importFileInput = document.querySelector("#import-file");
const bridgeEnabled = document.querySelector("#bridge-enabled");
const bridgeUrl = document.querySelector("#bridge-url");
const bridgeTest = document.querySelector("#bridge-test");
const BRIDGE_KEY = "localBridge";
const BRIDGE_DEFAULT = "http://127.0.0.1:17890";

function bridgeOrigins(url) {
  const origins = [
    "http://*/*", "https://*/*",
    "http://127.0.0.1:17890/*", "http://localhost:17890/*"
  ];
  try {
    const parsed = new URL(url);
    if (parsed.origin && !origins.includes(`${parsed.origin}/*`)) {
      origins.push(`${parsed.origin}/*`);
    }
  } catch {
    // 地址无效时只请求默认回环权限；测试会给出错误。
  }
  return origins;
}

async function loadBridge() {
  const stored = await chrome.storage.local.get(BRIDGE_KEY);
  const config = stored[BRIDGE_KEY] || { enabled: false, url: BRIDGE_DEFAULT };
  bridgeEnabled.checked = Boolean(config.enabled);
  bridgeUrl.value = config.url || BRIDGE_DEFAULT;
}

async function saveBridge() {
  const url = bridgeUrl.value.trim().replace(/\/+$/, "") || BRIDGE_DEFAULT;
  if (bridgeEnabled.checked) {
    let granted = false;
    try {
      granted = await chrome.permissions.request({ origins: bridgeOrigins(url) });
    } catch {
      granted = false;
    }
    if (!granted) {
      bridgeEnabled.checked = false;
      status.textContent = "未授予本地查询所需权限，实时查询未开启。";
      return;
    }
  }
  const config = { enabled: bridgeEnabled.checked, url };
  const result = await chrome.runtime.sendMessage({ type: "bridge_config", config });
  if (result?.error) {
    status.textContent = result.error;
    return;
  }
  bridgeUrl.value = result.url || url;
  status.textContent = result.enabled
    ? "本地实时查询已开启；使用前请确认 DreamAV 正在运行。"
    : "本地实时查询已关闭。";
}

async function testBridge() {
  status.textContent = "正在测试本地查询…";
  const result = await chrome.runtime.sendMessage({ type: "bridge_status" });
  if (result?.error) {
    status.textContent = result.error;
  } else if (!result.enabled) {
    status.textContent = "先开启本地实时查询。";
  } else if (result.online) {
    status.textContent = `本地查询在线：${result.url}`;
  } else {
    status.textContent = "无法连接 DreamAV；请确认主程序正在运行且 17890 端口未被占用。";
  }
}

async function send(type, domain) {
  const result = await chrome.runtime.sendMessage({ type, domain });
  if (result?.error) {
    throw new Error(result.error);
  }
  return result;
}

function candidateDomains(text) {
  const out = [];
  const seen = new Set();
  const matches = String(text || "").match(
    /https?:\/\/[^\s"'<>]+|(?:[a-z0-9-]+\.)+[a-z]{2,63}/gi
  ) || [];
  for (const raw of matches) {
    let value = raw;
    try {
      if (value.includes("://")) value = new URL(value).hostname;
    } catch {
      continue;
    }
    value = value.replace(/^\*\./, "").replace(/\.$/, "").toLowerCase();
    if (!value.includes(".") || value.split(".").some((label) => !label)) continue;
    if (seen.has(value)) continue;
    seen.add(value);
    out.push(value);
    if (out.length >= 5000) break;
  }
  return out;
}

async function importFile(file) {
  status.textContent = "";
  if (!file) return;
  try {
    if (file.size > 20 * 1024 * 1024) throw new Error("文件超过 20MB，请只导出网址规则。");
    // 先请求权限，保留用户手势；读完文件再请求在 Chromium 里可能被拒绝。
    const granted = await chrome.permissions.request({
      origins: ["http://*/*", "https://*/*"]
    });
    if (!granted) throw new Error("未授予批量拦截所需的站点访问权限，未导入。");
    const text = await file.text();
    const domains = candidateDomains(text);
    if (!domains.length) throw new Error("文件里没有有效域名。");
    const result = await chrome.runtime.sendMessage({ type: "import", domains });
    if (result?.error) throw new Error(result.error);
    render(result.domains);
    status.textContent = `已导入 ${result.imported} 个域名，共 ${result.total} 条。`;
  } catch (error) {
    status.textContent = error.message;
  }
}

function render(domains) {
  list.replaceChildren();
  for (const domain of domains) {
    const item = document.createElement("li");
    const label = document.createElement("span");
    const remove = document.createElement("button");
    label.textContent = domain;
    remove.type = "button";
    remove.textContent = "移除";
    remove.setAttribute("aria-label", `移除 ${domain}`);
    remove.addEventListener("click", async () => {
      status.textContent = "";
      try {
        const result = await send("remove", domain);
        render(result.domains);
      } catch (error) {
        status.textContent = error.message;
      }
    });
    item.append(label, remove);
    list.append(item);
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  status.textContent = "";
  try {
    const value = input.value.trim().replace(/^\*\./, "").replace(/\.$/, "").toLowerCase();
    const labels = value.split(".");
    if (value.length > 253 || labels.length < 2 || labels.some((label) =>
      !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
      throw new Error("请输入有效域名，不含协议、端口或路径。");
    }
    const granted = await chrome.permissions.request({
      origins: [`https://*.${value}/*`, `http://*.${value}/*`]
    });
    if (!granted) {
      throw new Error("未授予站点访问权限，规则未添加。");
    }
    const result = await send("add", value);
    render(result.domains);
    input.value = "";
  } catch (error) {
    status.textContent = error.message;
  }
});

importFileInput?.addEventListener("change", async (event) => {
  const file = event.target.files && event.target.files[0];
  event.target.value = "";
  await importFile(file);
});

bridgeEnabled?.addEventListener("change", () => {
  void saveBridge().catch((error) => { status.textContent = error.message; });
});
bridgeUrl?.addEventListener("change", () => {
  void saveBridge().catch((error) => { status.textContent = error.message; });
});
bridgeTest?.addEventListener("click", () => {
  void testBridge();
});

Promise.all([loadBridge(), send("list").then((result) => render(result.domains))])
  .catch((error) => {
    status.textContent = error.message;
  });
