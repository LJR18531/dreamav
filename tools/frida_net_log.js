// sp61 动态分析：只读观测 WinINET 调用，不修改程序行为。
// 用法（隔离 VM、断网快照）：
//   1) pip install frida-tools
//   2) frida -f D:\SP61\sp61.exe -l tools\frida_net_log.js --no-pause
// 目的：拿到运行时拼接的登录 URL、请求头、响应长度；不 patch 任何东西。
const log = (m) => console.log("[net] " + m);

function hexptr(p) { try { return p.toString(); } catch (e) { return "?"; } }

function hookUrl() {
  const p = Module.findExportByName("wininet.dll", "InternetOpenUrlA");
  if (!p) return log("wininet!InternetOpenUrlA 未找到（可能还没加载）");
  Interceptor.attach(p, {
    onEnter(args) {
      try { log("URL = " + args[1].readUtf8String()); } catch (e) { log("URL 读取失败 " + e); }
    },
    onLeave(ret) { log("InternetOpenUrlA -> " + hexptr(ret)); },
  });
  log("已 hook InternetOpenUrlA");
}

function hookSimple(name) {
  const p = Module.findExportByName("wininet.dll", name);
  if (!p) return;
  Interceptor.attach(p, {
    onEnter(args) { log(`${name} args=${args[0]} ${args[1]} ${args[2]}`); },
    onLeave(ret) { log(`${name} -> ${hexptr(ret)}`); },
  });
}

function hookReadFile() {
  const p = Module.findExportByName("wininet.dll", "InternetReadFile");
  if (!p) return;
  Interceptor.attach(p, {
    onEnter(args) { this.buf = args[1]; this.size = args[3]; },
    onLeave(ret) {
      try {
        const n = this.size.readU32();
        if (n > 0 && n < 65536) {
          const body = this.buf.readUtf8String(Math.min(n, 2048));
          if (body) log("响应片段: " + body.replace(/[\r\n]+/g, " ").slice(0, 400));
        }
      } catch (e) {}
      log("InternetReadFile -> " + ret);
    },
  });
}

// WININET 是运行时 LoadLibrary 的，等它出现再挂
const loadLib = Module.findExportByName("kernel32.dll", "LoadLibraryA");
if (loadLib) {
  Interceptor.attach(loadLib, {
    onEnter(args) {
      try {
        const s = args[0].readUtf8String();
        if (s && s.toLowerCase().indexOf("wininet") >= 0) {
          log("检测到 LoadLibrary(" + s + ")，延迟挂载 hooks");
          setTimeout(() => { hookUrl(); hookSimple("InternetOpenA"); hookReadFile(); }, 50);
        }
      } catch (e) {}
    },
  });
}
if (Module.findExportByName("wininet.dll", "InternetOpenA")) hookUrl();
log("frida_net_log 已加载（只读观测）");
