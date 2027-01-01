# 下载器型安装包线索（补「内层清白 → clean」口子）

## 为什么需要

§6.7 的策略是「安装包完整拆开、内层 PE/脚本都干净 → 外壳结构分不定罪 → clean」。
这会把**纯下载器型恶意安装包**放过：内层本来只有一个 stub，恶意载荷安装时才从网络拉。

## 规则（`dreamav/scan/downloader.py`）

只在「安装包已完整拆开 + 内层无恶意 + 无脚本命中」之后调用，**只升到 suspicious**。

**直接跳过的对象**（防误报）：
1. 有有效 Authenticode 签名（`signature.status == ok`）的安装包；
2. 版本信息公司名是 Microsoft/Google/Mozilla/Apple/Tencent/Alibaba/JetBrains/Python 等；
3. URL 全是正规更新域名（microsoft.com/windowsupdate.com/github.com/…，无直接载荷 URL）。

**计分信号**（必须存在「具体载荷线索」并达到 ≥4 分）：
- 下载 API：URLDownloadToFile / InternetOpenUrl / WinHTTP / BITS / certutil -urlcache 等；
- 直接载荷 URL：路径以 .exe/.dll/.msi/.zip/.7z/.ps1/.bat/.vbs 等结尾；
- IP 字面量 URL；可疑 TLD（.top/.xyz/.cyou/.icu/…）；
- 落地路径：%APPDATA%/%TEMP%/%LOCALAPPDATA%/\Startup\ 等；
- 执行链：powershell/-enc、cmd /c、rundll32、mshta、schtasks 等；
- 未命中正规厂商更新域名。

命中后引擎把 verdict 从 clean 改成 **suspicious（0.55）**，理由列出具体信号，供人工复核。
**不直接报 malicious**，避免把 Steam/Chrome 这类正规下载器打死。

## 实测误报

| 对象 | 结果 |
|---|---|
| 官方 7-Zip 26.06 SFX 安装包 | 0 命中 |
| 本地 NSIS 安装器样本（226MB） | 0 命中 |
| 白样本随机 2,000 个 EXE（模块级粗测） | 6 命中（0.30%，且都是「疑下载器/安装器」形态；引擎里还会先过签名/内层完整拆包两道门） |
| 白包 NEWclock 外层 | 未命中 |

## 测试

`tests/test_downloader_installer_hint.py`：载荷 URL 命中、签名跳过、正规更新域名不命中、
无 URL 不命中、厂商版本信息跳过。
