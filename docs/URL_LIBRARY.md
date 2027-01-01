# 恶意网址库与公开源

> 2026-11-28；对应代码：`dreamav/scan/url_library.py`、`dreamav/gui_web/api.py`、
> `browser-extension/`。

## 1. 结论先说清楚

DreamAV **不抓取第三方安全软件私有云端接口，也不解密其私有数据库**。

本机某安全软件的：

- `db/malurl.db`
- `db/urlcls.db`
- `db/popblk.db`

头部是 `VARDYHFS` 私有格式，且被运行中的服务占用。它们不是公开 CSV/TXT，
也不是标准 SQLite；绕过格式/授权去解密或转售其中的数据不合适。DreamAV 的处理是：

1. 只读探测这些文件是否存在、格式标识和大小（不解析内容，界面不展示品牌）；
2. 支持用户自己保存的 JSON/TXT/CSV 清单；
3. 支持从公开聚合源更新（URLhaus 镜像、钓鱼网址镜像、Phishing Army）；
4. 域名写入本地 `data/rules/url_blacklist.json`，浏览器扩展可再批量导入。

这不是“抓取某厂商云查杀库”，而是“公开源 + 用户本地清单”。

## 2. 本机导入/更新流程

1. 打开 DreamAV → 左侧「恶意网址库」；
2. 「更新公开源」从公开聚合源拉取；或「导入本地清单」选择自己的
   `.json` / `.txt` / `.csv`；
3. 状态卡显示：导入数量、来源、导入时间、各公开源成功/失败和条数；
4. 「导出网址清单」生成 `dreamav-urls.txt`（每行一个域名）；
5. 浏览器扩展 → 批量导入 → 选择该文件。

**实时更新**：主程序运行时默认开启后台更新，启动 60 秒后首次拉取，之后每 6 小时
更新一次；可在网址库面板关闭。更新在后台线程执行，不阻塞扫描界面；失败只记录
到状态/事件，不覆盖已有库（单源失败时其他源仍会合并）。


## 2.1 公开源

| 源 | 地址 | 类别 | 更新 |
|---|---|---|---|
| URLhaus 镜像 | `https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt` | 恶意软件/远控 | 12 小时 |
| 钓鱼网址镜像 | `https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt` | 仿冒/钓鱼 | 12 小时 |
| Phishing Army | `https://phishing.army/download/phishing_army_blocklist_extended.txt` | 仿冒/钓鱼 | 社区更新 |
| BlocklistProject 钓鱼 | `https://blocklistproject.github.io/Lists/phishing.txt` | 仿冒/钓鱼 | 社区更新 |
| BlocklistProject 诈骗 | `https://blocklistproject.github.io/Lists/scam.txt` | 诈骗 | 社区更新 |
| BlocklistProject 勒索 | `https://blocklistproject.github.io/Lists/ransomware.txt` | 勒索 | 社区更新 |
| BlocklistProject 恶意软件 | `https://blocklistproject.github.io/Lists/malware.txt` | 恶意软件 | 约 72MB，默认不下载，仅“全量更新” |

各源许可证/使用条款以源站为准；DreamAV 不把这些数据打包进发布包，只在用户点击
「更新公开源」时写本机。单源失败不会阻断其它源，错误会显示在界面。

本机实测默认 6 个源：

```text
urlhaus              2,263
phishing_filter     16,248
phishing_army      146,844
blocklist_phishing 190,118
blocklist_scam       8,527
blocklist_ransomware 1,900
合并去重后 300,000（本次实际抓取；本地上限 5,000,000，truncated=true）
```

DreamAV 本地库上限 **5,000,000**；浏览器扩展仍受 Chromium 动态规则 5000 条限制，
导出/批量导入时会明确提示，不宣称 30 万条都能由扩展动态拦截。

## 3. 解析规则

- 支持嵌套 JSON、CSV、普通文本；从 URL/域名中提取主机名；
- 去掉协议、端口、路径、`*.` 前缀；
- 拒绝 IP、localhost、私网/保留域名和常见文件扩展名（如 `README.txt`）；
- 稳定去重，DreamAV 本地库最多 **5,000,000** 条；
- 超过 5,000,000 条时截断并返回 `truncated=true`；浏览器扩展仍受 Chromium DNR 5000 条动态规则上限约束。

## 4. 浏览器扩展

浏览器动态规则受 Chromium 限制；DreamAV 另外启动一个只读本地查询桥：

- 地址：`http://127.0.0.1:17890`
- `GET /health`
- `GET /api/url_lookup?domain=<域名>`
- 仅 loopback，无写入接口
- 扩展面板勾选「本地实时查询」并授权后，每次顶层导航查询本地库；超过 5000 条的部分
  不再需要塞进 DNR 动态规则
- 主程序未运行时扩展退回已有 DNR 规则，不误判页面

扩展新增「从本地恶意网址清单批量导入」：

- 只读本地文件，写入 `chrome.storage.local`，不上传；
- 首次批量导入会请求一次 `http://*/*` / `https://*/*` 可选站点权限；
  拒绝则无法拦截任意域名；
- 仅拦截 `main_frame` 顶层导航；不检查子资源、其他应用或 IP 直连；
- 动态规则上限 5000 条，不做“无限库”的虚假宣传。

## 5. 风险与限制

- 本地清单格式可能不同；DreamAV 做通用文本提取，遇到无有效域名会明确报错。
- 恶意网址库有时效性；DreamAV 可在应用内后台更新公开源，也可手动更新。
- 不校验本地清单的签名/来源；用户应只导入自己信任的清单。
- 不是系统级 DNS/WFP 拦截，不能保护非浏览器程序。
- 不绕过第三方私有格式或授权，也不把第三方数据库打包进 DreamAV。

## 6. 验证

- `tests/test_url_library.py`：嵌套 JSON/CSV/文本提取、IP/文件扩展名过滤、
  去重、导入/导出/清空。
- `tests/test_url_library_api.py`：WebApi 导入/导出接口。
- 浏览器扩展目前做静态语法检查；未在真实 Edge/Chrome 中加载验证。
