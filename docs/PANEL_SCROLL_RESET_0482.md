# 面板切换未回到顶部修复（0.48.2）

2026-12-26。用户反馈：上一个界面滑到底后，点击下一个界面，新界面也停在底部。

## 根因

左侧导航的所有次级面板（主动防御、安全体验中心、高级防护中心、隔离区、时间线等）共用 `#side-panel > .panel-body` 作为滚动容器（`style.css`：`.panel-body { flex: 1; overflow-y: auto; }`）。`app.js::openPanel(name)` 只把当前 `.panel-view` 的 `hidden` 切换、更新标题与加载数据，从未重置 `.panel-body.scrollTop`，因此切页后沿用上一页的滚动偏移；长页面滑到底时切换，新页面便直接显示底部。

## 修复

- `dreamav/gui_web/webui/app.js::openPanel`：显示目标面板后，取 `#side-panel .panel-body`，把 `scrollTop` 与 `scrollLeft` 归零，再执行面板数据加载与增强钩子（`onPanelOpen/onPanelShown`）。关闭重开、侧栏按钮、`window.__dreamavOpenPanel`、全局命令面板 `gotoPanel` 等所有走 `openPanel` 的入口统一生效；独立窗口模式（`window-mode`）同样复用该函数。
- 不改变各面板内部自己的局部滚动逻辑（例如日志中心列表、规则表格内部滚动）。

## 验证

- Edge 无头浏览器真实 DOM 验收（`ApiServer + CDP`，1440×1000）：
  - 打开主动防御，`.panel-body` 滚到底：`scrollTop=24966`，`max=24966`；点击侧栏隔离区后：`panel=quarantine`，`scrollTop=0`。
  - 打开安全体验中心，滚到底：`scrollTop=2154`，`max=2154`；点击侧栏高级防护中心后：`panel=advanced`，`scrollTop=0`。
  - 结果：`FAILURES []`，退出码 0。
- `node --check dreamav\gui_web\webui\app.js` 通过。
- 其他回归：驱动安装包预检保持正常（本包同样以 `-NoZip -IncludeDrivers` 构建）。

## 冻结包验收（0.48.2）

- `packaging\build.ps1 -NoZip -IncludeDrivers` 重建 `dist\DreamAV`：**641 文件，约 332.5 MB**；`DreamAV.exe` 15,874,916 字节，SHA-256 `3D2097C28BBDC8644DFAACD5039000ABF58123A56ADE711D1D9E9ABACE252820`。
- 包内 `_internal\dreamav\gui_web\webui\app.js` 与源码哈希一致（`65BEF903…`），确认滚动重置修复已进入冻结包；驱动组件预检 `ok=True missing=0`。
- 冻结包 `--version` 输出 `DreamAV 0.48.2` 且无 stderr；`status` 为合法 JSON、30 个顶层键、`version=0.48.2`；`scan notepad.exe --json` 为 `clean` / 耗时 97.96 ms。
- 验收生成的 `data\logs`、`data\cache` 启动产物在交付前清理。