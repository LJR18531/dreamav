# UI Aesthetic 8.8（第二十七轮）

日期：2027-01-01
范围：首次使用向导 7 步自适应高度（浅色 / 深色）。

## 问题

Aesthetic 8.7 将向导外壳统一为 900px 固定高度后，第 1/2/3/4/6/7 步内容高度只占主体 481–642px，而主体固定 736px，导致下方出现约 190–255px 空白，弹窗显得头重脚轻。

## 做法

在 `dreamav/gui_web/webui/beauty.css` 末尾追加 Aesthetic 8.8 区块，利用 `:has()` 按各步骤独有的内容容器识别当前步骤，分别收紧 `.wizard-box` 高度并保持垂直居中（`.setup-wizard` 原有居中布局）：

| 步骤 | 识别容器 | 内容所需高度（含页头/页脚） | 设置高度 | 下方余量 |
|---|---|---:|---:|---:|
| 第 1 步 · 认识 DreamAV | `.wizard-feature-grid` | 644px | 662px | 18px |
| 第 2 步 · 访问保护 | `.wizard-method-grid` | 689px | 707px | 18px |
| 第 3 步 · 网络控制 | `.wizard-mode-grid` | 685px | 703px | 18px |
| 第 4 步 · 防护组件 | `.wizard-comp-list` | 652px | 670px | 18px |
| 第 5 步 · 主动防御 | `.wizard-preset-grid` | 994px（需滚动） | 900px | 主体内滚动 |
| 第 6 步 · AI 助手 | `.wizard-ai-providers` | 710px | 728px | 18px |
| 第 7 步 · 完成与上手 | `.wizard-summary` | 806px | 824px | 18px |

细节：

- 所有高度均以 `min(<值>, calc(100vh - 32px))` 封顶，窗口高度不足时自动收缩，主体仍可滚动；`≤860px` 单列布局用更高优先级的 `:has(.wizard-step-btn)` 规则恢复 `calc(100vh - 24px)` 满高。
- 不添加高度过渡动画（实测 `transition: height` 会在快速切步时产生中间尺寸/截图抖动），切换即时完成。
- 仅调整外壳高度，不改任何内容、样式细节、控件 ID 与事件。

## 验证

- 实测各步弹窗高度与内容所需高度（见上表），除第 5 步外 `body.scrollHeight === body.clientHeight`，无隐藏裁切。
- 向导 7 步 × 浅/深 14 状态视觉审计（`r26_audit.py`）：`states 14 total unique 0`。
- 9 个 UI 回归测试文件：**42 passed in 15.43s**。
- 实拍 14 张归档 `data/reports/ui_round27_polish/`（`wizard_step1..7_light/dark.png`）；截图脚本浏览器侧 mock 写入，未改真实配置。
- 未修改：`app.js`、`index.html`、`beauty.js`、`enhancements.js`、后端、版本号、`dist/`。
