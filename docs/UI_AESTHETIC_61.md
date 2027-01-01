# 界面打磨：Aesthetic 6.1（无安全评分）

## 背景
用户在 Aesthetic 6.0 后继续要求“继续美化，不要有安全评分！”。本轮移除所有用户可见的安全评分/等级展示，并继续打磨主动防御体检与全局细节。

## 改动
### 1. 移除安全评分与等级展示
- **主动防御 · 防护体检**：移除 72px 环形分数 `#guard-health-score`、`良好/优秀` 等级徽标、`规则体检 100 分 · 优秀` 文案；改为 58px 状态徽章（盾牌/警示/对勾）+ 事实状态胶囊（`待完善` / `全部正常`）+ 原有逐项检查详情与处理建议。不再显示任何数字分数。
- **主动防御 · 规则中心**：`renderGuardRuleAudit` 徽标由 `规则体检 100 分 · 优秀` 改为 `规则体检通过` / `规则体检 · N 项待处理`；通过时不再重复一行标题，只保留规则统计说明。
- **主动防御态势**：右上角由 `A · 80` 改为 `已生效 X / Y 个防护域`。
- **安全体检报告（Markdown）**：删除“安全评分：**X / 100**（优秀）”和“评分构成”分数表；改为“防护检查”清单（项目 / 正常或待改善）；报告 toast 不再显示分数与等级。
- **定时报告界面**：最近运行不再显示 `X 分 等级`；周期对比不再显示 `评分 +N` 徽标，改为展示 4 项数量变化；历史快照移除分数胶囊与等级胶囊；周期对比 note 改为 `较上次：隔离 +1、…`；定时报告审计日志不再带分数。
- **后端兼容**：`evaluate_guard_health()`、`security_score()`、`build_defense_posture()`、`security_report()` 仍保留 `score/grade` 字段供 API/CLI/既有测试使用，仅移除界面与 Markdown 报告中的评分展示。

### 2. 继续美化
- 防护体检总览卡改为渐变柔光内卡 + 58px 状态徽章（ok/warn/danger 三套低饱和配色，深色模式同步）。
- 体检条目改为白色/浅色渐变卡片 + 左侧 3px 状态色条 + 状态圆点光晕，悬停轻微抬升；降低上一轮整块黄/蓝底色的厚重感。
- 全局细节：纤细圆角滚动条、选区色、键盘焦点环、工具卡/列表行/按钮/页签统一 0.16s 过渡；SandboxCatch 复选框胶囊选中态高亮。

## 改动文件
- `dreamav/gui_web/webui/index.html`（体检卡改为 `#guard-health-emblem` 状态徽章；报告文案去评分）
- `dreamav/gui_web/webui/app.js`（`renderGuardHealth`、`renderDefensePosture`、`renderGuardRuleAudit`、报告 toast）
- `dreamav/gui_web/webui/beauty.js`（不再读取评分，只同步状态图标/色调/无障碍说明）
- `dreamav/gui_web/webui/beauty.css`（状态徽章、无评分体检卡、规则体检 tone、全局细节；移除评分环令牌）
- `dreamav/gui_web/webui/enhancements.js`（定时报告界面与 toast 去评分）
- `dreamav/guard/health.py`（体检文案去分数，保留 `score/grade` 字段）
- `dreamav/gui_web/api.py`（安全体检 Markdown 去“安全评分/评分构成”，JSON 字段保留）
- `dreamav/gui_web/ops.py`（周期对比 note 与审计日志文案去评分，保留 `score_delta` 字段）
- `tests/test_security_report.py`（断言报告不再含“安全评分/评分构成”，含“防护检查”）

## 验证
- `node --check app.js beauty.js enhancements.js` 通过。
- 回归测试 17 个文件：**117 passed**（体检/报告/定时报告/安全评分 + 13 个 UI/引导/日志/诊断/内存测试）。
- Edge headless 全量面板截图 36 面板（浅/深色）JS 错误 0、横向溢出 0；另截取规则中心浅/深色；页面文本扫描确认主动防御视图 `评分/分 ·/ 分` 命中为空。
- 截图归档：`data/reports/ui_round17_polish/`（40 张 PNG + `panels_report.json`）。
- 本轮未重新打包 `dist/`。
