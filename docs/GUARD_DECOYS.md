# 勒索诱饵（R3 用户态）

> 2026-11-27 新增；对应代码：`dreamav/guard/decoys.py`、`dreamav/guard/core.py`、
> `dreamav/gui_web/api.py`、`dreamav/gui_web/webui/{index.html,app.js}`。

## 1. 机制

在 `%USERPROFILE%\Documents\DreamAV 勒索诱饵\` 下创建 6 个**不含真实数据**的诱饵文件
（合同 docx、财务 xlsx、计划 pdf、照片 jpg、客户 csv、数据库 sql），再把该目录加入
R3 的 `ReadDirectoryChangesW` 递归订阅。

文件被 `modified / removed / renamed_old` 时：

1. 产生一条 `kind=file`、`action=tampered`、`verdict=critical` 的 R3 事件；
2. 事件带 `rule=ransomware.decoy` 和原始动作；
3. **只告警**，不尝试阻止加密、不自动删除真实文件；
4. 在主动防御面板显示「丢失 / 被改写」数量，可一键修复诱饵。

诱饵内容是可读文本占位（不是有效 Office 文档），目的是被批量改写/删除时触发行为，
而不是伪装成真实业务数据。

## 2. 安全边界

- 默认**关闭**；用户必须在主动防御面板显式点「开启诱饵」才创建目录。
- 目录名和 README 明确说明不含真实数据；关闭时只删除本管理器登记过的文件和说明。
- 不把真实重要文件放进诱饵目录；诱饵不是备份，也不是文件保险箱。
- 不是内核级拦截：勒索软件已经改写后才看到事件；不能阻止加密。
- 监控依赖 R3 文件订阅；如果 RDCW 降级到 1.5s 轮询，诱饵事件也会变慢。
- 诱饵目录若被整个删除，RDCW 只能看到目录内已有文件的事件；父目录不在默认监控根时，
  可能漏掉「整目录删除」，建议同时保留默认监控目录。

## 3. API

| 方法 | 说明 |
|---|---|
| `guard_decoys` | 诱饵状态：enabled/root/count/missing/changed/alerts/files |
| `guard_decoys_enable(count=6)` | 开启并创建（需 Guard 已运行）；重建文件订阅 |
| `guard_decoys_repair` | 重建缺失/被改写文件，保留正常文件 |
| `guard_decoys_disable` | 删除本管理器创建的诱饵和说明，关闭监控 |

## 4. 验证

- `tests/test_guard_decoys.py`：
  - 创建 3 个诱饵，篡改一个后 `changed=1`，修复后归零；
  - 关闭后登记文件全部删除；
  - Guard 对诱饵修改发出 `rule=ransomware.decoy`、`verdict=critical` 事件。
- 主动防御面板冒烟检查诱饵卡片、开启/修复/关闭按钮存在。

## 5. 限制

- 不检测「只读不写」的勒索准备行为；
- 不覆盖网络盘、移动盘或用户未加入监控的目录；
- 事件只进 R3 审计/界面，不会自动挂起进程（避免误伤正常备份/同步软件）。

![勒索诱饵卡片](gui_guard_decoy.png)

