# 实时文件扫描：落地查杀 + 烛龙 HVM + 感染 PE 自动清毒修复（2026-12-19）

## 目标

把主动防御（Guard）的「实时文件扫描」做成真正对抗感染型病毒与落地查杀的能力：

1. **落地查杀**：新建/写入的文件在稳定后立即扫描，恶意文件按原 Guard 规则隔离；普通恶意文件不会被自动改写。
2. **对抗感染型病毒（清除病毒代码，不是删宿主）**：可修复的 PE 感染体走快速通道，protect 模式下默认「先备份原件到隔离区 → 原地清除病毒代码并修复宿主」。
3. **HVM 参与实时扫描**：强壳/VM 壳 PE 按需调用隔离 HVM 指令沙盘（unicorn + capstone）虚拟脱壳，并对内存候选做 DNA/PE 感染复核。
4. **参考公开设计、不复制专有代码**：借鉴火绒 Cobra/HVM 公开思路（指令沙盘虚拟脱壳、感染型病毒「清除而不是删除」），实现全部复用本仓库静态分析、unicorn 沙盘与 PE 修复代码。

## 数据流

```
RDCW 文件变更 / WESP 文件落地
  └─(去抖 + 文件大小/mtime 稳定)─> ScanService._process
        └─ RealtimeScanEngine.scan_file / scan_bytes
              ├─ PE 快速通道：inspect_pe_infection → detected & cleanable
              │     └─ 直接返回 MALICIOUS (0.97, Zhulong:Virus.Infector, repair=repair-pe-infection)
              ├─ 非命中：原完整引擎（模型/YARA/脚本/格式/Enzyme…）
              │     └─ 主引擎已跑烛龙 → 只补 realtime 元信息
              └─ 主引擎未跑烛龙 & 是 PE：轻量 CobraEngine.analyze
                    ├─ 对象识别 / DNA / 感染复核 / 修复建议
                    └─ HVM runner：ScanEngine._emu_isolated(blob,"vm",...)（或本地 hvm_unpack）
                          └─ 内存候选 DNA 匹配 + inspect_pe_infection 复核（命中 → 0.93 malicious）
        └─ Guard._on_scan_result → _request_malware_action（protect，无询问/已询问）
              └─ action=repair → protect.repair_infected_file
                    1. pinned_parent + checked_file 核对父目录身份/文件身份/大小/SHA-256
                    2. repair_pe_infection_bytes() 清毒并校验 6 项 verification
                    3. quarantine.add_bytes(原始感染文件) + read_bytes 回读校验
                    4. 再次核对文件未被替换
                    5. winapi.atomic_file(replace=True) 写回修复后宿主
                    6. 回读校验；不一致尝试还原原件并如实报 failed
```

## 新增/修改点

| 模块 | 变更 |
| --- | --- |
| `dreamav/guard/realtime_engine.py` | 新增 `RealtimeScanEngine`（感染快速通道、完整扫描包装、烛龙合并、HVM runner、统计 `status()`） |
| `dreamav/cobra/pe_infection.py` | 修复干净系统 PE 的 `msvc_cookie_hook` 误报：`_find_cookie` 按函数序言选择候选、`_covers_*` 不跨函数边界、新增 `_entry_target_looks_cookie` |
| `dreamav/cobra/dispatcher.py` | DNA 段对 HVM 内存候选追加 `inspect_pe_infection` 复核（命中提升恶意 0.93，写入 `candidate_infections`/`infected_candidates`） |
| `dreamav/scan/engine.py` | `cobra_hvm_runner` 条件改为所有 `valid_pe`；Enzyme 已跑 VM 时烛龙自动复用 `unpacked.vm_unpack` |
| `dreamav/guard/protect.py` | 新增 `repair_infected_file`（隔离备份 + 原子替换 + 回读/还原校验） |
| `dreamav/guard/core.py` | 配置项 `realtime_scan/realtime_hvm/realtime_hvm_seconds/realtime_repair/file_debounce/file_stable_age`；包装工厂；`_pending_external` 稳定性等待；WESP 落地根目录白名单；`repair` 动作/选项、`repaired` 计数、`repair`/`realtime` 事件；`realtime_scan` 状态 |
| `dreamav/guard/scanner.py` | 新增 `ScanService.engine_status()` 透传实时扫描统计 |
| `dreamav/gui_web/webui/index.html`、`app.js` | 新增三个实时扫描开关与「实时查毒 / HVM」状态行；`已清毒修复` 标签与计数；事件/弹窗/扫描详情展示实时信息 |
| `tests/test_realtime_scan.py` | 10 项回归：快速通道、干净 PE 不误报、HVM 候选复核、Guard 自动修复/关闭自动修复退回隔离/关闭实时扫描、动作选项、WESP 稳定性、修复拒绝已变化文件 |

## 配置（Guard options）

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `realtime_scan` | `true` | 是否用 `RealtimeScanEngine` 包装扫描引擎（烛龙快速通道 + 合并 + HVM） |
| `realtime_hvm` | `true` | 实时扫描是否启用 HVM（强壳/VM 壳门槛由 `hvm_suspicion` 决定） |
| `realtime_hvm_seconds` | `1.5` | HVM 指令沙盘预算（0.4–4.0 秒） |
| `realtime_repair` | `true` | protect 模式下对可修复感染 PE 是否首选「清除感染代码并修复宿主」（关闭则退回隔离） |
| `file_debounce` | `0.2` | 文件事件去抖（秒） |
| `file_stable_age` | `0.2`（最小 0.05） | 文件写入静默窗口：大小/mtime 稳定这么久才提交扫描（RDCW 与 WESP 共用） |

GUI 主动防御表单对应三个复选框：`#guard-realtime`、`#guard-realtime-hvm`、`#guard-realtime-repair`；状态卡 `#guard-realtime-status` 显示「自动清毒 · HVM N 次 / 候选 M · 感染快查 X · 已扫 Y」。

## 安全边界

- 实时自动清毒只在 Guard `protect` 模式且 `realtime_repair=true` 时发生；`monitor` 模式只告警；`ask=true` 时弹窗首选清毒修复，可手动选择隔离/放行。
- 修复前必须核对父目录身份、文件 identity/大小/SHA-256 与扫描结果一致；原始感染文件先加密写入隔离区并回读校验成功后才原子替换；写回后回读校验，失败尝试还原。
- 修复函数内部重新做 6 项 verification、`inspect_pe_infection(cleaned)` 复检及 `cleaned != data` 校验；任一失败不覆盖原文件。
- 手动「生成清毒副本」按钮仍只生成新副本，不改原文件。
- 不可修复/非 PE 的恶意文件保持隔离；WESP 外部路径仅允许关注扩展名且位于 Temp/Downloads/Desktop/Startup/Public/AppData 的落地文件以父目录为固定根纳入。
- 隔离区自动清理仍需手动开启并手动设置天数（历史约束未改动）。

## 验收记录

- 干净系统 PE：1228 个 System32/SysWOW64 文件（≤8MB，全部 EXE + 采样 DLL）`inspect_pe_infection` 误报 0；150 个 System32 EXE 经 `RealtimeScanEngine`（HVM 开，Fake 主引擎）全部 CLEAN，HVM 在 4 个强壳特征 PE 上实际执行且无异常、平均 73.9ms/个。
- 真实感染样本：隔离区 47/47 仍为 `detected + cleanable`；`VC_redist.x64.exe` 实时落盘 → 事件 `repaired`（`applied=true`、`backup_quarantined=true`、清除注入代码 623 字节、末节截断 775168 字节）、原位文件复检无感染、隔离区原件解密后与原始字节一致。
- 测试：`tests/test_realtime_scan.py` 10 passed；Guard/WESP/烛龙/UI/溯源相关回归 **733 passed**；`node --check app.js` 通过。
- 无头 Edge 独立沙箱：三个实时开关默认开，启动后状态行显示 `自动清毒 · HVM 0 次 / 候选 0 · 感染快查 1 · 已扫 2`，处置显示 `隔离 0 · 清毒修复 1 · 还原 0 · 删项 0`，事件显示「文件 已清毒修复 · 恶意判定 … 烛龙实时：感染快速通道」，0 JS 错误；截图 `data/reports/ui_realtime_shots/realtime_01_guard_panel.png` 等 4 张。

## 已知限制

- 实时 HVM 仅对 `hvm_suspicion` 门槛命中的 PE 执行（不是对任意 PE 全量模拟）；预算 1.5 秒内可能无法脱壳所有壳，未完成时如实记录 `stopped_reason`/notes。
- 只对 `inspect_pe_infection` 判定 `detected + cleanable` 的 PE 做原位清毒；检出但不可安全修复的感染体走隔离与人工复核。
- 修复回写依赖同目录临时文件 + 原子替换；文件被其他进程持续占用/锁定时会报 `failed`（原文件与隔离备份保留）。