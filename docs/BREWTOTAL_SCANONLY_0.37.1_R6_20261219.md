# BrewTotal scan-only r6（2026-12-19，修复压缩包漏判 / 扫描失败 / 超时与启动健壮性）

r6 基于 r5 的 0.37.4 代码与 12 引擎极深配置，只修复协议层与打包入口的问题，不改模型/引擎判定逻辑。

## 修复清单

| # | 问题 | 修复 |
|---|---|---|
| 1 | 压缩包 details 满 64 条后 `handle()` 直接 `return`，后续成员完全不扫（64 个双扩展名诱饵可掩盖后面的 Malware） | 删除提前返回；`MAX_DETAILS` 只限制返回条数，达到上限时用更高等级条目替换最低等级条目（`_store_detail_capped`）；`_scan_zip_script_members` 同样继续扫完并单独维护顶层 rank/threat |
| 2 | `MAX_ENTRIES=256` 静默截断且按压缩包原始顺序扫描（300 个 txt + 末尾恶意文件曾被判 Undetected） | 上限提到 1024；ZIP 成员按优先级排序（双扩展名/可执行/脚本/嵌套压缩包优先，普通文档最后）；达到上限时在响应 `message` 里写入 `archive entry cap reached ...`，不再静默 |
| 3 | `.zip`/`.7z` 后缀优先于魔数，PE 改名 `.zip` 或自解压体直接 `ERR_EXTRACTION`，文件本身从未被扫描；ZIP↔7z 后缀错配也失败 | `_archive_kind()` 按魔数判断 ZIP/7z/gzip/RAR；后缀是压缩包但魔数不符时回退 `_scan_blob` 按普通文件扫描；`_scan_archive` 分派也改为魔数优先 |
| 4 | AES 加密 ZIP 用标准密码 `infected` 也失败：stdlib `ZipFile` 能打开中央目录，读取成员才抛 `NotImplementedError`，pyzipper 回退只在构造 `BadZipFile` 时触发 | `_read_zip` 打开后检测 `compress_type == 99`（AES），先关闭 stdlib 句柄再切 `pyzipper.AESZipFile` + `setpassword(b"infected")` |
| 5 | 压缩包里的 OOXML/MSIX/JAR 等已知容器缺少脚本成员补扫（同一 docx 直接扫 Suspicious、放进 ZIP 后 Undetected） | `handle()` 对已知容器成员补调 `_scan_zip_script_members` 并合并结果；顶层容器结果改为与 supplement 合并（`_merge_container_supplement`），不再用 supplement 整体替换 blob 扫描结果，避免 Malware 被降级 |
| 6 | 压缩包 verdict=Malware 但 `threat_name` 取首个非空 detail（可能是 Suspicious 成员） | 记录扫描过程中的 `top_rank/top_threat`；`_archive_threat_name` 优先取与顶层 verdict 同级的成员，其次才回退 |
| 7 | gzip 超过 64MB 静默截断：只读 64MB 且把 `len(raw)` 当 `size_hint`，引擎 `truncated` 恒 False，文件名固定 `gunzip.bin` | 多读 1 字节判断截断，截断时结合 gzip 尾部 ISIZE 传入大于已读长度的 `size_hint`；保留 `.gz` 前的原名（如 `evil.ps1.gz` → `evil.ps1`） |
| 8 | 内部超时线程不中止，继续持有 `_scan_lock`，后续请求被拖到 ERR_TIMEOUT | `_run_with_timeout` 增加 `cancel` Event；超时后立即 set，并在 SHA256/读文件/压缩包成员循环/解压前后检查取消，线程在下一检查点退出并释放锁；单文件 `engine.scan_bytes` 内部仍无法强杀 |
| 9 | 启动时 `data/logs` 不可写直接 traceback 退出（exit 1，stdout 无 JSON，stderr 有堆栈） | `_ProtocolIO._open_log` 逐级回退：原日志路径 → 系统临时目录 → `os.devnull`；`run_server` 构造期异常与 launcher 全部兜底输出 `ERR_INITIALIZATION` JSON 帧并保持 stderr 静默 |
| 10 | RAR 解压前无总大小上限（压缩炸弹可写满 `data/tmp`） | `_read_rar` 先 `7z l -slt` 累加 `Size`，超过 `max_bytes * 8` 直接报 `rar too large` |

## 改动文件

- `dreamav/protocol/brewtotal.py`
- `packaging/brewtotal_launcher.py`
- `tests/test_brewtotal_hardening.py`（新增 12 项回归）

## 产物

| 项 | 值 |
|---|---|
| 最终目录 | `D:\brewtotal_scanonly_0371_r6\final`（894 文件 / 320,936,704 字节） |
| ZIP | `D:\brewtotal_scanonly_0371_r6\final.zip`（144,477,393 字节） |
| SHA-256 | `06b504e9300ba289601fb9ddb6fd9c3d8661ce90f12004e295e7de1fc14a1822` |

## 验证

| 检查 | 结果 |
|---|---|
| 相关源码测试（`test_brewtotal_protocol/archive_sniff/scanonly_config/no_cache/deep/hardening`） | **32 passed** |
| 官方协议自检 `test-engine-protocol.ps1`（Windows PowerShell 5.1） | **17/17 PASS** — `data/reports/brewtotal_official_selftest_final_0371_r6.txt` |
| 协议冒烟 `brewtotal_protocol_smoke.py` | **14/14 PASS** — `data/reports/brewtotal_protocol_smoke_final_0371_r6.json` |
| `always_deep` 打包实测 | **12/12 PASS** — `data/reports/brewtotal_always_deep_probe_r6.json` |
| 原 r5 复现样本回归（r6 exe） | `details_cap.zip` → Malware（details 含 zz_malware.dll）；`many_entries.zip`（300 txt + 末尾恶意）→ Malware；`fake.zip` / `notepad_as.zip`（PE 改名 .zip）→ Benign（正常扫描，不再 ERR_EXTRACTION）；`aes_infected.zip` → Malware；`zip_with_docx.zip` / `zip_with_docm.zip` → Suspicious（补扫到 `scripts/run.ps1`）；`susp_first_mal_second.zip` → Malware / `threat_name=Motif:Backdoor.Generic` |
| 超时/启动回归（r6 exe） | 65MB 安装包 50ms 软超时后，紧跟的 2s notepad 请求正常 SUCCESS（18ms）；`data/logs` 被占用时仍正常输出 ready/EXIT JSON、stderr 空、exit 0 |