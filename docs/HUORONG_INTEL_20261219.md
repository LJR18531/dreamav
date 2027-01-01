# 火绒本地库只读提取与 DreamAV 自有情报格式（2026-12-19）

## 目标与边界

- 只读分析 `C:\ProgramData\Huorong\Sysdiag`（以及可选的 `Program Files\Huorong\Sysdiag\bin` 清单），**不修改、不复制火绒原始私有库进项目**。
- 把火绒的白名单库、黑名单库及规则库转换为 DreamAV 自有格式：
  - `data/intel/dreamav_intel.sqlite3`：统一只读查询库
  - `data/intel/dreamav_intel_manifest.json`：统计、校验与全量文件盘点
  - `data/intel/exports/`：DreamAV 自有 TSV/JSON/GZIP 导出文件
- 转换脚本：`python -m dreamav.intel.huorong_extract`（`dreamav/intel/huorong_extract.py`）。

## 解密/解析格式（只读取证）

- `VARDYHFS` 私有库：128 字节 RSA(1024, e=65537) 签名块解出 8 字节 XOR key，循环异或 payload 后 zlib 解压。
- 记录：`[key8][size_flags4][payload]`；小记录 `payload = h1(u32 LE) + h2(u64 LE) + 可选 extra(u32 LE)`。
- `h1`：基于 `size>>12`、前 256 字节与 `0x400` 步长采样（至 `0x10000`）的 CRC32。
- `h2`：最多 4MB 内容 SHA1，再进行 Murmur2 风格 64 位混合。
- 验证：用本机真实非 PE 文件（`memory.cpython-312.pyc` 16972 B、`test_guard_rules_v2...pyc` 74793 B）计算，`h1` 与 `h2` 均与火绒 `scenter.db.scancc` 缓存记录完全一致。
- 记录键：12 字节指纹记录的 `Whitelist:<KEY>` / `Trojan/Generic!<KEY>` 键由记录内容计算（已验证与 scancc 缓存一致）。
- 名称表：`hwl.db` 大记录为 87 个软件/进程白名单名（`APP:*`、`Software:*`、`Program:*`）；`troj*.db` 大记录为病毒检测名列表；小记录 `extra` 字段 = `CRC32(名称)`，用于还原检测名（如 `Trojan/ShadowHammer`）。
- RAW 库记录：`uint8 name_len + name + \0 + data`（JSON/二进制）。

## 已转换数据（2026-12-19 本机火绒库）

| 类别 | 数量 | 说明 |
|---|---:|---|
| 白名单指纹 | 217,032 | HWL 全量小记录（去重） |
| 黑名单指纹 | 165,525 | TROJ 全量小记录（去重；原始记录 172,356 条） |
| 恶意域名 | 62,257 | `malurl.db`（fraud/phising/rogue/spy）+ 用户 `MalUrlUser_60` |
| 网址分类 | 27,370 | `urlcls.db`（porn/gamb/risky/...）用于分类查询，不直接当恶意拦截 |
| 可信域名 | 211 | `trust_hostname` + `tls_wlst` + `HTTPSTrustHost_60` |
| IP 黑名单 | 12,601 | `ipproto.db` 用户规则 + 恶意网址/分类库中的 IP 条目（支持区间/CIDR 查询） |
| 驱动黑名单 | 264 | `blkmod.db`（BYOVD 相关驱动，sha256/文件名/描述） |
| 软件/进程白名单 | 87 | HWL 命名记录（`APP:*` 等） |
| 风险软件 | 217 | `RiskSoftware_60` 保留全部 16 条 RSK 记录（按 `entry_key` 不折叠，仅脱敏基名）+ `popblk` 201 条 POPUP/PUP 定义 |
| 行为规则目录 | 1,037（原始 1,080 项） | `behav.db` 去重后家族/阈值/策略数（Trojan 205、Ransom 199、TrojanDropper 194、Backdoor 132、ATT&CK 57 等） |
| 启动项画像 | 1,304（原始 1,309 项） | `autoruns.db`（services 564 / startup 441 / taskscheduler 299，含 431 条建议关闭标记）与 zh-CN 说明 |
| HIPS 基线/规则 | 186 + 45 + 1,041 | `hips.db`：系统规则 186（file 34/registry 84/process 3/risk 65）、用户规则摘要 45、自动放行仅存 12 组计数（1,041 行，**不导入生效**） |
| 下载/清理目录 | 124 / 11 类 | `download.db` 下载中临时后缀；`sysclean.db` 分类计数（browser 120、common 1225、game 68 等） |
| 策略记录 | 128 | `wlst` / `tlswlst` / `ipflt` / 用户应用端口等（行为/启动/弹窗已转独立表，不再重复堆在 policies） |
| 用户信任区记录 | 157 | `wlfile.db.TrustRegion_60`（仅本地保留） |
| 文件盘点 | 1,046 | 全量文件登记状态（新增 hips.db / popblkuser.db 解析及目录新增文件） |

## 2026-12-25 病毒库更新（本机火绒库 13:04 版本）

使用同一转换器 `python -m dreamav.intel.huorong_extract` 重新只读提取并生成 DreamAV 自有情报库（`data/intel/dreamav_intel.sqlite3`、清单与 `exports/` 全部刷新，SQLite `quick_check` 为 `ok`，0 条警告，耗时 14.08s）：

| 类别 | 2026-12-19 | 2026-12-25 | 变化 |
|---|---:|---:|---:|
| 白名单指纹 | 217,032 | 217,049 | +17 |
| 黑名单指纹 | 165,525 | 166,370 | +845 |
| 恶意域名（去重） | 62,257 | 62,323 | +66 |
| 恶意域名记录行 | 62,265 | 62,333 | +68 |
| 网址分类记录行 | 27,370 | 27,509 | +139 |
| 可信域名 | 211 | 211 | 0 |
| IP 黑名单 | 12,601 | 12,627 | +26 |
| 驱动黑名单 / 软件白名单 / 风险软件 | 264 / 87 / 217 | 264 / 87 / 217 | 0 |
| 行为规则 / 启动画像 / HIPS 系统规则 / 用户规则 | 1,037 / 1,304 / 186 / 45 | 1,037 / 1,304 / 186 / 45 | 0 |
| 下载临时后缀规则 | 124 | 124 | 条数不变，内容随版本更新 |
| 清理分类 / 策略记录 / 用户信任区 | 11 / 128 / 157 | 11 / 128 / 157 | 0 |
| 源目录文件盘点 | 1,046 | 602 | 按当前源目录实际文件统计 |

说明：`download.db` 规则内容随火绒版本变化，旧版中的 `WeChatAppEx.exe` 条目已不存在，当前版本保留 `WXWork.exe → .p2p`、`QQ.exe → .part.temp/.temp/.tmp/.ftn/.tmp1/.txdltemp` 等条目；`tests/test_active_defense_intel.py` 的下载后缀断言已按当前库更新，`tests/test_huorong_intel.py` 与 `tests/test_active_defense_intel.py` 共 13 项全部通过。

## 2026-12-31 病毒库更新（本机火绒库）

使用 `python -m dreamav.intel.huorong_extract` 重新只读提取，刷新 `data/intel/dreamav_intel.sqlite3`、`dreamav_intel_manifest.json` 与 `exports/`，SQLite `quick_check=ok`（库文件 67,735,552 字节）：

| 类别 | 2026-12-25 | 2026-12-31 | 变化 |
|---|---:|---:|---:|
| 白名单指纹 | 217,049 | 217,063 | +14 |
| 黑名单指纹 | 166,370 | 167,062 | +692 |
| 恶意域名（去重） | 62,323 | 62,426 | +103 |
| 恶意域名记录行 | 62,333 | 62,437 | +104 |
| 网址分类记录行 | 27,509 | 27,560 | +51 |
| 可信域名 | 211 | 211 | 0 |
| IP 黑名单 | 12,627 | 12,652 | +25 |
| 驱动黑名单 / 软件白名单 / 风险软件 | 264 / 87 / 217 | 261 / 87 / 217 | -3 / 0 / 0 |
| 行为规则 / 启动画像 / HIPS 系统规则 / 用户规则 | 1,037 / 1,304 / 186 / 45 | 1,040 / 1,304 / 186 / 45 | +3 / 0 / 0 / 0 |
| 下载临时后缀规则 | 124 | 124 | 0 |
| 策略记录 / 用户信任区 / 源目录文件盘点 | 128 / 157 / 602 | 128 / 161 / 600 | 0 / +4 / -2 |

> schema v2 的主动防御/行为/启动画像接入、火绒与 360 驱动只读分析和原创态势矩阵详见 `docs/ACTIVE_DEFENSE_20261219.md`。

未解析/未导入并已在盘点中明确标注的文件：
- `virdb/crithash.db`（magic `HREG`）——格式未解析。
- `virdb/ml.db`（magic `HRML`）——机器学习模型库，未导入。
- `virdb/prop*.db` / `pset*.db`（PROP/PSET 特征属性库）——仅登记。
- `QuarantineEx.db`——含个人隔离路径，标记为 `skipped_private` 不导出。

## DreamAV 集成

1. **扫描引擎**（`dreamav/scan/engine.py`）：
   - 启动时 `_load_intel()` 加载 `data/intel/dreamav_intel.sqlite3`；
   - `scan_bytes()` 在 SHA256 名单之后、缓存之前检查**非 PE 数据流**的兼容指纹：
     - 白名单命中 → `CLEAN`，原因「情报库白名单指纹命中：…」；
     - 黑名单命中 → `MALICIOUS`，`engines["intel_fingerprint"]=1.0`，原因「情报库黑名单指纹命中：…」；
   - PE 文件（以 `MZ` 开头）不走该非 PE 分支，避免误用流哈希；PE 仍由现有 PE 特征/烛龙/模型引擎判断。
2. **URL 库**（`dreamav/scan/url_library.py`）：
   - `lookup/lookup_domain/search` 在原有 `data/rules/url_blacklist.*` 之后自动合并情报库恶意域名（支持子域后缀匹配）；
   - `status()` 与 `huorong_status()` 返回 `intel_pack` 摘要；WebUI 网址库备注显示白指纹/黑指纹/恶意域名数量。
3. **API**（`dreamav/gui_web/api.py` + `server.py` 白名单）：
   - `intel_status()`：情报库统计；
   - `intel_lookup(kind, value, sha256, filename)`：支持 `domain` / `classify` / `trusted_domain` / `ip` / `driver` / `software` / `risk`（可返回同名多条目 `matches`）/ `behavior` / `autorun` / `hips` / `download` 查询；
   - `defense_posture()`：原创主动防御态势矩阵（R0/R3 实际状态 + 情报覆盖）。
4. **运行期模块**：`dreamav/intel/store.py` 提供 `IntelStore` 与 `huorong_stream_fingerprint()`；`dreamav/intel/posture.py` 提供原创态势矩阵；`hashes`（烛鉴）已注册为第 8 个扫描引擎并默认启用（自有 HashPack v1 + SQLite 情报库）。
5. **启动项联动**：`dreamav/gui_web/ops.py::enrich_startup_items` 接入启动画像（建议关闭 +15 分）与风险软件/PUP 标签（+25 分），不自动禁用启动项。
6. **测试**：`tests/test_huorong_intel.py`（8 项）+ `tests/test_active_defense_intel.py`（5 项）。

## 已知限制

- PE 专用规范化哈希（火绒 `0x618a0` 分支）尚未纳入运行期匹配；当前兼容指纹仅对非 PE 数据流生效。
- `crithash.db`、`ml.db`、PROP/PSET 尚未解析为 DreamAV 表。
- 网址分类库中的 `porn/gamb` 等属于内容控制分类，已单独保存在 `url_categories` 表，未并入恶意域名拦截，避免扩大拦截面。
- 误报控制：黑名单指纹命中要求 `h1 + h2` 同时一致（96 位组合），且跳过 PE 流哈希分支；白名单只降为 `CLEAN`。