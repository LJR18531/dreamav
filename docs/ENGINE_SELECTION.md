# 引擎开关（用户自选引擎）

DreamAV 现在支持在 **CLI / 配置文件 / GUI / HTTP API** 四层选择启用哪些引擎。
默认值与历史行为完全一致，只有用户显式选择时才改变。

## 1. 可开关引擎清单

| key | 显示名 | 默认 | 说明 |
|---|---|---|---|
| `tree` | Neuron 树模型 | 开 | LightGBM 1653 维 PE 特征 |
| `cnn` | Neuron 字节 CNN | 开 | MalConv ONNX；树模型高度确信安全时自动跳过 |
| `yara` | Motif YARA 规则 | 开 | 规则命中可独立抬分（有模型冲突降级） |
| `hashes` | 哈希黑白名单 | 开 | 本地黑/白名单，最快路径 |
| `packers` | PEiD 壳识别 | 开 | 壳签名/壳家族；Enzyme 的壳提示依赖它 |
| `enzyme` | Enzyme 拆包/去壳 | 开 | 安装包/容器/UPX/通用模拟脱壳/VM 内存脱壳 |
| `knn` | kNN 近邻检索 | 开 | 与已知恶意样本相似度增强（离线索引） |
| `openset` | 开集门控 | 开 | 未知家族影子模式，默认只记录不抬分 |
| `modern` | 现代样本层 | 开 | 签名完整性/品牌仿冒/PUP 规则，只升不降 |
| `scripts` | 脚本检测链 | 开 | BAT/VBS/PS1/JS/HTA 证据组合，最高可疑 |
| `fpguard` | 误报治理 | 开 | 安装器/卸载器/驱动联装/签名失效等证据型降级 |
| `receptor` | Receptor 行为模拟 | 开 | unicorn 指令级 API 序列，不真执行 |
| `vision` | Bitremal 视觉分支 | **关** | 多模态视觉模型，慢；权重 0 时默认不加载 |
| `sandbox` | 沙箱动态分析 | **关** | 需要外部沙箱服务；失败按 incomplete，不当干净 |

别名：`ml`/`neuron` = tree+cnn；`rules` = yara；`heuristics` = yara+modern；
`unpack` = enzyme+packers；`behavior` = receptor；`all` = 全部。

## 2. CLI

```powershell
# 看清单
.venv\Scripts\python.exe -m dreamav scan --list-engines

# 只开树模型 + 哈希 + 现代层（最快路径）
.venv\Scripts\python.exe -m dreamav scan <path> --engines tree,hashes,modern

# 默认集合里排除视觉/沙箱（等价于默认）
.venv\Scripts\python.exe -m dreamav scan <path> --engines -vision,-sandbox

# 全开（含 vision；sandbox 还需要 config sandbox.enabled=true）
.venv\Scripts\python.exe -m dreamav scan <path> --engines all
```

多进程扫描（`--processes N`）会把同一份 `engines` 传给 worker，判定口径一致。

## 3. 配置文件（config.json）

```json
{
  "engines": { "enabled": ["tree", "cnn", "yara", "modern", "scripts"] },
  "sandbox": { "enabled": true, "endpoint": "http://127.0.0.1:8765" }
}
```

`null`（默认）表示各引擎用自己的默认值；数组里写 `"-vision"` 表示在默认集合上排除。
优先级：**显式 engines 参数 > config engines.enabled > 旧 use_* 布尔参数**。
旧参数（`--no-tree/--no-cnn/--no-yara/--no-enzyme`）保持兼容。

## 4. GUI（WebView2）

扫描按钮旁「扫描选项」→「引擎开关（只跑勾选的）」：
14 个复选框 + **默认 / 全开** 按钮；至少勾一个才能开始扫描。
选项面板加高并支持滚动（`style.css` 的 `.options/.engine-grid`）。
选中列表通过 `start_scan` 的 `options.engines` 传给后端；
后端 `ScanEngine.describe()["engine_selection"]` 会回报实际启用集合，GUI 引擎页可见。

## 5. HTTP API

```json
POST /api/start_scan
{"args": [{
  "targets": ["C:\\Windows\\System32"],
  "options": {"engines": ["tree", "cnn", "modern"], "depth": 2}
}]}
```

`options.engines` 省略时走默认（并兼容旧的 `cnn/yara/enzyme/tree` 布尔字段）。

## 6. 语义与安全

- **显式选择就是全集**：只加载/运行勾选的引擎；未勾选的引擎不加载模型、不跑规则。
- `enzyme` 隐含需要 PEiD 壳提示：即使没勾 `packers`，也会加载 PEiD 用于壳名/提示，
  但不再把壳信息当作独立报告项。
- `sandbox` 只有在 `engines` 里选中 **且** `config.sandbox.enabled=true` 时才会提交样本；
  默认关，且只对静态判 clean 的文件跑（`sandbox.run_on=clean`）。
- 缓存命名空间包含最终引擎集合：`tree` 关掉后不会复用带树模型的旧判定。
- 勾选不存在的引擎名会 **直接报错并列出合法值**（不会静默忽略）。

## 7. 回归

`tests/test_engine_selection.py`：5 条用例（清单唯一性、别名/排除/all、未知引擎报错、
显式选择覆盖旧参数、旧参数路径兼容）。全量 `pytest -q tests/` 24 passed。
