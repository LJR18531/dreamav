# TriplePrism / 工具链构建（2026-12-06）

## 工具链

当前环境原本没有 C++ 编译器。已配置：

- CMake 4.4.4（winget）
- Ninja 1.13.2（winget）
- Zig 0.17.1（PyPI 镜像下载安装，提供 `zig c++`）
- LLVM/GitHub 下载受网络限制，未使用

## 构建

源：`data/external/TriplePrism-master`

```powershell
.venv\Lib\site-packages\ziglang\zig.exe c++ -shared -O2 -std=c++20 `
  -DTRIPLEPRISM_EXPORTS -Iinclude -Isrc `
  src\decoder.cpp src\mnemonic.cpp src\tables.cpp -o tripleprism.dll
```

产物：`data/external/TriplePrism-master/tripleprism.dll`（266,752 B）

验证：`ctypes.CDLL` 可加载，`TriplePrismDecodeX64` 可调用。

## 特征

新增 `dreamav/features/tripleprism_features.py`，1013 维：

- 875 个 mnemonic 直方图
- 128 个 mnemonic 2-gram 哈希转移
- 10 个控制流/覆盖率统计

只在可执行节上线性扫描，限制每节 4MB；不执行样本。

### 覆盖率

- train/val：254,563 / 255,393 成功（830 个解析失败）
- 外部评测可映射：18,079 条

### mnemonic-only 模型

- 训练 179,834（89,917 + 89,917）
- fixed_test：recall 87.30%，FPR 0.066%
- live_heldout：recall **53.79%**
- wave7b：51.69%
- wave6：54.89%

单独 mnemonic 不够；它是增量特征，不是替代模型。
