# Anvil-SAMS 接入说明（可选原生后端）

> 结论先说：**已接入**，作为 `PeidMatcher.scan` 的**可选**原生掩码后端；DLL 缺失/加载
> 失败/异常时自动退回原来的 pyahocorasick 锚点实现，行为不变。实测同一批 200 个
> 系统驱动上 `scan` **2.13 ms/文件（SAMS）vs 7.97 ms/文件（AC）= 3.7×**，命中列表
> **693/693 项逐字段一致**。

## 1. 为什么是「可选后端」而不是替换

- `peid.scan` 只在「识别到加壳」时触发（200 个驱动实测 1%），所以端到端收益被触发率
  稀释；但对**加壳样本批量分析**（一键脱壳、样本库普查）就是 3.7×。
- 原生 DLL 有供应链/ABI/许可成本，不能让它成为唯一路径：加载失败必须无感降级。
- 纯 Python 复刻 SAMS 实测 0.46×（更慢），不做。

## 2. 我们做了什么（自研部分与上游的边界）

上游只提供 `AnvilSamsCreateMasked / Search / Destroy`（掩码自动机）。接入层全部是自己写的：

| 位置 | 内容 |
|---|---|
| `third_party/anvil-sams/` | vendored 源码（**未修改**）+ 许可证 + 构建说明 |
| `tools/anvil-sams/anvil-sams-avx2.dll` | MSVC `/O2 /MT /arch:AVX2` 构建（快 5~10%；只在 CPU 支持 AVX2 时加载） |
| `tools/anvil-sams/anvil-sams.dll` | 便携构建（无 AVX 指令，老 CPU 回退） |
| `dreamav/scan/sams.py` | ctypes 绑定、掩码位图构建、**AVX2 能力探测与双 DLL 选择**、可用性缓存、异常隔离 |
| `dreamav/packers/peid.py` | 只把「非入口点、非全通配」签名送进掩码机；结果按（偏移, 首字节桶, 签名序）排序截断，与旧实现逐字段同语义；EP 签名/全通配签名仍走原路径 |
| `packaging/dreamav.spec` | 发布包带上两个 DLL 与 MINT 许可证/NOTICE（分发义务） |

关键工程决定：

1. **只送有意义的签名**：EP-only 签名在 `match_at` 里只试一次，没必要进自动机；
   全通配签名（任何偏移都命中）会让输出爆炸，保持旧的 8 条上限逻辑。
2. **掩码语义零转换成本**：PEiD 的 `??/?A` 本来就是「每字节允许集合」，直接展开成
   256 位位图交给 DLL，命中即已验证，不再做 Python 逐字节比较。
3. **偏移换算**：DLL 的 `position` 是命中最后一个字节下标（含），起点 =
   `position - length + 1`（这个 off-by-one 在 `tools/test_peid_parity.py` 里被抓到并修正）。
4. **失败隔离**：加载/构建/搜索任何一步异常都回退旧路径，并只在 `describe()` 里记录原因。

## 3. 实测

```text
文件集：C:\Windows\System32\drivers\*.sys 200 个
冷启动索引（含 231 条非 EP 签名掩码构建）：281.6 ms（进程内缓存后 ~1 ms）
scan（5 次取最快）：AVX2 2.22 ms/文件  vs  便携 2.33 ms/文件  vs  AC 7.97 ms/文件
AVX2 相对便携约 +5~10%（同一进程内交替排序取最小值，避开负载漂移）
自动机：节点 10,959；内存 5.0 MB
一致性：tools/test_peid_parity.py → 693/693 项逐字段一致（含半字节通配、limit 边界）
```

AVX2 不是无条件启用：加载前用 `kernel32.IsProcessorFeaturePresent(40)` 判断 CPU 是否
支持 AVX2，支持才加载 `anvil-sams-avx2.dll`，否则回退 `anvil-sams.dll`（便携版）。
这样既拿到 AVX2 的性能，又不会在无 AVX2 的机器上因非法指令崩进程。

## 4. 许可与分发

- 上游是 **MINT 1.0 + MINT-CODE 1.0**，不是 MIT/Apache：分发二进制必须保留版权/许可
  声明并注明来源。发布包会把 `LICENSE-MINT`、`LICENSE-MINT-CODE`、
  `MINT-COMPONENTS.toml`、`README.md` 放到 `third_party/anvil-sams/`。
- 我们**没有修改**上游源文件，因此不触发 CODE 模块的「修改文件必须公开」义务；
  对 `dreamav/scan/sams.py`、`peid.py` 的改动属于我们自己的文件，不受其约束。
- 重建：`tools/anvil-sams/build.cmd`（需要 VS x64 工具链；构建产物可复现）。

## 5. 如何关闭

- 删掉/改名 `tools/anvil-sams/anvil-sams.dll`，或设 `DREAMAV_SAMS_DLL` 指向不存在的
  路径即可退回纯 Python/AC 路径；不需要改代码、不影响判定。
