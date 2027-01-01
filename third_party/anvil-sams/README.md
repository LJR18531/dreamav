# Anvil-SAMS（vendored，上游源码未修改）

- 上游：https://github.com/LoveProgrammingMint/Anvil-SAMS
- 版本：v0.1（release tag `V0.1`，源码 `src/sams.cpp` + `include/anvil-sams/sams.hpp`）
- 许可证：**MINT 1.0 + MINT-CODE 1.0**（见同目录 `LICENSE-MINT` / `LICENSE-MINT-CODE`，
  组件映射见 `MINT-COMPONENTS.toml`）。本项目**未修改**上游源码文件；二进制分发义务
  （保留版权/许可声明、注明来源）由打包脚本把许可证与 NOTICE 一起放进发布包
  `third_party/anvil-sams/`。
- 我们的构建（可复现，不依赖上游预编译产物）：

```bat
tools\anvil-sams\build.cmd
```

脚本用 MSVC x64 同时产出两版：

- `tools/anvil-sams/anvil-sams.dll`（portable，`/MT`，无 AVX2 指令）
- `tools/anvil-sams/anvil-sams-avx2.dll`（`/arch:AVX2`，CPU 支持时优先加载）

`dreamav/scan/sams.py` 通过 ctypes 绑定上游 v0.1 的**全部 8 个导出**，DLL 缺失、导出
不全或加载失败时自动退回 pyahocorasick/旧实现：

```c
void* AnvilSamsCreate(const uint8_t* const* patterns, const uint64_t* lengths,
                      const uint32_t* pattern_ids, uint32_t pattern_count,
                      int32_t merge_outputs);
void* AnvilSamsCreateEx(const uint8_t* const* patterns, const uint64_t* lengths,
                        const uint32_t* pattern_ids, uint32_t pattern_count,
                        int32_t merge_outputs, const uint8_t* sample,
                        uint64_t sample_length, uint32_t hot_rows);
void* AnvilSamsCreateMasked(const uint64_t* masks, const uint64_t* lengths,
                            const uint32_t* pattern_ids, uint32_t pattern_count,
                            int32_t merge_outputs, const uint8_t* sample,
                            uint64_t sample_length, uint32_t hot_rows);
int64_t AnvilSamsSearch(void* handle, const uint8_t* text, uint64_t length,
                        SamsMatch* matches, uint64_t capacity);
void AnvilSamsDestroy(void* handle);
uint64_t AnvilSamsNodeCount(const void* handle);
uint64_t AnvilSamsHotRows(const void* handle);
uint64_t AnvilSamsMemoryBytes(const void* handle);
```

- 精确字面量走 `AnvilSamsCreate` / `AnvilSamsCreateEx`（`ExactMatcher` /
  `LiteralMatcher`，`merge_outputs=1` 保证后缀/重叠模式输出）；掩码匹配走
  `AnvilSamsCreateMasked`（`MaskedMatcher`）。
- 掩码布局：每个字节位置 4 个 `uint64_t`（256 位允许集合，位 `b` 表示允许字节 `b`）。
- `SamsMatch.position` 是命中**最后一个字节**的下标（含），调用方换算起点
  `position - length + 1`。
- `sample`/`hot_rows` 透传给 `CreateEx`/`CreateMasked`，节点数 ≥65536 时由上游
  选择热点行；`AnvilSamsNodeCount`/`AnvilSamsHotRows`/`AnvilSamsMemoryBytes`
  通过匹配器的 `nodes`/`hot_rows`/`memory_bytes` 暴露。
- 运行诊断：`python -m dreamav.scan.sams`（输出 JSON，包含自检与 DLL 路径），
  设置 `DREAMAV_SAMS_DLL=0` 可彻底关闭原生后端。
