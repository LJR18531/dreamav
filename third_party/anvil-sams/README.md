# Anvil-SAMS（vendored，未修改）

- 上游：https://github.com/LoveProgrammingMint/Anvil-SAMS
- 版本：v0.1（release tag `V0.1`，源码 `src/sams.cpp` + `include/anvil-sams/sams.hpp`）
- 许可证：**MINT 1.0 + MINT-CODE 1.0**（见同目录 `LICENSE-MINT` / `LICENSE-MINT-CODE`，
  组件映射见 `MINT-COMPONENTS.toml`）。本项目**未修改**上游源码文件；二进制分发义务
  （保留版权/许可声明、注明来源）由打包脚本把许可证与 NOTICE 一起放进发布包
  `third_party/anvil-sams/`。
- 我们的构建（可复现，不依赖上游预编译产物）：

```bat
call "<Visual Studio>\VC\Auxiliary\Build\vcvars64.bat"
cl /nologo /LD /MT /O2 /std:c++20 /EHsc /DSAMS_EXPORTS ^
   /I third_party\anvil-sams\include ^
   /Fo:tools\anvil-sams\ /Fe:tools\anvil-sams\anvil-sams.dll ^
   third_party\anvil-sams\src\sams.cpp
```

说明：没有加 `/arch:AVX2`（上游作者自编版用了 AVX2，在没有 AVX2 的机器上会
非法指令崩溃）；`/MT` 静态运行库避免额外 VC 运行库依赖。构建产物
`tools/anvil-sams/anvil-sams.dll`（~164KB），由 `dreamav/scan/sams.py` 通过
ctypes 加载；DLL 缺失或加载失败时自动退回 pyahocorasick 锚点实现。

我们只使用其「掩码自动机」导出：

```c
void* AnvilSamsCreateMasked(const uint64_t* masks, const uint64_t* lengths,
                            const uint32_t* pattern_ids, uint32_t pattern_count,
                            int32_t merge_outputs, const uint8_t* sample,
                            uint64_t sample_length, uint32_t hot_rows);
int64_t AnvilSamsSearch(void* handle, const uint8_t* text, uint64_t length,
                        SamsMatch* matches, uint64_t capacity);
void AnvilSamsDestroy(void* handle);
```

掩码布局：每个字节位置 4 个 `uint64_t`（256 位允许集合，位 `b` 表示允许字节 `b`）。
`SamsMatch.position` 是命中**最后一个字节**的下标（含），调用方换算起点
`position - length + 1`。
