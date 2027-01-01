# 银狐样本分析：SogouExplorer_Setup_x64_2100120000.exe（2026-11-22）

## 结论

* 文件：`exe/SogouExplorer_Setup_x64_2100120000.exe`，**166,362,979 字节**；
* SHA256：`98cb31a653ff905956950224bb71d9be8ab275c51c191a737409db4d773e5c7a`；
* 引擎判定：**malicious 0.9999**（`Neuron:Trojan.Generic`，树模型 0.9999，YARA 0 命中，无签名）；
* **静态拆包失败**：外壳是伪造的 Inno Setup（版本号 5.8.5、头部字段非法），165.5MB overlay
  熵 8.0、无 PE/ZIP/7Z/RAR/CAB 内嵌结构；真实载荷被加密，静态拿不到。
* 已做：把可提取的 **外壳 stub + 22 个 PE 资源** 分别喂给模型，按模型判定生成黑白清单；
  其中 stub 本身被判 **malicious 0.9993**，22 个资源全部 clean 0.34（非 PE 数据）。
* 顺带修了一个**实测漏洞**：魔改 Inno 走 7z 的 PE 节区/资源回退时，原来会被当成
  「完整拆包、内层清白」，从而把外壳洗成 clean；现在标记 `partial`，不再触发 §6.7 豁免。

## 检测证据

```
verdict malicious score 0.9999 detection Neuron:Trojan.Generic
engines: tree_aux/tree 0.9999, cnn 0.014, knn 0.4, modern 0.0, openset 0.004
reasons: 树模型极端确信；PE 校验和有效；残留 PDB；调试目录；
         导入 AdjustTokenPrivileges/HeapAlloc/OpenProcessToken 等；
         字符串命中 http://、\\.、AES、encrypt、password；PE 末尾 165,508,963 字节附加数据
```

版本信息是伪造的（无签名）：
`CompanyName = "Yugoslav Loaded Embarrassed"`、`ProductName = "Savvy Smart Authority"`、
`LegalCopyright = "Microsoft Corat. Amp resed."`（明显拼写错误，冒充 Microsoft）。

## 为什么静态拆不开

| 尝试 | 结果 |
|---|---|
| `innoextract 1.9`（支持到 Inno 6.0.5） | `Unexpected setup data version: 5.8.5`；头部字段 `Alpha Format=77`、`Auto Boolean=20/18` 非法，流解析失败 |
| 把版本串改成 5.6.1/5.6.2/5.5.7/5.5.3 再试 | 仍是 `Stream error while parsing setup headers`（说明不是简单版本号不识别，头部结构本身被改坏/加密） |
| 7-Zip 26.06 | `Cannot open the file as archive` |
| 全文件 PE/归档 magic 扫描 | overlay 内 **0 个** 合法内嵌 PE；0 个 ZIP/7Z/RAR/CAB；几处 gzip/zstd magic 解压均失败（随机碰撞） |
| 区域熵 | stub 6.64；Inno 头所在区 7.12；**overlay 8.000 / 尾部 1MB 8.000** → 加密或高压缩 |

overlay 起点 854,016；末尾 1,016,917 字节又出现一个
`Inno Setup Setup Data (5.8.5)` 头但后续同样熵 8.0 —— 判断为**加密的安装数据/载荷**，
需要运行时（解密器/内存 dump）才能取出，静态拆包到此为止；没有虚报「已拆开」。

## 可提取产物与模型评分（`data/reports/sogou_artifacts.csv`）

| 文件 | 大小 | 模型判定 | 说明 |
|---|---|---|---|
| `sogou_stub.exe`（PE 外壳） | 854,016 | **malicious 0.9993**（tree 0.9993） | 魔改 Inno 外壳；修复后不再被 §6.7 洗白 |
| 22 个 PE 资源导出（图标/清单/版本等） | 16B–27KB | clean 0.34 | 非 PE 数据；只能作为静态资料，**不要当白 PE 训练** |
| `sogou_overlay.bin` | 165,508,963 | 不适用 | 熵 8.0 的加密载荷，未解出 |

**黑白分开喂模型**：
* 黑：`data/corpus/manifest_sogou_black.csv` = 外层安装包 + stub（family=SilverFox）；
* 白：`data/corpus/manifest_sogou_white.csv` = 22 个资源数据（kind=data，仅作 holdout/资料，
  不参与 PE 特征训练，避免把「外壳资源」当白 PE）；
* 样例哈希已加入 `data/models/hash_blacklist.txt`，精确命中不再依赖模型。

## 修复的拆包漏洞

`SogouExplorer` 的 PE 外壳单独扫描时，`innoextract` 失败 → 7z 以 **PE 格式**导出
22 个节区/资源 → 原逻辑把它当「完整拆包」，§6.7 以「内层 PE 0/0、非 PE 2 个、全部安全」
把树模型 0.9993 的外壳洗成 clean。

修复（`dreamav/packers/installer.py`）：
* 7z 对 PE 的节区/资源导出返回专用标识 `7z-pe-metadata`；
* `UnpackerReport.partial = True`，理由「Inno 头损坏/伪造：7z 只提取 PE 节区/资源，不是安装树」；
* §6.7 的 `complete` 条件要求 `not partial` → 不再豁免。

验证：fresh scan stub（避开缓存）→ **malicious 0.9993**；回归测试
`tests/test_installer_inno_resource_fallback.py` 通过。

## 限制 / 下一步

1. 真实二阶段载荷在加密 overlay 里，静态看不到；要拿到需要**沙箱运行 + 内存 dump /
   网络行为捕获**，或拿到解密后的安装器；
2. 22 个资源是 Inno 外壳数据，不是独立软件；已按 data 处理，未混入 PE 训练白样本；
3. 银狐家族检测目前靠外层模型 0.9999 + 精确哈希；如果用户后续提供更多银狐样本，
   建议做「伪造 Inno 元数据 + 高熵 overlay + 解包失败」的组合启发式规则（避免单靠元数据）。
