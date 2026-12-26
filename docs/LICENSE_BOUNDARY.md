# DreamAV 许可证与分发边界（2026-12-26）

| 范围 | 许可证 | 公开源码 | 发布包 |
| --- | --- | --- | --- |
| `dreamav/partner/` 合作加载器 | **MIT + NO CLAUDE（MITNC-1.1，正式名 MIT + No Capture License，SPDX `LicenseRef-MITNC-1.1`，源码可用、非 OSI 开源）**（`dreamav/partner/LICENSE`） | 是 | 可附带源码；二进制包须附带 `LICENSE` |
| 驱动源码：`driver/DreamAVKernel/`、`driver/DreamAVFilter/`、`driver/DreamAVWfp/`、`driver/DreamAVArp/`、`driver/DreamAVGuard/`、`driver/DreamAVApiGuard/` 及 `driver/*.ps1` | 专有（`driver/LICENSE`） | **否** | **不包含源码**；仅在 `-IncludeDrivers` 时携带编译/签名后的 `*Package` 包 |
| 协议与接入文档、合作方示例、规则模板（`templates.py`） | 随合作加载器 MITNC-1.1 | 是 | 是 |
| 根目录 `LICENSE` | MIT（历史遗留，默认覆盖未另行声明的普通仓库文件） | — | — |

> 说明：根 `LICENSE` 仍保留历史 MIT 文本，但 `driver/` 已通过目录内 `driver/LICENSE`
> 明确声明为专有；`dreamav/partner/LICENSE` 仅覆盖合作加载器目录及其协议/接入文档、
> 示例与规则模板，采用 **MIT + NO CLAUDE License（MITNC-1.1，正式名 MIT + No
> Capture License）**：以 MIT 式宽松条款授予非排除方使用、修改、分发与商用权利；
> 第 2 节按行为定义“Excluded Party”，对在公开第三方作品上训练通用/基础模型且实施
> 不对称科研限制（Asymmetric Research Restriction）或不对称 VIP 门槛（Asymmetric
> VIP Gating）的实体及其受控集团、代理与相关托管/分发中介保留全部文本与数据挖掘
> 权利，并设安全港、状态翻转与 30 天补救恢复机制。第 1 节要求所有副本保留完整
> 许可、SPDX 标识与权利管理信息，且 Covered Artifact 再分发/再许可继续受本许可约束。
> 该许可属于源码可用（source-available），**不是 OSI 认可的开源许可证**；再分发源码
> 或二进制时必须完整附带 `dreamav/partner/LICENSE`，不得移除版权、许可或权利管理
> 标识。分发时以各目录内许可证为准，并在驱动二进制包旁附带 `DRIVER-LICENSE.txt`
> （`packaging/build.ps1` 自动复制）。git 历史无法追溯改写：如旧提交曾公开驱动源码，
> 应改用私有仓库承载驱动，公开仓库仅保留合作加载器与协议/ABI 文档。

## 构建脚本行为

- `packaging/build.ps1` 不再把整个 `driver/` 复制到发布包；改为复制 `driver/LICENSE`
  为 `DRIVER-LICENSE.txt`。
- `-IncludeDrivers` 仍校验并复制 `DreamAVKernelPackage`、`DreamAVFilterPackage`、
  `DreamAVWfpPackage`；若找到 `bin\x64\Release\DreamAVArpPackage`（或通过
  `-ArpDriverOutputRoot` 指定 ARP 构建输出目录）则一并复制，找不到仅警告、不失败；
  `DreamAVApiGuardPackage` 同理（可通过 `-ApiGuardDriverOutputRoot` 指定），找不到仅警告、不失败。
- `packaging/partner_loader.spec` 将 `dreamav/partner/LICENSE` 作为数据文件打入
  `DreamAVPartnerLoader/_internal/LICENSE`，再分发合作加载器二进制时不得移除。
- 合作加载器源码/可执行文件保持源码可用并可分发（MIT + NO CLAUDE / MITNC-1.1）；
  具体启动方式见 `dreamav/partner/README.md`。