# 火绒安装包解包案例（4.19107火绒.exe，2026-11-22）

## 输入

* `D:\LJR\20260419\4.19107火绒\4.19107火绒.exe`，226,232,022 B；
* 格式：**NSIS**（`NullsoftInst`），7-Zip 26.06 可完整拆开；
* 外层判定：clean（安装器外壳分被 §6.7 豁免，内层 16 PE 复扫无恶意）。

## 第一层：外层 bundle（6 个文件）

| 文件 | 大小 | 模型判定 | 签名/身份 | 归类 |
|---|---|---|---|---|
| `sysdiag-all-x64-6.0.8.5-2026.01.11.1.exe` | 67,974,896 | **clean 0.0**（修复后） | 北京火绒网络科技 | **white** |
| `DuiLib_u.dll` | 500,792 | clean | Tencent | **white** |
| `GameBox.exe` | 1,507,896 | clean | Tencent（QQGameBox） | **white** |
| `user.dat` | 2,416 | clean | 数据 | data（非 PE） |
| `Utility.dll` | 100,736 | suspicious 0.74 | Intel Innovation（签名） | **gray** |
| `AweSun_x16_x64_16.3.0.29006.exe` | 161,044,416 | malicious 0.893 | 上海贝锐（向日葵远控） | **gray**（正规远控，PUP 倾向） |

> 这个「火绒安装包」实际是捆绑器：火绒 + 向日葵远控 + QQ 游戏盒子。

## 第二层：火绒本体（sysdiag）再拆

`sysdiag-all...exe` 自身也是 NSIS，7z 拆出 **23 个文件（16 个 PE）**：

```
$PLUGINSDIR\AccessControl.dll, DB5Upgrade.exe, DuiLib.dll, inst.ui,
installer-helper.dll, nsExec.dll, sha256_fix.exe, sqlite.dll, System.dll
$SYSDIR\drivers\hrelam.sys, sysdiag.sys
$_14_\dist-tree-main.zip, dist-tree-main-vdb.zip
$_1_\Huorong\Sysdiag\db\splock.db
LocalUpgrade\jansson.dll, libcodecs.dll, libcurl.dll, libxsse.dll,
              LocalUpgrade.exe, upgrade.dll
LICENSE.3rd / libcodecs / libdt
```

模型复扫：**19 clean / 3 malicious / 1 suspicious**。

* white（15 个 PE）：sysdiag 本体 + 火绒驱动 `sysdiag.sys`、`hrelam.sys` + `LocalUpgrade/*` + `installer-helper.dll`、`DuiLib.dll`、`sqlite.dll` 等；
* gray（不训练）：
  * `$PLUGINSDIR\System.dll`、`nsExec.dll`、`AccessControl.dll`：**通用 NSIS 插件**，模型给 0.87–0.997，但它们是正常安装器插件（同类插件也常被恶意安装包复用）；
  * `sha256_fix.exe`：火绒签名的修复工具，0.74 可疑；
* black：**本 bundle 内没有真实恶意文件**（AweSun 是正规远控，列 gray 而不是 black，避免污染黑样本）。

`dist-tree-main.zip` / `-vdb.zip` 解出 128 个数据文件（病毒库/升级数据），无 PE。

## 黑白分开喂模型

* 白清单：`data/corpus/manifest_huorong_white.csv`（15 个 PE，family=Huorong）；
* 灰清单/明细：`data/reports/huorong_artifacts.csv`（29 条：white 15 / gray 6 / data 8）；
* 黑清单：无（不把正规远控/NSIS 插件硬塞黑样本）。

## 顺带修复：可信签名安装包被内层 0.5x 可疑项拖成「可疑」

问题：`enzyme_overrode`（内层分数压过外壳）一旦置位，§6.7 的 `not enzyme_overrode` 会跳过清白豁免。
结果火绒 sysdiag（签名有效、内层 16 PE 无恶意、最高只是 AccessControl.dll 0.53）被判 suspicious 0.53。

修复（`dreamav/scan/engine.py`）：
* 外层条件去掉 `not enzyme_overrode`；
* 新增 `override_ok`：若 `enzyme_overrode` 成立，仅当**签名有效且厂商在可信名单**、
  内层 verdict=`suspicious` 且分数 <0.7 时，仍允许 §6.7 判 clean；
* 可信名单加入中文厂商：`火绒`、`贝锐`、`深信服`，以及 `huorong`/`oray`/`sangfor`；
* 恶意内层（≥0.7 或 verdict=malicious）仍然不放行。

验证：fresh scan `sysdiag-all` → **clean 0.0**；`DuiLib_u.dll`/`GameBox.exe` clean；
AweSun/Utility.dll 仍保持 gray 判定（不因签名直接放行）。

回归：`tests/test_trusted_publisher_huorong.py` + 安装包相关 13 项测试通过。

## 备注

* 火绒安装包可以拆（NSIS → 7z），但其内层**没有恶意载荷**；真正的银狐样本
  `SogouExplorer_Setup_x64_2100120000.exe` 是另一种情况：Inno 头伪造 + 165MB 加密 overlay，
  静态拆不开（详见 `docs/SOGOU_SILVERFOX_CASE.md`）。
