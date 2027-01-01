# V21 训练数据（11,146 恶意 : 12,261 良性）构建记录

> 生成时间：2026-11-21T19:36:56　|　工作目录：`E:\le\0Safe\my2dream`
>
> 范围：只做数据工程（清单 + 特征缓存 + 校验），**未训练任何模型，未修改 `data/models`**。

## 1. 结论

| 对象 | 路径 | 结果 |
|---|---|---|
| 训练清单 | `data/corpus/manifest_v21_train_1to11.csv` | 23407 行；恶意 11146 : 良性 12261（1:1.1000） |
| 特征缓存 | `data/cache/v10/v21_11/features.npz` | X (23402, 1653) float32；y 恶意 11141 : 良性 12261（1:1.1005） |
| 评估集污染 | 13,397 条良性 FPR 口径 | 零污染：新增 1,115 条与评估集并集交集 0；整个缓存与良性评估集交集 0 |
| 抽取失败 | 1,121 条增量（6 条 v17 补漏 + 1,115 条新良性） | 5 条失败，全部为 v17 恶意样本；新增良性 0 失败 |

**与目标的差异（如实报告，未补零向量）**：目标 11,146:12,261；实际缓存 11,141:12,261。少 5 条全部是 v17 的恶意样本，单样本 20s 超时；良性精确达到 12,261，因此最终比例为 1:1.1005，而不是 1:1.1。

## 2. 清单构成

- v17 原样保留前 **22292** 行（逐字段一致，已验证 prefix_equal=True），列名 `sha256, label, size, family, kind, locator`。
- 追加 **1115** 条良性（sha 唯一、locator 全部存在、size 全部 >0、不在 v17、不在任何评估集、不在恶意 sha 并集）。
- 新良性按 `sha256` 排序选取，确定性；选取明细见 `data/cache/v10/v21_11/selection.json`。

## 3. 新增 1,115 条良性来源分布

### 3.1 选取类别

| 类别 | 条数 | 说明 |
|---|---|---|
| verified_pe | 1041 | 源清单 sha 与磁盘字节一致，扩展名属于 PE 类 |
| rehashed_changed_pe | 45 | 文件被系统/软件更新，按当前字节重算 sha/size 后纳入 |
| verified_msi_filler | 29 | MSI 非 PE，按 sha 排序补足到 1,115；kind=msi |

按扩展名：PE 类（.dll/.exe/.sys/.cpl/.ocx/.pyd/.node/.scr）共 **1086** 条，其中 PE 解析成功 **1084** 条（2 个 .dll 实际不是 PE）；MSI **29** 条，不计入 PE。

### 3.2 按候选池

| 候选池 | 新增条数 |
|---|---|
| manifest.csv (system pool) | 842 |
| wave7_benign | 110 |
| incoming_benign | 156 |
| wave8_benign | 6 |
| wave6 | 1 |

说明：`manifest.csv` 池中的 13,397 条良性评估 sha 已全部排除；wave7/wave8 的 110+6 条、wave6 的 1 条在旧 v9/v10 聚合清单里也出现，但按来源归到 wave7/wave8/wave6。

### 3.3 按扩展名与路径来源

| 扩展名 | 条数 |
|---|---|
| .dll | 671 |
| .exe | 352 |
| .sys | 32 |
| .msi | 29 |
| .pyd | 22 |
| .node | 6 |
| .scr | 1 |
| .cpl | 1 |
| .ocx | 1 |

| 磁盘来源 | 条数 |
|---|---|
| C:\Program Files* | 549 |
| C:\Windows | 309 |
| C:\ProgramData | 48 |
| other drive (D:/E:) | 35 |
| repo data/raw | 157 |
| C:\Users | 17 |

大小：min 2,560 B，p50 421,360 B，p90 20,685,086 B，max 286,224,240 B；合计 10,135.6 MB；>8MB 245 条，>64MB 52 条，>256MB 2 条。

## 4. 评估集排除

| 清单 | 行数 | 良性 | 恶意 | 唯一 sha |
|---|---|---|---|---|
| manifest_benign_hn_eval.csv | 6775 | 6775 | 0 | 6775 |
| manifest_benign_hn_pool.csv | 6622 | 6622 | 0 | 6622 |
| manifest_eval_engine.csv | 5156 | 4000 | 1156 | 5015 |
| manifest_live_heldout.csv | 1015 | 0 | 1015 | 1015 |
| manifest_live_oct_heldout.csv | 141 | 0 | 141 | 141 |
| manifest_unseen_benign.csv | 13397 | 13397 | 0 | 13397 |
| manifest_unseen_benign_4k.csv | 4000 | 4000 | 0 | 4000 |
| manifest_unseen_mal.csv | 72 | 0 | 72 | 72 |
| manifest_v10_eval_mal.csv | 72 | 0 | 72 | 72 |
| manifest_v17_test_mal.csv | 1015 | 0 | 1015 | 1015 |
| manifest_wave10_heldout.csv | 677 | 0 | 677 | 677 |
| manifest_wave8_heldout.csv | 27 | 0 | 27 | 27 |

- 全部评估清单 sha 并集：**15,188**；其中良性评估并集：**13,397**。
- 关系（已实测）：`manifest_benign_hn_eval`(6,775) ⊂ `manifest_unseen_benign`(13,397)，`manifest_benign_hn_pool`(6,622) ⊂ 同一 13,397，且 6,775 + 6,622 = 13,397；`manifest_unseen_benign_4k`(4,000) ⊂ 13,397；`manifest_eval_engine` 的 4,000 条良性恰好等于 4k。因此排除 `manifest_unseen_benign` 就覆盖全部 13,397 条良性评估 sha。
- 新增 1,115 条良性 ∩ 全部评估集 = **0**；∩ 良性评估集 = **0**；∩ v17 = **0**；∩ 恶意 sha 并集 = **0**。
- 整个 v21 缓存 ∩ 良性评估集 = **0**。
- 整个 v21 缓存 ∩ 全部评估清单 = **724**，全部是 label=1 的 v17 原有恶意样本（wave10_heldout 677 + manifest_unseen_mal 47；v17 既定策略把前者并入训练，后者同一批也在 manifest_v10_eval_mal）。**这不是本次新增**，本次新增良性在评估集里的交集为 0。

**判定：13k FPR 主口径（manifest_unseen_benign）与 4k held-out 均未被污染。**

## 5. 45 条「系统更新后重算 sha」明细

45 条样本在本机被系统/软件更新，清单旧 sha 已不匹配磁盘字节。使用当前字节重算 sha256 与 size；全部仍为本机良性系统二进制（原清单 label=0，位于 C:\Windows / Program Files / D:/E: 本机软件目录）。重算后逐条复核：不在 v17、不在任何评估集、不在恶意 sha 并集。

| # | 原 sha256 | 新 sha256 | 当前 size | 路径 | 复核 |
|---|---|---|---|---|---|
| 1 | c44d88aaf6cfaee78704be2235255e2e2a58c141023dcd469351f86dcfb64e62 | 105e6f58db1dd986dd7e54dd03cbde0ebf16994396c0315593f5acebb2477d63 | 138,224 | C:\ProgramData\Qoder\Qoder Launcher\Qoder Launcher.exe | in_v17=0, in_eval=0, in_mal=0 |
| 2 | d3b6b1bbab981ab3152fab88e22e011dc0db499cbedbb2e1bef683b62ff7e5b1 | 1323105b985decf018ba6c40d74c1d2578e3f741a59993e187bc1fc18f14fd9c | 75,104 | C:\Windows\Microsoft.NET\assembly\GAC_32\Microsoft.KeyDistributionService.Cmdlets\v4.0_10.0.0.0__31bf3856ad364e35\Microsoft.KeyDistributionService.Cmdlets.dll | in_v17=0, in_eval=0, in_mal=0 |
| 3 | fe34cc47104f214e52d1ba2ce435c4e1d05bec8a039a6631ad3788be2516d00c | 191d9440a7215293036b7e2f5cd38fd51a09ae1b0752e11e0a6d54594e0d14bc | 59,392 | C:\Windows\SysWOW64\autofstx.exe | in_v17=0, in_eval=0, in_mal=0 |
| 4 | 746b84462e59e8cbfa2b7b70ad49313532b0636913cd9e3687cde7a582479a7f | 1e07834cd02a44d9a3eb4f6b00cbd9f172c593e36f73882025dc4b7be0076747 | 217,088 | C:\Windows\System32\setupcln.dll | in_v17=0, in_eval=0, in_mal=0 |
| 5 | adb9fa8bd45aabb5b0f2efc8f49727ac07ea5547358e93f6797245f01aede5e8 | 2b04038107e1ce247eb0833ab5ba50db9ddc8fcbaf0cf944905f065c2fa8a656 | 5,836,104 | C:\Program Files (x86)\Microsoft\EdgeCore\Optimized\EBWebView\x86\EmbeddedBrowserWebView.dll | in_v17=0, in_eval=0, in_mal=0 |
| 6 | 95af7710ec1a13252283b3740a3efeeb7c014790f99dc9404d6aec426e5c6c4e | 3359925c8a9fb96901aa3643c3cc859cbad1cf64528d8a2fdaa24fede1c5a444 | 1,828,944 | C:\Windows\System32\AudioSes.dll | in_v17=0, in_eval=0, in_mal=0 |
| 7 | e55b6b041a89ca25aebd022fc1252d44e73d3a5cb03f69b54e74dfe98650b6e4 | 422353ab0340fbe017b1948db96670106873b7c4c1b33af34bb61fb7527c850e | 441,856 | C:\Windows\SysWOW64\MapConfiguration.dll | in_v17=0, in_eval=0, in_mal=0 |
| 8 | ac82abf6036e52de891e2bd7e191bf4d551b28ab31d6de62e085fc5c491a2742 | 44839a6d6c5850ffb18ba30f2ca378d552eeb088bce72025ae6934a686ae79a6 | 155,648 | C:\Windows\System32\Windows.Networking.Sockets.PushEnabledApplication.dll | in_v17=0, in_eval=0, in_mal=0 |
| 9 | a064b8f27436df4578e5198f499983d8e8b45535570f8905c1657bf9c4a390d9 | 4b44e2bebcb13df92ce86dffc107dbe7395a317e3fa49e1621cfdfc6ff7acf30 | 69,632 | C:\Windows\System32\TsUsbRedirectionGroupPolicyExtension.dll | in_v17=0, in_eval=0, in_mal=0 |
| 10 | 8cdd6d05266b810ce8712ebbc4ebada5b1d4fff7feeb6313dab5fbc1cf86659d | 4db78df7b52b6ee32f0e11813639cff6cf4da3cf4fe5d83ea6e7869e71dc7d50 | 654,680 | C:\Windows\System32\msv1_0.dll | in_v17=0, in_eval=0, in_mal=0 |
| 11 | 60aba2c8cfb1d574d8e6372bb7bc98f639235cbb4bf25c744d7764458a45761a | 506e89e6953af76e0d71e75a0ef099d1e9c9a6f0b897cbc5f085667c4e1efdd4 | 4,745,712 | D:\Program Files\Qoder\d3dcompiler_47.dll | in_v17=0, in_eval=0, in_mal=0 |
| 12 | 8aff7b9adb110508122711186a82788ad7e588456cc894b40a4c8e2e99e3251e | 5a5d94294e59d0c0ba1dbfe7a0e3eb5e3029e7972c65e8e432302110d7d3ec18 | 3,076,080 | D:\Program Files\Qoder\ffmpeg.dll | in_v17=0, in_eval=0, in_mal=0 |
| 13 | 696bca8ed732601a01d21597105794590818d8a8ee386374ab59fbc8af9ab778 | 5efc8b5d403532c80f23e4f0e3f891bcf9ed82fef64b3581be923f546f1e5e93 | 23,912 | C:\Program Files (x86)\Microsoft\EdgeUpdate\CopilotUpdate.exe | in_v17=0, in_eval=0, in_mal=0 |
| 14 | 9d70c68e1e21ae676647e65aa0a479b0b369e29b01bce5d14ca9f34db262d42b | 606eb5e4c2ab8c533f5fad7ad1e7576c9fe4bbcf71c832f68e038c585f7a01f5 | 205,824 | C:\Windows\SysWOW64\devicengccredprov.dll | in_v17=0, in_eval=0, in_mal=0 |
| 15 | 643f24dc6ee125298a0d5b5a4f6dc3be35c2563f6583d3b85766f1c0b0951db0 | 68eb0d4eab9633988d8e2253865b8e42d7e3e8aeda3fe1d3da17e91f6f6339bf | 81,920 | C:\Windows\System32\drivers\filetrace.sys | in_v17=0, in_eval=0, in_mal=0 |
| 16 | 57bf422d839c5de7227f5e9b80eaba5e33fd3f345cc0717fd3cd1c02bc7cbae1 | 6b9d5e52a3ad989e44dae312b716fd9bd870cc04ea6734c2d380f12be666cb8b | 290,816 | C:\Windows\System32\nduprov.dll | in_v17=0, in_eval=0, in_mal=0 |
| 17 | 6e84b057e4f52bc95d4f24a5e56d1b9a1a6df6864d50c9d6a4c997952cdd848b | 6bc3d18e7da4e17df73dd9ba640d68e7fcc4edb984d106369bf966121946bd97 | 380,928 | C:\Windows\System32\mssvp.dll | in_v17=0, in_eval=0, in_mal=0 |
| 18 | 13195cf8e9b6db8083a449c3513acf8647ef0bdd67dd91b45a0af907a39626b1 | 6d32cf0c9e56f5a98832e3c28224a5149636a93b5d3b4fa527c25ba57750cbe7 | 166,912 | C:\Windows\SysWOW64\PortableDeviceSyncProvider.dll | in_v17=0, in_eval=0, in_mal=0 |
| 19 | 991528fcaa736abfeb7f14c88cc797849d7465f37e7dbd22003daced632d7d61 | 75f425b389f2883c0587c10c7cb883fc7d4cdf082721505d5837725587e5fcd9 | 584,192 | C:\Windows\SysWOW64\wsecedit.dll | in_v17=0, in_eval=0, in_mal=0 |
| 20 | 795bc748aa74875e9e2898ac98f0728b41059757fe0dd9e1f453a4338b7db7a5 | 772e8ecce944c3e1f720b37acfa0b86a18d3456a142fbdeb1cd41130e5211398 | 576,000 | C:\Windows\SysWOW64\schannel.dll | in_v17=0, in_eval=0, in_mal=0 |
| 21 | bb0cae5ed0feca6df74406a099afa5e8794c5cc99fb5a69e8fe7a0877c60d2f0 | 78872ffff5be07152b5b389c0f477094d7b692743a36d4811c51fbaa7cc593b3 | 12,800 | C:\Windows\SysWOW64\Windows.Graphics.Printing.Workflow.Native.dll | in_v17=0, in_eval=0, in_mal=0 |
| 22 | 9419fe3d62f87e06435762b870a55a4705954c394ec49a49b6a32af9f8a1827b | 7967f6422458a6ee8db2d9f979ae28ac9384998816e079c75af3503b53684db9 | 212,992 | C:\Windows\System32\wbem\WMIADAP.exe | in_v17=0, in_eval=0, in_mal=0 |
| 23 | 1f0f202463df7b00b4d4352d7851386d8c34073de2c26ebd39bc99f22a003b1c | 877586101f9ae6e3b5afa9b4822a7bcaf429e455724f3928713624349b42074b | 831,488 | C:\Windows\System32\twinui.appcore.dll | in_v17=0, in_eval=0, in_mal=0 |
| 24 | 417391063bf833272ff1b4d2d4ef3b4bf091fac97e897389550f3d7ff7a78534 | 87a4f2c41e2250044242b91bfa582209ebad453f5c4eb098b607d7f846cf51c5 | 81,920 | C:\Windows\System32\bfscfg.exe | in_v17=0, in_eval=0, in_mal=0 |
| 25 | 90acc23dcc52ce4ba68149d6a757f53cecc16ef8965842b806e22eec36a152e2 | 8f31bdd4587402d0b12bd0d5a1424681b1ad59d5e59d6260841154186ce1ca94 | 282,624 | C:\Windows\System32\certprop.dll | in_v17=0, in_eval=0, in_mal=0 |
| 26 | c953be4953488820b7e890afaa02b570cdb807e49c778e43661d738cd7d45c1e | 9d411e7e2a50e3175ea8cdbe109d2e6605a2ebefc8a638a22e53c6ac9af8cd26 | 339,968 | C:\Windows\System32\rstrui.exe | in_v17=0, in_eval=0, in_mal=0 |
| 27 | 0e816201d51ac61c7b901959fd389271a348661e23b6327e8edc02ccef0aa8b5 | a2c0695e967f4684fb3f6796926a1b94ac5c6fd3033c5a97ffe428a49d8a4ae9 | 458,752 | C:\Windows\System32\SettingsHandlers_OneCore_PowerAndSleep.dll | in_v17=0, in_eval=0, in_mal=0 |
| 28 | 812acd48dee06f88d06da784d703189b1d0c9feefb1287541e111572218a80b5 | a4afcd6394253794a9eb7f3e5bcd518e27c810eae93664508c43bcc63f681349 | 258,048 | C:\Windows\System32\ngcrecovery.dll | in_v17=0, in_eval=0, in_mal=0 |
| 29 | 4d38ac5874be69480eb73e144263bab95f0801cb01a13e434b574f17eb5d76d9 | a7455a0d13f4f6241514e449824ab3b0dfb2d69989c8ae84136d0d1adc20f7fb | 196,472 | C:\Windows\SysWOW64\MicrosoftWebDriver.exe | in_v17=0, in_eval=0, in_mal=0 |
| 30 | 016689d6cf6065805adece7cc6f5af8cb7d8b8a3033e6a4d3708d874fca65ec8 | ae66862e1539727324be20a27095a79ccc41e29884b4ff11ce340cbe248dd60d | 189,440 | C:\Windows\SysWOW64\timedate.cpl | in_v17=0, in_eval=0, in_mal=0 |
| 31 | aacd934f38c4805676ec9bea6e1667939b1b3bb6be10f1c45645e53b752049ac | b012cbe0360a263c2d8d2d3ef10b84a2ddbeb906898dc12571c053fc31eaf53c | 184,320 | C:\Windows\System32\wscript.exe | in_v17=0, in_eval=0, in_mal=0 |
| 32 | 25c3765bbae3f21c20ecb91684d48f1a7f6ed79f510333c1c1365bed3928db78 | b23b9409626b5ac4f47cfee88bc751722bcc6727dcd44cfd73bf0caf4e57df9a | 124,440 | C:\Windows\SysWOW64\MP3DMOD.DLL | in_v17=0, in_eval=0, in_mal=0 |
| 33 | 904cc229a30b45b130b11f329056228b3ad369e71e806e9175c58e68c1e21a35 | b8925e6199fd0f845250427bc456a73807910bdd18c49f26ab1b8ce331fbd5ea | 384,000 | C:\Windows\SysWOW64\sysmon.ocx | in_v17=0, in_eval=0, in_mal=0 |
| 34 | b89e7f855dd58747b84658db85a65f3c5bd73729156ffe6b2b5f00346bb52066 | bcfc1251e935a0c31afc5f42c4a4628c2ad3a838bca5f01a32e56e988d29963a | 577,536 | C:\Windows\System32\modernexecserver.dll | in_v17=0, in_eval=0, in_mal=0 |
| 35 | 911ee0828c44f318cbff11234515d8a70bd74c49dfdf4ef467d904789d561af3 | be6009f6ace86b4cdf6a79207b736cabf59449591131392610de3ec7f0b5908d | 155,648 | C:\Windows\System32\CloudDomainJoinAUG.dll | in_v17=0, in_eval=0, in_mal=0 |
| 36 | ec3a63271d7dfe092cb54fe7aeb73fa055bc2fca078456ca60af675b16db7f26 | c073ce66e63624f71df59a2b1151d3b45ee2abaf371eca3062554092929c2dfa | 791,272 | C:\Windows\SysWOW64\rpcrt4.dll | in_v17=0, in_eval=0, in_mal=0 |
| 37 | ed640ecab38880d5be7d5664247021c8e04564ab7d2456143fb72e4a726909d3 | c3043ea13ff7955399ca89b6c23f97461ff8dac6fe9f276e6a8582dca5ce2adc | 4,119,368 | C:\Program Files (x86)\Microsoft\EdgeCore\Optimized\telclient.dll | in_v17=0, in_eval=0, in_mal=0 |
| 38 | eece73690a0ce1197550aaebb9aef6be97a67ca5073ee46a393809161f788281 | d002b58250fea1de68d965e68d410131fa29bcd9be083f2d311efeaddaa635a1 | 5,520,368 | D:\Program Files\Qoder\vk_swiftshader.dll | in_v17=0, in_eval=0, in_mal=0 |
| 39 | 0b8e30f44252e71b0de091cb3935d0d320d94595db8d81e4d188553c1261bfb5 | d9a2babd7371c54ee987f5dda8f8f5bc39f300fb31ccca7d9a50e2860160b574 | 918,016 | C:\Windows\SysWOW64\SearchIndexer.exe | in_v17=0, in_eval=0, in_mal=0 |
| 40 | 8818faa235a439ae9486fd4659f792e5f1a36a6ef8d0078a1af253b1cf666e70 | e0f7eae26fcca4ce4fb61b5d042f9403ea5adaf079da6fc5a4023417f37c0962 | 145,408 | C:\Windows\SysWOW64\LampArray.dll | in_v17=0, in_eval=0, in_mal=0 |
| 41 | 01c63076abccb8e109b32e098f7816a3b44f14564bf9e807ccff576f9007c4ae | e60834d6c5c38c5054f5ac1c28ee0b32eddcf324c5a871553d7b83c860e33b12 | 143,360 | C:\Windows\System32\packager.dll | in_v17=0, in_eval=0, in_mal=0 |
| 42 | c483f8817591e33cb46d2034dfe36d198e66a02c2995e5a65e85c3e8faf82f88 | e873a6c4d76afa7337b98c636ebf71b920d65b75a650ce4902d1c3762a76c2bd | 678,912 | C:\Windows\SysWOW64\wdc.dll | in_v17=0, in_eval=0, in_mal=0 |
| 43 | ec7e952addcbac380881e5cb9d7ebd4c2943aa5f366ed848b944e981e70641ca | e999b3dd145937a511359ec3be664b597f69d4a7970a517e37369616dd0b4f1c | 14,692,848 | D:\Program Files\Qoder\resources\app.asar.unpacked\node_modules\aoq-electron-sdk\prebuilds\win32-x64\AoqClientSdk.dll | in_v17=0, in_eval=0, in_mal=0 |
| 44 | fba64648916f419942f4e26ab74ede9058102ed027bdc3dec42045eb349fc5d2 | f4e88f9ab72e74142e76abd7b166eec0f9ae4d5b8a40c718757936f5223dbece | 98,304 | C:\Windows\System32\drivers\ndiscap.sys | in_v17=0, in_eval=0, in_mal=0 |
| 45 | 27e2f2c3295830652cfc7568497e5c5f4d1a3a856aed1d60a378d24e1d560ebc | f68ecad49ff0074e22bf5f7a6250b382616b32048c238ee7c99ccb0d68971eba | 800,240 | D:\Program Files\Qoder\resources\bin\dji_mic_button.node | in_v17=0, in_eval=0, in_mal=0 |

## 6. 47 条异常审计

47 条异常 = 45 条 sha 内容不符（按条件 1 重算后全部纳入，明细见 rehashed_changed_sha）+ 2 条源清单 locator 为空（实际文件在 manifest_wave8_benign.csv 有有效 locator 且哈希一致，但为保持清单行可追溯未纳入）。没有静默丢弃。

45 条内容已变的样本在上表逐条列出并全部纳入；下面是 2 条未纳入的（不是 sha 不符，而是源清单 locator 为空）：

| 路径 | 期望 sha256 | 实际 sha256 | size | 原因 | 处置 |
|---|---|---|---|---|---|
| E:\le\0Safe\my2dream\data\raw\wave8_benign\Microsoft\a4bba7701e35_vcredist_x64.exe | a4bba7701e355ae29c403431f871a537897c363e215cafe706615e270984f17c | a4bba7701e355ae29c403431f871a537897c363e215cafe706615e270984f17c | 7200744 | source_row_empty_locator | excluded_source_row_empty_locator |
| E:\le\0Safe\my2dream\data\raw\wave8_benign\Microsoft\843068991daa_VC_redist.x64.exe | 843068991daaa1f73ad9f6239bce4d0f6a07a51f18c37ea2a867e9beca71295c | 843068991daaa1f73ad9f6239bce4d0f6a07a51f18c37ea2a867e9beca71295c | 18731856 | source_row_empty_locator | excluded_source_row_empty_locator |

完整 47 条（含 45 条已纳入项）见 `data/cache/v10/v21_11/sha_mismatch_audit.json`。

## 7. 29 条 MSI 说明

29 条 MSI 全部 kind=msi，不计入 PE 计数。MSI 不是 PE：PEFeatureExtractor 的 ok=False，PE 结构字段为 0；但通用字节直方图/熵/字符串特征仍为非 0（v17 的 215 条 MSI 中仅 4 条是全 0 向量，本批 29 条也全为非 0 通用特征）。v17 训练集已有 215 条 MSI 同类先例。

证据：v17 缓存中 215 条 MSI 的 `ok` 全为 0（非 PE），但只有 4 条特征向量全 0；本批 29 条 MSI 的 `ok=False`、特征向量均非 0（通用字节/熵/字符串特征），PE 结构字段为 0。

## 8. 特征抽取

- base：`data/cache/v10/v17_all/features.npz`，22,286 条；v17 清单 22,292 条，其中 6 条不在 base（最终 5 条超时：3 条 Bifrose + 1 条 NetSupport + 1 条 Unknown；另 1 条 f5d6 已恢复）。
- 增量：1,121 条（6 条 v17 补漏 + 1,115 条新良性）。
- 首次：`--parallel 6`，块 64，块超时 30s，单样本 20s，175.9s；4 条恶意超时。并行模式下 parts 出现 7 个重复 sha、7 个样本漏抽（疑似临时文件名 pid+time_ns 碰撞；最终 npz 无重复 sha）。
- 修复：对 11 个缺失样本 `--parallel 1` 重抽，128.2s；6 条成功（6 条良性全部恢复），5 条恶意仍 >20s 超时。
- 最终：**23,402** 条；失败 **5** 条，全部恶意。

失败清单：

| sha256 | label | 家族 | size | 路径 | 原因 |
|---|---|---|---|---|---|
| 011f9c117fca91df9c6639c8d327e8b6520a790497201e54277744535014316a | 1 | Backdoor.Win32.Bifrose | 275,486 | E:\le\0Safe\my2dream\data\raw\wave10_mal\Backdoor.Win32.Bifrose\011f9c117fca_Backdoor.Win32.Bifrose.aerj | single-sample timeout/crash >20s |
| 1415138d75305515f3925e07d7e5abe11c08f1c21c733253aa789279ebd7509b | 1 | Backdoor.Win32.Bifrose | 421,470 | E:\le\0Safe\my2dream\data\raw\wave10_mal\Backdoor.Win32.Bifrose\1415138d7530_Backdoor.Win32.Bifrose.afmo | single-sample timeout/crash >20s |
| 3d6bfb61a125f6c630404cb63274223af97b1c2ce12c134a81b765dd986192cf | 1 | Backdoor.Win32.Bifrose | 253,831 | E:\le\0Safe\my2dream\data\raw\wave10_mal\Backdoor.Win32.Bifrose\3d6bfb61a125_Backdoor.Win32.Bifrose.aeyv | single-sample timeout/crash >20s |
| 8e2f63960ffe5e9fddf3e01085991c422625972e24397f81dfc9c39f8fd6f771 | 1 | NetSupport | 2,533,888 | E:\le\0Safe\my2dream\data\raw\incoming_mal\samples-2026-03_source\8e2f63960ffe_WtCPTu.dll_8e2f63960ffe5e9fddf3e01085991c422625972e24397f81dfc9c39f8fd6f771.exe | single-sample timeout/crash >20s |
| 87a180e1e975b060f55963476f966f3c9afe8e3794cc66ed1702ea909898d663 | 1 | Unknown | 539,648 | E:\le\0Safe\my2dream\data\raw\incoming_mal\samples-2026-08_source\87a180e1e975_540453966.exe_87a180e1e975b060f55963476f966f3c9afe8e3794cc66ed1702ea909898d663.exe | single-sample timeout/crash >20s |

## 9. 输出校验

| 检查项 | 结果 |
|---|---|
| npz keys | X, y, sha, ok, families |
| X | (23402, 1653) float32 |
| y | (23402,) int8；恶意 11,141 / 良性 12,261 |
| NaN / Inf | 0 / 0 |
| 唯一 sha | 23,402 / 23,402 |
| sha 顺序 = 清单顺序去掉 5 条失败 | True |
| 每行 label 与清单一致 | True |
| base 22,286 行特征逐字节保留 | 22,286 保留，0 不一致 |
| PE 解析成功 | 22,873 / 23,402（失败 529） |
| 全 0 向量行 | 240（全部为 v17 既有良性；新增良性 0 条） |
| 新增 1,115 条良性在缓存中 | 1,115 / 1,115 |

## 10. 限制与注意事项

- 5 条 v17 恶意样本 20s 超时，缓存恶意数 11,141 而非 11,146；未补零向量。
- 29 条 MSI 为非 PE（ok=False），PE 结构特征为 0、通用特征非 0；v17 已有 215 条先例。
- 2 个 .dll 扩展名文件实际不是 PE（ok=False）：Quark v8_context_snapshot.dll / resources.dll。
- 新增良性里有 245 条 >8MB、52 条 >64MB、2 条 >256MB（按 scan.max_file_bytes=256MB 截断读取）；v17 训练集原来按 8MB 上限构建，这批会改变良性侧大小分布，训练前应知悉。
- 45 条为系统更新后的当前版本，sha 与池清单旧 sha 不同（old→new 已逐条记录）。
- 724 条缓存 sha 与「所有评估清单」重合，全部是 v17 原有恶意样本（wave10_heldout 677 + unseen_mal 47），属 v17 既有构成；良性评估集交集为 0。

## 11. 复现与文件

- 清单：`data/corpus/manifest_v21_train_1to11.csv`
- 缓存：`data/cache/v10/v21_11/features.npz`（`X/y/sha/ok/families`）
- 汇总：`data/cache/v10/v21_11/summary.json`
- 选取明细：`data/cache/v10/v21_11/selection.json`（含 45 条 old→new）
- 异常审计：`data/cache/v10/v21_11/sha_mismatch_audit.json`（47 条）
- 抽取报告：`data/reports/v11_features_safe.json`（修复轮；首轮 175.9s 记录见 summary.json）

复现命令（第二次修复轮；首次为 `--parallel 6`）：

```powershell
.venv\Scripts\python.exe tools\extract_safe_features.py `
  --manifest data/corpus/manifest_v21_train_1to11.csv `
  --base data/cache/v10/v17_all/features.npz `
  --out data/cache/v10/v21_11/features.npz --parallel 1
```

未执行训练；`data/models` 下无本任务写入。
