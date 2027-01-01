# v30 数据补充（自动汇总）

- 注意力清单总数：30,287
- 新增黑：**3,821**（训练 3,173 / 时间+源偏移测试 648；{'incoming_mal': 2108, 'bazaar': 200, 'mb_w30': 513, 'mal2024': 1000}）
- 新增白：**2,506**（训练 2,139 / 供应商测试 367；{'white_reserve': 2114, 'white_installer': 392}；桶 {'third_dll': 2375, 'third_exe': 124, 'third_installer': 7}）
- 安装包解出的白 PE：414；签名状态 {'NotSigned': 15, 'Valid': 387, 'UnknownError': 12}
- MalwareBazaar 本轮成功清单：655（v2 缓存实际使用 513；其余 142 条为清单冻结后继续下载，留给下一轮）

## 新黑来源

| 来源 | 数量 |
|---|---:|
| incoming_mal | 2,108 |
| mal2024 | 1,000 |
| mb_w30 | 513 |
| bazaar | 200 |

## 新白来源

| 来源 | 数量 |
|---|---:|
| white_reserve | 2,114 |
| white_installer | 392 |

## 安装包白样本（按来源）

| 安装包 | 数量 |
|---|---:|
| VLC media player_3.0.24_Machine_X64_wix_en-US | 365 |
| 7-Zip_26.06_Machine_X64_wix_zh-CN | 8 |
| Notepad++_8.9.9.1_Machine_X64_wix_en-US | 7 |
| installer | 7 |
| Ventoy_1.1.18_X64_portable_en-US | 7 |
| qBittorrent_5.3.1_Machine_X64_nullsoft_zh-CN | 6 |
| SysinternalsSuite | 4 |
| HandBrake_1.11.2_Machine_X64_nullsoft_zh-CN | 4 |
| Everything_1.4.1.1032_Machine_X64_wix_zh-CN | 2 |
| PuTTY_0.85.0.0_Machine_X64_wix_zh-CN | 2 |
| ninja_1.13.2_X64_portable_en-US | 1 |
| Node.js (LTS)_26.13.1_Machine_X64_wix_zh-CN | 1 |

## 限制

- MalwareBazaar 单条下载在 502/超时下会跳过，mb_w30 清单只含成功落盘且 sha256 校验通过的样本
- winget 只下载官方包、不执行安装；解包出的 PE 以来源血统保证白，未逐个做 Authenticode 验签
- v27 reserve 的第三方白来自本机既有语料，质量高但并非本轮的互联网新增
