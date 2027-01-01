# 瀹夎鍖呭畬鏁存媶瑙ｏ細涓嶉檺鏉℃暟銆佸叏閮ㄥ唴灞?PE 鍠傛ā鍨嬶紙2026-11-22锛?
> 璧峰洜锛氱敤鎴峰姞鍏ョ櫧鏍锋湰 `exe/NEWclock-v50.220.exe`锛?58MB锛孭yInstaller 鎵撳寘鐨?Python 妗岄潰搴旂敤锛夛紝
> 瑕佹眰銆屾妸瀹夎鍖呮媶寮€銆佽繃婊ゅ悗缁欐ā鍨嬬湅锛屾彁鍗囧鎵€鏈夊畨瑁呭寘鐨勬媶鍖呰兘鍔涳紝鍍忕伀缁掍竴鏍枫€嶃€?> 闅忓悗鏄庣‘锛?*涓嶈鏈夈€屾渶澶氭壂澶氬皯鏉°€嶇殑闄愬埗锛岃瀹屾暣鎵畬**銆?> 鏈疆鎶婁笁浠朵簨涓€璧峰仛浜嗭細PyInstaller 鏀寔銆佸畨瑁呭寘鍐呭眰鍏ㄩ噺鎵弿銆佹洿澶氬畨瑁呭櫒鏍煎紡璇嗗埆銆?
## 1. 浠庛€屾渶澶?48 鏉°€嶆敼鎴愩€屽叏閮ㄦ壂瀹屻€?
鏃ц涓猴細瀹夎鍖呭唴灞傚€欓€夊彈 `max_candidates=4`锛堝悗鏉ュ張鍔犺繃 48 鏉?24MB/96MB 涓婇檺锛夌害鏉燂紝
涓€涓?1,283 鏉＄洰鐨?PyInstaller 鍖呭彧鎵墠鍑犲崄涓枃浠讹紝杞借嵎钘忓湪鍚庨潰灏辨紡銆?
鏂版灦鏋勶紙鍏抽敭鏄笉鍐嶇粡绠￠亾鎼繍鍐呭眰瀛楄妭锛夛細

```
鐖惰繘绋?ScanEngine
  鈹斺攢 瀛愯繘绋?emu_worker
       鈹溾攢 detect_installer() 璇嗗埆鏍煎紡
       鈹溾攢 unpack_installer_bytes_tree()锛氳В鍖呭埌纾佺洏鐩綍锛屽彧杩斿洖鏂囦欢璺緞娓呭崟
       鈹溾攢 閫愪釜鍐呭眰 PE锛氳涓€涓€佹壂涓€涓紙鏍?CNN+kNN+寮€闆?modern锛夛紝鍐呭瓨鍙┗鐣欎竴浠?       鈹斺攢 杩斿洖 report + inner_scan[{name,size,verdict,score,tree,cnn}]锛堜笉杩斿洖瀛楄妭锛?  鈹斺攢 鐖惰繘绋嬫眹鎬伙細鏈€楂樺垎鍐呭眰鏂囦欢鍙備笌鏈€缁堝垽瀹氾紝涓存椂鐩綍宸茶娓呯悊
```

* **涓嶉檺鏉℃暟**锛歚installer_max_entries` / `installer_max_bytes` / `installer_scan_candidates`
  榛樿鍏ㄩ儴涓?`0 = 涓嶉檺`锛涜В鍖呭櫒浠嶄繚鐣?`HARD_MAX_ENTRIES=500,000` /
  `HARD_MAX_TOTAL_BYTES=8GB` 鐨勭墿鐞嗗畨鍏ㄧ綉锛堥槻 zip 鐐稿脊鎶婄鐩樺啓婊★紝姝ｅ父瀹夎鍖呰繙鍒颁笉浜嗭級銆?* **鍐呭瓨鏈夌晫**锛氬唴灞傛枃浠朵笉鍐?base64 璧扮閬擄紙鏃ф柟妗?441MB 杞借嵎瑕佸彉 ~590MB 绠￠亾鏁版嵁锛夛紝
  鏀规垚纾佺洏閫愪釜璇伙紝鍑犵櫨 MB 鐨勫畨瑁呭寘涔熶笉浼氭妸瀛愯繘绋嬫拺鐖嗐€?* **瓒呮椂**锛氬畨瑁呭寘鍗曠嫭缁?`unpack.installer_timeout_seconds`锛堥粯璁?600s锛夌殑瀛愯繘绋嬮绠楋紱
  鏅€氬３/妯℃嫙宕╂簝鐨勫揩閫熷け璐ヨ矾寰勪笉鍙楀奖鍝嶃€?
## 2. 鍐呭眰鎬庝箞銆岀粰妯″瀷鐪嬨€?
姣忎釜鍐呭眰 PE 鐢ㄤ笌鐖跺紩鎿?*鍚屼竴濂楀彛寰?*鎵弿锛?
* 閫忎紶 `models.tree / tree_aux / tree_aux_threshold / verdict.* / fusion.*`
  绛夐厤缃紝閬垮厤銆屽灞傜敤 aux 鏍戝垽鎭舵剰銆佸唴灞傜敤涓绘爲鍒ゅ畨鍏ㄣ€嶇殑鎾曡锛?* 鍐呭眰寮曟搸閫夋嫨 `tree + cnn + knn + openset + modern`锛?*涓嶅甫 YARA**锛?  瑙勫垯搴撻噷鏈?`HVM_Ransomware_NoteNames`锛坄README.txt` 鍗曢」鍗宠Е鍙戯級杩欑被娉涜鍒欙紝
  瀹炴祴浼氭妸鐧藉畨瑁呭寘閲岀殑 `tools/娌冨厠鐝开缈讳功闃呰鍣?exe` 鍒ゆ垚 0.35 鍙枒锛?* 姹囨€昏鍒欙細
  * 浠讳竴鍐呭眰 PE 鍒?**malicious** 鈫?鍙栨渶楂樺垎瑕嗙洊澶栧眰锛堝苟鍚屾鏇存柊 `engines.tree/cnn`锛?    闃叉 fpguard 鎷垮澹?stub 鐨勬瀬浣庡垎鎶婂唴灞傚疄閿ら檷鎴愬彲鐤戯級锛?  * 鍐呭眰鍏ㄩ儴 **clean** + 澶栧眰 YARA 涓庢ā鍨嬪啿绐?鈫?澶栧眰闄嶄负 **clean**
    锛堝畨瑁呭寘鎷嗗紑鐪嬭繃锛屾墦鍖呭唴瀹圭殑鏅€氭枃妗ｅ瓧绗︿覆涓嶈鍗曠嫭瀹氱姜锛夛紱
  * 鍐呭眰鍙湁鍙枒銆佹病鏈夋伓鎰?鈫?缁存寔澶栧眰鍒ゅ畾锛屽瀹炶褰曘€?
### 2.1 闈?PE 浠ｇ爜锛圥YZ / pyc / 鑴氭湰锛夛細瀛楃涓茬骇闈欐€佹鏌?
Python 鎵撳寘鐥呮瘨鐨勭湡姝ｉ€昏緫鍦?`PYZ.pyz` / `*.pyc` / 鍚姩鑴氭湰閲岋紝PE 鍐呭眰閫氬父鍙槸
骞插噣鐨勮В閲婂櫒鍜屼緷璧栧簱锛堝疄娴?8 涓?MalwareBazaar PyInstaller 鎭舵剰鏍锋湰锛?*鍙壂鍐呭眰 PE
鏃舵湁 5 涓鍒?clean**锛夈€俙dreamav/scan/pyscan.py` 琛ヤ笂杩欎竴灞傦細

* 鍙瀛楄妭锛歅YZ 鎸夊畼鏂规牸寮忚В鏋愶紙`PYZ\0` + pyc magic + TOC 鍋忕Щ锛汿OC 鏄?marshal 鐨?  `(name, (flag, pos, len))` 鍒楄〃锛夛紝閫愪釜妯″潡 zlib 瑙ｅ帇鍚庢娊鍙墦鍗板瓧绗︿覆锛?  **涓嶅涓嶅彲淇℃暟鎹仛 `marshal.loads` 浠ｇ爜瀵硅薄銆佷笉鎵ц浠讳綍 Python**锛?* 涓夋。淇″彿锛?  * 楂樹俊鍙峰瓧绗︿覆锛堣竟鐣屽尮閰嶏級锛歚Login Data` / `cookies.sqlite` / `wallet.dat` /
    `monero` / `pynput` / `pyautogui` / `browser_cookie3` / `SetWindowsHookEx` /
    `LSASS` / `AMSI` / `VirtualAlloc+CreateRemoteThread` / `-EncodedCommand` /
    `discord webhook` / `telegram api` 绛夛紱
  * 楂樹俊鍙锋ā鍧楋紙PYZ 椤跺眰锛夛細`pynput` / `pyautogui` / `pyperclip` / `pygetwindow` /
    `wmi` / `win32clipboard` / `browser_cookie3` 绛夛紱
  * 鍔犲浐鐗瑰緛锛歚protected_launcher` / `obfc` 鍚姩鍣ㄥ悕锛屾垨 `pyarmor`/`pytransform` 瀛楃涓?    鈫?鍒ゅ彲鐤戯紙涓嶅啋鍏呮伓鎰忥級锛?* 闃堝€硷細鈮? 楂樹俊鍙峰瓧绗︿覆 鎴?鈮? 楂樹俊鍙锋ā鍧?鈫?malicious锛涒墺1 鈫?suspicious锛?* **闃茶鎶?*锛歚clipboard` / `screenshot` / `ImageGrab` / `GetAsyncKeyState` /
  `decrypt` / `appdata` 杩欎簺姝ｅ父鍔炲叕/褰曞睆/OCR 搴旂敤閲屽埌澶勯兘鏄殑璇?*涓嶇畻**楂樹俊鍙凤紱
  瀛楃涓插尮閰嶈姹傝瘝杈圭晫锛堝惁鍒?`amsi` 浼氬懡涓?certifi 鐨?`cacert.pem` base64锛屽疄娴嬭俯杩囷級銆?
## 3. 瑕嗙洊鐨勫畨瑁呭櫒鏍煎紡

| 鏍煎紡 | 璇嗗埆渚濇嵁 | 瑙ｅ寘鏂瑰紡 |
|---|---|---|
| MSI/MSP/MSM | CFB/OLE 榄旀暟 + 鎵╁睍鍚?鏂囨湰鏍囪 | `msiexec /a`锛堝彲绂佺敤锛? 7z / CAB 鍥為€€ |
| NSIS | `0xDEADBEEF + NullsoftInst` | 7z |
| Inno Setup | `Inno Setup Setup Data` / `rDlPtS02` / `idska` 涓婁笅鏂?| innoextract锛涘け璐ュ洖閫€ 7z |
| InstallShield | 鍓?512KB `InstallShield` 绛夋爣璁?| 7z 鈫?CAB |
| 7z / RAR / ZIP / CAB 鑷В鍘?| overlay 榄旀暟 + 缁撴瀯鏍￠獙 | 7z / zipfile / expand |
| **PyInstaller onefile** | 鏂囦欢灏?88B `MEI` cookie + TOC 鏍￠獙 | 杩涚▼鍐呰В鏋?CArchive锛坺lib锛?|
| **MSIX/APPX** | PK 榄旀暟 + `AppxManifest.xml` / 鎵╁睍鍚?| zipfile 鈫?7z |
| **Wise / Setup Factory / InstallAware / Advanced Installer / WiX Burn / Squirrel** | 鍓?256KB 瀹夎鍣ㄦ爣璁?| generic-sfx锛?z 鈫?CAB锛屽け璐ュ瀹炴姤鍛?|

PyInstaller 瑙ｅ寘缁嗚妭锛歝ookie 缁撴瀯鏍￠獙銆侀€愭潯 `decompressobj(max_length=ulen+1)` 闃蹭吉閫?ulen銆乣_safe_relative()` 娓呮礂 `../`/缁濆璺緞銆佸簭鍙峰墠缂€闃查噸鍚嶈鐩栥€佷笉鎵ц浠讳綍瀛楄妭鐮併€?
## 4. 鐪熷疄鏍锋湰瀹炴祴

### 4.1 鐧芥牱鏈?NEWclock-v50.220.exe锛?58,265,039 B锛孲HA256 `93f8bfbb鈥?934f`锛?
| 椤?| 鏁板€?|
|---|---|
| 璇嗗埆 | `pyinstaller`锛孭ython 3.10 / python310.dll |
| 瑙ｅ寘 | **1,283 涓枃浠?/ 197 涓?PE / 441,984,822 B / ~3-4.6s / 璺宠繃 0** |
| 鍐呭眰鍏ㄩ噺鍠傛ā鍨?| **197/197 涓?PE 鍏ㄩ儴鎵繃**锛屽叏閮?safe锛屾渶楂?0.25 |
| 澶栧眰鍒ゅ畾 | **clean / 0.34**锛堜慨澶嶅墠锛氳涓嶅嚭 PyInstaller銆乻uspicious 0.35锛?|
| 鏁村紩鎿庤€楁椂 | 绾?60鈥?0s锛堝ぇ澶存槸 247MB 澶栧眰鐗瑰緛鎻愬彇锛?|

### 4.2 鎭舵剰杞借嵎楠岃瘉锛堝悎鎴?PyInstaller 鍖咃級

* 鐪熷疄 AsyncRAT 濉炶繘 `tools/payload.exe`锛屽灞傜敤鍚堟硶 PE 褰?stub锛?  鍐呭眰鎵弿 **鎭舵剰 1 / 鍙枒 0锛屾渶楂?1.00** 鈫?澶栧眰鏈€缁?**malicious / 0.9991**锛?  妫€娴嬪悕 `Neuron:Trojan.Generic`锛堥渶瑕?aux 鏍戝弬涓庯紱鐢ㄧ敓浜ч粯璁や富鏍戣鏍锋湰鏈韩
  灏辨槸 0.32 鐨勬紡妫€鏍锋湰锛岃鏄庛€屽唴灞傚垽瀹氥€嶄笌鐢熶骇妯″瀷鍙ｅ緞涓€鑷达級銆?* 鍚屼竴鏋勯€犺嫢澶栧眰鏄潪 PE锛堟棤鍚堟硶 PE 澶达級锛屼粛浼氳銆岄潪 PE 鏈€楂樺垽鍙枒銆嶈鍒欓挸鍒?  suspicious鈥斺€旇繖鏄灞傚鍣ㄥ畨鍏ㄨ鍒欙紝灞炰簬宸茬煡杈圭晫銆?
### 4.3 8 涓湡瀹?PyInstaller 鎭舵剰鏍锋湰锛圡alwareBazaar 2026-09~11锛?
鍙壂鍐呭眰 PE 鏃?5/8 婕忥紱鍔犱笂闈?PE 浠ｇ爜妫€鏌ュ悗 7/8 琚湅瑙侊紙鐧芥牱鏈粛 clean锛夛細

| 鏍锋湰锛堟埅鏂級 | 瀹舵棌/鏍囩 | 鍙壂 PE | 鍔犻潪 PE 浠ｇ爜妫€鏌?| 鍛戒腑璇佹嵁 |
|---|---|---|---|---|
| `206ec414dfeb` | AsyncRAT / Python / stealer | clean 0.05 | clean 0.05锛堜粛婕忥級 | 浠ｇ爜閲屾湭鍑虹幇楂樹俊鍙蜂覆锛堥€昏緫鐤戜技鍔犲瘑/娣锋穯锛?|
| `78c768274588` | pyinstaller锛堟棤绛惧悕锛?| clean 0.04 | **suspicious 0.50** | `local state`銆乣monero` |
| `7cf216ab6fb9` | CoinMiner / XMRIG | clean 0.02 | **suspicious 0.45** | `protected_launcher`锛圥yArmor 鍔犲浐锛?|
| `97e154296d55` | CoinMiner / launcher | clean 0.04 | **suspicious 0.50** | PYZ `pynput` + `obfc` 鍔犲浐鍚姩鍣?|
| `9ffc1046e33f` | drainer / Py3.9 | suspicious 0.46 | suspicious 0.50 | PYZ 妯″潡 `wmi` |
| `babce0070440` | ReverseRAT | clean 0.06 | **malicious 0.94** | `exfil`銆乣pyautogui`銆乣pygetwindow`銆乣pyperclip` |
| `e26a536a087f` | Ironchain / Ransomware | malicious 0.88 | malicious 0.88 | 鍐呭眰 PE锛坈ffi/pyd 杞借嵎锛? 鎭舵剰 |
| `f02bc1401bb7` | Ironchain / Wiper | malicious 0.88 | malicious 0.88 | 鍐呭眰 PE 3 鎭舵剰 |

鐧芥牱鏈?`NEWclock-v50.220.exe` 鍚屼竴杞細**1,016 涓潪 PE 鏉＄洰鍏ㄩ儴鎵繃锛? 涓鏍囪**锛?澶栧眰缁存寔 **clean / 0.34**鈥斺€旇繖鏄€屼笉璇姤鐧藉畨瑁呭寘銆嶇殑纭€у洖褰掋€?
### 4.4 瀹夎鍖呭澹宠鎶ヤ慨澶嶏紙鐢ㄦ埛瀹為檯鎶ュ憡澶嶇幇锛?
鐢ㄦ埛鐢ㄥ凡瀹夎鐨?DreamAV 鎵?915 涓枃浠讹紝鎶ュ嚭 **8 鎭舵剰 + 1 鍙枒**锛屽叾涓?7 涓槸姝ｅ父
瀹夎鍣細`thonny-5.0.0-x64.exe`銆乣Qoder-CN-win-x64-user.exe`銆乣Qoder-win-x64-system.exe`銆?`sysdiag-all-x64-6.0.9.5/6.0.9.1`銆乣install.2.0.14.exe`銆乣vminstall.exe`锛坱ree 0.994~0.997锛?鍏ㄩ儴銆屾爲妯″瀷鏋佺纭俊銆嶏級锛涘墿涓?1 涓?`hrkill-1.0.0.201.exe` 鏄?YARA 纭樆鏂?锛坄HVM_Disk_DirectWrite` + `HVM_AntiSandbox_*`锛夈€?
鏍瑰洜锛氬畨瑁呭櫒澶栧３锛圢SIS/Inno/7z SFX/PyInstaller锛夌粨鏋勪笂灏辨槸銆岃嚜瑙ｅ帇 + 澶ц鐩栧眰 +
璋冭瘯/鎻愭潈 API銆嶏紝鏍戞ā鍨嬪瀹冨ぉ鐒剁粰楂樺垎锛涙棫閫昏緫鍙湪銆孻ARA 涓庢ā鍨嬪啿绐併€嶆椂鎵嶈€冭檻鍐呭眰
娓呯櫧锛屽澹冲垎鏈韩娌℃湁璞佸厤璺緞銆?
淇锛坄engine.py` 搂6.7 娉涘寲锛夛細褰?*瀹屾暣鎷嗗紑**锛堟棤 failed/partial/skipped銆丳E 鍏ㄦ壂銆?鑴氭湰鎵弿璁板綍瀛樺湪锛変笖 **鍐呭眰鏃?malicious**銆?*鍐呭眰鑴氭湰鏃犲懡涓?*銆?*鏃犵‘瀹氭€ф伓鎰忚瘉鎹?*
锛坢odern 灞?HashMismatch/绛惧悕澶辨晥绛夛級銆?*鏃?YARA 纭樆鏂?/ 鍝堝笇榛戝悕鍗?*鏃讹紝
澶栧３鐨勬ā鍨嬪垎涓嶅崟鐙畾缃?鈫?鍒?**clean**锛岃瘉鎹摼鍐欐槑鎷嗕簡澶氬皯鍐呭眰鏉＄洰銆?
鏈湴澶嶇幇楠岃瘉锛堝悓涓€鍙版満鍣ㄣ€佹敼鍓?鈫?鏀瑰悗锛夛細

| 鏍锋湰 | 鏀瑰墠 | 鏀瑰悗 |
|---|---|---|
| 瀹樻柟 7-Zip 26.06 SFX 瀹夎鍖咃紙1.66MB锛?| malicious 0.881锛坱ree 0.973锛?| **clean** |
| 鐏粧瀹夎鍖?NSIS锛?26MB锛?| malicious 0.815 | **clean** |
| Inno Setup 鏍锋湰锛?18MB锛?| malicious 0.780 | **clean** |
| PyInstaller 鐧藉寘 NEWclock锛?58MB锛?| clean 0.34 | clean锛?.0锛屽唴灞傚叏娓呯櫧锛?|
| 8 涓?PyInstaller 鎭舵剰鏍锋湰 | 3 鎭舵剰 / 4 鍙枒 / 1 婕?| **涓嶅彉**锛? 鎭舵剰 / 4 鍙枒 / 1 婕忥級 |

> 杈圭晫锛歚hrkill` 杩欑被琚?YARA 纭樆鏂殑**闈炲畨瑁呭寘**鏂囦欢浠嶅垽鎭舵剰锛涖€屽唴灞傝剼鏈湁鍛戒腑銆?> 锛坧ynput/PyArmor/鍑嵁涓诧級涔熶笉璞佸厤銆傚**宸插畬鏁存媶寮€鐨勫畨瑁呭寘**锛屽灞傦紙鍚墦鍖呭唴瀹癸級鐨?> YARA 鍛戒腑鍙互鐢卞唴灞傛竻鐧借鐩栤€斺€斿惁鍒欐墦鍖呯増榛樿寮€鍚殑楂樺彫鍥?aux 鏍戜細鎶婂灞傚垎鎶珮銆?> 瑙﹀彂 YARA 纭樆鏂紝鐧藉畨瑁呭寘鍙堣鍒ゆ伓鎰忥紙瀹炴祴 0.12.6 鍖呮壂 NEWclock 鎶?malicious 1.0锛夈€?> 椋庨櫓锛氱函涓嬭浇鍣ㄥ瀷鎭舵剰瀹夎鍖呰嫢鍐呭眰娌℃湁浠讳綍鎭舵剰杞借嵎/鑴氭湰鍛戒腑锛屼細琚垽 clean鈥斺€旇繖鏄?> 銆岀湅杩涘幓銆嶇瓥鐣ョ殑宸茬煡浠ｄ环銆?>
> 鍙︿竴涓墦鍖呯増宸紓锛歚packaging/config.highrecall.json` 榛樿鍚敤 aux 杈呭姪鏍戯紝鑰?aux 鏍?> 瀵?*瀹夎鍖呭唴灞傛甯哥▼搴?*璇姤鐜囬珮锛圢EWclock 鐨?197 涓唴灞?PE 閲屾湁 6 涓 aux 鎵撳埌
> 0.88~1.00锛屾渶鍏稿瀷鏄?`鐐叿璁颁簨鏈?exe`锛夈€傚洜姝ゅ唴灞傛壂鎻忛粯璁?`unpack.installer_inner_use_aux
> = false`锛屽彧鐢ㄧ敓浜т富鏍?+ CNN + kNN/寮€闆嗭紱澶栧眰鐓у父浣跨敤 aux锛屽彫鍥炰笉鍙楀奖鍝嶃€傞渶瑕佸唴灞備篃
> 鐢?aux 鏃跺彲鏄惧紡鏀硅繖涓紑鍏炽€?
## 5. 宸ュ叿銆佹祴璇曚笌鏂囨。

```powershell
# 鎷嗗紑浠绘剰鍙楁敮鎸佸畨瑁呭寘锛岃繃婊ゅ唴灞?PE 骞跺鎵紙璁粌鏉愭枡鐢級
.venv\Scripts\python.exe tools\extract_installer.py exe\NEWclock-v50.220.exe `
    --out data\raw\newclock_unpacked `
    --manifest data\corpus\manifest_benign_newclock.csv `
    --report data\reports\newclock_unpack.json --scan
```

* `tests/test_pyinstaller_installer.py`锛? 椤癸級锛氳瘑鍒€亃lib 瑙ｅ帇銆丳E 鍒嗙被銆?  璺緞绌胯秺娓呮礂銆佷吉閫?ulen 鐐稿脊闃叉姢锛?* `tests/test_installer_complete_scan.py`锛? 椤癸級锛?0 涓唴灞?PE 涓€鏉′笉钀姐€?  閫氱敤瀹夎鍣ㄦ爣璁般€丮SIX/APPX銆亀orker 鍏ㄩ噺鍠傛ā鍨嬶紱
* `tools/test_installers.py`锛歁SI/NSIS/Inno/7z 鑷В鍘?PyInstaller 鐪熷疄鏍锋湰鑷銆?
## 6. 宸茬煡闄愬埗锛堝瀹炶褰曪級

* 鍙В鏋?**onefile**锛汸yInstaller **onedir** 鐩綍褰㈡€佷笉閫傜敤锛?* 鍐呭眰 PE 璧板畬鏁存ā鍨嬶紱闈?PE 浠ｇ爜锛圥YZ/pyc/鑴氭湰锛夊彧鍋氬瓧绗︿覆绾у惎鍙戝紡锛?  **涓嶅仛鍙嶆眹缂?瀛楄妭鐮佹暟鎹祦鍒嗘瀽**鈥斺€旈珮娣锋穯鏍锋湰浠嶄細婕忥紙`206ec414dfeb` AsyncRAT
  灏辨槸渚嬪瓙锛屽叾閫昏緫鍦ㄤ唬鐮侀噷浣嗛潤鎬佷覆淇℃伅涓嶈冻锛夛紱PyArmor 鍔犲浐鍙兘鍒ゃ€屽彲鐤戙€嶏紱
* 鍐呭眰 `.zip`锛堝 `base_library.zip`锛夌瓑鏁版嵁褰掓。涓嶉€掑綊鎷嗭紱闈?PE 鏁版嵁鏂囦欢鍙櫥璁帮紱
* 鍗曟枃浠朵粛鍙?`unpack.installer_model_scan_max_bytes`锛堥粯璁?0=涓嶉檺锛夊彲璋冧笂闄愶紱
* 250MB 绾у畨瑁呭寘鏁村紩鎿庣害 1 鍒嗛挓锛堝惈 197 涓?PE 妯″瀷 + 1,016 涓潪 PE 鏉＄洰瀛楃涓叉壂鎻忥級锛?* 瀛愯繘绋嬪穿婧冧細濡傚疄杩斿洖 `unpacked.error`锛屼笉浼氶潤榛樺綋鎴愩€屾病鏈夎浇鑽枫€嶃€?
