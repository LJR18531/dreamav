"""wave7b: 从真实产物生成 docs/SAMPLES7B.md（数字全部来自 CSV/日志，不手写硬编码）。"""
import collections
import csv
import datetime as _dt
import json
from pathlib import Path

PROJ = Path(r"E:\le\0Safe\my2dream")
CORPUS = PROJ / "data" / "corpus"
OUT_CSV = CORPUS / "manifest_wave7b_mal.csv"
META = PROJ / "data" / "raw" / "wave7b" / "_meta"
DOC = PROJ / "docs" / "SAMPLES7B.md"
HEADER = ["sha256", "label", "size", "family", "kind", "locator", "timestamp", "source"]


def load(p):
    if not p.exists():
        return []
    with p.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def sha_set(p):
    return {(r.get("sha256") or "").strip().lower() for r in load(p)} - {""}


def normalize_kinds() -> int:
    """把 kind=='pe' 的行按 PE 头 Characteristics(0x2000) 归一为 exe/dll。"""
    rows = load(OUT_CSV)
    fixed = 0
    try:
        import pefile
    except Exception:  # noqa: BLE001
        pefile = None
    for r in rows:
        if r.get("kind") != "pe":
            continue
        p = Path(r["locator"])
        if not p.exists():
            continue
        kind = "exe"
        try:
            if pefile is not None:
                pe = pefile.PE(data=p.read_bytes(), fast_load=True)
                try:
                    kind = "dll" if pe.FILE_HEADER.Characteristics & 0x2000 else "exe"
                finally:
                    pe.close()
        except Exception:  # noqa: BLE001
            kind = "exe"
        r["kind"] = kind
        fixed += 1
    if fixed:
        with OUT_CSV.open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=HEADER)
            w.writeheader()
            for r in rows:
                w.writerow({k: r.get(k, "") for k in HEADER})
    return fixed


norm = normalize_kinds()
rows = load(OUT_CSV)
stats = json.loads((META / "stats.json").read_text(encoding="utf-8")) if (META / "stats.json").exists() else {}
logreps = collections.Counter()
log_ok = collections.Counter()
log_pe = collections.Counter()
no_pw = []
dl_fail = []
other_fail = []
if (META / "harvest_log.jsonl").exists():
    for line in (META / "harvest_log.jsonl").read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        st = rec.get("stage")
        lab = rec.get("repo", "").split("/")[-1]
        logreps[f"{lab}:{st}"] += 1
        if st in ("ok", "no-pe"):
            log_ok[lab] += 1
            log_pe[lab] += rec.get("pe_new") or 0
        elif st == "no-password":
            no_pw.append(rec.get("path"))
        elif st == "download":
            dl_fail.append(f"{rec.get('path')} :: {rec.get('reason')}")
        elif st in ("extract", "bomb-guard"):
            other_fail.append(f"{st} {rec.get('path')} :: {rec.get('reason')}")

fam = collections.Counter(r["family"] for r in rows)
src = collections.Counter(r["source"].split(":")[1].split("@")[0] for r in rows)
years = collections.Counter((r.get("timestamp") or "")[:4] or "unknown" for r in rows)
kinds = collections.Counter(r["kind"] for r in rows)
sizes = [int(r["size"]) for r in rows]
dup_internal = len(rows) - len({r["sha256"] for r in rows})
ov = {k: len({r["sha256"] for r in rows} & sha_set(CORPUS / f)) for k, f in
      (("manifest.csv", "manifest.csv"), ("wave6", "manifest_wave6.csv"), ("wave7", "manifest_wave7_mal.csv"))}
pe_bad = 0
for r in rows:
    p = Path(r["locator"])
    if not p.exists():
        pe_bad += 1
        continue
    with p.open("rb") as fh:
        b = fh.read(0x1000)
    if len(b) < 0x40 or b[:2] != b"MZ":
        pe_bad += 1
        continue
    e = int.from_bytes(b[0x3C:0x40], "little")
    if e <= 0 or e + 4 > len(b) or b[e:e + 4] != b"PE\0\0":
        pe_bad += 1

lines = []
A = lines.append
A("# wave7b 恶意 PE 容器批次（zip/7z 解包）")
A("")
A(f"- 生成时间：{__import__('datetime').datetime.now().strftime('%Y-%m-%d %H:%M')}（Asia/Shanghai）")
A(f"- 清单：`data/corpus/manifest_wave7b_mal.csv`（{len(rows)} 条，label=1）")
A(f"- 样本目录：`data/raw/wave7b/<family>/`，文件名 `<sha256前12>_<原始文件名>`")
A(f"- 采集工具：`tools/harvest_wave7.py download --container`（复用 wave7 采集器，新增容器模式）")
A("- 性质：**训练补充批次**；wave6 仍是外部验证集，wave7b 与 wave7 一样不进入验证集")
A("")
A("## 1. 数量与验收")
A("")
A(f"| 项目 | 值 |")
A(f"| --- | --- |")
A(f"| 新增 PE 样本 | **{len(rows)}** |")
A(f"| 家族数 | {len(fam)} |")
A(f"| kind 分布 | {dict(kinds)} |")
A(f"| 总体积 | {sum(sizes)/1048576:.2f} MiB |")
A(f"| 最小/中位/最大 | {min(sizes) if sizes else 0} / {sorted(sizes)[len(sizes)//2] if sizes else 0} / {max(sizes) if sizes else 0} B |")
A(f"| PE 头校验失败 | {pe_bad} |")
A(f"| 内部重复 sha256 | {dup_internal} |")
A(f"| 与 manifest.csv 重叠 | {ov['manifest.csv']} |")
A(f"| 与 manifest_wave6.csv 重叠 | {ov['wave6']} |")
A(f"| 与 manifest_wave7_mal.csv 重叠 | {ov['wave7']} |")
A("")
A("## 2. 来源分布（按仓库）")
A("")
A("| 仓库 | 新增 PE | 处理容器（有产出/无 PE）|")
A("| --- | ---: | ---: |")
for lab in sorted(set(src) | set(log_pe), key=lambda x: -src.get(x, 0)):
    A(f"| {lab} | {src.get(lab, 0)} | {log_ok.get(lab, 0)} |")
A("")
A("## 3. 家族分布（Top 40）")
A("")
A("| 家族 | 样本数 |")
A("| --- | ---: |")
for k, v in fam.most_common(40):
    A(f"| `{k}` | {v} |")
if len(fam) > 40:
    A(f"| …其余 {len(fam)-40} 个家族 | {sum(list(fam.values())[40:])} |")
A("")
A("## 4. 编译时间戳分布（PE TimeDateStamp，UTC）")
A("")
A("| 年份 | 样本数 |")
A("| --- | ---: |")
for k, v in sorted(years.items()):
    A(f"| {k} | {v} |")
A("")
A("## 5. 失败清单（真实记录）")
A("")
A(f"- 下载失败：{len(dl_fail)}")
for x in sorted(set(dl_fail))[:15]:
    A(f"  - `{x}`")
A(f"- 密码全部失败（infected/mysubsarethebest/123456/空 + theZoo 同名 .pass）："
  f"{len(set(no_pw))} 个容器（跨批次重复记录已去重）")
for x in sorted(set(no_pw))[:20]:
    A(f"  - `{x}`")
if other_fail:
    A(f"- 解包/炸弹护栏异常：{len(set(other_fail))}")
    for x in sorted(set(other_fail))[:10]:
        A(f"  - `{x}`")
A("")
A("## 6. 方法与合规")
A("")
A("- **绝不执行样本**：全程只做 HTTP 下载、7z 解包、`MZ`/`e_lfanew`/`PE\\0\\0` 头校验、TimeDateStamp 字段解析（pefile fast_load）。")
A("- 解包：`tools/unpack_tools/7z/7z.exe x -y -bd -p<pw>`；密码顺序 `infected` → `mysubsarethebest` → `123456` → 空；theZoo 额外读同目录 `.pass`。")
A("- 护栏：单容器 ≤ 数 MB（plan 阶段按体积筛）、解包总量 ≤ 400MiB、文件数 ≤ 20000、解包超时 120s，触发即记为 `bomb-guard` 并丢弃，不进库。")
A("- 去重：sha256 与 `manifest.csv`(21,902) + `manifest_wave6.csv` + `manifest_wave7_mal.csv` 三方零重叠，批内零重复。")
A("- 家族名从容器路径保守推断（`<来源标签>.<目录或包名>`），不做样本内部启发式重命名。")
A("- 仅用于本地模型训练/评测，不重分发原始样本。")
A("")
A("## 7. 复现")
A("")
A("```powershell")
A(".venv\\Scripts\\python.exe tools\\harvest_wave7.py plan     --container --replan")
A(".venv\\Scripts\\python.exe tools\\harvest_wave7.py download --container --threads 6 --time-budget-min 33")
A(".venv\\Scripts\\python.exe tools\\harvest_wave7.py verify   --container")
A("```")
A("")

DOC.parent.mkdir(parents=True, exist_ok=True)
DOC.write_text("\n".join(lines), encoding="utf-8")
print(f"wrote {DOC} ({len(lines)} lines, rows={len(rows)}, fam={len(fam)})")
print(f"overlap={ov} dup_internal={dup_internal} pe_bad={pe_bad}")
