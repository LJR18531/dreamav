"""导入组合启发式的误报基线审计（只读，不改任何东西）。

用途：在把「导入组合 → 行为标签」接进判定链之前，先量清楚它在**良性文件**上的
命中率。默认抽样本机系统目录与 Program Files 下的真实 PE，输出标签直方图、
「≥2 组组合」的文件清单（这些就是升级判定的候选误报），并给出建议。

用法::

    .venv\\Scripts\\python.exe tools/audit_import_combos.py
    .venv\\Scripts\\python.exe tools/audit_import_combos.py --dirs "C:\\Windows\\System32" --limit 400
    .venv\\Scripts\\python.exe tools/audit_import_combos.py --json-out data/reports/import_combos_audit.json
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

DEFAULT_DIRS = [
    r"C:\Windows\System32",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
]


def iter_pe_files(dirs: list[str], limit: int, *, exts: tuple[str, ...] = (".exe", ".dll")):
    yielded = 0
    seen: set[str] = set()
    for root in dirs:
        base = Path(root)
        if not base.exists():
            continue
        for path in sorted(base.glob("*")):
            if yielded >= limit:
                return
            if not path.is_file() or path.suffix.lower() not in exts:
                continue
            key = path.name.lower()
            # 同名的 32/64 位副本只算一个，避免 SysWOW64/System32 重复计数
            if key in seen:
                continue
            seen.add(key)
            yielded += 1
            yield path


def analyze_file(path: Path) -> dict | None:
    import pefile

    from dreamav.features.pe_features import parse_import_table
    from dreamav.scan.static_intel import analyze_imports_pairs, framework_fingerprint

    try:
        data = path.read_bytes()
        pe = pefile.PE(data=data, fast_load=True)
        try:
            pairs: list[tuple[str, str]] = []
            dlls: list[str] = []
            for entry in parse_import_table(data, pe):
                if entry.dll:
                    dlls.append(entry.dll)
                for func in entry.functions:
                    if func:
                        pairs.append((entry.dll or "", func))
            result = analyze_imports_pairs(pairs)
            version_company = ""
            try:
                if getattr(pe, "VS_VERSIONINFO", None):
                    for entry in pe.FileInfo or []:
                        for item in entry:
                            if getattr(item, "Key", b"") == b"StringFileInfo":
                                for table in item.StringTable:
                                    for key, value in table.entries.items():
                                        if key.lower() == b"companyname":
                                            version_company = value.decode("utf-8", "replace")
            except Exception:
                version_company = ""
            framework = framework_fingerprint(
                dlls, [s.Name.decode("latin-1", "replace") for s in pe.sections],
                {"companyname": version_company} if version_company else None,
                is_dotnet=bool(getattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR", None)),
            )
            return {
                "path": str(path),
                "size": len(data),
                "imports": len(pairs),
                "tags": result["ids"],
                "score": result["score"],
                "framework": framework.id if framework else "",
                "company": version_company,
            }
        finally:
            pe.close()
    except Exception as exc:  # noqa: BLE001 - 审计脚本不能因为单个坏 PE 中断
        return {"path": str(path), "error": f"{type(exc).__name__}: {exc}"}


def main() -> int:
    parser = argparse.ArgumentParser(description="导入组合启发式误报基线审计")
    parser.add_argument("--dirs", nargs="*", default=DEFAULT_DIRS, help="抽样目录")
    parser.add_argument("--limit", type=int, default=600, help="最多文件数")
    parser.add_argument("--json-out", default="", help="把逐文件结果写到 JSON")
    parser.add_argument("--show", type=int, default=15, help="打印多少条多组合样本")
    args = parser.parse_args()

    files = list(iter_pe_files(args.dirs, args.limit))
    print(f"抽样 {len(files)} 个 PE：{args.dirs}")

    tag_counter: Counter[str] = Counter()
    framework_counter: Counter[str] = Counter()
    multi: list[dict] = []
    errors = 0
    scanned = 0
    for path in files:
        item = analyze_file(path)
        if item is None:
            continue
        if item.get("error"):
            errors += 1
            continue
        scanned += 1
        for tag in item["tags"]:
            tag_counter[tag] += 1
        if item["framework"]:
            framework_counter[item["framework"]] += 1
        if len(item["tags"]) >= 2:
            multi.append(item)

    print(f"成功解析 {scanned} 个，失败 {errors} 个")
    print("\n[标签直方图]")
    for tag, count in tag_counter.most_common():
        rate = count / max(1, scanned)
        print(f"  {tag:16s} {count:5d}  {rate:6.2%}")
    print("\n[框架指纹]")
    for name, count in framework_counter.most_common():
        print(f"  {name:12s} {count:5d}")
    print(f"\n[≥2 组组合] {len(multi)} 个（{len(multi) / max(1, scanned):.2%}）")
    for item in multi[: args.show]:
        print(f"  {Path(item['path']).name:40s} tags={','.join(item['tags'])}")
    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "dirs": args.dirs,
            "limit": args.limit,
            "scanned": scanned,
            "errors": errors,
            "tags": dict(tag_counter),
            "frameworks": dict(framework_counter),
            "multi_combo": multi,
        }
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nJSON -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
