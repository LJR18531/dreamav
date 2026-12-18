"""壳识别与 Enzyme 拆解的自检。

构造场景（全部本地可复现）：
1. 用 upx 把 notepad.exe 压成 packed.exe → 引擎应识别为 UPX，并成功去壳；
2. 造一个「dropper」：在正常 PE 末尾附加一个完整 PE → 引擎应提取出内嵌 PE；
3. 干净的系统文件不应被误判为加壳。

用法：
    python tools/test_packers.py
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

# 自检输出里有 ✓：中文 Windows 控制台默认 GBK，直接 print 会 UnicodeEncodeError
# 把自检本身打挂（不是脱壳失败）。这里强制 UTF-8 并容错。
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.config import PROJECT_ROOT, load_config
from dreamav.packers.enzyme import EnzymeEngine, find_embedded_pes
from dreamav.packers.peid import PACKER_NAME_PATTERN, PeidMatcher, entry_point_offset
from dreamav.scan.engine import ScanEngine

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "data" / "cache" / "_packer_test"
UPX = ROOT / "tools" / "upx" / "upx-5.3.0-win64" / "upx.exe"


def make_upx_packed() -> Path | None:
    if not UPX.exists():
        return None
    WORK.mkdir(parents=True, exist_ok=True)
    target = WORK / "packed_notepad.exe"
    result = subprocess.run(
        [str(UPX), "-q", "-f", "-o", str(target), r"C:\Windows\System32\notepad.exe"],
        capture_output=True, timeout=120,
    )
    return target if result.returncode == 0 and target.exists() else None


def make_dropper() -> Path | None:
    host = Path(r"C:\Windows\System32\notepad.exe")
    payload = Path(r"C:\Windows\System32\cmd.exe")
    if not host.exists() or not payload.exists():
        return None
    WORK.mkdir(parents=True, exist_ok=True)
    out = WORK / "dropper.exe"
    out.write_bytes(host.read_bytes() + payload.read_bytes())
    return out


def main() -> int:
    cfg = load_config()
    matcher = PeidMatcher(name_filter=PACKER_NAME_PATTERN)
    print(f"[PEiD] 加载壳签名 {matcher.count} 条（已过滤编译器指纹）")
    enzyme = EnzymeEngine(UPX if UPX.exists() else None, max_depth=2, max_candidates=4,
                          temp_dir=WORK / "tmp")
    print(f"[Enzyme] UPX 可用: {enzyme.upx_available}，最大深度 {enzyme.max_depth}")

    failures = 0

    # ---- 1. UPX 加壳样本 ----
    packed = make_upx_packed()
    if packed is None:
        print("[跳过] 无法生成 UPX 样本（upx 或 notepad 不可用）")
    else:
        data = packed.read_bytes()
        ep = entry_point_offset(data)
        ep_hits = matcher.match_at(data, ep) if ep is not None else []
        scan_hits = matcher.scan(data, limit=131072)
        names = [h.name for h in ep_hits] + [h.name for h in scan_hits]
        print(f"\n[1] UPX 样本 {packed.name}（{len(data)} 字节）")
        print(f"    EP 匹配: {names[:3] if names else '无'}")
        unpyx = [n for n in names if "upx" in n.lower()]
        if unpyx:
            print(f"    ✓ 识别为 UPX: {unpyx[0]}")
        else:
            print("    ✗ 未识别为 UPX")
            failures += 1
        report = enzyme.unpack(data, hint=unpyx[0] if unpyx else None)
        print(f"    拆解: 产出 {len(report.candidates)} 个，失败={report.failed}")
        for c in report.candidates:
            print(f"      - {c.kind} {len(c.data)} 字节 (depth {c.depth}) {c.note}")
        upx_ok = any(c.kind == "upx" for c in report.candidates)
        if upx_ok:
            # 去壳后应该和原 notepad 体积接近
            original = Path(r"C:\Windows\System32\notepad.exe").stat().st_size
            got = report.candidates[0].data
            print(f"    原文件 {original} 字节 / 去壳后 {len(got)} 字节 → "
                  f"{'✓ 基本还原' if abs(len(got) - original) < original * 0.05 else '⚠ 体积差异较大'}")
        else:
            print("    ✗ 未能去壳")
            failures += 1

    # ---- 2. 内嵌 PE ----
    dropper = make_dropper()
    if dropper is not None:
        data = dropper.read_bytes()
        embedded = find_embedded_pes(data, 4)
        print(f"\n[2] 伪 dropper（{len(data)} 字节）")
        print(f"    提取到内嵌 PE {len(embedded)} 个: {[hex(off) for off, _ in embedded]}")
        if embedded:
            print(f"    ✓ 内嵌载荷大小 {len(embedded[0][1])} 字节")
        else:
            print("    ✗ 未提取到内嵌 PE")
            failures += 1

    # ---- 3. 干净文件不应误判 ----
    clean_notes = []
    for path in [Path(r"C:\Windows\System32\kernel32.dll"), Path(r"C:\Windows\System32\notepad.exe")]:
        if not path.exists():
            continue
        data = path.read_bytes()
        ep = entry_point_offset(data)
        hits = matcher.match_at(data, ep) if ep is not None else []
        if not hits:
            hits = matcher.scan(data, limit=131072)
        clean_notes.append((path.name, [h.name for h in hits]))
    print("\n[3] 干净系统文件误判检查")
    for name, hits in clean_notes:
        if hits:
            print(f"    ⚠ {name}: {hits[:2]}（可能被误认为壳）")
            failures += 1
        else:
            print(f"    ✓ {name}: 无壳特征")

    # ---- 4. 引擎端到端 ----
    if packed is not None:
        engine = ScanEngine(cfg, use_cnn=False)
        result = engine.scan_file(packed)
        print(f"\n[4] 引擎扫描加壳样本")
        print(f"    判定={result.verdict.value} 分数={result.score:.4f}")
        print(f"    packer={result.packer.get('name') if result.packer else None}")
        unpacked = result.unpacked or {}
        print(f"    enzyme 产出={len(unpacked.get('candidates') or [])} notes={unpacked.get('notes')}")
        if not result.packer:
            print("    ✗ 引擎未给出壳信息")
            failures += 1

    for note in engine_notes(engine) if packed is not None else []:
        print(f"    · {note}")

    print(f"\n结果: {'全部通过' if failures == 0 else f'{failures} 项不符合预期'}")
    return 0 if failures == 0 else 1


def engine_notes(engine) -> list[str]:
    return [n for n in engine.load_notes if "PEiD" in n or "Enzyme" in n]


if __name__ == "__main__":
    raise SystemExit(main())
