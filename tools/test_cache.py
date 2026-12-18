"""缓存安全属性测试。

缓存是杀软最容易被做成后门的地方，所以这里不测「缓存能不能用」，而是逐条证明
**它不能被利用**：

T1 内容寻址：同样大小但内容不同的文件，不会复用别人的判定
T2 字节敏感：在良性文件尾部加 1 个字节，立刻 miss（不能靠改后缀/加壳蹭白名单）
T3 命名空间：换阈值/换模型 → 整份缓存失效（不会拿旧模型结论判新模型）
T4 篡改检测：改一条记录的 MAC → 整份缓存作废（fail-closed），不是「忽略这条」
T5 低置信度不缓存：可疑/错误不落盘（恶意软件最想钻的区间）
T6 命中提速：第二次扫描走缓存，实测加速比
T7 判黑也缓存：恶意文件命中缓存仍然是恶意，不会变成安全
T8 文件损坏：截断/乱码的缓存文件不崩、按 miss 处理
T9 体积校验：缓存条目大小与实际不符时 miss
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from dreamav.config import load_config  # noqa: E402
from dreamav.scan.cache import VerdictCache  # noqa: E402
from dreamav.scan.engine import ScanEngine  # noqa: E402
from dreamav.scan.verdict import Verdict  # noqa: E402

PASS: list[str] = []
FAIL: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    (PASS if ok else FAIL).append(name if ok else f"{name}: {detail}")
    print(f"  {'✓' if ok else '✗'} {name}{'' if ok else '  ← ' + detail}")


def benign_file() -> Path:
    for p in (r"C:\Windows\System32\notepad.exe", r"C:\Windows\System32\kernel32.dll"):
        if Path(p).is_file():
            return Path(p)
    raise SystemExit("找不到测试用良性文件")


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="dreamav_cache_test_"))
    try:
        sample = benign_file()
        data = sample.read_bytes()
        engine = ScanEngine(load_config())
        # 用临时缓存目录，不污染真实缓存
        cache_path = tmp / "verdicts.jsonl"
        engine.verdict_cache = VerdictCache(
            cache_path, engine.verdict_cache.namespace if engine.verdict_cache else "test",
            max_entries=1000,
        )
        engine.verdict_cache._key = os.urandom(32)
        engine.verdict_cache._loaded = True
        engine._cache.clear()

        print("\nT1/T2/T6 内容寻址与提速")
        r1 = engine.scan_bytes(data, label=str(sample))
        t0 = time.perf_counter()
        r2 = engine.scan_bytes(data, label=str(sample))
        fast = (time.perf_counter() - t0) * 1000
        # T1：同大小不同内容
        other = bytearray(data)
        other[0x100] ^= 0xFF
        r3 = engine.scan_bytes(bytes(other), label="tampered-same-size")
        # T2：尾部加 1 字节
        r4 = engine.scan_bytes(data + b"\x00", label="appended-1-byte")
        check("T1 同大小不同内容不复用判定", r3.sha256 != r1.sha256 and not r3.cached,
              f"cached={r3.cached}")
        check("T2 追加 1 字节即 miss", not r4.cached and r4.sha256 != r1.sha256)
        check("T6 命中缓存更快", r2.cached and fast < r1.elapsed_ms,
              f"首扫 {r1.elapsed_ms:.1f}ms vs 命中 {fast:.2f}ms")
        print(f"     首扫 {r1.elapsed_ms:.1f} ms → 命中 {fast:.2f} ms "
              f"（{r1.elapsed_ms / max(fast, 0.001):.1f}×）")

        print("\nT5 低置信度不缓存")
        # 构造一个可疑结果：直接调用 put 验证 should_store
        from dreamav.scan.verdict import ScanResult

        sus = ScanResult(path="x", sha256="a" * 64, size=1, verdict=Verdict.SUSPICIOUS, score=0.6)
        err = ScanResult(path="y", sha256="b" * 64, size=1, verdict=Verdict.ERROR, score=0.0)
        low = ScanResult(path="z", sha256="c" * 64, size=1, verdict=Verdict.CLEAN, score=0.4)
        check("T5 可疑不缓存", not engine.verdict_cache.put(sus))
        check("T5 错误不缓存", not engine.verdict_cache.put(err))
        check("T5 低置信度干净不缓存", not engine.verdict_cache.put(low))

        print("\nT7 判黑缓存后仍是恶意")
        mal_data = None
        mal_label = ""
        try:
            from dreamav.data.corpus import load_manifest, read_sample

            for s in load_manifest():
                if s.label == 1 and s.family in ("dataset8", "dataset4", "dataset2"):
                    data_m = read_sample(s, max_bytes=8 * 1024 * 1024)
                    probe = engine.scan_bytes(data_m, label="probe")
                    if probe.verdict is Verdict.MALICIOUS:
                        mal_data, mal_label = data_m, s.locator.split("::")[-1]
                        engine.verdict_cache.put(probe)
                        break
        except Exception as exc:  # pragma: no cover
            print(f"     (读取恶意样本失败: {exc})")
        if mal_data is not None:
            engine._cache.clear()
            m1 = engine.scan_bytes(mal_data, label=mal_label)
            engine._cache.clear()
            m2 = engine.scan_bytes(mal_data, label=mal_label)
            check("T7 恶意命中缓存仍是恶意",
                  m2.verdict is Verdict.MALICIOUS and m2.cached,
                  f"{m1.verdict} / cached={m2.cached}")
        else:
            print("     (跳过：没找到判恶意的样本)")

        print("\nT3 命名空间失效")
        cache_path2 = tmp / "ns.jsonl"
        c1 = VerdictCache(cache_path2, "ns-A", max_entries=10)
        c1._key = os.urandom(32)
        c1._loaded = True
        c1.put(ScanResult(path="p", sha256="d" * 64, size=10, verdict=Verdict.CLEAN, score=0.0))
        c1.save()
        c2 = VerdictCache(cache_path2, "ns-B", max_entries=10).load()
        check("T3 命名空间不同则整份失效",
              len(c2._entries) == 0 and c2.stats.namespace_mismatch > 0,
              f"entries={len(c2._entries)} mismatch={c2.stats.namespace_mismatch}")

        print("\nT4 篡改检测")
        cache_path3 = tmp / "tamper.jsonl"
        c3 = VerdictCache(cache_path3, "ns-T", max_entries=10)
        c3._key = b"k" * 32
        c3._loaded = True
        c3.put(ScanResult(path="p", sha256="e" * 64, size=10, verdict=Verdict.CLEAN, score=0.0))
        c3.save()
        lines = cache_path3.read_text(encoding="utf-8").splitlines()
        rec = json.loads(lines[1])
        rec["payload"]["verdict"] = "malicious"          # 伪造一条「恶意」没意义，
        rec["payload"]["verdict"] = "clean"                # 攻击者真正想干的是把恶意改成干净
        rec["payload"]["score"] = 0.0
        lines[1] = json.dumps(rec, ensure_ascii=False, sort_keys=True)
        cache_path3.write_text("\n".join(lines) + "\n", encoding="utf-8")
        c4 = VerdictCache(cache_path3, "ns-T", max_entries=10)
        c4._key = b"k" * 32
        c4.load()
        check("T4 篡改记录导致整份作废",
              len(c4._entries) == 0 and c4.stats.tampered > 0,
              f"entries={len(c4._entries)} tampered={c4.stats.tampered}")

        print("\nT8 损坏文件不崩")
        cache_path4 = tmp / "broken.jsonl"
        cache_path4.write_bytes(b"{not json\n\x00\x01\x02garbage\n")
        c5 = VerdictCache(cache_path4, "ns-B", max_entries=10).load()
        check("T8 乱码缓存按 miss 处理", len(c5._entries) == 0)

        print("\nT9 体积校验")
        c6 = VerdictCache(tmp / "size.jsonl", "ns-S", max_entries=10)
        c6._key = os.urandom(32)
        c6._loaded = True
        c6.put(ScanResult(path="p", sha256="f" * 64, size=999, verdict=Verdict.CLEAN, score=0.0))
        check("T9 体积不符则 miss", c6.get("f" * 64, size=1000) is None and c6.get("f" * 64, 999) is not None)

        print()
        print(f"[结果] 通过 {len(PASS)} / {len(PASS) + len(FAIL)}")
        for f in FAIL:
            print(f"  失败: {f}")
        return 0 if not FAIL else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
