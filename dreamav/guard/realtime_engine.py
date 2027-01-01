"""Guard 实时文件扫描引擎：落地查杀 + 感染型病毒快速清毒通道 + 烛龙 HVM。

目的（对应用户要求）：
1. **对抗感染型病毒**：落盘/改写事件到达后，先走 PE 代码劫持静态快速检查
   （``dreamav.cobra.pe_infection``）。命中感染时不必等整条慢速模型链跑完，
   直接产出一份带修复建议的恶意 ``ScanResult``，Guard 在 protect 模式下可先
   把原件加密备份进隔离区、再把清毒后的宿主原子替换回原位。
2. **落地查杀**：新建/写入的可执行文件仍交给原有完整扫描引擎（模型 + YARA +
   脚本/格式链）判定，恶意文件按 Guard 规则隔离；快速通道只加速“可修复的
   感染 PE”，不会把普通样本放行，也不会仅凭可疑就自动改写文件。
3. **HVM 参与实时扫描**：即使全局默认没有启用第七引擎（烛龙），实时链路也
   自带一份轻量烛龙门面；对强壳/VM 壳 PE 按需调用隔离的 HVM 子进程（复用
   ``ScanEngine._emu_isolated`` / unicorn 指令沙盘）完成虚拟脱壳、内存候选
   DNA 匹配和候选感染复核，把证据并入最终扫描结果。

本模块不修改任何文件，全部为原创实现；HVM/清除思路仅借鉴公开恶意代码分析资料，
实现全部复用本仓库已有的静态分析、unicorn 沙盘与 PE 修复代码。
"""
from __future__ import annotations

import hashlib
import threading
import time
from pathlib import Path
from typing import Any, Callable

from ..scan.verdict import ScanResult, Verdict, now_ms

__all__ = ["RealtimeScanEngine", "is_realtime_pe"]

_MAX_INLINE_BYTES = 64 * 1024 * 1024


def _is_pe_header(data: bytes) -> bool:
    return len(data) >= 64 and data[:2] == b"MZ"


def is_realtime_pe(data: bytes) -> bool:
    """轻量判断：是否为可交给烛龙 PE 核心的样本（不做完整解析）。"""
    if not _is_pe_header(data):
        return False
    try:
        from ..cobra.object_id import pe_layout_info

        return pe_layout_info(data) is not None
    except Exception:  # noqa: BLE001 - 解析失败交由主引擎兜底
        return False


class RealtimeScanEngine:
    """包在任意完整扫描引擎外面的实时文件扫描层（保持相同 scan_file/scan_bytes 接口）。"""

    wrapper_name = "realtime-file-scan"

    def __init__(
        self,
        base_factory: Callable[[], Any],
        *,
        data_dir: Path | str | None = None,
        hvm_enabled: bool = True,
        hvm_seconds: float = 1.5,
        repair_hint: bool = True,
        fast_scan_threshold: int = 16 * 1024 * 1024,
        hvm_runner_factory: Callable[[str], Callable[[bytes, str], dict[str, Any]]] | None = None,
    ) -> None:
        self._base_factory = base_factory
        self._base: Any = None
        self._cobra: Any = None
        self._lock = threading.Lock()
        self.data_dir = Path(data_dir) if data_dir is not None else None
        self.hvm_enabled = bool(hvm_enabled)
        self.hvm_seconds = max(0.4, min(4.0, float(hvm_seconds or 1.5)))
        self.repair_hint = bool(repair_hint)
        self.fast_scan_threshold = max(0, int(fast_scan_threshold))
        self._hvm_runner_factory = hvm_runner_factory
        self._stats_lock = threading.Lock()
        self._fast_hits = 0
        # 只累计总耗时与最大值，不再为每次扫描往列表里追加一个浮点数：
        # 长期运行的实时防护不会让历史耗时列表无限增长，status() 也是 O(1)。
        self._fast_total_ms = 0.0
        self._fast_max_ms = 0.0
        self._rust_fast_total_ms = 0.0
        self._rust_fast_max_ms = 0.0
        self._rust_fast_scans = 0
        self._rust_fast_clean = 0
        self._rust_fast_malicious = 0
        self._rust_fast_deep = 0
        self._rust_fast_errors = 0
        self._scans = 0
        self._hvm_runs = 0
        self._hvm_candidates = 0
        self._hvm_errors = 0
        self._cobra_merged = 0
        self._repair_candidates = 0
        self._last_error = ""

    # ------------------------------------------------------------ 初始化 / 状态
    def _ensure_base(self) -> Any:
        with self._lock:
            if self._base is None:
                self._base = self._base_factory()
            return self._base

    def _ensure_cobra(self) -> Any:
        with self._lock:
            if self._cobra is not None:
                return self._cobra
            try:
                from ..cobra.dispatcher import CobraEngine

                kwargs: dict[str, Any] = {}
                if self.data_dir is not None:
                    kwargs["dna_path"] = self.data_dir / "cobra" / "dna.json"
                    kwargs["clean_dir"] = self.data_dir / "cobra" / "cleaned"
                self._cobra = CobraEngine(**kwargs)
            except Exception as exc:  # noqa: BLE001 - 烛龙失败不能阻断实时保护主链路
                self._last_error = f"烛龙实时层初始化失败: {type(exc).__name__}: {exc}"
                self._cobra = None
            return self._cobra

    def reset(self) -> None:
        with self._lock:
            self._base = None
            self._cobra = None

    def status(self) -> dict[str, Any]:
        with self._stats_lock:
            avg = round(self._fast_total_ms / self._fast_hits, 3) if self._fast_hits else 0.0
            max_ms = round(self._fast_max_ms, 3) if self._fast_hits else 0.0
            rust_avg = round(self._rust_fast_total_ms / self._rust_fast_scans, 3) if self._rust_fast_scans else 0.0
            rust_max = round(self._rust_fast_max_ms, 3) if self._rust_fast_scans else 0.0
            stats = {
                "scans": self._scans,
                "fast_path_hits": self._fast_hits,
                "fast_path_avg_ms": avg,
                "fast_path_max_ms": max_ms,
                "rust_fast_scans": self._rust_fast_scans,
                "rust_fast_clean": self._rust_fast_clean,
                "rust_fast_malicious": self._rust_fast_malicious,
                "rust_fast_deep": self._rust_fast_deep,
                "rust_fast_errors": self._rust_fast_errors,
                "rust_fast_avg_ms": rust_avg,
                "rust_fast_max_ms": rust_max,
                "fast_scan_threshold_bytes": self.fast_scan_threshold,
                "cobra_merged": self._cobra_merged,
                "hvm_runs": self._hvm_runs,
                "hvm_candidates": self._hvm_candidates,
                "hvm_errors": self._hvm_errors,
                "repair_candidates": self._repair_candidates,
                "last_error": self._last_error,
            }
        hvm = {"available": False, "missing": ["unicorn", "capstone"], "note": "尚未探测"}
        try:
            from ..cobra.hvm import hvm_capabilities

            hvm = hvm_capabilities()
        except Exception as exc:  # noqa: BLE001
            hvm = {"available": False, "error": f"{type(exc).__name__}: {exc}"}
        return {
            "wrapper": self.wrapper_name,
            "display_name": "烛龙实时文件扫描",
            "engine": "烛龙（内部 key=cobra）+ 主扫描引擎",
            "hvm_enabled": self.hvm_enabled,
            "hvm_seconds": self.hvm_seconds,
            "hvm": hvm,
            "repair_hint": self.repair_hint,
            "infection_fast_path": True,
            "mode": "落地文件先快速查感染，再完整扫描；强壳 PE 按需 HVM",
            **stats,
        }

    # ------------------------------------------------------------ 扫描接口
    def _fast_scan_large(self, path: Path, size: int, *, handle: int | None = None) -> ScanResult | None:
        """大文件 Rust 实时快扫：避免把数百 MB 文件读入 Python 后整块喂给 YARA。"""
        started = time.perf_counter()
        try:
            from .. import rust_core

            if not rust_core.available():
                return None
            result: Any = None
            if handle is not None:
                try:
                    result = rust_core.realtime_scan_handle(handle, path, expected_size=size)
                except Exception:  # noqa: BLE001 - 旧 DLL/非 Windows 时回退路径扫描
                    result = None
            if not isinstance(result, dict):
                result = rust_core.realtime_scan(path)
        except Exception as exc:  # noqa: BLE001
            with self._stats_lock:
                self._rust_fast_errors += 1
            self._last_error = f"Rust 实时快扫失败，回退完整扫描: {type(exc).__name__}: {exc}"
            return None
        if not isinstance(result, dict):
            with self._stats_lock:
                self._rust_fast_errors += 1
            return None
        try:
            actual_size = int(result.get("size") or 0)
            sha = str(result.get("sha256") or "")
            recommended = str(result.get("recommended") or "")
            needs_deep = bool(result.get("needs_deep_scan"))
            flags = [str(item) for item in (result.get("risk_flags") or [])]
            prefix = int(result.get("analyzed_prefix_bytes") or 0)
            version = str(result.get("version") or "")
            infection = result.get("pe_infection") if isinstance(result.get("pe_infection"), dict) else {}
        except Exception:  # noqa: BLE001
            with self._stats_lock:
                self._rust_fast_errors += 1
            return None
        if actual_size != size or len(sha) != 64:
            with self._stats_lock:
                self._rust_fast_errors += 1
            return None
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        summary = {
            "backend": "rust", "version": version, "size": actual_size,
            "sha256": sha, "recommended": recommended,
            "risk_flags": flags[:8], "analyzed_prefix_bytes": prefix,
            "fast_path_limit_hit": bool(result.get("fast_path_limit_hit")),
            "elapsed_ms": round(elapsed_ms, 2),
        }
        with self._stats_lock:
            self._rust_fast_scans += 1
            self._rust_fast_total_ms += elapsed_ms
            if elapsed_ms > self._rust_fast_max_ms:
                self._rust_fast_max_ms = elapsed_ms
        if recommended == "malicious" and bool(infection.get("detected")):
            # 可修复的小于 64MB 的感染样本仍复用 Python 修复链生成可落地
            # 修复方案；仅对大文件跳过整文件读入，避免落地处置前卡住。
            if size <= _MAX_INLINE_BYTES:
                try:
                    data = path.read_bytes()
                except OSError:
                    data = b""
                if len(data) == size:
                    quick = self._quick_infection(data, str(path))
                    if quick is not None:
                        runtime = self._runtime_block(
                            started, fast_path="rust_fast_scan",
                            infection_fast=True,
                            hvm_info={"attempted": False, "notes": ["Rust 大文件快扫确认感染，复用既有 PE 修复方案"]},
                            repair_available=True,
                        )
                        runtime["rust_fast_scan"] = {**summary, "repair_plan_bytes": len(data)}
                        if isinstance(quick.factors, dict):
                            quick.factors["realtime"] = runtime
                            quick.factors["rust_fast_scan"] = summary
                        if isinstance(quick.cobra, dict):
                            quick.cobra["realtime"] = runtime
                        quick.analyzed_bytes = len(data)
                        # 计入生成修复方案实际耗时，避免把 Python 重读与
                        # PE 解析耗时漏报成仅 Rust 快扫耗时。
                        quick.elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
                        with self._stats_lock:
                            self._rust_fast_malicious += 1
                        return quick
            with self._stats_lock:
                self._rust_fast_malicious += 1
            variant = str(infection.get("variant") or "?")
            reasons = [f"Rust 实时快扫：PE 感染型快速判据命中（变种 {variant}，跳过完整 YARA 扫描）"]
            reason_text = str(infection.get("reason") or "").strip()
            if reason_text:
                reasons.append(reason_text)
            if flags:
                reasons.append("Rust 快扫风险标记：" + ", ".join(flags[:6]))
            runtime = self._runtime_block(
                started, fast_path="rust_fast_scan", infection_fast=True,
                hvm_info={"attempted": False, "candidate_count": 0,
                          "notes": ["Rust 大文件快速通道已确认感染，跳过 HVM 与完整引擎"]},
                repair_available=False,
            )
            runtime["rust_fast_scan"] = summary
            try:
                from ..engines import build_detection_name

                detection = build_detection_name("cobra", threat_class="Virus.Infector")
            except Exception:  # noqa: BLE001
                detection = "Zhulong:Virus.Infector"
            cobra_info = {
                "engine": "cobra",
                "display_name": "烛龙",
                "object": {"kind": "pe", "label": "PE 可执行文件（Rust 实时快扫）", "confidence": 1.0,
                           "attributes": {"valid_pe": True, "rust_realtime_fast_path": True}},
                "cores": {
                    "infection": {
                        "detected": True, "cleanable": False, "variant": variant,
                        "reasons": reasons[:6],
                    },
                    "repair": {"available": False, "strategy": "", "cleanable": False},
                },
                "repair": {"available": False, "strategy": "", "cleanable": False},
                "verdict": "malicious", "score": 0.97, "reasons": reasons[:8],
                "elapsed_ms": round(elapsed_ms, 2), "realtime": runtime,
            }
            return ScanResult(
                path=str(path), sha256=sha, size=actual_size,
                verdict=Verdict.MALICIOUS, score=0.97,
                engines={"cobra": 0.97},
                reasons=reasons[:6],
                factors={"realtime": runtime, "rust_fast_scan": summary,
                         "pe_infection_hook": str(infection.get("variant") or "")},
                detection=detection, cobra=cobra_info,
                elapsed_ms=round(elapsed_ms, 2), truncated=bool(result.get("fast_path_limit_hit")),
                analyzed_bytes=prefix,
            )
        # 只有明确的 fast_clean 才走直接放行；deep_scan / needs_deep 或
        # malicious 但缺少可确认感染证据的异常组合一律回退完整引擎。
        if recommended != "fast_clean" or needs_deep:
            with self._stats_lock:
                self._rust_fast_deep += 1
            return None
        size_mb = actual_size / (1024.0 * 1024.0)
        prefix_mb = prefix / (1024.0 * 1024.0)
        reasons = [
            f"Rust 实时快扫：整文件 {size_mb:.1f}MB 已流式校验 SHA-256，并分析前 {prefix_mb:.1f}MB 头部/尾部特征，未命中需深扫的感染或高风险信号"
        ]
        if flags:
            reasons.append("Rust 快扫标记（仅记录）：" + ", ".join(flags[:6]))
        runtime = self._runtime_block(
            started, fast_path="rust_fast_clean", infection_fast=False,
            hvm_info={"attempted": False, "candidate_count": 0,
                      "notes": ["Rust 大文件快扫未命中强信号，跳过完整引擎与 HVM 以保持 I/O 流畅"]},
            repair_available=False,
        )
        runtime["rust_fast_scan"] = summary
        with self._stats_lock:
            self._rust_fast_clean += 1
        return ScanResult(
            path=str(path), sha256=sha, size=actual_size,
            verdict=Verdict.CLEAN, score=0.0,
            engines={"rust_realtime": 0.0},
            reasons=reasons[:4],
            factors={"realtime": runtime, "rust_fast_scan": summary},
            elapsed_ms=round(elapsed_ms, 2),
            truncated=bool(result.get("fast_path_limit_hit")),
            analyzed_bytes=prefix,
        )

    def _fast_scan_verified(self, path: Path, size: int) -> tuple[ScanResult | None, bool]:
        """在只共享读的已验证句柄上执行大文件快扫。

        返回 ``(result, handle_attempted)``：句柄成功打开并完成尝试后，即使结果为
        None（需深扫）也不再按路径重复快扫；打开失败/非普通文件时返回 handled=False
        由调用方保持旧的路径快扫回退。
        """
        try:
            from .winapi import verified_file
        except Exception:  # noqa: BLE001
            return None, False
        try:
            with verified_file(path) as (handle, info):
                if info.size != size:
                    return None, True
                return self._fast_scan_large(path, size, handle=handle), True
        except OSError:
            return None, False

    def fast_scan_file(self, path: str | Path, *, handle: int | None = None,
                       size: int | None = None) -> ScanResult:
        """供快照路径调用的大文件扫描入口：不把整文件读入 Python bytes。

        若传入调用方已校验的文件句柄，则 Rust 直接从该句柄流式扫描，不再按
        路径重新打开；否则优先在本地验证过的只共享读句柄上扫描，打不开时回退
        路径快扫。旧引擎不支持 handle 参数时由调用方捕获 TypeError 回退。
        """
        p = Path(path)
        actual_size = int(size) if size is not None else p.stat().st_size
        if actual_size <= 0:
            return ScanResult(str(path), "", 0, Verdict.ERROR, 0.0, error="文件为空")
        if handle is not None:
            fast = self._fast_scan_large(p, actual_size, handle=handle)
        else:
            fast, handled = self._fast_scan_verified(p, actual_size)
            if not handled:
                fast = self._fast_scan_large(p, actual_size)
        if fast is not None:
            return fast
        base = self._ensure_base()
        try:
            return base.scan_file(path)
        except TypeError:
            return base.scan_file(path)

    def scan_file(self, path: str | Path, *, source: str | None = None) -> ScanResult:
        p = Path(path)
        handle_attempted = False
        try:
            from .winapi import read_verified_handle, verified_file
        except Exception:  # noqa: BLE001 - 非 Windows 测试桩回退路径
            verified_file = None
            read_verified_handle = None
        if verified_file is not None and read_verified_handle is not None:
            try:
                with verified_file(p) as (handle, info):
                    handle_attempted = True
                    size = int(info.size)
                    if size > 0 and self.fast_scan_threshold > 0 and size > self.fast_scan_threshold:
                        fast = self._fast_scan_large(p, size, handle=handle)
                        if fast is not None:
                            return fast
                    if 0 < size <= _MAX_INLINE_BYTES:
                        # 小/中等文件也从同一个只共享读的已验证句柄读取，
                        # 不再 p.stat() 后再按路径 p.read_bytes() 重开。
                        data = read_verified_handle(handle, size)
                        if len(data) == size:
                            return self.scan_bytes(data, label=str(path), detached=False, source=source)
            except OSError:
                pass
        if handle_attempted:
            # 已验证句柄路径已尝试过（含快扫需深扫后超出内联上限或读取失败），
            # 不重复按路径快扫，直接交给完整引擎。
            base = self._ensure_base()
            try:
                return base.scan_file(path, source=source)
            except TypeError:
                return base.scan_file(path)
        try:
            size = p.stat().st_size
            if size > 0 and self.fast_scan_threshold > 0 and size > self.fast_scan_threshold:
                fast = self._fast_scan_large(p, size)
                if fast is not None:
                    return fast
            if 0 < size <= _MAX_INLINE_BYTES:
                data = p.read_bytes()
                if len(data) == size:
                    return self.scan_bytes(data, label=str(path), detached=False, source=source)
        except OSError:
            pass
        base = self._ensure_base()
        try:
            return base.scan_file(path, source=source)
        except TypeError:
            return base.scan_file(path)

    def scan_bytes(
        self,
        data: bytes,
        *,
        label: str = "<memory>",
        detached: bool = False,
        source: str | None = None,
        **kwargs: Any,
    ) -> ScanResult:
        started = time.perf_counter()
        with self._stats_lock:
            self._scans += 1

        pe_like = _is_pe_header(data)
        if pe_like:
            quick = self._quick_infection(data, label)
            if quick is not None:
                return quick

        base = self._ensure_base()
        try:
            base_kwargs: dict[str, Any] = {"label": label, "detached": detached}
            # ScanEngine 支持内部递归深度与高启发来源；FakeEngine 不支持，因此只在显式传入时转发。
            if "_depth" in kwargs:
                base_kwargs["_depth"] = kwargs["_depth"]
            if source is not None:
                base_kwargs["source"] = source
            try:
                result = base.scan_bytes(data, **base_kwargs)
            except TypeError:
                base_kwargs.pop("_depth", None)
                base_kwargs.pop("source", None)
                result = base.scan_bytes(data, **base_kwargs)
        except Exception:
            raise

        if not pe_like:
            return result
        if not isinstance(result, ScanResult):
            return result
        if isinstance(result.cobra, dict) and result.cobra.get("engine") == "cobra":
            # 主引擎已经勾选并运行了烛龙：只补充实时元信息，不重复跑 HVM。
            info = dict(result.cobra)
            info["realtime"] = self._runtime_block(
                started, fast_path="full_scan", infection_fast=False,
                hvm_info=(info.get("cores") or {}).get("hvm") or {},
                repair_available=bool((info.get("repair") or {}).get("available")
                                      and (info.get("repair") or {}).get("strategy") == "repair-pe-infection"),
            )
            result.cobra = info
            result.factors["realtime"] = info["realtime"]
            return result

        cobra = self._ensure_cobra()
        if cobra is None:
            return result

        try:
            hvm_runner = self._hvm_runner(str(label)) if self.hvm_enabled else None
            packer_hint = ""
            if isinstance(result.packer, dict):
                packer_hint = str(result.packer.get("name") or result.packer.get("label") or "")
            info = cobra.analyze(
                data, str(label),
                unpacked_info=result.unpacked if isinstance(result.unpacked, dict) else None,
                hint=packer_hint,
                hvm_runner=hvm_runner,
            )
        except Exception as exc:  # noqa: BLE001 - 烛龙层失败不影响主判定
            self._last_error = f"烛龙实时分析失败: {type(exc).__name__}: {exc}"
            return result

        suspicious_threshold = float(getattr(getattr(base, "config", None), "suspicious_threshold", 0.55))
        self._merge_cobra_result(result, info, suspicious_threshold=suspicious_threshold)
        hvm_info = (info.get("cores") or {}).get("hvm") or {}
        if hvm_info.get("attempted"):
            with self._stats_lock:
                self._hvm_runs += 1
                self._hvm_candidates += int(hvm_info.get("candidate_count") or 0)
                if hvm_info.get("error"):
                    self._hvm_errors += 1
        repairable = bool(
            (info.get("repair") or {}).get("available")
            and (info.get("repair") or {}).get("strategy") == "repair-pe-infection"
        )
        with self._stats_lock:
            self._cobra_merged += 1
            if repairable:
                self._repair_candidates += 1
        info["realtime"] = self._runtime_block(
            started, fast_path="full_scan+cobra", infection_fast=False,
            hvm_info=hvm_info, repair_available=repairable,
        )
        result.cobra = info
        result.factors["realtime"] = info["realtime"]
        return result

    # ------------------------------------------------------------ 内部实现
    def _quick_infection(self, data: bytes, label: str) -> ScanResult | None:
        """PE 感染型快速通道：命中且可修复时立即返回恶意结果（不做 HVM/模型）。"""
        started = time.perf_counter()
        try:
            from ..cobra.pe_infection import inspect_pe_infection

            info = inspect_pe_infection(data)
        except Exception as exc:  # noqa: BLE001 - 快速通道异常交给完整引擎
            self._last_error = f"感染快速通道失败: {type(exc).__name__}: {exc}"
            return None
        if not info.get("detected"):
            return None
        # 只对“可确认可修复”的感染 PE 走快速通道；不可修复的仍交给完整引擎，
        # 避免快速通道的窄规则代替主引擎做结论。
        if not info.get("cleanable"):
            return None
        elapsed = (time.perf_counter() - started) * 1000.0
        with self._stats_lock:
            self._fast_hits += 1
            self._fast_total_ms += elapsed
            if elapsed > self._fast_max_ms:
                self._fast_max_ms = elapsed
            self._repair_candidates += 1
        sha = hashlib.sha256(data).hexdigest()
        hook_label = str(info.get("hook_label") or "PE 感染型代码劫持")
        variant = str(info.get("variant") or "")
        repair_mode = str(info.get("repair_mode") or "")
        if repair_mode == "remove_appended_rsrc_section":
            mode_label = "移除追加同名 .rsrc 节并修复宿主"
        elif repair_mode in ("truncate_reloc_payload", "truncate_rsrc_payload"):
            mode_label = "剥离感染载荷并修复宿主"
        else:
            mode_label = "清除感染代码并修复宿主"
        section_plan = info.get("section_repair") or {}
        reasons = list(info.get("reasons") or [])
        repair = {
            "available": True,
            "strategy": "repair-pe-infection",
            "label": mode_label,
            "auto_applied": False,
            "hook_type": str(info.get("hook_type") or ""),
            "hook_label": hook_label,
            "variant": variant,
            "variant_label": str(info.get("variant_label") or ""),
            "repair_mode": repair_mode,
            "reloc_blocks_preserved": int(section_plan.get("reloc_blocks") or info.get("reloc_blocks") or 0),
            "resource_leaves_preserved": int(
                section_plan.get("resource_leaves") or info.get("resource_leaves") or 0
            ),
            "removed_section_name": str(section_plan.get("removed_section_name") or ""),
            "payload_removed_bytes": int(
                section_plan.get("payload_removed_bytes") or section_plan.get("truncated_bytes") or 0
            ),
            "remaining_sections": int(section_plan.get("remaining_sections") or 0),
            "cleanable": True,
            "section_name": str(section_plan.get("section_name_after") or ""),
            "truncated_bytes": int(section_plan.get("truncated_bytes") or 0),
            "reasons": reasons[:6],
        }
        cores = {
            "infection": {
                "detected": True,
                "cleanable": True,
                "family": str(info.get("family") or ""),
                "hook_type": str(info.get("hook_type") or ""),
                "hook_label": hook_label,
                "variant": variant,
                "variant_label": str(info.get("variant_label") or ""),
                "repair_mode": repair_mode,
                "architecture": str(info.get("architecture") or ""),
                "repairs": list(info.get("repairs") or [])[:8],
                "section_repair": section_plan,
                "reasons": reasons[:6],
            },
            "repair": repair,
        }
        dispatches = [
            {"core": "infection", "status": "detected", "detail": f"{hook_label}（实时快速通道）"},
            {"core": "repair", "status": "available", "detail": repair["label"]},
        ]
        runtime = self._runtime_block(
            started, fast_path="pe_infection",
            infection_fast=True,
            hvm_info={"attempted": False, "candidate_count": 0,
                      "notes": ["感染快速通道已确认可修复感染，跳过 HVM 以缩短落地处置窗口"]},
            repair_available=True,
        )
        cobra_info = {
            "engine": "cobra",
            "display_name": "烛龙",
            "object": {"kind": "pe", "label": "PE 可执行文件（感染快速通道）", "confidence": 1.0,
                       "attributes": {"valid_pe": True, "realtime_fast_path": True}},
            "dispatch": dispatches,
            "cores": cores,
            "repair": repair,
            "verdict": "malicious",
            "score": 0.97,
            "reasons": reasons[:8],
            "elapsed_ms": round(elapsed, 2),
            "realtime": runtime,
        }
        try:
            from ..engines import build_detection_name

            detection = build_detection_name("cobra", threat_class="Virus.Infector")
        except Exception:  # noqa: BLE001
            detection = "Zhulong:Virus.Infector"
        return ScanResult(
            path=str(label), sha256=sha, size=len(data),
            verdict=Verdict.MALICIOUS, score=0.97,
            engines={"cobra": 0.97},
            reasons=reasons[:8] or [f"烛龙实时文件扫描: {hook_label}"],
            factors={"valid_pe": True, "realtime": runtime,
                     "pe_infection_hook": str(info.get("hook_type") or "")},
            detection=detection,
            cobra=cobra_info,
            elapsed_ms=round(elapsed, 2),
            analyzed_bytes=len(data),
        )

    def _hvm_runner(self, name: str) -> Callable[[bytes, str], dict[str, Any]] | None:
        if self._hvm_runner_factory is not None:
            return self._hvm_runner_factory(name)

        def run(blob: bytes, hint_text: str) -> dict[str, Any]:
            base = self._base
            iso = getattr(base, "_emu_isolated", None) if base is not None else None
            if callable(iso):
                return iso(
                    blob, "vm",
                    {"hint": hint_text, "seconds": self.hvm_seconds,
                     "filename": Path(name).name},
                    self.hvm_seconds + 7.0,
                )
            # 测试/自定义引擎没有隔离进程能力时：退回本地 unicorn 沙盘（只产出摘要候选）。
            from ..cobra.hvm import hvm_unpack

            return hvm_unpack(
                blob, hint=hint_text, name=Path(name).name, force=True,
                budget={"max_seconds": self.hvm_seconds, "max_dumps": 3},
            )

        return run

    @staticmethod
    def _merge_cobra_result(result: ScanResult, info: dict[str, Any], *,
                            suspicious_threshold: float = 0.55) -> None:
        """把烛龙判定并入主结果；只升不降，保持主引擎已有结论与检测名。"""
        cobra_score = float(info.get("score") or 0.0)
        cobra_verdict = str(info.get("verdict") or "clean")
        result.engines["cobra"] = round(cobra_score, 4)
        if cobra_verdict == "malicious" and result.verdict is not Verdict.MALICIOUS:
            result.verdict = Verdict.MALICIOUS
            result.score = max(float(result.score), 0.9)
        elif cobra_verdict == "suspicious" and result.verdict is Verdict.CLEAN:
            result.verdict = Verdict.SUSPICIOUS
            result.score = max(float(result.score), min(0.74, max(cobra_score, suspicious_threshold)))
            if cobra_score < suspicious_threshold:
                info["score"] = round(float(result.score), 4)
                result.engines["cobra"] = round(float(result.score), 4)
        existing = list(result.reasons or [])
        for reason in (info.get("reasons") or [])[:4]:
            if str(reason) not in existing:
                existing.append(str(reason))
        result.reasons = existing
        result.cobra = info
        if not result.detection and result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
            try:
                from ..engines import build_detection_name, classify_threat

                result.detection = build_detection_name(
                    "cobra", threat_class=classify_threat([str(x) for x in existing[:6]]))
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _runtime_block(
        started: float, *, fast_path: str, infection_fast: bool,
        hvm_info: dict[str, Any], repair_available: bool,
    ) -> dict[str, Any]:
        hvm = hvm_info if isinstance(hvm_info, dict) else {}
        return {
            "wrapper": "realtime-file-scan",
            "display_name": "烛龙实时文件扫描",
            "fast_path": fast_path,
            "infection_fast_path": bool(infection_fast),
            "hvm_attempted": bool(hvm.get("attempted")),
            "hvm_reused": bool(hvm.get("reused")),
            "hvm_candidates": int(hvm.get("candidate_count") or 0),
            "hvm_error": str(hvm.get("error") or ""),
            "hvm_notes": list(hvm.get("notes") or [])[:4],
            "repair_available": bool(repair_available),
            "elapsed_ms": round(now_ms(started), 2),
        }