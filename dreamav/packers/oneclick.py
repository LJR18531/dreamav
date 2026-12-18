"""一键脱壳：把 Enzyme / 通用模拟 / VM 重建串成一条可复现的流水线。

设计目标（不是“猜一个 OEP”）：

1. 先做容器/安装包/嵌套 PE/UPX 识别（Enzyme 第 1 层）；
2. 再用 Enzyme 的通用模拟层（FSG/NSPack/PECompact/Armadillo/ACProtect...）；
3. Enzyme 没产出时，单独跑 VM 重建（vm_unpack_detailed）与通用模拟详细层
   （generic_unpack_detailed），把 stopped_reason/API 证据一并放进报告；
4. 候选统一做 PE 校验、与已加载镜像的字节差异、可选 ScanEngine 复扫；
5. 对仍然是壳的 PE 递归拆一层（有深度/字节/时间上限），最后输出
   `candidates/*.bin` + `report.json` + `report.md`。

安全边界：

- 只在**进程内 unicorn**里模拟，绝不在本机真机执行样本；
- 不启动目标进程做内存 dump；这里只处理字节流；
- 安装包解析禁止 ``msiexec``（避免执行 MSI），只使用 innoextract/7z 这类
  解析器（由 Enzyme 现有实现负责）。

用法::

    python tools/oneclick_unpack.py sample.exe -o out/
    python tools/oneclick_unpack.py sample.exe -o out/ --depth 2 --scan
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from typing import Any

from ..config import PROJECT_ROOT
from typing import Any

from .enzyme import EnzymeEngine
from .generic import (
    diff_ratio,
    generic_suspicion,
    generic_unpack_detailed,
    looks_like_generic_packer,
)
from .peid import PACKER_NAME_PATTERN, PeidMatcher, entry_point_offset
from .vmunpack import vm_suspicion, vm_unpack_detailed

MAX_INPUT_BYTES = 256 * 1024 * 1024
MAX_CANDIDATE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_DEPTH = 2
DEFAULT_MAX_SECONDS = 30.0


@dataclass
class Candidate:
    data: bytes
    kind: str
    note: str
    source: str
    depth: int
    valid_pe: bool = False
    changed_ratio: float = 0.0
    scan: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.0
    primary: bool = False
    path: str = ""
    sha256: str = ""

    def __post_init__(self) -> None:
        if not self.sha256:
            self.sha256 = hashlib.sha256(self.data).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "note": self.note,
            "source": self.source,
            "depth": self.depth,
            "size": len(self.data),
            "sha256": self.sha256,
            "valid_pe": self.valid_pe,
            "changed_ratio": round(self.changed_ratio, 4),
            "confidence": round(self.confidence, 3),
            "primary": self.primary,
            "scan": self.scan,
            "path": self.path,
        }


@dataclass
class OneClickReport:
    input_path: str = ""
    input_sha256: str = ""
    input_size: int = 0
    output_dir: str = ""
    packers: list[str] = field(default_factory=list)
    hints: list[str] = field(default_factory=list)
    stages: list[dict[str, Any]] = field(default_factory=list)
    candidates: list[Candidate] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    started_at: str = ""
    elapsed_ms: float = 0.0
    truncated: bool = False

    @property
    def unpacked(self) -> bool:
        return bool(self.candidates)

    def to_dict(self) -> dict[str, Any]:
        return {
            "input": {
                "path": self.input_path,
                "sha256": self.input_sha256,
                "size": self.input_size,
                "truncated": self.truncated,
            },
            "output_dir": self.output_dir,
            "unpacked": self.unpacked,
            "packers": self.packers,
            "hints": self.hints,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "started_at": self.started_at,
            "stages": self.stages,
            "candidates": [candidate.to_dict() for candidate in self.candidates],
            "notes": self.notes,
            "errors": self.errors,
        }

    def to_markdown(self) -> str:
        lines = [
            "# One-click unpack report",
            "",
            f"- input: `{self.input_path}`",
            f"- sha256: `{self.input_sha256}`",
            f"- size: {self.input_size}",
            f"- unpacked: **{self.unpacked}**",
            f"- packers: {', '.join(self.packers) or '-'}",
            f"- elapsed: {self.elapsed_ms:.1f} ms",
            "",
            "## Stages",
            "",
        ]
        for stage in self.stages:
            lines.append(
                f"- **{stage.get('stage', '?')}**: attempted={stage.get('attempted')} "
                f"candidates={stage.get('candidates', 0)} "
                f"elapsed={stage.get('elapsed_ms', 0):.0f}ms"
            )
            for note in stage.get("notes", [])[:6]:
                lines.append(f"  - {note}")
        lines += ["", "## Candidates", ""]
        if not self.candidates:
            lines.append("（没有产出候选；见 stages/notes）")
        for index, candidate in enumerate(self.candidates):
            lines.append(
                f"### {index}: {candidate.kind} ({len(candidate.data)} B)\n"
                f"- sha256: `{candidate.sha256}`\n"
                f"- confidence: {candidate.confidence:.2f}, primary: {candidate.primary}\n"
                f"- valid_pe: {candidate.valid_pe}, changed={candidate.changed_ratio:.4f}\n"
                f"- source: {candidate.source}\n"
                f"- note: {candidate.note}\n"
                f"- scan: {candidate.scan or '-'}\n"
                f"- path: `{candidate.path}`"
            )
        if self.notes:
            lines += ["", "## Notes", ""] + [f"- {note}" for note in self.notes]
        if self.errors:
            lines += ["", "## Errors", ""] + [f"- {error}" for error in self.errors]
        return "\n".join(lines) + "\n"


def _find_upx() -> str | None:
    candidates = sorted(PROJECT_ROOT.glob("tools/upx/*/upx.exe"))
    if candidates:
        return str(candidates[-1])
    found = shutil.which("upx")
    return found


def _detect(data: bytes, filename: str) -> tuple[list[str], list[str]]:
    packers: list[str] = []
    hints: list[str] = []
    try:
        matcher = PeidMatcher(name_filter=PACKER_NAME_PATTERN)
        offset = entry_point_offset(data)
        if offset is not None:
            for hit in matcher.match_at(data, offset):
                name = str(hit.name)
                if name and name not in packers:
                    packers.append(name)
                    hints.append(name)
    except Exception:
        pass
    try:
        import pefile

        pe = pefile.PE(data=data, fast_load=True)
        for section in pe.sections[:32]:
            name = section.Name.rstrip(b"\x00").decode("latin1", "replace")
            lowered = name.lower()
            if any(token in lowered for token in ("vmp", "svmp", "themida", "winlicense", "enigma", "obsidium", "aspack", "asprotect", "mpress", "nspack", "fsg", "upx", "pecompact", "petite", "armadillo")):
                if name not in packers:
                    packers.append(name)
        pe.close()
    except Exception:
        pass
    if not hints:
        hints.append(packers[0] if packers else "")
    return packers, [hint for hint in hints if hint]


def _valid_pe(data: bytes) -> bool:
    try:
        from ..emu.core import valid_pe_blob

        return bool(valid_pe_blob(data))
    except Exception:
        return False


def _mapped_original(data: bytes) -> bytes:
    try:
        from .generic import _mapped_original as mapped

        return mapped(data)
    except Exception:
        return b""


def _scan_candidate(data: bytes) -> dict[str, Any]:
    try:
        from ..scan.engine import ScanEngine

        engine = ScanEngine(use_cnn=False)
        result = engine.scan_bytes(data)
        return {
            "score": round(float(getattr(result, "score", 0.0)), 4),
            "verdict": str(getattr(result, "verdict", "")),
            "detection": str(getattr(result, "detection", "")),
        }
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}


def _decompress_container_fallback(data: bytes, max_bytes: int = MAX_CANDIDATE_BYTES) -> list[tuple[str, bytes, str]]:
    """gzip/xz/bz2/tar 的内存解包；Enzyme 未覆盖的常见归档。"""
    import bz2
    import gzip
    import lzma
    import tarfile

    results: list[tuple[str, bytes, str]] = []
    try:
        if data[:2] == b"\x1f\x8b":
            out = gzip.decompress(data)
            if 0 < len(out) <= max_bytes:
                results.append(("container-gzip", out, "gzip 解压"))
    except Exception:
        pass
    try:
        if data[:6] == b"\xfd7zXZ\x00" or data[:3] == b"BZh":
            if data[:3] == b"BZh":
                out = bz2.decompress(data)
                kind = "container-bz2"
            else:
                out = lzma.decompress(data)
                kind = "container-xz"
            if 0 < len(out) <= max_bytes:
                results.append((kind, out, f"{kind.split('-')[-1]} 解压"))
    except Exception:
        pass
    try:
        if len(data) > 512 and data[257:262] == b"ustar":
            with tarfile.open(fileobj=BytesIO(data), mode="r:*") as archive:
                for member in archive.getmembers()[:8]:
                    if not member.isfile() or member.size <= 0 or member.size > max_bytes:
                        continue
                    handle = archive.extractfile(member)
                    if handle is None:
                        continue
                    out = handle.read()
                    if out:
                        results.append(("container-tar", out, f"tar:{member.name}"))
    except Exception:
        pass
    return results


class OneClickUnpacker:
    """可复现的一键拆解器；所有模拟都在进程内完成。"""

    def __init__(
        self,
        *,
        upx_path: str | None = None,
        max_depth: int = DEFAULT_MAX_DEPTH,
        max_seconds: float = DEFAULT_MAX_SECONDS,
        scan: bool = False,
        max_input_bytes: int = MAX_INPUT_BYTES,
    ) -> None:
        self.upx_path = upx_path if upx_path is not None else _find_upx()
        self.max_depth = max(0, int(max_depth))
        self.max_seconds = max(1.0, float(max_seconds))
        self.scan = bool(scan)
        self.max_input_bytes = max(64 * 1024, int(max_input_bytes))

    def unpack_file(self, input_path: str | Path, output_dir: str | Path | None = None) -> OneClickReport:
        input_path = Path(input_path)
        started = time.perf_counter()
        report = OneClickReport(
            input_path=str(input_path),
            started_at=time.strftime("%Y-%m-%d %H:%M:%S"),
        )
        try:
            raw = input_path.read_bytes()
        except Exception as exc:
            report.errors.append(f"read failed: {type(exc).__name__}: {exc}")
            return report
        report.input_size = len(raw)
        report.input_sha256 = hashlib.sha256(raw).hexdigest()
        report.truncated = len(raw) > self.max_input_bytes
        data = raw[: self.max_input_bytes]
        if output_dir is None:
            output_dir = input_path.parent / f"unpacked_{input_path.stem}"
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        candidates_dir = out / "candidates"
        candidates_dir.mkdir(parents=True, exist_ok=True)
        report.output_dir = str(out)

        packers, hints = _detect(data, input_path.name)
        report.packers = packers
        report.hints = hints
        hint = hints[0] if hints else None
        seen: set[str] = {report.input_sha256}
        scheduled: set[str] = {report.input_sha256}
        pending: list[tuple[bytes, int, str]] = [(data, 0, "input")]
        stages: list[dict[str, Any]] = report.stages

        while pending and len(report.candidates) < 16:
            blob, depth, source_name = pending.pop(0)
            if len(blob) > MAX_CANDIDATE_BYTES:
                report.notes.append(f"跳过超大载荷 {len(blob)}B（{source_name}）")
                continue
            remaining = self.max_seconds - (time.perf_counter() - started)
            if remaining <= 0.5:
                report.notes.append("时间预算耗尽，停止继续递归")
                break
            produced = 0
            local_hint = hint if depth == 0 else None
            vm_attempted = False

            # ---- Enzyme：容器 / 安装包 / 嵌套 PE / UPX / 通用层 ----
            stage = {
                "stage": "enzyme",
                "source": source_name,
                "depth": depth,
                "attempted": False,
                "candidates": 0,
                "elapsed_ms": 0.0,
                "notes": [],
            }
            enzyme_started = time.perf_counter()
            try:
                engine = EnzymeEngine(
                    upx_path=self.upx_path,
                    max_depth=1,
                    max_candidates=8,
                    enable_installers=True,
                    installer_allow_msiexec=False,
                    enable_generic=True,
                    generic_max_seconds=min(3.0, max(1.0, remaining * 0.4)),
                    enable_extra=True,
                    extra_max_seconds=min(3.0, max(1.0, remaining * 0.3)),
                    timeout_seconds=min(60.0, max(5.0, remaining)),
                )
                er = engine.unpack(
                    blob,
                    hint=local_hint,
                    truncated=report.truncated and depth == 0,
                    filename=input_path.name if depth == 0 else None,
                )
                stage["attempted"] = True
                stage["notes"].extend(er.notes[:8])
                stage["generic"] = er.generic
                stage["extra"] = er.extra
                for item in er.candidates:
                    if item.sha256 in seen:
                        continue
                    seen.add(item.sha256)
                    candidate = self._build_candidate(
                        item.data, item.kind, item.note, f"enzyme:{source_name}", depth, data
                    )
                    report.candidates.append(candidate)
                    produced += 1
                    if item.kind in ("container", "installer", "upx") and item.sha256 not in scheduled:
                        scheduled.add(item.sha256)
                        pending.append((item.data, depth + 1, f"{item.kind}:{candidate.sha256[:12]}"))
                stage["candidates"] = produced
            except Exception as exc:
                stage["notes"].append(f"enzyme failed: {type(exc).__name__}: {exc}")
            stage["elapsed_ms"] = (time.perf_counter() - enzyme_started) * 1000.0
            stages.append(stage)

            # ---- 容器兜底：gzip/xz/bz2/tar（Enzyme 不覆盖的归档） ----
            if produced == 0 and depth == 0:
                container_stage = {
                    "stage": "container-fallback",
                    "source": source_name,
                    "depth": depth,
                    "attempted": False,
                    "candidates": 0,
                    "elapsed_ms": 0.0,
                    "notes": [],
                }
                container_started = time.perf_counter()
                try:
                    extras = _decompress_container_fallback(blob)
                    container_stage["attempted"] = True
                    for kind, payload, note in extras:
                        digest = hashlib.sha256(payload).hexdigest()
                        if digest in seen:
                            continue
                        seen.add(digest)
                        candidate = self._build_candidate(
                            payload, kind, note, f"container:{source_name}", depth, data
                        )
                        report.candidates.append(candidate)
                        produced += 1
                        if digest not in scheduled:
                            scheduled.add(digest)
                            pending.append((payload, depth + 1, f"{kind}:{digest[:12]}"))
                    container_stage["candidates"] = produced
                    if extras:
                        container_stage["notes"].append(
                            "容器: " + ", ".join(kind for kind, _, _ in extras[:6])
                        )
                except Exception as exc:
                    container_stage["notes"].append(f"container failed: {type(exc).__name__}: {exc}")
                container_stage["elapsed_ms"] = (time.perf_counter() - container_started) * 1000.0
                stages.append(container_stage)

            # ---- 静态压缩流 carver：aPLib/LZMA/zlib（不执行目标） ----
            if produced == 0 and depth == 0:
                static_stage = {
                    "stage": "static-carve",
                    "source": source_name,
                    "depth": depth,
                    "attempted": False,
                    "candidates": 0,
                    "elapsed_ms": 0.0,
                    "notes": [],
                }
                static_started = time.perf_counter()
                try:
                    from .static_carve import carve

                    carved = carve(
                        blob,
                        max_seconds=min(3.0, max(1.0, remaining * 0.35)),
                        max_candidates=4,
                        max_offsets=1024,
                    )
                    static_stage["attempted"] = True
                    for item in carved:
                        if item.sha256 in seen:
                            continue
                        seen.add(item.sha256)
                        report.candidates.append(
                            self._build_candidate(
                                item.data, item.kind, item.note,
                                f"static:{source_name}", depth, data,
                            )
                        )
                        produced += 1
                    static_stage["candidates"] = produced
                    if carved:
                        static_stage["notes"].append(
                            "静态解压流: " + ", ".join(f"{item.kind}@0x{item.source.split('@')[-1]}" for item in carved[:4])
                        )
                except Exception as exc:
                    static_stage["notes"].append(f"static carve failed: {type(exc).__name__}: {exc}")
                static_stage["elapsed_ms"] = (time.perf_counter() - static_started) * 1000.0
                stages.append(static_stage)

            # ---- 兜底：VM 重建 ----
            if produced == 0 and depth == 0:
                vm_stage = {
                    "stage": "vm-unpack",
                    "source": source_name,
                    "depth": depth,
                    "attempted": False,
                    "candidates": 0,
                    "elapsed_ms": 0.0,
                    "notes": [],
                }
                vm_started = time.perf_counter()
                try:
                    vm_result = vm_unpack_detailed(
                        blob,
                        hint=local_hint,
                        budget={"max_insns": 12_000_000, "max_seconds": min(4.0, max(1.0, remaining * 0.5)), "max_api_calls": 1000},
                        name=input_path.name,
                        force=bool(vm_suspicion(blob, local_hint)[0]),
                    )
                    vm_stage["attempted"] = bool(vm_result.attempted)
                    vm_attempted = bool(vm_result.attempted)
                    vm_stage["stopped_reason"] = vm_result.stopped_reason
                    vm_stage["insns"] = vm_result.insns
                    vm_stage["api_calls"] = vm_result.api_calls
                    vm_stage["notes"].extend(vm_result.notes[:6])
                    vm_stage["virtualized"] = bool(getattr(vm_result, "no_native_candidate", False))
                    for item in vm_result.candidates:
                        if item.sha256 in seen:
                            continue
                        seen.add(item.sha256)
                        report.candidates.append(
                            self._build_candidate(item.data, item.kind, item.note, f"vm:{source_name}", depth, data)
                        )
                        produced += 1
                    vm_stage["candidates"] = produced
                except Exception as exc:
                    vm_stage["notes"].append(f"vm failed: {type(exc).__name__}: {exc}")
                vm_stage["elapsed_ms"] = (time.perf_counter() - vm_started) * 1000.0
                stages.append(vm_stage)

            # ---- 兜底：通用模拟详细层（Enzyme 没走到/被门控时） ----
            # VM 路径已经跑过时不再重复 generic：Enzyme 内部已经带 generic，
            # 再对同一大文件跑一遍只会浪费时间。
            if produced == 0 and not vm_attempted:
                generic_stage = {
                    "stage": "generic-detail",
                    "source": source_name,
                    "depth": depth,
                    "attempted": False,
                    "candidates": 0,
                    "elapsed_ms": 0.0,
                    "notes": [],
                }
                generic_started = time.perf_counter()
                try:
                    worth, reasons = generic_suspicion(blob, local_hint)
                    if look := looks_like_generic_packer(blob, local_hint):
                        worth = True
                    generic_stage["reasons"] = reasons[:6]
                    generic_result = generic_unpack_detailed(
                        blob,
                        hint=local_hint,
                        budget={"max_insns": 12_000_000, "max_seconds": min(3.0, max(1.0, remaining * 0.4))},
                        force=worth,
                        name=input_path.name if depth == 0 else "nested.bin",
                        deep=True,
                    )
                    generic_stage["attempted"] = bool(generic_result.attempted)
                    generic_stage["stopped_reason"] = generic_result.stopped_reason
                    generic_stage["insns"] = generic_result.insns
                    generic_stage["api_calls"] = generic_result.api_calls
                    generic_stage["notes"].extend(generic_result.notes[:6])
                    for item in generic_result.candidates:
                        if item.sha256 in seen:
                            continue
                        seen.add(item.sha256)
                        report.candidates.append(
                            self._build_candidate(item.data, item.kind, item.note, f"generic:{source_name}", depth, data)
                        )
                        produced += 1
                    generic_stage["candidates"] = produced
                except Exception as exc:
                    generic_stage["notes"].append(f"generic failed: {type(exc).__name__}: {exc}")
                generic_stage["elapsed_ms"] = (time.perf_counter() - generic_started) * 1000.0
                stages.append(generic_stage)

            # 递归：只对仍有明显壳证据的 PE 继续，且深度受限。
            # embedded-pe 大多只是原文件里的资源/overlay，递归它只会放大噪声。
            if depth < self.max_depth:
                for candidate in report.candidates:
                    if candidate.depth != depth or not candidate.valid_pe:
                        continue
                    if candidate.kind in ("embedded-pe", "memory-image-partial"):
                        continue
                    if candidate.confidence < 0.6:
                        continue
                    if candidate.sha256 in scheduled:
                        continue
                    worth = False
                    try:
                        worth = bool(vm_suspicion(candidate.data, None)[0]) or bool(generic_suspicion(candidate.data, None)[0])
                    except Exception:
                        pass
                    if worth:
                        scheduled.add(candidate.sha256)
                        pending.append((candidate.data, depth + 1, f"recursive:{candidate.sha256[:12]}"))

        # 排序：真实/高置信候选排前面；embedded-pe 只保留为证据，不抢主候选。
        report.candidates.sort(
            key=lambda candidate: (candidate.confidence, candidate.valid_pe, candidate.changed_ratio),
            reverse=True,
        )
        primary_left = 4
        for candidate in report.candidates:
            if candidate.valid_pe and candidate.confidence >= 0.6 and primary_left > 0:
                candidate.primary = True
                primary_left -= 1
        if report.candidates and not any(candidate.primary for candidate in report.candidates):
            report.candidates[0].primary = True

        # 保存候选
        for index, candidate in enumerate(report.candidates):
            safe_kind = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in candidate.kind)[:32]
            path = candidates_dir / f"{index:02d}_{safe_kind}_{candidate.sha256[:12]}.bin"
            try:
                path.write_bytes(candidate.data)
                candidate.path = str(path)
            except Exception as exc:
                report.errors.append(f"write {path}: {type(exc).__name__}: {exc}")
        report.elapsed_ms = (time.perf_counter() - started) * 1000.0
        (out / "report.json").write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=1), encoding="utf-8")
        (out / "report.md").write_text(report.to_markdown(), encoding="utf-8")
        return report

    def _build_candidate(
        self,
        data: bytes,
        kind: str,
        note: str,
        source: str,
        depth: int,
        original: bytes,
    ) -> Candidate:
        valid = _valid_pe(data)
        changed = 0.0
        if valid and original:
            try:
                changed = float(diff_ratio(data, _mapped_original(original)))
            except Exception:
                changed = 0.0
        scan = _scan_candidate(data) if (self.scan and valid) else {}
        confidence = self._confidence(kind, valid, changed)
        return Candidate(
            data=data,
            kind=kind,
            note=note,
            source=source,
            depth=depth,
            valid_pe=valid,
            changed_ratio=changed,
            scan=scan,
            confidence=confidence,
        )

    @staticmethod
    def _confidence(kind: str, valid: bool, changed: float) -> float:
        base = {
            "upx": 0.95,
            "vm-memory": 0.90,
            "generic-memory": 0.85,
            "memory-image": 0.80,
            "memory-image-partial": 0.58,
            "installer": 0.70,
            "container": 0.65,
            "embedded-pe": 0.42,
            "static-aplib": 0.78,
            "static-lzma": 0.68,
            "static-zlib": 0.66,
            "container-gzip": 0.70,
            "container-xz": 0.70,
            "container-bz2": 0.68,
            "container-tar": 0.60,
        }.get(kind, 0.45)
        score = base
        if valid:
            score += 0.03
        score += min(0.10, max(0.0, changed) * 0.10)
        if kind == "embedded-pe" and changed > 0.5:
            score -= 0.08
        return max(0.0, min(1.0, score))


def oneclick_unpack(
    input_path: str | Path,
    output_dir: str | Path | None = None,
    *,
    upx_path: str | None = None,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_seconds: float = DEFAULT_MAX_SECONDS,
    scan: bool = False,
) -> OneClickReport:
    return OneClickUnpacker(
        upx_path=upx_path,
        max_depth=max_depth,
        max_seconds=max_seconds,
        scan=scan,
    ).unpack_file(input_path, output_dir)


__all__ = [
    "Candidate",
    "OneClickReport",
    "OneClickUnpacker",
    "oneclick_unpack",
]
