"""烛龙流式扫描会话与插件式 codec 链。

用于网络流、下载流、压缩附件等无法一次性完整载入内存的对象：
- 有界缓冲（默认 8 MiB），超限截断并明确标记 ``truncated``；
- 支持插件注册 codec（gzip/zlib/base64/hex 内置），递归展开最多三层；
- 解压/解码输出有上限，防御压缩炸弹；
- 对原始数据与每个解出的候选对象调用 ``CobraEngine.analyze``，取最高裁决。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import zlib
from collections.abc import Callable, Iterable
from typing import Any

DEFAULT_MAX_BUFFER = 8 * 1024 * 1024
DEFAULT_MAX_OUTPUT = 8 * 1024 * 1024
DEFAULT_MAX_DEPTH = 3
DEFAULT_MAX_CANDIDATES = 8
MAX_CHAIN_NAME = 64

_CODEC_REGISTRY: dict[str, Callable[[bytes, int], bytes | None]] = {}
_B64_RE = re.compile(rb"^[A-Za-z0-9+/]+={0,2}$")
_HEX_RE = re.compile(rb"^[0-9A-Fa-f]+$")
_INTERESTING_MARKERS = (
    b"MZ", b"PK\x03\x04", b"%PDF", b"\x1f\x8b", b"<script", b"<?php",
    b"powershell", b"invoke-expression", b"eval(", b"#!/", b"function ",
    b"wscript", b"cscript", b"http://", b"https://",
)


class StreamScanError(Exception):
    """流式扫描参数/状态错误。"""


def _bounded_decompress(data: bytes, wbits: int, max_output: int) -> bytes:
    obj = zlib.decompressobj(wbits)
    out = obj.decompress(data, max_output + 1)
    if len(out) > max_output:
        raise StreamScanError("解压输出超过上限，疑似压缩炸弹")
    if not obj.eof:
        try:
            tail = obj.flush(max_output + 1 - len(out))
        except Exception:  # noqa: BLE001
            tail = b""
        out += tail
        if len(out) > max_output:
            raise StreamScanError("解压输出超过上限，疑似压缩炸弹")
    return out


def _decode_gzip(data: bytes, max_output: int) -> bytes | None:
    if not data.startswith(b"\x1f\x8b"):
        return None
    return _bounded_decompress(data, 47, max_output)


def _decode_zlib(data: bytes, max_output: int) -> bytes | None:
    if len(data) < 2 or data[0] != 0x78:
        return None
    if ((data[0] << 8) | data[1]) % 31 != 0:
        return None
    return _bounded_decompress(data, 15, max_output)


def _looks_interesting(decoded: bytes) -> bool:
    if len(decoded) >= 2 and decoded[0] == 0x78 and (
            ((decoded[0] << 8) | decoded[1]) % 31 == 0):
        return True
    head = decoded[:4096].lower()
    return any(marker.lower() in head for marker in _INTERESTING_MARKERS)


def _decode_base64(data: bytes, max_output: int) -> bytes | None:
    compact = b"".join(data.split())
    if len(compact) < 32 or len(compact) > max_output * 2 + 16:
        return None
    if not _B64_RE.match(compact):
        return None
    padded = compact + b"=" * ((4 - len(compact) % 4) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(decoded) > max_output or not decoded:
        return None
    return decoded if _looks_interesting(decoded) else None


def _decode_hex(data: bytes, max_output: int) -> bytes | None:
    compact = b"".join(data.split())
    if len(compact) < 64 or len(compact) % 2 != 0 or not _HEX_RE.match(compact):
        return None
    if len(compact) // 2 > max_output:
        raise StreamScanError("十六进制解码超过上限")
    try:
        decoded = bytes.fromhex(compact.decode("ascii"))
    except ValueError:
        return None
    return decoded if _looks_interesting(decoded) else None


_CODEC_REGISTRY.update({
    "gzip": _decode_gzip,
    "zlib": _decode_zlib,
    "base64": _decode_base64,
    "hex": _decode_hex,
})


def register_codec(name: str, decoder: Callable[[bytes, int], bytes | None]) -> None:
    """注册流式 codec 插件：decoder(data, max_output) -> bytes | None。"""
    key = str(name or "").strip().lower()[:MAX_CHAIN_NAME]
    if not key or not callable(decoder):
        raise StreamScanError("codec 名称/回调无效")
    _CODEC_REGISTRY[key] = decoder


def unregister_codec(name: str) -> bool:
    return _CODEC_REGISTRY.pop(str(name or "").strip().lower()[:MAX_CHAIN_NAME], None) is not None


def list_codecs() -> list[str]:
    return list(_CODEC_REGISTRY)


def decode_candidates(
    data: bytes,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_output: int = DEFAULT_MAX_OUTPUT,
    max_candidates: int = DEFAULT_MAX_CANDIDATES,
) -> dict[str, Any]:
    """递归展开 codec，返回候选对象列表与错误信息。"""
    if not isinstance(data, (bytes, bytearray)):
        raise StreamScanError("数据必须为 bytes")
    raw = bytes(data)
    max_depth = max(1, min(8, int(max_depth)))
    max_candidates = max(1, min(64, int(max_candidates)))
    candidates: list[dict[str, Any]] = [{
        "data": raw, "chain": [], "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(), "depth": 0,
    }]
    errors: list[dict[str, Any]] = []
    seen: set[str] = {candidates[0]["sha256"]}
    frontier: list[dict[str, Any]] = [candidates[0]]
    for depth in range(1, max_depth + 1):
        next_frontier: list[dict[str, Any]] = []
        for item in frontier:
            if len(candidates) >= max_candidates:
                break
            blob = item["data"]
            for name, decoder in list(_CODEC_REGISTRY.items()):
                if len(candidates) >= max_candidates:
                    break
                try:
                    decoded = decoder(blob, max_output)
                except StreamScanError as exc:
                    errors.append({"codec": name, "chain": item["chain"] + [name],
                                   "error": str(exc)[:160], "depth": depth})
                    continue
                except Exception as exc:  # noqa: BLE001 - 单个 codec 失败不影响其他插件
                    errors.append({"codec": name, "chain": item["chain"] + [name],
                                   "error": f"{type(exc).__name__}: {exc}"[:160],
                                   "depth": depth})
                    continue
                if not decoded or len(decoded) > max_output:
                    continue
                digest = hashlib.sha256(decoded).hexdigest()
                if digest in seen:
                    continue
                seen.add(digest)
                entry = {
                    "data": decoded, "chain": item["chain"] + [name],
                    "size": len(decoded), "sha256": digest, "depth": depth,
                }
                candidates.append(entry)
                next_frontier.append(entry)
        frontier = next_frontier
        if not frontier:
            break
    if len(candidates) >= max_candidates:
        errors.append({"error": "候选对象达到上限", "max_candidates": max_candidates})
    return {"candidates": candidates, "errors": errors, "truncated": len(candidates) >= max_candidates}


def _verdict_rank(value: Any) -> int:
    return {"clean": 0, "suspicious": 1, "malicious": 2}.get(str(value or "").lower(), 0)


class StreamScanSession:
    """有界流式接收 + 插件 codec 链 + Cobra 引擎裁决。"""

    def __init__(
        self,
        engine: Any = None,
        *,
        name: str = "<stream>",
        max_buffer_bytes: int = DEFAULT_MAX_BUFFER,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT,
        max_depth: int = DEFAULT_MAX_DEPTH,
        max_candidates: int = DEFAULT_MAX_CANDIDATES,
        on_candidate: Callable[[dict[str, Any], dict[str, Any]], None] | None = None,
    ) -> None:
        self.engine = engine
        self.name = str(name or "<stream>")
        self.max_buffer_bytes = max(1024, int(max_buffer_bytes))
        self.max_output_bytes = max(1024, int(max_output_bytes))
        self.max_depth = max(1, min(8, int(max_depth)))
        self.max_candidates = max(1, min(64, int(max_candidates)))
        self.on_candidate = on_candidate
        self._buffer = bytearray()
        self._total_fed = 0
        self._truncated = False
        self._finished = False
        self._result: dict[str, Any] | None = None

    @property
    def received_bytes(self) -> int:
        return self._total_fed

    @property
    def truncated(self) -> bool:
        return self._truncated

    def feed(self, chunk: bytes | bytearray | memoryview) -> int:
        if self._finished:
            raise StreamScanError("会话已结束，不能继续 feed")
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise StreamScanError("chunk 必须为 bytes")
        data = bytes(chunk)
        self._total_fed += len(data)
        room = self.max_buffer_bytes - len(self._buffer)
        if room > 0:
            self._buffer.extend(data[:room])
        if len(data) > room:
            self._truncated = True
        return min(len(data), max(0, room))

    def finish(self) -> dict[str, Any]:
        if self._finished and self._result is not None:
            return dict(self._result)
        self._finished = True
        decoded = decode_candidates(
            bytes(self._buffer), max_depth=self.max_depth,
            max_output=self.max_output_bytes, max_candidates=self.max_candidates)
        best_verdict = "clean"
        best_score = 0.0
        best_chain: list[str] = []
        reasons: list[str] = []
        results: list[dict[str, Any]] = []
        for index, cand in enumerate(decoded["candidates"]):
            label = self.name if not cand["chain"] else \
                f"{self.name}[{'->'.join(cand['chain'])}]"
            row: dict[str, Any] = {
                "index": index, "chain": list(cand["chain"]),
                "size": cand["size"], "sha256": cand["sha256"],
            }
            if self.engine is not None:
                try:
                    analysis = self.engine.analyze(cand["data"], label)
                    verdict = str((analysis or {}).get("verdict") or "clean")
                    score = float((analysis or {}).get("score") or 0.0)
                    row.update({"label": label, "verdict": verdict, "score": score,
                                "reasons": list((analysis or {}).get("reasons") or [])[:6]})
                    if _verdict_rank(verdict) > _verdict_rank(best_verdict) or (
                            verdict == best_verdict and score > best_score):
                        best_verdict = verdict
                        best_score = score
                        best_chain = list(cand["chain"])
                        reasons = row["reasons"]
                except Exception as exc:  # noqa: BLE001 - 引擎错误不影响其他候选
                    row.update({"verdict": "error", "error": f"{type(exc).__name__}: {exc}"})
            results.append(row)
            if self.on_candidate is not None:
                try:
                    self.on_candidate(cand, row)
                except Exception:  # noqa: BLE001
                    pass
        self._result = {
            "ok": True, "name": self.name,
            "verdict": best_verdict, "score": best_score,
            "reasons": reasons, "best_chain": best_chain,
            "received_bytes": self._total_fed,
            "scanned_bytes": len(self._buffer),
            "truncated": bool(self._truncated or decoded.get("truncated")),
            "candidate_count": len(decoded["candidates"]),
            "results": results,
            "errors": decoded.get("errors") or [],
        }
        return dict(self._result)


def scan_stream(
    chunks: Iterable[bytes],
    engine: Any = None,
    *,
    name: str = "<stream>",
    max_buffer_bytes: int = DEFAULT_MAX_BUFFER,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_candidates: int = DEFAULT_MAX_CANDIDATES,
) -> dict[str, Any]:
    session = StreamScanSession(
        engine, name=name, max_buffer_bytes=max_buffer_bytes,
        max_output_bytes=max_output_bytes, max_depth=max_depth,
        max_candidates=max_candidates)
    for chunk in chunks:
        session.feed(chunk)
    return session.finish()
