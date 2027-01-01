"""在独立子进程里跑 Enzyme / VM 解包：unicorn 原生崩溃只损失这一条样本的拆解结果。

背景：2026-11-21 扫 Live-Malware-DB 新样本时，`uc.mem_map` 在少数畸形 PE 上直接
access violation（0xC0000409 / 0xC0000005），把整个扫描进程带崩。Enzyme 的通用层和
VM 层都跑 unicorn，无法用 try/except 捕获，只能像 Receptor 一样放进子进程。

父进程只通过 Pipe 收 JSON（候选载荷 base64），不共享内存、不 import unicorn。
"""
from __future__ import annotations

import base64
import hashlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any


def _candidates(items: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in items or []:
        try:
            blob = bytes(item.data)
        except Exception:
            continue
        if not blob:
            continue
        out.append(
            {
                "kind": str(getattr(item, "kind", "") or ""),
                "truncated": bool(getattr(item, "truncated", False)),
                "note": str(getattr(item, "note", "") or ""),
                "data": base64.b64encode(blob).decode("ascii"),
            }
        )
    return out


def _engine_score(result: Any, name: str):
    value = (getattr(result, "engines", {}) or {}).get(name)
    if value is None:
        return None
    try:
        return round(float(value), 6)
    except (TypeError, ValueError):
        return None


def _read_model_window(path: Path, size: int, max_input_bytes: int) -> bytes:
    """读取足以还原 CNN 首尾采样的字节窗口。

    ``encode_bytes`` 对超过 ``max_input_bytes`` 的输入只取「首一半 + 尾一半」。
    因此大文件无需整文件读入：读首尾各 ``max(max_input_bytes, 256KB)`` 即可得到
    与整文件完全相同的模型输入，避免几百 MB 的安装包条目把内存打爆。
    """
    window = max(256 * 1024, int(max_input_bytes))
    if size <= 0:
        return b""
    try:
        with path.open("rb") as handle:
            if size <= window * 2:
                return handle.read()
            head = handle.read(window)
            handle.seek(max(0, size - window))
            tail = handle.read(window)
            return head + tail
    except OSError:
        return b""


def _model_scores_for_entries(entries: list[tuple[int, Any]], results: list[Any],
                              engine: Any, options: dict[str, Any]) -> int:
    """把非 PE 条目按批喂给字节 CNN；返回尝试喂模型的条目数。

    安装包里的文本、配置、图片、压缩包本身不参与 PE 树模型，但用户要求
    「安装包内文件全喂模型」——这里用与 PE 完全相同的 MalConv 权重做批量前向。
    非 PE 的模型分只作为证据（``cnn``/``model_fed``），不会仅凭该分直接判恶意，
    避免把正常文档误报成威胁。
    """
    if not entries or not bool(options.get("installer_all_files_model", True)):
        return 0
    if getattr(engine, "cnn", None) is None:
        try:
            engine._load_cnn()  # 与主扫描共用惰性加载路径
        except Exception:  # noqa: BLE001 - 模型缺失时继续返回静态检查结果
            pass
    cnn = getattr(engine, "cnn", None)
    if cnn is None:
        for index, _item in entries:
            if results[index] is not None:
                results[index]["model_fed"] = False
                results[index]["model_error"] = "CNN 未加载"
        return 0
    try:
        import numpy as np

        from dreamav.models.cnn import encode_bytes
    except Exception:  # noqa: BLE001
        return 0
    cfg = getattr(cnn, "cfg", {}) or {}
    max_input = int(cfg.get("max_input_bytes", 131072) or 131072)
    stride = int(cfg.get("stride", 32) or 32)
    batch_size = max(1, min(64, int(options.get("installer_model_batch", 32) or 32)))
    dedupe = bool(options.get("installer_inner_dedupe", False))
    seen_scores: dict[str, float] = {}
    fed = 0

    for start in range(0, len(entries), batch_size):
        batch = entries[start:start + batch_size]
        vectors = []
        pending: list[tuple[int, Any, str]] = []
        for index, item in batch:
            current = results[index]
            if current is None:
                continue
            size = int(getattr(item, "size", 0) or 0)
            try:
                digest = ""
                if dedupe:
                    digest = hashlib.sha256(item.path.read_bytes()).hexdigest()
                    if digest in seen_scores:
                        current.update(cnn=round(seen_scores[digest], 6),
                                       model_fed=True, model_deduped=True)
                        fed += 1
                        continue
                blob = _read_model_window(item.path, size, max_input)
                if not blob:
                    current["model_error"] = "读取失败"
                    continue
                vectors.append(encode_bytes(blob, max_input, stride))
                pending.append((index, item, digest))
            except Exception as exc:  # noqa: BLE001 - 单条失败不影响整批
                current["model_error"] = f"{type(exc).__name__}: {exc}"
        if not vectors:
            continue
        try:
            matrix = np.stack(vectors)
            scores = cnn.predict_encoded(matrix)
            score_list = [float(value) for value in np.asarray(scores).ravel()]
        except Exception as exc:  # noqa: BLE001 - 批推理失败则退回逐条接口
            for index, item, _digest in pending:
                try:
                    blob = _read_model_window(
                        item.path, int(getattr(item, "size", 0) or 0), max_input)
                    score = float(cnn.predict_bytes(blob))
                except Exception as one_exc:  # noqa: BLE001
                    if results[index] is not None:
                        results[index]["model_error"] = (
                            f"{type(exc).__name__}: {exc}; 单条 {type(one_exc).__name__}: {one_exc}")
                    continue
                if results[index] is not None:
                    results[index].update(cnn=round(score, 6), model_fed=True,
                                          score=round(score, 6))
                fed += 1
            continue
        for (index, _item, digest), score in zip(pending, score_list):
            if results[index] is None:
                continue
            results[index].update(cnn=round(score, 6), model_fed=True,
                                  model_score=round(score, 6),
                                  model_review=bool(score >= 0.75))
            if results[index].get("kind") == "data":
                # 非 PE 的字节模型分只作证据：低分保持 clean，高分标 review 字段，
                # 不直接凭 CNN 给普通文档下恶意结论。
                results[index]["score"] = 0.0
            if dedupe and digest:
                seen_scores[digest] = score
            fed += 1
    return fed


_SCRIPT_READ_CAP = 32 * 1024 * 1024


def _read_script_entry(path: Path, size: int, detected: str, name: str) -> bytes:
    """脚本静态检查只读必要窗口，避免安装包里的视频/镜像把内存打爆。"""
    cap = _SCRIPT_READ_CAP if detected in ("script", "text") else 8 * 1024 * 1024
    try:
        with path.open("rb") as handle:
            return handle.read(min(max(0, size), cap))
    except OSError:
        return b""


def _score_non_pe_entry(index: int, item: Any, options: dict[str, Any],
                        engine: Any) -> dict[str, Any] | None:
    """非 PE 条目：脚本走静态检查，其余登记为数据；模型分由批处理统一补。"""
    from dreamav.scan.pyscan import scan_script_blob

    detected = str(getattr(item, "detected_type", "") or "")
    size = int(getattr(item, "size", 0) or 0)
    name = str(item.name)
    if bool(options.get("installer_script_scan", True)):
        # 不只按扩展名：无扩展名的 PYZ/pyc 也要靠内容嗅探识别（旧行为）。
        try:
            blob = _read_script_entry(item.path, size, detected, name)
            scan = scan_script_blob(blob, name)
        except Exception as exc:  # noqa: BLE001
            return {"name": name, "size": size, "kind": "script",
                    "verdict": "error", "score": 0.0,
                    "error": f"{type(exc).__name__}: {exc}"}
        if scan.attempted:
            return {
                "name": name, "size": size, "kind": "script",
                "entry_type": detected,
                "verdict": scan.verdict, "score": round(float(scan.score), 6),
                "protected": bool(scan.protected),
                "high_strings": list(scan.high_strings[:8]),
                "high_modules": list(scan.high_modules[:8]),
                "modules_seen": scan.modules_seen,
            }
    if not bool(options.get("installer_all_files_model", True)):
        return None
    # 文本/图片/压缩包等：保留类型和大小，模型分后面批量补上。
    return {"name": name, "size": size, "kind": "data",
            "entry_type": detected or "binary",
            "verdict": "clean", "score": 0.0}


def _score_inner_entries(files: Any, options: dict[str, Any]) -> list[dict[str, Any]]:
    """对安装包解出的每个文件跑模型（PE 树+CNN，非 PE 批量 CNN），逐文件返回。

    只算模型/静态脚本检查，不跑 YARA/启发式/递归拆解：这是「把拆出来的文件
    全给模型看」的成本前提。PE 用线程池并行；非 PE 用批处理 CNN，避免几千个
    小文件逐条调用推理的启动开销。
    """
    from dreamav.config import load_config
    from dreamav.scan.engine import ScanEngine

    cfg = load_config()
    # 内层判定必须和父引擎同一套口径：模型文件、阈值、融合权重、YARA 策略都要
    # 从父进程透传，否则会出现「外层用 aux 树判恶意、内层用主树判安全」的撕裂。
    for key, value in (options.get("engine_config") or {}).items():
        try:
            cfg.set(str(key), value)
        except Exception:  # noqa: BLE001
            continue
    if not bool(options.get("installer_inner_use_aux", False)):
        # aux 树对安装包内层正常程序误报率高（实测 197 个白内层 PE 里 6 个被
        # 打到 0.88~1.00）；内层只用生产主树 + CNN + kNN/开集，外层照常保留 aux。
        try:
            cfg.set("models.tree_aux", "")
            cfg.set("models.tree_aux_meta", "")
        except Exception:  # noqa: BLE001
            pass
    try:
        cfg.set("cache.enabled", False)
    except Exception:  # noqa: BLE001
        pass
    selection = options.get("engine_selection")
    if not selection:
        # 内层「给模型看」的口径：模型（树+CNN）+ kNN + 开集 + modern 确定性证据。
        # 不把 YARA 作为内层裁决：规则库里有大量「打包文本里出现 README.txt」这类
        # 泛规则，它会把白安装包里的普通文档判成可疑（实测翻书阅读器.exe 0.35）。
        # 外层自身的 YARA 仍然照常生效。
        selection = ["tree", "cnn", "knn", "openset", "modern"]
    engine = ScanEngine(
        cfg,
        engines=selection,
        use_tree=True,
        use_cnn=True,
        use_yara=False,
        use_hashes=False,
        use_enzyme=False,
        use_vision=False,
    )
    max_bytes = int(options.get("installer_model_scan_max_bytes", 0) or 0)
    all_files_model = bool(options.get("installer_all_files_model", True))
    dedupe = bool(options.get("installer_inner_dedupe", False))
    try:
        workers = max(1, min(16, int(options.get("installer_inner_workers", 1) or 1)))
    except (TypeError, ValueError):
        workers = 1
    if dedupe:
        # PE 去重需要“先登记再扫描”的顺序；默认关闭（全量喂模型），开启时单线程。
        workers = 1
    seen: dict[str, dict[str, Any]] = {}
    seen_lock = threading.Lock()

    def score_pe(item: Any) -> dict[str, Any] | None:
        size = int(getattr(item, "size", 0) or 0)
        name = str(item.name)
        if max_bytes and size > max_bytes:
            return {"name": name, "size": size, "kind": "pe",
                    "verdict": "skipped", "score": 0.0, "skipped": "too_big"}
        started = time.time()
        try:
            blob = item.path.read_bytes()
            digest = hashlib.sha256(blob).hexdigest() if dedupe else ""
            if dedupe:
                with seen_lock:
                    duplicated = seen.get(digest)
                if duplicated is not None:
                    cached = dict(duplicated)
                    cached.update(name=name, size=size, deduped=True)
                    return cached
            result = engine.scan_bytes(blob, label=name)
            pe_result = {
                "name": name, "size": size, "kind": "pe",
                "verdict": result.verdict.value,
                "score": round(float(result.score), 6),
                "tree": _engine_score(result, "tree"),
                "cnn": _engine_score(result, "cnn"),
                # PE 已完整进入树/CNN 融合；CNN 可能因“树高度确信”被短路，
                # 这是引擎的提速策略，不代表文件没被模型看过。
                "model_fed": True,
                "ms": int((time.time() - started) * 1000),
            }
            if dedupe:
                with seen_lock:
                    seen[digest] = pe_result
            return pe_result
        except Exception as exc:  # noqa: BLE001 - 单文件失败不影响整包
            return {"name": name, "size": size, "kind": "pe",
                    "verdict": "error", "score": 0.0,
                    "error": f"{type(exc).__name__}: {exc}"}

    items = list(files or [])
    results: list[dict[str, Any] | None] = [None] * len(items)
    pe_jobs = [(index, item) for index, item in enumerate(items)
               if str(getattr(item, "detected_type", "") or "") == "pe"]
    nonpe_jobs = [(index, item) for index, item in enumerate(items)
                  if str(getattr(item, "detected_type", "") or "") != "pe"]

    if pe_jobs:
        if workers <= 1 or len(pe_jobs) <= 1:
            for index, item in pe_jobs:
                results[index] = score_pe(item)
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(score_pe, item): index for index, item in pe_jobs}
                for future, index in futures.items():
                    try:
                        results[index] = future.result()
                    except Exception as exc:  # noqa: BLE001
                        results[index] = {
                            "name": str(getattr(items[index], "name", "")),
                            "size": int(getattr(items[index], "size", 0) or 0),
                            "kind": "pe", "verdict": "error", "score": 0.0,
                            "error": f"{type(exc).__name__}: {exc}",
                        }

    for index, item in nonpe_jobs:
        results[index] = _score_non_pe_entry(index, item, options, engine)
    _model_scores_for_entries(nonpe_jobs, results, engine, options) if all_files_model else 0

    return [result for result in results if result]


def _installer_report(info: dict[str, Any], fmt: Any, inner: list[dict[str, Any]],
                      skipped_scan: int = 0) -> dict[str, Any]:
    """把安装包解包结果整理成引擎认识的 enzyme report 形状。"""
    files_on_disk = int(info.get("files_on_disk") or 0)
    pe_total = int(info.get("pe_entries") or 0)
    entry_list = list(info.get("entry_list") or [])
    pe_items = [item for item in inner if str(item.get("kind") or "pe") == "pe"]
    script_items = [item for item in inner if str(item.get("kind")) == "script"]
    data_items = [item for item in inner if str(item.get("kind")) == "data"]
    model_items = [item for item in inner if item.get("model_fed")]
    script_flagged = sum(
        1 for item in script_items if str(item.get("verdict")) in ("malicious", "suspicious"))
    protected = sum(1 for item in script_items if item.get("protected"))
    failed = bool(info.get("failed"))
    partial = bool(info.get("partial"))
    if failed:
        # 失败必须这么说：不能写成「解出 0 个文件」，那会被读成「包里本来没东西」
        notes = [f"安装包 {fmt.label}：解包失败（{info.get('reason') or '未知原因'}）"]
    else:
        action = "部分解包" if partial else "解出"
        notes = [f"安装包 {fmt.label}：{action} {files_on_disk} 个文件（PE {pe_total} 个）；"
                 f"逐文件喂模型 {len(model_items)} 个"
                 f"（PE {len(pe_items)}、脚本 {len(script_items)}、数据/文本 {len(data_items)}）"]
        if partial and info.get("reason"):
            notes.append(f"部分解包原因：{info['reason']}")
    if skipped_scan:
        notes.append(f"按条目预算只扫描前 {len(pe_items) + len(script_items) + len(data_items)} 个候选，"
                     f"其余 {skipped_scan} 个仅登记路径")
    return {
        "attempted": True,
        "failed": bool(info.get("failed")),
        "partial": bool(info.get("partial")),
        "reason": info.get("reason") or "",
        "tool": info.get("tool") or "",
        "entries": int(info.get("entries") or 0),
        "files_on_disk": files_on_disk,
        "installer_pe_total": pe_total,
        "installer_scored": len(pe_items),
        "installers": [{
            "format": fmt.key,
            "label": fmt.label,
            "evidence": fmt.evidence,
            "attempted": True,
            "failed": bool(info.get("failed")),
            "partial": bool(info.get("partial")),
            "reason": info.get("reason") or "",
            "tool": info.get("tool") or "",
            "entries": int(info.get("entries") or files_on_disk),
            "pe_entries": pe_total,
            "total_bytes": int(info.get("total_bytes") or 0),
            "skipped": int(info.get("skipped") or 0),
            "elapsed_ms": int(info.get("elapsed_ms") or 0),
            "entry_list": entry_list[:500],
            "entry_list_total": int(info.get("entries") or len(entry_list)),
            "model_scan_skipped": skipped_scan,
        }],
        "candidates": [],
        "notes": notes,
        "budget_truncated": list(info.get("notes") or [])[:24],
        "installer_scan": {
            "pe_total": pe_total,
            "scored": len(pe_items),
            "script_scanned": len(script_items),
            "script_flagged": script_flagged,
            "script_protected": protected,
            "data_scanned": len(data_items),
            "model_fed": len(model_items),
            "model_errors": sum(1 for item in inner if item.get("model_error")),
            "entry_total": files_on_disk,
        },
    }


def _run_installer_scan(data: bytes, options: dict[str, Any]):
    """安装包完整扫描：解包到磁盘 → 逐个内层 PE 喂模型 → 清理临时目录。"""
    from .installer import (
        cleanup_installer_workdir,
        detect_installer,
        unpack_installer_bytes_tree,
    )

    filename = options.get("filename") or None
    fmt = detect_installer(data, filename)
    if fmt is None:
        return None
    report, files = unpack_installer_bytes_tree(
        data,
        suffix=".msi" if fmt.key == "msi" else ".exe",
        max_entries=int(options.get("installer_max_entries", 0) or 0),
        max_total_bytes=int(options.get("installer_max_bytes", 0) or 0),
        timeout=float(options.get("installer_timeout_seconds", 120.0) or 120.0),
        temp_dir=options.get("temp_dir") or None,
        allow_msiexec=bool(options.get("installer_allow_msiexec", True)),
        filename=filename,
    )
    info = report.to_dict(entry_list_limit=500)
    inner: list[dict[str, Any]] = []
    max_scan = int(options.get("installer_scan_candidates", 0) or 0)
    scan_files = files[:max_scan] if max_scan else files
    skipped_scan = max(0, len(files) - len(scan_files))
    try:
        inner = _score_inner_entries(scan_files, options)
    finally:
        cleanup_installer_workdir(report)
    info["notes"] = []
    return _installer_report(info, fmt, inner, skipped_scan), inner


def _run_enzyme(data: bytes, options: dict[str, Any]):
    # 安装包走「完整拆包 + 全量喂模型」路径；其它壳（UPX/通用模拟/容器）保持原逻辑。
    if bool(options.get("installer_model_scan", True)):
        try:
            installer = _run_installer_scan(data, options)
        except Exception:  # noqa: BLE001 - 安装包路径异常退回普通拆解
            installer = None
        if installer is not None:
            report, inner = installer
            return report, [], inner

    from .enzyme import EnzymeEngine

    engine = EnzymeEngine(
        upx_path=options.get("upx") or None,
        max_depth=int(options.get("max_depth", 2)),
        max_candidates=int(options.get("max_candidates", 4)),
        temp_dir=options.get("temp_dir") or None,
        timeout_seconds=float(options.get("timeout_seconds", 60.0)),
        enable_installers=bool(options.get("enable_installers", True)),
        installer_timeout_seconds=float(options.get("installer_timeout_seconds", 120.0)),
        installer_max_entries=int(options.get("installer_max_entries", 0)),
        installer_max_bytes=int(options.get("installer_max_bytes", 0)),
        installer_scan_candidates=int(options.get("installer_scan_candidates", 0)),
        installer_candidate_max_bytes=int(options.get("installer_candidate_max_bytes", 0)),
        installer_candidate_total_bytes=int(options.get("installer_candidate_total_bytes", 0)),
        installer_allow_msiexec=bool(options.get("installer_allow_msiexec", True)),
        enable_generic=bool(options.get("enable_generic", True)),
        generic_max_seconds=float(options.get("generic_max_seconds", 1.5)),
        enable_extra=bool(options.get("enable_extra", True)),
        extra_max_seconds=float(options.get("extra_max_seconds", 2.0)),
    )
    report = engine.unpack(
        data,
        hint=options.get("hint") or None,
        truncated=bool(options.get("truncated", False)),
        filename=options.get("filename") or None,
        allow_generic=bool(options.get("allow_generic", True)),
    )
    return report.to_dict(), _candidates(report.candidates), []


def _run_vm(data: bytes, options: dict[str, Any]):
    from .vmunpack import vm_unpack_detailed

    result = vm_unpack_detailed(
        data,
        hint=options.get("hint") or None,
        budget={"max_seconds": float(options.get("seconds", 2.0))},
        name=options.get("filename") or "sample.exe",
    )
    report = result.to_dict() if hasattr(result, "to_dict") else {}
    return report, _candidates(getattr(result, "candidates", []) or [])


def _execute_path(path: str, options: dict[str, Any]) -> dict[str, Any]:
    """执行一次拆解并返回可 JSON/pickle 的结果；异常也转成 error payload。"""
    try:
        data = Path(path).read_bytes()
        mode = options.get("mode", "enzyme")
        if mode == "vm":
            report, candidates = _run_vm(data, options)
            inner_scan: list[dict[str, Any]] = []
        else:
            report, candidates, inner_scan = _run_enzyme(data, options)
        return {"error": None, "report": report, "candidates": candidates,
                "inner_scan": inner_scan}
    except BaseException as exc:  # noqa: BLE001 - 子进程不能把异常吞成崩溃
        return {"error": f"{type(exc).__name__}: {exc}", "report": {},
                "candidates": [], "inner_scan": []}


def run_worker(path: str, options: dict[str, Any], conn: Any) -> None:
    """一次性 worker（兼容旧路径/崩溃隔离回退）。"""
    try:
        conn.send(_execute_path(path, options))
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _warm_worker_modules() -> None:
    """预热拆解子进程：提前导入 Enzyme/VM/安装包识别会用到的重模块。"""
    from .enzyme import EnzymeEngine  # noqa: F401
    from .installer import detect_installer  # noqa: F401
    from .vmunpack import vm_unpack_detailed  # noqa: F401


def run_worker_loop(conn: Any) -> None:
    """常驻 worker：同一进程连续处理多个文件，省去每次 spawn/import 成本。

    协议：父进程发 ``{"path": ..., "options": {...}}``，子进程回一个 payload；
    发 ``{"warmup": True}`` 时仅完成模块预热并回 ``{"ready": True}``；
    收到 ``None`` 或管道断开时退出。单个样本崩溃会作为 error payload 返回，
    只有原生崩溃才会结束本进程（父进程会重启）。
    """
    while True:
        try:
            request = conn.recv()
        except (EOFError, OSError):
            break
        except Exception:  # noqa: BLE001 - 坏消息不应杀死常驻进程
            break
        if request is None:
            break
        try:
            if isinstance(request, dict) and request.get("warmup"):
                import os

                _warm_worker_modules()
                conn.send({"ready": True, "pid": os.getpid()})
                continue
            path = str(request.get("path") or "")
            options = dict(request.get("options") or {})
            payload = _execute_path(path, options)
            conn.send(payload)
        except (BrokenPipeError, EOFError, OSError):
            break
        except Exception as exc:  # noqa: BLE001
            try:
                conn.send({"error": f"{type(exc).__name__}: {exc}", "report": {},
                           "candidates": [], "inner_scan": []})
            except Exception:
                break
    try:
        conn.close()
    except Exception:
        pass
