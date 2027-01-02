"""命令行接口。

与外部系统（如 SandboxCatch）对接的约定：
- ``dreamav scan <file> --json -``  纯 JSON 数组写 stdout，日志一律写 stderr；
- 退出码：0=扫描完成（含未检出）、3=发现恶意、4=发现可疑、1=内部错误。

这样调用方不需要解析人类可读文本。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from .. import __version__
from ..config import (
    DATA_DIR,
    MODELS_DIR,
    PROJECT_ROOT,
    REPORTS_DIR,
    ensure_dirs,
    load_config,
)
from ..data.corpus import build_manifest, load_manifest, summarize
from ..scan.quarantine import Quarantine
from ..scan.verdict import ScanResult, Verdict

# ScanEngine 不在模块顶层导入：它会把 lightgbm / YARA / numpy 特征栈一起拉起来
# （源码实测 `--version` 因此多付约 2.3s，发布包也多约 0.6~0.9s）。只有真的要扫描/
# 看状态、监控子目录的命令才需要引擎，`--version`、`log`、`quarantine list` 不该等它。

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_MALICIOUS = 3
EXIT_SUSPICIOUS = 4


_FALLBACK_STDERR = None


def _setup_stdout() -> None:
    """Windows 控制台默认 GBK，中文会乱码；统一切到 UTF-8。"""
    for stream in (sys.stdout, sys.stderr):
        if stream is None or getattr(stream, "closed", False):
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass


def _fallback_stderr():
    """Return a writable sink used when the inherited stderr is missing/broken."""
    global _FALLBACK_STDERR
    stream = _FALLBACK_STDERR
    if stream is None or getattr(stream, "closed", False):
        stream = open(os.devnull, "w", encoding="utf-8", errors="replace")
        _FALLBACK_STDERR = stream
    return stream


def _log(msg: str) -> None:
    """Best-effort stderr logging.

    Windowed/frozen builds or callers that close the inherited pipe can leave
    ``sys.stderr`` pointing at an invalid handle; ``print(..., file=sys.stderr)``
    then raises ``OSError: [Errno 22] Invalid argument`` and turns a normal
    "path not found" message into a crash (and the exception handler crashes
    again while trying to log the error).  Never let diagnostics writing kill
    the CLI; switch to a devnull sink after the first failure.
    """
    stream = sys.stderr
    try:
        if stream is None or getattr(stream, "closed", False):
            raise OSError("stderr is unavailable")
        stream.write(f"{msg}\n")
        stream.flush()
    except (OSError, ValueError, AttributeError, TypeError):
        try:
            sys.stderr = _fallback_stderr()
        except Exception:
            pass


# ------------------------------------------------------------------ scan
def cmd_scan(args: argparse.Namespace) -> int:
    if getattr(args, "list_engines", False):
        from ..engines import AVAILABLE_ENGINES, default_engine_keys

        defaults = set(default_engine_keys())
        _log("可开关引擎（--engines tree,cnn,...；-name 排除；all 全开）：")
        for item in AVAILABLE_ENGINES:
            mark = "默认开" if item["key"] in defaults else "默认关"
            print(f"  {item['key']:10s} {item['display']:20s} [{mark}] {item['note']}")
        return EXIT_OK
# 报告生成器依赖 matplotlib；只做扫描判定时不需要它（发布包不带 matplotlib），
# 所以延迟到真的要写 HTML 报告时再导入。

    json_target = getattr(args, "json_target", None)
    json_stdout = json_target == "-"
# --json-out FILE 与 --json FILE 是同一落盘出口；旧代码只接了后者，
# 导致 --json-out 静默不写文件（2026-11-21 文件夹扫描 QA 踩到）。
    json_file: str | None = None if json_stdout else (getattr(args, "json_out", None) or json_target)

    config = load_config(args.config)
    if getattr(args, "deep", False):
# 深度扫描：启用 Bitremal 多模态视觉分支（单文件约 +0.3~0.6 s）。
# 但留出家族实测检出 93.42% / 94.41%）。
        weight = float(config.get("vision.deep_weight", 0.25))
        config.set("fusion.vision_weight", weight)
        _log(f"[深度扫描] 视觉分支权重 {weight}（速度会明显变慢）")
    from ..scan.engine import ScanEngine

    engine = ScanEngine(
        config,
        engines=getattr(args, "engines", None),
        use_tree=not args.no_tree,
        use_cnn=not args.no_cnn,
        use_yara=not args.no_yara,
        use_hashes=not args.no_hashes,
    )
    if not args.quiet:
        for note in engine.load_notes:
            _log(f"[引擎] {note}")

    # --recursive 只是「显式声明」：默认递归（config scan.recursive=true），
# 不传时把 None 交给引擎按配置决定。旧实现不传就传 False，导致
# `dreamav scan <父目录>` 只扫顶层、子目录里的样本全部漏扫（2026-11-21 修）。
    recursive = True if args.recursive else None
    started = time.time()
    targets: list[Path] = []
    directories: list[Path] = []
    seen_target_keys: set[str] = set()

    def add_target_path(p: Path) -> None:
        if p.is_dir():
            directories.append(p)
            entries = engine.walk(p, recursive=recursive)
        else:
            entries = [p]
        for entry in entries:
            key = os.path.normcase(os.path.abspath(str(entry)))
            if key in seen_target_keys:
                continue
            seen_target_keys.add(key)
            targets.append(entry)

    for raw in args.paths:
        p = Path(raw)
        if not p.exists():
            _log(f"[跳过] 路径不存在: {p}")
            continue
        add_target_path(p)

    category_ids: list[str] = []
    for raw in (getattr(args, "category", None) or []):
        for part in str(raw).split(","):
            cid = part.strip()
            if cid and cid not in category_ids:
                category_ids.append(cid)
    live_report: dict[str, Any] | None = None
    if category_ids:
        from ..scan.categories import category_meta
        from ..scan.categories import resolve as resolve_category

        known = {str(item.get("id")) for item in category_meta()}
        unknown = [cid for cid in category_ids if cid not in known]
        if unknown:
            _log(f"[错误] 未知的扫描项目: {', '.join(unknown)}")
            _log(f"  可选项目: {', '.join(sorted(known))}")
            return EXIT_ERROR
        for cid in category_ids:
            if cid == "boot":
                continue
            try:
                info = resolve_category(cid, force=True)
            except Exception as exc:  # noqa: BLE001
                _log(f"[警告] 扫描项目 {cid} 解析失败: {exc}")
                continue
            if not info.get("ok") or not info.get("available"):
                _log(f"[警告] 扫描项目 {cid} 暂不可用: {info.get('reason') or '未知原因'}")
                continue
            for raw_path in info.get("paths") or []:
                p = Path(raw_path)
                if p.exists():
                    add_target_path(p)

    if not targets and not category_ids:
        _log("[错误] 没有可扫描的文件")
        for directory in directories:
            _log(f"  提示：{directory} 下没有可扫描的文件（超大文件/符号链接会被跳过）")
        return EXIT_ERROR

    processes = int(getattr(args, "processes", 0) or 0)
    if not args.quiet and targets:
        mode = f"{processes} 进程" if processes > 1 else f"{config.workers} 线程"
        _log(f"[扫描] {len(targets)} 个文件，{mode}")

    results: list[ScanResult] = []
    live_scanned_total = 0

    if targets:
        if processes > 1 and len(targets) >= 32:
# 多进程：Python 的特征提取全程持有 GIL，线程没有收益，必须用进程。
            from ..config import PROJECT_ROOT
            from ..scan.parallel import scan_files_parallel

            def _on_chunk(chunk: list[ScanResult]) -> None:
                if args.quiet or json_stdout:
                    return
                for item in chunk:
                    if item.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                        print(item.brief(), flush=True)
                        for reason in item.reasons[:4]:
                            print(f"           · {reason}", flush=True)

            results = scan_files_parallel(
                [str(p) for p in targets],
                project_root=str(PROJECT_ROOT),
                processes=processes,
                options={"cnn": not args.no_cnn, "yara": not args.no_yara,
                         "enzyme": not getattr(args, "no_enzyme", False), "tree": not args.no_tree,
                         "hashes": not args.no_hashes,
                         "engines": getattr(args, "engines", None)},
                on_chunk=_on_chunk,
            )
        else:
            last_print = 0.0
            for result in engine.scan_paths(targets, workers=args.workers):
                results.append(result)
                if not args.quiet and not json_stdout:
                    now = time.time()
                    if now - last_print > 0.2 or result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                        last_print = now
                        if result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                            print(result.brief(), flush=True)
                            for reason in result.reasons[:4]:
                                print(f"           · {reason}", flush=True)

# 缓存落盘：多进程 worker 只读，由父进程统一写入并 flush（避免 N 个进程
# 互相覆盖同一个缓存文件）。单进程直接 flush。
    if engine.verdict_cache is not None:
        if processes > 1 and len(targets) >= 32:
            for _r in results:
                try:
                    engine.verdict_cache.put(_r)
                except Exception:
                    pass
        engine.flush_cache()

    if category_ids:
        from ..scan.live_scan import run_live_audits

        live_report = run_live_audits(category_ids, deep=True, limit=500)
        live_results = list(live_report.get("results") or [])
        live_scanned_total = sum(
            int(summary.get("scanned") or 0)
            for summary in (live_report.get("categories") or {}).values()
            if isinstance(summary, dict)
        )
        if live_results:
            if not args.quiet and not json_stdout:
                print("\n[系统巡检] 只读语义检查命中：", flush=True)
                for item in live_results:
                    print(item.brief(), flush=True)
                    for reason in item.reasons[:4]:
                        print(f"           · {reason}", flush=True)
            results.extend(live_results)
        if not args.quiet and not json_stdout:
            for cid, summary in (live_report.get("categories") or {}).items():
                if isinstance(summary, dict):
                    print(f"  · {cid}: {summary.get('note', '')}", flush=True)
    elapsed = time.time() - started

    # 可选：自动隔离
    if args.quarantine:
        q = Quarantine()
        count = 0
        for r in results:
            if r.verdict is Verdict.MALICIOUS and Path(r.path).is_file():
                try:
                    q.add(r.path, r.sha256, r.verdict.value, r.score, r.reasons)
                    count += 1
                except OSError as exc:
                    _log(f"[隔离失败] {r.path}: {exc}")
        if count:
            _log(f"[隔离] 已隔离 {count} 个文件 -> {q.root}")

    if json_stdout:
        payload = [r.to_dict() for r in results]
        print(json.dumps(payload, ensure_ascii=False, indent=2 if args.pretty else None), flush=True)
    elif not args.quiet:
        counts = {v: sum(1 for r in results if r.verdict is v) for v in Verdict}
        unit = "个对象" if category_ids else "个文件"
        rate_unit = "对象/秒" if category_ids else "文件/秒"
        total_objects = len(results) + (live_scanned_total if category_ids else 0)
        print()
        if category_ids:
            print(f"[系统检查项] 只读语义巡检覆盖 {live_scanned_total} 项")
        print(f"扫描完成：{total_objects} {unit}，耗时 {elapsed:.1f}s "
              f"({total_objects / max(0.001, elapsed):.1f} {rate_unit})")
        print(f"  恶意 {counts[Verdict.MALICIOUS]}  可疑 {counts[Verdict.SUSPICIOUS]}  "
              f"安全 {counts[Verdict.CLEAN]}  错误 {counts[Verdict.ERROR]}")

    if json_file:
        Path(json_file).write_text(
            json.dumps([r.to_dict() for r in results], ensure_ascii=False, indent=2), encoding="utf-8"
        )
        _log(f"[输出] JSON -> {json_file}")

    if args.html:
        from ..report.builder import build_scan_report

        html_path, json_path = build_scan_report(
            results, engine.describe(), out_dir=Path(args.html),
            include_clean=bool(getattr(args, "html_all", False)),
        )
        print(f"报告: {html_path}")
        print(f"原始: {json_path}")

    if args.fail_on_malicious:
        if any(r.verdict is Verdict.MALICIOUS for r in results):
            return EXIT_MALICIOUS
        if any(r.verdict is Verdict.SUSPICIOUS for r in results):
            return EXIT_SUSPICIOUS
    return EXIT_OK


# ------------------------------------------------------------------ dataset
def cmd_dataset_build(args: argparse.Namespace) -> int:
    ensure_dirs()
    benign = [Path(p) for p in args.benign] if args.benign else [
        Path(r"C:\Windows\System32"),
        Path(r"C:\Windows\SysWOW64"),
        Path(r"C:\Program Files"),
        Path(r"C:\Program Files (x86)"),
    ]
    samples = build_manifest(
        benign_roots=benign,
        malware_zip_dir=(
            [Path(args.malware)]
            if args.malware
            else [DATA_DIR / "raw" / "malware", DATA_DIR / "raw" / "thezoo"]
        ),
        out_path=Path(args.out) if args.out else None,
        max_benign=args.max_benign,
        max_malware=args.max_malware,
    )
    print(json.dumps(summarize(samples), ensure_ascii=False, indent=2))
    return EXIT_OK


# ------------------------------------------------------------------ train
def cmd_train(args: argparse.Namespace) -> int:
    from ..pipeline import load_bundle, save_training_report, train_tree_pipeline
    from ..report.builder import build_train_report

    ensure_dirs()
    manifest = Path(args.manifest) if args.manifest else None
    samples = load_manifest(manifest)
    print(f"[数据] 清单 {len(samples)} 条: {summarize(samples)}")
    bundle = load_bundle(samples, force_features=args.force_features)

    result = train_tree_pipeline(
        bundle,
        test_ratio=args.test_ratio,
        params=None,
        num_boost_round=args.rounds,
        run_cv=args.cv,
        cv_folds=args.cv_folds,
    )
    report_json = save_training_report(result)
    print(f"[报告] {report_json}")
    html_path = build_train_report(result)
    print(f"[报告] {html_path}")

    if args.with_cnn:
        from ..pipeline import train_cnn_pipeline

        cnn_result = train_cnn_pipeline(
            bundle,
            test_ratio=args.test_ratio,
            epochs=args.cnn_epochs,
            batch_size=args.cnn_batch,
        )
        print(json.dumps(cnn_result, ensure_ascii=False, indent=2))
        save_training_report(cnn_result, REPORTS_DIR / "train_report_cnn.json")

    return EXIT_OK


# ------------------------------------------------------------------ eval
def cmd_eval(args: argparse.Namespace) -> int:
    npz = MODELS_DIR / "tree_test_scores.npz"
    if not npz.exists():
        _log("[错误] 没有找到评估数据，请先运行 train")
        return EXIT_ERROR
    import numpy as np

    from ..models.metrics import evaluate

    arr = np.load(npz, allow_pickle=False)
    y, scores = arr["y_test"], arr["scores"]
    thr = float(arr["threshold"][0]) if "threshold" in arr else 0.5
    summary = evaluate(y, scores, thr)
    print(summary.pretty())

    meta_path = Path(args.meta) if args.meta else load_config().tree_meta_path
    if meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        print(f"\n模型元数据: {meta_path}")
        print(f"  训练于 {meta.get('created_at')} · {meta.get('num_trees')} 棵树 · 特征集 {meta.get('feature_set')}")

    if args.html:
        from ..report.builder import build_html

        train_json = REPORTS_DIR / "train_report.json"
        train_result = json.loads(train_json.read_text(encoding="utf-8")) if train_json.exists() else None
        out = Path(args.html) / "eval_report.html"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(build_html("DreamAV 评估报告", train_result=train_result), encoding="utf-8")
        print(f"报告: {out}")
    return EXIT_OK


# ------------------------------------------------------------------ r0
def cmd_r0(args: argparse.Namespace) -> int:
    """R0 可选内核驱动的用户态控制入口；没有设备时如实返回未安装。"""
    from ..guard.rules import RuleSet
    from ..r0 import bridge
    from ..r0.client import R0Client, R0Error, open_control, probe
    from ..r0.file_broker import FileScanBroker, default_engine
    from ..r0.filter_client import FilterClient, FilterError, probe_filter
    from ..trust.store import TrustStore

    action = str(getattr(args, "r0_action", "status") or "status")
    try:
        if action == "probe":
            result = probe()
        elif action == "status":
            result = bridge.status()
        elif action == "version":
            with open_control() as client:
                result = {**client.version(), "read_only": client.read_only}
        elif action == "protection-status":
            with open_control() as client:
                result = {**client.protection_status(), "read_only": client.read_only}
        elif action == "add-protected-process":
            with R0Client() as client:
                client.add_protected_process(args.pid)
            result = {"ok": True, "pid": args.pid}
        elif action == "clear-protected-processes":
            with R0Client() as client:
                client.clear_protected_processes()
            result = {"ok": True}
        elif action == "protection-mode":
            with R0Client() as client:
                client.set_protection_mode(args.mode)
            result = {"ok": True, "mode": args.mode}
        elif action == "protect-system-processes":
            from ..r0.system_protection import protect_system_processes
            with R0Client() as client:
                if args.action == "status":
                    result = {"ok": True, **client.protection_status()}
                else:
                    result = protect_system_processes(
                        client, names=args.names,
                        enable=args.action == "enable", clear=bool(args.clear))
            result["action"] = args.action
        elif action == "image-audit-status":
            with open_control() as client:
                result = {**client.image_audit_status(), "read_only": client.read_only}
        elif action == "image-events":
            with R0Client() as client:
                result = client.drain_image_events(args.limit)
        elif action == "thread-audit-status":
            with open_control() as client:
                result = {**client.thread_audit_status(), "read_only": client.read_only}
        elif action == "thread-events":
            with R0Client() as client:
                result = client.drain_thread_events(args.limit)
        elif action == "handle-audit-status":
            with open_control() as client:
                result = {**client.handle_audit_status(), "read_only": client.read_only}
        elif action == "handle-events":
            with R0Client() as client:
                result = client.drain_handle_events(args.limit)
        elif action == "clear-handle-events":
            with R0Client() as client:
                client.clear_handle_events()
            result = {"ok": True}
        elif action == "thread-guard-status":
            with open_control() as client:
                result = {**client.thread_guard_status(), "read_only": client.read_only}
        elif action == "thread-guard":
            with R0Client() as client:
                result = client.set_thread_guard(args.mode == "enabled")
        elif action == "boot-guard-status":
            with open_control() as client:
                result = {**client.boot_guard_status(), "read_only": client.read_only}
        elif action == "boot-guard-set":
            with R0Client() as client:
                result = client.set_boot_guard(
                    args.mode, protected_bytes=args.protected_bytes,
                    allow_pids=args.allow_pids or ())
        elif action == "boot-guard-clear":
            with R0Client() as client:
                result = client.clear_boot_guard()
        elif action == "boot-guard-events":
            with R0Client() as client:
                items = client.drain_boot_events(args.limit)
            result = {"ok": True, "items": items, "count": len(items)}
        elif action == "boot-guard-clear-events":
            with R0Client() as client:
                client.clear_boot_events()
            result = {"ok": True}
        elif action == "sync":
            rules = RuleSet(DATA_DIR / "guard" / "rules.json", PROJECT_ROOT, DATA_DIR)
            result = bridge.sync_registry(rules, replace=bool(args.replace),
                                          allow_self=not bool(args.no_allow_self))
            if result["ok"] and args.processes:
                result["processes"] = bridge.sync_processes(rules, replace=bool(args.replace))
                result["ok"] = result["processes"]["ok"]
            if result["ok"] and args.mode:
                result["apply_mode"] = bridge.apply_mode(args.mode)
                result["ok"] = result["apply_mode"]["ok"]
        elif action == "add-key":
            with R0Client() as client:
                client.add_key(args.key, subtree=not args.exact)
            result = {"ok": True, "key": args.key}
        elif action == "add-process":
            with R0Client() as client:
                client.add_process(args.path)
            result = {"ok": True, "path": args.path}
        elif action == "set-mode":
            result = bridge.apply_mode(args.mode)
        elif action == "events":
            with R0Client() as client:
                result = client.drain_events(args.limit)
        elif action == "clear-events":
            with R0Client() as client:
                client.clear_events()
            result = {"ok": True}
        elif action == "filter-probe":
            result = probe_filter()
        elif action == "filter-status":
            from ..r0.filter_client import filter_status

            status = filter_status()
            status["ok"] = bool(status.get("available"))
            result = status
        elif action == "file-events":
            from ..r0.__main__ import _collect_file_events
            with FilterClient() as client:
                result = _collect_file_events(
                    client, limit=args.limit,
                    timeout=getattr(args, "timeout", 2.0),
                    duration=getattr(args, "duration", 0.0),
                    emit=(lambda item: print(json.dumps(
                        item, ensure_ascii=False, default=str), flush=True))
                    if getattr(args, "json", False) else None)
        elif action == "file-broker":
            broker = FileScanBroker(default_engine, include_system=bool(args.include_system),
                                    gate=bool(args.gate), fail_closed=bool(args.fail_closed),
                                    deny_all=bool(getattr(args, "deny_all", "")),
                                    deny_all_path=getattr(args, "deny_all", "") or "",
                                    on_result=(lambda item: print(json.dumps(
                                        item, ensure_ascii=False, default=str)))
                                    if args.json else None)
            started = broker.start()
            result = started
            if not started.get("ok"):
                return EXIT_ERROR
            try:
                if args.duration and args.duration > 0:
                    time.sleep(args.duration)
                else:
                    while True:
                        time.sleep(1.0)
            except KeyboardInterrupt:
                pass
            result = broker.stop()
        elif action == "trust-list":
            store = TrustStore()
            result = {"ok": True, **store.describe(), "hashes": sorted(store.hashes)}
        elif action == "trust-add":
            store = TrustStore()
            errors = []
            for digest in args.hashes:
                entry, error = store.add_hash(digest, source="user")
                if entry is None:
                    errors.append(f"{digest}: {error}")
            result = {"ok": not errors, "count": len(store.hashes), "errors": errors}
        elif action == "trust-add-file":
            store = TrustStore()
            entry, error = store.add_file(args.path, source="user")
            result = {"ok": entry is not None, "error": error,
                      "entry": entry.to_dict() if entry else None}
        elif action == "trust-remove":
            store = TrustStore()
            errors = []
            for digest in args.hashes:
                ok, error = store.remove_hash(digest)
                if not ok and error != "条目不存在":
                    errors.append(f"{digest}: {error}")
            result = {"ok": not errors, "count": len(store.hashes), "errors": errors}
        else:
            result = {"ok": False, "error": f"未知 R0 子命令: {action}"}
    except (OSError, ValueError, R0Error, FilterError) as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"},
                         ensure_ascii=False, indent=2))
        return EXIT_ERROR
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return EXIT_OK if (not isinstance(result, dict) or result.get("ok", True)) else EXIT_ERROR


# ------------------------------------------------------------------ onboard
def cmd_onboard(args: argparse.Namespace) -> int:
    """首次运行指引：探测/安装 DreamAVKernel、DreamAVWfp、DreamAVFilter。"""
    from ..elevation import is_admin, request_elevation
    from ..onboarding import COMPONENTS, first_run_state, install_drivers

    action = getattr(args, "action", "status")
    if action == "status":
        state = first_run_state()
        print(json.dumps({
            "ok": bool(state["status"]["ready"]),
            "needs_prompt": state["needs_prompt"],
            "declined": state["declined"],
            "admin": state["status"]["admin"],
            "ready": state["status"]["ready"],
            "missing": state["status"]["missing"],
            "components": state["status"]["components"],
            "marker": state["marker"],
            "hint": ("主动防御驱动未全部就绪；运行 python -m dreamav onboard apply 安装/加载"
                     if not state["status"]["ready"] else "主动防御驱动已就绪"),
        }, ensure_ascii=False, indent=2))
        return EXIT_OK
    if action == "apply":
        components = list(getattr(args, "components", None) or COMPONENTS)
        trust = not bool(getattr(args, "no_trust_test_certificate", False))
        if not is_admin() and not bool(getattr(args, "no_elevate", False)):
            os.environ["DREAMAV_SETUP_ACCEPTED"] = "1"
            extra = ["onboard", "apply", "--components", *components]
            if not trust:
                extra.append("--no-trust-test-certificate")
            result = request_elevation(extra)
            payload = {"ok": bool(result["ok"]), "elevation_requested": bool(result["ok"]),
                       "error": result.get("error", ""),
                       "message": "已请求管理员权限，请在弹出的窗口中完成驱动安装；随后运行 python -m dreamav onboard status 检查。"}
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return EXIT_OK if payload["ok"] else EXIT_ERROR
        result = install_drivers(components=components, trust_test_certificate=trust)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return EXIT_OK if result.get("ok") else EXIT_ERROR
    print(json.dumps({"ok": False, "error": f"未知 onboard 子命令: {action}"}, ensure_ascii=False))
    return EXIT_ERROR


# ------------------------------------------------------------------ guard
def cmd_guard(args: argparse.Namespace) -> int:
    """主动防御（R3 用户态）：文件落地 / 自启动项 / 进程启动 监控。"""
    from ..elevation import is_admin, request_elevation
    from ..guard import Guard
    from ..onboarding import first_run_state, install_drivers, record_declined

    if getattr(args, "elevate", False) and not is_admin():
        stripped = [item for item in sys.argv[1:] if item != "--elevate"]
        result = request_elevation(stripped)
        if result["ok"]:
            _log("[提示] 已请求管理员权限，请在新窗口继续。")
            return EXIT_OK
            _log(f"[错误] 管理员权限请求失败或被取消：{result['error']}")
            return EXIT_ERROR

    # 首次运行安装指引：检测驱动缺失时自动询问；同意后经 UAC 重新启动本命令，
    # 提权后的子进程完成安装并继续启动主动防御。用户拒绝只记录一次，后续可
    # 用 `python -m dreamav onboard apply` 或 `guard --install-drivers` 重试。
    fresh_install = False
    state = first_run_state()
    accepted = bool(getattr(args, "install_drivers", False))
    auto_prompt = (not accepted and not bool(getattr(args, "no_onboard", False))
                   and bool(state["needs_prompt"]))
    try:
        interactive = bool(getattr(sys.stdin, "isatty", lambda: False)())
    except Exception:
        interactive = False
    if auto_prompt:
        if os.environ.get("DREAMAV_SETUP_ACCEPTED") == "1" or bool(getattr(args, "yes", False)):
            accepted = True
        elif interactive:
            missing_labels = "、".join(state["status"]["missing"])
            _log(f"[首次运行] 主动防御驱动未全部就绪：{missing_labels}")
            _log("将安装/加载 DreamAVKernel、DreamAVWfp、DreamAVFilter，并尝试启用"
                 "关键进程句柄保护、漏洞驱动拦截、R0 高置信阻止与网络/暴破告警。")
            try:
                answer = input("是否以管理员身份继续首次安装？[Y/n] ").strip().lower()
            except EOFError:
                answer = "n"
            if answer in ("n", "no"):
                record_declined(reason="用户在 guard 首次运行提示中选择跳过")
                _log("[首次运行] 已跳过驱动安装；可稍后运行 python -m dreamav onboard apply。")
            else:
                os.environ["DREAMAV_SETUP_ACCEPTED"] = "1"
                accepted = True
        else:
            _log(f"[首次运行] 主动防御驱动未全部就绪：{'、'.join(state['status']['missing'])}；"
                 "当前非交互环境，未自动安装。可运行 python -m dreamav onboard apply。")
    if accepted and not is_admin():
        extra = [item for item in sys.argv[1:] if item not in ("--elevate",)]
        if "--install-drivers" not in extra:
            extra.append("--install-drivers")
        os.environ["DREAMAV_SETUP_ACCEPTED"] = "1"
        result = request_elevation(extra)
        if result["ok"]:
            _log("[首次运行] 已请求管理员权限；请在提权后的窗口完成安装并保持主动防御运行。")
            return EXIT_OK
        _log(f"[错误] 管理员权限请求失败或被取消：{result['error']}")
        if bool(getattr(args, "install_drivers", False)):
            return EXIT_ERROR
        accepted = False
    if accepted and is_admin():
        _log("[首次运行] 正在安装/加载 DreamAVKernel、DreamAVWfp、DreamAVFilter…")
        installed = install_drivers(trust_test_certificate=not bool(
            getattr(args, "no_trust_test_certificate", False)))
        for name in ("kernel", "wfp", "filter"):
            item = (installed.get("results") or {}).get(name) or {}
            status_item = (installed.get("status", {}).get("components") or {}).get(name) or {}
            _log(f"[首次运行] {name}: {'就绪' if status_item.get('ready') else '未就绪'}"
                 f"（安装退出码 {item.get('returncode', 'n/a')}）"
                 + (f" {status_item.get('error')}" if status_item.get("error") else ""))
        if installed.get("ok"):
            fresh_install = True
            _log("[首次运行] 驱动已全部就绪；自动启用实用防护预设。")
        else:
            for name, item in (installed.get("results") or {}).items():
                if not item.get("ok"):
                    tail = str(item.get("error") or item.get("output") or "")[-600:]
                    _log(f"[首次运行] {name} 安装未完成：{tail}")
            if installed.get("error"):
                _log(f"[首次运行] {installed['error']}；主动防御将在可用范围内继续启动。")
    if not is_admin():
        _log("[提示] 当前不是管理员：HKLM 自启动删除、部分进程挂起会被系统拒绝；"
             "需要时加 --elevate 重新启动。")

    practical = bool(fresh_install or getattr(args, "practical", False))
    settings = {
        "mode": args.mode,
        "dirs": args.dirs or None,
        "file": not args.no_file,
        "autostart": not args.no_autostart,
        "process": not args.no_process,
        "etw_process": args.etw,
        "etw_sidecar_path": args.etw_sidecar,
        "etw_ti": args.etw_ti,
        "registry": not args.no_registry,
        "services": not args.no_services,
        "tasks": not args.no_tasks,
        "browser": not args.no_browser,
        "self_protection": not args.no_self,
        "hardening_enabled": not args.no_hardening,
        "hardening": "off" if args.no_hardening else args.hardening,
        "audit_mode": args.log_events,
        "include_system_processes": bool(args.include_system),
        "behavior_rules": not bool(args.no_behavior),
        "behavior_action": str(args.behavior_action),
        "sensitive_action": str(args.sensitive_action),
        "self_ppl": not bool(args.no_self_ppl),
        "self_guard_interval": float(args.self_guard_interval),
        "vulnerable_driver": bool(args.vulnerable_driver or practical),
        "vulnerable_driver_allow": list(args.vulnerable_driver_allow or []),
        "r0_block": bool(args.r0_block or practical),
        "r0_registry_block": bool(args.r0_registry_block),
        "key_process_protection": bool(args.key_process_protection or practical),
        "key_process_names": list(args.key_process_name or []) or None,
        "key_process_self": not bool(args.no_key_process_self),
        "lateral_defense": bool(args.lateral or practical),
        "lateral_block": bool(args.lateral_block),
        "bruteforce_defense": bool(args.bruteforce or practical),
        "bruteforce_block": bool(args.bruteforce_block),
        "bruteforce_threshold": int(args.bruteforce_threshold),
        "memory_protection": bool(args.memory_protect),
        "memory_sensitivity": str(args.memory_sensitivity),
        "memory_action": str(args.memory_action),
        "memory_quarantine": not bool(args.no_memory_quarantine),
        "max_file_mb": int(args.max_file_mb),
        "interval": float(args.interval),
        "process_interval": float(args.interval),
        "protect_paths": list(args.protect or []),
        "protect_registry": list(args.protect_reg or []),
        "baseline_scan": not args.no_baseline,
    }
    guard = Guard(settings, log_path=Path(args.jsonl) if args.jsonl else None)
    started = guard.start()
    if not started.get("ok"):
        _log(f"[错误] 启动失败: {started.get('error')}")
        return EXIT_ERROR
    status = started["status"]
    modules = status.get("modules") or {}
    _log(f"[主动防御] 模式 {status['mode']}；加固 {status.get('hardening')}；"
         f"文件 {modules.get('file')} / 自启动 {modules.get('autostart')} / "
         f"进程 {modules.get('process')} / 注册表 {modules.get('registry')} / "
         f"服务 {modules.get('services')} / 计划任务 {modules.get('tasks')} / "
         f"自我保护 {modules.get('self')}；目录 {len(status['dirs'])} 个")
    for warning in status.get("warnings") or []:
        _log(f"[提示] {warning}")
    if args.jsonl:
        _log(f"[主动防御] 事件日志: {args.jsonl}")
    else:
        _log(f"[主动防御] 事件日志: {status.get('log_path', '')}")
    index = 0
    deadline = time.time() + args.duration if args.duration else None
    try:
        while True:
            time.sleep(0.5)
            events = guard.events(limit=500)
            for event in events[index:]:
                if args.json:
                    print(json.dumps(event, ensure_ascii=False), flush=True)
                else:
                    stamp = event.get("time", "")
                    print(f"[{stamp}] {event.get('kind'):8s} {event.get('action'):10s} "
                          f"{event.get('verdict', ''):10s} {event.get('path', '')}"
                          f"{('  ' + event['detail']) if event.get('detail') else ''}", flush=True)
            index = len(events)
            if deadline is not None and time.time() >= deadline:
                break
            if not guard.running:
                break
    except KeyboardInterrupt:
        _log("\n[主动防御] 收到 Ctrl+C，正在停止…")
    finally:
        stopped = guard.stop()
        if not stopped["ok"]:
            _log(f"[错误] 停止未完成：{stopped['error']}")
    return EXIT_OK if stopped["ok"] else EXIT_ERROR


# ------------------------------------------------------------------ driver blocklist
def cmd_driver_blocklist(args: argparse.Namespace) -> int:
    """漏洞驱动 SHA-256 名单：更新/查看（微软官方 + LOLDrivers）。"""
    from ..guard import driver_blocklist

    try:
        if args.action == "update":
            if args.url:
                result = driver_blocklist.update(url=args.url)
            else:
                source = str(getattr(args, "source", "all") or "all")
                selected = [item for item in driver_blocklist.SOURCES
                            if source == "all" or item["id"] == source]
                result = driver_blocklist.update_all(sources=selected)
        else:
            doc = driver_blocklist.load()
            result = {
                "ok": not doc.get("error"),
                "path": str(driver_blocklist.DEFAULT_PATH),
                "count": int(doc.get("count") or 0),
                "source": doc.get("source") or "",
                "sources": doc.get("sources") or [],
                "updated_at": doc.get("updated_at") or 0,
                "error": doc.get("error") or "",
            }
    except Exception as exc:  # noqa: BLE001 - 网络/解析失败按错误返回
        result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return EXIT_OK if result.get("ok") else EXIT_ERROR


# ------------------------------------------------------------------ receptor worker
def cmd_receptor_worker(args: argparse.Namespace) -> int:
    """（内部）独立进程里的行为模拟 worker：stdout 只输出一行 JSON。

    为什么存在：发布包（PyInstaller 冻结）里 multiprocessing 的 spawn 子进程
    实测会挂起/无回包（引擎侧表现为「行为模拟已隔离: timeout」）。改成用一个
    独立子进程跑同一个 exe 的 worker 子命令，源码态和冻结态行为一致。
    """
    import json as _json

    from ..scan.receptor import analyze

    try:
        data = Path(args.path).read_bytes()
        if getattr(args, "safe", False):
            budget: dict[str, Any] = {"max_seconds": min(0.6, float(args.seconds)),
                                      "max_insns": 200_000, "max_api_calls": 64}
        else:
            budget = {"max_seconds": float(args.seconds)}
            if args.insns:
                budget["max_insns"] = int(args.insns)
            if args.api_calls:
                budget["max_api_calls"] = int(args.api_calls)
        result = analyze(data, hint=args.hint or None, budget=budget,
                         name=args.name or Path(args.path).name)
        payload = result.to_dict()
        payload["_score"] = float(result.score)
        print(_json.dumps(payload, ensure_ascii=False))
        return EXIT_OK
    except BaseException as exc:  # noqa: BLE001 - worker 里任何异常都只回一行 JSON
        print(_json.dumps({"error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
        return EXIT_ERROR


# ------------------------------------------------------------------ deep
def cmd_deep(args: argparse.Namespace) -> int:
    """单文件深入分析：静态画像 + 隔离的指令级行为模拟（不执行样本）。"""
    from ..scan.deep import analyze_file

    seconds = max(1.0, min(120.0, float(getattr(args, "seconds", 8.0) or 8.0)))
    report = analyze_file(
        args.path, seconds=seconds,
        extra_budget={"max_insns": int(getattr(args, "insns", 12_000_000) or 12_000_000),
                      "max_api_calls": 2000},
    )
    if not report.get("ok"):
        _log(f"[错误] {report.get('error', '分析失败')}")
        return EXIT_ERROR
    if getattr(args, "json", False):
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return EXIT_OK

    static = report.get("static") or {}
    pe = static.get("pe") or {}
    iocs = static.get("iocs") or {}
    behavior = report.get("behavior") or {}
    print(f"文件: {report['path']}")
    print(f"SHA256: {report['sha256']}")
    print(f"大小: {report['size'] / 1024:.1f} KB   熵: {static.get('entropy', '—')}   耗时: {report['elapsed_ms']:.0f} ms")
    if pe.get("available"):
        imports = pe.get("imports") or {}
        print(f"PE: machine={pe.get('machine')} subsystem={pe.get('subsystem')} "
              f"节区={len(pe.get('sections') or [])} 导入DLL={len(imports.get('dlls') or [])} "
              f"函数={imports.get('function_count', 0)} overlay={pe.get('overlay_bytes', 0)} B")
        for section in (pe.get("sections") or [])[:8]:
            flags = ("/X" if section.get("executable") else "") + ("/W" if section.get("writable") else "")
            print(f"  节区 {section['name']:<10} 熵={section['entropy']:<6} raw={section['raw_size']:<10} {flags}")
        suspicious = imports.get("suspicious") or []
        if suspicious:
            print(f"  高危导入: {', '.join(suspicious)}")
    else:
        print(f"PE: {pe.get('reason', '不是有效 PE')}")
    if iocs.get("urls"):
        print(f"URL({len(iocs['urls'])}): {', '.join(iocs['urls'][:5])}")
    if iocs.get("ips"):
        print(f"IP({len(iocs['ips'])}): {', '.join(iocs['ips'][:5])}")
    if iocs.get("note"):
        print(f"IOC 口径: {iocs['note']}")
    if behavior.get("error"):
        print(f"行为模拟: 失败 — {behavior['error']}")
    else:
        print(f"行为模拟: emulated={behavior.get('emulated')} 评分={behavior.get('score')} "
              f"指令≈{behavior.get('insns')} API={behavior.get('api_calls')} "
              f"停止={behavior.get('stopped_reason') or '—'}")
        cats = {k: v for k, v in (behavior.get("categories") or {}).items() if v}
        if cats:
            print("行为类别: " + ", ".join(f"{k}={v}" for k, v in cats.items()))
        if behavior.get("top_apis"):
            print("高频 API: " + ", ".join(str(x) for x in behavior["top_apis"][:8]))
    print("限制:")
    for item in report.get("limitations") or []:
        print(f"  - {item}")
    return EXIT_OK


# ------------------------------------------------------------------ status
def cmd_status(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    from ..scan.engine import ScanEngine

    engine = ScanEngine(config, use_cnn=True)
    info = engine.describe()
    info["version"] = __version__
    info["project_root"] = str(PROJECT_ROOT)
    info["models_dir"] = str(MODELS_DIR)
    info["feature_dim"] = None
    try:
        from ..features.pe_features import FEATURE_DIM, FEATURE_SET_NAME

        info["feature_dim"] = FEATURE_DIM
        info["feature_set"] = FEATURE_SET_NAME
    except Exception:
        pass
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return EXIT_OK


# ------------------------------------------------------------------ watch
def cmd_watch(args: argparse.Namespace) -> int:
    """监听目录，新文件一出现就扫描（沙箱产物落地即判定）。"""
    from ..scan.engine import ScanEngine
    from ..watch import JsonlSink, watch_directory

    config = load_config(args.config)
    engine = ScanEngine(config, use_tree=not args.no_tree, use_cnn=not args.no_cnn)
    for note in engine.load_notes:
        _log(f"[引擎] {note}")

    root = Path(args.path)
    if not root.exists():
        _log(f"[错误] 目录不存在: {root}")
        return EXIT_ERROR

    sink = JsonlSink(args.jsonl) if args.jsonl else None
    _log(f"[监控] {root}（轮询 {args.interval}s，Ctrl+C 退出）")
    found = 0
    tainted = 0
    try:
        for result in watch_directory(
            engine,
            root,
            interval=args.interval,
            scan_existing=args.scan_existing,
            max_size=config.get("scan.skip_over_bytes"),
            duration=args.duration,
        ):
            found += 1
            # 注意：-quiet 只影响「是否打印」，绝不能跳过落盘与隔离。
            # 之前写成 continue，导致静默模式下 JSONL 一条都不写（实测踩过）。
            if sink:
                sink.write(result)
            loud = not args.quiet or result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)
            if loud:
                print(result.brief(), flush=True)
                for reason in result.reasons[:3]:
                    print(f"           · {reason}", flush=True)
            if result.verdict is Verdict.MALICIOUS:
                tainted += 1
                if args.quarantine:
                    from ..scan.quarantine import Quarantine

                    try:
                        Quarantine().add(result.path, result.sha256, result.verdict.value, result.score, result.reasons)
                        _log(f"[隔离] {result.path}")
                    except OSError as exc:
                        _log(f"[隔离失败] {exc}")
    except KeyboardInterrupt:
        _log("\n[监控] 已停止")
    _log(f"[监控] 共判定 {found} 个文件，其中恶意 {tainted} 个")
    return EXIT_MALICIOUS if tainted else EXIT_OK


# ------------------------------------------------------------------ quarantine
def cmd_quarantine(args: argparse.Namespace) -> int:
    q = Quarantine()
    if args.action == "list":
        entries = q.list_entries()
        if args.json:
            print(json.dumps(entries, ensure_ascii=False, indent=2))
        else:
            print(f"隔离区: {q.root}  {len(entries)} 条，占用 {q.total_size() / 1024:.0f} KB")
            for e in entries:
                print(f"  {e['sha256'][:16]}…  {e['verdict']:9s}  {e['quarantined_at']}  {e['original_path']}")
    elif args.action == "restore":
        try:
            dest = q.restore(args.sha256, args.target,
                             overwrite=bool(getattr(args, "overwrite", False)))
        except Exception as exc:  # noqa: BLE001 - CLI 友好报错
            if getattr(args, "json", False):
                print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"},
                                 ensure_ascii=False, indent=2))
            else:
                print(f"还原失败：{type(exc).__name__}: {exc}")
            return EXIT_ERROR
        if getattr(args, "json", False):
            print(json.dumps({"ok": True, "path": str(dest)}, ensure_ascii=False, indent=2))
        else:
            print(f"已还原 -> {dest}")
    elif args.action == "verify":
        report = (q.verify_entry(args.sha256) if getattr(args, "sha256", None)
                  else q.verify_all())
        if getattr(args, "json", False):
            print(json.dumps(report, ensure_ascii=False, indent=2))
        elif getattr(args, "sha256", None):
            digest = str(report.get("sha256") or "")[:16]
            print(f"隔离条目 {digest}…：{'校验通过' if report.get('ok') else '校验失败'}"
                  f"（v{int(report.get('version') or 1)}，{int(report.get('size') or 0)} 字节）")
            for err in report.get("errors") or []:
                print(f"  - {err}")
        else:
            print(f"隔离区完整性校验：{report.get('valid', 0)}/{report.get('checked', 0)} 条有效，"
                  f"失败 {report.get('failed_count', 0)} 条，"
                  f"孤立密文 {len(report.get('orphan_blobs') or [])} 个")
            for item in (report.get("failed") or [])[:20]:
                print(f"  - {str(item.get('sha256') or '')[:16]}…：{'；'.join(item.get('errors') or [])}")
        return EXIT_OK if report.get("ok") else EXIT_ERROR
    elif args.action == "remove":
        print("已删除" if q.remove(args.sha256) else "未找到条目")
    elif args.action == "migrate-pq":
        report = q.migrate_pq()
        if getattr(args, "json", False):
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(f"迁移完成：{report['migrated']} 条升级，"
                  f"{report['skipped']} 条已是 PQ，{len(report['failed'])} 条失败")
        return EXIT_OK if report["ok"] else EXIT_ERROR
    return EXIT_OK


# ------------------------------------------------------------------ 安全日志
def cmd_log(args: argparse.Namespace) -> int:
    """导出安全事件日志（文本格式对齐火绒）。"""
    from ..report.security_log import SecurityLog

    cfg = load_config(getattr(args, "config", None))
    path = Path(str(cfg.get("logging.security_log", "data/logs/security.log")))
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    if getattr(args, "clear", False):
        try:
            path.unlink(missing_ok=True)
            print(f"已清除安全日志: {path}")
        except OSError as exc:
            print(f"清除失败: {exc}")
            return EXIT_ERROR
        return EXIT_OK
    log = SecurityLog(path).load()
    text = log.export(limit=int(getattr(args, "limit", 100)))
    if not text:
        print(f"暂无安全事件（日志: {path}）")
        return EXIT_OK
    print(text)
    return EXIT_OK


# ------------------------------------------------------------------ brewtotal
def cmd_brewtotal(args: argparse.Namespace) -> int:
    """BrewTotal 平台常驻引擎：stdin/stdout 单行 JSON，stderr 静默。"""
    from ..protocol.brewtotal import run_server

    return int(run_server(config_path=args.config, log_path=getattr(args, "log_file", None)))


def cmd_oneclick(args: argparse.Namespace) -> int:
    """一键脱壳：容器/UPX/通用模拟/VM 重建串行，全部在进程内模拟。"""
    from ..packers.oneclick import OneClickUnpacker

    unpacker = OneClickUnpacker(
        upx_path=args.upx,
        max_depth=args.depth,
        max_seconds=args.max_seconds,
        scan=args.scan,
    )
    any_ok = False
    for raw in args.inputs:
        path = Path(raw)
        output = Path(args.output) if args.output else None
        if output is not None and len(args.inputs) > 1:
            output = output / path.stem
        print(f"\n=== {path}")
        report = unpacker.unpack_file(path, output)
        any_ok = any_ok or report.unpacked
        print(
            f"unpacked={report.unpacked} candidates={len(report.candidates)} "
            f"elapsed={report.elapsed_ms:.0f}ms report={report.output_dir}"
        )
        for index, candidate in enumerate(report.candidates):
            print(
                f"  [{index}] {candidate.kind:22s} {len(candidate.data):>10d}B "
                f"pe={candidate.valid_pe} confidence={candidate.confidence:.2f} "
                f"primary={candidate.primary} {candidate.sha256[:16]}"
            )
            if candidate.path:
                print(f"       {candidate.path}")
    return 0 if any_ok else 2


# ------------------------------------------------------------------ gui
def _acquire_gui_mutex() -> object | None:
    """启动互斥：Windows 命名互斥体防止同时开多个 DreamAV 图形界面。

    成功拿到互斥体时返回内核句柄（保持引用，进程退出自动释放）；
    已有实例在运行时弹窗提示并返回 None；非 Windows 平台不做互斥。
    """
    if sys.platform != "win32":
        return object()  # 占位：非 Windows 平台不做单实例限制
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = kernel32.CreateMutexW(None, False, "Local\\DreamAV.GUI.Instance")
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        if handle:
            kernel32.CloseHandle(handle)
        try:
            ctypes.windll.user32.MessageBoxW(
                None,
                "DreamAV 图形界面已经在运行了。\n\n请使用已打开的窗口；"
                "如果找不到窗口，可在任务管理器里结束 DreamAV 进程后再启动。",
                "DreamAV", 0x40)  # MB_ICONINFORMATION
        except Exception:  # noqa: BLE001 - 无 GUI 环境退回控制台提示
            print("DreamAV 图形界面已经在运行了。")
        return None
    return handle


def cmd_gui(args: argparse.Namespace) -> int:
    if getattr(args, "backend", "webview") == "qt":
        mutex = _acquire_gui_mutex()
        if mutex is None:
            return 0
        from ..gui.app import run

        return run(args.path)
    # WebView 后端自带单实例与唤醒（gui_web.instance.single_desktop），这里不再重复加锁。
    from ..gui_web.app import run

    return run(args.path)


# ------------------------------------------------------------------ 解析命令行
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dreamav",
        description="DreamAV —— 机器学习杀毒扫描引擎（PE 静态特征 + LightGBM / 字节 CNN / YARA）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"DreamAV {__version__}")
    parser.add_argument("--config", help="配置文件路径（JSON）")
    parser.add_argument("--log-level", default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"], help="日志级别")
    sub = parser.add_subparsers(dest="command", required=True)
    from ..access_cli import register as register_access_control
    from ..guard.driver_cli import register as register_guard_driver
    from ..network.app_monitor import register as register_capture_analysis
    from ..network.control_cli import register as register_network_control
    from ..network.wfp_cli import register as register_wfp_driver

    register_wfp_driver(sub.add_parser("wfp-driver", help="WFP 内核网络策略与统计"))
    register_guard_driver(sub.add_parser("guard-driver", help="Guard 内核状态、策略与文件事务"))
    register_capture_analysis(sub.add_parser("net-analyze", help="离线分析抓包内的 HTTP、DNS 和 TLS"))
    register_network_control(sub.add_parser("network-control", help="网络控制：按程序/单向/白名单/断网"))
    register_access_control(sub.add_parser("access", help="访问密码与安全桌面验证（DreamAV 自己的密码）"))

    if not getattr(sys, "frozen", False):
        from .etf_backtest import register as register_etf_backtest
        from .etf_signal import register as register_etf_signal

        register_etf_signal(sub.add_parser("etf-signal", help="计算本地 ETF 价格数据的轮动信号"))
        register_etf_backtest(sub.add_parser(
            "etf-backtest",
            help="ETF 轮动回测（T+1 收盘、成本、滑点、涨跌停约束）",
        ))

    # scan
    p = sub.add_parser("scan", help="扫描文件或目录")
    p.add_argument("paths", nargs="*", help="文件或目录")
    p.add_argument(
        "--category",
        dest="category",
        action="append",
        metavar="ID",
        help=("同时执行系统检查项目（可重复或逗号分隔）：boot=引导区, "
              "processes=系统进程, autostart=启动项, services=服务与驱动, "
              "components=系统组件, critical=关键位置")
    )
    p.add_argument("--workers", type=int, default=None, help="并发线程数")
    p.add_argument("--processes", type=int, default=0,
                   help="多进程扫描数（>1 时用进程池；Python 受 GIL 限制，大批量时这是唯一真正的提速手段）")
    p.add_argument("--no-enzyme", action="store_true", help="禁用 盘古 拆解")
    p.add_argument("--recursive", action="store_true", help="递归子目录（默认递归，此开关为显式声明）")
    p.add_argument("--no-tree", action="store_true", help="禁用树模型")
    p.add_argument("--no-cnn", action="store_true", help="禁用 CNN")
    p.add_argument(
        "--engines",
        metavar="LIST",
        default=None,
        help="只启用指定引擎（逗号分隔）：tree,cnn,yara,hashes,packers,enzyme,knn,openset,"
             "modern,scripts,fpguard,receptor,vision,sandbox；支持 all、-name 排除、ml=tree+cnn",
    )
    p.add_argument("--list-engines", action="store_true", help="列出所有可开关引擎后退出")
    p.add_argument("--no-yara", action="store_true", help="禁用 YARA")
    p.add_argument("--no-hashes", action="store_true", help="禁用哈希名单")
    p.add_argument(
        "--deep",
        action="store_true",
        help="深度扫描：启用多模态视觉分支（更慢，留出家族检出 +1pp 左右）"
    )
    p.add_argument("--quarantine", action="store_true", help="自动隔离判恶文件")
    p.add_argument("--html", metavar="DIR", help="生成 HTML 报告到目录")
    p.add_argument("--html-all", action="store_true",
                   help="HTML 报告附带安全/错误文件清单（默认只列告警）")
    p.add_argument("--json-out", metavar="FILE", help="把结果写入 JSON 文件")
    p.add_argument(
        "--json",
        dest="json_target",
        nargs="?",
        const="-",
        default=None,
        metavar="TARGET",
        help="输出 JSON；写 '-' 或省略值表示打到 stdout（对接外部程序用）"
    )
    p.add_argument("--pretty", action="store_true", help="JSON 缩进输出")
    p.add_argument("--quiet", action="store_true", help="静默模式")
    p.add_argument("--fail-on-malicious", action="store_true", help="检出恶意时返回退出码 3")
    p.set_defaults(func=cmd_scan)

    # deep：单文件深入分析（手动「放进沙箱」的本地版本）
    p = sub.add_parser("deep", help="对单个文件做本地深入分析（静态画像 + 指令级行为模拟，不执行样本）")
    p.add_argument("path", help="样本文件路径")
    p.add_argument("--seconds", type=float, default=8.0, help="行为模拟时间预算（秒，默认 8）")
    p.add_argument("--insns", type=int, default=12_000_000, help="最大模拟指令数（默认 1200 万）")
    p.add_argument("--json", action="store_true", help="输出完整 JSON")
    p.set_defaults(func=cmd_deep)

    # 云镜 Pro：VM 内 SandboxCatch 沙箱分析（样本只在 VM 里执行）
    p = sub.add_parser("cloudmirror", help="云镜 Pro：把样本送进 VM 里的 SandboxCatch 做沙箱分析")
    csub = p.add_subparsers(dest="cloudmirror_action", required=True)
    csub.add_parser("status", help="读取 agent 连接与能力信息")
    c = csub.add_parser("scan", help="上传样本并等待沙箱报告（默认静态）")
    c.add_argument("file", help="样本文件路径")
    c.add_argument("--dynamic", action="store_true", help="请求动态执行（需配置与 agent 显式允许）")
    c.add_argument("--duration", type=float, default=None, help="动态运行秒数")
    c.add_argument("--out", default="", help="报告输出目录")
    c.add_argument("--transport", choices=("auto", "scl", "cli"), default=None,
                   help="通信方式：原生 SCL/1（默认 auto）、强制 SCL 或回退 CLI")
    c.add_argument("--no-derivatives", action="store_true",
                   help="不复核衍生物（仍保留清单与哈希情报）")
    c = csub.add_parser("report", help="按 job id 重新拉取报告")
    c.add_argument("job_id")
    c.add_argument("--format", choices=("json", "html"), default="json")
    c.add_argument("--out", default="")
    c = csub.add_parser("cancel", help="取消运行中的沙箱任务")
    c.add_argument("job_id")
    csub.add_parser("discover", help="发现同网段 SandboxCatch agent（SCL-D/1）")
    c = csub.add_parser("connect", help="一键连接：发现、校验并保存 endpoint")
    c.add_argument("--name", default="", help="按 agent 名称筛选")
    c.add_argument("--host", default="", help="跳过发现，直接验证该地址")
    c.add_argument("--port", type=int, default=0, help="与 --host 搭配的端口")
    c.add_argument("--auto", action="store_true", help="直接使用 SCL-D/1 --auto 连接")
    c.add_argument("--no-save", action="store_true", help="只验证，不写回 config.json")
    csub.add_parser("blocks", help="列出 DreamAV 已封禁的公网 IP（C2 网络遏制）")
    c = csub.add_parser("block-ip", help="手动封禁一个公网 IP（Windows 防火墙）")
    c.add_argument("address", help="公网 IPv4/IPv6；私网/回环/公共 DNS 会被拒绝")
    c.add_argument("--reason", default="CLI 手动封禁")
    c = csub.add_parser("unblock-ip", help="解封一个由 DreamAV 封禁的公网 IP")
    c.add_argument("address")
    csub.add_parser("clear-blocks", help="解封 DreamAV 记录的全部网络封禁")
    p.set_defaults(func=cmd_cloudmirror)

    # AMSI Provider 用户态 broker（原生 Provider DLL 在 amsi/）
    p = sub.add_parser("amsi", help="AMSI Provider broker：脚本内容进引擎扫描（需安装 amsi/ Provider）")
    asub = p.add_subparsers(dest="amsi_action", required=True)
    a = asub.add_parser("serve", help="启动命名管道 broker")
    a.add_argument("--pipe", default=r"\\.\pipe\DreamAVAMSI")
    a.add_argument("--duration", type=float, default=0.0, help="运行秒数；0=直到 Ctrl+C")
    a = asub.add_parser("scan", help="通过已运行的 broker 扫描一个文件（诊断用）")
    a.add_argument("file")
    a.add_argument("--pipe", default=r"\\.\pipe\DreamAVAMSI")
    p.set_defaults(func=cmd_amsi)

    # R0 可选内核驱动（不自动安装/加载）
    p = sub.add_parser("r0", help="R0 内核驱动控制（需已安装并加载 DreamAVKernel.sys）")
    rsub = p.add_subparsers(dest="r0_action", required=True)
    rsub.add_parser("probe", help="检查控制设备是否可打开")
    rsub.add_parser("status", help="读取驱动状态")
    rsub.add_parser("version", help="读取驱动/协议版本")
    rsub.add_parser("protection-status", help="读取进程和线程句柄防护状态")
    r = rsub.add_parser("add-protected-process", help="将运行中的进程加入句柄保护名单")
    r.add_argument("pid", type=int)
    rsub.add_parser("clear-protected-processes", help="清空句柄保护名单")
    r = rsub.add_parser("protection-mode", help="显式启停句柄防护")
    r.add_argument("mode", choices=("disabled", "enabled"))
    r = rsub.add_parser("protect-system-processes",
                        help="保护 System32 下的 LSASS 等关键进程（R0 句柄回调，默认 lsass.exe）")
    r.add_argument("--action", choices=("enable", "disable", "status"), default="enable")
    r.add_argument("--names", nargs="+", default=list(("lsass.exe",)),
                   help="进程 basename 列表，默认 lsass.exe")
    r.add_argument("--clear", action="store_true",
                   help="disable 时同时清空驱动中的受保护进程名单")
    rsub.add_parser("image-audit-status", help="读取内核映像审计状态和丢弃计数")
    r = rsub.add_parser("image-events", help="读取并移除内核映像审计事件")
    r.add_argument("--limit", type=int, default=64)
    rsub.add_parser("thread-audit-status", help="读取线程创建/退出审计状态")
    r = rsub.add_parser("thread-events", help="读取并移除线程创建/退出审计事件")
    r.add_argument("--limit", type=int, default=64)
    rsub.add_parser("handle-audit-status", help="读取句柄权限剥离审计环状态")
    r = rsub.add_parser("handle-events", help="读取并移除句柄权限剥离审计事件")
    r.add_argument("--limit", type=int, default=64)
    rsub.add_parser("clear-handle-events", help="清空句柄权限剥离审计环")
    rsub.add_parser("thread-guard-status", help="读取远程线程防护状态")
    r = rsub.add_parser("thread-guard", help="显式启停远程线程防护")
    r.add_argument("mode", choices=("disabled", "enabled"))
    rsub.add_parser("boot-guard-status", help="读取 MBR/GPT/启动扇区写保护状态")
    r = rsub.add_parser("boot-guard-set", help="开启或切换启动引导保护")
    r.add_argument("mode", choices=("monitor", "block"))
    r.add_argument("--protected-bytes", type=int, default=0,
                   help="保护磁盘头部字节数（0=默认 1MiB，范围 512..16MiB）")
    r.add_argument("--allow-pid", dest="allow_pids", type=int, action="append", default=[],
                   help="允许写入引导区的进程 PID（可重复，最多 8 个）")
    rsub.add_parser("boot-guard-clear", help="关闭启动引导保护")
    r = rsub.add_parser("boot-guard-events", help="读取并移除启动引导保护事件")
    r.add_argument("--limit", type=int, default=64)
    rsub.add_parser("boot-guard-clear-events", help="清空启动引导保护事件环")
    r = rsub.add_parser("sync", help="把 R3 的保守规则子集同步到驱动")
    r.add_argument("--mode", choices=["monitor", "block"], default=None,
                   help="同步后切换模式；不填则保持驱动当前模式")
    r.add_argument("--replace", action="store_true", help="同步前清空驱动中的键/进程规则")
    r.add_argument("--processes", action="store_true", help="同时同步 terminate 进程规则")
    r.add_argument("--no-allow-self", action="store_true",
                   help="不把当前 DreamAV 进程加入驱动 allow-list")
    r = rsub.add_parser("add-key", help="添加注册表保护键")
    r.add_argument("key")
    r.add_argument("--exact", action="store_true", help="只保护该键，不含子键")
    r = rsub.add_parser("add-process", help="添加精确进程阻止路径")
    r.add_argument("path")
    r = rsub.add_parser("set-mode", help="切换 monitor/block")
    r.add_argument("mode", choices=["monitor", "block"])
    r = rsub.add_parser("events", help="读取并清空驱动事件")
    r.add_argument("--limit", type=int, default=256)
    rsub.add_parser("clear-events", help="清空驱动事件")
    rsub.add_parser("filter-probe", help="检查文件微过滤器端口")
    rsub.add_parser("filter-status", help="读取文件过滤器状态与事件计数")
    r = rsub.add_parser("file-events", help="读取文件过滤器原始事件（不扫描）")
    r.add_argument("--limit", type=int, default=20)
    r.add_argument("--duration", type=float, default=0.0,
                   help="总等待秒数；0=空闲超时即返回")
    r.add_argument("--timeout", type=float, default=2.0,
                   help="单次等待事件秒数（空闲超时，默认 2 秒）")
    r.add_argument("--json", action="store_true",
                   help="收到事件立即输出一行 JSON")
    r = rsub.add_parser("file-broker", help="读取文件过滤器事件并用引擎扫描")
    r.add_argument("--duration", type=float, default=0.0)
    r.add_argument("--include-system", action="store_true")
    r.add_argument("--gate", action="store_true")
    r.add_argument("--fail-closed", action="store_true")
    r.add_argument("--json", action="store_true")
    r.add_argument("--deny-all", default="", metavar="PATH",
                   help="定向拒绝自检：只拒绝该精确路径（需 --gate，fail-open）")
    rsub.add_parser("trust-list", help="列出信任库")
    r = rsub.add_parser("trust-add", help="加入信任库 SHA256")
    r.add_argument("hashes", nargs="+")
    r = rsub.add_parser("trust-add-file", help="按文件加入信任库")
    r.add_argument("path")
    r = rsub.add_parser("trust-remove", help="移除信任库 SHA256")
    r.add_argument("hashes", nargs="+")
    p.set_defaults(func=cmd_r0)

    # 主动防御（R3 用户态）
    p = sub.add_parser("guard", help="主动防御（R3）：文件落地/自启动/进程启动 实时监控")
    p.add_argument("--mode", choices=["monitor", "protect"], default="monitor",
                   help="monitor=只告警（默认）；protect=按设置处置文件和自启动项，进程仅告警")
    p.add_argument("--dirs", nargs="*", default=None, help="自定义监控目录（默认桌面/下载/临时/启动项）")
    p.add_argument("--no-file", action="store_true", help="关闭文件落地监控")
    p.add_argument("--no-autostart", action="store_true", help="关闭自启动项监控")
    p.add_argument("--no-process", action="store_true", help="关闭进程启动监控")
    p.add_argument("--etw", choices=["off", "auto", "on"], default="auto",
                   help="进程源：auto=管理员且 sidecar 存在时用实时 ETW（默认）；off=只用 psutil；on=显式尝试 ETW")
    p.add_argument("--etw-sidecar", default="", metavar="PATH",
                   help="覆盖 dreamav-etw.exe 路径（默认按打包/开发布局查找）")
    p.add_argument("--etw-ti", choices=["off", "auto", "on"], default="auto",
                   help="ETW-TI 行为源：auto=检测到 DreamAVKernel 时启用（默认）；"
                        "on=强制尝试并报告失败；off=关闭")
    p.add_argument("--no-registry", action="store_true", help="关闭注册表加固/浏览器保护监控")
    p.add_argument("--no-services", action="store_true", help="关闭服务/驱动安装监控")
    p.add_argument("--no-tasks", action="store_true", help="关闭计划任务监控")
    p.add_argument("--no-browser", action="store_true", help="关闭浏览器主页/代理保护")
    p.add_argument("--no-self", action="store_true", help="关闭 DreamAV 自我保护")
    p.add_argument("--no-self-ppl", action="store_true",
                   help="不启用 R0 self-only PPL-like 自保护（默认加载 DreamAVKernel 后自动启用）")
    p.add_argument("--self-guard-interval", type=float, default=5.0, metavar="SECONDS",
                   help="R0 自保护/策略状态复核周期（秒，1-300，默认 5）；被清除时自动重新施加")
    p.add_argument("--no-hardening", action="store_true", help="关闭系统加固监控")
    p.add_argument("--hardening", choices=["off", "alert", "restore"], default="alert",
                   help="加固策略：off=不监控；alert=只告警（默认）；restore=自动回滚")
    p.add_argument("--protect", action="append", default=[], metavar="PATH",
                   help="保护文件或目录（可重复）；被改/删时自动还原")
    p.add_argument("--protect-reg", action="append", default=[], metavar=r"HIVE\KEY",
                   help="保护注册表键（可重复，末尾 * 表示子树）；值被改时自动还原")
    p.add_argument("--log-events", choices=["important", "all", "off"], default="important",
                   help="事件日志：important=只写安全相关（默认）；all=写全部；off=不写盘")
    p.add_argument("--no-baseline", action="store_true", help="启动时不扫描现有自启动目标")
    p.add_argument("--include-system", action="store_true", help="进程监控包含 System32 等系统目录")
    p.add_argument("--no-behavior", action="store_true", help="关闭进程父子链行为规则")
    p.add_argument("--memory-protect", action="store_true",
                   help="开启病毒防御/内存防护（内核驱动优先；不可用时显式回退 R3）")
    p.add_argument("--memory-sensitivity", choices=["low", "medium", "high"],
                   default="medium", help="内存防护扫描灵敏度（默认 medium）")
    p.add_argument("--memory-action", choices=["record", "prompt", "auto"],
                   default="auto", help="内存命中动作：record/prompt/auto（默认 auto）")
    p.add_argument("--no-memory-quarantine", action="store_true",
                   help="内存清除时不把进程映像备份到隔离区")
    p.add_argument("--behavior-action", choices=["alert", "suspend", "terminate"],
                   default="alert",
                   help="行为链处置：默认只告警；protect 模式下可选挂起/结束子进程")
    p.add_argument("--sensitive-action", choices=["alert", "block"], default="alert",
                   help="敏感动作防护：默认只告警；protect 模式下 block 才终止命中规则"
                        "（引导区/磁盘/挂载点/口令/卷影备份/BitLocker/事件日志等）的调用进程")
    p.add_argument("--vulnerable-driver", action="store_true",
                   help="漏洞驱动拦截（BYOVD）：把驱动名单下发到 DreamAVKernel 注册表回调")
    p.add_argument("--vulnerable-driver-allow", action="append", default=[], metavar="NAME",
                   help="驱动拦截例外文件名（可重复），例如 vendor.sys")
    p.add_argument("--r0-block", action="store_true",
                   help="高置信判定联动 R0：把不可信调用方加入精确进程阻止名单")
    p.add_argument("--r0-registry-block", action="store_true",
                   help="系统加固注册表写前阻断：把 hardening 目标同步到 R0（需 DreamAVKernel）")
    p.add_argument("--key-process-protection", action="store_true",
                   help="关键进程句柄保护：经 R0 对象回调保护 System32 下的 LSASS 等进程")
    p.add_argument("--key-process-name", action="append", default=[], metavar="NAME",
                   help="要保护的关键进程名（可重复；默认 lsass.exe）")
    p.add_argument("--no-key-process-self", action="store_true",
                   help="关键进程保护开启时不额外保护 DreamAV 自身进程")
    p.add_argument("--lateral", action="store_true",
                   help="横向渗透防护：关联 5140/5145/7045/4698（需审核策略）")
    p.add_argument("--lateral-block", action="store_true",
                   help="横向渗透命中后临时封禁来源 IP（需 --lateral；默认只告警）")
    p.add_argument("--bruteforce", action="store_true",
                   help="暴破攻击防护：统计 4625 失败登录（需审核登录失败）")
    p.add_argument("--bruteforce-block", action="store_true",
                   help="暴破超阈值后临时封禁来源 IP（需 --bruteforce；默认只告警）")
    p.add_argument("--bruteforce-threshold", type=int, default=5,
                   help="暴破阈值：同 IP 窗口内失败次数超过该值触发（默认 5）")
    p.add_argument("--interval", type=float, default=0.8, help="进程轮询间隔（秒）")
    p.add_argument("--max-file-mb", type=int, default=64, help="超过该大小的文件不扫")
    p.add_argument("--duration", type=float, default=None, help="运行时长上限（秒）")
    p.add_argument("--json", action="store_true", help="事件按 JSON 行输出")
    p.add_argument("--jsonl", default=None, help="事件另存 JSONL（默认 data/logs/guard.jsonl）")
    p.add_argument("--elevate", action="store_true", help="以管理员权限重新启动（HKLM 自启动/高完整性进程需要）")
    p.add_argument("--install-drivers", action="store_true",
                   help="首次运行：安装并加载 DreamAVKernel / DreamAVWfp / DreamAVFilter")
    p.add_argument("--yes", action="store_true", help="首次运行询问自动确认（用于脚本/自动化）")
    p.add_argument("--no-onboard", action="store_true", help="跳过首次运行驱动安装询问")
    p.add_argument("--no-trust-test-certificate", action="store_true",
                   help="首次安装不把 DreamAV 测试签名证书加入本机受信任存储")
    p.add_argument("--practical", action="store_true",
                   help="启用实用防护预设：漏洞驱动拦截、关键进程保护、R0 高置信阻止、横向/暴破告警")
    p.set_defaults(func=cmd_guard)

    # onboard：首次运行指引（驱动安装/加载与状态）
    p = sub.add_parser("onboard", help="首次运行指引：安装/加载 DreamAVKernel、DreamAVWfp、DreamAVFilter")
    osub = p.add_subparsers(dest="action", required=True)
    osub.add_parser("status", help="探测驱动是否已加载，输出缺失项（只读）")
    o = osub.add_parser("apply", help="经 UAC 提权安装并加载全部主动防御驱动")
    o.add_argument("--components", nargs="+", choices=("kernel", "wfp", "filter"),
                   default=["kernel", "wfp", "filter"], help="要安装的组件（默认全部）")
    o.add_argument("--no-trust-test-certificate", action="store_true",
                   help="不把 DreamAV 测试签名证书加入本机受信任存储")
    o.add_argument("--no-elevate", action="store_true", help="不请求 UAC，仅尝试当前权限")
    p.set_defaults(func=cmd_onboard)

    # driver-blocklist：在线漏洞驱动 SHA-256 名单
    p = sub.add_parser("driver-blocklist", help="漏洞驱动 SHA-256 名单：更新或查看")
    dsub = p.add_subparsers(dest="action", required=True)
    d = dsub.add_parser("update", help="下载微软官方与 LOLDrivers 名单并合并缓存")
    d.add_argument("--url", default="",
                   help="只更新指定的单个 Microsoft XML/ZIP 来源 URL（旧行为）")
    d.add_argument("--source", choices=("all", "microsoft", "loldrivers"), default="all",
                   help="更新全部来源（默认）或仅更新其中一个")
    dsub.add_parser("status", help="查看本地缓存的数量/来源/更新时间")
    p.set_defaults(func=cmd_driver_blocklist)

    # （内部）行为模拟 worker：给 deep / 引擎的隔离层用，不面向用户
    p = sub.add_parser("receptor-worker", help="（内部）单文件行为模拟 worker，stdout 输出一行 JSON")
    p.add_argument("path", help="样本文件路径")
    p.add_argument("--seconds", type=float, default=6.0)
    p.add_argument("--insns", type=int, default=0)
    p.add_argument("--api-calls", type=int, default=0, dest="api_calls")
    p.add_argument("--hint", default="")
    p.add_argument("--name", default="")
    p.add_argument("--safe", action="store_true", help="低预算兼容重试（冻结态原生崩溃后使用）")
    p.set_defaults(func=cmd_receptor_worker)

    # dataset
    p = sub.add_parser("dataset", help="数据集管理")
    dsub = p.add_subparsers(dest="action", required=True)
    d = dsub.add_parser("build", help="扫描良性目录与恶意压缩包，生成样本清单")
    d.add_argument("--benign", nargs="*", help="良性样本目录（可多个）")
    d.add_argument("--malware", help="恶意样本 zip 所在目录")
    d.add_argument("--out", help="清单输出路径")
    d.add_argument("--max-benign", type=int, default=None)
    d.add_argument("--max-malware", type=int, default=None)
    d.set_defaults(func=cmd_dataset_build)

    # train
    p = sub.add_parser("train", help="训练模型")
    p.add_argument("--manifest", help="样本清单路径")
    p.add_argument("--test-ratio", type=float, default=0.2)
    p.add_argument("--rounds", type=int, default=2000, help="LightGBM 最大迭代轮数")
    p.add_argument("--cv", action="store_true", help="额外做 K 折交叉验证")
    p.add_argument("--cv-folds", type=int, default=5)
    p.add_argument("--with-cnn", action="store_true", help="同时训练 CNN")
    p.add_argument("--cnn-epochs", type=int, default=4)
    p.add_argument("--cnn-batch", type=int, default=32)
    p.add_argument("--force-features", action="store_true", help="强制重新提取特征")
    p.set_defaults(func=cmd_train)

    # eval
    p = sub.add_parser("eval", help="查看/导出模型评估结果")
    p.add_argument("--html", metavar="DIR", help="生成 HTML 报告到目录")
    p.add_argument("--meta", help="模型元数据路径")
    p.set_defaults(func=cmd_eval)

    # status
    p = sub.add_parser("status", help="显示引擎与模型状态")
    p.set_defaults(func=cmd_status)

    # watch
    p = sub.add_parser("watch", help="监控目录，新文件出现即扫描")
    p.add_argument("path", help="要监控的目录")
    p.add_argument("--interval", type=float, default=2.0, help="轮询间隔（秒）")
    p.add_argument("--scan-existing", action="store_true", help="连已有文件一起扫")
    p.add_argument("--jsonl", metavar="FILE", help="把结果追加写入 JSONL")
    p.add_argument("--quarantine", action="store_true", help="自动隔离恶意文件")
    p.add_argument("--duration", type=float, default=None, help="运行时长上限（秒）")
    p.add_argument("--no-tree", action="store_true")
    p.add_argument("--no-cnn", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_watch)

    # quarantine
    p = sub.add_parser("quarantine", help="隔离区管理")
    qsub = p.add_subparsers(dest="action", required=True)
    q1 = qsub.add_parser("list", help="列出隔离条目")
    q1.add_argument("--json", action="store_true")
    q2 = qsub.add_parser("restore", help="还原隔离文件")
    q2.add_argument("sha256")
    q2.add_argument("--target", help="还原到指定路径")
    q2.add_argument("--overwrite", action="store_true",
                    help="允许覆盖已存在的目标文件（默认拒绝覆盖）")
    q2.add_argument("--json", action="store_true")
    q3 = qsub.add_parser("remove", help="删除隔离条目")
    q3.add_argument("sha256")
    q4 = qsub.add_parser("migrate-pq", help="把旧 XOR 隔离条目升级为后量子混合加密")
    q4.add_argument("--json", action="store_true")
    q5 = qsub.add_parser("verify", help="校验隔离区密文/元数据/解密完整性")
    q5.add_argument("sha256", nargs="?", help="只校验指定 SHA256；省略则校验整个隔离区")
    q5.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_quarantine)

    # log（安全事件日志，火绒格式）
    p = sub.add_parser("log", help="查看安全事件日志（文本格式对齐火绒）")
    p.add_argument("--limit", type=int, default=100, help="导出最近多少条")
    p.add_argument("--clear", action="store_true", help="清除日志")
    p.set_defaults(func=cmd_log)

    # port-audit（只读巡检本机监听端口暴露）
    p = sub.add_parser("port-audit", help="只读巡检本机监听端口暴露风险")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_port_audit)

    # autorun-audit（只读巡检可移动盘 autorun.inf）
    p = sub.add_parser("autorun-audit", help="只读巡检可移动盘 autorun.inf 自动运行入口")
    p.add_argument("paths", nargs="*", help="可选根目录/盘符；省略则检查当前可移动盘")
    p.add_argument("--hash-targets", action="store_true", help="对盘内被引用目标计算 SHA-256")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_autorun_audit)

    # service-audit（只读巡检服务/驱动配置）
    p = sub.add_parser("service-audit", help="只读巡检服务/驱动的未加引号路径/可写目录/可疑命令")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的服务")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_service_audit)

    # hosts-audit（只读巡检 hosts 劫持线索）
    p = sub.add_parser("hosts-audit", help="只读巡检 hosts 映射与路径劫持线索")
    p.add_argument("--file", default="", help="可选 hosts 文件路径（默认系统 hosts）")
    p.add_argument("--data-base-path", default="", help="可选 DataBasePath 值（默认读取注册表，仅诊断）")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_hosts_audit)

    # task-audit（只读巡检计划任务定义）
    p = sub.add_parser("task-audit", help="只读巡检计划任务的可疑命令/可写目录/隐藏与失效项")
    p.add_argument("--root", default="", help="可选任务定义目录（默认系统 Tasks 目录，仅诊断/离线）")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的任务")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_task_audit)

    # hijack-audit（只读巡检注册表启动劫持）
    p = sub.add_parser("hijack-audit", help="只读巡检 IFEO/Winlogon/AppInit_DLLs/AutoRun 等启动劫持")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的检查项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_hijack_audit)

    # assoc-audit（只读巡检文件关联劫持）
    p = sub.add_parser("assoc-audit", help="只读巡检文件关联/打开命令劫持（exe/bat/cmd/scr/hta/reg 等）")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的关联项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_assoc_audit)

    # net-config-audit（只读巡检代理/PAC、WinHTTP 与 Winsock LSP/NSP）
    p = sub.add_parser("net-config-audit", help="只读巡检系统代理/PAC、WinHTTP 代理、Winsock LSP 与命名空间提供程序劫持线索")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的网络配置项")
    p.add_argument("--record", action="store_true", help="记录本次快照并对比上次基线，写入变更历史（含变更者归因尝试）")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_net_config_audit)

    # net-config-history（查看网络配置变更历史与变更者）
    p = sub.add_parser("net-config-history", help="查看代理/PAC/Winsock LSP/NSP/WinHTTP/DNS/NRPT/默认路由/网关 ARP/hosts 变更历史与变更者")
    p.add_argument("--limit", type=int, default=50, help="最多显示多少条")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_net_config_history)

    # persistence-audit（只读巡检 LSA 包/凭据提供程序/打印驱动持久化）
    p = sub.add_parser("persistence-audit", help="只读巡检 LSA 包、凭据提供程序与打印监视器/处理器持久化")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的持久化项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_persistence_audit)

    # baseline-audit（只读巡检系统安全基线）
    p = sub.add_parser("baseline-audit", help="只读巡检 UAC/Defender 策略与排除项/SmartScreen/防火墙/SMBv1/RDP 等安全基线与加固建议")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的基线项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_baseline_audit)

    # wmi-audit（只读巡检 WMI 事件订阅持久化）
    p = sub.add_parser("wmi-audit", help="只读巡检 WMI 事件订阅持久化（事件过滤器/消费者/绑定）")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的订阅项（如 Windows 内置 SCM 订阅）")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_wmi_audit)

    # bits-audit（只读巡检 BITS 后台传输任务持久化/下载执行）
    p = sub.add_parser("bits-audit", help="只读巡检 BITS 后台传输任务持久化（NotifyCmdLine/可疑载荷/下载来源）")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的正常 BITS 任务")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_bits_audit)

    # boot-audit（只读巡检 BIOS/UEFI 启动链与 MBR/GPT/VBR 引导区）
    p = sub.add_parser("boot-audit", help="只读巡检 BIOS/UEFI 启动链、Secure Boot、MBR/GPT/VBR 引导区与基线变化")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的正常启动链文件/固件项")
    p.add_argument("--record", action="store_true", help="把本次快照写入基线并对比历史变化")
    p.add_argument("--no-verify", action="store_true", help="跳过启动链文件 Authenticode 验签")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_boot_audit)

    # boot-history（引导区/固件基线变更历史）
    p = sub.add_parser("boot-history", help="查看 BIOS/引导区基线变更历史")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_boot_history)

    # path-audit（只读巡检 PATH/环境变量/App Paths 劫持）
    p = sub.add_parser("path-audit", help="只读巡检 PATH、ComSpec/PSModulePath 环境变量与 App Paths 劫持")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的路径/环境变量项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_path_audit)

    # dns-audit（只读巡检网卡/全局/组策略 DNS、NRPT 与浏览器 DoH）
    p = sub.add_parser("dns-audit", help="只读巡检网卡/全局/组策略 DNS、NRPT 名称解析策略与浏览器安全 DNS（DoH）")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的 DNS/NRPT/DoH 项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_dns_audit)

    # route-audit（只读巡检 IPv4 默认路由与 ARP 网关邻居缓存）
    p = sub.add_parser("route-audit", help="只读巡检 IPv4 默认路由与 ARP 网关/邻居缓存劫持线索")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的路由/ARP 项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_route_audit)

    # browser-audit（只读巡检浏览器策略与扩展劫持）
    p = sub.add_parser("browser-audit", help="只读巡检 Edge/Chrome 策略（主页/扩展/代理/DoH）与扩展劫持线索")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的浏览器策略/扩展项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_browser_audit)

    # startup-risk-audit（只读巡检 Run/RunOnce 与启动目录项风险）
    p = sub.add_parser("startup-risk-audit", help="只读巡检注册表 Run/RunOnce 与启动目录项风险")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的启动项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_startup_risk_audit)

    # com-audit（只读巡检 HKCU COM 服务器注册覆盖 HKLM 的 CLSID 劫持）
    p = sub.add_parser("com-audit", help="只读巡检 COM 服务器注册劫持（HKCU 覆盖 HKLM 的 CLSID）")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的 COM 注册项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_com_audit)

    # firewall-audit（只读巡检 Windows 防火墙入站规则与 PortProxy 端口转发）
    p = sub.add_parser("firewall-audit", help="只读巡检 Windows 防火墙入站允许规则与 netsh portproxy 端口转发")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的防火墙规则/端口转发项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_firewall_audit)

    # shellex-audit（只读巡检 Shell 扩展/BHO/COM 劫持）
    p = sub.add_parser("shellex-audit", help="只读巡检 Shell 扩展处理程序、ShellExecuteHooks、BHO 与 COM 劫持线索")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的 Shell 扩展/BHO 项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_shellex_audit)

    # smb-audit（只读巡检 SMB 共享暴露与 SMB/LSA 安全设置）
    p = sub.add_parser("smb-audit", help="只读巡检本机 SMB 共享路径/ACL 与 SMB/LSA 安全设置")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的共享与设置项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_smb_audit)

    # driver-audit（只读巡检内核/文件系统驱动服务配置）
    p = sub.add_parser("driver-audit", help="只读巡检内核/文件系统/识别器驱动服务 ImagePath 与启动配置")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的驱动服务项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_driver_audit)

    # injection-audit（只读巡检 AppCertDlls/AeDebug/WER LocalDumps/BootExecute 配置）
    p = sub.add_parser("injection-audit", help="只读巡检 AppCertDlls、AeDebug、WER LocalDumps 与 BootExecute 配置")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含系统默认/未发现问题的配置项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_injection_audit)

    # uac-audit（只读巡检 UAC/Shell 命令覆盖与辅助功能系统程序）
    p = sub.add_parser("uac-audit", help="只读巡检 UAC/Shell 命令覆盖与辅助功能系统程序签名/身份")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含系统默认/未发现问题的配置项与程序")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_uac_audit)

    # network-stack-audit（只读巡检 LLMNR/mDNS/NetBIOS/IPv6 过渡/网络提供程序/Netsh 辅助 DLL）
    p = sub.add_parser("network-stack-audit", help="只读巡检 LLMNR/mDNS、NetBIOS/NetBT、IPv6 过渡隧道、网络提供程序与 Netsh 辅助 DLL")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含正常配置项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_network_stack_audit)

    # cert-audit（只读巡检受信任根证书信任库 MITM 线索）
    p = sub.add_parser("cert-audit", help="只读巡检本机/当前用户受信任根证书（未知自签名根/MITM 代理根/弱密码学）")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的根证书")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_cert_audit)

    # office-audit（只读巡检 Office 宏安全设置、受信任位置与加载项）
    p = sub.add_parser("office-audit", help="只读巡检 Office 宏安全设置（VBAWarnings/AccessVBOM）、受信任位置与 COM/VBA 加载项")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的 Office 设置/受信任位置/加载项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_office_audit)

    # native-messaging-audit（只读巡检浏览器本机消息宿主 NativeMessagingHosts）
    p = sub.add_parser("native-messaging-audit", help="只读巡检 Chrome/Edge/Firefox/Chromium/Brave 本机消息宿主注册与清单")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的本机消息宿主")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_native_messaging_audit)

    # remote-access-audit（只读巡检 RDP/远程协助/远程服务与 OpenSSH 配置/授权公钥）
    p = sub.add_parser("remote-access-audit", help="只读巡检 RDP/远程协助/远程访问服务与 OpenSSH sshd_config/授权公钥")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的远程访问配置/公钥")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_remote_access_audit)

    # credential-audit（只读巡检自动登录明文口令/WDigest/无人值守安装残留凭据）
    p = sub.add_parser("credential-audit", help="只读巡检自动登录明文口令、WDigest 明文缓存与无人值守安装残留凭据")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的凭据配置项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_credential_audit)

    # ps-audit（只读巡检 PowerShell 配置文件/日志策略/执行策略）
    p = sub.add_parser("ps-audit", help="只读巡检 PowerShell 配置文件高置信度恶意指标、日志策略与执行策略")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的配置项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_ps_audit)

    # logon-autostart-audit（只读巡检 Active Setup / 屏保 / 组策略登录启动脚本）
    p = sub.add_parser("logon-autostart-audit",
                       help="只读巡检 Active Setup、屏幕保护程序与组策略登录/启动脚本")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的入口")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_logon_autostart_audit)

    # appcompat-audit（只读巡检应用兼容性垫片与兼容层设置）
    p = sub.add_parser("appcompat-audit",
                       help="只读巡检应用兼容性数据库/垫片（InstalledSDB/Custom）与兼容层设置（Layers）")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的配置项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_appcompat_audit)

    # svchost-audit（只读巡检 svchost 托管服务 ServiceDll 与服务组成员）
    p = sub.add_parser("svchost-audit",
                       help="只读巡检 svchost 托管服务的 ServiceDll 路径与 Svchost 服务组成员清单")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的服务/组成员")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_svchost_audit)

    # pending-ops-audit（只读检查待重启文件操作队列）
    p = sub.add_parser("pending-ops-audit",
                       help="只读检查 PendingFileRenameOperations 待重启文件删除/移动队列")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的项")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_pending_ops_audit)

    # firefox-audit（只读巡检 Firefox 策略与配置文件劫持）
    p = sub.add_parser("firefox-audit",
                       help="只读巡检 Firefox 策略（注册表/policies.json）与配置目录 prefs.js/user.js")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的策略/配置")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_firefox_audit)

    # browser-hijack-audit（只读巡检浏览器外部扩展与快捷方式参数）
    p = sub.add_parser("browser-hijack-audit",
                       help="只读巡检 Edge/Chrome 等外部扩展注册项与浏览器快捷方式参数劫持")
    p.add_argument("--limit", type=int, default=200, help="最多显示多少条")
    p.add_argument("--all", action="store_true", help="包含未发现问题的快捷方式/扩展")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_browser_hijack_audit)

    # YARA 规则审计（只读；不修改规则）
    p = sub.add_parser("rules", help="YARA 规则审计/优化检查（只读）")
    rsub = p.add_subparsers(dest="rules_action", required=True)
    r = rsub.add_parser("audit", help="检查编译/metadata/重名/性能陷阱")
    r.add_argument("--rules-dir", action="append", default=[],
                   help="规则目录或文件，可重复；默认 data/rules 与外部规则目录")
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_rules)
    r = rsub.add_parser("sign", help="用 ML-DSA-65 签名规则清单")
    r.add_argument("--rules-dir", action="append", default=[])
    r.add_argument("--base", default="", help="清单相对路径基准，默认项目根")
    r.add_argument("--manifest", default="")
    r.add_argument("--signature", default="")
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_rules)
    r = rsub.add_parser("verify", help="校验 ML-DSA-65 规则清单与文件哈希")
    r.add_argument("--rules-dir", action="append", default=[])
    r.add_argument("--base", default="")
    r.add_argument("--manifest", default="")
    r.add_argument("--signature", default="")
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_rules)

    # brewtotal（平台常驻引擎）
    p = sub.add_parser("brewtotal", help="BrewTotal 平台常驻引擎（stdin/stdout NDJSON）")
    p.add_argument("--log-file", default=None,
                   help="内部日志文件（默认 data/logs/brewtotal-engine.log）")
    p.set_defaults(func=cmd_brewtotal)

    # oneclick（进程内一键脱壳）
    p = sub.add_parser("oneclick", help="一键脱壳（容器/UPX/通用模拟/VM 重建）")
    p.add_argument("inputs", nargs="+", help="PE/容器文件")
    p.add_argument("-o", "--output", help="输出目录")
    p.add_argument("--depth", type=int, default=2, help="递归深度")
    p.add_argument("--max-seconds", type=float, default=30.0, help="每个输入的时间上限")
    p.add_argument("--scan", action="store_true", help="对有效 PE 候选跑 ScanEngine")
    p.add_argument("--upx", help="upx.exe 路径（默认自动查找）")
    p.set_defaults(func=cmd_oneclick)

    # gui
    p = sub.add_parser("gui", help="启动图形界面（默认 WebView2）")
    p.add_argument("path", nargs="?", help="启动时预填的扫描路径")
    p.add_argument("--backend", choices=["webview", "qt"], default="webview",
                   help="界面后端：webview=WebView2(默认)，qt=PyQt5")
    p.set_defaults(func=cmd_gui)

    return parser


# ------------------------------------------------------------------ port-audit / autorun-audit
def cmd_port_audit(args: argparse.Namespace) -> int:
    """只读巡检本机监听端口暴露风险；不发包、不改防火墙。"""
    import json as _json

    from ..scan import netmon

    data = netmon.audit_listening_ports(limit=getattr(args, "limit", 200))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    items = data.get("items") or []
    print(f"监听端口巡检：共 {data.get('total', len(items))} 个，"
          f"非回环暴露 {data.get('exposed', 0)} 个，高危 {data.get('high_risk', 0)} 个")
    for item in items:
        mark = {"critical": "严重", "high": "高危", "medium": "中危",
                "low": "低危", "info": "本机"}.get(item.get("severity"), "提示")
        print(f"  [{mark}] {item.get('rule_hint', '')}  {item.get('process') or 'PID ' + str(item.get('pid', 0))}"
              f"  {item.get('exposure_label', '')}  {item.get('risk_reason', '')}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_autorun_audit(args: argparse.Namespace) -> int:
    """只读巡检可移动盘 autorun.inf；不执行盘内程序。"""
    import json as _json

    from ..scan import removable

    roots = list(getattr(args, "paths", []) or [])
    data = removable.audit_removable_autoruns(
        roots or None, hash_targets=bool(getattr(args, "hash_targets", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"autorun.inf 巡检：检查 {data.get('checked', 0)} 个盘，发现 {data.get('present_count', 0)} 个，"
          f"高风险 {data.get('risky_count', 0)} 个")
    policy = data.get("policy") or {}
    if policy.get("supported"):
        print("系统策略提示：可移动盘自动运行" + ("已禁用。" if policy.get("removable_autorun_disabled") else "未检测到禁用策略值。"))
    for item in data.get("findings") or []:
        print(f"  [{item.get('severity', 'low')}] {item.get('drive', '')} autorun.inf"
              f"  {'；'.join(item.get('reasons') or [])}")
        for command in item.get("commands") or []:
            print(f"      {command.get('command', '')}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_service_audit(args: argparse.Namespace) -> int:
    """只读巡检服务/驱动配置；不修改注册表、不启停服务。"""
    import json as _json

    from ..scan import service_audit

    data = service_audit.audit_services(
        limit=getattr(args, "limit", 200), include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"服务/驱动巡检：共 {data.get('total', 0)} 个，风险 {data.get('risky_count', 0)} 个，"
          f"失效 {data.get('invalid_count', 0)} 个，正常 {data.get('clean_count', 0)} 个")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "invalid": "失效/损坏",
              "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('name', '')}"
              f" ({item.get('kind', 'service')}, {item.get('start_label', '')})"
              f"  {item.get('image_path', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_hosts_audit(args: argparse.Namespace) -> int:
    """只读巡检 hosts 映射与路径劫持线索；不修改文件或注册表。"""
    import json as _json

    from ..scan import hosts_guard

    path = str(getattr(args, "file", "") or "").strip() or None
    dbp = getattr(args, "data_base_path", None)
    data = hosts_guard.audit_hosts(path=path, data_base_path=(str(dbp) if dbp else None))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    if not data.get("present") and data.get("severity", "none") == "none":
        print(f"未发现 hosts 文件：{data.get('path', '')}")
        return 0
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "none": "正常"}
    print(f"Hosts 巡检：[{labels.get(data.get('severity'), data.get('severity'))}] "
          f"{data.get('path', '')}，共 {data.get('entries_count', 0)} 条映射，"
          f"外部映射 {data.get('external_mappings', 0)} 条")
    for reason in data.get("reasons") or []:
        print(f"  - {reason}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_task_audit(args: argparse.Namespace) -> int:
    """只读巡检计划任务定义；不注册、不运行、不删除任务。"""
    import json as _json

    from ..scan import task_audit

    root = str(getattr(args, "root", "") or "").strip() or None
    data = task_audit.audit_tasks(
        root=root, limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"计划任务巡检：共 {data.get('total', 0)} 个，风险 {data.get('risky_count', 0)} 个，"
          f"失效 {data.get('invalid_count', 0)} 个，正常 {data.get('clean_count', 0)} 个")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('name', '')}"
              f" ({item.get('user_id', '')}, {item.get('run_level', '')})"
              f"  {item.get('command', '')} {item.get('arguments', '')}".rstrip())
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_hijack_audit(args: argparse.Namespace) -> int:
    """只读巡检注册表启动劫持；不修改/删除任何键值。"""
    import json as _json

    from ..scan import startup_hijack

    data = startup_hijack.audit_hijacks(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"启动劫持巡检：共检查 {data.get('total', 0)} 项，风险 {data.get('risky_count', 0)} 项，"
          f"失效 {data.get('invalid_count', 0)} 项，正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('location', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_assoc_audit(args: argparse.Namespace) -> int:
    """只读巡检文件关联劫持；不修改注册表、不执行命令。"""
    import json as _json

    from ..scan import assoc_guard

    data = assoc_guard.audit_associations(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"文件关联巡检：共检查 {data.get('total', 0)} 项，风险 {data.get('risky_count', 0)} 项，"
          f"失效 {data.get('invalid_count', 0)} 项，正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('name', '')} "
              f"({item.get('hive', '')}) = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_net_config_audit(args: argparse.Namespace) -> int:
    """只读巡检代理/PAC、WinHTTP 代理与 Winsock LSP；不修改网络配置、不加载 DLL。"""
    import json as _json

    from ..scan import net_config_guard

    data = net_config_guard.audit_network_settings(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "record", False) and data.get("ok"):
        try:
            from ..scan import network_change_log

            data["change_record"] = network_change_log.record_network_snapshot()
        except Exception as exc:  # noqa: BLE001
            data["change_record"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"网络配置巡检：共检查 {data.get('total', 0)} 项，风险 {data.get('risky_count', 0)} 项，"
          f"失效 {data.get('invalid_count', 0)} 项，正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('location', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    rec = data.get("change_record")
    if rec:
        if not rec.get("ok"):
            print(f"变更记录失败：{rec.get('error', '未知错误')}")
        elif rec.get("initialized"):
            print(f"已建立网络配置变更基线（历史记录 {rec.get('history_count', 0)} 条）")
        elif rec.get("changed"):
            entry = rec.get("entry") or {}
            print(f"检测到 {rec.get('changes_count', 0)} 项变更，已写入变更历史：")
            for change in rec.get("changes") or []:
                print(f"  - [{change.get('severity', '')}] {change.get('summary', '')}")
            changed_by = (entry.get("changed_by") or {})
            print(f"  变更者：{changed_by.get('display', '未归因')}")
            if changed_by.get("note"):
                print(f"      {changed_by['note']}")
        else:
            print("与上次基线一致，无变更")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_net_config_history(args: argparse.Namespace) -> int:
    """查看代理/PAC/Winsock LSP/WinHTTP/DNS/NRPT/默认路由/hosts 变更历史与变更者归因。"""
    import json as _json

    from ..scan import network_change_log

    data = network_change_log.network_change_history(limit=getattr(args, "limit", 50))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"读取失败：{data.get('error', '未知错误')}")
        return 1
    print(f"网络配置变更历史：共 {data.get('total', 0)} 条，基线时间 {data.get('baseline_at') or '未建立'}")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}
    for entry in data.get("items") or []:
        print(f"  [{labels.get(entry.get('risk_severity'), entry.get('risk_severity', '提示'))}] "
              f"{entry.get('detected_at', '')}  {entry.get('summary', '')}")
        changed_by = entry.get("changed_by") or {}
        print(f"      变更者：{changed_by.get('display', '未归因')}")
        if changed_by.get("note"):
            print(f"      {changed_by['note']}")
        for change in entry.get("changes") or []:
            print(f"      - {change.get('category_label', change.get('category', ''))}："
                  f"{change.get('summary', '')}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_persistence_audit(args: argparse.Namespace) -> int:
    """只读巡检 LSA 包、凭据提供程序与打印驱动持久化；不修改注册表、不加载 DLL。"""
    import json as _json

    from ..scan import persistence_guard

    data = persistence_guard.audit_persistence(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"持久化巡检：共检查 {data.get('total', 0)} 项，风险 {data.get('risky_count', 0)} 项，"
          f"失效 {data.get('invalid_count', 0)} 项，正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_baseline_audit(args: argparse.Namespace) -> int:
    """只读巡检系统安全基线并输出可操作加固建议；不修改任何系统设置。"""
    import json as _json

    from ..scan import baseline_guard

    data = baseline_guard.audit_baseline(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"安全基线巡检：共检查 {data.get('total', 0)} 项，风险 {data.get('risky_count', 0)} 项，"
          f"失效 {data.get('invalid_count', 0)} 项，正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f" · {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
        if item.get("advice"):
            print(f"      建议：{item['advice']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_wmi_audit(args: argparse.Namespace) -> int:
    """只读巡检 WMI 事件订阅持久化；不修改/删除订阅、不执行消费者命令或脚本。"""
    import json as _json

    from ..scan import wmi_guard

    data = wmi_guard.audit_wmi_subscriptions(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"WMI 事件订阅巡检：共检查 {data.get('total', 0)} 项（过滤器 {data.get('filters_count', 0)} / "
          f"消费者 {data.get('consumers_count', 0)} / 绑定 {data.get('bindings_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_bits_audit(args: argparse.Namespace) -> int:
    """只读巡检 BITS 后台传输任务持久化；不修改/完成/取消任务、不执行通知命令。"""
    import json as _json

    from ..scan import bits_guard

    data = bits_guard.audit_bits_jobs(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    scopes = data.get("scope_counts") or {}
    print(f"BITS 任务巡检：共检查 {data.get('total', 0)} 项"
          f"（当前用户 {scopes.get('current_user', 0)} / 全部用户 {scopes.get('all_users', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] "
              f"{item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    for note in data.get("notes") or []:
        print(f"  提示：{note}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_boot_audit(args: argparse.Namespace) -> int:
    """只读巡检 BIOS/UEFI 启动链与 MBR/GPT/VBR 引导区（可选记录基线）。"""
    import json as _json

    from ..scan import boot_guard

    data = boot_guard.audit_boot(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)),
        record=bool(getattr(args, "record", False)),
        verify_files=not bool(getattr(args, "no_verify", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2, default=str))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"BIOS/引导区巡检：共检查 {data.get('total', 0)} 项"
          f"（风险 {data.get('risky_count', 0)} / 失效 {data.get('invalid_count', 0)} / "
          f"正常 {data.get('clean_count', 0)}），引擎 {data.get('engine', '')}")
    fw = data.get("firmware") or {}
    if fw:
        print(f"  固件模式：{fw.get('firmware_type', 'unknown')}；Secure Boot：{fw.get('secure_boot')}；"
              f"TestSigning：{fw.get('testsigning')}；DEBUG：{fw.get('debug_boot')}；"
              f"HVCI：{fw.get('hvci_enabled')}；RunAsPPL：{fw.get('run_as_ppl')}")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] "
              f"{item.get('kind_label', item.get('kind', ''))}  {item.get('name', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
        if item.get("advice"):
            print(f"      建议：{item['advice']}")
    baseline = data.get("baseline") or {}
    if baseline.get("status"):
        print(f"  基线：{baseline.get('status')}（变更 {len(baseline.get('changes') or [])} 项）")
    for note in data.get("notes") or []:
        print(f"  提示：{note}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_boot_history(args: argparse.Namespace) -> int:
    """查看 BIOS/引导区基线变更历史。"""
    import json as _json

    from ..scan import boot_guard

    data = boot_guard.boot_history(limit=getattr(args, "limit", 50))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2, default=str))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"读取失败：{data.get('error', '未知错误')}")
        return 1
    print(f"引导区基线历史：{data.get('total', 0)} 条（基线时间 {data.get('baseline_at') or '未建立'}）")
    for item in data.get("items") or []:
        print(f"  [{item.get('time', '')}] {item.get('event', '')} "
              f"(+{len(item.get('added') or [])} / -{len(item.get('removed') or [])} / "
              f"~{len(item.get('changed') or [])})")
        for change in (item.get("changes") or [])[:12]:
            print(f"      {change.get('severity', '')} {change.get('code', '')}: "
                  f"{change.get('target', '')} {change.get('old', '')} -> {change.get('new', '')}")
    return 0


def cmd_path_audit(args: argparse.Namespace) -> int:
    """只读巡检 PATH/环境变量/App Paths 劫持；不修改注册表或环境变量。"""
    import json as _json

    from ..scan import path_guard

    data = path_guard.audit_path_environment(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"PATH/环境变量巡检：共检查 {data.get('total', 0)} 项，风险 {data.get('risky_count', 0)} 项，"
          f"失效 {data.get('invalid_count', 0)} 项，正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_dns_audit(args: argparse.Namespace) -> int:
    """只读巡检网卡/全局/组策略 DNS、NRPT 与浏览器 DoH；不修改配置、不发起网络请求。"""
    import json as _json

    from ..scan import dns_guard

    data = dns_guard.audit_dns_settings(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"DNS/NRPT/DoH 巡检：共检查 {data.get('total', 0)} 项（网卡 {data.get('interfaces_count', 0)} / "
          f"NRPT {data.get('nrpt_count', 0)} / 浏览器 DoH {data.get('browser_doh_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_route_audit(args: argparse.Namespace) -> int:
    """只读巡检 IPv4 默认路由与 ARP 网关/邻居缓存；不修改路由表、不发送网络请求。"""
    import json as _json

    from ..scan import network_route_guard

    data = network_route_guard.audit_network_routes(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"默认路由/ARP 巡检：共检查 {data.get('total', 0)} 项（默认路由 {data.get('routes_count', 0)} / "
          f"邻居 {data.get('neighbors_count', 0)} / 接口地址 {data.get('addresses_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_browser_audit(args: argparse.Namespace) -> int:
    """只读巡检浏览器策略与扩展；不修改策略/扩展，不联网、不执行扩展代码。"""
    import json as _json

    from ..scan import browser_guard

    data = browser_guard.audit_browser_settings(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"浏览器策略/扩展巡检：共检查 {data.get('total', 0)} 项（策略 {data.get('policy_count', 0)} / "
          f"扩展 {data.get('extension_count', 0)}），风险 {data.get('risky_count', 0)} 项，"
          f"失效 {data.get('invalid_count', 0)} 项，正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_startup_risk_audit(args: argparse.Namespace) -> int:
    """只读巡检 Run/RunOnce 与启动目录项；不修改/禁用启动项、不执行命令。"""
    import json as _json

    from ..scan import startup_risk_guard

    data = startup_risk_guard.audit_startup_items(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"启动项巡检：共检查 {data.get('total', 0)} 项（注册表 {data.get('run_key_count', 0)} / "
          f"启动目录 {data.get('startup_folder_count', 0)}），风险 {data.get('risky_count', 0)} 项，"
          f"失效 {data.get('invalid_count', 0)} 项，正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_shellex_audit(args: argparse.Namespace) -> int:
    """只读巡检 Shell 扩展/BHO/COM 劫持；不加载 DLL、不修改注册表。"""
    import json as _json

    from ..scan import shellex_guard

    data = shellex_guard.audit_shellex(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"Shell 扩展/BHO 劫持巡检：共检查 {data.get('total', 0)} 项"
          f"（处理程序/钩子 {data.get('handler_count', 0)} / ShellExecuteHooks 与 BHO {data.get('hook_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        extra = f"（聚合 {item['clsid_count']} 个 CLSID）" if item.get("clsid_count") else ""
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')}{extra} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_smb_audit(args: argparse.Namespace) -> int:
    """只读巡检 SMB 共享暴露与安全设置；不修改共享/ACL/注册表、不连接远端共享。"""
    import json as _json

    from ..scan import smb_guard

    data = smb_guard.audit_smb_settings(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"SMB 共享与安全设置巡检：共检查 {data.get('total', 0)} 项"
          f"（共享 {data.get('share_count', 0)} 个：自定义 {data.get('custom_share_count', 0)} / "
          f"内置 {data.get('special_share_count', 0)}；设置 {data.get('setting_count', 0)} 项），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_driver_audit(args: argparse.Namespace) -> int:
    """只读巡检内核/文件系统/识别器驱动服务；不加载/卸载驱动、不启停服务、不修改注册表。"""
    import json as _json

    from ..scan import driver_guard

    data = driver_guard.audit_driver_services(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"驱动服务巡检：共检查 {data.get('total', 0)} 项（内核驱动 {data.get('kernel_driver_count', 0)} / "
          f"文件系统驱动 {data.get('filesystem_driver_count', 0)} / "
          f"识别器驱动 {data.get('recognizer_driver_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        extra = f"（{item['display_name']}）" if item.get("display_name") else ""
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')}{extra} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_injection_audit(args: argparse.Namespace) -> int:
    """只读巡检注入/调试配置面；不修改注册表、不加载 DLL、不执行调试器、不触发转储。"""
    import json as _json

    from ..scan import injection_guard

    data = injection_guard.audit_injection_settings(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"注入与调试配置巡检：共检查 {data.get('total', 0)} 项"
          f"（AppCertDlls / AeDebug / WER LocalDumps / BootExecute），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_uac_audit(args: argparse.Namespace) -> int:
    """只读巡检 UAC/Shell 命令覆盖与辅助功能系统程序；不修改注册表/文件、不执行命令。"""
    import json as _json

    from ..scan import uac_guard

    data = uac_guard.audit_uac_hijacks(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"UAC 提权与辅助功能巡检：共检查 {data.get('total', 0)} 项"
          f"（Shell 命令覆盖 {data.get('uac_override_count', 0)} 项 / "
          f"辅助功能程序 {data.get('accessibility_binary_count', 0)} 个），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_network_stack_audit(args: argparse.Namespace) -> int:
    """只读巡检网络协议栈与提供程序；不修改注册表/网络、不加载 DLL、不调用 netsh。"""
    import json as _json

    from ..scan import network_stack_guard

    data = network_stack_guard.audit_network_stack(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    kc = data.get("kind_counts") or {}
    llmnr_mdns = int(kc.get("llmnr", 0)) + int(kc.get("mdns", 0))
    netbios = int(kc.get("netbios", 0)) + int(kc.get("netbt_global", 0))
    print(f"网络协议栈与网络提供程序巡检：共检查 {data.get('total', 0)} 项"
          f"（LLMNR/mDNS {llmnr_mdns} 项 / NetBIOS 与 NetBT {netbios} 项 / "
          f"IPv6 过渡 {kc.get('ipv6_transition', 0)} 项 / 网络提供程序 {kc.get('network_provider', 0)} 个 / "
          f"Netsh 辅助 DLL {kc.get('netsh_helper', 0)} 个），风险 {data.get('risky_count', 0)} 项，"
          f"失效 {data.get('invalid_count', 0)} 项，低危 {data.get('low_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
        if item.get("advice"):
            print(f"      建议：{item['advice']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_cert_audit(args: argparse.Namespace) -> int:
    """只读巡检受信任根证书信任库；不导入/导出/删除证书、不修改信任库、不发起网络请求。"""
    import json as _json

    from ..scan import cert_guard

    data = cert_guard.audit_root_certs(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"受信任根证书巡检：共检查 {data.get('total', 0)} 项（本机 {data.get('machine_count', 0)} / "
          f"当前用户 {data.get('user_count', 0)}），风险 {data.get('risky_count', 0)} 项，"
          f"失效 {data.get('invalid_count', 0)} 项，正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_office_audit(args: argparse.Namespace) -> int:
    """只读巡检 Office 宏安全设置/受信任位置/加载项；不修改 Office 设置、不执行宏、不加载 DLL。"""
    import json as _json

    from ..scan import office_guard

    data = office_guard.audit_office_settings(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"Office 宏/受信任位置/加载项巡检：共检查 {data.get('total', 0)} 项（宏设置 {data.get('setting_count', 0)} / "
          f"受信任位置 {data.get('trusted_location_count', 0)} / 加载项 {data.get('addin_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_native_messaging_audit(args: argparse.Namespace) -> int:
    """只读巡检浏览器本机消息宿主；不修改注册表/清单、不执行宿主程序、不启动浏览器。"""
    import json as _json

    from ..scan import native_messaging_guard

    data = native_messaging_guard.audit_native_messaging_hosts(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"本机消息宿主巡检：共检查 {data.get('total', 0)} 项（按宿主与清单聚合），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        browsers = "/".join(item.get("browsers") or []) or item.get("browser", "")
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} ({item.get('hive', '')}; {browsers}) = "
              f"{item.get('target') or item.get('manifest_path') or item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_remote_access_audit(args: argparse.Namespace) -> int:
    """只读巡检远程访问面与 OpenSSH；不修改配置、不启停服务、不连接远程主机。"""
    import json as _json

    from ..scan import remote_access_guard

    data = remote_access_guard.audit_remote_access(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"远程访问/OpenSSH 巡检：共检查 {data.get('total', 0)} 项"
          f"（RDP {data.get('rdp_count', 0)} / 远程服务 {data.get('remote_service_count', 0)} / "
          f"sshd_config {data.get('sshd_config_count', 0)} / 授权公钥 {data.get('authorized_key_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_credential_audit(args: argparse.Namespace) -> int:
    """只读巡检凭据暴露面；不修改注册表/文件、不回显任何口令、不联网。"""
    import json as _json

    from ..scan import credential_guard

    data = credential_guard.audit_credential_exposure(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"凭据暴露面巡检：共检查 {data.get('total', 0)} 项"
          f"（自动登录 {data.get('autologon_count', 0)} / WDigest {data.get('wdigest_count', 0)} / "
          f"无人值守残留 {data.get('unattend_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_ps_audit(args: argparse.Namespace) -> int:
    """只读巡检 PowerShell 配置文件与策略；不运行脚本、不修改配置、不联网。"""
    import json as _json

    from ..scan import ps_guard

    data = ps_guard.audit_ps_settings(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"PowerShell 配置巡检：共检查 {data.get('total', 0)} 项"
          f"（配置文件 {data.get('profile_count', 0)} / 日志策略 {data.get('logging_count', 0)} / "
          f"执行策略 {data.get('execution_policy_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_logon_autostart_audit(args: argparse.Namespace) -> int:
    """只读巡检 Active Setup、屏幕保护程序与组策略登录/启动脚本；不执行任何命令。"""
    import json as _json

    from ..scan import logon_autostart_guard

    data = logon_autostart_guard.audit_logon_autostart(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"登录阶段自动执行点巡检：共检查 {data.get('total', 0)} 项"
          f"（Active Setup {data.get('active_setup_count', 0)} / 屏保 {data.get('screensaver_count', 0)} / "
          f"组策略脚本 {data.get('gpo_script_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_appcompat_audit(args: argparse.Namespace) -> int:
    """只读巡检应用兼容性垫片与兼容层；不加载 SDB、不修改注册表、不执行程序。"""
    import json as _json

    from ..scan import appcompat_guard

    data = appcompat_guard.audit_appcompat(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"应用兼容性巡检：共检查 {data.get('total', 0)} 项"
          f"（数据库 {data.get('sdb_count', 0)} / 垫片引用 {data.get('custom_shim_count', 0)} / "
          f"兼容层 {data.get('compat_layer_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_svchost_audit(args: argparse.Namespace) -> int:
    """只读巡检 svchost 托管服务 ServiceDll 与服务组配置；不加载 DLL、不启停服务。"""
    import json as _json

    from ..scan import svchost_guard

    data = svchost_guard.audit_svchost(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"svchost 托管服务巡检：共检查 {data.get('total', 0)} 项"
          f"（ServiceDll {data.get('service_dll_count', 0)} / 宿主服务组配置 {data.get('svchost_host_count', 0)} / "
          f"组成员 {data.get('svchost_member_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_pending_ops_audit(args: argparse.Namespace) -> int:
    """只读检查待重启文件操作队列；不修改/清空队列、不注册新操作、不重启系统。"""
    import json as _json

    from ..scan import pending_ops_guard

    data = pending_ops_guard.audit_pending_ops(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"待重启文件操作巡检：共 {data.get('entry_count', 0)} 个条目"
          f"（待删除聚合 {data.get('pending_delete_count', 0)} 项 / 待移动 {data.get('pending_rename_count', 0)} 项），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_firefox_audit(args: argparse.Namespace) -> int:
    """只读巡检 Firefox 策略与配置文件劫持；不修改配置、不启动浏览器、不联网。"""
    import json as _json

    from ..scan import firefox_guard

    data = firefox_guard.audit_firefox(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"Firefox 策略与配置巡检：共检查 {data.get('total', 0)} 项"
          f"（策略 {data.get('policy_count', 0)} / 配置目录 {data.get('profile_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_browser_hijack_audit(args: argparse.Namespace) -> int:
    """只读巡检浏览器外部扩展与快捷方式参数；不修改系统、不启动浏览器。"""
    import json as _json

    from ..scan import browser_hijack_guard

    data = browser_hijack_guard.audit_browser_hijacks(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"浏览器快捷方式与外部扩展巡检：共检查 {data.get('total', 0)} 项"
          f"（外部扩展 {data.get('external_extension_count', 0)} / 浏览器快捷方式 {data.get('browser_shortcut_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_com_audit(args: argparse.Namespace) -> int:
    """只读巡检 COM 劫持与 Shell 扩展；不修改注册表、不加载 DLL、不实例化 COM。"""
    import json as _json

    from ..scan import com_hijack_guard

    data = com_hijack_guard.audit_com_hijacks(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"COM 劫持巡检：共检查 {data.get('total', 0)} 项外部注册（按服务器聚合），"
          f"风险 {data.get('risky_count', 0)} 项，"
          f"失效 {data.get('invalid_count', 0)} 项，正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('target') or item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
    if data.get("note"):
        print(data["note"])
    return 0


def cmd_firewall_audit(args: argparse.Namespace) -> int:
    """只读巡检防火墙入站允许规则与 PortProxy 端口转发；不修改规则、不探测端口。"""
    import json as _json

    from ..scan import firewall_guard

    data = firewall_guard.audit_firewall_settings(
        limit=getattr(args, "limit", 200),
        include_clean=bool(getattr(args, "all", False)))
    if getattr(args, "json", False):
        print(_json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1
    if not data.get("ok"):
        print(f"巡检失败：{data.get('error', '未知错误')}")
        return 1
    print(f"防火墙/端口转发巡检：共检查 {data.get('total', 0)} 项（规则 {data.get('rule_count', 0)} / "
          f"端口转发 {data.get('portproxy_count', 0)}；已启用入站允许 {data.get('active_inbound_allow_count', 0)}），"
          f"风险 {data.get('risky_count', 0)} 项，失效 {data.get('invalid_count', 0)} 项，"
          f"正常 {data.get('clean_count', 0)} 项")
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
              "invalid": "失效/损坏", "none": "正常"}
    for item in data.get("items") or []:
        print(f"  [{labels.get(item.get('severity'), '提示')}] {item.get('kind_label', item.get('kind', ''))}"
              f"  {item.get('name', '')} = {item.get('value', '')}")
        if item.get("risk_reason"):
            print(f"      {item['risk_reason']}")
        if item.get("advice"):
            print(f"      建议：{item['advice']}")
    if data.get("note"):
        print(data["note"])
    return 0


# ------------------------------------------------------------------ cloudmirror
def cmd_rules(args: argparse.Namespace) -> int:
    """只读审计/签名/校验 YARA 规则。"""
    import json as _json

    from ..config import EXTERNAL_RULE_DIRS, RULES_DIR
    from ..rules.audit import audit

    action = str(getattr(args, "rules_action", "audit") or "audit")
    dirs = [Path(item) for item in (getattr(args, "rules_dir", None) or [])]
    if not dirs:
        dirs = [RULES_DIR, *EXTERNAL_RULE_DIRS]
    if action == "audit":
        report = audit(dirs)
        if getattr(args, "json", False):
            print(_json.dumps(report, ensure_ascii=False, indent=2, default=str))
        else:
            _log(f"规则文件 {report['files']} 个 / 规则 {report['rules']} 条；"
                 f"错误 {report['errors']} / 警告 {report['warnings']}；"
                 f"MZ 门控文件 {report['mz_gated_files']} 个")
            for issue in report["issues"][:30]:
                name = f" [{issue.get('rule')}]" if issue.get("rule") else ""
                _log(f"[{issue['severity']}]{name} {issue['message']}")
            if len(report["issues"]) > 30:
                _log(f"……另有 {len(report['issues']) - 30} 条问题，用 --json 查看全部")
        return EXIT_OK if report["ok"] else EXIT_ERROR
    if action in ("sign", "verify"):
        from ..config import PROJECT_ROOT
        from ..rules import packs

        base = Path(getattr(args, "base", "") or PROJECT_ROOT)
        manifest = Path(getattr(args, "manifest", "") or (RULES_DIR / packs.MANIFEST_NAME))
        signature = Path(getattr(args, "signature", "") or
                         manifest.with_name(packs.SIGNATURE_NAME))
        try:
            if action == "sign":
                report = packs.sign(dirs, vault_root=RULES_DIR, manifest_path=manifest,
                                    signature_path=signature, base=base)
            else:
                report = packs.verify(dirs, vault_root=RULES_DIR,
                                      manifest_path=manifest,
                                      signature_path=signature, base=base)
        except Exception as exc:  # noqa: BLE001
            report = {"ok": False, "errors": [f"{type(exc).__name__}: {exc}"]}
        if getattr(args, "json", False):
            print(_json.dumps(report, ensure_ascii=False, indent=2, default=str))
        elif report.get("ok"):
            _log(f"{'签名' if action == 'sign' else '校验'}通过："
                 f"{report.get('files', 0)} 个文件 · {report.get('manifest', '')}")
        else:
            _log(f"{'签名' if action == 'sign' else '校验'}失败："
                 + "; ".join(report.get("errors") or ["未知错误"]))
        return EXIT_OK if report.get("ok") else EXIT_ERROR
    _log(f"未知 rules 子命令: {action}")
    return EXIT_ERROR


def cmd_amsi(args: argparse.Namespace) -> int:
    """AMSI Provider 的命名管道 broker / 诊断客户端。"""
    import json as _json

    from ..amsi import AmsiBroker, engine_scanner, scan_via_pipe

    action = str(getattr(args, "amsi_action", "serve") or "serve")
    if action == "scan":
        try:
            data = Path(args.file).read_bytes()
            result = scan_via_pipe(data, Path(args.file).name, pipe_name=args.pipe)
        except Exception as exc:  # noqa: BLE001
            print(_json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"},
                              ensure_ascii=False, indent=2))
            return EXIT_ERROR
        print(_json.dumps(result, ensure_ascii=False, indent=2))
        return EXIT_OK if result.get("status") in (0, 1) else EXIT_ERROR

    try:
        from ..scan.engine import ScanEngine

        engine = ScanEngine(load_config(), use_cnn=True, use_yara=True, use_enzyme=True)
        try:
            # 首次脚本扫描不要承担模型/YARA 冷加载时间；AMSI 宿主只能等很短时间。
            engine.scan_bytes(b"# DreamAV AMSI warmup\n", label="amsi://warmup",
                              detached=True)
        except Exception:
            pass
        broker = AmsiBroker(args.pipe, scanner=engine_scanner(lambda: engine),
                            on_event=lambda event: _log(f"[AMSI] {event}"))
        broker.start()
        _log(f"[AMSI] broker 已启动：{args.pipe}")
        deadline = time.time() + args.duration if args.duration and args.duration > 0 else None
        try:
            while not deadline or time.time() < deadline:
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            broker.stop()
        print(_json.dumps({"ok": True, **broker.status()}, ensure_ascii=False, indent=2))
        return EXIT_OK
    except Exception as exc:  # noqa: BLE001
        print(_json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"},
                          ensure_ascii=False, indent=2))
        return EXIT_ERROR


def cmd_cloudmirror(args: argparse.Namespace) -> int:
    """云镜 Pro：调用 SandboxCatch agent 把样本送进 VM 分析。"""
    import json as _json

    from ..cloudmirror import load_cloudmirror

    action = str(getattr(args, "cloudmirror_action", "status") or "status")
    if action in ("blocks", "block-ip", "unblock-ip", "clear-blocks"):
        from ..cloudmirror.netblock import NetworkBlocker

        blocker = NetworkBlocker()
        if action == "blocks":
            result = blocker.status()
            ok = bool(result.get("ok"))
        elif action == "block-ip":
            result = blocker.block([args.address], reason=str(args.reason or "CLI 手动封禁"))
            ok = bool(result.get("ok")) and bool(result.get("added"))
        elif action == "unblock-ip":
            result = blocker.unblock(str(args.address))
            ok = bool(result.get("ok"))
        else:
            result = blocker.clear()
            ok = bool(result.get("ok"))
        print(_json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return EXIT_OK if ok else EXIT_ERROR
    client = load_cloudmirror()
    if action == "status":
        result = client.info()
        ok = bool(result.get("ok"))
    elif action == "discover":
        result = client.discover()
        ok = bool(result.get("ok"))
    elif action == "connect":
        result = client.connect(
            name=getattr(args, "name", "") or "",
            host=getattr(args, "host", "") or "",
            port=int(getattr(args, "port", 0) or 0),
            auto=bool(getattr(args, "auto", False)),
            save=not bool(getattr(args, "no_save", False)),
        )
        ok = bool(result.get("ok"))
    elif action == "scan":
        if bool(getattr(args, "no_derivatives", False)):
            client.derivative_scan = False
        if getattr(args, "transport", None):
            client.transport = str(args.transport)
        result = client.scan_file(
            args.file,
            dynamic=bool(getattr(args, "dynamic", False)),
            duration_s=getattr(args, "duration", None),
            out_dir=getattr(args, "out", "") or None,
        ).to_dict()
        ok = result.get("status") == "completed"
    elif action == "report":
        result = client.fetch_report(args.job_id, fmt=args.format,
                                     out_dir=getattr(args, "out", "") or None)
        ok = bool(result.get("ok"))
    elif action == "cancel":
        result = client.cancel(args.job_id)
        ok = bool(result.get("ok"))
    else:
        result = {"ok": False, "error": f"未知云镜 Pro 子命令: {action}"}
        ok = False
    print(_json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return EXIT_OK if ok else EXIT_ERROR


def main(argv: list[str] | None = None) -> int:
    try:
        _setup_stdout()
        parser = build_parser()
        args = parser.parse_args(argv)
    except OSError:
        # stderr/stdout 句柄失效时 argparse 打印帮助/用法也会抛 OSError；
        # 保持 CLI 约定（内部错误返回 1），不要把 traceback 抛给调用方。
        _log("[错误] 标准输出/错误流不可用")
        return EXIT_ERROR
    log = None
    if args.command != "etf-signal":
        from ..logging_setup import setup_logging

        setup_logging(level=getattr(args, "log_level", "INFO"))
        log = __import__("logging").getLogger("dreamav.cli")
        log.info("命令: %s %s", args.command, " ".join(sys.argv[1:]))
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        _log("\n已中断")
        if log is not None:
            log.warning("用户中断")
        return EXIT_ERROR
    except Exception as exc:
        _log(f"[错误] {type(exc).__name__}: {exc}")
        if log is not None:
            log.exception("命令执行失败")
        if getattr(args, "verbose", False):
            raise
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
