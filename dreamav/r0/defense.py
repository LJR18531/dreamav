"""DreamAV R0 driver active-defence parity layer.

The self-developed ``DreamAVKernel`` driver exposes its own event stream
(process, registry, image-load and thread audit plus Ob callbacks, memory
scanner, driver-service policy and self-protection).  This module maps that
telemetry into the same normalized event vocabulary used by the WESP defence
catalogue so one rule set can reason about both backends, and publishes an
honest capability matrix for partner integration.
"""

from __future__ import annotations

from typing import Any

from ..wesp.defense import RULES, DefenseRule, evaluate_event

# Driver event type values from Protocol.h.
R0_EVENT_REGISTRY = 1
R0_EVENT_PROCESS = 2
R0_EVENT_THREAD = 3
R0_EVENT_PROCESS_EXIT = 4
R0_HANDLE_EVENT_BATCH = 64


def normalize_driver_event(event: dict[str, Any]) -> dict[str, Any] | None:
    """Convert an ``R0Client`` event dict into the shared normalized schema."""
    kind = str(event.get("type") or "").lower()
    action = str(event.get("action") or "observed").lower()
    blocked = action == "blocked"
    if kind == "process":
        return {"event": "process_create", "source": "r0", "pid": int(event.get("process_id") or 0),
                "image": str(event.get("process_path") or ""), "parent_pid": int(
                    event.get("parent_process_id") or 0),
                "blocked": blocked, "action": action}
    if kind == "registry":
        path = str(event.get("key_path") or "")
        name = "reg_set_value" if str(event.get("value_name") or "") else "reg_create_key"
        return {"event": name, "source": "r0", "path": path,
                "value_name": str(event.get("value_name") or ""), "blocked": blocked,
                "action": action, "pid": int(event.get("process_id") or 0),
                "image": str(event.get("process_path") or "")}
    if kind in ("thread", "thread_created", "created"):
        flags = int(event.get("flags") or 0)
        remote = bool(event.get("remote_create") or event.get("remote") or (flags & 0x00000001))
        return {"event": "thread_create", "source": "r0",
                "pid": int(event.get("process_id") or 0),
                "thread_id": int(event.get("thread_id") or 0),
                "creator_pid": int(event.get("creator_process_id") or 0),
                "remote": remote, "flags": flags,
                "system_creator": bool(event.get("system_creator") or (flags & 0x00000002)),
                "blocked": blocked, "action": action}
    return None


def normalize_image_event(event: dict[str, Any], process_id: int = 0) -> dict[str, Any]:
    """Convert one ``drain_image_events`` row (or image notification) to the shared schema."""
    return {"event": "process_load_image", "source": "r0", "pid": int(process_id or 0),
            "image": str(event.get("image_path") or event.get("image") or ""),
            "time": event.get("time")}


def normalize_handle_event(event: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize one Kernel object-callback access reduction/observation."""
    if not isinstance(event, dict):
        return None

    def access_mask(name: str) -> int | None:
        if name not in event or isinstance(event[name], bool) or not isinstance(event[name], int):
            return None
        value = event[name]
        return value if 0 <= value <= 0xFFFFFFFF else None

    original = access_mask("original_access")
    result = access_mask("result_access")
    flags = access_mask("flags") if "flags" in event else 0
    if original is None or result is None or flags is None:
        return None
    caller_pid = access_mask("caller_process_id")
    target_pid = access_mask("target_process_id")
    if caller_pid is None or target_pid is None:
        return None
    reduced_mask = original & ~result
    reduced = reduced_mask != 0
    memory_observed = bool(event.get("memory_guard") or (flags & 0x10))
    memory_blocked = (memory_observed and reduced and
                      bool(event.get("memory_guard_blocked") or (flags & 0x20)))
    if not reduced and not memory_observed:
        return None
    return {
        "event": "handle_access_audit", "source": "r0",
        "pid": caller_pid,
        "caller_pid": caller_pid,
        "target_pid": target_pid,
        "target_type": str(event.get("target_type") or "unknown"),
        "operation": str(event.get("operation") or "unknown"),
        "original_access": original, "result_access": result,
        "access_reduced_mask": reduced_mask,
        "flags": flags,
        "self_protected": bool(event.get("self_protected") or (flags & 0x01)),
        "protected_list": bool(event.get("protected_list") or (flags & 0x02)),
        "remote_thread_guard": bool(event.get("remote_thread_guard") or (flags & 0x04)),
        "thread_handle_guard": bool(event.get("thread_handle_guard") or (flags & 0x08)),
        "memory_guard": memory_observed,
        "memory_guard_blocked": memory_blocked,
        "blocked": reduced,
        "time": event.get("time"),
        "time_iso": str(event.get("time_iso") or ""),
    }


def evaluate_driver_event(event: dict[str, Any], *,
                          rules: tuple[DefenseRule, ...] | None = None) -> list[dict[str, Any]]:
    """Evaluate one driver event (raw or already normalized)."""
    normalized = event if str(event.get("source") or "") == "r0" else normalize_driver_event(event)
    if normalized is None:
        return []
    kwargs = {"rules": rules} if rules is not None else {}
    return evaluate_event(normalized, **kwargs)


def evaluate_client_batch(client: Any, *, event_limit: int = 128,
                          image_limit: int = 64, thread_limit: int = 32,
                          handle_limit: int = R0_HANDLE_EVENT_BATCH,
                          collect: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Drain the R0 control device queues and evaluate shared WESP defence rules.

    Each returned row is ``{"normalized": ..., "matches": [...], "blocked": bool}``.
    Handle audit records are a separate destructive queue, drained at most
    ``handle_limit`` rows per pass (not broadcast to other readers). The client
    clamps this request to the driver's 64-event IOCTL maximum. Events with
    neither a rule match nor a native block are dropped to keep the Guard audit
    readable. Missing/unsupported drain methods are ignored so the poller also
    tolerates older or mocked clients.

    When ``collect`` is provided, the raw drained ``events``, ``images``,
    ``threads`` and ``handles`` lists are copied into it so higher-level
    bridges can consume the same batch without racing on the kernel queues.
    """
    rows: list[dict[str, Any]] = []
    collected_events: list[dict[str, Any]] = []
    collected_images: list[dict[str, Any]] = []
    collected_threads: list[dict[str, Any]] = []
    collected_handles: list[dict[str, Any]] = []
    drain_events = getattr(client, "drain_events", None)
    if callable(drain_events):
        try:
            raw_events = drain_events(event_limit) or []
        except Exception:  # noqa: BLE001 - 队列读取失败由下一轮重试
            raw_events = []
        collected_events = [raw for raw in raw_events if isinstance(raw, dict)]
        for raw in collected_events:
            if not isinstance(raw, dict):
                continue
            normalized = normalize_driver_event(raw)
            if normalized is None:
                continue
            blocked = str(raw.get("action") or "").lower() == "blocked"
            matches = evaluate_event(normalized)
            if matches or blocked:
                rows.append({"normalized": normalized, "matches": matches, "blocked": blocked})
    drain_images = getattr(client, "drain_image_events", None)
    if callable(drain_images):
        try:
            raw_images = drain_images(image_limit) or []
        except Exception:  # noqa: BLE001
            raw_images = []
        collected_images = [raw for raw in raw_images if isinstance(raw, dict)]
        for raw in collected_images:
            normalized = normalize_image_event(raw)
            matches = evaluate_event(normalized)
            if matches:
                rows.append({"normalized": normalized, "matches": matches, "blocked": False})
    drain_threads = getattr(client, "drain_thread_events", None)
    if callable(drain_threads):
        try:
            raw_threads = drain_threads(thread_limit) or []
        except Exception:  # noqa: BLE001
            raw_threads = []
        collected_threads = [raw for raw in raw_threads if isinstance(raw, dict)]
        for raw in collected_threads:
            if str(raw.get("event") or "") != "created":
                continue
            flags = int(raw.get("flags") or 0)
            remote = bool(raw.get("remote_create") or raw.get("remote") or (flags & 0x00000001))
            normalized = {"event": "thread_create", "source": "r0",
                          "pid": int(raw.get("process_id") or 0),
                          "thread_id": int(raw.get("thread_id") or 0),
                          "creator_pid": int(raw.get("creator_process_id") or 0),
                          "remote": remote, "flags": flags,
                          "system_creator": bool(raw.get("system_creator") or (flags & 0x00000002))}
            matches = evaluate_event(normalized)
            if matches:
                rows.append({"normalized": normalized, "matches": matches, "blocked": False})
    drain_handles = getattr(client, "drain_handle_events", None)
    if callable(drain_handles):
        try:
            requested_handle_limit = int(handle_limit)
        except (TypeError, ValueError, OverflowError):
            requested_handle_limit = R0_HANDLE_EVENT_BATCH
        handle_batch_limit = max(0, min(requested_handle_limit, R0_HANDLE_EVENT_BATCH))
        try:
            raw_handles = drain_handles(handle_batch_limit) or []
        except Exception:  # noqa: BLE001 - optional audit ring can be unavailable
            raw_handles = []
        collected_handles = list(raw_handles) if isinstance(raw_handles, list) else []
        for raw in collected_handles:
            try:
                normalized = normalize_handle_event(raw)
            except Exception:  # noqa: BLE001 - 单条坏记录不能丢弃后续已消费的事件
                continue
            if normalized is not None:
                rows.append({"normalized": normalized, "matches": [],
                             "blocked": bool(normalized["blocked"])})
    if collect is not None:
        collect["events"] = collected_events
        collect["images"] = collected_images
        collect["threads"] = collected_threads
        collect["handles"] = collected_handles
    return rows


def primary_driver_match(event: dict[str, Any], *,
                         rules: tuple[DefenseRule, ...] | None = None) -> dict[str, Any] | None:
    matches = evaluate_driver_event(event, rules=rules)
    return matches[0] if matches else None


def parity_matrix() -> dict[str, Any]:
    """WESP-style capability coverage provided natively by DreamAVKernel."""
    return {
        "backend": "r0",
        "driver": "DreamAVKernel",
        "version_expected": "0.17.0+",
        "coverage": {
            "process_create": {"status": "native",
                               "mechanism": "PsSetCreateProcessNotifyRoutineEx + 0.17.0 进程事件队列（含 PS_CREATE_NOTIFY_INFO.CommandLine）",
                               "limitation": "命令行超过 1023 字符会截断并标记 command_truncated"},
            "process_terminate": {"status": "native", "mechanism": "process exit notify"},
            "process_load_image": {"status": "native",
                                   "mechanism": "PsSetLoadImageNotifyRoutine + 映像审计队列",
                                   "limitation": "仅影像路径与时间，无签名者查询"},
            "thread_create": {"status": "native",
                              "mechanism": "PsSetCreateThreadNotifyRoutine + 线程事件 V2（创建者 PID/远程创建标志）",
                              "limitation": "旧驱动事件无创建者字段，按 flags 位回退；仅创建/退出审计，不主动阻断"},
            "ob_create_handle": {"status": "native",
                                 "mechanism": "ObRegisterCallbacks（保护进程/自保护句柄剥离）+ 0.14.0 句柄审计环 + 0.15.0 线程句柄控制写保护",
             "limitation": "权限缩减及内存守卫观察事件由 Guard 消费式读取（每轮最多 64 条，CLI/合作方可能竞争读取）；不是全量句柄遥测，且无法获知目标映像名或进程创建时间"},
            "remote_thread_guard": {"status": "native",
                                    "mechanism": "0.15.0 跨进程句柄条带：进程句柄剥离 PROCESS_CREATE_THREAD(0x0002)，线程句柄剥离控制写权限（TERMINATE/SUSPEND_RESUME/SET_CONTEXT/SET_INFORMATION/IMPERSONATE 等）",
                                    "limitation": "默认关闭、需显式启用；不追已打开的旧句柄；线程句柄覆盖需 0.15.0+ 驱动"},
            "thread_handle_guard": {"status": "native",
                                    "mechanism": "0.15.0 ObRegisterCallbacks 跨进程线程句柄控制写权限剥离（APC/上下文劫持通路）",
                                    "limitation": "默认关闭、与 remote_thread_guard 共用开关；已打开句柄需重启目标进程或关闭句柄后才受约束"},
            "registry_write": {"status": "native",
                               "mechanism": "CmRegisterCallbackEx（REG_TARGETS + 驱动服务策略）",
                               "limitation": "仅配置的键与驱动服务路径"},
            "file_create_write": {"status": "partial",
                                  "mechanism": "dreamav/r0/filter_client.py / file_broker.py 用户态过滤",
                                  "limitation": "需独立 minifilter/过滤客户端，内核驱动本体不含文件回调"},
            "pipe_mailslot": {"status": "not_supported", "mechanism": "", "limitation": "无"},
            "ktm": {"status": "not_supported", "mechanism": "", "limitation": "无"},
            "boot_driver": {"status": "native",
                            "mechanism": "镜像加载回调 + 驱动服务 ImagePath/哈希策略",
                            "limitation": "启动早期加载由 WESP/ELAM 负责"},
            "memory_scan": {"status": "native", "mechanism": "内核私有可执行内存扫描"},
            "self_protection": {"status": "native",
                                "mechanism": "对象回调剥离 + sticky anchor + 控制锁"},
        },
        "rule_catalog": {
            "shared_rule_ids": [rule.id for rule in RULES],
            "note": "可被 R0 事件满足的规则由共享 evaluate_event 自动匹配（0.14.0+ 远程线程 V2 标志驱动 wesp.thread.remote_create）；命令行/目标映像/文件落地类规则需要 WESP 或用户态过滤补充。",
        },
        "default_active_block": False,
    }
