"""行为因果图（原创）。

把主动防御审计事件流增量编译成轻量对象关系图：进程、文件、注册表、
服务、网络端点作为节点，事件作为带时间、规则与置信度的证据边。它不是
重型图数据库，而是有界内存图（节点/边上限 + TTL 过期），用于：

- 解释「为什么处置了某对象」：反查对象的前驱/后继证据边；
- 跨领域关联：同一进程短时间内同时写启动项、改服务、连外网；
- 为自适应熔断和策略快照提供上下文摘要。

线程安全，不访问系统，不修改原始事件。
"""
from __future__ import annotations

from collections import OrderedDict, deque
import threading
import time
from typing import Any

from .. import rust_core as _rust_core

__all__ = ["BehaviorGraph"]

MAX_NODES = 2048
MAX_EDGES = 4096
MAX_SEED_EDGES = 8192
TTL_S = 1800.0


def _clip(value: Any, limit: int = 260) -> str:
    return str(value or "").strip()[:limit]


def _norm_path(value: Any) -> str:
    return _clip(value, 400).replace("/", "\\")


def _proc_id(event: dict[str, Any]) -> str:
    pid = event.get("pid")
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        pid_i = 0
    if pid_i > 0:
        name = _clip(event.get("name") or event.get("calling_process") or "", 80).lower()
        create_time = _clip(event.get("create_time") or "", 32)
        return f"proc:{pid_i}:{name}:{create_time}"
    return "proc:host"


def _target_id(event: dict[str, Any]) -> tuple[str, str]:
    kind = str(event.get("kind") or "").lower()
    action = str(event.get("action") or "").lower()
    path = _norm_path(event.get("path"))
    name = _clip(event.get("name") or event.get("calling_process") or "", 120).lower()
    lower_path = path.lower()
    if kind == "registry" or "\\registry\\" in lower_path or lower_path.startswith(("hkey_", "hk")):
        return f"reg:{lower_path}", "registry"
    if kind == "service" or action.startswith("service"):
        return f"svc:{_clip(path or name, 160).lower()}", "service"
    if kind == "task" or action.startswith("task"):
        return f"task:{_clip(path or name, 160).lower()}", "task"
    if kind in ("network", "wfp") or action.startswith(("net_", "wfp_", "connection")):
        endpoint = _clip(event.get("remote") or event.get("remote_address") or event.get("remote_ip")
                         or event.get("endpoint") or path or name, 160).lower()
        return f"net:{endpoint}", "network"
    if kind == "driver" or lower_path.endswith(".sys"):
        return f"driver:{lower_path}", "driver"
    if kind == "process" and action == "process_create":
        return f"file:{lower_path or name}", "image"
    if kind == "memory":
        pid = _clip(event.get("pid"), 32)
        addr = _clip(event.get("memory_address") or "", 32)
        return f"mem:{pid}:{addr}", "memory"
    if path:
        return f"file:{lower_path}", "file"
    return f"obj:{kind}:{action}:{_clip(name, 120).lower()}", kind or "object"


class BehaviorGraph:
    """Bounded causal graph with relation edges and explanation queries."""

    def __init__(self, *, max_nodes: int = MAX_NODES, max_edges: int = MAX_EDGES,
                 ttl_s: float = TTL_S, clock=time.monotonic,
                 use_rust: bool = True) -> None:
        self.max_nodes = max(64, int(max_nodes))
        self.max_edges = max(128, int(max_edges))
        self.ttl_s = max(60.0, float(ttl_s))
        self._clock = clock
        self._lock = threading.RLock()
        self._nodes: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
        self._edges: "OrderedDict[tuple[str, str, str], dict[str, Any]]" = OrderedDict()
        self._seeds: "deque[str]" = deque(maxlen=MAX_SEED_EDGES)
        self.events = 0
        self.edges_added = 0
        self.nodes_added = 0
        self.pruned = 0
        self._rust_handle: int | None = None
        if use_rust:
            self._init_rust_backend()

    def _init_rust_backend(self) -> None:
        """优先使用 Rust 行为图引擎；DLL 缺失/旧版/异常时保留 Python 实现。"""
        try:
            if not _rust_core.available() or not _rust_core.behaviorgraph_available():
                return
            created = _rust_core.call(
                "behaviorgraph.create",
                max_nodes=self.max_nodes, max_edges=self.max_edges, ttl_s=self.ttl_s,
            )
            handle = int((created or {}).get("handle") or 0)
            if handle > 0:
                self._rust_handle = handle
        except Exception:  # noqa: BLE001 - Rust 行为图不可用时静默回退
            self._rust_handle = None

    def _rust_disable(self) -> None:
        self._rust_handle = None

    def close(self) -> None:
        handle = getattr(self, "_rust_handle", None)
        self._rust_handle = None
        if handle:
            try:
                _rust_core.call("behaviorgraph.destroy", handle=int(handle))
            except Exception:  # noqa: BLE001 - 释放失败不影响对象回收
                pass

    def __del__(self) -> None:
        try:
            self.close()
        except BaseException:
            pass

    @property
    def backend(self) -> str:
        return "rust" if self._rust_handle is not None else "python"

    def _touch_node_locked(self, node_id: str, *, label: str = "", kind: str = "",
                           now: float = 0.0) -> None:
        node = self._nodes.get(node_id)
        if node is None:
            node = {
                "id": node_id, "kind": kind, "label": label or node_id,
                "first": now, "last": now, "count": 0, "rules": [], "risk": 0.0,
            }
            self._nodes[node_id] = node
            self.nodes_added += 1
            while len(self._nodes) > self.max_nodes:
                old_id, _ = self._nodes.popitem(last=False)
                self._edges = OrderedDict(
                    (key, edge) for key, edge in self._edges.items()
                    if key[0] != old_id and key[1] != old_id
                )
        else:
            node["last"] = now
            self._nodes.move_to_end(node_id)
        node["count"] += 1

    def _ensure_node(self, node_id: str, *, label: str, kind: str, now: float) -> None:
        if node_id not in self._nodes:
            self._touch_node_locked(node_id, label=label, kind=kind, now=now)

    def ingest(self, event: dict[str, Any], now: float | None = None) -> dict[str, Any]:
        if not isinstance(event, dict):
            return {"ok": False, "nodes": 0, "edge": None}
        current = float(self._clock() if now is None else now)
        if self._rust_handle is not None:
            try:
                return _rust_core.call(
                    "behaviorgraph.ingest", handle=self._rust_handle,
                    event=event, now=current,
                )
            except Exception:  # noqa: BLE001 - 运行期异常降级到 Python 图
                self._rust_disable()
        actor = _proc_id(event)
        target, target_kind = _target_id(event)
        action = _clip(event.get("action") or "observed", 48)
        kind = _clip(event.get("kind") or "event", 32)
        rule = _clip(event.get("rule") or event.get("correlation") or event.get("scenario") or action, 80)
        verdict = _clip(event.get("verdict") or "info", 24).lower()
        severity = _clip(event.get("severity") or "", 24)
        detail = _clip(event.get("detail") or "", 200)
        actor_name = _clip(event.get("name") or event.get("calling_process") or "", 100)
        with self._lock:
            self.events += 1
            self._ensure_node(actor, label=actor_name or actor, kind="process", now=current)
            if target != actor:
                self._ensure_node(target, label=_clip(event.get("path") or target, 200),
                                  kind=target_kind, now=current)
            relation = f"{kind}:{action}"
            edge_key = (actor, target, relation)
            existing = self._edges.get(edge_key)
            if existing is not None:
                existing["count"] += 1
                existing["last"] = current
                existing["verdict"] = verdict if verdict not in ("info", "") else existing.get("verdict", "info")
                existing["rule"] = rule or existing.get("rule", "")
                existing["detail"] = detail or existing.get("detail", "")
                existing["severity"] = severity or existing.get("severity", "")
                self._edges.move_to_end(edge_key)
            else:
                existing = {
                    "src": actor, "dst": target, "relation": relation,
                    "kind": kind, "action": action, "rule": rule,
                    "verdict": verdict, "severity": severity,
                    "detail": detail, "first": current, "last": current, "count": 1,
                }
                self._edges[edge_key] = existing
                self.edges_added += 1
                while len(self._edges) > self.max_edges:
                    self._edges.popitem(last=False)
                self._seeds.append(actor)
                self._seeds.append(target)
            risk = {"malicious": 1.0, "suspicious": 0.65, "error": 0.5, "info": 0.0,
                    "clean": 0.0}.get(verdict, 0.2)
            if severity in ("critical", "high"):
                risk = max(risk, 0.8)
            if risk > 0:
                for node_id in (actor, target):
                    node = self._nodes.get(node_id)
                    if node is not None:
                        node["risk"] = round(max(float(node.get("risk") or 0.0), risk), 3)
                        if rule and rule not in node["rules"]:
                            node["rules"] = ([rule] + list(node["rules"]))[:8]
            if current - float(getattr(self, "_last_prune", 0.0)) > 120.0:
                self._last_prune = current
                self._prune_locked(current)
            edge_copy = dict(existing) if existing is not None else None
        return {"ok": True, "actor": actor, "target": target,
                "relation": relation, "edge": edge_copy}

    def _prune_locked(self, now: float) -> None:
        cutoff = now - self.ttl_s
        stale_edges = [key for key, edge in self._edges.items() if edge["last"] < cutoff]
        for key in stale_edges:
            self._edges.pop(key, None)
            self.pruned += 1
        live_nodes = set()
        for src, dst, _rel in self._edges:
            live_nodes.add(src)
            live_nodes.add(dst)
        stale_nodes = [node_id for node_id, node in self._nodes.items()
                       if node["last"] < cutoff and node_id not in live_nodes]
        for node_id in stale_nodes:
            self._nodes.pop(node_id, None)
            self.pruned += 1

    def explain(self, query: str | int, *, depth: int = 2, limit: int = 40) -> dict[str, Any]:
        if self._rust_handle is not None:
            try:
                return _rust_core.call(
                    "behaviorgraph.explain", handle=self._rust_handle,
                    query=str(query or ""), depth=int(depth or 2), limit=int(limit),
                )
            except Exception:  # noqa: BLE001
                self._rust_disable()
        needle = _clip(query, 300).lower()
        if not needle:
            return {"nodes": [], "edges": [], "summary": "查询为空"}
        with self._lock:
            seeds = [node_id for node_id, node in self._nodes.items()
                     if needle in node_id.lower() or needle in str(node.get("label") or "").lower()]
            if not seeds:
                return {"nodes": [], "edges": [],
                        "summary": f"未找到与 {needle} 相关的行为节点"}
            seen = set(seeds[:8])
            frontier = set(seen)
            collected: list[dict[str, Any]] = []
            for _ in range(max(1, min(4, int(depth or 2)))):
                next_frontier: set[str] = set()
                for edge in self._edges.values():
                    if edge["src"] in frontier or edge["dst"] in frontier:
                        collected.append(dict(edge))
                        next_frontier.add(edge["src"])
                        next_frontier.add(edge["dst"])
                frontier = next_frontier - seen
                seen |= next_frontier
                if not frontier:
                    break
            # 去重按 (src,dst,relation)
            unique: dict[tuple[str, str, str], dict[str, Any]] = {}
            for edge in collected:
                unique[(edge["src"], edge["dst"], edge["relation"])] = edge
            edges = sorted(unique.values(), key=lambda e: e["last"], reverse=True)[:max(1, int(limit))]
            node_ids = set(seeds[:8])
            for edge in edges:
                node_ids.add(edge["src"])
                node_ids.add(edge["dst"])
            nodes = [dict(self._nodes[node_id]) for node_id in node_ids if node_id in self._nodes]
            chains = []
            for edge in edges[:12]:
                chains.append({
                    "from": edge["src"], "to": edge["dst"],
                    "relation": edge["relation"], "rule": edge.get("rule", ""),
                    "verdict": edge.get("verdict", ""), "count": edge.get("count", 1),
                })
            return {
                "nodes": nodes,
                "edges": edges,
                "chains": chains,
                "summary": f"找到 {len(nodes)} 个节点、{len(edges)} 条证据边",
            }

    def status(self, *, limit: int = 12) -> dict[str, Any]:
        if self._rust_handle is not None:
            try:
                result = _rust_core.call(
                    "behaviorgraph.status", handle=self._rust_handle, limit=int(limit)
                )
                self.events = int(result.get("events") or 0)
                self.edges_added = int(result.get("edges_added") or 0)
                self.nodes_added = int(result.get("nodes_added") or 0)
                self.pruned = int(result.get("pruned") or 0)
                return result
            except Exception:  # noqa: BLE001
                self._rust_disable()
        with self._lock:
            nodes = sorted(self._nodes.values(), key=lambda n: (n.get("risk", 0), n["last"]), reverse=True)
            edges = sorted(self._edges.values(), key=lambda e: e["last"], reverse=True)
            return {
                "nodes": len(self._nodes),
                "edges": len(self._edges),
                "events": self.events,
                "nodes_added": self.nodes_added,
                "edges_added": self.edges_added,
                "pruned": self.pruned,
                "top_nodes": [
                    {"id": n["id"], "kind": n["kind"], "label": n["label"][:160],
                     "count": n["count"], "risk": n["risk"], "rules": n["rules"][:4]}
                    for n in nodes[:max(0, limit)]
                ],
                "recent_edges": [
                    {"src": e["src"], "dst": e["dst"], "relation": e["relation"],
                     "rule": e.get("rule", ""), "verdict": e.get("verdict", ""),
                     "count": e["count"], "detail": str(e.get("detail") or "")[:120]}
                    for e in edges[:max(0, limit)]
                ],
            }

    def reset(self) -> None:
        if self._rust_handle is not None:
            try:
                _rust_core.call("behaviorgraph.reset", handle=self._rust_handle)
            except Exception:  # noqa: BLE001
                self._rust_disable()
        with self._lock:
            self._nodes.clear()
            self._edges.clear()
            self._seeds.clear()
            self.events = self.edges_added = self.nodes_added = self.pruned = 0
