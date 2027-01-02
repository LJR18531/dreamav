"""Analyze a local capture without modifying firewall or driver state."""
from __future__ import annotations

import argparse
import json
import stat
import sys
import time
from collections import Counter, OrderedDict
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

from ..policy_reload import MAX_POLICY_RULES, ReloadablePolicy
from .app_protocol import (
    ApplicationStream,
    ProtocolError,
    absolute_http_url,
    authority,
    domain,
    parse_dns,
)
from .capture import CaptureError, Packet, decode_frame, read_frames

_MAX_FLOWS = 128
_WINDOW = 96 * 1024
_HISTORY = 16 * 1024
_IDLE = 120
_FIELDS = {"http.host", "http.url", "dns.name", "tls.sni"}
Policy = Mapping[tuple[str, str], str]


def compile_policy(data: object) -> Policy:
    if (not isinstance(data, dict) or set(data) != {"version", "rules"}
            or type(data["version"]) is not int or data["version"] != 1
            or not isinstance(data["rules"], list) or len(data["rules"]) > MAX_POLICY_RULES):
        raise ValueError("Expected version 1 and a list of at most 4096 rules")
    index = {}
    ids = set()
    for row in data["rules"]:
        if not isinstance(row, dict) or set(row) != {"id", "field", "value"}:
            raise ValueError("Each rule requires id, field and value")
        rule_id, field, value = row["id"], row["field"], row["value"]
        if (not all(isinstance(item, str) for item in (rule_id, field, value))
                or not 0 < len(rule_id) <= 128 or not rule_id.isprintable()
                or rule_id in ids or field not in _FIELDS or not 0 < len(value) <= 4096):
            raise ValueError("Invalid or duplicate application rule")
        if field == "http.url":
            _, _, value = absolute_http_url(value)
        elif field == "http.host" and value.startswith("["):
            value, port = authority(value)
            if port is not None:
                raise ValueError("HTTP Host rules do not include ports")
        else:
            suffix = value.startswith("*.")
            value = ("*." if suffix else "") + domain(value[2:] if suffix else value)
        key = (field, value)
        if key in index:
            raise ValueError(f"Duplicate application rule match: {rule_id}")
        ids.add(rule_id)
        index[key] = rule_id
    return MappingProxyType(index)


def _matches(event: dict, policy: Policy) -> list[str]:
    protocol = event["protocol"]
    if protocol == "http":
        values = (("http.host", event["host"]), ("http.url", event["url"]))
    elif protocol == "tls":
        values = (("tls.sni", event["sni"]),)
    elif not event["response"] and event["opcode"] == 0:
        values = (("dns.name", item["name"]) for item in event["questions"] if item["class"] == 1)
    else:
        return []
    hits = set()
    for field, value in values:
        if not value:
            continue
        match = policy.get((field, value))
        if match:
            hits.add(match)
        if field != "http.url" and ":" not in value:
            while "." in value:
                value = value.partition(".")[2]
                match = policy.get((field, "*." + value))
                if match:
                    hits.add(match)
    return sorted(hits)


class TcpDirection:
    def __init__(self, isn: int, mode: str) -> None:
        self.isn = isn
        self.next = isn + 1
        self.fin: int | None = None
        self.closed = False
        self.pending: dict[int, bytes] = {}
        self.history = bytearray()
        self.stream = ApplicationStream(mode)
        if mode == "ignore":
            self.stream.stop()

    @property
    def partial(self) -> bool:
        return bool(self.pending or self.fin is not None and not self.closed or self.stream.partial)

    def feed(self, packet: Packet):
        if self.closed:
            return
        start = self.next + ((packet.seq + bool(packet.flags & 2) - self.next + (1 << 31)) % (1 << 32)) - (1 << 31)
        data = packet.payload
        end = start + len(data)
        if end > self.next + _WINDOW:
            raise ProtocolError("TCP reassembly window exceeded")
        if packet.flags & 1 and end >= self.next:
            if self.fin is not None and self.fin != end:
                raise ProtocolError("conflicting TCP FIN")
            self.fin = end
        if self.fin is not None and (data and end > self.fin or any(
                pos + len(body) > self.fin for pos, body in self.pending.items())):
            raise ProtocolError("TCP payload extends past FIN")
        if data and start < self.next:
            known_start = self.next - len(self.history)
            lo, hi = max(start, known_start), min(end, self.next)
            if lo < hi and data[lo - start:hi - start] != self.history[lo - known_start:hi - known_start]:
                raise ProtocolError("conflicting TCP retransmission")
            data = data[self.next - start:]
            start = self.next
        if data:
            for pos, saved in self.pending.items():
                lo, hi = max(pos, start), min(pos + len(saved), end)
                if lo < hi and data[lo - start:hi - start] != saved[lo - pos:hi - pos]:
                    raise ProtocolError("conflicting TCP overlap")
            if len(data) > len(self.pending.get(start, b"")):
                self.pending[start] = data
            if len(self.pending) > 64 or sum(map(len, self.pending.values())) > _WINDOW:
                raise ProtocolError("TCP pending segment limit")
        while self.pending:
            pos = min(self.pending)
            if pos > self.next:
                break
            contiguous = self.pending.pop(pos)[self.next - pos:]
            if contiguous:
                self.next += len(contiguous)
                self.history.extend(contiguous)
                del self.history[:-_HISTORY]
                yield from self.stream.feed(contiguous)
        if self.fin == self.next:
            if self.stream.partial:
                raise ProtocolError("TCP closed with incomplete application message")
            self.closed = True
            self.stream.stop()


class Flow:
    def __init__(self, packet: Packet, clock: float, snapshot: tuple[int, Policy]) -> None:
        self.client = packet.src
        self.isn = packet.seq
        self.last = clock
        self.snapshot = snapshot
        self.directions: dict[tuple[str, int], TcpDirection] = {}
        self.questions: set[tuple] = set()


class CaptureAnalyzer:
    def __init__(self) -> None:
        self.clock = float("-inf")
        self.flows: OrderedDict[tuple, Flow] = OrderedDict()
        self.questions: OrderedDict[tuple, float] = OrderedDict()
        self.counts: Counter = Counter()

    def _expire_question(self) -> None:
        key, _ = self.questions.popitem(last=False)
        flow = key[0]
        if flow is not None:
            flow.questions.discard(key)

    def advance(self, stamp: float) -> None:
        self.clock = max(self.clock, stamp)
        while self.questions and self.clock - next(iter(self.questions.values())) > 30:
            self._expire_question()
        while self.flows and next(iter(self.flows.values())).last <= self.clock - _IDLE:
            _, expired = self.flows.popitem(last=False)
            self._retire(expired, "tcp_idle")

    def _retire(self, flow: Flow, reason: str) -> None:
        self.counts[reason] += 1
        self.counts["incomplete_tcp_directions"] += sum(part.partial for part in flow.directions.values())
        for key in flow.questions:
            self.questions.pop(key, None)
        flow.questions.clear()

    def _observe(self, packet: Packet, event: dict, snapshot: tuple[int, Policy], flow: Flow | None = None) -> dict:
        generation, policy = snapshot
        if event["protocol"] == "dns":
            question = tuple((row["name"], row["type"], row["class"]) for row in event["questions"])
            response = event["response"]
            client, server = (packet.dst, packet.src) if response else (packet.src, packet.dst)
            if server[1] != 53 or (flow is not None and client != flow.client):
                raise ProtocolError("DNS message direction disagrees with the flow")
            key = (flow, packet.scope, packet.transport, client, server,
                   event["id"], event["opcode"], question)
            if response:
                event["matched_query"] = self.questions.pop(key, None) is not None
                if flow is not None:
                    flow.questions.discard(key)
            elif question:
                self.questions[key] = self.clock
                self.questions.move_to_end(key)
                if flow is not None:
                    flow.questions.add(key)
                if len(self.questions) > 2048:
                    self._expire_question()
        protocol = event["protocol"]
        alerts = _matches(event, policy)
        if protocol == "tls" and event["ech_offered"]:
            evaluation = "ech_inner_name_unavailable"
        elif protocol == "tls" and not event["sni"]:
            evaluation = "sni_not_observed"
        elif protocol == "http" and not event["host"]:
            evaluation = "http_authority_unavailable"
        elif protocol == "dns" and (event["response"] or event["opcode"] != 0
                                    or not any(row["class"] == 1 for row in event["questions"])):
            evaluation = "not_a_standard_dns_question"
        else:
            evaluation = "matched" if alerts else "no_match"
        self.counts[protocol] += 1
        self.counts[evaluation] += 1
        return {"type": "observation", "source": "capture", "timestamp": packet.time,
                "interface": packet.scope[0], "vlans": packet.scope[1],
                "src": packet.src, "dst": packet.dst, "transport": packet.transport,
                "policy_generation": generation, "evaluation": evaluation, "alerts": alerts, **event}

    def feed(self, packet: Packet, snapshot: tuple[int, Policy]):
        if packet.transport == "udp":
            yield self._observe(packet, parse_dns(packet.payload), snapshot)
            return
        key = (packet.scope, *sorted((packet.src, packet.dst)))
        flow = self.flows.get(key)
        syn, ack = packet.flags & 2, packet.flags & 16
        if not flow or syn and not ack and (flow.isn != packet.seq or flow.client != packet.src):
            if not syn or ack or packet.flags & 5:
                if packet.payload:
                    self.counts["tcp_without_syn"] += 1
                return
            if flow:
                self._retire(flow, "tcp_reused")
            elif len(self.flows) >= _MAX_FLOWS:
                _, evicted = self.flows.popitem(last=False)
                self._retire(evicted, "tcp_capacity")
            flow = self.flows[key] = Flow(packet, self.clock, snapshot)
        flow.last = self.clock
        self.flows.move_to_end(key)
        if packet.flags & 4:
            self._retire(self.flows.pop(key), "tcp_reset")
            return
        dns = packet.src[1] == 53 or packet.dst[1] == 53
        stream = flow.directions.get(packet.src)
        if stream is None:
            if not syn:
                if packet.payload:
                    self.counts["tcp_without_syn"] += 1
                return
            mode = "dns" if dns else "detect" if packet.src == flow.client else "ignore"
            stream = flow.directions[packet.src] = TcpDirection(packet.seq, mode)
        try:
            if syn and (packet.seq != stream.isn or bool(ack) != (packet.src != flow.client)
                        or packet.flags & 1):
                raise ProtocolError("conflicting TCP SYN")
            if packet.payload or packet.flags & 1:
                for event in stream.feed(packet):
                    yield self._observe(packet, event, flow.snapshot, flow)
        except ValueError:
            self._retire(self.flows.pop(key), "tcp_invalid")
            raise
        if len(flow.directions) == 2 and all(part.closed for part in flow.directions.values()):
            self._retire(self.flows.pop(key), "tcp_fin")

    def finish(self) -> None:
        for flow in self.flows.values():
            self.counts["incomplete_tcp_directions"] += sum(part.partial for part in flow.directions.values())


def _emit(kind: str, **fields) -> None:
    print(json.dumps({"type": kind, **fields}, ensure_ascii=True), flush=True)


def register(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("capture", type=Path, help="本地 PCAP 或 PCAPNG 文件")
    parser.add_argument("--rules", type=Path, help="可热重载的 JSON 告警规则")
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    policy = ReloadablePolicy(args.rules, compile_policy, MappingProxyType({}))
    analyzer = CaptureAnalyzer()
    try:
        if not stat.S_ISREG(args.capture.stat().st_mode):
            raise CaptureError("Capture input must be a regular file")
        policy.refresh()
        if policy.error:
            raise ValueError(policy.error)
        _emit("policy", generation=policy.snapshot[0], error="", reload_deferred=False)
        reload_deferred = False
        next_reload = time.monotonic() + 1
        with args.capture.open("rb") as stream:
            for frame in read_frames(stream):
                analyzer.advance(frame.time)
                analyzer.counts["frames"] += 1
                now = time.monotonic()
                if args.rules and now >= next_reload:
                    old = (policy.snapshot[0], policy.error, reload_deferred)
                    reload_deferred = len({flow.snapshot[0] for flow in analyzer.flows.values()}) >= 8
                    if not reload_deferred:
                        policy.refresh()
                    current = (policy.snapshot[0], policy.error, reload_deferred)
                    if current != old:
                        _emit("policy", generation=current[0], error=current[1], reload_deferred=current[2])
                    next_reload = now + 1
                if frame.truncated:
                    analyzer.counts["truncated_frames"] += 1
                    continue
                try:
                    packet = decode_frame(frame)
                    if packet is None:
                        analyzer.counts["ignored_frames"] += 1
                        continue
                    for event in analyzer.feed(packet, policy.snapshot):
                        print(json.dumps(event, ensure_ascii=True))
                except CaptureError as exc:
                    analyzer.counts["unsupported_or_invalid_frame"] += 1
                    if analyzer.counts["unsupported_or_invalid_frame"] <= 10:
                        _emit("diagnostic", frame=analyzer.counts["frames"], error=str(exc))
                except ValueError as exc:
                    analyzer.counts["invalid_application"] += 1
                    if analyzer.counts["invalid_application"] <= 10:
                        _emit("diagnostic", frame=analyzer.counts["frames"], error=str(exc))
        analyzer.finish()
        _emit("summary", counts=dict(analyzer.counts), generation=policy.snapshot[0],
              policy_error=policy.error, reload_deferred=reload_deferred)
        return 0
    except (OSError, ValueError) as exc:
        print(f"Capture analysis failed: {exc}", file=sys.stderr)
        return 1
