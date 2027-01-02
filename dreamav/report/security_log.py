r"""安全日志：对齐火绒的日志格式。

为什么单独做一层
----------------
引擎已有的 ``data/logs/dreamav.log`` 是**开发日志**（触发点、耗时、异常），
而用户/运维真正会看的是**安全事件日志**：某时某刻哪个程序触犯了哪条规则、结果是什么。
火绒的日志格式很成熟，直接对齐它，导出的文本可以复制给任何人看懂。

格式（严格照抄火绒的排版）：

```
【1】2026-11-14 20:27:15,系统防护,联网控制,PcOptimizationCenter.exe触犯网络防护规则，已允许

协议：TCP
远程地址：111.7.73.208:80
本地地址：192.168.0.14:1895
网络操作：联出
操作结果：已允许

进程ID：16612
操作进程：C:\Program Files\Huawei\PCManager\components\PCOptimization\PcOptimizationCenter.exe
>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
```

要点：
- ``【N】`` 是全局序号；``时间,类别,功能,主体+动作，结果``
- 详情按 ``键：值`` 排列（中文全角冒号），空行分段
- 末尾固定的 ``>`` 分隔线（80 个）
- **不虚构没有采集到的字段**：我们没有网络过滤驱动，就不会输出"联网控制"事件；
  真实产出的是「病毒防护 / 文件监控」「病毒防护 / 解包检测」「行为防护 / 进程行为」等
  我们真的观测到的类别。
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

SEPARATOR = ">" * 80


def _single_line(value: Any) -> str:
    """把外部可控字段压成单行，防止文件名/证据里的换行伪造日志条目或破坏导出分隔。"""
    text = str("" if value is None else value)
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch in "\r\n\t":
            out.append(" ")
        elif code < 32 or code == 127:
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)

# 与火绒一致的类别/功能命名
CAT_SYSTEM = "系统防护"
CAT_VIRUS = "病毒防护"
CAT_BEHAVIOR = "行为防护"

FUNC_FILE_MONITOR = "文件监控"
FUNC_SCAN = "扫描任务"
FUNC_UNPACK = "解包检测"
FUNC_QUARANTINE = "隔离操作"
FUNC_BEHAVIOR = "进程行为"
FUNC_NETWORK = "联网控制"


@dataclass
class SecurityEvent:
    """一条安全事件。字段对应火绒日志里的位置。"""

    timestamp: float = field(default_factory=time.time)
    category: str = CAT_VIRUS
    function: str = FUNC_FILE_MONITOR
    subject: str = ""            # 触发对象（通常是文件名）
    action: str = ""             # 触犯XX规则
    result: str = "已记录"        # 已允许 / 已隔离 / 已发现
    details: dict[str, str] = field(default_factory=dict)
    pid: int = 0
    process: str = ""
    source_path: str = ""        # 事件对应文件（供导出后追溯）

    def to_text(self, index: int) -> str:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp))
        head = (
            f"【{index}】{ts},{_single_line(self.category)},{_single_line(self.function)},"
            f"{_single_line(self.subject)}{_single_line(self.action)}，{_single_line(self.result)}"
        )
        lines: list[str] = [head, ""]
        for key, value in self.details.items():
            lines.append(f"{_single_line(key)}：{_single_line(value)}")
        if self.details:
            lines.append("")
        lines.append(f"进程ID：{int(self.pid)}")
        if self.process:
            lines.append(f"操作进程：{_single_line(self.process)}")
        lines.append(SEPARATOR)
        return "\n".join(lines)


def event_from_scan(result: Any, *, source: str = "扫描", quarantined: bool = False,
                    pid: int | None = None, process: str | None = None) -> SecurityEvent | None:
    """把一次扫描结果转成安全事件；安全文件不产生事件。"""
    from ..scan.verdict import Verdict

    verdict = getattr(result, "verdict", None)
    if verdict not in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
        return None

    path = str(getattr(result, "path", "") or "")
    name = os.path.basename(path.replace("\\", "/")) or path
    if verdict is Verdict.MALICIOUS:
        action = "触犯恶意文件防护规则"
        result_text = "已隔离" if quarantined else "已发现（待处置）"
    else:
        action = "触犯可疑文件防护规则"
        result_text = "已记录（待复核）"

    engines = getattr(result, "engines", {}) or {}
    engine_text = "，".join(
        f"{k}={v:.4f}" for k, v in sorted(engines.items())
        if isinstance(v, (int, float)) and k != "vision_raw"
    )
    details: dict[str, str] = {
        "检测名": str(getattr(result, "detection", "") or "未命名"),
        "风险分": f"{float(getattr(result, 'score', 0.0)):.4f}",
        "判定来源": source,
    }
    if engine_text:
        details["引擎分数"] = engine_text
    details["文件SHA256"] = str(getattr(result, "sha256", ""))
    details["文件大小"] = f"{int(getattr(result, 'size', 0))} 字节"

    neighbor = getattr(result, "neighbors", None)
    if isinstance(neighbor, dict) and neighbor.get("neighbor_families"):
        fams = "、".join(list(dict.fromkeys(neighbor["neighbor_families"]))[:3])
        details["相似样本"] = f"{fams}（恶意占比 {neighbor.get('mal_ratio', 0):.0%}）"

    unpacked = getattr(result, "unpacked", None)
    if isinstance(unpacked, dict):
        installers = unpacked.get("installers") or []
        if installers:
            desc = "；".join(
                f"{i.get('format')} 解出 {i.get('entries')} 个条目"
                + (f"（失败：{i.get('reason')}）" if i.get("failed") else "")
                for i in installers[:2]
            )
            details["安装包拆解"] = desc

    packer = getattr(result, "packer", None)
    if isinstance(packer, dict) and packer.get("name"):
        details["壳识别"] = str(packer["name"])

    modern = getattr(result, "modern", None)
    if isinstance(modern, dict) and modern.get("category"):
        sig = (modern.get("signature") or {}).get("status", "")
        details["现代威胁"] = f"{modern['category']}（签名状态 {sig or '未知'}）"

    behavior = getattr(result, "behavior", None)
    if isinstance(behavior, dict) and behavior.get("categories"):
        cats = "、".join(list(behavior["categories"])[:4])
        details["行为证据"] = f"{cats}（行为评分 {float(behavior.get('score') or 0):.2f}）"

    if isinstance(unpacked, dict) and unpacked.get("vm_unpack"):
        vm = unpacked["vm_unpack"]
        if vm.get("candidates"):
            details["内存脱壳"] = f"解出 {len(vm['candidates'])} 个候选载荷"
        elif vm.get("error"):
            details["内存脱壳"] = f"失败：{str(vm['error'])[:60]}"

    return SecurityEvent(
        category=CAT_VIRUS,
        function=FUNC_SCAN if source == "扫描" else FUNC_FILE_MONITOR,
        subject=name,
        action=action,
        result=result_text,
        details=details,
        pid=int(pid if pid is not None else os.getpid()),
        process=str(process or _current_exe()),
        source_path=path,
    )


def _current_exe() -> str:
    import sys

    return str(getattr(sys, "executable", "") or "")


def _parse_event_index(line: str) -> int | None:
    if not line.startswith("【"):
        return None
    close = line.find("】")
    if close <= 1:
        return None
    try:
        return int(line[1:close])
    except ValueError:
        return None


def _tail_event_index(path: Path, *, chunk_size: int = 64 * 1024) -> int:
    """从日志尾部向前找最近的有效事件序号。

    日志序号按追加顺序单调递增，尾部第一条有效事件就是当前最大序号；遇到
    损坏/截断行继续向前找，找不到任何有效事件时返回 0（与旧实现一致）。
    """
    try:
        size = path.stat().st_size
    except OSError:
        return 0
    if size <= 0:
        return 0
    with path.open("rb") as fh:
        position = size
        carry = b""
        window = chunk_size
        while position > 0:
            read_size = min(window, position)
            position -= read_size
            fh.seek(position)
            data = fh.read(read_size) + carry
            # 读取块开头可能是半行；保留下来等读取更早数据时拼回去。
            lines = data.splitlines()
            if position > 0 and lines:
                carry = lines[0]
                lines = lines[1:]
            else:
                carry = b""
            for raw_line in reversed(lines):
                try:
                    text = raw_line.decode("utf-8", "ignore")
                except Exception:  # pragma: no cover
                    continue
                index = _parse_event_index(text)
                if index is not None:
                    return index
            window = min(window * 2, 4 * 1024 * 1024)
    return 0


class SecurityLog:
    """线程安全的安全事件日志写入器（文本格式 = 火绒格式）。"""

    def __init__(self, path: Path | str, *, max_events: int = 100_000,
                 max_bytes: int = 8 * 1024 * 1024) -> None:
        self.path = Path(path)
        self.max_events = int(max_events)
        self.max_bytes = max(0, int(max_bytes))
        self._lock = threading.Lock()
        self._buffer: list[SecurityEvent] = []
        self._loaded = False
        self._existing_text = ""
        self._index = 0
        self.last_error = ""

    # ---------------------------------------------------------- 加载/保存
    def _backup_path(self) -> Path:
        return self.path.with_suffix(self.path.suffix + ".1")

    def load(self) -> "SecurityLog":
        if self._loaded:
            return self
        self._loaded = True
        # 当前文件可能刚轮转过而为空/不存在，序号必须同时参考 .1 备份，
        # 否则重启后会从 1 重新编号，导致导出和审计序号重复。
        # 日志按追加顺序递增编号，只需从文件尾部回读最近一条有效事件，
        # 避免每次引擎/worker 启动都把数 MB 安全日志整份读入内存。
        for candidate in (self.path, self._backup_path()):
            if not candidate.exists():
                continue
            try:
                index = _tail_event_index(candidate)
            except OSError:
                continue
            if index > self._index:
                self._index = index
        return self

    def append(self, event: SecurityEvent) -> int:
        with self._lock:
            self._index += 1
            self._buffer.append(event)
            if len(self._buffer) > self.max_events:
                self._buffer = self._buffer[-self.max_events:]
            return self._index

    def flush(self) -> None:
        with self._lock:
            if not self._buffer:
                return
            events = list(self._buffer)
            start = self._index - len(events) + 1
            chunks = [event.to_text(start + offset) for offset, event in enumerate(events)]
            text = "\n".join(chunks)
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                # 先按“写入后会不会超过上限”决定轮转，再追加；这样 export() 读当前文件
                # 一定能看到刚写入的事件，旧日志留在 .1。
                if self.max_bytes > 0 and self.path.exists():
                    current = self.path.stat().st_size
                    if current + len(text.encode("utf-8", "replace")) + 1 > self.max_bytes:
                        backup = self._backup_path()
                        try:
                            if backup.exists():
                                backup.unlink()
                            os.replace(self.path, backup)
                        except OSError:
                            pass
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(text + "\n")
                    fh.flush()
                    try:
                        os.fsync(fh.fileno())
                    except OSError:
                        pass
            except OSError as exc:
                # 保留缓冲与序号，下次 flush/export 还能重试，不能静默丢安全事件。
                self.last_error = f"{type(exc).__name__}: {exc}"
                return
            del self._buffer[:len(events)]
            self._existing_text = ""
            self.last_error = ""

    # ---------------------------------------------------------- 导出
    def clear(self, *, remove_backup: bool = True) -> int:
        """清空当前安全日志、轮转备份和未落盘缓冲，返回释放字节数。

        同步清掉 ``_existing_text`` 缓存，否则下一次 flush 会把清空前读入的旧文本
        重新写回日志文件（清空后旧事件“复活”）。
        """
        with self._lock:
            self._buffer = []
            self._existing_text = ""
            self._index = 0
            self._loaded = True
            self.last_error = ""
            freed = 0
            candidates = [self.path]
            if remove_backup:
                candidates.append(self._backup_path())
            for candidate in candidates:
                try:
                    if candidate.is_file():
                        freed += int(candidate.stat().st_size)
                        with candidate.open("r+b") as handle:
                            handle.truncate(0)
                except OSError:
                    pass
            return freed

    def export(self, limit: int = 200) -> str:
        """返回最近 N 条事件的火绒格式文本（从磁盘重新编号，便于直接复制）。"""
        self.flush()
        try:
            limit_value = int(limit)
        except (TypeError, ValueError):
            limit_value = 200
        if limit_value <= 0:
            return ""
        if not self.path.exists():
            return ""
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        blocks = [b for b in text.split(SEPARATOR) if b.strip()]
        blocks = blocks[-limit_value:]
        out: list[str] = []
        for i, block in enumerate(blocks, 1):
            body = block.strip("\n")
            nl = body.find("\n")
            first, rest = (body, "") if nl < 0 else (body[:nl], body[nl:])
            if "【" in first:
                first = f"【{i}】" + first.split("】", 1)[1]
            out.append(first + rest)
        return ("\n" + SEPARATOR + "\n").join(out) + ("\n" + SEPARATOR if out else "")


def write_scan_event(log: SecurityLog, result: Any, **kwargs: Any) -> bool:
    event = event_from_scan(result, **kwargs)
    if event is None:
        return False
    log.append(event)
    return True


__all__ = [
    "CAT_BEHAVIOR",
    "CAT_SYSTEM",
    "CAT_VIRUS",
    "FUNC_BEHAVIOR",
    "FUNC_FILE_MONITOR",
    "FUNC_NETWORK",
    "FUNC_QUARANTINE",
    "FUNC_SCAN",
    "FUNC_UNPACK",
    "SEPARATOR",
    "SecurityEvent",
    "SecurityLog",
    "event_from_scan",
    "write_scan_event",
]
