from __future__ import annotations

import json
import os
import stat
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Generic, TypeVar

T = TypeVar("T")
MAX_POLICY_BYTES = 4 * 1024 * 1024
MAX_POLICY_RULES = 4096


def _unique_keys(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"重复的 JSON 字段：{key}")
        result[key] = value
    return result


def _invalid_constant(value: str) -> object:
    raise ValueError(f"无效的 JSON 常量：{value}")


def decode_policy_json(raw: bytes) -> object:
    if len(raw) > MAX_POLICY_BYTES:
        raise ValueError("规则文件超过 4 MiB")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_keys,
                      parse_constant=_invalid_constant)


def _file_stamp(info: os.stat_result) -> tuple[int, int, int, int]:
    # Windows 的 st_ctime 可能在打开文件时变化；用它比较 stat/fstat
    # 会把正常读取误判成“读取时文件已替换”。mtime+size+inode 足够。
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size


class ReloadablePolicy(Generic[T]):
    """One writer publishes a complete, immutable snapshot to readers."""

    def __init__(self, path: Path | None, compile_policy: Callable[[object], T], default: T) -> None:
        self.path = path
        self.compile_policy = compile_policy
        self.snapshot = (0, default)
        self.error = ""
        self.content: bytes | None = None
        self._last_seen: tuple[int, int, int, int] | None = None

    def _read(self, stamp: tuple[int, int, int, int]) -> bytes:
        assert self.path is not None
        with self.path.open("rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or _file_stamp(before) != stamp:
                raise OSError("读取时规则文件已替换")
            raw = stream.read(MAX_POLICY_BYTES + 1)
            if _file_stamp(os.fstat(stream.fileno())) != stamp:
                raise OSError("读取时规则文件已修改")
        if _file_stamp(self.path.stat()) != stamp:
            raise OSError("读取后规则文件已替换")
        return raw

    def refresh(self, *, missing_ok: bool = False, force: bool = False) -> bool:
        if self.path is None:
            return False
        try:
            info = self.path.stat()
            stamp = _file_stamp(info)
            if not force and stamp == self._last_seen:
                return False
            if not stat.S_ISREG(info.st_mode):
                raise OSError("规则文件必须是普通文件")
            self._last_seen = stamp
            if info.st_size > MAX_POLICY_BYTES:
                raise ValueError("规则文件超过 4 MiB")
            raw = self._read(stamp)
            if raw == self.content:
                self.error = ""
                return False
            candidate = self.compile_policy(decode_policy_json(raw))
            if _file_stamp(self.path.stat()) != stamp:
                raise OSError("校验时规则文件已替换")
        except FileNotFoundError as exc:
            self._last_seen = None
            self.error = "" if missing_ok and self.content is None else str(exc)
            return False
        except OSError as exc:
            self._last_seen = None
            self.error = str(exc)
            return False
        except (ValueError, RecursionError) as exc:
            self.error = str(exc)
            return False
        self.error = ""
        self.content = raw
        if self.snapshot[0] and candidate == self.snapshot[1]:
            return False
        self.snapshot = (self.snapshot[0] + 1, candidate)
        return True

    def verify_source(self) -> str:
        error = self.source_error()
        if error or self.path is None or self.content is None:
            return error
        try:
            if self._read(self._last_seen) != self.content:
                return "规则文件内容已在外部修改，尚未由用户确认重载"
        except OSError as exc:
            return str(exc)
        return ""

    def source_error(self) -> str:
        if self.path is None:
            return ""
        try:
            stamp = _file_stamp(self.path.stat())
        except FileNotFoundError:
            if self.content is None and not self.error:
                return ""
            return "规则文件不存在，当前活动规则未改变"
        except OSError as exc:
            return str(exc)
        if stamp != self._last_seen:
            return "规则文件已在外部修改，尚未由用户确认重载"
        return self.error

    def save(self, data: object) -> None:
        if self.error:
            raise ValueError(f"规则文件尚未通过校验：{self.error}")
        raw = (json.dumps(data, ensure_ascii=False, allow_nan=False, indent=2) + "\n").encode("utf-8")
        candidate = self.compile_policy(decode_policy_json(raw))
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temp_path = None
            try:
                with tempfile.NamedTemporaryFile(dir=self.path.parent, prefix=".rules-",
                                                 suffix=".tmp", delete=False) as stream:
                    temp_path = Path(stream.name)
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                written = _file_stamp(temp_path.stat())
                error = self.verify_source()
                if error:
                    raise OSError(error)
                os.replace(temp_path, self.path)
                temp_path = None
            finally:
                if temp_path is not None:
                    try:
                        temp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
            try:
                stamp = _file_stamp(self.path.stat())
                # Rename may change the creation/change timestamp.
                if stamp[:3] != written[:3] or stamp[3] != written[3]:
                    raise OSError("保存后规则文件已被替换或修改")
                self._last_seen = stamp
            except OSError as exc:
                self._last_seen = None
                self.error = str(exc)
                raise OSError(f"规则文件已替换，但未能确认保存结果：{exc}") from exc
        self.content = raw
        if not self.snapshot[0] or candidate != self.snapshot[1]:
            self.snapshot = (self.snapshot[0] + 1, candidate)
