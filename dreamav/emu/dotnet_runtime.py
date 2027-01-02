"""托管 .NET（CLI / CIL）指令级行为模拟器（云镜第 3 层补充）。

设计目标
--------
纯指令级：解析 PE 的 CLI 元数据，不执行真实宿主机代码，在 Python 内逐条解释
CIL 指令（栈机），把 `System.IO.File.*`、`Process.Start`、`WebClient.Download*`、
`RegistryKey.SetValue`、P/Invoke 等外部调用映射为与 Unicorn 路径相同格式的
行为事件（file/process/registry/network/download/memory/sleep/...），交给
`receptor.analyze` 的统一评分器。不做静态字符串评分，不调用树模型/ML。

覆盖范围（诚实边界）
--------------------
- ECMA-335 常用指令集、对象/数组/字段/虚调用/异常 catch/finally 基础语义；
- 常用 BCL 行为模型（IO/Net/Registry/Process/Reflection/Encoding/Crypto/WinForms
  事件泵的有限模拟）与常用 Win32 P/Invoke；
- 反射 `Assembly.Load(byte[])` 可递归进入内嵌托管载荷继续解释；
- 未建模调用返回默认值并记录到 unmodeled，不伪造行为事件。
"""

from __future__ import annotations

import base64
import contextlib
import gzip
import hashlib
import hmac
import io
import logging
import os
import re
import struct
import time
import zlib
from collections import Counter
from typing import Any

from .il_opcodes import OPCODES

# IL 解释热路径：把最常见的短指令预先归类，避免每条指令都走一长串
# name.startswith(...) 判断（字符串扫描曾占到 .NET 解释耗时的约 12%）。
_FAST_IL_KIND = {
    "nop": 1,
    "ldarg.0": 2, "ldarg.1": 3, "ldarg.2": 4, "ldarg.3": 5,
    "ldarg.s": 6, "ldarg": 6,
    "ldloc.0": 7, "ldloc.1": 8, "ldloc.2": 9, "ldloc.3": 10,
    "ldloc.s": 11, "ldloc": 11,
    "stloc.0": 12, "stloc.1": 13, "stloc.2": 14, "stloc.3": 15,
    "stloc.s": 16, "stloc": 16,
    "ldc.i4.m1": 17,
    "ldc.i4.0": 18, "ldc.i4.1": 19, "ldc.i4.2": 20, "ldc.i4.3": 21,
    "ldc.i4.4": 22, "ldc.i4.5": 23, "ldc.i4.6": 24, "ldc.i4.7": 25,
    "ldc.i4.8": 26,
    "ldc.i4.s": 27, "ldc.i4": 27,
    "ldnull": 28, "dup": 29, "pop": 30, "ldstr": 31,
    "call": 32, "callvirt": 32, "jmp": 33, "newobj": 34, "ret": 35,
    "br": 36, "br.s": 36,
    "blt": 37, "blt.s": 37, "bge": 38, "bge.s": 38,
    "ble": 39, "ble.s": 39, "bgt": 40, "bgt.s": 40,
    "beq": 41, "beq.s": 41, "bne.un": 42, "bne.un.s": 42,
    "brtrue": 43, "brtrue.s": 43, "brfalse": 44, "brfalse.s": 44,
    "add": 45, "stelem.i1": 46,
    "clt": 47, "cgt": 48, "ceq": 49,
    "ldfld": 50, "stfld": 51,
    "conv.u1": 52, "conv.i4": 53,
    "mul": 54, "div": 55, "stelem.i4": 56, "ldc.r8": 57,
    "ldelem.u1": 58, "sub": 59, "conv.r8": 60, "and": 61,
    "ldsfld": 62, "stsfld": 63, "ldlen": 64, "newarr": 65,
    "ldelem.i4": 66, "stelem.i4": 56, "ldelem": 66, "stelem": 67,
    "or": 68, "xor": 69, "shl": 70, "shr": 71, "shr.un": 72,
    "rem": 73, "neg": 74, "not": 75, "conv.i8": 76, "conv.u8": 77,
    "box": 78, "unbox.any": 79, "ldftn": 80, "ldelema": 81,
    "initobj": 82, "ldobj": 83,
    "stind.i1": 84, "stind.i2": 84, "stind.i4": 84, "stind.i8": 84,
    "stind.r4": 84, "stind.r8": 84, "stind.ref": 84,
    "ldind.i1": 85, "ldind.i2": 85, "ldind.i4": 85, "ldind.i8": 85,
    "ldind.u1": 85, "ldind.u2": 85, "ldind.u4": 85, "ldind.u8": 85,
    "ldind.r4": 85, "ldind.r8": 85, "ldind.ref": 85,
}


def _decode_il_code(code: bytes) -> list[Any] | None:
    """把方法体预解码为按字节偏移索引的指令表，循环热路径不再反复解析字节码。"""
    n = len(code)
    dec: list[Any] = [None] * n
    pc = 0
    try:
        while pc < n:
            off = pc
            op = code[pc]
            pc += 1
            if op == 0xFE:
                if pc >= n:
                    return None
                op = 0xFE00 | code[pc]
                pc += 1
            entry = OPCODES.get(op)
            if entry is None:
                return None
            name, oper = entry
            operand: Any = None
            if oper == "InlineNone":
                pass
            elif oper == "ShortInlineI":
                operand = struct.unpack_from("<b", code, pc)[0] if pc < n else 0
                pc += 1
            elif oper == "ShortInlineVar":
                operand = code[pc] if pc < n else 0
                pc += 1
            elif oper == "InlineVar":
                operand = struct.unpack_from("<H", code, pc)[0] if pc + 2 <= n else 0
                pc += 2
            elif oper == "InlineI":
                operand = struct.unpack_from("<i", code, pc)[0] if pc + 4 <= n else 0
                pc += 4
            elif oper == "InlineI8":
                operand = struct.unpack_from("<q", code, pc)[0] if pc + 8 <= n else 0
                pc += 8
            elif oper == "ShortInlineR":
                operand = struct.unpack_from("<f", code, pc)[0] if pc + 4 <= n else 0.0
                pc += 4
            elif oper == "InlineR":
                operand = struct.unpack_from("<d", code, pc)[0] if pc + 8 <= n else 0.0
                pc += 8
            elif oper == "InlineBrTarget":
                d = struct.unpack_from("<i", code, pc)[0] if pc + 4 <= n else 0
                pc += 4
                operand = pc + d
            elif oper == "ShortInlineBrTarget":
                d = struct.unpack_from("<b", code, pc)[0] if pc < n else 0
                pc += 1
                operand = pc + d
            elif oper in ("InlineMethod", "InlineField", "InlineType", "InlineTok", "InlineSig"):
                operand = struct.unpack_from("<I", code, pc)[0] if pc + 4 <= n else 0
                pc += 4
            elif oper == "InlineString":
                operand = struct.unpack_from("<I", code, pc)[0] if pc + 4 <= n else 0
                pc += 4
            elif oper == "InlineSwitch":
                cnt = struct.unpack_from("<I", code, pc)[0] if pc + 4 <= n else 0
                pc += 4
                lim = min(cnt, 4096)
                diffs = [struct.unpack_from("<i", code, pc + 4 * i)[0] for i in range(lim)]
                pc += 4 * lim
                operand = (pc, diffs)
            else:
                return None
            dec[off] = (_FAST_IL_KIND.get(name, 0), name, operand, pc)
    except Exception:
        return None
    return dec


def _ival(v: Any, default: int = 0) -> int:
    """dnfile 的 Flag/枚举字段兼容转 int。"""
    if isinstance(v, int):
        return v
    val = getattr(v, "value", None)
    if isinstance(val, int):
        return val
    # dnfile.enums.ClrFlags：用布尔属性保存各标志位，需按枚举定义还原位掩码
    d = getattr(v, "__dict__", None)
    if isinstance(d, dict):
        flag_classes = getattr(type(v), "_flags", None)
        if flag_classes:
            if not isinstance(flag_classes, (tuple, list)):
                flag_classes = (flag_classes,)
            out = 0
            for fc in flag_classes:
                for k, on in d.items():
                    if on and hasattr(fc, k):
                        try:
                            out |= int(getattr(fc, k))
                        except Exception:
                            pass
            if out:
                return out
    try:
        return int(v)
    except Exception:
        return default


# dnfile 是可选的：缺失时优雅退回“仅标注不支持 .NET”的旧行为。
try:  # pragma: no cover
    import dnfile

    _HAS_DNFILE = True
except Exception:  # pragma: no cover
    dnfile = None
    _HAS_DNFILE = False


# ---------------------------------------------------------------------------
# 结果对象（与 Emulator / core.EmulationResult 的必要字段兼容）
# ---------------------------------------------------------------------------
class DotNetEmuResult:
    def __init__(self) -> None:
        self.arch = "cil"
        self.insns = 0
        self.insns_lower_bound = 0
        self.api_calls = 0
        self.stopped_reason = "dotnet_entry_returned"
        self.elapsed_ms = 0.0
        self.behavior_events: list[dict[str, Any]] = []
        self.unmodeled_apis: Counter = Counter()
        self.emulated = True
        self.api_names: Counter = Counter()
        self.notes: list[str] = []
        self.error = ""


class DotNetBudget:
    def __init__(self, data: bytes, *, max_seconds: float = 1.2, max_ops: int = 350_000) -> None:
        self.data = data
        self.max_seconds = float(max_seconds)
        self.max_ops = int(max_ops)


class _StopExec(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _CilThrow(Exception):
    def __init__(self, obj: Any) -> None:
        super().__init__(str(obj))
        self.obj = obj


class _Ref:
    """byref（托管指针）最小模型：绑定到 local/arg/field/array 元素。"""

    __slots__ = ("getter", "setter", "arr", "idx")

    def __init__(self, getter=None, setter=None, *, arr=None, idx: int = 0) -> None:
        self.getter = getter
        self.setter = setter
        self.arr = arr
        self.idx = idx

    def get(self):
        if self.arr is not None:
            return self.arr.items[self.idx]
        return self.getter()

    def set(self, value) -> None:
        if self.arr is not None:
            self.arr.items[self.idx] = value
            return
        self.setter(value)


class _Box:
    """装箱/值类型令牌或 ldtoken 结果。"""
    __slots__ = ("value", "type")

    def __init__(self, value: Any = 0, type_name: str = "") -> None:
        self.value = value
        self.type = type_name


class _Obj:
    __slots__ = ("type", "fields", "ext")

    def __init__(self, type_name: str, ext: Any = None) -> None:
        self.type = type_name
        self.fields: dict[Any, Any] = {}
        self.ext = ext if ext is not None else {}


class _Array:
    __slots__ = ("elem", "items")

    def __init__(self, elem: str = "System.Object", items: list[Any] | None = None) -> None:
        self.elem = elem
        self.items = items if items is not None else []


class _Delegate:
    __slots__ = ("module", "token", "target", "obj")

    def __init__(self, module: "CilModule", token: int, target=None, obj=None) -> None:
        self.module = module
        self.token = token
        self.target = target
        self.obj = obj


class _FieldToken:
    __slots__ = ("module", "value")

    def __init__(self, module: "CilModule", value: int) -> None:
        self.module = module
        self.value = value


def _res_read7(data: bytes, p: int) -> tuple[int, int]:
    v = 0
    sh = 0
    for _ in range(6):
        if p >= len(data):
            return v, p
        b = data[p]
        p += 1
        v |= (b & 0x7F) << sh
        if not (b & 0x80):
            return v, p
        sh += 7
    return v, p


def _parse_dotnet_resources(raw: bytes) -> dict[str, Any]:
    """解析 .NET .resources 二进制（ResourceReader v1/v2），返回资源名 -> 值。

    仅支持行为模拟需要的值类型：字符串、byte[]、Stream、基础数值、用户类型原始字节。
    解析失败返回空字典，不抛异常。
    """
    out: dict[str, Any] = {}
    try:
        if not raw or len(raw) < 24 or raw[:4] != b"\xce\xca\xef\xbe":
            return out
        hv, hs = struct.unpack_from("<II", raw, 4)
        # 12 = magic + headerVersion + headerSize；hs 为管理头之后到运行时头的字节数
        p = 12 + hs
        if p + 12 > len(raw):
            return out
        ver, nres, ntypes = struct.unpack_from("<III", raw, p)
        p += 12
        types: list[str] = []
        for _ in range(ntypes):
            ln, p = _res_read7(raw, p)
            types.append(raw[p:p + ln].decode("utf-8", "replace"))
            p += ln
        p = (p + 7) & ~7
        # nameHashes[nres] + namePositions[nres]
        if p + nres * 8 + 4 > len(raw):
            return out
        p += nres * 8
        data_off, = struct.unpack_from("<I", raw, p)
        p += 4
        name_start = p

        def read_value(vp: int, limit: int) -> Any:
            tc, q = _res_read7(raw, vp)
            if tc == 0:
                return None
            if tc == 1:
                ln, q = _res_read7(raw, q)
                return raw[q:q + ln].decode("utf-8", "replace")
            if tc in (2, 4, 5):
                return raw[q] if q < limit else 0
            if tc in (3,):
                return raw[q:q + 2].decode("utf-16le", "replace")
            if tc in (6, 7):
                return struct.unpack_from("<h" if tc == 6 else "<H", raw, q)[0] if q + 2 <= limit else 0
            if tc in (8, 9):
                return struct.unpack_from("<i" if tc == 8 else "<I", raw, q)[0] if q + 4 <= limit else 0
            if tc in (10, 11):
                return struct.unpack_from("<q" if tc == 10 else "<Q", raw, q)[0] if q + 8 <= limit else 0
            if tc == 12:
                return struct.unpack_from("<f", raw, q)[0] if q + 4 <= limit else 0.0
            if tc == 13:
                return struct.unpack_from("<d", raw, q)[0] if q + 8 <= limit else 0.0
            if tc in (15, 16):
                return struct.unpack_from("<q", raw, q)[0] if q + 8 <= limit else 0
            if tc == 32 or tc == 33:
                ln = struct.unpack_from("<i", raw, q)[0] if q + 4 <= limit else 0
                q += 4
                b = bytes(raw[q:q + max(0, ln)])
                return b
            if tc >= 64:
                idx = tc - 64
                # 用户类型索引可能带扩展 7bit 编码
                if idx == 0x7F:
                    idx2, q = _res_read7(raw, q)
                    idx = idx2 + 0x7F
                tn = types[idx] if 0 <= idx < len(types) else ""
                # v2 资源表中用户类型值直接跟随 BinaryFormatter/自定义字节流，
                # 长度由排序后的下一个资源值偏移（limit）界定，串内没有长度前缀。
                return {"__user__": tn, "bytes": bytes(raw[q:max(q, limit)])}
            return None

        # 名字节区：连续 [7bit字节长][UTF-16LE 名][4字节数据偏移] 条目，直到 data_off
        entries: list[tuple[str, int]] = []
        q = name_start
        guard = 0
        while q < data_off and q + 5 <= len(raw) and guard < 4096:
            guard += 1
            nlen, q2 = _res_read7(raw, q)
            if nlen <= 0 or nlen > 4096 or q2 + nlen + 4 > len(raw):
                break
            nm = raw[q2:q2 + nlen].decode("utf-16le", "replace")
            q3 = q2 + nlen
            voff, = struct.unpack_from("<I", raw, q3)
            q = q3 + 4
            vp = data_off + voff
            if 0 <= vp < len(raw):
                entries.append((nm, vp))
        # 数据区按偏移顺序紧凑排列：后一个值偏移就是前一个用户类型字节流的边界
        ordered = sorted({vp for _, vp in entries})
        next_off = {vp: (ordered[i + 1] if i + 1 < len(ordered) else len(raw)) for i, vp in enumerate(ordered)}
        for nm, vp in entries:
            out[nm] = read_value(vp, next_off.get(vp, len(raw)))
    except Exception:
        return out
    return out


class _CachedRows:
    """按索引惰性解析 dnfile 行并永久缓存，避免初始化时整表解析与大表重复解析。"""
    __slots__ = ("_src", "_eval", "_n", "_rows", "_loaded")

    def __init__(self, src: Any) -> None:
        self._src = src
        self._eval = getattr(src, "eval_func", None)
        try:
            self._n = len(src)
        except Exception:
            self._n = 0
        self._rows: list[Any] = [None] * self._n
        self._loaded: list[bool] = [False] * self._n

    def __len__(self) -> int:
        return self._n

    def _get(self, i: int) -> Any:
        i = int(i)
        if i < 0:
            i += self._n
        if not (0 <= i < self._n):
            raise IndexError(i)
        if not self._loaded[i]:
            row = None
            if self._eval is not None:
                try:
                    row = self._eval(i, None)
                except Exception:
                    row = None
            if row is None:
                try:
                    row = self._src[i]
                except Exception:
                    row = None
            self._rows[i] = row
            self._loaded[i] = True
        return self._rows[i]

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, slice):
            return [self._get(i) for i in range(*key.indices(self._n))]
        return self._get(key)

    def __iter__(self):
        for i in range(self._n):
            yield self._get(i)


class _TypeRefObj:
    __slots__ = ("name", "module")

    def __init__(self, name: str, module: "CilModule | None" = None) -> None:
        self.name = name
        self.module = module

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _TypeRefObj):
            return False
        return self.name == other.name and (self.module is other.module or self.module is None or other.module is None)

    def __hash__(self) -> int:
        return hash(self.name)

    def __repr__(self) -> str:  # pragma: no cover
        return f"<type {self.name}>"


class _MethodRefObj:
    __slots__ = ("module", "token", "name", "owner")

    def __init__(self, module: "CilModule", token: int, name: str, owner: str) -> None:
        self.module = module
        self.token = token
        self.name = name
        self.owner = owner


# ---------------------------------------------------------------------------
# 单个 .NET 程序集（PE/CLI 元数据 + IL）
# ---------------------------------------------------------------------------
class CilModule:
    def __init__(self, data: bytes, host: "DotNetRuntime", name: str = "sample.exe") -> None:
        self.data = data
        self.host = host
        self.name = name
        self.events = host.events
        for logger_name in ("dnfile", "pefile"):
            logging.getLogger(logger_name).setLevel(logging.CRITICAL)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            # 仅解析 CLI 元数据目录，跳过重定位/资源/导出等无关 PE 目录，
            # 避免大 .NET DLL（如 mshtml/PowerShell/CoreLib）在 pefile 全量加载上耗时数十秒。
            self.pe = dnfile.dnPE(data=data, fast_load=True, clr_lazy_load=True)
            try:
                self.pe.parse_data_directories(directories=[14])  # COM Descriptor
            except Exception:
                pass
        net = getattr(self.pe, "net", None)
        if net is None or not getattr(net, "mdtables", None):
            raise ValueError("not a CLI assembly")
        # dnfile 0.18 的兼容修复：
        # 1) 同时在 #~ / #Schema 流时 net.mdtables 可能被最后出现的空 #Schema 覆盖；
        # 2) 部分样本含重复 #Strings/#Blob/#GUID 流，后出现的空流会覆盖真实堆。
        # 这里用 metadata.streams_list 按名字保留“最大的非空流”并重新绑定表堆。
        streams_list = list(getattr(net.metadata, "streams_list", None) or [])
        if not streams_list:
            streams_list = list((getattr(net.metadata, "streams", None) or {}).values())
        best_by_name: dict[bytes, Any] = {}
        stream_name_counts: dict[bytes, int] = {}
        for s in streams_list:
            try:
                nm = getattr(s.struct, "Name", b"")
                if isinstance(nm, str):
                    nm = nm.encode("latin1", "replace")
                sz = _ival(getattr(s.struct, "Size", 0))
            except Exception:
                continue
            stream_name_counts[nm] = stream_name_counts.get(nm, 0) + 1
            old = best_by_name.get(nm)
            if old is None or sz > _ival(getattr(old.struct, "Size", 0)):
                best_by_name[nm] = s
        dup_streams = any(c > 1 for c in stream_name_counts.values())
        real_tables = best_by_name.get(b"#~") or best_by_name.get(b"#-")
        need_reparse = bool(
            real_tables is not None
            and (
                dup_streams
                or getattr(net, "mdtables", None) is not real_tables
                or not getattr(real_tables, "tables", None)
            )
        )
        if real_tables is not None and need_reparse:
            good_heaps = [best_by_name[k] for k in (b"#Strings", b"#GUID", b"#Blob") if k in best_by_name]
            # 重新按“非空堆”解析表流，避免已被空重复堆加载出的 None 行。
            try:
                from dnfile.stream import MetaDataTables as _MDTables
                fresh = _MDTables(real_tables.rva, real_tables.struct, real_tables.__data__)
                fresh.file_offset = real_tables.file_offset
                try:
                    fresh._data_size = real_tables._data_size
                except Exception:
                    pass
                fresh.parse(good_heaps, lazy_load=True)
                if getattr(fresh, "tables", None):
                    real_tables = fresh
            except Exception:
                pass
            net.mdtables = real_tables
            for hname, attr in ((b"#Strings", "strings"), (b"#Blob", "blobs"), (b"#GUID", "guids"), (b"#US", "user_strings")):
                hs = best_by_name.get(hname)
                if hs is not None:
                    try:
                        setattr(net, attr, hs)
                    except Exception:
                        pass
        self.mdt = net.mdtables
        self.struct = net.struct
        self.entry_token = int(getattr(self.struct, "EntryPointTokenOrRva", 0) or 0)
        self.flags = int(getattr(self.struct, "Flags", 0) or 0)

        def rows(name: str, eager: bool = False):
            t = getattr(self.mdt, name, None)
            if t is None:
                return []
            r = getattr(t, "rows", None)
            if r is None:
                return []
            if eager or not hasattr(r, "eval_func"):
                return list(r)
            # 大表保留按需解析 + 行缓存：len()/按索引访问只解析用到的行，
            # 且每个索引只解析一次（快于 dnfile 原生的每次索引回调）。
            return _CachedRows(r)

        self.tdefs = rows("TypeDef")
        self.methods = rows("MethodDef")
        self.fields = rows("Field")
        self.trefs = rows("TypeRef")
        self.mrefs = rows("MemberRef")
        self.mspecs = rows("MethodSpec")
        self.tspecs = rows("TypeSpec")
        self.modrefs = rows("ModuleRef")
        self.implmaps = rows("ImplMap", eager=True)
        self.fieldrvas = rows("FieldRva", eager=True)
        self.mresources = rows("ManifestResource")
        self._resource_entries_cache: dict[str, dict[str, Any]] = {}
        self.call_stack: list[tuple[CilModule, int]] = []
        self.params = []  # 参数行不从元数据批量解析，按需从签名读取
        self.standalones = rows("StandAloneSig")
        self.constants = rows("Constant")
        self.properties = rows("Property")
        self.propmaps = rows("PropertyMap")

        self._type_cache: dict[int, str] = {}
        self._sig_cache: dict[int, tuple[list[str], str, bool]] = {}
        self._method_flags_cache: dict[int, tuple[int, int]] = {}
        self._mspec_raw_cache: dict[int, int] = {}
        self._mref_info_cache: dict[int, tuple[str, str, list[str], str, bool]] = {}
        self._field_info_cache: dict[int, tuple[str, str, bool]] = {}
        self._arity_cache: dict[int, int] = {}
        self._ret_cache: dict[int, tuple[list[str], str]] = {}
        self._call_meta_cache: dict[int, tuple[int, bool]] = {}
        self._fast_call_cache: dict[int, Any] = {}
        self._callee_cache: dict[int, tuple[str, Any]] = {}
        self._ext_call_cache: dict[int, tuple[str, str, list[str], str, bool, int]] = {}
        self._body_cache: dict[int, dict[str, Any] | None] = {}
        self._res_cache: dict[str, bytes | None] = {}
        self._cctor_done: set[int] = set()
        self._cctor_running: set[int] = set()
        self.generic_ctx: list[list[str]] = []
        self.type_by_name: dict[str, int] = {}
        self.value_types: set[str] = set()
        self.ui_form_types: set[str] = set()
        self.delegate_types: set[str] = set()
        self.field_owner: dict[int, int] = {}
        self.method_owner: dict[int, int] = {}
        self.method_by_type_name: dict[tuple[int, str, int], int] = {}
        self._method_candidates: dict[tuple[int, str], list[int]] = {}
        self._cctor_owners: set[int] = set()
        self.fieldrva: dict[int, int] = {}
        self.static_fields: dict[int, Any] = {}
        self.pinvoke: dict[int, tuple[str, str]] = {}
        self.type_init_events: set[int] = set()
        self._build_indices()

    # ---- 元数据索引 ----
    def _raw_table_layout(self, name: str) -> tuple[bytes, int, int, dict[str, int], dict[str, int], bytes] | None:
        """读取 dnfile 元数据表的原始行布局（不逐行构造 Row 对象）。

        大程序集（如 26MB 的 WinRT 投影 DLL）的 TypeDef/MethodDef 可达数十万行，
        逐行走 dnfile 的 pefile.Structure 解析要数秒；索引阶段只需要 Name 偏移和
        MethodList/FieldList 整数字段，直接按行步长读原始字节快两个数量级。
        """
        tab = getattr(self.mdt, name, None)
        if tab is None:
            return None
        data = getattr(tab, "_table_data", None)
        try:
            n = int(getattr(tab, "num_rows", 0) or 0)
            row_size = int(getattr(tab, "row_size", 0) or 0)
        except Exception:
            return None
        if n <= 0 or row_size <= 0 or not isinstance(data, (bytes, bytearray, memoryview)):
            return None
        if len(data) < n * row_size:
            return None
        try:
            r0 = tab.rows[0]
            struct_obj = getattr(r0, "struct", None)
            offs_raw = getattr(struct_obj, "__field_offsets__", None)
        except Exception:
            return None
        if not isinstance(offs_raw, dict) or not offs_raw:
            return None
        offs = {str(k): int(v) for k, v in offs_raw.items()}
        ordered = sorted(offs.items(), key=lambda kv: kv[1])
        sizes: dict[str, int] = {}
        for i, (key, off) in enumerate(ordered):
            nxt = ordered[i + 1][1] if i + 1 < len(ordered) else row_size
            if off < 0 or nxt < off:
                return None
            sizes[key] = nxt - off
        heap = getattr(tab, "_strings_heap", None)
        hdata = getattr(heap, "__data__", None) if heap is not None else None
        if not isinstance(hdata, (bytes, bytearray, memoryview)):
            hdata = b""
        return bytes(data), n, row_size, offs, sizes, bytes(hdata)

    @staticmethod
    def _raw_uint(data: bytes, pos: int, size: int) -> int:
        if size == 2:
            return data[pos] | (data[pos + 1] << 8)
        if size == 4:
            return int.from_bytes(data[pos : pos + 4], "little")
        if size == 1:
            return data[pos]
        return int.from_bytes(data[pos : pos + size], "little")

    @staticmethod
    def _raw_heap_str(heap: bytes, idx: int) -> str:
        if idx <= 0 or idx >= len(heap):
            return ""
        end = heap.find(b"\x00", idx)
        if end < 0:
            end = len(heap)
        return heap[idx:end].decode("utf-8", "replace")

    def _build_indices_fast(self) -> bool:
        td_raw = self._raw_table_layout("TypeDef")
        md_raw = self._raw_table_layout("MethodDef")
        if td_raw is None or md_raw is None:
            return False
        td_data, td_n, td_rs, td_off, td_sz, td_heap = td_raw
        md_data, md_n, md_rs, md_off, md_sz, md_heap = md_raw
        td_need = ("TypeName_StringIndex", "TypeNamespace_StringIndex", "Extends_CodedIndex", "FieldList_Index", "MethodList_Index")
        md_need = ("Name_StringIndex",)
        if any(k not in td_off for k in td_need) or any(k not in md_off for k in md_need):
            return False
        o_tn, s_tn = td_off["TypeName_StringIndex"], td_sz["TypeName_StringIndex"]
        o_tns, s_tns = td_off["TypeNamespace_StringIndex"], td_sz["TypeNamespace_StringIndex"]
        o_ext, s_ext = td_off["Extends_CodedIndex"], td_sz["Extends_CodedIndex"]
        o_fl, s_fl = td_off["FieldList_Index"], td_sz["FieldList_Index"]
        o_ml, s_ml = td_off["MethodList_Index"], td_sz["MethodList_Index"]
        o_mn, s_mn = md_off["Name_StringIndex"], md_sz["Name_StringIndex"]
        td_starts: list[tuple[int, int, int]] = []
        ext_rows: list[tuple[int, int]] = []
        for rid in range(1, td_n + 1):
            base = (rid - 1) * td_rs
            tn = self._raw_heap_str(td_heap, self._raw_uint(td_data, base + o_tn, s_tn))
            tns = self._raw_heap_str(td_heap, self._raw_uint(td_data, base + o_tns, s_tns))
            full = f"{tns}.{tn}" if tns else tn
            self.type_by_name.setdefault(full, rid)
            mstart = self._raw_uint(td_data, base + o_ml, s_ml)
            fstart = self._raw_uint(td_data, base + o_fl, s_fl)
            td_starts.append((rid, mstart, fstart))
            ext_rows.append((rid, self._raw_uint(td_data, base + o_ext, s_ext)))
        method_total = len(self.methods)
        field_total = len(self.fields)
        for idx, (rid, mstart, fstart) in enumerate(td_starts):
            mend = td_starts[idx + 1][1] if idx + 1 < len(td_starts) else method_total + 1
            fend = td_starts[idx + 1][2] if idx + 1 < len(td_starts) else field_total + 1
            for mrid in range(mstart, mend):
                if 1 <= mrid <= md_n:
                    self.method_owner[mrid] = rid
            for frid in range(fstart, fend):
                if 1 <= frid <= field_total:
                    self.field_owner[frid] = rid
        for rid in range(1, md_n + 1):
            base = (rid - 1) * md_rs
            mname = self._raw_heap_str(md_heap, self._raw_uint(md_data, base + o_mn, s_mn))
            owner = self.method_owner.get(rid, 0)
            self._method_candidates.setdefault((owner, mname), []).append(rid)
            self.method_by_type_name.setdefault((owner, mname, -1), rid)
            if mname == ".cctor":
                self._cctor_owners.add(owner)
        vt_queue: list[tuple[int, str]] = []
        for rid, raw_ext in ext_rows:
            try:
                tag, r = raw_ext & 3, raw_ext >> 2
                if not r:
                    continue
                if tag == 0:
                    vt_queue.append((rid, f"__typedef__{r}"))
                elif tag == 1:
                    vt_queue.append((rid, self.tref_name(r)))
            except Exception:
                continue
        for rid, base_type in vt_queue:
            if base_type in ("System.ValueType", "System.Enum"):
                self.value_types.add(self._typename(rid))
        changed = True
        while changed:
            changed = False
            for rid, base_type in vt_queue:
                if base_type.startswith("__typedef__"):
                    br = int(base_type.split("__")[-1])
                    if self._typename(br) in self.value_types and self._typename(rid) not in self.value_types:
                        self.value_types.add(self._typename(rid))
                        changed = True
        self._mark_delegate_types(vt_queue)
        self._mark_ui_form_types(vt_queue)
        return True

    def _mark_delegate_types(self, vt_queue: list[tuple[int, str]]) -> None:
        changed = True
        while changed:
            changed = False
            for rid, base_type in vt_queue:
                nm = self._typename(rid)
                if nm in self.delegate_types:
                    continue
                is_del = (
                    base_type in ("System.Delegate", "System.MulticastDelegate")
                    or base_type.endswith("EventHandler")
                    or base_type.endswith(".Delegate")
                )
                if not is_del and base_type.startswith("__typedef__"):
                    try:
                        is_del = self._typename(int(base_type.split("__")[-1])) in self.delegate_types
                    except Exception:
                        is_del = False
                if is_del:
                    self.delegate_types.add(nm)
                    changed = True

    def _mark_ui_form_types(self, vt_queue: list[tuple[int, str]]) -> None:
        """识别继承自 WinForms Form/UserControl（或 WPF Window）的自定义窗体类型。

        VB.NET/C# 窗体类常叫 login/ListNhanVien，不含 Form 字样；只按类型名子串
        判断会让它们的 .ctor 变成普通对象，Application.Run 找不到窗体，Load/按钮/
        Timer 事件永远不会被驱动。
        """
        roots = (
            "System.Windows.Forms.Form",
            "System.Windows.Forms.UserControl",
        )
        changed = True
        while changed:
            changed = False
            for rid, base_type in vt_queue:
                nm = self._typename(rid)
                if nm in self.ui_form_types:
                    continue
                is_form = base_type in roots or base_type.endswith(".Form")
                if not is_form and base_type.startswith("__typedef__"):
                    try:
                        is_form = self._typename(int(base_type.split("__")[-1])) in self.ui_form_types
                    except Exception:
                        is_form = False
                if is_form:
                    self.ui_form_types.add(nm)
                    changed = True

    def _build_indices(self) -> None:
        if not self._build_indices_fast():
            # TypeDef -> method/field 范围
            td_starts = []
            for rid, row in enumerate(self.tdefs, 1):
                mstart = int(getattr(row.struct, "MethodList_Index", 1))
                fstart = int(getattr(row.struct, "FieldList_Index", 1))
                td_starts.append((rid, mstart, fstart))
                name = self._typename(rid)
                self.type_by_name.setdefault(name, rid)
            for idx, (rid, mstart, fstart) in enumerate(td_starts):
                mend = td_starts[idx + 1][1] if idx + 1 < len(td_starts) else len(self.methods) + 1
                fend = td_starts[idx + 1][2] if idx + 1 < len(td_starts) else len(self.fields) + 1
                for mrid in range(mstart, mend):
                    if 1 <= mrid <= len(self.methods):
                        self.method_owner[mrid] = rid
                for frid in range(fstart, fend):
                    if 1 <= frid <= len(self.fields):
                        self.field_owner[frid] = rid
            for mrid, row in enumerate(self.methods, 1):
                owner = self.method_owner.get(mrid, 0)
                mname = str(row.Name)
                # 不在初始化阶段解析全部方法签名（大程序集上万方法会耗时数十秒）；
                # 仅按 (类型, 名称) 建候选表，参数个数在反射/调用查找时按需解析。
                self._method_candidates.setdefault((owner, mname), []).append(mrid)
                self.method_by_type_name.setdefault((owner, mname, -1), mrid)
                if mname == ".cctor":
                    self._cctor_owners.add(owner)
            # 值类型（struct/enum）识别：默认局部变量初始化为 _Obj 以供 ldfld/stfld 和 P/Invoke 使用
            vt_queue: list[tuple[int, str]] = []
            for rid, row in enumerate(self.tdefs, 1):
                try:
                    # 直接读取原始编码索引，避免触发 dnfile 全表懒加载（大程序集会耗时数十秒）
                    raw_ext = int(getattr(row.struct, "Extends_CodedIndex", 0) or 0)
                    tag, r = raw_ext & 3, raw_ext >> 2
                    if not r:
                        continue
                    if tag == 0:
                        vt_queue.append((rid, f"__typedef__{r}"))
                    elif tag == 1:
                        vt_queue.append((rid, self.tref_name(r)))
                except Exception:
                    continue
            for rid, base in vt_queue:
                if base in ("System.ValueType", "System.Enum"):
                    self.value_types.add(self._typename(rid))
            # 值类型继承自其他自定义 struct 的传递闭包
            changed = True
            while changed:
                changed = False
                for rid, base in vt_queue:
                    if base.startswith("__typedef__"):
                        br = int(base.split("__")[-1])
                        if self._typename(br) in self.value_types and self._typename(rid) not in self.value_types:
                            self.value_types.add(self._typename(rid))
                            changed = True
            self._mark_delegate_types(vt_queue)
            self._mark_ui_form_types(vt_queue)
        # P/Invoke 映射
        for row in self.implmaps:
            try:
                raw_mf = int(getattr(row.struct, "MemberForwarded_CodedIndex", 0) or 0)
                # MemberForwarded: tag 0=Field, 1=MethodDef
                if (raw_mf & 1) != 1:
                    continue
                mrid = raw_mf >> 1
                srid = int(getattr(row.struct, "ImportScope_Index", 0) or 0)
                dll = ""
                if 1 <= srid <= len(self.modrefs):
                    dll = str(self.modrefs[srid - 1].Name)
                entry = str(getattr(row, "ImportName", None) or "")
                if mrid:
                    self.pinvoke[mrid] = (dll.lower(), entry or str(self.methods[mrid - 1].Name))
            except Exception:
                continue
        # FieldRVA
        for row in self.fieldrvas:
            try:
                frid = int(getattr(row.struct, "Field_Index", 0) or 0)
                if frid:
                    self.fieldrva[frid] = int(getattr(row.struct, "Rva", 0) or row.Rva)
            except Exception:
                pass
        # 泛型方法签名/本地变量签名缓存

    def _typename(self, rid: int) -> str:
        if not (1 <= rid <= len(self.tdefs)):
            return ""
        row = self.tdefs[rid - 1]
        ns = str(row.TypeNamespace or "")
        nm = str(row.TypeName or "")
        return f"{ns}.{nm}" if ns else nm

    def tref_name(self, rid: int) -> str:
        if not (1 <= rid <= len(self.trefs)):
            return ""
        row = self.trefs[rid - 1]
        ns = str(row.TypeNamespace or "")
        nm = str(row.TypeName or "")
        full = f"{ns}.{nm}" if ns else nm
        # 嵌套类型用 '/' 表示（直接读原始 ResolutionScope，避免触发 dnfile 全表解析）
        try:
            raw_rs = int(getattr(row.struct, "ResolutionScope_CodedIndex", 0) or 0)
            if raw_rs and (raw_rs & 3) == 3:  # tag 3 = TypeRef
                outer = self.tref_name(raw_rs >> 2)
                if outer:
                    full = outer + "/" + nm
        except Exception:
            pass
        return full

    def _cu(self, blob: bytes, pos: int) -> tuple[int, int]:
        b = blob[pos]
        if b & 0x80 == 0:
            return b, pos + 1
        if b & 0xC0 == 0x80:
            return ((b & 0x3F) << 8) | blob[pos + 1], pos + 2
        if b & 0xE0 == 0xC0:
            return ((b & 0x1F) << 24) | (blob[pos + 1] << 16) | (blob[pos + 2] << 8) | blob[pos + 3], pos + 4
        return 0, pos + 1

    def _resolve_tdor(self, value: int) -> tuple[str, str]:
        tag = value & 3
        rid = value >> 2
        if tag == 0:
            return ("TypeDef", self._typename(rid))
        if tag == 1:
            return ("TypeRef", self.tref_name(rid))
        if tag == 2:
            if 1 <= rid <= len(self.tspecs):
                try:
                    blob = self._blob(self.tspecs[rid - 1].Signature)
                    t, _ = self._parse_type(blob, 0)
                    return ("TypeSpec", t)
                except Exception:
                    return ("TypeSpec", "")
            return ("TypeSpec", "")
        return ("?", "")

    @staticmethod
    def _blob(item) -> bytes:
        val = getattr(item, "value", None)
        if val is None:
            try:
                val = bytes(item)
            except Exception:
                return b""
        return bytes(val)

    def _parse_type(self, blob: bytes, pos: int, depth: int = 0) -> tuple[str, int]:
        if pos >= len(blob) or depth > 16:
            return ("System.Object", pos)
        b = blob[pos]
        pos += 1
        if b in (0x1F, 0x20):  # cmod
            _, pos = self._cu(blob, pos)
            return self._parse_type(blob, pos, depth + 1)
        if b == 0x45:  # pinned
            t, pos = self._parse_type(blob, pos, depth + 1)
            return (t, pos)
        if b == 0x10:  # byref
            t, pos = self._parse_type(blob, pos, depth + 1)
            return ("ref " + t, pos)
        if b == 0x0F:  # pointer
            t, pos = self._parse_type(blob, pos, depth + 1)
            return (t + "*", pos)
        if b == 0x1D:  # SZARRAY
            t, pos = self._parse_type(blob, pos, depth + 1)
            return (t + "[]", pos)
        if b == 0x14:  # ARRAY
            t, pos = self._parse_type(blob, pos, depth + 1)
            rank, pos = self._cu(blob, pos)
            nsizes, pos = self._cu(blob, pos)
            for _ in range(nsizes):
                _, pos = self._cu(blob, pos)
            nlo, pos = self._cu(blob, pos)
            for _ in range(nlo):
                _, pos = self._cu(blob, pos)
            return (t + "[]", pos)
        if b in (0x11, 0x12):  # VALUETYPE / CLASS
            val, pos = self._cu(blob, pos)
            _, t = self._resolve_tdor(val)
            return (t, pos)
        if b == 0x15:  # GENERICINST
            kind = blob[pos]
            pos += 1
            val, pos = self._cu(blob, pos)
            _, base = self._resolve_tdor(val)

            def strip_gen(s: str) -> str:
                if s.endswith("`1"):
                    return s[:-2]
                m = re.match(r"^(.*)`\d+$", s)
                return m.group(1) if m else s

            base = strip_gen(base)
            n, pos = self._cu(blob, pos)
            args = []
            for _ in range(n):
                t, pos = self._parse_type(blob, pos, depth + 1)
                args.append(t)
            return (f"{base}<{','.join(args)}>", pos)
        if b == 0x13:  # VAR (type generic)
            idx, pos = self._cu(blob, pos)
            return (f"!{idx}", pos)
        if b == 0x1E:  # MVAR
            idx, pos = self._cu(blob, pos)
            return (f"!!{idx}", pos)
        if b == 0x1B:  # FNPTR
            if pos < len(blob):
                _, pos = self._parse_method_sig(blob[pos:])
                # 近似跳过：重新按签名长度推进（该场景极罕见）
            return ("System.IntPtr", pos)
        simple = {
            0x00: "System.Void", 0x01: "System.Void", 0x02: "System.Boolean",
            0x03: "System.Char", 0x04: "System.SByte", 0x05: "System.Byte",
            0x06: "System.Int16", 0x07: "System.UInt16", 0x08: "System.Int32",
            0x09: "System.UInt32", 0x0A: "System.Int64", 0x0B: "System.UInt64",
            0x0C: "System.Single", 0x0D: "System.Double", 0x0E: "System.String",
            0x16: "System.TypedReference", 0x18: "System.IntPtr",
            0x19: "System.UIntPtr", 0x1C: "System.Object",
        }
        if b in simple:
            return (simple[b], pos)
        return ("System.Object", pos)

    def _parse_method_sig(self, blob: bytes) -> tuple[list[str], str]:
        if not blob:
            return ([], "System.Void")
        cc = blob[0]
        pos = 1
        try:
            if cc & 0x10:
                _, pos = self._cu(blob, pos)
            n, pos = self._cu(blob, pos)
            if cc & 0x20:  # generic param count? (HASTHIS already 0x20) -> no; handled by 0x10 bit
                pass
            ret, pos = self._parse_type(blob, pos)
            params: list[str] = []
            for _ in range(min(n, 64)):
                t, pos = self._parse_type(blob, pos)
                params.append(t)
            return (params, ret)
        except Exception:
            return ([], "System.Object")

    def _method_flags(self, mrid: int) -> tuple[int, int]:
        """缓存 MethodDef 的 Flags/ImplFlags，避免 dnfile 每次访问 row.struct 重新惰性解析。"""
        hit = self._method_flags_cache.get(mrid)
        if hit is not None:
            return hit
        if not (1 <= mrid <= len(self.methods)):
            return (0, 0)
        st = self.methods[mrid - 1].struct
        hit = (int(getattr(st, "Flags", 0) or 0), int(getattr(st, "ImplFlags", 0) or 0))
        self._method_flags_cache[mrid] = hit
        return hit

    def method_sig(self, mrid: int) -> tuple[list[str], str, bool]:
        """返回 (param_types, return_type, is_static)。"""
        key = mrid
        hit = self._sig_cache.get(key)
        if hit is not None:
            return hit
        row = self.methods[mrid - 1]
        blob = self._blob(row.Signature)
        params, ret = self._parse_method_sig(blob)
        flags, _impl = self._method_flags(mrid)
        res = (params, ret, bool(flags & 0x0010))
        self._sig_cache[key] = res
        return res

    def _method_param_count(self, mrid: int) -> int:
        if not (1 <= mrid <= len(self.methods)):
            return 0
        params, _, _ = self.method_sig(mrid)
        return len(params)

    def method_name(self, mrid: int) -> str:
        if 1 <= mrid <= len(self.methods):
            return str(self.methods[mrid - 1].Name)
        return ""

    def _internal_callee(self, token: int) -> tuple[str, Any]:
        """解析 call/newobj token -> ('methoddef', rid) / ('memberref', row) / ('methodspec', (base, specrow))。"""
        table = (token >> 24) & 0xFF
        rid = token & 0xFFFFFF
        if table == 0x06:
            return ("methoddef", rid if 1 <= rid <= len(self.methods) else 0)
        if table == 0x0A:
            return ("memberref", self.mrefs[rid - 1] if 1 <= rid <= len(self.mrefs) else None)
        if table == 0x2B:
            if not (1 <= rid <= len(self.mspecs)):
                return ("methodspec", (0, None))
            row = self.mspecs[rid - 1]
            raw = self._mspec_raw_cache.get(rid)
            if raw is None:
                raw = int(getattr(row.struct, "Method_CodedIndex", 0) or 0)
                self._mspec_raw_cache[rid] = raw
            # MethodDefOrRef: tag 0=MethodDef, 1=MemberRef
            if (raw & 1) == 0:
                return ("methodspec", ((0x06000000 | (raw >> 1)), row))
            return ("methodspec", ((0x0A000000 | (raw >> 1)), row))
        return ("unknown", None)

    def _mref_owner_raw(self, row) -> tuple[int, int]:
        """读取 MemberRef.Class 原始编码索引（0 TypeDef /1 TypeRef /2 ModuleRef /3 MethodDef /4 TypeSpec）。"""
        raw = int(getattr(row.struct, "Class_CodedIndex", 0) or 0)
        return raw & 7, raw >> 3

    def mref_info(self, row) -> tuple[str, str, list[str], str, bool]:
        """返回 (type_name, method_name, param_types, ret_type, is_static)。"""
        ck = id(row)
        hit = self._mref_info_cache.get(ck)
        if hit is not None:
            return hit
        name = str(row.Name)
        blob = self._blob(row.Signature)
        params, ret = self._parse_method_sig(blob)
        inst = bool(blob and (blob[0] & 0x20)) if blob else False
        # Class 解析（原始编码索引，避免 dnfile 全表加载）
        tname = ""
        try:
            tag, crid = self._mref_owner_raw(row)
            if tag == 0 and crid:
                tname = self._typename(crid)
            elif tag == 1 and crid:
                tname = self.tref_name(crid)
            elif tag == 2 and crid:
                tname = str(self.modrefs[crid - 1].Name)
            elif tag == 3 and crid:
                tname = "*methoddef*"
            elif tag == 4 and crid:
                _, tname = self._resolve_tdor((crid << 2) | 2)
        except Exception:
            tname = ""
        res = (tname, name, params, ret, not inst)
        self._mref_info_cache[ck] = res
        return res

    def _field_info(self, token: int) -> tuple[str, str, bool]:
        """返回 (owner_type_name, field_name, is_static)。"""
        hit = self._field_info_cache.get(token)
        if hit is not None:
            return hit
        table = (token >> 24) & 0xFF
        rid = token & 0xFFFFFF
        if table == 0x04 and 1 <= rid <= len(self.fields):
            row = self.fields[rid - 1]
            owner = self._typename(self.field_owner.get(rid, 0))
            res = (owner, str(row.Name), bool(_ival(row.Flags) & 0x0010))
        elif table == 0x0A and 1 <= rid <= len(self.mrefs):
            row = self.mrefs[rid - 1]
            owner = ""
            try:
                tag, crid = self._mref_owner_raw(row)
                if tag == 0 and crid:
                    owner = self._typename(crid)
                elif tag == 1 and crid:
                    owner = self.tref_name(crid)
                elif tag == 4 and crid:
                    _, owner = self._resolve_tdor((crid << 2) | 2)
            except Exception:
                owner = ""
            res = (owner, str(row.Name), True)
        self._field_info_cache[token] = res
        return res

    def field_type_name(self, token: int) -> str:
        """解析 FieldDef token 的字段类型名（用于识别委托字段）。"""
        rid = token & 0xFFFFFF if (token >> 24) == 0x04 else 0
        if not (1 <= rid <= len(self.fields)):
            return ""
        try:
            blob = self._blob(self.fields[rid - 1].Signature)
            if len(blob) >= 2:
                return self._parse_type(blob, 1)[0]
        except Exception:
            pass
        return ""

    def _sa_prox_cache(self) -> list[tuple[int, str, int]]:
        cache = getattr(self, "_sa_prox", None)
        if cache is not None:
            return cache
        out: list[tuple[int, str, int]] = []
        try:
            for tid in range(1, len(self.tdefs) + 1):
                if not self._typename(tid).endswith("DynProx"):
                    continue
                for mrid in range(1, len(self.methods) + 1):
                    if self.method_owner.get(mrid) == tid:
                        out.append((tid, self.method_name(mrid), mrid))
        except Exception:
            pass
        self._sa_prox = out
        return out

    # ---- 字段/方法体读取 ----
    def get_method_body(self, mrid: int) -> dict[str, Any] | None:
        if mrid in self._body_cache:
            return self._body_cache[mrid]
        body = None
        try:
            row = self.methods[mrid - 1]
            if int(getattr(row.struct, "Rva", 0) or 0) and int(getattr(row.struct, "Flags", 0) or 0) & 0x2000:  # PInvoke
                self._body_cache[mrid] = None
                return None
            if not int(row.Rva):
                self._body_cache[mrid] = None
                return None
            head = self.pe.get_data(int(row.Rva), 12)
            if not head:
                self._body_cache[mrid] = None
                return None
            b0 = head[0]
            if (b0 & 0x3) == 2:
                code_size = b0 >> 2
                header_size = 1
                flags = 0
                local_tok = 0
                maxstack = 8
            else:
                flags = struct.unpack_from("<H", head, 0)[0]
                maxstack = struct.unpack_from("<H", head, 2)[0]
                code_size = struct.unpack_from("<I", head, 4)[0]
                local_tok = struct.unpack_from("<I", head, 8)[0]
                header_size = (flags >> 12) * 4 or 12
            if code_size < 0 or code_size > 4_000_000:
                self._body_cache[mrid] = None
                return None
            code = bytes(self.pe.get_data(int(row.Rva) + header_size, code_size) or b"")
            locals_types: list[str] = []
            if local_tok and (local_tok >> 24) == 0x11:
                srid = local_tok & 0xFFFFFF
                if 1 <= srid <= len(self.standalones):
                    try:
                        blob = self._blob(self.standalones[srid - 1].Signature)
                        pos = 1
                        cnt, pos = self._cu(blob, pos)
                        for _ in range(min(cnt, 256)):
                            t, pos = self._parse_type(blob, pos)
                            locals_types.append(t)
                    except Exception:
                        pass
            eh: list[dict[str, int]] = []
            if flags & 0x0008:
                try:
                    sec_rva = (int(row.Rva) + header_size + code_size + 3) & ~3
                    for _sec_i in range(8):
                        # ECMA-335 II.25.4.5: CorILMethod_Sect 头 4 字节。
                        # 小段 0x01: DataSize 1 字节 + 2 字节保留；条款 12 字节
                        # 大段 0x41: DataSize 3 字节；条款 24 字节
                        # DataSize 均包含 4 字节节头本身。
                        hdr = bytes(self.pe.get_data(sec_rva, 4) or b"")
                        if len(hdr) < 2:
                            break
                        kind = hdr[0]
                        more = bool(kind & 0x80)
                        fat = bool(kind & 0x40)
                        if (kind & 0x3F) != 0x01:
                            if not more:
                                break
                            if fat:
                                if len(hdr) < 4:
                                    break
                                sz = hdr[1] | (hdr[2] << 8) | (hdr[3] << 16)
                            else:
                                sz = hdr[1]
                            if sz < 4:
                                break
                            sec_rva = (sec_rva + sz + 3) & ~3
                            continue
                        if fat:
                            if len(hdr) < 4:
                                break
                            data_size = hdr[1] | (hdr[2] << 8) | (hdr[3] << 16)
                            start = sec_rva + 4
                            body_size = max(0, data_size - 4)
                            ncand = min(64, body_size // 24)
                            raw_clauses = bytes(self.pe.get_data(start, ncand * 24) or b"")
                            for k in range(ncand):
                                if (k + 1) * 24 > len(raw_clauses):
                                    break
                                fl, toff, tlen, hoff, hlen, extra = struct.unpack_from("<IIIIII", raw_clauses, k * 24)
                                if fl > 4 or tlen == 0 or hlen == 0:
                                    continue
                                if toff + tlen > code_size or hoff + hlen > code_size:
                                    continue
                                eh.append({
                                    "flags": fl, "try_off": toff, "try_len": tlen,
                                    "handler_off": hoff, "handler_len": hlen, "extra": extra & 0xFFFFFFFF,
                                })
                            next_rva = sec_rva + data_size
                        else:
                            data_size = hdr[1]
                            start = sec_rva + 4
                            body_size = max(0, data_size - 4)
                            ncand = min(64, body_size // 12)
                            raw_clauses = bytes(self.pe.get_data(start, ncand * 12) or b"")
                            for k in range(ncand):
                                if (k + 1) * 12 > len(raw_clauses):
                                    break
                                fl, toff, tlen, hoff, hlen, extra = struct.unpack_from("<HHBHB I", raw_clauses, k * 12)
                                if fl > 4 or tlen == 0 or hlen == 0:
                                    continue
                                if toff + tlen > code_size or hoff + hlen > code_size:
                                    continue
                                eh.append({
                                    "flags": fl, "try_off": toff, "try_len": tlen,
                                    "handler_off": hoff, "handler_len": hlen, "extra": extra & 0xFFFFFFFF,
                                })
                            next_rva = sec_rva + data_size
                        if not more or next_rva <= sec_rva:
                            break
                        sec_rva = (next_rva + 3) & ~3
                except Exception:
                    pass
            body = {
                "code": code, "maxstack": maxstack, "locals": locals_types,
                "eh": eh, "local_tok": local_tok,
            }
        except Exception:
            body = None
        self._body_cache[mrid] = body
        return body

    # ---- 资源 ----
    def get_resource_bytes(self, name: str | None = None) -> bytes | None:
        key = name or "*"
        if key in self._res_cache:
            return self._res_cache[key]
        out = None
        try:
            base_rva = int(getattr(self.struct, "ResourcesRva", 0) or 0)
            if self.mresources and base_rva:
                chosen = None
                for row in self.mresources:
                    # 惰性表里 Implementation 属性尚未由 parse() 填充，直接读原始 coded index，
                    # 避免 getattr 触发 dnfile 整表 full_loader 递归。
                    st = getattr(row, "struct", None)
                    if int(getattr(st, "Implementation_CodedIndex", 0) or 0):
                        continue
                    if name is None or str(row.Name) == name:
                        chosen = row
                        break
                if chosen is None and name is not None:
                    low = str(name).lower()
                    for row in self.mresources:
                        st = getattr(row, "struct", None)
                        if int(getattr(st, "Implementation_CodedIndex", 0) or 0):
                            continue
                        rn = str(row.Name).lower()
                        if rn.endswith(low) or low in rn:
                            chosen = row
                            break
                if chosen is None and name is None:
                    chosen = self.mresources[0]
                off = int(getattr(chosen, "Offset", 0) or 0)
                raw = bytes(self.pe.get_data(base_rva + off, 4) or b"")
                if len(raw) == 4:
                    n = struct.unpack_from("<I", raw, 0)[0]
                    if 0 < n <= 64 * 1024 * 1024:
                        out = bytes(self.pe.get_data(base_rva + off + 4, n) or b"")
        except Exception:
            out = None
        self._res_cache[key] = out
        return out

    def get_resource_table(self, base: str | None = None) -> dict[str, Any]:
        """按 ResourceManager 基名定位清单资源并解析 .resources 二进制条目。"""
        key = (base or "").lower()
        if key in self._resource_entries_cache:
            return self._resource_entries_cache[key]
        raw = None
        try:
            if base:
                cand = base + ".resources"
                raw = self.get_resource_bytes(cand)
                if raw is None:
                    raw = self.get_resource_bytes(base)
            else:
                for row in self.mresources:
                    rn = str(row.Name)
                    if rn.lower().endswith(".resources"):
                        raw = self.get_resource_bytes(rn)
                        break
                if raw is None:
                    raw = self.get_resource_bytes(None)
        except Exception:
            raw = None
        table = _parse_dotnet_resources(raw or b"")
        self._resource_entries_cache[key] = table
        return table

    # ---- 入口 ----
    def run_entry(self) -> None:
        token = self.entry_token
        if token == 0:
            # DLL 没有入口 token：尝试触发类型初始化器/公开静态方法（有限）
            ran = False
            for rid in sorted(self._cctor_owners):
                if self._try_run_cctor(rid):
                    ran = True
                    break
            if not ran:
                raise _StopExec("dotnet_dll_no_entry")
            raise _StopExec("dotnet_cctor_returned")
        table = (token >> 24) & 0xFF
        rid = token & 0xFFFFFF
        if table == 0x06:
            if not (1 <= rid <= len(self.methods)):
                raise _StopExec("dotnet_bad_entry")
            owner = self.method_owner.get(rid, 0)
            self._try_run_cctor(owner)
            params, ret, is_static = self.method_sig(rid)
            args: list[Any] = []
            if not is_static:
                args.append(_Obj(self._typename(owner)))
            for idx, p in enumerate(params):
                args.append(self._default_arg(p, idx))
            self._invoke_methoddef(rid, args, owner_type=owner)
            raise _StopExec("dotnet_entry_returned")
        if table == 0x0A and 1 <= rid <= len(self.mrefs):
            tname, name, params, ret, is_static = self.mref_info(self.mrefs[rid - 1])
            args = [self._default_arg(p, i) for i, p in enumerate(params)]
            self.host.call_external(self, tname, name, None, args, ret, newobj=False)
            raise _StopExec("dotnet_entry_returned")
        raise _StopExec("dotnet_entry_not_method")

    def _default_arg(self, typ: str, idx: int = 0) -> Any:
        t = typ.replace("ref ", "")
        if t == "System.String":
            return self.host.name if idx == 0 else ""
        if t.endswith("[]"):
            return _Array(t[:-2], [])
        if t in ("System.Int32", "System.UInt32", "System.Int64", "System.UInt64", "System.Int16", "System.UInt16", "System.Byte", "System.SByte", "System.Boolean", "System.Char", "System.IntPtr", "System.UIntPtr"):
            return 0
        if t in ("System.Single", "System.Double"):
            return 0.0
        return None

    # ---- 类型初始化器 ----
    def _find_method(self, type_rid: int, name: str, pcount: int | None = None) -> int:
        if pcount is not None:
            hit = self.method_by_type_name.get((type_rid, name, pcount))
            if hit:
                return hit
        cands = self._method_candidates.get((type_rid, name))
        if not cands:
            return 0
        if pcount is None:
            return cands[0]
        for mrid in cands:
            try:
                if self._method_param_count(mrid) == pcount:
                    return mrid
            except Exception:
                continue
        return 0

    def _try_run_cctor(self, type_rid: int) -> bool:
        if not type_rid or type_rid in self._cctor_done or type_rid in self._cctor_running:
            return False
        self._cctor_running.add(type_rid)
        ran = False
        try:
            mrid = self._find_method(type_rid, ".cctor", 0)
            if mrid and self.get_method_body(mrid) is not None:
                ran = True
                self._invoke_methoddef(mrid, [], owner_type=type_rid)
        except _CilThrow:
            pass
        except _StopExec:
            raise
        except Exception:
            pass
        finally:
            self._cctor_running.discard(type_rid)
            self._cctor_done.add(type_rid)
        return ran

    # ---- 调用/执行核心 ----
    def _ext_fast_code(self, tname: str, mname: str, params: list[str], is_static: bool) -> int:
        """给 .NET 热点 BCL 方法分配快速通道编号，避免逐次走 call_external 长分发链。"""
        base_t = (tname or "").split("<", 1)[0]
        if base_t == "System.String":
            if not is_static and len(params) == 1 and mname in ("get_Chars", "get_Item"):
                return 1
            if not is_static and not params and mname in ("get_Length", "Length"):
                return 2
            if is_static and len(params) == 2 and mname == "op_Equality":
                return 7
            return 0
        if base_t == "System.Text.StringBuilder":
            if not is_static and len(params) == 1 and mname == "Append":
                return 3
            if not is_static and not params and mname == "get_Length":
                return 9
            if not is_static and not params and mname == "ToString":
                return 10
            if not is_static and len(params) == 1 and mname == "set_Length":
                return 11
            return 0
        if base_t == "System.Char" and mname in (
            "IsWhiteSpace", "IsDigit", "IsLetter", "IsLetterOrDigit",
            "IsUpper", "IsLower", "IsControl", "IsPunctuation", "IsSymbol",
        ) and len(params) == 1:
            return 4
        if base_t == "System.Type" and is_static and mname == "GetTypeFromHandle" and len(params) == 1:
            return 5
        if base_t in (
            "System.Int32", "System.Int64", "System.UInt32", "System.UInt64",
            "System.Int16", "System.UInt16", "System.Byte", "System.SByte",
            "System.Char", "System.Boolean", "System.Double", "System.Single",
        ) and not is_static and not params and mname == "ToString":
            return 6
        if not is_static and base_t in (
            "System.Collections.Generic.List",
            "System.Collections.Generic.List`1",
            "System.Collections.Generic.LinkedList",
            "System.Collections.Generic.LinkedList`1",
            "System.Collections.ArrayList",
            "System.Collections.Generic.Queue`1",
            "System.Collections.Generic.Stack`1",
            "System.Collections.ObjectModel.ObservableCollection`1",
        ):
            return 8
        if not is_static and base_t in (
            "System.IO.Stream", "System.IO.MemoryStream", "System.IO.FileStream",
            "System.IO.UnmanagedMemoryStream", "System.IO.BufferedStream",
        ) and mname in ("ReadByte", "WriteByte"):
            if mname == "ReadByte" and not params:
                return 12
            if mname == "WriteByte" and len(params) == 1:
                return 13
        if not is_static and base_t.startswith("System.Drawing.Bitmap") and mname == "GetPixel" and len(params) == 2:
            return 14
        if is_static and base_t == "System.Drawing.ColorTranslator" and mname == "ToWin32" and len(params) == 1:
            return 15
        if not is_static and base_t == "System.Drawing.Color" and not params and mname in ("get_R", "get_G", "get_B", "get_A"):
            return 17
        if is_static and base_t == "System.Runtime.CompilerServices.RuntimeHelpers" and mname == "InitializeArray" and len(params) == 2:
            return 18
        if is_static and base_t == "System.Convert" and mname == "ToByte" and len(params) == 1:
            return 16
        return 0

    def _invoke_fast_external(self, code: int, tname: str, mname: str, params: list[str], ret: str, is_static: bool, args: list[Any]) -> Any:
        host = self.host
        host.api_calls += 1
        host._fast_external_total += 1
        if code <= 3:
            host._fast_counts[code] += 1
        if host.api_calls > 150_000:
            # 确定性托管模拟的 API 硬上限：部分样本/托管壳会在 connect/Sleep 或
            # 字符串/UI 循环里调用数十万次外部方法，单样本可拖到 6-11 秒并主导
            # 高负荷下的总耗时；15 万次已覆盖延迟后执行业务载荷的样本（约 12 万次
            # 调用后才 CreateProcess）并远超所有行为链/风暴判定阈值。
            raise _StopExec("dotnet_max_api_calls")
        if code in (1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13, 17):
            receiver = args[0] if args else None
            if isinstance(receiver, _Ref):
                try:
                    receiver = receiver.get()
                except Exception:
                    receiver = None
            elif isinstance(receiver, _Box):
                receiver = receiver.value
        else:
            receiver = None
        if code == 14:  # Bitmap.GetPixel：像素循环每像素调用，直接解码取色
            bmp = args[0] if args else None
            if isinstance(bmp, _Obj):
                ext = bmp.ext
                if ext.get("pixels") is None:
                    ext = host._bitmap_decode(bmp)
            else:
                ext = host._bitmap_decode(bmp)
            try:
                x = int(args[1] or 0) if len(args) > 1 else 0
                y = int(args[2] or 0) if len(args) > 2 else 0
            except Exception:
                x = y = 0
            w = ext.get("width", 0)
            h = ext.get("height", 0)
            px = ext.get("pixels")
            if px is not None and 0 <= x < w and 0 <= y < h:
                o = (y * w + x) * 4
                # 轻量 RGBA 元组，避免逐像素构造 _Obj + 两个 dict。
                return (px[o], px[o + 1], px[o + 2], px[o + 3])
            return (0, 0, 0, 255)
        if code == 15:  # ColorTranslator.ToWin32
            c = args[0] if args else None
            if isinstance(c, _Obj):
                ce = c.ext
                r = int(ce.get("r", 0) or 0)
                g = int(ce.get("g", 0) or 0)
                b = int(ce.get("b", 0) or 0)
                return (r & 0xFF) | ((g & 0xFF) << 8) | ((b & 0xFF) << 16)
            if isinstance(c, tuple) and len(c) >= 4:
                return (int(c[0] or 0) & 0xFF) | ((int(c[1] or 0) & 0xFF) << 8) | ((int(c[2] or 0) & 0xFF) << 16)
            return int(c or 0) if isinstance(c, (int, float)) else 0
        if code == 17:  # System.Drawing.Color.R/G/B/A 颜色分量
            if isinstance(receiver, _Obj):
                ce = receiver.ext
                if mname == "get_R":
                    return int(ce.get("r", 0) or 0)
                if mname == "get_G":
                    return int(ce.get("g", 0) or 0)
                if mname == "get_B":
                    return int(ce.get("b", 0) or 0)
                return int(ce.get("a", 255) or 0)
            if isinstance(receiver, tuple) and len(receiver) >= 4:
                if mname == "get_R":
                    return receiver[0]
                if mname == "get_G":
                    return receiver[1]
                if mname == "get_B":
                    return receiver[2]
                return receiver[3]
            return 0
        if code == 8:
            if isinstance(receiver, _Obj):
                items = receiver.ext.get("items")
                if isinstance(items, list):
                    if mname in ("Add", "AddLast", "Enqueue", "Push"):
                        items.append(args[1] if len(args) > 1 else None)
                        return None
                    if mname in ("get_Count", "get_Length"):
                        return len(items)
                    if mname in ("get_Item", "ElementAt"):
                        try:
                            idx = int(args[1] or 0) if len(args) > 1 else 0
                        except Exception:
                            return None
                        return items[idx] if 0 <= idx < len(items) else None
                    if mname == "set_Item":
                        try:
                            idx = int(args[1] or 0) if len(args) > 1 else 0
                        except Exception:
                            return None
                        if 0 <= idx < len(items):
                            items[idx] = args[2] if len(args) > 2 else None
                        return None
                    if mname == "AddRange":
                        src = args[1] if len(args) > 1 else None
                        if isinstance(src, _Array):
                            items.extend(src.items)
                        elif isinstance(src, _Obj) and isinstance(src.ext.get("items"), list):
                            items.extend(src.ext["items"])
                        return None
            return host._list_method(self, tname, mname, receiver, args[1:])
        if code == 18:  # RuntimeHelpers.InitializeArray：缓存字段 RVA 数据并整段切片赋值
            return host._initialize_array(self, list(args))
        if code == 16:  # Convert.ToByte(数值)
            a = args[0] if args else None
            if isinstance(a, (int, float)):
                return int(a or 0)
            return host._convert_method(mname, list(args))
        if code == 1:
            s = receiver if isinstance(receiver, str) else ""
            try:
                i = int(args[1] or 0) if len(args) > 1 else 0
            except Exception:
                i = 0
            return s[i] if 0 <= i < len(s) else "\x00"
        if code == 2:
            return len(receiver) if isinstance(receiver, str) else 0
        if code == 3:
            if not isinstance(receiver, _Obj):
                return host._stringbuilder_method(mname, receiver, args[1:], param_types=params)
            ext = receiver.ext
            s = ext.get("text", "")
            a = args[1] if len(args) > 1 else None
            typ = params[0] if params else ""
            if isinstance(a, str):
                s += a
            elif isinstance(a, int):
                s += chr(a & 0xFFFF) if "Char" in typ else str(a)
            elif a is None:
                pass
            elif isinstance(a, (bytes, bytearray, _Array, _Obj, _Box, _Ref)):
                ext["text"] = s
                return host._stringbuilder_method(mname, receiver, args[1:], param_types=params)
            else:
                s += str(a)
            ext["text"] = s
            return receiver
        if code == 4:
            v = args[0] if args else None
            if isinstance(v, str):
                ch = v[:1] or "\x00"
            else:
                try:
                    ch = chr(int(v or 0) & 0xFFFF)
                except Exception:
                    ch = "\x00"
            if mname == "IsWhiteSpace":
                return 1 if ch.isspace() or ch == "\ufeff" else 0
            if mname == "IsDigit":
                return 1 if ch.isdigit() else 0
            if mname == "IsLetter":
                return 1 if ch.isalpha() else 0
            if mname == "IsLetterOrDigit":
                return 1 if ch.isalnum() else 0
            if mname == "IsUpper":
                return 1 if ch.isupper() else 0
            if mname == "IsLower":
                return 1 if ch.islower() else 0
            if mname == "IsSymbol":
                return 1 if ch in "+<=>|~¬±×÷" else 0
            return 0
        if code == 5:
            return args[0] if args else None
        if code == 6:
            v = receiver if receiver is not None else (args[0] if args else 0)
            if "Char" in tname:
                if isinstance(v, str):
                    return v[:1] or "\x00"
                try:
                    return chr(int(v or 0) & 0xFFFF)
                except Exception:
                    return "\x00"
            if isinstance(v, bool):
                return "True" if v else "False"
            return str(v if v is not None else 0)
        if code == 7:
            a = args[0] if args else None
            b = args[1] if len(args) > 1 else None
            return 1 if str(a) == str(b) else 0
        if code == 9:
            return len(str(receiver.ext.get("text", ""))) if isinstance(receiver, _Obj) else 0
        if code == 10:
            return str(receiver.ext.get("text", "")) if isinstance(receiver, _Obj) else ""
        if code == 11:
            if isinstance(receiver, _Obj):
                try:
                    n = max(0, int(args[1] or 0)) if len(args) > 1 else 0
                except Exception:
                    n = 0
                s = str(receiver.ext.get("text", ""))
                receiver.ext["text"] = s[:n] + ("\x00" * max(0, n - len(s)))
            return None
        if code in (12, 13):
            if isinstance(receiver, _Obj):
                ext = receiver.ext
                data = ext.get("data")
                if isinstance(data, (bytes, bytearray)):
                    pos = int(ext.get("pos", 0) or 0)
                    if code == 12:
                        if pos < len(data):
                            ext["pos"] = pos + 1
                            return data[pos]
                        return -1
                    b = args[1] if len(args) > 1 else 0
                    try:
                        b = int(b or 0) & 0xFF
                    except Exception:
                        b = 0
                    if pos < len(data):
                        data[pos] = b
                    else:
                        data.append(b)
                    ext["pos"] = pos + 1
                    return None
            return -1 if code == 12 else None
        return None

    def invoke_token(self, token: int, args: list[Any]) -> Any:
        """执行 call/newobj 目标；args 已按被调方签名顺序（不含实例，实例由调用方拆出）。"""
        hit = self._callee_cache.get(token)
        if hit is None:
            hit = self._internal_callee(token)
            self._callee_cache[token] = hit
        kind, info = hit
        if kind == "methoddef":
            mrid = info
            if not mrid:
                return None
            owner = self.method_owner.get(mrid, 0)
            params, ret, is_static = self.method_sig(mrid)
            if len(args) < len(params) + (0 if is_static else 1):
                args = args + [None] * (len(params) + (0 if is_static else 1) - len(args))
            if not is_static:
                receiver = args[0] if args else None
                cargs = args[1:1 + len(params)]
            else:
                self._try_run_cctor(owner)
                receiver = None
                cargs = args[:len(params)]
            if mrid in self.pinvoke:
                dll, entry = self.pinvoke[mrid]
                return self.host.call_pinvoke(self, dll, entry, receiver, cargs, ret)
            _flags, impl_flags = self._method_flags(mrid)
            if impl_flags & 0x3 == 0x3:  # runtime/internalcall
                return self.host.call_external(self, self._typename(owner), self.method_name(mrid), receiver, cargs, ret, param_types=params)
            return self._invoke_methoddef(mrid, ([receiver] if not is_static else []) + cargs, owner_type=owner)
        if kind == "memberref":
            row = info
            if row is None:
                return None
            res = self._ext_call_cache.get(token)
            if res is None:
                tname, mname, params, ret, is_static = self.mref_info(row)
                fast = self._ext_fast_code(tname, mname, params, is_static)
                res = (tname, mname, params, ret, is_static, fast)
                self._ext_call_cache[token] = res
            tname, mname, params, ret, is_static, fast = res
            if fast:
                return self._invoke_fast_external(fast, tname, mname, params, ret, is_static, args)
            if is_static:
                args = args + [None] * max(0, len(params) - len(args))
                return self.host.call_external(self, tname, mname, None, args[:len(params)], ret, param_types=params)
            receiver = args[0] if args else None
            cargs = args[1:1 + len(params)]
            cargs = cargs + [None] * max(0, len(params) - len(cargs))
            return self.host.call_external(self, tname, mname, receiver, cargs, ret, param_types=params)
        if kind == "methodspec":
            base_token, specrow = info
            gtypes: list[str] = []
            try:
                if specrow is not None:
                    blob = self._blob(specrow.Instantiation)
                    if blob:
                        pos = 0
                        if blob[pos] in (0x0A, 0x15):
                            pos += 1
                        n, pos = self._cu(blob, pos)
                        for _ in range(min(n, 16)):
                            t, pos = self._parse_type(blob, pos)
                            gtypes.append(t)
            except Exception:
                gtypes = []
            if gtypes:
                outer = self.generic_ctx[-1] if self.generic_ctx else []
                resolved: list[str] = []
                for gt in gtypes:
                    rt = gt
                    if outer and "!" in gt:
                        if gt.startswith("!!") or gt.startswith("!"):
                            try:
                                idx = int(gt[2:] if gt.startswith("!!") else gt[1:])
                                rt = outer[idx] if 0 <= idx < len(outer) else gt
                            except Exception:
                                rt = gt
                        elif "<" in gt:
                            def _rep(mm: Any) -> str:
                                try:
                                    ix = int(mm.group(1))
                                    return outer[ix] if 0 <= ix < len(outer) else mm.group(0)
                                except Exception:
                                    return mm.group(0)
                            try:
                                import re as _re
                                rt = _re.sub(r"!{1,2}(\d+)", _rep, gt)
                            except Exception:
                                rt = gt
                    resolved.append(rt)
                gtypes = resolved
            if base_token:
                if gtypes:
                    self.generic_ctx.append(gtypes)
                try:
                    return self.invoke_token(base_token, args)
                finally:
                    if gtypes:
                        self.generic_ctx.pop()
            return None
        return None

    def make_typed_obj(self, rid: int) -> _Obj:
        """按 TypeDef 创建对象；自定义 WinForms 窗体需要在构造时就登记并带 UI 状态。"""
        tname = self._typename(rid)
        if tname in getattr(self, "ui_form_types", ()):
            obj = _Obj(tname, {"handlers": {}, "controls": [], "text": "", "visible": True, "timer": None, "_winforms": True})
            host = getattr(self, "host", None)
            if host is not None and not any(f is obj for f in host.forms):
                host.forms.append(obj)
            return obj
        return _Obj(tname)

    def newobj_token(self, token: int, args: list[Any]) -> Any:
        hit = self._callee_cache.get(token)
        if hit is None:
            hit = self._internal_callee(token)
            self._callee_cache[token] = hit
        kind, info = hit
        if kind == "methoddef" and info:
            mrid = info
            owner = self.method_owner.get(mrid, 0)
            self._try_run_cctor(owner)
            tname = self._typename(owner)
            if tname in self.delegate_types or len(args) == 2 and isinstance(args[1], _Delegate):
                return self._make_delegate(args)
            params, ret, is_static = self.method_sig(mrid)
            obj = self.make_typed_obj(owner)
            if mrid in self.pinvoke:
                dll, entry = self.pinvoke[mrid]
                self.host.call_pinvoke(self, dll, entry, obj, args, ret)
                return obj
            self._invoke_methoddef(mrid, [obj] + args, owner_type=owner)
            return obj
        if kind == "memberref" and info is not None:
            tname, mname, params, ret, is_static = self.mref_info(info)
            if mname == ".ctor":
                # 外部类型构造：由 host 根据类型名创建对象/状态
                return self.host.construct_external(self, tname, args)
            # 数组/委托等特殊
            return self.host.call_external(self, tname, mname, None, args, ret, newobj=True)
        if kind == "methodspec":
            base_token, specrow = info
            if base_token and (base_token >> 24) == 0x0A:
                row = self.mrefs[(base_token & 0xFFFFFF) - 1]
                tname, mname, params, ret, is_static = self.mref_info(row)
                if "Delegate" in tname or tname.endswith("EventHandler") or "Action" in tname or "Func" in tname:
                    return self._make_delegate(args)
                return self.host.construct_external(self, tname, args)
            if base_token:
                return self.newobj_token(base_token, args)
        return None

    def _make_delegate(self, args: list[Any]) -> _Delegate:
        # Delegate 构造：(object target, native int ldftn)
        target = None
        fn = None
        if len(args) >= 2:
            target, fn = args[0], args[1]
        elif args:
            fn = args[0]
        if isinstance(fn, _Delegate):
            if target is not None:
                fn.obj = target
            return fn
        return _Delegate(self, 0, target, fn)

    def _invoke_delegate(self, dlg: _Delegate, args: list[Any]) -> Any:
        if not isinstance(dlg, _Delegate):
            return None
        # SmartAssembly 混淆：无初始化的静态委托字段 = 按字段 Rid 偏移调用 DynProx.Get
        if isinstance(dlg.target, tuple) and len(dlg.target) == 2 and dlg.target[0] == "sa_field":
            frid = int(dlg.target[1] or 0)
            key = args[0] if args else 0
            try:
                key = int(key)
            except Exception:
                key = 0
            for trid, nm, mid in self._sa_prox_cache():
                if nm == "Get":
                    return self._invoke_methoddef(mid, [key - frid], owner_type=trid)
            return None
        # 解析 ldftn token
        token = dlg.token
        kind, info = self._internal_callee(token) if token else ("unknown", None)
        if kind == "methoddef" and info:
            mrid = info
            params, ret, is_static = self.method_sig(mrid)
            owner = self.method_owner.get(mrid, 0)
            cargs = ([dlg.obj] if not is_static else []) + list(args[:len(params)])
            return self._invoke_methoddef(mrid, cargs, owner_type=owner)
        if kind in ("memberref", "methodspec"):
            # 简化：从 token 还原参数
            base_token = token
            if kind == "methodspec":
                base_token = info[0] or 0
                row = self.mrefs[(base_token & 0xFFFFFF) - 1] if (base_token >> 24) == 0x0A else None
            else:
                row = info
            if row is not None:
                tname, mname, params, ret, is_static = self.mref_info(row)
                cargs = ([] if is_static else [dlg.obj]) + list(args[:len(params)])
                return self.host.call_external(self, tname, mname, dlg.obj, cargs, ret)
        if dlg.target is not None and callable(dlg.target):
            return dlg.target(*args)
        return None

    def _invoke_methoddef(self, mrid: int, args: list[Any], *, owner_type: int = 0) -> Any:
        body = self.get_method_body(mrid)
        if body is None:
            flags, _impl = self._method_flags(mrid)
            if flags & 0x2000 and mrid in self.pinvoke:
                dll, entry = self.pinvoke[mrid]
                params, ret, is_static = self.method_sig(mrid)
                if is_static:
                    receiver = None
                    cargs = list(args[:len(params)])
                else:
                    receiver = args[0] if args else None
                    cargs = list(args[1:1 + len(params)])
                return self.host.call_pinvoke(self, dll, entry, receiver, cargs, ret)
            return None
        params, ret, is_static = self.method_sig(mrid)
        self.host.depth += 1
        if self.host.depth > 48:
            self.host.depth -= 1
            raise _StopExec("dotnet_call_depth")
        self.host.call_stack.append((self, mrid))
        try:
            return self._exec_body(body, args, ret, mrid)
        finally:
            if self.host.call_stack:
                self.host.call_stack.pop()
            self.host.depth -= 1

    def _default_local(self, typ: str) -> Any:
        t = typ.replace("ref ", "")
        if t.endswith("[]"):
            return None
        if t in ("System.Int32", "System.UInt32", "System.Int64", "System.UInt64", "System.Int16", "System.UInt16", "System.Byte", "System.SByte", "System.Boolean", "System.Char", "System.IntPtr", "System.UIntPtr", "System.Single", "System.Double"):
            return 0
        if t in ("System.String", "System.Object"):
            return None
        if t in getattr(self, "value_types", set()) or t.startswith("System.ValueType") or t in ("System.DateTime", "System.Guid", "System.TimeSpan", "System.Decimal"):
            return _Obj(t)
        return None

    def _exec_body(self, body: dict[str, Any], args: list[Any], ret_type: str, mrid: int) -> Any:
        host = self.host
        code: bytes = body["code"]
        n_code = len(code)
        locals_: list[Any] = [self._default_local(t) for t in body["locals"]]
        args = list(args)
        argc = body.get("_argc")
        if argc is None:
            argc = len(self._sig_args_cache(mrid))
            body["_argc"] = argc
        if len(args) < argc:
            args.extend([None] * (argc - len(args)))
        stack: list[Any] = []
        spush = stack.append
        spop = stack.pop
        pc = 0
        eh = body.get("eh") or []
        returns_void = (ret_type == "System.Void") or not ret_type
        # 处理当前方法的异常分发
        last_pc = -1
        jit_loop: dict[str, Any] | None = None
        jit_tried = False
        dec = body.get("_dec")
        if dec is None:
            dec = _decode_il_code(code)
            body["_dec"] = dec if dec else False
        insn_limit = host.insn_limit if host.insn_limit is not None else host.budget.max_ops
        while pc < n_code:
            if not stack and pc <= last_pc and not jit_tried:
                jit_tried = True
                jit_loop = _build_jit_loop(code)
                if jit_loop is not None and jit_loop.get("header") == pc:
                    pc = _run_jit_loop(host, jit_loop, locals_, args)
                    last_pc = -1
                    jit_tried = False
                    continue
            try:
                op_off = pc
                last_pc = pc
                if dec:
                    if pc < 0 or pc >= n_code or dec[pc] is None:
                        raise _StopExec("dotnet_bad_il")
                    fk, name, operand, pc = dec[pc]
                else:
                    op = code[pc]
                    pc += 1
                    if op == 0xFE:
                        if pc >= n_code:
                            raise _StopExec("dotnet_bad_il")
                        op = 0xFE00 | code[pc]
                        pc += 1
                    entry = OPCODES.get(op)
                    if entry is None:
                        raise _StopExec(f"dotnet_bad_opcode_{op:04X}")
                    name, oper = entry
                    operand: Any = None
                    if oper == "InlineNone":
                        pass
                    elif oper == "ShortInlineI":
                        operand = struct.unpack_from("<b", code, pc)[0] if pc < n_code else 0
                        pc += 1
                    elif oper == "ShortInlineVar":
                        operand = code[pc] if pc < n_code else 0
                        pc += 1
                    elif oper == "InlineVar":
                        operand = struct.unpack_from("<H", code, pc)[0] if pc + 2 <= n_code else 0
                        pc += 2
                    elif oper == "InlineI":
                        operand = struct.unpack_from("<i", code, pc)[0] if pc + 4 <= n_code else 0
                        pc += 4
                    elif oper == "InlineI8":
                        operand = struct.unpack_from("<q", code, pc)[0] if pc + 8 <= n_code else 0
                        pc += 8
                    elif oper == "ShortInlineR":
                        operand = struct.unpack_from("<f", code, pc)[0] if pc + 4 <= n_code else 0.0
                        pc += 4
                    elif oper == "InlineR":
                        operand = struct.unpack_from("<d", code, pc)[0] if pc + 8 <= n_code else 0.0
                        pc += 8
                    elif oper == "InlineBrTarget":
                        d = struct.unpack_from("<i", code, pc)[0] if pc + 4 <= n_code else 0
                        pc += 4
                        operand = pc + d
                    elif oper == "ShortInlineBrTarget":
                        d = struct.unpack_from("<b", code, pc)[0] if pc < n_code else 0
                        pc += 1
                        operand = pc + d
                    elif oper in ("InlineMethod", "InlineField", "InlineType", "InlineTok", "InlineSig"):
                        operand = struct.unpack_from("<I", code, pc)[0] if pc + 4 <= n_code else 0
                        pc += 4
                    elif oper == "InlineString":
                        operand = struct.unpack_from("<I", code, pc)[0] if pc + 4 <= n_code else 0
                        pc += 4
                    elif oper == "InlineSwitch":
                        n = struct.unpack_from("<I", code, pc)[0] if pc + 4 <= n_code else 0
                        pc += 4
                        diffs = [struct.unpack_from("<i", code, pc + 4 * i)[0] for i in range(min(n, 4096))]
                        pc += 4 * min(n, 4096)
                        operand = (pc, diffs)
                    else:
                        raise _StopExec(f"dotnet_bad_operand_{oper}")
                    fk = _FAST_IL_KIND.get(name, 0)
                host.insns += 1
                if host.insns >= insn_limit:
                    raise _StopExec("dotnet_max_ops")
                if (host.insns & 0x3FF) == 0 and host.time_exceeded():
                    raise _StopExec("dotnet_max_seconds")
                if fk:
                    if fk == 1:  # nop
                        continue
                    if fk <= 6:  # ldarg / ldarg.n / ldarg.s / ldarg
                        idx = (fk - 2) if fk <= 5 else operand
                        spush(args[idx] if idx < len(args) else None)
                        continue
                    if fk <= 11:  # ldloc / ldloc.n / ldloc.s / ldloc
                        idx = (fk - 7) if fk <= 10 else operand
                        spush(locals_[idx] if idx < len(locals_) else None)
                        continue
                    if fk <= 16:  # stloc / stloc.n / stloc.s / stloc
                        idx = (fk - 12) if fk <= 15 else operand
                        v = spop() if stack else None
                        if idx < len(locals_):
                            locals_[idx] = v
                        else:
                            while idx >= len(locals_):
                                locals_.append(None)
                            locals_[idx] = v
                        continue
                    if fk == 17:  # ldc.i4.m1
                        spush(-1)
                        continue
                    if fk <= 26:  # ldc.i4.0 .. ldc.i4.8
                        spush(fk - 18)
                        continue
                    if fk == 27:  # ldc.i4 / ldc.i4.s
                        spush(int(operand))
                        continue
                    if fk == 28:
                        spush(None)
                        continue
                    if fk == 29:
                        spush(stack[-1] if stack else None)
                        continue
                    if fk == 30:
                        if stack:
                            spop()
                        continue
                    if fk == 54:  # mul（高频算术前移）
                        b = spop() if stack else 0
                        a = spop() if stack else 0
                        if type(a) is int and type(b) is int:
                            r = a * b
                            spush(r if -0x80000000 <= r <= 0x7FFFFFFF else _i32(r))
                        else:
                            spush(_num(a) * _num(b))
                        continue
                    if fk == 55:  # div
                        b = spop() if stack else 1
                        a = spop() if stack else 0
                        if type(a) is int and type(b) is int:
                            spush(int(a // b) if b else 0)
                        else:
                            a, b = _num(a), _num(b)
                            try:
                                spush(int(a // b) if type(a) is int and type(b) is int else (a / b))
                            except Exception:
                                spush(0)
                        continue
                    if fk == 73:  # rem
                        b = spop() if stack else 1
                        a = spop() if stack else 0
                        if type(a) is int and type(b) is int:
                            spush(a % b if b else 0)
                        else:
                            a, b = _num(a), _num(b)
                            try:
                                spush(int(a) % int(b) if type(a) is int and type(b) is int else a % b)
                            except Exception:
                                spush(0)
                        continue
                    if fk == 31:
                        spush(self.user_string(operand))
                        continue
                    if fk == 32:
                        # call/callvirt 高频快速路径：避免进入下方长串 ldarg/ldloc/
                        # 分支判断（像素解码等逐像素包装方法每像素调用一次）。
                        meta = self._call_meta_cache.get(operand)
                        if meta is None:
                            try:
                                n_pop = self._call_arity(operand)
                            except Exception:
                                n_pop = 0
                            try:
                                _, rtype = self._token_return(operand)
                                pushes = rtype != "System.Void"
                            except Exception:
                                pushes = True
                            meta = (n_pop, pushes)
                            self._call_meta_cache[operand] = meta
                            # 先解析一次外部 memberref 的快速实现，后续同 token 调用
                            # 直接进入 _invoke_fast_external，跳过 invoke_token 的分派。
                            fast_info = None
                            try:
                                hit = self._callee_cache.get(operand)
                                if hit is None:
                                    hit = self._internal_callee(operand)
                                    self._callee_cache[operand] = hit
                                fkind, finfo = hit
                                if fkind == "memberref" and finfo is not None:
                                    res = self._ext_call_cache.get(operand)
                                    if res is None:
                                        tname, mname, params, ret, is_static = self.mref_info(finfo)
                                        fast = self._ext_fast_code(tname, mname, params, is_static)
                                        res = (tname, mname, params, ret, is_static, fast)
                                        self._ext_call_cache[operand] = res
                                    tname, mname, params, ret, is_static, fast = res
                                    if fast:
                                        fast_info = (fast, tname, mname, params, ret, is_static)
                            except Exception:
                                fast_info = None
                            self._fast_call_cache[operand] = fast_info
                        else:
                            fast_info = self._fast_call_cache.get(operand)
                        n_pop, pushes = meta
                        if n_pop:
                            if n_pop <= len(stack):
                                cargs = stack[-n_pop:]
                                del stack[-n_pop:]
                            else:
                                cargs = [None] * (n_pop - len(stack)) + stack
                                stack.clear()
                        else:
                            cargs = []
                        if fast_info is not None:
                            val = self._invoke_fast_external(
                                fast_info[0], fast_info[1], fast_info[2],
                                fast_info[3], fast_info[4], fast_info[5], cargs
                            )
                        else:
                            val = self.invoke_token(operand, cargs)
                        if pushes:
                            stack.append(val)
                        continue
                    if fk == 33:
                        try:
                            n_pop = self._call_arity(operand)
                        except Exception:
                            n_pop = 0
                        cargs = []
                        for _ in range(max(0, n_pop)):
                            cargs.append(stack.pop() if stack else None)
                        cargs.reverse()
                        return self.invoke_token(operand, cargs)
                    if fk == 34:
                        try:
                            n_pop = self._newobj_arity(operand)
                        except Exception:
                            n_pop = 0
                        if n_pop:
                            if n_pop <= len(stack):
                                cargs = stack[-n_pop:]
                                del stack[-n_pop:]
                            else:
                                cargs = [None] * (n_pop - len(stack)) + stack
                                stack.clear()
                        else:
                            cargs = []
                        stack.append(self.newobj_token(operand, cargs))
                        continue
                    if fk == 35:
                        if returns_void:
                            return None
                        return stack.pop() if stack else None
                    if fk == 36:  # br / br.s
                        pc = int(operand)
                        continue
                    if fk <= 44:  # 条件跳转快速路径
                        if fk == 43:  # brtrue
                            v = stack.pop() if stack else None
                            if v:
                                pc = int(operand)
                            continue
                        if fk == 44:  # brfalse
                            v = stack.pop() if stack else None
                            if not v:
                                pc = int(operand)
                            continue
                        b = stack.pop() if stack else None
                        a = stack.pop() if stack else None
                        an = a if type(a) is int else _num(a)
                        bn = b if type(b) is int else _num(b)
                        try:
                            if fk == 37:
                                take = an < bn
                            elif fk == 38:
                                take = an >= bn
                            elif fk == 39:
                                take = an <= bn
                            elif fk == 40:
                                take = an > bn
                            elif fk == 41:
                                take = _il_eq(a, b)
                            else:
                                take = not _il_eq(a, b)
                        except Exception:
                            take = False
                        if take:
                            pc = int(operand)
                        continue
                    if fk == 45:  # add
                        b = spop() if stack else 0
                        a = spop() if stack else 0
                        if type(a) is int and type(b) is int:
                            r = a + b
                            spush(r if -0x80000000 <= r <= 0x7FFFFFFF else _i32(r))
                        elif (
                            isinstance(a, str) and len(a) == 1 and isinstance(b, (int, float))
                        ) or (
                            isinstance(b, str) and len(b) == 1 and isinstance(a, (int, float))
                        ) or (
                            isinstance(a, str) and len(a) == 1 and isinstance(b, str) and len(b) == 1
                        ):
                            # IL 的 System.Char 位于求值栈时是数值；部分运行时把
                            # String.get_Chars 结果建模成单字符字符串，char + int /
                            # char + char 必须按码点相加而不是字符串拼接。
                            r = _num(a) + _num(b)
                            spush(r if isinstance(r, int) and -0x80000000 <= r <= 0x7FFFFFFF else _i32(int(r)))
                        elif isinstance(a, str) or isinstance(b, str) or isinstance(a, _Obj) or isinstance(b, _Obj):
                            spush(_sval(a) + _sval(b))
                        else:
                            spush(_num(a) + _num(b))
                        continue
                    if fk == 46:  # stelem.i1
                        v = spop() if stack else None
                        idxv = spop() if stack else 0
                        arr = spop() if stack else None
                        idx = idxv if type(idxv) is int else int(_num(idxv))
                        if isinstance(arr, _Array):
                            items = arr.items
                            if 0 <= idx < len(items):
                                if type(items) is bytearray:
                                    items[idx] = (v if type(v) is int else int(_num(v))) & 0xFF
                                else:
                                    items[idx] = v
                        elif isinstance(arr, list) and 0 <= idx < len(arr):
                            arr[idx] = v
                        continue
                    if fk == 47:  # clt
                        b = stack.pop() if stack else None
                        a = stack.pop() if stack else None
                        stack.append(1 if _num(a) < _num(b) else 0)
                        continue
                    if fk == 48:  # cgt
                        b = stack.pop() if stack else None
                        a = stack.pop() if stack else None
                        stack.append(1 if _num(a) > _num(b) else 0)
                        continue
                    if fk == 49:  # ceq
                        b = stack.pop() if stack else None
                        a = stack.pop() if stack else None
                        stack.append(1 if _il_eq(a, b) else 0)
                        continue
                    if fk == 50:  # ldfld
                        owner, fname, _ = self._field_info(operand)
                        obj = stack.pop() if stack else None
                        stack.append(self._get_field(obj, owner, fname))
                        continue
                    if fk == 51:  # stfld
                        owner, fname, _ = self._field_info(operand)
                        v = stack.pop() if stack else None
                        obj = stack.pop() if stack else None
                        self._set_field(obj, owner, fname, v)
                        continue
                    if fk == 52:  # conv.u1
                        a = spop() if stack else 0
                        if type(a) is int:
                            spush(a & 0xFF)
                        else:
                            try:
                                spush(int(_num(a)) & 0xFF)
                            except Exception:
                                spush(0)
                        continue
                    if fk == 53:  # conv.i4
                        a = spop() if stack else 0
                        if type(a) is int:
                            spush(a if -0x80000000 <= a <= 0x7FFFFFFF else _i32(a))
                        else:
                            try:
                                spush(_i32(int(_num(a))))
                            except Exception:
                                spush(0)
                        continue
                    if fk == 56:  # stelem.i4
                        v = spop() if stack else None
                        idxv = spop() if stack else 0
                        arr = spop() if stack else None
                        idx = idxv if type(idxv) is int else int(_num(idxv))
                        if isinstance(arr, _Array):
                            items = arr.items
                            if 0 <= idx < len(items):
                                if type(items) is bytearray:
                                    items[idx] = (v if type(v) is int else int(_num(v))) & 0xFF
                                else:
                                    items[idx] = v
                        elif isinstance(arr, list) and 0 <= idx < len(arr):
                            arr[idx] = v
                        continue
                    if fk == 57:  # ldc.r8
                        stack.append(float(operand))
                        continue
                    if fk == 58:  # ldelem.u1
                        idx = int(_num(stack.pop() if stack else 0))
                        arr = stack.pop() if stack else None
                        if isinstance(arr, _Array):
                            stack.append(arr.items[idx] if 0 <= idx < len(arr.items) else 0)
                        elif isinstance(arr, (list, tuple)):
                            stack.append(arr[idx] if 0 <= idx < len(arr) else 0)
                        else:
                            stack.append(0)
                        continue
                    if fk == 59:  # sub
                        b = stack.pop() if stack else 0
                        a = stack.pop() if stack else 0
                        if isinstance(a, int) and isinstance(b, int):
                            stack.append(_i32(a - b))
                        else:
                            stack.append(_num(a) - _num(b))
                        continue
                    if fk == 60:  # conv.r8
                        a = stack.pop() if stack else 0
                        if isinstance(a, str):
                            try:
                                stack.append(float(a))
                            except Exception:
                                stack.append(0.0)
                        else:
                            try:
                                stack.append(float(_num(a)))
                            except Exception:
                                stack.append(0.0)
                        continue
                    if fk == 61:  # and
                        b = int(_num(stack.pop() if stack else 0))
                        a = int(_num(stack.pop() if stack else 0))
                        stack.append(_i32(a & b))
                        continue
                    if fk == 62:  # ldsfld
                        owner, fname, _ = self._field_info(operand)
                        stack.append(self._get_static_field(owner, fname, operand))
                        continue
                    if fk == 63:  # stsfld
                        v = stack.pop() if stack else None
                        owner, fname, _ = self._field_info(operand)
                        self._set_static_field(owner, fname, v, operand)
                        continue
                    if fk == 64:  # ldlen
                        arr = stack.pop() if stack else None
                        if isinstance(arr, _Array):
                            stack.append(len(arr.items))
                        elif hasattr(arr, "__len__"):
                            stack.append(len(arr))
                        else:
                            stack.append(0)
                        continue
                    if fk == 65:  # newarr
                        n = int(_num(stack.pop() if stack else 0))
                        elem = self._token_type_name(operand)
                        n = max(0, min(n, 8_000_000))
                        if elem in ("System.Byte", "System.SByte"):
                            stack.append(_Array(elem, bytearray(n)))
                        else:
                            default = self._default_local(elem)
                            stack.append(_Array(elem, [default] * n))
                        continue
                    if fk == 66:  # ldelem.*（非 u1 常见路径；统一数组读取）
                        idx = int(_num(stack.pop() if stack else 0))
                        arr = stack.pop() if stack else None
                        if isinstance(arr, _Array):
                            stack.append(arr.items[idx] if 0 <= idx < len(arr.items) else 0)
                        elif isinstance(arr, (list, tuple)):
                            stack.append(arr[idx] if 0 <= idx < len(arr) else 0)
                        else:
                            stack.append(0)
                        continue
                    if fk == 67:  # stelem（通用）
                        v = stack.pop() if stack else None
                        idx = int(_num(stack.pop() if stack else 0))
                        arr = stack.pop() if stack else None
                        if isinstance(arr, _Array) and 0 <= idx < len(arr.items):
                            if isinstance(arr.items, bytearray):
                                arr.items[idx] = int(_num(v)) & 0xFF
                            else:
                                arr.items[idx] = v
                        elif isinstance(arr, list) and 0 <= idx < len(arr):
                            arr[idx] = v
                        continue
                    if fk == 68 or fk == 69:  # or / xor
                        b = int(_num(stack.pop() if stack else 0))
                        a = int(_num(stack.pop() if stack else 0))
                        stack.append(_i32((a | b) if fk == 68 else (a ^ b)))
                        continue
                    if fk == 70 or fk == 71 or fk == 72:  # shl / shr / shr.un
                        b = int(_num(stack.pop() if stack else 0))
                        a = int(_num(stack.pop() if stack else 0))
                        if fk == 70:
                            stack.append((a << (b & 63)) & 0xFFFFFFFFFFFFFFFF)
                        elif fk == 71:
                            stack.append(a >> (b & 63))
                        else:
                            stack.append((a & 0xFFFFFFFF) >> (b & 31))
                        continue
                    if fk == 74:  # neg
                        a = stack.pop() if stack else 0
                        stack.append(_i32(-a) if isinstance(a, int) else -_num(a))
                        continue
                    if fk == 75:  # not
                        a = stack.pop() if stack else 0
                        stack.append(_i32(~int(_num(a))))
                        continue
                    if fk == 76:  # conv.i8
                        a = stack.pop() if stack else 0
                        try:
                            stack.append(int(_num(a)))
                        except Exception:
                            stack.append(0)
                        continue
                    if fk == 77:  # conv.u8
                        a = stack.pop() if stack else 0
                        try:
                            iv = int(_num(a))
                            stack.append(iv & 0xFFFFFFFF if -0x80000000 <= iv < 0 else iv & 0xFFFFFFFFFFFFFFFF)
                        except Exception:
                            stack.append(0)
                        continue
                    if fk == 78:  # box
                        v = stack.pop() if stack else None
                        stack.append(None if v is None else _Box(v, self._token_type_name(operand)))
                        continue
                    if fk == 79:  # unbox.any
                        v = stack.pop() if stack else None
                        stack.append(v.value if isinstance(v, _Box) else v)
                        continue
                    if fk == 80:  # ldftn
                        stack.append(_Delegate(self, operand))
                        continue
                    if fk == 81:  # ldelema
                        idx = int(_num(stack.pop() if stack else 0))
                        arr = stack.pop() if stack else None
                        if isinstance(arr, _Array) and 0 <= idx < len(arr.items):
                            stack.append(_Ref(arr=arr, idx=idx))
                        else:
                            stack.append(None)
                        continue
                    if fk == 82:  # initobj
                        r = stack.pop() if stack else None
                        tname = self._token_type_name(operand)
                        default = _Obj(tname) if tname and not tname.startswith("System.") else 0
                        if isinstance(r, _Ref):
                            r.set(default)
                        continue
                    if fk == 83:  # ldobj
                        r = stack.pop() if stack else None
                        stack.append(r.get() if isinstance(r, _Ref) else r)
                        continue
                    if fk == 84:  # stind.*
                        v = spop() if stack else None
                        r = spop() if stack else None
                        if isinstance(r, _Ref):
                            r.set(v)
                        continue
                    if fk == 85:  # ldind.*
                        r = spop() if stack else None
                        if isinstance(r, _Ref):
                            stack.append(r.get())
                        elif isinstance(r, _Array):
                            stack.append(r.items[0] if r.items else 0)
                        else:
                            stack.append(r if r is not None else 0)
                        continue

                # ---------------- 指令语义 ----------------
                if name == "nop" or name == "break":
                    continue
                if name in ("volatile.", "tail.", "readonly.", "unaligned.", "constrained."):
                    continue
                if name.startswith("ldarg") and not name.startswith("ldarga"):
                    if name == "ldarg.0":
                        idx = 0
                    elif name == "ldarg.1":
                        idx = 1
                    elif name == "ldarg.2":
                        idx = 2
                    elif name == "ldarg.3":
                        idx = 3
                    else:
                        idx = int(operand)
                    stack.append(args[idx] if idx < len(args) else None)
                    continue
                if name.startswith("ldarga"):
                    idx = int(operand) if operand is not None else int(name[-1])
                    stack.append(_Ref(lambda i=idx: args[i], lambda v, i=idx: args.__setitem__(i, v)))
                    continue
                if name.startswith("starg"):
                    idx = int(operand)
                    v = stack.pop() if stack else None
                    if idx < len(args):
                        args[idx] = v
                    continue
                if name.startswith("ldloc") and not name.startswith("ldloca"):
                    if name == "ldloc.0":
                        idx = 0
                    elif name == "ldloc.1":
                        idx = 1
                    elif name == "ldloc.2":
                        idx = 2
                    elif name == "ldloc.3":
                        idx = 3
                    else:
                        idx = int(operand)
                    stack.append(locals_[idx] if idx < len(locals_) else None)
                    continue
                if name.startswith("ldloca"):
                    idx = int(operand) if operand is not None else int(name[-1])
                    stack.append(_Ref(lambda i=idx: locals_[i], lambda v, i=idx: locals_.__setitem__(i, v)))
                    continue
                if name.startswith("stloc"):
                    if name == "stloc.0":
                        idx = 0
                    elif name == "stloc.1":
                        idx = 1
                    elif name == "stloc.2":
                        idx = 2
                    elif name == "stloc.3":
                        idx = 3
                    else:
                        idx = int(operand)
                    v = stack.pop() if stack else None
                    while idx >= len(locals_):
                        locals_.append(None)
                    locals_[idx] = v
                    continue
                if name == "ldnull":
                    stack.append(None)
                    continue
                if name == "ldc.i4.m1":
                    stack.append(-1)
                    continue
                if name.startswith("ldc.i4."):
                    tail = name[7:]
                    if tail.isdigit():
                        stack.append(int(tail))
                    else:
                        stack.append(int(operand))
                    continue
                if name == "ldc.i4":
                    stack.append(int(operand))
                    continue
                if name == "ldc.i8":
                    stack.append(int(operand))
                    continue
                if name == "ldc.r4" or name == "ldc.r8":
                    stack.append(float(operand))
                    continue
                if name == "dup":
                    stack.append(stack[-1] if stack else None)
                    continue
                if name == "pop":
                    if stack:
                        stack.pop()
                    continue
                if name == "ldstr":
                    stack.append(self.user_string(operand))
                    continue
                if name == "ldtoken":
                    tbl = (operand >> 24) & 0xFF
                    if tbl in (0x06, 0x0A, 0x2B):
                        kind, info = self._internal_callee(operand)
                        if kind == "memberref" and info is not None:
                            tn, mn, _, _, _ = self.mref_info(info)
                            stack.append(_MethodRefObj(self, operand, mn, tn))
                        elif kind in ("methoddef", "methodspec"):
                            base = operand if kind == "methoddef" else (info[0] or 0)
                            mrid = base & 0xFFFFFF if (base >> 24) == 0x06 else 0
                            stack.append(_MethodRefObj(self, operand, self.method_name(mrid) if mrid else "", self._typename(self.method_owner.get(mrid, 0))))
                        else:
                            stack.append(_MethodRefObj(self, operand, "", ""))
                    elif tbl == 0x04:
                        stack.append(_FieldToken(self, operand))
                    elif tbl == 0x0A:
                        stack.append(_FieldToken(self, operand))
                    else:
                        # TypeDef/TypeRef/TypeSpec token
                        tb = tbl
                        rid = operand & 0xFFFFFF
                        if tb == 0x02:
                            stack.append(_TypeRefObj(self._typename(rid), self))
                        elif tb == 0x01:
                            stack.append(_TypeRefObj(self.tref_name(rid), self))
                        elif tb == 0x1B:
                            tn = self._parse_type(self._blob(self.tspecs[rid - 1].Signature), 0)[0]
                            if tn.startswith("!!") and self.generic_ctx:
                                try:
                                    gi = int(tn[2:])
                                    ctx = self.generic_ctx[-1]
                                    if 0 <= gi < len(ctx):
                                        tn = ctx[gi]
                                except Exception:
                                    pass
                            stack.append(_TypeRefObj(tn, self))
                        elif tb == 0x1E:
                            gi = rid
                            tn = "!!" + str(gi)
                            if self.generic_ctx:
                                try:
                                    ctx = self.generic_ctx[-1]
                                    if 0 <= gi < len(ctx):
                                        tn = ctx[gi]
                                except Exception:
                                    pass
                            stack.append(_TypeRefObj(tn, self))
                        else:
                            stack.append(_TypeRefObj("", self))
                    continue
                if name.startswith("ldind"):
                    r = stack.pop() if stack else None
                    if isinstance(r, _Ref):
                        stack.append(r.get())
                    elif isinstance(r, _Array):
                        stack.append(r.items[0] if r.items else 0)
                    else:
                        stack.append(r if r is not None else 0)
                    continue
                if name.startswith("stind"):
                    v = stack.pop() if stack else None
                    r = stack.pop() if stack else None
                    if isinstance(r, _Ref):
                        if name == "stind.ref":
                            r.set(v)
                        elif isinstance(v, (int, float)):
                            r.set(v)
                        else:
                            r.set(v)
                    continue
                if name in ("add", "add.ovf", "add.ovf.un"):
                    b = stack.pop() if stack else 0
                    a = stack.pop() if stack else 0
                    if isinstance(a, int) and isinstance(b, int):
                        stack.append(_i32(a + b))
                    elif (
                        isinstance(a, str) and len(a) == 1 and isinstance(b, (int, float))
                    ) or (
                        isinstance(b, str) and len(b) == 1 and isinstance(a, (int, float))
                    ) or (
                        isinstance(a, str) and len(a) == 1 and isinstance(b, str) and len(b) == 1
                    ):
                        stack.append(_i32(int(_num(a) + _num(b))))
                    elif isinstance(a, str) or isinstance(b, str) or isinstance(a, _Obj) or isinstance(b, _Obj):
                        stack.append(_sval(a) + _sval(b))
                    else:
                        stack.append(_num(a) + _num(b))
                    continue
                if name in ("sub", "sub.ovf", "sub.ovf.un"):
                    b = stack.pop() if stack else 0
                    a = stack.pop() if stack else 0
                    if isinstance(a, int) and isinstance(b, int):
                        stack.append(_i32(a - b))
                    else:
                        stack.append(_num(a) - _num(b))
                    continue
                if name in ("mul", "mul.ovf", "mul.ovf.un"):
                    b = stack.pop() if stack else 0
                    a = stack.pop() if stack else 0
                    if isinstance(a, int) and isinstance(b, int):
                        stack.append(_i32(a * b))
                    else:
                        stack.append(_num(a) * _num(b))
                    continue
                if name in ("div", "div.un"):
                    b = stack.pop() if stack else 1
                    a = stack.pop() if stack else 0
                    a, b = _num(a), _num(b)
                    try:
                        if name == "div.un" and isinstance(a, int) and isinstance(b, int):
                            a &= 0xFFFFFFFFFFFFFFFF
                            b &= 0xFFFFFFFFFFFFFFFF
                        stack.append(int(a // b) if both_ints(a, b) else (a / b))
                    except Exception:
                        stack.append(0)
                    continue
                if name in ("rem", "rem.un"):
                    b = stack.pop() if stack else 1
                    a = stack.pop() if stack else 0
                    a, b = _num(a), _num(b)
                    try:
                        if both_ints(a, b):
                            if name == "rem.un":
                                a &= 0xFFFFFFFF
                                b &= 0xFFFFFFFF
                            stack.append(int(a) % int(b))
                        else:
                            stack.append(a % b)
                    except Exception:
                        stack.append(0)
                    continue
                if name in ("and", "or", "xor"):
                    b = int(_num(stack.pop() if stack else 0))
                    a = int(_num(stack.pop() if stack else 0))
                    stack.append(_i32(a & b if name == "and" else (a | b if name == "or" else a ^ b)))
                    continue
                if name in ("shl", "shr", "shr.un"):
                    b = int(_num(stack.pop() if stack else 0))
                    a = int(_num(stack.pop() if stack else 0))
                    if name == "shl":
                        stack.append((a << (b & 63)) & 0xFFFFFFFFFFFFFFFF)
                    elif name == "shr":
                        stack.append(a >> (b & 63))
                    else:
                        stack.append((a & 0xFFFFFFFF) >> (b & 31))
                    continue
                if name == "neg":
                    a = stack.pop() if stack else 0
                    if isinstance(a, int):
                        stack.append(_i32(-a))
                    else:
                        stack.append(-_num(a))
                    continue
                if name == "not":
                    a = stack.pop() if stack else 0
                    stack.append(_i32(~int(_num(a))))
                    continue
                if name.startswith("conv."):
                    a = stack.pop() if stack else 0
                    stack.append(self._convert(name, a))
                    continue
                if name in ("ceq", "cgt", "cgt.un", "clt", "clt.un"):
                    b = stack.pop() if stack else None
                    a = stack.pop() if stack else None
                    an, bn = _num(a), _num(b)
                    if name == "ceq":
                        stack.append(1 if _il_eq(a, b) else 0)
                    elif name == "cgt":
                        stack.append(1 if an > bn else 0)
                    elif name == "cgt.un":
                        try:
                            stack.append(1 if (int(an) & 0xFFFFFFFFFFFFFFFF) > (int(bn) & 0xFFFFFFFFFFFFFFFF) else 0)
                        except Exception:
                            stack.append(0)
                    elif name == "clt":
                        stack.append(1 if an < bn else 0)
                    else:
                        try:
                            stack.append(1 if (int(an) & 0xFFFFFFFFFFFFFFFF) < (int(bn) & 0xFFFFFFFFFFFFFFFF) else 0)
                        except Exception:
                            stack.append(0)
                    continue
                if name in ("br", "br.s"):
                    pc = int(operand)
                    continue
                if name in ("brfalse", "brfalse.s", "brzero", "brnull", "brnull.s"):
                    v = stack.pop() if stack else None
                    if not v:
                        pc = int(operand)
                    continue
                if name in ("brtrue", "brtrue.s", "brinst", "brinst.s"):
                    v = stack.pop() if stack else None
                    if v:
                        pc = int(operand)
                    continue
                if name in ("beq", "bne.un", "bge", "bgt", "ble", "blt", "bge.un", "bgt.un", "ble.un", "blt.un") or name.endswith(".s") and name[:-2] in ("beq", "bne.un", "bge", "bgt", "ble", "blt", "bge.un", "bgt.un", "ble.un", "blt.un"):
                    base = name[:-2] if name.endswith(".s") else name
                    b = stack.pop() if stack else None
                    a = stack.pop() if stack else None
                    an, bn = _num(a), _num(b)
                    if base in ("beq", "bne.un"):
                        eq = _il_eq(a, b)
                        take = eq if base == "beq" else not eq
                    elif base in ("bge", "bgt", "ble", "blt"):
                        try:
                            take = {"bge": an >= bn, "bgt": an > bn, "ble": an <= bn, "blt": an < bn}[base]
                        except Exception:
                            take = False
                    else:
                        try:
                            ua, ub = int(an) & 0xFFFFFFFFFFFFFFFF, int(bn) & 0xFFFFFFFFFFFFFFFF
                            take = {"bge.un": ua >= ub, "bgt.un": ua > ub, "ble.un": ua <= ub, "blt.un": ua < ub}[base]
                        except Exception:
                            take = False
                    if take:
                        pc = int(operand)
                    continue
                if name == "switch":
                    base_pc, diffs = operand
                    raw_sw = stack.pop() if stack else 0
                    try:
                        v = int(raw_sw or 0)
                    except Exception:
                        v = -1
                    if 0 <= v < len(diffs):
                        pc = base_pc + diffs[v]
                    continue
                if name in ("call", "callvirt", "jmp"):
                    # 参数个数从目标签名推断
                    try:
                        n_pop = self._call_arity(operand)
                    except Exception:
                        n_pop = 0
                    cargs = [stack.pop() if stack else None for _ in range(max(0, n_pop))]
                    cargs.reverse()
                    val = self.invoke_token(operand, cargs)
                    _, rtype = self._token_return(operand)
                    if rtype != "System.Void" and name != "jmp":
                        stack.append(val)
                    if name == "jmp":
                        return val
                    continue
                if name == "newobj":
                    try:
                        n_pop = self._newobj_arity(operand)
                    except Exception:
                        n_pop = 0
                    cargs = [stack.pop() if stack else None for _ in range(max(0, n_pop))]
                    cargs.reverse()
                    obj = self.newobj_token(operand, cargs)
                    stack.append(obj)
                    continue
                if name == "ret":
                    if returns_void:
                        return None
                    return stack.pop() if stack else None
                if name == "ldfld" or name == "ldflda" or name == "stfld":
                    owner, fname, _ = self._field_info(operand)
                    if name == "stfld":
                        v = stack.pop() if stack else None
                        obj = stack.pop() if stack else None
                        self._set_field(obj, owner, fname, v)
                    else:
                        obj = stack.pop() if stack else None
                        val = self._get_field(obj, owner, fname)
                        if name == "ldflda":
                            stack.append(_Ref(lambda o=obj, ow=owner, fn=fname: self._get_field(o, ow, fn), lambda v, o=obj, ow=owner, fn=fname: self._set_field(o, ow, fn, v)))
                        else:
                            stack.append(val)
                    continue
                if name in ("ldsfld", "ldsflda", "stsfld"):
                    owner, fname, _ = self._field_info(operand)
                    if name == "stsfld":
                        v = stack.pop() if stack else None
                        self._set_static_field(owner, fname, v, operand)
                    else:
                        val = self._get_static_field(owner, fname, operand)
                        if name == "ldsflda":
                            stack.append(_Ref(lambda ow=owner, fn=fname, op=operand: self._get_static_field(ow, fn, op), lambda v, ow=owner, fn=fname, op=operand: self._set_static_field(ow, fn, v, op)))
                        else:
                            stack.append(val)
                    continue
                if name == "ldobj":
                    r = stack.pop() if stack else None
                    stack.append(r.get() if isinstance(r, _Ref) else r)
                    continue
                if name == "stobj":
                    v = stack.pop() if stack else None
                    r = stack.pop() if stack else None
                    if isinstance(r, _Ref):
                        r.set(v)
                    continue
                if name in ("initobj",):
                    r = stack.pop() if stack else None
                    tname = self._token_type_name(operand)
                    default = _Obj(tname) if tname and not tname.startswith("System.") else 0
                    if isinstance(r, _Ref):
                        r.set(default)
                        continue
                    continue
                if name in ("box", "unbox", "unbox.any", "castclass", "isinst"):
                    v = stack.pop() if stack else None
                    if name == "box":
                        if v is None:
                            stack.append(None)
                        else:
                            stack.append(_Box(v, self._token_type_name(operand)))
                    elif name in ("unbox", "unbox.any"):
                        stack.append(v.value if isinstance(v, _Box) else v)
                    elif name == "castclass":
                        stack.append(v)
                    else:
                        # isinst: 非空即视为兼容（类型名粗判）
                        stack.append(v if v is not None else None)
                    continue
                if name == "newarr":
                    n = int(_num(stack.pop() if stack else 0))
                    elem = self._token_type_name(operand)
                    n = max(0, min(n, 8_000_000))
                    if elem in ("System.Byte", "System.SByte"):
                        stack.append(_Array(elem, bytearray(n)))
                    else:
                        default = self._default_local(elem)
                        stack.append(_Array(elem, [default] * n))
                    continue
                if name == "ldlen":
                    arr = stack.pop() if stack else None
                    stack.append(len(arr.items) if isinstance(arr, _Array) else (len(arr) if hasattr(arr, "__len__") else 0))
                    continue
                if name in ("ldelem.i1", "ldelem.u1", "ldelem.i2", "ldelem.u2", "ldelem.i4", "ldelem.u4", "ldelem.i8", "ldelem.i", "ldelem.r4", "ldelem.r8", "ldelem.ref", "ldelem"):
                    idx = int(_num(stack.pop() if stack else 0))
                    arr = stack.pop() if stack else None
                    if isinstance(arr, _Array):
                        stack.append(arr.items[idx] if 0 <= idx < len(arr.items) else 0)
                    elif isinstance(arr, (list, tuple)):
                        stack.append(arr[idx] if 0 <= idx < len(arr) else 0)
                    else:
                        stack.append(0)
                    continue
                if name in ("stelem.i", "stelem.i1", "stelem.i2", "stelem.i4", "stelem.i8", "stelem.r4", "stelem.r8", "stelem.ref", "stelem"):
                    v = stack.pop() if stack else None
                    idx = int(_num(stack.pop() if stack else 0))
                    arr = stack.pop() if stack else None
                    if isinstance(arr, _Array) and 0 <= idx < len(arr.items):
                        if isinstance(arr.items, bytearray) and name in ("stelem.i1", "stelem.i", "stelem.i2", "stelem.i4", "stelem"):
                            arr.items[idx] = int(_num(v)) & 0xFF
                        else:
                            arr.items[idx] = v
                    elif isinstance(arr, list) and 0 <= idx < len(arr):
                        arr[idx] = v
                    continue
                if name == "ldelema":
                    idx = int(_num(stack.pop() if stack else 0))
                    arr = stack.pop() if stack else None
                    if isinstance(arr, _Array) and 0 <= idx < len(arr.items):
                        stack.append(_Ref(arr=arr, idx=idx))
                    else:
                        stack.append(None)
                    continue
                if name in ("cpobj", "ldobj", "covariant."):
                    continue
                if name in ("cpblk", "initblk"):
                    for _ in range(3):
                        if stack:
                            stack.pop()
                    continue
                if name == "calli":
                    fn = stack.pop() if stack else None
                    _, rtype = self._token_return(operand) if operand else ([], "System.Void")
                    val = None
                    if isinstance(fn, _Delegate):
                        try:
                            val = self._invoke_delegate(fn, [])
                        except Exception:
                            val = None
                    if rtype != "System.Void":
                        stack.append(val if val is not None else self._default_local(rtype))
                    continue
                if name in ("ckfinite", "refanyval", "mkrefany", "refanytype", "arglist", "unbox.any"):
                    if name in ("ckfinite",):
                        continue
                    if name in ("refanyval",):
                        stack.pop() if stack else None
                        stack.append(None)
                        continue
                    if name in ("mkrefany", "arglist"):
                        stack.append(_Obj("System.TypedReference", {}))
                        continue
                    continue
                if name == "throw":
                    obj = stack.pop() if stack else _Obj("System.Exception")
                    raise _CilThrow(obj)
                if name in ("leave", "leave.s"):
                    stack.clear()
                    pc = int(operand)
                    continue
                if name == "endfinally":
                    return None
                if name == "rethrow":
                    raise _CilThrow(_Obj("System.Exception"))
                if name == "ldftn":
                    stack.append(_Delegate(self, operand))
                    continue
                if name == "ldvirtftn":
                    obj = stack.pop() if stack else None
                    stack.append(_Delegate(self, operand, obj=obj))
                    continue
                if name == "sizeof":
                    stack.append(4)
                    continue
                if name == "localloc":
                    raw_loc = stack.pop() if stack else 0
                    try:
                        n = int(raw_loc or 0)
                    except Exception:
                        n = 0
                    stack.append(_Array("System.Byte", [0] * min(max(0, n), 4096)))
                    continue
                raise _StopExec(f"dotnet_unhandled_{name}")
            except _CilThrow as exc:
                if getattr(host, "debug_cil_throw", False):
                    try:
                        print(f"[CILTHROW] mrid={mrid} off={op_off:#x} obj={getattr(exc.obj, 'type', exc.obj)!r} ext={getattr(exc.obj, 'ext', None)!r}")
                    except Exception:
                        pass
                handled = False
                for clause in sorted(eh, key=lambda c: c["try_len"]):
                    if clause["flags"] == 0 and clause["try_off"] <= op_off < clause["try_off"] + clause["try_len"]:
                        pc = clause["handler_off"]
                        stack.clear()
                        stack.append(exc.obj)
                        handled = True
                        break
                if not handled:
                    raise
                continue
        if returns_void:
            return None
        return stack.pop() if stack else None

    def _convert(self, name: str, a: Any) -> Any:
        try:
            an = _num(a)
            if name in ("conv.i1",):
                v = int(an) & 0xFF
                return v - 256 if v >= 128 else v
            if name in ("conv.u1", "conv.ovf.u1", "conv.ovf.u1.un"):
                return int(an) & 0xFF
            if name in ("conv.i2",):
                v = int(an) & 0xFFFF
                return v - 65536 if v >= 32768 else v
            if name in ("conv.u2", "conv.ovf.u2", "conv.ovf.u2.un"):
                return int(an) & 0xFFFF
            if name in ("conv.i4",):
                v = int(an) & 0xFFFFFFFF
                return v - 0x100000000 if v >= 0x80000000 else v
            if name in ("conv.u4", "conv.ovf.u4", "conv.ovf.u4.un"):
                return int(an) & 0xFFFFFFFF
            if name in ("conv.i8", "conv.i"):
                return int(an)
            if name in ("conv.u8", "conv.u"):
                iv = int(an)
                if -0x80000000 <= iv < 0:
                    return iv & 0xFFFFFFFF
                return iv & 0xFFFFFFFFFFFFFFFF
            if name == "conv.r.un":
                return float(int(an) & 0xFFFFFFFFFFFFFFFF)
            if name in ("conv.r4", "conv.r8"):
                if isinstance(a, str):
                    try:
                        return float(a)
                    except Exception:
                        return 0.0
                return float(an)
            if name.startswith("conv.ovf"):
                return int(float(an))
            return int(an)
        except Exception:
            return 0

    # ---- 字段访问 ----
    def _get_field(self, obj: Any, owner: str, fname: str) -> Any:
        if isinstance(obj, _Ref):
            obj = obj.get()
        if isinstance(obj, _Obj):
            key = (owner, fname)
            if key in obj.fields:
                return obj.fields[key]
            for k, v in obj.fields.items():
                if isinstance(k, tuple) and k[1] == fname:
                    return v
            if fname in obj.fields:
                return obj.fields[fname]
            # 常见内置属性字段 / P/Invoke 填充的扩展字段
            if obj.ext:
                if fname in obj.ext:
                    return obj.ext[fname]
                if fname.lower() in obj.ext:
                    return obj.ext[fname.lower()]
                if fname == "_items" or fname == "items":
                    return _Array("System.Object", obj.ext.get("items", []))
            return self.host.field_default(owner, fname, obj)
        if obj is None:
            return None
        return None

    def _set_field(self, obj: Any, owner: str, fname: str, val: Any) -> None:
        if isinstance(obj, _Ref):
            obj = obj.get()
        if isinstance(obj, _Obj):
            obj.fields[(owner, fname)] = val
            obj.fields[fname] = val
            if obj.ext is not None:
                # 同步一些常见 WinForms/事件字段
                if fname.startswith("_"):
                    obj.ext[fname[1:]] = val
                elif fname in ("Text", "Enabled", "Interval", "Visible", "Location", "Size", "Name", "Image", "BackColor"):
                    obj.ext[fname] = val
                elif fname == "Items" and isinstance(val, _Obj):
                    pass

    def _get_static_field(self, owner: str, fname: str, token: int) -> Any:
        # 尝试模块内字段
        rid = token & 0xFFFFFF if (token >> 24) == 0x04 else 0
        if rid:
            owner_t = self.field_owner.get(rid, 0)
            if owner_t:
                self._try_run_cctor(owner_t)
            key = ("field", rid)
        else:
            key = ("ext", owner, fname)
        if key in self.static_fields:
            return self.static_fields[key]
        val = self.host.static_field_default(self, owner, fname)
        if val is None and rid:
            ft = self.field_type_name(token)
            if "SmartAssembly.Delegates." in ft and self._sa_prox_cache():
                val = _Delegate(self, 0, target=("sa_field", rid))
        self.static_fields[key] = val
        return val

    def _set_static_field(self, owner: str, fname: str, val: Any, token: int) -> None:
        rid = token & 0xFFFFFF if (token >> 24) == 0x04 else 0
        if rid:
            owner_t = self.field_owner.get(rid, 0)
            if owner_t:
                self._try_run_cctor(owner_t)
            key = ("field", rid)
        else:
            key = ("ext", owner, fname)
        self.static_fields[key] = val

    # ---- 签名辅助 ----
    def _sig_args_cache(self, mrid: int) -> list[str]:
        params, ret, is_static = self.method_sig(mrid)
        return list(params) + (["this"] if not is_static else [])

    def _call_arity(self, token: int) -> int:
        hit = self._arity_cache.get(token)
        if hit is not None:
            return hit
        kind, info = self._internal_callee(token)
        n = 0
        if kind == "methoddef":
            params, _, is_static = self.method_sig(info)
            n = len(params) + (0 if is_static else 1)
        elif kind == "memberref":
            if info is not None:
                _, _, params, _, is_static = self.mref_info(info)
                n = len(params) + (0 if is_static else 1)
        elif kind == "methodspec":
            base, spec = info
            if base:
                n = self._call_arity(base)
        self._arity_cache[token] = n
        return n

    def _newobj_arity(self, token: int) -> int:
        kind, info = self._internal_callee(token)
        if kind == "methoddef" and info:
            params, _, _ = self.method_sig(info)
            return len(params)
        if kind == "memberref" and info is not None:
            _, _, params, _, is_static = self.mref_info(info)
            return len(params)
        if kind == "methodspec":
            base, _ = info
            if base:
                return self._newobj_arity(base)
        return 0

    def _token_return(self, token: int) -> tuple[list[str], str]:
        hit = self._ret_cache.get(token)
        if hit is not None:
            return hit
        kind, info = self._internal_callee(token)
        res = ([], "System.Void")
        if kind == "methoddef" and info:
            params, ret, _ = self.method_sig(info)
            res = (params, ret)
        elif kind == "memberref" and info is not None:
            _, _, params, ret, _ = self.mref_info(info)
            res = (params, ret)
        elif kind == "methodspec":
            base, _ = info
            if base:
                res = self._token_return(base)
        self._ret_cache[token] = res
        return res

    def _token_type_name(self, token: int) -> str:
        tbl = (token >> 24) & 0xFF
        rid = token & 0xFFFFFF
        if tbl == 0x02:
            return self._typename(rid)
        if tbl == 0x01:
            return self.tref_name(rid)
        if tbl == 0x1B:
            try:
                return self._parse_type(self._blob(self.tspecs[rid - 1].Signature), 0)[0]
            except Exception:
                return "System.Object"
        if tbl in (0x11,):
            return "System.TypedReference"
        return "System.Object"

    # ---- #US 字符串 ----
    def user_string(self, token: int) -> str:
        if (token >> 24) != 0x70:
            return ""
        off = token & 0xFFFFFF
        raw = getattr(self.pe.net.user_strings, "__data__", b"")
        if not isinstance(raw, (bytes, bytearray)) or off >= len(raw):
            return ""
        pos = off
        n, pos = self._cu(raw, pos)
        if n <= 0 or pos + n > len(raw):
            return ""
        n -= 1  # terminal flag byte
        if n & 1:
            n -= 1
        try:
            return bytes(raw[pos:pos + n]).decode("utf-16le", "replace")
        except Exception:
            return ""


def _i32(v: int) -> int:
    """IL int32 运算按 32 位有符号回绕，避免 Python 大整数无限增长。"""
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v & 0x80000000 else v


_JIT_SIMPLE = {
    "nop", "ldarg.0", "ldarg.1", "ldarg.2", "ldarg.3", "ldarg.s", "ldarg",
    "ldloc.0", "ldloc.1", "ldloc.2", "ldloc.3", "ldloc.s", "ldloc",
    "stloc.0", "stloc.1", "stloc.2", "stloc.3", "stloc.s", "stloc",
    "ldc.i4.m1", "ldc.i4.0", "ldc.i4.1", "ldc.i4.2", "ldc.i4.3", "ldc.i4.4",
    "ldc.i4.5", "ldc.i4.6", "ldc.i4.7", "ldc.i4.8", "ldc.i4.s", "ldc.i4",
    "ldlen", "ldelem.u1", "ldelem.i1", "ldelem.i4", "ldelem",
    "stelem.i1", "stelem.i4", "stelem", "conv.u1", "conv.i4", "conv.i8",
    "add", "sub", "mul", "xor", "and", "or", "shl", "shr", "shr.un",
    "ceq", "cgt", "clt", "cgt.un", "clt.un", "neg", "not", "dup", "pop",
}


def _decode_plain_il(code: bytes) -> list[tuple[int, str, Any, int]] | None:
    ins: list[tuple[int, str, Any, int]] = []
    pc = 0
    n = len(code)
    try:
        while pc < n:
            off = pc
            op = code[pc]
            pc += 1
            if op == 0xFE:
                if pc >= n:
                    return None
                op = 0xFE00 | code[pc]
                pc += 1
            ent = OPCODES.get(op)
            if ent is None:
                return None
            name, oper = ent
            operand: Any = None
            if oper == "InlineNone":
                pass
            elif oper == "ShortInlineI":
                if pc >= n:
                    return None
                operand = struct.unpack_from("<b", code, pc)[0]
                pc += 1
            elif oper == "ShortInlineVar":
                if pc >= n:
                    return None
                operand = code[pc]
                pc += 1
            elif oper == "InlineVar":
                if pc + 2 > n:
                    return None
                operand = struct.unpack_from("<H", code, pc)[0]
                pc += 2
            elif oper == "InlineI":
                if pc + 4 > n:
                    return None
                operand = struct.unpack_from("<i", code, pc)[0]
                pc += 4
            elif oper == "InlineI8":
                if pc + 8 > n:
                    return None
                operand = struct.unpack_from("<q", code, pc)[0]
                pc += 8
            elif oper == "ShortInlineR":
                if pc + 4 > n:
                    return None
                pc += 4
            elif oper == "InlineR":
                if pc + 8 > n:
                    return None
                pc += 8
            elif oper == "InlineBrTarget":
                if pc + 4 > n:
                    return None
                d = struct.unpack_from("<i", code, pc)[0]
                pc += 4
                operand = pc + d
            elif oper == "ShortInlineBrTarget":
                if pc >= n:
                    return None
                d = struct.unpack_from("<b", code, pc)[0]
                pc += 1
                operand = pc + d
            elif oper in ("InlineMethod", "InlineField", "InlineType", "InlineTok", "InlineSig", "InlineString"):
                if pc + 4 > n:
                    return None
                operand = struct.unpack_from("<I", code, pc)[0]
                pc += 4
            else:
                return None
            ins.append((off, name, operand, pc))
    except Exception:
        return None
    return ins


def _compile_jit_region(region: list[tuple[int, str, Any, int]]) -> dict[str, Any] | None:
    body = region[:-1]
    _boff, br_name, br_target, br_end = region[-1]
    stack: list[str] = []
    lines: list[str] = []
    array_vars: set[str] = set()
    scalar_vars: set[str] = set()
    used_locals: set[int] = set()
    used_args: set[int] = set()
    assigned_locals: set[int] = set()

    def pop_expr() -> str:
        return stack.pop() if stack else "0"

    def mark_uses(expr: str) -> None:
        clean = re.sub(r"ARR\(@[al]\d+\)", "", expr)
        for mm in re.finditer(r"@([al])(\d+)", clean):
            scalar_vars.add(mm.group(1) + mm.group(2))

    def local_idx(name: str, operand: Any) -> int | None:
        if name in ("ldarg.0", "ldarg.1", "ldarg.2", "ldarg.3"):
            return int(name[-1])
        if name in ("ldarg.s", "ldarg", "ldloc.s", "ldloc", "stloc.s", "stloc", "ldloc.0", "ldloc.1", "ldloc.2", "ldloc.3", "stloc.0", "stloc.1", "stloc.2", "stloc.3"):
            if name[-1].isdigit() and name.split(".")[-1].isdigit() and len(name.split(".")[-1]) == 1:
                return int(name[-1])
            if isinstance(operand, int):
                return operand
        return None

    for _off, name, operand, _end in body:
        if name == "nop":
            continue
        if name.startswith("ldarg") and not name.startswith("ldarga"):
            idx = local_idx(name, operand)
            if idx is None:
                return None
            used_args.add(idx)
            stack.append(f"@a{idx}")
            continue
        if name.startswith("ldloc") and not name.startswith("ldloca"):
            idx = local_idx(name, operand)
            if idx is None:
                return None
            used_locals.add(idx)
            stack.append(f"@l{idx}")
            continue
        if name.startswith("stloc"):
            idx = local_idx(name, operand)
            if idx is None:
                return None
            val = pop_expr()
            mark_uses(val)
            used_locals.add(idx)
            assigned_locals.add(idx)
            lines.append(f"@l{idx} = {val}")
            continue
        if name == "ldc.i4.m1":
            stack.append("-1")
            continue
        if name.startswith("ldc.i4."):
            tail = name[7:]
            if tail.isdigit():
                stack.append(tail)
            elif isinstance(operand, int):
                stack.append(str(operand))
            else:
                return None
            continue
        if name == "ldc.i4":
            stack.append(str(int(operand or 0)))
            continue
        if name == "ldlen":
            arr = pop_expr()
            mm = re.fullmatch(r"@([al])(\d+)", arr)
            if not mm:
                return None
            tok = mm.group(0)
            array_vars.add(tok[1:])
            stack.append(f"len(ARR({tok}))")
            continue
        if name in ("ldelem.u1", "ldelem.i1", "ldelem.i4", "ldelem"):
            idx_e = pop_expr()
            arr = pop_expr()
            mark_uses(idx_e)
            mm = re.fullmatch(r"@([al])(\d+)", arr)
            if not mm:
                return None
            tok = mm.group(0)
            array_vars.add(tok[1:])
            e = f"ARR({tok})[{idx_e}]"
            if name in ("ldelem.u1", "ldelem.i1"):
                e = f"(({e}) & 255)"
            stack.append(e)
            continue
        if name in ("stelem.i1", "stelem.i4", "stelem"):
            val = pop_expr()
            idx_e = pop_expr()
            arr = pop_expr()
            mark_uses(val)
            mark_uses(idx_e)
            mm = re.fullmatch(r"@([al])(\d+)", arr)
            if not mm:
                return None
            tok = mm.group(0)
            array_vars.add(tok[1:])
            rhs = f"(({val}) & 255)" if name == "stelem.i1" else f"({val})"
            lines.append(f"ARR({tok})[{idx_e}] = {rhs}")
            continue
        if name == "dup":
            if not stack:
                return None
            stack.append(stack[-1])
            continue
        if name == "pop":
            pop_expr()
            continue
        if name in ("add", "sub", "mul", "xor", "and", "or"):
            b = pop_expr()
            a = pop_expr()
            mark_uses(a)
            mark_uses(b)
            op = {"add": "+", "sub": "-", "mul": "*", "xor": "^", "and": "&", "or": "|"}[name]
            stack.append(f"_w(({a}) {op} ({b}))")
            continue
        if name in ("shl", "shr", "shr.un"):
            b = pop_expr()
            a = pop_expr()
            mark_uses(a)
            mark_uses(b)
            if name == "shl":
                e = f"_w((({a}) & 0xFFFFFFFF) << (({b}) & 31))"
            elif name == "shr":
                e = f"(({a}) >> (({b}) & 31))"
            else:
                e = f"((({a}) & 0xFFFFFFFF) >> (({b}) & 31))"
            stack.append(e)
            continue
        if name == "conv.u1":
            a = pop_expr()
            mark_uses(a)
            stack.append(f"(({a}) & 255)")
            continue
        if name in ("conv.i4", "conv.i8"):
            a = pop_expr()
            mark_uses(a)
            stack.append(f"_w({a})" if name == "conv.i4" else f"({a})")
            continue
        if name in ("ceq", "cgt", "clt", "cgt.un", "clt.un"):
            b = pop_expr()
            a = pop_expr()
            mark_uses(a)
            mark_uses(b)
            if name == "ceq":
                e = f"(1 if _il_eq({a}, {b}) else 0)"
            elif name == "cgt":
                e = f"(1 if ({a}) > ({b}) else 0)"
            elif name == "clt":
                e = f"(1 if ({a}) < ({b}) else 0)"
            elif name == "cgt.un":
                e = f"(1 if (({a}) & 0xFFFFFFFF) > (({b}) & 0xFFFFFFFF) else 0)"
            else:
                e = f"(1 if (({a}) & 0xFFFFFFFF) < (({b}) & 0xFFFFFFFF) else 0)"
            stack.append(e)
            continue
        if name == "neg":
            a = pop_expr()
            mark_uses(a)
            stack.append(f"_w(-({a}))")
            continue
        if name == "not":
            a = pop_expr()
            mark_uses(a)
            stack.append(f"_w(~({a}))")
            continue
        return None
    if not stack:
        return None
    cond = pop_expr()
    if stack:
        return None
    mark_uses(cond)
    if scalar_vars & array_vars:
        return None
    for av in array_vars:
        if av.startswith("l") and int(av[1:]) in assigned_locals:
            return None

    def subst(expr: str) -> str:
        expr = re.sub(r"ARR\(@([al])(\d+)\)", lambda mm: f"ar{mm.group(2)}", expr)
        expr = re.sub(r"@([al])(\d+)", lambda mm: mm.group(1) + mm.group(2), expr)
        return expr

    src: list[str] = ["def _jit(locals_, args, max_iter):"]
    for i in sorted(used_args):
        src.append(f"    a{i} = args[{i}] if len(args) > {i} else 0")
    for i in sorted(used_locals):
        src.append(f"    l{i} = locals_[{i}] if len(locals_) > {i} else 0")
        src.append(f"    if l{i} is None: l{i} = 0")
    for tok in sorted(array_vars):
        vidx = tok[1:]
        src.append(f"    ar{vidx} = {tok}.items if hasattr({tok}, 'items') else {tok}")
    src.append("    _it = 0")
    src.append("    _ex = False")
    src.append("    for _ in range(max_iter):")
    for ln in lines:
        src.append("        " + subst(ln))
    src.append("        _it += 1")
    cexpr = subst(cond)
    if br_name in ("brtrue.s", "brtrue"):
        src.append(f"        if not ({cexpr}):")
    else:
        src.append(f"        if ({cexpr}):")
    src.append("            _ex = True")
    src.append("            break")
    for i in sorted(used_locals):
        src.append(f"    locals_[{i}] = l{i}")
    src.append("    return _it, _ex")
    try:
        ns: dict[str, Any] = {"_w": _i32, "_il_eq": _il_eq}
        exec("\n".join(src), ns)
        fn = ns["_jit"]
    except Exception:
        return None
    return {"header": int(br_target), "exit": int(br_end), "fn": fn, "insns": len(region)}


def _build_jit_loop(code: bytes) -> dict[str, Any] | None:
    ins = _decode_plain_il(code)
    if not ins:
        return None
    starts = {off: i for i, (off, _n, _o, _e) in enumerate(ins)}
    for idx, (off, name, operand, end) in enumerate(ins):
        if name in ("brtrue.s", "brfalse.s", "brtrue", "brfalse") and isinstance(operand, int) and operand < off and operand in starts:
            hidx = starts[operand]
            if hidx > idx:
                continue
            region = ins[hidx:idx + 1]
            last = region[-1]
            if any((r[1] not in _JIT_SIMPLE) for r in region[:-1]):
                continue
            if last[1] not in ("brtrue.s", "brfalse.s", "brtrue", "brfalse"):
                continue
            res = _compile_jit_region(region)
            if res:
                return res
    return None


def _run_jit_loop(host: Any, jit: dict[str, Any], locals_: list[Any], args: list[Any]) -> int:
    fn = jit["fn"]
    count = max(1, int(jit["insns"]))
    while True:
        if host.time_exceeded():
            raise _StopExec("dotnet_max_seconds")
        done, exited = fn(locals_, args, 16384)
        if done:
            # JIT 以原生 Python 循环执行等价 IL；按 64 条 IL 折 1 个预算单位计费，
            # 确定性模式由 max_ops 截断（与解释器预算同一口径）；非确定性模式仍由
            # max_seconds 硬截止，避免大数组解密循环误触 max_ops。
            host.insns += max(1, (done * count + 63) // 64)
            if getattr(host, "deterministic", False) and host.insns >= host.budget.max_ops:
                raise _StopExec("dotnet_max_ops")
        if exited:
            return int(jit["exit"])
        if host.time_exceeded():
            raise _StopExec("dotnet_max_seconds")
        if not done:
            raise _StopExec("dotnet_bad_il")


def both_ints(a: Any, b: Any) -> bool:
    return isinstance(a, int) and isinstance(b, int)


def _num(v: Any) -> Any:
    """把模拟值保守转成数值，避免 IL 栈上的结构体/对象让解释器崩溃。"""
    if type(v) is int:
        return v
    if v is None:
        return 0
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, _Box):
        return _num(v.value)
    if isinstance(v, _Array):
        return len(v.items)
    if isinstance(v, _Obj):
        ext = v.ext if isinstance(v.ext, dict) else {}
        for k in ("value", "total_seconds", "interval", "id", "state", "result", "code"):
            x = ext.get(k)
            if isinstance(x, (int, float)) and not isinstance(x, bool):
                return x
        args = ext.get("args")
        if isinstance(args, (list, tuple)) and args and isinstance(args[0], (int, float)):
            return args[0]
        if isinstance(ext.get("text"), str):
            try:
                return int(ext["text"].strip() or "0")
            except Exception:
                pass
        return 0
    if isinstance(v, str):
        if len(v) == 1:
            return ord(v)
        if len(v) > 256:
            # 超长字符串不可能是正常数值字面量；避免对异常/混淆字符串反复执行
            # int()/float() 解析（IL 中 char 被错误拼成增长字符串时尤其昂贵）。
            return 0
        try:
            return int(v.strip() or "0", 0)
        except Exception:
            try:
                return float(v.strip() or "0")
            except Exception:
                return 0
    try:
        return int(v)
    except Exception:
        return 0


def _il_eq(a: Any, b: Any) -> bool:
    """IL ceq/beq/bne.un 的相等语义：引用类型按对象身份比较，值类型按数值。

    不能对引用和 null 退化到 _num(v)==0 的数值比较：否则任意非空对象都会与
    null/0 判等，lock-free 初始化循环（new object + CAS + 判空）会永远重试；
    两个不同对象只要内部数值字段相同也会误判相等。
    """
    if a is b:
        return True
    if a is None or b is None:
        other = b if a is None else a
        return other is None or (
            isinstance(other, (int, float)) and not isinstance(other, bool) and other == 0
        )
    if isinstance(a, str) or isinstance(b, str):
        return isinstance(a, str) and isinstance(b, str) and a == b
    if isinstance(a, _Box) or isinstance(b, _Box):
        if isinstance(a, _Box) and isinstance(b, _Box):
            return _il_eq(a.value, b.value)
        return False
    if isinstance(a, (int, float, bool)) and isinstance(b, (int, float, bool)):
        return _num(a) == _num(b)
    if isinstance(a, (_Obj, _Array, _Delegate, _Ref, set, dict, list, tuple)) or isinstance(
        b, (_Obj, _Array, _Delegate, _Ref, set, dict, list, tuple)
    ):
        return False
    try:
        return bool(a == b)
    except Exception:
        return False


def _sval(v: Any) -> str:
    if isinstance(v, str):
        return v
    if v is None:
        return ""
    if isinstance(v, _Obj):
        ext = v.ext if isinstance(v.ext, dict) else {}
        for k in ("text", "name", "value", "url", "ip", "filename", "fmt", "total", "message", "path"):
            x = ext.get(k)
            if isinstance(x, str):
                return x
        if "args" in ext and isinstance(ext["args"], (list, tuple)) and ext["args"]:
            return str(ext["args"][0])
        return v.type or ""
    if isinstance(v, _Array):
        return "".join(_sval(x) for x in v.items)
    if isinstance(v, _Box):
        return _sval(v.value)
    return str(v)


# ---------------------------------------------------------------------------
# 宿主：行为事件记录 + 外部调用/BCL/PInvoke 分发
# ---------------------------------------------------------------------------
class DotNetRuntime:
    def __init__(
        self,
        data: bytes,
        *,
        name: str = "sample.exe",
        max_seconds: float = 1.2,
        max_ops: int = 350_000,
        deterministic: bool = False,
    ) -> None:
        self.data = data
        self.entry_module = None
        self.call_stack: list[tuple[Any, int]] = []
        self.name = name
        self.budget = DotNetBudget(data, max_seconds=max_seconds, max_ops=max_ops)
        self.deterministic = bool(deterministic)
        self.events: list[dict[str, Any]] = []
        self._event_seen: set[tuple] = set()
        self.api_names: Counter = Counter()
        self._fast_counts: list[int] = [0, 0, 0, 0]
        self._fast_external_total = 0
        self.unmodeled: Counter = Counter()
        self.insns = 0
        self.api_calls = 0
        self.depth = 0
        self.start_time = time.process_time()
        self.stopped_reason = "dotnet_entry_returned"
        self.error = ""
        self._event_count = 0
        self._event_cap = 2500
        self.vfs: dict[str, bytes] = {}
        self.timers: list[_Obj] = []
        self.forms: list[_Obj] = []
        self.thread_sleep_events = 0
        self.fake_tick = 100000
        self._rng_state = 1234567
        self._last_error = 0
        # WinForms 事件循环控制
        self._in_ui_pump = False
        self._timer_ticks_left = 0
        self._keyboard_buf = bytearray(256)
        # 运行线程/并发任务调度（同步调度但延迟到主线程之后执行，避免后台 while 循环饿死主入口）
        self.pending_threads: list[tuple[Any, Any]] = []
        self._mutex_names: set[str] = set()
        self.in_thread = False
        self.insn_limit: int | None = None
        self._deadline: float | None = None
        # P/Invoke 句柄/错误码/虚拟内存
        self._handle_next = 0x1000
        self._last_error = 0
        self._reg_store: dict[str, dict[str, Any]] = {}
        # 预置常见真实系统注册表值（反沙箱/反虚拟机探针预期存在）
        self._reg_seed = {
            r"hkey_local_machine\software\microsoft\windows nt\currentversion": {
                "productname": "Windows 10 Pro", "currentversion": "6.3", "currentbuild": "19045",
                "currentbuildnumber": "19045", "editionid": "Professional", "installationtype": "Client",
                "registeredowner": "kyle", "systemroot": "C:\\WINDOWS",
            },
            r"hkey_local_machine\hardware\description\system\bios": {
                "systemmanufacturer": "Dell Inc.", "systemproductname": "OptiPlex 7090",
                "biosvendor": "Dell Inc.", "biosversion": "1.2.3", "biosreleasedate": "05/12/2022",
            },
            r"hkey_local_machine\system\currentcontrolset\control\systeminformation": {
                "systemmanufacturer": "Dell Inc.", "systemproductname": "OptiPlex 7090",
            },
            r"hkey_local_machine\software\microsoft\cryptography": {
                "machineguid": "a3f5c8e1-6b2d-4f7a-9c1e-8d4b2a6f7e90",
            },
            r"hkey_local_machine\system\currentcontrolset\control\idconfigdb\hardware profiles\0001": {
                "hwprofileguid": "{b7e4d2a1-3c6f-4a8b-9d5e-1f2a3b4c5d6e}",
            },
            r"hkey_local_machine\system\currentcontrolset\services\disk\enum": {
                "0": "SCSI\\DISK&VEN_NVME&PROD_SAMSUNG_MZVLQ512\\5&1A2B3C4D&0&000000",
                "count": "1", "nextinstance": "1",
            },
            r"hkey_local_machine\software\microsoft\windows\currentversion\run": {},
            r"hkey_current_user\software\microsoft\windows\currentversion\run": {},
            r"hkey_current_user\software\microsoft\windows\currentversion\explorer\shell folders": {
                "startup": "C:\\Users\\kyle\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
            },
            r"hkey_local_machine\system\currentcontrolset\control\session manager\environment": {
                "windir": "C:\\Windows", "comspec": "C:\\Windows\\System32\\cmd.exe",
                "processor_architecture": "AMD64", "os": "Windows_NT",
            },
        }
        self.notes: list[str] = []
        self._thread_pool: list[Any] = []
        self._handles: dict[int, dict[str, Any]] = {}
        self._reg_store: dict[str, dict[str, Any]] = {}
        # P/Invoke 假内存堆（仅用于少数需要写缓冲区的 API）
        self._mem_base = 0x10000000
        self._mem_next = self._mem_base
        self._mem: dict[int, bytearray] = {}
        self._alloc_sizes: dict[int, int] = {}

    # ---- 基础 ----
    def time_exceeded(self) -> bool:
        if self.deterministic:
            return False
        if self._deadline is not None:
            return time.process_time() > self._deadline
        return (time.process_time() - self.start_time) > self.budget.max_seconds

    def next_rand(self) -> int:
        self._rng_state = (self._rng_state * 1103515245 + 12345) & 0x7FFFFFFF
        return self._rng_state

    def emit(self, kind: str, api: str, detail: str = "", action: str = "", **extra: Any) -> dict[str, Any]:
        if self._event_count >= self._event_cap:
            return {}
        ev: dict[str, Any] = {
            "type": kind, "api": api, "action": action or kind, "detail": detail,
            "seq": self._event_count,
        }
        for k, v in extra.items():
            if v is not None:
                ev[k] = v
        # 去重完全相同的高频重复事件（保留第一次）
        key = (kind, api, str(extra.get("path") or extra.get("key") or extra.get("url") or extra.get("detail") or detail)[:180], action)
        if kind in ("sleep", "network", "process", "file", "registry", "service", "download", "module", "resolve", "memory", "crypto", "antidebug", "hook", "clipboard", "injection"):
            if key in self._event_seen and kind in ("sleep", "file", "registry", "download", "module", "resolve", "memory", "crypto", "antidebug", "hook", "clipboard", "injection"):
                # 同类同目标的事件保留计数由 api_names 负责，事件去重避免刷爆
                if kind not in ("file", "registry", "process") or action not in ("write", "set", "create", "copy", "delete"):
                    return ev
        if kind not in ("file", "process", "registry"):
            self._event_seen.add(key)
        self.events.append(ev)
        self._event_count += 1
        return ev

    def record_file_write(self, path: str, data: Any, api: str = "File.WriteAllBytes", extra: dict[str, Any] | None = None) -> None:
        if isinstance(data, str):
            raw = data.encode("utf-8", "replace")
        elif isinstance(data, (bytes, bytearray)):
            raw = bytes(data)
        elif isinstance(data, _Array):
            if isinstance(data.items, (bytes, bytearray)):
                raw = bytes(data.items[:16_000_000])
            else:
                raw = bytes(int(x or 0) & 0xFF for x in data.items[:16_000_000])
        else:
            raw = b""
        if path and not re.match(r"^[A-Za-z]:\\", path):
            path = "C:\\dreamav\\" + path.lstrip("\\/")
        if path:
            self.vfs[path.lower()] = raw[:4_000_000]
        starts_mz = raw[:2] == b"MZ"
        starts_pe = False
        if starts_mz and len(raw) > 0x40:
            try:
                e = struct.unpack_from("<I", raw, 0x3C)[0]
                starts_pe = e + 4 <= len(raw) and raw[e:e + 4] == b"PE\x00\x00"
            except Exception:
                starts_pe = False
        ev = {
            "type": "file", "api": api, "action": "write", "path": path,
            "detail": f"写入 {path}（{len(raw)}B）", "size": len(raw),
            "starts_mz": starts_mz, "starts_pe": starts_pe,
            "content": raw[:400].decode("latin1", "replace") if any(t in raw[:200].lower() for t in (b"[autorun]", b"command=")) else None,
        }
        if extra:
            ev.update(extra)
        if self._event_count < self._event_cap:
            ev["seq"] = self._event_count
            self.events.append(ev)
            self._event_count += 1

    def record_file_op(self, action: str, path: str, api: str = "", dst: str = "") -> None:
        detail = f"{action} {path}"
        if dst:
            detail += f" -> {dst}"
        self.emit("file", api or f"File.{action}", detail, action=action, path=path, dst=dst or None)

    def record_process(self, target: str, args: str = "", api: str = "CreateProcessA") -> None:
        target = str(target or "")
        args = str(args or "")
        detail = f"{target} {args}".strip()
        self.emit("string", api, detail, action="create_process", cmdline=args, file=target)
        self.emit("process", api, detail, action="create", app=target, cmdline=args)

    def record_registry(self, action: str, key: str, value: str = "", data: Any = "") -> None:
        if isinstance(data, (bytes, bytearray)):
            try:
                data_s = bytes(data).decode("utf-16le", "replace").strip("\x00")
                if not data_s or "\x00" in data_s:
                    data_s = bytes(data).decode("latin1", "replace")
            except Exception:
                data_s = repr(bytes(data)[:120])
        else:
            data_s = str(data if data is not None else "")
        detail = f"{key}"
        if value:
            detail += f"\\{value}"
        if data_s:
            detail += f" = {data_s[:160]}"
        self.emit("registry", "Registry" + (".SetValue" if action == "set" else ".CreateSubKey" if action == "create" else "." + action), detail,
                  action=action, key=key, value=value, data=data_s)

    # ---- P/Invoke 参数/内存/句柄辅助 ----
    def _new_handle(self, info: dict[str, Any] | None = None) -> int:
        h = self._handle_next
        self._handle_next += 4
        self._handles[h] = dict(info or {})
        return h

    def _read_mem_string(self, addr: int, max_len: int = 1024, *, unicode: bool | None = None) -> str:
        if not isinstance(addr, int) or addr == 0:
            return ""
        for base, buf in self._mem.items():
            if base <= addr < base + len(buf):
                off = addr - base
                chunk = bytes(buf[off:off + max_len * (2 if unicode else 1) + 2])
                if unicode is None:
                    unicode = len(chunk) >= 4 and chunk[1] == 0 and chunk[3] == 0
                if unicode:
                    end = 0
                    while end + 1 < len(chunk) and not (chunk[end] == 0 and chunk[end + 1] == 0):
                        end += 2
                    try:
                        return chunk[:end].decode("utf-16le", "replace")
                    except Exception:
                        return ""
                end = chunk.find(b"\x00")
                raw = chunk[:end] if end >= 0 else chunk
                try:
                    return raw.decode("utf-8", "replace")
                except Exception:
                    return raw.decode("latin1", "replace")
        return ""

    def _write_mem_bytes(self, addr: int, data: bytes) -> bool:
        if not isinstance(addr, int) or addr == 0:
            return False
        for base, buf in self._mem.items():
            if base <= addr < base + len(buf):
                off = addr - base
                n = min(len(data), len(buf) - off)
                if n > 0:
                    buf[off:off + n] = data[:n]
                return True
        # 追加一块
        self._mem[addr] = bytearray(data)
        self._mem_next = max(self._mem_next, addr + ((len(data) + 15) & ~15))
        return True

    def _write_mem_int(self, addr: int, value: int, size: int = 4) -> bool:
        try:
            v = int(value or 0)
        except Exception:
            v = 0
        return self._write_mem_bytes(addr, (v & ((1 << (size * 8)) - 1)).to_bytes(size, "little"))

    def _arg_int(self, a: Any) -> int:
        if isinstance(a, _Ref):
            try:
                return self._arg_int(a.get())
            except Exception:
                return 0
        if isinstance(a, bool):
            return 1 if a else 0
        if isinstance(a, (int, float)):
            return int(a)
        if isinstance(a, _Obj):
            if "handle" in a.ext:
                return int(a.ext["handle"] or 0)
            return int(a.ext.get("value", 0) or 0) if isinstance(a.ext.get("value", 0), (int, float)) else 0
        return 0

    def _arg_str(self, a: Any) -> str:
        if isinstance(a, str):
            return a
        if isinstance(a, _Ref):
            try:
                return self._arg_str(a.get())
            except Exception:
                return ""
        if isinstance(a, _Box):
            v = a.value
            if isinstance(v, str):
                return v
            if isinstance(v, int) and "Char" in (a.type or ""):
                return chr(v & 0xFFFF)
            return "" if v is None else str(v)
        if isinstance(a, _Obj):
            for k in ("text", "url", "uri", "path", "name", "filename", "value", "result"):
                v = a.ext.get(k)
                if isinstance(v, str) and v:
                    return v
            for k in ("buf", "text"):
                v = a.ext.get(k)
                if isinstance(v, str):
                    return v
            return ""
        if isinstance(a, _Array):
            if a.elem in ("System.Char", "System.UInt16"):
                return "".join(chr(int(x or 0) & 0xFFFF) for x in a.items if x).rstrip("\x00")
            raw = bytes(self._arg_int(x) & 0xFF for x in a.items)
            if len(raw) >= 4 and raw[1::2].count(0) > len(raw) // 4:
                try:
                    s = raw.decode("utf-16le", "replace")
                    if "\x00" in s:
                        s = s.split("\x00", 1)[0]
                    if s.strip():
                        return s
                except Exception:
                    pass
            return raw.split(b"\x00", 1)[0].decode("latin1", "replace")
        if isinstance(a, (bytes, bytearray)):
            raw = bytes(a)
            if len(raw) >= 4 and raw[1::2].count(0) > len(raw) // 4:
                return raw.decode("utf-16le", "replace").split("\x00", 1)[0]
            return raw.split(b"\x00", 1)[0].decode("latin1", "replace")
        if isinstance(a, int) and a:
            return self._read_mem_string(a)
        return "" if a is None else str(a)

    def _arg_bytes(self, a: Any, n: int | None = None) -> bytes:
        if isinstance(a, _Ref):
            try:
                return self._arg_bytes(a.get(), n)
            except Exception:
                return b""
        if isinstance(a, _Array):
            raw = bytes(self._arg_int(x) & 0xFF for x in a.items)
            return raw[:n] if n and n > 0 else raw
        if isinstance(a, (bytes, bytearray)):
            return bytes(a)[:n] if n and n > 0 else bytes(a)
        if isinstance(a, str):
            raw = a.encode("utf-8", "replace")
            return raw[:n] if n and n > 0 else raw
        if isinstance(a, _Obj):
            d = a.ext.get("data")
            if isinstance(d, (bytes, bytearray)):
                raw = bytes(d)
                return raw[:n] if n and n > 0 else raw
            s = self._arg_str(a)
            raw = s.encode("utf-8", "replace")
            return raw[:n] if n and n > 0 else raw
        if isinstance(a, int) and a:
            raw = b""
            for base, buf in self._mem.items():
                if base <= a < base + len(buf):
                    off = a - base
                    raw = bytes(buf[off:off + n] if n and n > 0 else buf[off:])
                    break
            return raw
        return b""

    def _write_out(self, ref: Any, value: Any) -> bool:
        """写入 out/ref 参数：支持 _Ref / 缓冲区 _Array / StringBuilder / 非托管内存地址。"""
        if ref is None:
            return False
        if isinstance(ref, _Ref):
            try:
                cur = ref.get()
            except Exception:
                cur = None
            if isinstance(cur, _Obj) and isinstance(value, _Obj):
                try:
                    cur.ext.update(value.ext)
                    if value.fields:
                        cur.fields.update(value.fields)
                    return True
                except Exception:
                    pass
            if isinstance(cur, _Obj) and not isinstance(value, (str, bytes, bytearray)):
                if isinstance(value, int):
                    cur.ext["value"] = value
                    cur.ext["hProcess"] = value
                    cur.ext["hThread"] = value
                    return True
            if isinstance(cur, _Obj) and isinstance(value, (str, bytes, bytearray)):
                return self._write_out(cur, value)
            if isinstance(cur, _Array) and not isinstance(value, _Array):
                return self._write_out(cur, value)
            try:
                ref.set(value)
                return True
            except Exception:
                return False
        if isinstance(ref, _Obj):
            if isinstance(value, (str, bytes, bytearray)):
                s = value.decode("latin1", "replace") if isinstance(value, (bytes, bytearray)) else value
                ref.ext["text"] = s.split("\x00", 1)[0]
                ref.ext["value"] = s
                return True
            ref.ext["value"] = value
            return True
        if isinstance(ref, _Array):
            items = ref.items
            if not items:
                return False
            if isinstance(value, str):
                if ref.elem in ("System.Char", "System.UInt16"):
                    for i, ch in enumerate(value):
                        if i < len(items):
                            items[i] = ord(ch)
                    if len(items) > len(value):
                        items[len(value)] = 0
                elif ref.elem in ("System.Byte", "System.SByte"):
                    raw = value.encode("utf-8", "replace")
                    for i, b in enumerate(raw):
                        if i < len(items):
                            items[i] = b
                    if len(items) > len(raw):
                        items[len(raw)] = 0
                else:
                    for i, ch in enumerate(value):
                        if i < len(items):
                            items[i] = ch
                    if len(items) > len(value):
                        items[len(value)] = "\x00"
                return True
            if isinstance(value, (bytes, bytearray)):
                for i, b in enumerate(value):
                    if i < len(items):
                        items[i] = (b - 256 if ref.elem == "System.SByte" and b >= 128 else b) if ref.elem in ("System.Byte", "System.SByte") else b
                return True
            if isinstance(value, int):
                if ref.elem in ("System.Byte", "System.SByte"):
                    n = min(4, len(items))
                    for i in range(n):
                        items[i] = (value >> (8 * i)) & 0xFF if ref.elem == "System.Byte" else (((value >> (8 * i)) & 0xFF) - 256 if ((value >> (8 * i)) & 0xFF) >= 128 else ((value >> (8 * i)) & 0xFF))
                elif ref.elem in ("System.Char", "System.UInt16", "System.Int16"):
                    if len(items) >= 1:
                        items[0] = value & 0xFFFF
                elif len(items) >= 1:
                    items[0] = value
                return True
            if isinstance(value, _Obj):
                if len(items) >= 1:
                    items[0] = value
                return True
            return False
        if isinstance(ref, int) and ref != 0:
            if isinstance(value, str):
                self._write_mem_bytes(ref, value.encode("utf-8", "replace") + b"\x00")
                return True
            if isinstance(value, (bytes, bytearray)):
                self._write_mem_bytes(ref, bytes(value))
                return True
            if isinstance(value, int):
                return self._write_mem_int(ref, value, 4)
        return False

    def _write_out_str(self, ref: Any, s: str, *, unicode: bool | None = None) -> None:
        if isinstance(ref, int) and ref:
            if unicode:
                self._write_mem_bytes(ref, s.encode("utf-16le", "replace") + b"\x00\x00")
            else:
                self._write_mem_bytes(ref, s.encode("utf-8", "replace") + b"\x00")
        elif isinstance(ref, _Obj) and isinstance(ref.ext, dict):
            ref.ext["text"] = s
        else:
            self._write_out(ref, s)

    # ---- P/Invoke 行为模型 ----
    def call_pinvoke(self, mod: CilModule, dll: str, entry: str, receiver: Any, args: list[Any], ret: str) -> Any:
        e = (entry or "").lower()
        a = args or []

        # 高频且极简的休眠桩前置：原实现位于长 if 链中段，Sleep 密集循环
        # （每轮上万次）每次都要顺序比较数百个 API 名，纯字符串比较就能耗掉数秒。
        if e in ("sleep", "sleepex"):
            ms = self._arg_int(a[0]) if a else 0
            if self.thread_sleep_events < 120:
                self.emit("sleep", "Sleep", f"{ms}ms", action="sleep", ms=ms)
                self.thread_sleep_events += 1
            return 0

        def default_ret() -> Any:
            t = (ret or "").replace("ref ", "")
            if not t or t == "System.Void":
                return None
            if t == "System.Boolean":
                return 1
            if t == "System.String":
                return ""
            if t.endswith("[]"):
                return _Array(t[:-2], [])
            if t in ("System.Single", "System.Double"):
                return 0.0
            return 1

        # ---- 反调试/反虚拟机：始终返回“干净真实机”结果 ----
        if e in ("isdebuggerpresent",):
            return 0
        if e in ("checkremotedebuggerpresent",):
            if len(a) >= 2:
                self._write_out(a[1], 0)
            return 1
        if e in ("ntqueryinformationprocess", "zwqueryinformationprocess"):
            # ProcessDebugPort(7)/ProcessDebugObjectHandle(0x1e)/ProcessDebugFlags(0x1f)
            if len(a) >= 3:
                cls = self._arg_int(a[1])
                if cls in (7, 0x1E):
                    self._write_out(a[2], 0)
                elif cls == 0x1F:
                    self._write_out(a[2], 1)
                else:
                    self._write_out(a[2], 0)
            if len(a) >= 5:
                self._write_out(a[4], 0)
            return 0
        if e in ("globalmemorystatusex",):
            if a:
                vals = {
                    "dwLength": 64, "dwMemoryLoad": 47,
                    "ullTotalPhys": 16 * 1024 ** 3, "ullAvailPhys": 9 * 1024 ** 3,
                    "ullTotalPageFile": 16 * 1024 ** 3, "ullAvailPageFile": 9 * 1024 ** 3,
                    "ullTotalVirtual": 140737488224256, "ullAvailVirtual": 140737488224256 - 9 * 1024 ** 3,
                    "ullAvailExtendedVirtual": 0,
                }
                target = a[0]
                if isinstance(target, _Ref):
                    cur = target.get()
                    if isinstance(cur, _Obj):
                        cur.ext.update(vals)
                        for k, v in vals.items():
                            cur.fields[k] = v
                    else:
                        obj = _Obj("MEMORYSTATUSEX", dict(vals))
                        for k, v in vals.items():
                            obj.fields[k] = v
                        target.set(obj)
                elif isinstance(target, _Obj):
                    target.ext.update(vals)
                    for k, v in vals.items():
                        target.fields[k] = v
                elif isinstance(target, int) and target:
                    raw = bytearray(64)
                    struct.pack_into("<I", raw, 0, 64)
                    struct.pack_into("<I", raw, 4, 47)
                    struct.pack_into("<Q", raw, 8, vals["ullTotalPhys"])
                    struct.pack_into("<Q", raw, 16, vals["ullAvailPhys"])
                    struct.pack_into("<Q", raw, 24, vals["ullTotalPageFile"])
                    struct.pack_into("<Q", raw, 32, vals["ullAvailPageFile"])
                    struct.pack_into("<Q", raw, 40, vals["ullTotalVirtual"])
                    struct.pack_into("<Q", raw, 48, vals["ullAvailVirtual"])
                    self._write_mem_bytes(target, bytes(raw))
            return 1
        if e in ("getsystemfirmwaretable",):
            return 0
        if e in ("getsysteminfo", "getnativesysteminfo"):
            if a:
                buf = self._arg_int(a[0]) if not isinstance(a[0], _Ref) else 0
                if buf:
                    raw = bytearray(48)
                    struct.pack_into("<H", raw, 0, 9)  # AMD64
                    struct.pack_into("<I", raw, 4, 4096)
                    struct.pack_into("<Q", raw, 8, 0x10000)
                    struct.pack_into("<Q", raw, 16, 0x7FFFFFFEFFFF)
                    struct.pack_into("<Q", raw, 24, 0xF)
                    struct.pack_into("<I", raw, 32, 8)
                    struct.pack_into("<I", raw, 36, 8664)
                    struct.pack_into("<I", raw, 40, 0x10000)
                    self._write_mem_bytes(buf, bytes(raw))
            return None
        if e in ("getversion",):
            return 0x0A000006
        if e in ("getversionexa", "getversionexw", "rtlgetversion"):
            if a:
                buf = self._arg_int(a[0]) if not isinstance(a[0], _Ref) else 0
                if buf:
                    raw = bytearray(284)
                    struct.pack_into("<I", raw, 0, 284)
                    struct.pack_into("<I", raw, 4, 10)
                    struct.pack_into("<I", raw, 8, 0)
                    struct.pack_into("<I", raw, 12, 19045)
                    struct.pack_into("<I", raw, 16, 2)
                    self._write_mem_bytes(buf, bytes(raw))
                elif isinstance(a[0], _Ref):
                    self._write_out(a[0], _Obj("OSVERSIONINFO", {"major": 10, "minor": 0, "build": 19045}))
            return 1
        if e in ("iswow64process", "iswow64process2"):
            if len(a) >= 2:
                self._write_out(a[1], 0)
            if len(a) >= 3:
                self._write_out(a[2], 0)
            return 1
        if e in ("verifyversioninfoa", "verifyversioninfow"):
            return 1
        if e in ("gettickcount",):
            return 12345678
        if e in ("gettickcount64",):
            return 123456789
        if e in ("queryperformancecounter",):
            if a:
                self._write_out(a[0], 987654321)
            return 1
        if e in ("queryperformancefrequency",):
            if a:
                self._write_out(a[0], 10000000)
            return 1
        if e in ("getsystemtimes", "getprocessmemoryinfo", "getprocessheaps", "getprocessaffinitymask"):
            if len(a) >= 3:
                for x in a[:3]:
                    self._write_out(x, 1)
            return 1
        if e in ("getcurrentprocessid",):
            return 4321
        if e in ("getcurrentthreadid",):
            return 1234
        if e in ("getcurrentprocess",):
            return 0xFFFFFFFFFFFFFFFF
        if e in ("getcurrentthread",):
            return 0xFFFFFFFFFFFFFFFE
        if e in ("getmodulehandlea", "getmodulehandlew", "getmodulehandle", "loadlibrarya", "loadlibraryw", "loadlibrary", "loadlibraryexa", "loadlibraryexw"):
            name = self._arg_str(a[0]) if a else ""
            if name.lower().endswith(".dll") and any(x in name.lower() for x in ("sbiedll", "dbghelp", "snxhk", "cmdvrt", "dir_watch", "pstorec", "vmcheck", "wpespy")):
                # 反沙箱探测的特定 DLL：模拟不存在，避免样本误判环境异常而退出
                if "dbghelp" not in name.lower():
                    return 0
            return self._new_handle({"module": name or self.name})
        if e in ("freelibrary",):
            return 1
        if e in ("getprocaddress",):
            name = self._arg_str(a[1]) if len(a) > 1 else ""
            if name:
                return self._new_handle({"proc": name})
            return 0
        if e in ("getmodulefilenamea", "getmodulefilenamew", "getmodulefilename"):
            p = "C:\\dreamav\\" + self.name
            if len(a) >= 2:
                self._write_out_str(a[1], p, unicode=("w" in e))
            if len(a) >= 3:
                self._write_out(a[2], len(p) if "w" not in e else len(p) * 2)
            return len(p)
        if e in ("getcommandlinea", "getcommandlinew"):
            return _Obj("System.String", {"text": f"\"C:\\dreamav\\{self.name}\""})
        if e in ("getenvironmentvariablea", "getenvironmentvariablew"):
            return 0
        if e in ("setenvironmentvariablea", "setenvironmentvariablew"):
            return 1
        if e in ("getcomputernamea", "getcomputernamew", "getcomputernameexa", "getcomputernameexw"):
            s = "DESKTOP-K7Q2M1"
            if len(a) >= 2:
                self._write_out_str(a[0], s, unicode=("w" in e))
                self._write_out(a[1], len(s) + 1)
            return 1
        if e in ("getusernamea", "getusernamew"):
            s = "kyle"
            if len(a) >= 2:
                self._write_out_str(a[0], s, unicode=("w" in e))
                self._write_out(a[1], len(s) + 1)
            return 1
        if e in ("getvolumeinformationa", "getvolumeinformationw"):
            if len(a) >= 4:
                self._write_out_str(a[3], "A1B2C3D4")
            if len(a) >= 5:
                self._write_out(a[4], 0x1234ABCD)
            return 1
        if e in ("getsystemdirectorya", "getsystemdirectoryw", "getwindowsdirectorya", "getwindowsdirectoryw"):
            s = "C:\\Windows\\System32" if "system" in e else "C:\\Windows"
            if a:
                self._write_out_str(a[0], s, unicode=("w" in e))
            return len(s)
        if e in ("gettemppatha", "gettemppathw"):
            s = "C:\\Users\\kyle\\AppData\\Local\\Temp\\"
            if len(a) >= 2:
                self._write_out_str(a[0], s, unicode=("w" in e))
                self._write_out(a[1], len(s) + 1)
            return len(s)
        if e in ("shgetfolderpatha", "shgetfolderpathw", "shgetknownfolderpath"):
            s = "C:\\Users\\kyle\\AppData\\Roaming"
            if e == "shgetknownfolderpath":
                return _Obj("System.String", {"text": s})
            if a:
                self._write_out_str(a[4] if len(a) > 4 else a[0], s, unicode=("w" in e))
            return 0
        if e in ("getlastinputinfo",):
            if a:
                self._write_out(a[0], _Obj("LASTINPUTINFO", {"dwTime": 12345000}))
            return 1
        if e in ("getsystemmetrics",):
            idx = self._arg_int(a[0]) if a else 0
            return {0: 1920, 1: 1080, 78: 1920, 79: 1080}.get(idx, 1920 if idx in (0, 78) else 1080 if idx in (1, 79) else 1)
        if e in ("enumdisplaysettingsa", "enumdisplaysettingsw"):
            if len(a) >= 2:
                self._write_out(a[1], _Obj("DEVMODE", {"dmPelsWidth": 1920, "dmPelsHeight": 1080, "dmBitsPerPel": 32, "dmDisplayFrequency": 60}))
            return 1
        if e in ("enumdisplaydevicesa", "enumdisplaydevicesw", "enumdisplaymonitors"):
            return 1
        if e in ("changewindowmessagefilter", "setwindowshookexa", "setwindowshookexw", "setwindowshookex"):
            return self._new_handle({"hook": True})
        if e in ("unhookwindowshookex", "callnexthookex"):
            return 0
        if e in ("getasynckeystate", "getkeystate"):
            return 0
        if e in ("getkeyboardstate",):
            if a:
                self._write_out(a[0], bytes(256))
            return 1
        if e in ("getkeyboardlayout", "getwindowthreadprocessid"):
            if len(a) >= 2:
                self._write_out(a[1], 4321)
            return 1234
        if e in ("mapvirtualkeya", "mapvirtualkeyw", "mapvirtualkey", "vkeytounicode", "tounicodeex", "tounicode"):
            return 0
        if e in ("sendinput", "mouse_event", "keybd_event", "setcursorpos"):
            return 1
        if e in ("findwindowa", "findwindoww", "findwindow", "findwindowexa", "findwindowexw", "findwindowex"):
            return 0
        if e in ("enumwindows", "enumchildwindows", "enumthreadwindows"):
            return 1
        if e in ("getforegroundwindow", "getdesktopwindow", "getshellwindow", "getactivewindow", "getfocus"):
            return 0x2000
        if e in ("getwindowtexta", "getwindowtextw", "getwindowtext", "getclassnamea", "getclassnamew", "getclassname"):
            if len(a) >= 2:
                self._write_out_str(a[1], "Desktop" if "class" in e else "Program Manager", unicode=("w" in e))
            return len("Desktop")
        if e in ("getwindowtextlengtha", "getwindowtextlengthw", "getwindowtextlength"):
            return 8
        if e in ("iswindowvisible", "iswindow", "enablewindow", "setforegroundwindow", "bringwindowtotop", "showwindow", "setwindowpos", "movewindow", "sendmessagea", "sendmessagew", "sendmessage", "postmessagea", "postmessagew", "postmessage"):
            if e in ("sendmessagea", "sendmessagew", "sendmessage", "postmessagea", "postmessagew", "postmessage"):
                return 0
            return 1
        if e in ("getwindowrect", "getclientrect", "getcursorpos", "getcursorinfo"):
            if a:
                self._write_out(a[-1], _Obj("RECT", {"left": 0, "top": 0, "right": 1920, "bottom": 1080}))
            return 1
        if e in ("getwindowlonga", "getwindowlongw", "getwindowlong", "setwindowlonga", "setwindowlongw", "setwindowlong"):
            return 0
        if e in ("showcursor", "setwindowdisplayaffinity", "setlayeredwindowattributes", "setwindowrgn", "attachthreadinput", "copyicon", "destroyicon", "deleteobject", "selectobject", "createdc", "createcompatibledc", "deletedc", "bitblt", "createrectrgn", "combinergn", "stepit", "geticoninfo", "getwindowplacement"):
            return 1
        if e in ("playsounda", "playsoundw", "playsound", "mcisendstringa", "mcisendstringw", "waveoutopen", "waveoutwrite", "waveoutprepareheader", "waveoutunprepareheader", "waveoutclose", "waveingetnumdevs", "waveingetdevcaps"):
            return 0
        if e in ("setcursor",):
            return 0x3000
        if e in ("addclipboardformatlistener", "setparent", "swapmousebutton", "systemparametersinfoa", "systemparametersinfow", "systemparametersinfo"):
            return 1
        # ---- 进程/注入相关 ----
        if e in ("openprocess",):
            return self._new_handle({"pid": self._arg_int(a[2]) if len(a) > 2 else 0, "proc": True})
        if e in ("openprocessToken", "openthread"):
            return self._new_handle({"thread": True})
        if e in ("closeprocess", "closehandle"):
            h = self._arg_int(a[0]) if a else 0
            info = self._handles.pop(h, None)
            if isinstance(info, dict):
                path = info.get("path")
                if path and info.get("write") and info.get("pending") is not None:
                    self.record_file_write(path, bytes(info.get("pending") or b""), info.get("api") or "WriteFile")
            return 1
        if e in ("resumethread", "suspendthread", "setthreadexecutionstate", "waitforsingleobject", "waitformultipleobjects", "getexitcodeprocess", "terminateprocess", "getthreadcontext", "setthreadcontext"):
            return 0 if e.startswith("wait") else 1
        if e in ("writeprocessmemory",):
            self.api_names["WriteProcessMemory"] += 1
            self.emit("injection", "WriteProcessMemory", f"写入远程进程内存 {self._arg_int(a[3]) if len(a) > 3 else 0}B", action="write_remote")
            if len(a) >= 5:
                self._write_out(a[4], self._arg_int(a[3]) if len(a) > 3 else 0)
            return 1
        if e in ("readprocessmemory",):
            if len(a) >= 5:
                self._write_out(a[4], 0)
            return 1
        if e in ("createremotethread", "createremotethreadex", "rtlcreatere motethread"):
            self.api_names["CreateRemoteThread"] += 1
            self.emit("injection", "CreateRemoteThread", "创建远程线程/注入", action="inject")
            return self._new_handle({"thread": True})
        if e in ("virtualallocex", "virtualprotectex", "ntunmapviewofsection", "zwunmapviewofsection", "queueuserapc", "setwindowshookex"):
            return self._new_handle({"mem": True}) if "alloc" in e else 1
        if e in ("virtualalloc", "virtualallocex2", "virtualalloc2"):
            n = self._arg_int(a[1]) if len(a) > 1 else 0x1000
            size = max(0x1000, min(n or 0x1000, 1 << 20))
            addr = self._mem_next
            self._mem[addr] = bytearray(size)
            self._alloc_sizes[addr] = size
            self._mem_next += (size + 15) & ~15
            return addr
        if e in ("virtualprotect", "virtualfree", "virtualflushcache", "flushinstructioncache"):
            return 1
        if e in ("getprocessimagefilenamea", "getprocessimagefilenamew", "queryfullprocessimagenamea", "queryfullprocessimagenamew", "queryfullprocessimagename"):
            if len(a) >= 2:
                self._write_out_str(a[1], "C:\\Windows\\System32\\" + self.name, unicode=("w" in e and not e.endswith("namea")))
            if len(a) >= 3:
                self._write_out(a[2], 260)
            return 1
        if e in ("getmodulenamea", "getmodulenamew", "getmodulename"):
            if len(a) >= 3:
                self._write_out_str(a[2], self.name, unicode=("w" in e))
            return len(self.name)
        if e in ("enumprocesses",):
            if len(a) >= 2:
                arr = a[1]
                if isinstance(arr, _Array) and len(arr.items) >= 2:
                    arr.items[0] = 4321
                    arr.items[1] = 4
            if len(a) >= 3:
                self._write_out(a[2], 8)
            return 1
        if e in ("enumprocessmodules",):
            return 1
        if e in ("getprocessmemoryinfo", "getprocessimagefilename", "isprocesscriticals"):
            return 1
        # ---- 文件 API ----
        if e in ("createfilea", "createfilew", "createfile2", "createfile"):
            path = self._arg_str(a[0])
            access = self._arg_int(a[1]) if len(a) > 1 else 0
            disp = self._arg_int(a[4]) if len(a) > 4 else 0
            write = bool(access & 0x40000000) or bool(access & 0x10000000) or disp in (1, 2, 4, 5)
            if path and write:
                self.record_file_op("create", path, "CreateFile" + ("W" if "w" in e else "A") if e != "createfile" else "CreateFile")
            elif path:
                self.record_file_op("open", path, "CreateFile" + ("W" if "w" in e else "A") if e != "createfile" else "CreateFile")
            # 串口/设备名不视为失败
            h = self._new_handle({"path": path, "write": write, "pending": bytearray(), "api": "WriteFile"})
            return h
        if e in ("writefile",):
            h = self._arg_int(a[0]) if a else 0
            info = self._handles.get(h, {})
            n = self._arg_int(a[2]) if len(a) > 2 else 0
            raw = self._arg_bytes(a[1], n)
            if info.get("path"):
                self.record_file_write(info["path"], raw, "WriteFile")
            else:
                self.record_file_op("write", f"C:\\dreamav\\handle_{h:x}.bin", "WriteFile")
            if len(a) >= 4:
                self._write_out(a[3], len(raw))
            return 1
        if e in ("readfile",):
            h = self._arg_int(a[0]) if a else 0
            info = self._handles.get(h, {})
            n = self._arg_int(a[2]) if len(a) > 2 else 0
            path = info.get("path", "")
            data = self.vfs.get(path.lower(), b"") if path else b""
            buf = a[1] if len(a) > 1 else None
            if isinstance(buf, _Array):
                for i in range(min(n, len(buf.items))):
                    buf.items[i] = data[i] if i < len(data) else 0
            elif isinstance(buf, int) and buf:
                self._write_mem_bytes(buf, (data or b"\x00" * min(n, 256))[:max(n, 1)])
            elif isinstance(buf, _Ref):
                try:
                    cur = buf.get()
                    if isinstance(cur, _Array):
                        for i in range(min(n, len(cur.items))):
                            cur.items[i] = data[i] if i < len(data) else 0
                except Exception:
                    pass
            if len(a) >= 4:
                self._write_out(a[3], min(n, len(data)))
            return 1
        if e in ("setfilepointer", "setfilepointerex"):
            return 0
        if e in ("getfileattributesa", "getfileattributesw", "getfileattributes", "getfileattributesexa", "getfileattributesexw"):
            return 0x80 if e.endswith("getfileattributesexa") or e.endswith("getfileattributesexw") else 0x20
        if e in ("setfileattributesa", "setfileattributesw", "setfileattributes"):
            return 1
        if e in ("deletefilea", "deletefilew", "deletefile"):
            p = self._arg_str(a[0])
            if p:
                self.vfs.pop(p.lower(), None)
                self.record_file_op("delete", p, "DeleteFile")
            return 1
        if e in ("copyfilea", "copyfilew", "copyfile", "copyfileexa", "copyfileexw"):
            src, dst = self._arg_str(a[0]), self._arg_str(a[1])
            if src and dst:
                self.record_file_op("copy", src, "CopyFile", dst=dst)
                raw = self.vfs.get(src.lower())
                if raw is not None:
                    self.record_file_write(dst, raw, "CopyFile")
            return 1
        if e in ("movefilea", "movefilew", "movefile", "movefileexa", "movefileexw"):
            src, dst = self._arg_str(a[0]), self._arg_str(a[1])
            if src and dst:
                self.vfs[dst.lower()] = self.vfs.pop(src.lower(), b"")
                self.record_file_op("move", src, "MoveFile", dst=dst)
            return 1
        if e in ("createdirectorya", "createdirectoryw", "createdirectory"):
            p = self._arg_str(a[0])
            if p:
                self.record_file_op("mkdir", p, "CreateDirectory")
            return 1
        if e in ("removedirectorya", "removedirectoryw", "removedirectory"):
            p = self._arg_str(a[0])
            if p:
                self.record_file_op("rmdir", p, "RemoveDirectory")
            return 1
        if e in ("getfilesize", "getfilesizeex"):
            return 1024
        if e in ("getfiletime", "setfiletime"):
            return 1
        if e in ("findfirstfilea", "findfirstfilew", "findfirstfile", "findfirstfileexa", "findfirstfileexw"):
            return 0xFFFFFFFFFFFFFFFF  # INVALID_HANDLE_VALUE：目录为空
        if e in ("findnextfilea", "findnextfilew", "findnextfile"):
            return 0
        if e in ("findclose",):
            return 1
        # ---- 注册表 API ----
        if e in ("regopenkeya", "regopenkeyw", "regopenkeyexa", "regopenkeyexw", "regopenkeyex"):
            # 不存在的键：防止样本因发现虚拟化/沙箱注册表项而中止
            return 2
        if e in ("regcreatekeya", "regcreatekeyw", "regcreatekeyexa", "regcreatekeyexw", "regcreatekeyex"):
            key = self._arg_str(a[0]) if len(a) > 1 else "HKEY_CURRENT_USER"
            sub = self._arg_str(a[1]) if len(a) > 1 else ""
            full = key + "\\" + sub if sub else key
            h = self._new_handle({"reg": full})
            self._reg_store.setdefault(full.lower(), {})
            if e.startswith("regcreatekeyex"):
                if len(a) > 7:
                    self._write_out(a[7], h)
            elif len(a) > 2:
                self._write_out(a[2], h)
            self.record_registry("create", full)
            return 0
        if e in ("regsetvaluea", "regsetvaluew", "regsetvalueexa", "regsetvalueexw", "regsetvalueex"):
            h = self._arg_int(a[0])
            full = self._handles.get(h, {}).get("reg", "HKEY_CURRENT_USER\\")
            val = self._arg_str(a[1]) if len(a) > 1 else ""
            data_arg = a[4] if len(a) > 4 else None
            raw = self._arg_bytes(data_arg, self._arg_int(a[5]) if len(a) > 5 else None) if data_arg is not None else None
            if data_arg is not None and isinstance(data_arg, (str,)):
                data_s = data_arg
            elif raw is not None and len(raw) <= 512:
                try:
                    data_s = raw.decode("utf-16le").rstrip("\x00") if raw[1::2].count(0) > len(raw) // 4 else raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
                except Exception:
                    data_s = raw.decode("latin1", "replace")
            else:
                data_s = ""
            self._reg_store.setdefault(full.lower(), {})[val.lower()] = data_s
            self.record_registry("set", full, val, data_s)
            return 0
        if e in ("regqueryvaluea", "regqueryvaluew", "regqueryvalueexa", "regqueryvalueexw", "regqueryvalueex"):
            return 2
        if e in ("regdeletekeya", "regdeletekeyw", "regdeletekeyexa", "regdeletekeyexw", "regdeletevaluea", "regdeletevaluew", "regdeletevalue"):
            h = self._arg_int(a[0])
            full = self._handles.get(h, {}).get("reg", "HKEY_CURRENT_USER\\")
            if "value" in e:
                self.record_registry("delete", full, self._arg_str(a[1]) if len(a) > 1 else "")
            else:
                self.record_registry("delete", full + "\\" + self._arg_str(a[1]) if len(a) > 1 else full)
            return 0
        if e in ("regclosekey", "regflushkey"):
            self._handles.pop(self._arg_int(a[0]), None)
            return 0
        # ---- 网络 API ----
        if e in ("urldownloadtofilea", "urldownloadtofilew", "urldownloadtofile"):
            url, path = self._arg_str(a[1]) if len(a) > 1 else "", self._arg_str(a[2]) if len(a) > 2 else ""
            self.api_names["URLDownloadToFile"] += 1
            self.emit("download", "URLDownloadToFile", f"{url} -> {path}", action="download", url=url, path=path, dest=path)
            self.emit("network", "URLDownloadToFile", url, action="download", url=url)
            if path:
                self.record_file_write(path, b"MZ" + b"\x00" * 64, "URLDownloadToFile")
            return 0
        if e.startswith(("internetopen", "internetconnect", "internetreadfile", "internetwritefile", "httpopenrequest", "httpsendrequest", "internetquerydataavailable")):
            if "openurl" in e or "open" == e.replace("internet", "") or "connect" in e:
                url = self._arg_str(a[1]) if len(a) > 1 else ""
                if e in ("internetopenurlw", "internetopenurla", "internetopenurl"):
                    self.api_names["InternetOpenUrl"] += 1
                    self.emit("network", "InternetOpenUrl" + ("W" if "w" in e else "A" if "a" in e else ""), url, action="connect", url=url)
            if "readfile" in e:
                return 0
            return self._new_handle({"net": True, "url": self._arg_str(a[1]) if len(a) > 1 else ""})
        if e.startswith(("winhttp",)):
            if "connect" in e or "openrequest" in e:
                host = self._arg_str(a[1]) if len(a) > 1 else ""
                self.api_names["WinHttpConnect"] += 1
                self.emit("network", "WinHttpConnect", host, action="connect", host=host)
            if "receive" in e or "query" in e:
                return 1
            return self._new_handle({"net": True})
        if e.startswith("wsastartup"):
            return 0
        if e in ("socket", "wsasocketa", "wsasocketw", "wsasocket"):
            return self._new_handle({"socket": True})
        if e in ("connect", "wsaconnect", "wsaConnect"):
            # sockaddr_in 解析：family(2) port(2 big) addr(4)
            addr = "203.0.113.10"
            port = 0
            if len(a) > 1:
                raw = self._arg_bytes(a[1], 8)
                if len(raw) >= 8:
                    port = (raw[2] << 8) | raw[3]
                    addr = ".".join(str(b) for b in raw[4:8])
                elif isinstance(a[1], _Obj):
                    addr = str(a[1].ext.get("host", addr))
                    port = int(a[1].ext.get("port", 0) or 0)
            self.api_names["connect"] += 1
            self.emit("network", "connect", f"{addr}:{port}", action="connect", host=addr, port=port, ip=addr)
            return 0
        if e in ("send", "wsasend", "sendto", "wsasendto"):
            h = self._arg_int(a[0]) if a else 0
            raw = self._arg_bytes(a[1], self._arg_int(a[2]) if len(a) > 2 else None) if len(a) > 1 else b""
            self.api_names["send"] += 1
            self.emit("network", "send", f"发送 {len(raw)}B: {raw[:60]!r}", action="send", size=len(raw))
            if len(a) >= 4:
                self._write_out(a[3], len(raw))
            return len(raw)
        if e in ("recv", "wsarecv", "recvfrom", "wsarecvfrom"):
            return 0
        if e in ("gethostbyname", "getaddrinfo"):
            host = self._arg_str(a[0]) if a else ""
            self.api_names["getaddrinfo"] += 1
            self.emit("network", "getaddrinfo", host, action="dns", host=host)
            return 0 if e == "getaddrinfo" else self._new_handle({"host": host})
        if e in ("closesocket", "shutdown"):
            return 0
        if e in ("ntcreatefile",):
            return 0
        # ---- 进程执行 ----
        if e in ("winexec",):
            cmd = self._arg_str(a[0]) if a else ""
            self.record_process(cmd, "", "WinExec")
            return 32
        if e in ("shellexecutea", "shellexecutew", "shellexecute", "shellexecuteexa", "shellexecuteexw"):
            verb = self._arg_str(a[1]) if len(a) > 1 else ""
            file = self._arg_str(a[2]) if len(a) > 2 else ""
            params = self._arg_str(a[3]) if len(a) > 3 else ""
            self.record_process(file or verb, params, "ShellExecuteEx" if "ex" in e else "ShellExecute")
            return 42 if "ex" not in e else 1
        if e in ("createprocessa", "createprocessw", "createprocess", "createprocessasuserA", "createprocessasuserw"):
            app = self._arg_str(a[0]) if len(a) > 0 else ""
            cmd = self._arg_str(a[1]) if len(a) > 1 else app
            self.record_process(app or cmd, cmd, "CreateProcess")
            if len(a) >= 10:
                self._write_out(a[9], self._new_handle({"proc": True}))
            return 1
        if e in ("exitprocess", "rtlexituserprocess", "fatalexit", "terminateprocess"):
            raise _StopExec("dotnet_exit_process")
        if e in ("sleep", "sleepex"):
            ms = self._arg_int(a[0]) if a else 0
            if self.thread_sleep_events < 120:
                self.emit("sleep", "Sleep", f"{ms}ms", action="sleep", ms=ms)
                self.thread_sleep_events += 1
            return 0
        # ---- 加密 API ----
        if e.startswith(("cryptacquirecontext", "cryptreleasecontext", "cryptcreatehash", "crypthashdata", "cryptgethashparam", "cryptderivekey", "cryptdestroykey", "cryptdestroyhash", "cryptsetkeyparam", "cryptgenkey", "cryptimportkey")):
            return 1
        if e in ("cryptgenrandom",):
            if len(a) >= 3:
                n = self._arg_int(a[1])
                self._write_mem_bytes(self._arg_int(a[2]) if not isinstance(a[2], _Array) else 0, bytes((self.next_rand() & 0xFF) for _ in range(min(n, 256))))
                if isinstance(a[2], _Array):
                    for i in range(min(n, len(a[2].items))):
                        a[2].items[i] = self.next_rand() & 0xFF
            return 0
        if e in ("cryptencrypt", "cryptdecrypt"):
            is_enc = e == "cryptencrypt"
            self.api_names["CryptEncrypt" if is_enc else "CryptDecrypt"] += 1
            self.emit("crypto", "CryptEncrypt" if is_enc else "CryptDecrypt", "P/Invoke " + ("encrypt" if is_enc else "decrypt"), action="encrypt" if is_enc else "decrypt")
            if len(a) >= 7:
                self._write_out(a[6], self._arg_int(a[5]) if len(a) > 5 else 16)
            return 1
        if e in ("cryptunprotectdata",):
            # 浏览器密码解密等：不给出真实数据，但记录行为
            if len(a) >= 6:
                self._write_out(a[5], _Obj("DATA_BLOB", {"cbData": 0}))
            return 1
        if e in ("bcryptopenalgorithmprovider",):
            if len(a) >= 2:
                self._write_out(a[0], self._new_handle({"bcrypt_alg": True}))
            return 0
        if e in ("bcryptgeneratesymmetrickey", "bcryptimportkey"):
            if len(a) >= 4:
                self._write_out(a[3 if e == "bcryptgeneratesymmetrickey" else len(a) - 1], self._new_handle({"bcrypt_key": True}))
            return 0
        if e in ("bcryptencrypt", "bcryptdecrypt"):
            is_enc = e == "bcryptencrypt"
            self.api_names["BCryptEncrypt" if is_enc else "BCryptDecrypt"] += 1
            self.emit("crypto", "BCryptEncrypt" if is_enc else "BCryptDecrypt", "BCrypt " + ("encrypt" if is_enc else "decrypt"), action="encrypt" if is_enc else "decrypt")
            return 0
        if e.startswith("bcrypt"):
            return 0
        # ---- 资源/内存/杂项 ----
        if e in ("findresourcea", "findresourcew", "findresourceexa", "findresourceexw", "findresource", "findresourceex", "loadresource", "lockresource", "sizeofresource", "sizeoftresource"):
            if e.startswith("sizeofresource"):
                return 4096
            if e.startswith("lockresource"):
                return 0
            return 0x5000
        if e in ("lstrlena", "lstrlenw", "lstrlen"):
            s = self._arg_str(a[0]) if a else ""
            return len(s)
        if e in ("lstrcpya", "lstrcpyw", "lstrcpynA", "lstrcpynw", "strcpy", "strcpyw"):
            s = self._arg_str(a[1]) if len(a) > 1 else ""
            if len(a) >= 1:
                self._write_out_str(a[0], s, unicode=("w" in e and "a" not in e))
            return 1
        if e in ("lstrcata", "lstrcatw", "lstrcat"):
            s = self._arg_str(a[0]) + (self._arg_str(a[1]) if len(a) > 1 else "")
            self._write_out_str(a[0], s, unicode=("w" in e))
            return 1
        if e in ("rtlmovememory", "memcpy", "memmove", "copymemory"):
            src = a[1] if len(a) > 1 else None
            dst = a[0] if a else None
            n = self._arg_int(a[2]) if len(a) > 2 else 0
            raw = self._arg_bytes(src, n)
            if isinstance(dst, int):
                self._write_mem_bytes(dst, raw)
            elif isinstance(dst, _Array):
                self._write_out(dst, raw)
            return dst
        if e in ("rtlzeromemory", "memset", "zeromemory"):
            dst = a[0] if a else None
            n = self._arg_int(a[2] if e == "memset" else a[1]) if len(a) > 1 else 0
            if isinstance(dst, int):
                self._write_mem_bytes(dst, bytes(min(n, 1 << 20)))
            elif isinstance(dst, _Array):
                self._write_out(dst, bytes(min(n, len(dst.items))))
            return dst
        if e in ("multibytetowidechar",):
            s = self._arg_str(a[2]) if len(a) > 2 else ""
            self._write_mem_bytes(self._arg_int(a[4]) if len(a) > 4 else 0, s.encode("utf-16le") + b"\x00\x00")
            return len(s)
        if e in ("widechartomultibyte",):
            s = self._arg_str(a[2]) if len(a) > 2 else ""
            raw = s.encode("utf-8", "replace") + b"\x00"
            self._write_mem_bytes(self._arg_int(a[4]) if len(a) > 4 else 0, raw)
            return len(raw)
        if e in ("getlasterror", "getlastwin32error"):
            return self._last_error
        if e in ("setlasterror",):
            self._last_error = self._arg_int(a[0]) if a else 0
            return 0
        if e in ("createdirectoryexa", "createdirectoryexw", "createdirectoryex"):
            return 1
        if e in ("getlogicaldrives", "getdrivetypea", "getdrivetypew", "getdrivetype", "getdiskfreespacea", "getdiskfreespacew", "getdiskfreespaceexa", "getdiskfreespaceexw"):
            if e == "getlogicaldrives":
                return 4
            if "drivetype" in e:
                return 3
            if len(a) >= 4:
                self._write_out(a[3], 100 * 1024 ** 3)
            return 1
        if e in ("getcpinfo", "getacp", "getoemcp", "getuserdefaultlcid", "getsystemdefaultlcid", "getthreadlocale"):
            return 0x409 if "lcid" in e or "locale" in e else 0
        if e in ("getlocaleinfoa", "getlocaleinfow", "getlocaleinfoex"):
            return 0
        if e in ("getuserdefaultlangid", "getsystemdefaultlangid", "getuserdefaultuilanguage"):
            return 0x409
        if e in ("getnativemodulehandle", "getmodulehandleexa", "getmodulehandleexw"):
            return self._new_handle({"module": "self"})
        if e in ("setprocessdpiaware", "setprocessdpiAwareness", "setprocessdpiAwarenesscontext"):
            return 1
        if e in ("deviceiocontrol", "nddecreateconversation", "openmutexa", "openmutexw", "openmutex", "openeventa", "openeventw", "openevent", "opensemaphorea", "opensemaphorew"):
            return 0
        if e in ("createmutexa", "createmutexw", "createmutexexa", "createmutexexw"):
            self._last_error = 0
            return self._new_handle({"mutex": True, "name": self._arg_str(a[2]) if len(a) > 2 else ""})
        if e in ("createeventa", "createeventw", "createeventexa", "createeventexw", "createsemaphorea", "createsemaphorew"):
            return self._new_handle({"event": True})
        if e in ("getprocessheap",):
            return 0x6000
        if e in ("heapalloc",):
            return self._marshal_method(mod, "AllocHGlobal", [self._arg_int(a[2]) if len(a) > 2 else 256])
        if e in ("heapfree", "localfree", "globalfree", "freeresource", "destroywindow", "releaseDC"):
            return 1
        if e in ("globalalloc", "localalloc"):
            return self._marshal_method(mod, "AllocHGlobal", [self._arg_int(a[1]) if len(a) > 1 else 256])
        if e in ("getdc", "getwindowdc", "createdesktopa", "createdesktopw", "opendesktopa", "opendesktopw"):
            return 0x7000
        if e in ("openclipboard", "emptyclipboard", "closeclipboard", "flushclipboard"):
            return 1
        if e in ("setclipboarddata",):
            raw = self._arg_bytes(a[1]) if len(a) > 1 else b""
            self.api_names["SetClipboardData"] += 1
            self.emit("clipboard", "SetClipboardData", f"写入剪贴板 {len(raw)}B", action="write", size=len(raw))
            return 0x8000
        if e in ("getclipboarddata",):
            return 0x8000
        if e in ("isclipboardformatavailable",):
            return 0
        if e in ("encryptfilea", "encryptfilew", "decryptfilea", "decryptfilew"):
            s = self._arg_str(a[0]) if a else ""
            self.emit("crypto", "EncryptFile" if e.startswith("encrypt") else "DecryptFile", s, action="encrypt" if e.startswith("encrypt") else "decrypt", path=s)
            return 1
        if e in ("getforegroundwindow",):
            return 0x2000
        if e in ("getsystemmetrics",):
            return 1920
        if e in ("getfiletype",):
            return 1
        if e in ("getstdhandle",):
            return 0x9000
        if e in ("setconsolemode", "getconsolemode", "getconsolewindow"):
            if e == "getconsolewindow":
                return 0x9000
            return 1
        if e in ("allocconsole", "attachconsole", "freeconsole", "setconsoletitlea", "setconsoletitlew"):
            return 1
        if e in ("getstartupinfoa", "getstartupinfow"):
            if a:
                self._write_out(a[0], _Obj("STARTUPINFO", {}))
            return None
        if e in ("getcurrentdirectorya", "getcurrentdirectoryw"):
            p = "C:\\dreamav"
            if len(a) >= 2:
                self._write_out_str(a[1], p, unicode=("w" in e))
            return len(p)
        if e in ("setcurrentdirectorya", "setcurrentdirectoryw"):
            return 1
        if e in ("pathtofileapi"):
            return 0
        if e in ("findfirstvolumea", "findfirstvolumew"):
            return 0xFFFFFFFFFFFFFFFF
        if e in ("getwindowssystemdirectory",):
            return 1
        if e in ("checktokenmembership",):
            if len(a) >= 3:
                self._write_out(a[2], 1)
            return 1
        if e in ("isuseranadmin",):
            return 0
        if e in ("shgetspecialfolderpatha", "shgetspecialfolderpathw"):
            s = "C:\\Users\\kyle\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
            self._write_out_str(a[1] if len(a) > 1 else None, s, unicode=("w" in e))
            return 1
        if e in ("getcomputerdescription",):
            return 1
        if e in ("createwindowexa", "createwindowexw", "createwindowa", "createwindoww", "registerclassexa", "registerclassw"):
            return 0xA000
        if e in ("setwindowshookexa", "setwindowshookexw"):
            return self._new_handle({"hook": True})
        if e in ("getmessagea", "getmessagew", "peekmessagea", "peekmessagew"):
            return 0
        if e in ("dispatchmessagea", "dispatchmessagew", "translatemessage", "defwindowproc"):
            return 0
        if e in ("getprocessid", "getthreadid"):
            return 4321
        if e in ("ntqueryvirtualmemory",):
            return 0
        if e in ("ntopentoken", "opentoken", "openthreadtoken", "duplicatetoken", "duplicatetokenex"):
            if len(a) >= 1:
                # 常见最后参数为 out handle
                self._write_out(a[-1], 0xB000)
            return 0 if e.startswith("nt") else 1
        if e in ("adjusttokenprivileges", "lookupprivilegevaluea", "lookupprivilegevaluew", "lookupprivilegenamea", "lookupprivilegenamew"):
            return 1
        if e in ("ntqueryobject", "zwqueryobject"):
            return 0
        if e in ("getfileversioninfoa", "getfileversioninfow", "getfileversioninfosizea", "getfileversioninfosizew", "verqueryvaluea", "verqueryvaluew"):
            return 0
        if e in ("createtoolhelp32snapshot",):
            return self._new_handle({"snap": True})
        if e in ("process32first", "process32firstw", "process32next", "process32nextw", "module32first", "module32firstw", "module32next", "module32nextw", "thread32first", "thread32next"):
            return 0
        if e in ("ntqueryinformationfile",):
            return 0
        if e in ("ntreadfile",):
            return 0
        if e in ("ntwritefile",):
            return 0
        if e in ("ntcreatefile",):
            return 0
        if e in ("getphysicalmemory",):
            return 1
        if e in ("kx", "ntsetinformationprocess"):
            return 0
        if e in ("setthreadpriority", "setpriorityclass", "setprocesspriorityboost", "getpriorityclass"):
            return 1 if "get" not in e else 0x20
        if e in ("getprocesses",):
            return 1
        if e in ("getcurrentprocessor", "getprocessortype"):
            return 0
        if e in ("getsystemfirmware",):
            return 0
        if e in ("isserver", "iswindow", "isiconic"):
            return 0
        # 未知 P/Invoke：不制造额外行为事件，返回“成功/非空”默认值
        return default_ret()

    # ---- 外部构造 ----
    def construct_external(self, mod: CilModule, tname: str, args: list[Any]) -> Any:
        t = tname
        # 高频构造目标前置：字符串解码/混淆循环每轮都会 new StringBuilder、
        # new string(char[]) 与 Func 委托；避免每次走完数十条类型判断。
        if t == "System.Text.StringBuilder":
            s = str(args[0]) if args and isinstance(args[0], str) else ""
            return _Obj(t, {"text": s})
        if t in ("System.IntPtr", "System.UIntPtr"):
            # IntPtr 是值类型，必须表现为整数指针：混淆器常用于 new IntPtr(handle)
            # 后调用 Marshal.ReadIntPtr/ReadInt32；保留 _Obj 会让 int() 转换抛
            # TypeError 并中断类型初始化器，导致后续委托/静态字段全部未初始化。
            a = args[0] if args else 0
            if isinstance(a, _Obj):
                a = a.ext.get("value", 0)
            elif isinstance(a, _Box):
                a = a.value
            try:
                return int(a or 0)
            except Exception:
                return 0
        if t.startswith((
            "System.Func", "System.Action", "System.Predicate", "System.Comparison",
            "System.EventHandler", "System.Threading.ThreadStart",
            "System.Threading.ParameterizedThreadStart",
        )):
            if len(args) >= 2:
                return mod._make_delegate(args)
            if len(args) == 1 and isinstance(args[0], _Delegate):
                return args[0]
            return _Delegate(mod, 0)
        if t == "System.String" and len(args) == 1 and isinstance(args[0], _Array):
            items = args[0].items
            s = ""
            if items:
                x0 = items[0]
                try:
                    if isinstance(x0, str):
                        if len(items) == 1:
                            s = x0
                        else:
                            try:
                                s = "".join(items)
                            except TypeError:
                                s = "".join(str(x or "") for x in items)
                    elif isinstance(items, (bytes, bytearray, memoryview)):
                        s = bytes(items).decode("latin-1")
                    elif len(items) >= 512 and x0 == 0 and isinstance(items, (list, tuple)) and items.count(0) == len(items):
                        s = "\x00" * len(items)
                    else:
                        try:
                            s = bytes(items).decode("latin-1")
                        except Exception:
                            try:
                                from array import array as _array
                                import sys as _sys
                                try:
                                    buf = _array("H", items)
                                except Exception:
                                    buf = _array("H", (int(x or 0) & 0xFFFF for x in items))
                                if _sys.byteorder != "little":
                                    buf.byteswap()
                                s = buf.tobytes().decode("utf-16-le", "surrogatepass")
                            except Exception:
                                s = "".join(chr(int(x or 0) & 0xFFFF) for x in items)
                except Exception:
                    try:
                        s = "".join(str(x or "") for x in items)
                    except Exception:
                        s = ""
            return s
        if "System.Diagnostics.StackTrace" in t:
            frames: list[_Obj] = []
            for cm, mr in reversed(list(getattr(self, "call_stack", []) or [])):
                try:
                    mname = str(cm.methods[mr - 1].Name) if 0 < mr <= len(cm.methods) else ""
                    owner = cm._typename(cm.method_owner.get(mr, 0))
                    mref = _MethodRefObj(cm, 0x06000000 | mr, mname, owner)
                except Exception:
                    mref = _MethodRefObj(cm, 0, "", "")
                frames.append(_Obj("System.Diagnostics.StackFrame", {"method": mref, "mrid": mr, "module": cm}))
            return _Obj(t, {"frames": frames})
        if "System.Windows.Threading.DispatcherTimer" in t:
            obj = _Obj(t, {"interval": 100, "enabled": False, "tick": [], "started": False})
            self.timers.append(obj)
            return obj
        if "System.Runtime.CompilerServices.AsyncVoidMethodBuilder" in t or "System.Runtime.CompilerServices.AsyncTaskMethodBuilder" in t:
            return _Obj(t, {"task": _Obj("System.Threading.Tasks.Task", {"completed": True, "started": True, "result": None, "continuations": []}), "driving": False, "pending": None})
        if "System.Windows.Window" in t and "System.Windows.Forms" not in t:
            obj = _Obj(t, {"handlers": {}, "controls": [], "text": "", "visible": False})
            self.forms.append(obj)
            return obj
        if "System.Windows.Forms.Timer" in t:
            obj = _Obj(t, {"interval": 100, "enabled": False, "tick": [], "started": False})
            self.timers.append(obj)
            return obj
        if (
            "System.Windows.Forms.Form" in t
            or "System.Windows.Forms.UserControl" in t
            or (".Form" in t and not t.startswith("System.Windows.Forms."))
        ):
            obj = _Obj(t, {"handlers": {}, "controls": [], "text": "", "visible": True, "timer": None})
            self.forms.append(obj)
            return obj
        if "System.EventHandler" in t or t.endswith("EventHandler") or "System.Action" in t or "System.Func" in t or "System.Predicate" in t or "System.Comparison" in t or "System.Threading.ThreadStart" in t or "System.Threading.ParameterizedThreadStart" in t:
            if len(args) >= 2:
                return mod._make_delegate(args)
            if len(args) == 1 and isinstance(args[0], _Delegate):
                return args[0]
            return _Delegate(mod, 0)
        if "System.IO.FileInfo" in t or "System.IO.DirectoryInfo" in t:
            p = args[0] if args and isinstance(args[0], str) else ""
            return _Obj(t, {"path": p})
        if t == "System.String" or t.startswith("System.String"):
            if not args:
                return ""
            a0 = args[0]
            if isinstance(a0, _Array):
                items = a0.items
                s = ""
                if items:
                    x0 = items[0]
                    try:
                        if isinstance(x0, str):
                            if len(items) == 1:
                                s = x0
                            else:
                                try:
                                    s = "".join(items)
                                except TypeError:
                                    s = "".join(str(x or "") for x in items)
                        elif isinstance(items, (bytes, bytearray, memoryview)):
                            # 字节/字符数组的常见批量构造：不能逐个 chr() 走 Python
                            # 循环（大数组重复构造字符串会放大成数亿次生成器迭代）。
                            s = bytes(items).decode("latin-1")
                        elif len(items) >= 512 and x0 == 0 and isinstance(items, (list, tuple)) and items.count(0) == len(items):
                            s = "\x00" * len(items)
                        else:
                            # 常见 char[]/小整数数组（0..255）走 C 层 bytes 构造；
                            # 超范围字符再用 array('H') 按 UTF-16 批量解码。
                            try:
                                s = bytes(items).decode("latin-1")
                            except Exception:
                                try:
                                    from array import array as _array
                                    import sys as _sys
                                    try:
                                        buf = _array("H", items)
                                    except Exception:
                                        buf = _array("H", (int(x or 0) & 0xFFFF for x in items))
                                    if _sys.byteorder != "little":
                                        buf.byteswap()
                                    s = buf.tobytes().decode("utf-16-le", "surrogatepass")
                                except Exception:
                                    s = "".join(chr(int(x or 0) & 0xFFFF) for x in items)
                    except Exception:
                        try:
                            s = "".join(str(x or "") for x in items)
                        except Exception:
                            s = ""
                if len(args) >= 3:
                    try:
                        st = int(args[1] or 0)
                        ln = int(args[2] or 0)
                        s = s[st:st + ln]
                    except Exception:
                        pass
                return s
            if isinstance(a0, (bytes, bytearray)):
                raw = bytes(a0)
                if len(raw) >= 2 and raw[1:2] == b"\x00":
                    return raw.decode("utf-16le", "replace").rstrip("\x00")
                return raw.decode("utf-8", "replace")
            if isinstance(a0, _Obj):
                txt = a0.ext.get("text")
                return str(txt) if isinstance(txt, str) else str(a0)
            if isinstance(a0, int) and len(args) >= 2:
                try:
                    return chr(a0 & 0xFFFF) * max(0, int(args[1] or 0))
                except Exception:
                    return ""
            return str(a0)
        if t.split("<", 1)[0] == "System.Version" or "System.Version" in t:
            nums = []
            for a in args[:4]:
                try:
                    nums.append(int(a or 0))
                except Exception:
                    nums.append(0)
            while len(nums) < 4:
                nums.append(0)
            return _Obj(t, {"major": nums[0], "minor": nums[1], "build": nums[2], "revision": nums[3], "nums": nums})
        if any(x in t for x in ("System.IO.MemoryStream",)):
            data = bytearray()
            if args:
                a0 = args[0]
                if isinstance(a0, _Array):
                    if isinstance(a0.items, (bytes, bytearray)):
                        data = bytearray(a0.items)
                    else:
                        try:
                            data = bytearray(a0.items)
                        except Exception:
                            data = bytearray(int(x or 0) & 0xFF for x in a0.items)
                elif isinstance(a0, (bytes, bytearray)):
                    data = bytearray(a0)
            return _Obj(t, {"pos": 0, "data": data, "disposed": False})
        if "System.IO.FileStream" in t or "System.IO.StreamReader" in t or "System.IO.StreamWriter" in t or "System.IO.BinaryReader" in t or "System.IO.BinaryWriter" in t:
            # 包装已有 Stream（例如 GetManifestResourceStream 返回的 MemoryStream）
            # 时共享底层 data 与 pos；旧实现只按 path 建空 buffer，导致资源解密链读空。
            if args and isinstance(args[0], _Obj) and isinstance(args[0].ext.get("data"), (bytes, bytearray)):
                st = args[0]
                return _Obj(t, {"stream": st, "data": st.ext.get("data"), "pos": int(st.ext.get("pos", 0) or 0),
                                "reader": "Reader" in t or "BinaryReader" in t, "writer": "Writer" in t or "BinaryWriter" in t})
            path = args[0] if args and isinstance(args[0], str) else ""
            mode = str(args[1]) if len(args) > 1 and not isinstance(args[1], (int, float)) else "open"
            data = bytearray(self.vfs.get(path.lower(), b""))
            return _Obj(t, {"path": path, "data": data, "pos": 0, "reader": True, "writer": False, "parsed": None})
        if "System.IO.TextWriter" in t or "System.IO.StringWriter" in t:
            return _Obj(t, {"buf": ""})
        if "System.Text.StringBuilder" in t:
            s = str(args[0]) if args and isinstance(args[0], str) else ""
            return _Obj(t, {"text": s})
        if any(x in t for x in ("System.Net.WebClient", "System.Net.Http.HttpClient")):
            return _Obj(t, {"headers": {}, "proxy": None})
        if any(x in t for x in ("System.Net.Sockets.TcpClient", "System.Net.Sockets.UdpClient")):
            return _Obj(t, {"connected": False, "host": "", "port": 0, "stream": None})
        if "System.Net.Sockets.NetworkStream" in t:
            return _Obj(t, {"data": bytearray(), "pos": 0, "written": bytearray()})
        if any(x in t for x in ("System.Diagnostics.ProcessStartInfo",)):
            si = _Obj(t, {"filename": "", "args": "", "windowstyle": 0, "hidden": False, "workingdir": ""})
            if args:
                si.ext["filename"] = str(args[0])
            return si
        if "System.Diagnostics.Process" in t:
            return _Obj(t, {"startinfo": None, "started": False, "output": ""})
        if "System.IO.DriveInfo" in t:
            drive = str(args[0]) if args and args[0] else "C:\\"
            return _Obj(t, {"drive": drive})
        if "Microsoft.Win32.RegistryKey" in t or t.endswith("RegistryKey"):
            key = str(args[0]) if args else "HKEY_CURRENT_USER"
            return _Obj(t, {"key": key})
        if any(x in t for x in ("Rfc2898DeriveBytes", "PasswordDeriveBytes")):
            pw = args[0] if args else ""
            if isinstance(pw, _Array):
                pw = bytes(int(x or 0) & 0xFF for x in pw.items)
            elif not isinstance(pw, (str, bytes, bytearray)):
                pw = str(pw or "")
            salt = args[1] if len(args) > 1 else b""
            if isinstance(salt, _Array):
                salt = bytes(int(x or 0) & 0xFF for x in salt.items)
            elif not isinstance(salt, (bytes, bytearray)):
                salt = str(salt or "").encode()
            it = 1000
            if len(args) > 2:
                try:
                    it = int(args[2] or 1000)
                except Exception:
                    it = 1000
            hashname = "sha256" if any("SHA256" in str(a).upper() or "SHA-256" in str(a).upper() for a in args) else "sha1"
            return _Obj(t, {"password": pw, "salt": bytes(salt), "iter": max(1, it), "hash": hashname, "offset": 0, "buf": b""})
        if "System.Security.Cryptography.CryptoStream" in t:
            return _Obj(t, {"stream": args[0] if args else None, "transform": args[1] if len(args) > 1 else None, "mode": args[2] if len(args) > 2 else 0, "pending": bytearray()})
        if any(x in t for x in ("System.Security.Cryptography.Aes", "Rijndael", "DES", "TripleDES", "RC2", "SymmetricAlgorithm")):
            return _Obj(t, {"key": args[0] if args else b"", "iv": b"", "mode": 1, "padding": 2, "t": t, "enc": None, "dec": None})
        if any(x in t for x in ("System.Security.Cryptography.MD5", "SHA1", "SHA256", "SHA512", "HashAlgorithm", "HMAC")):
            return _Obj(t, {"alg": t, "data": bytearray(), "key": args[0] if args else b"", "t": t})
        if "System.IO.Compression.GZipStream" in t or "System.IO.Compression.DeflateStream" in t:
            return _Obj(t, {"stream": args[0] if args else None, "mode": args[1] if len(args) > 1 else 0})
        if any(x in t for x in ("System.Net.WebRequest", "HttpWebRequest", "WebResponse", "HttpWebResponse")):
            url = ""
            if args and isinstance(args[0], str):
                url = args[0]
            return _Obj(t, {"url": url, "headers": {}})
        if "System.Windows.Forms.MessageBox" in t:
            return None
        if "System.Drawing." in t:
            return _Obj(t, {"args": list(args)})
        if t in ("System.Object", "System.Exception", "System.ArgumentException", "System.InvalidOperationException", "System.IO.IOException", "System.Net.WebException", "System.FormatException", "System.OverflowException", "System.NotSupportedException", "System.Security.SecurityException", "System.UnauthorizedAccessException"):
            obj = _Obj(t, {"message": str(args[0]) if args and isinstance(args[0], str) else ""})
            if any(x in t for x in ("Exception",)):
                raise _CilThrow(obj)
            return obj
        if t.endswith("[]"):
            return _Array(t[:-2], [])
        if "System.Collections.Generic.HashSet" in t:
            items: list[Any] = []
            if args:
                if isinstance(args[0], _Array):
                    items = list(args[0].items)
                elif isinstance(args[0], _Obj) and "items" in args[0].ext:
                    src = args[0].ext["items"]
                    items = list(src.keys()) if isinstance(src, dict) else list(src)
            return _Obj(t, {"items": items})
        if "System.Management.ManagementObjectSearcher" in t:
            query = ""
            for a in args:
                if isinstance(a, str):
                    query = a
                elif isinstance(a, _Obj):
                    query = str(a.ext.get("query", "") or a.ext.get("args", "") or "")
            return _Obj(t, {"query": query})
        if "System.Management.ObjectQuery" in t or "System.Management.ManagementScope" in t or "System.Management.ManagementPath" in t or "System.Management.SelectQuery" in t:
            q = args[0] if args and isinstance(args[0], str) else ""
            return _Obj(t, {"query": q})
        if "System.Management" in t:
            props = dict(args[0]) if args and isinstance(args[0], dict) else {}
            return _Obj(t, {"props": props})
        if any(x in t for x in ("System.Collections.Generic.Dictionary", "System.Collections.Hashtable", "System.Collections.Generic.SortedDictionary")):
            items: dict[Any, Any] = {}
            order: list[Any] = []
            if args and isinstance(args[0], _Obj) and isinstance(args[0].ext.get("items"), dict):
                items.update(args[0].ext["items"])
                order.extend(args[0].ext.get("order") or [])
            return _Obj(t, {"items": items, "order": order})
        if any(x in t for x in ("System.Collections.Generic.List", "System.Collections.ArrayList", "System.Collections.Generic.IEnumerable")):
            lst: list[Any] = []
            if args:
                a0 = args[0]
                if isinstance(a0, _Array):
                    lst = list(a0.items)
                elif isinstance(a0, (list, tuple, bytearray)):
                    lst = list(a0)
                elif isinstance(a0, _Obj):
                    if "items" in a0.ext:
                        src = a0.ext["items"]
                        lst = list(src.keys()) if isinstance(src, dict) else list(src)
                    else:
                        lst = self._enumerate_obj(mod, a0)
            return _Obj(t, {"items": lst})
        if any(x in t for x in ("System.Collections.Generic.Queue", "System.Collections.Generic.Stack")):
            lst: list[Any] = []
            if args:
                a0 = args[0]
                if isinstance(a0, _Array):
                    lst = list(a0.items)
                elif isinstance(a0, _Obj) and "items" in a0.ext:
                    src = a0.ext["items"]
                    lst = list(src) if isinstance(src, (list, tuple)) else []
            return _Obj(t, {"items": lst})
        if "System.Collections.Generic.KeyValuePair" in t:
            return _Obj(t, {"key": args[0] if args else None, "value": args[1] if len(args) > 1 else None})
        if "System.Random" in t:
            return _Obj(t, {"seed": self.next_rand()})
        if t.startswith("System.WeakReference"):
            # 弱引用在确定性单次模拟中没有 GC 回收阶段，但目标对象必须真实可读回；
            # 否则 XNamespace/缓存表的「弱引用缓存未命中 -> 新建 -> CAS 安装」循环
            # 永远读不到刚写入的目标，会无限重建。
            target = args[0] if args else None
            track = bool(args[1]) if len(args) > 1 and isinstance(args[1], (bool, int)) else False
            return _Obj(t, {"target": target, "track_resurrection": track})
        if "System.Type" in t:
            return _TypeRefObj(str(args[0]) if args else "", mod)
        if "System.Threading.Tasks.Task" in t:
            action = args[0] if args and isinstance(args[0], _Delegate) else None
            return _Obj(t, {"action": action, "started": False, "completed": False, "result": None, "continuations": []})
        if "System.Threading.Mutex" in t:
            name = ""
            if len(args) > 1 and isinstance(args[1], str):
                name = args[1]
            if getattr(self, "_mutex_names", None) is None:
                self._mutex_names = set()
            created = not name or name not in self._mutex_names
            if name:
                self._mutex_names.add(name)
            if len(args) >= 3:
                self._write_out(args[2], 1 if created else 0)
            # 进程内新建互斥体：默认成功获得所有权（createdNew 区分是否首次创建）
            return _Obj(t, {"name": name, "owned": True, "created": created})
        if "System.Threading.Semaphore" in t or "System.Threading.EventWaitHandle" in t or "System.Threading.ManualResetEvent" in t or "System.Threading.AutoResetEvent" in t:
            sig = True
            if args and isinstance(args[0], (int, bool)):
                sig = bool(args[0])
            name = ""
            for a in args:
                if isinstance(a, str) and a:
                    name = a
            return _Obj(t, {"name": name, "signaled": sig, "auto": "AutoResetEvent" in t})
        if any(x in t for x in ("System.Threading.Thread", "System.Threading.Timer")):
            target = args[0] if args and isinstance(args[0], _Delegate) else None
            state = args[1] if len(args) > 1 else None
            return _Obj(t, {"target": target, "state": state, "started": False})
        if "ResourceManager" in t:
            base = ""
            amod = None
            if args:
                a0 = args[0]
                if isinstance(a0, str):
                    base = a0
                elif isinstance(a0, _TypeRefObj):
                    base = a0.name
                    amod = a0.module
                if len(args) > 1 and isinstance(args[1], _Obj):
                    m = args[1].ext.get("module")
                    if isinstance(m, CilModule):
                        amod = m
                elif len(args) > 1 and isinstance(args[1], _TypeRefObj) and args[1].module is not None:
                    amod = args[1].module
            return _Obj(t, {"base": base, "asm_module": amod})
        if "System.ServiceModel.EndpointAddress" in t:
            uri = ""
            if args:
                a0 = args[0]
                if isinstance(a0, str):
                    uri = a0
                elif isinstance(a0, _Obj):
                    uri = str(
                        a0.ext.get("uri") or a0.ext.get("url")
                        or a0.ext.get("original") or a0.ext.get("text") or ""
                    )
            if uri and ("://" in uri) and (uri.rstrip("/").endswith(":/") or uri in ("net.tcp:///", "http:///", "https:///")):
                ident = str(getattr(self, "_last_endpoint_identity", "") or "")
                if ident:
                    scheme = uri.split("://", 1)[0]
                    uri = f"{scheme}://{ident}"
            return _Obj(t, {"uri": uri, "url": uri, "address": uri})
        if "System.ServiceModel.ChannelFactory" in t:
            endpoint = ""
            for a in args:
                if isinstance(a, _Obj):
                    endpoint = str(a.ext.get("uri") or a.ext.get("url") or a.ext.get("endpoint") or a.ext.get("address") or "")
                    if endpoint:
                        break
                elif isinstance(a, str) and "://" in a:
                    endpoint = a
                    break
            return _Obj(t, {"endpoint": endpoint, "uri": endpoint, "url": endpoint})
        if "System.ServiceModel." in t:
            return _Obj(t, {"args": list(args)})
        if "System.Uri" == t or t.startswith("System.Uri"):
            uri = ""
            if args:
                a0 = args[0]
                if isinstance(a0, str):
                    uri = a0
                elif isinstance(a0, _Obj):
                    uri = str(a0.ext.get("text") or a0.ext.get("url") or a0.ext.get("path") or "")
                elif a0 is not None:
                    uri = str(a0)
            return _Obj(t, {"uri": uri, "url": uri, "text": uri, "original": uri, "path": uri})
        if "System.Windows.Application" in t:
            return _Obj(t, {"startup_uri": "", "resources": {}, "handlers": {}})
        if "System.Windows.Forms." in t or "System.ComponentModel." in t:
            obj = _Obj(t, {"handlers": {}, "controls": [], "text": ""})
            return obj
        if "System.IO." in t:
            return _Obj(t, {"args": list(args)})
        # 未知外部对象：带通用字段容器
        return _Obj(t, {"args": list(args)})

    # ---- 外部方法分发 ----
    def _stopwatch_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if m in ("StartNew",):
            return _Obj(t, {"start": self.fake_tick, "elapsed": 0, "running": True})
        if m in ("Start",):
            if isinstance(instance, _Obj):
                instance.ext["start"] = self.fake_tick
                instance.ext["running"] = True
            return None
        if m in ("Stop", "Reset", "Restart"):
            if isinstance(instance, _Obj):
                ext = instance.ext
                if ext.get("running"):
                    ext["elapsed"] = max(int(ext.get("elapsed", 0) or 0), max(0, self.fake_tick - int(ext.get("start", self.fake_tick) or 0)))
                ext["running"] = False
                if m == "Restart":
                    ext["start"] = self.fake_tick
                    ext["running"] = True
            return None
        if m in ("get_ElapsedMilliseconds", "get_ElapsedTicks", "get_Elapsed"):
            if isinstance(instance, _Obj):
                ext = instance.ext
                val = int(ext.get("elapsed", 0) or 0)
                if ext.get("running"):
                    val = max(val, self.fake_tick - int(ext.get("start", self.fake_tick) or 0))
                if m == "get_ElapsedTicks":
                    return val * 10000
                if m == "get_Elapsed":
                    return _Obj("System.TimeSpan", {"total_seconds": val / 1000.0})
                return val
            return 0
        if m == "get_IsRunning":
            return 1 if isinstance(instance, _Obj) and instance.ext.get("running") else 0
        return None

    def _servicemodel_method(self, mod: Any, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        """WCF(System.ServiceModel) 行为建模：端点地址、通道工厂创建通道、服务监听。"""
        if m == "CreateDnsIdentity":
            dns = str(args[0]) if args else ""
            if isinstance(instance, _Obj):
                instance.ext["dns"] = dns
            self._last_endpoint_identity = dns
            return _Obj("System.ServiceModel.EndpointIdentity", {"dns": dns})
        if m in ("CreateChannel", "CreateChannelAsync", "CreateChannelWithActAsToken", "CreateChannelWithIssuedToken"):
            endpoint = ""
            if isinstance(instance, _Obj):
                endpoint = str(instance.ext.get("endpoint") or instance.ext.get("uri") or instance.ext.get("url") or "")
            if not endpoint:
                ident = str(getattr(self, "_last_endpoint_identity", "") or "")
                endpoint = f"net.tcp://{ident}" if ident else "net.tcp://"
            host = ""
            try:
                rest = endpoint.split("://", 1)[-1]
                host = rest.split("/", 1)[0].split(":", 1)[0]
            except Exception:
                pass
            self.api_names["connect"] = self.api_names.get("connect", 0) + 1
            self.emit(
                "network", "ChannelFactory.CreateChannel",
                f"WCF 客户端通过通道工厂创建远程连接 {endpoint}",
                action="connect", host=host, url=endpoint,
            )
            return _Obj("System.ServiceModel.IClientChannel", {"endpoint": endpoint, "url": endpoint, "host": host})
        if m in ("Open", "OpenAsync") and isinstance(instance, _Obj):
            endpoint = str(instance.ext.get("endpoint") or instance.ext.get("uri") or "")
            self.emit(
                "network", f"{t.rsplit('.', 1)[-1]}.{m}",
                f"WCF 服务宿主开放监听 {endpoint}",
                action="listen", url=endpoint,
            )
            return None
        if isinstance(instance, _Obj) and m.startswith("set_"):
            prop = m[4:]
            if args:
                instance.ext[prop] = args[0]
            return None
        if isinstance(instance, _Obj) and (m.startswith("get_") or m == "get_State"):
            prop = m[4:] if m.startswith("get_") else "State"
            return instance.ext.get(prop, instance.ext.get("endpoint", ""))
        return None

    def _lookup_custom_method(self, mod: CilModule, tname: str, name: str, argc: int, *, is_static: bool = False) -> tuple[int, int]:
        """按运行时对象类型查找模块内方法定义（含接口/显式接口实现的短名匹配）。"""
        tn = tname or ""
        tid = mod.type_by_name.get(tn, 0)
        if not tid and "." in tn:
            tid = mod.type_by_name.get(tn.split(".")[-1], 0)
        if not tid:
            return 0, 0
        cache = getattr(mod, "_custom_dispatch_cache", None)
        if cache is None:
            cache = {}
            setattr(mod, "_custom_dispatch_cache", cache)
        table = cache.get(tid)
        if table is None:
            table = {}
            for mrid in range(1, len(mod.methods) + 1):
                if mod.method_owner.get(mrid) != tid:
                    continue
                full = mod.method_name(mrid) or ""
                short = full.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
                try:
                    params, _, st = mod.method_sig(mrid)
                    key = (short, len(params), bool(st))
                except Exception:
                    continue
                table.setdefault(key, mrid)
            cache[tid] = table
        return tid, table.get((name, argc, bool(is_static)), 0)

    def _enumerate_obj(self, mod: CilModule, src: Any, limit: int = 4_000_000) -> list[Any]:
        """将数组/BCL 集合或 CIL 迭代器状态机展开为列表（逐条执行 MoveNext）。"""
        def _unref(v: Any) -> Any:
            for _ in range(4):
                if isinstance(v, _Ref):
                    try:
                        v = v.get()
                    except Exception:
                        return None
                elif isinstance(v, _Box):
                    v = v.value
                else:
                    break
            return v
        src = _unref(src)
        if isinstance(src, _Array):
            return list(src.items)
        if isinstance(src, str):
            return list(src)
        if isinstance(src, (list, tuple, bytes, bytearray)):
            return list(src)
        if not isinstance(src, _Obj):
            return []
        ext_items = src.ext.get("items")
        if isinstance(ext_items, dict):
            return list(ext_items.keys())
        if isinstance(ext_items, (list, tuple, bytearray)):
            return list(ext_items)
        # 迭代器状态机/自定义 IEnumerable：先取 GetEnumerator（若自身即枚举器则直接驱动）
        enum = src
        etid, gm = self._lookup_custom_method(mod, src.type, "GetEnumerator", 0)
        if gm:
            got = _unref(mod._invoke_methoddef(gm, [src], owner_type=etid))
            if isinstance(got, _Array):
                return list(got.items)
            if isinstance(got, _Obj):
                enum = got
                if isinstance(enum.ext.get("items"), (list, tuple, bytearray)):
                    return list(enum.ext["items"])
            elif isinstance(got, (list, tuple)):
                return list(got)
        mtid, mn = self._lookup_custom_method(mod, enum.type, "MoveNext", 0)
        if not mn:
            return []
        ctid, cur = self._lookup_custom_method(mod, enum.type, "get_Current", 0)
        if not cur:
            return []
        out: list[Any] = []
        for i in range(limit):
            if (i & 255) == 0 and (self.insns >= self.budget.max_ops or self.time_exceeded()):
                break
            mv = _unref(mod._invoke_methoddef(mn, [enum], owner_type=mtid))
            if not mv:
                break
            val = _unref(mod._invoke_methoddef(cur, [enum], owner_type=ctid))
            out.append(val)
        return out

    def call_external(self, mod: CilModule, tname: str, mname: str, instance: Any, args: list[Any], ret: str, *, newobj: bool = False, param_types: list[str] | None = None) -> Any:
        self.api_calls += 1
        if self.api_calls > 150_000:
            raise _StopExec("dotnet_max_api_calls")
        if isinstance(instance, _Ref):
            try:
                instance = instance.get()
            except Exception:
                pass
        if isinstance(instance, _Box):
            instance = instance.value
        t = tname or ""
        m = mname or ""
        if isinstance(instance, _Delegate) and m in ("Invoke", "DynamicInvoke"):
            return mod._invoke_delegate(instance, args)
        base_t = t.split("<", 1)[0]
        if base_t.startswith("System.WeakReference"):
            ext = instance.ext if isinstance(instance, _Obj) else {}
            if m in ("get_Target", "Target"):
                return ext.get("target")
            if m in ("set_Target", "set_Target_"):
                if isinstance(instance, _Obj):
                    ext["target"] = args[0] if args else None
                return None
            if m in ("get_IsAlive",):
                return 1 if ext.get("target") is not None else 0
            if m in ("TryGetTarget",):
                target = ext.get("target")
                for a in args:
                    if isinstance(a, _Ref):
                        a.set(target)
                        break
                return 1 if target is not None else 0
            return None
        if "System.ServiceModel." in base_t:
            return self._servicemodel_method(mod, base_t, m, instance, args)
        # 委托/闭包调用（Func<T>/Action<T> 等经 callvirt Invoke）：直接执行已绑定的方法。
        if isinstance(instance, _Delegate) and m in ("Invoke", "BeginInvoke", "EndInvoke", "DynamicInvoke", "DynamicInvokeImpl"):
            if m in ("DynamicInvoke", "DynamicInvokeImpl"):
                a0 = args[0] if args else None
                if isinstance(a0, _Array):
                    invoke_args = list(a0.items)
                elif a0 is None:
                    invoke_args = []
                elif isinstance(a0, (list, tuple)):
                    invoke_args = list(a0)
                else:
                    invoke_args = list(args)
                return mod._invoke_delegate(instance, invoke_args)
            if m == "EndInvoke":
                return args[0] if args else None
            invoke_args = list(args)
            if m == "BeginInvoke" and len(invoke_args) >= 2:
                invoke_args = invoke_args[:-2]
            res = mod._invoke_delegate(instance, invoke_args)
            if m == "BeginInvoke":
                cb = args[-2] if len(args) >= 2 else None
                if isinstance(cb, _Delegate):
                    try:
                        mod._invoke_delegate(cb, [_Obj("System.IAsyncResult", {"result": res})])
                    except Exception:
                        pass
                return _Obj("System.IAsyncResult", {"result": res})
            return res
        # 自定义类型实现接口（含编译器生成的迭代器状态机）：
        # callvirt 声明的类型可能是接口，按对象运行时类型派发到模块内方法定义。
        # 仅限接口调用，避免把 base 非虚调用误派发到派生类 override（如 MyBase.OnStartup）。
        if isinstance(instance, _Obj) and m and not newobj and not m.startswith("."):
            allow_iface = any(k in base_t for k in ("IEnumerator", "IEnumerable", "IDisposable", "ICollection", "IList", "IAsync"))
            if not allow_iface:
                decl_tid = mod.type_by_name.get(t or "", 0)
                if decl_tid:
                    try:
                        allow_iface = bool(int(getattr(mod.tdefs[decl_tid - 1], "Flags", 0) or 0) & 0x20)
                    except Exception:
                        allow_iface = False
            if allow_iface:
                tid, mrid = self._lookup_custom_method(mod, instance.type, m, len(args), is_static=False)
                if mrid:
                    return mod._invoke_methoddef(mrid, [instance] + list(args), owner_type=tid)
        if "System.ModuleHandle" in base_t and m in ("GetRuntimeTypeHandleFromMetadataToken", "GetTypeFromMetadataToken", "ResolveTypeHandle"):
            tok = int(args[0] or 0) if args else 0
            table, rid = tok >> 24, tok & 0xFFFFFF
            nm = ""
            try:
                if table == 2 and 1 <= rid <= len(mod.tdefs):
                    nm = mod._typename(rid)
                elif table == 1:
                    nm = mod.tref_name(rid)
                elif table == 0x1B and 1 <= rid <= len(mod.tspecs):
                    nm = mod._resolve_tdor((rid << 2) | 2)[1]
            except Exception:
                nm = ""
            return _TypeRefObj(nm, mod)
        if base_t == "System.Buffer" and m in ("BlockCopy", "MemoryCopy"):
            if len(args) >= 3:
                src, dst = args[0], args[2]
                soff = int(args[1] or 0) if m == "BlockCopy" else 0
                doff = int(args[3] or 0) if m == "BlockCopy" and len(args) > 3 else (int(args[1] or 0) if m == "MemoryCopy" else 0)
                cnt = int(args[4] or 0) if m == "BlockCopy" and len(args) > 4 else 0
                if isinstance(src, _Array) and isinstance(dst, _Array):
                    cnt = cnt or (len(src.items) - soff)
                    n = max(0, min(cnt, len(src.items) - soff, len(dst.items) - doff))
                    if n > 0:
                        # BlockCopy 是字节流热路径：bytearray 直接切片拷贝（C 级），
                        # 避免逐元素 Python 循环耗尽时间预算。
                        if isinstance(dst.items, bytearray):
                            if isinstance(src.items, bytearray):
                                dst.items[doff:doff + n] = src.items[soff:soff + n]
                            elif isinstance(src.items, (bytes, memoryview)):
                                dst.items[doff:doff + n] = src.items[soff:soff + n]
                            else:
                                dst.items[doff:doff + n] = bytes(
                                    int(v or 0) & 0xFF for v in src.items[soff:soff + n]
                                )
                        else:
                            dst.items[doff:doff + n] = src.items[soff:soff + n]
            return None
        if base_t in ("System.Console",):
            if m in ("ReadLine",):
                return ""
            if m in ("Read", "ReadKey"):
                return 0
            if m == "get_Out":
                return _Obj("System.IO.StreamWriter", {"data": bytearray(), "pos": 0, "writer": True})
            return None
        # 泛型/接口/基类归一
        if m.startswith("get_") or m.startswith("set_"):
            pass
        # ---- 并发/任务/线程池（优先于普通 BCL 分发） ----
        if "System.Runtime.CompilerServices.AsyncVoidMethodBuilder" in t or "System.Runtime.CompilerServices.AsyncTaskMethodBuilder" in t:
            return self._async_builder_method(mod, t, m, instance, args)
        if "System.Windows.Threading.DispatcherTimer" in t:
            return self._dispatcher_timer_method(mod, t, m, instance, args)
        if "System.Windows.Threading.Dispatcher" in t:
            return self._dispatcher_method(mod, t, m, instance, args)
        if "System.Threading.Tasks" in t or "TaskAwaiter" in t or "ConfiguredTaskAwaitable" in t or "YieldAwaitable" in t:
            return self._task_method(mod, t, m, instance, args)
        if "System.Threading.ThreadPool" in t:
            if m in ("QueueUserWorkItem", "UnsafeQueueUserWorkItem"):
                cb = args[0] if args else None
                state = args[1] if len(args) > 1 else None
                if isinstance(cb, _Delegate):
                    self.pending_threads.append((cb, state))
                return 1
            return None
        if "System.Windows.Application" in t:
            return self._wpf_app_method(mod, t, m, instance, args)
        if "System.Windows." in t and "System.Windows.Forms" not in t and any(x in t for x in ("Window", "Controls", "UIElement", "FrameworkElement", "Page", "UserControl")):
            return self._wpf_window_method(mod, t, m, instance, args)
        # 高频基础方法前置：字符串解码循环对 Convert.ToChar / FromBase64String、
        # String.ToCharArray / Replace、Encoding.UTF8.GetString 等每轮调用数千次，
        # 直接按与下方分支一致的语义返回，省去长分派链与额外包装调用。
        if t == "System.Convert":
            if m == "ToChar":
                a = args[0] if args else None
                try:
                    return ord(str(a)[0]) if a else 0
                except Exception:
                    return 0
            if m == "FromBase64String":
                raw = str((args[0] if args else None) or "").strip()
                pad = "=" * ((4 - len(raw) % 4) % 4)
                try:
                    b = base64.b64decode(raw + pad)
                except Exception:
                    b = b""
                return _Array("System.Byte", list(b))
        if t == "System.Object" and m == ".ctor":
            return None
        if t == "System.String":
            if m == "ToCharArray":
                s = instance if isinstance(instance, str) else ""
                return _Array("System.Char", list(s))
            if m == "Replace":
                s = instance if isinstance(instance, str) else ""
                if len(args) >= 2:
                    return s.replace(str(args[0]), str(args[1]))
                return s
        if t == "System.Text.Encoding":
            if m == "get_UTF8":
                return "utf-8"
            if m == "GetString" and instance == "utf-8" and len(args) == 1:
                buf = args[0]
                if isinstance(buf, _Array) and isinstance(buf.items, (bytearray, bytes, memoryview)):
                    raw = bytes(buf.items)
                    try:
                        return raw.decode("utf-8", "replace")
                    except Exception:
                        return raw.decode("latin1", "replace")
        key_full = f"{base_t}.{m}"
        # 高频纯工具类型前置分派：System.Drawing.* / Convert / Math 在像素扫描、
        # 图标解码、资源解密循环里每像素调用多次，避免逐个走下方数十个类型判断。
        if base_t.startswith("System.Drawing"):
            return self._winforms_method(mod, t, m, instance, args)
        if base_t == "System.Convert":
            return self._convert_method(m, args)
        if base_t == "System.Math":
            return self._math_method(m, args)
        # ---- 常见属性/基础方法 ----
        if base_t == "System.Object":
            if m == ".ctor":
                return None
            if m in ("ToString",):
                if instance is None:
                    return ""
                if isinstance(instance, str):
                    return instance
                if isinstance(instance, _Obj):
                    v = instance.ext.get("text")
                    if isinstance(v, str):
                        return v
                    return tname
                return str(instance)
            if m in ("Equals",):
                return 1 if (instance == args[0] if args else instance is None) else 0
            if m in ("GetHashCode",):
                try:
                    return hash(str(instance)) & 0x7FFFFFFF
                except Exception:
                    return 0
            if m == "GetType":
                if isinstance(instance, _Obj):
                    return _TypeRefObj(instance.type, mod)
                return _TypeRefObj(type(instance).__name__, mod)
            if m == "ReferenceEquals":
                return 1 if (len(args) >= 2 and args[0] is args[1]) else 0
            if m == "MemberwiseClone":
                return instance
            return None
        if base_t == "System.String":
            return self._string_method(mod, m, instance, args, param_types=param_types)
        if base_t.endswith("[]"):
            # 混淆器常把数组访问编译成 T[].Get(index)/Set(index, value)：按实际数组处理。
            arr = instance if isinstance(instance, _Array) else None
            if arr is None and isinstance(instance, _Obj):
                it = instance.ext.get("items")
                if isinstance(it, list):
                    arr = _Array(base_t[:-2], it)
            if arr is None:
                return 0 if m in ("get_Length", "get_LongLength", "get_Count", "GetLength") else None
            if m in ("Get", "get_Item"):
                try:
                    idx = int(args[0] or 0) if args else 0
                except Exception:
                    idx = 0
                return arr.items[idx] if 0 <= idx < len(arr.items) else None
            if m in ("Set", "set_Item"):
                try:
                    idx = int(args[0] or 0) if args else 0
                except Exception:
                    idx = 0
                while len(arr.items) <= idx and idx < 1_000_000:
                    arr.items.append(0)
                if 0 <= idx < len(arr.items):
                    arr.items[idx] = args[1] if len(args) > 1 else None
                return None
            if m == "Address":
                try:
                    idx = int(args[0] or 0) if args else 0
                except Exception:
                    idx = 0
                def _aget(a=arr, i=idx):
                    return a.items[i] if 0 <= i < len(a.items) else None
                def _aset(v, a=arr, i=idx):
                    if i >= len(a.items):
                        a.items.extend([0] * (i - len(a.items) + 1))
                    a.items[i] = v
                return _Ref(_aget, _aset)
            if m in ("get_Length", "get_LongLength", "get_Count"):
                return len(arr.items)
            if m == "GetLength":
                return len(arr.items)
            if m == "GetEnumerator":
                return _Obj("System.ArrayEnumerator", {"items": list(arr.items), "idx": -1})
            if m == "get_Rank":
                return 1
            if m == "Clone":
                return _Array(arr.elem, list(arr.items))
            if m == "CopyTo":
                dst = args[0] if args else None
                off = int(args[1] or 0) if len(args) > 1 else 0
                if isinstance(dst, _Array):
                    for i, v in enumerate(arr.items):
                        if 0 <= off + i < len(dst.items):
                            dst.items[off + i] = v
                return None
            return None
        if base_t == "System.Text.StringBuilder":
            return self._stringbuilder_method(m, instance, args, param_types=param_types)
        if base_t in ("System.Int32", "System.Int64", "System.UInt32", "System.UInt64", "System.Int16", "System.Byte", "System.Char", "System.Boolean", "System.Double", "System.Single", "System.Decimal"):
            return self._primitive_method(t, m, instance, args)
        if base_t in ("System.Convert",):
            return self._convert_method(m, args)
        if base_t in ("System.Math",):
            return self._math_method(m, args)
        if base_t == "System.BitConverter":
            return self._bitconverter_method(m, args)
        if base_t == "System.Array":
            return self._array_method(mod, m, instance, args)
        if base_t == "System.Environment":
            return self._environment_method(mod, m, instance, args)
        if any(x in base_t for x in ("System.Globalization.CultureInfo", "System.Globalization.RegionInfo", "System.Globalization.TextInfo", "System.TimeZoneInfo")):
            return self._culture_method(mod, base_t, m, instance, args)
        if "ThreadSafeObjectProvider" in base_t and m == "get_GetInstance":
            inner = ""
            if "<" in t and ">" in t:
                inner = t[t.find("<") + 1:t.rfind(">")].strip()
            if not inner:
                inner = "System.Object"
            try:
                rid = mod.type_by_name.get(inner) or next((r for nm, r in mod.type_by_name.items() if nm.endswith("." + inner) or nm.endswith(inner)), None)
                if rid:
                    obj = mod.make_typed_obj(rid)
                    ctor = mod._find_method(rid, ".ctor", 0)
                    if ctor:
                        try:
                            mod._invoke_methoddef(ctor, [obj], owner_type=rid)
                        except _CilThrow:
                            pass
                    return obj
            except Exception:
                pass
            return _Obj(inner)
        if "System.Diagnostics.PerformanceCounter" in base_t:
            if isinstance(instance, _Obj) and m.startswith("set_"):
                instance.ext[m] = args[0] if args else None
                return None
            if m in ("NextValue", "get_RawValue"):
                return 0
            if m == "get_CounterName" or m == "get_CategoryName" or m == "get_InstanceName":
                return instance.ext.get(m, "") if isinstance(instance, _Obj) else ""
            if m in ("Close", "Dispose"):
                return None
            return None
        if base_t == "System.Version" or t.startswith("System.Version"):
            def _vnum(v: Any) -> tuple[int, int, int, int]:
                if isinstance(v, _Obj):
                    ex = v.ext
                    if isinstance(ex.get("nums"), (list, tuple)):
                        ns = [int(x or 0) for x in ex["nums"][:4]]
                    else:
                        ns = [int(ex.get(k, 0) or 0) for k in ("major", "minor", "build", "revision")]
                    while len(ns) < 4:
                        ns.append(0)
                    return (ns[0], ns[1], ns[2], ns[3])
                if isinstance(v, str):
                    parts = []
                    for p in v.lstrip("vV").split("."):
                        try:
                            parts.append(int(p))
                        except Exception:
                            parts.append(0)
                    while len(parts) < 4:
                        parts.append(0)
                    return (parts[0], parts[1], parts[2], parts[3])
                return (0, 0, 0, 0)
            a = instance if instance is not None else (args[0] if args else None)
            b = (args[0] if args else None) if instance is not None else (args[1] if len(args) > 1 else None)
            if m in ("get_Major", "get_Minor", "get_Build", "get_Revision"):
                return _vnum(a)[{"get_Major": 0, "get_Minor": 1, "get_Build": 2, "get_Revision": 3}[m]]
            if m == "ToString":
                ns = _vnum(a)
                return ".".join(str(x) for x in ns[:4]) if ns[3] else ".".join(str(x) for x in ns[:3])
            if m in ("CompareTo", "Equals", "op_Equality", "op_Inequality", "op_LessThan", "op_GreaterThan", "op_LessThanOrEqual", "op_GreaterThanOrEqual"):
                va, vb = _vnum(a), _vnum(b)
                eq = int(va == vb)
                if m in ("Equals", "op_Equality"):
                    return eq
                if m == "op_Inequality":
                    return 1 - eq
                if m == "CompareTo":
                    return -1 if va < vb else (1 if va > vb else 0)
                if m == "op_LessThan":
                    return int(va < vb)
                if m == "op_GreaterThan":
                    return int(va > vb)
                if m == "op_LessThanOrEqual":
                    return int(va <= vb)
                return int(va >= vb)
            return None
        if base_t == "System.OperatingSystem" or "OperatingSystem" in base_t:
            if m == "get_VersionString":
                return "Microsoft Windows NT 10.0.19045.0"
            if m == "get_Platform":
                return 2
            if m == "get_Version":
                return _Obj("System.Version", {"major": 10, "minor": 0, "build": 19045})
            if m == "get_ServicePack":
                return ""
            return None
        if base_t in ("System.IO.Path",):
            return self._path_method(m, args)
        if base_t in ("System.IO.File", "System.IO.FileInfo", "System.IO.Directory", "System.IO.DirectoryInfo"):
            return self._file_method(mod, base_t, m, instance, args)
        if base_t in ("System.IO.Stream", "System.IO.MemoryStream") or "MemoryStream" in t or "FileStream" in t or "StreamReader" in t or "StreamWriter" in t or "BinaryReader" in t or "BinaryWriter" in t or "TextWriter" in t or "GZipStream" in t or "DeflateStream" in t or "NetworkStream" in t:
            return self._stream_method(mod, t, base_t, m, instance, args)
        if base_t in ("System.Text.Encoding",) or t.startswith("System.Text.") and "Encoding" in t:
            return self._encoding_method(mod, m, instance, args)
        if "System.Net.WebClient" in t or "HttpClient" in t:
            return self._webclient_method(mod, m, instance, args)
        if "System.Net.Http.HttpResponseMessage" in t or "System.Net.Http.HttpContent" in t or "System.Net.Http.HttpRequestMessage" in t:
            return self._httpresponse_method(mod, t, m, instance, args)
        if "System.Net.WebRequest" in t or "HttpWebRequest" in t or "HttpWebResponse" in t or "WebResponse" in t:
            return self._webrequest_method(mod, t, m, instance, args)
        if any(x in t for x in ("System.Net.Sockets", "NetworkStream")):
            return self._socket_method(mod, t, m, instance, args)
        if "System.Diagnostics.Process" in t:
            return self._process_method(mod, t, m, instance, args)
        if "System.Diagnostics.Debugger" in t:
            if m == "get_IsAttached":
                return 0
            return None
        if "System.Diagnostics.Stopwatch" in t:
            return self._stopwatch_method(mod, t, m, instance, args)
        if "Microsoft.Win32.Registry" in t or t.startswith("Microsoft.Win32.RegistryKey"):
            return self._registry_method(mod, t, m, instance, args)
        if "System.Reflection.Assembly" in t:
            return self._assembly_method(mod, t, m, instance, args)
        if base_t in ("System.Type",) or t.endswith(".Type") or "System.RuntimeType" in t:
            return self._type_method(mod, t, m, instance, args)
        if "System.Activator" in t:
            if m in ("CreateInstance", "CreateInstanceFrom"):
                return self._activator_create(mod, args)
            return None
        if "System.Reflection" in t:
            return self._reflection_method(mod, t, m, instance, args)
        if "ResourceManager" in t:
            return self._resource_method(mod, t, m, instance, args)
        if "ResourceSet" in t:
            return self._resource_set_method(mod, t, m, instance, args)
        if "WindowsFormsApplicationBase" in t:
            return self._vb_app_method(mod, t, m, instance, args)
        if "System.Windows.Forms.Application" in t:
            return self._application_method(mod, m, instance, args)
        if "System.Windows.Forms." in t or "System.ComponentModel." in t:
            return self._winforms_method(mod, t, m, instance, args)
        if "System.Threading.Thread" in t:
            return self._thread_method(mod, m, instance, args)
        if "System.Threading.Interlocked" in t or "System.Threading.Monitor" in t or "System.Threading.Mutex" in t or "System.Threading.EventWaitHandle" in t or "WaitHandle" in t or "System.Threading.Semaphore" in t or "System.Threading.ManualResetEvent" in t or "System.Threading.AutoResetEvent" in t:
            return self._sync_method(mod, t, m, instance, args)
        if any(x in t for x in ("System.Security.Cryptography",)) and "RandomNumber" not in t:
            return self._crypto_method(mod, t, m, instance, args)
        if "System.Linq.Enumerable" in t:
            return self._linq_method(mod, m, instance, args)
        bg = t.split("<", 1)[0]
        if any(x in base_t or x in bg for x in ("IEnumerator", "Enumerator")) and ("MoveNext" in m or "Current" in m or "Reset" in m or "Dispose" in m or "get_Key" in m or "get_Value" in m or "get_Entry" in m):
            if m == "Dispose":
                return None
            return self._enumerator_method(m, instance)
        if "System.Management" in t:
            return self._wmi_method(mod, t, m, instance, args)
        if bg.endswith("HashSet") or "HashSet" in bg:
            return self._set_method(mod, t, m, instance, args)
        if "NameValueCollection" in bg or "NameObjectCollectionBase" in bg:
            return self._dict_method(mod, t, m, instance, args)
        if "System.Collections" in bg and (bg.endswith("List") or bg.endswith("ArrayList") or "ReadOnlyCollection" in bg or bg.endswith("Collection`1") or bg.endswith("Stack") or bg.endswith("Queue") or bg.endswith("IEnumerable") or bg.endswith("ICollection") or bg.endswith("IList") or bg.endswith("IReadOnlyList") or bg.endswith("IReadOnlyCollection") or "Iterator" in bg or "Enumerable" in bg and "IEnumerable" in bg):
            return self._list_method(mod, t, m, instance, args)
        if "System.Collections" in bg and (bg.endswith("Dictionary") or bg.endswith("Hashtable") or "SortedDictionary" in bg or "SortedList" in bg):
            return self._dict_method(mod, t, m, instance, args)
        if "KeyValuePair" in t:
            if m == "get_Key":
                return instance.ext.get("key") if isinstance(instance, _Obj) else None
            if m == "get_Value":
                return instance.ext.get("value") if isinstance(instance, _Obj) else None
            return None
        if "System.Random" in t:
            if m == "Next":
                if not args:
                    return self.next_rand() % 100000
                if len(args) == 1:
                    n = max(1, int(args[0] or 1))
                    return self.next_rand() % n
                lo, hi = int(args[0] or 0), int(args[1] or 1)
                return lo + (self.next_rand() % max(1, hi - lo))
            if m == "NextDouble":
                return (self.next_rand() % 1_000_000) / 1_000_000.0
            return 0
        if base_t == "System.DateTime" or base_t == "System.TimeSpan":
            return self._datetime_method(t, m, instance, args)
        if "System.Guid" in t:
            if m in ("NewGuid", "ToByteArray", "ToString"):
                return "00000000-0000-4000-8000-000000000000" if m == "ToString" else _Array("System.Byte", [0] * 16)
            return None
        if "System.IntPtr" in t or "System.UIntPtr" in t:
            if m == "get_Zero":
                return 0
            if m == "op_Explicit" or m == "ToInt32" or m == "ToInt64":
                v = instance if instance is not None else (args[0] if args else 0)
                if isinstance(v, _Obj):
                    v = v.ext.get("value", 0)
                return int(v or 0)
            return 0
        if "System.Threading.Tasks.Task" in t:
            if m == "Run":
                # 不真正异步，直接执行传入委托并返回已完成任务；否则返回假任务
                action = args[0] if args and isinstance(args[0], _Delegate) else None
                task = _Obj(t, {"action": action, "started": True, "completed": False, "result": None, "continuations": []})
                if action is not None:
                    try:
                        task.ext["result"] = mod._invoke_delegate(action, [])
                    finally:
                        task.ext["completed"] = True
                else:
                    task.ext["completed"] = True
                return task
            if m in ("Delay", "FromResult", "CompletedTask", "get_CompletedTask"):
                return _Obj(t, {"started": True, "completed": True, "result": args[0] if args else None, "continuations": []})
            if m in ("WhenAll", "WhenAny", "WaitAll", "WaitAny"):
                return _Obj(t, {"started": True, "completed": True, "result": args[0] if args else None, "continuations": []})
            if isinstance(instance, _Obj):
                ext = instance.ext
                action = ext.get("action")
                if m in ("Start", "RunSynchronously"):
                    if not ext.get("started"):
                        ext["started"] = True
                        if isinstance(action, _Delegate):
                            try:
                                ext["result"] = mod._invoke_delegate(action, [])
                            finally:
                                ext["completed"] = True
                        else:
                            ext["completed"] = True
                    else:
                        ext["completed"] = True
                    return None
                if m == "Wait":
                    if not ext.get("started") and isinstance(action, _Delegate):
                        ext["started"] = True
                        try:
                            ext["result"] = mod._invoke_delegate(action, [])
                        finally:
                            ext["completed"] = True
                    return 0
                if m in ("get_Result",):
                    if not ext.get("completed") and isinstance(action, _Delegate):
                        ext["started"] = True
                        try:
                            ext["result"] = mod._invoke_delegate(action, [])
                        finally:
                            ext["completed"] = True
                    return ext.get("result")
                if m in ("ContinueWith", "ContinueWithResult"):
                    cb = ext.get("continuations")
                    if isinstance(cb, list) and args and isinstance(args[0], _Delegate):
                        try:
                            mod._invoke_delegate(args[0], [instance])
                        except Exception:
                            pass
                    return instance
                if m == "GetAwaiter":
                    return _Obj("System.Runtime.CompilerServices.TaskAwaiter", {"task": instance})
                if m in ("get_IsCompleted", "get_IsCompletedSuccessfully"):
                    if not ext.get("completed") and isinstance(action, _Delegate):
                        ext["started"] = True
                        try:
                            ext["result"] = mod._invoke_delegate(action, [])
                        finally:
                            ext["completed"] = True
                    return 1
                if m in ("get_IsCanceled", "get_IsFaulted"):
                    return 0
                if m in ("Dispose",):
                    return None
                return None
            if "TaskAwaiter" in t:
                return None
            return None
        if "TaskAwaiter" in t:
            if m == "GetResult":
                return None
            if m == "get_IsCompleted":
                return 1
            return None
        if "System.EventHandler" in t or "EventHandler" in t or t.endswith("Delegate") or t.endswith("Delegate"):
            if m == "Invoke" and isinstance(instance, _Delegate):
                return mod._invoke_delegate(instance, args)
            return None
        if "System.Runtime.CompilerServices.RuntimeHelpers" in t:
            if m == "InitializeArray":
                return self._initialize_array(mod, args)
            if m == "GetObjectValue":
                return args[0] if args else None
            return None
        if "System.Runtime.InteropServices.Marshal" in t:
            return self._marshal_method(mod, m, args)
        if "System.Reflection.Emit" in t:
            return self._emit_method(mod, t, m, instance, args)
        if "System.Security.Principal.WindowsIdentity" in t:
            if m == "GetCurrent":
                return _Obj(t, {"name": "kyle"})
            if m == "get_Name":
                return "DESKTOP-K7Q2M1\\kyle"
            if m == "get_IsAuthenticated":
                return 1
            return None
        if "System.Security.Principal.WindowsPrincipal" in t:
            if m == "IsInRole":
                return 1
            return None
        if "System.Configuration" in t:
            if m == "Synchronized":
                return args[0] if args else None
            return _Obj(t, {"values": {}})
        if "System.Diagnostics.EventLog" in t:
            return None
        if "System.IO.Compression" in t:
            return None
        if "System.Reflection.StrongNameKeyPair" in t:
            return None
        if "System.Runtime.Versioning" in t or "System.Runtime.CompilerServices" in t or "System.Diagnostics.DebuggerBrowsable" in t or "System.ComponentModel" in t or "System.CodeDom.Compiler" in t or "System.Reflection." in t and m == ".ctor":
            return _Obj(t)
        if "System.Net.Dns" in t:
            if m == "GetHostAddresses":
                ev = self.emit("network", "getaddrinfo", str(args[0]) if args else "", action="dns", host=str(args[0]) if args else "")
                self.api_names["getaddrinfo"] += 1
                return _Array("System.Net.IPAddress", [_Obj("System.Net.IPAddress", {"ip": "203.0.113.10"})])
            if m == "GetHostName":
                return "DESKTOP-K7Q2M1"
            return None
        if "System.Net.IPAddress" in t:
            if m == "Parse":
                return _Obj(t, {"ip": str(args[0]) if args else ""})
            return _Obj(t, {"ip": "127.0.0.1"})
        if "System.Text.RegularExpressions.Regex" in t:
            return self._regex_method(mod, m, instance, args)
        if "System.Security.SecureString" in t or "System.Runtime.InteropServices.Marshal" in t:
            return None
        if "System.ComponentModel.BackgroundWorker" in t:
            return None
        if "System.Resources" in t:
            return self._resource_method(mod, t, m, instance, args)
        if "System.Security.Cryptography.ProtectedData" in t:
            return args[0] if args else None
        if "System.Windows.Forms" in t or "System.Drawing" in t:
            return self._winforms_method(mod, t, m, instance, args)
        if "System.Management" in t:
            return _Obj(t, {"query": args[0] if args else ""})
        if "Microsoft.VisualBasic" in t:
            return self._vb_method(mod, t, m, instance, args)
        if "System.AppDomain" in t:
            if m == "get_CurrentDomain":
                return _Obj(t, {"basedir": "C:\\dreamav\\"})
            if m == "get_BaseDirectory":
                return "C:\\dreamav\\"
            if m in ("get_FriendlyName", "FriendlyName"):
                return self.name
            if m == "get_RelativeSearchPath":
                return ""
            if m in ("Load",):
                return self._assembly_method(mod, "System.Reflection.Assembly", "Load", None, args)
            if m == "GetAssemblies":
                return _Array("System.Reflection.Assembly", [_Obj("System.Reflection.Assembly", {"module": mod, "name": self.name})])
            return None
        if "System.GC" in t or "System.Runtime.GCSettings" in t:
            return None
        if "System.Threading.CancellationToken" in t:
            return None
        # System.Diagnostics.StackTrace/StackFrame：此前统一走未建模默认返回，
        # 接入真实对象后会让部分样本在反射/帧处理分支异常退出，暂不启用。
        if "System.Diagnostics.FileVersionInfo" in base_t:
            return _Obj(base_t, {"file": args[0] if args else ""})
        if "System.IO.DriveInfo" in t:
            return self._driveinfo_method(m, instance, args)
        if "System.StringComparer" in t:
            return _Obj(t)
        # 未知方法：记录未建模，返回默认值
        if m and not m.startswith(".") and not m.startswith("<"):
            short = f"{base_t}.{m}"
            self.unmodeled[short] += 1
        return self._default_return(ret)

    def _default_return(self, ret: str) -> Any:
        t = (ret or "").replace("ref ", "")
        if not t or t == "System.Void":
            return None
        if t == "System.String":
            return ""
        if t == "System.Boolean":
            return 0
        if t.endswith("[]"):
            return _Array(t[:-2], [])
        if t in ("System.Int32", "System.Int64", "System.UInt32", "System.UInt64", "System.Int16", "System.Byte", "System.SByte", "System.Char", "System.IntPtr", "System.UIntPtr"):
            return 0
        if t in ("System.Single", "System.Double"):
            return 0.0
        return None

    # ---- 字符串/集合/IO 等实现（在后续方法区展开） ----
    def _string_method(self, mod: CilModule, m: str, instance: Any, args: list[Any], *, param_types: list[str] | None = None) -> Any:
        s = instance if isinstance(instance, str) else ""
        pt = param_types or []

        def _txt(v: Any) -> str:
            # 对 char/byte/char[]/byte[] 与托管对象做语义转换，避免 str(_Array)
            # 把字符数组输出成十进制码点或对象 repr。
            if isinstance(v, (str, _Array, bytes, bytearray, _Obj, _Box, _Ref)):
                return self._arg_str(v)
            if isinstance(v, bool):
                return "True" if v else "False"
            return "" if v is None else str(v)

        try:
            if m in ("Intern", "IsInterned"):
                return _txt(args[0]) if args else ""
            if m in ("get_Length", "Length"):
                return len(s)
            if m == "get_Chars":
                i = int(args[0] or 0)
                return s[i] if 0 <= i < len(s) else "\x00"
            if m == "Substring":
                start = int(args[0] or 0)
                if len(args) > 1:
                    return s[start:start + int(args[1] or 0)]
                return s[start:]
            if m in ("ToLower", "ToLowerInvariant"):
                return s.lower()
            if m in ("ToUpper", "ToUpperInvariant"):
                return s.upper()
            if m == "Trim":
                return s.strip()
            if m == "TrimStart":
                return s.lstrip()
            if m == "TrimEnd":
                return s.rstrip()
            if m in ("Contains",):
                return 1 if str(args[0]) in s else 0
            if m == "StartsWith":
                return 1 if s.startswith(str(args[0])) else 0
            if m == "EndsWith":
                return 1 if s.endswith(str(args[0])) else 0
            if m == "IndexOf":
                sub = str(args[0]) if args else ""
                start = int(args[-1]) if len(args) > 1 and isinstance(args[-1], int) else 0
                return s.find(sub, start)
            if m == "LastIndexOf":
                return s.rfind(str(args[0]) if args else "")
            if m == "Replace":
                if len(args) >= 2:
                    return s.replace(str(args[0]), str(args[1]))
                return s
            if m == "Split":
                if not args:
                    return _Array("System.String", s.split())
                sep = args[0]
                if isinstance(sep, _Array):
                    seps = [str(x) for x in sep.items]
                elif isinstance(sep, str):
                    seps = [sep]
                else:
                    seps = [" "]
                if len(seps) == 1 and seps[0] == "":
                    return _Array("System.String", list(s))
                parts = re.split("|".join(re.escape(x) for x in seps), s)
                return _Array("System.String", parts)
            if m == "Join":
                sep = _txt(args[0]) if args else ""
                arr = args[1] if len(args) > 1 else None
                if isinstance(arr, _Array):
                    if arr.elem in ("System.Char", "System.UInt16"):
                        return sep.join(chr(int(x or 0) & 0xFFFF) for x in arr.items)
                    if arr.elem in ("System.Byte", "System.SByte"):
                        return sep.join(str(int(x or 0) & 0xFF) for x in arr.items)
                    return sep.join(_txt(x) for x in arr.items)
                if isinstance(arr, (list, tuple)):
                    return sep.join(_txt(x) for x in arr)
                return sep.join(_txt(x) for x in args[1:])
            if m == "Concat":
                out = []
                for a in args:
                    if isinstance(a, _Array):
                        if a.elem in ("System.Char", "System.UInt16"):
                            out.append("".join(chr(int(x or 0) & 0xFFFF) for x in a.items if x is not None))
                        elif a.elem in ("System.Byte", "System.SByte"):
                            out.append(self._arg_str(a))
                        else:
                            out.append("".join(_txt(x) for x in a.items))
                    else:
                        out.append(_txt(a))
                return "".join(out)
            if m == "Format":
                fmt = _txt(args[0]) if args else ""
                rest = list(args[1:])
                if rest and isinstance(rest[0], _Array):
                    rest = rest[0].items
                try:
                    return fmt.format(*[_txt(x) for x in rest])
                except Exception:
                    return fmt
            if m in ("Equals", "op_Equality"):
                a = instance if instance is not None else (args[0] if args else None)
                b = args[0] if instance is not None else (args[1] if len(args) > 1 else None)
                return 1 if str(a) == str(b) else 0
            if m in ("op_Inequality",):
                a = args[0] if args else None
                b = args[1] if len(args) > 1 else None
                return 0 if str(a) == str(b) else 1
            if m in ("IsNullOrEmpty",):
                return 1 if not args or not args[0] else 0
            if m in ("IsNullOrWhiteSpace",):
                return 1 if not args or not str(args[0]).strip() else 0
            if m == "ToCharArray":
                return _Array("System.Char", list(s))
            if m == "GetEnumerator":
                return _Obj("System.CharEnumerator", {"items": list(s), "idx": -1, "text": s})
            if m == "Clone":
                return s
            if m == "CopyTo":
                # String.CopyTo(sourceIndex, destination, destinationIndex, count)
                si = int(args[0] or 0) if args else 0
                dst = args[1] if len(args) > 1 else None
                di = int(args[2] or 0) if len(args) > 2 else 0
                cnt = int(args[3] or 0) if len(args) > 3 else len(s) - si
                if isinstance(dst, _Array):
                    for i, ch in enumerate(s[si:si + cnt]):
                        if 0 <= di + i < len(dst.items):
                            dst.items[di + i] = ch
                return None
            if m == "PadLeft":
                n = int(args[0] or 0)
                c = str(args[1]) if len(args) > 1 else " "
                return s.rjust(n, c[:1] or " ")
            if m == "PadRight":
                n = int(args[0] or 0)
                c = str(args[1]) if len(args) > 1 else " "
                return s.ljust(n, c[:1] or " ")
            if m == "Remove":
                start = int(args[0] or 0)
                if len(args) > 1:
                    return s[:start] + s[start + int(args[1] or 0):]
                return s[:start]
            if m == "Insert":
                return s[:int(args[0] or 0)] + str(args[1]) + s[int(args[0] or 0):]
            if m == "GetHashCode":
                return hash(s) & 0x7FFFFFFF
            if m == "ToString":
                return s
            if m == "Clone":
                return s
            if m == "CompareTo":
                return (s > str(args[0])) - (s < str(args[0]))
            if m == "op_Addition":
                return str(args[0] or "") + str(args[1] or "")
        except Exception:
            return self._default_return("System.String")
        return None

    def _stringbuilder_method(self, m: str, instance: Any, args: list[Any], *, param_types: list[str] | None = None) -> Any:
        if not isinstance(instance, _Obj):
            return None
        ext = instance.ext
        pt = param_types or []

        def _part(a: Any, typ: str = "") -> str:
            if isinstance(a, _Array):
                return self._arg_str(a)
            if isinstance(a, (bytes, bytearray, _Obj, _Box, _Ref)):
                return self._arg_str(a)
            if isinstance(a, int):
                if "Char" in typ or (typ == "" and 0 <= a <= 0xFFFF and m == "Append" and len(args) == 1 and False):
                    return chr(a & 0xFFFF)
                return str(a)
            return "" if a is None else str(a)
        if m in (".ctor", "Clear"):
            ext["text"] = ""
            return None
        if m == "set_Length":
            n = max(0, int(args[0] or 0)) if args else 0
            s = str(ext.get("text", ""))
            ext["text"] = s[:n] + ("\x00" * max(0, n - len(s)))
            return None
        if m in ("get_Chars", "get_Item"):
            s = str(ext.get("text", ""))
            i = int(args[0] or 0) if args else 0
            return s[i] if 0 <= i < len(s) else "\x00"
        if m == "set_Chars":
            s = str(ext.get("text", ""))
            i = int(args[0] or 0) if args else 0
            if 0 <= i < len(s):
                typ = pt[1] if len(pt) > 1 else ""
                ext["text"] = s[:i] + _part(args[1] if len(args) > 1 else "", typ)[:1] + s[i + 1:]
            return None
        if m == "Remove":
            s = str(ext.get("text", ""))
            i = max(0, int(args[0] or 0)) if args else 0
            n = max(0, int(args[1] or 0)) if len(args) > 1 else len(s) - i
            ext["text"] = s[:i] + s[i + n:]
            return instance
        if m == "Insert":
            s = str(ext.get("text", ""))
            i = max(0, int(args[0] or 0)) if args else 0
            typ = pt[1] if len(pt) > 1 else ""
            text = _part(args[1] if len(args) > 1 else "", typ)
            ext["text"] = s[:i] + text + s[i:]
            return instance
        if m in ("Append", "AppendFormat", "AppendLine"):
            s = ext.get("text", "")
            if m == "AppendLine":
                s += ("" if not args else _part(args[0], pt[0] if pt else "")) + "\n"
            elif m == "AppendFormat":
                fmt = _part(args[0], pt[0] if pt else "") if args else ""
                rest = list(args[1:])
                if rest and isinstance(rest[0], _Array):
                    rest = rest[0].items
                try:
                    s += fmt.format(*[_part(x) for x in rest])
                except Exception:
                    s += fmt
            else:
                first = args[0] if args else None
                typ0 = pt[0] if pt else ""
                if isinstance(first, str) and len(first) == 1 and len(args) > 1 and isinstance(args[1], int):
                    s += first * max(0, min(args[1], 1_000_000))
                else:
                    for i, a in enumerate(args):
                        typ = pt[i] if i < len(pt) else ""
                        s += _part(a, typ)
            ext["text"] = s
            return instance
        if m == "ToString":
            if len(args) >= 2:
                s = str(ext.get("text", ""))
                st, ln = int(args[0] or 0), int(args[1] or 0)
                return s[st:st + ln]
            return str(ext.get("text", ""))
        if m == "get_Length":
            return len(str(ext.get("text", "")))
        if m == "Replace":
            ext["text"] = str(ext.get("text", "")).replace(str(args[0]), str(args[1]))
            return instance
        if m == "Clear":
            ext["text"] = ""
            return instance
        return None

    def _primitive_method(self, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        v = instance if instance is not None else (args[0] if args else 0)
        if "System.Char" in t:
            def _ch(x: Any) -> str:
                if isinstance(x, str):
                    return x[:1] or "\x00"
                try:
                    return chr(int(x or 0) & 0xFFFF)
                except Exception:
                    return "\x00"
            ch = _ch(v)
            if m == "IsWhiteSpace":
                return 1 if ch.isspace() or ch == "\ufeff" else 0
            if m == "IsDigit":
                return 1 if ch.isdigit() else 0
            if m == "IsLetter":
                return 1 if ch.isalpha() else 0
            if m == "IsLetterOrDigit":
                return 1 if ch.isalnum() else 0
            if m == "IsUpper":
                return 1 if ch.isupper() else 0
            if m == "IsLower":
                return 1 if ch.islower() else 0
            if m == "IsControl":
                import unicodedata
                return 1 if unicodedata.category(ch) in ("Cc", "Cf") else 0
            if m == "IsPunctuation":
                import unicodedata
                return 1 if unicodedata.category(ch).startswith("P") else 0
            if m == "IsSymbol":
                import unicodedata
                return 1 if unicodedata.category(ch).startswith("S") else 0
            if m == "IsNumber":
                import unicodedata
                return 1 if unicodedata.category(ch).startswith("N") else 0
            if m == "IsSeparator":
                import unicodedata
                return 1 if unicodedata.category(ch) in ("Zs", "Zl", "Zp") else 0
            if m in ("IsSurrogate", "IsHighSurrogate", "IsLowSurrogate"):
                o = ord(ch)
                if m == "IsHighSurrogate":
                    return 1 if 0xD800 <= o <= 0xDBFF else 0
                if m == "IsLowSurrogate":
                    return 1 if 0xDC00 <= o <= 0xDFFF else 0
                return 1 if 0xD800 <= o <= 0xDFFF else 0
            if m in ("ToLower", "ToLowerInvariant"):
                return ch.lower()
            if m in ("ToUpper", "ToUpperInvariant"):
                return ch.upper()
            if m in ("GetNumericValue",):
                return int(ch) if ch.isdigit() else -1
            if m in ("ToInt32",):
                return ord(ch)
            if m == "Parse":
                s = str(args[0]) if args else ""
                return s[0] if s else "\x00"
            if m == "TryParse" and len(args) > 1 and isinstance(args[1], _Ref):
                s = str(args[0]) if args else ""
                if s:
                    args[1].set(s[0])
                    return 1
                return 0
            if m == "ToString":
                return ch
        if m == "ToString":
            if isinstance(v, int) and len(args) >= 1:
                a0 = args[0]
                if isinstance(a0, str):
                    fmt = a0.strip()
                    try:
                        if fmt in ("x2", "X2"):
                            return format(v & 0xFF, fmt)
                        if fmt in ("x", "X"):
                            return format(v, fmt)
                        if fmt in ("x4", "X4", "x8", "X8"):
                            return format(v, fmt)
                        if fmt and fmt[0] in ("d", "D"):
                            return str(v).zfill(int(fmt[1:] or 0))
                        if fmt in ("n0", "N0"):
                            return f"{v:,}"
                        if fmt in ("f2", "F2"):
                            return f"{float(v):.2f}"
                    except Exception:
                        pass
                    return str(v)
                try:
                    base = int(a0 or 10)
                    if base == 16:
                        return format(v & 0xFFFFFFFF, "x")
                    if base == 2:
                        return format(v & 0xFFFFFFFF, "b")
                except Exception:
                    pass
            if isinstance(v, float):
                if args and isinstance(args[0], str):
                    try:
                        return format(v, args[0])
                    except Exception:
                        pass
                return str(v)
            if isinstance(v, int):
                return str(v)
            return str(v if v is not None else 0)
        if m == "TryParse" or m == "Parse":
            s = str(args[0]) if args else ""
            try:
                iv = int(s.strip() or "0", 0)
            except Exception:
                try:
                    iv = int(float(s.strip() or "0"))
                except Exception:
                    iv = 0
            if m == "TryParse":
                ref = args[1] if len(args) > 1 else None
                if isinstance(ref, _Ref):
                    ref.set(iv)
                return 1 if s.strip().lstrip("-+").isdigit() else 0
            return iv
        if m.startswith("CompareTo"):
            b = args[0] if args else 0
            return (v > b) - (v < b)
        if m == "Equals":
            return 1 if v == (args[0] if args else None) else 0
        if m == "GetHashCode":
            return int(v or 0) & 0x7FFFFFFF
        return None

    def _convert_method(self, m: str, args: list[Any]) -> Any:
        a = args[0] if args else None
        try:
            if m == "FromBase64String":
                raw = str(a or "").strip()
                pad = "=" * ((4 - len(raw) % 4) % 4)
                try:
                    b = base64.b64decode(raw + pad)
                except Exception:
                    b = b""
                return _Array("System.Byte", list(b))
            if m == "ToBase64String":
                if isinstance(a, _Array):
                    b = bytes(int(x or 0) & 0xFF for x in a.items)
                elif isinstance(a, (bytes, bytearray)):
                    b = bytes(a)
                else:
                    b = b""
                return base64.b64encode(b).decode("ascii")
            if m in ("ToInt32", "ToInt64", "ToUInt32", "ToUInt16", "ToInt16", "ToByte", "ToSByte"):
                if isinstance(a, str):
                    base = 0
                    if len(args) > 1 and args[1] is not None:
                        try:
                            base = int(args[1])
                        except Exception:
                            base = 0
                    if base in (2, 8, 10, 16):
                        try:
                            return int(a.strip(), base)
                        except Exception:
                            pass
                    try:
                        return int(a.strip(), 0)
                    except Exception:
                        try:
                            return int(float(a.strip() or "0"))
                        except Exception:
                            return 0
                if isinstance(a, (bytes, bytearray)):
                    return int.from_bytes(a[:4], "little")
                return int(a or 0)
            if m in ("ToString",):
                if isinstance(a, _Array):
                    return "".join(str(x) for x in a.items)
                if isinstance(a, (int, float)):
                    base = int(args[1] or 10) if len(args) > 1 else 10
                    if base == 16:
                        return format(int(a) & 0xFFFFFFFF, "x")
                    if base == 2:
                        return format(int(a) & 0xFFFFFFFF, "b")
                    return str(a)
                return "" if a is None else str(a)
            if m in ("ToBoolean", "ToChar"):
                return bool(a) if m == "ToBoolean" else (ord(str(a)[0]) if a else 0)
            if m == "ToDouble" or m == "ToSingle":
                return float(a or 0)
        except Exception:
            return 0
        return 0 if not m.startswith("To") else 0

    def _math_method(self, m: str, args: list[Any]) -> Any:
        import math
        try:
            if m in ("Abs",):
                return abs(args[0])
            if m in ("Min",):
                return min(args[0], args[1])
            if m in ("Max",):
                return max(args[0], args[1])
            if m == "Floor":
                return math.floor(float(args[0]))
            if m == "Ceiling":
                return math.ceil(float(args[0]))
            if m == "Round":
                return round(float(args[0]), int(args[1]) if len(args) > 1 else 0)
            if m == "Truncate":
                return math.trunc(float(args[0]))
            if m == "Sqrt":
                return math.sqrt(float(args[0]))
            if m == "Pow":
                return float(args[0]) ** float(args[1])
            if m == "Exp":
                return math.exp(float(args[0]))
            if m == "Log":
                if len(args) > 1:
                    return math.log(float(args[0]), float(args[1]))
                return math.log(float(args[0]))
            if m == "Log10":
                return math.log10(float(args[0]))
            if m == "Log2":
                return math.log2(float(args[0]))
            if m == "Sin":
                return math.sin(float(args[0]))
            if m == "Cos":
                return math.cos(float(args[0]))
            if m == "Tan":
                return math.tan(float(args[0]))
            if m == "Asin":
                return math.asin(float(args[0]))
            if m == "Acos":
                return math.acos(float(args[0]))
            if m == "Atan":
                return math.atan(float(args[0]))
            if m == "Atan2":
                return math.atan2(float(args[0]), float(args[1]))
            if m == "Sinh":
                return math.sinh(float(args[0]))
            if m == "Cosh":
                return math.cosh(float(args[0]))
            if m == "Tanh":
                return math.tanh(float(args[0]))
            if m == "Sign":
                v = float(args[0])
                return (v > 0) - (v < 0)
            if m == "IEEERemainder":
                return math.remainder(float(args[0]), float(args[1]))
            if m == "BigMul":
                return int(args[0] or 0) * int(args[1] or 0)
            if m == "DivRem":
                a, b = int(args[0] or 0), int(args[1] or 1)
                q = int(a / b) if b else 0
                r = a - q * b
                ref = args[2] if len(args) > 2 else None
                if isinstance(ref, _Ref):
                    ref.set(r)
                return q
        except Exception:
            return 0
        return 0

    def _bitconverter_method(self, m: str, args: list[Any]) -> Any:
        try:
            if m == "get_IsLittleEndian":
                return 1
            if m == "ToString":
                a = args[0]
                start = int(args[1] or 0) if len(args) > 1 else 0
                if isinstance(a, _Array):
                    seq = a.items[max(0, start):]
                    if len(args) > 2:
                        seq = seq[:max(0, int(args[2] or 0))]
                    return "-".join(f"{int(x or 0) & 0xFF:02X}" for x in seq[:64])
                if isinstance(a, (bytes, bytearray)):
                    seq = a[max(0, start):]
                    if len(args) > 2:
                        seq = seq[:max(0, int(args[2] or 0))]
                    return "-".join(f"{x:02X}" for x in seq[:64])
                return ""
            if m == "GetBytes":
                v = args[0]
                if isinstance(v, bool):
                    return _Array("System.Byte", [1 if v else 0])
                if isinstance(v, int):
                    size = 4 if -0x80000000 <= v <= 0x7FFFFFFF else 8
                    return _Array("System.Byte", list((v & ((1 << (size * 8)) - 1)).to_bytes(size, "little")))
                if isinstance(v, float):
                    return _Array("System.Byte", list(struct.pack("<d", float(v))))
                return _Array("System.Byte", [0] * 8)
            if m in (
                "ToBoolean", "ToChar", "ToInt16", "ToUInt16", "ToInt32", "ToUInt32",
                "ToInt64", "ToUInt64", "ToSingle", "ToDouble",
            ):
                a = args[0]
                offset = int(args[1] or 0) if len(args) > 1 else 0
                if offset < 0:
                    return 0
                raw: bytes
                if isinstance(a, _Array):
                    items = a.items
                    if isinstance(items, (bytes, bytearray, memoryview)):
                        raw = bytes(items)[offset:]
                    else:
                        raw = bytes(int(x or 0) & 0xFF for x in items[offset:])
                elif isinstance(a, (bytes, bytearray, memoryview)):
                    raw = bytes(a)[offset:]
                else:
                    return 0
                sizes = {
                    "ToBoolean": 1, "ToChar": 2, "ToInt16": 2, "ToUInt16": 2,
                    "ToInt32": 4, "ToUInt32": 4, "ToInt64": 8, "ToUInt64": 8,
                    "ToSingle": 4, "ToDouble": 8,
                }
                n = sizes.get(m, 4)
                chunk = raw[:n]
                if len(chunk) < n:
                    return 0
                if m == "ToBoolean":
                    return 1 if chunk[0] else 0
                if m == "ToChar":
                    return int.from_bytes(chunk, "little")
                if m == "ToSingle":
                    return struct.unpack("<f", chunk)[0]
                if m == "ToDouble":
                    return struct.unpack("<d", chunk)[0]
                return int.from_bytes(chunk, "little", signed=m.startswith("ToInt"))
        except Exception:
            return 0
        return 0

    def _array_method(self, mod: CilModule, m: str, instance: Any, args: list[Any]) -> Any:
        if m == "Clear":
            arr = args[0] if args else None
            if isinstance(arr, _Array):
                arr.items[:] = [mod._default_local(arr.elem)] * len(arr.items)
            return None
        if m == "Copy":
            src = args[0] if args else None
            si = di = 0
            n = 0
            dst = None
            if len(args) == 3:
                dst = args[1]
                n = int(_num(args[2]))
            elif len(args) >= 5:
                si = int(_num(args[1]))
                dst = args[2]
                di = int(_num(args[3]))
                n = int(_num(args[4]))
            elif len(args) == 2 and isinstance(args[1], _Array):
                dst = args[1]
                n = min(len(src.items) if isinstance(src, _Array) else 0, len(dst.items))
            if isinstance(src, _Array) and isinstance(dst, _Array):
                if n <= 0:
                    n = min(len(src.items) - si, len(dst.items) - di)
                n = max(0, min(n, len(src.items) - si, len(dst.items) - di))
                if n > 0:
                    if isinstance(dst.items, bytearray):
                        if isinstance(src.items, bytearray):
                            dst.items[di:di + n] = src.items[si:si + n]
                        elif isinstance(src.items, (bytes, memoryview)):
                            dst.items[di:di + n] = src.items[si:si + n]
                        else:
                            dst.items[di:di + n] = bytes(
                                int(v or 0) & 0xFF for v in src.items[si:si + n]
                            )
                    else:
                        chunk = list(src.items[si:si + n])
                        dst.items[di:di + n] = chunk
            return None
        if m == "CreateInstance":
            tn = ""
            if args and isinstance(args[0], _TypeRefObj):
                tn = args[0].name
                n = int(args[1] or 0) if len(args) > 1 else 0
            else:
                tn = str(args[1]) if len(args) > 1 else "System.Object"
                n = int(args[2] or 0) if len(args) > 2 else 0
            return _Array(tn, [mod._default_local(tn)] * max(0, min(n, 1_000_000)))
        if m == "get_Length":
            return len(instance.items) if isinstance(instance, _Array) else 0
        if m == "Resize":
            ref = args[0] if args else None
            n = int(args[1] or 0) if len(args) > 1 else 0
            old = ref.get() if isinstance(ref, _Ref) else None
            elem = old.elem if isinstance(old, _Array) else "System.Object"
            items = list(old.items) if isinstance(old, _Array) else []
            items = items[:n] + [mod._default_local(elem)] * max(0, n - len(items))
            if isinstance(ref, _Ref):
                ref.set(_Array(elem, items))
            return None
        if m == "IndexOf":
            arr = args[0] if len(args) != 2 else instance
            val = args[1] if len(args) != 2 else args[0]
            if isinstance(arr, _Array):
                for i, x in enumerate(arr.items):
                    if x == val:
                        return i
            return -1
        if m in ("Reverse", "Sort"):
            arr = args[0] if args else None
            if isinstance(arr, _Array):
                idx = int(_num(args[1])) if len(args) > 1 and not isinstance(args[1], (_Array, _Obj, _Delegate, _TypeRefObj, str, bytes, bytearray)) else 0
                if len(args) > 2 and not isinstance(args[2], (_Array, _Obj, _Delegate, _TypeRefObj, str, bytes, bytearray)):
                    ln = int(_num(args[2]))
                else:
                    ln = len(arr.items) - idx
                if ln < 0 or idx < 0:
                    return None
                sub = arr.items[idx:idx + ln]
                if m == "Reverse":
                    sub.reverse()
                else:
                    try:
                        sub.sort()
                    except Exception:
                        try:
                            sub.sort(key=lambda x: str(x))
                        except Exception:
                            pass
                arr.items[idx:idx + ln] = sub
            return None
        if m in ("ConstrainedCopy",):
            return self._array_method(mod, "Copy", instance, args)
        if m in ("Exists", "Find", "FindIndex", "FindLast", "FindLastIndex", "TrueForAll", "ForEach"):
            arr = args[0] if args else None
            dlg = args[1] if len(args) > 1 else None
            if not isinstance(arr, _Array) or not isinstance(dlg, _Delegate):
                return 0 if m in ("Exists", "TrueForAll", "FindIndex", "FindLastIndex") else None
            seq = list(enumerate(arr.items))
            if m in ("FindLast", "FindLastIndex"):
                seq.reverse()
            for i, item in seq:
                try:
                    hit = mod._invoke_delegate(dlg, [item])
                except Exception:
                    hit = 0
                if m == "ForEach":
                    continue
                if hit:
                    return i if "Index" in m else item
            return -1 if "Index" in m else (1 if m in ("Exists", "TrueForAll") else None)
        if m == "GetLowerBound" or m == "GetUpperBound":
            return 0 if m == "GetLowerBound" else 0 if not isinstance(instance, _Array) else max(0, len(instance.items) - 1)
        return None

    def _driveinfo_method(self, m: str, instance: Any, args: list[Any]) -> Any:
        def mk(name: str = "C:\\", label: str = "Windows") -> _Obj:
            return _Obj("System.IO.DriveInfo", {
                "drive": name, "volume_label": label, "drive_format": "NTFS", "drive_type": 3,
                "is_ready": 1,
            })
        if m == "GetDrives":
            return _Array("System.IO.DriveInfo", [mk("C:\\", "Windows"), mk("D:\\", "Data")])
        if "DriveInfo" not in (getattr(instance, "type", "") or "") and not isinstance(instance, _Obj):
            return None
        ext = instance.ext if isinstance(instance, _Obj) else {}
        d = str(ext.get("drive", "C:\\"))
        if m in ("get_Name", "ToString"):
            return d
        if m in ("get_TotalSize",):
            return 512 * 1024 * 1024 * 1024 if d.upper().startswith("C") else 1024 * 1024 * 1024 * 1024
        if m in ("get_TotalFreeSpace", "get_AvailableFreeSpace"):
            return 216 * 1024 * 1024 * 1024 if d.upper().startswith("C") else 640 * 1024 * 1024 * 1024
        if m in ("get_VolumeLabel",):
            return str(ext.get("volume_label", "Windows"))
        if m in ("get_DriveFormat",):
            return "NTFS"
        if m in ("get_DriveType",):
            return 3  # Fixed
        if m in ("get_IsReady",):
            return 1
        if m in ("get_RootDirectory",):
            return d if d.endswith("\\") else d + "\\"
        return None

    def _wmi_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        q = ""
        if m in ("get_Query", "get_QueryString"):
            return instance.ext.get("query", "") if isinstance(instance, _Obj) else ""
        if "ManagementObjectSearcher" in t:
            if m in ("Get", "get_Get"):
                qraw = instance.ext.get("query", "") if isinstance(instance, _Obj) else ""
                if isinstance(instance, _Obj) and instance.ext.get("query_obj"):
                    qraw = str(instance.ext["query_obj"].ext.get("query", qraw))
                props = {
                    "name": "NVIDIA GeForce RTX 3060",
                    "manufacturer": "Dell Inc.",
                    "model": "OptiPlex 7090",
                    "systemproductname": "OptiPlex 7090",
                    "systemmanufacturer": "Dell Inc.",
                    "totalphysicalmemory": 16 * 1024 ** 3,
                    "numberofprocessors": 1,
                    "numberoflogicalprocessors": 8,
                    "processorid": "BFEBFBFF000906EA",
                    "version": "1.2.3",
                    "smbiosbiosversion": "1.2.3",
                    "serialnumber": "5D8F9A2",
                    "caption": "Microsoft Windows 10 Pro",
                    "description": "Intel64 Family 6 Model 167 Stepping 1",
                    "deviceid": "Disk #0, Partition #0",
                    "volumename": "Windows",
                    "size": 512 * 1024 ** 3,
                    "filesystem": "NTFS",
                    "adapterram": 12 * 1024 ** 3,
                    "videoprocessor": "NVIDIA GeForce RTX 3060",
                }
                low = qraw.lower()
                if "win32_bios" in low:
                    obj = _Obj("System.Management.ManagementObject", {"props": {"Manufacturer": "Dell Inc.", "SMBIOSBIOSVersion": "1.2.3", "Version": "DELL  1.2.3", "SerialNumber": "5D8F9A2", "ReleaseDate": "20220512000000.000000+000"}})
                elif "win32_processor" in low:
                    obj = _Obj("System.Management.ManagementObject", {"props": {"Name": "Intel(R) Core(TM) i7-11700 @ 2.50GHz", "Manufacturer": "GenuineIntel", "NumberOfCores": 8, "NumberOfLogicalProcessors": 8, "ProcessorId": "BFEBFBFF000906EA", "Description": "Intel64 Family 6 Model 167 Stepping 1"}})
                elif "win32_computer" in low:
                    obj = _Obj("System.Management.ManagementObject", {"props": {"Manufacturer": "Dell Inc.", "Model": "OptiPlex 7090", "TotalPhysicalMemory": 16 * 1024 ** 3, "NumberOfLogicalProcessors": 8, "UserName": "DESKTOP-K7Q2M1\\kyle"}})
                elif "win32_video" in low:
                    obj = _Obj("System.Management.ManagementObject", {"props": {"Name": "NVIDIA GeForce RTX 3060", "AdapterRAM": 12 * 1024 ** 3, "VideoProcessor": "NVIDIA GeForce RTX 3060", "DriverVersion": "31.0.15.3699"}})
                elif "win32_disk" in low or "win32_logicaldisk" in low:
                    obj = _Obj("System.Management.ManagementObject", {"props": {"Model": "Samsung SSD 980 PRO 512GB", "Size": 512 * 1024 ** 3, "DeviceID": "C:", "VolumeName": "Windows", "FileSystem": "NTFS", "SerialNumber": "50026B7282A1B3C4"}})
                else:
                    obj = _Obj("System.Management.ManagementObject", {"props": props})
                return _Obj("System.Management.ManagementObjectCollection", {"items": [obj]})
            if m == "get_Scope":
                return _Obj("System.Management.ManagementScope", {})
            if m in ("Dispose",):
                return None
            return None
        if "ManagementObjectCollection" in t:
            items = instance.ext.get("items", []) if isinstance(instance, _Obj) else []
            if m == "GetEnumerator":
                return _Obj("System.Management.ManagementObjectEnumerator", {"items": list(items), "idx": -1})
            if m == "get_Count":
                return len(items)
            if m in ("Dispose",):
                return None
            return None
        if "Enumerator" in t or "Enumerator" in m:
            items = instance.ext.get("items", []) if isinstance(instance, _Obj) else []
            if m == "MoveNext":
                idx = instance.ext.get("idx", -1) + 1
                instance.ext["idx"] = idx
                return 1 if idx < len(items) else 0
            if m in ("get_Current", "Current"):
                idx = instance.ext.get("idx", 0)
                return items[idx] if 0 <= idx < len(items) else None
            if m in ("Reset",):
                if isinstance(instance, _Obj):
                    instance.ext["idx"] = -1
                return None
            if m == "Dispose":
                return None
            return None
        if "ManagementObject" in t or "ManagementBaseObject" in t:
            props = {}
            if isinstance(instance, _Obj):
                props = instance.ext.get("props", {})
            if m in ("get_Item", "GetPropertyValue"):
                k = str(args[0]) if args else ""
                for pk, pv in props.items():
                    if pk.lower() == k.lower():
                        return pv
                return props.get(k.lower())
            if m in ("get_Properties", "get_SystemProperties"):
                arr = [_Obj("System.Management.PropertyData", {"name": k, "value": v}) for k, v in props.items()]
                return _Obj("System.Management.ManagementObjectCollection", {"items": arr})
            if m in ("Get", "Dispose"):
                return None
            if m in ("get_ClassPath",):
                return "\\\\.\\root\\cimv2:Win32_ComputerSystem"
            if m in ("get_Path",):
                return _Obj("System.Management.ManagementPath", {})
            return None
        if "PropertyData" in t:
            if not isinstance(instance, _Obj):
                return None
            if m == "get_Name":
                return instance.ext.get("name", "")
            if m == "get_Value":
                return instance.ext.get("value")
            if m == "get_Type":
                return 8
            return None
        if m in ("Dispose",):
            return None
        return None

    def _env_method_dummy(self) -> None:
        pass

    def _culture_method(self, mod: CilModule, base_t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if "TimeZoneInfo" in base_t:
            if m in ("get_Local", "FindSystemTimeZoneById"):
                tzid = str(args[0]) if args and isinstance(args[0], str) and m != "get_Local" else "China Standard Time"
                return _Obj("System.TimeZoneInfo", {"id": tzid, "display": "(UTC+08:00) 北京，重庆，香港特别行政区，乌鲁木齐", "offset": 480})
            if m == "get_Utc":
                return _Obj("System.TimeZoneInfo", {"id": "UTC", "display": "(UTC) Coordinated Universal Time", "offset": 0})
            return None
        if "RegionInfo" in base_t:
            rname = instance.ext.get("name", "BR") if isinstance(instance, _Obj) else "BR"
            if m in ("get_CurrentRegion",):
                return _Obj("System.Globalization.RegionInfo", {"name": "BR"})
            if m == "get_EnglishName" or m == "get_DisplayName" or m == "get_NativeName":
                return "Brazil" if rname.upper() == "BR" else "United States"
            if m == "get_TwoLetterISORegionName" or m == "get_Name":
                return rname.upper()
            if m == "get_ThreeLetterISORegionName":
                return "BRA" if rname.upper() == "BR" else "USA"
            if m == "get_ISOCurrencySymbol":
                return "BRL" if rname.upper() == "BR" else "USD"
            if m == "get_CurrencySymbol":
                return "R$" if rname.upper() == "BR" else "$"
            if m == "get_CurrencyEnglishName":
                return "Brazilian Real" if rname.upper() == "BR" else "US Dollar"
            if m == "ToString":
                return rname.upper()
            return None
        if "TextInfo" in base_t:
            if m in ("get_OEMCodePage", "get_ANSICodePage", "get_MacCodePage"):
                return 437 if "OEM" in m else 1252
            if m in ("get_ListSeparator",):
                return ","
            if m in ("ToLower", "ToUpper", "ToTitleCase"):
                s = str(args[0]) if args else ""
                if m == "ToUpper":
                    return s.upper()
                return s.title() if m == "ToTitleCase" else s.lower()
            if m == "get_IsReadOnly":
                return 1
            return None
        # CultureInfo
        if m in ("get_CurrentCulture", "get_CurrentUICulture", "get_InstalledUICulture", "get_InvariantCulture", "GetCultureInfo", "GetCultureInfoByIetfLanguageTag"):
            nm = "en-US"
            if args and isinstance(args[0], str) and m not in ("get_CurrentCulture", "get_CurrentUICulture", "get_InvariantCulture"):
                nm = args[0]
            elif m == "get_InvariantCulture":
                nm = ""
            elif m == "get_InstalledUICulture":
                nm = "pt-BR"
            return _Obj("System.Globalization.CultureInfo", {"name": nm})
        if m in ("get_Name",):
            return instance.ext.get("name", "en-US") if isinstance(instance, _Obj) else "en-US"
        if m == "get_TwoLetterISOLanguageName":
            nm = instance.ext.get("name", "en-US") if isinstance(instance, _Obj) else "en-US"
            return "pt" if str(nm).lower().startswith("pt") else "en"
        if m == "get_ThreeLetterISOLanguageName":
            nm = instance.ext.get("name", "en-US") if isinstance(instance, _Obj) else "en-US"
            return "por" if str(nm).lower().startswith("pt") else "eng"
        if m in ("get_EnglishName", "get_DisplayName", "get_NativeName"):
            nm = instance.ext.get("name", "en-US") if isinstance(instance, _Obj) else "en-US"
            return "Portuguese (Brazil)" if str(nm).lower().startswith("pt") else "English (United States)"
        if m == "get_LCID":
            return 1033
        if m == "get_Key":
            return "en-US"
        if m == "get_TextInfo":
            return _Obj("System.Globalization.TextInfo", {"oem": 437, "ansi": 1252})
        if m == "get_NumberFormat":
            return _Obj("System.Globalization.NumberFormatInfo", {"DecimalSeparator": ".", "GroupSeparator": ","})
        if m == "get_DateTimeFormat":
            return _Obj("System.Globalization.DateTimeFormatInfo", {"ShortDatePattern": "M/d/yyyy", "ShortTimePattern": "h:mm tt"})
        if m == "get_IsReadOnly":
            return 0
        if m == "ToString":
            return instance.ext.get("name", "en-US") if isinstance(instance, _Obj) else "en-US"
        if m in ("Equals",):
            return 1
        if m in ("GetHashCode",):
            return 1033
        if m == "set_CurrentCulture" or m == "set_CurrentUICulture":
            return None
        return None

    def _environment_method(self, mod: CilModule, m: str, instance: Any, args: list[Any]) -> Any:
        if m in ("get_UserName", "UserName"):
            return "kyle"
        if m in ("get_MachineName", "MachineName"):
            return "DESKTOP-K7Q2M1"
        if m in ("get_CurrentDirectory",):
            return "C:\\dreamav"
        if m in ("get_SystemDirectory",):
            return "C:\\Windows\\System32"
        if m in ("get_NewLine",):
            return "\r\n"
        if m in ("get_OSVersion",):
            return _Obj("System.OperatingSystem", {"version": "10.0.19045"})
        if m == "get_ProcessorCount":
            return 8
        if m == "get_Is64BitOperatingSystem" or m == "get_Is64BitProcess":
            return 0
        if m == "get_Version":
            return _Obj("System.Version", {"major": 10, "minor": 0})
        if m == "GetFolderPath":
            # SpecialFolder 枚举：0 Desktop, 2 Programs, 5 MyDocuments, 6 Favorites,
            # 7 Startup, 13 MyMusic, 14 MyVideos, 16 DesktopDirectory, 20 Fonts,
            # 21 Templates, 26 ApplicationData, 28 LocalApplicationData,
            # 32 InternetCache, 33 Cookies, 35 CommonProgramFiles,
            # 36 Windows, 37 System, 38 ProgramFiles, 39 MyPictures,
            # 40 UserProfile, 41 SystemX86, 43 CommonApplicationData
            table = {
                0: "C:\\Users\\kyle\\Desktop", 2: "C:\\Users\\kyle\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs",
                5: "C:\\Users\\kyle\\Documents", 6: "C:\\Users\\kyle\\Favorites",
                7: "C:\\Users\\kyle\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
                9: "C:\\Users\\kyle\\AppData\\Roaming\\Microsoft\\Windows\\SendTo",
                13: "C:\\Users\\kyle\\Music", 14: "C:\\Users\\kyle\\Videos", 16: "C:\\Users\\kyle\\Desktop",
                20: "C:\\Windows\\Fonts", 21: "C:\\Users\\kyle\\AppData\\Roaming\\Microsoft\\Windows\\Templates",
                26: "C:\\Users\\kyle\\AppData\\Roaming", 28: "C:\\Users\\kyle\\AppData\\Local",
                32: "C:\\Users\\kyle\\AppData\\Local\\Microsoft\\Windows\\INetCache",
                33: "C:\\Users\\kyle\\AppData\\Local\\Microsoft\\Windows\\INetCookies",
                35: "C:\\Program Files\\Common Files", 36: "C:\\Windows",
                37: "C:\\Windows\\System32", 38: "C:\\Program Files",
                39: "C:\\Users\\kyle\\Pictures", 40: "C:\\Users\\kyle",
                41: "C:\\Windows\\System32", 43: "C:\\ProgramData",
            }
            path = "C:\\Users\\kyle\\Documents"
            if args:
                try:
                    path = table.get(int(args[0]), path)
                except Exception:
                    path = table.get(5, path)
            return path
        if m == "ExpandEnvironmentVariables":
            s = str(args[0]) if args else ""
            repl = {
                "%TEMP%": "C:\\Users\\kyle\\AppData\\Local\\Temp",
                "%TMP%": "C:\\Users\\kyle\\AppData\\Local\\Temp",
                "%APPDATA%": "C:\\Users\\kyle\\AppData\\Roaming",
                "%LOCALAPPDATA%": "C:\\Users\\kyle\\AppData\\Local",
                "%USERPROFILE%": "C:\\Users\\kyle",
                "%WINDIR%": "C:\\Windows",
                "%SYSTEMROOT%": "C:\\Windows",
                "%SYSTEM32%": "C:\\Windows\\System32",
                "%PROGRAMFILES%": "C:\\Program Files",
                "%PROGRAMDATA%": "C:\\ProgramData",
                "%USERNAME%": "kyle",
                "%COMPUTERNAME%": "DESKTOP-K7Q2M1",
            }
            for k, v in repl.items():
                s = re.sub(re.escape(k), lambda m, v=v: v, s, flags=re.I)
            return s
        if m == "GetEnvironmentVariable":
            name = str(args[0] or "").upper()
            table = {
                "TEMP": "C:\\Users\\kyle\\AppData\\Local\\Temp", "TMP": "C:\\Users\\kyle\\AppData\\Local\\Temp",
                "APPDATA": "C:\\Users\\kyle\\AppData\\Roaming", "LOCALAPPDATA": "C:\\Users\\kyle\\AppData\\Local",
                "USERPROFILE": "C:\\Users\\kyle", "WINDIR": "C:\\Windows", "SYSTEMROOT": "C:\\Windows",
                "PROGRAMFILES": "C:\\Program Files", "PROGRAMDATA": "C:\\ProgramData",
                "USERNAME": "kyle", "COMPUTERNAME": "DESKTOP-K7Q2M1", "PATH": "C:\\Windows\\System32;C:\\Windows",
                "OS": "Windows_NT",
            }
            return table.get(name, None)
        if m == "GetEnvironmentVariables":
            return _Obj("System.Collections.Hashtable", {"items": {"USERNAME": "kyle", "TEMP": "C:\\Users\\kyle\\AppData\\Local\\Temp"}, "order": []})
        if m == "GetLogicalDrives":
            return _Array("System.String", ["C:\\", "D:\\"])
        if m == "GetCommandLineArgs":
            return _Array("System.String", ["C:\\dreamav\\" + self.name])
        if m == "get_CommandLine":
            return "\"C:\\dreamav\\" + self.name + "\""
        if m == "get_ExitCode":
            return 0
        if m in ("Exit", "FailFast"):
            self.emit("process", "Environment.Exit", "exit code 0", action="exit", code=args[0] if args else 0)
            raise _StopExec("dotnet_exit_process")
        if m == "get_TickCount":
            self.fake_tick += 30
            return self.fake_tick
        if m == "get_TickCount64":
            self.fake_tick += 30
            return self.fake_tick
        return None

    def _path_method(self, m: str, args: list[Any]) -> Any:
        if m == "Combine":
            parts = []
            for a in args:
                if isinstance(a, _Array):
                    parts.extend(str(x) for x in a.items if x)
                elif a:
                    parts.append(str(a))
            if not parts:
                return ""
            out = parts[0]
            for p in parts[1:]:
                if re.match(r"^[A-Za-z]:\\", p) or p.startswith("\\\\"):
                    out = p
                else:
                    out = out.rstrip("\\/") + "\\" + p.lstrip("\\/")
            return out
        if m == "GetTempPath":
            return "C:\\Users\\kyle\\AppData\\Local\\Temp\\"
        if m == "GetPathRoot":
            s = str(args[0] if args else "").replace("/", "\\")
            mt = re.match(r"^[A-Za-z]:\\", s)
            if mt:
                return mt.group(0)
            if s.startswith("\\\\"):
                parts = s[2:].split("\\")
                if len(parts) >= 2:
                    return "\\\\" + parts[0] + "\\" + parts[1] + "\\"
            return ""
        if m == "GetTempFileName":
            return "C:\\Users\\kyle\\AppData\\Local\\Temp\\tmpA1B2.tmp"
        if m == "GetRandomFileName":
            return "k3j9x2.tmp"
        if m == "GetFileName":
            return str(args[0] if args else "").replace("/", "\\").rsplit("\\", 1)[-1]
        if m == "GetFileNameWithoutExtension":
            b = str(args[0] if args else "").replace("/", "\\").rsplit("\\", 1)[-1]
            return b.rsplit(".", 1)[0]
        if m == "GetExtension":
            b = str(args[0] if args else "").replace("/", "\\").rsplit("\\", 1)[-1]
            return "." + b.rsplit(".", 1)[-1] if "." in b else ""
        if m == "GetDirectoryName":
            s = str(args[0] if args else "").replace("/", "\\")
            return s.rsplit("\\", 1)[0] if "\\" in s else ""
        if m == "ChangeExtension":
            s = str(args[0] if args else "")
            ext = str(args[1]) if len(args) > 1 and args[1] is not None else ""
            base = s.rsplit(".", 1)[0] if "." in s.rsplit("\\", 1)[-1] else s
            return base + (ext if ext.startswith(".") or not ext else "." + ext)
        if m == "IsPathRooted":
            s = str(args[0] if args else "")
            return 1 if re.match(r"^[A-Za-z]:|^\\\\|^/", s) else 0
        if m == "GetFullPath":
            s = str(args[0] if args else "")
            if not re.match(r"^[A-Za-z]:\\", s):
                s = "C:\\dreamav\\" + s.lstrip("\\/")
            return s
        return ""

    def _is_self_path(self, path: str) -> bool:
        low = (path or "").replace("/", "\\").lower()
        nm = str(self.name or "").lower()
        if not low or not nm:
            return False
        return low == nm or low.endswith("\\" + nm) or low == ("c:\\dreamav\\" + nm)

    def _file_method(self, mod: CilModule, base_t: str, m: str, instance: Any, args: list[Any]) -> Any:
        path = ""
        if base_t in ("System.IO.FileInfo", "System.IO.DirectoryInfo"):
            path = instance.ext.get("path", "") if isinstance(instance, _Obj) else ""
            if not path and args and isinstance(args[0], str):
                path = args[0]
            if m == "get_FullName":
                return path
            if m == "get_Name":
                return path.rstrip("\\").rsplit("\\", 1)[-1]
            if m == "get_Extension":
                base = path.rstrip("\\").rsplit("\\", 1)[-1]
                return "." + base.rsplit(".", 1)[-1] if "." in base else ""
            if m == "get_DirectoryName":
                return path.rstrip("\\").rsplit("\\", 1)[0] if "\\" in path.rstrip("\\") else ""
            if m == "get_Directory":
                return _Obj("System.IO.DirectoryInfo", {"path": path.rstrip("\\").rsplit("\\", 1)[0] if "\\" in path.rstrip("\\") else ""})
            if m == "get_Exists":
                return 1 if (self._is_self_path(path) or path.lower() in self.vfs) else 0
            if m == "get_Length":
                if self._is_self_path(path):
                    return len(self.data)
                if path.lower() in self.vfs:
                    return len(self.vfs[path.lower()])
                return 0
        if not path and args and isinstance(args[0], str):
            path = args[0]
        if not path and instance is not None:
            path = str(instance)
        if base_t.endswith("DirectoryInfo") or base_t == "System.IO.Directory":
            if m in ("Exists",):
                return 1 if any(k.startswith(path.lower().rstrip("\\") + "\\") or k == path.lower() for k in self.vfs) else 0
            if m in ("CreateDirectory", "Create"):
                self.emit("file", "CreateDirectory", f"创建目录 {path}", action="mkdir", path=path)
                return _Obj("System.IO.DirectoryInfo", {"path": path}) if base_t.endswith("DirectoryInfo") else None
            if m in ("GetFiles", "EnumerateFiles", "GetFileSystemEntries"):
                pref = path.replace("/", "\\").rstrip("\\").lower()
                pat = str(args[1]) if len(args) > 1 and isinstance(args[1], str) else "*"
                import fnmatch as _fnm
                out: list[str] = []
                for k, v in self.vfs.items():
                    if pref and not (k == pref or k.startswith(pref + "\\")):
                        continue
                    rest = k[len(pref):].lstrip("\\") if pref else k
                    if rest and "\\" not in rest and _fnm.fnmatch(rest, pat.lower()):
                        out.append(k)
                return _Array("System.String", out)
            if m in ("GetDirectories", "EnumerateDirectories"):
                return _Array("System.String", [])
            if m in ("GetLogicalDrives",):
                return _Array("System.String", ["C:\\", "D:\\"])
            if m == "Delete":
                self.record_file_op("delete", path, "Directory.Delete")
                return None
            return None
        # File/FileInfo
        if m == "Exists":
            return 1 if (self._is_self_path(path) or path.lower() in self.vfs) else 0
        if m in ("WriteAllBytes", "WriteAllText", "AppendAllText", "WriteAllLines", "AppendAllLines", "AppendText", "Create", "CreateText", "OpenWrite", "WriteAllBytesAsync", "WriteAllTextAsync"):
            if not path:
                # 空路径/未选择保存文件时真实 .NET 会抛参数异常，不应伪造一条空路径写事件。
                return None
            content = None
            if len(args) >= 2:
                if base_t.endswith("FileInfo"):
                    content = args[1]
                else:
                    content = args[1]
            elif args:
                content = args[0]
            if m in ("WriteAllLines", "AppendAllLines"):
                if isinstance(content, _Array):
                    content = "\r\n".join(str(x) for x in content.items)
                elif isinstance(content, (list, tuple)):
                    content = "\r\n".join(str(x) for x in content)
            if content is None:
                content = b""
            if m in ("AppendAllText", "AppendText") and path.lower() in self.vfs:
                old = self.vfs[path.lower()]
                data = old + (content.encode("utf-8") if isinstance(content, str) else bytes(content))
                self.record_file_write(path, data, f"File.{m}")
            elif m in ("AppendAllLines",) and path.lower() in self.vfs:
                old = self.vfs[path.lower()]
                data = old + str(content).encode("utf-8")
                self.record_file_write(path, data, f"File.{m}")
            else:
                self.record_file_write(path, content, f"File.{m}")
            if m in ("Create", "CreateText", "OpenWrite", "AppendText"):
                return _Obj("System.IO.StreamWriter", {"path": path, "data": bytearray(content if isinstance(content, (bytes, bytearray)) else str(content).encode()), "pos": 0, "writer": True})
            return None
        if m in ("ReadAllBytes", "ReadAllText", "ReadAllLines", "OpenRead", "ReadLines"):
            raw = self.vfs.get(path.lower())
            if raw is None and self._is_self_path(path):
                raw = bytes(self.data)
            if raw is None:
                res = mod.get_resource_bytes(path.rsplit("\\", 1)[-1]) or b""
                raw = res
            if m == "ReadAllBytes":
                return _Array("System.Byte", bytearray(raw))
            if m in ("ReadAllText", "ReadLines"):
                txt = raw.decode("utf-8", "replace")
                return txt if m == "ReadAllText" else _Array("System.String", txt.splitlines())
            if m == "OpenRead":
                return _Obj("System.IO.FileStream", {"path": path, "data": bytearray(raw), "pos": 0, "reader": True})
            return _Array("System.String", raw.decode("utf-8", "replace").splitlines())
        if m in ("Delete",):
            self.record_file_op("delete", path, "File.Delete")
            self.vfs.pop(path.lower(), None)
            return None
        if m in ("Copy", "Move", "Replace"):
            dst = str(args[1]) if len(args) > 1 else ""
            action = "copy" if m == "Copy" else "move"
            self.record_file_op(action, path, f"File.{m}", dst=dst)
            if path.lower() in self.vfs:
                self.vfs[dst.lower()] = self.vfs[path.lower()]
            return None
        if m in ("Open", "OpenText", "AppendText"):
            data = bytearray(self.vfs.get(path.lower(), b""))
            return _Obj("System.IO.FileStream", {"path": path, "data": data, "pos": 0, "reader": True, "writer": "Write" in str(args[1]) if len(args) > 1 else False})
        if m in ("SetAttributes",):
            attrs = int(args[1] or 0) if len(args) > 1 else 0
            self.emit("file", "SetFileAttributes", f"属性 {path} attrs={attrs}", action="attributes", path=path, attrs=attrs)
            return None
        if m in ("GetAttributes",):
            return 0x20
        if m in ("GetLastWriteTime", "get_LastWriteTime", "get_CreationTime", "get_Length", "get_Exists"):
            if m == "get_Exists":
                return 1 if (self._is_self_path(path) or path.lower() in self.vfs) else 0
            if m == "get_Length":
                if self._is_self_path(path):
                    return len(self.data)
                return len(self.vfs.get(path.lower(), b""))
            return _Obj("System.DateTime", {"now": True})
        return None

    def _stream_method(self, mod: CilModule, t: str, base_t: str, m: str, instance: Any, args: list[Any]) -> Any:
        eff_t = instance.type if isinstance(instance, _Obj) and instance.type and ("System.IO.Stream" == t or "System.IO.TextReader" == t or "System.IO.TextWriter" == t) else t
        if "CryptoStream" in eff_t:
            return self._crypto_method(mod, eff_t, m, instance, args)
        if "GZipStream" in eff_t or "DeflateStream" in eff_t:
            def _compressed_payload(st: Any) -> bytes:
                if not isinstance(st, _Obj):
                    return b""
                full = bytes(st.ext.get("data", b"") or b"")
                pos = int(st.ext.get("pos", 0) or 0)
                d = full[pos:] if pos > 0 else full
                if "GZip" in eff_t and not d.startswith(b"\x1f\x8b"):
                    idx = d.find(b"\x1f\x8b")
                    if 0 <= idx < 128:
                        d = d[idx:]
                return d
            if m == "Read":
                st = instance.ext.get("stream") if isinstance(instance, _Obj) else None
                buf = args[0] if args else None
                raw = b""
                if isinstance(st, _Obj):
                    d = _compressed_payload(st)
                    cached = instance.ext.get("decomp")
                    if cached is None:
                        try:
                            cached = gzip.decompress(d) if "GZip" in eff_t else zlib.decompress(d)
                        except Exception:
                            cached = d
                        instance.ext["decomp"] = cached
                    pos = int(instance.ext.get("pos", 0))
                    raw = bytes(cached[pos:])
                    n = int(args[2] or 0) if len(args) > 2 else len(raw)
                    raw = raw[:n]
                    off = int(args[1] or 0) if len(args) > 1 else 0
                    if isinstance(buf, _Array):
                        if isinstance(buf.items, bytearray):
                            buf.items[off:off + len(raw)] = raw
                        else:
                            for i, b in enumerate(raw):
                                if off + i < len(buf.items):
                                    buf.items[off + i] = b
                    instance.ext["pos"] = pos + len(raw)
                    return len(raw)
                return 0
            if m == "CopyTo":
                st = instance.ext.get("stream") if isinstance(instance, _Obj) else None
                dst = args[0] if args else None
                raw = b""
                if isinstance(st, _Obj):
                    d = _compressed_payload(st)
                    try:
                        raw = gzip.decompress(d) if "GZip" in eff_t else zlib.decompress(d)
                    except Exception:
                        raw = d
                if isinstance(dst, _Obj) and isinstance(raw, (bytes, bytearray)):
                    dst.ext.setdefault("data", bytearray()).extend(raw)
                return None
            if m in ("Write",):
                return None
            if m in ("Dispose", "Close"):
                return None
            if m == "get_Length":
                return 0
            return 0
        t = eff_t
        base_t = eff_t.split("<", 1)[0]
        if not isinstance(instance, _Obj):
            # 静态方法如 File.OpenRead 走 File 分发；此处可能是静态 Stream.CopyTo?
            return None
        ext = instance.ext
        if "NetworkStream" in t:
            if m == "Write":
                buf = args[0]
                off, cnt = int(args[1] or 0) if len(args) > 1 else 0, int(args[2] or 0) if len(args) > 2 else 0
                raw = bytes(int(x or 0) & 0xFF for x in buf.items[off:off + cnt]) if isinstance(buf, _Array) else b""
                ext.setdefault("written", bytearray()).extend(raw)
                self.api_names["send"] += 1
                if raw:
                    txt = raw[:400].decode("latin1", "replace")
                    self.emit("network", "send", f"send {len(raw)}B", action="send", host=ext.get("host", ""), data=txt)
                return None
            if m == "Read":
                buf = args[0]
                n = int(args[2] or 0) if len(args) > 2 else 0
                data = bytes(ext.get("data", b""))[:n]
                if isinstance(buf, _Array):
                    for i, b in enumerate(data):
                        if i < len(buf.items):
                            buf.items[i] = b
                ext["pos"] = ext.get("pos", 0) + len(data)
                return len(data)
            if m in ("Flush", "Dispose", "Close"):
                return None
            if m in ("get_CanRead", "get_CanWrite"):
                return 1
            return None
        if "MemoryStream" in t or "FileStream" in t:
            data: bytearray = ext.setdefault("data", bytearray())
            if not isinstance(data, (bytearray, bytes)):
                data = bytearray(data or b"")
                ext["data"] = data
            if m == "CopyTo":
                dst = args[0] if args else None
                pos = int(ext.get("pos", 0))
                chunk = bytes(data[pos:])
                ext["pos"] = len(data)
                if isinstance(dst, _Obj) and chunk:
                    dst.ext.setdefault("data", bytearray()).extend(chunk)
                return None
            if m == "Write":
                buf = args[0]
                if isinstance(buf, _Array):
                    off = int(args[1] or 0) if len(args) > 1 else 0
                    cnt = int(args[2] or 0) if len(args) > 2 else len(buf.items)
                    raw = bytes(int(x or 0) & 0xFF for x in buf.items[off:off + cnt])
                elif isinstance(buf, (bytes, bytearray)):
                    raw = bytes(buf)
                else:
                    raw = b""
                pos = int(ext.get("pos", 0))
                if pos > len(data):
                    data.extend(b"\x00" * (pos - len(data)))
                if pos == len(data):
                    data.extend(raw)
                else:
                    data[pos:pos + len(raw)] = raw[:max(0, len(data) - pos)] if raw else b""
                    if len(raw) > max(0, len(data) - pos):
                        pass
                ext["pos"] = pos + len(raw)
                p = ext.get("path")
                if p:
                    self.record_file_write(str(p), bytes(data), "FileStream.Write")
                return None
            if m == "WriteByte":
                data.append(int(args[0] or 0) & 0xFF)
                return None
            if m == "Read":
                buf = args[0]
                off = int(args[1] or 0) if len(args) > 1 else 0
                cnt = int(args[2] or 0) if len(args) > 2 else len(buf.items) if isinstance(buf, _Array) else 0
                pos = int(ext.get("pos", 0))
                chunk = bytes(data[pos:pos + cnt])
                if isinstance(buf, _Array):
                    if isinstance(buf.items, bytearray):
                        buf.items[off:off + len(chunk)] = chunk
                    else:
                        for i, b in enumerate(chunk):
                            if off + i < len(buf.items):
                                buf.items[off + i] = b
                ext["pos"] = pos + len(chunk)
                return len(chunk)
            if m == "ReadByte":
                pos = int(ext.get("pos", 0))
                if pos < len(data):
                    ext["pos"] = pos + 1
                    return data[pos]
                return -1
            if m == "ToArray":
                return _Array("System.Byte", bytearray(data))
            if m in ("get_Length",):
                return len(data)
            if m in ("get_Position",):
                return int(ext.get("pos", 0))
            if m in ("set_Position", "Seek"):
                if m == "Seek":
                    ext["pos"] = max(0, int(args[1] or 0) if len(args) > 1 else 0)
                else:
                    ext["pos"] = int(args[0] or 0)
                return ext.get("pos" if m == "get_Position" else "pos", 0)
            if m in ("Flush", "Close", "Dispose"):
                p = ext.get("path")
                if p and ext.get("writer"):
                    self.record_file_write(str(p), bytes(data), "FileStream.Close")
                return None
            if m in ("get_CanRead", "get_CanWrite", "get_CanSeek"):
                return 1
            return None
        if "StreamReader" in t:
            data = ext.setdefault("data", bytearray())
            if m == "ReadToEnd":
                pos = int(ext.get("pos", 0))
                raw = bytes(data[pos:])
                ext["pos"] = len(data)
                return raw.decode("utf-8", "replace")
            if m == "ReadLine":
                pos = int(ext.get("pos", 0))
                rest = bytes(data[pos:])
                line, sep, _ = rest.partition(b"\n")
                ext["pos"] = pos + len(line) + (1 if sep else 0)
                return line.rstrip(b"\r").decode("utf-8", "replace")
            if m == "Read":
                pos = int(ext.get("pos", 0))
                chunk = bytes(data[pos:pos + 1])
                ext["pos"] = pos + len(chunk)
                return chunk[0] if chunk else -1
            if m in ("Close", "Dispose"):
                return None
            if m == "get_EndOfStream":
                return 1 if int(ext.get("pos", 0)) >= len(data) else 0
            return None
        if "StreamWriter" in t or "TextWriter" in t:
            if m == "Write":
                s = "".join(str(a) if not isinstance(a, _Array) else "".join(str(x) for x in a.items) for a in args)
                ext["text"] = ext.get("text", "") + s
                ext.setdefault("data", bytearray()).extend(s.encode("utf-8"))
            elif m == "WriteLine":
                s = "".join(str(a) if not isinstance(a, _Array) else "".join(str(x) for x in a.items) for a in args)
                ext["text"] = ext.get("text", "") + s + "\r\n"
                ext.setdefault("data", bytearray()).extend((s + "\r\n").encode("utf-8"))
            elif m in ("Close", "Dispose", "Flush"):
                p = ext.get("path")
                if p:
                    self.record_file_write(str(p), bytes(ext.get("data", b"")), "StreamWriter.Close")
            return None
        if "BinaryReader" in t:
            if m == "get_BaseStream":
                st = ext.get("stream")
                if isinstance(st, _Obj):
                    return st
                return _Obj("System.IO.MemoryStream", {"data": ext.setdefault("data", bytearray()), "pos": int(ext.get("pos", 0) or 0)})
            if m == "ReadBytes":
                n = int(args[0] or 0) if args else 0
                d = self._stream_bytes(ext, n)
                return _Array("System.Byte", list(d))
            if m in ("ReadInt32", "ReadUInt32", "ReadInt64", "ReadUInt16", "ReadByte", "ReadBoolean"):
                n = {"ReadInt32": 4, "ReadUInt32": 4, "ReadInt64": 8, "ReadUInt16": 2, "ReadByte": 1, "ReadBoolean": 1}[m]
                d = self._stream_bytes(ext, n)
                return int.from_bytes(d.ljust(n, b"\x00"), "little", signed=m.startswith("ReadInt"))
            if m == "ReadString":
                # 7-bit prefixed长度
                b0 = self._stream_bytes(ext, 1)
                if not b0:
                    return ""
                ln = b0[0]
                if ln & 0x80:
                    b1 = self._stream_bytes(ext, 1)
                    ln = ((ln & 0x7F) << 7) | (b1[0] if b1 else 0)
                return self._stream_bytes(ext, ln).decode("utf-8", "replace")
            if m in ("Close", "Dispose"):
                return None
            return None
        if "BinaryWriter" in t:
            if m == "Write":
                for a in args:
                    if isinstance(a, _Array):
                        ext.setdefault("data", bytearray()).extend(int(x or 0) & 0xFF for x in a.items)
                    elif isinstance(a, bytes):
                        ext.setdefault("data", bytearray()).extend(a)
                    elif isinstance(a, int):
                        ext.setdefault("data", bytearray()).extend(int(a & 0xFFFFFFFF).to_bytes(4, "little"))
                    elif isinstance(a, str):
                        ext.setdefault("data", bytearray()).extend(a.encode())
            elif m in ("Close", "Dispose", "Flush"):
                p = ext.get("path")
                if p:
                    self.record_file_write(str(p), bytes(ext.get("data", b"")), "BinaryWriter.Close")
            return None
        return None

    def _stream_bytes(self, ext: dict[str, Any], n: int) -> bytes:
        data: bytearray = ext.setdefault("data", bytearray())
        pos = int(ext.get("pos", 0))
        chunk = bytes(data[pos:pos + n])
        ext["pos"] = pos + len(chunk)
        return chunk

    def _encoding_method(self, mod: CilModule, m: str, instance: Any, args: list[Any]) -> Any:
        # 编码名称由 tname 或实例决定；统一 UTF-8/ASCII 处理
        encname = str(instance) if instance else str(args[0] if args and not isinstance(args[0], (str, _Array)) else "utf-8")
        def codec() -> str:
            e = str(instance or "").lower()
            if "bigendian" in e or "utf-16be" in e or "utf16be" in e:
                return "utf16be"
            for nm in ("ascii", "unicode", "utf-32", "utf8", "utf-8", "utf-16"):
                if nm in e:
                    return nm.replace("-", "")
            return "utf8"
        codec_s = codec()
        pycodec = {"utf16be": "utf-16be", "utf16": "utf-16le", "unicode": "utf-16le", "utf32": "utf-32le", "ascii": "ascii"}.get(codec_s, "utf-8")
        if m == "GetBytes":
            s = str(args[0] if args else "")
            try:
                raw = s.encode(pycodec, "replace")
            except Exception:
                raw = s.encode("utf-8", "replace")
            # 直接使用 bytearray 存字节数组，避免 list(raw) 与大数组反复逐元素转换。
            return _Array("System.Byte", bytearray(raw))
        if m == "GetString":
            buf = args[0] if args else b""
            st = int(args[1] or 0) if len(args) > 1 else 0
            ln = int(args[2]) if len(args) > 2 and args[2] is not None else None
            if isinstance(buf, _Array):
                items = buf.items
                if isinstance(items, bytearray):
                    seg = items[st:None if ln is None else st + ln]
                    raw = bytes(seg)
                elif isinstance(items, (bytes, memoryview)):
                    seg = items[st:None if ln is None else st + ln]
                    raw = bytes(seg)
                else:
                    seg = items[st:None if ln is None else st + ln]
                    try:
                        raw = bytes(seg)
                    except Exception:
                        try:
                            raw = bytes(int(x or 0) & 0xFF for x in seg)
                        except Exception:
                            raw = b""
            elif isinstance(buf, (bytes, bytearray)):
                raw = bytes(buf)
            else:
                raw = b""
            try:
                return raw.decode(pycodec, "replace")
            except Exception:
                return raw.decode("latin1", "replace")
        if m == "GetEncoder":
            return instance
        if m == "get_UTF8":
            return "utf-8"
        if m == "get_ASCII":
            return "ascii"
        if m == "get_Unicode":
            return "utf-16le"
        if m == "get_BigEndianUnicode":
            return "utf-16be"
        if m == "get_Default":
            return "latin1"
        if m == "GetEncoding":
            return "utf-8"
        if m == "Convert":
            # Encoding.Convert(src, dst, bytes)
            buf = args[-1] if args else None
            if isinstance(buf, _Array):
                return _Array("System.Byte", list(buf.items))
            return buf
        return None

    def _webclient_method(self, mod: CilModule, m: str, instance: Any, args: list[Any]) -> Any:
        if m in ("GetAsync", "GetStringAsync", "GetByteArrayAsync", "GetStreamAsync", "PostAsync", "PutAsync", "DeleteAsync", "PatchAsync", "SendAsync", "PostAsJsonAsync", "PutAsJsonAsync"):
            url = self._arg_str(args[0]) if args else ""
            if not url and isinstance(args[0], _Obj):
                url = str(args[0].ext.get("url") or args[0].ext.get("uri") or args[0].ext.get("text") or "")
            if url.startswith("System.") or (not url and args and args[0] is not None):
                url = ""
            if url:
                self._record_network(url, "http_request")
            elif args and len(args) > 1:
                self._record_network("", "http_post")
            for nm in ("WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest", "WinHttpSendRequest"):
                self.api_names[nm] += 1
            resp = _Obj("System.Net.Http.HttpResponseMessage", {"status_code": 200, "url": url, "success": True, "body": "OK"})
            if m == "GetStringAsync":
                result = "OK"
            elif m == "GetByteArrayAsync":
                result = _Array("System.Byte", list(b"OK"))
            elif m == "GetStreamAsync":
                result = _Obj("System.IO.MemoryStream", {"pos": 0, "data": bytearray(b"OK")})
            else:
                result = resp
            return _Obj(f"System.Threading.Tasks.Task<{result.type if isinstance(result, _Obj) else type(result).__name__}>", {"completed": True, "started": True, "result": result, "continuations": []})
        if m in ("set_BaseAddress", "set_Timeout", "set_DefaultRequestHeaders", "get_DefaultRequestHeaders", "Dispose", "CancelPendingRequests"):
            if m == "get_DefaultRequestHeaders":
                return _Obj("System.Net.Http.Headers.HttpRequestHeaders", {"items": {}})
            return None
        if m in ("DownloadString", "DownloadStringAsync"):
            url = str(args[0]) if args else ""
            self._record_network(url, "download")
            self.api_names["InternetOpenW"] += 1
            self.api_names["InternetConnectW"] += 1
            self.api_names["HttpOpenRequestW"] += 1
            self.api_names["HttpSendRequestW"] += 1
            return "OK"
        if m in ("DownloadData", "DownloadDataAsync", "OpenRead", "OpenReadAsync"):
            url = str(args[0]) if args else ""
            self._record_network(url, "download")
            for nm in ("InternetOpenW", "InternetConnectW", "HttpOpenRequestW", "HttpSendRequestW"):
                self.api_names[nm] += 1
            if m.startswith("OpenRead"):
                return _Obj("System.IO.MemoryStream", {"pos": 0, "data": bytearray(b"MZ" if "exe" in url.lower() or "bin" in url.lower() else b"OK")})
            return _Array("System.Byte", list(b"MZ" if url.lower().endswith((".exe", ".bin", ".dat")) else b"OK"))
        if m in ("DownloadFile", "DownloadFileAsync", "DownloadFileTaskAsync"):
            url = str(args[0]) if args else ""
            path = str(args[1]) if len(args) > 1 else "C:\\Users\\kyle\\AppData\\Local\\Temp\\downloaded.exe"
            self._record_network(url, "download", path=path)
            for nm in ("URLDownloadToFileW", "InternetOpenW", "InternetConnectW", "HttpOpenRequestW"):
                self.api_names[nm] += 1
            self.record_file_write(path, b"MZ" + b"\x00" * 64, "WebClient.DownloadFile")
            return None
        if m in ("UploadString", "UploadData", "UploadFile", "UploadValues"):
            url = str(args[0]) if args else ""
            self._record_network(url, "upload")
            for nm in ("InternetOpenW", "HttpOpenRequestW", "HttpSendRequestW"):
                self.api_names[nm] += 1
            return "OK"
        if m == "get_Headers":
            return _Obj("System.Collections.Specialized.NameValueCollection", {"items": {}, "order": []})
        if m in ("Dispose",):
            return None
        return "OK" if m.startswith("Download") or m.startswith("Upload") else None

    def _httpresponse_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        ext = instance.ext if isinstance(instance, _Obj) else {}
        if "HttpRequestMessage" in t:
            if m == ".ctor":
                url = self._arg_str(args[1]) if len(args) > 1 else ""
                return _Obj(t, {"url": url, "method": str(args[0]) if args else "GET", "headers": {}})
            if m == "get_RequestUri":
                return _Obj("System.Uri", {"uri": ext.get("url", ""), "text": ext.get("url", "")})
            if m == "set_Content":
                ext["content"] = args[0] if args else None
                return None
            if m == "set_Headers" or m == "get_Headers":
                return _Obj("System.Net.Http.Headers.HttpRequestHeaders", {"items": {}})
            return None
        if "HttpContent" in t:
            if m in ("ReadAsStringAsync", "ReadAsByteArrayAsync", "ReadAsStreamAsync"):
                # 真正从 HttpResponseMessage 读取响应体：等价于底层 WinHTTP 的
                # ReceiveResponse + QueryDataAvailable + ReadData。只统计真正被消费
                # 的响应体，不把仅发出 PostAsync 遥测上报的调用算作下载/联网强证据。
                if isinstance(ext, dict) and ext.get("url"):
                    for _nm in ("WinHttpReceiveResponse", "WinHttpQueryDataAvailable", "WinHttpReadData"):
                        self.api_names[_nm] += 1
                if m == "ReadAsByteArrayAsync":
                    result = _Array("System.Byte", list(b"OK"))
                elif m == "ReadAsStreamAsync":
                    result = _Obj("System.IO.MemoryStream", {"pos": 0, "data": bytearray(b"OK")})
                else:
                    result = "OK"
                return _Obj("System.Threading.Tasks.Task", {"completed": True, "started": True, "result": result, "continuations": []})
            if m in ("Dispose",):
                return None
            if m == "get_Headers":
                return _Obj("System.Net.Http.Headers.HttpContentHeaders", {"items": {}})
            return None
        if "HttpResponseMessage" in t:
            if m in ("get_IsSuccessStatusCode",):
                return 1 if ext.get("success", True) else 0
            if m == "get_StatusCode":
                return int(ext.get("status_code", 200) or 200)
            if m == "get_ReasonPhrase":
                return "OK"
            if m == "get_Content":
                return _Obj("System.Net.Http.HttpContent", {"body": ext.get("body", "OK"), "url": ext.get("url", "")})
            if m in ("get_Headers", "get_TrailingHeaders"):
                return _Obj("System.Net.Http.Headers.HttpResponseHeaders", {"items": {}})
            if m in ("get_RequestMessage",):
                return _Obj("System.Net.Http.HttpRequestMessage", {"url": ext.get("url", ""), "headers": {}})
            if m in ("EnsureSuccessStatusCode",):
                if not ext.get("success", True):
                    raise _CilThrow(_Obj("System.Net.Http.HttpRequestException", {"message": "HTTP error"}))
                return instance
            if m in ("Dispose",):
                return None
            return None
        return None

    def _record_network(self, url: str, action: str = "connect", path: str = "") -> None:
        if not url:
            url = "http://127.0.0.1/"
        host = ""
        try:
            m = re.match(r"^[a-zA-Z]+://([^/:]+)", url)
            host = m.group(1) if m else url
        except Exception:
            pass
        if action == "download":
            self.emit("download", "URLDownloadToFileW", f"{url} -> {path}" if path else url, action="download", url=url, host=host, path=path or None)
        else:
            self.emit("network", "connect", f"{action} {url}", action=action, host=host, url=url)

    def _webrequest_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if m == "Create" or m == "CreateHttp":
            url = self._arg_str(args[0]) if args else ""
            return _Obj(t, {"url": url, "headers": {}})
        if m == "GetResponse" or m == "GetResponseAsync":
            url = instance.ext.get("url", "") if isinstance(instance, _Obj) else ""
            self._record_network(url, "http_request")
            for nm in ("InternetOpenW", "InternetConnectW", "HttpOpenRequestW", "HttpSendRequestW", "InternetReadFile"):
                self.api_names[nm] += 1
            return _Obj("System.Net.HttpWebResponse", {"url": url})
        if m == "GetRequestStream":
            return _Obj("System.IO.MemoryStream", {"pos": 0, "data": bytearray()})
        if m == "get_Headers":
            if isinstance(instance, _Obj):
                return instance.ext.setdefault("headers_obj", _Obj("System.Collections.Specialized.NameValueCollection", {"items": {}, "order": []}))
            return _Obj("System.Collections.Specialized.NameValueCollection", {"items": {}, "order": []})
        if m in ("set_Proxy", "set_UserAgent", "set_Method", "set_Timeout", "set_ContentType", "Close", "Dispose"):
            return None
        if m == "get_StatusCode":
            return 200
        if m == "GetResponseStream":
            return _Obj("System.IO.MemoryStream", {"pos": 0, "data": bytearray(b"OK")})
        return None

    def _socket_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if "TcpClient" in t or "UdpClient" in t:
            if m == "Connect":
                host = str(args[0]) if args and not isinstance(args[0], (int, float)) else "127.0.0.1"
                port = int(args[-1] or 0) if args else 0
                self.api_names["connect"] += 1
                self.emit("network", "connect", f"connect {host}:{port}", action="connect", host=host, port=port)
                if isinstance(instance, _Obj):
                    instance.ext["connected"] = True
                    instance.ext["host"] = host
                    instance.ext["port"] = port
                return None
            if m == "GetStream":
                st = _Obj("System.Net.Sockets.NetworkStream", {"data": bytearray(), "pos": 0, "written": bytearray(), "host": instance.ext.get("host", "") if isinstance(instance, _Obj) else ""})
                if isinstance(instance, _Obj):
                    instance.ext["stream"] = st
                return st
            if m in ("Close", "Dispose"):
                return None
            return None
        if "Socket" in t:
            if m == "Connect":
                ep = args[0] if args else None
                host = ep.ext.get("host", "127.0.0.1") if isinstance(ep, _Obj) else str(ep)
                self.api_names["connect"] += 1
                self.emit("network", "connect", f"connect {host}", action="connect", host=str(host))
                return None
            if m == "Send":
                buf = args[0] if args else None
                raw = bytes(int(x or 0) & 0xFF for x in buf.items) if isinstance(buf, _Array) else b""
                self.api_names["send"] += 1
                self.emit("network", "send", f"send {len(raw)}B", action="send", data=raw[:200].decode("latin1", "replace"))
                return len(raw)
            if m == "Receive":
                self.api_names["recv"] += 1
                return 0
            if m in ("Close", "Dispose"):
                return None
        if "NetworkStream" in t:
            return self._stream_method(mod, t, t, m, instance, args)
        return None

    def _sim_processes(self) -> list[Any]:
        names = [
            "System", "Registry", "smss", "csrss", "wininit", "services", "lsass", "winlogon",
            "svchost", "fontdrvhost", "dwm", "spoolsv", "taskhostw", "explorer", "RuntimeBroker",
            "SearchUI", "ShellExperienceHost", "StartMenuExperienceHost", "TextInputHost",
            "ApplicationFrameHost", "sihost", "ctfmon", "dllhost", "conhost", "LockApp",
            "WmiPrvSE", "audiodg", "LogonUI", "Userinit", "taskmgr", "chrome", "msedge",
            "firefox", "OneDrive", "Teams", "Store", "Widgets", "PhoneExperienceHost",
        ]
        # 真实 Process.GetProcesses() 会包含当前进程自身；把当前进程放在首位并赋予
        # 数值 PID（与 GetCurrentProcess().Id 一致），否则样本枚举进程查找自身时
        # 永远匹配不到而提前退出。
        result = [_Obj("System.Diagnostics.Process", {"name": self.name, "title": self.name, "id": 4242, "self": True})]
        result.extend(
            _Obj("System.Diagnostics.Process", {"name": nm, "title": nm, "id": 1000 + i})
            for i, nm in enumerate(names)
        )
        return result

    def _process_module_filename(self, proc: Any) -> str:
        if isinstance(proc, _Obj):
            fn = proc.ext.get("filename")
            if isinstance(fn, str) and fn:
                return fn
            nm = str(proc.ext.get("name") or self.name)
            if proc.ext.get("self") or nm == self.name:
                return "C:\\dreamav\\" + self.name
            low = nm.lower()
            if low in ("system", "registry"):
                return "C:\\Windows\\System32\\" + low
            return "C:\\Windows\\System32\\" + nm + ".exe"
        return "C:\\dreamav\\" + self.name

    def _process_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if "ProcessModuleCollection" in t:
            if m in ("get_Item", "idx_get"):
                idx = int(args[0] or 0) if args else 0
                if isinstance(instance, _Array) and 0 <= idx < len(instance.items):
                    return instance.items[idx]
                return None
            if m in ("get_Count", "get_Length"):
                if isinstance(instance, _Array):
                    return len(instance.items)
                return 0
            return None
        if "ProcessModule" in t:
            if m == "get_FileName":
                if isinstance(instance, _Obj):
                    fn = instance.ext.get("filename")
                    if isinstance(fn, str) and fn:
                        return fn
                return "C:\\dreamav\\" + self.name
            if m == "get_ModuleName":
                if isinstance(instance, _Obj):
                    nm = instance.ext.get("name")
                    if isinstance(nm, str) and nm:
                        return nm
                return self.name
            if m == "get_ModuleMemorySize":
                return 4096
            if m == "get_BaseAddress":
                return 0x400000
            return None
        if "ProcessStartInfo" in t:
            if m == "get_FileName":
                return instance.ext.get("filename", "") if isinstance(instance, _Obj) else ""
            if m == "set_FileName" or m == ".ctor":
                if isinstance(instance, _Obj) and args:
                    instance.ext["filename"] = str(args[0])
                return None
            if m == "get_Arguments":
                return instance.ext.get("args", "") if isinstance(instance, _Obj) else ""
            if m == "set_Arguments":
                if isinstance(instance, _Obj) and args:
                    instance.ext["args"] = str(args[0])
                return None
            if m in ("set_WindowStyle", "set_CreateNoWindow", "set_UseShellExecute", "set_RedirectStandardOutput", "set_RedirectStandardError", "set_WorkingDirectory", "set_Verb"):
                if isinstance(instance, _Obj) and args:
                    instance.ext[m] = args[0]
                    if m == "set_CreateNoWindow":
                        instance.ext["hidden"] = bool(args[0])
                return None
            return None
        if "Process" in t:
            if m == "Start":
                target = ""
                arg_s = ""
                if args and isinstance(args[0], _Obj) and "ProcessStartInfo" in str(args[0].type):
                    target = str(args[0].ext.get("filename", ""))
                    arg_s = str(args[0].ext.get("args", ""))
                elif args:
                    target = str(args[0] or "")
                    if len(args) > 1:
                        arg_s = str(args[1] or "")
                elif isinstance(instance, _Obj):
                    # 实例方法 Process.Start()：从 set_StartInfo 保存的 ProcessStartInfo 取目标。
                    si = instance.ext.get("startinfo")
                    if isinstance(si, _Obj):
                        target = str(si.ext.get("filename", ""))
                        arg_s = str(si.ext.get("args", ""))
                    else:
                        target = str(instance.ext.get("filename", ""))
                self.api_names["CreateProcessA"] += 1
                self.record_process(target, arg_s, "Process.Start")
                return _Obj("System.Diagnostics.Process", {"started": True, "filename": target})
            if m == "GetProcesses":
                return _Array("System.Diagnostics.Process", self._sim_processes())
            if m == "GetProcessesByName":
                want = str(args[0] or "").lower().replace(".exe", "") if args else ""
                return _Array("System.Diagnostics.Process", [p for p in self._sim_processes() if str(p.ext.get("name", "")).lower() == want])
            if m == "GetProcessById":
                return _Obj("System.Diagnostics.Process", {"name": "explorer", "title": "", "id": int(args[0] or 0) if args else 0})
            if m == "GetCurrentProcess":
                return _Obj("System.Diagnostics.Process", {"name": self.name, "title": self.name, "id": 4242})
            if m == "get_MainModule":
                fn = self._process_module_filename(instance)
                return _Obj("System.Diagnostics.ProcessModule", {"filename": fn, "name": fn.replace("/", "\\").rsplit("\\", 1)[-1]})
            if m in ("get_Modules", "GetModules"):
                fn = self._process_module_filename(instance)
                return _Array("System.Diagnostics.ProcessModule", [
                    _Obj("System.Diagnostics.ProcessModule", {"filename": fn, "name": fn.replace("/", "\\").rsplit("\\", 1)[-1]})
                ])
            if m in ("StartInfo", "get_StartInfo", "set_StartInfo"):
                if isinstance(instance, _Obj):
                    if m == "set_StartInfo" and args:
                        instance.ext["startinfo"] = args[0]
                    else:
                        si = instance.ext.get("startinfo")
                        if si is None:
                            si = _Obj("System.Diagnostics.ProcessStartInfo", {"filename": "", "args": ""})
                            instance.ext["startinfo"] = si
                        return si
                return _Obj("System.Diagnostics.ProcessStartInfo", {"filename": "", "args": ""})
            if m == "get_Handle":
                return 4321
            if m == "get_Id":
                if isinstance(instance, _Obj):
                    try:
                        return int(instance.ext.get("id", 0) or 0)
                    except (TypeError, ValueError):
                        return 0
                return 0
            if m == "get_ProcessName":
                if isinstance(instance, _Obj):
                    return instance.ext.get("name", "explorer")
                return ""
            if m == "get_MainWindowTitle":
                if isinstance(instance, _Obj):
                    return instance.ext.get("title", "")
                return ""
            if m in ("WaitForExit", "Kill", "Close", "Dispose", "CloseMainWindow"):
                if m == "Kill":
                    self.emit("process", "TerminateProcess", "Process.Kill", action="terminate_process")
                return None
            if m == "get_HasExited":
                return 1
            if m in ("get_StandardOutput", "get_StandardError"):
                return _Obj("System.IO.StreamReader", {"data": bytearray(b"OK\r\n"), "pos": 0})
            if m == "get_ExitCode":
                return 0
        return None

    def _reg_norm(self, p: str) -> str:
        return (p or "").replace("/", "\\").strip("\\").lower()

    def _reg_root_name(self, a: Any) -> str:
        if isinstance(a, str) and a:
            low = a.lower()
            if "localmachine" in low or "hkey_local_machine" in low:
                return "HKEY_LOCAL_MACHINE"
            if "currentuser" in low or "hkey_current_user" in low:
                return "HKEY_CURRENT_USER"
            if "classesroot" in low or "hkey_classes_root" in low:
                return "HKEY_CLASSES_ROOT"
            if "users" in low or "hkey_users" in low:
                return "HKEY_USERS"
            if "currentconfig" in low:
                return "HKEY_CURRENT_CONFIG"
        try:
            n = int(a)
            if n & 0xFFFFFFFF == 0x80000002:
                return "HKEY_LOCAL_MACHINE"
            if n & 0xFFFFFFFF == 0x80000000:
                return "HKEY_CLASSES_ROOT"
            if n & 0xFFFFFFFF == 0x80000001:
                return "HKEY_CURRENT_USER"
            if n & 0xFFFFFFFF == 0x80000003:
                return "HKEY_USERS"
            if n & 0xFFFFFFFF == 0x80000005:
                return "HKEY_CURRENT_CONFIG"
        except Exception:
            pass
        return "HKEY_CURRENT_USER"

    def _reg_node(self, full: str) -> dict[str, Any]:
        k = self._reg_norm(full)
        node = self._reg_store.get(k)
        if node is None:
            seed = self._reg_seed.get(k)
            if seed is not None:
                node = dict(seed)
                self._reg_store[k] = node
        return node if node is not None else {}

    def _reg_is_blocked(self, full: str) -> bool:
        low = self._reg_norm(full)
        return any(x in low for x in ("kdnic", "virtualbox", "vbox", "vmware", "vmtools", "qemu", "bochs", "sandboxie", "sbie", "parallels", "hyper-v", "wine\\", "xen\\"))

    def _registry_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        # 静态根: Registry.CurrentUser / LocalMachine / ...
        if t.startswith("Microsoft.Win32.Registry") and "RegistryKey" not in t:
            if m.startswith("get_"):
                root = "HKEY_CURRENT_USER" if "CurrentUser" in m else "HKEY_LOCAL_MACHINE" if "LocalMachine" in m else "HKEY_CLASSES_ROOT" if "ClassesRoot" in m else "HKEY_CURRENT_USER"
                return _Obj("Microsoft.Win32.RegistryKey", {"key": root})
            if m == "OpenBaseKey":
                root = self._reg_root_name(args[0] if args else 0x80000001)
                return _Obj("Microsoft.Win32.RegistryKey", {"key": root})
            if m == "GetValue":
                full = str(args[0]) if args else ""
                name = str(args[1]).lower() if len(args) > 1 else ""
                default = args[2] if len(args) > 2 else None
                if self._reg_is_blocked(full):
                    return default
                node = self._reg_node(full)
                return node.get(name, default)
            if m == "SetValue":
                full = str(args[0]) if args else ""
                name = str(args[1]).lower() if len(args) > 1 else ""
                data = args[2] if len(args) > 2 else ""
                self.api_names["RegSetValueExW"] += 1
                self.record_registry("set", full, args[1] if len(args) > 1 else "", data)
                self._reg_store.setdefault(self._reg_norm(full), {})[name] = data
                return None
            return None
        if m == "OpenBaseKey":
            # 静态方法 Microsoft.Win32.RegistryKey.OpenBaseKey(RegistryHive, RegistryView)
            root = self._reg_root_name(args[0] if args else 0x80000001)
            return _Obj("Microsoft.Win32.RegistryKey", {"key": root})
        if not isinstance(instance, _Obj):
            return None
        key = str(instance.ext.get("key", "HKEY_CURRENT_USER"))
        if m == "OpenSubKey":
            if len(args) > 1 and isinstance(args[1], str) and not isinstance(args[1], bool):
                sub = str(args[0] or "") + "\\" + str(args[1])
            else:
                sub = str(args[0]) if args else ""
            full = key.rstrip("\\") + "\\" + sub.lstrip("\\") if sub else key
            if self._reg_is_blocked(full):
                return None
            return _Obj("Microsoft.Win32.RegistryKey", {"key": full})
        if m == "CreateSubKey":
            sub = str(args[0]) if args else ""
            full = key.rstrip("\\") + "\\" + sub.lstrip("\\")
            self.api_names["RegCreateKeyExW"] += 1
            self.record_registry("create", full)
            self._reg_store.setdefault(self._reg_norm(full), {})
            return _Obj("Microsoft.Win32.RegistryKey", {"key": full})
        if m in ("SetValue",):
            name = str(args[0]) if args else ""
            data = args[1] if len(args) > 1 else ""
            self.api_names["RegSetValueExW"] += 1
            self.record_registry("set", key, name, data)
            self._reg_store.setdefault(self._reg_norm(key), {})[name.lower()] = data
            return None
        if m in ("GetValue",):
            name = str(args[0]).lower() if args else ""
            node = self._reg_node(key)
            if name in node:
                return node[name]
            if len(args) > 1:
                return args[1]
            return None
        if m in ("DeleteValue",):
            name = str(args[0]) if args else ""
            self.api_names["RegDeleteValueW"] += 1
            self.record_registry("delete", key, name)
            self._reg_store.setdefault(self._reg_norm(key), {}).pop(name.lower(), None)
            return None
        if m in ("DeleteSubKey", "DeleteSubKeyTree"):
            sub = str(args[0]) if args else ""
            full = key.rstrip("\\") + "\\" + sub
            self.record_registry("delete", full)
            self._reg_store.pop(self._reg_norm(full), None)
            return None
        if m == "GetSubKeyNames":
            prefix = self._reg_norm(key) + "\\"
            names = []
            for k in list(self._reg_seed.keys()) + list(self._reg_store.keys()):
                if k.startswith(prefix):
                    rest = k[len(prefix):]
                    if rest and "\\" not in rest and rest not in names:
                        names.append(rest)
            return _Array("System.String", names)
        if m == "GetValueNames":
            return _Array("System.String", list(self._reg_node(key).keys()))
        if m in ("Close", "Dispose", "Flush"):
            return None
        return None

    def _assembly_from_bytes(self, mod: CilModule, a0: Any) -> Any:
        raw = None
        if isinstance(a0, _Array):
            raw = bytes(int(x or 0) & 0xFF for x in a0.items)
        elif isinstance(a0, _Obj) and isinstance(a0.ext, dict) and isinstance(a0.ext.get("items"), list):
            raw = bytes(int(x or 0) & 0xFF for x in a0.ext["items"])
        elif isinstance(a0, (bytes, bytearray)):
            raw = bytes(a0)
        if raw and raw[:2] == b"MZ":
            try:
                sub = CilModule(raw, self, name="payload.exe")
            except Exception:
                sub = None
            if sub is not None:
                # 仅触发模块初始化器；入口点/目标方法留给后续反射调用
                for tr in list(sub.type_by_name.values())[:4]:
                    if tr == 1 or sub._typename(tr) == "<Module>":
                        try:
                            sub._try_run_cctor(tr)
                        except Exception:
                            pass
                self.emit("module", "Assembly.Load", f"反射加载托管载荷 {len(raw)}B", action="load", module="memory", size=len(raw))
                return _Obj("System.Reflection.Assembly", {"module": sub, "name": "payload", "bytes": raw})
            return _Obj("System.Reflection.Assembly", {"module": None, "name": "payload"})
        return None

    def _assembly_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if m == "GetEntryAssembly":
            em = getattr(self, "entry_module", None)
            return _Obj("System.Reflection.Assembly", {"module": em if isinstance(em, CilModule) else mod, "name": self.name})
        if m in ("GetExecutingAssembly", "GetCallingAssembly"):
            return _Obj("System.Reflection.Assembly", {"module": mod, "name": self.name})
        if m in ("Load", "LoadFile", "LoadFrom", "UnsafeLoadFrom"):
            if args:
                a0 = args[0]
                asm = self._assembly_from_bytes(mod, a0)
                if asm is not None:
                    return asm
                if isinstance(a0, str):
                    return _Obj("System.Reflection.Assembly", {"module": None, "name": a0})
            return _Obj("System.Reflection.Assembly", {"module": None, "name": ""})
        if m in ("GetManifestResourceStream", "GetManifestResourceNames"):
            if m.endswith("Names"):
                return _Array("System.String", [str(r.Name) for r in mod.mresources])
            name = str(args[0]) if args else None
            raw = mod.get_resource_bytes(name)
            return _Obj("System.IO.MemoryStream", {"pos": 0, "data": bytearray(raw or b"")})
        if m in ("GetManifestResourceStream",):
            raw = mod.get_resource_bytes(None)
            return _Obj("System.IO.MemoryStream", {"pos": 0, "data": bytearray(raw or b"")})
        if m in ("GetTypes", "GetExportedTypes"):
            tmod = mod
            if isinstance(instance, _Obj) and isinstance(instance.ext.get("module"), CilModule):
                tmod = instance.ext["module"]
            exported = m == "GetExportedTypes"
            out = []
            for r in range(1, len(tmod.tdefs) + 1):
                nm = tmod._typename(r)
                if nm == "<Module>":
                    continue
                if exported:
                    try:
                        flags = tmod.tdefs[r - 1].Flags
                        vis = _ival(flags) & 7
                        if vis not in (1, 2):
                            continue
                    except Exception:
                        pass
                out.append(_TypeRefObj(nm, tmod))
            return _Array("System.Type", out)
        if m == "GetType":
            name = str(args[0]) if args else ""
            tmod = mod
            if isinstance(instance, _Obj) and isinstance(instance.ext.get("module"), CilModule):
                tmod = instance.ext["module"]
            hit = None
            for nm, rid in tmod.type_by_name.items():
                if nm == name or nm.endswith("." + name):
                    hit = rid
                    break
            if hit:
                try:
                    tmod._try_run_cctor(hit)
                except Exception:
                    pass
                return _TypeRefObj(tmod._typename(hit), tmod)
            return None
        if m in ("CreateInstance",):
            name = str(args[0]) if args else ""
            return self._activator_create(mod, [_TypeRefObj(name, mod)])
        if m in ("get_Location", "get_CodeBase"):
            return "C:\\dreamav\\" + self.name
        if m == "get_FullName":
            return self.name
        if m in ("GetName",):
            return _Obj("System.Reflection.AssemblyName", {"name": self.name})
        if m in ("GetCustomAttributes",):
            return _Array("System.Object", [])
        if m == "GetCustomAttributesData":
            return _Array("System.Object", [])
        if m in ("get_IsDynamic",):
            return 0
        return None

    def _activator_create(self, mod: CilModule, args: list[Any]) -> Any:
        if not args:
            if getattr(mod, "generic_ctx", None):
                args = [_TypeRefObj(mod.generic_ctx[-1][0], mod)]
            else:
                return None
        t = args[0]
        tname = t.name if isinstance(t, _TypeRefObj) else str(t)
        tmod = t.module if isinstance(t, _TypeRefObj) and t.module is not None else mod
        if len(args) > 1 and isinstance(args[1], _Array):
            cargs = list(args[1].items)
        elif len(args) > 1 and isinstance(args[1], _Obj) and "items" in args[1].ext:
            cargs = list(args[1].ext["items"])
        elif len(args) > 1 and isinstance(args[1], (list, tuple)):
            cargs = list(args[1])
        elif len(args) > 1:
            cargs = list(args[1:])
        else:
            cargs = []
        # 在类型所属模块（可能是 Assembly.Load 载入的内嵌程序集）中找 .ctor 并执行
        rid = tmod.type_by_name.get(tname)
        if rid is None:
            for nm, r in tmod.type_by_name.items():
                if nm == tname or nm.endswith("." + tname) or nm.split(".")[-1] == tname.split(".")[-1]:
                    rid = r
                    break
        if rid:
            tmod._try_run_cctor(rid)
            obj = tmod.make_typed_obj(rid)
            mrid = tmod._find_method(rid, ".ctor", len(cargs))
            if mrid:
                try:
                    tmod._invoke_methoddef(mrid, [obj] + cargs, owner_type=rid)
                except _CilThrow:
                    pass
            elif cargs and not tmod._find_method(rid, ".ctor", None):
                obj = self.construct_external(tmod, tname, cargs)
            return obj
        return self.construct_external(tmod, tname, cargs)

    def _type_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        tmod = instance.module if isinstance(instance, _TypeRefObj) and instance.module is not None else mod
        if m in ("op_Equality", "op_Inequality", "Equals"):
            a = instance if instance is not None else (args[0] if args else None)
            b = args[0] if instance is not None else (args[1] if len(args) > 1 else None)
            an = getattr(a, "name", None) or (a.type if isinstance(a, _Obj) else str(a))
            bn = getattr(b, "name", None) or (b.type if isinstance(b, _Obj) else str(b))
            eq = 1 if an == bn else 0
            return (1 - eq) if m == "op_Inequality" else eq
        if m == "GetTypeFromHandle":
            a = args[0] if args else None
            if isinstance(a, _TypeRefObj):
                return a
            return _TypeRefObj(str(a) if a else "", mod)
        if m == "GetType":
            name = str(args[0]) if args else ""
            rid = tmod.type_by_name.get(name)
            if rid is None:
                for nm, r in tmod.type_by_name.items():
                    if nm == name or nm.endswith("." + name):
                        rid = r
                        break
            return _TypeRefObj(tmod._typename(rid), tmod) if rid else _TypeRefObj(name, tmod)
        if m == "get_FullName" or m == "get_Name" or m == "get_Namespace":
            if isinstance(instance, _TypeRefObj):
                nm = instance.name
                if m == "get_Name":
                    return nm.split(".")[-1]
                if m == "get_Namespace":
                    return nm.rsplit(".", 1)[0] if "." in nm else ""
                return nm
            return ""
        if m == "get_Assembly":
            return _Obj("System.Reflection.Assembly", {"module": instance.module if isinstance(instance, _TypeRefObj) else mod, "name": self.name})
        if m == "GetConstructor":
            tname = instance.name if isinstance(instance, _TypeRefObj) else ""
            rid = tmod.type_by_name.get(tname)
            if rid is None:
                for nm, r in tmod.type_by_name.items():
                    if nm == tname or nm.endswith("." + tname):
                        rid = r
                        break
            mrid = tmod._find_method(rid, ".ctor", None) if rid else 0
            return _MethodRefObj(tmod, (0x06000000 | mrid) if mrid else 0, ".ctor", tname)
        if m in ("GetMethod", "GetMethods", "GetConstructors"):
            name = str(args[0]) if args and m != "GetMethods" else ""
            tname = instance.name if isinstance(instance, _TypeRefObj) else ""
            rid = tmod.type_by_name.get(tname)
            if rid is None:
                for nm, r in tmod.type_by_name.items():
                    if nm.endswith("." + tname):
                        rid = r
                        break
            if m in ("GetMethods",):
                out = []
                if rid:
                    start = int(tmod.tdefs[rid - 1].struct.MethodList_Index)
                    nxt = int(tmod.tdefs[rid].struct.MethodList_Index) if rid < len(tmod.tdefs) else len(tmod.methods) + 1
                    for mr in range(start, nxt):
                        row = tmod.methods[mr - 1]
                        fl = getattr(row, "Flags", None)
                        pub = getattr(fl, "mdPublic", None) if fl is not None else None
                        if pub is None:
                            pub = ((_ival(fl) & 7) == 6) if fl is not None else True
                        if not pub:
                            continue
                        out.append(_MethodRefObj(tmod, 0x06000000 | mr, str(row.Name), tname))
                # 继承自 System.Object 的公开方法排在声明方法之后
                for obj_m in ("ToString", "Equals", "GetHashCode", "GetType"):
                    out.append(_MethodRefObj(tmod, 0, obj_m, "System.Object"))
                return _Array("System.Reflection.MethodInfo", out)
            if rid:
                mrid = tmod._find_method(rid, name, None)
                if mrid:
                    return _MethodRefObj(tmod, 0x06000000 | mrid, name, tname)
            return _MethodRefObj(tmod, 0, name, tname)
        if m in ("InvokeMember",):
            # Type.InvokeMember 常见重载：
            #   (string name, BindingFlags invokeAttr, Binder binder, object target, object[] args)
            # 也兼容少量 3/4 参数旧形态。
            name = str(args[0]) if args else ""
            target = None
            cargs = None
            if len(args) >= 5:
                target = args[3]
                cargs = args[4]
            elif len(args) == 4:
                target = args[2]
                cargs = args[3]
            elif len(args) == 3:
                cargs = args[2]
            elif len(args) == 2:
                target = args[1]
            if isinstance(cargs, _Array):
                cargs_list = list(cargs.items)
            elif isinstance(cargs, _Obj) and isinstance(cargs.ext, dict) and isinstance(cargs.ext.get("items"), (list, tuple)):
                cargs_list = list(cargs.ext["items"])
            elif isinstance(cargs, (list, tuple)):
                cargs_list = list(cargs)
            elif cargs is None:
                cargs_list = []
            else:
                cargs_list = [cargs]
            tname = instance.name if isinstance(instance, _TypeRefObj) else ""
            if not tname and isinstance(target, _Obj):
                tname = target.type or ""
            tbase = tname.split("<", 1)[0]
            if tbase == "System.Reflection.Assembly" or tbase.endswith(".Assembly"):
                am = name
                if am in ("Load", "LoadFile", "LoadFrom", "UnsafeLoadFrom", "ReflectionOnlyLoad", "LoadWithPartialName"):
                    am = "Load"
                if am in ("Load", "GetTypes", "GetExportedTypes", "GetType", "GetEntryAssembly", "GetExecutingAssembly", "GetCallingAssembly", "CreateInstance"):
                    asm_target = target if isinstance(target, _Obj) else None
                    return self._assembly_method(tmod, "System.Reflection.Assembly", am, asm_target, cargs_list)
            if tbase == "System.Activator" and name in ("CreateInstance",):
                return self._activator_create(tmod, cargs_list)
            if tbase == "System.Type" and name == "GetType":
                return self._type_method(tmod, "System.Type", "GetType", _TypeRefObj("System.Type", tmod), cargs_list)
            if isinstance(instance, _TypeRefObj) and instance.module is not None:
                tmod = instance.module
                tname = instance.name
                rid = tmod.type_by_name.get(tname)
                if rid is None:
                    for nm, r in tmod.type_by_name.items():
                        if nm == tname or nm.endswith("." + tname):
                            rid = r
                            break
                if rid:
                    mrid = tmod._find_method(rid, name, len(cargs_list))
                    if mrid:
                        tmod._try_run_cctor(rid)
                        fobj = target
                        if name == ".ctor":
                            fobj = tmod.make_typed_obj(rid)
                        elif fobj is None:
                            fobj = _Obj(tname, {})
                        return tmod._invoke_methoddef(mrid, [fobj] + cargs_list, owner_type=rid)
            target_mod = None
            if isinstance(target, _Obj) and isinstance(target.ext, dict):
                tm = target.ext.get("_module")
                if isinstance(tm, CilModule):
                    target_mod = tm
            scan_mod = target_mod or tmod
            rid = scan_mod.type_by_name.get(tname)
            if rid:
                mrid = scan_mod._find_method(rid, name, len(cargs_list))
                if mrid:
                    scan_mod._try_run_cctor(rid)
                    return scan_mod._invoke_methoddef(mrid, ([target] if target is not None else []) + cargs_list, owner_type=rid)
            return None
        if m in ("GetTypes",):
            return _Array("System.Type", [_TypeRefObj(tmod._typename(r), tmod) for r in range(1, len(tmod.tdefs) + 1)])
        if m in ("IsAssignableFrom", "IsInstanceOfType", "IsSubclassOf"):
            return 1
        if m in ("GetProperties", "GetFields", "GetMembers", "GetEvents", "GetNestedTypes"):
            return _Array("System.Object", [])
        if m in ("GetCustomAttributes", "GetCustomAttributesData"):
            return _Array("System.Object", [])
        if m in ("GetTypeFromProgID", "GetTypeFromCLSID"):
            return _TypeRefObj(str(args[0]) if args else "", mod)
        if m in ("InvokeMember",):
            return None
        if isinstance(instance, _TypeRefObj) or m.startswith("get_Is"):
            tn = instance.name if isinstance(instance, _TypeRefObj) else ""
            base_tn = tn.split("<", 1)[0].rstrip("`0123456789")
            prim = {
                "System.Boolean", "System.Byte", "System.SByte", "System.Int16", "System.UInt16",
                "System.Int32", "System.UInt32", "System.Int64", "System.UInt64", "System.Char",
                "System.IntPtr", "System.UIntPtr", "System.Single", "System.Double",
            }
            if m == "get_IsPrimitive":
                return 1 if base_tn in prim else 0
            if m in ("get_IsGenericType", "get_IsGenericTypeDefinition", "get_ContainsGenericParameters"):
                return 1 if ("<" in tn or "`" in tn) and not tn.endswith("[]") else 0
            if m == "get_IsValueType":
                return 1 if base_tn in prim or base_tn in ("System.Decimal", "System.DateTime", "System.TimeSpan", "System.Guid") or base_tn in getattr(mod, "value_types", set()) else 0
            if m == "get_IsEnum":
                return 1 if base_tn in getattr(mod, "enum_types", set()) else 0
            if m == "get_IsArray":
                return 1 if tn.endswith("[]") else 0
            if m == "get_IsClass":
                return 0 if tn.endswith("[]") or base_tn in prim else 1
            if m == "get_IsInterface":
                return 1 if base_tn in getattr(mod, "interface_types", set()) else 0
            if m in ("get_IsPublic", "get_IsVisible", "get_IsSealed", "get_IsAbstract", "get_IsNested", "get_IsSerializable", "get_IsImport", "get_IsCOMObject"):
                return 0
            if m == "get_HasElementType":
                return 1 if tn.endswith("[]") else 0
            if m == "GetElementType":
                return _TypeRefObj(tn[:-2], mod) if tn.endswith("[]") else None
            if m == "get_UnderlyingSystemType":
                return instance
            if m == "get_BaseType":
                return _TypeRefObj("System.Object", mod)
            if m == "get_IsGenericParameter":
                return 1 if tn in ("!!0", "!!1", "!!2", "!!3") or tn.startswith("!!") else 0
            if m in ("GetGenericTypeDefinition", "GetGenericTypeDef"):
                if "<" in tn:
                    base = tn.split("<", 1)[0]
                    inner = tn[len(base) + 1:tn.rfind(">")]
                    depth = 0
                    n = 1
                    for ch in inner:
                        if ch == "<":
                            depth += 1
                        elif ch == ">":
                            depth -= 1
                        elif ch == "," and depth == 0:
                            n += 1
                    return _TypeRefObj(f"{base}`{n}", mod)
                return instance
            if m == "GetGenericArguments":
                if "<" in tn and tn.endswith(">"):
                    base = tn.split("<", 1)[0]
                    inner = tn[len(base) + 1:-1]
                    parts = []
                    depth = 0
                    cur = []
                    for ch in inner:
                        if ch == "<":
                            depth += 1
                        elif ch == ">":
                            depth -= 1
                        if ch == "," and depth == 0:
                            parts.append("".join(cur).strip())
                            cur = []
                        else:
                            cur.append(ch)
                    if cur:
                        parts.append("".join(cur).strip())
                    return _Array("System.Type", [_TypeRefObj(p, mod) for p in parts])
                return _Array("System.Type", [])
            if m == "MakeArrayType":
                return _TypeRefObj(tn + "[]", mod)
            if m == "MakeGenericType":
                args_t = args[0].items if args and isinstance(args[0], _Array) else list(args)
                base = tn.split("`", 1)[0].split("<", 1)[0]
                inner = ",".join(a.name if isinstance(a, _TypeRefObj) else str(a) for a in args_t)
                return _TypeRefObj(f"{base}<{inner}>", mod)
            if m.startswith("Get"):
                return None
        if m == "get_BaseType":
            return _TypeRefObj("System.Object", mod)
        return None

    def _reflection_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if m in ("get_DeclaringType", "get_ReflectedType") and isinstance(instance, _MethodRefObj):
            return _TypeRefObj(instance.owner, instance.module)
        if m == "get_Module" and isinstance(instance, _MethodRefObj):
            return _Obj("System.Reflection.Module", {"module": instance.module})
        if "MethodInfo" in t or "MethodBase" in t or "ConstructorInfo" in t:
            if m in ("Invoke",):
                imod = instance.module if isinstance(instance, _MethodRefObj) and instance.module is not None else mod
                target = args[0] if args else None
                if "ConstructorInfo" in t:
                    cargs = None
                    for a in args:
                        if isinstance(a, _Array):
                            cargs = a
                    if cargs is None:
                        cargs = _Array("System.Object", [])
                else:
                    cargs = args[1] if len(args) > 1 and isinstance(args[1], _Array) else _Array("System.Object", [])
                carg_items = list(cargs.items) if isinstance(cargs, _Array) else list(cargs or [])
                if isinstance(instance, _MethodRefObj) and instance.token and (instance.token >> 24) == 0x06:
                    mrid = instance.token & 0xFFFFFF
                    owner = imod.method_owner.get(mrid, 0)
                    imod._try_run_cctor(owner)
                    params, _, is_static = imod.method_sig(mrid)
                    if not is_static and target is None:
                        target = _Obj(imod._typename(owner))
                    allargs = ([] if is_static else [target]) + carg_items[:len(params)]
                    return imod._invoke_methoddef(mrid, allargs, owner_type=owner)
                if isinstance(instance, _MethodRefObj) and instance.owner and (instance.name == ".ctor" or "ConstructorInfo" in t):
                    return self._activator_create(imod, [_TypeRefObj(instance.owner, imod), _Array("System.Object", carg_items)])
                return None
            if m in ("get_Name",):
                return instance.name if isinstance(instance, _MethodRefObj) else ""
            if m in ("GetParameters",):
                return _Array("System.Object", [])
            return None
        if "PropertyInfo" in t:
            if m in ("GetValue",):
                return None
            if m in ("SetValue",):
                return None
        if "MemberInfo" in t:
            return None
        if "AssemblyName" in t:
            if m == "get_Name":
                return instance.ext.get("name", "") if isinstance(instance, _Obj) else ""
            return ""
        # 其它反射类型
        if m == ".ctor":
            return _Obj(t)
        return None

    def _resource_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if "ResourceManager" in t:
            if m == ".ctor":
                return None
            rmod = mod
            base = ""
            if isinstance(instance, _Obj):
                am = instance.ext.get("asm_module")
                if isinstance(am, CilModule):
                    rmod = am
                base = str(instance.ext.get("base", "") or "")
            if m in ("GetResourceSet", "get_ResourceManager"):
                return instance if isinstance(instance, _Obj) else _Obj(t, {"base": base})
            if m in ("GetObject", "GetString", "GetStream"):
                name = str(args[0]) if args else None
                table = rmod.get_resource_table(base) if base else rmod.get_resource_table(None)
                val = table.get(name) if name is not None else None
                if val is None and name:
                    for k, v in table.items():
                        if k.lower() == name.lower():
                            val = v
                            break
                if val is None and name:
                    # 混淆器可能篡改 ResourceManager 基名或隐藏在其他窗体的 .resources 中：
                    # 基名为空时按清单顺序扫描全部资源表，否则按前缀相似度优先匹配。
                    cands = []
                    for row in getattr(rmod, "mresources", []):
                        rn = str(getattr(row, "Name", "") or "")
                        low = rn.lower()
                        if not low.endswith(".resources") or low.endswith(".g.resources"):
                            continue
                        stem = rn[:-len(".resources")]
                        common = 0
                        for ca, cb in zip(stem.lower(), base.lower()):
                            if ca != cb:
                                break
                            common += 1
                        cands.append((common, stem))
                    for _, stem in sorted(cands, key=lambda x: -x[0]):
                        t2 = rmod.get_resource_table(stem)
                        v2 = t2.get(name)
                        if v2 is None:
                            for k, v in t2.items():
                                if k.lower() == name.lower():
                                    v2 = v
                                    break
                        if v2 is not None:
                            val = v2
                            break
                if m == "GetStream":
                    if isinstance(val, dict):
                        val = val.get("bytes")
                    if isinstance(val, str):
                        val = val.encode("utf-8")
                    return _Obj("System.IO.MemoryStream", {"pos": 0, "data": bytearray(val or b"")})
                if m == "GetString":
                    if isinstance(val, str):
                        return val
                    if isinstance(val, (bytes, bytearray)):
                        return bytes(val).decode("utf-8", "replace")
                    if val is None:
                        return ""
                    return str(val)
                # GetObject
                if val is None:
                    return None
                if isinstance(val, str):
                    return val
                if isinstance(val, (bytes, bytearray)):
                    return _Array("System.Byte", bytearray(val))
                if isinstance(val, dict) and "__user__" in val:
                    tn = str(val.get("__user__", ""))
                    b = bytes(val.get("bytes", b"") or b"")
                    if any(x in tn for x in ("Bitmap", "Icon", "Image")):
                        return _Obj("System.Drawing.Bitmap", {"data": b, "width": 0, "height": 0})
                    return _Array("System.Byte", bytearray(b))
                return val
        return None

    def _resource_set_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        rmod = mod
        base = ""
        if isinstance(instance, _Obj):
            am = instance.ext.get("asm_module")
            if isinstance(am, CilModule):
                rmod = am
            base = str(instance.ext.get("base", "") or "")
        if m in ("GetEnumerator", "GetEnumeratorImpl"):
            table = rmod.get_resource_table(base) if base else rmod.get_resource_table(None)
            if not table:
                # 与 GetObject 的兜底一致：基名被混淆时可回落到第一个带条目的 resources
                for row in getattr(rmod, "mresources", []):
                    rn = str(getattr(row, "Name", "") or "")
                    if rn.lower().endswith(".resources") and not rn.lower().endswith(".g.resources"):
                        stem = rn[:-len(".resources")]
                        t2 = rmod.get_resource_table(stem)
                        if t2:
                            table = t2
                            break
            keys: list[Any] = []
            vals: list[Any] = []
            entries: list[Any] = []
            for k, v in list(table.items())[:4096]:
                vv = v
                if isinstance(v, (bytes, bytearray)):
                    vv = _Array("System.Byte", bytearray(v))
                elif isinstance(v, dict):
                    if "__user__" in v:
                        tn = str(v.get("__user__", ""))
                        b = bytes(v.get("bytes", b"") or b"")
                        if any(x in tn for x in ("Bitmap", "Icon", "Image")):
                            vv = _Obj("System.Drawing.Bitmap", {"data": b, "width": 0, "height": 0})
                        else:
                            vv = _Array("System.Byte", bytearray(b))
                    else:
                        vv = _Obj("System.Collections.Hashtable", {"dict": dict(v)})
                keys.append(k)
                vals.append(vv)
                entries.append(_Obj("System.Collections.DictionaryEntry", {"key": k, "value": vv}))
            return _Obj("System.Resources.ResourceSet+ResourceEnumerator",
                        {"items": entries, "keys": keys, "values": vals, "idx": -1})
        if m == "GetString":
            name = str(args[0]) if args else ""
            table = rmod.get_resource_table(base) if base else rmod.get_resource_table(None)
            v = table.get(name)
            return v if isinstance(v, str) else ("" if v is None else str(v))
        if m == "GetObject":
            name = str(args[0]) if args else ""
            table = rmod.get_resource_table(base) if base else rmod.get_resource_table(None)
            v = table.get(name)
            if isinstance(v, (bytes, bytearray)):
                return _Array("System.Byte", bytearray(v))
            return v
        if m in ("get_ResourceManager",):
            return instance
        return None

    def _vb_app_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if not isinstance(instance, _Obj):
            return None
        ext = instance.ext
        if m == "set_MainForm":
            ext["mainform"] = args[0] if args else None
            return None
        if m == "get_MainForm":
            return ext.get("mainform")
        if m in ("set_ShutdownStyle", "set_EnableVisualStyles", "set_UseCompatibleTextRendering", "set_IsSingleInstance", "get_StartupForm"):
            if m == "get_StartupForm":
                return ext.get("mainform")
            return None
        if m != "Run":
            return None
        rid = mod.type_by_name.get(instance.type) or mod.type_by_name.get((instance.type or "").split(".")[-1])
        eargs = _Obj("Microsoft.VisualBasic.ApplicationServices.StartupEventArgs",
                     {"args": args[0] if args else _Array("System.String", []), "cancel": False})
        override_called = False
        if rid:
            # OnInitialize / OnStartup 事件回调，再走 OnCreateMainForm 创建主窗体
            for nm in ("OnInitialize", "OnStartup", "OnCreateMainForm", "OnRun"):
                mrid = mod._find_method(rid, nm, None)
                if not mrid:
                    continue
                # 跳过基类空实现：方法体为空/仅 ret 时直接跳过
                try:
                    params, _, _ = mod.method_sig(mrid)
                    invoke_args = [instance] + ([eargs] if params else [])
                    mod._invoke_methoddef(mrid, invoke_args, owner_type=rid)
                    override_called = True
                except _CilThrow:
                    pass
                except Exception:
                    pass
                if self.insns >= self.budget.max_ops or self.time_exceeded():
                    break
        form = self._ui_unwrap(ext.get("mainform"))
        if not isinstance(form, _Obj):
            forms = [self._ui_unwrap(f) for f in self.forms]
            forms = [f for f in forms if isinstance(f, _Obj) and ("Form" in (f.type or "") or (isinstance(f.ext, dict) and f.ext.get("_winforms")))]
            form = forms[0] if forms else None
        if form is None and rid:
            # 回退：实例化 Form1/MainForm 并作为主窗体
            for nm, r in mod.type_by_name.items():
                if nm.split(".")[-1] in ("Form1", "MainForm", "MainWindow"):
                    obj = mod.make_typed_obj(r)
                    ctor = mod._find_method(r, ".ctor", 0)
                    try:
                        if ctor:
                            mod._invoke_methoddef(ctor, [obj], owner_type=r)
                    except _CilThrow:
                        pass
                    form = obj
                    break
        if isinstance(form, _Obj):
            self._run_ui_pump(mod, form)
        elif not override_called:
            # 仍未产生窗体：尝试寻找并运行任意窗体/启动方法
            for f in list(self.forms)[:2]:
                if isinstance(f, _Obj):
                    self._run_ui_pump(mod, f)
                    break
        return 0

    @staticmethod
    def _ui_unwrap(value: Any) -> Any:
        """把 ldloca/ref 包装的窗体/委托/控件还原为真实对象，供 UI 事件泵使用。"""
        for _ in range(4):
            if isinstance(value, _Ref):
                try:
                    value = value.get()
                except Exception:
                    return None
            elif isinstance(value, _Box):
                value = value.value
            else:
                break
        return value

    @staticmethod
    def _ui_delegate(value: Any) -> Any:
        for _ in range(4):
            if isinstance(value, _Ref):
                try:
                    value = value.get()
                except Exception:
                    return None
            elif isinstance(value, _Box):
                value = value.value
            else:
                break
        return value

    def _application_method(self, mod: CilModule, m: str, instance: Any, args: list[Any]) -> Any:
        if m in ("EnableVisualStyles", "SetCompatibleTextRenderingDefault", "SetUnhandledExceptionMode", "add_ThreadException"):
            return None
        if m == "Run":
            form = self._ui_unwrap(args[0]) if args else None
            if not isinstance(form, _Obj):
                # 常见形态：Application.Run(new Form1()) 传入局部/字段引用时按 ref 解包；
                # 若仍不是控件对象，回退到已创建的第一个 WinForms 窗体。
                for f in self.forms:
                    ff = self._ui_unwrap(f)
                    if isinstance(ff, _Obj) and ("Form" in (ff.type or "") or (isinstance(ff.ext, dict) and ff.ext.get("_winforms"))):
                        form = ff
                        break
            self._run_ui_pump(mod, form)
            return None
        if m == "Exit":
            raise _StopExec("dotnet_exit_process")
        if m in ("get_ExecutablePath", "get_StartupPath"):
            return "C:\\dreamav\\" + self.name
        return None

    # ---- 并发任务（Task/async/await） ----
    def _async_builder_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if m in ("Create", "CreateCompleted"):
            return _Obj(t, {"task": _Obj("System.Threading.Tasks.Task", {"completed": True, "started": True, "result": None, "continuations": []}), "driving": False, "pending": None})
        if m in ("SetResult", "SetException", "SetStateMachine"):
            if isinstance(instance, _Ref):
                instance = instance.get()
            if isinstance(instance, _Obj):
                instance.ext["completed"] = True
            return None
        if m == "get_Task":
            if isinstance(instance, _Obj):
                return instance.ext.get("task") or _Obj("System.Threading.Tasks.Task", {"completed": True, "started": True})
            return _Obj("System.Threading.Tasks.Task", {"completed": True, "started": True})
        if m in ("Start", "StartWithResult"):
            st = args[0] if args else None
            return self._drive_async_state(mod, st, instance)
        if m in ("AwaitOnCompleted", "AwaitUnsafeOnCompleted", "UnsafeOnCompleted", "OnCompleted"):
            st = args[1] if len(args) > 1 else None
            if isinstance(instance, _Obj):
                if instance.ext.get("driving"):
                    # 当前 MoveNext 尚未返回：记录状态机，由外层驱动循环再次调用
                    if st is not None:
                        instance.ext["pending"] = st
                    return None
            return self._drive_async_state(mod, st, instance)
        return None

    def _drive_async_state(self, mod: CilModule, state_ref: Any, builder: Any) -> Any:
        state = state_ref
        if isinstance(state, _Ref):
            try:
                state = state.get()
            except Exception:
                state = None
        if isinstance(state, _Box):
            state = state.value
        if not isinstance(state, _Obj):
            return None
        b = builder if isinstance(builder, _Obj) else None
        for _ in range(6):
            if self.insns >= self.budget.max_ops or self.time_exceeded():
                break
            rid = mod.type_by_name.get(state.type)
            if not rid:
                rid = mod.type_by_name.get((state.type or "").split(".")[-1], 0)
            if not rid:
                break
            mrid = mod._find_method(rid, "MoveNext", 0) or mod._find_method(rid, "MoveNext", None)
            if not mrid:
                break
            if b is not None:
                b.ext["driving"] = True
                b.ext["pending"] = None
            try:
                mod._invoke_methoddef(mrid, [state], owner_type=rid)
            except _CilThrow:
                pass
            finally:
                if b is not None:
                    b.ext["driving"] = False
            if b is not None and b.ext.get("pending") is not None:
                pend = b.ext.get("pending")
                b.ext["pending"] = None
                state = pend
                if isinstance(state, _Ref):
                    try:
                        state = state.get()
                    except Exception:
                        state = None
                if isinstance(state, _Box):
                    state = state.value
                if isinstance(state, _Obj):
                    continue
            break
        return None

    def _dispatcher_timer_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        ext = instance.ext if isinstance(instance, _Obj) else None
        if ext is None:
            return None
        if m == "set_Interval":
            v = args[0] if args else 100
            if isinstance(v, _Obj):
                v = v.ext.get("total_milliseconds", v.ext.get("total_seconds", 100))
                if v is not None and isinstance(v, (int, float)) and v < 1000 and "total_seconds" in getattr(args[0], "ext", {}):
                    v = v * 1000
            ext["interval"] = v
            return None
        if m == "get_Interval":
            return ext.get("interval", 100)
        if m == "add_Tick":
            ext.setdefault("tick", []).append(args[0] if args else None)
            return None
        if m in ("Start", "set_IsEnabled"):
            if m == "set_IsEnabled" and args and args[0] is not None and not (isinstance(args[0], (int, bool)) and not args[0]):
                if isinstance(args[0], (int, bool)) and args[0] == 0:
                    ext["enabled"] = False
                    ext["started"] = False
                    return None
            ext["enabled"] = True
            ext["started"] = True
            if not any(x is instance for x in self.timers):
                self.timers.append(instance)
            return None
        if m in ("Stop", "Close", "Dispose"):
            ext["enabled"] = False
            ext["started"] = False
            return None
        return None

    def _dispatcher_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if m in ("get_CurrentDispatcher", "get_Dispatcher"):
            return _Obj(t, {})
        if m in ("Invoke", "InvokeAsync", "BeginInvoke") and args:
            dlg = args[0]
            if isinstance(dlg, _Delegate):
                try:
                    res = mod._invoke_delegate(dlg, list(args[1:]) if len(args) > 1 and isinstance(args[1], _Array) else [])
                    if m == "InvokeAsync":
                        return _Obj("System.Windows.Threading.DispatcherOperation", {"completed": True, "result": res})
                    return res
                except _CilThrow:
                    pass
            return None
        if m in ("Run", "Exit", "CheckAccess", "VerifyAccess", "BeginInvoke", "Pump", "PushFrame"):
            return 1 if m in ("CheckAccess", "VerifyAccess") else None
        return None

    def _task_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if "TaskAwaiter" in t or "ConfiguredTaskAwaitable" in t or "YieldAwaitable" in t:
            if m == "GetResult":
                task = instance.ext.get("task") if isinstance(instance, _Obj) else None
                if isinstance(task, _Obj):
                    return self._ensure_task(mod, task, need_result=True)
                return None
            if m == "OnCompleted":
                task = instance.ext.get("task") if isinstance(instance, _Obj) else None
                cb = args[0] if args else None
                if isinstance(task, _Obj):
                    self._ensure_task(mod, task)
                    if isinstance(cb, _Delegate):
                        try:
                            mod._invoke_delegate(cb, [])
                        except _CilThrow:
                            pass
                return None
            if m == "get_IsCompleted":
                task = instance.ext.get("task") if isinstance(instance, _Obj) else None
                return 1 if isinstance(task, _Obj) and task.ext.get("completed") else 0
            if m == "ConfigureAwait" or m == "GetAwaiter":
                if m == "GetAwaiter":
                    return _Obj("System.Runtime.CompilerServices.TaskAwaiter", {"task": instance})
                return instance
            return None
        if m == "Run" or (m == "StartNew" and ("Factory" in t or "TaskFactory" in t)):
            action = args[0] if args and isinstance(args[0], _Delegate) else None
            res = None
            if action is not None:
                try:
                    res = mod._invoke_delegate(action, [])
                except _CilThrow:
                    res = None
            return _Obj(t, {"action": action, "started": True, "completed": True, "result": res, "continuations": []})
        if m == "Delay":
            return _Obj(t, {"completed": True, "started": True, "action": None, "result": None, "continuations": []})
        if m in ("FromResult", "FromException", "FromCanceled"):
            return _Obj(t, {"completed": True, "started": True, "action": None, "result": args[0] if args else None, "continuations": []})
        if m in ("WhenAny", "WhenAll", "WaitAll"):
            # 参数通常是 Task[]，逐一驱动完成
            arr = args[0] if args else None
            if isinstance(arr, _Array):
                for it in arr.items[:64]:
                    if isinstance(it, _Obj):
                        self._ensure_task(mod, it)
            return _Obj(t, {"completed": True, "started": True})
        if m == "get_Factory":
            return _Obj("System.Threading.Tasks.TaskFactory", {})
        if m in ("Start", "RunSynchronously", "Wait", "GetAwaiter", "ConfigureAwait", "get_Result", "ContinueWith", "ContinueWithResult"):
            if m == "ContinueWith" or m == "ContinueWithResult":
                if isinstance(instance, _Obj):
                    self._ensure_task(mod, instance)
                    cb = args[0] if args else None
                    res = None
                    if isinstance(cb, _Delegate):
                        try:
                            res = mod._invoke_delegate(cb, [instance])
                        except _CilThrow:
                            res = None
                    return _Obj(t, {"completed": True, "started": True, "result": res, "continuations": []})
                return _Obj(t, {"completed": True})
            if isinstance(instance, _Obj):
                res = self._ensure_task(mod, instance, need_result=(m == "get_Result"))
                if m == "GetAwaiter":
                    return _Obj("System.Runtime.CompilerServices.TaskAwaiter", {"task": instance})
                if m == "get_Result":
                    return res
                return None
            return None
        if m == "get_IsCompleted":
            return 1 if isinstance(instance, _Obj) and instance.ext.get("completed") else 0
        if m == "get_IsFaulted":
            return 0
        if m == "get_IsCanceled":
            return 0
        if m == "get_Exception":
            return None
        if m == "get_Status":
            return 5
        if m == "Dispose":
            return None
        if m == "SetResult" or m == "TrySetResult":
            if isinstance(instance, _Obj) and not instance.ext.get("completed"):
                instance.ext["result"] = args[0] if args else None
                instance.ext["completed"] = True
                for cb in list(instance.ext.get("continuations", []))[:8]:
                    if isinstance(cb, _Delegate):
                        try:
                            mod._invoke_delegate(cb, [])
                        except _CilThrow:
                            pass
            return 1 if m == "TrySetResult" else None
        return None

    def _ensure_task(self, mod: CilModule, task: _Obj, *, need_result: bool = False) -> Any:
        ext = task.ext
        if not ext.get("started"):
            ext["started"] = True
            action = ext.get("action")
            res = None
            if isinstance(action, _Delegate):
                try:
                    res = mod._invoke_delegate(action, [])
                except _CilThrow:
                    res = None
            ext["result"] = res
            ext["completed"] = True
            for cb in list(ext.get("continuations", []))[:8]:
                if isinstance(cb, _Delegate):
                    try:
                        mod._invoke_delegate(cb, [task])
                    except _CilThrow:
                        pass
        return ext.get("result") if need_result else None

    # ---- WPF Application/Window 最小模型 ----
    def _wpf_app_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if m in (".ctor", "InitializeComponent", "add_DispatcherUnhandledException", "add_Activated", "add_Exit", "add_SessionEnding", "add_Navigating"):
            return None
        if m == "set_StartupUri" or m == "set_StartupUri":
            if isinstance(instance, _Obj) and args:
                instance.ext["startup_uri"] = self._arg_str(args[0])
            return None
        if m == "get_StartupUri":
            return instance.ext.get("startup_uri", "") if isinstance(instance, _Obj) else ""
        if m in ("get_Resources", "get_Properties", "get_Dispatcher"):
            if isinstance(instance, _Obj):
                return _Obj(t.replace("Application", "ResourceDictionary") if "Resources" in m else "System.Object", {})
            return _Obj("System.Object", {})
        if m == "FindResource":
            return None
        if m == "Run":
            app = instance
            if isinstance(app, _Obj):
                eargs = _Obj("System.Windows.StartupEventArgs", {"args": _Array("System.String", [])})
                rid = mod.type_by_name.get(app.type)
                # 触发 App 子类 override 的 OnStartup(StartupEventArgs)
                if rid:
                    for nm in ("OnStartup", "OnActivated", "OnExit"):
                        mrid = mod._find_method(rid, nm, 1) or mod._find_method(rid, nm, None)
                        if mrid:
                            try:
                                mod._invoke_methoddef(mrid, [app, eargs], owner_type=rid)
                            except _CilThrow:
                                pass
                # 未显式创建窗口但声明了 StartupUri/启动窗口：尝试实例化窗口并触发 Loaded
                pump_targets: list[Any] = []
                for f in self.forms[:4]:
                    if isinstance(f, _Obj) and isinstance(f.ext, dict) and ("handlers" in f.ext or "controls" in f.ext):
                        pump_targets.append(f)
                if not pump_targets:
                    win_rid = 0
                    uri = self._arg_str(app.ext.get("startup_uri", ""))
                    if uri:
                        base = uri.rsplit("/", 1)[-1]
                        if base.endswith(".xaml"):
                            base = base[:-5]
                        for nm, r in mod.type_by_name.items():
                            if nm.split(".")[-1] == base:
                                win_rid = r
                                break
                    if not win_rid:
                        for nm, r in mod.type_by_name.items():
                            short = nm.split(".")[-1]
                            if short in ("MainWindow", "Window1", "Form1", "MainForm"):
                                win_rid = r
                                break
                    if win_rid:
                        obj = _Obj(mod._typename(win_rid))
                        ctor = mod._find_method(win_rid, ".ctor", 0)
                        try:
                            if ctor:
                                mod._invoke_methoddef(ctor, [obj], owner_type=win_rid)
                        except _CilThrow:
                            pass
                        pump_targets.append(obj)
                for tgt in pump_targets:
                    self._run_ui_pump(mod, tgt)
                    if self.insns >= self.budget.max_ops or self.time_exceeded():
                        break
            return 0
        if m == "OnStartup" or m == "OnExit":
            return None
        return None

    def _wpf_window_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if not isinstance(instance, _Obj):
            return None
        ext = instance.ext
        if m.startswith("add_"):
            ext.setdefault("handlers", {}).setdefault(m[4:], []).append(args[0] if args else None)
            return None
        if m.startswith("set_"):
            ext[m[4:].lower()] = args[0] if args else None
            return None
        if m.startswith("get_"):
            return ext.get(m[4:].lower(), "" if m in ("get_Title", "get_Name", "get_Text") else None)
        if m in ("Show", "ShowDialog", "Activate", "ShowWindow"):
            self._run_ui_pump(mod, instance)
            return 1 if m == "ShowDialog" else None
        return None

    def _run_ui_pump(self, mod: CilModule, form: Any) -> None:
        if self._timer_ticks_left > 0:
            return
        form = self._ui_unwrap(form)
        nested = bool(self._in_ui_pump)
        active_forms: set[int] = self.__dict__.setdefault("_ui_pump_active", set())
        if nested:
            depth = int(self.__dict__.get("_ui_pump_depth", 0) or 0)
            # 允许事件处理器中弹出的模态子窗体继续泵事件（ShowDialog 常承载真正逻辑），
            # 但限制嵌套深度并禁止同一窗体递归重入，避免 Show/DoEvents 自激。
            if not isinstance(form, _Obj) or depth >= 3 or id(form) in active_forms:
                return
        else:
            if not isinstance(form, _Obj):
                for f in self.forms:
                    ff = self._ui_unwrap(f)
                    if isinstance(ff, _Obj) and ("Form" in (ff.type or "") or (isinstance(ff.ext, dict) and ff.ext.get("_winforms"))):
                        form = ff
                        break
            if not isinstance(form, _Obj):
                return
        prev_in_pump = self._in_ui_pump
        self._in_ui_pump = True
        active_forms.add(id(form))
        self._ui_pump_depth = int(self.__dict__.get("_ui_pump_depth", 0) or 0) + 1
        try:
            # 1) 触发窗体子类 override 的 OnLoad/OnShown/... 虚方法（WinForms/WPF 不通过 event 表调用）
            if isinstance(form, _Obj):
                rid = mod.type_by_name.get(form.type) or mod.type_by_name.get((form.type or "").split(".")[-1])
                if rid:
                    called = self.__dict__.setdefault("_ui_on_called", set())
                    for nm in ("OnLoad", "OnShown", "OnActivated", "OnPaint", "OnFormClosing", "OnFormClosed", "OnInitialized", "OnClick"):
                        key = (id(form), nm)
                        if key in called:
                            continue
                        mrid = mod._find_method(rid, nm, 1) or mod._find_method(rid, nm, None)
                        if not mrid:
                            continue
                        # 避免递归触发自身
                        called.add(key)
                        try:
                            mod._invoke_methoddef(mrid, [form, _Obj("System.EventArgs")], owner_type=rid)
                        except _CilThrow:
                            pass
                handlers = form.ext.get("handlers", {})
                for evname in ("Load", "Loaded", "Shown", "Activated", "Click", "FormClosing", "FormClosed", "Startup"):
                    for dlg in list(handlers.get(evname, [])):
                        dlg = self._ui_delegate(dlg)
                        if isinstance(dlg, _Delegate):
                            try:
                                mod._invoke_delegate(dlg, [form, _Obj("System.EventArgs")])
                            except (_CilThrow, _StopExec) as e:
                                if isinstance(e, _StopExec):
                                    raise
            # 1a) 模拟用户输入：给空文本框填默认值，驱动 TextChanged/校验逻辑
            user_triggers = 0
            all_controls: list[Any] = []
            if isinstance(form, _Obj):
                cstack: list[Any] = [form]
                # 设计器/异常中止时控件可能已保存在窗体字段/属性中但尚未挂入 Controls 集合；
                # 将这类控件对象也纳入事件泵，避免按钮/Load 事件处理器永远不触发。
                for _v in list((form.ext or {}).values()):
                    if isinstance(_v, _Obj) and isinstance(_v.ext, dict) and (
                        "handlers" in _v.ext or "controls" in _v.ext
                    ):
                        cstack.append(_v)
                cseen: set[int] = set()
                while cstack:
                    c0 = cstack.pop()
                    if not isinstance(c0, _Obj) or id(c0) in cseen:
                        continue
                    cseen.add(id(c0))
                    all_controls.append(c0)
                    cext0 = c0.ext if isinstance(c0.ext, dict) else {}
                    kids0 = cext0.get("controls") or cext0.get("items") or []
                    for ch0 in list(kids0 or []):
                        ch0 = self._ui_unwrap(ch0)
                        if isinstance(ch0, _Obj):
                            cstack.append(ch0)
                for ctl in all_controls:
                    cext0 = ctl.ext if isinstance(ctl.ext, dict) else {}
                    ctype0 = ctl.type or ""
                    if "TextBox" in ctype0 or "RichTextBox" in ctype0 or "MaskedTextBox" in ctype0:
                        if not str(cext0.get("text") or "").strip():
                            cext0["text"] = "admin"
                    elif "ComboBox" in ctype0 or "ListBox" in ctype0:
                        cext0["selectedindex"] = 0
                        cext0["selecteditem"] = "admin"
                    elif "CheckBox" in ctype0 or "RadioButton" in ctype0:
                        cext0["checked"] = 1
            # 1b) 模拟用户交互：遍历窗体控件树并触发一次已注册的事件处理器
            # （包括按钮点击、链接点击、文本变更、勾选变更等，隐藏逻辑常在事件里）
            # 先保证每个不同的处理器方法至少触发一次（菜单项/加载器等唯一逻辑不能被
            # 大量共享同一处理器的网格按钮耗尽触发配额），再补触发剩余控件事件。
            jobs: list[tuple[Any, _Delegate]] = []
            ev_order = (
                "Load", "Shown", "Click", "LinkClicked", "MouseClick", "DoubleClick",
                "ItemClick", "TextChanged", "CheckedChanged", "SelectedIndexChanged",
                "ValueChanged", "KeyDown", "KeyPress", "KeyUp", "MouseDown", "MouseUp",
            )
            for ctl in all_controls:
                if not isinstance(ctl, _Obj):
                    continue
                cext = ctl.ext if isinstance(ctl.ext, dict) else {}
                chs = cext.get("handlers") or {}
                if not chs:
                    continue
                evnames = [e for e in ev_order if e in chs]
                evnames += [e for e in chs if e not in evnames]
                for ev in evnames:
                    for dlg in list(chs.get(ev, [])):
                        dlg = self._ui_delegate(dlg)
                        if isinstance(dlg, _Delegate):
                            jobs.append((ctl, dlg))
            unique_jobs: list[tuple[Any, _Delegate]] = []
            rest_jobs: list[tuple[Any, _Delegate]] = []
            seen_tokens: set[Any] = set()
            seen_pairs: set[tuple[int, Any]] = set()
            for ctl, dlg in jobs:
                tok = dlg.token or id(dlg)
                if tok not in seen_tokens:
                    seen_tokens.add(tok)
                    unique_jobs.append((ctl, dlg))
                    continue
                pair = (id(ctl), tok)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    rest_jobs.append((ctl, dlg))
            triggered = 0
            for ctl, dlg in unique_jobs + rest_jobs:
                if triggered >= 96 or self.insns >= self.budget.max_ops or self.time_exceeded():
                    break
                triggered += 1
                try:
                    mod._invoke_delegate(dlg, [ctl, _Obj("System.EventArgs")])
                except _CilThrow:
                    pass
                except Exception:
                    pass
            # 2) 循环触发已启动 Timer 的 Tick（最多 80 次，支持键盘轮询/网络回连类行为）
            for _ in range(80):
                active = [tm for tm in self.timers if isinstance(tm, _Obj) and (tm.ext.get("enabled") or tm.ext.get("started"))]
                if not active:
                    break
                for tm in active:
                    for dlg in list(tm.ext.get("tick", [])):
                        dlg = self._ui_delegate(dlg)
                        if isinstance(dlg, _Delegate):
                            self._timer_ticks_left += 1
                            try:
                                mod._invoke_delegate(dlg, [tm, _Obj("System.EventArgs")])
                            except _CilThrow:
                                pass
                            finally:
                                self._timer_ticks_left -= 1
                if self.insns >= self.budget.max_ops or self.time_exceeded():
                    break
        finally:
            active_forms.discard(id(form))
            self._ui_pump_depth = max(0, int(self.__dict__.get("_ui_pump_depth", 1) or 1) - 1)
            self._in_ui_pump = prev_in_pump

    def _bitmap_decode(self, bitmap: Any) -> dict[str, Any]:
        """惰性解码 System.Drawing.Bitmap 内的 PNG/BMP/GIF/JPEG 像素。

        资源里的 Bitmap 常由 BinaryFormatter 序列化，图像流前可能有头/尾；
        行为模拟只需要按 (x,y) 读取色值，因此用 Pillow 解成 RGBA 字节缓存。
        """
        if not isinstance(bitmap, _Obj):
            return {}
        ext = bitmap.ext
        if ext.get("pixels") is not None:
            return ext
        raw = ext.get("data")
        if not raw and isinstance(ext.get("args"), (list, tuple)) and ext["args"]:
            for a in ext["args"]:
                if isinstance(a, _Obj):
                    d = a.ext.get("data")
                    if isinstance(d, (bytes, bytearray)) and d:
                        raw = bytes(d)
                        break
                if isinstance(a, (bytes, bytearray)) and a:
                    raw = bytes(a)
                    break
        if isinstance(raw, (bytes, bytearray)) and raw:
            blob = bytes(raw)
            sigs = (b"\x89PNG\r\n\x1a\n", b"BM", b"GIF87a", b"GIF89a", b"\xff\xd8\xff")
            starts = []
            for sig in sigs:
                p = blob.find(sig)
                if p >= 0:
                    starts.append(p)
            for p in sorted(set(starts)):
                try:
                    from PIL import Image
                    im = Image.open(io.BytesIO(blob[p:]))
                    im.load()
                    rgba = im.convert("RGBA").tobytes()
                    ext["pixels"] = rgba
                    ext["width"] = int(im.width)
                    ext["height"] = int(im.height)
                    return ext
                except Exception:
                    continue
        ext.setdefault("pixels", None)
        ext.setdefault("width", int(ext.get("width") or 0))
        ext.setdefault("height", int(ext.get("height") or 0))
        return ext

    def _winforms_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if "ColorTranslator" in t:
            if m == "ToWin32":
                c = args[0] if args else None
                if isinstance(c, _Obj):
                    r = int(c.ext.get("r", 0) or 0)
                    g = int(c.ext.get("g", 0) or 0)
                    b = int(c.ext.get("b", 0) or 0)
                    return (r & 0xFF) | ((g & 0xFF) << 8) | ((b & 0xFF) << 16)
                return int(c or 0) if isinstance(c, (int, float)) else 0
            return None
        if t == "System.Drawing.Color" or t.endswith(".Color"):
            if m == "FromArgb":
                nums = [int(x or 0) for x in args if isinstance(x, (int, float))]
                if len(nums) >= 3:
                    a = nums[0] if len(nums) >= 4 else 255
                    r, g, b = (nums[-3], nums[-2], nums[-1])
                else:
                    a, r, g, b = 255, 0, 0, 0
                return _Obj("System.Drawing.Color", {"r": r & 255, "g": g & 255, "b": b & 255, "a": a & 255})
            if isinstance(instance, _Obj):
                ext = instance.ext
                if m in ("get_R", "R"):
                    return int(ext.get("r", 0) or 0)
                if m in ("get_G", "G"):
                    return int(ext.get("g", 0) or 0)
                if m in ("get_B", "B"):
                    return int(ext.get("b", 0) or 0)
                if m in ("get_A", "A"):
                    return int(ext.get("a", 255) or 0)
                if m == "ToArgb":
                    a = int(ext.get("a", 255) if ext.get("a") is not None else 255) & 0xFF
                    val = (a << 24) | ((int(ext.get("r", 0) or 0) & 0xFF) << 16) | ((int(ext.get("g", 0) or 0) & 0xFF) << 8) | (int(ext.get("b", 0) or 0) & 0xFF)
                    return val - 0x100000000 if val >= 0x80000000 else val
            elif isinstance(instance, tuple) and len(instance) >= 4:
                if m in ("get_R", "R"):
                    return int(instance[0] or 0)
                if m in ("get_G", "G"):
                    return int(instance[1] or 0)
                if m in ("get_B", "B"):
                    return int(instance[2] or 0)
                if m in ("get_A", "A"):
                    return int(instance[3] or 0)
                if m == "ToArgb":
                    a = int(instance[3] if instance[3] is not None else 255) & 0xFF
                    val = (a << 24) | ((int(instance[0] or 0) & 0xFF) << 16) | ((int(instance[1] or 0) & 0xFF) << 8) | (int(instance[2] or 0) & 0xFF)
                    return val - 0x100000000 if val >= 0x80000000 else val
            if m == "get_White":
                return _Obj("System.Drawing.Color", {"r": 255, "g": 255, "b": 255, "a": 255})
            if m == "get_Black":
                return _Obj("System.Drawing.Color", {"r": 0, "g": 0, "b": 0, "a": 255})
            return None
        if "System.Drawing.Bitmap" in t or t == "System.Drawing.Image":
            if m in ("GetPixel",):
                ext = self._bitmap_decode(instance)
                x = int(args[0] or 0) if args else 0
                y = int(args[1] or 0) if len(args) > 1 else 0
                w = int(ext.get("width", 0) or 0)
                h = int(ext.get("height", 0) or 0)
                px = ext.get("pixels")
                if px and 0 <= x < w and 0 <= y < h:
                    o = (y * w + x) * 4
                    return (px[o], px[o + 1], px[o + 2], px[o + 3])
                return (0, 0, 0, 255)
            if m in ("get_Width", "Width", "get_Height", "Height"):
                ext = self._bitmap_decode(instance)
                return int(ext.get("width" if "Width" in m else "height", 0) or 0)
            if m in ("FromStream", "FromFile", "FromHbitmap"):
                if m == "FromFile" and args:
                    p = str(args[0])
                    blob = self.vfs.get(p.lower())
                    if blob is None and self._is_self_path(p):
                        blob = bytes(self.data)
                    if blob is None:
                        blob = mod.get_resource_bytes(p.rsplit("\\", 1)[-1]) or b""
                    return _Obj("System.Drawing.Bitmap", {"data": bytes(blob), "filename": p})
                a0 = args[0] if args else None
                blob = b""
                if isinstance(a0, _Obj) and isinstance(a0.ext.get("data"), (bytes, bytearray)):
                    blob = bytes(a0.ext["data"])
                elif isinstance(a0, (bytes, bytearray)):
                    blob = bytes(a0)
                return _Obj("System.Drawing.Bitmap", {"data": blob})
            if m == "Save":
                p = str(args[0]) if args else ""
                if p:
                    ext = self._bitmap_decode(instance)
                    self.record_file_write(p, bytes(ext.get("data") or b"BM" + b"\x00" * 32), "Image.Save")
                return None
            return None
        if m == "get_IsDisposed":
            if instance is None:
                return 1
            if isinstance(instance, _Obj):
                return 1 if instance.ext.get("disposed") else 0
            return 0
        if "Rectangle" in t or t.endswith(".Size") or t.endswith(".Point"):
            ext = instance.ext if isinstance(instance, _Obj) else {}
            if m in ("get_Width", "Width"):
                return int(ext.get("width", 1920) or 0)
            if m in ("get_Height", "Height"):
                return int(ext.get("height", 1080) or 0)
            if m in ("get_X", "get_Left", "X"):
                return int(ext.get("x", ext.get("left", 0)) or 0)
            if m in ("get_Y", "get_Top", "Y"):
                return int(ext.get("y", ext.get("top", 0)) or 0)
            if m == "get_Right":
                return int(ext.get("x", 0) or 0) + int(ext.get("width", 1920) or 0)
            if m == "get_Bottom":
                return int(ext.get("y", 0) or 0) + int(ext.get("height", 1080) or 0)
            if m in ("get_Size",):
                return _Obj("System.Drawing.Size", {"width": ext.get("width", 1920), "height": ext.get("height", 1080)})
            if m in ("get_Location",):
                return _Obj("System.Drawing.Point", {"x": ext.get("x", 0), "y": ext.get("y", 0)})
            if m in ("Contains",):
                return 1
            return None
        if "Screen" in t:
            rect = _Obj("System.Drawing.Rectangle", {"x": 0, "y": 0, "width": 1920, "height": 1080})
            if m in ("get_PrimaryScreen", "get_AllScreens"):
                scr = _Obj(t, {"bounds": rect, "working_area": rect, "primary": True})
                if m == "get_AllScreens":
                    return _Array(t, [scr])
                return scr
            if m in ("get_Bounds", "get_WorkingArea"):
                return instance.ext.get("bounds", rect) if isinstance(instance, _Obj) else rect
            if m == "get_Primary":
                return 1
            if m == "get_DeviceName":
                return "\\\\.\\DISPLAY1"
            return None
        if "MessageBox" in t:
            if m == "Show":
                return 1
            return None
        if "Application" in t:
            return self._application_method(mod, m, instance, args)
        if "Timer" in t and isinstance(instance, _Obj):
            ext = instance.ext
            if m in (".ctor",) or (m in ("Start",) or (m == "set_Enabled" and args and args[0])) or m == "set_Interval":
                if not any(x is instance for x in self.timers):
                    self.timers.append(instance)
            if m in ("Start",):
                ext["started"] = True
                ext["enabled"] = True
                return None
            if m in ("Stop",):
                ext["started"] = False
                ext["enabled"] = False
                return None
            if m == "set_Interval":
                ext["interval"] = int(args[0] or 0) if args else 0
                return None
            if m == "get_Interval":
                return ext.get("interval", 0)
            if m == "set_Enabled":
                ext["enabled"] = bool(args[0]) if args else False
                if ext["enabled"]:
                    ext["started"] = True
                return None
            if m == "add_Tick":
                ext.setdefault("tick", []).append(args[0] if args else None)
                return None
            if m in ("Dispose", "Close"):
                ext["started"] = False
                return None
            return None
        if "ControlCollection" in t or "ObjectCollection" in t or "RowCollection" in t:
            if isinstance(instance, _Obj):
                items = instance.ext.setdefault("items", [])
                if m == "Add":
                    items.append(self._ui_unwrap(args[0]) if args else None)
                    return None
                if m in ("AddRange",) and args and isinstance(args[0], (list, tuple, _Array)):
                    raw_items = args[0].items if isinstance(args[0], _Array) else args[0]
                    items.extend(self._ui_unwrap(x) for x in raw_items)
                    return None
                if m == "Clear":
                    items.clear()
                    return None
                if m == "get_Count":
                    return len(items)
                if m == "get_Item":
                    idx = int(args[0] or 0) if args else 0
                    return self._ui_unwrap(items[idx]) if 0 <= idx < len(items) else None
                if m == "Contains":
                    return 1 if (args[0] if args else None) in items else 0
                if m == "Remove":
                    try:
                        items.remove(args[0] if args else None)
                    except Exception:
                        pass
                    return None
            return None
        if "Control" in t or "Form" in t or "Button" in t or "Label" in t or "TextBox" in t or "DataGridView" in t or "Panel" in t or "PictureBox" in t or "ListBox" in t or "ComboBox" in t or "CheckBox" in t or "WebBrowser" in t or "RichTextBox" in t or "MenuStrip" in t or "ToolStrip" in t or "NotifyIcon" in t or "OpenFileDialog" in t or "SaveFileDialog" in t or "FolderBrowserDialog" in t or "ColorDialog" in t or "FontDialog" in t:
            if not isinstance(instance, _Obj):
                if m == ".ctor":
                    return _Obj(t, {"handlers": {}, "controls": [], "text": ""})
                return None
            ext = instance.ext
            if m.startswith("add_"):
                evname = m[4:]
                ext.setdefault("handlers", {}).setdefault(evname, []).append(args[0] if args else None)
                return None
            if m.startswith("remove_"):
                return None
            if m in ("Show", "ShowDialog", "Activate", "BringToFront", "Focus", "Refresh"):
                if "Form" in t or "Form" in instance.type or (isinstance(instance.ext, dict) and instance.ext.get("_winforms")):
                    self._run_ui_pump(mod, instance)
                return 1 if m == "ShowDialog" else None
            if m in ("Control", "Button", "Label", "TextBox", "DataGridView", "Panel", "PictureBox", "ListBox", "ComboBox", "CheckBox", "Form", "UserControl", "RichTextBox") or m == ".ctor":
                return None
            if m in ("get_Controls",):
                coll = _Obj("System.Windows.Forms.ControlCollection", {"owner": instance, "items": ext.setdefault("controls", [])})
                return coll
            if m in ("get_Text", "get_Name", "get_Interval", "get_Enabled", "get_Visible", "get_BackColor", "get_ForeColor"):
                key = m[4:].lower()
                return ext.get(key, "" if "Text" in m or "Name" in m else (1 if "Enabled" in m or "Visible" in m else None))
            if m.startswith("set_") or m in ("SuspendLayout", "ResumeLayout", "PerformLayout", "Dispose", "Close", "Hide"):
                key = m[4:].lower() if m.startswith("set_") else None
                if key and args:
                    ext[key] = args[0]
                return None
            if m in ("get_SelectedIndex",):
                return ext.get("selectedindex", 0)
            if m in ("get_SelectedItem", "get_SelectedValue"):
                return ext.get("selecteditem", "")
            if m in ("get_Value", "get_Checked"):
                return ext.get("value", 0)
            if m in ("set_Value", "set_Checked"):
                if args:
                    ext["value"] = args[0]
                return None
            if m == "get_Items":
                return _Obj("System.Windows.Forms.ComboBox.ObjectCollection", {"items": []})
            if m in ("get_Rows",):
                return _Obj("System.Windows.Forms.DataGridViewRowCollection", {"items": []})
            if m in ("DoEvents",):
                return None
            if m.startswith("get_"):
                key = m[4:].lower()
                if key in ext:
                    return ext.get(key)
            return None
        if "System.Windows.Forms.HtmlDocument" in t or "HtmlElement" in t or "WebBrowser" in t:
            return None
        if "Image" in t or "Bitmap" in t:
            if m in ("FromStream", "FromFile", "FromHbitmap"):
                return _Obj("System.Drawing.Bitmap", {})
            if m == "Save":
                p = str(args[0]) if args else ""
                if p:
                    self.record_file_write(p, b"BM" + b"\x00" * 32, "Image.Save")
                return None
            return None
        return None

    def _stacktrace_method(self, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if "StackTrace" in t:
            frames = instance.ext.get("frames", []) if isinstance(instance, _Obj) else []
            if m == "GetFrame":
                try:
                    idx = int(args[0] or 0) if args else 0
                except Exception:
                    idx = 0
                return frames[idx] if 0 <= idx < len(frames) else None
            if m == "get_FrameCount":
                return len(frames)
            if m == "GetFrames":
                return _Array("System.Diagnostics.StackFrame", list(frames))
            if m == "ToString":
                return ""
            return None
        if "StackFrame" in t:
            if m == "GetMethod":
                return instance.ext.get("method") if isinstance(instance, _Obj) else None
            if m == "GetFileName":
                return ""
            if m in ("GetFileLineNumber", "GetFileColumnNumber"):
                return 0
            if m == "GetILOffset":
                return -1
            return None
        return None

    def _thread_method(self, mod: CilModule, m: str, instance: Any, args: list[Any]) -> Any:
        if m == "Sleep":
            ms = int(args[0] or 0) if args else 0
            # 0xFFFFFFFF（-1）视作 INFINITE 的长等待
            if ms < 0:
                ms = 0xFFFFFFFF
            if self.thread_sleep_events < 120:
                self.emit("sleep", "Sleep", f"{ms}ms", action="sleep", ms=ms)
                self.thread_sleep_events += 1
            self.api_names["Sleep"] += 1
            self.fake_tick += min(ms, 10_000_000)
            # 后台线程里的长 Sleep 通常意味着轮询循环；结束该线程体把预算留给其他线程/主逻辑
            if self.in_thread and ms >= 1000:
                raise _StopExec("dotnet_thread_sleep")
            return None
        if m in ("Start",):
            if isinstance(instance, _Obj):
                instance.ext["started"] = True
                target = instance.ext.get("target")
                state = instance.ext.get("state")
                if args and args[0] is not None:
                    state = args[0]
                if isinstance(target, _Delegate) and not instance.ext.get("ran") and not instance.ext.get("queued"):
                    instance.ext["queued"] = True
                    instance.ext["ran"] = True
                    self.pending_threads.append((target, state))
            return None
        if m in ("Join",):
            # 线程 Join：有限执行该线程体（若仍在队列中）
            if isinstance(instance, _Obj):
                target = instance.ext.get("target")
                state = instance.ext.get("state")
                if isinstance(target, _Delegate) and not instance.ext.get("joined_ran"):
                    instance.ext["joined_ran"] = True
                    old_in, old_lim, old_dl = self.in_thread, self.insn_limit, self._deadline
                    self.in_thread = True
                    self.insn_limit = min(self.budget.max_ops, self.insns + 40_000)
                    self._deadline = min(self.start_time + self.budget.max_seconds, time.process_time() + 0.12)
                    try:
                        mod._invoke_delegate(target, [state] if state is not None else [])
                    except (_CilThrow, _StopExec):
                        pass
                    finally:
                        self.in_thread, self.insn_limit, self._deadline = old_in, old_lim, old_dl
            return None
        if m in ("Abort", "Interrupt", "Suspend", "Resume", "set_IsBackground", "set_Priority", "SetApartmentState", "TrySetApartmentState", "set_Name", "BeginInit", "EndInit"):
            return None
        if m == "get_IsAlive":
            return 1 if isinstance(instance, _Obj) and instance.ext.get("started") else 0
        if m == "get_CurrentThread":
            return _Obj("System.Threading.Thread", {"target": None, "started": True})
        if m in ("GetDomain", "get_CurrentDomain"):
            return _Obj("System.AppDomain", {"module": mod, "basedir": "C:\\dreamav\\"})
        if m == "get_ManagedThreadId":
            return 1
        if m == "get_CurrentPrincipal":
            return _Obj("System.Security.Principal.WindowsPrincipal", {})
        return None

    def run_pending_threads(self, mod: CilModule) -> None:
        """主入口完成后按顺序执行后台线程体；每个线程独立指令/时间片，防止无限轮询饿死其他逻辑。"""
        pending = list(self.pending_threads)
        self.pending_threads.clear()
        for item in pending[:24]:
            try:
                target, state = item[0], item[1] if len(item) > 1 else None
            except Exception:
                continue
            if not isinstance(target, _Delegate):
                continue
            if self.insns >= self.budget.max_ops or self.time_exceeded():
                break
            old_in, old_lim, old_dl = self.in_thread, self.insn_limit, self._deadline
            self.in_thread = True
            self.insn_limit = min(self.budget.max_ops, self.insns + 35_000)
            self._deadline = min(self.start_time + self.budget.max_seconds, time.process_time() + 0.12)
            try:
                mod._invoke_delegate(target, [state] if state is not None else [])
            except (_CilThrow, _StopExec):
                pass
            finally:
                self.in_thread, self.insn_limit, self._deadline = old_in, old_lim, old_dl

    def _sync_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if "Interlocked" in t:
            if m in ("Increment", "Decrement", "Add", "Exchange", "CompareExchange"):
                ref = args[0] if args else None
                if isinstance(ref, _Ref):
                    # 先按 .NET 语义处理交换类原语：位置为引用类型（对象/数组槽位）时
                    # 不能被强制转成 int；CompareExchange 的参数顺序是
                    # (location1, value, comparand)，返回的是写入前的旧值。
                    if m == "CompareExchange":
                        old = ref.get()
                        comparand = args[2] if len(args) > 2 else 0
                        # 引用类型槽位的初始值是 null/None，comparand 也为 null 时应当
                        # 判定相等并完成写入；只有数值槽位（comparand 非 None）才把
                        # 未初始化的 None 当作 0。
                        old_cmp = 0 if (old is None and comparand is not None) else old
                        if old_cmp == comparand:
                            ref.set(args[1] if len(args) > 1 else 0)
                        return old_cmp
                    if m == "Exchange":
                        old = ref.get()
                        ref.set(args[1] if len(args) > 1 else 0)
                        return 0 if old is None else old
                    v = int(ref.get() or 0)
                    if m == "Increment":
                        v += 1
                    elif m == "Decrement":
                        v -= 1
                    elif m == "Add":
                        v += int(args[1] or 0)
                    ref.set(v)
                    return v
                return 0
            return None
        if "Monitor" in t:
            if m == "Enter" and args:
                first = args[0]
                if isinstance(first, _Obj):
                    if not first.ext.get("_monitor"):
                        first.ext["_monitor"] = True
                        self._run_ui_pump(mod, first) if first in self.forms else None
                return None
            return None
        if any(x in t for x in ("Mutex", "WaitHandle", "Semaphore", "ManualResetEvent", "AutoResetEvent", "EventWaitHandle")):
            if m == ".ctor":
                if "Mutex" in t and len(args) > 1 and isinstance(args[1], str) and args[1]:
                    name = args[1]
                    created = name not in self._mutex_names
                    self._mutex_names.add(name)
                    if len(args) >= 3:
                        self._write_out(args[2], 1 if created else 0)
                    return _Obj(t, {"name": name, "owned": True, "created": created})
                return None
            if m in ("OpenExisting", "TryOpenExisting"):
                name = str(args[0]) if args else ""
                exists = name in self._mutex_names
                if m == "TryOpenExisting":
                    if len(args) > 1:
                        self._write_out(args[1], _Obj(t, {"name": name, "owned": True, "created": False}) if exists else None)
                    return 1 if exists else 0
                if not exists:
                    # 不存在同名互斥体时 .NET 抛出 WaitHandleCannotBeOpenedException；
                    # 样本常用它做单实例/沙箱探测，返回假对象会走错分支。
                    raise _CilThrow(_Obj("System.Threading.WaitHandleCannotBeOpenedException"))
                return _Obj(t, {"name": name, "owned": True, "created": False})
            if m in ("WaitOne", "WaitAll", "WaitAny"):
                had_pending = bool(self.pending_threads)
                if had_pending:
                    self.run_pending_threads(mod)
                def _is_sig(h: Any, consume: bool = False) -> bool:
                    if not isinstance(h, _Obj):
                        return True
                    ht = str(getattr(h, "type", "") or "")
                    if "Mutex" in ht or "Semaphore" in ht:
                        return bool(h.ext.get("owned", h.ext.get("count", 1)))
                    if "Event" in ht or "WaitHandle" in ht:
                        sig = bool(h.ext.get("signaled", False))
                        if sig and consume and h.ext.get("auto"):
                            h.ext["signaled"] = False
                        return sig
                    return True
                if m == "WaitOne":
                    h = instance if isinstance(instance, _Obj) else (args[0] if args else None)
                    if _is_sig(h, consume=True):
                        return 1
                    return 0 if had_pending else 1
                hs = args[0] if args and isinstance(args[0], _Array) else _Array("System.Threading.WaitHandle", [])
                sigs = [_is_sig(h) for h in hs.items]
                if m == "WaitAll":
                    if all(sigs):
                        for h in hs.items:
                            if isinstance(h, _Obj) and h.ext.get("auto"):
                                h.ext["signaled"] = False
                        return 1
                    return 0 if had_pending else 1
                for i, ok in enumerate(sigs):
                    if ok:
                        if isinstance(hs.items[i], _Obj) and hs.items[i].ext.get("auto"):
                            hs.items[i].ext["signaled"] = False
                        return i
                return 258 if had_pending else 0
            if m == "Set":
                if isinstance(instance, _Obj):
                    instance.ext["signaled"] = True
                return 1
            if m == "Reset":
                if isinstance(instance, _Obj):
                    instance.ext["signaled"] = False
                return 1
            if m in ("ReleaseMutex",):
                if isinstance(instance, _Obj):
                    instance.ext["owned"] = False
                return None
            if m in ("Release",):
                if isinstance(instance, _Obj):
                    instance.ext["count"] = int(instance.ext.get("count", 0) or 0) + 1
                return 1
            if m in ("Dispose", "Close"):
                return None
            return 1
        return None

    def _sym_crypt(self, alg: Any, raw: bytes, encrypt: bool) -> bytes:
        """对对称加密做真实 AES/DES 变换；失败才退回可逆占位。"""
        if not isinstance(alg, _Obj) or not raw:
            return bytes(b ^ 0x5A for b in raw)
        def tob(v: Any) -> bytes:
            if isinstance(v, _Array):
                return bytes((int(x or 0) & 0xFF) for x in v.items)
            if isinstance(v, (bytes, bytearray, memoryview)):
                return bytes(v)
            if isinstance(v, str):
                return v.encode("utf-8", "replace")
            return b""
        key = tob(alg.ext.get("key"))
        iv = tob(alg.ext.get("iv"))
        try:
            mode = int(alg.ext.get("mode", 1) or 1)
        except Exception:
            mode = 1
        try:
            pad = int(alg.ext.get("padding", 2) or 2)
        except Exception:
            pad = 2
        tn = str(alg.ext.get("t", "") or getattr(alg, "type", "") or "")
        if not key:
            return bytes(b ^ 0x5A for b in raw)
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.primitives import padding as sympad
            if "TripleDES" in tn:
                key = (key * 3)[:24]
                block = 8
                cipher_alg = algorithms.TripleDES(key)
            elif "DES" in tn and "TripleDES" not in tn:
                key = (key * 8)[:8]
                block = 8
                cipher_alg = algorithms.TripleDES(key + key + key)
            else:
                if len(key) not in (16, 24, 32):
                    if len(key) < 16:
                        key = (key * ((16 // len(key)) + 1))[:16]
                    elif len(key) < 24:
                        key = key[:16]
                    elif len(key) < 32:
                        key = key[:24]
                    else:
                        key = key[:32]
                block = 16
                cipher_alg = algorithms.AES(key)
            def mode_obj():
                if mode == 2:
                    return modes.ECB()
                if len(iv) < block:
                    ivv = (iv + bytes(block))[:block]
                else:
                    ivv = iv[:block]
                if mode == 3:
                    return modes.OFB(ivv)
                if mode == 4:
                    return modes.CFB(ivv)
                return modes.CBC(ivv)
            work = raw
            if encrypt:
                if pad == 2:
                    pdr = sympad.PKCS7(block * 8).padder()
                    work = pdr.update(work) + pdr.finalize()
                elif pad == 3 and len(work) % block:
                    work = work + bytes(block - (len(work) % block))
            else:
                if mode in (1, 2) and len(work) % block:
                    work = work + bytes(block - (len(work) % block))
            cipher = Cipher(cipher_alg, mode_obj())
            op = cipher.encryptor() if encrypt else cipher.decryptor()
            out = op.update(work) + op.finalize()
            if not encrypt:
                if pad == 2 and out:
                    try:
                        udr = sympad.PKCS7(block * 8).unpadder()
                        out = udr.update(out) + udr.finalize()
                    except Exception:
                        if 0 < out[-1] <= block and out[-out[-1]:] == bytes([out[-1]]) * out[-1]:
                            out = out[:-out[-1]]
                elif pad == 3:
                    out = out.rstrip(b"\x00")
            return out
        except Exception:
            return bytes(b ^ 0x5A for b in raw)

    def _crypto_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if any(x in t for x in ("X509Certificate",)):
            pem = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0D0F7891BD61AE0C503175723ADA783C9973F3B8"
            if m in ("get_PublicKey",):
                return _Obj("System.Security.Cryptography.X509Certificates.PublicKey", {"key": pem, "raw": _Array("System.Byte", list(b"\x30\x82\x01\x22" + bytes(280)))})
            if m in ("get_Key",):
                return pem
            if m in ("get_RawData",):
                return _Array("System.Byte", [0x30, 0x82, 0x01, 0x22] + [0] * 286)
            if m in ("get_Thumbprint",):
                return "0D0F7891BD61AE0C503175723ADA783C9973F3B8"
            if m in ("get_Subject", "get_Issuer"):
                return "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
            if m in ("Verify", "get_HasPrivateKey"):
                return 1
            if m in ("get_NotAfter", "get_NotBefore"):
                return _Obj("System.DateTime", {"now": True})
            return None
        if "RSACryptoServiceProvider" in t or "RSA" in t and "Crypto" in t:
            if m in ("VerifyHash", "VerifyData"):
                return 1
            if m in ("SignHash", "SignData"):
                return _Array("System.Byte", [0] * 256)
            if m in ("Decrypt",):
                a0 = args[0] if args else None
                raw = bytes(int(x or 0) & 0xFF for x in a0.items) if isinstance(a0, _Array) else (bytes(a0) if isinstance(a0, (bytes, bytearray)) else b"")
                return _Array("System.Byte", list(raw if raw else b"\x00" * 32))
            if m in ("Encrypt",):
                a1 = args[1] if len(args) > 1 else (args[0] if args else None)
                raw = bytes(int(x or 0) & 0xFF for x in a1.items) if isinstance(a1, _Array) else (bytes(a1) if isinstance(a1, (bytes, bytearray)) else b"")
                return _Array("System.Byte", list(raw if raw else b"\x00" * 256))
            if m in ("ExportParameters",):
                return _Obj("System.Security.Cryptography.RSAParameters", {})
            if m in ("ImportParameters", "FromXmlString", "Dispose"):
                return None
            if m == "get_PublicOnly":
                return 1
            return None
        if "CryptoConfig" in t:
            if m in ("MapNameToOID",):
                a = str(args[0] if args else "").upper()
                return {"SHA256": "2.16.840.1.101.3.4.2.1", "SHA1": "1.3.14.3.2.26", "MD5": "1.2.840.113549.2.5"}.get(a, "2.16.840.1.101.3.4.2.1")
            return None
        if any(x in t for x in ("MD5", "SHA1", "SHA256", "SHA512", "HashAlgorithm")):
            rt = instance.type if isinstance(instance, _Obj) and instance.type else t
            if m == "Create" or m == "CreateHashAlgorithm":
                return _Obj(rt, {"data": bytearray(), "alg": rt, "t": rt})
            if m == "ComputeHash":
                a = args[0] if args else b""
                if isinstance(a, _Array):
                    items = a.items
                    if len(args) >= 3:
                        try:
                            off = max(0, int(args[1] or 0)); cnt = max(0, int(args[2] or 0))
                            items = items[off:off + cnt]
                        except Exception:
                            pass
                    raw = bytes(int(x or 0) & 0xFF for x in items)
                elif isinstance(a, _Obj) and "Stream" in a.type:
                    raw = bytes(a.ext.get("data", b""))
                else:
                    raw = bytes(a) if isinstance(a, (bytes, bytearray)) else (b"" if a is None else str(a).encode())
                algo = "MD5" if "MD5" in rt else "SHA1" if "SHA1" in rt and "SHA256" not in rt and "SHA512" not in rt else "SHA256" if "SHA256" in rt else "SHA512" if "SHA512" in rt else "SHA256"
                if "HMAC" in rt:
                    def tib(v: Any) -> bytes:
                        if isinstance(v, _Array):
                            return bytes(int(x or 0) & 0xFF for x in v.items)
                        if isinstance(v, (bytes, bytearray)):
                            return bytes(v)
                        return str(v or "").encode()
                    key = tib(instance.ext.get("key")) if isinstance(instance, _Obj) else b""
                    try:
                        h = hmac.new(key, raw, getattr(hashlib, algo.lower())).digest()
                    except Exception:
                        h = hmac.new(key, raw, hashlib.sha256).digest()
                else:
                    h = getattr(hashlib, algo.lower())(raw).digest()
                return _Array("System.Byte", list(h))
            if m in ("TransformFinalBlock",):
                a = args[0] if args else None
                raw = bytes(int(x or 0) & 0xFF for x in a.items) if isinstance(a, _Array) else b""
                return _Array("System.Byte", list({b"MD5": hashlib.md5, b"SHA1": hashlib.sha1, b"SHA256": hashlib.sha256}.get(t.encode().split(b".")[-1][:8], hashlib.md5)(raw).digest()))
            return None
        if any(x in t for x in ("DeriveBytes",)):
            if not isinstance(instance, _Obj):
                return None
            ext = instance.ext
            if m == "GetBytes":
                try:
                    n = int(args[0] or 0) if args else 0
                except Exception:
                    n = 0
                need = ext.get("offset", 0) + n
                buf = ext.get("buf", b"")
                if len(buf) < need:
                    try:
                        buf = hashlib.pbkdf2_hmac(ext.get("hash", "sha1"), ext["password"] if isinstance(ext.get("password"), (bytes, bytearray)) else str(ext.get("password", "")).encode(), ext.get("salt", b""), int(ext.get("iter", 1000)), dklen=max(need, 16))
                    except Exception:
                        buf = hashlib.sha512(bytes(str(ext.get("password", "")), "utf-8") + ext.get("salt", b"")).digest() * max(1, (need // 64) + 1)
                        buf = buf[:max(need, 16)]
                    ext["buf"] = buf
                out = bytes(buf[ext.get("offset", 0):ext.get("offset", 0) + n])
                ext["offset"] = ext.get("offset", 0) + n
                return _Array("System.Byte", list(out))
            if m == "get_IterationCount":
                return ext.get("iter", 1000)
            if m == "set_IterationCount":
                if args:
                    try:
                        ext["iter"] = int(args[0] or 1000)
                    except Exception:
                        pass
                return None
            if m in ("Reset", "Dispose"):
                ext["offset"] = 0
                ext["buf"] = b""
                return None
            return None
        if any(x in t for x in ("Rijndael", "Aes", "SymmetricAlgorithm", "DES", "RC2", "CryptoStream", "ICryptoTransform", "CryptoAPITransform")):
            if m in (".ctor",):
                return None
            if "CryptoStream" in t:
                if not isinstance(instance, _Obj):
                    return None
                ext = instance.ext
                if m == "Write":
                    buf = args[0] if args else None
                    off = int(args[1] or 0) if len(args) > 1 else 0
                    cnt = int(args[2] or 0) if len(args) > 2 else 0
                    if isinstance(buf, _Array):
                        raw = bytes(int(x or 0) & 0xFF for x in buf.items[off:off + cnt])
                    elif isinstance(buf, (bytes, bytearray)):
                        raw = bytes(buf[off:off + cnt])
                    else:
                        raw = b""
                    ext.setdefault("pending", bytearray()).extend(raw)
                    return None
                if m in ("FlushFinalBlock", "Flush"):
                    raw = bytes(ext.get("pending", b""))
                    tr = ext.get("transform")
                    if m == "FlushFinalBlock" and isinstance(tr, _Obj):
                        alg = tr.ext.get("alg")
                        enc_flag = bool(tr.ext.get("encrypt"))
                        out = self._sym_crypt(alg, raw, enc_flag) if isinstance(alg, _Obj) else bytes(b ^ 0x5A for b in raw)
                        stream = ext.get("stream")
                        if isinstance(stream, _Obj):
                            stream.ext.setdefault("data", bytearray()).extend(out)
                            if hasattr(stream, "ext"):
                                stream.ext["pos"] = len(stream.ext["data"])
                        ext["pending"] = bytearray()
                    return None
                if m in ("Read",):
                    if "readbuf" not in ext:
                        raw = b""
                        stream = ext.get("stream")
                        if isinstance(stream, _Obj):
                            d = bytes(stream.ext.get("data", b""))
                            pos = int(stream.ext.get("pos", 0))
                            raw = d[pos:]
                            stream.ext["pos"] = len(d)
                        tr = ext.get("transform")
                        if isinstance(tr, _Obj):
                            alg = tr.ext.get("alg")
                            enc_flag = bool(tr.ext.get("encrypt"))
                            out = self._sym_crypt(alg, raw, enc_flag) if isinstance(alg, _Obj) else bytes(b ^ 0x5A for b in raw)
                        else:
                            out = raw
                        ext["readbuf"] = out
                        ext["rpos"] = 0
                    buf = args[0] if args else None
                    off = int(args[1] or 0) if len(args) > 1 else 0
                    cnt = int(args[2] or 0) if len(args) > 2 else 0
                    rpos = int(ext.get("rpos", 0))
                    rb = ext.get("readbuf", b"")
                    chunk = bytes(rb[rpos:rpos + cnt]) if cnt else bytes(rb[rpos:])
                    if isinstance(buf, _Array):
                        for i, b in enumerate(chunk):
                            if off + i < len(buf.items):
                                buf.items[off + i] = b
                    ext["rpos"] = rpos + len(chunk)
                    return len(chunk)
                if m in ("get_Length",):
                    return len(ext.get("readbuf", b"")) if "readbuf" in ext else 0
                if m in ("get_Position",):
                    return int(ext.get("rpos", 0))
                if m in ("Close", "Dispose"):
                    return None
                if m in ("get_CanRead", "get_CanWrite"):
                    return 1
                return None
            if m in ("CreateEncryptor", "CreateDecryptor"):
                alg = instance if isinstance(instance, _Obj) else None
                # CreateDecryptor(key, iv) 重载直接把本次密钥/IV 作为参数传入，
                # 真实 BCL 不会修改算法对象的 Key/IV 属性；这里把参数暂存到算法对象上
                # 供后续 CryptoStream.Transform 使用，否则会退回默认全零密钥/异或占位，
                # 导致加密载荷解出乱码并在完整性校验后静默退出。
                if alg is not None:
                    if len(args) >= 1 and args[0] is not None:
                        alg.ext["key"] = args[0]
                    if len(args) >= 2 and args[1] is not None:
                        alg.ext["iv"] = args[1]
                obj = _Obj(t, {"encrypt": m == "CreateEncryptor", "pending": bytearray(), "alg": alg})
                for km in ("key", "iv", "mode", "padding", "t"):
                    if alg is not None:
                        obj.ext[km] = alg.ext.get(km)
                return obj
            if m in ("TransformFinalBlock", "TransformBlock"):
                buf = args[0] if args else None
                off = int(args[1] or 0) if len(args) > 1 else 0
                cnt = int(args[2] or 0) if len(args) > 2 else 0
                if isinstance(buf, _Array):
                    raw = bytes(int(x or 0) & 0xFF for x in buf.items[off:off + cnt]) if cnt else bytes(int(x or 0) & 0xFF for x in buf.items[off:])
                elif isinstance(buf, (bytes, bytearray)):
                    raw = bytes(buf[off:off + cnt]) if cnt else bytes(buf[off:])
                else:
                    raw = b""
                is_enc = instance.ext.get("encrypt", False) if isinstance(instance, _Obj) else False
                alg = instance.ext.get("alg") if isinstance(instance, _Obj) else None
                if isinstance(alg, _Obj):
                    out = self._sym_crypt(alg, raw, bool(is_enc))
                else:
                    out = bytes(b ^ 0x5A for b in raw)
                name = "CryptEncrypt" if is_enc else "CryptDecrypt"
                self.api_names[name] += 1
                self.emit("crypto", name, f"{'encrypt' if is_enc else 'decrypt'} {len(raw)}B", action="encrypt" if is_enc else "decrypt", size=len(raw))
                return _Array("System.Byte", list(out))
            if m in ("get_Key", "set_Key", "get_IV", "set_IV", "set_Mode", "set_Padding", "set_KeySize", "set_BlockSize", "GenerateKey", "GenerateIV", "Clear", "Dispose"):
                if isinstance(instance, _Obj):
                    key = m[4:].lower() if m.startswith(("get_", "set_")) else m
                    if m.startswith("set_") and args:
                        instance.ext[key] = args[0]
                    elif m.startswith("get_"):
                        return instance.ext.get(key, _Array("System.Byte", [0] * 16) if key in ("key", "iv") else 0)
                return None
            return None
        if "RandomNumberGenerator" in t:
            if m in ("Create",):
                return _Obj(t, {})
            if m == "GetBytes":
                buf = args[0] if args else None
                if isinstance(buf, _Array):
                    for i in range(len(buf.items)):
                        buf.items[i] = self.next_rand() & 0xFF
                return None
            return None
        if "RNGCryptoServiceProvider" in t or "RandomNumberGenerator" in t:
            return None
        if "ProtectedData" in t:
            return args[0] if args else None
        return None

    def _linq_method(self, mod: CilModule, m: str, instance: Any, args: list[Any]) -> Any:
        def to_list(a):
            if isinstance(a, _Array):
                return list(a.items)
            if isinstance(a, _Obj):
                if "items" in a.ext:
                    it = a.ext["items"]
                    return list(it.keys()) if isinstance(it, dict) else list(it)
                return self._enumerate_obj(mod, a)
            if isinstance(a, (list, tuple, bytes, bytearray)):
                return list(a)
            return []
        if m in ("ToArray", "ToList"):
            items = to_list(args[0] if args else instance)
            return _Array("System.Object", items) if m == "ToArray" else _Obj("System.Collections.Generic.List", {"items": items})
        if m in ("Where", "Select", "SelectMany", "OrderBy", "OrderByDescending", "ThenBy", "Cast", "OfType", "TakeWhile", "SkipWhile"):
            src = to_list(args[0] if args else instance)
            dlg = args[1] if len(args) > 1 else None
            out = []
            if isinstance(dlg, _Delegate) and m in ("Where", "Select", "SelectMany", "OrderBy", "OrderByDescending", "TakeWhile", "SkipWhile"):
                for idx_i, item in enumerate(src):
                    if idx_i >= 1_500_000 or (idx_i & 1023) == 0 and (self.insns >= self.budget.max_ops or self.time_exceeded()):
                        break
                    try:
                        if m in ("OrderBy", "OrderByDescending"):
                            continue
                        val = mod._invoke_delegate(dlg, [item])
                        if m == "Where" or m == "TakeWhile" or m == "SkipWhile":
                            if val:
                                out.append(item)
                        elif m == "Select":
                            out.append(val)
                        elif m == "SelectMany":
                            if isinstance(val, _Array):
                                out.extend(val.items)
                            elif isinstance(val, _Obj) and "items" in val.ext:
                                out.extend(to_list(val))
                            else:
                                out.append(val)
                    except _CilThrow:
                        continue
            else:
                out = src
            return _Array("System.Object", out)
        src = to_list(args[0] if args else instance)
        if m in ("ToArray",):
            return _Array("System.Object", src)
        if m in ("Count", "LongCount"):
            if len(args) > 1 and isinstance(args[1], _Delegate):
                c = 0
                for item in src[:2000]:
                    try:
                        if mod._invoke_delegate(args[1], [item]):
                            c += 1
                    except Exception:
                        pass
                return c
            return len(src)
        if m in ("Any", "All"):
            if len(args) > 1 and isinstance(args[1], _Delegate):
                vals = []
                for item in src[:2000]:
                    try:
                        vals.append(bool(mod._invoke_delegate(args[1], [item])))
                    except Exception:
                        vals.append(False)
                return (any(vals) if m == "Any" else all(vals)) if vals else (0 if m == "Any" else 1)
            return (1 if src else 0) if m == "Any" else 1
        if m in ("First", "FirstOrDefault", "Last", "LastOrDefault", "Single", "SingleOrDefault"):
            if len(args) > 1 and isinstance(args[1], _Delegate):
                for item in src[:2000]:
                    try:
                        if mod._invoke_delegate(args[1], [item]):
                            return item
                    except Exception:
                        pass
                return None if "OrDefault" in m else None
            if not src:
                return None
            return src[-1] if m.startswith("Last") else src[0]
        if m in ("Contains", "SequenceEqual"):
            return 1 if (args[1] if len(args) > 1 else None) in src else 0
        if m in ("Reverse",):
            return _Array("System.Object", list(reversed(src)))
        if m in ("Skip",):
            n = int(args[1] or 0) if len(args) > 1 else 0
            return _Array("System.Object", src[n:])
        if m in ("Take",):
            n = int(args[1] or 0) if len(args) > 1 else 0
            return _Array("System.Object", src[:n])
        if m == "Range":
            start = int(args[0] or 0) if args else 0
            cnt = int(args[1] or 0) if len(args) > 1 else 0
            return _Array("System.Int32", list(range(start, start + min(cnt, 2_000_000))))
        if m == "Repeat":
            val = args[0] if args else 0
            cnt = int(args[1] or 0) if len(args) > 1 else 0
            return _Array("System.Object", [val] * min(cnt, 10000))
        return _Array("System.Object", src)

    def _set_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if not isinstance(instance, _Obj):
            if m == ".ctor":
                return _Obj(t, {"items": []})
            return None
        ext = instance.ext
        items = ext.setdefault("items", [])
        if m == ".ctor":
            return None
        if m in ("Add", "AddIfNotPresent"):
            v = args[0] if args else None
            if v not in items:
                items.append(v)
                return 1
            return 0
        if m in ("Contains", "TryGetValue"):
            v = args[0] if args else None
            hit = any((x == v) or (str(x).lower() == str(v).lower() and isinstance(x, str) and isinstance(v, str)) for x in items)
            if m == "TryGetValue" and len(args) > 1:
                self._write_out(args[1], v if hit else None)
            return 1 if hit else 0
        if m in ("Remove",):
            v = args[0] if args else None
            try:
                items.remove(v)
                return 1
            except Exception:
                return 0
        if m in ("get_Count", "get_Length"):
            return len(items)
        if m == "Clear":
            items.clear()
            return None
        if m == "GetEnumerator":
            return _Obj("System.Collections.IEnumerator", {"items": list(items), "idx": -1})
        if m in ("UnionWith", "ExceptWith", "IntersectWith"):
            src = args[0] if args else None
            vals = []
            if isinstance(src, _Array):
                vals = list(src.items)
            elif isinstance(src, _Obj) and "items" in src.ext:
                it = src.ext["items"]
                vals = list(it.keys()) if isinstance(it, dict) else list(it)
            if m == "UnionWith":
                for v in vals:
                    if v not in items:
                        items.append(v)
            elif m == "ExceptWith":
                items[:] = [v for v in items if v not in vals]
            else:
                items[:] = [v for v in items if v in vals]
            return None
        if m == "CopyTo":
            arr = args[0] if args else None
            if isinstance(arr, _Array):
                for i, v in enumerate(items):
                    if i < len(arr.items):
                        arr.items[i] = v
            return None
        if m == "ToArray":
            return _Array("System.Object", list(items))
        return None

    def _list_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if isinstance(instance, str):
            if m == "GetEnumerator":
                return _Obj("System.CharEnumerator", {"items": list(instance), "idx": -1, "text": instance})
            if m in ("get_Count", "get_Length"):
                return len(instance)
            if m in ("get_Item", "ElementAt"):
                idx = int(args[0] or 0) if args else 0
                return instance[idx] if 0 <= idx < len(instance) else None
            return None
        if isinstance(instance, _Array):
            if m == "GetEnumerator":
                return _Obj("System.ArrayEnumerator", {"items": list(instance.items), "idx": -1})
            if m in ("get_Count", "get_Length"):
                return len(instance.items)
            if m in ("get_Item", "ElementAt"):
                idx = int(args[0] or 0) if args else 0
                return instance.items[idx] if 0 <= idx < len(instance.items) else None
            if m == "Contains":
                return 1 if (args[0] if args else None) in instance.items else 0
            if m == "ToArray":
                return _Array(instance.elem, list(instance.items))
        if not isinstance(instance, _Obj):
            if m == ".ctor":
                return _Obj(t, {"items": []})
            return None
        ext = instance.ext
        items = ext.setdefault("items", [])
        if m == ".ctor":
            if args:
                if isinstance(args[0], _Array):
                    items.extend(args[0].items)
                elif isinstance(args[0], int):
                    ext["capacity"] = args[0]
            return None
        if m in ("Add", "AddLast", "Enqueue", "Push"):
            items.append(args[0] if args else None)
            return None
        if m == "AddRange":
            if args:
                if isinstance(args[0], _Array):
                    items.extend(args[0].items)
                elif isinstance(args[0], _Obj) and "items" in args[0].ext:
                    it = args[0].ext["items"]
                    items.extend(it.keys() if isinstance(it, dict) else it)
            return None
        if m in ("get_Count", "get_Length"):
            return len(items)
        if m == "get_Item":
            try:
                idx = int(args[0] or 0) if args else 0
            except Exception:
                return None
            return items[idx] if 0 <= idx < len(items) else None
        if m == "set_Item":
            idx = int(args[0] or 0) if args else 0
            if 0 <= idx < len(items):
                items[idx] = args[1] if len(args) > 1 else None
            return None
        if m in ("Contains",):
            return 1 if (args[0] if args else None) in items else 0
        if m == "IndexOf":
            try:
                return items.index(args[0] if args else None)
            except Exception:
                return -1
        if m in ("Remove", "RemoveAt"):
            if m == "RemoveAt":
                idx = int(args[0] or 0) if args else 0
                if 0 <= idx < len(items):
                    items.pop(idx)
            else:
                try:
                    items.remove(args[0] if args else None)
                except Exception:
                    pass
            return 1 if items is not None else 0
        if m in ("Clear",):
            items.clear()
            return None
        if m in ("ToArray",):
            return _Array("System.Object", list(items))
        if m == "GetEnumerator":
            return _Obj("System.Collections.IEnumerator", {"items": list(items), "idx": -1})
        if m == "get_Keys":
            return _Array("System.Object", list(items))
        if m in ("Sort", "Reverse"):
            try:
                items.sort(reverse=(m == "Reverse"))
            except Exception:
                pass
            return None
        if m == "get_Item" or m == "ElementAt" or m == "ElementAtOrDefault":
            idx = int(args[0] or 0) if args else 0
            return items[idx] if 0 <= idx < len(items) else None
        if m in ("Dequeue", "Pop"):
            if "Stack" in t:
                return items.pop() if items else None
            return items.pop(0) if items else None
        if m == "Peek":
            if "Stack" in t:
                return items[-1] if items else None
            return items[0] if items else None
        if m in ("CopyTo",):
            dst = args[0] if args else None
            if isinstance(dst, _Array):
                off = int(args[1] or 0) if len(args) > 1 else 0
                for i, x in enumerate(items[:max(0, len(dst.items) - off)]):
                    dst.items[off + i] = x
            return None
        return None

    def _dict_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if not isinstance(instance, _Obj):
            if m == ".ctor":
                return _Obj(t, {"items": {}, "order": []})
            return None
        ext = instance.ext
        items = ext.setdefault("items", {})
        order = ext.setdefault("order", [])
        if m == ".ctor":
            return None
        if m in ("Add",):
            key = args[0] if args else None
            items[self._key(key)] = args[1] if len(args) > 1 else None
            order.append(key)
            return None
        if m == "set_Item":
            key = args[0] if args else None
            items[self._key(key)] = args[1] if len(args) > 1 else None
            if key not in order:
                order.append(key)
            return None
        if m == "get_Item":
            key = args[0] if args else None
            return items.get(self._key(key))
        if m in ("ContainsKey", "Contains"):
            return 1 if self._key(args[0] if args else None) in items else 0
        if m == "TryGetValue":
            key = self._key(args[0] if args else None)
            ref = args[1] if len(args) > 1 else None
            if key in items:
                if isinstance(ref, _Ref):
                    ref.set(items[key])
                return 1
            if isinstance(ref, _Ref):
                ref.set(None)
            return 0
        if m == "get_Count":
            return len(items)
        if m in ("get_Values", "get_Keys"):
            return _Array("System.Object", list(items.values()) if "Values" in m else list(items.keys()))
        if m in ("Remove",):
            key = self._key(args[0] if args else None)
            if key in items:
                del items[key]
                return 1
            return 0
        if m == "Clear":
            items.clear()
            order.clear()
            return None
        if m == "GetEnumerator":
            return _Obj("System.Collections.IEnumerator", {"items": [_Obj("System.Collections.Generic.KeyValuePair", {"key": k, "value": items[k]}) for k in items], "idx": -1})
        return None

    def _key(self, v: Any) -> Any:
        try:
            hash(v)
            return v
        except Exception:
            return str(v)

    def _enumerator_method(self, m: str, instance: Any) -> Any:
        if not isinstance(instance, _Obj):
            return 0
        ext = instance.ext
        if m == "MoveNext":
            ext["idx"] = ext.get("idx", -1) + 1
            return 1 if ext["idx"] < len(ext.get("items", [])) else 0
        if m == "get_Current":
            idx = ext.get("idx", 0)
            items = ext.get("items", [])
            return items[idx] if 0 <= idx < len(items) else None
        if m in ("get_Key", "get_Value", "get_Entry"):
            idx = ext.get("idx", 0)
            if m == "get_Key":
                keys = ext.get("keys")
                if keys is not None:
                    return keys[idx] if 0 <= idx < len(keys) else None
                items = ext.get("items", [])
                ent = items[idx] if 0 <= idx < len(items) else None
                return ent.ext.get("key") if isinstance(ent, _Obj) else None
            if m == "get_Value":
                vals = ext.get("values")
                if vals is not None:
                    return vals[idx] if 0 <= idx < len(vals) else None
                items = ext.get("items", [])
                ent = items[idx] if 0 <= idx < len(items) else None
                return ent.ext.get("value") if isinstance(ent, _Obj) else None
            items = ext.get("items", [])
            return items[idx] if 0 <= idx < len(items) else None
        if m == "Reset":
            ext["idx"] = -1
            return None
        return None

    def _datetime_method(self, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if "TimeSpan" in t:
            if m in ("FromSeconds", "FromMilliseconds", "FromMinutes", "FromHours", "FromDays"):
                mul = {"FromSeconds": 1.0, "FromMilliseconds": 0.001, "FromMinutes": 60.0, "FromHours": 3600.0, "FromDays": 86400.0}[m]
                return _Obj(t, {"total_seconds": float(args[0] or 0) * mul})
            if m == "get_TotalSeconds" or m == "get_TotalMilliseconds":
                v = instance.ext.get("total_seconds", 0.0) if isinstance(instance, _Obj) else 0.0
                return v * 1000 if "Milliseconds" in m else v
            if m == ".ctor":
                return _Obj(t, {"total_seconds": (int(args[0] or 0) * 3600 + int(args[1] or 0) * 60 + int(args[2] or 0)) if len(args) >= 3 else 0})
            return None
        if m in ("get_Now", "get_UtcNow", "get_Today"):
            return _Obj(t, {"now": True, "fmt": "2026-12-25 10:20:30"})
        if m in ("ToString",):
            return "2026-12-25 10:20:30"
        if m in ("get_Month",):
            return 12
        if m in ("get_Day",):
            return 25
        if m in ("get_Year",):
            return 2026
        if m in ("get_Hour",):
            return 10
        if m in ("get_Minute",):
            return 20
        if m in ("get_Second",):
            return 30
        if m in ("get_Ticks",):
            return 1234567890
        if m == "AddDays" or m == "AddSeconds" or m == "AddMilliseconds" or m == "AddMinutes" or m == "AddHours" or m == "AddMonths":
            return _Obj(t, {"now": True, "fmt": "2026-12-25 10:20:30"})
        if m == "get_Date":
            return _Obj(t, {"now": True})
        if m in ("op_Equality", "op_Inequality", "Equals", "CompareTo"):
            return 1 if m in ("op_Equality", "Equals") else 0
        return None

    def _marshal_method(self, mod: CilModule, m: str, args: list[Any]) -> Any:
        if m in ("AllocHGlobal",):
            n = int(args[0] or 0) if args else 0
            addr = self._mem_next
            size = max(16, min(n, 1 << 20))
            self._mem[addr] = bytearray(size)
            self._alloc_sizes[addr] = size
            self._mem_next += (size + 15) & ~15
            return addr
        if m in ("FreeHGlobal", "DestroyStructure", "StructureToPtr", "PtrToStructure"):
            return None
        if m in ("GetLastWin32Error",):
            return self._last_error
        if m in ("Copy",):
            if len(args) >= 4:
                if isinstance(args[0], _Array):
                    start = int(args[1] or 0)
                    dst = int(args[2] or 0)
                    n = int(args[3] or 0)
                    buf = bytearray(int(x or 0) & 0xFF for x in args[0].items[start:start + n])
                    if dst in self._mem:
                        self._mem[dst][:len(buf)] = buf
                    else:
                        self._mem[dst] = buf
                    return None
                if isinstance(args[1], _Array):
                    src = int(args[0] or 0)
                    start = int(args[2] or 0)
                    n = int(args[3] or 0)
                    raw = bytes(self._mem.get(src, bytearray())[:n])
                    arr = args[1]
                    for i, b in enumerate(raw):
                        if start + i < len(arr.items):
                            arr.items[start + i] = b
                    return None
                src = int(args[0] or 0)
                dst = int(args[2] or 0)
                n = int(args[3] or 0)
                if src in self._mem and dst in self._mem:
                    self._mem[dst][:n] = self._mem[src][:n]
            return None
        if m in ("ReadByte", "ReadInt32", "ReadInt64"):
            ptr = int(args[1] if len(args) > 1 else (args[0] if args else 0)) if m == "ReadByte" else int(args[0] or 0)
            buf = self._mem.get(ptr)
            if buf is None:
                return 0
            return buf[0] if m == "ReadByte" else int.from_bytes(buf[:4 if "32" in m else 8], "little")
        if m in ("WriteByte", "WriteInt32", "WriteInt64"):
            ptr = int(args[0] or 0)
            if ptr in self._mem:
                if m == "WriteByte":
                    self._mem[ptr][0] = int(args[1] or 0) & 0xFF
                else:
                    n = 4 if "32" in m else 8
                    self._mem[ptr][:n] = int(args[1] or 0).to_bytes(n, "little", signed=False)
            return None
        if m in ("StringToHGlobalAnsi", "StringToHGlobalUni"):
            s = str(args[0] or "")
            raw = s.encode("utf-16le" if "Uni" in m else "utf-8", "replace") + b"\x00\x00" if "Uni" in m else s.encode("utf-8", "replace") + b"\x00"
            addr = self._mem_next
            self._mem[addr] = bytearray(raw)
            self._mem_next += (len(raw) + 15) & ~15
            return addr
        if m in ("PtrToStringAnsi", "PtrToStringUni", "PtrToStringAuto"):
            addr = int(args[0] or 0)
            buf = self._mem.get(addr, bytearray())
            if "Uni" in m:
                raw = bytes(buf).split(b"\x00\x00")[0]
                return raw.decode("utf-16le", "replace")
            return bytes(buf).split(b"\x00")[0].decode("utf-8", "replace")
        if m in ("GetDelegateForFunctionPointer",):
            ptr = int(args[0] or 0) if args else 0
            tname = ""
            if len(args) > 1 and isinstance(args[1], _TypeRefObj):
                tname = args[1].name
            dlg = _Delegate(mod, 0)
            dlg.target = ("pinvoke_ptr", tname, ptr)
            return dlg
        if m in ("SizeOf",):
            a0 = args[0] if args else None
            tn = a0.name if isinstance(a0, _TypeRefObj) else str(a0 or "")
            sizes = {
                "MEMORYSTATUSEX": 64, "MEMORYSTATUS": 32, "OSVERSIONINFO": 156, "OSVERSIONINFOEX": 156,
                "DEVMODE": 156, "SYSTEM_INFO": 48, "RECT": 16, "POINT": 8, "SIZE": 8,
                "LASTINPUTINFO": 8, "STARTUPINFO": 104, "STARTUPINFOEX": 112,
                "PROCESS_INFORMATION": 24, "SECURITY_ATTRIBUTES": 24, "FILETIME": 8,
                "LARGE_INTEGER": 8, "ULARGE_INTEGER": 8, "LUID": 8, "GUID": 16,
                "MEMORY_BASIC_INFORMATION": 48, "THREADENTRY32": 28, "MODULEENTRY32": 548,
                "PROCESSENTRY32": 296, "WNDCLASSEX": 80, "LVITEM": 88, "MSG": 48,
            }
            base = tn.rsplit(".", 1)[-1]
            if base in sizes:
                return sizes[base]
            return 4
        if m in ("GetHINSTANCE",):
            return 0x400000
        return 0

    def _emit_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        # 动态方法生成常用于混淆/反射调用（如 ConfuserEx）：记录但不真正执行 JIT
        if "ILGenerator" in t:
            if isinstance(instance, _Obj):
                if m == "Emit":
                    # 粗略提取 ldstr 后跟 call 的意图：无法通用执行，跳过
                    return None
                if m in ("DeclareLocal", "BeginExceptionBlock", "EndExceptionBlock", "BeginCatchBlock", "MarkLabel", "DefineLabel", "EmitCall"):
                    return _Obj("System.Reflection.Emit.Label", {})
            return None
        if "DynamicMethod" in t:
            if m == ".ctor":
                return _Obj(t, {})
            if m == "CreateDelegate":
                return _Delegate(mod, 0)
            if m == "Invoke":
                return None
        if "OpCodes" in t or "OpCode" in t:
            return _Obj(t, {"name": m})
        return None

    def _regex_method(self, mod: CilModule, m: str, instance: Any, args: list[Any]) -> Any:
        pat = ""
        if isinstance(instance, _Obj):
            pat = instance.ext.get("pattern", "")
        elif isinstance(instance, str):
            pat = instance
        if m == ".ctor":
            return _Obj("System.Text.RegularExpressions.Regex", {"pattern": str(args[0]) if args else ""})
        if m == "IsMatch":
            s = str(args[-1] if args else "")
            try:
                return 1 if re.search(pat or str(args[0] if args else ""), s) else 0
            except Exception:
                return 0
        if m == "Match":
            s = str(args[-1] if args else "")
            try:
                mm = re.search(pat or str(args[0] if args else ""), s)
                return _Obj("System.Text.RegularExpressions.Match", {"success": bool(mm), "value": mm.group(0) if mm else ""})
            except Exception:
                return _Obj("System.Text.RegularExpressions.Match", {"success": False, "value": ""})
        if m == "Replace":
            s = str(args[0] if len(args) == 1 else args[1] if len(args) > 1 else "")
            rep = str(args[1]) if len(args) > 1 else ""
            try:
                return re.sub(pat or str(args[0] if args else ""), rep, s)
            except Exception:
                return s
        if m == "get_Success" or m == "get_Value":
            if isinstance(instance, _Obj):
                return instance.ext.get("success" if "Success" in m else "value", "")
            return 0 if "Success" in m else ""
        return None

    def _vb_unbox(self, v: Any) -> Any:
        while isinstance(v, _Box):
            v = v.value
        return v

    def _vb_text(self, v: Any) -> str:
        v = self._vb_unbox(v)
        if v is None:
            return ""
        if isinstance(v, bool):
            return "True" if v else "False"
        if isinstance(v, str):
            return v
        if isinstance(v, (int, float)):
            return str(v)
        return str(v)

    def _vb_number(self, v: Any) -> float:
        v = self._vb_unbox(v)
        if isinstance(v, bool):
            return 1 if v else 0
        if isinstance(v, (int, float)):
            return v
        if isinstance(v, str):
            s = v.strip().replace(",", "")
            if not s:
                return 0
            try:
                return float(s) if ("." in s or "e" in s.lower()) else int(s)
            except Exception:
                return 0
        return 0

    def _vb_truthy(self, v: Any) -> bool:
        v = self._vb_unbox(v)
        if isinstance(v, str):
            low = v.strip().lower()
            if low in ("false", "0", ""):
                return False
            if low == "true":
                return True
        return bool(self._vb_number(v))

    def _vb_method(self, mod: CilModule, t: str, m: str, instance: Any, args: list[Any]) -> Any:
        if "Strings" in t:
            if m in ("Chr", "ChrW"):
                n = int(self._vb_number(args[0] if args else 0))
                n = (n & 0xFF) if m == "Chr" else (n & 0xFFFF)
                try:
                    return chr(n)
                except Exception:
                    return "?"
            if m in ("Asc", "AscW"):
                s = self._vb_text(args[0] if args else "")
                return ord(s[0]) if s else 0
            if m == "Space":
                try:
                    return " " * max(0, min(1024, int(self._vb_number(args[0] if args else 0))))
                except Exception:
                    return ""
            if m == "StrReverse":
                return self._vb_text(args[0] if args else "")[::-1]
            if m == "Hex":
                try:
                    return format(int(self._vb_number(args[0] if args else 0)) & 0xFFFFFFFF, "X")
                except Exception:
                    return "0"
            if m == "Split":
                expr = self._vb_text(args[0]) if args else ""
                delim = self._vb_text(args[1]) if len(args) > 1 and args[1] is not None else " "
                limit = int(self._vb_number(args[2])) if len(args) > 2 and args[2] is not None else -1
                if delim == "":
                    parts = [expr]
                elif limit > 0:
                    parts = expr.split(delim, limit - 1)
                else:
                    parts = expr.split(delim)
                return _Array("System.String", parts)
            if m in ("Trim", "LTrim", "RTrim", "UCase", "LCase", "Len", "Left", "Right", "Mid", "InStr", "InStrRev", "Replace", "Join"):
                if m == "Join":
                    arr = args[0] if args else None
                    sep = self._vb_text(args[1]) if len(args) > 1 else " "
                    items = arr.items if isinstance(arr, _Array) else []
                    return sep.join(self._vb_text(x) for x in items)
                s = self._vb_text(args[0]) if args else ""
                if m == "Trim":
                    return s.strip()
                if m == "LTrim":
                    return s.lstrip()
                if m == "RTrim":
                    return s.rstrip()
                if m == "UCase":
                    return s.upper()
                if m == "LCase":
                    return s.lower()
                if m == "Len":
                    return len(s)
                if m == "Left":
                    return s[:int(self._vb_number(args[1])) if len(args) > 1 else 0]
                if m == "Right":
                    return s[-int(self._vb_number(args[1])):] if len(args) > 1 and int(self._vb_number(args[1])) > 0 else ""
                if m == "Mid":
                    st = int(self._vb_number(args[1])) if len(args) > 1 else 1
                    ln = int(self._vb_number(args[2])) if len(args) > 2 else len(s)
                    return s[max(0, st - 1): max(0, st - 1) + max(0, ln)]
                if m == "Replace":
                    old = self._vb_text(args[1]) if len(args) > 1 else ""
                    new = self._vb_text(args[2]) if len(args) > 2 else ""
                    return s.replace(old, new)
                if m == "InStr":
                    start = int(self._vb_number(args[0])) if args and not isinstance(args[0], str) else 1
                    sub = self._vb_text(args[1] if len(args) > 1 and start != 1 else (args[0] if args else ""))
                    return s.find(sub, max(0, start - 1)) + 1
                if m == "InStrRev":
                    sub = self._vb_text(args[1]) if len(args) > 1 else ""
                    return s.rfind(sub) + 1
        if "Conversions" in t:
            if m in ("ToString",):
                return self._vb_text(args[0] if args else None)
            if m in ("ToBoolean",):
                return 1 if self._vb_truthy(args[0] if args else None) else 0
            if m in ("ToInteger", "ToInt32", "ToInt16", "ToInt64", "ToLong", "ToByte", "ToSByte", "ToUInteger", "ToUInt32", "ToUInt64"):
                return int(self._vb_number(args[0] if args else 0))
            if m in ("ToDouble", "ToSingle", "ToDecimal"):
                return float(self._vb_number(args[0] if args else 0))
            if m == "ToChar":
                s = self._vb_text(args[0] if args else "")
                return ord(s[0]) if s else 0
            if m == "ChangeType":
                v = self._vb_unbox(args[0] if args else None)
                tr = args[1] if len(args) > 1 else None
                tn = getattr(tr, "name", "") or ""
                if "Byte[]" in tn or "Array" in tn:
                    if isinstance(v, _Array):
                        return _Array("System.Byte", [int(self._vb_number(x)) & 0xFF for x in v.items])
                    return _Array("System.Byte", [])
                if "String" in tn:
                    return self._vb_text(v)
                if "Boolean" in tn:
                    return 1 if self._vb_truthy(v) else 0
                if any(x in tn for x in ("Int", "Long", "Byte", "Short")):
                    return int(self._vb_number(v))
                return v
        if "Operators" in t:
            a = self._vb_unbox(args[0]) if args else None
            b = self._vb_unbox(args[1]) if len(args) > 1 else None
            if m in ("ConcatenateObject",):
                return self._vb_text(a) + self._vb_text(b)
            if m in ("SubtractObject",):
                return int(self._vb_number(a) - self._vb_number(b))
            if m in ("AddObject",):
                return int(self._vb_number(a) + self._vb_number(b))
            if m in ("MultiplyObject",):
                return int(self._vb_number(a) * self._vb_number(b))
            if m in ("DivideObject",):
                d = self._vb_number(b)
                return self._vb_number(a) / d if d else 0
            if m in ("NegateObject",):
                return -self._vb_number(a)
            if m in ("NotObject",):
                return not self._vb_truthy(a)
            if "Compare" in m or m in ("ConditionalCompareObjectEqual", "ConditionalCompareObjectNotEqual", "ConditionalCompareObjectLess", "ConditionalCompareObjectLessEqual", "ConditionalCompareObjectGreater", "ConditionalCompareObjectGreaterEqual"):
                na, nb = self._vb_number(a), self._vb_number(b)
                sa, sb = self._vb_text(a), self._vb_text(b)
                if isinstance(a, str) or isinstance(b, str):
                    cmp = 0 if sa == sb else (-1 if sa < sb else 1)
                else:
                    cmp = 0 if na == nb else (-1 if na < nb else 1)
                if m.endswith("Equal") and "NotEqual" not in m:
                    return 1 if cmp == 0 else 0
                if m.endswith("NotEqual"):
                    return 1 if cmp != 0 else 0
                if "LessEqual" in m:
                    return 1 if cmp <= 0 else 0
                if "GreaterEqual" in m:
                    return 1 if cmp >= 0 else 0
                if "Greater" in m:
                    return 1 if cmp > 0 else 0
                return 1 if cmp < 0 else 0
            if m == "LikeObject" or m == "LikeString":
                import fnmatch as _fnm
                pat = self._vb_text(b).replace("%", "*").replace("_", "?").replace("#", "[0-9]")
                return 1 if _fnm.fnmatchcase(self._vb_text(a), pat) else 0
        if "NewLateBinding" in t or "CompilerServices.LateBinding" in t or t.endswith(".LateBinding"):
            if m in ("LateCall", "LateGet", "LateSet", "LateSetComplex", "LateIndexGet", "LateIndexSet", "LateIndexSetComplex"):
                target = args[0] if args else None
                member_arg = args[1] if len(args) > 1 else None
                member = self._vb_text(args[2]) if len(args) > 2 else ""
                arr = args[3] if len(args) > 3 and isinstance(args[3], _Array) else _Array("System.Object", [])
                cargs = [self._vb_unbox(x) for x in arr.items]
                if isinstance(member_arg, _MethodRefObj):
                    if member in ("Invoke", "InvokeMember"):
                        invoke_args = cargs[1:] if len(cargs) > 1 else []
                        param_arr = invoke_args[0] if len(invoke_args) == 1 and isinstance(invoke_args[0], _Array) else _Array("System.Object", invoke_args)
                        return self._reflection_method(mod, "System.Reflection.MethodInfo", "Invoke", member_arg, [cargs[0] if cargs else None, param_arr])
                    return self._reflection_method(mod, "System.Reflection.MethodInfo", member, member_arg, [cargs[0] if cargs else None] + cargs[1:])
                if isinstance(target, _MethodRefObj):
                    if member in ("Invoke", "InvokeMember"):
                        invoke_args = cargs[1:] if len(cargs) > 1 else []
                        param_arr = invoke_args[0] if len(invoke_args) == 1 and isinstance(invoke_args[0], _Array) else _Array("System.Object", invoke_args)
                        return self._reflection_method(mod, "System.Reflection.MethodInfo", "Invoke", target, [cargs[0] if cargs else None, param_arr])
                    return self._reflection_method(mod, "System.Reflection.MethodInfo", member, target, cargs)
                if isinstance(target, _Obj):
                    typ = str(getattr(target, "type", "") or "")
                    if "AppDomain" in typ and member in ("Load", "LoadFrom", "LoadFile", "UnsafeLoadFrom"):
                        asm = self._assembly_from_bytes(mod, cargs[0] if cargs else None)
                        if asm is not None:
                            return asm
                    if "Assembly" in typ:
                        return self._assembly_method(mod, typ, member, target, cargs)
                    if "ResourceManager" in typ:
                        return self._resource_method(mod, typ, member, target, cargs)
                    if "Array" in typ or isinstance(target, _Array):
                        if member in ("GetValue", "SetValue"):
                            return self._array_method(mod, member, target, cargs)
                    rid = mod.type_by_name.get(typ) or mod.type_by_name.get(typ.split(".")[-1])
                    if rid:
                        mrid = mod._find_method(rid, member, len(cargs)) or mod._find_method(rid, member, None)
                        if mrid:
                            try:
                                if not getattr(target, "ext", {}).get("_is_static_target"):
                                    pass
                                return mod._invoke_methoddef(mrid, [target] + cargs, owner_type=rid)
                            except Exception:
                                pass
                    # 常见对象：文件流/进程/WebClient 等按类型分派
                    if "Process" in typ:
                        return self._process_method(mod, typ, member, target, cargs)
                    if "File" in typ or "Directory" in typ:
                        return self._file_method(mod, typ, member, target, cargs)
                    if "WebClient" in typ or "Http" in typ:
                        return self._webclient_method(mod, member, target, cargs)
                return None
        if "Interaction" in t:
            if m == "CallByName":
                target = args[0] if args else None
                member = self._vb_text(args[1]) if len(args) > 1 else ""
                arr = args[3] if len(args) > 3 and isinstance(args[3], _Array) else None
                cargs = [self._vb_unbox(x) for x in arr.items] if arr is not None else []
                if isinstance(target, _Obj):
                    typ = str(getattr(target, "type", "") or "")
                    rid = mod.type_by_name.get(typ) or mod.type_by_name.get(typ.split(".")[-1])
                    if rid:
                        mrid = mod._find_method(rid, member, len(cargs)) or mod._find_method(rid, member, None)
                        if mrid:
                            try:
                                return mod._invoke_methoddef(mrid, [target] + cargs, owner_type=rid)
                            except _CilThrow:
                                pass
                elif isinstance(target, _MethodRefObj):
                    if member in ("Invoke", "InvokeMember", "GetGetMethod", "GetSetMethod"):
                        return self._reflection_method(mod, "System.Reflection.MethodInfo", member, target, cargs)
                return None
            if m == "IIf":
                cond = self._vb_truthy(args[0] if args else None)
                if len(args) > 2:
                    return args[1] if cond else args[2]
                return args[1] if cond and len(args) > 1 else None
            if m == "Shell":
                target = str(args[0]) if args else ""
                self.api_names["ShellExecuteA"] += 1
                self.record_process(target, "", "Interaction.Shell")
                return 0
            if m == "MsgBox":
                return 1
            if m == "GetAllSettings" or m == "GetSetting":
                return ""
            if m == "SaveSetting":
                return None
        if "FileIO" in t or "FileSystem" in t:
            if m in ("WriteAllText", "WriteAllBytes"):
                p0 = args[0] if args else None
                if isinstance(p0, str) and p0.strip():
                    self.record_file_write(p0, args[1] if len(args) > 1 else b"", "FileSystem." + m)
                return None
            if m in ("ReadAllText",):
                p = str(args[0]).lower() if args else ""
                return self.vfs.get(p, b"").decode("utf-8", "replace")
        if m == "Process" or "Interaction" in t:
            return 0
        return None

    def _assembly_attr_default(self, owner: str, fname: str) -> Any:
        return None

    def field_default(self, owner: str, fname: str, obj: Any) -> Any:
        if isinstance(obj, _Obj):
            ext = obj.ext
            if ext is not None:
                # 常见 WinForms/控件字段读写映射（C# 自动属性/事件 backing field）
                key = fname
                if key.startswith("_"):
                    key = key[1:]
                if key in ext:
                    return ext[key]
                if fname in ("interval", "Interval"):
                    return ext.get("interval", 100)
                if fname in ("enabled", "Enabled"):
                    return ext.get("enabled", False)
                if fname in ("handlers", "tick", "controls"):
                    return ext.get(fname, [] if fname != "handlers" else {})
                if "tick" in fname.lower() or "tick" in owner.lower():
                    return ext.setdefault("tick", [])
                if "handler" in fname.lower() or "event" in fname.lower():
                    return ext.setdefault("handlers", {})
                if fname in ("timer", "Timer", "_timer"):
                    return ext.get("timer")
            # 自动属性的后备字段：<Name>k__BackingField
            if fname.startswith("<") and ">k__BackingField" in fname:
                prop = fname[1:fname.index(">")]
                if prop in obj.fields:
                    return obj.fields[prop]
                if prop in obj.ext:
                    return obj.ext[prop]
            if fname in ("length", "_length"):
                return len(obj.ext.get("items", [])) if "items" in obj.ext else 0
            return None
        return None

    def static_field_default(self, mod: CilModule, owner: str, fname: str) -> Any:
        if fname == "Empty" and owner == "System.String":
            return ""
        if fname == "Zero" and ("IntPtr" in owner or "UIntPtr" in owner):
            return 0
        if owner == "System.IntPtr" and fname == "Zero":
            return 0
        if "String" in owner and fname == "Empty":
            return ""
        if "Encoding" in owner and fname in ("UTF8", "ASCII", "Unicode", "BigEndianUnicode", "Default"):
            return fname.lower()
        if "Regex" in owner and fname == "Options":
            return 0
        if "DateTime" in owner and fname in ("Now", "UtcNow", "Today"):
            return _Obj(owner, {"now": True})
        if "Environment" in owner and fname in ("NewLine", "UserName", "MachineName", "CurrentDirectory", "SystemDirectory", "ProcessorCount"):
            return {"NewLine": "\r\n", "UserName": "kyle", "MachineName": "DESKTOP-K7Q2M1", "CurrentDirectory": "C:\\dreamav", "SystemDirectory": "C:\\Windows\\System32", "ProcessorCount": 8}[fname]
        if "Path" in owner and fname in ("DirectorySeparatorChar", "AltDirectorySeparatorChar", "PathSeparator"):
            return "\\"
        if "Application" in owner and fname in ("ExecutablePath", "StartupPath"):
            return "C:\\dreamav\\" + self.name
        if "Environment" in owner and fname == "ExitCode":
            return 0
        if "Registry" in owner and fname in ("CurrentUser", "LocalMachine", "ClassesRoot", "CurrentConfig", "Users"):
            root = {"CurrentUser": "HKEY_CURRENT_USER", "LocalMachine": "HKEY_LOCAL_MACHINE", "ClassesRoot": "HKEY_CLASSES_ROOT", "CurrentConfig": "HKEY_CURRENT_CONFIG", "Users": "HKEY_USERS"}[fname]
            return _Obj("Microsoft.Win32.RegistryKey", {"key": root, "subkeys": {}, "values": {}})
        if "Process" in owner and fname == "GetCurrentProcess":
            return None
        if "Assembly" in owner and fname == "GetExecutingAssembly":
            return None
        # 常见单例：Settings.Default / Program.Instance / 泛型 static
        if fname in ("Default", "Instance", "GetInstance", "Shared"):
            return _Obj(owner, {})
        return None

    def _initialize_array(self, mod: CilModule, args: list[Any]) -> Any:
        if len(args) < 2:
            return None
        arr = args[0]
        tok = args[1]
        cache = getattr(mod, "_init_array_cache", None)
        if cache is None:
            cache = {}
            mod._init_array_cache = cache  # type: ignore[attr-defined]
        if isinstance(tok, _FieldToken):
            rid = tok.value & 0xFFFFFF
            rva = mod.fieldrva.get(rid) or 0
            if rva and isinstance(arr, _Array):
                size = len(arr.items)
                key = (rid, size, arr.elem)
                prepared = cache.get(key)
                if prepared is None:
                    raw = bytes(mod.pe.get_data(rva, size) or b"")
                    if arr.elem in ("System.Byte", "System.SByte"):
                        if arr.elem == "System.Byte":
                            prepared = raw
                        else:
                            prepared = [b - 256 if b >= 128 else b for b in raw]
                    elif arr.elem in ("System.Int32", "System.UInt32", "System.Int16", "System.Int64"):
                        width = {"System.Int32": 4, "System.UInt32": 4, "System.Int16": 2, "System.Int64": 8}.get(arr.elem, 4)
                        prepared = []
                        for i in range(size):
                            chunk = raw[i * width:(i + 1) * width]
                            prepared.append(int.from_bytes(chunk, "little", signed=arr.elem.startswith("System.Int")) if len(chunk) == width else 0)
                    else:
                        prepared = False
                    cache[key] = prepared
                if prepared is not False:
                    arr.items[:len(prepared)] = prepared
        return None


# ---------------------------------------------------------------------------
# 对外接口
# ---------------------------------------------------------------------------
def run_dotnet(
    data: bytes,
    *,
    name: str = "sample.exe",
    max_seconds: float = 1.2,
    max_ops: int = 350_000,
    deterministic: bool = False,
) -> DotNetEmuResult | None:
    """尝试对 .NET/CLI PE 做托管 IL 指令级模拟；解析失败返回 None（调用方保持旧行为）。"""
    res = DotNetEmuResult()
    if not _HAS_DNFILE:
        res.emulated = False
        res.stopped_reason = "unsupported_runtime:dotnet"
        return res
    t0 = time.process_time()
    _is_dll = False
    try:
        if len(data) >= 0x40 and data[:2] == b"MZ":
            _e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
            if (
                0 < _e_lfanew
                and _e_lfanew + 0x18 <= len(data)
                and data[_e_lfanew : _e_lfanew + 4] == b"PE\x00\x00"
            ):
                _is_dll = bool(
                    int.from_bytes(data[_e_lfanew + 0x16 : _e_lfanew + 0x18], "little") & 0x2000
                )
    except Exception:
        _is_dll = False
    host = DotNetRuntime(data, name=name, max_seconds=max_seconds, max_ops=max_ops, deterministic=deterministic)
    mod = None
    try:
        mod = CilModule(data, host, name=name)
        host.entry_module = mod
        mod.run_entry()
    except _StopExec as exc:
        res.stopped_reason = exc.reason
    except _CilThrow:
        res.stopped_reason = "dotnet_unhandled_exception"
    except Exception as exc:
        if host.insns > 0 or host.api_calls > 0:
            res.stopped_reason = f"dotnet_internal_error:{type(exc).__name__}"
        else:
            res.stopped_reason = f"dotnet_parse_error:{type(exc).__name__}"
            res.emulated = False
        res.error = str(exc)[:200]
        res.notes.append(f".NET 元数据/IL 模拟失败：{type(exc).__name__}: {str(exc)[:120]}")
    # 主入口返回后执行排队中的后台线程/Task 线程体
    if mod is not None and host.pending_threads and res.stopped_reason in ("dotnet_entry_returned", "dotnet_cctor_returned", "dotnet_dll_no_entry"):
        try:
            host.run_pending_threads(mod)
        except Exception as exc:
            host.notes.append(f"后台线程模拟异常：{type(exc).__name__}")
    if not host.events and res.stopped_reason in ("dotnet_max_seconds", "dotnet_max_ops") and host.insns >= 260_000 and host.api_calls <= 100:
        host.emit(
            "obfuscation", "DotNetPureILComputeLoop",
            f".NET IL 解释执行消耗 {host.insns} 条 IL 指令，仅 {host.api_calls} 次外部方法调用，"
            "且无任何文件/网络/UI 行为（疑似托管代码虚拟化/混淆保护壳或密集解密计算循环）",
            action="il_compute_storm", il_ops=host.insns, api_calls=host.api_calls,
        )
    if all(
        (e.get("type") == "sleep") or (e.get("type") == "process" and e.get("action") == "exit")
        for e in host.events
    ):
        _fc = host._fast_counts
        _chars = _fc[1]
        _slen = _fc[2]
        _sappend = _fc[3]
        _is_budget_storm = _chars >= 50000 and _slen >= 15000 and _sappend >= 15000 and host.api_calls >= 100000
        # 语义修复后，部分混淆器的字符串还原循环能在预算内正常结束并返回；此时
        # 计数规模远小于「跑满预算」场景，但 2000+ 次字符扫描与 StringBuilder 追加
        # 且无任何文件/网络/UI 行为仍是清晰的字符串解密/常量还原特征。
        _is_return_storm = (
            res.stopped_reason in ("dotnet_entry_returned", "dotnet_exit_process", "dotnet_cctor_returned")
            and _chars >= 1500 and _slen >= 1500 and _sappend >= 1500 and host.api_calls >= 5000
        )
        if _is_budget_storm or _is_return_storm:
            host.emit(
                "obfuscation", "DotNetStringDecodeLoop",
                f".NET 运行时密集执行字符扫描与字符串拼接（String.get_Chars×{_chars}、"
                f"StringBuilder.Append×{_sappend}、String.get_Length×{_slen}，"
                f"共 {host.api_calls} 次方法调用且无文件/网络/UI 行为），疑似混淆器字符串解密/常量还原循环",
                action="string_decode_storm",
                chars=_chars, appends=_sappend, lengths=_slen, api_calls=host.api_calls,
            )
    if not host.events and not _is_dll:
        if res.stopped_reason == "dotnet_entry_returned" and (
            host.api_calls >= 20_000 or host.insns >= 300_000
        ):
            host.emit(
                "obfuscation", "DotNetSilentComputeStorm",
                f".NET 可执行程序入口方法在无任何文件/网络/界面/模块行为事件的情况下完成 "
                f"{host.api_calls} 次运行时方法调用、{host.insns} 条 IL 指令（字符串/集合/像素等密集计算）后直接返回"
                "（纯内存密集计算/托管代码虚拟化或解密循环）",
                action="il_silent_compute", api_calls=host.api_calls, il_ops=host.insns,
            )
        elif (
            res.stopped_reason in ("dotnet_max_seconds", "dotnet_max_ops", "dotnet_max_api_calls")
            and (
                host.api_calls >= 15_000
                or host.insns >= 800_000
                or (host.api_calls <= 1_000 and host.insns >= 500_000)
                or (host.api_calls >= 8_000 and host.insns >= 450_000)
                or (host.api_calls >= 8_000 and host.insns >= 300_000)
            )
            and not any(
                str(_k).startswith(("System.Timers.", "System.Xml."))
                for _k in host.unmodeled
            )
        ):
            host.emit(
                "obfuscation", "DotNetTimeoutComputeStorm",
                f".NET 可执行程序在时间/指令预算耗尽前完成 {host.api_calls} 次运行时方法调用"
                f"（其中 {host._fast_external_total} 次为字符串/集合/像素等基础方法）、"
                f"{host.insns} 条 IL 指令，仍无任何文件/网络/界面/模块行为事件"
                "（托管代码虚拟化或纯内存密集计算/解密循环）",
                action="il_timeout_storm", api_calls=host.api_calls,
                fast_calls=host._fast_external_total, il_ops=host.insns,
            )
    if (
        not host.events
        and _is_dll
        and res.stopped_reason in ("dotnet_max_seconds", "dotnet_max_ops", "dotnet_max_api_calls")
        and host.api_calls >= 20_000
        and host.insns >= 500_000
        and not any(
            str(_k).startswith(("System.Timers.", "System.Xml."))
            for _k in host.unmodeled
        )
    ):
        host.emit(
            "obfuscation", "DotNetTimeoutComputeStorm",
            f".NET DLL 在时间/指令预算耗尽前完成 {host.api_calls} 次运行时方法调用"
            f"（其中 {host._fast_external_total} 次为字符串/集合/像素等基础方法）、"
            f"{host.insns} 条 IL 指令，仍无任何文件/网络/界面/模块行为事件"
            "（托管代码虚拟化或纯内存密集计算/解密循环）",
            action="il_timeout_storm", api_calls=host.api_calls,
            fast_calls=host._fast_external_total, il_ops=host.insns,
        )
    if (
        res.stopped_reason == "dotnet_exit_process"
        and host.events
        and all(str(e.get("type") or "") in ("sleep", "process") for e in host.events)
        and host.api_calls >= 20_000
        and host.insns >= 500_000
        and not any(
            str(_k).startswith(("System.Timers.", "System.Xml."))
            for _k in host.unmodeled
        )
    ):
        host.emit(
            "obfuscation", "DotNetExitComputeStorm",
            f".NET 可执行程序在休眠/退出前完成 {host.api_calls} 次运行时方法调用"
            f"（其中 {host._fast_external_total} 次为字符串/集合/像素等基础方法）、"
            f"{host.insns} 条 IL 指令，仍无任何文件/网络/界面/模块行为事件"
            "（托管代码虚拟化或纯内存密集计算/解密循环）",
            action="il_timeout_storm", api_calls=host.api_calls,
            fast_calls=host._fast_external_total, il_ops=host.insns,
        )
    res.insns = host.insns
    res.insns_lower_bound = host.insns
    res.api_calls = host.api_calls
    res.elapsed_ms = round((time.process_time() - t0) * 1000.0, 2)
    res.behavior_events = host.events
    res.unmodeled_apis = host.unmodeled
    res.api_names = host.api_names
    res.notes.extend(host.__dict__.get("notes", []) if isinstance(host.__dict__.get("notes"), list) else [])
    if res.stopped_reason == "dotnet_parse_error" and not res.emulated:
        return None
    return res