"""VB6 P-Code 指令级解释器（云镜纯行为模拟的一部分）。

不加载真实 MSVBVM60，也不静态打分：逐条解释 P-Code 字节码，维护表达式栈、
局部 VARIANT 槽和实参，把调用分派到既有 MSVBVM60 运行时辅助模拟与 Win32 API
桩，从而产生真实的文件/进程/注册表/网络/字符串等行为事件。仅用于 x86 VB6
P-Code 样本；解析失败或遇到未知指令时按字节边界恢复，不影响原生方法路径。
"""

from __future__ import annotations

import struct
from typing import Any

from unicorn.x86_const import (
    UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EAX, UC_X86_REG_EBX,
    UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI,
    UC_X86_REG_EBP,
)

from .vb6_pcode_table import PCODE_TABLE
from .vb6_runtime import normalize_vb_name

# 高频 P-Code 指令快路径：跳过 _exec 的整条长分支判断。VB6 真实代码里大量
# 出现数组初始化/循环体（LitI4/LitI2/FMemLdR4/Ary1StI2），单样本可达数百万条，
# 在 Python 解释器里每条的 _exec 分支扫描成本远高于指令本身。
_HOT_KINDS = {
    "LitI4": 1,
    "LitI2": 2,
    "FMemLdR4": 3,
    "Ary1StI2": 4,
}


class _Ref:
    __slots__ = ("off",)

    def __init__(self, off: int):
        self.off = off

    def __repr__(self) -> str:
        return f"&{self.off}"


class PCodeVM:
    """单个 VB6 P-Code 方法/样本的栈式解释器。"""

    MAX_STACK = 128
    MAX_DEPTH = 6
    METHOD_OP_LIMIT = 160_000
    MAX_BACK_EDGES = 512

    def __init__(self, emu: Any, method_map: dict[int, tuple[int, int]], obj_info_va: int,
                 const_pool_va: int, max_const: int, start: int, end: int,
                 frame_base: int, method_start: int, call_depth: int = 0,
                 meta_map: dict[int, tuple[int, int, int]] | None = None) -> None:
        self.emu = emu
        self.uc = emu._uc
        self.method_map = method_map          # start_va -> (start_va, end_va)
        self.meta_map = meta_map or {}        # start_va -> (obj_info_va, const_pool_va, max_const)
        self.obj_info_va = obj_info_va
        self._cp_orig = const_pool_va
        self.cp_base = self._map(const_pool_va)
        self.max_const = max(0, min(int(max_const or 0), 1024))
        self.start = start
        self.end = end
        self.method_start = method_start      # 分支偏移基准（方法起始 VA）
        self.ebp = frame_base + 0x8000
        self.frame_base = frame_base
        self.locals: dict[int, Any] = {}
        # P-Code 局部槽类型线索：FLdZeroAd 读取的一定是字符串变量，FStStr* /
        # CStr2Ansi / CStr2Uni 写入的也是字符串槽。未初始化的字符串变量在
        # VB6 中语义是 ""，不是整数 0 经 CStr 得到的 "0"；否则路径/键值会
        # 退化成 "0update.exe"/"00.zip" 之类伪串。
        self.str_locals: set[int] = set()
        self.stack: list[Any] = []
        self.ret_val: Any = 0
        self.last_was_call = False
        self._cp_cache: dict[int, tuple[str, Any]] = {}
        self.call_depth = call_depth
        self.ops = 0
        self.steps_at_limit = False
        self._back_edges = 0
        self._last_pending: tuple[Any, int] | None = None  # (value, instruction seq) for call return
        # P-Code 方法体是不可变的字节码：一次性读入 Python bytes，避免每条指令都
        # 跨 Unicorn C 边界 mem_read（热点 VB6 样本单样本近 200 万条指令，逐条读
        # 12 字节约占其总耗时的三分之一以上）。_write 命中该范围时同步刷新缓存。
        try:
            span = max(0, min(int(end) - int(start), 4 * 1024 * 1024))
            self._code_base = int(start)
            self._code = bytes(self.uc.mem_read(self._code_base, span)) if span > 0 else b""
        except Exception:
            self._code_base = 0
            self._code = b""
        # 算术/比较处理器只构建一次：旧实现把 40+ 个 lambda 的字典放在每条指令
        # 执行的末尾路径里，热点样本会被构造百万次。
        self._binary_ops = {
            "AddI2": lambda a, b: (int(a) + int(b)) & 0xFFFF,
            "AddI4": lambda a, b: int(a) + int(b),
            "AddR4": lambda a, b: float(a) + float(b),
            "AddR8": lambda a, b: float(a) + float(b),
            "AddCy": lambda a, b: a + b,
            "SubI2": lambda a, b: (int(a) - int(b)) & 0xFFFF,
            "SubI4": lambda a, b: int(a) - int(b),
            "SubR4": lambda a, b: float(a) - float(b),
            "SubR8": lambda a, b: float(a) - float(b),
            "SubCy": lambda a, b: a - b,
            "MulI2": lambda a, b: (int(a) * int(b)) & 0xFFFF,
            "MulI4": lambda a, b: int(a) * int(b),
            "MulR8": lambda a, b: float(a) * float(b),
            "MulR4": lambda a, b: float(a) * float(b),
            "MulCy": lambda a, b: a * b,
            "DivR8": lambda a, b: (float(a) / float(b)) if float(b) else 0.0,
            "DivR4": lambda a, b: (float(a) / float(b)) if float(b) else 0.0,
            "IDvI2": lambda a, b: int(a) // int(b) if int(b) else 0,
            "IDvI4": lambda a, b: int(a) // int(b) if int(b) else 0,
            "ModI2": lambda a, b: int(a) % int(b) if int(b) else 0,
            "ModI4": lambda a, b: int(a) % int(b) if int(b) else 0,
            "AndI4": lambda a, b: int(a) & int(b),
            "OrI4": lambda a, b: int(a) | int(b),
            "XorI4": lambda a, b: int(a) ^ int(b),
            "EqI2": lambda a, b: -1 if int(a) == int(b) else 0,
            "EqI4": lambda a, b: -1 if int(a) == int(b) else 0,
            "EqR4": lambda a, b: -1 if float(a) == float(b) else 0,
            "EqR8": lambda a, b: -1 if float(a) == float(b) else 0,
            "NeI2": lambda a, b: -1 if int(a) != int(b) else 0,
            "NeI4": lambda a, b: -1 if int(a) != int(b) else 0,
            "NeR8": lambda a, b: -1 if float(a) != float(b) else 0,
            "LtI2": lambda a, b: -1 if int(a) < int(b) else 0,
            "LtI4": lambda a, b: -1 if int(a) < int(b) else 0,
            "LtR8": lambda a, b: -1 if float(a) < float(b) else 0,
            "LeI2": lambda a, b: -1 if int(a) <= int(b) else 0,
            "LeI4": lambda a, b: -1 if int(a) <= int(b) else 0,
            "LeR8": lambda a, b: -1 if float(a) <= float(b) else 0,
            "GtI2": lambda a, b: -1 if int(a) > int(b) else 0,
            "GtI4": lambda a, b: -1 if int(a) > int(b) else 0,
            "GtR4": lambda a, b: -1 if float(a) > float(b) else 0,
            "GtR8": lambda a, b: -1 if float(a) > float(b) else 0,
            "GeI2": lambda a, b: -1 if int(a) >= int(b) else 0,
            "GeI4": lambda a, b: -1 if int(a) >= int(b) else 0,
            "GeR8": lambda a, b: -1 if float(a) >= float(b) else 0,
            "EqStr": lambda a, b: -1 if self._text(a) == self._text(b) else 0,
            "NeStr": lambda a, b: -1 if self._text(a) != self._text(b) else 0,
            "LtStr": lambda a, b: -1 if self._text(a) < self._text(b) else 0,
            "LeStr": lambda a, b: -1 if self._text(a) <= self._text(b) else 0,
            "GtStr": lambda a, b: -1 if self._text(a) > self._text(b) else 0,
            "GeStr": lambda a, b: -1 if self._text(a) >= self._text(b) else 0,
            "ConcatVar": lambda a, b: self._text(a) + self._text(b),
        }

    # ---------------------------------------------------------------- 基础读写
    def _map(self, va: int) -> int:
        try:
            return self.emu._vb_map_va(va) or 0
        except Exception:
            return 0

    def _u16(self, data: bytes, off: int = 0) -> int:
        return int.from_bytes(data[off:off + 2], "little")

    def _s16(self, data: bytes, off: int = 0) -> int:
        return int.from_bytes(data[off:off + 2], "little", signed=True)

    def _u32(self, data: bytes, off: int = 0) -> int:
        return int.from_bytes(data[off:off + 4], "little")

    def _s32(self, data: bytes, off: int = 0) -> int:
        return int.from_bytes(data[off:off + 4], "little", signed=True)

    def _read(self, va: int, n: int) -> bytes:
        try:
            return bytes(self.uc.mem_read(va, n))
        except Exception:
            return b""

    def _write(self, va: int, data: bytes) -> None:
        try:
            self.uc.mem_write(va, data)
            code = self._code
            if code:
                off = va - self._code_base
                if 0 <= off < len(code):
                    self._code = code[:off] + bytes(data) + code[off + len(data):]
        except Exception:
            pass

    def _rd_u32(self, va: int) -> int:
        raw = self._read(va, 4)
        return int.from_bytes(raw, "little") if len(raw) == 4 else 0

    # ---------------------------------------------------------------- 值转换
    def _val(self, off: int) -> Any:
        return self.locals.get(int(off), 0)

    def _set_val(self, off: int, value: Any) -> None:
        self.locals[int(off)] = value

    def _text(self, v: Any) -> str:
        if isinstance(v, str):
            return v
        if isinstance(v, _Ref):
            cur = self._val(v.off)
            if cur in (0, None) and v.off in self.str_locals:
                return ""
            return self._text(cur)
        if isinstance(v, float):
            return str(int(v))
        if isinstance(v, int):
            if v < 0x10000:
                return str(v)
            try:
                txt = self.emu._vb_read_bstr(v)
                if txt:
                    return txt
            except Exception:
                pass
            try:
                return self.emu._vb_loose_text(v) or ""
            except Exception:
                return ""
        return ""

    def _num(self, v: Any) -> Any:
        if isinstance(v, bool):
            return -1 if v else 0
        if isinstance(v, (int, float)):
            return v
        if isinstance(v, _Ref):
            return self._num(self._val(v.off))
        if isinstance(v, str):
            s = v.strip()
            try:
                return int(s)
            except Exception:
                try:
                    return float(s)
                except Exception:
                    return 0
        return 0

    def _truthy(self, v: Any) -> bool:
        if isinstance(v, _Ref):
            v = self._val(v.off)
        if isinstance(v, str):
            return v != ""
        try:
            return float(v) != 0.0
        except Exception:
            return bool(v)

    def _mask32(self, v: Any) -> int:
        try:
            return int(v) & 0xFFFFFFFF
        except Exception:
            return 0

    # ---------------------------------------------------------------- 栈
    def _push(self, v: Any) -> None:
        self.stack.append(v)
        if len(self.stack) > self.MAX_STACK:
            del self.stack[: len(self.stack) - self.MAX_STACK]

    def _pop(self, n: int = 1) -> list[Any]:
        if n <= 0:
            return []
        if len(self.stack) >= n:
            vals = self.stack[-n:]
            del self.stack[-n:]
            return vals
        vals = [0] * (n - len(self.stack)) + self.stack[:]
        self.stack.clear()
        return vals

    def _pop1(self) -> Any:
        if self.stack:
            return self.stack.pop()
        return 0

    # ---------------------------------------------------------------- VARIANT / 内存物化
    def _write_variant(self, addr: int, value: Any) -> None:
        if addr < 0x10000:
            return
        try:
            if isinstance(value, _Ref):
                value = self._val(value.off)
            if isinstance(value, str):
                ptr = self.emu._vb_bstr(value)
                raw = struct.pack("<H6xI4x", 8, ptr & 0xFFFFFFFF)
            elif isinstance(value, float):
                raw = struct.pack("<H6x", 5) + struct.pack("<d", value)
            else:
                iv = int(value or 0) if not isinstance(value, bool) else (-1 if value else 0)
                raw = struct.pack("<H6xI4x", 3, iv & 0xFFFFFFFF)
            self._write(addr, raw)
        except Exception:
            pass

    def _read_variant(self, addr: int) -> Any:
        raw = self._read(addr, 16)
        if len(raw) < 16:
            return 0
        vt = int.from_bytes(raw[:2], "little") & 0x0FFF
        try:
            if vt == 8:
                ptr = int.from_bytes(raw[8:12], "little")
                return self.emu._vb_read_bstr(ptr) or ""
            if vt == 2:
                return struct.unpack_from("<h", raw, 8)[0]
            if vt in (3, 10, 22, 23):
                return struct.unpack_from("<i", raw, 8)[0]
            if vt == 4:
                return struct.unpack_from("<f", raw, 8)[0]
            if vt in (5, 7):
                return struct.unpack_from("<d", raw, 8)[0]
            if vt == 11:
                return -1 if struct.unpack_from("<h", raw, 8)[0] else 0
            if vt == 6:
                return struct.unpack_from("<q", raw, 8)[0] / 10000.0
            if vt == 17:
                return raw[8]
            if vt == 0:
                return 0
        except Exception:
            pass
        return 0

    def _materialize(self, value: Any) -> int:
        """把 VM 值变成可传给既有桩/辅助函数的 guest 参数。"""
        if isinstance(value, _Ref):
            addr = (self.ebp + value.off) & 0xFFFFFFFF
            self._write_variant(addr, self._val(value.off))
            return addr
        if isinstance(value, str):
            return self.emu._vb_bstr(value) & 0xFFFFFFFF
        if isinstance(value, float):
            try:
                return struct.unpack("<I", struct.pack("<f", value))[0]
            except Exception:
                return 0
        if isinstance(value, bool):
            return 0xFFFFFFFF if value else 0
        try:
            return int(value) & 0xFFFFFFFF
        except Exception:
            return 0

    def _sync_refs(self, refs: list[_Ref]) -> None:
        for ref in refs:
            addr = (self.ebp + ref.off) & 0xFFFFFFFF
            raw = self._read(addr, 16)
            if len(raw) < 16:
                continue
            vt = int.from_bytes(raw[:2], "little")
            if vt & 0x0FFF in (2, 3, 4, 5, 7, 8, 10, 11, 17, 20, 21):
                try:
                    val = self._read_variant(addr)
                    self._set_val(ref.off, val)
                except Exception:
                    pass

    # ---------------------------------------------------------------- 寄存器保存/分派
    def _reg_list(self) -> tuple:
        from unicorn.x86_const import (
            UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EAX, UC_X86_REG_EBX,
            UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI,
            UC_X86_REG_EBP,
        )
        return (
            UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EAX, UC_X86_REG_EBX,
            UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI,
            UC_X86_REG_EBP,
        )

    def _call_frame_sp(self, nargs: int) -> int:
        depth = min(self.call_depth, 14)
        base = self.frame_base + 0xFC00 - depth * 0x400
        size = (nargs + 12) * 4
        sp = (base - size) & ~0xF
        return sp

    def _invoke_helper(self, name: str, args: list[Any]) -> Any:
        from unicorn.x86_const import (
            UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EAX, UC_X86_REG_EBX,
            UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI,
            UC_X86_REG_EBP,
        )
        refs = [a for a in args if isinstance(a, _Ref)]
        raw_args = [self._materialize(a) for a in args]
        ret = 0
        saved = []
        try:
            regs = self._reg_list()
            saved = [(r, self.uc.reg_read(r)) for r in regs]
            sp = self._call_frame_sp(len(raw_args))
            sentinel = int(getattr(self.emu, "_vb_method_return_stub", 0) or getattr(self.emu, "_sentinel", 0) or 0)
            buf = bytearray((len(raw_args) + 8) * 4)
            struct.pack_into("<I", buf, 0, sentinel & 0xFFFFFFFF)
            for i, a in enumerate(raw_args):
                struct.pack_into("<I", buf, 4 + 4 * i, int(a) & 0xFFFFFFFF)
            self._write(sp, bytes(buf))
            self.uc.reg_write(UC_X86_REG_ESP, sp)
            self.uc.reg_write(UC_X86_REG_EBP, self.ebp)
            self.uc.reg_write(UC_X86_REG_ECX, int(raw_args[0]) if raw_args else 0)
            self.uc.reg_write(UC_X86_REG_EDX, int(raw_args[1]) if len(raw_args) > 1 else 0)
            self.emu._handle_vb_runtime_helper(name)
            ret = int(self.uc.reg_read(UC_X86_REG_EAX)) & 0xFFFFFFFF
        except Exception:
            ret = 0
        finally:
            try:
                # VB6 运行时很多 rtc*/__vba* 辅助通过「出参 VARIANT* / BSTR*」写回结果
                # （P-Code 中就是 _Ref 局部槽的地址）。此前只同步 API 调用、不同步
                # helper 调用，导致 rtcStrConvVar2 等写回的 VARIANT 无法回到 VM locals，
                # 后续 CStrVarTmp/字符串拼接只能读到 0 并退化为 "0"/"00" 伪路径。
                for ref in refs:
                    addr = (self.ebp + ref.off) & 0xFFFFFFFF
                    raw = self._read(addr, 16)
                    if len(raw) < 16:
                        continue
                    vt = int.from_bytes(raw[:2], "little")
                    if vt & 0x0FFF in (2, 3, 4, 5, 7, 8, 10, 11, 17, 20, 21) or (vt & 0x4000):
                        try:
                            self._set_val(ref.off, self._read_variant(addr))
                        except Exception:
                            pass
                for r, v in saved:
                    self.uc.reg_write(r, v)
            except Exception:
                pass
        return ret

    def _invoke_api(self, name: str, args: list[Any]) -> Any:
        if not name:
            return 0
        if name.startswith("unmodeled:"):
            name = name[len("unmodeled:"):]
        refs = [a for a in args if isinstance(a, _Ref)]
        # P-Code 按 stdcall 约定从右向左压入实参，_pop 返回的是反序列表；旧实现
        # 直接按原序写到 [esp+4...]，多参数 API 的实参次序整体颠倒（例如
        # ShellExecuteA 的 lpFile/lpParameters 互换、CreateFileA 的路径落到错误槽）。
        # 这里恢复源码顺序，并对 A 版 ANSI API 把 P-Code BSTR 字符串转成 ANSI C 串
        # （BSTR 是 UTF-16，ANSI API 逐字节读只能看到首字符）。
        src_args = list(reversed(args))
        leaf = name.rsplit("!", 1)[-1]
        ansi_api = leaf.endswith("A") and not leaf.endswith("WA") and len(leaf) > 1
        raw_args: list[int] = []
        for a in src_args:
            if ansi_api and isinstance(a, str):
                try:
                    enc = a.encode("gbk", "replace")[:2048] + b"\x00"
                    ptr = self.emu._alloc(len(enc) + 4)
                    if ptr:
                        self._write(ptr, enc)
                        raw_args.append(ptr & 0xFFFFFFFF)
                    else:
                        raw_args.append(0)
                except Exception:
                    raw_args.append(0)
            else:
                raw_args.append(self._materialize(a))
        ret = 0
        saved = []
        try:
            regs = self._reg_list()
            saved = [(r, self.uc.reg_read(r)) for r in regs]
            try:
                stub = self.emu._stub_for(name)
            except Exception:
                stub = 0
            if not stub:
                return 0
            sp = self._call_frame_sp(len(raw_args))
            # 给可能读取额外栈参数的桩多留零区
            buf = bytearray((len(raw_args) + 12) * 4)
            sentinel = int(getattr(self.emu, "_sentinel", 0) or 0)
            struct.pack_into("<I", buf, 0, sentinel & 0xFFFFFFFF)
            for i, a in enumerate(raw_args):
                struct.pack_into("<I", buf, 4 + 4 * i, int(a) & 0xFFFFFFFF)
            self._write(sp, bytes(buf))
            self.uc.reg_write(UC_X86_REG_ESP, sp)
            self.uc.reg_write(UC_X86_REG_EBP, self.ebp)
            self.emu._on_hook_page(self.uc, stub, 0, None)
            ret = int(self.uc.reg_read(UC_X86_REG_EAX)) & 0xFFFFFFFF
        except Exception:
            ret = 0
        finally:
            try:
                for r, v in saved:
                    self.uc.reg_write(r, v)
            except Exception:
                pass
            self._sync_refs(refs)
        return ret

    # ---------------------------------------------------------------- 常量池解析
    def _resolve_pool(self, idx: int) -> tuple[str, Any]:
        idx = int(idx)
        if idx in self._cp_cache:
            return self._cp_cache[idx]
        res: tuple[str, Any] = ("zero", 0)
        try:
            if self.cp_base and 0 <= idx < max(self.max_const, 256):
                ptr = self._rd_u32(self.cp_base + idx * 4)
                if ptr:
                    mapped = self._map(ptr)
                    raw = self._read(mapped, 24) if mapped else b""
                    if len(raw) >= 6 and raw[:2] == b"\xff\x25":
                        slot = int.from_bytes(raw[2:6], "little")
                        slot_m = self._map(slot) or slot
                        target = self._rd_u32(slot_m)
                        key = self.emu._stubs.get(target)
                        if key:
                            res = ("stub", key)
                        else:
                            res = ("unknown", target)
                    elif len(raw) >= 12 and raw[0] == 0xBA and raw[5] == 0xB9 and raw[10:12] == b"\xff\xe1":
                        rtmi = int.from_bytes(raw[1:5], "little")
                        rtmi_m = self._map(rtmi)
                        psize = int.from_bytes(self._read(rtmi_m + 8, 2), "little") if rtmi_m else 0
                        if psize and 0 < psize < 0x10000:
                            start = (rtmi - psize) & 0xFFFFFFFF
                            res = ("pcode", start)
                        else:
                            res = ("unknown", rtmi)
                    elif raw and raw[0] == 0xA1:
                        # VB6 Declare API thunk: mov eax,[cache]; ... push desc; call DllFunctionCall
                        desc = 0
                        for i in range(1, min(len(raw) - 4, 18)):
                            if raw[i] == 0x68:
                                desc = int.from_bytes(raw[i + 1:i + 5], "little")
                                break
                        if desc:
                            dm = self._map(desc)
                            dll_p = self._rd_u32(dm) if dm else 0
                            fn_p = self._rd_u32(dm + 4) if dm else 0
                            dll = self._cstr(dll_p)
                            fn = self._cstr(fn_p)
                            if fn and dll:
                                res = ("descriptor", (dll, fn))
                    elif raw and raw[0] == 0xE9:
                        rel = int.from_bytes(raw[1:5], "little", signed=True)
                        tgt = (ptr + 5 + rel) & 0xFFFFFFFF
                        res = ("jmp", tgt)
        except Exception:
            res = ("zero", 0)
        self._cp_cache[idx] = res
        return res

    def _cstr(self, va: int) -> str:
        addr = self._map(va)
        if not addr:
            return ""
        raw = self._read(addr, 80)
        if not raw:
            return ""
        cut = raw.find(b"\x00")
        if cut >= 0:
            raw = raw[:cut]
        try:
            s = raw.decode("latin1")
        except Exception:
            return ""
        if s and all(32 <= ord(c) < 127 for c in s):
            return s
        return ""

    # ---------------------------------------------------------------- 调用分派
    def _call_pool(self, idx: int, args: list[Any]) -> Any:
        kind, data = self._resolve_pool(idx)
        if kind == "zero":
            return 0
        if kind == "pcode":
            start = int(data)
            return self._call_pcode(start, args)
        if kind == "stub":
            name = str(data or "")
            short = normalize_vb_name(name)
            try:
                from .vb6_runtime import is_vb_runtime_helper
            except Exception:
                is_vb_runtime_helper = lambda _n: False  # type: ignore
            if is_vb_runtime_helper(name) or name.startswith("MSVBVM60!") or short.startswith(("__vba", "rtc", "EVENT_SINK_", "_CI", "_adj_")):
                # VB6 p-code 中 rtcVarBstrFromAnsi(Chr) 等字符串辅助常把第 2 个
                # 实参作为 byref 结果槽传入；调用后结果写入该槽，后续 FLdRfVar 读取。
                if short == "rtcVarBstrFromAnsi" and args and isinstance(args[-1], _Ref):
                    out_ref = args[-1]
                    call_args = args[:-1]
                    ret = self._invoke_helper(name, call_args)
                    txt = ""
                    if ret >= 0x10000:
                        try:
                            txt = self.emu._vb_read_bstr(ret) or ""
                        except Exception:
                            txt = ""
                    if not txt:
                        try:
                            txt = chr(int(call_args[0] if call_args else 0) & 0xFFFF)
                        except Exception:
                            txt = ""
                    self._store_local(out_ref.off, txt)
                    self.ret_val = ret
                    return ret
                return self._invoke_helper(name, args)
            return self._invoke_api(name, args)
        if kind == "descriptor":
            dll, fn = data
            api = f"{fn}"
            try:
                self.emu._event(
                    "resolve", "DllFunctionCall", f"{dll}!{fn}",
                    api_name=fn, module=dll,
                )
            except Exception:
                pass
            return self._invoke_api(api, args)
        if kind == "jmp":
            # 跟随一层跳转
            target = int(data)
            mapped = self._map(target)
            raw = self._read(mapped, 12) if mapped else b""
            if len(raw) >= 12 and raw[0] == 0xBA and raw[5] == 0xB9 and raw[10:12] == b"\xff\xe1":
                rtmi = int.from_bytes(raw[1:5], "little")
                rm = self._map(rtmi)
                psize = int.from_bytes(self._read(rm + 8, 2), "little") if rm else 0
                if psize:
                    return self._call_pcode((rtmi - psize) & 0xFFFFFFFF, args)
        return 0

    def _call_pcode(self, start: int, args: list[Any]) -> Any:
        start &= 0xFFFFFFFF
        item = self.method_map.get(start)
        if not item or self.call_depth >= self.MAX_DEPTH:
            return 0
        st, en = item
        try:
            frame = self.emu._pcode_alloc_frame()
            if not frame:
                return 0
            # 每个 P-Code 方法所属对象有独立常量池；跨方法调用必须切换到目标
            # 方法自己的对象信息/常量池，不能沿用调用者的池（否则内部 helper
            # 调用会解析成池索引 0/错误 API）。
            obj_info = self.obj_info_va
            const_pool = self._unmap_cp()
            max_const = self.max_const
            meta = self.meta_map.get(start)
            if meta:
                if meta[0]:
                    obj_info = meta[0]
                if meta[1]:
                    const_pool = meta[1]
                if meta[2]:
                    max_const = meta[2]
            vm = PCodeVM(
                self.emu, self.method_map, obj_info,
                const_pool, max_const, st, en,
                frame, st, self.call_depth + 1, self.meta_map,
            )
            # 参数按 stdcall 布局：ebp+8 是隐藏 this，用户实参从 ebp+0x0c 起。
            vm.locals[8] = self.emu._vb_fake_this
            if args:
                for i, a in enumerate(args):
                    vm.locals[12 + 4 * i] = a
            vm.run()
            return vm.ret_val
        except Exception:
            return 0

    def _unmap_cp(self) -> int:
        # 保存原始 VA（供子 VM 使用）
        return self._cp_orig

    # ---------------------------------------------------------------- 方法执行
    def run(self) -> Any:
        pos = self.start
        end = self.end
        ops = 0
        limit = self.METHOD_OP_LIMIT
        emu = self.emu
        code = self._code
        code_base = self._code_base
        code_len = len(code)
        use_code = code_len > 0 and code_base <= pos and end <= code_base + code_len
        while pos < end:
            if ops >= limit:
                self.steps_at_limit = True
                break
            if (ops & 0xFF) == 0:
                try:
                    emu._vb_pcode_ops = int(getattr(emu, "_vb_pcode_ops", 0)) + 256
                    if emu._stop_requested:
                        break
                    if emu._vb_pcode_ops >= getattr(emu, "_vb_pcode_max_ops", 1 << 60):
                        emu._stop_requested = True
                        emu._stop_reason = "vb6_methods_done"
                        break
                    if emu._time_budget_exhausted():
                        emu._stop_requested = True
                        emu._stop_reason = "max_seconds"
                        break
                except Exception:
                    pass
            if use_code:
                off = pos - code_base
                op = code[off]
                ln = 1
                lead = False
                if op >= 0xFB:
                    if off + 1 >= code_len:
                        break
                    op = (op << 8) | code[off + 1]
                    ln = 2
                    lead = True
                if op == 0x5E:
                    if off + 3 > code_len:
                        break
                    total = 3 + int.from_bytes(code[off + 1:off + 3], "little")
                    if total < 3 or pos + total > end:
                        break
                    pos += total
                    ops += 1
                    continue
                ent = PCODE_TABLE.get(op)
                if not ent:
                    pos += ln
                    ops += 1
                    continue
                total, mn = ent
                if total < 0:
                    if off + ln + 2 > code_len:
                        break
                    total = ln + 2 + int.from_bytes(code[off + ln:off + ln + 2], "little")
                elif lead:
                    total += 1
                if total < ln or total > 64:
                    pos += ln
                    ops += 1
                    continue
                if pos + total > end:
                    break
                oper = code[off + ln:off + total]
            else:
                raw = self._read(pos, 12)
                if not raw:
                    break
                op = raw[0]
                ln = 1
                lead = False
                if op >= 0xFB:
                    if len(raw) < 2:
                        break
                    op = (op << 8) | raw[1]
                    ln = 2
                    lead = True
                if op == 0x5E:
                    if len(raw) < 3:
                        break
                    total = 3 + int.from_bytes(raw[1:3], "little")
                    if total < 3 or pos + total > end:
                        break
                    pos += total
                    ops += 1
                    continue
                ent = PCODE_TABLE.get(op)
                if not ent:
                    # 未知字节：按单字节/双字节跳过，尽量保持后续可执行
                    pos += ln
                    ops += 1
                    continue
                total, mn = ent
                if total < 0:
                    if len(raw) < ln + 2:
                        break
                    total = ln + 2 + int.from_bytes(raw[ln:ln + 2], "little")
                elif lead:
                    total += 1
                if total < ln or total > 64:
                    pos += ln
                    ops += 1
                    continue
                if pos + total > end:
                    break
                oper = raw[ln:total]
            next_pos = pos + total
            hk = _HOT_KINDS.get(mn)
            if hk is not None:
                try:
                    self.last_was_call = False
                    stack = self.stack
                    if hk == 1:
                        stack.append(int.from_bytes(oper[:4], "little", signed=True) if len(oper) >= 4 else 0)
                    elif hk == 2:
                        stack.append(int.from_bytes(oper[:2], "little") if len(oper) >= 2 else 0)
                    elif hk == 3:
                        off = int.from_bytes(oper[:4], "little", signed=True) if len(oper) >= 4 else (
                            int.from_bytes(oper[:2], "little", signed=True) if len(oper) >= 2 else 0
                        )
                        base = stack.pop() if stack else 0
                        val = self._field_get(base, off, want_str=False)
                        try:
                            val = int(val or 0)
                        except Exception:
                            val = 0
                        stack.append(val)
                    else:
                        if len(stack) >= 3:
                            del stack[-3:]
                        else:
                            stack.clear()
                    if len(stack) > self.MAX_STACK:
                        del stack[: len(stack) - self.MAX_STACK]
                    nxt = None
                except Exception:
                    nxt = None
            else:
                try:
                    nxt = self._exec(mn, oper, pos, next_pos)
                except Exception:
                    nxt = None
            if nxt is not None:
                if nxt == -1:
                    break
                if self.start <= nxt < self.end:
                    pos = nxt
                else:
                    pos = next_pos
            else:
                pos = next_pos
            ops += 1
        self.ops = ops
        return self.ret_val

    # ---------------------------------------------------------------- 指令实现
    def _store_local(self, off: int, value: Any) -> None:
        self._set_val(off, value)

    def _field_get(self, base: Any, off: int, want_str: bool = True) -> Any:
        """读取 VB6 模块/窗体对象字段（FLdPr 8 + MemLd* 模式）。

        字段按 (对象基址, 偏移) 共享保存在 emulator，跨 P-Code 方法持久；
        同时尝试从对象内存里的 BSTR 指针/VARIANT 读取，兼容原生 VB6 方法写入。
        """
        try:
            base = int(base.off) if isinstance(base, _Ref) else int(base or 0)
        except Exception:
            base = 0
        if base >= 0x10000 and off >= 0:
            key = (base, off)
            if key in self.emu._vb_fields:
                val = self.emu._vb_fields[key]
                return self._text(val) if want_str else val
            addr = base + off
            if self._map(addr):
                raw = self._read(addr, 16)
                if raw:
                    # VARIANT 字符串字段
                    if len(raw) >= 16 and (int.from_bytes(raw[:2], "little") & 0x0FFF) in (8, 0x0C):
                        try:
                            txt = self.emu._vb_variant_text(addr)
                            if want_str:
                                return txt
                        except Exception:
                            pass
                    ptr = int.from_bytes(raw[:4], "little")
                    if ptr >= 0x10000:
                        txt = self.emu._vb_safe_text(ptr)
                        if not txt:
                            try:
                                txt = self.emu._vb_loose_text(ptr)
                            except Exception:
                                txt = ""
                        if want_str:
                            return txt
                        return ptr
        return "" if want_str else 0

    def _field_set(self, base: Any, off: int, value: Any) -> None:
        try:
            base = int(base.off) if isinstance(base, _Ref) else int(base or 0)
        except Exception:
            base = 0
        if isinstance(value, _Ref):
            value = self._val(value.off)
        if base < 0x10000 or off < 0:
            return
        self.emu._vb_fields[(base, off)] = value
        addr = base + off
        if not self._map(addr) or off >= 0x17C:
            return
        try:
            if isinstance(value, str):
                bptr = self.emu._vb_bstr(value)
                self._write(addr, struct.pack("<I", bptr & 0xFFFFFFFF))
            elif isinstance(value, (int, float)):
                self._write(addr, struct.pack("<I", int(value) & 0xFFFFFFFF))
        except Exception:
            pass

    def _exec(self, mn: str, oper: bytes, pos: int, next_pos: int) -> int | None:
        # 纯噪声/标记
        was_call = self.last_was_call
        self.last_was_call = False
        if mn in ("LargeBos", "DOC", "DOC5E", "SetLastSystemError", "HardType",
                  "OnErrorGoto", "Resume", "Gosub", "NewIfNullPr", "NewIfNullAd",
                  "NewIfNullRf", "InputDone", "ZeroRetVal", "ZeroRetValVar",
                  "CheckType", "CheckTypeVar", "Assert", "GetLastError"):
            self.last_was_call = was_call
            return None

        # 字面量
        if mn in ("LitVarI2", "LitVarI4", "LitVarUI1", "LitVarR4", "LitVarR8", "LitVarCy", "LitVarDate"):
            off = self._s16(oper) if len(oper) >= 2 else 0
            if mn == "LitVarI2":
                v = int.from_bytes(oper[2:4], "little", signed=False) if len(oper) >= 4 else 0
            elif mn == "LitVarUI1":
                v = oper[2] if len(oper) >= 3 else 0
            elif mn == "LitVarR4":
                try:
                    v = struct.unpack_from("<f", oper, 2)[0]
                except Exception:
                    v = 0.0
            elif mn in ("LitVarR8", "LitVarDate"):
                try:
                    v = struct.unpack_from("<d", oper, 2)[0]
                except Exception:
                    v = 0.0
            elif mn == "LitVarCy":
                try:
                    v = int.from_bytes(oper[2:10], "little", signed=True) / 10000.0
                except Exception:
                    v = 0.0
            else:
                v = int.from_bytes(oper[2:6], "little", signed=True) if len(oper) >= 6 else 0
            if off:
                self._store_local(off, v)
                self._push(_Ref(off))
            else:
                self._push(v)
            return None
        if mn in ("LitI4", "LitI2", "LitI2_Byte", "LitUI1", "LitR4", "LitR8",
                  "LitCy", "LitCy4", "LitI2FP", "LitR4FP", "LitDate"):
            if mn == "LitI4":
                v = self._s32(oper) if len(oper) >= 4 else 0
            elif mn in ("LitI2_Byte", "LitUI1"):
                v = oper[0] if oper else 0
            elif mn == "LitI2":
                v = self._u16(oper)
            elif mn in ("LitR4", "LitR4FP"):
                try:
                    v = struct.unpack_from("<f", oper)[0]
                except Exception:
                    v = 0.0
            elif mn in ("LitR8", "LitDate"):
                try:
                    v = struct.unpack_from("<d", oper)[0]
                except Exception:
                    v = 0.0
            elif mn in ("LitCy", "LitCy4"):
                try:
                    v = int.from_bytes(oper[:8], "little", signed=True) / 10000.0
                except Exception:
                    v = 0.0
            else:
                v = self._u32(oper) if oper else 0
            self._push(v)
            return None
        if mn == "LitStr":
            if len(oper) >= 2:
                idx = self._u16(oper)
                # LitStr 的池项通常直接是 BSTR 指针或字符串字面量指针
                ptr = 0
                if self.cp_base and idx < max(self.max_const, 512):
                    ptr = self._rd_u32(self.cp_base + idx * 4)
                s = ""
                if ptr:
                    try:
                        s = self.emu._vb_read_bstr(ptr) or ""
                    except Exception:
                        s = ""
                    if not s:
                        mp = self._map(ptr)
                        if mp:
                            raw_s = self._read(mp, 200)
                            if raw_s:
                                try:
                                    cut = raw_s.find(b"\x00")
                                    if cut >= 0:
                                        raw_s = raw_s[:cut]
                                    s = raw_s.decode("latin1", "ignore")
                                except Exception:
                                    s = ""
                self._push(s)
            else:
                self._push("")
            return None
        if mn in ("LitVarStr",):
            # 5 字节: u16 局部槽 + u16 池索引
            off = self._s16(oper) if len(oper) >= 2 else 0
            idx = self._u16(oper, 2) if len(oper) >= 4 else 0
            s = ""
            if self.cp_base and idx < max(self.max_const, 512):
                ptr = self._rd_u32(self.cp_base + idx * 4)
                if ptr:
                    try:
                        s = self.emu._vb_read_bstr(ptr) or ""
                    except Exception:
                        s = ""
                    if not s:
                        mp = self._map(ptr)
                        if mp:
                            raw_s = self._read(mp, 200)
                            if raw_s:
                                cut = raw_s.find(b"\x00")
                                if cut >= 0:
                                    raw_s = raw_s[:cut]
                                s = raw_s.decode("latin1", "ignore")
            if off:
                self._store_local(off, s)
                self._push(_Ref(off))
            else:
                self._push(s)
            return None
        if mn in ("LitVar_TRUE", "LitVar_FALSE", "LitVar_Missing", "LitVar_Empty",
                  "LitVar_NULL", "LitVar_Null", "LitNothing"):
            off = self._s16(oper) if len(oper) >= 2 else 0
            val: Any = -1 if mn == "LitVar_TRUE" else 0
            if off:
                self._store_local(off, val)
                self._push(_Ref(off))
            else:
                self._push(val)
            return None

        # 局部变量加载/地址
        if mn == "FLdRfVar":
            if len(oper) >= 2:
                self._push(_Ref(self._s16(oper)))
            else:
                self._push(0)
            return None
        if mn in ("FLdI2", "FLdUI1", "FLdI4", "FLdR4", "FLdR8", "FLdVar", "FLdFPR4", "FLdFPR8"):
            off = self._s16(oper) if len(oper) >= 2 else 0
            v = self._val(off)
            if mn == "FLdI2" and isinstance(v, int):
                v &= 0xFFFF
            self._push(v)
            return None
        if mn in ("ILdRf", "ILdI2", "ILdI4", "ILdR8", "ILdFPR4", "ILdFPR8",
                  "ILdUI1", "ILdPr", "ILdAd", "ILdStr", "FLdZeroAd", "MemLdPr"):
            off = self._s16(oper) if len(oper) >= 2 else 0
            if mn in ("ILdRf", "ILdI2", "ILdI4", "ILdR8", "ILdFPR4", "ILdFPR8",
                      "ILdUI1", "ILdPr", "ILdAd", "ILdStr"):
                v = self._val(off)
                # 常见情况：局部槽存的是字符串/对象指针
                self._push(v)
            elif mn == "FLdZeroAd":
                self.str_locals.add(off)
                self._push(_Ref(off))
            else:
                self._push(self._val(off))
            return None
        if mn in ("ImpAdLdRf", "ImpAdLdI2", "ImpAdLdI4", "ImpAdLdCy",
                  "ImpAdLdFPR4", "ImpAdLdFPR8", "ImpAdLdPr", "ImpAdLdVar",
                  "ImpAdLdStr", "ImpAdLdUI1"):
            idx = self._u16(oper)
            v = 0
            if self.cp_base and idx < max(self.max_const, 512):
                ptr = self._rd_u32(self.cp_base + idx * 4)
                if ptr:
                    mp = self._map(ptr)
                    raw_s = self._read(mp, 200) if mp else b""
                    if raw_s:
                        try:
                            s = self.emu._vb_read_bstr(ptr) or ""
                        except Exception:
                            s = ""
                        if s:
                            v = s
                        else:
                            cut = raw_s.find(b"\x00")
                            if cut >= 0:
                                raw_s = raw_s[:cut]
                            try:
                                txt = raw_s.decode("latin1")
                                if txt and all(32 <= ord(c) < 127 for c in txt):
                                    v = txt
                            except Exception:
                                pass
            self._push(v)
            return None
        if mn in ("FLdPr", "FLdPrThis", "ImpAdLdPr"):
            if mn == "FLdPrThis":
                self._push(self.emu._vb_fake_this)
            elif mn == "FLdPr":
                if len(oper) >= 2:
                    self._push(self._val(self._s16(oper)))
                else:
                    self._push(0)
            else:
                if len(oper) >= 2:
                    self._push(self._val(self._s16(oper)))
                else:
                    self._push(0)
            return None

        # 局部存储
        if mn in ("FStI2", "FStUI1", "FStI4", "FStR4", "FStR8", "FStFPR4", "FStFPR8",
                  "FStStr", "FStStrCopy", "FStVar", "FStVarCopy", "FStVarZero",
                  "FStVarCopyObj", "FStAd", "FStAdFunc", "FStVarAd", "FStVarAdFunc",
                  "FStVarUnk", "FStVarUnkFunc", "FStVarNoPop", "FStStrNoPop",
                  "FStAdFuncNoPop", "FStAdNoPop", "FStVarAdNoPop", "StFixedStr",
                  "StLsetFixStr"):
            no_pop = mn in ("FStStrNoPop", "FStAdFuncNoPop", "FStVarNoPop",
                            "FStAdNoPop", "FStVarAdNoPop", "StFixedStr", "StLsetFixStr")
            if len(oper) >= 2:
                off = self._s16(oper)
                if mn in ("FStStr", "FStStrCopy", "FStStrNoPop", "StFixedStr", "StLsetFixStr"):
                    self.str_locals.add(off)
                if was_call:
                    v = self.ret_val
                    if no_pop:
                        self._push(v)
                elif self.stack:
                    v = self.stack[-1] if no_pop else self._pop1()
                else:
                    v = 0
                self._store_local(off, v)
            return None

        # FMem / Mem 区域：VB6 模块/对象字段访问（FLdPr 8 得到对象基址，再 MemLd/MemSt）
        if mn.startswith("FMemLd") or mn.startswith("MemLd"):
            if mn.startswith("FMem"):
                off = self._s32(oper) if len(oper) >= 4 else (self._s16(oper) if len(oper) >= 2 else 0)
            else:
                off = self._s16(oper) if len(oper) >= 2 else 0
            base = self._pop1() if self.stack else 0
            want_str = ("Str" in mn) or mn.endswith("Var")
            val = self._field_get(base, off, want_str=want_str)
            if not want_str:
                if "Str" in mn:
                    val = self._text(val)
                else:
                    try:
                        val = int(val or 0)
                        if mn.endswith("I2"):
                            val &= 0xFFFF
                    except Exception:
                        val = 0
            self._push(val)
            return None
        if mn.startswith("FMemSt") or mn.startswith("MemSt"):
            if mn.startswith("FMem"):
                off = self._s32(oper) if len(oper) >= 4 else (self._s16(oper) if len(oper) >= 2 else 0)
            else:
                off = self._s16(oper) if len(oper) >= 2 else 0
            base = self._pop1() if self.stack else 0
            val = self._pop1() if self.stack else 0
            self._field_set(base, off, val)
            return None
        if mn.startswith("IWMemLd") or mn.startswith("WMemLd"):
            self._push(0)
            return None
        if mn.startswith("IWMemSt") or mn.startswith("WMemSt"):
            self._pop1()
            return None

        # 调用
        if mn.startswith("ImpAdCall"):
            # 5 字节: u16 池索引 + u16 栈字节数
            if len(oper) >= 4:
                idx = self._u16(oper)
                sbytes = self._u16(oper, 2)
            elif len(oper) >= 2:
                idx = self._u16(oper)
                sbytes = 0
            else:
                idx = 0
                sbytes = 0
            nargs = max(0, min(int(sbytes) // 4, 32))
            args = self._pop(nargs) if nargs else []
            self.ret_val = self._call_pool(idx, args)
            self.last_was_call = True
            return None
        if mn.startswith("VCall") or mn.startswith("ThisVCall"):
            # vw: u16 vtable 偏移 + u16 参数数量（近似）
            a = self._u16(oper, 2) if len(oper) >= 4 else 0
            if len(oper) >= 2 and mn in ("VCall", "ThisVCall"):
                a = 1
            nargs = min(int(a), 12) if a < 32 else 0
            args = self._pop(nargs) if nargs else []
            # 识别字符串参数中的命令/URL/路径类行为留给后续对象建模
            self.ret_val = 0
            self.last_was_call = True
            return None
        if mn.startswith("LateId") or mn.startswith("LateMem") or mn.startswith("LateNamed"):
            self.ret_val = 0
            self.last_was_call = True
            return None

        # 分支
        if mn == "Branch":
            if len(oper) >= 2:
                tgt = self.method_start + self._u16(oper)
                if tgt <= pos:
                    self._back_edges += 1
                    if self._back_edges > self.MAX_BACK_EDGES:
                        # 超过回边上限：跳出循环继续执行循环之后的语句，
                        # 而不是中止整个方法（否则 50 次反模拟空转循环会截断后续真实载荷）。
                        return None
                return tgt
            return None
        if mn in ("BranchF", "BranchT"):
            if len(oper) >= 2:
                cond = self._truthy(self._pop1())
                take = (not cond) if mn == "BranchF" else cond
                if take:
                    tgt = self.method_start + self._u16(oper)
                    if tgt <= pos:
                        self._back_edges += 1
                        if self._back_edges > self.MAX_BACK_EDGES:
                            return None
                    return tgt
            return None
        if mn in ("BranchFVar", "BranchTVar", "BranchFVarFree", "BranchTVarFree"):
            off = self._s16(oper) if len(oper) >= 2 else 0
            cond = self._truthy(self._val(off)) if off else self._truthy(self._pop1())
            take = ("F" in mn and not cond) or ("T" in mn and cond)
            if take and len(oper) >= 2:
                tgt = self.method_start + (self._u16(oper) if mn in ("BranchFVar", "BranchTVar") else 0)
                if tgt <= pos:
                    self._back_edges += 1
                    if self._back_edges > self.MAX_BACK_EDGES:
                        return None
                return tgt
            return None
        if mn.startswith("ExitProc") or mn in ("End", "Return", "Exit"):
            return -1
        if mn == "SelectCaseByte" or mn == "SelectCase":
            self._pop1()
            return None
        if mn.startswith("For") or mn.startswith("Next"):
            # 简化循环：不执行回边，避免恶意/良性大循环拖垮模拟
            self.last_was_call = was_call
            return None

        # 字符串/转换/算术
        if mn == "ConcatStr":
            b = self._pop1()
            a = self._pop1()
            self._push(self._text(a) + self._text(b))
            return None
        if mn == "ConcatVar":
            off = self._s16(oper) if len(oper) >= 2 else 0
            vals = self._pop(2)
            joined = self._text(vals[0]) + self._text(vals[1])
            if off:
                self._store_local(off, joined)
                self._push(_Ref(off))
            else:
                self._push(joined)
            self.ret_val = joined
            return None
        if mn in ("FnLenStr", "FnLenBStr", "FnLenVar", "FnLenBVar"):
            v = self._pop1()
            self._push(len(self._text(v)))
            return None
        if mn in ("CStr2Ansi", "CStr2Uni"):
            # 二元转换赋值：栈顶是目标局部变量地址（FLdRfVar 压入），其下是源值。
            # CStr2Ansi/CStr2Uni 把源串按 ANSI/Unicode 写入目标槽并弹出两者，
            # 不是“弹出一项再压回文本”；旧实现只弹目标地址并压回文本，导致
            # 源值残留在表达式栈上、Declare 实参重复/错位。
            dest = self._pop1() if self.stack else 0
            src = self._pop1() if self.stack else 0
            txt = self._text(src)
            if isinstance(dest, _Ref):
                self.str_locals.add(dest.off)
                self._store_local(dest.off, txt)
            return None
        if mn in ("CVarStr", "CStrVarTmp", "CStrVarVal",
                  "CStrI2", "CStrUI1", "CStrI4", "CStrR4", "CStrR8", "CStrCy",
                  "CVarRef", "CVarI2", "CVarCy", "CVarR8", "CVarUI1", "CVarDate",
                  "CVarI4", "CVarAd", "CastAd", "CastAdVar"):
            v = self._pop1() if self.stack else self.ret_val
            if "Str" in mn or "CStr" in mn:
                self._push(self._text(v))
            else:
                self._push(v)
            return None
        if mn.startswith("FFree") or mn in ("Erase", "EraseNoPop", "FreeStrNoPop",
                                            "FreeVarNoPop", "FreeAdNoPop", "PopFPR4",
                                            "PopFPR8", "PopAd", "PopAdLd4", "PopAdLdVar",
                                            "PopAdLdVar", "Tw"):
            return None
        if mn in ("CopyBytes", "CopyBytesZero", "Ary1StI2", "Ary1StI4", "Ary1StR4",
                  "Ary1StR8", "Ary1StCy", "Ary1StVar", "Ary1StStr", "Ary1StStrCopy",
                  "Ary1StAd", "Ary1StFPR4", "Ary1StFPR8", "Ary1StVarCopy",
                  "Ary1StVarAd", "Ary1StVarAdFunc", "Ary1StVarUnk", "Ary1StVarUnkFunc",
                  "Ary1StAdFunc"):
            self._pop(3)
            return None
        if mn.startswith("Ary1Ld") or mn.startswith("AryLd"):
            self._pop(2)
            self._push(0)
            return None
        if mn.startswith("Redim") or mn.startswith("Erase") or mn.startswith("AryLock") or mn.startswith("AryUnlock") or mn.startswith("AryDescTemp"):
            return None
        if mn.startswith("PopTmpLdAd"):
            # 弹出临时值并加载局部地址；保持栈平衡
            if self.stack:
                self.stack.pop()
            off = self._s16(oper) if len(oper) >= 2 else 0
            self._push(_Ref(off))
            return None
        if mn in ("NewIfNullPr", "NewIfNullAd", "NewIfNullRf", "New"):
            return None

        # 比较与算术：二元 pop2 push1；一元 pop1 push1
        binary_ops = self._binary_ops
        if mn in binary_ops:
            vals = self._pop(2)
            a, b = vals[0], vals[1]
            try:
                r = binary_ops[mn](a, b)
            except Exception:
                r = 0
            self._push(r)
            return None
        if mn.startswith(("And", "Or", "Xor", "Eq", "Ne", "Lt", "Le", "Gt", "Ge", "Add", "Sub", "Mul", "Div", "Mod", "IDv", "Pwr")):
            # 未知的带类型后缀变体：尽量按二元比较/算术处理
            vals = self._pop(2)
            a, b = vals[0], vals[1]
            if mn.startswith(("Eq",)):
                r = -1 if self._num(a) == self._num(b) else 0
            elif mn.startswith(("Ne",)):
                r = -1 if self._num(a) != self._num(b) else 0
            elif mn.startswith(("Lt",)):
                r = -1 if self._num(a) < self._num(b) else 0
            elif mn.startswith(("Le",)):
                r = -1 if self._num(a) <= self._num(b) else 0
            elif mn.startswith(("Gt",)):
                r = -1 if self._num(a) > self._num(b) else 0
            elif mn.startswith(("Ge",)):
                r = -1 if self._num(a) >= self._num(b) else 0
            elif mn.startswith(("Add",)):
                r = self._num(a) + self._num(b)
            elif mn.startswith(("Sub",)):
                r = self._num(a) - self._num(b)
            elif mn.startswith(("Mul",)):
                r = self._num(a) * self._num(b)
            elif mn.startswith(("Div",)) or mn.startswith(("IDv",)):
                nb = self._num(b)
                r = self._num(a) / nb if nb else 0
            elif mn.startswith(("Mod",)):
                nb = int(self._num(b)) if self._num(b) else 0
                r = int(self._num(a)) % nb if nb else 0
            elif mn.startswith(("And",)):
                r = int(self._num(a)) & int(self._num(b))
            elif mn.startswith(("Or",)):
                r = int(self._num(a)) | int(self._num(b))
            elif mn.startswith(("Xor",)):
                r = int(self._num(a)) ^ int(self._num(b))
            else:
                r = 0
            self._push(r)
            return None
        # 一元转换/运算
        if mn.startswith(("Not", "FnAbs", "CR", "CCy", "CBool", "CDate", "CSng", "CDbl", "CInt", "CLng",
                          "CStr", "CVar", "CI", "CUI", "CD", "UMi", "FnFix", "FnInt", "FnSgn")):
            v = self._pop1() if self.stack else 0
            if mn.startswith("Not"):
                self._push(~int(self._num(v)))
            elif mn.startswith("CBool"):
                self._push(-1 if self._truthy(v) else 0)
            elif mn.startswith(("CStr",)):
                self._push(self._text(v))
            elif mn.startswith(("CR", "CCy", "CSng", "CDbl", "CDate")):
                try:
                    self._push(float(self._num(v)))
                except Exception:
                    self._push(0.0)
            else:
                try:
                    self._push(int(self._num(v)))
                except Exception:
                    self._push(0)
            return None
        # 默认识别为无栈影响，避免未知指令破坏实参栈
        return None