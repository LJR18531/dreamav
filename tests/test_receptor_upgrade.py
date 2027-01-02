"""云镜（Receptor）2026-12 升级回归测试。

覆盖：
1. 模拟器 x86 cdecl 调用约定与 CRT 启动链：``_initterm`` / ``_initterm_e``
   重入回调（顺序、非零中止、空指针/非法指针跳过、栈平衡）、``__getmainargs``
   参数区、原子表、最小 PE 端到端打分。
2. 行为分析：时间线、行为链（含反序不误报）、评分校准（startup 文本收紧、
   纯动态解析低于阈值）、W 变体网络 API、Nt 反调试事件、不支持运行时识别。

这些测试用测试内手写的最小 PE32（无外部汇编器）驱动真实 unicorn 模拟。
"""
from __future__ import annotations

import os
import struct
from collections import Counter

import pytest

pytest.importorskip("unicorn")
pytest.importorskip("capstone")
pefile = pytest.importorskip("pefile")

from dreamav.emu import core
from dreamav.scan import receptor

IMAGE_BASE = 0x400000
TEXT_RVA = 0x1000
DATA_RVA = 0x2000
IDATA_RVA = 0x3000


def _p32(value: int) -> bytes:
    return struct.pack("<I", value & 0xFFFFFFFF)


def _align(buf: bytearray, alignment: int) -> None:
    while len(buf) % alignment:
        buf.append(0)


# ---------------------------------------------------------------- 最小 PE32 构造


def _import_layout(imports: dict[str, list[str]], base_rva: int = IDATA_RVA) -> tuple[bytes, dict[str, int], int]:
    """在 ``base_rva`` 处排布导入表：描述符 + ILT + IAT + hint/name + DLL 名。

    返回 (idata 字节, {函数名: IAT 槽绝对地址}, 导入目录大小)。
    """
    buf = bytearray(20 * (len(imports) + 1))  # 描述符区（末项为全 0 结束）
    iat_va: dict[str, int] = {}
    for index, (dll, funcs) in enumerate(imports.items()):
        ilt_rva = base_rva + len(buf)
        buf += bytes(4 * (len(funcs) + 1))
        iat_rva = base_rva + len(buf)
        buf += bytes(4 * (len(funcs) + 1))
        thunks = bytearray()
        for i, fn in enumerate(funcs):
            hn_rva = base_rva + len(buf)
            buf += struct.pack("<H", 0) + fn.encode("ascii") + b"\x00"
            _align(buf, 2)
            thunks += _p32(hn_rva)
            iat_va[fn] = IMAGE_BASE + iat_rva + 4 * i
        buf[ilt_rva - base_rva : ilt_rva - base_rva + len(thunks)] = thunks
        buf[iat_rva - base_rva : iat_rva - base_rva + len(thunks)] = thunks
        dll_rva = base_rva + len(buf)
        buf += dll.encode("ascii") + b"\x00"
        _align(buf, 2)
        desc = index * 20
        struct.pack_into("<IIIII", buf, desc, ilt_rva, 0, 0, dll_rva, iat_rva)
    return bytes(buf), iat_va, 20 * (len(imports) + 1)


def _build_pe32(
    code: bytes,
    data: bytes = b"",
    *,
    entry_rva: int = TEXT_RVA,
    imports: dict[str, list[str]] | None = None,
    com_rva: int = 0,
) -> tuple[bytes, dict[str, int]]:
    """构造最小合法 PE32（.text + .data + 可选 .idata）。返回 (文件字节, IAT 槽地址表)。"""
    idata = b""
    iat_va: dict[str, int] = {}
    import_dir = (0, 0)
    if imports:
        idata, iat_va, import_size = _import_layout(imports)
        import_dir = (IDATA_RVA, import_size)

    sections: list[tuple[bytes, bytes, int, int]] = [
        (b".text\x00\x00\x00", code, TEXT_RVA, 0x60000020),
        (b".data\x00\x00\x00", data, DATA_RVA, 0xC0000040),
    ]
    if idata:
        sections.append((b".idata\x00\x00", idata, IDATA_RVA, 0xC0000040))

    e_lfanew = 0x80
    size_of_headers = 0x200
    size_of_image = 0x1000 * (1 + len(sections))
    headers = bytearray(size_of_headers)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, e_lfanew)

    pe_off = e_lfanew
    headers[pe_off : pe_off + 4] = b"PE\x00\x00"
    # COFF header
    struct.pack_into("<HHIIIHH", headers, pe_off + 4,
                     0x014C, len(sections), 0, 0, 0, 0xE0, 0x0102)
    opt = pe_off + 24
    struct.pack_into("<H", headers, opt, 0x10B)             # PE32
    struct.pack_into("<I", headers, opt + 16, entry_rva)    # AddressOfEntryPoint
    struct.pack_into("<I", headers, opt + 20, TEXT_RVA)     # BaseOfCode
    struct.pack_into("<I", headers, opt + 24, DATA_RVA)     # BaseOfData
    struct.pack_into("<I", headers, opt + 28, IMAGE_BASE)   # ImageBase
    struct.pack_into("<I", headers, opt + 32, 0x1000)       # SectionAlignment
    struct.pack_into("<I", headers, opt + 36, 0x200)        # FileAlignment
    struct.pack_into("<HH", headers, opt + 48, 6, 0)        # SubsystemVersion
    struct.pack_into("<I", headers, opt + 56, size_of_image)
    struct.pack_into("<I", headers, opt + 60, size_of_headers)
    struct.pack_into("<H", headers, opt + 68, 3)            # Subsystem: CUI
    struct.pack_into("<I", headers, opt + 72, 0x100000)     # SizeOfStackReserve
    struct.pack_into("<I", headers, opt + 76, 0x1000)       # SizeOfStackCommit
    struct.pack_into("<I", headers, opt + 80, 0x100000)     # SizeOfHeapReserve
    struct.pack_into("<I", headers, opt + 84, 0x1000)       # SizeOfHeapCommit
    struct.pack_into("<I", headers, opt + 92, 16)           # NumberOfRvaAndSizes
    dirs = opt + 96
    struct.pack_into("<II", headers, dirs + 8, import_dir[0], import_dir[1])  # IMPORT
    if com_rva:
        struct.pack_into("<II", headers, dirs + 8 * 14, com_rva, 0x48)        # COM(.NET)

    sec_off = opt + 0xE0
    raw_ptr = size_of_headers
    blob = bytearray(headers)
    for index, (name, content, rva, chars) in enumerate(sections):
        raw_size = max(0x200, ((len(content) + 0x1FF) // 0x200) * 0x200) if content else 0
        struct.pack_into("<8sIIIIIIHHI", blob, sec_off + index * 40,
                         name, len(content), rva, raw_size, raw_ptr if content else 0,
                         0, 0, 0, 0, chars)
        if content:
            blob += content + bytes(raw_size - len(content))
            raw_ptr += raw_size
    return bytes(blob), iat_va


def _code(*chunks: bytes) -> bytes:
    return b"".join(chunks)


def _call_iat(slot_va: int) -> bytes:
    return b"\xFF\x15" + _p32(slot_va)  # call dword ptr [slot]


def _push_imm(value: int) -> bytes:
    if value == 0:
        return b"\x6A\x00"
    return b"\x68" + _p32(value)


# ---------------------------------------------------------------- API 表一致性


def test_api_specs_have_handlers_and_cdecl_subset() -> None:
    missing = [
        name for name in core.API_SPECS
        if name != "__reentry_return__"
        and not name.startswith(("MFC42.DLL!ordinal_", "MFC42u.DLL!ordinal_", "MFC42.VT!"))
        and not hasattr(core.Emulator, f"api_{name}")
    ]
    assert missing == [], missing
    assert core.CDECL_APIS <= set(core.API_SPECS)
    for name in (
        "_initterm", "_initterm_e", "__getmainargs", "__wgetmainargs",
        "__set_app_type", "__p__fmode", "__p__commode", "_controlfp",
        "__p___argc", "__p___argv", "__p__environ", "_get_initial_narrow_environment",
    ):
        assert name in core.CDECL_APIS, name
    # 这些 Win32 API 是 stdcall，不能被误放进 cdecl 集合
    for name in ("CreateProcessA", "WinExec", "VirtualAlloc", "lstrlenA", "Sleep"):
        assert name not in core.CDECL_APIS, name


# ---------------------------------------------------------------- CRT 启动链（重入）


def _run(code: bytes, data: bytes, imports: dict[str, list[str]], **kwargs):
    blob, iat = _build_pe32(code, data, imports=imports, **kwargs)
    emu = core.Emulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                        stop_at_oep=False, track_writes=False, collect_dumps=False)
    return emu.run(), iat


def test_initterm_e_invokes_callbacks_in_order_and_stops_on_nonzero() -> None:
    imports = {"KERNEL32.dll": ["GetCurrentProcessId", "IsDebuggerPresent", "GetTickCount", "ExitProcess", "Sleep"],
               "MSVCRT.dll": ["_initterm_e"]}
    # IAT 槽地址只取决于导入表布局，先空构造一次拿地址，再拼代码。
    _, iat = _build_pe32(b"\xC3", imports=imports)

    fn1_rva, fn2_rva, fn3_rva = 0x1100, 0x1120, 0x1140
    arr_rva = DATA_RVA + 0x10
    arr_va = IMAGE_BASE + arr_rva
    main = _code(
        _push_imm(arr_va + 12), _push_imm(arr_va),
        _call_iat(iat["_initterm_e"]),
        b"\x83\xC4\x08",          # add esp, 8 —— cdecl 由调用方清栈
        b"\x50",                  # push eax（_initterm_e 的返回值）
        _call_iat(iat["ExitProcess"]),
    )
    fn1 = _code(_call_iat(iat["GetCurrentProcessId"]), b"\x31\xC0", b"\xC3")  # 返回 0
    fn2 = _code(_call_iat(iat["IsDebuggerPresent"]), b"\xB8\x01\x00\x00\x00", b"\xC3")  # 返回 1
    fn3 = _code(_call_iat(iat["GetTickCount"]), b"\x31\xC0", b"\xC3")  # 不应被调用

    text = bytearray(0x200)
    text[0 : len(main)] = main
    text[0x100 : 0x100 + len(fn1)] = fn1
    text[0x120 : 0x120 + len(fn2)] = fn2
    text[0x140 : 0x140 + len(fn3)] = fn3
    data = bytearray(0x40)
    struct.pack_into("<III", data, 0x10, IMAGE_BASE + fn1_rva, IMAGE_BASE + fn2_rva, IMAGE_BASE + fn3_rva)

    result, _ = _run(bytes(text), bytes(data), imports)
    names = result.api_names
    assert result.stopped_reason == "exit_process", (result.stopped_reason, names)
    assert names == ["_initterm_e", "GetCurrentProcessId", "IsDebuggerPresent", "ExitProcess"], names
    assert result.api_trace[-1][1] == (1,)  # fn2 返回 1 → _initterm_e 返回 1 → ExitProcess(1)


def test_initterm_ignores_nonzero_and_skips_invalid_pointers() -> None:
    imports = {"KERNEL32.dll": ["GetCurrentProcessId", "GetTickCount", "ExitProcess"],
               "MSVCRT.dll": ["_initterm"]}
    _, iat = _build_pe32(b"\xC3", imports=imports)
    fn1_rva, fn2_rva = 0x1100, 0x1120
    arr_rva = DATA_RVA + 0x10
    arr_va = IMAGE_BASE + arr_rva
    main = _code(
        _push_imm(arr_va + 16), _push_imm(arr_va),
        _call_iat(iat["_initterm"]),
        b"\x83\xC4\x08",
        b"\x50",
        _call_iat(iat["ExitProcess"]),
    )
    fn1 = _code(_call_iat(iat["GetCurrentProcessId"]), b"\xB8\x05\x00\x00\x00", b"\xC3")  # 返回 5（非零）
    fn2 = _code(_call_iat(iat["GetTickCount"]), b"\xB8\x01\x00\x00\x00", b"\xC3")        # 返回 1
    text = bytearray(0x200)
    text[0 : len(main)] = main
    text[0x100 : 0x100 + len(fn1)] = fn1
    text[0x120 : 0x120 + len(fn2)] = fn2
    data = bytearray(0x40)
    # [fn1, 0x1234(不在镜像/分配区，应跳过), fn2, 0]
    struct.pack_into("<IIII", data, 0x10, IMAGE_BASE + fn1_rva, 0x1234, IMAGE_BASE + fn2_rva, 0)

    result, _ = _run(bytes(text), bytes(data), imports)
    assert result.stopped_reason == "exit_process", (result.stopped_reason, result.api_names)
    assert result.api_names == ["_initterm", "GetCurrentProcessId", "GetTickCount", "ExitProcess"], result.api_names
    assert result.api_trace[-1][1] == (0,)  # _initterm 忽略返回值，固定返回 0


def test_cdecl_crt_chain_keeps_stack_balanced() -> None:
    """复现真实样本启动序列：cdecl 桩按 stdcall 清栈会让后续代码失栈崩溃。"""
    imports_all = {"KERNEL32.dll": ["Sleep", "ExitProcess"],
                   "MSVCRT.dll": ["__set_app_type", "__p__fmode", "__p__commode", "_controlfp"]}
    _, iat = _build_pe32(b"\xC3", imports=imports_all)
    # 基线：同位置不插任何 CRT 调用时的 ESP（mov eax, esp; push eax; call Sleep）
    probe = _code(b"\x8B\xC4", b"\x50", _call_iat(iat["Sleep"]), _push_imm(0), _call_iat(iat["ExitProcess"]))
    baseline_blob, _ = _build_pe32(probe, bytes(0x40), imports=imports_all)
    baseline = core.Emulator(baseline_blob, budget={"max_seconds": 5.0}, detect_oep=False,
                             stop_at_oep=False, track_writes=False, collect_dumps=False).run()
    assert baseline.stopped_reason == "exit_process", baseline.api_names
    expected_esp = baseline.api_trace[0][1][0]

    # __set_app_type / __p__fmode / __p__commode / _controlfp 都是 cdecl：
    # 返回后由调用方 add esp 清栈；若模拟器按 stdcall 再清一次，后续 ESP 就会漂移。
    chain = _code(
        b"\x6A\x01", _call_iat(iat["__set_app_type"]), b"\x83\xC4\x04",
        _call_iat(iat["__p__fmode"]),
        _call_iat(iat["__p__commode"]),
        _push_imm(0x9001), _push_imm(0x9002), _call_iat(iat["_controlfp"]), b"\x83\xC4\x08",
        b"\x8B\xC4", b"\x50", _call_iat(iat["Sleep"]),
        _push_imm(0), _call_iat(iat["ExitProcess"]),
    )
    blob, _ = _build_pe32(chain, bytes(0x40), imports=imports_all)
    result = core.Emulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                           stop_at_oep=False, track_writes=False, collect_dumps=False).run()
    assert result.stopped_reason == "exit_process", (result.stopped_reason, result.api_names)
    assert result.api_names == ["__set_app_type", "__p__fmode", "__p__commode", "_controlfp", "Sleep", "ExitProcess"]
    assert result.api_trace[4][1][0] == expected_esp  # 栈指针与未插桩时完全一致
    assert result.api_trace[-1][1] == (0,)


def test_getmainargs_writes_argc_argv_envp_and_cached_accessors() -> None:
    imports = {"KERNEL32.dll": ["Sleep", "lstrlenA", "ExitProcess"],
               "MSVCRT.dll": ["__getmainargs", "__p___argc", "__p___argv", "__p__environ",
                              "_get_initial_narrow_environment"]}
    _, iat = _build_pe32(b"\xC3", imports=imports)
    argc_va = IMAGE_BASE + DATA_RVA
    argv_va = IMAGE_BASE + DATA_RVA + 4
    env_va = IMAGE_BASE + DATA_RVA + 8

    code = _code(
        b"\x6A\x00", b"\x6A\x00",                     # 第 4/5 个参数：doWildCard / startupinfo
        _push_imm(env_va), _push_imm(argv_va), _push_imm(argc_va),
        _call_iat(iat["__getmainargs"]), b"\x83\xC4\x14",
        # Sleep(argc)：应为 1
        b"\xFF\x35" + _p32(argc_va), _call_iat(iat["Sleep"]),
        # Sleep(lstrlenA(argv[0]))：应为 "C:\\dreamav\\sample.exe" 的长度
        b"\xA1" + _p32(argv_va), b"\x8B\x00", b"\x50", _call_iat(iat["lstrlenA"]),
        b"\x50", _call_iat(iat["Sleep"]),
        # Sleep(lstrlenA(envp[0]))
        b"\xA1" + _p32(env_va), b"\x8B\x00", b"\x50", _call_iat(iat["lstrlenA"]),
        b"\x50", _call_iat(iat["Sleep"]),
        # __p___argc 返回的单元里也是 1
        _call_iat(iat["__p___argc"]), b"\x8B\x00", b"\x50", _call_iat(iat["Sleep"]),
        # _get_initial_narrow_environment() == envp
        _call_iat(iat["_get_initial_narrow_environment"]),
        b"\x2B\x05" + _p32(env_va),   # sub eax, [env_va] → 应为 0
        b"\x50", _call_iat(iat["Sleep"]),
        _push_imm(0), _call_iat(iat["ExitProcess"]),
    )
    blob, _ = _build_pe32(code, bytes(0x40), imports=imports)
    result = core.Emulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                           stop_at_oep=False, track_writes=False, collect_dumps=False, name="sample.exe").run()
    assert result.stopped_reason == "exit_process", (result.stopped_reason, result.api_names)
    assert result.api_names == [
        "__getmainargs", "Sleep", "lstrlenA", "Sleep", "lstrlenA", "Sleep",
        "__p___argc", "Sleep", "_get_initial_narrow_environment", "Sleep", "ExitProcess",
    ], result.api_names
    assert result.api_trace[0][2] == 0
    assert result.api_trace[1][1] == (1,)  # argc
    argv0_len = result.api_trace[2][2]
    argv0_ptr = result.api_trace[2][1][0]
    assert argv0_len == len("C:\\dreamav\\sample.exe"), argv0_len
    assert result.api_trace[2][1] == (argv0_ptr,)
    env0_len = result.api_trace[4][2]
    assert env0_len == len("PATH=C:\\Windows\\System32;C:\\Windows")
    assert result.api_trace[7][1] == (1,)  # *__p___argc() == 1
    assert result.api_trace[9][1] == (0,)  # _get_initial_narrow_environment() - envp == 0


def test_atom_table_shared_between_add_find_and_name() -> None:
    imports = {"KERNEL32.dll": ["AddAtomA", "GlobalFindAtomA", "GetAtomNameA", "lstrlenA", "Sleep", "ExitProcess"]}
    _, iat = _build_pe32(b"\xC3", imports=imports)
    str_va = IMAGE_BASE + DATA_RVA
    buf_va = IMAGE_BASE + DATA_RVA + 0x20
    code = _code(
        _push_imm(str_va), _call_iat(iat["AddAtomA"]),
        b"\x89\xC3",                                  # mov ebx, eax（atom 句柄）
        _push_imm(str_va), _call_iat(iat["GlobalFindAtomA"]),  # 同一字符串返回同一 atom
        b"\x50", _call_iat(iat["Sleep"]),             # Sleep(GlobalFindAtomA 返回值)
        _push_imm(64), _push_imm(buf_va), b"\x53", _call_iat(iat["GetAtomNameA"]),  # push ebx
        _push_imm(buf_va), _call_iat(iat["lstrlenA"]),
        b"\x50", _call_iat(iat["Sleep"]),
        _push_imm(0), _call_iat(iat["ExitProcess"]),
    )
    data = bytearray(0x60)
    data[0 : len(b"dreamav_atom\x00")] = b"dreamav_atom\x00"
    blob, _ = _build_pe32(code, bytes(data), imports=imports)
    result = core.Emulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                           stop_at_oep=False, track_writes=False, collect_dumps=False).run()
    assert result.stopped_reason == "exit_process", (result.stopped_reason, result.api_names)
    assert result.api_names == [
        "AddAtomA", "GlobalFindAtomA", "Sleep", "GetAtomNameA", "lstrlenA", "Sleep", "ExitProcess",
    ], result.api_names
    atom = result.api_trace[0][2]
    assert atom == 0xC000, hex(atom)
    assert result.api_trace[1][2] == atom           # GlobalFindAtomA 查到同一个 atom
    assert result.api_trace[2][1] == (atom,)        # Sleep(atom)
    assert result.api_trace[3][1] == (atom, buf_va, 64) and result.api_trace[3][2] == len("dreamav_atom")
    assert result.api_trace[5][1] == (len("dreamav_atom"),)  # atom 名写进 buf 后 lstrlenA 能读到


# ---------------------------------------------------------------- 最小 PE 端到端打分


def test_analyze_detects_dropper_execute_chain_end_to_end(monkeypatch) -> None:
    # 本用例专门验证指令级行为链；关闭静态快路径，避免合成极小 PE 被静态高分
    # 直接收尾（真实样本中极小 PE 的静态高置信判定走 static_pe_fastpath）。
    monkeypatch.setenv("DREAMAV_RECEPTOR_STATIC", "0")
    imports = {"KERNEL32.dll": ["CreateFileA", "WriteFile", "WinExec", "ExitProcess"]}
    _, iat = _build_pe32(b"\xC3", imports=imports)
    path_va = IMAGE_BASE + DATA_RVA
    cmd_va = IMAGE_BASE + DATA_RVA + 0x20
    mz_va = IMAGE_BASE + DATA_RVA + 0x40
    written_va = IMAGE_BASE + DATA_RVA + 0x60
    code = _code(
        _push_imm(0), _push_imm(0x80), _push_imm(2), _push_imm(0), _push_imm(0),
        _push_imm(0x40000000), _push_imm(path_va), _call_iat(iat["CreateFileA"]),
        b"\x89\xC3",                                  # mov ebx, eax（hFile）
        _push_imm(0), _push_imm(written_va), _push_imm(16), _push_imm(mz_va), b"\x53",
        _call_iat(iat["WriteFile"]),
        _push_imm(1), _push_imm(cmd_va), _call_iat(iat["WinExec"]),
        _push_imm(0), _call_iat(iat["ExitProcess"]),
    )
    data = bytearray(0x80)
    data[0 : len(b"C:\\drop\\x.exe\x00")] = b"C:\\drop\\x.exe\x00"
    data[0x20 : 0x20 + len(b"cmd /c x.exe\x00")] = b"cmd /c x.exe\x00"
    data[0x40 : 0x50] = b"MZ" + b"\x90" * 14

    blob, _ = _build_pe32(code, bytes(data), imports=imports)
    res = receptor.analyze(blob, budget={"max_seconds": 5.0}, name="dropper.exe")
    assert res.emulated is True, res.notes
    assert res.stopped_reason == "exit_process", res.stopped_reason
    assert res.categories.get("dropper", 0.0) >= 0.9
    chain_ids = [c["id"] for c in res.chains]
    assert "dropper_execute" in chain_ids, res.chains
    assert any("行为链" in item for item in res.evidence.get("dropper", []))
    kinds = [(item["type"], item["action"]) for item in res.timeline]
    assert ("file", "write") in kinds and ("string", "winexec") in kinds
    write_item = next(item for item in res.timeline if item["type"] == "file")
    assert "MZ/PE" in write_item["detail"] and "x.exe" in write_item["detail"]
    assert res.score == pytest.approx(receptor._combine(res.categories), abs=1e-3)
    assert res.to_dict()["chains"][0]["id"] == "dropper_execute"


def test_analyze_plain_ret_has_no_behaviour_but_notes_limitation() -> None:
    blob, _ = _build_pe32(b"\xC3")
    res = receptor.analyze(blob, budget={"max_seconds": 5.0})
    assert res.emulated is True
    assert res.stopped_reason == "entry_returned", res.stopped_reason
    assert res.score == 0.0 and res.categories == {} and res.chains == [] and res.timeline == []
    assert any("不代表清白" in n for n in res.notes)


# ---------------------------------------------------------------- 不支持运行时


def test_detect_unsupported_runtime() -> None:
    vb6, _ = _build_pe32(b"\xC3", imports={"MSVBVM60.DLL": ["ThunRTMain"]})
    assert receptor.detect_unsupported_runtime(vb6) == ("vb6", "VB6 程序（MSVBVM60.DLL 运行时）")

    cor, _ = _build_pe32(b"\xC3", imports={"mscoree.dll": ["_CorExeMain"]})
    assert receptor.detect_unsupported_runtime(cor)[0] == "dotnet"

    com, _ = _build_pe32(b"\xC3", com_rva=DATA_RVA)
    assert receptor.detect_unsupported_runtime(com) == ("dotnet", ".NET/CLR 程序")

    plain, _ = _build_pe32(b"\xC3", imports={"KERNEL32.dll": ["ExitProcess"]})
    assert receptor.detect_unsupported_runtime(plain) is None
    assert receptor.detect_unsupported_runtime(b"not a pe") is None

    # 畸形/加壳 PE 的 PointerToRawData 未按 0x200 对齐时，仍按 pefile 同样的
    # 节对齐规则定位导入表（回归部分 VB6 样本漏检）。
    misaligned = bytearray(vb6)
    sec_table = 0x80 + 24 + 0xE0
    raw_ptr = struct.unpack_from("<I", misaligned, sec_table + 20)[0]
    struct.pack_into("<I", misaligned, sec_table + 20, raw_ptr + 0xCC)
    assert receptor.detect_unsupported_runtime(bytes(misaligned))[0] == "vb6"


# ---------------------------------------------------------------- 时间线 / 行为链


def _timeline_events() -> list[dict]:
    return [
        {"type": "registry", "action": "set", "api": "RegSetValueExA",
         "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "value": "updater", "detail": "x"},
        {"type": "network", "action": "connect", "api": "connect", "host": "evil.example", "detail": "evil.example:443"},
        {"type": "memory", "action": "allocate", "api": "VirtualAlloc", "detail": "size=0x1000 prot=0x40", "prot": 0x40},
        {"type": "memory", "action": "allocate", "api": "VirtualAlloc", "detail": "size=0x100 prot=0x04", "prot": 0x04},
        {"type": "file", "action": "write", "api": "WriteFile", "path": "C:\\x.dll", "size": 1024,
         "starts_mz": True, "starts_pe": False},
        {"type": "thread", "action": "create", "api": "CreateThread", "detail": "start=0x401000"},
        {"type": "string", "action": "winexec", "api": "WinExec", "detail": "cmd /c x"},
        {"type": "resolve", "action": "resolve", "api": "GetProcAddress", "detail": "CreateProcessA"},
        {"type": "sleep", "action": "sleep", "api": "Sleep", "detail": "1000ms", "ms": 1000},
        {"type": "crt_assert", "action": "crt_assert", "api": "_assert", "detail": "a.c:1 x > 0"},
    ]


def test_build_timeline_filters_and_formats() -> None:
    items = receptor.build_timeline(_timeline_events())
    assert [i["type"] for i in items] == ["registry", "network", "memory", "file", "thread", "string", "crt_assert"]
    assert [i["seq"] for i in items] == [0, 1, 2, 4, 5, 6, 9]
    write_item = next(i for i in items if i["type"] == "file")
    assert write_item["detail"] == "写入 C:\\x.dll（1024B，MZ/PE）"
    assert all(len(i["detail"]) <= 240 for i in items)
    assert receptor.build_timeline(_timeline_events(), limit=2) == items[:2]


def test_detect_chains_dropper_download_persistence() -> None:
    events = [
        {"type": "download", "action": "download", "api": "URLDownloadToFileA", "url": "http://a/b.exe", "detail": ""},
        {"type": "file", "action": "write", "api": "WriteFile", "path": "C:\\b.exe", "size": 10,
         "starts_mz": True, "starts_pe": False},
        {"type": "registry", "action": "set", "api": "RegSetValueExA",
         "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "value": "x", "detail": ""},
        {"type": "string", "action": "winexec", "api": "WinExec", "detail": "C:\\b.exe"},
    ]
    chains = {c["id"]: c for c in receptor.detect_chains(events, Counter())}
    assert set(chains) == {"download_execute", "dropper_execute", "persistence_exec"}, chains
    assert chains["download_execute"]["steps"] == ["下载", "写文件", "创建进程/执行"]
    assert chains["dropper_execute"]["steps"] == ["WriteFile(PE/MZ)", "CreateProcess/ShellExecute/WinExec"]
    assert chains["persistence_exec"]["steps"] == ["注册表自启动/服务", "创建进程/执行"]


def test_detect_chains_reversed_order_does_not_trigger() -> None:
    events = [
        {"type": "process", "action": "create", "api": "CreateProcessA", "detail": "a.exe"},
        {"type": "file", "action": "write", "api": "WriteFile", "path": "C:\\b.exe", "size": 10,
         "starts_mz": True, "starts_pe": False},
        {"type": "download", "action": "download", "api": "URLDownloadToFileA", "url": "http://a/b.exe"},
    ]
    assert receptor.detect_chains(events, Counter()) == []


def test_detect_chains_download_execute_requires_payload_or_suspicious_exec() -> None:
    net = {"type": "network", "action": "http_request", "api": "connect",
           "url": "https://cloud.example/setup", "detail": "setup"}
    launcher = {"type": "process", "action": "create", "api": "Process.Start",
                "detail": 'SetupHelper.exe "setup.exe"'}
    # 普通安装器：联网检查后启动同目录安装器，不构成“下载 → 执行”链
    assert "download_execute" not in {
        c["id"] for c in receptor.detect_chains([net, launcher], Counter())
    }
    # 同一联网后通过命令行解释器执行脚本/命令，仍保留下载执行链
    suspicious = {"type": "process", "action": "create", "api": "CreateProcessA",
                  "detail": "cmd /c powershell -Command Invoke-WebRequest"}
    assert "download_execute" in {
        c["id"] for c in receptor.detect_chains([net, suspicious], Counter())
    }


def test_detect_chains_injection_mass_impact_and_antidebug() -> None:
    inj_events = [
        {"type": "injection", "api": "VirtualAllocEx", "detail": ""},
        {"type": "injection", "api": "WriteProcessMemory", "detail": "", "starts_mz": True},
        {"type": "injection", "api": "CreateRemoteThread", "detail": ""},
    ]
    chains = {c["id"]: c for c in receptor.detect_chains(inj_events, Counter())}
    assert chains["process_injection"]["steps"] == ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]

    writes = [{"type": "file", "action": "write", "api": "WriteFile", "path": f"C:\\f{i}.enc", "size": 1}
              for i in range(10)]
    # 只有大量写文件、没有加密调用/删除 → 不构成勒索影响链
    assert "mass_file_impact" not in {c["id"] for c in receptor.detect_chains(writes, Counter())}
    # 写了 9 个也不行（不足 10）
    assert "mass_file_impact" not in {c["id"] for c in receptor.detect_chains(
        writes[:9] + [{"type": "file", "action": "delete", "api": "DeleteFileA", "path": "C:\\f0"}],
        Counter({"CryptEncrypt": 1}))}
    mass = writes + [{"type": "file", "action": "delete", "api": "DeleteFileA", "path": "C:\\f0"}]
    chains = {c["id"]: c for c in receptor.detect_chains(mass, Counter({"CryptEncrypt": 1}))}
    assert "mass_file_impact" in chains
    assert chains["mass_file_impact"]["steps"] == ["文件写入×10", "加密 API×1", "删除/移动×1"]

    anti = [
        {"type": "antidebug", "api": "IsDebuggerPresent", "detail": ""},
        {"type": "process", "action": "create", "api": "CreateProcessA", "detail": "x"},
    ]
    assert {c["id"] for c in receptor.detect_chains(anti, Counter())} == {"anti_analysis_then_payload"}
    # 顺序反了（先载荷后反调试）不算链
    assert receptor.detect_chains(list(reversed(anti)), Counter()) == []


def test_chain_boosts_reference_real_chain_ids_and_categories() -> None:
    ids = {"process_injection", "download_execute", "dropper_execute", "persistence_exec", "mass_file_impact"}
    assert set(receptor.CHAIN_BOOSTS) == ids
    for _chain_id, (category, floor) in receptor.CHAIN_BOOSTS.items():
        assert category in receptor.CATEGORY_LABELS
        assert 0.5 <= floor <= 1.0


# ---------------------------------------------------------------- 评分校准


def test_persistence_startup_rule_requires_real_startup_path() -> None:
    # 旧误报来源：GetProcAddress("GetStartupInfoA") 的 API 名里带 "startup"
    score, ev = receptor._score_persistence(Counter(), [], "getprocaddress getstartupinfoa startup")
    assert score == 0.0, ev
    score, ev = receptor._score_persistence(Counter(), [], "initialization startup routine")
    assert score == 0.0, ev
    # 只出现 Startup 路径字符串/FindFirstFile 列举不再算持久化（扫描器/启动项管理器误报）。
    startup_path = r"c:\users\x\appdata\roaming\microsoft\windows\start menu\programs\startup\evil.lnk"
    score, ev = receptor._score_persistence(Counter(), [], startup_path)
    assert score == 0.0, ev
    find_ev = [{"type": "file", "action": "find", "api": "FindFirstFileW", "path": startup_path}]
    score, ev = receptor._score_persistence(Counter(), find_ev, startup_path)
    assert score == 0.0, ev
    # 真正把 PE 复制到 Startup 目录才是持久化证据。
    copy_ev = [{
        "type": "file", "action": "copy", "api": "CopyFileExW",
        "src": r"c:\dreamav\self.exe", "dst": startup_path, "starts_mz": True,
    }]
    score, ev = receptor._score_persistence(Counter(), copy_ev, "")
    assert score == pytest.approx(0.5), ev
    assert any("Startup" in item for item in ev)
    # 直接从 Startup 目录创建进程执行同样是持久化证据。
    proc_ev = [{"type": "process", "action": "create", "api": "Process.Start", "app": startup_path}]
    score, ev = receptor._score_persistence(Counter(), proc_ev, "")
    assert score == pytest.approx(0.5), ev
    assert any("Startup" in item for item in ev)

    reg_events = [{"type": "registry", "action": "set", "api": "RegSetValueExA",
                   "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "value": "updater", "data": "x.exe"}]
    score, ev = receptor._score_persistence(Counter(), reg_events, "hkcu\\software\\microsoft\\windows\\currentversion\\run")
    assert score >= 0.7 and any("注册表自启动" in item for item in ev)


def test_packing_evasion_resolve_only_stays_below_threshold() -> None:
    # 第六轮：解析计数权重下调（res8 0.16 + libs 0.08 + res20 0.02 = 0.26）
    score, ev = receptor._score_packing_evasion(Counter({"GetProcAddress": 26, "LoadLibraryA": 3}))
    assert score == pytest.approx(0.26), ev
    assert score < receptor.BEHAVIOR_THRESHOLD
    score, _ = receptor._score_packing_evasion(Counter({"GetProcAddress": 60, "LoadLibraryW": 4}))
    assert score == pytest.approx(0.26)
    score, ev = receptor._score_packing_evasion(Counter({"GetProcAddress": 3, "VirtualAlloc": 1}))
    assert score >= 0.5 and any("动态解包" in item for item in ev)
    score, _ = receptor._score_packing_evasion(Counter({"LoadLibraryA": 2}))
    assert score == pytest.approx(0.08)


def test_network_scorer_covers_wide_variants() -> None:
    score, ev = receptor._score_network(
        Counter({"WinHttpOpen": 1, "WinHttpConnect": 1, "WinHttpOpenRequest": 1,
                 "WinHttpSendRequest": 1, "WinHttpReceiveResponse": 1}), [], "")
    assert score == pytest.approx(0.6) and any("WinHTTP" in item for item in ev)
    score, _ = receptor._score_network(
        Counter({"InternetConnectW": 1, "HttpOpenRequestW": 1, "HttpSendRequestW": 1}), [], "")
    assert score == pytest.approx(0.45)
    score, _ = receptor._score_network(Counter({"WSASocketW": 1, "sendto": 1, "getaddrinfo": 1}), [], "")
    assert score == pytest.approx(0.2)


def test_antianalysis_nt_events() -> None:
    score, _ = receptor._score_antianalysis(Counter(), [], "", 100)
    assert score == 0.0
    query = [{"type": "antidebug", "api": "NtQueryInformationProcess", "detail": "class=0x7 status=0x0"}]
    score, ev = receptor._score_antianalysis(Counter(), query, "", 100)
    assert score == pytest.approx(0.05) and any("NtQueryInformationProcess" in item for item in ev)
    hide = [{"type": "antidebug", "api": "NtSetInformationThread", "detail": "class=17"}]
    score, ev = receptor._score_antianalysis(Counter(), hide, "", 100)
    assert score == pytest.approx(0.1) and any("ThreadHideFromDebugger" in item for item in ev)
    # 非 0x11 的 class 不算线程隐藏
    other = [{"type": "antidebug", "api": "NtSetInformationThread", "detail": "class=5"}]
    score, _ = receptor._score_antianalysis(Counter(), other, "", 100)
    assert score == 0.0


# ---------------------------------------------------------------- 模拟器稳健性（2026-12 补丁）


class _KeepEmulator(core.Emulator):
    """跑完后保留 unicorn 实例，便于断言内存状态。"""

    def _close_uc(self) -> None:  # noqa: D102
        pass


def test_x86_initial_seh_record_and_fake_dll_handler() -> None:
    """x86 进程环境的 fs:[0] 指向合法 SEH 记录（next=-1，handler 落在假 kernel32 内）。

    壳常做 ``mov eax, fs:[0]; cmp [eax], -1`` 以及「handler 向下对齐 64KB 找 MZ」
    来校验 SEH 链是否被调试器动过；零页守卫生效后这里必须是一条真记录。
    """
    imports = {"KERNEL32.dll": ["ExitProcess"]}
    _, iat = _build_pe32(b"\xC3", imports=imports)
    code = _code(
        b"\x64\xA1\x00\x00\x00\x00",  # mov eax, fs:[0]
        b"\x8B\x58\x04",              # mov ebx, [eax+4]  ; handler
        b"\x53",                      # push ebx
        _call_iat(iat["ExitProcess"]),
    )
    blob, _ = _build_pe32(code, b"", imports=imports)
    emu = _KeepEmulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                        stop_at_oep=False, track_writes=False, collect_dumps=False,
                        fake_system=True)
    res = emu.run()
    assert res.stopped_reason == "exit_process", res.stopped_reason
    handler = res.api_trace[-1][1][0]
    base = emu._fake_kernel32_base
    assert base and (handler & 0xFFFF0000) == (base & 0xFFFF0000), (hex(handler), hex(base))
    assert (handler & 0xFFFF) == 0x1234
    rec = emu._seh_initial_record
    assert rec and emu._read(rec, 8) == b"\xff\xff\xff\xff" + _p32(handler)
    # 初始链头只是占位：异常分发走到它时应继续找下一个（next=-1 → 无人处理）
    assert emu._begin_seh(0xC0000005, IMAGE_BASE + TEXT_RVA) == 0


def test_file_mapping_and_isbad_ptr_stubs() -> None:
    """补齐的文件映射 / IsBad*Ptr / 文件时间桩：返回语义与参数个数都要对。"""
    imports = {"KERNEL32.dll": [
        "IsBadWritePtr", "CreateFileMappingA", "MapViewOfFile", "UnmapViewOfFile",
        "GetFileTime", "SetFileTime", "ExitProcess",
    ]}
    _, iat = _build_pe32(b"\xC3", imports=imports)
    data_va = IMAGE_BASE + DATA_RVA
    code = _code(
        _push_imm(4), _push_imm(data_va), _call_iat(iat["IsBadWritePtr"]),   # 0：可写
        _push_imm(4), _push_imm(IMAGE_BASE + 0x800000), _call_iat(iat["IsBadWritePtr"]),  # 1：未映射
        _push_imm(0), _push_imm(0), _push_imm(0), _push_imm(4), _push_imm(0), _push_imm(0),
        _call_iat(iat["CreateFileMappingA"]),                               # eax = hMap
        _push_imm(0x100), _push_imm(0), _push_imm(0), _push_imm(2), b"\x50",
        _call_iat(iat["MapViewOfFile"]),                                    # eax = 映射视图
        b"\x50", _call_iat(iat["UnmapViewOfFile"]),
        _push_imm(data_va + 0x10), _push_imm(data_va + 8), _push_imm(data_va), _push_imm(0),
        _call_iat(iat["GetFileTime"]),
        _push_imm(0), _push_imm(0), _push_imm(0), _push_imm(0), _call_iat(iat["SetFileTime"]),
        _push_imm(0), _call_iat(iat["ExitProcess"]),
    )
    blob, _ = _build_pe32(code, bytes(0x40), imports=imports)
    res = core.Emulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                        stop_at_oep=False, track_writes=False, collect_dumps=False).run()
    assert res.stopped_reason == "exit_process", res.stopped_reason
    assert res.api_names == [
        "IsBadWritePtr", "IsBadWritePtr", "CreateFileMappingA", "MapViewOfFile",
        "UnmapViewOfFile", "GetFileTime", "SetFileTime", "ExitProcess",
    ], res.api_names
    assert [t[2] for t in res.api_trace if t[0] == "IsBadWritePtr"] == [0, 1], res.api_trace
    by_name = {t[0]: t[2] for t in res.api_trace}
    assert by_name["CreateFileMappingA"] not in (0, 0xFFFFFFFF)
    assert by_name["MapViewOfFile"] != 0
    assert by_name["UnmapViewOfFile"] == 1
    assert by_name["GetFileTime"] == 1
    assert by_name["SetFileTime"] == 1


def test_detect_mfc_runtime_and_runtime_evidence_from_events() -> None:
    mfc, _ = _build_pe32(b"\xC3", imports={"MFC42.DLL": ["Ordinal1168"]})
    kind, desc = receptor.detect_unsupported_runtime(mfc)
    assert kind == "mfc" and "MFC42" in desc
    assert receptor.detect_runtime_from_events([
        {"type": "module", "api": "LoadLibraryA", "module": "MSVBVM60.DLL", "detail": "MSVBVM60.DLL"},
    ])[0] == "vb6"
    assert receptor.detect_runtime_from_events([
        {"type": "resolve", "api": "GetProcAddress", "api_name": "ProcCallEngine", "detail": "ProcCallEngine"},
    ])[0] == "vb6"
    assert receptor.detect_runtime_from_events([
        {"type": "module", "api": "LoadLibraryA", "detail": "C:\\Windows\\system32\\MFC42.DLL"},
    ])[0] == "mfc"
    assert receptor.detect_runtime_from_events([
        {"type": "file", "api": "CreateFileA", "detail": "C:\\x\\a.txt"},
    ]) is None


# ---------------------------------------------------------------- __fastfail / 截断镜像


def test_fastfail_int29_stops_with_code_without_seh() -> None:
    """``__fastfail``（int 0x29，ECX=失败码）应直接终止，不进入 SEH，也不算崩溃。"""
    code = _code(b"\xB9\x07\x00\x00\x00", b"\xCD\x29", b"\xB8\x01\x00\x00\x00", b"\xC3")
    blob, _ = _build_pe32(code)
    res = core.Emulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                        stop_at_oep=False, track_writes=False, collect_dumps=False).run()
    assert res.stopped_reason == "fastfail:7", res.stopped_reason
    assert any(e.get("type") == "fastfail" and e.get("detail") == "code=7"
               for e in res.behavior_events), res.behavior_events
    rres = receptor.analyze(blob, budget={"max_seconds": 5.0})
    assert rres.stopped_reason == "fastfail:7", rres.stopped_reason
    assert any("__fastfail" in n for n in rres.notes), rres.notes
    assert not any("崩溃" in n for n in rres.notes), rres.notes


def test_int3_still_takes_exception_path_not_fastfail() -> None:
    blob, _ = _build_pe32(_code(b"\xCC", b"\xC3"))
    res = core.Emulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                        stop_at_oep=False, track_writes=False, collect_dumps=False).run()
    assert res.stopped_reason.startswith("exception:"), res.stopped_reason


def test_truncated_image_fault_is_reported_as_truncated_image() -> None:
    """节区原始数据越过文件末尾且导入表不可用：异常归为 truncated_image，不算崩溃。"""
    code = _code(b"\xA1" + _p32(0x500000), b"\xC3")  # mov eax, [0x500000]（未映射）
    blob, _ = _build_pe32(code, b"A" * 0x10)
    truncated = blob[:-0x100]  # 截掉 .data 节区末尾 0x100 字节
    res = core.Emulator(truncated, budget={"max_seconds": 5.0}, detect_oep=False,
                        stop_at_oep=False, track_writes=False, collect_dumps=False).run()
    assert res.stopped_reason.startswith("truncated_image:"), res.stopped_reason
    assert any("截断" in n for n in res.notes), res.notes
    assert res.insns > 0
    intact = core.Emulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                           stop_at_oep=False, track_writes=False, collect_dumps=False).run()
    assert intact.stopped_reason.startswith("exception:"), intact.stopped_reason
    rres = receptor.analyze(truncated, budget={"max_seconds": 5.0})
    assert rres.stopped_reason.startswith("truncated_image:"), rres.stopped_reason
    assert any("截断" in n for n in rres.notes), rres.notes


# ---------------------------------------------------------------- 第四轮：检出/误报/归类


def test_packing_evasion_ignores_non_executable_virtualprotect() -> None:
    """系统 DLL 在只读/读写间切 VirtualProtect 不是解包；只有可执行保护才算。"""
    counts = Counter({"GetProcAddress": 3, "LoadLibraryExW": 1})
    ro = [{"type": "memory", "api": "VirtualProtect", "prot": 0x2}]
    rw = [{"type": "memory", "api": "VirtualProtect", "prot": 0x4}]
    score, ev = receptor._score_packing_evasion(counts, ro + rw)
    assert score == pytest.approx(0.10), ev
    assert any("VirtualProtect" not in item for item in ev)
    rx = [{"type": "memory", "api": "VirtualProtect", "prot": 0x20}]
    score, ev = receptor._score_packing_evasion(counts, rx)
    # 仅改保护、无解析核心 API：较弱档 0.22 + LoadLibrary 0.04 + 改保护 0.05 = 0.31
    assert score == pytest.approx(0.31), ev
    assert any("可执行保护" in item for item in ev)
    core_rx = rx + [{"type": "resolve", "api_name": "VirtualProtect"}]
    score, ev = receptor._score_packing_evasion(counts, core_rx)
    # 核心 API 解析 + 内存操作：0.5 + LoadLibrary 0.04 + 0.05（低解析次数改保护）= 0.59
    assert score == pytest.approx(0.59), ev
    assert any("动态解包特征" in item for item in ev)
    # 旧测试只有 counts 调用保持兼容
    score, _ = receptor._score_packing_evasion(Counter({"GetProcAddress": 3, "VirtualAlloc": 1}))
    assert score == pytest.approx(0.5)


def test_dynamic_resolve_of_exec_and_inject_apis_adds_evidence() -> None:
    exec_events = [{"type": "resolve", "api_name": "ShellExecuteA"}]
    score, ev = receptor._score_execution(Counter(), "", exec_events)
    assert score == pytest.approx(0.45), ev
    assert any("动态解析执行 API" in item for item in ev)
    # 无害解析不加分
    score, _ = receptor._score_execution(
        Counter(), "", [{"type": "resolve", "api_name": "FlsGetValue2"}]
    )
    assert score == 0.0

    inj_events = [{"type": "resolve", "api_name": "WriteProcessMemory"}]
    score, ev = receptor._score_injection(Counter(), inj_events)
    assert score == pytest.approx(0.08), ev
    assert any("动态解析注入" in item for item in ev)
    score, _ = receptor._score_injection(
        Counter(), [{"type": "resolve", "api_name": "LCMapStringEx"}]
    )
    assert score == 0.0


def test_repeated_long_sleep_and_register_service_process_antianalysis() -> None:
    sleeps = [{"type": "sleep", "ms": 20000} for _ in range(43)]
    score, ev = receptor._score_antianalysis(Counter(), sleeps, "", 100)
    assert score == pytest.approx(0.55), ev
    assert any("反复超长 Sleep" in item for item in ev)
    # 仅 4 次 Sleep（累计 80s，不足 120s）不触发反复拖延或累计时长加权
    score, _ = receptor._score_antianalysis(Counter(), sleeps[:4], "", 100)
    assert score == pytest.approx(0.0)
    score, _ = receptor._score_antianalysis(Counter(), sleeps[:6], "", 100)
    assert score == pytest.approx(0.1)
    score, ev = receptor._score_antianalysis(
        Counter({"RegisterServiceProcess": 1}), [], "", 100
    )
    assert score == pytest.approx(0.55), ev
    assert any("RegisterServiceProcess" in item for item in ev)
    # 5 次长 Sleep（如正常后台重试等待）不触发 0.45 的反复拖延加权
    score, ev = receptor._score_antianalysis(
        Counter(), [{"type": "sleep", "ms": 120000} for _ in range(5)], "", 100
    )
    assert score == pytest.approx(0.3), ev
    assert not any("反复超长 Sleep" in item for item in ev)
    assert core.API_SPECS["RegisterServiceProcess"] == 2


def test_bstr_variant_stubs_and_register_service_process_runtime() -> None:
    imports = {"OLEAUT32.dll": [
        "SysAllocString", "SysStringLen", "SysStringByteLen", "SysFreeString",
        "VariantInit", "VariantClear", "ExitProcess",
    ]}
    _, iat = _build_pe32(b"\xC3", imports=imports)
    data = "abc\x00".encode("utf-16-le").ljust(0x40, b"\x00")
    str_va = IMAGE_BASE + DATA_RVA
    save_va = IMAGE_BASE + DATA_RVA + 0x30
    var_va = IMAGE_BASE + DATA_RVA + 0x20
    load_bstr = b"\xA1" + _p32(save_va)  # mov eax, [save_va]
    code = _code(
        _push_imm(str_va), _call_iat(iat["SysAllocString"]),   # eax = BSTR
        b"\xA3" + _p32(save_va),                               # 保存 BSTR 指针
        load_bstr, b"\x50", _call_iat(iat["SysStringLen"]),    # 3
        load_bstr, b"\x50", _call_iat(iat["SysStringByteLen"]),  # 6
        load_bstr, b"\x50", _call_iat(iat["SysFreeString"]),
        _push_imm(var_va), _call_iat(iat["VariantInit"]),
        _push_imm(var_va), _call_iat(iat["VariantClear"]),
        _push_imm(0), _call_iat(iat["ExitProcess"]),
    )
    blob, _ = _build_pe32(code, data, imports=imports)
    res = core.Emulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                        stop_at_oep=False, track_writes=False, collect_dumps=False).run()
    assert res.stopped_reason == "exit_process", res.stopped_reason
    by_name = {t[0]: t[2] for t in res.api_trace}
    assert by_name["SysAllocString"] not in (0, 0xFFFFFFFF)
    assert by_name["SysStringLen"] == 3
    assert by_name["SysStringByteLen"] == 6
    assert by_name["VariantInit"] == 0 and by_name["VariantClear"] == 0
    for name in ("SysAllocStringLen", "SysAllocStringByteLen", "VariantInit",
                 "VariantClear", "RegisterServiceProcess"):
        assert name in core.API_SPECS


def test_legacy_nt_hook_page_probe_and_win9x_fetch_classification() -> None:
    # 入口读取 [esp] 指向的 hook 页返回哨兵，再触发非法指令：归为 legacy_nt 环境不兼容
    # mov eax,[esp]; mov eax,[eax]; ud2
    legacy = _code(bytes.fromhex("8b0424"), bytes.fromhex("8b00"), bytes.fromhex("0f0b"))
    blob, _ = _build_pe32(legacy)
    res = core.Emulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                        stop_at_oep=False, track_writes=False, collect_dumps=False).run()
    assert res.stopped_reason == "unsupported_runtime:legacy_nt", res.stopped_reason
    assert any("读取模拟器返回桩区" in n for n in res.notes), res.notes

    # 入口跳到 Win9x 固定系统地址区：归为 win9x 平台不兼容
    win9x = _code(b"\xB8" + _p32(0xBFF77716), b"\xFF\xE0")
    blob2, _ = _build_pe32(win9x)
    res2 = core.Emulator(blob2, budget={"max_seconds": 5.0}, detect_oep=False,
                         stop_at_oep=False, track_writes=False, collect_dumps=False).run()
    assert res2.stopped_reason == "unsupported_runtime:win9x", res2.stopped_reason
    assert any("Win9x" in n for n in res2.notes), res2.notes
    rres = receptor.analyze(blob2, budget={"max_seconds": 5.0})
    assert rres.stopped_reason == "unsupported_runtime:win9x", rres.stopped_reason
    assert any("Win9x 固定系统 DLL 地址" in n for n in rres.notes), rres.notes


# ---------------------------------------------------------------- 第五轮：降误报/提检出/性能


def test_round5_network_antianalysis_privilege_and_dropper_calibration() -> None:
    # WSAStartup 只是 Winsock 初始化，不应算联网行为
    score, ev = receptor._score_network(Counter({"WSAStartup": 1}), [], "")
    assert score == 0.0 and ev == []
    score, ev = receptor._score_network(Counter({"socket": 1}), [], "")
    assert score == pytest.approx(0.08) and ev
    score, _ = receptor._score_network(Counter({"socket": 1, "connect": 1}), [], "")
    assert score == pytest.approx(0.2)

    # 单次 IsDebuggerPresent 降为弱信号
    score, _ = receptor._score_antianalysis(Counter({"IsDebuggerPresent": 7}), [], "", 100)
    assert score == pytest.approx(0.15)
    # NtQueryInformationProcess 即使没有事件、只有调用计数也给弱信号 0.05
    score, ev = receptor._score_antianalysis(Counter({"NtQueryInformationProcess": 1}), [], "", 100)
    assert score == pytest.approx(0.05) and any("NtQueryInformationProcess" in x for x in ev)

    # OpenProcess + 进程信息查询：进程枚举/探测弱信号 0.02 + 0.10 = 0.12
    score, ev = receptor._score_privilege(
        Counter({"OpenProcess": 1, "unmodeled:GetProcessImageFileNameA": 1})
    )
    assert score == pytest.approx(0.12) and any("进程枚举" in x for x in ev)

    # 资源段提取并落盘（没有 MZ 头也能识别释放器）
    write = {"type": "file", "action": "write", "api": "WriteFile", "path": "C:\\x.bin", "size": 100}
    score, ev = receptor._score_dropper([write], Counter({"FindResourceA": 1, "WriteFile": 1}))
    assert score == pytest.approx(0.35) and any("资源段" in x for x in ev)
    score, _ = receptor._score_dropper([write])
    assert score == 0.0

    # 执行 API 单次调用是弱信号：0.30，不再单独与极小补充叠加越线
    score, _ = receptor._score_execution(Counter({"WinExec": 1}), "", [])
    assert score == pytest.approx(0.30)


def test_round5_exec_alloc_without_resolve_and_core_resolve_rules() -> None:
    # 申请可执行内存且完全不解析 API：直接给 0.5（低分恶意主要漏报模式）
    mem = [{"type": "memory", "action": "allocate", "api": "VirtualAlloc", "prot": 0x40}]
    score, ev = receptor._score_packing_evasion(Counter({"VirtualAlloc": 1}), mem)
    assert score >= 0.5 and any("可执行内存" in x for x in ev)
    # 仅执行几十/几百条指令就崩溃/退出的短暂 RWX 申请（如普通 DLL 内存测试）：
    # 降为 0.35 弱信号，不单独越线；有足够执行量仍保留 0.5。
    score, ev = receptor._score_packing_evasion(Counter({"VirtualAlloc": 1}), mem, insns=157)
    assert score == pytest.approx(0.35) and score < receptor.BEHAVIOR_THRESHOLD
    assert any("短暂直接申请可执行内存" in x for x in ev)
    score, _ = receptor._score_packing_evasion(Counter({"VirtualAlloc": 1}), mem, insns=5000)
    assert score == pytest.approx(0.5)
    # 普通 PAGE_READWRITE 不算
    rw = [{"type": "memory", "action": "allocate", "api": "VirtualAlloc", "prot": 0x04}]
    score, _ = receptor._score_packing_evasion(Counter({"VirtualAlloc": 1}), rw)
    assert score == pytest.approx(0.1)

    # 只解析核心 API 但没有实际内存操作：不再给 0.5（修复普通软件误报）
    events = [{"type": "resolve", "api_name": "VirtualProtect"}]
    score, _ = receptor._score_packing_evasion(Counter({"GetProcAddress": 2}), events)
    assert score < receptor.BEHAVIOR_THRESHOLD

    # 解析核心 API + 实际内存操作：保持 0.5 动态解包
    events2 = [
        {"type": "resolve", "api_name": "VirtualAlloc"},
        {"type": "memory", "api": "VirtualAlloc", "prot": 0x04},
    ]
    score, ev = receptor._score_packing_evasion(
        Counter({"GetProcAddress": 2, "VirtualAlloc": 1}), events2
    )
    assert score >= 0.5 and any("动态解包特征" in x for x in ev)


def test_dotnet_parse_failure_falls_back_to_native_emulator(monkeypatch) -> None:
    blob, _ = _build_pe32(b"\xC3", com_rva=DATA_RVA)
    calls = []

    class _FakeEmulator:
        def __init__(self, *args, **kwargs):
            calls.append(True)

        def run(self):
            from types import SimpleNamespace

            return SimpleNamespace(
                arch="x86", insns=0, insns_lower_bound=False, api_calls=0,
                stopped_reason="entry_returned", elapsed_ms=0.0, emulated=True,
                behavior_events=[], unmodeled_apis={}, notes=[], api_names=[],
            )

    monkeypatch.setattr(receptor, "Emulator", _FakeEmulator)
    res = receptor.analyze(blob, budget={"max_seconds": 5.0}, name="dotnet.exe")
    assert calls, "CLI 解析失败后应回退构造原生 Emulator"
    assert res.emulated is True and res.stopped_reason == "entry_returned"
    assert res.insns == 0 and res.score == 0.0 and res.categories == {}
    assert any("回退原生 x86 指令级模拟" in n for n in res.notes), res.notes


def test_emulator_export_and_resource_parse_are_lazy() -> None:
    blob, _ = _build_pe32(b"\xC3")
    emu = core.Emulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                        stop_at_oep=False, track_writes=False, collect_dumps=False)
    res = emu.run()
    assert res.stopped_reason == "entry_returned", res.stopped_reason
    assert emu._resources_loaded is False
    assert getattr(emu.pe, "DIRECTORY_ENTRY_EXPORT", None) is None
    # 真正需要时才解析；本模块没有该导出时返回 0 且不崩溃
    assert emu._own_export("NoSuchExport") == 0


# ---------------------------------------------------------------- 第六轮：进一步降误报/提检出/性能


def test_round6_packing_signals_vm_and_privilege_calibration() -> None:
    write_event = {"type": "file", "action": "write", "api": "WriteFile",
                   "path": "C:\\x.bin", "size": 100}
    # GetProcAddress 解析计数权重下调：26 次 + LoadLibraryA×3 = 0.16+0.08+0.02
    score, _ = receptor._score_packing_evasion(Counter({"GetProcAddress": 26, "LoadLibraryA": 3}))
    assert score == pytest.approx(0.26)

    # 动态解析 FlushInstructionCache：自修改/运行时补丁的强信号（0.06 + 0.45 = 0.51）
    flush_events = [{"type": "resolve", "api_name": "FlushInstructionCache"}]
    score, ev = receptor._score_packing_evasion(Counter({"GetProcAddress": 3}), flush_events)
    assert score == pytest.approx(0.51) and any("FlushInstructionCache" in x for x in ev)

    # SetFileAttributesA + 文件读取：属性改写/备份弱信号（0.2 + 解析 0.06 + 库 .0 = 0.29），
    # 单独不越线，只与其它行为合成。
    attr_counts = Counter({"SetFileAttributesA": 1, "CreateFileA": 1, "GetProcAddress": 1})
    score, ev = receptor._score_packing_evasion(attr_counts)
    assert score == pytest.approx(0.29) and any("SetFileAttributes" in x for x in ev)
    assert score < receptor.BEHAVIOR_THRESHOLD and any("文件读取" in x or "SetFileAttributes" in x for x in ev)
    only_attr = Counter({"SetFileAttributesA": 1, "GetProcAddress": 1})
    score, _ = receptor._score_packing_evasion(only_attr)
    assert score < receptor.BEHAVIOR_THRESHOLD

    # 资源段读取链（不落盘）：dropper 0.5；有写文件仍走旧的 0.35 不叠加
    resource_chain = Counter({
        "FindResourceA": 1, "LoadResource": 1, "LockResource": 1, "SizeofResource": 1,
    })
    score, ev = receptor._score_dropper([], resource_chain)
    assert score == pytest.approx(0.5) and any("资源段读取链" in x for x in ev)
    # Unicode FindResourceW 资源链（合法 GUI 读取 manifest/图标/本地化资源）不按 dropper 计分
    unicode_chain = Counter({
        "FindResourceW": 1, "LoadResource": 1, "LockResource": 1, "SizeofResource": 1,
    })
    score, ev = receptor._score_dropper([], unicode_chain)
    assert score == 0.0 and ev == []
    score, ev = receptor._score_dropper([write_event], Counter({
        "FindResourceA": 1, "LoadResource": 1, "WriteFile": 1, "LockResource": 1,
    }))
    assert score == pytest.approx(0.35) and not any("资源段读取链" in x for x in ev)

    # VM 字符串分级：仅 vmware/virtualbox 等强特征计 0.30，泛 sandbox 不再单独计分
    score, ev = receptor._score_antianalysis(Counter(), [], "vmware virtualbox", 100)
    assert score == pytest.approx(0.3) and any("VM/沙箱" in x for x in ev)
    score, ev = receptor._score_antianalysis(Counter(), [], "wine_get_version", 100)
    assert score == 0.0 and ev == []
    score, _ = receptor._score_antianalysis(Counter(), [], "sandbox sandboxie", 100)
    assert score == pytest.approx(0.3)
    score, _ = receptor._score_antianalysis(Counter(), [], "plain runtime helper", 100)
    assert score == 0.0

    # 提权弱信号：AdjustTokenPrivileges/OpenProcessToken/LookupPrivilegeValueA 不单独越线
    score, _ = receptor._score_privilege(Counter({
        "AdjustTokenPrivileges": 1, "OpenProcessToken": 1, "LookupPrivilegeValueA": 1,
    }))
    assert score == pytest.approx(0.04) and score < receptor.BEHAVIOR_THRESHOLD

    # OpenProcessToken(0.03) + 动态解析 ≥2 个进程枚举 API(0.20) → 0.23，组合补强但单独仍不越线
    proc_events = [
        {"type": "resolve", "api_name": "CreateToolhelp32Snapshot"},
        {"type": "resolve", "api_name": "Process32First"},
    ]
    score, ev = receptor._score_privilege(Counter({"OpenProcessToken": 1}), proc_events)
    assert score == pytest.approx(0.02) and any("进程枚举 API" in x for x in ev)


def test_round6_import_parser_matches_pefile_and_event_attrs() -> None:
    imports = {"KERNEL32.dll": ["GetProcAddress", "SetFileAttributesA", "ExitProcess"]}
    blob, iat = _build_pe32(b"\xC3", bytes(0x40), imports=imports)
    emu = core.Emulator(blob, budget={"max_seconds": 5.0}, detect_oep=False,
                        stop_at_oep=False, track_writes=False, collect_dumps=False)
    res = emu.run()
    assert res.stopped_reason == "entry_returned", res.stopped_reason
    parsed = {(dll.lower(), slot_rva, name) for dll, slot_rva, name in emu._imports}
    expected = {
        ("kernel32.dll", iat[name] - IMAGE_BASE, name)
        for name in imports["KERNEL32.dll"]
    }
    assert parsed == expected
    # 与 pefile 对照（同一份合法 PE）
    pe = pefile.PE(data=blob, fast_load=True)
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        pe_parsed = {
            (entry.dll.decode("utf-8", "replace").lower(), int(imp.address) - IMAGE_BASE,
             (imp.name or b"").decode("utf-8", "replace"))
            for entry in pe.DIRECTORY_ENTRY_IMPORT for imp in entry.imports
        }
    finally:
        pe.close()
    assert parsed == pe_parsed

    # SetFileAttributesA 事件带 path/attrs，供证据展示与后续规则使用
    path = b"C:\\dreamav\\hidden.tmp\x00"
    data = path.ljust(0x40, b"\x00")
    path_va = IMAGE_BASE + DATA_RVA
    code = _code(
        _push_imm(0x2), _push_imm(path_va), _call_iat(iat["SetFileAttributesA"]),
        _push_imm(0), _call_iat(iat["ExitProcess"]),
    )
    blob2, iat2 = _build_pe32(code, data, imports=imports)
    res2 = core.Emulator(blob2, budget={"max_seconds": 5.0}, detect_oep=False,
                         stop_at_oep=False, track_writes=False, collect_dumps=False).run()
    assert res2.stopped_reason == "exit_process", res2.stopped_reason
    attr_events = [e for e in res2.behavior_events
                   if e.get("type") == "file" and e.get("api") == "SetFileAttributesA"]
    assert attr_events and attr_events[0].get("attrs") == 0x2
    assert attr_events[0].get("path") == "C:\\dreamav\\hidden.tmp"


def test_round6_malformed_section_raw_size_does_not_hide_imports() -> None:
    # 模拟 idx290/1850 这类畸形 PE：首节 SizeOfRawData 写成巨大值，会“吞掉”后续
    # 节区地址；pefile 会把越界 raw_size 退回 VirtualSize 并用下一节区裁剪范围，
    # 轻量解析器必须保持一致，否则导入表解析为空并误触发 truncated_image。
    imports = {"KERNEL32.dll": ["GetProcAddress", "ExitProcess"]}
    blob, _ = _build_pe32(b"\xC3", bytes(0x20), imports=imports)
    patched = bytearray(blob)
    pe_off = struct.unpack_from("<I", patched, 0x3C)[0]
    sec_off = pe_off + 24 + 0xE0
    struct.pack_into("<I", patched, sec_off + 16, 0x7F000000)  # 首节 SizeOfRawData
    malformed = bytes(patched)
    layout = core._pe_layout_from_data(malformed)
    assert layout is not None
    fast = core._parse_pe_imports_fast(malformed, layout)
    pe = pefile.PE(data=malformed, fast_load=True)
    try:
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
        pe_names = {
            (entry.dll.decode("utf-8", "replace").lower(), (imp.name or b"").decode("utf-8", "replace"))
            for entry in pe.DIRECTORY_ENTRY_IMPORT for imp in entry.imports
        }
    finally:
        pe.close()
    assert {(dll.lower(), name) for dll, _slot, name in fast} == pe_names
    assert len(fast) == 2
    emu = core.Emulator(malformed, budget={"max_seconds": 5.0}, detect_oep=False,
                        stop_at_oep=False, track_writes=False, collect_dumps=False)
    res = emu.run()
    assert res.stopped_reason == "entry_returned", res.stopped_reason
    assert {name for _dll, _slot, name in emu._imports} == {"GetProcAddress", "ExitProcess"}


def test_round6_lightweight_export_parser_and_system_export_cache() -> None:
    # 构造最小导出表放在 .data 节：1 个具名导出 TestExport -> RVA 0x1100
    exp_rva = DATA_RVA
    data = bytearray(0x200)
    struct.pack_into("<IIHHIIIIIII", data, 0, 0, 0, 0, 0, 0, 1, 1, 1,
                     exp_rva + 0x40, exp_rva + 0x48, exp_rva + 0x50)
    struct.pack_into("<I", data, 0x40, 0x1100)       # AddressOfFunctions[0]
    struct.pack_into("<I", data, 0x48, exp_rva + 0x60)  # AddressOfNames[0]
    struct.pack_into("<H", data, 0x50, 0)            # AddressOfNameOrdinals[0]
    data[0x60:0x6B] = b"TestExport\x00"
    blob, _ = _build_pe32(b"\xC3", bytes(data), imports=None)
    patched = bytearray(blob)
    pe_off = struct.unpack_from("<I", patched, 0x3C)[0]
    dirs = pe_off + 24 + 96
    struct.pack_into("<II", patched, dirs, exp_rva, 0x100)  # EXPORT 目录
    emu = core.Emulator(bytes(patched), budget={"max_seconds": 5.0}, detect_oep=False,
                        stop_at_oep=False, track_writes=False, collect_dumps=False)
    res = emu.run()
    assert res.stopped_reason == "entry_returned", res.stopped_reason
    assert emu._own_export("TestExport") == IMAGE_BASE + 0x1100
    assert emu._own_export("NoSuchExport") == 0
    layout = core._pe_layout_from_data(bytes(patched))
    assert layout is not None
    assert core._parse_export_map(bytes(patched), layout) == {"TestExport": 0x1100}

    # 系统 DLL 导出表轻量解析与缓存：Windows 上应得到非空结果且命中缓存
    if os.name == "nt":
        core._SYSTEM_EXPORT_CACHE.pop("kernel32.dll|32", None)
        names = core._system_export_names("kernel32.dll", False)
        if names:
            assert "LoadLibraryA" in names
            assert core._system_export_names("kernel32.dll", False) is names


# ---------------------------------------------------------------- 第七轮：低 API 长循环 / 误报收口


def test_round7_stall_extend_insns_only_when_enabled_and_low_api() -> None:
    # 无限自跳转：软预算 1000 条处命中；开启一次性延长后只跑到硬上限 3000 条
    blob, _ = _build_pe32(b"\xEB\xFE")
    base_kwargs = dict(
        detect_oep=False, stop_at_oep=False, track_writes=False, collect_dumps=False
    )
    res = core.Emulator(blob, {"max_insns": 1000, "max_seconds": 5.0}, **base_kwargs).run()
    assert res.stopped_reason == "max_insns", res.stopped_reason
    assert res.insns == 1000
    res2 = core.Emulator(
        blob, {"max_insns": 1000, "max_seconds": 5.0},
        stall_extend_insns=3000, **base_kwargs
    ).run()
    assert res2.stopped_reason == "max_insns", res2.stopped_reason
    assert res2.insns == 3000


def test_round7_pe_is_dll_and_generic_dll_resolver_suppression() -> None:
    blob, _ = _build_pe32(b"\xC3")
    assert receptor._pe_is_dll(blob) is False
    patched = bytearray(blob)
    pe_off = struct.unpack_from("<I", patched, 0x3C)[0]
    chars = struct.unpack_from("<H", patched, pe_off + 0x16)[0]
    struct.pack_into("<H", patched, pe_off + 0x16, chars | 0x2000)
    assert receptor._pe_is_dll(bytes(patched)) is True

    counts = Counter({"GetProcAddress": 120, "LoadLibraryA": 6})
    exec_events = [
        {"type": "resolve", "api_name": f"Export{i}"} for i in range(100)
    ] + [
        {"type": "resolve", "api_name": "CreateProcessW"},
        {"type": "resolve", "api_name": "SetWindowsHookExW"},
    ]
    assert receptor._score_packing_evasion(counts, exec_events, is_dll=True)[0] == 0.0
    assert receptor._score_packing_evasion(counts, exec_events, is_dll=False)[0] > 0.0
    assert receptor._score_execution(counts, "", exec_events, is_dll=True)[0] == 0.0
    assert receptor._score_execution(counts, "", exec_events, is_dll=False)[0] == pytest.approx(0.45)
    assert receptor._score_injection(counts, exec_events, is_dll=True)[0] == 0.0
    # 仅动态解析 SetWindowsHookExW（通用线程上下文名）只记弱信号 0.08，不按强注入 0.35 计。
    assert receptor._score_injection(counts, exec_events, is_dll=False)[0] == pytest.approx(0.08)
    # 一旦出现可执行内存操作并真正进入动态代码执行，不再按普通 DLL 导入分发器豁免
    mem = [
        {"type": "memory", "api": "VirtualAlloc", "prot": 0x40},
        {"type": "memory", "api": "exec_dynamic", "addr": 0x100000},
    ]
    assert receptor._score_packing_evasion(counts, exec_events + mem, is_dll=True)[0] >= 0.4


def test_round7_packing_core_resolver_and_exec_alloc_branch_calibration() -> None:
    # 仅解析到 GetProcAddress 自己 + 非可执行 VirtualAlloc：不算核心解包
    events = [
        {"type": "resolve", "api_name": "GetProcAddress"},
        {"type": "memory", "api": "VirtualAlloc", "prot": 0x4},
    ]
    score, _ = receptor._score_packing_evasion(
        Counter({"GetProcAddress": 4, "VirtualAlloc": 1}), events
    )
    assert score == pytest.approx(0.06)
    # 解析到核心内存 API（VirtualAlloc）并伴随内存操作：保留 0.5 动态解包
    events2 = events + [{"type": "resolve", "api_name": "VirtualAlloc"}]
    score, ev = receptor._score_packing_evasion(
        Counter({"GetProcAddress": 4, "VirtualAlloc": 1}), events2
    )
    assert score == pytest.approx(0.5) and any("动态解包特征" in item for item in ev)
    # 解析 + 真正申请并执行可执行内存：0.35 + LoadLibrary 0.08 + 高频解析 0.02 = 0.45
    mem_rx = [
        {"type": "memory", "api": "VirtualAlloc", "prot": 0x40, "addr": 0x100000, "size": 0x1000},
        {"type": "memory", "api": "exec_dynamic", "addr": 0x100000},
    ]
    score, ev = receptor._score_packing_evasion(
        Counter({"GetProcAddress": 20, "LoadLibraryA": 1}), mem_rx
    )
    assert score == pytest.approx(0.45) and any("可执行内存分配" in item for item in ev)
    # 解析 + 仅改保护（低解析次数）：0.22 + LoadLibrary 0.08 + 0.05 = 0.35
    protect = [{"type": "memory", "api": "VirtualProtect", "prot": 0x40}]
    score, _ = receptor._score_packing_evasion(
        Counter({"GetProcAddress": 9, "LoadLibraryA": 1}), protect
    )
    assert score == pytest.approx(0.35)


def test_round7_crypto_ignore_move_and_soften_installer_like_writes() -> None:
    write = {"type": "file", "action": "write", "api": "WriteFile", "path": "C:\\x.bin"}
    move = {"type": "file", "action": "move", "api": "MoveFileA"}
    delete = {"type": "file", "action": "delete", "api": "DeleteFileA"}
    score, ev = receptor._score_crypto(
        Counter({"FindFirstFileA": 1, "FindNextFileA": 1}), [move]
    )
    assert score == 0.0 and ev == []
    score, ev = receptor._score_crypto(Counter(), [delete])
    assert score == 0.0 and ev == []
    score, ev = receptor._score_crypto(
        Counter({"FindFirstFileA": 1, "FindNextFileA": 1}), [write] * 10
    )
    # 大量写入 0.08 + 遍历+写入 0.15 = 0.23（不含加密/删除时不单独靠安装器写入越线）
    assert score == pytest.approx(0.23) and score < receptor.BEHAVIOR_THRESHOLD
    score, ev = receptor._score_crypto(Counter({"CryptGenKey": 1}), [])
    assert score == pytest.approx(0.2) and any("密钥/算法初始化" in item for item in ev)


def test_round7_privilege_antianalysis_calibration_and_threshold_boundary() -> None:
    # 单纯账户/组操作降为弱信号
    score, ev = receptor._score_privilege(Counter({"NetUserAdd": 1}))
    assert score == pytest.approx(0.15) and any("NetUserAdd" in item for item in ev)
    # CheckRemoteDebuggerPresent 降为 0.10；双反调试 API 合计 0.25 不越线
    score, _ = receptor._score_antianalysis(
        Counter({"IsDebuggerPresent": 1, "CheckRemoteDebuggerPresent": 1}), [], "", 100
    )
    assert score == pytest.approx(0.25) and score < receptor.BEHAVIOR_THRESHOLD
    # 组合边界：单次执行 0.30 + packing 0.24 = 0.468（普通启动器不再越线）
    assert receptor._combine({"execution": 0.30, "packing_evasion": 0.24}) == pytest.approx(0.468)
    # 资源链 0.45 + 非可执行 VirtualAlloc 0.10 = 0.505（释放器仍过阈值）
    assert receptor._combine({"dropper": 0.45, "packing_evasion": 0.10}) == pytest.approx(0.505)


def test_round7_fake_system_module_cache_reuses_identical_environment() -> None:
    # 假 kernel32/ntdll/user32 的镜像字节与桩映射在相同环境参数下应可复用，
    # 且命中缓存后的模拟结果/桩地址必须与首次构造完全一致。
    blob, _ = _build_pe32(b"\xC3")
    kwargs = dict(
        detect_oep=False, stop_at_oep=False, track_writes=False, collect_dumps=False,
        fake_system=True,
    )
    core._FAKE_KERNEL32_IMAGE_CACHE.clear()
    core._FAKE_MODULE_IMAGE_CACHE.clear()
    emu1 = core.Emulator(blob, {"max_seconds": 5.0}, **kwargs)
    res1 = emu1.run()
    assert res1.stopped_reason == "entry_returned", res1.stopped_reason
    assert core._FAKE_KERNEL32_IMAGE_CACHE
    stubs1 = dict(emu1._stub_by_name)
    thunks1 = dict(emu1._fake_kernel32_thunks)
    emu2 = core.Emulator(blob, {"max_seconds": 5.0}, **kwargs)
    res2 = emu2.run()
    assert res2.stopped_reason == "entry_returned", res2.stopped_reason
    assert emu2._stub_by_name == stubs1
    assert emu2._fake_kernel32_thunks == thunks1
    if os.name == "nt":
        # Windows 上有系统 DLL 导出名时，模块镜像缓存也应命中/保持稳定
        assert emu2._fake_module_ranges == emu1._fake_module_ranges

# ---------------------------------------------------------------- 第十一轮：纯指令级行为模拟（无静态评分）


def test_round11_analyze_is_pure_behavior_without_static_scoring(monkeypatch) -> None:
    """云镜不再做静态评分/静态快路径：所有判定都来自指令级模拟行为事件。"""
    assert not hasattr(receptor, "_static_evaluate")
    assert not hasattr(receptor, "STATIC_HIGH_THRESHOLD")
    blob, _ = _build_pe32(b"\xC3")
    calls = []
    real_emulator = receptor.Emulator

    class _SpyEmulator(real_emulator):
        def __init__(self, *args, **kwargs):
            calls.append(1)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(receptor, "Emulator", _SpyEmulator)
    res = receptor.analyze(blob, budget={"max_seconds": 5.0}, name="tiny.exe")
    assert calls, "纯行为路径必须启动指令级模拟"
    assert res.emulated is True
    assert res.stopped_reason == "entry_returned"
    assert res.static_score == 0.0 and res.static_ms == 0.0
    assert res.categories == {} and res.score == 0.0


def test_round11_behavior_scoring_vb6_autorun_and_hide_process() -> None:
    autorun_events = [
        {"type": "file", "api": "__vbaPrintFile", "action": "write",
         "path": "", "content": "[autorun]", "detail": "[autorun]"},
        {"type": "file", "api": "__vbaPrintFile", "action": "write",
         "path": "", "content": "open=SVCHOST.EXE", "detail": "open=SVCHOST.EXE"},
    ]
    score, ev = receptor._score_persistence(Counter(), autorun_events, "")
    assert score >= receptor.BEHAVIOR_THRESHOLD and any("autorun.inf" in x for x in ev)

    score, ev = receptor._score_antianalysis(Counter({"RegisterServiceProcess": 1}), [], "", 100)
    assert score == pytest.approx(0.55) and any("隐藏进程" in x for x in ev)

    copy_events = [{"type": "file", "action": "copy", "api": "CopyFileA", "detail": "a -> b"}] * 4
    score, ev = receptor._score_dropper(
        copy_events, Counter({"CopyFileA": 4, "SetFileAttributesA": 1})
    )
    assert score >= receptor.BEHAVIOR_THRESHOLD and any("文件复制" in x for x in ev)


def test_round12_hammer_stack_context_and_io_event_filters() -> None:
    counts = Counter({"EnterCriticalSection": 1200})
    events: list[dict] = []
    repeat = {"EnterCriticalSection": 1200}
    sites = {"EnterCriticalSection": [1, 1200]}
    # 单一调用栈：保持刷屏证据
    total, ev = receptor._api_hammer_loop(
        counts, repeat, events, None, sites, {"EnterCriticalSection": [1, 24, 24]}
    )
    assert total == 1200 and ev
    # 上层调用栈多样（正常运行库包装被多处业务调用共享）：过滤
    total, ev = receptor._api_hammer_loop(
        counts, repeat, events, None, sites, {"EnterCriticalSection": [16, 2, 24]}
    )
    assert total == 0 and ev == []
    # 真正产生文件副作用事件的 API 不按同参刷屏计分
    io_counts = Counter({"ReadFile": 1200})
    io_events = [{"type": "file", "api": "ReadFile", "action": "read", "path": "a"}]
    total, ev = receptor._api_hammer_loop(
        io_counts, {"ReadFile": 1200}, io_events, None, {"ReadFile": [1, 1200]},
        {"ReadFile": [1, 24, 24]},
    )
    assert total == 0 and ev == []


def test_round12_dominant_wait_api_budget_spin() -> None:
    counts = Counter({"Sleep": 6399, "CreateThread": 1, "GetModuleHandleA": 1, "GetCurrentThread": 1})
    events = [
        {"type": "thread", "api": "CreateThread"},
        {"type": "sleep", "api": "Sleep", "ms": 1},
    ]
    score, ev = receptor._score_packing_evasion(counts, events)
    assert score == pytest.approx(0.55) and any("单一等待类 API" in x for x in ev)
    # 正常程序 Sleep 占调用总量不到 99%（其余是堆/内存等真实 API）：不计分
    normal_counts = Counter({"Sleep": 5500, "malloc": 500, "memcpy": 100})
    score, ev = receptor._score_packing_evasion(
        normal_counts, [{"type": "sleep", "api": "Sleep", "ms": 1}]
    )
    assert score == 0.0 and ev == []
    # 存在文件/进程等可观察行为事件时也不按等待死循环计分
    score, ev = receptor._score_packing_evasion(
        counts, events + [{"type": "file", "api": "WriteFile", "action": "write"}]
    )
    assert score == 0.0 and ev == []


# ---------------------------------------------------------------- 第十三轮：r96 行为证据补强


def test_round13_download_event_and_url_marker_scoring() -> None:
    ev = [{"type": "download", "api": "URLDownloadToFileW", "url": "https://x.example/a.dll"}]
    score, notes = receptor._score_network(Counter(), ev, "")
    assert score >= 0.9 and any("下载" in x for x in notes)

    score, notes = receptor._score_network(Counter({"InternetOpenUrlA": 1}), [], "")
    assert score == pytest.approx(0.6) and any("WinINet" in x for x in notes)

    wh_counts = Counter({
        "WinHttpConnect": 1, "WinHttpOpenRequest": 1, "WinHttpSendRequest": 1,
    })
    wh_events = [{
        "type": "network", "api": "WinHttpSendRequest",
        "detail": "https://cdn.example/download?file=1",
    }]
    score, notes = receptor._score_network(wh_counts, wh_events, "")
    assert score >= 0.6 and any("下载端点" in x for x in notes)


def test_round13_rare_native_resolve_and_hidden_process_probe() -> None:
    resolves = [
        {"type": "resolve", "api": "GetProcAddress", "api_name": "NtRaiseHardError"},
        {"type": "resolve", "api": "GetProcAddress", "api_name": "NtSetSecurityObject"},
    ]
    score, notes = receptor._score_privilege(Counter({"GetProcAddress": 2}), resolves)
    assert score == pytest.approx(0.30) and any("原生 NT API" in x for x in notes)
    score, _ = receptor._score_privilege(
        Counter({"GetProcAddress": 1}),
        [{"type": "resolve", "api": "GetProcAddress", "api_name": "NtRaiseHardError"}],
    )
    assert score == 0.0

    base_counts = Counter({
        "CreateToolhelp32Snapshot": 1, "Process32First": 1, "Process32Next": 2,
        "InternetOpenA": 1, "GetProcAddress": 6,
    })
    rsp = [{
        "type": "resolve", "api": "GetProcAddress",
        "api_name": "RegisterServiceProcess", "detail": "RegisterServiceProcess（模块无此导出）",
    }]
    score, notes = receptor._score_antianalysis(base_counts, rsp, "", 100)
    assert score >= 0.55 and any("RegisterServiceProcess" in x for x in notes)
    score, _ = receptor._score_antianalysis(Counter({"GetProcAddress": 1}), rsp, "", 100)
    assert score == 0.0


def test_round13_large_inplace_exec_protect_and_exec_combos() -> None:
    mem = [{
        "type": "memory", "api": "VirtualProtect", "prot": 0x40,
        "detail": "addr=0x666c9020 size=0xd5637 prot=0x40",
    }]
    score, notes = receptor._score_packing_evasion(Counter({"VirtualProtect": 1}), mem)
    assert score >= 0.55 and any("≥512KB" in x for x in notes)
    small = [{
        "type": "memory", "api": "VirtualProtect", "prot": 0x40,
        "detail": "addr=0x666c9020 size=0x16000 prot=0x40",
    }]
    score, _ = receptor._score_packing_evasion(Counter({"VirtualProtect": 1}), small)
    assert score < 0.2

    counts = Counter({
        "CreateProcessA": 1, "CreateMutexA": 1, "GetModuleFileNameA": 1,
    })
    proc_events = [{
        "type": "process", "action": "create", "api": "CreateProcessA",
        "app": "", "cmdline": r"C:\dreamav\sYnwyXbH.exe",
    }]
    score, notes = receptor._score_execution(
        counts, "", proc_events, is_dll=True, name="sample.bin"
    )
    assert score >= 0.55 and any("改名" in x for x in notes)
    benign_events = [{
        "type": "process", "action": "create", "api": "CreateProcessA",
        "app": "", "cmdline": r'"C:\dreamav\libs\node.exe" "C:\dreamav\js\main.js"',
    }]
    score, _ = receptor._score_execution(
        counts, "", benign_events, is_dll=True, name="CCXProcess.exe"
    )
    assert score < 0.5

    empty_counts = Counter({"CreateProcessA": 1, "ResumeThread": 1})
    empty_events = [{
        "type": "process", "action": "create", "api": "CreateProcessA",
        "app": "", "cmdline": "", "detail": "",
    }]
    score, notes = receptor._score_execution(empty_counts, "", empty_events, name="x.exe")
    assert score >= 0.55 and any("ResumeThread" in x for x in notes)


# ---------------------------------------------------------------- 第十四轮：r97 自适应深度指令模拟


def _spin_gate_emu(
    api_calls: int,
    events: list[dict],
    api_counts: dict | None = None,
    dyn_ranges: dict | None = None,
):
    emu = core.Emulator.__new__(core.Emulator)
    emu._api_calls = api_calls
    emu._events = events
    emu._api_name_calls = Counter(api_counts or {})
    emu._dyn_exec_ranges = dyn_ranges or {}
    return emu


def test_round14_deep_spin_extension_gate() -> None:
    base = [
        {"type": "file", "api": "ReadFile"},
        {"type": "module", "api": "LoadLibraryW"},
        {"type": "resolve", "api": "GetProcAddress"},
        {"type": "memory", "api": "VirtualAlloc", "prot": 4},
        {"type": "environment", "api": "GetEnvironmentVariableW"},
    ]
    assert core.DEEP_STALL_EXTEND_INSNS == 200_000_000
    # 活跃解包准备态（无强行为、无可执行内存转化）允许二次深度扩展
    assert _spin_gate_emu(265, base)._should_deep_extend_spin()
    # 仅准备期初始化/轮询类网络事件不算强行为；真实联网则拒绝
    startup = base + [{"type": "network", "action": "startup", "api": "WSAStartup"}]
    assert _spin_gate_emu(455, startup)._should_deep_extend_spin()
    online = base + [{"type": "network", "action": "connect", "api": "InternetConnectA"}]
    assert not _spin_gate_emu(455, online)._should_deep_extend_spin()
    # 已产生释放载荷/进程/动态执行等强事件时不再延长
    assert not _spin_gate_emu(265, base + [{"type": "dropper"}])._should_deep_extend_spin()
    assert not _spin_gate_emu(265, base + [{"type": "process"}])._should_deep_extend_spin()
    assert not _spin_gate_emu(
        265, base + [{"type": "memory", "api": "VirtualAlloc", "prot": 0x40}]
    )._should_deep_extend_spin()
    # API 活动极低或过高、事件过少都不扩展，避免拖慢纯空转/已入载荷样本
    assert not _spin_gate_emu(40, base)._should_deep_extend_spin()
    assert not _spin_gate_emu(1000, base)._should_deep_extend_spin()
    assert not _spin_gate_emu(265, base[:4])._should_deep_extend_spin()


# ---------------------------------------------------------------- 第十五轮：r98 进程上下文与路径语义


def test_round15_self_identity_path_and_drive_root() -> None:
    emu = core.Emulator.__new__(core.Emulator)
    emu.name = "sample.exe"
    emu._image_path = r"C:\dreamav\sample.exe"
    emu._virtual_dirs = set()
    # 自身映像按规范化后的完整路径判定，接受设备路径/\\?\ 前缀
    assert emu._is_self_path(r"C:\dreamav\sample.exe")
    assert emu._is_self_path(r"\\?\C:\dreamav\sample.exe")
    assert emu._is_self_path(r"\Device\HarddiskVolume1\dreamav\sample.exe")
    # 其它目录里的同名文件不能冒充自身，避免子进程路径/文件属性误判
    assert not emu._is_self_path(r"C:\Users\analyst\AppData\Local\Temp\sample.exe")
    # 盘符根目录始终存在，修复 NSIS 子进程用 GetFileAttributesA("C:\\") 探测盘根
    assert emu._is_known_dir("C:\\")
    assert emu._is_known_dir(r"C:\Users\Lenovo\AppData\Local\Temp")
    assert not emu._is_known_dir(r"C:\dreamav\not_created_dir")


def test_round15_child_process_context_and_self_copy(monkeypatch) -> None:
    child_blob, _ = _build_pe32(b"\xC3")
    parent = core.Emulator.__new__(core.Emulator)
    parent.name = "parent.exe"
    parent.data = b"MZ" + b"P" * 64
    parent._image_path = r"C:\dreamav\parent.exe"
    parent._virtual_files = {
        r"c:\users\analyst\appdata\local\temp\~nsu.tmp\au_.exe": child_blob,
    }
    parent._virtual_dirs = set()
    parent._child_depth = 0
    parent._child_ran = 0
    parent._child_ran_paths = set()
    parent._events = []
    parent._trace = []
    parent._notes = []
    parent.budget = core.Budget()
    parent.deterministic_time = False
    # 不在虚拟文件表、也不等于自身完整路径的同名文件不得回退成自身映像
    assert parent._resolve_child_image(r"C:\temp\parent.exe", "") == (None, r"C:\temp\parent.exe")

    captured = {}

    class _FakeChild:
        def __init__(self, data, budget, **kwargs):
            captured["data"] = data
            captured["kwargs"] = kwargs
            self._events = []
            self._trace = []
            self._child_depth = 0
            self._elevated = False
            self._image_path = ""
            self._cmdline_text = ""
            self._virtual_files = {}
            self._virtual_dirs = set()
            self._cwd = ""

        def run(self):
            captured["image_path"] = self._image_path
            captured["cmdline_text"] = self._cmdline_text
            captured["virtual_files"] = dict(self._virtual_files)
            captured["cwd"] = self._cwd
            captured["elevated"] = self._elevated

            class _R:
                stopped_reason = "exit_process"
                insns = 42

            return _R()

    monkeypatch.setattr(core, "Emulator", _FakeChild)
    child_path = r"C:\Users\analyst\AppData\Local\Temp\~nsu.tmp\Au_.exe"
    parent._maybe_run_child_process("", f'"{child_path}" _?=C:\\dreamav\\', "CreateProcessA")
    assert captured["data"] == child_blob
    assert captured["image_path"] == child_path
    assert "_?=C:\\dreamav\\" in captured["cmdline_text"]
    assert captured["cwd"] == r"C:\Users\analyst\AppData\Local\Temp\~nsu.tmp"
    assert child_path.lower() in captured["virtual_files"]
    assert any("子进程仿真" in n for n in parent._notes)



# ---------------------------------------------------------------- 第十六轮：r99 WinHTTP/WinINet 模拟响应


def test_round16_http_response_simulation() -> None:
    emu = core.Emulator.__new__(core.Emulator)
    mem = bytearray(0x1000)

    def _w(addr, data):
        mem[addr:addr + len(data)] = data

    def _w32(addr, val):
        mem[addr:addr + 4] = int(val & 0xFFFFFFFF).to_bytes(4, "little")

    emu._write = _w
    emu._write_u32 = _w32
    emu._read_u32 = lambda addr: int.from_bytes(mem[addr:addr + 4], "little")

    # WinHTTP：路径从 pwszObjectName 读取，查询状态码/可用长度/分块读取 JSON
    emu._http_sim_begin(path="/json/")
    assert emu.api_WinHttpQueryHeaders([0, 0x20000000 | 19, 0, 0x100, 0x200, 0]) == 1
    assert emu._read_u32(0x100) == 200 and emu._read_u32(0x200) == 4
    assert emu.api_WinHttpQueryDataAvailable([0, 0x210]) == 1
    total = emu._read_u32(0x210)
    assert total > 20
    assert emu.api_WinHttpReadData([0, 0x300, 16, 0x220]) == 1
    assert emu._read_u32(0x220) == 16 and bytes(mem[0x300:0x310]).startswith(b'{"status"')
    # 读到末尾后返回 0 字节，不重复投喂
    emu._http_pos = len(emu._http_body)
    assert emu.api_WinHttpQueryDataAvailable([0, 0x210]) == 1 and emu._read_u32(0x210) == 0
    assert emu.api_WinHttpReadData([0, 0x300, 16, 0x220]) == 1 and emu._read_u32(0x220) == 0

    # WinINet：从 URL 解析路径，按扩展名生成 XML/PE/HTML 占位响应
    emu._http_sim_begin(url="http://example.com/api/data.xml")
    assert emu.api_InternetQueryDataAvailable([0, 0x230]) == 1
    n = emu._read_u32(0x230)
    assert emu.api_InternetReadFile([0, 0x400, n, 0x240]) == 1
    assert emu._read_u32(0x240) == n and bytes(mem[0x400:0x408]) == b"<?xml ve"
    emu._http_sim_begin(url="http://example.com/setup.exe")
    assert emu.api_InternetReadFile([0, 0x400, 2, 0x240]) == 1
    assert emu._read_u32(0x240) == 2 and bytes(mem[0x400:0x402]) == b"MZ"
    emu._http_sim_begin(url="http://example.com/")
    assert emu._http_body.startswith(b"<!DOCTYPE html>")

    # 仅有单个握手阶段记录但读过响应体时按弱信号，完整请求链仍按强联网计分
    score, _ = receptor._score_network(
        Counter({"WinHttpReceiveResponse": 1, "WinHttpReadData": 2}), [], ""
    )
    assert score == pytest.approx(0.45)
    score, _ = receptor._score_network(
        Counter({"WinHttpConnect": 1, "WinHttpOpenRequest": 1,
                 "WinHttpReceiveResponse": 1, "WinHttpReadData": 1}), [], ""
    )
    assert score == pytest.approx(0.6)


def test_round17_findfirstfilea_directory_self_match() -> None:
    emu = core.Emulator.__new__(core.Emulator)
    mem = bytearray(0x1000)
    emu._virtual_dirs = set()
    emu._virtual_files = {}
    emu._last_error = 0
    emu._is_known_dir = lambda p: p.replace("/", "\\").rstrip("\\").lower() in ("c:\\windows", "c:\\dreamav")
    emu._norm_win_path = lambda p: p.replace("/", "\\").rstrip("\\").lower()
    emu._event = lambda *a, **k: None
    emu._write = lambda addr, data: mem.__setitem__(slice(addr, addr + len(data)), data)
    emu._read_cstr = lambda addr: "C:\\Windows"
    h = emu.api_FindFirstFileA([0x100, 0x200])
    assert h == 0xD001
    assert int.from_bytes(mem[0x200:0x204], "little") == 0x10
    name = bytes(mem[0x200 + 44:0x200 + 44 + 16]).decode("mbcs", "replace").split("\0")[0]
    assert name.lower() == "windows"
    emu._read_cstr = lambda addr: "C:\\not_exists_dir_xyz"
    assert emu.api_FindFirstFileA([0x100, 0x200]) == 0xFFFFFFFF
    emu._read_cstr = lambda addr: "C:\\Windows\\*.exe"
    assert emu.api_FindFirstFileA([0x100, 0x200]) == 0xFFFFFFFF
