from __future__ import annotations

import ctypes as ct
import hashlib
import os
import re
import stat
import struct
import subprocess
from contextlib import contextmanager
from ctypes import wintypes as win
from pathlib import Path

ABI = 1
ALLOW, AUDIT, BLOCK, MANAGED = range(4)
SET_POLICY, GET_POLICY, BEGIN_FILE_TX, END_FILE_TX = range(5, 9)
CONTROL = struct.Struct("<8I2048s2048s")
REPORT = struct.Struct("<14I")
STATUS_FIELDS = ("size", "abi", "file_mode", "registry_mode", "process_mode", "safe_mode",
                 "file_audited", "registry_audited", "registry_blocked", "process_audited",
                 "process_blocked", "file_blocked", "file_completed", "file_name_errors")
DIRECTORY_SDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"


def _control(command: int, file_mode: int = 0, registry_mode: int = 0,
             process_mode: int = 0, root: str = "", image: str = "") -> bytes:
    fields = [value.encode("utf-16-le") for value in (root, image)]
    if "\x00" in root or "\x00" in image or any(len(value) >= 2048 for value in fields):
        raise ValueError("Invalid Guard path length or NUL character.")
    return CONTROL.pack(CONTROL.size, ABI, command, file_mode, registry_mode, process_mode,
                        len(fields[0]) // 2, len(fields[1]) // 2, *fields)


class GuardClient:
    def __init__(self, *, control: bool = False) -> None:
        self.port = r"\DreamAVGuardControl" if control else r"\DreamAVGuardStatus"

    def __enter__(self) -> GuardClient:
        if os.name != "nt":
            raise OSError("DreamAVGuard requires Windows.")
        from ..r0.filter_client import _fltlib, _kernel32

        self.api, self.kernel = _fltlib, _kernel32
        self.handle = win.HANDLE()
        error = self.api.FilterConnectCommunicationPort(self.port, 1, None, 0, None, ct.byref(self.handle))
        if error:
            raise OSError(f"Cannot connect to {self.port}: HRESULT 0x{error & 0xffffffff:08x}")
        return self

    def __exit__(self, *_exc: object) -> None:
        if not self.kernel.CloseHandle(self.handle):
            raise ct.WinError(ct.get_last_error())

    def _send(self, data: bytes, size: int = 0) -> bytes:
        request = ct.create_string_buffer(data, len(data))
        reply = ct.create_string_buffer(size) if size else None
        written = win.DWORD()
        error = self.api.FilterSendMessage(self.handle, request, len(request), reply, size, ct.byref(written))
        if error:
            raise OSError(f"DreamAVGuard command failed: HRESULT 0x{error & 0xffffffff:08x}")
        if written.value != size:
            raise OSError("Unexpected DreamAVGuard response length.")
        return reply.raw if reply is not None else b""

    def status(self) -> dict:
        report = dict(zip(STATUS_FIELDS, REPORT.unpack(self._send(_control(GET_POLICY), REPORT.size))))
        if (report["size"], report["abi"]) != (44, ABI):
            raise OSError("Incompatible DreamAVGuard ABI.")
        return report

    def policy(self, file_mode: int, registry_mode: int, process_mode: int,
               root: str = "", image: str = "") -> None:
        self._send(_control(SET_POLICY, file_mode, registry_mode, process_mode, root, image))

    @contextmanager
    def transaction(self, first: str, second: str = ""):
        self._send(_control(BEGIN_FILE_TX, root=first, image=second))
        try:
            yield
        finally:
            self._send(_control(END_FILE_TX))


class _SecurityAttributes(ct.Structure):
    _fields_ = [("length", win.DWORD), ("descriptor", ct.c_void_p), ("inherit", win.BOOL)]


def _function(dll, name, result, *parameters):
    fn = getattr(dll, name)
    fn.restype = result
    fn.argtypes = parameters
    return fn


def _verify_directory(kernel, security, handle: int, expected: ct.c_void_p) -> None:
    pointer = ct.c_void_p
    get_security = _function(security, "GetSecurityInfo", win.DWORD, win.HANDLE, ct.c_int,
                             win.DWORD, pointer, pointer, pointer, pointer, ct.POINTER(pointer))
    to_text = _function(security, "ConvertSecurityDescriptorToStringSecurityDescriptorW", win.BOOL,
                        pointer, win.DWORD, win.DWORD, ct.POINTER(pointer), pointer)
    free = _function(kernel, "LocalFree", pointer, pointer)
    actual = pointer()
    error = get_security(handle, 1, 5, None, None, None, None, ct.byref(actual))
    if error:
        raise ct.WinError(error)
    try:
        texts = []
        for descriptor in (expected, actual):
            text = pointer()
            if not to_text(descriptor, 1, 5, ct.byref(text), None):
                raise ct.WinError(ct.get_last_error())
            try:
                texts.append(ct.wstring_at(text).replace("D:PAI(", "D:P("))
            finally:
                free(text)
        if texts[0] != texts[1]:
            raise PermissionError("Guard directories must be owned by Administrators and grant only SYSTEM/Administrators full access.")
    finally:
        free(actual)


@contextmanager
def private_directories():
    if os.name != "nt":
        raise OSError("DreamAVGuard requires Windows.")
    from contextlib import ExitStack

    from ..r0.filter_client import _kernel32, _open_protected_directory

    kernel = _kernel32
    security = ct.WinDLL("advapi32", use_last_error=True)
    pointer = ct.c_void_p
    from_text = _function(security, "ConvertStringSecurityDescriptorToSecurityDescriptorW", win.BOOL,
                          win.LPCWSTR, win.DWORD, ct.POINTER(pointer), pointer)
    free = _function(kernel, "LocalFree", pointer, pointer)
    mkdir = _function(kernel, "CreateDirectoryW", win.BOOL, win.LPCWSTR, ct.POINTER(_SecurityAttributes))
    volume_info = _function(kernel, "GetVolumeInformationW", win.BOOL, win.LPCWSTR, win.LPWSTR,
                            win.DWORD, pointer, pointer, pointer, win.LPWSTR, win.DWORD)
    windows = ct.create_unicode_buffer(260)
    size = kernel.GetSystemWindowsDirectoryW(windows, len(windows))
    if not 0 < size < len(windows):
        raise OSError("Cannot determine the Windows system drive.")
    drive = Path(windows.value).anchor
    fs = ct.create_unicode_buffer(32)
    if kernel.GetDriveTypeW(drive) != 3 or not volume_info(drive, None, 0, None, None, None, fs, len(fs)) or fs.value != "NTFS":
        raise OSError("Guard requires the Windows system drive to use local NTFS.")
    parent = Path(drive) / "ProgramData"
    if parent.lstat().st_file_attributes & 0x400:
        raise OSError("Guard does not support redirected ProgramData.")
    home = parent / "DreamAVGuard"
    root, journal = home / "Protected", home / "Journal"
    descriptor = pointer()
    if not from_text(DIRECTORY_SDDL, 1, ct.byref(descriptor), None):
        raise ct.WinError(ct.get_last_error())
    attributes = _SecurityAttributes(ct.sizeof(_SecurityAttributes), descriptor, False)
    try:
        with _open_protected_directory(str(parent)), ExitStack() as handles:
            for path in (home, root, journal):
                if not mkdir(str(path), ct.byref(attributes)) and ct.get_last_error() != 183:
                    raise ct.WinError(ct.get_last_error(), f"Cannot create {path}")
                handle = kernel.CreateFileW(str(path), 0x20080, 3, None, 3, 0x02200000, None)
                if handle == pointer(-1).value:
                    raise ct.WinError(ct.get_last_error(), f"Cannot lock {path}")
                handles.callback(kernel.CloseHandle, handle)
                if path.lstat().st_file_attributes & 0x400:
                    raise OSError(f"Guard does not use reparse points: {path}")
                _verify_directory(kernel, security, handle, descriptor)
                native = handles.enter_context(_open_protected_directory(str(path)))
                if path == root:
                    native_root = native
            yield root, native_root, journal
    finally:
        free(descriptor)


@contextmanager
def verified_image(path: Path, native: str, sha256: str | None, signer: str | None):
    import msvcrt

    from ..r0.filter_client import _FileStandardInfo, _kernel32

    if sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        raise ValueError("--sha256 must contain 64 hexadecimal digits.")
    if signer is not None and not re.fullmatch(r"[0-9a-fA-F]{40}", signer):
        raise ValueError("--signer must be a 40-digit certificate thumbprint.")
    handle = _kernel32.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == ct.c_void_p(-1).value:
        raise ct.WinError(ct.get_last_error())
    try:
        file_info = _FileStandardInfo()
        if not _kernel32.GetFileInformationByHandleEx(handle, 1, ct.byref(file_info), ct.sizeof(file_info)):
            raise ct.WinError(ct.get_last_error())
        name = ct.create_unicode_buffer(1024)
        length = _kernel32.GetFinalPathNameByHandleW(handle, name, len(name), 2)
        if (not 0 < length < len(name) or name.value.casefold() != native.casefold() or
                file_info.number_of_links != 1 or file_info.directory or file_info.delete_pending or
                not stat.S_ISREG(path.lstat().st_mode) or path.lstat().st_file_attributes & 0x400):
            raise OSError("A Guard image must be a regular file at its actual path, with one link.")
        if sha256 is not None:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
            handle = None
            stream = os.fdopen(fd, "rb")
        else:
            stream = None
        try:
            if stream is not None and hashlib.file_digest(stream, "sha256").hexdigest() != sha256.lower():
                raise ValueError("The Guard image SHA256 does not match.")
            if signer is not None:
                windows = ct.create_unicode_buffer(260)
                if not 0 < _kernel32.GetSystemWindowsDirectoryW(windows, len(windows)) < len(windows):
                    raise OSError("Cannot locate Windows PowerShell.")
                shell = Path(windows.value) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
                command = ("$ErrorActionPreference='Stop'; "
                           "$s=Get-AuthenticodeSignature -LiteralPath $env:DREAMAV_VERIFY_IMAGE; "
                           "if($s.Status -ne 'Valid'){exit 1}; $s.SignerCertificate.Thumbprint")
                result = subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-Command", command],
                                        capture_output=True, timeout=30,
                                        env={**os.environ, "DREAMAV_VERIFY_IMAGE": str(path)})
                if result.returncode != 0 or result.stdout.strip().upper() != signer.upper().encode("ascii"):
                    raise ValueError("A valid Authenticode signature with the specified signer was not found.")
            yield
        finally:
            if stream is not None:
                stream.close()
    finally:
        if handle is not None:
            _kernel32.CloseHandle(handle)


def move_file(source: Path, target: Path, *, replace: bool = False) -> None:
    from ..r0.filter_client import _kernel32

    move = _function(_kernel32, "MoveFileExW", win.BOOL, win.LPCWSTR, win.LPCWSTR, win.DWORD)
    if not move(str(source), str(target), 8 | int(replace)):
        raise ct.WinError(ct.get_last_error())


def has_alternate_streams(path: Path) -> bool:
    from ..r0.filter_client import _kernel32

    class StreamData(ct.Structure):
        _fields_ = [("size", ct.c_int64), ("name", win.WCHAR * 296)]

    pointer = ct.POINTER(StreamData)
    first = _function(_kernel32, "FindFirstStreamW", win.HANDLE, win.LPCWSTR, ct.c_int, pointer, win.DWORD)
    next_stream = _function(_kernel32, "FindNextStreamW", win.BOOL, win.HANDLE, pointer)
    close = _function(_kernel32, "FindClose", win.BOOL, win.HANDLE)
    stream = StreamData()
    handle = first(str(path), 0, ct.byref(stream), 0)
    if handle == ct.c_void_p(-1).value:
        raise ct.WinError(ct.get_last_error())
    try:
        while True:
            if stream.name != "::$DATA":
                return True
            if not next_stream(handle, ct.byref(stream)):
                if ct.get_last_error() != 38:
                    raise ct.WinError(ct.get_last_error())
                return False
    finally:
        close(handle)
