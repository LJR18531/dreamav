"""原生「选择文件夹」对话框，支持一次多选。

C# WebView2 宿主没有 pywebview 的 ``window``，所以这条路必须自己实现。
旧的 ``SHBrowseForFolderW`` 一次只能选一个目录；这里改成 Vista+ 的
``IFileOpenDialog``（``FOS_PICKFOLDERS | FOS_ALLOWMULTISELECT``），
在资源管理器风格的对话框里按住 Ctrl/Shift 可以一次选中多个目录。

实现只用 ``ctypes`` 调 COM，不新增依赖：包的运行时不需要 pywin32/comtypes。
COM 方法按 vtable 下标调用，接口定义见
https://learn.microsoft.com/windows/win32/api/shobjidl_core/nn-shobjidl_core-ifileopendialog
"""

from __future__ import annotations

import ctypes
import logging
import uuid
from ctypes import wintypes

log = logging.getLogger("webui.folder_picker")

_HRESULT = ctypes.c_long
_CLSCTX_INPROC_SERVER = 1
_FOS_PICKFOLDERS = 0x00000020
_FOS_FORCEFILESYSTEM = 0x00000040
_FOS_ALLOWMULTISELECT = 0x00000200
_FOS_PATHMUSTEXIST = 0x00000800
_SIGDN_FILESYSPATH = 0x80058000
_ERROR_CANCELLED = 0x800704C7
_RPC_E_CHANGED_MODE = 0x80010106

_CLSID_FILE_OPEN_DIALOG = "{DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7}"
_IID_IFILE_OPEN_DIALOG = "{D57C7288-D4AD-4768-BE02-9D969532D960}"

# IFileOpenDialog / IFileDialog / IModalWindow 的 vtable 下标
_VT_RELEASE = 2
_VT_SHOW = 3
_VT_SET_OPTIONS = 9
_VT_GET_OPTIONS = 10
_VT_SET_TITLE = 17
_VT_GET_RESULTS = 27
# IShellItemArray
_VT_ARRAY_GET_COUNT = 7
_VT_ARRAY_GET_ITEM_AT = 8
# IShellItem
_VT_ITEM_GET_DISPLAY_NAME = 5


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _guid(text: str) -> _GUID:
    raw = uuid.UUID(text).bytes_le
    return _GUID.from_buffer_copy(raw)


def _method(pointer: int, index: int, restype, *argtypes):
    """按 vtable 下标取 COM 方法，返回可直接调用的函数（第一参数是 this）。"""
    vtable = ctypes.cast(pointer, ctypes.POINTER(ctypes.c_void_p))[0]
    address = ctypes.cast(vtable, ctypes.POINTER(ctypes.c_void_p))[index]
    return ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(address)


def _release(pointer: int | None) -> None:
    if not pointer:
        return
    try:
        _method(pointer, _VT_RELEASE, ctypes.c_ulong)(pointer)
    except Exception:  # noqa: BLE001 - 释放失败不能影响选择结果
        pass


def _ole32():
    ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    ole32.CoInitialize.argtypes = [ctypes.c_void_p]
    ole32.CoInitialize.restype = _HRESULT
    ole32.CoUninitialize.argtypes = []
    ole32.CoUninitialize.restype = None
    ole32.CoCreateInstance.argtypes = [
        ctypes.POINTER(_GUID), ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p),
    ]
    ole32.CoCreateInstance.restype = _HRESULT
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    ole32.CoTaskMemFree.restype = None
    return ole32


def _create_dialog(ole32) -> tuple[int | None, int]:
    dialog = ctypes.c_void_p()
    clsid = _guid(_CLSID_FILE_OPEN_DIALOG)
    iid = _guid(_IID_IFILE_OPEN_DIALOG)
    hr = ole32.CoCreateInstance(
        ctypes.byref(clsid), None, _CLSCTX_INPROC_SERVER, ctypes.byref(iid),
        ctypes.byref(dialog),
    )
    return dialog.value, int(hr)


def _configure_dialog(dialog: int, title: str, *, multiple: bool = True,
                      folders: bool = True) -> None:
    options = wintypes.DWORD(0)
    _method(dialog, _VT_GET_OPTIONS, _HRESULT, ctypes.POINTER(wintypes.DWORD))(
        dialog, ctypes.byref(options))
    flags = options.value | _FOS_FORCEFILESYSTEM | _FOS_PATHMUSTEXIST
    if folders:
        flags |= _FOS_PICKFOLDERS
    flags = flags | _FOS_ALLOWMULTISELECT if multiple else flags & ~_FOS_ALLOWMULTISELECT
    _method(dialog, _VT_SET_OPTIONS, _HRESULT, wintypes.DWORD)(dialog, flags)
    _method(dialog, _VT_SET_TITLE, _HRESULT, wintypes.LPCWSTR)(dialog, title)


def _current_options(dialog: int) -> int:
    options = wintypes.DWORD(0)
    _method(dialog, _VT_GET_OPTIONS, _HRESULT, ctypes.POINTER(wintypes.DWORD))(
        dialog, ctypes.byref(options))
    return int(options.value)


def _pick_dialog(title: str, *, multiple: bool = True, folders: bool = True) -> list[str]:
    """弹出 Vista+ 文件/目录选择框；取消或失败时返回空列表。"""
    ole32 = _ole32()
    hr = ole32.CoInitialize(None)
    initialized = hr in (0, 1)  # S_OK / S_FALSE
    if hr < 0 and (hr & 0xFFFFFFFF) != _RPC_E_CHANGED_MODE:
        log.warning("CoInitialize 失败: 0x%08X", hr & 0xFFFFFFFF)
        return _pick_single(title) if folders else []
    if (hr & 0xFFFFFFFF) == _RPC_E_CHANGED_MODE:
        initialized = False  # 线程已是其它单元模型，不能 Uninitialize

    dialog = None
    results = None
    try:
        dialog, create_hr = _create_dialog(ole32)
        if not dialog:
            log.warning("IFileOpenDialog 创建失败: 0x%08X", create_hr & 0xFFFFFFFF)
            return _pick_single(title) if folders else []

        _configure_dialog(dialog, title, multiple=multiple, folders=folders)

        owner = ctypes.windll.user32.GetForegroundWindow()
        show_hr = int(_method(dialog, _VT_SHOW, _HRESULT, wintypes.HWND)(dialog, owner))
        if show_hr < 0:
            if (show_hr & 0xFFFFFFFF) != _ERROR_CANCELLED:
                log.warning("目录选择框返回 0x%08X", show_hr & 0xFFFFFFFF)
            return []

        results = ctypes.c_void_p()
        get_hr = int(_method(dialog, _VT_GET_RESULTS, _HRESULT,
                             ctypes.POINTER(ctypes.c_void_p))(
            dialog, ctypes.byref(results)))
        if get_hr < 0 or not results.value:
            return []

        count = wintypes.DWORD(0)
        _method(results.value, _VT_ARRAY_GET_COUNT, _HRESULT,
                ctypes.POINTER(wintypes.DWORD))(results.value, ctypes.byref(count))

        paths: list[str] = []
        for index in range(count.value):
            item = ctypes.c_void_p()
            item_hr = int(_method(results.value, _VT_ARRAY_GET_ITEM_AT, _HRESULT,
                                  wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p))(
                results.value, index, ctypes.byref(item)))
            if item_hr < 0 or not item.value:
                continue
            try:
                name = ctypes.c_void_p()
                name_hr = int(_method(item.value, _VT_ITEM_GET_DISPLAY_NAME, _HRESULT,
                                      ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))(
                    item.value, _SIGDN_FILESYSPATH, ctypes.byref(name)))
                if name_hr < 0 or not name.value:
                    continue
                try:
                    text = ctypes.wstring_at(name.value)
                finally:
                    ole32.CoTaskMemFree(name)
                if text:
                    paths.append(text)
            finally:
                _release(item.value)
        return paths
    except Exception as exc:  # noqa: BLE001 - 原生对话框失败时退回单选
        log.warning("多选对话框失败: %s", exc)
        return _pick_single(title) if folders else []
    finally:
        _release(results.value if results is not None else None)
        _release(dialog)
        if initialized:
            ole32.CoUninitialize()


def pick_folders(
    title: str = "选择要扫描的文件夹（可按住 Ctrl 多选）",
    *, multiple: bool = True,
) -> list[str]:
    """弹出目录选择框并返回绝对路径；取消时返回空列表。"""
    return _pick_dialog(title, multiple=multiple, folders=True)


def pick_files(
    title: str = "选择程序（可按住 Ctrl 多选）",
    *, multiple: bool = True,
) -> list[str]:
    """弹出文件选择框并返回绝对路径；用于网络控制按程序放行。"""
    return _pick_dialog(title, multiple=multiple, folders=False)


# ---------------------------------------------------------------- 单选兜底
def _pick_single(title: str = "选择要扫描的文件夹") -> list[str]:
    """旧版 SHBrowseForFolderW 单选对话框，作为 COM 不可用时的兜底。"""
    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        ole32 = _ole32()

        class BROWSEINFOW(ctypes.Structure):
            _fields_ = [
                ("hwndOwner", wintypes.HWND),
                ("pidlRoot", ctypes.c_void_p),
                ("pszDisplayName", wintypes.LPWSTR),
                ("lpszTitle", wintypes.LPCWSTR),
                ("ulFlags", wintypes.UINT),
                ("lpfn", ctypes.c_void_p),
                ("lParam", ctypes.c_void_p),
                ("iImage", ctypes.c_int),
            ]

        shell32.SHBrowseForFolderW.argtypes = [ctypes.POINTER(BROWSEINFOW)]
        shell32.SHBrowseForFolderW.restype = ctypes.c_void_p
        shell32.SHGetPathFromIDListW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR]
        shell32.SHGetPathFromIDListW.restype = wintypes.BOOL

        hr = ole32.CoInitialize(None)
        initialized = hr in (0, 1)
        try:
            owner = ctypes.windll.user32.GetForegroundWindow()
            display = ctypes.create_unicode_buffer(260)
            info = BROWSEINFOW(
                owner, None, display, title,
                0x0001 | 0x0040,  # BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE
                None, None, 0,
            )
            pidl = shell32.SHBrowseForFolderW(ctypes.byref(info))
            if not pidl:
                return []
            path = ctypes.create_unicode_buffer(260)
            ok = shell32.SHGetPathFromIDListW(pidl, path)
            ole32.CoTaskMemFree(ctypes.c_void_p(pidl))
            return [path.value] if ok and path.value else []
        finally:
            if initialized:
                ole32.CoUninitialize()
    except Exception as exc:  # noqa: BLE001
        log.warning("原生目录选择失败: %s", exc)
        return []
