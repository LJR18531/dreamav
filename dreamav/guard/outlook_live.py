"""Outlook 桌面版 COM 实时邮件监听。

当本机安装并运行经典版 Outlook 时，通过 COM 事件 ``Inbox.Items.ItemAdd``
实时接收新邮件，把附件保存到临时目录读取字节后立即清理，再交给
``ExperienceCenter`` 的统一附件裁决与链接分类链路。不依赖驱动，不修改邮箱；
未安装 Outlook 或缺少 pywin32 时返回明确的不可用原因，不影响目录监听。
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import threading
import time
from collections.abc import Callable
from typing import Any

MAX_LIVE_ATTACHMENT_BYTES = 64 * 1024 * 1024
MAX_LIVE_ATTACHMENTS = 50


def outlook_com_available() -> tuple[bool, str]:
    """检测桌面版 Outlook COM 自动化是否可用（只读注册表，不启动 Outlook）。"""
    if os.name != "nt":
        return False, "仅支持 Windows 桌面版 Outlook"
    try:
        import pythoncom  # noqa: F401
        import win32com.client  # noqa: F401
    except Exception:  # noqa: BLE001
        return False, "缺少 pywin32（win32com）组件，无法接入 Outlook COM 事件"
    try:
        import winreg
    except Exception:  # noqa: BLE001
        return False, "当前环境缺少 winreg"
    for prog_id in ("Outlook.Application", "Outlook.Application.16"):
        try:
            with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, prog_id + r"\CLSID"):
                return True, ""
        except OSError:
            continue
    return False, "未检测到桌面版 Outlook（Outlook.Application COM 未注册）"


class OutlookLiveMonitor:
    """监听 Outlook 默认收件箱新邮件事件的守护线程封装。"""

    def __init__(self, *, on_mail: Callable[[dict[str, Any]], Any]) -> None:
        self._on_mail = on_mail
        self._lock = threading.RLock()
        self._stop: threading.Event | None = None
        self._thread: threading.Thread | None = None
        self._sink: Any = None
        self._app: Any = None
        self._available = False
        self._reason = ""
        self._running = False
        self._started_at = 0.0
        self._last_event_at = 0.0
        self._received = 0
        self._scanned_attachments = 0
        self._last_error = ""
        self._last_verdict = ""

    def status(self) -> dict[str, Any]:
        with self._lock:
            available, reason = outlook_com_available()
            return {
                "available": bool(available),
                "reason": reason or ("" if available else self._reason),
                "enabled": False,  # 由 ExperienceCenter 填充配置值
                "running": bool(self._running and self._thread is not None and self._thread.is_alive()),
                "mode": "outlook_com_events",
                "started_at": float(self._started_at),
                "last_event_at": float(self._last_event_at),
                "received": int(self._received),
                "scanned_attachments": int(self._scanned_attachments),
                "last_verdict": self._last_verdict,
                "last_error": self._last_error,
                "note": "通过 Outlook COM Inbox.Items.ItemAdd 事件实时接收新邮件并扫描附件/链接；需安装并运行经典版 Outlook。",
            }

    def start(self) -> dict[str, Any]:
        available, reason = outlook_com_available()
        with self._lock:
            self._available = available
            self._reason = reason
            if not available:
                self._running = False
                return self.status()
            if self._thread is not None and self._thread.is_alive() and self._stop is not None \
                    and not self._stop.is_set():
                return self.status()
            stop = threading.Event()
            thread = threading.Thread(target=self._run, args=(stop,),
                                      name="DreamAV-OutlookLive", daemon=True)
            self._stop = stop
            self._thread = thread
            self._running = True
            self._last_error = ""
            self._started_at = time.time()
        thread.start()
        return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            stop = self._stop
            thread = self._thread
            self._stop = None
            self._thread = None
            sink = self._sink
            self._sink = None
            self._app = None
        if stop is not None:
            stop.set()
        if (thread is not None and thread.is_alive()
                and thread is not threading.current_thread()):
            thread.join(timeout=3.0)
        del sink
        with self._lock:
            self._running = False
        return self.status()

    def _set_error(self, exc: BaseException | str) -> None:
        with self._lock:
            self._last_error = str(exc)[:300] if isinstance(exc, str) else \
                f"{type(exc).__name__}: {exc}"[:300]

    def _run(self, stop: threading.Event) -> None:
        pythoncom = None
        try:
            import pythoncom as _pythoncom
            import win32com.client as win32com
            pythoncom = _pythoncom
            pythoncom.CoInitialize()
            app = win32com.client.Dispatch("Outlook.Application")
            namespace = app.GetNamespace("MAPI")
            inbox = namespace.GetDefaultFolder(6)  # olFolderInbox
            items = inbox.Items
            monitor = self

            class _ItemsEvents:
                def OnItemAdd(self, item: Any) -> None:
                    try:
                        monitor._handle_item(item)
                    except Exception as exc:  # noqa: BLE001 - 事件回调不能抛出
                        monitor._set_error(exc)

            sink = win32com.client.DispatchWithEvents(items, _ItemsEvents)
            with self._lock:
                self._sink = sink
                self._app = app
            while not stop.is_set():
                pythoncom.PumpWaitingMessages()
                stop.wait(0.15)
            del sink
        except Exception as exc:  # noqa: BLE001 - 线程异常记录到状态
            self._set_error(exc)
        finally:
            if pythoncom is not None:
                try:
                    pythoncom.CoUninitialize()
                except Exception:  # noqa: BLE001
                    pass
            with self._lock:
                self._running = False
                self._sink = None
                self._app = None

    def _handle_item(self, item: Any) -> None:
        try:
            subject = str(getattr(item, "Subject", "") or "")
        except Exception:  # noqa: BLE001
            subject = ""
        sender = ""
        for attr in ("SenderEmailAddress", "SenderName"):
            try:
                value = str(getattr(item, attr, "") or "")
            except Exception:  # noqa: BLE001
                value = ""
            if value:
                sender = value
                break
        body = ""
        html = ""
        for attr in ("Body", "HTMLBody"):
            try:
                value = str(getattr(item, attr, "") or "")
            except Exception:  # noqa: BLE001
                value = ""
            if attr == "Body":
                body = value[:2_000_000]
            else:
                html = value[:2_000_000]

        attachments: list[dict[str, Any]] = []
        tmpdir = tempfile.mkdtemp(prefix="dreamav-outlook-")
        try:
            att_list = getattr(item, "Attachments", None)
            try:
                count = int(getattr(att_list, "Count", 0) or 0)
            except Exception:  # noqa: BLE001
                count = 0
            for idx in range(1, min(count, MAX_LIVE_ATTACHMENTS) + 1):
                try:
                    att = att_list.Item(idx)
                    raw_name = str(getattr(att, "FileName", "") or f"attachment-{idx}.bin")
                except Exception:  # noqa: BLE001
                    continue
                name = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", raw_name).strip(" .") or \
                    f"attachment-{idx}.bin"
                target = os.path.join(tmpdir, f"{idx:03d}_{name[:120]}")
                try:
                    att.SaveAsFile(target)
                    with open(target, "rb") as fh:
                        data = fh.read(MAX_LIVE_ATTACHMENT_BYTES + 1)
                except Exception as exc:  # noqa: BLE001 - 单个附件失败不影响其余
                    self._set_error(exc)
                    continue
                if len(data) > MAX_LIVE_ATTACHMENT_BYTES:
                    attachments.append({"name": name, "size": len(data), "skipped": "too_large"})
                else:
                    attachments.append({"name": name, "data": data, "content_type": ""})
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        payload = {
            "subject": subject, "from": sender, "attachments": attachments,
            "texts": [text for text in (body, html) if text],
        }
        result = self._on_mail(payload)
        with self._lock:
            self._received += 1
            self._scanned_attachments += len(attachments)
            self._last_event_at = time.time()
            self._last_verdict = str((result or {}).get("verdict") or "") if isinstance(result, dict) else ""