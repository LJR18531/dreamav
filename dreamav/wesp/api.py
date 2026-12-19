"""Windows Endpoint Security Platform preview bindings for the isolated x64 worker."""

from __future__ import annotations

import ctypes
import os
import uuid
from ctypes import wintypes
from pathlib import Path
from typing import Any


from .constants import *  # noqa: F401,F403 - re-exported for existing callers

DLL_NAME = "espclient.dll"
PublishedRule = tuple[int, tuple[str, ...] | None]


class WespError(RuntimeError):
    def __init__(self, message: str, hresult: int | None = None) -> None:
        super().__init__(message)
        self.hresult = hresult


class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def from_uuid(cls, value: uuid.UUID | str) -> "GUID":
        raw = uuid.UUID(str(value)).bytes_le
        return cls.from_buffer_copy(raw)

    def to_uuid(self) -> uuid.UUID:
        return uuid.UUID(bytes_le=bytes(self)[:16])

    def __str__(self) -> str:
        return str(self.to_uuid())


class ClientDescriptor(ctypes.Structure):
    _fields_ = [("id", GUID), ("name", ctypes.c_wchar_p),
                ("altitude", ctypes.c_wchar_p)]


class EventQueueDescriptor(ctypes.Structure):
    _fields_ = [("id", GUID), ("type", ctypes.c_uint32),
                ("lifetime", ctypes.c_uint32), ("capacity", ctypes.c_uint32),
                ("version", ctypes.c_uint32)]


class RuleDescriptor(ctypes.Structure):
    _fields_ = [
        ("id", GUID),
        ("order_group", ctypes.c_uint64),
        ("lifetime", ctypes.c_uint32),
        ("rule_flags", ctypes.c_uint32),
        ("event_type", ctypes.c_uint32),
        # ESP_RULE_CONFIG.EventConfig: Filter at +0x28, ContextConfig at +0x30,
        # PropertiesCount/Properties at +0x40/+0x48, BindingsCount/Bindings at
        # +0x50/+0x58, EventTypeConfig pointer at +0x60.
        ("reserved_24", ctypes.c_ubyte * 0x3C),
        ("event_config", ctypes.c_void_p),
        ("reserved_68", ctypes.c_ubyte * 0x3D8),
        ("modification", ctypes.c_uint32),
        ("reserved_444", ctypes.c_ubyte * 0x0C),
        ("action", ctypes.c_uint32),
        ("reserved_454", ctypes.c_uint32),
        ("action_object", ctypes.c_void_p),
        ("reserved_460", ctypes.c_uint64),
    ]

    def set_event_filter(self, filter_handle: Any) -> None:
        """Set ESP_RULE_CONFIG.EventConfig.Filter (offset 0x28).

        The rest of EventConfig is intentionally left zeroed so the rule
        matches all events of ``event_type`` that also pass this filter.
        """
        pointer = filter_handle.value if hasattr(filter_handle, "value") else filter_handle
        ctypes.c_void_p.from_address(ctypes.addressof(self) + 0x28).value = pointer

    def set_block(self, queue_handle: Any, reason: int = BLOCK_REASON_VIRUS_INFECTED) -> None:
        """Configure a BLOCK rule.

        ESP_RULE_ACTION_BLOCK stores ESP_BLOCK_INFO in the action union:
        Reason at +0x458, padding, AsyncEventQueue at +0x460.
        """
        queue = queue_handle.value if hasattr(queue_handle, "value") else queue_handle
        ctypes.c_uint32.from_address(ctypes.addressof(self) + 0x458).value = int(reason)
        ctypes.c_void_p.from_address(ctypes.addressof(self) + 0x460).value = queue


class RuleUpdateValue(ctypes.Union):
    _fields_ = [("rule", ctypes.c_void_p), ("rule_id", GUID)]


class RuleUpdate(ctypes.Structure):
    _anonymous_ = ("value",)
    _fields_ = [("operation", ctypes.c_uint32), ("value", RuleUpdateValue)]


class Property(ctypes.Structure):
    _fields_ = [("id", ctypes.c_uint32), ("type", ctypes.c_uint32),
                ("value", ctypes.c_uint64)]


class PropertyQuery(ctypes.Structure):
    _fields_ = [("count", ctypes.c_uint32), ("reserved", ctypes.c_uint32),
                ("properties", ctypes.POINTER(Property))]


class EventObjectInfo(ctypes.Structure):
    _fields_ = [("object", ctypes.c_void_p), ("query", PropertyQuery)]


class FileObjectInfo(ctypes.Structure):
    _fields_ = [("object_info", EventObjectInfo),
                ("transaction_info", ctypes.c_void_p),
                ("target_object_type", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
                ("target_object_info", ctypes.c_void_p)]


class ProcessInfo(ctypes.Structure):
    _fields_ = [("object_info", EventObjectInfo), ("token_info", ctypes.c_void_p),
                ("image_file_info", ctypes.c_void_p),
                ("parent_process_info", ctypes.c_void_p)]


class ThreadInfo(ctypes.Structure):
    _fields_ = [("object_info", EventObjectInfo), ("token_info", ctypes.c_void_p),
                ("owning_process_info", ctypes.c_void_p)]


class UnicodeString(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint16), ("buffer", ctypes.c_void_p)]


class ProcessCreateParameters(ctypes.Structure):
    _fields_ = [("process", ProcessInfo), ("file_object", FileObjectInfo),
                ("original_command_line", UnicodeString),
                ("creating_thread", ThreadInfo)]


class ProcessTerminateParameters(ctypes.Structure):
    _fields_ = [("process", ProcessInfo)]


class ProcessLoadImageParameters(ctypes.Structure):
    _fields_ = [("process", ProcessInfo), ("image_file", FileObjectInfo),
                ("image_base", ctypes.c_uint64)]


class NotificationDataV1(ctypes.Structure):
    _fields_ = [("event_id", ctypes.c_uint64), ("rule_id", GUID),
                ("rule_action", ctypes.c_uint32),
                ("notification_flags", ctypes.c_uint32),
                ("current_thread", ctypes.c_ubyte * 40),
                ("current_process", ctypes.c_ubyte * 48),
                ("event_type", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
                ("client_query", PropertyQuery),
                ("event_query", PropertyQuery),
                ("event_parameters", ctypes.c_void_p)]


class EventNotification(ctypes.Structure):
    _fields_ = [("queue_id", GUID), ("version", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
                ("data", ctypes.POINTER(NotificationDataV1))]


class ContextConfig(ctypes.Structure):
    _fields_ = [("count", ctypes.c_uint32), ("updates", ctypes.c_void_p)]


class ObjectConfig(ctypes.Structure):
    _fields_ = [("filter", ctypes.c_void_p), ("context", ContextConfig),
                ("include", ctypes.c_int32), ("bindings_count", ctypes.c_uint32),
                ("bindings", ctypes.c_void_p)]


class ObjectPropertyConfig(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint32), ("object_config", ObjectConfig),
                ("properties_count", ctypes.c_uint32),
                ("properties", ctypes.POINTER(ctypes.c_uint32))]


class VolumeConfig(ctypes.Structure):
    _fields_ = [("volume", ObjectPropertyConfig), ("disk", ObjectPropertyConfig)]


class FileStreamConfig(ctypes.Structure):
    _fields_ = [("stream", ObjectPropertyConfig), ("file", ObjectPropertyConfig),
                ("volume", VolumeConfig)]


class ProcessConfig(ctypes.Structure):
    _fields_ = [("process", ObjectPropertyConfig), ("token", ObjectPropertyConfig),
                ("image", FileStreamConfig), ("parent", ctypes.c_void_p)]


class ThreadConfig(ctypes.Structure):
    _fields_ = [("thread", ObjectPropertyConfig), ("token", ObjectPropertyConfig),
                ("owner", ProcessConfig)]


class FileObjectConfig(ctypes.Structure):
    # The inactive target union is sized and aligned by its largest member.
    _fields_ = [("file", ObjectPropertyConfig), ("transaction", ObjectPropertyConfig),
                ("target_type", ctypes.c_uint32), ("target", FileStreamConfig)]


class IntegerConfig(ctypes.Structure):
    _fields_ = [("filter", ctypes.c_void_p), ("binding", ctypes.c_uint64)]


class StringConfig(ctypes.Structure):
    _fields_ = [*IntegerConfig._fields_, ("include", ctypes.c_int32)]


class BinaryConfig(ctypes.Structure):
    _fields_ = [*IntegerConfig._fields_, ("include", wintypes.BOOL)]


class PathConfig(ctypes.Structure):
    _fields_ = [*IntegerConfig._fields_, ("include", wintypes.BOOL), ("format", ctypes.c_uint32)]


class ProcessCreateConfig(ctypes.Structure):
    _fields_ = [("process", ProcessConfig), ("file_object", FileObjectConfig),
                ("original_command_line", StringConfig), ("creating_thread", ThreadConfig)]


class ProcessLoadImageConfig(ctypes.Structure):
    _fields_ = [("process", ProcessConfig), ("image_file", FileObjectConfig),
                ("image_base", IntegerConfig), ("image_base_basic", StringConfig),
                ("mapped_file_path", PathConfig), ("image_size", IntegerConfig),
                ("properties", IntegerConfig)]


class IoOperationConfig(ctypes.Structure):
    _fields_ = [("flags", IntegerConfig), ("thread", ThreadConfig),
                ("process", ProcessConfig), ("file_object", FileObjectConfig),
                ("irp_flags", IntegerConfig), ("operation_flags", IntegerConfig),
                ("kernel_mode", IntegerConfig), ("priority", IntegerConfig)]


class VolumeMountConfig(ctypes.Structure):
    _fields_ = [("io", IoOperationConfig), ("volume", VolumeConfig),
                ("device_type", IntegerConfig)]


class VolumeFsctlConfig(ctypes.Structure):
    _fields_ = [("io", IoOperationConfig), ("volume", VolumeConfig),
                ("control_code", IntegerConfig), ("input_size", IntegerConfig),
                ("input_buffer", BinaryConfig)]


class BootConfig(ctypes.Structure):
    _fields_ = [("image_flags", IntegerConfig), ("image_path", PathConfig),
                ("registry_path", PathConfig), ("publisher", StringConfig),
                ("issuer", StringConfig), ("image_hash_size", IntegerConfig),
                ("image_hash", BinaryConfig), ("thumbprint_size", IntegerConfig),
                ("thumbprint", BinaryConfig), ("image_algorithm", IntegerConfig),
                ("thumbprint_algorithm", IntegerConfig)]


class IoOperation(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint32), ("thread", ctypes.c_void_p),
                ("process", ctypes.c_void_p), ("file_object", ctypes.c_void_p),
                ("irp_flags", ctypes.c_uint32), ("operation_flags", ctypes.c_uint8),
                ("kernel_mode", ctypes.c_int32), ("priority", ctypes.c_uint32)]


class VolumeInfo(ctypes.Structure):
    _fields_ = [("object_info", EventObjectInfo), ("disk", ctypes.c_void_p)]


class VolumeMountParameters(ctypes.Structure):
    _fields_ = [("io", IoOperation), ("volume", VolumeInfo), ("device_type", ctypes.c_uint32)]


class VolumeFsctlParameters(ctypes.Structure):
    _fields_ = [("io", IoOperation), ("volume", VolumeInfo),
                ("control_code", ctypes.c_uint32), ("input_size", ctypes.c_uint32),
                ("input_buffer", ctypes.c_void_p)]


class EventPath(ctypes.Structure):
    _fields_ = [("format", ctypes.c_uint32), ("text", UnicodeString)]


class BootParameters(ctypes.Structure):
    _fields_ = [("image_flags", ctypes.c_uint32), ("image_path", EventPath),
                ("registry_path", EventPath), ("publisher", UnicodeString),
                ("issuer", UnicodeString), ("image_hash_size", ctypes.c_uint32),
                ("image_hash", ctypes.c_void_p), ("thumbprint_size", ctypes.c_uint32),
                ("thumbprint", ctypes.c_void_p), ("image_algorithm", ctypes.c_uint32),
                ("thumbprint_algorithm", ctypes.c_uint32)]


# ---------------------------------------------------------------------------
# Official filter / collection / context-key structures (preview 2026-11)
# ---------------------------------------------------------------------------
class StringValueSourceUnion(ctypes.Union):
    _fields_ = [("raw", UnicodeString), ("binding_key", ctypes.c_uint64)]


class StringValueSource(ctypes.Structure):
    _fields_ = [("source_type", ctypes.c_uint32),
                ("case_sensitive", wintypes.BOOL),
                ("u", StringValueSourceUnion)]


class StringComparisonUnion(ctypes.Union):
    _fields_ = [("value", StringValueSource), ("collection", ctypes.c_void_p)]


class StringComparison(ctypes.Structure):
    _fields_ = [("comparison_type", ctypes.c_uint32), ("u", StringComparisonUnion)]


class NumericalTransform(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint32), ("value", ctypes.c_uint64)]


class NumericalTransformList(ctypes.Structure):
    _fields_ = [("count", ctypes.c_uint32),
                ("transforms", ctypes.POINTER(NumericalTransform))]


class IntegerValueSourceUnion(ctypes.Union):
    _fields_ = [("raw", ctypes.c_uint64), ("binding_key", ctypes.c_uint64)]


class IntegerValueSource(ctypes.Structure):
    _fields_ = [("source_type", ctypes.c_uint32),
                ("transform_list", NumericalTransformList),
                ("u", IntegerValueSourceUnion)]


class IntegerComparisonUnion(ctypes.Union):
    _fields_ = [("value", IntegerValueSource), ("collection", ctypes.c_void_p)]


class IntegerComparison(ctypes.Structure):
    _fields_ = [("comparison_type", ctypes.c_uint32),
                ("lhs_transform_list", NumericalTransformList),
                ("u", IntegerComparisonUnion)]


class BoolComparisonUnion(ctypes.Union):
    _fields_ = [("raw", wintypes.BOOL), ("binding_key", ctypes.c_uint64)]


class BoolComparison(ctypes.Structure):
    _fields_ = [("comparison_type", ctypes.c_uint32),
                ("source_type", ctypes.c_uint32),
                ("u", BoolComparisonUnion)]


class Buffer(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]


class ContextKeyUpdateValue(ctypes.Union):
    _fields_ = [("integer", ctypes.c_uint64), ("string", UnicodeString),
                ("binary", Buffer), ("binding_key", ctypes.c_uint64)]


class ContextKeyUpdate(ctypes.Structure):
    _fields_ = [("context_key", ctypes.c_uint32), ("lifetime", ctypes.c_uint32),
                ("update_type", ctypes.c_uint32), ("flags", ctypes.c_uint32),
                ("transform_type", ctypes.c_uint32), ("value_type", ctypes.c_uint32),
                ("value", ContextKeyUpdateValue)]


class ContextKeyInfoValue(ctypes.Union):
    _fields_ = [("integer", ctypes.c_uint64), ("string", UnicodeString),
                ("binary", Buffer)]


class ContextKeyInfo(ctypes.Structure):
    _fields_ = [("context_key", ctypes.c_uint32), ("lifetime", ctypes.c_uint32),
                ("value_type", ctypes.c_uint32), ("reserved", ctypes.c_uint32),
                ("value", ContextKeyInfoValue)]


class CollectionDescriptor(ctypes.Structure):
    _fields_ = [("id", GUID), ("type", ctypes.c_uint32),
                ("lifetime", ctypes.c_uint32), ("string_flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32)]


class CollectionEntry(ctypes.Union):
    _fields_ = [("integer", ctypes.c_uint64), ("string", UnicodeString),
                ("binary", Buffer)]


class CollectionUpdateEntry(ctypes.Structure):
    _fields_ = [("update_type", ctypes.c_uint32), ("entry", CollectionEntry)]


class ObTargetConfigUnion(ctypes.Union):
    _fields_ = [("thread", ThreadConfig), ("process", ProcessConfig),
                ("desktop", ObjectPropertyConfig)]


class ObCreateHandleConfig(ctypes.Structure):
    _fields_ = [("target_object_type", ctypes.c_uint32),
                ("target", ObTargetConfigUnion),
                ("kernel_handle", IntegerConfig),
                ("desired_access", IntegerConfig),
                ("original_desired_access", IntegerConfig)]


class ObDuplicateHandleConfig(ctypes.Structure):
    _fields_ = [("target_object_type", ctypes.c_uint32),
                ("target", ObTargetConfigUnion),
                ("source_process", ProcessConfig),
                ("target_process", ProcessConfig),
                ("kernel_handle", IntegerConfig),
                ("desired_access", IntegerConfig),
                ("original_desired_access", IntegerConfig)]


class ThreadCreateConfig(ctypes.Structure):
    _fields_ = [("thread", ThreadConfig), ("flags", IntegerConfig)]


def make_string_comparison(
    value: str,
    *,
    comparison_type: int = STRING_COMPARISON_TYPE_EQUALS,
    case_sensitive: bool = False,
) -> tuple[StringComparison, tuple[Any, ...]]:
    """Build ESP_STRING_COMPARISON with embedded ESP_UNICODE_STRING source."""
    encoded = value.encode("utf-16-le") if value else b""
    buffer = ctypes.create_string_buffer(encoded) if encoded else None
    text = UnicodeString(len(encoded), ctypes.addressof(buffer) if buffer else None)
    comparison = StringComparison(comparison_type=comparison_type)
    comparison.u.value.source_type = VALUE_SOURCE_TYPE_RAW
    comparison.u.value.case_sensitive = 1 if case_sensitive else 0
    comparison.u.value.u.raw = text
    return comparison, tuple(item for item in (buffer,) if item is not None)


def make_pattern_comparison(value: str, *, case_sensitive: bool = False
                            ) -> tuple[StringComparison, tuple[Any, ...]]:
    return make_string_comparison(
        value, comparison_type=STRING_COMPARISON_TYPE_PATTERN_MATCH,
        case_sensitive=case_sensitive)


def make_integer_comparison(
    raw: int,
    *,
    comparison_type: int = INTEGER_COMPARISON_TYPE_EQUALS,
) -> IntegerComparison:
    comparison = IntegerComparison(comparison_type=comparison_type)
    comparison.lhs_transform_list.count = 0
    comparison.lhs_transform_list.transforms = None
    comparison.u.value.source_type = VALUE_SOURCE_TYPE_RAW
    comparison.u.value.transform_list.count = 0
    comparison.u.value.transform_list.transforms = None
    comparison.u.value.u.raw = int(raw) & 0xFFFFFFFFFFFFFFFF
    return comparison


def make_bool_comparison(raw: bool,
                         *, comparison_type: int = BOOL_COMPARISON_TYPE_EQUALS
                         ) -> BoolComparison:
    comparison = BoolComparison(comparison_type=comparison_type,
                                source_type=VALUE_SOURCE_TYPE_RAW)
    comparison.u.raw = 1 if raw else 0
    return comparison


HRESULT = ctypes.c_int32
CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)
QUEUE_STATE_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.c_uint32, ctypes.c_void_p,
                                          ctypes.c_void_p)


def _ensure_sizes() -> None:
    expected = {
        ClientDescriptor: 0x20,
        EventQueueDescriptor: 0x20,
        ProcessCreateConfig: 0x530,
        ProcessLoadImageConfig: 0x370,
        ProcessInfo: 0x30,
        ThreadInfo: 0x28,
        ProcessCreateParameters: 0x98,
        RuleDescriptor: 0x468,
        RuleUpdate: 0x18,
        Property: 0x10,
        PropertyQuery: 0x10,
        EventObjectInfo: 0x18,
        FileObjectInfo: 0x30,
        NotificationDataV1: 0xA8,
        EventNotification: 0x20,
        ObjectPropertyConfig: 0x40,
        IoOperationConfig: 0x568,
        VolumeConfig: 0x80,
        VolumeMountConfig: 0x5F8,
        VolumeFsctlConfig: 0x620,
        BootConfig: 0xE0,
        StringValueSource: 0x18,
        StringComparison: 0x20,
        IntegerValueSource: 0x20,
        IntegerComparison: 0x38,
        BoolComparison: 0x10,
        ContextKeyUpdate: 0x28,
        ContextKeyInfo: 0x20,
        CollectionDescriptor: 0x20,
        CollectionUpdateEntry: 0x18,
        ObCreateHandleConfig: 0x240,
        ObDuplicateHandleConfig: 0x550,
        ThreadCreateConfig: 0x218,
        IoOperation: 0x30,
        VolumeInfo: 0x20,
        VolumeMountParameters: 0x58,
        VolumeFsctlParameters: 0x60,
        BootParameters: 0x80,
    }
    for cls, size in expected.items():
        actual = ctypes.sizeof(cls)
        if actual != size:
            raise WespError(f"{cls.__name__} layout mismatch: {actual:#x} != {size:#x}")


class WespApi:
    """Thin ctypes wrapper around espclient.dll."""

    def __init__(self, dll_path: str | Path | None = None) -> None:
        _ensure_sizes()
        path = str(dll_path or Path(os.environ.get("SystemRoot", r"C:\Windows")) /
                   "System32" / DLL_NAME)
        if not Path(path).is_file():
            raise WespError(f"未找到 {path}")
        self.dll_path = path
        try:
            self._dll = ctypes.WinDLL(path)
        except OSError as exc:
            raise WespError(f"加载 espclient.dll 失败: {exc}") from exc
        self._official_cache: dict[str, Any] = {}
        self._bind()

    def _fn(self, name: str) -> Any:
        fn = getattr(self._dll, name, None)
        if fn is None:
            raise WespError(f"espclient.dll 缺少导出 {name}")
        return fn

    def _official(self, name: str, argtypes: list[Any] | None = None,
                  restype: Any = None) -> Any:
        """Bind an official export lazily and cache its ctypes prototype."""
        if name in self._official_cache:
            return self._official_cache[name]
        fn = self._fn(name)
        if argtypes is not None:
            fn.argtypes = argtypes
        fn.restype = HRESULT if restype is None else restype
        self._official_cache[name] = fn
        return fn

    def export_coverage(self) -> dict[str, Any]:
        """Report which documented espclient.dll exports are available."""
        present: list[str] = []
        missing: list[str] = []
        for name in REQUIRED_EXPORTS:
            try:
                getattr(self._dll, name)
            except (AttributeError, OSError):
                missing.append(name)
            else:
                present.append(name)
        return {"required": len(REQUIRED_EXPORTS), "available": len(present),
                "present": present, "missing": missing}

    def has_export(self, name: str) -> bool:
        try:
            getattr(self._dll, name)
            return True
        except (AttributeError, OSError):
            return False

    def _hresult(self, name: str, *args: Any) -> None:
        fn = self._fn(name)
        fn.restype = HRESULT
        result = int(fn(*args))
        if result < 0:
            code = result & 0xFFFFFFFF
            raise WespError(f"{name} 失败: HRESULT 0x{code:08X}", code)

    def _bind(self) -> None:
        self.register_client = self._fn("EspRegisterClient")
        self.register_client.argtypes = [ctypes.POINTER(ClientDescriptor)]
        self.unregister_client = self._fn("EspUnregisterClient")
        self.unregister_client.argtypes = [ctypes.POINTER(GUID)]
        self._enumerate_clients_fn = self._fn("EspEnumerateRegisteredClients")
        self._enumerate_clients_fn.argtypes = [ctypes.POINTER(ctypes.c_uint32),
                                               ctypes.POINTER(ctypes.POINTER(GUID))]
        self.free_memory = self._fn("EspFreeMemory")
        self.free_memory.argtypes = [ctypes.c_void_p]
        self.connect_client = self._fn("EspConnectClient")
        self.connect_client.argtypes = [ctypes.POINTER(GUID),
                                        ctypes.POINTER(ctypes.c_void_p)]
        self.disconnect_client = self._fn("EspDisconnectClient")
        self.disconnect_client.argtypes = [ctypes.c_void_p]
        self.create_event_queue = self._fn("EspCreateEventQueue")
        self.create_event_queue.argtypes = [ctypes.c_void_p,
                                            ctypes.POINTER(EventQueueDescriptor),
                                            ctypes.POINTER(ctypes.c_void_p)]
        self.close_event_queue = self._fn("EspCloseEventQueue")
        self.close_event_queue.argtypes = [ctypes.c_void_p]
        self.connect_queue = self._fn("EspConnectEventQueueWithCallback")
        self.connect_queue.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                       CALLBACK, ctypes.c_void_p]
        self.disconnect_queue = self._fn("EspDisconnectEventQueue")
        self.disconnect_queue.argtypes = [ctypes.c_void_p]
        self.create_rule = self._fn("EspCreateRule")
        self.create_rule.argtypes = [ctypes.c_void_p,
                                     ctypes.POINTER(ctypes.c_void_p)]
        self.close_rule = self._fn("EspCloseRule")
        self.close_rule.argtypes = [ctypes.c_void_p]
        self.update_rules = self._fn("EspUpdateRules")
        self.update_rules.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                      ctypes.c_uint32,
                                      ctypes.POINTER(RuleUpdate)]
        self.allocate_notification = self._fn("EspAllocateEventNotification")
        self.allocate_notification.argtypes = []
        self.allocate_notification.restype = ctypes.c_void_p
        self.arm_notification = self._fn("EspArmEventNotification")
        self.arm_notification.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.complete_notification = self._fn("EspCompleteEventNotification")
        self.complete_notification.argtypes = [ctypes.c_void_p]
        self.free_notification = self._fn("EspFreeEventNotification")
        self.free_notification.argtypes = [ctypes.c_void_p]
        self.free_notification.restype = None
        self.free_memory.restype = None
        for name in ("register_client", "unregister_client", "connect_client",
                     "disconnect_client", "create_event_queue", "close_event_queue",
                     "connect_queue", "disconnect_queue", "create_rule", "close_rule",
                     "update_rules", "arm_notification", "complete_notification"):
            getattr(self, name).restype = HRESULT

    def register(self, client_id: uuid.UUID | str, name: str,
                 altitude: str) -> uuid.UUID:
        guid = GUID.from_uuid(client_id)
        descriptor = ClientDescriptor(guid, name, altitude)
        self._hresult("EspRegisterClient", ctypes.byref(descriptor))
        return client_id if isinstance(client_id, uuid.UUID) else uuid.UUID(str(client_id))

    def unregister(self, client_id: uuid.UUID | str) -> None:
        guid = GUID.from_uuid(client_id)
        self._hresult("EspUnregisterClient", ctypes.byref(guid))

    def enumerate_clients(self) -> list[str]:
        count = ctypes.c_uint32(0)
        pointer = ctypes.POINTER(GUID)()
        self._enumerate_clients_fn.restype = HRESULT
        result_hr = int(self._enumerate_clients_fn(ctypes.byref(count),
                                                   ctypes.byref(pointer)))
        if result_hr < 0:
            raise WespError(f"EspEnumerateRegisteredClients 失败: HRESULT 0x{result_hr & 0xFFFFFFFF:08X}")
        result: list[str] = []
        try:
            for index in range(int(count.value)):
                result.append(str(pointer[index]))
        finally:
            if pointer:
                self.free_memory(pointer)
        return result

    def connect(self, client_id: uuid.UUID | str) -> ctypes.c_void_p:
        guid = GUID.from_uuid(client_id)
        handle = ctypes.c_void_p()
        self._hresult("EspConnectClient", ctypes.byref(guid), ctypes.byref(handle))
        return handle

    def disconnect(self, handle: ctypes.c_void_p) -> None:
        self._hresult("EspDisconnectClient", handle)

    def event_capabilities(self, client: ctypes.c_void_p, event_type: int) -> int:
        caps = ctypes.c_uint32()
        fn = self._fn("EspGetEventCapabilities")
        fn.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
        self._hresult("EspGetEventCapabilities", client, event_type, ctypes.byref(caps))
        return caps.value

    def volume_property_supported(self, client: ctypes.c_void_p, prop: int) -> bool:
        supported = wintypes.BOOL()
        fn = self._fn("EspIsVolumePropertySupported")
        fn.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(wintypes.BOOL)]
        self._hresult("EspIsVolumePropertySupported", client, prop, ctypes.byref(supported))
        return bool(supported.value)

    # ------------------------------------------------------------------
    # Client lifecycle and enumeration (wesp-clients)
    # ------------------------------------------------------------------
    def enumerate_connected_clients(self) -> list[str]:
        return _enumerate_guid_array(self, "EspEnumerateConnectedClients")

    def query_client_descriptor(self, client_id: uuid.UUID | str) -> dict[str, Any]:
        guid = GUID.from_uuid(client_id)
        pointer = ctypes.POINTER(ClientDescriptor)()
        fn = self._official("EspQueryClientDescriptor",
                            [ctypes.POINTER(GUID),
                             ctypes.POINTER(ctypes.POINTER(ClientDescriptor))])
        self._hresult("EspQueryClientDescriptor", ctypes.byref(guid),
                      ctypes.byref(pointer))
        if not pointer:
            raise WespError("EspQueryClientDescriptor 返回空描述符")
        try:
            descriptor = pointer.contents
            return {"id": str(descriptor.id), "name": descriptor.name or "",
                    "altitude": descriptor.altitude or ""}
        finally:
            self.free_memory(pointer)

    # ------------------------------------------------------------------
    # Capabilities and property queries (wesp-event-capabilities,
    # wesp-property-queries)
    # ------------------------------------------------------------------
    def capabilities_map(self, client: ctypes.c_void_p,
                         event_types: Any) -> dict[int, dict[str, Any]]:
        result: dict[int, dict[str, Any]] = {}
        for event_type in event_types:
            try:
                mask = self.event_capabilities(client, int(event_type))
            except WespError as exc:
                result[int(event_type)] = {"mask": 0, "names": [],
                                           "error": str(exc),
                                           "hresult": exc.hresult}
            else:
                result[int(event_type)] = {"mask": mask,
                                           "names": capability_names(mask)}
        return result

    def property_supported(self, kind: str, client: ctypes.c_void_p, prop: int) -> bool:
        fn_name = _PROPERTY_SUPPORT_FUNCS.get(kind)
        if fn_name is None:
            raise WespError(f"未知的 WESP 属性对象类型: {kind}")
        supported = wintypes.BOOL()
        fn = self._official(fn_name, [ctypes.c_void_p, ctypes.c_uint32,
                                      ctypes.POINTER(wintypes.BOOL)])
        self._hresult(fn_name, client, int(prop), ctypes.byref(supported))
        return bool(supported.value)

    def query_properties(self, kind: str, event_object: ctypes.c_void_p | Any,
                         prop_ids: list[int] | tuple[int, ...]) -> list[dict[str, Any]]:
        """Query typed properties and copy values before freeing WESP memory."""
        fn_name = _PROPERTY_QUERY_FUNCS.get(kind)
        if fn_name is None:
            raise WespError(f"未知的 WESP 属性对象类型: {kind}")
        ids = [int(prop) for prop in prop_ids]
        if not ids:
            return []
        id_array = (ctypes.c_uint32 * len(ids))(*ids)
        pointer = ctypes.POINTER(Property)()
        fn = self._official(fn_name, [ctypes.c_void_p, ctypes.c_uint32,
                                      ctypes.POINTER(ctypes.c_uint32),
                                      ctypes.POINTER(ctypes.POINTER(Property))])
        handle = event_object.value if isinstance(event_object, ctypes.c_void_p) else event_object
        self._hresult(fn_name, handle, len(ids), id_array, ctypes.byref(pointer))
        if not pointer:
            return []
        try:
            count = min(len(ids), 256)
            rows = (Property * count).from_address(ctypes.addressof(pointer.contents))
            return [decode_property(row) for row in rows]
        finally:
            self.free_memory(pointer)

    # ------------------------------------------------------------------
    # Rules (wesp-rule-management)
    # ------------------------------------------------------------------
    def get_rule_id(self, rule: Any) -> str:
        guid = GUID()
        fn = self._official("EspGetRuleId", [ctypes.c_void_p, ctypes.POINTER(GUID)])
        self._hresult("EspGetRuleId", rule, ctypes.byref(guid))
        return str(guid)

    def remove_rules(self, client: ctypes.c_void_p, lifetime: int) -> None:
        fn = self._official("EspRemoveRulesForClient",
                            [ctypes.c_void_p, ctypes.c_uint32])
        self._hresult("EspRemoveRulesForClient", client, int(lifetime))
        del fn

    def remove_all_rules(self, client: ctypes.c_void_p) -> None:
        self._official("EspRemoveAllRulesForClient", [ctypes.c_void_p])
        self._hresult("EspRemoveAllRulesForClient", client)

    def enumerate_rule_ids(self, client: ctypes.c_void_p, lifetime: int) -> list[str]:
        return _enumerate_guid_array(self, "EspEnumerateRuleIds", client, int(lifetime))

    def enumerate_all_rules(self, client: ctypes.c_void_p) -> list[str]:
        return _enumerate_guid_array(self, "EspEnumerateAllRulesForClient", client)

    # ------------------------------------------------------------------
    # Filters (wesp-filter-creation, wesp-common-utilities)
    # ------------------------------------------------------------------
    def _filter_handle(self, name: str, argtypes: list[Any], *args: Any) -> ctypes.c_void_p:
        handle = ctypes.c_void_p()
        fn = self._official(name, [*argtypes, ctypes.POINTER(ctypes.c_void_p)])
        self._hresult(name, *args, ctypes.byref(handle))
        if not handle.value:
            raise WespError(f"{name} 返回空筛选器句柄")
        return handle

    def create_filter(self, comparison_type: int, comparison: Any) -> ctypes.c_void_p:
        return self._filter_handle(
            "EspCreateFilter", [ctypes.c_uint32, ctypes.c_void_p],
            int(comparison_type), ctypes.addressof(comparison))

    def _create_typed_filter(self, name: str, prop_id: int, comparison_type: int,
                             comparison: Any) -> ctypes.c_void_p:
        return self._filter_handle(
            name, [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p],
            int(prop_id), int(comparison_type), ctypes.addressof(comparison))

    def create_thread_filter(self, prop_id: int, comparison_type: int,
                             comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateThreadFilter", prop_id,
                                         comparison_type, comparison)

    def create_process_filter(self, prop_id: int, comparison_type: int,
                              comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateProcessFilter", prop_id,
                                         comparison_type, comparison)

    def create_file_stream_filter(self, prop_id: int, comparison_type: int,
                                  comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateFileStreamFilter", prop_id,
                                         comparison_type, comparison)

    def create_file_filter(self, prop_id: int, comparison_type: int,
                           comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateFileFilter", prop_id,
                                         comparison_type, comparison)

    def create_file_object_filter(self, prop_id: int, comparison_type: int,
                                  comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateFileObjectFilter", prop_id,
                                         comparison_type, comparison)

    def create_volume_filter(self, prop_id: int, comparison_type: int,
                             comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateVolumeFilter", prop_id,
                                         comparison_type, comparison)

    def create_disk_filter(self, prop_id: int, comparison_type: int,
                           comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateDiskFilter", prop_id,
                                         comparison_type, comparison)

    def create_registry_key_filter(self, prop_id: int, comparison_type: int,
                                   comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateRegistryKeyFilter", prop_id,
                                         comparison_type, comparison)

    def create_registry_key_object_filter(self, prop_id: int, comparison_type: int,
                                          comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateRegistryKeyObjectFilter", prop_id,
                                         comparison_type, comparison)

    def create_desktop_filter(self, prop_id: int, comparison_type: int,
                              comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateDesktopFilter", prop_id,
                                         comparison_type, comparison)

    def create_ktm_transaction_filter(self, prop_id: int, comparison_type: int,
                                      comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateKtmTransactionFilter", prop_id,
                                         comparison_type, comparison)

    def create_pipe_filter(self, prop_id: int, comparison_type: int,
                           comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreatePipeFilter", prop_id,
                                         comparison_type, comparison)

    def create_mailslot_filter(self, prop_id: int, comparison_type: int,
                               comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateMailslotFilter", prop_id,
                                         comparison_type, comparison)

    def create_token_filter(self, prop_id: int, comparison_type: int,
                            comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateTokenFilter", prop_id,
                                         comparison_type, comparison)

    def create_client_filter(self, prop_id: int, comparison_type: int,
                             comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateClientFilter", prop_id,
                                         comparison_type, comparison)

    def create_event_filter(self, prop_id: int, comparison_type: int,
                            comparison: Any) -> ctypes.c_void_p:
        return self._create_typed_filter("EspCreateEventFilter", prop_id,
                                         comparison_type, comparison)

    def create_and_filter(self, left: Any, right: Any) -> ctypes.c_void_p:
        return self._filter_handle("EspCreateAndFilter",
                                   [ctypes.c_void_p, ctypes.c_void_p],
                                   _handle_value(left), _handle_value(right))

    def create_or_filter(self, left: Any, right: Any) -> ctypes.c_void_p:
        return self._filter_handle("EspCreateOrFilter",
                                   [ctypes.c_void_p, ctypes.c_void_p],
                                   _handle_value(left), _handle_value(right))

    def create_xor_filter(self, left: Any, right: Any) -> ctypes.c_void_p:
        return self._filter_handle("EspCreateXorFilter",
                                   [ctypes.c_void_p, ctypes.c_void_p],
                                   _handle_value(left), _handle_value(right))

    def create_not_filter(self, handle: Any) -> ctypes.c_void_p:
        return self._filter_handle("EspCreateNotFilter", [ctypes.c_void_p],
                                   _handle_value(handle))

    def close_filter(self, handle: Any) -> None:
        self._official("EspCloseFilter", [ctypes.c_void_p])
        self._hresult("EspCloseFilter", handle)

    def string_matches_pattern(self, text: str, pattern: str) -> bool:
        left, keep_left = make_string_comparison(text)
        right, keep_right = make_string_comparison(pattern)
        matches = wintypes.BOOL()
        fn = self._official(
            "EspStringMatchesPattern",
            [ctypes.POINTER(UnicodeString), ctypes.POINTER(UnicodeString),
             ctypes.POINTER(wintypes.BOOL)])
        self._hresult("EspStringMatchesPattern",
                      ctypes.byref(left.u.value.u.raw),
                      ctypes.byref(right.u.value.u.raw), ctypes.byref(matches))
        assert keep_left is not None and keep_right is not None
        return bool(matches.value)

    # ------------------------------------------------------------------
    # Collections (wesp-collection-management, wesp-collection-updates)
    # ------------------------------------------------------------------
    def create_collection(self, client: ctypes.c_void_p,
                          descriptor: CollectionDescriptor) -> ctypes.c_void_p:
        handle = ctypes.c_void_p()
        fn = self._official("EspCreateCollection",
                            [ctypes.c_void_p,
                             ctypes.POINTER(CollectionDescriptor),
                             ctypes.POINTER(ctypes.c_void_p)])
        self._hresult("EspCreateCollection", client, ctypes.byref(descriptor),
                      ctypes.byref(handle))
        return handle

    def open_collection(self, client: ctypes.c_void_p,
                        collection_id: uuid.UUID | str) -> ctypes.c_void_p:
        guid = GUID.from_uuid(collection_id)
        handle = ctypes.c_void_p()
        fn = self._official("EspOpenCollection",
                            [ctypes.c_void_p, ctypes.POINTER(GUID),
                             ctypes.POINTER(ctypes.c_void_p)])
        self._hresult("EspOpenCollection", client, ctypes.byref(guid),
                      ctypes.byref(handle))
        return handle

    def close_collection(self, collection: Any) -> None:
        self._official("EspCloseCollection", [ctypes.c_void_p])
        self._hresult("EspCloseCollection", collection)

    def get_collection_id(self, collection: Any) -> str:
        guid = GUID()
        self._official("EspGetCollectionId", [ctypes.c_void_p, ctypes.POINTER(GUID)])
        self._hresult("EspGetCollectionId", collection, ctypes.byref(guid))
        return str(guid)

    def get_collection_type(self, collection: Any) -> int:
        kind = ctypes.c_uint32()
        self._official("EspGetCollectionType",
                       [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)])
        self._hresult("EspGetCollectionType", collection, ctypes.byref(kind))
        return int(kind.value)

    def enumerate_collection_ids(self, client: ctypes.c_void_p, lifetime: int) -> list[str]:
        return _enumerate_guid_array(self, "EspEnumerateCollectionIds", client,
                                     int(lifetime))

    def update_collection(self, collection: Any, flags: int,
                          entries: list[CollectionUpdateEntry] | None = None) -> None:
        items = list(entries or [])
        array = (CollectionUpdateEntry * len(items))(*items) if items else None
        fn = self._official("EspUpdateCollection",
                            [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                             ctypes.POINTER(CollectionUpdateEntry)])
        self._hresult("EspUpdateCollection", collection, int(flags), len(items),
                      array if array is not None else None)

    def enumerate_collection_entries(self, collection: Any, collection_type: int = 0
                                     ) -> list[Any]:
        count = ctypes.c_uint32(0)
        pointer = ctypes.POINTER(CollectionEntry)()
        fn = self._official(
            "EspEnumerateCollectionEntries",
            [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32),
             ctypes.POINTER(ctypes.POINTER(CollectionEntry))])
        self._hresult("EspEnumerateCollectionEntries", collection,
                      ctypes.byref(count), ctypes.byref(pointer))
        if not pointer or not count.value:
            return []
        try:
            rows = (CollectionEntry * min(int(count.value), 65536)).from_address(
                ctypes.addressof(pointer.contents))
            return [decode_collection_entry(row, collection_type) for row in rows]
        finally:
            self.free_memory(pointer)

    # ------------------------------------------------------------------
    # Context keys (wesp-context-key-management)
    # ------------------------------------------------------------------
    def set_client_context_key(self, client: ctypes.c_void_p,
                               update: ContextKeyUpdate) -> None:
        self._official("EspSetClientContextKey",
                       [ctypes.c_void_p, ctypes.POINTER(ContextKeyUpdate)])
        self._hresult("EspSetClientContextKey", client, ctypes.byref(update))

    def set_event_object_context_key(self, event_object: Any,
                                     update: ContextKeyUpdate) -> None:
        self._official("EspSetEventObjectContextKey",
                       [ctypes.c_void_p, ctypes.POINTER(ContextKeyUpdate)])
        self._hresult("EspSetEventObjectContextKey", event_object,
                      ctypes.byref(update))

    def enumerate_client_context_keys(self, client: ctypes.c_void_p) -> list[dict[str, Any]]:
        return self._enumerate_context_keys("EspEnumerateAllClientContextKeys", client)

    def enumerate_event_object_context_keys(self, event_object: Any) -> list[dict[str, Any]]:
        return self._enumerate_context_keys("EspEnumerateAllEventObjectContextKeys",
                                            event_object)

    def _enumerate_context_keys(self, name: str, handle: Any) -> list[dict[str, Any]]:
        count = ctypes.c_uint32(0)
        pointer = ctypes.POINTER(ContextKeyInfo)()
        self._official(name, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32),
                              ctypes.POINTER(ctypes.POINTER(ContextKeyInfo))])
        self._hresult(name, handle, ctypes.byref(count), ctypes.byref(pointer))
        if not pointer or not count.value:
            return []
        try:
            rows = (ContextKeyInfo * min(int(count.value), 4096)).from_address(
                ctypes.addressof(pointer.contents))
            return [decode_context_key(row) for row in rows]
        finally:
            self.free_memory(pointer)

    # ------------------------------------------------------------------
    # Event object references (wesp-event-object-references)
    # ------------------------------------------------------------------
    def _object_ref(self, name: str, argtypes: list[Any], *args: Any) -> ctypes.c_void_p:
        handle = ctypes.c_void_p()
        self._official(name, [*argtypes, ctypes.POINTER(ctypes.c_void_p)])
        self._hresult(name, *args, ctypes.byref(handle))
        return handle

    def create_event_object_reference(self, event_object: Any) -> ctypes.c_void_p:
        return self._object_ref("EspCreateEventObjectReference",
                                [ctypes.c_void_p], event_object)

    def create_event_object_reference_by_id(self, client: ctypes.c_void_p,
                                            object_id: int) -> ctypes.c_void_p:
        return self._object_ref("EspCreateEventObjectReferenceById",
                                [ctypes.c_void_p, ctypes.c_uint64], client, object_id)

    def duplicate_event_object_reference(self, ref: Any) -> ctypes.c_void_p:
        return self._object_ref("EspDuplicateEventObjectReference",
                                [ctypes.c_void_p], ref)

    def close_event_object_reference(self, ref: Any) -> None:
        self._official("EspCloseEventObjectReference", [ctypes.c_void_p])
        self._hresult("EspCloseEventObjectReference", ref)

    def get_event_object_id(self, event_object: Any) -> int:
        object_id = ctypes.c_uint64()
        self._official("EspGetEventObjectId",
                       [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64)])
        self._hresult("EspGetEventObjectId", event_object, ctypes.byref(object_id))
        return int(object_id.value)

    def get_event_object_type(self, event_object: Any) -> int:
        kind = ctypes.c_uint32()
        self._official("EspGetEventObjectType",
                       [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)])
        self._hresult("EspGetEventObjectType", event_object, ctypes.byref(kind))
        return int(kind.value)

    def get_event_object_from_reference(self, ref: Any) -> ctypes.c_void_p:
        event_object = ctypes.c_void_p()
        self._official("EspGetEventObjectFromReference",
                       [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)])
        self._hresult("EspGetEventObjectFromReference", ref,
                      ctypes.byref(event_object))
        return event_object

    def create_process_reference(self, client: ctypes.c_void_p,
                                 pid: int) -> ctypes.c_void_p:
        return self._object_ref("EspCreateProcessReference",
                                [ctypes.c_void_p, ctypes.c_uint32], client, int(pid))

    def create_thread_reference(self, client: ctypes.c_void_p,
                                tid: int) -> ctypes.c_void_p:
        return self._object_ref("EspCreateThreadReference",
                                [ctypes.c_void_p, ctypes.c_uint32], client, int(tid))

    def create_registry_key_reference(self, client: ctypes.c_void_p,
                                      path: str) -> ctypes.c_void_p:
        esp_path, keep = make_esp_path(path)
        try:
            return self._object_ref(
                "EspCreateRegistryKeyReference",
                [ctypes.c_void_p, ctypes.POINTER(EventPath)], client,
                ctypes.byref(esp_path))
        finally:
            del keep

    def create_pipe_reference(self, client: ctypes.c_void_p,
                              path: str) -> ctypes.c_void_p:
        esp_path, keep = make_esp_path(path)
        try:
            return self._object_ref(
                "EspCreatePipeReference",
                [ctypes.c_void_p, ctypes.POINTER(EventPath)], client,
                ctypes.byref(esp_path))
        finally:
            del keep

    def create_mailslot_reference(self, client: ctypes.c_void_p,
                                  path: str) -> ctypes.c_void_p:
        esp_path, keep = make_esp_path(path)
        try:
            return self._object_ref(
                "EspCreateMailslotReference",
                [ctypes.c_void_p, ctypes.POINTER(EventPath)], client,
                ctypes.byref(esp_path))
        finally:
            del keep

    # ------------------------------------------------------------------
    # Event queue lifecycle (wesp-event-queue-management/-delivery)
    # ------------------------------------------------------------------
    def open_event_queue(self, client: ctypes.c_void_p,
                         queue_id: uuid.UUID | str) -> ctypes.c_void_p:
        guid = GUID.from_uuid(queue_id)
        handle = ctypes.c_void_p()
        self._official("EspOpenEventQueue",
                       [ctypes.c_void_p, ctypes.POINTER(GUID),
                        ctypes.POINTER(ctypes.c_void_p)])
        self._hresult("EspOpenEventQueue", client, ctypes.byref(guid),
                      ctypes.byref(handle))
        return handle

    def get_event_queue_id(self, queue: Any) -> str:
        guid = GUID()
        self._official("EspGetEventQueueId",
                       [ctypes.c_void_p, ctypes.POINTER(GUID)])
        self._hresult("EspGetEventQueueId", queue, ctypes.byref(guid))
        return str(guid)

    def clear_event_queue(self, queue: Any) -> None:
        self._official("EspClearEventQueue", [ctypes.c_void_p])
        self._hresult("EspClearEventQueue", queue)

    def enumerate_event_queue_ids(self, client: ctypes.c_void_p,
                                  lifetime: int) -> list[str]:
        return _enumerate_guid_array(self, "EspEnumerateEventQueueIds", client,
                                     int(lifetime))

    def connect_queue_iocp(self, queue: Any, max_worker_threads: int = 1) -> int:
        handle = wintypes.HANDLE()
        self._official("EspConnectEventQueueWithIocp",
                       [ctypes.c_void_p, ctypes.c_uint32,
                        ctypes.POINTER(wintypes.HANDLE)])
        self._hresult("EspConnectEventQueueWithIocp", queue,
                      max(1, int(max_worker_threads)), ctypes.byref(handle))
        return int(handle.value or 0)

    def set_queue_state_callback(self, queue: Any, callback: Any, context: Any = None,
                                 memory_threshold_percent: int = 80,
                                 recovery_threshold_percent: int = 50) -> None:
        self._official("EspSetEventQueueStateChangeCallback",
                       [ctypes.c_void_p, QUEUE_STATE_CALLBACK, ctypes.c_void_p,
                        ctypes.c_uint8, ctypes.c_uint8])
        self._hresult("EspSetEventQueueStateChangeCallback", queue, callback,
                      context, int(memory_threshold_percent),
                      int(recovery_threshold_percent))

    def remove_queue_state_callback(self, queue: Any) -> None:
        self._official("EspRemoveEventQueueStateChangeCallback",
                       [ctypes.c_void_p])
        self._hresult("EspRemoveEventQueueStateChangeCallback", queue)


_PROPERTY_SUPPORT_FUNCS = {
    "client": "EspIsClientPropertySupported",
    "desktop": "EspIsDesktopPropertySupported",
    "disk": "EspIsDiskPropertySupported",
    "event": "EspIsEventPropertySupported",
    "file_object": "EspIsFileObjectPropertySupported",
    "file": "EspIsFilePropertySupported",
    "file_stream": "EspIsFileStreamPropertySupported",
    "ktm_transaction": "EspIsKtmTransactionPropertySupported",
    "mailslot": "EspIsMailslotPropertySupported",
    "pipe": "EspIsPipePropertySupported",
    "process": "EspIsProcessPropertySupported",
    "registry_key_object": "EspIsRegistryKeyObjectPropertySupported",
    "registry_key": "EspIsRegistryKeyPropertySupported",
    "thread": "EspIsThreadPropertySupported",
    "token": "EspIsTokenPropertySupported",
    "volume": "EspIsVolumePropertySupported",
}

_PROPERTY_QUERY_FUNCS = {
    "client": "EspQueryClientProperties",
    "desktop": "EspQueryDesktopProperties",
    "disk": "EspQueryDiskProperties",
    "file_object": "EspQueryFileObjectProperties",
    "file": "EspQueryFileProperties",
    "file_stream": "EspQueryFileStreamProperties",
    "ktm_transaction": "EspQueryKtmTransactionProperties",
    "mailslot": "EspQueryMailslotProperties",
    "pipe": "EspQueryPipeProperties",
    "process": "EspQueryProcessProperties",
    "registry_key_object": "EspQueryRegistryKeyObjectProperties",
    "registry_key": "EspQueryRegistryKeyProperties",
    "thread": "EspQueryThreadProperties",
    "token": "EspQueryTokenProperties",
    "volume": "EspQueryVolumeProperties",
}


def _handle_value(value: Any) -> Any:
    return value.value if isinstance(value, ctypes.c_void_p) else value


def _enumerate_guid_array(api: WespApi, name: str, *args: Any) -> list[str]:
    count = ctypes.c_uint32(0)
    pointer = ctypes.POINTER(GUID)()
    fn = api._official(name, [*([ctypes.c_void_p] * len(args)),
                              ctypes.POINTER(ctypes.c_uint32),
                              ctypes.POINTER(ctypes.POINTER(GUID))])
    api._hresult(name, *args, ctypes.byref(count), ctypes.byref(pointer))
    if not pointer or not count.value:
        return []
    try:
        return [str(pointer[index]) for index in range(min(int(count.value), 65536))]
    finally:
        del fn
        api.free_memory(pointer)


def make_esp_path(path: str, path_format: int = PATH_FORMAT_DOS
                  ) -> tuple[EventPath, tuple[Any, ...]]:
    encoded = path.encode("utf-16-le") if path else b""
    buffer = ctypes.create_string_buffer(encoded) if encoded else None
    text = UnicodeString(len(encoded), ctypes.addressof(buffer) if buffer else None)
    return EventPath(format=path_format, text=text), tuple(
        item for item in (buffer,) if item is not None)


def decode_property(prop: Property) -> dict[str, Any]:
    """Decode an ESP_PROPERTY without retaining pointers into WESP memory."""
    row: dict[str, Any] = {"id": int(prop.id), "type": int(prop.type),
                           "type_name": VARIANT_TYPE_NAMES.get(int(prop.type), "unknown")}
    kind = int(prop.type)
    value = int(prop.value)
    try:
        if kind == VARIANT_TYPE_ERROR:
            row["error"] = value & 0xFFFFFFFF
        elif kind == VARIANT_TYPE_UNICODE_STRING:
            row["value"] = _read_unicode_string(value)
        elif kind == VARIANT_TYPE_BUFFER:
            if value:
                buffer = Buffer.from_address(value)
                size = min(int(buffer.size), 65536)
                row["value"] = ctypes.string_at(buffer.data, size) if buffer.data else b""
            else:
                row["value"] = b""
        elif kind == VARIANT_TYPE_GUID:
            row["value"] = str(GUID.from_address(value)) if value else None
        elif kind == VARIANT_TYPE_FILE_ID_128:
            row["value"] = ctypes.string_at(value, 16).hex() if value else ""
        elif kind == VARIANT_TYPE_STRING_LIST:
            row["value"] = _read_string_list(value)
        elif kind == VARIANT_TYPE_MEMORY_ADDRESS_BASIC:
            if value:
                base, size = struct_unpack_u64(value, 0), struct_unpack_u64(value, 8)
                row["value"] = {"base": base, "size": size}
            else:
                row["value"] = None
        elif kind in (VARIANT_TYPE_BOOL, VARIANT_TYPE_UINT8, VARIANT_TYPE_UINT16,
                      VARIANT_TYPE_UINT32, VARIANT_TYPE_UINT64, VARIANT_TYPE_INT32,
                      VARIANT_TYPE_NTSTATUS, VARIANT_TYPE_FILETIME,
                      VARIANT_TYPE_SIGNING_LEVEL, VARIANT_TYPE_USN,
                      VARIANT_TYPE_IMPERSONATION_LEVEL, VARIANT_TYPE_TOKEN_TYPE,
                      VARIANT_TYPE_TOKEN_ELEVATION_TYPE,
                      VARIANT_TYPE_TRANSACTION_OUTCOME, VARIANT_TYPE_TRANSACTION_STATE,
                      VARIANT_TYPE_STORAGE_BUS_TYPE, VARIANT_TYPE_DEVICE_TYPE,
                      VARIANT_TYPE_SUBSYSTEM_INFORMATION_TYPE,
                      VARIANT_TYPE_FO_TARGET_OBJECT_TYPE):
            row["value"] = value
        elif kind == VARIANT_TYPE_SID:
            row["value"] = _sid_to_string(value) if value else None
        else:
            row["value"] = value
    except (ValueError, OSError, ctypes.ArgumentError):
        row["decode_error"] = "property_value_unreadable"
    return row


def struct_unpack_u64(address: int, offset: int) -> int:
    import struct
    return struct.unpack_from("<Q", ctypes.string_at(address + offset, 8))[0]


def _read_string_list(address: int) -> list[str]:
    import struct
    if not address:
        return []
    count = struct.unpack("<I", ctypes.string_at(address, 4))[0]
    if count > 4096:
        return []
    pointer = struct.unpack("<Q", ctypes.string_at(address + 8, 8))[0]
    if not pointer:
        return []
    out: list[str] = []
    for index in range(count):
        text = _read_unicode_string(pointer + index * ctypes.sizeof(UnicodeString))
        if text:
            out.append(text)
    return out


def _sid_to_string(address: int) -> str:
    import ctypes as _ct
    advapi32 = _ct.WinDLL("advapi32", use_last_error=True)
    convert = advapi32.ConvertSidToStringSidW
    convert.argtypes = [_ct.c_void_p, _ct.POINTER(_ct.c_wchar_p)]
    convert.restype = wintypes.BOOL
    out = _ct.c_wchar_p()
    if not convert(address, _ct.byref(out)) or not out.value:
        return ""
    try:
        return str(out.value)
    finally:
        kernel32 = _ct.WinDLL("kernel32", use_last_error=True)
        local_free = kernel32.LocalFree
        local_free.argtypes = [_ct.c_void_p]
        local_free(out)


def decode_context_key(info: ContextKeyInfo) -> dict[str, Any]:
    row: dict[str, Any] = {"key": int(info.context_key), "lifetime": int(info.lifetime),
                           "value_type": int(info.value_type)}
    try:
        if info.value_type == CONTEXT_KEY_VALUE_TYPE_INTEGER:
            row["value"] = int(info.value.integer)
        elif info.value_type == CONTEXT_KEY_VALUE_TYPE_STRING:
            row["value"] = _counted_string(info.value.string)
        elif info.value_type == CONTEXT_KEY_VALUE_TYPE_BINARY:
            binary = info.value.binary
            size = min(int(binary.size), 65536)
            row["value"] = ctypes.string_at(binary.data, size) if binary.data else b""
        else:
            row["value"] = None
    except (ValueError, OSError):
        row["decode_error"] = "context_key_unreadable"
    return row


def decode_collection_entry(entry: CollectionEntry, collection_type: int = 0) -> Any:
    try:
        if collection_type == COLLECTION_TYPE_INTEGER:
            return int(entry.integer)
        if collection_type == COLLECTION_TYPE_STRING:
            return _counted_string(entry.string)
        if collection_type == COLLECTION_TYPE_BINARY:
            size = min(int(entry.binary.size), 65536)
            return ctypes.string_at(entry.binary.data, size) if entry.binary.data else b""
    except (ValueError, OSError):
        return None
    return int(entry.integer)


def capture_properties(config: ObjectPropertyConfig, ids: tuple[int, ...]) -> ctypes.Array:
    properties = (ctypes.c_uint32 * len(ids))(*ids)
    config.object_config.include = 1
    config.properties_count = len(ids)
    config.properties = properties
    return properties


def monitored_event_config(event_type: int, fields: tuple[str, ...]) -> tuple[ctypes.Structure, tuple[Any, ...]]:
    if event_type == BOOT_LOAD_DRIVER:
        config = BootConfig()
        for field in fields:
            value = getattr(config, "image_path" if field == "path" else field)
            value.include = 1
            if field in ("path", "registry_path"):
                value.format = PATH_FORMAT_NT
        return config, ()

    if event_type == VOLUME_DISMOUNT:
        config = VolumeConfig()
        volume = config
    elif event_type == VOLUME_MOUNT:
        config = VolumeMountConfig()
        volume = config.volume
    elif event_type == VOLUME_FSCTL:
        config = VolumeFsctlConfig()
        volume = config.volume
    else:
        raise ValueError(f"No typed configuration for WESP event {event_type}")
    ids = tuple(VOLUME_PATH_FIELDS[field] for field in fields)
    return config, (capture_properties(volume.volume, ids),) if ids else ()


def _notification_data(notification: int, queue_id: GUID) -> NotificationDataV1 | None:
    if not notification:
        return None
    header = EventNotification.from_address(notification)
    if (header.version != NOTIFICATION_VERSION or not header.data
            or bytes(header.queue_id) != bytes(queue_id)):
        return None
    return header.data.contents


def _counted_string(value: UnicodeString) -> str:
    if not value.length or value.length & 1 or not value.buffer:
        return ""
    return ctypes.string_at(value.buffer, value.length).decode("utf-16-le", errors="replace")


def _read_unicode_string(address: int) -> str:
    return _counted_string(UnicodeString.from_address(address)) if address else ""


def _event_path(value: EventPath) -> str:
    if value.format not in (PATH_FORMAT_NT, PATH_FORMAT_DOS):
        return ""
    return _counted_string(value.text)


def _volume_fields(info: VolumeInfo, fields: tuple[str, ...]) -> dict[str, Any]:
    query = info.object_info.query
    values: dict[str, Any] = {}
    if query.properties and 0 < query.count <= 64:
        requested = {VOLUME_PATH_FIELDS[field]: field for field in fields}
        errors = {}
        for index in range(query.count):
            prop = query.properties[index]
            field = requested.get(prop.id)
            if field is None:
                continue
            if prop.type == 0:  # ESP_VARIANT_TYPE_ERROR holds an HRESULT, not a pointer.
                errors[field] = prop.value & 0xFFFFFFFF
            elif prop.type == 8:
                path = _read_unicode_string(prop.value)
                if path:
                    values[field] = path
        if errors:
            values["field_errors"] = errors
    path = values.get("volume_dos_path") or values.get("volume_nt_path")
    if path:
        values["path"] = path
    return values


def _apply_path_status(event: dict[str, Any]) -> dict[str, Any]:
    event["field_status"] = "path_observed" if event.get("path") else "path_missing"
    return event


def _query_string(query: PropertyQuery, ids: tuple[int, ...]) -> str:
    if not query.properties or not query.count or query.count > 64:
        return ""
    try:
        for index in range(int(query.count)):
            prop = query.properties[index]
            if prop.id in ids and prop.type == 8:
                text = _read_unicode_string(int(prop.value))
                if text:
                    return text
    except (ValueError, OSError):
        return ""
    return ""


def _query_uint32(query: PropertyQuery, prop_id: int) -> int:
    if not query.properties or not query.count or query.count > 64:
        return 0
    try:
        for index in range(int(query.count)):
            prop = query.properties[index]
            if prop.id == prop_id and prop.type == 5:
                return int(prop.value) & 0xFFFFFFFF
    except (ValueError, OSError):
        return 0
    return 0


def _file_path(info: FileObjectInfo) -> str:
    return _query_string(info.object_info.query, (2, 1, 8))


def _file_object_path(params: int) -> str:
    file_object = IoOperation.from_address(params).file_object
    return _file_path(FileObjectInfo.from_address(file_object)) if file_object else ""


def _parse_schema_event(data: NotificationDataV1, fields: tuple[str, ...]) -> dict[str, Any] | None:
    try:
        event_type = int(data.event_type)
        name = EVENT_TYPES.get(event_type)
        if not name:
            return None
        params = int(data.event_parameters or 0)
        event: dict[str, Any] = {"event": name, "event_type": event_type,
                                 "source": "wesp", "pid": 0}
        if not params:
            if event_type in FILE_SYSTEM_PATH_EVENTS or event_type in VOLUME_EVENTS or event_type == BOOT_LOAD_DRIVER:
                event["field_status"] = "parameters_missing"
            return event
        if event_type in range(1, 4):
            thread = ThreadInfo.from_address(params)
            tquery = thread.object_info.query
            event["thread_id"] = _query_uint32(tquery, 1)
            image = _query_string(tquery, (11, 10, 8, 7))
            if thread.owning_process_info:
                owner = ProcessInfo.from_address(thread.owning_process_info)
                event["pid"] = _query_uint32(owner.object_info.query, PROCESS_ID)
                if not image:
                    image = _query_string(owner.object_info.query,
                                          (PROCESS_IMAGE_DOS_PATH, PROCESS_IMAGE_NT_PATH))
            if event_type == 1:
                flags = ctypes.c_uint32.from_address(params + 40).value
                event["flags"] = flags
                event["remote"] = bool(flags & 0x00000001)
            elif image:
                event["image"] = image
            if image and event_type == 1:
                # Keep owner process image when thread query has no mapped start-address path.
                if thread.owning_process_info:
                    owner_image = _query_string(owner.object_info.query,
                                                (PROCESS_IMAGE_DOS_PATH, PROCESS_IMAGE_NT_PATH))
                    if owner_image:
                        event["image"] = owner_image
                event.setdefault("image", image)
            return event
        if event_type in FILE_SYSTEM_PATH_EVENTS:
            path = _file_object_path(params)
            if path:
                event["path"] = path
            try:
                io = IoOperation.from_address(params)
                if io.process:
                    process = ProcessInfo.from_address(io.process)
                    pquery = process.object_info.query
                    event["pid"] = _query_uint32(pquery, PROCESS_ID)
                    pimage = _query_string(pquery, (PROCESS_IMAGE_DOS_PATH, PROCESS_IMAGE_NT_PATH))
                    if pimage:
                        event["image"] = pimage
            except (ValueError, OSError):
                pass
            return _apply_path_status(event)
        if event_type == VOLUME_DISMOUNT:
            event.update(_volume_fields(VolumeInfo.from_address(params), fields))
            return _apply_path_status(event)
        if event_type == VOLUME_MOUNT:
            mount = VolumeMountParameters.from_address(params)
            event.update(_volume_fields(mount.volume, fields), device_type=mount.device_type)
            return _apply_path_status(event)
        if event_type == VOLUME_FSCTL:
            fsctl = VolumeFsctlParameters.from_address(params)
            event.update(_volume_fields(fsctl.volume, fields), control_code=fsctl.control_code)
            return _apply_path_status(event)
        if event_type in (5000, 6000):
            query = PropertyQuery.from_address(params + 48 + 8)
            text = _query_string(query, (1, 2))
            if text:
                event["path"] = text
            return event
        if event_type == BOOT_LOAD_DRIVER:
            boot = BootParameters.from_address(params)
            event["image_flags"] = boot.image_flags
            for field in fields:
                value = getattr(boot, "image_path" if field == "path" else field)
                text = _event_path(value) if field in ("path", "registry_path") else _counted_string(value)
                if text:
                    event[field] = text
            return _apply_path_status(event)
        return event
    except (ValueError, OSError):
        return None


def decode_event(notification: int, queue_id: GUID,
                 published: dict[bytes, PublishedRule]) -> dict[str, Any] | None:
    data = _notification_data(notification, queue_id)
    if data is None or int(data.rule_action) not in (RULE_ACTION_NOTIFY, RULE_ACTION_BLOCK):
        return None
    event_type = int(data.event_type)
    name = EVENT_TYPES.get(event_type)
    rule = published.get(bytes(data.rule_id))
    if rule is None or rule[0] != event_type or not name:
        return None
    _, fields = rule
    event = None
    if fields is None:
        event = _parse_extra_event(data) or _parse_schema_event(data, ())
    elif fields:
        event = _parse_schema_event(data, fields)
    if event is None:
        event = {"event": name, "pid": 0, "source": "wesp",
                 "field_status": "metadata_only" if fields == () else "undecoded"}
    if fields is not None:
        candidates = BOOT_CAPTURE_FIELDS if event_type == BOOT_LOAD_DRIVER else VOLUME_PATH_FIELDS
        errors = event.get("field_errors", {})
        event["field_states"] = {
            field: "not_requested" if field not in fields else "observed" if field in event
            else "error" if field in errors else "not_provided"
            for field in candidates
        }
        if event.get("field_status") == "path_missing":
            event["field_status"] = ("fields_observed" if any(field in event for field in fields)
                                     else "fields_missing")
    if int(data.rule_action) == RULE_ACTION_BLOCK:
        event["blocked"] = True
        event["rule_action"] = "block"
    event["event_type"] = event_type
    return event


def _parse_extra_event(data: NotificationDataV1) -> dict[str, Any] | None:
    try:
        event_type = int(data.event_type)
        params = int(data.event_parameters or 0)
        if not params:
            return None

        if event_type == PROCESS_CREATE:
            created = ProcessCreateParameters.from_address(params)
            query = created.process.object_info.query
            return {"event": "process_create", "source": "wesp",
                    "pid": _query_uint32(query, PROCESS_ID),
                    "image": _query_string(query, (PROCESS_IMAGE_DOS_PATH, PROCESS_IMAGE_NT_PATH)),
                    "command_line": _query_string(query, (PROCESS_COMMAND_LINE,))
                    or _counted_string(created.original_command_line)}

        if event_type in (FO_CREATE, FO_OPEN, FO_READ, FO_WRITE, FO_CLEANUP):
            path = _file_object_path(params)
            if not path:
                return None
            name = {
                FO_CREATE: "file_create", FO_OPEN: "file_open",
                FO_READ: "file_read", FO_WRITE: "file_write",
                FO_CLEANUP: "file_cleanup",
            }[event_type]
            return {"event": name, "path": path, "pid": 0, "source": "wesp"}

        if event_type == PROCESS_TERMINATE:
            query = ProcessTerminateParameters.from_address(params).process.object_info.query
            return {"event": "process_terminate", "pid": _query_uint32(query, PROCESS_ID),
                    "image": _query_string(query, (PROCESS_IMAGE_DOS_PATH, PROCESS_IMAGE_NT_PATH)),
                    "source": "wesp"}

        if event_type == PROCESS_LOAD_IMAGE:
            loaded = ProcessLoadImageParameters.from_address(params)
            return {"event": "process_load_image", "pid": _query_uint32(loaded.process.object_info.query, PROCESS_ID),
                    "image": _file_path(loaded.image_file), "source": "wesp"}

        if event_type in (REG_CREATE_KEY, 7001):
            query = PropertyQuery.from_address(params + 8)
            path = _query_string(query, (2, 1))
            if not path:
                return None
            return {"event": "reg_create_key" if event_type == REG_CREATE_KEY
                    else "reg_open_key", "path": path, "pid": 0, "source": "wesp"}

        if event_type in (7002, REG_SET_VALUE_KEY, REG_DELETE_VALUE_KEY,
                          7005, 7006, 7007, 7008, 7009, 7010, 7011, 7012,
                          7013, 7014):
            registry_object = params
            key_info = ctypes.c_void_p.from_address(registry_object + 24).value
            if not key_info:
                return None
            query = PropertyQuery.from_address(key_info + 8)
            path = _query_string(query, (2, 1))
            if not path:
                return None
            name = {
                7002: "reg_delete_key", REG_SET_VALUE_KEY: "reg_set_value",
                REG_DELETE_VALUE_KEY: "reg_delete_value", 7005: "reg_rename_key",
                7006: "reg_replace_key", 7007: "reg_restore_key",
                7008: "reg_set_key_security", 7009: "reg_query_key",
                7010: "reg_query_value", 7011: "reg_save_key",
                7012: "reg_load_key", 7013: "reg_enum_key", 7014: "reg_enum_value",
            }[event_type]
            event: dict[str, Any] = {"event": name, "path": path, "pid": 0, "source": "wesp"}
            if event_type in (REG_SET_VALUE_KEY, REG_DELETE_VALUE_KEY):
                # ESP_REGISTRY_KEY_OBJECT_INFO is 0x28 bytes, followed by ValueName.
                try:
                    value_name = _counted_string(UnicodeString.from_address(params + 40))
                    if value_name and len(value_name) <= 512 and all(
                            ch.isprintable() for ch in value_name):
                        event["value_name"] = value_name
                except (OSError, ValueError):
                    pass
            return event

        if event_type in (8000, 8001):
            name = "ob_create_handle" if event_type == 8000 else "ob_duplicate_handle"
            target_type = ctypes.c_uint32.from_address(params).value
            event = {"event": name, "source": "wesp", "pid": 0,
                     "target_type": target_type, "target_pid": 0, "target_image": ""}
            if target_type == 2:  # ESP_EVENT_OBJECT_TYPE_PROCESS
                # ESP_PROCESS_INFO @ params+8: object ptr + PropertyQuery @ ProcessInfo+8.
                target_query = PropertyQuery.from_address(params + 8 + 8)
                event["target_pid"] = _query_uint32(target_query, PROCESS_ID)
                event["target_image"] = _query_string(
                    target_query, (PROCESS_IMAGE_DOS_PATH, PROCESS_IMAGE_NT_PATH))
            if event_type == 8000:
                event["kernel_handle"] = bool(ctypes.c_uint32.from_address(params + 56).value)
                event["desired_access"] = ctypes.c_uint32.from_address(params + 60).value
                event["original_desired_access"] = ctypes.c_uint32.from_address(params + 64).value
            else:
                source_query = PropertyQuery.from_address(params + 56 + 8)
                dest_query = PropertyQuery.from_address(params + 104 + 8)
                event["source_process_pid"] = _query_uint32(source_query, PROCESS_ID)
                event["source_image"] = _query_string(
                    source_query, (PROCESS_IMAGE_DOS_PATH, PROCESS_IMAGE_NT_PATH))
                event["destination_pid"] = _query_uint32(dest_query, PROCESS_ID)
                event["destination_image"] = _query_string(
                    dest_query, (PROCESS_IMAGE_DOS_PATH, PROCESS_IMAGE_NT_PATH))
                event["pid"] = event["source_process_pid"]
                event["kernel_handle"] = bool(ctypes.c_uint32.from_address(params + 152).value)
                event["desired_access"] = ctypes.c_uint32.from_address(params + 156).value
                event["original_desired_access"] = ctypes.c_uint32.from_address(params + 160).value
            return event
    except (ValueError, OSError):
        return None
    return None
