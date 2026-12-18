"""Windows Endpoint Security Platform preview bindings for the isolated x64 worker."""

from __future__ import annotations

import ctypes
import os
import uuid
from ctypes import wintypes
from pathlib import Path
from typing import Any


EVENT_TYPES = {
    1: "thread_create", 2: "thread_start", 3: "thread_terminate",
    1000: "process_create", 1001: "process_terminate",
    1002: "process_load_image",
    2000: "file_create", 2001: "file_open", 2002: "file_read",
    2003: "file_write", 2004: "file_cleanup",
    3000: "fs_create_file_section", 3001: "fs_query_file_information",
    3002: "fs_set_file_information", 3003: "fs_set_file_security",
    3004: "fs_query_directory_information", 3005: "fs_fsctl_file",
    3006: "fs_set_ea", 3007: "fs_query_open_file",
    3008: "fs_lock_file", 3009: "fs_unlock_file",
    3010: "ktm_transaction_commit", 3011: "ktm_transaction_rollback",
    4000: "volume_mount", 4001: "volume_dismount", 4002: "volume_fsctl",
    5000: "pipe_create", 6000: "mailslot_create",
    7000: "reg_create_key", 7001: "reg_open_key",
    7002: "reg_delete_key", 7003: "reg_set_value",
    7004: "reg_delete_value", 7005: "reg_rename_key",
    7006: "reg_replace_key", 7007: "reg_restore_key",
    7008: "reg_set_key_security", 7009: "reg_query_key",
    7010: "reg_query_value", 7011: "reg_save_key",
    7012: "reg_load_key", 7013: "reg_enum_key",
    7014: "reg_enum_value",
    8000: "ob_create_handle", 8001: "ob_duplicate_handle",
    9000: "boot_load_driver",
}

DLL_NAME = "espclient.dll"
PROCESS_CREATE = 1000
PROCESS_TERMINATE = 1001
PROCESS_LOAD_IMAGE = 1002
PROCESS_ID = 6
PROCESS_IMAGE_NT_PATH = 20
PROCESS_IMAGE_DOS_PATH = 21
FO_CREATE = 2000
FO_OPEN = 2001
FO_READ = 2002
FO_WRITE = 2003
FO_CLEANUP = 2004
REG_CREATE_KEY = 7000
REG_SET_VALUE_KEY = 7003
REG_DELETE_VALUE_KEY = 7004
PROCESS_COMMAND_LINE = 1
VOLUME_MOUNT = 4000
VOLUME_DISMOUNT = 4001
VOLUME_FSCTL = 4002
BOOT_LOAD_DRIVER = 9000
VOLUME_EVENTS = (VOLUME_MOUNT, VOLUME_DISMOUNT, VOLUME_FSCTL)
VOLUME_DOS_PATH = 2
VOLUME_NT_PATH = 1
VOLUME_PATH_FIELDS = {"volume_nt_path": VOLUME_NT_PATH, "volume_dos_path": VOLUME_DOS_PATH}
BOOT_CAPTURE_FIELDS = ("path", "registry_path", "publisher", "issuer")
PublishedRule = tuple[int, tuple[str, ...] | None]
PATH_FORMAT_DOS = 1
PATH_FORMAT_NT = 2
EVENT_CAPABILITY_MONITOR = 1
RULE_LIFETIME_CLIENT_SESSION = 1
RULE_ACTION_NOTIFY = 1
RULE_UPDATE_ADD = 1
RULE_UPDATE_REMOVE = 3
NOTIFICATION_VERSION = 1
FILE_SYSTEM_PATH_EVENTS = range(3000, 3010)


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


HRESULT = ctypes.c_int32
CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)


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
        self._bind()

    def _fn(self, name: str) -> Any:
        fn = getattr(self._dll, name, None)
        if fn is None:
            raise WespError(f"espclient.dll 缺少导出 {name}")
        return fn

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
            event["thread_id"] = _query_uint32(thread.object_info.query, 1)
            if thread.owning_process_info:
                owner = ProcessInfo.from_address(thread.owning_process_info)
                event["pid"] = _query_uint32(owner.object_info.query, PROCESS_ID)
            return event
        if event_type in FILE_SYSTEM_PATH_EVENTS:
            path = _file_object_path(params)
            if path:
                event["path"] = path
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
    if data is None or data.rule_action != RULE_ACTION_NOTIFY:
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
            return {"event": name, "path": path, "pid": 0, "source": "wesp"}
    except (ValueError, OSError):
        return None
    return None
