"""Official Windows Endpoint Security Platform (WESP) constants.

The values in this module mirror the public ``esptypes.h`` / ``espclient.h``
documented at learn.microsoft.com/windows/win32/wesp and are intentionally kept
free of ctypes so they can be reused by the worker, rule compiler, diagnostics
and tests.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Event types (ESP_EVENT_TYPE)
# ---------------------------------------------------------------------------
EVENT_TYPES: dict[int, str] = {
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

EVENT_TYPE_BY_NAME: dict[str, int] = {name: code for code, name in EVENT_TYPES.items()}

EVENT_CATEGORY: dict[str, str] = {}
for _code, _name in EVENT_TYPES.items():
    if _code < 1000:
        _category = "thread"
    elif _code < 2000:
        _category = "process"
    elif _code < 3000:
        _category = "file_object"
    elif _code < 4000:
        _category = "file_system"
    elif _code < 5000:
        _category = "volume"
    elif _code < 6000:
        _category = "pipe"
    elif _code < 7000:
        _category = "mailslot"
    elif _code < 8000:
        _category = "registry"
    elif _code < 9000:
        _category = "object_manager"
    else:
        _category = "boot_driver"
    EVENT_CATEGORY[_code] = _category

# ---------------------------------------------------------------------------
# Event capabilities (ESP_EVENT_CAPABILITIES)
# ---------------------------------------------------------------------------
EVENT_CAPABILITY_MONITOR = 0x00000001
EVENT_CAPABILITY_BLOCK = 0x00000002
EVENT_CAPABILITY_ALLOW = 0x00000004
EVENT_CAPABILITY_NOTIFY_ON_COMPLETION = 0x00000008
EVENT_CAPABILITY_MODIFY = 0x00000010

EVENT_CAPABILITY_NAMES: dict[int, str] = {
    EVENT_CAPABILITY_MONITOR: "monitor",
    EVENT_CAPABILITY_BLOCK: "block",
    EVENT_CAPABILITY_ALLOW: "allow",
    EVENT_CAPABILITY_NOTIFY_ON_COMPLETION: "notify_on_completion",
    EVENT_CAPABILITY_MODIFY: "modify",
}


def capability_names(mask: int) -> list[str]:
    """Return stable, human readable capability names for an event mask."""
    return [name for bit, name in EVENT_CAPABILITY_NAMES.items() if int(mask) & bit]


# ---------------------------------------------------------------------------
# Queues and notifications
# ---------------------------------------------------------------------------
NOTIFICATION_VERSION = 1
NOTIFICATION_FLAGS_NONE = 0
NOTIFICATION_FLAGS_DISCONNECTED = 0x00000001
EVENT_QUEUE_TYPE_NONE = 0
EVENT_QUEUE_TYPE_CLIENT = 1
EVENT_QUEUE_LIFETIME_NONE = 0
EVENT_QUEUE_LIFETIME_CLIENT_SESSION = 1
EVENT_QUEUE_LIFETIME_BOOT_SESSION = 2
EVENT_QUEUE_LIFETIME_PERSISTED = 3
EVENT_QUEUE_STATE_NONE = 0
EVENT_QUEUE_STATE_FULL = 1
EVENT_QUEUE_STATE_MEMORY_THRESHOLD_EXCEEDED = 2
EVENT_QUEUE_STATE_RECOVERED = 3
EVENT_QUEUE_STATE_NAMES: dict[int, str] = {
    EVENT_QUEUE_STATE_NONE: "none",
    EVENT_QUEUE_STATE_FULL: "full",
    EVENT_QUEUE_STATE_MEMORY_THRESHOLD_EXCEEDED: "memory_threshold_exceeded",
    EVENT_QUEUE_STATE_RECOVERED: "recovered",
}

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------
RULE_LIFETIME_NONE = 0
RULE_LIFETIME_CLIENT_SESSION = 1
RULE_LIFETIME_BOOT_SESSION = 2
RULE_LIFETIME_PERSISTED = 3
RULE_LIFETIME_PERSISTED_EARLY_BOOT = 4

RULE_FLAGS_NONE = 0x00000000
RULE_FLAGS_DISABLED = 0x00000001
RULE_FLAGS_NOTIFY_ON_COMPLETION = 0x00000002

RULE_ACTION_NONE = 0
RULE_ACTION_NOTIFY = 1
RULE_ACTION_NOTIFY_ON_COMPLETION = 2
RULE_ACTION_NO_NOTIFY = 3
RULE_ACTION_IGNORE = 4
RULE_ACTION_BLOCK = 5
RULE_ACTION_ALLOW = 6
RULE_ACTION_MATCH_SUBRULES = 7
RULE_ACTION_CONTINUE_MATCHING_NEXT_RULE = 8
RULE_ACTION_CONTINUE_MATCHING_NEXT_SUBRULE = 9

RULE_ACTION_NAMES: dict[int, str] = {
    RULE_ACTION_NONE: "none",
    RULE_ACTION_NOTIFY: "notify",
    RULE_ACTION_NOTIFY_ON_COMPLETION: "notify_on_completion",
    RULE_ACTION_NO_NOTIFY: "no_notify",
    RULE_ACTION_IGNORE: "ignore",
    RULE_ACTION_BLOCK: "block",
    RULE_ACTION_ALLOW: "allow",
    RULE_ACTION_MATCH_SUBRULES: "match_subrules",
    RULE_ACTION_CONTINUE_MATCHING_NEXT_RULE: "continue_matching_next_rule",
    RULE_ACTION_CONTINUE_MATCHING_NEXT_SUBRULE: "continue_matching_next_subrule",
}

RULE_UPDATE_ADD = 1
RULE_UPDATE_ADD_OR_REPLACE = 2
RULE_UPDATE_REMOVE = 3
RULE_UPDATE_ENABLE = 4
RULE_UPDATE_DISABLE = 5
RULE_UPDATE_FLAGS_NONE = 0
RULE_UPDATE_FLAGS_REMOVE_ALL_EXISTING = 0x00000001

RULE_UPDATE_NAMES: dict[int, str] = {
    RULE_UPDATE_ADD: "add",
    RULE_UPDATE_ADD_OR_REPLACE: "add_or_replace",
    RULE_UPDATE_REMOVE: "remove",
    RULE_UPDATE_ENABLE: "enable",
    RULE_UPDATE_DISABLE: "disable",
}

BLOCK_REASON_NONE = 0
BLOCK_REASON_VIRUS_INFECTED = 1
BLOCK_REASON_ACCESS_DENIED = 2
BLOCK_REASON_NOT_FOUND = 3
BLOCK_REASON_BAD_IMAGE = 4
BLOCK_REASON_BAD_IMAGE_BOOT_CRITICAL = 5

BLOCK_REASON_NAMES: dict[int, str] = {
    BLOCK_REASON_NONE: "none",
    BLOCK_REASON_VIRUS_INFECTED: "virus_infected",
    BLOCK_REASON_ACCESS_DENIED: "access_denied",
    BLOCK_REASON_NOT_FOUND: "not_found",
    BLOCK_REASON_BAD_IMAGE: "bad_image",
    BLOCK_REASON_BAD_IMAGE_BOOT_CRITICAL: "bad_image_boot_critical",
}

# ---------------------------------------------------------------------------
# Filters, context keys and collections
# ---------------------------------------------------------------------------
COMPARISON_TYPE_NONE = 0
COMPARISON_TYPE_CONTEXT_KEY = 1
COMPARISON_TYPE_BOOL = 2
COMPARISON_TYPE_INTEGER = 3
COMPARISON_TYPE_STRING = 4
COMPARISON_TYPE_STRING_LIST = 5
COMPARISON_TYPE_BINARY = 6
COMPARISON_TYPE_EA_LIST = 7
COMPARISON_TYPE_ECP_LIST = 8
COMPARISON_TYPE_BYTE_RANGE = 9
COMPARISON_TYPE_REG_DATA = 10
COMPARISON_TYPE_SID = 11
COMPARISON_TYPE_TOKEN_GROUPS = 12
COMPARISON_TYPE_TOKEN_PRIVILEGES = 13
COMPARISON_TYPE_PATH = 14
COMPARISON_TYPE_NETWORK_IP_ADDRESS = 15
COMPARISON_TYPE_NETWORK_PORT = 16
COMPARISON_TYPE_MEMORY_ADDRESS_BASIC = 17
COMPARISON_TYPE_SECURITY_DESCRIPTOR = 18

VALUE_SOURCE_TYPE_NONE = 0
VALUE_SOURCE_TYPE_RAW = 1
VALUE_SOURCE_TYPE_BINDING_KEY = 2

STRING_COMPARISON_TYPE_NONE = 0
STRING_COMPARISON_TYPE_EQUALS = 1
STRING_COMPARISON_TYPE_NOT_EQUALS = 2
STRING_COMPARISON_TYPE_PATTERN_MATCH = 3
STRING_COMPARISON_TYPE_IS_IN_COLLECTION = 4

INTEGER_COMPARISON_TYPE_NONE = 0
INTEGER_COMPARISON_TYPE_EQUALS = 1
INTEGER_COMPARISON_TYPE_NOT_EQUALS = 2
INTEGER_COMPARISON_TYPE_LESS_THAN = 3
INTEGER_COMPARISON_TYPE_LESS_THAN_OR_EQUALS = 4
INTEGER_COMPARISON_TYPE_GREATER_THAN = 5
INTEGER_COMPARISON_TYPE_GREATER_THAN_OR_EQUALS = 6
INTEGER_COMPARISON_TYPE_ARE_ALL_FLAGS_SET = 7
INTEGER_COMPARISON_TYPE_ARE_ALL_FLAGS_CLEAR = 8
INTEGER_COMPARISON_TYPE_IS_ANY_FLAG_SET = 9
INTEGER_COMPARISON_TYPE_IS_ANY_FLAG_CLEAR = 10
INTEGER_COMPARISON_TYPE_IS_IN_COLLECTION = 11

BOOL_COMPARISON_TYPE_EQUALS = 1
BOOL_COMPARISON_TYPE_NOT_EQUALS = 2

CONTEXT_KEY_VALUE_TYPE_NONE = 0
CONTEXT_KEY_VALUE_TYPE_INTEGER = 1
CONTEXT_KEY_VALUE_TYPE_STRING = 2
CONTEXT_KEY_VALUE_TYPE_BINARY = 3
CONTEXT_KEY_VALUE_TYPE_BINDING_KEY = 4

CONTEXT_KEY_UPDATE_TYPE_NONE = 0
CONTEXT_KEY_UPDATE_TYPE_CREATE = 1
CONTEXT_KEY_UPDATE_TYPE_CREATE_OR_REPLACE = 2
CONTEXT_KEY_UPDATE_TYPE_CREATE_IF_NOT_FOUND = 3
CONTEXT_KEY_UPDATE_TYPE_REMOVE = 4
CONTEXT_KEY_UPDATE_TYPE_MODIFY = 5

CONTEXT_KEY_LIFETIME_NONE = 0
CONTEXT_KEY_LIFETIME_CLIENT_SESSION = 1
CONTEXT_KEY_LIFETIME_BOOT_SESSION = 2

COLLECTION_TYPE_NONE = 0
COLLECTION_TYPE_INTEGER = 1
COLLECTION_TYPE_STRING = 2
COLLECTION_TYPE_BINARY = 3

COLLECTION_LIFETIME_NONE = 0
COLLECTION_LIFETIME_CLIENT_SESSION = 1
COLLECTION_LIFETIME_BOOT_SESSION = 2
COLLECTION_LIFETIME_PERSISTED = 3

STRING_COLLECTION_FLAGS_NONE = 0
STRING_COLLECTION_FLAGS_CASE_SENSITIVE = 0x00000001
STRING_COLLECTION_FLAGS_SUPPORT_PATTERN_MATCH = 0x00000002

COLLECTION_UPDATE_TYPE_NONE = 0
COLLECTION_UPDATE_TYPE_ADD = 1
COLLECTION_UPDATE_TYPE_REMOVE = 2
COLLECTION_UPDATE_FLAGS_NONE = 0
COLLECTION_UPDATE_FLAGS_REMOVE_ALL_EXISTING = 0x00000001

PATH_FORMAT_NONE = 0
PATH_FORMAT_DOS = 1
PATH_FORMAT_NT = 2

# ---------------------------------------------------------------------------
# Event object types
# ---------------------------------------------------------------------------
OBJECT_TYPE_NONE = 0
OBJECT_TYPE_THREAD = 1
OBJECT_TYPE_PROCESS = 2
OBJECT_TYPE_FILE = 3
OBJECT_TYPE_FILE_OBJECT = 4
OBJECT_TYPE_FILE_STREAM = 5
OBJECT_TYPE_VOLUME = 6
OBJECT_TYPE_DISK = 7
OBJECT_TYPE_REGISTRY_KEY = 8
OBJECT_TYPE_REGISTRY_KEY_OBJECT = 9
OBJECT_TYPE_DESKTOP = 10
OBJECT_TYPE_KTM_TRANSACTION = 11
OBJECT_TYPE_PIPE = 12
OBJECT_TYPE_MAILSLOT = 13
OBJECT_TYPE_TOKEN = 14

OBJECT_TYPE_NAMES: dict[int, str] = {
    OBJECT_TYPE_NONE: "none", OBJECT_TYPE_THREAD: "thread",
    OBJECT_TYPE_PROCESS: "process", OBJECT_TYPE_FILE: "file",
    OBJECT_TYPE_FILE_OBJECT: "file_object", OBJECT_TYPE_FILE_STREAM: "file_stream",
    OBJECT_TYPE_VOLUME: "volume", OBJECT_TYPE_DISK: "disk",
    OBJECT_TYPE_REGISTRY_KEY: "registry_key",
    OBJECT_TYPE_REGISTRY_KEY_OBJECT: "registry_key_object",
    OBJECT_TYPE_DESKTOP: "desktop", OBJECT_TYPE_KTM_TRANSACTION: "ktm_transaction",
    OBJECT_TYPE_PIPE: "pipe", OBJECT_TYPE_MAILSLOT: "mailslot",
    OBJECT_TYPE_TOKEN: "token",
}

# ---------------------------------------------------------------------------
# Property IDs and ESP_VARIANT_TYPE values
# ---------------------------------------------------------------------------
EVENT_PROPERTY_IDS = {
    "previous_mode_is_kernel_mode": 1,
    "ntstatus": 2,
    "event_time": 3,
}
CLIENT_PROPERTY_IDS = {"is_connected": 1}
THREAD_PROPERTY_IDS = {
    "tid": 1,
    "create_time": 2,
    "is_system_thread": 3,
    "is_attached_to_host_silo": 4,
    "base_priority": 5,
    "start_address_basic": 6,
    "start_address_mapped_file_nt_path": 7,
    "start_address_mapped_file_dos_path": 8,
    "win32_start_address_basic": 9,
    "win32_start_address_mapped_file_nt_path": 10,
    "win32_start_address_mapped_file_dos_path": 11,
}
PROCESS_PROPERTY_IDS = {
    "command_line": 1,
    "create_time": 2,
    "is_system_process": 3,
    "is_critical": 4,
    "is_debugged": 5,
    "pid": 6,
    "protection_level": 7,
    "protection_type": 8,
    "protection_signer": 9,
    "architecture": 10,
    "is_wow64": 11,
    "subsystem_type": 12,
    "session_id": 13,
    "signature_level": 14,
    "section_signature_level": 15,
    "extended_info_flags": 16,
    "start_key": 17,
    "package_family_name": 18,
    "exit_status": 19,
    "image_file_nt_path": 20,
    "image_file_dos_path": 21,
    "is_wesp_client": 22,
    "is_wesp_client_self": 23,
}
TOKEN_PROPERTY_IDS = {
    "default_dacl": 1,
    "is_impersonating": 2,
    "impersonation_level": 3,
    "groups": 4,
    "owner": 5,
    "primary_group": 6,
    "privileges": 7,
    "session_id": 8,
    "token_type": 9,
    "user_sid": 10,
    "integrity_level": 11,
    "elevation_type": 12,
}
FILE_STREAM_PROPERTY_IDS = {
    "name": 1,
    "size": 2,
    "allocation_size": 3,
    "is_ads": 4,
}
FILE_PROPERTY_IDS = {
    "file_id_128": 1,
    "attributes": 2,
    "creation_time": 3,
    "last_access_time": 4,
    "last_write_time": 5,
    "change_time": 6,
    "ea_list": 7,
    "is_reparse_point": 8,
    "is_symlink": 9,
    "is_directory": 10,
    "is_directory_case_sensitive": 11,
    "security_descriptor": 12,
    "number_of_links": 13,
    "reparse_tag": 14,
    "reparse_buffer": 15,
    "cached_signing_level": 16,
    "ads_names": 17,
    "usn": 18,
}
FILE_OBJECT_PROPERTY_IDS = {
    "normalized_nt_path": 1,
    "normalized_dos_path": 2,
    "local_loopback_nt_path": 3,
    "local_loopback_dos_path": 4,
    "extension": 5,
    "final_component": 6,
    "relative_path": 7,
    "file_name": 8,
    "opened_nt_name": 9,
    "opened_dos_name": 10,
    "is_transacted": 11,
    "read_access": 12,
    "write_access": 13,
    "delete_access": 14,
    "shared_read_access": 15,
    "shared_write_access": 16,
    "shared_delete_access": 17,
    "flags": 18,
    "lock_operation": 19,
    "delete_pending": 20,
    "is_attached_to_host_silo": 21,
    "is_paging_file": 22,
    "is_system_paging_file": 23,
    "is_ignoring_sharing": 24,
    "has_user_writable_references": 25,
    "was_opened_as_copy_source": 26,
    "was_opened_as_copy_destination": 27,
    "target_object_type": 28,
}
VOLUME_PROPERTY_IDS = {
    "nt_path": 1,
    "dos_path": 2,
    "filesystem_type": 3,
    "device_type": 4,
    "serial_number": 5,
    "guid": 6,
    "label": 7,
    "is_snapshot_volume": 8,
    "is_read_only_volume": 9,
    "is_system_volume": 10,
    "is_dev_volume": 11,
    "is_trusted_volume": 12,
    "device_characteristics": 13,
    "device_flags": 14,
    "filesystem_attributes": 15,
    "filesystem_name": 16,
}
DISK_PROPERTY_IDS = {
    "nt_path": 1,
    "dos_path": 2,
    "serial_number": 3,
    "bus_type": 4,
    "vendor_id": 5,
    "product_id": 6,
    "disk_number": 7,
    "instance_id": 8,
    "is_device_hotplug": 9,
    "is_media_hotplug": 10,
    "is_media_removable": 11,
    "device_characteristics": 12,
    "device_flags": 13,
}
REGISTRY_KEY_PROPERTY_IDS = {
    "nt_path": 1,
    "dos_path": 2,
    "is_symlink": 3,
    "security_descriptor": 4,
}
REGISTRY_KEY_OBJECT_PROPERTY_IDS = {"is_transacted": 1, "object_id": 2}
DESKTOP_PROPERTY_IDS = {"name": 1}
KTM_TRANSACTION_PROPERTY_IDS = {"transaction_id": 1, "state": 2, "outcome": 3}
PIPE_PROPERTY_IDS = {"nt_path": 1, "dos_path": 2}
MAILSLOT_PROPERTY_IDS = {"nt_path": 1, "dos_path": 2}

PROPERTY_TABLE_BY_KIND: dict[str, dict[str, int]] = {
    "event": EVENT_PROPERTY_IDS,
    "client": CLIENT_PROPERTY_IDS,
    "thread": THREAD_PROPERTY_IDS,
    "process": PROCESS_PROPERTY_IDS,
    "token": TOKEN_PROPERTY_IDS,
    "file_stream": FILE_STREAM_PROPERTY_IDS,
    "file": FILE_PROPERTY_IDS,
    "file_object": FILE_OBJECT_PROPERTY_IDS,
    "volume": VOLUME_PROPERTY_IDS,
    "disk": DISK_PROPERTY_IDS,
    "registry_key": REGISTRY_KEY_PROPERTY_IDS,
    "registry_key_object": REGISTRY_KEY_OBJECT_PROPERTY_IDS,
    "desktop": DESKTOP_PROPERTY_IDS,
    "ktm_transaction": KTM_TRANSACTION_PROPERTY_IDS,
    "pipe": PIPE_PROPERTY_IDS,
    "mailslot": MAILSLOT_PROPERTY_IDS,
}

# ESP_VARIANT_TYPE
VARIANT_TYPE_ERROR = 0
VARIANT_TYPE_CONTEXT_KEY_INFO = 1
VARIANT_TYPE_BOOL = 2
VARIANT_TYPE_UINT8 = 3
VARIANT_TYPE_UINT16 = 4
VARIANT_TYPE_UINT32 = 5
VARIANT_TYPE_UINT64 = 6
VARIANT_TYPE_INT32 = 7
VARIANT_TYPE_UNICODE_STRING = 8
VARIANT_TYPE_NTSTATUS = 9
VARIANT_TYPE_FILETIME = 10
VARIANT_TYPE_MEMORY_ADDRESS_BASIC = 11
VARIANT_TYPE_FILE_ID_128 = 12
VARIANT_TYPE_USN = 13
VARIANT_TYPE_SIGNING_LEVEL = 14
VARIANT_TYPE_EA_LIST = 15
VARIANT_TYPE_SECURITY_DESCRIPTOR = 16
VARIANT_TYPE_BUFFER = 17
VARIANT_TYPE_STRING_LIST = 18
VARIANT_TYPE_GUID = 19
VARIANT_TYPE_ACL = 20
VARIANT_TYPE_SID = 21
VARIANT_TYPE_IMPERSONATION_LEVEL = 22
VARIANT_TYPE_TOKEN_PRIVILEGES = 23
VARIANT_TYPE_TOKEN_GROUPS = 24
VARIANT_TYPE_TOKEN_TYPE = 25
VARIANT_TYPE_TOKEN_ELEVATION_TYPE = 26
VARIANT_TYPE_TRANSACTION_OUTCOME = 27
VARIANT_TYPE_TRANSACTION_STATE = 28
VARIANT_TYPE_STORAGE_BUS_TYPE = 29
VARIANT_TYPE_DEVICE_TYPE = 30
VARIANT_TYPE_SUBSYSTEM_INFORMATION_TYPE = 31
VARIANT_TYPE_FO_TARGET_OBJECT_TYPE = 32

VARIANT_TYPE_NAMES: dict[int, str] = {
    VARIANT_TYPE_ERROR: "error", VARIANT_TYPE_CONTEXT_KEY_INFO: "context_key_info",
    VARIANT_TYPE_BOOL: "bool", VARIANT_TYPE_UINT8: "uint8",
    VARIANT_TYPE_UINT16: "uint16", VARIANT_TYPE_UINT32: "uint32",
    VARIANT_TYPE_UINT64: "uint64", VARIANT_TYPE_INT32: "int32",
    VARIANT_TYPE_UNICODE_STRING: "unicode_string", VARIANT_TYPE_NTSTATUS: "ntstatus",
    VARIANT_TYPE_FILETIME: "filetime",
    VARIANT_TYPE_MEMORY_ADDRESS_BASIC: "memory_address_basic",
    VARIANT_TYPE_FILE_ID_128: "file_id_128", VARIANT_TYPE_USN: "usn",
    VARIANT_TYPE_SIGNING_LEVEL: "signing_level", VARIANT_TYPE_EA_LIST: "ea_list",
    VARIANT_TYPE_SECURITY_DESCRIPTOR: "security_descriptor",
    VARIANT_TYPE_BUFFER: "buffer", VARIANT_TYPE_STRING_LIST: "string_list",
    VARIANT_TYPE_GUID: "guid", VARIANT_TYPE_ACL: "acl", VARIANT_TYPE_SID: "sid",
    VARIANT_TYPE_IMPERSONATION_LEVEL: "impersonation_level",
    VARIANT_TYPE_TOKEN_PRIVILEGES: "token_privileges",
    VARIANT_TYPE_TOKEN_GROUPS: "token_groups", VARIANT_TYPE_TOKEN_TYPE: "token_type",
    VARIANT_TYPE_TOKEN_ELEVATION_TYPE: "token_elevation_type",
    VARIANT_TYPE_TRANSACTION_OUTCOME: "transaction_outcome",
    VARIANT_TYPE_TRANSACTION_STATE: "transaction_state",
    VARIANT_TYPE_STORAGE_BUS_TYPE: "storage_bus_type",
    VARIANT_TYPE_DEVICE_TYPE: "device_type",
    VARIANT_TYPE_SUBSYSTEM_INFORMATION_TYPE: "subsystem_information_type",
    VARIANT_TYPE_FO_TARGET_OBJECT_TYPE: "fo_target_object_type",
}

# ---------------------------------------------------------------------------
# Documented espclient.dll exports (120 functions, 2026-11 preview docs)
# ---------------------------------------------------------------------------
REQUIRED_EXPORTS: tuple[str, ...] = (
    "EspAllocateEventNotification", "EspArmEventNotification", "EspClearEventQueue",
    "EspCloseCollection", "EspCloseEventObjectReference", "EspCloseEventQueue",
    "EspCloseFilter", "EspCloseRule", "EspCompleteEventNotification", "EspConnectClient",
    "EspConnectEventQueueWithCallback", "EspConnectEventQueueWithIocp",
    "EspCreateAndFilter", "EspCreateClientFilter", "EspCreateCollection",
    "EspCreateDesktopFilter", "EspCreateDesktopReference", "EspCreateDiskFilter",
    "EspCreateDiskReference", "EspCreateEventFilter", "EspCreateEventObjectReference",
    "EspCreateEventObjectReferenceById", "EspCreateEventQueue", "EspCreateFileFilter",
    "EspCreateFileObjectFilter", "EspCreateFileReferenceById",
    "EspCreateFileReferenceByPath", "EspCreateFileStreamFilter",
    "EspCreateFileStreamReferenceById", "EspCreateFileStreamReferenceByPath",
    "EspCreateFilter", "EspCreateKtmTransactionFilter", "EspCreateMailslotFilter",
    "EspCreateMailslotReference", "EspCreateNotFilter", "EspCreateOrFilter",
    "EspCreatePipeFilter", "EspCreatePipeReference", "EspCreateProcessFilter",
    "EspCreateProcessReference", "EspCreateProcessTokenReference",
    "EspCreateRegistryKeyFilter", "EspCreateRegistryKeyObjectFilter",
    "EspCreateRegistryKeyReference", "EspCreateRule", "EspCreateThreadFilter",
    "EspCreateThreadReference", "EspCreateThreadTokenReference", "EspCreateTokenFilter",
    "EspCreateVolumeFilter", "EspCreateVolumeReference", "EspCreateXorFilter",
    "EspDisconnectClient", "EspDisconnectEventQueue", "EspDuplicateEventObjectReference",
    "EspEnumerateAllClientContextKeys", "EspEnumerateAllEventObjectContextKeys",
    "EspEnumerateAllRulesForClient", "EspEnumerateCollectionEntries",
    "EspEnumerateCollectionIds", "EspEnumerateConnectedClients",
    "EspEnumerateEventQueueIds", "EspEnumerateRegisteredClients", "EspEnumerateRuleIds",
    "EspFreeEventNotification", "EspFreeMemory", "EspGetCollectionId",
    "EspGetCollectionType", "EspGetEventCapabilities", "EspGetEventObjectFromReference",
    "EspGetEventObjectId", "EspGetEventObjectType", "EspGetEventQueueId", "EspGetRuleId",
    "EspInitUnicodeString", "EspIsClientPropertySupported",
    "EspIsDesktopPropertySupported", "EspIsDiskPropertySupported",
    "EspIsEventPropertySupported", "EspIsFileObjectPropertySupported",
    "EspIsFilePropertySupported", "EspIsFileStreamPropertySupported",
    "EspIsKtmTransactionPropertySupported", "EspIsMailslotPropertySupported",
    "EspIsPipePropertySupported", "EspIsProcessPropertySupported",
    "EspIsRegistryKeyObjectPropertySupported", "EspIsRegistryKeyPropertySupported",
    "EspIsThreadPropertySupported", "EspIsTokenPropertySupported",
    "EspIsVolumePropertySupported", "EspOpenCollection", "EspOpenEventQueue",
    "EspQueryClientDescriptor", "EspQueryClientProperties", "EspQueryDesktopProperties",
    "EspQueryDiskProperties", "EspQueryFileObjectProperties", "EspQueryFileProperties",
    "EspQueryFileStreamProperties", "EspQueryKtmTransactionProperties",
    "EspQueryMailslotProperties", "EspQueryPipeProperties", "EspQueryProcessProperties",
    "EspQueryRegistryKeyObjectProperties", "EspQueryRegistryKeyProperties",
    "EspQueryThreadProperties", "EspQueryTokenProperties", "EspQueryVolumeProperties",
    "EspRegisterClient", "EspRemoveAllRulesForClient", "EspRemoveEventQueueStateChangeCallback",
    "EspRemoveRulesForClient", "EspSetClientContextKey", "EspSetEventObjectContextKey",
    "EspSetEventQueueStateChangeCallback", "EspStringMatchesPattern",
    "EspUnregisterClient", "EspUpdateCollection", "EspUpdateRules",
)

# Convenience aliases matching the names used by the existing worker.
PROCESS_CREATE = 1000
PROCESS_TERMINATE = 1001
PROCESS_LOAD_IMAGE = 1002
PROCESS_ID = PROCESS_PROPERTY_IDS["pid"]
PROCESS_IMAGE_NT_PATH = PROCESS_PROPERTY_IDS["image_file_nt_path"]
PROCESS_IMAGE_DOS_PATH = PROCESS_PROPERTY_IDS["image_file_dos_path"]
PROCESS_COMMAND_LINE = PROCESS_PROPERTY_IDS["command_line"]
FO_CREATE = 2000
FO_OPEN = 2001
FO_READ = 2002
FO_WRITE = 2003
FO_CLEANUP = 2004
REG_CREATE_KEY = 7000
REG_SET_VALUE_KEY = 7003
REG_DELETE_VALUE_KEY = 7004
VOLUME_MOUNT = 4000
VOLUME_DISMOUNT = 4001
VOLUME_FSCTL = 4002
BOOT_LOAD_DRIVER = 9000
VOLUME_DOS_PATH = VOLUME_PROPERTY_IDS["dos_path"]
VOLUME_NT_PATH = VOLUME_PROPERTY_IDS["nt_path"]
VOLUME_EVENTS = (VOLUME_MOUNT, VOLUME_DISMOUNT, VOLUME_FSCTL)
VOLUME_PATH_FIELDS = {"volume_nt_path": VOLUME_NT_PATH, "volume_dos_path": VOLUME_DOS_PATH}
BOOT_CAPTURE_FIELDS = ("path", "registry_path", "publisher", "issuer")
FILE_SYSTEM_PATH_EVENTS = range(3000, 3010)
REGISTRY_EVENTS = tuple(range(7000, 7015))
ALL_EVENTS = tuple(sorted(EVENT_TYPES))