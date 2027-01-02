"""Explicit, process-lifetime WFP outbound address filters."""
from __future__ import annotations

import ctypes
import ipaddress
import os
import uuid
from collections.abc import Iterable
from ctypes import wintypes

_MAX_NETWORKS = 128
_FWP_UINT8 = 1
_FWP_V4_ADDR_MASK = 256
_FWP_V6_ADDR_MASK = 257
_FWP_MATCH_EQUAL = 0
_FWP_ACTION_BLOCK = 0x1001
_FWPM_SESSION_FLAG_DYNAMIC = 1
_RPC_C_AUTHN_WINNT = 10


def _guid(value: str) -> _GUID:
    return _GUID.from_buffer_copy(uuid.UUID(value).bytes_le)


class _GUID(ctypes.Structure):
    _fields_ = [("data1", wintypes.DWORD), ("data2", wintypes.WORD),
                ("data3", wintypes.WORD), ("data4", ctypes.c_ubyte * 8)]


class _DisplayData(ctypes.Structure):
    _fields_ = [("name", wintypes.LPWSTR), ("description", wintypes.LPWSTR)]


class _Session(ctypes.Structure):
    _fields_ = [("session_key", _GUID), ("display_data", _DisplayData),
                ("flags", wintypes.UINT), ("txn_wait_timeout_ms", wintypes.UINT),
                ("process_id", wintypes.DWORD), ("sid", wintypes.LPVOID),
                ("username", wintypes.LPWSTR), ("kernel_mode", wintypes.BOOL)]


class _V4AddressMask(ctypes.Structure):
    _fields_ = [("address", wintypes.UINT), ("mask", wintypes.UINT)]


class _V6AddressMask(ctypes.Structure):
    _fields_ = [("address", ctypes.c_ubyte * 16), ("prefix_length", ctypes.c_ubyte)]


class _ConditionValueUnion(ctypes.Union):
    _fields_ = [("uint8", ctypes.c_ubyte), ("uint16", wintypes.WORD),
                ("uint32", wintypes.DWORD), ("uint64", ctypes.POINTER(ctypes.c_uint64)),
                ("v4_addr_mask", ctypes.POINTER(_V4AddressMask)),
                ("v6_addr_mask", ctypes.POINTER(_V6AddressMask))]


class _ConditionValue(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("value", _ConditionValueUnion)]


class _FilterCondition(ctypes.Structure):
    _fields_ = [("field_key", _GUID), ("match_type", wintypes.DWORD),
                ("condition_value", _ConditionValue)]


class _FilterActionUnion(ctypes.Union):
    _fields_ = [("filter_type", _GUID), ("callout_key", _GUID)]


class _FilterAction(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("value", _FilterActionUnion)]


class _FilterWeightUnion(ctypes.Union):
    _fields_ = [("uint8", ctypes.c_ubyte), ("uint16", wintypes.WORD),
                ("uint32", wintypes.DWORD), ("uint64", ctypes.POINTER(ctypes.c_uint64)),
                ("pointer", wintypes.LPVOID)]


class _FilterWeight(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("value", _FilterWeightUnion)]


class _ByteBlob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


class _SubLayer(ctypes.Structure):
    _fields_ = [("key", _GUID), ("display_data", _DisplayData),
                ("flags", wintypes.UINT), ("provider_key", ctypes.POINTER(_GUID)),
                ("provider_data", _ByteBlob), ("weight", wintypes.WORD)]


class _FilterContextUnion(ctypes.Union):
    _fields_ = [("raw_context", ctypes.c_uint64), ("provider_context_key", _GUID)]


class _Filter(ctypes.Structure):
    _fields_ = [("key", _GUID), ("display_data", _DisplayData),
                ("flags", wintypes.UINT), ("provider_key", ctypes.POINTER(_GUID)),
                ("provider_data", _ByteBlob), ("layer_key", _GUID),
                ("sub_layer_key", _GUID), ("weight", _FilterWeight),
                ("condition_count", wintypes.UINT),
                ("conditions", ctypes.POINTER(_FilterCondition)), ("action", _FilterAction),
                ("context", _FilterContextUnion), ("reserved", ctypes.POINTER(_GUID)),
                ("filter_id", ctypes.c_uint64), ("effective_weight", _FilterWeight)]


class _FwpmApi:
    def __init__(self) -> None:
        if os.name != "nt":
            raise OSError("WFP 动态过滤仅支持 Windows")
        self._dll = ctypes.WinDLL("fwpuclnt", use_last_error=True)
        self._open = self._dll.FwpmEngineOpen0
        self._open.argtypes = [wintypes.LPCWSTR, wintypes.UINT, wintypes.LPVOID,
                               ctypes.POINTER(_Session), ctypes.POINTER(wintypes.HANDLE)]
        self._open.restype = wintypes.DWORD
        self._close = self._dll.FwpmEngineClose0
        self._close.argtypes = [wintypes.HANDLE]
        self._close.restype = wintypes.DWORD
        self._add_sublayer = self._dll.FwpmSubLayerAdd0
        self._add_sublayer.argtypes = [wintypes.HANDLE, ctypes.POINTER(_SubLayer),
                                       wintypes.LPVOID]
        self._add_sublayer.restype = wintypes.DWORD
        self._add_filter = self._dll.FwpmFilterAdd0
        self._add_filter.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Filter),
                                     wintypes.LPVOID, ctypes.POINTER(ctypes.c_uint64)]
        self._add_filter.restype = wintypes.DWORD

    @staticmethod
    def _check(result: int, operation: str) -> None:
        if result:
            raise OSError(result, f"{operation} 失败: Win32={result}")

    def open(self, session: _Session) -> wintypes.HANDLE:
        handle = wintypes.HANDLE()
        self._check(self._open(None, _RPC_C_AUTHN_WINNT, None,
                               ctypes.byref(session), ctypes.byref(handle)),
                    "FwpmEngineOpen0")
        return handle

    def add_sublayer(self, handle: wintypes.HANDLE, layer: _SubLayer) -> None:
        self._check(self._add_sublayer(handle, ctypes.byref(layer), None),
                    "FwpmSubLayerAdd0")

    def add_filter(self, handle: wintypes.HANDLE, item: _Filter) -> int:
        filter_id = ctypes.c_uint64()
        self._check(self._add_filter(handle, ctypes.byref(item), None,
                                     ctypes.byref(filter_id)), "FwpmFilterAdd0")
        return int(filter_id.value)

    def close(self, handle: wintypes.HANDLE) -> None:
        self._check(self._close(handle), "FwpmEngineClose0")


def normalize_networks(values: Iterable[str]) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    networks = {
        ipaddress.ip_network(str(value).strip(), strict=False)
        for value in values if str(value).strip()
    }
    if len(networks) > _MAX_NETWORKS:
        raise ValueError(f"最多允许 {_MAX_NETWORKS} 条出站地址规则")
    for network in networks:
        minimum_prefix = 8 if network.version == 4 else 32
        if network.prefixlen < minimum_prefix:
            raise ValueError(f"拒绝过宽的出站网段: {network}")
        if network.is_multicast or network.is_unspecified:
            raise ValueError(f"不支持多播或未指定地址: {network}")
    return tuple(sorted(networks, key=lambda item: (item.version, int(item.network_address),
                                                     item.prefixlen)))


class WfpAddressFilter:
    """Blocks explicit remote IP networks in a dynamic WFP session."""

    def __init__(self, values: Iterable[str]) -> None:
        self.networks = normalize_networks(values)
        if not self.networks:
            raise ValueError("至少需要一条出站地址规则")
        self._api: _FwpmApi | None = None
        self._handle: wintypes.HANDLE | None = None
        self.filter_ids: list[int] = []

    @property
    def enabled(self) -> bool:
        return self._handle is not None

    def start(self) -> dict[str, object]:
        if self.enabled:
            return self.status()
        api = _FwpmApi()
        session = _Session()
        session.session_key = _guid(str(uuid.uuid4()))
        session.display_data.name = "DreamAV temporary outbound address rules"
        session.display_data.description = "Removed when the DreamAV process exits"
        session.flags = _FWPM_SESSION_FLAG_DYNAMIC
        session.process_id = os.getpid()
        handle = api.open(session)
        self._api = api
        self._handle = handle
        try:
            layer_key = _guid(str(uuid.uuid4()))
            sublayer = _SubLayer()
            sublayer.key = layer_key
            sublayer.display_data.name = "DreamAV temporary outbound rules"
            sublayer.display_data.description = "Explicit remote IP network blocks"
            sublayer.weight = 0x7FFF
            api.add_sublayer(handle, sublayer)
            for network in self.networks:
                self.filter_ids.append(api.add_filter(handle,
                                                       self._make_filter(layer_key, network)))
        except Exception as start_error:
            try:
                self.stop()
            except Exception as cleanup_error:
                raise RuntimeError(
                    f"WFP 启动失败且动态会话清理失败: {cleanup_error}"
                ) from start_error
            raise
        return self.status()

    def _make_filter(self, sublayer_key: _GUID,
                     network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> _Filter:
        item = _Filter()
        item.key = _guid(str(uuid.uuid4()))
        item.display_data.name = f"DreamAV block outbound to {network}"
        item.display_data.description = "Temporary explicit remote address rule"
        item.layer_key = _guid(
            "c38d57d1-05a7-4c33-904f-7fbceee60e82" if network.version == 4
            else "4a72393b-319f-44bc-84c3-ba54dcb3b6b4")
        item.sub_layer_key = sublayer_key
        item.weight.type = _FWP_UINT8
        item.weight.value.uint8 = 15
        item.condition_count = 1
        condition = _FilterCondition()
        condition.field_key = _guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
        condition.match_type = _FWP_MATCH_EQUAL
        if network.version == 4:
            address_mask = _V4AddressMask()
            address_mask.address = int.from_bytes(network.network_address.packed, "little")
            mask = (0xFFFFFFFF << (32 - network.prefixlen)) & 0xFFFFFFFF
            address_mask.mask = int.from_bytes(mask.to_bytes(4, "big"), "little")
            condition.condition_value.type = _FWP_V4_ADDR_MASK
            condition.condition_value.value.v4_addr_mask = ctypes.pointer(address_mask)
        else:
            address_mask = _V6AddressMask()
            address_mask.address[:] = network.network_address.packed
            address_mask.prefix_length = network.prefixlen
            condition.condition_value.type = _FWP_V6_ADDR_MASK
            condition.condition_value.value.v6_addr_mask = ctypes.pointer(address_mask)
        item.conditions = ctypes.pointer(condition)
        item.action.type = _FWP_ACTION_BLOCK
        return item

    def stop(self) -> dict[str, object]:
        handle = self._handle
        api = self._api
        self._handle = None
        self._api = None
        self.filter_ids.clear()
        if handle is not None and api is not None:
            api.close(handle)
        return self.status()

    def status(self) -> dict[str, object]:
        return {"enabled": self.enabled, "rule_count": len(self.filter_ids),
                "rules": [str(network) for network in self.networks]}
