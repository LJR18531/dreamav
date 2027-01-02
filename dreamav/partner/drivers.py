"""Loader-owned gateway exposing every DreamAV driver through one protocol API.

The partner process never opens a driver device or filter port directly.  It
asks the loader (``drivers.catalog/status/invoke``) and the loader calls the
corresponding DreamAV driver with its own privilege and ownership rules:

* ``DreamAVKernel`` — existing high-level methods plus direct read/scan actions
  through ``R0Backend``;
* ``DreamAVFilter`` — ``status`` via the status port; access-control writes go
  through ``file_protect.*`` (the loader owns the protect-port connection);
* ``DreamAVWfp`` — ``status/stats/rules`` read-only; policy writes go through
  ``network.*`` so DreamAV/network-control rules are preserved;
* ``DreamAVArp`` — NDIS 6.30 lightweight filter; ARP spoofing/gateway
  impersonation detection and optional blocking (independent from ALE WFP);
* ``DreamAVKernel`` also owns the 0.16.0 MBR/GPT boot-sector guard;
* ``DreamAVGuard`` — ``status``, ``set_policy`` and ``reset``.  Guard's policy
  is bound to the loader's control-port connection and resets to allow when the
  loader disconnects, exits or crashes.
"""
from __future__ import annotations

import concurrent.futures
import copy
import ipaddress
import os
import re
import threading
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from ..ipc import protocol as p
from .wesp_runtime import wesp_os_warning

CATALOG_VERSION = 8
GUARD_MODES = {"allow": 0, "audit": 1, "block": 2}
_GUARD_MODE_NAMES = {0: "allow", 1: "audit", 2: "block", 3: "managed"}
_KERNEL_MAX_REGIONS = 8192
_KERNEL_MAX_FINDINGS = 16
_KERNEL_MAX_THREAD_EVENTS = 64
_KERNEL_MAX_HANDLE_EVENTS = 64
_KERNEL_MAX_EVENT_BATCH = 256
_WFP_LOCKDOWN_MAX_TTL = 86400
_WFP_LOCKDOWN_MAX_PIDS = 8
_WFP_EGRESS_MAX_WINDOW = 60
_WFP_EGRESS_MAX_CONNECTIONS = 4096
_WFP_EGRESS_MAX_TARGETS = 16
_WFP_EGRESS_MAX_COOLDOWN = 3600
_WFP_EGRESS_MAX_PIDS = 32
_WFP_SWEEP_MAX_WINDOW = 60
_WFP_SWEEP_MAX_CONNECTIONS = 4096
_WFP_SWEEP_MAX_PORTS = 16
_WFP_SWEEP_MAX_COOLDOWN = 3600
_WFP_SWEEP_MAX_SOURCES = 8
_WFP_PORT_SCAN_MAX_WINDOW = 60
_WFP_PORT_SCAN_MAX_HOSTS = 16
_WFP_PORT_SCAN_MAX_PORTS = 32
_WFP_PORT_SCAN_MAX_COOLDOWN = 3600
_WFP_PORT_SCAN_MAX_PIDS = 16
_WFP_PARTNER_ID_START = 0x4E440000
_WFP_PARTNER_ID_LIMIT = 0x4E441000
_BOOT_GUARD_MAX_PROTECTED_BYTES = 16 * 1024 * 1024
_BOOT_GUARD_MIN_PROTECTED_BYTES = 512
_BOOT_GUARD_MAX_ALLOW_PIDS = 8
_KERNEL_MAX_BOOT_EVENTS = 128
_ARP_MAX_BINDINGS = 16
_ARP_MAX_EVENTS = 128
_API_GUARD_MAX_RULES = 512
_API_GUARD_MAX_EVENTS = 64
_API_GUARD_EVENT_BATCH = 16
_WFP_MAX_PARTNER_RULES = _WFP_PARTNER_ID_LIMIT - _WFP_PARTNER_ID_START
_WFP_RULE_KEYS = frozenset({
    "direction", "protocol", "local_address", "remote_address", "local_port",
    "remote_port", "process_id", "program", "priority", "action", "enabled",
    "family", "name",
})


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


DRIVER_CATALOG: dict[str, dict[str, Any]] = {
    "kernel": {
        "name": "DreamAVKernel",
        "kind": "kernel-control",
        "device": r"\\.\DreamAVKernel",
        "backend": "R0Backend / R0Client",
        "driver_version_min": "0.13.18",
        "related_methods": [
            "driver.status", "rules.*", "events.*", "response.request",
            "protection.*", "file_protect.*", "network.*",
        ],
        "actions": {
            "status": {
                "permission": "driver.read", "params": {},
                "description": "内核版本、模式、队列/规则计数与内核自保护摘要（R0Backend.status）",
            },
            "protection_status": {
                "permission": "driver.read", "params": {},
                "description": "句柄保护状态、保护进程数/上限与回调状态",
            },
            "self_protection_status": {
                "permission": "driver.read", "params": {},
                "description": "内核级自保护锚点/控制面锁定/卸载锁定状态",
            },
            "driver_policy": {
                "permission": "driver.read", "params": {},
                "description": "BYOVD 驱动拦截策略：规则数与哈希计数",
            },
            "memory_status": {
                "permission": "driver.read", "params": {},
                "description": "内核内存扫描器能力与计数",
            },
            "scan_memory": {
                "permission": "driver.read",
                "params": {
                    "process_id": "必填 int 1..4294967295",
                    "deep": "可选 bool，默认 false",
                    "include_mapped": "可选 bool，默认 false",
                    "max_regions": f"可选 int 1..{_KERNEL_MAX_REGIONS}，默认 {_KERNEL_MAX_REGIONS}",
                    "max_findings": f"可选 int 1..{_KERNEL_MAX_FINDINGS}，默认 {_KERNEL_MAX_FINDINGS}",
                },
                "description": "只读内核内存扫描；驱动拒绝访问时结果 ok=false 且 denied=true",
            },
            "image_audit_status": {
                "permission": "driver.read", "params": {},
                "description": "映像审计回调与队列状态",
            },
            "thread_audit_status": {
                "permission": "driver.read", "params": {},
                "description": "线程审计回调与队列状态",
            },
            "drain_thread_events": {
                "permission": "events.read",
                "params": {"limit": f"可选 int 1..{_KERNEL_MAX_THREAD_EVENTS}，默认 {_KERNEL_MAX_THREAD_EVENTS}"},
                "description": "读取并移除内核线程审计事件（消耗队列）",
            },
            "handle_audit_status": {
                "permission": "driver.read", "params": {},
                "description": "句柄权限剥离审计环状态：回调、队列、丢弃与累计缩减计数",
            },
            "drain_handle_events": {
                "permission": "events.read",
                "params": {"limit": f"可选 int 1..{_KERNEL_MAX_HANDLE_EVENTS}，默认 {_KERNEL_MAX_HANDLE_EVENTS}"},
                "description": "读取并移除句柄权限剥离审计事件（含调用方/目标 PID、访问掩码与标志；消耗队列）",
            },
            "clear_handle_events": {
                "permission": "driver.write",
                "params": {"confirm": "必填 true"},
                "description": "清空内核句柄权限剥离审计环；会丢弃尚未读取的审计事件",
            },
            "thread_guard_status": {
                "permission": "driver.read", "params": {},
                "description": "远程线程防护状态与远程线程/句柄缩减计数",
            },
            "set_thread_guard": {
                "permission": "driver.write",
                "params": {"enabled": "必填 bool"},
                "description": "启停远程线程防护：跨进程句柄移除 PROCESS_CREATE_THREAD（已打开句柄不追溯）",
            },
            "boot_guard_status": {
                "permission": "driver.read", "params": {},
                "description": "BootGuard 诊断状态；真实后端已暂停磁盘挂接，保留查询和关闭",
            },
            "set_boot_guard": {
                "permission": "driver.write",
                "params": {
                    "mode": "必填 off|monitor|block；off 需要 confirm=true",
                    "protected_bytes": "可选 int；0=默认 1 MiB，否则 512..16777216",
                    "allow_pids": "可选 int 数组，最多 8 个受信任 PID（启用进程自动受信任）",
                    "confirm": "mode=off 时必填 true",
                },
                "description": "真实后端仅接受 off，monitor/block 只可在模拟后端测试",
            },
            "clear_boot_guard": {
                "permission": "driver.write",
                "params": {"confirm": "必填 true"},
                "description": "关闭启动引导保护并恢复默认配置",
            },
            "boot_guard_events": {
                "permission": "events.read",
                "params": {"limit": f"可选 int 1..{_KERNEL_MAX_BOOT_EVENTS}，默认 {_KERNEL_MAX_BOOT_EVENTS}"},
                "description": "读取并移除启动引导保护事件（消耗队列）",
            },
            "clear_boot_guard_events": {
                "permission": "driver.write",
                "params": {"confirm": "必填 true"},
                "description": "清空启动引导保护事件环",
            },
        },
    },
    "filter": {
        "name": "DreamAVFilter",
        "kind": "minifilter",
        "ports": {
            "status": r"\DreamAVFilterStatusPort",
            "protect": r"\DreamAVFilterProtectPort",
            "broker": r"\DreamAVFilterPort",
        },
        "backend": "dreamav.r0.filter_client",
        "related_methods": ["file_protect.status", "file_protect.add_path",
                            "file_protect.remove_path", "file_protect.grant",
                            "file_protect.revoke", "file_protect.set_enabled",
                            "file_protect.reapply"],
        "actions": {
            "status": {
                "permission": "driver.read", "params": {},
                "description": "只读打开状态端口读取门控/访问统计；不抢占单连接 broker 端口",
            },
        },
    },
    "wfp": {
        "name": "DreamAVWfp",
        "kind": "wfp-callout",
        "device": r"\\.\Global\DreamAVWfp",
        "backend": "dreamav.network.wfp_client",
        "related_methods": ["network.status", "network.preview", "network.set_policy",
                            "network.set_enabled", "network.clear", "network.reapply"],
        "actions": {
            "status": {
                "permission": "driver.read", "params": {},
                "description": "驱动加载/就绪/ABI/版本/能力与规则数",
            },
            "stats": {
                "permission": "driver.read", "params": {},
                "description": "WFP 分类/匹配/阻止统计与每条规则命中计数",
            },
            "rules": {
                "permission": "driver.read", "params": {},
                "description": "解码当前 WFP 规则表（含网络控制保留规则段）",
            },
            "lockdown_status": {
                "permission": "driver.read", "params": {},
                "description": "内核应急网络锁定状态（需 DreamAVWfp 1.5.0+）",
            },
            "lockdown_enable": {
                "permission": "driver.write",
                "params": {
                    "ttl_seconds": f"可选 int 0..{_WFP_LOCKDOWN_MAX_TTL}，0=直到显式释放",
                    "allow_process_ids": f"可选 PID 列表（最多 {_WFP_LOCKDOWN_MAX_PIDS} 个，进程退出内核自动移除）",
                    "name": "可选标签，最多 63 字符",
                },
                "description": "启用内核应急网络锁定：阻断除回环与白名单 PID 外的全部流量，并追断未放行的既有 TCP 流",
            },
            "lockdown_release": {
                "permission": "driver.write", "params": {"confirm": "必填 true"},
                "description": "解除内核应急网络锁定（幂等；保留累计阻断/追断计数）",
            },
            "egress_guard_status": {
                "permission": "driver.read", "params": {},
                "description": "内核出口连接速度/目标分散度守卫状态（需 DreamAVWfp 1.6.0+）",
            },
            "egress_guard_enable": {
                "permission": "driver.write",
                "params": {
                    "mode": "可选 monitor|brake|off，默认 monitor；brake 会临时阻断触发的 PID 出口连接",
                    "window_seconds": f"可选 int 1..{_WFP_EGRESS_MAX_WINDOW}，默认 10",
                    "connection_threshold": f"可选 int 1..{_WFP_EGRESS_MAX_CONNECTIONS}，默认 64",
                    "target_threshold": f"可选 int 1..{_WFP_EGRESS_MAX_TARGETS}，默认 12",
                    "cooldown_seconds": f"可选 int（brake 模式 1..{_WFP_EGRESS_MAX_COOLDOWN}，monitor 0..{_WFP_EGRESS_MAX_COOLDOWN}），默认 30",
                    "allow_process_ids": f"可选 PID 列表（最多 {_WFP_EGRESS_MAX_PIDS} 个，进程退出内核自动移除）",
                    "evict": "可选 bool，默认 false；刹车时追断该 PID 既有出站 TCP 流",
                    "name": "可选标签，最多 63 字符",
                },
                "description": "配置内核出口速度守卫（固定 64 桶、零分类热路径分配；PID 0..4/回环/白名单不参与评估）",
            },
            "egress_guard_clear": {
                "permission": "driver.write", "params": {"confirm": "必填 true"},
                "description": "关闭并清空内核出口速度守卫与累计计数（幂等）",
            },
            "sweep_guard_status": {
                "permission": "driver.read", "params": {},
                "description": "内核入站扫描/端口探测守卫状态（需 DreamAVWfp 1.7.0+）",
            },
            "sweep_guard_enable": {
                "permission": "driver.write",
                "params": {
                    "mode": "可选 monitor|brake|off，默认 monitor；brake 会临时阻断触发的来源地址入站连接",
                    "window_seconds": f"可选 int 1..{_WFP_SWEEP_MAX_WINDOW}，默认 10",
                    "connection_threshold": f"可选 int 1..{_WFP_SWEEP_MAX_CONNECTIONS}，默认 64",
                    "port_threshold": f"可选 int 1..{_WFP_SWEEP_MAX_PORTS}，默认 12",
                    "cooldown_seconds": f"可选 int（brake 模式 1..{_WFP_SWEEP_MAX_COOLDOWN}，monitor 0..{_WFP_SWEEP_MAX_COOLDOWN}），默认 60",
                    "allow_sources": f"可选来源 IP 地址列表（IPv4/IPv6，最多 {_WFP_SWEEP_MAX_SOURCES} 个，IPv4-mapped IPv6 归一为 IPv4）",
                    "evict": "可选 bool，默认 false；刹车时追断该来源既有入站 TCP 流",
                    "name": "可选标签，最多 63 字符",
                },
                "description": "配置内核入站扫描守卫（固定 64 个来源桶、零分类热路径分配；回环/未指定/组播/白名单来源不参与评估）",
            },
            "sweep_guard_clear": {
                "permission": "driver.write", "params": {"confirm": "必填 true"},
                "description": "关闭并清空内核入站扫描守卫与累计计数（幂等）",
            },
            "port_scan_guard_status": {
                "permission": "driver.read", "params": {},
                "description": "内核出站端口扫描/横向探测守卫状态（需 DreamAVWfp 1.8.0+）",
            },
            "port_scan_guard_enable": {
                "permission": "driver.write",
                "params": {
                    "mode": "可选 monitor|brake|off，默认 monitor；brake 会临时阻断触发的 PID 出站连接",
                    "window_seconds": f"可选 int 1..{_WFP_PORT_SCAN_MAX_WINDOW}，默认 10",
                    "host_threshold": f"可选 int 1..{_WFP_PORT_SCAN_MAX_HOSTS}，默认 8",
                    "port_threshold": f"可选 int 1..{_WFP_PORT_SCAN_MAX_PORTS}，默认 16",
                    "cooldown_seconds": f"可选 int（brake 模式 1..{_WFP_PORT_SCAN_MAX_COOLDOWN}，monitor 0..{_WFP_PORT_SCAN_MAX_COOLDOWN}），默认 60",
                    "allow_process_ids": f"可选 PID 列表（最多 {_WFP_PORT_SCAN_MAX_PIDS} 个，进程退出内核自动移除）",
                    "evict": "可选 bool，默认 false；刹车时追断该 PID 既有出站 TCP 流",
                    "name": "可选标签，最多 63 字符",
                },
                "description": "配置内核出站端口扫描守卫（固定 64 个 PID 桶、零分类热路径分配；按窗口内去重远端主机数/端口数判定；PID 0..4/回环/未指定/组播/广播目标/白名单不参与评估）",
            },
            "port_scan_guard_clear": {
                "permission": "driver.write", "params": {"confirm": "必填 true"},
                "description": "关闭并清空内核出站端口扫描守卫与累计计数（幂等）",
            },
        },
    },
    "guard": {
        "name": "DreamAVGuard",
        "kind": "minifilter-policy",
        "ports": {"status": r"\DreamAVGuardStatus", "control": r"\DreamAVGuardControl"},
        "backend": "dreamav.guard.driver_client",
        "related_methods": ["drivers.invoke(driver=guard,action=set_policy)",
                            "drivers.invoke(driver=guard,action=reset)"],
        "actions": {
            "status": {
                "permission": "driver.read", "params": {},
                "description": "通过状态端口读取文件/注册表/进程策略模式、审计与阻止计数",
            },
            "set_policy": {
                "permission": "driver.write",
                "params": {
                    "file_mode": "可选 allow|audit|block，缺省 allow（不支持 managed）",
                    "registry_mode": "可选 allow|audit|block，缺省 allow",
                    "process_mode": "可选 allow|audit|block，缺省 allow",
                    "image": "process_mode 非 allow 时必填受保护目录内直接子级 .exe 文件名；allow 时必须为空",
                    "sha256": "可选 64 位十六进制；需 image",
                    "signer": "可选 40 位十六进制证书指纹；需 image",
                },
                "description": "以 loader 进程持有 Guard 控制端口并应用策略；连接断开/loader 退出自动恢复 allow",
            },
            "reset": {
                "permission": "driver.write", "params": {},
                "description": "将 loader 持有的 Guard 策略恢复为 allow/allow/allow 并释放控制端口；不抢占他人连接",
            },
        },
    },
}

DRIVER_CATALOG["kernel"]["actions"].update({
    "version": {
        "permission": "driver.read", "params": {},
        "description": "驱动版本、协议版本、PPL/自保护能力位与规则/保护进程上限",
    },
    "driver_status": {
        "permission": "driver.read", "params": {},
        "description": "驱动原始 status：模式、事件队列、进程/注册表/放行规则计数与丢弃统计",
    },
    "legacy_self_protection_status": {
        "permission": "driver.read", "params": {},
        "description": "旧版 self-PPL（0.13.15 起仅 ABI 兼容）状态",
    },
    "get_process_ppl": {
        "permission": "driver.read", "params": {"process_id": "必填 int 1..4294967295"},
        "description": "查询单个进程当前 EPROCESS 保护/签名级别（只读）",
    },
    "drain_events": {
        "permission": "events.read",
        "params": {"limit": f"可选 int 1..{_KERNEL_MAX_EVENT_BATCH}，默认 64"},
        "description": "经 loader 规则引擎排空主事件队列并返回归一化事件（会消费队列；规则照常评估）",
    },
    "drain_image_events": {
        "permission": "events.read",
        "params": {"limit": f"可选 int 1..{_KERNEL_MAX_EVENT_BATCH}，默认 64"},
        "description": "排空映像审计原始队列并先送入规则引擎评估（会消费队列）",
    },
    "clear_events": {
        "permission": "driver.write",
        "params": {"confirm": "必填 true"},
        "description": "清空驱动主事件队列；会丢弃尚未轮询的原始事件",
    },
    "terminate_process": {
        "permission": "driver.write",
        "params": {"process_id": "必填 int", "create_time": "可选 int>=0 身份校验"},
        "description": "通过内核终止进程；拒绝系统 PID、loader 自身及其保护清单内进程",
    },
    "terminate_thread": {
        "permission": "driver.write",
        "params": {"process_id": "必填 int", "thread_id": "必填 int",
                   "process_create_time": "可选 int>=0", "thread_create_time": "可选 int>=0"},
        "description": "通过内核终止线程；0.13.15+ 返回 ok=false / STATUS_NOT_SUPPORTED（动作级结果）",
    },
    "add_process": {
        "permission": "driver.write", "params": {"path": "必填绝对进程映像路径"},
        "description": "向驱动进程阻止名单追加条目（附加式，不清空已有项）",
    },
    "clear_processes": {
        "permission": "driver.write", "params": {"confirm": "必填 true"},
        "description": "清空驱动进程阻止名单；存在 loader 规则同步条目时返回 ERR_CONFLICT",
    },
    "add_key": {
        "permission": "driver.write",
        "params": {"key": "必填注册表路径", "subtree": "可选 bool，默认 true",
                   "value": "可选精确值名"},
        "description": "向驱动注册表保护名单追加条目（附加式）",
    },
    "clear_keys": {
        "permission": "driver.write", "params": {"confirm": "必填 true"},
        "description": "清空驱动注册表保护名单；存在 loader 规则同步条目时返回 ERR_CONFLICT",
    },
    "add_allow_process": {
        "permission": "driver.write", "params": {"path": "必填进程映像路径"},
        "description": "向驱动放行进程名单追加条目",
    },
    "clear_allow_processes": {
        "permission": "driver.write", "params": {"confirm": "必填 true"},
        "description": "清空驱动放行进程名单",
    },
    "set_mode": {
        "permission": "driver.write", "params": {"mode": "必填 monitor|block"},
        "description": "切换驱动 monitor/block 模式",
    },
    "set_protection_mode": {
        "permission": "driver.write", "params": {"mode": "必填 enabled|disabled"},
        "description": "启用/停用进程句柄保护；存在保护声明或 loader 自保护时禁止 disabled",
    },
    "set_kernel_self_protection": {
        "permission": "driver.write", "params": {"enabled": "必填 bool"},
        "description": "启用内核自保护锚点（幂等）；enabled=false 永远禁止（保护 loader 自身）",
    },
    "set_self_protection": {
        "permission": "driver.write",
        "params": {"enabled": "必填 bool", "confirm": "必填 true"},
        "description": "旧版 self-PPL ABI 兼容入口；0.13.15+ 返回 ok=false/STATUS_NOT_SUPPORTED",
    },
    "set_driver_policy": {
        "permission": "driver.write",
        "params": {"block_names": "必填字符串列表（驱动文件名）",
                   "allow_names": "可选字符串列表", "enabled": "可选 bool 默认 true"},
        "description": "设置 BYOVD 驱动加载拦截策略（最多各 64 条，不含路径分隔符）",
    },
    "set_driver_hashes": {
        "permission": "driver.write",
        "params": {"hashes": "必填 64 位十六进制 SHA-256 字符串列表（最多 8192 条）"},
        "description": "设置 BYOVD 驱动哈希名单（驱动原子切换；最多 8192 条）",
    },
    "clear_driver_hashes": {
        "permission": "driver.write", "params": {},
        "description": "清空 BYOVD 驱动哈希名单",
    },
    "protect_process": {
        "permission": "protection.write",
        "params": {"process_id": "必填 int", "image": "可选路径", "create_time": "可选 int",
                   "label": "可选字符串"},
        "description": "经保护声明管理器声明保护（持久化/引用计数，与 protection.* 完全一致）",
    },
    "unprotect_process": {
        "permission": "protection.write",
        "params": {"process_id": "必填 int"},
        "description": "撤销本合作方保护声明（内置/loader 声明不可撤销）",
    },
    "set_ppl": {
        "permission": "ppl.write",
        "params": {"process_id": "必填 int", "level": "可选 antimalware",
                   "image": "可选", "create_time": "可选", "label": "可选"},
        "description": "经保护管理器声明实验性 PPL-like（引用计数，与 protection.set_ppl 一致）",
    },
    "clear_ppl": {
        "permission": "ppl.write", "params": {"process_id": "必填 int"},
        "description": "清除本合作方的 PPL-like 声明（内置/loader 不可清除）",
    },
    "ppl_status": {
        "permission": "ppl.read", "params": {},
        "description": "查看本合作方可见的 PPL-like 能力与声明状态",
    },
})

DRIVER_CATALOG["filter"]["actions"].update({
    "access_status": {
        "permission": "driver.read", "params": {},
        "description": "通过 loader 持有的 Protect 端口读取访问控制规则/拦截计数",
    },
    "access_reapply": {
        "permission": "file_protect.write", "params": {},
        "description": "将内置+合作方 file_protect 合并结果重新下发 Protect 端口（等价 file_protect.reapply）",
    },
    "access_clear": {
        "permission": "file_protect.write", "params": {},
        "description": "仅当没有任何有效文件保护规则时清空访问控制；否则 ERR_CONFLICT",
    },
})

DRIVER_CATALOG["wfp"]["actions"].update({
    "version": {
        "permission": "driver.read", "params": {},
        "description": "调用 GET_VERSION 读取驱动就绪/版本/ABI/能力与上限",
    },
    "rule_add": {
        "permission": "driver.write",
        "params": {"rule": {"direction": "outbound|inbound", "action": "PERMIT|BLOCK",
                            "protocol": "ANY|TCP|UDP", "local_address": "可选 IP/CIDR",
                            "remote_address": "可选 IP/CIDR", "local_port": "可选 0..65535",
                            "remote_port": "可选 0..65535", "process_id": "可选 int",
                            "program": "可选程序绝对路径", "priority": "可选 uint32",
                            "enabled": "可选 bool", "family": "可选 0|4|6",
                            "name": "可选规则名"},
                   "rule_id": "可选 0x4E440000..0x4E440FFF 合作方保留编号段"},
        "description": "原子追加一条合作方原始 WFP 规则（保留网络控制/Guard/主程序诊断规则）",
    },
    "rule_delete": {
        "permission": "driver.write", "params": {"rule_id": "必填合作方保留编号段 ID"},
        "description": "删除一条合作方原始 WFP 规则（不能删除其他所有者规则）",
    },
    "rules_apply": {
        "permission": "driver.write",
        "params": {"rules": "必填规则对象列表（最多 4096 条，自动分配合作方保留段 ID）"},
        "description": "原子替换合作方原始 WFP 规则分区；保留网络控制/Guard/主程序规则",
    },
    "rules_clear": {
        "permission": "driver.write", "params": {},
        "description": "清空合作方原始 WFP 规则分区；不影响其他所有者规则",
    },
    "clear_rules": {
        "permission": "driver.write", "params": {"confirm": "必填 true"},
        "description": "清空整个 WFP 规则表；若存在网络控制/Guard/主程序规则则 ERR_CONFLICT",
    },
})

DRIVER_CATALOG["kernel"]["related_methods"].extend([
    "protection.status", "protection.list", "protection.protect_process",
    "protection.unprotect_process", "protection.ppl_status", "protection.set_ppl",
    "protection.clear_ppl",
])

DRIVER_CATALOG["wesp"] = {
    "name": "WESP (Windows Endpoint Security Platform)",
    "kind": "os-endpoint-security-platform",
    "device": "espclient.dll + wesp.sys（用户态 API，非独立自研驱动）",
    "backend": "dreamav.wesp / dreamav.partner.wesp_runtime",
    "requires": "Windows 11 25H2/26H2 预览版（build 26200.9818/26300.9818+）、espclient.dll/wesp.sys、管理员权限",
    "related_methods": ["drivers.invoke(driver=wesp,action=start/stop/events)"],
    "actions": {
        "status": {
            "permission": "driver.read", "params": {},
            "description": "WESP 探测 + loader 持有的监控状态/队列/指标/回调错误/防御规则摘要",
        },
        "probe": {
            "permission": "driver.read", "params": {},
            "description": "只读环境探测：dll/sys 是否安装、系统 build、预览支持、管理员、测试模式、导出缺失、调试标记",
        },
        "exports": {
            "permission": "driver.read", "params": {},
            "description": "espclient.dll 导出覆盖：required/available/missing",
        },
        "tagging_status": {
            "permission": "driver.read", "params": {"image_path": "可选 string <=1024"},
            "description": "WESP 调试进程标记/权限状态（PE integrity check、IFEO、token claim）",
        },
        "rules": {
            "permission": "driver.read", "params": {},
            "description": "内置 WESP 主动防御规则目录（id/label/events/severity/verdict/mitre/action_hint/description）与覆盖摘要",
        },
        "native_rules": {
            "permission": "driver.read", "params": {"event_type": "可选 int 1..100000"},
            "description": "WESP 原生 BLOCK 规则目录（默认按 event_type 过滤或返回全部）",
        },
        "rules_evaluate": {
            "permission": "driver.read", "params": {"event": "必填 WESP 事件对象（含 event 名称，<=64KiB）"},
            "description": "用内置 WESP 防御规则离线评估一条事件，返回 matches/primary_match",
        },
        "schema": {
            "permission": "driver.read", "params": {},
            "description": "WESP 协议模式：46 个事件类型/分类/覆盖规则、能力位、扫描强度、原生 BLOCK 事件、限额与归一化字段",
        },
        "start": {
            "permission": "driver.write",
            "params": {"duration": "可选 0..86400 秒，0=持续运行",
                       "defense_rules": "可选 bool 默认 true",
                       "active_block": "可选 bool 默认 false（启用 WESP 原生 BLOCK 规则）",
                       "file_events": "可选 bool 默认 false",
                       "all_events": "可选 bool 默认 true",
                       "dedupe_seconds": "可选 0..60 默认 2",
                       "scan_strength": "可选 fast|balanced|deep|all 默认 deep"},
            "description": "启动 loader 持有的 WESP 监控 worker（单实例；事件自动归一化并送入内置+合作方规则引擎）",
        },
        "stop": {
            "permission": "driver.write", "params": {},
            "description": "停止 WESP worker 并等待队列清理（ok=false 表示尚未完成，可重试）",
        },
        "events": {
            "permission": "driver.read",
            "params": {"limit": "可选 1..1000 默认 100", "drain": "可选 bool 默认 false",
                       "since_seq": "可选 int>=0，仅返回 seq>since_seq",
                       "event": "可选 WESP 事件名精确过滤（<=128）",
                       "category": "可选事件分类精确过滤（<=64）",
                       "matched_only": "可选 bool 默认 false，仅命中规则/被阻止的事件"},
            "description": "读取 loader 缓冲的 WESP 事件（seq/received_at/event/category/matched；drain=true 消费匹配项）",
        },
        "clear_events": {
            "permission": "driver.write", "params": {"confirm": "必填 true"},
            "description": "清空 loader 的 WESP 事件缓冲（不影响驱动/WESP 内部队列）",
        },
        "metrics": {
            "permission": "driver.read", "params": {},
            "description": "WESP 指标、订阅列表、回调错误、策略摘要与异步规则评估队列统计（ingest_*）",
        },
    },
}

DRIVER_CATALOG["arp"] = {
    "name": "DreamAVArp",
        "kind": "ndis-lightweight-filter",
        "device": r"\\.\DreamAVArp",
        "backend": "ndis 6.30 lwf",
        "driver_version_min": "1.0.0",
        "actions": {
            "status": {
                "permission": "driver.read", "params": {},
                "description": "ARP 防护状态：模式、标志、阻断原因、绑定数、接口数、计数与生效网关 MAC",
            },
            "set_config": {
                "permission": "driver.write",
                "params": {
                    "mode": "可选 off|monitor|block，默认 monitor；off 需要 confirm=true",
                    "flags": "可选 learn_gateway|allow_unicast_only，或名称数组/位掩码",
                    "block_reasons": "可选 gateway_mismatch|static_mismatch|duplicate_claim|invalid_sender 或位掩码；默认仅网关/静态不匹配",
                    "window_seconds": "可选 int，0=默认 300，否则 5..3600",
                    "gateway_ip": "可选 IPv4，默认 0.0.0.0",
                    "gateway_mac": "可选 MAC，默认 00:00:00:00:00:00",
                    "bindings": "可选数组，最多 16 条 {ip, mac}",
                    "confirm": "mode=off 时必填 true",
                },
                "description": "上传完整 ARP 防护快照（替换旧配置），立即返回驱动状态",
            },
            "clear": {
                "permission": "driver.write",
                "params": {"confirm": "必填 true"},
                "description": "关闭并清空 ARP 防护配置",
            },
            "events": {
                "permission": "events.read",
                "params": {"limit": f"可选 int 1..{_ARP_MAX_EVENTS}，默认 {_ARP_MAX_EVENTS}"},
                "description": "读取并移除 ARP 事件（发送方/目标 IP-MAC、方向、原因、是否阻断）",
            },
            "clear_events": {
                "permission": "driver.write",
                "params": {"confirm": "必填 true"},
                "description": "清空 ARP 事件环",
            },
    },
}
DRIVER_CATALOG["api_guard"] = {
    "name": "DreamAVApiGuard",
    "kind": "kernel-api-interception",
    "device": r"\\.\DreamAVApiGuard",
    "backend": "DreamAVApiGuard.sys 1.8.1（多租户隔离 + 512 规则池/单租户上限 480/保留 32 槽 + 租户类型索引；ObRegisterCallbacks + CmRegisterCallbackEx + PsSetCreateProcessNotifyRoutineEx）",
    "driver_version_min": "1.8.0",
    "related_methods": ["drivers.invoke(driver=api_guard, ...)"],
    "actions": {
        "status": {
            "permission": "driver.read", "params": {},
            "description": "内核态 API 拦截驱动状态：模式、规则数/代数、回调位图、事件环与检查/阻断计数",
        },
        "version": {
            "permission": "driver.read", "params": {},
            "description": "ABI/驱动版本（1.2.0+ 多租户、1.3.0 起 256 规则池、1.4.0 增加映像加载/远程线程内核 Hook、1.5.0 增加注册表 Hive 装载/卸载/替换/保存内核 Hook、1.6.0 增加可选注册表查询/枚举只读 Hook、1.7.0 增加可选注册表打开/元数据写入/安全描述符查询 Hook、1.8.0 将共享规则池扩展至 512 条且单租户上限 480 条/为另一租户保留 32 槽）、max_rules/max_owner_rules/reserved_rules、max_owners/events_per_owner、tenant_ready、规则与事件容量、已注册回调位图（GET_VERSION）",
        },
        "set_mode": {
            "permission": "driver.write",
            "params": {"mode": "必填 monitor|block；monitor 只记录不拦截，block 应用规则动作"},
            "description": "设置合作租户（owner=1）的拦截模式（规则动作仍按每条规则的 monitor/block 执行）；不影响 DreamAV 主程序的系统租户模式",
        },
        "set_rules": {
            "permission": "driver.write",
            "params": {
                "rules": "必填规则数组（共享 256 条总容量；DreamAV 主程序常驻 224 条内置规则时合作租户保留 32 槽；仅全量替换合作租户 owner=1 自己的规则）",
                "rule.type": "process_access|registry|process_create|kernel_image|thread_create",
                "rule.action": "monitor|block（默认 block；kernel_image/thread_create 仅支持 monitor）",
                "rule.caller": "可选调用方镜像通配符，默认 *（可写 DOS 路径/原生 NT 路径/文件名）",
                "rule.target": "必填目标镜像通配符或注册表键通配符（HKLM/HKCU/... 自动转 native）",
                "rule.value": "可选：registry 值名通配符；process_create 命令行通配符；kernel_image 为 kernel|user|空（镜像类别）",
                "rule.operations": "可选：process_access=create|duplicate|all；registry=set_value|delete_value|create_key|delete_key|rename_key|set_security|restore|load_key|unload_key|replace_key|save_key|query_key|query_value|enumerate_key|enumerate_value|open_key|set_information_key|query_security|all|queries|read_all（all 仅写入/生命周期 0x7FF，读查询/打开/安全描述符查询与 1.7 元数据写入须显式声明）；kernel_image=load；thread_create=create",
                "rule.access_mask": "可选：process_access 危险访问位掩码（0=默认集合，子集 0x1FFB）",
            },
            "description": "上传合作方规则快照（仅替换合作租户 owner=1 的规则子集，保留系统租户规则；池满返回冲突错误不驱逐）；路径在用户态归一化为 native NT 形式",
        },
        "get_rules": {
            "permission": "driver.read", "params": {},
            "description": "读取合作租户（owner=1）规则子集、本地索引与代数（native 路径原样返回；IOCTL 要求读写权限，仅管理员可用；不影响系统租户规则）",
        },
        "clear_rules": {
            "permission": "driver.write", "params": {"confirm": "必填 true"},
            "description": "清空合作租户（owner=1）自己的规则（需要 confirm=true）；永不清理系统租户规则",
        },
        "events": {
            "permission": "events.read",
            "params": {"limit": f"可选 int 1..{_API_GUARD_MAX_EVENTS}，默认 {_API_GUARD_EVENT_BATCH}"},
            "description": "读取并移除合作租户（owner=1）自身的 API 拦截事件（进程/线程句柄访问剥离、注册表写/删除/重命名/恢复/1.5.0 Hive 生命周期、1.6.0 可选只读查询/枚举、1.7.0 可选打开键/键元数据写入/安全描述符查询、进程创建、1.4.0 映像加载/远程线程创建；每批最多 16 条，自动分批至 64 条；事件带 owner_id=1 且不会读取系统租户事件）；事件同时经 normalize_api_guard_event 归一化为 api_guard_event 进入合作方规则与后台轮询",
        },
        "clear_events": {
            "permission": "driver.write", "params": {"confirm": "必填 true"},
            "description": "清空合作租户（owner=1）自己的事件环（需要 confirm=true）；不影响系统租户事件环",
        },
        "set_anchor": {
            "permission": "driver.write",
            "params": {"process_id": "int 0..4294967295，0=清除；或字符串 loader 表示当前加载器 PID（推荐）"},
            "description": "设置合作租户（owner=1）修改自保护锚点：非 0 时只有锚点 PID 能改合作租户模式/规则/锚点并读取/清空合作租户事件环；不影响系统租户锚点",
        },
        "rules": {
            "permission": "driver.read", "params": {},
            "description": "get_rules 的别名",
        },
    },
}
DRIVER_NAMES = ("kernel", "filter", "wfp", "arp", "guard", "wesp", "api_guard")
DRIVER_CATALOG["permissions"] = {
    "read": "driver.read", "write": "driver.write", "events": "events.read",
    "protection": "protection.read / protection.write",
    "ppl": "ppl.read / ppl.write", "file_protect": "file_protect.write",
    "wesp": "driver.read / driver.write",
    "arp": "driver.read / driver.write / events.read",
    "api_guard": "driver.read / driver.write / events.read",
}


def _err(driver: str, action: str, message: str, *, reason: str = "driver_unavailable",
         retryable: bool = False, code: int | None = None) -> p.ProtocolError:
    return p.ProtocolError(
        code if code is not None else p.ERR_BACKEND_UNAVAILABLE,
        message, retryable=retryable,
        details={"driver": driver, "action": action, "reason": reason})


def _require_pid(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 0xFFFFFFFF:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "process_id must be an integer in 1..4294967295")
    return int(value)


def _optional_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"{name} must be a boolean")
    return value


def _optional_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              f"{name} must be an integer in {minimum}..{maximum}")
    return int(value)


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"{name} must be a boolean")
    return value


def _require_string(value: Any, name: str, *, max_len: int = 1024,
                    allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"{name} must be a string")
    text = value.strip()
    if (not text and not allow_empty) or len(text) > max_len or "\x00" in text:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              f"{name} must be 1..{max_len} characters without NUL")
    return text


def _require_confirm(params: dict[str, Any]) -> None:
    if params.get("confirm") is not True:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "confirm=true is required for this destructive action")


def _optional_nonnegative_int(value: Any, name: str, maximum: int = 0xFFFFFFFFFFFFFFFF) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              f"{name} must be an integer in 0..{maximum}")
    return int(value)


def _require_string_list(value: Any, name: str, *, max_items: int,
                         max_len: int = 63, max_bytes: int | None = None) -> list[str]:
    if not isinstance(value, list) or len(value) > max_items:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              f"{name} must be a list of at most {max_items} strings")
    result: list[str] = []
    total_bytes = 0
    for item in value:
        text = _require_string(item, name + "[]", max_len=max_len)
        total_bytes += len(text.encode("utf-8"))
        result.append(text)
    if max_bytes is not None and total_bytes > max_bytes:
        raise p.ProtocolError(p.ERR_PAYLOAD_TOO_LARGE,
                              f"{name} exceeds encoded size limit")
    return result


def _require_hex_list(value: Any, name: str, *, max_items: int = 8192) -> list[bytes]:
    if not isinstance(value, list) or len(value) > max_items:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              f"{name} must be a list of at most {max_items} SHA-256 strings")
    digests: list[bytes] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", item):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  f"{name}[] must contain 64 hexadecimal digits")
        normal = item.lower()
        if normal not in seen:
            seen.add(normal)
            digests.append(bytes.fromhex(normal))
    return digests


def _wfp_rule_spec(rule: Any, *, label: str = "rule") -> dict[str, Any]:
    if not isinstance(rule, dict):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"{label} must be an object")
    unknown = sorted(set(rule) - _WFP_RULE_KEYS)
    if unknown:
        raise p.ProtocolError(
            p.ERR_INVALID_PARAMS,
            f"{label} has unsupported fields: {', '.join(unknown)}; allowed: "
            + ", ".join(sorted(_WFP_RULE_KEYS)))
    spec = dict(rule)
    for key in ("direction", "protocol", "action", "program", "local_address",
                "remote_address", "name"):
        if key in spec and not isinstance(spec[key], str):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"{label}.{key} must be a string")
    for key in ("local_port", "remote_port", "priority", "family"):
        if key in spec and (isinstance(spec[key], bool) or not isinstance(spec[key], int)):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"{label}.{key} must be an integer")
    if "process_id" in spec and (isinstance(spec["process_id"], bool)
                                 or not isinstance(spec["process_id"], int)
                                 or spec["process_id"] < 0):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"{label}.process_id must be uint")
    if "enabled" in spec and not isinstance(spec["enabled"], bool):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"{label}.enabled must be a boolean")
    return spec


def _wfp_guard_name(raw_name: Any) -> str:
    if not isinstance(raw_name, str):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "name must be a string")
    name = raw_name.strip()
    if "\x00" in name or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "name must be at most 63 characters without control characters")
    try:
        encoded = name.encode("utf-16-le")
    except UnicodeEncodeError as exc:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "name must contain valid Unicode characters") from exc
    if len(encoded) > 126:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "name must be at most 63 characters without control characters")
    return name


def _wfp_lockdown_spec(params: dict[str, Any]) -> tuple[int, list[int], str]:
    ttl = _optional_int(params.get("ttl_seconds", 0), "ttl_seconds",
                        0, _WFP_LOCKDOWN_MAX_TTL)
    raw_pids = params.get("allow_process_ids", [])
    if raw_pids is None:
        raw_pids = []
    if not isinstance(raw_pids, list):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "allow_process_ids must be a list")
    if len(raw_pids) > _WFP_LOCKDOWN_MAX_PIDS:
        raise p.ProtocolError(
            p.ERR_INVALID_PARAMS,
            f"allow_process_ids supports at most {_WFP_LOCKDOWN_MAX_PIDS} process ids")
    pids: list[int] = []
    for value in raw_pids:
        pid = _require_pid(value)
        if pid in pids:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  "allow_process_ids must not contain duplicates")
        pids.append(pid)
    raw_name = params.get("name", "")
    name = _wfp_guard_name(raw_name)
    return ttl, pids, name


def _wfp_egress_spec(params: dict[str, Any]) -> dict[str, Any]:
    raw_mode = params.get("mode", "monitor")
    if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in ("off", "monitor", "brake"):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "mode must be one of off, monitor, brake")
    mode = raw_mode.strip().lower()
    window = _optional_int(params.get("window_seconds", 10), "window_seconds",
                           1, _WFP_EGRESS_MAX_WINDOW)
    connections = _optional_int(params.get("connection_threshold", 64),
                                "connection_threshold", 1, _WFP_EGRESS_MAX_CONNECTIONS)
    targets = _optional_int(params.get("target_threshold", 12), "target_threshold",
                            1, _WFP_EGRESS_MAX_TARGETS)
    cooldown_min = 1 if mode == "brake" else 0
    cooldown = _optional_int(params.get("cooldown_seconds", 30), "cooldown_seconds",
                             cooldown_min, _WFP_EGRESS_MAX_COOLDOWN)
    evict = params.get("evict", False)
    if not isinstance(evict, bool):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "evict must be a boolean")
    raw_pids = params.get("allow_process_ids", [])
    if raw_pids is None:
        raw_pids = []
    if not isinstance(raw_pids, list):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "allow_process_ids must be a list")
    if len(raw_pids) > _WFP_EGRESS_MAX_PIDS:
        raise p.ProtocolError(
            p.ERR_INVALID_PARAMS,
            f"allow_process_ids supports at most {_WFP_EGRESS_MAX_PIDS} process ids")
    pids: list[int] = []
    for value in raw_pids:
        pid = _require_pid(value)
        if pid in pids:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  "allow_process_ids must not contain duplicates")
        pids.append(pid)
    raw_name = params.get("name", "")
    name = _wfp_guard_name(raw_name)
    return {
        "mode": mode, "window_seconds": window,
        "connection_threshold": connections, "target_threshold": targets,
        "cooldown_seconds": cooldown, "allow_process_ids": pids,
        "evict": evict, "name": name,
    }


def _empty_egress_state() -> dict[str, Any]:
    return {
        "size": 512, "active": False, "mode": "off", "mode_value": 0,
        "flags": 0, "evict": False, "window_seconds": 0,
        "connection_threshold": 0, "target_threshold": 0, "cooldown_seconds": 0,
        "allow_count": 0, "allow_process_ids": [], "tracked_processes": 0,
        "active_brakes": 0, "trip_events": 0,
        "created_filetime": 0, "created_unix": 0.0, "created": "",
        "updated_filetime": 0, "updated_unix": 0.0, "updated": "",
        "observed_outbound": 0, "trips": 0, "brakes": 0, "blocked": 0,
        "evicted": 0, "failed": 0, "dropped": 0, "name": "",
    }


def _wfp_sweep_spec(params: dict[str, Any]) -> dict[str, Any]:
    raw_mode = params.get("mode", "monitor")
    if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in ("off", "monitor", "brake"):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "mode must be one of off, monitor, brake")
    mode = raw_mode.strip().lower()
    window = _optional_int(params.get("window_seconds", 10), "window_seconds",
                           1, _WFP_SWEEP_MAX_WINDOW)
    connections = _optional_int(params.get("connection_threshold", 64),
                                "connection_threshold", 1, _WFP_SWEEP_MAX_CONNECTIONS)
    ports = _optional_int(params.get("port_threshold", 12), "port_threshold",
                          1, _WFP_SWEEP_MAX_PORTS)
    cooldown_min = 1 if mode == "brake" else 0
    cooldown = _optional_int(params.get("cooldown_seconds", 60), "cooldown_seconds",
                             cooldown_min, _WFP_SWEEP_MAX_COOLDOWN)
    evict = params.get("evict", False)
    if not isinstance(evict, bool):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "evict must be a boolean")
    raw_sources = params.get("allow_sources", [])
    if raw_sources is None:
        raw_sources = []
    if not isinstance(raw_sources, list):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "allow_sources must be a list")
    if len(raw_sources) > _WFP_SWEEP_MAX_SOURCES:
        raise p.ProtocolError(
            p.ERR_INVALID_PARAMS,
            f"allow_sources supports at most {_WFP_SWEEP_MAX_SOURCES} addresses")
    from ..network import wfp_client as wfp
    sources: list[str] = []
    for value in raw_sources:
        try:
            _, _, _, canonical = wfp._sweep_source_parts(value)
        except ValueError as exc:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, str(exc)) from exc
        if canonical in sources:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  "allow_sources must not contain duplicates")
        sources.append(canonical)
    raw_name = params.get("name", "")
    name = _wfp_guard_name(raw_name)
    return {
        "mode": mode, "window_seconds": window,
        "connection_threshold": connections, "port_threshold": ports,
        "cooldown_seconds": cooldown, "allow_sources": sources,
        "evict": evict, "name": name,
    }


def _empty_sweep_state() -> dict[str, Any]:
    return {
        "size": 448, "active": False, "mode": "off", "mode_value": 0,
        "flags": 0, "evict": False, "window_seconds": 0,
        "connection_threshold": 0, "port_threshold": 0, "cooldown_seconds": 0,
        "allow_count": 0, "allow_sources": [], "tracked_sources": 0,
        "active_brakes": 0, "trip_events": 0,
        "created_filetime": 0, "created_unix": 0.0, "created": "",
        "updated_filetime": 0, "updated_unix": 0.0, "updated": "",
        "observed_inbound": 0, "trips": 0, "brakes": 0, "blocked": 0,
        "evicted": 0, "failed": 0, "dropped": 0, "name": "",
    }


def _wfp_port_scan_spec(params: dict[str, Any]) -> dict[str, Any]:
    raw_mode = params.get("mode", "monitor")
    if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in ("off", "monitor", "brake"):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "mode must be one of off, monitor, brake")
    mode = raw_mode.strip().lower()
    window = _optional_int(params.get("window_seconds", 10), "window_seconds",
                           1, _WFP_PORT_SCAN_MAX_WINDOW)
    hosts = _optional_int(params.get("host_threshold", 8), "host_threshold",
                          1, _WFP_PORT_SCAN_MAX_HOSTS)
    ports = _optional_int(params.get("port_threshold", 16), "port_threshold",
                          1, _WFP_PORT_SCAN_MAX_PORTS)
    cooldown_min = 1 if mode == "brake" else 0
    cooldown = _optional_int(params.get("cooldown_seconds", 60), "cooldown_seconds",
                             cooldown_min, _WFP_PORT_SCAN_MAX_COOLDOWN)
    evict = params.get("evict", False)
    if not isinstance(evict, bool):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "evict must be a boolean")
    raw_pids = params.get("allow_process_ids", [])
    if raw_pids is None:
        raw_pids = []
    if not isinstance(raw_pids, list):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "allow_process_ids must be a list")
    if len(raw_pids) > _WFP_PORT_SCAN_MAX_PIDS:
        raise p.ProtocolError(
            p.ERR_INVALID_PARAMS,
            f"allow_process_ids supports at most {_WFP_PORT_SCAN_MAX_PIDS} process ids")
    pids: list[int] = []
    for value in raw_pids:
        pid = _require_pid(value)
        if pid in pids:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  "allow_process_ids must not contain duplicates")
        pids.append(pid)
    raw_name = params.get("name", "")
    name = _wfp_guard_name(raw_name)
    return {
        "mode": mode, "window_seconds": window,
        "host_threshold": hosts, "port_threshold": ports,
        "cooldown_seconds": cooldown, "allow_process_ids": pids,
        "evict": evict, "name": name,
    }


def _empty_port_scan_state() -> dict[str, Any]:
    return {
        "size": 384, "active": False, "mode": "off", "mode_value": 0,
        "flags": 0, "evict": False, "window_seconds": 0,
        "host_threshold": 0, "port_threshold": 0, "cooldown_seconds": 0,
        "allow_count": 0, "allow_process_ids": [], "tracked_processes": 0,
        "active_brakes": 0, "trip_events": 0,
        "created_filetime": 0, "created_unix": 0.0, "created": "",
        "updated_filetime": 0, "updated_unix": 0.0, "updated": "",
        "observed_outbound": 0, "trips": 0, "brakes": 0, "blocked": 0,
        "evicted": 0, "failed": 0, "dropped": 0, "name": "",
    }


def _pack_partner_wfp_rule(rule_id: int, spec: dict[str, Any]) -> bytes:
    from ..network import wfp_client as wfp
    if not _WFP_PARTNER_ID_START <= rule_id < _WFP_PARTNER_ID_LIMIT:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "rule_id is outside the partner WFP ID range")
    try:
        return wfp.pack_rule(rule_id, network_policy=False, **spec)
    except (OSError, ValueError, TypeError) as exc:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"invalid WFP rule: {exc}") from exc


def _is_partner_wfp_row(row: bytes) -> bool:
    from ..network import wfp_client as wfp
    try:
        parts = wfp.RULE.unpack(row)
    except Exception:  # noqa: BLE001 - malformed rows are not partner-owned
        return False
    rid = int(parts[1])
    return (_WFP_PARTNER_ID_START <= rid < _WFP_PARTNER_ID_LIMIT
            and not (int(parts[3]) & wfp.NETWORK_POLICY))


def _is_partner_wfp_decoded(rule: Any) -> bool:
    if not isinstance(rule, dict):
        return False
    rid = rule.get("rule_id")
    return (isinstance(rid, int) and not isinstance(rid, bool)
            and _WFP_PARTNER_ID_START <= rid < _WFP_PARTNER_ID_LIMIT
            and not bool(rule.get("network_policy")))


def _next_partner_wfp_id(used_ids: set[int]) -> int:
    for rid in range(_WFP_PARTNER_ID_START, _WFP_PARTNER_ID_LIMIT):
        if rid not in used_ids:
            return rid
    raise p.ProtocolError(p.ERR_PAYLOAD_TOO_LARGE,
                          "partner WFP rule ID partition is full",
                          details={"max_partner_rules": _WFP_MAX_PARTNER_RULES})


def _normalize_guard_policy(params: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(params, dict):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "params must be an object")
    modes: dict[str, int] = {}
    for field_name in ("file_mode", "registry_mode", "process_mode"):
        raw = params.get(field_name, "allow")
        if not isinstance(raw, str) or raw.strip().lower() not in GUARD_MODES:
            raise p.ProtocolError(
                p.ERR_INVALID_PARAMS,
                f"{field_name} must be one of: allow, audit, block")
        modes[field_name] = GUARD_MODES[raw.strip().lower()]
    image = params.get("image", "")
    if image is None:
        image = ""
    if not isinstance(image, str):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "image must be a string")
    image = image.strip()
    sha256 = params.get("sha256")
    signer = params.get("signer")
    if process_mode := modes["process_mode"]:
        if not image:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  "image is required when process_mode is audit or block")
    elif image:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "image must be empty when process_mode is allow")
    if image:
        if (not image.lower().endswith(".exe") or "/" in image or "\\" in image
                or ":" in image or "\x00" in image or len(image) > 200):
            raise p.ProtocolError(
                p.ERR_INVALID_PARAMS,
                "image must be a direct-child .exe file name under the Guard protected folder")
    if sha256 is not None and not isinstance(sha256, str):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "sha256 must be a string")
    if signer is not None and not isinstance(signer, str):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "signer must be a string")
    if (sha256 is not None or signer is not None) and not image:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "sha256 and signer require image")
    import re
    if sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "sha256 must contain 64 hexadecimal digits")
    if signer is not None and not re.fullmatch(r"[0-9a-fA-F]{40}", signer):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "signer must contain a 40-digit certificate thumbprint")
    return {
        "file_mode": _GUARD_MODE_NAMES[modes["file_mode"]],
        "registry_mode": _GUARD_MODE_NAMES[modes["registry_mode"]],
        "process_mode": _GUARD_MODE_NAMES[modes["process_mode"]],
        "image": image,
        "sha256": sha256.lower() if isinstance(sha256, str) else None,
        "signer": signer.upper() if isinstance(signer, str) else None,
    }


def _guard_status_document(raw: dict[str, Any], *, port: str) -> dict[str, Any]:
    return {
        "available": True,
        "backend": "dreamav-guard",
        "port": port,
        "policy_version": int(raw.get("abi", raw.get("policy_version", 1)) or 1),
        "file_mode": _GUARD_MODE_NAMES.get(int(raw.get("file_mode", 0)),
                                            str(raw.get("file_mode"))),
        "registry_mode": _GUARD_MODE_NAMES.get(int(raw.get("registry_mode", 0)),
                                                str(raw.get("registry_mode"))),
        "process_mode": _GUARD_MODE_NAMES.get(int(raw.get("process_mode", 0)),
                                               str(raw.get("process_mode"))),
        "safe_mode": bool(raw.get("safe_mode", False)),
        "audited": {
            "file": int(raw.get("file_audited", 0)),
            "registry": int(raw.get("registry_audited", 0)),
            "process": int(raw.get("process_audited", 0)),
        },
        "blocked": {
            "file": int(raw.get("file_blocked", 0)),
            "registry": int(raw.get("registry_blocked", 0)),
            "process": int(raw.get("process_blocked", 0)),
        },
        "counters": {
            "file_audited": int(raw.get("file_audited", 0)),
            "registry_audited": int(raw.get("registry_audited", 0)),
            "registry_blocked": int(raw.get("registry_blocked", 0)),
            "process_audited": int(raw.get("process_audited", 0)),
            "process_blocked": int(raw.get("process_blocked", 0)),
            "file_blocked": int(raw.get("file_blocked", 0)),
            "file_completed": int(raw.get("file_completed", 0)),
            "file_name_errors": int(raw.get("file_name_errors", 0)),
        },
    }


def _decode_wfp_rule(row: bytes) -> dict[str, Any]:
    from ..network import wfp_client as wfp

    (size, rid, priority, flags, pid, local, remote, lp, rp, family,
     protocol, direction, action, app_size, reserved, _app, label) = wfp.RULE.unpack(row)

    def _endpoint(address: bytes, port: int, flag: int, shift: int) -> str:
        if not flags & flag:
            return ""
        if family not in (4, 6):
            return ""
        parsed = ipaddress.ip_address(address[:4] if family == 4 else address[:16])
        if flags & wfp.PREFIXED:
            prefix = (reserved >> shift) & 0xFF
            return str(ipaddress.ip_network(f"{parsed}/{prefix}", strict=False))
        return str(parsed)

    action_name = next((name for name, code in wfp.ACTIONS.items() if code == action),
                       str(action))
    protocol_name = next((name for name, code in wfp.PROTOCOLS.items() if code == protocol),
                         str(protocol))
    name = label.decode("utf-16-le", errors="replace").rstrip("\x00")
    return {
        "size": int(size),
        "rule_id": int(rid),
        "priority": int(priority),
        "enabled": bool(flags & wfp.ENABLED),
        "action": action_name,
        "direction": "inbound" if direction else "outbound",
        "protocol": protocol_name,
        "family": int(family),
        "local_address": _endpoint(local, 0, wfp.LOCAL_ADDRESS, 0),
        "remote_address": _endpoint(remote, 0, wfp.REMOTE_ADDRESS, 8),
        "local_port": int(lp),
        "remote_port": int(rp),
        "process_id": int(pid),
        "has_program": bool(app_size),
        "match_all": bool(flags & wfp.MATCH_ALL),
        "prefixed": bool(flags & wfp.PREFIXED),
        "network_policy": bool(flags & wfp.NETWORK_POLICY),
        "managed_by": "network-control" if flags & wfp.NETWORK_POLICY else "wfp",
        "name": name,
    }


def _api_guard_rule_view(rule: dict[str, Any], index: int) -> dict[str, Any]:
    """Build a get_rules-shaped view for a normalized rule (shared with Mock)."""
    from ..r0 import api_guard_client as ag
    type_code = int(rule["type"])
    action_code = int(rule["action"])
    operations = int(rule["operations"])
    access_mask = int(rule["access_mask"])
    if type_code == ag.RULE_PROCESS_ACCESS:
        op_names = ag._flag_names(operations, ag.PROC_OP_NAMES)
    elif type_code == ag.RULE_REGISTRY:
        op_names = ag._flag_names(operations, ag.REG_OP_NAMES)
    elif type_code == ag.RULE_KERNEL_IMAGE:
        op_names = ag._flag_names(operations, ag.IMAGE_OP_NAMES)
    elif type_code == ag.RULE_THREAD_CREATE:
        op_names = ag._flag_names(operations, ag.THREAD_OP_NAMES)
    else:
        op_names = []
    return {
        "index": index,
        "type": ag.RULE_TYPE_NAMES.get(type_code, f"unknown:{type_code}"),
        "type_code": type_code,
        "action": ag.ACTION_NAMES.get(action_code, f"unknown:{action_code}"),
        "action_code": action_code,
        "operations": operations,
        "operation_names": op_names,
        "access_mask": access_mask,
        "access_mask_hex": f"0x{access_mask:08X}",
        "flags": 0,
        "owner_id": ag.OWNER_PARTNER,
        "owner": ag.OWNER_NAMES[ag.OWNER_PARTNER],
        "caller": str(rule["caller"]),
        "target": str(rule["target"]),
        "value": str(rule["value"]),
    }


def _arp_config_spec(params: dict[str, Any]) -> dict[str, Any]:
    """Validate/normalize an ARP full-snapshot config for real or mock backends."""
    from ..network import arp_client as ac
    try:
        mode = ac.MODE_NAMES[ac._mode_value(params.get("mode", "monitor"))]
        if mode == "off":
            _require_confirm(params)
        flags = ac._flags_value(params.get("flags"))
        reasons = ac._reasons_value(params.get("block_reasons"))
    except ValueError as exc:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, str(exc)) from exc
    ws = params.get("window_seconds", 0)
    if isinstance(ws, bool) or not isinstance(ws, int):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "window_seconds must be an integer")
    if ws == 0:
        ws = ac.DEFAULT_WINDOW_SECONDS
    if not ac.MIN_WINDOW_SECONDS <= ws <= ac.MAX_WINDOW_SECONDS:
        raise p.ProtocolError(
            p.ERR_INVALID_PARAMS,
            f"window_seconds must be 0 or {ac.MIN_WINDOW_SECONDS}..{ac.MAX_WINDOW_SECONDS}")
    try:
        gateway_ip_raw = ac._ip_bytes(params.get("gateway_ip", "0.0.0.0"),
                                      "gateway_ip")
        gateway_mac_raw = ac._mac_bytes(
            params.get("gateway_mac", "00:00:00:00:00:00"), "gateway_mac")
        gateway_ip = ac._ip_text(gateway_ip_raw)
        gateway_mac = ac._mac_text(gateway_mac_raw)
    except ValueError as exc:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, str(exc)) from exc
    raw_bindings = params.get("bindings", [])
    if raw_bindings is None:
        raw_bindings = []
    if not isinstance(raw_bindings, list) or len(raw_bindings) > _ARP_MAX_BINDINGS:
        raise p.ProtocolError(
            p.ERR_INVALID_PARAMS,
            f"bindings must be a list of at most {_ARP_MAX_BINDINGS} objects")
    bindings: list[dict[str, Any]] = []
    parsed: list[tuple[bytes, bytes, int]] = []
    for index, row in enumerate(raw_bindings):
        if not isinstance(row, dict):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  f"bindings[{index}] must be an object")
        try:
            ip_raw = ac._ip_bytes(row.get("ip"), f"bindings[{index}].ip")
            mac_raw = ac._mac_bytes(row.get("mac"), f"bindings[{index}].mac")
        except ValueError as exc:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, str(exc)) from exc
        bind_flags = row.get("flags", 0)
        if bind_flags is None:
            bind_flags = 0
        if isinstance(bind_flags, bool) or not isinstance(bind_flags, int) \
                or not 0 <= bind_flags <= 0xFFFF:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  f"bindings[{index}].flags must be 0 (reserved)")
        parsed.append((ip_raw, mac_raw, bind_flags))
        bindings.append({"ip": ac._ip_text(ip_raw),
                         "mac": ac._mac_text(mac_raw), "flags": bind_flags})
    try:
        ac.validate_config_rules(gateway_ip_raw, gateway_mac_raw, flags, parsed)
    except ValueError as exc:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, str(exc)) from exc
    return {"mode": mode, "flags": flags, "block_reasons": reasons,
            "window_seconds": ws, "gateway_ip": gateway_ip,
            "gateway_mac": gateway_mac, "bindings": bindings}


class DriverGateway:
    """Common catalog/status/invoke validation and DreamAVKernel actions."""

    WESP_MOCK = False

    def __init__(self, backend: Any):
        self.backend = backend
        self._lock = threading.RLock()
        self._service: Any | None = None
        self._wesp: Any | None = None

    def attach_service(self, service: Any) -> None:
        """Attach the owning LoaderService for manager/conflict-aware actions."""
        self._service = service
        if self._wesp is None:
            from .wesp_runtime import WespRuntime
            self._wesp = WespRuntime(service, mock=bool(self.WESP_MOCK))

    # --------------------------------------------------------------- catalog
    def catalog(self) -> dict[str, Any]:
        catalog_drivers = {name: DRIVER_CATALOG[name] for name in DRIVER_NAMES}
        return {
            "catalog_version": CATALOG_VERSION,
            "drivers": copy.deepcopy(catalog_drivers),
            "permissions": copy.deepcopy(DRIVER_CATALOG["permissions"]),
            "driver_order": list(DRIVER_NAMES),
            "note": "Partners call drivers only through the loader; the loader owns device "
                    "handles, single-connection filter/Guard ports and the WESP "
                    "monitor/worker. All runtime capabilities are exposed; destructive "
                    "or global operations are guarded against conflicting managed state.",
        }

    @staticmethod
    def action_permission(driver: Any, action: Any) -> str:
        if not isinstance(driver, str) or not driver.strip():
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "driver must be a non-empty string")
        driver_id = driver.strip().lower()
        descriptor = DRIVER_CATALOG.get(driver_id) if driver_id in DRIVER_NAMES else None
        if descriptor is None:
            raise p.ProtocolError(
                p.ERR_INVALID_PARAMS,
                "unknown driver; expected one of: " + ", ".join(DRIVER_NAMES))
        if not isinstance(action, str) or not action.strip():
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "action must be a non-empty string")
        spec = descriptor["actions"].get(action.strip().lower())
        if spec is None:
            raise p.ProtocolError(
                p.ERR_INVALID_PARAMS,
                f"unknown action for {driver}; expected one of: "
                + ", ".join(descriptor["actions"]))
        return str(spec["permission"])

    # ---------------------------------------------------------------- status
    def status(self) -> dict[str, Any]:
        # Query independent drivers concurrently; Guard/WFP status may involve
        # device I/O and must not delay the other three results.
        names = list(DRIVER_NAMES)
        results: dict[str, Any] = {}
        try:
            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=len(names),
                    thread_name_prefix="dreamav-driver-status") as pool:
                futures = {name: pool.submit(self._driver_status, name) for name in names}
                for name, future in futures.items():
                    try:
                        results[name] = future.result()
                    except p.ProtocolError as exc:
                        results[name] = {
                            "available": False, "driver": name, "error": exc.message,
                            "reason": exc.details.get("reason", "driver_unavailable")}
                    except Exception as exc:  # noqa: BLE001 - status never breaks caller
                        results[name] = {
                            "available": False, "driver": name,
                            "error": f"{type(exc).__name__}: {exc}",
                            "reason": "driver_unavailable"}
        except Exception as exc:  # noqa: BLE001 - executor failure reports all unavailable
            for name in names:
                results.setdefault(name, {
                    "available": False, "driver": name,
                    "error": f"status query failed: {type(exc).__name__}: {exc}",
                    "reason": "driver_unavailable"})
        drivers = {name: results[name] for name in names}
        available = [name for name, value in drivers.items() if value.get("available")]
        warnings: list[dict[str, Any]] = []
        wesp_info = drivers.get("wesp")
        if isinstance(wesp_info, dict):
            warning = wesp_os_warning(wesp_info)
            if warning:
                warnings.append(warning)
        return {
            "ok": True,
            "catalog_version": CATALOG_VERSION,
            "drivers": drivers,
            "available": available,
            "all_available": len(available) == len(DRIVER_NAMES),
            "warnings": warnings,
            "checked_at": _utc_now(),
        }

    def invoke(self, driver: Any, action: Any, params: Any, *,
               peer: Any | None = None) -> dict[str, Any]:
        if not isinstance(driver, str) or not isinstance(action, str):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "driver and action must be strings")
        driver_id = driver.strip().lower()
        action_id = action.strip().lower()
        permission = self.action_permission(driver_id, action_id)
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "params must be an object")
        with self._lock:
            self._invoke_peer = peer
            try:
                if driver_id == "kernel":
                    result = self._kernel_action(action_id, params)
                elif driver_id == "filter":
                    result = self._filter_action(action_id, params)
                elif driver_id == "wfp":
                    result = self._wfp_action(action_id, params)
                elif driver_id == "arp":
                    result = self._arp_action(action_id, params)
                elif driver_id == "guard":
                    result = self._guard_action(action_id, params)
                elif driver_id == "wesp":
                    result = self._wesp_action(action_id, params)
                elif driver_id == "api_guard":
                    result = self._api_guard_action(action_id, params)
                else:  # pragma: no cover - guarded by action_permission
                    raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown driver")
            finally:
                self._invoke_peer = None
        if not isinstance(result, dict):
            result = {"ok": True, "value": result}
        return {
            "driver": driver_id,
            "action": action_id,
            "permission": permission,
            "ok": bool(result.get("ok", True)),
            "result": result,
        }

    def close(self) -> None:
        wesp = getattr(self, "_wesp", None)
        if wesp is not None:
            try:
                wesp.close()
            except Exception:  # noqa: BLE001 - shutdown cleanup is best effort
                pass

    def _service_call(self, driver: str, action: str, method: str,
                      *args: Any, **kwargs: Any) -> dict[str, Any]:
        service = self._service
        bridge = getattr(service, method, None) if service is not None else None
        if not callable(bridge):
            raise _err(driver, action,
                       f"Loader runtime bridge is not available for {method}")
        result = bridge(*args, **kwargs)
        if not isinstance(result, dict):
            return {"ok": True, "value": result}
        return result

    def _service_peer(self) -> Any | None:
        return getattr(self, "_invoke_peer", None)

    # ---------------------------------------------------------------- kernel
    def _driver_status(self, driver: str) -> dict[str, Any]:
        if driver == "kernel":
            return self._kernel_status()
        if driver == "filter":
            return self._filter_status()
        if driver == "wfp":
            return self._wfp_status()
        if driver == "arp":
            return self._arp_status()
        if driver == "guard":
            return self._guard_status()
        if driver == "wesp":
            return self._wesp_status()
        if driver == "api_guard":
            return self._api_guard_status()
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown driver")

    def _backend_result(self, method: str, *args: Any, allow_not_ok: bool = False,
                        **kwargs: Any) -> dict[str, Any]:
        fn = getattr(self.backend, method, None)
        if not callable(fn):
            raise _err("kernel", method, f"backend does not expose {method}")
        try:
            result = fn(*args, **kwargs)
        except p.ProtocolError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise _err("kernel", method, f"DreamAVKernel call failed: {type(exc).__name__}: {exc}",
                       retryable=True) from exc
        if not isinstance(result, dict):
            raise _err("kernel", method, "DreamAVKernel returned an invalid response")
        if "available" in result and not result.get("available"):
            raise _err("kernel", method,
                       str(result.get("error") or "DreamAVKernel is not available"))
        if result.get("ok") is False and not allow_not_ok:
            raise _err("kernel", method,
                       str(result.get("error") or "DreamAVKernel rejected the request"))
        return result

    def _kernel_status(self) -> dict[str, Any]:
        result = self._backend_result("status")
        return {
            "available": True,
            "component": "dreamav-kernel",
            "device": r"\\.\DreamAVKernel",
            **result,
        }

    def _kernel_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._kernel_status()
        if action == "version":
            return self._backend_result("kernel_version")
        if action == "driver_status":
            return self._backend_result("kernel_driver_status")
        if action == "protection_status":
            return self._backend_result("protection_status")
        if action == "self_protection_status":
            return self._backend_result("kernel_self_protection_status")
        if action == "legacy_self_protection_status":
            return self._backend_result("kernel_legacy_self_protection_status")
        if action == "driver_policy":
            return self._backend_result("kernel_driver_policy")
        if action == "memory_status":
            return self._backend_result("kernel_memory_status")
        if action == "image_audit_status":
            return self._backend_result("kernel_image_audit_status")
        if action == "thread_audit_status":
            return self._backend_result("kernel_thread_audit_status")
        if action == "scan_memory":
            pid = _require_pid(params.get("process_id"))
            deep = _optional_bool(params.get("deep", False), "deep")
            include_mapped = _optional_bool(params.get("include_mapped", False),
                                            "include_mapped")
            max_regions = _optional_int(params.get("max_regions", _KERNEL_MAX_REGIONS),
                                        "max_regions", 1, _KERNEL_MAX_REGIONS)
            max_findings = _optional_int(params.get("max_findings", _KERNEL_MAX_FINDINGS),
                                         "max_findings", 1, _KERNEL_MAX_FINDINGS)
            return self._backend_result(
                "kernel_scan_memory", pid, deep=deep, include_mapped=include_mapped,
                max_regions=max_regions, max_findings=max_findings, allow_not_ok=True)
        if action == "drain_thread_events":
            limit = _optional_int(params.get("limit", _KERNEL_MAX_THREAD_EVENTS),
                                  "limit", 1, _KERNEL_MAX_THREAD_EVENTS)
            return self._backend_result("kernel_thread_events", limit)
        if action == "handle_audit_status":
            return self._backend_result("kernel_handle_audit_status")
        if action == "drain_handle_events":
            limit = _optional_int(params.get("limit", _KERNEL_MAX_HANDLE_EVENTS),
                                  "limit", 1, _KERNEL_MAX_HANDLE_EVENTS)
            return self._backend_result("kernel_handle_events", limit)
        if action == "clear_handle_events":
            _require_confirm(params)
            return self._backend_result("kernel_clear_handle_events")
        if action == "thread_guard_status":
            return self._backend_result("kernel_thread_guard_status")
        if action == "set_thread_guard":
            enabled = _require_bool(params.get("enabled"), "enabled")
            return self._backend_result("kernel_set_thread_guard", enabled)
        if action == "boot_guard_status":
            return self._backend_result("kernel_boot_guard_status")
        if action == "set_boot_guard":
            mode = _require_string(params.get("mode"), "mode", max_len=16).strip().lower()
            if mode not in ("off", "monitor", "block"):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "mode must be off, monitor or block")
            protected_bytes = _optional_int(
                params.get("protected_bytes", 0), "protected_bytes",
                0, _BOOT_GUARD_MAX_PROTECTED_BYTES)
            if protected_bytes != 0 and protected_bytes < _BOOT_GUARD_MIN_PROTECTED_BYTES:
                raise p.ProtocolError(
                    p.ERR_INVALID_PARAMS,
                    f"protected_bytes must be 0 or {_BOOT_GUARD_MIN_PROTECTED_BYTES}.."
                    f"{_BOOT_GUARD_MAX_PROTECTED_BYTES}")
            raw_pids = params.get("allow_pids", [])
            if not isinstance(raw_pids, list) or len(raw_pids) > _BOOT_GUARD_MAX_ALLOW_PIDS:
                raise p.ProtocolError(
                    p.ERR_INVALID_PARAMS,
                    f"allow_pids must be a list of at most {_BOOT_GUARD_MAX_ALLOW_PIDS} PIDs")
            allow_pids: list[int] = []
            for raw_pid in raw_pids:
                pid = _require_pid(raw_pid)
                if pid not in allow_pids:
                    allow_pids.append(pid)
            if mode == "off":
                _require_confirm(params)
            return self._backend_result("kernel_set_boot_guard", mode,
                                        protected_bytes, allow_pids)
        if action == "clear_boot_guard":
            _require_confirm(params)
            return self._backend_result("kernel_clear_boot_guard")
        if action == "boot_guard_events":
            limit = _optional_int(params.get("limit", _KERNEL_MAX_BOOT_EVENTS),
                                  "limit", 1, _KERNEL_MAX_BOOT_EVENTS)
            return self._backend_result("kernel_boot_guard_events", limit)
        if action == "clear_boot_guard_events":
            _require_confirm(params)
            return self._backend_result("kernel_clear_boot_events")
        if action in ("drain_events", "drain_image_events"):
            limit = _optional_int(params.get("limit", 64), "limit", 1,
                                  _KERNEL_MAX_EVENT_BATCH)
            return self._service_call("kernel", action, "driver_drain_events",
                                      action, limit)
        if action == "get_process_ppl":
            pid = _require_pid(params.get("process_id"))
            return self._backend_result("kernel_get_process_ppl", pid, allow_not_ok=True)
        if action == "clear_events":
            _require_confirm(params)
            return self._backend_result("kernel_clear_events")
        if action == "terminate_process":
            pid = _require_pid(params.get("process_id"))
            create_time = _optional_nonnegative_int(params.get("create_time", 0),
                                                    "create_time")
            if pid in (4, os.getpid()):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "refusing to terminate protected/system pid")
            return self._service_call("kernel", action, "driver_kernel_terminate",
                                      "terminate_process",
                                      {"process_id": pid, "create_time": create_time})
        if action == "terminate_thread":
            pid = _require_pid(params.get("process_id"))
            tid = _require_pid(params.get("thread_id"))
            pct = _optional_nonnegative_int(params.get("process_create_time", 0),
                                            "process_create_time")
            tct = _optional_nonnegative_int(params.get("thread_create_time", 0),
                                            "thread_create_time")
            if pid in (4, os.getpid()):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "refusing to terminate protected/system pid")
            return self._service_call("kernel", action, "driver_kernel_terminate",
                                      "terminate_thread",
                                      {"process_id": pid, "thread_id": tid,
                                       "process_create_time": pct,
                                       "thread_create_time": tct})
        if action == "add_process":
            path = _require_string(params.get("path"), "path", max_len=32767)
            return self._backend_result("kernel_add_process", path)
        if action == "clear_processes":
            _require_confirm(params)
            self._guard_managed_blocks("clear_processes", "_applied_process")
            return self._backend_result("kernel_clear_processes")
        if action == "add_key":
            key = _require_string(params.get("key"), "key", max_len=4096)
            subtree = _optional_bool(params.get("subtree", True), "subtree")
            value = params.get("value")
            if value is not None:
                value = _require_string(value, "value", max_len=1024)
            return self._backend_result("kernel_add_key", key, subtree, value)
        if action == "clear_keys":
            _require_confirm(params)
            self._guard_managed_blocks("clear_keys", "_applied_registry")
            return self._backend_result("kernel_clear_keys")
        if action == "add_allow_process":
            path = _require_string(params.get("path"), "path", max_len=32767)
            return self._backend_result("kernel_add_allow_process", path)
        if action == "clear_allow_processes":
            _require_confirm(params)
            return self._backend_result("kernel_clear_allow_processes")
        if action == "set_mode":
            mode = _require_string(params.get("mode"), "mode", max_len=16).lower()
            if mode not in ("monitor", "block"):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "mode must be monitor or block")
            return self._backend_result("kernel_set_mode", mode)
        if action == "set_protection_mode":
            mode = _require_string(params.get("mode"), "mode", max_len=16).lower()
            if mode not in ("enabled", "disabled"):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "mode must be enabled or disabled")
            if mode == "disabled":
                self._guard_disable_protection(action)
            return self._backend_result("kernel_set_protection_mode", mode)
        if action == "set_kernel_self_protection":
            enabled = _require_bool(params.get("enabled"), "enabled")
            if not enabled:
                raise p.ProtocolError(
                    p.ERR_FORBIDDEN,
                    "disabling kernel self-protection is forbidden for the partner gateway",
                    details={"driver": "kernel", "action": action,
                             "reason": "loader_self_protection_immutable"})
            result = self._backend_result("enable_self_protection")
            if self._service is not None:
                self._service._self_protection_activated = True
            return result
        if action == "set_self_protection":
            enabled = _require_bool(params.get("enabled"), "enabled")
            _require_confirm(params)
            return self._backend_result("kernel_set_legacy_self_protection", enabled,
                                        allow_not_ok=True)
        if action == "set_driver_policy":
            block_names = _require_string_list(params.get("block_names"),
                                               "block_names", max_items=64, max_len=63)
            allow_names = _require_string_list(params.get("allow_names", []),
                                               "allow_names", max_items=64, max_len=63)
            for name in block_names + allow_names:
                if "/" in name or "\\" in name:
                    raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                          "driver names must not contain path separators")
            enabled = _optional_bool(params.get("enabled", True), "enabled")
            return self._backend_result("kernel_set_driver_policy", block_names,
                                        allow_names, enabled)
        if action == "set_driver_hashes":
            digests = _require_hex_list(params.get("hashes"), "hashes")
            return self._backend_result("kernel_set_driver_hashes", digests)
        if action == "clear_driver_hashes":
            return self._backend_result("kernel_clear_driver_hashes")
        if action in ("protect_process", "unprotect_process", "set_ppl",
                      "clear_ppl", "ppl_status"):
            peer = self._service_peer()
            if peer is None:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "peer context is required for protection actions")
            return self._service_call("kernel", action, "driver_protection_action",
                                      action, params, peer)
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown kernel action")

    def _guard_managed_blocks(self, action: str, attribute: str) -> None:
        if self._service is None:
            return
        applied = getattr(self._service, attribute, set())
        if applied:
            raise p.ProtocolError(
                p.ERR_CONFLICT,
                "loader-synced kernel blocks are active; remove/disable the source rules "
                "and reload the loader before clearing driver lists",
                details={"driver": "kernel", "action": action,
                         "reason": "managed_kernel_blocks", "count": len(applied)})

    def _guard_disable_protection(self, action: str) -> None:
        if self._service is not None:
            snapshot = getattr(self._service.protection, "snapshot", lambda: [])()
            if snapshot:
                raise p.ProtocolError(
                    p.ERR_CONFLICT,
                    "protected process declarations are active; disabling protection "
                    "would weaken loader/builtin protection",
                    details={"driver": "kernel", "action": action,
                             "reason": "protected_processes_active",
                             "count": len(snapshot)})
            if getattr(self._service, "_self_protection_activated", False):
                raise p.ProtocolError(
                    p.ERR_CONFLICT,
                    "loader kernel self-protection is active",
                    details={"driver": "kernel", "action": action,
                             "reason": "loader_self_protection_active"})
        info = self.backend.info() if callable(getattr(self.backend, "info", None)) else {}
        if isinstance(info, dict) and info.get("self_protection"):
            raise p.ProtocolError(
                p.ERR_CONFLICT, "kernel self-protection anchor is active",
                details={"driver": "kernel", "action": action,
                         "reason": "loader_self_protection_active"})

    # ------------------------------------------------------- subclass hooks
    def _filter_status(self) -> dict[str, Any]:
        raise _err("filter", "status", "DreamAVFilter gateway is not configured")

    def _filter_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._filter_status()
        if action in ("access_status", "access_reapply", "access_clear"):
            return self._service_call("filter", action, "driver_filter_action",
                                      action, params)
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown filter action")

    def _wfp_status(self) -> dict[str, Any]:
        raise _err("wfp", "status", "DreamAVWfp gateway is not configured")

    def _wfp_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._wfp_status()
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown wfp action")

    def _arp_status(self) -> dict[str, Any]:
        try:
            from ..network import arp_client
            status = arp_client.probe()
        except Exception as exc:  # noqa: BLE001
            raise _err("arp", "status",
                       f"DreamAVArp query failed: {type(exc).__name__}: {exc}") from exc
        if not isinstance(status, dict) or not status.get("available"):
            error = status.get("error") if isinstance(status, dict) else ""
            raise _err("arp", "status",
                       f"DreamAVArp is not available: {error or 'filter not installed'}")
        return {"available": True, "backend": "dreamav-arp", **status}

    def _arp_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._arp_status()
        from ..network import arp_client
        spec = _arp_config_spec(params) if action == "set_config" else None
        if action == "clear":
            _require_confirm(params)
        elif action == "clear_events":
            _require_confirm(params)
        client = arp_client.ArpClient()
        try:
            client.open()
            if action == "clear":
                return {"backend": "dreamav-arp", **client.clear()}
            if action == "set_config":
                assert spec is not None
                return {"backend": "dreamav-arp", **client.set_config(**spec)}
            if action == "events":
                limit = _optional_int(params.get("limit", _ARP_MAX_EVENTS),
                                      "limit", 1, _ARP_MAX_EVENTS)
                events = client.drain_events(limit)
                return {"backend": "dreamav-arp", "events": events,
                        "count": len(events)}
            if action == "clear_events":
                client.clear_events()
                return {"ok": True, "backend": "dreamav-arp",
                        "status": client.status()}
        except Exception as exc:  # noqa: BLE001
            raise _err("arp", action,
                       f"DreamAVArp call failed: {type(exc).__name__}: {exc}",
                       retryable=True) from exc
        finally:
            client.close()
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown arp action")

    def _api_guard_status(self) -> dict[str, Any]:
        try:
            from ..r0 import api_guard_client as ag
            status = ag.probe(owner_id=ag.OWNER_PARTNER)
        except Exception as exc:  # noqa: BLE001
            raise _err("api_guard", "status",
                       f"DreamAVApiGuard query failed: {type(exc).__name__}: {exc}") from exc
        if not isinstance(status, dict) or not status.get("available"):
            error = status.get("error") if isinstance(status, dict) else ""
            raise _err("api_guard", "status",
                       f"DreamAVApiGuard is not available: {error or 'driver not installed'}")
        version = status.get("version") if isinstance(status.get("version"), dict) else {}
        if int(version.get("max_owners", 0) or 0) < ag.MAX_OWNERS:
            raise p.ProtocolError(
                p.ERR_CONFLICT,
                "DreamAVApiGuard 1.2.0+ multi-tenant driver is required for conflict-free "
                "coexistence with DreamAV main program",
                details={"driver": "api_guard", "action": "status",
                         "reason": "driver_version_conflict",
                         "driver_version": version.get("driver_version", ""),
                         "required_version": ag.DRIVER_VERSION_TEXT})
        if int(version.get("max_rules", 0) or 0) < ag.MAX_RULES:
            raise p.ProtocolError(
                p.ERR_CONFLICT,
                "DreamAVApiGuard 1.8.0+ 512-rule capacity driver is required for the current "
                "partner protocol (480 rules per tenant, 32 slots reserved)",
                details={"driver": "api_guard", "action": "status",
                         "reason": "driver_version_conflict",
                         "driver_version": version.get("driver_version", ""),
                         "max_rules": int(version.get("max_rules", 0) or 0),
                         "required_version": ag.DRIVER_VERSION_TEXT,
                         "required_max_rules": ag.MAX_RULES})
        self._check_partner_snapshot(ag, version, status, "status")
        return {"backend": "dreamav-api-guard", **status,
                "tenant": "partner", "tenant_isolated": True,
                "shared_rule_capacity": ag.MAX_RULES,
                "max_owner_rules": ag.MAX_OWNER_RULES,
                "reserved_rules": ag.RESERVED_RULES}

    @staticmethod
    def _check_partner_snapshot(ag: Any, version: Any, status: Any, action: str) -> None:
        error = ag.readiness_error(version, status) if isinstance(status, dict) else "missing status"
        if not error and (status.get("scope") != "tenant" or type(status.get("owner_id")) is not int
                          or status["owner_id"] != ag.OWNER_PARTNER):
            error = "unexpected API Guard tenant"
        if error:
            raise p.ProtocolError(p.ERR_CONFLICT, error, details={
                "driver": "api_guard", "action": action, "reason": "driver_not_ready"})

    @classmethod
    def _require_api_guard_tenant(cls, ag: Any, client: Any) -> dict[str, Any]:
        version = client.version()
        if int(version.get("max_owners", 0) or 0) < ag.MAX_OWNERS:
            raise p.ProtocolError(
                p.ERR_CONFLICT,
                "DreamAVApiGuard 1.2.0+ multi-tenant driver is required; refusing to use "
                "legacy global state that could conflict with DreamAV main program",
                details={"driver": "api_guard", "action": "tenant_check",
                         "reason": "driver_version_conflict",
                         "driver_version": version.get("driver_version", ""),
                         "required_version": ag.DRIVER_VERSION_TEXT})
        if int(version.get("max_rules", 0) or 0) < ag.MAX_RULES:
            raise p.ProtocolError(
                p.ERR_CONFLICT,
                "DreamAVApiGuard 1.8.0+ 512-rule capacity driver is required for the current "
                "partner protocol (480 rules per tenant, 32 slots reserved)",
                details={"driver": "api_guard", "action": "tenant_check",
                         "reason": "driver_version_conflict",
                         "driver_version": version.get("driver_version", ""),
                         "max_rules": int(version.get("max_rules", 0) or 0),
                         "required_version": ag.DRIVER_VERSION_TEXT,
                         "required_max_rules": ag.MAX_RULES})
        error = ag.readiness_error(version)
        if error:
            raise p.ProtocolError(p.ERR_CONFLICT, error, details={
                "driver": "api_guard", "action": "tenant_check", "reason": "driver_not_ready"})
        cls._check_partner_snapshot(ag, version, client.status(), "tenant_check")
        return version

    def _api_guard_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._api_guard_status()
        from ..r0 import api_guard_client as ag
        if action in ("clear_rules", "clear_events"):
            _require_confirm(params)
        client = ag.ApiGuardClient(owner_id=ag.OWNER_PARTNER)
        try:
            client.open(fallback_read_only=True)
            if action == "version":
                version = client.version()
                return {"backend": "dreamav-api-guard", **version,
                        "tenant": "partner",
                        "tenant_ready": not ag.readiness_error(version)}
            self._require_api_guard_tenant(ag, client)
            if action == "set_mode":
                mode = params.get("mode")
                if not isinstance(mode, str):
                    raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                          "mode must be monitor or block")
                return {"backend": "dreamav-api-guard", **client.set_mode(mode),
                        "tenant": "partner"}
            if action == "set_rules":
                if "rules" not in params or not isinstance(params.get("rules"), list):
                    raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                          "rules must be a list (use [] to clear explicitly)")
                try:
                    normalized = ag.normalize_rules(params.get("rules"))
                except ValueError as exc:
                    raise p.ProtocolError(p.ERR_INVALID_PARAMS, str(exc)) from exc
                return {"backend": "dreamav-api-guard", **client.set_rules(normalized),
                        "tenant": "partner"}
            if action in ("get_rules", "rules"):
                return {"backend": "dreamav-api-guard", **client.get_rules()}
            if action == "clear_rules":
                return {"backend": "dreamav-api-guard", **client.clear_rules()}
            if action == "events":
                limit = _optional_int(params.get("limit", _API_GUARD_EVENT_BATCH),
                                      "limit", 1, ag.EVENTS_PER_OWNER)
                events: list[dict[str, Any]] = []
                dropped = 0
                remaining = limit
                while remaining > 0:
                    batch_limit = min(remaining, ag.EVENT_BATCH)
                    batch = client.get_events(batch_limit)
                    rows = batch.get("events") or []
                    dropped = int(batch.get("dropped", dropped))
                    events.extend(rows)
                    remaining -= len(rows)
                    if len(rows) < batch_limit:
                        break
                return {"backend": "dreamav-api-guard", "events": events,
                        "count": len(events), "dropped": dropped,
                        "owner_id": ag.OWNER_PARTNER, "owner": "partner"}
            if action == "clear_events":
                return {"backend": "dreamav-api-guard", **client.clear_events()}
            if action == "set_anchor":
                raw_pid = params.get("process_id", "loader")
                if raw_pid == "loader":
                    pid = os.getpid()
                elif isinstance(raw_pid, bool) or not isinstance(raw_pid, int) \
                        or not 0 <= raw_pid <= 0xFFFFFFFF:
                    raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                          "process_id must be an integer in 0..4294967295 or 'loader'")
                else:
                    pid = raw_pid
                return {"backend": "dreamav-api-guard", **client.set_anchor(pid),
                        "tenant": "partner"}
        except p.ProtocolError:
            raise
        except ag.ApiGuardError as exc:
            if exc.winerror == ag.ERROR_ACCESS_DENIED or "需要管理员写权限" in str(exc):
                raise p.ProtocolError(
                    p.ERR_FORBIDDEN,
                    f"DreamAVApiGuard denied {action}: anchor mismatch or insufficient access",
                    details={"driver": "api_guard", "action": action,
                             "reason": "anchor_or_access_denied",
                             "winerror": exc.winerror}) from exc
            if exc.winerror in (1450, 8, 14) or "insufficient" in str(exc).lower():
                raise p.ProtocolError(
                    p.ERR_CONFLICT,
                    f"DreamAVApiGuard could not apply {action}: shared rule capacity or "
                    "resource exhausted by coexisting tenants",
                    details={"driver": "api_guard", "action": action,
                             "reason": "rule_capacity_exhausted",
                             "winerror": exc.winerror}) from exc
            raise _err("api_guard", action,
                       f"DreamAVApiGuard call failed: {type(exc).__name__}: {exc}",
                       retryable=True) from exc
        except ValueError as exc:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            raise _err("api_guard", action,
                       f"DreamAVApiGuard call failed: {type(exc).__name__}: {exc}",
                       retryable=True) from exc
        finally:
            client.close()
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown api_guard action")

    def _guard_status(self) -> dict[str, Any]:
        raise _err("guard", "status", "DreamAVGuard gateway is not configured")

    def _guard_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._guard_status()
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown guard action")

    def _wesp_runtime(self) -> Any:
        if self._wesp is None:
            raise _err("wesp", "status",
                       "WESP runtime is not attached to the loader gateway")
        return self._wesp

    def _wesp_status(self) -> dict[str, Any]:
        return self._wesp_runtime().driver_status()

    def _wesp_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        runtime = self._wesp_runtime()
        if action == "status":
            return runtime.status()
        if action == "probe":
            return runtime.probe()
        if action == "exports":
            return runtime.exports()
        if action == "tagging_status":
            return runtime.tagging_status(params)
        if action == "rules":
            return runtime.rules()
        if action == "native_rules":
            return runtime.native_rules(params)
        if action == "rules_evaluate":
            return runtime.rules_evaluate(params)
        if action == "schema":
            return runtime.schema()
        if action == "start":
            return runtime.start(params)
        if action == "stop":
            return runtime.stop()
        if action == "events":
            return runtime.events(params)
        if action == "clear_events":
            return runtime.clear_events(params)
        if action == "metrics":
            return runtime.metrics()
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown wesp action")


class MockDriverGateway(DriverGateway):
    """Deterministic in-memory gateway used when the loader runs with MockBackend."""

    WESP_MOCK = True

    def __init__(self, backend: Any):
        super().__init__(backend)
        self.filter_available = True
        self.wfp_available = True
        self.wfp_ready = True
        self.guard_available = True
        self.guard_busy = False
        self.mock_wfp_generation = 1
        self.mock_wfp_rules: list[dict[str, Any]] = []
        self.mock_wfp_stats: dict[str, Any] = {
            "generation": 1, "classified": 0, "continued": 0, "blocked": 0,
            "no_action_right": 0, "matched": 0, "rule_count": 0,
            "last_set_status": "0x00000000", "matches": [],
        }
        self.mock_wfp_lockdown: dict[str, Any] = {
            "size": 256, "active": False, "allow_count": 0, "allow_process_ids": [],
            "created_filetime": 0, "created_unix": 0.0, "created": "",
            "expires_filetime": 0, "expires_unix": 0.0, "expires": "",
            "blocked": 0, "evicted": 0, "failed": 0, "name": "",
            "ttl_seconds": 0, "remaining_seconds": 0,
        }
        self.mock_wfp_egress: dict[str, Any] = _empty_egress_state()
        self.mock_wfp_sweep: dict[str, Any] = _empty_sweep_state()
        self.mock_wfp_port_scan: dict[str, Any] = _empty_port_scan_state()
        self.guard_policy: dict[str, Any] = {
            "file_mode": "allow", "registry_mode": "allow",
            "process_mode": "allow", "image": "",
        }
        self.guard_owner = False
        self.arp_available = True
        self.mock_arp: dict[str, Any] = {
            "mode": "off", "flags": 0, "block_reasons": 3,
            "window_seconds": 300, "gateway_ip": "0.0.0.0",
            "gateway_mac": "00:00:00:00:00:00", "bindings": [],
            "observed": 0, "blocked": 0, "dropped_events": 0,
        }
        self.mock_arp_events: list[dict[str, Any]] = []
        self.api_guard_available = True
        self.mock_api_guard_mode = "monitor"
        self.mock_api_guard_rules: list[dict[str, Any]] = []
        self.mock_api_guard_generation = 0
        self.mock_api_guard_events: list[dict[str, Any]] = []
        self.mock_api_guard_anchor_pid = 0

    def _api_guard_status(self) -> dict[str, Any]:
        if not self.api_guard_available:
            raise _err("api_guard", "status", "mock DreamAVApiGuard is not available")
        from ..r0 import api_guard_client as ag
        rules = self.mock_api_guard_rules
        process_count = sum(1 for row in rules if row["type"] == ag.RULE_PROCESS_ACCESS)
        registry_count = sum(1 for row in rules if row["type"] == ag.RULE_REGISTRY)
        create_count = sum(1 for row in rules if row["type"] == ag.RULE_PROCESS_CREATE)
        callback_mask = ag.CB_ALL
        return {
            "available": True, "backend": "dreamav-api-guard", "mock": True,
            "abi_version": ag.ABI_VERSION, "driver_version": ag.DRIVER_VERSION_TEXT,
            "driver_version_code": ag.DRIVER_VERSION, "enabled": True,
            "mode": self.mock_api_guard_mode,
            "mode_code": ag.MODE_VALUES[self.mock_api_guard_mode],
            "rule_count": len(rules), "rule_generation": self.mock_api_guard_generation,
            "max_rules": ag.MAX_RULES, "max_owner_rules": ag.MAX_OWNER_RULES,
            "reserved_rules": ag.RESERVED_RULES,
            "process_rule_count": process_count, "registry_rule_count": registry_count,
            "process_create_rule_count": create_count,
            "event_count": len(self.mock_api_guard_events),
            "event_capacity": ag.EVENTS_PER_OWNER, "event_dropped": 0,
            "process_access_checks": 0, "process_access_blocked": 0,
            "registry_checks": 0, "registry_blocked": 0,
            "process_create_checks": 0, "process_create_blocked": 0,
            "callback_mask": callback_mask,
            "callback_names": ag._flag_names(callback_mask, ag.CB_NAMES),
            "anchor_pid": self.mock_api_guard_anchor_pid,
            "last_error": 0, "last_error_hex": "0x00000000",
            "read_only": False,
            "owner_id": ag.OWNER_PARTNER, "owner": "partner", "scope": "tenant",
            "block_owner_mask": (1 << ag.OWNER_PARTNER)
            if self.mock_api_guard_mode == "block" else 0,
            "block_owner_mask_hex": f"0x{((1 << ag.OWNER_PARTNER) if self.mock_api_guard_mode == 'block' else 0):08X}",
            "block_owner_names": ["partner"] if self.mock_api_guard_mode == "block" else [],
        }

    def _mock_api_guard_anchor_denied(self, action: str) -> None:
        anchor = self.mock_api_guard_anchor_pid
        if anchor and anchor != os.getpid() and action in (
                "set_mode", "set_rules", "clear_rules", "set_anchor",
                "events", "clear_events"):
            raise p.ProtocolError(
                p.ERR_FORBIDDEN,
                f"DreamAVApiGuard anchor PID {anchor} rejected {action}",
                details={"driver": "api_guard", "action": action,
                         "reason": "anchor_or_access_denied"})

    def _api_guard_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._api_guard_status()
        if not self.api_guard_available:
            raise _err("api_guard", action, "mock DreamAVApiGuard is not available")
        from ..r0 import api_guard_client as ag
        if action in ("clear_rules", "clear_events"):
            _require_confirm(params)
        self._mock_api_guard_anchor_denied(action)
        if action == "version":
            return {
                "ok": True, "backend": "dreamav-api-guard", "mock": True,
                "abi_version": ag.ABI_VERSION,
                "driver_version": ag.DRIVER_VERSION_TEXT,
                "driver_version_code": ag.DRIVER_VERSION,
                "max_rules": ag.MAX_RULES, "max_owner_rules": ag.MAX_OWNER_RULES,
                "reserved_rules": ag.RESERVED_RULES, "max_events": ag.MAX_EVENTS,
                "max_owners": ag.MAX_OWNERS, "events_per_owner": ag.EVENTS_PER_OWNER,
                "event_batch": ag.EVENT_BATCH, "callback_mask": ag.CB_ALL,
                "callback_names": ag._flag_names(ag.CB_ALL, ag.CB_NAMES),
                "tenant": "partner", "tenant_ready": True,
            }
        if action == "set_mode":
            mode = params.get("mode")
            if isinstance(mode, bool) or not isinstance(mode, (str, int)):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "mode must be monitor or block")
            if isinstance(mode, str):
                key = mode.strip().lower()
                if key not in ag.MODE_VALUES:
                    raise p.ProtocolError(p.ERR_INVALID_PARAMS, "mode must be monitor or block")
                self.mock_api_guard_mode = key
            else:
                if mode not in ag.MODE_NAMES:
                    raise p.ProtocolError(p.ERR_INVALID_PARAMS, "mode must be monitor or block")
                self.mock_api_guard_mode = ag.MODE_NAMES[mode]
            return {"ok": True, "backend": "dreamav-api-guard", "mock": True,
                    **self._api_guard_status()}
        if action == "set_rules":
            raw_rules = params.get("rules")
            if not isinstance(raw_rules, list):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "rules must be a list (use [] to clear explicitly)")
            try:
                normalized = ag.normalize_rules(raw_rules)
            except ValueError as exc:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, str(exc)) from exc
            self.mock_api_guard_rules = copy.deepcopy(normalized)
            self.mock_api_guard_generation += 1
            return {"ok": True, "backend": "dreamav-api-guard", "mock": True,
                    **self._api_guard_status()}
        if action in ("get_rules", "rules"):
            views = [_api_guard_rule_view(row, index)
                     for index, row in enumerate(self.mock_api_guard_rules)]
            return {"ok": True, "backend": "dreamav-api-guard", "mock": True,
                    "count": len(views), "generation": self.mock_api_guard_generation,
                    "owner_id": ag.OWNER_PARTNER, "owner": "partner",
                    "rules": views}
        if action == "clear_rules":
            self.mock_api_guard_rules = []
            self.mock_api_guard_generation += 1
            return {"ok": True, "backend": "dreamav-api-guard", "mock": True,
                    **self._api_guard_status()}
        if action == "events":
            limit = _optional_int(params.get("limit", _API_GUARD_EVENT_BATCH),
                                  "limit", 1, _API_GUARD_MAX_EVENTS)
            rows = self.mock_api_guard_events[:limit]
            del self.mock_api_guard_events[:len(rows)]
            return {"ok": True, "backend": "dreamav-api-guard", "mock": True,
                    "events": rows, "count": len(rows), "dropped": 0,
                    "owner_id": ag.OWNER_PARTNER, "owner": "partner"}
        if action == "clear_events":
            self.mock_api_guard_events.clear()
            return {"ok": True, "backend": "dreamav-api-guard", "mock": True,
                    **self._api_guard_status()}
        if action == "set_anchor":
            raw_pid = params.get("process_id", "loader")
            if raw_pid == "loader":
                pid = os.getpid()
            elif isinstance(raw_pid, bool) or not isinstance(raw_pid, int) \
                    or not 0 <= raw_pid <= 0xFFFFFFFF:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "process_id must be an integer in 0..4294967295 or 'loader'")
            else:
                pid = raw_pid
            self.mock_api_guard_anchor_pid = pid
            return {"ok": True, "backend": "dreamav-api-guard", "mock": True,
                    **self._api_guard_status()}
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown api_guard action")

    def _arp_status(self) -> dict[str, Any]:
        if not self.arp_available:
            raise _err("arp", "status", "mock DreamAVArp is not available")
        from ..network import arp_client as ac
        state = self.mock_arp
        flags = int(state["flags"])
        reasons = int(state["block_reasons"])
        gateway_mac = str(state["gateway_mac"])
        return {
            "available": True, "backend": "dreamav-arp", "mock": True,
            "version": ac.ABI_VERSION, "mode": state["mode"],
            "driver_version": ac.DRIVER_VERSION, "ready": True,
            "active": state["mode"] != "off",
            "flags": flags,
            "flag_names": [name for name, bit in ac.FLAG_NAMES.items() if flags & bit],
            "block_reasons": reasons,
            "block_reason_names": ac._reasons_text(reasons),
            "window_seconds": int(state["window_seconds"]),
            "attached_interfaces": 1,
            "binding_count": len(state["bindings"]),
            "queued_events": len(self.mock_arp_events),
            "dropped_events": int(state["dropped_events"]),
            "observed": int(state["observed"]), "blocked": int(state["blocked"]),
            "last_error": 0, "gateway_ip": state["gateway_ip"],
            "gateway_mac": gateway_mac,
            "effective_gateway_mac": gateway_mac,
        }

    def _arp_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._arp_status()
        if not self.arp_available:
            raise _err("arp", action, "mock DreamAVArp is not available")
        if action == "set_config":
            spec = _arp_config_spec(params)
            self.mock_arp.update(spec)
            return {"ok": True, "backend": "dreamav-arp", "mock": True,
                    **self._arp_status()}
        if action == "clear":
            _require_confirm(params)
            self.mock_arp.update({
                "mode": "off", "flags": 0, "block_reasons": 3,
                "window_seconds": 300, "gateway_ip": "0.0.0.0",
                "gateway_mac": "00:00:00:00:00:00", "bindings": [],
            })
            return {"ok": True, "backend": "dreamav-arp", "mock": True,
                    **self._arp_status()}
        if action == "events":
            limit = _optional_int(params.get("limit", _ARP_MAX_EVENTS),
                                  "limit", 1, _ARP_MAX_EVENTS)
            rows = self.mock_arp_events[:limit]
            del self.mock_arp_events[:len(rows)]
            return {"ok": True, "backend": "dreamav-arp", "mock": True,
                    "events": rows, "count": len(rows)}
        if action == "clear_events":
            _require_confirm(params)
            self.mock_arp_events.clear()
            return {"ok": True, "backend": "dreamav-arp", "mock": True,
                    **self._arp_status()}
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown arp action")

    def _filter_status(self) -> dict[str, Any]:
        if not self.filter_available:
            raise _err("filter", "status", "mock DreamAVFilter is not available")
        return {
            "available": True, "backend": "dreamav-filter", "mock": True,
            "port": r"\DreamAVFilterStatusPort", "protocol_version": 1,
            "connected": 0, "gate_enabled": 0, "fail_closed": 0, "timeout_ms": 0,
            "test_mode": 0, "generation": 0, "protected_root_enabled": 0,
            "protected_writes_blocked": 0, "access_enabled": 0,
            "access_rule_count": 0, "access_blocked_open": 0,
            "note": "Mock status; writes are exercised through file_protect.*",
        }

    def _wfp_status(self) -> dict[str, Any]:
        if not self.wfp_available:
            raise _err("wfp", "status", "mock DreamAVWfp is not available")
        return {
            "available": True, "backend": "dreamav-wfp", "mock": True,
            "loaded": True, "ready": bool(self.wfp_ready), "abi": 2,
            "version": "1.8.0", "limit": 4096, "rule_count": len(self.mock_wfp_rules),
            "engine_status": "0x00000000" if self.wfp_ready else "0x00000001",
            "capabilities": {"default_deny": True, "cidr": True, "lockdown": True,
                             "egress_guard": True, "egress_guard_buckets": 64,
                             "egress_guard_allow_pids": _WFP_EGRESS_MAX_PIDS,
                             "egress_guard_evict": True,
                             "sweep_guard": True, "sweep_guard_sources": 64,
                             "sweep_guard_allow_sources": _WFP_SWEEP_MAX_SOURCES,
                             "sweep_guard_ports": _WFP_SWEEP_MAX_PORTS,
                             "sweep_guard_evict": True,
                             "port_scan_guard": True, "port_scan_guard_processes": 64,
                             "port_scan_guard_allow_pids": _WFP_PORT_SCAN_MAX_PIDS,
                             "port_scan_guard_hosts": _WFP_PORT_SCAN_MAX_HOSTS,
                             "port_scan_guard_ports": _WFP_PORT_SCAN_MAX_PORTS,
                             "port_scan_guard_evict": True},
            "error": "" if self.wfp_ready else "mock WFP engine is not ready",
        }

    def _require_mock_wfp(self) -> None:
        if not self.wfp_available:
            raise _err("wfp", "stats", "mock DreamAVWfp is not available")
        if not self.wfp_ready:
            raise _err("wfp", "stats", "mock DreamAVWfp is not ready")

    def _wfp_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._wfp_status()
        self._require_mock_wfp()
        if action == "version":
            return {"ok": True, "backend": "dreamav-wfp", "available": True, "mock": True,
                    "ready": True, "loaded": True, "abi": 2, "version": "1.8.0",
                    "limit": 4096,
                    "capabilities": {"default_deny": True, "cidr": True, "lockdown": True,
                                     "egress_guard": True, "egress_guard_buckets": 64,
                                     "egress_guard_allow_pids": _WFP_EGRESS_MAX_PIDS,
                                     "egress_guard_evict": True,
                                     "sweep_guard": True, "sweep_guard_sources": 64,
                                     "sweep_guard_allow_sources": _WFP_SWEEP_MAX_SOURCES,
                                     "sweep_guard_ports": _WFP_SWEEP_MAX_PORTS,
                                     "sweep_guard_evict": True,
                                     "port_scan_guard": True,
                                     "port_scan_guard_processes": 64,
                                     "port_scan_guard_allow_pids": _WFP_PORT_SCAN_MAX_PIDS,
                                     "port_scan_guard_hosts": _WFP_PORT_SCAN_MAX_HOSTS,
                                     "port_scan_guard_ports": _WFP_PORT_SCAN_MAX_PORTS,
                                     "port_scan_guard_evict": True},
                    "error": ""}
        if action == "lockdown_status":
            state = copy.deepcopy(self.mock_wfp_lockdown)
            now = int(time.time())
            if state["active"] and state["expires_unix"]:
                state["remaining_seconds"] = max(0, int(state["expires_unix"]) - now)
                if state["remaining_seconds"] <= 0:
                    state.update({"active": False, "allow_count": 0,
                                  "allow_process_ids": [], "created_filetime": 0,
                                  "created_unix": 0.0, "created": "",
                                  "expires_filetime": 0, "expires_unix": 0.0,
                                  "expires": "", "name": "", "ttl_seconds": 0,
                                  "remaining_seconds": 0})
                    self.mock_wfp_lockdown = copy.deepcopy(state)
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "lockdown": state}
        if action == "lockdown_enable":
            ttl, pids, name = _wfp_lockdown_spec(params)
            now = time.time()
            label = name or "Network-Lockdown"
            self.mock_wfp_lockdown.update({
                "active": True, "allow_count": len(pids),
                "allow_process_ids": list(pids),
                "created_filetime": int(now * 10_000_000) + 116444736000000000,
                "created_unix": now, "created": _utc_now(),
                "expires_filetime": (int((now + ttl) * 10_000_000) + 116444736000000000)
                if ttl else 0,
                "expires_unix": float(now + ttl) if ttl else 0.0,
                "expires": _utc_now() if ttl else "",
                "blocked": 0, "evicted": 0, "failed": 0,
                "name": label, "ttl_seconds": ttl, "remaining_seconds": ttl,
            })
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "lockdown": copy.deepcopy(self.mock_wfp_lockdown)}
        if action == "lockdown_release":
            _require_confirm(params)
            self.mock_wfp_lockdown.update({
                "active": False, "allow_count": 0, "allow_process_ids": [],
                "created_filetime": 0, "created_unix": 0.0, "created": "",
                "expires_filetime": 0, "expires_unix": 0.0, "expires": "",
                "name": "", "ttl_seconds": 0, "remaining_seconds": 0,
            })
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "released": True, "lockdown": copy.deepcopy(self.mock_wfp_lockdown)}
        if action == "egress_guard_status":
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "egress_guard": copy.deepcopy(self.mock_wfp_egress)}
        if action == "egress_guard_enable":
            spec = _wfp_egress_spec(params)
            if spec["mode"] == "off":
                self.mock_wfp_egress = _empty_egress_state()
                return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                        "released": True,
                        "egress_guard": copy.deepcopy(self.mock_wfp_egress)}
            now = time.time()
            stamp = int(now * 10_000_000) + 116444736000000000
            label = spec["name"] or "Egress-Velocity-Guard"
            state = _empty_egress_state()
            state.update({
                "active": True, "mode": spec["mode"],
                "mode_value": {"monitor": 1, "brake": 2}[spec["mode"]],
                "flags": 1 if spec["evict"] else 0, "evict": spec["evict"],
                "window_seconds": spec["window_seconds"],
                "connection_threshold": spec["connection_threshold"],
                "target_threshold": spec["target_threshold"],
                "cooldown_seconds": spec["cooldown_seconds"],
                "allow_count": len(spec["allow_process_ids"]),
                "allow_process_ids": list(spec["allow_process_ids"]),
                "created_filetime": stamp, "created_unix": now, "created": _utc_now(),
                "updated_filetime": stamp, "updated_unix": now, "updated": _utc_now(),
                "name": label,
            })
            self.mock_wfp_egress = state
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "mode": "kernel_egress_guard", "key": "egress_guard",
                    "egress_guard": copy.deepcopy(self.mock_wfp_egress)}
        if action == "egress_guard_clear":
            _require_confirm(params)
            self.mock_wfp_egress = _empty_egress_state()
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "released": True, "egress_guard": copy.deepcopy(self.mock_wfp_egress)}
        if action == "sweep_guard_status":
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "sweep_guard": copy.deepcopy(self.mock_wfp_sweep)}
        if action == "sweep_guard_enable":
            spec = _wfp_sweep_spec(params)
            if spec["mode"] == "off":
                self.mock_wfp_sweep = _empty_sweep_state()
                return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                        "released": True,
                        "sweep_guard": copy.deepcopy(self.mock_wfp_sweep)}
            now = time.time()
            stamp = int(now * 10_000_000) + 116444736000000000
            label = spec["name"] or "Inbound-Sweep-Guard"
            state = _empty_sweep_state()
            state.update({
                "active": True, "mode": spec["mode"],
                "mode_value": {"monitor": 1, "brake": 2}[spec["mode"]],
                "flags": 1 if spec["evict"] else 0, "evict": spec["evict"],
                "window_seconds": spec["window_seconds"],
                "connection_threshold": spec["connection_threshold"],
                "port_threshold": spec["port_threshold"],
                "cooldown_seconds": spec["cooldown_seconds"],
                "allow_count": len(spec["allow_sources"]),
                "allow_sources": list(spec["allow_sources"]),
                "created_filetime": stamp, "created_unix": now, "created": _utc_now(),
                "updated_filetime": stamp, "updated_unix": now, "updated": _utc_now(),
                "name": label,
            })
            self.mock_wfp_sweep = state
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "mode": "kernel_sweep_guard", "key": "sweep_guard",
                    "sweep_guard": copy.deepcopy(self.mock_wfp_sweep)}
        if action == "sweep_guard_clear":
            _require_confirm(params)
            self.mock_wfp_sweep = _empty_sweep_state()
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "released": True, "sweep_guard": copy.deepcopy(self.mock_wfp_sweep)}
        if action == "port_scan_guard_status":
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "port_scan_guard": copy.deepcopy(self.mock_wfp_port_scan)}
        if action == "port_scan_guard_enable":
            spec = _wfp_port_scan_spec(params)
            if spec["mode"] == "off":
                self.mock_wfp_port_scan = _empty_port_scan_state()
                return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                        "released": True,
                        "port_scan_guard": copy.deepcopy(self.mock_wfp_port_scan)}
            now = time.time()
            stamp = int(now * 10_000_000) + 116444736000000000
            label = spec["name"] or "Port-Scan-Guard"
            state = _empty_port_scan_state()
            state.update({
                "active": True, "mode": spec["mode"],
                "mode_value": {"monitor": 1, "brake": 2}[spec["mode"]],
                "flags": 1 if spec["evict"] else 0, "evict": spec["evict"],
                "window_seconds": spec["window_seconds"],
                "host_threshold": spec["host_threshold"],
                "port_threshold": spec["port_threshold"],
                "cooldown_seconds": spec["cooldown_seconds"],
                "allow_count": len(spec["allow_process_ids"]),
                "allow_process_ids": list(spec["allow_process_ids"]),
                "created_filetime": stamp, "created_unix": now, "created": _utc_now(),
                "updated_filetime": stamp, "updated_unix": now, "updated": _utc_now(),
                "name": label,
            })
            self.mock_wfp_port_scan = state
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "mode": "kernel_port_scan_guard", "key": "port_scan_guard",
                    "port_scan_guard": copy.deepcopy(self.mock_wfp_port_scan)}
        if action == "port_scan_guard_clear":
            _require_confirm(params)
            self.mock_wfp_port_scan = _empty_port_scan_state()
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "released": True, "port_scan_guard": copy.deepcopy(self.mock_wfp_port_scan)}
        if action == "stats":
            stats = copy.deepcopy(self.mock_wfp_stats)
            stats.update({"ok": True, "backend": "dreamav-wfp", "mock": True,
                          "generation": self.mock_wfp_generation,
                          "rule_count": len(self.mock_wfp_rules)})
            return stats
        if action == "rules":
            rules = copy.deepcopy(self.mock_wfp_rules)
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "generation": self.mock_wfp_generation, "count": len(rules),
                    "rules": rules}
        if action == "rules_apply":
            raw_rules = params.get("rules")
            if not isinstance(raw_rules, list):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "rules must be a list")
            if len(raw_rules) > _WFP_MAX_PARTNER_RULES:
                raise p.ProtocolError(p.ERR_PAYLOAD_TOO_LARGE,
                                      "too many partner WFP rules")
            rows: list[bytes] = []
            for index, item in enumerate(raw_rules):
                spec = _wfp_rule_spec(item, label=f"rules[{index}]")
                rows.append(_pack_partner_wfp_rule(_WFP_PARTNER_ID_START + index, spec))
            decoded = [_decode_wfp_rule(row) for row in rows]
            return self._mock_wfp_replace_partner(decoded)
        if action == "rule_add":
            spec = _wfp_rule_spec(params.get("rule"))
            existing = list(self.mock_wfp_rules)
            used_ids = {int(rule.get("rule_id", 0)) for rule in existing
                        if isinstance(rule.get("rule_id"), int)}
            if "rule_id" in params:
                rid = params["rule_id"]
                if isinstance(rid, bool) or not isinstance(rid, int) \
                        or not _WFP_PARTNER_ID_START <= rid < _WFP_PARTNER_ID_LIMIT:
                    raise p.ProtocolError(
                        p.ERR_INVALID_PARAMS,
                        f"rule_id must be in partner range {_WFP_PARTNER_ID_START}.."
                        f"{_WFP_PARTNER_ID_LIMIT - 1}")
                if rid in used_ids:
                    raise p.ProtocolError(p.ERR_CONFLICT,
                                          f"WFP rule_id already exists: {rid}",
                                          details={"rule_id": rid})
            else:
                rid = _next_partner_wfp_id(used_ids)
            if len(existing) >= 4096:
                raise p.ProtocolError(p.ERR_PAYLOAD_TOO_LARGE,
                                      "WFP rule table limit reached (4096)")
            decoded_rule = _decode_wfp_rule(_pack_partner_wfp_rule(rid, spec))
            result = self._mock_wfp_replace_partner(
                [*self._mock_partner_rules(existing), decoded_rule])
            result["rule"] = decoded_rule
            return result
        if action == "rule_delete":
            rid = params.get("rule_id")
            if isinstance(rid, bool) or not isinstance(rid, int) \
                    or not _WFP_PARTNER_ID_START <= rid < _WFP_PARTNER_ID_LIMIT:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "rule_id must be in the partner WFP ID range")
            partner = self._mock_partner_rules(self.mock_wfp_rules)
            remaining = [rule for rule in partner if int(rule.get("rule_id", 0)) != rid]
            if len(remaining) == len(partner):
                raise p.ProtocolError(p.ERR_NOT_FOUND,
                                      f"partner WFP rule not found: {rid}",
                                      details={"rule_id": rid})
            return self._mock_wfp_replace_partner(remaining)
        if action == "rules_clear":
            return self._mock_wfp_replace_partner([])
        if action == "clear_rules":
            _require_confirm(params)
            external = [rule for rule in self.mock_wfp_rules
                        if not _is_partner_wfp_decoded(rule)]
            if external:
                raise p.ProtocolError(
                    p.ERR_CONFLICT,
                    "WFP table contains network-control/Guard/external rules; "
                    "clear them through their owning feature instead",
                    details={"reason": "external_wfp_rules_active",
                             "external_count": len(external)})
            removed = len(self.mock_wfp_rules)
            self.mock_wfp_rules = []
            self.mock_wfp_generation += 1
            self.mock_wfp_stats["rule_count"] = 0
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "generation": self.mock_wfp_generation, "removed": removed,
                    "count": 0, "rules": [], "error": ""}
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown wfp action")

    @staticmethod
    def _mock_partner_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [copy.deepcopy(rule) for rule in rules if _is_partner_wfp_decoded(rule)]

    def _mock_wfp_replace_partner(self, partner: list[dict[str, Any]]) -> dict[str, Any]:
        external = [copy.deepcopy(rule) for rule in self.mock_wfp_rules
                    if not _is_partner_wfp_decoded(rule)]
        combined = [*external, *partner]
        if len(combined) > 4096:
            raise p.ProtocolError(p.ERR_PAYLOAD_TOO_LARGE,
                                  "WFP rule table limit reached (4096)")
        self.mock_wfp_rules = combined
        self.mock_wfp_generation += 1
        self.mock_wfp_stats["rule_count"] = len(combined)
        return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                "generation": self.mock_wfp_generation,
                "partner_count": len(partner), "count": len(combined),
                "rules": copy.deepcopy(partner), "error": ""}

    def _guard_status(self) -> dict[str, Any]:
        if not self.guard_available:
            raise _err("guard", "status", "mock DreamAVGuard is not available")
        policy = self.guard_policy
        raw = {
            "abi": 1, "file_mode": GUARD_MODES.get(policy["file_mode"], 0),
            "registry_mode": GUARD_MODES.get(policy["registry_mode"], 0),
            "process_mode": GUARD_MODES.get(policy["process_mode"], 0),
            "safe_mode": 0, "file_audited": 0, "registry_audited": 0,
            "registry_blocked": 0, "process_audited": 0, "process_blocked": 0,
            "file_blocked": 0, "file_completed": 0, "file_name_errors": 0,
        }
        document = _guard_status_document(raw, port=r"\DreamAVGuardStatus")
        document.update({"mock": True, "image": policy["image"],
                         "owner": bool(self.guard_owner)})
        return document

    def _guard_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._guard_status()
        if not self.guard_available:
            raise _err("guard", action, "mock DreamAVGuard is not available")
        if action == "reset":
            if self.guard_busy:
                raise _err("guard", action, "mock DreamAVGuard control port is busy",
                           reason="driver_busy", code=p.ERR_CONFLICT)
            changed = bool(self.guard_owner)
            self.guard_policy = {"file_mode": "allow", "registry_mode": "allow",
                                 "process_mode": "allow", "image": ""}
            self.guard_owner = False
            return {"ok": True, "applied": True, "changed": changed,
                    "owner": False, "status": self._guard_status()}
        if action == "set_policy":
            clean = _normalize_guard_policy(params)
            if self.guard_busy:
                raise _err("guard", action, "mock DreamAVGuard control port is busy",
                           reason="driver_busy", code=p.ERR_CONFLICT)
            self.guard_policy = clean
            self.guard_owner = any(clean[name] != "allow"
                                   for name in ("file_mode", "registry_mode",
                                                "process_mode"))
            return {"ok": True, "applied": True, "owner": bool(self.guard_owner),
                    "policy": copy.deepcopy(clean), "status": self._guard_status()}
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown guard action")


class RealDriverGateway(DriverGateway):
    """Calls the real DreamAV drivers through their existing user-mode clients."""

    def __init__(self, backend: Any):
        super().__init__(backend)
        self._guard_client: Any | None = None

    def close(self) -> None:
        with self._lock:
            self._close_guard_client_locked()
        super().close()

    # ---------------------------------------------------------------- filter
    def _filter_status(self) -> dict[str, Any]:
        try:
            from ..r0.filter_client import STATUS_PORT, filter_status
            status = filter_status()
        except Exception as exc:  # noqa: BLE001
            raise _err("filter", "status",
                       f"DreamAVFilter query failed: {type(exc).__name__}: {exc}") from exc
        if not isinstance(status, dict) or not status.get("available"):
            error = status.get("error") if isinstance(status, dict) else ""
            raise _err("filter", "status",
                       f"DreamAVFilter is not available: {error or 'unknown error'}")
        return {"backend": "dreamav-filter", "port": STATUS_PORT,
                **status, "available": True}

    # ------------------------------------------------------------------- wfp
    def _wfp_status(self) -> dict[str, Any]:
        try:
            from ..network import wfp_client
            status = wfp_client.driver_status()
        except Exception as exc:  # noqa: BLE001
            raise _err("wfp", "status",
                       f"DreamAVWfp query failed: {type(exc).__name__}: {exc}") from exc
        if not isinstance(status, dict) or not status.get("loaded"):
            error = status.get("error") if isinstance(status, dict) else ""
            raise _err("wfp", "status",
                       f"DreamAVWfp is not available: {error or 'driver not loaded'}")
        return {"available": True, "backend": "dreamav-wfp", **status}

    def _wfp_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._wfp_status()
        if action == "clear_rules":
            _require_confirm(params)
        # Validate/normalize rule payloads before touching the device.
        prepared: Any = None
        if action == "rule_add":
            spec = _wfp_rule_spec(params.get("rule"))
            explicit_id = params.get("rule_id")
            if explicit_id is not None and (
                    isinstance(explicit_id, bool) or not isinstance(explicit_id, int)
                    or not _WFP_PARTNER_ID_START <= explicit_id < _WFP_PARTNER_ID_LIMIT):
                raise p.ProtocolError(
                    p.ERR_INVALID_PARAMS,
                    f"rule_id must be in partner range {_WFP_PARTNER_ID_START}.."
                    f"{_WFP_PARTNER_ID_LIMIT - 1}")
            prepared = (spec, explicit_id)
        elif action == "lockdown_enable":
            prepared = _wfp_lockdown_spec(params)
        elif action == "lockdown_release":
            _require_confirm(params)
        elif action == "egress_guard_enable":
            prepared = _wfp_egress_spec(params)
        elif action == "egress_guard_clear":
            _require_confirm(params)
        elif action == "sweep_guard_enable":
            prepared = _wfp_sweep_spec(params)
        elif action == "sweep_guard_clear":
            _require_confirm(params)
        elif action == "port_scan_guard_enable":
            prepared = _wfp_port_scan_spec(params)
        elif action == "port_scan_guard_clear":
            _require_confirm(params)
        elif action == "rule_delete":
            rid = params.get("rule_id")
            if isinstance(rid, bool) or not isinstance(rid, int) \
                    or not _WFP_PARTNER_ID_START <= rid < _WFP_PARTNER_ID_LIMIT:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                      "rule_id must be in the partner WFP ID range")
            prepared = rid
        elif action == "rules_apply":
            raw_rules = params.get("rules")
            if not isinstance(raw_rules, list):
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "rules must be a list")
            if len(raw_rules) > _WFP_MAX_PARTNER_RULES:
                raise p.ProtocolError(p.ERR_PAYLOAD_TOO_LARGE,
                                      "too many partner WFP rules")
            prepared = [
                _pack_partner_wfp_rule(_WFP_PARTNER_ID_START + index,
                                       _wfp_rule_spec(item, label=f"rules[{index}]"))
                for index, item in enumerate(raw_rules)
            ]
        try:
            from ..network import wfp_client
            with wfp_client.WfpClient(
                    write=action not in ("version", "stats", "rules", "lockdown_status",
                                         "egress_guard_status", "sweep_guard_status",
                                         "port_scan_guard_status")) as client:
                version = client.version()
                if action == "version":
                    return {"ok": True, "backend": "dreamav-wfp", "available": True,
                            **version, "error": ""}
                if not version.get("ready"):
                    raise _err("wfp", action,
                               f"DreamAVWfp is not ready ({version.get('engine_status')})")
                if action == "stats":
                    stats = client.stats()
                    return {"ok": True, "backend": "dreamav-wfp", "available": True,
                            **stats, "error": ""}
                if action == "rules":
                    generation, rows = client.rules()
                    rules = [_decode_wfp_rule(row) for row in rows]
                    return {"ok": True, "backend": "dreamav-wfp", "available": True,
                            "generation": generation, "count": len(rules),
                            "rules": rules, "error": ""}
                if action in ("lockdown_status", "lockdown_enable", "lockdown_release"):
                    if not (version.get("capabilities") or {}).get("lockdown"):
                        raise _err("wfp", action,
                                   "DreamAVWfp driver is too old for network lockdown "
                                   "(requires 1.5.0 or newer)",
                                   reason="unsupported_driver")
                    if action == "lockdown_status":
                        return {"ok": True, "backend": "dreamav-wfp", "available": True,
                                "lockdown": client.lockdown(), "error": ""}
                    if action == "lockdown_enable":
                        ttl, pids, label = prepared
                        return {"ok": True, "backend": "dreamav-wfp", "available": True,
                                "lockdown": client.set_lockdown(ttl, pids, label),
                                "error": ""}
                    client.clear_lockdown()
                    return {"ok": True, "backend": "dreamav-wfp", "available": True,
                            "released": True, "lockdown": client.lockdown(), "error": ""}
                if action in ("egress_guard_status", "egress_guard_enable", "egress_guard_clear"):
                    if not (version.get("capabilities") or {}).get("egress_guard"):
                        raise _err("wfp", action,
                                   "DreamAVWfp driver is too old for egress velocity guard "
                                   "(requires 1.6.0 or newer)",
                                   reason="unsupported_driver")
                    if action == "egress_guard_status":
                        return {"ok": True, "backend": "dreamav-wfp", "available": True,
                                "egress_guard": client.egress_guard(), "error": ""}
                    if action == "egress_guard_enable":
                        spec = prepared
                        return {"ok": True, "backend": "dreamav-wfp", "available": True,
                                "mode": "kernel_egress_guard", "key": "egress_guard",
                                "egress_guard": client.set_egress_guard(**spec),
                                "error": ""}
                    client.clear_egress_guard()
                    return {"ok": True, "backend": "dreamav-wfp", "available": True,
                            "released": True, "egress_guard": client.egress_guard(),
                            "error": ""}
                if action in ("sweep_guard_status", "sweep_guard_enable", "sweep_guard_clear"):
                    if not (version.get("capabilities") or {}).get("sweep_guard"):
                        raise _err("wfp", action,
                                   "DreamAVWfp driver is too old for inbound sweep guard "
                                   "(requires 1.7.0 or newer)",
                                   reason="unsupported_driver")
                    if action == "sweep_guard_status":
                        return {"ok": True, "backend": "dreamav-wfp", "available": True,
                                "sweep_guard": client.sweep_guard(), "error": ""}
                    if action == "sweep_guard_enable":
                        spec = prepared
                        return {"ok": True, "backend": "dreamav-wfp", "available": True,
                                "mode": "kernel_sweep_guard", "key": "sweep_guard",
                                "sweep_guard": client.set_sweep_guard(**spec),
                                "error": ""}
                    client.clear_sweep_guard()
                    return {"ok": True, "backend": "dreamav-wfp", "available": True,
                            "released": True, "sweep_guard": client.sweep_guard(),
                            "error": ""}
                if action in ("port_scan_guard_status", "port_scan_guard_enable",
                              "port_scan_guard_clear"):
                    if not (version.get("capabilities") or {}).get("port_scan_guard"):
                        raise _err("wfp", action,
                                   "DreamAVWfp driver is too old for outbound port-scan guard "
                                   "(requires 1.8.0 or newer)",
                                   reason="unsupported_driver")
                    if action == "port_scan_guard_status":
                        return {"ok": True, "backend": "dreamav-wfp", "available": True,
                                "port_scan_guard": client.port_scan_guard(), "error": ""}
                    if action == "port_scan_guard_enable":
                        spec = prepared
                        return {"ok": True, "backend": "dreamav-wfp", "available": True,
                                "mode": "kernel_port_scan_guard", "key": "port_scan_guard",
                                "port_scan_guard": client.set_port_scan_guard(**spec),
                                "error": ""}
                    client.clear_port_scan_guard()
                    return {"ok": True, "backend": "dreamav-wfp", "available": True,
                            "released": True, "port_scan_guard": client.port_scan_guard(),
                            "error": ""}
                return self._wfp_write_action(client, action, prepared)
        except p.ProtocolError:
            raise
        except Exception as exc:  # noqa: BLE001
            winerror = getattr(exc, "winerror", None)
            if winerror in (2, 3):
                raise _err("wfp", action,
                           f"DreamAVWfp is not available: {exc}",
                           reason="driver_unavailable") from exc
            raise _err("wfp", action,
                       f"DreamAVWfp call failed: {type(exc).__name__}: {exc}",
                       retryable=True) from exc

    @staticmethod
    def _wfp_decode_state(rows: list[bytes]) -> tuple[list[bytes], list[dict[str, Any]]]:
        external: list[bytes] = []
        partner: list[dict[str, Any]] = []
        for row in rows:
            if _is_partner_wfp_row(row):
                partner.append(_decode_wfp_rule(row))
            else:
                external.append(row)
        return external, partner

    def _wfp_write_action(self, client: Any, action: str,
                          prepared: Any) -> dict[str, Any]:
        from ..network import wfp_client
        last_mismatch: Exception | None = None
        for _attempt in range(3):
            try:
                generation, rows = client.rules()
                external_rows, partner_rules = self._wfp_decode_state(rows)
                added: Any = None
                new_rows: list[bytes]
                if action == "rules_apply":
                    new_rows = [*external_rows, *prepared]
                    new_partner = [_decode_wfp_rule(row) for row in prepared]
                    client.set_rules(new_rows, generation)
                elif action == "rules_clear":
                    new_rows = external_rows
                    client.set_rules(new_rows, generation)
                    new_partner = []
                elif action == "rule_add":
                    spec, explicit = prepared
                    used: set[int] = set()
                    for row in rows:
                        try:
                            used.add(int(wfp_client.RULE.unpack(row)[1]))
                        except Exception:  # noqa: BLE001
                            continue
                    if explicit is not None:
                        if explicit in used:
                            raise p.ProtocolError(
                                p.ERR_CONFLICT,
                                f"WFP rule_id already exists: {explicit}",
                                details={"rule_id": explicit})
                        rid = int(explicit)
                    else:
                        rid = _next_partner_wfp_id(used)
                    if len(rows) >= 4096:
                        raise p.ProtocolError(p.ERR_PAYLOAD_TOO_LARGE,
                                              "WFP rule table limit reached (4096)")
                    appended = _pack_partner_wfp_rule(rid, spec)
                    new_rows = [*rows, appended]
                    added = _decode_wfp_rule(appended)
                    new_partner = [*partner_rules, added]
                    client.set_rules(new_rows, generation)
                elif action == "rule_delete":
                    rid = int(prepared)
                    if not any(int(rule.get("rule_id", 0)) == rid
                               for rule in partner_rules):
                        raise p.ProtocolError(p.ERR_NOT_FOUND,
                                              f"partner WFP rule not found: {rid}",
                                              details={"rule_id": rid})
                    new_rows = []
                    for row in rows:
                        if _is_partner_wfp_row(row):
                            row_rid = int(wfp_client.RULE.unpack(row)[1])
                            if row_rid == rid:
                                continue
                        new_rows.append(row)
                    new_partner = [rule for rule in partner_rules
                                   if int(rule.get("rule_id", 0)) != rid]
                    client.set_rules(new_rows, generation)
                elif action == "clear_rules":
                    if external_rows:
                        raise p.ProtocolError(
                            p.ERR_CONFLICT,
                            "WFP table contains network-control/Guard/external rules; "
                            "clear them through their owning feature instead",
                            details={"reason": "external_wfp_rules_active",
                                     "external_count": len(external_rows)})
                    new_rows = []
                    new_partner = []
                    client.clear_rules(generation)
                else:  # pragma: no cover - filtered by _wfp_action
                    raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown wfp action")
            except OSError as exc:
                if getattr(exc, "winerror", None) == wfp_client.ERROR_REVISION_MISMATCH:
                    last_mismatch = exc
                    continue
                raise
            count = len(new_rows)
            new_generation = generation + 1
            try:
                new_generation, post_rows = client.rules()
                count = len(post_rows)
            except Exception:  # noqa: BLE001 - best effort refresh; write succeeded
                pass
            result: dict[str, Any] = {
                "ok": True, "backend": "dreamav-wfp", "available": True,
                "generation": new_generation, "partner_count": len(new_partner),
                "count": count, "rules": new_partner, "error": "",
            }
            if action == "clear_rules":
                result["removed"] = len(partner_rules)
                result["rules"] = []
            if action == "rule_add":
                result["rule"] = added
            return result
        raise _err("wfp", action,
                   f"DreamAVWfp rule table changed concurrently: {last_mismatch}",
                   reason="revision_mismatch", code=p.ERR_CONFLICT, retryable=True)

    # ----------------------------------------------------------------- guard
    def _guard_status(self) -> dict[str, Any]:
        try:
            from ..guard.driver_client import GuardClient
            with GuardClient() as client:
                raw = client.status()
        except Exception as exc:  # noqa: BLE001
            raise _err("guard", "status",
                       f"DreamAVGuard is not available: {type(exc).__name__}: {exc}") from exc
        if not isinstance(raw, dict):
            raise _err("guard", "status", "DreamAVGuard returned an invalid status")
        document = _guard_status_document(raw, port=r"\DreamAVGuardStatus")
        document["owner"] = self._guard_client is not None
        return document

    def _close_guard_client_locked(self) -> None:
        client = self._guard_client
        self._guard_client = None
        if client is not None:
            try:
                client.__exit__(None, None, None)
            except Exception:  # noqa: BLE001 - closing must not mask result
                try:
                    client.close()
                except Exception:  # noqa: BLE001
                    pass

    def _ensure_guard_client_locked(self) -> Any:
        if self._guard_client is not None:
            return self._guard_client
        from ..guard.driver_client import GuardClient
        client = GuardClient(control=True)
        client.__enter__()
        self._guard_client = client
        return client

    @staticmethod
    def _map_guard_exception(action: str, exc: Exception) -> p.ProtocolError:
        if isinstance(exc, p.ProtocolError):
            return exc
        text = f"{type(exc).__name__}: {exc}"
        lowered = text.lower()
        busy_markers = ("0x800700aa", "busy", "正在使用", "device_busy")
        if any(marker in lowered for marker in busy_markers):
            return _err("guard", action,
                        "DreamAVGuard control port is busy or owned by another process: "
                        + text, reason="driver_busy", code=p.ERR_CONFLICT)
        if isinstance(exc, ValueError):
            return p.ProtocolError(p.ERR_INVALID_PARAMS, str(exc),
                                   details={"driver": "guard", "action": action,
                                            "reason": "invalid_guard_policy"})
        return _err("guard", action, f"DreamAVGuard call failed: {text}",
                    retryable=False)

    def _guard_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._guard_status()
        if not isinstance(params, dict):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "params must be an object")
        try:
            if action == "reset":
                changed = self._guard_client is not None
                if self._guard_client is not None:
                    try:
                        self._guard_client.policy(0, 0, 0)
                    finally:
                        self._close_guard_client_locked()
                return {"ok": True, "applied": True, "changed": changed,
                        "owner": False, "status": self._guard_status()}
            if action == "set_policy":
                clean = _normalize_guard_policy(params)
                modes = {"allow": 0, "audit": 1, "block": 2}
                file_mode = modes[clean["file_mode"]]
                registry_mode = modes[clean["registry_mode"]]
                process_mode = modes[clean["process_mode"]]
                if not any((file_mode, registry_mode, process_mode)):
                    changed = self._guard_client is not None
                    if self._guard_client is not None:
                        try:
                            self._guard_client.policy(0, 0, 0)
                        finally:
                            self._close_guard_client_locked()
                    return {"ok": True, "applied": True, "changed": changed,
                            "owner": False, "policy": clean,
                            "status": self._guard_status()}
                had_client = self._guard_client is not None
                try:
                    from ..guard.driver_client import ALLOW, private_directories, verified_image
                    from contextlib import ExitStack
                    with ExitStack() as resources:
                        native_root = ""
                        native_image = ""
                        if file_mode != ALLOW or process_mode != ALLOW:
                            win_root, native_root_obj, _journal = resources.enter_context(
                                private_directories())
                            native_root = str(native_root_obj)
                            if clean["image"]:
                                native_image = f"{native_root}\\{clean['image']}"
                                resources.enter_context(verified_image(
                                    Path(win_root) / clean["image"], native_image,
                                    clean["sha256"], clean["signer"]))
                        elif clean["image"]:
                            raise ValueError("image is not allowed when modes are allow")
                        client = self._ensure_guard_client_locked()
                        client.policy(file_mode, registry_mode, process_mode,
                                      native_root if (file_mode != ALLOW or process_mode != ALLOW) else "",
                                      native_image)
                    status = self._guard_status()
                    return {"ok": True, "applied": True, "owner": True,
                            "policy": clean, "status": status}
                except Exception:
                    if not had_client:
                        self._close_guard_client_locked()
                    raise
        except Exception as exc:  # noqa: BLE001
            raise self._map_guard_exception(action, exc) from exc
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown guard action")
