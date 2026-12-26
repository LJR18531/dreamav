"""Static regression checks from the 2026-12-26 full driver audit.

These tests only read source text and package configuration.  They do not
load, install, start, stop, or unload any driver.  Runtime behavior (BootGuard
I/O, WFP flow eviction, NDIS pause/restart, minifilter attach and signing)
still requires an isolated snapshot VM and Driver Verifier.
"""
from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "driver"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")


def _code(path: Path) -> str:
    text = re.sub(r"/\*.*?\*/", "", _read(path), flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def _body(code: str, name: str) -> str:
    match = re.search(rf"\b{re.escape(name)}\s*\([^;]*\)\s*\{{", code, re.S)
    assert match, f"{name} definition not found"
    start = match.end() - 1
    depth = 0
    for index in range(start, len(code)):
        if code[index] == "{":
            depth += 1
        elif code[index] == "}":
            depth -= 1
            if depth == 0:
                return code[start:index + 1]
    raise AssertionError(f"unterminated {name}")


def test_kernel_routes_disk_filter_and_control_devices_separately():
    """KB-1: one MajorFunction table is shared; a device-aware top entry is required."""
    driver = _code(DRIVER / "DreamAVKernel" / "Driver.c")
    boot = _code(DRIVER / "DreamAVKernel" / "BootGuard.c")
    header = _read(DRIVER / "DreamAVKernel" / "Driver.h")

    entry = _body(driver, "DriverEntry")
    assert "DriverObject->MajorFunction[majorFunction] = DreamAVDispatch;" in entry
    for legacy in (
        "DriverObject->MajorFunction[IRP_MJ_CREATE] = DreamAVCreateClose;",
        "DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DreamAVDeviceControl;",
    ):
        assert legacy not in entry

    dispatch = _body(driver, "DreamAVDispatch")
    assert "DeviceObject == g_DeviceObject" in dispatch
    for control_call in (
        "DreamAVCreateClose(DeviceObject, Irp)",
        "DreamAVDeviceControl(DeviceObject, Irp)",
        "DreamAVUnsupportedRequest(DeviceObject, Irp)",
    ):
        assert control_call in dispatch
    assert "return DreamAVBootDispatch(DeviceObject, Irp);" in dispatch
    assert "NTSTATUS DreamAVBootDispatch" in header

    assert not re.search(r"\bstatic\s+NTSTATUS\s+DreamAVBootDispatch\b", boot)
    boot_dispatch = _body(boot, "DreamAVBootDispatch")
    assert "IRP_MN_REMOVE_DEVICE" in boot_dispatch
    assert "InterlockedCompareExchangePointer" in boot_dispatch
    assert "IoReleaseRemoveLockAndWait(&extension->RemoveLock, Irp)" in boot_dispatch
    assert "IoDetachDevice(" in boot_dispatch and "IoDeleteDevice(filterDevice)" in boot_dispatch
    # The control path and PnP path must use the same one-owner slot claim.
    assert "InterlockedExchangePointer" in _body(boot, "DreamAVBootDetachAllLocked")


def test_wfp_lease_response_does_not_overwrite_request_before_eviction():
    code = _code(DRIVER / "DreamAVWfp" / "Driver.c")
    body = _body(code, "CreateLease")
    evict_at = body.index("EvictFlowsForLease(request, candidate)")
    assert "response->" not in body[:evict_at], (
        "CONTAIN_LEASE response shares SystemBuffer with request; write it after eviction"
    )
    assert "response->LeaseId = candidate;" in body[evict_at:]
    assert "request->ProcessId > 0xffffffffULL" in body


def test_wfp_association_failure_drops_reference_not_raw_pool():
    body = _body(_code(DRIVER / "DreamAVWfp" / "Driver.c"), "TrackFlow")
    after_associate = body[body.index("FwpsFlowAssociateContext0"):]
    assert "ReleaseFlow(flow);" in after_associate
    assert "ExFreePoolWithTag(flow" not in after_associate


def test_wfp_mapped_remote_eviction_and_port_scan_empty_slot():
    code = _code(DRIVER / "DreamAVWfp" / "Driver.c")
    remote = _body(code, "EvictFlowsForRemote")
    assert "flow->RemoteAddress + 12" not in remote
    assert "flowAddress = flow->RemoteAddress;" in remote
    scan = _body(code, "PortScanGuardEvaluate")
    assert "slot = (empty != NULL) ? empty : oldest;" in scan


def test_api_guard_output_zeroed_and_overlap_safe():
    code = _code(DRIVER / "DreamAVApiGuard" / "Driver.c")
    pop = _body(code, "ApigPopEvents")
    zero_at = pop.index("RtlZeroMemory(Output, sizeof(*Output));")
    assert zero_at < pop.index("Output->Dropped =")
    normalize = _body(code, "ApigNormalizeImagePath")
    assert "Cch >= 4" in normalize
    assert "RtlMoveMemory(Buffer, Buffer + 4," in normalize
    assert "ApigCopyChars(Buffer, Cch, Buffer + 4, length)" not in normalize
    entry = _body(code, "DriverEntry")
    assert "ExAllocatePoolWithTag(\n        NonPagedPoolNx," in entry


def test_arp_fix_has_distinct_version_and_installer_gate():
    inf = _read(DRIVER / "DreamAVArp" / "DreamAVArp.inf")
    abi = _read(DRIVER / "DreamAVArp" / "dreamav_arp_abi.h")
    installer = _read(DRIVER / "install-arp.ps1")
    assert "DriverVer=12/26/2026,1.0.1.0" in inf
    assert 'DreamAVArpPackageId,0x00000000,"DreamAVArp-1.0.1"' in inf
    assert "0x00010001u" in abi
    assert "[switch]$ConfirmIsolatedTestVM" in installer
    assert "if (-not $ConfirmIsolatedTestVM)" in installer
    assert "拒绝安装" in installer
    assert "1.0.1.0" in installer


def test_installing_scripts_have_bom_and_parse_cleanly():
    import subprocess

    for name in ("install-arp.ps1", "install-wfp.ps1"):
        path = DRIVER / name
        assert path.read_bytes().startswith(b"\xef\xbb\xbf"), f"{name} needs a UTF-8 BOM"
    # Windows PowerShell 5.1 is the target interpreter that previously failed.
    parser = (
        "$files = Get-ChildItem -LiteralPath '{}' -Filter '*.ps1'; "
        "$bad = 0; foreach ($f in $files) {{ $t=$null; $e=$null; "
        "[System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$t,[ref]$e) | Out-Null; "
        "if ($e.Count) {{ Write-Output ($f.Name + ':' + $e.Count); $bad++ }} }}; exit $bad"
    ).format(str(DRIVER).replace("'", "''"))
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", parser],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
