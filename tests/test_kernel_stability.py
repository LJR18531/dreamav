"""Offline regression checks for DreamAVKernel. Never open a device or load a driver."""

import os
import re
from pathlib import Path

from tests._driver_c import run_harness

KERNEL = Path(__file__).resolve().parents[1] / "driver" / "DreamAVKernel"


def _function(filename: str, name: str) -> str:
    source = (KERNEL / filename).read_text(encoding="utf-8")
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.DOTALL)
    match = re.search(rf"\b{name}\([^;{{]*\)\s*\{{(.*?)^\}}", source, re.MULTILINE | re.DOTALL)
    assert match, f"missing definition: {name}"
    return " ".join(match[1].split())


def _in_order(body: str, *steps: str) -> None:
    offset = 0
    for step in steps:
        offset = body.index(step, offset) + len(step)


def test_storage_dispatch_and_completion_in_user_mode(tmp_path):
    boot = (KERNEL / "BootGuard.c").read_text(encoding="utf-8")
    driver = (KERNEL / "Driver.c").read_text(encoding="utf-8")

    def part(source, first, stop):
        start = source.index(first)
        return source[start:source.index(stop, start)]

    (tmp_path / "boot_extension.inc").write_text(part(
        boot, "#define DREAMAV_BOOT_FILTER_SIGNATURE", "static PDRIVER_OBJECT g_BootDriverObject;"),
        encoding="utf-8")
    sections = [part(boot, "static BOOLEAN DreamAVBootPidAllowed(", "static BOOLEAN DreamAVBootIsPartitionControl("),
                part(boot, "static BOOLEAN DreamAVBootReadScsiCdb(", "static BOOLEAN DreamAVBootAtaPassThroughWrites("),
                part(boot, "static BOOLEAN DreamAVBootBlockWrite(", "static BOOLEAN DreamAVBootBlockControl("),
                part(boot, "DRIVER_ADD_DEVICE DreamAVBootAddDevice;", "static VOID DreamAVBootFillStatus("),
                part(driver, "static VOID DreamAVCompleteIrp(", "/* Destructive / control-plane")]
    (tmp_path / "boot_dispatch.inc").write_text("\n".join(sections), encoding="utf-8")
    (tmp_path / "boot_table.inc").write_text(part(
        driver, "/* Route every storage major", "DriverObject->DriverUnload ="), encoding="utf-8")
    run_harness(tmp_path, "boot_io_offline.c")


def test_guard_health_requires_control_lock_but_not_an_unload_hook():
    from dreamav.guard.core import Guard

    state = dict(active=True, process_id=os.getpid(), self_protected=True,
                 control_locked=True, unload_locked=False)
    assert Guard._kernel_self_state_ok(state)
    assert not Guard._kernel_self_state_ok(dict(state, control_locked=False))
    assert not Guard._kernel_self_state_ok(dict(state, process_id=os.getpid() + 1))


def test_boot_guard_rejects_active_modes_before_storage_attachment():
    setter = _function("BootGuard.c", "DreamAVBootGuardSet")
    _in_order(setter, "mode = Input->Mode;",
              "if (mode != DREAMAV_BOOT_MODE_OFF) { return STATUS_NOT_SUPPORTED; }",
              "DreamAVBootDisablePolicy(FALSE);", "DreamAVBootFillStatus(Status);")
    source = (KERNEL / "BootGuard.c").read_text(encoding="utf-8")
    assert "IoGetDeviceObjectPointer" not in source and "Harddisk" not in source
    assert "IoAttachDeviceToDeviceStack(" not in source
    assert source.count("IoAttachDeviceToDeviceStackSafe(") == 1
    assert source.count("IoReleaseRemoveLockAndWait(") == 1
    assert "IoSetCompletionRoutineEx" not in source and "PAGED_CODE" not in source
    assert "IoAttachDeviceToDeviceStackSafe(" in _function("BootGuard.c", "DreamAVBootCreateFilter")
    assert "DreamAVBootCreateFilter(" in _function("BootGuard.c", "DreamAVBootAddDevice")
    for name in ("DreamAVBootGuardSet", "DreamAVBootGuardClear", "DreamAVBootGuardShutdown"):
        body = _function("BootGuard.c", name)
        assert not any(term in body for term in ("Attach", "Detach", "IoDeleteDevice", "AddDevice"))
    driver = (KERNEL / "Driver.c").read_text(encoding="utf-8")
    assert "->AddDevice" not in driver and "DreamAVBootAddDevice" not in driver
    inf = (KERNEL / "DreamAVKernel.inf").read_text(encoding="utf-8").lower()
    assert not any(field in inf for field in ("upperfilters", "lowerfilters", "addfilter"))


def test_boot_guard_status_is_explicitly_unavailable_initially_and_after_disable():
    for name in ("DreamAVBootGuardInitialize", "DreamAVBootDisablePolicy"):
        _in_order(_function("BootGuard.c", name), "g_BootMode = DREAMAV_BOOT_MODE_OFF;",
                  "g_BootLastError = (ULONG)STATUS_NOT_SUPPORTED;")
    status = _function("BootGuard.c", "DreamAVBootFillStatus")
    assert "Status->LastError = g_BootLastError;" in status
    assert "Status->Active = (g_BootMode != DREAMAV_BOOT_MODE_OFF &&" in status
    assert "DreamAVBootDisablePolicy(TRUE);" in _function("BootGuard.c", "DreamAVBootGuardClear")


def test_unload_callback_is_stable_and_private_process_experiment_is_not_built():
    driver = (KERNEL / "Driver.c").read_text(encoding="utf-8")
    assert driver.count("->DriverUnload =") == 1
    assert "->DriverUnload" not in (KERNEL / "SelfProtection.c").read_text(encoding="utf-8")
    project = (KERNEL / "DreamAVKernel.vcxproj").read_text(encoding="utf-8")
    assert 'ClCompile Include="Ppl.c"' not in project
    assert 'ClCompile Include="PplUnavailable.c"' in project
    stub = _function("PplUnavailable.c", "DreamAVPplUnavailable")
    _in_order(stub, "RtlZeroMemory(Output,", "STATUS_NOT_SUPPORTED", "DREAMAV_PPL_REASON_UNSUPPORTED")


def test_protection_build_has_no_destructive_file_handler():
    project = (KERNEL / "DreamAVKernel.vcxproj").read_text(encoding="utf-8")
    assert 'ClCompile Include="Shred.c"' not in project
    control = _function("Driver.c", "DreamAVDeviceControl")
    assert "DreamAVShredFile(" not in control
    assert "case DREAMAV_IOCTL_SHRED_FILE: status = STATUS_NOT_SUPPORTED; break;" in control


def test_counted_paths_copy_into_the_final_entry_without_large_stack_buffers():
    for name in ("DreamAVAddKey", "DreamAVAddProcessRule", "DreamAVAddAllowProcess"):
        body = _function("Driver.c", name)
        assert "WCHAR buffer[" not in body and "WCHAR valueBuffer[" not in body
        _in_order(body, "DreamAVTrimmedPathChars(", "DreamAVAllocatePathEntry(")
    copy = _function("Driver.c", "DreamAVAllocatePathEntry")
    _in_order(copy, "Chars >= DREAMAV_MAX_PATH_CHARS", "RtlZeroMemory(entry,",
              "RtlCopyMemory(entry->Buffer, Path->Buffer, Chars * sizeof(WCHAR))")


def test_publish_control_device_last_and_use_common_rollback():
    entry = _function("Driver.c", "DriverEntry")
    _in_order(entry, "DreamAVQueueInitialize(", "IoCreateDeviceSecure(",
              "DreamAVRegistryInitialize(", "DreamAVProcessInitialize(",
              "DreamAVObjectInitialize(", "DreamAVImageAuditInitialize(",
              "DreamAVThreadAuditInitialize(", "IoCreateSymbolicLink(",
              "g_SymbolicLinkCreated = TRUE;", "~DO_DEVICE_INITIALIZING;",
              "return STATUS_SUCCESS;", "Fail: DreamAVUnload(DriverObject); return status;")
    for call in ("IoCreateDeviceSecure", "DreamAVRegistryInitialize", "DreamAVProcessInitialize",
                 "DreamAVObjectInitialize", "IoCreateSymbolicLink"):
        assert re.search(rf"status = {call}\([^;]*; if \(!NT_SUCCESS\(status\)\) \{{ [^}}]*goto Fail;", entry)


def test_unload_stops_producers_before_tearing_down_shared_state():
    unload = _function("Driver.c", "DreamAVUnload")
    _in_order(unload, "if (g_SymbolicLinkCreated) { IoDeleteSymbolicLink(",
              "g_SymbolicLinkCreated = FALSE;", "DreamAVThreadAuditShutdown();",
              "DreamAVImageAuditShutdown();", "DreamAVObjectShutdown();",
              "DreamAVProcessShutdown();", "DreamAVRegistryShutdown();",
              "DreamAVProcessQueueClear();", "DreamAVKernelSelfProtectionShutdown();",
              "DreamAVClearDriverHashes();", "DreamAVQueueDrain();",
              "if (g_DeviceObject != NULL) { IoDeleteDevice(g_DeviceObject);")


def test_callbacks_avoid_pageable_input_under_spin_lock_and_oversized_stack_frames():
    for name, copy in (("DreamAVQueueEvent", "DreamAVCopyUnicode"),
                       ("DreamAVProcessQueuePush", "DreamAVCopyFixedUnicode"),
                       ("DreamAVImageNotify", "DreamAVCopyUnicode")):
        callback = _function("Queue.c", name)
        assert callback.index("NonPagedPoolNx") < callback.rindex(copy) < callback.index("KeAcquireSpinLock(")
    check = _function("Driver.c", "DreamAVShouldBlockDriverImage")
    assert "WCHAR buffer[" not in check
    assert "buffer = ImagePath->Buffer;" in check
    hash_file = _function("Driver.c", "DreamAVHashFile")
    _in_order(hash_file, "KeGetCurrentIrql() != PASSIVE_LEVEL", "KeAreAllApcsDisabled()",
              "return FALSE;", "ZwCreateFile(", "ZwReadFile(")


def test_event_pop_reuses_system_buffer_and_drain_releases_spin_lock_before_walk():
    ioctl = _function("Driver.c", "DreamAVDeviceControl")
    _in_order(ioctl, "KeGetCurrentIrql() != PASSIVE_LEVEL", "return STATUS_INVALID_DEVICE_STATE;",
              "switch (code)", "case DREAMAV_IOCTL_GET_EVENT:",
              "outputLength < sizeof(DREAMAV_EVENT)", "DreamAVQueuePop((PDREAMAV_EVENT)output)")
    drain = _function("Queue.c", "DreamAVQueueDrainInternal")
    _in_order(drain, "KeAcquireSpinLock(", "if (!IsListEmpty(&g_EventList))",
              "removed = g_EventList;", "removed.Flink->Blink = &removed;",
              "removed.Blink->Flink = &removed;", "InitializeListHead(&g_EventList);",
              "g_EventCount = 0;", "KeReleaseSpinLock(", "while (!IsListEmpty(&removed))",
              "ExFreePoolWithTag(")
    assert "while (" not in drain.split("KeReleaseSpinLock(")[0]
