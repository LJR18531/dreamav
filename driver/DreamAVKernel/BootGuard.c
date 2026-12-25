/* DreamAV boot-sector / partition-table guard.
 *
 * This module attaches a lightweight WDM filter above each disk FDO
 * (\\Device\\HarddiskN\\DR0) and inspects only IRP_MJ_WRITE and the small set
 * of partition-table / SCSI pass-through controls that can rewrite the boot
 * area.  Normal disk I/O is passed straight through with no allocation and no
 * buffering.  The authorisation range is the first N bytes of each disk
 * (default 1 MiB, covering MBR, GPT primary header/table and boot sectors).
 *
 * Design notes:
 *   - Clean-room implementation; no third-party driver code is imported.
 *   - Attach/detach only happens on PASSIVE_LEVEL under a push lock.
 *   - The hot path takes one spin lock snapshot and never blocks.
 *   - Trusted PIDs are explicit allow-list entries plus the PID that enabled
 *     the guard; PID 4 (System) is always allowed so Windows boot updates do
 *     not deadlock.  Everything else is observed in monitor mode and denied
 *     in block mode.
 */
#include "Driver.h"
#include <ntdddisk.h>
#include <ntddscsi.h>
#include <stddef.h>

typedef struct _DREAMAV_BOOT_FILTER_EXTENSION {
    PDEVICE_OBJECT LowerDevice;
    ULONG DiskIndex;
    ULONG Reserved;
} DREAMAV_BOOT_FILTER_EXTENSION, *PDREAMAV_BOOT_FILTER_EXTENSION;

static PDRIVER_OBJECT g_BootDriverObject;
static EX_PUSH_LOCK g_BootLifecycleLock;
static KSPIN_LOCK g_BootStateLock;
static ULONG g_BootMode;
static ULONG g_BootProtectedBytes;
static ULONG g_BootAllowCount;
static ULONG g_BootAllowPids[DREAMAV_BOOT_MAX_ALLOW_PIDS];
static ULONG g_BootAttachedDisks;
static ULONG g_BootLastError;
static ULONG g_BootObserved;
static ULONG g_BootBlocked;
static ULONG g_BootDropped;
static ULONG g_BootEventHead;
static ULONG g_BootEventCount;
static ULONG g_BootEnablePid;
static DREAMAV_BOOT_EVENT g_BootEvents[DREAMAV_BOOT_MAX_EVENTS];
static PDEVICE_OBJECT g_BootFilters[DREAMAV_BOOT_MAX_DISKS];
static BOOLEAN g_BootInitialized;

static VOID DreamAVBootSnapshotPolicy(_Out_ PULONG Mode,
                                      _Out_ PULONG ProtectedBytes,
                                      _Out_ PULONG AllowCount,
                                      _Out_ PULONG AllowPids,
                                      _Out_ PULONG EnablePid)
{
    KIRQL oldIrql;
    ULONG i;
    KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
    *Mode = g_BootMode;
    *ProtectedBytes = g_BootProtectedBytes;
    *AllowCount = g_BootAllowCount;
    for (i = 0; i < DREAMAV_BOOT_MAX_ALLOW_PIDS; i++) {
        AllowPids[i] = g_BootAllowPids[i];
    }
    *EnablePid = g_BootEnablePid;
    KeReleaseSpinLock(&g_BootStateLock, oldIrql);
}

static VOID DreamAVBootRecordEvent(_In_ ULONG DiskIndex, _In_ ULONG Operation,
                                   _In_ ULONG ProcessId, _In_ BOOLEAN Blocked,
                                   _In_ ULONG64 Offset, _In_ ULONG64 Length)
{
    KIRQL oldIrql;
    PDREAMAV_BOOT_EVENT slot;
    LARGE_INTEGER now;

    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
    g_BootObserved++;
    if (Blocked) {
        g_BootBlocked++;
    }
    if (g_BootEventCount >= DREAMAV_BOOT_MAX_EVENTS) {
        g_BootDropped++;
    } else {
        slot = &g_BootEvents[g_BootEventHead];
        RtlZeroMemory(slot, sizeof(*slot));
        slot->Time = now;
        slot->DiskIndex = DiskIndex;
        slot->Operation = Operation;
        slot->ProcessId = ProcessId;
        slot->Blocked = Blocked ? 1u : 0u;
        slot->Offset = Offset;
        slot->Length = Length;
        g_BootEventHead = (g_BootEventHead + 1u) % DREAMAV_BOOT_MAX_EVENTS;
        g_BootEventCount++;
    }
    KeReleaseSpinLock(&g_BootStateLock, oldIrql);
}

static BOOLEAN DreamAVBootPidAllowed(_In_ ULONG ProcessId, _In_ ULONG Mode,
                                     _In_ ULONG AllowCount,
                                     _In_ const ULONG *AllowPids,
                                     _In_ ULONG EnablePid)
{
    ULONG i;
    UNREFERENCED_PARAMETER(Mode);
    if (ProcessId <= 4u) {
        return TRUE;
    }
    if (ProcessId == EnablePid) {
        return TRUE;
    }
    for (i = 0; i < AllowCount && i < DREAMAV_BOOT_MAX_ALLOW_PIDS; i++) {
        if (AllowPids[i] == ProcessId) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN DreamAVBootIsPartitionControl(_In_ ULONG Code)
{
    switch (Code) {
    case IOCTL_DISK_SET_DRIVE_LAYOUT:
    case IOCTL_DISK_SET_DRIVE_LAYOUT_EX:
    case IOCTL_DISK_SET_PARTITION_INFO:
    case IOCTL_DISK_SET_PARTITION_INFO_EX:
        return TRUE;
    default:
        return FALSE;
    }
}

/* Return TRUE when a SCSI pass-through CDB can write or format media.  The
 * input is METHOD_BUFFERED, so SystemBuffer is a kernel-valid copy.  A short or
 * malformed buffer is left to the port driver; we only flag write opcodes we
 * can read safely. */
static BOOLEAN DreamAVBootScsiCdbWrites(_In_reads_bytes_opt_(BufferLength) const UCHAR *Buffer,
                                        _In_ ULONG BufferLength,
                                        _Out_ PULONG64 TransferLength)
{
    UCHAR cdb[16];
    UCHAR cdbLength;
    const UCHAR *cdbSource;
    ULONG copyLength;

    *TransferLength = 0;
    if (Buffer == NULL || BufferLength < offsetof(SCSI_PASS_THROUGH, Cdb) + 1u) {
        return FALSE;
    }
    cdbLength = Buffer[offsetof(SCSI_PASS_THROUGH, CdbLength)];
    if (cdbLength == 0) {
        return FALSE;
    }
    if (cdbLength > sizeof(cdb)) {
        cdbLength = (UCHAR)sizeof(cdb);
    }
    if (BufferLength < offsetof(SCSI_PASS_THROUGH, Cdb) + cdbLength) {
        return FALSE;
    }
    cdbSource = Buffer + offsetof(SCSI_PASS_THROUGH, Cdb);
    copyLength = cdbLength;
    RtlCopyMemory(cdb, cdbSource, copyLength);
    RtlCopyMemory(TransferLength, Buffer + offsetof(SCSI_PASS_THROUGH, DataTransferLength),
                  sizeof(ULONG));
    switch (cdb[0]) {
    case 0x04u: /* FORMAT UNIT */
    case 0x0Au: /* WRITE(6) */
    case 0x2Au: /* WRITE(10) */
    case 0x2Eu: /* WRITE AND VERIFY(10) */
    case 0x30u: /* WRITE(16) */
    case 0x41u: /* WRITE SAME(10) */
    case 0x42u: /* UNMAP */
    case 0x48u: /* SANITIZE */
    case 0x85u: /* ATA PASS-THROUGH(16) */
    case 0x8Au: /* WRITE(16) */
    case 0x8Eu: /* WRITE AND VERIFY(16) */
    case 0x93u: /* WRITE SAME(16) */
    case 0xA1u: /* ATA PASS-THROUGH(12) */
    case 0xAAu: /* WRITE(12) */
    case 0xAEu: /* WRITE AND VERIFY(12) */
        return TRUE;
    default:
        return FALSE;
    }
}

static NTSTATUS DreamAVBootGuardWrite(_In_ PIRP Irp,
                                      _In_ PDEVICE_OBJECT FilterDevice,
                                      _In_ PIO_STACK_LOCATION Stack)
{
    PDREAMAV_BOOT_FILTER_EXTENSION extension =
        (PDREAMAV_BOOT_FILTER_EXTENSION)FilterDevice->DeviceExtension;
    ULONG mode = 0, protectedBytes = 0, allowCount = 0, enablePid = 0;
    ULONG allowPids[DREAMAV_BOOT_MAX_ALLOW_PIDS];
    ULONG processId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    LONGLONG offset = Stack->Parameters.Write.ByteOffset.QuadPart;
    ULONG length = Stack->Parameters.Write.Length;
    BOOLEAN overlap = FALSE;
    BOOLEAN allowed;
    BOOLEAN blocked;
    ULONG64 end;

    if (length == 0) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(extension->LowerDevice, Irp);
    }
    DreamAVBootSnapshotPolicy(&mode, &protectedBytes, &allowCount, allowPids, &enablePid);
    if (mode == DREAMAV_BOOT_MODE_OFF || extension == NULL || extension->LowerDevice == NULL) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(extension->LowerDevice, Irp);
    }

    if (offset == FILE_USE_FILE_POINTER_POSITION) {
        overlap = TRUE;
    } else if (offset >= 0) {
        end = (ULONG64)offset + (ULONG64)length;
        if (end < (ULONG64)offset) {
            overlap = TRUE;
        } else {
            overlap = ((ULONG64)offset < (ULONG64)protectedBytes);
        }
    }
    if (!overlap) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(extension->LowerDevice, Irp);
    }

    allowed = DreamAVBootPidAllowed(processId, mode, allowCount, allowPids, enablePid);
    blocked = (mode == DREAMAV_BOOT_MODE_BLOCK && !allowed);
    DreamAVBootRecordEvent(extension->DiskIndex, DREAMAV_BOOT_OP_RAW_WRITE,
                           processId, blocked,
                           offset > 0 ? (ULONG64)offset : 0, (ULONG64)length);
    if (blocked) {
        Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_ACCESS_DENIED;
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(extension->LowerDevice, Irp);
}

static NTSTATUS DreamAVBootGuardDeviceControl(_In_ PIRP Irp,
                                              _In_ PDEVICE_OBJECT FilterDevice,
                                              _In_ PIO_STACK_LOCATION Stack)
{
    PDREAMAV_BOOT_FILTER_EXTENSION extension =
        (PDREAMAV_BOOT_FILTER_EXTENSION)FilterDevice->DeviceExtension;
    ULONG code = Stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inputLength = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG mode = 0, protectedBytes = 0, allowCount = 0, enablePid = 0;
    ULONG allowPids[DREAMAV_BOOT_MAX_ALLOW_PIDS];
    ULONG processId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    ULONG operation = 0;
    ULONG64 transferLength = 0;
    BOOLEAN allowed;
    BOOLEAN blocked;

    if (extension == NULL || extension->LowerDevice == NULL) {
        Irp->IoStatus.Status = STATUS_DEVICE_NOT_CONNECTED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_DEVICE_NOT_CONNECTED;
    }
    DreamAVBootSnapshotPolicy(&mode, &protectedBytes, &allowCount, allowPids, &enablePid);
    UNREFERENCED_PARAMETER(protectedBytes);
    if (mode == DREAMAV_BOOT_MODE_OFF) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(extension->LowerDevice, Irp);
    }

    if (DreamAVBootIsPartitionControl(code)) {
        operation = DREAMAV_BOOT_OP_PARTITION_TABLE;
    } else if (code == IOCTL_SCSI_PASS_THROUGH || code == IOCTL_SCSI_PASS_THROUGH_DIRECT) {
        if (DreamAVBootScsiCdbWrites((const UCHAR *)Irp->AssociatedIrp.SystemBuffer,
                                     inputLength, &transferLength)) {
            operation = DREAMAV_BOOT_OP_SCSI_PASSTHROUGH;
        }
    }
    if (operation == 0) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(extension->LowerDevice, Irp);
    }

    allowed = DreamAVBootPidAllowed(processId, mode, allowCount, allowPids, enablePid);
    blocked = (mode == DREAMAV_BOOT_MODE_BLOCK && !allowed);
    DreamAVBootRecordEvent(extension->DiskIndex, operation, processId, blocked, 0,
                           transferLength);
    if (blocked) {
        Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_ACCESS_DENIED;
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(extension->LowerDevice, Irp);
}

static NTSTATUS DreamAVBootDispatch(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_OBJECT filterDevice = stack->DeviceObject;
    PDREAMAV_BOOT_FILTER_EXTENSION extension =
        (PDREAMAV_BOOT_FILTER_EXTENSION)filterDevice->DeviceExtension;

    UNREFERENCED_PARAMETER(DeviceObject);
    if (extension == NULL || extension->LowerDevice == NULL) {
        Irp->IoStatus.Status = STATUS_DEVICE_NOT_CONNECTED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_DEVICE_NOT_CONNECTED;
    }
    switch (stack->MajorFunction) {
    case IRP_MJ_WRITE:
        return DreamAVBootGuardWrite(Irp, filterDevice, stack);
    case IRP_MJ_DEVICE_CONTROL:
        return DreamAVBootGuardDeviceControl(Irp, filterDevice, stack);
    default:
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(extension->LowerDevice, Irp);
    }
}

static NTSTATUS DreamAVBootAttachDisk(_In_ ULONG DiskIndex)
{
    WCHAR nameBuffer[64];
    UNICODE_STRING deviceName;
    PFILE_OBJECT fileObject = NULL;
    PDEVICE_OBJECT targetDevice = NULL;
    PDEVICE_OBJECT filterDevice = NULL;
    PDEVICE_OBJECT lowerDevice;
    PDREAMAV_BOOT_FILTER_EXTENSION extension;
    NTSTATUS status;

    status = RtlStringCchPrintfW(nameBuffer, RTL_NUMBER_OF(nameBuffer),
                                 L"\\Device\\Harddisk%u\\DR0", DiskIndex);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    RtlInitUnicodeString(&deviceName, nameBuffer);
    status = IoGetDeviceObjectPointer(&deviceName, FILE_READ_ATTRIBUTES,
                                      &fileObject, &targetDevice);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = IoCreateDevice(g_BootDriverObject,
                            sizeof(DREAMAV_BOOT_FILTER_EXTENSION), NULL,
                            targetDevice->DeviceType, 0, FALSE, &filterDevice);
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(fileObject);
        return status;
    }
    filterDevice->Flags |= targetDevice->Flags &
        (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE | DO_POWER_INRUSH);
    filterDevice->Characteristics = targetDevice->Characteristics;
    lowerDevice = IoAttachDeviceToDeviceStack(filterDevice, targetDevice);
    if (lowerDevice == NULL) {
        IoDeleteDevice(filterDevice);
        ObDereferenceObject(fileObject);
        return STATUS_DEVICE_NOT_CONNECTED;
    }
    extension = (PDREAMAV_BOOT_FILTER_EXTENSION)filterDevice->DeviceExtension;
    RtlZeroMemory(extension, sizeof(*extension));
    extension->LowerDevice = lowerDevice;
    extension->DiskIndex = DiskIndex;
    filterDevice->StackSize = targetDevice->StackSize + 1u;
    filterDevice->Flags &= ~DO_DEVICE_INITIALIZING;
    g_BootFilters[DiskIndex] = filterDevice;
    ObDereferenceObject(fileObject);
    return STATUS_SUCCESS;
}

static VOID DreamAVBootDetachAllLocked(VOID)
{
    ULONG i;
    KIRQL oldIrql;
    for (i = 0; i < DREAMAV_BOOT_MAX_DISKS; i++) {
        PDEVICE_OBJECT filterDevice = g_BootFilters[i];
        if (filterDevice != NULL) {
            PDREAMAV_BOOT_FILTER_EXTENSION extension =
                (PDREAMAV_BOOT_FILTER_EXTENSION)filterDevice->DeviceExtension;
            g_BootFilters[i] = NULL;
            if (extension != NULL && extension->LowerDevice != NULL) {
                IoDetachDevice(extension->LowerDevice);
                extension->LowerDevice = NULL;
            }
            IoDeleteDevice(filterDevice);
        }
    }
    KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
    g_BootAttachedDisks = 0;
    KeReleaseSpinLock(&g_BootStateLock, oldIrql);
}

static VOID DreamAVBootFillStatus(_Out_ PDREAMAV_BOOT_GUARD_STATUS Status)
{
    KIRQL oldIrql;
    ULONG i;
    RtlZeroMemory(Status, sizeof(*Status));
    KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
    Status->Version = 1u;
    Status->Mode = g_BootMode;
    Status->Active = (g_BootMode != DREAMAV_BOOT_MODE_OFF && g_BootAttachedDisks > 0) ? 1u : 0u;
    Status->ProtectedBytes = g_BootProtectedBytes;
    Status->AttachedDisks = g_BootAttachedDisks;
    Status->MaxDisks = DREAMAV_BOOT_MAX_DISKS;
    Status->AllowCount = g_BootAllowCount;
    Status->QueuedEvents = g_BootEventCount;
    Status->DroppedEvents = g_BootDropped;
    Status->Observed = g_BootObserved;
    Status->Blocked = g_BootBlocked;
    Status->LastError = g_BootLastError;
    Status->EnablePid = g_BootEnablePid;
    for (i = 0; i < DREAMAV_BOOT_MAX_ALLOW_PIDS; i++) {
        Status->AllowPids[i] = g_BootAllowPids[i];
    }
    KeReleaseSpinLock(&g_BootStateLock, oldIrql);
}

VOID DreamAVBootGuardInitialize(_In_ PDRIVER_OBJECT DriverObject)
{
    g_BootDriverObject = DriverObject;
    ExInitializePushLock(&g_BootLifecycleLock);
    KeInitializeSpinLock(&g_BootStateLock);
    RtlZeroMemory(g_BootAllowPids, sizeof(g_BootAllowPids));
    RtlZeroMemory(g_BootEvents, sizeof(g_BootEvents));
    RtlZeroMemory(g_BootFilters, sizeof(g_BootFilters));
    g_BootMode = DREAMAV_BOOT_MODE_OFF;
    g_BootProtectedBytes = DREAMAV_BOOT_DEFAULT_PROTECTED_BYTES;
    g_BootAllowCount = 0;
    g_BootAttachedDisks = 0;
    g_BootLastError = 0;
    g_BootObserved = 0;
    g_BootBlocked = 0;
    g_BootDropped = 0;
    g_BootEventHead = 0;
    g_BootEventCount = 0;
    g_BootEnablePid = 0;
    g_BootInitialized = TRUE;
}

VOID DreamAVBootGuardShutdown(VOID)
{
    KIRQL oldIrql;
    if (!g_BootInitialized) {
        return;
    }
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_BootLifecycleLock);
    DreamAVBootDetachAllLocked();
    KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
    g_BootMode = DREAMAV_BOOT_MODE_OFF;
    g_BootAllowCount = 0;
    g_BootEnablePid = 0;
    KeReleaseSpinLock(&g_BootStateLock, oldIrql);
    ExReleasePushLockExclusive(&g_BootLifecycleLock);
    KeLeaveCriticalRegion();
    g_BootInitialized = FALSE;
}

NTSTATUS DreamAVBootGuardSet(_In_ const DREAMAV_BOOT_GUARD_INPUT *Input,
                             _Out_ PDREAMAV_BOOT_GUARD_STATUS Status)
{
    ULONG mode;
    ULONG protectedBytes;
    ULONG allowCount;
    ULONG allowPids[DREAMAV_BOOT_MAX_ALLOW_PIDS];
    ULONG i, unique = 0;
    ULONG callerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    NTSTATUS status = STATUS_SUCCESS;
    NTSTATUS firstError = STATUS_SUCCESS;
    ULONG attached = 0;
    KIRQL oldIrql;

    if (Input == NULL || Status == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    mode = Input->Mode;
    if (mode > DREAMAV_BOOT_MODE_BLOCK || Input->Flags != 0 ||
        Input->AllowCount > DREAMAV_BOOT_MAX_ALLOW_PIDS) {
        return STATUS_INVALID_PARAMETER;
    }
    protectedBytes = Input->ProtectedBytes;
    if (protectedBytes == 0) {
        protectedBytes = DREAMAV_BOOT_DEFAULT_PROTECTED_BYTES;
    }
    if (protectedBytes < DREAMAV_BOOT_MIN_PROTECTED_BYTES ||
        protectedBytes > DREAMAV_BOOT_MAX_PROTECTED_BYTES) {
        return STATUS_INVALID_PARAMETER;
    }
    protectedBytes = (protectedBytes + 511u) & ~511u;
    if (protectedBytes > DREAMAV_BOOT_MAX_PROTECTED_BYTES) {
        protectedBytes = DREAMAV_BOOT_MAX_PROTECTED_BYTES;
    }
    RtlZeroMemory(allowPids, sizeof(allowPids));
    for (i = 0; i < Input->AllowCount; i++) {
        ULONG pid = Input->AllowPids[i];
        ULONG j;
        BOOLEAN seen = FALSE;
        if (pid == 0 || pid == 0xFFFFFFFFu) {
            return STATUS_INVALID_PARAMETER;
        }
        for (j = 0; j < unique; j++) {
            if (allowPids[j] == pid) {
                seen = TRUE;
                break;
            }
        }
        if (!seen) {
            allowPids[unique++] = pid;
        }
    }
    if (mode != DREAMAV_BOOT_MODE_OFF && callerPid > 4u) {
        BOOLEAN seen = FALSE;
        for (i = 0; i < unique; i++) {
            if (allowPids[i] == callerPid) {
                seen = TRUE;
                break;
            }
        }
        if (!seen && unique < DREAMAV_BOOT_MAX_ALLOW_PIDS) {
            allowPids[unique++] = callerPid;
        }
    }
    allowCount = unique;

    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_BootLifecycleLock);
    if (mode == DREAMAV_BOOT_MODE_OFF) {
        DreamAVBootDetachAllLocked();
        KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
        g_BootMode = DREAMAV_BOOT_MODE_OFF;
        g_BootAllowCount = 0;
        g_BootEnablePid = 0;
        g_BootLastError = 0;
        KeReleaseSpinLock(&g_BootStateLock, oldIrql);
    } else {
        for (i = 0; i < DREAMAV_BOOT_MAX_DISKS; i++) {
            if (g_BootFilters[i] == NULL) {
                status = DreamAVBootAttachDisk(i);
                if (NT_SUCCESS(status)) {
                    attached++;
                } else if (firstError == STATUS_SUCCESS &&
                           status != STATUS_OBJECT_NAME_NOT_FOUND &&
                           status != STATUS_OBJECT_PATH_NOT_FOUND) {
                    firstError = status;
                }
            } else {
                attached++;
            }
        }
        KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
        g_BootMode = mode;
        g_BootProtectedBytes = protectedBytes;
        g_BootAllowCount = allowCount;
        for (i = 0; i < DREAMAV_BOOT_MAX_ALLOW_PIDS; i++) {
            g_BootAllowPids[i] = allowPids[i];
        }
        g_BootEnablePid = callerPid;
        g_BootAttachedDisks = attached;
        g_BootLastError = (ULONG)(firstError < 0 ? firstError : 0);
        KeReleaseSpinLock(&g_BootStateLock, oldIrql);
    }
    ExReleasePushLockExclusive(&g_BootLifecycleLock);
    KeLeaveCriticalRegion();

    DreamAVBootFillStatus(Status);
    /* Keep the IOCTL successful when at least one disk was attached; the
     * status structure carries LastError/AttachedDisks for diagnostics. */
    if (mode != DREAMAV_BOOT_MODE_OFF && Status->AttachedDisks == 0) {
        return firstError != STATUS_SUCCESS ? firstError : STATUS_DEVICE_NOT_CONNECTED;
    }
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVBootGuardGet(_Out_ PDREAMAV_BOOT_GUARD_STATUS Status)
{
    if (Status == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    DreamAVBootFillStatus(Status);
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVBootGuardClear(VOID)
{
    KIRQL oldIrql;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_BootLifecycleLock);
    DreamAVBootDetachAllLocked();
    KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
    g_BootMode = DREAMAV_BOOT_MODE_OFF;
    g_BootAllowCount = 0;
    g_BootEnablePid = 0;
    g_BootLastError = 0;
    g_BootEventHead = 0;
    g_BootEventCount = 0;
    g_BootDropped = 0;
    g_BootObserved = 0;
    g_BootBlocked = 0;
    KeReleaseSpinLock(&g_BootStateLock, oldIrql);
    ExReleasePushLockExclusive(&g_BootLifecycleLock);
    KeLeaveCriticalRegion();
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVBootGuardPopEvent(_Out_ PDREAMAV_BOOT_EVENT Event,
                                  _Out_ PULONG Remaining)
{
    KIRQL oldIrql;
    ULONG index;
    if (Event == NULL || Remaining == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
    if (g_BootEventCount == 0) {
        *Remaining = 0;
        KeReleaseSpinLock(&g_BootStateLock, oldIrql);
        return STATUS_NO_MORE_ENTRIES;
    }
    index = (g_BootEventHead + DREAMAV_BOOT_MAX_EVENTS - g_BootEventCount) %
            DREAMAV_BOOT_MAX_EVENTS;
    *Event = g_BootEvents[index];
    g_BootEventCount--;
    *Remaining = g_BootEventCount;
    KeReleaseSpinLock(&g_BootStateLock, oldIrql);
    return STATUS_SUCCESS;
}

VOID DreamAVBootGuardClearEvents(VOID)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
    g_BootEventHead = 0;
    g_BootEventCount = 0;
    g_BootDropped = 0;
    KeReleaseSpinLock(&g_BootStateLock, oldIrql);
}