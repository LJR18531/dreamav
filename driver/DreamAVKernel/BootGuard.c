/* DreamAV boot-sector / partition-table guard.
 *
 * This module attaches a lightweight WDM filter above each disk FDO
 * (\\Device\\HarddiskN\\DR0) and inspects only IRP_MJ_WRITE and the small set
 * of partition-table / SCSI / ATA pass-through controls that can rewrite the
 * boot area.  Normal disk I/O is passed straight through with no allocation
 * and no buffering.  The authorisation range is the first N bytes of each
 * disk (default 1 MiB, covering MBR, GPT primary header/table and boot
 * sectors).
 *
 * Design notes:
 *   - Clean-room implementation; no third-party driver code is imported.
 *   - Attach/detach only happens on PASSIVE_LEVEL under a push lock.  Each
 *     filter device owns an IO_REMOVE_LOCK so detach waits for in-flight
 *     IRPs before deleting the device.
 *   - The hot path takes one spin lock snapshot and never blocks.
 *   - Trusted PIDs are explicit allow-list entries plus the PID that enabled
 *     the guard; PID 4 (System) is always allowed so Windows boot updates do
 *     not deadlock.  Everything else is observed in monitor mode and denied
 *     in block mode.
 *   - PID values are not process-lifetime identifiers.  Callers that enable
 *     block mode must keep the enabling process alive or use the allow-list
 *     carefully; a recycled PID inherits the trust of the old entry.
 */
#include "Driver.h"
#include <ntdddisk.h>
#include <ntddscsi.h>
#include <stddef.h>

#define DREAMAV_BOOT_REMOVE_LOCK_TAG 'touB'
#define DREAMAV_BOOT_STATUS_VERSION 1u

typedef struct _DREAMAV_BOOT_FILTER_EXTENSION {
    PDEVICE_OBJECT LowerDevice;
    IO_REMOVE_LOCK RemoveLock;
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
        slot->DataLength = (Length > 0xFFFFFFFFu) ? 0xFFFFFFFFu : (ULONG)Length;
        slot->Offset = Offset;
        slot->Length = Length;
        g_BootEventHead = (g_BootEventHead + 1u) % DREAMAV_BOOT_MAX_EVENTS;
        g_BootEventCount++;
    }
    KeReleaseSpinLock(&g_BootStateLock, oldIrql);
}

static BOOLEAN DreamAVBootPidAllowed(_In_ ULONG ProcessId,
                                     _In_ ULONG AllowCount,
                                     _In_ const ULONG *AllowPids,
                                     _In_ ULONG EnablePid)
{
    ULONG i;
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
    case IOCTL_DISK_CREATE_DISK:
    case IOCTL_DISK_DELETE_DRIVE_LAYOUT:
        return TRUE;
    default:
        return FALSE;
    }
}

/* Return TRUE when an ATA command code can write media, alter capacity,
 * change security state, or download firmware.  Unknown commands are treated
 * as write-capable (fail closed in BLOCK mode).  Read-only and
 * non-media commands issued by common SMART/IDENTIFY tools are whitelisted so
 * monitor mode does not flood its event ring and BLOCK mode does not break
 * health-monitoring software. */
static BOOLEAN DreamAVBootAtaCommandWrites(_In_ UCHAR Command)
{
    switch (Command) {
    case 0x00u: /* NOP */
    case 0x03u: /* CFA REQUEST EXTENDED ERROR CODE */
    case 0x08u: /* DEVICE RESET */
    case 0x20u: /* READ SECTOR(S) */
    case 0x24u: /* READ SECTOR(S) EXT */
    case 0x25u: /* READ DMA EXT */
    case 0x26u: /* READ DMA */
    case 0x27u: /* READ NATIVE MAX ADDRESS */
    case 0x28u: /* READ MULTIPLE */
    case 0x29u: /* READ MULTIPLE EXT */
    case 0x2Fu: /* READ LOG EXT */
    case 0x40u: /* READ VERIFY SECTOR(S) */
    case 0x41u: /* READ VERIFY SECTOR(S) EXT */
    case 0x42u: /* READ VERIFY SECTOR(S) EXT (legacy alias) */
    case 0x47u: /* READ LOG DMA EXT */
    case 0x60u: /* READ FPDMA QUEUED */
    case 0x91u: /* INITIALIZE DEVICE PARAMETERS */
    case 0xA1u: /* IDENTIFY PACKET DEVICE */
    case 0xB0u: /* SMART (includes read-only health/log queries) */
    case 0xC4u: /* READ MULTIPLE (legacy) */
    case 0xC8u: /* READ DMA */
    case 0xC9u: /* READ DMA WITHOUT RETRY */
    case 0xE0u: /* STANDBY IMMEDIATE */
    case 0xE1u: /* IDLE IMMEDIATE */
    case 0xE2u: /* STANDBY */
    case 0xE3u: /* IDLE */
    case 0xE4u: /* READ BUFFER */
    case 0xE5u: /* CHECK POWER MODE */
    case 0xE6u: /* SLEEP */
    case 0xE7u: /* FLUSH CACHE */
    case 0xEAu: /* FLUSH CACHE EXT */
    case 0xECu: /* IDENTIFY DEVICE */
    case 0xEEu: /* IDENTIFY DMA */
    case 0xEFu: /* SET FEATURES (device tuning, no media DMA) */
    case 0xF5u: /* SECURITY FREEZE LOCK */
    case 0xF8u: /* READ NATIVE MAX ADDRESS EXT */
        return FALSE;
    default:
        return TRUE;
    }
}

/* Determine whether a SCSI CDB can write, format, erase, download firmware
 * or change device write-protection state.  ATA PASS-THROUGH(12) carries the
 * ATA COMMAND at byte 9 and ATA PASS-THROUGH(16) at byte 14 (SAT/T10). */
static BOOLEAN DreamAVBootScsiCdbWrites(_In_reads_(CdbLength) const UCHAR *Cdb,
                                        _In_ ULONG CdbLength)
{
    if (CdbLength == 0) {
        return FALSE;
    }
    switch (Cdb[0]) {
    case 0x04u: /* FORMAT UNIT */
    case 0x07u: /* REASSIGN BLOCKS */
    case 0x0Au: /* WRITE(6) */
    case 0x10u: /* WRITE FILEMARKS(6) */
    case 0x15u: /* MODE SELECT(6) */
    case 0x19u: /* ERASE(6) */
    case 0x2Au: /* WRITE(10) */
    case 0x2Eu: /* WRITE AND VERIFY(10) */
    case 0x3Bu: /* WRITE BUFFER */
    case 0x3Fu: /* WRITE LONG(10) */
    case 0x41u: /* WRITE SAME(10) */
    case 0x42u: /* UNMAP */
    case 0x48u: /* SANITIZE */
    case 0x55u: /* MODE SELECT(10) */
    case 0x83u: /* WRITE USING TOKEN */
    case 0x89u: /* COMPARE AND WRITE */
    case 0x8Au: /* WRITE(16) */
    case 0x8Du: /* WRITE ATTRIBUTES */
    case 0x8Eu: /* WRITE AND VERIFY(16) */
    case 0x93u: /* WRITE SAME(16) */
    case 0x9Fu: /* WRITE LONG(16) */
    case 0xAAu: /* WRITE(12) */
    case 0xAEu: /* WRITE AND VERIFY(12) */
        return TRUE;
    case 0xA1u: /* ATA PASS-THROUGH(12): COMMAND at byte 9 */
        if (CdbLength < 10u) {
            return TRUE;
        }
        return DreamAVBootAtaCommandWrites(Cdb[9]);
    case 0x85u: /* ATA PASS-THROUGH(16): COMMAND at byte 14 */
        if (CdbLength < 15u) {
            return TRUE;
        }
        return DreamAVBootAtaCommandWrites(Cdb[14]);
    default:
        return FALSE;
    }
}

/* Read a classic 8-bit-CdbLength SCSI pass-through header.  Offsets are
 * supplied with offsetof() because the classic and DIRECT layouts differ. */
static BOOLEAN DreamAVBootReadScsiCdb(_In_reads_bytes_opt_(BufferLength) const UCHAR *Buffer,
                                      _In_ ULONG BufferLength,
                                      _In_ ULONG CdbLengthOffset,
                                      _In_ ULONG CdbOffset,
                                      _In_ ULONG TransferOffset,
                                      _Out_writes_(16) PUCHAR Cdb,
                                      _Out_ PULONG CdbLength,
                                      _Out_ PULONG64 TransferLength)
{
    UCHAR length;
    ULONG transfer = 0;

    RtlZeroMemory(Cdb, 16);
    *CdbLength = 0;
    *TransferLength = 0;
    if (Buffer == NULL ||
        BufferLength < CdbLengthOffset + sizeof(UCHAR) ||
        BufferLength < TransferOffset + sizeof(ULONG)) {
        return FALSE;
    }
    length = Buffer[CdbLengthOffset];
    if (length == 0) {
        return FALSE;
    }
    if (length > 16u) {
        length = 16u;
    }
    if (BufferLength < CdbOffset || BufferLength - CdbOffset < length) {
        return FALSE;
    }
    RtlCopyMemory(Cdb, Buffer + CdbOffset, length);
    RtlCopyMemory(&transfer, Buffer + TransferOffset, sizeof(transfer));
    *CdbLength = length;
    *TransferLength = transfer;
    return TRUE;
}

/* Read a SCSI_PASS_THROUGH[_DIRECT]_EX header (ULONG CdbLength). */
static BOOLEAN DreamAVBootReadScsiCdbEx(_In_reads_bytes_opt_(BufferLength) const UCHAR *Buffer,
                                        _In_ ULONG BufferLength,
                                        _In_ ULONG CdbLengthOffset,
                                        _In_ ULONG CdbOffset,
                                        _In_ ULONG DataOutOffset,
                                        _In_ ULONG DataInOffset,
                                        _Out_writes_(16) PUCHAR Cdb,
                                        _Out_ PULONG CdbLength,
                                        _Out_ PULONG64 TransferLength)
{
    ULONG length;
    ULONG outLength = 0;
    ULONG inLength = 0;

    RtlZeroMemory(Cdb, 16);
    *CdbLength = 0;
    *TransferLength = 0;
    if (Buffer == NULL ||
        BufferLength < CdbLengthOffset + sizeof(ULONG) ||
        BufferLength < DataOutOffset + sizeof(ULONG) ||
        BufferLength < DataInOffset + sizeof(ULONG)) {
        return FALSE;
    }
    RtlCopyMemory(&length, Buffer + CdbLengthOffset, sizeof(length));
    if (length == 0) {
        return FALSE;
    }
    if (length > 16u) {
        length = 16u;
    }
    if (BufferLength < CdbOffset || BufferLength - CdbOffset < length) {
        return FALSE;
    }
    RtlCopyMemory(Cdb, Buffer + CdbOffset, length);
    RtlCopyMemory(&outLength, Buffer + DataOutOffset, sizeof(outLength));
    RtlCopyMemory(&inLength, Buffer + DataInOffset, sizeof(inLength));
    *CdbLength = length;
    *TransferLength = (ULONG64)outLength + (ULONG64)inLength;
    return TRUE;
}

static BOOLEAN DreamAVBootAtaPassThroughWrites(
    _In_reads_bytes_opt_(BufferLength) const UCHAR *Buffer,
    _In_ ULONG BufferLength,
    _In_ BOOLEAN IsDirect,
    _Out_ PULONG64 TransferLength)
{
    ULONG commandOffset;
    ULONG transferOffset;
    ULONG transfer = 0;
    UCHAR command;

    *TransferLength = 0;
    if (IsDirect) {
        commandOffset = (ULONG)offsetof(ATA_PASS_THROUGH_DIRECT, CurrentTaskFile) + 6u;
        transferOffset = (ULONG)offsetof(ATA_PASS_THROUGH_DIRECT, DataTransferLength);
    } else {
        commandOffset = (ULONG)offsetof(ATA_PASS_THROUGH_EX, CurrentTaskFile) + 6u;
        transferOffset = (ULONG)offsetof(ATA_PASS_THROUGH_EX, DataTransferLength);
    }
    if (Buffer == NULL || BufferLength <= commandOffset ||
        BufferLength < transferOffset + sizeof(ULONG)) {
        return FALSE;
    }
    command = Buffer[commandOffset];
    if (!DreamAVBootAtaCommandWrites(command)) {
        return FALSE;
    }
    RtlCopyMemory(&transfer, Buffer + transferOffset, sizeof(transfer));
    *TransferLength = transfer;
    return TRUE;
}

static BOOLEAN DreamAVBootPassThroughWrites(
    _In_ ULONG Code,
    _In_reads_bytes_opt_(BufferLength) const UCHAR *Buffer,
    _In_ ULONG BufferLength,
    _Out_ PULONG64 TransferLength)
{
    UCHAR cdb[16];
    ULONG cdbLength = 0;
    ULONG64 transfer = 0;
    BOOLEAN ok;

    *TransferLength = 0;
    switch (Code) {
    case IOCTL_SCSI_PASS_THROUGH:
        ok = DreamAVBootReadScsiCdb(Buffer, BufferLength,
                                    (ULONG)offsetof(SCSI_PASS_THROUGH, CdbLength),
                                    (ULONG)offsetof(SCSI_PASS_THROUGH, Cdb),
                                    (ULONG)offsetof(SCSI_PASS_THROUGH, DataTransferLength),
                                    cdb, &cdbLength, &transfer);
        break;
    case IOCTL_SCSI_PASS_THROUGH_DIRECT:
        ok = DreamAVBootReadScsiCdb(Buffer, BufferLength,
                                    (ULONG)offsetof(SCSI_PASS_THROUGH_DIRECT, CdbLength),
                                    (ULONG)offsetof(SCSI_PASS_THROUGH_DIRECT, Cdb),
                                    (ULONG)offsetof(SCSI_PASS_THROUGH_DIRECT, DataTransferLength),
                                    cdb, &cdbLength, &transfer);
        break;
    case IOCTL_SCSI_PASS_THROUGH_EX:
    case IOCTL_SCSI_PASS_THROUGH_DIRECT_EX:
        ok = DreamAVBootReadScsiCdbEx(Buffer, BufferLength,
                                      (ULONG)offsetof(SCSI_PASS_THROUGH_EX, CdbLength),
                                      (ULONG)offsetof(SCSI_PASS_THROUGH_EX, Cdb),
                                      (ULONG)offsetof(SCSI_PASS_THROUGH_EX, DataOutTransferLength),
                                      (ULONG)offsetof(SCSI_PASS_THROUGH_EX, DataInTransferLength),
                                      cdb, &cdbLength, &transfer);
        break;
    case IOCTL_ATA_PASS_THROUGH:
        return DreamAVBootAtaPassThroughWrites(Buffer, BufferLength, FALSE,
                                               TransferLength);
    case IOCTL_ATA_PASS_THROUGH_DIRECT:
        return DreamAVBootAtaPassThroughWrites(Buffer, BufferLength, TRUE,
                                               TransferLength);
    case IOCTL_MPIO_PASS_THROUGH_PATH:
        ok = DreamAVBootReadScsiCdb(Buffer, BufferLength,
                                    (ULONG)offsetof(SCSI_PASS_THROUGH, CdbLength),
                                    (ULONG)offsetof(SCSI_PASS_THROUGH, Cdb),
                                    (ULONG)offsetof(SCSI_PASS_THROUGH, DataTransferLength),
                                    cdb, &cdbLength, &transfer);
        break;
    case IOCTL_MPIO_PASS_THROUGH_PATH_DIRECT:
        ok = DreamAVBootReadScsiCdb(Buffer, BufferLength,
                                    (ULONG)offsetof(SCSI_PASS_THROUGH_DIRECT, CdbLength),
                                    (ULONG)offsetof(SCSI_PASS_THROUGH_DIRECT, Cdb),
                                    (ULONG)offsetof(SCSI_PASS_THROUGH_DIRECT, DataTransferLength),
                                    cdb, &cdbLength, &transfer);
        break;
    case IOCTL_MPIO_PASS_THROUGH_PATH_EX:
    case IOCTL_MPIO_PASS_THROUGH_PATH_DIRECT_EX: {
        ULONG offset = 0;
        if (Buffer == NULL || BufferLength < sizeof(MPIO_PASS_THROUGH_PATH_EX)) {
            return FALSE;
        }
        RtlCopyMemory(&offset, Buffer, sizeof(offset));
        if (offset < sizeof(MPIO_PASS_THROUGH_PATH_EX) || offset > BufferLength) {
            return FALSE;
        }
        ok = DreamAVBootReadScsiCdbEx(Buffer + offset, BufferLength - offset,
                                      (ULONG)offsetof(SCSI_PASS_THROUGH_EX, CdbLength),
                                      (ULONG)offsetof(SCSI_PASS_THROUGH_EX, Cdb),
                                      (ULONG)offsetof(SCSI_PASS_THROUGH_EX, DataOutTransferLength),
                                      (ULONG)offsetof(SCSI_PASS_THROUGH_EX, DataInTransferLength),
                                      cdb, &cdbLength, &transfer);
        break;
    }
    default:
        return FALSE;
    }
    if (!ok || !DreamAVBootScsiCdbWrites(cdb, cdbLength)) {
        return FALSE;
    }
    *TransferLength = transfer;
    return TRUE;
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

    if (length == 0) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(extension->LowerDevice, Irp);
    }
    DreamAVBootSnapshotPolicy(&mode, &protectedBytes, &allowCount, allowPids,
                              &enablePid);
    if (mode == DREAMAV_BOOT_MODE_OFF) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(extension->LowerDevice, Irp);
    }

    if (offset == FILE_USE_FILE_POINTER_POSITION) {
        overlap = TRUE;
    } else if (offset < 0) {
        /* Any other negative offset is FILE_WRITE_TO_END_OF_FILE or malformed;
         * append-style writes can reach the protected area, so never treat
         * them as harmless. */
        overlap = TRUE;
    } else {
        ULONG64 start = (ULONG64)offset;
        ULONG64 end = start + (ULONG64)length;
        overlap = (end < start) || (start < (ULONG64)protectedBytes);
    }
    if (!overlap) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(extension->LowerDevice, Irp);
    }

    allowed = DreamAVBootPidAllowed(processId, allowCount, allowPids, enablePid);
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

    DreamAVBootSnapshotPolicy(&mode, &protectedBytes, &allowCount, allowPids,
                              &enablePid);
    UNREFERENCED_PARAMETER(protectedBytes);
    if (mode == DREAMAV_BOOT_MODE_OFF) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(extension->LowerDevice, Irp);
    }

    if (DreamAVBootIsPartitionControl(code)) {
        operation = DREAMAV_BOOT_OP_PARTITION_TABLE;
    } else if (DreamAVBootPassThroughWrites(
                   code, (const UCHAR *)Irp->AssociatedIrp.SystemBuffer,
                   inputLength, &transferLength)) {
        operation = DREAMAV_BOOT_OP_SCSI_PASSTHROUGH;
    }
    if (operation == 0) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(extension->LowerDevice, Irp);
    }

    allowed = DreamAVBootPidAllowed(processId, allowCount, allowPids, enablePid);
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

/* Top-level dispatch (Driver.c) routes every non-control device created by
 * this driver here.  The control device and the disk filter devices share one
 * DRIVER_OBJECT, so installing DreamAVDeviceControl directly in MajorFunction[]
 * made every disk IRP fail with STATUS_INVALID_DEVICE_REQUEST.  Keep all disk
 * filtering behind this separate entry point. */
NTSTATUS DreamAVBootDispatch(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_OBJECT filterDevice = DeviceObject;
    PDREAMAV_BOOT_FILTER_EXTENSION extension =
        (PDREAMAV_BOOT_FILTER_EXTENSION)filterDevice->DeviceExtension;
    NTSTATUS status;

    status = IoAcquireRemoveLock(&extension->RemoveLock, Irp);
    if (!NT_SUCCESS(status)) {
        Irp->IoStatus.Status = STATUS_DEVICE_NOT_CONNECTED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_DEVICE_NOT_CONNECTED;
    }

    /* A disk that is removed or disabled by PnP must also remove this filter.
     * Claim the slot exactly once with an interlocked exchange: the control
     * path (DreamAVBootDetachAllLocked) uses the same claim, so only one side
     * performs IoReleaseRemoveLockAndWait/detach/delete.  Do not take
     * g_BootLifecycleLock here: the control path holds it while waiting for
     * this dispatch's remove-lock acquisition, which would deadlock. */
    if (stack->MajorFunction == IRP_MJ_PNP &&
        stack->MinorFunction == IRP_MN_REMOVE_DEVICE) {
        PDEVICE_OBJECT lowerDevice = extension->LowerDevice;
        PDEVICE_OBJECT claimed = NULL;

        if (lowerDevice == NULL) {
            IoReleaseRemoveLock(&extension->RemoveLock, Irp);
            Irp->IoStatus.Status = STATUS_DEVICE_NOT_CONNECTED;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_DEVICE_NOT_CONNECTED;
        }
        if (extension->DiskIndex < DREAMAV_BOOT_MAX_DISKS) {
            claimed = (PDEVICE_OBJECT)InterlockedCompareExchangePointer(
                (PVOID volatile *)&g_BootFilters[extension->DiskIndex],
                NULL, filterDevice);
        }
        if (claimed == filterDevice) {
            KIRQL oldIrql;
            KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
            if (g_BootAttachedDisks > 0) {
                g_BootAttachedDisks -= 1;
            }
            KeReleaseSpinLock(&g_BootStateLock, oldIrql);

            /* Releases this dispatch's acquisition and waits for every other
             * in-flight IRP.  PnP remove IRPs arrive at PASSIVE_LEVEL. */
            IoReleaseRemoveLockAndWait(&extension->RemoveLock, Irp);
            if (extension->LowerDevice != NULL) {
                IoDetachDevice(extension->LowerDevice);
                extension->LowerDevice = NULL;
            }
            IoDeleteDevice(filterDevice);
        } else {
            /* The control path already owns teardown and is waiting for this
             * remove-lock acquisition.  Only use the saved lower pointer. */
            IoReleaseRemoveLock(&extension->RemoveLock, Irp);
        }
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(lowerDevice, Irp);
    }

    switch (stack->MajorFunction) {
    case IRP_MJ_WRITE:
        status = DreamAVBootGuardWrite(Irp, filterDevice, stack);
        break;
    case IRP_MJ_DEVICE_CONTROL:
        status = DreamAVBootGuardDeviceControl(Irp, filterDevice, stack);
        break;
    default:
        IoSkipCurrentIrpStackLocation(Irp);
        status = IoCallDriver(extension->LowerDevice, Irp);
        break;
    }
    IoReleaseRemoveLock(&extension->RemoveLock, Irp);
    return status;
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
    filterDevice->AlignmentRequirement = targetDevice->AlignmentRequirement;
    filterDevice->SectorSize = targetDevice->SectorSize;
    filterDevice->StackSize = targetDevice->StackSize + 1u;
    extension = (PDREAMAV_BOOT_FILTER_EXTENSION)filterDevice->DeviceExtension;
    RtlZeroMemory(extension, sizeof(*extension));
    extension->DiskIndex = DiskIndex;
    IoInitializeRemoveLock(&extension->RemoveLock,
                            DREAMAV_BOOT_REMOVE_LOCK_TAG, 0, 0);

    lowerDevice = IoAttachDeviceToDeviceStack(filterDevice, targetDevice);
    if (lowerDevice == NULL) {
        IoDeleteDevice(filterDevice);
        ObDereferenceObject(fileObject);
        return STATUS_DEVICE_NOT_CONNECTED;
    }
    extension->LowerDevice = lowerDevice;
    filterDevice->Flags &= ~DO_DEVICE_INITIALIZING;
    g_BootFilters[DiskIndex] = filterDevice;
    {
        KIRQL oldIrql;
        KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
        g_BootAttachedDisks += 1;
        KeReleaseSpinLock(&g_BootStateLock, oldIrql);
    }
    ObDereferenceObject(fileObject);
    return STATUS_SUCCESS;
}

static VOID DreamAVBootDetachAllLocked(VOID)
{
    ULONG i;
    KIRQL oldIrql;
    for (i = 0; i < DREAMAV_BOOT_MAX_DISKS; i++) {
        PDEVICE_OBJECT filterDevice = (PDEVICE_OBJECT)InterlockedExchangePointer(
            (PVOID volatile *)&g_BootFilters[i], NULL);
        if (filterDevice != NULL) {
            PDREAMAV_BOOT_FILTER_EXTENSION extension =
                (PDREAMAV_BOOT_FILTER_EXTENSION)filterDevice->DeviceExtension;
            /* Mark removal pending with one acquisition so ordinary dispatch
             * calls fail fast, then wait for every in-flight IRP to release. */
            (VOID)IoAcquireRemoveLock(&extension->RemoveLock, filterDevice);
            IoReleaseRemoveLockAndWait(&extension->RemoveLock, filterDevice);
            if (extension->LowerDevice != NULL) {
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
    Status->Version = DREAMAV_BOOT_STATUS_VERSION;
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
    g_BootProtectedBytes = DREAMAV_BOOT_DEFAULT_PROTECTED_BYTES;
    RtlZeroMemory(g_BootAllowPids, sizeof(g_BootAllowPids));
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
    KIRQL oldIrql;

    if (Input == NULL || Status == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;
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
        g_BootProtectedBytes = DREAMAV_BOOT_DEFAULT_PROTECTED_BYTES;
        RtlZeroMemory(g_BootAllowPids, sizeof(g_BootAllowPids));
        g_BootAllowCount = 0;
        g_BootEnablePid = 0;
        g_BootLastError = 0;
        KeReleaseSpinLock(&g_BootStateLock, oldIrql);
    } else {
        for (i = 0; i < DREAMAV_BOOT_MAX_DISKS; i++) {
            if (g_BootFilters[i] == NULL) {
                status = DreamAVBootAttachDisk(i);
                if (!NT_SUCCESS(status) && firstError == STATUS_SUCCESS &&
                           status != STATUS_OBJECT_NAME_NOT_FOUND &&
                           status != STATUS_OBJECT_PATH_NOT_FOUND) {
                    firstError = status;
                }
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
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_BootLifecycleLock);
    DreamAVBootDetachAllLocked();
    KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
    g_BootMode = DREAMAV_BOOT_MODE_OFF;
    g_BootProtectedBytes = DREAMAV_BOOT_DEFAULT_PROTECTED_BYTES;
    RtlZeroMemory(g_BootAllowPids, sizeof(g_BootAllowPids));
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
