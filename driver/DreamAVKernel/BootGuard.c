/* DreamAV boot-sector / partition-table guard.
 *
 * Safety hold: the control service does NOT register AddDevice or a disk
 * class filter. The PnP path below is exercised with a synthetic lower stack.
 * It must not be activated on a live machine on the strength of those tests.
 * Policy changes never attach to, detach from, or delete storage objects.
 *
 * All dispatch and completion code is resident. Only selected PnP requests
 * wait. Paging, power and kernel I/O bypass the user-request policy. That
 * policy is limited to a prefix and selected controls; a PID is not a
 * process lifetime identity. Neither monitoring nor blocking is exposed.
 */
#include "Driver.h"
#include <ntdddisk.h>
#include <ntddscsi.h>
#include <stddef.h>

#define DREAMAV_BOOT_REMOVE_LOCK_TAG 'touB'
#define DREAMAV_BOOT_STATUS_VERSION 1u
#define DREAMAV_BOOT_FILTER_SIGNATURE 0x44424631u

typedef enum _DREAMAV_BOOT_STATE {
    BootNotStarted, BootStarted, BootRemovePending, BootStopped,
    BootSurpriseRemoved, BootRemoving
} DREAMAV_BOOT_STATE;

typedef struct _DREAMAV_BOOT_FILTER_EXTENSION {
    ULONG Signature;
    ULONG DiskIndex;
    PDEVICE_OBJECT Self;
    PDEVICE_OBJECT LowerDevice;
    PDEVICE_OBJECT PhysicalDevice;
    IO_REMOVE_LOCK RemoveLock;
    volatile LONG State;
    LONG BeforeQueryRemove;
    KEVENT PnpGate;
    LONG PagingCount;
    LONG HibernationCount;
    LONG DumpCount;
} DREAMAV_BOOT_FILTER_EXTENSION, *PDREAMAV_BOOT_FILTER_EXTENSION;

static PDRIVER_OBJECT g_BootDriverObject;
static KSPIN_LOCK g_BootStateLock;
static ULONG g_BootMode;
static ULONG g_BootProtectedBytes;
static ULONG g_BootAllowCount;
static ULONG g_BootAllowPids[DREAMAV_BOOT_MAX_ALLOW_PIDS];
static volatile LONG g_BootAttachedDisks;
static ULONG g_BootLastError;
static ULONG g_BootObserved;
static ULONG g_BootBlocked;
static ULONG g_BootDropped;
static ULONG g_BootEventHead;
static ULONG g_BootEventCount;
static ULONG g_BootEnablePid;
static DREAMAV_BOOT_EVENT g_BootEvents[DREAMAV_BOOT_MAX_EVENTS];
static BOOLEAN g_BootInitialized;

static VOID DreamAVBootSnapshotPolicy(_Out_ PULONG Mode,
                                      _Out_ PULONG ProtectedBytes,
                                      _Out_ PULONG AllowCount,
                                      _Out_writes_(DREAMAV_BOOT_MAX_ALLOW_PIDS) PULONG AllowPids,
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
    if (ProcessId == 0 || ProcessId == MAXULONG) {
        return FALSE;
    }
    if (ProcessId == 4u) {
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
        CdbLengthOffset >= BufferLength ||
        TransferOffset > BufferLength || BufferLength - TransferOffset < sizeof(ULONG)) {
        return FALSE;
    }
    length = Buffer[CdbLengthOffset];
    if (length == 0 || length > 16u ||
        BufferLength < CdbOffset || BufferLength - CdbOffset < length) {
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
        CdbLengthOffset > BufferLength || BufferLength - CdbLengthOffset < sizeof(ULONG) ||
        DataOutOffset > BufferLength || BufferLength - DataOutOffset < sizeof(ULONG) ||
        DataInOffset > BufferLength || BufferLength - DataInOffset < sizeof(ULONG)) {
        return FALSE;
    }
    RtlCopyMemory(&length, Buffer + CdbLengthOffset, sizeof(length));
    /* Validate the entire declared span before copying the inspected prefix. */
    if (length == 0 || BufferLength < CdbOffset || BufferLength - CdbOffset < length) {
        return FALSE;
    }
    if (length > 16u) {
        length = 16u;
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

/* Policy helpers never take ownership of an IRP. All local completions and
 * all calls down the stack are centralized in DreamAVBootDispatch. */
static BOOLEAN DreamAVBootBlockWrite(_In_ ULONG DiskIndex, _In_ PIRP Irp,
                                     _In_ PIO_STACK_LOCATION Stack)
{
    ULONG mode = 0, protectedBytes = 0, allowCount = 0, enablePid = 0;
    ULONG allowPids[DREAMAV_BOOT_MAX_ALLOW_PIDS];
    ULONG processId;
    LONGLONG offset = Stack->Parameters.Write.ByteOffset.QuadPart;
    ULONG length = Stack->Parameters.Write.Length;
    BOOLEAN overlap = FALSE;
    BOOLEAN allowed;
    BOOLEAN blocked;

    if (length == 0) {
        return FALSE;
    }
    DreamAVBootSnapshotPolicy(&mode, &protectedBytes, &allowCount, allowPids,
                              &enablePid);
    if (mode == DREAMAV_BOOT_MODE_OFF) {
        return FALSE;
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
        return FALSE;
    }

    processId = IoGetRequestorProcessId(Irp);
    allowed = DreamAVBootPidAllowed(processId, allowCount, allowPids, enablePid);
    blocked = (mode == DREAMAV_BOOT_MODE_BLOCK && !allowed);
    DreamAVBootRecordEvent(DiskIndex, DREAMAV_BOOT_OP_RAW_WRITE,
                           processId, blocked,
                           offset > 0 ? (ULONG64)offset : 0, (ULONG64)length);
    return blocked;
}

static BOOLEAN DreamAVBootBlockControl(_In_ ULONG DiskIndex, _In_ PIRP Irp,
                                        _In_ PIO_STACK_LOCATION Stack)
{
    ULONG code = Stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inputLength = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG mode = 0, protectedBytes = 0, allowCount = 0, enablePid = 0;
    ULONG allowPids[DREAMAV_BOOT_MAX_ALLOW_PIDS];
    ULONG processId;
    ULONG operation = 0;
    ULONG64 transferLength = 0;
    BOOLEAN allowed;
    BOOLEAN blocked;

    DreamAVBootSnapshotPolicy(&mode, &protectedBytes, &allowCount, allowPids,
                              &enablePid);
    UNREFERENCED_PARAMETER(protectedBytes);
    if (mode == DREAMAV_BOOT_MODE_OFF) {
        return FALSE;
    }

    if (DreamAVBootIsPartitionControl(code)) {
        operation = DREAMAV_BOOT_OP_PARTITION_TABLE;
    } else if (DreamAVBootPassThroughWrites(
                   code, (const UCHAR *)Irp->AssociatedIrp.SystemBuffer,
                   inputLength, &transferLength)) {
        operation = DREAMAV_BOOT_OP_SCSI_PASSTHROUGH;
    }
    if (operation == 0) {
        return FALSE;
    }

    processId = IoGetRequestorProcessId(Irp);
    allowed = DreamAVBootPidAllowed(processId, allowCount, allowPids, enablePid);
    blocked = (mode == DREAMAV_BOOT_MODE_BLOCK && !allowed);
    DreamAVBootRecordEvent(DiskIndex, operation, processId, blocked, 0, transferLength);
    return blocked;
}

/* Deliberately not assigned to DriverExtension->AddDevice. The control-service
 * INF does not bind disks. This entry point is for PnP lifecycle validation,
 * not a way to enumerate or attach to devices from an IOCTL. */
DRIVER_ADD_DEVICE DreamAVBootAddDevice;

/* On failure the caller owns nothing. On success it receives an attached,
 * still-initializing object to publish to PnP. */
_Success_(return >= 0)
static NTSTATUS DreamAVBootCreateFilter(_In_ PDRIVER_OBJECT DriverObject,
                                      _In_ PDEVICE_OBJECT PhysicalDeviceObject,
                                      _Outptr_ PDEVICE_OBJECT *FilterDevice)
{
    PDEVICE_OBJECT device = NULL;
    PDEVICE_OBJECT lower;
    PDREAMAV_BOOT_FILTER_EXTENSION extension;
    NTSTATUS status;

    *FilterDevice = NULL;
    status = IoCreateDevice(DriverObject, sizeof(DREAMAV_BOOT_FILTER_EXTENSION),
                            NULL, FILE_DEVICE_DISK, 0, FALSE, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    extension = (PDREAMAV_BOOT_FILTER_EXTENSION)device->DeviceExtension;
    RtlZeroMemory(extension, sizeof(*extension));
    extension->Signature = DREAMAV_BOOT_FILTER_SIGNATURE;
    extension->DiskIndex = MAXULONG; /* Unknown, never guess from enumeration order. */
    extension->Self = device; /* Ownership ends only on final PnP removal. */
    extension->PhysicalDevice = PhysicalDeviceObject;
    extension->State = BootNotStarted;
    KeInitializeEvent(&extension->PnpGate, SynchronizationEvent, TRUE);
    IoInitializeRemoveLock(&extension->RemoveLock, DREAMAV_BOOT_REMOVE_LOCK_TAG, 0, 0);
    status = IoAttachDeviceToDeviceStackSafe(device, PhysicalDeviceObject, &extension->LowerDevice);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(device);
        return status;
    }
    lower = extension->LowerDevice;
    device->Flags |= lower->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO);
    if ((lower->Flags & (DO_POWER_PAGABLE | DO_POWER_INRUSH)) == DO_POWER_PAGABLE &&
        !(device->Flags & DO_POWER_INRUSH)) {
        device->Flags |= DO_POWER_PAGABLE;
    } else {
        device->Flags &= ~DO_POWER_PAGABLE;
    }
    device->Characteristics = lower->Characteristics;
    device->AlignmentRequirement = lower->AlignmentRequirement;
    *FilterDevice = device;
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS DreamAVBootAddDevice(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT PhysicalDeviceObject)
{
    PDEVICE_OBJECT device;
    NTSTATUS status = DreamAVBootCreateFilter(DriverObject, PhysicalDeviceObject, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    InterlockedIncrement(&g_BootAttachedDisks);
    device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

static BOOLEAN DreamAVBootSpecialPath(_In_ PDREAMAV_BOOT_FILTER_EXTENSION Extension)
{
    return Extension->PagingCount != 0 || Extension->HibernationCount != 0 ||
           Extension->DumpCount != 0;
}

/* Only the synchronous, PASSIVE_LEVEL PnP cases below call this. TRUE means
 * that the lower stack completed, not that the operation succeeded. */
static NTSTATUS DreamAVBootPnpSync(_In_ PDEVICE_OBJECT Lower, _Inout_ PIRP Irp)
{
    if (!IoForwardIrpSynchronously(Lower, Irp)) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    return Irp->IoStatus.Status;
}

static PLONG DreamAVBootUsageCount(_In_ PDREAMAV_BOOT_FILTER_EXTENSION Extension,
                                   _In_ DEVICE_USAGE_NOTIFICATION_TYPE Type)
{
    switch (Type) {
    case DeviceUsageTypePaging: return &Extension->PagingCount;
    case DeviceUsageTypeHibernation: return &Extension->HibernationCount;
    case DeviceUsageTypeDumpFile: return &Extension->DumpCount;
    default: return NULL;
    }
}

/* Serialized per device. Never hold a spin lock or a policy lock over a
 * lower call. No allocation, logging or waits from actual paging I/O. */
static NTSTATUS DreamAVBootUsage(_In_ PDEVICE_OBJECT DeviceObject,
                                 _In_ PDREAMAV_BOOT_FILTER_EXTENSION Extension,
                                 _Inout_ PIRP Irp, _Inout_ PLONG Count, _In_ BOOLEAN InPath)
{
    NTSTATUS status;
    BOOLEAN last;
    ULONG original = DeviceObject->Flags & DO_POWER_PAGABLE;

    if (InPath && Extension->State != BootStarted) {
        return STATUS_DEVICE_NOT_READY;
    }
    if ((InPath && *Count == MAXLONG) || (!InPath && *Count <= 0)) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    last = !InPath && *Count == 1 &&
        (Extension->PagingCount == 0 || Count == &Extension->PagingCount) &&
        (Extension->HibernationCount == 0 || Count == &Extension->HibernationCount) &&
        (Extension->DumpCount == 0 || Count == &Extension->DumpCount);
    if (last && !(DeviceObject->Flags & DO_POWER_INRUSH)) {
        DeviceObject->Flags |= DO_POWER_PAGABLE;
    }
    Irp->IoStatus.Status = STATUS_SUCCESS;
    status = DreamAVBootPnpSync(Extension->LowerDevice, Irp);
    if (!NT_SUCCESS(status)) {
        if (original != 0) {
            DeviceObject->Flags |= DO_POWER_PAGABLE;
        } else {
            DeviceObject->Flags &= ~DO_POWER_PAGABLE;
        }
        return status;
    }
    IoAdjustPagingPathCount(Count, InPath);
    if (DreamAVBootSpecialPath(Extension) ||
        (Extension->LowerDevice->Flags & (DO_POWER_PAGABLE | DO_POWER_INRUSH)) != DO_POWER_PAGABLE ||
        (DeviceObject->Flags & DO_POWER_INRUSH)) {
        DeviceObject->Flags &= ~DO_POWER_PAGABLE;
    }
    return status;
}

static IO_COMPLETION_ROUTINE DreamAVBootForwardComplete;

_Use_decl_annotations_
static NTSTATUS DreamAVBootForwardComplete(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    if (Irp->PendingReturned) {
        IoMarkIrpPending(Irp);
    }
    /* Do not change the lower driver's status or byte count, including partial
     * transfers and cancellations. Context is inside the nonpaged extension. */
    NT_ASSERT(Context != NULL); /* Always &extension->RemoveLock at registration. */
    if (Context != NULL) {
        IoReleaseRemoveLock((PIO_REMOVE_LOCK)Context, Irp);
    }
    return STATUS_CONTINUE_COMPLETION;
}

static NTSTATUS DreamAVBootForward(_In_ PDREAMAV_BOOT_FILTER_EXTENSION Extension,
                                   _Inout_ PIRP Irp)
{
    /* Only PnP-owned devices can reach this path. Their remove lock drains
     * before detach/delete. Use the existing stack slot, not a fallible Ex
     * allocation: in particular, never veto SET_POWER on memory pressure. */
    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, DreamAVBootForwardComplete, &Extension->RemoveLock,
                           TRUE, TRUE, TRUE);
    return IoCallDriver(Extension->LowerDevice, Irp);
}

static NTSTATUS DreamAVBootPnp(_In_ PDEVICE_OBJECT DeviceObject,
                               _In_ PDREAMAV_BOOT_FILTER_EXTENSION Extension,
                               _Inout_ PIRP Irp, _In_ PIO_STACK_LOCATION Stack)
{
    PDEVICE_OBJECT lower = Extension->LowerDevice;
    UCHAR minor = Stack->MinorFunction;
    PLONG count = NULL;
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN invalidate = FALSE;
    BOOLEAN wasSpecial;
    LONG state;

    switch (minor) {
    case IRP_MN_START_DEVICE:
    case IRP_MN_QUERY_REMOVE_DEVICE:
    case IRP_MN_CANCEL_REMOVE_DEVICE:
    case IRP_MN_QUERY_STOP_DEVICE:
    case IRP_MN_STOP_DEVICE:
    case IRP_MN_CANCEL_STOP_DEVICE:
    case IRP_MN_QUERY_PNP_DEVICE_STATE:
    case IRP_MN_SURPRISE_REMOVAL:
    case IRP_MN_REMOVE_DEVICE:
        break;
    case IRP_MN_DEVICE_USAGE_NOTIFICATION:
        count = DreamAVBootUsageCount(Extension, Stack->Parameters.UsageNotification.Type);
        if (count != NULL) {
            break;
        }
        /* Other usage types are not special-file counters. */
        return DreamAVBootForward(Extension, Irp);
    default:
        return DreamAVBootForward(Extension, Irp);
    }
    NT_ASSERT(KeGetCurrentIrql() == PASSIVE_LEVEL);
    KeWaitForSingleObject(&Extension->PnpGate, Executive, KernelMode, FALSE, NULL);
    state = Extension->State;
    wasSpecial = DreamAVBootSpecialPath(Extension);
    if (state == BootRemoving) {
        status = STATUS_DELETE_PENDING;
    } else if (minor == IRP_MN_REMOVE_DEVICE) {
        PVOID tag = Irp;
        InterlockedExchange(&Extension->State, BootRemoving);
        KeSetEvent(&Extension->PnpGate, IO_NO_INCREMENT, FALSE);
        /* Forward first: outstanding WAIT_WAKE may only finish on removal.
         * The IRP may be freed inline; keep its address only as the lock tag. */
        Irp->IoStatus.Status = STATUS_SUCCESS;
        IoSkipCurrentIrpStackLocation(Irp);
        status = IoCallDriver(lower, Irp);
        IoReleaseRemoveLockAndWait(&Extension->RemoveLock, tag);
        IoDetachDevice(lower);
        InterlockedDecrement(&g_BootAttachedDisks);
        IoDeleteDevice(Extension->Self);
        return status;
    } else if (minor == IRP_MN_SURPRISE_REMOVAL || minor == IRP_MN_STOP_DEVICE ||
               minor == IRP_MN_CANCEL_STOP_DEVICE) {
        if (minor == IRP_MN_SURPRISE_REMOVAL) {
            InterlockedExchange(&Extension->State, BootSurpriseRemoved);
        } else if (minor == IRP_MN_STOP_DEVICE && state != BootSurpriseRemoved) {
            InterlockedExchange(&Extension->State, BootStopped);
        }
        KeSetEvent(&Extension->PnpGate, IO_NO_INCREMENT, FALSE);
        Irp->IoStatus.Status = STATUS_SUCCESS;
        return DreamAVBootForward(Extension, Irp);
    } else if (minor == IRP_MN_DEVICE_USAGE_NOTIFICATION && count != NULL) {
        status = DreamAVBootUsage(DeviceObject, Extension, Irp, count,
                                 Stack->Parameters.UsageNotification.InPath);
        invalidate = NT_SUCCESS(status) && wasSpecial != DreamAVBootSpecialPath(Extension);
    } else if (minor == IRP_MN_QUERY_PNP_DEVICE_STATE) {
        if (wasSpecial) {
            Irp->IoStatus.Information |= PNP_DEVICE_NOT_DISABLEABLE;
            Irp->IoStatus.Status = STATUS_SUCCESS;
        }
        KeSetEvent(&Extension->PnpGate, IO_NO_INCREMENT, FALSE);
        return DreamAVBootForward(Extension, Irp);
    } else if (minor == IRP_MN_QUERY_STOP_DEVICE) {
        /* No restart queue: never promise to hold disk I/O across a stop. */
        status = STATUS_DEVICE_BUSY;
    } else if (minor == IRP_MN_CANCEL_REMOVE_DEVICE) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        status = DreamAVBootPnpSync(lower, Irp);
        if (NT_SUCCESS(status) && state == BootRemovePending) {
            InterlockedExchange(&Extension->State, Extension->BeforeQueryRemove);
        }
    } else if (state == BootSurpriseRemoved) {
        status = STATUS_DELETE_PENDING;
    } else if (minor == IRP_MN_QUERY_REMOVE_DEVICE) {
        if (wasSpecial || state == BootRemovePending) {
            status = STATUS_DEVICE_BUSY;
        } else {
            Extension->BeforeQueryRemove = state;
            InterlockedExchange(&Extension->State, BootRemovePending);
            Irp->IoStatus.Status = STATUS_SUCCESS;
            status = DreamAVBootPnpSync(lower, Irp);
            if (!NT_SUCCESS(status)) {
                InterlockedExchange(&Extension->State, state);
            }
        }
    } else if (minor == IRP_MN_START_DEVICE && state != BootRemovePending) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        status = DreamAVBootPnpSync(lower, Irp);
        if (NT_SUCCESS(status)) {
            DeviceObject->Characteristics = lower->Characteristics;
            DeviceObject->AlignmentRequirement = lower->AlignmentRequirement;
            if ((lower->Flags & (DO_POWER_PAGABLE | DO_POWER_INRUSH)) != DO_POWER_PAGABLE ||
                (DeviceObject->Flags & DO_POWER_INRUSH) || wasSpecial) {
                DeviceObject->Flags &= ~DO_POWER_PAGABLE;
            }
            InterlockedExchange(&Extension->State, BootStarted);
        }
    } else {
        status = STATUS_INVALID_DEVICE_STATE;
    }
    KeSetEvent(&Extension->PnpGate, IO_NO_INCREMENT, FALSE);
    if (invalidate) {
        IoInvalidateDeviceState(Extension->PhysicalDevice);
    }
    Irp->IoStatus.Status = status;
    IoReleaseRemoveLock(&Extension->RemoveLock, Irp);
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

NTSTATUS DreamAVBootDispatch(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp)
{
    PDREAMAV_BOOT_FILTER_EXTENSION extension;
    PDEVICE_OBJECT lower;
    PIO_STACK_LOCATION stack;
    LONG state;
    NTSTATUS status;

    extension = (PDREAMAV_BOOT_FILTER_EXTENSION)DeviceObject->DeviceExtension;
    if (DeviceObject->DriverObject != g_BootDriverObject || extension == NULL ||
        extension->Signature != DREAMAV_BOOT_FILTER_SIGNATURE || extension->Self != DeviceObject) {
        status = STATUS_INVALID_DEVICE_REQUEST;
        goto Complete;
    }
    status = IoAcquireRemoveLock(&extension->RemoveLock, Irp);
    if (!NT_SUCCESS(status)) {
        goto Complete;
    }
    /* REMOVE is sent down before the remove lock begins draining. Do not
     * enqueue a new WAIT_WAKE or pass-through PnP request in that interval.
     * Surprise removal is not final removal; power still passes through it. */
    state = InterlockedCompareExchange(&extension->State, 0, 0);
    if (state == BootRemoving) {
        status = STATUS_DELETE_PENDING;
        goto Release;
    }
    lower = extension->LowerDevice;
    if (lower == NULL || lower == DeviceObject) {
        status = STATUS_DEVICE_NOT_CONNECTED;
        goto Release;
    }
    stack = IoGetCurrentIrpStackLocation(Irp);
    /* Final removal reuses this slot. A changed lower StackSize must not
     * veto teardown; only the regular forwarding path copies to a new slot. */
    if (stack->MajorFunction == IRP_MJ_PNP && stack->MinorFunction == IRP_MN_REMOVE_DEVICE) {
        return DreamAVBootPnp(DeviceObject, extension, Irp, stack);
    }
    if (lower->StackSize < 1 || DeviceObject->StackSize <= lower->StackSize) {
        status = STATUS_INVALID_DEVICE_REQUEST;
        goto Release;
    }
    if (stack->MajorFunction == IRP_MJ_PNP) {
        return DreamAVBootPnp(DeviceObject, extension, Irp, stack);
    }
    if (stack->MajorFunction == IRP_MJ_POWER) {
        /* The lower policy owner handles all transitions, including hibernate
         * without QUERY, resume, and outstanding WAIT_WAKE. Never wait here. */
        return DreamAVBootForward(extension, Irp);
    }
    if ((state == BootRemovePending && stack->MajorFunction == IRP_MJ_CREATE) ||
        (state == BootSurpriseRemoved &&
         (stack->MajorFunction == IRP_MJ_CREATE || stack->MajorFunction == IRP_MJ_READ ||
          stack->MajorFunction == IRP_MJ_WRITE || stack->MajorFunction == IRP_MJ_FLUSH_BUFFERS ||
          stack->MajorFunction == IRP_MJ_DEVICE_CONTROL ||
          stack->MajorFunction == IRP_MJ_INTERNAL_DEVICE_CONTROL))) {
        status = STATUS_DELETE_PENDING;
        goto Release;
    }
    if ((state == BootStarted || (state == BootRemovePending && extension->BeforeQueryRemove == BootStarted)) &&
        !(Irp->Flags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO)) &&
        Irp->RequestorMode == UserMode &&
        ((stack->MajorFunction == IRP_MJ_WRITE &&
          DreamAVBootBlockWrite(extension->DiskIndex, Irp, stack)) ||
         (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
          DreamAVBootBlockControl(extension->DiskIndex, Irp, stack)))) {
        status = STATUS_ACCESS_DENIED;
        goto Release;
    }
    return DreamAVBootForward(extension, Irp);

Release:
    IoReleaseRemoveLock(&extension->RemoveLock, Irp);
Complete:
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID DreamAVBootFillStatus(_Out_ PDREAMAV_BOOT_GUARD_STATUS Status)
{
    KIRQL oldIrql;
    ULONG i;
    RtlZeroMemory(Status, sizeof(*Status));
    KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
    Status->Version = DREAMAV_BOOT_STATUS_VERSION;
    Status->Mode = g_BootMode;
    Status->AttachedDisks = (ULONG)InterlockedCompareExchange(&g_BootAttachedDisks, 0, 0);
    Status->Active = (g_BootMode != DREAMAV_BOOT_MODE_OFF && Status->AttachedDisks > 0) ? 1u : 0u;
    Status->ProtectedBytes = g_BootProtectedBytes;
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
    KeInitializeSpinLock(&g_BootStateLock);
    RtlZeroMemory(g_BootAllowPids, sizeof(g_BootAllowPids));
    RtlZeroMemory(g_BootEvents, sizeof(g_BootEvents));
    g_BootMode = DREAMAV_BOOT_MODE_OFF;
    g_BootProtectedBytes = DREAMAV_BOOT_DEFAULT_PROTECTED_BYTES;
    g_BootAllowCount = 0;
    g_BootAttachedDisks = 0;
    g_BootLastError = (ULONG)STATUS_NOT_SUPPORTED;
    g_BootObserved = 0;
    g_BootBlocked = 0;
    g_BootDropped = 0;
    g_BootEventHead = 0;
    g_BootEventCount = 0;
    g_BootEnablePid = 0;
    g_BootInitialized = TRUE;
}

static VOID DreamAVBootDisablePolicy(_In_ BOOLEAN ResetEvents)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_BootStateLock, &oldIrql);
    g_BootMode = DREAMAV_BOOT_MODE_OFF;
    g_BootProtectedBytes = DREAMAV_BOOT_DEFAULT_PROTECTED_BYTES;
    RtlZeroMemory(g_BootAllowPids, sizeof(g_BootAllowPids));
    g_BootAllowCount = 0;
    g_BootEnablePid = 0;
    g_BootLastError = (ULONG)STATUS_NOT_SUPPORTED;
    if (ResetEvents) {
        g_BootEventHead = 0;
        g_BootEventCount = 0;
        g_BootDropped = 0;
        g_BootObserved = 0;
        g_BootBlocked = 0;
    }
    KeReleaseSpinLock(&g_BootStateLock, oldIrql);
}

VOID DreamAVBootGuardShutdown(VOID)
{
    if (g_BootInitialized) {
        DreamAVBootDisablePolicy(TRUE);
        g_BootInitialized = FALSE;
    }
}

NTSTATUS DreamAVBootGuardSet(_In_ const DREAMAV_BOOT_GUARD_INPUT *Input,
                             _Out_ PDREAMAV_BOOT_GUARD_STATUS Status)
{
    ULONG mode;
    ULONG protectedBytes;
    ULONG i;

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
    /* No disk binding or live validation in the control-service package. */
    if (mode != DREAMAV_BOOT_MODE_OFF) {
        return STATUS_NOT_SUPPORTED;
    }
    protectedBytes = Input->ProtectedBytes;
    if (protectedBytes == 0) {
        protectedBytes = DREAMAV_BOOT_DEFAULT_PROTECTED_BYTES;
    }
    if (protectedBytes < DREAMAV_BOOT_MIN_PROTECTED_BYTES ||
        protectedBytes > DREAMAV_BOOT_MAX_PROTECTED_BYTES) {
        return STATUS_INVALID_PARAMETER;
    }
    for (i = 0; i < Input->AllowCount; i++) {
        ULONG pid = Input->AllowPids[i];
        if (pid == 0 || pid == 0xFFFFFFFFu) {
            return STATUS_INVALID_PARAMETER;
        }
    }
    DreamAVBootDisablePolicy(FALSE);
    DreamAVBootFillStatus(Status);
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
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    DreamAVBootDisablePolicy(TRUE);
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
