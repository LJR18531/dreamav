#include <ntddk.h>
#include <wdmsec.h>
#include <fwpsk.h>
#include <initguid.h>
#include <fwpmk.h>
#include "dreamav_wfp_abi.h"

#define WFP_TAG 'pfWD'
#define TABLE_BYTES(Count, Type) (sizeof(DREAMAV_WFP_TABLE_HEADER) + (Count) * sizeof(Type))
#define RULE_FLAGS (DREAMAV_WFP_ENABLED | DREAMAV_WFP_LOCAL_ADDRESS | DREAMAV_WFP_REMOTE_ADDRESS)

C_ASSERT(sizeof(DREAMAV_WFP_RULE) == 1240);
C_ASSERT(FIELD_OFFSET(DREAMAV_WFP_RULE, AppId) == 72);
C_ASSERT(FIELD_OFFSET(DREAMAV_WFP_RULE, Name) == 1112);
C_ASSERT(sizeof(DREAMAV_WFP_TABLE_HEADER) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_STATS) == 64);
C_ASSERT(sizeof(DREAMAV_WFP_RULE_STATS) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_VERSION) == 24);

typedef struct _RULE_ENTRY {
    DREAMAV_WFP_RULE Rule;
    volatile LONG64 Matches;
    volatile LONG64 LastMatch;
} RULE_ENTRY;

typedef struct _RULE_TABLE {
    EX_RUNDOWN_REF References;
    UINT64 Generation;
    UINT32 Count;
    UINT32 Order[DREAMAV_WFP_MAX_RULES];
    RULE_ENTRY Entries[ANYSIZE_ARRAY];
} RULE_TABLE;

typedef struct _ALE_LAYER {
    const GUID *Key;
    GUID CalloutKey;
    UINT16 Id;
    UINT8 Family;
    UINT8 Direction;
    UINT16 Protocol, LocalAddress, RemoteAddress, LocalPort, RemotePort, AppId;
} ALE_LAYER;

#define ALE(Name, GuidByte, Family, Direction) { \
    &FWPM_LAYER_##Name, {0x4957d2d1, 0x78e2, 0x4ee6, {0xb6,0xb5,0xc8,0x53,0x1e,0x11,0xb3,GuidByte}}, \
    FWPS_LAYER_##Name, Family, Direction, FWPS_FIELD_##Name##_IP_PROTOCOL, \
    FWPS_FIELD_##Name##_IP_LOCAL_ADDRESS, FWPS_FIELD_##Name##_IP_REMOTE_ADDRESS, \
    FWPS_FIELD_##Name##_IP_LOCAL_PORT, FWPS_FIELD_##Name##_IP_REMOTE_PORT, \
    FWPS_FIELD_##Name##_ALE_APP_ID }

static const ALE_LAYER g_Layers[] = {
    ALE(ALE_AUTH_CONNECT_V4, 1, 4, DREAMAV_WFP_OUTBOUND),
    ALE(ALE_AUTH_CONNECT_V6, 2, 6, DREAMAV_WFP_OUTBOUND),
    ALE(ALE_AUTH_RECV_ACCEPT_V4, 3, 4, DREAMAV_WFP_INBOUND),
    ALE(ALE_AUTH_RECV_ACCEPT_V6, 4, 6, DREAMAV_WFP_INBOUND)
};
static GUID g_Provider = {0x4957d2d1, 0x78e2, 0x4ee6, {0xb6,0xb5,0xc8,0x53,0x1e,0x11,0xb3,5}};
static GUID g_Sublayer = {0x4957d2d1, 0x78e2, 0x4ee6, {0xb6,0xb5,0xc8,0x53,0x1e,0x11,0xb3,6}};
static GUID g_DeviceClass = {0xa9b46976, 0xa4a0, 0x4d28, {0x98,0xfa,0xb2,0x69,0x45,0x3d,0x26,0x8a}};
static UNICODE_STRING g_DeviceName = RTL_CONSTANT_STRING(L"\\Device\\DreamAVWfp");
static UNICODE_STRING g_DosName = RTL_CONSTANT_STRING(L"\\DosDevices\\Global\\DreamAVWfp");
static PDEVICE_OBJECT g_Device;
static HANDLE g_Engine;
static UINT32 g_CalloutIds[RTL_NUMBER_OF(g_Layers)];
static UINT64 g_FilterIds[RTL_NUMBER_OF(g_Layers)];
static BOOLEAN g_LinkCreated;
static KSPIN_LOCK g_TableLock;
static KMUTEX g_UpdateLock;
static EX_RUNDOWN_REF g_ClassifyRundown, g_IoRundown;
static RULE_TABLE *g_Table;
static volatile LONG64 g_Classified, g_Continued, g_Blocked, g_NoActionRight, g_Matched;
static volatile LONG g_LastSetStatus;

static RULE_TABLE *ReferenceTable(VOID)
{
    RULE_TABLE *table;
    KIRQL irql;
    KeAcquireSpinLock(&g_TableLock, &irql);
    table = g_Table;
    if (table != NULL && !ExAcquireRundownProtection(&table->References)) {
        table = NULL;
    }
    KeReleaseSpinLock(&g_TableLock, irql);
    return table;
}

static VOID FreeTable(_In_opt_ RULE_TABLE *table)
{
    if (table != NULL) {
        ExWaitForRundownProtectionRelease(&table->References);
        ExFreePoolWithTag(table, WFP_TAG);
    }
}

static BOOLEAN AllZero(_In_reads_bytes_(length) const UCHAR *data, SIZE_T length)
{
    SIZE_T i;
    for (i = 0; i < length; ++i) {
        if (data[i] != 0) return FALSE;
    }
    return TRUE;
}

static BOOLEAN ValidName(_In_ const DREAMAV_WFP_RULE *rule)
{
    UINT32 i;
    for (i = 0; i < RTL_NUMBER_OF(rule->Name); ++i) {
        WCHAR unit = rule->Name[i];
        if (unit == 0) return AllZero((const UCHAR *)&rule->Name[i], sizeof(rule->Name) - i * sizeof(unit));
        if (unit < 0x20 || unit == 0x7f) return FALSE;
        if (unit >= 0xd800 && unit <= 0xdbff) {
            if (++i == RTL_NUMBER_OF(rule->Name) || rule->Name[i] < 0xdc00 || rule->Name[i] > 0xdfff) return FALSE;
        } else if (unit >= 0xdc00 && unit <= 0xdfff) return FALSE;
    }
    return FALSE;
}

static BOOLEAN ValidRule(_In_ const DREAMAV_WFP_RULE *rule)
{
    const ULONG addresses = rule->Flags & (DREAMAV_WFP_LOCAL_ADDRESS | DREAMAV_WFP_REMOTE_ADDRESS);
    const SIZE_T addressBytes = rule->Family == 4 ? 4 : 16;
    if (rule->Size != sizeof(*rule) || rule->RuleId == 0 || rule->Reserved != 0 ||
        (rule->Flags & ~RULE_FLAGS) != 0 || rule->Direction > DREAMAV_WFP_INBOUND ||
        (rule->Action != DREAMAV_WFP_PERMIT && rule->Action != DREAMAV_WFP_BLOCK) ||
        (rule->Family != 0 && rule->Family != 4 && rule->Family != 6) ||
        (rule->Family == 0 && addresses != 0) ||
        (rule->Protocol != 0 && rule->Protocol != 6 && rule->Protocol != 17) ||
        rule->AppIdBytes > sizeof(rule->AppId)) {
        return FALSE;
    }
    if (!AllZero(rule->LocalAddress + addressBytes, sizeof(rule->LocalAddress) - addressBytes) ||
        !AllZero(rule->RemoteAddress + addressBytes, sizeof(rule->RemoteAddress) - addressBytes) ||
        (!(addresses & DREAMAV_WFP_LOCAL_ADDRESS) && !AllZero(rule->LocalAddress, addressBytes)) ||
        (!(addresses & DREAMAV_WFP_REMOTE_ADDRESS) && !AllZero(rule->RemoteAddress, addressBytes))) {
        return FALSE;
    }
    if (rule->Action == DREAMAV_WFP_BLOCK && !addresses && !rule->LocalPort &&
        !rule->RemotePort && !rule->ProcessId && !rule->AppIdBytes) {
        return FALSE;
    }
    return ValidName(rule) &&
        AllZero(rule->AppId + rule->AppIdBytes, sizeof(rule->AppId) - rule->AppIdBytes);
}

static BOOLEAN Precedes(_In_ const RULE_TABLE *table, UINT32 i, UINT32 j)
{
    const DREAMAV_WFP_RULE *a = &table->Entries[i].Rule;
    const DREAMAV_WFP_RULE *b = &table->Entries[j].Rule;
    if (a->Action != b->Action) return a->Action == DREAMAV_WFP_BLOCK;
    if (a->Priority != b->Priority) return a->Priority > b->Priority;
    return i < j;
}

static NTSTATUS ReplaceRules(_In_ const DREAMAV_WFP_TABLE_HEADER *header,
                             _In_reads_(header->Count) const DREAMAV_WFP_RULE *rules)
{
    RULE_TABLE *table, *old;
    KIRQL irql;
    UINT32 i, j;
    NTSTATUS status = STATUS_SUCCESS;
    KeWaitForSingleObject(&g_UpdateLock, Executive, KernelMode, FALSE, NULL);
    if (header->Generation != DREAMAV_WFP_ANY_GENERATION && header->Generation != g_Table->Generation) {
        status = STATUS_REVISION_MISMATCH;
        goto exit;
    }
    table = ExAllocatePool2(POOL_FLAG_NON_PAGED, FIELD_OFFSET(RULE_TABLE, Entries) +
                           header->Count * sizeof(RULE_ENTRY), WFP_TAG);
    if (table == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto exit;
    }
    ExInitializeRundownProtection(&table->References);
    table->Generation = g_Table->Generation + 1;
    table->Count = header->Count;
    for (i = 0; i < header->Count; ++i) {
        if (!ValidRule(&rules[i])) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        for (j = 0; j < i; ++j) {
            if (rules[j].RuleId == rules[i].RuleId) break;
        }
        if (j != i) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        table->Entries[i].Rule = rules[i];
        j = i;
        while (j > 0 && Precedes(table, i, table->Order[j - 1])) {
            table->Order[j] = table->Order[j - 1];
            --j;
        }
        table->Order[j] = i;
    }
    if (NT_SUCCESS(status)) {
        KeAcquireSpinLock(&g_TableLock, &irql);
        old = g_Table;
        g_Table = table;
        KeReleaseSpinLock(&g_TableLock, irql);
        FreeTable(old);
    } else {
        ExFreePoolWithTag(table, WFP_TAG);
    }
exit:
    InterlockedExchange(&g_LastSetStatus, status);
    KeReleaseMutex(&g_UpdateLock, FALSE);
    return status;
}

static BOOLEAN AddressMatches(UINT8 family, const UCHAR *address, const FWP_VALUE0 *value)
{
    if (family == 4 && value->type == FWP_UINT32) {
        const UINT32 wanted = ((UINT32)address[0] << 24) | ((UINT32)address[1] << 16) |
                              ((UINT32)address[2] << 8) | address[3];
        return wanted == value->uint32;
    }
    return family == 6 && value->type == FWP_BYTE_ARRAY16_TYPE && value->byteArray16 != NULL &&
           RtlCompareMemory(address, value->byteArray16->byteArray16, 16) == 16;
}

static BOOLEAN MatchesRule(const DREAMAV_WFP_RULE *rule, const ALE_LAYER *layer,
                           const FWPS_INCOMING_VALUES0 *fixed, const FWPS_INCOMING_METADATA_VALUES0 *meta)
{
    const FWPS_INCOMING_VALUE0 *values = fixed->incomingValue;
    const FWP_VALUE0 *protocol = &values[layer->Protocol].value;
    const FWP_VALUE0 *localPort = &values[layer->LocalPort].value;
    const FWP_VALUE0 *remotePort = &values[layer->RemotePort].value;
    const FWP_VALUE0 *app = &values[layer->AppId].value;
    if (!(rule->Flags & DREAMAV_WFP_ENABLED) || rule->Direction != layer->Direction ||
        (rule->Family != 0 && rule->Family != layer->Family) ||
        (rule->Protocol && rule->Protocol != protocol->uint8) ||
        (rule->ProcessId && (!(meta->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) ||
                             meta->processId != rule->ProcessId)) ||
        (rule->LocalPort && (localPort->type != FWP_UINT16 || localPort->uint16 != rule->LocalPort)) ||
        (rule->RemotePort && (remotePort->type != FWP_UINT16 || remotePort->uint16 != rule->RemotePort))) {
        return FALSE;
    }
    if ((rule->Flags & DREAMAV_WFP_LOCAL_ADDRESS) &&
        !AddressMatches(layer->Family, rule->LocalAddress, &values[layer->LocalAddress].value)) return FALSE;
    if ((rule->Flags & DREAMAV_WFP_REMOTE_ADDRESS) &&
        !AddressMatches(layer->Family, rule->RemoteAddress, &values[layer->RemoteAddress].value)) return FALSE;
    return rule->AppIdBytes == 0 || (app->type == FWP_BYTE_BLOB_TYPE && app->byteBlob != NULL &&
        app->byteBlob->data != NULL && app->byteBlob->size == rule->AppIdBytes &&
        RtlCompareMemory(app->byteBlob->data, rule->AppId, rule->AppIdBytes) == rule->AppIdBytes);
}

static VOID NTAPI Classify(const FWPS_INCOMING_VALUES0 *fixed,
                           const FWPS_INCOMING_METADATA_VALUES0 *meta, VOID *layerData,
                           const FWPS_FILTER0 *filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0 *out)
{
    const ALE_LAYER *layer = NULL;
    RULE_TABLE *table;
    UINT32 i;
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    if (!ExAcquireRundownProtection(&g_ClassifyRundown)) {
        if (out->rights & FWPS_RIGHT_ACTION_WRITE) out->actionType = FWP_ACTION_CONTINUE;
        return;
    }
    InterlockedIncrement64(&g_Classified);
    if (!(out->rights & FWPS_RIGHT_ACTION_WRITE)) {
        InterlockedIncrement64(&g_NoActionRight);
        goto done;
    }
    out->actionType = FWP_ACTION_CONTINUE;
    for (i = 0; i < RTL_NUMBER_OF(g_Layers); ++i) {
        if (g_Layers[i].Id == fixed->layerId) {
            layer = &g_Layers[i];
            break;
        }
    }
    if (layer != NULL && fixed->valueCount > layer->AppId && fixed->valueCount > layer->RemotePort) {
        const FWP_VALUE0 *protocol = &fixed->incomingValue[layer->Protocol].value;
        if (protocol->type == FWP_UINT8 && (protocol->uint8 == 6 || protocol->uint8 == 17)) {
            table = ReferenceTable();
            if (table != NULL) {
                for (i = 0; i < table->Count; ++i) {
                    RULE_ENTRY *entry = &table->Entries[table->Order[i]];
                    if (MatchesRule(&entry->Rule, layer, fixed, meta)) {
                        LARGE_INTEGER now;
                        KeQuerySystemTime(&now);
                        InterlockedIncrement64(&g_Matched);
                        InterlockedIncrement64(&entry->Matches);
                        InterlockedExchange64(&entry->LastMatch, now.QuadPart);
                        if (entry->Rule.Action == DREAMAV_WFP_BLOCK) {
                            out->actionType = FWP_ACTION_BLOCK;
                            out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                        }
                        break;
                    }
                }
                ExReleaseRundownProtection(&table->References);
            }
        }
    }
    if (out->actionType == FWP_ACTION_BLOCK) InterlockedIncrement64(&g_Blocked);
    else InterlockedIncrement64(&g_Continued);
done:
    ExReleaseRundownProtection(&g_ClassifyRundown);
}

static NTSTATUS NTAPI Notify(FWPS_CALLOUT_NOTIFY_TYPE type, const GUID *key, FWPS_FILTER0 *filter)
{
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static NTSTATUS StartEngine(VOID)
{
    FWPM_SESSION0 session = {0};
    FWPM_PROVIDER0 provider = {0};
    FWPM_SUBLAYER0 sublayer = {0};
    NTSTATUS status;
    UINT32 i;
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = L"DreamAV WFP";
    session.txnWaitTimeoutInMSec = 5000;
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_Engine);
    if (!NT_SUCCESS(status)) return status;
    status = FwpmTransactionBegin0(g_Engine, 0);
    if (!NT_SUCCESS(status)) return status;
    provider.providerKey = g_Provider;
    provider.displayData.name = L"DreamAV";
    status = FwpmProviderAdd0(g_Engine, &provider, NULL);
    if (!NT_SUCCESS(status)) goto abort;
    sublayer.subLayerKey = g_Sublayer;
    sublayer.providerKey = &g_Provider;
    sublayer.displayData.name = L"DreamAV rules";
    sublayer.weight = 0x8000;
    status = FwpmSubLayerAdd0(g_Engine, &sublayer, NULL);
    if (!NT_SUCCESS(status)) goto abort;
    for (i = 0; i < RTL_NUMBER_OF(g_Layers); ++i) {
        FWPS_CALLOUT0 runtime = {0};
        FWPM_CALLOUT0 callout = {0};
        FWPM_FILTER0 filter = {0};
        runtime.calloutKey = g_Layers[i].CalloutKey;
        runtime.classifyFn = Classify;
        runtime.notifyFn = Notify;
        status = FwpsCalloutRegister0(g_Device, &runtime, &g_CalloutIds[i]);
        if (!NT_SUCCESS(status)) goto abort;
        callout.calloutKey = runtime.calloutKey;
        callout.applicableLayer = *g_Layers[i].Key;
        callout.providerKey = &g_Provider;
        callout.displayData.name = L"DreamAV ALE callout";
        status = FwpmCalloutAdd0(g_Engine, &callout, NULL, NULL);
        if (!NT_SUCCESS(status)) goto abort;
        filter.providerKey = &g_Provider;
        filter.layerKey = callout.applicableLayer;
        filter.subLayerKey = g_Sublayer;
        filter.displayData.name = L"DreamAV ALE authorization";
        filter.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
        filter.action.calloutKey = runtime.calloutKey;
        filter.flags = FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED;
        filter.weight.type = FWP_EMPTY;
        status = FwpmFilterAdd0(g_Engine, &filter, NULL, &g_FilterIds[i]);
        if (!NT_SUCCESS(status)) goto abort;
    }
    status = FwpmTransactionCommit0(g_Engine);
    if (NT_SUCCESS(status)) return status;
abort:
    (VOID)FwpmTransactionAbort0(g_Engine);
    return status;
}

static NTSTATUS EngineStatus(VOID)
{
    UINT32 i;
    for (i = 0; i < RTL_NUMBER_OF(g_Layers); ++i) {
        FWPM_FILTER0 *filter = NULL;
        NTSTATUS status = FwpmFilterGetById0(g_Engine, g_FilterIds[i], &filter);
        if (!NT_SUCCESS(status)) return status;
        status = (filter->flags & FWPM_FILTER_FLAG_DISABLED) ? STATUS_DEVICE_NOT_READY : STATUS_SUCCESS;
        FwpmFreeMemory0((VOID **)&filter);
        if (!NT_SUCCESS(status)) return status;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS QueryTable(UINT32 code, VOID *buffer, UINT32 capacity, ULONG_PTR *written)
{
    RULE_TABLE *table = ReferenceTable();
    NTSTATUS status = STATUS_BUFFER_TOO_SMALL;
    const UINT32 count = table->Count;
    if (code == DREAMAV_WFP_GET_STATS && capacity >= sizeof(DREAMAV_WFP_STATS) + count * sizeof(DREAMAV_WFP_RULE_STATS)) {
        UINT32 i;
        DREAMAV_WFP_STATS *stats = buffer;
        DREAMAV_WFP_RULE_STATS *rows = (DREAMAV_WFP_RULE_STATS *)(stats + 1);
        stats->Size = sizeof(*stats);
        stats->Version = DREAMAV_WFP_ABI_VERSION;
        stats->Generation = table->Generation;
        stats->Classified = ReadNoFence64(&g_Classified);
        stats->Continued = ReadNoFence64(&g_Continued);
        stats->Blocked = ReadNoFence64(&g_Blocked);
        stats->NoActionRight = ReadNoFence64(&g_NoActionRight);
        stats->Matched = ReadNoFence64(&g_Matched);
        stats->Count = count;
        stats->LastSetStatus = ReadNoFence(&g_LastSetStatus);
        for (i = 0; i < count; ++i) {
            rows[i].RuleId = table->Entries[i].Rule.RuleId;
            rows[i].Reserved = 0;
            rows[i].Matches = ReadNoFence64(&table->Entries[i].Matches);
            rows[i].LastMatchFileTime = ReadNoFence64(&table->Entries[i].LastMatch);
        }
        *written = sizeof(*stats) + count * sizeof(*rows);
        status = STATUS_SUCCESS;
    } else if (code == DREAMAV_WFP_GET_RULES && capacity >= TABLE_BYTES(count, DREAMAV_WFP_RULE)) {
        UINT32 i;
        DREAMAV_WFP_TABLE_HEADER *header = buffer;
        DREAMAV_WFP_RULE *rules = (DREAMAV_WFP_RULE *)(header + 1);
        header->Size = sizeof(*header);
        header->Version = DREAMAV_WFP_ABI_VERSION;
        header->Generation = table->Generation;
        header->Count = count;
        header->Reserved = 0;
        for (i = 0; i < count; ++i) rules[i] = table->Entries[i].Rule;
        *written = TABLE_BYTES(count, DREAMAV_WFP_RULE);
        status = STATUS_SUCCESS;
    }
    ExReleaseRundownProtection(&table->References);
    return status;
}

static NTSTATUS Complete(_Inout_ PIRP irp, NTSTATUS status, ULONG_PTR bytes)
{
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = bytes;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
_Dispatch_type_(IRP_MJ_CLEANUP)
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
static DRIVER_DISPATCH Dispatch;
static DRIVER_UNLOAD Unload;

_Use_decl_annotations_
static NTSTATUS Dispatch(PDEVICE_OBJECT device, PIRP irp)
{
    const IO_STACK_LOCATION *stack = IoGetCurrentIrpStackLocation(irp);
    const DREAMAV_WFP_REQUEST *request = irp->AssociatedIrp.SystemBuffer;
    const ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    const ULONG in = stack->Parameters.DeviceIoControl.InputBufferLength;
    const ULONG out = stack->Parameters.DeviceIoControl.OutputBufferLength;
    const BOOLEAN write = code == DREAMAV_WFP_SET_RULES || code == DREAMAV_WFP_CLEAR_RULES;
    ULONG_PTR bytes = 0;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(device);
    if (stack->MajorFunction == IRP_MJ_CREATE) {
        return Complete(irp, stack->FileObject->FileName.Length == 0 ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND, 0);
    }
    if (stack->MajorFunction == IRP_MJ_CLOSE || stack->MajorFunction == IRP_MJ_CLEANUP) {
        return Complete(irp, STATUS_SUCCESS, 0);
    }
    if (stack->MajorFunction != IRP_MJ_DEVICE_CONTROL) return Complete(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !ExAcquireRundownProtection(&g_IoRundown)) {
        return Complete(irp, STATUS_DEVICE_NOT_READY, 0);
    }
    if (in < sizeof(*request) || request == NULL) {
        status = STATUS_INVALID_PARAMETER;
    } else if (request->Version != DREAMAV_WFP_ABI_VERSION) {
        status = STATUS_REVISION_MISMATCH;
    } else if (write) {
        const DREAMAV_WFP_TABLE_HEADER *header = (const DREAMAV_WFP_TABLE_HEADER *)request;
        if (in < sizeof(*header) || header->Size != sizeof(*header) || header->Reserved != 0 ||
            header->Count > DREAMAV_WFP_MAX_RULES || out != 0 ||
            (code == DREAMAV_WFP_CLEAR_RULES && header->Count != 0) ||
            in != TABLE_BYTES(header->Count, DREAMAV_WFP_RULE)) {
            status = STATUS_INVALID_PARAMETER;
        } else if (header->Count != 0 && !NT_SUCCESS(EngineStatus())) {
            status = STATUS_DEVICE_NOT_READY;
        } else {
            status = ReplaceRules(header, (const DREAMAV_WFP_RULE *)(header + 1));
        }
    } else if (in != sizeof(*request) || request->Size != sizeof(*request)) {
        status = STATUS_INVALID_PARAMETER;
    } else if (code == DREAMAV_WFP_GET_VERSION && out >= sizeof(DREAMAV_WFP_VERSION)) {
        DREAMAV_WFP_VERSION *version = irp->AssociatedIrp.SystemBuffer;
        version->Size = sizeof(*version);
        version->Version = DREAMAV_WFP_ABI_VERSION;
        version->DriverVersion = DREAMAV_WFP_DRIVER_VERSION;
        version->MaxRules = DREAMAV_WFP_MAX_RULES;
        version->EngineStatus = EngineStatus();
        version->Flags = NT_SUCCESS(version->EngineStatus) ? DREAMAV_WFP_READY : 0;
        bytes = sizeof(*version);
        status = STATUS_SUCCESS;
    } else if (code == DREAMAV_WFP_GET_VERSION) {
        status = STATUS_BUFFER_TOO_SMALL;
    } else if (code == DREAMAV_WFP_GET_STATS || code == DREAMAV_WFP_GET_RULES) {
        status = QueryTable(code, irp->AssociatedIrp.SystemBuffer, out, &bytes);
    } else {
        status = STATUS_INVALID_DEVICE_REQUEST;
    }
    if (write && !NT_SUCCESS(status)) InterlockedExchange(&g_LastSetStatus, status);
    ExReleaseRundownProtection(&g_IoRundown);
    return Complete(irp, status, bytes);
}

_Use_decl_annotations_
static VOID Unload(PDRIVER_OBJECT driver)
{
    UINT32 i;
    UNREFERENCED_PARAMETER(driver);
    if (g_LinkCreated) IoDeleteSymbolicLink(&g_DosName);
    ExWaitForRundownProtectionRelease(&g_IoRundown);
    if (g_Engine != NULL) (VOID)FwpmEngineClose0(g_Engine);
    for (i = 0; i < RTL_NUMBER_OF(g_CalloutIds); ++i) {
        if (g_CalloutIds[i] != 0) {
            NTSTATUS status;
            do {
                LARGE_INTEGER retry;
                status = FwpsCalloutUnregisterById0(g_CalloutIds[i]);
                if (NT_SUCCESS(status) || status == STATUS_FWP_CALLOUT_NOT_FOUND) break;
                // Returning with a registered callback would leave a dangling code pointer.
                retry.QuadPart = -1000000;
                KeDelayExecutionThread(KernelMode, FALSE, &retry);
            } while (TRUE);
        }
    }
    ExWaitForRundownProtectionRelease(&g_ClassifyRundown);
    FreeTable(g_Table);
    g_Table = NULL;
    if (g_Device != NULL) IoDeleteDevice(g_Device);
}

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT driver, _In_ PUNICODE_STRING registryPath)
{
    NTSTATUS status;
    UNREFERENCED_PARAMETER(registryPath);
    KeInitializeSpinLock(&g_TableLock);
    KeInitializeMutex(&g_UpdateLock, 0);
    ExInitializeRundownProtection(&g_ClassifyRundown);
    ExInitializeRundownProtection(&g_IoRundown);
    g_Table = ExAllocatePool2(POOL_FLAG_NON_PAGED, FIELD_OFFSET(RULE_TABLE, Entries), WFP_TAG);
    if (g_Table == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    ExInitializeRundownProtection(&g_Table->References);
    driver->MajorFunction[IRP_MJ_CREATE] = Dispatch;
    driver->MajorFunction[IRP_MJ_CLOSE] = Dispatch;
    driver->MajorFunction[IRP_MJ_CLEANUP] = Dispatch;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = Dispatch;
    driver->DriverUnload = Unload;
    status = IoCreateDeviceSecure(driver, 0, &g_DeviceName, FILE_DEVICE_NETWORK, FILE_DEVICE_SECURE_OPEN,
                                  FALSE, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, &g_DeviceClass, &g_Device);
    if (NT_SUCCESS(status)) status = StartEngine();
    if (NT_SUCCESS(status)) {
        status = IoCreateSymbolicLink(&g_DosName, &g_DeviceName);
        g_LinkCreated = NT_SUCCESS(status);
    }
    if (!NT_SUCCESS(status)) {
        Unload(driver);
        return status;
    }
    g_Device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
