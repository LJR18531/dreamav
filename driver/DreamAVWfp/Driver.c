#include <ntddk.h>
#include <wdmsec.h>
#include <fwpsk.h>
#include <initguid.h>
#include <fwpmk.h>
#include "dreamav_wfp_abi.h"
/* ExAllocatePoolWithTag 仍在用：ExAllocatePool2 只在 Windows 10 2004+ 导出，
 * 会让驱动在更早的 Win10（1507~1909）上因缺导入而无法加载。 */
#pragma warning(disable: 4996)


#define WFP_TAG 'pfWD'
#define TABLE_BYTES(Count, Type) (sizeof(DREAMAV_WFP_TABLE_HEADER) + (Count) * sizeof(Type))
#define RULE_FLAGS (DREAMAV_WFP_ENABLED | DREAMAV_WFP_LOCAL_ADDRESS | DREAMAV_WFP_REMOTE_ADDRESS | \
                    DREAMAV_WFP_MATCH_ALL | DREAMAV_WFP_PREFIXED | DREAMAV_WFP_NETWORK_POLICY)

C_ASSERT(sizeof(DREAMAV_WFP_RULE) == 1240);
C_ASSERT(FIELD_OFFSET(DREAMAV_WFP_RULE, AppId) == 72);
C_ASSERT(FIELD_OFFSET(DREAMAV_WFP_RULE, Name) == 1112);
C_ASSERT(sizeof(DREAMAV_WFP_TABLE_HEADER) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_STATS) == 64);
C_ASSERT(sizeof(DREAMAV_WFP_RULE_STATS) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_VERSION) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_EVENT_QUERY) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_EVENT_HEADER) == 48);
C_ASSERT(sizeof(DREAMAV_WFP_EVENT) == 216);
C_ASSERT(sizeof(DREAMAV_WFP_LEASE_CREATE) == 1200);
C_ASSERT(FIELD_OFFSET(DREAMAV_WFP_LEASE_CREATE, AppId) == 32);
C_ASSERT(FIELD_OFFSET(DREAMAV_WFP_LEASE_CREATE, Name) == 1072);
C_ASSERT(sizeof(DREAMAV_WFP_LEASE_CONTROL) == 16);
C_ASSERT(sizeof(DREAMAV_WFP_LEASE_RESPONSE) == 32);
C_ASSERT(sizeof(DREAMAV_WFP_LEASE_HEADER) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_LEASE_INFO) == 320);
C_ASSERT((DREAMAV_WFP_MAX_EVENTS & (DREAMAV_WFP_MAX_EVENTS - 1)) == 0);

typedef struct _RULE_ENTRY {
    DREAMAV_WFP_RULE Rule;
    volatile LONG64 Matches;
    volatile LONG64 LastMatch;
} RULE_ENTRY;

typedef struct _LEASE_ENTRY {
    BOOLEAN Active;
    UINT32 LeaseId;
    UINT32 Flags;
    UINT32 AppIdBytes;
    UINT64 ProcessId;
    UINT64 CreatedAt;
    UINT64 ExpiresAt;
    UINT64 Matches;
    UINT64 LastMatch;
    UINT8 AppId[DREAMAV_WFP_MAX_APP_ID_BYTES];
    WCHAR Name[64];
} LEASE_ENTRY;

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
    UINT16 Protocol, LocalAddress, RemoteAddress, LocalPort, RemotePort, AppId, Flags;
} ALE_LAYER;

#define ALE(Name, GuidByte, Family, Direction) { \
    &FWPM_LAYER_##Name, {0x4957d2d1, 0x78e2, 0x4ee6, {0xb6,0xb5,0xc8,0x53,0x1e,0x11,0xb3,GuidByte}}, \
    FWPS_LAYER_##Name, Family, Direction, FWPS_FIELD_##Name##_IP_PROTOCOL, \
    FWPS_FIELD_##Name##_IP_LOCAL_ADDRESS, FWPS_FIELD_##Name##_IP_REMOTE_ADDRESS, \
    FWPS_FIELD_##Name##_IP_LOCAL_PORT, FWPS_FIELD_##Name##_IP_REMOTE_PORT, \
    FWPS_FIELD_##Name##_ALE_APP_ID, FWPS_FIELD_##Name##_FLAGS }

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
static KSPIN_LOCK g_EventLock;
static DREAMAV_WFP_EVENT g_Events[DREAMAV_WFP_MAX_EVENTS];
static UINT32 g_EventHead;
static UINT32 g_EventCount;
static UINT64 g_EventNextSequence;
static UINT64 g_EventDropped;
static KSPIN_LOCK g_LeaseLock;
static LEASE_ENTRY *g_Leases;
static UINT32 g_LeaseNextId;
static LONG g_LeaseActive;
static BOOLEAN g_ProcessNotifyRegistered;
static EX_RUNDOWN_REF g_LeaseRundown;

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

static BOOLEAN ValidNameText(_In_reads_(64) const WCHAR *name)
{
    UINT32 i;
    for (i = 0; i < 64; ++i) {
        WCHAR unit = name[i];
        if (unit == 0) return AllZero((const UCHAR *)&name[i], 64 * sizeof(unit) - i * sizeof(unit));
        if (unit < 0x20 || unit == 0x7f) return FALSE;
        if (unit >= 0xd800 && unit <= 0xdbff) {
            if (++i == 64 || name[i] < 0xdc00 || name[i] > 0xdfff) return FALSE;
        } else if (unit >= 0xdc00 && unit <= 0xdfff) return FALSE;
    }
    return FALSE;
}

static BOOLEAN ValidName(_In_ const DREAMAV_WFP_RULE *rule)
{
    return ValidNameText(rule->Name);
}

static BOOLEAN ValidRule(_In_ const DREAMAV_WFP_RULE *rule)
{
    const ULONG addresses = rule->Flags & (DREAMAV_WFP_LOCAL_ADDRESS | DREAMAV_WFP_REMOTE_ADDRESS);
    const BOOLEAN panel = (rule->Flags & DREAMAV_WFP_NETWORK_POLICY) != 0;
    const BOOLEAN ports = rule->LocalPort != 0 || rule->RemotePort != 0;
    const BOOLEAN selected = addresses != 0 || ports || rule->ProcessId != 0 || rule->AppIdBytes != 0;
    const SIZE_T addressBytes = rule->Family == 4 ? 4 : 16;
    const UINT8 maxPrefix = rule->Family == 4 ? 32 : (rule->Family == 6 ? 128 : 0);
    const UINT8 localPrefix = (UINT8)(rule->Reserved & 0xffu);
    const UINT8 remotePrefix = (UINT8)((rule->Reserved >> 8) & 0xffu);
    if (rule->Size != sizeof(*rule) || rule->RuleId == 0 ||
        (rule->Flags & ~RULE_FLAGS) != 0 || rule->Direction > DREAMAV_WFP_INBOUND ||
        (rule->Action != DREAMAV_WFP_PERMIT && rule->Action != DREAMAV_WFP_BLOCK) ||
        (rule->Family != 0 && rule->Family != 4 && rule->Family != 6) ||
        (rule->Family == 0 && addresses != 0) ||
        (rule->Protocol != 0 && rule->Protocol != 6 && rule->Protocol != 17) ||
        rule->AppIdBytes > sizeof(rule->AppId) ||
        (panel && (rule->RuleId < DREAMAV_WFP_NETWORK_ID_START ||
                   rule->RuleId >= DREAMAV_WFP_NETWORK_ID_LIMIT || (ports && !rule->Protocol)))) {
        return FALSE;
    }
    if (!AllZero(rule->LocalAddress + addressBytes, sizeof(rule->LocalAddress) - addressBytes) ||
        !AllZero(rule->RemoteAddress + addressBytes, sizeof(rule->RemoteAddress) - addressBytes) ||
        (!(addresses & DREAMAV_WFP_LOCAL_ADDRESS) && !AllZero(rule->LocalAddress, addressBytes)) ||
        (!(addresses & DREAMAV_WFP_REMOTE_ADDRESS) && !AllZero(rule->RemoteAddress, addressBytes))) {
        return FALSE;
    }
    if (rule->Flags & DREAMAV_WFP_MATCH_ALL) {
        if (!panel || rule->Action != DREAMAV_WFP_BLOCK || selected || rule->Reserved != 0) {
            return FALSE;
        }
    } else if ((panel || rule->Action == DREAMAV_WFP_BLOCK) && !selected) {
        return FALSE;
    }
    if (rule->Flags & DREAMAV_WFP_PREFIXED) {
        if (rule->Flags & DREAMAV_WFP_MATCH_ALL) return FALSE;
        if ((rule->Reserved & ~0xffffu) != 0 || maxPrefix == 0 || !addresses) return FALSE;
        if ((rule->Flags & DREAMAV_WFP_LOCAL_ADDRESS) && localPrefix > maxPrefix) return FALSE;
        if ((rule->Flags & DREAMAV_WFP_REMOTE_ADDRESS) && remotePrefix > maxPrefix) return FALSE;
        if (!(rule->Flags & DREAMAV_WFP_LOCAL_ADDRESS) && localPrefix != 0) return FALSE;
        if (!(rule->Flags & DREAMAV_WFP_REMOTE_ADDRESS) && remotePrefix != 0) return FALSE;
    } else if (rule->Reserved != 0) {
        return FALSE;
    }
    return ValidName(rule) &&
        AllZero(rule->AppId + rule->AppIdBytes, sizeof(rule->AppId) - rule->AppIdBytes);
}

static UINT32 RuleGroup(_In_ const DREAMAV_WFP_RULE *rule)
{
    if (rule->Action == DREAMAV_WFP_BLOCK) {
        return (rule->Flags & DREAMAV_WFP_MATCH_ALL) ? 2u : 0u;
    }
    return (rule->Flags & DREAMAV_WFP_NETWORK_POLICY) ? 1u : 3u;
}

static BOOLEAN Precedes(_In_ const RULE_TABLE *table, UINT32 i, UINT32 j)
{
    const DREAMAV_WFP_RULE *a = &table->Entries[i].Rule;
    const DREAMAV_WFP_RULE *b = &table->Entries[j].Rule;
    const UINT32 groupA = RuleGroup(a);
    const UINT32 groupB = RuleGroup(b);
    if (groupA != groupB) return groupA < groupB;
    if (a->Priority != b->Priority) return a->Priority > b->Priority;
    return i < j;
}

static NTSTATUS ReplaceRules(_In_ const DREAMAV_WFP_TABLE_HEADER *header,
                             _In_reads_(header->Count) const DREAMAV_WFP_RULE *rules)
{
    RULE_TABLE *table, *old;
    KIRQL irql;
    UINT32 i, j;
    SIZE_T tableSize;
    NTSTATUS status = STATUS_SUCCESS;
    KeWaitForSingleObject(&g_UpdateLock, Executive, KernelMode, FALSE, NULL);
    if (header->Generation != DREAMAV_WFP_ANY_GENERATION && header->Generation != g_Table->Generation) {
        status = STATUS_REVISION_MISMATCH;
        goto exit;
    }
    tableSize = FIELD_OFFSET(RULE_TABLE, Entries) + (SIZE_T)header->Count * sizeof(RULE_ENTRY);
    table = ExAllocatePoolWithTag(NonPagedPoolNx, tableSize, WFP_TAG);
    if (table == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto exit;
    }
    RtlZeroMemory(table, tableSize);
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

static BOOLEAN IsV4Mapped(_In_ const FWP_VALUE0 *value)
{
    const UCHAR *bytes;
    if (value->type != FWP_BYTE_ARRAY16_TYPE || value->byteArray16 == NULL) return FALSE;
    bytes = value->byteArray16->byteArray16;
    return AllZero(bytes, 10) && bytes[10] == 0xff && bytes[11] == 0xff;
}

static UINT32 V4HostOrder(_In_reads_(4) const UCHAR *address)
{
    return ((UINT32)address[0] << 24) | ((UINT32)address[1] << 16) |
           ((UINT32)address[2] << 8) | address[3];
}

static BOOLEAN AddressMatches(UINT8 family, _In_reads_(16) const UCHAR *address,
                              UINT8 prefix, BOOLEAN prefixed, BOOLEAN mapped,
                              _In_ const FWP_VALUE0 *value)
{
    if (family == 4) {
        UINT32 actual;
        const UINT32 wanted = V4HostOrder(address);
        if (!mapped && value->type == FWP_UINT32) actual = value->uint32;
        else if (mapped && IsV4Mapped(value)) actual = V4HostOrder(value->byteArray16->byteArray16 + 12);
        else return FALSE;
        if (!prefixed) return wanted == actual;
        return prefix == 0 || ((wanted ^ actual) & (0xffffffffu << (32 - prefix))) == 0;
    }
    if (family == 6 && value->type == FWP_BYTE_ARRAY16_TYPE && value->byteArray16 != NULL) {
        const UCHAR *actual = value->byteArray16->byteArray16;
        if (!prefixed) return RtlCompareMemory(address, actual, 16) == 16;
        if (prefix != 0) {
            const UINT8 fullBytes = (UINT8)(prefix / 8);
            const UINT8 remainingBits = (UINT8)(prefix % 8);
            if (fullBytes && RtlCompareMemory(address, actual, fullBytes) != fullBytes) return FALSE;
            if (remainingBits) {
                const UCHAR mask = (UCHAR)(0xffu << (8 - remainingBits));
                if ((address[fullBytes] & mask) != (actual[fullBytes] & mask)) return FALSE;
            }
        }
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN MatchesRule(const DREAMAV_WFP_RULE *rule, const ALE_LAYER *layer,
                           const FWPS_INCOMING_VALUE0 *values, const FWPS_INCOMING_METADATA_VALUES0 *meta,
                           UINT8 protocol, BOOLEAN loopback, BOOLEAN mapped)
{
    const FWP_VALUE0 *localPort = &values[layer->LocalPort].value;
    const FWP_VALUE0 *remotePort = &values[layer->RemotePort].value;
    const FWP_VALUE0 *app = &values[layer->AppId].value;
    const BOOLEAN panel = (rule->Flags & DREAMAV_WFP_NETWORK_POLICY) != 0;
    const BOOLEAN useMapped = panel && rule->Family == 4 && mapped;
    const BOOLEAN prefixed = (rule->Flags & DREAMAV_WFP_PREFIXED) != 0;
    const UINT8 localPrefix = prefixed ? (UINT8)(rule->Reserved & 0xffu) : 0;
    const UINT8 remotePrefix = prefixed ? (UINT8)((rule->Reserved >> 8) & 0xffu) : 0;
    if (!(rule->Flags & DREAMAV_WFP_ENABLED) || rule->Direction != layer->Direction ||
        (panel && loopback) || (!panel && protocol != 6 && protocol != 17) ||
        (rule->Family != 0 && rule->Family != layer->Family && !useMapped) ||
        (rule->Protocol && rule->Protocol != protocol) ||
        (rule->ProcessId && (!(meta->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) ||
                             meta->processId != rule->ProcessId)) ||
        (rule->LocalPort && (localPort->type != FWP_UINT16 || localPort->uint16 != rule->LocalPort)) ||
        (rule->RemotePort && (remotePort->type != FWP_UINT16 || remotePort->uint16 != rule->RemotePort))) {
        return FALSE;
    }
    if ((rule->Flags & DREAMAV_WFP_LOCAL_ADDRESS) &&
        !AddressMatches(rule->Family, rule->LocalAddress, localPrefix, prefixed, useMapped,
                        &values[layer->LocalAddress].value)) return FALSE;
    if ((rule->Flags & DREAMAV_WFP_REMOTE_ADDRESS) &&
        !AddressMatches(rule->Family, rule->RemoteAddress, remotePrefix, prefixed, useMapped,
                        &values[layer->RemoteAddress].value)) return FALSE;
    return rule->AppIdBytes == 0 || (app->type == FWP_BYTE_BLOB_TYPE && app->byteBlob != NULL &&
        app->byteBlob->data != NULL && app->byteBlob->size == rule->AppIdBytes &&
        RtlCompareMemory(app->byteBlob->data, rule->AppId, rule->AppIdBytes) == rule->AppIdBytes);
}

static VOID CaptureAddress(UINT8 family, BOOLEAN mapped, _In_opt_ const FWP_VALUE0 *value,
                           _Out_writes_bytes_(16) UINT8 *output)
{
    RtlZeroMemory(output, 16);
    if (value == NULL) return;
    if (family == 4) {
        if (!mapped && value->type == FWP_UINT32) {
            const UINT32 actual = value->uint32;
            output[0] = (UINT8)(actual >> 24);
            output[1] = (UINT8)(actual >> 16);
            output[2] = (UINT8)(actual >> 8);
            output[3] = (UINT8)actual;
        } else if (mapped && IsV4Mapped(value)) {
            RtlCopyMemory(output, value->byteArray16->byteArray16 + 12, 4);
        }
    } else if (family == 6 && value->type == FWP_BYTE_ARRAY16_TYPE && value->byteArray16 != NULL) {
        RtlCopyMemory(output, value->byteArray16->byteArray16, 16);
    }
}

static VOID RecordBlockEvent(UINT32 ruleId, UINT32 ruleFlags, UINT8 action,
                             _In_ const ALE_LAYER *layer,
                             _In_ const FWPS_INCOMING_VALUE0 *values,
                             _In_ const FWPS_INCOMING_METADATA_VALUES0 *meta,
                             UINT8 protocol, BOOLEAN loopback, BOOLEAN mapped, UINT64 now)
{
    DREAMAV_WFP_EVENT event;
    const FWP_VALUE0 *app = &values[layer->AppId].value;
    KIRQL irql;

    RtlZeroMemory(&event, sizeof(event));
    event.Size = sizeof(event);
    event.RuleId = ruleId;
    event.RuleFlags = ruleFlags;
    event.Flags = (loopback ? DREAMAV_WFP_EVENT_FLAG_LOOPBACK : 0u) |
                  (mapped ? DREAMAV_WFP_EVENT_FLAG_V4_MAPPED : 0u);
    event.Direction = layer->Direction;
    event.Action = action;
    event.Family = layer->Family;
    event.Protocol = protocol;
    event.Time = now;
    event.ProcessId = (meta->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) ?
                      meta->processId : 0;
    CaptureAddress(layer->Family, mapped, &values[layer->LocalAddress].value, event.LocalAddress);
    CaptureAddress(layer->Family, mapped, &values[layer->RemoteAddress].value, event.RemoteAddress);
    if (values[layer->LocalPort].value.type == FWP_UINT16) {
        event.LocalPort = values[layer->LocalPort].value.uint16;
    }
    if (values[layer->RemotePort].value.type == FWP_UINT16) {
        event.RemotePort = values[layer->RemotePort].value.uint16;
    }
    if (app->type == FWP_BYTE_BLOB_TYPE && app->byteBlob != NULL && app->byteBlob->data != NULL) {
        UINT32 copied = app->byteBlob->size;
        event.AppIdTotal = copied;
        if (copied > DREAMAV_WFP_EVENT_APP_ID_BYTES) copied = DREAMAV_WFP_EVENT_APP_ID_BYTES;
        if (copied != 0) RtlCopyMemory(event.AppId, app->byteBlob->data, copied);
        event.AppIdBytes = copied;
    }

    KeAcquireSpinLock(&g_EventLock, &irql);
    event.Sequence = g_EventNextSequence;
    g_EventNextSequence += 1;
    g_Events[g_EventHead & (DREAMAV_WFP_MAX_EVENTS - 1)] = event;
    g_EventHead = (g_EventHead + 1) & (DREAMAV_WFP_MAX_EVENTS - 1);
    if (g_EventCount < DREAMAV_WFP_MAX_EVENTS) {
        g_EventCount += 1;
    } else {
        g_EventDropped += 1;
    }
    KeReleaseSpinLock(&g_EventLock, irql);
}

static BOOLEAN LeaseExpired(_In_ const LEASE_ENTRY *entry, UINT64 now)
{
    return entry->Active && entry->ExpiresAt != 0 && now >= entry->ExpiresAt;
}

static VOID DeactivateLeaseLocked(_Inout_ LEASE_ENTRY *entry)
{
    if (!entry->Active) return;
    entry->Active = FALSE;
    entry->LeaseId = 0;
    entry->Flags = 0;
    entry->AppIdBytes = 0;
    entry->ProcessId = 0;
    entry->CreatedAt = 0;
    entry->ExpiresAt = 0;
    entry->Matches = 0;
    entry->LastMatch = 0;
    RtlZeroMemory(entry->AppId, sizeof(entry->AppId));
    RtlZeroMemory(entry->Name, sizeof(entry->Name));
    if (g_LeaseActive > 0) g_LeaseActive -= 1;
}

static VOID PurgeExpiredLeasesLocked(UINT64 now)
{
    UINT32 i;
    if (g_Leases == NULL) return;
    for (i = 0; i < DREAMAV_WFP_MAX_LEASES; ++i) {
        if (LeaseExpired(&g_Leases[i], now)) DeactivateLeaseLocked(&g_Leases[i]);
    }
}

static LEASE_ENTRY *FindLeaseLocked(UINT32 leaseId)
{
    UINT32 i;
    if (g_Leases == NULL) return NULL;
    for (i = 0; i < DREAMAV_WFP_MAX_LEASES; ++i) {
        if (g_Leases[i].Active && g_Leases[i].LeaseId == leaseId) return &g_Leases[i];
    }
    return NULL;
}

static BOOLEAN MatchLease(_In_ const ALE_LAYER *layer, _In_ const FWPS_INCOMING_VALUE0 *values,
                          _In_ const FWPS_INCOMING_METADATA_VALUES0 *meta, UINT64 now,
                          _Out_ UINT32 *leaseId)
{
    const FWP_VALUE0 *app = &values[layer->AppId].value;
    const UINT64 pid = (meta->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) ?
                       meta->processId : 0;
    const UINT32 directionBit = layer->Direction == DREAMAV_WFP_OUTBOUND ?
                                DREAMAV_WFP_LEASE_OUTBOUND : DREAMAV_WFP_LEASE_INBOUND;
    KIRQL irql;
    UINT32 i;
    BOOLEAN matched = FALSE;

    *leaseId = 0;
    if (g_Leases == NULL) return FALSE;
    KeAcquireSpinLock(&g_LeaseLock, &irql);
    for (i = 0; i < DREAMAV_WFP_MAX_LEASES; ++i) {
        LEASE_ENTRY *entry = &g_Leases[i];
        if (!entry->Active) continue;
        if (LeaseExpired(entry, now)) {
            DeactivateLeaseLocked(entry);
            continue;
        }
        if (!(entry->Flags & directionBit)) continue;
        if (entry->ProcessId != 0 && entry->ProcessId != pid) continue;
        if (entry->AppIdBytes != 0) {
            if (app->type != FWP_BYTE_BLOB_TYPE || app->byteBlob == NULL ||
                app->byteBlob->data == NULL || app->byteBlob->size != entry->AppIdBytes ||
                RtlCompareMemory(app->byteBlob->data, entry->AppId, entry->AppIdBytes) != entry->AppIdBytes) {
                continue;
            }
        }
        *leaseId = entry->LeaseId;
        entry->Matches += 1;
        entry->LastMatch = now;
        matched = TRUE;
        break;
    }
    KeReleaseSpinLock(&g_LeaseLock, irql);
    return matched;
}

static NTSTATUS CreateLease(_In_ const DREAMAV_WFP_LEASE_CREATE *request,
                            _Out_ DREAMAV_WFP_LEASE_RESPONSE *response)
{
    KIRQL irql;
    LARGE_INTEGER now;
    LEASE_ENTRY *entry = NULL;
    UINT32 i, j, slot, candidate, attempt;

    if (request->Size != sizeof(*request) || request->Reserved != 0 ||
        (request->Flags != DREAMAV_WFP_LEASE_OUTBOUND &&
         request->Flags != DREAMAV_WFP_LEASE_INBOUND &&
         request->Flags != DREAMAV_WFP_LEASE_BOTH) ||
        request->TtlSeconds > DREAMAV_WFP_LEASE_TTL_MAX ||
        request->AppIdBytes > sizeof(request->AppId) ||
        (request->ProcessId == 0 && request->AppIdBytes == 0) ||
        !ValidNameText(request->Name) ||
        !AllZero(request->AppId + request->AppIdBytes, sizeof(request->AppId) - request->AppIdBytes)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (g_Leases == NULL) return STATUS_DEVICE_NOT_READY;

    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_LeaseLock, &irql);
    PurgeExpiredLeasesLocked((UINT64)now.QuadPart);
    slot = DREAMAV_WFP_MAX_LEASES;
    for (i = 0; i < DREAMAV_WFP_MAX_LEASES; ++i) {
        if (!g_Leases[i].Active) {
            slot = i;
            break;
        }
    }
    if (slot == DREAMAV_WFP_MAX_LEASES) {
        KeReleaseSpinLock(&g_LeaseLock, irql);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    candidate = g_LeaseNextId;
    if (candidate < DREAMAV_WFP_LEASE_ID_START || candidate >= DREAMAV_WFP_LEASE_ID_LIMIT) {
        candidate = DREAMAV_WFP_LEASE_ID_START;
    }
    for (attempt = 0; attempt < (DREAMAV_WFP_LEASE_ID_LIMIT - DREAMAV_WFP_LEASE_ID_START); ++attempt) {
        BOOLEAN used = FALSE;
        for (j = 0; j < DREAMAV_WFP_MAX_LEASES; ++j) {
            if (g_Leases[j].Active && g_Leases[j].LeaseId == candidate) {
                used = TRUE;
                break;
            }
        }
        if (!used) break;
        candidate += 1;
        if (candidate >= DREAMAV_WFP_LEASE_ID_LIMIT || candidate < DREAMAV_WFP_LEASE_ID_START) {
            candidate = DREAMAV_WFP_LEASE_ID_START;
        }
    }
    if (attempt == (DREAMAV_WFP_LEASE_ID_LIMIT - DREAMAV_WFP_LEASE_ID_START)) {
        KeReleaseSpinLock(&g_LeaseLock, irql);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    entry = &g_Leases[slot];
    RtlZeroMemory(entry, sizeof(*entry));
    entry->Active = TRUE;
    entry->LeaseId = candidate;
    entry->Flags = request->Flags;
    entry->AppIdBytes = request->AppIdBytes;
    entry->ProcessId = request->ProcessId;
    entry->CreatedAt = (UINT64)now.QuadPart;
    entry->ExpiresAt = request->TtlSeconds ?
        (UINT64)now.QuadPart + (UINT64)request->TtlSeconds * 10000000ULL : 0;
    if (request->AppIdBytes != 0) {
        RtlCopyMemory(entry->AppId, request->AppId, request->AppIdBytes);
    }
    RtlCopyMemory(entry->Name, request->Name, sizeof(entry->Name));
    g_LeaseNextId = candidate + 1;
    if (g_LeaseNextId >= DREAMAV_WFP_LEASE_ID_LIMIT || g_LeaseNextId < DREAMAV_WFP_LEASE_ID_START) {
        g_LeaseNextId = DREAMAV_WFP_LEASE_ID_START;
    }
    g_LeaseActive += 1;

    response->Size = sizeof(*response);
    response->Version = DREAMAV_WFP_ABI_VERSION;
    response->LeaseId = entry->LeaseId;
    response->Flags = entry->Flags;
    response->CreatedAt = entry->CreatedAt;
    response->ExpiresAt = entry->ExpiresAt;
    KeReleaseSpinLock(&g_LeaseLock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS QueryLeases(_Out_writes_bytes_(capacity) VOID *buffer, UINT32 capacity,
                            ULONG_PTR *written)
{
    DREAMAV_WFP_LEASE_HEADER *header = buffer;
    DREAMAV_WFP_LEASE_INFO *infos = (DREAMAV_WFP_LEASE_INFO *)(header + 1);
    KIRQL irql;
    LARGE_INTEGER now;
    UINT32 i, fit, count = 0;

    *written = 0;
    if (capacity < sizeof(*header)) return STATUS_BUFFER_TOO_SMALL;
    if (g_Leases == NULL) return STATUS_DEVICE_NOT_READY;
    RtlZeroMemory(header, sizeof(*header));
    fit = (capacity - (UINT32)sizeof(*header)) / (UINT32)sizeof(*infos);
    if (fit > DREAMAV_WFP_MAX_LEASES) fit = DREAMAV_WFP_MAX_LEASES;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_LeaseLock, &irql);
    PurgeExpiredLeasesLocked((UINT64)now.QuadPart);
    header->Size = sizeof(*header);
    header->Version = DREAMAV_WFP_ABI_VERSION;
    header->Capacity = DREAMAV_WFP_MAX_LEASES;
    header->NextLeaseId = g_LeaseNextId;
    for (i = 0; i < DREAMAV_WFP_MAX_LEASES && count < fit; ++i) {
        const LEASE_ENTRY *entry = &g_Leases[i];
        DREAMAV_WFP_LEASE_INFO *row = &infos[count];
        UINT32 copied;
        if (!entry->Active) continue;
        RtlZeroMemory(row, sizeof(*row));
        copied = entry->AppIdBytes > DREAMAV_WFP_LEASE_APP_ID_BYTES ?
                 DREAMAV_WFP_LEASE_APP_ID_BYTES : entry->AppIdBytes;
        row->Size = sizeof(*row);
        row->LeaseId = entry->LeaseId;
        row->Flags = entry->Flags;
        row->AppIdBytes = copied;
        row->ProcessId = entry->ProcessId;
        row->CreatedAt = entry->CreatedAt;
        row->ExpiresAt = entry->ExpiresAt;
        row->Matches = entry->Matches;
        row->LastMatch = entry->LastMatch;
        row->AppIdTotal = entry->AppIdBytes;
        if (copied != 0) RtlCopyMemory(row->AppId, entry->AppId, copied);
        RtlCopyMemory(row->Name, entry->Name, sizeof(row->Name));
        count += 1;
    }
    header->Count = count;
    *written = sizeof(*header) + (ULONG_PTR)count * sizeof(*infos);
    KeReleaseSpinLock(&g_LeaseLock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS ReleaseLease(_In_ const DREAMAV_WFP_LEASE_CONTROL *control)
{
    KIRQL irql;
    LARGE_INTEGER now;
    LEASE_ENTRY *entry;
    NTSTATUS status;

    if (control->Size != sizeof(*control) || control->TtlSeconds != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (g_Leases == NULL) return STATUS_DEVICE_NOT_READY;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_LeaseLock, &irql);
    PurgeExpiredLeasesLocked((UINT64)now.QuadPart);
    entry = FindLeaseLocked(control->LeaseId);
    if (entry == NULL) {
        status = STATUS_NOT_FOUND;
    } else {
        DeactivateLeaseLocked(entry);
        status = STATUS_SUCCESS;
    }
    KeReleaseSpinLock(&g_LeaseLock, irql);
    return status;
}

static NTSTATUS RenewLease(_In_ const DREAMAV_WFP_LEASE_CONTROL *control,
                           _Out_ DREAMAV_WFP_LEASE_RESPONSE *response)
{
    KIRQL irql;
    LARGE_INTEGER now;
    LEASE_ENTRY *entry;

    if (control->Size != sizeof(*control) || control->TtlSeconds == 0 ||
        control->TtlSeconds > DREAMAV_WFP_LEASE_TTL_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    if (g_Leases == NULL) return STATUS_DEVICE_NOT_READY;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_LeaseLock, &irql);
    PurgeExpiredLeasesLocked((UINT64)now.QuadPart);
    entry = FindLeaseLocked(control->LeaseId);
    if (entry == NULL) {
        KeReleaseSpinLock(&g_LeaseLock, irql);
        return STATUS_NOT_FOUND;
    }
    entry->ExpiresAt = (UINT64)now.QuadPart + (UINT64)control->TtlSeconds * 10000000ULL;
    response->Size = sizeof(*response);
    response->Version = DREAMAV_WFP_ABI_VERSION;
    response->LeaseId = entry->LeaseId;
    response->Flags = entry->Flags;
    response->CreatedAt = entry->CreatedAt;
    response->ExpiresAt = entry->ExpiresAt;
    KeReleaseSpinLock(&g_LeaseLock, irql);
    return STATUS_SUCCESS;
}

static VOID LeaseProcessNotify(_In_ HANDLE ParentId, _In_ HANDLE ProcessId, _In_ BOOLEAN Create)
{
    KIRQL irql;
    UINT32 i;
    UINT64 pid;

    UNREFERENCED_PARAMETER(ParentId);
    if (Create || ProcessId == NULL) return;
    if (!ExAcquireRundownProtection(&g_LeaseRundown)) return;
    if (g_Leases != NULL) {
        pid = (UINT64)(ULONG_PTR)ProcessId;
        KeAcquireSpinLock(&g_LeaseLock, &irql);
        for (i = 0; i < DREAMAV_WFP_MAX_LEASES; ++i) {
            if (g_Leases[i].Active && g_Leases[i].ProcessId == pid) {
                DeactivateLeaseLocked(&g_Leases[i]);
            }
        }
        KeReleaseSpinLock(&g_LeaseLock, irql);
    }
    ExReleaseRundownProtection(&g_LeaseRundown);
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
    if (layer != NULL && fixed->valueCount > layer->Flags && fixed->valueCount > layer->AppId) {
        const FWPS_INCOMING_VALUE0 *values = fixed->incomingValue;
        const FWP_VALUE0 *protocol = &values[layer->Protocol].value;
        const FWP_VALUE0 *flags = &values[layer->Flags].value;
        const BOOLEAN loopback = flags->type == FWP_UINT32 &&
                                 (flags->uint32 & FWP_CONDITION_FLAG_IS_LOOPBACK) != 0;
        const BOOLEAN mapped = layer->Family == 6 && IsV4Mapped(&values[layer->RemoteAddress].value);
        /* ALE layer identifies original authorization direction; a reauth
         * packet's direction need not be the same as the connection's. */
        if (protocol->type == FWP_UINT8) {
            LARGE_INTEGER now;
            UINT32 leaseId = 0;
            KeQuerySystemTime(&now);
            /* Ephemeral containment leases outrank the entire static table. */
            if (MatchLease(layer, values, meta, (UINT64)now.QuadPart, &leaseId)) {
                InterlockedIncrement64(&g_Matched);
                out->actionType = FWP_ACTION_BLOCK;
                out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                RecordBlockEvent(leaseId, DREAMAV_WFP_ENABLED | DREAMAV_WFP_RULE_FLAG_LEASE,
                                 DREAMAV_WFP_BLOCK, layer, values, meta,
                                 protocol->uint8, loopback, mapped, (UINT64)now.QuadPart);
            } else {
                table = ReferenceTable();
                if (table != NULL) {
                    for (i = 0; i < table->Count; ++i) {
                        RULE_ENTRY *entry = &table->Entries[table->Order[i]];
                        if (MatchesRule(&entry->Rule, layer, values, meta, protocol->uint8, loopback, mapped)) {
                            InterlockedIncrement64(&g_Matched);
                            InterlockedIncrement64(&entry->Matches);
                            InterlockedExchange64(&entry->LastMatch, now.QuadPart);
                            if (entry->Rule.Action == DREAMAV_WFP_BLOCK) {
                                out->actionType = FWP_ACTION_BLOCK;
                                out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                                RecordBlockEvent(entry->Rule.RuleId, entry->Rule.Flags, entry->Rule.Action,
                                                 layer, values, meta, protocol->uint8, loopback, mapped,
                                                 (UINT64)now.QuadPart);
                            }
                            break;
                        }
                    }
                    ExReleaseRundownProtection(&table->References);
                }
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
    /* Respect the universal sublayer. A DreamAV allow is just CONTINUE. */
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

static NTSTATUS QueryEvents(_In_ const DREAMAV_WFP_EVENT_QUERY *query,
                            _Out_writes_bytes_(capacity) VOID *buffer, UINT32 capacity,
                            ULONG_PTR *written)
{
    const DREAMAV_WFP_EVENT_QUERY local = *query;
    DREAMAV_WFP_EVENT_HEADER *header = buffer;
    DREAMAV_WFP_EVENT *events = (DREAMAV_WFP_EVENT *)(header + 1);
    UINT32 i, start, fit, limit;
    KIRQL irql;

    *written = 0;
    if (local.Size != sizeof(local) || local.Version != DREAMAV_WFP_ABI_VERSION ||
        local.Reserved != 0 || local.MaxCount > DREAMAV_WFP_MAX_EVENTS) {
        return STATUS_INVALID_PARAMETER;
    }
    if (capacity < sizeof(*header)) return STATUS_BUFFER_TOO_SMALL;
    RtlZeroMemory(header, sizeof(*header));
    header->Size = sizeof(*header);
    header->Version = DREAMAV_WFP_ABI_VERSION;
    header->Capacity = DREAMAV_WFP_MAX_EVENTS;
    fit = (capacity - (UINT32)sizeof(*header)) / (UINT32)sizeof(*events);
    limit = local.MaxCount == 0 ? fit : (local.MaxCount < fit ? local.MaxCount : fit);

    KeAcquireSpinLock(&g_EventLock, &irql);
    header->NextSequence = g_EventNextSequence;
    if (g_EventCount == 0) {
        header->OldestSequence = g_EventNextSequence;
    } else {
        start = (g_EventHead + DREAMAV_WFP_MAX_EVENTS - g_EventCount) &
                (DREAMAV_WFP_MAX_EVENTS - 1);
        header->OldestSequence = g_Events[start].Sequence;
        for (i = 0; i < g_EventCount && header->Count < limit; ++i) {
            const UINT32 index = (start + i) & (DREAMAV_WFP_MAX_EVENTS - 1);
            if (g_Events[index].Sequence <= local.AfterSequence) continue;
            events[header->Count] = g_Events[index];
            if (header->Count == 0) header->FirstSequence = events[0].Sequence;
            header->Count += 1;
        }
    }
    header->Dropped = g_EventDropped;
    *written = sizeof(*header) + (ULONG_PTR)header->Count * sizeof(DREAMAV_WFP_EVENT);
    KeReleaseSpinLock(&g_EventLock, irql);
    return STATUS_SUCCESS;
}

static VOID ClearEvents(VOID)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_EventLock, &irql);
    g_EventHead = 0;
    g_EventCount = 0;
    g_EventDropped = 0;
    KeReleaseSpinLock(&g_EventLock, irql);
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
    } else if (code == DREAMAV_WFP_CLEAR_EVENTS) {
        if (in != sizeof(*request) || request->Size != sizeof(*request) || out != 0) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            ClearEvents();
            status = STATUS_SUCCESS;
        }
    } else if (code == DREAMAV_WFP_GET_EVENTS) {
        if (in != sizeof(DREAMAV_WFP_EVENT_QUERY)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = QueryEvents((const DREAMAV_WFP_EVENT_QUERY *)request,
                                 irp->AssociatedIrp.SystemBuffer, out, &bytes);
        }
    } else if (code == DREAMAV_WFP_CONTAIN_LEASE) {
        const DREAMAV_WFP_LEASE_CREATE *create = (const DREAMAV_WFP_LEASE_CREATE *)request;
        if (in != sizeof(*create) || create->Size != sizeof(*create)) {
            status = STATUS_INVALID_PARAMETER;
        } else if (out < sizeof(DREAMAV_WFP_LEASE_RESPONSE)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = CreateLease(create, irp->AssociatedIrp.SystemBuffer);
            if (NT_SUCCESS(status)) bytes = sizeof(DREAMAV_WFP_LEASE_RESPONSE);
        }
    } else if (code == DREAMAV_WFP_RELEASE_LEASE) {
        const DREAMAV_WFP_LEASE_CONTROL *control = (const DREAMAV_WFP_LEASE_CONTROL *)request;
        if (in != sizeof(*control) || control->Size != sizeof(*control) || out != 0) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = ReleaseLease(control);
        }
    } else if (code == DREAMAV_WFP_RENEW_LEASE) {
        const DREAMAV_WFP_LEASE_CONTROL *control = (const DREAMAV_WFP_LEASE_CONTROL *)request;
        if (in != sizeof(*control) || control->Size != sizeof(*control)) {
            status = STATUS_INVALID_PARAMETER;
        } else if (out < sizeof(DREAMAV_WFP_LEASE_RESPONSE)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = RenewLease(control, irp->AssociatedIrp.SystemBuffer);
            if (NT_SUCCESS(status)) bytes = sizeof(DREAMAV_WFP_LEASE_RESPONSE);
        }
    } else if (code == DREAMAV_WFP_GET_LEASES) {
        if (in != sizeof(*request) || request->Size != sizeof(*request)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = QueryLeases(irp->AssociatedIrp.SystemBuffer, out, &bytes);
        }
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
        version->Flags = DREAMAV_WFP_CAP_POLICY | DREAMAV_WFP_CAP_EVENTS | DREAMAV_WFP_CAP_LEASES |
                         (NT_SUCCESS(version->EngineStatus) ? DREAMAV_WFP_READY : 0);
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
    if (g_ProcessNotifyRegistered) {
        (VOID)PsSetCreateProcessNotifyRoutine(LeaseProcessNotify, TRUE);
        g_ProcessNotifyRegistered = FALSE;
    }
    ExWaitForRundownProtectionRelease(&g_LeaseRundown);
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
    if (g_Leases != NULL) {
        ExFreePoolWithTag(g_Leases, WFP_TAG);
        g_Leases = NULL;
    }
    if (g_Device != NULL) IoDeleteDevice(g_Device);
}

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT driver, _In_ PUNICODE_STRING registryPath)
{
    NTSTATUS status;
    UNREFERENCED_PARAMETER(registryPath);
    KeInitializeSpinLock(&g_TableLock);
    KeInitializeSpinLock(&g_EventLock);
    KeInitializeSpinLock(&g_LeaseLock);
    ExInitializeRundownProtection(&g_LeaseRundown);
    KeInitializeMutex(&g_UpdateLock, 0);
    g_EventNextSequence = 1;
    g_LeaseNextId = DREAMAV_WFP_LEASE_ID_START;
    ExInitializeRundownProtection(&g_ClassifyRundown);
    ExInitializeRundownProtection(&g_IoRundown);
    g_Table = ExAllocatePoolWithTag(NonPagedPoolNx, FIELD_OFFSET(RULE_TABLE, Entries), WFP_TAG);
    if (g_Table == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(g_Table, FIELD_OFFSET(RULE_TABLE, Entries));
    ExInitializeRundownProtection(&g_Table->References);
    g_Leases = ExAllocatePoolWithTag(NonPagedPoolNx,
                                     DREAMAV_WFP_MAX_LEASES * sizeof(LEASE_ENTRY), WFP_TAG);
    if (g_Leases == NULL) {
        FreeTable(g_Table);
        g_Table = NULL;
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(g_Leases, DREAMAV_WFP_MAX_LEASES * sizeof(LEASE_ENTRY));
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
    if (NT_SUCCESS(status)) {
        status = PsSetCreateProcessNotifyRoutine(LeaseProcessNotify, FALSE);
        if (NT_SUCCESS(status)) g_ProcessNotifyRegistered = TRUE;
    }
    if (!NT_SUCCESS(status)) {
        Unload(driver);
        return status;
    }
    g_Device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
