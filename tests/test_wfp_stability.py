"""Offline source invariants for the WFP callback and packet-buffer lifetimes."""

import re
from pathlib import Path

WFP = Path(__file__).resolve().parents[1] / "driver" / "DreamAVWfp"
SOURCE = (WFP / "Driver.c").read_text(encoding="utf-8")


def _body(name: str) -> str:
    match = re.search(rf"^static [^(;\n]+\b{name}\([^;{{]*\)\s*\{{(.*?)^}}", SOURCE, re.MULTILINE | re.DOTALL)
    assert match, f"missing WFP routine: {name}"
    return match.group(1)


def _ordered(body: str, *operations: str) -> None:
    cursor = 0
    for operation in operations:
        index = body.find(operation, cursor)
        assert index != -1, f"missing or out of order: {operation}"
        cursor = index + len(operation)


def test_packet_copy_respects_net_buffer_start_and_short_reads():
    copy = _body("CopyPacketData")
    _ordered(copy, "NET_BUFFER_DATA_LENGTH(buffer)", "if (total > capacity) total = capacity;",
             "if (total == 0) return 0;", "NdisGetDataBuffer(buffer, total, output, 1, 0)",
             "if (data == NULL) return 0;", "if (data != output) RtlCopyMemory(output, data, total)")
    assert "MmGetMdlByteOffset" not in copy and "NET_BUFFER_FIRST_MDL" not in copy
    assert "ndis.lib" in (WFP / "DreamAVWfp.vcxproj").read_text(encoding="utf-8").lower()


def test_url_stats_follow_the_referenced_generation_during_replacement():
    _ordered(_body("ReplaceUrlFilter"), "RtlZeroMemory(table, size)", "g_UrlTable = table;",
             "KeReleaseSpinLock", "FreeUrlTable(old)")
    _ordered(_body("PacketClassify"), "urlTable = ReferenceUrlTable()", "UrlInspectPacket(urlTable,",
             "ExReleaseRundownProtection(&urlTable->References)")
    _ordered(_body("StreamClassify"), "urlTable = ReferenceUrlTable()", "if (urlTable != NULL)",
             "InterlockedIncrement64(&urlTable->HttpBlocked)",
             "ExReleaseRundownProtection(&urlTable->References)")
    packet = _body("UrlInspectPacket")
    query = _body("QueryUrlFilterToBuffer")
    for field in ("Inspected", "DnsBlocked", "TlsBlocked", "HttpBlocked"):
        assert f"g_Url{field}" not in SOURCE
        assert f"InterlockedIncrement64(&table->{field})" in packet
        _ordered(query, "table = ReferenceUrlTable()", "status->Generation = table->Generation;",
                 f"status->{field} = (UINT64)InterlockedCompareExchange64(&table->{field}, 0, 0)",
                 "ExReleaseRundownProtection(&table->References)")


def test_buffered_lease_reply_does_not_overwrite_a_live_request():
    dispatch = _body("Dispatch")
    create = dispatch.split("code == DREAMAV_WFP_CONTAIN_LEASE)", 1)[1].split(
        "code == DREAMAV_WFP_RELEASE_LEASE)", 1)[0]
    _ordered(create, "out < sizeof(DREAMAV_WFP_LEASE_RESPONSE)",
             "DREAMAV_WFP_LEASE_RESPONSE reply = { 0 };", "status = CreateLease(create, &reply);",
             "if (NT_SUCCESS(status))", "RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, &reply, sizeof(reply))",
             "bytes = sizeof(reply);")
    assert "CreateLease(create, irp->AssociatedIrp.SystemBuffer)" not in SOURCE


def test_flow_rollback_and_delete_share_one_retirement_path():
    track = _body("TrackFlow")
    _ordered(track, "flow->Refs = 1;", "ExAcquireRundownProtection(&g_FlowRundown)",
             "InterlockedIncrement(&flow->Refs)", "InsertTailList", "KeReleaseSpinLock",
             "FwpsFlowAssociateContext0", "if (status != STATUS_SUCCESS)", "RetireFlow(flow);",
             "ReleaseFlow(flow);")
    assert "RetireFlow(" in _body("FlowDelete")
    _ordered(track, "} else {", "dropped = TRUE;", "if (dropped)",
             "ExFreePoolWithTag(flow, WFP_TAG);", "return;", "FwpsFlowAssociateContext0")
    assert "ExFreePoolWithTag" not in track.split("FwpsFlowAssociateContext0", 1)[1]
    assert SOURCE.count("ExFreePoolWithTag(flow,") == 2
    _ordered(_body("ReleaseFlow"), "InterlockedDecrement(&flow->Refs) == 0", "ExFreePoolWithTag(flow,")
    _ordered(_body("RetireFlow"), "KeAcquireSpinLock", "if (flow->Deleted)", "flow->Deleted = 1;",
             "RemoveEntryList", "KeReleaseSpinLock", "ReleaseFlow(flow);",
             "ExReleaseRundownProtection(&g_FlowRundown)")


def test_unload_keeps_delete_callbacks_live_until_pending_flows_drain():
    drain = _body("RemoveAllFlowContexts")
    assert "ExAllocate" not in drain and "FlushRemainingFlows" not in SOURCE
    _ordered(drain, "static FLOW_CONTEXT *batch[", "KeAcquireSpinLock", "InterlockedIncrement(&flow->Refs)",
             "KeReleaseSpinLock", "FwpsFlowRemoveContext0", "STATUS_PENDING", "ReleaseFlow(flow);",
             "ExWaitForRundownProtectionRelease(&g_FlowRundown)")
    assert "ExAcquireRundownProtection" not in _body("FlowDelete")
    _ordered(_body("Unload"), "ExWaitForRundownProtectionRelease(&g_IoRundown)",
             "ExWaitForRundownProtectionRelease(&g_ClassifyRundown)", "RemoveAllFlowContexts();",
             "UnregisterCallout(g_FlowCalloutIds", "ExDeleteNPagedLookasideList", "IoDeleteDevice")


def test_callout_rollback_does_not_return_with_a_live_callback():
    _ordered(_body("RegisterLayerCallout"), "FwpsCalloutRegister0(g_Device, &runtime, &registeredId)",
             "if (!NT_SUCCESS(status)) return status;", "*calloutId = registeredId;", "FwpmCalloutAdd0")
    unregister = _body("UnregisterCallout")
    _ordered(unregister, "if (calloutId == 0) return;", "for (;;)", "FwpsCalloutUnregisterById0",
             "status == STATUS_SUCCESS || status == STATUS_FWP_CALLOUT_NOT_FOUND) return;",
             "FwpsCalloutUnregisterByKey0",
             "keyStatus == STATUS_SUCCESS || keyStatus == STATUS_FWP_CALLOUT_NOT_FOUND) return;",
             "attempt % 60", "DbgPrintEx", "KeDelayExecutionThread")
    assert unregister.count("return;") == 3 and "break;" not in unregister
