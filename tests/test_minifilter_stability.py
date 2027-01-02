"""Offline source contracts only. Never open a device or a filter port."""

import re
import unittest
from pathlib import Path

DRIVER = Path(__file__).resolve().parents[1] / "driver"
FILTER = (DRIVER / "DreamAVFilter" / "Filter.c").read_text(encoding="utf-8")
POLICY = (DRIVER / "DreamAVGuard" / "GuardPolicy.c").read_text(encoding="utf-8")


def body(name: str, source: str = FILTER) -> str:
    match = re.search(rf"\b{name}\s*\([^;{{}}]*\)\s*{{(.*?)\n}}", source, re.DOTALL)
    if not match:
        raise AssertionError(f"Missing definition of {name}")
    return match[1]


class MinifilterStability(unittest.TestCase):
    def assert_order(self, text: str, *parts: str) -> None:
        for part in parts:
            before, found, text = text.partition(part)
            self.assertTrue(found, f"Missing or out of order: {part}")

    def test_process_lookup_index_cannot_wrap_at_65536(self):
        self.assertIn("ULONG ProcessCount;", FILTER)
        lookup = body("DreamAVProcessAuthorizedLocked")
        self.assert_order(lookup, "ULONG index;", "index < Rule->ProcessCount", "++index")

    def test_instance_removal_frees_nested_allocations_in_both_sets(self):
        self.assert_order(body("DreamAVFreeAccessRule"), "ExFreePoolWithTag(Rule->Processes,",
                          "ExFreePoolWithTag(Rule,")
        self.assertIn("DreamAVFreeAccessRule(", body("DreamAVFreeAccessSetLocked"))
        self.assert_order(body("DreamAVRemoveInstanceRulesLocked"), "rule->Instance == Instance",
                          "DreamAVFreeAccessRule(rule)", "Set->Count = writeIndex")
        self.assert_order(body("DreamAVInstanceTeardownStart"), "DreamAVLock();", "->Detaching = TRUE",
                          "DreamAVRemoveInstanceRulesLocked(&g_AccessActive,",
                          "DreamAVRemoveInstanceRulesLocked(&g_AccessStaging,",
                          "++g_AccessGeneration", "DreamAVUnlock();")

    def test_detach_check_and_insertion_share_lock_and_context(self):
        self.assertIn("FltGetInstanceContext(instance, OutContext)", body("DreamAVResolveAccessInstance"))
        add = body("DreamAVAccessAddRule")
        self.assert_order(add, "&instance, &context)", "if (rule == NULL)", "FltReleaseContext(context)",
                          "FltObjectDereference(instance)", "DreamAVLock();", "->Detaching)",
                          "STATUS_FLT_INSTANCE_NOT_FOUND", "g_AccessStaging.Count++] = rule",
                          "DreamAVUnlock();", "FltReleaseContext(context)", "FltObjectDereference(instance)")

    def test_shutdown_excludes_new_connections_and_policy_changes(self):
        self.assert_order(body("DreamAVConnect"), "DreamAVLock();", "if (g_Unloading)",
                          "STATUS_DEVICE_BUSY", "connection->BackupOnly", "DreamAVUnlock();")
        self.assertIn("!g_Unloading && g_ProtectClient == Connection", body("DreamAVOwnsProtectionLocked"))
        for command in ("Begin", "AddRule", "AddProcess", "Commit", "Clear"):
            with self.subTest(command=command):
                self.assert_order(body("DreamAVAccess" + command), "DreamAVLock();",
                                  "DreamAVOwnsProtectionLocked(Connection)", "DreamAVUnlock();")
        self.assert_order(body("DriverEntry"), "FltStartFiltering(", "DreamAVFilterUnload(0)")
        self.assert_order(body("DreamAVFilterUnload"), "g_Unloading = TRUE", "DreamAVUnlock();",
                          "FltCloseCommunicationPort(", "FltUnregisterFilter(")

    def test_disconnect_drains_senders_outside_lock_before_freeing(self):
        self.assert_order(body("DreamAVDisconnect"), "g_Broker = NULL", "DreamAVUnlock();",
                          "FltCloseClientPort(g_Filter, &connection->Port)",
                          "ExWaitForRundownProtectionRelease(&connection->Rundown)",
                          "ObDereferenceObject(connection->Process)", "ExFreePoolWithTag(connection,")

    def test_guard_registry_lookup_failure_discards_output(self):
        self.assert_order(body("RegistryNotify", POLICY), "!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(",
                          "name = NULL;", "IsRegistryPath(name)",
                          "if (name != NULL) CmCallbackReleaseKeyObjectIDEx(name)")


if __name__ == "__main__":
    unittest.main()
