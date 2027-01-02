"""Static minifilter contracts: no driver, device, port, or Windows API calls."""

import re
import unittest
from pathlib import Path

SOURCE = (Path(__file__).resolve().parents[1] / "driver/DreamAVFilter/Filter.c").read_text(encoding="utf-8")


def body(name: str) -> str:
    match = re.search(rf"\b{name}\s*\([^;{{}}]*\)\s*{{(.*?)\n}}", SOURCE, re.DOTALL)
    if not match:
        raise AssertionError(f"Missing definition: {name}")
    return " ".join(re.sub(r"/\*.*?\*/|//[^\n]*", "", match[1], flags=re.DOTALL).split())


class FilterLifecycleOffline(unittest.TestCase):
    def ordered(self, text: str, *parts: str) -> None:
        for part in parts:
            _, found, text = text.partition(part)
            self.assertTrue(found, f"Missing or out of order: {part}")

    def test_backup_skips_broker_even_in_a_worker_context(self):
        self.ordered(body("DreamAVReferenceBackup"), "DreamAVLock();", "!g_Unloading",
                     "FltGetRequestorProcess(Data) != g_BackupClient->Process &&",
                     "PsGetCurrentProcess() != g_BackupClient->Process &&",
                     "ExAcquireRundownProtection(&g_BackupClient->Rundown)", "DreamAVUnlock();")

    def test_backup_rejects_timeout_disconnect_unload_and_changed_policy(self):
        self.ordered(body("DreamAVBackupPathIsProtected"), "DreamAVLock();",
                     "DreamAVAccessRuleMatchesPath(", "*Generation = g_AccessGeneration;",
                     "matched = TRUE;", "DreamAVUnlock();")
        send = body("DreamAVSendBackupRequest")
        self.ordered(send, "DreamAVReferenceBackup(Data)", "if (connection == NULL) return FALSE;",
                     "DreamAVBackupPathIsProtected(&pathName, &generation)",
                     "FltSendMessage(g_Filter, &connection->Port,", "&replyLength, &timeout)",
                     "status == STATUS_SUCCESS && replyLength == sizeof(reply)",
                     "reply.RequestId == requestId", "reply.Decision == DREAMAV_DECISION_BLOCK",
                     "DreamAVLock();", "block = !g_Unloading && g_BackupClient == connection &&",
                     "ReadULongAcquire(&g_AccessEnabled) != 0 && g_AccessGeneration == generation;",
                     "DreamAVUnlock();", "ExFreePoolWithTag(request,",
                     "ExReleaseRundownProtection(&connection->Rundown);", "return block;")
        referenced = send.partition("if (connection == NULL) return FALSE;")[2]
        self.assertNotIn("return ", referenced.partition("ExReleaseRundownProtection")[0])

    def test_startup_failure_unwinds_only_successful_ports(self):
        self.ordered(body("DreamAVCreatePort"), "FltCreateCommunicationPort(g_Filter, &created,",
                     "*Port = NT_SUCCESS(status) ? created : NULL;", "return status;")
        entry = body("DriverEntry")
        self.ordered(entry, "FltFreeSecurityDescriptor(security);", "FltStartFiltering(g_Filter)",
                     "if (!NT_SUCCESS(status))", "DreamAVFilterUnload(0)")
        unload = body("DreamAVFilterUnload")
        for port in ("g_ServerPort", "g_StatusPort", "g_ProtectPort", "g_BackupPort"):
            with self.subTest(port=port):
                self.assertIn(f", &{port}, security,", entry)
                self.ordered(unload, "g_Unloading = TRUE;", "DreamAVUnlock();", f"if ({port} != NULL)",
                             f"FltCloseCommunicationPort({port});", f"{port} = NULL;", "FltUnregisterFilter(")

    def test_io_stays_synchronous_and_draining_create_does_not_send(self):
        for op in ("Write", "SetInformation", "SetSecurity", "SetEa", "Create"):
            pre = body("DreamAVPre" + op)
            forward = "WITH_CALLBACK" if op == "Create" else "NO_CALLBACK"
            self.ordered(pre, "*CompletionContext = NULL;", "FLT_PREOP_SUCCESS_" + forward)
            self.assertNotIn("FLT_PREOP_PENDING", pre)
        self.ordered(body("DreamAVPostCreate"), "!(Flags & FLTFL_POST_OPERATION_DRAINING)",
                     "NT_SUCCESS(Data->IoStatus.Status)", "Data->IoStatus.Status != STATUS_REPARSE",
                     "DreamAVSendFileEvent(", "return FLT_POSTOP_FINISHED_PROCESSING;")


if __name__ == "__main__":
    unittest.main()
