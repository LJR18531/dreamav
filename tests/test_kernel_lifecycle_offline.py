"""Source-level lifecycle checks only: no driver, device, SDK or compiler."""

import re
import unittest
from pathlib import Path

KERNEL = Path(__file__).resolve().parents[1] / "driver" / "DreamAVKernel"


def body(filename, name):
    source = (KERNEL / filename).read_text(encoding="utf-8")
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.DOTALL)
    match = re.search(rf"\b{name}\([^;{{]*\)\s*\{{(.*?)^\}}", source, re.MULTILINE | re.DOTALL)
    if not match:
        raise AssertionError(f"Missing {name}")
    return " ".join(match[1].split())


class KernelLifecycleTests(unittest.TestCase):
    def test_process_creation_totals_include_allocation_failure_but_not_exit(self):
        push = body("Queue.c", "DreamAVProcessQueuePush")
        capture, publish = push.split("KeAcquireSpinLock(&g_ProcessEventLock, &oldIrql);")
        self.assertNotIn("return;", capture)
        self.assertLess(capture.index("if (event != NULL)"), capture.index("event->Size"))
        self.assertNotIn("DreamAVCopyFixedUnicode", publish)
        self.assertTrue(publish.lstrip().startswith(
            "if ((ExtraFlags & DREAMAV_PROCESS_FLAG_EXIT) == 0) { g_ProcessAuditObserved++; "
            "if (Action == DREAMAV_ACTION_BLOCKED) { g_ProcessAuditBlocked++; } } "
            "if (event == NULL) { g_ProcessEventDropped++; "
            "KeReleaseSpinLock(&g_ProcessEventLock, oldIrql); return; }"))
        self.assertIn("g_ProcessEventCount--; g_ProcessEventDropped++;", publish)
        self.assertTrue(publish.endswith(
            "g_ProcessEventCount++; KeReleaseSpinLock(&g_ProcessEventLock, oldIrql); "
            "ExFreePoolWithTag(event, DREAMAV_TAG);"))

    def test_process_status_is_one_locked_snapshot(self):
        status = body("Queue.c", "DreamAVGetProcessAuditStatus")
        start = status.index("KeAcquireSpinLock(&g_ProcessEventLock,")
        end = status.index("KeReleaseSpinLock(&g_ProcessEventLock,")
        for field in ("TotalObserved", "TotalBlocked", "QueuedEvents", "DroppedEvents"):
            self.assertIn(f"Status->{field} =", status[start:end])

    def test_image_allocation_failure_and_overflow_share_one_drop_path(self):
        notify = body("Queue.c", "DreamAVImageNotify")
        capture, publish = notify.split("KeAcquireSpinLock(&g_ImageLock, &oldIrql);")
        self.assertNotIn("return;", capture.split("ExAllocatePoolWithTag(")[1])
        self.assertIn("if (event != NULL) { RtlZeroMemory(event,", capture)
        self.assertIn("DreamAVCopyUnicode(", capture)
        self.assertTrue(publish.lstrip().startswith(
            "if (event == NULL || g_ImageCount == DREAMAV_MAX_IMAGE_EVENTS) "
            "{ g_ImageDropped++; } else {"))
        self.assertTrue(publish.endswith(
            "g_ImageCount++; } KeReleaseSpinLock(&g_ImageLock, oldIrql); "
            "if (event != NULL) { ExFreePoolWithTag(event, DREAMAV_TAG); }"))

    def test_located_name_owned_even_when_string_buffer_is_null(self):
        path = body("Driver.c", "DreamAVGetCurrentProcessPath")
        self.assertIn("!NT_SUCCESS(SeLocateProcessImageName(PsGetCurrentProcess(), &name)) "
                      "|| name == NULL) { return; }", path)
        copy = path.split("if (name->Buffer != NULL) {")[1]
        self.assertNotIn("return;", copy)
        self.assertEqual(path.count("ExFreePool("), 1)
        self.assertTrue(copy.endswith("} ExFreePool(name);"))


if __name__ == "__main__":
    unittest.main()
