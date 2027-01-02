"""Offline source contracts only: no driver, device, or DreamAV imports."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "driver" / "DreamAVApiGuard"


def _function(source, name):
    # A top-level closing brace ends a function in these two translation units.
    text = (ROOT / source).read_text(encoding="utf-8")
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return text.split(name + "(", 1)[1].split("\n}", 1)[0]


class ApiGuardStabilityTests(unittest.TestCase):
    def test_in_place_prefix_removal_is_overlap_safe_and_terminated(self):
        body = _function("Driver.c", "ApigNormalizeImagePath")
        self.assertIn("ApigWideLength(Buffer + 4, Cch - 4)", body)
        self.assertRegex(body, r"RtlMoveMemory\(Buffer, Buffer \+ 4, length \* sizeof\(WCHAR\)\);"
                               r"\s*Buffer\[length\] = L'\\0';")

    def test_hive_name_query_uses_safe_handle_mode_and_owned_name(self):
        body = _function("Driver.c", "ApigGetFileHandlePath")
        before_ref, after_ref = body.split("ObReferenceObjectByHandle(")
        for check in ("KeGetCurrentIrql() != PASSIVE_LEVEL", "KeAreAllApcsDisabled()",
                      "IoGetTopLevelIrp() != NULL", "ExGetPreviousMode() == KernelMode",
                      "ObIsKernelHandle(FileHandle)", "? KernelMode : UserMode"):
            self.assertIn(check, before_ref)
        self.assertIn("*IoFileObjectType, accessMode,", after_ref)
        self.assertNotIn("fileObject->", body)
        self.assertRegex(after_ref, r"IoQueryFileDosDeviceName\(fileObject, &dosName\);"
                                    r"\s*ObDereferenceObject\(fileObject\);")
        self.assertLess(after_ref.index("&dosName->Name"), after_ref.index("ExFreePool(dosName)"))

    def test_legacy_registry_open_does_not_read_extended_fields(self):
        body = _function("Intercept.c", "ApigRegistryCallback")
        legacy, extended = body.split("case RegNtPreOpenKey:", 1)[1].split("case RegNtPreOpenKeyEx:", 1)
        self.assertIn("PREG_PRE_OPEN_KEY_INFORMATION", legacy)
        self.assertEqual(re.findall(r"info->(\w+)", legacy), ["CompleteName"])
        self.assertIn("info->DesiredAccess", extended.split("break;", 1)[0])

    def test_create_key_resolves_relative_root_object(self):
        body = _function("Intercept.c", "ApigRegistryCallback")
        create = body.split("case RegNtPreCreateKeyEx:", 1)[1].split("break;", 1)[0]
        self.assertIn("PREG_CREATE_KEY_INFORMATION_V1", create)
        self.assertIn("keyObject = info->RootObject;", create)
        self.assertIn("rawKeyName = info->CompleteName;", create)

    def test_process_access_thread_mask_maps_injection_and_token_rights(self):
        body = _function("Driver.c", "ApigFindProcessRule")
        self.assertIn("if (ThreadTarget && rule->AccessMask != 0)", body)
        self.assertIn("rule->AccessMask & DREAMAV_APIG_PROC_INJECTION_MASK", body)
        self.assertIn("effectiveMask |= DREAMAV_APIG_THREAD_SET_CONTEXT;", body)
        self.assertIn("rule->AccessMask & DREAMAV_APIG_PROC_DUP_HANDLE", body)
        self.assertIn("effectiveMask |= DREAMAV_APIG_THREAD_TOKEN_RIGHTS;", body)
        self.assertIn("effectiveMask &= allowedMask;", body)

    def test_thread_callback_returns_before_passive_only_work(self):
        body = _function("Intercept.c", "ApigThreadNotify")
        first_guard = body.split("return;", 1)[0]
        self.assertIn("KeGetCurrentIrql() != PASSIVE_LEVEL", first_guard)
        for call in ("ApigGetProcessImagePath(", "PsLookupProcessByProcessId(",
                     "RtlStringCchPrintfW(", "ApigFindThreadCreateRule("):
            self.assertGreater(body.index(call), len(first_guard))

    def test_nested_path_helpers_do_not_multiply_stack_buffers(self):
        notify = _function("Intercept.c", "ApigProcessNotify")
        convert = _function("Driver.c", "ApigDosPathToNative")
        full_path = r"\bWCHAR\s+\w+\[DREAMAV_APIG_MAX_PATTERN\]"
        for name in ("ApigObjectPreOperation", "ApigRegistryCallback", "ApigProcessNotify",
                     "ApigImageNotify", "ApigThreadNotify"):
            body = _function("Intercept.c", name)
            self.assertNotRegex(body, full_path)
            self.assertIn("paths = ApigAllocatePaths();", body)
            allocated = body.split("if (paths == NULL)", 1)[1].split("}", 1)[1]
            before, after = allocated.split("ExFreePoolWithTag(paths, DREAMAV_APIG_TAG);")
            self.assertNotRegex(before, r"\breturn\b")
        self.assertNotRegex(convert, full_path)
        self.assertIn("target.Buffer = Out;", convert)
        # A null command line must still overwrite the reused image scratch.
        self.assertIn("ApigCopyUnicode(extra, DREAMAV_APIG_MAX_PATTERN, CreateInfo->CommandLine);", notify)

    def test_callbacks_are_removed_before_freeing_the_event_ring(self):
        unload = _function("Driver.c", "ApigUnload")
        rollback = _function("Driver.c", "DriverEntry").split("IoCreateSymbolicLink(", 1)[1]
        for path in (unload, rollback):
            self.assertLess(path.index("ApigUnregisterInterceptors();"),
                            path.index("ExFreePoolWithTag(g_ApigEvents,"))

    def test_fixed_event_batch_is_initialized_before_taking_the_spinlock(self):
        dispatch = _function("Driver.c", "ApigDeviceControl").split(
            "case DREAMAV_APIG_IOCTL_GET_EVENTS:", 1)[1].split("case ", 1)[0]
        before, after = dispatch.split("ApigPopEvents(")
        self.assertIn("RtlCopyMemory(&input, buffer, sizeof(input));", before)
        self.assertIn("outputLength < sizeof(DREAMAV_APIG_EVENTS_OUTPUT)", before)
        self.assertIn("information = sizeof(DREAMAV_APIG_EVENTS_OUTPUT);", after)
        pop = _function("Driver.c", "ApigPopEvents")
        unlocked, locked = pop.split("KeAcquireSpinLock(")
        self.assertIn("RtlZeroMemory(Output, sizeof(*Output));", unlocked)
        self.assertIn("RtlCopyMemory(&Output->Events[count]", locked)

    def test_status_uses_one_rule_generation_and_one_mode_sample(self):
        body = _function("Driver.c", "ApigFillStatus")
        before, rest = body.split("ExAcquirePushLockShared(&g_ApigRuleLock);")
        locked, after = rest.split("ExReleasePushLockShared(&g_ApigRuleLock);")
        for field in ("g_ApigRuleGeneration", "g_ApigTypeRuleCount", "g_ApigRuleCount",
                      "g_ApigProcessRuleCount", "g_ApigRegistryRuleCount", "g_ApigProcessCreateRuleCount"):
            self.assertIn(field, locked)
            self.assertNotIn(field, before + after)
        self.assertEqual(body.count("ApigBlockOwnerMask()"), 1)
        self.assertIn("Status->BlockOwnerMask & (1u << Owner)", body)
        self.assertNotIn("g_ApigOwnerModes", body)

    def test_events_reuse_each_matches_decision_after_a_mode_change(self):
        for name in ("ApigObjectPreOperation", "ApigRegistryCallback", "ApigProcessNotify"):
            with self.subTest(callback=name):
                body = _function("Intercept.c", name)
                decide, report = body.split("for (owner = 0; owner < matchCount; owner++)")
                self.assertEqual(body.count("g_ApigOwnerModes"), 1)
                self.assertRegex(decide, r"matchBlocked\[matchCount\] = ruleAction == DREAMAV_APIG_ACTION_BLOCK &&"
                                         r"\s*ApigRead32\(&g_ApigOwnerModes\[owner\]\) == DREAMAV_APIG_MODE_BLOCK;")
                self.assertIn("if (matchBlocked[matchCount])", decide)
                self.assertIn("matchBlocked[owner]", report)
                self.assertIn("DREAMAV_APIG_EVENT_FLAG_WOULD_BLOCK", report)

    def test_concurrent_anchor_updates_recheck_the_observed_owner(self):
        body = _function("Driver.c", "ApigSetAnchor")
        loop, commit = body.split("do {", 1)[1].split("} while (", 1)
        self.assertIn("anchor = ApigRead32(&g_ApigAnchorPid[owner]);", loop)
        self.assertIn("anchor != 0 && anchor != current", loop)
        self.assertRegex(commit, r"InterlockedCompareExchange\(&g_ApigAnchorPid\[owner\],"
                                 r"\s*\(LONG\)Input->ProcessId, \(LONG\)anchor\) != anchor")


if __name__ == "__main__":
    unittest.main()
