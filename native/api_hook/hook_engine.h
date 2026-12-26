// DreamAV Native API Hook - minimal x64 inline hook engine (original implementation).
#pragma once

#include <windows.h>
#include <cstddef>
#include <cstdint>

struct HookEntry {
    const char* name = nullptr;
    void* target = nullptr;
    void* detour = nullptr;
    void* trampoline = nullptr;
    size_t stolen_len = 0;
    bool installed = false;
    unsigned char original[32]{};
};

// Resolve direct jump / import thunk stubs to the real function entry.
void* HookResolveTarget(void* address);

// Suspend all other threads once so a batch of hooks can be installed without
// taking a thread snapshot per hook. Returns nullptr if freezing is unavailable.
struct HookFreezeState;
HookFreezeState* HookFreezeBegin();
void HookFreezeEnd(HookFreezeState* state);

// Install an absolute-jump detour. Returns false if the prologue cannot be
// safely relocated (never partially patches the target on failure). When
// original_slot is non-null the trampoline pointer is published before the
// target is patched so a detour re-entered while freezing threads (for example
// NtResumeThread used by ThreadFreezer) can forward through it safely.
// If frozen is non-null the caller already suspended other threads via
// HookFreezeBegin() and HookInstall must not freeze them again.
bool HookInstall(HookEntry& hook, void** original_slot = nullptr,
                 HookFreezeState* frozen = nullptr);

// Restore original bytes. Trampoline memory is intentionally retained so a
// thread still returning through it cannot fault after uninstall.
void HookUninstall(HookEntry& hook, bool suspend_threads);