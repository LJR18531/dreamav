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

// Install an absolute-jump detour. Returns false if the prologue cannot be
// safely relocated (never partially patches the target on failure).
bool HookInstall(HookEntry& hook);

// Restore original bytes. Trampoline memory is intentionally retained so a
// thread still returning through it cannot fault after uninstall.
void HookUninstall(HookEntry& hook, bool suspend_threads);