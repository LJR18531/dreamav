// DreamAV Native API Hook - public C ABI.
#pragma once

#include <windows.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(DREAMAV_API_HOOK_EXPORTS)
#define DREAMAV_API_HOOK_API __declspec(dllexport)
#else
#define DREAMAV_API_HOOK_API
#endif

#pragma pack(push, 8)
typedef struct DreamAVApiHookStatus {
    uint32_t size;
    uint32_t hooks_installed;
    uint32_t hooks_failed;
    uint32_t connected;
    uint32_t fail_closed;
    uint64_t calls_intercepted;
    uint64_t ipc_allows;
    uint64_t ipc_blocks;
    uint64_t ipc_errors;
    uint64_t fail_open_allows;
    uint64_t fail_closed_blocks;
    wchar_t last_error[256];
} DreamAVApiHookStatus;
#pragma pack(pop)

// Starts hooks using an INI file. If config_path is NULL the DLL directory's
// DreamAVApiHook.ini is used. Returns 0 when at least one hook is installed.
DREAMAV_API_HOOK_API int __stdcall DreamAVApiHookStart(const wchar_t* config_path);

// Restores every installed hook and closes the loader session. Returns 0.
DREAMAV_API_HOOK_API int __stdcall DreamAVApiHookStop(void);

// Fills a status snapshot. status->size must be set to sizeof(DreamAVApiHookStatus).
DREAMAV_API_HOOK_API int __stdcall DreamAVApiHookGetStatus(DreamAVApiHookStatus* status);

// Returns a static UTF-8 version string.
DREAMAV_API_HOOK_API const char* __stdcall DreamAVApiHookVersion(void);

#ifdef __cplusplus
}
#endif