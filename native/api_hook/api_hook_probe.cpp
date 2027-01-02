// DreamAV Native API Hook - end-to-end probe used by automated tests.
#include "dreamav_api_hook.h"

#include <windows.h>
#include <winternl.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

std::wstring ModuleDir() {
    wchar_t path[1024]{};
    const DWORD length = GetModuleFileNameW(nullptr, path, 1024);
    std::wstring result(path, length);
    const size_t slash = result.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        result.resize(slash);
    }
    return result;
}

bool WriteUtf8(const std::wstring& path, const std::string& content) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD wrote = 0;
    const bool ok = WriteFile(file, content.data(), static_cast<DWORD>(content.size()), &wrote,
                              nullptr) && wrote == content.size();
    CloseHandle(file);
    return ok;
}

std::string ToUtf8(const std::wstring& text) {
    if (text.empty()) {
        return {};
    }
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size,
                        nullptr, nullptr);
    return out;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring pipe = L"\\\\.\\pipe\\DreamAV.ApiHookProbe";
    std::wstring peer_id;
    std::wstring secret_hex;
    std::wstring operation = L"write";
    int timeout_ms = 400;
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::wstring key = argv[i];
        if (key == L"--pipe") pipe = argv[i + 1];
        else if (key == L"--peer") peer_id = argv[i + 1];
        else if (key == L"--secret-hex") secret_hex = argv[i + 1];
        else if (key == L"--operation") operation = argv[i + 1];
        else if (key == L"--timeout-ms") timeout_ms = _wtoi(argv[i + 1]);
    }
    if (peer_id.empty() || secret_hex.empty()) {
        std::fwprintf(stderr, L"usage: api_hook_probe --pipe <name> --peer <id> "
                              L"--secret-hex <hex> [--operation write|alloc|heapgrow|regset|process|token|tokenpriv|tokeninfo|ntwrite|ntregset|pipeopen|pipecreate|ntpipe|terminate|ntterminate|regdelete|regdeletekey|ntregdelete|ntregdeletekey|driverload|deletefile|movefile|fileinfo|ntfileinfo|devopen|rawdriveopen|rawntopen|rawntpart|deviceio|ntdeviceio|ntfslock|ntfsdismount|devicewrite|ntdevicewrite|ntwritegather|devmapwrite|ntsectionex|dupdevicewrite|reldevicewrite|driverunload|ldrload|ldrloadrel|ldrloadcwd|ldrloadpath|setdlldir|adddlldir|setdefaultdlldirs|ntcreateprocessex|hardlink|symlink|allocvmex|mapviewex|unmapviewex|ntcreatethread|apcex|apcex2|queuedapc2|wow64setctx|wow64suspend|ntalertresume|ntsuspendproc|ntresumeproc|rtlreflection|ntcreateprocess|threadhide|section|regcreate|regsetkey]\n");
        return 2;
    }

    // Create a suspended child before hooks are installed.
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    wchar_t child_cmd[] = L"cmd.exe /c exit";
    const BOOL child_ok = CreateProcessW(nullptr, child_cmd, nullptr, nullptr, FALSE,
                                         CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr,
                                         &startup, &child);
    if (!child_ok) {
        std::printf("{\"error\":\"spawn_child_failed\",\"last_error\":%lu}\n", GetLastError());
        return 3;
    }

    const std::wstring dll_path = ModuleDir() + L"\\DreamAVApiHook.dll";
    HMODULE module = LoadLibraryW(dll_path.c_str());
    if (module == nullptr) {
        std::printf("{\"error\":\"load_dll_failed\",\"last_error\":%lu}\n", GetLastError());
        TerminateProcess(child.hProcess, 1);
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
        return 4;
    }
    using StartFn = int(__stdcall*)(const wchar_t*);
    using StopFn = int(__stdcall*)();
    using StatusFn = int(__stdcall*)(DreamAVApiHookStatus*);
    auto start_fn = reinterpret_cast<StartFn>(reinterpret_cast<void*>(
        GetProcAddress(module, "DreamAVApiHookStart")));
    auto stop_fn = reinterpret_cast<StopFn>(reinterpret_cast<void*>(
        GetProcAddress(module, "DreamAVApiHookStop")));
    auto status_fn = reinterpret_cast<StatusFn>(reinterpret_cast<void*>(
        GetProcAddress(module, "DreamAVApiHookGetStatus")));
    if (start_fn == nullptr || stop_fn == nullptr || status_fn == nullptr) {
        std::printf("{\"error\":\"missing_exports\"}\n");
        FreeLibrary(module);
        TerminateProcess(child.hProcess, 1);
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
        return 5;
    }

    wchar_t temp_dir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, temp_dir);
    const std::wstring config_path = std::wstring(temp_dir) + L"DreamAVApiHookProbe_"
        + std::to_wstring(GetCurrentProcessId()) + L".ini";
    const std::string config =
        "pipe=" + ToUtf8(pipe) + "\n"
        "peer_id=" + ToUtf8(peer_id) + "\n"
        "secret_hex=" + ToUtf8(secret_hex) + "\n"
        "timeout_ms=" + std::to_string(timeout_ms) + "\n"
        "connect_timeout_ms=1000\n"
        "fail_mode=open\n";
    if (!WriteUtf8(config_path, config)) {
        std::printf("{\"error\":\"write_config_failed\"}\n");
        FreeLibrary(module);
        TerminateProcess(child.hProcess, 1);
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
        return 6;
    }

    const int start_code = start_fn(config_path.c_str());
    BOOL ok = FALSE;
    DWORD last_error = 0;
    std::wstring cleanup_file1;
    std::wstring cleanup_file2;
    std::wstring cleanup_key1;
    std::wstring cleanup_key2;
    if (start_code == 0) {
        if (operation == L"alloc") {
            SIZE_T size = 0x1000;
            void* memory = VirtualAllocEx(child.hProcess, nullptr, size, MEM_COMMIT | MEM_RESERVE,
                                          PAGE_READWRITE);
            ok = memory != nullptr;
            last_error = ok ? 0 : GetLastError();
            if (ok) {
                VirtualFreeEx(child.hProcess, memory, 0, MEM_RELEASE);
            }
        } else if (operation == L"allocvmex" || operation == L"mapviewex" ||
                   operation == L"unmapviewex" || operation == L"ntcreatethread" ||
                   operation == L"apcex" || operation == L"apcex2" ||
                   operation == L"queuedapc2" || operation == L"wow64setctx" ||
                   operation == L"wow64suspend" || operation == L"ntalertresume" ||
                   operation == L"ntsuspendproc" || operation == L"ntresumeproc") {
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto resolve = [ntdll](const char* name) -> FARPROC {
                return ntdll != nullptr ? GetProcAddress(ntdll, name) : nullptr;
            };
            auto status_to_error = [](NTSTATUS status, bool success) -> DWORD {
                return status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (success ? 0 : static_cast<DWORD>(status));
            };
            if (operation == L"allocvmex") {
                using Fn = NTSTATUS(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, ULONG, PVOID,
                                            ULONG);
                auto fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(
                    resolve("NtAllocateVirtualMemoryEx")));
                if (fn == nullptr) {
                    last_error = ERROR_PROC_NOT_FOUND;
                } else {
                    PVOID base = nullptr;
                    SIZE_T size = 0x1000;
                    const NTSTATUS status = fn(child.hProcess, &base, &size,
                                               MEM_COMMIT | MEM_RESERVE,
                                               PAGE_EXECUTE_READWRITE, nullptr, 0);
                    ok = status >= 0;
                    last_error = status_to_error(status, ok);
                    if (ok && base != nullptr) {
                        VirtualFreeEx(child.hProcess, base, 0, MEM_RELEASE);
                    }
                }
            } else if (operation == L"mapviewex") {
                using Fn = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID*, PLARGE_INTEGER, PSIZE_T,
                                            ULONG, ULONG, PVOID, ULONG);
                auto fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(
                    resolve("NtMapViewOfSectionEx")));
                if (fn == nullptr) {
                    last_error = ERROR_PROC_NOT_FOUND;
                } else {
                    PVOID base = nullptr;
                    SIZE_T size = 0x1000;
                    HANDLE fake_section = reinterpret_cast<HANDLE>(
                        static_cast<ULONG_PTR>(0x1234));
                    const NTSTATUS status = fn(fake_section, child.hProcess, &base, nullptr,
                                               &size, 0, PAGE_EXECUTE_READWRITE, nullptr, 0);
                    ok = status >= 0;
                    last_error = status_to_error(status, ok);
                }
            } else if (operation == L"unmapviewex") {
                using Fn = NTSTATUS(NTAPI*)(HANDLE, PVOID, ULONG);
                auto fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(
                    resolve("NtUnmapViewOfSectionEx")));
                if (fn == nullptr) {
                    last_error = ERROR_PROC_NOT_FOUND;
                } else {
                    const NTSTATUS status = fn(child.hProcess, nullptr, 0);
                    ok = status >= 0;
                    last_error = status_to_error(status, ok);
                }
            } else if (operation == L"ntcreatethread") {
                using Fn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE,
                                            PVOID, PCONTEXT, PVOID, BOOLEAN);
                auto fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(
                    resolve("NtCreateThread")));
                if (fn == nullptr) {
                    last_error = ERROR_PROC_NOT_FOUND;
                } else {
                    HANDLE thread_handle = nullptr;
                    const NTSTATUS status = fn(&thread_handle, 0x1FFFFFu, nullptr,
                                               child.hProcess, nullptr, nullptr, nullptr, TRUE);
                    ok = status >= 0;
                    last_error = status_to_error(status, ok);
                    if (thread_handle != nullptr) {
                        CloseHandle(thread_handle);
                    }
                }
            } else if (operation == L"apcex" || operation == L"apcex2") {
                NTSTATUS status = static_cast<NTSTATUS>(0xC0000002u);
                if (operation == L"apcex") {
                    using Fn = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID, PVOID, PVOID, PVOID);
                    auto fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(
                        resolve("NtQueueApcThreadEx")));
                    if (fn == nullptr) {
                        last_error = ERROR_PROC_NOT_FOUND;
                    } else {
                        status = fn(child.hThread, nullptr,
                                    reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(0x1000)),
                                    nullptr, nullptr, nullptr);
                    }
                } else {
                    using Fn = NTSTATUS(NTAPI*)(HANDLE, HANDLE, ULONG, PVOID, PVOID, PVOID,
                                                PVOID);
                    auto fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(
                        resolve("NtQueueApcThreadEx2")));
                    if (fn == nullptr) {
                        last_error = ERROR_PROC_NOT_FOUND;
                    } else {
                        status = fn(child.hThread, nullptr, 0,
                                    reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(0x1000)),
                                    nullptr, nullptr, nullptr);
                    }
                }
                if (last_error != ERROR_PROC_NOT_FOUND) {
                    ok = status >= 0;
                    last_error = status_to_error(status, ok);
                }
            } else if (operation == L"queuedapc2") {
                HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
                using Fn = BOOL(WINAPI*)(PAPCFUNC, HANDLE, ULONG_PTR, DWORD);
                auto fn = kernel32 != nullptr
                    ? reinterpret_cast<Fn>(reinterpret_cast<void*>(
                          GetProcAddress(kernel32, "QueueUserAPC2")))
                    : nullptr;
                if (fn == nullptr) {
                    last_error = ERROR_PROC_NOT_FOUND;
                } else {
                    ok = fn(reinterpret_cast<PAPCFUNC>(
                                static_cast<ULONG_PTR>(0x1000)),
                            child.hThread, 0, 0) != FALSE;
                    last_error = ok ? 0 : GetLastError();
                }
            } else if (operation == L"wow64setctx") {
                HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
                using Fn = BOOL(WINAPI*)(HANDLE, const void*);
                auto fn = kernel32 != nullptr
                    ? reinterpret_cast<Fn>(reinterpret_cast<void*>(
                          GetProcAddress(kernel32, "Wow64SetThreadContext")))
                    : nullptr;
                if (fn == nullptr) {
                    last_error = ERROR_PROC_NOT_FOUND;
                } else {
                    ok = fn(child.hThread, nullptr) != FALSE;
                    last_error = ok ? 0 : GetLastError();
                }
            } else if (operation == L"wow64suspend") {
                HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
                using Fn = DWORD(WINAPI*)(HANDLE);
                auto fn = kernel32 != nullptr
                    ? reinterpret_cast<Fn>(reinterpret_cast<void*>(
                          GetProcAddress(kernel32, "Wow64SuspendThread")))
                    : nullptr;
                if (fn == nullptr) {
                    last_error = ERROR_PROC_NOT_FOUND;
                } else {
                    const DWORD result = fn(child.hThread);
                    ok = result != static_cast<DWORD>(-1);
                    last_error = ok ? 0 : GetLastError();
                }
            } else if (operation == L"ntalertresume") {
                HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
                using Fn = NTSTATUS(NTAPI*)(HANDLE, PULONG);
                auto fn = ntdll != nullptr
                    ? reinterpret_cast<Fn>(reinterpret_cast<void*>(
                          GetProcAddress(ntdll, "NtAlertResumeThread")))
                    : nullptr;
                if (fn == nullptr) {
                    last_error = ERROR_PROC_NOT_FOUND;
                } else {
                    const NTSTATUS status = fn(child.hThread, nullptr);
                    ok = status >= 0;
                    last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                        ? ERROR_ACCESS_DENIED
                        : (ok ? 0 : static_cast<DWORD>(status));
                }
            } else if (operation == L"ntsuspendproc" || operation == L"ntresumeproc") {
                HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
                using Fn = NTSTATUS(NTAPI*)(HANDLE);
                const char* name = operation == L"ntsuspendproc"
                    ? "NtSuspendProcess" : "NtResumeProcess";
                auto fn = ntdll != nullptr
                    ? reinterpret_cast<Fn>(reinterpret_cast<void*>(
                          GetProcAddress(ntdll, name)))
                    : nullptr;
                if (fn == nullptr) {
                    last_error = ERROR_PROC_NOT_FOUND;
                } else {
                    const NTSTATUS status = fn(child.hProcess);
                    ok = status >= 0;
                    last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                        ? ERROR_ACCESS_DENIED
                        : (ok ? 0 : static_cast<DWORD>(status));
                }
            }
        } else if (operation == L"regset") {
            HKEY key = nullptr;
            const wchar_t* subkey = L"Software\\DreamAVApiHookProbe";
            if (RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, nullptr, 0, KEY_SET_VALUE, nullptr,
                                &key, nullptr) == ERROR_SUCCESS) {
                const wchar_t data[] = L"C:\\Users\\Public\\evil.exe";
                const LONG result = RegSetValueExW(key, L"ProbeValue", 0, REG_SZ,
                                                   reinterpret_cast<const BYTE*>(data),
                                                   sizeof(data));
                ok = result == ERROR_SUCCESS;
                last_error = result == ERROR_SUCCESS ? 0 : static_cast<DWORD>(result);
                RegCloseKey(key);
            } else {
                last_error = GetLastError();
            }
        } else if (operation == L"process") {
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            wchar_t cmd[] = L"powershell -NoProfile -Command \"Set-MpPreference -DisableRealtimeMonitoring $true\"";
            ok = CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                                nullptr, &si, &pi);
            last_error = ok ? 0 : GetLastError();
            if (ok) {
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        } else if (operation == L"token") {
            HANDLE raw_token = nullptr;
            HANDLE duplicated_token = nullptr;
            if (!OpenProcessToken(child.hProcess,
                                  TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
                                  &raw_token)) {
                last_error = GetLastError();
            } else if (!DuplicateTokenEx(raw_token, TOKEN_ALL_ACCESS, nullptr,
                                         SecurityImpersonation, TokenPrimary,
                                         &duplicated_token)) {
                last_error = GetLastError();
            } else {
                STARTUPINFOW si{};
                si.cb = sizeof(si);
                PROCESS_INFORMATION pi{};
                wchar_t cmd[] = L"cmd.exe /c exit";
                ok = CreateProcessWithTokenW(duplicated_token, 0, nullptr, cmd,
                                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
                last_error = ok ? 0 : GetLastError();
                if (ok) {
                    TerminateProcess(pi.hProcess, 1);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
            }
            if (duplicated_token != nullptr) {
                CloseHandle(duplicated_token);
            }
            if (raw_token != nullptr) {
                CloseHandle(raw_token);
            }
        } else if (operation == L"tokenpriv" || operation == L"tokeninfo") {
            HANDLE raw_token = nullptr;
            HANDLE duplicated_token = nullptr;
            if (!OpenProcessToken(child.hProcess,
                                  TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES
                                      | TOKEN_ASSIGN_PRIMARY,
                                  &raw_token)) {
                last_error = GetLastError();
            } else if (!DuplicateTokenEx(raw_token, TOKEN_ALL_ACCESS, nullptr,
                                         SecurityImpersonation, TokenPrimary,
                                         &duplicated_token)) {
                last_error = GetLastError();
            } else if (operation == L"tokenpriv") {
                TOKEN_PRIVILEGES privileges{};
                privileges.PrivilegeCount = 1;
                if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME,
                                           &privileges.Privileges[0].Luid)) {
                    last_error = GetLastError();
                } else {
                    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                    ok = AdjustTokenPrivileges(duplicated_token, FALSE, &privileges,
                                               sizeof(privileges), nullptr, nullptr);
                    last_error = ok ? 0 : GetLastError();
                }
            } else {
                ok = SetTokenInformation(duplicated_token, TokenIntegrityLevel, nullptr, 0);
                last_error = ok ? 0 : GetLastError();
            }
            if (duplicated_token != nullptr) {
                CloseHandle(duplicated_token);
            }
            if (raw_token != nullptr) {
                CloseHandle(raw_token);
            }
        } else if (operation == L"ntwrite") {
            using NtWriteVirtualMemoryFn = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_write = ntdll != nullptr
                ? reinterpret_cast<NtWriteVirtualMemoryFn>(
                      reinterpret_cast<void*>(GetProcAddress(ntdll, "NtWriteVirtualMemory")))
                : nullptr;
            void* remote = VirtualAllocEx(child.hProcess, nullptr, 0x1000,
                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (nt_write == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else if (remote == nullptr) {
                last_error = GetLastError();
            } else {
                unsigned char payload[2] = {0x90, 0xC3};
                SIZE_T written = 0;
                const NTSTATUS status = nt_write(child.hProcess, remote, payload, sizeof(payload),
                                                 &written);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
                VirtualFreeEx(child.hProcess, remote, 0, MEM_RELEASE);
            }
        } else if (operation == L"ntregset") {
            using NtSetValueKeyFn = NTSTATUS(NTAPI*)(HANDLE, PUNICODE_STRING, ULONG, ULONG, PVOID,
                                                     ULONG);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_set_value = ntdll != nullptr
                ? reinterpret_cast<NtSetValueKeyFn>(
                      reinterpret_cast<void*>(GetProcAddress(ntdll, "NtSetValueKey")))
                : nullptr;
            HKEY key = nullptr;
            const wchar_t* subkey = L"Software\\DreamAVApiHookProbe";
            if (nt_set_value == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else if (RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, nullptr, 0, KEY_SET_VALUE,
                                       nullptr, &key, nullptr) != ERROR_SUCCESS) {
                last_error = GetLastError();
            } else {
                const wchar_t name_chars[] = L"ProbeValue";
                const wchar_t data[] = L"C:\\Users\\Public\\evil.exe";
                UNICODE_STRING name{};
                name.Buffer = const_cast<PWSTR>(name_chars);
                name.Length = static_cast<USHORT>((wcslen(name_chars)) * sizeof(wchar_t));
                name.MaximumLength = static_cast<USHORT>(name.Length + sizeof(wchar_t));
                const NTSTATUS status = nt_set_value(
                    reinterpret_cast<HANDLE>(key), &name, 0, REG_SZ,
                    const_cast<wchar_t*>(data), sizeof(data));
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
                RegCloseKey(key);
            }
        } else if (operation == L"pipeopen") {
            HANDLE pipe_handle = CreateFileW(L"\\\\.\\pipe\\DreamAVApiHookProbePipe",
                                             GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                             OPEN_EXISTING, 0, nullptr);
            ok = pipe_handle != INVALID_HANDLE_VALUE;
            last_error = ok ? 0 : GetLastError();
            if (ok) {
                CloseHandle(pipe_handle);
            }
        } else if (operation == L"pipecreate") {
            HANDLE pipe_handle = CreateNamedPipeW(
                L"\\\\.\\pipe\\DreamAVApiHookProbeCreate",
                PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 256, 256,
                0, nullptr);
            ok = pipe_handle != INVALID_HANDLE_VALUE;
            last_error = ok ? 0 : GetLastError();
            if (ok) {
                CloseHandle(pipe_handle);
            }
        } else if (operation == L"ntpipe") {
            using NtCreateFileFn = NTSTATUS(NTAPI*)(
                PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG,
                ULONG, ULONG, ULONG, PVOID, ULONG);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_create_file = ntdll != nullptr
                ? reinterpret_cast<NtCreateFileFn>(
                      reinterpret_cast<void*>(GetProcAddress(ntdll, "NtCreateFile")))
                : nullptr;
            if (nt_create_file == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                const wchar_t raw_name[] = L"\\??\\pipe\\DreamAVApiHookProbeNtPipe";
                UNICODE_STRING pipe_name{};
                pipe_name.Buffer = const_cast<PWSTR>(raw_name);
                pipe_name.Length = static_cast<USHORT>(wcslen(raw_name) * sizeof(wchar_t));
                pipe_name.MaximumLength =
                    static_cast<USHORT>(pipe_name.Length + sizeof(wchar_t));
                OBJECT_ATTRIBUTES attributes{};
                InitializeObjectAttributes(&attributes, &pipe_name, OBJ_CASE_INSENSITIVE,
                                           nullptr, nullptr);
                HANDLE pipe_handle = nullptr;
                IO_STATUS_BLOCK io_status{};
                const NTSTATUS status = nt_create_file(
                    &pipe_handle, GENERIC_READ | SYNCHRONIZE, &attributes, &io_status, nullptr,
                    FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0,
                    nullptr, 0);
                if (status >= 0) {
                    ok = TRUE;
                    last_error = 0;
                    if (pipe_handle != nullptr) {
                        CloseHandle(pipe_handle);
                    }
                } else {
                    last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                        ? ERROR_ACCESS_DENIED
                        : ERROR_FILE_NOT_FOUND;
                }
            }
        } else if (operation == L"terminate") {
            ok = TerminateProcess(child.hProcess, 1);
            last_error = ok ? 0 : GetLastError();
        } else if (operation == L"ntterminate") {
            using NtTerminateProcessFn = NTSTATUS(NTAPI*)(HANDLE, NTSTATUS);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_terminate = ntdll != nullptr
                ? reinterpret_cast<NtTerminateProcessFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "NtTerminateProcess")))
                : nullptr;
            if (nt_terminate == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                const NTSTATUS status = nt_terminate(child.hProcess, 1);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
            }
        } else if (operation == L"regdelete") {
            HKEY key = nullptr;
            const wchar_t* subkey = L"Software\\DreamAVApiHookProbeDeleteValue";
            if (RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, nullptr, 0, KEY_ALL_ACCESS,
                                nullptr, &key, nullptr) != ERROR_SUCCESS) {
                last_error = GetLastError();
            } else {
                const wchar_t data[] = L"1";
                RegSetValueExW(key, L"ProbeValue", 0, REG_SZ,
                               reinterpret_cast<const BYTE*>(data), sizeof(data));
                const LSTATUS result = RegDeleteValueW(key, L"ProbeValue");
                ok = result == ERROR_SUCCESS;
                last_error = ok ? 0 : static_cast<DWORD>(result);
                RegCloseKey(key);
            }
        } else if (operation == L"regdeletekey") {
            const wchar_t* full = L"Software\\DreamAVApiHookProbeDelete\\Child";
            HKEY key = nullptr;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, full, 0, nullptr, 0, KEY_ALL_ACCESS,
                                nullptr, &key, nullptr) != ERROR_SUCCESS) {
                last_error = GetLastError();
            } else {
                RegCloseKey(key);
                const LSTATUS result = RegDeleteKeyExW(HKEY_CURRENT_USER, full,
                                                       KEY_WOW64_64KEY, 0);
                ok = result == ERROR_SUCCESS;
                last_error = ok ? 0 : static_cast<DWORD>(result);
            }
        } else if (operation == L"ntregdelete") {
            using NtDeleteValueKeyFn = NTSTATUS(NTAPI*)(HANDLE, PUNICODE_STRING);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_delete_value = ntdll != nullptr
                ? reinterpret_cast<NtDeleteValueKeyFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "NtDeleteValueKey")))
                : nullptr;
            HKEY key = nullptr;
            const wchar_t* subkey = L"Software\\DreamAVApiHookProbeNtDeleteValue";
            if (nt_delete_value == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else if (RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, nullptr, 0, KEY_ALL_ACCESS,
                                       nullptr, &key, nullptr) != ERROR_SUCCESS) {
                last_error = GetLastError();
            } else {
                const wchar_t data[] = L"1";
                RegSetValueExW(key, L"ProbeValue", 0, REG_SZ,
                               reinterpret_cast<const BYTE*>(data), sizeof(data));
                const wchar_t name_chars[] = L"ProbeValue";
                UNICODE_STRING name{};
                name.Buffer = const_cast<PWSTR>(name_chars);
                name.Length = static_cast<USHORT>(wcslen(name_chars) * sizeof(wchar_t));
                name.MaximumLength = static_cast<USHORT>(name.Length + sizeof(wchar_t));
                const NTSTATUS status = nt_delete_value(reinterpret_cast<HANDLE>(key), &name);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
                RegCloseKey(key);
            }
        } else if (operation == L"ntregdeletekey") {
            using NtDeleteKeyFn = NTSTATUS(NTAPI*)(HANDLE);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_delete_key = ntdll != nullptr
                ? reinterpret_cast<NtDeleteKeyFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "NtDeleteKey")))
                : nullptr;
            HKEY key = nullptr;
            const wchar_t* full = L"Software\\DreamAVApiHookProbeNtDelete\\Child";
            if (nt_delete_key == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else if (RegCreateKeyExW(HKEY_CURRENT_USER, full, 0, nullptr, 0, KEY_ALL_ACCESS,
                                       nullptr, &key, nullptr) != ERROR_SUCCESS) {
                last_error = GetLastError();
            } else {
                RegCloseKey(key);
                key = nullptr;
                const LSTATUS opened = RegOpenKeyExW(HKEY_CURRENT_USER, full, 0, DELETE, &key);
                if (opened != ERROR_SUCCESS) {
                    last_error = static_cast<DWORD>(opened);
                } else {
                    const NTSTATUS status = nt_delete_key(reinterpret_cast<HANDLE>(key));
                    ok = status >= 0;
                    last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                        ? ERROR_ACCESS_DENIED
                        : (ok ? 0 : static_cast<DWORD>(status));
                    RegCloseKey(key);
                }
            }
        } else if (operation == L"driverload") {
            using NtLoadDriverFn = NTSTATUS(NTAPI*)(PUNICODE_STRING);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_load_driver = ntdll != nullptr
                ? reinterpret_cast<NtLoadDriverFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "NtLoadDriver")))
                : nullptr;
            if (nt_load_driver == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                const wchar_t raw_name[] =
                    L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\"
                    L"DreamAVApiHookProbeDriver";
                UNICODE_STRING service_name{};
                service_name.Buffer = const_cast<PWSTR>(raw_name);
                service_name.Length =
                    static_cast<USHORT>(wcslen(raw_name) * sizeof(wchar_t));
                service_name.MaximumLength =
                    static_cast<USHORT>(service_name.Length + sizeof(wchar_t));
                const NTSTATUS status = nt_load_driver(&service_name);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
            }
        } else if (operation == L"deletefile" || operation == L"movefile" ||
                   operation == L"fileinfo" || operation == L"ntfileinfo") {
            wchar_t op_temp_dir[MAX_PATH]{};
            GetTempPathW(MAX_PATH, op_temp_dir);
            const std::wstring prefix = std::wstring(op_temp_dir) + L"DreamAVApiHookProbe_"
                + std::to_wstring(GetCurrentProcessId());
            cleanup_file1 = prefix + L"_source.tmp";
            cleanup_file2 = prefix + L"_target.tmp";
            HANDLE setup = CreateFileW(cleanup_file1.c_str(), GENERIC_WRITE, 0, nullptr,
                                       CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
            if (setup == INVALID_HANDLE_VALUE) {
                last_error = GetLastError();
            } else {
                CloseHandle(setup);
                if (operation == L"deletefile") {
                    ok = DeleteFileW(cleanup_file1.c_str());
                    last_error = ok ? 0 : GetLastError();
                } else if (operation == L"movefile") {
                    ok = MoveFileExW(cleanup_file1.c_str(), cleanup_file2.c_str(),
                                     MOVEFILE_REPLACE_EXISTING);
                    last_error = ok ? 0 : GetLastError();
                } else if (operation == L"fileinfo") {
                    HANDLE file = CreateFileW(cleanup_file1.c_str(),
                                              DELETE | FILE_READ_ATTRIBUTES,
                                              FILE_SHARE_READ | FILE_SHARE_WRITE
                                                  | FILE_SHARE_DELETE,
                                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                              nullptr);
                    if (file == INVALID_HANDLE_VALUE) {
                        last_error = GetLastError();
                    } else {
                        FILE_DISPOSITION_INFO disposition{};
                        disposition.DeleteFile = TRUE;
                        ok = SetFileInformationByHandle(
                            file, FileDispositionInfo, &disposition, sizeof(disposition));
                        last_error = ok ? 0 : GetLastError();
                        CloseHandle(file);
                    }
                } else {
                    using NtSetInformationFileFn = NTSTATUS(NTAPI*)(
                        HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
                    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
                    auto nt_set_info = ntdll != nullptr
                        ? reinterpret_cast<NtSetInformationFileFn>(reinterpret_cast<void*>(
                              GetProcAddress(ntdll, "NtSetInformationFile")))
                        : nullptr;
                    HANDLE file = CreateFileW(cleanup_file1.c_str(),
                                              DELETE | FILE_READ_ATTRIBUTES,
                                              FILE_SHARE_READ | FILE_SHARE_WRITE
                                                  | FILE_SHARE_DELETE,
                                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                              nullptr);
                    if (nt_set_info == nullptr) {
                        last_error = ERROR_PROC_NOT_FOUND;
                    } else if (file == INVALID_HANDLE_VALUE) {
                        last_error = GetLastError();
                    } else {
                        FILE_DISPOSITION_INFO disposition{};
                        disposition.DeleteFile = TRUE;
                        IO_STATUS_BLOCK io_status{};
                        const NTSTATUS status = nt_set_info(
                            file, &io_status, &disposition, sizeof(disposition), 13);
                        ok = status >= 0;
                        last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                            ? ERROR_ACCESS_DENIED
                            : (ok ? 0 : static_cast<DWORD>(status));
                        CloseHandle(file);
                    }
                }
            }
        } else if (operation == L"devopen") {
            HANDLE device = CreateFileW(L"\\\\.\\PhysicalDrive0", 0,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                        OPEN_EXISTING, 0, nullptr);
            ok = device != INVALID_HANDLE_VALUE;
            last_error = ok ? 0 : GetLastError();
            if (ok) {
                CloseHandle(device);
            }
        } else if (operation == L"rawdriveopen") {
            // Access 0 (metadata only) and only used behind a blocking rule so
            // the real volume is never opened during regression tests.
            HANDLE device = CreateFileW(L"\\\\.\\C:", 0,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                        OPEN_EXISTING, 0, nullptr);
            ok = device != INVALID_HANDLE_VALUE;
            last_error = ok ? 0 : GetLastError();
            if (ok) {
                CloseHandle(device);
            }
        } else if (operation == L"rawntopen" || operation == L"rawntpart") {
            // Nonexistent synthetic nested NT raw-device path; access 0. A
            // correct hook canonicalizes HarddiskN\DRn / PartitionN and blocks
            // device_open before the filesystem returns not-found; a real disk
            // is never resolved.
            const wchar_t* device_path = operation == L"rawntopen"
                ? L"\\\\.\\GLOBALROOT\\Device\\Harddisk9999\\DR9999"
                : L"\\\\.\\GLOBALROOT\\Device\\Harddisk9999\\Partition9999";
            HANDLE device = CreateFileW(device_path, 0,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                        OPEN_EXISTING, 0, nullptr);
            ok = device != INVALID_HANDLE_VALUE;
            last_error = ok ? 0 : GetLastError();
            if (ok) {
                CloseHandle(device);
            }
        } else if (operation == L"deviceio") {
            DWORD returned = 0;
            ok = DeviceIoControl(reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0x1234)),
                                 0x0007C100, nullptr, 0, nullptr, 0, &returned, nullptr);
            last_error = ok ? 0 : GetLastError();
        } else if (operation == L"ntdeviceio") {
            using NtDeviceIoControlFileFn = NTSTATUS(NTAPI*)(
                HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, ULONG, PVOID, ULONG, PVOID,
                ULONG);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_device_io = ntdll != nullptr
                ? reinterpret_cast<NtDeviceIoControlFileFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "NtDeviceIoControlFile")))
                : nullptr;
            if (nt_device_io == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                IO_STATUS_BLOCK io_status{};
                const NTSTATUS status = nt_device_io(
                    reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0x1234)), nullptr, nullptr,
                    nullptr, &io_status, 0x0007C100, nullptr, 0, nullptr, 0);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
            }
        } else if (operation == L"ntfslock" || operation == L"ntfsdismount") {
            using NtFsControlFileFn = NTSTATUS(NTAPI*)(
                HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, ULONG, PVOID, ULONG, PVOID,
                ULONG);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_fs_control = ntdll != nullptr
                ? reinterpret_cast<NtFsControlFileFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "NtFsControlFile")))
                : nullptr;
            if (nt_fs_control == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                const ULONG control_code = operation == L"ntfslock" ? 0x00090018u : 0x00090020u;
                IO_STATUS_BLOCK io_status{};
                const NTSTATUS status = nt_fs_control(
                    reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0x1234)), nullptr, nullptr,
                    nullptr, &io_status, control_code, nullptr, 0, nullptr, 0);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
            }
        } else if (operation == L"reldevicewrite") {
            // Open the synthetic Harddisk* alias relative to a \?? directory
            // handle via NtCreateFile(RootDirectory=...). This verifies that
            // relative object names are resolved and cannot bypass device_open.
            wchar_t rel_temp_dir[MAX_PATH]{};
            if (GetTempPathW(MAX_PATH, rel_temp_dir) == 0) {
                last_error = GetLastError();
            } else {
                const std::wstring temp_path = std::wstring(rel_temp_dir)
                    + L"dreamav_reldevice_" + std::to_wstring(GetCurrentProcessId()) + L".bin";
                HANDLE seed = CreateFileW(temp_path.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                                          nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY,
                                          nullptr);
                if (seed == INVALID_HANDLE_VALUE) {
                    last_error = GetLastError();
                } else {
                    CloseHandle(seed);
                    const std::wstring device_name = L"HarddiskDreamAVProbe"
                        + std::to_wstring(GetCurrentProcessId());
                    const std::wstring target = L"\\??\\" + temp_path;
                    if (!DefineDosDeviceW(DDD_RAW_TARGET_PATH, device_name.c_str(),
                                          target.c_str())) {
                        last_error = GetLastError();
                    } else {
                        using NtOpenDirectoryObjectFn = NTSTATUS(NTAPI*)(
                            PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
                        using NtCreateFileFn = NTSTATUS(NTAPI*)(
                            PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
                            PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
                        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
                        auto nt_open_dir = ntdll != nullptr
                            ? reinterpret_cast<NtOpenDirectoryObjectFn>(reinterpret_cast<void*>(
                                  GetProcAddress(ntdll, "NtOpenDirectoryObject")))
                            : nullptr;
                        auto nt_create_file = ntdll != nullptr
                            ? reinterpret_cast<NtCreateFileFn>(reinterpret_cast<void*>(
                                  GetProcAddress(ntdll, "NtCreateFile")))
                            : nullptr;
                        if (nt_open_dir == nullptr || nt_create_file == nullptr) {
                            last_error = ERROR_PROC_NOT_FOUND;
                        } else {
                            const wchar_t raw_dir[] = L"\\??";
                            UNICODE_STRING dir_name{};
                            dir_name.Buffer = const_cast<PWSTR>(raw_dir);
                            dir_name.Length = static_cast<USHORT>(
                                wcslen(raw_dir) * sizeof(wchar_t));
                            dir_name.MaximumLength = static_cast<USHORT>(
                                dir_name.Length + sizeof(wchar_t));
                            OBJECT_ATTRIBUTES dir_attr{};
                            InitializeObjectAttributes(&dir_attr, &dir_name,
                                                       OBJ_CASE_INSENSITIVE, nullptr, nullptr);
                            HANDLE dir_handle = nullptr;
                            const NTSTATUS dir_status = nt_open_dir(
                                &dir_handle, 0x0003u /* QUERY | TRAVERSE */, &dir_attr);
                            if (dir_status < 0) {
                                last_error = static_cast<DWORD>(dir_status);
                            } else {
                                UNICODE_STRING object_name{};
                                object_name.Buffer = const_cast<PWSTR>(device_name.c_str());
                                object_name.Length = static_cast<USHORT>(
                                    device_name.size() * sizeof(wchar_t));
                                object_name.MaximumLength = static_cast<USHORT>(
                                    object_name.Length + sizeof(wchar_t));
                                OBJECT_ATTRIBUTES object_attr{};
                                InitializeObjectAttributes(&object_attr, &object_name,
                                                           OBJ_CASE_INSENSITIVE, dir_handle,
                                                           nullptr);
                                HANDLE relative_handle = nullptr;
                                IO_STATUS_BLOCK io_status{};
                                const NTSTATUS status = nt_create_file(
                                    &relative_handle, GENERIC_READ | GENERIC_WRITE,
                                    &object_attr, &io_status, nullptr, FILE_ATTRIBUTE_NORMAL,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0,
                                    nullptr, 0);
                                if (status < 0) {
                                    ok = FALSE;
                                    last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                                        ? ERROR_ACCESS_DENIED
                                        : static_cast<DWORD>(status);
                                } else {
                                    char payload[4] = {'T', 'E', 'S', 'T'};
                                    DWORD written = 0;
                                    ok = WriteFile(relative_handle, payload, sizeof(payload),
                                                   &written, nullptr);
                                    last_error = ok ? 0 : GetLastError();
                                    CloseHandle(relative_handle);
                                }
                                CloseHandle(dir_handle);
                            }
                        }
                        DefineDosDeviceW(DDD_RAW_TARGET_PATH | DDD_REMOVE_DEFINITION,
                                         device_name.c_str(), nullptr);
                    }
                    DeleteFileW(temp_path.c_str());
                }
            }
        } else if (operation == L"devicewrite" || operation == L"ntdevicewrite"
                   || operation == L"ntwritegather" || operation == L"devmapwrite"
                   || operation == L"ntsectionex" || operation == L"dupdevicewrite") {
            // Safe synthetic raw-device alias: map a Harddisk* DOS device name to a
            // temporary file, open it against the alias, then exercise WriteFile /
            // NtWriteFile / writable CreateFileMapping. A correct hook tracks the
            // raw-device handle and blocks via device_write or section; devmapwrite
            // opens the temporary file read/write, never a real disk.
            wchar_t device_temp_dir[MAX_PATH]{};
            if (GetTempPathW(MAX_PATH, device_temp_dir) == 0) {
                last_error = GetLastError();
            } else {
                const std::wstring temp_path = std::wstring(device_temp_dir)
                    + L"dreamav_devicewrite_" + std::to_wstring(GetCurrentProcessId()) + L".bin";
                HANDLE seed = CreateFileW(temp_path.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                                          nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY,
                                          nullptr);
                BOOL seed_ok = seed != INVALID_HANDLE_VALUE;
                if (seed_ok) {
                    char seed_payload[4096] = {};
                    std::memcpy(seed_payload, "HELLO", 5);
                    const DWORD seed_size = (operation == L"devmapwrite"
                        || operation == L"ntsectionex")
                        ? static_cast<DWORD>(sizeof(seed_payload)) : 5u;
                    DWORD seed_written = 0;
                    seed_ok = WriteFile(seed, seed_payload, seed_size, &seed_written, nullptr)
                        && seed_written == seed_size;
                    last_error = seed_ok ? 0 : GetLastError();
                    CloseHandle(seed);
                } else {
                    last_error = GetLastError();
                }
                if (seed_ok) {
                    const std::wstring device_name = L"HarddiskDreamAVProbe"
                        + std::to_wstring(GetCurrentProcessId());
                    const std::wstring target = L"\\??\\" + temp_path;
                    if (!DefineDosDeviceW(DDD_RAW_TARGET_PATH, device_name.c_str(),
                                          target.c_str())) {
                        last_error = GetLastError();
                    } else {
                        const std::wstring device_path = L"\\\\.\\" + device_name;
                        const DWORD raw_access = (operation == L"devmapwrite"
                            || operation == L"ntsectionex"
                            || operation == L"dupdevicewrite")
                            ? (GENERIC_READ | GENERIC_WRITE) : GENERIC_READ;
                        HANDLE raw = CreateFileW(
                            device_path.c_str(), raw_access,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0,
                            nullptr);
                        if (raw == INVALID_HANDLE_VALUE) {
                            last_error = GetLastError();
                        } else if (operation == L"devmapwrite") {
                            HANDLE mapping = CreateFileMappingW(raw, nullptr, PAGE_READWRITE,
                                                                0, 0, nullptr);
                            ok = mapping != nullptr;
                            last_error = ok ? 0 : GetLastError();
                            if (mapping != nullptr) {
                                CloseHandle(mapping);
                            }
                            CloseHandle(raw);
                        } else if (operation == L"ntsectionex") {
                            using NtCreateSectionExFn = NTSTATUS(NTAPI*)(
                                PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER, ULONG,
                                ULONG, HANDLE, PVOID, ULONG);
                            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
                            auto nt_create_section_ex = ntdll != nullptr
                                ? reinterpret_cast<NtCreateSectionExFn>(reinterpret_cast<void*>(
                                      GetProcAddress(ntdll, "NtCreateSectionEx")))
                                : nullptr;
                            if (nt_create_section_ex == nullptr) {
                                last_error = ERROR_PROC_NOT_FOUND;
                            } else {
                                HANDLE section = nullptr;
                                const NTSTATUS status = nt_create_section_ex(
                                    &section, 0x00000002u, nullptr, nullptr, PAGE_READWRITE,
                                    SEC_COMMIT, raw, nullptr, 0);
                                ok = status >= 0;
                                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                                    ? ERROR_ACCESS_DENIED
                                    : (ok ? 0 : static_cast<DWORD>(status));
                                if (section != nullptr) {
                                    CloseHandle(section);
                                }
                            }
                            CloseHandle(raw);
                        } else {
                            char payload[4] = {'T', 'E', 'S', 'T'};
                            if (operation == L"dupdevicewrite") {
                                HANDLE dup = nullptr;
                                if (!DuplicateHandle(GetCurrentProcess(), raw,
                                                     GetCurrentProcess(), &dup, 0, FALSE,
                                                     DUPLICATE_SAME_ACCESS)) {
                                    last_error = GetLastError();
                                } else {
                                    DWORD written = 0;
                                    ok = WriteFile(dup, payload, sizeof(payload), &written,
                                                   nullptr);
                                    last_error = ok ? 0 : GetLastError();
                                    CloseHandle(dup);
                                }
                            } else if (operation == L"devicewrite") {
                                DWORD written = 0;
                                ok = WriteFile(raw, payload, sizeof(payload), &written, nullptr);
                                last_error = ok ? 0 : GetLastError();
                            } else if (operation == L"ntdevicewrite") {
                                using NtWriteFileFn = NTSTATUS(NTAPI*)(
                                    HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG,
                                    PLARGE_INTEGER, PULONG);
                                HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
                                auto nt_write_file = ntdll != nullptr
                                    ? reinterpret_cast<NtWriteFileFn>(reinterpret_cast<void*>(
                                          GetProcAddress(ntdll, "NtWriteFile")))
                                    : nullptr;
                                if (nt_write_file == nullptr) {
                                    last_error = ERROR_PROC_NOT_FOUND;
                                } else {
                                    IO_STATUS_BLOCK io_status{};
                                    const NTSTATUS status = nt_write_file(
                                        raw, nullptr, nullptr, nullptr, &io_status, payload,
                                        sizeof(payload), nullptr, nullptr);
                                    ok = status >= 0;
                                    last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                                        ? ERROR_ACCESS_DENIED
                                        : (ok ? 0 : static_cast<DWORD>(status));
                                }
                            } else {
                                using NtWriteFileGatherFn = NTSTATUS(NTAPI*)(
                                    HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG,
                                    PLARGE_INTEGER, PULONG);
                                HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
                                auto nt_write_gather = ntdll != nullptr
                                    ? reinterpret_cast<NtWriteFileGatherFn>(
                                          reinterpret_cast<void*>(
                                              GetProcAddress(ntdll, "NtWriteFileGather")))
                                    : nullptr;
                                if (nt_write_gather == nullptr) {
                                    last_error = ERROR_PROC_NOT_FOUND;
                                } else {
                                    alignas(4096) char gather_page[4096] = {};
                                    FILE_SEGMENT_ELEMENT segments[1] = {};
                                    segments[0].Buffer = gather_page;
                                    IO_STATUS_BLOCK io_status{};
                                    const NTSTATUS status = nt_write_gather(
                                        raw, nullptr, nullptr, nullptr, &io_status, segments,
                                        sizeof(gather_page), nullptr, nullptr);
                                    ok = status >= 0;
                                    last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                                        ? ERROR_ACCESS_DENIED
                                        : (ok ? 0 : static_cast<DWORD>(status));
                                }
                            }
                            CloseHandle(raw);
                        }
                        DefineDosDeviceW(DDD_RAW_TARGET_PATH | DDD_REMOVE_DEFINITION,
                                         device_name.c_str(), nullptr);
                    }
                }
                DeleteFileW(temp_path.c_str());
            }
        } else if (operation == L"driverunload") {
            using NtUnloadDriverFn = NTSTATUS(NTAPI*)(PUNICODE_STRING);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_unload_driver = ntdll != nullptr
                ? reinterpret_cast<NtUnloadDriverFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "NtUnloadDriver")))
                : nullptr;
            if (nt_unload_driver == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                const wchar_t raw_name[] =
                    L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\"
                    L"DreamAVApiHookProbeUnloadDriver";
                UNICODE_STRING service_name{};
                service_name.Buffer = const_cast<PWSTR>(raw_name);
                service_name.Length =
                    static_cast<USHORT>(wcslen(raw_name) * sizeof(wchar_t));
                service_name.MaximumLength =
                    static_cast<USHORT>(service_name.Length + sizeof(wchar_t));
                const NTSTATUS status = nt_unload_driver(&service_name);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
            }
        } else if (operation == L"ldrload") {
            using LdrLoadDllFn = NTSTATUS(NTAPI*)(PWSTR, PULONG, PUNICODE_STRING, PVOID*);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto ldr_load_dll = ntdll != nullptr
                ? reinterpret_cast<LdrLoadDllFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "LdrLoadDll")))
                : nullptr;
            if (ldr_load_dll == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                wchar_t op_temp_dir[MAX_PATH]{};
                GetTempPathW(MAX_PATH, op_temp_dir);
                std::wstring module_path = std::wstring(op_temp_dir) + L"DreamAVProbeFake.dll";
                UNICODE_STRING module_name{};
                module_name.Buffer = module_path.data();
                module_name.Length =
                    static_cast<USHORT>(module_path.size() * sizeof(wchar_t));
                module_name.MaximumLength =
                    static_cast<USHORT>(module_name.Length + sizeof(wchar_t));
                PVOID base = nullptr;
                const NTSTATUS status = ldr_load_dll(nullptr, nullptr, &module_name, &base);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
            }
        } else if (operation == L"setdlldir" || operation == L"adddlldir") {
            HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
            if (k32 == nullptr) {
                last_error = ERROR_MOD_NOT_FOUND;
            } else if (operation == L"setdlldir") {
                using Fn = BOOL(WINAPI*)(LPCWSTR);
                auto fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(
                    GetProcAddress(k32, "SetDllDirectoryW")));
                if (fn == nullptr) {
                    last_error = ERROR_PROC_NOT_FOUND;
                } else {
                    ok = fn(L"C:\\Users\\Public\\DreamAVDllProbe") != FALSE;
                    last_error = ok ? 0 : GetLastError();
                }
            } else {
                using Fn = PVOID(WINAPI*)(PCWSTR);
                auto fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(
                    GetProcAddress(k32, "AddDllDirectory")));
                if (fn == nullptr) {
                    last_error = ERROR_PROC_NOT_FOUND;
                } else {
                    const PVOID cookie = fn(L"C:\\Users\\Public\\DreamAVDllProbe");
                    ok = cookie != nullptr;
                    last_error = ok ? 0 : GetLastError();
                }
            }
        } else if (operation == L"setdefaultdlldirs") {
            HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
            if (k32 == nullptr) {
                last_error = ERROR_MOD_NOT_FOUND;
            } else {
                using Fn = BOOL(WINAPI*)(DWORD);
                auto fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(
                    GetProcAddress(k32, "SetDefaultDllDirectories")));
                if (fn == nullptr) {
                    last_error = ERROR_PROC_NOT_FOUND;
                } else {
                    ok = fn(0) != FALSE;
                    last_error = ok ? 0 : GetLastError();
                }
            }
        } else if (operation == L"ldrloadrel") {
            using LdrLoadDllFn = NTSTATUS(NTAPI*)(PWSTR, PULONG, PUNICODE_STRING, PVOID*);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto ldr_load_dll = ntdll != nullptr
                ? reinterpret_cast<LdrLoadDllFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "LdrLoadDll")))
                : nullptr;
            if (ldr_load_dll == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                std::wstring module_path = L".\\DreamAVProbeFake.dll";
                UNICODE_STRING module_name{};
                module_name.Buffer = module_path.data();
                module_name.Length =
                    static_cast<USHORT>(module_path.size() * sizeof(wchar_t));
                module_name.MaximumLength =
                    static_cast<USHORT>(module_name.Length + sizeof(wchar_t));
                PVOID base = nullptr;
                const NTSTATUS status = ldr_load_dll(nullptr, nullptr, &module_name, &base);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
            }
        } else if (operation == L"ldrloadcwd" || operation == L"ldrloadpath") {
            using LdrLoadDllFn = NTSTATUS(NTAPI*)(PWSTR, PULONG, PUNICODE_STRING, PVOID*);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto ldr_load_dll = ntdll != nullptr
                ? reinterpret_cast<LdrLoadDllFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "LdrLoadDll")))
                : nullptr;
            wchar_t temp[MAX_PATH] = {0};
            if (ldr_load_dll == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else if (GetTempPathW(MAX_PATH, temp) == 0) {
                last_error = ERROR_PATH_NOT_FOUND;
            } else {
                std::wstring temp_dir(temp);
                while (!temp_dir.empty() && temp_dir.back() == L'\\') {
                    temp_dir.pop_back();
                }
                const std::wstring probe_file = temp_dir + L"\\DreamAVCwdProbe.dll";
                HANDLE file_handle = CreateFileW(
                    probe_file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, nullptr);
                if (file_handle == INVALID_HANDLE_VALUE) {
                    last_error = GetLastError();
                } else {
                    CloseHandle(file_handle);
                    wchar_t saved_cwd[600] = {0};
                    const DWORD saved_cwd_len = GetCurrentDirectoryW(600, saved_cwd);
                    std::wstring old_path;
                    const DWORD path_needed = GetEnvironmentVariableW(L"PATH", nullptr, 0);
                    if (path_needed > 0) {
                        old_path.resize(path_needed);
                        const DWORD path_got = GetEnvironmentVariableW(
                            L"PATH", old_path.data(), path_needed);
                        if (path_got > 0 && path_got < path_needed) {
                            old_path.resize(path_got);
                        } else {
                            old_path.clear();
                        }
                    }
                    if (operation == L"ldrloadcwd") {
                        SetCurrentDirectoryW(temp_dir.c_str());
                    } else {
                        const std::wstring new_path = old_path.empty()
                            ? temp_dir : temp_dir + L";" + old_path;
                        SetEnvironmentVariableW(L"PATH", new_path.c_str());
                    }
                    std::wstring module_path = L"DreamAVCwdProbe.dll";
                    UNICODE_STRING module_name{};
                    module_name.Buffer = module_path.data();
                    module_name.Length =
                        static_cast<USHORT>(module_path.size() * sizeof(wchar_t));
                    module_name.MaximumLength =
                        static_cast<USHORT>(module_name.Length + sizeof(wchar_t));
                    PVOID base = nullptr;
                    const NTSTATUS status =
                        ldr_load_dll(nullptr, nullptr, &module_name, &base);
                    if (operation == L"ldrloadcwd") {
                        if (saved_cwd_len > 0 && saved_cwd_len < 600) {
                            SetCurrentDirectoryW(saved_cwd);
                        }
                    } else if (!old_path.empty()) {
                        SetEnvironmentVariableW(L"PATH", old_path.c_str());
                    }
                    DeleteFileW(probe_file.c_str());
                    ok = status >= 0;
                    last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                        ? ERROR_ACCESS_DENIED
                        : (ok ? 0 : static_cast<DWORD>(status));
                }
            }
        } else if (operation == L"ntcreateprocessex") {
            using NtCreateProcessExFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                                         HANDLE, ULONG, HANDLE, HANDLE, HANDLE,
                                                         ULONG);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_create_process_ex = ntdll != nullptr
                ? reinterpret_cast<NtCreateProcessExFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "NtCreateProcessEx")))
                : nullptr;
            if (nt_create_process_ex == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                HANDLE process_handle = nullptr;
                const NTSTATUS status = nt_create_process_ex(
                    &process_handle, 0x1F0FFFu, nullptr, GetCurrentProcess(), 0,
                    reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0x1234)),
                    nullptr, nullptr, 0);
                if (process_handle != nullptr) {
                    CloseHandle(process_handle);
                }
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
            }
        } else if (operation == L"ntcreateprocess") {
            using NtCreateProcessFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                                       HANDLE, BOOLEAN, HANDLE, HANDLE, HANDLE);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_create_process = ntdll != nullptr
                ? reinterpret_cast<NtCreateProcessFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "NtCreateProcess")))
                : nullptr;
            if (nt_create_process == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                HANDLE process_handle = nullptr;
                const NTSTATUS status = nt_create_process(
                    &process_handle, 0x1F0FFFu, nullptr, GetCurrentProcess(), FALSE,
                    reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0x1234)),
                    nullptr, nullptr);
                if (process_handle != nullptr) {
                    CloseHandle(process_handle);
                }
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
            }
        } else if (operation == L"rtlreflection") {
            using RtlCreateProcessReflectionFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, PVOID,
                                                                  HANDLE, PVOID);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto rtl_reflect = ntdll != nullptr
                ? reinterpret_cast<RtlCreateProcessReflectionFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "RtlCreateProcessReflection")))
                : nullptr;
            if (rtl_reflect == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                HANDLE reflection_info[4] = {nullptr, nullptr, nullptr, nullptr};
                const NTSTATUS status = rtl_reflect(
                    reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0x1234)), 0, nullptr,
                    nullptr, nullptr, reflection_info);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
            }
        } else if (operation == L"hardlink" || operation == L"symlink") {
            HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
            wchar_t temp[MAX_PATH] = {0};
            if (GetTempPathW(MAX_PATH, temp) == 0) {
                last_error = ERROR_PATH_NOT_FOUND;
            } else {
                const std::wstring link_path =
                    std::wstring(temp) + L"DreamAVProbeLink.dll";
                const std::wstring target_path =
                    std::wstring(temp) + L"DreamAVProbeTarget.dll";
                if (operation == L"hardlink") {
                    using Fn = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, LPSECURITY_ATTRIBUTES);
                    auto fn = k32 != nullptr
                        ? reinterpret_cast<Fn>(reinterpret_cast<void*>(
                              GetProcAddress(k32, "CreateHardLinkW")))
                        : nullptr;
                    if (fn == nullptr) {
                        last_error = ERROR_PROC_NOT_FOUND;
                    } else {
                        ok = fn(link_path.c_str(), target_path.c_str(), nullptr) != FALSE;
                        last_error = ok ? 0 : GetLastError();
                    }
                } else {
                    using Fn = BOOLEAN(WINAPI*)(LPCWSTR, LPCWSTR, DWORD);
                    auto fn = k32 != nullptr
                        ? reinterpret_cast<Fn>(reinterpret_cast<void*>(
                              GetProcAddress(k32, "CreateSymbolicLinkW")))
                        : nullptr;
                    if (fn == nullptr) {
                        last_error = ERROR_PROC_NOT_FOUND;
                    } else {
                        ok = fn(link_path.c_str(), target_path.c_str(), 0) != 0;
                        last_error = ok ? 0 : GetLastError();
                    }
                }
                if (ok) {
                    DeleteFileW(link_path.c_str());
                }
            }
        } else if (operation == L"threadhide") {
            using NtSetInformationThreadFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_set_thread = ntdll != nullptr
                ? reinterpret_cast<NtSetInformationThreadFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "NtSetInformationThread")))
                : nullptr;
            if (nt_set_thread == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                const NTSTATUS status = nt_set_thread(GetCurrentThread(), 17, nullptr, 0);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
            }
        } else if (operation == L"section") {
            using NtCreateSectionFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                                       PLARGE_INTEGER, ULONG, ULONG, HANDLE);
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            auto nt_create_section = ntdll != nullptr
                ? reinterpret_cast<NtCreateSectionFn>(reinterpret_cast<void*>(
                      GetProcAddress(ntdll, "NtCreateSection")))
                : nullptr;
            if (nt_create_section == nullptr) {
                last_error = ERROR_PROC_NOT_FOUND;
            } else {
                HANDLE section = nullptr;
                const NTSTATUS status = nt_create_section(
                    &section, SECTION_ALL_ACCESS, nullptr, nullptr, PAGE_EXECUTE_READWRITE,
                    SEC_COMMIT, nullptr);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
                if (section != nullptr) {
                    CloseHandle(section);
                }
            }
        } else if (operation == L"heapgrow") {
            // Regression coverage for re-entrant heap corruption: force repeated
            // process-heap growth while NtAllocateVirtualMemory is hooked, then run
            // the RPC-backed LookupPrivilegeValueW path that previously surfaced it.
            std::vector<void*> blocks;
            blocks.reserve(48);
            ok = TRUE;
            for (int i = 0; i < 160 && ok; ++i) {
                const SIZE_T size = 48 * 1024
                    + static_cast<SIZE_T>(i % 12) * 16 * 1024;
                void* block = HeapAlloc(GetProcessHeap(), 0, size);
                if (block == nullptr) {
                    last_error = GetLastError();
                    ok = FALSE;
                    break;
                }
                std::memset(block, i & 0xFF, size < 4096 ? size : 4096);
                blocks.push_back(block);
                if (blocks.size() > 32) {
                    HeapFree(GetProcessHeap(), 0, blocks.front());
                    blocks.erase(blocks.begin());
                }
            }
            for (void* block : blocks) {
                HeapFree(GetProcessHeap(), 0, block);
            }
            if (ok) {
                LUID luid{};
                ok = LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid);
                last_error = ok ? 0 : GetLastError();
            }
        } else if (operation == L"regcreate") {
            cleanup_key1 = L"Software\\DreamAVApiHookProbeRegCreate";
            HKEY key = nullptr;
            const LSTATUS result = RegCreateKeyExW(HKEY_CURRENT_USER, cleanup_key1.c_str(), 0,
                                                   nullptr, 0, KEY_ALL_ACCESS, nullptr, &key,
                                                   nullptr);
            ok = result == ERROR_SUCCESS;
            last_error = ok ? 0 : static_cast<DWORD>(result);
            if (key != nullptr) {
                RegCloseKey(key);
            }
        } else if (operation == L"regsetkey") {
            cleanup_key1 = L"Software\\DreamAVApiHookProbeRegSetKey";
            const wchar_t data[] = L"x";
            const LSTATUS result = RegSetKeyValueW(HKEY_CURRENT_USER, cleanup_key1.c_str(),
                                                   L"ProbeValue", REG_SZ, data, sizeof(data));
            ok = result == ERROR_SUCCESS;
            last_error = ok ? 0 : static_cast<DWORD>(result);
        } else {
            void* remote = VirtualAllocEx(child.hProcess, nullptr, 0x1000,
                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (remote == nullptr) {
                last_error = GetLastError();
            } else {
                const unsigned char payload[2] = {0x90, 0xC3};
                SIZE_T written = 0;
                ok = WriteProcessMemory(child.hProcess, remote, payload, sizeof(payload), &written);
                last_error = ok ? 0 : GetLastError();
                VirtualFreeEx(child.hProcess, remote, 0, MEM_RELEASE);
            }
        }
    }

    DreamAVApiHookStatus status{};
    status.size = sizeof(status);
    if (status_fn != nullptr) {
        status_fn(&status);
    }
    const int stop_code = start_code == 0 && stop_fn != nullptr ? stop_fn() : 0;
    if (start_code == 0 && stop_fn != nullptr) {
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\DreamAVApiHookProbe");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\DreamAVApiHookProbeDelete");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\DreamAVApiHookProbeDeleteValue");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\DreamAVApiHookProbeNtDelete");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\DreamAVApiHookProbeNtDeleteValue");
    }
    if (!cleanup_file1.empty()) {
        DeleteFileW(cleanup_file1.c_str());
    }
    if (!cleanup_file2.empty()) {
        DeleteFileW(cleanup_file2.c_str());
    }
    if (!cleanup_key1.empty()) {
        RegDeleteTreeW(HKEY_CURRENT_USER, cleanup_key1.c_str());
    }
    if (!cleanup_key2.empty()) {
        RegDeleteTreeW(HKEY_CURRENT_USER, cleanup_key2.c_str());
    }
    const bool blocked = start_code == 0 && !ok && last_error == ERROR_ACCESS_DENIED;
    std::printf("{\"start\":%d,\"stop\":%d,\"hooks\":%u,\"failed\":%u,\"connected\":%u,"
                "\"calls\":%llu,\"blocks\":%llu,\"operation\":\"%s\",\"ok\":%d,"
                "\"last_error\":%lu,\"blocked\":%d}\n",
                start_code, stop_code, status.hooks_installed, status.hooks_failed,
                status.connected, static_cast<unsigned long long>(status.calls_intercepted),
                static_cast<unsigned long long>(status.ipc_blocks), ToUtf8(operation).c_str(),
                ok ? 1 : 0, last_error, blocked ? 1 : 0);
    DeleteFileW(config_path.c_str());
    FreeLibrary(module);
    TerminateProcess(child.hProcess, 1);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return 0;
}