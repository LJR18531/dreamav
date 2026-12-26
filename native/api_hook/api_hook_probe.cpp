// DreamAV Native API Hook - end-to-end probe used by automated tests.
#include "dreamav_api_hook.h"

#include <windows.h>
#include <winternl.h>

#include <cstdio>
#include <cstdlib>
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
                              L"--secret-hex <hex> [--operation write|alloc|regset|process|token|tokenpriv|tokeninfo|ntwrite|ntregset|pipeopen|pipecreate|ntpipe|terminate|ntterminate|regdelete|regdeletekey|ntregdelete|ntregdeletekey|driverload|deletefile|movefile|fileinfo|ntfileinfo|devopen|deviceio|ntdeviceio|driverunload|ldrload|threadhide|section|regcreate|regsetkey]\n");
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
        } else if (operation == L"deviceio") {
            DWORD returned = 0;
            ok = DeviceIoControl(reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0x1234)),
                                 0x00070004, nullptr, 0, nullptr, 0, &returned, nullptr);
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
                    nullptr, &io_status, 0x00070004, nullptr, 0, nullptr, 0);
                ok = status >= 0;
                last_error = status == static_cast<NTSTATUS>(0xC0000022u)
                    ? ERROR_ACCESS_DENIED
                    : (ok ? 0 : static_cast<DWORD>(status));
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