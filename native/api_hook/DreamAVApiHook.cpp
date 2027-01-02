// DreamAV Native API Hook - in-process API hooks wired to the DreamAV internal
// protocol (v1.1) through the partner loader's api_guard.evaluate method.
//
// This is an original implementation. It intentionally intercepts the Win32
// layer (kernel32/kernelbase/advapi32/user32/dbghelp) so partner products can
// enforce their own rules synchronously before dangerous API calls execute.
#include "dreamav_api_hook.h"

#include "hook_engine.h"
#include "loader_client.h"

#include <tlhelp32.h>
#include <shellapi.h>
#include <wininet.h>
#include <wincrypt.h>
#include <winternl.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <fstream>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr const char* kVersion = "1.6.0";
constexpr int kMaxHooks = 160;
constexpr NTSTATUS kStatusAccessDenied = static_cast<NTSTATUS>(0xC0000022u);

LoaderClient g_client;
std::mutex g_lifecycle_mutex;
std::atomic<bool> g_running{false};
std::atomic<bool> g_fail_closed{false};
std::atomic<uint64_t> g_calls{0};
std::atomic<uint64_t> g_blocks{0};
std::atomic<uint64_t> g_ipc_errors{0};
std::atomic<uint64_t> g_fail_open{0};
std::atomic<uint64_t> g_fail_closed_blocks{0};
std::wstring g_last_error;
HMODULE g_module = nullptr;
thread_local int t_in_hook = 0;

HookEntry g_entries[kMaxHooks];
int g_entry_count = 0;
uint32_t g_hooks_installed = 0;
uint32_t g_hooks_failed = 0;
bool g_preparing_hooks = false;
void** g_pending_slots[kMaxHooks]{};

uint32_t g_self_pid = 0;
uint32_t g_self_ppid = 0;
uint64_t g_self_create_time = 0;
std::wstring g_self_image;

struct HookGuard {
    HookGuard() { ++t_in_hook; }
    ~HookGuard() { --t_in_hook; }
};

void SetLastErrorText(const std::string& text) {
    std::wstring wide(text.begin(), text.end());
    g_last_error = wide;
}

void SetLastErrorText(const std::wstring& text) {
    g_last_error = text;
}

std::wstring ToWide(const std::string& text, UINT codepage = CP_UTF8) {
    if (text.empty()) {
        return std::wstring();
    }
    const int size = MultiByteToWideChar(codepage, 0, text.data(), static_cast<int>(text.size()),
                                        nullptr, 0);
    if (size <= 0) {
        return std::wstring();
    }
    std::wstring result(static_cast<size_t>(size), L'\0');
    MultiByteToWideChar(codepage, 0, text.data(), static_cast<int>(text.size()),
                        result.data(), size);
    return result;
}

std::string ToUtf8(const std::wstring& text) {
    if (text.empty()) {
        return std::string();
    }
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0, nullptr, nullptr);
    if (size <= 0) {
        return std::string();
    }
    std::string result(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        result.data(), size, nullptr, nullptr);
    return result;
}

std::wstring LimitText(const std::wstring& text, size_t max_chars) {
    if (text.size() <= max_chars) {
        return text;
    }
    return text.substr(0, max_chars);
}

std::string LimitUtf8(const std::string& text, size_t max_chars) {
    if (text.size() <= max_chars) {
        return text;
    }
    size_t end = max_chars;
    while (end > 0 && (static_cast<unsigned char>(text[end]) & 0xC0) == 0x80) {
        --end;
    }
    return text.substr(0, end);
}

std::string JsonEscape(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (unsigned char ch : text) {
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (ch < 0x20) {
                    char buffer[8];
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x", ch);
                    out += buffer;
                } else {
                    out.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    return out;
}

std::string JsonString(const std::string& utf8) {
    return "\"" + JsonEscape(utf8) + "\"";
}

std::string JsonStringW(const std::wstring& text, size_t max_chars = 2048) {
    return JsonString(LimitUtf8(ToUtf8(LimitText(text, max_chars)), max_chars * 4));
}

void AppendUtf8Field(std::string& event, const char* key, const std::string& utf8) {
    event += ",\"";
    event += key;
    event += "\":";
    event += JsonString(utf8);
}

void AppendWideField(std::string& event, const char* key, const std::wstring& text,
                     size_t max_chars = 2048) {
    if (text.empty()) {
        return;
    }
    event += ",\"";
    event += key;
    event += "\":";
    event += JsonStringW(text, max_chars);
}

void AppendU64Field(std::string& event, const char* key, uint64_t value) {
    event += ",\"";
    event += key;
    event += "\":";
    event += std::to_string(value);
}

void AppendBoolField(std::string& event, const char* key, bool value) {
    event += ",\"";
    event += key;
    event += "\":";
    event += value ? "true" : "false";
}

void AppendHexField(std::string& event, const char* key, uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(value));
    AppendUtf8Field(event, key, buffer);
}

uint64_t FileTimeToU64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

std::wstring ModuleDirectory() {
    wchar_t path[1024]{};
    HMODULE module = g_module;
    if (module == nullptr) {
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                               | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCWSTR>(&ModuleDirectory), &module);
    }
    const DWORD length = GetModuleFileNameW(module, path, 1024);
    if (length == 0 || length >= 1024) {
        return std::wstring();
    }
    std::wstring result(path, length);
    const size_t slash = result.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        result.resize(slash);
    }
    return result;
}

bool FileExists(const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY);
}

bool ReadTextFile(const std::wstring& path, std::string* content) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 || size.QuadPart > 1024 * 1024) {
        CloseHandle(file);
        return false;
    }
    content->resize(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    const bool ok = content->empty()
        || (ReadFile(file, content->data(), static_cast<DWORD>(content->size()), &read, nullptr)
            && read == content->size());
    CloseHandle(file);
    return ok;
}

std::string Trim(const std::string& value) {
    size_t start = 0;
    while (start < value.size()
           && (value[start] == ' ' || value[start] == '\t' || value[start] == '\r'
               || value[start] == '\n')) {
        ++start;
    }
    size_t end = value.size();
    while (end > start
           && (value[end - 1] == ' ' || value[end - 1] == '\t' || value[end - 1] == '\r'
               || value[end - 1] == '\n')) {
        --end;
    }
    return value.substr(start, end - start);
}

bool ParseHexBytes(const std::string& text, std::vector<uint8_t>* out) {
    if (text.empty() || (text.size() % 2) != 0) {
        return false;
    }
    out->clear();
    out->reserve(text.size() / 2);
    auto nibble = [](char ch) -> int {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < text.size(); i += 2) {
        const int high = nibble(text[i]);
        const int low = nibble(text[i + 1]);
        if (high < 0 || low < 0) {
            return false;
        }
        out->push_back(static_cast<uint8_t>((high << 4) | low));
    }
    return !out->empty();
}

bool LoadConfigFile(const std::wstring& path, LoaderClientConfig* config, bool* fail_closed,
                    bool* enabled) {
    std::string content;
    if (!ReadTextFile(path, &content)) {
        SetLastErrorText(std::wstring(L"cannot read config: ") + path);
        return false;
    }
    if (content.size() >= 3 && static_cast<unsigned char>(content[0]) == 0xEF
        && static_cast<unsigned char>(content[1]) == 0xBB
        && static_cast<unsigned char>(content[2]) == 0xBF) {
        content.erase(0, 3);
    }
    std::string pipe_name = "\\\\.\\pipe\\DreamAV.Internal.v1";
    std::string peer_id;
    std::string secret_hex;
    std::string secret_text;
    int timeout_ms = 150;
    int connect_timeout_ms = 500;
    int reconnect_interval_ms = 1000;
    bool fail_closed_value = false;
    bool enabled_value = true;

    size_t line_start = 0;
    while (line_start <= content.size()) {
        const size_t line_end = content.find('\n', line_start);
        std::string line = Trim(content.substr(line_start,
            line_end == std::string::npos ? std::string::npos : line_end - line_start));
        if (!line.empty() && line[0] != '#' && line[0] != ';') {
            const size_t equals = line.find('=');
            if (equals != std::string::npos) {
                const std::string key = Trim(line.substr(0, equals));
                std::string value = Trim(line.substr(equals + 1));
                if (value.size() >= 2 && ((value.front() == '"' && value.back() == '"')
                                          || (value.front() == '\'' && value.back() == '\''))) {
                    value = value.substr(1, value.size() - 2);
                }
                std::string lower_key = key;
                std::transform(lower_key.begin(), lower_key.end(), lower_key.begin(),
                               [](unsigned char ch) { return static_cast<char>(::tolower(ch)); });
                auto parse_int = [&](int* target) {
                    try {
                        const int parsed = std::stoi(value);
                        if (parsed > 0) {
                            *target = parsed;
                        }
                    } catch (...) {
                    }
                };
                if (lower_key == "pipe") {
                    pipe_name = value;
                } else if (lower_key == "peer_id") {
                    peer_id = value;
                } else if (lower_key == "secret_hex") {
                    secret_hex = value;
                } else if (lower_key == "secret") {
                    secret_text = value;
                } else if (lower_key == "timeout_ms") {
                    parse_int(&timeout_ms);
                } else if (lower_key == "connect_timeout_ms") {
                    parse_int(&connect_timeout_ms);
                } else if (lower_key == "reconnect_interval_ms") {
                    parse_int(&reconnect_interval_ms);
                } else if (lower_key == "fail_mode") {
                    fail_closed_value = (value == "closed" || value == "fail_closed"
                                         || value == "1" || value == "true");
                } else if (lower_key == "fail_closed") {
                    fail_closed_value = (value == "1" || value == "true" || value == "yes");
                } else if (lower_key == "enabled" || lower_key == "autostart") {
                    enabled_value = !(value == "0" || value == "false" || value == "no");
                }
            }
        }
        if (line_end == std::string::npos) {
            break;
        }
        line_start = line_end + 1;
    }
    if (enabled != nullptr) {
        *enabled = enabled_value;
    }
    if (peer_id.empty()) {
        SetLastErrorText(L"config missing peer_id");
        return false;
    }
    config->pipe_name = ToWide(pipe_name);
    config->peer_id = peer_id;
    if (!secret_hex.empty()) {
        if (!ParseHexBytes(secret_hex, &config->secret)) {
            SetLastErrorText(L"config secret_hex is invalid");
            return false;
        }
    } else if (!secret_text.empty()) {
        config->secret.assign(secret_text.begin(), secret_text.end());
    } else {
        SetLastErrorText(L"config missing secret_hex or secret");
        return false;
    }
    config->timeout_ms = timeout_ms;
    config->connect_timeout_ms = connect_timeout_ms;
    config->reconnect_interval_ms = reconnect_interval_ms;
    config->fail_closed = fail_closed_value;
    if (fail_closed != nullptr) {
        *fail_closed = fail_closed_value;
    }
    return true;
}

void CacheSelfIdentity() {
    g_self_pid = GetCurrentProcessId();
    g_self_ppid = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (Process32FirstW(snapshot, &entry)) {
            do {
                if (entry.th32ProcessID == g_self_pid) {
                    g_self_ppid = entry.th32ParentProcessID;
                    break;
                }
            } while (Process32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
    }
    wchar_t image[1024]{};
    DWORD length = 1024;
    if (QueryFullProcessImageNameW(GetCurrentProcess(), 0, image, &length)) {
        g_self_image.assign(image, length);
    }
    FILETIME creation{}, exit_time{}, kernel{}, user{};
    if (GetProcessTimes(GetCurrentProcess(), &creation, &exit_time, &kernel, &user)) {
        g_self_create_time = FileTimeToU64(creation);
    }
}

struct ProcessInfo {
    uint32_t pid = 0;
    std::wstring image;
    uint64_t create_time = 0;
};

void QueryProcessInfoFromHandle(HANDLE process, uint32_t fallback_pid, ProcessInfo* info) {
    if (info == nullptr) {
        return;
    }
    info->pid = fallback_pid;
    if (process == nullptr) {
        return;
    }
    const DWORD pid = GetProcessId(process);
    if (pid != 0) {
        info->pid = pid;
    }
    wchar_t image[1024]{};
    DWORD length = 1024;
    if (QueryFullProcessImageNameW(process, 0, image, &length)) {
        info->image.assign(image, length);
    }
    FILETIME creation{}, exit_time{}, kernel{}, user{};
    if (GetProcessTimes(process, &creation, &exit_time, &kernel, &user)) {
        info->create_time = FileTimeToU64(creation);
    }
}

void QueryProcessInfoByPid(uint32_t pid, ProcessInfo* info) {
    if (info == nullptr) {
        return;
    }
    info->pid = pid;
    if (pid == 0 || pid == 4) {
        return;
    }
    // Under t_in_hook > 0 the OpenProcess detour passes straight through.
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process != nullptr) {
        QueryProcessInfoFromHandle(process, pid, info);
        CloseHandle(process);
    }
}

// Fast self-process classification used before any CRT/std:: allocation. Low-level
// Nt* hooks such as NtAllocateVirtualMemory can be entered from inside the process
// heap (RtlpExtendHeap) with the heap in a mid-update state; allocating ProcessInfo
// or event strings there re-enters the heap and can corrupt it. Heap growth always
// targets NtCurrentProcess(), so the pseudo-handle check is a pure register compare.
inline bool IsCurrentProcessHandleFast(HANDLE ProcessHandle) {
    if (ProcessHandle == nullptr) {
        return false;
    }
    if (ProcessHandle == GetCurrentProcess()) {
        return true;
    }
    const DWORD pid = GetProcessId(ProcessHandle);
    return pid != 0 && pid == g_self_pid;
}

uint32_t ThreadIdToProcessId(uint32_t thread_id) {
    if (thread_id == 0) {
        return 0;
    }
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return 0;
    }
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);
    uint32_t pid = 0;
    if (Thread32First(snapshot, &entry)) {
        do {
            if (entry.th32ThreadID == thread_id) {
                pid = entry.th32OwnerProcessID;
                break;
            }
        } while (Thread32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return pid;
}

// Resolve a thread handle's id and owning process before any ProcessInfo/std::wstring
// allocation. Returns true when the thread belongs to this process (including the
// current-thread pseudo-handle), so local thread operations can be forwarded directly.
// pid_out receives the resolved owner pid (0 when the thread cannot be resolved).
inline bool ResolveThreadOwnerFast(HANDLE ThreadHandle, uint32_t* thread_id_out,
                                   uint32_t* pid_out) {
    if (thread_id_out != nullptr) {
        *thread_id_out = 0;
    }
    if (pid_out != nullptr) {
        *pid_out = 0;
    }
    if (ThreadHandle == nullptr) {
        return false;
    }
    uint32_t tid = 0;
    if (ThreadHandle == GetCurrentThread()) {
        tid = GetCurrentThreadId();
    } else {
        tid = GetThreadId(ThreadHandle);
    }
    if (tid == 0) {
        return false;
    }
    if (thread_id_out != nullptr) {
        *thread_id_out = tid;
    }
    if (tid == GetCurrentThreadId()) {
        if (pid_out != nullptr) {
            *pid_out = g_self_pid;
        }
        return true;
    }
    const uint32_t owner_pid = ThreadIdToProcessId(tid);
    if (pid_out != nullptr) {
        *pid_out = owner_pid;
    }
    return owner_pid != 0 && owner_pid == g_self_pid;
}

const wchar_t* RootKeyName(HKEY key) {
    if (key == HKEY_CLASSES_ROOT) return L"HKEY_CLASSES_ROOT";
    if (key == HKEY_CURRENT_USER) return L"HKEY_CURRENT_USER";
    if (key == HKEY_LOCAL_MACHINE) return L"HKEY_LOCAL_MACHINE";
    if (key == HKEY_USERS) return L"HKEY_USERS";
    if (key == HKEY_CURRENT_CONFIG) return L"HKEY_CURRENT_CONFIG";
    return L"";
}

using NtQueryKeyFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

std::wstring QueryRegistryPath(HKEY key) {
    static NtQueryKeyFn query_key = reinterpret_cast<NtQueryKeyFn>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryKey")));
    std::wstring subkey;
    if (query_key != nullptr && key != nullptr) {
        // KeyNameInformation = 3
        struct KeyNameBuffer {
            ULONG name_length;
            wchar_t name[1];
        };
        std::vector<uint8_t> buffer(4096, 0);
        ULONG returned = 0;
        const LONG status = query_key(key, 3, buffer.data(),
                                      static_cast<ULONG>(buffer.size()), &returned);
        if (status >= 0) {
            const auto* info = reinterpret_cast<const KeyNameBuffer*>(buffer.data());
            const size_t chars = std::min<size_t>(info->name_length / sizeof(wchar_t), 2000);
            subkey.assign(info->name, chars);
        }
    }
    const wchar_t* root = RootKeyName(key);
    if (root[0] == L'\0') {
        return subkey;
    }
    if (subkey.empty()) {
        return root;
    }
    if (subkey.size() >= wcslen(root) && _wcsnicmp(subkey.c_str(), root, wcslen(root)) == 0) {
        return subkey;
    }
    return std::wstring(root) + L"\\" + subkey;
}

std::wstring RegistryValueData(DWORD type, const BYTE* data, DWORD size) {
    if (data == nullptr || size == 0) {
        return std::wstring();
    }
    if (type == REG_SZ || type == REG_EXPAND_SZ) {
        const auto* text = reinterpret_cast<const wchar_t*>(data);
        size_t chars = size / sizeof(wchar_t);
        while (chars > 0 && text[chars - 1] == L'\0') {
            --chars;
        }
        return LimitText(std::wstring(text, chars), 512);
    }
    if (type == REG_MULTI_SZ) {
        const auto* text = reinterpret_cast<const wchar_t*>(data);
        size_t chars = size / sizeof(wchar_t);
        size_t end = 0;
        while (end < chars && text[end] != L'\0') {
            ++end;
        }
        return LimitText(std::wstring(text, end), 512);
    }
    if (type == REG_DWORD && size >= sizeof(DWORD)) {
        DWORD value = 0;
        std::memcpy(&value, data, sizeof(value));
        return std::to_wstring(value);
    }
    if (type == REG_QWORD && size >= sizeof(uint64_t)) {
        uint64_t value = 0;
        std::memcpy(&value, data, sizeof(value));
        return std::to_wstring(value);
    }
    std::wstring hex = L"hex:";
    const size_t limit = std::min<size_t>(size, 24);
    wchar_t chunk[4]{};
    for (size_t i = 0; i < limit; ++i) {
        std::swprintf(chunk, 4, L"%02x", data[i]);
        hex += chunk;
    }
    return hex;
}

std::string BuildEvent(const char* api, const ProcessInfo* target = nullptr, bool remote = false) {
    std::string event = "{\"api\":" + JsonString(api);
    AppendU64Field(event, "pid", g_self_pid);
    AppendU64Field(event, "ppid", g_self_ppid);
    AppendWideField(event, "image", g_self_image, 512);
    AppendU64Field(event, "create_time", g_self_create_time);
    event += ",\"source\":\"native-api-hook\",\"synchronous\":true";
    if (target != nullptr && target->pid != 0) {
        AppendU64Field(event, "target_pid", target->pid);
        AppendWideField(event, "target_image", target->image, 512);
        AppendU64Field(event, "target_create_time", target->create_time);
        AppendBoolField(event, "remote", remote);
    }
    return event;
}

bool OperationIsEvaluatedLocally(const char* operation) {
    return std::strcmp(operation, "hook") == 0
        || std::strcmp(operation, "process_create") == 0
        || std::strcmp(operation, "registry_set") == 0
        || std::strcmp(operation, "service") == 0
        || std::strcmp(operation, "firmware_set") == 0
        || std::strcmp(operation, "token_use") == 0
        || std::strcmp(operation, "pipe_open") == 0
        || std::strcmp(operation, "pipe_create") == 0
        || std::strcmp(operation, "registry_delete") == 0
        || std::strcmp(operation, "driver_load") == 0
        || std::strcmp(operation, "file_delete") == 0
        || std::strcmp(operation, "file_move") == 0
        || std::strcmp(operation, "file_write") == 0
        || std::strcmp(operation, "clipboard_read") == 0
        || std::strcmp(operation, "device_open") == 0
        || std::strcmp(operation, "device_control") == 0
        || std::strcmp(operation, "device_write") == 0
        || std::strcmp(operation, "network_download") == 0
        || std::strcmp(operation, "network_connect") == 0
        || std::strcmp(operation, "module_load") == 0
        || std::strcmp(operation, "defense_evasion") == 0
        || std::strcmp(operation, "driver_unload") == 0
        || std::strcmp(operation, "dpapi_decrypt") == 0
        || std::strcmp(operation, "section") == 0;
}

bool DebugEnabled();

bool EvaluateEvent(const std::string& event, const char* operation, bool remote) {
    if (DebugEnabled()) {
        std::fwprintf(stderr, L"[hook] eval enter op=%hs remote=%d t=%d\n", operation,
                      remote ? 1 : 0, t_in_hook);
        std::fflush(stderr);
    }
    if (!g_running.load(std::memory_order_acquire)) {
        return false;
    }
    if (!remote && !OperationIsEvaluatedLocally(operation)) {
        return false;
    }
    g_calls.fetch_add(1, std::memory_order_relaxed);
    bool block = false;
    std::string error;
    if (DebugEnabled()) {
        std::fwprintf(stderr, L"[hook] eval ipc done t=%d\n", t_in_hook);
        std::fflush(stderr);
    }
    if (!g_client.Evaluate(event, &block, &error)) {
        if (DebugEnabled()) {
            std::fwprintf(stderr, L"[hook] eval ipc error\n");
            std::fflush(stderr);
        }
        g_ipc_errors.fetch_add(1, std::memory_order_relaxed);
        if (g_fail_closed.load(std::memory_order_relaxed)) {
            g_fail_closed_blocks.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        g_fail_open.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    if (block) {
        g_blocks.fetch_add(1, std::memory_order_relaxed);
    }
    return block;
}

void AppendTargetFields(std::string& event, const ProcessInfo& target, bool remote) {
    AppendU64Field(event, "target_pid", target.pid);
    AppendWideField(event, "target_image", target.image, 512);
    AppendU64Field(event, "target_create_time", target.create_time);
    AppendBoolField(event, "remote", remote);
}

// Token provenance chain: when a process opens a token from another process,
// remember the source process keyed by the token's kernel-maintained TokenId
// LUID. Duplicating the token carries the source forward; later token-use calls
// can then report the real source process instead of the current process.
// The TokenId check prevents stale entries from misattributing a reused handle.
constexpr size_t kMaxTokenProvenance = 128;
constexpr uint64_t kTokenProvenanceTtlMs = 30ULL * 60ULL * 1000ULL;

struct TokenProvenanceEntry {
    HANDLE handle = nullptr;
    uint64_t token_id = 0;
    ProcessInfo source;
    uint64_t seen_ms = 0;
};

std::mutex g_token_provenance_mutex;
std::vector<TokenProvenanceEntry> g_token_provenance;

bool QueryTokenId(HANDLE token, uint64_t* token_id) {
    if (token == nullptr || token == INVALID_HANDLE_VALUE || token_id == nullptr) {
        return false;
    }
    TOKEN_STATISTICS stats{};
    DWORD returned = 0;
    if (!GetTokenInformation(token, TokenStatistics, &stats, sizeof(stats), &returned)) {
        return false;
    }
    const uint64_t value = (static_cast<uint64_t>(stats.TokenId.HighPart) << 32)
        | static_cast<uint64_t>(stats.TokenId.LowPart);
    if (value == 0) {
        return false;
    }
    *token_id = value;
    return true;
}

void PruneTokenProvenanceLocked(uint64_t now_ms) {
    g_token_provenance.erase(
        std::remove_if(g_token_provenance.begin(), g_token_provenance.end(),
                       [now_ms](const TokenProvenanceEntry& entry) {
                           return now_ms > entry.seen_ms
                               && now_ms - entry.seen_ms > kTokenProvenanceTtlMs;
                       }),
        g_token_provenance.end());
}

void RememberTokenProvenance(HANDLE token, const ProcessInfo& target) {
    if (target.pid == 0 || target.pid == g_self_pid) {
        return;
    }
    uint64_t token_id = 0;
    if (!QueryTokenId(token, &token_id)) {
        return;
    }
    const uint64_t now_ms = GetTickCount64();
    std::lock_guard<std::mutex> lock(g_token_provenance_mutex);
    PruneTokenProvenanceLocked(now_ms);
    for (auto& entry : g_token_provenance) {
        if (entry.token_id == token_id) {
            entry.handle = token;
            entry.source = target;
            entry.seen_ms = now_ms;
            return;
        }
    }
    if (g_token_provenance.size() >= kMaxTokenProvenance) {
        g_token_provenance.erase(g_token_provenance.begin());
    }
    TokenProvenanceEntry entry;
    entry.handle = token;
    entry.token_id = token_id;
    entry.source = target;
    entry.seen_ms = now_ms;
    g_token_provenance.push_back(std::move(entry));
}

bool LookupTokenProvenance(HANDLE token, ProcessInfo* source) {
    if (source == nullptr) {
        return false;
    }
    uint64_t token_id = 0;
    if (!QueryTokenId(token, &token_id)) {
        return false;
    }
    const uint64_t now_ms = GetTickCount64();
    std::lock_guard<std::mutex> lock(g_token_provenance_mutex);
    PruneTokenProvenanceLocked(now_ms);
    for (auto& entry : g_token_provenance) {
        if (entry.token_id != token_id) {
            continue;
        }
        entry.handle = token;
        entry.seen_ms = now_ms;
        *source = entry.source;
        return true;
    }
    return false;
}

void ClearTokenProvenance() {
    std::lock_guard<std::mutex> lock(g_token_provenance_mutex);
    g_token_provenance.clear();
}

// Bit positions in the DreamAV high-risk privilege mask emitted in token
// modification events. Only bits 0..9 are defined; the detector normalizes the
// value so future extensions remain compatible.
uint32_t HighRiskPrivilegeBit(DWORD luid_low) {
    switch (luid_low) {
        case 20: return 1u << 0;  // debug privilege
        case 7: return 1u << 1;   // trusted computer base
        case 3: return 1u << 2;   // assign primary token
        case 2: return 1u << 3;   // create token
        case 10: return 1u << 4;  // load driver
        case 29: return 1u << 5;  // impersonate
        case 9: return 1u << 6;   // take ownership
        case 17: return 1u << 7;  // backup
        case 18: return 1u << 8;  // restore
        case 5: return 1u << 9;   // increase quota
        default: return 0;
    }
}

uint32_t ExtractHighRiskPrivilegeMask(const TOKEN_PRIVILEGES* state, DWORD buffer_length,
                                      uint32_t* enabled_count) {
    if (enabled_count != nullptr) {
        *enabled_count = 0;
    }
    if (state == nullptr || buffer_length < sizeof(DWORD)) {
        return 0;
    }
    uint32_t mask = 0;
    uint32_t count_enabled = 0;
    __try {
        DWORD count = state->PrivilegeCount;
        if (count > 64) {
            count = 64;
        }
        const SIZE_T required = sizeof(DWORD) + static_cast<SIZE_T>(count) * sizeof(LUID_AND_ATTRIBUTES);
        if (required > buffer_length) {
            return 0;
        }
        for (DWORD i = 0; i < count; ++i) {
            const LUID_AND_ATTRIBUTES& item = state->Privileges[i];
            if ((item.Attributes & SE_PRIVILEGE_ENABLED) == 0) {
                continue;
            }
            ++count_enabled;
            if (item.Luid.HighPart == 0) {
                mask |= HighRiskPrivilegeBit(item.Luid.LowPart);
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
    if (enabled_count != nullptr) {
        *enabled_count = count_enabled;
    }
    return mask;
}

// Named-pipe path helpers. Win32 callers use \\.\pipe\<name> (also \\?\pipe\)
// while ntdll callers pass \??\pipe\<name> or \Device\NamedPipe\<name>.  The
// canonical form emitted in events is always \\.\pipe\<name>.
bool PrefixIgnoreCasePath(const wchar_t* text, size_t length, const wchar_t* prefix) {
    const size_t prefix_length = std::wcslen(prefix);
    if (text == nullptr || length < prefix_length) {
        return false;
    }
    for (size_t i = 0; i < prefix_length; ++i) {
        wchar_t left = text[i];
        if (left == L'/') {
            left = L'\\';
        }
        const wchar_t right = prefix[i];
        if (left >= L'A' && left <= L'Z') {
            left = static_cast<wchar_t>(left + (L'a' - L'A'));
        }
        if (left != right) {
            return false;
        }
    }
    return true;
}

bool ExtractNamedPipeFromWide(const wchar_t* raw, size_t length, std::wstring* canonical) {
    if (raw == nullptr || canonical == nullptr || length == 0) {
        return false;
    }
    static const wchar_t* const kPrefixes[] = {
        L"\\\\.\\pipe\\",
        L"\\\\?\\pipe\\",
        L"\\??\\pipe\\",
        L"\\dosdevices\\pipe\\",
        L"\\device\\namedpipe\\",
        L"\\??\\device\\namedpipe\\",
        L"\\dosdevices\\device\\namedpipe\\",
    };
    size_t rest_offset = 0;
    for (const wchar_t* prefix : kPrefixes) {
        if (PrefixIgnoreCasePath(raw, length, prefix)) {
            rest_offset = std::wcslen(prefix);
            break;
        }
    }
    if (rest_offset == 0 || rest_offset >= length) {
        return false;
    }
    std::wstring rest;
    rest.reserve(length - rest_offset);
    for (size_t i = rest_offset; i < length; ++i) {
        wchar_t ch = raw[i];
        if (ch == L'/') {
            ch = L'\\';
        }
        if (ch < 0x20 || ch == 0x7F) {
            continue;
        }
        rest.push_back(ch);
    }
    if (rest.empty()) {
        return false;
    }
    if (rest.size() > 480) {
        rest.resize(480);
    }
    canonical->assign(L"\\\\.\\pipe\\");
    canonical->append(rest);
    return true;
}

size_t CopyWideStringSafe(const wchar_t* source, wchar_t* buffer, size_t capacity) {
    if (source == nullptr || buffer == nullptr || capacity == 0) {
        return 0;
    }
    size_t length = 0;
    __try {
        while (length + 1 < capacity && source[length] != L'\0') {
            buffer[length] = source[length];
            ++length;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
    buffer[length] = L'\0';
    return length;
}

size_t CopyNarrowStringSafe(const char* source, char* buffer, size_t capacity) {
    if (source == nullptr || buffer == nullptr || capacity == 0) {
        return 0;
    }
    size_t length = 0;
    __try {
        while (length + 1 < capacity && source[length] != '\0') {
            buffer[length] = source[length];
            ++length;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
    buffer[length] = '\0';
    return length;
}

bool ExtractNamedPipeFromObjectAttributes(POBJECT_ATTRIBUTES attributes,
                                          std::wstring* canonical) {
    if (attributes == nullptr || canonical == nullptr) {
        return false;
    }
    wchar_t buffer[513]{};
    size_t chars = 0;
    __try {
        UNICODE_STRING* name = attributes->ObjectName;
        if (name != nullptr && name->Buffer != nullptr && name->Length > 0) {
            chars = std::min<size_t>(name->Length / sizeof(wchar_t), 512);
            std::memcpy(buffer, name->Buffer, chars * sizeof(wchar_t));
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    if (chars == 0) {
        return false;
    }
    return ExtractNamedPipeFromWide(buffer, chars, canonical);
}

bool ExtractRawDeviceFromWide(const wchar_t* raw, size_t length, std::wstring* canonical) {
    if (raw == nullptr || canonical == nullptr || length == 0) {
        return false;
    }
    std::wstring text;
    text.reserve(std::min<size_t>(length, 512));
    for (size_t i = 0; i < length && text.size() < 512; ++i) {
        wchar_t ch = raw[i];
        if (ch == L'/') {
            ch = L'\\';
        }
        if (ch < 0x20 || ch == 0x7F) {
            continue;
        }
        text.push_back(ch);
    }
    static const wchar_t* const kPrefixes[] = {
        L"\\\\?\\globalroot\\device\\",
        L"\\\\.\\globalroot\\device\\",
        L"\\??\\globalroot\\device\\",
        L"\\dosdevices\\device\\",
        L"\\??\\device\\",
        L"\\device\\",
        L"\\dosdevices\\",
        L"\\global??\\",
        L"\\\\.\\",
        L"\\\\?\\",
        L"\\??\\",
    };
    size_t rest_offset = 0;
    for (const wchar_t* prefix : kPrefixes) {
        if (PrefixIgnoreCasePath(text.c_str(), text.size(), prefix)) {
            rest_offset = std::wcslen(prefix);
            break;
        }
    }
    if (rest_offset == 0 || rest_offset >= text.size()) {
        return false;
    }
    std::wstring rest = text.substr(rest_offset);
    while (!rest.empty() && rest.back() == L'\\') {
        rest.pop_back();
    }
    if (rest.empty()) {
        return false;
    }
    std::wstring lower;
    lower.reserve(rest.size());
    for (wchar_t ch : rest) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
        }
        lower.push_back(ch);
    }
    const bool drive_letter_volume = lower.size() == 2 && lower[1] == L':'
        && lower[0] >= L'a' && lower[0] <= L'z';
    bool nested_raw_device = false;
    const size_t slash = lower.find(L'\\');
    if (slash != std::wstring::npos) {
        // NT raw disk/partition paths: \Device\Harddisk0\DR0 and
        // \Device\Harddisk0\Partition1. Ordinary file paths such as
        // \Device\HarddiskVolume3\Windows\system32\file.dll fall through and
        // stay untracked so writes to normal files keep the fast path.
        if (lower.find(L'\\', slash + 1) != std::wstring::npos) {
            return false;
        }
        const auto digits_after = [](const std::wstring& value, const wchar_t* prefix) {
            const size_t prefix_len = std::wcslen(prefix);
            if (value.size() <= prefix_len || value.compare(0, prefix_len, prefix) != 0) {
                return false;
            }
            for (size_t i = prefix_len; i < value.size(); ++i) {
                if (value[i] < L'0' || value[i] > L'9') {
                    return false;
                }
            }
            return true;
        };
        const std::wstring head = lower.substr(0, slash);
        const std::wstring tail = lower.substr(slash + 1);
        if (!digits_after(head, L"harddisk")
                || (!digits_after(tail, L"dr") && !digits_after(tail, L"partition"))) {
            return false;
        }
        nested_raw_device = true;
    }
    const bool device_name = nested_raw_device || drive_letter_volume
        || lower.rfind(L"physicaldrive", 0) == 0
        || lower.rfind(L"harddisk", 0) == 0
        || lower.rfind(L"volume", 0) == 0;
    if (!device_name) {
        return false;
    }
    canonical->assign(L"\\\\.\\");
    canonical->append(rest);
    return true;
}

bool QueryObjectName(HANDLE handle, std::wstring* name);
bool ReadObjectAttributesNameRaw(POBJECT_ATTRIBUTES attributes, wchar_t* buffer,
                                 size_t capacity, size_t* out_chars);

bool ReadObjectAttributesRootRaw(POBJECT_ATTRIBUTES attributes, HANDLE* root) {
    if (attributes == nullptr || root == nullptr) {
        return false;
    }
    __try {
        *root = attributes->RootDirectory;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool ExtractRawDeviceFromObjectAttributes(POBJECT_ATTRIBUTES attributes,
                                          std::wstring* canonical) {
    if (attributes == nullptr || canonical == nullptr) {
        return false;
    }
    wchar_t buffer[513]{};
    size_t chars = 0;
    if (!ReadObjectAttributesNameRaw(attributes, buffer, std::size(buffer), &chars)
        || chars == 0) {
        return false;
    }
    HANDLE root_directory = nullptr;
    if (!ReadObjectAttributesRootRaw(attributes, &root_directory)) {
        root_directory = nullptr;
    }
    if (ExtractRawDeviceFromWide(buffer, chars, canonical)) {
        return true;
    }
    // A relative ObjectName can be resolved against attributes->RootDirectory
    // (for example a handle to \?? or \Device). Query the root's object name
    // and re-run raw-device recognition on the combined path so relative opens
    // cannot bypass raw-device device_open/write tracking.
    if (root_directory == nullptr || root_directory == INVALID_HANDLE_VALUE) {
        return false;
    }
    std::wstring root_name;
    if (!QueryObjectName(root_directory, &root_name) || root_name.empty()) {
        return false;
    }
    std::wstring combined;
    std::wstring lower_root;
    lower_root.reserve(root_name.size());
    for (wchar_t ch : root_name) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
        }
        lower_root.push_back(ch);
    }
    bool dos_devices_root = lower_root == L"\\??" || lower_root == L"\\global??"
        || lower_root == L"\\dosdevices";
    if (!dos_devices_root) {
        // A handle opened as "\??" reports a per-session object name such as
        // "\Sessions\0\DosDevices\<luid>" (or "\Sessions\<n>\DosDevices\Global").
        // Relative objects resolved below that root still live in the DOS
        // devices namespace, so normalize them to the \?? prefix.
        const std::wstring marker = L"\\dosdevices\\";
        const size_t pos = lower_root.rfind(marker);
        if (pos != std::wstring::npos) {
            const size_t tail_start = pos + marker.size();
            dos_devices_root = tail_start < lower_root.size()
                && lower_root.find(L'\\', tail_start) == std::wstring::npos;
        }
    }
    if (dos_devices_root) {
        combined = L"\\??\\";
    } else {
        combined.assign(root_name);
        if (!combined.empty() && combined.back() != L'\\') {
            combined.push_back(L'\\');
        }
    }
    combined.append(buffer, chars);
    return ExtractRawDeviceFromWide(combined.c_str(), combined.size(), canonical);
}

bool ObjectAttributesHasRootDirectory(POBJECT_ATTRIBUTES attributes) {
    if (attributes == nullptr) {
        return false;
    }
    __try {
        return attributes->RootDirectory != nullptr
            && attributes->RootDirectory != INVALID_HANDLE_VALUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

std::wstring NormalizeFilePathText(const wchar_t* raw, size_t chars) {
    if (raw == nullptr || chars == 0) {
        return std::wstring();
    }
    std::wstring path;
    path.reserve(chars);
    for (size_t i = 0; i < chars; ++i) {
        wchar_t ch = raw[i];
        if (ch == L'\0' || ch < 0x20 || ch == 0x7F) {
            continue;
        }
        if (ch == L'/') {
            ch = L'\\';
        }
        path.push_back(ch);
    }
    if (PrefixIgnoreCasePath(path.c_str(), path.size(), L"\\??\\UNC\\")
        || PrefixIgnoreCasePath(path.c_str(), path.size(), L"\\\\?\\UNC\\")) {
        path = L"\\\\" + path.substr(8);
    } else if (PrefixIgnoreCasePath(path.c_str(), path.size(), L"\\??\\")
               || PrefixIgnoreCasePath(path.c_str(), path.size(), L"\\\\?\\")) {
        path = path.substr(4);
    } else if (PrefixIgnoreCasePath(path.c_str(), path.size(), L"\\DosDevices\\")) {
        path = path.substr(12);
    }
    return LimitText(path, 512);
}

bool ReadObjectAttributesNameRaw(POBJECT_ATTRIBUTES attributes, wchar_t* buffer,
                                 size_t capacity, size_t* out_chars) {
    if (attributes == nullptr || buffer == nullptr || out_chars == nullptr || capacity == 0) {
        return false;
    }
    size_t chars = 0;
    __try {
        UNICODE_STRING* name = attributes->ObjectName;
        if (name != nullptr && name->Buffer != nullptr && name->Length > 0) {
            chars = std::min<size_t>(name->Length / sizeof(wchar_t), capacity - 1);
            std::memcpy(buffer, name->Buffer, chars * sizeof(wchar_t));
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    if (chars == 0) {
        return false;
    }
    *out_chars = chars;
    return true;
}

bool IsRelativeObjectPath(const std::wstring& normalized) {
    if (normalized.empty() || normalized[0] == L'\\') {
        return false;
    }
    if (normalized.size() >= 2 && normalized[1] == L':') {
        return false;
    }
    return true;
}

bool ExtractFilePathFromObjectAttributes(POBJECT_ATTRIBUTES attributes, std::wstring* path) {
    if (path == nullptr) {
        return false;
    }
    wchar_t buffer[513]{};
    size_t chars = 0;
    if (!ReadObjectAttributesNameRaw(attributes, buffer, std::size(buffer), &chars)) {
        return false;
    }
    std::wstring normalized = NormalizeFilePathText(buffer, chars);
    if (normalized.empty()) {
        return false;
    }
    HANDLE root_directory = nullptr;
    if (IsRelativeObjectPath(normalized)
        && ReadObjectAttributesRootRaw(attributes, &root_directory)
        && root_directory != nullptr && root_directory != INVALID_HANDLE_VALUE) {
        std::wstring root_name;
        if (QueryObjectName(root_directory, &root_name) && !root_name.empty()) {
            if (root_name.back() != L'\\') {
                root_name.push_back(L'\\');
            }
            root_name.append(normalized);
            normalized = LimitText(root_name, 512);
        }
    }
    *path = std::move(normalized);
    return true;
}

std::wstring QueryFilePathFromHandle(HANDLE handle) {
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE) {
        return std::wstring();
    }
    wchar_t buffer[1024]{};
    DWORD length = GetFinalPathNameByHandleW(
        handle, buffer, static_cast<DWORD>(std::size(buffer) - 1), FILE_NAME_NORMALIZED);
    if (length == 0 || length >= std::size(buffer)) {
        return std::wstring();
    }
    std::wstring path(buffer, length);
    if (path.rfind(L"\\\\?\\UNC\\", 0) == 0) {
        path = L"\\\\" + path.substr(8);
    } else if (path.rfind(L"\\\\?\\", 0) == 0 && path.size() > 5 && path[5] == L':') {
        path = path.substr(4);
    }
    return LimitText(path, 512);
}

std::string BuildDeviceEvent(const char* api, const char* operation, const char* family,
                             const std::wstring& path, DWORD desired_access) {
    std::string event = BuildEvent(api);
    event += ",\"operation\":";
    event += JsonString(operation);
    event += ",\"file_path\":";
    event += JsonString(ToUtf8(path));
    AppendU64Field(event, "desired_access", desired_access);
    event += ",\"family\":";
    event += JsonString(family);
    return event;
}

std::string BuildFileDeleteEvent(const char* api, const std::wstring& path) {
    std::string event = BuildEvent(api);
    event += ",\"operation\":\"file_delete\",\"file_path\":";
    event += JsonString(ToUtf8(path));
    return event;
}

std::string BuildFileMoveEvent(const char* api, const std::wstring& source,
                               const std::wstring& target) {
    std::string event = BuildEvent(api);
    event += ",\"operation\":\"file_move\",\"file_path\":";
    event += JsonString(ToUtf8(source));
    event += ",\"file_target\":";
    event += JsonString(ToUtf8(target));
    return event;
}

std::string BuildFileLinkEvent(const char* api, const std::wstring& link_path,
                               const std::wstring& target_path) {
    std::string event = BuildEvent(api);
    event += ",\"operation\":\"file_write\",\"file_path\":";
    event += JsonString(ToUtf8(link_path));
    event += ",\"file_target\":";
    event += JsonString(ToUtf8(target_path));
    return event;
}

bool IsModuleOrTrustedLinkPathWide(const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    std::wstring lower;
    lower.reserve(path.size());
    for (wchar_t ch : path) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch - L'A' + L'a');
        }
        lower.push_back(ch);
    }
    auto ends_with = [&lower](const wchar_t* suffix) {
        const size_t len = wcslen(suffix);
        return lower.size() >= len && lower.compare(lower.size() - len, len, suffix) == 0;
    };
    if (ends_with(L".dll") || ends_with(L".ocx") || ends_with(L".cpl")) {
        return true;
    }
    return lower.find(L"\\windows\\") != std::wstring::npos
        || lower.find(L"\\program files\\") != std::wstring::npos
        || lower.find(L"\\program files (x86)\\") != std::wstring::npos;
}

std::string BuildFileWriteEvent(const char* api, const std::wstring& path,
                                DWORD desired_access) {
    std::string event = BuildEvent(api);
    event += ",\"operation\":\"file_write\",\"file_path\":";
    event += JsonString(ToUtf8(path));
    AppendU64Field(event, "desired_access", desired_access);
    return event;
}

bool IsSensitiveStartupWritePath(const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    std::wstring lower;
    lower.reserve(path.size());
    for (wchar_t ch : path) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch - L'A' + L'a');
        }
        lower.push_back(ch);
    }
    if (lower.find(L"\\start menu\\programs\\startup\\") != std::wstring::npos
        || lower.find(L"\\windows\\system32\\tasks\\") != std::wstring::npos
        || lower.find(L"\\windows\\syswow64\\tasks\\") != std::wstring::npos
        || lower.find(L"\\efi\\microsoft\\boot\\") != std::wstring::npos
        || lower.find(L"\\efi\\boot\\") != std::wstring::npos
        || lower.find(L"\\boot\\bcd") != std::wstring::npos
        || lower.find(L"\\recovery\\windowsre\\") != std::wstring::npos
        || lower.find(L"\\windows\\system32\\winload.") != std::wstring::npos
        || lower.find(L"\\windows\\system32\\winresume.") != std::wstring::npos
        || lower.find(L"\\windows\\system32\\boot\\winload.") != std::wstring::npos
        || lower.find(L"\\windows\\system32\\boot\\winresume.") != std::wstring::npos) {
        return true;
    }
    // DLL 植入/预置劫持：系统目录或程序目录里的模块文件被以写权限打开时上报，
    // 由行为守卫结合调用方路径判定（Windows 自身维护与程序自身更新不误报）。
    const bool module_suffix = (lower.size() >= 4
        && (lower.compare(lower.size() - 4, 4, L".dll") == 0
            || lower.compare(lower.size() - 4, 4, L".ocx") == 0
            || lower.compare(lower.size() - 4, 4, L".cpl") == 0));
    if (!module_suffix) {
        return false;
    }
    return lower.find(L"\\windows\\system32\\") != std::wstring::npos
        || lower.find(L"\\windows\\syswow64\\") != std::wstring::npos
        || lower.find(L"\\windows\\winsxs\\") != std::wstring::npos
        || lower.find(L"\\program files\\") != std::wstring::npos
        || lower.find(L"\\program files (x86)\\") != std::wstring::npos;
}

bool HasWriteIntent(DWORD desired_access) {
    return (desired_access & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA
                              | FILE_APPEND_DATA)) != 0;
}

// ------------------------------------------------------------------ raw block write tracking
// Tracks handles successfully opened on raw disk/volume device paths.  Raw
// devices cannot be resolved through GetFinalPathNameByHandleW, so we snapshot
// NtQueryObject(ObjectNameInformation) at open time and compare it before each
// write.  This catches WriteFile/NtWriteFile on already-open raw handles while
// avoiding stale-handle false positives after a handle value is reused.
using FnNtQueryObject = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
FnNtQueryObject p_NtQueryObject = nullptr;

struct ObjectNameInfoBuffer {
    UNICODE_STRING Name;
};

constexpr size_t kMaxTrackedRawDevices = 64;
struct TrackedRawDevice {
    HANDLE handle = nullptr;
    std::wstring path;
    std::wstring identity;
};
TrackedRawDevice g_tracked_raw_devices[kMaxTrackedRawDevices];
size_t g_tracked_raw_count = 0;
size_t g_tracked_raw_next = 0;
SRWLOCK g_tracked_raw_lock = SRWLOCK_INIT;
std::atomic<uint32_t> g_tracked_raw_active{0};

bool EqualsIgnoreCaseWide(const std::wstring& left, const std::wstring& right) {
    if (left.size() != right.size()) {
        return false;
    }
    for (size_t i = 0; i < left.size(); ++i) {
        wchar_t a = left[i];
        wchar_t b = right[i];
        if (a >= L'A' && a <= L'Z') {
            a = static_cast<wchar_t>(a - L'A' + L'a');
        }
        if (b >= L'A' && b <= L'Z') {
            b = static_cast<wchar_t>(b - L'A' + L'a');
        }
        if (a != b) {
            return false;
        }
    }
    return true;
}

bool QueryObjectName(HANDLE handle, std::wstring* name) {
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE || name == nullptr
        || p_NtQueryObject == nullptr) {
        return false;
    }
    alignas(UNICODE_STRING) unsigned char buffer[2048];
    std::memset(buffer, 0, sizeof(buffer));
    ULONG needed = 0;
    const NTSTATUS status = p_NtQueryObject(
        handle, 1 /* ObjectNameInformation */, buffer,
        static_cast<ULONG>(sizeof(buffer)), &needed);
    if (status < 0) {
        return false;
    }
    const auto* info = reinterpret_cast<const ObjectNameInfoBuffer*>(buffer);
    const ULONG length = info->Name.Length;
    if (length == 0 || (length % sizeof(wchar_t)) != 0 || length > 1024) {
        return false;
    }
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(buffer);
    const ULONG_PTR end = base + sizeof(buffer);
    const ULONG_PTR ptr = reinterpret_cast<ULONG_PTR>(info->Name.Buffer);
    if (ptr < base || ptr > end || length > end - ptr) {
        return false;
    }
    name->assign(info->Name.Buffer, length / sizeof(wchar_t));
    return true;
}

void ClearTrackedRawDevices() {
    AcquireSRWLockExclusive(&g_tracked_raw_lock);
    for (size_t i = 0; i < kMaxTrackedRawDevices; ++i) {
        g_tracked_raw_devices[i].handle = nullptr;
        g_tracked_raw_devices[i].path.clear();
        g_tracked_raw_devices[i].identity.clear();
    }
    g_tracked_raw_count = 0;
    g_tracked_raw_next = 0;
    ReleaseSRWLockExclusive(&g_tracked_raw_lock);
    g_tracked_raw_active.store(0, std::memory_order_release);
}

void RememberTrackedRawDevice(HANDLE handle, const std::wstring& path) {
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE || path.empty()) {
        return;
    }
    if (GetFileType(handle) != FILE_TYPE_DISK) {
        return;
    }
    std::wstring identity;
    if (!QueryObjectName(handle, &identity) || identity.empty()) {
        return;
    }
    const std::wstring normalized = LimitText(path, 512);
    AcquireSRWLockExclusive(&g_tracked_raw_lock);
    size_t slot = kMaxTrackedRawDevices;
    for (size_t i = 0; i < g_tracked_raw_count; ++i) {
        if (g_tracked_raw_devices[i].handle == handle) {
            slot = i;
            break;
        }
    }
    if (slot == kMaxTrackedRawDevices) {
        if (g_tracked_raw_count < kMaxTrackedRawDevices) {
            slot = g_tracked_raw_count++;
        } else {
            slot = g_tracked_raw_next % kMaxTrackedRawDevices;
            g_tracked_raw_next = (g_tracked_raw_next + 1) % kMaxTrackedRawDevices;
        }
    }
    g_tracked_raw_devices[slot].handle = handle;
    g_tracked_raw_devices[slot].path = normalized;
    g_tracked_raw_devices[slot].identity = identity;
    const uint32_t active = static_cast<uint32_t>(g_tracked_raw_count);
    ReleaseSRWLockExclusive(&g_tracked_raw_lock);
    g_tracked_raw_active.store(active, std::memory_order_release);
}

void ForgetTrackedRawDevice(HANDLE handle, const std::wstring& identity) {
    AcquireSRWLockExclusive(&g_tracked_raw_lock);
    for (size_t i = 0; i < g_tracked_raw_count; ++i) {
        if (g_tracked_raw_devices[i].handle == handle
            && EqualsIgnoreCaseWide(g_tracked_raw_devices[i].identity, identity)) {
            const size_t last = g_tracked_raw_count - 1;
            if (i != last) {
                g_tracked_raw_devices[i] = std::move(g_tracked_raw_devices[last]);
            }
            g_tracked_raw_devices[last].handle = nullptr;
            g_tracked_raw_devices[last].path.clear();
            g_tracked_raw_devices[last].identity.clear();
            --g_tracked_raw_count;
            break;
        }
    }
    const uint32_t active = static_cast<uint32_t>(g_tracked_raw_count);
    ReleaseSRWLockExclusive(&g_tracked_raw_lock);
    g_tracked_raw_active.store(active, std::memory_order_release);
}

void ForgetTrackedRawDeviceHandle(HANDLE handle) {
    AcquireSRWLockExclusive(&g_tracked_raw_lock);
    for (size_t i = 0; i < g_tracked_raw_count;) {
        if (g_tracked_raw_devices[i].handle == handle) {
            const size_t last = g_tracked_raw_count - 1;
            if (i != last) {
                g_tracked_raw_devices[i] = std::move(g_tracked_raw_devices[last]);
            }
            g_tracked_raw_devices[last].handle = nullptr;
            g_tracked_raw_devices[last].path.clear();
            g_tracked_raw_devices[last].identity.clear();
            --g_tracked_raw_count;
        } else {
            ++i;
        }
    }
    const uint32_t active = static_cast<uint32_t>(g_tracked_raw_count);
    ReleaseSRWLockExclusive(&g_tracked_raw_lock);
    g_tracked_raw_active.store(active, std::memory_order_release);
}

bool IsCurrentProcessHandle(HANDLE process_handle) {
    if (process_handle == nullptr) {
        return false;
    }
    if (process_handle == GetCurrentProcess()) {
        return true;
    }
    return GetProcessId(process_handle) == GetCurrentProcessId();
}

bool MatchTrackedRawDeviceWrite(HANDLE handle, std::wstring* path) {
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE || path == nullptr) {
        return false;
    }
    if (g_tracked_raw_active.load(std::memory_order_acquire) == 0) {
        return false;
    }
    std::wstring cached_path;
    std::wstring identity;
    bool found = false;
    AcquireSRWLockShared(&g_tracked_raw_lock);
    for (size_t i = 0; i < g_tracked_raw_count; ++i) {
        if (g_tracked_raw_devices[i].handle == handle) {
            cached_path = g_tracked_raw_devices[i].path;
            identity = g_tracked_raw_devices[i].identity;
            found = true;
            break;
        }
    }
    ReleaseSRWLockShared(&g_tracked_raw_lock);
    if (!found) {
        return false;
    }
    std::wstring current;
    if (QueryObjectName(handle, &current)) {
        if (!EqualsIgnoreCaseWide(identity, current)) {
            ForgetTrackedRawDevice(handle, identity);
            return false;
        }
    } else if (GetFileType(handle) != FILE_TYPE_DISK) {
        return false;
    }
    *path = cached_path;
    return true;
}

// ------------------------------------------------------------------ function pointers
using FnVirtualAllocEx = LPVOID(WINAPI*)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD);
using FnVirtualProtectEx = BOOL(WINAPI*)(HANDLE, LPVOID, SIZE_T, DWORD, PDWORD);
using FnWriteProcessMemory = BOOL(WINAPI*)(HANDLE, LPVOID, LPCVOID, SIZE_T, SIZE_T*);
using FnReadProcessMemory = BOOL(WINAPI*)(HANDLE, LPCVOID, LPVOID, SIZE_T, SIZE_T*);
using FnCreateRemoteThread = HANDLE(WINAPI*)(HANDLE, LPSECURITY_ATTRIBUTES, SIZE_T,
                                             LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
using FnCreateRemoteThreadEx = HANDLE(WINAPI*)(HANDLE, LPSECURITY_ATTRIBUTES, SIZE_T,
                                               LPTHREAD_START_ROUTINE, LPVOID, DWORD,
                                               LPPROC_THREAD_ATTRIBUTE_LIST, LPDWORD);
using FnOpenProcess = HANDLE(WINAPI*)(DWORD, BOOL, DWORD);
using FnQueueUserAPC = DWORD(WINAPI*)(PAPCFUNC, HANDLE, ULONG_PTR);
using FnThreadSimple = DWORD(WINAPI*)(HANDLE);
using FnSetThreadContext = BOOL(WINAPI*)(HANDLE, const CONTEXT*);
using FnWow64SetThreadContext = BOOL(WINAPI*)(HANDLE, const void*);
using FnSetWindowsHookEx = HHOOK(WINAPI*)(int, HOOKPROC, HINSTANCE, DWORD);
using FnGetClipboardData = HANDLE(WINAPI*)(UINT);
using FnCreateProcessW = BOOL(WINAPI*)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES,
                                      LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR,
                                      LPSTARTUPINFOW, LPPROCESS_INFORMATION);
using FnCreateProcessA = BOOL(WINAPI*)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES,
                                      LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR,
                                      LPSTARTUPINFOA, LPPROCESS_INFORMATION);
using FnWinExec = UINT(WINAPI*)(LPCSTR, UINT);
using FnTerminateProcess = BOOL(WINAPI*)(HANDLE, UINT);
using FnOpenProcessToken = BOOL(WINAPI*)(HANDLE, DWORD, PHANDLE);
using FnRegSetValueExW = LSTATUS(WINAPI*)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE*, DWORD);
using FnRegSetValueExA = LSTATUS(WINAPI*)(HKEY, LPCSTR, DWORD, DWORD, const BYTE*, DWORD);
using FnRegDeleteValueW = LSTATUS(WINAPI*)(HKEY, LPCWSTR);
using FnRegDeleteValueA = LSTATUS(WINAPI*)(HKEY, LPCSTR);
using FnRegDeleteKeyW = LSTATUS(WINAPI*)(HKEY, LPCWSTR);
using FnRegDeleteKeyA = LSTATUS(WINAPI*)(HKEY, LPCSTR);
using FnRegDeleteKeyExW = LSTATUS(WINAPI*)(HKEY, LPCWSTR, REGSAM, DWORD);
using FnRegDeleteKeyExA = LSTATUS(WINAPI*)(HKEY, LPCSTR, REGSAM, DWORD);
using FnCreateServiceW = SC_HANDLE(WINAPI*)(SC_HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD,
                                           DWORD, LPCWSTR, LPCWSTR, LPDWORD, LPCWSTR, LPCWSTR,
                                           LPCWSTR);
using FnCreateServiceA = SC_HANDLE(WINAPI*)(SC_HANDLE, LPCSTR, LPCSTR, DWORD, DWORD, DWORD,
                                           DWORD, LPCSTR, LPCSTR, LPDWORD, LPCSTR, LPCSTR,
                                           LPCSTR);
using FnCreateProcessWithTokenW = BOOL(WINAPI*)(HANDLE, DWORD, LPCWSTR, LPWSTR, DWORD, LPVOID,
                                               LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
using FnDuplicateTokenEx = BOOL(WINAPI*)(HANDLE, DWORD, LPSECURITY_ATTRIBUTES,
                                         SECURITY_IMPERSONATION_LEVEL, TOKEN_TYPE, PHANDLE);
using FnDuplicateToken = HANDLE(WINAPI*)(HANDLE, SECURITY_IMPERSONATION_LEVEL);
using FnImpersonateLoggedOnUser = BOOL(WINAPI*)(HANDLE);
using FnSetThreadToken = BOOL(WINAPI*)(PHANDLE, HANDLE);
using FnAdjustTokenPrivileges = BOOL(WINAPI*)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD,
                                               PTOKEN_PRIVILEGES, PDWORD);
using FnSetTokenInformation = BOOL(WINAPI*)(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD);
using FnCreateFileW = HANDLE(WINAPI*)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD,
                                     HANDLE);
using FnCreateFileA = HANDLE(WINAPI*)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD,
                                     HANDLE);
using FnCreateNamedPipeW = HANDLE(WINAPI*)(LPCWSTR, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD,
                                          LPSECURITY_ATTRIBUTES);
using FnCreateNamedPipeA = HANDLE(WINAPI*)(LPCSTR, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD,
                                          LPSECURITY_ATTRIBUTES);
using FnMiniDumpWriteDump = BOOL(WINAPI*)(HANDLE, DWORD, HANDLE, int, void*, void*, void*);

struct NativeClientId {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
};

// Native ntdll layer hooks: block direct syscall-stub calls before they reach
// the kernel even when a caller bypasses kernel32/advapi32.
using FnNtAllocateVirtualMemory = NTSTATUS(NTAPI*)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG,
                                                   ULONG);
using FnNtProtectVirtualMemory = NTSTATUS(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
using FnNtWriteVirtualMemory = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
using FnNtReadVirtualMemory = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
using FnNtOpenProcess = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                         NativeClientId*);
using FnNtCreateThreadEx = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE,
                                           PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
using FnNtCreateThread = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE,
                                          PVOID, PCONTEXT, PVOID, BOOLEAN);
using FnNtQueueApcThread = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, PVOID, PVOID);
using FnNtQueueApcThreadEx = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID, PVOID, PVOID, PVOID);
using FnNtQueueApcThreadEx2 = NTSTATUS(NTAPI*)(HANDLE, HANDLE, ULONG, PVOID, PVOID, PVOID,
                                              PVOID);
using FnQueueUserAPC2 = BOOL(WINAPI*)(PAPCFUNC, HANDLE, ULONG_PTR, DWORD);
using FnNtAllocateVirtualMemoryEx = NTSTATUS(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, ULONG,
                                                    PVOID, ULONG);
using FnNtMapViewOfSectionEx = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID*, PLARGE_INTEGER, PSIZE_T,
                                               ULONG, ULONG, PVOID, ULONG);
using FnNtUnmapViewOfSectionEx = NTSTATUS(NTAPI*)(HANDLE, PVOID, ULONG);
using FnNtSetContextThread = NTSTATUS(NTAPI*)(HANDLE, const CONTEXT*);
using FnNtThreadControl = NTSTATUS(NTAPI*)(HANDLE, PULONG);
using FnNtProcessSimple = NTSTATUS(NTAPI*)(HANDLE);
using FnRtlCreateProcessReflection = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, PVOID, HANDLE,
                                                      PVOID);
using FnNtOpenProcessToken = NTSTATUS(NTAPI*)(HANDLE, DWORD, PHANDLE);
using FnNtOpenProcessTokenEx = NTSTATUS(NTAPI*)(HANDLE, DWORD, ULONG, PHANDLE);
using FnNtOpenThreadToken = NTSTATUS(NTAPI*)(HANDLE, DWORD, BOOLEAN, PHANDLE);
using FnNtAdjustPrivilegesToken = NTSTATUS(NTAPI*)(HANDLE, BOOLEAN, PTOKEN_PRIVILEGES, ULONG,
                                                    PTOKEN_PRIVILEGES, PULONG);
using FnNtSetInformationToken = NTSTATUS(NTAPI*)(HANDLE, TOKEN_INFORMATION_CLASS, PVOID, ULONG);
using FnNtCreateFile = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                        PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG,
                                        ULONG, PVOID, ULONG);
using FnNtSetValueKey = NTSTATUS(NTAPI*)(HANDLE, PUNICODE_STRING, ULONG, ULONG, PVOID, ULONG);
using FnNtDeleteValueKey = NTSTATUS(NTAPI*)(HANDLE, PUNICODE_STRING);
using FnNtDeleteKey = NTSTATUS(NTAPI*)(HANDLE);
using FnNtLoadDriver = NTSTATUS(NTAPI*)(PUNICODE_STRING);
using FnNtTerminateProcess = NTSTATUS(NTAPI*)(HANDLE, NTSTATUS);
using FnNtMapViewOfSection = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T,
                                              PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
using FnNtUnmapViewOfSection = NTSTATUS(NTAPI*)(HANDLE, PVOID);

// Extended execution / native / service / registry / file / network hooks.
using FnCreateProcessAsUserW = BOOL(WINAPI*)(HANDLE, LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES,
                                            LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID,
                                            LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
using FnCreateProcessAsUserA = BOOL(WINAPI*)(HANDLE, LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES,
                                            LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID,
                                            LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
using FnCreateProcessWithLogonW = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPCWSTR,
                                               LPWSTR, DWORD, LPVOID, LPCWSTR,
                                               LPSTARTUPINFOW, LPPROCESS_INFORMATION);
using FnShellExecuteExW = BOOL(WINAPI*)(SHELLEXECUTEINFOW*);
using FnShellExecuteExA = BOOL(WINAPI*)(SHELLEXECUTEINFOA*);
using FnNtCreateUserProcess = NTSTATUS(NTAPI*)(PHANDLE, PHANDLE, ACCESS_MASK, ACCESS_MASK,
                                               POBJECT_ATTRIBUTES, POBJECT_ATTRIBUTES, ULONG,
                                               ULONG, PVOID, PVOID, PVOID);
using FnNtCreateProcess = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE,
                                           BOOLEAN, HANDLE, HANDLE, HANDLE);
using FnNtCreateProcessEx = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE,
                                              ULONG, HANDLE, HANDLE, HANDLE, ULONG);
using FnRtlCreateUserThread = NTSTATUS(NTAPI*)(HANDLE, PVOID, BOOLEAN, ULONG, SIZE_T, SIZE_T,
                                               PVOID, PVOID, PHANDLE, PVOID);
using FnNtCreateSection = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                           PLARGE_INTEGER, ULONG, ULONG, HANDLE);
using FnNtCreateSectionEx = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                             PLARGE_INTEGER, ULONG, ULONG, HANDLE, PVOID, ULONG);
using FnNtDuplicateObject = NTSTATUS(NTAPI*)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK,
                                             ULONG, ULONG);
using FnNtSetInformationThread = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
using FnNtSetInformationProcess = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
using FnOpenServiceW = SC_HANDLE(WINAPI*)(SC_HANDLE, LPCWSTR, DWORD);
using FnOpenServiceA = SC_HANDLE(WINAPI*)(SC_HANDLE, LPCSTR, DWORD);
using FnCloseServiceHandle = BOOL(WINAPI*)(SC_HANDLE);
using FnStartServiceW = BOOL(WINAPI*)(SC_HANDLE, DWORD, LPCWSTR*);
using FnStartServiceA = BOOL(WINAPI*)(SC_HANDLE, DWORD, LPCSTR*);
using FnSetFirmwareEnvironmentVariableW = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, PVOID, DWORD);
using FnSetFirmwareEnvironmentVariableA = BOOL(WINAPI*)(LPCSTR, LPCSTR, PVOID, DWORD);
using FnChangeServiceConfigW = BOOL(WINAPI*)(SC_HANDLE, DWORD, DWORD, DWORD, LPCWSTR, LPCWSTR,
                                            LPDWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
using FnChangeServiceConfigA = BOOL(WINAPI*)(SC_HANDLE, DWORD, DWORD, DWORD, LPCSTR, LPCSTR,
                                            LPDWORD, LPCSTR, LPCSTR, LPCSTR, LPCSTR);
using FnChangeServiceConfig2W = BOOL(WINAPI*)(SC_HANDLE, DWORD, LPVOID);
using FnChangeServiceConfig2A = BOOL(WINAPI*)(SC_HANDLE, DWORD, LPVOID);
using FnDeleteService = BOOL(WINAPI*)(SC_HANDLE);
using FnControlService = BOOL(WINAPI*)(SC_HANDLE, DWORD, LPSERVICE_STATUS);
using FnRegCreateKeyExW = LSTATUS(WINAPI*)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM,
                                          const LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);
using FnRegCreateKeyExA = LSTATUS(WINAPI*)(HKEY, LPCSTR, DWORD, LPSTR, DWORD, REGSAM,
                                          const LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);
using FnRegSetKeyValueW = LSTATUS(WINAPI*)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPCVOID, DWORD);
using FnRegSetKeyValueA = LSTATUS(WINAPI*)(HKEY, LPCSTR, LPCSTR, DWORD, LPCVOID, DWORD);
using FnRegRenameKey = LSTATUS(WINAPI*)(HKEY, LPCWSTR, LPCWSTR);
using FnRegRestoreKeyW = LSTATUS(WINAPI*)(HKEY, LPCWSTR, DWORD);
using FnRegRestoreKeyA = LSTATUS(WINAPI*)(HKEY, LPCSTR, DWORD);
using FnNtCreateKey = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG,
                                       PUNICODE_STRING, ULONG, PULONG);
using FnNtRenameKey = NTSTATUS(NTAPI*)(HANDLE, PUNICODE_STRING);
using FnNtRestoreKey = NTSTATUS(NTAPI*)(HANDLE, HANDLE, ULONG);
using FnDeleteFileW = BOOL(WINAPI*)(LPCWSTR);
using FnDeleteFileA = BOOL(WINAPI*)(LPCSTR);
using FnMoveFileExW = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, DWORD);
using FnMoveFileExA = BOOL(WINAPI*)(LPCSTR, LPCSTR, DWORD);
using FnCreateHardLinkW = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, LPSECURITY_ATTRIBUTES);
using FnCreateHardLinkA = BOOL(WINAPI*)(LPCSTR, LPCSTR, LPSECURITY_ATTRIBUTES);
using FnCreateSymbolicLinkW = BOOLEAN(WINAPI*)(LPCWSTR, LPCWSTR, DWORD);
using FnCreateSymbolicLinkA = BOOLEAN(WINAPI*)(LPCSTR, LPCSTR, DWORD);
using FnSetFileInformationByHandle = BOOL(WINAPI*)(HANDLE, int, LPVOID, DWORD);
using FnNtSetInformationFile = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
using FnNtOpenFile = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                      PIO_STATUS_BLOCK, ULONG, ULONG);
using FnDeviceIoControl = BOOL(WINAPI*)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD,
                                       LPOVERLAPPED);
using FnWriteFile = BOOL(WINAPI*)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
using FnNtWriteFile = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID,
                                       ULONG, PLARGE_INTEGER, PULONG);
using FnNtWriteFileGather = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
                                            PVOID, ULONG, PLARGE_INTEGER, PULONG);
using FnNtDeviceIoControlFile = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID, PVOID,
                                                 PIO_STATUS_BLOCK, ULONG, PVOID, ULONG, PVOID,
                                                 ULONG);
using FnNtFsControlFile = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, ULONG,
                                          PVOID, ULONG, PVOID, ULONG);
using FnNtUnloadDriver = NTSTATUS(NTAPI*)(PUNICODE_STRING);
using FnUrlDownloadToFileW = HRESULT(WINAPI*)(void*, LPCWSTR, LPCWSTR, DWORD, void*);
using FnUrlDownloadToFileA = HRESULT(WINAPI*)(void*, LPCSTR, LPCSTR, DWORD, void*);
using FnInternetOpenUrlW = HINTERNET(WINAPI*)(HINTERNET, LPCWSTR, LPCWSTR, DWORD, DWORD,
                                              DWORD_PTR);
using FnInternetOpenUrlA = HINTERNET(WINAPI*)(HINTERNET, LPCSTR, LPCSTR, DWORD, DWORD,
                                              DWORD_PTR);
using FnWinHttpConnect = HINTERNET(WINAPI*)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
using FnLdrLoadDll = NTSTATUS(NTAPI*)(PWSTR, PULONG, PUNICODE_STRING, PVOID*);
using FnSetDllDirectoryW = BOOL(WINAPI*)(LPCWSTR);
using FnSetDefaultDllDirectories = BOOL(WINAPI*)(DWORD);
using FnSetDllDirectoryA = BOOL(WINAPI*)(LPCSTR);
using FnAddDllDirectory = DLL_DIRECTORY_COOKIE(WINAPI*)(PCWSTR);
using FnCryptUnprotectData = BOOL(WINAPI*)(DATA_BLOB*, LPWSTR*, DATA_BLOB*, LPVOID,
                                           CRYPTPROTECT_PROMPTSTRUCT*, DWORD, DATA_BLOB*);

FnVirtualAllocEx p_VirtualAllocEx = nullptr;
FnVirtualProtectEx p_VirtualProtectEx = nullptr;
FnWriteProcessMemory p_WriteProcessMemory = nullptr;
FnReadProcessMemory p_ReadProcessMemory = nullptr;
FnCreateRemoteThread p_CreateRemoteThread = nullptr;
FnCreateRemoteThreadEx p_CreateRemoteThreadEx = nullptr;
FnOpenProcess p_OpenProcess = nullptr;
FnQueueUserAPC p_QueueUserAPC = nullptr;
FnThreadSimple p_SuspendThread = nullptr;
FnThreadSimple p_ResumeThread = nullptr;
FnSetThreadContext p_SetThreadContext = nullptr;
FnWow64SetThreadContext p_Wow64SetThreadContext = nullptr;
FnThreadSimple p_Wow64SuspendThread = nullptr;
FnSetWindowsHookEx p_SetWindowsHookExW = nullptr;
FnSetWindowsHookEx p_SetWindowsHookExA = nullptr;
FnGetClipboardData p_GetClipboardData = nullptr;
FnCreateProcessW p_CreateProcessW = nullptr;
FnCreateProcessA p_CreateProcessA = nullptr;
FnWinExec p_WinExec = nullptr;
FnTerminateProcess p_TerminateProcess = nullptr;
FnOpenProcessToken p_OpenProcessToken = nullptr;
FnRegSetValueExW p_RegSetValueExW = nullptr;
FnRegSetValueExA p_RegSetValueExA = nullptr;
FnRegDeleteValueW p_RegDeleteValueW = nullptr;
FnRegDeleteValueA p_RegDeleteValueA = nullptr;
FnRegDeleteKeyW p_RegDeleteKeyW = nullptr;
FnRegDeleteKeyA p_RegDeleteKeyA = nullptr;
FnRegDeleteKeyExW p_RegDeleteKeyExW = nullptr;
FnRegDeleteKeyExA p_RegDeleteKeyExA = nullptr;
FnCreateServiceW p_CreateServiceW = nullptr;
FnCreateServiceA p_CreateServiceA = nullptr;
FnCreateProcessWithTokenW p_CreateProcessWithTokenW = nullptr;
FnDuplicateTokenEx p_DuplicateTokenEx = nullptr;
FnDuplicateToken p_DuplicateToken = nullptr;
FnImpersonateLoggedOnUser p_ImpersonateLoggedOnUser = nullptr;
FnSetThreadToken p_SetThreadToken = nullptr;
FnAdjustTokenPrivileges p_AdjustTokenPrivileges = nullptr;
FnSetTokenInformation p_SetTokenInformation = nullptr;
FnCreateFileW p_CreateFileW = nullptr;
FnCreateFileA p_CreateFileA = nullptr;
FnCreateNamedPipeW p_CreateNamedPipeW = nullptr;
FnCreateNamedPipeA p_CreateNamedPipeA = nullptr;
FnMiniDumpWriteDump p_MiniDumpWriteDump = nullptr;
FnNtAllocateVirtualMemory p_NtAllocateVirtualMemory = nullptr;
FnNtAllocateVirtualMemoryEx p_NtAllocateVirtualMemoryEx = nullptr;
FnNtProtectVirtualMemory p_NtProtectVirtualMemory = nullptr;
FnNtWriteVirtualMemory p_NtWriteVirtualMemory = nullptr;
FnNtReadVirtualMemory p_NtReadVirtualMemory = nullptr;
FnNtOpenProcess p_NtOpenProcess = nullptr;
FnNtCreateThreadEx p_NtCreateThreadEx = nullptr;
FnNtCreateThread p_NtCreateThread = nullptr;
FnNtQueueApcThread p_NtQueueApcThread = nullptr;
FnNtQueueApcThreadEx p_NtQueueApcThreadEx = nullptr;
FnNtQueueApcThreadEx2 p_NtQueueApcThreadEx2 = nullptr;
FnQueueUserAPC2 p_QueueUserAPC2 = nullptr;
FnNtSetContextThread p_NtSetContextThread = nullptr;
FnNtThreadControl p_NtSuspendThread = nullptr;
FnNtThreadControl p_NtResumeThread = nullptr;
FnNtThreadControl p_NtAlertResumeThread = nullptr;
FnNtProcessSimple p_NtSuspendProcess = nullptr;
FnNtProcessSimple p_NtResumeProcess = nullptr;
FnRtlCreateProcessReflection p_RtlCreateProcessReflection = nullptr;
FnNtOpenProcessToken p_NtOpenProcessToken = nullptr;
FnNtOpenProcessTokenEx p_NtOpenProcessTokenEx = nullptr;
FnNtOpenThreadToken p_NtOpenThreadToken = nullptr;
FnNtAdjustPrivilegesToken p_NtAdjustPrivilegesToken = nullptr;
FnNtSetInformationToken p_NtSetInformationToken = nullptr;
FnNtCreateFile p_NtCreateFile = nullptr;
FnNtSetValueKey p_NtSetValueKey = nullptr;
FnNtDeleteValueKey p_NtDeleteValueKey = nullptr;
FnNtDeleteKey p_NtDeleteKey = nullptr;
FnNtLoadDriver p_NtLoadDriver = nullptr;
FnNtTerminateProcess p_NtTerminateProcess = nullptr;
FnNtMapViewOfSection p_NtMapViewOfSection = nullptr;
FnNtMapViewOfSectionEx p_NtMapViewOfSectionEx = nullptr;
FnNtUnmapViewOfSection p_NtUnmapViewOfSection = nullptr;
FnNtUnmapViewOfSectionEx p_NtUnmapViewOfSectionEx = nullptr;
FnCreateProcessAsUserW p_CreateProcessAsUserW = nullptr;
FnCreateProcessAsUserA p_CreateProcessAsUserA = nullptr;
FnCreateProcessWithLogonW p_CreateProcessWithLogonW = nullptr;
FnShellExecuteExW p_ShellExecuteExW = nullptr;
FnShellExecuteExA p_ShellExecuteExA = nullptr;
FnNtCreateUserProcess p_NtCreateUserProcess = nullptr;
FnNtCreateProcess p_NtCreateProcess = nullptr;
FnNtCreateProcessEx p_NtCreateProcessEx = nullptr;
FnRtlCreateUserThread p_RtlCreateUserThread = nullptr;
FnNtCreateSection p_NtCreateSection = nullptr;
FnNtCreateSectionEx p_NtCreateSectionEx = nullptr;
FnNtDuplicateObject p_NtDuplicateObject = nullptr;
FnNtSetInformationThread p_NtSetInformationThread = nullptr;
FnNtSetInformationProcess p_NtSetInformationProcess = nullptr;
FnOpenServiceW p_OpenServiceW = nullptr;
FnOpenServiceA p_OpenServiceA = nullptr;
FnCloseServiceHandle p_CloseServiceHandle = nullptr;
FnStartServiceW p_StartServiceW = nullptr;
FnStartServiceA p_StartServiceA = nullptr;
FnSetFirmwareEnvironmentVariableW p_SetFirmwareEnvironmentVariableW = nullptr;
FnSetFirmwareEnvironmentVariableA p_SetFirmwareEnvironmentVariableA = nullptr;
FnChangeServiceConfigW p_ChangeServiceConfigW = nullptr;
FnChangeServiceConfigA p_ChangeServiceConfigA = nullptr;
FnChangeServiceConfig2W p_ChangeServiceConfig2W = nullptr;
FnChangeServiceConfig2A p_ChangeServiceConfig2A = nullptr;
FnDeleteService p_DeleteService = nullptr;
FnControlService p_ControlService = nullptr;
FnRegCreateKeyExW p_RegCreateKeyExW = nullptr;
FnRegCreateKeyExA p_RegCreateKeyExA = nullptr;
FnRegSetKeyValueW p_RegSetKeyValueW = nullptr;
FnRegSetKeyValueA p_RegSetKeyValueA = nullptr;
FnRegRenameKey p_RegRenameKey = nullptr;
FnRegRestoreKeyW p_RegRestoreKeyW = nullptr;
FnRegRestoreKeyA p_RegRestoreKeyA = nullptr;
FnNtCreateKey p_NtCreateKey = nullptr;
FnNtRenameKey p_NtRenameKey = nullptr;
FnNtRestoreKey p_NtRestoreKey = nullptr;
FnDeleteFileW p_DeleteFileW = nullptr;
FnDeleteFileA p_DeleteFileA = nullptr;
FnMoveFileExW p_MoveFileExW = nullptr;
FnMoveFileExA p_MoveFileExA = nullptr;
FnCreateHardLinkW p_CreateHardLinkW = nullptr;
FnCreateHardLinkA p_CreateHardLinkA = nullptr;
FnCreateSymbolicLinkW p_CreateSymbolicLinkW = nullptr;
FnCreateSymbolicLinkA p_CreateSymbolicLinkA = nullptr;
FnSetFileInformationByHandle p_SetFileInformationByHandle = nullptr;
FnNtSetInformationFile p_NtSetInformationFile = nullptr;
FnNtOpenFile p_NtOpenFile = nullptr;
FnDeviceIoControl p_DeviceIoControl = nullptr;
FnWriteFile p_WriteFile = nullptr;
FnNtWriteFile p_NtWriteFile = nullptr;
FnNtWriteFileGather p_NtWriteFileGather = nullptr;
FnNtDeviceIoControlFile p_NtDeviceIoControlFile = nullptr;
FnNtFsControlFile p_NtFsControlFile = nullptr;
FnNtUnloadDriver p_NtUnloadDriver = nullptr;
FnUrlDownloadToFileW p_UrlDownloadToFileW = nullptr;
FnUrlDownloadToFileA p_UrlDownloadToFileA = nullptr;
FnInternetOpenUrlW p_InternetOpenUrlW = nullptr;
FnInternetOpenUrlA p_InternetOpenUrlA = nullptr;
FnWinHttpConnect p_WinHttpConnect = nullptr;
FnLdrLoadDll p_LdrLoadDll = nullptr;
FnSetDllDirectoryW p_SetDllDirectoryW = nullptr;
FnSetDefaultDllDirectories p_SetDefaultDllDirectories = nullptr;
FnSetDllDirectoryA p_SetDllDirectoryA = nullptr;
FnAddDllDirectory p_AddDllDirectory = nullptr;
FnCryptUnprotectData p_CryptUnprotectData = nullptr;

// ------------------------------------------------------------------ memory / thread detours
LPVOID WINAPI Detour_VirtualAllocEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize,
                                    DWORD flAllocationType, DWORD flProtect) {
    if (t_in_hook > 0 || p_VirtualAllocEx == nullptr) {
        return p_VirtualAllocEx != nullptr
            ? p_VirtualAllocEx(hProcess, lpAddress, dwSize, flAllocationType, flProtect)
            : nullptr;
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(hProcess, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("VirtualAllocEx", &target, remote);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(lpAddress));
    AppendU64Field(event, "size", dwSize);
    AppendU64Field(event, "desired_access", flAllocationType);
    AppendU64Field(event, "protection", flProtect);
    event += "}";
    if (EvaluateEvent(event, "alloc", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return p_VirtualAllocEx(hProcess, lpAddress, dwSize, flAllocationType, flProtect);
}

BOOL WINAPI Detour_VirtualProtectEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize,
                                    DWORD flNewProtect, PDWORD lpflOldProtect) {
    if (t_in_hook > 0 || p_VirtualProtectEx == nullptr) {
        return p_VirtualProtectEx != nullptr
            ? p_VirtualProtectEx(hProcess, lpAddress, dwSize, flNewProtect, lpflOldProtect)
            : FALSE;
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(hProcess, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("VirtualProtectEx", &target, remote);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(lpAddress));
    AppendU64Field(event, "size", dwSize);
    AppendU64Field(event, "protection", flNewProtect);
    event += "}";
    if (EvaluateEvent(event, "protect", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_VirtualProtectEx(hProcess, lpAddress, dwSize, flNewProtect, lpflOldProtect);
}

BOOL WINAPI Detour_WriteProcessMemory(HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer,
                                      SIZE_T nSize, SIZE_T* lpNumberOfBytesWritten) {
    if (t_in_hook > 0 || p_WriteProcessMemory == nullptr) {
        return p_WriteProcessMemory != nullptr
            ? p_WriteProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesWritten)
            : FALSE;
    }
    if (DebugEnabled()) {
        std::fwprintf(stderr, L"[hook] write enter t=%d\n", t_in_hook);
        std::fflush(stderr);
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(hProcess, 0, &target);
    if (DebugEnabled()) {
        std::fwprintf(stderr, L"[hook] write info pid=%u self=%u t=%d\n", target.pid, g_self_pid,
                      t_in_hook);
        std::fflush(stderr);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("WriteProcessMemory", &target, remote);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(lpBaseAddress));
    AppendU64Field(event, "size", nSize);
    event += "}";
    if (EvaluateEvent(event, "write", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (DebugEnabled()) {
        std::fwprintf(stderr, L"[hook] write calling original\n");
        std::fflush(stderr);
    }
    const BOOL result = p_WriteProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize,
                                             lpNumberOfBytesWritten);
    if (DebugEnabled()) {
        std::fwprintf(stderr, L"[hook] write original returned ok=%d\n", result);
        std::fflush(stderr);
    }
    return result;
}

BOOL WINAPI Detour_ReadProcessMemory(HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer,
                                     SIZE_T nSize, SIZE_T* lpNumberOfBytesRead) {
    if (t_in_hook > 0 || p_ReadProcessMemory == nullptr) {
        return p_ReadProcessMemory != nullptr
            ? p_ReadProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesRead)
            : FALSE;
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(hProcess, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("ReadProcessMemory", &target, remote);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(lpBaseAddress));
    AppendU64Field(event, "size", nSize);
    event += "}";
    if (EvaluateEvent(event, "read", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_ReadProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize,
                               lpNumberOfBytesRead);
}

HANDLE WINAPI Detour_CreateRemoteThread(HANDLE hProcess, LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                        SIZE_T dwStackSize, LPTHREAD_START_ROUTINE lpStartAddress,
                                        LPVOID lpParameter, DWORD dwCreationFlags,
                                        LPDWORD lpThreadId) {
    if (t_in_hook > 0 || p_CreateRemoteThread == nullptr) {
        return p_CreateRemoteThread != nullptr
            ? p_CreateRemoteThread(hProcess, lpThreadAttributes, dwStackSize, lpStartAddress,
                                   lpParameter, dwCreationFlags, lpThreadId)
            : nullptr;
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(hProcess, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("CreateRemoteThread", &target, remote);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(lpStartAddress));
    AppendU64Field(event, "size", dwStackSize);
    AppendU64Field(event, "creation_flags", dwCreationFlags);
    event += "}";
    if (EvaluateEvent(event, "thread_create", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return p_CreateRemoteThread(hProcess, lpThreadAttributes, dwStackSize, lpStartAddress,
                                lpParameter, dwCreationFlags, lpThreadId);
}

HANDLE WINAPI Detour_CreateRemoteThreadEx(HANDLE hProcess,
                                          LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                          SIZE_T dwStackSize,
                                          LPTHREAD_START_ROUTINE lpStartAddress,
                                          LPVOID lpParameter, DWORD dwCreationFlags,
                                          LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList,
                                          LPDWORD lpThreadId) {
    if (t_in_hook > 0 || p_CreateRemoteThreadEx == nullptr) {
        return p_CreateRemoteThreadEx != nullptr
            ? p_CreateRemoteThreadEx(hProcess, lpThreadAttributes, dwStackSize, lpStartAddress,
                                     lpParameter, dwCreationFlags, lpAttributeList, lpThreadId)
            : nullptr;
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(hProcess, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("CreateRemoteThreadEx", &target, remote);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(lpStartAddress));
    AppendU64Field(event, "size", dwStackSize);
    AppendU64Field(event, "creation_flags", dwCreationFlags);
    event += "}";
    if (EvaluateEvent(event, "thread_create", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return p_CreateRemoteThreadEx(hProcess, lpThreadAttributes, dwStackSize, lpStartAddress,
                                  lpParameter, dwCreationFlags, lpAttributeList, lpThreadId);
}

HANDLE WINAPI Detour_OpenProcess(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId) {
    if (t_in_hook > 0 || p_OpenProcess == nullptr) {
        return p_OpenProcess != nullptr
            ? p_OpenProcess(dwDesiredAccess, bInheritHandle, dwProcessId)
            : nullptr;
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoByPid(dwProcessId, &target);
    const bool remote = dwProcessId != 0 && dwProcessId != g_self_pid;
    std::string event = BuildEvent("OpenProcess", &target, remote);
    AppendU64Field(event, "desired_access", dwDesiredAccess);
    event += "}";
    if (EvaluateEvent(event, "open_process", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return p_OpenProcess(dwDesiredAccess, bInheritHandle, dwProcessId);
}

DWORD WINAPI Detour_QueueUserAPC(PAPCFUNC pfnAPC, HANDLE hThread, ULONG_PTR dwData) {
    if (t_in_hook > 0 || p_QueueUserAPC == nullptr) {
        return p_QueueUserAPC != nullptr
            ? p_QueueUserAPC(pfnAPC, hThread, dwData) : 0;
    }
    HookGuard guard;
    (void)dwData;
    ProcessInfo target;
    QueryProcessInfoFromHandle(nullptr, ThreadIdToProcessId(GetThreadId(hThread)), &target);
    if (target.pid != 0) {
        QueryProcessInfoByPid(target.pid, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("QueueUserAPC", &target, remote);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(pfnAPC));
    event += "}";
    if (EvaluateEvent(event, "apc", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return 0;
    }
    return p_QueueUserAPC(pfnAPC, hThread, dwData);
}

DWORD WINAPI Detour_SuspendThread(HANDLE hThread) {
    if (t_in_hook > 0 || p_SuspendThread == nullptr) {
        return p_SuspendThread != nullptr ? p_SuspendThread(hThread) : static_cast<DWORD>(-1);
    }
    HookGuard guard;
    ProcessInfo target;
    const uint32_t pid = ThreadIdToProcessId(GetThreadId(hThread));
    if (pid != 0) {
        QueryProcessInfoByPid(pid, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("SuspendThread", &target, remote);
    AppendU64Field(event, "thread_id", GetThreadId(hThread));
    event += "}";
    if (EvaluateEvent(event, "suspend", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return static_cast<DWORD>(-1);
    }
    return p_SuspendThread(hThread);
}

DWORD WINAPI Detour_ResumeThread(HANDLE hThread) {
    if (t_in_hook > 0 || p_ResumeThread == nullptr) {
        return p_ResumeThread != nullptr ? p_ResumeThread(hThread) : static_cast<DWORD>(-1);
    }
    HookGuard guard;
    ProcessInfo target;
    const uint32_t pid = ThreadIdToProcessId(GetThreadId(hThread));
    if (pid != 0) {
        QueryProcessInfoByPid(pid, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("ResumeThread", &target, remote);
    AppendU64Field(event, "thread_id", GetThreadId(hThread));
    event += "}";
    if (EvaluateEvent(event, "resume", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return static_cast<DWORD>(-1);
    }
    return p_ResumeThread(hThread);
}

BOOL WINAPI Detour_SetThreadContext(HANDLE hThread, const CONTEXT* lpContext) {
    if (t_in_hook > 0 || p_SetThreadContext == nullptr) {
        return p_SetThreadContext != nullptr ? p_SetThreadContext(hThread, lpContext) : FALSE;
    }
    HookGuard guard;
    ProcessInfo target;
    const uint32_t pid = ThreadIdToProcessId(GetThreadId(hThread));
    if (pid != 0) {
        QueryProcessInfoByPid(pid, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("SetThreadContext", &target, remote);
    AppendU64Field(event, "thread_id", GetThreadId(hThread));
    event += "}";
    if (EvaluateEvent(event, "set_context", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_SetThreadContext(hThread, lpContext);
}

DWORD WINAPI Detour_Wow64SuspendThread(HANDLE hThread) {
    if (t_in_hook > 0 || p_Wow64SuspendThread == nullptr) {
        return p_Wow64SuspendThread != nullptr
            ? p_Wow64SuspendThread(hThread) : static_cast<DWORD>(-1);
    }
    HookGuard guard;
    ProcessInfo target;
    const DWORD thread_id = GetThreadId(hThread);
    const uint32_t pid = thread_id != 0 ? ThreadIdToProcessId(thread_id) : 0;
    if (pid != 0) {
        QueryProcessInfoByPid(pid, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("Wow64SuspendThread", &target, remote);
    AppendU64Field(event, "thread_id", thread_id);
    event += "}";
    if (EvaluateEvent(event, "suspend", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return static_cast<DWORD>(-1);
    }
    return p_Wow64SuspendThread(hThread);
}

BOOL WINAPI Detour_Wow64SetThreadContext(HANDLE hThread, const void* lpContext) {
    if (t_in_hook > 0 || p_Wow64SetThreadContext == nullptr) {
        return p_Wow64SetThreadContext != nullptr
            ? p_Wow64SetThreadContext(hThread, lpContext) : FALSE;
    }
    HookGuard guard;
    ProcessInfo target;
    const DWORD thread_id = GetThreadId(hThread);
    const uint32_t pid = thread_id != 0 ? ThreadIdToProcessId(thread_id) : 0;
    if (pid != 0) {
        QueryProcessInfoByPid(pid, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("Wow64SetThreadContext", &target, remote);
    AppendU64Field(event, "thread_id", thread_id);
    event += "}";
    if (EvaluateEvent(event, "set_context", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_Wow64SetThreadContext(hThread, lpContext);
}

// ------------------------------------------------------------------ hook / process detours
HHOOK WINAPI Detour_SetWindowsHookExW(int idHook, HOOKPROC lpfn, HINSTANCE hmod, DWORD dwThreadId) {
    if (t_in_hook > 0 || p_SetWindowsHookExW == nullptr) {
        return p_SetWindowsHookExW != nullptr
            ? p_SetWindowsHookExW(idHook, lpfn, hmod, dwThreadId) : nullptr;
    }
    HookGuard guard;
    std::string event = BuildEvent("SetWindowsHookExW");
    AppendU64Field(event, "hook_id", static_cast<uint32_t>(idHook));
    AppendU64Field(event, "thread_id", dwThreadId);
    if (hmod != nullptr) {
        wchar_t module[1024]{};
        const DWORD length = GetModuleFileNameW(hmod, module, 1024);
        if (length > 0 && length < 1024) {
            AppendWideField(event, "module", std::wstring(module, length), 512);
        }
    }
    event += "}";
    if (EvaluateEvent(event, "hook", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return p_SetWindowsHookExW(idHook, lpfn, hmod, dwThreadId);
}

HHOOK WINAPI Detour_SetWindowsHookExA(int idHook, HOOKPROC lpfn, HINSTANCE hmod, DWORD dwThreadId) {
    if (t_in_hook > 0 || p_SetWindowsHookExA == nullptr) {
        return p_SetWindowsHookExA != nullptr
            ? p_SetWindowsHookExA(idHook, lpfn, hmod, dwThreadId) : nullptr;
    }
    HookGuard guard;
    std::string event = BuildEvent("SetWindowsHookExA");
    AppendU64Field(event, "hook_id", static_cast<uint32_t>(idHook));
    AppendU64Field(event, "thread_id", dwThreadId);
    if (hmod != nullptr) {
        wchar_t module[1024]{};
        const DWORD length = GetModuleFileNameW(hmod, module, 1024);
        if (length > 0 && length < 1024) {
            AppendWideField(event, "module", std::wstring(module, length), 512);
        }
    }
    event += "}";
    if (EvaluateEvent(event, "hook", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return p_SetWindowsHookExA(idHook, lpfn, hmod, dwThreadId);
}

HANDLE WINAPI Detour_GetClipboardData(UINT uFormat) {
    if (t_in_hook > 0 || p_GetClipboardData == nullptr) {
        return p_GetClipboardData != nullptr ? p_GetClipboardData(uFormat) : nullptr;
    }
    HookGuard guard;
    std::string event = BuildEvent("GetClipboardData");
    event += ",\"operation\":\"clipboard_read\"";
    AppendU64Field(event, "format", static_cast<uint32_t>(uFormat));
    event += "}";
    if (EvaluateEvent(event, "clipboard_read", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return p_GetClipboardData(uFormat);
}

BOOL WINAPI Detour_CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
                                  LPSECURITY_ATTRIBUTES lpProcessAttributes,
                                  LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles,
                                  DWORD dwCreationFlags, LPVOID lpEnvironment,
                                  LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
                                  LPPROCESS_INFORMATION lpProcessInformation) {
    if (t_in_hook > 0 || p_CreateProcessW == nullptr) {
        return p_CreateProcessW != nullptr
            ? p_CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes,
                               lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment,
                               lpCurrentDirectory, lpStartupInfo, lpProcessInformation)
            : FALSE;
    }
    HookGuard guard;
    std::string event = BuildEvent("CreateProcessW");
    const wchar_t* command = lpCommandLine != nullptr ? lpCommandLine : lpApplicationName;
    if (command != nullptr) {
        AppendWideField(event, "command_line", std::wstring(command), 2048);
    }
    AppendU64Field(event, "creation_flags", dwCreationFlags);
    AppendU64Field(event, "parent_pid", g_self_pid);
    event += "}";
    if (EvaluateEvent(event, "process_create", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes,
                            lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment,
                            lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
}

BOOL WINAPI Detour_CreateProcessA(LPCSTR lpApplicationName, LPSTR lpCommandLine,
                                  LPSECURITY_ATTRIBUTES lpProcessAttributes,
                                  LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles,
                                  DWORD dwCreationFlags, LPVOID lpEnvironment,
                                  LPCSTR lpCurrentDirectory, LPSTARTUPINFOA lpStartupInfo,
                                  LPPROCESS_INFORMATION lpProcessInformation) {
    if (t_in_hook > 0 || p_CreateProcessA == nullptr) {
        return p_CreateProcessA != nullptr
            ? p_CreateProcessA(lpApplicationName, lpCommandLine, lpProcessAttributes,
                               lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment,
                               lpCurrentDirectory, lpStartupInfo, lpProcessInformation)
            : FALSE;
    }
    HookGuard guard;
    std::string event = BuildEvent("CreateProcessA");
    const char* command = lpCommandLine != nullptr ? lpCommandLine : lpApplicationName;
    if (command != nullptr) {
        AppendWideField(event, "command_line", ToWide(std::string(command), CP_ACP), 2048);
    }
    AppendU64Field(event, "creation_flags", dwCreationFlags);
    AppendU64Field(event, "parent_pid", g_self_pid);
    event += "}";
    if (EvaluateEvent(event, "process_create", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_CreateProcessA(lpApplicationName, lpCommandLine, lpProcessAttributes,
                            lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment,
                            lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
}

UINT WINAPI Detour_WinExec(LPCSTR lpCmdLine, UINT uCmdShow) {
    if (t_in_hook > 0 || p_WinExec == nullptr) {
        return p_WinExec != nullptr ? p_WinExec(lpCmdLine, uCmdShow) : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    std::string event = BuildEvent("WinExec");
    if (lpCmdLine != nullptr) {
        AppendWideField(event, "command_line", ToWide(std::string(lpCmdLine), CP_ACP), 2048);
    }
    AppendU64Field(event, "parent_pid", g_self_pid);
    event += "}";
    if (EvaluateEvent(event, "process_create", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    return p_WinExec(lpCmdLine, uCmdShow);
}

BOOL WINAPI Detour_TerminateProcess(HANDLE hProcess, UINT uExitCode) {
    if (t_in_hook > 0 || p_TerminateProcess == nullptr) {
        return p_TerminateProcess != nullptr
            ? p_TerminateProcess(hProcess, uExitCode) : FALSE;
    }
    HookGuard guard;
    // Self termination is normal exit behavior; only audit termination of
    // another process (including protected/system targets).
    if (hProcess != nullptr && hProcess != GetCurrentProcess()) {
        ProcessInfo target;
        QueryProcessInfoFromHandle(hProcess, 0, &target);
        if (target.pid != 0 && target.pid != g_self_pid) {
            std::string event = BuildEvent("TerminateProcess", &target, true);
            event += "}";
            if (EvaluateEvent(event, "process_terminate", true)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return FALSE;
            }
        }
    }
    return p_TerminateProcess(hProcess, uExitCode);
}

// ------------------------------------------------------------------ token / registry / service detours
BOOL WINAPI Detour_OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle) {
    if (t_in_hook > 0 || p_OpenProcessToken == nullptr) {
        return p_OpenProcessToken != nullptr
            ? p_OpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle) : FALSE;
    }
    HookGuard guard;
    // Opening the current process token is not a cross-process token access
    // and is never recorded in token provenance. Forwarding it directly keeps
    // self-token opens (including internal advapi32/LSA lookups) off the
    // event-building and pipe-evaluation path.
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_OpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle);
    }
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("OpenProcessToken", &target, remote);
    AppendU64Field(event, "desired_access", DesiredAccess);
    event += "}";
    if (EvaluateEvent(event, "token", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    const BOOL result = p_OpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle);
    if (result && TokenHandle != nullptr) {
        RememberTokenProvenance(*TokenHandle, target);
    }
    return result;
}

std::string BuildRegistryEvent(const char* api, HKEY key, const std::wstring& value_name,
                               DWORD type, const BYTE* data, DWORD size) {
    std::string event = BuildEvent(api);
    AppendWideField(event, "registry_path", QueryRegistryPath(key), 512);
    AppendWideField(event, "value_name", value_name, 256);
    AppendWideField(event, "value_data", RegistryValueData(type, data, size), 512);
    event += "}";
    return event;
}

std::wstring JoinRegistryPath(HKEY key, const std::wstring& subkey) {
    const std::wstring base = QueryRegistryPath(key);
    if (subkey.empty()) {
        return base;
    }
    if (base.empty()) {
        return subkey;
    }
    if (base.back() == L'\\') {
        return base + subkey;
    }
    return base + L"\\" + subkey;
}

std::string BuildRegistryDeleteEvent(const char* api, HKEY key, const std::wstring& value_name) {
    std::string event = BuildEvent(api);
    AppendWideField(event, "registry_path", QueryRegistryPath(key), 512);
    if (!value_name.empty()) {
        AppendWideField(event, "value_name", value_name, 256);
    }
    event += "}";
    return event;
}

std::string BuildRegistryDeleteKeyEvent(const char* api, HKEY key, const std::wstring& subkey) {
    std::string event = BuildEvent(api);
    AppendWideField(event, "registry_path", JoinRegistryPath(key, subkey), 512);
    event += "}";
    return event;
}

// Service handles are cached so follow-up operations on an opened service can
// carry the service name without repeatedly querying the SCM.
struct ServiceHandleEntry {
    SC_HANDLE handle;
    std::wstring name;
};
std::mutex g_service_handle_mutex;
std::vector<ServiceHandleEntry> g_service_handles;
constexpr size_t kMaxServiceHandles = 128;

void RememberServiceHandle(SC_HANDLE handle, const std::wstring& name) {
    if (handle == nullptr || name.empty()) {
        return;
    }
    std::lock_guard<std::mutex> lock(g_service_handle_mutex);
    for (auto it = g_service_handles.begin(); it != g_service_handles.end(); ++it) {
        if (it->handle == handle) {
            it->name = name;
            return;
        }
    }
    if (g_service_handles.size() >= kMaxServiceHandles) {
        g_service_handles.erase(g_service_handles.begin());
    }
    g_service_handles.push_back({handle, name});
}

std::wstring LookupServiceHandle(SC_HANDLE handle) {
    if (handle == nullptr) {
        return std::wstring();
    }
    std::lock_guard<std::mutex> lock(g_service_handle_mutex);
    for (auto it = g_service_handles.rbegin(); it != g_service_handles.rend(); ++it) {
        if (it->handle == handle) {
            return it->name;
        }
    }
    return std::wstring();
}

void ForgetServiceHandle(SC_HANDLE handle) {
    if (handle == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(g_service_handle_mutex);
    g_service_handles.erase(
        std::remove_if(g_service_handles.begin(), g_service_handles.end(),
                       [handle](const ServiceHandleEntry& entry) { return entry.handle == handle; }),
        g_service_handles.end());
}

void ClearServiceHandles() {
    std::lock_guard<std::mutex> lock(g_service_handle_mutex);
    g_service_handles.clear();
}

void AppendServiceAction(std::string& event, const wchar_t* action) {
    event += ",\"service_action\":";
    event += JsonString(ToUtf8(std::wstring(action)));
}

LSTATUS WINAPI Detour_RegSetValueExW(HKEY hKey, LPCWSTR lpValueName, DWORD Reserved, DWORD dwType,
                                     const BYTE* lpData, DWORD cbData) {
    if (t_in_hook > 0 || p_RegSetValueExW == nullptr) {
        return p_RegSetValueExW != nullptr
            ? p_RegSetValueExW(hKey, lpValueName, Reserved, dwType, lpData, cbData)
            : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    const std::wstring value_name = lpValueName != nullptr ? lpValueName : L"";
    std::string event = BuildRegistryEvent("RegSetValueExW", hKey, value_name, dwType, lpData, cbData);
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    return p_RegSetValueExW(hKey, lpValueName, Reserved, dwType, lpData, cbData);
}

LSTATUS WINAPI Detour_RegSetValueExA(HKEY hKey, LPCSTR lpValueName, DWORD Reserved, DWORD dwType,
                                     const BYTE* lpData, DWORD cbData) {
    if (t_in_hook > 0 || p_RegSetValueExA == nullptr) {
        return p_RegSetValueExA != nullptr
            ? p_RegSetValueExA(hKey, lpValueName, Reserved, dwType, lpData, cbData)
            : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    std::wstring value_name;
    if (lpValueName != nullptr) {
        value_name = ToWide(std::string(lpValueName), CP_ACP);
    }
    std::vector<wchar_t> converted;
    const BYTE* data = lpData;
    DWORD size = cbData;
    if ((dwType == REG_SZ || dwType == REG_EXPAND_SZ || dwType == REG_MULTI_SZ)
        && lpData != nullptr && cbData > 0) {
        const std::wstring text = ToWide(
            std::string(reinterpret_cast<const char*>(lpData), cbData), CP_ACP);
        converted.assign(text.begin(), text.end());
        converted.push_back(L'\0');
        if (dwType == REG_MULTI_SZ) {
            converted.push_back(L'\0');
        }
        data = reinterpret_cast<const BYTE*>(converted.data());
        size = static_cast<DWORD>(converted.size() * sizeof(wchar_t));
    }
    std::string event = BuildRegistryEvent("RegSetValueExA", hKey, value_name, dwType, data, size);
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    return p_RegSetValueExA(hKey, lpValueName, Reserved, dwType, lpData, cbData);
}

LSTATUS WINAPI Detour_RegDeleteValueW(HKEY hKey, LPCWSTR lpValueName) {
    if (t_in_hook > 0 || p_RegDeleteValueW == nullptr) {
        return p_RegDeleteValueW != nullptr
            ? p_RegDeleteValueW(hKey, lpValueName) : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    const std::wstring value_name = lpValueName != nullptr ? lpValueName : L"";
    std::string event = BuildRegistryDeleteEvent("RegDeleteValueW", hKey, value_name);
    if (EvaluateEvent(event, "registry_delete", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    return p_RegDeleteValueW(hKey, lpValueName);
}

LSTATUS WINAPI Detour_RegDeleteValueA(HKEY hKey, LPCSTR lpValueName) {
    if (t_in_hook > 0 || p_RegDeleteValueA == nullptr) {
        return p_RegDeleteValueA != nullptr
            ? p_RegDeleteValueA(hKey, lpValueName) : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    std::wstring value_name;
    if (lpValueName != nullptr) {
        value_name = ToWide(std::string(lpValueName), CP_ACP);
    }
    std::string event = BuildRegistryDeleteEvent("RegDeleteValueA", hKey, value_name);
    if (EvaluateEvent(event, "registry_delete", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    return p_RegDeleteValueA(hKey, lpValueName);
}

LSTATUS WINAPI Detour_RegDeleteKeyW(HKEY hKey, LPCWSTR lpSubKey) {
    if (t_in_hook > 0 || p_RegDeleteKeyW == nullptr) {
        return p_RegDeleteKeyW != nullptr
            ? p_RegDeleteKeyW(hKey, lpSubKey) : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    if (lpSubKey != nullptr) {
        std::string event = BuildRegistryDeleteKeyEvent(
            "RegDeleteKeyW", hKey, std::wstring(lpSubKey));
        if (EvaluateEvent(event, "registry_delete", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return ERROR_ACCESS_DENIED;
        }
    }
    return p_RegDeleteKeyW(hKey, lpSubKey);
}

LSTATUS WINAPI Detour_RegDeleteKeyA(HKEY hKey, LPCSTR lpSubKey) {
    if (t_in_hook > 0 || p_RegDeleteKeyA == nullptr) {
        return p_RegDeleteKeyA != nullptr
            ? p_RegDeleteKeyA(hKey, lpSubKey) : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    if (lpSubKey != nullptr) {
        std::string event = BuildRegistryDeleteKeyEvent(
            "RegDeleteKeyA", hKey, ToWide(std::string(lpSubKey), CP_ACP));
        if (EvaluateEvent(event, "registry_delete", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return ERROR_ACCESS_DENIED;
        }
    }
    return p_RegDeleteKeyA(hKey, lpSubKey);
}

LSTATUS WINAPI Detour_RegDeleteKeyExW(HKEY hKey, LPCWSTR lpSubKey, REGSAM samDesired,
                                      DWORD Reserved) {
    if (t_in_hook > 0 || p_RegDeleteKeyExW == nullptr) {
        return p_RegDeleteKeyExW != nullptr
            ? p_RegDeleteKeyExW(hKey, lpSubKey, samDesired, Reserved) : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    if (lpSubKey != nullptr) {
        std::string event = BuildRegistryDeleteKeyEvent(
            "RegDeleteKeyExW", hKey, std::wstring(lpSubKey));
        if (EvaluateEvent(event, "registry_delete", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return ERROR_ACCESS_DENIED;
        }
    }
    return p_RegDeleteKeyExW(hKey, lpSubKey, samDesired, Reserved);
}

LSTATUS WINAPI Detour_RegDeleteKeyExA(HKEY hKey, LPCSTR lpSubKey, REGSAM samDesired,
                                      DWORD Reserved) {
    if (t_in_hook > 0 || p_RegDeleteKeyExA == nullptr) {
        return p_RegDeleteKeyExA != nullptr
            ? p_RegDeleteKeyExA(hKey, lpSubKey, samDesired, Reserved) : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    if (lpSubKey != nullptr) {
        std::string event = BuildRegistryDeleteKeyEvent(
            "RegDeleteKeyExA", hKey, ToWide(std::string(lpSubKey), CP_ACP));
        if (EvaluateEvent(event, "registry_delete", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return ERROR_ACCESS_DENIED;
        }
    }
    return p_RegDeleteKeyExA(hKey, lpSubKey, samDesired, Reserved);
}

SC_HANDLE WINAPI Detour_CreateServiceW(SC_HANDLE hSCManager, LPCWSTR lpServiceName,
                                       LPCWSTR lpDisplayName, DWORD dwDesiredAccess,
                                       DWORD dwServiceType, DWORD dwStartType,
                                       DWORD dwErrorControl, LPCWSTR lpBinaryPathName,
                                       LPCWSTR lpLoadOrderGroup, LPDWORD lpdwTagId,
                                       LPCWSTR lpDependencies, LPCWSTR lpServiceStartName,
                                       LPCWSTR lpPassword) {
    if (t_in_hook > 0 || p_CreateServiceW == nullptr) {
        return p_CreateServiceW != nullptr
            ? p_CreateServiceW(hSCManager, lpServiceName, lpDisplayName, dwDesiredAccess,
                               dwServiceType, dwStartType, dwErrorControl, lpBinaryPathName,
                               lpLoadOrderGroup, lpdwTagId, lpDependencies, lpServiceStartName,
                               lpPassword)
            : nullptr;
    }
    HookGuard guard;
    std::string event = BuildEvent("CreateServiceW");
    if (lpServiceName != nullptr) AppendWideField(event, "service_name", std::wstring(lpServiceName), 256);
    if (lpBinaryPathName != nullptr) AppendWideField(event, "service_binary", std::wstring(lpBinaryPathName), 1024);
    AppendServiceAction(event, L"create");
    event += "}";
    if (EvaluateEvent(event, "service", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    SC_HANDLE created = p_CreateServiceW(hSCManager, lpServiceName, lpDisplayName, dwDesiredAccess,
                                         dwServiceType, dwStartType, dwErrorControl,
                                         lpBinaryPathName, lpLoadOrderGroup, lpdwTagId,
                                         lpDependencies, lpServiceStartName, lpPassword);
    if (created != nullptr && lpServiceName != nullptr) {
        RememberServiceHandle(created, std::wstring(lpServiceName));
    }
    return created;
}

SC_HANDLE WINAPI Detour_CreateServiceA(SC_HANDLE hSCManager, LPCSTR lpServiceName,
                                       LPCSTR lpDisplayName, DWORD dwDesiredAccess,
                                       DWORD dwServiceType, DWORD dwStartType,
                                       DWORD dwErrorControl, LPCSTR lpBinaryPathName,
                                       LPCSTR lpLoadOrderGroup, LPDWORD lpdwTagId,
                                       LPCSTR lpDependencies, LPCSTR lpServiceStartName,
                                       LPCSTR lpPassword) {
    if (t_in_hook > 0 || p_CreateServiceA == nullptr) {
        return p_CreateServiceA != nullptr
            ? p_CreateServiceA(hSCManager, lpServiceName, lpDisplayName, dwDesiredAccess,
                               dwServiceType, dwStartType, dwErrorControl, lpBinaryPathName,
                               lpLoadOrderGroup, lpdwTagId, lpDependencies, lpServiceStartName,
                               lpPassword)
            : nullptr;
    }
    HookGuard guard;
    std::string event = BuildEvent("CreateServiceA");
    if (lpServiceName != nullptr) AppendWideField(event, "service_name", ToWide(lpServiceName, CP_ACP), 256);
    if (lpBinaryPathName != nullptr) AppendWideField(event, "service_binary", ToWide(lpBinaryPathName, CP_ACP), 1024);
    AppendServiceAction(event, L"create");
    event += "}";
    if (EvaluateEvent(event, "service", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    SC_HANDLE created = p_CreateServiceA(hSCManager, lpServiceName, lpDisplayName, dwDesiredAccess,
                                         dwServiceType, dwStartType, dwErrorControl,
                                         lpBinaryPathName, lpLoadOrderGroup, lpdwTagId,
                                         lpDependencies, lpServiceStartName, lpPassword);
    if (created != nullptr && lpServiceName != nullptr) {
        RememberServiceHandle(created, ToWide(lpServiceName, CP_ACP));
    }
    return created;
}

BOOL WINAPI Detour_CreateProcessWithTokenW(HANDLE hToken, DWORD dwLogonFlags,
                                           LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
                                           DWORD dwCreationFlags, LPVOID lpEnvironment,
                                           LPCWSTR lpCurrentDirectory,
                                           LPSTARTUPINFOW lpStartupInfo,
                                           LPPROCESS_INFORMATION lpProcessInformation) {
    if (t_in_hook > 0 || p_CreateProcessWithTokenW == nullptr) {
        return p_CreateProcessWithTokenW != nullptr
            ? p_CreateProcessWithTokenW(hToken, dwLogonFlags, lpApplicationName, lpCommandLine,
                                        dwCreationFlags, lpEnvironment, lpCurrentDirectory,
                                        lpStartupInfo, lpProcessInformation)
            : FALSE;
    }
    HookGuard guard;
    ProcessInfo source;
    const bool has_source = LookupTokenProvenance(hToken, &source);
    const bool remote = has_source && source.pid != g_self_pid;
    std::string event = has_source
        ? BuildEvent("CreateProcessWithTokenW", &source, remote)
        : BuildEvent("CreateProcessWithTokenW");
    const wchar_t* command = lpCommandLine != nullptr ? lpCommandLine : lpApplicationName;
    if (command != nullptr) {
        AppendWideField(event, "command_line", std::wstring(command), 2048);
    }
    AppendU64Field(event, "creation_flags", dwCreationFlags);
    AppendU64Field(event, "parent_pid", g_self_pid);
    event += "}";
    if (EvaluateEvent(event, "token_use", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_CreateProcessWithTokenW(hToken, dwLogonFlags, lpApplicationName, lpCommandLine,
                                     dwCreationFlags, lpEnvironment, lpCurrentDirectory,
                                     lpStartupInfo, lpProcessInformation);
}

BOOL WINAPI Detour_DuplicateTokenEx(HANDLE ExistingTokenHandle, DWORD DesiredAccess,
                                    LPSECURITY_ATTRIBUTES TokenAttributes,
                                    SECURITY_IMPERSONATION_LEVEL ImpersonationLevel,
                                    TOKEN_TYPE TokenType, PHANDLE NewTokenHandle) {
    if (t_in_hook > 0 || p_DuplicateTokenEx == nullptr) {
        return p_DuplicateTokenEx != nullptr
            ? p_DuplicateTokenEx(ExistingTokenHandle, DesiredAccess, TokenAttributes,
                                 ImpersonationLevel, TokenType, NewTokenHandle)
            : FALSE;
    }
    HookGuard guard;
    ProcessInfo source;
    const bool has_source = LookupTokenProvenance(ExistingTokenHandle, &source);
    const bool remote = has_source && source.pid != g_self_pid;
    if (has_source && remote) {
        std::string event = BuildEvent("DuplicateTokenEx", &source, true);
        AppendU64Field(event, "desired_access", DesiredAccess);
        event += "}";
        if (EvaluateEvent(event, "token", true)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    const BOOL result = p_DuplicateTokenEx(ExistingTokenHandle, DesiredAccess, TokenAttributes,
                                           ImpersonationLevel, TokenType, NewTokenHandle);
    if (result && has_source && NewTokenHandle != nullptr && *NewTokenHandle != nullptr) {
        RememberTokenProvenance(*NewTokenHandle, source);
    }
    return result;
}

HANDLE WINAPI Detour_DuplicateToken(HANDLE ExistingTokenHandle,
                                    SECURITY_IMPERSONATION_LEVEL ImpersonationLevel) {
    if (t_in_hook > 0 || p_DuplicateToken == nullptr) {
        return p_DuplicateToken != nullptr
            ? p_DuplicateToken(ExistingTokenHandle, ImpersonationLevel) : nullptr;
    }
    HookGuard guard;
    ProcessInfo source;
    const bool has_source = LookupTokenProvenance(ExistingTokenHandle, &source);
    const bool remote = has_source && source.pid != g_self_pid;
    if (has_source && remote) {
        std::string event = BuildEvent("DuplicateToken", &source, true);
        event += "}";
        if (EvaluateEvent(event, "token", true)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return nullptr;
        }
    }
    HANDLE result = p_DuplicateToken(ExistingTokenHandle, ImpersonationLevel);
    if (result != nullptr && has_source) {
        RememberTokenProvenance(result, source);
    }
    return result;
}

BOOL WINAPI Detour_ImpersonateLoggedOnUser(HANDLE hToken) {
    if (t_in_hook > 0 || p_ImpersonateLoggedOnUser == nullptr) {
        return p_ImpersonateLoggedOnUser != nullptr
            ? p_ImpersonateLoggedOnUser(hToken) : FALSE;
    }
    HookGuard guard;
    ProcessInfo source;
    if (!LookupTokenProvenance(hToken, &source) || source.pid == g_self_pid) {
        return p_ImpersonateLoggedOnUser(hToken);
    }
    std::string event = BuildEvent("ImpersonateLoggedOnUser", &source, true);
    event += "}";
    if (EvaluateEvent(event, "token_use", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_ImpersonateLoggedOnUser(hToken);
}

BOOL WINAPI Detour_SetThreadToken(PHANDLE Thread, HANDLE Token) {
    if (t_in_hook > 0 || p_SetThreadToken == nullptr) {
        return p_SetThreadToken != nullptr ? p_SetThreadToken(Thread, Token) : FALSE;
    }
    HookGuard guard;
    ProcessInfo source;
    if (Token == nullptr || !LookupTokenProvenance(Token, &source)
        || source.pid == g_self_pid) {
        return p_SetThreadToken(Thread, Token);
    }
    std::string event = BuildEvent("SetThreadToken", &source, true);
    event += "}";
    if (EvaluateEvent(event, "token_use", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_SetThreadToken(Thread, Token);
}

BOOL WINAPI Detour_AdjustTokenPrivileges(HANDLE TokenHandle, BOOL DisableAllPrivileges,
                                         PTOKEN_PRIVILEGES NewState, DWORD BufferLength,
                                         PTOKEN_PRIVILEGES PreviousState, PDWORD ReturnLength) {
    if (t_in_hook > 0 || p_AdjustTokenPrivileges == nullptr) {
        return p_AdjustTokenPrivileges != nullptr
            ? p_AdjustTokenPrivileges(TokenHandle, DisableAllPrivileges, NewState, BufferLength,
                                      PreviousState, ReturnLength)
            : FALSE;
    }
    HookGuard guard;
    ProcessInfo source;
    if (!LookupTokenProvenance(TokenHandle, &source) || source.pid == g_self_pid) {
        return p_AdjustTokenPrivileges(TokenHandle, DisableAllPrivileges, NewState, BufferLength,
                                       PreviousState, ReturnLength);
    }
    uint32_t enabled_count = 0;
    const uint32_t mask = DisableAllPrivileges
        ? 0
        : ExtractHighRiskPrivilegeMask(NewState, BufferLength, &enabled_count);
    std::string event = BuildEvent("AdjustTokenPrivileges", &source, true);
    AppendBoolField(event, "disable_all", DisableAllPrivileges != FALSE);
    AppendU64Field(event, "privilege_mask", mask);
    AppendU64Field(event, "privilege_count", enabled_count);
    event += "}";
    if (EvaluateEvent(event, "token", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_AdjustTokenPrivileges(TokenHandle, DisableAllPrivileges, NewState, BufferLength,
                                   PreviousState, ReturnLength);
}

BOOL WINAPI Detour_SetTokenInformation(HANDLE TokenHandle,
                                       TOKEN_INFORMATION_CLASS TokenInformationClass,
                                       LPVOID TokenInformation, DWORD TokenInformationLength) {
    if (t_in_hook > 0 || p_SetTokenInformation == nullptr) {
        return p_SetTokenInformation != nullptr
            ? p_SetTokenInformation(TokenHandle, TokenInformationClass, TokenInformation,
                                    TokenInformationLength)
            : FALSE;
    }
    HookGuard guard;
    ProcessInfo source;
    if (!LookupTokenProvenance(TokenHandle, &source) || source.pid == g_self_pid) {
        return p_SetTokenInformation(TokenHandle, TokenInformationClass, TokenInformation,
                                     TokenInformationLength);
    }
    std::string event = BuildEvent("SetTokenInformation", &source, true);
    AppendU64Field(event, "token_information_class",
                   static_cast<uint64_t>(TokenInformationClass));
    AppendU64Field(event, "token_information_length", TokenInformationLength);
    event += "}";
    if (EvaluateEvent(event, "token", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_SetTokenInformation(TokenHandle, TokenInformationClass, TokenInformation,
                                 TokenInformationLength);
}

NTSTATUS NTAPI Detour_NtAdjustPrivilegesToken(HANDLE TokenHandle, BOOLEAN DisableAllPrivileges,
                                               PTOKEN_PRIVILEGES NewState, ULONG BufferLength,
                                               PTOKEN_PRIVILEGES PreviousState,
                                               PULONG ReturnLength) {
    if (t_in_hook > 0 || p_NtAdjustPrivilegesToken == nullptr) {
        return p_NtAdjustPrivilegesToken != nullptr
            ? p_NtAdjustPrivilegesToken(TokenHandle, DisableAllPrivileges, NewState, BufferLength,
                                        PreviousState, ReturnLength)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    ProcessInfo source;
    if (!LookupTokenProvenance(TokenHandle, &source) || source.pid == g_self_pid) {
        return p_NtAdjustPrivilegesToken(TokenHandle, DisableAllPrivileges, NewState, BufferLength,
                                         PreviousState, ReturnLength);
    }
    uint32_t enabled_count = 0;
    const uint32_t mask = DisableAllPrivileges
        ? 0
        : ExtractHighRiskPrivilegeMask(NewState, BufferLength, &enabled_count);
    std::string event = BuildEvent("NtAdjustPrivilegesToken", &source, true);
    AppendBoolField(event, "disable_all", DisableAllPrivileges != FALSE);
    AppendU64Field(event, "privilege_mask", mask);
    AppendU64Field(event, "privilege_count", enabled_count);
    event += "}";
    if (EvaluateEvent(event, "token", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtAdjustPrivilegesToken(TokenHandle, DisableAllPrivileges, NewState, BufferLength,
                                     PreviousState, ReturnLength);
}

NTSTATUS NTAPI Detour_NtSetInformationToken(HANDLE TokenHandle,
                                            TOKEN_INFORMATION_CLASS TokenInformationClass,
                                            PVOID TokenInformation, ULONG TokenInformationLength) {
    if (t_in_hook > 0 || p_NtSetInformationToken == nullptr) {
        return p_NtSetInformationToken != nullptr
            ? p_NtSetInformationToken(TokenHandle, TokenInformationClass, TokenInformation,
                                      TokenInformationLength)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    ProcessInfo source;
    if (!LookupTokenProvenance(TokenHandle, &source) || source.pid == g_self_pid) {
        return p_NtSetInformationToken(TokenHandle, TokenInformationClass, TokenInformation,
                                       TokenInformationLength);
    }
    std::string event = BuildEvent("NtSetInformationToken", &source, true);
    AppendU64Field(event, "token_information_class",
                   static_cast<uint64_t>(TokenInformationClass));
    AppendU64Field(event, "token_information_length", TokenInformationLength);
    event += "}";
    if (EvaluateEvent(event, "token", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtSetInformationToken(TokenHandle, TokenInformationClass, TokenInformation,
                                   TokenInformationLength);
}

BOOL WINAPI Detour_MiniDumpWriteDump(HANDLE hProcess, DWORD ProcessId, HANDLE hFile,
                                     int DumpType, void* ExceptionParam, void* UserStreamParam,
                                     void* CallbackParam) {
    if (t_in_hook > 0 || p_MiniDumpWriteDump == nullptr) {
        return p_MiniDumpWriteDump != nullptr
            ? p_MiniDumpWriteDump(hProcess, ProcessId, hFile, DumpType, ExceptionParam,
                                  UserStreamParam, CallbackParam)
            : FALSE;
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(hProcess, ProcessId, &target);
    if (target.pid == 0) {
        target.pid = ProcessId;
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("MiniDumpWriteDump", &target, remote);
    AppendU64Field(event, "desired_access", static_cast<uint32_t>(DumpType));
    event += "}";
    if (EvaluateEvent(event, "dump", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_MiniDumpWriteDump(hProcess, ProcessId, hFile, DumpType, ExceptionParam,
                               UserStreamParam, CallbackParam);
}

// ------------------------------------------------------------------ named-pipe detours
HANDLE WINAPI Detour_CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                 LPSECURITY_ATTRIBUTES lpSecurityAttributes,
                                 DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes,
                                 HANDLE hTemplateFile) {
    if (t_in_hook > 0 || p_CreateFileW == nullptr) {
        return p_CreateFileW != nullptr
            ? p_CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
                            dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile)
            : INVALID_HANDLE_VALUE;
    }
    HookGuard guard;
    wchar_t buffer[513]{};
    const size_t length = CopyWideStringSafe(lpFileName, buffer, 513);
    std::wstring pipe_name;
    if (length > 0 && ExtractNamedPipeFromWide(buffer, length, &pipe_name)) {
        std::string event = BuildEvent("CreateFileW");
        AppendWideField(event, "pipe_name", pipe_name, 512);
        AppendU64Field(event, "desired_access", dwDesiredAccess);
        event += "}";
        if (EvaluateEvent(event, "pipe_open", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return INVALID_HANDLE_VALUE;
        }
    }
    std::wstring device_name;
    if (length > 0 && ExtractRawDeviceFromWide(buffer, length, &device_name)) {
        std::string event = BuildDeviceEvent(
            "CreateFileW", "device_open", "device", device_name, dwDesiredAccess);
        event += "}";
        if (EvaluateEvent(event, "device_open", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return INVALID_HANDLE_VALUE;
        }
    }
    if (length > 0 && HasWriteIntent(dwDesiredAccess)) {
        const std::wstring written_path(buffer, length);
        if (IsSensitiveStartupWritePath(written_path)) {
            std::string event = BuildFileWriteEvent("CreateFileW", written_path, dwDesiredAccess);
            event += "}";
            if (EvaluateEvent(event, "file_write", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return INVALID_HANDLE_VALUE;
            }
        }
    }
    const HANDLE result = p_CreateFileW(lpFileName, dwDesiredAccess, dwShareMode,
                                        lpSecurityAttributes, dwCreationDisposition,
                                        dwFlagsAndAttributes, hTemplateFile);
    if (result != INVALID_HANDLE_VALUE && result != nullptr && !device_name.empty()) {
        RememberTrackedRawDevice(result, device_name);
    }
    return result;
}

HANDLE WINAPI Detour_CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                 LPSECURITY_ATTRIBUTES lpSecurityAttributes,
                                 DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes,
                                 HANDLE hTemplateFile) {
    if (t_in_hook > 0 || p_CreateFileA == nullptr) {
        return p_CreateFileA != nullptr
            ? p_CreateFileA(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
                            dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile)
            : INVALID_HANDLE_VALUE;
    }
    HookGuard guard;
    char buffer[513]{};
    const size_t length = CopyNarrowStringSafe(lpFileName, buffer, 513);
    std::wstring device_name;
    if (length > 0) {
        const std::wstring wide = ToWide(std::string(buffer, length), CP_ACP);
        std::wstring pipe_name;
        if (ExtractNamedPipeFromWide(wide.c_str(), wide.size(), &pipe_name)) {
            std::string event = BuildEvent("CreateFileA");
            AppendWideField(event, "pipe_name", pipe_name, 512);
            AppendU64Field(event, "desired_access", dwDesiredAccess);
            event += "}";
            if (EvaluateEvent(event, "pipe_open", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return INVALID_HANDLE_VALUE;
            }
        }
        if (ExtractRawDeviceFromWide(wide.c_str(), wide.size(), &device_name)) {
            std::string event = BuildDeviceEvent(
                "CreateFileA", "device_open", "device", device_name, dwDesiredAccess);
            event += "}";
            if (EvaluateEvent(event, "device_open", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return INVALID_HANDLE_VALUE;
            }
        }
        if (HasWriteIntent(dwDesiredAccess) && IsSensitiveStartupWritePath(wide)) {
            std::string event = BuildFileWriteEvent("CreateFileA", wide, dwDesiredAccess);
            event += "}";
            if (EvaluateEvent(event, "file_write", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return INVALID_HANDLE_VALUE;
            }
        }
    }
    const HANDLE result = p_CreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
                                        lpSecurityAttributes, dwCreationDisposition,
                                        dwFlagsAndAttributes, hTemplateFile);
    if (result != INVALID_HANDLE_VALUE && result != nullptr && !device_name.empty()) {
        RememberTrackedRawDevice(result, device_name);
    }
    return result;
}

HANDLE WINAPI Detour_CreateNamedPipeW(LPCWSTR lpName, DWORD dwOpenMode, DWORD dwPipeMode,
                                      DWORD nMaxInstances, DWORD nOutBufferSize,
                                      DWORD nInBufferSize, DWORD nDefaultTimeOut,
                                      LPSECURITY_ATTRIBUTES lpSecurityAttributes) {
    if (t_in_hook > 0 || p_CreateNamedPipeW == nullptr) {
        return p_CreateNamedPipeW != nullptr
            ? p_CreateNamedPipeW(lpName, dwOpenMode, dwPipeMode, nMaxInstances, nOutBufferSize,
                                 nInBufferSize, nDefaultTimeOut, lpSecurityAttributes)
            : INVALID_HANDLE_VALUE;
    }
    HookGuard guard;
    wchar_t buffer[513]{};
    const size_t length = CopyWideStringSafe(lpName, buffer, 513);
    std::wstring pipe_name;
    if (length > 0 && ExtractNamedPipeFromWide(buffer, length, &pipe_name)) {
        std::string event = BuildEvent("CreateNamedPipeW");
        AppendWideField(event, "pipe_name", pipe_name, 512);
        event += "}";
        if (EvaluateEvent(event, "pipe_create", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return INVALID_HANDLE_VALUE;
        }
    }
    return p_CreateNamedPipeW(lpName, dwOpenMode, dwPipeMode, nMaxInstances, nOutBufferSize,
                              nInBufferSize, nDefaultTimeOut, lpSecurityAttributes);
}

HANDLE WINAPI Detour_CreateNamedPipeA(LPCSTR lpName, DWORD dwOpenMode, DWORD dwPipeMode,
                                      DWORD nMaxInstances, DWORD nOutBufferSize,
                                      DWORD nInBufferSize, DWORD nDefaultTimeOut,
                                      LPSECURITY_ATTRIBUTES lpSecurityAttributes) {
    if (t_in_hook > 0 || p_CreateNamedPipeA == nullptr) {
        return p_CreateNamedPipeA != nullptr
            ? p_CreateNamedPipeA(lpName, dwOpenMode, dwPipeMode, nMaxInstances, nOutBufferSize,
                                 nInBufferSize, nDefaultTimeOut, lpSecurityAttributes)
            : INVALID_HANDLE_VALUE;
    }
    HookGuard guard;
    char buffer[513]{};
    const size_t length = CopyNarrowStringSafe(lpName, buffer, 513);
    if (length > 0) {
        const std::wstring wide = ToWide(std::string(buffer, length), CP_ACP);
        std::wstring pipe_name;
        if (ExtractNamedPipeFromWide(wide.c_str(), wide.size(), &pipe_name)) {
            std::string event = BuildEvent("CreateNamedPipeA");
            AppendWideField(event, "pipe_name", pipe_name, 512);
            event += "}";
            if (EvaluateEvent(event, "pipe_create", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return INVALID_HANDLE_VALUE;
            }
        }
    }
    return p_CreateNamedPipeA(lpName, dwOpenMode, dwPipeMode, nMaxInstances, nOutBufferSize,
                              nInBufferSize, nDefaultTimeOut, lpSecurityAttributes);
}

// ------------------------------------------------------------------ native ntdll detours
bool ReadNativeClientPid(const NativeClientId* client_id, uint32_t* pid) {
    if (client_id == nullptr || pid == nullptr) {
        return false;
    }
    __try {
        *pid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(client_id->UniqueProcess));
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void ReadNativeUnicodeString(PUNICODE_STRING value, std::wstring* out) {
    if (value == nullptr || out == nullptr) {
        return;
    }
    wchar_t buffer[257]{};
    size_t chars = 0;
    __try {
        if (value->Buffer != nullptr && value->Length > 0) {
            chars = std::min<size_t>(value->Length / sizeof(wchar_t), 256);
            std::memcpy(buffer, value->Buffer, chars * sizeof(wchar_t));
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return;
    }
    if (chars > 0) {
        out->assign(buffer, chars);
    }
}

NTSTATUS NTAPI Detour_NtAllocateVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress,
                                              ULONG_PTR ZeroBits, PSIZE_T RegionSize,
                                              ULONG AllocationType, ULONG Protect) {
    if (t_in_hook > 0 || p_NtAllocateVirtualMemory == nullptr) {
        return p_NtAllocateVirtualMemory != nullptr
            ? p_NtAllocateVirtualMemory(ProcessHandle, BaseAddress, ZeroBits, RegionSize,
                                        AllocationType, Protect)
            : kStatusAccessDenied;
    }
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtAllocateVirtualMemory(ProcessHandle, BaseAddress, ZeroBits, RegionSize,
                                         AllocationType, Protect);
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtAllocateVirtualMemory(ProcessHandle, BaseAddress, ZeroBits, RegionSize,
                                         AllocationType, Protect);
    }
    std::string event = BuildEvent("NtAllocateVirtualMemory", &target, true);
    AppendU64Field(event, "protection", Protect);
    if (RegionSize != nullptr) {
        AppendU64Field(event, "size", static_cast<uint64_t>(*RegionSize));
    }
    if (BaseAddress != nullptr && *BaseAddress != nullptr) {
        AppendHexField(event, "address", reinterpret_cast<uintptr_t>(*BaseAddress));
    }
    event += "}";
    if (EvaluateEvent(event, "alloc", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtAllocateVirtualMemory(ProcessHandle, BaseAddress, ZeroBits, RegionSize,
                                     AllocationType, Protect);
}

NTSTATUS NTAPI Detour_NtAllocateVirtualMemoryEx(HANDLE ProcessHandle, PVOID* BaseAddress,
                                                PSIZE_T RegionSize, ULONG AllocationType,
                                                ULONG PageProtection, PVOID ExtendedParameters,
                                                ULONG ExtendedParameterCount) {
    if (t_in_hook > 0 || p_NtAllocateVirtualMemoryEx == nullptr) {
        return p_NtAllocateVirtualMemoryEx != nullptr
            ? p_NtAllocateVirtualMemoryEx(ProcessHandle, BaseAddress, RegionSize, AllocationType,
                                          PageProtection, ExtendedParameters,
                                          ExtendedParameterCount)
            : kStatusAccessDenied;
    }
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtAllocateVirtualMemoryEx(ProcessHandle, BaseAddress, RegionSize, AllocationType,
                                           PageProtection, ExtendedParameters,
                                           ExtendedParameterCount);
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtAllocateVirtualMemoryEx(ProcessHandle, BaseAddress, RegionSize, AllocationType,
                                           PageProtection, ExtendedParameters,
                                           ExtendedParameterCount);
    }
    std::string event = BuildEvent("NtAllocateVirtualMemoryEx", &target, true);
    AppendU64Field(event, "protection", PageProtection);
    if (RegionSize != nullptr) {
        AppendU64Field(event, "size", static_cast<uint64_t>(*RegionSize));
    }
    if (BaseAddress != nullptr && *BaseAddress != nullptr) {
        AppendHexField(event, "address", reinterpret_cast<uintptr_t>(*BaseAddress));
    }
    event += "}";
    if (EvaluateEvent(event, "alloc", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtAllocateVirtualMemoryEx(ProcessHandle, BaseAddress, RegionSize, AllocationType,
                                       PageProtection, ExtendedParameters,
                                       ExtendedParameterCount);
}

NTSTATUS NTAPI Detour_NtProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress,
                                             PSIZE_T RegionSize, ULONG NewProtect,
                                             PULONG OldProtect) {
    if (t_in_hook > 0 || p_NtProtectVirtualMemory == nullptr) {
        return p_NtProtectVirtualMemory != nullptr
            ? p_NtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize, NewProtect,
                                       OldProtect)
            : kStatusAccessDenied;
    }
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize, NewProtect,
                                        OldProtect);
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize, NewProtect,
                                        OldProtect);
    }
    std::string event = BuildEvent("NtProtectVirtualMemory", &target, true);
    AppendU64Field(event, "protection", NewProtect);
    if (RegionSize != nullptr) {
        AppendU64Field(event, "size", static_cast<uint64_t>(*RegionSize));
    }
    if (BaseAddress != nullptr && *BaseAddress != nullptr) {
        AppendHexField(event, "address", reinterpret_cast<uintptr_t>(*BaseAddress));
    }
    event += "}";
    if (EvaluateEvent(event, "protect", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize, NewProtect,
                                    OldProtect);
}

NTSTATUS NTAPI Detour_NtWriteVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer,
                                           SIZE_T NumberOfBytesToWrite,
                                           PSIZE_T NumberOfBytesWritten) {
    if (t_in_hook > 0 || p_NtWriteVirtualMemory == nullptr) {
        return p_NtWriteVirtualMemory != nullptr
            ? p_NtWriteVirtualMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToWrite,
                                     NumberOfBytesWritten)
            : kStatusAccessDenied;
    }
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtWriteVirtualMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToWrite,
                                      NumberOfBytesWritten);
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtWriteVirtualMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToWrite,
                                      NumberOfBytesWritten);
    }
    std::string event = BuildEvent("NtWriteVirtualMemory", &target, true);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(BaseAddress));
    AppendU64Field(event, "size", static_cast<uint64_t>(NumberOfBytesToWrite));
    event += "}";
    if (EvaluateEvent(event, "write", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtWriteVirtualMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToWrite,
                                  NumberOfBytesWritten);
}

NTSTATUS NTAPI Detour_NtReadVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer,
                                          SIZE_T NumberOfBytesToRead,
                                          PSIZE_T NumberOfBytesRead) {
    if (t_in_hook > 0 || p_NtReadVirtualMemory == nullptr) {
        return p_NtReadVirtualMemory != nullptr
            ? p_NtReadVirtualMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToRead,
                                    NumberOfBytesRead)
            : kStatusAccessDenied;
    }
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtReadVirtualMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToRead,
                                     NumberOfBytesRead);
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtReadVirtualMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToRead,
                                     NumberOfBytesRead);
    }
    std::string event = BuildEvent("NtReadVirtualMemory", &target, true);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(BaseAddress));
    AppendU64Field(event, "size", static_cast<uint64_t>(NumberOfBytesToRead));
    event += "}";
    if (EvaluateEvent(event, "read", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtReadVirtualMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToRead,
                                 NumberOfBytesRead);
}

NTSTATUS NTAPI Detour_NtOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
                                    POBJECT_ATTRIBUTES ObjectAttributes,
                                    NativeClientId* ClientId) {
    if (t_in_hook > 0 || p_NtOpenProcess == nullptr) {
        return p_NtOpenProcess != nullptr
            ? p_NtOpenProcess(ProcessHandle, DesiredAccess, ObjectAttributes, ClientId)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    uint32_t pid = 0;
    ReadNativeClientPid(ClientId, &pid);
    ProcessInfo target;
    QueryProcessInfoByPid(pid, &target);
    const bool remote = pid != 0 && pid != g_self_pid;
    if (!remote) {
        return p_NtOpenProcess(ProcessHandle, DesiredAccess, ObjectAttributes, ClientId);
    }
    std::string event = BuildEvent("NtOpenProcess", &target, true);
    AppendU64Field(event, "desired_access", DesiredAccess);
    event += "}";
    if (EvaluateEvent(event, "open_process", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtOpenProcess(ProcessHandle, DesiredAccess, ObjectAttributes, ClientId);
}

NTSTATUS NTAPI Detour_NtCreateThreadEx(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess,
                                       POBJECT_ATTRIBUTES ObjectAttributes, HANDLE ProcessHandle,
                                       PVOID StartRoutine, PVOID Argument, ULONG CreateFlags,
                                       SIZE_T ZeroBits, SIZE_T StackSize,
                                       SIZE_T MaximumStackSize, PVOID AttributeList) {
    if (t_in_hook > 0 || p_NtCreateThreadEx == nullptr) {
        return p_NtCreateThreadEx != nullptr
            ? p_NtCreateThreadEx(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle,
                                 StartRoutine, Argument, CreateFlags, ZeroBits, StackSize,
                                 MaximumStackSize, AttributeList)
            : kStatusAccessDenied;
    }
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtCreateThreadEx(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle,
                                  StartRoutine, Argument, CreateFlags, ZeroBits, StackSize,
                                  MaximumStackSize, AttributeList);
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtCreateThreadEx(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle,
                                  StartRoutine, Argument, CreateFlags, ZeroBits, StackSize,
                                  MaximumStackSize, AttributeList);
    }
    std::string event = BuildEvent("NtCreateThreadEx", &target, true);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(StartRoutine));
    AppendU64Field(event, "desired_access", DesiredAccess);
    event += "}";
    if (EvaluateEvent(event, "thread_create", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtCreateThreadEx(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle,
                              StartRoutine, Argument, CreateFlags, ZeroBits, StackSize,
                              MaximumStackSize, AttributeList);
}

NTSTATUS NTAPI Detour_NtCreateThread(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess,
                                     POBJECT_ATTRIBUTES ObjectAttributes, HANDLE ProcessHandle,
                                     PVOID ClientId, PCONTEXT ThreadContext,
                                     PVOID InitialTeb, BOOLEAN CreateSuspended) {
    if (t_in_hook > 0 || p_NtCreateThread == nullptr) {
        return p_NtCreateThread != nullptr
            ? p_NtCreateThread(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle,
                               ClientId, ThreadContext, InitialTeb, CreateSuspended)
            : kStatusAccessDenied;
    }
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtCreateThread(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle,
                                ClientId, ThreadContext, InitialTeb, CreateSuspended);
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtCreateThread(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle,
                                ClientId, ThreadContext, InitialTeb, CreateSuspended);
    }
    std::string event = BuildEvent("NtCreateThread", &target, true);
    AppendU64Field(event, "desired_access", DesiredAccess);
    event += "}";
    if (EvaluateEvent(event, "thread_create", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtCreateThread(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle,
                            ClientId, ThreadContext, InitialTeb, CreateSuspended);
}

NTSTATUS NTAPI Detour_NtQueueApcThread(HANDLE ThreadHandle, PVOID ApcRoutine,
                                       PVOID ApcArgument1, PVOID ApcArgument2,
                                       PVOID ApcArgument3) {
    if (t_in_hook > 0 || p_NtQueueApcThread == nullptr) {
        return p_NtQueueApcThread != nullptr
            ? p_NtQueueApcThread(ThreadHandle, ApcRoutine, ApcArgument1, ApcArgument2,
                                 ApcArgument3)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    uint32_t thread_id = 0;
    uint32_t pid = 0;
    if (ResolveThreadOwnerFast(ThreadHandle, &thread_id, &pid) || pid == 0) {
        return p_NtQueueApcThread(ThreadHandle, ApcRoutine, ApcArgument1, ApcArgument2,
                                  ApcArgument3);
    }
    ProcessInfo target;
    QueryProcessInfoByPid(pid, &target);
    std::string event = BuildEvent("NtQueueApcThread", &target, true);
    AppendU64Field(event, "thread_id", thread_id);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(ApcRoutine));
    event += "}";
    if (EvaluateEvent(event, "apc", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtQueueApcThread(ThreadHandle, ApcRoutine, ApcArgument1, ApcArgument2, ApcArgument3);
}

bool TryBlockApcQueueEvent(const char* api_name, HANDLE ThreadHandle, PVOID ApcRoutine) {
    uint32_t thread_id = 0;
    uint32_t pid = 0;
    if (ResolveThreadOwnerFast(ThreadHandle, &thread_id, &pid) || pid == 0) {
        return false;
    }
    ProcessInfo target;
    QueryProcessInfoByPid(pid, &target);
    std::string event = BuildEvent(api_name, &target, true);
    AppendU64Field(event, "thread_id", thread_id);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(ApcRoutine));
    event += "}";
    if (EvaluateEvent(event, "apc", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return true;
    }
    return false;
}

NTSTATUS NTAPI Detour_NtQueueApcThreadEx(HANDLE ThreadHandle, HANDLE UserApcReserveHandle,
                                         PVOID ApcRoutine, PVOID ApcArgument1,
                                         PVOID ApcArgument2, PVOID ApcArgument3) {
    if (t_in_hook > 0 || p_NtQueueApcThreadEx == nullptr) {
        return p_NtQueueApcThreadEx != nullptr
            ? p_NtQueueApcThreadEx(ThreadHandle, UserApcReserveHandle, ApcRoutine,
                                   ApcArgument1, ApcArgument2, ApcArgument3)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    if (TryBlockApcQueueEvent("NtQueueApcThreadEx", ThreadHandle, ApcRoutine)) {
        return kStatusAccessDenied;
    }
    return p_NtQueueApcThreadEx(ThreadHandle, UserApcReserveHandle, ApcRoutine,
                                ApcArgument1, ApcArgument2, ApcArgument3);
}

NTSTATUS NTAPI Detour_NtQueueApcThreadEx2(HANDLE ThreadHandle, HANDLE UserApcReserveHandle,
                                          ULONG QueueUserApcFlags, PVOID ApcRoutine,
                                          PVOID ApcArgument1, PVOID ApcArgument2,
                                          PVOID ApcArgument3) {
    if (t_in_hook > 0 || p_NtQueueApcThreadEx2 == nullptr) {
        return p_NtQueueApcThreadEx2 != nullptr
            ? p_NtQueueApcThreadEx2(ThreadHandle, UserApcReserveHandle, QueueUserApcFlags,
                                    ApcRoutine, ApcArgument1, ApcArgument2, ApcArgument3)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    if (TryBlockApcQueueEvent("NtQueueApcThreadEx2", ThreadHandle, ApcRoutine)) {
        return kStatusAccessDenied;
    }
    return p_NtQueueApcThreadEx2(ThreadHandle, UserApcReserveHandle, QueueUserApcFlags,
                                 ApcRoutine, ApcArgument1, ApcArgument2, ApcArgument3);
}

BOOL WINAPI Detour_QueueUserAPC2(PAPCFUNC pfnAPC, HANDLE hThread, ULONG_PTR dwData,
                                 DWORD Flags) {
    if (t_in_hook > 0 || p_QueueUserAPC2 == nullptr) {
        return p_QueueUserAPC2 != nullptr
            ? p_QueueUserAPC2(pfnAPC, hThread, dwData, Flags) : FALSE;
    }
    HookGuard guard;
    (void)dwData;
    ProcessInfo target;
    QueryProcessInfoFromHandle(nullptr, ThreadIdToProcessId(GetThreadId(hThread)), &target);
    if (target.pid != 0) {
        QueryProcessInfoByPid(target.pid, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("QueueUserAPC2", &target, remote);
    AppendU64Field(event, "thread_id", GetThreadId(hThread));
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(pfnAPC));
    event += "}";
    if (EvaluateEvent(event, "apc", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_QueueUserAPC2(pfnAPC, hThread, dwData, Flags);
}

NTSTATUS NTAPI Detour_NtSetContextThread(HANDLE ThreadHandle, const CONTEXT* ContextRecord) {
    if (t_in_hook > 0 || p_NtSetContextThread == nullptr) {
        return p_NtSetContextThread != nullptr
            ? p_NtSetContextThread(ThreadHandle, ContextRecord)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    uint32_t thread_id = 0;
    uint32_t pid = 0;
    if (ResolveThreadOwnerFast(ThreadHandle, &thread_id, &pid) || pid == 0) {
        return p_NtSetContextThread(ThreadHandle, ContextRecord);
    }
    ProcessInfo target;
    QueryProcessInfoByPid(pid, &target);
    std::string event = BuildEvent("NtSetContextThread", &target, true);
    AppendU64Field(event, "thread_id", thread_id);
    event += "}";
    if (EvaluateEvent(event, "set_context", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtSetContextThread(ThreadHandle, ContextRecord);
}

NTSTATUS NTAPI Detour_NtSuspendThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount) {
    if (t_in_hook > 0 || p_NtSuspendThread == nullptr) {
        return p_NtSuspendThread != nullptr
            ? p_NtSuspendThread(ThreadHandle, PreviousSuspendCount)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    uint32_t thread_id = 0;
    uint32_t pid = 0;
    if (ResolveThreadOwnerFast(ThreadHandle, &thread_id, &pid) || pid == 0) {
        return p_NtSuspendThread(ThreadHandle, PreviousSuspendCount);
    }
    ProcessInfo target;
    QueryProcessInfoByPid(pid, &target);
    std::string event = BuildEvent("NtSuspendThread", &target, true);
    AppendU64Field(event, "thread_id", thread_id);
    event += "}";
    if (EvaluateEvent(event, "suspend", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtSuspendThread(ThreadHandle, PreviousSuspendCount);
}

NTSTATUS NTAPI Detour_NtResumeThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount) {
    if (t_in_hook > 0 || p_NtResumeThread == nullptr) {
        return p_NtResumeThread != nullptr
            ? p_NtResumeThread(ThreadHandle, PreviousSuspendCount)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    uint32_t thread_id = 0;
    uint32_t pid = 0;
    if (ResolveThreadOwnerFast(ThreadHandle, &thread_id, &pid) || pid == 0) {
        return p_NtResumeThread(ThreadHandle, PreviousSuspendCount);
    }
    ProcessInfo target;
    QueryProcessInfoByPid(pid, &target);
    std::string event = BuildEvent("NtResumeThread", &target, true);
    AppendU64Field(event, "thread_id", thread_id);
    event += "}";
    if (EvaluateEvent(event, "resume", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtResumeThread(ThreadHandle, PreviousSuspendCount);
}

NTSTATUS NTAPI Detour_NtAlertResumeThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount) {
    if (t_in_hook > 0 || p_NtAlertResumeThread == nullptr) {
        return p_NtAlertResumeThread != nullptr
            ? p_NtAlertResumeThread(ThreadHandle, PreviousSuspendCount)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    uint32_t thread_id = 0;
    uint32_t pid = 0;
    if (ResolveThreadOwnerFast(ThreadHandle, &thread_id, &pid) || pid == 0) {
        return p_NtAlertResumeThread(ThreadHandle, PreviousSuspendCount);
    }
    ProcessInfo target;
    QueryProcessInfoByPid(pid, &target);
    std::string event = BuildEvent("NtAlertResumeThread", &target, true);
    AppendU64Field(event, "thread_id", thread_id);
    event += "}";
    if (EvaluateEvent(event, "resume", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtAlertResumeThread(ThreadHandle, PreviousSuspendCount);
}

NTSTATUS NTAPI Detour_NtSuspendProcess(HANDLE ProcessHandle) {
    if (t_in_hook > 0 || p_NtSuspendProcess == nullptr) {
        return p_NtSuspendProcess != nullptr
            ? p_NtSuspendProcess(ProcessHandle) : kStatusAccessDenied;
    }
    HookGuard guard;
    if (ProcessHandle == nullptr || ProcessHandle == GetCurrentProcess()) {
        return p_NtSuspendProcess(ProcessHandle);
    }
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    if (target.pid == 0 || target.pid == g_self_pid) {
        return p_NtSuspendProcess(ProcessHandle);
    }
    std::string event = BuildEvent("NtSuspendProcess", &target, true);
    event += "}";
    if (EvaluateEvent(event, "suspend", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtSuspendProcess(ProcessHandle);
}

NTSTATUS NTAPI Detour_NtResumeProcess(HANDLE ProcessHandle) {
    if (t_in_hook > 0 || p_NtResumeProcess == nullptr) {
        return p_NtResumeProcess != nullptr
            ? p_NtResumeProcess(ProcessHandle) : kStatusAccessDenied;
    }
    HookGuard guard;
    if (ProcessHandle == nullptr || ProcessHandle == GetCurrentProcess()) {
        return p_NtResumeProcess(ProcessHandle);
    }
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    if (target.pid == 0 || target.pid == g_self_pid) {
        return p_NtResumeProcess(ProcessHandle);
    }
    std::string event = BuildEvent("NtResumeProcess", &target, true);
    event += "}";
    if (EvaluateEvent(event, "resume", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtResumeProcess(ProcessHandle);
}

NTSTATUS NTAPI Detour_NtOpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess,
                                         PHANDLE TokenHandle) {
    if (t_in_hook > 0 || p_NtOpenProcessToken == nullptr) {
        return p_NtOpenProcessToken != nullptr
            ? p_NtOpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtOpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle);
    }
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtOpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle);
    }
    std::string event = BuildEvent("NtOpenProcessToken", &target, true);
    AppendU64Field(event, "desired_access", DesiredAccess);
    event += "}";
    if (EvaluateEvent(event, "token", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    const NTSTATUS status = p_NtOpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle);
    if (status >= 0 && TokenHandle != nullptr) {
        RememberTokenProvenance(*TokenHandle, target);
    }
    return status;
}

NTSTATUS NTAPI Detour_NtOpenProcessTokenEx(HANDLE ProcessHandle, DWORD DesiredAccess,
                                           ULONG HandleAttributes, PHANDLE TokenHandle) {
    if (t_in_hook > 0 || p_NtOpenProcessTokenEx == nullptr) {
        return p_NtOpenProcessTokenEx != nullptr
            ? p_NtOpenProcessTokenEx(ProcessHandle, DesiredAccess, HandleAttributes, TokenHandle)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtOpenProcessTokenEx(ProcessHandle, DesiredAccess, HandleAttributes, TokenHandle);
    }
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtOpenProcessTokenEx(ProcessHandle, DesiredAccess, HandleAttributes, TokenHandle);
    }
    std::string event = BuildEvent("NtOpenProcessTokenEx", &target, true);
    AppendU64Field(event, "desired_access", DesiredAccess);
    event += "}";
    if (EvaluateEvent(event, "token", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    const NTSTATUS status = p_NtOpenProcessTokenEx(ProcessHandle, DesiredAccess, HandleAttributes,
                                                   TokenHandle);
    if (status >= 0 && TokenHandle != nullptr) {
        RememberTokenProvenance(*TokenHandle, target);
    }
    return status;
}

NTSTATUS NTAPI Detour_NtOpenThreadToken(HANDLE ThreadHandle, DWORD DesiredAccess,
                                        BOOLEAN OpenAsSelf, PHANDLE TokenHandle) {
    if (t_in_hook > 0 || p_NtOpenThreadToken == nullptr) {
        return p_NtOpenThreadToken != nullptr
            ? p_NtOpenThreadToken(ThreadHandle, DesiredAccess, OpenAsSelf, TokenHandle)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    uint32_t thread_id = 0;
    uint32_t pid = 0;
    if (ResolveThreadOwnerFast(ThreadHandle, &thread_id, &pid) || pid == 0) {
        return p_NtOpenThreadToken(ThreadHandle, DesiredAccess, OpenAsSelf, TokenHandle);
    }
    ProcessInfo target;
    QueryProcessInfoByPid(pid, &target);
    std::string event = BuildEvent("NtOpenThreadToken", &target, true);
    AppendU64Field(event, "desired_access", DesiredAccess);
    AppendU64Field(event, "thread_id", thread_id);
    event += "}";
    if (EvaluateEvent(event, "token", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtOpenThreadToken(ThreadHandle, DesiredAccess, OpenAsSelf, TokenHandle);
}

NTSTATUS NTAPI Detour_NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
                                   POBJECT_ATTRIBUTES ObjectAttributes,
                                   PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize,
                                   ULONG FileAttributes, ULONG ShareAccess,
                                   ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer,
                                   ULONG EaLength) {
    if (t_in_hook > 0 || p_NtCreateFile == nullptr) {
        return p_NtCreateFile != nullptr
            ? p_NtCreateFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                             AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
                             CreateOptions, EaBuffer, EaLength)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    std::wstring pipe_name;
    if (ExtractNamedPipeFromObjectAttributes(ObjectAttributes, &pipe_name)) {
        std::string event = BuildEvent("NtCreateFile");
        AppendWideField(event, "pipe_name", pipe_name, 512);
        AppendU64Field(event, "desired_access", DesiredAccess);
        event += "}";
        if (EvaluateEvent(event, "pipe_open", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    std::wstring device_name;
    if (ExtractRawDeviceFromObjectAttributes(ObjectAttributes, &device_name)) {
        std::string event = BuildDeviceEvent(
            "NtCreateFile", "device_open", "device", device_name, DesiredAccess);
        event += "}";
        if (EvaluateEvent(event, "device_open", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    if (HasWriteIntent(static_cast<DWORD>(DesiredAccess))) {
        std::wstring file_path;
        if (ExtractFilePathFromObjectAttributes(ObjectAttributes, &file_path)
            && IsSensitiveStartupWritePath(file_path)) {
            std::string event = BuildFileWriteEvent(
                "NtCreateFile", file_path, static_cast<DWORD>(DesiredAccess));
            event += "}";
            if (EvaluateEvent(event, "file_write", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return kStatusAccessDenied;
            }
        }
    }
    const NTSTATUS status = p_NtCreateFile(
        FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize,
        FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength);
    if (status >= 0 && FileHandle != nullptr && *FileHandle != nullptr
        && *FileHandle != INVALID_HANDLE_VALUE) {
        if (device_name.empty() && ObjectAttributesHasRootDirectory(ObjectAttributes)) {
            std::wstring identity;
            if (QueryObjectName(*FileHandle, &identity)) {
                ExtractRawDeviceFromWide(identity.c_str(), identity.size(), &device_name);
            }
        }
        if (!device_name.empty()) {
            RememberTrackedRawDevice(*FileHandle, device_name);
        }
    }
    return status;
}

NTSTATUS NTAPI Detour_NtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
                                 POBJECT_ATTRIBUTES ObjectAttributes,
                                 PIO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess,
                                 ULONG OpenOptions) {
    if (t_in_hook > 0 || p_NtOpenFile == nullptr) {
        return p_NtOpenFile != nullptr
            ? p_NtOpenFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                           ShareAccess, OpenOptions)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    std::wstring pipe_name;
    if (ExtractNamedPipeFromObjectAttributes(ObjectAttributes, &pipe_name)) {
        std::string event = BuildEvent("NtOpenFile");
        AppendWideField(event, "pipe_name", pipe_name, 512);
        AppendU64Field(event, "desired_access", DesiredAccess);
        event += "}";
        if (EvaluateEvent(event, "pipe_open", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    std::wstring device_name;
    if (ExtractRawDeviceFromObjectAttributes(ObjectAttributes, &device_name)) {
        std::string event = BuildDeviceEvent(
            "NtOpenFile", "device_open", "device", device_name, DesiredAccess);
        event += "}";
        if (EvaluateEvent(event, "device_open", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    if (HasWriteIntent(static_cast<DWORD>(DesiredAccess))) {
        std::wstring file_path;
        if (ExtractFilePathFromObjectAttributes(ObjectAttributes, &file_path)
            && IsSensitiveStartupWritePath(file_path)) {
            std::string event = BuildFileWriteEvent(
                "NtOpenFile", file_path, static_cast<DWORD>(DesiredAccess));
            event += "}";
            if (EvaluateEvent(event, "file_write", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return kStatusAccessDenied;
            }
        }
    }
    const NTSTATUS status = p_NtOpenFile(FileHandle, DesiredAccess, ObjectAttributes,
                                         IoStatusBlock, ShareAccess, OpenOptions);
    if (status >= 0 && FileHandle != nullptr && *FileHandle != nullptr
        && *FileHandle != INVALID_HANDLE_VALUE) {
        if (device_name.empty() && ObjectAttributesHasRootDirectory(ObjectAttributes)) {
            std::wstring identity;
            if (QueryObjectName(*FileHandle, &identity)) {
                ExtractRawDeviceFromWide(identity.c_str(), identity.size(), &device_name);
            }
        }
        if (!device_name.empty()) {
            RememberTrackedRawDevice(*FileHandle, device_name);
        }
    }
    return status;
}

NTSTATUS NTAPI Detour_NtSetValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG TitleIndex,
                                    ULONG Type, PVOID Data, ULONG DataSize) {
    if (t_in_hook > 0 || p_NtSetValueKey == nullptr) {
        return p_NtSetValueKey != nullptr
            ? p_NtSetValueKey(KeyHandle, ValueName, TitleIndex, Type, Data, DataSize)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    std::wstring value_name;
    ReadNativeUnicodeString(ValueName, &value_name);
    std::string event = BuildRegistryEvent("NtSetValueKey", reinterpret_cast<HKEY>(KeyHandle),
                                           value_name, Type, static_cast<const BYTE*>(Data),
                                           DataSize);
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtSetValueKey(KeyHandle, ValueName, TitleIndex, Type, Data, DataSize);
}

NTSTATUS NTAPI Detour_NtDeleteValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName) {
    if (t_in_hook > 0 || p_NtDeleteValueKey == nullptr) {
        return p_NtDeleteValueKey != nullptr
            ? p_NtDeleteValueKey(KeyHandle, ValueName) : kStatusAccessDenied;
    }
    HookGuard guard;
    std::wstring value_name;
    ReadNativeUnicodeString(ValueName, &value_name);
    std::string event = BuildRegistryDeleteEvent("NtDeleteValueKey",
                                                  reinterpret_cast<HKEY>(KeyHandle), value_name);
    if (EvaluateEvent(event, "registry_delete", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtDeleteValueKey(KeyHandle, ValueName);
}

NTSTATUS NTAPI Detour_NtDeleteKey(HANDLE KeyHandle) {
    if (t_in_hook > 0 || p_NtDeleteKey == nullptr) {
        return p_NtDeleteKey != nullptr ? p_NtDeleteKey(KeyHandle) : kStatusAccessDenied;
    }
    HookGuard guard;
    std::string event = BuildRegistryDeleteEvent("NtDeleteKey",
                                                  reinterpret_cast<HKEY>(KeyHandle), L"");
    if (EvaluateEvent(event, "registry_delete", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtDeleteKey(KeyHandle);
}

NTSTATUS NTAPI Detour_NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus) {
    if (t_in_hook > 0 || p_NtTerminateProcess == nullptr) {
        return p_NtTerminateProcess != nullptr
            ? p_NtTerminateProcess(ProcessHandle, ExitStatus) : kStatusAccessDenied;
    }
    HookGuard guard;
    if (ProcessHandle != nullptr && ProcessHandle != GetCurrentProcess()) {
        ProcessInfo target;
        QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
        if (target.pid != 0 && target.pid != g_self_pid) {
            std::string event = BuildEvent("NtTerminateProcess", &target, true);
            event += "}";
            if (EvaluateEvent(event, "process_terminate", true)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return kStatusAccessDenied;
            }
        }
    }
    return p_NtTerminateProcess(ProcessHandle, ExitStatus);
}

std::wstring ExtractServiceLeaf(const std::wstring& path) {
    std::wstring trimmed = path;
    while (!trimmed.empty() && (trimmed.back() == L'\\' || trimmed.back() == L'/')) {
        trimmed.pop_back();
    }
    if (trimmed.empty()) {
        return L"";
    }
    if (trimmed.find(L'\\') == std::wstring::npos && trimmed.find(L'/') == std::wstring::npos) {
        return LimitText(trimmed, 256);
    }
    const size_t pos = trimmed.find_last_of(L"\\/");
    if (pos == std::wstring::npos || pos + 1 >= trimmed.size()) {
        return L"";
    }
    return LimitText(trimmed.substr(pos + 1), 256);
}

std::wstring QueryServiceImagePath(const std::wstring& service_name) {
    if (service_name.empty() || service_name.find_first_of(L"\\/") != std::wstring::npos) {
        return L"";
    }
    const std::wstring key_path = L"SYSTEM\\CurrentControlSet\\Services\\" + service_name;
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_path.c_str(), 0, KEY_QUERY_VALUE, &key)
        != ERROR_SUCCESS) {
        return L"";
    }
    wchar_t buffer[1024]{};
    DWORD size = sizeof(buffer);
    DWORD type = 0;
    const LONG result = RegQueryValueExW(key, L"ImagePath", nullptr, &type,
                                         reinterpret_cast<BYTE*>(buffer), &size);
    RegCloseKey(key);
    if (result != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        return L"";
    }
    size_t chars = size / sizeof(wchar_t);
    if (chars > 1023) {
        chars = 1023;
    }
    while (chars > 0 && buffer[chars - 1] == L'\0') {
        --chars;
    }
    return LimitText(std::wstring(buffer, chars), 1024);
}

NTSTATUS NTAPI Detour_NtLoadDriver(PUNICODE_STRING DriverServiceName) {
    if (t_in_hook > 0 || p_NtLoadDriver == nullptr) {
        return p_NtLoadDriver != nullptr
            ? p_NtLoadDriver(DriverServiceName) : kStatusAccessDenied;
    }
    HookGuard guard;
    std::wstring raw;
    ReadNativeUnicodeString(DriverServiceName, &raw);
    const std::wstring service = ExtractServiceLeaf(raw);
    std::wstring image_path;
    if (!service.empty() && service.find_first_of(L"\\/") == std::wstring::npos) {
        image_path = QueryServiceImagePath(service);
    }
    std::string event = BuildEvent("NtLoadDriver");
    if (!service.empty()) {
        AppendWideField(event, "driver_service", service, 256);
    }
    if (!image_path.empty()) {
        AppendWideField(event, "driver_path", image_path, 1024);
    }
    event += "}";
    if (EvaluateEvent(event, "driver_load", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtLoadDriver(DriverServiceName);
}

NTSTATUS NTAPI Detour_NtMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle,
                                         PVOID* BaseAddress, ULONG_PTR ZeroBits, SIZE_T CommitSize,
                                         PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize,
                                         ULONG InheritDisposition, ULONG AllocationType,
                                         ULONG Win32Protect) {
    if (t_in_hook > 0 || p_NtMapViewOfSection == nullptr) {
        return p_NtMapViewOfSection != nullptr
            ? p_NtMapViewOfSection(SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize,
                                   SectionOffset, ViewSize, InheritDisposition, AllocationType,
                                   Win32Protect)
            : kStatusAccessDenied;
    }
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtMapViewOfSection(SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize,
                                    SectionOffset, ViewSize, InheritDisposition, AllocationType,
                                    Win32Protect);
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtMapViewOfSection(SectionHandle, ProcessHandle, BaseAddress, ZeroBits,
                                    CommitSize, SectionOffset, ViewSize, InheritDisposition,
                                    AllocationType, Win32Protect);
    }
    std::string event = BuildEvent("NtMapViewOfSection", &target, true);
    AppendU64Field(event, "protection", Win32Protect);
    if (ViewSize != nullptr) {
        AppendU64Field(event, "size", static_cast<uint64_t>(*ViewSize));
    }
    if (BaseAddress != nullptr && *BaseAddress != nullptr) {
        AppendHexField(event, "address", reinterpret_cast<uintptr_t>(*BaseAddress));
    }
    event += "}";
    if (EvaluateEvent(event, "mapview", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtMapViewOfSection(SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize,
                                SectionOffset, ViewSize, InheritDisposition, AllocationType,
                                Win32Protect);
}

NTSTATUS NTAPI Detour_NtMapViewOfSectionEx(HANDLE SectionHandle, HANDLE ProcessHandle,
                                           PVOID* BaseAddress, PLARGE_INTEGER SectionOffset,
                                           PSIZE_T ViewSize, ULONG AllocationType,
                                           ULONG PageProtection, PVOID ExtendedParameters,
                                           ULONG ExtendedParameterCount) {
    if (t_in_hook > 0 || p_NtMapViewOfSectionEx == nullptr) {
        return p_NtMapViewOfSectionEx != nullptr
            ? p_NtMapViewOfSectionEx(SectionHandle, ProcessHandle, BaseAddress, SectionOffset,
                                     ViewSize, AllocationType, PageProtection, ExtendedParameters,
                                     ExtendedParameterCount)
            : kStatusAccessDenied;
    }
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtMapViewOfSectionEx(SectionHandle, ProcessHandle, BaseAddress, SectionOffset,
                                      ViewSize, AllocationType, PageProtection, ExtendedParameters,
                                      ExtendedParameterCount);
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtMapViewOfSectionEx(SectionHandle, ProcessHandle, BaseAddress, SectionOffset,
                                      ViewSize, AllocationType, PageProtection, ExtendedParameters,
                                      ExtendedParameterCount);
    }
    std::string event = BuildEvent("NtMapViewOfSectionEx", &target, true);
    AppendU64Field(event, "protection", PageProtection);
    if (ViewSize != nullptr) {
        AppendU64Field(event, "size", static_cast<uint64_t>(*ViewSize));
    }
    if (BaseAddress != nullptr && *BaseAddress != nullptr) {
        AppendHexField(event, "address", reinterpret_cast<uintptr_t>(*BaseAddress));
    }
    event += "}";
    if (EvaluateEvent(event, "mapview", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtMapViewOfSectionEx(SectionHandle, ProcessHandle, BaseAddress, SectionOffset,
                                  ViewSize, AllocationType, PageProtection, ExtendedParameters,
                                  ExtendedParameterCount);
}

NTSTATUS NTAPI Detour_NtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress) {
    if (t_in_hook > 0 || p_NtUnmapViewOfSection == nullptr) {
        return p_NtUnmapViewOfSection != nullptr
            ? p_NtUnmapViewOfSection(ProcessHandle, BaseAddress)
            : kStatusAccessDenied;
    }
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtUnmapViewOfSection(ProcessHandle, BaseAddress);
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtUnmapViewOfSection(ProcessHandle, BaseAddress);
    }
    std::string event = BuildEvent("NtUnmapViewOfSection", &target, true);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(BaseAddress));
    event += "}";
    if (EvaluateEvent(event, "unmap", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtUnmapViewOfSection(ProcessHandle, BaseAddress);
}

NTSTATUS NTAPI Detour_NtUnmapViewOfSectionEx(HANDLE ProcessHandle, PVOID BaseAddress,
                                             ULONG Flags) {
    if (t_in_hook > 0 || p_NtUnmapViewOfSectionEx == nullptr) {
        return p_NtUnmapViewOfSectionEx != nullptr
            ? p_NtUnmapViewOfSectionEx(ProcessHandle, BaseAddress, Flags)
            : kStatusAccessDenied;
    }
    if (IsCurrentProcessHandleFast(ProcessHandle)) {
        return p_NtUnmapViewOfSectionEx(ProcessHandle, BaseAddress, Flags);
    }
    HookGuard guard;
    ProcessInfo target;
    QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtUnmapViewOfSectionEx(ProcessHandle, BaseAddress, Flags);
    }
    std::string event = BuildEvent("NtUnmapViewOfSectionEx", &target, true);
    AppendHexField(event, "address", reinterpret_cast<uintptr_t>(BaseAddress));
    event += "}";
    if (EvaluateEvent(event, "unmap", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtUnmapViewOfSectionEx(ProcessHandle, BaseAddress, Flags);
}

// ------------------------------------------------------------------ extended active-defense detours
struct FileRenameInfoPrefix {
    DWORD ReplaceIfExists;
    DWORD Padding;
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[1];
};

bool ParseFileRenameTarget(PVOID info, ULONG length, std::wstring* target) {
    if (info == nullptr || target == nullptr || length < 20) {
        return false;
    }
    wchar_t buffer[513]{};
    size_t chars = 0;
    __try {
        const auto* prefix = static_cast<const FileRenameInfoPrefix*>(info);
        const ULONG name_bytes = prefix->FileNameLength;
        if (name_bytes >= sizeof(wchar_t)) {
            const size_t max_bytes = std::min<size_t>(
                static_cast<size_t>(length) - 20, sizeof(buffer) - sizeof(wchar_t));
            const size_t bytes = std::min<size_t>(name_bytes, max_bytes);
            chars = bytes / sizeof(wchar_t);
            if (chars > 0) {
                std::memcpy(buffer, prefix->FileName, chars * sizeof(wchar_t));
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    if (chars == 0) {
        return false;
    }
    target->assign(buffer, chars);
    return true;
}

bool ReadDispositionFlags(PVOID info, ULONG length, bool extended, uint64_t* flags) {
    if (info == nullptr || flags == nullptr) {
        return false;
    }
    *flags = 0;
    __try {
        if (extended) {
            if (length < sizeof(ULONG)) {
                return false;
            }
            *flags = *static_cast<const ULONG*>(info);
        } else {
            if (length < sizeof(BYTE)) {
                return false;
            }
            *flags = *static_cast<const BYTE*>(info);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return true;
}

bool ReadUlongInfo(PVOID info, ULONG length, ULONG offset, uint64_t* out) {
    if (info == nullptr || out == nullptr) {
        return false;
    }
    *out = 0;
    if (length < offset + sizeof(ULONG)) {
        return false;
    }
    __try {
        *out = *reinterpret_cast<const ULONG*>(static_cast<const BYTE*>(info) + offset);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return true;
}

bool ReadPointerInfo(PVOID info, ULONG length, ULONG offset, uint64_t* out) {
    if (info == nullptr || out == nullptr) {
        return false;
    }
    *out = 0;
    if (length < offset + sizeof(PVOID)) {
        return false;
    }
    __try {
        *out = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(
            *reinterpret_cast<const PVOID*>(static_cast<const BYTE*>(info) + offset)));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return true;
}

bool ReadObjectAttributesName(POBJECT_ATTRIBUTES attributes, std::wstring* name,
                              HANDLE* root) {
    if (attributes == nullptr || name == nullptr) {
        return false;
    }
    PUNICODE_STRING object_name = nullptr;
    HANDLE root_dir = nullptr;
    __try {
        object_name = attributes->ObjectName;
        root_dir = attributes->RootDirectory;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    if (root != nullptr) {
        *root = root_dir;
    }
    ReadNativeUnicodeString(object_name, name);
    return !name->empty();
}

std::wstring NormalizeRegistryUnicodePath(const std::wstring& raw, HANDLE root) {
    std::wstring path = raw;
    for (wchar_t& ch : path) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }
    static const wchar_t* const kMachine = L"\\registry\\machine\\";
    static const wchar_t* const kUser = L"\\registry\\user\\";
    if (PrefixIgnoreCasePath(path.c_str(), path.size(), kMachine)) {
        return L"HKEY_LOCAL_MACHINE\\" + path.substr(std::wcslen(kMachine));
    }
    if (PrefixIgnoreCasePath(path.c_str(), path.size(), kUser)) {
        return L"HKEY_USERS\\" + path.substr(std::wcslen(kUser));
    }
    if (_wcsicmp(path.c_str(), L"\\registry\\machine") == 0) {
        return L"HKEY_LOCAL_MACHINE";
    }
    if (_wcsicmp(path.c_str(), L"\\registry\\user") == 0) {
        return L"HKEY_USERS";
    }
    if (path.empty()) {
        return QueryRegistryPath(reinterpret_cast<HKEY>(root));
    }
    if (path.front() == L'\\' && root != nullptr) {
        const std::wstring base = QueryRegistryPath(reinterpret_cast<HKEY>(root));
        if (!base.empty()) {
            return base + L"\\" + path.substr(1);
        }
    }
    return path;
}

bool BuildFileInfoEvent(const char* api, HANDLE handle, DWORD info_class, PVOID info,
                        DWORD length, std::string* event, const char** operation) {
    if (event == nullptr || operation == nullptr) {
        return false;
    }
    const bool win32 = std::strcmp(api, "SetFileInformationByHandle") == 0;
    bool delete_info = false;
    bool rename_info = false;
    bool extended = false;
    if (win32) {
        if (info_class == 4) {
            delete_info = true;
        } else if (info_class == 21) {
            delete_info = true;
            extended = true;
        } else if (info_class == 3) {
            rename_info = true;
        } else if (info_class == 22) {
            rename_info = true;
            extended = true;
        }
    } else {
        // Native FILE_INFORMATION_CLASS values.
        if (info_class == 13) {
            delete_info = true;
        } else if (info_class == 64) {
            delete_info = true;
            extended = true;
        } else if (info_class == 10) {
            rename_info = true;
        } else if (info_class == 65) {
            rename_info = true;
            extended = true;
        }
    }
    if (delete_info) {
        uint64_t flags = 0;
        if (!ReadDispositionFlags(info, length, extended, &flags) || (flags & 0x1) == 0) {
            return false;
        }
        *event = BuildFileDeleteEvent(api, QueryFilePathFromHandle(handle));
        *operation = "file_delete";
        return true;
    }
    if (rename_info) {
        std::wstring target;
        if (!ParseFileRenameTarget(info, length, &target)) {
            return false;
        }
        *event = BuildFileMoveEvent(api, QueryFilePathFromHandle(handle), target);
        *operation = "file_move";
        return true;
    }
    return false;
}

bool IsDestructiveDiskIoctl(ULONG code) {
    switch (code) {
        case 0x0007C008:  // IOCTL_DISK_SET_PARTITION_INFO
        case 0x0007C010:  // IOCTL_DISK_SET_DRIVE_LAYOUT
        case 0x0007C018:  // IOCTL_DISK_FORMAT_TRACKS
        case 0x0007C02C:  // IOCTL_DISK_FORMAT_TRACKS_EX
        case 0x0007C04C:  // IOCTL_DISK_SET_PARTITION_INFO_EX
        case 0x0007C054:  // IOCTL_DISK_SET_DRIVE_LAYOUT_EX
        case 0x0007C058:  // IOCTL_DISK_CREATE_DISK
        case 0x0007C100:  // IOCTL_DISK_DELETE_DRIVE_LAYOUT
        case 0x0007C3CC:  // IOCTL_DISK_FORMAT_DRIVE
        case 0x00090018:  // FSCTL_LOCK_VOLUME
        case 0x00090020:  // FSCTL_DISMOUNT_VOLUME
            return true;
        default:
            return false;
    }
}

std::string BuildDeviceControlEvent(const char* api, HANDLE device, ULONG ioctl_code) {
    std::string event = BuildEvent(api);
    event += ",\"operation\":\"device_control\"";
    AppendU64Field(event, "ioctl_code", ioctl_code);
    AppendWideField(event, "file_path", QueryFilePathFromHandle(device), 512);
    return event;
}

std::string BuildRegistryRawSetEvent(const char* api, const std::wstring& path,
                                     const std::wstring& value_name, DWORD type,
                                     const BYTE* data, DWORD size) {
    std::string event = BuildEvent(api);
    AppendWideField(event, "registry_path", path, 512);
    if (!value_name.empty()) {
        AppendWideField(event, "value_name", value_name, 256);
    }
    AppendWideField(event, "value_data", RegistryValueData(type, data, size), 512);
    event += "}";
    return event;
}

std::string BuildServiceActionEvent(const char* api, const std::wstring& service_name,
                                    const wchar_t* action) {
    std::string event = BuildEvent(api);
    if (!service_name.empty()) {
        AppendWideField(event, "service_name", service_name, 256);
    }
    AppendServiceAction(event, action);
    return event;
}

std::wstring AnsiArgToWide(LPCSTR text) {
    if (text == nullptr) {
        return std::wstring();
    }
    const int len = MultiByteToWideChar(CP_ACP, 0, text, -1, nullptr, 0);
    if (len <= 1) {
        return std::wstring();
    }
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_ACP, 0, text, -1, &out[0], len);
    if (!out.empty() && out.back() == L'\0') {
        out.pop_back();
    }
    return out;
}

std::string BuildFirmwareEnvEvent(const char* api, const wchar_t* name, const wchar_t* guid,
                                  DWORD size) {
    std::string event = BuildEvent(api);
    if (name != nullptr) {
        AppendWideField(event, "value_name", std::wstring(name), 256);
    }
    if (guid != nullptr) {
        AppendWideField(event, "registry_path", std::wstring(guid), 128);
    }
    // Never dereference the caller's variable-data buffer from the hook; record only
    // its declared size so malformed/protected pointers cannot crash the call path.
    AppendUtf8Field(event, "value_data",
                    "size=" + std::to_string(static_cast<unsigned long>(size)));
    event += "}";
    return event;
}

std::string BuildRegistryRenameEvent(const char* api, const std::wstring& path,
                                     const std::wstring& new_name) {
    std::string event = BuildEvent(api);
    AppendWideField(event, "registry_path", path, 512);
    AppendWideField(event, "registry_target", new_name, 256);
    event += "}";
    return event;
}

bool IsAbsoluteNonSystemModulePath(const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    std::wstring lower;
    lower.reserve(path.size());
    for (wchar_t ch : path) {
        if (ch == L'/') {
            ch = L'\\';
        }
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
        }
        lower.push_back(ch);
    }
    if (lower.rfind(L"\\\\?\\", 0) == 0) {
        lower = lower.substr(4);
    }
    const bool absolute = (lower.size() >= 3 && lower[1] == L':' && lower[2] == L'\\')
        || lower.rfind(L"\\\\", 0) == 0;
    if (!absolute) {
        return false;
    }
    auto is_under = [](const std::wstring& value, const std::wstring& dir) {
        if (dir.empty()) {
            return false;
        }
        if (value.compare(0, dir.size(), dir) != 0) {
            return false;
        }
        return value.size() == dir.size() || value[dir.size()] == L'\\';
    };
    wchar_t win_dir[260]{};
    const UINT win_len = GetWindowsDirectoryW(win_dir, 260);
    if (win_len > 0 && win_len < 260) {
        std::wstring trimmed(win_dir, win_len);
        for (wchar_t& ch : trimmed) {
            if (ch >= L'A' && ch <= L'Z') {
                ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
            }
        }
        if (is_under(lower, trimmed)) {
            return false;
        }
    }
    const wchar_t* env_names[] = {L"ProgramFiles", L"ProgramFiles(x86)", L"ProgramW6432"};
    for (const wchar_t* env_name : env_names) {
        wchar_t dir_buf[260]{};
        const DWORD len = GetEnvironmentVariableW(env_name, dir_buf, 260);
        if (len > 0 && len < 260) {
            std::wstring dir(dir_buf, len);
            for (wchar_t& ch : dir) {
                if (ch == L'/') {
                    ch = L'\\';
                }
                if (ch >= L'A' && ch <= L'Z') {
                    ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
                }
            }
            if (is_under(lower, dir)) {
                return false;
            }
        }
    }
    return true;
}

bool IsSuspiciousDllSearchPathWide(const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    std::wstring lower;
    lower.reserve(path.size());
    for (wchar_t ch : path) {
        if (ch == L'/') {
            ch = L'\\';
        }
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
        }
        lower.push_back(ch);
    }
    if (lower.rfind(L"\\\\", 0) == 0) {
        return true;
    }
    const bool absolute = lower.size() >= 3 && lower[1] == L':' && lower[2] == L'\\';
    if (!absolute) {
        return true;
    }
    std::wstring dir = lower;
    if (dir.back() != L'\\') {
        dir.push_back(L'\\');
    }
    const wchar_t* parts[] = {
        L"\\temp\\", L"\\appdata\\local\\temp\\", L"\\appdata\\roaming\\",
        L"\\programdata\\", L"\\users\\public\\", L"\\downloads\\",
        L"\\$recycle.bin\\", L"\\recycler\\",
    };
    for (const wchar_t* part : parts) {
        if (dir.find(part) != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

// 返回需要上报的模块路径；空字符串表示可信系统/程序目录路径，无需上报。
bool TryExistingBareModuleCandidate(const std::wstring& dir, const std::wstring& name,
                                    std::wstring* out) {
    if (dir.empty() || name.empty() || out == nullptr) {
        return false;
    }
    std::wstring base = dir;
    while (!base.empty() && (base.back() == L'\\' || base.back() == L'/')) {
        base.pop_back();
    }
    if (base.empty()) {
        return false;
    }
    const std::wstring candidate = base + L"\\" + name;
    const DWORD attrs = GetFileAttributesW(candidate.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return false;
    }
    if (!IsAbsoluteNonSystemModulePath(candidate)) {
        return false;
    }
    *out = candidate;
    return true;
}

std::wstring ResolveModuleLoadReportPath(const std::wstring& path) {
    if (path.empty() || path.size() > 1024) {
        return L"";
    }
    std::wstring lower;
    lower.reserve(path.size());
    for (wchar_t ch : path) {
        if (ch == L'/') {
            ch = L'\\';
        }
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
        }
        lower.push_back(ch);
    }
    std::wstring probe = lower;
    if (probe.rfind(L"\\\\?\\", 0) == 0) {
        probe = probe.substr(4);
    }
    const bool absolute = (probe.size() >= 3 && probe[1] == L':' && probe[2] == L'\\')
        || probe.rfind(L"\\\\", 0) == 0;
    if (absolute) {
        return IsAbsoluteNonSystemModulePath(path) ? path : L"";
    }
    const bool drive_relative = lower.size() >= 2 && lower[1] == L':';
    const bool has_separator = lower.find(L'\\') != std::wstring::npos;
    if (drive_relative || has_separator) {
        wchar_t full[1024]{};
        const DWORD n = GetFullPathNameW(path.c_str(), 1024, full, nullptr);
        if (n == 0 || n >= 1024) {
            return L"";
        }
        std::wstring resolved(full, n);
        return IsAbsoluteNonSystemModulePath(resolved) ? resolved : L"";
    }
    // 裸模块名：按加载器顺序检查可执行文件目录、系统目录、当前目录与 PATH。
    // 只有在候选文件真实存在且位于系统/Program Files 之外时上报，避免对系统 DLL 的
    // 大规模噪声；同时防止攻击者通过 SetCurrentDirectory/PATH 劫持裸模块名加载。
    wchar_t exe_path[600]{};
    const DWORD len = GetModuleFileNameW(nullptr, exe_path, 600);
    std::wstring found;
    if (len > 0 && len < 600) {
        std::wstring exe(exe_path, len);
        const size_t slash = exe.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            if (TryExistingBareModuleCandidate(exe.substr(0, slash + 1), path, &found)) {
                return found;
            }
        }
    }
    // Windows 根目录及系统目录优先于当前目录/PATH，若系统侧存在同名模块则不会走
    // 后续搜索路径，不应把 CWD/PATH 中的同名文件误报为劫持。
    wchar_t windows_dir[600]{};
    const UINT win_len = GetWindowsDirectoryW(windows_dir, 600);
    if (win_len > 0 && win_len < 600) {
        const std::wstring win_base(windows_dir, win_len);
        for (const wchar_t* subdir : {L"\\", L"\\System32\\", L"\\SysWOW64\\", L"\\System\\"}) {
            const std::wstring system_candidate = win_base + subdir + path;
            const DWORD attrs = GetFileAttributesW(system_candidate.c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES
                && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                return L"";
            }
        }
    }
    wchar_t cwd_buf[600]{};
    const DWORD cwd_len = GetCurrentDirectoryW(600, cwd_buf);
    if (cwd_len > 0 && cwd_len < 600) {
        if (TryExistingBareModuleCandidate(std::wstring(cwd_buf, cwd_len), path, &found)) {
            return found;
        }
    }
    const DWORD path_len = GetEnvironmentVariableW(L"PATH", nullptr, 0);
    if (path_len > 0 && path_len < 32768) {
        std::wstring env_path(path_len, L'\0');
        const DWORD got = GetEnvironmentVariableW(L"PATH", env_path.data(), path_len);
        if (got > 0 && got < path_len) {
            env_path.resize(got);
        } else {
            env_path.clear();
        }
        size_t start = 0;
        while (start <= env_path.size()) {
            const size_t sep = env_path.find(L';', start);
            std::wstring entry = env_path.substr(
                start, sep == std::wstring::npos ? std::wstring::npos : sep - start);
            size_t first = entry.find_first_not_of(L" \t\"");
            size_t last = entry.find_last_not_of(L" \t\"");
            if (first != std::wstring::npos && last != std::wstring::npos && last >= first) {
                entry = entry.substr(first, last - first + 1);
                wchar_t expanded[1024]{};
                const DWORD exp_len = ExpandEnvironmentStringsW(entry.c_str(), expanded, 1024);
                std::wstring dir = entry;
                if (exp_len > 0 && exp_len <= 1024) {
                    dir.assign(expanded, exp_len > 0 ? exp_len - 1 : 0);
                }
                const bool absolute_dir = (dir.size() >= 3 && dir[1] == L':' && dir[2] == L'\\')
                    || dir.rfind(L"\\\\", 0) == 0;
                if (absolute_dir && TryExistingBareModuleCandidate(dir, path, &found)) {
                    return found;
                }
            }
            if (sep == std::wstring::npos) {
                break;
            }
            start = sep + 1;
        }
    }
    return L"";
}

// ---------------------------------------------------------------- process execution detours
BOOL WINAPI Detour_CreateProcessAsUserW(HANDLE hToken, LPCWSTR lpApplicationName,
                                        LPWSTR lpCommandLine,
                                        LPSECURITY_ATTRIBUTES lpProcessAttributes,
                                        LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                        BOOL bInheritHandles, DWORD dwCreationFlags,
                                        LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory,
                                        LPSTARTUPINFOW lpStartupInfo,
                                        LPPROCESS_INFORMATION lpProcessInformation) {
    if (t_in_hook > 0 || p_CreateProcessAsUserW == nullptr) {
        return p_CreateProcessAsUserW != nullptr
            ? p_CreateProcessAsUserW(hToken, lpApplicationName, lpCommandLine,
                                     lpProcessAttributes, lpThreadAttributes, bInheritHandles,
                                     dwCreationFlags, lpEnvironment, lpCurrentDirectory,
                                     lpStartupInfo, lpProcessInformation)
            : FALSE;
    }
    HookGuard guard;
    std::string event = BuildEvent("CreateProcessAsUserW");
    const wchar_t* command = lpCommandLine != nullptr ? lpCommandLine : lpApplicationName;
    if (command != nullptr) {
        AppendWideField(event, "command_line", std::wstring(command), 2048);
    }
    AppendU64Field(event, "creation_flags", dwCreationFlags);
    AppendU64Field(event, "parent_pid", g_self_pid);
    event += "}";
    if (EvaluateEvent(event, "process_create", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_CreateProcessAsUserW(hToken, lpApplicationName, lpCommandLine, lpProcessAttributes,
                                  lpThreadAttributes, bInheritHandles, dwCreationFlags,
                                  lpEnvironment, lpCurrentDirectory, lpStartupInfo,
                                  lpProcessInformation);
}

BOOL WINAPI Detour_CreateProcessAsUserA(HANDLE hToken, LPCSTR lpApplicationName,
                                        LPSTR lpCommandLine,
                                        LPSECURITY_ATTRIBUTES lpProcessAttributes,
                                        LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                        BOOL bInheritHandles, DWORD dwCreationFlags,
                                        LPVOID lpEnvironment, LPCSTR lpCurrentDirectory,
                                        LPSTARTUPINFOA lpStartupInfo,
                                        LPPROCESS_INFORMATION lpProcessInformation) {
    if (t_in_hook > 0 || p_CreateProcessAsUserA == nullptr) {
        return p_CreateProcessAsUserA != nullptr
            ? p_CreateProcessAsUserA(hToken, lpApplicationName, lpCommandLine,
                                     lpProcessAttributes, lpThreadAttributes, bInheritHandles,
                                     dwCreationFlags, lpEnvironment, lpCurrentDirectory,
                                     lpStartupInfo, lpProcessInformation)
            : FALSE;
    }
    HookGuard guard;
    std::string event = BuildEvent("CreateProcessAsUserA");
    const char* command = lpCommandLine != nullptr ? lpCommandLine : lpApplicationName;
    if (command != nullptr) {
        AppendWideField(event, "command_line", ToWide(std::string(command), CP_ACP), 2048);
    }
    AppendU64Field(event, "creation_flags", dwCreationFlags);
    AppendU64Field(event, "parent_pid", g_self_pid);
    event += "}";
    if (EvaluateEvent(event, "process_create", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_CreateProcessAsUserA(hToken, lpApplicationName, lpCommandLine, lpProcessAttributes,
                                  lpThreadAttributes, bInheritHandles, dwCreationFlags,
                                  lpEnvironment, lpCurrentDirectory, lpStartupInfo,
                                  lpProcessInformation);
}

BOOL WINAPI Detour_CreateProcessWithLogonW(LPCWSTR lpUsername, LPCWSTR lpDomain,
                                           LPCWSTR lpPassword, DWORD dwLogonFlags,
                                           LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
                                           DWORD dwCreationFlags, LPVOID lpEnvironment,
                                           LPCWSTR lpCurrentDirectory,
                                           LPSTARTUPINFOW lpStartupInfo,
                                           LPPROCESS_INFORMATION lpProcessInformation) {
    if (t_in_hook > 0 || p_CreateProcessWithLogonW == nullptr) {
        return p_CreateProcessWithLogonW != nullptr
            ? p_CreateProcessWithLogonW(lpUsername, lpDomain, lpPassword, dwLogonFlags,
                                        lpApplicationName, lpCommandLine, dwCreationFlags,
                                        lpEnvironment, lpCurrentDirectory, lpStartupInfo,
                                        lpProcessInformation)
            : FALSE;
    }
    HookGuard guard;
    std::string event = BuildEvent("CreateProcessWithLogonW");
    if (lpUsername != nullptr) {
        AppendWideField(event, "user_name", std::wstring(lpUsername), 256);
    }
    const wchar_t* command = lpCommandLine != nullptr ? lpCommandLine : lpApplicationName;
    if (command != nullptr) {
        AppendWideField(event, "command_line", std::wstring(command), 2048);
    }
    AppendU64Field(event, "creation_flags", dwCreationFlags);
    AppendU64Field(event, "parent_pid", g_self_pid);
    event += "}";
    if (EvaluateEvent(event, "process_create", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_CreateProcessWithLogonW(lpUsername, lpDomain, lpPassword, dwLogonFlags,
                                     lpApplicationName, lpCommandLine, dwCreationFlags,
                                     lpEnvironment, lpCurrentDirectory, lpStartupInfo,
                                     lpProcessInformation);
}

BOOL WINAPI Detour_ShellExecuteExW(SHELLEXECUTEINFOW* lpExecInfo) {
    if (t_in_hook > 0 || p_ShellExecuteExW == nullptr) {
        return p_ShellExecuteExW != nullptr ? p_ShellExecuteExW(lpExecInfo) : FALSE;
    }
    HookGuard guard;
    if (lpExecInfo != nullptr && lpExecInfo->lpFile != nullptr) {
        std::wstring command(lpExecInfo->lpFile);
        if (lpExecInfo->lpParameters != nullptr && lpExecInfo->lpParameters[0] != L'\0') {
            command += L" ";
            command += lpExecInfo->lpParameters;
        }
        std::string event = BuildEvent("ShellExecuteExW");
        AppendWideField(event, "command_line", command, 2048);
        if (lpExecInfo->lpVerb != nullptr) {
            AppendWideField(event, "value_name", std::wstring(lpExecInfo->lpVerb), 64);
        }
        AppendU64Field(event, "parent_pid", g_self_pid);
        event += "}";
        if (EvaluateEvent(event, "process_create", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return p_ShellExecuteExW(lpExecInfo);
}

BOOL WINAPI Detour_ShellExecuteExA(SHELLEXECUTEINFOA* lpExecInfo) {
    if (t_in_hook > 0 || p_ShellExecuteExA == nullptr) {
        return p_ShellExecuteExA != nullptr ? p_ShellExecuteExA(lpExecInfo) : FALSE;
    }
    HookGuard guard;
    if (lpExecInfo != nullptr && lpExecInfo->lpFile != nullptr) {
        std::wstring command = ToWide(std::string(lpExecInfo->lpFile), CP_ACP);
        if (lpExecInfo->lpParameters != nullptr && lpExecInfo->lpParameters[0] != '\0') {
            command += L" ";
            command += ToWide(std::string(lpExecInfo->lpParameters), CP_ACP);
        }
        std::string event = BuildEvent("ShellExecuteExA");
        AppendWideField(event, "command_line", command, 2048);
        if (lpExecInfo->lpVerb != nullptr) {
            AppendWideField(event, "value_name", ToWide(std::string(lpExecInfo->lpVerb), CP_ACP), 64);
        }
        AppendU64Field(event, "parent_pid", g_self_pid);
        event += "}";
        if (EvaluateEvent(event, "process_create", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return p_ShellExecuteExA(lpExecInfo);
}

NTSTATUS NTAPI Detour_NtCreateUserProcess(PHANDLE ProcessHandle, PHANDLE ThreadHandle,
                                          ACCESS_MASK ProcessDesiredAccess,
                                          ACCESS_MASK ThreadDesiredAccess,
                                          POBJECT_ATTRIBUTES ProcessObjectAttributes,
                                          POBJECT_ATTRIBUTES ThreadObjectAttributes,
                                          ULONG ProcessFlags, ULONG ThreadFlags,
                                          PVOID ProcessParameters, PVOID CreateInfo,
                                          PVOID AttributeList) {
    if (t_in_hook > 0 || p_NtCreateUserProcess == nullptr) {
        return p_NtCreateUserProcess != nullptr
            ? p_NtCreateUserProcess(ProcessHandle, ThreadHandle, ProcessDesiredAccess,
                                    ThreadDesiredAccess, ProcessObjectAttributes,
                                    ThreadObjectAttributes, ProcessFlags, ThreadFlags,
                                    ProcessParameters, CreateInfo, AttributeList)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    std::wstring image_path;
    std::wstring command_line;
    if (ProcessParameters != nullptr) {
        const BYTE* base = static_cast<const BYTE*>(ProcessParameters);
        ReadNativeUnicodeString(reinterpret_cast<PUNICODE_STRING>(const_cast<BYTE*>(base + 0x60)),
                                &image_path);
        ReadNativeUnicodeString(reinterpret_cast<PUNICODE_STRING>(const_cast<BYTE*>(base + 0x70)),
                                &command_line);
    }
    std::string event = BuildEvent("NtCreateUserProcess");
    if (!command_line.empty()) {
        AppendWideField(event, "command_line", command_line, 2048);
    } else if (!image_path.empty()) {
        AppendWideField(event, "command_line", image_path, 2048);
    }
    AppendU64Field(event, "creation_flags", ProcessFlags);
    AppendU64Field(event, "parent_pid", g_self_pid);
    event += "}";
    if (EvaluateEvent(event, "process_create", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtCreateUserProcess(ProcessHandle, ThreadHandle, ProcessDesiredAccess,
                                 ThreadDesiredAccess, ProcessObjectAttributes,
                                 ThreadObjectAttributes, ProcessFlags, ThreadFlags,
                                 ProcessParameters, CreateInfo, AttributeList);
}

NTSTATUS NTAPI Detour_NtCreateProcess(PHANDLE ProcessHandle, ACCESS_MASK ProcessDesiredAccess,
                                      POBJECT_ATTRIBUTES ObjectAttributes, HANDLE ParentProcess,
                                      BOOLEAN InheritObjectTable, HANDLE SectionHandle,
                                      HANDLE DebugPort, HANDLE ExceptionPort) {
    if (t_in_hook > 0 || p_NtCreateProcess == nullptr) {
        return p_NtCreateProcess != nullptr
            ? p_NtCreateProcess(ProcessHandle, ProcessDesiredAccess, ObjectAttributes,
                                ParentProcess, InheritObjectTable, SectionHandle, DebugPort,
                                ExceptionPort)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    if (SectionHandle != nullptr) {
        std::string event = BuildEvent("NtCreateProcess");
        AppendU64Field(event, "section_handle",
                       static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(SectionHandle)));
        AppendU64Field(event, "parent_pid", g_self_pid);
        event += "}";
        if (EvaluateEvent(event, "process_create", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    return p_NtCreateProcess(ProcessHandle, ProcessDesiredAccess, ObjectAttributes,
                             ParentProcess, InheritObjectTable, SectionHandle, DebugPort,
                             ExceptionPort);
}

NTSTATUS NTAPI Detour_RtlCreateProcessReflection(HANDLE ProcessHandle, ULONG Flags,
                                                 PVOID StartRoutine, PVOID StartContext,
                                                 HANDLE TraceHandle,
                                                 PVOID ReflectionInformation) {
    if (t_in_hook > 0 || p_RtlCreateProcessReflection == nullptr) {
        return p_RtlCreateProcessReflection != nullptr
            ? p_RtlCreateProcessReflection(ProcessHandle, Flags, StartRoutine, StartContext,
                                           TraceHandle, ReflectionInformation)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    ProcessInfo target;
    if (ProcessHandle != nullptr && ProcessHandle != GetCurrentProcess()) {
        QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    std::string event = BuildEvent("RtlCreateProcessReflection", &target, remote);
    AppendU64Field(event, "creation_flags", Flags);
    AppendU64Field(event, "parent_pid", g_self_pid);
    if (StartRoutine != nullptr) {
        AppendU64Field(event, "start_routine",
                       static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(StartRoutine)));
    }
    event += "}";
    if (EvaluateEvent(event, "process_create", remote)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_RtlCreateProcessReflection(ProcessHandle, Flags, StartRoutine, StartContext,
                                        TraceHandle, ReflectionInformation);
}

NTSTATUS NTAPI Detour_NtCreateProcessEx(PHANDLE ProcessHandle, ACCESS_MASK ProcessDesiredAccess,
                                        POBJECT_ATTRIBUTES ObjectAttributes, HANDLE ParentProcess,
                                        ULONG Flags, HANDLE SectionHandle, HANDLE DebugPort,
                                        HANDLE ExceptionPort, ULONG JobMemberLevel) {
    if (t_in_hook > 0 || p_NtCreateProcessEx == nullptr) {
        return p_NtCreateProcessEx != nullptr
            ? p_NtCreateProcessEx(ProcessHandle, ProcessDesiredAccess, ObjectAttributes,
                                  ParentProcess, Flags, SectionHandle, DebugPort,
                                  ExceptionPort, JobMemberLevel)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    if (SectionHandle != nullptr) {
        std::string event = BuildEvent("NtCreateProcessEx");
        AppendU64Field(event, "section_handle",
                       static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(SectionHandle)));
        AppendU64Field(event, "creation_flags", Flags);
        AppendU64Field(event, "parent_pid", g_self_pid);
        event += "}";
        if (EvaluateEvent(event, "process_create", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    return p_NtCreateProcessEx(ProcessHandle, ProcessDesiredAccess, ObjectAttributes,
                               ParentProcess, Flags, SectionHandle, DebugPort,
                               ExceptionPort, JobMemberLevel);
}

NTSTATUS NTAPI Detour_RtlCreateUserThread(HANDLE ProcessHandle, PVOID ProcessSecurityDescriptor,
                                          BOOLEAN CreateSuspended, ULONG StackZeroBits,
                                          SIZE_T StackReserved, SIZE_T StackCommit,
                                          PVOID StartAddress, PVOID Parameter,
                                          PHANDLE ThreadHandle, PVOID ClientId) {
    if (t_in_hook > 0 || p_RtlCreateUserThread == nullptr) {
        return p_RtlCreateUserThread != nullptr
            ? p_RtlCreateUserThread(ProcessHandle, ProcessSecurityDescriptor, CreateSuspended,
                                    StackZeroBits, StackReserved, StackCommit, StartAddress,
                                    Parameter, ThreadHandle, ClientId)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    if (ProcessHandle != nullptr) {
        ProcessInfo target;
        QueryProcessInfoFromHandle(ProcessHandle, 0, &target);
        const bool remote = target.pid != 0 && target.pid != g_self_pid;
        if (remote) {
            std::string event = BuildEvent("RtlCreateUserThread", &target, true);
            AppendHexField(event, "address", reinterpret_cast<uintptr_t>(StartAddress));
            event += "}";
            if (EvaluateEvent(event, "thread_create", true)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return kStatusAccessDenied;
            }
        }
    }
    return p_RtlCreateUserThread(ProcessHandle, ProcessSecurityDescriptor, CreateSuspended,
                                 StackZeroBits, StackReserved, StackCommit, StartAddress,
                                 Parameter, ThreadHandle, ClientId);
}

NTSTATUS NTAPI Detour_NtDuplicateObject(HANDLE SourceProcessHandle, HANDLE SourceHandle,
                                        HANDLE TargetProcessHandle, PHANDLE TargetHandle,
                                        ACCESS_MASK DesiredAccess, ULONG HandleAttributes,
                                        ULONG Options) {
    if (t_in_hook > 0 || p_NtDuplicateObject == nullptr) {
        return p_NtDuplicateObject != nullptr
            ? p_NtDuplicateObject(SourceProcessHandle, SourceHandle, TargetProcessHandle,
                                  TargetHandle, DesiredAccess, HandleAttributes, Options)
            : kStatusAccessDenied;
    }
    if (g_tracked_raw_active.load(std::memory_order_acquire) == 0) {
        return p_NtDuplicateObject(SourceProcessHandle, SourceHandle, TargetProcessHandle,
                                   TargetHandle, DesiredAccess, HandleAttributes, Options);
    }
    HookGuard guard;
    std::wstring raw_path;
    const bool source_is_current = IsCurrentProcessHandle(SourceProcessHandle);
    const bool tracked_source = source_is_current && SourceHandle != nullptr
        && MatchTrackedRawDeviceWrite(SourceHandle, &raw_path);
    const NTSTATUS status = p_NtDuplicateObject(SourceProcessHandle, SourceHandle,
                                                TargetProcessHandle, TargetHandle,
                                                DesiredAccess, HandleAttributes, Options);
    if (status >= 0) {
        const bool close_source = (Options & 0x00000001u /* DUPLICATE_CLOSE_SOURCE */) != 0;
        if (tracked_source && close_source) {
            ForgetTrackedRawDeviceHandle(SourceHandle);
        }
        if (tracked_source && TargetHandle != nullptr && *TargetHandle != nullptr
            && IsCurrentProcessHandle(TargetProcessHandle)) {
            RememberTrackedRawDevice(*TargetHandle, raw_path);
        }
    }
    return status;
}

bool EvaluateSectionCreation(const char* api, PHANDLE SectionHandle, ACCESS_MASK DesiredAccess,
                             ULONG SectionPageProtection, ULONG AllocationAttributes,
                             HANDLE FileHandle) {
    const bool executable_protection = (SectionPageProtection & 0xF0u) != 0;
    const ULONG protection_base = SectionPageProtection & 0xFFu;
    const bool writable_protection = protection_base == 0x04u || protection_base == 0x08u
        || protection_base == 0x40u || protection_base == 0x80u;
    std::wstring raw_device_path;
    const bool raw_writable_mapping = writable_protection && FileHandle != nullptr
        && MatchTrackedRawDeviceWrite(FileHandle, &raw_device_path);
    if (!executable_protection && !raw_writable_mapping) {
        return false;
    }
    std::string event = BuildEvent(api);
    AppendU64Field(event, "protection", SectionPageProtection);
    AppendU64Field(event, "creation_flags", AllocationAttributes);
    AppendU64Field(event, "desired_access", DesiredAccess);
    if (raw_writable_mapping) {
        AppendWideField(event, "file_path", raw_device_path, 512);
    }
    event += "}";
    if (!EvaluateEvent(event, "section", false)) {
        return false;
    }
    SetLastError(ERROR_ACCESS_DENIED);
    if (SectionHandle != nullptr) {
        *SectionHandle = nullptr;
    }
    return true;
}

NTSTATUS NTAPI Detour_NtCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess,
                                      POBJECT_ATTRIBUTES ObjectAttributes,
                                      PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection,
                                      ULONG AllocationAttributes, HANDLE FileHandle) {
    if (t_in_hook > 0 || p_NtCreateSection == nullptr) {
        return p_NtCreateSection != nullptr
            ? p_NtCreateSection(SectionHandle, DesiredAccess, ObjectAttributes, MaximumSize,
                                SectionPageProtection, AllocationAttributes, FileHandle)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    if (EvaluateSectionCreation("NtCreateSection", SectionHandle, DesiredAccess,
                                SectionPageProtection, AllocationAttributes, FileHandle)) {
        return kStatusAccessDenied;
    }
    return p_NtCreateSection(SectionHandle, DesiredAccess, ObjectAttributes, MaximumSize,
                             SectionPageProtection, AllocationAttributes, FileHandle);
}

NTSTATUS NTAPI Detour_NtCreateSectionEx(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess,
                                        POBJECT_ATTRIBUTES ObjectAttributes,
                                        PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection,
                                        ULONG AllocationAttributes, HANDLE FileHandle,
                                        PVOID ExtendedParameters, ULONG ExtendedParameterCount) {
    if (t_in_hook > 0 || p_NtCreateSectionEx == nullptr) {
        return p_NtCreateSectionEx != nullptr
            ? p_NtCreateSectionEx(SectionHandle, DesiredAccess, ObjectAttributes, MaximumSize,
                                  SectionPageProtection, AllocationAttributes, FileHandle,
                                  ExtendedParameters, ExtendedParameterCount)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    if (EvaluateSectionCreation("NtCreateSectionEx", SectionHandle, DesiredAccess,
                                SectionPageProtection, AllocationAttributes, FileHandle)) {
        return kStatusAccessDenied;
    }
    return p_NtCreateSectionEx(SectionHandle, DesiredAccess, ObjectAttributes, MaximumSize,
                               SectionPageProtection, AllocationAttributes, FileHandle,
                               ExtendedParameters, ExtendedParameterCount);
}

NTSTATUS NTAPI Detour_NtSetInformationThread(HANDLE ThreadHandle, ULONG ThreadInformationClass,
                                             PVOID ThreadInformation,
                                             ULONG ThreadInformationLength) {
    if (t_in_hook > 0 || p_NtSetInformationThread == nullptr) {
        return p_NtSetInformationThread != nullptr
            ? p_NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation,
                                       ThreadInformationLength)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    if (ThreadInformationClass == 17 || ThreadInformationClass == 29) {
        uint64_t value = 0;
        if (ThreadInformationClass == 29) {
            ReadUlongInfo(ThreadInformation, ThreadInformationLength, 0, &value);
        }
        std::string event = BuildEvent("NtSetInformationThread");
        event += ",\"operation\":\"defense_evasion\"";
        AppendU64Field(event, "information_class", ThreadInformationClass);
        AppendU64Field(event, "information_value", value);
        AppendU64Field(event, "thread_id", GetThreadId(ThreadHandle));
        event += "}";
        if (EvaluateEvent(event, "defense_evasion", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    return p_NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation,
                                    ThreadInformationLength);
}

NTSTATUS NTAPI Detour_NtSetInformationProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass,
                                              PVOID ProcessInformation,
                                              ULONG ProcessInformationLength) {
    if (t_in_hook > 0 || p_NtSetInformationProcess == nullptr) {
        return p_NtSetInformationProcess != nullptr
            ? p_NtSetInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation,
                                        ProcessInformationLength)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    if (ProcessInformationClass == 29 || ProcessInformationClass == 40) {
        uint64_t value = 0;
        if (ProcessInformationClass == 29) {
            ReadUlongInfo(ProcessInformation, ProcessInformationLength, 0, &value);
        } else {
            ReadPointerInfo(ProcessInformation, ProcessInformationLength, 8, &value);
        }
        std::string event = BuildEvent("NtSetInformationProcess");
        event += ",\"operation\":\"defense_evasion\"";
        AppendU64Field(event, "information_class", ProcessInformationClass);
        AppendU64Field(event, "information_value", value);
        event += "}";
        if (EvaluateEvent(event, "defense_evasion", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    return p_NtSetInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation,
                                     ProcessInformationLength);
}

// ---------------------------------------------------------------- service control detours
SC_HANDLE WINAPI Detour_OpenServiceW(SC_HANDLE hSCManager, LPCWSTR lpServiceName,
                                     DWORD dwDesiredAccess) {
    if (t_in_hook > 0 || p_OpenServiceW == nullptr) {
        return p_OpenServiceW != nullptr
            ? p_OpenServiceW(hSCManager, lpServiceName, dwDesiredAccess) : nullptr;
    }
    HookGuard guard;
    SC_HANDLE handle = p_OpenServiceW(hSCManager, lpServiceName, dwDesiredAccess);
    if (handle != nullptr && lpServiceName != nullptr) {
        RememberServiceHandle(handle, std::wstring(lpServiceName));
    }
    return handle;
}

SC_HANDLE WINAPI Detour_OpenServiceA(SC_HANDLE hSCManager, LPCSTR lpServiceName,
                                     DWORD dwDesiredAccess) {
    if (t_in_hook > 0 || p_OpenServiceA == nullptr) {
        return p_OpenServiceA != nullptr
            ? p_OpenServiceA(hSCManager, lpServiceName, dwDesiredAccess) : nullptr;
    }
    HookGuard guard;
    SC_HANDLE handle = p_OpenServiceA(hSCManager, lpServiceName, dwDesiredAccess);
    if (handle != nullptr && lpServiceName != nullptr) {
        RememberServiceHandle(handle, ToWide(std::string(lpServiceName), CP_ACP));
    }
    return handle;
}

BOOL WINAPI Detour_CloseServiceHandle(SC_HANDLE hSCObject) {
    if (t_in_hook > 0 || p_CloseServiceHandle == nullptr) {
        return p_CloseServiceHandle != nullptr ? p_CloseServiceHandle(hSCObject) : FALSE;
    }
    HookGuard guard;
    ForgetServiceHandle(hSCObject);
    return p_CloseServiceHandle(hSCObject);
}

BOOL WINAPI Detour_StartServiceW(SC_HANDLE hService, DWORD dwNumServiceArgs,
                                 LPCWSTR* lpServiceArgVectors) {
    if (t_in_hook > 0 || p_StartServiceW == nullptr) {
        return p_StartServiceW != nullptr
            ? p_StartServiceW(hService, dwNumServiceArgs, lpServiceArgVectors) : FALSE;
    }
    HookGuard guard;
    std::string event = BuildServiceActionEvent("StartServiceW", LookupServiceHandle(hService),
                                                L"start");
    event += "}";
    if (EvaluateEvent(event, "service", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_StartServiceW(hService, dwNumServiceArgs, lpServiceArgVectors);
}

BOOL WINAPI Detour_StartServiceA(SC_HANDLE hService, DWORD dwNumServiceArgs,
                                 LPCSTR* lpServiceArgVectors) {
    if (t_in_hook > 0 || p_StartServiceA == nullptr) {
        return p_StartServiceA != nullptr
            ? p_StartServiceA(hService, dwNumServiceArgs, lpServiceArgVectors) : FALSE;
    }
    HookGuard guard;
    std::string event = BuildServiceActionEvent("StartServiceA", LookupServiceHandle(hService),
                                                L"start");
    event += "}";
    if (EvaluateEvent(event, "service", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_StartServiceA(hService, dwNumServiceArgs, lpServiceArgVectors);
}

BOOL WINAPI Detour_SetFirmwareEnvironmentVariableW(LPCWSTR lpName, LPCWSTR lpGuid,
                                                   PVOID pBuffer, DWORD nSize) {
    if (t_in_hook > 0 || p_SetFirmwareEnvironmentVariableW == nullptr) {
        return p_SetFirmwareEnvironmentVariableW != nullptr
            ? p_SetFirmwareEnvironmentVariableW(lpName, lpGuid, pBuffer, nSize) : FALSE;
    }
    HookGuard guard;
    std::string event = BuildFirmwareEnvEvent("SetFirmwareEnvironmentVariableW", lpName, lpGuid,
                                              nSize);
    if (EvaluateEvent(event, "firmware_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_SetFirmwareEnvironmentVariableW(lpName, lpGuid, pBuffer, nSize);
}

BOOL WINAPI Detour_SetFirmwareEnvironmentVariableA(LPCSTR lpName, LPCSTR lpGuid,
                                                   PVOID pBuffer, DWORD nSize) {
    if (t_in_hook > 0 || p_SetFirmwareEnvironmentVariableA == nullptr) {
        return p_SetFirmwareEnvironmentVariableA != nullptr
            ? p_SetFirmwareEnvironmentVariableA(lpName, lpGuid, pBuffer, nSize) : FALSE;
    }
    HookGuard guard;
    const std::wstring name = AnsiArgToWide(lpName);
    const std::wstring guid = AnsiArgToWide(lpGuid);
    std::string event = BuildFirmwareEnvEvent(
        "SetFirmwareEnvironmentVariableA",
        lpName != nullptr ? name.c_str() : nullptr,
        lpGuid != nullptr ? guid.c_str() : nullptr,
        nSize);
    if (EvaluateEvent(event, "firmware_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_SetFirmwareEnvironmentVariableA(lpName, lpGuid, pBuffer, nSize);
}

BOOL WINAPI Detour_ChangeServiceConfigW(SC_HANDLE hService, DWORD dwServiceType,
                                        DWORD dwStartType, DWORD dwErrorControl,
                                        LPCWSTR lpBinaryPathName, LPCWSTR lpLoadOrderGroup,
                                        LPDWORD lpdwTagId, LPCWSTR lpDependencies,
                                        LPCWSTR lpServiceStartName, LPCWSTR lpPassword,
                                        LPCWSTR lpDisplayName) {
    if (t_in_hook > 0 || p_ChangeServiceConfigW == nullptr) {
        return p_ChangeServiceConfigW != nullptr
            ? p_ChangeServiceConfigW(hService, dwServiceType, dwStartType, dwErrorControl,
                                     lpBinaryPathName, lpLoadOrderGroup, lpdwTagId,
                                     lpDependencies, lpServiceStartName, lpPassword,
                                     lpDisplayName)
            : FALSE;
    }
    HookGuard guard;
    std::string event = BuildServiceActionEvent("ChangeServiceConfigW",
                                                LookupServiceHandle(hService), L"config");
    if (lpBinaryPathName != nullptr) {
        AppendWideField(event, "service_binary", std::wstring(lpBinaryPathName), 1024);
    }
    event += "}";
    if (EvaluateEvent(event, "service", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_ChangeServiceConfigW(hService, dwServiceType, dwStartType, dwErrorControl,
                                  lpBinaryPathName, lpLoadOrderGroup, lpdwTagId, lpDependencies,
                                  lpServiceStartName, lpPassword, lpDisplayName);
}

BOOL WINAPI Detour_ChangeServiceConfigA(SC_HANDLE hService, DWORD dwServiceType,
                                        DWORD dwStartType, DWORD dwErrorControl,
                                        LPCSTR lpBinaryPathName, LPCSTR lpLoadOrderGroup,
                                        LPDWORD lpdwTagId, LPCSTR lpDependencies,
                                        LPCSTR lpServiceStartName, LPCSTR lpPassword,
                                        LPCSTR lpDisplayName) {
    if (t_in_hook > 0 || p_ChangeServiceConfigA == nullptr) {
        return p_ChangeServiceConfigA != nullptr
            ? p_ChangeServiceConfigA(hService, dwServiceType, dwStartType, dwErrorControl,
                                     lpBinaryPathName, lpLoadOrderGroup, lpdwTagId,
                                     lpDependencies, lpServiceStartName, lpPassword,
                                     lpDisplayName)
            : FALSE;
    }
    HookGuard guard;
    std::string event = BuildServiceActionEvent("ChangeServiceConfigA",
                                                LookupServiceHandle(hService), L"config");
    if (lpBinaryPathName != nullptr) {
        AppendWideField(event, "service_binary",
                        ToWide(std::string(lpBinaryPathName), CP_ACP), 1024);
    }
    event += "}";
    if (EvaluateEvent(event, "service", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_ChangeServiceConfigA(hService, dwServiceType, dwStartType, dwErrorControl,
                                  lpBinaryPathName, lpLoadOrderGroup, lpdwTagId, lpDependencies,
                                  lpServiceStartName, lpPassword, lpDisplayName);
}

BOOL WINAPI Detour_ChangeServiceConfig2W(SC_HANDLE hService, DWORD dwInfoLevel,
                                         LPVOID lpInfo) {
    if (t_in_hook > 0 || p_ChangeServiceConfig2W == nullptr) {
        return p_ChangeServiceConfig2W != nullptr
            ? p_ChangeServiceConfig2W(hService, dwInfoLevel, lpInfo) : FALSE;
    }
    HookGuard guard;
    std::string event = BuildServiceActionEvent("ChangeServiceConfig2W",
                                                LookupServiceHandle(hService), L"config");
    AppendU64Field(event, "information_class", dwInfoLevel);
    event += "}";
    if (EvaluateEvent(event, "service", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_ChangeServiceConfig2W(hService, dwInfoLevel, lpInfo);
}

BOOL WINAPI Detour_ChangeServiceConfig2A(SC_HANDLE hService, DWORD dwInfoLevel,
                                         LPVOID lpInfo) {
    if (t_in_hook > 0 || p_ChangeServiceConfig2A == nullptr) {
        return p_ChangeServiceConfig2A != nullptr
            ? p_ChangeServiceConfig2A(hService, dwInfoLevel, lpInfo) : FALSE;
    }
    HookGuard guard;
    std::string event = BuildServiceActionEvent("ChangeServiceConfig2A",
                                                LookupServiceHandle(hService), L"config");
    AppendU64Field(event, "information_class", dwInfoLevel);
    event += "}";
    if (EvaluateEvent(event, "service", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_ChangeServiceConfig2A(hService, dwInfoLevel, lpInfo);
}

BOOL WINAPI Detour_DeleteService(SC_HANDLE hService) {
    if (t_in_hook > 0 || p_DeleteService == nullptr) {
        return p_DeleteService != nullptr ? p_DeleteService(hService) : FALSE;
    }
    HookGuard guard;
    std::string event = BuildServiceActionEvent("DeleteService", LookupServiceHandle(hService),
                                                L"delete");
    event += "}";
    if (EvaluateEvent(event, "service", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_DeleteService(hService);
}

BOOL WINAPI Detour_ControlService(SC_HANDLE hService, DWORD dwControl,
                                  LPSERVICE_STATUS lpServiceStatus) {
    if (t_in_hook > 0 || p_ControlService == nullptr) {
        return p_ControlService != nullptr
            ? p_ControlService(hService, dwControl, lpServiceStatus) : FALSE;
    }
    HookGuard guard;
    std::string event = BuildServiceActionEvent("ControlService", LookupServiceHandle(hService),
                                                L"control");
    AppendU64Field(event, "service_control", dwControl);
    event += "}";
    if (EvaluateEvent(event, "service", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_ControlService(hService, dwControl, lpServiceStatus);
}

// ---------------------------------------------------------------- registry mutation detours
LSTATUS WINAPI Detour_RegCreateKeyExW(HKEY hKey, LPCWSTR lpSubKey, DWORD Reserved,
                                      LPWSTR lpClass, DWORD dwOptions, REGSAM samDesired,
                                      const LPSECURITY_ATTRIBUTES lpSecurityAttributes,
                                      PHKEY phkResult, LPDWORD lpdwDisposition) {
    if (t_in_hook > 0 || p_RegCreateKeyExW == nullptr) {
        return p_RegCreateKeyExW != nullptr
            ? p_RegCreateKeyExW(hKey, lpSubKey, Reserved, lpClass, dwOptions, samDesired,
                                lpSecurityAttributes, phkResult, lpdwDisposition)
            : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    const std::wstring subkey = lpSubKey != nullptr ? lpSubKey : L"";
    std::string event = BuildRegistryRawSetEvent(
        "RegCreateKeyExW", JoinRegistryPath(hKey, subkey), L"", REG_NONE, nullptr, 0);
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    return p_RegCreateKeyExW(hKey, lpSubKey, Reserved, lpClass, dwOptions, samDesired,
                             lpSecurityAttributes, phkResult, lpdwDisposition);
}

LSTATUS WINAPI Detour_RegCreateKeyExA(HKEY hKey, LPCSTR lpSubKey, DWORD Reserved,
                                      LPSTR lpClass, DWORD dwOptions, REGSAM samDesired,
                                      const LPSECURITY_ATTRIBUTES lpSecurityAttributes,
                                      PHKEY phkResult, LPDWORD lpdwDisposition) {
    if (t_in_hook > 0 || p_RegCreateKeyExA == nullptr) {
        return p_RegCreateKeyExA != nullptr
            ? p_RegCreateKeyExA(hKey, lpSubKey, Reserved, lpClass, dwOptions, samDesired,
                                lpSecurityAttributes, phkResult, lpdwDisposition)
            : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    const std::wstring subkey = lpSubKey != nullptr
        ? ToWide(std::string(lpSubKey), CP_ACP) : std::wstring();
    std::string event = BuildRegistryRawSetEvent(
        "RegCreateKeyExA", JoinRegistryPath(hKey, subkey), L"", REG_NONE, nullptr, 0);
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    return p_RegCreateKeyExA(hKey, lpSubKey, Reserved, lpClass, dwOptions, samDesired,
                             lpSecurityAttributes, phkResult, lpdwDisposition);
}

LSTATUS WINAPI Detour_RegSetKeyValueW(HKEY hKey, LPCWSTR lpSubKey, LPCWSTR lpValueName,
                                      DWORD dwType, LPCVOID lpData, DWORD cbData) {
    if (t_in_hook > 0 || p_RegSetKeyValueW == nullptr) {
        return p_RegSetKeyValueW != nullptr
            ? p_RegSetKeyValueW(hKey, lpSubKey, lpValueName, dwType, lpData, cbData)
            : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    const std::wstring subkey = lpSubKey != nullptr ? lpSubKey : L"";
    const std::wstring value_name = lpValueName != nullptr ? lpValueName : L"";
    std::string event = BuildRegistryRawSetEvent(
        "RegSetKeyValueW", JoinRegistryPath(hKey, subkey), value_name, dwType,
        static_cast<const BYTE*>(lpData), cbData);
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    return p_RegSetKeyValueW(hKey, lpSubKey, lpValueName, dwType, lpData, cbData);
}

LSTATUS WINAPI Detour_RegSetKeyValueA(HKEY hKey, LPCSTR lpSubKey, LPCSTR lpValueName,
                                      DWORD dwType, LPCVOID lpData, DWORD cbData) {
    if (t_in_hook > 0 || p_RegSetKeyValueA == nullptr) {
        return p_RegSetKeyValueA != nullptr
            ? p_RegSetKeyValueA(hKey, lpSubKey, lpValueName, dwType, lpData, cbData)
            : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    const std::wstring subkey = lpSubKey != nullptr
        ? ToWide(std::string(lpSubKey), CP_ACP) : std::wstring();
    const std::wstring value_name = lpValueName != nullptr
        ? ToWide(std::string(lpValueName), CP_ACP) : std::wstring();
    const BYTE* data = static_cast<const BYTE*>(lpData);
    DWORD size = cbData;
    std::vector<wchar_t> converted;
    if ((dwType == REG_SZ || dwType == REG_EXPAND_SZ || dwType == REG_MULTI_SZ)
        && lpData != nullptr && cbData > 0) {
        const std::wstring text = ToWide(
            std::string(reinterpret_cast<const char*>(lpData), cbData), CP_ACP);
        converted.assign(text.begin(), text.end());
        converted.push_back(L'\0');
        if (dwType == REG_MULTI_SZ) {
            converted.push_back(L'\0');
        }
        data = reinterpret_cast<const BYTE*>(converted.data());
        size = static_cast<DWORD>(converted.size() * sizeof(wchar_t));
    }
    std::string event = BuildRegistryRawSetEvent(
        "RegSetKeyValueA", JoinRegistryPath(hKey, subkey), value_name, dwType, data, size);
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    return p_RegSetKeyValueA(hKey, lpSubKey, lpValueName, dwType, lpData, cbData);
}

LSTATUS WINAPI Detour_RegRenameKey(HKEY hKey, LPCWSTR lpSubKey, LPCWSTR lpNewName) {
    if (t_in_hook > 0 || p_RegRenameKey == nullptr) {
        return p_RegRenameKey != nullptr
            ? p_RegRenameKey(hKey, lpSubKey, lpNewName) : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    const std::wstring subkey = lpSubKey != nullptr ? lpSubKey : L"";
    const std::wstring new_name = lpNewName != nullptr ? lpNewName : L"";
    std::string event = BuildRegistryRenameEvent(
        "RegRenameKey", JoinRegistryPath(hKey, subkey), new_name);
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    return p_RegRenameKey(hKey, lpSubKey, lpNewName);
}

LSTATUS WINAPI Detour_RegRestoreKeyW(HKEY hKey, LPCWSTR lpFile, DWORD dwFlags) {
    if (t_in_hook > 0 || p_RegRestoreKeyW == nullptr) {
        return p_RegRestoreKeyW != nullptr
            ? p_RegRestoreKeyW(hKey, lpFile, dwFlags) : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    std::string event = BuildEvent("RegRestoreKeyW");
    AppendWideField(event, "registry_path", QueryRegistryPath(hKey), 512);
    if (lpFile != nullptr) {
        std::wstring file_path = lpFile;
        std::string expanded;
        if (ExpandEnvironmentStringsW(lpFile, nullptr, 0) > 0) {
            std::vector<wchar_t> buffer(32768);
            DWORD len = ExpandEnvironmentStringsW(lpFile, buffer.data(),
                                                  static_cast<DWORD>(buffer.size()));
            if (len > 0 && len <= buffer.size()) {
                file_path.assign(buffer.data(), len > 0 ? len - 1 : 0);
            }
        }
        AppendWideField(event, "file_path", file_path, 1024);
    }
    event += "}";
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    return p_RegRestoreKeyW(hKey, lpFile, dwFlags);
}

LSTATUS WINAPI Detour_RegRestoreKeyA(HKEY hKey, LPCSTR lpFile, DWORD dwFlags) {
    if (t_in_hook > 0 || p_RegRestoreKeyA == nullptr) {
        return p_RegRestoreKeyA != nullptr
            ? p_RegRestoreKeyA(hKey, lpFile, dwFlags) : ERROR_ACCESS_DENIED;
    }
    HookGuard guard;
    std::string event = BuildEvent("RegRestoreKeyA");
    AppendWideField(event, "registry_path", QueryRegistryPath(hKey), 512);
    if (lpFile != nullptr) {
        AppendWideField(event, "file_path", ToWide(std::string(lpFile), CP_ACP), 1024);
    }
    event += "}";
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    return p_RegRestoreKeyA(hKey, lpFile, dwFlags);
}

NTSTATUS NTAPI Detour_NtCreateKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
                                  POBJECT_ATTRIBUTES ObjectAttributes, ULONG TitleIndex,
                                  PUNICODE_STRING Class, ULONG CreateOptions,
                                  PULONG Disposition) {
    if (t_in_hook > 0 || p_NtCreateKey == nullptr) {
        return p_NtCreateKey != nullptr
            ? p_NtCreateKey(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex, Class,
                            CreateOptions, Disposition)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    std::wstring raw_name;
    HANDLE root = nullptr;
    ReadObjectAttributesName(ObjectAttributes, &raw_name, &root);
    const std::wstring path = NormalizeRegistryUnicodePath(raw_name, root);
    std::string event = BuildRegistryRawSetEvent("NtCreateKey", path, L"", REG_NONE, nullptr, 0);
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtCreateKey(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex, Class,
                         CreateOptions, Disposition);
}

NTSTATUS NTAPI Detour_NtRenameKey(HANDLE KeyHandle, PUNICODE_STRING NewName) {
    if (t_in_hook > 0 || p_NtRenameKey == nullptr) {
        return p_NtRenameKey != nullptr ? p_NtRenameKey(KeyHandle, NewName)
                                        : kStatusAccessDenied;
    }
    HookGuard guard;
    std::wstring new_name;
    ReadNativeUnicodeString(NewName, &new_name);
    std::string event = BuildRegistryRenameEvent(
        "NtRenameKey", QueryRegistryPath(reinterpret_cast<HKEY>(KeyHandle)), new_name);
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtRenameKey(KeyHandle, NewName);
}

NTSTATUS NTAPI Detour_NtRestoreKey(HANDLE KeyHandle, HANDLE FileHandle, ULONG Flags) {
    if (t_in_hook > 0 || p_NtRestoreKey == nullptr) {
        return p_NtRestoreKey != nullptr ? p_NtRestoreKey(KeyHandle, FileHandle, Flags)
                                         : kStatusAccessDenied;
    }
    HookGuard guard;
    std::string event = BuildEvent("NtRestoreKey");
    AppendWideField(event, "registry_path",
                    QueryRegistryPath(reinterpret_cast<HKEY>(KeyHandle)), 512);
    AppendWideField(event, "file_path", QueryFilePathFromHandle(FileHandle), 1024);
    event += "}";
    if (EvaluateEvent(event, "registry_set", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtRestoreKey(KeyHandle, FileHandle, Flags);
}

// ---------------------------------------------------------------- file / disk / driver detours
BOOL WINAPI Detour_DeleteFileW(LPCWSTR lpFileName) {
    if (t_in_hook > 0 || p_DeleteFileW == nullptr) {
        return p_DeleteFileW != nullptr ? p_DeleteFileW(lpFileName) : FALSE;
    }
    HookGuard guard;
    if (lpFileName != nullptr) {
        std::string event = BuildFileDeleteEvent("DeleteFileW", std::wstring(lpFileName));
        event += "}";
        if (EvaluateEvent(event, "file_delete", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return p_DeleteFileW(lpFileName);
}

BOOL WINAPI Detour_DeleteFileA(LPCSTR lpFileName) {
    if (t_in_hook > 0 || p_DeleteFileA == nullptr) {
        return p_DeleteFileA != nullptr ? p_DeleteFileA(lpFileName) : FALSE;
    }
    HookGuard guard;
    if (lpFileName != nullptr) {
        std::string event = BuildFileDeleteEvent(
            "DeleteFileA", ToWide(std::string(lpFileName), CP_ACP));
        event += "}";
        if (EvaluateEvent(event, "file_delete", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return p_DeleteFileA(lpFileName);
}

BOOL WINAPI Detour_MoveFileExW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName,
                               DWORD dwFlags) {
    if (t_in_hook > 0 || p_MoveFileExW == nullptr) {
        return p_MoveFileExW != nullptr
            ? p_MoveFileExW(lpExistingFileName, lpNewFileName, dwFlags) : FALSE;
    }
    HookGuard guard;
    if (lpExistingFileName != nullptr) {
        if (lpNewFileName == nullptr) {
            std::string event = BuildFileDeleteEvent(
                "MoveFileExW", std::wstring(lpExistingFileName));
            event += "}";
            if (EvaluateEvent(event, "file_delete", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return FALSE;
            }
        } else {
            std::string event = BuildFileMoveEvent(
                "MoveFileExW", std::wstring(lpExistingFileName), std::wstring(lpNewFileName));
            event += "}";
            if (EvaluateEvent(event, "file_move", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return FALSE;
            }
        }
    }
    return p_MoveFileExW(lpExistingFileName, lpNewFileName, dwFlags);
}

BOOL WINAPI Detour_MoveFileExA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName, DWORD dwFlags) {
    if (t_in_hook > 0 || p_MoveFileExA == nullptr) {
        return p_MoveFileExA != nullptr
            ? p_MoveFileExA(lpExistingFileName, lpNewFileName, dwFlags) : FALSE;
    }
    HookGuard guard;
    if (lpExistingFileName != nullptr) {
        const std::wstring source = ToWide(std::string(lpExistingFileName), CP_ACP);
        if (lpNewFileName == nullptr) {
            std::string event = BuildFileDeleteEvent("MoveFileExA", source);
            event += "}";
            if (EvaluateEvent(event, "file_delete", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return FALSE;
            }
        } else {
            std::string event = BuildFileMoveEvent(
                "MoveFileExA", source, ToWide(std::string(lpNewFileName), CP_ACP));
            event += "}";
            if (EvaluateEvent(event, "file_move", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return FALSE;
            }
        }
    }
    return p_MoveFileExA(lpExistingFileName, lpNewFileName, dwFlags);
}

BOOL WINAPI Detour_CreateHardLinkW(LPCWSTR lpFileName, LPCWSTR lpExistingFileName,
                                   LPSECURITY_ATTRIBUTES lpSecurityAttributes) {
    if (t_in_hook > 0 || p_CreateHardLinkW == nullptr) {
        return p_CreateHardLinkW != nullptr
            ? p_CreateHardLinkW(lpFileName, lpExistingFileName, lpSecurityAttributes) : FALSE;
    }
    HookGuard guard;
    if (lpFileName != nullptr) {
        std::wstring link_path(lpFileName);
        if (IsModuleOrTrustedLinkPathWide(link_path)) {
            std::string event = BuildFileLinkEvent(
                "CreateHardLinkW", link_path,
                lpExistingFileName != nullptr ? std::wstring(lpExistingFileName) : std::wstring());
            event += "}";
            if (EvaluateEvent(event, "file_write", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return FALSE;
            }
        }
    }
    return p_CreateHardLinkW(lpFileName, lpExistingFileName, lpSecurityAttributes);
}

BOOL WINAPI Detour_CreateHardLinkA(LPCSTR lpFileName, LPCSTR lpExistingFileName,
                                   LPSECURITY_ATTRIBUTES lpSecurityAttributes) {
    if (t_in_hook > 0 || p_CreateHardLinkA == nullptr) {
        return p_CreateHardLinkA != nullptr
            ? p_CreateHardLinkA(lpFileName, lpExistingFileName, lpSecurityAttributes) : FALSE;
    }
    HookGuard guard;
    if (lpFileName != nullptr) {
        std::wstring link_path = ToWide(std::string(lpFileName), CP_ACP);
        if (IsModuleOrTrustedLinkPathWide(link_path)) {
            std::string event = BuildFileLinkEvent(
                "CreateHardLinkA", link_path,
                lpExistingFileName != nullptr
                    ? ToWide(std::string(lpExistingFileName), CP_ACP) : std::wstring());
            event += "}";
            if (EvaluateEvent(event, "file_write", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return FALSE;
            }
        }
    }
    return p_CreateHardLinkA(lpFileName, lpExistingFileName, lpSecurityAttributes);
}

BOOLEAN WINAPI Detour_CreateSymbolicLinkW(LPCWSTR lpSymlinkFileName, LPCWSTR lpTargetFileName,
                                          DWORD dwFlags) {
    if (t_in_hook > 0 || p_CreateSymbolicLinkW == nullptr) {
        return p_CreateSymbolicLinkW != nullptr
            ? p_CreateSymbolicLinkW(lpSymlinkFileName, lpTargetFileName, dwFlags) : 0;
    }
    HookGuard guard;
    if (lpSymlinkFileName != nullptr) {
        std::wstring link_path(lpSymlinkFileName);
        if (IsModuleOrTrustedLinkPathWide(link_path)) {
            std::string event = BuildFileLinkEvent(
                "CreateSymbolicLinkW", link_path,
                lpTargetFileName != nullptr ? std::wstring(lpTargetFileName) : std::wstring());
            event += "}";
            if (EvaluateEvent(event, "file_write", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return 0;
            }
        }
    }
    return p_CreateSymbolicLinkW(lpSymlinkFileName, lpTargetFileName, dwFlags);
}

BOOLEAN WINAPI Detour_CreateSymbolicLinkA(LPCSTR lpSymlinkFileName, LPCSTR lpTargetFileName,
                                          DWORD dwFlags) {
    if (t_in_hook > 0 || p_CreateSymbolicLinkA == nullptr) {
        return p_CreateSymbolicLinkA != nullptr
            ? p_CreateSymbolicLinkA(lpSymlinkFileName, lpTargetFileName, dwFlags) : 0;
    }
    HookGuard guard;
    if (lpSymlinkFileName != nullptr) {
        std::wstring link_path = ToWide(std::string(lpSymlinkFileName), CP_ACP);
        if (IsModuleOrTrustedLinkPathWide(link_path)) {
            std::string event = BuildFileLinkEvent(
                "CreateSymbolicLinkA", link_path,
                lpTargetFileName != nullptr
                    ? ToWide(std::string(lpTargetFileName), CP_ACP) : std::wstring());
            event += "}";
            if (EvaluateEvent(event, "file_write", false)) {
                SetLastError(ERROR_ACCESS_DENIED);
                return 0;
            }
        }
    }
    return p_CreateSymbolicLinkA(lpSymlinkFileName, lpTargetFileName, dwFlags);
}

BOOL WINAPI Detour_SetFileInformationByHandle(HANDLE hFile, int FileInformationClass,
                                              LPVOID lpFileInformation,
                                              DWORD dwBufferSize) {
    if (t_in_hook > 0 || p_SetFileInformationByHandle == nullptr) {
        return p_SetFileInformationByHandle != nullptr
            ? p_SetFileInformationByHandle(hFile, FileInformationClass, lpFileInformation,
                                           dwBufferSize)
            : FALSE;
    }
    HookGuard guard;
    std::string event;
    const char* operation = nullptr;
    if (BuildFileInfoEvent("SetFileInformationByHandle", hFile,
                           static_cast<DWORD>(FileInformationClass), lpFileInformation,
                           dwBufferSize, &event, &operation)) {
        event += "}";
        if (EvaluateEvent(event, operation, false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return p_SetFileInformationByHandle(hFile, FileInformationClass, lpFileInformation,
                                        dwBufferSize);
}

NTSTATUS NTAPI Detour_NtSetInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock,
                                           PVOID FileInformation, ULONG Length,
                                           ULONG FileInformationClass) {
    if (t_in_hook > 0 || p_NtSetInformationFile == nullptr) {
        return p_NtSetInformationFile != nullptr
            ? p_NtSetInformationFile(FileHandle, IoStatusBlock, FileInformation, Length,
                                     FileInformationClass)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    std::string event;
    const char* operation = nullptr;
    if (BuildFileInfoEvent("NtSetInformationFile", FileHandle, FileInformationClass,
                           FileInformation, Length, &event, &operation)) {
        event += "}";
        if (EvaluateEvent(event, operation, false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    return p_NtSetInformationFile(FileHandle, IoStatusBlock, FileInformation, Length,
                                  FileInformationClass);
}

BOOL WINAPI Detour_WriteFile(HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite,
                             LPDWORD lpNumberOfBytesWritten, LPOVERLAPPED lpOverlapped) {
    if (t_in_hook > 0 || p_WriteFile == nullptr) {
        return p_WriteFile != nullptr
            ? p_WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten,
                          lpOverlapped)
            : FALSE;
    }
    if (g_tracked_raw_active.load(std::memory_order_acquire) == 0
        || nNumberOfBytesToWrite == 0) {
        return p_WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten,
                           lpOverlapped);
    }
    HookGuard guard;
    std::wstring device_path;
    if (MatchTrackedRawDeviceWrite(hFile, &device_path)) {
        std::string event = BuildDeviceEvent(
            "WriteFile", "device_write", "device", device_path, 0);
        AppendU64Field(event, "size", nNumberOfBytesToWrite);
        event += "}";
        if (EvaluateEvent(event, "device_write", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return p_WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten,
                       lpOverlapped);
}

NTSTATUS NTAPI Detour_NtWriteFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine,
                                  PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
                                  PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset,
                                  PULONG Key) {
    if (t_in_hook > 0 || p_NtWriteFile == nullptr) {
        return p_NtWriteFile != nullptr
            ? p_NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
                            Length, ByteOffset, Key)
            : kStatusAccessDenied;
    }
    if (g_tracked_raw_active.load(std::memory_order_acquire) == 0 || Length == 0) {
        return p_NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
                             Length, ByteOffset, Key);
    }
    HookGuard guard;
    std::wstring device_path;
    if (MatchTrackedRawDeviceWrite(FileHandle, &device_path)) {
        std::string event = BuildDeviceEvent(
            "NtWriteFile", "device_write", "device", device_path, 0);
        AppendU64Field(event, "size", Length);
        event += "}";
        if (EvaluateEvent(event, "device_write", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    return p_NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
                         Length, ByteOffset, Key);
}

NTSTATUS NTAPI Detour_NtWriteFileGather(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine,
                                        PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
                                        PVOID SegmentArray, ULONG Length,
                                        PLARGE_INTEGER ByteOffset, PULONG Key) {
    if (t_in_hook > 0 || p_NtWriteFileGather == nullptr) {
        return p_NtWriteFileGather != nullptr
            ? p_NtWriteFileGather(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                                  SegmentArray, Length, ByteOffset, Key)
            : kStatusAccessDenied;
    }
    if (g_tracked_raw_active.load(std::memory_order_acquire) == 0 || Length == 0) {
        return p_NtWriteFileGather(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                                   SegmentArray, Length, ByteOffset, Key);
    }
    HookGuard guard;
    std::wstring device_path;
    if (MatchTrackedRawDeviceWrite(FileHandle, &device_path)) {
        std::string event = BuildDeviceEvent(
            "NtWriteFileGather", "device_write", "device", device_path, 0);
        AppendU64Field(event, "size", Length);
        event += "}";
        if (EvaluateEvent(event, "device_write", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    return p_NtWriteFileGather(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                               SegmentArray, Length, ByteOffset, Key);
}

BOOL WINAPI Detour_DeviceIoControl(HANDLE hDevice, DWORD dwIoControlCode, LPVOID lpInBuffer,
                                   DWORD nInBufferSize, LPVOID lpOutBuffer, DWORD nOutBufferSize,
                                   LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped) {
    if (t_in_hook > 0 || p_DeviceIoControl == nullptr) {
        return p_DeviceIoControl != nullptr
            ? p_DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize,
                                lpOutBuffer, nOutBufferSize, lpBytesReturned, lpOverlapped)
            : FALSE;
    }
    HookGuard guard;
    if (IsDestructiveDiskIoctl(dwIoControlCode)) {
        std::string event = BuildDeviceControlEvent("DeviceIoControl", hDevice,
                                                    dwIoControlCode);
        event += "}";
        if (EvaluateEvent(event, "device_control", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return p_DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize, lpOutBuffer,
                             nOutBufferSize, lpBytesReturned, lpOverlapped);
}

NTSTATUS NTAPI Detour_NtDeviceIoControlFile(HANDLE FileHandle, HANDLE Event,
                                            PVOID ApcRoutine, PVOID ApcContext,
                                            PIO_STATUS_BLOCK IoStatusBlock,
                                            ULONG IoControlCode, PVOID InputBuffer,
                                            ULONG InputBufferLength, PVOID OutputBuffer,
                                            ULONG OutputBufferLength) {
    if (t_in_hook > 0 || p_NtDeviceIoControlFile == nullptr) {
        return p_NtDeviceIoControlFile != nullptr
            ? p_NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                                      IoControlCode, InputBuffer, InputBufferLength, OutputBuffer,
                                      OutputBufferLength)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    if (IsDestructiveDiskIoctl(IoControlCode)) {
        std::string event = BuildDeviceControlEvent("NtDeviceIoControlFile", FileHandle,
                                                    IoControlCode);
        event += "}";
        if (EvaluateEvent(event, "device_control", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    return p_NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                                   IoControlCode, InputBuffer, InputBufferLength, OutputBuffer,
                                   OutputBufferLength);
}

NTSTATUS NTAPI Detour_NtFsControlFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine,
                                      PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
                                      ULONG FsControlCode, PVOID InputBuffer,
                                      ULONG InputBufferLength, PVOID OutputBuffer,
                                      ULONG OutputBufferLength) {
    if (t_in_hook > 0 || p_NtFsControlFile == nullptr) {
        return p_NtFsControlFile != nullptr
            ? p_NtFsControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                                FsControlCode, InputBuffer, InputBufferLength, OutputBuffer,
                                OutputBufferLength)
            : kStatusAccessDenied;
    }
    if (!IsDestructiveDiskIoctl(FsControlCode)) {
        return p_NtFsControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                                 FsControlCode, InputBuffer, InputBufferLength, OutputBuffer,
                                 OutputBufferLength);
    }
    HookGuard guard;
    std::string event = BuildDeviceControlEvent("NtFsControlFile", FileHandle, FsControlCode);
    event += "}";
    if (EvaluateEvent(event, "device_control", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtFsControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                             FsControlCode, InputBuffer, InputBufferLength, OutputBuffer,
                             OutputBufferLength);
}

NTSTATUS NTAPI Detour_NtUnloadDriver(PUNICODE_STRING DriverServiceName) {
    if (t_in_hook > 0 || p_NtUnloadDriver == nullptr) {
        return p_NtUnloadDriver != nullptr ? p_NtUnloadDriver(DriverServiceName)
                                           : kStatusAccessDenied;
    }
    HookGuard guard;
    std::wstring raw;
    ReadNativeUnicodeString(DriverServiceName, &raw);
    const std::wstring service = ExtractServiceLeaf(raw);
    std::wstring image_path;
    if (!service.empty() && service.find_first_of(L"\\/") == std::wstring::npos) {
        image_path = QueryServiceImagePath(service);
    }
    std::string event = BuildEvent("NtUnloadDriver");
    if (!service.empty()) {
        AppendWideField(event, "driver_service", service, 256);
    }
    if (!image_path.empty()) {
        AppendWideField(event, "driver_path", image_path, 1024);
    }
    event += "}";
    if (EvaluateEvent(event, "driver_unload", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtUnloadDriver(DriverServiceName);
}

// ---------------------------------------------------------------- network / module / credential detours
HRESULT WINAPI Detour_URLDownloadToFileW(void* pCaller, LPCWSTR szURL, LPCWSTR szFileName,
                                         DWORD dwReserved, void* lpfnCB) {
    if (t_in_hook > 0 || p_UrlDownloadToFileW == nullptr) {
        return p_UrlDownloadToFileW != nullptr
            ? p_UrlDownloadToFileW(pCaller, szURL, szFileName, dwReserved, lpfnCB)
            : static_cast<HRESULT>(0x80070005L);
    }
    HookGuard guard;
    std::string event = BuildEvent("URLDownloadToFileW");
    event += ",\"operation\":\"network_download\"";
    if (szURL != nullptr) {
        AppendWideField(event, "url", std::wstring(szURL), 2048);
    }
    if (szFileName != nullptr) {
        AppendWideField(event, "file_path", std::wstring(szFileName), 1024);
    }
    event += "}";
    if (EvaluateEvent(event, "network_download", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return static_cast<HRESULT>(0x80070005L);
    }
    return p_UrlDownloadToFileW(pCaller, szURL, szFileName, dwReserved, lpfnCB);
}

HRESULT WINAPI Detour_URLDownloadToFileA(void* pCaller, LPCSTR szURL, LPCSTR szFileName,
                                         DWORD dwReserved, void* lpfnCB) {
    if (t_in_hook > 0 || p_UrlDownloadToFileA == nullptr) {
        return p_UrlDownloadToFileA != nullptr
            ? p_UrlDownloadToFileA(pCaller, szURL, szFileName, dwReserved, lpfnCB)
            : static_cast<HRESULT>(0x80070005L);
    }
    HookGuard guard;
    std::string event = BuildEvent("URLDownloadToFileA");
    event += ",\"operation\":\"network_download\"";
    if (szURL != nullptr) {
        AppendWideField(event, "url", ToWide(std::string(szURL), CP_ACP), 2048);
    }
    if (szFileName != nullptr) {
        AppendWideField(event, "file_path", ToWide(std::string(szFileName), CP_ACP), 1024);
    }
    event += "}";
    if (EvaluateEvent(event, "network_download", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return static_cast<HRESULT>(0x80070005L);
    }
    return p_UrlDownloadToFileA(pCaller, szURL, szFileName, dwReserved, lpfnCB);
}

HINTERNET WINAPI Detour_InternetOpenUrlW(HINTERNET hInternet, LPCWSTR lpszUrl,
                                         LPCWSTR lpszHeaders, DWORD dwHeadersLength,
                                         DWORD dwFlags, DWORD_PTR dwContext) {
    if (t_in_hook > 0 || p_InternetOpenUrlW == nullptr) {
        return p_InternetOpenUrlW != nullptr
            ? p_InternetOpenUrlW(hInternet, lpszUrl, lpszHeaders, dwHeadersLength, dwFlags,
                                 dwContext)
            : nullptr;
    }
    HookGuard guard;
    std::string event = BuildEvent("InternetOpenUrlW");
    event += ",\"operation\":\"network_download\"";
    if (lpszUrl != nullptr) {
        AppendWideField(event, "url", std::wstring(lpszUrl), 2048);
    }
    event += "}";
    if (EvaluateEvent(event, "network_download", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return p_InternetOpenUrlW(hInternet, lpszUrl, lpszHeaders, dwHeadersLength, dwFlags,
                              dwContext);
}

HINTERNET WINAPI Detour_InternetOpenUrlA(HINTERNET hInternet, LPCSTR lpszUrl,
                                         LPCSTR lpszHeaders, DWORD dwHeadersLength,
                                         DWORD dwFlags, DWORD_PTR dwContext) {
    if (t_in_hook > 0 || p_InternetOpenUrlA == nullptr) {
        return p_InternetOpenUrlA != nullptr
            ? p_InternetOpenUrlA(hInternet, lpszUrl, lpszHeaders, dwHeadersLength, dwFlags,
                                 dwContext)
            : nullptr;
    }
    HookGuard guard;
    std::string event = BuildEvent("InternetOpenUrlA");
    event += ",\"operation\":\"network_download\"";
    if (lpszUrl != nullptr) {
        AppendWideField(event, "url", ToWide(std::string(lpszUrl), CP_ACP), 2048);
    }
    event += "}";
    if (EvaluateEvent(event, "network_download", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return p_InternetOpenUrlA(hInternet, lpszUrl, lpszHeaders, dwHeadersLength, dwFlags,
                              dwContext);
}

HINTERNET WINAPI Detour_WinHttpConnect(HINTERNET hSession, LPCWSTR pswzServerName,
                                       INTERNET_PORT nServerPort, DWORD dwReserved) {
    if (t_in_hook > 0 || p_WinHttpConnect == nullptr) {
        return p_WinHttpConnect != nullptr
            ? p_WinHttpConnect(hSession, pswzServerName, nServerPort, dwReserved) : nullptr;
    }
    HookGuard guard;
    std::string event = BuildEvent("WinHttpConnect");
    event += ",\"operation\":\"network_connect\"";
    if (pswzServerName != nullptr) {
        AppendWideField(event, "network_host", std::wstring(pswzServerName), 512);
    }
    AppendU64Field(event, "network_port", nServerPort);
    event += "}";
    if (EvaluateEvent(event, "network_connect", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return p_WinHttpConnect(hSession, pswzServerName, nServerPort, dwReserved);
}

NTSTATUS NTAPI Detour_LdrLoadDll(PWSTR PathToFile, PULONG Flags,
                                 PUNICODE_STRING ModuleFileName, PVOID* ModuleHandle) {
    if (t_in_hook > 0 || p_LdrLoadDll == nullptr) {
        return p_LdrLoadDll != nullptr
            ? p_LdrLoadDll(PathToFile, Flags, ModuleFileName, ModuleHandle)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    std::wstring module_path;
    ReadNativeUnicodeString(ModuleFileName, &module_path);
    const std::wstring report_path = ResolveModuleLoadReportPath(module_path);
    if (!report_path.empty()) {
        std::string event = BuildEvent("LdrLoadDll");
        event += ",\"operation\":\"module_load\"";
        AppendWideField(event, "module", report_path, 1024);
        event += "}";
        if (EvaluateEvent(event, "module_load", false)) {
            SetLastError(ERROR_ACCESS_DENIED);
            return kStatusAccessDenied;
        }
    }
    return p_LdrLoadDll(PathToFile, Flags, ModuleFileName, ModuleHandle);
}

BOOL WINAPI Detour_SetDllDirectoryW(LPCWSTR lpPathName) {
    if (t_in_hook > 0 || p_SetDllDirectoryW == nullptr) {
        return p_SetDllDirectoryW != nullptr ? p_SetDllDirectoryW(lpPathName) : FALSE;
    }
    HookGuard guard;
    if (lpPathName != nullptr) {
        wchar_t buffer[1025]{};
        const size_t length = CopyWideStringSafe(lpPathName, buffer, 1025);
        if (length > 0) {
            std::wstring path(buffer, length);
            if (IsSuspiciousDllSearchPathWide(path)) {
                std::string event = BuildEvent("SetDllDirectoryW");
                event += ",\"operation\":\"module_load\"";
                AppendWideField(event, "module", path, 1024);
                event += "}";
                if (EvaluateEvent(event, "module_load", false)) {
                    SetLastError(ERROR_ACCESS_DENIED);
                    return FALSE;
                }
            }
        }
    }
    return p_SetDllDirectoryW(lpPathName);
}

BOOL WINAPI Detour_SetDllDirectoryA(LPCSTR lpPathName) {
    if (t_in_hook > 0 || p_SetDllDirectoryA == nullptr) {
        return p_SetDllDirectoryA != nullptr ? p_SetDllDirectoryA(lpPathName) : FALSE;
    }
    HookGuard guard;
    if (lpPathName != nullptr) {
        char buffer[1025]{};
        const size_t length = CopyNarrowStringSafe(lpPathName, buffer, 1025);
        if (length > 0) {
            std::wstring path = ToWide(std::string(buffer, length), CP_ACP);
            if (IsSuspiciousDllSearchPathWide(path)) {
                std::string event = BuildEvent("SetDllDirectoryA");
                event += ",\"operation\":\"module_load\"";
                AppendWideField(event, "module", path, 1024);
                event += "}";
                if (EvaluateEvent(event, "module_load", false)) {
                    SetLastError(ERROR_ACCESS_DENIED);
                    return FALSE;
                }
            }
        }
    }
    return p_SetDllDirectoryA(lpPathName);
}

BOOL WINAPI Detour_SetDefaultDllDirectories(DWORD DirectoryFlags) {
    if (t_in_hook > 0 || p_SetDefaultDllDirectories == nullptr) {
        return p_SetDefaultDllDirectories != nullptr
            ? p_SetDefaultDllDirectories(DirectoryFlags) : FALSE;
    }
    HookGuard guard;
    std::string event = BuildEvent("SetDefaultDllDirectories");
    event += ",\"operation\":\"module_load\"";
    AppendU64Field(event, "desired_access", DirectoryFlags);
    event += "}";
    if (EvaluateEvent(event, "module_load", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_SetDefaultDllDirectories(DirectoryFlags);
}

DLL_DIRECTORY_COOKIE WINAPI Detour_AddDllDirectory(PCWSTR PathName) {
    if (t_in_hook > 0 || p_AddDllDirectory == nullptr) {
        return p_AddDllDirectory != nullptr ? p_AddDllDirectory(PathName) : nullptr;
    }
    HookGuard guard;
    if (PathName != nullptr) {
        wchar_t buffer[1025]{};
        const size_t length = CopyWideStringSafe(PathName, buffer, 1025);
        if (length > 0) {
            std::wstring path(buffer, length);
            if (IsSuspiciousDllSearchPathWide(path)) {
                std::string event = BuildEvent("AddDllDirectory");
                event += ",\"operation\":\"module_load\"";
                AppendWideField(event, "module", path, 1024);
                event += "}";
                if (EvaluateEvent(event, "module_load", false)) {
                    SetLastError(ERROR_ACCESS_DENIED);
                    return nullptr;
                }
            }
        }
    }
    return p_AddDllDirectory(PathName);
}

BOOL WINAPI Detour_CryptUnprotectData(DATA_BLOB* pDataIn, LPWSTR* ppszDataDescr,
                                      DATA_BLOB* pOptionalEntropy, PVOID pvReserved,
                                      CRYPTPROTECT_PROMPTSTRUCT* pPromptStruct,
                                      DWORD dwFlags, DATA_BLOB* pDataOut) {
    if (t_in_hook > 0 || p_CryptUnprotectData == nullptr) {
        return p_CryptUnprotectData != nullptr
            ? p_CryptUnprotectData(pDataIn, ppszDataDescr, pOptionalEntropy, pvReserved,
                                   pPromptStruct, dwFlags, pDataOut)
            : FALSE;
    }
    HookGuard guard;
    std::string event = BuildEvent("CryptUnprotectData");
    event += ",\"operation\":\"dpapi_decrypt\"";
    AppendU64Field(event, "size", pDataIn != nullptr ? pDataIn->cbData : 0);
    event += "}";
    if (EvaluateEvent(event, "dpapi_decrypt", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return p_CryptUnprotectData(pDataIn, ppszDataDescr, pOptionalEntropy, pvReserved,
                                pPromptStruct, dwFlags, pDataOut);
}

bool DebugEnabled() {
    static int cached = -1;
    if (cached < 0) {
        cached = GetEnvironmentVariableW(L"DREAMAV_API_HOOK_DEBUG", nullptr, 0) > 0 ? 1 : 0;
    }
    return cached != 0;
}

bool InstallOne(const char* name, const wchar_t* module_name, const char* procedure,
                void* detour, void** original_slot) {
    HookGuard guard;
    if (g_entry_count >= kMaxHooks) {
        ++g_hooks_failed;
        return false;
    }
    HMODULE module = GetModuleHandleW(module_name);
    if (module == nullptr) {
        module = LoadLibraryW(module_name);
    }
    if (module == nullptr) {
        if (DebugEnabled()) {
            std::fwprintf(stderr, L"[hook] %hs: module load failed\n", name);
            std::fflush(stderr);
        }
        ++g_hooks_failed;
        return false;
    }
    FARPROC proc = GetProcAddress(module, procedure);
    if (proc == nullptr) {
        if (DebugEnabled()) {
            std::fwprintf(stderr, L"[hook] %hs: GetProcAddress failed\n", name);
            std::fflush(stderr);
        }
        ++g_hooks_failed;
        return false;
    }
    HookEntry& entry = g_entries[g_entry_count];
    entry = HookEntry{};
    entry.name = name;
    entry.target = reinterpret_cast<void*>(proc);
    entry.detour = detour;
    if (g_preparing_hooks) {
        g_pending_slots[g_entry_count] = original_slot;
        ++g_entry_count;
        if (DebugEnabled()) {
            std::fwprintf(stderr, L"[hook] prepared %hs\n", name);
            std::fflush(stderr);
        }
        return true;
    }
    if (!HookInstall(entry, original_slot)) {
        if (DebugEnabled()) {
            std::fwprintf(stderr, L"[hook] %hs: HookInstall failed\n", name);
            std::fflush(stderr);
        }
        ++g_hooks_failed;
        return false;
    }
    if (DebugEnabled()) {
        std::fwprintf(stderr, L"[hook] %hs: installed\n", name);
        std::fflush(stderr);
    }
    ++g_entry_count;
    ++g_hooks_installed;
    if (original_slot != nullptr) {
        *original_slot = entry.trampoline;
    }
    return true;
}

bool InstallOptional(const char* name, const wchar_t* module_name, const char* procedure,
                     void* detour, void** original_slot) {
    if (GetModuleHandleW(module_name) == nullptr) {
        if (DebugEnabled()) {
            std::fwprintf(stderr, L"[hook] %hs: optional module not loaded, skipped\n", name);
            std::fflush(stderr);
        }
        return false;
    }
    return InstallOne(name, module_name, procedure, detour, original_slot);
}

void InstallAllHooks() {
    g_entry_count = 0;
    g_hooks_installed = 0;
    g_hooks_failed = 0;
    ClearTokenProvenance();
    ClearServiceHandles();
    // Phase 1: resolve every module and export while the process is fully
    // running (loader lock / heap are safe). Phase 2 freezes other threads once
    // and performs only minimal trampoline allocation and patch copies.
    g_preparing_hooks = true;
    InstallOne("VirtualAllocEx", L"kernel32.dll", "VirtualAllocEx",
               reinterpret_cast<void*>(&Detour_VirtualAllocEx),
               reinterpret_cast<void**>(&p_VirtualAllocEx));
    InstallOne("VirtualProtectEx", L"kernel32.dll", "VirtualProtectEx",
               reinterpret_cast<void*>(&Detour_VirtualProtectEx),
               reinterpret_cast<void**>(&p_VirtualProtectEx));
    InstallOne("WriteProcessMemory", L"kernel32.dll", "WriteProcessMemory",
               reinterpret_cast<void*>(&Detour_WriteProcessMemory),
               reinterpret_cast<void**>(&p_WriteProcessMemory));
    InstallOne("ReadProcessMemory", L"kernel32.dll", "ReadProcessMemory",
               reinterpret_cast<void*>(&Detour_ReadProcessMemory),
               reinterpret_cast<void**>(&p_ReadProcessMemory));
    InstallOne("CreateRemoteThread", L"kernel32.dll", "CreateRemoteThread",
               reinterpret_cast<void*>(&Detour_CreateRemoteThread),
               reinterpret_cast<void**>(&p_CreateRemoteThread));
    InstallOne("CreateRemoteThreadEx", L"kernel32.dll", "CreateRemoteThreadEx",
               reinterpret_cast<void*>(&Detour_CreateRemoteThreadEx),
               reinterpret_cast<void**>(&p_CreateRemoteThreadEx));
    InstallOne("OpenProcess", L"kernel32.dll", "OpenProcess",
               reinterpret_cast<void*>(&Detour_OpenProcess),
               reinterpret_cast<void**>(&p_OpenProcess));
    InstallOne("QueueUserAPC", L"kernel32.dll", "QueueUserAPC",
               reinterpret_cast<void*>(&Detour_QueueUserAPC),
               reinterpret_cast<void**>(&p_QueueUserAPC));
    InstallOptional("QueueUserAPC2", L"kernel32.dll", "QueueUserAPC2",
                    reinterpret_cast<void*>(&Detour_QueueUserAPC2),
                    reinterpret_cast<void**>(&p_QueueUserAPC2));
    InstallOne("SuspendThread", L"kernel32.dll", "SuspendThread",
               reinterpret_cast<void*>(&Detour_SuspendThread),
               reinterpret_cast<void**>(&p_SuspendThread));
    InstallOne("ResumeThread", L"kernel32.dll", "ResumeThread",
               reinterpret_cast<void*>(&Detour_ResumeThread),
               reinterpret_cast<void**>(&p_ResumeThread));
    InstallOne("SetThreadContext", L"kernel32.dll", "SetThreadContext",
               reinterpret_cast<void*>(&Detour_SetThreadContext),
               reinterpret_cast<void**>(&p_SetThreadContext));
    InstallOptional("Wow64SuspendThread", L"kernel32.dll", "Wow64SuspendThread",
                    reinterpret_cast<void*>(&Detour_Wow64SuspendThread),
                    reinterpret_cast<void**>(&p_Wow64SuspendThread));
    InstallOptional("Wow64SetThreadContext", L"kernel32.dll", "Wow64SetThreadContext",
                    reinterpret_cast<void*>(&Detour_Wow64SetThreadContext),
                    reinterpret_cast<void**>(&p_Wow64SetThreadContext));
    InstallOne("SetWindowsHookExW", L"user32.dll", "SetWindowsHookExW",
               reinterpret_cast<void*>(&Detour_SetWindowsHookExW),
               reinterpret_cast<void**>(&p_SetWindowsHookExW));
    InstallOne("SetWindowsHookExA", L"user32.dll", "SetWindowsHookExA",
               reinterpret_cast<void*>(&Detour_SetWindowsHookExA),
               reinterpret_cast<void**>(&p_SetWindowsHookExA));
    InstallOne("GetClipboardData", L"user32.dll", "GetClipboardData",
               reinterpret_cast<void*>(&Detour_GetClipboardData),
               reinterpret_cast<void**>(&p_GetClipboardData));
    InstallOne("CreateProcessW", L"kernel32.dll", "CreateProcessW",
               reinterpret_cast<void*>(&Detour_CreateProcessW),
               reinterpret_cast<void**>(&p_CreateProcessW));
    InstallOne("CreateProcessA", L"kernel32.dll", "CreateProcessA",
               reinterpret_cast<void*>(&Detour_CreateProcessA),
               reinterpret_cast<void**>(&p_CreateProcessA));
    InstallOne("WinExec", L"kernel32.dll", "WinExec",
               reinterpret_cast<void*>(&Detour_WinExec),
               reinterpret_cast<void**>(&p_WinExec));
    InstallOne("TerminateProcess", L"kernel32.dll", "TerminateProcess",
               reinterpret_cast<void*>(&Detour_TerminateProcess),
               reinterpret_cast<void**>(&p_TerminateProcess));
    InstallOne("OpenProcessToken", L"advapi32.dll", "OpenProcessToken",
               reinterpret_cast<void*>(&Detour_OpenProcessToken),
               reinterpret_cast<void**>(&p_OpenProcessToken));
    InstallOne("RegSetValueExW", L"advapi32.dll", "RegSetValueExW",
               reinterpret_cast<void*>(&Detour_RegSetValueExW),
               reinterpret_cast<void**>(&p_RegSetValueExW));
    InstallOne("RegSetValueExA", L"advapi32.dll", "RegSetValueExA",
               reinterpret_cast<void*>(&Detour_RegSetValueExA),
               reinterpret_cast<void**>(&p_RegSetValueExA));
    InstallOne("RegDeleteValueW", L"advapi32.dll", "RegDeleteValueW",
               reinterpret_cast<void*>(&Detour_RegDeleteValueW),
               reinterpret_cast<void**>(&p_RegDeleteValueW));
    InstallOne("RegDeleteValueA", L"advapi32.dll", "RegDeleteValueA",
               reinterpret_cast<void*>(&Detour_RegDeleteValueA),
               reinterpret_cast<void**>(&p_RegDeleteValueA));
    InstallOne("RegDeleteKeyW", L"advapi32.dll", "RegDeleteKeyW",
               reinterpret_cast<void*>(&Detour_RegDeleteKeyW),
               reinterpret_cast<void**>(&p_RegDeleteKeyW));
    InstallOne("RegDeleteKeyA", L"advapi32.dll", "RegDeleteKeyA",
               reinterpret_cast<void*>(&Detour_RegDeleteKeyA),
               reinterpret_cast<void**>(&p_RegDeleteKeyA));
    InstallOne("RegDeleteKeyExW", L"advapi32.dll", "RegDeleteKeyExW",
               reinterpret_cast<void*>(&Detour_RegDeleteKeyExW),
               reinterpret_cast<void**>(&p_RegDeleteKeyExW));
    InstallOne("RegDeleteKeyExA", L"advapi32.dll", "RegDeleteKeyExA",
               reinterpret_cast<void*>(&Detour_RegDeleteKeyExA),
               reinterpret_cast<void**>(&p_RegDeleteKeyExA));
    InstallOne("CreateServiceW", L"advapi32.dll", "CreateServiceW",
               reinterpret_cast<void*>(&Detour_CreateServiceW),
               reinterpret_cast<void**>(&p_CreateServiceW));
    InstallOne("CreateServiceA", L"advapi32.dll", "CreateServiceA",
               reinterpret_cast<void*>(&Detour_CreateServiceA),
               reinterpret_cast<void**>(&p_CreateServiceA));
    InstallOne("CreateProcessWithTokenW", L"advapi32.dll", "CreateProcessWithTokenW",
               reinterpret_cast<void*>(&Detour_CreateProcessWithTokenW),
               reinterpret_cast<void**>(&p_CreateProcessWithTokenW));
    InstallOne("DuplicateTokenEx", L"advapi32.dll", "DuplicateTokenEx",
               reinterpret_cast<void*>(&Detour_DuplicateTokenEx),
               reinterpret_cast<void**>(&p_DuplicateTokenEx));
    InstallOne("DuplicateToken", L"advapi32.dll", "DuplicateToken",
               reinterpret_cast<void*>(&Detour_DuplicateToken),
               reinterpret_cast<void**>(&p_DuplicateToken));
    InstallOne("ImpersonateLoggedOnUser", L"advapi32.dll", "ImpersonateLoggedOnUser",
               reinterpret_cast<void*>(&Detour_ImpersonateLoggedOnUser),
               reinterpret_cast<void**>(&p_ImpersonateLoggedOnUser));
    InstallOne("SetThreadToken", L"advapi32.dll", "SetThreadToken",
               reinterpret_cast<void*>(&Detour_SetThreadToken),
               reinterpret_cast<void**>(&p_SetThreadToken));
    InstallOne("AdjustTokenPrivileges", L"advapi32.dll", "AdjustTokenPrivileges",
               reinterpret_cast<void*>(&Detour_AdjustTokenPrivileges),
               reinterpret_cast<void**>(&p_AdjustTokenPrivileges));
    InstallOne("SetTokenInformation", L"advapi32.dll", "SetTokenInformation",
               reinterpret_cast<void*>(&Detour_SetTokenInformation),
               reinterpret_cast<void**>(&p_SetTokenInformation));
    InstallOne("CreateFileW", L"kernel32.dll", "CreateFileW",
               reinterpret_cast<void*>(&Detour_CreateFileW),
               reinterpret_cast<void**>(&p_CreateFileW));
    InstallOne("CreateFileA", L"kernel32.dll", "CreateFileA",
               reinterpret_cast<void*>(&Detour_CreateFileA),
               reinterpret_cast<void**>(&p_CreateFileA));
    InstallOne("CreateNamedPipeW", L"kernel32.dll", "CreateNamedPipeW",
               reinterpret_cast<void*>(&Detour_CreateNamedPipeW),
               reinterpret_cast<void**>(&p_CreateNamedPipeW));
    InstallOne("CreateNamedPipeA", L"kernel32.dll", "CreateNamedPipeA",
               reinterpret_cast<void*>(&Detour_CreateNamedPipeA),
               reinterpret_cast<void**>(&p_CreateNamedPipeA));
    InstallOne("NtAllocateVirtualMemory", L"ntdll.dll", "NtAllocateVirtualMemory",
               reinterpret_cast<void*>(&Detour_NtAllocateVirtualMemory),
               reinterpret_cast<void**>(&p_NtAllocateVirtualMemory));
    InstallOptional("NtAllocateVirtualMemoryEx", L"ntdll.dll", "NtAllocateVirtualMemoryEx",
                    reinterpret_cast<void*>(&Detour_NtAllocateVirtualMemoryEx),
                    reinterpret_cast<void**>(&p_NtAllocateVirtualMemoryEx));
    InstallOne("NtProtectVirtualMemory", L"ntdll.dll", "NtProtectVirtualMemory",
               reinterpret_cast<void*>(&Detour_NtProtectVirtualMemory),
               reinterpret_cast<void**>(&p_NtProtectVirtualMemory));
    InstallOne("NtWriteVirtualMemory", L"ntdll.dll", "NtWriteVirtualMemory",
               reinterpret_cast<void*>(&Detour_NtWriteVirtualMemory),
               reinterpret_cast<void**>(&p_NtWriteVirtualMemory));
    InstallOne("NtReadVirtualMemory", L"ntdll.dll", "NtReadVirtualMemory",
               reinterpret_cast<void*>(&Detour_NtReadVirtualMemory),
               reinterpret_cast<void**>(&p_NtReadVirtualMemory));
    InstallOne("NtOpenProcess", L"ntdll.dll", "NtOpenProcess",
               reinterpret_cast<void*>(&Detour_NtOpenProcess),
               reinterpret_cast<void**>(&p_NtOpenProcess));
    InstallOne("NtCreateThreadEx", L"ntdll.dll", "NtCreateThreadEx",
               reinterpret_cast<void*>(&Detour_NtCreateThreadEx),
               reinterpret_cast<void**>(&p_NtCreateThreadEx));
    InstallOptional("NtCreateThread", L"ntdll.dll", "NtCreateThread",
                    reinterpret_cast<void*>(&Detour_NtCreateThread),
                    reinterpret_cast<void**>(&p_NtCreateThread));
    InstallOne("NtQueueApcThread", L"ntdll.dll", "NtQueueApcThread",
               reinterpret_cast<void*>(&Detour_NtQueueApcThread),
               reinterpret_cast<void**>(&p_NtQueueApcThread));
    InstallOptional("NtQueueApcThreadEx", L"ntdll.dll", "NtQueueApcThreadEx",
                    reinterpret_cast<void*>(&Detour_NtQueueApcThreadEx),
                    reinterpret_cast<void**>(&p_NtQueueApcThreadEx));
    InstallOptional("NtQueueApcThreadEx2", L"ntdll.dll", "NtQueueApcThreadEx2",
                    reinterpret_cast<void*>(&Detour_NtQueueApcThreadEx2),
                    reinterpret_cast<void**>(&p_NtQueueApcThreadEx2));
    InstallOne("NtSetContextThread", L"ntdll.dll", "NtSetContextThread",
               reinterpret_cast<void*>(&Detour_NtSetContextThread),
               reinterpret_cast<void**>(&p_NtSetContextThread));
    InstallOne("NtSuspendThread", L"ntdll.dll", "NtSuspendThread",
               reinterpret_cast<void*>(&Detour_NtSuspendThread),
               reinterpret_cast<void**>(&p_NtSuspendThread));
    InstallOne("NtResumeThread", L"ntdll.dll", "NtResumeThread",
               reinterpret_cast<void*>(&Detour_NtResumeThread),
               reinterpret_cast<void**>(&p_NtResumeThread));
    InstallOptional("NtAlertResumeThread", L"ntdll.dll", "NtAlertResumeThread",
                    reinterpret_cast<void*>(&Detour_NtAlertResumeThread),
                    reinterpret_cast<void**>(&p_NtAlertResumeThread));
    InstallOptional("NtSuspendProcess", L"ntdll.dll", "NtSuspendProcess",
                    reinterpret_cast<void*>(&Detour_NtSuspendProcess),
                    reinterpret_cast<void**>(&p_NtSuspendProcess));
    InstallOptional("NtResumeProcess", L"ntdll.dll", "NtResumeProcess",
                    reinterpret_cast<void*>(&Detour_NtResumeProcess),
                    reinterpret_cast<void**>(&p_NtResumeProcess));
    InstallOne("NtOpenProcessToken", L"ntdll.dll", "NtOpenProcessToken",
               reinterpret_cast<void*>(&Detour_NtOpenProcessToken),
               reinterpret_cast<void**>(&p_NtOpenProcessToken));
    InstallOne("NtOpenProcessTokenEx", L"ntdll.dll", "NtOpenProcessTokenEx",
               reinterpret_cast<void*>(&Detour_NtOpenProcessTokenEx),
               reinterpret_cast<void**>(&p_NtOpenProcessTokenEx));
    InstallOne("NtOpenThreadToken", L"ntdll.dll", "NtOpenThreadToken",
               reinterpret_cast<void*>(&Detour_NtOpenThreadToken),
               reinterpret_cast<void**>(&p_NtOpenThreadToken));
    InstallOne("NtAdjustPrivilegesToken", L"ntdll.dll", "NtAdjustPrivilegesToken",
               reinterpret_cast<void*>(&Detour_NtAdjustPrivilegesToken),
               reinterpret_cast<void**>(&p_NtAdjustPrivilegesToken));
    InstallOne("NtSetInformationToken", L"ntdll.dll", "NtSetInformationToken",
               reinterpret_cast<void*>(&Detour_NtSetInformationToken),
               reinterpret_cast<void**>(&p_NtSetInformationToken));
    InstallOne("NtCreateFile", L"ntdll.dll", "NtCreateFile",
               reinterpret_cast<void*>(&Detour_NtCreateFile),
               reinterpret_cast<void**>(&p_NtCreateFile));
    InstallOne("NtSetValueKey", L"ntdll.dll", "NtSetValueKey",
               reinterpret_cast<void*>(&Detour_NtSetValueKey),
               reinterpret_cast<void**>(&p_NtSetValueKey));
    InstallOne("NtDeleteValueKey", L"ntdll.dll", "NtDeleteValueKey",
               reinterpret_cast<void*>(&Detour_NtDeleteValueKey),
               reinterpret_cast<void**>(&p_NtDeleteValueKey));
    InstallOne("NtDeleteKey", L"ntdll.dll", "NtDeleteKey",
               reinterpret_cast<void*>(&Detour_NtDeleteKey),
               reinterpret_cast<void**>(&p_NtDeleteKey));
    InstallOne("NtLoadDriver", L"ntdll.dll", "NtLoadDriver",
               reinterpret_cast<void*>(&Detour_NtLoadDriver),
               reinterpret_cast<void**>(&p_NtLoadDriver));
    InstallOne("NtTerminateProcess", L"ntdll.dll", "NtTerminateProcess",
               reinterpret_cast<void*>(&Detour_NtTerminateProcess),
               reinterpret_cast<void**>(&p_NtTerminateProcess));
    InstallOne("NtMapViewOfSection", L"ntdll.dll", "NtMapViewOfSection",
               reinterpret_cast<void*>(&Detour_NtMapViewOfSection),
               reinterpret_cast<void**>(&p_NtMapViewOfSection));
    InstallOptional("NtMapViewOfSectionEx", L"ntdll.dll", "NtMapViewOfSectionEx",
                    reinterpret_cast<void*>(&Detour_NtMapViewOfSectionEx),
                    reinterpret_cast<void**>(&p_NtMapViewOfSectionEx));
    InstallOne("NtUnmapViewOfSection", L"ntdll.dll", "NtUnmapViewOfSection",
               reinterpret_cast<void*>(&Detour_NtUnmapViewOfSection),
               reinterpret_cast<void**>(&p_NtUnmapViewOfSection));
    InstallOptional("NtUnmapViewOfSectionEx", L"ntdll.dll", "NtUnmapViewOfSectionEx",
                    reinterpret_cast<void*>(&Detour_NtUnmapViewOfSectionEx),
                    reinterpret_cast<void**>(&p_NtUnmapViewOfSectionEx));
    // Extended execution and defense-evasion coverage.
    InstallOne("CreateProcessAsUserW", L"advapi32.dll", "CreateProcessAsUserW",
               reinterpret_cast<void*>(&Detour_CreateProcessAsUserW),
               reinterpret_cast<void**>(&p_CreateProcessAsUserW));
    InstallOne("CreateProcessAsUserA", L"advapi32.dll", "CreateProcessAsUserA",
               reinterpret_cast<void*>(&Detour_CreateProcessAsUserA),
               reinterpret_cast<void**>(&p_CreateProcessAsUserA));
    InstallOne("CreateProcessWithLogonW", L"advapi32.dll", "CreateProcessWithLogonW",
               reinterpret_cast<void*>(&Detour_CreateProcessWithLogonW),
               reinterpret_cast<void**>(&p_CreateProcessWithLogonW));
    InstallOptional("ShellExecuteExW", L"shell32.dll", "ShellExecuteExW",
                    reinterpret_cast<void*>(&Detour_ShellExecuteExW),
                    reinterpret_cast<void**>(&p_ShellExecuteExW));
    InstallOptional("ShellExecuteExA", L"shell32.dll", "ShellExecuteExA",
                    reinterpret_cast<void*>(&Detour_ShellExecuteExA),
                    reinterpret_cast<void**>(&p_ShellExecuteExA));
    InstallOne("NtCreateUserProcess", L"ntdll.dll", "NtCreateUserProcess",
               reinterpret_cast<void*>(&Detour_NtCreateUserProcess),
               reinterpret_cast<void**>(&p_NtCreateUserProcess));
    InstallOptional("RtlCreateProcessReflection", L"ntdll.dll", "RtlCreateProcessReflection",
                    reinterpret_cast<void*>(&Detour_RtlCreateProcessReflection),
                    reinterpret_cast<void**>(&p_RtlCreateProcessReflection));
    InstallOptional("NtCreateProcess", L"ntdll.dll", "NtCreateProcess",
                    reinterpret_cast<void*>(&Detour_NtCreateProcess),
                    reinterpret_cast<void**>(&p_NtCreateProcess));
    InstallOptional("NtCreateProcessEx", L"ntdll.dll", "NtCreateProcessEx",
                    reinterpret_cast<void*>(&Detour_NtCreateProcessEx),
                    reinterpret_cast<void**>(&p_NtCreateProcessEx));
    InstallOne("RtlCreateUserThread", L"ntdll.dll", "RtlCreateUserThread",
               reinterpret_cast<void*>(&Detour_RtlCreateUserThread),
               reinterpret_cast<void**>(&p_RtlCreateUserThread));
    InstallOne("NtCreateSection", L"ntdll.dll", "NtCreateSection",
               reinterpret_cast<void*>(&Detour_NtCreateSection),
               reinterpret_cast<void**>(&p_NtCreateSection));
    InstallOptional("NtCreateSectionEx", L"ntdll.dll", "NtCreateSectionEx",
                    reinterpret_cast<void*>(&Detour_NtCreateSectionEx),
                    reinterpret_cast<void**>(&p_NtCreateSectionEx));
    InstallOptional("NtDuplicateObject", L"ntdll.dll", "NtDuplicateObject",
                    reinterpret_cast<void*>(&Detour_NtDuplicateObject),
                    reinterpret_cast<void**>(&p_NtDuplicateObject));
    InstallOne("NtSetInformationThread", L"ntdll.dll", "NtSetInformationThread",
               reinterpret_cast<void*>(&Detour_NtSetInformationThread),
               reinterpret_cast<void**>(&p_NtSetInformationThread));
    InstallOne("NtSetInformationProcess", L"ntdll.dll", "NtSetInformationProcess",
               reinterpret_cast<void*>(&Detour_NtSetInformationProcess),
               reinterpret_cast<void**>(&p_NtSetInformationProcess));
    // Service control coverage.
    InstallOne("OpenServiceW", L"advapi32.dll", "OpenServiceW",
               reinterpret_cast<void*>(&Detour_OpenServiceW),
               reinterpret_cast<void**>(&p_OpenServiceW));
    InstallOne("OpenServiceA", L"advapi32.dll", "OpenServiceA",
               reinterpret_cast<void*>(&Detour_OpenServiceA),
               reinterpret_cast<void**>(&p_OpenServiceA));
    InstallOne("CloseServiceHandle", L"advapi32.dll", "CloseServiceHandle",
               reinterpret_cast<void*>(&Detour_CloseServiceHandle),
               reinterpret_cast<void**>(&p_CloseServiceHandle));
    InstallOne("StartServiceW", L"advapi32.dll", "StartServiceW",
               reinterpret_cast<void*>(&Detour_StartServiceW),
               reinterpret_cast<void**>(&p_StartServiceW));
    InstallOne("StartServiceA", L"advapi32.dll", "StartServiceA",
               reinterpret_cast<void*>(&Detour_StartServiceA),
               reinterpret_cast<void**>(&p_StartServiceA));
    InstallOne("SetFirmwareEnvironmentVariableW", L"kernel32.dll",
               "SetFirmwareEnvironmentVariableW",
               reinterpret_cast<void*>(&Detour_SetFirmwareEnvironmentVariableW),
               reinterpret_cast<void**>(&p_SetFirmwareEnvironmentVariableW));
    InstallOne("SetFirmwareEnvironmentVariableA", L"kernel32.dll",
               "SetFirmwareEnvironmentVariableA",
               reinterpret_cast<void*>(&Detour_SetFirmwareEnvironmentVariableA),
               reinterpret_cast<void**>(&p_SetFirmwareEnvironmentVariableA));
    InstallOne("ChangeServiceConfigW", L"advapi32.dll", "ChangeServiceConfigW",
               reinterpret_cast<void*>(&Detour_ChangeServiceConfigW),
               reinterpret_cast<void**>(&p_ChangeServiceConfigW));
    InstallOne("ChangeServiceConfigA", L"advapi32.dll", "ChangeServiceConfigA",
               reinterpret_cast<void*>(&Detour_ChangeServiceConfigA),
               reinterpret_cast<void**>(&p_ChangeServiceConfigA));
    InstallOne("ChangeServiceConfig2W", L"advapi32.dll", "ChangeServiceConfig2W",
               reinterpret_cast<void*>(&Detour_ChangeServiceConfig2W),
               reinterpret_cast<void**>(&p_ChangeServiceConfig2W));
    InstallOne("ChangeServiceConfig2A", L"advapi32.dll", "ChangeServiceConfig2A",
               reinterpret_cast<void*>(&Detour_ChangeServiceConfig2A),
               reinterpret_cast<void**>(&p_ChangeServiceConfig2A));
    InstallOne("DeleteService", L"advapi32.dll", "DeleteService",
               reinterpret_cast<void*>(&Detour_DeleteService),
               reinterpret_cast<void**>(&p_DeleteService));
    InstallOne("ControlService", L"advapi32.dll", "ControlService",
               reinterpret_cast<void*>(&Detour_ControlService),
               reinterpret_cast<void**>(&p_ControlService));
    // Registry mutation coverage.
    InstallOne("RegCreateKeyExW", L"advapi32.dll", "RegCreateKeyExW",
               reinterpret_cast<void*>(&Detour_RegCreateKeyExW),
               reinterpret_cast<void**>(&p_RegCreateKeyExW));
    InstallOne("RegCreateKeyExA", L"advapi32.dll", "RegCreateKeyExA",
               reinterpret_cast<void*>(&Detour_RegCreateKeyExA),
               reinterpret_cast<void**>(&p_RegCreateKeyExA));
    InstallOne("RegSetKeyValueW", L"advapi32.dll", "RegSetKeyValueW",
               reinterpret_cast<void*>(&Detour_RegSetKeyValueW),
               reinterpret_cast<void**>(&p_RegSetKeyValueW));
    InstallOne("RegSetKeyValueA", L"advapi32.dll", "RegSetKeyValueA",
               reinterpret_cast<void*>(&Detour_RegSetKeyValueA),
               reinterpret_cast<void**>(&p_RegSetKeyValueA));
    InstallOne("RegRenameKey", L"advapi32.dll", "RegRenameKey",
               reinterpret_cast<void*>(&Detour_RegRenameKey),
               reinterpret_cast<void**>(&p_RegRenameKey));
    InstallOne("RegRestoreKeyW", L"advapi32.dll", "RegRestoreKeyW",
               reinterpret_cast<void*>(&Detour_RegRestoreKeyW),
               reinterpret_cast<void**>(&p_RegRestoreKeyW));
    InstallOne("RegRestoreKeyA", L"advapi32.dll", "RegRestoreKeyA",
               reinterpret_cast<void*>(&Detour_RegRestoreKeyA),
               reinterpret_cast<void**>(&p_RegRestoreKeyA));
    InstallOne("NtCreateKey", L"ntdll.dll", "NtCreateKey",
               reinterpret_cast<void*>(&Detour_NtCreateKey),
               reinterpret_cast<void**>(&p_NtCreateKey));
    InstallOne("NtRenameKey", L"ntdll.dll", "NtRenameKey",
               reinterpret_cast<void*>(&Detour_NtRenameKey),
               reinterpret_cast<void**>(&p_NtRenameKey));
    InstallOne("NtRestoreKey", L"ntdll.dll", "NtRestoreKey",
               reinterpret_cast<void*>(&Detour_NtRestoreKey),
               reinterpret_cast<void**>(&p_NtRestoreKey));
    // File, raw disk and driver unload coverage.
    InstallOne("DeleteFileW", L"kernel32.dll", "DeleteFileW",
               reinterpret_cast<void*>(&Detour_DeleteFileW),
               reinterpret_cast<void**>(&p_DeleteFileW));
    InstallOne("DeleteFileA", L"kernel32.dll", "DeleteFileA",
               reinterpret_cast<void*>(&Detour_DeleteFileA),
               reinterpret_cast<void**>(&p_DeleteFileA));
    InstallOne("MoveFileExW", L"kernel32.dll", "MoveFileExW",
               reinterpret_cast<void*>(&Detour_MoveFileExW),
               reinterpret_cast<void**>(&p_MoveFileExW));
    InstallOne("MoveFileExA", L"kernel32.dll", "MoveFileExA",
               reinterpret_cast<void*>(&Detour_MoveFileExA),
               reinterpret_cast<void**>(&p_MoveFileExA));
    InstallOptional("CreateHardLinkW", L"kernel32.dll", "CreateHardLinkW",
                    reinterpret_cast<void*>(&Detour_CreateHardLinkW),
                    reinterpret_cast<void**>(&p_CreateHardLinkW));
    InstallOptional("CreateHardLinkA", L"kernel32.dll", "CreateHardLinkA",
                    reinterpret_cast<void*>(&Detour_CreateHardLinkA),
                    reinterpret_cast<void**>(&p_CreateHardLinkA));
    InstallOptional("CreateSymbolicLinkW", L"kernel32.dll", "CreateSymbolicLinkW",
                    reinterpret_cast<void*>(&Detour_CreateSymbolicLinkW),
                    reinterpret_cast<void**>(&p_CreateSymbolicLinkW));
    InstallOptional("CreateSymbolicLinkA", L"kernel32.dll", "CreateSymbolicLinkA",
                    reinterpret_cast<void*>(&Detour_CreateSymbolicLinkA),
                    reinterpret_cast<void**>(&p_CreateSymbolicLinkA));
    InstallOne("SetFileInformationByHandle", L"kernel32.dll", "SetFileInformationByHandle",
               reinterpret_cast<void*>(&Detour_SetFileInformationByHandle),
               reinterpret_cast<void**>(&p_SetFileInformationByHandle));
    InstallOne("NtSetInformationFile", L"ntdll.dll", "NtSetInformationFile",
               reinterpret_cast<void*>(&Detour_NtSetInformationFile),
               reinterpret_cast<void**>(&p_NtSetInformationFile));
    InstallOne("NtOpenFile", L"ntdll.dll", "NtOpenFile",
               reinterpret_cast<void*>(&Detour_NtOpenFile),
               reinterpret_cast<void**>(&p_NtOpenFile));
    InstallOne("WriteFile", L"kernel32.dll", "WriteFile",
               reinterpret_cast<void*>(&Detour_WriteFile),
               reinterpret_cast<void**>(&p_WriteFile));
    InstallOne("NtWriteFile", L"ntdll.dll", "NtWriteFile",
               reinterpret_cast<void*>(&Detour_NtWriteFile),
               reinterpret_cast<void**>(&p_NtWriteFile));
    InstallOptional("NtWriteFileGather", L"ntdll.dll", "NtWriteFileGather",
                    reinterpret_cast<void*>(&Detour_NtWriteFileGather),
                    reinterpret_cast<void**>(&p_NtWriteFileGather));
    InstallOne("DeviceIoControl", L"kernel32.dll", "DeviceIoControl",
               reinterpret_cast<void*>(&Detour_DeviceIoControl),
               reinterpret_cast<void**>(&p_DeviceIoControl));
    InstallOne("NtDeviceIoControlFile", L"ntdll.dll", "NtDeviceIoControlFile",
               reinterpret_cast<void*>(&Detour_NtDeviceIoControlFile),
               reinterpret_cast<void**>(&p_NtDeviceIoControlFile));
    InstallOptional("NtFsControlFile", L"ntdll.dll", "NtFsControlFile",
                    reinterpret_cast<void*>(&Detour_NtFsControlFile),
                    reinterpret_cast<void**>(&p_NtFsControlFile));
    InstallOne("NtUnloadDriver", L"ntdll.dll", "NtUnloadDriver",
               reinterpret_cast<void*>(&Detour_NtUnloadDriver),
               reinterpret_cast<void**>(&p_NtUnloadDriver));
    // Network, module load and DPAPI credential access coverage.
    InstallOptional("URLDownloadToFileW", L"urlmon.dll", "URLDownloadToFileW",
                    reinterpret_cast<void*>(&Detour_URLDownloadToFileW),
                    reinterpret_cast<void**>(&p_UrlDownloadToFileW));
    InstallOptional("URLDownloadToFileA", L"urlmon.dll", "URLDownloadToFileA",
                    reinterpret_cast<void*>(&Detour_URLDownloadToFileA),
                    reinterpret_cast<void**>(&p_UrlDownloadToFileA));
    InstallOptional("InternetOpenUrlW", L"wininet.dll", "InternetOpenUrlW",
                    reinterpret_cast<void*>(&Detour_InternetOpenUrlW),
                    reinterpret_cast<void**>(&p_InternetOpenUrlW));
    InstallOptional("InternetOpenUrlA", L"wininet.dll", "InternetOpenUrlA",
                    reinterpret_cast<void*>(&Detour_InternetOpenUrlA),
                    reinterpret_cast<void**>(&p_InternetOpenUrlA));
    InstallOptional("WinHttpConnect", L"winhttp.dll", "WinHttpConnect",
                    reinterpret_cast<void*>(&Detour_WinHttpConnect),
                    reinterpret_cast<void**>(&p_WinHttpConnect));
    InstallOne("LdrLoadDll", L"ntdll.dll", "LdrLoadDll",
               reinterpret_cast<void*>(&Detour_LdrLoadDll),
               reinterpret_cast<void**>(&p_LdrLoadDll));
    InstallOne("SetDllDirectoryW", L"kernel32.dll", "SetDllDirectoryW",
               reinterpret_cast<void*>(&Detour_SetDllDirectoryW),
               reinterpret_cast<void**>(&p_SetDllDirectoryW));
    InstallOne("SetDllDirectoryA", L"kernel32.dll", "SetDllDirectoryA",
               reinterpret_cast<void*>(&Detour_SetDllDirectoryA),
               reinterpret_cast<void**>(&p_SetDllDirectoryA));
    InstallOptional("AddDllDirectory", L"kernel32.dll", "AddDllDirectory",
                    reinterpret_cast<void*>(&Detour_AddDllDirectory),
                    reinterpret_cast<void**>(&p_AddDllDirectory));
    InstallOptional("SetDefaultDllDirectories", L"kernel32.dll", "SetDefaultDllDirectories",
                    reinterpret_cast<void*>(&Detour_SetDefaultDllDirectories),
                    reinterpret_cast<void**>(&p_SetDefaultDllDirectories));
    InstallOptional("CryptUnprotectData", L"crypt32.dll", "CryptUnprotectData",
                    reinterpret_cast<void*>(&Detour_CryptUnprotectData),
                    reinterpret_cast<void**>(&p_CryptUnprotectData));
    if (GetModuleHandleW(L"dbghelp.dll") != nullptr) {
        InstallOne("MiniDumpWriteDump", L"dbghelp.dll", "MiniDumpWriteDump",
                   reinterpret_cast<void*>(&Detour_MiniDumpWriteDump),
                   reinterpret_cast<void**>(&p_MiniDumpWriteDump));
    }
    g_preparing_hooks = false;
    HookFreezeState* freeze = HookFreezeBegin();
    for (int i = 0; i < g_entry_count; ++i) {
        if (!HookInstall(g_entries[i], g_pending_slots[i], freeze)) {
            if (DebugEnabled()) {
                std::fwprintf(stderr, L"[hook] %hs: HookInstall failed\n",
                              g_entries[i].name);
                std::fflush(stderr);
            }
            ++g_hooks_failed;
            continue;
        }
        ++g_hooks_installed;
    }
    HookFreezeEnd(freeze);
    if (DebugEnabled()) {
        std::fwprintf(stderr, L"[hook] installed=%u failed=%u\n",
                      g_hooks_installed, g_hooks_failed);
        std::fflush(stderr);
    }
}

void ClearFunctionPointers() {
    p_VirtualAllocEx = nullptr;
    p_VirtualProtectEx = nullptr;
    p_WriteProcessMemory = nullptr;
    p_ReadProcessMemory = nullptr;
    p_CreateRemoteThread = nullptr;
    p_CreateRemoteThreadEx = nullptr;
    p_OpenProcess = nullptr;
    p_QueueUserAPC = nullptr;
    p_QueueUserAPC2 = nullptr;
    p_SuspendThread = nullptr;
    p_ResumeThread = nullptr;
    p_SetThreadContext = nullptr;
    p_Wow64SetThreadContext = nullptr;
    p_Wow64SuspendThread = nullptr;
    p_SetWindowsHookExW = nullptr;
    p_SetWindowsHookExA = nullptr;
    p_GetClipboardData = nullptr;
    p_CreateProcessW = nullptr;
    p_CreateProcessA = nullptr;
    p_WinExec = nullptr;
    p_TerminateProcess = nullptr;
    p_OpenProcessToken = nullptr;
    p_RegSetValueExW = nullptr;
    p_RegSetValueExA = nullptr;
    p_RegDeleteValueW = nullptr;
    p_RegDeleteValueA = nullptr;
    p_RegDeleteKeyW = nullptr;
    p_RegDeleteKeyA = nullptr;
    p_RegDeleteKeyExW = nullptr;
    p_RegDeleteKeyExA = nullptr;
    p_CreateServiceW = nullptr;
    p_CreateServiceA = nullptr;
    p_CreateProcessWithTokenW = nullptr;
    p_DuplicateTokenEx = nullptr;
    p_DuplicateToken = nullptr;
    p_ImpersonateLoggedOnUser = nullptr;
    p_SetThreadToken = nullptr;
    p_AdjustTokenPrivileges = nullptr;
    p_SetTokenInformation = nullptr;
    p_CreateFileW = nullptr;
    p_CreateFileA = nullptr;
    p_CreateNamedPipeW = nullptr;
    p_CreateNamedPipeA = nullptr;
    p_MiniDumpWriteDump = nullptr;
    p_NtAllocateVirtualMemory = nullptr;
    p_NtAllocateVirtualMemoryEx = nullptr;
    p_NtProtectVirtualMemory = nullptr;
    p_NtWriteVirtualMemory = nullptr;
    p_NtReadVirtualMemory = nullptr;
    p_NtOpenProcess = nullptr;
    p_NtCreateThreadEx = nullptr;
    p_NtCreateThread = nullptr;
    p_NtQueueApcThread = nullptr;
    p_NtQueueApcThreadEx = nullptr;
    p_NtQueueApcThreadEx2 = nullptr;
    p_NtSetContextThread = nullptr;
    p_NtSuspendThread = nullptr;
    p_NtResumeThread = nullptr;
    p_NtAlertResumeThread = nullptr;
    p_NtSuspendProcess = nullptr;
    p_NtResumeProcess = nullptr;
    p_RtlCreateProcessReflection = nullptr;
    p_NtOpenProcessToken = nullptr;
    p_NtOpenProcessTokenEx = nullptr;
    p_NtOpenThreadToken = nullptr;
    p_NtAdjustPrivilegesToken = nullptr;
    p_NtSetInformationToken = nullptr;
    p_NtCreateFile = nullptr;
    p_NtSetValueKey = nullptr;
    p_NtDeleteValueKey = nullptr;
    p_NtDeleteKey = nullptr;
    p_NtLoadDriver = nullptr;
    p_NtTerminateProcess = nullptr;
    p_NtMapViewOfSection = nullptr;
    p_NtMapViewOfSectionEx = nullptr;
    p_NtUnmapViewOfSection = nullptr;
    p_NtUnmapViewOfSectionEx = nullptr;
    p_CreateProcessAsUserW = nullptr;
    p_CreateProcessAsUserA = nullptr;
    p_CreateProcessWithLogonW = nullptr;
    p_ShellExecuteExW = nullptr;
    p_ShellExecuteExA = nullptr;
    p_NtCreateUserProcess = nullptr;
    p_NtCreateProcess = nullptr;
    p_NtCreateProcessEx = nullptr;
    p_RtlCreateUserThread = nullptr;
    p_NtCreateSection = nullptr;
    p_NtCreateSectionEx = nullptr;
    p_NtDuplicateObject = nullptr;
    p_NtSetInformationThread = nullptr;
    p_NtSetInformationProcess = nullptr;
    p_OpenServiceW = nullptr;
    p_OpenServiceA = nullptr;
    p_CloseServiceHandle = nullptr;
    p_StartServiceW = nullptr;
    p_StartServiceA = nullptr;
    p_SetFirmwareEnvironmentVariableW = nullptr;
    p_SetFirmwareEnvironmentVariableA = nullptr;
    p_ChangeServiceConfigW = nullptr;
    p_ChangeServiceConfigA = nullptr;
    p_ChangeServiceConfig2W = nullptr;
    p_ChangeServiceConfig2A = nullptr;
    p_DeleteService = nullptr;
    p_ControlService = nullptr;
    p_RegCreateKeyExW = nullptr;
    p_RegCreateKeyExA = nullptr;
    p_RegSetKeyValueW = nullptr;
    p_RegSetKeyValueA = nullptr;
    p_RegRenameKey = nullptr;
    p_RegRestoreKeyW = nullptr;
    p_RegRestoreKeyA = nullptr;
    p_NtCreateKey = nullptr;
    p_NtRenameKey = nullptr;
    p_NtRestoreKey = nullptr;
    p_DeleteFileW = nullptr;
    p_DeleteFileA = nullptr;
    p_MoveFileExW = nullptr;
    p_MoveFileExA = nullptr;
    p_CreateHardLinkW = nullptr;
    p_CreateHardLinkA = nullptr;
    p_CreateSymbolicLinkW = nullptr;
    p_CreateSymbolicLinkA = nullptr;
    p_SetFileInformationByHandle = nullptr;
    p_NtSetInformationFile = nullptr;
    p_NtOpenFile = nullptr;
    p_WriteFile = nullptr;
    p_NtWriteFile = nullptr;
    p_NtWriteFileGather = nullptr;
    p_NtQueryObject = nullptr;
    p_DeviceIoControl = nullptr;
    p_NtDeviceIoControlFile = nullptr;
    p_NtFsControlFile = nullptr;
    ClearTrackedRawDevices();
    p_NtUnloadDriver = nullptr;
    p_UrlDownloadToFileW = nullptr;
    p_UrlDownloadToFileA = nullptr;
    p_InternetOpenUrlW = nullptr;
    p_InternetOpenUrlA = nullptr;
    p_WinHttpConnect = nullptr;
    p_LdrLoadDll = nullptr;
    p_SetDllDirectoryW = nullptr;
    p_SetDefaultDllDirectories = nullptr;
    p_SetDllDirectoryA = nullptr;
    p_AddDllDirectory = nullptr;
    p_CryptUnprotectData = nullptr;
    ClearServiceHandles();
}

void UninstallAllHooks(bool suspend_threads) {
    HookFreezeState* freeze = suspend_threads ? HookFreezeBegin() : nullptr;
    for (int i = g_entry_count - 1; i >= 0; --i) {
        HookUninstall(g_entries[i], false);
    }
    g_entry_count = 0;
    g_hooks_installed = 0;
    HookFreezeEnd(freeze);
    ClearFunctionPointers();
    ClearTokenProvenance();
}

DWORD WINAPI AutoStartThread(LPVOID) {
    const std::wstring directory = ModuleDirectory();
    if (directory.empty()) {
        return 0;
    }
    const std::wstring path = directory + L"\\DreamAVApiHook.ini";
    if (!FileExists(path)) {
        return 0;
    }
    DreamAVApiHookStart(path.c_str());
    return 0;
}

int StartLocked(const std::wstring& config_path) {
    HookGuard guard;
    if (g_running.load()) {
        return 0;
    }
    LoaderClientConfig config;
    bool fail_closed = false;
    bool enabled = true;
    if (!LoadConfigFile(config_path, &config, &fail_closed, &enabled)) {
        return -1;
    }
    if (!enabled) {
        SetLastErrorText(L"disabled by config");
        return -3;
    }
    CacheSelfIdentity();
    HMODULE ntdll_module = GetModuleHandleW(L"ntdll.dll");
    p_NtQueryObject = ntdll_module != nullptr
        ? reinterpret_cast<FnNtQueryObject>(reinterpret_cast<void*>(
              GetProcAddress(ntdll_module, "NtQueryObject")))
        : nullptr;
    ClearTrackedRawDevices();
    g_fail_closed.store(fail_closed);
    g_client.Configure(config);
    g_calls = 0;
    g_blocks = 0;
    g_ipc_errors = 0;
    g_fail_open = 0;
    g_fail_closed_blocks = 0;
    g_last_error.clear();
    g_running.store(true);
    InstallAllHooks();
    if (g_hooks_installed == 0) {
        g_running.store(false);
        SetLastErrorText(L"no hooks could be installed");
        return -2;
    }
    std::string connect_error;
    if (!g_client.Connect(&connect_error)) {
        SetLastErrorText("loader connect pending: " + connect_error);
    }
    return 0;
}

} // namespace

extern "C" int __stdcall DreamAVApiHookStart(const wchar_t* config_path) {
    std::lock_guard<std::mutex> lock(g_lifecycle_mutex);
    std::wstring path;
    if (config_path != nullptr && config_path[0] != L'\0') {
        path = config_path;
    } else {
        const std::wstring directory = ModuleDirectory();
        if (directory.empty()) {
            SetLastErrorText(L"cannot resolve DLL directory");
            return -1;
        }
        path = directory + L"\\DreamAVApiHook.ini";
    }
    return StartLocked(path);
}

extern "C" int __stdcall DreamAVApiHookStop(void) {
    std::lock_guard<std::mutex> lock(g_lifecycle_mutex);
    HookGuard guard;
    if (!g_running.load()) {
        return 0;
    }
    g_running.store(false);
    UninstallAllHooks(true);
    g_client.Close();
    return 0;
}

extern "C" int __stdcall DreamAVApiHookGetStatus(DreamAVApiHookStatus* status) {
    if (status == nullptr || status->size != sizeof(DreamAVApiHookStatus)) {
        return -1;
    }
    std::lock_guard<std::mutex> lock(g_lifecycle_mutex);
    const LoaderClientStats stats = g_client.stats();
    status->hooks_installed = g_hooks_installed;
    status->hooks_failed = g_hooks_failed;
    status->connected = g_client.connected() ? 1 : 0;
    status->fail_closed = g_fail_closed.load() ? 1 : 0;
    status->calls_intercepted = g_calls.load();
    status->ipc_allows = stats.allows;
    status->ipc_blocks = stats.blocks;
    status->ipc_errors = g_ipc_errors.load();
    status->fail_open_allows = g_fail_open.load();
    status->fail_closed_blocks = g_fail_closed_blocks.load();
    const size_t chars = std::min<size_t>(g_last_error.size(), 255);
    std::wmemcpy(status->last_error, g_last_error.c_str(), chars);
    status->last_error[chars] = L'\0';
    return 0;
}

extern "C" const char* __stdcall DreamAVApiHookVersion(void) {
    return kVersion;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_module = instance;
        DisableThreadLibraryCalls(instance);
        HANDLE thread = CreateThread(nullptr, 0, AutoStartThread, nullptr, 0, nullptr);
        if (thread != nullptr) {
            CloseHandle(thread);
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        g_running.store(false);
        for (int i = g_entry_count - 1; i >= 0; --i) {
            HookUninstall(g_entries[i], false);
        }
        g_entry_count = 0;
        g_hooks_installed = 0;
        ClearFunctionPointers();
    }
    return TRUE;
}