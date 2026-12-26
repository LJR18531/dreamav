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
#include <vector>

namespace {

constexpr const char* kVersion = "1.5.0";
constexpr int kMaxHooks = 64;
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
        || std::strcmp(operation, "token_use") == 0
        || std::strcmp(operation, "pipe_open") == 0
        || std::strcmp(operation, "pipe_create") == 0
        || std::strcmp(operation, "registry_delete") == 0
        || std::strcmp(operation, "driver_load") == 0;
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
using FnSetWindowsHookEx = HHOOK(WINAPI*)(int, HOOKPROC, HINSTANCE, DWORD);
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
using FnNtQueueApcThread = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, PVOID, PVOID);
using FnNtSetContextThread = NTSTATUS(NTAPI*)(HANDLE, const CONTEXT*);
using FnNtThreadControl = NTSTATUS(NTAPI*)(HANDLE, PULONG);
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
FnSetWindowsHookEx p_SetWindowsHookExW = nullptr;
FnSetWindowsHookEx p_SetWindowsHookExA = nullptr;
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
FnNtProtectVirtualMemory p_NtProtectVirtualMemory = nullptr;
FnNtWriteVirtualMemory p_NtWriteVirtualMemory = nullptr;
FnNtReadVirtualMemory p_NtReadVirtualMemory = nullptr;
FnNtOpenProcess p_NtOpenProcess = nullptr;
FnNtCreateThreadEx p_NtCreateThreadEx = nullptr;
FnNtQueueApcThread p_NtQueueApcThread = nullptr;
FnNtSetContextThread p_NtSetContextThread = nullptr;
FnNtThreadControl p_NtSuspendThread = nullptr;
FnNtThreadControl p_NtResumeThread = nullptr;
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
FnNtUnmapViewOfSection p_NtUnmapViewOfSection = nullptr;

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
    event += "}";
    if (EvaluateEvent(event, "service", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return p_CreateServiceW(hSCManager, lpServiceName, lpDisplayName, dwDesiredAccess,
                            dwServiceType, dwStartType, dwErrorControl, lpBinaryPathName,
                            lpLoadOrderGroup, lpdwTagId, lpDependencies, lpServiceStartName,
                            lpPassword);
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
    event += "}";
    if (EvaluateEvent(event, "service", false)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return p_CreateServiceA(hSCManager, lpServiceName, lpDisplayName, dwDesiredAccess,
                            dwServiceType, dwStartType, dwErrorControl, lpBinaryPathName,
                            lpLoadOrderGroup, lpdwTagId, lpDependencies, lpServiceStartName,
                            lpPassword);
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
    return p_CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
                         dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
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
    }
    return p_CreateFileA(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
                         dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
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

NTSTATUS NTAPI Detour_NtProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress,
                                             PSIZE_T RegionSize, ULONG NewProtect,
                                             PULONG OldProtect) {
    if (t_in_hook > 0 || p_NtProtectVirtualMemory == nullptr) {
        return p_NtProtectVirtualMemory != nullptr
            ? p_NtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize, NewProtect,
                                       OldProtect)
            : kStatusAccessDenied;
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
    const uint32_t thread_id = GetThreadId(ThreadHandle);
    ProcessInfo target;
    const uint32_t pid = ThreadIdToProcessId(thread_id);
    if (pid != 0) {
        QueryProcessInfoByPid(pid, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtQueueApcThread(ThreadHandle, ApcRoutine, ApcArgument1, ApcArgument2,
                                  ApcArgument3);
    }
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

NTSTATUS NTAPI Detour_NtSetContextThread(HANDLE ThreadHandle, const CONTEXT* ContextRecord) {
    if (t_in_hook > 0 || p_NtSetContextThread == nullptr) {
        return p_NtSetContextThread != nullptr
            ? p_NtSetContextThread(ThreadHandle, ContextRecord)
            : kStatusAccessDenied;
    }
    HookGuard guard;
    const uint32_t thread_id = GetThreadId(ThreadHandle);
    ProcessInfo target;
    const uint32_t pid = ThreadIdToProcessId(thread_id);
    if (pid != 0) {
        QueryProcessInfoByPid(pid, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtSetContextThread(ThreadHandle, ContextRecord);
    }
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
    const uint32_t thread_id = GetThreadId(ThreadHandle);
    ProcessInfo target;
    const uint32_t pid = ThreadIdToProcessId(thread_id);
    if (pid != 0) {
        QueryProcessInfoByPid(pid, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtSuspendThread(ThreadHandle, PreviousSuspendCount);
    }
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
    const uint32_t thread_id = GetThreadId(ThreadHandle);
    ProcessInfo target;
    const uint32_t pid = ThreadIdToProcessId(thread_id);
    if (pid != 0) {
        QueryProcessInfoByPid(pid, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtResumeThread(ThreadHandle, PreviousSuspendCount);
    }
    std::string event = BuildEvent("NtResumeThread", &target, true);
    AppendU64Field(event, "thread_id", thread_id);
    event += "}";
    if (EvaluateEvent(event, "resume", true)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return kStatusAccessDenied;
    }
    return p_NtResumeThread(ThreadHandle, PreviousSuspendCount);
}

NTSTATUS NTAPI Detour_NtOpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess,
                                         PHANDLE TokenHandle) {
    if (t_in_hook > 0 || p_NtOpenProcessToken == nullptr) {
        return p_NtOpenProcessToken != nullptr
            ? p_NtOpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle)
            : kStatusAccessDenied;
    }
    HookGuard guard;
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
    const uint32_t thread_id = GetThreadId(ThreadHandle);
    ProcessInfo target;
    const uint32_t pid = ThreadIdToProcessId(thread_id);
    if (pid != 0) {
        QueryProcessInfoByPid(pid, &target);
    }
    const bool remote = target.pid != 0 && target.pid != g_self_pid;
    if (!remote) {
        return p_NtOpenThreadToken(ThreadHandle, DesiredAccess, OpenAsSelf, TokenHandle);
    }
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
    return p_NtCreateFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                          AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
                          CreateOptions, EaBuffer, EaLength);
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

NTSTATUS NTAPI Detour_NtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress) {
    if (t_in_hook > 0 || p_NtUnmapViewOfSection == nullptr) {
        return p_NtUnmapViewOfSection != nullptr
            ? p_NtUnmapViewOfSection(ProcessHandle, BaseAddress)
            : kStatusAccessDenied;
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

void InstallAllHooks() {
    g_entry_count = 0;
    g_hooks_installed = 0;
    g_hooks_failed = 0;
    ClearTokenProvenance();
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
    InstallOne("SuspendThread", L"kernel32.dll", "SuspendThread",
               reinterpret_cast<void*>(&Detour_SuspendThread),
               reinterpret_cast<void**>(&p_SuspendThread));
    InstallOne("ResumeThread", L"kernel32.dll", "ResumeThread",
               reinterpret_cast<void*>(&Detour_ResumeThread),
               reinterpret_cast<void**>(&p_ResumeThread));
    InstallOne("SetThreadContext", L"kernel32.dll", "SetThreadContext",
               reinterpret_cast<void*>(&Detour_SetThreadContext),
               reinterpret_cast<void**>(&p_SetThreadContext));
    InstallOne("SetWindowsHookExW", L"user32.dll", "SetWindowsHookExW",
               reinterpret_cast<void*>(&Detour_SetWindowsHookExW),
               reinterpret_cast<void**>(&p_SetWindowsHookExW));
    InstallOne("SetWindowsHookExA", L"user32.dll", "SetWindowsHookExA",
               reinterpret_cast<void*>(&Detour_SetWindowsHookExA),
               reinterpret_cast<void**>(&p_SetWindowsHookExA));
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
    InstallOne("NtQueueApcThread", L"ntdll.dll", "NtQueueApcThread",
               reinterpret_cast<void*>(&Detour_NtQueueApcThread),
               reinterpret_cast<void**>(&p_NtQueueApcThread));
    InstallOne("NtSetContextThread", L"ntdll.dll", "NtSetContextThread",
               reinterpret_cast<void*>(&Detour_NtSetContextThread),
               reinterpret_cast<void**>(&p_NtSetContextThread));
    InstallOne("NtSuspendThread", L"ntdll.dll", "NtSuspendThread",
               reinterpret_cast<void*>(&Detour_NtSuspendThread),
               reinterpret_cast<void**>(&p_NtSuspendThread));
    InstallOne("NtResumeThread", L"ntdll.dll", "NtResumeThread",
               reinterpret_cast<void*>(&Detour_NtResumeThread),
               reinterpret_cast<void**>(&p_NtResumeThread));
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
    InstallOne("NtUnmapViewOfSection", L"ntdll.dll", "NtUnmapViewOfSection",
               reinterpret_cast<void*>(&Detour_NtUnmapViewOfSection),
               reinterpret_cast<void**>(&p_NtUnmapViewOfSection));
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
    p_SuspendThread = nullptr;
    p_ResumeThread = nullptr;
    p_SetThreadContext = nullptr;
    p_SetWindowsHookExW = nullptr;
    p_SetWindowsHookExA = nullptr;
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
    p_NtProtectVirtualMemory = nullptr;
    p_NtWriteVirtualMemory = nullptr;
    p_NtReadVirtualMemory = nullptr;
    p_NtOpenProcess = nullptr;
    p_NtCreateThreadEx = nullptr;
    p_NtQueueApcThread = nullptr;
    p_NtSetContextThread = nullptr;
    p_NtSuspendThread = nullptr;
    p_NtResumeThread = nullptr;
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
    p_NtUnmapViewOfSection = nullptr;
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