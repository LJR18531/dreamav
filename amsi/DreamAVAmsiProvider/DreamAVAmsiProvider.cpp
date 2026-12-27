// DreamAV AMSI Provider (in-process COM server, x64).
//
// The provider is intentionally a thin transport: script content is sent over
// the \\.\pipe\DreamAVAMSI named pipe to the DreamAV broker, which owns the
// scan engine and policy. If the broker is unavailable, the provider returns
// AMSI_RESULT_NOT_DETECTED; it never turns a transport failure into "clean".
//
// Performance/robustness notes:
// - protocol v2 carries the host app name, AMSI session id and sampling flags;
// - >8 MiB streams are sampled as head+tail instead of being silently skipped;
// - a tiny process-local cache avoids repeated pipe round-trips for identical
//   script blocks in hot PowerShell/WSH loops;
// - every request is written in one buffer and I/O has a hard 2s deadline,
//   aligned with the broker's 1.5s scan timeout (fail-open, never hang host).
//
// It is not a PPL/ELAM component. AMSI provider loading still follows Windows
// Code Integrity policy; a test-signed DLL may be rejected in protected hosts.

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <amsi.h>
#include <objbase.h>
#include <strsafe.h>
#include <string>
#include <vector>
#include <cstdint>
#include <cstring>
#include <utility>
#include <algorithm>
#include <new>

namespace {

constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\DreamAVAMSI";
constexpr size_t kMaxContent = 8u * 1024u * 1024u;
constexpr size_t kSampleHead = kMaxContent / 2;
constexpr size_t kSampleTail = kMaxContent - kSampleHead;
constexpr wchar_t kProviderName[] = L"DreamAV AMSI Provider";
constexpr uint32_t kFlagContentTruncated = 1u;
// Script hosts synchronously wait on Scan/Notify; keep connect and pipe I/O
// budgets strictly bounded so a dead broker cannot hang the host. Broker scan
// timeout is 1.5s, so 2s I/O lets its explicit ERROR response arrive first.
constexpr ULONGLONG kConnectBudgetMs = 250;
constexpr ULONGLONG kIoBudgetMs = 2000;
constexpr size_t kMaxNameUtf8 = 1024;
constexpr size_t kMaxAppUtf8 = 1024;
constexpr size_t kMaxReasonBytes = 4096;
constexpr size_t kCacheEntries = 128;
constexpr ULONGLONG kCacheTtlMs = 120000;

HMODULE g_module = nullptr;
LONG g_objectCount = 0;

enum class BrokerVerdict {
    kClean,
    kDetected,
    kUnavailable,
    kError,
};

#pragma pack(push, 1)
struct RequestHeader {
    char magic[4];
    uint32_t version;
    uint32_t contentLen;
    uint32_t nameLen;
    uint32_t appLen;
    uint32_t flags;
    uint64_t session;
};
struct ResponseHeader {
    char magic[4];
    uint32_t version;
    uint32_t status;
    uint32_t scoreMilli;
    uint32_t reasonLen;
};
#pragma pack(pop)

static_assert(sizeof(RequestHeader) == 32, "request header ABI");
static_assert(sizeof(ResponseHeader) == 20, "response header ABI");

struct CacheKey {
    uint64_t h1;
    uint64_t h2;
    uint32_t size;
    uint32_t flags;
};

struct CacheEntry {
    bool used;
    CacheKey key;
    BrokerVerdict verdict;
    ULONGLONG expires;
};

SRWLOCK g_cacheLock = SRWLOCK_INIT;
CacheEntry g_cache[kCacheEntries] = {};

void AddObject() { InterlockedIncrement(&g_objectCount); }
void ReleaseObject() { InterlockedDecrement(&g_objectCount); }

DWORD RemainingMs(ULONGLONG deadline) {
    ULONGLONG now = GetTickCount64();
    if (now >= deadline) return 0;
    ULONGLONG remaining = deadline - now;
    return remaining > 0xFFFFFFFFULL ? 0xFFFFFFFFu : static_cast<DWORD>(remaining);
}

uint64_t Mix64(uint64_t value) {
    value ^= value >> 30;
    value *= 0xbf58476d1ce4e5b9ULL;
    value ^= value >> 27;
    value *= 0x94d049bb133111ebULL;
    value ^= value >> 31;
    return value;
}

void HashUpdate(uint64_t* h1, uint64_t* h2, const void* data, size_t size) {
    if (data == nullptr || size == 0) return;
    const BYTE* bytes = static_cast<const BYTE*>(data);
    uint64_t a = *h1;
    uint64_t b = *h2;
    for (size_t i = 0; i < size; ++i) {
        uint64_t value = bytes[i];
        a = (a ^ value) * 1099511628211ULL;
        b ^= value + 0x9e3779b97f4a7c15ULL + (b << 6) + (b >> 2);
    }
    *h1 = a;
    *h2 = b;
}

CacheKey MakeCacheKey(const std::vector<BYTE>& content, const std::string& name,
                      const std::string& appName, uint32_t flags) {
    uint64_t h1 = 1469598103934665603ULL;
    uint64_t h2 = 0x243f6a8885a308d3ULL;
    HashUpdate(&h1, &h2, content.data(), content.size());
    HashUpdate(&h1, &h2, name.data(), name.size());
    HashUpdate(&h1, &h2, appName.data(), appName.size());
    uint64_t tail = (static_cast<uint64_t>(content.size()) << 32) ^ flags;
    HashUpdate(&h1, &h2, &tail, sizeof(tail));
    return CacheKey{Mix64(h1), Mix64(h2), static_cast<uint32_t>(content.size()), flags};
}

bool SameKey(const CacheKey& left, const CacheKey& right) {
    return left.h1 == right.h1 && left.h2 == right.h2 &&
           left.size == right.size && left.flags == right.flags;
}

bool CacheLookup(const CacheKey& key, BrokerVerdict* verdict) {
    bool found = false;
    AcquireSRWLockShared(&g_cacheLock);
    ULONGLONG now = GetTickCount64();
    for (size_t i = 0; i < kCacheEntries; ++i) {
        const CacheEntry& entry = g_cache[i];
        if (entry.used && entry.expires > now && SameKey(entry.key, key)) {
            *verdict = entry.verdict;
            found = true;
            break;
        }
    }
    ReleaseSRWLockShared(&g_cacheLock);
    return found;
}

void CacheStore(const CacheKey& key, BrokerVerdict verdict) {
    if (verdict != BrokerVerdict::kClean && verdict != BrokerVerdict::kDetected) {
        return;
    }
    AcquireSRWLockExclusive(&g_cacheLock);
    ULONGLONG now = GetTickCount64();
    size_t victim = 0;
    ULONGLONG oldest = ~0ULL;
    for (size_t i = 0; i < kCacheEntries; ++i) {
        CacheEntry& entry = g_cache[i];
        if (!entry.used || entry.expires <= now) {
            victim = i;
            oldest = 0;
            break;
        }
        if (entry.expires < oldest) {
            oldest = entry.expires;
            victim = i;
        }
    }
    CacheEntry& target = g_cache[victim];
    target.used = true;
    target.key = key;
    target.verdict = verdict;
    target.expires = now + kCacheTtlMs;
    ReleaseSRWLockExclusive(&g_cacheLock);
}

// Overlapped I/O with a hard deadline so a stuck or rogue pipe server cannot
// hang the script host forever. On timeout CancelIoEx is followed by a wait
// for completion so caller stack buffers stay valid until the kernel is done.
bool IoChunk(HANDLE pipe, HANDLE eventHandle, bool writing, void* data, DWORD size,
             ULONGLONG deadline, DWORD* transferred) {
    *transferred = 0;
    DWORD remaining = RemainingMs(deadline);
    if (remaining == 0) return false;
    OVERLAPPED ov{};
    ov.hEvent = eventHandle;
    ResetEvent(eventHandle);
    DWORD got = 0;
    BOOL ok = writing ? WriteFile(pipe, data, size, &got, &ov)
                      : ReadFile(pipe, data, size, &got, &ov);
    if (!ok) {
        DWORD error = GetLastError();
        if (error != ERROR_IO_PENDING) return false;
        DWORD wait = WaitForSingleObject(eventHandle, remaining);
        if (wait != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &ov);
            DWORD ignored = 0;
            GetOverlappedResult(pipe, &ov, &ignored, TRUE);
            return false;
        }
        if (!GetOverlappedResult(pipe, &ov, &got, FALSE)) return false;
    }
    *transferred = got;
    return got > 0;
}

bool WriteAll(HANDLE handle, HANDLE eventHandle, const void* data, size_t size,
              ULONGLONG deadline) {
    const BYTE* cursor = static_cast<const BYTE*>(data);
    while (size > 0) {
        DWORD written = 0;
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(size, 1u << 20));
        if (!IoChunk(handle, eventHandle, true, const_cast<BYTE*>(cursor), chunk,
                     deadline, &written)) {
            return false;
        }
        cursor += written;
        size -= written;
    }
    return true;
}

bool ReadAll(HANDLE handle, HANDLE eventHandle, void* data, size_t size,
             ULONGLONG deadline) {
    BYTE* cursor = static_cast<BYTE*>(data);
    while (size > 0) {
        DWORD got = 0;
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(size, 1u << 20));
        if (!IoChunk(handle, eventHandle, false, cursor, chunk, deadline, &got)) {
            return false;
        }
        cursor += got;
        size -= got;
    }
    return true;
}

bool WideToUtf8(const std::wstring& text, size_t limit, std::string* out) {
    out->clear();
    if (text.empty()) return true;
    int size = WideCharToMultiByte(CP_UTF8, 0, text.c_str(),
                                   static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return false;
    std::string full(static_cast<size_t>(size), '\0');
    int written = WideCharToMultiByte(CP_UTF8, 0, text.c_str(),
                                      static_cast<int>(text.size()), &full[0], size,
                                      nullptr, nullptr);
    if (written <= 0) return false;
    full.resize(static_cast<size_t>(written));
    if (full.size() > limit) full.resize(limit);
    *out = std::move(full);
    return true;
}

// Block only when the broker explicitly returns status=1; clean/error/unavailable
// all fail open to NOT_DETECTED.
BrokerVerdict QueryBroker(const std::vector<BYTE>& content, const std::string& nameUtf8,
                          const std::string& appUtf8, uint32_t flags, uint64_t session) {
    std::vector<BYTE> request;
    const size_t total = sizeof(RequestHeader) + content.size() + nameUtf8.size() +
                         appUtf8.size();
    try {
        request.resize(total);
    } catch (...) {
        return BrokerVerdict::kUnavailable;
    }
    RequestHeader header{};
    memcpy(header.magic, "DAM2", 4);
    header.version = 2;
    header.contentLen = static_cast<uint32_t>(content.size());
    header.nameLen = static_cast<uint32_t>(nameUtf8.size());
    header.appLen = static_cast<uint32_t>(appUtf8.size());
    header.flags = flags;
    header.session = session;
    memcpy(request.data(), &header, sizeof(header));
    size_t offset = sizeof(header);
    if (!content.empty()) {
        memcpy(request.data() + offset, content.data(), content.size());
        offset += content.size();
    }
    if (!nameUtf8.empty()) {
        memcpy(request.data() + offset, nameUtf8.data(), nameUtf8.size());
        offset += nameUtf8.size();
    }
    if (!appUtf8.empty()) {
        memcpy(request.data() + offset, appUtf8.data(), appUtf8.size());
    }

    HANDLE pipe = INVALID_HANDLE_VALUE;
    ULONGLONG connectDeadline = GetTickCount64() + kConnectBudgetMs;
    while (RemainingMs(connectDeadline) > 0) {
        DWORD waitMs = static_cast<DWORD>(
            std::min<ULONGLONG>(50, RemainingMs(connectDeadline)));
        if (WaitNamedPipeW(kPipeName, waitMs)) {
            // FILE_FLAG_OVERLAPPED enables I/O deadlines; SECURITY_IDENTIFICATION limits
            // named-pipe server impersonation of the client.
            pipe = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                               OPEN_EXISTING,
                               FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT |
                                   SECURITY_IDENTIFICATION,
                               nullptr);
            if (pipe != INVALID_HANDLE_VALUE) break;
        }
        if (RemainingMs(connectDeadline) == 0) break;
        Sleep(10);
    }
    if (pipe == INVALID_HANDLE_VALUE) return BrokerVerdict::kUnavailable;

    HANDLE eventHandle = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (eventHandle == nullptr) {
        CloseHandle(pipe);
        return BrokerVerdict::kUnavailable;
    }
    BrokerVerdict verdict = BrokerVerdict::kError;
    ULONGLONG ioDeadline = GetTickCount64() + kIoBudgetMs;
    bool ok = WriteAll(pipe, eventHandle, request.data(), request.size(), ioDeadline);
    ResponseHeader response{};
    ok = ok && ReadAll(pipe, eventHandle, &response, sizeof(response), ioDeadline);
    if (ok && memcmp(response.magic, "DAMR", 4) == 0 && response.version == 2) {
        size_t reasonLen = std::min<size_t>(response.reasonLen, kMaxReasonBytes);
        if (reasonLen > 0) {
            std::vector<char> reason;
            try {
                reason.resize(reasonLen);
            } catch (...) {
                reason.clear();
            }
            if (!reason.empty()) {
                ok = ReadAll(pipe, eventHandle, reason.data(), reason.size(), ioDeadline);
            }
        }
        if (ok) {
            if (response.status == 1) {
                verdict = BrokerVerdict::kDetected;
            } else if (response.status == 0) {
                verdict = BrokerVerdict::kClean;
            } else {
                verdict = BrokerVerdict::kError;
            }
        }
    }
    CloseHandle(eventHandle);
    CloseHandle(pipe);
    return verdict;
}

template <typename T>
T GetFixedAttribute(IAmsiStream* stream, AMSI_ATTRIBUTE attribute) {
    T value{};
    ULONG actual = 0;
    if (SUCCEEDED(stream->GetAttribute(attribute, sizeof(T),
                                       reinterpret_cast<BYTE*>(&value), &actual)) &&
        actual == sizeof(T)) {
        return value;
    }
    return T{};
}

std::wstring GetStringAttribute(IAmsiStream* stream, AMSI_ATTRIBUTE attribute) {
    ULONG size = 0;
    if (stream->GetAttribute(attribute, 0, nullptr, &size) != E_NOT_SUFFICIENT_BUFFER ||
        size < sizeof(wchar_t) || size > 64u * 1024u) {
        return std::wstring();
    }
    std::vector<wchar_t> buffer(size / sizeof(wchar_t) + 1, L'\0');
    ULONG actual = 0;
    if (FAILED(stream->GetAttribute(attribute, size,
                                    reinterpret_cast<BYTE*>(buffer.data()), &actual))) {
        return std::wstring();
    }
    size_t chars = actual / sizeof(wchar_t);
    while (chars > 0 && buffer[chars - 1] == L'\0') --chars;
    return std::wstring(buffer.data(), chars);
}

}  // namespace

namespace {

bool ReadRange(IAmsiStream* stream, ULONGLONG offset, size_t length, PBYTE address,
               std::vector<BYTE>* out) {
    if (length == 0) return true;
    if (offset > 0xFFFFFFFFFFFFFFFFULL - static_cast<ULONGLONG>(length)) return false;
    if (address != nullptr) {
        try {
            out->insert(out->end(), address + static_cast<size_t>(offset),
                        address + static_cast<size_t>(offset) + length);
        } catch (...) {
            return false;
        }
        return true;
    }
    BYTE chunk[16384];
    ULONGLONG position = offset;
    size_t remaining = length;
    while (remaining > 0) {
        ULONG want = static_cast<ULONG>(std::min<size_t>(remaining, sizeof(chunk)));
        ULONG read = 0;
        if (FAILED(stream->Read(position, want, chunk, &read)) || read == 0) {
            return false;
        }
        size_t take = std::min<size_t>(read, remaining);
        try {
            out->insert(out->end(), chunk, chunk + take);
        } catch (...) {
            return false;
        }
        position += take;
        remaining -= take;
    }
    return true;
}

bool ReadContent(IAmsiStream* stream, std::vector<BYTE>* content, uint32_t* flags) {
    *flags = 0;
    ULONGLONG size = GetFixedAttribute<ULONGLONG>(stream, AMSI_ATTRIBUTE_CONTENT_SIZE);
    if (size == 0) return false;
    PBYTE address = GetFixedAttribute<PBYTE>(stream, AMSI_ATTRIBUTE_CONTENT_ADDRESS);
    try {
        if (size <= kMaxContent) {
            content->reserve(static_cast<size_t>(size));
            if (!ReadRange(stream, 0, static_cast<size_t>(size), address, content)) {
                return false;
            }
            return !content->empty();
        }
        // 超大脚本不再整段跳过（跳过等于放行）：取首尾各 4 MiB 拼接扫描，
        // 既覆盖头部载荷也覆盖尾部追加的恶意逻辑，并受 8 MiB 上限约束。
        *flags |= kFlagContentTruncated;
        content->reserve(kMaxContent);
        if (!ReadRange(stream, 0, kSampleHead, address, content)) return false;
        if (!ReadRange(stream, size - kSampleTail, kSampleTail, address, content)) {
            return false;
        }
        return content->size() == kMaxContent;
    } catch (...) {
        return false;
    }
}

bool SampleNotifyBuffer(const void* buffer, ULONG length, std::vector<BYTE>* content,
                        uint32_t* flags) {
    *flags = 0;
    if (buffer == nullptr || length == 0) return false;
    const BYTE* bytes = static_cast<const BYTE*>(buffer);
    try {
        if (length <= kMaxContent) {
            content->assign(bytes, bytes + length);
            return true;
        }
        *flags |= kFlagContentTruncated;
        content->reserve(kMaxContent);
        content->insert(content->end(), bytes, bytes + kSampleHead);
        content->insert(content->end(), bytes + length - kSampleTail, bytes + length);
        return content->size() == kMaxContent;
    } catch (...) {
        return false;
    }
}

// Convert metadata once, consult the process-local cache, then (on miss) query
// the broker. Only definitive clean/detected verdicts are cached.
BrokerVerdict ScanContent(const std::vector<BYTE>& content, const std::wstring& name,
                          const std::wstring& appName, uint32_t flags, uint64_t session) {
    if (content.empty()) return BrokerVerdict::kClean;
    std::string nameUtf8;
    std::string appUtf8;
    if (!WideToUtf8(name, kMaxNameUtf8, &nameUtf8)) nameUtf8.clear();
    if (!WideToUtf8(appName, kMaxAppUtf8, &appUtf8)) appUtf8.clear();
    CacheKey key = MakeCacheKey(content, nameUtf8, appUtf8, flags);
    BrokerVerdict cached = BrokerVerdict::kClean;
    if (CacheLookup(key, &cached)) return cached;
    BrokerVerdict verdict = QueryBroker(content, nameUtf8, appUtf8, flags, session);
    CacheStore(key, verdict);
    return verdict;
}

class __declspec(uuid("7d3e5c2a-9b4e-4a42-9c3d-6f1a2b8c4d51"))
    DreamAmsiProvider final : public IAntimalwareProvider2 {
public:
    DreamAmsiProvider() { AddObject(); }
    ~DreamAmsiProvider() { ReleaseObject(); }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (ppv == nullptr) return E_POINTER;
        *ppv = nullptr;
        if (riid == IID_IUnknown || riid == __uuidof(IAntimalwareProvider) ||
            riid == __uuidof(IAntimalwareProvider2)) {
            *ppv = static_cast<IAntimalwareProvider2*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(InterlockedIncrement(&m_ref));
    }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG value = static_cast<ULONG>(InterlockedDecrement(&m_ref));
        if (value == 0) delete this;
        return value;
    }
    HRESULT STDMETHODCALLTYPE Scan(IAmsiStream* stream, AMSI_RESULT* result) override {
        if (stream == nullptr || result == nullptr) return E_POINTER;
        *result = AMSI_RESULT_NOT_DETECTED;
        std::vector<BYTE> content;
        uint32_t flags = 0;
        if (!ReadContent(stream, &content, &flags)) return S_OK;
        std::wstring name = GetStringAttribute(stream, AMSI_ATTRIBUTE_CONTENT_NAME);
        std::wstring appName = GetStringAttribute(stream, AMSI_ATTRIBUTE_APP_NAME);
        uint64_t session = GetFixedAttribute<ULONGLONG>(stream, AMSI_ATTRIBUTE_SESSION);
        if (ScanContent(content, name, appName, flags, session) == BrokerVerdict::kDetected) {
            *result = AMSI_RESULT_DETECTED;
        }
        return S_OK;
    }
    void STDMETHODCALLTYPE CloseSession(ULONGLONG) override {}
    HRESULT STDMETHODCALLTYPE DisplayName(LPWSTR* displayName) override {
        if (displayName == nullptr) return E_POINTER;
        static wchar_t name[] = L"DreamAV AMSI Provider";
        *displayName = name;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Notify(PVOID buffer, ULONG length, LPCWSTR contentName,
                                     LPCWSTR appName, AMSI_RESULT* result) override {
        if (result == nullptr) return E_POINTER;
        *result = AMSI_RESULT_NOT_DETECTED;
        std::vector<BYTE> content;
        uint32_t flags = 0;
        if (!SampleNotifyBuffer(buffer, length, &content, &flags)) return S_OK;
        std::wstring name = contentName ? contentName : L"";
        std::wstring app = appName ? appName : L"";
        if (ScanContent(content, name, app, flags, 0) == BrokerVerdict::kDetected) {
            *result = AMSI_RESULT_DETECTED;
        }
        return S_OK;
    }
private:
    LONG m_ref = 1;
};

class Factory final : public IClassFactory {
public:
    Factory() { AddObject(); }
    ~Factory() { ReleaseObject(); }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (ppv == nullptr) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_IClassFactory) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(InterlockedIncrement(&m_ref));
    }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG value = static_cast<ULONG>(InterlockedDecrement(&m_ref));
        if (value == 0) delete this;
        return value;
    }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID riid,
                                             void** ppv) override {
        if (ppv == nullptr) return E_POINTER;
        if (outer != nullptr) return CLASS_E_NOAGGREGATION;
        auto* provider = new (std::nothrow) DreamAmsiProvider();
        if (provider == nullptr) return E_OUTOFMEMORY;
        HRESULT hr = provider->QueryInterface(riid, ppv);
        provider->Release();
        return hr;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override {
        if (lock) AddObject(); else ReleaseObject();
        return S_OK;
    }
private:
    LONG m_ref = 1;
};

HRESULT SetKeyString(HKEY key, PCWSTR subkey, PCWSTR value, PCWSTR text) {
    LONG status = RegSetKeyValueW(key, subkey, value, REG_SZ, text,
                                  static_cast<DWORD>((wcslen(text) + 1) * sizeof(wchar_t)));
    return HRESULT_FROM_WIN32(status);
}

std::wstring ClsidString() {
    wchar_t text[40] = {};
    if (StringFromGUID2(__uuidof(DreamAmsiProvider), text, ARRAYSIZE(text)) == 0) {
        return std::wstring();
    }
    return text;
}

std::wstring ModulePath() {
    if (g_module == nullptr) return std::wstring();
    for (DWORD size = 260; size <= 32768; size *= 2) {
        std::vector<wchar_t> buffer(static_cast<size_t>(size) + 1, L'\0');
        DWORD length = GetModuleFileNameW(g_module, buffer.data(), size);
        if (length == 0) return std::wstring();
        if (length < size) return std::wstring(buffer.data(), length);
    }
    return std::wstring();
}

}  // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_module = module;
        DisableThreadLibraryCalls(module);
    }
    return TRUE;
}

STDAPI DllCanUnloadNow() {
    return g_objectCount == 0 ? S_OK : S_FALSE;
}

STDAPI DllGetClassObject(REFCLSID clsid, REFIID riid, void** ppv) {
    if (ppv == nullptr) return E_POINTER;
    *ppv = nullptr;
    if (!IsEqualCLSID(clsid, __uuidof(DreamAmsiProvider))) return CLASS_E_CLASSNOTAVAILABLE;
    if (!IsEqualIID(riid, IID_IClassFactory)) return E_NOINTERFACE;
    auto* factory = new (std::nothrow) Factory();
    if (factory == nullptr) return E_OUTOFMEMORY;
    *ppv = static_cast<IClassFactory*>(factory);
    return S_OK;
}

STDAPI DllRegisterServer() {
    std::wstring modulePath = ModulePath();
    if (modulePath.empty()) return E_UNEXPECTED;
    std::wstring clsid = ClsidString();
    if (clsid.empty()) return E_UNEXPECTED;
    wchar_t keyPath[256] = {};
    HRESULT hr = StringCchPrintfW(keyPath, ARRAYSIZE(keyPath),
                                  L"Software\\Classes\\CLSID\\%s", clsid.c_str());
    if (FAILED(hr)) return hr;
    hr = SetKeyString(HKEY_LOCAL_MACHINE, keyPath, nullptr, kProviderName);
    if (FAILED(hr)) return hr;
    hr = StringCchPrintfW(keyPath, ARRAYSIZE(keyPath),
                          L"Software\\Classes\\CLSID\\%s\\InProcServer32", clsid.c_str());
    if (FAILED(hr)) return hr;
    hr = SetKeyString(HKEY_LOCAL_MACHINE, keyPath, nullptr, modulePath.c_str());
    if (FAILED(hr)) return hr;
    hr = SetKeyString(HKEY_LOCAL_MACHINE, keyPath, L"ThreadingModel", L"Both");
    if (FAILED(hr)) return hr;
    hr = StringCchPrintfW(keyPath, ARRAYSIZE(keyPath),
                          L"Software\\Microsoft\\AMSI\\Providers\\%s", clsid.c_str());
    if (FAILED(hr)) return hr;
    return SetKeyString(HKEY_LOCAL_MACHINE, keyPath, nullptr, kProviderName);
}

STDAPI DllUnregisterServer() {
    std::wstring clsid = ClsidString();
    if (clsid.empty()) return E_UNEXPECTED;
    wchar_t keyPath[256] = {};
    HRESULT hr = StringCchPrintfW(keyPath, ARRAYSIZE(keyPath),
                                  L"Software\\Microsoft\\AMSI\\Providers\\%s", clsid.c_str());
    if (FAILED(hr)) return hr;
    LONG status = RegDeleteTreeW(HKEY_LOCAL_MACHINE, keyPath);
    if (status != NO_ERROR && status != ERROR_PATH_NOT_FOUND) return HRESULT_FROM_WIN32(status);
    hr = StringCchPrintfW(keyPath, ARRAYSIZE(keyPath),
                          L"Software\\Classes\\CLSID\\%s", clsid.c_str());
    if (FAILED(hr)) return hr;
    status = RegDeleteTreeW(HKEY_LOCAL_MACHINE, keyPath);
    if (status != NO_ERROR && status != ERROR_PATH_NOT_FOUND) return HRESULT_FROM_WIN32(status);
    return S_OK;
}