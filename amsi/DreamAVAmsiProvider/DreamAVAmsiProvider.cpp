// DreamAV AMSI Provider (in-process COM server, x64).
//
// The provider is intentionally a thin transport: script content is sent over
// the \\.\pipe\DreamAVAMSI named pipe to the DreamAV broker, which owns the
// scan engine and policy. If the broker is unavailable, the provider returns
// AMSI_RESULT_NOT_DETECTED; it never turns a transport failure into "clean".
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
#include <algorithm>
#include <new>

namespace {

constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\DreamAVAMSI";
constexpr size_t kMaxContent = 8u * 1024u * 1024u;
constexpr wchar_t kProviderName[] = L"DreamAV AMSI Provider";
// Script hosts synchronously wait on Scan/Notify; keep connect and pipe I/O
// budgets strictly bounded so a dead broker cannot hang the host.
constexpr ULONGLONG kConnectBudgetMs = 250;
constexpr ULONGLONG kIoBudgetMs = 1500;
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
};
struct ResponseHeader {
    char magic[4];
    uint32_t version;
    uint32_t status;
    uint32_t scoreMilli;
    uint32_t reasonLen;
};
#pragma pack(pop)

static_assert(sizeof(RequestHeader) == 16, "request header ABI");
static_assert(sizeof(ResponseHeader) == 20, "response header ABI");

void AddObject() { InterlockedIncrement(&g_objectCount); }
void ReleaseObject() { InterlockedDecrement(&g_objectCount); }

DWORD RemainingMs(ULONGLONG deadline) {
    ULONGLONG now = GetTickCount64();
    if (now >= deadline) return 0;
    ULONGLONG remaining = deadline - now;
    return remaining > 0xFFFFFFFFULL ? 0xFFFFFFFFu : static_cast<DWORD>(remaining);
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

bool WideToUtf8(const std::wstring& text, std::string* out) {
    if (text.empty()) {
        out->clear();
        return true;
    }
    int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.c_str(),
                                   static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return false;
    out->resize(static_cast<size_t>(size));
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.c_str(),
                               static_cast<int>(text.size()), &(*out)[0], size,
                               nullptr, nullptr) == size;
}

// Block only when the broker explicitly returns status=1; clean/error/unavailable
// all fail open to NOT_DETECTED.
BrokerVerdict QueryBroker(const std::vector<BYTE>& content, const std::wstring& name) {
    std::string nameUtf8;
    if (!WideToUtf8(name, &nameUtf8)) nameUtf8.clear();
    if (nameUtf8.size() > 1024) nameUtf8.resize(1024);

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
    RequestHeader request{};
    memcpy(request.magic, "DAM1", 4);
    request.version = 1;
    request.contentLen = static_cast<uint32_t>(content.size());
    request.nameLen = static_cast<uint32_t>(nameUtf8.size());
    bool ok = WriteAll(pipe, eventHandle, &request, sizeof(request), ioDeadline) &&
              WriteAll(pipe, eventHandle, content.data(), content.size(), ioDeadline) &&
              WriteAll(pipe, eventHandle, nameUtf8.data(), nameUtf8.size(), ioDeadline);
    ResponseHeader response{};
    ok = ok && ReadAll(pipe, eventHandle, &response, sizeof(response), ioDeadline);
    if (ok && memcmp(response.magic, "DAMR", 4) == 0 && response.version == 1) {
        std::vector<char> reason(std::min<uint32_t>(response.reasonLen, 4096));
        if (!reason.empty()) {
            ok = ReadAll(pipe, eventHandle, reason.data(), reason.size(), ioDeadline);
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

bool ReadContent(IAmsiStream* stream, std::vector<BYTE>* content) {
    ULONGLONG size = GetFixedAttribute<ULONGLONG>(stream, AMSI_ATTRIBUTE_CONTENT_SIZE);
    if (size == 0 || size > kMaxContent) return false;
    PBYTE address = GetFixedAttribute<PBYTE>(stream, AMSI_ATTRIBUTE_CONTENT_ADDRESS);
    if (address != nullptr) {
        content->assign(address, address + static_cast<size_t>(size));
        return true;
    }
    content->reserve(static_cast<size_t>(size));
    BYTE chunk[8192];
    ULONGLONG position = 0;
    while (position < size && content->size() < kMaxContent) {
        ULONG read = 0;
        if (FAILED(stream->Read(position, sizeof(chunk), chunk, &read)) || read == 0) {
            return false;
        }
        size_t remaining = static_cast<size_t>(size - position);
        size_t take = std::min<size_t>(read, remaining);
        content->insert(content->end(), chunk, chunk + take);
        position += take;
    }
    return !content->empty();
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
        std::vector<BYTE> content;
        if (!ReadContent(stream, &content)) {
            *result = AMSI_RESULT_NOT_DETECTED;
            return S_OK;
        }
        std::wstring name = GetStringAttribute(stream, AMSI_ATTRIBUTE_CONTENT_NAME);
        *result = QueryBroker(content, name) == BrokerVerdict::kDetected
                      ? AMSI_RESULT_DETECTED
                      : AMSI_RESULT_NOT_DETECTED;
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
        UNREFERENCED_PARAMETER(appName);
        if (result == nullptr) return E_POINTER;
        if (buffer == nullptr || length == 0 || length > kMaxContent) {
            *result = AMSI_RESULT_NOT_DETECTED;
            return S_OK;
        }
        std::vector<BYTE> content(static_cast<BYTE*>(buffer),
                                  static_cast<BYTE*>(buffer) + length);
        *result = QueryBroker(content, contentName ? contentName : L"") ==
                          BrokerVerdict::kDetected
                      ? AMSI_RESULT_DETECTED : AMSI_RESULT_NOT_DETECTED;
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
    if (g_module == nullptr) return E_UNEXPECTED;
    wchar_t modulePath[MAX_PATH] = {};
    if (GetModuleFileNameW(g_module, modulePath, ARRAYSIZE(modulePath)) == 0 ||
        wcslen(modulePath) >= ARRAYSIZE(modulePath) - 1) {
        return E_UNEXPECTED;
    }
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
    hr = SetKeyString(HKEY_LOCAL_MACHINE, keyPath, nullptr, modulePath);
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
