// DreamAV Native API Hook - v1.1 authenticated internal protocol client.
#include "loader_client.h"

#include <bcrypt.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

namespace {

constexpr uint32_t kHeaderBytes = 40;
constexpr uint32_t kMaxFrame = 1024 * 1024;
constexpr uint32_t kMaxHandshake = 64 * 1024;

std::string HexEncode(const uint8_t* data, size_t size) {
    static const char kHex[] = "0123456789abcdef";
    std::string result;
    result.resize(size * 2);
    for (size_t i = 0; i < size; ++i) {
        result[i * 2] = kHex[(data[i] >> 4) & 0x0F];
        result[i * 2 + 1] = kHex[data[i] & 0x0F];
    }
    return result;
}

void PutBe32(uint8_t* out, uint32_t value) {
    out[0] = static_cast<uint8_t>((value >> 24) & 0xFF);
    out[1] = static_cast<uint8_t>((value >> 16) & 0xFF);
    out[2] = static_cast<uint8_t>((value >> 8) & 0xFF);
    out[3] = static_cast<uint8_t>(value & 0xFF);
}

uint32_t GetBe32(const uint8_t* in) {
    return (static_cast<uint32_t>(in[0]) << 24)
         | (static_cast<uint32_t>(in[1]) << 16)
         | (static_cast<uint32_t>(in[2]) << 8)
         | static_cast<uint32_t>(in[3]);
}

bool ConstantTimeEqual(const uint8_t* a, const uint8_t* b, size_t size) {
    uint8_t diff = 0;
    for (size_t i = 0; i < size; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

bool ConstantTimeEqualText(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) {
        return false;
    }
    return ConstantTimeEqual(reinterpret_cast<const uint8_t*>(a.data()),
                             reinterpret_cast<const uint8_t*>(b.data()), a.size());
}

bool ReadExactPipe(HANDLE pipe, uint8_t* buffer, size_t size, int timeout_ms) {
    size_t received = 0;
    const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(timeout_ms);
    while (received < size) {
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (ov.hEvent == nullptr) {
            return false;
        }
        DWORD got = 0;
        BOOL ok = ReadFile(pipe, buffer + received, static_cast<DWORD>(size - received), &got, &ov);
        if (!ok) {
            const DWORD error = GetLastError();
            if (error != ERROR_IO_PENDING) {
                CloseHandle(ov.hEvent);
                return false;
            }
            const ULONGLONG now = GetTickCount64();
            const DWORD remain = now < deadline ? static_cast<DWORD>(deadline - now) : 0;
            if (WaitForSingleObject(ov.hEvent, remain) != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &ov);
                WaitForSingleObject(ov.hEvent, 50);
                CloseHandle(ov.hEvent);
                return false;
            }
            if (!GetOverlappedResult(pipe, &ov, &got, FALSE)) {
                CloseHandle(ov.hEvent);
                return false;
            }
        }
        CloseHandle(ov.hEvent);
        if (got == 0) {
            return false;
        }
        received += got;
    }
    return true;
}

bool WriteExactPipe(HANDLE pipe, const uint8_t* buffer, size_t size, int timeout_ms) {
    size_t sent = 0;
    const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(timeout_ms);
    while (sent < size) {
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (ov.hEvent == nullptr) {
            return false;
        }
        DWORD wrote = 0;
        BOOL ok = WriteFile(pipe, buffer + sent, static_cast<DWORD>(size - sent), &wrote, &ov);
        if (!ok) {
            const DWORD error = GetLastError();
            if (error != ERROR_IO_PENDING) {
                CloseHandle(ov.hEvent);
                return false;
            }
            const ULONGLONG now = GetTickCount64();
            const DWORD remain = now < deadline ? static_cast<DWORD>(deadline - now) : 0;
            if (WaitForSingleObject(ov.hEvent, remain) != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &ov);
                WaitForSingleObject(ov.hEvent, 50);
                CloseHandle(ov.hEvent);
                return false;
            }
            if (!GetOverlappedResult(pipe, &ov, &wrote, FALSE)) {
                CloseHandle(ov.hEvent);
                return false;
            }
        }
        CloseHandle(ov.hEvent);
        if (wrote == 0) {
            return false;
        }
        sent += wrote;
    }
    return true;
}

// Minimal JSON scanners for the fixed response shapes from the loader.
bool IsJsonSpace(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r';
}

// Returns the offset of the first character of a top-level/object member value
// for `key`, or npos. Verifies the quoted token is actually an object key so a
// string value like "action":"block" is never mistaken for the key "block".
size_t FindJsonValueStart(const std::string& json, const std::string& key, size_t start = 0) {
    const std::string needle = "\"" + key + "\"";
    size_t search = start;
    while (search < json.size()) {
        const size_t pos = json.find(needle, search);
        if (pos == std::string::npos) {
            return std::string::npos;
        }
        size_t prev = pos;
        while (prev > start && IsJsonSpace(json[prev - 1])) {
            --prev;
        }
        const bool prev_ok = prev > start && (json[prev - 1] == '{' || json[prev - 1] == ',');
        size_t after = pos + needle.size();
        while (after < json.size() && IsJsonSpace(json[after])) {
            ++after;
        }
        if (prev_ok && after < json.size() && json[after] == ':') {
            ++after;
            while (after < json.size() && IsJsonSpace(json[after])) {
                ++after;
            }
            return after;
        }
        search = pos + needle.size();
    }
    return std::string::npos;
}

bool JsonFindString(const std::string& json, const std::string& key, std::string* out,
                    size_t start = 0) {
    size_t pos = FindJsonValueStart(json, key, start);
    if (pos == std::string::npos || pos >= json.size() || json[pos] != '"') {
        return false;
    }
    ++pos;
    std::string result;
    while (pos < json.size()) {
        const char ch = json[pos++];
        if (ch == '"') {
            *out = result;
            return true;
        }
        if (ch == '\\') {
            if (pos >= json.size()) {
                return false;
            }
            const char esc = json[pos++];
            switch (esc) {
                case '"': result.push_back('"'); break;
                case '\\': result.push_back('\\'); break;
                case '/': result.push_back('/'); break;
                case 'n': result.push_back('\n'); break;
                case 'r': result.push_back('\r'); break;
                case 't': result.push_back('\t'); break;
                default: result.push_back(esc); break;
            }
        } else {
            result.push_back(ch);
        }
    }
    return false;
}

bool JsonFindBool(const std::string& json, const std::string& key, bool* out, size_t start = 0) {
    const size_t pos = FindJsonValueStart(json, key, start);
    if (pos == std::string::npos) {
        return false;
    }
    if (json.compare(pos, 4, "true") == 0) {
        *out = true;
        return true;
    }
    if (json.compare(pos, 5, "false") == 0) {
        *out = false;
        return true;
    }
    return false;
}

bool JsonIsError(const std::string& json) {
    std::string type;
    if (JsonFindString(json, "type", &type) && type == "error") {
        return true;
    }
    bool ok = true;
    if (JsonFindBool(json, "ok", &ok, 0) && !ok) {
        return true;
    }
    return false;
}

bool ClientDebugEnabled() {
    static int cached = -1;
    if (cached < 0) {
        cached = GetEnvironmentVariableW(L"DREAMAV_API_HOOK_DEBUG", nullptr, 0) > 0 ? 1 : 0;
    }
    return cached != 0;
}

void ClientDebug(const char* message) {
    if (ClientDebugEnabled()) {
        std::fprintf(stderr, "[loader-client] %s\n", message);
        std::fflush(stderr);
    }
}

} // namespace

LoaderClient::~LoaderClient() {
    Close();
    std::lock_guard<std::mutex> lock(mutex_);
    if (hmac_alg_ != nullptr) {
        BCryptCloseAlgorithmProvider(hmac_alg_, 0);
        hmac_alg_ = nullptr;
    }
}

void LoaderClient::Configure(const LoaderClientConfig& config) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (pipe_ != INVALID_HANDLE_VALUE) {
        CloseHandle(pipe_);
        pipe_ = INVALID_HANDLE_VALUE;
    }
    key_c2s_.clear();
    key_s2c_.clear();
    send_seq_ = 0;
    recv_seq_ = 0;
    last_connect_attempt_ = 0;
    config_ = config;
    if (config_.timeout_ms < 10) {
        config_.timeout_ms = 10;
    }
    if (config_.timeout_ms > 5000) {
        config_.timeout_ms = 5000;
    }
    if (config_.connect_timeout_ms < 50) {
        config_.connect_timeout_ms = 50;
    }
    if (config_.reconnect_interval_ms < 100) {
        config_.reconnect_interval_ms = 100;
    }
}

void LoaderClient::Close() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (pipe_ != INVALID_HANDLE_VALUE) {
        CloseHandle(pipe_);
        pipe_ = INVALID_HANDLE_VALUE;
    }
    key_c2s_.clear();
    key_s2c_.clear();
    send_seq_ = 0;
    recv_seq_ = 0;
    last_connect_attempt_ = 0;
}

bool LoaderClient::EnsureHmacReady() {
    if (hmac_alg_ != nullptr) {
        return true;
    }
    BCRYPT_ALG_HANDLE handle = nullptr;
    if (BCryptOpenAlgorithmProvider(&handle, BCRYPT_SHA256_ALGORITHM, nullptr,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        return false;
    }
    hmac_alg_ = handle;
    return true;
}

bool LoaderClient::Hmac(const uint8_t* key, size_t key_len, const uint8_t* data,
                        size_t data_len, uint8_t out[32]) const {
    BCRYPT_ALG_HANDLE alg = reinterpret_cast<BCRYPT_ALG_HANDLE>(hmac_alg_);
    if (alg == nullptr) {
        return false;
    }
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptCreateHash(alg, &hash, nullptr, 0, const_cast<PUCHAR>(key),
                         static_cast<ULONG>(key_len), 0) != 0) {
        return false;
    }
    bool ok = true;
    if (data_len > 0) {
        ok = BCryptHashData(hash, const_cast<PUCHAR>(data),
                            static_cast<ULONG>(data_len), 0) == 0;
    }
    if (ok) {
        ok = BCryptFinishHash(hash, out, 32, 0) == 0;
    }
    BCryptDestroyHash(hash);
    return ok;
}

bool LoaderClient::SendPayload(const std::string& payload, uint32_t seq, const uint8_t* key,
                               bool hello_frame, std::string* error) {
    if (payload.size() > kMaxFrame) {
        if (error) *error = "payload too large";
        return false;
    }
    std::vector<uint8_t> frame(kHeaderBytes + payload.size(), 0);
    PutBe32(frame.data(), static_cast<uint32_t>(payload.size()));
    PutBe32(frame.data() + 4, seq);
    if (!hello_frame) {
        std::vector<uint8_t> mac_input(8 + payload.size());
        std::memcpy(mac_input.data(), frame.data() + 4, 4);
        std::memcpy(mac_input.data() + 4, frame.data(), 4);
        std::memcpy(mac_input.data() + 8, payload.data(), payload.size());
        uint8_t mac[32]{};
        if (!Hmac(key, 32, mac_input.data(), mac_input.size(), mac)) {
            if (error) *error = "hmac unavailable";
            return false;
        }
        std::memcpy(frame.data() + 8, mac, 32);
    }
    std::memcpy(frame.data() + kHeaderBytes, payload.data(), payload.size());
    if (!WriteExactPipe(pipe_, frame.data(), frame.size(), config_.timeout_ms)) {
        if (error) *error = "pipe write failed";
        return false;
    }
    return true;
}

bool LoaderClient::ReceivePayload(std::string* payload, uint32_t* seq, const uint8_t* key,
                                  uint32_t max_bytes, std::string* error, bool exact_seq,
                                  uint32_t expected_seq) {
    uint8_t header[kHeaderBytes]{};
    if (!ReadExactPipe(pipe_, header, kHeaderBytes, config_.timeout_ms)) {
        if (error) *error = "pipe read header failed";
        return false;
    }
    const uint32_t length = GetBe32(header);
    const uint32_t received_seq = GetBe32(header + 4);
    if (length > max_bytes || length > kMaxFrame) {
        if (error) *error = "frame length exceeds limit";
        return false;
    }
    std::string body(length, '\0');
    if (length > 0 && !ReadExactPipe(pipe_, reinterpret_cast<uint8_t*>(body.data()), length,
                                     config_.timeout_ms)) {
        if (error) *error = "pipe read body failed";
        return false;
    }
    std::vector<uint8_t> mac_input(8 + length);
    std::memcpy(mac_input.data(), header + 4, 4);
    std::memcpy(mac_input.data() + 4, header, 4);
    if (length > 0) {
        std::memcpy(mac_input.data() + 8, body.data(), length);
    }
    uint8_t expected[32]{};
    if (!Hmac(key, 32, mac_input.data(), mac_input.size(), expected)) {
        if (error) *error = "hmac unavailable";
        return false;
    }
    if (!ConstantTimeEqual(expected, header + 8, 32)) {
        if (error) *error = "frame authentication failed";
        return false;
    }
    if (exact_seq && received_seq != expected_seq) {
        if (error) *error = "frame sequence mismatch";
        return false;
    }
    *seq = received_seq;
    *payload = std::move(body);
    return true;
}

bool LoaderClient::Handshake(std::string* error) {
    if (config_.secret.empty() || config_.peer_id.empty() || config_.pipe_name.empty()) {
        if (error) *error = "incomplete loader client config";
        return false;
    }
    if (!EnsureHmacReady()) {
        if (error) *error = "bcrypt init failed";
        return false;
    }
    uint8_t nonce_bytes[16]{};
    if (BCryptGenRandom(nullptr, nonce_bytes, sizeof(nonce_bytes),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        if (error) *error = "random nonce failed";
        return false;
    }
    std::string nonce_c = HexEncode(nonce_bytes, sizeof(nonce_bytes));
    const std::string hello_id = "nh-hello-" + std::to_string(GetCurrentProcessId());
    std::string escaped_peer;
    for (char ch : config_.peer_id) {
        if (ch == '"' || ch == '\\') {
            escaped_peer.push_back('\\');
        }
        escaped_peer.push_back(ch);
    }
    std::string hello = "{\"v\":\"1.1\",\"type\":\"request\",\"id\":\"" + hello_id
        + "\",\"method\":\"session.hello\",\"params\":{\"client\":{\"peer_id\":\"" + escaped_peer
        + "\",\"name\":\"DreamAV Native API Hook\",\"version\":\"1.0.0\",\"nonce_c\":\""
        + nonce_c + "\"},\"protocol\":{\"min\":\"1.1\",\"max\":\"1.1\"},"
          "\"capabilities\":[\"api_guard.evaluate\"]}}";

    uint8_t preauth_bytes[32]{};
    const char* pre_ctx = "dreamav-pre-v1";
    if (!Hmac(config_.secret.data(), config_.secret.size(),
              reinterpret_cast<const uint8_t*>(pre_ctx), std::strlen(pre_ctx), preauth_bytes)) {
        if (error) *error = "preauth key failed";
        return false;
    }
    if (!SendPayload(hello, 0, nullptr, true, error)) {
        return false;
    }
    std::string challenge;
    uint32_t seq = 0;
    if (!ReceivePayload(&challenge, &seq, preauth_bytes, kMaxHandshake, error, true, 0)) {
        return false;
    }
    if (JsonIsError(challenge)) {
        if (error) *error = "handshake rejected";
        return false;
    }
    std::string reply_to;
    std::string session_id;
    std::string nonce_s;
    std::string protocol;
    if (!JsonFindString(challenge, "reply_to", &reply_to) || reply_to != hello_id
        || !JsonFindString(challenge, "session_id", &session_id) || session_id.empty()
        || !JsonFindString(challenge, "nonce_s", &nonce_s) || nonce_s.empty()
        || !JsonFindString(challenge, "protocol", &protocol) || protocol != "1.1") {
        if (error) *error = "invalid handshake challenge";
        return false;
    }
    const std::string auth_id = "nh-auth-" + std::to_string(GetCurrentProcessId());
    auto client_proof = [&]() -> std::string {
        std::string message = "dreamav-auth-v1\n" + config_.peer_id + "\n" + nonce_c + "\n"
                            + nonce_s + "\n" + session_id;
        uint8_t mac[32]{};
        if (!Hmac(config_.secret.data(), config_.secret.size(),
                  reinterpret_cast<const uint8_t*>(message.data()), message.size(), mac)) {
            return std::string();
        }
        return HexEncode(mac, 32);
    }();
    if (client_proof.empty()) {
        if (error) *error = "auth proof failed";
        return false;
    }
    std::string auth = "{\"v\":\"1.1\",\"type\":\"request\",\"id\":\"" + auth_id
        + "\",\"method\":\"session.authenticate\",\"params\":{\"proof\":\"" + client_proof + "\"}}";
    if (!SendPayload(auth, 1, preauth_bytes, false, error)) {
        return false;
    }
    std::string ready;
    if (!ReceivePayload(&ready, &seq, preauth_bytes, kMaxHandshake, error, true, 1)) {
        return false;
    }
    if (JsonIsError(ready)) {
        if (error) *error = "authentication rejected";
        return false;
    }
    std::string ready_reply;
    std::string ready_session;
    std::string server_proof;
    if (!JsonFindString(ready, "reply_to", &ready_reply) || ready_reply != auth_id
        || !JsonFindString(ready, "session_id", &ready_session) || ready_session != session_id
        || !JsonFindString(ready, "server_proof", &server_proof)) {
        if (error) *error = "invalid session.ready";
        return false;
    }
    const std::string server_message = "dreamav-auth-s2c-v1\n" + config_.peer_id + "\n" + nonce_c
                                     + "\n" + nonce_s + "\n" + session_id;
    uint8_t expected_server[32]{};
    if (!Hmac(config_.secret.data(), config_.secret.size(),
              reinterpret_cast<const uint8_t*>(server_message.data()), server_message.size(),
              expected_server)) {
        if (error) *error = "server proof hmac failed";
        return false;
    }
    if (!ConstantTimeEqualText(HexEncode(expected_server, 32), server_proof)) {
        if (error) *error = "server proof verification failed";
        return false;
    }
    // v1.1 session key derivation.
    const std::string root_message = "dreamav-v11-kdf\n" + session_id + "\n" + nonce_c + "\n" + nonce_s;
    uint8_t root[32]{};
    if (!Hmac(config_.secret.data(), config_.secret.size(),
              reinterpret_cast<const uint8_t*>(root_message.data()), root_message.size(), root)) {
        if (error) *error = "session key derivation failed";
        return false;
    }
    auto derive = [&](const char* context) -> std::vector<uint8_t> {
        std::string message = std::string(context) + "-v11\n" + session_id;
        std::vector<uint8_t> output(32, 0);
        if (!Hmac(root, 32, reinterpret_cast<const uint8_t*>(message.data()), message.size(),
                  output.data())) {
            output.clear();
        }
        return output;
    };
    key_c2s_ = derive("dreamav-c2s-v1");
    key_s2c_ = derive("dreamav-s2c-v1");
    if (key_c2s_.size() != 32 || key_s2c_.size() != 32) {
        if (error) *error = "directional key derivation failed";
        return false;
    }
    send_seq_ = 0;
    recv_seq_ = 0;
    return true;
}

bool LoaderClient::Connect(std::string* error) {
    if (pipe_ != INVALID_HANDLE_VALUE) {
        return true;
    }
    const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(config_.connect_timeout_ms);
    while (true) {
        pipe_ = CreateFileW(config_.pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                            OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        if (pipe_ != INVALID_HANDLE_VALUE) {
            break;
        }
        const DWORD err = GetLastError();
        if (err != ERROR_PIPE_BUSY && err != ERROR_FILE_NOT_FOUND) {
            break;
        }
        if (GetTickCount64() >= deadline) {
            break;
        }
        WaitNamedPipeW(config_.pipe_name.c_str(), 50);
        if (GetTickCount64() >= deadline) {
            break;
        }
    }
    if (pipe_ == INVALID_HANDLE_VALUE) {
        ++stats_.connect_failures;
        if (error) *error = "named pipe unavailable";
        return false;
    }
    std::string hs_error;
    if (!Handshake(&hs_error)) {
        CloseHandle(pipe_);
        pipe_ = INVALID_HANDLE_VALUE;
        key_c2s_.clear();
        key_s2c_.clear();
        ++stats_.connect_failures;
        ++stats_.protocol_errors;
        if (error) *error = hs_error;
        return false;
    }
    return true;
}

bool LoaderClient::EnsureConnected(std::string* error) {
    if (pipe_ != INVALID_HANDLE_VALUE) {
        return true;
    }
    const ULONGLONG now = GetTickCount64();
    if (last_connect_attempt_ != 0
        && now - last_connect_attempt_ < static_cast<ULONGLONG>(config_.reconnect_interval_ms)) {
        if (error) *error = "loader connection unavailable";
        return false;
    }
    const bool connected = Connect(error);
    // Record completion time of a failed attempt so a burst of intercepted API
    // calls does not each pay connect_timeout_ms while the loader is offline.
    last_connect_attempt_ = connected ? 0 : GetTickCount64();
    return connected;
}

bool LoaderClient::Evaluate(const std::string& event_json, bool* block, std::string* error) {
    if (block != nullptr) {
        *block = false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    ++stats_.calls;
    if (pipe_ == INVALID_HANDLE_VALUE) {
        std::string connect_error;
        if (!EnsureConnected(&connect_error)) {
            if (error) *error = connect_error;
            return false;
        }
    }
    const uint64_t counter = ++request_counter_;
    const std::string request_id = "nh-eval-" + std::to_string(counter);
    std::string request = "{\"v\":\"1.1\",\"type\":\"request\",\"id\":\"" + request_id
        + "\",\"method\":\"api_guard.evaluate\",\"params\":{\"event\":" + event_json
        + ",\"synchronous\":true}}";
    uint32_t seq = send_seq_++;
    if (!SendPayload(request, seq, key_c2s_.data(), false, error)) {
        ++stats_.protocol_errors;
        ClientDebug(error != nullptr ? error->c_str() : "send failed");
        if (pipe_ != INVALID_HANDLE_VALUE) {
            CloseHandle(pipe_);
        }
        pipe_ = INVALID_HANDLE_VALUE;
        return false;
    }
    std::string response;
    uint32_t response_seq = 0;
    const uint32_t expected_seq = recv_seq_;
    if (!ReceivePayload(&response, &response_seq, key_s2c_.data(), kMaxFrame, error, true,
                        expected_seq)) {
        ++stats_.protocol_errors;
        ClientDebug(error != nullptr ? error->c_str() : "receive failed");
        if (pipe_ != INVALID_HANDLE_VALUE) {
            CloseHandle(pipe_);
        }
        pipe_ = INVALID_HANDLE_VALUE;
        return false;
    }
    ++recv_seq_;
    if (JsonIsError(response)) {
        ++stats_.protocol_errors;
        if (error) *error = "loader returned an error";
        ClientDebug(("loader error: " + response.substr(0, 300)).c_str());
        return false;
    }
    std::string reply_to;
    if (!JsonFindString(response, "reply_to", &reply_to) || reply_to != request_id) {
        ++stats_.protocol_errors;
        if (error) *error = "response reply_to mismatch";
        ClientDebug(("reply mismatch: " + response.substr(0, 300)).c_str());
        return false;
    }
    const size_t decision_pos = FindJsonValueStart(response, "decision", 0);
    bool blocked = false;
    if (decision_pos != std::string::npos) {
        JsonFindBool(response, "block", &blocked, decision_pos);
    }
    if (blocked) {
        ++stats_.blocks;
        ClientDebug("decision block=true");
    } else {
        ++stats_.allows;
        ClientDebug(("decision block=false: " + response.substr(0, 300)).c_str());
    }
    if (block != nullptr) {
        *block = blocked;
    }
    return true;
}

LoaderClientStats LoaderClient::stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return stats_;
}