// DreamAV Native API Hook - v1.1 authenticated internal protocol client.
#pragma once

#include <windows.h>

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

struct LoaderClientConfig {
    std::wstring pipe_name;
    std::string peer_id;
    std::vector<uint8_t> secret;
    int timeout_ms = 150;
    int connect_timeout_ms = 500;
    int reconnect_interval_ms = 1000;
    bool fail_closed = false;
};

struct LoaderClientStats {
    uint64_t calls = 0;
    uint64_t allows = 0;
    uint64_t blocks = 0;
    uint64_t protocol_errors = 0;
    uint64_t connect_failures = 0;
};

class LoaderClient {
public:
    LoaderClient() = default;
    ~LoaderClient();

    LoaderClient(const LoaderClient&) = delete;
    LoaderClient& operator=(const LoaderClient&) = delete;

    void Configure(const LoaderClientConfig& config);
    bool Connect(std::string* error = nullptr);
    void Close();
    bool connected() const { return pipe_ != INVALID_HANDLE_VALUE; }

    // Synchronously evaluates an API call. Returns true when the loader answered
    // (block receives decision.block). Returns false on protocol/IPC errors.
    bool Evaluate(const std::string& event_json, bool* block, std::string* error = nullptr);

    LoaderClientStats stats() const;

private:
    bool EnsureConnected(std::string* error);
    bool Handshake(std::string* error);
    bool SendPayload(const std::string& payload, uint32_t seq, const uint8_t* key,
                     bool hello_frame, std::string* error);
    bool ReceivePayload(std::string* payload, uint32_t* seq, const uint8_t* key,
                        uint32_t max_bytes, std::string* error, bool exact_seq,
                        uint32_t expected_seq);
    bool Hmac(const uint8_t* key, size_t key_len, const uint8_t* data, size_t data_len,
              uint8_t out[32]) const;
    bool EnsureHmacReady();

    LoaderClientConfig config_;
    mutable std::mutex mutex_;
    HANDLE pipe_ = INVALID_HANDLE_VALUE;
    void* hmac_alg_ = nullptr;
    std::vector<uint8_t> key_c2s_;
    std::vector<uint8_t> key_s2c_;
    uint32_t send_seq_ = 0;
    uint32_t recv_seq_ = 0;
    uint64_t request_counter_ = 0;
    ULONGLONG last_connect_attempt_ = 0;
    LoaderClientStats stats_{};
};