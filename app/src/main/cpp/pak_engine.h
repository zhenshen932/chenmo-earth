#pragma once
#include "apk_sig.h"
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace shield {

struct PakEntry {
    uint8_t kind = 0; // 0 = HTTP asset, 1 = One-shot Core JS, 2 = Native Vault only
    std::string path;
    uint64_t data_offset = 0;
    uint32_t cipher_len = 0;
    uint32_t plain_len = 0;
    uint8_t nonce[12] = {};
    uint8_t tag[16] = {};
};

class PakEngine {
public:
    static PakEngine& instance();

    bool init();
    bool init_with_apk_path(const std::string& apk_path, const std::string& pkg_name, bool skip_tamper_check = false);

    // Fetch an HTTP-accessible asset (returns false for 404, consumed one-shot JS, or vault-only items).
    bool fetch_http_asset(const std::string& req_path, std::vector<uint8_t>& out_bytes);

    // Authenticated JS -> C++ native bridge call (requires per-launch random bootToken).
    std::string handle_bridge(const std::string& token, int op, const std::string& arg);

    // Expose boot token only for desktop tests (not exposed via JNI).
    const std::string& debug_boot_token() const { return boot_token_; }

private:
    PakEngine() = default;
    ~PakEngine();

    bool init_internal(const ApkInfo& info, bool skip_tamper_check);
    bool decrypt_entry(const PakEntry& e, std::vector<uint8_t>& out_plain) const;
    std::string build_index_html(const std::string& tmpl) const;
    std::string random_hex(size_t nbytes) const;

    mutable std::mutex mu_;
    bool ready_ = false;
    int apk_fd_ = -1;
    uint64_t pak_base_ = 0;
    uint64_t pak_size_ = 0;
    uint8_t k_pak_[32] = {};
    uint8_t k_vault_[32] = {};

    std::unordered_map<std::string, PakEntry> entries_;

    // Per-launch random session token + one-shot core JS route table
    std::string boot_token_;
    struct OneShotSlot {
        std::string slug;        // e.g. "__s/<32hex>.js"
        std::string real_path;   // e.g. "js/bundle.js"
        bool consumed = false;
    };
    OneShotSlot slots_[4]; // 0=loader.js, 1=picker.js, 2=js/bundle.js, 3=game.js

    // Cached vault JSON (decrypted in native memory only, never exposed via HTTP)
    std::unordered_map<std::string, std::string> vault_cache_;
};

} // namespace shield
