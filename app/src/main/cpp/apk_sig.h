#pragma once
#include <cstdint>
#include <string>

namespace shield {

struct ApkInfo {
    int fd = -1;                  // Open read-only fd of verified base.apk
    std::string pkg_name;         // Process package name from /proc/self/cmdline
    uint8_t cert_sha256[32] = {}; // SHA-256 of first APK v2/v3 signing cert DER
    uint64_t pak_offset = 0;      // Byte offset of uncompressed assets/core.pak inside fd
    uint64_t pak_size = 0;        // Byte size of assets/core.pak
};

// Opens base.apk via raw Linux syscalls (from /proc/self/maps), parses v2/v3
// APK Signing Block to compute cert_sha256, and locates assets/core.pak in ZIP.
bool inspect_self_apk(ApkInfo& out);

// Direct path inspection helper (also used by desktop unit test harness).
bool inspect_apk_at_path(const std::string& apk_path, const std::string& pkg_name, ApkInfo& out);

} // namespace shield
