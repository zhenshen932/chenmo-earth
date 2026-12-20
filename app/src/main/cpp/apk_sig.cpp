#include "apk_sig.h"
#include "crypto.h"
#include "obf_str.h"
#include "raw_syscall.h"
#include <cstring>
#include <vector>

namespace shield {

static inline uint16_t rd16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

static inline uint32_t rd32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

static inline uint64_t rd64(const uint8_t* p) {
    return static_cast<uint64_t>(rd32(p)) | (static_cast<uint64_t>(rd32(p + 4)) << 32);
}

static std::string read_self_pkg_name() {
    int fd = sys::open_ro(OBF("/proc/self/cmdline").c_str());
    if (fd < 0) return {};
    char buf[256] = {0};
    ssize_t n = sys::read_fd(fd, buf, sizeof(buf) - 1);
    sys::close_fd(fd);
    if (n <= 0) return {};
    std::string s(buf); // stops at first NUL
    size_t colon = s.find(':');
    if (colon != std::string::npos) s.resize(colon);
    return s;
}

static std::string find_base_apk_path(const std::string& pkg_name) {
    int fd = sys::open_ro(OBF("/proc/self/maps").c_str());
    if (fd < 0) return {};

    std::string suffix_apk = OBF(".apk");
    std::string base_name = OBF("/base.apk");
    std::string data_prefix = OBF("/data/");

    std::string content;
    char buf[4096];
    while (true) {
        ssize_t n = sys::read_fd(fd, buf, sizeof(buf));
        if (n <= 0) break;
        content.append(buf, static_cast<size_t>(n));
        if (content.size() > 4 * 1024 * 1024) break;
    }
    sys::close_fd(fd);

    std::string best;
    size_t start = 0;
    while (start < content.size()) {
        size_t end = content.find('\n', start);
        if (end == std::string::npos) end = content.size();
        size_t slash = content.find('/', start);
        if (slash != std::string::npos && slash < end) {
            std::string path = content.substr(slash, end - slash);
            while (!path.empty() && (path.back() == '\r' || path.back() == ' ')) path.pop_back();
            if (path.size() >= suffix_apk.size() &&
                path.compare(path.size() - suffix_apk.size(), suffix_apk.size(), suffix_apk) == 0) {
                bool has_pkg = (!pkg_name.empty() && path.find(pkg_name) != std::string::npos);
                bool is_base = (path.size() >= base_name.size() &&
                                path.compare(path.size() - base_name.size(), base_name.size(), base_name) == 0);
                if (has_pkg && is_base) {
                    return path;
                }
                if (has_pkg && best.empty()) {
                    best = path;
                } else if (is_base && path.compare(0, data_prefix.size(), data_prefix) == 0 && best.empty()) {
                    best = path;
                }
            }
        }
        start = end + 1;
    }
    return best;
}

// Parse APK Signature Scheme v2 (0x7109871a) or v3 (0xf05368c0) signer block
// to extract first signer's first X.509 DER certificate and hash it with SHA-256.
static bool parse_v2_v3_cert_sha256(const uint8_t* val, size_t len, uint8_t out_sha256[32]) {
    if (len < 4) return false;
    uint32_t signers_len = rd32(val);
    if (4ULL + signers_len > len || signers_len < 4) return false;

    const uint8_t* p = val + 4;
    uint32_t signer_len = rd32(p);
    if (4ULL + signer_len > signers_len || signer_len < 4) return false;

    const uint8_t* signer = p + 4;
    uint32_t signed_data_len = rd32(signer);
    if (4ULL + signed_data_len > signer_len || signed_data_len < 8) return false;

    const uint8_t* sd = signer + 4;
    size_t sd_off = 0;

    // 1. Skip digests length-prefixed sequence
    if (sd_off + 4 > signed_data_len) return false;
    uint32_t digests_len = rd32(sd + sd_off);
    sd_off += 4;
    if (sd_off + digests_len > signed_data_len) return false;
    sd_off += digests_len;

    // 2. Read certificates length-prefixed sequence
    if (sd_off + 4 > signed_data_len) return false;
    uint32_t certs_len = rd32(sd + sd_off);
    sd_off += 4;
    if (sd_off + certs_len > signed_data_len || certs_len < 4) return false;

    const uint8_t* certs = sd + sd_off;
    uint32_t cert_len = rd32(certs);
    if (4ULL + cert_len > certs_len || cert_len == 0) return false;

    Sha256::hash(certs + 4, cert_len, out_sha256);
    return true;
}

static bool extract_apk_sig_and_pak(int fd, uint64_t file_size, uint8_t cert_sha256[32],
                                    uint64_t& pak_offset, uint64_t& pak_size) {
    if (file_size < 22) return false;

    // 1. Locate ZIP EOCD
    size_t tail_len = (file_size > 65557ULL) ? 65557U : static_cast<size_t>(file_size);
    uint64_t tail_off = file_size - tail_len;
    std::vector<uint8_t> tail(tail_len);
    if (!sys::pread_exact(fd, tail.data(), tail_len, static_cast<int64_t>(tail_off))) {
        return false;
    }

    size_t eocd_pos = static_cast<size_t>(-1);
    for (size_t i = tail_len - 22; ; --i) {
        if (tail[i] == 0x50 && tail[i + 1] == 0x4b &&
            tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
            uint16_t comment_len = rd16(tail.data() + i + 20);
            if (i + 22 + comment_len == tail_len) {
                eocd_pos = i;
                break;
            }
        }
        if (i == 0) break;
    }
    if (eocd_pos == static_cast<size_t>(-1)) return false;

    uint32_t cd_size = rd32(tail.data() + eocd_pos + 12);
    uint32_t cd_offset = rd32(tail.data() + eocd_pos + 16);
    if (static_cast<uint64_t>(cd_offset) + cd_size > file_size) return false;

    // 2. Parse APK Signing Block immediately preceding Central Directory
    if (cd_offset < 32) return false;
    uint8_t footer[24];
    if (!sys::pread_exact(fd, footer, 24, static_cast<int64_t>(cd_offset - 24))) {
        return false;
    }
    std::string magic = OBF("APK Sig Block 42");
    if (std::memcmp(footer + 8, magic.data(), 16) != 0) {
        return false;
    }

    uint64_t block_size_footer = rd64(footer);
    if (block_size_footer < 24 || block_size_footer + 8 > cd_offset || block_size_footer > (16ULL * 1024 * 1024)) {
        return false;
    }
    uint64_t block_start = cd_offset - block_size_footer - 8;
    uint8_t hdr_size_buf[8];
    if (!sys::pread_exact(fd, hdr_size_buf, 8, static_cast<int64_t>(block_start))) {
        return false;
    }
    if (rd64(hdr_size_buf) != block_size_footer) {
        return false;
    }

    size_t pairs_len = static_cast<size_t>(block_size_footer - 24);
    std::vector<uint8_t> pairs(pairs_len);
    if (!sys::pread_exact(fd, pairs.data(), pairs_len, static_cast<int64_t>(block_start + 8))) {
        return false;
    }

    bool got_v2 = false;
    bool got_v3 = false;
    uint8_t v2_hash[32] = {0};
    uint8_t v3_hash[32] = {0};

    size_t pos = 0;
    while (pos + 12 <= pairs_len) {
        uint64_t plen = rd64(pairs.data() + pos);
        pos += 8;
        if (plen < 4 || pos + plen > pairs_len) break;
        uint32_t pid = rd32(pairs.data() + pos);
        const uint8_t* pval = pairs.data() + pos + 4;
        size_t pval_len = static_cast<size_t>(plen - 4);
        if (pid == 0x7109871au && !got_v2) {
            got_v2 = parse_v2_v3_cert_sha256(pval, pval_len, v2_hash);
        } else if (pid == 0xf05368c0u && !got_v3) {
            got_v3 = parse_v2_v3_cert_sha256(pval, pval_len, v3_hash);
        }
        pos += static_cast<size_t>(plen);
    }

    if (got_v2) {
        std::memcpy(cert_sha256, v2_hash, 32);
    } else if (got_v3) {
        std::memcpy(cert_sha256, v3_hash, 32);
    } else {
        return false;
    }

    // 3. Locate uncompressed assets/core.pak inside the EXACT SAME APK fd
    std::vector<uint8_t> cd(cd_size);
    if (!sys::pread_exact(fd, cd.data(), cd_size, static_cast<int64_t>(cd_offset))) {
        return false;
    }

    std::string target = OBF("assets/core.pak");
    size_t cpos = 0;
    bool found_pak = false;
    while (cpos + 46 <= cd_size) {
        if (rd32(cd.data() + cpos) != 0x02014b50u) break;
        uint16_t method = rd16(cd.data() + cpos + 10);
        uint32_t comp_size = rd32(cd.data() + cpos + 20);
        uint32_t uncomp_size = rd32(cd.data() + cpos + 24);
        uint16_t name_len = rd16(cd.data() + cpos + 28);
        uint16_t extra_len = rd16(cd.data() + cpos + 30);
        uint16_t comment_len = rd16(cd.data() + cpos + 32);
        uint32_t lfh_off = rd32(cd.data() + cpos + 42);
        if (cpos + 46 + name_len > cd_size) break;

        if (name_len == target.size() &&
            std::memcmp(cd.data() + cpos + 46, target.data(), name_len) == 0) {
            // Must be STORED (method == 0) for direct zero-copy pread streaming
            if (method != 0 || comp_size != uncomp_size) return false;
            uint8_t lfh[30];
            if (!sys::pread_exact(fd, lfh, 30, static_cast<int64_t>(lfh_off))) return false;
            if (rd32(lfh) != 0x04034b50u) return false;
            uint16_t l_name = rd16(lfh + 26);
            uint16_t l_extra = rd16(lfh + 28);
            uint64_t data_off = static_cast<uint64_t>(lfh_off) + 30ULL + l_name + l_extra;
            if (data_off + comp_size > file_size) return false;
            pak_offset = data_off;
            pak_size = comp_size;
            found_pak = true;
            break;
        }
        cpos += 46U + name_len + extra_len + comment_len;
    }

    return found_pak;
}

bool inspect_apk_at_path(const std::string& apk_path, const std::string& pkg_name, ApkInfo& out) {
    int fd = sys::open_ro(apk_path.c_str());
    if (fd < 0) return false;
    struct stat st{};
    if (sys::fstat_fd(fd, &st) != 0 || st.st_size <= 0) {
        sys::close_fd(fd);
        return false;
    }
    uint64_t pak_off = 0, pak_sz = 0;
    uint8_t cert_hash[32] = {0};
    if (!extract_apk_sig_and_pak(fd, static_cast<uint64_t>(st.st_size), cert_hash, pak_off, pak_sz)) {
        sys::close_fd(fd);
        return false;
    }
    out.fd = fd;
    out.pkg_name = pkg_name;
    std::memcpy(out.cert_sha256, cert_hash, 32);
    out.pak_offset = pak_off;
    out.pak_size = pak_sz;
    return true;
}

bool inspect_self_apk(ApkInfo& out) {
    std::string pkg = read_self_pkg_name();
    std::string apk_path = find_base_apk_path(pkg);
    if (apk_path.empty()) return false;
    return inspect_apk_at_path(apk_path, pkg, out);
}

} // namespace shield
