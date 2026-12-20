#include "crypto.h"
#include <cstring>
#include <vector>

namespace shield {

void secure_zero(void* ptr, size_t len) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) *p++ = 0;
}

bool ct_memeq(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

static const uint32_t K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

Sha256::Sha256() {
    state_[0] = 0x6a09e667u; state_[1] = 0xbb67ae85u;
    state_[2] = 0x3c6ef372u; state_[3] = 0xa54ff53au;
    state_[4] = 0x510e527fu; state_[5] = 0x9b05688cu;
    state_[6] = 0x1f83d9abu; state_[7] = 0x5be0cd19u;
    bitcount_ = 0;
    buflen_ = 0;
}

void Sha256::transform(const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (uint32_t(block[i * 4]) << 24) | (uint32_t(block[i * 4 + 1]) << 16) |
               (uint32_t(block[i * 4 + 2]) << 8) | uint32_t(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
    uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
    state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
}

void Sha256::update(const uint8_t* data, size_t len) {
    if (!len) return;
    bitcount_ += static_cast<uint64_t>(len) * 8ULL;
    size_t idx = 0;
    if (buflen_ > 0) {
        size_t take = 64 - buflen_;
        if (take > len) take = len;
        std::memcpy(buf_ + buflen_, data, take);
        buflen_ += take;
        idx += take;
        if (buflen_ == 64) {
            transform(buf_);
            buflen_ = 0;
        }
    }
    while (idx + 64 <= len) {
        transform(data + idx);
        idx += 64;
    }
    if (idx < len) {
        buflen_ = len - idx;
        std::memcpy(buf_, data + idx, buflen_);
    }
}

void Sha256::final(uint8_t out[32]) {
    uint64_t bits = bitcount_;
    uint8_t pad = 0x80;
    update(&pad, 1);
    uint8_t zero = 0;
    while (buflen_ != 56) {
        update(&zero, 1);
    }
    uint8_t len_be[8];
    for (int i = 7; i >= 0; --i) {
        len_be[i] = static_cast<uint8_t>(bits & 0xFFu);
        bits >>= 8;
    }
    update(len_be, 8);
    for (int i = 0; i < 8; ++i) {
        out[i * 4]     = static_cast<uint8_t>((state_[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = static_cast<uint8_t>((state_[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = static_cast<uint8_t>((state_[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = static_cast<uint8_t>(state_[i] & 0xFFu);
    }
    secure_zero(buf_, sizeof(buf_));
}

void Sha256::hash(const uint8_t* data, size_t len, uint8_t out[32]) {
    Sha256 ctx;
    ctx.update(data, len);
    ctx.final(out);
}

void hmac_sha256(const uint8_t* key, size_t key_len,
                 const uint8_t* msg, size_t msg_len,
                 uint8_t out[32]) {
    uint8_t kblock[64];
    std::memset(kblock, 0, sizeof(kblock));
    if (key_len > 64) {
        Sha256::hash(key, key_len, kblock);
    } else if (key_len > 0) {
        std::memcpy(kblock, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = kblock[i] ^ 0x36u;
        opad[i] = kblock[i] ^ 0x5cu;
    }
    uint8_t inner[32];
    Sha256 h1;
    h1.update(ipad, 64);
    if (msg_len > 0) h1.update(msg, msg_len);
    h1.final(inner);

    Sha256 h2;
    h2.update(opad, 64);
    h2.update(inner, 32);
    h2.final(out);

    secure_zero(kblock, sizeof(kblock));
    secure_zero(ipad, sizeof(ipad));
    secure_zero(opad, sizeof(opad));
    secure_zero(inner, sizeof(inner));
}

void hkdf_sha256(const uint8_t* salt, size_t salt_len,
                 const uint8_t* ikm, size_t ikm_len,
                 const uint8_t* info, size_t info_len,
                 uint8_t* out, size_t out_len) {
    uint8_t zero_salt[32] = {0};
    const uint8_t* s = (salt && salt_len > 0) ? salt : zero_salt;
    size_t sl = (salt && salt_len > 0) ? salt_len : 32;

    uint8_t prk[32];
    hmac_sha256(s, sl, ikm, ikm_len, prk);

    uint8_t prev[32];
    size_t prev_len = 0;
    size_t pos = 0;
    uint8_t counter = 1;
    std::vector<uint8_t> buf;
    buf.reserve(32 + info_len + 1);

    while (pos < out_len) {
        buf.clear();
        if (prev_len > 0) buf.insert(buf.end(), prev, prev + prev_len);
        if (info && info_len > 0) buf.insert(buf.end(), info, info + info_len);
        buf.push_back(counter++);
        hmac_sha256(prk, 32, buf.data(), buf.size(), prev);
        prev_len = 32;
        size_t take = out_len - pos;
        if (take > 32) take = 32;
        std::memcpy(out + pos, prev, take);
        pos += take;
    }
    secure_zero(prk, sizeof(prk));
    secure_zero(prev, sizeof(prev));
    if (!buf.empty()) secure_zero(buf.data(), buf.size());
}

static const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t RCON[8] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80};

static inline uint8_t xtime(uint8_t x) {
    return static_cast<uint8_t>((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

struct Aes256Ctx {
    uint8_t rk[240];
};

static void aes256_init(Aes256Ctx& ctx, const uint8_t key[32]) {
    std::memcpy(ctx.rk, key, 32);
    size_t bytes = 32;
    int rcon_i = 0;
    uint8_t t[4];
    while (bytes < 240) {
        std::memcpy(t, ctx.rk + bytes - 4, 4);
        if ((bytes % 32) == 0) {
            uint8_t tmp = t[0];
            t[0] = SBOX[t[1]] ^ RCON[rcon_i++];
            t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]];
            t[3] = SBOX[tmp];
        } else if ((bytes % 32) == 16) {
            t[0] = SBOX[t[0]]; t[1] = SBOX[t[1]];
            t[2] = SBOX[t[2]]; t[3] = SBOX[t[3]];
        }
        for (int i = 0; i < 4; ++i) {
            ctx.rk[bytes + i] = ctx.rk[bytes - 32 + i] ^ t[i];
        }
        bytes += 4;
    }
}

static void aes256_encrypt_block(const Aes256Ctx& ctx, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; ++i) s[i] = in[i] ^ ctx.rk[i];

    for (int round = 1; round <= 14; ++round) {
        for (int i = 0; i < 16; ++i) s[i] = SBOX[s[i]];
        uint8_t t;
        t = s[1];  s[1] = s[5];   s[5] = s[9];   s[9] = s[13];  s[13] = t;
        t = s[2];  s[2] = s[10];  s[10] = t;
        t = s[6];  s[6] = s[14];  s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7];  s[7] = s[3];   s[3] = t;
        if (round < 14) {
            for (int c = 0; c < 4; ++c) {
                int i = c * 4;
                uint8_t a0 = s[i], a1 = s[i + 1], a2 = s[i + 2], a3 = s[i + 3];
                uint8_t xo = a0 ^ a1 ^ a2 ^ a3;
                s[i]     = a0 ^ xo ^ xtime(a0 ^ a1);
                s[i + 1] = a1 ^ xo ^ xtime(a1 ^ a2);
                s[i + 2] = a2 ^ xo ^ xtime(a2 ^ a3);
                s[i + 3] = a3 ^ xo ^ xtime(a3 ^ a0);
            }
        }
        const uint8_t* rk = ctx.rk + round * 16;
        for (int i = 0; i < 16; ++i) s[i] ^= rk[i];
    }
    std::memcpy(out, s, 16);
}

static inline uint64_t load_be64(const uint8_t* p) {
    return (uint64_t(p[0]) << 56) | (uint64_t(p[1]) << 48) |
           (uint64_t(p[2]) << 40) | (uint64_t(p[3]) << 32) |
           (uint64_t(p[4]) << 24) | (uint64_t(p[5]) << 16) |
           (uint64_t(p[6]) << 8)  | uint64_t(p[7]);
}

static inline void store_be64(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(v & 0xFFu);
        v >>= 8;
    }
}

static void ghash_mul(uint8_t X[16], const uint8_t H[16]) {
    uint64_t zh = 0, zl = 0;
    uint64_t vh = load_be64(H);
    uint64_t vl = load_be64(H + 8);
    uint64_t xh = load_be64(X);
    uint64_t xl = load_be64(X + 8);

    for (int i = 0; i < 128; ++i) {
        uint64_t bit = (i < 64) ? ((xh >> (63 - i)) & 1ULL) : ((xl >> (127 - i)) & 1ULL);
        uint64_t mask = 0ULL - bit;
        zh ^= (vh & mask);
        zl ^= (vl & mask);

        uint64_t lsb = vl & 1ULL;
        vl = (vl >> 1) | (vh << 63);
        vh >>= 1;
        vh ^= (0ULL - lsb) & 0xE100000000000000ULL;
    }
    store_be64(X, zh);
    store_be64(X + 8, zl);
}

static void ghash_update(uint8_t Y[16], const uint8_t H[16], const uint8_t* data, size_t len) {
    size_t pos = 0;
    while (pos + 16 <= len) {
        for (int i = 0; i < 16; ++i) Y[i] ^= data[pos + i];
        ghash_mul(Y, H);
        pos += 16;
    }
    if (pos < len) {
        size_t rem = len - pos;
        for (size_t i = 0; i < rem; ++i) Y[i] ^= data[pos + i];
        ghash_mul(Y, H);
    }
}

static inline void inc32(uint8_t ctr[16]) {
    uint32_t c = (uint32_t(ctr[12]) << 24) | (uint32_t(ctr[13]) << 16) |
                 (uint32_t(ctr[14]) << 8)  | uint32_t(ctr[15]);
    ++c;
    ctr[12] = static_cast<uint8_t>((c >> 24) & 0xFFu);
    ctr[13] = static_cast<uint8_t>((c >> 16) & 0xFFu);
    ctr[14] = static_cast<uint8_t>((c >> 8) & 0xFFu);
    ctr[15] = static_cast<uint8_t>(c & 0xFFu);
}

bool aes256_gcm_decrypt(const uint8_t key[32],
                        const uint8_t nonce[12],
                        const uint8_t* aad, size_t aad_len,
                        const uint8_t* ct, size_t ct_len,
                        const uint8_t tag[16],
                        uint8_t* pt_out) {
    Aes256Ctx ctx;
    aes256_init(ctx, key);

    uint8_t zero[16] = {0};
    uint8_t H[16];
    aes256_encrypt_block(ctx, zero, H);

    uint8_t J0[16];
    std::memcpy(J0, nonce, 12);
    J0[12] = 0; J0[13] = 0; J0[14] = 0; J0[15] = 1;

    uint8_t S[16] = {0};
    if (aad && aad_len > 0) ghash_update(S, H, aad, aad_len);
    if (ct && ct_len > 0) ghash_update(S, H, ct, ct_len);

    uint8_t len_block[16];
    store_be64(len_block, static_cast<uint64_t>(aad_len) * 8ULL);
    store_be64(len_block + 8, static_cast<uint64_t>(ct_len) * 8ULL);
    ghash_update(S, H, len_block, 16);

    uint8_t tag_mask[16];
    aes256_encrypt_block(ctx, J0, tag_mask);
    uint8_t expected_tag[16];
    for (int i = 0; i < 16; ++i) expected_tag[i] = S[i] ^ tag_mask[i];

    bool ok = ct_memeq(expected_tag, tag, 16);
    if (ok && ct_len > 0 && pt_out) {
        uint8_t ctr[16];
        std::memcpy(ctr, J0, 16);
        uint8_t ks[16];
        size_t pos = 0;
        while (pos < ct_len) {
            inc32(ctr);
            aes256_encrypt_block(ctx, ctr, ks);
            size_t take = ct_len - pos;
            if (take > 16) take = 16;
            for (size_t i = 0; i < take; ++i) {
                pt_out[pos + i] = ct[pos + i] ^ ks[i];
            }
            pos += take;
        }
        secure_zero(ks, sizeof(ks));
    }

    secure_zero(&ctx, sizeof(ctx));
    secure_zero(H, sizeof(H));
    secure_zero(tag_mask, sizeof(tag_mask));
    secure_zero(expected_tag, sizeof(expected_tag));
    return ok;
}

} // namespace shield
