#pragma once
#include <cstddef>
#include <cstdint>

namespace shield {

void secure_zero(void* ptr, size_t len);
bool ct_memeq(const uint8_t* a, const uint8_t* b, size_t len);

class Sha256 {
public:
    Sha256();
    void update(const uint8_t* data, size_t len);
    void final(uint8_t out[32]);
    static void hash(const uint8_t* data, size_t len, uint8_t out[32]);
private:
    uint32_t state_[8];
    uint64_t bitcount_;
    uint8_t buf_[64];
    size_t buflen_;
    void transform(const uint8_t block[64]);
};

void hmac_sha256(const uint8_t* key, size_t key_len,
                 const uint8_t* msg, size_t msg_len,
                 uint8_t out[32]);

void hkdf_sha256(const uint8_t* salt, size_t salt_len,
                 const uint8_t* ikm, size_t ikm_len,
                 const uint8_t* info, size_t info_len,
                 uint8_t* out, size_t out_len);

bool aes256_gcm_decrypt(const uint8_t key[32],
                        const uint8_t nonce[12],
                        const uint8_t* aad, size_t aad_len,
                        const uint8_t* ct, size_t ct_len,
                        const uint8_t tag[16],
                        uint8_t* pt_out);

} // namespace shield
