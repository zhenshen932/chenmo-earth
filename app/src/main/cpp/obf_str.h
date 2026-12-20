#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

namespace shield {

template <size_t N, uint32_t Seed>
struct ObfStr {
    uint8_t data_[N];

    constexpr ObfStr(const char (&str)[N]) : data_{} {
        uint32_t k = Seed;
        for (size_t i = 0; i < N; ++i) {
            k = k * 1664525u + 1013904223u;
            uint8_t mask = static_cast<uint8_t>((k >> 16) ^ (i * 0x3Du + 0x5Au));
            data_[i] = static_cast<uint8_t>(str[i]) ^ mask;
        }
    }

    __attribute__((noinline))
    std::string str() const {
        std::string out;
        out.resize(N - 1);
        const volatile uint8_t* p = data_;
        uint32_t k = Seed;
        for (size_t i = 0; i < N - 1; ++i) {
            k = k * 1664525u + 1013904223u;
            uint8_t mask = static_cast<uint8_t>((k >> 16) ^ (i * 0x3Du + 0x5Au));
            out[i] = static_cast<char>(p[i] ^ mask);
        }
        return out;
    }
};

constexpr uint32_t fnv_seed(const char* s, uint32_t line) {
    uint32_t h = 2166136261u ^ (line * 0x9e3779b9u);
    while (*s) {
        h ^= static_cast<uint8_t>(*s++);
        h *= 16777619u;
    }
    return h;
}

} // namespace shield

#define OBF(lit) ([]() -> std::string { \
    static constexpr ::shield::ObfStr<sizeof(lit), ::shield::fnv_seed(__FILE__, __LINE__) ^ sizeof(lit)> _obf_v(lit); \
    return _obf_v.str(); \
}())
