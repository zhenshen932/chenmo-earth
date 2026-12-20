#pragma once
#include <cstdint>

namespace shield {

// Returns 0 if clean, non-zero bitmask if debugger / Frida / hook framework detected.
// Designed to poison HKDF key material instead of using an easy-to-patch exit() branch.
uint8_t probe_tamper_mask();

} // namespace shield
