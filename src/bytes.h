#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

namespace burrow {

inline uint16_t le16(const uint8_t* p) { return (uint16_t)(p[0] | p[1] << 8); }
inline uint32_t le32(const uint8_t* p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
inline uint64_t le64(const uint8_t* p) { return le32(p) | (uint64_t)le32(p + 4) << 32; }
inline uint32_t be32(const uint8_t* p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
// Big-endian, up to 8 bytes.
inline uint64_t beN(const uint8_t* p, size_t n) { uint64_t v = 0; for (size_t i = 0; i < n; i++) v = v << 8 | p[i]; return v; }

inline void put32(std::string& s, size_t at, uint32_t v) { for (int i = 0; i < 4; i++) s[at + (size_t)i] = (char)(v >> (8 * i)); }
inline void addBE32(std::string& s, uint32_t v) { for (int i = 3; i >= 0; i--) s += (char)(v >> (8 * i)); }
inline void addBE64(std::string& s, uint64_t v) { addBE32(s, (uint32_t)(v >> 32)); addBE32(s, (uint32_t)v); }

// Writes 4 * ((n + 2) / 3) characters.
void base64(const uint8_t* p, size_t n, char* to);
std::string base64(const std::string& s);
std::string sha256(const std::string& s);

} // namespace burrow
