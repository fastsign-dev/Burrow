#include "bytes.h"
#include <openssl/sha.h>

namespace burrow {

void base64(const uint8_t* p, size_t n, char* to)
{
    static const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        const uint32_t v = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        *to++ = a[v >> 18];
        *to++ = a[v >> 12 & 63];
        *to++ = i + 1 < n ? a[v >> 6 & 63] : '=';
        *to++ = i + 2 < n ? a[v & 63] : '=';
    }
}

std::string base64(const std::string& s)
{
    std::string out((s.size() + 2) / 3 * 4, 0);
    base64((const uint8_t*)s.data(), s.size(), &out[0]);
    return out;
}

std::string sha256(const std::string& s)
{
    std::string h(32, 0);
    SHA256((const uint8_t*)s.data(), s.size(), (uint8_t*)&h[0]);
    return h;
}

} // namespace burrow
