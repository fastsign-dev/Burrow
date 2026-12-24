// CRC-32, SHA-1 and SHA-256 as the signer uses them. The page hasher and the CRC pick CPU instructions at run time
// and fall back to OpenSSL and zlib.
#pragma once
#include <cstddef>
#include <cstdint>
#include <openssl/sha.h>

namespace burrow {

uint32_t crc32(uint32_t crc, const uint8_t* p, size_t n);
// CRC of A followed by B, from the CRC of each and B's length.
uint32_t crc32Join(uint32_t a, uint32_t b, uint64_t lenB);
uint32_t crc32Zeros(uint64_t n);

constexpr size_t kPage = 4096;
// SHA-256 of `n` consecutive 4096-byte pages into out[32 * n].
void sha256Pages(const uint8_t* p, size_t n, uint8_t* out);

// Both digests a bundle seal needs, over one stream. Copyable: a copy is a point the stream can continue from.
struct Digests {
    SHA_CTX s1;
    SHA256_CTX s256;
    Digests() { SHA1_Init(&s1); SHA256_Init(&s256); }
    void add(const void* p, size_t n) { SHA1_Update(&s1, p, n); SHA256_Update(&s256, p, n); }
    void addZeros(uint64_t n);
    void finish(uint8_t sha1[20], uint8_t sha256[32]) { SHA1_Final(sha1, &s1); SHA256_Final(sha256, &s256); }
};

} // namespace burrow
