#include "hash.h"
#include <algorithm>
#include <cstring>
#include <zlib.h>

#if defined(__x86_64__)
#include <immintrin.h>
#endif
#if defined(__aarch64__)
#include <arm_acle.h>
#include <arm_neon.h>
#endif

namespace burrow {

static const uint8_t kZeros[65536] = {0};

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
static const uint32_t H0[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

#if defined(__x86_64__)

__attribute__((target("pclmul,sse4.1")))
static uint32_t crcFold(uint32_t crc, const uint8_t* p, size_t n)
{
    // Carry-less folding of 64-byte blocks (Gopal et al., Intel 2009), reflected CRC-32. n is at least 64 and a
    // multiple of 16; `crc` is in its internal (inverted) form.
    const __m128i k12 = _mm_set_epi64x(0x01c6e41596, 0x0154442bd4), k34 = _mm_set_epi64x(0x00ccaa009e, 0x01751997d0);
    const __m128i k5 = _mm_set_epi64x(0, 0x0163cd6124), poly = _mm_set_epi64x(0x01f7011641, 0x01db710641);
    __m128i a = _mm_xor_si128(_mm_loadu_si128((const __m128i*)p), _mm_cvtsi32_si128((int)crc));
    __m128i b = _mm_loadu_si128((const __m128i*)(p + 16)), c = _mm_loadu_si128((const __m128i*)(p + 32)), d = _mm_loadu_si128((const __m128i*)(p + 48));
    p += 64;
    n -= 64;
#define FOLD(x, k, y) _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x, k, 0x00), _mm_clmulepi64_si128(x, k, 0x11)), y)
    while (n >= 64) {
        a = FOLD(a, k12, _mm_loadu_si128((const __m128i*)p));
        b = FOLD(b, k12, _mm_loadu_si128((const __m128i*)(p + 16)));
        c = FOLD(c, k12, _mm_loadu_si128((const __m128i*)(p + 32)));
        d = FOLD(d, k12, _mm_loadu_si128((const __m128i*)(p + 48)));
        p += 64;
        n -= 64;
    }
    a = FOLD(a, k34, b);
    a = FOLD(a, k34, c);
    a = FOLD(a, k34, d);
    while (n >= 16) {
        a = FOLD(a, k34, _mm_loadu_si128((const __m128i*)p));
        p += 16;
        n -= 16;
    }
#undef FOLD
    const __m128i mask32 = _mm_setr_epi32(~0, 0, ~0, 0);
    __m128i t = _mm_clmulepi64_si128(a, k34, 0x10);
    a = _mm_xor_si128(_mm_srli_si128(a, 8), t);
    t = _mm_srli_si128(a, 4);
    a = _mm_clmulepi64_si128(_mm_and_si128(a, mask32), k5, 0x00);
    a = _mm_xor_si128(a, t);
    t = _mm_clmulepi64_si128(_mm_and_si128(a, mask32), poly, 0x10);
    t = _mm_clmulepi64_si128(_mm_and_si128(t, mask32), poly, 0x00);
    a = _mm_xor_si128(a, t);
    return (uint32_t)_mm_extract_epi32(a, 1);
}

// Eight pages at once, one per 32-bit lane.
__attribute__((target("avx2")))
static void pages8(const uint8_t* p, uint8_t* out)
{
#define ROR(x, n) _mm256_or_si256(_mm256_srli_epi32(x, n), _mm256_slli_epi32(x, 32 - (n)))
#define ADD(a, b) _mm256_add_epi32(a, b)
#define XOR(a, b) _mm256_xor_si256(a, b)
    const __m256i swap = _mm256_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
    __m256i h[8];
    for (int i = 0; i < 8; i++) h[i] = _mm256_set1_epi32((int)H0[i]);
    for (size_t block = 0; block <= kPage / 64; block++) {
        __m256i w[16];
        if (block < kPage / 64) {
            for (int half = 0; half < 2; half++) {
                __m256i r[8], t[8], u[8];
                for (int i = 0; i < 8; i++) r[i] = _mm256_loadu_si256((const __m256i*)(p + kPage * i + block * 64 + 32 * half));
                for (int i = 0; i < 8; i += 2) { t[i] = _mm256_unpacklo_epi32(r[i], r[i + 1]); t[i + 1] = _mm256_unpackhi_epi32(r[i], r[i + 1]); }
                for (int i = 0; i < 8; i += 4) {
                    u[i] = _mm256_unpacklo_epi64(t[i], t[i + 2]); u[i + 1] = _mm256_unpackhi_epi64(t[i], t[i + 2]);
                    u[i + 2] = _mm256_unpacklo_epi64(t[i + 1], t[i + 3]); u[i + 3] = _mm256_unpackhi_epi64(t[i + 1], t[i + 3]);
                }
                for (int i = 0; i < 4; i++) {
                    w[half * 8 + i] = _mm256_shuffle_epi8(_mm256_permute2x128_si256(u[i], u[i + 4], 0x20), swap);
                    w[half * 8 + i + 4] = _mm256_shuffle_epi8(_mm256_permute2x128_si256(u[i], u[i + 4], 0x31), swap);
                }
            }
        } else {
            for (int i = 0; i < 16; i++) w[i] = _mm256_setzero_si256();
            w[0] = _mm256_set1_epi32((int)0x80000000);
            w[15] = _mm256_set1_epi32((int)(kPage * 8));
        }
        __m256i a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], i7 = h[7];
        for (int i = 0; i < 64; i++) {
            if (i >= 16) {
                __m256i w15 = w[(i + 1) & 15], w2 = w[(i + 14) & 15];
                __m256i s0 = XOR(XOR(ROR(w15, 7), ROR(w15, 18)), _mm256_srli_epi32(w15, 3));
                __m256i s1 = XOR(XOR(ROR(w2, 17), ROR(w2, 19)), _mm256_srli_epi32(w2, 10));
                w[i & 15] = ADD(ADD(w[i & 15], s0), ADD(w[(i + 9) & 15], s1));
            }
            __m256i S1 = XOR(XOR(ROR(e, 6), ROR(e, 11)), ROR(e, 25));
            __m256i ch = XOR(g, _mm256_and_si256(e, XOR(f, g)));
            __m256i t1 = ADD(ADD(ADD(i7, S1), ADD(ch, _mm256_set1_epi32((int)K[i]))), w[i & 15]);
            __m256i S0 = XOR(XOR(ROR(a, 2), ROR(a, 13)), ROR(a, 22));
            __m256i maj = _mm256_or_si256(_mm256_and_si256(a, b), _mm256_and_si256(c, _mm256_or_si256(a, b)));
            i7 = g; g = f; f = e; e = ADD(d, t1); d = c; c = b; b = a; a = ADD(t1, ADD(S0, maj));
        }
        h[0] = ADD(h[0], a); h[1] = ADD(h[1], b); h[2] = ADD(h[2], c); h[3] = ADD(h[3], d);
        h[4] = ADD(h[4], e); h[5] = ADD(h[5], f); h[6] = ADD(h[6], g); h[7] = ADD(h[7], i7);
    }
    alignas(32) uint32_t lanes[8][8];
    for (int i = 0; i < 8; i++) _mm256_store_si256((__m256i*)lanes[i], h[i]);
    for (int l = 0; l < 8; l++) {
        for (int i = 0; i < 8; i++) { uint32_t v = __builtin_bswap32(lanes[i][l]); memcpy(out + l * 32 + i * 4, &v, 4); }
    }
#undef ROR
#undef ADD
#undef XOR
}

static bool hasShaNi()
{
    static const bool yes = [] {
        unsigned a = 7, b = 0, c = 0, d = 0;
        __asm__("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
        return (b >> 29 & 1) != 0;
    }();
    return yes;
}

#endif

#if defined(__aarch64__) && (defined(__ARM_FEATURE_SHA2) || defined(__ARM_FEATURE_CRYPTO))
#define BURROW_ARM_SHA2 1

// Three pages at once through the SHA-256 instructions. Each has a latency of several cycles and starts every
// cycle, so one stream leaves the unit mostly idle; three independent ones fill the gaps.
static void pages3(const uint8_t* p, uint8_t* out)
{
    constexpr int N = 3;
    uint32x4_t abcd[N], efgh[N];
    for (int l = 0; l < N; l++) { abcd[l] = vld1q_u32(H0); efgh[l] = vld1q_u32(H0 + 4); }
    alignas(16) uint32_t last[16] = {0x80000000u};
    last[15] = (uint32_t)(kPage * 8);
    for (size_t block = 0; block <= kPage / 64; block++) {
        uint32x4_t w[N][4], a0[N], e0[N];
        for (int l = 0; l < N; l++) {
            a0[l] = abcd[l];
            e0[l] = efgh[l];
            for (int i = 0; i < 4; i++) {
                w[l][i] = block < kPage / 64 ? vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + kPage * l + block * 64 + 16 * i))) : vld1q_u32(last + 4 * i);
            }
        }
        // Unrolled, `w` is only ever indexed by constants and stays in registers.
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
        for (int r = 0; r < 16; r++) {
            const uint32x4_t k = vld1q_u32(K + 4 * r);
            for (int l = 0; l < N; l++) {
                uint32x4_t& m = w[l][r & 3];
                uint32x4_t t = vaddq_u32(m, k), save = abcd[l];
                abcd[l] = vsha256hq_u32(abcd[l], efgh[l], t);
                efgh[l] = vsha256h2q_u32(efgh[l], save, t);
                if (r < 12) m = vsha256su1q_u32(vsha256su0q_u32(m, w[l][(r + 1) & 3]), w[l][(r + 2) & 3], w[l][(r + 3) & 3]);
            }
        }
        for (int l = 0; l < N; l++) { abcd[l] = vaddq_u32(abcd[l], a0[l]); efgh[l] = vaddq_u32(efgh[l], e0[l]); }
    }
    for (int l = 0; l < N; l++) {
        vst1q_u8(out + 32 * l, vrev32q_u8(vreinterpretq_u8_u32(abcd[l])));
        vst1q_u8(out + 32 * l + 16, vrev32q_u8(vreinterpretq_u8_u32(efgh[l])));
    }
}
#endif

void sha256Pages(const uint8_t* p, size_t n, uint8_t* out)
{
#if defined(__x86_64__)
    static const bool wide = __builtin_cpu_supports("avx2") && !hasShaNi();
    if (wide) for (; n >= 8; n -= 8, p += 8 * kPage, out += 8 * 32) pages8(p, out);
#endif
#if defined(BURROW_ARM_SHA2)
    for (; n >= 3; n -= 3, p += 3 * kPage, out += 3 * 32) pages3(p, out);
#endif
    for (; n; n--, p += kPage, out += 32) SHA256(p, kPage, out);
}

// Every iPhone that runs iOS 17 has the CRC instructions; the compiler is told to aim lower.
#if defined(__aarch64__) && (defined(__ARM_FEATURE_CRC32) || defined(__APPLE__))
#define BURROW_ARM_CRC 1
#ifndef __ARM_FEATURE_CRC32
__attribute__((target("crc")))
#endif
static uint32_t armCrc(uint32_t crc, const uint8_t* p, size_t n)
{
    uint32_t c = ~crc;
    for (; n && ((uintptr_t)p & 7); n--) c = __crc32b(c, *p++);
    for (; n >= 64; n -= 64, p += 64) {
        uint64_t v[8];
        memcpy(v, p, 64);
        for (int i = 0; i < 8; i++) c = __crc32d(c, v[i]);
    }
    for (; n >= 8; n -= 8, p += 8) { uint64_t v; memcpy(&v, p, 8); c = __crc32d(c, v); }
    for (; n; n--) c = __crc32b(c, *p++);
    return ~c;
}
#endif

uint32_t crc32(uint32_t crc, const uint8_t* p, size_t n)
{
#if defined(BURROW_ARM_CRC)
    return armCrc(crc, p, n);
#else
#if defined(__x86_64__)
    static const bool fold = __builtin_cpu_supports("pclmul") && __builtin_cpu_supports("sse4.1");
    if (fold && n >= 64) {
        size_t m = n & ~(size_t)15;
        crc = ~crcFold(~crc, p, m);
        p += m;
        n -= m;
    }
#endif
    while (n) {
        uInt k = (uInt)std::min<size_t>(n, 1u << 30);
        crc = (uint32_t)::crc32(crc, p, k);
        p += k;
        n -= k;
    }
    return crc;
#endif
}

uint32_t crc32Join(uint32_t a, uint32_t b, uint64_t lenB) { return (uint32_t)::crc32_combine(a, b, (z_off_t)lenB); }

uint32_t crc32Zeros(uint64_t n)
{
    uint32_t c = 0;
    while (n) { size_t k = (size_t)std::min<uint64_t>(n, sizeof kZeros); c = crc32(c, kZeros, k); n -= k; }
    return c;
}

void Digests::addZeros(uint64_t n)
{
    while (n) { size_t k = (size_t)std::min<uint64_t>(n, sizeof kZeros); add(kZeros, k); n -= k; }
}

} // namespace burrow
