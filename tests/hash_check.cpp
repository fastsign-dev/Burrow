// Our hashes against OpenSSL and zlib, and how fast they are.
#include "hash.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <vector>
#include <zlib.h>
using namespace std;
int main() {
    mt19937_64 rng(7);
    vector<uint8_t> d(8 << 20);
    for (auto& x : d)
        x = rng();
    for (int i = 0; i < 20000; i++) {
        size_t n = rng() % 5000, o = rng() % 5000;
        uint32_t s = rng() % 3 ? 0 : (uint32_t)rng();
        if (burrow::crc32(s, &d[o], n) != ::crc32(s, &d[o], n)) {
            printf("crc mismatch n=%zu\n", n);
            return 1;
        }
        size_t k = n ? rng() % n : 0;
        uint32_t a = burrow::crc32(0, &d[o], k), b = burrow::crc32(0, &d[o + k], n - k);
        if (burrow::crc32Join(a, b, n - k) != burrow::crc32(0, &d[o], n)) {
            printf("join mismatch\n");
            return 1;
        }
    }
    for (size_t n = 0; n < 60; n++) {
        vector<uint8_t> a(32 * n + 1), b(32 * n + 1);
        size_t o = rng() % 64;
        burrow::sha256Pages(&d[o], n, a.data());
        for (size_t i = 0; i < n; i++)
            SHA256(&d[o + i * 4096], 4096, &b[32 * i]);
        if (memcmp(a.data(), b.data(), 32 * n)) {
            printf("page hash mismatch n=%zu\n", n);
            return 1;
        }
    }
    auto T = [&](const char* name, auto f) {
        double best = 1e9;
        for (int i = 0; i < 9; i++) {
            auto a = chrono::steady_clock::now();
            f();
            best = min(best, chrono::duration<double>(chrono::steady_clock::now() - a).count());
        }
        printf("%-22s %7.0f MB/s\n", name, d.size() / 1e6 / best);
    };
    vector<uint8_t> o(d.size() / 128);
    uint8_t h[32];
    volatile uint32_t sink;
    T("crc32", [&] { sink = burrow::crc32(0, d.data(), d.size()); });
    T("zlib crc32", [&] { sink = ::crc32(0, d.data(), d.size()); });
    T("sha256 pages", [&] { burrow::sha256Pages(d.data(), d.size() / 4096, o.data()); });
    T("openssl sha256 pages", [&] {
        for (size_t i = 0; i < d.size() / 4096; i++)
            SHA256(&d[i * 4096], 4096, &o[32 * i]);
    });
    T("sha1", [&] { SHA1(d.data(), d.size(), h); });
    T("sha256", [&] { SHA256(d.data(), d.size(), h); });
    printf("hash ok\n");
}
