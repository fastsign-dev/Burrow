// Checks every hash, checksum and byte range burrow::Source reports against zlib and OpenSSL, entry by entry.
//   source_check IPA...
#include "../../FastSign/Sources/Burrow/source.h"
#include <chrono>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <random>
#include <zlib.h>
using namespace burrow;

static double now() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
static int bad = 0;
#define CHECK(c, ...)                                                                                                  \
    do {                                                                                                               \
        if (!(c)) {                                                                                                    \
            if (bad++ < 20) {                                                                                          \
                printf("  MISMATCH %s: ", e.path.c_str());                                                             \
                printf(__VA_ARGS__);                                                                                   \
                puts("");                                                                                              \
            }                                                                                                          \
        }                                                                                                              \
    } while (0)

static std::string plain(const Entry& e) {
    if (e.method == 0) return std::string((const char*)e.data, (size_t)e.size);
    std::string s((size_t)e.size + 1, 0);
    z_stream z{};
    inflateInit2(&z, -15);
    z.next_in = (Bytef*)e.data;
    z.next_out = (Bytef*)&s[0];
    uint64_t in = e.packed, out = s.size();
    int r = Z_OK;
    while (r == Z_OK) {
        uInt i = (uInt)std::min<uint64_t>(in, 1 << 30), o = (uInt)std::min<uint64_t>(out, 1 << 30);
        z.avail_in = i;
        z.avail_out = o;
        r = inflate(&z, Z_NO_FLUSH);
        in -= i - z.avail_in;
        out -= o - z.avail_out;
    }
    inflateEnd(&z);
    if (r != Z_STREAM_END || out != 1) return "";
    s.pop_back();
    return s;
}

int main(int argc, char** argv) {
    std::mt19937_64 rnd(7);
    for (int a = 1; a < argc; a++) {
        try {
            double t0 = now();
            auto s = Source::open(argv[a], [](const Entry& e) {
                std::string h =
                    e.mach->fatHead + e.mach->slices[0].head.substr(0, std::min<uint64_t>(e.mach->slices[0].head.size(),
                                                                                          e.mach->slices[0].bodyEnd));
                std::string g = h;
                g[g.size() / 2] ^= 1;
                return std::vector<std::string>{h, g};
            });
            double t1 = now();
            s->waitAll();
            double t2 = now();
            size_t machs = 0, fats = 0, points = 0;
            for (auto& p : s->entries) {
                Entry& e = *p;
                if (e.type != Entry::FILE || e.watch) continue;
                std::string d = plain(e);
                const uint8_t* q = (const uint8_t*)d.data();
                CHECK(d.size() == e.size, "size");
                if (d.size() != e.size) continue;
                if (!e.mach) {
                    uint8_t h[32];
                    SHA1(q, d.size(), h);
                    CHECK(!memcmp(h, e.sha1, 20), "sha1");
                    SHA256(q, d.size(), h);
                    CHECK(!memcmp(h, e.sha256, 32), "sha256");
                    continue;
                }
                machs++;
                fats += e.mach->fat;
                points += e.checkpoints.size();
                for (Slice& sl : e.mach->slices) {
                    std::string b = d.substr((size_t)sl.offset, (size_t)sl.length);
                    CHECK(!b.compare(0, sl.head.size(), sl.head), "head");
                    CHECK(b.substr((size_t)sl.bodyEnd) == sl.tail, "tail");
                    if (sl.bodyLength())
                        CHECK(::crc32(0, (const Bytef*)b.data() + sl.head.size(), (uInt)sl.bodyLength()) == sl.bodyCrc,
                              "body crc");
                    b.resize((size_t)sl.info.codeLength);
                    if (sl.info.codeLength > sl.length)
                        for (size_t i = (size_t)sl.length; i < b.size(); i++)
                            b[i] = 0;
                    for (size_t i = sl.head.size() / kPage; i * kPage < b.size(); i++) {
                        uint8_t h[32];
                        SHA256((const uint8_t*)b.data() + i * kPage, std::min(kPage, b.size() - i * kPage), h);
                        if (memcmp(h, &sl.pages[i * 32], 32)) {
                            CHECK(false, "page %zu of %zu", i, b.size() / kPage);
                            break;
                        }
                    }
                    if (sl.info.hasInfoPlist)
                        CHECK(d.substr((size_t)(sl.offset + sl.info.infoOffset), (size_t)sl.info.infoSize) ==
                                  sl.infoPlist,
                              "info plist");
                }
                if (e.mach->simple()) {
                    Slice& sl = e.mach->slices[0];
                    // None for the app's own executable, which no seal lists.
                    const bool own = sl.info.filetype == 2 && std::count(e.path.begin(), e.path.end(), '/') == 2;
                    CHECK(e.midstates.size() == (own ? 0 : 2), "midstates");
                    for (size_t k = 0; k < e.midstates.size(); k++) {
                        std::string b = d.substr(0, (size_t)(sl.offset + sl.bodyEnd));
                        std::string head = e.midstates[k].head;
                        b.replace(0, head.size(), head);
                        uint8_t h1[20], h2[32], g1[20], g2[32];
                        Digests m = e.midstates[k].digests;
                        m.finish(g1, g2);
                        SHA1((const uint8_t*)b.data(), b.size(), h1);
                        SHA256((const uint8_t*)b.data(), b.size(), h2);
                        CHECK(!memcmp(h1, g1, 20) && !memcmp(h2, g2, 32), "midstate %zu", k);
                        if (machs % 8 == 1) {
                            s->digestFor(e, head).finish(g1, g2);
                            CHECK(!memcmp(h1, g1, 20) && !memcmp(h2, g2, 32), "digestFor %zu", k);
                        }
                    }
                }
                std::vector<uint8_t> buf(3 << 20);
                for (int k = 0; k < 12; k++) {
                    size_t at = (size_t)(rnd() % (e.size + 1)),
                           n = (size_t)(rnd() % std::min<uint64_t>(buf.size(), e.size - at + 1));
                    s->read(e, at, buf.data(), n);
                    CHECK(!memcmp(buf.data(), q + at, n), "read at %zu + %zu", at, n);
                }
            }
            printf("%-60s entries %zu machs %zu (fat %zu) checkpoints %zu, %.0f MB  open %.1f ms  hash %.2f s\n",
                   strrchr(argv[a], '/') ? strrchr(argv[a], '/') + 1 : argv[a], s->entries.size(), machs, fats, points,
                   s->hashedBytes / 1e6, (t1 - t0) * 1e3, t2 - t1);
        } catch (Unsupported& u) {
            printf("%-60s UNSUPPORTED %s %s\n", strrchr(argv[a], '/') ? strrchr(argv[a], '/') + 1 : argv[a],
                   u.reason.c_str(), u.file.c_str());
        }
        fflush(stdout);
    }
    puts(bad ? "FAILED" : "all match");
    return bad != 0;
}
