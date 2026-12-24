// Differential test of burrow/inflate.cpp against zlib: every deflate stream of the zips given on the command line,
// resumed at random limits and restarted from random block starts, then random and damaged streams.
#include "inflate.h"
#include <memory>
#include <zlib.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
using namespace std;
using burrow::Inflate;
typedef vector<uint8_t> Bytes;

static uint32_t rd(const uint8_t* p, int n) {
    uint32_t v = 0;
    for (int i = 0; i < n; i++)
        v |= (uint32_t)p[i] << 8 * i;
    return v;
}

// zlib's verdict: 1 = whole stream decoded, 0 = refused.
static int viaZlib(const uint8_t* in, size_t n, size_t cap, Bytes& out, size_t& used) {
    z_stream z;
    memset(&z, 0, sizeof z);
    inflateInit2(&z, -15);
    out.resize(cap + 1);
    z.next_in = (Bytef*)in;
    z.avail_in = (uInt)n;
    z.next_out = out.data();
    z.avail_out = (uInt)out.size();
    int r = inflate(&z, Z_FINISH);
    size_t got = z.total_out;
    used = z.total_in;
    inflateEnd(&z);
    out.resize(got);
    return r == Z_STREAM_END;
}

struct Mark {
    uint64_t bit;
    size_t out;
};

static int viaBurrow(const uint8_t* in, size_t n, size_t cap, Bytes& out, size_t& used, mt19937* rng,
                     vector<Mark>* marks) {
    // Input in its own allocation so ASan sees any read past the end.
    Bytes copy(in, in + n);
    copy.shrink_to_fit();
    unique_ptr<Inflate> f(new Inflate);
    f->init(copy.data(), n);
    vector<Inflate::Block> blocks;
    if (marks) f->blocks = &blocks;
    out.assign(cap + 1 + Inflate::kSlack, 0);
    uint8_t* op = out.data();
    uint8_t* end = op + cap + 1;
    for (;;) {
        uint8_t* limit = end;
        if (rng) {
            size_t step = 1 + (*rng)() % ((*rng)() % 3 ? 70000 : 300);
            if (step < (size_t)(end - op)) limit = op + step;
        }
        auto s = f->run(op, limit, out.data());
        if (marks) {
            for (auto& b : blocks)
                marks->push_back({b.bit, (size_t)(b.out - out.data())});
            blocks.clear();
        }
        if (op > limit + 260) {
            printf("overshoot\n");
            exit(1);
        }
        if (s == Inflate::DONE) {
            used = f->consumed();
            out.resize(op - out.data());
            return 1;
        }
        if (s == Inflate::BAD || op >= end) {
            out.resize(min<size_t>(op - out.data(), cap + 1));
            return 0;
        }
    }
}

static size_t streams, bytes, bad;
static void fail(const char* what, const Bytes& in) {
    printf("MISMATCH %s (%zu bytes in)\n", what, in.size());
    FILE* f = fopen("inflate-fail.bin", "wb");
    fwrite(in.data(), 1, in.size(), f);
    fclose(f);
    exit(1);
}

static void compare(const Bytes& in, size_t cap, mt19937& rng, bool deep) {
    Bytes a, b;
    size_t ua = 0, ub = 0;
    vector<Mark> marks;
    int ra = viaZlib(in.data(), in.size(), cap, a, ua);
    int rb = viaBurrow(in.data(), in.size(), cap, b, ub, &rng, &marks);
    if (ra != rb) fail(ra ? "zlib accepts, burrow refuses" : "zlib refuses, burrow accepts", in);
    if (ra && (a != b || ua != ub)) fail("different output", in);
    if (ra && deep) {
        for (int k = 0; k < 4 && marks.size() > 1; k++) {
            Mark m = marks[rng() % marks.size()];
            size_t hist = min<size_t>(m.out, 32768);
            unique_ptr<Inflate> f(new Inflate);
            f->init(in.data(), in.size(), m.bit);
            Bytes o(hist + a.size() - m.out + 1 + Inflate::kSlack);
            memcpy(o.data(), a.data() + m.out - hist, hist);
            uint8_t* op = o.data() + hist;
            if (f->run(op, op + (a.size() - m.out) + 1, o.data()) != Inflate::DONE || f->consumed() != ua ||
                memcmp(o.data() + hist, a.data() + m.out, a.size() - m.out) || op != o.data() + hist + a.size() - m.out)
                fail("restart", in);
        }
    }
    if (!ra) bad++;
    streams++;
    bytes += a.size();
}

int main(int argc, char** argv) {
    mt19937 rng(12345);
    int fuzz = 200000;
    for (int i = 1; i < argc; i++) {
        if (!strncmp(argv[i], "fuzz=", 5)) {
            fuzz = atoi(argv[i] + 5);
            continue;
        }
        int fd = open(argv[i], O_RDONLY);
        struct stat st;
        if (fd < 0 || fstat(fd, &st) || st.st_size < 22) continue;
        const uint8_t* p = (const uint8_t*)mmap(0, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        size_t e = st.st_size - 22;
        while (e && rd(p + e, 4) != 0x06054b50)
            e--;
        size_t cd = rd(p + e + 16, 4), n = rd(p + e + 10, 2);
        size_t s0 = streams, b0 = bytes;
        double tz = 0, tf = 0;
        for (size_t at = cd, k = 0; k < n && at + 46 < (size_t)st.st_size && rd(p + at, 4) == 0x02014b50; k++) {
            uint32_t m = rd(p + at + 10, 2), cs = rd(p + at + 20, 4), us = rd(p + at + 24, 4), lo = rd(p + at + 42, 4);
            size_t next = at + 46 + rd(p + at + 28, 2) + rd(p + at + 30, 2) + rd(p + at + 32, 2);
            if (m == 8 && cs != 0xffffffff && us < 1u << 29) {
                const uint8_t* d = p + lo + 30 + rd(p + lo + 26, 2) + rd(p + lo + 28, 2);
                if (us > 1 << 22) {
                    Bytes o;
                    size_t u;
                    auto t0 = chrono::steady_clock::now();
                    viaZlib(d, cs, us, o, u);
                    auto t1 = chrono::steady_clock::now();
                    unique_ptr<Inflate> f(new Inflate);
                    f->init(d, cs);
                    Bytes q(us + 1 + Inflate::kSlack, 1);
                    uint8_t* op = q.data();
                    auto t2 = chrono::steady_clock::now();
                    f->run(op, op + us + 1, q.data());
                    auto t3 = chrono::steady_clock::now();
                    tz += chrono::duration<double>(t1 - t0).count();
                    tf += chrono::duration<double>(t3 - t2).count();
                }
                compare(Bytes(d, d + cs), us, rng, true);
            }
            at = next;
        }
        printf("%s: %zu streams, %.1f MB ok; large ones: zlib %.3fs, burrow %.3fs\n", argv[i], streams - s0,
               (bytes - b0) / 1e6, tz, tf);
        munmap((void*)p, st.st_size);
        close(fd);
    }
    // Made-up data at every zlib level and strategy, whole and damaged.
    size_t s0 = streams, b0 = bad;
    for (int i = 0; i < fuzz; i++) {
        size_t n = rng() % (rng() % 8 ? 3000 : 200000);
        Bytes src(n);
        int kind = rng() % 5;
        unsigned alpha = 1 + rng() % 255;
        for (size_t j = 0; j < n; j++)
            src[j] = kind == 0               ? rng()
                     : kind == 1             ? rng() % alpha
                     : kind == 2             ? j % (1 + alpha % 9)
                     : (j > 40 && rng() % 5) ? src[j - 1 - rng() % 40]
                                             : rng() % alpha;
        z_stream z;
        memset(&z, 0, sizeof z);
        deflateInit2(&z, rng() % 10, 8, -15, 1 + rng() % 9, rng() % 5);
        Bytes c(deflateBound(&z, n) + 4096);
        z.next_out = c.data();
        z.avail_out = (uInt)c.size();
        z.next_in = src.data();
        size_t done = 0;
        while (done < n) {
            size_t k = min<size_t>(n - done, 1 + rng() % 50000);
            z.avail_in = (uInt)k;
            deflate(&z,
                    rng() % 4 ? Z_NO_FLUSH : (int[]){Z_PARTIAL_FLUSH, Z_SYNC_FLUSH, Z_FULL_FLUSH, Z_BLOCK}[rng() % 4]);
            done += k;
            if (z.avail_out < 100) break;
        }
        z.avail_in = 0;
        int r = deflate(&z, Z_FINISH);
        c.resize(z.total_out);
        deflateEnd(&z);
        if (r == Z_STREAM_END) compare(c, n, rng, i % 4 == 0);
        for (int k = 0; k < 3 && !c.empty(); k++) {
            Bytes d = c;
            switch (rng() % 4) {
            case 0:
                d[rng() % d.size()] ^= 1 << rng() % 8;
                break;
            case 1:
                d.resize(rng() % d.size());
                break;
            case 2:
                for (int q = 0; q < 6; q++)
                    d[rng() % min<size_t>(d.size(), 120)] = rng();
                break;
            default:
                d.resize(1 + rng() % 400);
                for (auto& x : d)
                    x = rng();
                d[0] = (d[0] & ~7) | 4 | (rng() & 1);
                break;
            }
            compare(d, n + 1000, rng, false);
        }
    }
    printf("fuzz: %zu streams, %zu refused by both, no mismatch\n", streams - s0, bad - b0);
}
