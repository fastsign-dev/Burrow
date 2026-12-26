// Who checks the checker? Signs an IPA, flips one bit and sees if it notices. Then again, and again.
//   check_check P12 PASSWORD PROFILE FLIPS IPA...
// Also makes sure it reads every single byte. A few zip fields nobody looks at are allowed to be wrong.
#include "check.h"
#include "ipa.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <random>
using namespace burrow;

static double now() {
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

int main(int argc, char** argv) {
    if (argc < 6) return 64;
    auto id = Identity::load(argv[1], argv[3], argv[2]);
    if (!id) return 2;
    const int flips = atoi(argv[4]);
    std::mt19937_64 rng(1);
    int bad = 0;
    for (int a = 5; a < argc; a++) {
        try {
            auto source = Source::open(argv[a]);
            Request q;
            q.identity = id;
            const std::string app = source->appPath();
            for (const char* w : {"Watch", "WatchKit", "com.apple.WatchPlaceholder"})
                q.edits.removed.insert(app + "/" + w);
            Signing s(*source, q);
            Ipa ipa(s);
            s.start();
            s.wait();
            CheckRequest c;
            c.size = ipa.size();
            c.profile = id->profile;
            uint64_t at = UINT64_MAX;
            int bit = 0;
            std::mutex lock;
            std::vector<std::pair<uint64_t, uint64_t>> seen;
            bool record = true;
            c.read = [&](uint64_t o, uint8_t* to, size_t n) {
                ipa.read(o, to, n, false);
                if (record) {
                    std::lock_guard<std::mutex> g(lock);
                    seen.push_back({o, o + n});
                }
                if (at >= o && at < o + n) to[at - o] ^= (uint8_t)(1 << bit);
            };
            double t = now();
            CheckResult r = checkIpa(c);
            printf("%s: %s %s %s, %.0f ms, %zu Mach-Os, %zu sealed files, %zu bundles\n", argv[a],
                   r.ok ? "ok" : "FAILED", r.reason.c_str(), r.file.c_str(), now() - t, r.machs, r.sealed, r.bundles);
            if (!r.ok) {
                bad++;
                continue;
            }
            record = false;
            std::sort(seen.begin(), seen.end());
            uint64_t reached = 0;
            for (auto& x : seen) {
                if (x.first > reached) {
                    bad++;
                    printf("  NOT READ: %llu to %llu\n", (unsigned long long)reached, (unsigned long long)x.first);
                }
                reached = std::max(reached, x.second);
            }
            if (reached != c.size) {
                bad++;
                printf("  NOT READ: the end\n");
            }
            auto harmlessAt = [&](uint64_t at, const char*& kind, int& field) {
                uint8_t b[128];
                const uint64_t from = at - std::min<uint64_t>(at, 64);
                const size_t n = (size_t)std::min<uint64_t>(128, c.size - from);
                ipa.read(from, b, n);
                field = -1;
                kind = "";
                for (int k = (int)(at - from); k >= 0; k--) {
                    if (k + 4 > (int)n) continue;
                    if (!memcmp(b + k, "PK\1\2", 4)) {
                        field = (int)(at - from) - k;
                        kind = "directory";
                        break;
                    }
                    if (!memcmp(b + k, "PK\3\4", 4)) {
                        field = (int)(at - from) - k;
                        kind = "local";
                        break;
                    }
                }
                return !strcmp(kind, "directory")
                           ? (field >= 4 && field < 8) || (field >= 12 && field < 16) || (field >= 34 && field < 42)
                       : !strcmp(kind, "local") ? (field >= 4 && field < 6) || (field >= 10 && field < 14)
                                                : false;
            };
            int ignored = 0;
            // The end record is tiny, so try every bit of it. The rest is random.
            const int every = 22 * 8;
            for (int i = -every; i < flips; i++) {
                // Half of them at the end, where all the interesting stuff is.
                at = i % 2 ? rng() % c.size : c.size - 1 - rng() % std::min<uint64_t>(c.size, 400000);
                bit = (int)(rng() % 8);
                if (i < 0) {
                    at = c.size - 22 + (uint64_t)(i + every) / 8;
                    bit = (i + every) % 8;
                }
                if (!checkIpa(c).ok) continue;
                int field;
                const char* kind;
                const bool harmless = harmlessAt(at, kind, field);
                if (harmless) ignored++;
                else {
                    bad++;
                    printf("  MISSED byte %llu of %llu bit %d (%s field %d)\n", (unsigned long long)at,
                           (unsigned long long)c.size, bit, kind, field);
                }
            }
            printf("  %d flips, %d of them in fields nobody reads\n", flips, ignored);

        } catch (const Unsupported& u) {
            printf("%s: UNSUPPORTED %s %s\n", argv[a], u.reason.c_str(), u.file.c_str());
        }
    }
    return bad != 0;
}
