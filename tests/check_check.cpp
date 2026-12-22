// Tests the checker (flash/check): a signed IPA passes, and flipping any one bit of it doesn't.
//   check_check P12 PASSWORD PROFILE FLIPS IPA...
// Then signs the same app again with other entitlements, checking with what the first checks remembered: whatever is
// skipped has to be a copy of the original, and a flip anywhere else has to be caught as before.
// Prints what a flip got past it; only fields no installer looks at may be on that list.
#include "../../FastSign/Sources/ZSign/flash/check.h"
#include "../../FastSign/Sources/ZSign/flash/ipa.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <openssl/provider.h>
#include <random>
using namespace flash;

static double now() { return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

int main(int argc, char** argv)
{
    if (argc < 6) return 64;
    OSSL_PROVIDER_load(nullptr, "default");
    OSSL_PROVIDER_load(nullptr, "legacy");
    auto id = Identity::load(argv[1], argv[3], argv[2]);
    if (!id) return 2;
    const int flips = atoi(argv[4]);
    std::mt19937_64 rng(1);
    int bad = 0;
    for (int a = 5; a < argc; a++) {
        try {
            auto source = Source::open(argv[a]);
            source->start();
            Request q;
            q.identity = id;
            const std::string app = source->appPath();
            for (const char* w : {"Watch", "WatchKit", "com.apple.WatchPlaceholder"}) q.edits.removed.insert(app + "/" + w);
            Signing s(*source, q);
            Ipa ipa(s);
            s.start();
            s.wait();
            CheckRequest c;
            c.size = ipa.size();
            c.profile = id->asset.m_strProvData;
            uint64_t at = UINT64_MAX;
            int bit = 0;
            c.read = [&](uint64_t o, uint8_t* to, size_t n) {
                ipa.read(o, to, n);
                if (at >= o && at < o + n) to[at - o] ^= (uint8_t)(1 << bit);
            };
            double t = now();
            CheckResult r = checkIpa(c);
            printf("%s: %s %s %s, %.0f ms, %zu Mach-Os, %zu sealed files, %zu bundles\n", argv[a], r.ok ? "ok" : "FAILED", r.reason.c_str(), r.file.c_str(), now() - t, r.machs, r.sealed, r.bundles);
            if (!r.ok) { bad++; continue; }
            auto harmlessAt = [&](uint64_t at, const char*& kind, int& field) {
                uint8_t b[128];
                const uint64_t from = at - std::min<uint64_t>(at, 64);
                const size_t n = (size_t)std::min<uint64_t>(128, c.size - from);
                ipa.read(from, b, n);
                // Where in the nearest zip header, if one is near.
                field = -1;
                kind = "";
                for (int k = (int)(at - from); k >= 0; k--) {
                    if (k + 4 > (int)n) continue;
                    if (!memcmp(b + k, "PK\1\2", 4)) { field = (int)(at - from) - k; kind = "directory"; break; }
                    if (!memcmp(b + k, "PK\3\4", 4)) { field = (int)(at - from) - k; kind = "local"; break; }
                }
                return !strcmp(kind, "directory") ? (field >= 4 && field < 8) || (field >= 12 && field < 16) || (field >= 34 && field < 42) : !strcmp(kind, "local") ? (field >= 4 && field < 6) || (field >= 10 && field < 14) : false;
            };
            int missed = 0;
            for (int i = 0; i < flips; i++) {
                // Half anywhere, half in the last part: signatures, the seal and the directory.
                at = i % 2 ? rng() % c.size : c.size - 1 - rng() % std::min<uint64_t>(c.size, 400000);
                bit = (int)(rng() % 8);
                if (!checkIpa(c).ok) continue;
                missed++;
                int field;
                const char* kind;
                const bool harmless = harmlessAt(at, kind, field);
                if (!harmless) { bad++; printf("  MISSED byte %llu of %llu bit %d (%s field %d)\n", (unsigned long long)at, (unsigned long long)c.size, bit, kind, field); }
            }
            printf("  %d flips, %d got past\n", flips, missed);

            CheckMemory memory;
            for (int round = 0; round < 4; round++) {
                Request q2 = q;
                if (round) q2.entitlements["/"] = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>round</key>\n\t<string>" + std::to_string(round) + "</string>\n</dict>\n</plist>\n";
                Signing s2(*source, q2);
                Ipa ipa2(s2);
                s2.start();
                s2.wait();
                CheckRequest m;
                m.size = ipa2.size();
                m.profile = c.profile;
                m.entitlements = q2.entitlements;
                m.memory = &memory;
                std::mutex lock;
                std::vector<std::pair<uint64_t, uint64_t>> copies, seen;
                bool record = true;
                at = UINT64_MAX;
                m.read = [&](uint64_t o, uint8_t* to, size_t n) {
                    ipa2.read(o, to, n);
                    if (at >= o && at < o + n) to[at - o] ^= (uint8_t)(1 << bit);
                    if (record) { std::lock_guard<std::mutex> g(lock); seen.push_back({o, o + n}); }
                };
                m.parts = [&](uint64_t o, uint64_t n) {
                    auto p = ipa2.parts(o, n);
                    if (record) { std::lock_guard<std::mutex> g(lock); uint64_t x = o; for (auto& k : p) { if (k.source) copies.push_back({x, x + k.length}); x += k.length; } }
                    return p;
                };
                double t2 = now();
                const CheckResult again = checkIpa(m);
                t2 = now() - t2;
                record = false;
                if (!again.ok) { bad++; printf("  round %d FAILED %s %s\n", round, again.reason.c_str(), again.file.c_str()); break; }
                if (again.machs != r.machs || again.sealed != r.sealed || again.bundles != r.bundles) { bad++; printf("  round %d COUNTS DIFFER\n", round); }
                auto cover = [](std::vector<std::pair<uint64_t, uint64_t>>& v) {
                    std::sort(v.begin(), v.end());
                    std::vector<std::pair<uint64_t, uint64_t>> out;
                    for (auto& x : v) if (!out.empty() && x.first <= out.back().second) out.back().second = std::max(out.back().second, x.second); else out.push_back(x);
                    v = out;
                };
                cover(seen); cover(copies);
                auto within = [](const std::vector<std::pair<uint64_t, uint64_t>>& v, uint64_t x) {
                    auto i = std::upper_bound(v.begin(), v.end(), std::make_pair(x, UINT64_MAX));
                    return i != v.begin() && (--i)->second > x;
                };
                // Every stretch that wasn't read lies inside one copy.
                uint64_t skipped = 0, reached = 0;
                seen.push_back({m.size, m.size});
                for (auto& x : seen) {
                    if (x.first > reached) {
                        skipped += x.first - reached;
                        auto i = std::upper_bound(copies.begin(), copies.end(), std::make_pair(reached, UINT64_MAX));
                        if (i == copies.begin() || (--i)->second < x.first) { bad++; printf("  round %d SKIPPED new bytes at %llu\n", round, (unsigned long long)reached); }
                    }
                    reached = std::max(reached, x.second);
                }
                int past = 0, copied = 0;
                for (int i = 0; i < flips && round; i++) {
                    at = i % 2 ? rng() % m.size : m.size - 1 - rng() % std::min<uint64_t>(m.size, 400000);
                    bit = (int)(rng() % 8);
                    if (!checkIpa(m).ok) continue;
                    if (within(copies, at)) { copied++; continue; }
                    past++;
                    int field;
                    const char* kind;
                    if (!harmlessAt(at, kind, field)) { bad++; printf("  round %d MISSED byte %llu (%s field %d)\n", round, (unsigned long long)at, kind, field); }
                }
                printf("  round %d: ok, %.0f ms, %.1f%% not read again; %d flips, %d in copies, %d got past\n", round, t2, 100.0 * (double)skipped / (double)m.size, round ? flips : 0, copied, past);
            }
        } catch (const Unsupported& u) { printf("%s: UNSUPPORTED %s %s\n", argv[a], u.reason.c_str(), u.file.c_str()); }
    }
    return bad != 0;
}
