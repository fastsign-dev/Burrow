// Concurrency and random access: signs the same IPA over and over while it is still being hashed, abandons some
// attempts half way, reads the result in random pieces from several threads, and compares everything with one reference
// copy.
//   stress SECONDS P12 PASSWORD PROFILE IPA...
#include "../../FastSign/Sources/Burrow/ipa.h"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <openssl/provider.h>
#include <random>
#include <thread>
using namespace burrow;

int main(int argc, char** argv) {
    if (argc < 6) return 64;
    OSSL_PROVIDER_load(nullptr, "default");
    OSSL_PROVIDER_load(nullptr, "legacy");
    auto id = Identity::load(argv[2], argv[4], argv[3]);
    if (!id) return 2;
    std::mt19937_64 rng(1);
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(atoi(argv[1]));
    std::vector<std::string> references((size_t)argc);
    int signings = 0, abandoned = 0;
    std::atomic<uint64_t> reads{0}, bad{0};
    try {
        for (int k = 5; std::chrono::steady_clock::now() < end; k = k + 1 < argc ? k + 1 : 5) {
            Source::Predict predict;
            if (rng() % 4) predict = [&](const Entry& e) { return likelyHeads(e, id.get()); };
            auto source = Source::open(argv[k], predict);
            if (rng() % 8 == 0) {
                abandoned++;
                continue;
            }
            for (uint64_t round = rng() % 5; round != ~0ull; round--) {
                if (rng() % 3 == 0) std::this_thread::sleep_for(std::chrono::microseconds(rng() % 20000));
                Request q;
                q.identity = id;
                for (const char* w : {"Watch", "WatchKit", "com.apple.WatchPlaceholder"})
                    q.edits.removed.insert(source->appPath() + "/" + w);
                // An edited name now and then: some signatures can be reused, others can't.
                const bool plain = rng() % 2;
                const std::set<std::string> watch = q.edits.removed;
                Signing s(*source, q);
                if (!plain) {
                    Request again;
                    again.identity = id;
                    again.edits.removed = watch;
                    again.edits.files[s.app + "/burrow-stress.txt"] = std::string(rng() % 3000, 'x');
                    Signing t(*source, again);
                    Ipa i(t);
                    if (rng() % 4) t.start();
                    if (rng() % 2) {
                        uint8_t b[100];
                        if (rng() % 2) t.start(), i.read(0, b, 100);
                    }
                    abandoned++;
                    continue;
                }
                Ipa ipa(s);
                s.start();
                signings++;
                std::string& ref = references[(size_t)k];
                if (ref.empty()) {
                    ref.resize((size_t)ipa.size());
                    ipa.read(0, (uint8_t*)&ref[0], ref.size());
                }
                if (ref.size() != ipa.size()) {
                    printf("size differs\n");
                    return 1;
                }
                if (rng() % 5 == 0) {
                    abandoned++;
                    continue;
                }
                std::vector<std::thread> readers;
                for (int r = 0; r < 4; r++) {
                    readers.emplace_back([&, seed = rng()] {
                        std::mt19937_64 rng(seed);
                        std::vector<uint8_t> b(1 << 20);
                        const int style = (int)(rng() % 3);
                        uint64_t at = rng() % ipa.size();
                        for (int n = 0; n < 60; n++) {
                            const size_t len =
                                (size_t)std::min<uint64_t>(ipa.size() - at, 1 + rng() % (style ? b.size() : 300));
                            ipa.read(at, b.data(), len);
                            if (memcmp(b.data(), ref.data() + at, len)) bad++;
                            reads++;
                            at = style == 1 ? at + len : rng() % ipa.size();
                            if (at >= ipa.size()) at = 0;
                        }
                    });
                }
                for (auto& t : readers)
                    t.join();
                if (rng() % 2) s.wait();
            }
        }
    } catch (const Unsupported& u) {
        printf("UNSUPPORTED %s %s\n", u.reason.c_str(), u.file.c_str());
        return 3;
    }
    printf("%d signings, %d abandoned, %llu reads, %llu wrong\n", signings, abandoned, (unsigned long long)reads,
           (unsigned long long)bad);
    return bad ? 1 : 0;
}
