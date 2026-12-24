// Signs an IPA with Burrow and says how long each part took.
//   burrow_sign IN.ipa OUT.ipa P12 PASSWORD PROFILE [options]
//     --ent PATH=FILE   entitlements for the bundle or file at PATH inside the app ("/" is the app)
//     --remove PATH     leave this folder or file of the app out
//     --warm            wait until the IPA is hashed before signing (as when it was hashed on import)
//     --no-write        read the result without writing it
//     --keep-slack      leave old signature bytes behind the new signature, as the classic signer does
//     --again           let repeats reuse signatures, as when an app was signed ahead of the tap
//     --repeat N        sign again N times from the same opened IPA
#include "../../FastSign/Sources/Burrow/ipa.h"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <openssl/provider.h>
#include <sstream>
using namespace burrow;

static double now() {
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
static std::string slurp(const char* p) {
    std::ifstream f(p, std::ios::binary);
    std::stringstream s;
    s << f.rdbuf();
    return s.str();
}

int main(int argc, char** argv) {
    if (argc < 6) return 64;
    std::map<std::string, std::string> ent;
    std::vector<std::string> remove;
    bool slack = false, warm = false, write = true, again = false;
    int repeat = 0;
    for (int i = 6; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--warm")
            warm = true;
        else if (a == "--keep-slack")
            slack = true;
        else if (a == "--no-write")
            write = false;
        else if (a == "--again")
            again = true;
        else if (a == "--repeat" && i + 1 < argc)
            repeat = atoi(argv[++i]);
        else if (a == "--remove" && i + 1 < argc)
            remove.push_back(argv[++i]);
        else if (a == "--ent" && i + 1 < argc) {
            std::string v = argv[++i];
            size_t e = v.find('=');
            ent[v.substr(0, e)] = slurp(v.c_str() + e + 1);
        } else
            return 64;
    }
    OSSL_PROVIDER_load(nullptr, "default");
    OSSL_PROVIDER_load(nullptr, "legacy");
    try {
        double t0 = now();
        auto id = Identity::load(argv[3], argv[5], argv[4]);
        if (!id) {
            puts("identity: couldn't load");
            return 2;
        }
        double t1 = now();
        auto source = Source::open(argv[1], [&](const Entry& e) { return likelyHeads(e, id.get()); });
        double t2 = now();
        if (warm) source->waitAll();
        double t3 = now();
        printf("identity %.1f ms, open %.1f ms%s", t1 - t0, t2 - t1, warm ? "" : "\n");
        if (warm) printf(", hash %.1f ms\n", t3 - t2);
        for (int r = 0; r <= repeat; r++) {
            double a = now();
            Request q;
            q.identity = id;
            q.entitlements = ent;
            q.keepOldSignatures = slack;
            std::string app;
            for (auto& e : source->entries)
                if (app.empty() && e->path.size() > 12) {
                    size_t s = e->path.find('/', 8);
                    std::string p = e->path.substr(0, s);
                    if (p.size() > 12 && !p.compare(p.size() - 4, 4, ".app")) app = p;
                }
            for (const char* w : {"Watch", "WatchKit", "com.apple.WatchPlaceholder"})
                q.edits.removed.insert(app + "/" + w);
            for (auto& p : remove)
                q.edits.removed.insert(app + "/" + p);
            if (again)
                id->refreshAfter(600);
            else
                id->refresh();
            Signing s(*source, q);
            double b = now();
            Ipa ipa(s);
            double c = now();
            s.start();
            std::vector<uint8_t> first(65536);
            ipa.read(0, first.data(), (size_t)std::min<uint64_t>(first.size(), ipa.size()));
            double d = now();
            s.wait();
            double e = now();
            printf("plan %.2f ms, layout %.2f ms, first bytes %.2f ms, signed %.2f ms (%zu Mach-Os, %zu bundles, %zu "
                   "files, %llu bytes)\n",
                   b - a, c - a, d - a, e - a, s.machs.size(), s.bundles.size(), s.nodes.size(),
                   (unsigned long long)ipa.size());
            if (r < repeat) continue;
            if (write) {
                if (!ipa.write(argv[2])) {
                    perror(argv[2]);
                    return 1;
                }
            } else {
                std::vector<uint8_t> buf(1 << 20);
                for (uint64_t at = 0; at < ipa.size(); at += buf.size())
                    ipa.read(at, buf.data(), (size_t)std::min<uint64_t>(buf.size(), ipa.size() - at));
            }
            printf("%s %.1f ms\n", write ? "write" : "read", now() - e);
        }
    } catch (const Unsupported& u) {
        printf("UNSUPPORTED %s %s\n", u.reason.c_str(), u.file.c_str());
        return 3;
    }
    return 0;
}
