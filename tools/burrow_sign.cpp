// Signs an IPA, and says how long everything took. Watch apps get left out.
//   burrow_sign IN.ipa OUT.ipa CERT.p12 PASSWORD CERT.mobileprovision [options]
//     --ent PATH=FILE   entitlements for a bundle inside the app, "/" is the app itself
//     --remove PATH     leave this folder out, like PlugIns
//     --check           go over the result before writing it
//     --repeat N        sign it N more times, for timing
//     --warm            wait until it's hashed before signing
//     --keep-slack      see bw_request
#include "burrow.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <unistd.h>
#include <vector>

static double now() {
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

static std::string slurp(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), {});
}

static bw_error error;

static void must(int code) {
    if (code == BW_OK) return;
    printf("\n%s%s%s%s\n", code == BW_UNSUPPORTED ? "UNSUPPORTED " : code == BW_DAMAGED ? "DAMAGED " : "", error.reason,
           *error.file ? " " : "", error.file);
    exit(code == BW_UNSUPPORTED || code == BW_DAMAGED ? 3 : code == BW_BAD_IDENTITY ? 2 : 1);
}

int main(int argc, char** argv) {
    std::vector<std::string> bundles, plists, removes = {"Watch", "WatchKit", "com.apple.WatchPlaceholder"};
    bool check = false, warm = false, slack = false;
    int repeat = 0;
    for (int i = 6; i < argc; i++) {
        const std::string a = argv[i];
        if (a == "--check") check = true;
        else if (a == "--warm") warm = true;
        else if (a == "--keep-slack") slack = true;
        else if (a == "--repeat" && i + 1 < argc) repeat = atoi(argv[++i]);
        else if (a == "--remove" && i + 1 < argc) removes.push_back(argv[++i]);
        else if (a == "--ent" && i + 1 < argc && strchr(argv[i + 1], '=')) {
            const std::string v = argv[++i];
            bundles.push_back(v.substr(0, v.find('=')));
            plists.push_back(slurp(v.substr(v.find('=') + 1)));
        } else argc = 0;
    }
    if (argc < 6) {
        fputs("usage: burrow_sign IN.ipa OUT.ipa CERT.p12 PASSWORD CERT.mobileprovision\n"
              "       [--ent PATH=FILE] [--remove PATH] [--check] [--repeat N] [--warm] [--keep-slack]\n", stderr);
        return 64;
    }
    auto pointers = [](const std::vector<std::string>& s) {
        std::vector<const char*> p;
        for (auto& x : s) p.push_back(x.c_str());
        return p;
    };
    const auto bundleList = pointers(bundles), plistList = pointers(plists), removeList = pointers(removes);

    double t = now();
    auto lap = [&t] { const double from = t; t = now(); return t - from; };
    bw_identity* identity;
    must(bw_identity_load(argv[3], argv[4], argv[5], &identity, &error));
    printf("certificate %.1f ms", lap());
    bw_source* source;
    must(bw_open(argv[1], identity, &source, &error));
    printf(", open %.1f ms", lap());
    if (warm) {
        must(bw_wait(source, &error));
        printf(", hash %.1f ms", lap());
    }
    puts("");

    for (; repeat >= 0; repeat--) {
        t = now();
        const double start = t;
        // An app would edit what's in here. We have nothing to change.
        std::string folder = (std::filesystem::temp_directory_path() / "burrow.XXXXXX").string();
        if (!mkdtemp(&folder[0])) return perror("mkdtemp"), 1;
        bw_tree* tree;
        const int made = bw_tree_make(source, folder.c_str(), &tree, &error);
        bw_signed* app = nullptr;
        int code = made;
        if (made == BW_OK) {
            bw_request request = {};
            request.entitlement_bundles = bundleList.data();
            request.entitlement_xml = plistList.data();
            request.entitlement_count = (int)bundleList.size();
            request.remove = removeList.data();
            request.remove_count = (int)removeList.size();
            request.keep_slack = slack;
            code = bw_sign(tree, identity, &request, &app, &error);
            bw_tree_free(tree);
        }
        std::error_code ignored;
        std::filesystem::remove_all(folder, ignored);
        must(code);
        printf("plan %.1f ms", lap());
        must(bw_finish(app, &error));
        lap();
        printf(", signed after %.1f ms, %d bundles, %llu bytes\n", t - start, bw_bundle_count(app), (unsigned long long)bw_size(app));
        if (repeat == 0) {
            if (check) {
                int machs, sealed, all;
                const int result = bw_check(app, &machs, &sealed, &all, &error);
                if (result != BW_OK) printf("check failed: ");
                must(result);
                printf("check %.1f ms, %d Mach-Os and %d files are fine\n", lap(), machs, sealed);
            }
            must(bw_write(app, argv[2], &error));
            printf("write %.1f ms\n", lap());
        }
        bw_signed_free(app);
    }
    bw_close(source);
    bw_identity_free(identity);
    return 0;
}
