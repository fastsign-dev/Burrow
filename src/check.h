// Checks a signed IPA from its bytes alone, sharing no code with what made it: the zip's structure and checksums, every
// Mach-O's page hashes and CMS signature, and every bundle's seal. Runs while the IPA is already being served; the
// server holds back the end of the file until this has passed.
#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <string>

namespace burrow {

struct CheckRequest {
    std::function<void(uint64_t, uint8_t*, size_t)> read;        // fills the whole range or throws
    uint64_t size = 0;
    std::map<std::string, std::string> entitlements;             // expected, by bundle path inside the app ("/" = app)
    std::string profile;                                         // expected embedded.mobileprovision
    const std::atomic<bool>* cancel = nullptr;
    unsigned threads = 0;                                        // 0: picks
};

struct CheckResult {
    bool ok = false;
    std::string reason, file;                                    // when not ok; `file` is relative to the app
    size_t machs = 0, sealed = 0, bundles = 0;
};

CheckResult checkIpa(const CheckRequest& request);

} // namespace burrow
