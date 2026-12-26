// Goes over a signed IPA as if someone else had made it: the zip, every checksum, every page hash, every signature and
// every seal. Apart from the plist reader it shares no code with the signer, so they can't both be wrong the same way.
// It runs while the IPA is being served. Hold back the end of the file until this passes.
#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <string>

namespace burrow {

struct CheckRequest {
    std::function<void(uint64_t, uint8_t*, size_t)> read;        // all of it, or throw
    uint64_t size = 0;
    std::map<std::string, std::string> entitlements;             // what they should be, by bundle. "/" is the app
    std::string profile;                                         // what should be embedded
    const std::atomic<bool>* cancel = nullptr;
    unsigned threads = 0;                                        // 0 for as many as there are cores
};

struct CheckResult {
    bool ok = false;
    std::string reason, file;                                    // when not ok; `file` is relative to the app
    size_t machs = 0, sealed = 0, bundles = 0;
};

CheckResult checkIpa(const CheckRequest& request);

} // namespace burrow
