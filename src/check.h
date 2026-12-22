// Checks a signed IPA from its bytes alone, sharing no code with what made it: the zip's structure and checksums, every
// Mach-O's page hashes and CMS signature, and every bundle's seal. Runs while the IPA is already being served; the
// server holds back the end of the file until this has passed. What it has read once from an original that
// hasn't changed since, it doesn't read again for the next IPA made from it.
#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <tuple>
#include <vector>

namespace flash {

// A stretch of a file in the IPA. `source`: which file of the original it is copied from, unchanged, and `offset` where
// in there; null for bytes that are new.
struct Part { const void* source; uint64_t offset, length; };

// What earlier checks of IPAs made from the same original found out about its bytes, with this checker's own
// arithmetic. Only IPAs that passed whole leave anything here, so checking again after a changed option covers
// what the change touched.
struct CheckMemory {
    struct Plain { uint32_t crc, sample; uint8_t head[4], sha256[32]; };
    struct Whole { uint8_t sha256[32]; };
    typedef std::tuple<const void*, uint64_t, uint64_t, uint32_t> PlainKey;   // source, packed size, size, method
    typedef std::tuple<const void*, uint64_t, uint64_t> RunKey;               // source, offset, length
    typedef std::pair<RunKey, uint32_t> PagesKey;                             // and place in its page, times 256, plus hash size
    std::mutex lock;
    std::map<PlainKey, Plain> plain;
    std::map<RunKey, uint32_t> crcs;
    std::map<PagesKey, std::string> pages;                        // hashes of a run's whole pages
    std::map<std::string, Whole> wholes;                          // by a hash over a file's new bytes and its unchanged parts
};

struct CheckRequest {
    std::function<void(uint64_t, uint8_t*, size_t)> read;        // fills the whole range or throws
    uint64_t size = 0;
    std::map<std::string, std::string> entitlements;             // expected, by bundle path inside the app ("/" = app)
    std::string profile;                                         // expected embedded.mobileprovision
    const std::atomic<bool>* cancel = nullptr;
    // Both or neither: what the file whose contents are [offset, offset + n) consists of. Empty when that isn't known.
    std::function<std::vector<Part>(uint64_t, uint64_t)> parts;
    CheckMemory* memory = nullptr;
    unsigned threads = 0;                                        // 0: picks
};

struct CheckResult {
    bool ok = false;
    std::string reason, file;                                    // when not ok; `file` is relative to the app
    size_t machs = 0, sealed = 0, bundles = 0;
};

CheckResult checkIpa(const CheckRequest& request);

} // namespace flash
