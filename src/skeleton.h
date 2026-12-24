// The app as a small folder on disk, so the same Swift code edits it as when the app is really unpacked: real folders,
// Info.plists, name strings and symlinks, and Mach-Os with a real header and a hole where their code is. What changed
// is read back as Edits. Everything else of the app is left out.
#pragma once
#include "sign.h"

namespace burrow {

class Skeleton {
public:
    // Writes it into `folder`, which gets a Payload folder. Throws Unsupported, also when writing fails.
    Skeleton(Source& source, const std::string& folder);

    // Puts the old signature into one Mach-O, by path inside `folder`: its entitlements are read from there. Waits for
    // the file to be hashed. Does nothing for a path that isn't one.
    void fill(const std::string& path);
    // Whether the original file has one of these names in it. False for anything that isn't one of the IPA's files.
    bool mentions(const std::string& path, const std::vector<std::string>& names) const;
    // What differs from the original now. Throws Unsupported for a change that can't be made to a zip.
    Edits edits() const;

private:
    struct Item {
        Entry* entry;                                            // null: a folder
        uint64_t mark = 0;                                       // where the hole's mark is; 0: the file is whole
    };
    void write(const std::string& path, const Entry& e, Item& item);
    // Where a link ends up, through other links. "" when nothing is there. Throws when it leaves the app.
    std::string follow(const std::string& link) const;
    [[noreturn]] void failed(const std::string& path) const;

    Source& source_;
    const std::string folder_;
    std::string mark_;                                           // random bytes that show a hole is still ours
    std::map<std::string, Item> items_;
    std::set<std::string> plain_;                                // every folder of the app, written or not
};

} // namespace burrow
