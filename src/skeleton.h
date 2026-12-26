// A tiny fake of the unpacked app: real folders, Info.plists, names and links, and Mach-Os with a real header and a hole
// where the code would be. An app that only knows how to edit a folder can edit this one, and we read back what changed.
#pragma once
#include "sign.h"

namespace burrow {

class Skeleton {
public:
    // Makes a Payload folder in `folder`.
    Skeleton(Source& source, const std::string& folder);

    // Adds a Mach-O's old signature, for reading its entitlements. Waits until the file is hashed.
    void fill(const std::string& path);
    // Whether the real file has any of these names in it.
    bool mentions(const std::string& path, const std::vector<std::string>& names) const;
    // Everything that changed since. Throws if a zip can't have it.
    Edits edits() const;

private:
    struct Item {
        Entry* entry;                                            // null: a folder
        uint64_t mark = 0;                                       // where in the hole our mark is, 0 if there's no hole
    };
    void write(const std::string& path, const Entry& e, Item& item);
    // Where a link ends up. "" if nowhere, throws if it leaves the app.
    std::string follow(const std::string& link) const;
    [[noreturn]] void failed(const std::string& path) const;

    Source& source_;
    const std::string folder_;
    std::string mark_;                                           // random bytes, to see that nobody filled a hole
    std::map<std::string, Item> items_;
    std::set<std::string> plain_;                                // every folder of the app
};

} // namespace burrow
