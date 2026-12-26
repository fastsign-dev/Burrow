// The signed IPA, readable from anywhere, without there being a file. If you read a part that isn't signed yet, it waits.
// Files that didn't change are copied from the original, still compressed.
#pragma once
#include "sign.h"

namespace burrow {

class Ipa {
public:
    explicit Ipa(Signing& signing);
    uint64_t size() const { return size_; }
    // Where the app's own seal and executable start. They're last on purpose: without them it isn't an app yet.
    uint64_t lastPart() const { return lastPart_; }
    // Throws if signing failed. `ahead` means you'll read on from here, so it starts unpacking what's next.
    void read(uint64_t offset, uint8_t* to, size_t n, bool ahead = true);
    // False if it can't, with errno set.
    bool write(const std::string& path);

private:
    struct Item {
        int node;
        uint64_t start, packed, size;
        uint32_t header;                 // local header length
        uint16_t method;
    };
    std::string localHeader(const Item& i);
    const std::string& directory();
    uint32_t crcOf(const Node& n);
    void contents(const Item& i, uint64_t offset, uint8_t* to, size_t n, bool ahead);

    Signing& s_;
    std::vector<Item> items_;
    uint64_t directoryStart_ = 0, directorySize_ = 0, size_ = 0, lastPart_ = 0;
    std::string directory_;
    std::once_flag built_;
};

} // namespace burrow
