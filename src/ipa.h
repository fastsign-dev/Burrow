// The signed IPA as a readable range of bytes. Its size and layout are known as soon as signing is planned; reading a
// part that isn't signed yet waits for it. Files that didn't change keep their compressed bytes from the original.
#pragma once
#include "check.h"
#include "sign.h"

namespace flash {

class Ipa {
public:
    explicit Ipa(Signing& signing);
    uint64_t size() const { return size_; }
    // Where the app's own seal and executable start. They come last, so nothing in front of them makes a whole app.
    uint64_t lastPart() const { return lastPart_; }
    // Fills all of [offset, offset + n). Throws Unsupported when signing failed.
    void read(uint64_t offset, uint8_t* to, size_t n);
    // What a file's contents, all of [offset, offset + n), are made of. Empty when it's no whole file.
    std::vector<Part> parts(uint64_t offset, uint64_t n);
    // Writes the whole IPA to a file, in parallel. False with errno set when a write fails.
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
    void contents(const Item& i, uint64_t offset, uint8_t* to, size_t n);

    Signing& s_;
    std::vector<Item> items_;
    uint64_t directoryStart_ = 0, directorySize_ = 0, size_ = 0, lastPart_ = 0;
    std::string directory_;
    std::once_flag built_;
};

} // namespace flash
