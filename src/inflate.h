// Unpacks deflate, faster than zlib. It can stop anywhere and carry on later, and it says where each block starts so you
// can come back and start in the middle.
#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace burrow {

class Inflate {
public:
    static constexpr size_t kWindow = 32768;
    // How far `run` can write past `limit`.
    static constexpr size_t kSlack = 258 + 64;

    enum Status { MORE, DONE, BAD };

    struct Block { uint64_t bit; const uint8_t* out; };

    // `startBit` is where a block starts, 0 for the beginning.
    void init(const uint8_t* in, size_t inLen, uint64_t startBit = 0);

    // Unpacks until `op` gets to `limit` (or up to 260 bytes past it) or the data ends. `first` is the oldest byte you
    // still have.
    Status run(uint8_t*& op, uint8_t* limit, const uint8_t* first);

    // Compressed bytes used, once it's DONE.
    size_t consumed() const { return (size_t)((bitPos() + 7) / 8); }
    uint64_t bitPos() const { return (uint64_t)(in_ - base_) * 8 + overrun_ * 8 - bits_; }

    // Block starts go here, if you want them. Copying a decoder is fine, both carry on from the same place.
    std::vector<Block>* blocks = nullptr;

private:
    static constexpr int kLitBits = 11, kDistBits = 9, kPreBits = 7;
    static constexpr size_t kLitSize = 2342, kDistSize = 1024;

    bool header();
    bool dynamicTables();
    void fixedTables();
    bool need(unsigned n);
    void refillSlow();

    const uint8_t* base_ = nullptr;
    const uint8_t* in_ = nullptr;
    const uint8_t* end_ = nullptr;
    uint64_t buf_ = 0;
    unsigned bits_ = 0;
    uint64_t overrun_ = 0;
    bool final_ = false;
    bool fixedLoaded_ = false;
    enum { HEADER, STORED, HUFF, END, FAILED } state_ = HEADER;
    uint32_t storedLeft_ = 0;
    uint32_t lit_[kLitSize];
    uint32_t dist_[kDistSize];
};

} // namespace burrow
