// Raw DEFLATE decoder built for signing: it writes into the caller's rolling buffer, can stop at any output limit
// and resume, and reports where every block starts so a later read can begin in the middle of the stream.
#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace burrow {

class Inflate {
public:
    static constexpr size_t kWindow = 32768;
    // Bytes `run` may write past `limit`: two literals, the longest match and the width of its over-copying.
    static constexpr size_t kSlack = 258 + 64;

    enum Status { MORE, DONE, BAD };

    struct Block { uint64_t bit; const uint8_t* out; };

    // `startBit` is the bit offset of a block header (0 for a whole stream).
    void init(const uint8_t* in, size_t inLen, uint64_t startBit = 0);

    // Decodes until `op` reaches `limit` (it may pass it by up to 260 bytes) or the final block ends. `first` is the
    // earliest byte a match may refer to: the start of the output or of the history in front of it.
    Status run(uint8_t*& op, uint8_t* limit, const uint8_t* first);

    // Compressed bytes used. Valid after DONE.
    size_t consumed() const { return (size_t)((bitPos() + 7) / 8); }
    uint64_t bitPos() const { return (uint64_t)(in_ - base_) * 8 + overrun_ * 8 - bits_; }

    // Where to note every block start, or null. A decoder may be copied: the copy continues from the same symbol.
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
