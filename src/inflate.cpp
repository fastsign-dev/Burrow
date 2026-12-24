#include "inflate.h"
#include <cstring>

namespace burrow {

namespace {

// Table entries. The low byte is always the number of bits to drop from the bit buffer.
//   literal   kLit | byte << 16 | codeLength
//   match     base << 16 | codeLength << 8 | codeLength + extraBits
//   subtable  kSpecial | kSub | start << 16 | subtableBits << 8 | primaryBits
//   end       kSpecial | kEnd | codeLength
//   no code   kSpecial
constexpr uint32_t kLit = 0x80000000u, kSpecial = 0x8000u, kSub = 0x4000u, kEnd = 0x2000u;

struct Base { uint16_t base; uint8_t extra; };
constexpr Base kLengths[29] = {
    {3, 0}, {4, 0}, {5, 0}, {6, 0}, {7, 0}, {8, 0}, {9, 0}, {10, 0}, {11, 1}, {13, 1}, {15, 1}, {17, 1}, {19, 2}, {23, 2},
    {27, 2}, {31, 2}, {35, 3}, {43, 3}, {51, 3}, {59, 3}, {67, 4}, {83, 4}, {99, 4}, {115, 4}, {131, 5}, {163, 5}, {195, 5},
    {227, 5}, {258, 0}};
constexpr Base kDistances[30] = {
    {1, 0}, {2, 0}, {3, 0}, {4, 0}, {5, 1}, {7, 1}, {9, 2}, {13, 2}, {17, 3}, {25, 3}, {33, 4}, {49, 4}, {65, 5}, {97, 5},
    {129, 6}, {193, 6}, {257, 7}, {385, 7}, {513, 8}, {769, 8}, {1025, 9}, {1537, 9}, {2049, 10}, {3073, 10}, {4097, 11},
    {6145, 11}, {8193, 12}, {12289, 12}, {16385, 13}, {24577, 13}};

enum Kind { PRE, LITLEN, DIST };

inline uint32_t entryFor(Kind kind, unsigned sym)
{
    if (kind == PRE) return kLit | (uint32_t)sym << 16;
    if (kind == LITLEN) {
        if (sym < 256) return kLit | (uint32_t)sym << 16;
        if (sym == 256) return kSpecial | kEnd;
        if (sym > 285) return kSpecial;
        const Base& b = kLengths[sym - 257];
        return (uint32_t)b.base << 16 | b.extra;
    }
    if (sym > 29) return kSpecial;
    const Base& b = kDistances[sym];
    return (uint32_t)b.base << 16 | b.extra;
}

// Adds a code length to an entry whose low byte holds its extra bits.
inline uint32_t withLength(uint32_t e, unsigned len)
{
    if ((e & kLit) || (e & kSpecial)) return e | len;
    return e + (len << 8 | len);
}

inline unsigned reverse(unsigned code, unsigned len)
{
    unsigned r = 0;
    for (unsigned i = 0; i < len; i++) { r = r << 1 | (code & 1); code >>= 1; }
    return r;
}

// Builds a decode table. Accepts exactly what zlib accepts: complete codes, and for the two real alphabets a code
// with no symbols or a single one-bit symbol.
bool build(uint32_t* table, size_t capacity, int primary, const uint8_t* lens, unsigned n, Kind kind)
{
    unsigned count[16] = {0};
    for (unsigned i = 0; i < n; i++) count[lens[i]]++;
    unsigned maxLen = 15;
    while (maxLen && !count[maxLen]) maxLen--;
    const size_t size = (size_t)1 << primary;
    for (size_t i = 0; i < size; i++) table[i] = kSpecial;
    if (!maxLen) return kind != PRE;
    int left = 1;
    for (unsigned l = 1; l <= 15; l++) {
        left = left * 2 - (int)count[l];
        if (left < 0) return false;
    }
    if (left > 0 && (kind == PRE || maxLen != 1)) return false;

    unsigned offs[17], next[16];
    offs[1] = 0;
    for (unsigned l = 1; l < 16; l++) offs[l + 1] = offs[l] + count[l];
    uint16_t sorted[288];
    for (unsigned i = 0; i < n; i++) if (lens[i]) sorted[offs[lens[i]]++] = (uint16_t)i;
    unsigned code = 0;
    for (unsigned l = 1; l < 16; l++) { code = (code + (l > 1 ? count[l - 1] : 0)) << 1; next[l] = code; }

    unsigned idx = 0;
    // Codes that fit the primary table, replicated over every index that ends in them.
    for (unsigned l = 1; l <= maxLen && l <= (unsigned)primary; l++) {
        for (unsigned k = 0; k < count[l]; k++) {
            uint32_t e = withLength(entryFor(kind, sorted[idx++]), l);
            for (size_t j = reverse(next[l]++, l); j < size; j += (size_t)1 << l) table[j] = e;
        }
    }
    // Longer codes, grouped by their first `primary` bits into subtables behind the primary table.
    size_t used = size;
    unsigned curPrefix = ~0u;
    unsigned subBits = 0;
    size_t subStart = 0;
    for (unsigned l = (unsigned)primary + 1; l <= maxLen; l++) {
        for (unsigned k = 0; k < count[l]; k++) {
            unsigned rev = reverse(next[l]++, l);
            unsigned prefix = rev & (unsigned)(size - 1);
            if (prefix != curPrefix) {
                curPrefix = prefix;
                // The smallest subtable that the remaining codes of this prefix fill completely.
                subBits = l - (unsigned)primary;
                int room = (1 << subBits) - (int)(count[l] - k);
                while (room > 0 && subBits + (unsigned)primary < maxLen) {
                    subBits++;
                    room = room * 2 - (int)count[(unsigned)primary + subBits];
                }
                subStart = used;
                used += (size_t)1 << subBits;
                if (used > capacity) return false;
                for (size_t j = subStart; j < used; j++) table[j] = kSpecial;
                table[prefix] = kSpecial | kSub | (uint32_t)subStart << 16 | subBits << 8 | (uint32_t)primary;
            }
            uint32_t e = withLength(entryFor(kind, sorted[idx++]), l - (unsigned)primary);
            for (size_t j = rev >> primary; j < ((size_t)1 << subBits); j += (size_t)1 << (l - (unsigned)primary)) table[subStart + j] = e;
        }
    }
    return true;
}

inline uint64_t load64(const uint8_t* p) { uint64_t v; memcpy(&v, p, 8); return v; }
inline void copy8(uint8_t* d, const uint8_t* s) { uint64_t v; memcpy(&v, s, 8); memcpy(d, &v, 8); }

} // namespace

void Inflate::init(const uint8_t* in, size_t inLen, uint64_t startBit)
{
    base_ = in;
    end_ = in + inLen;
    size_t skip = (size_t)(startBit / 8);
    in_ = skip <= inLen ? in + skip : end_;
    buf_ = 0;
    bits_ = 0;
    overrun_ = 0;
    final_ = false;
    fixedLoaded_ = false;
    state_ = skip <= inLen ? HEADER : FAILED;
    if (unsigned odd = (unsigned)(startBit & 7)) {
        refillSlow();
        buf_ >>= odd;
        bits_ -= odd;
    }
}

// Fills the bit buffer a byte at a time. Past the end of the input it supplies zero bits and counts them, so running
// out shows up as "used more than there was" and never as a read out of bounds.
void Inflate::refillSlow()
{
    while (bits_ < 56) {
        if (in_ < end_) buf_ |= (uint64_t)*in_++ << bits_;
        else {
            buf_ &= (((uint64_t)1 << bits_) - 1);
            overrun_++;
        }
        bits_ += 8;
    }
}

bool Inflate::need(unsigned n)
{
    if (bits_ < n) refillSlow();
    return bits_ - n >= overrun_ * 8;
}

void Inflate::fixedTables()
{
    if (fixedLoaded_) return;
    uint8_t lens[288];
    memset(lens, 8, 144);
    memset(lens + 144, 9, 112);
    memset(lens + 256, 7, 24);
    memset(lens + 280, 8, 8);
    build(lit_, kLitSize, kLitBits, lens, 288, LITLEN);
    memset(lens, 5, 32);
    build(dist_, kDistSize, kDistBits, lens, 32, DIST);
    fixedLoaded_ = true;
}

bool Inflate::dynamicTables()
{
    static const uint8_t order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    fixedLoaded_ = false;
    if (!need(14)) return false;
    unsigned nlen = (unsigned)(buf_ & 31) + 257, ndist = (unsigned)(buf_ >> 5 & 31) + 1, ncode = (unsigned)(buf_ >> 10 & 15) + 4;
    buf_ >>= 14;
    bits_ -= 14;
    if (nlen > 286 || ndist > 30) return false;
    uint8_t pre[19] = {0};
    for (unsigned i = 0; i < ncode; i++) {
        if (!need(3)) return false;
        pre[order[i]] = (uint8_t)(buf_ & 7);
        buf_ >>= 3;
        bits_ -= 3;
    }
    uint32_t table[1 << kPreBits];
    if (!build(table, 1 << kPreBits, kPreBits, pre, 19, PRE)) return false;
    uint8_t lens[286 + 30 + 138];
    unsigned total = nlen + ndist;
    for (unsigned i = 0; i < total;) {
        if (bits_ < 14) refillSlow();
        uint32_t e = table[buf_ & ((1 << kPreBits) - 1)];
        if (!(e & kLit)) return false;
        unsigned sym = e >> 16 & 0xff, len = e & 0xff;
        buf_ >>= len;
        bits_ -= len;
        if (sym < 16) { lens[i++] = (uint8_t)sym; continue; }
        unsigned rep;
        uint8_t val = 0;
        if (sym == 16) {
            if (!i) return false;
            val = lens[i - 1];
            rep = 3 + (unsigned)(buf_ & 3);
            buf_ >>= 2;
            bits_ -= 2;
        } else if (sym == 17) {
            rep = 3 + (unsigned)(buf_ & 7);
            buf_ >>= 3;
            bits_ -= 3;
        } else {
            rep = 11 + (unsigned)(buf_ & 127);
            buf_ >>= 7;
            bits_ -= 7;
        }
        if (i + rep > total) return false;
        memset(lens + i, val, rep);
        i += rep;
    }
    if (!need(0)) return false;
    if (!lens[256]) return false;
    return build(lit_, kLitSize, kLitBits, lens, nlen, LITLEN) && build(dist_, kDistSize, kDistBits, lens + nlen, ndist, DIST);
}

bool Inflate::header()
{
    if (!need(3)) return false;
    final_ = buf_ & 1;
    unsigned type = (unsigned)(buf_ >> 1 & 3);
    buf_ >>= 3;
    bits_ -= 3;
    if (type == 0) {
        // Back to a byte boundary, returning the whole bytes still in the bit buffer.
        bits_ -= bits_ & 7;
        uint64_t back = bits_ / 8;
        if (back < overrun_) return false;
        in_ -= back - overrun_;
        overrun_ = 0;
        buf_ = 0;
        bits_ = 0;
        if (end_ - in_ < 4) return false;
        unsigned len = in_[0] | in_[1] << 8, nlen = in_[2] | in_[3] << 8;
        if (len != (~nlen & 0xffff)) return false;
        in_ += 4;
        storedLeft_ = len;
        state_ = STORED;
        return true;
    }
    if (type == 1) { fixedTables(); state_ = HUFF; return true; }
    if (type == 2) { if (!dynamicTables()) return false; state_ = HUFF; return true; }
    return false;
}

Inflate::Status Inflate::run(uint8_t*& opRef, uint8_t* limit, const uint8_t* first)
{
    uint8_t* op = opRef;
    for (;;) {
        if (state_ == END) { opRef = op; return DONE; }
        if (state_ == FAILED) { opRef = op; return BAD; }
        if (state_ == HEADER) {
            if (blocks) blocks->push_back({bitPos(), op});
            if (!header()) { state_ = FAILED; continue; }
        }
        if (state_ == STORED) {
            size_t n = storedLeft_;
            if (n > (size_t)(end_ - in_)) { state_ = FAILED; continue; }
            if (op < limit) {
                if (n > (size_t)(limit - op)) n = (size_t)(limit - op);
                memcpy(op, in_, n);
                op += n;
                in_ += n;
                storedLeft_ -= (uint32_t)n;
            }
            if (storedLeft_) { opRef = op; return MORE; }
            state_ = final_ ? END : HEADER;
            if (state_ == HEADER && op >= limit) { opRef = op; return MORE; }
            continue;
        }

        // Huffman block. The fast loop needs 8 readable bytes for each refill (two per round) and room for a full
        // match; the slow loop below finishes the last symbols one at a time.
        const uint8_t* in = in_;
        uint64_t buf = buf_;
        unsigned bits = bits_;
        const uint32_t* const lit = lit_;
        const uint32_t* const dist = dist_;
        constexpr uint64_t litMask = (1u << kLitBits) - 1, distMask = (1u << kDistBits) - 1;
        const uint8_t* const inFast = end_ - base_ >= 24 ? end_ - 24 : base_;
        bool failed = false, ended = false;
        if (overrun_ == 0) {
#define BURROW_REFILL() do { buf |= load64(in) << bits; in += (63 - bits) >> 3; bits |= 56; } while (0)
#define BURROW_DROP(e) do { buf >>= (uint8_t)(e); bits -= (uint8_t)(e); } while (0)
            // The next entry is looked up before the current match is copied, so the two overlap in the CPU.
            if (in < inFast && op < limit) {
                BURROW_REFILL();
                uint32_t e = lit[buf & litMask];
                for (;;) {
                    if (e & kLit) {
                        BURROW_DROP(e);
                        *op++ = (uint8_t)(e >> 16);
                        e = lit[buf & litMask];
                        if (e & kLit) {
                            BURROW_DROP(e);
                            *op++ = (uint8_t)(e >> 16);
                            e = lit[buf & litMask];
                            if (e & kLit) {
                                BURROW_DROP(e);
                                *op++ = (uint8_t)(e >> 16);
                                if (in >= inFast || op >= limit) break;
                                BURROW_REFILL();
                                e = lit[buf & litMask];
                                continue;
                            }
                        }
                    }
                    if (e & kSpecial) {
                        if (e & kSub) {
                            BURROW_DROP(e);
                            e = lit[(e >> 16) + (buf & (((uint32_t)1 << (e >> 8 & 0xf)) - 1))];
                            if (e & kLit) {
                                BURROW_DROP(e);
                                *op++ = (uint8_t)(e >> 16);
                                if (in >= inFast || op >= limit) break;
                                BURROW_REFILL();
                                e = lit[buf & litMask];
                                continue;
                            }
                        }
                        if (e & kSpecial) {
                            if (e & kEnd) { BURROW_DROP(e); ended = true; }
                            else failed = true;
                            break;
                        }
                    }
                    size_t len = (e >> 16) + ((buf & (((uint64_t)1 << (uint8_t)e) - 1)) >> (e >> 8 & 0xf));
                    BURROW_DROP(e);
                    BURROW_REFILL();
                    e = dist[buf & distMask];
                    if (e & kSpecial) {
                        if (!(e & kSub)) { failed = true; break; }
                        BURROW_DROP(e);
                        e = dist[(e >> 16) + (buf & (((uint32_t)1 << (e >> 8 & 0xf)) - 1))];
                        if (e & kSpecial) { failed = true; break; }
                    }
                    size_t off = (e >> 16) + ((buf & (((uint64_t)1 << (uint8_t)e) - 1)) >> (e >> 8 & 0xf));
                    BURROW_DROP(e);
                    if (off > (size_t)(op - first)) { failed = true; break; }
                    const uint8_t* src = op - off;
                    uint8_t* d = op;
                    op += len;
                    const bool more = in < inFast && op < limit;
                    if (more) {
                        BURROW_REFILL();
                        e = lit[buf & litMask];
                    }
                    if (off >= 8) {
                        // Most matches are short: a fixed 40 bytes costs less than guessing the length.
                        copy8(d, src); copy8(d + 8, src + 8); copy8(d + 16, src + 16); copy8(d + 24, src + 24); copy8(d + 32, src + 32);
                        if (len > 40) {
                            d += 40; src += 40;
                            do { copy8(d, src); copy8(d + 8, src + 8); d += 16; src += 16; } while (d < op);
                        }
                    } else if (off == 1) {
                        uint64_t v = 0x0101010101010101ull * *src;
                        do { memcpy(d, &v, 8); d += 8; } while (d < op);
                    } else {
                        // Eight bytes one at a time, then words from a whole number of patterns back: each word adds
                        // `step` good bytes and the next one covers the rest.
                        const size_t step = 8 - 8 % off;
                        for (int k = 0; k < 8; k++) d[k] = src[k];
                        d += 8;
                        while (d < op) { copy8(d, d - step); d += step; }
                    }
                    if (!more) break;
                }
            }
#undef BURROW_DROP
#undef BURROW_REFILL
        }
        in_ = in;
        buf_ = buf;
        bits_ = bits;
        if (failed) { state_ = FAILED; continue; }
        while (!ended && op < limit && in_ >= inFast) {
            if (bits_ < 48) refillSlow();
            uint32_t e = lit[buf_ & litMask];
            if ((e & kSpecial) && (e & kSub) && !(e & kLit)) {
                buf_ >>= (uint8_t)e; bits_ -= (uint8_t)e;
                e = lit[(e >> 16) + (buf_ & (((uint32_t)1 << (e >> 8 & 0xf)) - 1))];
            }
            if (e & kLit) {
                buf_ >>= (uint8_t)e; bits_ -= (uint8_t)e;
                if (!need(0)) { failed = true; break; }
                *op++ = (uint8_t)(e >> 16);
                continue;
            }
            if (e & kSpecial) {
                if (e & kEnd) { buf_ >>= (uint8_t)e; bits_ -= (uint8_t)e; ended = need(0); }
                failed = !ended;
                break;
            }
            size_t len = (e >> 16) + ((buf_ & (((uint64_t)1 << (uint8_t)e) - 1)) >> (e >> 8 & 0xf));
            buf_ >>= (uint8_t)e; bits_ -= (uint8_t)e;
            e = dist[buf_ & distMask];
            if ((e & kSpecial) && (e & kSub)) {
                buf_ >>= (uint8_t)e; bits_ -= (uint8_t)e;
                e = dist[(e >> 16) + (buf_ & (((uint32_t)1 << (e >> 8 & 0xf)) - 1))];
            }
            if (e & kSpecial) { failed = true; break; }
            size_t off = (e >> 16) + ((buf_ & (((uint64_t)1 << (uint8_t)e) - 1)) >> (e >> 8 & 0xf));
            buf_ >>= (uint8_t)e; bits_ -= (uint8_t)e;
            if (!need(0) || off > (size_t)(op - first)) { failed = true; break; }
            for (const uint8_t* s = op - off; len; len--) *op++ = *s++;
        }
        if (failed) { state_ = FAILED; continue; }
        if (ended) {
            state_ = final_ ? END : HEADER;
            if (state_ == HEADER && op >= limit) { opRef = op; return MORE; }
            continue;
        }
        if (op >= limit) { opRef = op; return MORE; }
        // Neither ended nor full: the fast loop handed over near the end of the input, and the slow loop only stops
        // for a reason above, so go round again.
    }
}

} // namespace burrow
