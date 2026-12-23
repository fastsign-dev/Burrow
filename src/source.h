// The original IPA, read in place: its entries, what each file is, and every hash signing needs. Hashing starts as
// soon as the IPA is opened and needs neither certificate nor plan, so most of it is over before anyone taps Install.
#pragma once
#include "hash.h"
#include "inflate.h"
#include "pool.h"
#include <atomic>
#include <chrono>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace flash {

// Thrown for anything this engine leaves to the classic pipeline: input it doesn't take, or input that is damaged.
struct Unsupported {
    std::string reason, file;
    bool damaged;                  // the IPA is broken, so no signer can do anything with it
    Unsupported(std::string r, std::string f = "", bool d = false) : reason(std::move(r)), file(std::move(f)), damaged(d) {}
};

// What signing needs from one Mach-O header (little-endian, 32 or 64 bit).
struct MachHead {
    bool is64 = false, hasSignature = false, hasInfoPlist = false, encrypted = false;
    uint32_t cputype = 0, cpusubtype = 0, filetype = 0, ncmds = 0, sizeofcmds = 0;
    uint64_t codeLength = 0;      // bytes the CodeDirectory covers
    uint64_t signatureEnd = 0;    // LC_CODE_SIGNATURE's dataoff + datasize
    uint64_t execSegLimit = 0;
    uint64_t firstData = 0;       // lowest section or segment data, UINT64_MAX when there is none
    uint32_t signatureCommand = 0, linkeditCommand = 0;   // offsets of the load commands, 0 = none
    uint64_t infoOffset = 0, infoSize = 0;                // embedded __info_plist sections, when there is one
    size_t headerSize() const { return is64 ? 32 : 28; }
    size_t commandsEnd() const { return headerSize() + sizeofcmds; }
    uint64_t freeSpace() const { return firstData != UINT64_MAX && firstData > commandsEnd() ? firstData - commandsEnd() : 0; }
};
// Bytes needed before parseHead can run, from the first 32 bytes. Throws Unsupported.
size_t headBytes(const std::string& head, uint64_t sliceLength);
MachHead parseHead(const std::string& head, uint64_t sliceLength);

struct Slice {
    uint64_t offset = 0, length = 0;
    std::string head;              // the header, load commands and free space behind them: whole pages, or all of it
    MachHead info;
    std::string infoPlist;         // embedded __info_plist
    uint64_t bodyEnd = 0;          // where code stops: min(codeLength, length)
    std::vector<uint8_t> pages;    // SHA-256 per page of [0, codeLength); pages inside `head` are left for the signer
    uint32_t bodyCrc = 0;          // CRC-32 of [head.size(), bodyEnd)
    std::string tail;              // [bodyEnd, length): the old signature
    uint64_t bodyLength() const { return bodyEnd > head.size() ? bodyEnd - head.size() : 0; }
};

struct Mach {
    bool fat = false;
    std::string fatHead;           // the start of a fat file: its header, and the gap behind it when there is one slice
    std::vector<Slice> slices;
    // One slice with nothing unknown in front of it: its new hashes can be prepared from its possible headers.
    bool simple() const { return slices.size() == 1 && slices[0].offset == fatHead.size(); }
};

// A digest over a possible new start of the file plus the unchanged code, ready to continue into a new signature.
struct Midstate {
    std::string head;
    Digests digests;
};

struct Checkpoint {
    uint64_t out;
    Inflate decoder;
    std::string window;            // 32 KB before `out`, then what was already decoded past it
};

struct Entry {
    enum Type { FOLDER, FILE, LINK };
    std::string path;              // no trailing slash
    Type type = FILE;
    uint16_t method = 0, dosTime = 0, dosDate = 0;
    uint32_t crc = 0, mode = 0;    // mode 0: the archive had none
    uint64_t size = 0, packed = 0;
    const uint8_t* data = nullptr;
    std::string link;

    bool machMagic = false;        // starts with a Mach-O or fat magic (such files get mode 0755)
    bool debugSymbols = false;     // inside a .dSYM folder: never signed
    bool watch = false;            // part of a Watch app, which never goes along: neither looked at nor hashed
    std::unique_ptr<Mach> mach;    // set when it is code to sign

    enum State { WAITING, RUNNING, READY, FAILED };
    std::atomic<int> state{WAITING};
    uint8_t sha1[20], sha256[32];  // whole file, when `mach` is null
    std::vector<Midstate> midstates;
    std::vector<std::unique_ptr<Checkpoint>> checkpoints;
    std::string error;
    bool damaged = false;          // failed because the file is broken
    std::chrono::steady_clock::time_point began;   // when hashing it started
    std::shared_ptr<void> owned;   // backing memory for entries that don't come from the IPA
};

// For a .bundle whose Info.plist the signer can't read, such as the old text format iOS still takes: whether it can only
// be resources, as the classic path takes it to be. It is when the file never mentions an executable and nothing in the
// folder is code or a link, which could lead to some. Any doubt is a no.
bool namesNoExecutable(const std::string& plist);
inline bool onlyResource(const Entry& e) { return e.type != Entry::LINK && !e.machMagic && !e.mach && !e.debugSymbols; }

// Sequential plain bytes of one entry.
class Reader {
public:
    static constexpr size_t kChunk = 256 << 10;
    explicit Reader(const Entry& e, const Checkpoint* from = nullptr);
    void read(uint8_t* to, size_t n);                  // throws Unsupported when the data ends early or is damaged
    void skip(uint64_t to);                            // forward to an absolute offset
    uint64_t position() const { return at_; }

private:
    bool fill();
    const Entry& e_;
    uint64_t at_ = 0;
    std::unique_ptr<Inflate> inf_;
    std::vector<uint8_t> buf_;
    size_t have_ = 0, used_ = 0;                       // decoded and consumed bytes after the window
    size_t history_ = 0, room_ = 0;                    // room_: plain bytes `buf_` has space for
    bool done_ = false;
};

// Memory for unpacked chunks, handed out again as it is: clearing it, or having the system map fresh pages for every
// chunk, takes a good part of the time unpacking does. Whoever gets a buffer must not read what it didn't write.
class Buffers {
public:
    typedef std::unique_ptr<uint8_t[]> Ref;
    explicit Buffers(size_t size) : size_(size) { free_.reserve(kKept); }     // put() mustn't have to allocate
    Ref get()
    {
        {
            std::lock_guard<std::mutex> g(lock_);
            if (!free_.empty()) { Ref b = std::move(free_.back()); free_.pop_back(); return b; }
        }
        return Ref(new uint8_t[size_]);
    }
    void put(Ref b)
    {
        std::lock_guard<std::mutex> g(lock_);
        if (free_.size() < kKept) free_.push_back(std::move(b));
    }
    void clear()
    {
        std::lock_guard<std::mutex> g(lock_);
        free_.clear();
    }

private:
    static constexpr size_t kKept = 16;                // about what the threads have in hand at once
    const size_t size_;
    std::mutex lock_;
    std::vector<Ref> free_;
};

class Source {
public:
    ~Source();
    // Asked just before a Mach-O is hashed: what it may start with once signed (all bytes in front of the unchanged
    // code). Only for files that are `simple`.
    typedef std::function<std::vector<std::string>(const Entry&)> Predict;
    // Maps the IPA, reads its directory, finds the Mach-Os and hashes everything in the background, each file from the
    // moment it has been looked at. Throws Unsupported.
    static std::unique_ptr<Source> open(const std::string& path, Predict predict = nullptr);

    std::vector<std::unique_ptr<Entry>> entries;       // Payload/ only, archive order
    std::map<std::string, Entry*> byPath;              // files and links
    std::vector<Entry*> sorted, folders;               // files and links by path; folders that have an entry
    uint64_t fileSize = 0, hashTotal = 0;              // hashTotal: plain bytes of all files
    std::string appPath() const;                       // Payload/X.app, the first one; "" when there is none

    void wait(Entry& e);                               // blocks until hashed; throws Unsupported on damage
    void waitAll();
    // Calls `f` once the entry is hashed or has failed, at once when it already is. `f` runs on whichever thread gets
    // there and must be quick. `forget` drops what `owner` still waits for and returns how many calls won't come.
    void whenReady(Entry& e, const void* owner, std::function<void()> f);
    int forget(const void* owner);
    bool allReady() const { return unfinished_.load() == 0; }
    // Hashes [head | code] of a `simple` Mach-O for a start nobody predicted. The entry must be ready.
    Digests digestFor(Entry& e, const std::string& head);
    // For a Mach-O that hasn't started: replaces the prediction. False when it's too late.
    bool demandHeads(Entry& e, std::vector<std::string> heads);

    // Random access to plain bytes. Large Mach-Os decode from checkpoints, ahead of the reader and in parallel.
    void read(Entry& e, uint64_t offset, uint8_t* to, size_t n, bool ahead = true);
    std::string contents(Entry& e);                    // small files

    static void sniff(Entry& e, std::atomic<uint64_t>* budget = nullptr);                      // fills machMagic and mach
    // An extra file, hashed like the rest. Asking for the same file again returns the first one.
    Entry& add(const std::string& path, const std::string& bytes, uint32_t mode);

    // Results of signing one Mach-O, by everything that goes into them, so that signing again after a change to one
    // part of the app repeats only what the change touches.
    struct Signed {
        std::vector<std::string> blobs;
        uint32_t crc;
        uint8_t sha1[20], sha256[32];
        int used;                                      // `round` when it was last useful
    };
    std::shared_ptr<const Signed> signedBefore(const std::string& key);
    void remember(const std::string& key, std::shared_ptr<Signed> r);
    void newRound();                                   // forgets what the last three rounds didn't use

    Pool pool;
    std::atomic<uint64_t> hashedBytes{0};
    // From opening to the last file of the IPA being hashed so far, in microseconds.
    std::atomic<int64_t> hashedAfter{0};
    struct Longest { int64_t microseconds = 0; uint64_t size = 0; };
    Longest longestFile() { std::lock_guard<std::mutex> g(lock_); return longest_; }
    std::atomic<uint64_t> readAgain{0};                // by digestFor
    const std::chrono::steady_clock::time_point opened = std::chrono::steady_clock::now();

private:
    struct Job;
    friend struct Job;
    Source();
    void index(const std::string& path);
    void hash(Entry& e);                               // queues it
    void finished(Entry& e, int state, std::string error);

    const uint8_t* map_ = nullptr;
    Predict predict_;
    Buffers buffers_;
    std::vector<std::unique_ptr<Entry>> extra_;
    std::unordered_map<std::string, std::shared_ptr<Signed>> signed_;
    int round_ = 0;
    Longest longest_;
    std::mutex addLock_, lock_;
    std::condition_variable changed_;
    std::atomic<size_t> unfinished_{0};
    std::atomic<bool> cancel_{false};
    std::map<const Entry*, std::vector<std::string>> demanded_;
    struct Waiter { const void* owner; std::function<void()> call; };
    std::unordered_map<const Entry*, std::vector<Waiter>> waiters_;

    struct Segment { std::vector<uint8_t> bytes; bool claimed = false, ready = false, failed = false; };
    typedef std::pair<Entry*, size_t> SegmentKey;
    std::map<SegmentKey, std::shared_ptr<Segment>> segments_;
    std::list<SegmentKey> recent_;
    std::mutex segmentLock_;
    std::condition_variable segmentReady_;
    std::shared_ptr<Segment> segment(Entry& e, size_t i, bool ahead);
    void decode(Entry& e, size_t i, Segment& s);
};

} // namespace flash
