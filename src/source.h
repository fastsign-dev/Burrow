// The original IPA, read straight from the file. Hashing starts the moment it's opened. That doesn't need a certificate,
// so it's mostly done by the time someone taps Install.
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

namespace burrow {

// Not an app we can sign. Try another signer, unless it's damaged.
struct Unsupported {
    std::string reason, file;
    bool damaged;                  // the IPA itself is broken
    Unsupported(std::string r, std::string f = "", bool d = false) : reason(std::move(r)), file(std::move(f)), damaged(d) {}
};

// The bits of a Mach-O header we care about.
struct MachHead {
    bool is64 = false, hasSignature = false, hasInfoPlist = false;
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
// How much of the file parseHead needs, going by the first 32 bytes.
size_t headBytes(const std::string& head, uint64_t sliceLength);
MachHead parseHead(const std::string& head, uint64_t sliceLength);

struct Slice {
    uint64_t offset = 0, length = 0;
    std::string head;              // header, load commands and the free space after them, in whole pages
    MachHead info;
    std::string infoPlist;         // embedded __info_plist
    uint64_t bodyEnd = 0;          // where code stops: min(codeLength, length)
    std::vector<uint8_t> pages;    // SHA-256 of each page. The ones inside `head` are done when signing
    uint32_t bodyCrc = 0;          // CRC-32 of [head.size(), bodyEnd)
    std::string tail;              // [bodyEnd, length): the old signature
    uint64_t bodyLength() const { return bodyEnd > head.size() ? bodyEnd - head.size() : 0; }
};

struct Mach {
    bool fat = false;
    std::string fatHead;           // fat header, plus the gap after it if there's only one slice
    std::vector<Slice> slices;
    // One slice, right at the start. We can guess its new header and hash ahead.
    bool simple() const { return slices.size() == 1 && slices[0].offset == fatHead.size(); }
};

// Hash of a guessed header plus all the code, waiting for the signature to be added.
struct Midstate {
    std::string head;
    Digests digests;
};

struct Checkpoint {
    uint64_t out;
    Inflate decoder;
    std::string window;            // the 32 KB before `out`, then anything already unpacked past it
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

    bool machMagic = false;        // starts like a Mach-O, so it gets mode 0755
    bool debugSymbols = false;     // in a .dSYM, never signed
    bool watch = false;            // in a Watch app. We leave those out, so don't bother with it
    std::unique_ptr<Mach> mach;    // set if it's code

    enum State { WAITING, RUNNING, READY, FAILED };
    std::atomic<int> state{WAITING};
    uint8_t sha1[20], sha256[32];  // whole file, when `mach` is null
    std::vector<Midstate> midstates;
    std::vector<std::unique_ptr<Checkpoint>> checkpoints;
    std::string error;
    bool damaged = false;          // failed because the file is broken
    std::chrono::steady_clock::time_point began;   // when hashing it started
    std::shared_ptr<void> owned;   // keeps `data` alive for files that aren't from the IPA
};

// iOS still reads the old text plists and we don't. A .bundle with one is fine as long as it's only resources: no
// mention of an executable, no code in the folder and no links that could lead to some.
bool namesNoExecutable(const std::string& plist);
inline bool onlyResource(const Entry& e) { return e.type != Entry::LINK && !e.machMagic && !e.mach && !e.debugSymbols; }

// Reads one file front to back, unpacked.
class Reader {
public:
    static constexpr size_t kChunk = 256 << 10;
    explicit Reader(const Entry& e, const Checkpoint* from = nullptr);
    void read(uint8_t* to, size_t n);                  // throws if the data is cut short or damaged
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

// Reused buffers for unpacked chunks. Fresh memory has to be mapped and zeroed, and that took nearly as long as the
// unpacking. They come back dirty, so only read what you wrote.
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
    // Called before hashing a `simple` Mach-O: what might the file start with once it's signed?
    typedef std::function<std::vector<std::string>(const Entry&)> Predict;
    // Returns once we know what every file is. Hashing carries on in the background.
    static std::unique_ptr<Source> open(const std::string& path, Predict predict = nullptr);

    std::vector<std::unique_ptr<Entry>> entries;       // Payload/ only, archive order
    std::map<std::string, Entry*> byPath;              // files and links
    std::vector<Entry*> sorted, folders;               // files and links by path; folders that have an entry
    uint64_t fileSize = 0, hashTotal = 0;              // hashTotal: plain bytes of all files
    std::string appPath() const;                       // Payload/X.app

    void wait(Entry& e);                               // until it's hashed. Throws if it's damaged
    void waitAll();
    // Calls `f` when the file is hashed or has failed, right away if it already has. Keep `f` short, it runs on whatever
    // thread got there. `forget` cancels everything `owner` is waiting for and returns how many that was.
    void whenReady(Entry& e, const void* owner, std::function<void()> f);
    int forget(const void* owner);
    bool allReady() const { return unfinished_.load() == 0; }
    // For when the guess was wrong: hashes the code again with the real header in front.
    Digests digestFor(Entry& e, const std::string& head);
    // Swaps the guess for a better one. False if hashing has already started.
    bool demandHeads(Entry& e, std::vector<std::string> heads);

    // Unpacked bytes from anywhere in the file. Big ones are unpacked in parallel, ahead of the reader.
    void read(Entry& e, uint64_t offset, uint8_t* to, size_t n, bool ahead = true);
    std::string contents(Entry& e);                    // small files

    static void sniff(Entry& e, std::atomic<uint64_t>* budget = nullptr);                      // fills machMagic and mach
    // Adds a file that isn't in the IPA. Adding the same one twice gives you the first.
    Entry& add(const std::string& path, const std::string& bytes, uint32_t mode);

    // Signatures we already made. Change the app's name and sign again, and only the files that changed get redone.
    struct Signed {
        std::vector<std::string> blobs;
        uint32_t crc;
        uint8_t sha1[20], sha256[32];
        int used;                                      // `round` when it was last useful
    };
    std::shared_ptr<const Signed> signedBefore(const std::string& key);
    void remember(const std::string& key, std::shared_ptr<Signed> r);
    void newRound();                                   // drops anything unused for three rounds

    Pool pool;
    std::atomic<uint64_t> hashedBytes{0};
    // Microseconds from opening the IPA to the last hash.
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

} // namespace burrow
