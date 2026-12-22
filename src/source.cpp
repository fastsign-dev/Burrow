#include "source.h"
#include <algorithm>
#include <cstring>
#include <deque>
#include <set>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace flash {

namespace {

inline uint16_t le16(const uint8_t* p) { return (uint16_t)(p[0] | p[1] << 8); }
inline uint32_t le32(const uint8_t* p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
inline uint64_t le64(const uint8_t* p) { return le32(p) | (uint64_t)le32(p + 4) << 32; }
inline uint32_t be32(const uint8_t* p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

constexpr size_t kWindow = Inflate::kWindow, kSlack = Inflate::kSlack;
constexpr size_t kChunk = 512 << 10;            // a multiple of the page size
constexpr size_t kChunksPerCheckpoint = 4;
constexpr int kMostChunks = 10, kFewChunks = 6; // per entry, in memory at once
constexpr uint64_t kPadScan = 64 << 10;         // how far behind the load commands an edit may reach (MachOEdit)
constexpr size_t kMostTail = 64 << 20;
constexpr uint64_t kMostKept = 128 << 20;       // headers, page hashes and old signatures of all code: room for 10 GB of it
constexpr uint64_t kMostUnpacked = 64ull << 30;

} // namespace

bool namesNoExecutable(const std::string& plist)
{
    // A NUL means UTF-16 or 32, where the search would miss the name.
    return !plist.empty() && plist.find('\0') == std::string::npos && plist.find("CFBundleExecutable") == std::string::npos;
}

// ---- Mach-O headers -----------------------------------------------------------------------------------------------

size_t headBytes(const std::string& head, uint64_t sliceLength)
{
    const uint8_t* p = (const uint8_t*)head.data();
    if (head.size() < 28 || sliceLength < 28) throw Unsupported("too short for a Mach-O header");
    uint32_t magic = le32(p);
    if (magic != 0xfeedface && magic != 0xfeedfacf) throw Unsupported("not a little-endian Mach-O header");
    uint64_t end = (magic == 0xfeedfacf ? 32 : 28) + (uint64_t)le32(p + 20);
    if (end > sliceLength) throw Unsupported("the load commands run past the end of the file (truncated?)");
    if (end > 16 << 20) throw Unsupported("its load commands are unusually large");
    return (size_t)end;
}

MachHead parseHead(const std::string& head, uint64_t sliceLength)
{
    const size_t end = headBytes(head, sliceLength);
    if (head.size() < end) throw Unsupported("its header wasn't read whole");
    const uint8_t* p = (const uint8_t*)head.data();
    MachHead h;
    h.is64 = le32(p) == 0xfeedfacf;
    h.cputype = le32(p + 4);
    h.cpusubtype = le32(p + 8);
    h.filetype = le32(p + 12);
    h.ncmds = le32(p + 16);
    h.sizeofcmds = le32(p + 20);
    h.codeLength = (sliceLength + 15) / 16 * 16;
    h.firstData = UINT64_MAX;
    auto note = [&](uint32_t off, uint32_t size) { if (off && size && off < h.firstData) h.firstData = off; };
    uint64_t used = 0;   // where the last thing the header points at ends, the signature aside
    auto uses = [&](uint32_t off, uint64_t size) { if (off && size) used = std::max(used, off + size); };
    size_t at = h.headerSize();
    for (uint32_t i = 0; i < h.ncmds; i++) {
        if (at + 8 > end) throw Unsupported("load command " + std::to_string(i) + " runs past the load command area");
        const uint8_t* c = p + at;
        uint32_t cmd = le32(c), size = le32(c + 4);
        if (size < 8 || size > end - at) throw Unsupported("load command " + std::to_string(i) + " has a bad size");
        if (cmd == 0x1 || cmd == 0x19) {
            const bool wide = cmd == 0x19;
            const size_t base = wide ? 72 : 56, each = wide ? 80 : 68;
            if (size < base) throw Unsupported("a segment load command is damaged");
            uint32_t nsects = le32(c + (wide ? 64 : 48));
            if ((uint64_t)nsects * each > size - base) throw Unsupported("a segment load command is damaged");
            const bool text = !strncmp("__TEXT", (const char*)c + 8, 16);
            if (strncmp("__LINKEDIT", (const char*)c + 8, 16)) uses(le32(c + (wide ? 40 : 32)), le32(c + (wide ? 48 : 36)));
            if (!text) note(le32(c + (wide ? 40 : 32)), le32(c + (wide ? 48 : 36)));
            for (uint32_t j = 0; j < nsects; j++) {
                const uint8_t* s = c + base + each * j;
                uint32_t off = le32(s + (wide ? 48 : 40)), len = le32(s + (wide ? 40 : 36)), type = le32(s + (wide ? 64 : 56)) & 0xff;
                if (type != 0x1 && type != 0xc && type != 0x12) note(off, len);
                if (text && !strncmp("__info_plist", (const char*)s, 16)) {
                    if (h.hasInfoPlist) throw Unsupported("has several embedded Info.plists");
                    if ((uint64_t)off + len > sliceLength) throw Unsupported("the embedded Info.plist section lies outside the file");
                    h.hasInfoPlist = true;
                    h.infoOffset = off;
                    h.infoSize = len;
                }
            }
            if (text) h.execSegLimit = wide ? le64(c + 32) : le32(c + 28);
            else if (!strncmp("__LINKEDIT", (const char*)c + 8, 16)) h.linkeditCommand = (uint32_t)at;
        } else if (cmd == 0x21 || cmd == 0x2c) {
            if (size < 20) throw Unsupported("an encryption load command is damaged");
            if (le32(c + 16)) h.encrypted = true;
        } else if (cmd == 0x1d) {
            if (size < 16 || le32(c + 8) > sliceLength) throw Unsupported("the code signature load command points outside the file");
            if (h.hasSignature) throw Unsupported("has two code signature load commands");
            h.hasSignature = true;
            h.signatureCommand = (uint32_t)at;
            h.codeLength = le32(c + 8);
            h.signatureEnd = h.codeLength + le32(c + 12);
        } else if (cmd == 0x2 && size >= 24) {
            uses(le32(c + 8), le32(c + 12) * (h.is64 ? 16ull : 12ull));
            uses(le32(c + 16), le32(c + 20));
        } else if (cmd == 0xb && size >= 80) {
            uses(le32(c + 56), le32(c + 60) * 4ull);
        } else if ((cmd == 0x22 || cmd == 0x80000022) && size >= 48) {
            for (int k = 8; k < 48; k += 8) uses(le32(c + k), le32(c + k + 4));
        } else if ((cmd == 0x1e || cmd == 0x26 || cmd == 0x29 || cmd == 0x2b || cmd == 0x2e || cmd == 0x80000033 || cmd == 0x80000034) && size >= 16) {
            uses(le32(c + 8), le32(c + 12));
        }
        at += size;
    }
    if (at != end) throw Unsupported("its load commands don't add up to their size");
    if (h.codeLength < end) throw Unsupported("its code signature starts inside its header");
    // A new signature would overwrite it.
    if (h.hasSignature && used > h.codeLength) throw Unsupported("its code signature starts before its data ends");
    return h;
}

// ---- Reader -------------------------------------------------------------------------------------------------------

Reader::Reader(const Entry& e, const Checkpoint* from) : e_(e)
{
    if (e.method == 0) return;
    // A first small helping: most readers want the start of a file only.
    room_ = from ? kChunk : 1024;
    buf_.resize(kWindow + room_ + kSlack);
    if (from) {
        inf_.reset(new Inflate(from->decoder));
        at_ = from->out;
        history_ = kWindow;
        have_ = from->window.size() - kWindow;
        memcpy(buf_.data(), from->window.data(), from->window.size());
    } else {
        inf_.reset(new Inflate);
        inf_->init(e.data, (size_t)e.packed);
    }
}

bool Reader::fill()
{
    if (done_) return false;
    size_t keep = std::min(kWindow, history_ + have_);
    memmove(buf_.data() + kWindow - keep, buf_.data() + kWindow + have_ - keep, keep);
    history_ = keep;
    if (at_ && room_ < kChunk) {
        room_ = kChunk;
        buf_.resize(kWindow + room_ + kSlack);
    }
    uint8_t* op = buf_.data() + kWindow;
    auto s = inf_->run(op, op + room_, op - history_);
    if (s == Inflate::BAD) throw Unsupported("its compressed data is damaged", e_.path, true);
    done_ = s == Inflate::DONE;
    have_ = (size_t)(op - (buf_.data() + kWindow));
    used_ = 0;
    return have_ > 0;
}

void Reader::read(uint8_t* to, size_t n)
{
    if (e_.method == 0) {
        if (at_ + n > e_.size) throw Unsupported("its data ends early", e_.path);
        memcpy(to, e_.data + at_, n);
        at_ += n;
        return;
    }
    while (n) {
        if (used_ == have_ && !fill()) throw Unsupported("its data ends early", e_.path);
        size_t k = std::min(n, have_ - used_);
        memcpy(to, buf_.data() + kWindow + used_, k);
        used_ += k;
        at_ += k;
        to += k;
        n -= k;
    }
}

void Reader::skip(uint64_t to)
{
    if (to < at_) throw Unsupported("its parts are out of order", e_.path);
    if (e_.method == 0) { at_ = to; return; }
    while (at_ < to) {
        if (used_ == have_ && !fill()) throw Unsupported("its data ends early", e_.path);
        size_t k = (size_t)std::min<uint64_t>(to - at_, have_ - used_);
        used_ += k;
        at_ += k;
    }
}

// ---- What a file is -----------------------------------------------------------------------------------------------

static bool inDebugSymbols(const std::string& path)
{
    // Folders below Payload/X.app only, whole components, any case.
    size_t start = 0;
    for (int depth = 0;; depth++) {
        size_t slash = path.find('/', start);
        if (slash == std::string::npos) return false;
        if (depth >= 2 && slash - start >= 5 && !strncasecmp(path.c_str() + slash - 5, ".dSYM", 5)) return true;
        start = slash + 1;
    }
}

void Source::sniff(Entry& e, std::atomic<uint64_t>* budget)
{
    // Kept for as long as the app is open, and sized by what the file claims before any of it is unpacked.
    auto charge = [&](uint64_t n) {
        if (budget && budget->fetch_add(n) + n > kMostKept) throw Unsupported("has an unusual amount of code", e.path);
    };
    if (e.type != Entry::FILE || e.size < 4) return;
    Reader r(e);
    uint8_t m[4];
    r.read(m, 4);
    const uint32_t le = le32(m), be = be32(m);
    e.machMagic = le == 0xfeedfacf || le == 0xfeedface || be == 0xcafebabe || be == 0xcafebabf;
    e.debugSymbols = inDebugSymbols(e.path);
    const bool thin = le == 0xfeedfacf || le == 0xfeedface, swapped = be == 0xfeedfacf || be == 0xfeedface;
    if (!thin && !swapped && be != 0xcafebabe && le != 0xcafebabe && be != 0xcafebabf && le != 0xcafebabf) return;
    if (e.debugSymbols) return;
    if (swapped) throw Unsupported("is a big-endian Mach-O", e.path);
    if (be == 0xcafebabf || le == 0xcafebabf) throw Unsupported("uses a 64-bit fat header (FAT_MAGIC_64)", e.path);
    if (le == 0xcafebabe) throw Unsupported("is a byte-swapped fat file", e.path);
    if (e.size > UINT32_MAX) throw Unsupported("is larger than 4 GB", e.path);

    // Object files and code for another processor (a GPU's) have the same header, and no process loads them.
    auto loadable = [](const std::string& head) {
        const uint32_t family = le32((const uint8_t*)head.data() + 4) & 0xffffff, kind = le32((const uint8_t*)head.data() + 12);
        return kind != 1 && (family == 7 || family == 12);
    };
    std::unique_ptr<Mach> mach(new Mach);
    auto readSlice = [&](Reader& r, Slice& s, std::string start) {
        auto grow = [&](size_t n) {
            size_t had = s.head.size();
            if (n <= had) return;
            charge(n - had);
            s.head.resize(n);
            r.read((uint8_t*)&s.head[had], n - had);
        };
        s.head = std::move(start);
        grow((size_t)std::min<uint64_t>(32, s.length));
        grow(headBytes(s.head, s.length));
        s.info = parseHead(s.head, s.length);
        const uint64_t end = s.info.commandsEnd();
        uint64_t want = std::max<uint64_t>(end + 16, std::min<uint64_t>(s.info.firstData, end + kPadScan + 32));
        grow((size_t)std::min<uint64_t>((want + kPage - 1) / kPage * kPage, s.length));
        s.bodyEnd = std::min(s.info.codeLength, s.length);
        if (s.length - s.bodyEnd > kMostTail) throw Unsupported("has an unusually large signature area");
        if (s.info.hasInfoPlist && s.info.infoSize) {
            const uint64_t from = s.info.infoOffset, to = from + s.info.infoSize;
            if (s.info.infoSize > 16 << 20) throw Unsupported("has an unusually large embedded Info.plist");
            charge(s.info.infoSize);
            s.infoPlist.resize((size_t)s.info.infoSize);
            size_t fromHead = 0;
            if (from < s.head.size()) {
                fromHead = (size_t)std::min<uint64_t>(to, s.head.size()) - (size_t)from;
                memcpy(&s.infoPlist[0], s.head.data() + from, fromHead);
            }
            if (fromHead < s.infoPlist.size()) {
                r.skip(s.offset + from + fromHead);
                r.read((uint8_t*)&s.infoPlist[fromHead], s.infoPlist.size() - fromHead);
            }
        }
    };
    try {
        if (thin) {
            mach->slices.resize(1);
            mach->slices[0].length = e.size;
            std::string start((const char*)m, 4);
            if (e.size >= 28) {
                start.resize(16);
                r.read((uint8_t*)&start[4], 12);
                if (!loadable(start)) return;
            }
            readSlice(r, mach->slices[0], std::move(start));
        } else {
            // A CA FE BA BE file whose header doesn't hold up (a Java class) is an ordinary resource.
            if (e.size < 8) return;
            uint8_t c[4];
            r.read(c, 4);
            const uint32_t n = be32(c);
            const uint64_t header = 8 + (uint64_t)n * 20;
            if (!n || n > 32 || header > e.size) return;
            mach->fat = true;
            mach->fatHead.assign((const char*)m, 4);
            mach->fatHead.append((const char*)c, 4);
            mach->fatHead.resize((size_t)header);
            r.read((uint8_t*)&mach->fatHead[8], (size_t)header - 8);
            std::vector<uint32_t> order;
            for (uint32_t i = 0; i < n; i++) {
                const uint8_t* a = (const uint8_t*)mach->fatHead.data() + 8 + 20 * i;
                Slice s;
                s.offset = be32(a + 8);
                s.length = be32(a + 12);
                if (s.offset < header || s.length < 28 || s.offset + s.length > e.size) return;
                mach->slices.push_back(std::move(s));
                order.push_back(i);
            }
            std::sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) { return mach->slices[a].offset < mach->slices[b].offset; });
            for (uint32_t k = 1; k < n; k++) {
                const Slice& a = mach->slices[order[k - 1]];
                if (a.offset + a.length > mach->slices[order[k]].offset) throw Unsupported("has overlapping slices");
            }
            if (n == 1 && mach->slices[0].offset <= 64 << 10) {
                mach->fatHead.resize((size_t)mach->slices[0].offset);
                r.read((uint8_t*)&mach->fatHead[(size_t)header], mach->fatHead.size() - (size_t)header);
            }
            for (uint32_t i : order) {
                Slice& s = mach->slices[i];
                r.skip(s.offset);
                std::string first(4, 0);
                r.read((uint8_t*)&first[0], 4);
                uint32_t sm = le32((const uint8_t*)first.data());
                if (sm != 0xfeedfacf && sm != 0xfeedface) {
                    uint32_t rev = be32((const uint8_t*)first.data());
                    if (rev == 0xfeedfacf || rev == 0xfeedface) throw Unsupported("has a big-endian slice");
                    return;
                }
                readSlice(r, s, first);
            }
            if (std::none_of(mach->slices.begin(), mach->slices.end(), [&](const Slice& s) { return loadable(s.head); })) return;
        }
    } catch (Unsupported& u) {
        u.file = e.path;
        throw;
    }
    for (Slice& s : mach->slices) {
        charge((s.info.codeLength + kPage - 1) / kPage * 32 + (s.length - s.bodyEnd));
        s.pages.resize((size_t)((s.info.codeLength + kPage - 1) / kPage) * 32);
        s.tail.resize((size_t)(s.length - s.bodyEnd));
    }
    e.mach = std::move(mach);
}

static bool validUTF8(const std::string& s)
{
    for (size_t i = 0; i < s.size();) {
        const uint8_t c = (uint8_t)s[i];
        size_t n = c < 0x80 ? 1 : c >= 0xc2 && c < 0xe0 ? 2 : c >= 0xe0 && c < 0xf0 ? 3 : c >= 0xf0 && c < 0xf5 ? 4 : 0;
        if (!n || i + n > s.size()) return false;
        for (size_t k = 1; k < n; k++) if (((uint8_t)s[i + k] & 0xc0) != 0x80) return false;
        const uint8_t d = n > 1 ? (uint8_t)s[i + 1] : 0;
        if ((c == 0xe0 && d < 0xa0) || (c == 0xed && d > 0x9f) || (c == 0xf0 && d < 0x90) || (c == 0xf4 && d > 0x8f)) return false;
        i += n;
    }
    return true;
}

// ---- The archive --------------------------------------------------------------------------------------------------

// What FastSign always leaves out (FlashSigner.watch). Their code is large, for processors no iPhone has.
static bool inWatchApp(const std::string& path)
{
    const size_t app = path.find('/', 8);
    if (app == std::string::npos) return false;
    for (const char* f : {"Watch", "WatchKit", "com.apple.WatchPlaceholder"}) {
        const size_t n = strlen(f);
        if (!path.compare(app + 1, n, f) && (path.size() == app + 1 + n || path[app + 1 + n] == '/')) return true;
    }
    return false;
}

Source::Source() : buffers_(kWindow + kChunk + 1 + kSlack) {}

std::unique_ptr<Source> Source::open(const std::string& path, Predict predict)
{
    std::unique_ptr<Source> s(new Source);
    s->predict_ = std::move(predict);
    s->index(path);
    for (auto& e : s->entries) {
        e->watch = inWatchApp(e->path);
        if (e->type != Entry::FILE || e->watch) e->state = Entry::READY;
        else s->hashTotal += e->size;
    }
    std::vector<std::unique_ptr<Unsupported>> bad(s->entries.size());
    std::atomic<uint64_t> budget{0};
    // In blocks: most entries take microseconds.
    const size_t block = 32, blocks = (s->entries.size() + block - 1) / block;
    s->pool.each(blocks, [&](size_t b) {
        for (size_t i = b * block; i < std::min(s->entries.size(), (b + 1) * block); i++) {
            Entry& e = *s->entries[i];
            if (e.state.load() == Entry::READY) continue;
            try {
                sniff(e, &budget);
                s->hash(e);
            }
            catch (const Unsupported& u) { bad[i].reset(new Unsupported(u)); }
            catch (const std::exception& x) { bad[i].reset(new Unsupported(x.what(), s->entries[i]->path)); }
        }
    });
    for (auto& b : bad) if (b) throw *b;
    return s;
}

void Source::index(const std::string& path)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) throw Unsupported("couldn't open the archive");
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 22) { close(fd); throw Unsupported("the file isn't a readable zip archive"); }
    fileSize = (uint64_t)st.st_size;
    void* m = mmap(nullptr, (size_t)fileSize, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED) throw Unsupported("couldn't map the archive");
    map_ = (const uint8_t*)m;

    const uint64_t floor = fileSize > 22 + 0xffff ? fileSize - 22 - 0xffff : 0;
    uint64_t end = fileSize - 22;
    while (le32(map_ + end) != 0x06054b50) { if (end == floor) throw Unsupported("the file isn't a readable zip archive"); end--; }
    const uint8_t* q = map_ + end;
    uint64_t count = le16(q + 10), size = le32(q + 12), offset = le32(q + 16);
    if (le16(q + 4) || le16(q + 6) || le16(q + 8) != count) throw Unsupported("the archive is split over several files");
    uint64_t dirEnd = end;
    if (end >= 20 && le32(map_ + end - 20) == 0x07064b50) {
        const uint64_t at = le64(map_ + end - 12);
        if (at > end - 20 || end - 20 - at < 56 || le32(map_ + at) != 0x06064b50) throw Unsupported("its zip64 directory is damaged");
        const uint8_t* z = map_ + at;
        if (le32(z + 16) || le32(z + 20) || le64(z + 24) != le64(z + 32)) throw Unsupported("the archive is split over several files");
        count = le64(z + 32);
        size = le64(z + 40);
        offset = le64(z + 48);
        dirEnd = at;
    } else if (count == 0xffff || size == 0xffffffff || offset == 0xffffffff) {
        throw Unsupported("its zip64 directory is missing");
    }
    if (offset > dirEnd || size != dirEnd - offset) throw Unsupported("has data in front of or behind its zip directory");
    if (count > size / 46) throw Unsupported("its zip directory is damaged");

    std::set<std::string> folders;
    uint64_t at = offset, totalPacked = 0, totalSize = 0;
    entries.reserve((size_t)count);
    for (uint64_t i = 0; i < count; i++) {
        if (dirEnd - at < 46 || le32(map_ + at) != 0x02014b50) throw Unsupported("its zip directory is damaged");
        const uint8_t* c = map_ + at;
        const uint16_t madeBy = le16(c + 4), flags = le16(c + 8), method = le16(c + 10);
        const size_t nameLen = le16(c + 28), extraLen = le16(c + 30), commentLen = le16(c + 32);
        if (dirEnd - at - 46 < nameLen + extraLen + commentLen) throw Unsupported("its zip directory is damaged");
        at += 46 + nameLen + extraLen + commentLen;
        std::string name((const char*)c + 46, nameLen);
        if (name.size() >= 1024 || memchr(name.data(), 0, name.size())) throw Unsupported("has an entry name that is too long or contains a NUL byte");
        bool folder = !name.empty() && name.back() == '/';
        if (folder) name.pop_back();
        if (name.empty() || (name != "Payload" && name.compare(0, 8, "Payload/"))) continue;

        size_t start = 0;
        for (;;) {
            size_t slash = name.find('/', start), stop = slash == std::string::npos ? name.size() : slash;
            if (stop == start || stop - start > 255 || (stop - start == 1 && name[start] == '.') || !name.compare(start, stop - start, "..")) {
                throw Unsupported("has an unusual path", name);
            }
            if (slash == std::string::npos) break;
            start = slash + 1;
        }
        if (name.find_first_of(":\\") != std::string::npos) throw Unsupported("has an unusual path", name);
        if (!validUTF8(name)) throw Unsupported("has a name that isn't UTF-8", name);
        if (name.find_first_of("\n\r\t") != std::string::npos) throw Unsupported("has a line break or tab in its name", name);
        if (flags & 1) throw Unsupported("is encrypted", name);
        if (flags & 0x20) throw Unsupported("is patched data", name);
        if (!folder && method != 0 && method != 8) throw Unsupported("uses an unsupported compression method", name);

        std::unique_ptr<Entry> e(new Entry);
        e->path = name;
        e->type = folder ? Entry::FOLDER : Entry::FILE;
        e->method = method;
        e->dosTime = le16(c + 12);
        e->dosDate = le16(c + 14);
        e->crc = le32(c + 16);
        e->packed = le32(c + 20);
        e->size = le32(c + 24);
        uint64_t local = le32(c + 42);
        const uint8_t* x = c + 46 + nameLen;
        for (size_t k = 0; k + 4 <= extraLen;) {
            const size_t id = le16(x + k), len = le16(x + k + 2);
            if (k + 4 + len > extraLen) break;
            if (id == 1) {
                size_t j = k + 4;
                const size_t stop = j + len;
                auto take = [&](uint64_t& v) {
                    if (v != 0xffffffff) return;
                    if (j + 8 > stop) throw Unsupported("has a damaged zip64 entry", name);
                    v = le64(x + j);
                    j += 8;
                };
                take(e->size);
                take(e->packed);
                take(local);
            }
            k += 4 + len;
        }
        if (local > offset || offset - local < 30 || le32(map_ + local) != 0x04034b50) throw Unsupported("has a damaged local header", name);
        const uint8_t* l = map_ + local;
        const uint16_t localFlags = le16(l + 6);
        if ((le16(l + 8) != method && !folder) || le16(l + 26) != nameLen || memcmp(l + 30, c + 46, std::min<uint64_t>(nameLen, offset - local - 30))) {
            throw Unsupported("has a local header that disagrees with the directory", name);
        }
        if (!(localFlags & 8) && (le32(l + 14) != e->crc || (le32(l + 18) != 0xffffffff && le32(l + 18) != e->packed) ||
                                  (le32(l + 22) != 0xffffffff && le32(l + 22) != e->size))) {
            throw Unsupported("has a local header that disagrees with the directory", name);
        }
        const uint64_t data = local + 30 + nameLen + le16(l + 28);
        if (data > offset || e->packed > offset - data) throw Unsupported("runs past the end of the archive", name);
        // Deflate packs 1032 to 1 at most, and no two files share their bytes. A bomb claims more.
        if (!folder && method == 8 && e->size / 1032 > e->packed) throw Unsupported("claims to unpack to more than it can", name);
        totalPacked += e->packed;
        totalSize += e->size;
        if (totalPacked > fileSize || totalSize > kMostUnpacked || e->size > kMostUnpacked) throw Unsupported("the archive claims to unpack to more than it can");
        e->data = map_ + data;
        const uint32_t mode = (madeBy >> 8) == 3 ? le32(c + 38) >> 16 : 0;
        if (folder) {
            if (e->size || e->packed) { if (e->size) throw Unsupported("is a folder with contents", name); }
            if (!folders.insert(name).second) continue;
        } else {
            if (method == 0 && e->packed != e->size) throw Unsupported("has a size that doesn't add up", name);
            if ((mode & S_IFMT) == S_IFLNK) {
                if (!e->size || e->size > 1023) throw Unsupported("is a symlink with no target or one that is too long", name);
                e->type = Entry::LINK;
                e->link.resize((size_t)e->size);
                Reader(*e).read((uint8_t*)&e->link[0], e->link.size());
                if (crc32(0, (const uint8_t*)e->link.data(), e->link.size()) != e->crc || memchr(e->link.data(), 0, e->link.size())) {
                    throw Unsupported("is a damaged symlink", name);
                }
                if (!validUTF8(e->link) || e->link.find_first_of("\n\r\t") != std::string::npos) throw Unsupported("is a symlink with an unusual target", name);
            } else if ((mode & S_IFMT) && (mode & S_IFMT) != S_IFREG) {
                // Written as a regular file by the classic pipeline too, but too odd to guess about.
                throw Unsupported("has an unusual file type", name);
            }
            auto same = byPath.emplace(name, e.get());
            if (!same.second) {
                // The same file again is harmless. Two different ones aren't: which is right depends on who unpacks it.
                const Entry& first = *same.first->second;
                if (first.crc != e->crc || first.size != e->size || first.type != e->type) throw Unsupported("is in the archive twice", name);
                continue;
            }
        }
        e->mode = mode & 0777;
        entries.push_back(std::move(e));
    }
    if (at != dirEnd) throw Unsupported("its zip directory is damaged");

    // A path can't be both a file and a folder, and nothing may sit behind a symlink.
    for (auto& e : entries) {
        for (size_t slash = e->path.find('/'); slash != std::string::npos; slash = e->path.find('/', slash + 1)) {
            if (byPath.count(e->path.substr(0, slash))) throw Unsupported("sits inside a file", e->path);
        }
        if (e->type == Entry::FOLDER && byPath.count(e->path)) throw Unsupported("is both a file and a folder", e->path);
    }
    sorted.reserve(byPath.size());
    for (auto& f : byPath) sorted.push_back(f.second);
    for (auto& e : entries) if (e->type == Entry::FOLDER) this->folders.push_back(e.get());
    madvise((void*)map_, (size_t)fileSize, MADV_WILLNEED);
}

std::string Source::appPath() const
{
    for (auto& e : entries) {
        const size_t slash = e->path.find('/', 8);
        if (e->path.size() < 13 || (slash == std::string::npos && e->type != Entry::FOLDER)) continue;
        const std::string p = e->path.substr(0, slash);
        if (p.size() > 12 && !p.compare(p.size() - 4, 4, ".app")) return p;
    }
    return "";
}

Source::~Source()
{
    cancel_ = true;
    {
        // Jobs hold references into this object; wait for the ones in flight.
        std::unique_lock<std::mutex> g(lock_);
        changed_.wait(g, [&] { return unfinished_.load() == 0; });
    }
    pool.stop();
    if (map_) munmap((void*)map_, (size_t)fileSize);
}

// ---- Hashing ------------------------------------------------------------------------------------------------------

struct Source::Job : std::enable_shared_from_this<Job> {
    struct Chunk {
        std::shared_ptr<Job> job;
        Buffers::Ref memory;
        const uint8_t* p = nullptr;
        size_t n = 0;
        uint64_t offset = 0;
        // The last chunk's release can end the job, and with it the source.
        ~Chunk() { if (memory) job->s.buffers_.put(std::move(memory)); job->released(); }
    };
    typedef std::shared_ptr<Chunk> ChunkRef;

    // Work that must see the chunks in order, one at a time.
    struct Strand {
        std::mutex lock;
        std::deque<ChunkRef> queue;
        bool running = false;
        std::function<void(const uint8_t*, uint64_t, size_t)> run;
    };

    Source& s;
    Entry& e;
    const uint64_t priority;
    Inflate inflate;
    uint64_t produced = 0;
    size_t chunks = 0;
    std::vector<uint8_t> carry;     // up to 32 KB of history, then bytes decoded past the last chunk
    size_t carryHistory = 0;
    uint32_t crc = 0;
    struct Edge { uint64_t at; Slice* slice; bool end; uint32_t crc; };
    std::vector<Edge> edges;        // where the unchanged code of each slice starts and ends, in file order
    size_t passed = 0;              // edges `crc` has reached
    Digests whole;
    std::vector<std::unique_ptr<Strand>> strands;

    std::mutex lock;
    int live = 0;
    bool paused = false, produceDone = false, over = false;
    std::atomic<bool> stopped{false};    // failed for a reason that isn't the file's
    std::string error;

    Job(Source& s, Entry& e) : s(s), e(e), priority(priorityOf(e)) {}

    // Planning waits for what the app and its extensions were allowed to do, which sits at the end of their executables.
    // Those are often the smallest code there is, so by size alone they would come after everything that isn't waited for.
    static uint64_t priorityOf(const Entry& e)
    {
        if (leftOut(e.path)) return 0;
        if (!e.mach) return e.size;
        const bool program = std::any_of(e.mach->slices.begin(), e.mach->slices.end(), [](const Slice& s) { return s.info.filetype == 2; });
        return (program ? 3ull << 48 : 1ull << 48) + e.size;
    }
    // Made only when its turn comes: a decoder is 14 KB, and big apps have 20,000 files.
    static void queue(Source& s, Entry& e)
    {
        s.pool.add(priorityOf(e), [&s, &e] {
            if (s.cancel_) { s.finished(e, Entry::FAILED, "cancelled"); return; }
            auto job = std::make_shared<Job>(s, e);
            job->guarded([&] { job->begin(); });
        });
    }

    // Parts FastSign never signs along: hashed last, in case they are kept after all.
    static bool leftOut(const std::string& path)
    {
        const size_t app = path.find('/', 8);
        return app != std::string::npos && !path.compare(app + 1, 9, "AppClips/");
    }

    // Nothing may leave a pool thread. What can throw here is running out of memory.
    template <class F> void guarded(F f)
    {
        try { f(); }
        catch (const std::exception& x) { stopped = true; fail(x.what()); }
    }

    void begin()
    {
        std::vector<std::string> heads;
        if (e.mach && e.mach->simple()) {
            // No seal lists the app's own executable, so it needs no hash of its own.
            const bool own = e.mach->slices[0].info.filetype == 2 && std::count(e.path.begin(), e.path.end(), '/') == 2;
            if (s.predict_ && !own) heads = s.predict_(e);
        }
        {
            std::lock_guard<std::mutex> g(s.lock_);
            e.state = Entry::RUNNING;
            e.began = std::chrono::steady_clock::now();
            auto it = s.demanded_.find(&e);
            if (it != s.demanded_.end()) heads = it->second;
        }
        for (auto& h : heads) {
            Midstate m;
            m.digests.add(h.data(), h.size());
            m.head = std::move(h);
            e.midstates.push_back(std::move(m));
        }
        if (e.method == 8) inflate.init(e.data, (size_t)e.packed);
        if (e.mach) {
            for (Slice& sl : e.mach->slices) {
                if (!sl.bodyLength()) continue;
                edges.push_back({sl.offset + sl.head.size(), &sl, false, 0});
                edges.push_back({sl.offset + sl.bodyEnd, &sl, true, 0});
            }
            std::stable_sort(edges.begin(), edges.end(), [](const Edge& a, const Edge& b) { return a.at < b.at; });
        }
        if (e.size <= kChunk) { small(); return; }
        if (e.mach) {
            const Slice& sl = e.mach->slices[0];
            const uint64_t from = sl.offset + sl.head.size(), to = sl.offset + sl.bodyEnd;
            for (auto& m : e.midstates) {
                Digests* d = &m.digests;
                auto clip = [from, to](const uint8_t* p, uint64_t at, size_t n, const std::function<void(const uint8_t*, size_t)>& f) {
                    uint64_t a = std::max(at, from), b = std::min(at + n, to);
                    if (a < b) f(p + (a - at), (size_t)(b - a));
                };
                strand([d, clip](const uint8_t* p, uint64_t at, size_t n) { clip(p, at, n, [d](const uint8_t* p, size_t n) { SHA1_Update(&d->s1, p, n); }); });
                strand([d, clip](const uint8_t* p, uint64_t at, size_t n) { clip(p, at, n, [d](const uint8_t* p, size_t n) { SHA256_Update(&d->s256, p, n); }); });
            }
        } else {
            strand([this](const uint8_t* p, uint64_t, size_t n) { SHA1_Update(&whole.s1, p, n); });
            strand([this](const uint8_t* p, uint64_t, size_t n) { SHA256_Update(&whole.s256, p, n); });
        }
        step();
    }

    void strand(std::function<void(const uint8_t*, uint64_t, size_t)> f)
    {
        strands.emplace_back(new Strand);
        strands.back()->run = std::move(f);
    }

    // Everything for a file that fits one chunk, on this thread.
    void small()
    {
        const uint8_t* p = e.data;
        if (e.method == 8) {
            static thread_local std::vector<uint8_t> buffer;
            if (buffer.size() < kChunk + 1 + kSlack) buffer.resize(kChunk + 1 + kSlack);
            uint8_t* op = buffer.data();
            auto r = inflate.run(op, buffer.data() + e.size + 1, buffer.data());
            if (r != Inflate::DONE || (uint64_t)(op - buffer.data()) != e.size) { done("its compressed data is damaged"); return; }
            if (inflate.consumed() != e.packed) { done("has data behind its compressed contents"); return; }
            p = buffer.data();
        }
        const size_t n = (size_t)e.size;
        checksum(p, 0, n);
        if (e.mach) {
            code(p, 0, n);
            if (e.mach->simple()) {
                const Slice& sl = e.mach->slices[0];
                for (auto& m : e.midstates) if (sl.bodyLength()) m.digests.add(p + sl.offset + sl.head.size(), (size_t)sl.bodyLength());
            }
        } else whole.add(p, n);
        done("");
    }

    // The end of a file that had no chunks.
    void done(const std::string& why)
    {
        { std::lock_guard<std::mutex> g(lock); over = true; }
        end(why);
    }

    // Page hashes and the old signature, for whatever part of the slices this chunk covers.
    void code(const uint8_t* p, uint64_t at, size_t n)
    {
        for (Slice& sl : e.mach->slices) {
            const uint64_t from = std::max(at, sl.offset + sl.bodyEnd), to = std::min(at + n, sl.offset + sl.length);
            if (from < to) memcpy(&sl.tail[(size_t)(from - sl.offset - sl.bodyEnd)], p + (from - at), (size_t)(to - from));
            if (sl.offset % kPage) continue;    // hashed at the end: its pages straddle chunks
            uint64_t a = std::max(at, sl.offset + sl.head.size()), b = std::min(at + n, sl.offset + sl.bodyEnd);
            if (sl.head.size() % kPage || a >= b) continue;
            const size_t first = (size_t)((a - sl.offset) / kPage), full = (size_t)((b - a) / kPage);
            sha256Pages(p + (a - at), full, &sl.pages[first * 32]);
            if (const size_t rest = (size_t)((b - a) % kPage)) lastPage(sl, p + (b - at) - rest, rest);
        }
    }

    // The final partial page. An unsigned file's code is padded with zeros to 16 bytes.
    static void lastPage(Slice& sl, const uint8_t* p, size_t n)
    {
        uint8_t page[kPage] = {0};
        memcpy(page, p, n);
        const size_t length = (size_t)(sl.info.codeLength % kPage ? sl.info.codeLength % kPage : kPage);
        SHA256(page, length, &sl.pages[sl.pages.size() - 32]);
    }

    // The checksum of the whole file, noted on the way at every edge.
    void checksum(const uint8_t* p, uint64_t at, size_t n)
    {
        const uint64_t end = at + n;
        for (; passed < edges.size() && edges[passed].at <= end; passed++) {
            const size_t k = (size_t)(edges[passed].at - at);
            crc = crc32(crc, p, k);
            p += k;
            at += k;
            edges[passed].crc = crc;
        }
        crc = crc32(crc, p, (size_t)(end - at));
    }

    // With the checksum of A and of A followed by B, that of B: moving A's behind B's length and taking it out again.
    void bodyCrcs()
    {
        for (size_t i = 0; i < edges.size(); i++) {
            if (edges[i].end) continue;
            Slice& sl = *edges[i].slice;
            size_t j = i + 1;
            while (edges[j].slice != &sl) j++;
            sl.bodyCrc = edges[j].crc ^ crc32Join(edges[i].crc, 0, sl.bodyLength());
        }
    }

    ChunkRef chunk()
    {
        { std::lock_guard<std::mutex> g(lock); live++; }
        ChunkRef c(new Chunk);
        c->job = shared_from_this();
        c->offset = produced;
        c->n = (size_t)std::min<uint64_t>(kChunk, e.size - produced);
        return c;
    }

    // Decodes the next chunk. Empty string on success.
    std::string decode(Chunk& c, bool last)
    {
        if (e.method == 0) { c.p = e.data + c.offset; return ""; }
        c.memory = s.buffers_.get();
        uint8_t* out = c.memory.get() + kWindow;
        if (!carry.empty()) memcpy(out - carryHistory, carry.data(), carry.size());
        uint8_t* op = out + (carry.size() - carryHistory);
        uint8_t* limit = out + c.n;
        auto r = Inflate::MORE;
        if (op < limit || last) r = inflate.run(op, last ? limit + 1 : limit, out - carryHistory);
        if (r == Inflate::BAD) return "its compressed data is damaged";
        if (last ? (r != Inflate::DONE || op != limit) : op < limit) return "its compressed data doesn't match its size";
        if (last && inflate.consumed() != e.packed) return "has data behind its compressed contents";
        c.p = out;
        if (!last) {
            carryHistory = kWindow;
            carry.assign(limit - kWindow, op);
        }
        return "";
    }

    void step()
    {
        for (;;) {
            if (s.cancel_) { stopped = true; fail("cancelled"); return; }
            const bool last = e.size - produced <= kChunk;
            ChunkRef c = chunk();
            std::string bad = decode(*c, last);
            if (!bad.empty()) { fail(bad); return; }
            checksum(c->p, c->offset, c->n);
            if (e.mach) {
                auto self = shared_from_this();
                s.pool.add(priority, [self, c] { self->code(c->p, c->offset, c->n); });
            }
            for (auto& st : strands) push(*st, c);
            produced += c->n;
            chunks++;
            if (e.mach && e.method == 8 && !last && chunks % kChunksPerCheckpoint == 0) {
                e.checkpoints.emplace_back(new Checkpoint{produced, inflate, std::string(carry.begin(), carry.end())});
            }
            s.hashedBytes += c->n;
            c.reset();
            std::lock_guard<std::mutex> g(lock);
            if (last) { produceDone = true; break; }
            if (live >= kMostChunks) { paused = true; return; }
        }
        settle();
    }

    void push(Strand& st, const ChunkRef& c)
    {
        {
            std::lock_guard<std::mutex> g(st.lock);
            st.queue.push_back(c);
            if (st.running) return;
            st.running = true;
        }
        auto self = shared_from_this();
        Strand* p = &st;
        s.pool.add(priority, [self, p] {
            for (;;) {
                ChunkRef c;
                {
                    std::lock_guard<std::mutex> g(p->lock);
                    if (p->queue.empty()) { p->running = false; return; }
                    c = std::move(p->queue.front());
                    p->queue.pop_front();
                }
                p->run(c->p, c->offset, c->n);
            }
        });
    }

    void fail(const std::string& why)
    {
        { std::lock_guard<std::mutex> g(lock); if (error.empty()) error = why; produceDone = true; }
        settle();
    }

    void released()
    {
        bool resume = false;
        {
            std::lock_guard<std::mutex> g(lock);
            live--;
            if (paused && live <= kFewChunks) { paused = false; resume = true; }
        }
        if (resume) {
            auto self = shared_from_this();
            s.pool.add(priority + 1, [self] { self->guarded([&] { self->step(); }); });
        } else settle();
    }

    void settle()
    {
        {
            std::lock_guard<std::mutex> g(lock);
            if (!produceDone || live || over) return;
            over = true;
        }
        end(error);
    }

    void end(std::string why)
    {
        if (why.empty() && crc != e.crc) why = "its contents don't match their checksum";
        // Everything found here was in the file as it came, but for running out of memory or being told to stop.
        e.damaged = !why.empty() && !stopped;
        if (why.empty() && e.mach) {
            bodyCrcs();
            try {
                for (Slice& sl : e.mach->slices) if (sl.offset % kPage && sl.bodyLength()) oddSlice(sl);
            } catch (const Unsupported& u) { why = u.reason; }
        }
        if (why.empty() && !e.mach) whole.finish(e.sha1, e.sha256);
        if (e.size <= kChunk) s.hashedBytes += e.size;
        s.finished(e, why.empty() ? Entry::READY : Entry::FAILED, why);
    }

    // A slice that doesn't start on a page boundary of the file.
    void oddSlice(Slice& sl)
    {
        Reader r(e);
        r.skip(sl.offset + sl.head.size());
        uint8_t page[kPage];
        uint64_t at = sl.head.size();
        for (; at + kPage <= sl.bodyEnd; at += kPage) { r.read(page, kPage); SHA256(page, kPage, &sl.pages[(size_t)(at / kPage) * 32]); }
        if (at < sl.bodyEnd) { r.read(page, (size_t)(sl.bodyEnd - at)); lastPage(sl, page, (size_t)(sl.bodyEnd - at)); }
    }
};

void Source::finished(Entry& e, int state, std::string error)
{
    std::vector<Waiter> calls;
    {
        std::lock_guard<std::mutex> g(lock_);
        e.error = std::move(error);
        e.state = state;
        auto it = waiters_.find(&e);
        if (it != waiters_.end()) { calls = std::move(it->second); waiters_.erase(it); }
    }
    for (Waiter& w : calls) w.call();
    // Notified under the lock: the destructor may run as soon as it sees the count reach zero.
    std::lock_guard<std::mutex> g(lock_);
    if (!e.owned && !cancel_) {
        const auto now = std::chrono::steady_clock::now();
        hashedAfter = std::chrono::duration_cast<std::chrono::microseconds>(now - opened).count();
        const int64_t took = std::chrono::duration_cast<std::chrono::microseconds>(now - e.began).count();
        if (took > longest_.microseconds) longest_ = {took, e.size};
    }
    if (!--unfinished_) buffers_.clear();
    changed_.notify_all();
}

void Source::whenReady(Entry& e, const void* owner, std::function<void()> f)
{
    {
        std::lock_guard<std::mutex> g(lock_);
        if (e.state.load() < Entry::READY) { waiters_[&e].push_back({owner, std::move(f)}); return; }
    }
    f();
}

int Source::forget(const void* owner)
{
    std::lock_guard<std::mutex> g(lock_);
    int n = 0;
    for (auto it = waiters_.begin(); it != waiters_.end();) {
        auto& v = it->second;
        size_t before = v.size();
        v.erase(std::remove_if(v.begin(), v.end(), [&](const Waiter& w) { return w.owner == owner; }), v.end());
        n += (int)(before - v.size());
        it = v.empty() ? waiters_.erase(it) : std::next(it);
    }
    return n;
}

void Source::hash(Entry& e)
{
    unfinished_++;
    Job::queue(*this, e);
}

Entry& Source::add(const std::string& path, const std::string& bytes, uint32_t mode)
{
    std::lock_guard<std::mutex> a(addLock_);
    for (auto& x : extra_) {
        if (x->path == path && x->mode == mode && x->size == bytes.size() && !memcmp(x->data, bytes.data(), bytes.size())) return *x;
    }
    std::unique_ptr<Entry> entry(new Entry);
    Entry& e = *entry;
    auto held = std::make_shared<std::string>(bytes);
    e.path = path;
    e.data = (const uint8_t*)held->data();
    e.size = e.packed = held->size();
    e.crc = crc32(0, e.data, held->size());
    e.owned = held;
    e.mode = mode;
    auto old = byPath.find(path);
    e.dosTime = old == byPath.end() ? 0 : old->second->dosTime;
    e.dosDate = old == byPath.end() ? (2026 - 1980) << 9 | 1 << 5 | 1 : old->second->dosDate;
    sniff(e);
    extra_.push_back(std::move(entry));
    hash(e);
    return e;
}

std::shared_ptr<const Source::Signed> Source::signedBefore(const std::string& key)
{
    std::lock_guard<std::mutex> g(lock_);
    auto it = signed_.find(key);
    if (it == signed_.end()) return nullptr;
    it->second->used = round_;
    return it->second;
}

void Source::remember(const std::string& key, std::shared_ptr<Signed> r)
{
    std::lock_guard<std::mutex> g(lock_);
    r->used = round_;
    signed_[key] = std::move(r);
}

void Source::newRound()
{
    std::lock_guard<std::mutex> g(lock_);
    round_++;
    for (auto it = signed_.begin(); it != signed_.end();) it = it->second->used < round_ - 3 ? signed_.erase(it) : std::next(it);
}

void Source::wait(Entry& e)
{
    if (e.state.load() < Entry::READY) {
        std::unique_lock<std::mutex> g(lock_);
        changed_.wait(g, [&] { return e.state.load() >= Entry::READY; });
    }
    if (e.state.load() == Entry::FAILED) throw Unsupported(e.error, e.path, e.damaged);
}

void Source::waitAll()
{
    {
        std::unique_lock<std::mutex> g(lock_);
        changed_.wait(g, [&] { return unfinished_.load() == 0; });
    }
    for (auto& e : entries) if (e->state.load() == Entry::FAILED) throw Unsupported(e->error, e->path, e->damaged);
}

bool Source::demandHeads(Entry& e, std::vector<std::string> heads)
{
    std::lock_guard<std::mutex> g(lock_);
    if (e.state.load() != Entry::WAITING) return false;
    demanded_[&e] = std::move(heads);
    return true;
}

Digests Source::digestFor(Entry& e, const std::string& head)
{
    wait(e);
    const Slice& sl = e.mach->slices[0];
    readAgain += sl.bodyLength();
    Digests d;
    d.add(head.data(), head.size());
    std::vector<uint8_t> buffer((size_t)std::min<uint64_t>(1 << 20, sl.bodyLength()));
    for (uint64_t at = sl.head.size(); at < sl.bodyEnd;) {
        const size_t n = (size_t)std::min<uint64_t>(buffer.size(), sl.bodyEnd - at);
        read(e, sl.offset + at, buffer.data(), n);
        d.add(buffer.data(), n);
        at += n;
    }
    return d;
}

// ---- Random access ------------------------------------------------------------------------------------------------

void Source::decode(Entry& e, size_t i, Segment& out)
{
    const uint64_t from = i ? e.checkpoints[i - 1]->out : 0, to = i < e.checkpoints.size() ? e.checkpoints[i]->out : e.size;
    bool ok = true;
    try {
        out.bytes.resize((size_t)(to - from));
        Reader r(e, i ? e.checkpoints[i - 1].get() : nullptr);
        r.read(out.bytes.data(), out.bytes.size());
    } catch (...) { ok = false; }
    std::lock_guard<std::mutex> g(segmentLock_);
    out.ready = ok;
    out.failed = !ok;
    segmentReady_.notify_all();
}

std::shared_ptr<Source::Segment> Source::segment(Entry& e, size_t i, bool ahead)
{
    const SegmentKey key(&e, i);
    std::shared_ptr<Segment> seg;
    {
        std::unique_lock<std::mutex> g(segmentLock_);
        auto it = segments_.find(key);
        if (it == segments_.end()) {
            seg = std::make_shared<Segment>();
            segments_[key] = seg;
            while (segments_.size() > 12 && !recent_.empty()) { segments_.erase(recent_.back()); recent_.pop_back(); }
            recent_.push_front(key);
        } else {
            seg = it->second;
            if (!ahead) { recent_.remove(key); recent_.push_front(key); }
        }
        if (ahead) {
            if (it != segments_.end() || cancel_) return seg;
        } else if (seg->claimed) {
            segmentReady_.wait(g, [&] { return seg->ready || seg->failed; });
            return seg;
        } else seg->claimed = true;
    }
    if (ahead) {
        unfinished_++;
        Entry* p = &e;
        // Claimed only once it runs, so a reader that gets there first decodes it instead of waiting in the queue.
        pool.add(1ull << 62, [this, p, i, seg] {
            bool mine;
            { std::lock_guard<std::mutex> g(segmentLock_); mine = !seg->claimed && !cancel_; if (mine) seg->claimed = true; }
            if (mine) decode(*p, i, *seg);
            std::lock_guard<std::mutex> g(lock_);
            if (!--unfinished_) buffers_.clear();
            changed_.notify_all();
        });
        return seg;
    }
    decode(e, i, *seg);
    return seg;
}

void Source::read(Entry& e, uint64_t offset, uint8_t* to, size_t n, bool ahead)
{
    if (offset > e.size || n > e.size - offset) throw Unsupported("a read past its end", e.path);
    if (e.method == 0) { memcpy(to, e.data + offset, n); return; }
    if (e.mach) wait(e);
    else if (e.size > 256 << 20) throw Unsupported("is too large to read whole", e.path);
    while (n) {
        size_t i = 0;
        for (size_t lo = 0, hi = e.checkpoints.size(); lo < hi;) {
            size_t mid = (lo + hi) / 2;
            if (e.checkpoints[mid]->out <= offset) i = lo = mid + 1; else hi = mid;
        }
        if (ahead) for (size_t k = 1; k <= 3 && i + k <= e.checkpoints.size(); k++) segment(e, i + k, true);
        auto seg = segment(e, i, false);
        if (seg->failed) throw Unsupported("its compressed data is damaged", e.path);
        const uint64_t from = i ? e.checkpoints[i - 1]->out : 0;
        const size_t skip = (size_t)(offset - from), k = std::min(n, seg->bytes.size() - skip);
        memcpy(to, seg->bytes.data() + skip, k);
        to += k;
        offset += k;
        n -= k;
    }
}

std::string Source::contents(Entry& e)
{
    if (e.type != Entry::FILE) throw Unsupported("isn't a file", e.path);
    if (e.size > 256 << 20) throw Unsupported("is too large to read whole", e.path);
    std::string s((size_t)e.size, 0);
    if (e.size) Reader(e).read((uint8_t*)&s[0], s.size());
    if (crc32(0, (const uint8_t*)s.data(), s.size()) != e.crc) throw Unsupported("its contents don't match their checksum", e.path, true);
    return s;
}

} // namespace flash
