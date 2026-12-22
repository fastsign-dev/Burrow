#include "ipa.h"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

namespace flash {

namespace {
void le16(std::string& s, uint32_t v) { s += (char)v; s += (char)(v >> 8); }
void le32(std::string& s, uint32_t v) { le16(s, v & 0xffff); le16(s, v >> 16); }
void le64(std::string& s, uint64_t v) { le32(s, (uint32_t)v); le32(s, (uint32_t)(v >> 32)); }
constexpr uint32_t k32 = 0xffffffff;

bool ascii(const std::string& s) { return std::all_of(s.begin(), s.end(), [](char c) { return !(c & 0x80); }); }
std::string nameOf(const Node& n) { return n.type == Entry::FOLDER ? *n.path + "/" : *n.path; }
size_t nameLength(const Node& n) { return n.path->size() + (n.type == Entry::FOLDER); }
bool wideSizes(uint64_t packed, uint64_t size) { return packed >= k32 || size >= k32; }
size_t extraLength(uint64_t packed, uint64_t size, uint64_t start)
{
    size_t n = (wideSizes(packed, size) ? 16 : 0) + (start >= k32 ? 8 : 0);
    return n ? n + 4 : 0;
}
} // namespace

Ipa::Ipa(Signing& s) : s_(s)
{
    // Folders first, then what is ready from the start, then files in the order they get signed, so a download that
    // begins right away rarely has to wait.
    std::vector<int> late;
    auto add = [&](int i) {
        const Node& n = s_.nodes[(size_t)i];
        Item it;
        it.node = i;
        it.method = 0;
        if (n.type == Entry::FOLDER) it.packed = it.size = 0;
        else if (n.type == Entry::LINK) it.packed = it.size = n.link->size();
        else if (n.mach >= 0) it.packed = it.size = s_.machs[(size_t)n.mach]->size;
        else if (n.seal >= 0) it.packed = it.size = s_.bundles[(size_t)n.seal]->seal.size();
        else { it.packed = n.entry->packed; it.size = n.entry->size; it.method = n.entry->method; }
        if (it.size == 0 && it.packed == 0) it.method = 0;
        it.header = (uint32_t)(30 + nameLength(n) + (wideSizes(it.packed, it.size) ? 20 : 0));
        it.start = size_;
        size_ += it.header + it.packed;
        directorySize_ += 46 + nameLength(n) + extraLength(it.packed, it.size, it.start);
        items_.push_back(it);
    };
    const int n = (int)s_.nodes.size();
    items_.reserve((size_t)n);
    for (int i = 0; i < n; i++) if (s_.nodes[(size_t)i].type == Entry::FOLDER) add(i);
    std::vector<int> plain;
    for (int i = 0; i < n; i++) {
        const Node& x = s_.nodes[(size_t)i];
        if (x.type != Entry::FOLDER && x.mach < 0 && x.seal < 0) plain.push_back(i);
    }
    std::sort(plain.begin(), plain.end(), [&](int a, int b) {
        const Entry *x = s_.nodes[(size_t)a].entry, *y = s_.nodes[(size_t)b].entry;
        // In the order they sit in the source file, new files last: where those are in memory says nothing.
        if (!x->owned != !y->owned) return !x->owned;
        return x->owned || x->data == y->data ? a < b : x->data < y->data;
    });
    for (int i : plain) add(i);
    for (int i = 0; i < n; i++) if (s_.nodes[(size_t)i].mach >= 0 && s_.machs[(size_t)s_.nodes[(size_t)i].mach]->bundle < 0) add(i);
    std::vector<int> order(s_.bundles.size());
    for (size_t b = 0; b < order.size(); b++) order[b] = (int)b;
    auto depth = [&](int b) { const std::string& p = s_.bundles[(size_t)b]->path; return std::count(p.begin(), p.end(), '/'); };
    std::stable_sort(order.begin(), order.end(), [&](int a, int b) { return depth(a) > depth(b); });
    for (int b : order) {
        if (!b) lastPart_ = size_;
        add(s_.bundles[(size_t)b]->sealNode);
        add(s_.machs[(size_t)s_.bundles[(size_t)b]->exe]->node);
    }
    directoryStart_ = size_;
    size_ += directorySize_ + 22;
    if (items_.size() >= 0xffff || directoryStart_ >= k32 || directorySize_ >= k32) size_ += 56 + 20;
}

uint32_t Ipa::crcOf(const Node& n)
{
    if (n.type == Entry::FOLDER) return 0;
    if (n.type == Entry::LINK) return crc32(0, (const uint8_t*)n.link->data(), n.link->size());
    s_.waitFor(n);
    if (n.mach >= 0) return s_.machs[(size_t)n.mach]->crc;
    if (n.seal >= 0) return s_.bundles[(size_t)n.seal]->crc;
    return n.entry->crc;
}

std::string Ipa::localHeader(const Item& i)
{
    const Node& n = s_.nodes[(size_t)i.node];
    const bool wide = wideSizes(i.packed, i.size);
    const std::string name = nameOf(n);
    std::string h;
    le32(h, 0x04034b50);
    le16(h, wide ? 45 : 20);
    le16(h, ascii(name) ? 0 : 0x800);
    le16(h, i.method);
    le16(h, n.entry ? n.entry->dosTime : 0);
    le16(h, n.entry ? n.entry->dosDate : 0x21);
    le32(h, crcOf(n));
    le32(h, wide ? k32 : (uint32_t)i.packed);
    le32(h, wide ? k32 : (uint32_t)i.size);
    le16(h, (uint32_t)name.size());
    le16(h, wide ? 20 : 0);
    h += name;
    if (wide) { le16(h, 1); le16(h, 16); le64(h, i.size); le64(h, i.packed); }
    return h;
}

const std::string& Ipa::directory()
{
    s_.wait();
    std::call_once(built_, [&] {
        std::string d;
        d.reserve((size_t)(size_ - directoryStart_));
        for (const Item& i : items_) {
            const Node& n = s_.nodes[(size_t)i.node];
            const std::string name = nameOf(n);
            const size_t extra = extraLength(i.packed, i.size, i.start);
            const bool wide = wideSizes(i.packed, i.size), far = i.start >= k32;
            le32(d, 0x02014b50);
            le16(d, 0x0300 | (extra ? 45 : 20));
            le16(d, extra ? 45 : 20);
            le16(d, ascii(name) ? 0 : 0x800);
            le16(d, i.method);
            le16(d, n.entry ? n.entry->dosTime : 0);
            le16(d, n.entry ? n.entry->dosDate : 0x21);
            le32(d, crcOf(n));
            le32(d, wide ? k32 : (uint32_t)i.packed);
            le32(d, wide ? k32 : (uint32_t)i.size);
            le16(d, (uint32_t)name.size());
            le16(d, (uint32_t)extra);
            le16(d, 0);
            le16(d, 0);
            le16(d, 0);
            le32(d, n.mode << 16 | (n.type == Entry::FOLDER ? 0x10 : 0));
            le32(d, far ? k32 : (uint32_t)i.start);
            d += name;
            if (extra) {
                le16(d, 1);
                le16(d, (uint32_t)extra - 4);
                if (wide) { le64(d, i.size); le64(d, i.packed); }
                if (far) le64(d, i.start);
            }
        }
        const uint64_t end = directoryStart_ + directorySize_;
        const bool wide = items_.size() >= 0xffff || directoryStart_ >= k32 || directorySize_ >= k32;
        if (wide) {
            le32(d, 0x06064b50); le64(d, 44); le16(d, 0x032d); le16(d, 45); le32(d, 0); le32(d, 0);
            le64(d, items_.size()); le64(d, items_.size()); le64(d, directorySize_); le64(d, directoryStart_);
            le32(d, 0x07064b50); le32(d, 0); le64(d, end); le32(d, 1);
        }
        const uint32_t count = (uint32_t)std::min<size_t>(items_.size(), 0xffff);
        le32(d, 0x06054b50); le16(d, 0); le16(d, 0); le16(d, count); le16(d, count);
        le32(d, (uint32_t)std::min<uint64_t>(directorySize_, k32)); le32(d, (uint32_t)std::min<uint64_t>(directoryStart_, k32)); le16(d, 0);
        if (d.size() != size_ - directoryStart_) throw Unsupported("the zip directory came out at another size");
        directory_ = std::move(d);
    });
    return directory_;
}

void Ipa::contents(const Item& i, uint64_t offset, uint8_t* to, size_t n)
{
    const Node& x = s_.nodes[(size_t)i.node];
    if (x.type == Entry::LINK) memcpy(to, x.link->data() + offset, n);
    else if (x.mach >= 0) { s_.waitFor(x); s_.readMach(*s_.machs[(size_t)x.mach], offset, to, n); }
    else if (x.seal >= 0) { s_.waitFor(x); memcpy(to, s_.bundles[(size_t)x.seal]->seal.data() + offset, n); }
    else memcpy(to, x.entry->data + offset, n);
}

void Ipa::read(uint64_t offset, uint8_t* to, size_t n)
{
    if (offset > size_ || n > size_ - offset) throw Unsupported("a read past the end of the IPA");
    size_t i = (size_t)(std::upper_bound(items_.begin(), items_.end(), offset, [](uint64_t o, const Item& x) { return o < x.start; }) - items_.begin());
    if (i) i--;
    while (n && offset < directoryStart_) {
        const Item& it = items_[i];
        uint64_t in = offset - it.start;
        size_t k;
        if (in < it.header) {
            const std::string h = localHeader(it);
            if (h.size() != it.header) throw Unsupported("a zip header came out at another size");
            k = std::min(n, (size_t)(it.header - in));
            memcpy(to, h.data() + in, k);
        } else {
            in -= it.header;
            if (in == it.packed) { i++; continue; }
            k = (size_t)std::min<uint64_t>(n, it.packed - in);
            contents(it, in, to, k);
        }
        to += k;
        offset += k;
        n -= k;
    }
    if (n) memcpy(to, directory().data() + (offset - directoryStart_), n);
}

std::vector<Part> Ipa::parts(uint64_t offset, uint64_t n)
{
    auto i = std::upper_bound(items_.begin(), items_.end(), offset, [](uint64_t o, const Item& x) { return o < x.start; });
    if (i == items_.begin() || (--i)->start + i->header != offset || i->packed != n || !n) return {};
    const Node& x = s_.nodes[(size_t)i->node];
    if (x.type != Entry::FILE || x.seal >= 0 || x.entry->owned) return {};
    if (x.mach < 0) return {{x.entry->data, 0, n}};
    std::vector<Part> out;
    for (const Piece& p : s_.machs[(size_t)x.mach]->pieces) {
        if (p.length) out.push_back({p.kind == Piece::SOURCE ? x.entry : nullptr, p.offset, p.length});
    }
    return out;
}

bool Ipa::write(const std::string& path)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    const uint64_t step = 4 << 20;
    std::atomic<uint64_t> next{0};
    std::atomic<int> failed{0};
    std::mutex lock;
    std::unique_ptr<Unsupported> bad;
    // On threads of its own: these reads wait for work on the pool.
    auto work = [&] {
        std::vector<uint8_t> b((size_t)step);
        for (uint64_t at; !failed && (at = next.fetch_add(step)) < size_;) {
            const size_t n = (size_t)std::min(step, size_ - at);
            try { read(at, b.data(), n); }
            catch (const Unsupported& u) { std::lock_guard<std::mutex> g(lock); if (!bad) bad.reset(new Unsupported(u)); failed = -1; return; }
            catch (const std::exception& x) { std::lock_guard<std::mutex> g(lock); if (!bad) bad.reset(new Unsupported(x.what())); failed = -1; return; }
            for (size_t k = 0; k < n;) {
                ssize_t w = pwrite(fd, b.data() + k, n - k, (off_t)(at + k));
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) { failed = w < 0 ? errno : EIO; return; }
                k += (size_t)w;
            }
        }
    };
    std::vector<std::thread> threads;
    for (int t = 1; t < 4; t++) threads.emplace_back(work);
    work();
    for (auto& t : threads) t.join();
    int e = failed;
    if (close(fd) && !e) e = errno;
    if (bad || e) unlink(path.c_str());
    if (bad) throw *bad;
    errno = e;
    return e == 0;
}

} // namespace flash
