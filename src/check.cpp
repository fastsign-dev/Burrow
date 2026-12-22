#include "check.h"
#include "../upstream/common/common.h"
#include "../upstream/common/json.h"
#include <algorithm>
#include <cstring>
#include <memory>
#include <mutex>
#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <set>
#include <sys/stat.h>
#include <thread>
#include <unordered_map>
#include <vector>
#include <zlib.h>

namespace flash {

namespace {

struct Problem { std::string reason, file; };
struct Cancelled {};

typedef std::vector<uint8_t> Bytes;

inline uint32_t le16(const uint8_t* p) { return p[0] | p[1] << 8; }
inline uint32_t le32(const uint8_t* p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
inline uint64_t le64(const uint8_t* p) { return le32(p) | (uint64_t)le32(p + 4) << 32; }
inline uint32_t be32(const uint8_t* p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
inline uint64_t be64(const uint8_t* p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }

bool endsWith(const std::string& s, const std::string& x) { return s.size() >= x.size() && !s.compare(s.size() - x.size(), x.size(), x); }
bool startsWith(const std::string& s, const std::string& x) { return !s.compare(0, x.size(), x); }
std::string baseName(const std::string& p) { size_t at = p.rfind('/'); return at == std::string::npos ? p : p.substr(at + 1); }

struct File {
    std::string path;            // no trailing slash
    enum Kind { FOLDER, REGULAR, LINK } kind = REGULAR;
    uint32_t crc = 0, mode = 0;
    uint16_t method = 0;
    uint64_t packed = 0, size = 0, data = 0;
    std::string link;
    bool code = false;           // a Mach-O the app would load
    uint8_t head[4] = {0};       // its first bytes
    uint8_t sha256[32];
    bool hashed = false;
    std::string entitlements;    // of its first slice, as signed
    // Slots 1 and 3 of every code directory: Info.plist and CodeResources.
    std::vector<std::string> infoSlots, sealSlots;
    std::vector<Part> parts;                                     // what it is made of, when that is known
    std::vector<uint64_t> starts;                                // where each part begins
};

constexpr size_t kStep = 1 << 20;
constexpr uint64_t kSplit = 8 << 20;

class Checker {
public:
    Checker(const CheckRequest& r, CheckResult& out) : req_(r), out_(out) {}

    void run()
    {
        directory();
        std::vector<std::function<void()>> tasks;
        for (auto& f : files_) if (f.kind != File::FOLDER) plan(f, tasks);
        parallel(tasks);
        tasks.clear();
        bundles();
        // A file whose hash wasn't at hand and that a seal lists. Nothing seals the app's own executable.
        for (auto& f : files_) if (f.kind == File::REGULAR && !f.hashed && &f != bundles_[own_].binary) tasks.push_back([this, &f] { whole(f, true); });
        parallel(tasks);
        tasks.clear();
        for (auto& b : bundles_) tasks.push_back([this, &b] { seal(b); });
        parallel(tasks);
        for (auto& f : files_) out_.machs += f.code;
        out_.bundles = bundles_.size();
        out_.sealed = sealed_;
        auto it = byPath_.find(app_ + "/embedded.mobileprovision");
        if (it == byPath_.end() || text(*it->second) != req_.profile) throw Problem{"The provisioning profile isn't embedded.", "embedded.mobileprovision"};
        if (!req_.memory) return;
        std::lock_guard<std::mutex> g(req_.memory->lock);
        for (auto& x : plains_) req_.memory->plain[x.first] = x.second;
        for (auto& x : crcs_) req_.memory->crcs[x.first] = x.second;
        for (auto& x : pages_) req_.memory->pages[x.first] = x.second;
        for (auto& x : wholes_) req_.memory->wholes[x.first] = x.second;
    }

private:
    struct Bundle { std::string path, rel, exe; File* binary = nullptr; };

    const CheckRequest& req_;
    CheckResult& out_;
    std::vector<File> files_;
    std::unordered_map<std::string, File*> byPath_;
    std::string app_;
    std::vector<Bundle> bundles_;
    size_t own_ = 0;                 // the app itself in bundles_
    std::atomic<size_t> sealed_{0};
    // For the memory, once everything has passed.
    std::mutex learning_;
    std::map<CheckMemory::PlainKey, CheckMemory::Plain> plains_;
    std::map<CheckMemory::RunKey, uint32_t> crcs_;
    std::map<CheckMemory::PagesKey, std::string> pages_;
    std::map<std::string, CheckMemory::Whole> wholes_;

    void read(uint64_t at, void* to, size_t n)
    {
        if (req_.cancel && req_.cancel->load()) throw Cancelled{};
        if (at > req_.size || n > req_.size - at) throw Problem{"The zip points outside itself.", ""};
        req_.read(at, (uint8_t*)to, n);
    }
    std::string shown(const std::string& path) const { return startsWith(path, app_ + "/") ? path.substr(app_.size() + 1) : path; }

    void parallel(const std::vector<std::function<void()>>& tasks)
    {
        std::atomic<size_t> next{0};
        std::mutex lock;
        std::exception_ptr bad;
        std::atomic<bool> stop{false};
        auto work = [&] {
            ZLog::Quiet quiet;
            for (size_t i; !stop && (i = next.fetch_add(1)) < tasks.size();) {
                try { tasks[i](); }
                catch (...) {
                    std::lock_guard<std::mutex> g(lock);
                    if (!bad) bad = std::current_exception();
                    stop = true;
                }
            }
        };
        const unsigned cores = std::max(1u, std::thread::hardware_concurrency());
        const size_t n = std::min<size_t>(req_.threads ? req_.threads : std::max(1u, cores - 1), std::max<size_t>(1, tasks.size()));
        std::vector<std::thread> threads;
        for (size_t t = 1; t < n; t++) threads.emplace_back(work);
        work();
        for (auto& t : threads) t.join();
        if (bad) std::rethrow_exception(bad);
    }

    // ---- The zip

    void directory()
    {
        if (req_.size < 22) throw Problem{"The zip is too short.", ""};
        const size_t tail = (size_t)std::min<uint64_t>(req_.size, 98);
        Bytes t(tail);
        read(req_.size - tail, t.data(), tail);
        const uint8_t* e = t.data() + tail - 22;
        if (le32(e) != 0x06054b50 || le16(e + 20)) throw Problem{"The zip has no end record.", ""};
        uint64_t count = le16(e + 10), size = le32(e + 12), start = le32(e + 16), end = req_.size - 22;
        if (tail == 98 && le32(e - 20) == 0x07064b50) {
            const uint8_t* z = t.data();
            if (le32(z) != 0x06064b50 || le64(e - 12) != req_.size - 98) throw Problem{"The zip64 end record is damaged.", ""};
            count = le64(z + 32); size = le64(z + 40); start = le64(z + 48);
            end = req_.size - 98;
        } else if (count == 0xffff || size == 0xffffffff || start == 0xffffffff) throw Problem{"The zip64 end record is missing.", ""};
        if (start > end || size != end - start) throw Problem{"The zip directory isn't where the end record says.", ""};
        Bytes d((size_t)size);
        for (uint64_t at = 0; at < size; at += kStep) read(start + at, d.data() + at, (size_t)std::min<uint64_t>(kStep, size - at));
        std::vector<std::pair<uint64_t, std::string>> headers;   // expected local headers
        size_t at = 0;
        uint64_t expect = 0;                                     // where the next entry must start: nothing hides in gaps
        files_.reserve((size_t)count);
        for (uint64_t i = 0; i < count; i++) {
            if (at + 46 > size || le32(&d[at]) != 0x02014b50) throw Problem{"The zip directory is damaged.", ""};
            const uint8_t* c = &d[at];
            const size_t nameLen = le16(c + 28), extraLen = le16(c + 30), commentLen = le16(c + 32);
            if (at + 46 + nameLen + extraLen + commentLen > size) throw Problem{"The zip directory is damaged.", ""};
            File f;
            f.path.assign((const char*)c + 46, nameLen);
            f.method = (uint16_t)le16(c + 10);
            f.crc = le32(c + 16);
            f.packed = le32(c + 20);
            f.size = le32(c + 24);
            f.mode = le32(c + 38) >> 16;
            uint64_t local = le32(c + 42);
            const uint8_t* x = c + 46 + nameLen;
            size_t k = 0;
            while (k + 4 <= extraLen) {
                const size_t id = le16(x + k), n = le16(x + k + 2);
                if (k + 4 + n > extraLen) throw Problem{"A zip entry's extra data is damaged.", f.path};
                if (id == 1) {
                    size_t v = k + 4;
                    auto take = [&](uint64_t& field) {
                        if (field != 0xffffffff) return;
                        if (v + 8 > k + 4 + n) throw Problem{"A zip entry's sizes are damaged.", f.path};
                        field = le64(x + v);
                        v += 8;
                    };
                    take(f.size); take(f.packed); take(local);
                }
                k += 4 + n;
            }
            at += 46 + nameLen + extraLen + commentLen;
            const bool folder = !f.path.empty() && f.path.back() == '/';
            if (folder) f.path.pop_back();
            if (f.path != "Payload" && !startsWith(f.path, "Payload/")) throw Problem{"A file sits outside Payload.", f.path};
            for (size_t s = 0; s <= f.path.size();) {
                const size_t slash = std::min(f.path.find('/', s), f.path.size());
                const std::string part = f.path.substr(s, slash - s);
                if (part.empty() || part == "." || part == "..") throw Problem{"A file has an unsafe path.", f.path};
                s = slash + 1;
            }
            const uint32_t type = f.mode & S_IFMT;
            f.kind = folder ? File::FOLDER : type == S_IFLNK ? File::LINK : File::REGULAR;
            if ((type == S_IFDIR) != folder || (!folder && type != S_IFLNK && type != S_IFREG)) throw Problem{"A zip entry has the wrong type.", f.path};
            if (f.kind == File::REGULAR && (f.mode & 0600) != 0600) throw Problem{"A file can't be read by its owner.", f.path};
            if (folder && (f.size || f.packed)) throw Problem{"A folder has contents.", f.path};
            if (f.method != 0 && f.method != 8) throw Problem{"A file is compressed in an unknown way.", f.path};
            if (local != expect) throw Problem{"The zip has a gap or an overlap.", f.path};
            uint8_t l[30];
            read(local, l, 30);
            const size_t localName = le16(l + 26), localExtra = le16(l + 28);
            Bytes n(localName + localExtra);
            if (!n.empty()) read(local + 30, n.data(), n.size());
            uint64_t packed = le32(l + 18), whole = le32(l + 22);
            if (packed == 0xffffffff || whole == 0xffffffff) {
                if (localExtra < 20 || le16(&n[localName]) != 1 || le16(&n[localName + 2]) != 16) throw Problem{"A local header's sizes are damaged.", f.path};
                whole = le64(&n[localName + 4]);
                packed = le64(&n[localName + 12]);
            }
            if (le32(l) != 0x04034b50 || localName != nameLen || memcmp(n.data(), c + 46, nameLen) || le16(l + 6) != le16(c + 8) || (le16(l + 6) & ~0x800u)
                || le16(l + 8) != f.method || le32(l + 14) != f.crc || packed != f.packed || whole != f.size) {
                throw Problem{"A local header disagrees with the zip directory.", f.path};
            }
            f.data = local + 30 + n.size();
            expect = f.data + f.packed;
            files_.push_back(std::move(f));
        }
        if (at != size || expect != start) throw Problem{"The zip directory is damaged.", ""};
        for (File& f : files_) {
            if (!byPath_.emplace(f.path, &f).second) throw Problem{"A path is in the zip twice.", f.path};
            if (f.kind == File::FOLDER && endsWith(f.path, ".app") && std::count(f.path.begin(), f.path.end(), '/') == 1) {
                if (!app_.empty()) throw Problem{"The zip has more than one app.", f.path};
                app_ = f.path;
            }
        }
        if (app_.empty()) throw Problem{"The zip has no app.", ""};
        for (File& f : files_) {
            const size_t slash = f.path.rfind('/');
            if (slash == std::string::npos) continue;
            auto up = byPath_.find(f.path.substr(0, slash));
            if (up == byPath_.end() || up->second->kind != File::FOLDER) throw Problem{"A file's folder is missing.", shown(f.path)};
        }
    }

    // ---- Files

    void plan(File& f, std::vector<std::function<void()>>& tasks)
    {
        uint8_t m[4] = {0};
        if (f.kind == File::REGULAR && f.method == 0 && f.size >= 4) read(f.data, m, 4);
        const uint32_t le = le32(m), be = be32(m);
        if (le == 0xfeedfacf || le == 0xfeedface || be == 0xcafebabe) {
            if (mach(f, tasks)) return;
        }
        tasks.push_back([this, &f] { plain(f); });
    }

    void finish(File& f, uint32_t crc, uint64_t size)
    {
        if (size != f.size) throw Problem{"A file's size is wrong.", shown(f.path)};
        if (crc != f.crc) throw Problem{"A file's checksum is wrong.", shown(f.path)};
    }

    // Every byte of a file, in order.
    void stream(const File& f, const std::function<void(const uint8_t*, size_t)>& to)
    {
        Bytes in((size_t)std::min<uint64_t>(kStep, std::max<uint64_t>(f.packed, 1)));
        if (f.method == 0) {
            if (f.packed != f.size) throw Problem{"A file's size is wrong.", shown(f.path)};
            for (uint64_t at = 0; at < f.size; at += in.size()) {
                const size_t n = (size_t)std::min<uint64_t>(in.size(), f.size - at);
                read(f.data + at, in.data(), n);
                to(in.data(), n);
            }
            return;
        }
        z_stream z;
        memset(&z, 0, sizeof(z));
        if (inflateInit2(&z, -15) != Z_OK) throw Problem{"Out of memory.", ""};
        std::unique_ptr<z_stream, int (*)(z_stream*)> held(&z, inflateEnd);
        Bytes out((size_t)std::min<uint64_t>(256 << 10, f.size + 1));
        uint64_t at = 0;
        for (int r = Z_OK; r != Z_STREAM_END;) {
            if (!z.avail_in) {
                const size_t n = (size_t)std::min<uint64_t>(in.size(), f.packed - at);
                if (!n) throw Problem{"A file's compressed data ends early.", shown(f.path)};
                read(f.data + at, in.data(), n);
                at += n;
                z.next_in = in.data();
                z.avail_in = (uInt)n;
            }
            z.next_out = out.data();
            z.avail_out = (uInt)out.size();
            r = inflate(&z, Z_NO_FLUSH);
            if (r != Z_OK && r != Z_STREAM_END) throw Problem{"A file's compressed data is damaged.", shown(f.path)};
            to(out.data(), out.size() - z.avail_out);
        }
        if (z.avail_in || at != f.packed) throw Problem{"A file has data behind its compressed contents.", shown(f.path)};
    }

    // What a file starts and ends with in the zip, so that a remembered file is still seen where it is now.
    uint32_t sample(const File& f)
    {
        uint8_t b[512];
        uint32_t crc = 0;
        const size_t n = (size_t)std::min<uint64_t>(sizeof(b), f.packed);
        for (uint64_t at : {(uint64_t)0, f.packed / 2 - std::min<uint64_t>(f.packed / 2, n / 2), f.packed - n}) {
            read(f.data + at, b, n);
            crc = (uint32_t)::crc32(crc, b, (uInt)n);
        }
        return crc;
    }

    static CheckMemory::RunKey runKey(const Part& p) { return CheckMemory::RunKey{p.source, p.offset, p.length}; }

    // A Mach-O's checksum and hash from its new bytes and what is known about the rest. False when it has to be read.
    bool recall(File& f)
    {
        if (f.parts.empty()) return false;
        std::vector<uint32_t> crcs(f.parts.size());
        {
            std::lock_guard<std::mutex> g(req_.memory->lock);
            for (size_t i = 0; i < f.parts.size(); i++) {
                if (!f.parts[i].source) continue;
                auto known = req_.memory->crcs.find(runKey(f.parts[i]));
                if (known == req_.memory->crcs.end()) return false;
                crcs[i] = known->second;
            }
        }
        uint32_t crc = 0;
        for (size_t i = 0; i < f.parts.size(); i++) {
            const Part& p = f.parts[i];
            if (!p.source) {
                Bytes b((size_t)std::min<uint64_t>(kStep, p.length));
                for (uint64_t at = 0; at < p.length; at += b.size()) {
                    const size_t n = (size_t)std::min<uint64_t>(b.size(), p.length - at);
                    read(f.data + f.starts[i] + at, b.data(), n);
                    crcs[i] = (uint32_t)::crc32(crcs[i], b.data(), (uInt)n);
                }
            }
            crc = (uint32_t)crc32_combine(crc, crcs[i], (z_off_t)p.length);
        }
        finish(f, crc, f.size);
        const std::string key = recipe(f);
        std::lock_guard<std::mutex> g(req_.memory->lock);
        auto w = req_.memory->wholes.find(key);
        if (w == req_.memory->wholes.end()) return true;
        memcpy(f.sha256, w->second.sha256, 32);
        f.hashed = true;
        return true;
    }

    // Two files with the same recipe have the same bytes.
    std::string recipe(const File& f)
    {
        SHA256_CTX c;
        SHA256_Init(&c);
        for (size_t i = 0; i < f.parts.size(); i++) {
            const Part& p = f.parts[i];
            const uint64_t v[3] = {(uint64_t)(uintptr_t)p.source, p.source ? p.offset : 0, p.length};
            SHA256_Update(&c, v, sizeof(v));
            if (p.source) continue;
            Bytes b((size_t)std::min<uint64_t>(kStep, p.length));
            for (uint64_t at = 0; at < p.length; at += b.size()) {
                const size_t n = (size_t)std::min<uint64_t>(b.size(), p.length - at);
                read(f.data + f.starts[i] + at, b.data(), n);
                SHA256_Update(&c, b.data(), n);
            }
        }
        std::string d(32, 0);
        SHA256_Final((uint8_t*)&d[0], &c);
        return d;
    }

    // Reads a Mach-O from end to end, like `whole`, and notes the checksum of every unchanged part on the way.
    void learn(File& f)
    {
        uint32_t crc = 0;
        SHA256_CTX c;
        SHA256_Init(&c);
        std::vector<uint32_t> crcs(f.parts.size());
        Bytes b(kStep);
        for (size_t i = 0; i < f.parts.size(); i++) {
            for (uint64_t at = 0; at < f.parts[i].length; at += b.size()) {
                const size_t n = (size_t)std::min<uint64_t>(b.size(), f.parts[i].length - at);
                read(f.data + f.starts[i] + at, b.data(), n);
                crc = (uint32_t)::crc32(crc, b.data(), (uInt)n);
                crcs[i] = (uint32_t)::crc32(crcs[i], b.data(), (uInt)n);
                SHA256_Update(&c, b.data(), n);
            }
        }
        finish(f, crc, f.size);
        SHA256_Final(f.sha256, &c);
        f.hashed = true;
        const std::string key = recipe(f);
        std::lock_guard<std::mutex> g(learning_);
        memcpy(wholes_[key].sha256, f.sha256, 32);
        for (size_t i = 0; i < f.parts.size(); i++) if (f.parts[i].source) crcs_[runKey(f.parts[i])] = crcs[i];
    }

    void code(File& f)
    {
        if (f.parts.empty()) whole(f, true);
        else if (!recall(f)) learn(f);
    }

    void whole(File& f, bool hash)
    {
        uint32_t crc = (uint32_t)::crc32(0, nullptr, 0);
        uint64_t size = 0;
        SHA256_CTX c;
        SHA256_Init(&c);
        stream(f, [&](const uint8_t* p, size_t n) {
            crc = (uint32_t)::crc32(crc, p, (uInt)n);
            for (uint64_t i = size; i < 4 && i - size < n; i++) f.head[i] = p[i - size];
            if (hash) SHA256_Update(&c, p, n);
            if (f.kind == File::LINK) f.link.append((const char*)p, n);
            size += n;
        });
        finish(f, crc, size);
        if (hash) SHA256_Final(f.sha256, &c);
        f.hashed = hash;
    }

    void plain(File& f)
    {
        std::vector<Part> parts;
        if (req_.memory && f.kind == File::REGULAR && !f.code) parts = req_.parts(f.data, f.packed);
        const bool copied = parts.size() == 1 && parts[0].source && parts[0].length == f.packed;
        CheckMemory::PlainKey key;
        CheckMemory::Plain x;
        if (copied) {
            key = CheckMemory::PlainKey{parts[0].source, f.packed, f.size, f.method};
            x.sample = sample(f);
            std::unique_lock<std::mutex> g(req_.memory->lock);
            auto known = req_.memory->plain.find(key);
            if (known != req_.memory->plain.end() && known->second.sample == x.sample) {
                memcpy(f.head, known->second.head, 4);
                memcpy(f.sha256, known->second.sha256, 32);
                f.hashed = true;
                g.unlock();
                finish(f, known->second.crc, f.size);
                return;
            }
        }
        whole(f, true);
        if (copied) {
            x.crc = f.crc;
            memcpy(x.head, f.head, 4);
            memcpy(x.sha256, f.sha256, 32);
            std::lock_guard<std::mutex> g(learning_);
            plains_[key] = x;
        }
        // Signed code is always stored, so compressed code is code the signer missed.
        const uint32_t magic = le32(f.head);
        if (f.kind == File::REGULAR && f.method && (magic == 0xfeedfacf || magic == 0xfeedface)) throw Problem{"Not signed.", shown(f.path)};
    }

    std::string text(const File& f)
    {
        std::string s;
        if (f.size > 256 << 20) throw Problem{"A file is unusually large.", shown(f.path)};
        stream(f, [&](const uint8_t* p, size_t n) { s.append((const char*)p, n); });
        return s;
    }

    // ---- Code

    struct Blob { uint32_t type; const uint8_t* p; uint32_t length; };

    // Plans the work for one Mach-O. False when the file only looks like one.
    bool mach(File& f, std::vector<std::function<void()>>& tasks)
    {
        const std::string name = shown(f.path);
        std::vector<std::pair<uint64_t, uint64_t>> slices;
        uint8_t h[8];
        read(f.data, h, 4);
        const bool fat = be32(h) == 0xcafebabe;
        if (f.size < 28) {
            if (fat) return false;
            throw Problem{"A Mach-O file is cut short.", name};
        }
        read(f.data, h, 8);
        if (fat) {
            const uint32_t n = be32(h + 4);
            if (!n || n > 32 || 8 + 20ull * n > f.size) return false;
            Bytes t(20 * n);
            read(f.data + 8, t.data(), t.size());
            for (uint32_t i = 0; i < n; i++) {
                const uint64_t at = be32(&t[20 * i + 8]), len = be32(&t[20 * i + 12]);
                if (at < 8 + 20ull * n || len < 28 || at + len > f.size) return false;
                uint8_t m[4];
                read(f.data + at, m, 4);
                if (le32(m) != 0xfeedfacf && le32(m) != 0xfeedface) return false;
                slices.push_back({at, len});
            }
        } else slices.push_back({0, f.size});
        f.code = true;
        if (!(f.mode & 0111)) throw Problem{"Code isn't marked as executable.", name};
        const bool small = f.size <= 2 * kSplit;
        if (req_.memory) f.parts = req_.parts(f.data, f.size);
        uint64_t reached = 0;
        for (auto& p : f.parts) { f.starts.push_back(reached); reached += p.length; }
        if (reached != f.size) f.parts.clear();
        std::vector<std::function<void()>> parts;
        for (size_t i = 0; i < slices.size(); i++) slice(f, slices[i].first, slices[i].second, i == 0, parts);
        if (small) {
            tasks.push_back([this, &f, parts] { code(f); for (auto& p : parts) p(); });
        } else {
            tasks.push_back([this, &f] { code(f); });
            for (auto& p : parts) tasks.push_back(p);
        }
        return true;
    }

    void slice(File& f, uint64_t at, uint64_t length, bool first, std::vector<std::function<void()>>& parts)
    {
        const std::string name = shown(f.path);
        uint8_t h[32];
        read(f.data + at, h, 28);
        const bool wide = le32(h) == 0xfeedfacf;
        const uint32_t ncmds = le32(h + 16), sizeofcmds = le32(h + 20);
        const uint64_t base = wide ? 32 : 28;
        if (base + sizeofcmds > length) throw Problem{"Load commands run past the end.", name};
        Bytes c(sizeofcmds);
        if (sizeofcmds) read(f.data + at + base, c.data(), c.size());
        uint64_t signature = 0, signatureLength = 0, linkedit = 0, textLimit = 0;
        bool found = false;
        size_t p = 0;
        for (uint32_t i = 0; i < ncmds; i++) {
            if (p + 8 > c.size()) throw Problem{"Load commands are damaged.", name};
            const uint32_t cmd = le32(&c[p]), n = le32(&c[p + 4]);
            if (n < 8 || n > c.size() - p) throw Problem{"Load commands are damaged.", name};
            if (cmd == 0x1d) {
                if (found || n < 16) throw Problem{"The signature command is damaged.", name};
                found = true;
                signature = le32(&c[p + 8]);
                signatureLength = le32(&c[p + 12]);
            } else if ((cmd == 0x21 || cmd == 0x2c) && n >= 20) {
                if (le32(&c[p + 16])) throw Problem{"Encrypted (App Store) binary.", name};
            } else if ((cmd == 0x19 && n >= 72) || (cmd == 0x1 && n >= 56)) {
                const bool w = cmd == 0x19;
                const uint64_t off = w ? le64(&c[p + 40]) : le32(&c[p + 32]), size = w ? le64(&c[p + 48]) : le32(&c[p + 36]);
                if (!strncmp((const char*)&c[p + 8], "__LINKEDIT", 16)) linkedit = off + size;
                if (!strncmp((const char*)&c[p + 8], "__TEXT", 16)) textLimit = w ? le64(&c[p + 32]) : le32(&c[p + 28]);
            }
            p += n;
        }
        if (!found) throw Problem{"Not signed.", name};
        if (signature > length || signatureLength > length - signature) throw Problem{"The signature lies outside the file.", name};
        if (linkedit > length) throw Problem{"__LINKEDIT runs past the end of the file.", name};

        auto held = std::make_shared<Bytes>((size_t)signatureLength);
        if (signatureLength < 12) throw Problem{"The signature is too short.", name};
        read(f.data + at + signature, held->data(), held->size());
        const uint8_t* s = held->data();
        const uint32_t total = be32(s + 4), count = be32(s + 8);
        if (be32(s) != 0xfade0cc0 || total > signatureLength || total < 12 || count > 64 || 12 + 8ull * count > total) throw Problem{"The signature is damaged.", name};
        std::vector<Blob> blobs;
        uint64_t reached = 12 + 8ull * count;
        for (uint32_t i = 0; i < count; i++) {
            const uint32_t type = be32(s + 12 + 8 * i), off = be32(s + 16 + 8 * i);
            if (off < reached || (uint64_t)off + 8 > total) throw Problem{"The signature's parts overlap.", name};
            const uint32_t n = be32(s + off + 4);
            if (n < 8 || n > total - off) throw Problem{"The signature's parts are damaged.", name};
            reached = (uint64_t)off + n;
            blobs.push_back({type, s + off, n});
        }
        auto blob = [&](uint32_t type) -> const Blob* { for (auto& b : blobs) if (b.type == type) return &b; return nullptr; };

        const Blob* primary = blob(0);
        const Blob* cms = blob(0x10000);
        if (!primary) throw Problem{"No code directory.", name};
        if (!cms || cms->length <= 8) throw Problem{"No CMS signature.", name};
        for (const Blob& b : blobs) {
            if (b.type != 0 && (b.type < 0x1000 || b.type > 0x1004)) continue;
            directory(f, at, signature, textLimit, held, b, blob, name, parts);
        }
        const Blob cd = *primary, sig = *cms;
        parts.push_back([held, cd, sig, name] { signatureOf(cd, sig, name); });
        if (first) {
            if (const Blob* e = blob(5)) f.entitlements.assign((const char*)e->p + 8, e->length - 8);
        }
    }

    template <class Find>
    void directory(File& f, uint64_t at, uint64_t signature, uint64_t textLimit, std::shared_ptr<Bytes> held, const Blob& b, const Find& blob,
                   const std::string& name, std::vector<std::function<void()>>& parts)
    {
        const uint8_t* cd = b.p;
        if (b.length < 88 || be32(cd) != 0xfade0c02) throw Problem{"The code directory is damaged.", name};
        const uint32_t version = be32(cd + 8), hashes = be32(cd + 16), ident = be32(cd + 20), special = be32(cd + 24), pages = be32(cd + 28);
        const uint8_t hashSize = cd[36], hashType = cd[37], pageLog = cd[39];
        const uint64_t limit = be32(cd + 32);
        if (version < 0x20400 || be64(cd + 56)) throw Problem{"The code directory has an unexpected version.", name};
        if (!((hashType == 1 && hashSize == 20) || (hashType == 2 && hashSize == 32))) throw Problem{"The code directory uses an unknown hash.", name};
        if (pageLog != 12 || limit != signature) throw Problem{"The code directory doesn't cover the whole code.", name};
        if ((uint64_t)hashes + (uint64_t)pages * hashSize > b.length || (uint64_t)special * hashSize > hashes || ident >= b.length ||
            !memchr(cd + ident, 0, b.length - ident)) throw Problem{"The code directory is damaged.", name};
        if (pages != (limit + 4095) / 4096) throw Problem{"The code directory's page count is wrong.", name};
        if (be64(cd + 72) != textLimit) throw Problem{"The code directory names another executable segment.", name};
        const bool sha1 = hashType == 1;
        auto digest = [sha1](const uint8_t* p, size_t n) {
            std::string d(sha1 ? 20 : 32, 0);
            if (sha1) SHA1(p, n, (uint8_t*)&d[0]); else SHA256(p, n, (uint8_t*)&d[0]);
            return d;
        };
        const std::string none(hashSize, 0);
        auto slot = [&](uint32_t n) { return n > special ? none : std::string((const char*)cd + hashes - (size_t)n * hashSize, hashSize); };
        for (uint32_t type : {2u, 5u, 7u}) {
            const Blob* x = blob(type);
            if (slot(type) != (x ? digest(x->p, x->length) : none)) throw Problem{"Part of the signature doesn't match its code directory.", name};
        }
        f.infoSlots.push_back(slot(1));
        f.sealSlots.push_back(slot(3));
        // Pages of unchanged code were hashed when an earlier IPA passed: those hashes are compared, the rest is read.
        for (size_t i = 0; i < f.parts.size(); i++) {
            const Part& p = f.parts[i];
            const uint64_t start = f.starts[i];
            if (!p.source || start < at || start + p.length > at + limit) continue;
            const uint64_t from = (start - at + 4095) / 4096, to = (start - at + p.length) / 4096;
            if (to < from + 8) continue;
            const CheckMemory::PagesKey key{runKey(p), (uint32_t)((start - at) % 4096 * 256 + hashSize)};
            std::string known;
            {
                std::lock_guard<std::mutex> g(req_.memory->lock);
                auto r = req_.memory->pages.find(key);
                if (r != req_.memory->pages.end()) known = r->second;
            }
            const char* have = (const char*)cd + hashes + (size_t)from * hashSize;
            const size_t n = (size_t)(to - from) * hashSize;
            if (known.size() == n) {
                if (memcmp(known.data(), have, n)) throw Problem{"Unchanged code doesn't match its hashes.", name};
                gaps(f, at, 0, from, limit, cd, hashes, hashSize, held, digest, name, parts);
                // Two of them for real, in case the file isn't made of what it says.
                for (uint64_t page : {from, to - 1}) gaps(f, at, page, page + 1, limit, cd, hashes, hashSize, held, digest, name, parts);
                gaps(f, at, to, pages, limit, cd, hashes, hashSize, held, digest, name, parts);
                return;
            }
            std::lock_guard<std::mutex> g(learning_);
            pages_[key].assign(have, n);
        }
        gaps(f, at, 0, pages, limit, cd, hashes, hashSize, held, digest, name, parts);
    }

    // Plans reading and hashing the pages [first, last).
    template <class Digest>
    void gaps(File& f, uint64_t at, uint64_t first, uint64_t last, uint64_t limit, const uint8_t* cd, uint32_t hashes, uint8_t hashSize,
              std::shared_ptr<Bytes> held, const Digest& digest, const std::string& name, std::vector<std::function<void()>>& parts)
    {
        const uint64_t end = std::min(limit, last * 4096);
        for (uint64_t from = first * 4096; from < end; from += kSplit) {
            const uint64_t to = std::min(end, from + kSplit);
            parts.push_back([this, &f, at, from, to, cd, hashes, hashSize, held, digest, name] {
                Bytes page((size_t)std::min<uint64_t>(kStep, to - from));
                for (uint64_t o = from; o < to; o += kStep) {
                    const size_t n = (size_t)std::min<uint64_t>(kStep, to - o);
                    read(f.data + at + o, page.data(), n);
                    for (size_t k = 0; k < n; k += 4096) {
                        const std::string d = digest(page.data() + k, std::min<size_t>(4096, n - k));
                        if (memcmp(d.data(), cd + hashes + (size_t)((o + k) / 4096) * hashSize, hashSize)) {
                            throw Problem{"Page " + std::to_string((o + k) / 4096) + " doesn't match its hash.", name};
                        }
                    }
                }
            });
        }
    }

    static void signatureOf(const Blob& cd, const Blob& sig, const std::string& name)
    {
        BIO* in = BIO_new_mem_buf(sig.p + 8, (int)sig.length - 8);
        CMS_ContentInfo* ci = in ? d2i_CMS_bio(in, nullptr) : nullptr;
        BIO_free(in);
        bool ok = false;
        if (ci) {
            BIO* content = BIO_new_mem_buf(cd.p, (int)cd.length);
            ok = CMS_verify(ci, nullptr, nullptr, content, nullptr, CMS_NO_SIGNER_CERT_VERIFY | CMS_BINARY) == 1;
            BIO_free(content);
            CMS_ContentInfo_free(ci);
        }
        ERR_clear_error();
        if (!ok) throw Problem{"The CMS signature doesn't match the code directory.", name};
    }

    // ---- Bundles

    File* find(const std::string& path) { auto it = byPath_.find(path); return it == byPath_.end() ? nullptr : it->second; }

    // The bundle's executable, followed through links that stay inside the bundle.
    File* executable(const std::string& bundle, const std::string& exe)
    {
        std::vector<std::string> todo, done;
        auto split = [](const std::string& s, std::vector<std::string>& to, bool front) {
            std::vector<std::string> parts;
            for (size_t at = 0; at <= s.size();) {
                size_t slash = std::min(s.find('/', at), s.size());
                if (slash > at) parts.push_back(s.substr(at, slash - at));
                at = slash + 1;
            }
            to.insert(front ? to.begin() : to.end(), parts.begin(), parts.end());
        };
        if (exe.empty() || exe[0] == '/') return nullptr;
        split(exe, todo, false);
        for (int hops = 0; !todo.empty();) {
            const std::string part = todo.front();
            todo.erase(todo.begin());
            if (part == ".") continue;
            if (part == "..") { if (done.empty()) return nullptr; done.pop_back(); continue; }
            done.push_back(part);
            std::string path = bundle;
            for (auto& d : done) path += "/" + d;
            File* f = find(path);
            if (!f) return nullptr;
            if (f->kind == File::LINK) {
                if (++hops > 40 || f->link.empty() || f->link[0] == '/') return nullptr;
                done.pop_back();
                split(f->link, todo, true);
                continue;
            }
            if (todo.empty()) return f->kind == File::REGULAR ? f : nullptr;
            if (f->kind != File::FOLDER) return nullptr;
        }
        return nullptr;
    }

    void bundles()
    {
        for (File& f : files_) {
            if (f.kind != File::FOLDER || (f.path != app_ && !startsWith(f.path, app_ + "/"))) continue;
            const size_t dot = baseName(f.path).rfind('.');
            const std::string ext = dot == std::string::npos ? "" : baseName(f.path).substr(dot + 1);
            static const std::set<std::string> kinds = {"app", "appex", "xpc", "framework", "xctest", "bundle"};
            if (!kinds.count(ext)) continue;
            Bundle b;
            b.path = f.path;
            b.rel = f.path == app_ ? "/" : shown(f.path);
            File* info = find(f.path + "/Info.plist");
            std::string plist;
            if (info && info->kind == File::REGULAR) {
                plist = text(*info);
                jvalue v;
                v.read_plist(plist);
                b.exe = v["CFBundleExecutable"].as_cstr();
            }
            b.binary = executable(f.path, b.exe);
            const bool must = ext == "app" || ext == "appex" || ext == "xpc";
            if (ext == "bundle" && (!b.binary || !b.binary->code)) continue;
            if (b.exe.empty() && !must) continue;
            if (!b.binary || !b.binary->code) throw Problem{"A bundle's executable is missing or isn't code.", b.rel};
            const std::string seal = f.path + "/_CodeSignature/CodeResources";
            if (!find(seal)) throw Problem{"A bundle has no seal.", b.rel};
            const std::string sealed = text(*find(seal));
            slots(*b.binary, b.binary->infoSlots, plist, "Info.plist doesn't match the signature.");
            slots(*b.binary, b.binary->sealSlots, sealed, "CodeResources doesn't match the signature.");
            auto want = req_.entitlements.find(b.rel);
            if (want != req_.entitlements.end() && want->second != b.binary->entitlements) throw Problem{"The entitlements aren't the planned ones.", shown(b.binary->path)};
            if (b.rel == "/") own_ = bundles_.size();
            bundles_.push_back(std::move(b));
        }
        if (bundles_.empty() || !find(app_ + "/Info.plist")) throw Problem{"The app has no Info.plist.", ""};
    }

    void slots(const File& f, const std::vector<std::string>& have, const std::string& content, const char* what)
    {
        for (auto& h : have) {
            uint8_t d[32];
            if (h.size() == 20) SHA1((const uint8_t*)content.data(), content.size(), d); else SHA256((const uint8_t*)content.data(), content.size(), d);
            if (memcmp(d, h.data(), h.size())) throw Problem{what, shown(f.path)};
        }
    }

    static bool omitted(const std::string& rel)
    {
        return rel == "Info.plist" || rel == "PkgInfo" || baseName(rel) == ".DS_Store" || endsWith(rel, ".lproj/locversion.plist");
    }

    void seal(const Bundle& b)
    {
        const std::string prefix = b.path + "/", own = b.path + "/_CodeSignature/CodeResources";
        const std::string plist = text(*find(own));
        jvalue v;
        if (!v.read_plist(plist) || !v["files2"].is_object()) throw Problem{"The seal can't be read.", b.rel};
        const jvalue& entries = v["files2"];
        std::vector<std::string> keys;
        entries.get_keys(keys);
        std::set<std::string> left(keys.begin(), keys.end());
        if (left.size() != keys.size()) throw Problem{"The seal lists a file twice.", b.rel};
        if (b.rel == "/" && !left.count("embedded.mobileprovision")) throw Problem{"The embedded profile isn't sealed.", "embedded.mobileprovision"};
        for (File& f : files_) {
            if (f.kind == File::FOLDER || !startsWith(f.path, prefix) || f.path == own) continue;
            const std::string rel = f.path.substr(prefix.size());
            if (omitted(rel) || &f == b.binary) continue;
            if (!left.erase(rel)) throw Problem{"A file isn't covered by the seal.", shown(f.path)};
            const jvalue& e = entries[rel.c_str()];
            if (f.kind == File::LINK) {
                if (f.link != e["symlink"].as_cstr()) throw Problem{"A link points somewhere other than its seal says.", shown(f.path)};
            } else {
                const std::string want = e["hash2"].as_data();
                if (want.size() != 32 || !f.hashed || memcmp(want.data(), f.sha256, 32)) throw Problem{"A file doesn't match its seal.", shown(f.path)};
                if (e.has("symlink")) throw Problem{"A file is sealed as a link.", shown(f.path)};
            }
            sealed_++;
        }
        for (auto& rel : left) if (!omitted(rel)) throw Problem{"A sealed file is missing.", b.rel + ": " + rel};
        sealed_ += left.size();
    }
};

} // namespace

CheckResult checkIpa(const CheckRequest& request)
{
    CheckResult out;
    try {
        Checker(request, out).run();
        out.ok = true;
    } catch (const Problem& p) {
        out.reason = p.reason;
        out.file = p.file;
    } catch (const Cancelled&) {
        out.reason = "Stopped.";
    }
    return out;
}

} // namespace flash
