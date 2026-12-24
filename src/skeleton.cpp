#include "skeleton.h"
#include "../ZSign/upstream/common/common.h"
#include "../ZSign/upstream/common/json.h"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <unistd.h>

namespace burrow {

namespace {

constexpr uint64_t kWhole = 1 << 20;           // odd files up to this size are written as they are

struct Fd {
    int fd;
    explicit Fd(int f) : fd(f) {}
    ~Fd() { if (fd >= 0) close(fd); }
    Fd(const Fd&) = delete;
};

bool put(int fd, const void* p, size_t n, uint64_t at)
{
    for (size_t k = 0; k < n;) {
        const ssize_t w = pwrite(fd, (const char*)p + k, n - k, (off_t)(at + k));
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        k += (size_t)w;
    }
    return true;
}

bool get(int fd, void* p, size_t n, uint64_t at)
{
    for (size_t k = 0; k < n;) {
        const ssize_t r = pread(fd, (char*)p + k, n - k, (off_t)(at + k));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        k += (size_t)r;
    }
    return true;
}

std::string parentOf(const std::string& p) { size_t at = p.rfind('/'); return at == std::string::npos ? "" : p.substr(0, at); }
std::string baseName(const std::string& p) { size_t at = p.rfind('/'); return at == std::string::npos ? p : p.substr(at + 1); }

// Files whose contents the app's code reads or changes.
bool wanted(const std::string& path)
{
    const std::string name = baseName(path);
    return name == "Info.plist" || name == "InfoPlist.strings" || name == "InfoPlist.loctable" || name == "embedded.mobileprovision";
}

// What BundleHygiene removes of an old signature. The seal itself stays out: it's large, and is replaced anyway.
bool leftover(const std::string& path)
{
    if (baseName(path) == "CodeResources") return baseName(parentOf(path)) != "_CodeSignature";
    for (std::string p = path; !p.empty(); p = parentOf(p)) if (baseName(p) == "_CodeSignature" || baseName(p) == "_MASReceipt") return true;
    return false;
}

// By its name: the kinds BundleHygiene and the planner look at.
bool isBundle(const std::string& path)
{
    const std::string name = baseName(path);
    const size_t dot = name.rfind('.');
    if (dot == std::string::npos) return false;
    std::string ext = name.substr(dot + 1);
    for (char& c : ext) if (c >= 'A' && c <= 'Z') c += 32;
    for (const char* kind : {"app", "appex", "xpc", "framework", "bundle", "xctest", "appexpt"}) if (ext == kind) return true;
    return false;
}

bool onlyResources(Source& source, const std::string& bundle, Entry& plist)
{
    if (bundle.size() < 7 || bundle.compare(bundle.size() - 7, 7, ".bundle") || plist.size > 1 << 20) return false;
    for (auto it = source.byPath.lower_bound(bundle + "/"); it != source.byPath.end() && !it->first.compare(0, bundle.size() + 1, bundle + "/"); ++it)
        if (!onlyResource(*it->second)) return false;
    return namesNoExecutable(source.contents(plist));
}

} // namespace

void Skeleton::failed(const std::string& path) const
{
    throw Unsupported(std::string("couldn't be written for planning: ") + strerror(errno), path);
}

Skeleton::Skeleton(Source& source, const std::string& folder) : source_(source), folder_(folder), mark_(32, 0)
{
    RAND_bytes((uint8_t*)&mark_[0], (int)mark_.size());
    auto addFolder = [&](const std::string& path) {
        std::vector<std::string> need;
        for (std::string p = path; !p.empty() && !items_.count(p); p = parentOf(p)) need.push_back(p);
        for (size_t i = need.size(); i--;) {
            if (mkdir((folder_ + "/" + need[i]).c_str(), 0755)) failed(need[i]);
            items_[need[i]] = Item{nullptr};
        }
    };
    // A folder counts when it could be a bundle, or is one of the app's own. A big app has thousands that don't.
    auto need = [&](const std::string& path) {
        for (std::string p = path; !p.empty() && !items_.count(p) && plain_.insert(p).second; p = parentOf(p))
            if (std::count(p.begin(), p.end(), '/') < 3 || baseName(p).find('.') != std::string::npos) return addFolder(p);
    };
    if (mkdir(folder_.c_str(), 0755) && errno != EEXIST) failed("");
    for (Entry* e : source_.folders) if (!e->watch) { if (leftover(e->path)) addFolder(e->path); else need(e->path); }
    std::string last;
    for (Entry* e : source_.sorted) {
        if (e->watch) continue;
        const std::string parent = parentOf(e->path);
        if (parent != last) { need(parent); last = parent; }
    }
    auto addFile = [&](Entry* e) {
        if (items_.count(e->path)) return;
        addFolder(parentOf(e->path));
        Item item{e};
        write(e->path, *e, item);
        items_[e->path] = item;
    };
    std::vector<std::string> indirect;
    for (Entry* e : source_.sorted) {
        if (e->watch) continue;
        if (e->type == Entry::LINK) {
            // Before it exists: what edits the stand-in writes through links.
            const std::string to = follow(e->path);
            auto file = source_.byPath.find(to);
            if (file != source_.byPath.end()) addFile(file->second);
            else if (!to.empty()) addFolder(to);
            addFolder(parentOf(e->path));
            if (symlink(e->link.c_str(), (folder_ + "/" + e->path).c_str())) failed(e->path);
            items_[e->path] = Item{e};
            continue;
        }
        const bool plist = baseName(e->path) == "Info.plist";
        if (e->machMagic || e->mach || wanted(e->path) || leftover(e->path)) addFile(e);
        if (!plist) continue;
        // An executable that isn't code decides what happens to its bundle, so it must be there too.
        const std::string bundle = parentOf(e->path);
        jvalue v;
        if (e->size > 16 << 20 || !v.read_plist(source_.contents(*e))) {
            if (isBundle(bundle) && !onlyResources(source_, bundle, *e)) throw Unsupported("can't be read by the signer", e->path);
            continue;
        }
        const std::string exe = v["CFBundleExecutable"].as_cstr();
        if (exe.empty()) continue;
        const std::string path = bundle + "/" + exe;
        auto it = source_.byPath.find(path);
        if (it != source_.byPath.end() && it->second->type == Entry::FILE) addFile(it->second);
        else if (plain_.count(path)) addFolder(path);
        else if (it != source_.byPath.end() || exe.find('/') != std::string::npos) indirect.push_back(path);
    }
    // One reached through links may be there for the unpacked app and not here.
    for (auto& path : indirect) {
        struct stat st;
        if (stat((folder_ + "/" + path).c_str(), &st)) throw Unsupported("names an executable that can't be followed", parentOf(path));
    }
}

std::string Skeleton::follow(const std::string& link) const
{
    std::vector<std::string> todo{link}, done;
    for (int hops = 0; !todo.empty();) {
        const std::string rest = todo.back();
        todo.pop_back();
        const size_t slash = rest.find('/');
        const std::string part = rest.substr(0, slash);
        if (slash != std::string::npos) todo.push_back(rest.substr(slash + 1));
        if (part.empty() || part == ".") continue;
        if (part == "..") {
            if (done.size() <= 2) throw Unsupported("is a symlink that leaves the app", link);
            done.pop_back();
            continue;
        }
        done.push_back(part);
        std::string at;
        for (auto& d : done) at += (at.empty() ? "" : "/") + d;
        auto it = source_.byPath.find(at);
        if (it == source_.byPath.end() || it->second->type != Entry::LINK) continue;
        if (done.size() <= 2) throw Unsupported("is a symlink outside the app", at);
        if (it->second->link[0] == '/' || ++hops > 40) throw Unsupported("is a symlink that leaves the app", link);
        done.pop_back();
        todo.push_back(it->second->link);
    }
    std::string to;
    for (auto& d : done) to += (to.empty() ? "" : "/") + d;
    return source_.byPath.count(to) || plain_.count(to) || items_.count(to) ? to : "";
}

void Skeleton::write(const std::string& path, const Entry& e, Item& item)
{
    Fd f(open((folder_ + "/" + path).c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644));
    if (f.fd < 0) failed(path);
    if (e.mach) {
        const Mach& m = *e.mach;
        const Slice& first = m.slices[0];
        if (first.bodyLength() >= mark_.size() * 2) {
            if (ftruncate(f.fd, (off_t)e.size)) failed(path);
            if (m.fat && !put(f.fd, m.fatHead.data(), m.fatHead.size(), 0)) failed(path);
            for (const Slice& s : m.slices) if (!put(f.fd, s.head.data(), s.head.size(), s.offset)) failed(path);
            item.mark = first.offset + first.bodyEnd - mark_.size();
            if (!put(f.fd, mark_.data(), mark_.size(), item.mark)) failed(path);
            return;
        }
    }
    if (e.size <= kWhole || wanted(path)) {
        const std::string s = source_.contents(const_cast<Entry&>(e));
        if (!put(f.fd, s.data(), s.size(), 0)) failed(path);
        return;
    }
    // Only looked at to see that it isn't code.
    std::string head(4096, 0);
    Reader(e).read((uint8_t*)&head[0], head.size());
    if (ftruncate(f.fd, (off_t)e.size) || !put(f.fd, head.data(), head.size(), 0)) failed(path);
    item.mark = e.size - mark_.size();
    if (!put(f.fd, mark_.data(), mark_.size(), item.mark)) failed(path);
}

void Skeleton::fill(const std::string& path)
{
    auto it = items_.find(path);
    if (it == items_.end() || !it->second.entry || !it->second.mark || !it->second.entry->mach) return;
    Entry& e = *it->second.entry;
    source_.wait(e);
    Fd f(open((folder_ + "/" + path).c_str(), O_WRONLY | O_CLOEXEC));
    if (f.fd < 0) failed(path);
    for (const Slice& s : e.mach->slices) if (!put(f.fd, s.tail.data(), s.tail.size(), s.offset + s.bodyEnd)) failed(path);
}

bool Skeleton::mentions(const std::string& path, const std::vector<std::string>& names) const
{
    auto it = items_.find(path);
    if (it == items_.end() || !it->second.entry) return false;
    const Entry& e = *it->second.entry;
    size_t longest = 1;
    for (auto& n : names) longest = std::max(longest, n.size());
    // What each piece starts with is the end of the one before it, so a name across the two is found as well.
    std::string piece(Reader::kChunk + longest, 0);
    size_t kept = 0;
    Reader reader(e);
    for (uint64_t at = 0; at < e.size;) {
        const size_t n = (size_t)std::min<uint64_t>(Reader::kChunk, e.size - at);
        reader.read((uint8_t*)&piece[kept], n);
        at += n;
        const size_t have = kept + n;
        for (auto& name : names) if (!name.empty() && memmem(piece.data(), have, name.data(), name.size())) return true;
        kept = std::min(have, longest - 1);
        memmove(&piece[0], piece.data() + have - kept, kept);
    }
    return false;
}

Edits Skeleton::edits() const
{
    Edits out;
    std::set<std::string> seen;
    auto slurp = [&](int fd, const std::string& path, uint64_t size) {
        if (size > 256 << 20) throw Unsupported("is an unusually large new file", path);
        std::string s((size_t)size, 0);
        if (size && !get(fd, &s[0], s.size(), 0)) throw Unsupported("couldn't be read back", path);
        return s;
    };
    std::vector<std::string> todo{"Payload"};
    seen.insert("Payload");
    while (!todo.empty()) {
        const std::string dir = todo.back();
        todo.pop_back();
        std::unique_ptr<DIR, int (*)(DIR*)> d(opendir((folder_ + "/" + dir).c_str()), closedir);
        if (!d) throw Unsupported("couldn't be read back", dir);
        std::vector<std::string> names;
        for (errno = 0; dirent* x = readdir(d.get()); errno = 0) if (strcmp(x->d_name, ".") && strcmp(x->d_name, "..")) names.push_back(x->d_name);
        std::sort(names.begin(), names.end());    // the folder's own order changes from one stand-in to the next
        if (errno) throw Unsupported("couldn't be read back", dir);
        for (auto& name : names) {
            const std::string path = dir + "/" + name, real = folder_ + "/" + path;
            auto it = items_.find(path);
            const Item* old = it == items_.end() ? nullptr : &it->second;
            seen.insert(path);
            struct stat st;
            if (lstat(real.c_str(), &st)) throw Unsupported("couldn't be read back", path);
            if (S_ISDIR(st.st_mode)) {
                if (old && old->entry) throw Unsupported("became a folder", path);
                if (!old) {
                    if (source_.byPath.count(path)) throw Unsupported("is both a file and a folder", path);
                    if (!plain_.count(path)) out.folders.insert(path);
                }
                todo.push_back(path);
                continue;
            }
            if (S_ISLNK(st.st_mode)) {
                char to[1025];
                const ssize_t n = readlink(real.c_str(), to, sizeof(to));
                if (n < 0 || !old || !old->entry || old->entry->type != Entry::LINK || old->entry->link != std::string(to, (size_t)n)) throw Unsupported("is a new symlink", path);
                continue;
            }
            if (!S_ISREG(st.st_mode)) throw Unsupported("isn't a regular file", path);
            if (old && (!old->entry || old->entry->type != Entry::FILE)) throw Unsupported("became a file", path);
            Fd f(open(real.c_str(), O_RDONLY | O_CLOEXEC));
            if (f.fd < 0) throw Unsupported("couldn't be read back", path);
            const uint64_t size = (uint64_t)st.st_size;
            if (!old) {
                if (plain_.count(path)) throw Unsupported("became a file", path);
                // A name the skeleton left out is replaced; anything else is new.
                out.files[path] = slurp(f.fd, path, size);
                out.written.insert(path);
                continue;
            }
            const Entry& e = *old->entry;
            if (old->mark) {
                std::string mark(mark_.size(), 0);
                if (size == e.size && get(f.fd, &mark[0], mark.size(), old->mark) && mark == mark_) {
                    if (!e.mach) continue;
                    const Mach& m = *e.mach;
                    bool changed = false;
                    std::vector<std::string> heads;
                    for (const Slice& s : m.slices) {
                        std::string h(s.head.size(), 0);
                        if (!get(f.fd, &h[0], h.size(), s.offset)) throw Unsupported("couldn't be read back", path);
                        changed |= h != s.head;
                        heads.push_back(std::move(h));
                    }
                    if (changed) out.heads[path] = std::move(heads);
                    if (m.fat) {
                        std::string h(m.fatHead.size(), 0);
                        if (!get(f.fd, &h[0], h.size(), 0)) throw Unsupported("couldn't be read back", path);
                        if (h != m.fatHead) out.fatHeads[path] = std::move(h);
                    }
                    continue;
                }
            }
            std::string now = slurp(f.fd, path, size);
            if (!old->mark && size == e.size && now == source_.contents(*old->entry)) continue;
            out.files[path] = std::move(now);
        }
    }
    for (auto& i : items_) {
        if (!seen.count(i.first)) out.removed.insert(i.first);
    }
    return out;
}

} // namespace burrow
