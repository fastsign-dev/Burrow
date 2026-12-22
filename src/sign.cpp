#include "sign.h"
#include "../upstream/common/common.h"
#include "../upstream/common/json.h"
#include "../upstream/common/mach-o.h"
#include "../upstream/signing.h"
#include <algorithm>
#include <cstring>
#include <sys/stat.h>

namespace flash {

namespace {

constexpr uint64_t kSignPriority = 1ull << 61;

inline uint32_t le32(const uint8_t* p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
inline void put32(std::string& s, size_t at, uint32_t v) { for (int i = 0; i < 4; i++) s[at + i] = (char)(v >> (8 * i)); }
inline void be32(std::string& s, uint32_t v) { for (int i = 3; i >= 0; i--) s += (char)(v >> (8 * i)); }

bool endsWith(const std::string& s, const char* suffix)
{
    size_t n = strlen(suffix);
    return s.size() >= n && !s.compare(s.size() - n, n, suffix);
}
std::string baseName(const std::string& p) { size_t at = p.rfind('/'); return at == std::string::npos ? p : p.substr(at + 1); }
std::string parentOf(const std::string& p) { size_t at = p.rfind('/'); return at == std::string::npos ? "" : p.substr(0, at); }
bool isUnder(const std::string& p, const std::string& folder)
{
    return p.size() > folder.size() && p[folder.size()] == '/' && !p.compare(0, folder.size(), folder);
}

std::string sha256(const std::string& s)
{
    std::string h(32, 0);
    SHA256((const uint8_t*)s.data(), s.size(), (uint8_t*)&h[0]);
    return h;
}

void base64(const uint8_t* p, size_t n, char* to)
{
    static const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        *to++ = a[v >> 18];
        *to++ = a[v >> 12 & 63];
        *to++ = i + 1 < n ? a[v >> 6 & 63] : '=';
        *to++ = i + 2 < n ? a[v & 63] : '=';
    }
}

// Sizes as the classic signer lays them out: it always adds a whole page, also to what is already aligned.
uint64_t pageUp(uint64_t v) { return v + (4096 - v % 4096); }
uint64_t grownLength(uint64_t code) { return code + pageUp((code / 4096 + 1) * 52) + 32768; }

// The header of a slice whose signature area is resized to end at `newLength`.
std::string resized(std::string head, const MachHead& h, uint64_t length, uint64_t newLength)
{
    if (!h.linkeditCommand) throw Unsupported("no __LINKEDIT segment to hold the code signature");
    const uint8_t* c = (const uint8_t*)head.data() + h.linkeditCommand;
    const bool wide = le32(c) == 0x19;
    const size_t vmsize = h.linkeditCommand + (wide ? 32 : 28), fileoff = wide ? 40 : 32, filesize = h.linkeditCommand + (wide ? 48 : 36);
    const uint32_t oldSize = le32((const uint8_t*)head.data() + vmsize), offset = le32(c + fileoff);
    if (wide && (le32((const uint8_t*)head.data() + vmsize + 4) || le32(c + fileoff + 4))) throw Unsupported("its __LINKEDIT segment is larger than 4 GB");
    if (offset > newLength) throw Unsupported("its __LINKEDIT segment lies outside the file");
    put32(head, vmsize, (uint32_t)pageUp(oldSize + (newLength - length)));
    put32(head, filesize, (uint32_t)(newLength - offset));
    if (wide) { put32(head, vmsize + 4, 0); put32(head, filesize + 4, 0); }
    size_t command = h.signatureCommand;
    if (!h.hasSignature) {
        if (h.freeSpace() < 16 || head.size() < h.commandsEnd() + 16) throw Unsupported("no room for the code signature load command");
        command = h.commandsEnd();
        put32(head, command, 0x1d);
        put32(head, command + 4, 16);
        put32(head, command + 8, (uint32_t)h.codeLength);
        put32(head, 16, h.ncmds + 1);
        put32(head, 20, h.sizeofcmds + 16);
    }
    put32(head, command + 12, (uint32_t)(newLength - h.codeLength));
    return head;
}

std::string cutHead(const Slice& s) { return s.head.substr(0, (size_t)std::min<uint64_t>(s.head.size(), s.bodyEnd)); }

bool hasRoom(const Slice& s, const MachHead& h, uint64_t blob)
{
    // iOS reads only as much as the signature command says, so what the file has room for isn't enough. A command that
    // points past the end of the file must be corrected too.
    return h.hasSignature && h.signatureEnd <= s.length && h.codeLength + blob <= h.signatureEnd;
}

const char* kEmptyEntitlements = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict/>\n</plist>\n";

// The classic plist reader takes UTF-8 without a byte order mark. iOS reads more than that, and the two must agree on
// what a bundle is.
bool plainPlist(const std::string& s)
{
    if (s.empty() || !s.compare(0, 8, "bplist00")) return true;
    if (s.find('\0') != std::string::npos) return false;
    const size_t at = s.find_first_not_of(" \t\r\n");
    if (at == std::string::npos || s[at] != '<') return false;
    if (s.compare(at, 5, "<?xml")) return true;
    std::string line = s.substr(at, std::min(s.find("?>", at), s.size()) - at);
    std::transform(line.begin(), line.end(), line.begin(), [](unsigned char c) { return (char)tolower(c); });
    return line.find("encoding") == std::string::npos || line.find("utf-8") != std::string::npos;
}

// Entitlements the DER encoder has no form for.
bool encodable(const jvalue& v)
{
    if (v.is_array()) { for (size_t i = 0; i < v.size(); i++) if (!encodable(v[(int)i])) return false; return true; }
    if (v.is_object()) {
        std::vector<std::string> keys;
        v.get_keys(keys);
        for (auto& k : keys) if (!encodable(v[k])) return false;
        return true;
    }
    return v.is_bool() || v.is_int() || v.is_string() || v.is_data();
}

std::string embeddedIdentifier(const std::string& plist)
{
    if (plist.empty()) return "";
    jvalue jv;
    jv.read_plist(plist);
    return jv["CFBundleIdentifier"].as_cstr();
}

std::string entitlementsSlot(const std::string& e) { std::string s; ZSign::SlotBuildEntitlements(e, s); return s; }
std::string derSlot(const std::string& e) { std::string s; ZSign::SlotBuildDerEntitlements(e, s); return s; }
std::string requirementsSlot(const std::string& id, const std::string& cn) { std::string s; ZSign::SlotBuildRequirements(id, cn, s); return s; }

} // namespace

std::vector<std::string> likelyHeads(const Entry& e, const Identity* identity)
{
    std::vector<std::string> out;
    const Slice& s = e.mach->slices[0];
    const uint64_t pages = (s.info.codeLength + kPage - 1) / kPage;
    // The entitlements aren't known yet, so take the smallest and the largest signature it may get.
    const uint64_t least = pages * 32 + (identity ? identity->cmsSize + 300 : 3500), most = pages * 32 + (identity ? identity->cmsSize + 6000 : 20000);
    if (hasRoom(s, s.info, least)) out.push_back(e.mach->fatHead + cutHead(s));
    if (!hasRoom(s, s.info, most)) {
        try { out.push_back(resized(cutHead(s), s.info, s.length, std::max(s.length, grownLength(s.info.codeLength)))); }
        catch (const Unsupported&) {}
    }
    return out;
}

// ---- What goes into the signed app --------------------------------------------------------------------------------

Signing::Signing(Source& source, Request request) : source_(source), req_(std::move(request)), signer_(req_.identity->stamp())
{
    source_.newRound();
    for (auto& e : req_.entitlements) {
        jvalue v;
        if (!e.second.empty() && (!v.read_plist(e.second) || !v.is_object() || !encodable(v))) throw Unsupported("has entitlements that can't be encoded", e.first);
    }
    collect();
    findBundles();
    findMachs();
    for (auto& m : machs) {
        try { planMach(*m); }
        catch (Unsupported& u) { if (u.file.empty()) u.file = *nodes[m->node].path; throw; }
    }
    for (size_t b = 0; b < bundles.size(); b++) planSeal((int)b);
    doneMach_.assign(machs.size(), 0);
    doneBundle_.assign(bundles.size(), 0);
    left_ = (int)(machs.size() + bundles.size());
}

int Signing::find(const std::string& path) const
{
    auto it = std::lower_bound(nodes.begin(), nodes.end(), path, [](const Node& n, const std::string& p) { return *n.path < p; });
    return it != nodes.end() && *it->path == path ? (int)(it - nodes.begin()) : -1;
}

void Signing::merge(std::vector<Node> more)
{
    auto less = [](const Node& a, const Node& b) { return *a.path < *b.path; };
    std::sort(more.begin(), more.end(), less);
    const size_t had = nodes.size();
    nodes.insert(nodes.end(), more.begin(), more.end());
    std::inplace_merge(nodes.begin(), nodes.begin() + (long)had, nodes.end(), less);
}

void Signing::collect()
{
    const Edits& ed = req_.edits;
    auto removed = [&](const std::string& p) {
        if (ed.removed.empty()) return false;
        if (ed.removed.count(p)) return true;
        for (size_t at = p.find('/'); at != std::string::npos; at = p.find('/', at + 1)) if (ed.removed.count(p.substr(0, at))) return true;
        return false;
    };
    std::set<std::string> folders;
    auto addParents = [&](const std::string& path) {
        for (std::string p = parentOf(path); !p.empty() && folders.insert(p).second; p = parentOf(p)) {}
    };
    auto isApp = [](const std::string& p) { return std::count(p.begin(), p.end(), '/') == 1 && endsWith(p, ".app") && p.size() > 12; };
    nodes.reserve(source_.entries.size() + 256);
    std::string lastParent;
    // Folders are kept when everything in them is removed, unless they are removed themselves.
    auto keepParents = [&](const std::string& path) {
        const size_t slash = path.rfind('/');
        if (slash == std::string::npos || (slash == lastParent.size() && !path.compare(0, slash, lastParent))) return;
        lastParent.assign(path, 0, slash);
        for (std::string p = lastParent; !p.empty(); p = parentOf(p)) {
            if (removed(p)) continue;
            if (!folders.insert(p).second) break;
        }
    };
    for (Entry* e : source_.folders) {
        keepParents(e->path);
        if (!removed(e->path) && !ed.files.count(e->path)) folders.insert(e->path);
        if (e->watch && !removed(e->path)) throw Unsupported("is part of a Watch app that should go along", e->path);
    }
    // Nodes stay sorted by path throughout: these already are, and later ones are merged in.
    for (Entry* e : source_.sorted) {
        keepParents(e->path);
        if (removed(e->path) || ed.files.count(e->path)) continue;
        if (e->watch) throw Unsupported("is part of a Watch app that should go along", e->path);
        Node n;
        n.path = &e->path;
        n.type = e->type;
        n.entry = e;
        if (e->type == Entry::LINK) {
            n.link = &e->link;
            n.mode = S_IFLNK | 0755;
        } else {
            n.mode = S_IFREG | (e->mode ? e->mode | 0600 : 0644) | (e->machMagic ? 0755 : 0);
        }
        nodes.push_back(n);
    }
    for (auto& f : ed.folders) { folders.insert(f); addParents(f); }

    for (auto& f : folders) {
        if (!isApp(f)) continue;
        if (!app.empty()) throw Unsupported("has more than one app in Payload", f);
        app = f;
    }
    if (app.empty()) throw Unsupported("has no app in Payload");
    for (auto& f : folders) {
        if (f != "Payload" && f != app && !isUnder(f, app) && (endsWith(f, ".app") || endsWith(f, ".appex"))) throw Unsupported("has a bundle outside the app", f);
    }

    std::vector<Node> more;
    auto memory = [&](const std::string& path, const std::string& bytes, bool keepMode) {
        auto old = source_.byPath.find(path);
        const uint32_t mode = keepMode && old != source_.byPath.end() ? old->second->mode : 0;
        Entry& e = source_.add(path, bytes, mode);
        Node n;
        n.path = &e.path;
        n.entry = &e;
        n.mode = S_IFREG | (mode ? mode | 0600 : 0644) | (e.machMagic ? 0755 : 0);
        more.push_back(n);
        addParents(path);
    };
    const std::string profile = app + "/embedded.mobileprovision";
    for (auto& f : ed.files) if (f.first != profile) memory(f.first, f.second, !ed.written.count(f.first));
    const int oldProfile = find(profile);
    if (oldProfile >= 0) nodes.erase(nodes.begin() + oldProfile);
    memory(profile, req_.identity->asset.m_strProvData, false);

    for (auto& f : folders) {
        Node n;
        n.path = &*owned_.insert(f).first;
        n.type = Entry::FOLDER;
        n.mode = S_IFDIR | 0755;
        more.push_back(n);
    }
    merge(std::move(more));
    for (size_t i = 1; i < nodes.size(); i++) if (*nodes[i].path == *nodes[i - 1].path) throw Unsupported("is both a file and a folder", *nodes[i].path);
    std::string checked;
    for (auto& n : nodes) {
        if (n.type == Entry::FOLDER) continue;
        // BundleHygiene removes debug symbols, so this is a folder it didn't take for one.
        if (n.entry && n.entry->debugSymbols) throw Unsupported("is in an unusual debug symbol folder", *n.path);
        // Nothing may sit inside a file or behind a link.
        const size_t slash = n.path->rfind('/');
        if (slash != checked.size() || n.path->compare(0, slash, checked)) {
            checked.assign(*n.path, 0, slash);
            const int parent = find(checked);
            if (parent >= 0 && nodes[parent].type != Entry::FOLDER) throw Unsupported("sits inside a file", *n.path);
        }
        if (n.type != Entry::LINK) continue;
        if (n.link->front() == '/') throw Unsupported("is a symlink that leaves the app", *n.path);
        if (!n.link->compare(0, 5, "data:") || !n.link->compare(0, 5, "date:")) throw Unsupported("is a symlink with an unusual target", *n.path);
        if (isUnder(*n.path, app)) {
            std::string why;
            if (resolve(parentOf(*n.path), *n.link, false, &why) == -2) throw Unsupported("is a symlink that leaves the app", *n.path);
        } else throw Unsupported("is a symlink outside the app", *n.path);
    }
}

// Follows `rel` from the folder `base`, through links, without leaving `base` (within) or the app. Returns the node, -1
// when something is missing, -2 when the path leaves.
int Signing::resolve(const std::string& base, const std::string& rel, bool within, std::string* why) const
{
    std::vector<std::string> done, todo;
    auto split = [](const std::string& s, std::vector<std::string>& to) {
        for (size_t at = 0; at <= s.size();) {
            size_t slash = std::min(s.find('/', at), s.size());
            if (slash > at) to.push_back(s.substr(at, slash - at));
            at = slash + 1;
        }
    };
    split(base, done);
    const size_t floor = within ? done.size() : (size_t)std::count(app.begin(), app.end(), '/') + 1;
    std::string path = base;
    split(rel, todo);
    std::reverse(todo.begin(), todo.end());
    int at = find(base), hops = 0;
    while (!todo.empty()) {
        std::string part = todo.back();
        todo.pop_back();
        if (part == ".") continue;
        if (part == "..") {
            if (done.size() <= floor) { *why = "points outside its bundle"; return -2; }
            done.pop_back();
            path = parentOf(path);
            at = find(path);
            continue;
        }
        if (at >= 0 && nodes[at].type != Entry::FOLDER) { *why = "isn't a folder"; at = -1; }
        done.push_back(part);
        path += "/" + part;
        at = at == -1 ? -1 : find(path);
        if (at >= 0 && nodes[at].type == Entry::LINK) {
            if (++hops > 40) { *why = "has too many links"; return -2; }
            if (nodes[at].link->front() == '/') { *why = "points outside its bundle"; return -2; }
            done.pop_back();
            path = parentOf(path);
            at = find(path);
            std::vector<std::string> more;
            split(*nodes[find(path + "/" + part)].link, more);
            todo.insert(todo.end(), more.rbegin(), more.rend());
        }
    }
    if (at < 0 && why->empty()) *why = "doesn't exist";
    return at < 0 ? -1 : at;
}

std::string Signing::text(const std::string& path)
{
    int i = find(path);
    if (i < 0) return "";
    if (nodes[i].type != Entry::FILE) throw Unsupported("isn't a regular file", path);
    try { return source_.contents(*nodes[i].entry); }
    catch (Unsupported& u) { u.file = path; throw; }
}

int Signing::bundleOf(const std::string& path) const
{
    for (std::string p = parentOf(path); !p.empty(); p = parentOf(p)) {
        auto it = byBundlePath_.find(p);
        if (it != byBundlePath_.end()) return it->second;
    }
    return -1;
}

void Signing::findBundles()
{
    struct Found { std::string path, id, exe, plist; };
    std::vector<Found> found;
    auto look = [&](const std::string& path, bool root) {
        Found f;
        f.path = path;
        f.plist = text(path + "/Info.plist");
        if (!plainPlist(f.plist)) {
            if (!root && endsWith(path, ".bundle") && namesNoExecutable(f.plist)) {
                auto n = std::lower_bound(nodes.begin(), nodes.end(), path + "/", [](const Node& a, const std::string& p) { return *a.path < p; });
                while (n != nodes.end() && isUnder(*n->path, path) && (n->type == Entry::FOLDER || (n->type == Entry::FILE && onlyResource(*n->entry)))) ++n;
                if (n == nodes.end() || !isUnder(*n->path, path)) return;
            }
            throw Unsupported("has an Info.plist in an unusual encoding", path);
        }
        jvalue jv;
        jv.read_plist(f.plist);
        f.id = jv["CFBundleIdentifier"].as_cstr();
        f.exe = jv["CFBundleExecutable"].as_cstr();
        for (const char* k : {"CFBundleIdentifier", "CFBundleExecutable"}) {
            const jvalue v = jv[k];
            if (!v.is_null() && !v.is_string()) throw Unsupported("has an Info.plist value of an unusual type", path);
        }
        if (!root && endsWith(path, ".bundle")) {
            // A .bundle is code only when it names an executable that is a Mach-O file.
            if (f.exe.empty()) return;
            std::string why;
            int i = resolve(path, f.exe, false, &why);
            if (i < 0 || nodes[i].type != Entry::FILE) return;
            if (!nodes[i].entry->mach) {
                if (nodes[i].entry->debugSymbols) throw Unsupported("has its executable in a debug symbol folder", path);
                return;
            }
        }
        if (f.id.empty() || f.exe.empty()) {
            if (!root && endsWith(path, ".framework") && !f.plist.empty() && f.exe.empty() && !f.id.empty()) return;    // resources only
            throw Unsupported(f.plist.empty() ? "has no Info.plist at its root (iOS needs a flat bundle)" :
                              f.id.empty() ? "has no CFBundleIdentifier in its Info.plist" : "has no CFBundleExecutable in its Info.plist", path);
        }
        found.push_back(std::move(f));
    };
    look(app, true);
    for (auto& n : nodes) {
        const std::string& p = *n.path;
        if (n.type == Entry::FOLDER && isUnder(p, app) &&
            (endsWith(p, ".app") || endsWith(p, ".appex") || endsWith(p, ".framework") || endsWith(p, ".xctest") || endsWith(p, ".xpc") || endsWith(p, ".bundle"))) {
            look(p, false);
        }
    }
    // Every bundle gets a CodeResources, replacing the old one.
    for (size_t b = 0; b < found.size(); b++) {
        const std::string folder = found[b].path + "/_CodeSignature", seal = folder + "/CodeResources";
        int i = find(folder);
        if (i >= 0 && nodes[i].type != Entry::FOLDER) throw Unsupported("isn't a folder", folder);
        i = find(seal);
        if (i >= 0 && nodes[i].type != Entry::FILE) throw Unsupported("isn't a file", seal);
        // The classic path signs it as code first, then writes over it.
        if (i >= 0 && nodes[i].entry->machMagic) throw Unsupported("has code for an old seal", seal);
    }
    std::set<std::string> seals;
    for (auto& f : found) seals.insert(f.path + "/_CodeSignature/CodeResources");
    std::vector<Node> extra;
    for (auto& f : found) {
        const std::string folder = f.path + "/_CodeSignature";
        Node n;
        if (find(folder) < 0) {
            n.path = &*owned_.insert(folder).first;
            n.type = Entry::FOLDER;
            n.mode = S_IFDIR | 0755;
            extra.push_back(n);
        }
        n = Node();
        n.path = &*owned_.insert(folder + "/CodeResources").first;
        const int old = find(*n.path);
        n.mode = S_IFREG | (old >= 0 && nodes[old].entry->mode ? nodes[old].entry->mode | 0600 : 0644);
        n.seal = (int)(&f - &found[0]);
        extra.push_back(n);
    }
    nodes.erase(std::remove_if(nodes.begin(), nodes.end(), [&](const Node& n) { return endsWith(*n.path, "/CodeResources") && seals.count(*n.path); }), nodes.end());
    merge(std::move(extra));

    for (auto& f : found) {
        byBundlePath_[f.path] = (int)bundles.size();
        std::unique_ptr<Bundle> b(new Bundle);
        b->path = f.path;
        b->identifier = f.id;
        b->infoSHA256 = sha256(f.plist);
        b->sealNode = find(f.path + "/_CodeSignature/CodeResources");
        bundles.push_back(std::move(b));
    }
    for (size_t b = 0; b < bundles.size(); b++) {
        Bundle& x = *bundles[b];
        x.parent = b ? bundleOf(x.path) : -1;
        std::string exe = found[b].exe, why;
        std::replace(exe.begin(), exe.end(), '\\', '/');
        if (exe.front() == '/') throw Unsupported("has an absolute executable path", x.path);
        const int i = resolve(x.path, exe, true, &why);
        if (i < 0) throw Unsupported("has an executable that " + why, x.path);
        if (nodes[i].type != Entry::FILE || nodes[i].seal >= 0) throw Unsupported("has an executable that isn't a regular file", x.path);
        if (!nodes[i].entry->mach) throw Unsupported("has an executable that isn't a Mach-O file", x.path);
        if (bundleOf(*nodes[i].path) != (int)b) throw Unsupported("has an executable that belongs to another bundle", x.path);
        std::unique_ptr<MachOutput> m(new MachOutput);
        m->node = i;
        m->bundle = (int)b;
        m->digested = b != 0;
        if (nodes[i].mach >= 0) throw Unsupported("shares its executable with another bundle", x.path);
        nodes[i].mach = x.exe = (int)machs.size();
        machs.push_back(std::move(m));
        // Where the plist's own spelling of the executable differs from its real path, the seal leaves out both.
        x.seal = found[b].exe;
    }
}

void Signing::findMachs()
{
    for (size_t i = 0; i < nodes.size(); i++) {
        Node& n = nodes[i];
        if (n.type != Entry::FILE || !n.entry || !n.entry->mach || n.mach >= 0) continue;
        if (!isUnder(*n.path, app)) throw Unsupported("is code outside the app", *n.path);
        // Code at the root of a folder that looks like a bundle but isn't signed as one: iOS may see it differently.
        const std::string folder = parentOf(*n.path);
        if (folder != app && !byBundlePath_.count(folder) && find(folder + "/Info.plist") >= 0) throw Unsupported("is code in a folder that is only partly a bundle", *n.path);
        std::unique_ptr<MachOutput> m(new MachOutput);
        m->node = (int)i;
        m->digested = true;
        n.mach = (int)machs.size();
        machs.push_back(std::move(m));
    }
}

// ---- Mach-O layout ------------------------------------------------------------------------------------------------

size_t Signing::blobSize(const std::string& id, bool executable, const std::string& ent, bool sealed, uint64_t code) const
{
    const ZSignAsset& a = req_.identity->asset;
    const std::string xml = entitlementsSlot(executable ? ent : kEmptyEntitlements), der = derSlot(executable ? ent : "");
    const size_t special = !der.empty() ? 7 : !xml.empty() ? 5 : sealed ? 3 : 2;
    const size_t directory = 88 + id.size() + 1 + a.m_strTeamId.size() + 1 + 32 * special + 32 * (size_t)((code + kPage - 1) / kPage);
    const size_t count = 3 + !xml.empty() + !der.empty();
    return 12 + 8 * count + directory + requirementsSlot(id, a.m_strSubjectCN).size() + xml.size() + der.size() + req_.identity->cmsSize;
}

void Signing::planMach(MachOutput& m)
{
    Node& node = nodes[m.node];
    Entry& e = *node.entry;
    const Mach& mach = *e.mach;
    const std::string& path = *node.path;
    const std::string rel = path.substr(app.size() + 1);

    auto edited = req_.edits.heads.find(path);
    auto editedFat = req_.edits.fatHeads.find(path);
    m.fatHead = editedFat != req_.edits.fatHeads.end() ? editedFat->second : mach.fatHead;
    if (m.fatHead.size() != mach.fatHead.size()) throw Unsupported("has an edited header of another size");
    std::string embedded;
    for (size_t i = 0; i < mach.slices.size(); i++) {
        const Slice& s = mach.slices[i];
        std::string head = cutHead(s);
        MachHead info = s.info;
        std::string plist = s.infoPlist;
        if (edited != req_.edits.heads.end()) {
            if (edited->second.size() != mach.slices.size() || edited->second[i].size() != s.head.size()) throw Unsupported("has an edited header of another size");
            info = parseHead(edited->second[i], s.length);
            if (info.codeLength != s.info.codeLength || info.infoOffset != s.info.infoOffset || info.infoSize != s.info.infoSize) throw Unsupported("has an edited header with another layout");
            head = edited->second[i].substr(0, head.size());
            for (size_t k = 0; k < plist.size() && info.infoOffset + k < head.size(); k++) plist[k] = head[(size_t)info.infoOffset + k];
        }
        if (!i) embedded = plist;
        if (info.encrypted) throw Unsupported("Encrypted (App Store) binary.");
        m.heads.push_back(std::move(head));
        m.infos.push_back(info);
    }

    // What it is signed as. The classic pipeline signs a bundle's executable twice, first like any loose file, and
    // that first round can already make it grow.
    std::string looseId = embeddedIdentifier(embedded);
    if (looseId.empty()) looseId = baseName(path);
    auto planned = req_.entitlements.find(rel);
    const std::string looseEnt = planned != req_.entitlements.end() ? planned->second : "";
    if (m.bundle >= 0) {
        const Bundle& b = *bundles[m.bundle];
        auto ent = req_.entitlements.find(m.bundle ? b.path.substr(app.size() + 1) : "/");
        m.entitlements = ent != req_.entitlements.end() ? ent->second : req_.entitlements.empty() ? req_.identity->asset.m_strEntitleData : "";
        m.identifier = b.identifier;
        m.infoSHA256 = b.infoSHA256;
    } else {
        m.entitlements = looseEnt;
        m.identifier = looseId;
        m.infoSHA256 = embedded.empty() ? std::string(32, 0) : sha256(embedded);
    }

    m.slices.resize(mach.slices.size());
    bool grow = false;
    for (size_t i = 0; i < m.slices.size(); i++) {
        const bool exe = m.infos[i].filetype == 2;
        m.slices[i].blobSize = blobSize(m.identifier, exe, m.entitlements, m.bundle >= 0, m.infos[i].codeLength);
        const uint64_t loose = m.bundle >= 0 ? blobSize(looseId, exe, looseEnt, false, m.infos[i].codeLength) : 0;
        if (!hasRoom(mach.slices[i], m.infos[i], std::max<uint64_t>(m.slices[i].blobSize, loose))) grow = true;
    }
    for (size_t i = 0; i < m.slices.size(); i++) {
        MachOutput::Slice& out = m.slices[i];
        const Slice& s = mach.slices[i];
        const MachHead& h = m.infos[i];
        out.length = s.length;
        if (grow) {
            const uint64_t longer = grownLength(h.codeLength);
            // A slice that already has more than that keeps its size; the classic signer gives up on it.
            if (longer > s.length || !hasRoom(s, h, out.blobSize)) {
                out.length = std::max(longer, s.length);
                m.heads[i] = resized(m.heads[i], h, s.length, out.length);
            }
        }
        out.room = out.length - h.codeLength;
        if (out.blobSize > out.room) throw Unsupported("the code signature space can't be grown");
        if (out.length > UINT32_MAX) throw Unsupported("would grow past 4 GB");
    }

    if (grow) node.mode = S_IFREG | 0755;
    auto bytes = [&](std::string s) { if (!s.empty()) m.pieces.push_back({Piece::BYTES, s.size(), std::move(s), 0, nullptr}); };
    auto zero = [&](uint64_t n) { if (n) m.pieces.push_back({Piece::ZERO, n, "", 0, nullptr}); };
    auto original = [&](uint64_t at, uint64_t n, const uint32_t* crc) { if (n) m.pieces.push_back({Piece::SOURCE, n, "", at, crc}); };
    auto slice = [&](size_t i) {
        MachOutput::Slice& out = m.slices[i];
        const Slice& s = mach.slices[i];
        const MachHead& h = m.infos[i];
        out.headPiece = (int)m.pieces.size();
        bytes(m.heads[i]);
        original(s.offset + s.head.size(), s.bodyLength(), &s.bodyCrc);
        zero(h.codeLength - s.bodyEnd);
        out.blobPiece = (int)m.pieces.size();
        m.pieces.push_back({Piece::BLOB, out.blobSize, "", 0, nullptr});
        // The rest of the signature area is cleared; bytes behind it, if a file has any, stay.
        uint64_t at = h.codeLength + out.blobSize;
        if (req_.keepOldSignatures && h.hasSignature && at < s.length) {
            original(s.offset + at, s.length - at, nullptr);
            at = s.length;
        }
        if (h.hasSignature && std::max(at, h.signatureEnd) < s.length) {
            const uint64_t from = std::max(at, h.signatureEnd);
            zero(from - at);
            original(s.offset + from, s.length - from, nullptr);
            at = s.length;
        }
        zero(out.length - at);
    };
    // Like the classic signer, a fat file with one slice that has to grow becomes a thin one.
    if (!mach.fat || (grow && m.slices.size() == 1)) slice(0);
    else if (!grow) {
        std::vector<size_t> order(m.slices.size());
        for (size_t i = 0; i < order.size(); i++) order[i] = i;
        std::sort(order.begin(), order.end(), [&](size_t a, size_t b) { return mach.slices[a].offset < mach.slices[b].offset; });
        bytes(m.fatHead);
        uint64_t at = m.fatHead.size();
        for (size_t i : order) {
            original(at, mach.slices[i].offset - at, nullptr);
            slice(i);
            at = mach.slices[i].offset + mach.slices[i].length;
        }
        original(at, e.size - at, nullptr);
    } else {
        std::string head = m.fatHead.substr(0, 8);
        uint64_t at = m.fatHead.size() + (16384 - m.fatHead.size() % 16384);
        for (size_t i = 0; i < m.slices.size(); i++) {
            head += m.fatHead.substr(8 + 20 * i, 8);
            be32(head, (uint32_t)at);
            be32(head, (uint32_t)m.slices[i].length);
            be32(head, 14);
            at += m.slices[i].length;
            at += 16384 - at % 16384;
            if (at > UINT32_MAX) throw Unsupported("would grow past 4 GB");
        }
        m.fatHead = head;
        bytes(head);
        zero(16384 - head.size() % 16384);
        for (size_t i = 0; i < m.slices.size(); i++) {
            slice(i);
            zero(16384 - m.slices[i].length % 16384);
        }
    }
    for (auto& p : m.pieces) m.size += p.length;
    if (!mach.simple()) return;
    while (m.pieces[m.startPieces].kind == Piece::BYTES) m.start += m.pieces[m.startPieces++].bytes;
    if (m.pieces[m.startPieces].kind == Piece::SOURCE) m.startPieces++;
    source_.demandHeads(e, m.digested ? std::vector<std::string>{m.start} : std::vector<std::string>());
}

// ---- CodeResources ------------------------------------------------------------------------------------------------

// The document without files, exactly as the classic pipeline's plist writer lays it out.
static const std::string& sealFrame()
{
    static const std::string frame = [] {
        jvalue r;
        r["files"] = jvalue(jvalue::E_OBJECT);
        r["files2"] = jvalue(jvalue::E_OBJECT);
        r["rules"]["^.*"] = true;
        r["rules"]["^.*\\.lproj/"]["optional"] = true;
        r["rules"]["^.*\\.lproj/"]["weight"] = 1000.0;
        r["rules"]["^.*\\.lproj/locversion.plist$"]["omit"] = true;
        r["rules"]["^.*\\.lproj/locversion.plist$"]["weight"] = 1100.0;
        r["rules"]["^Base\\.lproj/"]["weight"] = 1010.0;
        r["rules"]["^version.plist$"] = true;
        r["rules2"]["^.*"] = true;
        r["rules2"][".*\\.dSYM($|/)"]["weight"] = 11.0;
        r["rules2"]["^(.*/)?\\.DS_Store$"]["omit"] = true;
        r["rules2"]["^(.*/)?\\.DS_Store$"]["weight"] = 2000.0;
        r["rules2"]["^.*\\.lproj/"]["optional"] = true;
        r["rules2"]["^.*\\.lproj/"]["weight"] = 1000.0;
        r["rules2"]["^.*\\.lproj/locversion.plist$"]["omit"] = true;
        r["rules2"]["^.*\\.lproj/locversion.plist$"]["weight"] = 1100.0;
        r["rules2"]["^Base\\.lproj/"]["weight"] = 1010.0;
        r["rules2"]["^Info\\.plist$"]["omit"] = true;
        r["rules2"]["^Info\\.plist$"]["weight"] = 20.0;
        r["rules2"]["^PkgInfo$"]["omit"] = true;
        r["rules2"]["^PkgInfo$"]["weight"] = 20.0;
        r["rules2"]["^embedded\\.provisionprofile$"]["weight"] = 20.0;
        r["rules2"]["^version\\.plist$"]["weight"] = 20.0;
        string s;
        r.style_write_plist(s);
        return s;
    }();
    return frame;
}

static void escaped(std::string& to, const char* p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (p[i] == '&') to += "&amp;";
        else if (p[i] == '<') to += "&lt;";
        else to += p[i];
    }
}

void Signing::planSeal(int b)
{
    Bundle& x = *bundles[b];
    const std::string prefix = x.path + "/", exeName = x.seal;
    x.seal.clear();
    size_t first = 0, last = nodes.size();
    {
        first = (size_t)(std::lower_bound(nodes.begin(), nodes.end(), prefix, [](const Node& n, const std::string& p) { return *n.path < p; }) - nodes.begin());
        const std::string after = x.path + "0";     // '0' follows '/'
        last = (size_t)(std::lower_bound(nodes.begin(), nodes.end(), after, [](const Node& n, const std::string& p) { return *n.path < p; }) - nodes.begin());
    }
    const std::string& frame = sealFrame();
    const std::string none1 = "\t<key>files</key>\n\t<dict/>\n", none2 = "\t<key>files2</key>\n\t<dict/>\n";
    const size_t at1 = frame.find(none1), at2 = frame.find(none2);
    if (at1 == std::string::npos || at2 != at1 + none1.size()) throw Unsupported("the seal couldn't be laid out");

    // Written in parts, in parallel: some apps have tens of thousands of files.
    struct Part {
        std::string t;
        std::vector<Bundle::Hole> holes;
        void hole(const char* indent, size_t node, bool sha2)
        {
            t += indent;
            t += "<data>\n";
            t += indent;
            holes.push_back({(int)node, sha2, t.size()});
            t.append(sha2 ? 44 : 28, 'A');
            t += "\n";
            t += indent;
            t += "</data>\n";
        }
        void key(const char* p, size_t n) { t += "\t\t<key>"; escaped(t, p, n); t += "</key>\n"; }
    };
    struct Item { size_t node; const char* key; size_t length; bool optional; };
    std::vector<Item> files, links;
    for (size_t i = first; i < last; i++) {
        const Node& n = nodes[i];
        if (n.type == Entry::FOLDER) continue;
        const char* key = n.path->c_str() + prefix.size();
        const size_t length = n.path->size() - prefix.size();
        if (n.type == Entry::LINK) { links.push_back({i, key, length, false}); continue; }
        if (n.seal == b || n.mach == x.exe || exeName == key) continue;
        if (endsWith(*n.path, ".lproj/locversion.plist") && length >= 23) continue;
        files.push_back({i, key, length, strstr(key, ".lproj/") != nullptr});
    }
    // Info.plist and PkgInfo at the root and .DS_Store anywhere are sealed in the old list only.
    auto omitted = [](const Item& f) {
        const char* slash = strrchr(f.key, '/');
        return !strcmp(f.key, "Info.plist") || !strcmp(f.key, "PkgInfo") || !strcmp(slash ? slash + 1 : f.key, ".DS_Store");
    };
    constexpr size_t kBlock = 512;
    const size_t blocks = (files.size() + kBlock - 1) / kBlock;
    std::vector<Part> parts(2 * blocks + 1);
    source_.pool.each(2 * blocks, [&](size_t k) {
        Part& p = parts[k];
        const size_t from = k % blocks * kBlock, to = std::min(files.size(), from + kBlock);
        p.t.reserve((to - from) * (k < blocks ? 200 : 320));
        for (size_t i = from; i < to; i++) {
            const Item& f = files[i];
            if (k < blocks) {
                p.key(f.key, f.length);
                if (f.optional) {
                    p.t += "\t\t<dict>\n\t\t\t<key>hash</key>\n";
                    p.hole("\t\t\t", f.node, false);
                    p.t += "\t\t\t<key>optional</key>\n\t\t\t<true/>\n\t\t</dict>\n";
                } else p.hole("\t\t", f.node, false);
                continue;
            }
            if (omitted(f)) continue;
            p.key(f.key, f.length);
            p.t += "\t\t<dict>\n\t\t\t<key>hash</key>\n";
            p.hole("\t\t\t", f.node, false);
            p.t += "\t\t\t<key>hash2</key>\n";
            p.hole("\t\t\t", f.node, true);
            if (f.optional) p.t += "\t\t\t<key>optional</key>\n\t\t\t<true/>\n";
            p.t += "\t\t</dict>\n";
        }
    });
    Part& tail = parts.back();
    for (const Item& f : links) {
        if (omitted(f) || endsWith(f.key, ".lproj/locversion.plist")) continue;
        tail.key(f.key, f.length);
        tail.t += "\t\t<dict>\n\t\t\t<key>symlink</key>\n\t\t\t<string>";
        const std::string& to = *nodes[f.node].link;
        escaped(tail.t, to.data(), to.size());
        tail.t += "</string>\n\t\t</dict>\n";
        x.sealed++;
    }
    // A file is listed with two hashes.
    for (size_t k = blocks; k < parts.size(); k++) x.sealed += parts[k].holes.size() / 2;

    size_t size1 = 0, size2 = 0;
    for (size_t k = 0; k < parts.size(); k++) (k < blocks ? size1 : size2) += parts[k].t.size();
    const std::string open1 = "\t<key>files</key>\n\t<dict>\n", open2 = "\t<key>files2</key>\n\t<dict>\n", close = "\t</dict>\n";
    std::string& t = x.seal;
    t.reserve(frame.size() + size1 + size2 + 128);
    t.assign(frame, 0, at1);
    std::vector<size_t> starts(parts.size()), holesAt(parts.size());
    size_t holes = 0;
    auto place = [&](size_t from, size_t to, size_t size, const std::string& open, const std::string& none) {
        if (!size) { t += none; return; }
        t += open;
        size_t at = t.size();
        for (size_t k = from; k < to; k++) { starts[k] = at; at += parts[k].t.size(); holesAt[k] = holes; holes += parts[k].holes.size(); }
        t.resize(at);
        t += close;
    };
    place(0, blocks, size1, open1, none1);
    place(blocks, parts.size(), size2, open2, none2);
    t.append(frame, at2 + none2.size(), std::string::npos);
    x.holes.resize(holes);
    source_.pool.each(parts.size(), [&](size_t k) {
        Part& p = parts[k];
        if (p.t.empty()) return;
        memcpy(&t[starts[k]], p.t.data(), p.t.size());
        for (size_t i = 0; i < p.holes.size(); i++) { p.holes[i].at += starts[k]; x.holes[holesAt[k] + i] = p.holes[i]; }
    });
}

// ---- Hashes and signatures ----------------------------------------------------------------------------------------

void Signing::run(std::function<void()> f)
{
    tasks_++;
    source_.pool.add(kSignPriority, [this, f] {
        if (!cancel_) {
            try { f(); }
            catch (const Unsupported& u) { fail(u); }
            catch (const std::exception& x) { fail(Unsupported(std::string("signing failed: ") + x.what())); }
        }
        std::lock_guard<std::mutex> g(lock_);
        tasks_--;
        changed_.notify_all();
    });
}

void Signing::fail(const Unsupported& u)
{
    std::lock_guard<std::mutex> g(lock_);
    if (!error_) error_.reset(new Unsupported(u));
    cancel_ = true;
    changed_.notify_all();
}

Signing::~Signing()
{
    cancel_ = true;
    const int dropped = source_.forget(this);
    std::unique_lock<std::mutex> g(lock_);
    tasks_ -= dropped;
    changed_.wait(g, [&] { return tasks_.load() == 0; });
}

void Signing::start()
{
    if (started_.exchange(true)) return;
    // Which bundle seals each file: the nearest one around it. Bundles are sorted by path, so inner ones come later.
    std::vector<int> owner(nodes.size(), 0);     // what lies outside the app is waited for with it
    for (size_t b = 0; b < bundles.size(); b++) {
        const std::string prefix = bundles[b]->path + "/";
        auto it = std::lower_bound(nodes.begin(), nodes.end(), prefix, [](const Node& n, const std::string& p) { return *n.path < p; });
        for (; it != nodes.end() && !it->path->compare(0, prefix.size(), prefix); ++it) owner[(size_t)(it - nodes.begin())] = (int)b;
    }
    for (auto& b : bundles) b->pending = 1;
    for (auto& b : bundles) if (b->parent >= 0) bundles[b->parent]->pending++;
    // `then` runs once the entry is hashed.
    auto when = [&](Entry& e, std::function<void()> then) {
        Entry* p = &e;
        tasks_++;
        source_.whenReady(e, this, [this, p, then] {
            if (p->state.load() == Entry::FAILED) fail(Unsupported(p->error, p->path, p->damaged));
            else if (!cancel_) then();
            std::lock_guard<std::mutex> g(lock_);
            tasks_--;
            changed_.notify_all();
        });
    };
    for (size_t i = 0; i < nodes.size(); i++) {
        const Node& n = nodes[i];
        if (n.type != Entry::FILE || n.seal >= 0) continue;
        const int b = owner[i];
        if (n.mach >= 0 && machs[n.mach]->bundle < 0) {
            const int m = n.mach;
            bundles[b]->pending++;
            when(*n.entry, [this, m, b] { run([this, m, b] { finishMach(m); step(b); }); });
        } else if (n.entry->state.load() != Entry::READY) {
            bundles[b]->pending++;
            when(*n.entry, [this, b] { step(b); });
        }
    }
    for (size_t b = 0; b < bundles.size(); b++) step((int)b);
}

void Signing::step(int b)
{
    if (--bundles[b]->pending) return;
    run([this, b] { sealBundle(b); });
}

void Signing::sealBundle(int b)
{
    Bundle& x = *bundles[b];
    const size_t block = 4096;
    source_.pool.each((x.holes.size() + block - 1) / block, [&](size_t k) { for (size_t i = k * block; i < std::min(x.holes.size(), (k + 1) * block); i++) {
        const Bundle::Hole& h = x.holes[i];
        const Node& n = nodes[h.node];
        const uint8_t *s1, *s2;
        if (n.mach >= 0) { s1 = machs[n.mach]->sha1; s2 = machs[n.mach]->sha256; }
        else if (n.seal >= 0) { s1 = bundles[n.seal]->sha1; s2 = bundles[n.seal]->sha256; }
        else { s1 = n.entry->sha1; s2 = n.entry->sha256; }
        base64(h.sha256 ? s2 : s1, h.sha256 ? 32 : 20, &x.seal[h.at]);
    } });
    const uint8_t* p = (const uint8_t*)x.seal.data();
    x.crc = crc32(0, p, x.seal.size());
    if (b) SHA1(p, x.seal.size(), x.sha1);
    SHA256(p, x.seal.size(), x.sha256);
    {
        std::lock_guard<std::mutex> g(lock_);
        doneBundle_[(size_t)b] = 1;
        left_--;
        changed_.notify_all();
    }
    finishMach(x.exe);
    if (x.parent >= 0) step(x.parent);
}

std::string Signing::blob(MachOutput& m, size_t i, const std::string* resources)
{
    const Slice& s = nodes[m.node].entry->mach->slices[i];
    const MachHead& h = m.infos[i];
    const ZSignAsset& a = req_.identity->asset;
    const bool exe = h.filetype == 2;
    const std::string xml = entitlementsSlot(exe ? m.entitlements : kEmptyEntitlements), der = derSlot(exe ? m.entitlements : "");
    const std::string requirements = requirementsSlot(m.identifier, a.m_strSubjectCN);

    uint64_t flags = exe ? 1 : 0;       // CS_EXECSEG_MAIN_BINARY
    if (!xml.empty()) {
        const char* key = strstr(xml.c_str() + 8, "<key>get-task-allow</key>");
        if (key) {
            const char *yes = strstr(key, "<true/>"), *no = strstr(key, "<false/>");
            if (yes && (!no || yes < no)) flags |= 0x10;    // CS_EXECSEG_ALLOW_UNSIGNED
        }
    }

    // The pages the header covers are hashed now, from the header as it ships.
    std::vector<uint8_t> pages = s.pages;
    std::string head = m.heads[i];
    if (head.size() == s.bodyEnd) head.resize((size_t)h.codeLength, 0);
    const size_t whole = head.size() / kPage;
    sha256Pages((const uint8_t*)head.data(), whole, pages.data());
    if (head.size() % kPage) SHA256((const uint8_t*)head.data() + whole * kPage, head.size() % kPage, &pages[whole * 32]);

    std::string cd;
    const std::string empty(32, 0);
    if (!ZSign::SlotBuildCodeDirectory(true, pages.data(), (uint32_t)h.codeLength, pages.data(), (uint32_t)pages.size(), h.execSegLimit, flags,
                                       m.identifier, a.m_strTeamId, m.infoSHA256, sha256(requirements), resources ? *resources : empty,
                                       xml.empty() ? empty : sha256(xml), der.empty() ? empty : sha256(der), exe, false, cd)) {
        throw Unsupported("the code directory couldn't be built");
    }
    const std::string cms = req_.identity->cms(cd);
    if (cms.empty()) throw Unsupported("the signature couldn't be made");

    struct Part { uint32_t type; const std::string* bytes; };
    std::vector<Part> parts = {{CSSLOT_CODEDIRECTORY, &cd}, {CSSLOT_REQUIREMENTS, &requirements}};
    if (!xml.empty()) parts.push_back({CSSLOT_ENTITLEMENTS, &xml});
    if (!der.empty()) parts.push_back({CSSLOT_DER_ENTITLEMENTS, &der});
    parts.push_back({CSSLOT_SIGNATURESLOT, &cms});
    size_t at = 12 + 8 * parts.size(), total = at;
    for (auto& p : parts) total += p.bytes->size();
    std::string out;
    out.reserve(m.slices[i].blobSize);
    be32(out, CSMAGIC_EMBEDDED_SIGNATURE);
    be32(out, (uint32_t)total);
    be32(out, (uint32_t)parts.size());
    for (auto& p : parts) { be32(out, p.type); be32(out, (uint32_t)at); at += p.bytes->size(); }
    for (auto& p : parts) out += *p.bytes;
    if (out.size() > m.slices[i].blobSize) throw Unsupported("the signature is larger than planned");
    out.resize(m.slices[i].blobSize, 0);
    return out;
}

void Signing::finishMach(int index)
{
    MachOutput& m = *machs[(size_t)index];
    Entry& e = *nodes[m.node].entry;
    try {
        std::string resources;
        if (m.bundle >= 0) resources.assign((const char*)bundles[m.bundle]->sha256, 32);
        const std::string key = signingKey(m, resources);
        if (auto before = source_.signedBefore(key)) {
            for (size_t i = 0; i < m.slices.size(); i++) m.pieces[m.slices[i].blobPiece].bytes = before->blobs[i];
            m.crc = before->crc;
            memcpy(m.sha1, before->sha1, 20);
            memcpy(m.sha256, before->sha256, 32);
            machDone(index);
            return;
        }
        for (size_t i = 0; i < m.slices.size(); i++) m.pieces[m.slices[i].blobPiece].bytes = blob(m, i, m.bundle >= 0 ? &resources : nullptr);

        Digests d;
        size_t from = 0;                // the first piece not in `d` yet
        bool read = m.digested;         // unchanged code has to be read again for its hashes
        if (m.digested && e.mach->simple()) {
            read = false;
            const Midstate* found = nullptr;
            for (auto& s : e.midstates) if (s.head == m.start) found = &s;
            d = found ? found->digests : source_.digestFor(e, m.start);
            from = m.startPieces;
        }
        std::vector<uint8_t> buffer;
        uint32_t crc = 0;
        for (size_t i = 0; i < m.pieces.size(); i++) {
            const Piece& p = m.pieces[i];
            const bool digest = m.digested && i >= from;
            if (p.kind == Piece::ZERO) {
                crc = crc32Join(crc, crc32Zeros(p.length), p.length);
                if (digest) d.addZeros(p.length);
            } else if (p.kind != Piece::SOURCE) {
                crc = crc32(crc, (const uint8_t*)p.bytes.data(), p.bytes.size());
                if (digest) d.add(p.bytes.data(), p.bytes.size());
            } else {
                if (p.crc) crc = crc32Join(crc, *p.crc, p.length);
                if (p.crc && !(digest && read)) continue;
                buffer.resize((size_t)std::min<uint64_t>(p.length, 1 << 20));
                for (uint64_t at = 0; at < p.length;) {
                    if (cancel_) return;
                    const size_t n = (size_t)std::min<uint64_t>(buffer.size(), p.length - at);
                    source_.read(e, p.offset + at, buffer.data(), n);
                    if (!p.crc) crc = crc32(crc, buffer.data(), n);
                    if (digest) d.add(buffer.data(), n);
                    at += n;
                }
            }
        }
        m.crc = crc;
        if (m.digested) d.finish(m.sha1, m.sha256);
        auto r = std::make_shared<Source::Signed>();
        for (auto& s : m.slices) r->blobs.push_back(m.pieces[s.blobPiece].bytes);
        r->crc = crc;
        memcpy(r->sha1, m.sha1, 20);
        memcpy(r->sha256, m.sha256, 32);
        source_.remember(key, r);
        machDone(index);
    } catch (Unsupported& u) {
        if (u.file.empty()) u.file = e.path;
        throw;
    }
}

void Signing::machDone(int index)
{
    std::lock_guard<std::mutex> g(lock_);
    doneMach_[(size_t)index] = 1;
    left_--;
    changed_.notify_all();
}

// Everything a finished Mach-O depends on.
std::string Signing::signingKey(const MachOutput& m, const std::string& resources) const
{
    std::string k;
    auto add = [&](const std::string& s) { const uint64_t n = s.size(); k.append((const char*)&n, 8); k += s; };
    auto number = [&](uint64_t n) { k.append((const char*)&n, 8); };
    number((uint64_t)(uintptr_t)nodes[m.node].entry);
    add(signer_);
    number(m.digested);
    number(m.bundle >= 0);
    add(resources);
    add(m.fatHead);
    add(m.identifier);
    add(m.infoSHA256);
    add(m.entitlements);
    for (auto& h : m.heads) add(h);
    for (auto& s : m.slices) { number(s.length); number(s.blobSize); }
    for (auto& p : m.pieces) { number(p.kind); number(p.length); number(p.offset); }
    return sha256(k);
}

void Signing::wait()
{
    std::unique_lock<std::mutex> g(lock_);
    changed_.wait(g, [&] { return error_ || left_.load() == 0; });
    if (error_) throw *error_;
}

void Signing::waitFor(const Node& n)
{
    if (n.mach < 0 && n.seal < 0) return;
    std::unique_lock<std::mutex> g(lock_);
    changed_.wait(g, [&] { return error_ || (n.mach >= 0 ? doneMach_[(size_t)n.mach] : doneBundle_[(size_t)n.seal]); });
    if (error_) throw *error_;
}

void Signing::readMach(MachOutput& m, uint64_t offset, uint8_t* to, size_t n, bool ahead)
{
    Entry& e = *nodes[m.node].entry;
    for (const Piece& p : m.pieces) {
        if (!n) return;
        if (offset >= p.length) { offset -= p.length; continue; }
        const size_t k = (size_t)std::min<uint64_t>(n, p.length - offset);
        if (p.kind == Piece::ZERO) memset(to, 0, k);
        else if (p.kind == Piece::SOURCE) source_.read(e, p.offset + offset, to, k, ahead);
        else memcpy(to, p.bytes.data() + offset, k);
        to += k;
        n -= k;
        offset = 0;
    }
    if (n) throw Unsupported("a read past its end", e.path);
}

} // namespace flash
