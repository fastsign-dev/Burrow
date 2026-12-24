#include "include/burrow.h"
#include "../ZSign/upstream/common/common.h"
#include "check.h"
#include "ipa.h"
#include "skeleton.h"
#include <cerrno>
#include <chrono>
#include <cstring>
#include <new>
#include <set>
#include <openssl/crypto.h>
#include <openssl/provider.h>

using namespace burrow;

struct bw_identity { std::shared_ptr<Identity> identity; };

struct bw_source { std::shared_ptr<Source> source; };

struct bw_tree {
    std::shared_ptr<Source> source;
    std::unique_ptr<Skeleton> skeleton;
    std::string app;                         // Payload/X.app
};

struct bw_signed {
    std::shared_ptr<Source> source;
    std::unique_ptr<Signing> signing;
    std::unique_ptr<Ipa> ipa;
    std::map<std::string, std::string> entitlements;
    std::string profile;
    struct Bundle { std::string path, identifier, executable; };
    std::vector<Bundle> bundles;
    std::atomic<bool> cancel{false};
    double changes = 0, layout = 0, start = 0;   // ms
};

namespace {

void explain(zs_error* err, const std::string& reason, const std::string& file = "")
{
    if (!err) return;
    snprintf(err->reason, sizeof(err->reason), "%s", reason.c_str());
    snprintf(err->file, sizeof(err->file), "%s", file.c_str());
}

// Runs `f` with everything it can throw turned into an error code, and without its messages reaching a classic
// signing that runs at the same time.
template <class F>
int guarded(zs_error* err, F f)
{
    if (err) memset(err, 0, sizeof(*err));
    ZLog::Quiet quiet;
    try { return f(); }
    catch (const Unsupported& u) { explain(err, u.reason, u.file); return u.damaged ? BW_DAMAGED : BW_UNSUPPORTED; }
    catch (const std::bad_alloc&) { explain(err, "out of memory"); return BW_UNSUPPORTED; }
    catch (const std::exception& e) { explain(err, e.what()); return BW_UNSUPPORTED; }
}

std::string relative(const std::string& path, const std::string& app) { return path == app ? "/" : path.substr(app.size() + 1); }

// One path component after another, nothing clever.
bool plain(const std::string& p)
{
    if (p.empty()) return false;
    for (size_t s = 0; s <= p.size();) {
        const size_t slash = std::min(p.find('/', s), p.size());
        const std::string part = p.substr(s, slash - s);
        if (part.empty() || part == "." || part == "..") return false;
        s = slash + 1;
    }
    return true;
}

} // namespace

extern "C" int bw_identity_load(const char* p12, const char* password, const char* profile, bw_identity** out, zs_error* err)
{
    return guarded(err, [&] {
        static std::once_flag once;
        std::call_once(once, [] { OSSL_PROVIDER_load(nullptr, "default"); OSSL_PROVIDER_load(nullptr, "legacy"); });
        std::string word = password ? password : "";
        auto id = Identity::load(p12, profile, word);
        OPENSSL_cleanse(&word[0], word.size());
        if (!id) { explain(err, "Couldn't load the certificate and profile."); return (int)ZS_ERR_IDENTITY; }
        *out = new bw_identity{id};
        return (int)ZS_OK;
    });
}

extern "C" void bw_identity_free(bw_identity* identity) { delete identity; }

extern "C" int bw_open(const char* path, const bw_identity* identity, bw_source** out, zs_error* err)
{
    return guarded(err, [&] {
        std::shared_ptr<Identity> id = identity ? identity->identity : nullptr;
        *out = new bw_source{Source::open(path, [id](const Entry& e) { return likelyHeads(e, id.get()); })};
        return (int)ZS_OK;
    });
}

extern "C" void bw_close(bw_source* source) { delete source; }

extern "C" void bw_progress(const bw_source* source, uint64_t* done, uint64_t* total)
{
    *done = source->source->hashedBytes.load();
    *total = source->source->hashTotal;
}

extern "C" double bw_hash_seconds(const bw_source* source) { return (double)source->source->hashedAfter.load() / 1e6; }

extern "C" double bw_longest_file(const bw_source* source, uint64_t* size)
{
    const auto longest = source->source->longestFile();
    *size = longest.size;
    return (double)longest.microseconds / 1e6;
}

extern "C" uint64_t bw_read_again(const bw_source* source) { return source->source->readAgain.load(); }

extern "C" uint64_t bw_unpacked(const bw_source* source)
{
    uint64_t n = 0;
    for (auto& e : source->source->entries) n += e->type == Entry::FILE ? (e->size + 4095) / 4096 * 4096 : 4096;
    return n;
}

extern "C" int bw_wait(bw_source* source, zs_error* err)
{
    return guarded(err, [&] { source->source->waitAll(); return (int)ZS_OK; });
}

extern "C" char* bw_odd_names(const bw_source* source, size_t* length)
{
    std::string all;
    std::set<std::string> seen;
    // Folders too, whether or not the archive lists them: two of them can be one folder to iOS.
    for (auto& e : source->source->entries) {
        const size_t odd = (size_t)(std::find_if(e->path.begin(), e->path.end(), [](char c) { return c & 0x80; }) - e->path.begin());
        for (size_t end = e->path.size(); end != std::string::npos && end > odd; end = e->path.rfind('/', end - 1)) {
            const std::string p = e->path.substr(0, end);
            if (!seen.insert(p).second) break;
            all.append(p.c_str(), p.size() + 1);
        }
    }
    *length = all.size();
    char* c = (char*)malloc(all.size() + 1);
    if (c) memcpy(c, all.c_str(), all.size() + 1);
    return c;
}

extern "C" int bw_tree_make(bw_source* source, const char* folder, bw_tree** out, zs_error* err)
{
    return guarded(err, [&] {
        std::unique_ptr<bw_tree> t(new bw_tree);
        t->source = source->source;
        t->skeleton.reset(new Skeleton(*t->source, folder));
        *out = t.release();
        return (int)ZS_OK;
    });
}

extern "C" int bw_tree_fill(bw_tree* tree, const char* path, zs_error* err)
{
    return guarded(err, [&] { tree->skeleton->fill(path); return (int)ZS_OK; });
}

extern "C" int bw_tree_mentions(bw_tree* tree, const char* path, const char* const* names, int count, int* found, zs_error* err)
{
    return guarded(err, [&] {
        *found = tree->skeleton->mentions(path, std::vector<std::string>(names, names + count));
        return (int)ZS_OK;
    });
}

extern "C" void bw_tree_free(bw_tree* tree) { delete tree; }

extern "C" int bw_sign(bw_tree* tree, const bw_identity* identity, const bw_request* r, bw_signed** out, zs_error* err)
{
    return guarded(err, [&] {
        auto last = std::chrono::steady_clock::now();
        auto lap = [&last] {
            const auto now = std::chrono::steady_clock::now(), from = last;
            last = now;
            return std::chrono::duration<double, std::milli>(now - from).count();
        };
        std::unique_ptr<bw_signed> a(new bw_signed);
        a->source = tree->source;
        const std::string app = a->source->appPath();
        Request q;
        q.identity = identity->identity;
        q.keepOldSignatures = r->keep_slack != 0;
        q.edits = tree->skeleton->edits();
        for (int i = 0; i < r->gone_count; i++) {
            if (!plain(r->gone[i])) throw Unsupported("has an unusual path", r->gone[i]);
            // Something put back where a folder was deleted would bring back the parts of it the tree never had.
            const std::string path = app + "/" + r->gone[i], inside = path + "/";
            auto under = [&](const std::string& p) { return p == path || !p.compare(0, inside.size(), inside); };
            for (auto& f : q.edits.files) if (under(f.first)) throw Unsupported("was removed and added again", path);
            for (auto& f : q.edits.folders) if (under(f)) throw Unsupported("was removed and added again", path);
            if (!q.edits.removed.count(path)) throw Unsupported("was removed and added again", path);
        }
        for (int i = 0; i < r->remove_count; i++) {
            if (!plain(r->remove[i])) throw Unsupported("has an unusual path", r->remove[i]);
            // The classic path removes folders only.
            if (a->source->byPath.count(app + "/" + r->remove[i])) throw Unsupported("is to be removed but isn't a folder", app + "/" + r->remove[i]);
            q.edits.removed.insert(app + "/" + r->remove[i]);
        }
        // An edited file that is removed after all.
        auto removed = [&](const std::string& p) {
            for (size_t at = p.size(); at != std::string::npos && at; at = p.rfind('/', at - 1)) if (q.edits.removed.count(p.substr(0, at))) return true;
            return false;
        };
        for (auto it = q.edits.files.begin(); it != q.edits.files.end();) it = removed(it->first) ? q.edits.files.erase(it) : std::next(it);
        for (auto it = q.edits.folders.begin(); it != q.edits.folders.end();) it = removed(*it) ? q.edits.folders.erase(it) : std::next(it);
        for (int i = 0; i < r->entitlement_count; i++) q.entitlements[r->entitlement_bundles[i]] = r->entitlement_xml[i];
        a->entitlements = q.entitlements;
        a->profile = q.identity->asset.m_strProvData;
        q.identity->refreshAfter(r->reuse_seconds);
        a->changes = lap();
        a->signing.reset(new Signing(*a->source, std::move(q)));
        a->ipa.reset(new Ipa(*a->signing));
        a->layout = lap();
        for (auto& b : a->signing->bundles) {
            const Node& exe = a->signing->nodes[(size_t)a->signing->machs[(size_t)b->exe]->node];
            a->bundles.push_back({relative(b->path, app), b->identifier, relative(*exe.path, app)});
        }
        a->signing->start();
        a->start = lap();
        *out = a.release();
        return (int)ZS_OK;
    });
}

extern "C" void bw_signed_free(bw_signed* app) { delete app; }

extern "C" uint64_t bw_size(const bw_signed* app) { return app->ipa->size(); }

extern "C" void bw_plan_times(const bw_signed* app, double* changes, double* layout, double* start)
{
    *changes = app->changes;
    *layout = app->layout;
    *start = app->start;
}

extern "C" int bw_sealed(const bw_signed* app) { return (int)app->signing->bundles[0]->sealed; }

extern "C" uint64_t bw_last_part(const bw_signed* app) { return app->ipa->lastPart(); }

extern "C" int bw_read(bw_signed* app, uint64_t offset, void* to, size_t count, zs_error* err)
{
    return guarded(err, [&] { app->ipa->read(offset, (uint8_t*)to, count); return (int)ZS_OK; });
}

extern "C" int bw_finish(bw_signed* app, zs_error* err)
{
    return guarded(err, [&] { app->signing->wait(); return (int)ZS_OK; });
}

extern "C" int bw_write(bw_signed* app, const char* path, zs_error* err)
{
    return guarded(err, [&] {
        if (app->ipa->write(path)) return (int)ZS_OK;
        const int e = errno;
        explain(err, std::string("Couldn't write the signed app: ") + strerror(e));
        return e == ENOSPC || e == EDQUOT ? (int)ZS_ERR_NOSPACE : (int)ZS_ERR_ZIP;
    });
}

extern "C" int bw_check(bw_signed* app, int* machs, int* sealed, int* bundles, zs_error* err)
{
    return guarded(err, [&] {
        app->signing->wait();
        CheckRequest q;
        q.read = [app](uint64_t at, uint8_t* to, size_t n) { app->ipa->read(at, to, n, false); };
        q.size = app->ipa->size();
        q.entitlements = app->entitlements;
        q.profile = app->profile;
        q.cancel = &app->cancel;
        const CheckResult r = checkIpa(q);
        if (machs) *machs = (int)r.machs;
        if (sealed) *sealed = (int)r.sealed;
        if (bundles) *bundles = (int)r.bundles;
        if (r.ok) return (int)ZS_OK;
        explain(err, r.reason, r.file);
        return (int)BW_CHECK_FAILED;
    });
}

extern "C" void bw_cancel(bw_signed* app)
{
    app->cancel = true;
    app->signing->cancel();
}

extern "C" const char* bw_seal(const bw_signed* app, int bundle, size_t* length)
{
    const std::string& s = app->signing->bundles[(size_t)bundle]->seal;
    *length = s.size();
    return s.data();
}

extern "C" int bw_bundle_count(const bw_signed* app) { return (int)app->bundles.size(); }

extern "C" bw_bundle bw_bundle_at(const bw_signed* app, int i)
{
    const bw_signed::Bundle& b = app->bundles[(size_t)i];
    return {b.path.c_str(), b.identifier.c_str(), b.executable.c_str()};
}
