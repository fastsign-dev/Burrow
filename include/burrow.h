// FastSign's C API over its own signer (../flash): signs an IPA without unpacking it. Hashing starts when the IPA is
// opened and needs no certificate, so by the time someone taps Install only the plan and the signatures are left, and
// the signed IPA can be served while they are being made.
// Anything unusual about an IPA is FL_UNSUPPORTED: the classic path (zsign_api.h) then handles it. Unlike that one,
// everything here may be used from several threads at once.

#ifndef FASTSIGN_FLASH_API_H
#define FASTSIGN_FLASH_API_H

#include "zsign_api.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    FL_UNSUPPORTED = 100,    // leave this one to the classic path; reason and file say why
    FL_CHECK_FAILED = 101,   // the signed IPA didn't pass fl_check
    FL_DAMAGED = 102,        // the IPA itself is broken: its contents don't match their checksums, or don't unpack
};

typedef struct fl_identity fl_identity;
typedef struct fl_source fl_source;
typedef struct fl_tree fl_tree;
typedef struct fl_signed fl_signed;

/// Loads the certificate and profile. Keep it: loading is the slow part of signing a small app.
int fl_identity_load(const char *p12_path, const char *password, const char *profile_path, fl_identity **out, zs_error *err);
void fl_identity_free(fl_identity *identity);

/// Opens an IPA and starts hashing it in the background. `identity` is optional and only makes the guesses about the
/// signed files better. The file must stay unchanged while it is open; it may be deleted.
int fl_open(const char *ipa_path, const fl_identity *identity, fl_source **out, zs_error *err);
/// Stops hashing. Trees and signed apps made from the source keep it alive.
void fl_close(fl_source *source);
/// Bytes hashed so far and in all.
void fl_progress(const fl_source *source, uint64_t *done, uint64_t *total);
/// Seconds from opening to the last file hashed so far.
double fl_hash_seconds(const fl_source *source);
/// The file that took longest from its first byte to its last hash, which hashing can't be quicker than: how long, and
/// how big it is.
double fl_longest_file(const fl_source *source, uint64_t *size);
/// Bytes of code that had to be read a second time, because they are signed behind a header nobody had expected.
uint64_t fl_read_again(const fl_source *source);
/// What the app takes on disk once it is unpacked, in 4 KB blocks.
uint64_t fl_unpacked(const fl_source *source);
/// Blocks until everything is hashed. FL_DAMAGED when the IPA is.
int fl_wait(fl_source *source, zs_error *err);
/// Every path with a byte outside ASCII, each ended by a NUL. Free with zs_free.
char *fl_odd_names(const fl_source *source, size_t *length);

/// Writes a small stand-in for the unpacked app into `folder` (which gets Payload/X.app): folders, symlinks,
/// Info.plists, name strings, and Mach-Os with a real header and a hole for their code. Edit it like the real thing.
int fl_tree_make(fl_source *source, const char *folder, fl_tree **out, zs_error *err);
/// Puts a Mach-O's old signature (its entitlements) into the stand-in. `path` is relative to `folder`. Waits until
/// the file is hashed. Anything that isn't one of its Mach-Os is ignored.
int fl_tree_fill(fl_tree *tree, const char *path, zs_error *err);
/// Whether the IPA's own file at `path` (relative to `folder`) has any of `names` in it: the stand-in has a hole where
/// most of a Mach-O is. Not found when the file isn't one of the IPA's.
int fl_tree_mentions(fl_tree *tree, const char *path, const char *const *names, int count, int *found, zs_error *err);
void fl_tree_free(fl_tree *tree);

typedef struct fl_request {
    const char *const *entitlement_bundles;   // bundle paths relative to the app ("/" = the app)
    const char *const *entitlement_xml;       // the entitlements plist of each
    int entitlement_count;
    const char *const *remove;                // files and folders to leave out, relative to the app
    int remove_count;
    const char *const *gone;                  // what was deleted from the tree while it was edited, relative to the app
    int gone_count;
    double reuse_seconds;                     // signatures up to this old are reused; 0 = sign everything afresh
    int keep_slack;                           // tests only: leave old signature bytes behind, as zsign does
} fl_request;

/// Plans the signed app from the tree as it is now and starts signing. Its size is known when this returns.
int fl_sign(fl_tree *tree, const fl_identity *identity, const fl_request *request, fl_signed **out, zs_error *err);
/// Stops whatever is still running and waits for it. Nothing may be reading or checking any more.
void fl_signed_free(fl_signed *app);
uint64_t fl_size(const fl_signed *app);
/// Where fl_sign's time went, in ms: reading the tree back, laying out the signed app, starting to sign.
void fl_plan_times(const fl_signed *app, double *changes, double *layout, double *start);
/// How many files the app's own seal lists. That is every file in it once, except its main executable and the few iOS
/// leaves out; the seals of what is nested list some of them again.
int fl_sealed(const fl_signed *app);
/// Where the parts that hold the seal and the main executable start; everything the app can't run without is behind it.
uint64_t fl_last_part(const fl_signed *app);
/// Fills the whole range, waiting for parts that aren't signed yet.
int fl_read(fl_signed *app, uint64_t offset, void *to, size_t count, zs_error *err);
/// Blocks until everything is signed.
int fl_finish(fl_signed *app, zs_error *err);
/// Writes the signed IPA to a file.
int fl_write(fl_signed *app, const char *path, zs_error *err);
/// Checks the finished IPA from its bytes, with code of its own: zip structure and checksums, every page hash, CMS
/// signature and seal, the planned entitlements and the profile. FL_CHECK_FAILED when anything is off.
int fl_check(fl_signed *app, int *machs, int *sealed, int *bundles, zs_error *err);
/// Stops signing and makes a running fl_check return early. Reads of what isn't finished fail.
void fl_cancel(fl_signed *app);
/// A bundle's CodeResources, once everything is signed.
const char *fl_seal(const fl_signed *app, int bundle, size_t *length);

/// What signing took each bundle to be, to compare with how iOS's own plist reader sees it.
typedef struct fl_bundle {
    const char *path;                         // relative to the app ("/" = the app)
    const char *identifier;
    const char *executable;                   // the file it resolved to, relative to the app
} fl_bundle;
int fl_bundle_count(const fl_signed *app);
fl_bundle fl_bundle_at(const fl_signed *app, int index);

#ifdef __cplusplus
}
#endif

#endif
