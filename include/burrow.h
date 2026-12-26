// Burrow signs an IPA without unpacking it.
//
//   bw_identity_load    certificate and profile
//   bw_open             the IPA. It starts hashing right away, so open it as early as you can
//   bw_tree_make        a small fake of the unpacked app, for you to edit
//   bw_sign             the signed app. You can read it at once
//   bw_write, bw_read   to a file, or from anywhere in it
//
// tools/burrow_sign.cpp does all of this. Everything can be called from any thread.
//
// https://github.com/fastsign-dev/Burrow, AGPL-3.0

#ifndef BURROW_H
#define BURROW_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    BW_OK = 0,
    BW_BAD_IDENTITY = 1,     // the certificate or profile can't be used
    BW_NO_SPACE = 2,         // the disk is full
    BW_WRITE_FAILED = 3,
    BW_UNSUPPORTED = 100,    // it doesn't do this one, reason and file say why
    BW_CHECK_FAILED = 101,   // bw_check found something
    BW_DAMAGED = 102,        // the IPA is broken
};

/// `file` is the one it's about, or empty.
typedef struct bw_error {
    char reason[512];
    char file[1024];
} bw_error;

typedef struct bw_identity bw_identity;
typedef struct bw_source bw_source;
typedef struct bw_tree bw_tree;
typedef struct bw_signed bw_signed;

/// Keep this around. For a small app, loading it takes longer than signing.
int bw_identity_load(const char *p12_path, const char *password, const char *profile_path, bw_identity **out, bw_error *err);
void bw_identity_free(bw_identity *identity);

/// Opens an IPA and starts hashing it in the background. `identity` can be NULL, but it makes for better guesses. Don't
/// change the file while it's open. Deleting it is fine.
int bw_open(const char *ipa_path, const bw_identity *identity, bw_source **out, bw_error *err);
/// Trees and signed apps made from it still work after this.
void bw_close(bw_source *source);
/// Bytes hashed so far, and how many there are.
void bw_progress(const bw_source *source, uint64_t *done, uint64_t *total);
/// Seconds from opening it to the latest hash.
double bw_hash_seconds(const bw_source *source);
/// Seconds the slowest file took, and its size.
double bw_longest_file(const bw_source *source, uint64_t *size);
/// Bytes it had to hash twice because it guessed a header wrong.
uint64_t bw_read_again(const bw_source *source);
/// Bytes the app takes up when it's installed.
uint64_t bw_unpacked(const bw_source *source);
/// Waits until it's all hashed.
int bw_wait(bw_source *source, bw_error *err);
/// Every path that isn't plain ASCII, with a NUL after each. For bw_free.
char *bw_odd_names(const bw_source *source, size_t *length);
void bw_free(void *p);

/// Makes a small fake of the unpacked app in `folder`: folders, links, Info.plists, names, and Mach-Os with a real header
/// and no code. Edit it like the real thing.
int bw_tree_make(bw_source *source, const char *folder, bw_tree **out, bw_error *err);
/// Adds a Mach-O's old signature, in case you want its entitlements. Waits for it to be hashed.
int bw_tree_fill(bw_tree *tree, const char *path, bw_error *err);
/// Whether the real file has any of `names` in it. You can't search the fake one, most of it is missing.
int bw_tree_mentions(bw_tree *tree, const char *path, const char *const *names, int count, int *found, bw_error *err);
void bw_tree_free(bw_tree *tree);

typedef struct bw_request {
    const char *const *entitlement_bundles;   // bundle paths inside the app, "/" is the app itself
    const char *const *entitlement_xml;       // a plist for each
    int entitlement_count;
    const char *const *remove;                // folders to leave out, like "PlugIns"
    int remove_count;
    const char *const *gone;                  // what you deleted from the tree
    int gone_count;
    double reuse_seconds;                     // reuse signatures up to this old, 0 for none
    int keep_slack;                           // for tests: leave bits of old signatures behind, like zsign
} bw_request;

/// Starts signing. You know the size once this returns.
int bw_sign(bw_tree *tree, const bw_identity *identity, const bw_request *request, bw_signed **out, bw_error *err);
/// Finish all reads and checks first.
void bw_signed_free(bw_signed *app);
uint64_t bw_size(const bw_signed *app);
/// What bw_sign spent its time on, in ms.
void bw_plan_times(const bw_signed *app, double *changes, double *layout, double *start);
/// Files in the app's own seal, so more or less all of them.
int bw_sealed(const bw_signed *app);
/// Where the seal and the main executable start. If you serve the app while checking it, hold back everything from here.
uint64_t bw_last_part(const bw_signed *app);
/// Waits for anything that isn't signed yet.
int bw_read(bw_signed *app, uint64_t offset, void *to, size_t count, bw_error *err);
/// Waits until it's all signed.
int bw_finish(bw_signed *app, bw_error *err);
int bw_write(bw_signed *app, const char *path, bw_error *err);
/// Goes over the finished IPA from scratch: the zip, every hash, every signature, every seal, the entitlements and the
/// profile. Counts what it checked.
int bw_check(bw_signed *app, int *machs, int *sealed, int *bundles, bw_error *err);
/// Stops signing and checking.
void bw_cancel(bw_signed *app);
/// A bundle's CodeResources, once it's all signed.
const char *bw_seal(const bw_signed *app, int bundle, size_t *length);

/// What it signed each bundle as. On Apple's systems you can compare it with what their plist reader says.
typedef struct bw_bundle {
    const char *path;                         // "/" is the app
    const char *identifier;
    const char *executable;                   // inside the app
} bw_bundle;
int bw_bundle_count(const bw_signed *app);
bw_bundle bw_bundle_at(const bw_signed *app, int index);

#ifdef __cplusplus
}
#endif

#endif
