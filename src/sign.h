// Turns an opened IPA into its signed version without writing it anywhere: decides every size first, so the IPA can
// be served at once, then fills in hashes and signatures as they become known.
#pragma once
#include "identity.h"
#include "source.h"
#include <set>

namespace burrow {

// What happens to the app before it is signed. Paths are full archive paths (Payload/X.app/...).
struct Edits {
    std::set<std::string> removed;                               // files, or folders with everything in them
    std::map<std::string, std::string> files;                    // new or replaced files
    std::set<std::string> written;                               // those of `files` that don't take over an old one's mode
    std::set<std::string> folders;                               // new folders
    std::map<std::string, std::vector<std::string>> heads;       // Mach-O headers: one per slice, same lengths as before
    std::map<std::string, std::string> fatHeads;
};

struct Request {
    std::shared_ptr<Identity> identity;
    std::map<std::string, std::string> entitlements;             // by path inside the app, "/" is the app
    Edits edits;
    bool keepOldSignatures = false;                              // for comparing with the classic signer, which leaves
                                                                 // the old signature's bytes behind the new one
};

// Part of a finished file.
struct Piece {
    enum Kind { BYTES, SOURCE, ZERO, BLOB } kind;
    uint64_t length;
    std::string bytes;                                           // BYTES; BLOB once it is signed
    uint64_t offset = 0;                                         // SOURCE: where in the original
    const uint32_t* crc = nullptr;                               // SOURCE: its checksum, when hashing the original gives it
};

struct Node {
    const std::string* path = nullptr;
    Entry::Type type = Entry::FILE;
    uint32_t mode = 0;                                           // with the file type bits
    Entry* entry = nullptr;
    const std::string* link = nullptr;
    int mach = -1, seal = -1;                                    // index in Signing::machs, or of the bundle whose CodeResources this is
};

struct MachOutput {
    int node = 0, bundle = -1;                                   // bundle it is the executable of
    std::vector<std::string> heads;                              // as edited, cut at the end of the code
    std::vector<MachHead> infos;
    std::string fatHead, identifier, infoSHA256, entitlements;
    struct Slice { uint64_t length = 0, room = 0; size_t blobSize = 0; int headPiece = -1, blobPiece = -1; };
    std::vector<Slice> slices;
    std::vector<Piece> pieces;
    std::string start;                                           // `simple` files: everything in front of the code,
    size_t startPieces = 0;                                      // and how many pieces that and the code are
    uint64_t size = 0;
    bool digested = false;                                       // sealed by a bundle, so its hashes are needed
    // Results
    uint32_t crc = 0;
    uint8_t sha1[20], sha256[32];
};

struct Bundle {
    std::string path, identifier;                                // full archive path
    std::string infoSHA256;
    int parent = -1, exe = -1, sealNode = -1;
    std::atomic<int> pending{0};
    std::string seal;                                            // CodeResources
    size_t sealed = 0;                                           // how many files it lists, in the list iOS reads
    struct Hole { int node; bool sha256; size_t at; };
    std::vector<Hole> holes;
    // Results
    uint32_t crc = 0;
    uint8_t sha1[20], sha256[32];
};

class Signing {
public:
    // Plans everything. Throws Unsupported. `source` must outlive this object.
    Signing(Source& source, Request request);
    ~Signing();                                                  // stops and waits for its own work

    void start();                                                // hashes and signs in the background
    void cancel() { fail(Unsupported("cancelled")); }
    void wait();                                                 // until all is done; throws Unsupported
    bool finished() const { return left_.load() == 0; }

    std::string app;                                             // Payload/X.app
    std::vector<Node> nodes;                                     // sorted by path
    std::vector<std::unique_ptr<MachOutput>> machs;
    std::vector<std::unique_ptr<Bundle>> bundles;                // [0] is the app

    // Blocks until the node's contents are known.
    void waitFor(const Node& n);
    void readMach(MachOutput& m, uint64_t offset, uint8_t* to, size_t n, bool ahead = true);

private:
    void merge(std::vector<Node> more);
    void collect();
    void findBundles();
    void findMachs();
    void planMach(MachOutput& m);
    void planSeal(int b);
    int find(const std::string& path) const;                     // node index or -1
    int resolve(const std::string& base, const std::string& rel, bool within, std::string* why) const;
    int bundleOf(const std::string& path) const;                 // nearest enclosing bundle
    std::string text(const std::string& path);                   // contents of a file, by path; "" when absent
    size_t blobSize(const std::string& identifier, bool executable, const std::string& entitlements, bool sealed, uint64_t codeLength) const;
    std::string blob(MachOutput& m, size_t slice, const std::string* resources);
    void finishMach(int i);
    void machDone(int i);
    std::string signingKey(const MachOutput& m, const std::string& resources) const;
    void sealBundle(int b);
    void step(int b);                                            // one thing a bundle waited for is done
    void run(std::function<void()> f);
    void fail(const Unsupported& u);

    Source& source_;
    Request req_;
    const std::string signer_;
    std::set<std::string> owned_;                                // paths of folders and files that aren't in the source
    std::map<std::string, int> byBundlePath_;
    std::mutex lock_;
    std::condition_variable changed_;
    std::vector<char> doneMach_, doneBundle_;
    std::atomic<int> left_{0}, tasks_{0};
    std::atomic<bool> cancel_{false}, started_{false};
    std::unique_ptr<Unsupported> error_;
};

// The final headers a thin Mach-O can end up with, for hashing ahead of the plan.
std::vector<std::string> likelyHeads(const Entry& e, const Identity* identity);

} // namespace burrow
