// Works out the signed IPA without writing it anywhere. Sizes come first, so it can already be served while the hashes
// and signatures are still being filled in.
#pragma once
#include "identity.h"
#include "source.h"
#include <set>

namespace burrow {

// What to change before signing. Paths are the full ones, Payload/X.app/...
struct Edits {
    std::set<std::string> removed;                               // files or whole folders
    std::map<std::string, std::string> files;                    // new or replaced files
    std::set<std::string> written;                               // the ones in `files` that ignore the old file's mode
    std::set<std::string> folders;                               // new folders
    std::map<std::string, std::vector<std::string>> heads;       // Mach-O headers, one per slice. Same length as before
    std::map<std::string, std::string> fatHeads;
};

struct Request {
    std::shared_ptr<Identity> identity;
    std::map<std::string, std::string> entitlements;             // by path inside the app, "/" is the app
    Edits edits;
    bool keepOldSignatures = false;                              // zsign leaves the end of the old signature in the file.
                                                                 // Only for comparing the two
};

// A finished file is a list of these.
struct Piece {
    enum Kind { BYTES, SOURCE, ZERO, BLOB } kind;
    uint64_t length;
    std::string bytes;                                           // BYTES; BLOB once it is signed
    uint64_t offset = 0;                                         // SOURCE: where in the original
    const uint32_t* crc = nullptr;                               // SOURCE: if hashing already worked it out
};

struct Node {
    const std::string* path = nullptr;
    Entry::Type type = Entry::FILE;
    uint32_t mode = 0;                                           // with the file type bits
    Entry* entry = nullptr;
    const std::string* link = nullptr;
    int mach = -1, seal = -1;                                    // into Signing::machs, or the bundle this is the seal of
};

struct MachOutput {
    int node = 0, bundle = -1;                                   // bundle it is the executable of
    std::vector<std::string> heads;                              // as edited, cut at the end of the code
    std::vector<MachHead> infos;
    std::string fatHead, identifier, infoSHA256, entitlements;
    struct Slice { uint64_t length = 0, room = 0; size_t blobSize = 0; int headPiece = -1, blobPiece = -1; };
    std::vector<Slice> slices;
    std::vector<Piece> pieces;
    std::string start;                                           // everything before the code, in `simple` files,
    size_t startPieces = 0;                                      // and how many pieces that is, code included
    uint64_t size = 0;
    bool digested = false;                                       // a bundle lists it, so it needs hashing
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
    size_t sealed = 0;                                           // files in the list iOS reads
    struct Hole { int node; bool sha256; size_t at; };
    std::vector<Hole> holes;
    // Results
    uint32_t crc = 0;
    uint8_t sha1[20], sha256[32];
};

class Signing {
public:
    // Does all the planning, or throws. Keep `source` around for as long as this.
    Signing(Source& source, Request request);
    ~Signing();                                                  // stops, and waits for what's running

    void start();                                                // in the background
    void cancel() { fail(Unsupported("cancelled")); }
    void wait();                                                 // until it's all signed, or throws
    bool finished() const { return left_.load() == 0; }

    std::string app;                                             // Payload/X.app
    std::vector<Node> nodes;                                     // sorted by path
    std::vector<std::unique_ptr<MachOutput>> machs;
    std::vector<std::unique_ptr<Bundle>> bundles;                // [0] is the app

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
    int bundleOf(const std::string& path) const;                 // the nearest one around it
    std::string text(const std::string& path);                   // contents of a file, by path; "" when absent
    size_t blobSize(const std::string& identifier, bool executable, const std::string& entitlements, bool sealed, uint64_t codeLength) const;
    std::string signature(MachOutput& m, size_t slice, const std::string* resources);
    void finishMach(int i);
    void machDone(int i);
    std::string signingKey(const MachOutput& m, const std::string& resources) const;
    void sealBundle(int b);
    void step(int b);                                            // one less thing to wait for
    void run(std::function<void()> f);
    void fail(const Unsupported& u);

    Source& source_;
    Request req_;
    const std::string signer_;
    std::set<std::string> owned_;                                // paths that aren't in the IPA
    std::map<std::string, int> byBundlePath_;
    std::mutex lock_;
    std::condition_variable changed_;
    std::vector<char> doneMach_, doneBundle_;
    std::atomic<int> left_{0}, tasks_{0};
    std::atomic<bool> cancel_{false}, started_{false};
    std::unique_ptr<Unsupported> error_;
};

// Guesses what a Mach-O's header will be once it's signed, so hashing can get going.
std::vector<std::string> likelyHeads(const Entry& e, const Identity* identity);

} // namespace burrow
