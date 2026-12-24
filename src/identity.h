// The certificate, key and profile, ready to sign many files quickly.
#pragma once
#include "../ZSign/upstream/openssl.h"
#include <atomic>
#include <memory>
#include <string>
#include <vector>

namespace burrow {

class Identity {
public:
    // Loads the p12 and profile exactly as the classic pipeline does. Null when they can't be used.
    static std::shared_ptr<Identity> load(const std::string& p12, const std::string& profile, const std::string& password,
                                          const std::string& entitlementsFile = "");

    ZSignAsset asset;
    size_t cmsSize = 0;            // of the CMS slot, its 8-byte header included; the most it can be for EC keys

    // A new signing time for the signatures that follow. Call before signing an app.
    void refresh();
    // The same, only when the current signing time is older than this. Signatures made with one signing time can be
    // reused when an app is signed again.
    void refreshAfter(double seconds);
    // Changes whenever the same CodeDirectory would be signed differently.
    std::string stamp() const;
    // The CMS slot for one CodeDirectory. Thread safe.
    std::string cms(const std::string& codeDirectory) const;

private:
    // One CMS made by OpenSSL whose digests are patched for every further file: what differs between two files is
    // three hashes and the RSA signature over them, all of fixed size.
    struct Template {
        std::string bytes;                             // with the slot header
        size_t digest = 0, plistHash = 0, hash2 = 0;   // where the values go
        size_t signedAttrs = 0, signedAttrsLength = 0, signature = 0, signatureLength = 0;
    };
    bool makeTemplate(Template& t) const;
    std::string patched(const Template& t, const std::string& codeDirectory) const;
    std::string classic(const std::string& codeDirectory) const;
    std::shared_ptr<const Template> template_;         // null: every CMS is made by OpenSSL
    std::atomic<int64_t> made_{0};
    std::atomic<uint64_t> refreshes_{0};
    const uint64_t number_ = next();                   // no two identities of a process share one
    static uint64_t next();
    std::shared_ptr<void> key_;                        // EVP_PKEY
};

} // namespace burrow
