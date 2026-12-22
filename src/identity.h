// The certificate, key and profile, ready to sign many files quickly.
#pragma once
#include "../upstream/openssl.h"
#include <memory>
#include <string>
#include <vector>

namespace flash {

class Identity {
public:
    // Loads the p12 and profile exactly as the classic pipeline does. Null when they can't be used.
    static std::shared_ptr<Identity> load(const std::string& p12, const std::string& profile, const std::string& password,
                                          const std::string& entitlementsFile = "");

    ZSignAsset asset;
    size_t cmsSize = 0;            // of the CMS slot, its 8-byte header included; the most it can be for EC keys

    // A new signing time for the signatures that follow. Call before signing an app.
    void refresh();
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
    std::shared_ptr<void> key_;                        // EVP_PKEY
};

} // namespace flash
