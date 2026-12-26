// The certificate and profile, and signing with them quickly.
#pragma once
#include <atomic>
#include <memory>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <string>
#include <vector>

namespace burrow {

class Identity {
public:
    // Null if something can't be read, the two don't match, or it isn't a developer certificate.
    static std::shared_ptr<Identity> load(const std::string& p12, const std::string& profile, const std::string& password);

    std::string commonName, team;
    std::string profile;           // the file as it is
    std::string entitlements;      // everything the profile allows
    size_t cmsSize = 0;            // size of a signature, header and all. For EC keys, the most it can be

    // Moves the signing time to now. Call it before signing an app.
    void refresh();
    // The same, but only if it's older than this. Signatures with the same time can be reused.
    void refreshAfter(double seconds);
    // If this is the same, so is the signature.
    std::string stamp() const;
    // Signs a code directory. From any thread.
    std::string cms(const std::string& codeDirectory) const;

private:
    // OpenSSL is slow at making signatures. But two of them only differ in three hashes and the RSA signature, and those
    // never change size. So let OpenSSL make one and patch it for every other file.
    struct Template {
        std::string bytes;                             // with the slot header
        size_t digest = 0, plistHash = 0, hash2 = 0;   // where the values go
        size_t signedAttrs = 0, signedAttrsLength = 0, signature = 0, signatureLength = 0;
    };
    bool makeTemplate(Template& t) const;
    std::string patched(const Template& t, const std::string& codeDirectory) const;
    std::string fromScratch(const std::string& codeDirectory) const;
    std::shared_ptr<const Template> template_;         // null if that doesn't work, then it's OpenSSL every time
    std::atomic<int64_t> made_{0};
    std::atomic<uint64_t> refreshes_{0};
    const uint64_t number_ = next();                   // unique in this process
    static uint64_t next();
    std::shared_ptr<EVP_PKEY> key_;
    std::shared_ptr<X509> certificate_;
    std::shared_ptr<STACK_OF(X509)> chain_;            // from its issuer up to Apple's root
};

} // namespace burrow
