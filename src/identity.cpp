#include "identity.h"
#include "../ZSign/upstream/common/common.h"
#include "../ZSign/upstream/common/json.h"
#include "../ZSign/upstream/common/mach-o.h"
#include "../ZSign/upstream/signing.h"
#include <cstring>
#include <ctime>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

namespace burrow {

static std::string sha256(const std::string& s)
{
    std::string h(32, 0);
    SHA256((const uint8_t*)s.data(), s.size(), (uint8_t*)&h[0]);
    return h;
}

static std::string base64(const std::string& s)
{
    std::string o((s.size() + 2) / 3 * 4 + 1, 0);
    o.resize((size_t)EVP_EncodeBlock((uint8_t*)&o[0], (const uint8_t*)s.data(), (int)s.size()));
    return o;
}

std::shared_ptr<Identity> Identity::load(const std::string& p12, const std::string& profile, const std::string& password, const std::string& entitlementsFile)
{
    auto id = std::make_shared<Identity>();
    if (!id->asset.Init("", p12, profile, entitlementsFile, password, false, true, false)) return nullptr;
    EVP_PKEY* key = (EVP_PKEY*)id->asset.PrivateKey();
    id->key_ = std::shared_ptr<void>(key, [](void*) {});    // the asset owns it
    std::string sample = id->classic("size");
    if (sample.empty()) return nullptr;
    // An ECDSA signature is a few bytes shorter when its numbers happen to be small.
    id->cmsSize = sample.size() + (EVP_PKEY_base_id(key) == EVP_PKEY_RSA ? 0 : 16);
    id->refresh();
    return id;
}

std::string Identity::classic(const std::string& cd) const
{
    std::string slot;
    ZSignAsset* a = const_cast<ZSignAsset*>(&asset);        // GenerateCMS only reads it
    if (!ZSign::SlotBuildCMSSignature(a, cd, "", slot)) return "";
    return slot;
}

// The one place `needle` occurs, or npos.
static size_t only(const std::string& in, const std::string& needle)
{
    size_t at = in.find(needle);
    return at == std::string::npos || in.find(needle, at + 1) != std::string::npos ? std::string::npos : at;
}

// Reads a DER header at `at`; false when it runs past the end.
static bool der(const std::string& s, size_t at, uint8_t& tag, size_t& header, size_t& length)
{
    if (at + 2 > s.size()) return false;
    tag = (uint8_t)s[at];
    uint8_t l = (uint8_t)s[at + 1];
    header = 2;
    length = l;
    if (l & 0x80) {
        size_t n = l & 0x7f;
        if (!n || n > 4 || at + 2 + n > s.size()) return false;
        length = 0;
        for (size_t i = 0; i < n; i++) length = length << 8 | (uint8_t)s[at + 2 + i];
        header += n;
    }
    return length <= s.size() - at - header;
}

bool Identity::makeTemplate(Template& t) const
{
    EVP_PKEY* key = (EVP_PKEY*)key_.get();
    if (EVP_PKEY_base_id(key) != EVP_PKEY_RSA) return false;
    std::string cd(64, 0);
    if (RAND_bytes((uint8_t*)&cd[0], 64) != 1) return false;
    t.bytes = classic(cd);
    if (t.bytes.size() != cmsSize) return false;

    // The digest occurs twice: as messageDigest (OCTET STRING directly in a SET) and in CDHashes2 (after the SHA-256
    // object identifier).
    const std::string h = sha256(cd);
    const std::string digest = std::string("\x31\x22\x04\x20", 4) + h, second = std::string("\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x04\x20", 13) + h;
    const std::string plist = base64(h.substr(0, 20));
    t.digest = only(t.bytes, digest);
    t.hash2 = only(t.bytes, second);
    t.plistHash = only(t.bytes, plist);
    if (t.digest == std::string::npos || t.hash2 == std::string::npos || t.plistHash == std::string::npos) return false;
    t.digest += 4;
    t.hash2 += 13;

    // ContentInfo > [0] > SignedData > ... > SET OF SignerInfo, the last element of everything around it.
    size_t at = 8, header, length;
    uint8_t tag;
    auto enter = [&](uint8_t want) { if (!der(t.bytes, at, tag, header, length) || tag != want) return false; at += header; return true; };
    auto skip = [&](uint8_t want) { if (!der(t.bytes, at, tag, header, length) || tag != want) return false; at += header + length; return true; };
    if (!enter(0x30) || !skip(0x06) || !enter(0xa0) || !enter(0x30)) return false;   // SignedData
    if (!skip(0x02) || !skip(0x31) || !skip(0x30) || !skip(0xa0)) return false;      // version, digests, content type, certificates
    if (!enter(0x31) || !enter(0x30)) return false;                                  // the only SignerInfo
    if (!skip(0x02) || !skip(0x30) || !skip(0x30)) return false;                     // version, issuer and serial, digest algorithm
    t.signedAttrs = at;
    if (!skip(0xa0)) return false;
    t.signedAttrsLength = at - t.signedAttrs;
    if (!skip(0x30) || !enter(0x04) || at + length != t.bytes.size()) return false;  // algorithm, signature
    t.signature = at;
    t.signatureLength = length;
    auto inside = [&](size_t p, size_t n) { return p >= t.signedAttrs && p + n <= t.signedAttrs + t.signedAttrsLength; };
    if (!inside(t.digest, 32) || !inside(t.hash2, 32) || !inside(t.plistHash, 28)) return false;

    // Trust it only once it reproduces OpenSSL's own signature for this CodeDirectory (RSA PKCS#1 is deterministic).
    return patched(t, cd) == t.bytes;
}

std::string Identity::patched(const Template& t, const std::string& cd) const
{
    std::string out = t.bytes;
    const std::string h = sha256(cd);
    out.replace(t.digest, 32, h);
    out.replace(t.hash2, 32, h);
    out.replace(t.plistHash, 28, base64(h.substr(0, 20)));
    // Signed as a SET OF, stored with an implicit [0] tag.
    std::string attrs = out.substr(t.signedAttrs, t.signedAttrsLength);
    attrs[0] = 0x31;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    size_t n = t.signatureLength;
    bool ok = ctx && EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, (EVP_PKEY*)key_.get()) == 1 &&
        EVP_DigestSign(ctx, (uint8_t*)&out[t.signature], &n, (const uint8_t*)attrs.data(), attrs.size()) == 1 && n == t.signatureLength;
    EVP_MD_CTX_free(ctx);
    return ok ? out : "";
}

void Identity::refresh()
{
    auto t = std::make_shared<Template>();
    std::shared_ptr<const Template> made;
    if (makeTemplate(*t)) made = t;
    std::atomic_store(&template_, made);
    refreshes_++;
    made_ = (int64_t)time(nullptr);
}

void Identity::refreshAfter(double seconds)
{
    const int64_t age = (int64_t)time(nullptr) - made_.load();
    if (age < 0 || age >= seconds) refresh();
}

uint64_t Identity::next()
{
    static std::atomic<uint64_t> n{0};
    return ++n;
}

std::string Identity::stamp() const
{
    return std::to_string(number_) + "." + std::to_string(refreshes_.load());
}

std::string Identity::cms(const std::string& cd) const
{
    if (auto t = std::atomic_load(&template_)) {
        std::string s = patched(*t, cd);
        if (!s.empty()) return s;
    }
    return classic(cd);
}

} // namespace burrow
