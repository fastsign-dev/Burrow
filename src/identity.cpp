#include "identity.h"
#include "apple_certs.h"
#include "blobs.h"
#include "bytes.h"
#include "plist.h"
#include <cstring>
#include <ctime>
#include <fstream>
#include <iterator>
#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/rand.h>

namespace burrow {

namespace {

struct Free {
    void operator()(BIO* p) const { BIO_free(p); }
    void operator()(CMS_ContentInfo* p) const { CMS_ContentInfo_free(p); }
    void operator()(PKCS12* p) const { PKCS12_free(p); }
    void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
    void operator()(X509* p) const { X509_free(p); }
    void operator()(STACK_OF(X509)* p) const { sk_X509_pop_free(p, X509_free); }
};
template <class T> using Held = std::unique_ptr<T, Free>;

std::string readFile(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

Held<BIO> memory(const char* p, size_t n) { return Held<BIO>(BIO_new_mem_buf(p, (int)n)); }

// A profile is a plist inside a signed message.
bool openProfile(const std::string& file, Plist& out)
{
    auto in = memory(file.data(), file.size());
    Held<CMS_ContentInfo> cms(in ? d2i_CMS_bio(in.get(), nullptr) : nullptr);
    ASN1_OCTET_STRING** content = cms ? CMS_get0_content(cms.get()) : nullptr;
    if (!content || !*content) return false;
    return Plist::parse(std::string((const char*)ASN1_STRING_get0_data(*content), (size_t)ASN1_STRING_length(*content)), out);
}

std::string commonNameOf(X509* certificate)
{
    const X509_NAME* name = X509_get_subject_name(certificate);
    const int at = X509_NAME_get_index_by_NID(name, NID_commonName, -1);
    const ASN1_STRING* s = at < 0 ? nullptr : X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, at));
    return s ? std::string((const char*)ASN1_STRING_get0_data(s), (size_t)ASN1_STRING_length(s)) : "";
}

bool issued(X509* by, X509* certificate) { return X509_check_issued(by, certificate) == X509_V_OK; }

bool push(STACK_OF(X509)* to, Held<X509> certificate)
{
    if (!certificate || !sk_X509_push(to, certificate.get())) return false;
    certificate.release();
    return true;
}

Held<X509> fromPEM(const char* pem)
{
    auto in = memory(pem, strlen(pem));
    return Held<X509>(in ? PEM_read_bio_X509(in.get(), nullptr, nullptr, nullptr) : nullptr);
}

// Everything from the certificate's issuer up to Apple's root. Uses what's in the .p12 (`own`) if the issuer is there. It
// might be newer than the ones we know.
Held<STACK_OF(X509)> chainFor(X509* certificate, STACK_OF(X509)* own)
{
    Held<STACK_OF(X509)> chain;
    for (int i = 0; i < sk_X509_num(own) && !chain; i++)
        if (issued(sk_X509_value(own, i), certificate)) chain.reset(X509_chain_up_ref(own));
    if (!chain) {
        chain.reset(sk_X509_new_null());
        for (const char* pem : appleIntermediates()) {
            auto apple = fromPEM(pem);
            if (apple && issued(apple.get(), certificate)) {
                if (!chain || !push(chain.get(), std::move(apple))) return nullptr;
                break;
            }
        }
    }
    if (!sk_X509_num(chain.get())) return nullptr;
    for (const char* pem : appleRoots()) {
        auto root = fromPEM(pem);
        if (!root) return nullptr;
        bool wanted = false, there = false;
        for (int i = 0; i < sk_X509_num(chain.get()); i++) {
            X509* c = sk_X509_value(chain.get(), i);
            if (!X509_cmp(root.get(), c)) there = true;
            else if (issued(root.get(), c)) wanted = true;
        }
        if (wanted && !there && !push(chain.get(), std::move(root))) return nullptr;
    }
    return chain;
}

// Two attributes only Apple uses. Both have the code directory's hash: one cut to 20 bytes and in a plist, one whole.
const char kHashesPlist[] = "1.2.840.113635.100.9.1", kHashes[] = "1.2.840.113635.100.9.2";

std::string hashesPlist(const std::string& hash)
{
    Plist data, list, all;
    data.kind = Plist::DATA;
    data.bytes = hash.substr(0, 20);
    list.kind = Plist::ARRAY;
    list.values = {data};
    all.kind = Plist::DICT;
    all.keys = {"cdhashes"};
    all.values = {list};
    return all.xml();
}

const std::string kSHA256 = std::string("\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x04\x20", 13);    // its OID, then a 32-byte string

} // namespace

std::shared_ptr<Identity> Identity::load(const std::string& p12, const std::string& profile, const std::string& password)
{
    // Old .p12 files use ciphers that OpenSSL doesn't load by itself any more. Loading one means asking for the rest too.
    static OSSL_PROVIDER *const usual = OSSL_PROVIDER_load(nullptr, "default"), *const legacy = OSSL_PROVIDER_load(nullptr, "legacy");
    (void)usual, (void)legacy;

    auto id = std::make_shared<Identity>();
    id->profile = readFile(profile);
    Plist plist;
    if (!openProfile(id->profile, plist)) return nullptr;
    const Plist& teams = plist["TeamIdentifier"];
    if (teams.kind == Plist::ARRAY && !teams.values.empty()) id->team = teams.values[0].string();
    if (id->team.empty()) return nullptr;
    if (plist["Entitlements"].kind == Plist::DICT) id->entitlements = plist["Entitlements"].xml();

    Held<BIO> in(BIO_new_file(p12.c_str(), "rb"));
    Held<PKCS12> box(in ? d2i_PKCS12_bio(in.get(), nullptr) : nullptr);
    if (!box) return nullptr;
    EVP_PKEY* key = nullptr;
    X509* certificate = nullptr;
    STACK_OF(X509)* others = nullptr;
    const bool open = PKCS12_parse(box.get(), password.c_str(), &key, &certificate, &others) == 1;
    id->key_ = std::shared_ptr<EVP_PKEY>(key, Free());
    id->certificate_ = std::shared_ptr<X509>(certificate, Free());
    Held<STACK_OF(X509)> rest(others);
    if (!open || !key) return nullptr;

    // Some .p12 files only have the key. The profile has the certificate too.
    if (!certificate || !X509_check_private_key(certificate, key)) {
        id->certificate_.reset();
        for (auto& der : plist["DeveloperCertificates"].values) {
            const uint8_t* p = (const uint8_t*)der.bytes.data();
            Held<X509> c(d2i_X509(nullptr, &p, (long)der.bytes.size()));
            if (c && X509_check_private_key(c.get(), key)) { id->certificate_ = std::move(c); break; }
        }
        if (!id->certificate_) return nullptr;
    }
    id->commonName = commonNameOf(id->certificate_.get());
    if (id->commonName.empty()) return nullptr;
    id->chain_ = chainFor(id->certificate_.get(), rest.get());
    if (!id->chain_) return nullptr;

    const std::string sample = id->fromScratch("size");
    if (sample.empty()) return nullptr;
    // ECDSA signatures vary by a few bytes.
    id->cmsSize = sample.size() + (EVP_PKEY_base_id(key) == EVP_PKEY_RSA ? 0 : 16);
    id->refresh();
    return id;
}

// Lets OpenSSL do it. "" if it can't.
std::string Identity::fromScratch(const std::string& cd) const
{
    const std::string hash = sha256(cd), plist = hashesPlist(hash), sequence = "\x30\x2d" + kSHA256 + hash;
    const unsigned flags = CMS_PARTIAL | CMS_DETACHED | CMS_NOSMIMECAP | CMS_BINARY;
    auto in = memory(cd.data(), cd.size());
    Held<BIO> out(BIO_new(BIO_s_mem()));
    Held<CMS_ContentInfo> cms(CMS_sign(nullptr, nullptr, chain_.get(), nullptr, flags));
    if (!in || !out || !cms) return "";
    CMS_SignerInfo* signer = CMS_add1_signer(cms.get(), certificate_.get(), key_.get(), EVP_sha256(), flags);
    if (!signer
        || !CMS_signed_add1_attr_by_txt(signer, kHashesPlist, V_ASN1_OCTET_STRING, plist.data(), (int)plist.size())
        || !CMS_signed_add1_attr_by_txt(signer, kHashes, V_ASN1_SEQUENCE, sequence.data(), (int)sequence.size())
        || !CMS_final(cms.get(), in.get(), nullptr, flags) || !i2d_CMS_bio(out.get(), cms.get())) return "";
    char* p;
    const long n = BIO_get_mem_data(out.get(), &p);
    return blob(kCMSMagic, std::string(p, (size_t)n));
}

// npos if it's there twice, too.
static size_t only(const std::string& in, const std::string& needle)
{
    size_t at = in.find(needle);
    return at == std::string::npos || in.find(needle, at + 1) != std::string::npos ? std::string::npos : at;
}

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
    if (EVP_PKEY_base_id(key_.get()) != EVP_PKEY_RSA) return false;
    std::string cd(64, 0);
    if (RAND_bytes((uint8_t*)&cd[0], 64) != 1) return false;
    t.bytes = fromScratch(cd);
    if (t.bytes.size() != cmsSize) return false;

    // The hash is in there twice, once as messageDigest and once in Apple's attribute.
    const std::string h = sha256(cd);
    const std::string digest = std::string("\x31\x22\x04\x20", 4) + h, second = kSHA256 + h;
    const std::string plist = base64(h.substr(0, 20));
    t.digest = only(t.bytes, digest);
    t.hash2 = only(t.bytes, second);
    t.plistHash = only(t.bytes, plist);
    if (t.digest == std::string::npos || t.hash2 == std::string::npos || t.plistHash == std::string::npos) return false;
    t.digest += 4;
    t.hash2 += 13;

    // Walk down to the SignerInfo, which is the last thing in there.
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

    // RSA always gives the same signature, so ours has to match OpenSSL's exactly. If not, don't use it.
    return patched(t, cd) == t.bytes;
}

std::string Identity::patched(const Template& t, const std::string& cd) const
{
    std::string out = t.bytes;
    const std::string h = sha256(cd);
    out.replace(t.digest, 32, h);
    out.replace(t.hash2, 32, h);
    out.replace(t.plistHash, 28, base64(h.substr(0, 20)));
    // It's stored with another tag than the one that's signed.
    std::string attrs = out.substr(t.signedAttrs, t.signedAttrsLength);
    attrs[0] = 0x31;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    size_t n = t.signatureLength;
    bool ok = ctx && EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, key_.get()) == 1 &&
        EVP_DigestSign(ctx, (uint8_t*)&out[t.signature], &n, (const uint8_t*)attrs.data(), attrs.size()) == 1 && n == t.signatureLength;
    EVP_MD_CTX_free(ctx);
    return ok ? out : "";
}

void Identity::refresh()
{
    auto t = std::make_shared<Template>();
    std::shared_ptr<const Template> good;
    if (makeTemplate(*t)) good = t;
    std::atomic_store(&template_, good);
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
    return fromScratch(cd);
}

} // namespace burrow
