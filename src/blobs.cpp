#include "blobs.h"
#include "bytes.h"
#include "plist.h"
#include <algorithm>
#include <stdexcept>

namespace burrow {

namespace {

// DER

std::string der(uint8_t tag, const std::string& body)
{
    std::string out(1, (char)tag);
    const uint64_t n = body.size();
    if (n < 0x80) out += (char)n;
    else {
        int bytes = 1;
        while (bytes < 8 && n >> (8 * bytes)) bytes++;
        out += (char)(0x80 | bytes);
        while (bytes--) out += (char)(n >> (8 * bytes));
    }
    return out + body;
}

std::string derInteger(int64_t v)
{
    std::string bytes;
    for (int64_t rest = v;; rest >>= 8) {
        bytes.insert(bytes.begin(), (char)rest);
        if (rest >= -128 && rest < 128) break;
    }
    return der(0x02, bytes);
}

// Apple's own idea of DER: a dictionary is a set of key and value pairs, sorted by key.
std::string derValue(const Plist& p)
{
    std::string body;
    switch (p.kind) {
    case Plist::BOOL: return der(0x01, std::string(1, p.number ? '\xff' : '\0'));
    case Plist::INT: return derInteger(p.number);
    case Plist::STRING: return der(0x0c, p.bytes);
    case Plist::DATA: return der(0x04, p.bytes);
    case Plist::ARRAY:
        for (auto& v : p.values) body += derValue(v);
        return der(0x30, body);
    case Plist::DICT: {
        std::vector<std::string> keys = p.keys;
        std::sort(keys.begin(), keys.end());
        keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
        for (auto& k : keys) body += der(0x30, der(0x0c, k) + derValue(p[k]));
        return der(0xb0, body);
    }
    case Plist::NONE:
    case Plist::OTHER: break;
    }
    throw std::invalid_argument("entitlements with a value DER has no form for");
}

bool hasForm(const Plist& p)
{
    return p.kind != Plist::NONE && p.kind != Plist::OTHER && std::all_of(p.values.begin(), p.values.end(), hasForm);
}

// Requirements

// The requirement language, compiled.
enum : uint32_t { kExpression = 1, kIdentifier = 2, kAnd = 6, kCertField = 11, kCertExtension = 14, kAppleAnchor = 15, kExists = 0, kEquals = 1, kDesignated = 3 };

void addPadded(std::string& s, const std::string& bytes)
{
    addBE32(s, (uint32_t)bytes.size());
    s += bytes;
    s.append((4 - bytes.size() % 4) % 4, '\0');
}

} // namespace

std::string blob(uint32_t magic, const std::string& body)
{
    std::string s;
    s.reserve(8 + body.size());
    addBE32(s, magic);
    addBE32(s, (uint32_t)(8 + body.size()));
    return s + body;
}

std::string entitlementsBlob(const std::string& xml) { return xml.empty() ? "" : blob(0xfade7171, xml); }

std::string derEntitlementsBlob(const std::string& xml)
{
    if (xml.empty()) return "";
    Plist p;
    if (!Plist::parse(xml, p)) throw std::invalid_argument("entitlements that aren't a plist");
    return blob(0xfade7172, der(0x70, derInteger(1) + derValue(p)));
}

bool encodable(const std::string& entitlements)
{
    Plist p;
    return entitlements.empty() || (Plist::parse(entitlements, p) && p.kind == Plist::DICT && hasForm(p));
}

std::string requirementsBlob(const std::string& id, const std::string& commonName)
{
    std::string e;
    addBE32(e, kExpression);
    addBE32(e, kAnd);
    addBE32(e, kIdentifier);
    addPadded(e, id);
    addBE32(e, kAnd);
    addBE32(e, kAppleAnchor);
    addBE32(e, kAnd);
    addBE32(e, kCertField);
    addBE32(e, 0);                                                  // the developer's own certificate
    addPadded(e, "subject.CN");
    addBE32(e, kEquals);
    addPadded(e, commonName);
    addBE32(e, kCertExtension);
    addBE32(e, 1);                                                  // the one that issued it
    addPadded(e, "\x2a\x86\x48\x86\xf7\x63\x64\x06\x02\x01");       // 1.2.840.113635.100.6.2.1
    addBE32(e, kExists);

    std::string list;
    addBE32(list, 1);
    addBE32(list, kDesignated);
    addBE32(list, 20);                                              // where it starts, from the outer magic
    return blob(0xfade0c01, list + blob(0xfade0c00, e));
}

std::string codeDirectoryBlob(const CodeDirectory& d)
{
    // These count down from the code, so Info.plist is -1. Leave out empty ones at the end.
    const std::string* special[] = {&d.info, &d.requirements, &d.resources, nullptr, &d.entitlements, nullptr, &d.derEntitlements};
    size_t specials = 7;
    while (specials && (!special[specials - 1] || special[specials - 1]->empty())) specials--;

    const uint32_t identifier = kCodeDirectoryHeader, team = identifier + (uint32_t)d.identifier.size() + 1;
    const uint32_t hashes = team + (uint32_t)d.team.size() + 1 + 32 * (uint32_t)specials;

    std::string s;
    s.reserve(hashes + d.pages.size());
    addBE32(s, 0x20400);                            // version, the first with the executable segment
    addBE32(s, 0);                                  // flags
    addBE32(s, hashes);
    addBE32(s, identifier);
    addBE32(s, (uint32_t)specials);
    addBE32(s, (uint32_t)(d.pages.size() / 32));
    addBE32(s, d.codeLength);
    s += {32, 2, 0, 12};                            // hash size, SHA-256, platform, page size as a power of two
    addBE32(s, 0);
    addBE32(s, 0);                                  // scatter offset
    addBE32(s, team);
    addBE32(s, 0);
    addBE64(s, 0);                                  // code length again, for more than 4 GB
    addBE64(s, 0);                                  // where the executable segment starts
    addBE64(s, d.execSegLimit);
    addBE64(s, d.execSegFlags);
    s.append(d.identifier.c_str(), d.identifier.size() + 1);
    s.append(d.team.c_str(), d.team.size() + 1);
    for (size_t i = specials; i-- > 0;) {
        if (special[i] && !special[i]->empty()) s += *special[i];
        else s.append(32, '\0');
    }
    return blob(0xfade0c02, s + d.pages);
}

} // namespace burrow
