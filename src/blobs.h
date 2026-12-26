// The parts of an embedded code signature. Apple describes them in cs_blobs.h (xnu) and requirement.h (Security).
#pragma once
#include <cstdint>
#include <string>

namespace burrow {

enum Slot : uint32_t {
    kCodeDirectorySlot = 0,
    kRequirementsSlot = 2,
    kEntitlementsSlot = 5,
    kDEREntitlementsSlot = 7,
    kSignatureSlot = 0x10000,
};

constexpr uint32_t kSignatureMagic = 0xfade0cc0;    // the whole thing
constexpr uint32_t kCMSMagic = 0xfade0b01;

// Magic number, length, body.
std::string blob(uint32_t magic, const std::string& body);

// "" for "". Check encodable() before the DER one, it throws if it can't.
std::string entitlementsBlob(const std::string& xml);
std::string derEntitlementsBlob(const std::string& xml);
bool encodable(const std::string& entitlements);

// Says the app has to be "id", signed by "name", with a developer certificate from Apple. codesign writes the same.
std::string requirementsBlob(const std::string& id, const std::string& commonName);

struct CodeDirectory {
    std::string identifier, team;
    uint32_t codeLength = 0;
    uint64_t execSegLimit = 0, execSegFlags = 0;
    std::string info, requirements, resources, entitlements, derEntitlements;   // SHA-256 each, empty for none
    std::string pages;                                                          // SHA-256 of every 4 KB of code
};
constexpr size_t kCodeDirectoryHeader = 88;
std::string codeDirectoryBlob(const CodeDirectory& d);

} // namespace burrow
