// Reads XML and binary plists. Writes XML ones.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace burrow {

class Plist {
public:
    // OTHER is a date, a real or a huge number. They can be in there, we just never need the value.
    enum Kind { NONE, BOOL, INT, STRING, DATA, ARRAY, DICT, OTHER };

    // A bit stricter than Apple. If this can read it, so can iOS.
    static bool parse(const std::string& bytes, Plist& out);

    Kind kind = NONE;
    int64_t number = 0;                  // INT, and BOOL as 0 or 1
    std::string bytes;                   // STRING as UTF-8, or DATA
    std::vector<std::string> keys;       // DICT, in the order of the file
    std::vector<Plist> values;           // ARRAY and DICT

    // NONE if it isn't there. If it's there twice the last one counts.
    const Plist& operator[](const std::string& key) const;
    // "" if it isn't one.
    const std::string& string() const;

    // OTHER can't be written, we didn't keep the value.
    std::string xml() const;

private:
    void write(std::string& to, int depth) const;
};

} // namespace burrow
