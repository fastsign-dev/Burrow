#include "plist.h"
#include "bytes.h"
#include <climits>
#include <cstdlib>
#include <cstring>

namespace burrow {

namespace {

constexpr int kDeepest = 200;               // Apple stops at 512, but our threads have small stacks
constexpr size_t kMostText = 256 << 20;     // a binary plist can use one object a million times

bool decode64(const std::string& s, std::string& out)
{
    uint32_t group = 0;
    int digits = 0, padding = 0;
    for (char c : s) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') { padding++; continue; }
        if (padding) return false;
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+') v = 62;
        else if (c == '/') v = 63;
        else return false;
        group = group << 6 | (uint32_t)v;
        if (++digits < 4) continue;
        for (int shift = 16; shift >= 0; shift -= 8) out += (char)(group >> shift);
        group = 0;
        digits = 0;
    }
    if (digits == 1 || padding > 2) return false;
    if (digits == 2) out += (char)(group >> 4);
    if (digits == 3) { out += (char)(group >> 10); out += (char)(group >> 2); }
    return true;
}

void addUTF8(std::string& to, uint32_t c)
{
    if (c < 0x80) { to += (char)c; return; }
    const int more = c < 0x800 ? 1 : c < 0x10000 ? 2 : 3;
    static const uint8_t lead[] = {0, 0xc0, 0xe0, 0xf0};
    to += (char)(lead[more] | c >> (6 * more));
    for (int i = more - 1; i >= 0; i--) to += (char)(0x80 | (c >> (6 * i) & 0x3f));
}

// XML

class XML {
public:
    explicit XML(const std::string& s) : p_(s.data()), end_(s.data() + s.size()) {}

    bool document(Plist& out)
    {
        Tag t;
        if (!tag(t)) return false;
        if (t.name != "plist") return value(t, out, 0);
        return !t.closing && !t.empty && tag(t) && value(t, out, 0) && tag(t) && t.closing && t.name == "plist";
    }

private:
    struct Tag { std::string name; bool closing = false, empty = false; };

    bool starts(const char* s) const { return (size_t)(end_ - p_) >= strlen(s) && !memcmp(p_, s, strlen(s)); }
    bool skipPast(const char* s)
    {
        const size_t n = strlen(s);
        for (; (size_t)(end_ - p_) >= n; p_++) if (!memcmp(p_, s, n)) { p_ += n; return true; }
        return false;
    }

    // The next tag, skipping comments and white space.
    bool tag(Tag& t)
    {
        for (;;) {
            while (p_ < end_ && strchr(" \t\r\n", *p_) && *p_) p_++;
            if (starts("<!--")) { p_ += 4; if (!skipPast("-->")) return false; continue; }
            if (starts("<?")) { if (!skipPast("?>")) return false; continue; }
            if (!starts("<!")) break;
            // DOCTYPE. If it defines its own entities, no thanks.
            const char* from = p_;
            if (!skipPast(">") || memchr(from, '[', (size_t)(p_ - from))) return false;
        }
        if (p_ == end_ || *p_ != '<') return false;
        const char* close = (const char*)memchr(p_, '>', (size_t)(end_ - p_));
        if (!close) return false;
        const char *from = p_ + 1, *to = close;
        p_ = close + 1;
        t = Tag();
        if (from < to && *from == '/') { t.closing = true; from++; }
        if (from < to && to[-1] == '/') { t.empty = true; to--; }
        const char* stop = from;
        while (stop < to && !strchr(" \t\r\n", *stop)) stop++;
        t.name.assign(from, stop);
        return !t.name.empty() && !(t.closing && t.empty);
    }

    bool ends(const std::string& name) { Tag t; return p_ < end_ && *p_ == '<' && tag(t) && t.closing && t.name == name; }

    bool text(std::string& out)
    {
        while (p_ < end_) {
            const char* stop = p_;
            while (stop < end_ && *stop != '<' && *stop != '&') stop++;
            out.append(p_, stop);
            p_ = stop;
            if (p_ == end_) return false;
            if (*p_ == '&') { if (!entity(out)) return false; continue; }
            if (!starts("<![CDATA[")) return true;
            p_ += 9;
            const char* from = p_;
            if (!skipPast("]]>")) return false;
            out.append(from, p_ - 3);
        }
        return false;
    }

    bool entity(std::string& out)
    {
        const char* close = (const char*)memchr(p_, ';', (size_t)std::min<ptrdiff_t>(end_ - p_, 12));
        if (!close) return false;
        const std::string name(p_ + 1, close);
        p_ = close + 1;
        for (auto& known : {std::make_pair("amp", '&'), std::make_pair("lt", '<'), std::make_pair("gt", '>'), std::make_pair("quot", '"'), std::make_pair("apos", '\'')})
            if (name == known.first) { out += known.second; return true; }
        if (name.size() < 2 || name[0] != '#') return false;
        const bool hex = name[1] == 'x' || name[1] == 'X';
        const char* digits = name.c_str() + (hex ? 2 : 1);
        if (!isxdigit((unsigned char)*digits)) return false;
        char* rest;
        const unsigned long c = strtoul(digits, &rest, hex ? 16 : 10);
        if (*rest || !c || c > 0x10ffff || (c >= 0xd800 && c < 0xe000)) return false;
        addUTF8(out, (uint32_t)c);
        return true;
    }

    static bool integer(const std::string& s, Plist& out)
    {
        size_t at = s.find_first_not_of(" \t\r\n"), end = s.find_last_not_of(" \t\r\n") + 1;
        if (at == std::string::npos) return false;
        const bool minus = s[at] == '-';
        if (s[at] == '-' || s[at] == '+') at++;
        const bool hex = s.compare(at, 2, "0x") == 0 || s.compare(at, 2, "0X") == 0;
        if (hex) at += 2;
        if (at >= end) return false;
        uint64_t v = 0;
        const uint64_t base = hex ? 16 : 10, most = minus ? 1ull << 63 : INT64_MAX;
        bool fits = true;
        for (; at < end; at++) {
            const char c = s[at];
            const int d = c >= '0' && c <= '9' ? c - '0' : hex && isxdigit((unsigned char)c) ? (c | 0x20) - 'a' + 10 : -1;
            if (d < 0) return false;
            if (v > (most - (uint64_t)d) / base) fits = false;
            v = v * base + (uint64_t)d;
        }
        out.kind = fits ? Plist::INT : Plist::OTHER;
        if (fits) out.number = (int64_t)(minus ? 0 - v : v);
        return true;
    }

    bool value(const Tag& t, Plist& out, int depth)
    {
        if (t.closing || depth > kDeepest) return false;
        const std::string& n = t.name;
        if (n == "true" || n == "false") {
            out.kind = Plist::BOOL;
            out.number = n == "true";
            return t.empty || ends(n);
        }
        if (n == "dict" || n == "array") {
            out.kind = n == "dict" ? Plist::DICT : Plist::ARRAY;
            if (t.empty) return true;
            for (;;) {
                Tag next;
                if (!tag(next)) return false;
                if (next.closing) return next.name == n;
                if (out.kind == Plist::DICT) {
                    std::string key;
                    if (next.name != "key" || (!next.empty && (!text(key) || !ends("key"))) || !tag(next)) return false;
                    out.keys.push_back(std::move(key));
                }
                out.values.emplace_back();
                if (!value(next, out.values.back(), depth + 1)) return false;
            }
        }
        if (n != "string" && n != "data" && n != "integer" && n != "real" && n != "date") return false;
        std::string s;
        if (!t.empty && (!text(s) || !ends(n))) return false;
        if (n == "integer") return integer(s, out);
        out.kind = n == "string" ? Plist::STRING : n == "data" ? Plist::DATA : Plist::OTHER;
        if (n == "data") return decode64(s, out.bytes);
        if (n == "string") out.bytes = std::move(s);
        return true;
    }

    const char *p_, *const end_;
};

// Binary

class Binary {
public:
    explicit Binary(const std::string& s) : p_((const uint8_t*)s.data()), size_(s.size()) {}

    bool document(Plist& out)
    {
        if (size_ < 40) return false;
        const uint8_t* trailer = p_ + size_ - 32;
        offsetSize_ = trailer[6];
        refSize_ = trailer[7];
        count_ = beN(trailer + 8, 8);
        table_ = beN(trailer + 24, 8);
        if (!offsetSize_ || offsetSize_ > 8 || !refSize_ || refSize_ > 8) return false;
        if (table_ > size_ - 32 || count_ > (size_ - 32 - table_) / offsetSize_) return false;
        return object(beN(trailer + 16, 8), out, 0);
    }

private:
    bool object(uint64_t index, Plist& out, int depth)
    {
        if (index >= count_ || depth > kDeepest) return false;
        uint64_t at = beN(p_ + table_ + index * offsetSize_, offsetSize_);
        if (at < 8 || at >= table_) return false;
        const uint8_t marker = p_[at++], type = marker >> 4, low = marker & 0xf;
        if ((used_ += 64) > kMostText) return false;
        auto fits = [&](uint64_t n, uint64_t each) { return n <= (table_ - at) / each; };
        switch (type) {
        case 0x0:
            if (low == 8 || low == 9) { out.kind = Plist::BOOL; out.number = low == 9; }
            return !low || low == 8 || low == 9;
        case 0x1: {
            const uint64_t n = 1ull << low;
            if (low > 4 || !fits(n, 1)) return false;
            // Only 8-byte ones have a sign. 16 bytes means a big unsigned one.
            const uint64_t v = beN(p_ + at + (n == 16 ? 8 : 0), n == 16 ? 8 : (size_t)n);
            const bool big = n == 16 && (beN(p_ + at, 8) || v > INT64_MAX);
            out.kind = big ? Plist::OTHER : Plist::INT;
            if (!big) out.number = (int64_t)v;
            return true;
        }
        case 0x2:
        case 0x3:
        case 0x8:
            out.kind = Plist::OTHER;
            return true;
        case 0x4: case 0x5: case 0x6: case 0x7: case 0xa: case 0xb: case 0xc: case 0xd: break;
        default: return false;
        }

        uint64_t n = low;
        if (low == 0xf) {
            // Too long to fit, so the length comes next.
            if (at >= table_ || p_[at] >> 4 != 1 || (p_[at] & 0xf) > 3) return false;
            const size_t width = (size_t)1 << (p_[at++] & 0xf);
            if (!fits(width, 1)) return false;
            n = beN(p_ + at, width);
            at += width;
        }
        if (type < 0xa) {
            if (!fits(n, type == 6 ? 2 : 1) || (used_ += n) > kMostText) return false;
            out.kind = type == 4 ? Plist::DATA : Plist::STRING;
            if (type == 6) return utf16(p_ + at, (size_t)n, out.bytes);
            out.bytes.assign((const char*)p_ + at, (size_t)n);
            for (char c : out.bytes) if (type == 5 && c & 0x80) return false;
            return true;
        }
        const bool dict = type == 0xd;
        if (!fits(n, refSize_ * (dict ? 2 : 1))) return false;
        out.kind = dict ? Plist::DICT : Plist::ARRAY;
        for (uint64_t i = 0; i < n; i++) {
            if (dict) {
                Plist key;
                if (!object(beN(p_ + at + i * refSize_, refSize_), key, depth + 1) || key.kind != Plist::STRING) return false;
                out.keys.push_back(std::move(key.bytes));
            }
            out.values.emplace_back();
            if (!object(beN(p_ + at + (dict ? n + i : i) * refSize_, refSize_), out.values.back(), depth + 1)) return false;
        }
        return true;
    }

    static bool utf16(const uint8_t* p, size_t n, std::string& out)
    {
        for (size_t i = 0; i < n; i++) {
            uint32_t c = (uint32_t)beN(p + 2 * i, 2);
            if (c >= 0xd800 && c < 0xe000) {
                const uint32_t low = c < 0xdc00 && i + 1 < n ? (uint32_t)beN(p + 2 * i + 2, 2) : 0;
                if (low < 0xdc00 || low > 0xdfff) return false;
                c = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00);
                i++;
            }
            addUTF8(out, c);
        }
        return true;
    }

    const uint8_t* const p_;
    const uint64_t size_;
    size_t offsetSize_ = 0, refSize_ = 0;
    uint64_t count_ = 0, table_ = 0, used_ = 0;
};

void escaped(std::string& to, const std::string& s)
{
    for (char c : s) {
        if (c == '&') to += "&amp;";
        else if (c == '<') to += "&lt;";
        else to += c;
    }
}

} // namespace

bool Plist::parse(const std::string& bytes, Plist& out)
{
    out = Plist();
    if (bytes.compare(0, 8, "bplist00") ? XML(bytes).document(out) : Binary(bytes).document(out)) return true;
    out = Plist();
    return false;
}

const Plist& Plist::operator[](const std::string& key) const
{
    static const Plist none;
    for (size_t i = keys.size(); i-- > 0;) if (keys[i] == key) return values[i];
    return none;
}

const std::string& Plist::string() const
{
    static const std::string empty;
    return kind == STRING ? bytes : empty;
}

std::string Plist::xml() const
{
    std::string s = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                    "<plist version=\"1.0\">\n";
    write(s, 0);
    return s + "</plist>\n";
}

void Plist::write(std::string& to, int depth) const
{
    const std::string indent((size_t)depth, '\t');
    to += indent;
    switch (kind) {
    case BOOL: to += number ? "<true/>" : "<false/>"; break;
    case INT: to += "<integer>" + std::to_string(number) + "</integer>"; break;
    case STRING: to += "<string>"; escaped(to, bytes); to += "</string>"; break;
    case DATA: to += "<data>\n" + indent + base64(bytes) + "\n" + indent + "</data>"; break;
    case ARRAY:
    case DICT: {
        const std::string name = kind == DICT ? "dict" : "array";
        if (values.empty()) { to += "<" + name + "/>"; break; }
        to += "<" + name + ">\n";
        for (size_t i = 0; i < values.size(); i++) {
            if (kind == DICT) { to += indent + "\t<key>"; escaped(to, keys[i]); to += "</key>\n"; }
            values[i].write(to, depth + 1);
        }
        to += indent + "</" + name + ">";
        break;
    }
    case NONE:
    case OTHER: break;
    }
    to += "\n";
}

} // namespace burrow
