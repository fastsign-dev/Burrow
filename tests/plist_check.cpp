//   plist_check                     some awkward cases
//   plist_check --files FILE...     reads each one and writes it to FILE.out, for plist_compare.py
//   plist_check --damage N FILE...  breaks each one N times. Build with -fsanitize=address,undefined for this
#include "blobs.h"
#include "plist.h"
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <random>
using burrow::Plist;

static int failed = 0;

static std::string slurp(const char* path) {
    std::ifstream f(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), {});
}

static void reads(const char* what, const std::string& body, const std::string& want) {
    Plist p;
    const bool ok = Plist::parse("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST "
                                 "1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">" +
                                     body + "</plist>",
                                 p);
    const std::string got = ok ? p["k"].string() : "(refused)";
    if (got == want) return;
    failed++;
    printf("FAIL %s: got \"%s\"\n", what, got.c_str());
}

static void number(const char* text, Plist::Kind kind, int64_t want) {
    Plist p;
    Plist::parse(std::string("<plist><integer>") + text + "</integer></plist>", p);
    if (p.kind == kind && p.number == want) return;
    failed++;
    printf("FAIL integer %s\n", text);
}

static void der(const char* what, const std::string& body, const std::string& want) {
    std::string got = burrow::derEntitlementsBlob("<plist><dict><key>k</key>" + body + "</dict></plist>");
    const size_t at = got.find("\x0c\x01k", 0, 3);
    if (at != std::string::npos && got.substr(at + 3) == want) return;
    failed++;
    printf("FAIL DER of %s\n", what);
}

int main(int argc, char** argv) {
    if (argc > 1 && !strcmp(argv[1], "--files")) {
        for (int i = 2; i < argc; i++) {
            Plist p;
            const bool ok = Plist::parse(slurp(argv[i]), p);
            std::ofstream(std::string(argv[i]) + ".out", std::ios::binary) << (ok ? p.xml() : "");
        }
        return 0;
    }
    if (argc > 2 && !strcmp(argv[1], "--damage")) {
        std::mt19937 rng(1);
        size_t kept = 0, tries = 0;
        for (int i = 3; i < argc; i++) {
            const std::string whole = slurp(argv[i]);
            for (int n = atoi(argv[2]); n--; tries++) {
                std::string s = whole;
                for (unsigned k = 1 + rng() % 4; k--;) s[rng() % s.size()] = (char)rng();
                if (rng() % 8 == 0) s.resize(rng() % s.size());
                s.shrink_to_fit();
                Plist p;
                if (Plist::parse(s, p)) kept += !p.xml().empty();
            }
        }
        printf("plist: %zu damaged files, %zu still readable\n", tries, kept);
        return 0;
    }

    reads("a string", "<dict><key>k</key><string>v</string></dict>", "v");
    reads("entities", "<dict><key>k</key><string>&lt;a &amp;&#38; &#x1F600;&quot;&apos;&gt;</string></dict>", "<a && \xf0\x9f\x98\x80\"'>");
    reads("CDATA", "<dict><key>k</key><string>a<![CDATA[<&]]>b</string></dict>", "a<&b");
    reads("comments", "<!-- one --><dict><!-- <key>k</key> --><key>k</key><string>v</string></dict><!---->", "v");
    reads("a comment in between", "<dict><key>k</key><!-- x --><string>v</string></dict>", "v");
    reads("line breaks kept", "<dict><key>k</key><string>a\n\tb</string></dict>", "a\n\tb");
    reads("loose tags", "<dict ><key >k</key ><string\n>v</string></dict\t>", "v");
    reads("the last of two", "<dict><key>k</key><string>a</string><key>k</key><string>b</string></dict>", "b");
    reads("not a string", "<dict><key>k</key><true/></dict>", "");
    reads("an empty string", "<dict><key>k</key><string/></dict>", "");
    reads("an unknown entity", "<dict><key>k</key><string>&nope;</string></dict>", "(refused)");
    reads("half a surrogate", "<dict><key>k</key><string>&#xD800;</string></dict>", "(refused)");
    reads("a key alone", "<dict><key>k</key></dict>", "(refused)");
    reads("crossed tags", "<dict><key>k</key><array></dict></array>", "(refused)");
    reads("an unknown tag", "<dict><key>k</key><text>v</text></dict>", "(refused)");
    reads("text between tags", "<dict>x<key>k</key><string>v</string></dict>", "(refused)");
    reads("two values", "<dict/><dict/>", "(refused)");
    std::string deep;
    for (int i = 0; i < 100000; i++) deep += "<array>";
    reads("very deep", deep, "(refused)");

    number("42", Plist::INT, 42);
    number(" -7 ", Plist::INT, -7);
    number("+0x1F", Plist::INT, 31);
    number("9223372036854775807", Plist::INT, INT64_MAX);
    number("-9223372036854775808", Plist::INT, INT64_MIN);
    number("9223372036854775808", Plist::OTHER, 0);
    number("99999999999999999999999", Plist::OTHER, 0);
    number("", Plist::NONE, 0);
    number("1.5", Plist::NONE, 0);
    number("-", Plist::NONE, 0);

    der("true", "<true/>", "\x01\x01\xff");
    der("1", "<integer>1</integer>", "\x02\x01\x01");
    der("127", "<integer>127</integer>", "\x02\x01\x7f");
    der("128", "<integer>128</integer>", std::string("\x02\x02\x00\x80", 4));
    der("-128", "<integer>-128</integer>", "\x02\x01\x80");
    der("-129", "<integer>-129</integer>", "\x02\x02\xff\x7f");
    der("65536", "<integer>65536</integer>", std::string("\x02\x03\x01\x00\x00", 5));
    der("data", "<data>AAE=</data>", std::string("\x04\x02\x00\x01", 4));
    der("a list", "<array><string>a</string><false/></array>", std::string("\x30\x06\x0c\x01" "a\x01\x01\x00", 8));
    der("an empty dictionary", "<dict/>", std::string("\xb0\x00", 2));
    der("a sorted dictionary", "<dict><key>b</key><true/><key>a</key><true/></dict>",
        "\xb0\x10\x30\x06\x0c\x01" "a\x01\x01\xff\x30\x06\x0c\x01" "b\x01\x01\xff");
    if (burrow::encodable("<plist><dict><key>k</key><real>1</real></dict></plist>")) failed++, puts("FAIL a real is encodable");
    if (burrow::encodable("<plist><array/></plist>")) failed++, puts("FAIL a list is entitlements");

    puts(failed ? "plist: FAILED" : "plist: all cases pass");
    return failed != 0;
}
