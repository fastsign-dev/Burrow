"""tiny_app.py OUT.ipa: an app small enough to read in a hex editor, with a framework, an extension, a loose library, a
translation and a link in it. Its code does nothing."""
import plistlib
import struct
import sys
import zipfile

PAGE = 16384


def macho(kind, pages=2):
    """An unsigned arm64 Mach-O: a page of header and code, then an empty __LINKEDIT."""
    code = bytes(range(256)) * (PAGE * (pages - 1) // 256)
    end = PAGE * pages
    text = struct.pack("<II16sQQQQiiII", 0x19, 72 + 80, b"__TEXT", 1 << 32, end, 0, end, 5, 5, 1, 0)
    text += struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT", (1 << 32) + PAGE, len(code), PAGE, 2, 0, 0, 0x80000400, 0, 0, 0)
    link = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__LINKEDIT", (1 << 32) + end, PAGE, end, 16, 1, 1, 0, 0)
    version = struct.pack("<IIIIII", 0x32, 24, 2, 17 << 16, 17 << 16, 0)
    commands = text + link + version
    head = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, kind, 3, len(commands), 0x200085, 0)
    return (head + commands).ljust(PAGE, b"\0") + code + bytes(16)


def info(name, executable):
    return plistlib.dumps({"CFBundleIdentifier": name, "CFBundleExecutable": executable, "CFBundleVersion": "1",
                           "CFBundleShortVersionString": "1.0", "MinimumOSVersion": "17.0"})


app = "Payload/Tiny.app/"
files = {
    "Info.plist": info("app.burrow.tiny", "Tiny"),
    "Tiny": macho(2, 3),
    "PkgInfo": b"APPL????",
    "en.lproj/Localizable.strings": b'"hello" = "hello";\n',
    "data/numbers.bin": bytes(i * i & 255 for i in range(70000)),
    "Frameworks/Kit.framework/Info.plist": info("app.burrow.kit", "Kit"),
    "Frameworks/Kit.framework/Kit": macho(6),
    "Frameworks/loose.dylib": macho(6),
    "PlugIns/Share.appex/Info.plist": info("app.burrow.tiny.share", "Share"),
    "PlugIns/Share.appex/Share": macho(2),
}
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    for name, data in files.items():
        entry = zipfile.ZipInfo(app + name, (2026, 1, 1, 0, 0, 0))
        entry.external_attr = (0o100755 if b"\xcf\xfa\xed\xfe" == data[:4] else 0o100644) << 16
        entry.create_system = 3
        entry.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(entry, data)
    link = zipfile.ZipInfo(app + "data/latest.bin", (2026, 1, 1, 0, 0, 0))
    link.external_attr = 0o120755 << 16
    link.create_system = 3
    z.writestr(link, "numbers.bin")
