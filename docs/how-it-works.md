# How Burrow signs

A signer usually unpacks the IPA, changes files, hashes everything, signs, and zips it all up again. On an iPhone that
means writing the app to storage twice before iOS writes it a third time. Burrow never unpacks it. It reads the IPA where
it is and works out the signed one as a list of pieces: bytes from the original, new headers, signatures, zeroes.

## The four stages

1. **Open** (`source`). The IPA is mapped into memory and its directory read. Hashing starts right away, on every core,
   before there is a certificate or a plan. Resources are hashed whole, and code page by page, as its signature wants it.
   The start of a Mach-O changes when it's signed, so Burrow guesses the likely new headers and prepares for each.
2. **Edit** (`skeleton`). The app's Swift code expects a folder with an app in it, so it gets one: real folders, plists
   and links, and Mach-Os with a real header and a hole where the code would be. It edits that small stand-in the same way
   it edits an unpacked app, and Burrow reads back what changed.
3. **Sign** (`sign`). Every size is decided first, so the signed IPA has a layout before it has any signatures. Then
   bundles are sealed from the inside out, as the hashes they need arrive.
4. **Serve** (`ipa`). The signed IPA is a range of bytes that can be read from anywhere. Files that didn't change keep
   their compressed bytes. Reading a part that isn't signed yet waits for it.

## Checking its own work

`check` reads the finished IPA as a stranger would: the zip's structure and checksums, every page hash, the certificate's
signature, every seal, and the entitlements that were planned. It shares no code with the parts that sign. The seal and
the main executable come last in the file and are held back until the check has passed, so iOS never has a whole app that
failed it.

## When it says no

Burrow only takes what it's sure about. Anything else throws `Unsupported`: an odd zip, an unusual Mach-O, a plist it
reads differently from Apple. The app then signs it with zsign, which has seen more of the world, and nobody notices. So
a new case is only worth adding here when it's common.

The two are kept honest by signing the same app with both and comparing every byte (`tools/corpus-check/burrow_compare.sh`).

## What it saves

On a desktop (Ryzen, 1,047 files, 54 MB), from a cold start:

| | Ready to install |
|---|---|
| zsign: unpack, sign, check, zip | 0.8 s |
| Burrow, whole IPA signed | 0.3 s |
| Burrow, first bytes served | 0.1 s |

The gap grows on an iPhone, where the IPA is usually hashed before anyone taps Install, and where writing the app out
twice costs more.

## Using it on its own

`Sources/Burrow` needs C++17, OpenSSL's libcrypto, zlib and a few files from `Sources/ZSign/upstream`. The C API is
`include/burrow.h`. `tools/burrow-linux` builds a command line around it:

    scripts/build-openssl.sh --host
    make -C tools/burrow-linux
    build/burrow/burrow_sign IN.ipa OUT.ipa cert.p12 PASSWORD cert.mobileprovision
