# How it works

Signing an app means hashing every file in it, putting those hashes in a list, and signing the list. The hashing is quick.
It's all the unzipping, copying and zipping around it that takes ages, especially on a phone: the app gets written to
storage twice before iOS writes it a third time.

So Burrow doesn't write anything. It keeps the signed IPA as a list of pieces: these bytes from the original, then a new
header, then a signature, then some zeros. If someone asks for a part of it, it puts that part together.

## Opening it

[`source`](../src/source.cpp) maps the IPA into memory and looks at what's in it. Then it starts hashing on every core,
before there's a certificate or anything. Normal files are hashed whole. Code is hashed in 4 KB pages, because that's how
its signature wants it.

There's one problem. Signing changes the start of a file with code in it, and we need the hash of the *new* file. So
Burrow guesses what the new header will be (there are only one or two options) and hashes with those. If it guessed wrong
it has to do that file again.

## Changing things

People want to change the name, the icon, the bundle ID. FastSign has a lot of code for that, and all of it wants a folder
with an app in it.

[`skeleton`](../src/skeleton.cpp) makes one. The folders, the plists and the links are real. The code files have a real
header and then nothing. It's a few hundred KB instead of a few GB. You change whatever you want in there, and Burrow
reads back what's different.

## Signing it

[`sign`](../src/sign.cpp) works out the size of everything first, before there's a single signature. That's what makes it
possible to serve the app before it's done. Then it goes from the inside out: frameworks, extensions, and the app itself
at the very end, since every bundle needs the hashes of what's in it.

OpenSSL is slow at making the actual signatures, and a big app needs hundreds. They only differ in a few hashes, so
[`identity`](../src/identity.cpp) has OpenSSL make one and patches it for the rest. It checks that this gives exactly what
OpenSSL would have made, and if it doesn't, OpenSSL does them all.

## Sending it

[`ipa`](../src/ipa.cpp) is the finished file, except there is no file. You can read from anywhere in it. Files that didn't
change are still compressed the way they were. If you read something that isn't signed yet, it waits for it.

## Checking it

[`check`](../src/check.cpp) goes over the result as if someone else made it: the zip, every checksum, every page, every
signature. It shares nothing with the code that signs, apart from the plist reader.

The seal and the main executable are the last things in the file. If you hold those back until the check is done, iOS
never gets a whole app that turned out to be broken.

## Testing it

`make check` is everything that works without a real app or certificate. It flips random bits in a signed app and makes
sure the checker notices. A handful get past, but only in zip fields that nothing reads.

The rest needs a real certificate and some real apps:

- `check_check`, `source_check` and `stress` all take IPAs.
- [`same_ipa.py`](../tests/same_ipa.py) compares an app signed by Burrow with one signed by zsign, byte for byte. Freeze the
  clock for both, and use `--keep-slack`.
