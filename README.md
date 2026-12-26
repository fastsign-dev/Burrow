# Burrow

Signs an IPA without ever unzipping it.

It's the engine behind [FastSign](https://github.com/fastsign-dev/FastSign), on its own, so you can put it in your
thing too. It's written in C++ with a plain C API, so you can call it from pretty much anything.

## Fast how?

A normal signer unzips the app, signs it, and zips it all back up. Then iOS unzips it again. Burrow reads the IPA right
where it is, works out what the signed one looks like, and only makes the bits that are different. There's never a folder
with your app in it.

That means you can also start sending the app to iOS *while it's still being signed*.

These are from my iPhone, with the whole app signed:

| App | Signed in |
|---|---|
| Pokémon GO | 0.3s |
| MyFitnessPal | 0.4s |
| Duolingo (6,142 files) | 0.5s |
| A huge game (1.27 GB) | 1.1s |

The long version is in [how it works](docs/how-it-works.md).

## Try it

You need a C++17 compiler, OpenSSL 3 and zlib.

```bash
make
build/burrow_sign app.ipa signed.ipa cert.p12 PASSWORD cert.mobileprovision --check
```

`make check` runs the tests. Those also need Python 3 and the `openssl` command. It makes its own fake certificate, so you don't need a real one.

## Put it in your app

Everything you need is in [`include/burrow.h`](include/burrow.h), and
[`tools/burrow_sign.cpp`](tools/burrow_sign.cpp) uses all of it. The short version:

```c
bw_identity_load("cert.p12", "password", "cert.mobileprovision", &identity, &error);
bw_open("app.ipa", identity, &source, &error);      // starts hashing right away
bw_tree_make(source, "some/folder", &tree, &error); // a tiny fake of the app, change what you like in there
bw_sign(tree, identity, &request, &app, &error);
bw_write(app, "signed.ipa", &error);                // or bw_read, to serve it straight away
```

Open the IPA as soon as you have it, not when someone taps the button. By the time they do, most of the work is done.

On iOS, build everything in `src` and link it with OpenSSL's libcrypto. FastSign's
[Package.swift](https://github.com/fastsign-dev/FastSign/blob/main/FastSign/Package.swift) shows how.

## It will say no sometimes

If an IPA is weird in a way Burrow isn't sure about, you get `BW_UNSUPPORTED` and the reason. It won't guess. FastSign
uses [zsign](https://github.com/zhlynn/zsign) for those, and you probably want something like that too.

A few things it never does: Watch apps, encrypted apps from the App Store, and a single executable over 4 GB.

## Using it? Say so

[AGPL-3.0](LICENSE). You can use it, change it and even sell it, but if your app has Burrow in it, your app has to be
open source too. And [say it's in there](NOTICE), somewhere people can find it.

## Thanks to

[zsign](https://github.com/zhlynn/zsign). There's none of its code in here any more, but it's how I found out what a
signature is supposed to look like. Burrow also puts things in the same places on purpose, so the tests can compare the
two byte for byte.
