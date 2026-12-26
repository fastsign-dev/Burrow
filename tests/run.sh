#!/bin/sh
# Everything that can be tested without a real certificate or a real app. usage: tests/run.sh BUILD_DIR
set -eu
cd "$(dirname "$0")/.."
b=$1 t=$1/test
"$b/plist_check"
python3 -I tests/plist_compare.py "$b/plist_check" "$t/plists" 1000
"$b/hash_check"
"$b/inflate_check" fuzz=20000
python3 -I tests/tiny_app.py "$t/tiny.ipa"
for kind in rsa ec; do
  id=$t/$kind
  [ -f "$id/cert.mobileprovision" ] || sh tests/make_identity.sh "$id" "$kind"
  "$b/burrow_sign" "$t/tiny.ipa" "$t/$kind.ipa" "$id/cert.p12" test "$id/cert.mobileprovision" --check
  "$b/check_check" "$id/cert.p12" test "$id/cert.mobileprovision" 3000 "$t/tiny.ipa" "$t/$kind.ipa"
done
# RSA only: an elliptic curve signature is never the same twice, and this compares bytes.
"$b/stress" 5 "$t/rsa/cert.p12" test "$t/rsa/cert.mobileprovision" "$t/tiny.ipa"
"$b/source_check" "$t/tiny.ipa"
echo "Burrow: all tests pass"
