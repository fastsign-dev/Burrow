#!/bin/sh
# make_identity.sh DIR [rsa|ec]: a throwaway certificate and profile to test with. iOS wouldn't take what they sign.
set -eu
dir=$1 kind=${2:-rsa}
mkdir -p "$dir"; cd "$dir"
key() { if [ "$kind" = ec ]; then openssl ecparam -name prime256v1 -genkey -noout -out "$1"; else openssl genrsa -out "$1" 2048 2>/dev/null; fi; }

key ca.key
openssl req -x509 -new -key ca.key -days 3650 -subj "/CN=Burrow Test CA" -out ca.pem 2>/dev/null
key leaf.key
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=codeSigning\n' > leaf.ext
openssl req -new -key leaf.key -subj "/CN=Test Developer: Nobody (BURROW0000)" 2>/dev/null |
  openssl x509 -req -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 -extfile leaf.ext -out leaf.pem 2>/dev/null
openssl pkcs12 -export -inkey leaf.key -in leaf.pem -certfile ca.pem -passout pass:test -out cert.p12

cat > profile.plist <<END
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Name</key><string>Burrow test</string>
<key>TeamIdentifier</key><array><string>BURROW0000</string></array>
<key>DeveloperCertificates</key><array><data>$(openssl x509 -in leaf.pem -outform der | openssl base64 -A)</data></array>
<key>Entitlements</key><dict>
<key>application-identifier</key><string>BURROW0000.*</string>
<key>com.apple.developer.team-identifier</key><string>BURROW0000</string>
<key>get-task-allow</key><true/>
<key>keychain-access-groups</key><array><string>BURROW0000.*</string></array>
</dict></dict></plist>
END
openssl cms -sign -nodetach -binary -signer leaf.pem -inkey leaf.key -in profile.plist -outform der -out cert.mobileprovision
rm -f ca.srl leaf.ext
