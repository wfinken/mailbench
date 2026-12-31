#!/usr/bin/env bash
# Signs dist/Mailbench.app with a Developer ID certificate and has Apple check it (notarizing),
# so it opens without a warning. Run scripts/build-macos.sh first.
# With --sign-only it doesn't contact Apple's checking service, which can take hours to answer.
# Needs these variables, which the release workflow fills from GitHub secrets:
#   APPLE_CERTIFICATE           the Developer ID Application certificate and key: a .p12 file in base64
#   APPLE_CERTIFICATE_PASSWORD  the password chosen when exporting the .p12
# and, unless signing only:
#   APPLE_API_KEY               the contents of the App Store Connect .p8 key
#   APPLE_API_KEY_ID, APPLE_API_ISSUER_ID
set -euo pipefail
cd "$(dirname "$0")/.."
app="$PWD/dist/Mailbench.app"
needed=(APPLE_CERTIFICATE APPLE_CERTIFICATE_PASSWORD)
case ${1:-} in
  '') notarize=yes; needed+=(APPLE_API_KEY APPLE_API_KEY_ID APPLE_API_ISSUER_ID) ;;
  --sign-only) notarize=no ;;
  *) echo "Usage: scripts/sign-macos.sh [--sign-only]" >&2; exit 2 ;;
esac
for name in "${needed[@]}"; do
  if [ -z "${!name:-}" ]; then echo "$name is missing" >&2; exit 1; fi
done

umask 077
work=$(mktemp -d)
keychain="$work/signing.keychain-db"
searched=()
while IFS= read -r line; do searched+=("$line"); done \
  < <(security list-keychains -d user | sed -E 's/^ *"(.*)"$/\1/')
# Puts the keychain settings back and removes the keys, whatever happens.
cleanup() {
  security list-keychains -d user -s ${searched[@]+"${searched[@]}"} || true
  security delete-keychain "$keychain" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# A keychain of its own, so nothing touches the login keychain.
password=$(uuidgen)
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$password" "$keychain"
printf '%s' "$APPLE_CERTIFICATE" | base64 -D > "$work/certificate.p12"
security import "$work/certificate.p12" -k "$keychain" -f pkcs12 -P "$APPLE_CERTIFICATE_PASSWORD" -T /usr/bin/codesign > /dev/null
security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" > /dev/null
security list-keychains -d user -s "$keychain" ${searched[@]+"${searched[@]}"}
identity=$(security find-identity -v -p codesigning "$keychain" | awk '/Developer ID Application/ { print $2; exit }')
if [ -z "$identity" ]; then
  echo "APPLE_CERTIFICATE holds no valid Developer ID Application certificate with its private key" >&2
  exit 1
fi

# Inside out: signing the app seals the engine's signature. Apple requires the hardened runtime.
for item in "$app/Contents/Resources/mailbench" "$app"; do
  codesign --force --options runtime --timestamp --keychain "$keychain" --sign "$identity" "$item"
done
codesign --verify --deep --strict "$app"
if [ "$notarize" = no ]; then
  echo "Signed $app (not notarized)"
  exit 0
fi

printf '%s\n' "$APPLE_API_KEY" > "$work/key.p8"
apple=(--key "$work/key.p8" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER_ID")
ditto -c -k --keepParent "$app" "$work/app.zip"
xcrun notarytool submit "$work/app.zip" "${apple[@]}" --wait --timeout 30m --output-format json > "$work/result.json" || true
status=$(plutil -extract status raw "$work/result.json" 2>/dev/null || true)
if [ "$status" != Accepted ]; then
  echo "Apple didn't accept the app: ${status:-no answer}" >&2
  cat "$work/result.json" >&2
  id=$(plutil -extract id raw "$work/result.json" 2>/dev/null) && xcrun notarytool log "$id" "${apple[@]}" >&2
  exit 1
fi
# Attaches Apple's approval, so the app also opens offline.
xcrun stapler staple "$app"
spctl --assess --type execute --verbose "$app"
echo "Signed and notarized $app"
