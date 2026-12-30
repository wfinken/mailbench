#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --locked --release -p mailbench
swift build --package-path macos -c release
app_dir="$PWD/dist/Mailbench.app"
mkdir -p "$app_dir/Contents/MacOS" "$app_dir/Contents/Resources"
cp target/release/mailbench "$app_dir/Contents/Resources/mailbench"
# SwiftPM records the deployment target as the SDK version, which makes macOS draw the app in its
# compatibility appearance. Record the SDK it was really built with.
vtool -set-build-version macos 14.0 "$(xcrun --sdk macosx --show-sdk-version)" -replace \
  -output "$app_dir/Contents/MacOS/Mailbench" macos/.build/release/Mailbench 2>/dev/null
cp macos/Resources/AppIcon.icns "$app_dir/Contents/Resources/AppIcon.icns"
cp LICENSE "$app_dir/Contents/Resources/LICENSE"
cat > "$app_dir/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Mailbench</string>
<key>CFBundleIdentifier</key><string>io.mailtoolkit.mailbench</string>
<key>CFBundleExecutable</key><string>Mailbench</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$(scripts/version.sh)</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
codesign --force --sign - "$app_dir/Contents/Resources/mailbench"
codesign --force --sign - "$app_dir"
echo "Built $app_dir (local ad-hoc signature; not notarized)"
