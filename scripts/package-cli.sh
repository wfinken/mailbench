#!/usr/bin/env bash
# Builds, tests and packs the CLI for one Rust target.
# Usage: scripts/package-cli.sh aarch64-apple-darwin
# Writes dist/release/mailbench-VERSION-SYSTEM.tar.gz, or a .zip for Windows
set -euo pipefail
cd "$(dirname "$0")/.."
target=$1
exe=
# Rust's target names are exact but unfriendly, so downloads get plain ones.
case $target in
  aarch64-apple-darwin) system=macos-arm64 ;;
  x86_64-apple-darwin) system=macos-x64 ;;
  aarch64-unknown-linux-gnu) system=linux-arm64 ;;
  x86_64-unknown-linux-gnu) system=linux-x64 ;;
  x86_64-pc-windows-msvc) system=windows-x64 exe=.exe ;;
  *) echo "No download name for $target" >&2; exit 1 ;;
esac
name="mailbench-$(scripts/version.sh)-$system"
binary="target/$target/release/mailbench$exe"
cargo build --locked --release -p mailbench --features vendored-openssl --target "$target"
python3 tests/cli_smoke.py "$binary"
python3 tests/smtp_integration.py "$binary"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp "$binary" LICENSE README.md "$stage"
mkdir -p dist/release
release="$PWD/dist/release"
cd "$stage"
if [ -n "$exe" ]; then
  archive="$name.zip"
  python3 -m zipfile -c "$archive" "mailbench$exe" LICENSE README.md
else
  archive="$name.tar.gz"
  COPYFILE_DISABLE=1 tar -czf "$archive" "mailbench" LICENSE README.md
fi
mv "$archive" "$release/"
echo "Packed dist/release/$archive"
