#!/usr/bin/env bash
# Builds, tests and packs the CLI for one Rust target.
# Usage: scripts/package-cli.sh aarch64-apple-darwin
# Writes dist/release/mailtoolkit-VERSION-TARGET.tar.gz
set -euo pipefail
cd "$(dirname "$0")/.."
target=$1
version=$(scripts/version.sh)
binary="target/$target/release/mailbench"
cargo build --locked --release -p mailbench --features vendored-openssl --target "$target"
python3 tests/cli_smoke.py "$binary"
python3 tests/smtp_integration.py "$binary"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp "$binary" LICENSE README.md "$stage"
mkdir -p dist/release
archive="dist/release/mailtoolkit-$version-$target.tar.gz"
COPYFILE_DISABLE=1 tar -czf "$archive" -C "$stage" mailbench LICENSE README.md
echo "Packed $archive"
