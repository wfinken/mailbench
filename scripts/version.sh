#!/usr/bin/env bash
# Prints the version set in Cargo.toml, which release tags must match.
set -euo pipefail
cd "$(dirname "$0")/.."
sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' Cargo.toml
