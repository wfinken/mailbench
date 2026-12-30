#!/usr/bin/env bash
# Reads changed file names, one per line, and prints the systems CI should test on as a JSON list.
# The Mac is skipped only when every file is known not to matter there; anything unfamiliar includes it.
set -euo pipefail
ignored='^(windows/|docs/|[^/]+\.md$|scripts/build-windows\.ps1$|\.github/workflows/windows-app\.yml$)'
files=$(cat)
if [ -n "$files" ] && ! grep -qvE "$ignored" <<< "$files"; then
  echo '["ubuntu-22.04","ubuntu-24.04","windows-2025"]'
else
  echo '["ubuntu-22.04","ubuntu-24.04","windows-2025","macos-26"]'
fi
