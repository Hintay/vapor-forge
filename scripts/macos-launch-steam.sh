#!/usr/bin/env bash
# Start the macOS Steam client with Vapor Forge injected.
#
# Steam must not already be running: a second steam_osx hands its arguments to
# the running client and exits. The client is started directly rather than
# through /Applications/Steam.app, whose hardened runtime drops DYLD_*
# variables before they reach the client.
#
# Usage: scripts/macos-launch-steam.sh [path/to/libvapor_forge.dylib] [steam args...]
# Environment:
#   STEAM_CLIENT_DIR  directory holding steam_osx (default: the user's
#                     Steam.AppBundle under ~/Library/Application Support)
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
library="${1:-$repo_dir/target/debug/libvapor_forge.dylib}"
[ $# -gt 0 ] && shift
client_dir="${STEAM_CLIENT_DIR:-$HOME/Library/Application Support/Steam/Steam.AppBundle/Steam/Contents/MacOS}"

if [ ! -f "$library" ]; then
    echo "library not found: $library (build it with cargo build -p vapor-forge-audit-loader)" >&2
    exit 1
fi
if pgrep -x steam_osx >/dev/null; then
    echo "Steam is already running; quit it first" >&2
    exit 1
fi

library="$(cd "$(dirname "$library")" && pwd)/$(basename "$library")"
cd "$client_dir"
exec env DYLD_INSERT_LIBRARIES="$library" ./steam_osx "$@"
