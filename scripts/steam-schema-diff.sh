#!/usr/bin/env bash
# Differential test of the UserGameStats schema parsers against Steam itself.
#
# 1. Copies the harness source to a Linux host with Steam installed.
# 2. Builds it there as a 32-bit binary (gcc -m32).
# 3. Copies the cached UserGameStatsSchema_*.bin files, plus the synthetic
#    edge-case schemas from synthetic_schemas.py, into a work directory and
#    runs the harness, which loads steamclient.so in its own process and
#    calls Steam's schema loader on each file. Steam is not started.
# 4. Fetches the JSON results and the schema files into a local directory
#    outside both repositories (Valve data is never written into a checkout).
# 5. Runs the ignored comparison tests in steam-protocol and cumulus-core.
#
# Usage: scripts/steam-schema-diff.sh
# Environment:
#   STEAM_SCHEMA_DIFF_REMOTE    ssh host with Steam (required); set to "local"
#                               to run everything on this host
#   STEAM_SCHEMA_DIFF_WORK      work directory on that host (default: a new
#                               private directory, removed at the end)
#   STEAM_SCHEMA_DIFF_STEAM     Steam root on that host (default ~/.local/share/Steam)
#   STEAM_SCHEMA_DIFF_DIR       local result directory (default
#                               ${XDG_CACHE_HOME:-~/.cache}/vapor-forge/steam-schema-diff)
#   CUMULUS_DIR                 Cumulus checkout (default ../cumulus next to this repo);
#                               the Cumulus comparison is skipped when it is missing
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
harness_dir="$repo_dir/scripts/steam-schema-diff"
remote="${STEAM_SCHEMA_DIFF_REMOTE:?set STEAM_SCHEMA_DIFF_REMOTE to an ssh host with Steam, or to local}"
work="${STEAM_SCHEMA_DIFF_WORK:-}"
steam_root="${STEAM_SCHEMA_DIFF_STEAM:-\$HOME/.local/share/Steam}"
local_dir="${STEAM_SCHEMA_DIFF_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/vapor-forge/steam-schema-diff}"
cumulus_dir="${CUMULUS_DIR:-$repo_dir/../cumulus}"

run_host() {
    if [[ "$remote" == local ]]; then
        bash -c "$1"
    else
        ssh "$remote" "$1"
    fi
}

copy_to_host() {
    if [[ "$remote" == local ]]; then
        mkdir -p "$2" && cp "$1" "$2/"
    else
        run_host "mkdir -p '$2'"
        scp -q "$1" "$remote:$2/"
    fi
}

fetch_from_host() {
    mkdir -p "$2"
    if [[ "$remote" == local ]]; then
        rsync -a --delete "$1/" "$2/"
    else
        rsync -a --delete "$remote:$1/" "$2/"
    fi
}

echo "== harness: build and run on $remote"
# The harness is compiled and run from the work directory, so a directory
# with a fixed name in a shared place is not used: another user of the host
# could prepare it.
created_work=
synthetic=
cleanup() {
    [[ -z "$synthetic" ]] || rm -rf "$synthetic"
    [[ -z "$created_work" ]] || run_host "rm -rf '$created_work'" || true
}
trap cleanup EXIT
if [[ -z "$work" ]]; then
    work="$(run_host 'mktemp -d "${TMPDIR:-/tmp}/steam-schema-diff.XXXXXX"')"
    created_work="$work"
fi
copy_to_host "$harness_dir/steam_schema_dump.c" "$work"
synthetic="$(mktemp -d "${TMPDIR:-/tmp}/steam-schema-synthetic.XXXXXX")"
python3 -I "$harness_dir/synthetic_schemas.py" "$synthetic" >/dev/null
run_host "rm -rf '$work/synthetic'"
for file in "$synthetic"/*.bin; do
    copy_to_host "$file" "$work/synthetic"
done
run_host "set -euo pipefail
S=$steam_root
RT=\$S/ubuntu12_32/steam-runtime
cd '$work'
gcc -m32 -O1 -Wall -o steam_schema_dump steam_schema_dump.c -ldl
rm -rf corpus steam
mkdir -p corpus
for cached in \"\$S\"/appcache/stats/UserGameStatsSchema_*.bin; do
    if [ -e \"\$cached\" ] || [ -L \"\$cached\" ]; then
        cp \"\$cached\" corpus/
    fi
done
cp synthetic/*.bin corpus/
export LD_LIBRARY_PATH=\$S/ubuntu12_32:\$RT/i386/lib/i386-linux-gnu:\$RT/i386/usr/lib/i386-linux-gnu:\$RT/lib/i386-linux-gnu:\$RT/usr/lib/i386-linux-gnu
./steam_schema_dump \$S/ubuntu12_32/steamclient.so steam corpus/UserGameStatsSchema_*.bin"

echo "== fetching results into $local_dir"
fetch_from_host "$work/steam" "$local_dir/steam"
fetch_from_host "$work/corpus" "$local_dir/corpus"
echo "$(find "$local_dir/steam" -name '*.json' | wc -l | tr -d ' ') schema files"

status=0
export STEAM_SCHEMA_DIFF_DIR="$local_dir"

echo
echo "== steam-protocol comparison"
if (cd "$repo_dir" && cargo test -q -p vapor-forge-steam-protocol --test steam_schema_diff \
    -- --ignored --nocapture); then
    protocol_result=pass
else
    protocol_result=FAIL
    status=1
fi

cumulus_result=skipped
if [[ -d "$cumulus_dir/crates/core" ]]; then
    echo
    echo "== cumulus-core comparison"
    if (cd "$cumulus_dir" && cargo test -q -p cumulus-core --test steam_schema_diff \
        -- --ignored --nocapture); then
        cumulus_result=pass
    else
        cumulus_result=FAIL
        status=1
    fi
fi

echo
echo "== summary"
echo "steam-protocol: $protocol_result"
echo "cumulus-core:   $cumulus_result"
echo "results:        $local_dir"
exit "$status"
