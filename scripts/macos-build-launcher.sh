#!/usr/bin/env bash
# Build "Vapor Forge Steam.app", the launcher that starts the macOS Steam
# client with Vapor Forge loaded and keeps it loaded across Steam's restart
# after an update. It also handles steam:// links.
#
# Usage: scripts/macos-build-launcher.sh [--install]
#   --install  copy the app to ~/Applications; opening it the first time
#              makes it the handler for steam:// links
#
# To start Steam with Vapor Forge at login (macOS 13+), run once:
#   ~/Applications/Vapor\ Forge\ Steam.app/Contents/MacOS/VaporForgeSteam --login-item on
# and keep Steam's own "Run Steam when my computer starts" off.
#
# The app runs on Apple silicon and Intel Macs, so the launcher and the
# library are universal. Build the library for both first:
#   cargo build --release -p vapor-forge-audit-loader --target aarch64-apple-darwin
#   cargo build --release -p vapor-forge-audit-loader --target x86_64-apple-darwin
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_dir="$repo_dir/tools/macos-launcher"
libraries=(
	"$repo_dir/target/aarch64-apple-darwin/release/libvapor_forge.dylib"
	"$repo_dir/target/x86_64-apple-darwin/release/libvapor_forge.dylib"
)
out_dir="$repo_dir/target/macos"
app="$out_dir/Vapor Forge Steam.app"
version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$repo_dir/crates/audit-loader/Cargo.toml" | head -n 1)"

install=false
case "${1:-}" in
"") ;;
--install) install=true ;;
*)
	echo "usage: $0 [--install]" >&2
	exit 2
	;;
esac

for library in "${libraries[@]}"; do
	if [ ! -f "$library" ]; then
		echo "library not found: $library" >&2
		exit 1
	fi
done

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
sed "s/@VERSION@/${version:-0.0.0}/g" "$source_dir/Info.plist" >"$app/Contents/Info.plist"
clang -arch arm64 -arch x86_64 -mmacosx-version-min=12.0 -O2 -fobjc-arc -Wall -Werror \
	-framework Cocoa -framework CoreServices -framework ServiceManagement \
	-o "$app/Contents/MacOS/VaporForgeSteam" "$source_dir/main.m"
lipo -create -output "$app/Contents/Resources/libvapor_forge.dylib" "${libraries[@]}"

# Ad-hoc signatures, without the hardened runtime: a hardened launcher would
# lose the DYLD_* variable it hands to the client.
codesign --force --sign - "$app/Contents/Resources/libvapor_forge.dylib"
codesign --force --sign - "$app"
echo "built $app"

if $install; then
	target="$HOME/Applications/Vapor Forge Steam.app"
	mkdir -p "$HOME/Applications"
	rm -rf "$target"
	cp -R "$app" "$target"
	echo "installed $target"
fi
