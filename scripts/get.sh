#!/usr/bin/env bash
# Download a Vapor Forge release and install it, on Linux or macOS.
#
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/Hintay/vapor-forge/main/scripts/get.sh)" @ install
#
# Run `@ help` for the other commands and options.

set -euo pipefail

REPO=https://github.com/Hintay/vapor-forge
# Global so the EXIT trap still sees it after main returns.
WORK_DIR=""
VERSION=""

# macOS: the launcher app that starts Steam with Vapor Forge loaded.
MAC_APP="Vapor Forge Steam.app"
MAC_LAUNCHER=Contents/MacOS/VaporForgeSteam
MAC_CLIENT="$HOME/Library/Application Support/Steam/Steam.AppBundle/Steam/Contents/MacOS/steam_osx"

usage() {
	cat <<'EOF'
usage: get.sh [command] [--version TAG] [--login-item]

commands:
  install     install or update Vapor Forge (default)
  uninstall   remove Vapor Forge; configuration is kept
  help        show this message

options:
  --version TAG   use the release TAG, such as v0.1.2, instead of the latest
  --login-item    macOS: start Steam with Vapor Forge at login (macOS 13+)
EOF
}

fail() {
	echo "error: $*" >&2
	exit 1
}

latest_version() {
	local url
	# The latest-release page redirects to the tag page of that release.
	url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$REPO/releases/latest") ||
		fail "cannot reach $REPO/releases/latest"
	case "$url" in
	*/releases/tag/*) echo "${url##*/}" ;;
	*) fail "no published release found at $REPO" ;;
	esac
}

# Download release asset $1 into a new work directory.
download() {
	local archive=$1
	WORK_DIR=$(mktemp -d)
	trap 'rm -rf "$WORK_DIR"' EXIT
	echo "Downloading Vapor Forge $VERSION"
	curl -fL --progress-bar -o "$WORK_DIR/$archive" "$REPO/releases/download/$VERSION/$archive" ||
		fail "cannot download $archive"
}

linux_main() {
	local command=$1 archive
	command -v tar >/dev/null 2>&1 || fail "tar is required"
	VERSION=${VERSION:-$(latest_version)}
	archive=vapor-forge-$VERSION-linux.tar.gz
	download "$archive"
	tar -xzf "$WORK_DIR/$archive" -C "$WORK_DIR"
	[ -f "$WORK_DIR/vapor-forge-$VERSION/install.sh" ] || fail "$archive has no install.sh"
	bash "$WORK_DIR/vapor-forge-$VERSION/install.sh" "$command"
}

# The installed launcher app: the existing copy, or a new one in
# ~/Applications.
mac_app_path() {
	if [ -d "/Applications/$MAC_APP" ]; then
		echo "/Applications/$MAC_APP"
	else
		echo "$HOME/Applications/$MAC_APP"
	fi
}

mac_install() {
	local login_item=$1 archive app source
	[ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ] ||
		fail "Vapor Forge for macOS needs a Mac with Apple silicon"
	VERSION=${VERSION:-$(latest_version)}
	archive=vapor-forge-$VERSION-macos-arm64.zip
	download "$archive"
	ditto -x -k "$WORK_DIR/$archive" "$WORK_DIR"
	source="$WORK_DIR/vapor-forge-$VERSION-macos-arm64/$MAC_APP"
	[ -x "$source/$MAC_LAUNCHER" ] || fail "$archive has no $MAC_APP"
	app=$(mac_app_path)
	mkdir -p "$(dirname "$app")"
	# Copy beside the old app first so a failed copy leaves it in place.
	rm -rf "$app.new"
	ditto "$source" "$app.new"
	rm -rf "$app"
	mv "$app.new" "$app"
	echo "Installed $app"
	if $login_item; then
		"$app/$MAC_LAUNCHER" --login-item on ||
			echo "warning: the login item was not set" >&2
		echo "Keep Steam's own \"Run Steam when my computer starts\" turned off."
	fi
	if [ ! -x "$MAC_CLIENT" ]; then
		echo "note: install Steam and start it once before opening $MAC_APP" >&2
	fi
	echo "Quit Steam, then open $MAC_APP to start Steam with Vapor Forge. Use it instead of Steam from now on."
}

mac_uninstall() {
	local app found=false
	for app in "/Applications/$MAC_APP" "$HOME/Applications/$MAC_APP"; do
		[ -d "$app" ] || continue
		found=true
		"$app/$MAC_LAUNCHER" --login-item off >/dev/null 2>&1 || true
		rm -rf "$app"
		echo "Removed $app"
	done
	$found || echo "$MAC_APP is not installed"
	echo "Your configuration in ~/.config/vapor-forge/ is kept. Start Steam from its own app again."
}

main() {
	local command=install login_item=false
	while [ $# -gt 0 ]; do
		case "$1" in
		install | uninstall) command=$1 ;;
		help | -h | --help)
			usage
			return
			;;
		--version)
			[ $# -ge 2 ] || fail "--version needs a release tag"
			VERSION=$2
			shift
			;;
		--version=*) VERSION=${1#--version=} ;;
		--login-item) login_item=true ;;
		*)
			usage >&2
			exit 2
			;;
		esac
		shift
	done

	command -v curl >/dev/null 2>&1 || fail "curl is required"

	case "$(uname -s)" in
	Linux)
		$login_item && fail "--login-item is for macOS"
		linux_main "$command"
		;;
	Darwin)
		if [ "$command" = install ]; then
			mac_install "$login_item"
		else
			mac_uninstall
		fi
		;;
	*) fail "unsupported system $(uname -s); on Windows use get.ps1" ;;
	esac
}

main "$@"
