#!/bin/sh
# Command-line installer for skv-shim on macOS and Ubuntu/Linux.
set -eu

REPO="wugren/skv"
RELEASES="https://github.com/$REPO/releases"
VERSION_PATTERN='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

usage() {
    cat <<'EOF'
Usage: install.sh [--version VERSION]

Installs skv-shim from GitHub Releases for macOS (arm64/x86_64) or
Ubuntu/Linux (x86_64). Without --version, the latest stable release is used.
VERSION must use the major.minor.patch format, for example 0.1.0.

Examples:
  curl -fsSL https://raw.githubusercontent.com/wugren/skv/main/packaging/install.sh | sh
  curl -fsSL https://raw.githubusercontent.com/wugren/skv/main/packaging/install.sh | sh -s -- --version 0.1.0
EOF
}

fail() {
    printf 'skv-shim install: %s\n' "$*" >&2
    exit 1
}

validate_version() {
    case "$1" in
        ""|*[!0-9.]*) return 1 ;;
    esac
    printf '%s\n' "$1" | grep -Eq "$VERSION_PATTERN"
}

version=""
version_seen=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || fail "--version requires a value"
            [ "$version_seen" -eq 0 ] || fail "--version may be given only once"
            version=$2
            version_seen=1
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            fail "unknown argument: $1 (run with --help for usage)"
            ;;
    esac
done

if [ "$version_seen" -eq 1 ] && ! validate_version "$version"; then
    fail "invalid version: $version (expected major.minor.patch such as 0.1.0)"
fi

os=$(uname -s) || fail "could not determine operating system"
arch=$(uname -m) || fail "could not determine machine architecture"

case "$os" in
    Darwin)
        case "$arch" in
            arm64|x86_64) platform=macos ;;
            *) fail "unsupported macOS architecture: $arch (requires arm64 or x86_64)" ;;
        esac
        ;;
    Linux)
        [ "$arch" = "x86_64" ] || fail "unsupported Linux architecture: $arch (requires x86_64)"
        platform=ubuntu
        ;;
    *)
        fail "unsupported operating system: $os (supports macOS and Ubuntu Linux)"
        ;;
esac

need() {
    command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

user_service_enabled() {
    # is-enabled can report "disabled" for the vendor link in /usr/lib/systemd/user.
    # Check what the user manager actually loads at login, including local masks.
    wants=$(systemctl --user show --property=Wants --value default.target) || return 1
    case " $wants " in
        *" $1 "*) [ "$(systemctl --user show --property=LoadState --value "$1")" = loaded ] ;;
        *) return 1 ;;
    esac
}

start_user_service() {
    unit=skv-shim.service
    if ! uid=$(id -u) || [ "$uid" = 0 ]; then
        printf 'Skipping user service startup. Check from a regular login: systemctl --user status %s\n' "$unit" >&2
    elif ! command -v systemctl >/dev/null 2>&1 || ! systemctl --user daemon-reload; then
        printf 'Cannot reach the systemd user manager. Check after login: systemctl --user status %s\n' "$unit" >&2
    elif ! user_service_enabled "$unit"; then
        printf 'Cannot confirm login startup. Check: systemctl --user status %s\n' "$unit" >&2
    elif systemctl --user start "$unit" && systemctl --user is-active --quiet "$unit"; then
        printf 'User service active. Starts with your user manager (normally at login). Check: systemctl --user status %s\n' "$unit"
    else
        printf 'User service startup failed. Check: systemctl --user status %s\n' "$unit" >&2
    fi
}

need curl
need mktemp
need sudo
if [ "$platform" = "macos" ]; then
    need installer
    tmpbase=${TMPDIR:-/tmp}
else
    need apt-get
    # A private TMPDIR can prevent _apt from traversing the parent path.
    tmpbase=/tmp
fi

tmpdir=""
cleanup() {
    if [ -n "$tmpdir" ] && [ -d "$tmpdir" ]; then
        rm -rf "$tmpdir"
    fi
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

if [ "$version_seen" -eq 0 ]; then
    url=$(curl -fsSL --proto '=https' --proto-redir '=https' -o /dev/null -w '%{url_effective}' "$RELEASES/latest") ||
        fail "could not resolve the latest skv-shim release"
    url=${url%/}
    tag=${url##*/}
    case "$tag" in
        v*) version=${tag#v} ;;
        *) fail "could not resolve the latest release version from: $url" ;;
    esac
    if ! validate_version "$version"; then
        fail "could not resolve the latest release version from: $url"
    fi
fi

tmpdir=$(mktemp -d "$tmpbase/skv-shim.XXXXXX") || fail "could not create temporary directory"

if [ "$platform" = "macos" ]; then
    asset="skv-shim-${version}.pkg"
    package="$tmpdir/$asset"
    printf 'Downloading %s...\n' "$asset"
    curl -fsSL --proto '=https' --proto-redir '=https' -o "$package" "$RELEASES/download/v$version/$asset" ||
        fail "failed to download $asset for version $version"
    printf 'Installing skv-shim %s (administrator authorization required)...\n' "$version"
    sudo installer -pkg "$package" -target / || fail "skv-shim installation failed"
else
    asset="skv-shim_${version}_amd64.deb"
    package="$tmpdir/$asset"
    printf 'Downloading %s...\n' "$asset"
    curl -fsSL --proto '=https' --proto-redir '=https' -o "$package" "$RELEASES/download/v$version/$asset" ||
        fail "failed to download $asset for version $version"
    # Let _apt read the completed public release without listing or writing the directory.
    chmod 0644 "$package" && chmod 0711 "$tmpdir" || fail "could not make the package readable by _apt"
    printf 'Installing skv-shim %s (administrator authorization required)...\n' "$version"
    sudo apt-get install -y "$package" || fail "skv-shim installation failed"
fi

printf '\n'
printf 'Installed skv-shim %s.\n' "$version"
if [ "$platform" = "ubuntu" ]; then
    start_user_service
fi
printf 'Open a new terminal and run: skv-shim --version\n'
printf 'Connect to your server: skv-shim connect --server-url https://skv.example.invalid --auth-key-stdin\n'
