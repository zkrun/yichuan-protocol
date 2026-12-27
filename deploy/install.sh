#!/bin/sh
# Install or update `ych` for this account from the latest release:
#
#   curl -fsSL https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.sh | sh
#
# It downloads one binary for Linux or macOS (Apple silicon), compares it with SHA256SUMS of the same
# release and puts it in ~/.local/bin. Nothing else is changed and root is not
# needed. Arguments are passed on to the new ych: `… | sh -s -- up`.
#
# YCH_VERSION=v0.2.0 takes that release, YCH_BIN_DIR another directory.
# Released binaries print the address above: keep this file here.
set -eu

say() { echo "ych install: $*" >&2; }
fail() { say "$*"; exit 1; }

fetch() { # URL FILE
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 2 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        fail "needs curl or wget"
    fi
}

# Everything runs from here, so that a download cut short runs nothing.
main() {
    build="build it with: cargo install --locked --git https://github.com/zkrun/yichuan-protocol ych-cli"
    case "$(uname -s)" in
        Linux) os=linux ;;
        Darwin) os=macos ;;
        *) fail "this script is for Linux and macOS; for Windows see https://github.com/zkrun/yichuan-protocol#connect-a-host, elsewhere $build" ;;
    esac
    case "$(uname -m)" in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) fail "no ready-made file for $(uname -m); $build" ;;
    esac
    # A shell under Rosetta on Apple silicon says x86_64.
    if [ "$os" = macos ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then arch=aarch64; fi
    [ "$os-$arch" != macos-x86_64 ] || fail "there is no ready-made file for Intel Macs; $build"
    if command -v sha256sum >/dev/null 2>&1; then
        sum=sha256sum
    elif command -v shasum >/dev/null 2>&1; then
        sum="shasum -a 256"
    else
        fail "needs sha256sum or shasum"
    fi
    file=ych-$os-$arch
    releases=https://github.com/zkrun/yichuan-protocol/releases
    if [ -n "${YCH_DOWNLOAD_BASE:-}" ]; then
        base=$YCH_DOWNLOAD_BASE
    elif [ -n "${YCH_VERSION:-}" ]; then
        base=$releases/download/$YCH_VERSION
    else
        base=$releases/latest/download
    fi
    bin=${YCH_BIN_DIR:-$HOME/.local/bin}

    mkdir -p "$bin"
    tmp=$(mktemp -d "$bin/.ych-install.XXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || fail "cannot download $base/SHA256SUMS"
    fetch "$base/$file" "$tmp/ych" || fail "cannot download $base/$file"
    want=$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
    got=$($sum "$tmp/ych" | cut -d ' ' -f 1)
    [ -n "$want" ] && [ "$want" = "$got" ] || fail "checksum mismatch for $file; nothing was installed"
    chmod 755 "$tmp/ych"
    version=$("$tmp/ych" --version) || fail "$file does not run on this machine; nothing was installed"
    mv -f "$tmp/ych" "$bin/ych"
    rm -rf "$tmp"
    trap - EXIT HUP INT TERM

    say "$version is in $bin/ych"
    found=$(command -v ych || :)
    if [ -z "$found" ]; then
        say "$bin is not in PATH. Call ych by its full path, which works in every shell:"
        say "    $bin/ych --help"
        say "or, in each new shell, first: export PATH=\"$bin:\$PATH\""
    elif [ "$found" != "$bin/ych" ]; then
        say "PATH finds another ych first: $found"
    fi
    if [ $# -gt 0 ]; then
        exec "$bin/ych" "$@" </dev/null
    fi
}

main "$@"
