#!/bin/sh
# Installs csci for the user who runs this, on Linux and macOS, without administrator rights:
#
#   curl -fsSL https://github.com/faalbane/citizen-scientific/releases/latest/download/install.sh | sh
#
# Run it again to get a newer version. To remove csci:  uv tool uninstall citizen-scientific
#
# It downloads the latest release from GitHub, compares it with the release's checksums, and hands it to uv, which keeps it
# apart from everything else that uses Python. If there is no uv, it installs that as well, from uv's own release on GitHub.
#
#   CSCI_VERSION=0.1.0     install this version instead of the latest
#   CSCI_EXTRAS=hub        also install what running a hub takes
#   CSCI_DOWNLOAD=URL      take the files from somewhere else
set -eu

PROJECT=https://github.com/faalbane/citizen-scientific
PYTHON=3.13 # uv finds it or downloads it

# This version of uv, and the digests of its archives. See uv's releases on GitHub.
UV_VERSION=0.14.0
uv_digest() {
    case $1 in
    x86_64-unknown-linux-gnu) echo 5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9 ;;
    x86_64-unknown-linux-musl) echo faea6f7a44be208b108a0356a889cad02491e558920276c8622cf8c9d2caca08 ;;
    aarch64-unknown-linux-gnu) echo 8c02faed8eca1fba99194a9ee56c4795ff78d894bb28559cc2898257d7a88fef ;;
    aarch64-unknown-linux-musl) echo b2e6fd5c9810c7a510850c23d53b673c46c38cbdf88c20c20a4e2f2fcc6c699c ;;
    x86_64-apple-darwin) echo 07fdb9ee2c47f75a690aa112499a47795d16f4d4c6003e1fb039d129a7f75f45 ;;
    aarch64-apple-darwin) echo 9f29a3f22aff771cb5695eb5e3f77e359177e6d09ea0278b0aa3928ec6b63fb1 ;;
    esac
}

say() { printf '%s\n' "$*"; }
fail() {
    printf 'csci was not installed: %s\n' "$*" >&2
    exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }

# fetch URL FILE. Only over an encrypted connection, unless somebody asked for another source by name.
fetch() {
    case $1 in
    https://*) only='=https' ;;
    *) only='=http,https' ;;
    esac
    if have curl; then
        curl --proto "$only" --retry 3 -fsSL -o "$2" "$1"
    elif have wget; then
        wget -q -O "$2" "$1"
    else
        fail "this needs curl or wget."
    fi || fail "$1 could not be downloaded."
}

digest_of() {
    if have sha256sum; then
        sha256sum "$1"
    elif have shasum; then
        shasum -a 256 "$1"
    else
        fail "this needs sha256sum or shasum."
    fi | cut -d ' ' -f 1
}

# check FILE DIGEST NAME
check() {
    found=$(digest_of "$1")
    [ -n "$2" ] && [ "$found" = "$2" ] || fail "$3 is not what its publisher says it should be. Nothing was changed."
}

target() {
    case $(uname -m) in
    x86_64 | amd64) processor=x86_64 ;;
    arm64 | aarch64) processor=aarch64 ;;
    *) fail "csci does not run on $(uname -m) processors." ;;
    esac
    case $(uname -s) in
    Darwin) say "$processor-apple-darwin" ;;
    Linux) if ldd --version 2>&1 | grep -qi musl; then say "$processor-unknown-linux-musl"; else say "$processor-unknown-linux-gnu"; fi ;;
    *) fail "this script is for Linux and macOS. For Windows, see $PROJECT#volunteer" ;;
    esac
}

install_uv() {
    system=$(target)
    say "Installing uv $UV_VERSION, which csci needs, in $programs"
    fetch "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-$system.tar.gz" "$scratch/uv.tar.gz"
    check "$scratch/uv.tar.gz" "$(uv_digest "$system")" "the archive of uv"
    tar -xzf "$scratch/uv.tar.gz" -C "$scratch"
    mkdir -p "$programs"
    for name in uv uvx; do
        mv "$scratch/uv-$system/$name" "$programs/$name.new"
        mv "$programs/$name.new" "$programs/$name"
    done
    uv=$programs/uv
}

# Everything is in functions, so that half a script, from a connection that broke, does nothing.
main() {
    [ -n "${HOME:-}" ] || fail "HOME is not set."
    if [ -n "${CSCI_DOWNLOAD:-}" ]; then
        from=${CSCI_DOWNLOAD%/}
    elif [ -n "${CSCI_VERSION:-}" ]; then
        from=$PROJECT/releases/download/v${CSCI_VERSION#v}
    else
        from=$PROJECT/releases/latest/download
    fi
    scratch=$(mktemp -d)
    trap 'rm -rf "$scratch"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    fetch "$from/SHA256SUMS" "$scratch/SHA256SUMS"
    wheel=$(sed -n 's/^[0-9a-f]\{64\}  \(citizen_scientific-[0-9A-Za-z.]*-py3-none-any\.whl\)$/\1/p' "$scratch/SHA256SUMS")
    [ -n "$wheel" ] || fail "$from is not a release of csci."
    for name in "$wheel" constraints.txt; do
        say "Downloading $name"
        fetch "$from/$name" "$scratch/$name"
        check "$scratch/$name" "$(sed -n "s/^\([0-9a-f]\{64\}\)  $name\$/\1/p" "$scratch/SHA256SUMS")" "$name"
    done

    programs=${UV_TOOL_BIN_DIR:-${XDG_BIN_HOME:-$HOME/.local/bin}}
    if have uv; then
        uv=uv
    elif [ -x "$programs/uv" ]; then
        uv=$programs/uv
    else
        install_uv
    fi

    # The versions of other packages are those with which this release was tested.
    "$uv" tool install --quiet --force --python "$PYTHON" --constraints "$scratch/constraints.txt" \
        "$scratch/$wheel${CSCI_EXTRAS:+[$CSCI_EXTRAS]}" || fail "uv could not install it, see above. An old one may not know how: uv self update"
    programs=$("$uv" tool dir --bin)
    say "Installed $("$programs/csci" --version) in $programs"
    case :$PATH: in
    *:"$programs":*) say "Next:  csci doctor" ;;
    *)
        "$uv" tool update-shell --quiet 2>/dev/null || true
        say "Your shell finds it after you open a new terminal. Until then:  $programs/csci doctor"
        ;;
    esac
}

main
