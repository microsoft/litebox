#! /bin/bash

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

#
# Usage:
#   dev_tools/install_verus.sh [--install-dir $VERUS_INSTALL_DIR] [--build-from-source] [--force]
#   PATH=$PATH:$VERUS_INSTALL_DIR cargo verus xxx

set -euo pipefail
trap 'echo "Error at line $LINENO: $BASH_COMMAND" >&2' ERR

# Verus release version and source revision
VERUS_VERSION=0.2026.11.29.f823b28
VERUS_REV=f823b28ad5034dfc7cd88674241558cf543682e0
VERUS_RUST_VERSION=1.100.0

# Verusfmt version
VERUSFMT_VERSION=v0.7.4

VERUS_INSTALL_DIR="${VERUS_INSTALL_DIR:-$HOME/.cargo/bin}"

TMPDIRS=()

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]

Install Verus release binaries and related tools into $VERUS_INSTALL_DIR by default.

Options:
  --install-dir PATH   Override the installation directory, e.g. "\$PWD/.tools/verus".
  --build-from-source  Fetch the pinned Verus revision and build with Cargo.
  --force              Reinstall even if the expected Verus version is already present.
  -h, --help            Show this help text.

Environment:
  VERUS_INSTALL_DIR  Default destination when --install-dir is not supplied.
EOF
}

cleanup() {
    local tmpdir
    for tmpdir in "${TMPDIRS[@]}"; do
        rm -rf "$tmpdir"
    done
}
trap cleanup EXIT

die() {
    echo "Error: $*" >&2
    exit 1
}

command_exists() {
    command -v "$1" > /dev/null 2>&1
}

require_commands() {
    local cmd
    for cmd in "$@"; do
        command_exists "$cmd" || die "required command not found: $cmd"
    done
}

make_temp_dir() {
    local tmpdir
    tmpdir=$(mktemp -d)
    TMPDIRS+=("$tmpdir")
    TMPDIR=$tmpdir
}

# Parse arguments
FORCE_INSTALL=false
BUILD_FROM_SOURCE=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        --install-dir)
            [ "$#" -gt 1 ] && [ -n "$2" ] || die "--install-dir requires a nonempty path"
            VERUS_INSTALL_DIR=$2
            shift
            ;;
        --build-from-source) BUILD_FROM_SOURCE=true ;;
        --force) FORCE_INSTALL=true ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown argument: $1" ;;
    esac
    shift
done

set_verus_assets() {
    VERUS_ASSETS=(
        "verus"
        "rust_verify"
        "z3"
        "cargo-verus"
        "libverus_builtin.rlib"
        "libvstd.rlib"
        "vstd.vir"
        "version.json"
    )
    local extension
    case "$(uname -s)" in
        Linux) extension=so ;;
        Darwin) extension=dylib ;;
        *) die "unsupported OS: $(uname -s)" ;;
    esac
    VERUS_ASSETS+=(
        "libverus_builtin_macros.$extension"
        "libverus_state_machines_macros.$extension"
    )
}

verus_assets_installed() {
    local asset
    for asset in "${VERUS_ASSETS[@]}"; do
        [ -r "$VERUS_INSTALL_DIR/$asset" ] || return 1
    done
    for asset in verus rust_verify z3 cargo-verus; do
        [ -x "$VERUS_INSTALL_DIR/$asset" ] || return 1
    done
}

# Install the Verus toolchain into the selected directory.
install_verus_assets() {
    local src_dir=$1
    local dst_dir=$2
    mkdir -p "$dst_dir"
    for asset in "${VERUS_ASSETS[@]}"; do
        [ -e "$src_dir/$asset" ] || die "missing Verus asset: $src_dir/$asset"
        echo "Installing $asset to $dst_dir"
        case "$asset" in
            verus|rust_verify|z3|cargo-verus) install -m 755 "$src_dir/$asset" "$dst_dir" ;;
            *) install -m 644 "$src_dir/$asset" "$dst_dir" ;;
        esac
    done
}

verify_verus_assets() {
    local asset
    for asset in "${VERUS_ASSETS[@]}"; do
        [ -r "$VERUS_INSTALL_DIR/$asset" ] || die "installed asset is missing or unreadable: $VERUS_INSTALL_DIR/$asset"
    done
    for asset in verus rust_verify z3 cargo-verus; do
        [ -x "$VERUS_INSTALL_DIR/$asset" ] || die "installed asset is missing or not executable: $VERUS_INSTALL_DIR/$asset"
    done
    "$VERUS_INSTALL_DIR/verus" --version | grep -q "$VERUS_VERSION" \
        || die "installed verus does not report expected version $VERUS_VERSION"
}

# Ensure the Rust toolchain Verus requires is present before any verus invocation
require_commands rustup curl install mktemp sh uname mkdir grep
mkdir -p "$VERUS_INSTALL_DIR"
VERUS_INSTALL_DIR="$(cd "$VERUS_INSTALL_DIR" && pwd -P)"
set_verus_assets
rustup toolchain install "$VERUS_RUST_VERSION" --profile minimal --no-self-update
# Install x86_64-unknown-none target for verus-compatible Rust version
export RUSTUP_TOOLCHAIN=$VERUS_RUST_VERSION
rustup target add x86_64-unknown-none --toolchain "$VERUS_RUST_VERSION"
rustup component add rustfmt --toolchain "$VERUS_RUST_VERSION"

# Install verusfmt
curl --proto '=https' --tlsv1.2 -LsSf "https://github.com/verus-lang/verusfmt/releases/download/$VERUSFMT_VERSION/verusfmt-installer.sh" \
| VERUSFMT_UNMANAGED_INSTALL="$VERUS_INSTALL_DIR" sh

# Skip reinstalling Verus if the correct version is already installed
if ! $FORCE_INSTALL && verus_assets_installed && "$VERUS_INSTALL_DIR/verus" --version 2> /dev/null | grep -q "$VERUS_VERSION"; then
    echo "Verus version $VERUS_VERSION already installed, skipping installation."
    exit 0
fi

# Download and install release binaries
install_prebuilt() {
    require_commands curl install mktemp uname unzip
    ARCH=$(uname -m)
    OS=$(uname -s)
    case "$ARCH" in
        x86_64)        PLATFORM_ARCH="x86" ;;
        aarch64|arm64) PLATFORM_ARCH="arm64" ;;
        *) die "unsupported architecture: $ARCH" ;;
    esac
    case "$OS" in
        Linux)  PLATFORM_OS="linux" ;;
        Darwin) PLATFORM_OS="macos" ;;
        *) die "unsupported OS: $OS" ;;
    esac
    PLATFORM="${PLATFORM_ARCH}-${PLATFORM_OS}"
    ZIPFILE="verus-${VERUS_VERSION}-${PLATFORM}.zip"
    VERUS_RELEASE_URL="https://github.com/verus-lang/verus/releases/download/release/${VERUS_VERSION}/${ZIPFILE}"

    make_temp_dir
    curl --proto '=https' --tlsv1.2 -LsSf "$VERUS_RELEASE_URL" -o "$TMPDIR/$ZIPFILE"
    unzip -q "$TMPDIR/$ZIPFILE" -d "$TMPDIR"
    install_verus_assets "$TMPDIR/verus-$PLATFORM" "$VERUS_INSTALL_DIR"
    verify_verus_assets
}

install_from_source() {
    require_commands git cargo unzip
    make_temp_dir
    local source_dir="$TMPDIR/verus"
    local release_dir="$TMPDIR/release"
    git clone --no-checkout --depth 1 https://github.com/verus-lang/verus.git "$source_dir"
    git -C "$source_dir" fetch --depth 1 origin "$VERUS_REV"
    git -C "$source_dir" checkout --detach FETCH_HEAD

    pushd "$source_dir/source" > /dev/null
    ./tools/get-z3.sh
    rustup component add rust-src rustc-dev llvm-tools-preview --toolchain "$VERUS_RUST_VERSION"
    cargo build --release
    PATH="$PWD/target-verus/release:$PATH" cargo-verus build --release --manifest-path vstd/Cargo.toml
    cargo run --release -p cargo-verus-toolchains --bin create-release -- --output-dir "$release_dir"
    popd > /dev/null

    install_verus_assets "$release_dir" "$VERUS_INSTALL_DIR"
    verify_verus_assets
}

if $BUILD_FROM_SOURCE; then
    install_from_source
else
    install_prebuilt
fi
