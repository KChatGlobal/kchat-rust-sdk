#!/usr/bin/env bash
set -euo pipefail

export IPHONEOS_DEPLOYMENT_TARGET="${IOS_DEPLOYMENT_TARGET:-16.0}"
cd "$(dirname "${BASH_SOURCE[0]}")/../crates/kchat-uniffi"

# Strip build-machine paths (repo checkout, cargo and rustup homes) from the
# shipped binary so it carries no local usernames or directory layout.
REPO_ROOT="$(cd ../.. && pwd)"
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
REMAP_RUSTFLAGS="--remap-path-prefix=$HOME=/home --remap-path-prefix=$REPO_ROOT=/kchat-rust-sdk --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$RUSTUP_HOME_DIR=/rustup"
export CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS="-C link-arg=-mios-version-min=16.0 $REMAP_RUSTFLAGS"
export CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUSTFLAGS="-C link-arg=-mios-simulator-version-min=16.0 $REMAP_RUSTFLAGS"
export CARGO_TARGET_X86_64_APPLE_IOS_RUSTFLAGS="-C link-arg=-mios-simulator-version-min=16.0 $REMAP_RUSTFLAGS"
# C sources (sqlite, vendored OpenSSL): pass prefix maps through the clang driver
# rather than CFLAGS, since OpenSSL embeds its CFLAGS verbatim in the binary.
export CCC_OVERRIDE_OPTIONS="# +-ffile-prefix-map=$REPO_ROOT=/kchat-rust-sdk +-ffile-prefix-map=$CARGO_HOME_DIR=/cargo +-ffile-prefix-map=$RUSTUP_HOME_DIR=/rustup +-ffile-prefix-map=$HOME=/home"
# Vendored OpenSSL bakes its install prefix (under the target dir) into the
# binary, so build outside the home directory.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/kchat-rust-sdk-target}"

cargo swift package -y -p "ios@${IPHONEOS_DEPLOYMENT_TARGET%%.*}" --release --lib-type static -n ios
