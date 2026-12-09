#!/usr/bin/env bash

set -eo pipefail

ANDROID_DIR=./android

cd ../..

# Strip build-machine paths (repo checkout, cargo and rustup homes) from the
# shipped binary so it carries no local usernames or directory layout.
REPO_ROOT="$(pwd)"
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
REMAP_RUSTFLAGS="--remap-path-prefix=$HOME=/home --remap-path-prefix=$REPO_ROOT=/kchat-rust-sdk --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$RUSTUP_HOME_DIR=/rustup"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="$REMAP_RUSTFLAGS"
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="$REMAP_RUSTFLAGS"
# C sources (sqlite, vendored OpenSSL): pass prefix maps through the clang driver
# rather than CFLAGS, since OpenSSL embeds its CFLAGS verbatim in the binary.
export CCC_OVERRIDE_OPTIONS="# +-ffile-prefix-map=$REPO_ROOT=/kchat-rust-sdk +-ffile-prefix-map=$CARGO_HOME_DIR=/cargo +-ffile-prefix-map=$RUSTUP_HOME_DIR=/rustup +-ffile-prefix-map=$HOME=/home"
# Vendored OpenSSL bakes its install prefix (under the target dir) into the
# binary, so build outside the home directory.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/kchat-rust-sdk-target}"
# OpenSSL also records the NDK clang path; reach the NDK through a neutral path.
NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-$(ls -d "${ANDROID_HOME:-$HOME/Library/Android/sdk}"/ndk/* 2>/dev/null | sort -V | tail -1 || true)}}"
if [ -n "$NDK_DIR" ]; then
  ln -sfn "$NDK_DIR" /tmp/kchat-android-ndk
  export ANDROID_NDK_HOME=/tmp/kchat-android-ndk
fi

# Host library extension: .so on Linux, .dylib on macOS, .dll on Windows
case "$(uname -s)" in
  Linux*)   LIB_EXT=.so ;;
  Darwin*)  LIB_EXT=.dylib ;;
  *)        LIB_EXT=.so ;;
esac
LIB_PATH="$CARGO_TARGET_DIR/release/libmls_mobile_sdk_rs${LIB_EXT}"

# Clean
rm -rf $ANDROID_DIR

# Build Rust
cargo build --release -p kchat-mls-uniffi

# Generate Kotlin bindings
cargo run -p kchat-mls-uniffi --bin uniffi-bindgen generate \
  --library "$LIB_PATH" \
  --language kotlin \
  --out-dir "$ANDROID_DIR" \
  --no-format

# Build with cargo-ndk for all targets
cargo ndk \
  --manifest-path ./crates/kchat-mls-uniffi/Cargo.toml \
  -t arm64-v8a \
  -t x86_64 \
  -o "$ANDROID_DIR"/com/kchat/mls/jniLibs \
  build --release
