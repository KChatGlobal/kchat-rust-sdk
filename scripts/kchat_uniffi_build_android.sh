#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
android_dir="$repo_root/crates/kchat-uniffi/android"
cd "$repo_root"

# Strip build-machine paths (repo checkout, cargo and rustup homes) from the
# shipped binary so it carries no local usernames or directory layout.
REPO_ROOT="$repo_root"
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

case "$(uname -s)" in
  Darwin*) library_extension=dylib ;;
  Linux*) library_extension=so ;;
  *) echo "Unsupported host for kchat-uniffi Android build" >&2; exit 1 ;;
esac

cargo build --release -p kchat-uniffi

cargo run -p kchat-uniffi --bin uniffi-bindgen -- generate \
  --library "$CARGO_TARGET_DIR/release/libkchat_mobile_sdk_rs.$library_extension" \
  --language kotlin \
  --out-dir "$android_dir" \
  --no-format

cargo ndk \
  --manifest-path "$repo_root/crates/kchat-uniffi/Cargo.toml" \
  -t arm64-v8a \
  -t x86_64 \
  -o "$android_dir/com/kchat/sdk/jniLibs" \
  build --release
