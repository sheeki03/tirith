#!/usr/bin/env bash
# Point Cargo and cc at the runner's Android NDK for one Rust target.
# Android 15 and later may use 16 KB memory pages. NDK 27 still links for 4 KB,
# so ask for 16 KB here. Such a file also loads on a device with 4 KB pages.
set -euo pipefail

if [[ $# != 1 ]]; then
  echo 'usage: android-toolchain.sh RUST_TARGET' >&2
  exit 2
fi
target=$1
case "$target" in
  aarch64-linux-android|x86_64-linux-android) ;;
  *) echo "unsupported Android target: $target" >&2; exit 2 ;;
esac

# Termux supports Android 7 (API level 24) and later.
api=24
ndk="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:-}}"
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
clang="$bin/${target}${api}-clang"
if [[ ! -x "$clang" || ! -x "$bin/llvm-ar" || ! -x "$bin/llvm-readelf" ]]; then
  echo "::error::Android NDK toolchain not found under '$ndk'"
  exit 1
fi
grep -E '^Pkg\.' "$ndk/source.properties"

lower=${target//-/_}
upper=$(printf '%s' "$lower" | tr '[:lower:]' '[:upper:]')
{
  echo "CC_${lower}=$clang"
  echo "AR_${lower}=$bin/llvm-ar"
  echo "CARGO_TARGET_${upper}_LINKER=$clang"
  echo "CARGO_TARGET_${upper}_RUSTFLAGS=-Clink-arg=-Wl,-z,max-page-size=16384"
  echo "ANDROID_READELF=$bin/llvm-readelf"
} >> "$GITHUB_ENV"
