#!/usr/bin/env bash
# Check that a file is an Android executable that every supported device loads:
# position independent, started by Android's own linker, aligned for 16 KB
# pages, and linked only to libraries that are part of Android.
set -euo pipefail

if [[ $# != 2 ]]; then
  echo 'usage: verify-android-elf.sh FILE RUST_TARGET' >&2
  exit 2
fi
file=$1
case "$2" in
  aarch64-linux-android) machine=AArch64 ;;
  x86_64-linux-android) machine='Advanced Micro Devices X86-64' ;;
  *) echo "unsupported Android target: $2" >&2; exit 2 ;;
esac
readelf=${ANDROID_READELF:-llvm-readelf}

fail() {
  echo "::error::$file: $1"
  exit 1
}

header=$("$readelf" -h "$file")
grep -Eq "Machine: +$machine\$" <<<"$header" || fail "not built for $machine"
grep -Eq 'Type: +DYN ' <<<"$header" || fail 'not a position-independent executable'

segments=$("$readelf" -lW "$file")
grep -Fq '[Requesting program interpreter: /system/bin/linker64]' <<<"$segments" \
  || fail "not started by Android's linker"
loads=0
while read -r alignment; do
  loads=$((loads + 1))
  (( alignment >= 16384 && alignment % 16384 == 0 )) \
    || fail "a segment is aligned to $alignment, not to 16 KB"
done < <(awk '$1 == "LOAD" { print $NF }' <<<"$segments")
(( loads > 0 )) || fail 'no loadable segment found'
grep -Eq '^ *TLS ' <<<"$segments" && awk '$1 == "TLS" { print "TLS alignment " $NF }' <<<"$segments"

dynamic=$("$readelf" -dW "$file")
while read -r library; do
  case "$library" in
    libc.so|libm.so|libdl.so|liblog.so) ;;
    *) fail "needs $library, which Android apps cannot rely on" ;;
  esac
done < <(sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p' <<<"$dynamic")
echo "$file: $2, position independent, $loads segments aligned for 16 KB pages"
