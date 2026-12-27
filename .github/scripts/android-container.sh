#!/usr/bin/env bash
# Test an arm64 Android archive in the Termux container, on an arm64 machine.
#
#   android-container.sh ARCHIVE program|terminal
#
# The container has Android's own C library and linker, but not Android's
# kernel, SELinux rules or app sandbox. `program` tests the program only.
# `terminal` also installs zsh, fish and Python and tests the shell hooks.
set -euo pipefail

if [[ $# != 2 ]]; then
  echo 'usage: android-container.sh ARCHIVE program|terminal' >&2
  exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
archive=$(cd -- "$(dirname -- "$1")" && pwd)/$(basename -- "$1")
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml")
# termux/termux-docker:aarch64 of 2026-12-13
image=termux/termux-docker@sha256:79a8f193dbe58ff951313341e5951588183b3a48debc082395939fdf415f2f32

# Android programs call personality(), which Docker refuses unless the container
# is privileged. The tests still run as an ordinary user in the container.
docker run --rm --privileged \
  -v "$root:/source:ro" -v "$archive:/archive/$(basename "$archive"):ro" \
  "$image" bash /source/.github/scripts/test-android-termux.sh "/archive/$(basename "$archive")" "$version" container "$2"
