#!/usr/bin/env bash
# Compiles the public header as C11 and C++17 for every delivery target with
# clang's own freestanding headers. Catches syntax and declaration problems
# without target SDKs; it does not replace building and linking on a target.
set -euo pipefail
header=$(cd "$(dirname "$0")/../native/include" && pwd)/wlbox.h
targets=(
  x86_64-linux-gnu aarch64-linux-gnu
  x86_64-pc-windows-msvc aarch64-pc-windows-msvc x86_64-w64-windows-gnu
  x86_64-apple-macos11 arm64-apple-macos11
  aarch64-linux-android24 armv7a-linux-androideabi24 x86_64-linux-android24
  arm64-apple-ios15 arm64-apple-ios15-simulator x86_64-apple-ios15-simulator
)
for target in "${targets[@]}"; do
  clang --target="$target" -ffreestanding -fsyntax-only -std=c11 -Wall -Wextra -Werror -pedantic -x c "$header"
  clang --target="$target" -ffreestanding -fsyntax-only -std=c++17 -Wall -Wextra -Werror -pedantic -x c++ "$header"
  echo "ok $target"
done
