#!/usr/bin/env bash
# Builds the native library for one target.
#
#   tools/build-native.sh [archive|shared] [GOOS/GOARCH]
#
# Output: .local/native/<goos>-<goarch>/ with the library and wlbox.h.
# Cross targets need CC pointing at a C compiler for that target.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
mode=${1:-archive}
target=${2:-$(go env GOOS)/$(go env GOARCH)}
goos=${target%/*}
goarch=${target#*/}
out="$root/.local/native/$goos-$goarch"
mkdir -p "$out"

case "$mode/$goos" in
  archive/windows) echo "Windows ships as a DLL; use: shared windows/<arch>" >&2; exit 2 ;;
  archive/*) name=libwlbox.a; buildmode=c-archive ;;
  shared/windows) name=wlbox.dll; buildmode=c-shared ;;
  shared/darwin | shared/ios) name=libwlbox.dylib; buildmode=c-shared ;;
  shared/*) name=libwlbox.so; buildmode=c-shared ;;
  *) echo "unknown mode $mode" >&2; exit 2 ;;
esac

cd "$root/native"
CGO_ENABLED=1 GOOS=$goos GOARCH=$goarch go build \
  -buildmode="$buildmode" -trimpath \
  -tags "$(tr -d '\n' < BUILD_TAGS)" \
  -ldflags "$(tr -d '\n' < LDFLAGS)" \
  -o "$out/$name" ./cabi
rm -f "$out/${name%.*}.h"
cp include/wlbox.h "$out/wlbox.h"

if [ "$goos" = windows ]; then
  # Import libraries listing only the public ABI: libwlbox.dll.a for MinGW,
  # wlbox.lib for MSVC.
  {
    echo "LIBRARY wlbox.dll"
    echo "EXPORTS"
    sed -nE 's/^WLBOX_API .*\b(wlbox_[a-z0-9_]+)\(.*/  \1/p' include/wlbox.h
  } > "$out/wlbox.def"
  case "$goarch" in
    amd64) machine=i386:x86-64 mingw=x86_64-w64-mingw32 ;;
    arm64) machine=arm64 mingw=aarch64-w64-mingw32 ;;
    *) echo "no import library mapping for $goarch" >&2; exit 2 ;;
  esac
  dlltool=${DLLTOOL:-$mingw-dlltool}
  if command -v "$dlltool" > /dev/null; then
    "$dlltool" -d "$out/wlbox.def" -D wlbox.dll -l "$out/libwlbox.dll.a"
  else
    echo "skipping libwlbox.dll.a: $dlltool not found" >&2
  fi
  llvm-dlltool -m "$machine" -d "$out/wlbox.def" -D wlbox.dll -l "$out/wlbox.lib"
fi
echo "$out/$name"
