#!/usr/bin/env bash
# Runs the C contract test against a real SOCKS5 server from wlbox-testpeer.
#
#   tools/test-c.sh            host build, static library
#   tools/test-c.sh windows    Windows x86_64 DLL via MinGW, run under Wine
#
# The test peer always runs natively; Wine shares the host's loopback.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
target=${1:-host}

case "$target" in
  host)
    lib=$("$root/tools/build-native.sh" archive)
    dir=$(dirname "$lib")
    cc -std=c11 -Wall -Wextra -Werror -pedantic -I"$dir" "$root/tests/c/socks_echo.c" "$lib" \
      -lpthread -ldl -lm -o "$dir/socks_echo"
    runner=()
    program="$dir/socks_echo"
    ;;
  windows)
    lib=$(CC=x86_64-w64-mingw32-gcc "$root/tools/build-native.sh" shared windows/amd64)
    dir=$(dirname "$lib")
    x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -pedantic -I"$dir" "$root/tests/c/socks_echo.c" \
      -L"$dir" -lwlbox -lpthread -o "$dir/socks_echo.exe"
    cp /usr/x86_64-w64-mingw32/bin/libwinpthread-1.dll "$dir/"
    source "$root/tools/wine-env.sh"
    runner=(wine)
    program="$dir/socks_echo.exe"
    ;;
  *) echo "unknown target $target" >&2; exit 2 ;;
esac

peer_dir="$root/.local/native/host-peer"
mkdir -p "$peer_dir"
(cd "$root/native" && go build -o "$peer_dir/wlbox-testpeer" ./tests/testpeer/cmd)
fifo=$(mktemp -u "$root/.local/peer.XXXXXX")
mkfifo "$fifo"
"$peer_dir/wlbox-testpeer" < "$fifo" > "$fifo.out" &
peer=$!
exec 3> "$fifo"
trap 'exec 3>&-; wait $peer 2>/dev/null; rm -f "$fifo" "$fifo.out"' EXIT
for _ in $(seq 100); do [ -s "$fifo.out" ] && break; sleep 0.05; done
desc=$(head -n1 "$fifo.out")
field() { jq -r ".$1" <<< "$desc"; }
split() { local value; value=$(field "$1"); echo "${value%:*}" "${value##*:}"; }
# shellcheck disable=SC2046
"${runner[@]}" "$program" $(split socks) "$(field username)" "$(field password)" $(split tcp_echo) $(split udp_echo)
