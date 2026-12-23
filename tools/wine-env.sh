# Sourced by test scripts: an isolated, quiet Wine prefix under .local/.
# Skips the Mono and Gecko installers, which the tests do not need.
root=${root:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
export WINEPREFIX="$root/.local/wine"
export WINEDEBUG=-all
export WINEDLLOVERRIDES="mscoree,mshtml="
if [ ! -f "$WINEPREFIX/system.reg" ]; then
  mkdir -p "$WINEPREFIX"
  DISPLAY= wineboot --init > /dev/null 2>&1
  wineserver --wait
fi
