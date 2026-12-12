#!/bin/sh
# Build and run every win32hle selftest, each linked with the whole layer.
#
# On Linux x86 the default is gcc -m32: guest addresses are host addresses
# (flat). HLE_BASED=1, or any macOS host, builds 64-bit instead, with the
# guest's 4 GB as one block in the host (based; guest_mem.c), and
# HLE_MEM_BASE=0x100000000000ull puts that block at a fixed address (the lift's
# RECOMP_MEM_BASE). Needs SDL2 and
# SDL2_ttf for the target (README; on a Mac, Homebrew's sdl2 and sdl2_ttf).
set -eu
cd "$(dirname "$0")"
CORE=$(ls *.c | grep -v _selftest.c)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/hle-selftests.XXXXXX")
echo "Selftest outputs: $TMP"
if [ "$(uname -s)" = Darwin ] || [ "${HLE_BASED:-0}" = 1 ]; then
  CC=${CC:-cc}
  ARCH=${HLE_MEM_BASE:+-DRECOMP_MEM_BASE=$HLE_MEM_BASE}
  INCLUDES=$(pkg-config --cflags sdl2 SDL2_ttf)
  LIBS=$(pkg-config --libs sdl2 SDL2_ttf)
  if [ "$(uname -s)" = Darwin ]; then LIBS="$LIBS -liconv"; fi
else
  CC=${CC:-gcc}
  ARCH=-m32
  INCLUDES=$(PKG_CONFIG_PATH=/usr/lib/i386-linux-gnu/pkgconfig pkg-config --cflags sdl2 SDL2_ttf)
  LIBS=$(PKG_CONFIG_PATH=/usr/lib/i386-linux-gnu/pkgconfig pkg-config --libs sdl2 SDL2_ttf)
fi
FLAGS="-O1 -g -fno-strict-aliasing -DRECOMP_UNALIGNED_SAFE -Wall -Wno-unused-function -Wno-unused-but-set-variable -I../recomp32 -I."
# Build the current core once. Test-only glue stays outside the production *.c
# glob, and explicitly does not claim to test the translated game's C++ EH.
for src in $CORE; do
  $CC $ARCH $FLAGS $INCLUDES -c "$src" -o "$TMP/${src%.c}.o"
done
${AR:-ar} rcs "$TMP/core.a" "$TMP"/*.o
$CC $ARCH $FLAGS -c tests/selftest_support.c -o "$TMP/selftest_support.o"
fail=0
for t in *_selftest.c; do
  exe=$TMP/${t%.c}
  # shellcheck disable=SC2086  # CORE, ARCH and LIBS are lists
  if $CC $ARCH $FLAGS $INCLUDES "$t" "$TMP/selftest_support.o" "$TMP/core.a" $LIBS -lpthread -lm -o "$exe"; then
    if SDL_VIDEODRIVER=dummy SDL_AUDIODRIVER=dummy "$exe" > "$exe.out" 2>&1; then echo "ok    $t"; else echo "FAIL  $t"; tail -5 "$exe.out"; fail=1; fi
  else
    echo "BUILD FAIL  $t"; fail=1
  fi
done
exit $fail
