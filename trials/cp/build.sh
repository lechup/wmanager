#!/bin/sh
# Builds trial F1's Credential Provider (wmtrialcp.cpp) with mingw-w64 (Debian's and Ubuntu's package `mingw-w64`):
# a 64-bit DLL with no runtime of its own to install (libgcc and libstdc++ linked in), and the trial's prompt
# (credprompt.c) beside it. Reproducible: no link time in the files, a fixed image base (ASLR moves it anyway).
# Usage: build.sh <out.dll>
set -eu
here=$(dirname "$0")
link="-Wl,--no-insert-timestamp,--disable-auto-image-base"
x86_64-w64-mingw32-g++ -std=c++17 -O2 -Wall -Wextra -Wno-unused-parameter -shared -municode \
    -static -static-libgcc -static-libstdc++ $link \
    -o "$1" "$here/wmtrialcp.cpp" "$here/wmtrialcp.def" \
    -lole32 -luuid -lshlwapi -ladvapi32 -lcredui -lnetapi32
x86_64-w64-mingw32-gcc -O2 -Wall -municode -static $link \
    -o "$(dirname "$1")/credprompt.exe" "$here/credprompt.c" -lcredui -ladvapi32 -lole32
