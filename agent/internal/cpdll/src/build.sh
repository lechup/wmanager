#!/bin/sh
# Builds wmanager-cp.dll, wmanager's Credential Provider (v1.5, part 45b), with mingw-w64's win32 compiler (Debian's
# and Ubuntu's package g++-mingw-w64-x86-64-win32), into agent/internal/cpdll, where wmanager-agent.exe embeds it when built
# with the tag cpdll (tools/build-release.sh; docs/agent.md "The second factor"): a 64-bit DLL with no runtime of its
# own (libgcc and libstdc++ linked in), the same bytes from the same source and compiler (no link time, a fixed image
# base; trial 58). Usage: build.sh [out.dll]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../wmanager-cp.dll}
cxx=${CXX:-x86_64-w64-mingw32-g++-win32}
cd "$here"
"$cxx" -std=c++17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -shared -municode \
    -static -static-libgcc -static-libstdc++ \
    -Wl,--no-insert-timestamp,--disable-auto-image-base,--dynamicbase,--nxcompat,--high-entropy-va \
    -o "$out" wmanager-cp.cpp wmanager-cp.def \
    -lole32 -luuid -lshlwapi -ladvapi32 -lcredui
