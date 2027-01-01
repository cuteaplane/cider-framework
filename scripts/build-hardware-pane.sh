#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
sdk="${CIDER_MACOS_SDK:-${CIDER_FULLROOT:-/tmp/mnt/fullroot}/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk}"
out="${1:-$repo/build/hardware}/Cider Hardware.prefPane/Contents"
mkdir -p "$out/MacOS"
bin="$out/MacOS/CiderHardware"
"${CIDER_CLANG:-clang}" -target x86_64-apple-macos15.0 -isysroot "$sdk" \
  -O2 -fobjc-arc -fblocks -bundle -framework Cocoa -framework PreferencePanes \
  -fuse-ld=lld -Wl,-adhoc_codesign "$repo/guest/hardware/CiderHardware.m" -o "$bin"
source "$repo/scripts/macho-bundle.sh"
macho_tool align "$bin"
install -m 0644 "$repo/guest/hardware/Info.plist" "$out/Info.plist"
