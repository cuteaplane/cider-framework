#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
sdk="${CIDER_MACOS_SDK:-${CIDER_FULLROOT:-/tmp/mnt/fullroot}/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk}"
out="${1:-$repo/build/hardware}"
mkdir -p "$out"
source "$repo/scripts/macho-bundle.sh"
for api in DisplayServices CoreWiFi; do
  bin="$out/Cider$api.dylib"
  "${CIDER_CLANG:-clang}" -target x86_64-apple-macos15.0 -isysroot "$sdk" \
    -O2 -fobjc-arc -fblocks -dynamiclib -framework Foundation -framework CoreGraphics \
    -F"$sdk/System/Library/PrivateFrameworks" -framework "$api" "-DCIDER_$api" \
    -install_name "/CiderHardware/Cider$api.dylib" -fuse-ld=lld -Wl,-adhoc_codesign \
    "$repo/guest/hardware/CiderHardware.m" -o "$bin"
  macho_tool align-dylib "$bin"
done
