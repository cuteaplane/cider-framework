#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 2 task F: builds the guest HAL plug-in (guest/audio: a
# CoreAudio server plug-in) for x86_64 as an independent entry point, separate
# from scripts/build-audio.sh (which targets arm64e against the iPhoneOS SDK).
#
# It reuses the same sources and bundle layout as the macOS arm64e build in
# scripts/build-audio.sh, but pins -arch x86_64 and the MacOSX platform so the
# plug-in can be installed into the session's
# /Library/Audio/Plug-Ins/HAL/iDroidAudio.driver on an Intel guest:
#
#   $OUT/iDroidAudio.driver/Contents/MacOS/iDroidAudio
#   $OUT/iDroidAudio.driver/Contents/Info.plist        (from Info-mac.plist)
#
# Building requires xcrun with a macOS SDK (Xcode / command line tools).  When
# that is missing — for example on a Linux host — the script prints the missing
# items and exits 77 (BLOCKED), so automated checks record BLOCKED, never FAIL.
#
# Output goes to a repository-external directory; nothing is written into the
# source tree.  Override the location with CIDER_AUDIO_HAL_OUT.
set -eu

cd "$(dirname "$0")/../.."   # repository root

SRC="guest/audio/idroid_audio.c"
PLIST="guest/audio/Info-mac.plist"
OUT="${CIDER_AUDIO_HAL_OUT:-/tmp/cider-p2f-hal}"
DRV="$OUT/iDroidAudio.driver"

missing=""

if [ ! -f "$SRC" ]; then
  missing="$missing\n  - source: $SRC"
fi
if [ ! -f "$PLIST" ]; then
  missing="$missing\n  - plist: $PLIST"
fi

if ! command -v xcrun >/dev/null 2>&1; then
  missing="$missing\n  - xcrun (Xcode / command line tools)"
else
  SDK="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)"
  if [ -z "$SDK" ] || [ ! -d "$SDK" ]; then
    missing="$missing\n  - macOS SDK (xcrun --sdk macosx --show-sdk-path returned nothing)"
  fi
fi

if [ -n "$missing" ]; then
  printf '77 BLOCKED: cannot build the x86_64 AudioServerPlugIn; missing:%b\n' "$missing" >&2
  echo "  (this check needs a macOS build host with a macOS SDK; leaving the source tree untouched)" >&2
  exit 77
fi

echo "cider-audio: building x86_64 HAL plug-in -> $DRV"
rm -rf "$DRV"
mkdir -p "$DRV/Contents/MacOS"

# Same flags as the macOS arm64e build in scripts/build-audio.sh, but x86_64.
xcrun -sdk macosx clang -arch x86_64 -mmacosx-version-min=15.0 -O1 -g \
  -Wall -Wno-unused-parameter -bundle \
  -framework CoreFoundation -framework CoreAudio \
  "$SRC" -o "$DRV/Contents/MacOS/iDroidAudio"

rm -rf "$DRV/Contents/MacOS/iDroidAudio.dSYM"

# dyld loads nothing unsigned; any signature does (ad hoc, in the binary).
if command -v codesign >/dev/null 2>&1; then
  codesign -f -s - "$DRV/Contents/MacOS/iDroidAudio" 2>/dev/null || \
    echo "cider-audio: warning: ad-hoc codesign failed" >&2
else
  echo "cider-audio: warning: codesign not found; the plug-in is unsigned" >&2
fi

cp "$PLIST" "$DRV/Contents/Info.plist"

# Report the resulting architecture so the caller can confirm x86_64.
if command -v lipo >/dev/null 2>&1; then
  echo "cider-audio: architecture: $(lipo -archs "$DRV/Contents/MacOS/iDroidAudio" 2>/dev/null)"
fi
ls -l "$DRV/Contents/MacOS" "$DRV/Contents/Info.plist"
echo "cider-audio: built $DRV"
