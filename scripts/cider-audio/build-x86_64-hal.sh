#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 2 task F: builds the guest HAL plug-in (guest/audio: a
# CoreAudio server plug-in) for x86_64 as an independent entry point, separate
# from scripts/build-audio.sh (which targets arm64e against the iPhoneOS SDK).
#
# It reuses the same sources and bundle layout as the arm64e builds in
# scripts/build-audio.sh, but pins x86_64 / macOS 15.0 so the plug-in can be
# installed into the session's
# /Library/Audio/Plug-Ins/HAL/iDroidAudio.driver on an Intel guest:
#
#   $OUT/iDroidAudio.driver/Contents/MacOS/iDroidAudio
#   $OUT/iDroidAudio.driver/Contents/Info.plist        (from Info-mac.plist)
#
# Two build paths are supported:
#   * Native macOS (xcrun available): xcrun -sdk macosx clang -arch x86_64,
#     ad-hoc codesign, matching the original macOS build path.
#   * Linux x86_64 host: clang + ld64.lld cross-compilation against a user-supplied
#     macOS 15+ SDK.  The SDK is located via CIDER_MACOS_SDK, or falls back to
#     $CIDER_FULLROOT/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk
#     (CIDER_FULLROOT defaults to /tmp/mnt/fullroot), following the same
#     convention as scripts/build-idroid-dns-x86_64.sh and
#     scripts/build-gpu-linux.sh.  No Apple SDK or binary is stored in the tree.
#
# Linux ld64.lld leaves __LINKEDIT's vmsize unaligned, while Cider's Mach-O
# loader requires every segment to be 4 KiB aligned (validate_segments_and_entry
# in ports/arch/x86_64/image/dyld_load.cpp, the same issue handled by
# scripts/build-idroid-dns-x86_64.sh).  After linking with
# -Wl,-adhoc_codesign, the script rounds non-empty segment vmsize fields up to
# 4096 bytes and re-hashes the CodeDirectory page hashes so the embedded ad-hoc
# signature stays valid.  It then verifies the x86_64 MH_BUNDLE headers,
# segment alignment, LC_CODE_SIGNATURE/CodeDirectory hashes, and the bundle
# layout/Info.plist before installing the result.
#
# Building requires a macOS SDK (and either xcrun or clang + ld64.lld + python3).
# When prerequisites are missing the script prints the missing items and exits
# 77 (BLOCKED), so automated checks record BLOCKED, never FAIL.
#
# Output goes to a repository-external directory; nothing is written into the
# source tree.  Override the location with CIDER_AUDIO_HAL_OUT.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."   # repository root

SRC="guest/audio/idroid_audio.c"
PLIST="guest/audio/Info-mac.plist"
OUT="${CIDER_AUDIO_HAL_OUT:-/tmp/cider-p2f-hal}"
DRV="$OUT/iDroidAudio.driver"

missing=""
add_missing() {
  missing="${missing}"$'\n'"  - $1"
}

if [[ ! -f "$SRC" ]]; then
  add_missing "source: $SRC"
fi
if [[ ! -f "$PLIST" ]]; then
  add_missing "plist: $PLIST"
fi

MODE=""
SDK=""
CLANG_BIN=""

if command -v xcrun >/dev/null 2>&1; then
  MODE="native"
  SDK="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)"
  if [[ -z "$SDK" || ! -d "$SDK" ]]; then
    add_missing "macOS SDK (xcrun --sdk macosx --show-sdk-path returned nothing)"
  fi
else
  MODE="cross"
  CLANG_BIN="${CIDER_CLANG:-${CC:-clang}}"
  if ! command -v "$CLANG_BIN" >/dev/null 2>&1; then
    add_missing "clang (Linux cross compiler; set CIDER_CLANG or CC)"
  fi

  # Locate macOS SDK (prefer CIDER_MACOS_SDK, then the read-only merged root's
  # Command line tools SDK, same fallback as build-idroid-dns-x86_64.sh).
  SDK="${CIDER_MACOS_SDK:-}"
  if [[ -z "$SDK" ]]; then
    FR="${CIDER_FULLROOT:-/tmp/mnt/fullroot}"
    for cand in \
      "$FR/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk" \
      "$FR/Library/Developer/CommandLineTools/SDKs/MacOSX15.sdk"; do
      if [[ -d "$cand" ]]; then
        SDK="$cand"
        break
      fi
    done
  fi
  if [[ -z "$SDK" || ! -d "$SDK" ]]; then
    if [[ -n "$SDK" ]]; then
      add_missing "macOS 15+ SDK at CIDER_MACOS_SDK=$SDK (not a directory)"
    else
      add_missing "macOS 15+ SDK (set CIDER_MACOS_SDK or mount CIDER_FULLROOT; looked under $FR/Library/Developer/CommandLineTools/SDKs)"
    fi
  elif [[ ! -d "$SDK/System/Library/Frameworks/CoreAudio.framework" ||
          ! -d "$SDK/System/Library/Frameworks/CoreFoundation.framework" ]]; then
    add_missing "SDK CoreAudio/CoreFoundation frameworks (SDK: $SDK)"
  fi

  if ! command -v ld64.lld >/dev/null 2>&1; then
    add_missing "ld64.lld (LLVM lld Mach-O linker; needed for clang -fuse-ld=lld)"
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    add_missing "python3 (Mach-O segment alignment/signature verification)"
  fi
fi

if [[ -n "$missing" ]]; then
  printf '77 BLOCKED: cannot build the x86_64 AudioServerPlugIn; missing:%s\n' "$missing" >&2
  if [[ "$MODE" == "cross" ]]; then
    echo "  (this check needs a macOS 15+ SDK (CIDER_MACOS_SDK or CIDER_FULLROOT), clang, ld64.lld and python3 on Linux; leaving the source tree untouched)" >&2
  else
    echo "  (this check needs a macOS build host with a macOS SDK; leaving the source tree untouched)" >&2
  fi
  exit 77
fi

# Mach-O helper: align/post-process and verify the thin x86_64 bundle.
# Modes: align <macho> | verify <macho> | verify-bundle <driver-dir>
source scripts/macho-bundle.sh

mkdir -p "$OUT"
STAGE="$(mktemp -d "$OUT/.iDroidAudio.driver.XXXXXX")"
cleanup() {
  rm -rf "$STAGE"
}
trap cleanup EXIT
mkdir -p "$STAGE/Contents/MacOS"
BIN="$STAGE/Contents/MacOS/iDroidAudio"

if [[ "$MODE" == "native" ]]; then
  echo "cider-audio: building x86_64 HAL plug-in (native xcrun) -> $DRV"
  # Same flags as the macOS arm64e build in scripts/build-audio.sh, but x86_64.
  xcrun -sdk macosx clang -arch x86_64 -mmacosx-version-min=15.0 -O1 -g \
    -Wall -Wno-unused-parameter -bundle \
    -framework CoreFoundation -framework CoreAudio \
    "$SRC" -o "$BIN"
  rm -rf "$BIN.dSYM"

  # dyld loads nothing unsigned; any signature does (ad hoc, in the binary).
  if command -v codesign >/dev/null 2>&1; then
    codesign -f -s - "$BIN" 2>/dev/null || \
      echo "cider-audio: warning: ad-hoc codesign failed" >&2
  else
    echo "cider-audio: warning: codesign not found; the plug-in is unsigned" >&2
  fi
else
  echo "cider-audio: cross-building x86_64 HAL plug-in (clang + ld64.lld, SDK: $SDK) -> $DRV"
  "$CLANG_BIN" \
    -target x86_64-apple-macos15.0 \
    -isysroot "$SDK" \
    -O1 -g -Wall -Wno-unused-parameter -bundle \
    -framework CoreFoundation -framework CoreAudio \
    -fuse-ld=lld -Wl,-adhoc_codesign \
    "$SRC" -o "$BIN"
  rm -rf "$BIN.dSYM"

  # Fix Linux ld64.lld's unaligned __LINKEDIT vmsize and keep the ad-hoc
  # signature consistent, then verify the bundle slice.
  macho_tool align "$BIN"
fi

cp "$PLIST" "$STAGE/Contents/Info.plist"
chmod 0755 "$STAGE" "$STAGE/Contents" "$STAGE/Contents/MacOS" "$BIN"
chmod 0644 "$STAGE/Contents/Info.plist"

if [[ "$MODE" == "cross" ]]; then
  macho_tool verify-bundle "$STAGE"
fi

rm -rf "$DRV"
mv "$STAGE" "$DRV"
trap - EXIT

# Report the resulting architecture so the caller can confirm x86_64.
if command -v lipo >/dev/null 2>&1; then
  echo "cider-audio: architecture: $(lipo -archs "$DRV/Contents/MacOS/iDroidAudio" 2>/dev/null)"
elif command -v llvm-lipo >/dev/null 2>&1; then
  echo "cider-audio: architecture: $(llvm-lipo -archs "$DRV/Contents/MacOS/iDroidAudio" 2>/dev/null | tr -d '[:space:]')"
fi
ls -l "$DRV/Contents/MacOS" "$DRV/Contents/Info.plist"
echo "cider-audio: built $DRV"
