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
macho_tool() {
  python3 - "$@" <<'PY'
import hashlib
import os
import plistlib
import struct
import sys

PAGE = 4096
PAGE_SHIFT = 12
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_X86_64 = 0x01000007
MH_BUNDLE = 0x8
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
HASH_TYPES = {
    1: ("sha1", 20, "SHA-1"),
    2: ("sha256", 32, "SHA-256"),
}


def fail(message):
    sys.stderr.write(f"cider-audio: error: {message}\n")
    sys.exit(1)


def parse_macho(data):
    if len(data) < 32:
        fail("Mach-O file too short")
    (magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds,
     flags, reserved) = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        fail(f"expected thin 64-bit little-endian Mach-O (0xfeedfacf), got 0x{magic:08x}")
    if cputype != CPU_TYPE_X86_64:
        fail(f"expected x86_64 Mach-O, got cputype 0x{cputype:08x}")
    if filetype != MH_BUNDLE:
        fail(f"expected MH_BUNDLE (8), got filetype {filetype}")
    if 32 + sizeofcmds > len(data):
        fail("load commands extend past end of file")

    offset = 32
    segments = []
    signature = None
    for _ in range(ncmds):
        if offset + 8 > len(data):
            fail("truncated load command")
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        if cmdsize < 8 or (cmdsize & 7) or offset + cmdsize > 32 + sizeofcmds:
            fail(f"invalid load command size {cmdsize} at 0x{offset:x}")
        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                fail("short LC_SEGMENT_64")
            segname = data[offset + 8:offset + 24].split(b"\0", 1)[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, offset + 24)
            segments.append({
                "name": segname,
                "cmd_off": offset,
                "vmaddr": vmaddr,
                "vmsize": vmsize,
                "fileoff": fileoff,
                "filesize": filesize,
            })
        elif cmd == LC_CODE_SIGNATURE:
            if cmdsize < 16:
                fail("short LC_CODE_SIGNATURE")
            dataoff, datasize = struct.unpack_from("<II", data, offset + 8)
            if signature is not None:
                fail("duplicate LC_CODE_SIGNATURE")
            signature = {"cmd_off": offset, "dataoff": dataoff, "datasize": datasize}
        offset += cmdsize
    if offset != 32 + sizeofcmds:
        fail("load command sizes do not match sizeofcmds")
    if not segments:
        fail("no LC_SEGMENT_64 segments")
    if signature is None:
        fail("missing LC_CODE_SIGNATURE (ad-hoc signature required)")
    return {
        "cputype": cputype,
        "cpusubtype": cpusubtype,
        "filetype": filetype,
        "segments": segments,
        "signature": signature,
    }


def validate_segments(data, macho):
    segments = macho["segments"]
    total = len(data)
    for i, seg in enumerate(segments):
        name = seg["name"] or f"segment#{i}"
        if (seg["vmaddr"] % PAGE != 0 or seg["vmsize"] % PAGE != 0 or
                (seg["filesize"] > 0 and seg["fileoff"] % PAGE != 0)):
            fail(f"{name}: unaligned segment (vmaddr=0x{seg['vmaddr']:x} "
                 f"vmsize=0x{seg['vmsize']:x} fileoff=0x{seg['fileoff']:x})")
        if seg["filesize"] > seg["vmsize"]:
            fail(f"{name}: filesize 0x{seg['filesize']:x} exceeds vmsize 0x{seg['vmsize']:x}")
        if seg["fileoff"] + seg["filesize"] > total:
            fail(f"{name}: file range exceeds file size")
        if seg["vmsize"] > 0:
            end = seg["vmaddr"] + seg["vmsize"]
            for prev in segments[:i]:
                if prev["vmsize"] == 0:
                    continue
                prev_end = prev["vmaddr"] + prev["vmsize"]
                if seg["vmaddr"] < prev_end and prev["vmaddr"] < end:
                    fail(f"{name}: overlaps segment {prev['name']}")

    linkedit = next((s for s in segments if s["name"] == "__LINKEDIT"), None)
    if linkedit is None:
        fail("missing __LINKEDIT segment")
    sig = macho["signature"]
    sig_end = sig["dataoff"] + sig["datasize"]
    if sig["datasize"] == 0 or sig_end > total:
        fail("LC_CODE_SIGNATURE range is empty or outside the file")
    if sig["dataoff"] < linkedit["fileoff"] or sig_end > linkedit["fileoff"] + linkedit["filesize"]:
        fail("LC_CODE_SIGNATURE is not contained in __LINKEDIT")


def load_code_directory(data, macho):
    sig = macho["signature"]
    dataoff, datasize = sig["dataoff"], sig["datasize"]
    blob = bytes(data[dataoff:dataoff + datasize])
    if len(blob) < 12:
        fail("code signature superblob too short")
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        fail(f"unexpected signature superblob magic 0x{magic:08x}")
    if length < 12 + count * 8 or length > datasize:
        fail("invalid embedded signature length")

    candidates = []
    for i in range(count):
        slot_type, cd_off = struct.unpack_from(">II", blob, 12 + i * 8)
        if slot_type != 0:
            continue
        if cd_off + 44 > length:
            fail("CodeDirectory offset out of bounds")
        (cd_magic, cd_len, cd_version, cd_flags, hash_off, ident_off,
         n_special, n_code, code_limit) = struct.unpack_from(">IIIIIIIII", blob, cd_off)
        hash_size, hash_type, platform, page_size = struct.unpack_from(">BBBB", blob, cd_off + 36)
        if cd_magic != CSMAGIC_CODEDIRECTORY:
            fail(f"unexpected CodeDirectory magic 0x{cd_magic:08x}")
        if cd_off + cd_len > length or cd_len < 44:
            fail("CodeDirectory extends past signature superblob")
        if hash_type not in HASH_TYPES:
            continue
        hash_name, expected_size, hash_label = HASH_TYPES[hash_type]
        if hash_size != expected_size:
            fail(f"CodeDirectory hashSize {hash_size} does not match {hash_label}")
        if page_size != PAGE_SHIFT:
            fail(f"unsupported CodeDirectory pageSize 2^{page_size} (expected 4096-byte pages)")
        if code_limit == 0 or code_limit > len(data) or code_limit > dataoff:
            fail(f"invalid CodeDirectory codeLimit 0x{code_limit:x}")
        if n_code != (code_limit + PAGE - 1) // PAGE:
            fail(f"CodeDirectory nCodeSlots {n_code} does not match codeLimit 0x{code_limit:x}")
        if hash_off < n_special * hash_size or hash_off + n_code * hash_size > cd_len:
            fail("CodeDirectory hash slots exceed CodeDirectory bounds")
        if ident_off >= cd_len:
            fail("invalid CodeDirectory identifier offset")
        ident_end = blob.find(b"\0", cd_off + ident_off, cd_off + cd_len)
        if ident_end < 0:
            fail("CodeDirectory identifier is not NUL-terminated")
        ident = blob[cd_off + ident_off:ident_end].decode("utf-8", "replace")
        candidates.append({
            "hash_name": hash_name,
            "hash_label": hash_label,
            "hash_size": hash_size,
            "n_code": n_code,
            "code_limit": code_limit,
            "hash_abs": dataoff + cd_off + hash_off,
            "ident": ident,
            "cd_version": cd_version,
            "cd_flags": cd_flags,
        })

    if not candidates:
        fail("no supported CodeDirectory (SHA-256/SHA-1) in code signature")
    # Prefer SHA-256 when both SHA-1 and SHA-256 directories are present.
    candidates.sort(key=lambda c: 0 if c["hash_name"] == "sha256" else 1)
    return candidates[0]


def rehash_signature(data, macho):
    cd = load_code_directory(data, macho)
    hash_fn = getattr(hashlib, cd["hash_name"])
    for i in range(cd["n_code"]):
        start = i * PAGE
        end = min(start + PAGE, cd["code_limit"])
        digest = hash_fn(bytes(data[start:end])).digest()
        at = cd["hash_abs"] + i * cd["hash_size"]
        data[at:at + cd["hash_size"]] = digest
    return cd


def verify_signature(data, macho):
    cd = load_code_directory(data, macho)
    hash_fn = getattr(hashlib, cd["hash_name"])
    for i in range(cd["n_code"]):
        start = i * PAGE
        end = min(start + PAGE, cd["code_limit"])
        digest = hash_fn(bytes(data[start:end])).digest()
        at = cd["hash_abs"] + i * cd["hash_size"]
        stored = bytes(data[at:at + cd["hash_size"]])
        if digest != stored:
            fail(f"code signature page {i} mismatch (stale or invalid ad-hoc signature)")
    return cd


def verify_bundle(driver_dir):
    contents = os.path.join(driver_dir, "Contents")
    plist_path = os.path.join(contents, "Info.plist")
    exe_path = os.path.join(contents, "MacOS", "iDroidAudio")
    if not os.path.isfile(plist_path):
        fail(f"missing Info.plist: {plist_path}")
    if not os.path.isfile(exe_path):
        fail(f"missing driver executable: {exe_path}")
    if not os.access(exe_path, os.X_OK):
        fail(f"driver executable is not executable: {exe_path}")
    try:
        with open(plist_path, "rb") as handle:
            plist = plistlib.load(handle)
    except Exception as exc:  # noqa: BLE001 - report bad plist clearly
        fail(f"invalid Info.plist: {exc}")
    if plist.get("CFBundleExecutable") != "iDroidAudio":
        fail("Info.plist CFBundleExecutable is not iDroidAudio")
    if plist.get("CFBundleIdentifier") != "dev.idroid.audio":
        fail("Info.plist CFBundleIdentifier is not dev.idroid.audio")
    if "MacOSX" not in plist.get("CFBundleSupportedPlatforms", []):
        fail("Info.plist CFBundleSupportedPlatforms does not include MacOSX")
    if not plist.get("CFPlugInFactories"):
        fail("Info.plist has no CFPlugInFactories")
    print("cider-audio: verified bundle layout and Info.plist")


def main():
    if len(sys.argv) < 3:
        fail("usage: macho_tool {align|verify} MACHO | verify-bundle DRIVER")
    mode, path = sys.argv[1], sys.argv[2]
    if mode == "verify-bundle":
        verify_bundle(path)
        return
    if mode not in ("align", "verify"):
        fail(f"unknown mode: {mode}")

    with open(path, "rb") as handle:
        data = bytearray(handle.read())
    macho = parse_macho(data)

    if mode == "align":
        changed = []
        for seg in macho["segments"]:
            if seg["vmsize"] == 0:
                continue
            aligned = (seg["vmsize"] + PAGE - 1) & ~(PAGE - 1)
            if aligned != seg["vmsize"]:
                struct.pack_into("<Q", data, seg["cmd_off"] + 32, aligned)
                changed.append((seg["name"], seg["vmsize"], aligned))
                seg["vmsize"] = aligned
        validate_segments(data, macho)
        rehash_signature(data, macho)
        validate_segments(data, macho)
        cd = verify_signature(data, macho)
        if changed:
            with open(path, "wb") as handle:
                handle.write(data)
            os.chmod(path, 0o755)
            for name, old, new in changed:
                print(f"cider-audio: aligned {name} vmsize 0x{old:x} -> 0x{new:x}")
        else:
            print("cider-audio: Mach-O segments already 4 KiB aligned")
    else:
        validate_segments(data, macho)
        cd = verify_signature(data, macho)

    print(f"cider-audio: verified x86_64 MH_BUNDLE: {len(macho['segments'])} segments, "
          f"ad-hoc {cd['hash_label']} signature valid ({cd['n_code']} pages, "
          f"id={cd['ident']})")


main()
PY
}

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
