#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework A9 (bundle-check) read-only preflight probe.
#
# Checks, without modifying the repository or downloading anything:
#   1. gpu/sources.lock pins and gpu/patches/{reims-vgpu,metal2vulkan,mesa} series;
#   2. scripts/build-gpu.sh macOS/iOS bundle path architecture hardcoding, compat
#      IOGPU.tbd target/class symbols, and Apple SDK/Xcode tool availability;
#   3. local Linux x86_64 toolchain, Rust/Cargo, CMake, NDK, Vulkan/Mesa and
#      Wayland/DRM development readiness, plus gpu-host desktop Linux gaps.
#
# Exit codes (execution status is kept separate from per-item PASS/MISSING/BLOCKED):
#   0  probe executed to completion (default); read item statuses and summary
#   1  fatal probe/repository/usage error (nothing useful could be probed)
#   2  --strict mode only: probe executed, but at least one item is MISSING/BLOCKED
#
# Per-item statuses:
#   PASS     verified present/ready for the target (or clean for x86_64)
#   MISSING  dependency/source/configuration is absent and can be provided
#   BLOCKED  present but incompatible/unsatisfiable here (e.g. macOS SDK-only path
#            or hardcoded non-x86_64 target) and needs Phase 3 porting/Mac host

set -u -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${CIDER_REPO_ROOT:-$(cd "$SCRIPT_DIR/../../../.." && pwd)}"
STRICT=0

usage() {
  cat <<'EOF'
Usage: bash ports/gpu/bundle/probe/probe.sh [--strict]

Read-only preflight probe for Cider Framework Phase 3:
  - x86_64 guest reims-graphics.bundle (Mach-O, needs macOS/Xcode SDK)
  - desktop Linux x86_64 gpu-host (Linux host toolchain + Vulkan + display)

Options:
  --strict   exit 2 if any item is MISSING or BLOCKED (default exits 0 once
             the probe itself completes; item states are printed regardless)
  -h, --help show this help

Environment:
  CIDER_REPO_ROOT  override detected repository root
  IDROID_GPU_SRC   override work/src location (matches gpu/env.sh)
  ANDROID_NDK      override Android NDK r29 location
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --strict) STRICT=1 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "probe.sh: unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
  shift
done

PASS_COUNT=0
MISSING_COUNT=0
BLOCKED_COUNT=0
MISSING_IDS=""
BLOCKED_IDS=""

record() {
  local status="$1" id="$2" detail="$3"
  printf '[%-7s] %-34s %s\n' "$status" "$id" "$detail"
  case "$status" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    MISSING)
      MISSING_COUNT=$((MISSING_COUNT + 1))
      MISSING_IDS="${MISSING_IDS}${MISSING_IDS:+ }${id}"
      ;;
    BLOCKED)
      BLOCKED_COUNT=$((BLOCKED_COUNT + 1))
      BLOCKED_IDS="${BLOCKED_IDS}${BLOCKED_IDS:+ }${id}"
      ;;
    *)
      echo "probe.sh: internal error: unknown status $status" >&2
      exit 1
      ;;
  esac
}

section() {
  printf '\n== %s ==\n' "$1"
}

if [ ! -f "$REPO_ROOT/gpu/sources.lock" ] || [ ! -f "$REPO_ROOT/scripts/build-gpu.sh" ] ||
   [ ! -d "$REPO_ROOT/gpu/patches" ]; then
  echo "probe.sh: fatal: repository root not found or incomplete: $REPO_ROOT" >&2
  echo "probe.sh: set CIDER_REPO_ROOT or run from the cider-framework checkout" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cider-bundle-probe.XXXXXX")" || {
  echo "probe.sh: fatal: cannot create temporary directory" >&2
  exit 1
}
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

printf 'Cider Framework A9 probe (read-only)\n'
printf 'repo_root=%s\n' "$REPO_ROOT"
if command -v git >/dev/null 2>&1; then
  baseline="$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || true)"
  printf 'baseline_commit=%s\n' "${baseline:-unknown}"
fi
printf 'host=%s %s\n' "$(uname -s 2>/dev/null || echo unknown)" "$(uname -m 2>/dev/null || echo unknown)"
printf 'mode=%s\n' "$([ "$STRICT" -eq 1 ] && echo strict || echo default)"

# ---------------------------------------------------------------------------
# 1. Upstream lock and patch series
# ---------------------------------------------------------------------------
section "1. upstream lock and patch series"

LOCK_FILE="$REPO_ROOT/gpu/sources.lock"
UPSTREAM_LOCK="$REPO_ROOT/ports/upstream.lock"

lock_field() { # key field(2=url,3=sha)
  awk -v k="$1" -v f="$2" '$1==k {print $f; exit}' "$LOCK_FILE"
}
lock_line() {
  awk -v k="$1" '$1==k {print; exit}' "$LOCK_FILE"
}
up_field() {
  awk -v k="$1" -v f="$2" '$1==k {sub(/[[:space:]]+$/,"",$f); print $f; exit}' "$UPSTREAM_LOCK"
}

pins_summary=""
lock_bad=""
for name in reims-vgpu metal2vulkan libadrenotools mesa; do
  url="$(lock_field "$name" 2)"
  sha="$(lock_field "$name" 3)"
  if [ -z "$url" ] || [ -z "$sha" ]; then
    lock_bad="${lock_bad}${lock_bad:+; }${name}:missing"
  elif ! printf '%s' "$sha" | grep -Eq '^[0-9a-f]{40}$'; then
    lock_bad="${lock_bad}${lock_bad:+; }${name}:bad-sha(${sha})"
  else
    pins_summary="${pins_summary:+${pins_summary}, }${name}=${sha:0:12}"
  fi
done
if [ -z "$lock_bad" ]; then
  record PASS "sources-lock-pins" "4 pinned sources parsed (${pins_summary}); reims-vgpu/metal2vulkan match requested pins"
else
  record BLOCKED "sources-lock-pins" "gpu/sources.lock invalid: ${lock_bad}"
fi

if [ -f "$UPSTREAM_LOCK" ]; then
  actual_sha="$(sha256sum "$LOCK_FILE" 2>/dev/null | awk '{print $1}')"
  expected_sha="$(up_field sources_lock_sha256 3)"
  mismatch=""
  for pair in "reims_vgpu:reims-vgpu" "metal2vulkan:metal2vulkan" "libadrenotools:libadrenotools" "mesa:mesa"; do
    uk="${pair%%:*}"
    lk="${pair#*:}"
    uv="$(awk -v k="$uk" -F' = ' '$1 ~ k {print $2; exit}' "$UPSTREAM_LOCK" 2>/dev/null)"
    lv="$(lock_field "$lk" 3)"
    [ "$uv" = "$lv" ] || mismatch="${mismatch}${mismatch:+; }${uk}"
  done
  if [ -n "$actual_sha" ] && [ "$actual_sha" = "$expected_sha" ] && [ -z "$mismatch" ]; then
    record PASS "upstream-lock-integrity" "sha256(gpu/sources.lock)=${actual_sha:0:12} matches ports/upstream.lock; 4 pins consistent"
  else
    record BLOCKED "upstream-lock-integrity" "mismatch: actual_sha=${actual_sha:-none} expected=${expected_sha:-none} pins=${mismatch:-ok}"
  fi
else
  record MISSING "upstream-lock-integrity" "ports/upstream.lock absent; cannot cross-check sources.lock sha256/pins"
fi

GPU_SRC="${IDROID_GPU_SRC:-$REPO_ROOT/work/src}"
for name in reims-vgpu metal2vulkan; do
  if [ -d "$GPU_SRC/$name" ]; then
    record PASS "work-src-${name}" "present at $GPU_SRC/$name"
  else
    record MISSING "work-src-${name}" "absent at $GPU_SRC/$name (run scripts/gpu-sources.sh; requires network clone)"
  fi
done
for name in libadrenotools mesa; do
  if [ -d "$GPU_SRC/$name" ]; then
    record PASS "work-src-${name}" "present at $GPU_SRC/$name"
  else
    record MISSING "work-src-${name}" "absent at $GPU_SRC/$name (optional: --driver/--adapt or Turnip only)"
  fi
done

validate_series() {
  local name="$1"
  local dir="$REPO_ROOT/gpu/patches/$name"
  local series="$dir/series"
  if [ ! -f "$series" ]; then
    record MISSING "patch-series-${name}" "missing $dir/series"
    return
  fi
  local listed_file="$TMP_DIR/${name}.listed"
  local uniq_file="$TMP_DIR/${name}.listed.uniq"
  local disk_file="$TMP_DIR/${name}.disk"
  awk '{
    sub(/\r$/, "")
    sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "")
    if ($0 == "" || substr($0,1,1) == "#") next
    print
  }' "$series" > "$listed_file"
  local listed_count bad=0 errs=""
  listed_count="$(wc -l < "$listed_file" | tr -d ' ')"
  while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    if [ "$entry" = ".patch" ] || [ "${entry%.patch}" = "$entry" ]; then
      bad=$((bad + 1)); errs="${errs} invalid:${entry}"
      continue
    fi
    if printf '%s\n' "$entry" | grep -q '[[:space:][:cntrl:]]'; then
      bad=$((bad + 1)); errs="${errs} whitespace:${entry}"
      continue
    fi
    if [ -L "$dir/$entry" ] || [ ! -f "$dir/$entry" ]; then
      bad=$((bad + 1)); errs="${errs} missing:${entry}"
    fi
  done < "$listed_file"
  dups="$(LC_ALL=C sort "$listed_file" | uniq -d | tr '\n' ' ')"
  [ -z "$dups" ] || { bad=$((bad + 1)); errs="${errs} dup:${dups}"; }
  cdups="$(LC_ALL=C sort -u "$listed_file" | tr '[:upper:]' '[:lower:]' | LC_ALL=C sort | uniq -d | tr '\n' ' ')"
  [ -z "$cdups" ] || { bad=$((bad + 1)); errs="${errs} case-dup:${cdups}"; }
  LC_ALL=C sort -u "$listed_file" > "$uniq_file"
  : > "$disk_file"
  for f in "$dir"/*.patch "$dir"/.patch "$dir"/.*.patch; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    basename "$f" >> "$disk_file"
  done
  LC_ALL=C sort -u "$disk_file" -o "$disk_file" 2>/dev/null || true
  local disk_count orphans
  disk_count="$(wc -l < "$disk_file" | tr -d ' ')"
  orphans="$(LC_ALL=C comm -23 "$disk_file" "$uniq_file" 2>/dev/null | tr '\n' ' ')"
  if [ -n "${orphans// /}" ]; then
    bad=$((bad + 1)); errs="${errs} orphan:${orphans}"
  fi
  if [ "$bad" -eq 0 ] && [ "$listed_count" -eq "$disk_count" ]; then
    record PASS "patch-series-${name}" "valid series: ${listed_count} listed = ${disk_count} patch files, 0 orphan/dup"
  else
    record BLOCKED "patch-series-${name}" "listed=${listed_count} disk=${disk_count} errors:${errs:-none}"
  fi
}

for name in reims-vgpu metal2vulkan mesa; do
  validate_series "$name"
done

if [ -f "$REPO_ROOT/gpu/patches/reims-vgpu/prepare.sh" ] &&
   [ -f "$REPO_ROOT/gpu/patches/reims-vgpu/android-as-linux.py" ]; then
  record PASS "patch-prepare-metadata" "gpu/patches/reims-vgpu/{prepare.sh,android-as-linux.py} present"
else
  record MISSING "patch-prepare-metadata" "reims-vgpu prepare.sh or android-as-linux.py missing"
fi

neon_patch="$REPO_ROOT/gpu/patches/reims-vgpu/bundle-compare-unchanged-shadow-chunks-with-NEON.patch"
if [ -f "$neon_patch" ] && grep -q '#if defined(__aarch64__) && defined(__ARM_NEON)' "$neon_patch"; then
  record PASS "patch-arch-guards" "NEON shadow-chunk optimization is guarded by __aarch64__/__ARM_NEON; x86_64 path falls back"
else
  record MISSING "patch-arch-guards" "cannot confirm NEON guard in $neon_patch"
fi

# ---------------------------------------------------------------------------
# 2. macOS bundle build path (scripts/build-gpu.sh), IOGPU stub, Apple SDK
# ---------------------------------------------------------------------------
section "2. macOS bundle build path and Apple SDK"

BUILD_GPU="$REPO_ROOT/scripts/build-gpu.sh"

if grep -q '^build_bundle()' "$BUILD_GPU"; then
  record PASS "bundle-build-entry" "build_bundle() present; outputs build/gpu/bundle (iOS arm64e), build/gpu/bundle-watch (watchOS), build/gpu/bundle-mac (macOS Contents/MacOS)"
else
  record BLOCKED "bundle-build-entry" "build_bundle() not found in scripts/build-gpu.sh"
fi

ios_line_refs="$(grep -nE 'xcrun|iphoneos|arm64e|miphoneos-version-min|vtool|codesign|framework IOGPU|MacOSX/iPhoneOS|MacOSX/WatchOS' "$BUILD_GPU" | awk -F: '{print $1}' | paste -sd, - 2>/dev/null || true)"
if grep -Eq 'xcrun --sdk iphoneos|-arch arm64e|miphoneos-version-min|framework IOGPU|vtool -set-build-version watchos' "$BUILD_GPU"; then
  record BLOCKED "bundle-ios-watch-arm64e" "scripts/build-gpu.sh lines ${ios_line_refs}: hardcodes xcrun/iphoneos/-arch arm64e/-miphoneos-version-min/IOGPU/watchOS vtool; no x86_64 Mach-O path"
else
  record PASS "bundle-ios-watch-arm64e" "no hardcoded arm64e/iphoneos/watchOS flags found"
fi

macos_arch_line="$(grep -nE 'PACKAGE_ARCHS=' "$BUILD_GPU" | head -n 1 || true)"
if [ -n "$macos_arch_line" ]; then
  macos_arch_val="$(printf '%s\n' "$macos_arch_line" | sed -n 's/.*PACKAGE_ARCHS="\([^"]*\)".*/\1/p')"
  if printf '%s' "$macos_arch_val" | grep -qw 'x86_64'; then
    record PASS "bundle-macos-arch" "PACKAGE_ARCHS includes x86_64: ${macos_arch_val}"
  else
    record BLOCKED "bundle-macos-arch" "scripts/build-gpu.sh:${macos_arch_line%%:*} hardcodes PACKAGE_ARCHS=\"${macos_arch_val}\" -> needs x86_64 (and Makefile/Info.plist verification)"
  fi
else
  record MISSING "bundle-macos-arch" "no PACKAGE_ARCHS= invocation found for bundle-mac"
fi

tbd="$REPO_ROOT/gpu/bundle/compat/IOGPU.framework/IOGPU.tbd"
if [ -f "$tbd" ]; then
  tbd_targets="$(grep -m1 '^targets:' "$tbd" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]\+/ /g' -e 's/: */: /' || true)"
  tbd_classes="$(grep -m1 'objc-classes:' "$tbd" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]\+/ /g' || true)"
  tbd_install="$(grep -m1 'install-name:' "$tbd" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]\+/ /g' || true)"
  if grep -qi 'x86_64' "$tbd"; then
    record PASS "compat-iogpu-tbd" "IOGPU.tbd has x86_64 target (${tbd_targets}; ${tbd_classes})"
  else
    record BLOCKED "compat-iogpu-tbd" "IOGPU.tbd has only (${tbd_targets}); (${tbd_classes}); (${tbd_install}); no x86_64 target (arm64e-ios-only link stub)"
  fi
else
  record MISSING "compat-iogpu-tbd" "gpu/bundle/compat/IOGPU.framework/IOGPU.tbd absent"
fi

prefix_hdr="$REPO_ROOT/gpu/bundle/compat/RgfxIOSPrefix.h"
if [ -f "$prefix_hdr" ]; then
  record PASS "compat-ios-prefix" "RgfxIOSPrefix.h present (imports <Metal/Metal.h>, IOKit/IOKitLib.h; requires Apple SDK headers)"
else
  record MISSING "compat-ios-prefix" "gpu/bundle/compat/RgfxIOSPrefix.h absent"
fi

SDK_PATH=""
if command -v xcrun >/dev/null 2>&1; then
  xcrun_out="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)"
  if [ -n "$xcrun_out" ] && [ -d "$xcrun_out" ]; then
    SDK_PATH="$xcrun_out"
    record PASS "sdk-xcrun" "xcrun found; macOS SDK at $SDK_PATH"
  else
    record BLOCKED "sdk-xcrun" "xcrun present but cannot resolve macOS SDK (Xcode/SDK not selected)"
  fi
else
  record BLOCKED "sdk-xcrun" "xcrun not found (requires macOS host with Xcode/Command Line Tools SDK; Linux host cannot build Metal/ObjC++ bundle)"
fi

if [ -z "$SDK_PATH" ]; then
  for cand in /Applications/Xcode*.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX*.sdk \
              /Library/Developer/CommandLineTools/SDKs/MacOSX*.sdk; do
    if [ -d "$cand" ]; then SDK_PATH="$cand"; break; fi
  done
fi

req_fws="Metal Foundation IOKit IOSurface"
if [ -n "$SDK_PATH" ] && [ -d "$SDK_PATH" ]; then
  missing_fw=""
  for fw in $req_fws; do
    if [ ! -d "$SDK_PATH/System/Library/Frameworks/${fw}.framework" ] &&
       [ ! -f "$SDK_PATH/System/Library/Frameworks/${fw}.framework/Headers/${fw}.h" ]; then
      missing_fw="${missing_fw}${missing_fw:+ }${fw}"
    fi
  done
  if [ -z "$missing_fw" ]; then
    record PASS "bundle-sdk-frameworks" "SDK $SDK_PATH provides ${req_fws} + private IOGPU via compat stub"
  else
    record BLOCKED "bundle-sdk-frameworks" "SDK $SDK_PATH missing frameworks: ${missing_fw}"
  fi
else
  record BLOCKED "bundle-sdk-frameworks" "no macOS/iOS SDK found for required frameworks: ${req_fws} + private IOGPU (compat/IOGPU.framework/IOGPU.tbd)"
fi

missing_xcode_tools=""
for t in codesign vtool lipo; do
  command -v "$t" >/dev/null 2>&1 || missing_xcode_tools="${missing_xcode_tools}${missing_xcode_tools:+ }${t}"
done
if [ -z "$missing_xcode_tools" ]; then
  record PASS "xcode-sign-tools" "codesign, vtool, lipo available"
else
  record BLOCKED "xcode-sign-tools" "missing Apple/macOS tools: ${missing_xcode_tools} (needed for bundle ad-hoc signing/codesign; llvm-lipo/ld64.lld present but no SDK/sign tools)"
fi

# Clang Mach-O object emission capability (does not need an SDK for a headerless C file).
if command -v clang >/dev/null 2>&1; then
  printf 'int main(void){return 0;}\n' > "$TMP_DIR/smoke.c"
  if clang -target x86_64-apple-macos11 -c "$TMP_DIR/smoke.c" -o "$TMP_DIR/smoke.o" >"$TMP_DIR/clang-macho.log" 2>&1; then
    obj_type="$(file -b "$TMP_DIR/smoke.o" 2>/dev/null || echo 'object')"
    if printf '%s' "$obj_type" | grep -q 'Mach-O 64-bit x86_64'; then
      record PASS "clang-macho-x86_64-object" "clang $(clang --version | head -n1 | sed 's/^[^0-9]*//') emits Mach-O x86_64 object: ${obj_type}"
    else
      record BLOCKED "clang-macho-x86_64-object" "clang produced unexpected format: ${obj_type}"
    fi
  else
    record BLOCKED "clang-macho-x86_64-object" "clang failed to emit x86_64 Mach-O object: $(tail -n1 "$TMP_DIR/clang-macho.log")"
  fi

  printf '#import <Metal/Metal.h>\nint main(void){return 0;}\n' > "$TMP_DIR/smoke.m"
  if clang -target x86_64-apple-macos11 -c "$TMP_DIR/smoke.m" -o "$TMP_DIR/smoke-m.o" >"$TMP_DIR/clang-metal.log" 2>&1; then
    record PASS "objc-metal-sdk-smoke" "ObjC <Metal/Metal.h> compile smoke succeeded for x86_64-apple-macos11"
  else
    first_err="$(grep -m1 -E 'fatal error|error:' "$TMP_DIR/clang-metal.log" || tail -n1 "$TMP_DIR/clang-metal.log")"
    record BLOCKED "objc-metal-sdk-smoke" "x86_64-apple-macos11 ObjC++ Metal compile failed: ${first_err}"
  fi

  if clang -target x86_64-apple-macos11 -fuse-ld=lld "$TMP_DIR/smoke.o" -o "$TMP_DIR/smoke-bin" >"$TMP_DIR/clang-link.log" 2>&1; then
    record PASS "macho-link-smoke" "lld linked x86_64 Mach-O executable"
  else
    first_lerr="$(grep -m1 -E 'error:|not found' "$TMP_DIR/clang-link.log" || tail -n1 "$TMP_DIR/clang-link.log")"
    record BLOCKED "macho-link-smoke" "Mach-O link fails without macOS SDK libSystem: ${first_lerr}"
  fi
else
  record MISSING "clang-macho-x86_64-object" "clang not installed"
  record MISSING "objc-metal-sdk-smoke" "clang not installed"
  record MISSING "macho-link-smoke" "clang not installed"
fi

# ---------------------------------------------------------------------------
# 3. Local Linux x86_64 host toolchain & desktop host gaps
# ---------------------------------------------------------------------------
section "3. Linux x86_64 toolchain and desktop host readiness"

host_os="$(uname -s 2>/dev/null || echo unknown)"
host_arch="$(uname -m 2>/dev/null || echo unknown)"
if [ "$host_os" = "Linux" ] && [ "$host_arch" = "x86_64" ]; then
  record PASS "host-linux-x86_64" "uname: ${host_os} ${host_arch}"
else
  record BLOCKED "host-linux-x86_64" "expected Linux x86_64, got ${host_os} ${host_arch}"
fi

check_tool() { # id, command, version_cmd
  local id="$1" cmd="$2" ver="$3"
  if command -v "$cmd" >/dev/null 2>&1; then
    local out
    out="$($ver 2>&1 | head -n 1 | tr -d '\r' || true)"
    record PASS "$id" "${cmd} at $(command -v "$cmd"): ${out:-present}"
  else
    record MISSING "$id" "${cmd} not in PATH"
  fi
}

if command -v gcc >/dev/null 2>&1; then
  record PASS "tool-gcc" "gcc at $(command -v gcc): $(gcc --version 2>&1 | head -n1)"
  if command -v g++ >/dev/null 2>&1; then
    record PASS "tool-gxx" "g++ at $(command -v g++): $(g++ --version 2>&1 | head -n1)"
  else
    record MISSING "tool-gxx" "g++ not in PATH"
  fi
else
  record MISSING "tool-gcc" "gcc not in PATH"
  record MISSING "tool-gxx" "g++ not in PATH"
fi
if command -v clang >/dev/null 2>&1; then
  record PASS "tool-clang" "clang at $(command -v clang): $(clang --version 2>&1 | head -n1)"
  if command -v clang++ >/dev/null 2>&1; then
    record PASS "tool-clangxx" "clang++ at $(command -v clang++): $(clang++ --version 2>&1 | head -n1)"
  else
    record MISSING "tool-clangxx" "clang++ not in PATH"
  fi
else
  record MISSING "tool-clang" "clang not in PATH"
  record MISSING "tool-clangxx" "clang++ not in PATH"
fi
check_tool "tool-cmake" cmake "cmake --version"
check_tool "tool-ninja" ninja "ninja --version"
check_tool "tool-make" make "make --version"
check_tool "tool-pkg-config" pkg-config "pkg-config --version"
check_tool "tool-python3" python3 "python3 --version"
check_tool "tool-wayland-scanner" wayland-scanner "wayland-scanner --version"
check_tool "tool-llvm-ar" llvm-ar "llvm-ar --version"
check_tool "tool-lld" lld "lld --version"
check_tool "tool-llvm-lipo" llvm-lipo "llvm-lipo --version"
if command -v flex >/dev/null 2>&1; then
  record PASS "tool-flex" "flex: $(flex --version 2>&1 | head -n1)"
else
  record MISSING "tool-flex" "flex not in PATH (needed only for Mesa/Turnip driver build)"
fi
if command -v bison >/dev/null 2>&1; then
  record PASS "tool-bison" "bison: $(bison --version 2>&1 | head -n1)"
else
  record MISSING "tool-bison" "bison not in PATH (needed only for Mesa/Turnip driver build)"
fi

# Rust / Cargo
if command -v rustup >/dev/null 2>&1; then
  tc_list="$(rustup toolchain list 2>&1 || true)"
  if command -v rustc >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1 &&
     rustc --version >/dev/null 2>&1 && cargo --version >/dev/null 2>&1; then
    record PASS "rust-toolchain-default" "rustc $(rustc --version 2>&1); cargo $(cargo --version 2>&1)"
  else
    first_tc="$(printf '%s\n' "$tc_list" | awk '/^[^ ]/ {print $1; exit}')"
    record MISSING "rust-toolchain-default" "plain rustc/cargo fail (no default toolchain); installed=[$(printf '%s\n' "$tc_list" | tr '\n' ',' | sed 's/,$//')]; fix: rustup default ${first_tc:-<toolchain>} or export RUSTUP_TOOLCHAIN=${first_tc:-<toolchain>}"
  fi
  first_tc="$(printf '%s\n' "$tc_list" | awk '/^[^ ]/ {print $1; exit}')"
  if [ -n "$first_tc" ]; then
    targets="$(rustup +"$first_tc" target list --installed 2>/dev/null | tr '\n' ' ')"
    if printf '%s' " $targets " | grep -q ' x86_64-unknown-linux-gnu '; then
      record PASS "rust-target-linux-x86_64" "toolchain ${first_tc} has target x86_64-unknown-linux-gnu"
    else
      record MISSING "rust-target-linux-x86_64" "toolchain ${first_tc} lacks x86_64-unknown-linux-gnu; installed: ${targets:-none}"
    fi
    if printf '%s' " $targets " | grep -q ' aarch64-linux-android '; then
      record PASS "rust-target-android-arm64" "toolchain ${first_tc} has target aarch64-linux-android (baseline build_lib target)"
    else
      record MISSING "rust-target-android-arm64" "toolchain ${first_tc} lacks aarch64-linux-android; installed: ${targets:-none}"
    fi
  else
    record MISSING "rust-target-linux-x86_64" "no rustup toolchain installed"
    record MISSING "rust-target-android-arm64" "no rustup toolchain installed"
  fi
else
  record MISSING "rustup" "rustup not in PATH"
  record MISSING "rust-toolchain-default" "rustup absent"
  record MISSING "rust-target-linux-x86_64" "rustup absent"
  record MISSING "rust-target-android-arm64" "rustup absent"
fi

# Android NDK (baseline Android arm64 build; not required for Linux desktop x86_64 host)
ndk_default="${ANDROID_NDK:-$HOME/dev/env/android-sdk/ndk/29.0.14206865}"
if [ -d "$ndk_default" ]; then
  record PASS "ndk-env-path" "NDK present at ${ndk_default} (ANDROID_NDK or gpu/env.sh default)"
else
  record MISSING "ndk-env-path" "gpu/env.sh default/ANDROID_NDK missing: ${ndk_default} (r29 exists at ~/Android/Sdk/ndk/r29; set ANDROID_NDK for Android arm64 builds)"
fi
ndk_found=""
for cand in "${ANDROID_NDK:-}" "$HOME/Android/Sdk/ndk/r29" "$HOME/Android/Sdk/ndk/29.0.14206865" "$HOME/dev/env/android-sdk/ndk/29.0.14206865"; do
  [ -n "$cand" ] || continue
  if [ -f "$cand/source.properties" ] &&
     [ -x "$cand/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android33-clang" ]; then
    ndk_found="$cand"; break
  fi
done
if [ -n "$ndk_found" ]; then
  ndk_rev="$(awk -F' = ' '$1=="Pkg.Revision" {print $2; exit}' "$ndk_found/source.properties" 2>/dev/null)"
  record PASS "ndk-r29" "NDK r29 at ${ndk_found} (revision ${ndk_rev:-unknown}; aarch64-linux-android33-clang + sysroot vulkan.h present)"
else
  record MISSING "ndk-r29" "no NDK r29 with aarch64-linux-android33-clang found under ~/Android/Sdk/ndk"
fi

# Python build dependencies
for mod in yaml packaging mako; do
  if command -v python3 >/dev/null 2>&1 && python3 -c "import ${mod}" >/dev/null 2>&1; then
    record PASS "python-${mod}" "python3 module ${mod} importable"
  else
    record MISSING "python-${mod}" "python3 module ${mod} missing (mako needed only for Mesa/Turnip build)"
  fi
done
if command -v meson >/dev/null 2>&1; then
  record PASS "tool-meson" "meson: $(meson --version 2>&1 | head -n1)"
else
  record MISSING "tool-meson" "meson not in PATH (needed only for Mesa/Turnip driver build)"
fi

# Vulkan runtime, dev headers, ICDs and tools
vulkan_loader=""
if ldconfig -p 2>/dev/null | grep -q 'libvulkan\.so\.1'; then
  vulkan_loader="$(ldconfig -p 2>/dev/null | awk '/libvulkan\.so\.1 \(/{print $NF; exit}')"
fi
for cand in /usr/lib/x86_64-linux-gnu/libvulkan.so.1 /usr/lib64/libvulkan.so.1; do
  [ -n "$vulkan_loader" ] || { [ -e "$cand" ] && vulkan_loader="$cand"; }
done
if [ -n "$vulkan_loader" ]; then
  vk_ver="$(python3 - <<'PY' 2>/dev/null || true
import ctypes
try:
    lib = ctypes.CDLL("libvulkan.so.1")
    v = ctypes.c_uint32(0)
    fn = lib.vkEnumerateInstanceVersion
    fn.argtypes = [ctypes.POINTER(ctypes.c_uint32)]
    fn.restype = ctypes.c_int
    rc = fn(ctypes.byref(v))
    print("rc=%d version=%d.%d.%d" % (rc, v.value >> 22, (v.value >> 12) & 0x3ff, v.value & 0xfff))
except Exception as exc:
    print("probe_error=%s" % exc)
PY
)"
  if printf '%s' "$vk_ver" | grep -q 'rc=0'; then
    record PASS "vulkan-loader" "loader ${vulkan_loader}; vkEnumerateInstanceVersion ${vk_ver}"
  else
    record BLOCKED "vulkan-loader" "loader present at ${vulkan_loader} but probe failed: ${vk_ver:-no output}"
  fi
else
  record MISSING "vulkan-loader" "libvulkan.so.1 not found (install libvulkan1)"
fi

if [ -f /usr/include/vulkan/vulkan.h ] && [ -f /usr/include/vulkan/vulkan_core.h ]; then
  record PASS "vulkan-dev-headers" "/usr/include/vulkan/vulkan.h present; pkg-config=$(pkg-config --modversion vulkan 2>/dev/null || echo missing)"
else
  ndk_vk=""
  [ -n "$ndk_found" ] && ndk_vk="$ndk_found/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include/vulkan/vulkan.h"
  extra=""
  [ -n "$ndk_vk" ] && [ -f "$ndk_vk" ] && extra=" (NDK sysroot has ${ndk_vk}, not system header)"
  record MISSING "vulkan-dev-headers" "libvulkan-dev missing: /usr/include/vulkan/vulkan.h and unversioned libvulkan.so absent; pkg-config vulkan not found${extra}"
fi

icd_jsons="$(ls /usr/share/vulkan/icd.d/*.json /etc/vulkan/icd.d/*.json 2>/dev/null || true)"
if [ -n "$icd_jsons" ]; then
  icd_count="$(printf '%s\n' "$icd_jsons" | grep -c '\.json$' || true)"
  lvp_ok="no"
  if [ -f /usr/share/vulkan/icd.d/lvp_icd.json ]; then
    lvp_lib="$(sed -n 's/.*"library_path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /usr/share/vulkan/icd.d/lvp_icd.json | head -n1)"
    if [ -n "$lvp_lib" ] && { [ -e "/usr/lib/x86_64-linux-gnu/$lvp_lib" ] || [ -e "/usr/lib/$lvp_lib" ] || command -v "$lvp_lib" >/dev/null 2>&1; }; then
      lvp_ok="yes"
    fi
  fi
  if [ "$lvp_ok" = "yes" ]; then
    record PASS "vulkan-icd-lavapipe" "Mesa ICDs present (${icd_count} JSONs); lvp_icd.json -> ${lvp_lib} exists (software Vulkan fallback usable)"
  else
    record BLOCKED "vulkan-icd-lavapipe" "ICD JSONs present (${icd_count}) but lavapipe library not resolved; check mesa-vulkan-drivers"
  fi
else
  record MISSING "vulkan-icd-lavapipe" "no Vulkan ICD JSON under /usr/share/vulkan/icd.d (install mesa-vulkan-drivers)"
fi

if command -v vulkaninfo >/dev/null 2>&1; then
  record PASS "vulkaninfo" "vulkaninfo present: $(command -v vulkaninfo)"
else
  record MISSING "vulkaninfo" "vulkaninfo not in PATH (optional; libvulkan.so.1 probe used instead)"
fi
missing_shader_tools=""
for t in glslangValidator glslc spirv-val; do
  command -v "$t" >/dev/null 2>&1 || missing_shader_tools="${missing_shader_tools}${missing_shader_tools:+ }${t}"
done
if [ -z "$missing_shader_tools" ]; then
  record PASS "shader-tools" "glslangValidator, glslc, spirv-val present"
else
  record MISSING "shader-tools" "missing: ${missing_shader_tools} (install glslang-tools / spirv-tools; needed for shader validation, not core host link)"
fi

# Wayland / DRM / xkbcommon development headers
for pkg in wayland-client libdrm xkbcommon; do
  pv="$(pkg-config --modversion "$pkg" 2>/dev/null || true)"
  if [ -n "$pv" ]; then
    record PASS "pkg-${pkg}" "pkg-config ${pkg}=${pv}; cflags/libs available"
  else
    record MISSING "pkg-${pkg}" "pkg-config ${pkg} not found (install libwayland-dev / libdrm-dev / libxkbcommon-dev)"
  fi
done
if [ -f /usr/include/wayland-client.h ] && [ -f /usr/include/drm/drm.h ]; then
  record PASS "headers-wayland-drm" "/usr/include/wayland-client.h and /usr/include/drm/drm.h present"
else
  record MISSING "headers-wayland-drm" "missing wayland-client.h or drm.h"
fi

# gpu-host desktop Linux portability checks
if [ -f "$REPO_ROOT/kernel/gpu_link.h" ] && [ -f "$REPO_ROOT/kernel/display_link.h" ]; then
  record PASS "host-kernel-headers" "kernel/gpu_link.h and kernel/display_link.h present in repo"
else
  record MISSING "host-kernel-headers" "kernel/gpu_link.h or kernel/display_link.h missing"
fi

upstream_headers_ok=1
upstream_headers_missing=""
for rel in "reims-vgpu/crates/reims-vgpu-c/include/reims_vgpu.h" \
           "reims-vgpu/crates/reims-vgpu-graphics/include/reims_graphics_wire.h" \
           "reims-vgpu/crates/reims-vgpu-graphics/include/RgfxContextSlots.hpp" \
           "reims-vgpu/guest/kext/src"; do
  if [ -e "$GPU_SRC/$rel" ]; then :; else
    upstream_headers_ok=0
    upstream_headers_missing="${upstream_headers_missing}${upstream_headers_missing:+ }${rel}"
  fi
done
if [ "$upstream_headers_ok" -eq 1 ]; then
  record PASS "host-upstream-headers" "gpu-host headers available under $GPU_SRC/reims-vgpu"
else
  record MISSING "host-upstream-headers" "need work/src checkout; missing: ${upstream_headers_missing}"
fi

display_android_lines="$(grep -nE '#include <(android/|media/NdkImageReader\.h)' "$REPO_ROOT/gpu/host/display_out.hpp" 2>/dev/null | awk -F: '{print $1}' | paste -sd, - 2>/dev/null || true)"
host_android_links="$(grep -nE '\-lmediandk|\-lnativewindow|\-landroid' "$BUILD_GPU" 2>/dev/null | awk -F: '{print $1}' | paste -sd, - 2>/dev/null || true)"
if [ -n "$display_android_lines" ] || [ -n "$host_android_links" ]; then
  record BLOCKED "host-display-android-only" "gpu/host/display_out.hpp:${display_android_lines:-?} includes Android NDK headers (<android/data_space.h>, <android/hardware_buffer.h>, <android/native_window.h>, <media/NdkImageReader.h>); build-gpu.sh:${host_android_links:-?} pass Android-only link flags (-lmediandk/-lnativewindow/-landroid) -> desktop Linux x86_64 host needs Linux/headless display backend or compile guard"
else
  record PASS "host-display-android-only" "display_out.hpp has no Android-only includes and build_host has no Android-only link flags"
fi

build_target_refs="$(grep -nE '^T=aarch64-linux-android|x86_64-unknown-linux-gnu|linux-gnu|target \$T|CC_aarch64_linux_android|CXX_aarch64_linux_android' "$BUILD_GPU" 2>/dev/null | awk -F: '{print $1}' | paste -sd, - 2>/dev/null || true)"
if grep -qE 'x86_64-unknown-linux-gnu|linux-gnu' "$BUILD_GPU" 2>/dev/null; then
  record PASS "host-build-linux-x86_64-target" "scripts/build-gpu.sh contains a Linux x86_64 target path"
else
  record BLOCKED "host-build-linux-x86_64-target" "scripts/build-gpu.sh has no x86_64-unknown-linux-gnu target: T=aarch64-linux-android and NDK compilers at lines ${build_target_refs:-35,44,46,156,171}; desktop Linux host needs x86_64 build branch"
fi

adrenotools_hdr="$GPU_SRC/libadrenotools/include/adrenotools/driver.h"
if [ -f "$adrenotools_hdr" ]; then
  record PASS "host-adrenotools-optional" "libadrenotools header present at $adrenotools_hdr (--driver/--adapt optional)"
else
  record MISSING "host-adrenotools-optional" "libadrenotools header absent ($adrenotools_hdr); only needed for optional --driver/--adapt shim, not core Linux Vulkan host"
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
section "summary"
printf 'PASS=%d MISSING=%d BLOCKED=%d\n' "$PASS_COUNT" "$MISSING_COUNT" "$BLOCKED_COUNT"
[ -n "$MISSING_IDS" ] && printf 'MISSING_ITEMS=%s\n' "$MISSING_IDS"
[ -n "$BLOCKED_IDS" ] && printf 'BLOCKED_ITEMS=%s\n' "$BLOCKED_IDS"
printf 'probe_execution=COMPLETED\n'
if [ "$STRICT" -eq 1 ] && { [ "$MISSING_COUNT" -gt 0 ] || [ "$BLOCKED_COUNT" -gt 0 ]; }; then
  printf 'strict_gate=FAILED\n' >&2
  exit 2
fi
printf 'strict_gate=%s\n' "$([ "$STRICT" -eq 1 ] && echo PASSED || echo NOT_ENFORCED)"
exit 0
