#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# 在桌面 Linux x86_64 宿主机上构建原生 Metal->Vulkan 宿主端（libreims_vgpu.so、reims-vgpu-compile、gpu-host）。
# 依赖：已执行 scripts/gpu-sources.sh reims-vgpu metal2vulkan；宿主机已安装 clang++、cargo/rustc、libvulkan.so.1。
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
RVG="${RVG:-$REPO/work/src/reims-vgpu}"
OUT="${CIDER_GPU_LINUX_OUT:-$REPO/build/gpu-linux}"
TARGET="x86_64-unknown-linux-gnu"

if [[ ! -d "$RVG" ]]; then
  echo "error: missing $RVG (run: bash scripts/gpu-sources.sh reims-vgpu metal2vulkan)" >&2
  exit 1
fi

TOOLCHAIN_FILE="$(mktemp "${TMPDIR:-/tmp}/cider-sdl3-wayland.XXXXXX.cmake")"
trap 'rm -f "$TOOLCHAIN_FILE"' EXIT
cat >"$TOOLCHAIN_FILE" <<'EOF'
set(SDL_X11 OFF CACHE BOOL "" FORCE)
set(SDL_X11_XCURSOR OFF CACHE BOOL "" FORCE)
set(SDL_WAYLAND ON CACHE BOOL "" FORCE)
set(SDL_WAYLAND_LIBDECOR OFF CACHE BOOL "" FORCE)
EOF

(
  cd "$RVG"
  RVG_SDL_ALLOW_WAYLAND_ONLY=1 \
  CMAKE_TOOLCHAIN_FILE="$TOOLCHAIN_FILE" \
  RVG_COMMITTED_METALLIBS=1 \
  RUSTC_BOOTSTRAP=1 \
    cargo rustc --release --target "$TARGET" -p reims-vgpu-c --lib --crate-type cdylib \
      --no-default-features --features vulkan -- -C link-arg=-Wl,-soname,libreims_vgpu.so

  RVG_SDL_ALLOW_WAYLAND_ONLY=1 \
  CMAKE_TOOLCHAIN_FILE="$TOOLCHAIN_FILE" \
  RVG_COMMITTED_METALLIBS=1 \
  RUSTC_BOOTSTRAP=1 \
    cargo build --release --target "$TARGET" -p reims-vgpu-c -p reims-vgpu-vulkan \
      --no-default-features --features reims-vgpu-c/vulkan --bin reims-vgpu-compile
)

mkdir -p "$OUT/bin" "$OUT/lib"
cp -f "$RVG/target/$TARGET/release/libreims_vgpu_c.so" "$OUT/lib/libreims_vgpu.so"
cp -f "$RVG/target/$TARGET/release/reims-vgpu-compile" "$OUT/bin/reims-vgpu-compile"

CXX="${CXX:-clang++}"
"$CXX" -std=c++17 -O2 -g -Wall -Wextra -Wno-unused-parameter \
  -I "$RVG/crates/reims-vgpu-graphics/include" \
  -I "$RVG/crates/reims-vgpu-c/include" \
  -I "$RVG/guest/kext/src" \
  -I "$REPO/kernel" \
  "$REPO/gpu/host/gpu-host.cpp" -o "$OUT/bin/gpu-host" \
  -L "$OUT/lib" -lreims_vgpu -lpthread -ldl \
  -Wl,-rpath,'$ORIGIN/../lib:$ORIGIN'

echo "built $OUT/bin/gpu-host, $OUT/bin/reims-vgpu-compile, $OUT/lib/libreims_vgpu.so"

# 可选：若提供本机 macOS 15+ SDK 路径（CIDER_MACOS_SDK），同时用 clang++ + lld 交叉编译
# 原生 x86_64 Mach-O 版 reims-graphics.bundle（稳定 Metal 3 路径，依赖 RgfxMac15Compat.h）。
if [[ -n "${CIDER_MACOS_SDK:-}" ]]; then
  [[ -d "$CIDER_MACOS_SDK/System/Library/Frameworks/Metal.framework" ]] || {
    echo "error: CIDER_MACOS_SDK=$CIDER_MACOS_SDK 缺少 Metal.framework" >&2
    exit 1
  }
  BUNDLE_SRC="$RVG/guest/bundle"
  COMPAT_DIR="$REPO/gpu/bundle/compat"
  WIRE_INC="$RVG/crates/reims-vgpu-graphics/include"
  KEXT_INC="$RVG/guest/kext/src"
  OBJ_CORE="$OUT/bundle-obj/core"
  OBJ_SHELL="$OUT/bundle-obj/shell"
  rm -rf "$OBJ_CORE" "$OBJ_SHELL"
  mkdir -p "$OBJ_CORE" "$OBJ_SHELL"

  CORE_FILES=(
    RgfxObjectModel RgfxCaps RgfxRingWriter RgfxSerializer RgfxEncoder RgfxWireLayout RgfxRegion
    RgfxReplyReader RgfxLibraryKey RgfxCompletionThread RgfxFunctionConstants RgfxBinaryArchiveFile
    RgfxAirArguments RgfxKnownPipelines RgfxSlabs RgfxIcbSlotTable RgfxLibraryStream
    RgfxMetallibWriter RgfxGLLowering RgfxClMode RgfxLog RgfxFilePages RgfxMemoryShadow RgfxFiles
    RgfxVideoDriver RgfxVideoH264 RgfxVideoH265
  )
  JOBS="${JOBS:-$(nproc)}"
  pids=()
  wait_all() {
    local fail=0 p
    for p in "$@"; do
      wait "$p" || fail=1
    done
    if ((fail)); then
      echo "error: bundle object compilation failed" >&2
      exit 1
    fi
  }
  for name in "${CORE_FILES[@]}"; do
    "$CXX" -target x86_64-apple-macos15.0 -isysroot "$CIDER_MACOS_SDK" \
      -I"$BUNDLE_SRC/src" -I"$WIRE_INC" -I"$KEXT_INC" -I"$COMPAT_DIR" \
      -std=c++20 -O2 -Wno-deprecated-declarations -Wno-availability \
      -c "$BUNDLE_SRC/src/$name.cpp" -o "$OBJ_CORE/$name.o" &
    pids+=("$!")
    if ((${#pids[@]} >= JOBS)); then wait_all "${pids[@]}"; pids=(); fi
  done
  if ((${#pids[@]})); then wait_all "${pids[@]}"; pids=(); fi

  for src in "$BUNDLE_SRC"/src/*.mm; do
    name="$(basename "${src%.*}")"
    "$CXX" -target x86_64-apple-macos15.0 -isysroot "$CIDER_MACOS_SDK" \
      -F"$COMPAT_DIR" -I"$BUNDLE_SRC/src" -I"$WIRE_INC" -I"$KEXT_INC" -I"$COMPAT_DIR" \
      -include "$COMPAT_DIR/RgfxMac15Compat.h" \
      -std=c++20 -fobjc-arc -fobjc-exceptions -O2 \
      -Wno-deprecated-declarations -Wno-availability -Wno-protocol \
      -Wno-incomplete-implementation -Wno-objc-protocol-property-synthesis \
      -c "$src" -o "$OBJ_SHELL/$name.o" &
    pids+=("$!")
    if ((${#pids[@]} >= JOBS)); then wait_all "${pids[@]}"; pids=(); fi
  done
  if ((${#pids[@]})); then wait_all "${pids[@]}"; pids=(); fi

  BUNDLE_OUT="$OUT/reims-graphics.bundle"
  rm -rf "$BUNDLE_OUT"
  mkdir -p "$BUNDLE_OUT/Contents/MacOS"
  "$CXX" -target x86_64-apple-macos15.0 -isysroot "$CIDER_MACOS_SDK" -fuse-ld=lld \
    -fobjc-arc -bundle -undefined dynamic_lookup \
    -F"$COMPAT_DIR" \
    -framework Metal -framework Foundation -framework IOKit -framework IOSurface -framework IOGPU \
    "$OBJ_CORE"/*.o "$OBJ_SHELL"/*.o \
    -o "$BUNDLE_OUT/Contents/MacOS/reims-graphics"
  cp "$BUNDLE_SRC/Info.plist" "$BUNDLE_OUT/Contents/Info.plist"
  WIRE="$(sed -n 's/^#define RGFX_VERSION \([0-9][0-9]*\)$/\1/p' "$WIRE_INC/reims_graphics_wire.h")"
  : > "$BUNDLE_OUT/Contents/wire-version-$WIRE"
  echo "built $BUNDLE_OUT (x86_64 Mach-O, wire $WIRE)"
fi
