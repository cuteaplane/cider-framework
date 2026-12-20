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
