#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Boot the real macOS 27.2.1 ARM64e root with Cider's ARM64e runtime inside a
# private bwrap user namespace. The source root stays read-only; all guest
# writes go to a tmpfs overlay (upper/work under /tmp), which is also what lets
# launchd/WindowServer modify the system without touching the root. Extra
# --extra-lower layers (e.g. work/partial-extra) are overlaid below the main
# root, so a root copy that is still streaming can boot from those layers.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIDER="${CIDER_BIN:-$REPO_ROOT/build/arm64-jit/upstream/cider}"
ROOT="${CIDER_MACOS_ROOT:-/run/media/cuteaplane/Data/unrosetta2-macos27/root}"
GPU_HOST="${CIDER_GPU_HOST:-$REPO_ROOT/build/gpu-linux/bin/gpu-host}"
# The host's root copy might still be streaming from adb; allow a caller to
# point at any complete macOS 27 ARM64e root.
STATE="${CIDER_STATE_DIR:-}"
TIMEOUT="${CIDER_TIMEOUT:-90}"
ENABLE_GPU=1
GPU_DIRECT=0
ENABLE_NET=0
TRACE=0
SURFACE_RAM="${CIDER_GPU_SURFACE_RAM:-1024}"
PANEL_SPEC="${CIDER_PANEL_SIZE:-}"
PANEL_MODE=""
REFRESH_HZ="${CIDER_REFRESH_HZ:-}"
BUNDLE="${CIDER_ARM64E_BUNDLE:-$REPO_ROOT/work/arm64e-root-extras/reims-graphics.bundle}"
EXTRA_CIDER=()
EXTRA_LOWERS=()
APFS_FWPREP=""
LAUNCHD_ARGS=()

# Parses WxH or WxH@PPI (the same syntax as Cider's --panel option) and keeps
# the bare WxH geometry for gpu-host's --mode.
parse_panel_spec() {
  local spec="$1" geometry w h ppi
  geometry="${spec%%@*}"
  if [[ ! "$geometry" =~ ^([0-9]{1,4})x([0-9]{1,4})$ ]]; then
    return 1
  fi
  w=$((10#${BASH_REMATCH[1]}))
  h=$((10#${BASH_REMATCH[2]}))
  if (( w < 320 || w > 7680 || h < 200 || h > 4320 )); then
    return 1
  fi
  if [[ "$spec" == *@* ]]; then
    ppi="${spec#*@}"
    [[ "$ppi" =~ ^[0-9]{1,4}$ ]] || return 1
    if (( 10#$ppi < 120 || 10#$ppi > 1000 )); then
      return 1
    fi
  fi
  PANEL_MODE="$geometry"
  return 0
}

usage() {
  cat <<'EOF'
usage: run-macos27-arm64e-desktop.sh [options] [-- extra launchd args]
  --root DIR       macOS 27 ARM64e root to overlay read-only
                   (default /run/media/cuteaplane/Data/unrosetta2-macos27/root)
  --state DIR      persistent tmpfs state dir (must be on a writable tmpfs)
  --cider PATH     Cider ARM64e binary (default build/arm64-jit/upstream/cider)
  --gpu HOST       gpu-host binary
  --gpu-direct     start gpu-host with a native Wayland/Vulkan window
                   (--display direct:<panel socket>) and pass --panel/--refresh
                   to Cider; Cider uses a private session dir when possible
  --no-gpu         boot launchd without starting gpu-host (disables --gpu-direct)
  --panel-size SPEC  guest panel WxH or WxH@PPI (default 1440x900 for --gpu-direct)
  --refresh HZ     guest display refresh rate (15..240; default: guest default)
  --extra-lower DIR  additional read-only overlay lower layer, repeatable;
                   placed before the main root and searched for required files
                   (e.g. --extra-lower work/partial-extra)
  --apfs-media FWPREP  use this fwprep to add missing synthesized APFS media
                   to a legacy Mac registry in a private overlay layer
  --net            share host network (default: unshare-net)
  --trace          enable UNROSETTA2_TRACE_SYSCALLS=1 in boot log
  --timeout SEC    wall timeout for the boot (default 90; 0 disables)
  --log SPEC       pass --log to Cider (trap,missing,load,vm,path,enter,...)
  --               remaining arguments passed after /sbin/launchd
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --root) ROOT="$2"; shift 2 ;;
    --state) STATE="$2"; shift 2 ;;
    --cider) CIDER="$2"; shift 2 ;;
    --gpu) GPU_HOST="$2"; shift 2 ;;
    --gpu-direct) ENABLE_GPU=1; GPU_DIRECT=1; shift ;;
    --no-gpu) ENABLE_GPU=0; GPU_DIRECT=0; shift ;;
    --panel-size)
      [[ $# -ge 2 && -n "$2" ]] || { echo "ERROR: --panel-size requires WxH[@PPI]" >&2; exit 2; }
      PANEL_SPEC="$2"; shift 2 ;;
    --refresh)
      [[ $# -ge 2 && -n "$2" ]] || { echo "ERROR: --refresh requires HZ" >&2; exit 2; }
      REFRESH_HZ="$2"; shift 2 ;;
    --extra-lower)
      [[ $# -ge 2 && -n "$2" ]] || { echo "ERROR: --extra-lower requires a directory" >&2; exit 2; }
      EXTRA_LOWERS+=("$2"); shift 2 ;;
    --apfs-media)
      [[ $# -ge 2 && -n "$2" ]] || { echo "ERROR: --apfs-media requires fwprep" >&2; exit 2; }
      APFS_FWPREP="$2"; shift 2 ;;
    --net) ENABLE_NET=1; shift ;;
    --trace) TRACE=1; shift ;;
    --timeout) TIMEOUT="$2"; shift 2 ;;
    --log) EXTRA_CIDER+=(--log "$2"); shift 2 ;;
    --) shift; LAUNCHD_ARGS=("$@"); break ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -x "$CIDER" ]] || { echo "ERROR: Cider binary not executable: $CIDER" >&2; exit 2; }
[[ -d "$ROOT" ]] || { echo "ERROR: macOS root not found: $ROOT" >&2; exit 2; }
ROOT="$(cd "$ROOT" && pwd -P)" || { echo "ERROR: cannot resolve macOS root: $ROOT" >&2; exit 2; }

resolved_lowers=()
for layer in "${EXTRA_LOWERS[@]}"; do
  [[ -d "$layer" ]] || { echo "ERROR: extra lower layer not found: $layer" >&2; exit 2; }
  resolved_lower="$(cd "$layer" && pwd -P)" ||
    { echo "ERROR: cannot resolve extra lower layer: $layer" >&2; exit 2; }
  resolved_lowers+=("$resolved_lower")
done
EXTRA_LOWERS=("${resolved_lowers[@]}")

if [[ "$GPU_DIRECT" == "1" && -z "$PANEL_SPEC" ]]; then
  PANEL_SPEC=1440x900
fi
if [[ -n "$PANEL_SPEC" ]]; then
  parse_panel_spec "$PANEL_SPEC" || {
    echo "ERROR: invalid --panel-size: $PANEL_SPEC (expected WxH or WxH@PPI)" >&2
    exit 2
  }
fi
if [[ -n "$REFRESH_HZ" ]]; then
  if [[ ! "$REFRESH_HZ" =~ ^[0-9]{1,3}$ ]] ||
     (( 10#$REFRESH_HZ < 15 || 10#$REFRESH_HZ > 240 )); then
    echo "ERROR: invalid --refresh: $REFRESH_HZ (expected 15..240)" >&2
    exit 2
  fi
fi

searched_layers=("$ROOT" "${EXTRA_LOWERS[@]}")
for need in /usr/lib/dyld /sbin/launchd; do
  found=0
  for layer in "${searched_layers[@]}"; do
    if [[ -e "$layer$need" ]]; then
      found=1
      break
    fi
  done
  if [[ "$found" != "1" ]]; then
    echo "ERROR: lower layers incomplete (missing $need); searched: ${searched_layers[*]}" >&2
    echo "       (if the root copy is still streaming, pass --extra-lower work/partial-extra)" >&2
    exit 2
  fi
done

if [[ -z "$STATE" ]]; then
  STATE="$(mktemp -d /tmp/cider-arm64e-XXXXXX)"
else
  mkdir -p "$STATE"
fi
STATE="$(cd "$STATE" && pwd -P)" || { echo "ERROR: cannot resolve state dir: $STATE" >&2; exit 2; }
mkdir -p "$STATE/upper" "$STATE/work" "$STATE/view" "$STATE/tmp" \
         "$STATE/logs" "$STATE/sockets"
# work must be empty for overlayfs.
rm -rf "$STATE/work"/* 2>/dev/null || true
chmod 0700 "$STATE"
# The overlay root gets its attributes from upperdir; 0755 keeps the guest /
# traversable and passes the ARM64e session root mode check (no group/other w).
chmod 0755 "$STATE/upper"

# StorageKit needs a separate whole medium for each APFS container. Keep the
# prepared registry out of both the source root and the persistent upperdir.
media_layer=""
if [[ -n "$APFS_FWPREP" ]]; then
  registry=System/Library/Caches/idroid/registry.bin
  if [[ -e "$STATE/upper/$registry" || -L "$STATE/upper/$registry" ]]; then
    echo "ERROR: existing upper registry would shadow --apfs-media, use a fresh --state" >&2
    exit 2
  fi
  media_layer=$(mktemp -d "$STATE/apfs-media-XXXXXX")
  mkdir -p "$media_layer/${registry%/*}"
  "$APFS_FWPREP" registry -mac-apfs-media "$ROOT/$registry" "$media_layer/$registry"
fi

# With --gpu-direct, give Cider a prepared private session directory so it can
# bind --panel-socket (which cli.cpp only accepts with --session-dir). When the
# state dir itself is named cider-*, it doubles as the session dir and the
# panel socket stays at $STATE/sockets/panel.sock; otherwise use a child dir.
# The overlay is mounted on <session>/root for prepare_session().
SESSION=""
PANEL_SOCKET=""
USE_PANEL_SOCKET=0
OVERLAY_ROOT="$STATE/view"
if [[ "$ENABLE_GPU" == "1" && "$GPU_DIRECT" == "1" ]]; then
  state_name="${STATE##*/}"
  if [[ "$state_name" == cider-?* ]]; then
    candidate="$STATE"
  else
    mkdir -p "$STATE/session"
    if [[ -L "$STATE/session" || ! -d "$STATE/session" ]]; then
      echo "ERROR: session parent is not a plain directory: $STATE/session" >&2
      exit 2
    fi
    candidate="$STATE/session/cider-arm64e"
  fi
  candidate_socket="$candidate/sockets/panel.sock"
  if (( ${#candidate_socket} + 1 <= 108 )); then
    SESSION="$candidate"
    PANEL_SOCKET="$candidate_socket"
    USE_PANEL_SOCKET=1
    OVERLAY_ROOT="$SESSION/root"
  else
    echo "WARN: panel socket path exceeds sun_path; starting gpu-host direct without panel input bridge" >&2
  fi
fi
if [[ -n "$SESSION" ]]; then
  if [[ -L "$SESSION/.ikernel-shm" ]]; then
    echo "ERROR: session shared-memory directory must not be a symlink" >&2
    exit 2
  fi
  mkdir -p "$SESSION/root" "$SESSION/sockets" "$SESSION/.ikernel-shm"
  chmod 0700 "$SESSION" "$SESSION/root" "$SESSION/sockets" "$SESSION/.ikernel-shm"
fi

# Stage the data-volume timezone dataset view from the system zoneinfo/ICU
# trees. The streamed root only carries the sealed system volume; tzinit and
# ICU expect /var/db/timezone/{tz_latest,tz/<version>/{zoneinfo,icutz}} on the
# data volume. Use a version newer than the sealed system's +VERSION so tzinit
# adopts it instead of resetting the zoneinfo symlink.
rm -rf "$STATE/upper/private/var/db/timezone"
mkdir -p "$STATE/upper/private/var/db/timezone/tz/2026c.1.0/icutz"
ln -s /usr/share/zoneinfo.default "$STATE/upper/private/var/db/timezone/tz/2026c.1.0/zoneinfo"
ln -s /usr/share/icu/icudt78l.dat "$STATE/upper/private/var/db/timezone/tz/2026c.1.0/icutz/icutz44l.dat"
ln -s /var/db/timezone/tz/2026c.1.0 "$STATE/upper/private/var/db/timezone/tz_latest"
ln -s /var/db/timezone/tz/2026c.1.0/icutz "$STATE/upper/private/var/db/timezone/icutz"

# Stage Cider's arm64e/arm64 signed Metal bundle (extracted from reims-vgpu's
# prebuilt-arm64e RgfxGate payload) into the writable overlay. The real macOS
# 27 userland looks for reims-graphics under /Library/GPUBundles and the
# legacy /System/Library/Extensions location.
if [[ -d "$BUNDLE" ]]; then
  mkdir -p "$STATE/upper/Library/GPUBundles" "$STATE/upper/System/Library/Extensions"
  rm -rf "$STATE/upper/Library/GPUBundles/reims-graphics.bundle" \
         "$STATE/upper/System/Library/Extensions/reims-graphics.bundle"
  cp -a "$BUNDLE" "$STATE/upper/Library/GPUBundles/reims-graphics.bundle"
  cp -a "$BUNDLE" "$STATE/upper/System/Library/Extensions/reims-graphics.bundle"
  # Tag the writable overlay copies with the rootless storage class IOGPU's
  # trusted-path query expects (macOS 27's libsystem_sandbox asks the Sandbox
  # policy whether the bundle path is rootless-protected for
  # KernelExtensionManagement), and make every staged directory opaque so stale
  # files in a lower /System/Library/Extensions/reims-graphics.bundle never
  # merge into the staged bundle. Only $STATE/upper is touched; the lower root
  # stays read-only.
  python3 - "$STATE/upper/Library/GPUBundles/reims-graphics.bundle" \
            "$STATE/upper/System/Library/Extensions/reims-graphics.bundle" <<'PY'
import os
import sys

for root in sys.argv[1:]:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if not os.path.islink(dirpath):
            os.setxattr(dirpath, b'user.com.apple.rootless', b'KernelExtensionManagement')
            os.setxattr(dirpath, b'user.overlay.opaque', b'y')
        for name in filenames:
            entry = os.path.join(dirpath, name)
            if os.path.islink(entry):
                continue
            os.setxattr(entry, b'user.com.apple.rootless', b'KernelExtensionManagement')
PY
fi

unset CIDER_STATE_DIR
RESOURCE_PID=""
cleanup() {
  local rc=$?
  if [[ -n "$RESOURCE_PID" ]]; then
    # A desktop can outlive the worker by hours. Its PID may be reused.
    if jobs -pr | grep -Fxq "$RESOURCE_PID"; then
      kill "$RESOURCE_PID" 2>/dev/null || true
    fi
    wait "$RESOURCE_PID" 2>/dev/null || true
  fi
  if [[ -n "${GPU_PID:-}" ]] && kill -0 "$GPU_PID" 2>/dev/null; then
    kill "$GPU_PID" 2>/dev/null || true
    wait "$GPU_PID" 2>/dev/null || true
  fi
  echo "state=$STATE" >&2
  exit "$rc"
}
trap cleanup EXIT

# Use the read-only firmware path only, never an earlier session's upperdir.
# The guest still resolves its own files after overlay copy-up.
if [[ -n "${CIDER_ARM64_RESOURCE_PLAN:-}" ]]; then
  python3 -I -B "$REPO_ROOT/scripts/unrosetta2-resources.py" "$ROOT" "$CIDER_ARM64_RESOURCE_PLAN" \
    >"$STATE/logs/resources.log" 2>&1 &
  RESOURCE_PID=$!
  unset CIDER_ARM64_RESOURCE_PLAN
fi

gpu_args=()
if [[ "$ENABLE_GPU" == "1" ]]; then
  [[ -x "$GPU_HOST" ]] || { echo "ERROR: gpu-host not executable: $GPU_HOST" >&2; exit 2; }
  gpu_host_args=(--guest-arch arm64 --surface-ram "$SURFACE_RAM")
  if [[ "$GPU_DIRECT" == "1" ]]; then
    export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
    export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-1}"
    gpu_host_args+=(--mode "$PANEL_MODE")
    if [[ "$USE_PANEL_SOCKET" == "1" ]]; then
      gpu_host_args+=(--display "direct:$PANEL_SOCKET")
    else
      gpu_host_args+=(--display "direct")
    fi
  fi
  "$GPU_HOST" "${gpu_host_args[@]}" \
    "$STATE/sockets/gpu.sock" >"$STATE/logs/gpu-host.log" 2>&1 &
  GPU_PID=$!
  for _ in $(seq 1 50); do
    [[ -S "$STATE/sockets/gpu.sock" ]] && break
    if ! kill -0 "$GPU_PID" 2>/dev/null; then break; fi
    sleep 0.1
  done
  if [[ ! -S "$STATE/sockets/gpu.sock" ]]; then
    echo "ERROR: gpu-host did not listen at $STATE/sockets/gpu.sock" >&2
    tail -n 30 "$STATE/logs/gpu-host.log" >&2 || true
    exit 1
  fi
  gpu_args=(--gpu "$STATE/sockets/gpu.sock")
fi

wrap=(
  bwrap
  --die-with-parent
  --unshare-user --uid 0 --gid 0
  --unshare-pid
)
if [[ "$ENABLE_NET" != "1" ]]; then
  wrap+=(--unshare-net)
fi
wrap+=(
  --ro-bind / /
  --proc /proc
  --dev /dev
  --bind "$STATE" "$STATE"
)
if [[ -n "$SESSION" ]]; then
  # All guest processes share this mount. Keep mem-* and IOSurface files
  # out of the persistent overlay so even a killed boot releases them when
  # its mount namespace and the last open handles disappear.
  wrap+=(--perms 0700 --tmpfs "$SESSION/.ikernel-shm")
fi
# In bwrap an --overlay-src listed later takes precedence; extra layers go
# before the main root so the root wins any overlapping path.
for layer in "${EXTRA_LOWERS[@]}"; do
  wrap+=(--overlay-src "$layer")
done
wrap+=(--overlay-src "$ROOT")
if [[ -n "$media_layer" ]]; then
  wrap+=(--overlay-src "$media_layer")
fi
wrap+=(
  --overlay "$STATE/upper" "$STATE/work" "$OVERLAY_ROOT"
  --setenv PATH /usr/bin:/bin:/usr/sbin:/sbin
  --setenv HOME /var/root
  --setenv TMPDIR "$STATE/tmp"
  --setenv CIDER_ARM64E_WRITABLE_ROOT 1
  --setenv CIDER_ARM64E_OVERLAY "$OVERLAY_ROOT"
)
# Give the VM the original cache directory as a possible snapshot source.
# The overlay stays writable. File names alone never authorize reuse.
wrap+=(--unsetenv CIDER_ARM64E_DSC_DIR)
for cache_dir in "$ROOT/System/Library/dyld" \
                 "$ROOT/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld"; do
  if [[ -f "$cache_dir/dyld_shared_cache_arm64e" ]]; then
    wrap+=(--setenv CIDER_ARM64E_DSC_DIR "$cache_dir")
    break
  fi
done
if [[ "$ENABLE_GPU" == "1" && -d "$BUNDLE" ]]; then
  driver="$(realpath -e -- "$BUNDLE/Contents/MacOS/reims-graphics")"
  wrap+=(--setenv CIDER_ARM64E_GPU_DRIVER "$driver")
else
  wrap+=(--unsetenv CIDER_ARM64E_GPU_DRIVER)
fi
if [[ "$TRACE" == "1" ]]; then
  wrap+=(--setenv UNROSETTA2_TRACE_SYSCALLS 1)
fi
if [[ -n "${WAYLAND_DISPLAY:-}" ]]; then
  wrap+=(--setenv WAYLAND_DISPLAY "$WAYLAND_DISPLAY")
fi
if [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
  wrap+=(--setenv XDG_RUNTIME_DIR "$XDG_RUNTIME_DIR")
fi

cider_args=(--arch arm64e --boot-mode launchd)
if [[ -n "$SESSION" ]]; then
  cider_args+=(--session-dir "$SESSION")
else
  cider_args+=(--root "$OVERLAY_ROOT")
fi
if [[ -n "$PANEL_SPEC" ]]; then
  cider_args+=(--panel "$PANEL_SPEC")
fi
if [[ -n "$REFRESH_HZ" ]]; then
  cider_args+=(--refresh "$REFRESH_HZ")
fi
if [[ "$USE_PANEL_SOCKET" == "1" ]]; then
  cider_args+=(--panel-socket "$PANEL_SOCKET")
fi
cmd=("${wrap[@]}" "$CIDER" "${cider_args[@]}" "${gpu_args[@]}" "${EXTRA_CIDER[@]}"
     --dyld -- /sbin/launchd "${LAUNCHD_ARGS[@]}")
log="$STATE/logs/boot.log"
# ikernel opens its own append-only description. Keep runtime stderr in
# append mode too, so concurrent guest traces cannot overwrite kernel lines.
: >"$log"
rc=0
if [[ "$TIMEOUT" != "0" ]]; then
  timeout -k 5s "$TIMEOUT" "${cmd[@]}" >>"$log" 2>&1 || rc=$?
else
  "${cmd[@]}" >>"$log" 2>&1 || rc=$?
fi
tail -n 80 "$log" >&2 || true
exit "$rc"
