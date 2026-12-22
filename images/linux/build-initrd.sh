#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 2 task G: build a minimal bootable Linux initramfs.
#
# Assembles, in an out-of-repository directory:
#   - /init            BusyBox ash PID 1: mounts fs, loads overlay, execs driver
#   - /bin/busybox     static BusyBox + applet symlinks
#   - /bin/cider_probe static SUD/4KiB/signal-stack/fork probes
#   - /bin/cider_driver static PID 1 test driver
#   - /usr/bin/cider   the Phase 2 `cider` host runner (G6 + task A/B)
#   - /usr/bin/cider_session_test  shared session launcher/manager CLI
#   - needed glibc/libstdc++/libgcc_s shared objects + dynamic loader
#   - /lib/modules/<kver>/.../overlay.ko + modules.dep only when the kernel
#     config has CONFIG_OVERLAY_FS=m; CONFIG_OVERLAY_FS=y builtin needs no
#     overlay module
#   - manifest.json + licenses.txt recording kernel, modules, licenses, digests
#   - initrd.img.gz
#
# Kernel sources:
#   - existing distro path: readable /boot/vmlinuz-*, /boot/config-<kver> and
#     /lib/modules/<kver>
#   - custom out-of-tree build: --kernel-build DIR (output of build-kernel.sh)
#     supplies vmlinuz, config, release and modules/; --kernel, --kernel-config
#     and --modules-dir can also be passed individually.
#
# Nothing is written inside the git repository. The host kernel image under
# /boot is usually mode 0600; pass --kernel PATH (or set CIDER_KERNEL) when the
# current user cannot read /boot/vmlinuz-*.

set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd -P)"

OUT_DIR="${CIDER_P2G_OUT:-/tmp/cider-p2g-out}"
KERNEL=""
KVER=""
CIDER_BIN=""
SESSION_TOOL=""
BUILD_CIDER=0
BUSYBOX_BIN=""
CC_BIN="${CC:-gcc}"
KERNEL_CONFIG=""
KERNEL_BUILD=""
MODULES_DIR=""

usage() {
  cat <<'EOF'
Usage: build-initrd.sh [OPTIONS]

Options:
  --out-dir DIR       artifact directory outside the repository (default: /tmp/cider-p2g-out)
  --kernel PATH       x86_64 bzImage/vmlinuz (default: auto-detect readable kernel)
  --kernel-build DIR  custom kernel build output from build-kernel.sh (vmlinuz,
                      config, release, modules/); supplies kernel/config/modules
  --modules-dir DIR   module tree root containing lib/modules/<kver> (overlay=m)
  --kver VER          kernel release override for module lookup
  --kernel-config P   kernel config file (default: --kernel-build/config or /boot/config-<kver>)
  --cider PATH        prebuilt `cider` binary (default: build ports/cider target)
  --session-tool PATH prebuilt `cider_session_test` binary
  --build-cider       build `cider` and `cider_session_test` in <out-dir>/build/ports
  --busybox PATH      static BusyBox binary (default: /usr/bin/busybox)
  --cc PATH           C compiler for static probes (default: gcc)
  -h, --help          show this help
EOF
}

die() {
  printf '[build-initrd] ERROR: %s\n' "$*" >&2
  exit 1
}

log() {
  printf '[build-initrd] %s\n' "$*"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --kernel) KERNEL="${2:-}"; shift 2 ;;
    --kernel-build) KERNEL_BUILD="${2:-}"; shift 2 ;;
    --modules-dir) MODULES_DIR="${2:-}"; shift 2 ;;
    --kver) KVER="${2:-}"; shift 2 ;;
    --kernel-config) KERNEL_CONFIG="${2:-}"; shift 2 ;;
    --cider) CIDER_BIN="${2:-}"; shift 2 ;;
    --session-tool) SESSION_TOOL="${2:-}"; shift 2 ;;
    --build-cider) BUILD_CIDER=1; shift ;;
    --busybox) BUSYBOX_BIN="${2:-}"; shift 2 ;;
    --cc) CC_BIN="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

[ -n "${OUT_DIR}" ] || die "--out-dir must not be empty"
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd -P)"
case "${OUT_DIR}/" in
  "${REPO_ROOT}/"*) die "refusing to write artifacts inside the repository: ${OUT_DIR}" ;;
esac
mkdir -p "${OUT_DIR}/logs"
LOG_FILE="${OUT_DIR}/logs/build-initrd.log"
: > "${LOG_FILE}"

# ---------------------------------------------------------------------------
# Host tools
# ---------------------------------------------------------------------------
for tool in cpio gzip file sha256sum ldd readelf awk sed grep find sort install zstd python3; do
  command -v "${tool}" >/dev/null 2>&1 || die "required host tool not found: ${tool}"
done
command -v "${CC_BIN}" >/dev/null 2>&1 || die "C compiler not found: ${CC_BIN}"

# ---------------------------------------------------------------------------
# Locate the kernel image
# ---------------------------------------------------------------------------
if [ -n "${KERNEL_BUILD}" ]; then
  [ -d "${KERNEL_BUILD}" ] || die "--kernel-build directory not found: ${KERNEL_BUILD}"
  KERNEL_BUILD="$(cd "${KERNEL_BUILD}" && pwd -P)"
  if [ -z "${KERNEL}" ]; then
    for cand in "${KERNEL_BUILD}/vmlinuz" "${KERNEL_BUILD}/build/arch/x86/boot/bzImage"; do
      if [ -f "${cand}" ] && [ -r "${cand}" ]; then
        KERNEL="${cand}"
        break
      fi
    done
    [ -n "${KERNEL}" ] || die "no readable vmlinuz in --kernel-build ${KERNEL_BUILD} (run build-kernel.sh without --config-only first)"
  fi
  if [ -z "${KERNEL_CONFIG}" ]; then
    for cand in "${KERNEL_BUILD}/config" "${KERNEL_BUILD}/build/.config"; do
      if [ -f "${cand}" ] && [ -r "${cand}" ]; then
        KERNEL_CONFIG="${cand}"
        break
      fi
    done
    [ -n "${KERNEL_CONFIG}" ] || die "no readable config in --kernel-build ${KERNEL_BUILD}"
  fi
  if [ -z "${KVER}" ] && [ -r "${KERNEL_BUILD}/release" ]; then
    KVER="$(tr -d '\r\n' < "${KERNEL_BUILD}/release")"
  fi
  if [ -z "${MODULES_DIR}" ] && [ -d "${KERNEL_BUILD}/modules" ]; then
    MODULES_DIR="${KERNEL_BUILD}/modules"
  fi
fi
KERNEL_ORIGIN="host"
if [ -n "${KERNEL_BUILD}" ]; then
  KERNEL_ORIGIN="custom-build"
fi
kernel_declared=""
declare -a kernel_candidates=()
if [ -n "${KERNEL}" ]; then
  kernel_candidates+=("${KERNEL}")
else
  if [ -n "${CIDER_KERNEL:-}" ]; then
    kernel_candidates+=("${CIDER_KERNEL}")
    kernel_declared="${CIDER_KERNEL}"
  fi
  kernel_candidates+=(
    "/boot/vmlinuz-$(uname -r)"
    "/boot/vmlinuz"
    "/usr/lib/modules/$(uname -r)/vmlinuz"
    "${OUT_DIR}/kernel/vmlinuz-$(uname -r)"
    "${OUT_DIR}/kernel/vmlinuz"
    "${OUT_DIR}/kernel-extract/boot/vmlinuz-$(uname -r)"
    "/tmp/kernel-extract/boot/vmlinuz-$(uname -r)"
  )
  # Also accept any vmlinuz under a kernel-extract directory in the out dir.
  for extra in "${OUT_DIR}"/kernel-extract/boot/vmlinuz*; do
    [ -e "${extra}" ] && kernel_candidates+=("${extra}")
  done
fi

describe_kernel() {
  file -b "$1" 2>/dev/null || true
}

chosen_kernel=""
if [ -n "${KERNEL}" ]; then
  [ -f "${KERNEL}" ] || die "kernel image is not a regular file: ${KERNEL}"
  [ -r "${KERNEL}" ] || die "kernel image is not readable: ${KERNEL}"
  desc="$(describe_kernel "${KERNEL}")"
  case "${desc}" in
    *"Linux kernel x86 boot executable"*|*"bzImage"*) chosen_kernel="${KERNEL}" ;;
    *) die "not an x86_64 Linux bzImage/vmlinuz: ${KERNEL} (${desc})" ;;
  esac
else
  for cand in "${kernel_candidates[@]}"; do
    [ -n "${cand}" ] || continue
    [ -f "${cand}" ] || continue
    if [ ! -r "${cand}" ]; then
      log "skip unreadable kernel candidate (pass --kernel PATH): ${cand}"
      continue
    fi
    desc="$(describe_kernel "${cand}")"
    case "${desc}" in
      *"Linux kernel x86 boot executable"*|*"bzImage"*)
        chosen_kernel="${cand}"
        break
        ;;
    esac
  done
  if [ -z "${chosen_kernel}" ]; then
    if [ -e "/boot/vmlinuz-$(uname -r)" ] && [ ! -r "/boot/vmlinuz-$(uname -r)" ]; then
      die "/boot/vmlinuz-$(uname -r) is not readable by this user; pass --kernel PATH (e.g. extracted from linux-image-\$(uname -r) .deb) or set CIDER_KERNEL"
    fi
    die "no readable x86_64 kernel image found; pass --kernel PATH or set CIDER_KERNEL"
  fi
fi
KERNEL="$(cd "$(dirname "${chosen_kernel}")" && pwd -P)/$(basename "${chosen_kernel}")"
KERNEL_DESC="$(describe_kernel "${KERNEL}")"
log "kernel: ${KERNEL}"
log "kernel description: ${KERNEL_DESC}"

if [ -z "${KVER}" ]; then
  KVER="$(printf '%s\n' "${KERNEL_DESC}" | sed -n 's/.*version \([^ ]*\) .*/\1/p' | head -n 1)"
fi
if [ -z "${KVER}" ]; then
  KVER="$(uname -r)"
  log "WARN: could not parse kernel release from bzImage; using host release ${KVER}"
fi
log "kernel release: ${KVER}"

if [ -z "${KERNEL_CONFIG}" ]; then
  if [ -r "/boot/config-${KVER}" ]; then
    KERNEL_CONFIG="/boot/config-${KVER}"
  elif [ -r "${REPO_ROOT}/.config" ]; then
    KERNEL_CONFIG="${REPO_ROOT}/.config"
  fi
fi

# ---------------------------------------------------------------------------
# Validate kernel config capabilities required by the boot/guest harness.
# A readable config is checked strictly; without one the legacy distro path
# keeps working by requiring a loadable overlay module.
# ---------------------------------------------------------------------------
BUILTIN_CONFIG_TSV="${OUT_DIR}/logs/builtin-config.tsv"
: > "${BUILTIN_CONFIG_TSV}"
OVERLAY_MODE="unknown"
KERNEL_CONFIG_CHECK_JSON="${OUT_DIR}/logs/kernel-config.json"
if [ -n "${KERNEL_CONFIG}" ]; then
  [ -r "${KERNEL_CONFIG}" ] || die "kernel config is not readable: ${KERNEL_CONFIG}"
  log "validating kernel config: ${KERNEL_CONFIG}"
  if ! python3 "${SCRIPT_DIR}/check-kernel-config.py" check \
      --config "${KERNEL_CONFIG}" \
      --json-out "${KERNEL_CONFIG_CHECK_JSON}" \
      --tsv-out "${BUILTIN_CONFIG_TSV}" \
      > "${OUT_DIR}/logs/kernel-config-check.log" 2>&1; then
    cat "${OUT_DIR}/logs/kernel-config-check.log" >&2 || true
    die "kernel config lacks required capabilities (log: ${OUT_DIR}/logs/kernel-config-check.log)"
  fi
  cat "${OUT_DIR}/logs/kernel-config-check.log"
  OVERLAY_MODE="$(python3 - "${KERNEL_CONFIG_CHECK_JSON}" <<'PY'
import json, sys
with open(sys.argv[1], 'r', encoding='utf-8') as f:
    print(json.load(f).get('overlay', 'missing'))
PY
)"
else
  log "WARN: no kernel config found; required CONFIG_* checks skipped (legacy distro path)"
  OVERLAY_MODE="module"
fi

# ---------------------------------------------------------------------------
# Locate or build `cider` and `cider_session_test` outside the repository.
# ---------------------------------------------------------------------------
BUILD_DIR="${OUT_DIR}/build/ports"
DEFAULT_CIDER="${BUILD_DIR}/upstream/cider"
DEFAULT_SESSION="${BUILD_DIR}/session/cider_session_test"

need_build=0
if [ "${BUILD_CIDER}" = "1" ]; then
  need_build=1
fi
if [ -z "${CIDER_BIN}" ]; then
  if [ -x "${DEFAULT_CIDER}" ]; then
    CIDER_BIN="${DEFAULT_CIDER}"
  elif [ -e "${OUT_DIR}/build/upstream/cider" ]; then
    CIDER_BIN="${OUT_DIR}/build/upstream/cider"
  else
    need_build=1
  fi
fi
if [ -z "${SESSION_TOOL}" ]; then
  if [ -x "${DEFAULT_SESSION}" ]; then
    SESSION_TOOL="${DEFAULT_SESSION}"
  elif [ -n "${CIDER_BIN}" ] && [ -x "$(dirname "${CIDER_BIN}")/../session/cider_session_test" ]; then
    SESSION_TOOL="$(cd "$(dirname "${CIDER_BIN}")/../session" && pwd -P)/cider_session_test"
  elif [ -e "${OUT_DIR}/build/session/cider_session_test" ]; then
    SESSION_TOOL="${OUT_DIR}/build/session/cider_session_test"
  else
    need_build=1
  fi
fi

if [ "${need_build}" = "1" ] || [ ! -x "${CIDER_BIN:-/nonexistent}" ] || [ ! -x "${SESSION_TOOL:-/nonexistent}" ]; then
  command -v cmake >/dev/null 2>&1 || die "cmake not found and prebuilt cider binaries were not provided"
  log "building cider + cider_session_test in ${BUILD_DIR} (outside repository)"
  cmake -S "${REPO_ROOT}/ports" -B "${BUILD_DIR}" \
    -DCIDER_BUILD_TESTS=OFF -DCMAKE_BUILD_TYPE=Release \
    > "${OUT_DIR}/logs/cmake-configure.log" 2>&1 || {
      tail -n 40 "${OUT_DIR}/logs/cmake-configure.log" >&2 || true
      die "cmake configure failed (log: ${OUT_DIR}/logs/cmake-configure.log)"
    }
  cmake --build "${BUILD_DIR}" --target cider cider_session_test -j"$(nproc 2>/dev/null || echo 2)" \
    > "${OUT_DIR}/logs/cmake-build.log" 2>&1 || {
      tail -n 60 "${OUT_DIR}/logs/cmake-build.log" >&2 || true
      die "cmake build failed (log: ${OUT_DIR}/logs/cmake-build.log)"
    }
  [ -z "${CIDER_BIN}" ] && CIDER_BIN="${DEFAULT_CIDER}"
  [ -z "${SESSION_TOOL}" ] && SESSION_TOOL="${DEFAULT_SESSION}"
fi

[ -f "${CIDER_BIN}" ] && [ -x "${CIDER_BIN}" ] || die "cider binary not executable: ${CIDER_BIN}"
[ -f "${SESSION_TOOL}" ] && [ -x "${SESSION_TOOL}" ] || die "cider_session_test binary not executable: ${SESSION_TOOL}"
log "cider binary: ${CIDER_BIN}"
log "session tool: ${SESSION_TOOL}"

# ---------------------------------------------------------------------------
# Locate static BusyBox.
# ---------------------------------------------------------------------------
if [ -z "${BUSYBOX_BIN}" ]; then
  if command -v busybox >/dev/null 2>&1; then
    BUSYBOX_BIN="$(command -v busybox)"
  elif [ -x /usr/bin/busybox ]; then
    BUSYBOX_BIN="/usr/bin/busybox"
  else
    die "static BusyBox not found; pass --busybox PATH"
  fi
fi
[ -f "${BUSYBOX_BIN}" ] && [ -x "${BUSYBOX_BIN}" ] || die "busybox not executable: ${BUSYBOX_BIN}"
if ldd "${BUSYBOX_BIN}" 2>&1 | grep -q '=>'; then
  die "busybox is dynamically linked (a static binary is required): ${BUSYBOX_BIN}"
fi
BUSYBOX_VERSION="$("${BUSYBOX_BIN}" 2>&1 | head -n 1 | tr -d '\r')"

# ---------------------------------------------------------------------------
# Stage the initramfs tree.
# ---------------------------------------------------------------------------
STAGE="${OUT_DIR}/initrd-root"
rm -rf "${STAGE}"
mkdir -p "${STAGE}"/{bin,sbin,usr/bin,usr/sbin,proc,sys,dev,run,tmp,mnt,etc,root,home/cider}
mkdir -p "${STAGE}/lib/x86_64-linux-gnu" "${STAGE}/lib64"

log "installing BusyBox applets"
install -m 0755 "${BUSYBOX_BIN}" "${STAGE}/bin/busybox"
BUSY_APPLETS="
[ [[ ash awk basename cat chmod chown chroot cmp cp cut dd df dmesg dirname
echo env false find grep head hexdump id kill ln ls md5sum mkdir mknod
modprobe mount mv printf ps pwd readlink realpath rm rmdir sed setpriv
sha256sum sh sleep stat sync tail test touch tr true uname umount wc which
xxd
"
for app in ${BUSY_APPLETS}; do
  [ -e "${STAGE}/bin/${app}" ] || ln -s busybox "${STAGE}/bin/${app}"
done
for app in insmod lsmod modprobe poweroff reboot halt; do
  ln -sf ../bin/busybox "${STAGE}/sbin/${app}"
done
# Provide /usr/bin and /usr/sbin aliases for PATH lookups.
ln -sf /bin/busybox "${STAGE}/usr/bin/sh"
ln -sf /bin/busybox "${STAGE}/usr/bin/env"
ln -sf /sbin/modprobe "${STAGE}/usr/sbin/modprobe"

log "installing /init"
install -m 0755 "${SCRIPT_DIR}/init" "${STAGE}/init"

log "compiling static probes and PID 1 test driver"
PROBE_CFLAGS=(-O2 -Wall -Wextra -static -no-pie -fno-pie -fno-stack-protector -fno-asynchronous-unwind-tables)
"${CC_BIN}" "${PROBE_CFLAGS[@]}" -o "${STAGE}/bin/cider_probe" "${SCRIPT_DIR}/probes/cider_probe.c" \
  > "${OUT_DIR}/logs/probe-compile.log" 2>&1 || {
    cat "${OUT_DIR}/logs/probe-compile.log" >&2 || true
    die "failed to compile cider_probe.c"
  }
"${CC_BIN}" "${PROBE_CFLAGS[@]}" -o "${STAGE}/bin/cider_driver" "${SCRIPT_DIR}/probes/cider_driver.c" \
  > "${OUT_DIR}/logs/driver-compile.log" 2>&1 || {
    cat "${OUT_DIR}/logs/driver-compile.log" >&2 || true
    die "failed to compile cider_driver.c"
  }
chmod 0755 "${STAGE}/bin/cider_probe" "${STAGE}/bin/cider_driver"

log "installing cider + session launcher"
install -m 0755 "${CIDER_BIN}" "${STAGE}/usr/bin/cider"
install -m 0755 "${SESSION_TOOL}" "${STAGE}/usr/bin/cider_session_test"

# ---------------------------------------------------------------------------
# Copy the dynamic loader and shared libraries needed by cider binaries.
# ---------------------------------------------------------------------------
log "copying dynamic loader and shared libraries"
LIBS_TSV="${OUT_DIR}/logs/libraries.tsv"
: > "${LIBS_TSV}"
copy_elf_libs() {
  local exe="$1"
  local interp
  interp="$(readelf -l "${exe}" 2>/dev/null | awk '/Requesting program interpreter/ {gsub(/[\[\]]/, "", $NF); print $NF}' | head -n 1 || true)"
  if [ -n "${interp}" ] && [ -e "${interp}" ]; then
    install -D -m 0755 "${interp}" "${STAGE}/lib64/$(basename "${interp}")"
    local real sha
    real="$(readlink -f "${interp}")"
    sha="$(sha256sum "${real}" | awk '{print $1}')"
    printf '%s\t%s\t%s\t%s\n' "$(basename "${interp}")" "${real}" "${sha}" "loader" >> "${LIBS_TSV}"
  fi
  ldd "${exe}" 2>/dev/null | while IFS= read -r line; do
    local path=""
    case "${line}" in
      *"=> /"*)
        path="$(printf '%s\n' "${line}" | sed -n 's/.*=> \(\/[^ ]*\).*/\1/p')"
        ;;
      /*)
        path="$(printf '%s\n' "${line}" | awk '{print $1}')"
        ;;
    esac
    [ -n "${path}" ] || continue
    [ -e "${path}" ] || continue
    local base real sha
    base="$(basename "${path}")"
    real="$(readlink -f "${path}")"
    sha="$(sha256sum "${real}" | awk '{print $1}')"
    install -m 0755 "${real}" "${STAGE}/lib/x86_64-linux-gnu/${base}"
    printf '%s\t%s\t%s\t%s\n' "${base}" "${real}" "${sha}" "shared" >> "${LIBS_TSV}"
  done
}
copy_elf_libs "${CIDER_BIN}"
copy_elf_libs "${SESSION_TOOL}"
sort -u -o "${LIBS_TSV}" "${LIBS_TSV}"

# ---------------------------------------------------------------------------
# OverlayFS support: builtin (CONFIG_OVERLAY_FS=y) or loadable (=m).
# ---------------------------------------------------------------------------
log "overlay support: ${OVERLAY_MODE}"
MODULES_TSV="${OUT_DIR}/logs/modules.tsv"
: > "${MODULES_TSV}"

if [ "${OVERLAY_MODE}" = "builtin" ]; then
  log "CONFIG_OVERLAY_FS=y builtin; no overlay module is staged"
else
  if [ -n "${MODULES_DIR}" ]; then
    [ -d "${MODULES_DIR}" ] || die "--modules-dir not found: ${MODULES_DIR}"
    MODULES_DIR="$(cd "${MODULES_DIR}" && pwd -P)"
    MODROOT="${MODULES_DIR}"
    MODSRC="${MODROOT}/lib/modules/${KVER}"
  else
    MODROOT="/"
    MODSRC="/lib/modules/${KVER}"
  fi
  [ -d "${MODSRC}" ] || die "kernel modules for release ${KVER} not found under ${MODSRC} (pass --modules-dir DIR or --kernel-build DIR; CONFIG_OVERLAY_FS=m requires overlay.ko)"
  log "staging kernel modules for release ${KVER} from ${MODSRC}"
  mkdir -p "${STAGE}/lib/modules/${KVER}"
  overlay_src=""
  for cand in \
    "${MODSRC}/kernel/fs/overlayfs/overlay.ko" \
    "${MODSRC}/kernel/fs/overlayfs/overlay.ko.zst" \
    "${MODSRC}/kernel/fs/overlayfs/overlay.ko.xz" \
    "${MODSRC}/kernel/fs/overlayfs/overlay.ko.gz"; do
    if [ -f "${cand}" ]; then
      overlay_src="${cand}"
      break
    fi
  done
  [ -n "${overlay_src}" ] || die "overlay module not found under ${MODSRC}/kernel/fs/overlayfs (CONFIG_OVERLAY_FS=y builtin needs no module)"

  # Decompress a module file to the requested destination (always plain .ko).
  decompress_module() {
    local src="$1" dst="$2"
    mkdir -p "$(dirname "${dst}")"
    case "${src}" in
      *.ko) install -m 0644 "${src}" "${dst}" ;;
      *.ko.zst) zstd -q -d -c "${src}" > "${dst}" && chmod 0644 "${dst}" ;;
      *.ko.xz) xz -d -c "${src}" > "${dst}" && chmod 0644 "${dst}" ;;
      *.ko.gz) gzip -d -c "${src}" > "${dst}" && chmod 0644 "${dst}" ;;
      *) die "unsupported module compression: ${src}" ;;
    esac
  }

  # Collect the dependency closure. Prefer modules.dep from the module tree
  # itself (works for custom --modules-dir without host modprobe); fall back
  # to modprobe --show-depends for the legacy host module tree.
  declare -a mod_entries=()
  mod_entries+=("${overlay_src}")
  dep_line=""
  overlay_rel="${overlay_src#${MODSRC}/}"
  if [ -f "${MODSRC}/modules.dep" ]; then
    dep_line="$(grep -F "${overlay_rel}:" "${MODSRC}/modules.dep" | head -n 1 || true)"
    if [ -n "${dep_line}" ]; then
      # Transitive closure for the overlay module (post-order: deps first).
      while IFS= read -r dep_rel; do
        [ -n "${dep_rel}" ] || continue
        dep_path="${MODSRC}/${dep_rel}"
        [ -f "${dep_path}" ] || continue
        [ "${dep_path}" = "${overlay_src}" ] && continue
        mod_entries+=("${dep_path}")
      done < <(python3 - "${MODSRC}/modules.dep" "${overlay_rel}" <<'PY'
import sys
deps = {}
with open(sys.argv[1], 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        if ':' not in line:
            continue
        left, right = line.split(':', 1)
        deps[left.strip()] = right.split()
target = sys.argv[2]
seen = set()
order = []

def visit(name):
    if name in seen:
        return
    seen.add(name)
    for dep in deps.get(name, []):
        visit(dep)
    order.append(name)

visit(target)
for name in order:
    if name != target:
        print(name)
PY
      )
    fi
  fi
  if [ -z "${dep_line}" ] && [ "${#mod_entries[@]}" -eq 1 ] && command -v modprobe >/dev/null 2>&1; then
    modprobe_args=(-S "${KVER}" --show-depends overlay)
    if [ "${MODROOT}" != "/" ]; then
      modprobe_args=(-d "${MODROOT}" "${modprobe_args[@]}")
    fi
    while IFS= read -r line; do
      case "${line}" in
        insmod\ *)
          mpath="$(printf '%s\n' "${line}" | awk '{print $2}')"
          [ -f "${mpath}" ] || continue
          if [ "${mpath}" != "${overlay_src}" ]; then
            mod_entries+=("${mpath}")
          fi
          ;;
      esac
    done < <(modprobe "${modprobe_args[@]}" 2>/dev/null || true)
  fi

  # Decompress every module first so dependency lookups see the full staged set.
  declare -a mod_staged=()
  for modsrc in "${mod_entries[@]}"; do
    rel="${modsrc#${MODSRC}/}"
    relko="$(printf '%s\n' "${rel}" | sed -E 's/\.(zst|xz|gz)$//')"
    dst="${STAGE}/lib/modules/${KVER}/${relko}"
    decompress_module "${modsrc}" "${dst}"
    mod_staged+=("${modsrc}|${relko}|${dst}")
  done

  : > "${STAGE}/lib/modules/${KVER}/modules.dep"
  : > "${STAGE}/lib/modules/${KVER}/modules.order"
  for entry in "${mod_staged[@]}"; do
    IFS='|' read -r modsrc relko dst <<< "${entry}"
    modname="$(basename "${relko}" .ko)"
    lic="$(modinfo -F license "${modsrc}" 2>/dev/null || echo unknown)"
    deps="$(modinfo -F depends "${modsrc}" 2>/dev/null || true)"
    sha="$(sha256sum "${dst}" | awk '{print $1}')"
    # modules.dep entries are relative to /lib/modules/<kver>.
    dep_paths=""
    if [ -n "${deps}" ]; then
      for d in $(printf '%s\n' "${deps}" | tr ',' ' '); do
        dep_file="$(find "${STAGE}/lib/modules/${KVER}" -name "${d}.ko" -print -quit | sed "s#${STAGE}/lib/modules/${KVER}/##")"
        [ -n "${dep_file}" ] && dep_paths="${dep_paths} ${dep_file}"
      done
    fi
    printf '%s:%s\n' "${relko}" "${dep_paths}" >> "${STAGE}/lib/modules/${KVER}/modules.dep"
    printf '%s\n' "${relko}" >> "${STAGE}/lib/modules/${KVER}/modules.order"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "${modname}" "${modsrc}" "${relko}" "${sha}" "${lic}" "${deps}" >> "${MODULES_TSV}"
  done
  if [ -f "${MODSRC}/modules.builtin" ]; then
    cp -f "${MODSRC}/modules.builtin" "${STAGE}/lib/modules/${KVER}/modules.builtin"
  fi
fi

# ---------------------------------------------------------------------------
# Basic identity files inside the initramfs.
# ---------------------------------------------------------------------------
cat > "${STAGE}/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
cider:x:1000:1000:Cider guest test user:/home/cider:/bin/sh
EOF
cat > "${STAGE}/etc/group" <<'EOF'
root:x:0:
cider:x:1000:
EOF
printf 'cider-vm\n' > "${STAGE}/etc/hostname"

# ---------------------------------------------------------------------------
# Build compressed newc cpio initramfs (reproducible).
# ---------------------------------------------------------------------------
INITRD="${OUT_DIR}/initrd.img.gz"
log "creating ${INITRD}"
(
  cd "${STAGE}"
  find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --owner=0:0 --reproducible 2> "${OUT_DIR}/logs/cpio.log"
) | gzip -9n > "${INITRD}.tmp"
mv -f "${INITRD}.tmp" "${INITRD}"
chmod 0644 "${INITRD}"
INITRD_SHA="$(sha256sum "${INITRD}" | awk '{print $1}')"
INITRD_SIZE="$(stat -c '%s' "${INITRD}")"

# ---------------------------------------------------------------------------
# Manifest + license inventory.
# ---------------------------------------------------------------------------
export P2G_OUT_DIR="${OUT_DIR}"
export P2G_INITRD="${INITRD}"
export P2G_INITRD_SHA="${INITRD_SHA}"
export P2G_INITRD_SIZE="${INITRD_SIZE}"
export P2G_KERNEL="${KERNEL}"
export P2G_KERNEL_DESC="${KERNEL_DESC}"
export P2G_KERNEL_RELEASE="${KVER}"
export P2G_KERNEL_CONFIG="${KERNEL_CONFIG}"
export P2G_KERNEL_ORIGIN="${KERNEL_ORIGIN}"
export P2G_KERNEL_BUILD="${KERNEL_BUILD}"
export P2G_MODULES_DIR="${MODULES_DIR}"
export P2G_OVERLAY_MODE="${OVERLAY_MODE}"
export P2G_BUSYBOX="${BUSYBOX_BIN}"
export P2G_BUSYBOX_VERSION="${BUSYBOX_VERSION}"
export P2G_CIDER_SRC="${CIDER_BIN}"
export P2G_SESSION_SRC="${SESSION_TOOL}"
export P2G_LIBS_TSV="${LIBS_TSV}"
export P2G_MODULES_TSV="${MODULES_TSV}"
export P2G_BUILTIN_TSV="${OUT_DIR}/logs/builtin-config.tsv"
export P2G_CC_VERSION="$("${CC_BIN}" --version 2>/dev/null | head -n 1 || echo unknown)"

python3 - <<'PY'
import hashlib, json, os, platform, time

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def tsv(path):
    rows = []
    if os.path.exists(path):
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                line = line.rstrip('\n')
                if line:
                    rows.append(line.split('\t'))
    return rows

E = os.environ
out_dir = E['P2G_OUT_DIR']
stage = os.path.join(out_dir, 'initrd-root')

kernel_cfg = E.get('P2G_KERNEL_CONFIG', '')
cfg_info = {
    'path': kernel_cfg,
    'sha256': None,
    'overlay_mode': E.get('P2G_OVERLAY_MODE', 'unknown'),
    'required_options': {},
}
if kernel_cfg and os.path.isfile(kernel_cfg) and os.access(kernel_cfg, os.R_OK):
    cfg_info['sha256'] = sha(kernel_cfg)
for row in tsv(E['P2G_BUILTIN_TSV']):
    if len(row) >= 2:
        cfg_info['required_options'][row[0]] = row[1]

modules = []
for row in tsv(E['P2G_MODULES_TSV']):
    if len(row) >= 6:
        modules.append({
            'name': row[0],
            'source_path': row[1],
            'staged_path': '/lib/modules/%s/%s' % (E['P2G_KERNEL_RELEASE'], row[2]),
            'sha256': row[3],
            'license': row[4] or 'unknown',
            'depends': row[5],
        })

libs = []
for row in tsv(E['P2G_LIBS_TSV']):
    if len(row) >= 4:
        libs.append({'name': row[0], 'source_path': row[1], 'sha256': row[2], 'kind': row[3]})

kernel_origin = E.get('P2G_KERNEL_ORIGIN', 'host')
if kernel_origin == 'custom-build':
    kernel_license = 'GPL-2.0-only WITH Linux-syscall-note (Linux kernel; custom out-of-tree build)'
else:
    kernel_license = 'GPL-2.0-only WITH Linux-syscall-note (Linux kernel; Ubuntu linux-image package)'

manifest = {
    'schema': 'cider-p2g-manifest-v1',
    'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    'host': {'platform': platform.platform(), 'machine': platform.machine()},
    'kernel': {
        'path': E['P2G_KERNEL'],
        'release': E['P2G_KERNEL_RELEASE'],
        'description': E['P2G_KERNEL_DESC'],
        'sha256': sha(E['P2G_KERNEL']),
        'size': os.path.getsize(E['P2G_KERNEL']),
        'origin': kernel_origin,
        'build_dir': E.get('P2G_KERNEL_BUILD') or None,
        'modules_dir': E.get('P2G_MODULES_DIR') or None,
        'config': cfg_info,
        'license': kernel_license,
    },
    'modules': modules,
    'overlay': {
        'mode': E.get('P2G_OVERLAY_MODE', 'unknown'),
        'builtin': E.get('P2G_OVERLAY_MODE') == 'builtin',
        'staged_modules': len(modules),
    },
    'firmware': {
        'included': [],
        'note': 'q35 + serial + virtio-pci/virtio-blk virtual devices need no firmware blobs; no firmware files were packaged',
    },
    'busybox': {
        'source_path': E['P2G_BUSYBOX'],
        'staged_path': '/bin/busybox',
        'sha256': sha(E['P2G_BUSYBOX']),
        'version': E['P2G_BUSYBOX_VERSION'],
        'license': 'GPL-2.0-only',
    },
    'cider': {
        'source_path': E['P2G_CIDER_SRC'],
        'staged_path': '/usr/bin/cider',
        'sha256': sha(E['P2G_CIDER_SRC']),
        'license': 'GPL-3.0-or-later',
    },
    'cider_session_test': {
        'source_path': E['P2G_SESSION_SRC'],
        'staged_path': '/usr/bin/cider_session_test',
        'sha256': sha(E['P2G_SESSION_SRC']),
        'license': 'GPL-3.0-or-later',
    },
    'probes': {
        'cider_probe': {'staged_path': '/bin/cider_probe', 'sha256': sha(os.path.join(stage, 'bin/cider_probe')), 'license': 'GPL-3.0-or-later'},
        'cider_driver': {'staged_path': '/bin/cider_driver', 'sha256': sha(os.path.join(stage, 'bin/cider_driver')), 'license': 'GPL-3.0-or-later'},
        'init': {'staged_path': '/init', 'sha256': sha(os.path.join(stage, 'init')), 'license': 'GPL-3.0-or-later'},
        'compiler': E['P2G_CC_VERSION'],
    },
    'libraries': libs,
    'initrd': {
        'path': E['P2G_INITRD'],
        'sha256': E['P2G_INITRD_SHA'],
        'size': int(E['P2G_INITRD_SIZE']),
        'format': 'newc cpio gzip',
    },
    'licenses': [
        'Linux kernel + modules: GPL-2.0-only WITH Linux-syscall-note',
        'BusyBox: GPL-2.0-only',
        'glibc / libgcc_s / libstdc++: LGPL-2.1-or-later / GPL-3.0-or-later WITH GCC-exception-3.1',
        'Cider Framework (cider, cider_session_test, probes, /init): GPL-3.0-or-later',
    ],
}

with open(os.path.join(out_dir, 'manifest.json'), 'w', encoding='utf-8') as f:
    json.dump(manifest, f, indent=2, sort_keys=False)
    f.write('\n')

lines = ['Cider Framework Phase 2 task G image component & license inventory', '']
lines.append('Kernel: %s (%s)' % (manifest['kernel']['path'], manifest['kernel']['release']))
lines.append('  sha256: %s' % manifest['kernel']['sha256'])
lines.append('  license: %s' % manifest['kernel']['license'])
lines.append('  origin: %s' % manifest['kernel']['origin'])
lines.append('  config: %s sha256=%s' % (cfg_info['path'], cfg_info['sha256']))
lines.append('  overlay: %s' % manifest['overlay']['mode'])
lines.append('')
lines.append('Modules:')
for m in modules:
    lines.append('  %s  sha256=%s  license=%s  depends=%s' % (m['staged_path'], m['sha256'], m['license'], m['depends'] or '(none)'))
if not modules:
    lines.append('  (none; overlay is builtin or no module was staged)')
lines.append('Firmware: none required for q35 serial + virtio-blk virtual devices')
lines.append('')
lines.append('Components:')
lines.append('  /bin/busybox  %s  %s  license=GPL-2.0-only' % (manifest['busybox']['version'], manifest['busybox']['sha256']))
lines.append('  /usr/bin/cider  sha256=%s  license=GPL-3.0-or-later' % manifest['cider']['sha256'])
lines.append('  /usr/bin/cider_session_test  sha256=%s  license=GPL-3.0-or-later' % manifest['cider_session_test']['sha256'])
lines.append('  /bin/cider_probe  sha256=%s  license=GPL-3.0-or-later' % manifest['probes']['cider_probe']['sha256'])
lines.append('  /bin/cider_driver  sha256=%s  license=GPL-3.0-or-later' % manifest['probes']['cider_driver']['sha256'])
lines.append('  /init  sha256=%s  license=GPL-3.0-or-later' % manifest['probes']['init']['sha256'])
lines.append('Libraries:')
for l in libs:
    lines.append('  %s  sha256=%s  source=%s' % (l['name'], l['sha256'], l['source_path']))
lines.append('')
lines.append('Initrd: %s sha256=%s size=%s' % (manifest['initrd']['path'], manifest['initrd']['sha256'], manifest['initrd']['size']))
with open(os.path.join(out_dir, 'licenses.txt'), 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
PY

log "kernel=${KVER} origin=${KERNEL_ORIGIN} overlay=${OVERLAY_MODE} initrd=${INITRD} sha256=${INITRD_SHA} size=${INITRD_SIZE}"
log "manifest: ${OUT_DIR}/manifest.json"
log "licenses: ${OUT_DIR}/licenses.txt"
log "artifacts are outside the repository: ${OUT_DIR}"
