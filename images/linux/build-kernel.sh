#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework: unprivileged, out-of-tree Linux x86_64 kernel build entry.
#
# Takes a clean, user-supplied Linux kernel source tree (nothing is downloaded),
# merges images/linux/cider-x86_64.config over x86_64_defconfig or a supplied
# base config, validates the resulting .config with check-kernel-config.py, and
# builds bzImage + modules in <out-dir>/build with O=.  All generated files stay
# in <out-dir>; the source tree, /boot, /lib/modules and host boot entries are
# never modified and no root privileges are required.
#
# Output layout (consumed by build-initrd.sh --kernel-build <out-dir>):
#   <out-dir>/vmlinuz                        copy of arch/x86/boot/bzImage
#   <out-dir>/config                         final .config
#   <out-dir>/System.map
#   <out-dir>/release                        kernel release (uname -r)
#   <out-dir>/modules/lib/modules/<release>/ modules_install tree
#   <out-dir>/kernel-build.json              provenance + digests
#   <out-dir>/build/                         Kbuild O= output tree
#   <out-dir>/logs/
#
# --config-only stops after generating, syncing and validating the config
# (useful on hosts where only a kernel source/Kconfig tree is available).

set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd -P)"

OUT_DIR="${CIDER_KERNEL_OUT:-/tmp/cider-kernel-out}"
SOURCE="${CIDER_KERNEL_SRC:-}"
CONFIG_FRAGMENT="${SCRIPT_DIR}/cider-x86_64.config"
BASE_DEFCONFIG="x86_64_defconfig"
BASE_CONFIG=""
DEFCONFIG_SET=0
JOBS="${CIDER_KERNEL_JOBS:-2}"
CONFIG_ONLY=0

usage() {
  cat <<'EOF'
Usage: build-kernel.sh --source DIR [OPTIONS]

Builds a custom x86_64 Linux kernel out-of-tree, without root and without
modifying the source tree or host /boot / /lib/modules.

Options:
  --source DIR         clean Linux kernel source tree (required; nothing is downloaded)
  --out-dir DIR        build/artifact directory outside the repository
                       (default: /tmp/cider-kernel-out)
  --config PATH        Kconfig fragment to merge last
                       (default: images/linux/cider-x86_64.config)
  --base-config PATH   start from this full .config instead of a defconfig target
  --defconfig NAME     base defconfig target (default: x86_64_defconfig)
  --jobs N             parallel build jobs (default: 2, or $CIDER_KERNEL_JOBS)
  --config-only        generate/validate config and stop before compiling
  -h, --help           show this help

Environment:
  CIDER_KERNEL_SRC, CIDER_KERNEL_OUT, CIDER_KERNEL_JOBS
  SOURCE_DATE_EPOCH, KBUILD_BUILD_USER, KBUILD_BUILD_HOST,
  KBUILD_BUILD_VERSION, KBUILD_BUILD_TIMESTAMP (reproducibility controls)
EOF
}

die() {
  printf '[build-kernel] ERROR: %s\n' "$*" >&2
  exit 1
}

log() {
  printf '[build-kernel] %s\n' "$*"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --source) SOURCE="${2:-}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --config) CONFIG_FRAGMENT="${2:-}"; shift 2 ;;
    --base-config) BASE_CONFIG="${2:-}"; shift 2 ;;
    --defconfig) BASE_DEFCONFIG="${2:-}"; DEFCONFIG_SET=1; shift 2 ;;
    --jobs) JOBS="${2:-}"; shift 2 ;;
    --config-only) CONFIG_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

[ -n "${JOBS}" ] && [[ "${JOBS}" =~ ^[0-9]+$ ]] && [ "${JOBS}" -ge 1 ] \
  || die "--jobs must be a positive integer: ${JOBS}"

[ -n "${SOURCE}" ] || die "--source DIR is required (a clean Linux kernel source tree; nothing is downloaded)"
[ -d "${SOURCE}" ] || die "kernel source directory not found: ${SOURCE}"
SOURCE="$(cd "${SOURCE}" && pwd -P)"
[ -f "${SOURCE}/Makefile" ] && [ -f "${SOURCE}/Kconfig" ] \
  || die "not a Linux kernel source tree (missing Makefile/Kconfig): ${SOURCE}"

read_makefile_var() {
  awk -F'=' -v key="$1" '
    $1 ~ ("^[ \t]*" key "[ \t]*$") {
      v = $2
      gsub(/^[ \t]+|[ \t]+$/, "", v)
      print v
      exit
    }' "${SOURCE}/Makefile"
}
V_MAJOR="$(read_makefile_var VERSION)"
V_PATCHLEVEL="$(read_makefile_var PATCHLEVEL)"
V_SUBLEVEL="$(read_makefile_var SUBLEVEL)"
[[ "${V_MAJOR}" =~ ^[0-9]+$ && "${V_PATCHLEVEL}" =~ ^[0-9]+$ ]] \
  || die "cannot parse VERSION/PATCHLEVEL from ${SOURCE}/Makefile"
V_SUBLEVEL="${V_SUBLEVEL:-0}"
[[ "${V_SUBLEVEL}" =~ ^[0-9]+$ ]] || die "cannot parse SUBLEVEL from ${SOURCE}/Makefile"
SOURCE_VERSION="${V_MAJOR}.${V_PATCHLEVEL}.${V_SUBLEVEL}"
if [ "${V_MAJOR}" -lt 5 ] || { [ "${V_MAJOR}" -eq 5 ] && [ "${V_PATCHLEVEL}" -lt 11 ]; }; then
  die "kernel source ${SOURCE_VERSION} is older than Linux 5.11; Cider requires Syscall User Dispatch (SUD)"
fi

# Kbuild's own O= check rejects these; catch them early with a clear message
# and never run mrproper/clean against the user's source tree.
for dirty in "${SOURCE}/.config" "${SOURCE}/include/config" \
             "${SOURCE}/include/generated" "${SOURCE}/arch/x86/include/generated"; do
  if [ -e "${dirty}" ]; then
    die "kernel source tree is not clean (${dirty} exists); use a clean source tree (run mrproper only on a disposable copy); build-kernel.sh never writes into --source"
  fi
done

[ -n "${OUT_DIR}" ] || die "--out-dir must not be empty"
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd -P)"
case "${OUT_DIR}/" in
  "${REPO_ROOT}/"*) die "refusing to write artifacts inside the repository: ${OUT_DIR}" ;;
  "${SOURCE}/"*) die "refusing --out-dir inside --source (out-of-tree build required): ${OUT_DIR}" ;;
esac
for generated in "${OUT_DIR}/build" "${OUT_DIR}/modules"; do
  case "${SOURCE}/" in
    "${generated}/"*) die "refusing --source inside a generated output path (${generated}): ${SOURCE}" ;;
  esac
done

[ -n "${CONFIG_FRAGMENT}" ] || die "--config must not be empty"
[ -f "${CONFIG_FRAGMENT}" ] && [ -r "${CONFIG_FRAGMENT}" ] \
  || die "config fragment is not readable: ${CONFIG_FRAGMENT}"
CONFIG_FRAGMENT="$(cd "$(dirname "${CONFIG_FRAGMENT}")" && pwd -P)/$(basename "${CONFIG_FRAGMENT}")"

if [ -n "${BASE_CONFIG}" ]; then
  [ "${DEFCONFIG_SET}" -eq 0 ] || die "--base-config and --defconfig are mutually exclusive"
  [ -f "${BASE_CONFIG}" ] && [ -r "${BASE_CONFIG}" ] \
    || die "base config is not readable: ${BASE_CONFIG}"
  BASE_CONFIG="$(cd "$(dirname "${BASE_CONFIG}")" && pwd -P)/$(basename "${BASE_CONFIG}")"
fi

for tool in make python3 awk sed grep find sha256sum install; do
  command -v "${tool}" >/dev/null 2>&1 || die "required host tool not found: ${tool}"
done
HOSTCC_BIN="${HOSTCC:-gcc}"
command -v "${HOSTCC_BIN}" >/dev/null 2>&1 \
  || die "host C compiler not found for Kconfig: ${HOSTCC_BIN}"
if [ "${CONFIG_ONLY}" != "1" ]; then
  CC_BIN="${CC:-gcc}"
  command -v "${CC_BIN}" >/dev/null 2>&1 \
    || die "C compiler not found for kernel build: ${CC_BIN}"
fi

mkdir -p "${OUT_DIR}/logs"
BUILD_DIR="${OUT_DIR}/build"

log "source: ${SOURCE} (${SOURCE_VERSION})"
log "out-dir: ${OUT_DIR}"
log "config fragment: ${CONFIG_FRAGMENT}"
log "base: ${BASE_CONFIG:-${BASE_DEFCONFIG}}"
log "jobs: ${JOBS}"

# Start from a clean output tree so repeated invocations cannot inherit stale
# config/modules.  Only known artifact paths inside --out-dir are removed.
rm -rf "${BUILD_DIR}" "${OUT_DIR}/modules"
rm -f "${OUT_DIR}/vmlinuz" "${OUT_DIR}/config" "${OUT_DIR}/System.map" \
      "${OUT_DIR}/release" "${OUT_DIR}/kernel-build.json"
mkdir -p "${BUILD_DIR}"

export LC_ALL=C
export TZ=UTC
export KBUILD_BUILD_USER="${KBUILD_BUILD_USER:-cider}"
export KBUILD_BUILD_HOST="${KBUILD_BUILD_HOST:-cider}"
export KBUILD_BUILD_VERSION="${KBUILD_BUILD_VERSION:-1}"
if [ -n "${SOURCE_DATE_EPOCH:-}" ] && [ -z "${KBUILD_BUILD_TIMESTAMP:-}" ]; then
  if ts="$(date -u -d "@${SOURCE_DATE_EPOCH}" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"; then
    export KBUILD_BUILD_TIMESTAMP="${ts}"
  fi
fi

make_base=(make -C "${SOURCE}" O="${BUILD_DIR}" ARCH=x86_64)

if [ -n "${BASE_CONFIG}" ]; then
  install -m 0644 "${BASE_CONFIG}" "${BUILD_DIR}/.config"
  base_desc="${BASE_CONFIG}"
else
  log "generating base config: ${BASE_DEFCONFIG}"
  if ! "${make_base[@]}" "${BASE_DEFCONFIG}" > "${OUT_DIR}/logs/configure.log" 2>&1; then
    tail -n 40 "${OUT_DIR}/logs/configure.log" >&2 || true
    die "make ${BASE_DEFCONFIG} failed (log: ${OUT_DIR}/logs/configure.log)"
  fi
  base_desc="${BASE_DEFCONFIG}"
fi

if ! python3 "${SCRIPT_DIR}/check-kernel-config.py" merge \
    --base "${BUILD_DIR}/.config" \
    --fragment "${CONFIG_FRAGMENT}" \
    --out "${BUILD_DIR}/.config.merged" \
    > "${OUT_DIR}/logs/config-merge.log" 2>&1; then
  cat "${OUT_DIR}/logs/config-merge.log" >&2 || true
  die "failed to merge kernel config fragment: ${CONFIG_FRAGMENT}"
fi
mv -f "${BUILD_DIR}/.config.merged" "${BUILD_DIR}/.config"

for target in olddefconfig syncconfig; do
  if ! "${make_base[@]}" "${target}" > "${OUT_DIR}/logs/${target}.log" 2>&1; then
    tail -n 40 "${OUT_DIR}/logs/${target}.log" >&2 || true
    die "make ${target} failed (log: ${OUT_DIR}/logs/${target}.log)"
  fi
done

if ! python3 "${SCRIPT_DIR}/check-kernel-config.py" check \
    --config "${BUILD_DIR}/.config" \
    --json-out "${OUT_DIR}/logs/kernel-config.json" \
    --tsv-out "${OUT_DIR}/logs/builtin-config.tsv" \
    > "${OUT_DIR}/logs/config-check.log" 2>&1; then
  cat "${OUT_DIR}/logs/config-check.log" >&2 || true
  die "generated kernel config lacks required capabilities (log: ${OUT_DIR}/logs/config-check.log)"
fi
log "$(tail -n 1 "${OUT_DIR}/logs/config-check.log")"
install -m 0644 "${BUILD_DIR}/.config" "${OUT_DIR}/config"

OVERLAY_MODE="$(python3 - "${OUT_DIR}/logs/kernel-config.json" <<'PY'
import json, sys
with open(sys.argv[1], 'r', encoding='utf-8') as f:
    print(json.load(f).get('overlay', 'missing'))
PY
)"

RELEASE="$("${make_base[@]}" -s kernelrelease 2>/dev/null | tail -n 1 || true)"
if [ -z "${RELEASE}" ]; then
  localver="$(sed -n 's/^CONFIG_LOCALVERSION="\(.*\)"$/\1/p' "${OUT_DIR}/config" | head -n 1 || true)"
  RELEASE="${SOURCE_VERSION}${localver}"
fi
[ -n "${RELEASE}" ] || die "could not determine kernel release"
printf '%s\n' "${RELEASE}" > "${OUT_DIR}/release"
log "release: ${RELEASE} (overlay=${OVERLAY_MODE})"

if [ "${CONFIG_ONLY}" != "1" ]; then
  targets=(bzImage)
  MODULES_ENABLED=0
  if grep -q '^CONFIG_MODULES=y$' "${OUT_DIR}/config"; then
    MODULES_ENABLED=1
    targets+=(modules)
  fi
  log "building: ${targets[*]} (jobs=${JOBS})"
  if ! "${make_base[@]}" -j"${JOBS}" "${targets[@]}" > "${OUT_DIR}/logs/build.log" 2>&1; then
    tail -n 60 "${OUT_DIR}/logs/build.log" >&2 || true
    die "kernel build failed (log: ${OUT_DIR}/logs/build.log)"
  fi
  [ -f "${BUILD_DIR}/arch/x86/boot/bzImage" ] \
    || die "kernel build did not produce arch/x86/boot/bzImage"
  install -m 0644 "${BUILD_DIR}/arch/x86/boot/bzImage" "${OUT_DIR}/vmlinuz"
  if [ -f "${BUILD_DIR}/System.map" ]; then
    install -m 0644 "${BUILD_DIR}/System.map" "${OUT_DIR}/System.map"
  fi

  if [ "${MODULES_ENABLED}" = "1" ]; then
    if ! command -v depmod >/dev/null 2>&1; then
      log "WARN: depmod not found; modules.dep may be absent (build-initrd.sh regenerates it from staged modules)"
    fi
    mkdir -p "${OUT_DIR}/modules"
    if ! "${make_base[@]}" INSTALL_MOD_PATH="${OUT_DIR}/modules" modules_install \
        > "${OUT_DIR}/logs/modules-install.log" 2>&1; then
      tail -n 40 "${OUT_DIR}/logs/modules-install.log" >&2 || true
      die "modules_install failed (log: ${OUT_DIR}/logs/modules-install.log)"
    fi
    # Do not keep build/source symlinks pointing back into the temporary build
    # tree; the staged module tree must stay self-contained for the initrd.
    for link in "${OUT_DIR}/modules/lib/modules/${RELEASE}/build" \
                "${OUT_DIR}/modules/lib/modules/${RELEASE}/source"; do
      if [ -L "${link}" ]; then
        rm -f "${link}"
      fi
    done
    if [ "${OVERLAY_MODE}" = "module" ]; then
      if ! find "${OUT_DIR}/modules/lib/modules/${RELEASE}" \
          -path '*/fs/overlayfs/overlay.ko*' -type f -print -quit | grep -q .; then
        die "CONFIG_OVERLAY_FS=m but overlay.ko was not installed under ${OUT_DIR}/modules/lib/modules/${RELEASE}"
      fi
    fi
  fi
fi

export BK_OUT_DIR="${OUT_DIR}"
export BK_SOURCE="${SOURCE}"
export BK_SOURCE_VERSION="${SOURCE_VERSION}"
export BK_RELEASE="${RELEASE}"
export BK_CONFIG="${OUT_DIR}/config"
export BK_FRAGMENT="${CONFIG_FRAGMENT}"
export BK_BASE_DESC="${base_desc}"
export BK_OVERLAY_MODE="${OVERLAY_MODE}"
export BK_CONFIG_ONLY="${CONFIG_ONLY}"
export BK_JOBS="${JOBS}"
export BK_MODULES_ENABLED="${MODULES_ENABLED:-0}"
export BK_SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-}"
export BK_BUILD_USER="${KBUILD_BUILD_USER}"
export BK_BUILD_HOST="${KBUILD_BUILD_HOST}"
export BK_BUILD_VERSION="${KBUILD_BUILD_VERSION}"
export BK_BUILD_TIMESTAMP="${KBUILD_BUILD_TIMESTAMP:-}"

python3 - <<'PY'
import hashlib, json, os

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

E = os.environ
out = E['BK_OUT_DIR']
image_path = os.path.join(out, 'vmlinuz')
image = None
if os.path.isfile(image_path):
    image = {
        'path': image_path,
        'sha256': sha(image_path),
        'size': os.path.getsize(image_path),
    }
modules_root = os.path.join(out, 'modules')
mod_dir = os.path.join(modules_root, 'lib', 'modules', E['BK_RELEASE'])
module_count = 0
if os.path.isdir(mod_dir):
    for root, dirs, files in os.walk(mod_dir):
        dirs.sort()
        for name in files:
            if name.endswith(('.ko', '.ko.zst', '.ko.xz', '.ko.gz')):
                module_count += 1

manifest = {
    'schema': 'cider-kernel-build-v1',
    'config_only': E['BK_CONFIG_ONLY'] == '1',
    'source': {
        'path': E['BK_SOURCE'],
        'version': E['BK_SOURCE_VERSION'],
        'arch': 'x86_64',
    },
    'release': E['BK_RELEASE'],
    'base': E['BK_BASE_DESC'],
    'fragment': {
        'path': E['BK_FRAGMENT'],
        'sha256': sha(E['BK_FRAGMENT']),
    },
    'config': {
        'path': E['BK_CONFIG'],
        'sha256': sha(E['BK_CONFIG']),
        'overlay': E['BK_OVERLAY_MODE'],
    },
    'image': image,
    'modules': {
        'enabled': E['BK_MODULES_ENABLED'] == '1',
        'install_root': modules_root,
        'release_dir': mod_dir,
        'count': module_count,
        'overlay': E['BK_OVERLAY_MODE'],
    },
    'build': {
        'jobs': int(E['BK_JOBS']),
        'source_date_epoch': E['BK_SOURCE_DATE_EPOCH'] or None,
        'kbuild_build_user': E['BK_BUILD_USER'],
        'kbuild_build_host': E['BK_BUILD_HOST'],
        'kbuild_build_version': E['BK_BUILD_VERSION'],
        'kbuild_build_timestamp': E['BK_BUILD_TIMESTAMP'] or None,
    },
    'note': 'Out-of-tree unprivileged build; host /boot and /lib/modules were not modified. Set SOURCE_DATE_EPOCH/KBUILD_BUILD_* for reproducible builds.',
}
with open(os.path.join(out, 'kernel-build.json'), 'w', encoding='utf-8') as f:
    json.dump(manifest, f, indent=2, sort_keys=False)
    f.write('\n')
PY

if [ "${CONFIG_ONLY}" = "1" ]; then
  log "config-only: no kernel image was compiled"
else
  log "kernel image: ${OUT_DIR}/vmlinuz"
  log "modules: ${OUT_DIR}/modules/lib/modules/${RELEASE}"
fi
log "config: ${OUT_DIR}/config (overlay=${OVERLAY_MODE})"
log "manifest: ${OUT_DIR}/kernel-build.json"
log "artifacts are outside the repository: ${OUT_DIR}"
