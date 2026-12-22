#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 2 task G: `qemu-boot` driver.
#
# Boots the minimal Linux initramfs under QEMU (q35/TCG/-cpu max) with a random
# per-run token and verifies:
#   - unprivileged kernel probes: SUD, 4 KiB pages, signal altstack, fork
#   - `cider --help`: exit 0, empty stdout, exact 3-line stderr banner once
#   - explicit guest request with no guest image fails with an error, empty
#     stdout and the banner still printed exactly once
#   - clean ACPI poweroff (QEMU exits 0 under -no-reboot)
#
# Usage:
#   run-qemu-boot.sh [--out-dir DIR] [--kernel PATH] [--initrd PATH] [--rebuild]
#                    [--memory MB] [--smp N] [--timeout SEC] [--qemu PATH]

set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd -P)"

OUT_DIR="${CIDER_P2G_OUT:-/tmp/cider-p2g-out}"
KERNEL=""
KERNEL_BUILD=""
INITRD=""
REBUILD=0
MEMORY=2048
SMP=2
TIMEOUT_SEC=600
ACCEL="tcg"
QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"

usage() {
  cat <<'EOF'
Usage: run-qemu-boot.sh [OPTIONS]

Options:
  --out-dir DIR    artifact/log directory outside the repository (default: /tmp/cider-p2g-out)
  --kernel PATH    kernel image (default: from manifest.json or readable /boot/vmlinuz)
  --kernel-build DIR  custom kernel build output (build-kernel.sh); passed to
                   build-initrd.sh when rebuilding and used as kernel fallback
  --initrd PATH    initramfs image (default: <out-dir>/initrd.img.gz)
  --rebuild        rebuild initrd via build-initrd.sh before running
  --memory MB      guest RAM in MiB (default: 2048)
  --smp N          guest vCPUs (default: 2)
  --timeout SEC    total QEMU timeout in seconds (default: 600)
  --accel tcg|kvm  QEMU accelerator (default: tcg; -cpu max for tcg, -cpu host for kvm)
  --qemu PATH      qemu-system-x86_64 binary (default from $QEMU_BIN)
  -h, --help       show this help
EOF
}

die() { printf '[qemu-boot] ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf '[qemu-boot] %s\n' "$*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --kernel) KERNEL="${2:-}"; shift 2 ;;
    --kernel-build) KERNEL_BUILD="${2:-}"; shift 2 ;;
    --initrd) INITRD="${2:-}"; shift 2 ;;
    --rebuild) REBUILD=1; shift ;;
    --memory) MEMORY="${2:-}"; shift 2 ;;
    --smp) SMP="${2:-}"; shift 2 ;;
    --timeout) TIMEOUT_SEC="${2:-}"; shift 2 ;;
    --accel) ACCEL="${2:-}"; shift 2 ;;
    --qemu) QEMU_BIN="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

[ -n "${OUT_DIR}" ] || die "--out-dir must not be empty"
mkdir -p "${OUT_DIR}/logs"
OUT_DIR="$(cd "${OUT_DIR}" && pwd -P)"
case "${OUT_DIR}/" in
  "${REPO_ROOT}/"*) die "refusing to write artifacts inside the repository: ${OUT_DIR}" ;;
esac

command -v "${QEMU_BIN}" >/dev/null 2>&1 || die "QEMU binary not found: ${QEMU_BIN}"
command -v python3 >/dev/null 2>&1 || die "python3 not found"
command -v timeout >/dev/null 2>&1 || die "timeout (coreutils) not found"

# ---------------------------------------------------------------------------
# Resolve/create initramfs.
# ---------------------------------------------------------------------------
if [ -z "${INITRD}" ]; then
  INITRD="${OUT_DIR}/initrd.img.gz"
  if [ "${REBUILD}" = "1" ] || [ ! -f "${INITRD}" ]; then
    log "building initramfs via build-initrd.sh"
    build_args=(--out-dir "${OUT_DIR}")
    if [ -n "${KERNEL}" ]; then
      build_args+=(--kernel "${KERNEL}")
    fi
    if [ -n "${KERNEL_BUILD}" ]; then
      build_args+=(--kernel-build "${KERNEL_BUILD}")
    fi
    if ! bash "${SCRIPT_DIR}/build-initrd.sh" "${build_args[@]}" > "${OUT_DIR}/logs/build-initrd.log" 2>&1; then
      tail -n 40 "${OUT_DIR}/logs/build-initrd.log" >&2 || true
      die "build-initrd.sh failed (log: ${OUT_DIR}/logs/build-initrd.log)"
    fi
  fi
fi
[ -f "${INITRD}" ] && [ -r "${INITRD}" ] || die "initrd is not a readable regular file: ${INITRD}"

# ---------------------------------------------------------------------------
# Resolve kernel path (argument, manifest, or readable defaults).
# ---------------------------------------------------------------------------
if [ -z "${KERNEL}" ] && [ -n "${KERNEL_BUILD}" ]; then
  for cand in "${KERNEL_BUILD}/vmlinuz" "${KERNEL_BUILD}/build/arch/x86/boot/bzImage"; do
    if [ -f "${cand}" ] && [ -r "${cand}" ]; then
      KERNEL="${cand}"
      break
    fi
  done
fi
if [ -z "${KERNEL}" ] && [ -f "${OUT_DIR}/manifest.json" ]; then
  KERNEL="$(python3 - "${OUT_DIR}/manifest.json" <<'PY'
import json, sys
try:
    with open(sys.argv[1], 'r', encoding='utf-8') as f:
        data = json.load(f)
    print(data.get('kernel', {}).get('path', ''))
except Exception:
    print('')
PY
)"
fi
if [ -z "${KERNEL}" ]; then
  for cand in "/boot/vmlinuz-$(uname -r)" "/boot/vmlinuz" \
              "${OUT_DIR}/kernel/vmlinuz-$(uname -r)" \
              "${OUT_DIR}/kernel-extract/boot/vmlinuz-$(uname -r)" \
              "/tmp/kernel-extract/boot/vmlinuz-$(uname -r)"; do
    if [ -f "${cand}" ] && [ -r "${cand}" ]; then
      KERNEL="${cand}"
      break
    fi
  done
fi
[ -n "${KERNEL}" ] || die "no readable kernel image found; pass --kernel PATH"
[ -f "${KERNEL}" ] && [ -r "${KERNEL}" ] || die "kernel is not a readable regular file: ${KERNEL}"
KERNEL="$(cd "$(dirname "${KERNEL}")" && pwd -P)/$(basename "${KERNEL}")"

# ---------------------------------------------------------------------------
# Run QEMU boot test with a fresh random token.
# ---------------------------------------------------------------------------
TOKEN="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
[ "${#TOKEN}" -eq 32 ] || die "failed to generate a 32-hex random token"
LOG_PREFIX="${OUT_DIR}/logs/qemu-boot-${TOKEN}"
SERIAL_LOG="${LOG_PREFIX}.serial.log"
QEMU_ERR_LOG="${LOG_PREFIX}.qemu.err.log"
CMD_LOG="${LOG_PREFIX}.cmd"

case "${ACCEL}" in
  tcg) QEMU_CPU="max" ;;
  kvm) QEMU_CPU="host" ;;
  *) die "unsupported --accel: ${ACCEL} (expected tcg or kvm)" ;;
esac

APPEND="console=ttyS0 loglevel=4 rdinit=/init cider.test=boot cider.token=${TOKEN}"
qemu_args=(
  -machine q35 -accel "${ACCEL}" -cpu "${QEMU_CPU}" -m "${MEMORY}" -smp "${SMP}"
  -nodefaults -no-reboot -display none -serial stdio -nic none
  -kernel "${KERNEL}" -initrd "${INITRD}"
  -append "${APPEND}"
)
{
  printf 'kernel=%s\n' "${KERNEL}"
  printf 'initrd=%s\n' "${INITRD}"
  printf 'token=%s\n' "${TOKEN}"
  printf 'append=%s\n' "${APPEND}"
  printf 'accel=%s cpu=%s\n' "${ACCEL}" "${QEMU_CPU}"
  printf 'command=%q ' "${QEMU_BIN}"
  printf '%q ' "${qemu_args[@]}"
  printf '\n'
} > "${CMD_LOG}"

log "kernel=${KERNEL}"
log "initrd=${INITRD}"
log "token=${TOKEN}"
log "serial log: ${SERIAL_LOG}"

set +e
timeout --signal=TERM --kill-after=10 "${TIMEOUT_SEC}" \
  "${QEMU_BIN}" "${qemu_args[@]}" < /dev/null > "${SERIAL_LOG}" 2> "${QEMU_ERR_LOG}"
QEMU_RC=$?
set -e
log "qemu exited rc=${QEMU_RC}"

overall=0
if [ "${QEMU_RC}" -eq 124 ]; then
  log "FAIL: QEMU timed out after ${TIMEOUT_SEC}s"
  overall=1
elif [ "${QEMU_RC}" -ne 0 ]; then
  log "FAIL: QEMU exited with status ${QEMU_RC}"
  overall=1
fi

if [ -s "${QEMU_ERR_LOG}" ]; then
  log "QEMU stderr (first 10 lines):"
  head -n 10 "${QEMU_ERR_LOG}" || true
fi

if grep -Eq 'Kernel panic|Oops:|general protection fault|BUG: kernel' "${SERIAL_LOG}"; then
  log "FAIL: kernel panic/oops detected in serial log"
  grep -E 'Kernel panic|Oops:|general protection fault|BUG: kernel' "${SERIAL_LOG}" | head -n 5 || true
  overall=1
fi

set +e
python3 "${SCRIPT_DIR}/validate_serial.py" --mode boot --token "${TOKEN}" --log "${SERIAL_LOG}"
VAL_RC=$?
set -e
if [ "${VAL_RC}" -ne 0 ]; then
  overall=1
fi

if [ "${overall}" -eq 0 ]; then
  printf 'RESULT: PASS qemu-boot token=%s qemu_rc=%s serial_log=%s\n' "${TOKEN}" "${QEMU_RC}" "${SERIAL_LOG}"
  exit 0
else
  printf 'RESULT: FAIL qemu-boot token=%s qemu_rc=%s serial_log=%s\n' "${TOKEN}" "${QEMU_RC}" "${SERIAL_LOG}"
  log "serial log tail:"
  tail -n 30 "${SERIAL_LOG}" || true
  exit 1
fi
