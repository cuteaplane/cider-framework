#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 2 task G: `qemu-guest` driver.
#
# Attaches a read-only raw ext4 image as a virtio block device (vda), boots the
# minimal Linux initramfs twice (cold boots) with a fresh random token per boot
# and verifies:
#   - the read-only image is mounted ro; OverlayFS upper/work live on tmpfs
#   - unprivileged marker writes land in the overlay upper layer, never in the
#     read-only lower image
#   - `uname -m` and `sh -c 'exit 7'` run in the VM and through `cider` with
#     the guest macOS binaries; exit code 7 is propagated unchanged
#   - the second cold boot cannot see the first boot's marker
#   - the host and guest sha256 digests of the image are identical before/after
#     every boot
#
# Usage:
#   run-qemu-guest.sh [--out-dir DIR] [--kernel PATH] [--initrd PATH] [--rebuild]
#                     [--guest-root DIR | --guest-image PATH] [--rebuild-image]
#                     [--memory MB] [--smp N] [--timeout SEC] [--cold-boots N]

set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd -P)"

OUT_DIR="${CIDER_P2G_OUT:-/tmp/cider-p2g-out}"
KERNEL=""
KERNEL_BUILD=""
INITRD=""
REBUILD=0
GUEST_ROOT_ARG=""
GUEST_IMAGE_ARG=""
REBUILD_IMAGE=0
MEMORY=4096
SMP=2
TIMEOUT_SEC=600
COLD_BOOTS=2
GUEST_DEV="/dev/vda"
ACCEL="auto"
QEMU_CPU_OVERRIDE=""
ALLOW_SKIP_MACOS=0
CIDER_TIMEOUT_MS=300000
QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
DEFAULT_P2_ROOT="/home/cuteaplane/.gemini/antigravity/scratch/macos-rootfs"

usage() {
  cat <<'EOF'
Usage: run-qemu-guest.sh [OPTIONS]

Options:
  --out-dir DIR      artifact/log directory outside the repository (default: /tmp/cider-p2g-out)
  --kernel PATH      kernel image (default: from manifest.json or readable /boot/vmlinuz)
  --kernel-build DIR custom kernel build output (build-kernel.sh); passed to
                     build-initrd.sh when rebuilding and used as kernel fallback
  --initrd PATH      initramfs image (default: <out-dir>/initrd.img.gz)
  --rebuild          rebuild initrd via build-initrd.sh before running
  --guest-root DIR   build a raw ext4 image from this guest directory
  --guest-image PATH use an existing raw ext4 image as read-only virtio disk
  --rebuild-image    force rebuilding <out-dir>/guest/cider-guest-ro.img
  --memory MB        guest RAM in MiB (default: 4096)
  --smp N            guest vCPUs (default: 2)
  --timeout SEC      timeout per cold boot in seconds (default: 600)
  --cold-boots N     number of cold boots (default: 2; use >=2 for isolation check)
  --device DEV       guest block device path (default: /dev/vda)
  --accel tcg|kvm|auto  QEMU accelerator (default: auto: kvm if usable, else tcg)
  --cpu CPU          override the QEMU -cpu model (default: max for tcg, host,+invtsc for kvm)
  --cider-timeout-ms N  per-cider-run timeout in ms (default: 300000)
  --allow-skip-macos skip cider-on-macOS-guest checks (TCG/commpage workaround;
                     only for environments without KVM; not a full acceptance pass)
  --qemu PATH        qemu-system-x86_64 binary (default from $QEMU_BIN)
  -h, --help         show this help
EOF
}

die() { printf '[qemu-guest] ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf '[qemu-guest] %s\n' "$*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --kernel) KERNEL="${2:-}"; shift 2 ;;
    --kernel-build) KERNEL_BUILD="${2:-}"; shift 2 ;;
    --initrd) INITRD="${2:-}"; shift 2 ;;
    --rebuild) REBUILD=1; shift ;;
    --guest-root) GUEST_ROOT_ARG="${2:-}"; shift 2 ;;
    --guest-image) GUEST_IMAGE_ARG="${2:-}"; shift 2 ;;
    --rebuild-image) REBUILD_IMAGE=1; shift ;;
    --memory) MEMORY="${2:-}"; shift 2 ;;
    --smp) SMP="${2:-}"; shift 2 ;;
    --timeout) TIMEOUT_SEC="${2:-}"; shift 2 ;;
    --cold-boots) COLD_BOOTS="${2:-}"; shift 2 ;;
    --device) GUEST_DEV="${2:-}"; shift 2 ;;
    --accel) ACCEL="${2:-}"; shift 2 ;;
    --cpu) QEMU_CPU_OVERRIDE="${2:-}"; shift 2 ;;
    --cider-timeout-ms) CIDER_TIMEOUT_MS="${2:-}"; shift 2 ;;
    --allow-skip-macos) ALLOW_SKIP_MACOS=1; shift ;;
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
[[ "${COLD_BOOTS}" =~ ^[0-9]+$ ]] && [ "${COLD_BOOTS}" -ge 1 ] || die "--cold-boots must be a positive integer"

command -v "${QEMU_BIN}" >/dev/null 2>&1 || die "QEMU binary not found: ${QEMU_BIN}"
command -v python3 >/dev/null 2>&1 || die "python3 not found"
command -v timeout >/dev/null 2>&1 || die "timeout (coreutils) not found"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum not found"

if [ "${ACCEL}" = "auto" ]; then
  if [ -c /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    ACCEL="kvm"
  else
    ACCEL="tcg"
  fi
fi
case "${ACCEL}" in
  tcg) QEMU_CPU="max" ;;
  kvm) QEMU_CPU="host,+invtsc" ;;
  *) die "unsupported --accel: ${ACCEL} (expected tcg, kvm or auto)" ;;
esac
if [ -n "${QEMU_CPU_OVERRIDE}" ]; then
  QEMU_CPU="${QEMU_CPU_OVERRIDE}"
fi
log "accelerator: ${ACCEL} (-cpu ${QEMU_CPU})"
if [ "${ACCEL}" = "tcg" ] && [ "${ALLOW_SKIP_MACOS}" = "0" ]; then
  log "WARN: TCG guest may not expose invariant TSC; cider-on-macOS checks can spin in __commpage_gettimeofday (use KVM or --allow-skip-macos)"
fi

# ---------------------------------------------------------------------------
# Resolve/create initramfs and kernel.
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
# Resolve or build the read-only raw ext4 guest image.
# ---------------------------------------------------------------------------
build_guest_image() {
  local root="$1" img="$2"
  local stamp_file="${img}.stamp"
  local stamp
  stamp="$(cd "${root}" && find . -printf '%P|%y|%s|%T@\n' 2>/dev/null | LC_ALL=C sort | sha256sum | awk '{print $1}')"
  if [ "${REBUILD_IMAGE}" != "1" ] && [ -f "${img}" ] && [ -f "${stamp_file}" ]; then
    local old_stamp
    old_stamp="$(cat "${stamp_file}")"
    if [ "${old_stamp}" = "${root}|${stamp}|v2-lostfound-removed" ]; then
      log "reusing guest image ${img} (source=${root} stamp=${stamp:0:12})"
      return 0
    fi
  fi
  command -v mke2fs >/dev/null 2>&1 || die "mke2fs not found; install e2fsprogs or pass --guest-image PATH"
  command -v mke2fs >/dev/null 2>&1 && mke2fs -V >/dev/null 2>&1
  local used_kb size_kb
  used_kb="$(du -sk "${root}" | awk '{print $1}')"
  # 20% headroom + 64 MiB slack, aligned to 1 MiB, minimum 16 MiB.
  size_kb=$(( used_kb + used_kb / 5 + 65536 ))
  size_kb=$(( (size_kb + 1023) / 1024 * 1024 ))
  [ "${size_kb}" -ge 16384 ] || size_kb=16384
  mkdir -p "$(dirname "${img}")"
  rm -f "${img}" "${stamp_file}"
  log "building read-only raw ext4 guest image ${img} from ${root} (${size_kb} KiB)"
  truncate -s "${size_kb}K" "${img}" || die "truncate failed for ${img}"
  if ! mke2fs -q -t ext4 -b 4096 -m 0 -L cider-guest-ro -d "${root}" "${img}" \
       > "${OUT_DIR}/logs/mke2fs-guest.log" 2>&1; then
    tail -n 20 "${OUT_DIR}/logs/mke2fs-guest.log" >&2 || true
    die "mke2fs failed (log: ${OUT_DIR}/logs/mke2fs-guest.log)"
  fi
  # mke2fs always creates a root-owned 0700 lost+found directory; an
  # unprivileged guest copy of the root cannot open it, so drop it from the
  # read-only test image while the image is offline.
  if command -v debugfs >/dev/null 2>&1; then
    if ! debugfs -w -R "rmdir lost+found" "${img}" > "${OUT_DIR}/logs/debugfs-guest.log" 2>&1; then
      tail -n 20 "${OUT_DIR}/logs/debugfs-guest.log" >&2 || true
      die "debugfs failed to remove lost+found from ${img}"
    fi
  else
    die "debugfs not found; install e2fsprogs"
  fi
  printf '%s|%s|v2-lostfound-removed\n' "${root}" "${stamp}" > "${stamp_file}"
}

GUEST_IMAGE=""
if [ -n "${GUEST_IMAGE_ARG}" ]; then
  GUEST_IMAGE="${GUEST_IMAGE_ARG}"
  [ -f "${GUEST_IMAGE}" ] && [ -r "${GUEST_IMAGE}" ] || die "guest image is not a readable regular file: ${GUEST_IMAGE}"
  GUEST_IMAGE="$(cd "$(dirname "${GUEST_IMAGE}")" && pwd -P)/$(basename "${GUEST_IMAGE}")"
else
  GUEST_ROOT="${GUEST_ROOT_ARG}"
  if [ -z "${GUEST_ROOT}" ] && [ -n "${CIDER_P2_ROOT:-}" ]; then
    GUEST_ROOT="${CIDER_P2_ROOT}"
  fi
  if [ -z "${GUEST_ROOT}" ] && [ -d "${DEFAULT_P2_ROOT}" ]; then
    GUEST_ROOT="${DEFAULT_P2_ROOT}"
  fi
  [ -n "${GUEST_ROOT}" ] || die "no guest root: pass --guest-root DIR or --guest-image PATH (or set CIDER_P2_ROOT)"
  [ -d "${GUEST_ROOT}" ] || die "guest root is not a directory: ${GUEST_ROOT}"
  GUEST_ROOT="$(cd "${GUEST_ROOT}" && pwd -P)"
  GUEST_IMAGE="${OUT_DIR}/guest/cider-guest-ro.img"
  build_guest_image "${GUEST_ROOT}" "${GUEST_IMAGE}"
fi

HOST_SHA_BEFORE="$(sha256sum "${GUEST_IMAGE}" | awk '{print $1}')"
HOST_SIZE="$(stat -c '%s' "${GUEST_IMAGE}")"
log "kernel=${KERNEL}"
log "initrd=${INITRD}"
log "guest image=${GUEST_IMAGE} size=${HOST_SIZE} sha256=${HOST_SHA_BEFORE}"

# ---------------------------------------------------------------------------
# Cold boots.
# ---------------------------------------------------------------------------
overall=0
declare -a summary_lines=()
declare -a tokens=()
prev_marker=""
for i in $(seq 1 "${COLD_BOOTS}"); do
  token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  [ "${#token}" -eq 32 ] || die "failed to generate token for boot ${i}"
  tokens+=("${token}")
  log_prefix="${OUT_DIR}/logs/qemu-guest-boot${i}-${token}"
  serial_log="${log_prefix}.serial.log"
  qemu_err_log="${log_prefix}.qemu.err.log"
  cmd_log="${log_prefix}.cmd"

  append="console=ttyS0 loglevel=4 rdinit=/init cider.test=guest cider.token=${token} cider.guest_boot=${i} cider.guest_dev=${GUEST_DEV} cider.cider_timeout_ms=${CIDER_TIMEOUT_MS}"
  if [ "${ALLOW_SKIP_MACOS}" = "1" ]; then
    append="${append} cider.skip_macos=1"
  fi
  if [ -n "${prev_marker}" ]; then
    append="${append} cider.prev_marker=${prev_marker}"
  fi
  qemu_args=(
    -machine q35 -accel "${ACCEL}" -cpu "${QEMU_CPU}" -m "${MEMORY}" -smp "${SMP}"
    -nodefaults -no-reboot -display none -serial stdio -nic none
    -kernel "${KERNEL}" -initrd "${INITRD}"
    -drive "file=${GUEST_IMAGE},format=raw,readonly=on,if=virtio"
    -append "${append}"
  )
  {
    printf 'boot=%d\n' "${i}"
    printf 'token=%s\n' "${token}"
    printf 'accel=%s cpu=%s\n' "${ACCEL}" "${QEMU_CPU}"
    printf 'prev_marker=%s\n' "${prev_marker}"
    printf 'guest_image=%s\n' "${GUEST_IMAGE}"
    printf 'append=%s\n' "${append}"
    printf 'command=%q ' "${QEMU_BIN}"
    printf '%q ' "${qemu_args[@]}"
    printf '\n'
  } > "${cmd_log}"

  log "cold boot ${i}/${COLD_BOOTS}: token=${token} serial=${serial_log}"
  set +e
  timeout --signal=TERM --kill-after=15 "${TIMEOUT_SEC}" \
    "${QEMU_BIN}" "${qemu_args[@]}" < /dev/null > "${serial_log}" 2> "${qemu_err_log}"
  qemu_rc=$?
  set -e
  log "cold boot ${i}: qemu exited rc=${qemu_rc}"

  boot_ok=1
  if [ "${qemu_rc}" -eq 124 ]; then
    log "cold boot ${i}: FAIL QEMU timed out after ${TIMEOUT_SEC}s"
    boot_ok=0
  elif [ "${qemu_rc}" -ne 0 ]; then
    log "cold boot ${i}: FAIL QEMU exited with status ${qemu_rc}"
    boot_ok=0
  fi
  if [ -s "${qemu_err_log}" ]; then
    log "cold boot ${i}: QEMU stderr (first 8 lines):"
    head -n 8 "${qemu_err_log}" || true
  fi
  if grep -Eq 'Kernel panic|Oops:|general protection fault|BUG: kernel' "${serial_log}"; then
    log "cold boot ${i}: FAIL kernel panic/oops detected"
    grep -E 'Kernel panic|Oops:|general protection fault|BUG: kernel' "${serial_log}" | head -n 5 || true
    boot_ok=0
  fi

  set +e
  python3 "${SCRIPT_DIR}/validate_serial.py" --mode guest --token "${token}" \
    --log "${serial_log}" --boot-index "${i}" --prev-marker "${prev_marker}" \
    --expected-host-digest "${HOST_SHA_BEFORE}" \
    $([ "${ALLOW_SKIP_MACOS}" = "1" ] && echo "--allow-skip-macos")
  val_rc=$?
  set -e
  if [ "${val_rc}" -ne 0 ]; then
    boot_ok=0
  fi

  host_sha_now="$(sha256sum "${GUEST_IMAGE}" | awk '{print $1}')"
  if [ "${host_sha_now}" != "${HOST_SHA_BEFORE}" ]; then
    log "cold boot ${i}: FAIL host image digest changed: before=${HOST_SHA_BEFORE} after=${host_sha_now}"
    boot_ok=0
  else
    log "cold boot ${i}: host image digest unchanged (${host_sha_now})"
  fi

  if [ "${boot_ok}" -eq 1 ]; then
    summary_lines+=("boot${i}: PASS token=${token} sha256=${host_sha_now}")
  else
    summary_lines+=("boot${i}: FAIL token=${token} sha256=${host_sha_now}")
    overall=1
    log "cold boot ${i}: serial log tail:"
    tail -n 30 "${serial_log}" || true
  fi
  prev_marker="${token}"
done

HOST_SHA_AFTER="$(sha256sum "${GUEST_IMAGE}" | awk '{print $1}')"
log "final host image digest=${HOST_SHA_AFTER} (before=${HOST_SHA_BEFORE})"
if [ "${HOST_SHA_AFTER}" != "${HOST_SHA_BEFORE}" ]; then
  log "FAIL: final host image digest differs from initial digest"
  overall=1
fi

for line in "${summary_lines[@]}"; do
  printf '%s\n' "${line}"
done

if [ "${overall}" -eq 0 ]; then
  printf 'RESULT: PASS qemu-guest tokens=%s host_sha256=%s cold_boots=%d guest_image=%s\n' \
    "$(IFS=,; echo "${tokens[*]}")" "${HOST_SHA_BEFORE}" "${COLD_BOOTS}" "${GUEST_IMAGE}"
  exit 0
else
  printf 'RESULT: FAIL qemu-guest tokens=%s host_sha256=%s cold_boots=%d guest_image=%s\n' \
    "$(IFS=,; echo "${tokens[*]}")" "${HOST_SHA_BEFORE}" "${COLD_BOOTS}" "${GUEST_IMAGE}"
  exit 1
fi
