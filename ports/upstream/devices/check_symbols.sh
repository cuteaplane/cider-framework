#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Compile the three K7 upstream kernel translation units with zero warnings and
# verify that every expected strong symbol is present in each object file.
#
# Usage: check_symbols.sh [CXX] [REPO_ROOT]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${2:-$(cd "${SCRIPT_DIR}/../../.." && pwd)}"
CXX="${1:-${CXX:-g++-15}}"
KERNEL_DIR="${REPO_ROOT}/kernel"

if ! command -v "${CXX}" >/dev/null 2>&1; then
  echo "check_symbols: compiler not found: ${CXX}" >&2
  exit 2
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

CXXFLAGS=(
  -std=gnu++20 -O2 -g -DNDEBUG -fno-exceptions -fno-rtti -fno-stack-protector
  -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
  -Wall -Wextra -Wno-unused-parameter -Werror
  -I"${KERNEL_DIR}"
)

declare -A OBJ=()
for src in hostlink.cpp gpu.cpp iosurface.cpp; do
  obj="${TMP_DIR}/${src}.o"
  log="${TMP_DIR}/${src}.log"
  if ! "${CXX}" "${CXXFLAGS[@]}" -c "${KERNEL_DIR}/${src}" -o "${obj}" 2>"${log}"; then
    echo "FAIL: ${CXX} failed to compile ${src}" >&2
    cat "${log}" >&2
    exit 1
  fi
  if [[ -s "${log}" ]]; then
    echo "FAIL: ${CXX} emitted diagnostics while compiling ${src}" >&2
    cat "${log}" >&2
    exit 1
  fi
  OBJ["${src}"]="${obj}"
done

fail=0
sym_count=0

check_exact() {
  local obj="$1" sym="$2"
  sym_count=$((sym_count + 1))
  if ! nm -C --defined-only "${obj}" |
       awk '$2 ~ /^[TDBR]$/ { sub(/^[^ ]+ [^ ]+ /, ""); print }' |
       grep -Fxq -- "${sym}"; then
    echo "FAIL: missing strong symbol in $(basename "${obj}"): ${sym}" >&2
    fail=1
  fi
}

check_prefix() {
  local obj="$1" prefix="$2"
  sym_count=$((sym_count + 1))
  if ! nm -C --defined-only "${obj}" |
       awk '$2 ~ /^[TDBR]$/ { sub(/^[^ ]+ [^ ]+ /, ""); print }' |
       grep -Fq -- "${prefix}"; then
    echo "FAIL: missing strong symbol prefix in $(basename "${obj}"): ${prefix}" >&2
    fail=1
  fi
}

# kernel/hostlink.cpp
HL="${OBJ[hostlink.cpp]}"
for sym in \
  'idroid::hostlink::g_port' \
  'idroid::hostlink::g_panel_socket' \
  'idroid::hostlink::g_audio_socket' \
  'idroid::hostlink::g_refresh_hz' \
  'idroid::hostlink::g_volume_socket' \
  'idroid::hostlink::start()' \
  'idroid::hostlink::set_input_sink(void (*)(idroid::hostlink::Input const&))' \
  'idroid::hostlink::serve_battery(char const*)' \
  'idroid::hostlink::battery_before_fork()' \
  'idroid::hostlink::battery_after_fork(bool)' \
  'idroid::hostlink::serve_torch(char const*)' \
  'idroid::hostlink::torch_before_fork()' \
  'idroid::hostlink::torch_after_fork(bool)' \
  'idroid::hostlink::serve_wifi(char const*)' \
  'idroid::hostlink::serve_wifi_client(int)' \
  'idroid::hostlink::wifi_before_fork()' \
  'idroid::hostlink::wifi_after_fork(bool)' \
  'idroid::hostlink::power(bool)' \
  'idroid::hostlink::brightness(unsigned int)' \
  'idroid::hostlink::sensor_interval(idroid::hostlink::Sensor, unsigned int)' \
  'idroid::hostlink::set_scanout(bool (*)(idroid::hostlink::Picture*), void (*)())' \
  'idroid::hostlink::changed(bool)' \
  'idroid::hostlink::cursor_image(unsigned int, unsigned int, unsigned char const*)' \
  'idroid::hostlink::cursor_pos(int, int, unsigned int, unsigned int, unsigned int, unsigned int, bool)' \
  'idroid::hostlink::audio_open(bool)' \
  'idroid::hostlink::volume_open(bool)' \
  'idroid::hostlink::volume_before_fork()' \
  'idroid::hostlink::volume_after_fork(bool)'
do
  check_exact "${HL}" "${sym}"
done
check_prefix "${HL}" 'idroid::hostlink::TorchSession::'

# kernel/gpu.cpp
GPU="${OBJ[gpu.cpp]}"
for sym in \
  'idroid::gpu::use_record(char const*)' \
  'idroid::gpu::use_host(char const*)' \
  'idroid::gpu::present()' \
  'idroid::gpu::allow_only(char const*)' \
  'idroid::gpu::restricted()' \
  'idroid::gpu::keep_from(char const*)' \
  'idroid::gpu::kept_from_here()' \
  'idroid::gpu::kept_from(char const*)' \
  'idroid::gpu::open(unsigned int)' \
  'idroid::gpu::close(unsigned int)' \
  'idroid::gpu::reset()' \
  'idroid::gpu::before_fork()' \
  'idroid::gpu::after_fork(bool)' \
  'idroid::gpu::reset_after_fork()' \
  'idroid::gpu::event_port_open()' \
  'idroid::gpu::event_port_gone(unsigned long)' \
  'idroid::gpu::event_wait(unsigned long, unsigned long, unsigned int)' \
  'idroid::gpu::event_signal(unsigned long, unsigned long)' \
  'idroid::gpu::present_surface(unsigned int, bool*, unsigned long, unsigned long)' \
  'idroid::gpu::swap_surface(unsigned int, unsigned long, unsigned long, unsigned long, unsigned long, unsigned int, unsigned long, unsigned long)' \
  'idroid::gpu::surface_ram(int*, unsigned long*)' \
  'idroid::gpu::surface_lock(unsigned int, bool)' \
  'idroid::gpu::surface_gone(unsigned int)' \
  'idroid::gpu::surface_row_alignment()' \
  'idroid::gpu::write_corevideo_alignment()'
do
  check_exact "${GPU}" "${sym}"
done
check_prefix "${GPU}" 'idroid::gpu::method('
check_prefix "${GPU}" 'idroid::gpu::event_method('

# kernel/iosurface.cpp
IOS="${OBJ[iosurface.cpp]}"
for sym in \
  'idroid::iosurface::layout(idroid::iosurface::Props&)' \
  'idroid::iosurface::set_bulk_attachments(unsigned char*, unsigned char const*, unsigned long, unsigned long)' \
  'idroid::iosurface::init()' \
  'idroid::iosurface::reset()' \
  'idroid::iosurface::before_fork()' \
  'idroid::iosurface::after_fork(bool)' \
  'idroid::iosurface::reset_after_fork()' \
  'idroid::iosurface::finish_fork_cleanup()' \
  'idroid::iosurface::port_gone(unsigned int)' \
  'idroid::iosurface::hold(unsigned int, idroid::iosurface::Props*, void**)' \
  'idroid::iosurface::unhold(unsigned int)' \
  'idroid::iosurface::pages_for_gpu(unsigned int, unsigned long, unsigned long, unsigned long*, unsigned long*)' \
  'idroid::iosurface::cpu_reads(unsigned int)' \
  'idroid::iosurface::cpu_writes(unsigned int)'
do
  check_exact "${IOS}" "${sym}"
done
check_prefix "${IOS}" 'idroid::iosurface::method('
check_prefix "${IOS}" 'idroid::iosurface::trap('

if [[ "${fail}" -ne 0 ]]; then
  exit 1
fi
echo "check_symbols: ${CXX}: 3 objects, 0 warnings, ${sym_count} strong-symbol checks passed"
