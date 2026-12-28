#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Independent G3 service test runner for GCC 15 and Clang 21.
#
# Usage:
#   ports/upstream/tests/run_g3.sh [gcc|clang|both] [--coverage]
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
WORK_ROOT="${CIDER_K8_AUDIT_WORK:-/home/cuteaplane/.gemini/antigravity/scratch/cider-k8-audit}"
MODE="${1:-both}"
COVERAGE=0
for arg in "$@"; do
  [ "$arg" = "--coverage" ] && COVERAGE=1
done

overall=0
run_one() {
  local name="$1" cxx="$2" cc="$3"
  local bdir="$WORK_ROOT/g3-$name"
  rm -rf "$bdir"
  mkdir -p "$bdir"
  local flags=()
  if [ "$COVERAGE" -eq 1 ] && [ "$name" = "gcc" ]; then
    flags=(-DCMAKE_CXX_FLAGS="--coverage -O0 -g" -DCMAKE_C_FLAGS="--coverage -O0 -g"
           -DCMAKE_EXE_LINKER_FLAGS="--coverage")
  fi
  echo "=== G3 $name ($cxx) -> $bdir ==="
  if ! cmake -S "$REPO/ports/upstream/tests" -B "$bdir" -G Ninja \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_COMPILER="$cxx" -DCMAKE_C_COMPILER="$cc" \
      "${flags[@]}" >"$bdir/configure.log" 2>&1; then
    echo "[FAIL] configure ($name)"; tail -20 "$bdir/configure.log"; return 1
  fi
  if ! cmake --build "$bdir" --target g3_services_test cmnext_attr_test lsd_fault_regression_test k3_lock_order_test bsd_file_abi_test bsd_descriptor_test guest_memory_test darwin_signal_state_test native_guest_access_test pthread_start_abi_test bsd_wall_clock_test guest_thread_directory_test bsd_host_result_test image_geometry_test ulock_completion_abi_test guest_vfs_test darwin_codesign_test guest_service_test guest_memory_provider_test guest_provider_ipc_test surface_display_test cider_host_shared_buffer_test >"$bdir/build.log" 2>&1; then
    echo "[FAIL] build ($name)"; tail -30 "$bdir/build.log"; return 1
  fi
  if ! ctest --test-dir "$bdir" --output-on-failure >"$bdir/ctest.log" 2>&1; then
    echo "[FAIL] ctest ($name)"; tail -40 "$bdir/ctest.log"; return 1
  fi
  echo "[PASS] $name: $(grep -E 'checks passed|tests passed' "$bdir/ctest.log" | tail -1)"
  if [ "$COVERAGE" -eq 1 ] && [ "$name" = "gcc" ]; then
    mkdir -p "$bdir/gcov-out"
    ( cd "$bdir/gcov-out" && \
      for f in bsd bsd_sysctl ipc mig iokit kevent; do
        gcda=$(find "$bdir" -name "$f.cpp.gcda" | head -1)
        [ -n "$gcda" ] && gcov -o "$(dirname "$gcda")" "$gcda" >/dev/null 2>&1
      done )
    echo "--- runtime line coverage (real kernel sources) ---"
    grep -E ':( *1519| *2065| *2378):' "$bdir/gcov-out/bsd.cpp.gcov" || true
    grep -E ':( *767| *772| *952):' "$bdir/gcov-out/mig.cpp.gcov" || true
    grep -E ':( *3171| *3182):' "$bdir/gcov-out/iokit.cpp.gcov" || true
    grep -E ':( *2893):' "$bdir/gcov-out/ipc.cpp.gcov" || true
    grep -E ':( *2047):' "$bdir/gcov-out/kevent.cpp.gcov" || true
  fi
  return 0
}

if [ "$MODE" = "gcc" ] || [ "$MODE" = "both" ]; then
  run_one gcc g++ gcc || overall=1
fi
if [ "$MODE" = "clang" ] || [ "$MODE" = "both" ]; then
  run_one clang clang++ clang || overall=1
fi
exit $overall
