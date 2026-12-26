#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Independent clean-build G1 audit for GCC 15 and Clang 21.
#
# Usage:
#   ports/upstream/audit/verify_g1.sh [gcc|clang|both] [--run-tests] [--g2]
#
# G1 (default): 34 objects + blob hashes + ld -r merge + symbol checks.
#   A missing/unlinkable default runner ELF is a WARN, not a failure.
# --g2: also require the default runner (`cider`, else `cider-upstream`) to link
#   and pass ELF/link-graph checks.
#
# Builds into a throwaway directory outside the repository so K0-K7 worktrees
# and build/ are never touched. Produces a JSON report per toolchain.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
AUDIT="$REPO/ports/upstream/audit/audit_g1.py"
WORK_ROOT="${CIDER_K8_AUDIT_WORK:-/home/cuteaplane/.gemini/antigravity/scratch/cider-k8-audit}"
MODE="${1:-both}"
RUN_TESTS=0
G2=0
for arg in "$@"; do
  [ "$arg" = "--run-tests" ] && RUN_TESTS=1
  [ "$arg" = "--g2" ] && G2=1
done
STAGE="g1"
[ "$G2" -eq 1 ] && STAGE="g2"

overall=0
run_toolchain() {
  local name="$1" cxx="$2" cc="$3"
  local bdir="$WORK_ROOT/$name"
  echo "================================================================"
  echo "=== Toolchain: $name ($cxx) build dir: $bdir"
  echo "================================================================"
  rm -rf "$bdir"
  mkdir -p "$bdir"
  local extra_cmake=()
  if [ "$G2" -eq 1 ]; then
    extra_cmake+=("-DCIDER_UPSTREAM_MOUNT_ADAPTERS=ON")
  fi
  if ! cmake -S "$REPO/ports" -B "$bdir" -G Ninja \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_COMPILER="$cxx" \
      -DCMAKE_C_COMPILER="$cc" \
      -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
      -DCIDER_BUILD_TESTS=ON \
      "${extra_cmake[@]}" >"$bdir/configure.log" 2>&1; then
    echo "[FAIL] configure failed ($name); tail:"
    tail -30 "$bdir/configure.log"
    return 1
  fi
  echo "[PASS] configure ($name)"

  local targets
  targets="$(ninja -C "$bdir" -t targets all 2>/dev/null || true)"
  local have_objs=0 exe_target=""
  # Avoid a producer SIGPIPE when grep -q stops early under pipefail.
  grep -q '^cider_upstream_kernel_objs:' <<< "$targets" && have_objs=1
  # G6 makes `cider` (35 upstream kernel objects + adapters) the default runner;
  # `cider-upstream` is the legacy name. Prefer `cider`, fall back to the old one.
  if grep -q '^cider:' <<< "$targets"; then
    exe_target="cider"
  elif grep -q '^cider-upstream:' <<< "$targets"; then
    exe_target="cider-upstream"
  fi

  local rc=0 exe=""
  if [ "$have_objs" -eq 1 ]; then
    if cmake --build "$bdir" --target cider_upstream_kernel_objs >"$bdir/build-objs.log" 2>&1; then
      echo "[PASS] build cider_upstream_kernel_objs ($name)"
    else
      echo "[FAIL] build cider_upstream_kernel_objs ($name); tail:"
      tail -40 "$bdir/build-objs.log"
      rc=1
    fi
  else
    echo "[FAIL] target cider_upstream_kernel_objs not defined ($name)"
    rc=1
  fi

  if [ -n "$exe_target" ]; then
    if cmake --build "$bdir" --target "$exe_target" >"$bdir/build-exe.log" 2>&1; then
      echo "[PASS] build $exe_target ($name)"
    else
      if [ "$G2" -eq 1 ]; then
        echo "[FAIL] build $exe_target ($name); tail:"
        tail -40 "$bdir/build-exe.log"
        rc=1
      else
        echo "[WARN] $exe_target not linkable yet ($name); ELF checks deferred to G2"
        tail -5 "$bdir/build-exe.log"
      fi
    fi
    exe="$(find "$bdir" -type f \( -name cider -o -name cider-upstream \) -perm -u+x ! -path '*CMakeFiles*' | head -1)"
  else
    echo "[WARN] neither cider nor cider-upstream target defined yet ($name)"
    [ "$G2" -eq 1 ] && rc=1
  fi

  local audit_args=(--repo "$REPO" --build-dir "$bdir" --stage "$STAGE"
                    --require-artifacts --json "$bdir/audit-g1.json")
  [ -n "$exe" ] && audit_args+=(--exe "$exe")
  if ! python3 "$AUDIT" "${audit_args[@]}"; then
    echo "[FAIL] audit_g1 checks failed ($name)"
    rc=1
  fi

  if [ "$RUN_TESTS" -eq 1 ]; then
    if cmake --build "$bdir" >"$bdir/build-all.log" 2>&1; then
      echo "[PASS] full build ($name)"
    else
      echo "[FAIL] full build ($name); tail:"
      tail -40 "$bdir/build-all.log"
      rc=1
    fi
    if ctest --test-dir "$bdir" --output-on-failure >"$bdir/ctest.log" 2>&1; then
      echo "[PASS] ctest ($name)"
    else
      echo "[FAIL] ctest ($name); tail:"
      tail -60 "$bdir/ctest.log"
      rc=1
    fi
  fi
  return $rc
}

if [ "$MODE" = "gcc" ] || [ "$MODE" = "both" ]; then
  run_toolchain gcc g++ gcc || overall=1
fi
if [ "$MODE" = "clang" ] || [ "$MODE" = "both" ]; then
  run_toolchain clang clang++ clang || overall=1
fi

echo "================================================================"
if [ "$overall" -eq 0 ]; then
  echo "G1 audit ($MODE): ALL PASS"
else
  echo "G1 audit ($MODE): FAILURES PRESENT"
fi
exit $overall
