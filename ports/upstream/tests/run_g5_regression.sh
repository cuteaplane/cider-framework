#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# G5/G6 original-program regression runner (independent K8 audit).
#
# Usage:
#   ports/upstream/tests/run_g5_regression.sh <cider-binary> <rootfs> <results-dir> [rounds]
#
# Runs each original macOS command `rounds` times (default 100), capturing
# stdout/stderr per run. Any timeout (rc=124), non-zero/wrong exit code, or
# byte mismatch is recorded as a failure with its stderr retained in the
# results directory. Also runs a missing-dyld negative test to ensure the
# runner fails explicitly instead of falling back to a host binary.
set -uo pipefail

CIDER="${1:?usage: run_g5_regression.sh <cider> <rootfs> <results-dir> [rounds]}"
ROOT="${2:?rootfs required}"
RESULTS="${3:?results dir required}"
ROUNDS="${4:-100}"
TIMEOUT="${CIDER_TIMEOUT:-30}"
mkdir -p "$RESULTS/stderr"

if [ ! -x "$CIDER" ]; then
  echo "FAIL: cider binary not executable: $CIDER"
  exit 2
fi
if [ ! -d "$ROOT" ]; then
  echo "FAIL: rootfs not found: $ROOT"
  exit 2
fi

fail=0
hangs=0
runs=0
declare -a failures=()

run_case() {
  local name="$1" want_rc="$2" want_hex="$3"; shift 3
  local out="$RESULTS/out-$name-$round"
  local err="$RESULTS/stderr/err-$name-$round"
  timeout "$TIMEOUT"s "$CIDER" --root "$ROOT" --dyld -- "$@" >"$out" 2>"$err"
  local rc=$?
  runs=$((runs + 1))
  local got_hex
  got_hex="$(od -An -tx1 "$out" | tr -d ' \n')"
  if [ $rc -eq 124 ]; then
    hangs=$((hangs + 1)); fail=$((fail + 1))
    failures+=("HANG $name round $round (timeout ${TIMEOUT}s) stderr=$err")
    return
  fi
  if [ "$rc" -ne "$want_rc" ] || [ "$got_hex" != "$want_hex" ]; then
    fail=$((fail + 1))
    failures+=("FAIL $name round $round rc=$rc want_rc=$want_rc stdout_hex=[$got_hex] want_hex=[$want_hex] stderr=$err")
  else
    rm -f "$out" "$err"
  fi
}

for round in $(seq 1 "$ROUNDS"); do
  run_case uname_m 0 7838365f36340a /usr/bin/uname -m
  run_case sh_printf 0 63696465722d6f6b0a /bin/sh -c 'printf "cider-ok\n"'
  run_case sh_exit7 7 "" /bin/sh -c 'exit 7'
  run_case sh_pipe 0 7838365f36340a /bin/sh -c '/usr/bin/uname -m | /bin/cat'
  if [ $((round % 20)) -eq 0 ]; then
    echo "  round $round/$ROUNDS: runs=$runs hangs=$hangs fails=$fail"
  fi
done

# Negative test: a root without dyld must fail explicitly, never run the host
# /usr/bin/uname. Use a fresh empty directory as the guest root.
EMPTY_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/cider-empty-root-XXXXXX")"
NEG_OUT="$RESULTS/negative-missing-dyld.out"
NEG_ERR="$RESULTS/negative-missing-dyld.err"
timeout "$TIMEOUT"s "$CIDER" --root "$EMPTY_ROOT" --dyld -- /usr/bin/uname -m >"$NEG_OUT" 2>"$NEG_ERR"
NEG_RC=$?
if [ $NEG_RC -eq 0 ]; then
  fail=$((fail + 1)); failures+=("FAIL negative-missing-dyld unexpectedly exited 0")
fi
if [ "$(od -An -tx1 "$NEG_OUT" | tr -d ' \n')" = "7838365f36340a" ]; then
  fail=$((fail + 1)); failures+=("FAIL negative-missing-dyld produced host uname output (host fallback)")
fi
rm -rf "$EMPTY_ROOT"

{
  echo "cider=$CIDER"
  echo "root=$ROOT"
  echo "rounds=$ROUNDS"
  echo "runs=$runs"
  echo "hangs=$hangs"
  echo "failures=$fail"
  for f in "${failures[@]}"; do echo "$f"; done
} >"$RESULTS/summary.txt"

echo "summary: runs=$runs hangs=$hangs failures=$fail"
if [ "$fail" -ne 0 ]; then
  printf '%s\n' "${failures[@]}" | head -20
  exit 1
fi
exit 0
