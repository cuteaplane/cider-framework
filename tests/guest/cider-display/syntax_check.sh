#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Structural / syntax check for display_hid_probe.c on a host without the macOS
# SDK.  When an SDK (xcrun) IS available it performs a real -fsyntax-only
# compile against the macOS headers; otherwise it verifies the probe is
# structurally sound (balanced delimiters, required API surface present) so the
# source stays clean to hand to a licensing-compliant SDK build machine.
#
# Nothing here produces a macOS binary on Linux, and no macOS materials are
# required: the probe is compiled only where a legitimate SDK exists.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${HERE}/display_hid_probe.c"

if [[ ! -f "${SRC}" ]]; then
  echo "syntax_check: missing ${SRC}" >&2
  exit 2
fi

if command -v xcrun >/dev/null 2>&1; then
  SDK="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)"
  if [[ -n "${SDK}" ]]; then
    echo "syntax_check: macOS SDK found: -fsyntax-only against ${SDK}"
    # A syntax-only pass; no binary is produced, so no signing/entitlements are
    # needed and nothing is installed.
    if xcrun --sdk macosx clang -fsyntax-only -Wall -Wextra -arch x86_64 -isysroot "${SDK}" "${SRC}"; then
      echo "syntax_check: OK (macOS SDK)"
      exit 0
    fi
    echo "syntax_check: FAIL (macOS SDK compile)" >&2
    exit 1
  fi
fi

echo "syntax_check: no macOS SDK (xcrun) -- structural check only"

fail=0

# 1. Balanced braces / parentheses / brackets, ignoring those in strings and
#    comments, by a small awk pass (good enough for this single file).
python3 - "${SRC}" <<'PY'
import sys
src = open(sys.argv[1], 'r', encoding='utf-8').read()
out = []
i, n = 0, len(src)
mode = None  # None, 'line', 'block', 'str', 'char'
pairs = {'}': '{', ')': '(', ']': '['}
stack = []
line = 1
while i < n:
    c = src[i]
    nx = src[i+1] if i+1 < n else ''
    if c == '\n':
        line += 1
    if mode is None:
        if c == '/' and nx == '/':
            mode = 'line'; i += 2; continue
        if c == '/' and nx == '*':
            mode = 'block'; i += 2; continue
        if c == '"':
            mode = 'str'; i += 1; continue
        if c == "'":
            mode = 'char'; i += 1; continue
        if c in '{([':
            stack.append((c, line))
        elif c in '})]':
            if not stack or stack[-1][0] != pairs[c]:
                print(f"syntax_check: unbalanced '{c}' at line {line}")
                sys.exit(1)
            stack.pop()
        i += 1; continue
    if mode == 'line':
        if c == '\n':
            mode = None
        i += 1; continue
    if mode == 'block':
        if c == '*' and nx == '/':
            mode = None; i += 2; continue
        i += 1; continue
    if mode in ('str', 'char'):
        if c == '\\':
            i += 2; continue
        if (mode == 'str' and c == '"') or (mode == 'char' and c == "'"):
            mode = None
        i += 1; continue
if stack:
    print(f"syntax_check: unclosed '{stack[-1][0]}' opened at line {stack[-1][1]}")
    sys.exit(1)
print("syntax_check: delimiters balanced")
PY
[[ $? -ne 0 ]] && fail=1

# 2. Required API surface the probe depends on must be present.
for sym in \
  IOServiceMatching \
  IOServiceOpen \
  IOConnectMapMemory64 \
  IOSurfaceCreate \
  IOSurfaceLock \
  IOSurfaceGetBaseAddress \
  IOHIDEventSystemClientCreate \
  IOHIDEventSystemClientRegisterEventCallback \
  IOHIDEventGetType ; do
  if ! grep -q "${sym}" "${SRC}"; then
    echo "syntax_check: missing required symbol ${sym}" >&2
    fail=1
  fi
done

# 3. The memory types and event type the host tests also use.
grep -q '110' "${SRC}" || { echo "syntax_check: VRAM memory type 110 missing" >&2; fail=1; }
grep -q 'kIOHIDEventTypeKeyboard' "${SRC}" || { echo "syntax_check: keyboard event type missing" >&2; fail=1; }
grep -q '0x01, 0x06' "${SRC}" || { echo "syntax_check: keyboard usage match missing" >&2; fail=1; }
grep -q '0x01, 0x02' "${SRC}" || { echo "syntax_check: pointer usage match missing" >&2; fail=1; }

if [[ ${fail} -eq 0 ]]; then
  echo "syntax_check: OK (structural)"
  exit 0
fi
echo "syntax_check: FAIL" >&2
exit 1
