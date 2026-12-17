# SPDX-License-Identifier: GPL-3.0-or-later
#
# Standalone GCC 15 + Clang 21 verification for the K7 devices build fragment:
# compiles the 3 upstream kernel files with zero warnings, checks strong
# symbols, and runs the headless/CPU unit tests.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
KERNEL_DIR="${REPO_ROOT}/kernel"
TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT

COMMON_FLAGS=(
  -std=gnu++20 -O2 -g -DNDEBUG -fno-exceptions -fno-rtti -fno-stack-protector
  -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
  -Wall -Wextra -Wno-unused-parameter -Werror
  -I"${KERNEL_DIR}"
)

for cxx in g++-15 clang++-21; do
  echo "=== ${cxx} ==="
  "${SCRIPT_DIR}/check_symbols.sh" "${cxx}" "${REPO_ROOT}"

  work="${TMP_ROOT}/${cxx}"
  mkdir -p "${work}"

  # Hostlink end-to-end binary16 scan test.
  "${cxx}" "${COMMON_FLAGS[@]}" -pthread \
    "${SCRIPT_DIR}/tests/hostlink_half_test.cpp" \
    "${SCRIPT_DIR}/tests/devices_stubs.cpp" \
    "${KERNEL_DIR}/hostlink.cpp" \
    -o "${work}/hostlink_half_test"
  timeout 15s "${work}/hostlink_half_test"

  # IOSurface layout + GPU headless CPU paths. gc-sections drops unused
  # functions and their sibling-kernel dependencies.
  "${cxx}" "${COMMON_FLAGS[@]}" -fPIC -ffunction-sections -fdata-sections \
    -c "${KERNEL_DIR}/iosurface.cpp" -o "${work}/iosurface.o"
  "${cxx}" "${COMMON_FLAGS[@]}" -fPIC -ffunction-sections -fdata-sections \
    -c "${KERNEL_DIR}/gpu.cpp" -o "${work}/gpu.o"
  "${cxx}" "${COMMON_FLAGS[@]}" -fPIC -ffunction-sections -fdata-sections \
    "${SCRIPT_DIR}/tests/devices_cpu_test.cpp" \
    "${SCRIPT_DIR}/tests/cpu_stubs.cpp" \
    "${work}/iosurface.o" "${work}/gpu.o" \
    -Wl,--gc-sections -o "${work}/devices_cpu_test"
  "${work}/devices_cpu_test"
done

echo "verify_devices: GCC 15 + Clang 21 all passed"
