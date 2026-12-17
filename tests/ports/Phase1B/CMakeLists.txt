# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B end-to-end integration test (mounted by
# tests/ports/CMakeLists.txt). Generates a real x86_64 dynamic guest Mach-O
# fixture and drives the built `cider --root` runner against a tmp rootfs.

find_package(Python3 COMPONENTS Interpreter REQUIRED)

add_test(
  NAME phase1b_e2e
  COMMAND
    ${Python3_EXECUTABLE}
    "${CMAKE_CURRENT_SOURCE_DIR}/phase1b_e2e.py"
    --cider $<TARGET_FILE:cider-legacy>
    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/work"
)
set_tests_properties(phase1b_e2e PROPERTIES TIMEOUT 60)
