# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A · A1 (entry) tests.
# Auto-discovered by tests/ports/CMakeLists.txt optional subdir mounting.

add_executable(a1_entry_test
  entry_test.cpp
  guest_sample.S
  host_harness.S
)
target_link_libraries(a1_entry_test PRIVATE cider_x86_64_entry cider_ports_api)
target_compile_features(a1_entry_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(a1_entry_test PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME a1_entry_test COMMAND a1_entry_test)
