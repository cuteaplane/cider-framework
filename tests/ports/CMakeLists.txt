# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A ports tests.
# Each task (A1-A7, later phases) may drop its own CMakeLists.txt under
# tests/ports/<task>/; it is auto-discovered here and mounted without editing
# this shared manifest.

add_executable(api_contract_test
  api_contract_test.cpp
  standalone_exec.cpp
  standalone_trap.cpp
  standalone_vm.cpp
  standalone_image.cpp
  standalone_cpu.cpp
)
target_link_libraries(api_contract_test PRIVATE cider_ports_api)
target_compile_features(api_contract_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(api_contract_test PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME api_contract_test COMMAND api_contract_test)

add_executable(banner_test banner_test.cpp)
target_link_libraries(banner_test PRIVATE cider_ports_api)
target_compile_features(banner_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(banner_test PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME banner_test COMMAND banner_test)
set_tests_properties(banner_test PROPERTIES
  TIMEOUT 10
  PASS_REGULAR_EXPRESSION "Welcome to Cider Framework Environment alpha 0\\.1\\.${CIDER_GIT_HASH} !"
)

# Verified component tests mounted by the integrator.
# Phase 1A: A1-A6. Phase 1B pre-integration wave: B1/B2/B3.
# B2 publishes a standalone CMake manifest that unconditionally re-projects and
# redefines cider_ports_api; the shared manifest mounts the same test source
# against the integrated cider_image library instead.
# B4/B5 are intentionally NOT mounted until their verifiers approve them.
set(CIDER_VERIFIED_TEST_DIRS
  A1
  A2
  A3
  A4
  A5
  A6
  B1
  B3
)

foreach(test_dir IN LISTS CIDER_VERIFIED_TEST_DIRS)
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${test_dir}/CMakeLists.txt")
    add_subdirectory("${test_dir}" "${CMAKE_CURRENT_BINARY_DIR}/${test_dir}")
    message(STATUS "Cider tests: mounted verified test ${test_dir}")
  else()
    message(FATAL_ERROR "Cider verified test directory is missing: ${test_dir}")
  endif()
endforeach()

# B2 loader test mounted from the shared manifest (see comment above).
if(NOT TARGET b2_loader_test)
  add_executable(b2_loader_test "${CMAKE_CURRENT_SOURCE_DIR}/B2/b2_loader_test.cpp")
  target_link_libraries(b2_loader_test PRIVATE cider_image cider_ports_api)
  target_compile_features(b2_loader_test PRIVATE cxx_std_20)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(b2_loader_test PRIVATE -Wall -Wextra -Wpedantic)
  endif()
  add_test(NAME b2_loader_test COMMAND b2_loader_test)
  set_tests_properties(b2_loader_test PROPERTIES TIMEOUT 30)
  message(STATUS "Cider tests: mounted verified test B2")
endif()
