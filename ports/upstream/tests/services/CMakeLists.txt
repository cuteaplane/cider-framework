# SPDX-License-Identifier: GPL-3.0-or-later
#
# P2-1 Task C standalone project: the Mach bootstrap-port tests in
# ports/upstream/tests/services/.
#
# Same shape as ../CMakeLists.txt (the G3 tests): configure the real ports build
# with the K1-K7 upstream adapters mounted, then link a fresh test executable
# against the real cider_upstream_kernel_objs object library plus the adapter and
# runner platform libraries. No upstream implementation is copied here.
#
# Build & run (GCC 15 / Clang 21), outside the repo tree:
#   ports/upstream/tests/services/run_mach_test.sh both

cmake_minimum_required(VERSION 3.22)
project(cider_upstream_services_tests LANGUAGES CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

get_filename_component(CIDER_SERVICES_DIR "${CMAKE_CURRENT_SOURCE_DIR}" ABSOLUTE)
get_filename_component(CIDER_TESTS_DIR "${CIDER_SERVICES_DIR}/.." ABSOLUTE)
get_filename_component(CIDER_PORTS_DIR "${CIDER_TESTS_DIR}/../.." ABSOLUTE)
get_filename_component(CIDER_REPO_ROOT "${CIDER_PORTS_DIR}/.." ABSOLUTE)

set(CIDER_UPSTREAM_MOUNT_ADAPTERS ON CACHE BOOL
  "Mount K1-K7 upstream adapters for the Mach bootstrap tests" FORCE)
set(CIDER_BUILD_TESTS OFF CACHE BOOL "Skip ports component tests in this build" FORCE)

add_subdirectory("${CIDER_PORTS_DIR}" "${CMAKE_BINARY_DIR}/ports_build")

find_package(Threads REQUIRED)
enable_testing()

add_executable(mach_bootstrap_test mach_bootstrap_test.cpp)
target_sources(mach_bootstrap_test PRIVATE
  $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
target_link_libraries(mach_bootstrap_test PRIVATE
  cider_kernel_adapters
  cider_runner_cli
  Threads::Threads
)
target_include_directories(mach_bootstrap_test PRIVATE
  "${CIDER_REPO_ROOT}/kernel"
  "${CIDER_PORTS_DIR}"
  "${CIDER_PORTS_DIR}/upstream"
)
target_compile_features(mach_bootstrap_test PRIVATE cxx_std_20)
target_compile_options(mach_bootstrap_test PRIVATE
  -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_link_options(mach_bootstrap_test PRIVATE
    "-Wl,-Map,${CMAKE_BINARY_DIR}/mach_bootstrap_test.map")
endif()

add_test(NAME mach_bootstrap_test COMMAND mach_bootstrap_test)

# Quarantine 381 responsible-process tests (kernel/bsd.cpp 381 branch + kernel/proc.cpp).
# Same linkage as mach_bootstrap_test: the real kernel objects plus the adapter and runner
# platform libraries, zero old-bridge stubs.
add_executable(quarantine_381_test quarantine_381_test.cpp)
target_sources(quarantine_381_test PRIVATE
  $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
target_link_libraries(quarantine_381_test PRIVATE
  cider_kernel_adapters
  cider_runner_cli
  Threads::Threads
)
target_include_directories(quarantine_381_test PRIVATE
  "${CIDER_REPO_ROOT}/kernel"
  "${CIDER_PORTS_DIR}"
  "${CIDER_PORTS_DIR}/upstream"
)
target_compile_features(quarantine_381_test PRIVATE cxx_std_20)
target_compile_options(quarantine_381_test PRIVATE
  -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter)

add_test(NAME quarantine_381_test COMMAND quarantine_381_test)
