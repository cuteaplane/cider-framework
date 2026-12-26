# SPDX-License-Identifier: GPL-3.0-or-later
#
# K8 G3 independent service tests (ports/upstream/tests/).
#
# Standalone project: configures the real Cider ports build with the K1-K7
# upstream adapters mounted, then links the G3 test against the real
# cider_upstream_kernel_objs objects, adapter libraries and platform libraries.
# No upstream implementation is copied here.

cmake_minimum_required(VERSION 3.22)
project(cider_upstream_g3_tests LANGUAGES CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

get_filename_component(CIDER_TESTS_DIR "${CMAKE_CURRENT_SOURCE_DIR}" ABSOLUTE)
get_filename_component(CIDER_PORTS_DIR "${CIDER_TESTS_DIR}/../.." ABSOLUTE)
get_filename_component(CIDER_REPO_ROOT "${CIDER_PORTS_DIR}/.." ABSOLUTE)

set(CIDER_UPSTREAM_MOUNT_ADAPTERS ON CACHE BOOL
  "Mount K1-K7 upstream adapters for G3 service tests" FORCE)
set(CIDER_BUILD_TESTS OFF CACHE BOOL "Skip ports component tests in G3 build" FORCE)

add_subdirectory("${CIDER_PORTS_DIR}" "${CMAKE_BINARY_DIR}/ports_build")

find_package(Threads REQUIRED)
enable_testing()
include("${CMAKE_CURRENT_SOURCE_DIR}/bsd_file_abi.cmake")

add_executable(g3_services_test g3_services_test.cpp)
target_sources(g3_services_test PRIVATE
  $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
target_link_libraries(g3_services_test PRIVATE
  cider_kernel_adapters
  cider_runner_cli
  Threads::Threads
)
target_include_directories(g3_services_test PRIVATE
  "${CIDER_REPO_ROOT}/kernel"
  "${CIDER_PORTS_DIR}"
  "${CIDER_PORTS_DIR}/upstream"
)
target_compile_features(g3_services_test PRIVATE cxx_std_20)
target_compile_options(g3_services_test PRIVATE
  -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_link_options(g3_services_test PRIVATE
    "-Wl,-Map,${CMAKE_BINARY_DIR}/g3_services_test.map")
endif()

add_test(NAME g3_services_test COMMAND g3_services_test)

# K8 regression for kernel/bsd_fs.cpp do_getattrlist extended-common attributes
# (ATTR_CMNEXT_NOFIRMLINKPATH / RELPATH), the fseventsd startup crash cause.
add_executable(cmnext_attr_test cmnext_attr_test.cpp)
target_sources(cmnext_attr_test PRIVATE
  $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
target_link_libraries(cmnext_attr_test PRIVATE
  cider_kernel_adapters
  cider_runner_cli
  Threads::Threads
)
target_include_directories(cmnext_attr_test PRIVATE
  "${CIDER_REPO_ROOT}/kernel"
  "${CIDER_PORTS_DIR}"
  "${CIDER_PORTS_DIR}/upstream"
)
target_compile_features(cmnext_attr_test PRIVATE cxx_std_20)
target_compile_options(cmnext_attr_test PRIVATE
  -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_link_options(cmnext_attr_test PRIVATE
    "-Wl,-Map,${CMAKE_BINARY_DIR}/cmnext_attr_test.map")
endif()

add_test(NAME cmnext_attr_test COMMAND cmnext_attr_test)

# K8 regression for the lsd SIGSEGV causes: fsgsbase probes must preserve the
# custom SUD-safe sa_restorer, and vm_copy CoW write faults must be consumed by
# idroid_signal_dispatch via kernel/memobj.cpp's write-fault hook.
add_executable(lsd_fault_regression_test lsd_fault_regression_test.cpp)
target_sources(lsd_fault_regression_test PRIVATE
  $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
target_link_libraries(lsd_fault_regression_test PRIVATE
  cider_kernel_adapters
  cider_runner_cli
  Threads::Threads
)
target_include_directories(lsd_fault_regression_test PRIVATE
  "${CIDER_REPO_ROOT}/kernel"
  "${CIDER_PORTS_DIR}"
  "${CIDER_PORTS_DIR}/upstream"
)
target_compile_features(lsd_fault_regression_test PRIVATE cxx_std_20)
target_compile_options(lsd_fault_regression_test PRIVATE
  -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_link_options(lsd_fault_regression_test PRIVATE
    "-Wl,-Map,${CMAKE_BINARY_DIR}/lsd_fault_regression_test.map")
endif()

add_test(NAME lsd_fault_regression_test COMMAND lsd_fault_regression_test)

# Display adapter regression with the same real kernel objects as G3.
# This is also available from the display module's standalone project; no
# additional kernel compilation or physical display/GPU is needed here.
add_executable(surface_display_test "${CIDER_PORTS_DIR}/upstream/devices/display/surface_display_test.cpp")
target_sources(surface_display_test PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
target_link_libraries(surface_display_test PRIVATE
  cider_kernel_adapters cider_runner_cli Threads::Threads)
target_include_directories(surface_display_test PRIVATE
  "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}" "${CIDER_PORTS_DIR}/upstream")
target_compile_features(surface_display_test PRIVATE cxx_std_20)
set_target_properties(surface_display_test PROPERTIES CXX_EXTENSIONS ON)
target_compile_options(surface_display_test PRIVATE
  -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter)
add_test(NAME surface_display_test COMMAND surface_display_test)
set_tests_properties(surface_display_test PROPERTIES TIMEOUT 120)
