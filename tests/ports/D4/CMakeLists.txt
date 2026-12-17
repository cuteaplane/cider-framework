# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B D4(mach+thread-startup) standalone test build.
# Usage (from repo root):
#   cmake -S tests/ports/D4 -B build/dyld-D4
#   cmake --build build/dyld-D4 -j
#   ctest --test-dir build/dyld-D4 --output-on-failure

cmake_minimum_required(VERSION 3.22)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_d4_mach_thread_tests LANGUAGES CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  get_filename_component(CIDER_REPO_ROOT
    "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
endif()

if(NOT DEFINED CIDER_PORTS_DIR)
  set(CIDER_PORTS_DIR "${CIDER_REPO_ROOT}/ports")
endif()

find_package(Threads REQUIRED)

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

if(NOT TARGET cider_host_linux_vm)
  add_subdirectory("${CIDER_PORTS_DIR}/host/linux/vm"
    "${CMAKE_CURRENT_BINARY_DIR}/host_linux_vm")
endif()

if(NOT TARGET cider_bridge_darwin)
  add_subdirectory("${CIDER_PORTS_DIR}/bridge/darwin"
    "${CMAKE_CURRENT_BINARY_DIR}/bridge_darwin")
endif()

if(NOT TARGET cider_bridge_darwin_mach_startup)
  add_subdirectory("${CIDER_PORTS_DIR}/bridge/darwin/mach_startup"
    "${CMAKE_CURRENT_BINARY_DIR}/mach_startup")
endif()

if(NOT TARGET cider_bridge_darwin_thread_startup)
  add_subdirectory("${CIDER_PORTS_DIR}/bridge/darwin/thread_startup"
    "${CMAKE_CURRENT_BINARY_DIR}/thread_startup")
endif()

add_executable(d4_mach_thread_test d4_mach_thread_test.cpp)
target_link_libraries(d4_mach_thread_test PRIVATE
  cider_bridge_darwin_mach_startup
  cider_bridge_darwin_thread_startup
  cider_bridge_darwin
  cider_host_linux_vm
  cider_ports_api
  Threads::Threads
)
target_include_directories(d4_mach_thread_test PRIVATE "${CIDER_PORTS_DIR}")
target_compile_features(d4_mach_thread_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(d4_mach_thread_test PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
endif()

enable_testing()
add_test(NAME d4_mach_thread_test COMMAND d4_mach_thread_test)
set_tests_properties(d4_mach_thread_test PROPERTIES TIMEOUT 60)
