# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B D3 (bsd-startup + shell) standalone test build.
# Usage from repo root:
#   cmake -S tests/ports/D3 -B build/dyld-D3
#   cmake --build build/dyld-D3 -j
#   ctest --test-dir build/dyld-D3 --output-on-failure

cmake_minimum_required(VERSION 3.22)
project(cider_d3_bsd_shell_tests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

get_filename_component(CIDER_REPO_ROOT
  "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
set(CIDER_PORTS_DIR "${CIDER_REPO_ROOT}/ports" CACHE PATH "")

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

if(NOT TARGET cider_arch_x86_64_machine)
  add_subdirectory("${CIDER_PORTS_DIR}/arch/x86_64/machine"
    "${CMAKE_CURRENT_BINARY_DIR}/machine")
endif()

if(NOT TARGET cider_bsd_startup_darwin)
  add_subdirectory("${CIDER_PORTS_DIR}/bridge/darwin/bsd_startup"
    "${CMAKE_CURRENT_BINARY_DIR}/bsd_startup")
endif()

if(NOT TARGET cider_shell_darwin)
  add_subdirectory("${CIDER_PORTS_DIR}/bridge/darwin/shell"
    "${CMAKE_CURRENT_BINARY_DIR}/shell")
endif()

add_executable(d3_bsd_shell_test d3_bsd_shell_test.cpp)
target_include_directories(d3_bsd_shell_test PRIVATE "${CIDER_PORTS_DIR}")
target_link_libraries(d3_bsd_shell_test PRIVATE
  cider_bsd_startup_darwin
  cider_shell_darwin
  cider_bridge_darwin
  cider_arch_x86_64_machine
  cider_host_linux_vm
  cider_ports_api
  Threads::Threads
)
target_compile_features(d3_bsd_shell_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(d3_bsd_shell_test PRIVATE
    -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME d3_bsd_shell_test COMMAND d3_bsd_shell_test)
set_tests_properties(d3_bsd_shell_test PROPERTIES TIMEOUT 60)
