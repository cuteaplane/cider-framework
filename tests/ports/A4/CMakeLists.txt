# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A A4(vm) tests. Can be configured standalone with:
#   cmake -S tests/ports/A4 -B build/a4
#   cmake --build build/a4
#   ctest --test-dir build/a4 --output-on-failure
# and is also auto-mounted by tests/ports/CMakeLists.txt.

cmake_minimum_required(VERSION 3.22)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_a4_vm_tests LANGUAGES CXX)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CIDER_PORTS_DIR
  "${CMAKE_CURRENT_SOURCE_DIR}/../../../ports" ABSOLUTE)

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

if(NOT TARGET cider_host_linux_vm)
  add_subdirectory("${CIDER_PORTS_DIR}/host/linux/vm"
    "${CMAKE_CURRENT_BINARY_DIR}/vm")
endif()

add_executable(a4_vm_test vm_test.cpp)
target_link_libraries(a4_vm_test PRIVATE cider_host_linux_vm cider_ports_api)
target_compile_features(a4_vm_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(a4_vm_test PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME a4_vm_test COMMAND a4_vm_test)
