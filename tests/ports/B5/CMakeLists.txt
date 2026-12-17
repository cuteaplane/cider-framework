# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B B5(bridge) standalone test project.
# Configure directly:
#   cmake -S tests/ports/B5 -B build/b5
#   cmake --build build/b5
#   ctest --test-dir build/b5 --output-on-failure

cmake_minimum_required(VERSION 3.22)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_b5_bridge_tests LANGUAGES CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  get_filename_component(CIDER_REPO_ROOT
    "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
endif()

if(NOT DEFINED CIDER_PORTS_DIR)
  set(CIDER_PORTS_DIR "${CIDER_REPO_ROOT}/ports")
endif()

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

add_executable(b5_bridge_test bridge_test.cpp)
target_link_libraries(b5_bridge_test PRIVATE
  cider_bridge_darwin
  cider_host_linux_vm
  cider_ports_api
)
target_compile_features(b5_bridge_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(b5_bridge_test PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

enable_testing()
add_test(NAME b5_bridge_test COMMAND b5_bridge_test)
