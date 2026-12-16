# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B B3 (machine) verification tests. Can be configured
# standalone with:
#   cmake -S tests/ports/B3 -B build/b3
#   cmake --build build/b3
#   ctest --test-dir build/b3 --output-on-failure

cmake_minimum_required(VERSION 3.22)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_b3_machine_tests LANGUAGES CXX)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

get_filename_component(CIDER_PORTS_DIR
  "${CMAKE_CURRENT_SOURCE_DIR}/../../../ports" ABSOLUTE)

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

if(NOT TARGET cider_arch_x86_64_machine)
  add_subdirectory("${CIDER_PORTS_DIR}/arch/x86_64/machine"
    "${CMAKE_CURRENT_BINARY_DIR}/machine")
endif()

add_executable(b3_machine_test machine_test.cpp)
target_link_libraries(b3_machine_test PRIVATE
  cider_arch_x86_64_machine
  cider_ports_api
  Threads::Threads
)
target_compile_features(b3_machine_test PRIVATE cxx_std_20)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(b3_machine_test PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME b3_machine_test COMMAND b3_machine_test)
set_tests_properties(b3_machine_test PROPERTIES TIMEOUT 60)
