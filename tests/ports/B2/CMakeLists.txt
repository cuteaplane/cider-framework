# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B B2 (loader) standalone test build.
# Usage (from repo root):
#   cmake -S tests/ports/B2 -B build/b2
#   cmake --build build/b2 -j
#   ctest --test-dir build/b2 --output-on-failure

cmake_minimum_required(VERSION 3.22)
project(cider_b2_loader_tests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CIDER_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)

add_library(cider_ports_api INTERFACE)
target_include_directories(cider_ports_api INTERFACE "${CIDER_REPO_ROOT}/ports")
target_compile_features(cider_ports_api INTERFACE cxx_std_20)

add_executable(b2_loader_test
  b2_loader_test.cpp
  "${CIDER_REPO_ROOT}/ports/arch/x86_64/image/fat.cpp"
  "${CIDER_REPO_ROOT}/ports/arch/x86_64/image/dyld_load.cpp"
  "${CIDER_REPO_ROOT}/ports/arch/x86_64/image/stack.cpp"
)
target_link_libraries(b2_loader_test PRIVATE cider_ports_api)
target_include_directories(b2_loader_test PRIVATE "${CIDER_REPO_ROOT}/ports/arch/x86_64/image")
target_compile_features(b2_loader_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(b2_loader_test PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME b2_loader_test COMMAND b2_loader_test)
set_tests_properties(b2_loader_test PROPERTIES TIMEOUT 30)
