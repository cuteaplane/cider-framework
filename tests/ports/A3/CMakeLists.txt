# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A A3(trap) standalone test project.
# Can be configured directly:
#   cmake -S tests/ports/A3 -B build/a3 && cmake --build build/a3 && ctest --test-dir build/a3 --output-on-failure
# and is also auto-discovered when configuring ports/ with tests enabled.

cmake_minimum_required(VERSION 3.22)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_a3_trap_tests LANGUAGES CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  get_filename_component(CIDER_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
endif()

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_REPO_ROOT}/ports")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

if(NOT TARGET cider_arch_x86_64_trap)
  add_library(cider_arch_x86_64_trap STATIC
    "${CIDER_REPO_ROOT}/ports/arch/x86_64/trap/decode.cpp"
    "${CIDER_REPO_ROOT}/ports/arch/x86_64/trap/encode.cpp"
  )
  target_include_directories(cider_arch_x86_64_trap PUBLIC "${CIDER_REPO_ROOT}/ports")
  target_link_libraries(cider_arch_x86_64_trap PUBLIC cider_ports_api)
  target_compile_features(cider_arch_x86_64_trap PUBLIC cxx_std_20)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cider_arch_x86_64_trap PRIVATE -Wall -Wextra -Wpedantic)
  endif()
endif()

add_executable(a3_trap_test a3_trap_test.cpp)
target_link_libraries(a3_trap_test PRIVATE cider_arch_x86_64_trap cider_ports_api)
target_compile_features(a3_trap_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(a3_trap_test PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

enable_testing()
add_test(NAME a3_trap_test COMMAND a3_trap_test)
