# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B B1(cache) tests. Can be configured standalone with:
#   cmake -S tests/ports/B1 -B build/b1
#   cmake --build build/b1
#   ctest --test-dir build/b1 --output-on-failure

cmake_minimum_required(VERSION 3.22)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_b1_cache_tests LANGUAGES CXX)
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

if(NOT TARGET cider_arch_x86_64_cache)
  add_subdirectory("${CIDER_PORTS_DIR}/arch/x86_64/cache"
    "${CMAKE_CURRENT_BINARY_DIR}/cache")
endif()

# Optional A4 vm integration: when the A4 target exists (or can be added from
# ports/host/linux/vm), execute the generated plan through the real atomic
# ReserveBatchRequest contract.
set(CIDER_B1_HAVE_VM OFF)
if(NOT TARGET cider_host_linux_vm AND
   EXISTS "${CIDER_PORTS_DIR}/host/linux/vm/CMakeLists.txt")
  add_subdirectory("${CIDER_PORTS_DIR}/host/linux/vm"
    "${CMAKE_CURRENT_BINARY_DIR}/vm")
endif()
if(TARGET cider_host_linux_vm)
  set(CIDER_B1_HAVE_VM ON)
endif()

add_executable(b1_cache_test dsc_parser_test.cpp)
target_link_libraries(b1_cache_test PRIVATE cider_arch_x86_64_cache cider_ports_api)
target_compile_features(b1_cache_test PRIVATE cxx_std_20)
if(CIDER_B1_HAVE_VM)
  target_link_libraries(b1_cache_test PRIVATE cider_host_linux_vm)
  target_compile_definitions(b1_cache_test PRIVATE CIDER_B1_HAVE_VM=1)
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(b1_cache_test PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME b1_cache_test COMMAND b1_cache_test)
set_tests_properties(b1_cache_test PROPERTIES TIMEOUT 30)

# dyld_cache_slide_info v2 rebase decoder (single / no-rebase / multi-chain
# page_extras) — header-only core shared with loader_cache.cpp.
add_executable(b1_slide_info_test b1_slide_info_test.cpp)
target_link_libraries(b1_slide_info_test PRIVATE cider_ports_api)
target_compile_features(b1_slide_info_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(b1_slide_info_test PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME b1_slide_info_test COMMAND b1_slide_info_test)
set_tests_properties(b1_slide_info_test PROPERTIES TIMEOUT 30)
