# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B D2 (cache-map) tests. Can be configured standalone:
#   cmake -S tests/ports/D2 -B build/dyld-D2
#   cmake --build build/dyld-D2
#   ctest --test-dir build/dyld-D2 --output-on-failure

cmake_minimum_required(VERSION 3.22)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_d2_cache_map_tests LANGUAGES CXX)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CIDER_PORTS_DIR
  "${CMAKE_CURRENT_SOURCE_DIR}/../../../ports" ABSOLUTE)

find_package(Threads REQUIRED)

add_executable(d2_cache_map_test
  d2_cache_map_test.cpp
  "${CIDER_PORTS_DIR}/arch/x86_64/cache/dsc_parser.cpp"
  "${CIDER_PORTS_DIR}/arch/x86_64/cache/dsc_mapper.cpp"
  "${CIDER_PORTS_DIR}/host/linux/vm/reserve.cpp"
  "${CIDER_PORTS_DIR}/host/linux/vm/regions.cpp"
  "${CIDER_PORTS_DIR}/host/linux/vm/file_map.cpp"
)
target_include_directories(d2_cache_map_test PRIVATE "${CIDER_PORTS_DIR}")
target_compile_features(d2_cache_map_test PRIVATE cxx_std_20)
target_link_libraries(d2_cache_map_test PRIVATE Threads::Threads)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(d2_cache_map_test PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME d2_cache_map_test COMMAND d2_cache_map_test)
set_tests_properties(d2_cache_map_test PROPERTIES TIMEOUT 30)
