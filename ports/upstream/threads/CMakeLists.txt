# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework K6 (threads): idroid::threads x86_64 adapter.
#
# Mounted as a subdirectory by ports/upstream/CMakeLists.txt (K0) with
# CIDER_UPSTREAM_MOUNTED=ON: only defines cider_upstream_threads and registers
# it in GLOBAL CIDER_KERNEL_ADAPTER_TARGETS.
#
# Standalone verification (GCC 15 / Clang 21):
#   cmake -S ports/upstream/threads -B build/k6
#   cmake --build build/k6 -j
#   ctest --test-dir build/k6 --output-on-failure

cmake_minimum_required(VERSION 3.22)

set(CIDER_THREADS_STANDALONE OFF)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_upstream_threads LANGUAGES CXX ASM)
  set(CIDER_THREADS_STANDALONE ON)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS ON)
  enable_testing()
endif()

if(NOT DEFINED CIDER_PORTS_DIR)
  get_filename_component(CIDER_PORTS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
endif()
if(NOT DEFINED CIDER_REPO_ROOT)
  get_filename_component(CIDER_REPO_ROOT "${CIDER_PORTS_DIR}/.." ABSOLUTE)
endif()
set(CIDER_KERNEL_DIR "${CIDER_REPO_ROOT}/kernel")

find_package(Threads REQUIRED)

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

# Reuse mounted component targets; configure them standalone when absent.
if(NOT TARGET cider_arch_x86_64_tsd)
  add_subdirectory("${CIDER_PORTS_DIR}/arch/x86_64/tsd"
                   "${CMAKE_CURRENT_BINARY_DIR}/tsd")
endif()
if(NOT TARGET cider_x86_64_entry)
  add_subdirectory("${CIDER_PORTS_DIR}/arch/x86_64/entry"
                   "${CMAKE_CURRENT_BINARY_DIR}/entry")
endif()
if(NOT TARGET cider_upstream_signal)
  add_subdirectory("${CIDER_PORTS_DIR}/upstream/signal"
                   "${CMAKE_CURRENT_BINARY_DIR}/signal")
endif()

add_library(cider_upstream_threads STATIC
  threads_adapter.cpp
  "${CIDER_PORTS_DIR}/arch/x86_64/threads/guest_thread.cpp"
)
target_include_directories(cider_upstream_threads PUBLIC
  "${CIDER_PORTS_DIR}"
  "${CIDER_PORTS_DIR}/upstream"
  "${CIDER_KERNEL_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}"
)
target_link_libraries(cider_upstream_threads PUBLIC
  cider_ports_api
  cider_arch_x86_64_tsd
  cider_x86_64_entry
  cider_upstream_signal
  Threads::Threads
)
# The mounted build provides cider_host_thread_sud_begin (per-thread SUD arming
# for spawned guest threads) from the dispatch adapter. Link it so the threads
# archive's reference resolves and the dispatch archive is pulled in the right
# order. Absent from the standalone K6 build, which supplies a stub instead.
if(TARGET cider_upstream_dispatch)
  target_link_libraries(cider_upstream_threads PUBLIC cider_upstream_dispatch)
endif()
target_compile_features(cider_upstream_threads PUBLIC cxx_std_20)
set_target_properties(cider_upstream_threads PROPERTIES CXX_EXTENSIONS ON)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_upstream_threads PRIVATE
    -Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti
  )
endif()

set_property(GLOBAL APPEND PROPERTY CIDER_KERNEL_ADAPTER_TARGETS
  cider_upstream_threads)

option(CIDER_UPSTREAM_THREADS_BUILD_TESTS "Build K6 threads module tests" OFF)
if(CIDER_THREADS_STANDALONE OR CIDER_UPSTREAM_THREADS_BUILD_TESTS)
  add_executable(k6_threads_test
    k6_threads_test.cpp
    test_stubs.cpp
    guest_thread_entry_probe.S
  )
  target_include_directories(k6_threads_test PRIVATE
    "${CIDER_PORTS_DIR}"
    "${CIDER_PORTS_DIR}/upstream"
    "${CIDER_KERNEL_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}"
  )
  target_link_libraries(k6_threads_test PRIVATE
    cider_upstream_threads
    Threads::Threads
  )
  target_compile_features(k6_threads_test PRIVATE cxx_std_20)
  set_target_properties(k6_threads_test PROPERTIES CXX_EXTENSIONS ON)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(k6_threads_test PRIVATE
      -Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti
    )
  endif()
  add_test(NAME k6_threads_test COMMAND k6_threads_test)
  set_tests_properties(k6_threads_test PROPERTIES TIMEOUT 60)
endif()
