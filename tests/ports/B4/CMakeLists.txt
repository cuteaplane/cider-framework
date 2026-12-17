# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B B4 (threads) standalone test build.
# Usage (from repo root):
#   cmake -S tests/ports/B4 -B build/b4
#   cmake --build build/b4 -j
#   ctest --test-dir build/b4 --output-on-failure

cmake_minimum_required(VERSION 3.22)
project(cider_b4_threads_tests LANGUAGES CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CIDER_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
set(CIDER_PORTS_DIR "${CIDER_REPO_ROOT}/ports")

find_package(Threads REQUIRED)

add_library(cider_ports_api INTERFACE)
target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
target_compile_features(cider_ports_api INTERFACE cxx_std_20)

add_executable(b4_threads_test
  b4_threads_test.cpp
  guest_syscall.S
  live_simd.S
  "${CIDER_PORTS_DIR}/arch/x86_64/threads/signal_frame.cpp"
  "${CIDER_PORTS_DIR}/arch/x86_64/threads/thread_lifecycle.cpp"
  "${CIDER_PORTS_DIR}/arch/x86_64/tsd/features.cpp"
  "${CIDER_PORTS_DIR}/arch/x86_64/tsd/gs.cpp"
  "${CIDER_PORTS_DIR}/host/linux/sud/dispatch.cpp"
  "${CIDER_PORTS_DIR}/host/linux/sud/restorer.S"
)

target_link_libraries(b4_threads_test PRIVATE
  cider_ports_api
  Threads::Threads
)
target_include_directories(b4_threads_test PRIVATE
  "${CIDER_PORTS_DIR}"
  "${CIDER_PORTS_DIR}/arch/x86_64/threads"
)
target_compile_features(b4_threads_test PRIVATE cxx_std_20)
target_compile_definitions(b4_threads_test PRIVATE _GNU_SOURCE)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(b4_threads_test PRIVATE -Wall -Wextra -Wpedantic)
endif()

# A2's SIGSYS handler runs with selector == BLOCK on sigreturn; avoid stack
# protector failure paths into libc from that context.
set_source_files_properties(
  "${CIDER_PORTS_DIR}/host/linux/sud/dispatch.cpp"
  PROPERTIES COMPILE_OPTIONS "-fno-stack-protector"
)

enable_testing()
add_test(NAME b4_threads_test COMMAND b4_threads_test)
set_tests_properties(b4_threads_test PROPERTIES TIMEOUT 60)
