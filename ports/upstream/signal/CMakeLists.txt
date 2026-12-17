# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework upstream-kernel K2 (signal/thread/fault containment) component.
# Mounted as a subdirectory by ports/upstream/CMakeLists.txt, or configured
# standalone for independent build/k2 verification.

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  cmake_minimum_required(VERSION 3.22)
  project(cider_upstream_signal LANGUAGES CXX ASM)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS ON)
endif()

if(NOT DEFINED CIDER_PORTS_DIR)
  get_filename_component(CIDER_PORTS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
endif()
if(NOT DEFINED CIDER_REPO_ROOT)
  get_filename_component(CIDER_REPO_ROOT "${CIDER_PORTS_DIR}/.." ABSOLUTE)
endif()
set(CIDER_KERNEL_DIR "${CIDER_REPO_ROOT}/kernel")
find_package(Threads REQUIRED)

set(CIDER_SIGNAL_STANDALONE OFF)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  set(CIDER_SIGNAL_STANDALONE ON)
  add_subdirectory("${CIDER_PORTS_DIR}/arch/x86_64/entry"
                   "${CMAKE_CURRENT_BINARY_DIR}/entry")
endif()

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()
if(NOT TARGET cider_arch_x86_64_tsd)
  add_subdirectory("${CIDER_PORTS_DIR}/arch/x86_64/tsd"
                   "${CMAKE_CURRENT_BINARY_DIR}/tsd")
endif()

if(NOT TARGET cider_sud)
  add_subdirectory("${CIDER_PORTS_DIR}/host/linux/sud"
                   "${CMAKE_CURRENT_BINARY_DIR}/sud")
endif()

# Darwin x86_64 signal-frame backend (build_guest_signal_frame in
# arch/x86_64/threads/signal_frame.cpp) used by the guest signal delivery loop.
# In the full ports build this target is already mounted; configure it
# standalone when absent (K2/K6 standalone builds).
if(NOT TARGET cider_arch_x86_64_threads)
  add_subdirectory("${CIDER_PORTS_DIR}/arch/x86_64/threads"
                   "${CMAKE_CURRENT_BINARY_DIR}/arch_x86_64_threads")
endif()

add_library(cider_upstream_signal STATIC
  signal.cpp
  guest_memory.S
)
target_include_directories(cider_upstream_signal PUBLIC
  "${CIDER_PORTS_DIR}"
  "${CIDER_KERNEL_DIR}"
)
target_compile_features(cider_upstream_signal PUBLIC cxx_std_20)
set_target_properties(cider_upstream_signal PROPERTIES CXX_EXTENSIONS ON)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_upstream_signal PRIVATE
    -Wall -Wextra -Wpedantic -fno-exceptions -fno-rtti
  )
endif()
if(TARGET cider_x86_64_entry)
  target_link_libraries(cider_upstream_signal PUBLIC cider_x86_64_entry)
endif()
target_link_libraries(cider_upstream_signal PUBLIC cider_sud cider_arch_x86_64_tsd cider_arch_x86_64_threads Threads::Threads)

option(CIDER_UPSTREAM_SIGNAL_BUILD_TESTS "Build K2 signal module tests" OFF)
if(CIDER_SIGNAL_STANDALONE OR CIDER_UPSTREAM_SIGNAL_BUILD_TESTS)
  enable_testing()
  add_executable(k2_signal_test
    tests/k2_signal_test.cpp
    tests/k2_ipc_stubs.cpp
    "${CIDER_KERNEL_DIR}/log.cpp"
  )
  target_include_directories(k2_signal_test PRIVATE
    "${CIDER_PORTS_DIR}"
    "${CIDER_KERNEL_DIR}"
  )
  target_compile_features(k2_signal_test PRIVATE cxx_std_20)
  set_target_properties(k2_signal_test PROPERTIES CXX_EXTENSIONS ON)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(k2_signal_test PRIVATE
      -Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti
    )
  endif()
  target_link_libraries(k2_signal_test PRIVATE cider_upstream_signal Threads::Threads)
  add_test(NAME k2_signal_test COMMAND k2_signal_test)
endif()
