# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework upstream-kernel integration: K3 (address space / idroid::vm).
# Standalone verification:
#   cmake -S ports/upstream/memory -B build/k3 -DCMAKE_CXX_COMPILER=g++
#   cmake --build build/k3 -j
#   ctest --test-dir build/k3 --output-on-failure

cmake_minimum_required(VERSION 3.22)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_upstream_memory LANGUAGES CXX)
  enable_testing()
  set(CIDER_K3_STANDALONE ON)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)

find_package(Threads REQUIRED)

get_filename_component(CIDER_PORTS_DIR
  "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
get_filename_component(CIDER_REPO_ROOT
  "${CIDER_PORTS_DIR}/.." ABSOLUTE)

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

if(NOT TARGET cider_host_linux_vm)
  add_subdirectory("${CIDER_PORTS_DIR}/host/linux/vm"
    "${CMAKE_CURRENT_BINARY_DIR}/host_linux_vm")
endif()

include("${CIDER_PORTS_DIR}/host/linux/vm/host_shared_buffer.cmake")

add_library(cider_upstream_memory STATIC
  memory_vm.cpp
)
target_link_libraries(cider_upstream_memory PUBLIC
  cider_host_linux_vm
  cider_ports_api
  Threads::Threads
)
target_include_directories(cider_upstream_memory PUBLIC
  "${CIDER_PORTS_DIR}"
  "${CIDER_REPO_ROOT}/kernel"
)
target_compile_features(cider_upstream_memory PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_upstream_memory PRIVATE
    -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic)
endif()
set_property(GLOBAL APPEND PROPERTY CIDER_KERNEL_ADAPTER_TARGETS
  cider_upstream_memory)

# Deterministic two-thread lock-order regression (K3 ApiGuard vs memobj
# LocalGuard). Compiles the production sources in place with test hooks
# enabled only for this executable; the normal kernel/adapter objects remain
# hook-free.
add_executable(k3_lock_order_test
  k3_lock_order_test.cpp
  "${CIDER_REPO_ROOT}/kernel/memobj.cpp"
  "${CIDER_REPO_ROOT}/kernel/shm.cpp"
  memory_vm.cpp
)
target_compile_definitions(k3_lock_order_test PRIVATE CIDER_K3_LOCK_TEST_HOOKS)
target_include_directories(k3_lock_order_test PRIVATE
  "${CIDER_PORTS_DIR}"
  "${CIDER_REPO_ROOT}/kernel"
)
target_link_libraries(k3_lock_order_test PRIVATE
  cider_host_linux_vm
  cider_host_shared_buffer
  cider_ports_api
  Threads::Threads
)
target_compile_features(k3_lock_order_test PRIVATE cxx_std_20)
set_target_properties(k3_lock_order_test PROPERTIES
  CXX_EXTENSIONS ON
  # The G1/G2 audit inspects compile_commands entries under kernel/ and
  # expects exactly one compilation per upstream unit. This test compiles
  # kernel/memobj.cpp and kernel/shm.cpp with test hooks, so keep its entries
  # out of the audit database without changing what is built.
  EXPORT_COMPILE_COMMANDS OFF
)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(k3_lock_order_test PRIVATE
    -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter)
endif()
add_test(NAME k3_lock_order_test COMMAND k3_lock_order_test)
set_tests_properties(k3_lock_order_test PROPERTIES TIMEOUT 10)

# Standalone verification targets only: when mounted into the main Cider build
# (CIDER_UPSTREAM_MOUNTED=ON), K0 owns the single kernel object target and the
# adapter library above is all that this directory defines.
if(CIDER_K3_STANDALONE OR NOT CIDER_UPSTREAM_MOUNTED)
  add_executable(k3_memory_test
    memory_test.cpp
  )
  target_link_libraries(k3_memory_test PRIVATE
    cider_upstream_memory
    Threads::Threads
  )
  target_include_directories(k3_memory_test PRIVATE
    "${CIDER_PORTS_DIR}"
    "${CIDER_REPO_ROOT}/kernel"
  )
  target_compile_features(k3_memory_test PRIVATE cxx_std_20)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(k3_memory_test PRIVATE
      -Wall -Wextra -Wpedantic -Werror)
  endif()
  add_test(NAME k3_memory_test COMMAND k3_memory_test)
  set_tests_properties(k3_memory_test PROPERTIES TIMEOUT 60)

  # Compile the two patched kernel sources with the production object flags
  # to keep GCC 15 / Clang 21 zero-warning coverage.
  if(EXISTS "${CIDER_REPO_ROOT}/kernel/memobj.cpp")
    add_library(k3_kernel_objects OBJECT
      "${CIDER_REPO_ROOT}/kernel/memobj.cpp"
      "${CIDER_REPO_ROOT}/kernel/bsd_proc.cpp"
    )
    target_include_directories(k3_kernel_objects PRIVATE
      "${CIDER_REPO_ROOT}/kernel")
    target_compile_features(k3_kernel_objects PRIVATE cxx_std_20)
    set_target_properties(k3_kernel_objects PROPERTIES CXX_EXTENSIONS ON)
    target_compile_options(k3_kernel_objects PRIVATE
      -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter)
  endif()
endif()
