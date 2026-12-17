# SPDX-License-Identifier: GPL-3.0-or-later
#
# K1 (dispatch): upstream idroid::trap platform dispatch bridge.
#
# Standalone build:
#   cmake -S ports/upstream/dispatch -B build/k1
#   cmake --build build/k1 -j
#   ctest --test-dir build/k1 --output-on-failure
#
# When mounted from the top-level ports build, cider_ports_api,
# cider_arch_x86_64_trap and cider_arch_x86_64_tsd are reused.

cmake_minimum_required(VERSION 3.22)

set(CIDER_UPSTREAM_DISPATCH_STANDALONE OFF)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_upstream_dispatch LANGUAGES CXX)
  set(CIDER_UPSTREAM_DISPATCH_STANDALONE ON)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS ON)
endif()

get_filename_component(CIDER_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
set(CIDER_PORTS_DIR "${CIDER_REPO_ROOT}/ports")
set(CIDER_KERNEL_DIR "${CIDER_REPO_ROOT}/kernel")

find_package(Threads REQUIRED)

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

if(NOT TARGET cider_arch_x86_64_trap)
  add_library(cider_arch_x86_64_trap STATIC
    "${CIDER_PORTS_DIR}/arch/x86_64/trap/decode.cpp"
    "${CIDER_PORTS_DIR}/arch/x86_64/trap/encode.cpp"
  )
  target_link_libraries(cider_arch_x86_64_trap PUBLIC cider_ports_api)
  target_include_directories(cider_arch_x86_64_trap PUBLIC "${CIDER_PORTS_DIR}")
  target_compile_features(cider_arch_x86_64_trap PUBLIC cxx_std_20)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cider_arch_x86_64_trap PRIVATE -Wall -Wextra -Wpedantic)
  endif()
endif()

add_library(cider_upstream_dispatch STATIC
  dispatch_bridge.cpp
  platform_defaults.cpp
  dispatch_entry.cpp
  trap_names.cpp
  guest_crashed.cpp
)
target_link_libraries(cider_upstream_dispatch PUBLIC
  cider_ports_api
  cider_arch_x86_64_trap
)
target_include_directories(cider_upstream_dispatch PUBLIC
  "${CIDER_PORTS_DIR}"
  "${CIDER_KERNEL_DIR}"
)
target_compile_features(cider_upstream_dispatch PUBLIC cxx_std_20)
set_target_properties(cider_upstream_dispatch PROPERTIES CXX_EXTENSIONS ON)
target_compile_options(cider_upstream_dispatch PRIVATE
  -fno-exceptions -fno-rtti
)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_upstream_dispatch PRIVATE
    -Wall -Wextra -Wpedantic -Werror
  )
endif()
if(TARGET cider_arch_x86_64_tsd)
  target_link_libraries(cider_upstream_dispatch PUBLIC cider_arch_x86_64_tsd)
endif()
if(CIDER_UPSTREAM_MOUNTED)
  # Spawned-guest-thread SUD arming (K6 threads calls cider_host_thread_sud_begin).
  # Only built in the mounted `cider` tree: it reaches idroid::trap::dispatch and
  # the signal delivery seam, which the standalone K1 test does not link.
  target_sources(cider_upstream_dispatch PRIVATE thread_sud.cpp)
  set_property(GLOBAL APPEND PROPERTY CIDER_KERNEL_ADAPTER_TARGETS
    cider_upstream_dispatch)
endif()

if(CIDER_UPSTREAM_DISPATCH_STANDALONE)
  enable_testing()

  # Compile the real upstream kernel/bsd.cpp (not copied) to prove the neutral
  # trap.h/frame_pointer and __aarch64__ isa_compat/rewrite_tpidrro guards
  # compile cleanly on x86_64. This object is intentionally not linked into
  # the unit test (the test supplies controlled idroid::trap::bsd/mach stubs).
  add_library(k1_bsd_object OBJECT "${CIDER_KERNEL_DIR}/bsd.cpp")
  target_include_directories(k1_bsd_object PRIVATE "${CIDER_KERNEL_DIR}")
  target_compile_features(k1_bsd_object PRIVATE cxx_std_20)
  set_target_properties(k1_bsd_object PROPERTIES CXX_EXTENSIONS ON)
  target_compile_options(k1_bsd_object PRIVATE
    -O0 -fno-exceptions -fno-rtti -fno-stack-protector
    -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
  )
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(k1_bsd_object PRIVATE -Wall -Wextra -Werror)
  endif()

  add_executable(k1_dispatch_test k1_dispatch_test.cpp)
  target_link_libraries(k1_dispatch_test PRIVATE
    cider_upstream_dispatch
    Threads::Threads
  )
  target_include_directories(k1_dispatch_test PRIVATE
    "${CIDER_PORTS_DIR}"
    "${CIDER_KERNEL_DIR}"
  )
  target_compile_features(k1_dispatch_test PRIVATE cxx_std_20)
  set_target_properties(k1_dispatch_test PROPERTIES CXX_EXTENSIONS ON)
  target_compile_options(k1_dispatch_test PRIVATE
    -fno-exceptions -fno-rtti
  )
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(k1_dispatch_test PRIVATE -Wall -Wextra -Wpedantic -Werror)
  endif()

  add_test(NAME k1_dispatch_test COMMAND k1_dispatch_test)
endif()
