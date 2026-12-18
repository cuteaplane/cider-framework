# SPDX-License-Identifier: GPL-3.0-or-later
#
# K5 (loader): x86_64 idroid::loader adapter (shared cache, executable/dyld
# images, KernelArgs stack, file identity).
#
# Mounted by ports/upstream/CMakeLists.txt when CIDER_UPSTREAM_MOUNTED=ON: only
# the adapter library is defined and appended to CIDER_KERNEL_ADAPTER_TARGETS.
#
# Standalone build:
#   cmake -S ports/upstream/loader -B build/k5 -DCMAKE_CXX_COMPILER=g++-15
#   cmake --build build/k5 -j
#   ctest --test-dir build/k5 --output-on-failure

cmake_minimum_required(VERSION 3.22)

set(CIDER_LOADER_STANDALONE OFF)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_upstream_loader LANGUAGES CXX)
  set(CIDER_LOADER_STANDALONE ON)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS ON)
endif()

if(NOT DEFINED CIDER_REPO_ROOT)
  get_filename_component(CIDER_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
endif()
if(NOT DEFINED CIDER_PORTS_DIR)
  set(CIDER_PORTS_DIR "${CIDER_REPO_ROOT}/ports")
endif()
set(CIDER_KERNEL_DIR "${CIDER_REPO_ROOT}/kernel")

find_package(Threads REQUIRED)

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

if(NOT TARGET cider_arch_x86_64_cache)
  add_subdirectory("${CIDER_PORTS_DIR}/arch/x86_64/cache"
    "${CMAKE_CURRENT_BINARY_DIR}/cache")
endif()
if(NOT TARGET cider_image)
  add_subdirectory("${CIDER_PORTS_DIR}/arch/x86_64/image"
    "${CMAKE_CURRENT_BINARY_DIR}/image")
endif()
if(NOT TARGET cider_dsmos)
  add_subdirectory("${CIDER_PORTS_DIR}/dsmos"
    "${CMAKE_CURRENT_BINARY_DIR}/dsmos")
endif()

add_library(cider_upstream_loader STATIC
  loader_cache.cpp
  loader_image.cpp
)
target_link_libraries(cider_upstream_loader PUBLIC
  cider_image
  cider_dsmos
  cider_arch_x86_64_cache
  cider_ports_api
  Threads::Threads
)
target_include_directories(cider_upstream_loader PUBLIC
  "${CIDER_PORTS_DIR}"
  "${CIDER_KERNEL_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}"
)
target_compile_features(cider_upstream_loader PUBLIC cxx_std_20)
set_target_properties(cider_upstream_loader PROPERTIES CXX_EXTENSIONS ON)
target_compile_options(cider_upstream_loader PRIVATE
  -fno-exceptions -fno-rtti
)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_upstream_loader PRIVATE
    -Wall -Wextra -Wpedantic -Werror
  )
endif()

if(CIDER_UPSTREAM_MOUNTED)
  set_property(GLOBAL APPEND PROPERTY CIDER_KERNEL_ADAPTER_TARGETS
    cider_upstream_loader)
endif()

if(CIDER_LOADER_STANDALONE OR NOT CIDER_UPSTREAM_MOUNTED)
  option(CIDER_K5_LOADER_BUILD_TESTS "Build K5 loader standalone tests" ON)
  if(CIDER_LOADER_STANDALONE AND CIDER_K5_LOADER_BUILD_TESTS)
    enable_testing()
    add_executable(k5_loader_test
      tests/k5_loader_test.cpp
      tests/k5_stubs.cpp
      "${CIDER_KERNEL_DIR}/log.cpp"
      "${CIDER_KERNEL_DIR}/darwin.cpp"
      "${CIDER_KERNEL_DIR}/path.cpp"
    )
    target_include_directories(k5_loader_test PRIVATE
      "${CIDER_PORTS_DIR}"
      "${CIDER_KERNEL_DIR}"
      "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    target_compile_features(k5_loader_test PRIVATE cxx_std_20)
    set_target_properties(k5_loader_test PROPERTIES CXX_EXTENSIONS ON)
    target_compile_options(k5_loader_test PRIVATE
      -fno-exceptions -fno-rtti
    )
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
      target_compile_options(k5_loader_test PRIVATE
        -Wall -Wextra -Wpedantic -Werror
      )
    endif()
    target_link_libraries(k5_loader_test PRIVATE
      cider_upstream_loader
      Threads::Threads
    )
    add_test(NAME k5_loader_test COMMAND k5_loader_test)
    set_tests_properties(k5_loader_test PROPERTIES TIMEOUT 60)
  endif()
endif()
