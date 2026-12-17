# SPDX-License-Identifier: GPL-3.0-or-later
#
# K7 (devices) build fragment: headless / CPU path for upstream
# kernel/{hostlink,gpu,iosurface}.cpp.
#
# Can be included directly by ports/upstream/CMakeLists.txt (K0) or configured
# standalone with:
#   cmake -S ports/upstream/devices -B build/k7
#   cmake --build build/k7
#   ctest --test-dir build/k7 --output-on-failure

cmake_minimum_required(VERSION 3.22)

if(NOT DEFINED CIDER_REPO_ROOT)
  get_filename_component(CIDER_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
endif()
if(NOT DEFINED CIDER_PORTS_DIR)
  set(CIDER_PORTS_DIR "${CIDER_REPO_ROOT}/ports")
endif()

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_k7_devices LANGUAGES CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS ON)
  enable_testing()
endif()

set(CIDER_K7_KERNEL_DIR "${CIDER_REPO_ROOT}/kernel")

# Phase 2 task D: portable Intel IOFramebuffer / AppleGPUWrangler prototype.
# Mounted builds only define cider_display_devices (pure ABI, no kernel) and
# append it to CIDER_KERNEL_ADAPTER_TARGETS; the full surface_display_test is
# standalone-only. Must be added before the CIDER_UPSTREAM_MOUNTED early return.
# Skip when display is itself the top-level standalone source, otherwise its own
# internal `add_subdirectory(ports)` would re-enter here and duplicate targets.
if(NOT CMAKE_SOURCE_DIR STREQUAL "${CMAKE_CURRENT_SOURCE_DIR}/display")
  add_subdirectory(display)
endif()

# When mounted by ports/upstream/CMakeLists.txt (K0), the three kernel sources
# are already compiled by cider_upstream_kernel_objs. Expose only the adapter
# interface target; keep standalone objects/tests out of the main build.
if(CIDER_UPSTREAM_MOUNTED)
  add_library(cider_upstream_devices INTERFACE)
  target_include_directories(cider_upstream_devices INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}")
  target_compile_features(cider_upstream_devices INTERFACE cxx_std_20)
  return()
endif()

option(CIDER_K7_DEVICES_BUILD_TESTS "Build K7 device compile and CPU unit tests" ON)

# Minimal headless/CPU object set for the three K7 upstream sources.
add_library(cider_k7_devices_objects OBJECT
  "${CIDER_K7_KERNEL_DIR}/hostlink.cpp"
  "${CIDER_K7_KERNEL_DIR}/gpu.cpp"
  "${CIDER_K7_KERNEL_DIR}/iosurface.cpp"
)
target_include_directories(cider_k7_devices_objects PRIVATE "${CIDER_K7_KERNEL_DIR}")
target_compile_features(cider_k7_devices_objects PRIVATE cxx_std_20)
set_target_properties(cider_k7_devices_objects PROPERTIES
  CXX_EXTENSIONS ON
  POSITION_INDEPENDENT_CODE OFF
)
target_compile_options(cider_k7_devices_objects PRIVATE
  -fno-exceptions
  -fno-rtti
  -Wall
  -Wextra
  -Wno-unused-parameter
  -Werror
)

if(CIDER_K7_DEVICES_BUILD_TESTS)
  find_package(Threads REQUIRED)

  add_test(NAME k7_devices_symbols
    COMMAND "${CMAKE_CURRENT_SOURCE_DIR}/check_symbols.sh"
            "${CMAKE_CXX_COMPILER}" "${CIDER_REPO_ROOT}"
  )

  # Real hostlink scan() path over a private Unix socket with an RGBA16F
  # picture, exercising the portable half-precision conversion.
  add_executable(k7_devices_half_hostlink_test
    tests/hostlink_half_test.cpp
    tests/devices_stubs.cpp
    "${CIDER_K7_KERNEL_DIR}/hostlink.cpp"
  )
  target_include_directories(k7_devices_half_hostlink_test PRIVATE "${CIDER_K7_KERNEL_DIR}")
  target_compile_features(k7_devices_half_hostlink_test PRIVATE cxx_std_20)
  set_target_properties(k7_devices_half_hostlink_test PROPERTIES CXX_EXTENSIONS ON)
  target_compile_options(k7_devices_half_hostlink_test PRIVATE
    -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter -Werror
  )
  target_link_libraries(k7_devices_half_hostlink_test PRIVATE Threads::Threads)
  add_test(NAME k7_devices_half_hostlink
    COMMAND k7_devices_half_hostlink_test
  )

  # Pure CPU/headless paths of iosurface.cpp and gpu.cpp.
  add_executable(k7_devices_cpu_test
    tests/devices_cpu_test.cpp
    tests/cpu_stubs.cpp
    "${CIDER_K7_KERNEL_DIR}/iosurface.cpp"
    "${CIDER_K7_KERNEL_DIR}/gpu.cpp"
  )
  target_include_directories(k7_devices_cpu_test PRIVATE "${CIDER_K7_KERNEL_DIR}")
  target_compile_features(k7_devices_cpu_test PRIVATE cxx_std_20)
  set_target_properties(k7_devices_cpu_test PROPERTIES CXX_EXTENSIONS ON)
  target_compile_options(k7_devices_cpu_test PRIVATE
    -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter -Werror
    -fPIC -ffunction-sections -fdata-sections
  )
  target_link_options(k7_devices_cpu_test PRIVATE -Wl,--gc-sections)
  add_test(NAME k7_devices_cpu
    COMMAND k7_devices_cpu_test
  )
endif()
