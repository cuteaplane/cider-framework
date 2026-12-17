# SPDX-License-Identifier: GPL-3.0-or-later
#
# Phase 2 task D display module build fragment.
#
# Standalone (repo outside build dir, GCC 15 / Clang 21):
#   cmake -S ports/upstream/devices/display -B /tmp/cider-p2d-build -G Ninja \
#         -DCMAKE_CXX_COMPILER=clang++-21 -DCMAKE_C_COMPILER=clang-21
#   cmake --build /tmp/cider-p2d-build
#   ctest --test-dir /tmp/cider-p2d-build --output-on-failure
#
# Mounted by ports/upstream/CMakeLists.txt (K0) with CIDER_UPSTREAM_MOUNTED set,
# or from ports/upstream/devices/CMakeLists.txt: only the portable Intel
# IOFramebuffer / AppleGPUWrangler prototype (cider_display_devices) is defined
# and registered as an adapter; no kernel sources are recompiled and no test
# executable joins the main build.
#
# The full `surface_display_test` links the *real* upstream kernel objects the
# production `cider` runner links (the same set K8's G3 test uses), so it is only
# built in the standalone configuration.

cmake_minimum_required(VERSION 3.22)

set(CIDER_DISPLAY_STANDALONE OFF)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_display_devices LANGUAGES CXX)
  set(CIDER_DISPLAY_STANDALONE ON)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS ON)
endif()

get_filename_component(CIDER_DISPLAY_DIR "${CMAKE_CURRENT_SOURCE_DIR}" ABSOLUTE)
if(NOT DEFINED CIDER_PORTS_DIR)
  get_filename_component(CIDER_PORTS_DIR "${CIDER_DISPLAY_DIR}/../../.." ABSOLUTE)
endif()
if(NOT DEFINED CIDER_REPO_ROOT)
  get_filename_component(CIDER_REPO_ROOT "${CIDER_PORTS_DIR}/.." ABSOLUTE)
endif()
set(CIDER_KERNEL_DIR "${CIDER_REPO_ROOT}/kernel")

# ---- portable prototype (no kernel, no display: pure ABI code) --------------
add_library(cider_display_devices STATIC
  "${CMAKE_CURRENT_SOURCE_DIR}/intel_display.cpp"
)
target_include_directories(cider_display_devices PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(cider_display_devices PUBLIC cxx_std_20)
set_target_properties(cider_display_devices PROPERTIES CXX_EXTENSIONS ON POSITION_INDEPENDENT_CODE ON)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_display_devices PRIVATE -Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti)
endif()

if(CIDER_UPSTREAM_MOUNTED)
  set_property(GLOBAL APPEND PROPERTY CIDER_KERNEL_ADAPTER_TARGETS cider_display_devices)
endif()

# ---- kernel glue: narrow MIG pre-dispatch adapter (needs kernel headers) ----
# The portable `cider_display_devices` above has no kernel dependency; this second
# target is the only part that includes kernel/{iokit,ipc,vm,mig}.h and is what
# kernel/mig.cpp's 2800..2899 block calls.  It is registered with the kernel
# adapter aggregation so both the production `cider` and the standalone surface
# test link the pre-dispatch entry points.
add_library(cider_display_kernel_adapter STATIC
  "${CMAKE_CURRENT_SOURCE_DIR}/display_kernel_adapter.cpp"
)
target_link_libraries(cider_display_kernel_adapter PUBLIC cider_display_devices)
target_include_directories(cider_display_kernel_adapter PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CIDER_PORTS_DIR}"
  "${CIDER_KERNEL_DIR}"
)
target_compile_features(cider_display_kernel_adapter PUBLIC cxx_std_20)
set_target_properties(cider_display_kernel_adapter PROPERTIES
  CXX_EXTENSIONS ON
  POSITION_INDEPENDENT_CODE ON
)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_display_kernel_adapter PRIVATE
    -Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti)
endif()
set_property(GLOBAL APPEND PROPERTY CIDER_KERNEL_ADAPTER_TARGETS cider_display_kernel_adapter)

# ---- standalone: byte-table test + full surface test -----------------------
if(CIDER_DISPLAY_STANDALONE)
  enable_testing()
  find_package(Threads REQUIRED)

  add_executable(intel_fb_test "${CMAKE_CURRENT_SOURCE_DIR}/intel_fb_test.cpp")
  target_link_libraries(intel_fb_test PRIVATE cider_display_devices)
  target_compile_features(intel_fb_test PRIVATE cxx_std_20)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(intel_fb_test PRIVATE -Wall -Wextra -Wpedantic -Werror)
  endif()
  add_test(NAME intel_fb_test COMMAND intel_fb_test)
  set_tests_properties(intel_fb_test PROPERTIES TIMEOUT 60)

  # The real upstream kernel objects + K1-K7 adapters, exactly as `cider` links
  # them.  Configure the ports build with adapters mounted and tests off, then
  # link the surface test against cider_upstream_kernel_objs.
  set(CIDER_UPSTREAM_MOUNT_ADAPTERS ON CACHE BOOL "Mount K1-K7 adapters for the surface test" FORCE)
  set(CIDER_BUILD_TESTS OFF CACHE BOOL "Skip ports component tests in the surface build" FORCE)
  add_subdirectory("${CIDER_PORTS_DIR}" "${CMAKE_BINARY_DIR}/ports_build")

  add_executable(surface_display_test "${CMAKE_CURRENT_SOURCE_DIR}/surface_display_test.cpp")
  target_sources(surface_display_test PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
  target_link_libraries(surface_display_test PRIVATE
    cider_kernel_adapters
    cider_runner_cli
    Threads::Threads
  )
  target_include_directories(surface_display_test PRIVATE
    "${CIDER_KERNEL_DIR}"
    "${CIDER_PORTS_DIR}"
    "${CIDER_PORTS_DIR}/upstream"
  )
  target_compile_features(surface_display_test PRIVATE cxx_std_20)
  set_target_properties(surface_display_test PROPERTIES CXX_EXTENSIONS ON)
  target_compile_options(surface_display_test PRIVATE
    -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter)
  add_test(NAME surface_display_test COMMAND surface_display_test)
  set_tests_properties(surface_display_test PROPERTIES TIMEOUT 120)
endif()
