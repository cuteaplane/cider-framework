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
# Standalone and opt-in ports builds share the same tests and kernel objects.
# The default ports build only adds the display libraries.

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
if(CIDER_BUILD_UNROSETTA2)
  include("${CIDER_PORTS_DIR}/host/linux/vm/host_shared_buffer.cmake")
  target_sources(cider_display_kernel_adapter PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/mobile_display.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/hid/hid_event_service.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/translated_surface.cpp"
  )
  target_link_libraries(cider_display_kernel_adapter PRIVATE cider_host_shared_buffer)
  target_compile_definitions(cider_display_kernel_adapter PRIVATE CIDER_TRANSLATED_DISPLAY=1)
endif()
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

# ---- synthetic display tests ----------------------------------------------
if(CIDER_DISPLAY_STANDALONE OR (CIDER_UPSTREAM_MOUNTED AND CIDER_BUILD_DISPLAY_TESTS))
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

  add_executable(mobile_display_test
    "${CMAKE_CURRENT_SOURCE_DIR}/mobile_display_test.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/mobile_display.cpp"
    "${CIDER_PORTS_DIR}/host/linux/vm/host_shared_buffer.cpp"
  )
  target_include_directories(mobile_display_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CIDER_PORTS_DIR}"
  )
  target_compile_features(mobile_display_test PRIVATE cxx_std_20)
  target_compile_options(mobile_display_test PRIVATE
    -Wall -Wextra -Wpedantic -Werror -fno-exceptions -frtti)
  add_test(NAME mobile_display_test COMMAND mobile_display_test)
  set_tests_properties(mobile_display_test PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)

  add_executable(hid_event_queue_test
    "${CMAKE_CURRENT_SOURCE_DIR}/hid/hid_event_queue_test.cpp"
    "${CIDER_PORTS_DIR}/host/linux/vm/host_shared_buffer.cpp"
    "${CIDER_PORTS_DIR}/host/linux/vm/shared_mapping_provider.cpp"
  )
  target_include_directories(hid_event_queue_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/hid"
    "${CIDER_PORTS_DIR}"
  )
  target_compile_features(hid_event_queue_test PRIVATE cxx_std_20)
  target_compile_options(hid_event_queue_test PRIVATE
    -Wall -Wextra -Wpedantic -Werror -fno-exceptions -frtti)
  add_test(NAME hid_event_queue_test COMMAND hid_event_queue_test)
  set_tests_properties(hid_event_queue_test PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)

  add_executable(translated_fb_shared_test
    "${CMAKE_CURRENT_SOURCE_DIR}/translated_fb_shared_test.cpp"
    "${CIDER_PORTS_DIR}/arch/arm64/contract/guest_memory_provider.cpp"
    "${CIDER_PORTS_DIR}/arch/arm64/contract/adapter.cpp"
    "${CIDER_PORTS_DIR}/arch/arm64/vm/guest_memory.cpp"
    "${CIDER_PORTS_DIR}/host/linux/vm/host_shared_buffer.cpp"
    "${CIDER_PORTS_DIR}/host/linux/vm/shared_mapping_provider.cpp"
  )
  target_link_libraries(translated_fb_shared_test PRIVATE cider_display_devices)
  target_include_directories(translated_fb_shared_test PRIVATE
    "${CIDER_PORTS_DIR}"
    "${CIDER_KERNEL_DIR}"
  )
  target_compile_features(translated_fb_shared_test PRIVATE cxx_std_20)
  target_compile_options(translated_fb_shared_test PRIVATE
    -Wall -Wextra -Wpedantic -Werror -frtti)
  add_test(NAME translated_fb_shared_test COMMAND translated_fb_shared_test)
  set_tests_properties(translated_fb_shared_test PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)

  add_executable(translated_surface_test
    "${CMAKE_CURRENT_SOURCE_DIR}/translated_surface_test.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/translated_surface.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/mobile_display.cpp"
    "${CIDER_PORTS_DIR}/host/linux/vm/host_shared_buffer.cpp"
    "${CIDER_PORTS_DIR}/host/linux/vm/shared_mapping_provider.cpp"
  )
  target_include_directories(translated_surface_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CIDER_PORTS_DIR}"
  )
  target_compile_features(translated_surface_test PRIVATE cxx_std_20)
  target_compile_options(translated_surface_test PRIVATE
    -Wall -Wextra -Wpedantic -Werror -fno-exceptions -frtti)
  add_test(NAME translated_surface_test COMMAND translated_surface_test)
  set_tests_properties(translated_surface_test PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)

  # The mounted build already owns the kernel objects and adapters.
  if(CIDER_DISPLAY_STANDALONE)
    set(CIDER_UPSTREAM_MOUNT_ADAPTERS ON CACHE BOOL "Mount K1-K7 adapters for the surface test" FORCE)
    set(CIDER_BUILD_TESTS OFF CACHE BOOL "Skip ports component tests in the surface build" FORCE)
    add_subdirectory("${CIDER_PORTS_DIR}" "${CMAKE_BINARY_DIR}/ports_build")
  endif()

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
  # RTTI stays enabled here so the optional GuestHostSharedMappingProvider
  # capability lookup is safe for DeviceBufferGuest (which does not implement it).
  target_compile_options(surface_display_test PRIVATE
    -fno-exceptions -Wall -Wextra -Wno-unused-parameter)
  add_test(NAME surface_display_test COMMAND surface_display_test)
  set_tests_properties(surface_display_test PROPERTIES TIMEOUT 120)
  foreach(version 15 26)
    add_test(NAME intel_pointer_${version} COMMAND surface_display_test --pointer-${version})
    set_tests_properties(intel_pointer_${version} PROPERTIES TIMEOUT 15 LABELS disp)
  endforeach()
  set_tests_properties(intel_fb_test mobile_display_test hid_event_queue_test
    translated_fb_shared_test translated_surface_test surface_display_test
    PROPERTIES LABELS disp)

  if(CIDER_BUILD_UNROSETTA2)
    target_compile_definitions(surface_display_test PRIVATE CIDER_TRANSLATED_DISPLAY=1)
    target_link_libraries(surface_display_test PRIVATE cider_unrosetta2_core cider_arm64_vm)
    add_test(NAME translated_refresh_test COMMAND surface_display_test --arm-refresh)
    add_test(NAME translated_refresh_120_test COMMAND surface_display_test --arm-refresh-120)
    set_tests_properties(translated_refresh_test translated_refresh_120_test PROPERTIES TIMEOUT 30)
  endif()
endif()
