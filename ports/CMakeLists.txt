# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A ports build entry point.
# Downstream baseline command:
#   cmake -S ports -B build/ports
#   cmake --build build/ports
#   ctest --test-dir build/ports --output-on-failure

cmake_minimum_required(VERSION 3.22)
project(cider_ports LANGUAGES CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CIDER_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
set(CIDER_PORTS_DIR "${CMAKE_CURRENT_SOURCE_DIR}")

# Dynamic downstream git short hash -> compile macro CIDER_GIT_HASH.
# Reads `git rev-parse --short HEAD` from the downstream repository and falls
# back to `dev` when git or a commit is unavailable.
set(CIDER_GIT_HASH "dev")
find_package(Git QUIET)
if(Git_FOUND)
  execute_process(
    COMMAND "${GIT_EXECUTABLE}" -C "${CIDER_REPO_ROOT}" rev-parse --short HEAD
    OUTPUT_VARIABLE _cider_git_hash_out
    ERROR_VARIABLE _cider_git_hash_err
    OUTPUT_STRIP_TRAILING_WHITESPACE
    RESULT_VARIABLE _cider_git_hash_result
  )
  if(_cider_git_hash_result EQUAL 0)
    string(STRIP "${_cider_git_hash_out}" _cider_git_hash)
    if(_cider_git_hash MATCHES "^[0-9a-fA-F]+$")
      set(CIDER_GIT_HASH "${_cider_git_hash}")
    endif()
  endif()
endif()
message(STATUS "Cider: CIDER_GIT_HASH=${CIDER_GIT_HASH}")

# Versioned Phase 1A public contracts: #include "api/exec.h" etc.
add_library(cider_ports_api INTERFACE)
target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
target_compile_features(cider_ports_api INTERFACE cxx_std_20)

# Optional mount point for concurrent A1-A7 (and later phase) components.
# A component that has not landed yet has no CMakeLists.txt and is skipped
# without error; workers own their local build manifests and do not edit this
# file.
function(cider_add_optional_subdirectory relative_dir)
  set(base_dir "${CMAKE_CURRENT_FUNCTION_LIST_DIR}")
  if(EXISTS "${base_dir}/${relative_dir}/CMakeLists.txt")
    add_subdirectory("${base_dir}/${relative_dir}" "${CMAKE_BINARY_DIR}/${relative_dir}")
    message(STATUS "Cider: mounted optional component ${relative_dir}")
  endif()
endfunction()

# Phase 1B legacy self-bridge (minimal + darwin B5/D3/D4) and the legacy
# `cider-legacy` runner are kept only as an explicit comparison target. The
# default build uses the upstream-kernel `cider` runner and never links or
# compiles the legacy bridge libraries.
option(CIDER_BUILD_LEGACY_BRIDGE
  "Build legacy Phase 1B self-bridge libraries and cider-legacy runner (comparison only)"
  OFF)

# Build the ports contract/component tests (including mounted component tests
# such as session and panel). Declared before the component mounts so each
# component sees the value when it decides whether to register its CTest case.
option(CIDER_BUILD_TESTS "Build Cider ports contract and component tests" ON)
option(CIDER_BUILD_DISPLAY_TESTS "Include synthetic display tests in the ports build" OFF)

# Core Phase 1A/1B components shared by the upstream-kernel adapters (K1-K7).
# Order respects link dependencies: VM/image/cache/machine/TSD/SUD/threads/
# trap/entry, then the runner CLI front-end.
set(CIDER_VERIFIED_COMPONENT_DIRS
  host/linux/vm
  arch/x86_64/image
  dsmos
  arch/x86_64/cache
  arch/x86_64/machine
  arch/x86_64/tsd
  host/linux/sud
  arch/x86_64/threads
  arch/x86_64/trap
  arch/x86_64/entry
  runner
  session              # Phase 2 task A: session manager + cider_session_test
  host/linux/panel     # Phase 2 task E: panel protocol, verifier and Wayland client
  host/linux/audio     # Phase 2 task F: IDAU audio, SPSC ring, PipeWire/ALSA/null
)

# Enable CTest before mounting components so each component's add_test() is
# registered. Component CMakeLists only call add_test(); when mounted they do
# not call enable_testing() themselves, so it must already be on here.
enable_testing()

foreach(component_dir IN LISTS CIDER_VERIFIED_COMPONENT_DIRS)
  cider_add_optional_subdirectory("${component_dir}")
endforeach()

if(CIDER_BUILD_LEGACY_BRIDGE)
  set(CIDER_LEGACY_COMPONENT_DIRS
    bridge/minimal
    bridge/darwin
    bridge/darwin/bsd_startup
    bridge/darwin/shell
    bridge/darwin/mach_startup
    bridge/darwin/thread_startup
  )
  foreach(component_dir IN LISTS CIDER_LEGACY_COMPONENT_DIRS)
    cider_add_optional_subdirectory("${component_dir}")
  endforeach()
endif()

# Upstream kernel integration (K0): compiles the selected upstream
# kernel/*.cpp sources in place and, with K1-K7 adapters mounted by default,
# builds the default `cider` runner directly from them. The upstream target
# never links the legacy B5/D3/D4/minimal bridge.
cider_add_optional_subdirectory("upstream")
if(CIDER_BUILD_DISPLAY_TESTS AND (NOT CIDER_BUILD_TESTS OR NOT TARGET surface_display_test))
  message(FATAL_ERROR "Display tests require CIDER_BUILD_TESTS and CIDER_UPSTREAM_MOUNT_ADAPTERS")
endif()

option(CIDER_BUILD_UNROSETTA2 "Enable experimental ARM64e execution in cider (+ compatibility runner)" OFF)
if(CIDER_BUILD_UNROSETTA2)
  if(NOT CIDER_UPSTREAM_MOUNT_ADAPTERS)
    message(FATAL_ERROR "UnRosetta2 requires CIDER_UPSTREAM_MOUNT_ADAPTERS=ON")
  endif()
  add_subdirectory(unrosetta2 "${CMAKE_BINARY_DIR}/unrosetta2")
endif()

if(CIDER_BUILD_TESTS)
  include("${CIDER_PORTS_DIR}/upstream/tests/bsd_file_abi.cmake")
  if(TARGET cider AND CIDER_UPSTREAM_MOUNT_ADAPTERS)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_test(NAME cider_guest_arch_entry
      COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_PORTS_DIR}/runner/arm64e_entry_test.py"
              --runner $<TARGET_FILE:cider> --arm $<IF:$<BOOL:${CIDER_BUILD_UNROSETTA2}>,ON,OFF>
              --session-tool $<TARGET_FILE:cider_session_test>)
    set_tests_properties(cider_guest_arch_entry PROPERTIES TIMEOUT 120)
  endif()
  if(EXISTS "${CIDER_REPO_ROOT}/tests/ports/CMakeLists.txt")
    add_subdirectory("${CIDER_REPO_ROOT}/tests/ports" "${CMAKE_BINARY_DIR}/tests/ports")
  else()
    message(FATAL_ERROR "Cider tests/ports/CMakeLists.txt is missing")
  endif()
endif()

# Standalone G3 and display fixtures also mount ports; keep them test-only.
if(CIDER_UPSTREAM_MOUNT_ADAPTERS AND NOT CMAKE_SKIP_INSTALL_RULES AND
   (CMAKE_SOURCE_DIR STREQUAL CIDER_REPO_ROOT OR CMAKE_SOURCE_DIR STREQUAL CIDER_PORTS_DIR))
  include(cmake/runtime.cmake)
endif()
