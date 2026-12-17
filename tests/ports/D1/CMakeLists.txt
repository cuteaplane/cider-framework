# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework D1 (entry-dyld) tests. Dual-mode:
#   - Standalone: cmake -S tests/ports/D1 -B build/dyld-D1
#     (mounts the ports component libraries and builds the cider runner).
#   - Mounted by tests/ports/CMakeLists.txt inside the shared ports build.

cmake_minimum_required(VERSION 3.22)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_d1_tests LANGUAGES CXX ASM)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  get_filename_component(CIDER_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
  set(CIDER_PORTS_DIR "${CIDER_REPO_ROOT}/ports")
  add_compile_definitions("CIDER_GIT_HASH=\"dev\"")
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
  set(CIDER_BUILD_LEGACY_BRIDGE ON)
  foreach(component_dir IN ITEMS
      host/linux/vm
      arch/x86_64/image
      arch/x86_64/cache
      arch/x86_64/machine
      bridge/minimal
      bridge/darwin
      bridge/darwin/bsd_startup
      bridge/darwin/shell
      bridge/darwin/mach_startup
      bridge/darwin/thread_startup
      arch/x86_64/tsd
      host/linux/sud
      arch/x86_64/threads
      arch/x86_64/trap
      arch/x86_64/entry
      runner)
    add_subdirectory("${CIDER_PORTS_DIR}/${component_dir}"
                     "${CMAKE_BINARY_DIR}/${component_dir}")
  endforeach()
  enable_testing()
endif()

find_package(Python3 COMPONENTS Interpreter REQUIRED)

set(D1_FIXTURE_DIR "${CMAKE_CURRENT_BINARY_DIR}/fixtures")
add_custom_command(
  OUTPUT "${D1_FIXTURE_DIR}/.stamp"
  COMMAND ${CMAKE_COMMAND} -E make_directory "${D1_FIXTURE_DIR}"
  COMMAND ${Python3_EXECUTABLE}
          "${CMAKE_CURRENT_SOURCE_DIR}/make_d1_fixtures.py"
          --asm-dir "${CMAKE_CURRENT_SOURCE_DIR}"
          --out-dir "${D1_FIXTURE_DIR}"
  COMMAND ${CMAKE_COMMAND} -E touch "${D1_FIXTURE_DIR}/.stamp"
  DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/make_d1_fixtures.py"
    "${CMAKE_CURRENT_SOURCE_DIR}/dyld_guest.S"
    "${CMAKE_CURRENT_SOURCE_DIR}/main_bad.S"
  COMMENT "Generating D1 synthetic MH_DYLINKER/MH_EXECUTE fixtures"
  VERBATIM
)
add_custom_target(d1_fixtures ALL DEPENDS "${D1_FIXTURE_DIR}/.stamp")

add_executable(d1_unit_test d1_unit_test.cpp)
add_dependencies(d1_unit_test d1_fixtures)
target_compile_definitions(d1_unit_test PRIVATE
  D1_FIXTURE_DIR="${D1_FIXTURE_DIR}"
)
target_link_libraries(d1_unit_test PRIVATE
  cider_ports_api
  cider_image
  cider_bridge_darwin
  cider_host_linux_vm
)
target_compile_features(d1_unit_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(d1_unit_test PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_test(NAME d1_unit_test COMMAND d1_unit_test)

add_test(
  NAME d1_e2e
  COMMAND
    ${Python3_EXECUTABLE}
    "${CMAKE_CURRENT_SOURCE_DIR}/d1_e2e.py"
    --cider $<TARGET_FILE:cider-legacy>
    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/work"
)
set_tests_properties(d1_e2e PROPERTIES TIMEOUT 60)
