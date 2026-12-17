# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B D3 (bsd-startup): Darwin startup BSD syscall layer.

cmake_minimum_required(VERSION 3.22)

if(NOT DEFINED CIDER_PORTS_DIR)
  get_filename_component(CIDER_PORTS_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
endif()

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

if(NOT TARGET cider_bridge_darwin)
  add_subdirectory("${CIDER_PORTS_DIR}/bridge/darwin"
    "${CMAKE_CURRENT_BINARY_DIR}/bridge_darwin")
endif()

if(NOT TARGET cider_arch_x86_64_machine)
  add_subdirectory("${CIDER_PORTS_DIR}/arch/x86_64/machine"
    "${CMAKE_CURRENT_BINARY_DIR}/machine")
endif()

add_library(cider_bsd_startup_darwin STATIC
  bsd_startup.cpp
  startup_services.cpp
)
target_include_directories(cider_bsd_startup_darwin PUBLIC
  "${CIDER_PORTS_DIR}")
target_link_libraries(cider_bsd_startup_darwin PUBLIC
  cider_ports_api
  cider_bridge_darwin
  cider_arch_x86_64_machine
)
target_compile_features(cider_bsd_startup_darwin PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_bsd_startup_darwin PRIVATE
    -Wall -Wextra -Wpedantic)
endif()
