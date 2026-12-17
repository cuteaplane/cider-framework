# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B D4: Mach VM/port/message startup library.
# Mounted standalone by tests/ports/D4 or by the integrator's build.

cmake_minimum_required(VERSION 3.22)

if(NOT DEFINED CIDER_PORTS_DIR)
  get_filename_component(CIDER_PORTS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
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

add_library(cider_bridge_darwin_mach_startup STATIC
  mach_ports.cpp
  mach_vm.cpp
  mach_startup.cpp
)
target_include_directories(cider_bridge_darwin_mach_startup PUBLIC "${CIDER_PORTS_DIR}")
target_link_libraries(cider_bridge_darwin_mach_startup PUBLIC
  cider_bridge_darwin
  cider_ports_api
)
target_compile_features(cider_bridge_darwin_mach_startup PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_bridge_darwin_mach_startup PRIVATE
    -Wall -Wextra -Wpedantic)
endif()
