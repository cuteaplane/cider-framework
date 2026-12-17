# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B Darwin x86_64 BSD/Mach/Machdep bridge.
# Can be configured standalone via tests/ports/B5 or mounted by the integrator.

cmake_minimum_required(VERSION 3.22)

if(NOT DEFINED CIDER_PORTS_DIR)
  get_filename_component(CIDER_PORTS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
endif()

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

add_library(cider_bridge_darwin STATIC
  darwin_abi.cpp
  rootfs.cpp
  host_services.cpp
  darwin_bridge.cpp
)
target_include_directories(cider_bridge_darwin PUBLIC "${CIDER_PORTS_DIR}")
target_link_libraries(cider_bridge_darwin PUBLIC cider_ports_api)
target_compile_features(cider_bridge_darwin PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_bridge_darwin PRIVATE -Wall -Wextra -Wpedantic)
endif()
