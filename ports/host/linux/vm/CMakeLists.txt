# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A: Linux sparse guest VM component.
# This manifest is self-contained so it works both when mounted by
# ports/CMakeLists.txt and when added from tests/ports/A4 standalone.

find_package(Threads REQUIRED)

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../..")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

add_library(cider_host_linux_vm STATIC
  reserve.cpp
  regions.cpp
  file_map.cpp
  managed.cpp
)
target_link_libraries(cider_host_linux_vm PUBLIC cider_ports_api Threads::Threads)
target_compile_features(cider_host_linux_vm PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_host_linux_vm PRIVATE -Wall -Wextra -Wpedantic)
endif()
