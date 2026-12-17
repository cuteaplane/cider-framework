# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B B1 (cache): x86_64 dyld_shared_cache parser and
# sparse mapping plan generator. Self-contained so it works both when mounted
# by ports/CMakeLists.txt and when added standalone from tests/ports/B1.

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../..")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

add_library(cider_arch_x86_64_cache STATIC
  dsc_parser.cpp
  dsc_mapper.cpp
)
target_link_libraries(cider_arch_x86_64_cache PUBLIC cider_ports_api)
target_compile_features(cider_arch_x86_64_cache PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_arch_x86_64_cache PRIVATE -Wall -Wextra -Wpedantic)
endif()
