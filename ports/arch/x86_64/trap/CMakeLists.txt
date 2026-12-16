# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A: x86_64 trap codec component.

add_library(cider_arch_x86_64_trap STATIC
  decode.cpp
  encode.cpp
)

target_link_libraries(cider_arch_x86_64_trap PUBLIC cider_ports_api)
target_include_directories(cider_arch_x86_64_trap PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/../../..")
target_compile_features(cider_arch_x86_64_trap PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_arch_x86_64_trap PRIVATE -Wall -Wextra -Wpedantic)
endif()
