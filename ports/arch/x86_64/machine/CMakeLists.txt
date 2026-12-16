# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B B3 (machine): x86_64 Commpage, clock and sysctl.

add_library(cider_arch_x86_64_machine STATIC
  commpage.cpp
  sysctl.cpp
)

target_link_libraries(cider_arch_x86_64_machine PUBLIC cider_ports_api)
target_include_directories(cider_arch_x86_64_machine PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/../../..")
target_compile_features(cider_arch_x86_64_machine PUBLIC cxx_std_20)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_arch_x86_64_machine PRIVATE -Wall -Wextra -Wpedantic)
endif()
