# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A A6 (tsd): x86_64 runtime CPU features and %gs TSD.

add_library(cider_arch_x86_64_tsd STATIC
  features.cpp
  gs.cpp
)
target_link_libraries(cider_arch_x86_64_tsd PUBLIC cider_ports_api)
target_compile_features(cider_arch_x86_64_tsd PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_arch_x86_64_tsd PRIVATE -Wall -Wextra -Wpedantic)
endif()
