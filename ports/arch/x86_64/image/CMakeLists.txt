# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A A5 (image): x86_64 Mach-O parser, ImagePlan builder
# and Darwin initial guest stack construction.

add_library(cider_image STATIC
  macho.cpp
  plan.cpp
  stack.cpp
  fat.cpp
  dyld_load.cpp
  dyld_bootstrap.cpp
)
target_link_libraries(cider_image PUBLIC cider_ports_api)
target_compile_features(cider_image PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_image PRIVATE -Wall -Wextra -Wpedantic)
endif()
