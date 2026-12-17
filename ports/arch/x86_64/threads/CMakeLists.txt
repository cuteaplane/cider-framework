# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B B4 (threads):
# Darwin x86_64 thread/signal state translation + thread/fork lifecycle.

find_package(Threads REQUIRED)

add_library(cider_arch_x86_64_threads STATIC
  signal_frame.cpp
  thread_lifecycle.cpp
)

target_include_directories(cider_arch_x86_64_threads PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}"
)
target_link_libraries(cider_arch_x86_64_threads PUBLIC
  cider_ports_api
  cider_sud
  cider_arch_x86_64_tsd
  Threads::Threads
)
target_compile_features(cider_arch_x86_64_threads PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_arch_x86_64_threads PRIVATE
    -Wall -Wextra -Wpedantic
  )
endif()
