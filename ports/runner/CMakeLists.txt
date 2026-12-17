# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A `cider` runner front half.
# Mounted by ports/CMakeLists.txt after the verified A4 (vm) and A5 (image)
# components are available. The executable is emitted at build/ports/runner/cider.

add_library(cider_runner_core STATIC runner.cpp)
target_link_libraries(cider_runner_core PUBLIC
  cider_ports_api
  cider_host_linux_vm
  cider_image
  cider_arch_x86_64_cache
  cider_arch_x86_64_machine
  cider_bridge_minimal
  cider_bridge_darwin
  cider_bsd_startup_darwin
  cider_shell_darwin
  cider_bridge_darwin_mach_startup
  cider_bridge_darwin_thread_startup
  cider_arch_x86_64_tsd
  cider_sud
  cider_arch_x86_64_threads
  cider_arch_x86_64_trap
  cider_x86_64_entry
)
target_compile_features(cider_runner_core PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_runner_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(cider main.cpp)
target_link_libraries(cider PRIVATE cider_runner_core)
target_compile_features(cider PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider PRIVATE -Wall -Wextra -Wpedantic)
endif()
