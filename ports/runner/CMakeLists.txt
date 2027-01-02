# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework shared CLI front-end and optional legacy runner.
# Mounted by ports/CMakeLists.txt. The default `cider` executable is built by
# ports/upstream from the manifest-listed kernel sources plus K1-K7 adapters; this
# directory always provides the pure-host `cider_runner_cli` library and only
# builds the old self-bridge runner when CIDER_BUILD_LEGACY_BRIDGE=ON.

# Only the CLI and legacy runner include banner.h. Keep revision changes
# out of the kernel, architecture libraries and third-party compile commands.
if(DEFINED CIDER_GIT_HASH)
  add_compile_definitions("CIDER_GIT_HASH=\"${CIDER_GIT_HASH}\"")
endif()

# Shared pure-host CLI front-end (banner, argument parsing, --root validation).
# Contains no bridge or kernel dependencies so both the legacy `cider-legacy`
# runner and the upstream-kernel `cider` entry can link it.
add_library(cider_runner_cli STATIC cli.cpp)
target_link_libraries(cider_runner_cli PUBLIC cider_ports_api)
target_compile_features(cider_runner_cli PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_runner_cli PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(CIDER_BUILD_LEGACY_BRIDGE)
  add_library(cider_runner_core STATIC runner.cpp)
  target_link_libraries(cider_runner_core PUBLIC
    cider_ports_api
    cider_runner_cli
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

  # Explicit comparison target: old self-bridge runner. Named cider-legacy so
  # the default `cider` target stays exclusively upstream-kernel based.
  add_executable(cider-legacy main.cpp)
  target_link_libraries(cider-legacy PRIVATE cider_runner_core)
  target_compile_features(cider-legacy PRIVATE cxx_std_20)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cider-legacy PRIVATE -Wall -Wextra -Wpedantic)
  endif()
endif()
