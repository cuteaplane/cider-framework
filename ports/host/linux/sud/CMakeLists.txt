# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A: Linux SUD backend (host/linux/sud).

add_library(cider_sud STATIC
  dispatch.cpp
  restorer.S
)

target_include_directories(cider_sud PUBLIC "${CIDER_PORTS_DIR}")
target_compile_features(cider_sud PUBLIC cxx_std_20)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  # The SIGSYS handler runs with selector == BLOCK on return; avoid a
  # stack-protector failure path into libc from that context.
  target_compile_options(cider_sud PRIVATE -Wall -Wextra -Wpedantic
                                            -fno-stack-protector)
endif()

if(UNIX AND NOT APPLE AND CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64")
  target_compile_definitions(cider_sud PRIVATE _GNU_SOURCE)
endif()
