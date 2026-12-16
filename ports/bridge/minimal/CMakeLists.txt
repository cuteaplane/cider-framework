# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A minimal Darwin x86_64 BSD adapter.

add_library(cider_bridge_minimal STATIC minimal_bridge.cpp)
target_link_libraries(cider_bridge_minimal PUBLIC
  cider_ports_api
  cider_host_linux_vm
)
target_include_directories(cider_bridge_minimal PUBLIC "${CIDER_PORTS_DIR}")
target_compile_features(cider_bridge_minimal PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_bridge_minimal PRIVATE -Wall -Wextra -Wpedantic)
endif()
