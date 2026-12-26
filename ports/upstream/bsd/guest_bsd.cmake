# SPDX-License-Identifier: GPL-3.0-or-later
#
# Shared isolated guest BSD service. Only the ARM opt-in runner and explicit
# tests use it; the native production kernel continues to use its own service
# lifecycle. The VFS and API implementations each compile once.
if(NOT TARGET cider_guest_bsd)
  include("${CMAKE_CURRENT_LIST_DIR}/guest_vfs.cmake")
  add_library(cider_guest_bsd STATIC "${CMAKE_CURRENT_LIST_DIR}/guest_service.cpp")
  target_include_directories(cider_guest_bsd PRIVATE "${CIDER_REPO_ROOT}/kernel")
  target_link_libraries(cider_guest_bsd PUBLIC cider_guest_vfs cider_ports_api)
  target_compile_features(cider_guest_bsd PUBLIC cxx_std_20)
  target_compile_options(cider_guest_bsd PRIVATE -Wall -Wextra -Wpedantic)
endif()
