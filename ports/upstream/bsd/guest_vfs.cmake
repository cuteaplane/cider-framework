# SPDX-License-Identifier: GPL-3.0-or-later
#
# Single canonical guest-scoped VFS implementation: shared by translated
# execution and synthetic tests. Native production builds do not link this
# optional library. With ARM and tests both OFF it is not configured at all.
if(NOT TARGET cider_guest_vfs)
  add_library(cider_guest_vfs STATIC
    "${CMAKE_CURRENT_LIST_DIR}/guest_vfs.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/darwin_codesign.cpp")
  target_include_directories(cider_guest_vfs PRIVATE "${CIDER_REPO_ROOT}/kernel")
  target_link_libraries(cider_guest_vfs PUBLIC cider_ports_api)
  target_compile_features(cider_guest_vfs PUBLIC cxx_std_20)
  target_compile_options(cider_guest_vfs PRIVATE -Wall -Wextra -Wpedantic)
endif()
