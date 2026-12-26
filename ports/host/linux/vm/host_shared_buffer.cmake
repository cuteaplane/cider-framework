# SPDX-License-Identifier: GPL-3.0-or-later
# Kernel memory entries and translated VM mappings share this backing.
# The provider lookup must also link when no translated engine is built.
if(NOT TARGET cider_host_shared_buffer)
  add_library(cider_host_shared_buffer STATIC
    "${CMAKE_CURRENT_LIST_DIR}/host_shared_buffer.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/shared_mapping_provider.cpp")
  set_source_files_properties("${CMAKE_CURRENT_LIST_DIR}/shared_mapping_provider.cpp"
    PROPERTIES COMPILE_OPTIONS "-frtti")
  target_link_libraries(cider_host_shared_buffer PUBLIC cider_ports_api)
  target_compile_features(cider_host_shared_buffer PUBLIC cxx_std_20)
  target_compile_options(cider_host_shared_buffer PRIVATE -Wall -Wextra -Wpedantic -fno-exceptions -fno-rtti)
endif()
