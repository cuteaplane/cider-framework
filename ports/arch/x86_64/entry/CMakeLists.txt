# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A · A1 (entry) component manifest.
# Auto-mounted by ports/CMakeLists.txt optional component discovery.

if(NOT DEFINED CIDER_PORTS_DIR)
  get_filename_component(CIDER_PORTS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
endif()

# 1. Host tool compiled from offsets.cpp to emit entry_offsets.inc from the
#    actual C++ offsetof()/sizeof() values of HostEntryFrame/EntryCallState.
add_executable(cider_x86_64_entry_offsets_gen offsets.cpp)
target_include_directories(cider_x86_64_entry_offsets_gen PRIVATE
  "${CIDER_PORTS_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}"
)
target_compile_features(cider_x86_64_entry_offsets_gen PRIVATE cxx_std_20)
target_compile_definitions(cider_x86_64_entry_offsets_gen PRIVATE
  CIDER_ENTRY_OFFSETS_GENERATOR=1
)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_x86_64_entry_offsets_gen PRIVATE -Wall -Wextra -Wpedantic)
endif()

set(CIDER_ENTRY_OFFSETS_INC "${CMAKE_CURRENT_BINARY_DIR}/entry_offsets.inc")
add_custom_command(
  OUTPUT "${CIDER_ENTRY_OFFSETS_INC}"
  COMMAND cider_x86_64_entry_offsets_gen "${CIDER_ENTRY_OFFSETS_INC}"
  DEPENDS cider_x86_64_entry_offsets_gen
  COMMENT "Generating x86_64 entry assembler offsets"
  VERBATIM
)
add_custom_target(cider_x86_64_entry_offsets_header DEPENDS "${CIDER_ENTRY_OFFSETS_INC}")

# 2. Entry component: offset verification/layout helpers + enter.S.
add_library(cider_x86_64_entry STATIC
  offsets.cpp
  enter.S
)
add_dependencies(cider_x86_64_entry cider_x86_64_entry_offsets_header)
set_source_files_properties(enter.S PROPERTIES OBJECT_DEPENDS "${CIDER_ENTRY_OFFSETS_INC}")
target_include_directories(cider_x86_64_entry PUBLIC
  "${CIDER_PORTS_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}"
)
target_include_directories(cider_x86_64_entry PRIVATE
  "${CMAKE_CURRENT_BINARY_DIR}"
)
target_compile_features(cider_x86_64_entry PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_x86_64_entry PRIVATE -Wall -Wextra -Wpedantic)
endif()
