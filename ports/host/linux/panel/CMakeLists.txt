# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 2 task E: Linux panel protocol, headless verifier and
# Wayland wl_shm window client.
#
# Standalone build (outside the repository build tree):
#   cmake -S ports/host/linux/panel -B /tmp/cider-p2e-build \
#         -DCMAKE_CXX_COMPILER=g++-15
#   cmake --build /tmp/cider-p2e-build
#   ctest --test-dir /tmp/cider-p2e-build --output-on-failure
#
# Mounted build: add `host/linux/panel` to CIDER_VERIFIED_COMPONENT_DIRS in
# ports/CMakeLists.txt.  This file reuses CIDER_PORTS_DIR from that parent.

cmake_minimum_required(VERSION 3.22)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_panel LANGUAGES CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  enable_testing()
  set(CIDER_PORTS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." CACHE PATH "Cider ports root")
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(XKBCOMMON REQUIRED IMPORTED_TARGET xkbcommon)

add_library(cider_panel_protocol STATIC
  hostlink_protocol.cpp
)
target_include_directories(cider_panel_protocol PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(cider_panel_protocol PUBLIC cxx_std_20)
target_link_libraries(cider_panel_protocol PUBLIC PkgConfig::XKBCOMMON)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_panel_protocol PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Headless verifier: runs without a Wayland compositor or a guest.
add_executable(panel panel_test.cpp)
target_link_libraries(panel PRIVATE cider_panel_protocol)
target_compile_features(panel PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(panel PRIVATE -Wall -Wextra -Wpedantic)
endif()
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR OR CIDER_BUILD_TESTS)
  add_test(NAME panel COMMAND panel)

  # Cross-process Unix-socket end-to-end panel test (forks a producer).
  add_executable(panel_e2e_test panel_e2e_test.cpp)
  target_link_libraries(panel_e2e_test PRIVATE cider_panel_protocol)
  target_compile_features(panel_e2e_test PRIVATE cxx_std_20)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(panel_e2e_test PRIVATE -Wall -Wextra -Wpedantic)
  endif()
  add_test(NAME panel_e2e_test COMMAND panel_e2e_test)
  set_tests_properties(panel_e2e_test PROPERTIES TIMEOUT 180)
  set_tests_properties(panel panel_e2e_test PROPERTIES LABELS disp)
endif()

option(CIDER_PANEL_BUILD_WAYLAND "Build the cider-panel-wayland window client" ON)
if(CIDER_PANEL_BUILD_WAYLAND)
  pkg_check_modules(WAYLAND_CLIENT REQUIRED IMPORTED_TARGET wayland-client)
  pkg_check_modules(WAYLAND_PROTOCOLS REQUIRED wayland-protocols)
  pkg_get_variable(WAYLAND_PROTOCOLS_DIR wayland-protocols pkgdatadir)
  find_program(WAYLAND_SCANNER NAMES wayland-scanner REQUIRED)

  set(CIDER_XDG_SHELL_XML
      "${WAYLAND_PROTOCOLS_DIR}/stable/xdg-shell/xdg-shell.xml")
  if(NOT EXISTS "${CIDER_XDG_SHELL_XML}")
    message(FATAL_ERROR "xdg-shell.xml not found at ${CIDER_XDG_SHELL_XML}")
  endif()

  set(CIDER_XDG_SHELL_HEADER "${CMAKE_CURRENT_BINARY_DIR}/xdg-shell-client-protocol.h")
  # Generate a .cpp file on purpose: the parent ports project enables CXX but
  # not C.  transform_wayland_protocol.cmake turns wayland-scanner's C
  # interface definitions into external-linkage C++ definitions.
  set(CIDER_XDG_SHELL_RAW "${CMAKE_CURRENT_BINARY_DIR}/xdg-shell-protocol-raw.cpp")
  set(CIDER_XDG_SHELL_SOURCE "${CMAKE_CURRENT_BINARY_DIR}/xdg-shell-protocol.cpp")
  add_custom_command(
    OUTPUT "${CIDER_XDG_SHELL_HEADER}" "${CIDER_XDG_SHELL_SOURCE}"
    COMMAND "${WAYLAND_SCANNER}" client-header "${CIDER_XDG_SHELL_XML}" "${CIDER_XDG_SHELL_HEADER}"
    COMMAND "${WAYLAND_SCANNER}" private-code "${CIDER_XDG_SHELL_XML}" "${CIDER_XDG_SHELL_RAW}"
    COMMAND "${CMAKE_COMMAND}"
            "-DINPUT=${CIDER_XDG_SHELL_RAW}" "-DOUTPUT=${CIDER_XDG_SHELL_SOURCE}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/transform_wayland_protocol.cmake"
    DEPENDS "${CIDER_XDG_SHELL_XML}" "${CMAKE_CURRENT_SOURCE_DIR}/transform_wayland_protocol.cmake"
    COMMENT "wayland-scanner: generating xdg-shell client protocol"
    VERBATIM
  )

  add_executable(cider-panel-wayland
    wayland_panel.cpp
    "${CIDER_XDG_SHELL_SOURCE}"
  )
  target_include_directories(cider-panel-wayland PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_BINARY_DIR}"
  )
  target_compile_features(cider-panel-wayland PRIVATE cxx_std_20)
  target_link_libraries(cider-panel-wayland PRIVATE
    cider_panel_protocol
    PkgConfig::WAYLAND_CLIENT
    PkgConfig::XKBCOMMON
  )
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cider-panel-wayland PRIVATE -Wall -Wextra -Wpedantic)
  endif()
  # Generated Wayland protocol code is C in a .cpp file; silence only its
  # inherent C-ism warnings, not ours.
  set_source_files_properties("${CIDER_XDG_SHELL_SOURCE}" PROPERTIES
    COMPILE_OPTIONS "-Wno-unused-const-variable"
  )
endif()
