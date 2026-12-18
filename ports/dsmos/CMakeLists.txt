# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework: open-source DSMOS (DontStealMacOSX) page transform.
#
# Mounted by ports/CMakeLists.txt (add "dsmos" to CIDER_VERIFIED_COMPONENT_DIRS)
# or configured standalone:
#   cmake -S ports/dsmos -B /tmp/cider-dsmos-build
#   cmake --build /tmp/cider-dsmos-build
#   ctest --test-dir /tmp/cider-dsmos-build --output-on-failure

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  cmake_minimum_required(VERSION 3.22)
  project(cider_dsmos_component LANGUAGES CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  set(CIDER_PORTS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/..")
  set(CIDER_BUILD_TESTS ON)
  if(NOT TARGET cider_ports_api)
    add_library(cider_ports_api INTERFACE)
    target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
    target_compile_features(cider_ports_api INTERFACE cxx_std_20)
  endif()
endif()

find_package(OpenSSL REQUIRED)

add_library(cider_dsmos STATIC dsmos.cpp)
target_link_libraries(cider_dsmos PUBLIC cider_ports_api OpenSSL::Crypto)
target_include_directories(cider_dsmos PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/..")
target_compile_features(cider_dsmos PUBLIC cxx_std_20)
target_compile_options(cider_dsmos PRIVATE -fno-exceptions -fno-rtti)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_dsmos PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

add_executable(cider_dsmos_tool dsmos_tool.cpp)
set_target_properties(cider_dsmos_tool PROPERTIES OUTPUT_NAME cider-dsmos)
target_link_libraries(cider_dsmos_tool PRIVATE cider_dsmos)
target_compile_features(cider_dsmos_tool PRIVATE cxx_std_20)
target_compile_options(cider_dsmos_tool PRIVATE -fno-exceptions -fno-rtti)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_dsmos_tool PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

if(CIDER_BUILD_TESTS)
  enable_testing()
  add_executable(dsmos_test tests/dsmos_test.cpp)
  target_link_libraries(dsmos_test PRIVATE cider_dsmos)
  target_compile_features(dsmos_test PRIVATE cxx_std_20)
  target_compile_options(dsmos_test PRIVATE -fno-exceptions -fno-rtti)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(dsmos_test PRIVATE -Wall -Wextra -Wpedantic -Werror)
  endif()
  add_test(NAME dsmos_test COMMAND dsmos_test)
  set_tests_properties(dsmos_test PROPERTIES TIMEOUT 60)
endif()
