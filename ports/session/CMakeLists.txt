# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 2 Linux session manager (ports/session).
#
# Mounted by ports/CMakeLists.txt (add "session" to CIDER_VERIFIED_COMPONENT_DIRS
# after "runner") or configured standalone:
#   cmake -S ports/session -B /tmp/cider-p2a-build
#   cmake --build /tmp/cider-p2a-build
#   ctest --test-dir /tmp/cider-p2a-build --output-on-failure

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  cmake_minimum_required(VERSION 3.22)
  project(cider_session LANGUAGES CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  set(CIDER_PORTS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/..")
  if(NOT TARGET cider_ports_api)
    add_library(cider_ports_api INTERFACE)
    target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
    target_compile_features(cider_ports_api INTERFACE cxx_std_20)
  endif()
  if(NOT TARGET cider_runner_cli)
    add_library(cider_runner_cli STATIC "${CIDER_PORTS_DIR}/runner/cli.cpp")
    target_link_libraries(cider_runner_cli PUBLIC cider_ports_api)
    target_compile_features(cider_runner_cli PUBLIC cxx_std_20)
  endif()
  set(_cider_session_standalone ON)
endif()

add_library(cider_session STATIC session.cpp)
target_link_libraries(cider_session PUBLIC cider_ports_api)
target_compile_features(cider_session PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_session PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(cider_session_test session_main.cpp session_test.cpp)
target_link_libraries(cider_session_test PRIVATE cider_session cider_runner_cli)
target_compile_features(cider_session_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_session_test PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(_cider_session_standalone OR CIDER_BUILD_TESTS)
  enable_testing()
  add_test(NAME session COMMAND cider_session_test --self-test)
  set_tests_properties(session PROPERTIES TIMEOUT 120)
endif()
