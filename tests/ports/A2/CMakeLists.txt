# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A: A2 (sud) verification tests.

find_package(Threads REQUIRED)

add_executable(a2_sud_test
  sud_test.cpp
  guest_call.S
)
target_link_libraries(a2_sud_test PRIVATE cider_sud Threads::Threads)
target_compile_features(a2_sud_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(a2_sud_test PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME a2_sud_test COMMAND a2_sud_test)
set_tests_properties(a2_sud_test PROPERTIES TIMEOUT 120)
