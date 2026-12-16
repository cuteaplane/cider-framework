# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A A6 (tsd) verification test.

find_package(Threads REQUIRED)

add_executable(a6_tsd_test tsd_test.cpp)
target_link_libraries(a6_tsd_test PRIVATE
  cider_ports_api
  cider_arch_x86_64_tsd
  Threads::Threads
)
target_compile_features(a6_tsd_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(a6_tsd_test PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_test(NAME a6_tsd_test COMMAND a6_tsd_test)
set_tests_properties(a6_tsd_test PROPERTIES TIMEOUT 60)
