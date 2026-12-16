# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A A5 (image) tests.

add_executable(a5_image_test image_test.cpp)
target_link_libraries(a5_image_test PRIVATE cider_image cider_ports_api)
target_compile_features(a5_image_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(a5_image_test PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME a5_image_test COMMAND a5_image_test)
set_tests_properties(a5_image_test PROPERTIES TIMEOUT 30)
