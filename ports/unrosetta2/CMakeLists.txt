# SPDX-License-Identifier: GPL-3.0-or-later

find_package(Threads REQUIRED)
set(CIDER_UNROSETTA2_BACKEND "unicorn" CACHE STRING "ARM64 execution engine")
set_property(CACHE CIDER_UNROSETTA2_BACKEND PROPERTY STRINGS unicorn dynarmic)

add_executable(unrosetta2 main.cpp image.cpp runtime.cpp)
target_sources(unrosetta2 PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
target_include_directories(unrosetta2 PRIVATE "${CIDER_REPO_ROOT}/kernel")
target_link_libraries(unrosetta2 PRIVATE cider_kernel_adapters cider_runner_cli cider_image Threads::Threads)
target_compile_options(unrosetta2 PRIVATE -Wall -Wextra -Wpedantic)

if(CIDER_UNROSETTA2_BACKEND STREQUAL "dynarmic")
  # WSM uses the x86sim fork. In particular, its LSE callback ABI differs
  # from upstream 6.7.0. Only pull the submodules needed on Linux x86_64.
  include(FetchContent)
  FetchContent_Declare(dynarmic
    GIT_REPOSITORY https://github.com/x86sim/dynarmic.git
    GIT_TAG f976415eabc050c0610832597b86c18de9671ae6
    GIT_SUBMODULES externals/fmt externals/mcl externals/robin-map
                   externals/xbyak externals/zycore externals/zydis
    GIT_SUBMODULES_RECURSE FALSE)
  set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
  set(DYNARMIC_FRONTENDS A64)
  set(DYNARMIC_TESTS OFF)
  set(DYNARMIC_USE_BUNDLED_EXTERNALS ON)
  set(DYNARMIC_USE_LLVM OFF)
  FetchContent_MakeAvailable(dynarmic)
  target_sources(unrosetta2 PRIVATE dynarmic.cpp)
  target_link_libraries(unrosetta2 PRIVATE dynarmic)
elseif(CIDER_UNROSETTA2_BACKEND STREQUAL "unicorn")
  find_path(UNICORN_INCLUDE_DIR NAMES unicorn/unicorn.h REQUIRED)
  # The Linux wheel ships the versioned shared library without a .so symlink.
  find_library(UNICORN_LIBRARY NAMES libunicorn.so.2 unicorn NAMES_PER_DIR REQUIRED)
  target_sources(unrosetta2 PRIVATE unicorn.cpp)
  target_include_directories(unrosetta2 PRIVATE "${UNICORN_INCLUDE_DIR}")
  target_link_libraries(unrosetta2 PRIVATE "${UNICORN_LIBRARY}")
else()
  message(FATAL_ERROR "CIDER_UNROSETTA2_BACKEND must be unicorn or dynarmic")
endif()

if(CIDER_BUILD_TESTS)
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  add_test(NAME unrosetta2_static_guest
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/guest.py"
            --runner $<TARGET_FILE:unrosetta2>)
  set_tests_properties(unrosetta2_static_guest PROPERTIES TIMEOUT 30)
endif()
