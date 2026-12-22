# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework upstream-kernel integration: K4 (machine, commpage, clock).
# Standalone verification:
#   cmake -S ports/upstream/machine -B build/k4
#   cmake --build build/k4
#   ctest --test-dir build/k4 --output-on-failure

cmake_minimum_required(VERSION 3.22)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_upstream_machine LANGUAGES CXX)
  enable_testing()
  set(CIDER_K4_STANDALONE ON)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

get_filename_component(CIDER_PORTS_DIR
  "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
get_filename_component(CIDER_REPO_ROOT
  "${CIDER_PORTS_DIR}/.." ABSOLUTE)

if(NOT TARGET cider_ports_api)
  add_library(cider_ports_api INTERFACE)
  target_include_directories(cider_ports_api INTERFACE "${CIDER_PORTS_DIR}")
  target_compile_features(cider_ports_api INTERFACE cxx_std_20)
endif()

if(NOT TARGET cider_arch_x86_64_machine)
  add_subdirectory("${CIDER_PORTS_DIR}/arch/x86_64/machine"
    "${CMAKE_CURRENT_BINARY_DIR}/machine")
endif()

add_library(cider_upstream_machine STATIC
  machine_commpage.cpp
  sysctl_bridge.cpp
)
target_link_libraries(cider_upstream_machine PUBLIC
  cider_arch_x86_64_machine
  cider_ports_api
  Threads::Threads
)
target_include_directories(cider_upstream_machine PUBLIC
  "${CIDER_PORTS_DIR}"
  "${CIDER_REPO_ROOT}/kernel"
)
target_compile_features(cider_upstream_machine PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_upstream_machine PRIVATE -Wall -Wextra -Wpedantic)
endif()
set_property(GLOBAL APPEND PROPERTY CIDER_KERNEL_ADAPTER_TARGETS
  cider_upstream_machine)

# Standalone verification targets only: when mounted into the main Cider build
# (CIDER_UPSTREAM_MOUNTED=ON), K0 owns the single kernel object target and the
# adapter library above is all that should be defined here.
if(CIDER_K4_STANDALONE OR NOT CIDER_UPSTREAM_MOUNTED)
# Compile the patched upstream kernel sources with the same flags as the
# production object target.  Built explicitly for GCC 15 / Clang 21 verification.
if(EXISTS "${CIDER_REPO_ROOT}/kernel/shm.cpp")
  add_library(k4_kernel_objects OBJECT
    "${CIDER_REPO_ROOT}/kernel/shm.cpp"
    "${CIDER_REPO_ROOT}/kernel/mig.cpp"
    "${CIDER_REPO_ROOT}/kernel/bsd_sysctl.cpp"
  )
  target_include_directories(k4_kernel_objects PRIVATE
    "${CIDER_REPO_ROOT}/kernel"
    "${CIDER_PORTS_DIR}"
  )
  target_compile_features(k4_kernel_objects PRIVATE cxx_std_20)
  set_target_properties(k4_kernel_objects PROPERTIES CXX_EXTENSIONS ON)
  target_compile_options(k4_kernel_objects PRIVATE
    -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic)
endif()

add_executable(k4_machine_test
  machine_test.cpp
  test_stubs.cpp
)
target_link_libraries(k4_machine_test PRIVATE
  cider_upstream_machine
  Threads::Threads
)
target_compile_features(k4_machine_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(k4_machine_test PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME k4_machine_test COMMAND k4_machine_test)
set_tests_properties(k4_machine_test PROPERTIES TIMEOUT 60)

add_executable(k4_sysctl_profile_test
  k4_sysctl_profile_test.cpp
  test_stubs.cpp
  "${CIDER_REPO_ROOT}/kernel/bsd_sysctl.cpp"
)
target_link_libraries(k4_sysctl_profile_test PRIVATE
  cider_upstream_machine
  Threads::Threads
)
target_include_directories(k4_sysctl_profile_test PRIVATE "${CIDER_REPO_ROOT}/kernel")
target_compile_features(k4_sysctl_profile_test PRIVATE cxx_std_20)
set_target_properties(k4_sysctl_profile_test PROPERTIES CXX_EXTENSIONS ON)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(k4_sysctl_profile_test PRIVATE -Wall -Wextra -Wpedantic)
endif()
# bsd_sysctl.cpp has sibling handlers that reference the rest of the kernel;
# this test enters only the product sysctl entries, mirroring k4_mig_abi_test.
target_link_options(k4_sysctl_profile_test PRIVATE
  "-no-pie"
  "-Wl,--unresolved-symbols=ignore-all")
add_test(NAME k4_sysctl_profile_test COMMAND k4_sysctl_profile_test)
set_tests_properties(k4_sysctl_profile_test PROPERTIES TIMEOUT 30)

add_executable(k4_shm_test
  k4_shm_test.cpp
  test_stubs.cpp
  "${CIDER_REPO_ROOT}/kernel/shm.cpp"
)
target_link_libraries(k4_shm_test PRIVATE
  cider_upstream_machine
  Threads::Threads
)
target_include_directories(k4_shm_test PRIVATE "${CIDER_REPO_ROOT}/kernel")
target_compile_features(k4_shm_test PRIVATE cxx_std_20)
set_target_properties(k4_shm_test PROPERTIES CXX_EXTENSIONS ON)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(k4_shm_test PRIVATE
    -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic)
endif()
add_test(NAME k4_shm_test COMMAND k4_shm_test)
set_tests_properties(k4_shm_test PROPERTIES TIMEOUT 30)

if(EXISTS "${CIDER_REPO_ROOT}/kernel/mig.cpp")
  add_executable(k4_mig_abi_test
    k4_mig_abi_test.cpp
    test_stubs.cpp
    "${CIDER_REPO_ROOT}/kernel/mig.cpp"
  )
  target_include_directories(k4_mig_abi_test PRIVATE
    "${CIDER_REPO_ROOT}/kernel"
    "${CIDER_PORTS_DIR}"
  )
  target_compile_features(k4_mig_abi_test PRIVATE cxx_std_20)
  set_target_properties(k4_mig_abi_test PROPERTIES CXX_EXTENSIONS ON)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(k4_mig_abi_test PRIVATE
      -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic)
  endif()
  # Only the self-contained host_info/host_page_size handlers are entered;
  # sibling handlers reference other kernel objects not built in this test.
  target_link_options(k4_mig_abi_test PRIVATE
    "-no-pie"
    "-Wl,--unresolved-symbols=ignore-all")
  add_test(NAME k4_mig_abi_test COMMAND k4_mig_abi_test)
  set_tests_properties(k4_mig_abi_test PROPERTIES TIMEOUT 30)
endif()
endif()  # CIDER_K4_STANDALONE OR NOT CIDER_UPSTREAM_MOUNTED
