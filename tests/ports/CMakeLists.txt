# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A ports tests.
# Each task (A1-A7, later phases) may drop its own CMakeLists.txt under
# tests/ports/<task>/; it is auto-discovered here and mounted without editing
# this shared manifest.

add_executable(api_contract_test
  api_contract_test.cpp
  standalone_exec.cpp
  standalone_trap.cpp
  standalone_vm.cpp
  standalone_image.cpp
  standalone_cpu.cpp
)
target_link_libraries(api_contract_test PRIVATE cider_ports_api)
target_compile_features(api_contract_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(api_contract_test PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME api_contract_test COMMAND api_contract_test)

add_executable(banner_test banner_test.cpp)
target_link_libraries(banner_test PRIVATE cider_ports_api)
target_compile_features(banner_test PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(banner_test PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME banner_test COMMAND banner_test)
set_tests_properties(banner_test PROPERTIES
  TIMEOUT 10
  PASS_REGULAR_EXPRESSION "Welcome to Cider Framework Environment alpha 0\\.1\\.${CIDER_GIT_HASH} !"
)

# Verified component tests mounted by the integrator.
# Phase 1A: A1-A6. Phase 1B core: B1/B2/B3/B4/D2.
# B2 and B4 publish standalone CMake manifests that unconditionally
# re-project/redefine cider_ports_api; the shared manifest mounts the same
# test sources against the integrated targets instead.
set(CIDER_VERIFIED_TEST_DIRS
  A1
  A2
  A3
  A4
  A5
  A6
  B1
  B3
  D2
)

foreach(test_dir IN LISTS CIDER_VERIFIED_TEST_DIRS)
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${test_dir}/CMakeLists.txt")
    add_subdirectory("${test_dir}" "${CMAKE_CURRENT_BINARY_DIR}/${test_dir}")
    message(STATUS "Cider tests: mounted verified test ${test_dir}")
  else()
    message(FATAL_ERROR "Cider verified test directory is missing: ${test_dir}")
  endif()
endforeach()

# B2 loader test mounted from the shared manifest (see comment above).
if(NOT TARGET b2_loader_test)
  add_executable(b2_loader_test "${CMAKE_CURRENT_SOURCE_DIR}/B2/b2_loader_test.cpp")
  target_link_libraries(b2_loader_test PRIVATE cider_image cider_ports_api)
  target_compile_features(b2_loader_test PRIVATE cxx_std_20)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(b2_loader_test PRIVATE -Wall -Wextra -Wpedantic)
  endif()
  add_test(NAME b2_loader_test COMMAND b2_loader_test)
  set_tests_properties(b2_loader_test PROPERTIES TIMEOUT 30)
  message(STATUS "Cider tests: mounted verified test B2")
endif()

# B4 threads test mounted from the shared manifest: its standalone
# tests/ports/B4/CMakeLists.txt unconditionally redefines cider_ports_api, so
# reuse the same source list here against the existing interface target.
if(NOT TARGET b4_threads_test)
  find_package(Threads REQUIRED)
  add_executable(b4_threads_test
    "${CMAKE_CURRENT_SOURCE_DIR}/B4/b4_threads_test.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/B4/guest_syscall.S"
    "${CMAKE_CURRENT_SOURCE_DIR}/B4/live_simd.S"
    "${CIDER_PORTS_DIR}/arch/x86_64/threads/signal_frame.cpp"
    "${CIDER_PORTS_DIR}/arch/x86_64/threads/thread_lifecycle.cpp"
    "${CIDER_PORTS_DIR}/arch/x86_64/tsd/features.cpp"
    "${CIDER_PORTS_DIR}/arch/x86_64/tsd/gs.cpp"
    "${CIDER_PORTS_DIR}/host/linux/sud/dispatch.cpp"
    "${CIDER_PORTS_DIR}/host/linux/sud/restorer.S"
  )
  target_link_libraries(b4_threads_test PRIVATE cider_ports_api Threads::Threads)
  target_include_directories(b4_threads_test PRIVATE
    "${CIDER_PORTS_DIR}"
    "${CIDER_PORTS_DIR}/arch/x86_64/threads"
  )
  target_compile_features(b4_threads_test PRIVATE cxx_std_20)
  target_compile_definitions(b4_threads_test PRIVATE _GNU_SOURCE)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(b4_threads_test PRIVATE -Wall -Wextra -Wpedantic)
  endif()
  # A2's SIGSYS handler runs with selector == BLOCK on sigreturn; avoid stack
  # protector failure paths into libc from that context.
  set_source_files_properties(
    "${CIDER_PORTS_DIR}/host/linux/sud/dispatch.cpp"
    PROPERTIES COMPILE_OPTIONS "-fno-stack-protector"
  )
  add_test(NAME b4_threads_test COMMAND b4_threads_test)
  set_tests_properties(b4_threads_test PROPERTIES TIMEOUT 60)
  message(STATUS "Cider tests: mounted verified test B4")
endif()

# Legacy B5/D1/D3/D4/Phase1B tests exercise the old self-bridge and the
# `cider-legacy` runner. They are mounted only when the legacy comparison
# targets are explicitly enabled; the default build exercises the upstream
# kernel components above.
if(CIDER_BUILD_LEGACY_BRIDGE)
  set(CIDER_LEGACY_TEST_DIRS
    B5
    Phase1B
    D1
    D4
  )
  foreach(test_dir IN LISTS CIDER_LEGACY_TEST_DIRS)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${test_dir}/CMakeLists.txt")
      add_subdirectory("${test_dir}" "${CMAKE_CURRENT_BINARY_DIR}/${test_dir}")
      message(STATUS "Cider tests: mounted legacy test ${test_dir}")
    else()
      message(FATAL_ERROR "Cider legacy test directory is missing: ${test_dir}")
    endif()
  endforeach()

  # D3 bsd_startup + shell test mounted from the shared manifest: its standalone
  # tests/ports/D3/CMakeLists.txt unconditionally calls project() and sets a
  # CACHE CIDER_PORTS_DIR, so reuse the same source/targets here.
  if(NOT TARGET d3_bsd_shell_test)
    find_package(Threads REQUIRED)
    add_executable(d3_bsd_shell_test
      "${CMAKE_CURRENT_SOURCE_DIR}/D3/d3_bsd_shell_test.cpp"
    )
    target_include_directories(d3_bsd_shell_test PRIVATE "${CIDER_PORTS_DIR}")
    target_link_libraries(d3_bsd_shell_test PRIVATE
      cider_bsd_startup_darwin
      cider_shell_darwin
      cider_bridge_darwin
      cider_arch_x86_64_machine
      cider_host_linux_vm
      cider_ports_api
      Threads::Threads
    )
    target_compile_features(d3_bsd_shell_test PRIVATE cxx_std_20)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
      target_compile_options(d3_bsd_shell_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME d3_bsd_shell_test COMMAND d3_bsd_shell_test)
    set_tests_properties(d3_bsd_shell_test PROPERTIES TIMEOUT 60)
    message(STATUS "Cider tests: mounted legacy test D3")
  endif()
endif()
