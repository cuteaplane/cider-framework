# SPDX-License-Identifier: GPL-3.0-or-later

# The bridge stays independent of Dynarmic. The engine owns each runtime.
add_library(cider_arm64_native_bridge STATIC
  arm_loop_registry.cpp arm_loop_state.cpp bulk_loop.cpp bulk_dispatch.cpp compare_loop.cpp loop_runtime.cpp
  native_bridge.cpp native_abi.cpp native_memory.cpp bulk_memory.cpp
  intel_image.cpp export_trie.cpp replacement_registry.cpp)
target_include_directories(cider_arm64_native_bridge PRIVATE "${CIDER_REPO_ROOT}/kernel")
target_link_libraries(cider_arm64_native_bridge
  PUBLIC cider_ports_api
  PRIVATE cider_x86_64_entry cider_arch_x86_64_cache cider_arm64_vm OpenSSL::Crypto)
target_compile_features(cider_arm64_native_bridge PUBLIC cxx_std_20)
target_compile_options(cider_arm64_native_bridge PRIVATE -Wall -Wextra -Wpedantic)

if(NOT CIDER_BUILD_TESTS)
  return()
endif()

set(_src "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2")
add_test(NAME unrosetta2_native_desktop_reports
  COMMAND "${Python3_EXECUTABLE}" -B "${_src}/native_desktop_test.py")
set_tests_properties(unrosetta2_native_desktop_reports PROPERTIES LABELS "native" TIMEOUT 15)
add_test(NAME unrosetta2_native_candidates
  COMMAND "${Python3_EXECUTABLE}" -B "${_src}/native_candidates_test.py")
set_tests_properties(unrosetta2_native_candidates PROPERTIES LABELS "native" TIMEOUT 15)
foreach(_part IN ITEMS image abi memory bulk_memory bridge arm_loop_registry arm_loop_state bulk_loop)
  set(_name unrosetta2_native_${_part})
  set(_file "${_src}/native_${_part}_test.cpp")
  if(_part MATCHES "^(image|abi)$")
    cider_add_arm_model_test(${_name} "${_file}")
    target_link_libraries(${_name} PRIVATE cider_arm64_native_bridge)
  else()
    cider_add_arm_kernel_test(${_name} cider_arm64_native_bridge "${_file}")
  endif()
  set_tests_properties(${_name} PROPERTIES LABELS "native" TIMEOUT 15)
endforeach()

# Synthetic tests always run. Opt into firmware cases by passing a path as
# argv[1] or setting CIDER_NATIVE_INTEL_DSC to the main cache file.
add_test(NAME unrosetta2_native_image_real COMMAND unrosetta2_native_image --real)
set_tests_properties(unrosetta2_native_image_real unrosetta2_native_bulk_memory
  unrosetta2_native_arm_loop_registry
  unrosetta2_native_bridge PROPERTIES LABELS "native;firmware" SKIP_RETURN_CODE 77)

if(CIDER_UNROSETTA2_BACKEND STREQUAL "dynarmic")
  if(_native_loops)
    cider_add_arm_synthetic_test(unrosetta2_native_engine "${_src}/native_engine_test.cpp")
    target_link_libraries(unrosetta2_native_engine PRIVATE cider_arm64_native_bridge)
    add_test(NAME unrosetta2_native_engine_intel COMMAND unrosetta2_native_engine --intel)
    add_test(NAME unrosetta2_native_engine_bench COMMAND unrosetta2_native_engine --bench)
    set_tests_properties(unrosetta2_native_engine_bench PROPERTIES
      LABELS "native;firmware;benchmark" SKIP_RETURN_CODE 77 TIMEOUT 30)
    set_tests_properties(unrosetta2_native_engine unrosetta2_native_engine_intel PROPERTIES
      LABELS "native;firmware" SKIP_RETURN_CODE 77 TIMEOUT 30)
  endif()
  foreach(_probe IN ITEMS bulk_bench loop_bench bulk_differential_test compare_differential_test)
    set(_name unrosetta2_native_${_probe})
    cider_add_arm_kernel_test(${_name} cider_arm64_native_bridge
      "${_src}/native_${_probe}.cpp" ../exec/dynarmic.cpp)
    target_link_libraries(${_name} PRIVATE dynarmic merry::mcl OpenSSL::Crypto)
    set_tests_properties(${_name} PROPERTIES LABELS "native;firmware" SKIP_RETURN_CODE 77 TIMEOUT 30)
    if(_probe MATCHES "bench$")
      set_property(TEST ${_name} APPEND PROPERTY LABELS benchmark)
    endif()
  endforeach()
  add_test(NAME unrosetta2_native_differential_intel
    COMMAND unrosetta2_native_bulk_differential_test --intel)
  set_tests_properties(unrosetta2_native_differential_intel PROPERTIES
    LABELS "native;firmware" SKIP_RETURN_CODE 77 TIMEOUT 30)
endif()
