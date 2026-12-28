# SPDX-License-Identifier: GPL-3.0-or-later

# Deliberately separate from cider_unrosetta2_core: P1 has no execution hook.
add_library(cider_arm64_native_bridge STATIC
  native_bridge.cpp native_abi.cpp native_memory.cpp bulk_memory.cpp
  intel_image.cpp export_trie.cpp replacement_registry.cpp)
target_link_libraries(cider_arm64_native_bridge
  PUBLIC cider_ports_api
  PRIVATE cider_x86_64_entry cider_arch_x86_64_cache cider_arm64_vm OpenSSL::Crypto)
target_compile_features(cider_arm64_native_bridge PUBLIC cxx_std_20)
target_compile_options(cider_arm64_native_bridge PRIVATE -Wall -Wextra -Wpedantic)

if(NOT CIDER_BUILD_TESTS)
  return()
endif()

set(_src "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2")
foreach(_part IN ITEMS image abi memory bulk_memory bridge)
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
  unrosetta2_native_bridge PROPERTIES LABELS "native;firmware" SKIP_RETURN_CODE 77)

if(CIDER_UNROSETTA2_BACKEND STREQUAL "dynarmic")
  cider_add_arm_kernel_test(unrosetta2_native_bulk_bench cider_arm64_native_bridge
    "${_src}/native_bulk_bench.cpp" ../exec/dynarmic.cpp)
  target_link_libraries(unrosetta2_native_bulk_bench PRIVATE dynarmic merry::mcl OpenSSL::Crypto)
  set_tests_properties(unrosetta2_native_bulk_bench PROPERTIES
    LABELS "native;firmware;benchmark" SKIP_RETURN_CODE 77 TIMEOUT 30)
endif()
