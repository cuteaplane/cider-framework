# SPDX-License-Identifier: GPL-3.0-or-later

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
include("${CIDER_PORTS_DIR}/upstream/bsd/guest_bsd.cmake")
include("${CIDER_PORTS_DIR}/host/linux/vm/host_shared_buffer.cmake")
set(CIDER_UNROSETTA2_BACKEND "unicorn" CACHE STRING "ARM64 execution engine")
set_property(CACHE CIDER_UNROSETTA2_BACKEND PROPERTY STRINGS unicorn dynarmic)
option(CIDER_UNROSETTA2_NATIVE_BRIDGE "Build verified ARM64 bulk loop acceleration and probes" OFF)
option(CIDER_UNROSETTA2_PROFILE "Build Linux x64 Dynarmic block mapping and CPU sampling" OFF)
option(CIDER_UNROSETTA2_GROUP_MEMORY "Group checked A64 accesses in the private x64 JIT" OFF)
option(CIDER_UNROSETTA2_SCALAR_MEMORY "Combine scalar alignment and address range guards" OFF)
option(CIDER_UNROSETTA2_AOT "Pretranslate a verified DSC hotlist into each private JIT" OFF)
option(CIDER_UNROSETTA2_OBJC "Experiment with verified ARM64e first-bucket dispatch" OFF)
option(CIDER_UNROSETTA2_LEAN_CACHE "Compact the private JIT link metadata" OFF)
option(CIDER_UNROSETTA2_ADJACENT_LINKS "Allow fallthrough to consecutive private JIT blocks" OFF)
option(CIDER_UNROSETTA2_COUNTED_PATHS "Experiment with a counted A64 conditional and its fallthrough" OFF)
option(CIDER_UNROSETTA2_COUNTED_CALLS "Experiment with budgeted private A64 host calls and returns" OFF)
option(CIDER_UNROSETTA2_FASTMEM_WINDOW "Experiment with selected private anonymous load windows" OFF)
foreach(_feature PROFILE GROUP_MEMORY SCALAR_MEMORY AOT OBJC LEAN_CACHE ADJACENT_LINKS COUNTED_PATHS COUNTED_CALLS FASTMEM_WINDOW)
  if(CIDER_UNROSETTA2_${_feature} AND NOT (CIDER_UNROSETTA2_BACKEND STREQUAL "dynarmic" AND
     CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$"))
    message(FATAL_ERROR "CIDER_UNROSETTA2_${_feature} requires Dynarmic on Linux x86_64")
  endif()
endforeach()
set(CIDER_UNROSETTA2_COMPARE_RUNNER "" CACHE FILEPATH
    "Optional runner of the other backend for cross-backend platform probes")

# The architecture-specific VM, BSD memory and contract adapters share one compiled
# implementation between the optional runner and the synthetic MAP_FIXED
# regression. Neither needs a CPU engine itself. This whole target graph is
# absent from an Intel-only configuration.
add_library(cider_arm64_vm STATIC
  ../arch/arm64/vm/guest_memory.cpp
  ../arch/arm64/vm/bsd_memory.cpp
  ../arch/arm64/contract/adapter.cpp
  ../arch/arm64/contract/guest_memory_provider.cpp)
target_include_directories(cider_arm64_vm PRIVATE "${CIDER_REPO_ROOT}/kernel")
target_link_libraries(cider_arm64_vm PUBLIC cider_guest_vfs cider_ports_api cider_host_shared_buffer)
target_compile_features(cider_arm64_vm PUBLIC cxx_std_20)
target_compile_options(cider_arm64_vm PRIVATE -Wall -Wextra -Wpedantic)

add_library(cider_unrosetta2_core OBJECT
  runtime.cpp bsd.cpp
  ../host/linux/image/guest_input.cpp
  # Architecture implementations live in their canonical ARM64 tree; the
  # old headers are compatibility forwards, not duplicate sources.
  ../arch/arm64/image/image.cpp
  ../arch/arm64/image/cache.cpp
  ../arch/arm64/exec/exec_service.cpp
  ../arch/arm64/exec/spawn_actions.cpp
  ../arch/arm64/threads/thread_service.cpp
  ../arch/arm64/threads/thread_scheduler.cpp
  ../arch/arm64/dispatch/mach_service.cpp
  ../arch/arm64/dispatch/mach_query.cpp
  ../arch/arm64/dispatch/mach_query_adapter.cpp
  ../arch/arm64/machine/commpage.cpp
  ../arch/arm64/machine/darwin_info.cpp
  ../arch/arm64/machine/volume_info.cpp
  ../upstream/boot/desktop_services.cpp
  ../runner/arm64e.cpp)
target_include_directories(cider_unrosetta2_core PRIVATE "${CIDER_REPO_ROOT}/kernel")
target_link_libraries(cider_unrosetta2_core PRIVATE cider_kernel_adapters cider_runner_cli cider_image cider_session cider_guest_bsd cider_arm64_vm Threads::Threads OpenSSL::Crypto)
target_compile_options(cider_unrosetta2_core PRIVATE -Wall -Wextra -Wpedantic)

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
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
    # Let the optimizer see the IR accessors, opcode tables and their hottest
    # callers together. Keep the other units separate and honor an explicit
    # CMAKE_UNITY_BUILD setting (OFF also restores per-file compile commands).
    if(NOT DEFINED CMAKE_UNITY_BUILD)
      set_target_properties(dynarmic PROPERTIES UNITY_BUILD ON UNITY_BUILD_MODE GROUP)
      foreach(_unit basic_block ir_emitter microinstruction opcodes type value
                    opt/constant_propagation_pass opt/dead_code_elimination_pass
                    opt/identity_removal_pass opt/a64_get_set_elimination_pass)
        set_source_files_properties("${dynarmic_SOURCE_DIR}/src/dynarmic/ir/${_unit}.cpp"
          TARGET_DIRECTORY dynarmic PROPERTIES UNITY_GROUP cider_ir)
      endforeach()
    endif()

    # Never edit a caller's FETCHCONTENT_SOURCE_DIR_DYNARMIC checkout. Keep
    # the config header identical for Dynarmic and every consumer of its ABI.
    find_package(Git REQUIRED)
    set(_patches
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-page-tables.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-cold-memory.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-fault-registers.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-lookup-mxcsr.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-table-atomics.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-load-pair.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-casp-inputs.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-budget-links.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-register-cycles.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-broadcast.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-horizontal-minmax.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-exclusive-state.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-fallbacks.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-private-index.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-compact-exits.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-constant-slots.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-private-dispatch.patch"
        "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-idle.patch")
    if(CIDER_UNROSETTA2_GROUP_MEMORY)
      list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-group-memory.patch")
    endif()
    if(CIDER_UNROSETTA2_SCALAR_MEMORY)
      list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-scalar-memory.patch")
    endif()
    if(CIDER_UNROSETTA2_OBJC)
      list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/objc/dynarmic-objc-first-hit.patch")
      target_link_libraries(dynarmic PRIVATE OpenSSL::Crypto)
    endif()
    if(CIDER_UNROSETTA2_NATIVE_BRIDGE)
      list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-native-loops.patch")
      set(_native_loops ON)
    endif()
    set(_emitter backend/x64/a64_emit_x64.cpp)
    set(_files backend/x64/a64_emit_x64.h backend/x64/emit_x64.h interface/A64/config.h interface/A64/a64.h
               backend/x64/reg_alloc.h backend/x64/emit_x64_memory.h backend/x64/emit_x64_memory.cpp.inc)
    if(CIDER_UNROSETTA2_LEAN_CACHE)
      list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-lean-cache.patch")
      # In an existing build Ninja may still track the upstream emit_x64.h.
      # Invalidate those objects on the first switch to the private layout.
      target_compile_definitions(dynarmic PRIVATE CIDER_DYNARMIC_LEAN_CACHE=1)
    endif()
    set(_memory_emitter backend/x64/a64_emit_x64_memory.cpp)
    set(_interface backend/x64/a64_interface.cpp)
    set(_x64_sources ${_emitter} ${_memory_emitter} ${_interface}
                     frontend/A64/translate/impl/simd_across_lanes.cpp
                     backend/x64/emit_x64_vector.cpp
                     backend/x64/block_of_code.cpp backend/x64/emit_x64.cpp)
    list(APPEND _files ${_x64_sources} backend/x64/block_of_code.h)
    set(_stage "${CMAKE_CURRENT_BINARY_DIR}/dynarmic-stage")
    set(_include "${CMAKE_CURRENT_BINARY_DIR}/dynarmic-include")
    if(CIDER_UNROSETTA2_LEAN_CACHE)
      configure_file("../arch/arm64/exec/link_sites.h"
                     "${_include}/dynarmic/cider_link_sites.h" COPYONLY)
    endif()
    if(CIDER_UNROSETTA2_AOT)
      target_sources(cider_unrosetta2_core PRIVATE ../arch/arm64/aot/pretranslate.cpp)
      target_compile_definitions(cider_unrosetta2_core PRIVATE CIDER_UNROSETTA2_AOT=1)
    endif()
    if(CIDER_UNROSETTA2_PROFILE)
      list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-profile.patch")
      list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-profile-counts.patch")
      if(CIDER_UNROSETTA2_OBJC)
        list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/objc/dynarmic-objc-sites.patch")
      endif()
      configure_file("../arch/arm64/profile/execution_profile.h"
                     "${_include}/dynarmic/cider_profile.h" COPYONLY)
      target_sources(dynarmic PRIVATE ../arch/arm64/profile/execution_profile.cpp)
      target_compile_definitions(cider_unrosetta2_core PRIVATE CIDER_UNROSETTA2_PROFILE=1)
    endif()
    if(CIDER_UNROSETTA2_ADJACENT_LINKS)
      list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/translation/dynarmic-adjacent-links.patch")
    endif()
    if(CIDER_UNROSETTA2_FASTMEM_WINDOW)
      list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/fastmem/dynarmic-window.patch")
      target_include_directories(dynarmic PRIVATE "${CIDER_PORTS_DIR}")
      if(CIDER_UNROSETTA2_OBJC)
        set_property(SOURCE "${_include}/dynarmic/backend/x64/a64_emit_x64_memory.cpp"
          TARGET_DIRECTORY dynarmic APPEND PROPERTY COMPILE_DEFINITIONS CIDER_DYNARMIC_OBJC_WINDOW=1)
        set_property(SOURCE ../arch/arm64/exec/dynarmic.cpp
          APPEND PROPERTY COMPILE_DEFINITIONS CIDER_DYNARMIC_OBJC_WINDOW=1)
      endif()
    endif()
    if(CIDER_UNROSETTA2_AOT)
      list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/aot/dynarmic-counted-shared.patch")
    endif()
    # Also restore the unpatched header on an ON -> OFF reconfigure.
    list(APPEND _files frontend/A64/translate/a64_translate.h)
    if(CIDER_UNROSETTA2_COUNTED_PATHS)
      list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/translation/dynarmic-counted-paths.patch")
      list(APPEND _x64_sources frontend/A64/translate/impl/a64_branch.cpp)
      list(APPEND _files frontend/A64/translate/impl/a64_branch.cpp)
      # The private TranslationOptions layout must match across all
      # existing frontend objects, including an incremental OFF -> ON.
      target_compile_definitions(dynarmic PUBLIC CIDER_DYNARMIC_COUNTED_PATHS=1)
      target_compile_definitions(cider_unrosetta2_core PRIVATE CIDER_DYNARMIC_COUNTED_PATHS=1)
    endif()
    if(CIDER_UNROSETTA2_COUNTED_CALLS)
      list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/translation/dynarmic-counted-calls.patch")
      list(APPEND _x64_sources backend/x64/reg_alloc.cpp)
      list(APPEND _files backend/x64/reg_alloc.cpp)
      # Recompile consumers of the private RunCodeCallbacks layout on toggles.
      target_compile_definitions(dynarmic PRIVATE CIDER_DYNARMIC_COUNTED_CALLS=1)
    endif()
    # Keep the checked callback and its fault exit together after instrumentation.
    list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-table-thunks.patch")
    list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-regalloc.patch")
    list(APPEND _patches "${CMAKE_CURRENT_SOURCE_DIR}/../arch/arm64/exec/dynarmic-exclusive-read.patch")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${_patches})
    foreach(_file IN LISTS _files)
      configure_file("${dynarmic_SOURCE_DIR}/src/dynarmic/${_file}"
                     "${_stage}/dynarmic/${_file}" COPYONLY)
    endforeach()
    execute_process(COMMAND "${CMAKE_COMMAND}" -E env "GIT_CEILING_DIRECTORIES=${CMAKE_CURRENT_BINARY_DIR}"
                    "${GIT_EXECUTABLE}" apply --no-index ${_patches}
                    WORKING_DIRECTORY "${_stage}" COMMAND_ERROR_IS_FATAL ANY)
    foreach(_file IN LISTS _files)
      configure_file("${_stage}/dynarmic/${_file}" "${_include}/dynarmic/${_file}" COPYONLY)
    endforeach()
    # Compile the private copies in place of the upstream translation units.
    foreach(_source IN LISTS _x64_sources)
      set_source_files_properties("${dynarmic_SOURCE_DIR}/src/dynarmic/${_source}"
        TARGET_DIRECTORY dynarmic PROPERTIES HEADER_FILE_ONLY TRUE)
      target_sources(dynarmic PRIVATE "${_include}/dynarmic/${_source}")
    endforeach()
    target_include_directories(dynarmic BEFORE PUBLIC "$<BUILD_INTERFACE:${_include}>")
    # Rebuild the emitter's own users of the shadowed BlockOfCode header
    # on upgrades from an existing split-table build as well.
    target_compile_definitions(dynarmic PUBLIC CIDER_DYNARMIC_SPLIT_TABLES=1)
  endif()
  target_sources(cider_unrosetta2_core PRIVATE ../arch/arm64/exec/dynarmic.cpp)
  target_link_libraries(cider_unrosetta2_core PRIVATE dynarmic merry::mcl)
elseif(CIDER_UNROSETTA2_BACKEND STREQUAL "unicorn")
  find_path(UNICORN_INCLUDE_DIR NAMES unicorn/unicorn.h REQUIRED)
  # The Linux wheel ships the versioned shared library without a .so symlink.
  find_library(UNICORN_LIBRARY NAMES libunicorn.so.2 unicorn NAMES_PER_DIR REQUIRED)
  target_sources(cider_unrosetta2_core PRIVATE ../arch/arm64/exec/unicorn.cpp)
  target_include_directories(cider_unrosetta2_core PRIVATE "${UNICORN_INCLUDE_DIR}")
  target_link_libraries(cider_unrosetta2_core PRIVATE "${UNICORN_LIBRARY}")
else()
  message(FATAL_ERROR "CIDER_UNROSETTA2_BACKEND must be unicorn or dynarmic")
endif()

# Link the same translated-guest objects into the primary runner. The native
# default path neither creates this target nor searches for an ARM engine.
target_link_libraries(cider PRIVATE cider_unrosetta2_core)
target_compile_definitions(cider PRIVATE CIDER_HAS_UNROSETTA2=1)

# Compatibility frontend used by the existing synthetic test suites.
add_executable(unrosetta2 main.cpp)
target_sources(unrosetta2 PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
target_link_libraries(unrosetta2 PRIVATE cider_unrosetta2_core cider_kernel_adapters
  cider_runner_cli cider_session cider_image Threads::Threads)
target_include_directories(unrosetta2 PRIVATE "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
if(CIDER_BUILD_TESTS)
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  if(CIDER_UNROSETTA2_PROFILE)
    add_test(NAME unrosetta2_execution_profile
      COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/execution_profile.py"
              $<TARGET_FILE:unrosetta2>)
  endif()
  add_test(NAME unrosetta2_profile_report
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/profile_report.py")
  add_test(NAME unrosetta2_frame_report
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/frame_report.py")
  add_test(NAME unrosetta2_static_guest
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/guest.py"
            --runner $<TARGET_FILE:unrosetta2>)
  set_tests_properties(unrosetta2_static_guest PROPERTIES TIMEOUT 30)
  add_test(NAME unrosetta2_dynamic_guest
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/dynamic.py"
            --runner $<TARGET_FILE:unrosetta2>)
  set_tests_properties(unrosetta2_dynamic_guest PROPERTIES TIMEOUT 60)
  add_test(NAME unrosetta2_file_mmap
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/file_mmap.py"
            --runner $<TARGET_FILE:unrosetta2>)
  set_tests_properties(unrosetta2_file_mmap PROPERTIES TIMEOUT 60)
  add_test(NAME unrosetta2_thread_sync
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/thread_sync.py"
            --runner $<TARGET_FILE:unrosetta2>)
  set_tests_properties(unrosetta2_thread_sync PROPERTIES TIMEOUT 60)
  add_test(NAME unrosetta2_bsd_fs
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/bsd_fs.py"
            --runner $<TARGET_FILE:unrosetta2>)
  set_tests_properties(unrosetta2_bsd_fs PROPERTIES TIMEOUT 30)
  add_test(NAME unrosetta2_services
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/services.py"
            --runner $<TARGET_FILE:unrosetta2>)
  set_tests_properties(unrosetta2_services PROPERTIES TIMEOUT 30)
  if(CIDER_UNROSETTA2_BACKEND STREQUAL "dynarmic")
    add_test(NAME unrosetta2_fp16_compare
      COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/services.py"
              --runner $<TARGET_FILE:unrosetta2> --fp16-compare)
  endif()
  add_test(NAME unrosetta2_attr_bulk
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/attr_bulk.py"
            --runner $<TARGET_FILE:unrosetta2>)
  set_tests_properties(unrosetta2_attr_bulk PROPERTIES TIMEOUT 30)
  add_test(NAME unrosetta2_desktop_profile
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/desktop_profile.py")
  set_tests_properties(unrosetta2_desktop_profile PROPERTIES TIMEOUT 15)
  add_test(NAME unrosetta2_exec_service
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/exec_service.py"
            --cxx "${CMAKE_CXX_COMPILER}")
  set_tests_properties(unrosetta2_exec_service PROPERTIES TIMEOUT 60)
  add_test(NAME unrosetta2_thread_scheduler
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/thread_scheduler.py"
            --cxx "${CMAKE_CXX_COMPILER}")
  set_tests_properties(unrosetta2_thread_scheduler PROPERTIES TIMEOUT 120)
  # Thread memory provider fixture supplies its own Guest::translate; do
  # not link the translated backend or VM implementation into this unit.
  add_executable(unrosetta2_thread_memory
    "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/thread_memory_test.cpp")
  target_include_directories(unrosetta2_thread_memory PRIVATE "${CIDER_REPO_ROOT}/kernel")
  target_link_libraries(unrosetta2_thread_memory PRIVATE cider_ports_api)
  target_compile_features(unrosetta2_thread_memory PRIVATE cxx_std_20)
  target_compile_options(unrosetta2_thread_memory PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
  add_test(NAME unrosetta2_thread_memory COMMAND unrosetta2_thread_memory)
  set_tests_properties(unrosetta2_thread_memory PROPERTIES TIMEOUT 30)
  # Link the actual VM/adapter library rather than rebuilding its sources
  # or linking the translated runner/engine into this isolated fixture.
  add_executable(unrosetta2_bsd_fixed_mmap
    "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/bsd_fixed_mmap_test.cpp")
  target_sources(unrosetta2_bsd_fixed_mmap PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
  target_include_directories(unrosetta2_bsd_fixed_mmap PRIVATE
    "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
  target_link_libraries(unrosetta2_bsd_fixed_mmap PRIVATE
    cider_arm64_vm cider_kernel_adapters cider_runner_cli Threads::Threads)
  target_compile_features(unrosetta2_bsd_fixed_mmap PRIVATE cxx_std_20)
  target_compile_options(unrosetta2_bsd_fixed_mmap PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
  add_test(NAME unrosetta2_bsd_fixed_mmap COMMAND unrosetta2_bsd_fixed_mmap)
  set_tests_properties(unrosetta2_bsd_fixed_mmap PROPERTIES TIMEOUT 30)
  # Exercise the actual scoped ARM memory provider with the shared VM
  # archive. No CPU engine or guest system image is linked or loaded.
  add_executable(unrosetta2_guest_memory_provider
    "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/guest_memory_provider_test.cpp")
  target_sources(unrosetta2_guest_memory_provider PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
  target_include_directories(unrosetta2_guest_memory_provider PRIVATE
    "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
  target_link_libraries(unrosetta2_guest_memory_provider PRIVATE
    cider_arm64_vm cider_kernel_adapters cider_runner_cli Threads::Threads)
  target_compile_features(unrosetta2_guest_memory_provider PRIVATE cxx_std_20)
  target_compile_options(unrosetta2_guest_memory_provider PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
  add_test(NAME unrosetta2_guest_memory_provider COMMAND unrosetta2_guest_memory_provider)
  set_tests_properties(unrosetta2_guest_memory_provider PROPERTIES TIMEOUT 30)
  # A local host-created data alias through the real ARM VM/provider. The
  # fixture supplies its own ordinary errno mapping, so no kernel objects
  # or CPU engine are linked into this test executable.
  add_executable(unrosetta2_guest_shared_provider
    "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/guest_shared_provider_test.cpp")
  target_include_directories(unrosetta2_guest_shared_provider PRIVATE "${CIDER_REPO_ROOT}/kernel")
  target_link_libraries(unrosetta2_guest_shared_provider PRIVATE cider_arm64_vm)
  target_compile_features(unrosetta2_guest_shared_provider PRIVATE cxx_std_20)
  target_compile_options(unrosetta2_guest_shared_provider PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
  add_test(NAME unrosetta2_guest_shared_provider COMMAND unrosetta2_guest_shared_provider)
  set_tests_properties(unrosetta2_guest_shared_provider PROPERTIES TIMEOUT 30 SKIP_RETURN_CODE 77)
  # Real translated dispatch/engine tests use the same core objects as the
  # optional runner, with their own synthetic main functions and no OS image.
  function(cider_add_arm_synthetic_test name source)
    add_executable(${name} "${source}")
    target_sources(${name} PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
    target_link_libraries(${name} PRIVATE cider_unrosetta2_core cider_kernel_adapters
      cider_runner_cli cider_session cider_image Threads::Threads)
    target_include_directories(${name} PRIVATE "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
    target_compile_features(${name} PRIVATE cxx_std_20)
    target_compile_options(${name} PRIVATE -UNDEBUG -Wall -Wextra -Wno-unused-parameter)
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 30)
  endfunction()
  cider_add_arm_synthetic_test(unrosetta2_desktop_limits
    "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/desktop_limits_test.cpp")
  set_tests_properties(unrosetta2_desktop_limits PROPERTIES SKIP_RETURN_CODE 77)
  cider_add_arm_synthetic_test(unrosetta2_mach_msg2_vector
    "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/mach_msg2_vector_test.cpp")
  if(CIDER_UNROSETTA2_BACKEND STREQUAL "dynarmic")
    cider_add_arm_synthetic_test(unrosetta2_cross_mapping
      "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/cross_mapping_test.cpp")
    cider_add_arm_synthetic_test(unrosetta2_branch_budget
      "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/branch_budget_test.cpp")
    if(_x64_sources)
      cider_add_arm_synthetic_test(unrosetta2_engine_pair
        "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/engine_pair_test.cpp")
      add_test(NAME unrosetta2_compact_dispatch COMMAND unrosetta2_branch_budget)
      set_tests_properties(unrosetta2_compact_dispatch PROPERTIES
        ENVIRONMENT "CIDER_COMPACT_DISPATCH=1" TIMEOUT 30)
      if(CIDER_UNROSETTA2_LEAN_CACHE)
        cider_add_arm_synthetic_test(unrosetta2_lean_cache
          "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/lean_cache.cpp")
      endif()
      if(CIDER_UNROSETTA2_FASTMEM_WINDOW)
        # Only this diagnostic CLI binds an execution survey to a private JIT.
        add_executable(unrosetta2_fastmem_survey EXCLUDE_FROM_ALL main.cpp
          "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/fastmem_survey.cpp"
          $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
        target_link_libraries(unrosetta2_fastmem_survey PRIVATE cider_unrosetta2_core
          cider_kernel_adapters cider_runner_cli cider_session cider_image Threads::Threads)
        target_include_directories(unrosetta2_fastmem_survey PRIVATE "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
        target_link_options(unrosetta2_fastmem_survey PRIVATE
          "LINKER:--wrap=_ZN5cider10unrosetta213create_engineERNS0_5GuestE")
        add_executable(unrosetta2_fastmem_window
          "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/fastmem_window_test.cpp")
        target_link_libraries(unrosetta2_fastmem_window PRIVATE cider_arm64_vm dynarmic merry::mcl)
        target_compile_features(unrosetta2_fastmem_window PRIVATE cxx_std_20)
        target_compile_options(unrosetta2_fastmem_window PRIVATE -UNDEBUG)
        if(CIDER_UNROSETTA2_GROUP_MEMORY)
          target_compile_definitions(unrosetta2_fastmem_window PRIVATE CIDER_TEST_GROUP_MEMORY=1)
        endif()
        add_test(NAME unrosetta2_fastmem_window COMMAND unrosetta2_fastmem_window)
        set_tests_properties(unrosetta2_fastmem_window PROPERTIES TIMEOUT 30)
        if(CIDER_UNROSETTA2_OBJC)
          target_compile_definitions(unrosetta2_fastmem_window PRIVATE CIDER_TEST_OBJC_WINDOW=1)
        endif()
      endif()
      if(CIDER_UNROSETTA2_COUNTED_CALLS)
        add_executable(unrosetta2_translation_calls
          "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/translation_calls_test.cpp")
        target_link_libraries(unrosetta2_translation_calls PRIVATE dynarmic merry::mcl)
        target_compile_options(unrosetta2_translation_calls PRIVATE -UNDEBUG)
        add_test(NAME unrosetta2_translation_calls COMMAND unrosetta2_translation_calls)
        set_tests_properties(unrosetta2_translation_calls PROPERTIES TIMEOUT 30 SKIP_RETURN_CODE 77)
      endif()
      if(CIDER_UNROSETTA2_COUNTED_PATHS)
        add_executable(unrosetta2_translation_paths
          "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/translation_paths_test.cpp")
        target_link_libraries(unrosetta2_translation_paths PRIVATE dynarmic merry::mcl)
        target_include_directories(unrosetta2_translation_paths PRIVATE "${CIDER_PORTS_DIR}")
        target_compile_options(unrosetta2_translation_paths PRIVATE -UNDEBUG)
        add_test(NAME unrosetta2_translation_paths COMMAND unrosetta2_translation_paths)
        set_tests_properties(unrosetta2_translation_paths PROPERTIES TIMEOUT 30)
      endif()
      if(CIDER_UNROSETTA2_ADJACENT_LINKS)
        add_executable(unrosetta2_translation_adjacent
          "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/translation_adjacent_test.cpp")
        target_link_libraries(unrosetta2_translation_adjacent PRIVATE dynarmic merry::mcl)
        target_compile_options(unrosetta2_translation_adjacent PRIVATE -UNDEBUG)
        add_test(NAME unrosetta2_translation_adjacent COMMAND unrosetta2_translation_adjacent)
        set_tests_properties(unrosetta2_translation_adjacent PROPERTIES TIMEOUT 30)
        cider_add_arm_synthetic_test(unrosetta2_translation_adjacent_vm
          "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/translation_adjacent_vm_test.cpp")
      endif()
      if(CIDER_UNROSETTA2_OBJC)
        foreach(_mode test bench)
          set(_target "unrosetta2_objc_first_hit_${_mode}")
          cider_add_arm_synthetic_test(${_target}
            "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/objc_first_hit_${_mode}.cpp")
          target_link_libraries(${_target} PRIVATE OpenSSL::Crypto)
          set_tests_properties(${_target} PROPERTIES LABELS "firmware" SKIP_RETURN_CODE 77 TIMEOUT 90)
        endforeach()
        set_property(TEST unrosetta2_objc_first_hit_bench APPEND PROPERTY LABELS benchmark)
        if(CIDER_UNROSETTA2_FASTMEM_WINDOW)
          target_compile_definitions(unrosetta2_objc_first_hit_test PRIVATE CIDER_TEST_OBJC_WINDOW=1)
          add_test(NAME unrosetta2_objc_class_window COMMAND unrosetta2_objc_first_hit_test)
          set_tests_properties(unrosetta2_objc_class_window PROPERTIES
            ENVIRONMENT "CIDER_OBJC_CLASS_WINDOW=trace;CIDER_TEST_FILE_CLASS=1"
            LABELS "firmware" SKIP_RETURN_CODE 77 TIMEOUT 90)
          add_test(NAME unrosetta2_objc_cache_hints
            COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/execution_profile.py"
                    --objc-cache-hints "$<TARGET_FILE:unrosetta2_objc_first_hit_test>")
          set_tests_properties(unrosetta2_objc_cache_hints PROPERTIES
            LABELS "firmware" SKIP_RETURN_CODE 77 TIMEOUT 90)
        endif()
        if(CIDER_UNROSETTA2_PROFILE)
          target_compile_definitions(unrosetta2_objc_first_hit_test PRIVATE CIDER_TEST_OBJC_SITES=1)
          add_test(NAME unrosetta2_objc_sites
            COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/execution_profile.py"
                    --objc-sites "$<TARGET_FILE:unrosetta2_objc_first_hit_test>")
          set_tests_properties(unrosetta2_objc_sites PROPERTIES LABELS "firmware" SKIP_RETURN_CODE 77 TIMEOUT 30)
        endif()
      endif()
      if(CIDER_UNROSETTA2_AOT)
        add_executable(unrosetta2_aot_shared
          "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/aot_shared_test.cpp")
        target_link_libraries(unrosetta2_aot_shared PRIVATE dynarmic merry::mcl OpenSSL::Crypto)
        target_compile_definitions(unrosetta2_aot_shared PRIVATE CIDER_AOT_TEST_DSC=1)
        target_compile_features(unrosetta2_aot_shared PRIVATE cxx_std_20)
        target_compile_options(unrosetta2_aot_shared PRIVATE -UNDEBUG -Wall -Wextra)
        add_test(NAME unrosetta2_aot_shared COMMAND unrosetta2_aot_shared)
        set_tests_properties(unrosetta2_aot_shared PROPERTIES TIMEOUT 30)
        cider_add_arm_synthetic_test(unrosetta2_aot_pretranslate
          "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/aot_pretranslate_test.cpp")
        target_link_libraries(unrosetta2_aot_pretranslate PRIVATE dynarmic merry::mcl OpenSSL::Crypto)
        add_test(NAME unrosetta2_aot_hotlist
          COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/aot_hotlist_test.py"
                  "$<TARGET_FILE:unrosetta2_aot_pretranslate>")
      endif()
      foreach(_kind GROUP SCALAR)
        if(CIDER_UNROSETTA2_${_kind}_MEMORY)
          string(TOLOWER "${_kind}_memory" _case)
          set(_target "unrosetta2_${_case}")
          add_executable(${_target} "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/${_case}.cpp")
          target_link_libraries(${_target} PRIVATE dynarmic merry::mcl)
          target_compile_options(${_target} PRIVATE -UNDEBUG)
          add_test(NAME ${_target} COMMAND ${_target})
          set_tests_properties(${_target} PROPERTIES TIMEOUT 45)
        endif()
      endforeach()
      add_executable(unrosetta2_cycle_counter
        "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/cycle_counter_test.cpp")
      target_link_libraries(unrosetta2_cycle_counter PRIVATE dynarmic merry::mcl)
      target_compile_options(unrosetta2_cycle_counter PRIVATE -UNDEBUG)
      add_test(NAME unrosetta2_cycle_counter COMMAND unrosetta2_cycle_counter)
      set_tests_properties(unrosetta2_cycle_counter PROPERTIES TIMEOUT 15)
    endif()
  endif()
  cider_add_arm_synthetic_test(cider_arm_shared_backend
    "${CIDER_PORTS_DIR}/upstream/tests/arm_shared_backend_test.cpp")
  set_tests_properties(cider_arm_shared_backend PROPERTIES SKIP_RETURN_CODE 77)
  add_test(NAME unrosetta2_contracts
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/contracts.py"
            --cxx "${CMAKE_CXX_COMPILER}")
  set_tests_properties(unrosetta2_contracts PROPERTIES TIMEOUT 120)
  add_test(NAME unrosetta2_mach_query
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/mach_query.py")
  set_tests_properties(unrosetta2_mach_query PROPERTIES TIMEOUT 60
    ENVIRONMENT "CXX=${CMAKE_CXX_COMPILER}")
  add_test(NAME unrosetta2_runtime_sched
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/runtime_sched.py"
            --runner $<TARGET_FILE:unrosetta2>)
  set_tests_properties(unrosetta2_runtime_sched PROPERTIES TIMEOUT 30)
  # Exercise both ordinary GPR failure orders on the actual static runner.
  foreach(_gpr_priority IN ITEMS 29 30)
    add_test(NAME unrosetta2_gpr_context_x${_gpr_priority}
      COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/deowt_gpr_context.py"
              --runner $<TARGET_FILE:unrosetta2> --priority ${_gpr_priority})
    set_tests_properties(unrosetta2_gpr_context_x${_gpr_priority} PROPERTIES TIMEOUT 30)
  endforeach()
  add_test(NAME unrosetta2_runtime_wait
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/runtime_wait.py"
            --runner $<TARGET_FILE:unrosetta2>)
  set_tests_properties(unrosetta2_runtime_wait PROPERTIES TIMEOUT 120)
  if(CIDER_UNROSETTA2_COMPARE_RUNNER)
    if(CIDER_UNROSETTA2_BACKEND STREQUAL "dynarmic")
      set(_unrosetta2_platform_args
        --dynarmic $<TARGET_FILE:unrosetta2> --unicorn "${CIDER_UNROSETTA2_COMPARE_RUNNER}")
    else()
      set(_unrosetta2_platform_args
        --unicorn $<TARGET_FILE:unrosetta2> --dynarmic "${CIDER_UNROSETTA2_COMPARE_RUNNER}")
    endif()
    add_test(NAME unrosetta2_platform_probes
      COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/platform.py"
              ${_unrosetta2_platform_args})
    set_tests_properties(unrosetta2_platform_probes PROPERTIES TIMEOUT 90)
  endif()

  # Standalone ARM64 model tests: synthetic fixtures plus only the model
  # sources each fixture exercises. No CPU engine, kernel objects or OS image.
  function(cider_add_arm_model_test name source)
    add_executable(${name} "${source}" ${ARGN})
    target_include_directories(${name} PRIVATE
      "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
    target_link_libraries(${name} PRIVATE cider_ports_api Threads::Threads)
    target_compile_features(${name} PRIVATE cxx_std_20)
    target_compile_options(${name} PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 60)
  endfunction()

  # Isolated guest-service/VFS fixtures reuse the canonical kernel objects and
  # the shared guest libraries, without a CPU backend or guest image.
  function(cider_add_arm_kernel_test name library)
    add_executable(${name} ${ARGN})
    target_sources(${name} PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
    target_include_directories(${name} PRIVATE
      "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
    target_link_libraries(${name} PRIVATE
      ${library} cider_kernel_adapters cider_runner_cli Threads::Threads)
    target_compile_features(${name} PRIVATE cxx_std_20)
    target_compile_options(${name} PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 60)
  endfunction()

  set(_unrosetta2_test_src "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2")
  set(_unrosetta2_arm_src "${CIDER_PORTS_DIR}/arch/arm64")

  cider_add_arm_model_test(unrosetta2_guest_input_retry
    "${_unrosetta2_test_src}/guest_input_retry.cpp"
    "${CIDER_PORTS_DIR}/host/linux/image/guest_input.cpp")
  target_link_options(unrosetta2_guest_input_retry PRIVATE
    "LINKER:--wrap=syscall" "LINKER:--wrap=open")
  cider_add_arm_model_test(unrosetta2_bootstrap_service
    "${_unrosetta2_test_src}/bootstrap_service_test.cpp"
    "${_unrosetta2_arm_src}/dispatch/bootstrap_service.cpp")
  cider_add_arm_model_test(unrosetta2_darwin_proc_info
    "${_unrosetta2_test_src}/darwin_proc_info_test.cpp"
    "${_unrosetta2_arm_src}/machine/darwin_proc_info.cpp")
  # darwin_info reads the boot volume UUID through the kernel IOKit registry.
  cider_add_arm_kernel_test(unrosetta2_darwin_sysctl_regression cider_ports_api
    "${_unrosetta2_test_src}/darwin_sysctl_regression_test.cpp"
    "${_unrosetta2_arm_src}/machine/darwin_info.cpp")
  cider_add_arm_model_test(unrosetta2_deowt_event_wait
    "${_unrosetta2_test_src}/deowt_event_wait_test.cpp")
  cider_add_arm_model_test(unrosetta2_event_readiness_scan
    "${_unrosetta2_test_src}/event_readiness_scan_test.cpp"
    "${_unrosetta2_arm_src}/threads/event_readiness_scan.cpp")
  cider_add_arm_kernel_test(unrosetta2_idle_workloops cider_arm64_vm
    "${_unrosetta2_test_src}/idle_workloops_test.cpp")
  cider_add_arm_kernel_test(unrosetta2_guest_memory_bounds_regression cider_arm64_vm
    "${_unrosetta2_test_src}/guest_memory_bounds_regression_test.cpp")
  # Keep the fixture's fail-fast nonordinary callbacks. Link the real kevent
  # copy_in/copy_out from bsd_sysctl without pulling in unrelated sysctls.
  cider_add_arm_model_test(unrosetta2_guest_ordinary_event_regression
    "${_unrosetta2_test_src}/guest_ordinary_event_regression_test.cpp"
    "${CIDER_REPO_ROOT}/kernel/kevent.cpp"
    "${CIDER_REPO_ROOT}/kernel/bsd_sysctl.cpp"
    "${CIDER_REPO_ROOT}/kernel/darwin.cpp"
    "${CIDER_REPO_ROOT}/kernel/path.cpp")
  target_compile_options(unrosetta2_guest_ordinary_event_regression PRIVATE
    -ffunction-sections -fdata-sections)
  target_link_options(unrosetta2_guest_ordinary_event_regression PRIVATE -Wl,--gc-sections)
  target_include_directories(unrosetta2_guest_ordinary_event_regression PRIVATE
    "${CIDER_REPO_ROOT}")
  cider_add_arm_kernel_test(unrosetta2_guest_vfs_adversarial cider_guest_vfs
    "${_unrosetta2_test_src}/guest_vfs_adversarial_test.cpp")
  cider_add_arm_kernel_test(unrosetta2_guest_vfs_security_regression cider_guest_vfs
    "${_unrosetta2_test_src}/guest_vfs_security_regression_test.cpp")
  cider_add_arm_kernel_test(unrosetta2_guest_dir_enumeration cider_guest_bsd
    "${_unrosetta2_test_src}/guest_dir_enumeration_test.cpp")
  cider_add_arm_kernel_test(unrosetta2_guest_document_fileops cider_guest_bsd
    "${_unrosetta2_test_src}/guest_document_fileops_test.cpp")
  cider_add_arm_kernel_test(unrosetta2_guest_fd_socket_lifecycle cider_guest_bsd
    "${_unrosetta2_test_src}/guest_fd_socket_lifecycle_test.cpp")
  cider_add_arm_kernel_test(unrosetta2_guest_large_io_regression cider_guest_bsd
    "${_unrosetta2_test_src}/guest_large_io_regression_test.cpp")
  cider_add_arm_kernel_test(unrosetta2_guest_service_socket_basic cider_guest_bsd
    "${_unrosetta2_test_src}/guest_service_socket_basic_test.cpp")
  cider_add_arm_kernel_test(unrosetta2_proc_info_abi_regression cider_guest_bsd
    "${_unrosetta2_test_src}/proc_info_abi_regression_test.cpp")
  cider_add_arm_model_test(unrosetta2_kevent_compat
    "${_unrosetta2_test_src}/kevent_compat_test.cpp"
    "${_unrosetta2_arm_src}/threads/kevent_compat.cpp")
  cider_add_arm_model_test(unrosetta2_launchd_profile_filter
    "${_unrosetta2_test_src}/launchd_profile_filter_test.cpp"
    "${_unrosetta2_arm_src}/machine/launchd_profile_filter.cpp")
  cider_add_arm_model_test(unrosetta2_mach_ool_port_transfer
    "${_unrosetta2_test_src}/mach_ool_port_transfer_test.cpp"
    "${_unrosetta2_arm_src}/dispatch/mach_port_compat.cpp")
  cider_add_arm_model_test(unrosetta2_mach_port_compat
    "${_unrosetta2_test_src}/mach_port_compat_test.cpp"
    "${_unrosetta2_arm_src}/dispatch/mach_port_compat.cpp")
  cider_add_arm_model_test(unrosetta2_posix_spawn_actions
    "${_unrosetta2_test_src}/posix_spawn_actions_test.cpp"
    "${_unrosetta2_arm_src}/exec/spawn_actions.cpp")
  cider_add_arm_model_test(unrosetta2_spawn_actions_edge
    "${_unrosetta2_test_src}/spawn_actions_edge_test.cpp"
    "${_unrosetta2_arm_src}/exec/spawn_actions.cpp")
  cider_add_arm_model_test(unrosetta2_socket_abi
    "${_unrosetta2_test_src}/socket_abi_test.cpp"
    "${CIDER_PORTS_DIR}/upstream/bsd/socket_abi.cpp")
  cider_add_arm_model_test(unrosetta2_socket_io_adapter
    "${_unrosetta2_test_src}/socket_io_adapter_test.cpp"
    "${CIDER_PORTS_DIR}/upstream/bsd/socket_io_adapter.cpp"
    "${CIDER_PORTS_DIR}/upstream/bsd/socket_abi.cpp")
  cider_add_arm_model_test(unrosetta2_surface_lifecycle
    "${_unrosetta2_test_src}/surface_lifecycle_test.cpp"
    "${_unrosetta2_arm_src}/gpu/surface_lifecycle.cpp")
  cider_add_arm_model_test(unrosetta2_synthetic_event_pipeline
    "${_unrosetta2_test_src}/synthetic_event_pipeline_test.cpp"
    "${_unrosetta2_arm_src}/threads/event_readiness_scan.cpp"
    "${_unrosetta2_arm_src}/threads/workloop_event_provider.cpp"
    "${_unrosetta2_arm_src}/threads/workloop_return_state.cpp"
    "${_unrosetta2_arm_src}/threads/workloop_worker_pool.cpp")
  cider_add_arm_model_test(unrosetta2_ulock_completion_abi
    "${_unrosetta2_test_src}/ulock_completion_abi_test.cpp")
  cider_add_arm_kernel_test(unrosetta2_volume_attr_integration cider_guest_vfs
    "${_unrosetta2_test_src}/volume_attr_integration_test.cpp"
    "${_unrosetta2_arm_src}/machine/volume_info.cpp")
  cider_add_arm_model_test(unrosetta2_volume_info
    "${_unrosetta2_test_src}/volume_info_test.cpp"
    "${_unrosetta2_arm_src}/machine/volume_info.cpp")
  cider_add_arm_kernel_test(unrosetta2_wait4_lifecycle_regression cider_ports_api
    "${_unrosetta2_test_src}/wait4_lifecycle_regression_test.cpp"
    "${_unrosetta2_arm_src}/threads/workloop_return_state.cpp")
  cider_add_arm_model_test(unrosetta2_workloop_event_provider
    "${_unrosetta2_test_src}/workloop_event_provider_test.cpp"
    "${_unrosetta2_arm_src}/threads/workloop_event_provider.cpp"
    "${_unrosetta2_arm_src}/threads/workloop_return_state.cpp")
  target_compile_definitions(unrosetta2_workloop_event_provider PRIVATE
    DEOWT_TEST_WORKLOOP_RETURN_PAIR=1)
  cider_add_arm_model_test(unrosetta2_workloop_return_state
    "${_unrosetta2_test_src}/workloop_return_state_test.cpp"
    "${_unrosetta2_arm_src}/threads/workloop_return_state.cpp")
  cider_add_arm_model_test(unrosetta2_workloop_sync
    "${_unrosetta2_test_src}/workloop_sync_test.cpp"
    "${_unrosetta2_arm_src}/threads/workloop_sync.cpp")
  cider_add_arm_model_test(unrosetta2_workloop_worker_pool
    "${_unrosetta2_test_src}/workloop_worker_pool_test.cpp"
    "${_unrosetta2_arm_src}/threads/workloop_worker_pool.cpp"
    "${_unrosetta2_arm_src}/threads/workloop_event_provider.cpp"
    "${_unrosetta2_arm_src}/threads/workloop_return_state.cpp")
  target_compile_definitions(unrosetta2_workloop_worker_pool PRIVATE
    DEOWT_TEST_WORKLOOP_POOL_PAIR=1)

  # Bounded six-thread scheduler stress against both real static runners.
  add_test(NAME cider_scheduler_stress
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/deowt_scheduler_stress.py"
            --runner $<TARGET_FILE:cider> --entry cider)
  set_tests_properties(cider_scheduler_stress PROPERTIES TIMEOUT 60)
  add_test(NAME unrosetta2_scheduler_stress
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/deowt_scheduler_stress.py"
            --runner $<TARGET_FILE:unrosetta2> --entry wrapper)
  set_tests_properties(unrosetta2_scheduler_stress PROPERTIES TIMEOUT 60)

  # Private ordinary USER/TIMER queue waits exercise the actual static
  # runner, including the delayed producer and descriptor/mapping lifetime.
  foreach(_entry IN ITEMS cider unrosetta2)
    if(_entry STREQUAL "cider")
      set(_queue_cli cider)
    else()
      set(_queue_cli wrapper)
    endif()
    add_test(NAME ${_entry}_ordinary_queue_lifecycle
      COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/deowt_queue_lifecycle.py"
              --runner $<TARGET_FILE:${_entry}> --entry ${_queue_cli} --repeat 2)
    add_test(NAME ${_entry}_ordinary_queue_edges
      COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/UnRosetta2/deowt_queue_edges.py"
              --runner $<TARGET_FILE:${_entry}> --entry ${_queue_cli})
    set_tests_properties(${_entry}_ordinary_queue_lifecycle ${_entry}_ordinary_queue_edges
      PROPERTIES TIMEOUT 60)
  endforeach()

  # CI suite labels used by .github/workflows/ports.yml. `ord` selects the
  # ordinary guest/regression tests (`ctest -L ord`); `disp` marks the synthetic
  # display surface-lifecycle model (`ctest -L disp`). The model also carries
  # `ord` so a full UnRosetta2 build runs it with the ordinary suite. Neither
  # label implies desktop acceptance.
  get_directory_property(_cider_unrosetta2_tests TESTS)
  if(_cider_unrosetta2_tests)
    set_tests_properties(${_cider_unrosetta2_tests} PROPERTIES LABELS "ord")
  endif()
  if(TEST unrosetta2_surface_lifecycle)
    set_tests_properties(unrosetta2_surface_lifecycle PROPERTIES LABELS "ord;disp")
  endif()
endif()

if(CIDER_UNROSETTA2_NATIVE_BRIDGE)
  add_subdirectory(../arch/arm64/native_bridge native_bridge)
  if(_native_loops)
    target_compile_definitions(cider_unrosetta2_core PRIVATE CIDER_DYNARMIC_NATIVE_LOOPS=1)
    target_link_libraries(cider_unrosetta2_core PRIVATE cider_arm64_native_bridge)
  endif()
endif()
