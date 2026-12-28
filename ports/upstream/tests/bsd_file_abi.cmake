# SPDX-License-Identifier: GPL-3.0-or-later
#
# Architecture-neutral service/ABI tests used in both the normal ports
# build and standalone G3. No ARM backend or kernel implementation linked.
foreach(_test IN ITEMS bsd_file_abi_test bsd_descriptor_test guest_memory_test
                       darwin_signal_state_test pthread_start_abi_test bsd_wall_clock_test
                       guest_thread_directory_test image_geometry_test ulock_completion_abi_test
                       guest_memory_provider_test)
  if(NOT TARGET ${_test})
    add_executable(${_test} "${CMAKE_CURRENT_LIST_DIR}/${_test}.cpp")
    target_include_directories(${_test} PRIVATE "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
    target_compile_features(${_test} PRIVATE cxx_std_20)
    # Tests use assert; keep the assertions in Release and RelWithDebInfo.
    target_compile_options(${_test} PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
    if(_test STREQUAL "guest_memory_provider_test")
      find_package(Threads REQUIRED)
      target_link_libraries(${_test} PRIVATE Threads::Threads)
    endif()
    add_test(NAME ${_test} COMMAND ${_test})
  endif()
endforeach()


# Host-owned shared data capability, independent of any guest CPU engine.
# Only this synthetic fixture and the optional translated VM link its archive.
if(NOT TARGET cider_host_shared_buffer_test)
  include("${CIDER_PORTS_DIR}/host/linux/vm/host_shared_buffer.cmake")
  add_executable(cider_host_shared_buffer_test "${CMAKE_CURRENT_LIST_DIR}/host_shared_buffer_test.cpp")
  target_link_libraries(cider_host_shared_buffer_test PRIVATE cider_host_shared_buffer)
  target_compile_features(cider_host_shared_buffer_test PRIVATE cxx_std_20)
  target_compile_options(cider_host_shared_buffer_test PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
  add_test(NAME cider_host_shared_buffer COMMAND cider_host_shared_buffer_test)
  set_tests_properties(cider_host_shared_buffer PROPERTIES TIMEOUT 30 SKIP_RETURN_CODE 77)
endif()

# Native provider integration uses the same production sparse VM library, on
# anonymous synthetic mappings only. No backend or kernel objects are needed.
if(TARGET cider_host_linux_vm AND NOT TARGET native_guest_access_test)
  add_executable(native_guest_access_test "${CMAKE_CURRENT_LIST_DIR}/native_guest_access_test.cpp")
  target_include_directories(native_guest_access_test PRIVATE "${CIDER_PORTS_DIR}")
  target_link_libraries(native_guest_access_test PRIVATE cider_host_linux_vm)
  target_compile_features(native_guest_access_test PRIVATE cxx_std_20)
  target_compile_options(native_guest_access_test PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
  add_test(NAME native_guest_access_test COMMAND native_guest_access_test)
endif()

# Compare the real kernel's Darwin errno/open-flag converter, reusing the
# already-compiled canonical kernel objects. Never compile darwin.cpp twice
# or require an ARM engine for this shared synthetic adapter check.
if(CIDER_UPSTREAM_MOUNT_ADAPTERS AND TARGET cider_upstream_kernel_objs
    AND NOT TARGET bsd_host_result_test)
  find_package(Threads REQUIRED)
  add_executable(bsd_host_result_test "${CMAKE_CURRENT_LIST_DIR}/bsd_host_result_test.cpp")
  target_sources(bsd_host_result_test PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
  target_include_directories(bsd_host_result_test PRIVATE "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
  target_link_libraries(bsd_host_result_test PRIVATE cider_kernel_adapters cider_runner_cli Threads::Threads)
  target_compile_features(bsd_host_result_test PRIVATE cxx_std_20)
  target_compile_options(bsd_host_result_test PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
  add_test(NAME bsd_host_result_test COMMAND bsd_host_result_test)
endif()

# The common guest-scoped VFS implementation has no CPU-backend dependency.
# Link the very same library used by the ARM runner plus existing production
# Darwin/FD objects. This is a synthetic VFS test, not native BSD dispatch.
if(CIDER_UPSTREAM_MOUNT_ADAPTERS AND TARGET cider_upstream_kernel_objs
    AND NOT TARGET guest_vfs_test)
  include("${CIDER_PORTS_DIR}/upstream/bsd/guest_vfs.cmake")
  find_package(Threads REQUIRED)
  add_executable(guest_vfs_test "${CMAKE_CURRENT_LIST_DIR}/guest_vfs_test.cpp")
  target_sources(guest_vfs_test PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
  target_include_directories(guest_vfs_test PRIVATE "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
  target_link_libraries(guest_vfs_test PRIVATE cider_guest_vfs cider_kernel_adapters cider_runner_cli Threads::Threads)
  target_compile_features(guest_vfs_test PRIVATE cxx_std_20)
  target_compile_options(guest_vfs_test PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
  add_test(NAME guest_vfs_test COMMAND guest_vfs_test)
endif()

# Synthetic Mach-O signatures exercise XML, binary-plist, and DER entitlement
# parsing plus the F_CHECK_LV Team ID policy without Apple-proprietary fixtures.
if(CIDER_UPSTREAM_MOUNT_ADAPTERS AND TARGET cider_upstream_kernel_objs
    AND NOT TARGET darwin_codesign_test)
  include("${CIDER_PORTS_DIR}/upstream/bsd/guest_vfs.cmake")
  add_executable(darwin_codesign_test "${CMAKE_CURRENT_LIST_DIR}/darwin_codesign_test.cpp")
  target_sources(darwin_codesign_test PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
  target_include_directories(darwin_codesign_test PRIVATE "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
  target_link_libraries(darwin_codesign_test PRIVATE cider_guest_vfs cider_kernel_adapters cider_runner_cli Threads::Threads)
  target_compile_features(darwin_codesign_test PRIVATE cxx_std_20)
  target_compile_options(darwin_codesign_test PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
  add_test(NAME darwin_codesign_test COMMAND darwin_codesign_test)
endif()

# One ordinary guest BSD service library, used by the translated runner and
# the synthetic isolated-profile test. Native production dispatch remains in
# the existing kernel/A4 model; tests reuse its already-compiled objects.
if(CIDER_UPSTREAM_MOUNT_ADAPTERS AND TARGET cider_upstream_kernel_objs
    AND NOT TARGET guest_service_test)
  include("${CIDER_PORTS_DIR}/upstream/bsd/guest_bsd.cmake")
  find_package(Threads REQUIRED)
  add_executable(guest_service_test "${CMAKE_CURRENT_LIST_DIR}/guest_service_test.cpp")
  target_sources(guest_service_test PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
  target_include_directories(guest_service_test PRIVATE "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
  target_link_libraries(guest_service_test PRIVATE cider_guest_bsd cider_kernel_adapters cider_runner_cli Threads::Threads)
  target_compile_features(guest_service_test PRIVATE cxx_std_20)
  target_compile_options(guest_service_test PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
  add_test(NAME guest_service_test COMMAND guest_service_test)
endif()

# Real scalar kernel IPC/MIG over synthetic non-identity guest memory.
# Reuse the canonical upstream kernel objects; no ARM backend, host GPU or
# system image is needed. The test fixture deliberately uses exceptions.
if(CIDER_UPSTREAM_MOUNT_ADAPTERS AND TARGET cider_upstream_kernel_objs
    AND NOT TARGET guest_provider_ipc_test)
  find_package(Threads REQUIRED)
  add_executable(guest_provider_ipc_test "${CMAKE_CURRENT_LIST_DIR}/services/guest_provider_ipc_test.cpp")
  target_sources(guest_provider_ipc_test PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
  target_include_directories(guest_provider_ipc_test PRIVATE "${CIDER_REPO_ROOT}/kernel" "${CIDER_PORTS_DIR}")
  target_link_libraries(guest_provider_ipc_test PRIVATE cider_kernel_adapters cider_runner_cli Threads::Threads)
  target_compile_features(guest_provider_ipc_test PRIVATE cxx_std_20)
  target_compile_options(guest_provider_ipc_test PRIVATE -UNDEBUG -Wall -Wextra -Wno-unused-parameter)
  add_test(NAME guest_provider_ipc_test COMMAND guest_provider_ipc_test)
  set_tests_properties(guest_provider_ipc_test PROPERTIES TIMEOUT 60)
endif()
