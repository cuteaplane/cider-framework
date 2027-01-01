# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework upstream kernel integration build entry (K0).
# Mounted by ports/CMakeLists.txt. Compiles the selected upstream
# kernel/*.cpp files in place from ${CIDER_REPO_ROOT}/kernel (never copies
# implementation files under ports/).

find_package(Threads REQUIRED)
find_package(Git QUIET)

set(CIDER_UPSTREAM_KERNEL_DIR "${CIDER_REPO_ROOT}/kernel")
set(CIDER_UPSTREAM_MANIFEST_JSON
  "${CMAKE_CURRENT_SOURCE_DIR}/manifest/upstream_manifest.json")

# Compiled in place, in upstream CMakeLists.txt order.
set(CIDER_KERNEL_SOURCES
  log.cpp
  darwin.cpp
  diskimage.cpp
  cred.cpp
  path.cpp
  device_id.cpp
  rlimit.cpp
  identity.cpp
  bsd.cpp
  bsd_aio.cpp
  bsd_lock.cpp
  bsd_fd.cpp
  bsd_sysctl.cpp
  bsd_proc.cpp
  bsd_fs.cpp
  sysv_sem.cpp
  sysv_shm.cpp
  bsd_net.cpp
  bsd_if.cpp
  bsd_misc.cpp
  fileport.cpp
  fsevents.cpp
  codesign.cpp
  mach.cpp
  mig.cpp
  ipc.cpp
  kcdata.cpp
  iosurface.cpp
  scaler.cpp
  gpu.cpp
  shm.cpp
  sandbox.cpp
  sem.cpp
  proc.cpp
  memobj.cpp
  iokit.cpp
  battery.cpp
  cellular.cpp
  bluetooth.cpp
  bluetooth_audio.cpp
  sensors.cpp
  torch.cpp
  wifi.cpp
  hostlink.cpp
  kevent.cpp
)

set(CIDER_KERNEL_SOURCE_PATHS ${CIDER_KERNEL_SOURCES})
list(TRANSFORM CIDER_KERNEL_SOURCE_PATHS PREPEND "${CIDER_UPSTREAM_KERNEL_DIR}/")

foreach(_src IN LISTS CIDER_KERNEL_SOURCE_PATHS)
  if(NOT EXISTS "${_src}")
    message(FATAL_ERROR "Cider upstream: missing kernel source ${_src}")
  endif()
endforeach()

# --- Manifest consistency and configure-time provenance report ---
if(NOT EXISTS "${CIDER_UPSTREAM_MANIFEST_JSON}")
  message(FATAL_ERROR
    "Cider upstream: missing manifest ${CIDER_UPSTREAM_MANIFEST_JSON}")
endif()
file(READ "${CIDER_UPSTREAM_MANIFEST_JSON}" _manifest_json)
string(JSON _manifest_sources_len ERROR_VARIABLE _manifest_err
  LENGTH "${_manifest_json}" sources)
if(_manifest_err)
  message(FATAL_ERROR "Cider upstream: invalid manifest JSON: ${_manifest_err}")
endif()
list(LENGTH CIDER_KERNEL_SOURCES _expected_sources_len)
if(NOT _manifest_sources_len EQUAL _expected_sources_len)
  message(FATAL_ERROR
    "Cider upstream: manifest must list ${_expected_sources_len} sources, got ${_manifest_sources_len}")
endif()
string(JSON _upstream_commit GET "${_manifest_json}" upstream_commit)
string(JSON _upstream_tree GET "${_manifest_json}" upstream_kernel_tree)

set(_manifest_names)
set(_report_lines "")
set(_report_sources "")
set(_identical_count 0)
math(EXPR _last_index "${_manifest_sources_len} - 1")
foreach(_i RANGE 0 ${_last_index})
  string(JSON _name GET "${_manifest_json}" sources ${_i} name)
  string(JSON _relpath GET "${_manifest_json}" sources ${_i} path)
  string(JSON _class GET "${_manifest_json}" sources ${_i} classification)
  string(JSON _owner GET "${_manifest_json}" sources ${_i} owner)
  string(JSON _up_hash GET "${_manifest_json}" sources ${_i} upstream_blob_sha1)
  list(APPEND _manifest_names "${_name}")

  set(_abs "${CIDER_REPO_ROOT}/${_relpath}")
  if(NOT EXISTS "${_abs}")
    message(FATAL_ERROR "Cider upstream: manifest source missing: ${_abs}")
  endif()
  set(_actual_hash "")
  if(GIT_EXECUTABLE)
    execute_process(
      COMMAND "${GIT_EXECUTABLE}" -C "${CIDER_REPO_ROOT}" hash-object "${_abs}"
      OUTPUT_VARIABLE _actual_hash
      OUTPUT_STRIP_TRAILING_WHITESPACE
      ERROR_QUIET
      RESULT_VARIABLE _hash_rc
    )
    if(NOT _hash_rc EQUAL 0)
      set(_actual_hash "")
    endif()
  endif()
  if(_actual_hash STREQUAL "")
    # Fallback only when git is unavailable; git blob SHA-1 is authoritative.
    file(SHA1 "${_abs}" _actual_hash)
  endif()
  if(_actual_hash STREQUAL _up_hash)
    set(_identical_json "true")
    math(EXPR _identical_count "${_identical_count} + 1")
  else()
    set(_identical_json "false")
  endif()

  string(APPEND _report_lines
    "${_name}\t${_class}\t${_owner}\t${_up_hash}\t${_actual_hash}\t${_identical_json}\t${_abs}\n")
  if(_report_sources STREQUAL "")
    string(APPEND _report_sources "    {\n")
  else()
    string(APPEND _report_sources ",\n    {\n")
  endif()
  string(APPEND _report_sources "      \"name\": \"${_name}\",\n")
  string(APPEND _report_sources "      \"path\": \"${_abs}\",\n")
  string(APPEND _report_sources "      \"classification\": \"${_class}\",\n")
  string(APPEND _report_sources "      \"owner\": \"${_owner}\",\n")
  string(APPEND _report_sources "      \"upstream_blob_sha1\": \"${_up_hash}\",\n")
  string(APPEND _report_sources "      \"downstream_blob_sha1\": \"${_actual_hash}\",\n")
  string(APPEND _report_sources "      \"byte_identical\": ${_identical_json}\n")
  string(APPEND _report_sources "    }")
endforeach()

set(_cmake_names_sorted ${CIDER_KERNEL_SOURCES})
list(SORT _cmake_names_sorted)
set(_manifest_names_sorted ${_manifest_names})
list(SORT _manifest_names_sorted)
if(NOT "${_cmake_names_sorted}" STREQUAL "${_manifest_names_sorted}")
  message(FATAL_ERROR
    "Cider upstream: CIDER_KERNEL_SOURCES does not match manifest source list")
endif()

set(_report_txt "${CMAKE_CURRENT_BINARY_DIR}/cider-upstream-sources.txt")
file(WRITE "${_report_txt}"
  "# Cider upstream kernel source provenance report\n"
  "# target=cider_upstream_kernel_objs\n"
  "# upstream_commit=${_upstream_commit}\n"
  "# upstream_kernel_tree=${_upstream_tree}\n"
  "# source_count=${_manifest_sources_len}\n"
  "# byte_identical_count=${_identical_count}\n"
  "# name\tclassification\towner\tupstream_blob_sha1\tdownstream_blob_sha1\tbyte_identical\tpath\n"
  "${_report_lines}")

set(_report_json "${CMAKE_CURRENT_BINARY_DIR}/cider-upstream-sources.json")
file(WRITE "${_report_json}"
  "{\n"
  "  \"target\": \"cider_upstream_kernel_objs\",\n"
  "  \"upstream_commit\": \"${_upstream_commit}\",\n"
  "  \"upstream_kernel_tree\": \"${_upstream_tree}\",\n"
  "  \"source_count\": ${_manifest_sources_len},\n"
  "  \"byte_identical_count\": ${_identical_count},\n"
  "  \"sources\": [\n"
  "${_report_sources}\n"
  "  ]\n"
  "}\n")

message(STATUS
  "Cider upstream: ${_manifest_sources_len} kernel sources, "
  "${_identical_count} byte-identical to upstream ${_upstream_commit}; "
  "report ${_report_txt}")

# --- Direct in-place upstream kernel object target ---
# Built by default: the production `cider` runner links these objects plus
# the K1-K7 adapters. No legacy bridge target is part of the default build.
add_library(cider_upstream_kernel_objs OBJECT ${CIDER_KERNEL_SOURCE_PATHS})
set_target_properties(cider_upstream_kernel_objs PROPERTIES
  CXX_EXTENSIONS ON
)
# Full Cider builds link the display MIG adapter as a static archive; strong
# references in kernel/mig.cpp keep the adapter member in the link. Standalone
# Android/Docker kernels leave this undefined and use weak references.
target_compile_definitions(cider_upstream_kernel_objs PRIVATE CIDER_FULL_DISPLAY_MIG=1)
if(CIDER_BUILD_UNROSETTA2)
  set_property(SOURCE
    "${CIDER_UPSTREAM_KERNEL_DIR}/gpu.cpp" "${CIDER_UPSTREAM_KERNEL_DIR}/iosurface.cpp"
    "${CIDER_UPSTREAM_KERNEL_DIR}/iokit.cpp" APPEND PROPERTY COMPILE_DEFINITIONS CIDER_TRANSLATED_DISPLAY=1)
endif()
target_include_directories(cider_upstream_kernel_objs PRIVATE
  "${CIDER_UPSTREAM_KERNEL_DIR}")
target_compile_features(cider_upstream_kernel_objs PRIVATE cxx_std_20)
target_compile_options(cider_upstream_kernel_objs PRIVATE
  -fno-exceptions
  -fno-rtti
  -Wall
  -Wextra
  -Wno-unused-parameter
)

# --- Optional K1-K7 adapter mount points ---
# Each worker owns ports/upstream/<module>/ and may add a CMakeLists.txt that
# defines a target. Adapter targets are aggregated into cider_kernel_adapters
# either via GLOBAL property CIDER_KERNEL_ADAPTER_TARGETS (preferred) or the
# conventional target name cider_upstream_<module>.
#
# Default ON: the production `cider` runner links the upstream kernel objects
# with the K1-K7 adapters. Standalone adapter builds (e.g. one K module) still
# override this to OFF when they only want their own library target.
option(CIDER_UPSTREAM_MOUNT_ADAPTERS
  "Mount K1-K7 adapter subdirectories into the main Cider build" ON)

add_library(cider_kernel_adapters INTERFACE)
target_include_directories(cider_kernel_adapters INTERFACE
  "${CIDER_PORTS_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}"
)
target_compile_features(cider_kernel_adapters INTERFACE cxx_std_20)
# memobj is linked in both the Intel and translated runners.
include("${CIDER_PORTS_DIR}/host/linux/vm/host_shared_buffer.cmake")
target_link_libraries(cider_kernel_adapters INTERFACE cider_host_shared_buffer)

set(CIDER_UPSTREAM_OPTIONAL_ADAPTER_DIRS
  dispatch
  signal
  memory
  machine
  loader
  threads
  devices
)

if(CIDER_UPSTREAM_MOUNT_ADAPTERS)
  set(CIDER_UPSTREAM_MOUNTED ON)
  foreach(_adapter_dir IN LISTS CIDER_UPSTREAM_OPTIONAL_ADAPTER_DIRS)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${_adapter_dir}/CMakeLists.txt")
      add_subdirectory(
        "${CMAKE_CURRENT_SOURCE_DIR}/${_adapter_dir}"
        "${CMAKE_CURRENT_BINARY_DIR}/${_adapter_dir}")
      message(STATUS "Cider upstream: mounted adapter ${_adapter_dir}")
    endif()
  endforeach()
  unset(CIDER_UPSTREAM_MOUNTED)
endif()

get_property(_prop_adapter_targets GLOBAL PROPERTY CIDER_KERNEL_ADAPTER_TARGETS)
set(_adapter_targets)
foreach(_adapter_dir IN LISTS CIDER_UPSTREAM_OPTIONAL_ADAPTER_DIRS)
  if(TARGET cider_upstream_${_adapter_dir})
    list(APPEND _adapter_targets "cider_upstream_${_adapter_dir}")
  endif()
endforeach()
if(_prop_adapter_targets)
  list(APPEND _adapter_targets ${_prop_adapter_targets})
endif()
if(_adapter_targets)
  list(REMOVE_DUPLICATES _adapter_targets)
  foreach(_adapter_target IN LISTS _adapter_targets)
    if(TARGET "${_adapter_target}")
      target_link_libraries(cider_kernel_adapters INTERFACE "${_adapter_target}")
      message(STATUS "Cider upstream: adapter target ${_adapter_target}")
    else()
      message(WARNING
        "Cider upstream: listed adapter target '${_adapter_target}' does not exist")
    endif()
  endforeach()
endif()

if(CIDER_BUILD_TESTS)
  add_executable(hybrid_cpu_test boot/hybrid_cpu_test.cpp)
  target_include_directories(hybrid_cpu_test PRIVATE "${CIDER_UPSTREAM_KERNEL_DIR}")
  target_compile_features(hybrid_cpu_test PRIVATE cxx_std_20)
  target_compile_options(hybrid_cpu_test PRIVATE -UNDEBUG)
  add_test(NAME hybrid_cpu_test COMMAND hybrid_cpu_test)
endif()

# --- Host boot executable (default production target) ---
# `cider` directly links the upstream kernel objects + K1-K7 adapters and
# never links the legacy B5/D3/D4/minimal bridge or cider_runner_core.
add_executable(cider
  boot/main.cpp
  boot/upstream_boot.cpp
)
target_sources(cider PRIVATE $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
add_dependencies(cider cider_upstream_kernel_objs)
target_link_libraries(cider PRIVATE
  cider_kernel_adapters
  cider_runner_cli
  Threads::Threads
)
if(TARGET cider_sud)
  target_link_libraries(cider PRIVATE cider_sud)
endif()
if(TARGET cider_arch_x86_64_tsd)
  target_link_libraries(cider PRIVATE cider_arch_x86_64_tsd)
endif()
target_include_directories(cider PRIVATE
  "${CIDER_PORTS_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CIDER_UPSTREAM_KERNEL_DIR}"
)
target_compile_features(cider PRIVATE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider PRIVATE -Wall -Wextra -Wpedantic)
endif()
target_link_options(cider PRIVATE
  "-Wl,-Map,${CMAKE_CURRENT_BINARY_DIR}/cider.map")

# Without the adapters the kernel objects alone cannot link, so keep the
# executable out of the default `all` target for G1-style kernel-only builds.
if(NOT CIDER_UPSTREAM_MOUNT_ADAPTERS)
  set_target_properties(cider PROPERTIES EXCLUDE_FROM_ALL TRUE)
endif()

# Backward-compatible target name used by existing G1/G2 audit scripts.
add_custom_target(cider-upstream DEPENDS cider)
