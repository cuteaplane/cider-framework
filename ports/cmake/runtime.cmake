# SPDX-License-Identifier: GPL-3.0-or-later
# Only Cider's installed host programs belong in the runtime archive. In
# particular, Dynarmic registers its own SDK install rules via FetchContent.
set(_programs cider cider-audio-linux)
set(_panel headless)
if(TARGET cider-panel-wayland)
  list(APPEND _programs cider-panel-wayland)
  set(_panel wayland)
endif()
set(_backend intel)
if(CIDER_BUILD_UNROSETTA2)
  set(_backend "${CIDER_UNROSETTA2_BACKEND}")
endif()

install(TARGETS ${_programs} RUNTIME DESTINATION bin COMPONENT CiderRuntime)
install(FILES "${CIDER_REPO_ROOT}/LICENSE" DESTINATION share/licenses/cider COMPONENT CiderRuntime)
if(_backend STREQUAL "dynarmic")
  FetchContent_GetProperties(dynarmic SOURCE_DIR _dynarmic)
  set(_licenses share/licenses/cider/dynarmic)
  install(FILES "${_dynarmic}/LICENSE.txt" DESTINATION "${_licenses}" COMPONENT CiderRuntime)
  foreach(_lib fmt mcl robin-map zycore zydis)
    install(FILES "${_dynarmic}/externals/${_lib}/LICENSE"
      DESTINATION "${_licenses}/${_lib}" COMPONENT CiderRuntime)
  endforeach()
  install(FILES "${_dynarmic}/externals/xbyak/COPYRIGHT"
    DESTINATION "${_licenses}/xbyak" COMPONENT CiderRuntime)
endif()

# Keep host paths and environment variables out of the build record.
set(_revision "${CIDER_GIT_HASH}")
if(Git_FOUND AND NOT CIDER_GIT_HASH STREQUAL "dev")
  execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${CIDER_REPO_ROOT}" status
    --porcelain --untracked-files=normal OUTPUT_VARIABLE _changes RESULT_VARIABLE _status)
  if(_status OR _changes)
    string(APPEND _revision "-dirty")
  endif()
endif()
file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/cider-build-$<CONFIG>.txt" CONTENT
"revision=${_revision}
target=${CMAKE_SYSTEM_NAME}-${CMAKE_SYSTEM_PROCESSOR}
compiler=${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}
config=$<CONFIG>
backend=${_backend}
panel=${_panel}
")
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/cider-build-$<CONFIG>.txt"
  DESTINATION share/cider RENAME build.txt COMPONENT CiderRuntime)

# Configure a binary-only CPack project. Never archive a source or work tree.
configure_file("${CMAKE_CURRENT_LIST_DIR}/runtime-package.cmake.in"
  "${CMAKE_BINARY_DIR}/CiderRuntime.cmake" @ONLY)
add_custom_target(cider-package
  COMMAND "${CMAKE_CPACK_COMMAND}" --config CiderRuntime.cmake -C "$<CONFIG>"
  WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
  DEPENDS ${_programs} VERBATIM)

if(CIDER_BUILD_TESTS)
  add_test(NAME cider_runtime_install
    COMMAND "${Python3_EXECUTABLE}" -B "${CIDER_REPO_ROOT}/tests/ports/runtime_install.py"
            "${CMAKE_COMMAND}" "${CMAKE_BINARY_DIR}" "$<CONFIG>" ${_programs})
  set_tests_properties(cider_runtime_install PROPERTIES TIMEOUT 60)
  if(_backend STREQUAL "unicorn")
    # A locally installed Unicorn wheel lives outside the system loader path.
    get_filename_component(_unicorn_dir "${UNICORN_LIBRARY}" DIRECTORY)
    set_tests_properties(cider_runtime_install PROPERTIES
      ENVIRONMENT_MODIFICATION "LD_LIBRARY_PATH=path_list_prepend:${_unicorn_dir}")
  endif()
endif()
