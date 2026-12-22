# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 2 task F: Linux audio (IDAU decode + SPSC ring +
# PipeWire/ALSA/null/file playback) and the `pcm` / `pipewire` / `alsa`
# verifiers.
#
# Standalone build (outside the repository build tree):
#   cmake -S ports/host/linux/audio -B /tmp/cider-p2f-build \
#         -DCMAKE_CXX_COMPILER=g++-15
#   cmake --build /tmp/cider-p2f-build -j4
#   ctest --test-dir /tmp/cider-p2f-build --output-on-failure
#
# Mounted build: add `host/linux/audio` to CIDER_VERIFIED_COMPONENT_DIRS in
# ports/CMakeLists.txt.  This file reuses CIDER_PORTS_DIR from that parent.
#
# PipeWire and ALSA are optional: each is compiled in only when its pkg-config
# module is found.  A host with neither still builds a complete null/file
# pipeline and the `pcm` test.

cmake_minimum_required(VERSION 3.22)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(cider_audio LANGUAGES CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  enable_testing()
endif()

find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)

# Repository root, four levels up from ports/host/linux/audio.
get_filename_component(CIDER_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../.." ABSOLUTE)
set(CIDER_AUDIO_TEST_DIR "${CIDER_REPO_ROOT}/tests/guest/cider-audio")

add_library(cider_audio_core STATIC
  idau_decoder.cpp
  audio_backend.cpp
  backend_paced.cpp
  backend_cli.cpp
  audio_link.cpp
)
target_include_directories(cider_audio_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(cider_audio_core PUBLIC cxx_std_20)
target_link_libraries(cider_audio_core PUBLIC Threads::Threads)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_audio_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

# --- Optional PipeWire backend -------------------------------------------------
pkg_check_modules(PIPEWIRE QUIET IMPORTED_TARGET libpipewire-0.3)
if(PIPEWIRE_FOUND)
  message(STATUS "cider-audio: PipeWire backend enabled (libpipewire-0.3 ${PIPEWIRE_VERSION})")
  target_sources(cider_audio_core PRIVATE backend_pipewire.cpp)
  target_link_libraries(cider_audio_core PUBLIC PkgConfig::PIPEWIRE)
  target_compile_definitions(cider_audio_core PUBLIC CIDER_HAVE_PIPEWIRE=1)
else()
  message(STATUS "cider-audio: PipeWire development files not found; backend disabled")
endif()

# --- Optional ALSA backend -----------------------------------------------------
pkg_check_modules(ALSA QUIET IMPORTED_TARGET alsa)
if(ALSA_FOUND)
  message(STATUS "cider-audio: ALSA backend enabled (alsa ${ALSA_VERSION})")
  target_sources(cider_audio_core PRIVATE backend_alsa.cpp)
  target_link_libraries(cider_audio_core PUBLIC PkgConfig::ALSA)
  target_compile_definitions(cider_audio_core PUBLIC CIDER_HAVE_ALSA=1)
else()
  message(STATUS "cider-audio: alsa development files not found; backend disabled")
endif()

# --- The player ----------------------------------------------------------------
add_executable(cider-audio-linux main.cpp)
target_link_libraries(cider-audio-linux PRIVATE cider_audio_core)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider-audio-linux PRIVATE -Wall -Wextra -Wpedantic)
endif()

# --- Verifiers -----------------------------------------------------------------
add_executable(cider_pcm_test "${CIDER_AUDIO_TEST_DIR}/pcm_test.cpp")
target_link_libraries(cider_pcm_test PRIVATE cider_audio_core)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cider_pcm_test PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(cider_pipewire_test "${CIDER_AUDIO_TEST_DIR}/pipewire_test.cpp")
target_link_libraries(cider_pipewire_test PRIVATE cider_audio_core)

add_executable(cider_alsa_test "${CIDER_AUDIO_TEST_DIR}/alsa_test.cpp")
target_link_libraries(cider_alsa_test PRIVATE cider_audio_core)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR OR CIDER_BUILD_TESTS)
  add_test(NAME pcm COMMAND cider_pcm_test)
  add_test(NAME pipewire COMMAND cider_pipewire_test)
  add_test(NAME alsa COMMAND cider_alsa_test)
  # A blocked backend is a legitimate outcome, not a test failure.
  set_tests_properties(pipewire alsa PROPERTIES SKIP_RETURN_CODE 77)
endif()
