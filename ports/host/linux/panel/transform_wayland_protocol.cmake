# SPDX-License-Identifier: GPL-3.0-or-later
#
# wayland-scanner emits C interface tables as `WL_PRIVATE const struct ...`.
# In C that has external linkage; in C++ a namespace-scope const object has
# internal linkage, so another translation unit that includes the generated
# client header would see an undefined `xdg_*_interface`.  Rewrite those
# definitions with `extern const struct ...` so a C++ translation unit exports
# them.  The rest of wayland-scanner's output is valid C++.

if(NOT DEFINED INPUT OR NOT DEFINED OUTPUT)
  message(FATAL_ERROR "transform_wayland_protocol.cmake requires INPUT and OUTPUT")
endif()

file(READ "${INPUT}" content)
string(REPLACE
  "WL_PRIVATE const struct wl_interface"
  "extern const struct wl_interface"
  content "${content}"
)
file(WRITE "${OUTPUT}" "${content}")
