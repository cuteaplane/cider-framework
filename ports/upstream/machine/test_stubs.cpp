// SPDX-License-Identifier: GPL-3.0-or-later
//
// Test stubs for linking upstream kernel objects in standalone K4 tests.

#include <cstdarg>
#include <cstdio>
#include <cstdlib>

#include "log.h"

namespace idroid {

uint32_t g_log_mask = 0;
char g_log_only[256] = {};
char g_exe_path[1024] = {};

void logf(const char* /*fmt*/, ...) {}

[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  std::vfprintf(stderr, fmt, ap);
  va_end(ap);
  std::fputc('\n', stderr);
  std::abort();
}

}  // namespace idroid
