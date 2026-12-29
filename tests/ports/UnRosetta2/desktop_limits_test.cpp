// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the translated desktop bootstrap under a typical login shell limit.
#include "fileport.h"
#include "path.h"
#include "runner/cli.h"
#include "upstream/boot/desktop_services.h"
#include "upstream/machine/platform_clock.h"

#include <algorithm>
#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <string>

int main() {
  namespace clock = cider::upstream::platform_clock;
  namespace boot = cider::upstream::boot;
  rlimit original{};
  assert(getrlimit(RLIMIT_NOFILE, &original) == 0);
  if (original.rlim_max <= idroid::fileport::kPrivate) return 77;
  const rlimit limited{1024, original.rlim_max};
  assert(setrlimit(RLIMIT_NOFILE, &limited) == 0);

  char root[] = "/tmp/cider-desktop-limits-XXXXXX";
  assert(mkdtemp(root));
  idroid::path::set_shm_parent(root);
  idroid::path::set_root(root);
  assert(clock::bind(clock::arm64_provider));
  std::string error;
  const bool ok = boot::init_translated_services(100, {}, {}, error);
  std::filesystem::remove_all(root);
  assert(ok);

  rlimit current{};
  assert(getrlimit(RLIMIT_NOFILE, &current) == 0);
  assert(current.rlim_cur >= std::min(original.rlim_max, idroid::fileport::kOpenFiles));
  // The first inherited fileport pair needs a real endpoint in the high range.
  assert(idroid::fileport::is_endpoint(idroid::fileport::kPrivate));
}
