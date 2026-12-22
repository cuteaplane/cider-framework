// SPDX-License-Identifier: GPL-3.0-or-later
//
// K4 unit test: the x86_64 product sysctl entries in kernel/bsd_sysctl.cpp
// (hw.model/product/target/targettype and the jetsam product type) must all
// come from the configured Intel platform profile through the B3 bridge, not
// from a hardcoded Apple Silicon target codename.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#include "arch/x86_64/machine/sysctl.h"
#include "trap.h"

namespace idroid::trap {
Sys sysctlbyname(Ctx& c, const uint64_t* a);
}

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

std::string query(const char* name) {
  char buf[128] = {};
  uint64_t len = sizeof buf;
  uint64_t a[6] = {reinterpret_cast<uint64_t>(name), std::strlen(name),
                   reinterpret_cast<uint64_t>(buf),
                   reinterpret_cast<uint64_t>(&len), 0, 0};
  idroid::trap::Ctx ctx{};
  if (idroid::trap::sysctlbyname(ctx, a).err != 0) return "<errno>";
  return len == 0 ? std::string() : std::string(buf, len - 1);
}

bool is(const char* name, const char* want) {
  const std::string got = query(name);
  if (got != want) {
    std::fprintf(stderr, "sysctl %s = %s, want %s\n", name, got.c_str(), want);
    return false;
  }
  return true;
}

void test_profile_product_sysctls() {
  namespace machine = cider::arch::x86_64::machine;

  machine::set_platform_identity("MacPro7,1", "MacPro7,1", "Mac");
  check(is("hw.model", "MacPro7,1"), "x86_64 hw.model uses profile model");
  check(is("hw.product", "MacPro7,1"), "x86_64 hw.product uses profile product");
  check(is("hw.target", "MacPro7,1"), "x86_64 hw.target uses profile model");
  check(is("hw.targettype", "Mac"), "x86_64 hw.targettype uses profile target-type");
  check(is("hw.jetsam_properties_product_type", "Mac"),
        "x86_64 hw.jetsam_properties_product_type uses profile target-type");

  machine::set_platform_identity("MacBookPro16,2", "MacBookPro16,2", "Mac");
  check(is("hw.model", "MacBookPro16,2"), "default profile hw.model");
  check(is("hw.targettype", "Mac"), "default profile hw.targettype");
  check(is("hw.jetsam_properties_product_type", "Mac"),
        "default profile jetsam product type");

  machine::set_platform_identity("", "", "");
}

}  // namespace

int main() {
  test_profile_product_sysctls();
  if (g_failures != 0) {
    std::fprintf(stderr, "k4_sysctl_profile_test: %d failure(s)\n", g_failures);
    return 1;
  }
  std::printf("k4_sysctl_profile_test: all checks passed\n");
  return 0;
}
