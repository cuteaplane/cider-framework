// SPDX-License-Identifier: GPL-3.0-or-later
//
// K4 unit test: exercise the real upstream kernel/mig.cpp MIG handlers for
// host_page_size (MIG 202) and host_info (MIG 200) on x86_64.
//
// mig.cpp has many sibling handlers referencing the rest of the kernel; this
// focused test links it with unresolved sibling symbols ignored and only enters
// the self-contained host_info / host_page_size paths.

#include <cstdint>
#include <cstdio>
#include <cstring>

#include "mig.h"
#include "trap.h"
#include "upstream/machine/machine_abi.h"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

uint64_t call_host(int32_t id, const void* data, uint32_t data_size,
                   uint8_t* out, uint32_t cap, uint32_t* out_size) {
  idroid::mig::Request rq{};
  rq.id = static_cast<uint32_t>(id);
  rq.size = 24 + (data_size ? data_size + 8 : 0);
  static const uint8_t kEmpty[1] = {0};
  rq.body = reinterpret_cast<const uint8_t*>(data ? data : kEmpty);
  rq.data = reinterpret_cast<const uint8_t*>(data ? data : kEmpty);
  rq.data_size = data_size;
  uint64_t notifier = 0;
  idroid::trap::Ctx c{};
  return idroid::mig::serve(c, idroid::mig::Kobj::kHost, rq, out, cap,
                            out_size, &notifier);
}

void test_host_page_size() {
  uint8_t out[128] = {};
  uint32_t out_size = 0;
  const uint64_t rc = call_host(202 /* MIG_host_page_size */, nullptr, 0,
                                out, sizeof out, &out_size);
  uint64_t ps = 0;
  if (out_size >= 44) {
    std::memcpy(&ps, out + 36, sizeof ps);  // 24 header + 8 NDR + 4 ret
  }
  check(rc == 0, "MIG 202 serve returns 0");
  check(out_size == 44, "MIG 202 reply size 44");
  check(ps == 4096, "MIG 202 host_page_size == 4096");
  check(ps == idroid::machine::kGuestPageSize,
        "MIG 202 agrees with machine ABI page size");
}

void test_host_basic_info() {
  struct {
    int32_t flavor;
    uint32_t count;
  } req{1 /* HOST_BASIC_INFO */, 12};
  uint8_t out[256] = {};
  uint32_t out_size = 0;
  const uint64_t rc = call_host(200 /* MIG_host_info */, &req, sizeof req,
                                out, sizeof out, &out_size);
  uint32_t got = 0;
  int32_t info[12] = {};
  if (out_size >= 40 + sizeof info) {
    std::memcpy(&got, out + 36, 4);  // 24 header + 8 NDR + 4 ret
    std::memcpy(info, out + 40, sizeof info);
  }
  check(rc == 0, "MIG 200 host_info returns 0");
  check(got == 12, "MIG 200 HOST_BASIC_INFO count 12");
  check(static_cast<uint32_t>(info[3]) == 0x01000007u,
        "HOST_BASIC_INFO cpu_type == CPU_TYPE_X86_64");
  check(static_cast<uint32_t>(info[4]) == 3u,
        "HOST_BASIC_INFO cpu_subtype == CPU_SUBTYPE_X86_64_ALL");
  check(static_cast<uint32_t>(info[3]) == idroid::machine::kCpuType,
        "HOST_BASIC_INFO cpu_type agrees with machine ABI");
  check(static_cast<uint32_t>(info[4]) == idroid::machine::kCpuSubtype,
        "HOST_BASIC_INFO cpu_subtype agrees with machine ABI");
}

}  // namespace

int main() {
  test_host_page_size();
  test_host_basic_info();
  if (g_failures != 0) {
    std::fprintf(stderr, "k4_mig_abi_test: %d failure(s)\n", g_failures);
    return 1;
  }
  std::printf("k4_mig_abi_test: all checks passed\n");
  return 0;
}
