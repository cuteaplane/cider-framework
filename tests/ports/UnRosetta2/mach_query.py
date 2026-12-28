#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-only MIG method/payload checks. No guest image, port or backend required."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile

from darwin_info_build import darwin_info_inputs

ROOT = Path(__file__).resolve().parents[3]
DISPATCH = ROOT / "ports" / "arch" / "arm64" / "dispatch"

HARNESS = r"""
#include "arch/arm64/dispatch/mach_query.h"
#include "upstream/dispatch/mig_query.h"
#include "arch/arm64/machine/darwin_info.h"
#include "mig.h"
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>
#include <thread>

using idroid::mig::Kobj;
using idroid::mig::ReplySpec;
using idroid::mig::Request;
using cider::upstream::dispatch::mig_query::try_host_kernel_version;
using cider::upstream::dispatch::mig_query::try_host_page_size;
using cider::upstream::dispatch::mig_query::try_host_preferred_arch;
using cider::api::ArchSlice;
using cider::api::mig::HostInfoProvider;
using cider::api::mig::ScopedHostInfoProvider;
namespace uq = cider::unrosetta2::mach_query;

namespace di = cider::unrosetta2::darwin_info;

#ifdef TEST_PROVIDER_FAILURES
static int mode;
int di::sysctlbyname(const char* name, void* out, size_t* size, const void* in, size_t inlen,
                     cider::api::ArchSlice slice) {
  (void)slice;
  assert(std::strcmp(name, "kern.version") == 0 && out && *size == 512 && !in && !inlen);
  char* bytes = static_cast<char*>(out);
  switch (mode) {
    case 0: return 5;                           // metadata unavailable
    case 1: *size = 0; return 0;                // nothing returned
    case 2: *size = 513; return 0;              // inconsistent claimed size
    case 3: std::memcpy(out, "abc", 3); *size = 3; return 0;
    case 4: std::memcpy(out, "a\0b", 4); *size = 4; return 0;
    case 5: std::memset(out, 'x', 511); bytes[511] = 0; return 0;
    default: assert(false); return 5;
  }
}
#endif

bool test_provider(const void* context, char* out, uint32_t capacity,
                   uint32_t& length) noexcept {
  const char* text = static_cast<const char*>(context);
  const size_t bytes = std::strlen(text) + 1;
  if (bytes > capacity) return false;
  std::memcpy(out, text, bytes);
  length = static_cast<uint32_t>(bytes);
  return true;
}

void expect_unhandled(const Request& request) {
  ReplySpec reply;
  reply.ret = 99; reply.payload = {0x7f}; reply.ports = {7};
  assert(!try_host_kernel_version(Kobj::kHost, request, reply));
  assert(reply.ret == 99 && reply.payload == std::vector<uint8_t>{0x7f} &&
         reply.ports == std::vector<uint32_t>{7});
}

void verify_scopes(const Request& request) {
  // No registration in the native dispatch path; no interception either.
  expect_unhandled(request);
  auto make_provider = [](const char* text) {
    HostInfoProvider provider;
    provider.context = text;
    provider.kernel_version = test_provider;
    return provider;
  };
  auto verify_text = [&](const char* expected) {
    ReplySpec reply;
    assert(try_host_kernel_version(Kobj::kHost, request, reply));
    assert(reply.ret == 0);
    const size_t len = std::strlen(expected) + 1;
    assert(reply.payload.size() == 8 + (len + 3) / 4 * 4);
    assert(std::memcmp(reply.payload.data() + 8, expected, len) == 0);
  };
  {
    const ScopedHostInfoProvider guest_a(make_provider("synthetic profile A"));
    verify_text("synthetic profile A");
    {
      const ScopedHostInfoProvider guest_b(make_provider("synthetic profile B"));
      verify_text("synthetic profile B");
    }
    verify_text("synthetic profile A");
    {
      const ScopedHostInfoProvider no_profile({});
      expect_unhandled(request);
    }
    auto incompatible = make_provider("unknown contract");
    ++incompatible.contract_version;
    {
      const ScopedHostInfoProvider bad_scope(incompatible);
      expect_unhandled(request);
    }
    verify_text("synthetic profile A");
    // A separate host thread cannot inherit the active guest's metadata.
    std::thread other([&] {
      expect_unhandled(request);
      {
        const ScopedHostInfoProvider scoped(make_provider("another thread"));
        verify_text("another thread");
      }
      expect_unhandled(request);
    });
    verify_text("synthetic profile A");
    other.join();
  }
  expect_unhandled(request);
}

void verify_page_size_queries(Request request) {
  request.id = 202;
  auto make_provider = [](uint64_t page_size) {
    HostInfoProvider provider;
    provider.page_size = page_size;
    return provider;
  };
  auto expect_native_fallback = [&] {
    ReplySpec reply;
    reply.ret = 99; reply.payload = {0x7f}; reply.ports = {7};
    assert(!try_host_page_size(Kobj::kHost, request, reply));
    assert(reply.ret == 99 && reply.payload == std::vector<uint8_t>{0x7f} &&
           reply.ports == std::vector<uint32_t>{7});
  };
  auto check_page = [&](uint64_t size) {
    for (auto kind : {Kobj::kHost, Kobj::kHostPriv}) {
      ReplySpec reply;
      assert(try_host_page_size(kind, request, reply));
      assert(reply.ret == 0 && reply.payload.size() == 8);
      uint64_t decoded = 0;
      for (unsigned i = 0; i < 8; ++i)
        decoded |= uint64_t{reply.payload[i]} << (8*i);
      assert(decoded == size);
      assert(reply.ports.empty() && !reply.has_ool && !reply.ool &&
             !reply.reply_notifier && !reply.method.written);
    }
  };
  auto expect_error = [&](Kobj kind, int kr) {
    ReplySpec reply;
    reply.ports = {99}; reply.payload = {0xff};
    assert(try_host_page_size(kind, request, reply));
    assert(reply.ret == kr && reply.payload.empty() && reply.ports.empty() &&
           !reply.has_ool && !reply.ool && !reply.reply_notifier);
  };
  // Native/G1 callers without a scope keep the original native page handler.
  expect_native_fallback();
  {
    const ScopedHostInfoProvider arm(make_provider(16384));
    check_page(16384);
    {
      const ScopedHostInfoProvider native(make_provider(4096));
      check_page(4096);
    }
    {
      const ScopedHostInfoProvider no_page(make_provider(0));
      expect_native_fallback();
    }
    {
      auto incompatible = make_provider(16384);
      ++incompatible.contract_version;
      const ScopedHostInfoProvider future(incompatible);
      expect_native_fallback();
    }
    std::thread other([&] {
      expect_native_fallback();
      const ScopedHostInfoProvider native(make_provider(4096));
      check_page(4096);
    });
    other.join();
    check_page(16384);
    for (auto kind : {Kobj::kNone, Kobj::kThread, Kobj::kTask, Kobj::kIoMain})
      expect_error(kind, 4);
    request.bits |= 0x80000000u; expect_error(Kobj::kHost, -304);
    request.bits &= 0x7fffffffu;
    for (auto n : {0u, 23u, 25u, 32u, 0xffffffffu}) {
      request.size = n; expect_error(Kobj::kHost, -304);
    }
    request.size = 24;
    request.nports = 1; expect_error(Kobj::kHost, -304); request.nports = 0;
    request.data_size = 8; expect_error(Kobj::kHost, -304); request.data_size = 0;
    for (uint64_t wrong : {1ull, 4097ull, 8192ull, 18446744073709551615ull}) {
      const ScopedHostInfoProvider malformed(make_provider(wrong));
      expect_error(Kobj::kHost, 4);
    }
    check_page(16384);
  }
  expect_native_fallback();
  {
    const ScopedHostInfoProvider runtime(uq::host_info_provider(ArchSlice::arm64));
    check_page(16384);
    request.id = 201;
    expect_native_fallback();  // The page handler never intercepts other IDs.
  }
}

void verify_preferred_arch_queries() {
  std::array<uint8_t, 16> body{0, 0, 0, 0, 1, 0, 0, 0, 12, 0, 0, 0, 2, 0, 0, 0};
  Request request{};
  request.id = 200; request.bits = 19u | (21u << 8); request.size = 40;
  request.body = body.data(); request.data = body.data() + 8; request.data_size = 8;

  auto expect_fallback = [&] {
    ReplySpec reply;
    reply.ret = 77; reply.payload = {3}; reply.ports = {9};
    assert(!try_host_preferred_arch(Kobj::kHost, request, reply));
    assert(reply.ret == 77 && reply.payload == std::vector<uint8_t>{3} &&
           reply.ports == std::vector<uint32_t>{9});
  };
  auto check_arch = [&](uint32_t subtype) {
    for (auto kind : {Kobj::kHost, Kobj::kHostPriv}) {
      ReplySpec reply;
      assert(try_host_preferred_arch(kind, request, reply));
      const std::vector<uint8_t> expected{2, 0, 0, 0, 12, 0, 0, 1,
                                          static_cast<uint8_t>(subtype), 0, 0, 0};
      assert(reply.ret == 0 && reply.payload == expected && reply.ports.empty() &&
             !reply.has_ool && !reply.reply_notifier && !reply.method.written);
    }
  };
  auto expect_error = [&](Kobj kind, int kr) {
    ReplySpec reply;
    reply.payload = {3}; reply.ports = {9};
    assert(try_host_preferred_arch(kind, request, reply));
    assert(reply.ret == kr && reply.payload.empty() && reply.ports.empty() &&
           !reply.has_ool && !reply.reply_notifier && !reply.method.written);
  };
  expect_fallback();  // Native HOST_PREFERRED_USER_ARCH remains untouched.
  {
    const ScopedHostInfoProvider arm(uq::host_info_provider(ArchSlice::arm64));
    check_arch(0);  // CPU_TYPE_ARM64 and CPU_SUBTYPE_ARM64_ALL
    {
      const ScopedHostInfoProvider arm_e(uq::host_info_provider(ArchSlice::arm64e));
      check_arch(2);
    }
    {
      const ScopedHostInfoProvider unknown(uq::host_info_provider(ArchSlice::unknown));
      expect_error(Kobj::kHost, 46);
    }
    {
      const ScopedHostInfoProvider unavailable(uq::host_info_provider(ArchSlice::x86_64));
      expect_error(Kobj::kHost, 46);
    }
    // Host thread without an active guest must keep its native arch.
    std::thread other([&] {
      expect_fallback();
      const ScopedHostInfoProvider arm_e(uq::host_info_provider(ArchSlice::arm64e));
      check_arch(2);
    });
    other.join();
    check_arch(0);
    for (auto k : {Kobj::kNone, Kobj::kTask, Kobj::kThread, Kobj::kIoMain})
      expect_error(k, 4);
    body[12] = 1; expect_error(Kobj::kHost, 5);
    body[12] = 0; expect_error(Kobj::kHost, 5);
    for (unsigned i = 12; i < 16; ++i) body[i] = 0xff;
    check_arch(0);  // A large requested capacity never grows the 12-byte payload.
    body[12] = 2; for (unsigned i = 13; i < 16; ++i) body[i] = 0;
    request.size = 39; expect_error(Kobj::kHost, -304);
    request.size = 41; expect_error(Kobj::kHost, -304);
    request.size = 40;
    request.data_size = 4; expect_error(Kobj::kHost, -304); request.data_size = 8;
    request.bits |= 0x80000000u; expect_error(Kobj::kHost, -304);
    request.bits &= 0x7fffffffu;
    request.nports = 1; expect_error(Kobj::kHost, -304); request.nports = 0;
    body[4] = 0; expect_error(Kobj::kHost, -304); body[4] = 1;
    check_arch(0);
    // No interception of host basic/scheduling statistics or unrelated IDs.
    for (auto flavor : {1, 3, 5, 11, 99}) {
      body[8] = static_cast<uint8_t>(flavor); expect_fallback();
    }
    body[8] = 12;
    for (auto id : {201u, 202u, 3405u, 3612u}) {
      request.id = id; expect_fallback();
    }
    request.id = 200;
  }
  expect_fallback();
}

int main() {
  Request request{};
  request.id = 201;
  request.size = 24;
  request.bits = 19u | (21u << 8);      // simple request, normal dispositions
  verify_scopes(request);
  verify_page_size_queries(request);
  verify_preferred_arch_queries();
  const ScopedHostInfoProvider profile(uq::host_info_provider(ArchSlice::arm64));
  ReplySpec reply;
  auto simple = [&] {
    assert(reply.ports.empty() && !reply.has_ool && !reply.ool &&
           !reply.ool_len && !reply.reply_notifier && !reply.method.written);
  };
  auto expect_error = [&](Kobj destination, int kr) {
    reply.payload = {0xab}; reply.ports = {7}; reply.method.written = 3;
    assert(try_host_kernel_version(destination, request, reply));
    assert(reply.ret == kr && reply.payload.empty()); simple();
  };
#ifdef TEST_PROVIDER_FAILURES
  for (mode = 0; mode < 5; ++mode) expect_error(Kobj::kHost, 5);
  mode = 5;
#endif
  std::array<char, 512> expected{};
  size_t len = expected.size();
  assert(di::sysctlbyname("kern.version", expected.data(), &len, nullptr, 0) == 0);
  assert(len > 1 && len <= expected.size() && expected[len-1] == '\0');

  assert(try_host_kernel_version(Kobj::kHost, request, reply));
  simple(); assert(reply.ret == 0);
  // Decode as an ARM64 MIG client would, independently of ReplySpec::cstr.
  auto& p = reply.payload;
  assert(p.size() == 8 + (len+3)/4*4 && p.size() <= 520);
  assert(std::all_of(p.begin(), p.begin()+4, [](auto b) { return !b; }));
  assert(p[4] == (len & 255) && p[5] == ((len >> 8) & 255) && !p[6] && !p[7]);
  assert(std::memcmp(p.data()+8, expected.data(), len) == 0);
  assert(std::all_of(p.begin()+8+len, p.end(), [](auto b) { return !b; }));
  ReplySpec host_priv;
  assert(try_host_kernel_version(Kobj::kHostPriv, request, host_priv));
  assert(host_priv.ret == 0 && host_priv.payload == reply.payload && host_priv.ports.empty());
  for (auto other : {Kobj::kNone, Kobj::kTask, Kobj::kThread, Kobj::kIoMain})
    expect_error(other, 4);
  request.bits |= 0x80000000u; expect_error(Kobj::kHost, -304);
  request.bits &= 0x7fffffffu;
  for (auto n : {0u, 23u, 25u, 32u, 0xffffffffu}) {
    request.size = n; expect_error(Kobj::kHost, -304);
  }
  request.size = 24;
  request.nports = 1; expect_error(Kobj::kHost, -304); request.nports = 0;
  request.data_size = 8; expect_error(Kobj::kHost, -304); request.data_size = 0;
  reply.ret = 99; reply.payload = {0x7f}; reply.ports = {7};
  for (auto n : {200u, 202u, 3405u, 3612u, 0xffffffffu}) {
    request.id = n;
    assert(!try_host_kernel_version(Kobj::kHost, request, reply));
    assert(reply.ret == 99 && reply.payload == std::vector<uint8_t>{0x7f} &&
           reply.ports == std::vector<uint32_t>{7});
  }
}
"""


def main():
    compiler = shlex.split(os.getenv("CXX", "c++"))
    with tempfile.TemporaryDirectory(prefix="unrosetta2-mach-query-") as tmp:
        harness = Path(tmp) / "probe.cpp"
        harness.write_text(HARNESS, encoding="utf-8")
        for label, sources in [
            ("guest profile", darwin_info_inputs(compiler, tmp)),
            ("boundary and provider failures", ["-DTEST_PROVIDER_FAILURES"]),
        ]:
            binary = Path(tmp) / "probe"
            subprocess.run(
                [*compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                 "-UNDEBUG", "-pthread", "-I", str(ROOT / "kernel"), "-I", str(ROOT / "ports"),
                 str(harness), str(DISPATCH / "mach_query.cpp"),
                 str(DISPATCH / "mach_query_adapter.cpp"), *sources, "-o", str(binary)],
                check=True,
            )
            subprocess.run([str(binary)], check=True)
            print(f"PASS: {label}")


if __name__ == "__main__":
    main()
