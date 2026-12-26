// SPDX-License-Identifier: GPL-3.0-or-later
// Differentially compare ordinary result/flag conversion to both former
// implementations using the actual upstream Darwin converter. No guest
// runtime or system materials; only synthetic pipe I/O.
#include "upstream/bsd/host_result.h"
#include "trap.h"
#include "unrosetta2/bsd.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <fcntl.h>
#include <unistd.h>

namespace a = cider::upstream::bsd_abi;
namespace d = idroid::darwin;
using Native = idroid::trap::Sys;
using Translated = cider::unrosetta2::bsd::Result;

Native old_native(long r) {
  return r < 0 ? Native::fail(d::err(errno)) : Native::ok(static_cast<uint64_t>(r));
}
Translated old_translated(int64_t n) {
  return n < 0 ? Translated{.err = d::err(errno)} : Translated{.v0 = uint64_t(n)};
}
template<class A, class B>
void equal(const A& a, const B& b) {
  assert(a.err == b.err && a.v0 == b.v0 && a.v1 == b.v1);
}
void result_equivalence() {
  constexpr int64_t values[] = {INT64_MIN, -32, -1, 0, 1, 4096, INT64_MAX};
  for (int e = -1; e <= 4096; ++e) for (int64_t value : values) {
    errno = e;
    const auto n = old_native(value);
    errno = e;
    const auto t = old_translated(value);
    errno = e;
    equal(a::host_result_as<Native>(value), n);
    errno = e;
    equal(a::host_result_as<Translated>(value), t);
  }
}

// The VFS filters the Darwin flags before forwarding to the already shared
// d::open_flags_to_linux. Only these status flags may affect reopening an
// inspected inode. Keep all pathname/security/create/truncate flags in their
// original VFS checks, not in the host reopen conversion.
void reopen_equivalence() {
  constexpr uint32_t optional[] = {d::O_NONBLOCK_, d::O_APPEND_, d::O_NOFOLLOW_,
      d::O_CREAT_, d::O_TRUNC_, d::O_EXCL_, d::O_NOCTTY_, d::O_DIRECTORY_,
      d::O_DSYNC_, d::O_CLOEXEC_, d::O_SYMLINK_, d::O_NOFOLLOW_ANY_, d::O_CLOFORK_, 0x80000000};
  for (uint32_t mode : {d::O_RDONLY_, d::O_WRONLY_, d::O_RDWR_}) {
    for (uint32_t mask = 0; mask < (1u << std::size(optional)); ++mask) {
      uint32_t flags = mode;
      for (unsigned i = 0; i < std::size(optional); ++i)
        if (mask & (1u << i)) flags |= optional[i];
      // Darwin access mode 3 was already rejected before these old reopens.
      const int old_access = mode == d::O_RDWR_ ? O_RDWR : mode == d::O_WRONLY_ ? O_WRONLY : O_RDONLY;
      const int old_regular = old_access | (flags & d::O_NONBLOCK_ ? O_NONBLOCK : 0) | O_CLOEXEC | O_NOCTTY;
      int old_tmp = old_access | O_CLOEXEC | O_NOCTTY;
      if (flags & d::O_APPEND_) old_tmp |= O_APPEND;
      if (flags & d::O_NONBLOCK_) old_tmp |= O_NONBLOCK;
      const int shared_regular = d::open_flags_to_linux(flags & (d::O_ACCMODE_ | d::O_NONBLOCK_)) | O_CLOEXEC | O_NOCTTY;
      const int shared_tmp = d::open_flags_to_linux(flags & (d::O_ACCMODE_ | d::O_NONBLOCK_ | d::O_APPEND_)) | O_CLOEXEC | O_NOCTTY;
      assert(old_regular == shared_regular && old_tmp == shared_tmp);
      assert(!(shared_regular & (O_CREAT | O_TRUNC | O_EXCL | O_PATH | O_NOFOLLOW)));
      assert(!(shared_tmp & (O_CREAT | O_TRUNC | O_EXCL | O_PATH | O_NOFOLLOW)));
    }
  }
}
void synthetic_io() {
  int pipe_fds[2];
  assert(::pipe2(pipe_fds, O_CLOEXEC) == 0);
  // No syscall authorization or FD identity is delegated to the common result
  // helper: only the trusted host result and immediate errno are translated.
  const auto wrote = a::host_result_as<Translated>(::write(pipe_fds[1], "abc", 3));
  assert(!wrote.err && wrote.v0 == 3 && wrote.v1 == 0);
  std::array<char, 4> bytes{};
  const auto read = a::host_result_as<Native>(::read(pipe_fds[0], bytes.data(), bytes.size()));
  assert(!read.err && read.v0 == 3 && bytes[0] == 'a' && bytes[1] == 'b' && bytes[2] == 'c');
  const auto seek = a::host_result_as<Native>(::lseek(pipe_fds[0], 0, SEEK_SET));
  assert(seek.err == d::err(ESPIPE) && seek.v0 == 0 && seek.v1 == 0);
  assert(::close(pipe_fds[1]) == 0);
  equal(a::host_result_as<Translated>(::read(pipe_fds[0], bytes.data(), bytes.size())),
        Translated{});  // EOF is a successful zero-byte read
  assert(::close(pipe_fds[0]) == 0);
  const auto closed = a::host_result_as<Translated>(::read(pipe_fds[0], bytes.data(), bytes.size()));
  assert(closed.err == d::EBADF_ && closed.v0 == 0 && closed.v1 == 0);
}
int main() {
  result_equivalence();
  reopen_equivalence();
  synthetic_io();
  std::puts("PASS BSD host result and canonical reopen flags: exhaustive result/flag comparisons, synthetic I/O");
}
