// SPDX-License-Identifier: GPL-3.0-or-later
// Standalone deterministic ABI regression test: no guest image, host thread,
// scheduler, clock, signal or host errno state is used.
#include "upstream/threads/ulock_completion_abi.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <type_traits>

namespace th = cider::upstream::threads;
namespace d = idroid::darwin;

namespace {
unsigned checks = 0;

#define CHECK(x) \
  do { \
    ++checks; \
    if (!(x)) { \
      std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); \
      std::abort(); \
    } \
  } while (false)

constexpr uint64_t neg(int error) {
  return static_cast<uint64_t>(-static_cast<int64_t>(error));
}

void expect(uint32_t op, int darwin_error, int err, uint64_t v0) {
  const th::UlockResult got = th::ulock_result(op, darwin_error);
  if (got.err != err || got.v0 != v0) {
    std::fprintf(stderr,
                 "ulock_result(0x%08x, %d) = {%d, 0x%016llx}, expected {%d, 0x%016llx}\n",
                 op, darwin_error, got.err,
                 static_cast<unsigned long long>(got.v0), err,
                 static_cast<unsigned long long>(v0));
    std::abort();
  }
  ++checks;
}

void expect_finish(uint32_t op, th::WaitCompletion reason, int err, uint64_t v0) {
  const th::DeferredUlock deferred{op};
  CHECK(deferred.op == op);
  const th::UlockResult got = deferred.finish(reason);
  if (got.err != err || got.v0 != v0) {
    std::fprintf(stderr,
                 "DeferredUlock{0x%08x}.finish(%d) = {%d, 0x%016llx}, expected {%d, 0x%016llx}\n",
                 op, static_cast<int>(reason), got.err,
                 static_cast<unsigned long long>(got.v0), err,
                 static_cast<unsigned long long>(v0));
    std::abort();
  }
  ++checks;
}

static_assert(th::kUlockNoErrno == 0x01000000u);
static_assert(std::is_same_v<std::remove_const_t<decltype(th::kUlockNoErrno)>, uint32_t>);
static_assert(std::is_standard_layout_v<th::UlockResult>);
static_assert(std::is_trivially_copyable_v<th::UlockResult>);
static_assert(th::ulock_result(1u, 0).err == 0);
static_assert(th::ulock_result(1u, 0).v0 == 0);
static_assert(th::ulock_result(1u, d::ETIMEDOUT_).err == d::ETIMEDOUT_);
static_assert(th::ulock_result(1u, d::ETIMEDOUT_).v0 == 0);
static_assert(th::ulock_result(th::kUlockNoErrno | 1u, d::ETIMEDOUT_).err == 0);
static_assert(th::ulock_result(th::kUlockNoErrno | 1u, d::ETIMEDOUT_).v0 ==
              neg(d::ETIMEDOUT_));
static_assert(th::DeferredUlock{1u}.finish(th::WaitCompletion::woken).err == 0);
static_assert(th::DeferredUlock{1u}.finish(th::WaitCompletion::invalidated).err ==
              d::EFAULT_);
static_assert(th::DeferredUlock{th::kUlockNoErrno | 1u}
                  .finish(th::WaitCompletion::cancelled)
                  .v0 == neg(d::EINTR_));

void abi_shape() {
  CHECK(sizeof(th::UlockResult) == 16);
  CHECK(alignof(th::UlockResult) == 8);
  CHECK(offsetof(th::UlockResult, err) == 0);
  CHECK(offsetof(th::UlockResult, v0) == 8);
  CHECK(std::is_standard_layout_v<th::UlockResult>);
  CHECK(std::is_trivially_copyable_v<th::UlockResult>);

  const th::UlockResult zero{};
  CHECK(zero.err == 0);
  CHECK(zero.v0 == 0);
  th::UlockResult default_initialized;
  CHECK(default_initialized.err == 0);
  CHECK(default_initialized.v0 == 0);
  const th::UlockResult aggregate{7, 0x0123456789abcdefULL};
  CHECK(aggregate.err == 7);
  CHECK(aggregate.v0 == 0x0123456789abcdefULL);

  constexpr th::DeferredUlock defaults{};
  CHECK(defaults.op == 0);
}

void no_error_cases() {
  constexpr uint32_t ops[] = {
      0u, 1u, 2u, 5u, 6u,
      th::kUlockNoErrno,
      th::kUlockNoErrno | 1u,
      th::kUlockNoErrno | 0x00020000u | 5u,
      0x00800000u,
      0x02000000u,
      0xfeffffffu,
      0xffffffffu,
  };
  for (const uint32_t op : ops) expect(op, 0, 0, 0);
}

void normal_darwin_errors() {
  constexpr int errors[] = {
      d::EPERM_, d::ENOENT_, d::ESRCH_, d::EINTR_, d::EIO_, d::EBADF_,
      d::EACCES_, d::EFAULT_, d::EINVAL_, d::EAGAIN_, d::ENOTSUP_,
      d::ETIMEDOUT_, d::ECANCELED_, d::EOPNOTSUPP_, d::EOWNERDEAD_,
  };
  constexpr uint32_t ops[] = {
      0u, 1u, 2u, 5u,
      0x00000100u, 0x00000200u, 0x00000400u,
      0x00010000u, 0x00020000u, 0x00040000u,
      0x00800000u, 0x02000000u, 0x80000000u,
      0xfeffffffu,
  };
  for (const uint32_t op : ops)
    for (const int error : errors) expect(op, error, error, 0);

  for (int error = 1; error <= 106; ++error) expect(1u, error, error, 0);
  constexpr int maximum = std::numeric_limits<int>::max();
  expect(0u, maximum, maximum, 0);
  for (const uint32_t op : ops) expect(op, maximum, maximum, 0);
}

void no_errno_negative_result() {
  constexpr uint32_t ops[] = {
      th::kUlockNoErrno,
      th::kUlockNoErrno | 1u,
      th::kUlockNoErrno | 2u,
      th::kUlockNoErrno | 5u,
      th::kUlockNoErrno | 0x00000100u,
      th::kUlockNoErrno | 0x00000200u,
      th::kUlockNoErrno | 0x00000400u,
      th::kUlockNoErrno | 0x00010000u,
      th::kUlockNoErrno | 0x00020000u,
      th::kUlockNoErrno | 0x00040000u,
      th::kUlockNoErrno | 0x02000000u,
      th::kUlockNoErrno | 0x80000000u,
      0xff000000u,
      0xffffffffu,
  };
  constexpr int errors[] = {
      d::EPERM_, d::EINTR_, d::EFAULT_, d::EINVAL_, d::ENOTSUP_,
      d::ETIMEDOUT_, d::EOPNOTSUPP_, d::EOWNERDEAD_,
  };
  for (const uint32_t op : ops)
    for (const int error : errors) expect(op, error, 0, neg(error));

  expect(th::kUlockNoErrno, 1, 0, 0xffffffffffffffffULL);
  expect(th::kUlockNoErrno, 4, 0, 0xfffffffffffffffcULL);
  expect(th::kUlockNoErrno, 14, 0, 0xfffffffffffffff2ULL);
  expect(th::kUlockNoErrno, 22, 0, 0xffffffffffffffeaULL);
  expect(th::kUlockNoErrno, 60, 0, 0xffffffffffffffc4ULL);
  expect(th::kUlockNoErrno, std::numeric_limits<int>::max(), 0,
         0xffffffff80000001ULL);
  for (int error = 1; error <= 106; ++error)
    expect(th::kUlockNoErrno | 1u, error, 0, neg(error));
}

void op_flag_boundaries() {
  constexpr int error = d::EINVAL_;
  for (unsigned bit = 0; bit < 32; ++bit) {
    const uint32_t op = uint32_t{1} << bit;
    if (bit == 24)
      expect(op, error, 0, neg(error));
    else
      expect(op, error, error, 0);
  }
  expect(0x00ffffffu, error, error, 0);
  expect(0xfeffffffu, error, error, 0);
  expect(0x01000000u, error, 0, neg(error));
  expect(0xffffffffu, error, 0, neg(error));
}

void finish_reasons() {
  expect_finish(1u, th::WaitCompletion::woken, 0, 0);
  expect_finish(1u, th::WaitCompletion::timed_out, d::ETIMEDOUT_, 0);
  expect_finish(1u, th::WaitCompletion::cancelled, d::EINTR_, 0);
  expect_finish(1u, th::WaitCompletion::invalidated, d::EFAULT_, 0);

  expect_finish(th::kUlockNoErrno | 1u, th::WaitCompletion::woken, 0, 0);
  expect_finish(th::kUlockNoErrno | 1u, th::WaitCompletion::timed_out, 0,
                neg(d::ETIMEDOUT_));
  expect_finish(th::kUlockNoErrno | 1u, th::WaitCompletion::cancelled, 0,
                neg(d::EINTR_));
  expect_finish(th::kUlockNoErrno | 1u, th::WaitCompletion::invalidated, 0,
                neg(d::EFAULT_));

  constexpr uint32_t ops[] = {
      0u, 2u, 5u, 0x00000100u, 0x00020000u, 0xfeffffffu, 0xffffffffu,
  };
  constexpr int errors[] = {0, d::ETIMEDOUT_, d::EINTR_, d::EFAULT_};
  constexpr th::WaitCompletion reasons[] = {
      th::WaitCompletion::woken,
      th::WaitCompletion::timed_out,
      th::WaitCompletion::cancelled,
      th::WaitCompletion::invalidated,
  };
  for (const uint32_t op : ops) {
    for (size_t i = 0; i < 4; ++i) {
      const int error = errors[i];
      if (!error)
        expect_finish(op, reasons[i], 0, 0);
      else if (op & th::kUlockNoErrno)
        expect_finish(op, reasons[i], 0, neg(error));
      else
        expect_finish(op, reasons[i], error, 0);
    }
  }
}

void finish_flag_preservation() {
  constexpr uint32_t ops[] = {
      0u, 1u, 2u, 3u, 4u, 5u, 6u, 0xffu,
      0x00000100u, 0x00000200u, 0x00000400u,
      0x00010000u, 0x00020000u, 0x00040000u,
      0x00800000u, 0x02000000u, 0x80000000u,
      th::kUlockNoErrno, th::kUlockNoErrno | 1u,
      th::kUlockNoErrno | 5u,
      th::kUlockNoErrno | 0x00020000u | 2u,
      0xff000000u, 0xfeffffffu, 0xffffffffu,
  };
  constexpr int errors[] = {0, d::ETIMEDOUT_, d::EINTR_, d::EFAULT_};
  constexpr th::WaitCompletion reasons[] = {
      th::WaitCompletion::woken,
      th::WaitCompletion::timed_out,
      th::WaitCompletion::cancelled,
      th::WaitCompletion::invalidated,
  };
  for (const uint32_t op : ops) {
    for (size_t i = 0; i < 4; ++i) {
      const int error = errors[i];
      if (!error)
        expect_finish(op, reasons[i], 0, 0);
      else if (op & th::kUlockNoErrno)
        expect_finish(op, reasons[i], 0, neg(error));
      else
        expect_finish(op, reasons[i], error, 0);
    }
  }
  for (unsigned bit = 0; bit < 32; ++bit) {
    const uint32_t op = (uint32_t{1} << bit) | 1u;
    for (size_t i = 0; i < 4; ++i) {
      const int error = errors[i];
      if (!error)
        expect_finish(op, reasons[i], 0, 0);
      else if (bit == 24)
        expect_finish(op, reasons[i], 0, neg(error));
      else
        expect_finish(op, reasons[i], error, 0);
    }
  }
}

void finish_value_semantics() {
  constexpr th::DeferredUlock defaults{};
  CHECK(defaults.op == 0);
  const th::UlockResult first = defaults.finish(th::WaitCompletion::timed_out);
  CHECK(first.err == d::ETIMEDOUT_);
  CHECK(first.v0 == 0);
  const th::UlockResult second = defaults.finish(th::WaitCompletion::timed_out);
  CHECK(second.err == first.err && second.v0 == first.v0);
  CHECK(defaults.op == 0);

  constexpr th::DeferredUlock deferred{th::kUlockNoErrno | 5u};
  const th::DeferredUlock copy = deferred;
  CHECK(copy.op == deferred.op);
  th::DeferredUlock assigned{};
  assigned = copy;
  CHECK(assigned.op == deferred.op);
  const th::UlockResult copied = copy.finish(th::WaitCompletion::cancelled);
  const th::UlockResult assigned_result =
      assigned.finish(th::WaitCompletion::cancelled);
  CHECK(copied.err == 0);
  CHECK(copied.v0 == neg(d::EINTR_));
  CHECK(assigned_result.err == copied.err && assigned_result.v0 == copied.v0);
}
}  // namespace

int main() {
  abi_shape();
  no_error_cases();
  normal_darwin_errors();
  no_errno_negative_result();
  op_flag_boundaries();
  finish_reasons();
  finish_flag_preservation();
  finish_value_semantics();
  std::printf("ulock_completion_abi: %u synthetic assertions passed\n", checks);
  return 0;
}
