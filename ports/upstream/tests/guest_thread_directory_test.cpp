// SPDX-License-Identifier: GPL-3.0-or-later
#include "../threads/guest_thread_directory.h"

#include <array>
#include <cstdio>
#include <vector>

namespace th = cider::upstream::threads;
namespace d = idroid::darwin;
using Queue = th::GuestThreadDirectory<int, 3>;
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (false)

int main() {
  Queue q, foreign;
  std::vector<uint32_t> retired;
  retired.reserve(10);
  auto release = [&](uint32_t port) { retired.push_back(port); };
  auto publish = []() { return true; };
  auto fail = []() { return false; };

  CHECK(q.start(10, 100, 1) && foreign.start(10, 100, 4));
  CHECK(!q.start(5, 1, 7) && q.next_tid() == 101 && q.current() == 10);
  CHECK(q.insert_owned(20, 2, fail, release) == d::EFAULT_);
  CHECK((retired == std::vector<uint32_t>{20}) && q.next_tid() == 101);
  CHECK(q.insert_owned(20, 2, publish, release) == 0 && q.next_tid() == 102);
  CHECK(q.insert_owned(30, 3, publish, release) == 0 && q.next_tid() == 103);
  CHECK(q.insert_owned(10, 2, publish, release) == d::EIO_ && retired.size() == 1);
  CHECK(q.insert_owned(40, 2, publish, release) == d::EAGAIN_ && retired.back() == 40);
  auto main = q.identity(10), child = q.identity(20), last = q.identity(30);
  CHECK(child.tid == 101 && last.tid == 102);
  const th::WaitAddress address{0x1000, 5, 1};
  auto key = q.key_from_validated_address(address);
  const auto other = foreign.key_from_validated_address(address);
  const auto remapped = q.key_from_validated_address({0x1000, 6, 1});
  const auto different_kind = q.key_from_validated_address({0x1000, 5, 2});

  // Cross-space, unmapped or stale identity is never a valid wait; the
  // failed attempt does not alter the original runnable state.
  CHECK(!q.park_current(foreign.identity(10), key, 20) &&
        !q.park_current(main, other, 20) &&
        !q.park_current(main, q.key_from_validated_address({0x1000, 0, 1}), {}) &&
        q.current() == 10);
  CHECK(q.park_current(main, key, 20) && q.current() == 0);
  CHECK(q.select_after(10) == 20 && q.park_current(child, key, 40));
  CHECK(q.select_after(20) == 30 && q.park_current(last, key, {}));
  CHECK(!q.select_after(30) && !q.empty() && q.next_deadline() == 20);  // all parked, NOT process exit
  CHECK(!q.wake(other, 1) && !foreign.wake(key, 1) &&
        !q.wake(remapped, 1) && !q.wake(different_kind, 1));
  CHECK(!q.wake(key, 1, foreign.identity(10)) && !q.expire(19));

  // FIFO wake, deferred result observed only once at resumed safe point.
  CHECK(q.wake(key, 1) == 1 && q.runnable(10) && !q.runnable(20) && q.next_deadline() == 40);
  CHECK(!q.take_completion(main) && q.select_after(30) == 10);
  CHECK(!q.park_current(main, key, 100)); // cannot overwrite a pending completion
  CHECK(q.take_completion(main) == th::WaitCompletion::woken && !q.take_completion(main));

  // Expiration only when deadline <= now; indefinite wait can be cancelled.
  CHECK(!q.expire(39) && q.expire(40) == 1 && !q.runnable(30) && !q.next_deadline());
  CHECK(q.cancel(last) && !q.cancel(last) && !q.expire(UINT64_MAX));
  CHECK(q.select_after(10) == 20 &&
        q.take_completion(child) == th::WaitCompletion::timed_out);
  CHECK(q.select_after(20) == 30 &&
        q.take_completion(last) == th::WaitCompletion::cancelled);

  // Permission loss or a replacement at the same address must invalidate
  // the *old* wait rather than pretend a signal from the new mapping woke it.
  CHECK(q.park_current(last, key, 50) && q.next_deadline() == 50);
  CHECK(q.cancel_invalidated([&](auto candidate) { return candidate == address; }) == 0);
  CHECK(q.cancel_invalidated([&](auto candidate) { return candidate == remapped.address; }) == 1);
  CHECK(!q.next_deadline() && q.select_after(20) == 30 &&
        q.take_completion(last) == th::WaitCompletion::invalidated);

  // Retire child exactly once and reuse its Mach port with a new tid.
  CHECK(q.select_after(10) == 20 && q.request_exit(20));
  CHECK(!q.runnable(20) && q.retire_exiting(20, release) &&
        !q.retire_exiting(20, release));
  CHECK(q.select_after(20) == 30 && q.insert_owned(20, 5, publish, release) == 0);
  auto newer = q.identity(20);
  CHECK(newer.tid == 103 && !q.cancel(child));
  CHECK(q.select_after(10) == 20 && q.park_current(newer, key, {}));
  CHECK(!q.wake(key, 1, child) && q.wake(key, 2, newer) == 1);
  CHECK(q.select_after(10) == 20 && q.take_completion(newer) == th::WaitCompletion::woken);

  // A transfer preserves payload/wait ownership, not old capabilities.
  CHECK(q.park_current(newer, key, 60));
  Queue moved;
  CHECK(!foreign.move_from(q) && moved.move_from(q) && q.empty() && moved.size() == 3);
  CHECK(!moved.wake(key, 1) && moved.expire(60) == 1);
  CHECK(moved.select_after(10) == 20 && moved.at(20).tid == 103 && moved.at(20).payload == 5 &&
        moved.take_completion(moved.identity(20)) == th::WaitCompletion::timed_out);
  moved.clear(release);
  CHECK((retired == std::vector<uint32_t>{20,40,20,20,30}) && moved.empty());
  // Main is borrowed; repeated clear and generation reset do not release it.
  moved.clear(release);
  CHECK(retired.size() == 5 && moved.start(10, 100, 7) && !moved.cancel(main));
  CHECK(!moved.wake(key, 1));
  moved.clear(release);
  foreign.clear(release);
  CHECK(retired.size() == 5);
  std::puts("PASS: guest wait FIFO, scoped keys, deferred completion, timeout/cancel, port lifetime");
}
