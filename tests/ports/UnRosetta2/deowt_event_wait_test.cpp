// SPDX-License-Identifier: GPL-3.0-or-later
#include "upstream/threads/deowt_event_wait.h"

#include <array>
#include <condition_variable>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <optional>
#include <thread>

namespace {
namespace t = cider::upstream::threads;
using Directory = t::GuestThreadDirectory<int, 16>;
using Events = t::ordinary_event::EventWaits<Directory>;
using Wait = Events::WaitResult;
using Post = Events::PostResult;
using Cancel = Events::CancelResult;
using Close = Events::CloseResult;
using Completion = t::WaitCompletion;

size_t checks = 0;
#define CHECK(expr) do {   ++checks;   if (!(expr)) {     std::cerr << "FAIL " << __LINE__ << ": " #expr << '\n';     std::abort();   } } while (false)

struct Fixture {
  Directory directory;
  std::optional<Events> events;

  Fixture() {
    CHECK(directory.start(30, 100, 111));
    events.emplace(directory);
  }

  void add(uint32_t name) {
    CHECK(directory.insert_owned(name, static_cast<int>(name),
          [] { return true; }, [](uint32_t) {}) == 0);
  }

  Events::Event open(uint64_t id) {
    auto e = events->open(id);
    CHECK(e.has_value());
    return *e;
  }

  void current(uint32_t after, uint32_t expected) {
    const auto selected = directory.select_after(after);
    if (selected != expected)
      std::cerr << "select_after(" << after << "): expected " << expected
                << ", got " << selected << '\n';
    CHECK(selected == expected);
  }

  void complete(uint32_t thread, Completion expected) {
    const auto id = directory.identity(thread);
    CHECK(directory.current() == thread);
    CHECK(directory.take_completion(id) == expected);
    CHECK(!directory.take_completion(id));
  }
};

void early_notifications() {
  Fixture f;
  auto& q = *f.events;
  auto a = f.open(101);
  const auto main = f.directory.identity(30);
  CHECK(q.post(a, 1) == Post::latched);
  CHECK(q.post(a, 1) == Post::coalesced);
  CHECK(q.wait_current(a, main, 2, 2) == Wait::timed_out);
  CHECK(q.wait_current(a, main, 2, 9) == Wait::ready);
  CHECK(q.wait_current(a, main, 2) == Wait::parked);
  CHECK(!f.directory.current() && !f.directory.next_deadline());
  CHECK(q.post(a, 3) == Post::woken);
  f.current(0, 30);
  CHECK(q.wait_current(a, main, 3) == Wait::invalid);
  f.complete(30, Completion::woken);
  CHECK(f.directory.at(30).payload == 111);
  CHECK(q.post(a, 4) == Post::latched);
  CHECK(q.wait_current(a, main, 4) == Wait::ready);
  CHECK(q.close(a, 4) == Close::closed);
}

void fifo_and_fair_selection() {
  Fixture f;
  f.add(10);
  f.add(20);
  const auto a = f.open(202);
  auto& q = *f.events;
  // Enqueue thread 30 before the lower-numbered thread 10.
  CHECK(q.wait_current(a, f.directory.identity(30), 0) == Wait::parked);
  f.current(30, 10);
  CHECK(q.wait_current(a, f.directory.identity(10), 0) == Wait::parked);
  f.current(10, 20);
  CHECK(q.post(a, 1) == Post::woken);
  CHECK(f.directory.runnable(30) && !f.directory.runnable(10));
  CHECK(!f.directory.take_completion(f.directory.identity(30)));
  f.current(20, 30);
  f.complete(30, Completion::woken);
  CHECK(q.post(a, 2) == Post::woken);
  f.current(30, 10);
  f.complete(10, Completion::woken);
  // Round robin excludes blocked records and does not depend on wake order.
  for (unsigned i = 0; i < 64; ++i) {
    f.current(10, 20);
    f.current(20, 30);
    f.current(30, 10);
  }
}

void deadline_and_cancel() {
  Fixture f;
  f.add(10);
  auto a = f.open(303);
  const auto main = f.directory.identity(30);
  auto& q = *f.events;
  CHECK(q.wait_current(a, main, 1, 10) == Wait::parked);
  CHECK(f.directory.next_deadline() == 10);
  f.current(30, 10);
  CHECK(q.advance(9));
  CHECK(!f.directory.runnable(30));
  CHECK(q.post(a, 8) == Post::clock_regressed);
  CHECK(!f.directory.runnable(30));
  // Exact deadline wins; that incoming notification remains available.
  CHECK(q.post(a, 10) == Post::latched);
  CHECK(q.cancel(a, main, 10) == Cancel::no_wait);
  f.current(10, 30);
  f.complete(30, Completion::timed_out);
  CHECK(q.wait_current(a, main, 10, 20) == Wait::ready);
  CHECK(q.wait_current(a, main, 11, 20) == Wait::parked);
  f.current(30, 10);
  CHECK(q.cancel(a, main, 19) == Cancel::cancelled);
  CHECK(q.cancel(a, main, 19) == Cancel::no_wait);
  CHECK(q.post(a, 20) == Post::latched);
  f.current(10, 30);
  f.complete(30, Completion::cancelled);
  CHECK(q.wait_current(a, main, 20) == Wait::ready);
  CHECK(q.wait_current(a, main, 21, 30) == Wait::parked);
  CHECK(q.post(a, 29) == Post::woken);
  CHECK(q.advance(30));
  f.current(10, 30);
  f.complete(30, Completion::woken);
  CHECK(!f.directory.next_deadline());
  CHECK(q.wait_current(a, main, 31, 40) == Wait::parked);
  CHECK(q.close(a, 40) == Close::closed);
  f.current(10, 30);
  f.complete(30, Completion::timed_out);
}

void isolated_event_lifetimes() {
  Fixture f;
  f.add(10);
  f.add(20);
  auto& q = *f.events;
  auto a = f.open(404), b = f.open(505);
  CHECK(!q.open(0) && !q.open(404));
  CHECK(q.wait_current(a, f.directory.identity(30), 0) == Wait::parked);
  f.current(30, 10);
  CHECK(q.wait_current(b, f.directory.identity(10), 0) == Wait::parked);
  f.current(10, 20);
  CHECK(q.close(a, 1) == Close::closed);
  CHECK(f.directory.runnable(30) && !f.directory.runnable(10));
  auto replacement = f.open(404);
  CHECK(a.epoch != replacement.epoch);
  CHECK(q.post(a, 1) == Post::invalid);
  CHECK(q.close(a, 1) == Close::invalid);
  f.current(20, 30);
  f.complete(30, Completion::invalidated);
  CHECK(q.wait_current(replacement, f.directory.identity(30), 1) == Wait::parked);
  CHECK(q.post(b, 2) == Post::woken);
  f.current(0, 10);
  f.complete(10, Completion::woken);
  CHECK(!f.directory.runnable(30));
  CHECK(q.post(replacement, 2) == Post::woken);
  CHECK(q.close(replacement, 2) == Close::closed);
  f.current(20, 30);
  f.complete(30, Completion::woken);
}

void shutdown_and_reset() {
  Fixture f;
  auto a = f.open(606);
  CHECK(f.events->wait_current(a, f.directory.identity(30), 0) == Wait::parked);
  // Destroying the event owner invalidates precisely its pending waits.
  f.events.reset();
  f.current(0, 30);
  f.complete(30, Completion::invalidated);
  f.events.emplace(f.directory);
  auto b = f.open(707);
  const auto stale_thread = f.directory.identity(30);
  f.directory.clear([](uint32_t) {});
  CHECK(f.directory.start(30, 100, 999));
  CHECK(f.events->post(b, 1) == Post::invalid);
  CHECK(!f.events->open(808) && !f.events->advance(1));
  f.events.reset();
  f.events.emplace(f.directory);
  auto c = f.open(808);
  Fixture other;
  auto foreign = other.open(808);
  CHECK(f.events->post(foreign, 0) == Post::invalid);
  CHECK(f.events->wait_current(c, stale_thread, 0) == Wait::invalid);
  CHECK(f.events->wait_current(c, other.directory.identity(30), 0) == Wait::invalid);
  CHECK(f.events->post(c, 0) == Post::latched);
  CHECK(f.events->wait_current(c, f.directory.identity(30), 0) == Wait::ready);
}

void other_wait_domain() {
  Fixture f;
  f.add(10);
  const auto unrelated = f.directory.key_from_validated_address({11, 22, 33});
  CHECK(f.directory.park_current(f.directory.identity(30), unrelated, {}));
  f.current(30, 10);
  auto a = f.open(1001);
  CHECK(f.events->wait_current(a, f.directory.identity(10), 0) == Wait::parked);
  CHECK(f.events->close(a, 1) == Close::closed);
  CHECK(!f.directory.runnable(30) && f.directory.runnable(10));
  f.current(0, 10);
  f.complete(10, Completion::invalidated);
  auto b = f.open(1002);
  CHECK(f.events->wait_current(b, f.directory.identity(10), 2) == Wait::parked);
  f.events.reset();
  CHECK(!f.directory.runnable(30) && f.directory.runnable(10));
  CHECK(f.directory.wake(unrelated, 1) == 1);
  f.current(10, 30);
  f.complete(30, Completion::woken);
  f.current(30, 10);
  f.complete(10, Completion::invalidated);
}

// A real host producer and consumer use a synchronized mailbox, but only
// the consumer (scheduler owner) touches the directory or event layer.
// Alternate a notification before park and one after park. There are no
// wall-clock latency assertions; it is a deterministic owner-boundary test.
void host_mailbox() {
  Fixture f;
  f.add(10);
  const auto a = f.open(909);
  auto& q = *f.events;
  std::mutex mutex;
  std::condition_variable cv;
  unsigned requested = 0, posted = 0;
  constexpr unsigned rounds = 256;
  std::jthread producer([&] {
    for (unsigned i = 1; i <= rounds; ++i) {
      std::unique_lock lock(mutex);
      cv.wait(lock, [&] { return requested >= i; });
      posted = i;
      lock.unlock();
      cv.notify_one();
    }
  });
  const auto main = f.directory.identity(30);
  const auto request = [&](unsigned i) {
    std::unique_lock lock(mutex);
    requested = i;
    cv.notify_one();
    cv.wait(lock, [&] { return posted == i; });
  };
  for (unsigned i = 1; i <= rounds; ++i) {
    if (i % 2) {
      request(i);
      CHECK(q.post(a, i) == Post::latched);
      CHECK(q.wait_current(a, main, i) == Wait::ready);
    } else {
      CHECK(q.wait_current(a, main, i) == Wait::parked);
      f.current(30, 10);
      CHECK(!f.directory.runnable(30));
      request(i);
      CHECK(q.post(a, i) == Post::woken);
      f.current(10, 30);
      f.complete(30, Completion::woken);
    }
    CHECK(f.directory.current() == 30);
  }
  producer.join();
  CHECK(q.close(a, rounds) == Close::closed);
}
}  // namespace

int main() {
  early_notifications();
  fifo_and_fair_selection();
  deadline_and_cancel();
  isolated_event_lifetimes();
  shutdown_and_reset();
  other_wait_domain();
  host_mailbox();
  std::cout << "PASS ordinary event lifecycle: 7 groups, "
            << checks << " checks, 256 host mailbox rounds\n";
}
