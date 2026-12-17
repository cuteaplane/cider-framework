// SPDX-License-Identifier: GPL-3.0-or-later
//
// K4 unit tests: patched upstream kernel/shm.cpp (x86_64 clock/pause paths,
// shared lock and futex wait timeout).

#include <atomic>
#include <chrono>
#include <cstdio>
#include <thread>

#include "commpage.h"
#include "shm.h"
#include "upstream/machine/machine_diag.h"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

void test_lock_uncontended() {
  idroid::shm::Lock lock;
  lock.lock();
  check(lock.s_.load() != 0, "lock sets owner tid");
  lock.unlock();
  check(lock.s_.load() == 0, "unlock clears owner");
}

void test_lock_contended() {
  idroid::shm::Lock lock;
  std::atomic<int> stage{0};
  lock.lock();
  std::thread worker([&] {
    stage.store(1, std::memory_order_release);
    lock.lock();
    stage.store(2, std::memory_order_release);
    lock.unlock();
  });
  while (stage.load(std::memory_order_acquire) != 1) {
    std::this_thread::yield();
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  check(stage.load(std::memory_order_acquire) == 1,
        "contended locker waits while held");
  lock.unlock();
  worker.join();
  check(stage.load(std::memory_order_acquire) == 2,
        "contended locker acquires after unlock");
  check(lock.s_.load() == 0, "lock released after contended unlock");
}

void test_wait_timeout() {
  std::atomic<uint32_t> word{7};
  bool interrupted = true;
  const auto start = std::chrono::steady_clock::now();
  const bool got = idroid::shm::wait(&word, 7, 20ll * 1000 * 1000, &interrupted);
  const auto elapsed = std::chrono::steady_clock::now() - start;
  check(!got, "wait times out on unchanged word");
  check(!interrupted, "timeout is not reported as interrupted");
  check(elapsed >= std::chrono::milliseconds(15),
        "wait timeout honoured (~20 ms)");
  // Value mismatch returns immediately.
  const bool mismatch = idroid::shm::wait(&word, 8, 1000ll * 1000 * 1000, nullptr);
  check(mismatch, "wait returns immediately when value differs");
}

void test_wake() {
  std::atomic<uint32_t> word{0};
  std::atomic<bool> done{false};
  std::thread waiter([&] {
    idroid::shm::wait(&word, 0, 1000ll * 1000 * 1000, nullptr);
    done.store(true, std::memory_order_release);
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  idroid::shm::wake_all(&word);
  waiter.join();
  check(done.load(std::memory_order_acquire), "wake_all releases waiter");
  check(word.load() == 1, "wake_all increments word");
}

}  // namespace

int main() {
  idroid::commpage::install();
  test_lock_uncontended();
  test_lock_contended();
  test_wait_timeout();
  test_wake();
  if (g_failures != 0) {
    std::fprintf(stderr, "k4_shm_test: %d failure(s)\n", g_failures);
    return 1;
  }
  std::printf("k4_shm_test: all checks passed\n");
  return 0;
}
