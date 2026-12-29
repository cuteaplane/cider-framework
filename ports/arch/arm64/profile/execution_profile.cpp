// SPDX-License-Identifier: GPL-3.0-or-later
#include "execution_profile.h"

#include <signal.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

namespace cider::unrosetta2::profile {
namespace {

uint64_t monotonic_us() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return uint64_t(ts.tv_sec) * 1'000'000 + ts.tv_nsec / 1'000;
}

struct Range {
  uintptr_t entry;
  size_t size;
  uint64_t pc;
};

struct Sample {
  uint64_t time;
  uintptr_t ip;
  uint32_t port;
  Phase phase;
};

struct Recorder {
  pid_t pid = getpid();
  std::string name;
  bool blocks = false;
  std::vector<Range> ranges;
  timer_t timer{};
  bool armed = false;
  struct sigaction previous{};
  // A single producer interrupts the consumer on the same host thread.
  // Publish complete slots before returning from the signal handler.
  std::array<Sample, 4096> ring;
  std::atomic<uint32_t> head{0}, tail{0}, lost{0}, port{0};
  std::atomic<Phase> phase{Phase::Outside};

  void drain();
  void reset();
  bool arm();
};

static_assert(std::atomic<uint32_t>::is_always_lock_free &&
              std::atomic<Phase>::is_always_lock_free &&
              std::atomic<Recorder*>::is_always_lock_free);
std::atomic<Recorder*> active{nullptr};

void tick(int, siginfo_t* info, void* context) {
  const int saved = errno;
  auto* r = active.load(std::memory_order_acquire);
  if (r && info->si_code == SI_TIMER && info->si_value.sival_ptr == r) {
    const auto n = r->head.load(std::memory_order_relaxed);
    if (n - r->tail.load(std::memory_order_acquire) < r->ring.size()) {
      const auto ip = static_cast<ucontext_t*>(context)->uc_mcontext.gregs[REG_RIP];
      r->ring[n % r->ring.size()] = {monotonic_us(), uintptr_t(ip),
                                    r->port.load(std::memory_order_relaxed),
                                    r->phase.load(std::memory_order_relaxed)};
      r->head.store(n + 1, std::memory_order_release);
    } else {
      r->lost.fetch_add(1, std::memory_order_relaxed);
    }
    if (info->si_overrun > 0)
      r->lost.fetch_add(info->si_overrun, std::memory_order_relaxed);
  }
  errno = saved;
}

int timer_signal() {
  return SIGRTMIN + 8;
}

bool Recorder::arm() {
  sigevent event{};
  event.sigev_notify = SIGEV_THREAD_ID;
  event.sigev_signo = timer_signal();
  event.sigev_value.sival_ptr = this;
  event._sigev_un._tid = gettid();
  if (timer_create(CLOCK_THREAD_CPUTIME_ID, &event, &timer)) return false;
  const itimerspec interval{{0, 1'000'000}, {0, 1'000'000}};
  if (timer_settime(timer, 0, &interval, nullptr)) {
    timer_delete(timer);
    return false;
  }
  armed = true;
  return true;
}

void Recorder::drain() {
  static constexpr const char* kinds[] = {"outside", "engine", "compile", "bridge"};
  auto i = tail.load(std::memory_order_relaxed);
  const auto end = head.load(std::memory_order_acquire);
  while (i != end) {
    const auto sample = ring[i++ % ring.size()];
    const char* kind = kinds[unsigned(sample.phase)];
    uint64_t pc = 0, offset = 0;
    if (sample.phase == Phase::Engine) {
      auto it = std::upper_bound(ranges.begin(), ranges.end(), sample.ip,
                                 [](uintptr_t ip, const Range& b) { return ip < b.entry; });
      if (it != ranges.begin()) {
        --it;
        if (sample.ip - it->entry < it->size) {
          kind = "jit";
          pc = it->pc;
          offset = sample.ip - it->entry;
        }
      }
    }
    std::fprintf(stderr, "ur2p1 sample %d %s %lu %u %s %lx %lx\n", pid, name.c_str(),
                 sample.time, sample.phase == Phase::Outside ? 0 : sample.port, kind, pc, offset);
  }
  tail.store(end, std::memory_order_release);
  if (const auto dropped = lost.exchange(0, std::memory_order_relaxed))
    std::fprintf(stderr, "ur2p1 lost %d %s %lu %u\n", pid, name.c_str(), monotonic_us(), dropped);
}

void Recorder::reset() {
  drain();
  ranges.clear();
  std::fprintf(stderr, "ur2p1 reset %d %s %lu\n", pid, name.c_str(), monotonic_us());
}

bool selected(std::string_view name) {
  const char* value = std::getenv("UNROSETTA2_PROFILE");
  if (!value || name.empty() || name.size() > 127 ||
      name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
          != std::string_view::npos)
    return false;
  std::string_view list{value};
  while (!list.empty()) {
    const auto comma = list.find(',');
    if (list.substr(0, comma) == name) return true;
    if (comma == list.npos) break;
    list.remove_prefix(comma + 1);
  }
  return false;
}

void stop() {
  std::unique_ptr<Recorder> r(active.exchange(nullptr));
  if (!r) return;
  if (r->armed && r->pid == getpid()) timer_delete(r->timer);
  // The signal was unused when we armed the timer. Discard any pending
  // expiration before restoring its original default disposition.
  struct sigaction ignore{};
  ignore.sa_handler = SIG_IGN;
  sigaction(timer_signal(), &ignore, nullptr);
  sigaction(timer_signal(), &r->previous, nullptr);
  if (r->pid == getpid()) r->drain();
}

}  // namespace

Session::Session(std::string_view path, std::string_view cache_uuid) {
  replace(path, cache_uuid);
}

Session::~Session() {
  stop();
}

void Session::replace(std::string_view path, std::string_view cache_uuid) {
  stop();
  const auto name = path.substr(path.rfind('/') + 1);
  if (!selected(name)) return;
  auto r = std::make_unique<Recorder>();
  r->name = name;
  const char* detail = std::getenv("UNROSETTA2_PROFILE_BLOCKS");
  r->blocks = detail && std::string_view(detail) == "1";
  sigset_t mask{};
  struct sigaction action{};
  action.sa_sigaction = tick;
  action.sa_flags = SA_SIGINFO | SA_RESTART;
  sigemptyset(&action.sa_mask);
  const int sig = timer_signal();
  if (sig > SIGRTMAX || pthread_sigmask(SIG_SETMASK, nullptr, &mask) ||
      sigismember(&mask, sig) || sigaction(sig, nullptr, &r->previous) ||
      r->previous.sa_handler != SIG_DFL || sigaction(sig, &action, nullptr)) {
    std::fprintf(stderr, "ur2p1 error %d %s signal-unavailable\n", r->pid, r->name.c_str());
    return;
  }
  r->reset();
  if (!cache_uuid.empty())
    std::fprintf(stderr, "ur2p1 cache %d %s %lu %.*s\n", r->pid, r->name.c_str(), monotonic_us(),
                 int(cache_uuid.size()), cache_uuid.data());
  auto* current = r.release();
  active.store(current);
  if (!current->arm()) {
    std::fprintf(stderr, "ur2p1 error %d %s timer-unavailable\n", current->pid, current->name.c_str());
    stop();
  }
}

void after_fork() {
  auto* r = active.load();
  if (!r) return;
  // Private JIT pages are inherited. POSIX timers and pending samples
  // belong to the parent, so do not delete or emit them in the child.
  const auto parent = r->pid;
  r->pid = getpid();
  r->armed = false;
  r->tail.store(r->head.load());
  r->lost.store(0);
  std::fprintf(stderr, "ur2p1 fork %d %s %lu %d\n", r->pid, r->name.c_str(), monotonic_us(), parent);
  if (!r->arm()) {
    std::fprintf(stderr, "ur2p1 error %d %s timer-unavailable\n", r->pid, r->name.c_str());
    stop();
  }
}

void Session::enter(uint32_t port) {
  if (auto* r = active.load(std::memory_order_relaxed)) {
    r->port.store(port, std::memory_order_relaxed);
    r->phase.store(Phase::Engine, std::memory_order_relaxed);
  }
}

void Session::leave() {
  if (auto* r = active.load(std::memory_order_relaxed)) {
    r->phase.store(Phase::Outside, std::memory_order_relaxed);
    if (r->head.load(std::memory_order_relaxed) != r->tail.load(std::memory_order_relaxed))
      r->drain();
  }
}

Scope::Scope(Phase phase) : previous_(Phase::Outside) {
  if (auto* r = active.load(std::memory_order_relaxed)) {
    previous_ = r->phase.load(std::memory_order_relaxed);
    r->phase.store(phase, std::memory_order_relaxed);
  }
}

Scope::~Scope() {
  if (auto* r = active.load(std::memory_order_relaxed))
    r->phase.store(previous_, std::memory_order_relaxed);
}

void reset_cache() {
  if (auto* r = active.load(std::memory_order_relaxed)) r->reset();
}

void block(uint64_t pc, uint32_t fpcr, const void* entry, size_t size,
           uint64_t end_ns, uint64_t elapsed_ns) {
  auto* r = active.load(std::memory_order_relaxed);
  if (!r || !size) return;
  const auto begin = uintptr_t(entry);
  if (!r->ranges.empty() && r->ranges.back().entry >= begin) r->reset();
  r->ranges.push_back({begin, size, pc});
  if (r->blocks)
    std::fprintf(stderr, "ur2p1 block %d %s %lu %lx %x %lx %zu %lu\n", r->pid, r->name.c_str(),
                 end_ns / 1000, pc, fpcr, begin, size, elapsed_ns);
}

}  // namespace cider::unrosetta2::profile
