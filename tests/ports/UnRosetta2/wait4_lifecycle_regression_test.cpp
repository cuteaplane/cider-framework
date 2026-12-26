// SPDX-License-Identifier: GPL-3.0-or-later
// Standalone synthetic child/wait and notification contract regression.
// Uses the actual public guest-copy, rusage and workloop-return model helpers;
// the private runtime wait4 and virtual event provider are not linked.
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <poll.h>
#include <dirent.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <utility>

#include "api/guest_memory.h"
#include "arch/arm64/threads/workloop_return_state.h"
#include "darwin.h"

namespace {
namespace api = cider::api;
namespace d = idroid::darwin;
namespace wl = cider::unrosetta2::thread::workloop_return;
using namespace std::chrono_literals;

size_t descriptor_count() {
  DIR* dir = ::opendir("/proc/self/fd");
  if (!dir) throw std::runtime_error("cannot inspect fixture's open descriptors");
  size_t count = 0;
  // This includes the directory descriptor itself at both measurements.
  while (const dirent* entry = ::readdir(dir))
    if (entry->d_name[0] != '.') ++count;
  ::closedir(dir);
  return count;
}

unsigned checks = 0;
unsigned groups = 0;
void check(bool ok, const char* expression, int line) {
  ++checks;
  if (!ok)
    throw std::runtime_error("line " + std::to_string(line) + ": " + expression);
}
#define CHECK(...) check(static_cast<bool>((__VA_ARGS__)), #__VA_ARGS__, __LINE__)

class Fd {
 public:
  Fd() = default;
  explicit Fd(int fd) : fd_(fd) {}
  ~Fd() { reset(); }
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
  int get() const { return fd_; }
  void reset(int fd = -1) {
    if (fd_ >= 0) (void)::close(fd_);
    fd_ = fd;
  }
 private:
  int fd_{-1};
};

class Child {
 public:
  Child(int exit_code, bool signal_exit = false) {
    int gate[2];
    CHECK(::pipe(gate) == 0);
    Fd reader(gate[0]);
    writer_.reset(gate[1]);
    pid_ = ::fork();
    if (pid_ == 0) {
      writer_.reset();
      char ignored{};
      ssize_t n;
      do { n = ::read(reader.get(), &ignored, 1); } while (n < 0 && errno == EINTR);
      reader.reset();
      if (n != 0) ::_exit(125);
      if (signal_exit) {
        struct sigaction act {};
        act.sa_handler = SIG_DFL;
        ::sigemptyset(&act.sa_mask);
        sigset_t unblock;
        ::sigemptyset(&unblock);
        ::sigaddset(&unblock, SIGTERM);
        if (::sigaction(SIGTERM, &act, nullptr) || ::sigprocmask(SIG_UNBLOCK, &unblock, nullptr))
          ::_exit(126);
        ::raise(SIGTERM);
        ::_exit(127);
      }
      ::_exit(exit_code);
    }
    if (pid_ < 0) throw std::runtime_error("fork failed");
    reader.reset();
    pidfd_.reset(static_cast<int>(::syscall(SYS_pidfd_open, pid_, 0)));
    if (pidfd_.get() < 0) {
      cleanup();
      throw std::runtime_error("pidfd_open failed");
    }
  }
  ~Child() { cleanup(); }
  Child(const Child&) = delete;
  Child& operator=(const Child&) = delete;
  pid_t pid() const { return pid_; }
  void release() { writer_.reset(); }
  bool ready(std::chrono::milliseconds timeout) const {
    const auto end = std::chrono::steady_clock::now() + timeout;
    for (;;) {
      const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
          end - std::chrono::steady_clock::now()).count();
      pollfd pfd{pidfd_.get(), POLLIN, 0};
      const int rc = ::poll(&pfd, 1, static_cast<int>(std::max<int64_t>(0, remaining)));
      if (rc == 0) return false;
      if (rc < 0 && errno == EINTR && std::chrono::steady_clock::now() < end) continue;
      CHECK(rc == 1 && (pfd.revents & POLLIN));
      return true;
    }
  }
 private:
  void cleanup() noexcept {
    if (pid_ <= 0) return;
    // First ascertain that it is still our child; do not signal a reaped PID.
    pid_t rc;
    do { rc = ::waitpid(pid_, nullptr, WNOHANG); } while (rc < 0 && errno == EINTR);
    if (rc == 0) {
      (void)::kill(pid_, SIGKILL);
      do { rc = ::waitpid(pid_, nullptr, 0); } while (rc < 0 && errno == EINTR);
    }
    writer_.reset();
    pid_ = -1;
  }
  pid_t pid_{-1};
  Fd writer_;
  Fd pidfd_;
};

// Small synthetic guest address space with split spans; the adapter consumes
// the public copy-range interface, not raw host pointers supplied by a guest.
struct Memory {
  static constexpr uint64_t base = 0x1000;
  static constexpr uint64_t status = base + 15;
  static constexpr uint64_t usage = base + 63;
  static constexpr uint8_t sentinel = 0xa5;
  std::array<uint8_t, 256> bytes;
  Memory() { bytes.fill(sentinel); }
  static api::GuestSpan resolve(const void* obj, uint64_t addr, size_t limit,
                                api::MemoryProtection access) {
    const auto& m = *static_cast<const Memory*>(obj);
    if (addr < base || addr - base >= m.bytes.size() ||
        access != api::MemoryProtection::write) return {};
    const auto off = static_cast<size_t>(addr - base);
    const size_t span = std::min({limit, size_t{16} - off % 16, m.bytes.size() - off});
    return {const_cast<uint8_t*>(m.bytes.data() + off), span};
  }
  api::GuestMemoryView view() const { return {this, resolve}; }
  template<class T> T get(uint64_t addr) const {
    T value{};
    CHECK(addr >= base && addr - base <= bytes.size() - sizeof(T));
    std::memcpy(&value, bytes.data() + (addr - base), sizeof value);
    return value;
  }
};

// Test-local equivalent of the normal adapter contract. The actual host wait
// and shared rusage converter are used; this is not runtime.cpp linkage.
struct WaitResult {
  pid_t pid{-1};
  int err{};
  int32_t status{};
  struct rusage usage{};
};
static_assert(sizeof(struct rusage) == 144);
static_assert(sizeof(int32_t) == 4);

WaitResult wait_contract(Memory& m, pid_t target, int options,
                         uint64_t status, uint64_t usage) {
  api::GuestCopyRange status_range, usage_range;
  if ((status && !status_range.prepare(m.view(), status, 4, api::MemoryProtection::write)) ||
      (usage && !usage_range.prepare(m.view(), usage, 144, api::MemoryProtection::write)))
    return {.err = d::EFAULT_};

  WaitResult result;
  int host_status = 0;
  static_assert(sizeof host_status == sizeof result.status);
  do {
    result.pid = ::wait4(target, status ? &host_status : nullptr, options,
                         usage ? &result.usage : nullptr);
  } while (result.pid < 0 && errno == EINTR);
  if (result.pid < 0) {
    result.err = d::err(errno);
    return result;
  }
  if (result.pid == 0) return result; // no status/rusage output, no collection

  result.status = host_status;
  if (status) CHECK(status_range.copy_out(&result.status, 4));
  if (usage) {
    std::array<uint8_t, 144> converted{};
    d::rusage_from_linux(result.usage, converted.data());
    CHECK(usage_range.copy_out(converted.data(), converted.size()));
  }
  return result;
}

void check_usage(const Memory& m, const WaitResult& r) {
  const auto copied = m.get<struct rusage>(Memory::usage);
  CHECK(copied.ru_maxrss == r.usage.ru_maxrss * 1024);
  CHECK(copied.ru_utime.tv_sec == r.usage.ru_utime.tv_sec);
  CHECK(copied.ru_utime.tv_usec == r.usage.ru_utime.tv_usec);
  CHECK(copied.ru_stime.tv_sec == r.usage.ru_stime.tv_sec);
  CHECK(copied.ru_stime.tv_usec == r.usage.ru_stime.tv_usec);
  CHECK(copied.ru_minflt == r.usage.ru_minflt);
  CHECK(copied.ru_majflt == r.usage.ru_majflt);
  CHECK(copied.ru_nvcsw == r.usage.ru_nvcsw);
}

void check_collect_once(Memory& m, const Child& c) {
  const Memory before = m;
  const auto second = wait_contract(m, c.pid(), WNOHANG, Memory::status, Memory::usage);
  CHECK(second.pid == -1 && second.err == d::ECHILD_);
  CHECK(m.bytes == before.bytes);
}

WaitResult collect_ready(Memory& m, Child& c) {
  CHECK(c.ready(3s));
  auto r = wait_contract(m, c.pid(), WNOHANG, Memory::status, Memory::usage);
  CHECK(r.pid == c.pid() && r.err == 0);
  return r;
}
void exit_and_resource(int code, bool signal_exit) {
  Child child(code, signal_exit);
  Memory m;
  child.release();
  const auto r = collect_ready(m, child);
  const int status = m.get<int32_t>(Memory::status);
  CHECK(status == r.status);
  if (signal_exit) {
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
    CHECK((status & 0x7f) == 15); // Darwin and Linux agree for SIGTERM.
  } else {
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == code);
    CHECK(status == code * 256); // simple Darwin exit-status packing
  }
  check_usage(m, r);
  // Check that bytes immediately before and after each output are untouched.
  for (uint64_t addr = Memory::base; addr < Memory::base + m.bytes.size(); ++addr)
    if (!(addr >= Memory::status && addr < Memory::status + 4) &&
        !(addr >= Memory::usage && addr < Memory::usage + 144))
      CHECK(m.bytes[addr - Memory::base] == Memory::sentinel);
  check_collect_once(m, child);
}

void nonblocking_and_faults() {
  Child child(7);
  Memory m;
  const Memory untouched = m;
  CHECK(!child.ready(25ms));
  const auto pending = wait_contract(m, child.pid(), WNOHANG, Memory::status, Memory::usage);
  CHECK(pending.pid == 0 && pending.err == 0);
  CHECK(m.bytes == untouched.bytes);
  // Linux wait4(non-child) is ECHILD, not ESRCH. Test using this process.
  const auto wrong = wait_contract(m, ::getpid(), WNOHANG, Memory::status, Memory::usage);
  CHECK(wrong.pid == -1 && wrong.err == d::ECHILD_);
  CHECK(m.bytes == untouched.bytes);
  CHECK(d::err(ESRCH) == d::ESRCH_);

  // Faulting output ranges must not consume a child or write a partial result.
  // Use the ordinary boundary of the mock guest allocation, not host addresses.
  child.release();
  CHECK(child.ready(3s));
  const auto short_status = Memory::base + m.bytes.size() - 2;
  const auto short_usage = Memory::base + m.bytes.size() - 72;
  CHECK(wait_contract(m, child.pid(), WNOHANG, short_status, Memory::usage).err == d::EFAULT_);
  CHECK(m.bytes == untouched.bytes);
  CHECK(wait_contract(m, child.pid(), WNOHANG, Memory::status, short_usage).err == d::EFAULT_);
  CHECK(m.bytes == untouched.bytes);
  CHECK(wait_contract(m, child.pid(), WNOHANG, Memory::base - 1, 0).err == d::EFAULT_);
  CHECK(m.bytes == untouched.bytes);
  const auto r = collect_ready(m, child);
  CHECK(WIFEXITED(r.status) && WEXITSTATUS(r.status) == 7);
  check_collect_once(m, child);
}

void null_outputs() {
  for (const auto& [want_status, want_usage] :
       std::array{std::pair{false, false}, std::pair{true, false}, std::pair{false, true}}) {
    Child child(7);
    Memory m;
    child.release();
    CHECK(child.ready(3s));
    const auto r = wait_contract(m, child.pid(), 0, want_status ? Memory::status : 0,
                                 want_usage ? Memory::usage : 0);
    CHECK(r.pid == child.pid() && r.err == 0);
    if (want_status) CHECK(m.get<int32_t>(Memory::status) == 7 * 256);
    if (want_usage) check_usage(m, r);
    for (uint64_t addr = Memory::base; addr < Memory::base + m.bytes.size(); ++addr)
      if (!(want_status && addr >= Memory::status && addr < Memory::status + 4) &&
          !(want_usage && addr >= Memory::usage && addr < Memory::usage + 144))
        CHECK(m.bytes[addr - Memory::base] == Memory::sentinel);
    check_collect_once(m, child);
  }
}

void known_rusage_conversion() {
  struct rusage value{};
  value.ru_maxrss = 7;
  value.ru_utime.tv_sec = 3;
  value.ru_utime.tv_usec = 42;
  value.ru_stime.tv_sec = 1;
  value.ru_stime.tv_usec = 2;
  value.ru_minflt = 9;
  value.ru_majflt = 1;
  value.ru_nvcsw = 11;
  Memory m;
  api::GuestCopyRange dst;
  CHECK(dst.prepare(m.view(), Memory::usage, 144, api::MemoryProtection::write));
  std::array<uint8_t, 144> converted{};
  d::rusage_from_linux(value, converted.data());
  CHECK(dst.copy_out(converted.data(), converted.size()));
  WaitResult reference;
  reference.usage = value;
  check_usage(m, reference);
}

// Actual workloop-return model with a bounded, test-local completion event
// provider. Its only event comes from a real successful child collection.
constexpr wl::Worker worker{{7, 10, 2}, {7, 20, 3}, 0x104};
constexpr wl::Identity loop{7, 101, 4};
constexpr wl::Binding initial{loop, 501, 77}, rebound{loop, 502, 78};

struct Provider final : wl::Hooks {
  bool available{}, staged_consume{}, defer_one{}, collector_open{};
  uint64_t sequence{}, delivered{}, reserved{};
  unsigned wake_count{};
  std::array<wl::Effect, 8> staged{};
  size_t used{};
  wl::Worker current() const noexcept override { return worker; }
  int authorize(wl::Action, const wl::Worker& w, const wl::Identity& q,
                const wl::Binding& b) noexcept override {
    return w == worker && q == loop && (b == wl::Binding{} || b == initial || b == rebound)
        ? 0 : d::EPERM_;
  }
  void publish_completion(const WaitResult& r) {
    CHECK(r.pid > 0 && r.err == 0 && WIFEXITED(r.status));
    CHECK(!sequence && !available);
    sequence = 1;
    available = true;
  }
  int collect(const wl::CollectionRequest& req, wl::Collection& out) noexcept override {
    if (collector_open || req.worker != worker || req.affinity != loop) return d::EINVAL_;
    collector_open = true;
    out.drained_through = req.wake_already_acknowledged;
    if (defer_one) { // model a collection racing a newly published notification
      defer_one = false;
      return 0;
    }
    if (available && req.wake_upper_bound >= sequence) {
      out.batch = {sequence, 1, 0};
      out.binding = req.parked ? rebound : req.binding;
      out.drained_through = sequence;
      staged_consume = true;
    }
    return 0;
  }
  int reserve(const wl::Effect& e) noexcept override {
    if (used == staged.size()) return d::ENOMEM_;
    staged[used++] = e;
    return 0;
  }
  void publish() noexcept override {
    if (staged_consume) available = false;
    for (size_t i = 0; i < used; ++i) {
      const auto& e = staged[i];
      if (e.action == wl::Action::wake) ++wake_count;
      if (e.action == wl::Action::prepare_restart) reserved = e.after.batch.count;
      if (e.action == wl::Action::activate_restart) {
        delivered += reserved;
        reserved = 0;
      }
      if (e.action == wl::Action::requeue_batch) {
        available = reserved != 0;
        reserved = 0;
      }
    }
    abort();
  }
  void abort() noexcept override {
    used = 0;
    collector_open = false;
    staged_consume = false;
  }
};

void terminate_model(wl::Machine& model) {
  CHECK(model.cancel(worker, wl::CancelReason::worker_exit).err == 0);
  CHECK(model.finish_retirement(worker, model.status().ticket).err == 0);
  CHECK(model.status().phase == wl::Phase::invalidated);
}

void notification_liveness(bool before_park) {
  Child child(0);
  Provider provider;
  wl::Machine model(worker, loop, provider);
  CHECK(model.admit(worker, initial).err == 0);
  auto pending_return = model.begin_return(0);
  CHECK(pending_return.err == 0 && pending_return.phase == wl::Phase::returning);
  if (!before_park) {
    CHECK(model.finish_return(pending_return.ticket).err == 0);
    CHECK(model.status().phase == wl::Phase::parked);
    CHECK(!model.status().poll_queued);
    CHECK(!child.ready(25ms)); // genuinely idle: no completion and no wake
    CHECK(provider.wake_count == 0 && provider.delivered == 0);
    Memory live;
    const Memory before = live;
    CHECK(wait_contract(live, child.pid(), WNOHANG, Memory::status, Memory::usage).pid == 0);
    CHECK(live.bytes == before.bytes);
  }
  // The manager uses a real bounded pidfd wait, representing an external event
  // source while the synthetic manager/worker have no runnable guest work.
  Memory result;
  child.release();
  if (before_park) {
    CHECK(child.ready(3s));
    CHECK(child.ready(0ms)); // notification remains readable before the next wait
  }
  const auto exited = collect_ready(result, child);
  provider.publish_completion(exited);
  auto notification = model.notify(worker, loop, provider.sequence);
  CHECK(notification.err == 0);
  if (before_park) {
    CHECK(model.status().phase == wl::Phase::returning);
    // Supply a real notification before the park transition; first collector
    // sees the old watermark. The actual model must queue its follow-up poll.
    provider.defer_one = true;
    CHECK(model.finish_return(pending_return.ticket).err == 0);
  }
  CHECK(model.status().phase == wl::Phase::parked);
  CHECK(model.status().poll_queued);
  CHECK(provider.wake_count == 1);
  CHECK(model.notify(worker, loop, provider.sequence).err == 0); // duplicate wake
  CHECK(provider.wake_count == 1);
  const auto polled = model.poll_parked(worker, model.status().ticket);
  CHECK(polled.err == 0 && polled.phase == wl::Phase::restart_ready);
  CHECK(polled.events == 1 && provider.reserved == 1 && provider.delivered == 0);
  CHECK(model.activate_restart(worker, polled.ticket).err == 0);
  CHECK(model.status().phase == wl::Phase::running);
  CHECK(provider.delivered == 1 && provider.reserved == 0 && !provider.available);
  check_collect_once(result, child);
  CHECK(model.notify(worker, loop, provider.sequence).err == 0);
  auto next = model.begin_return(0);
  CHECK(next.err == 0);
  CHECK(model.finish_return(next.ticket).err == 0);
  CHECK(model.status().phase == wl::Phase::parked && !model.status().poll_queued);
  CHECK(provider.delivered == 1 && provider.wake_count == 1);
  terminate_model(model);
}

template<class Fn> void group(const char* name, Fn fn) {
  const unsigned start = checks;
  fn();
  ++groups;
  std::printf("PASS %s (%u checks)\n", name, checks - start);
}
} // namespace

int main() {
  try {
    struct sigaction act {};
    act.sa_handler = SIG_DFL;
    ::sigemptyset(&act.sa_mask);
    CHECK(::sigaction(SIGCHLD, &act, nullptr) == 0);
    const size_t initial_fds = descriptor_count();
    group("exit(0), status and rusage", [] { exit_and_resource(0, false); });
    group("exit(7), status and rusage", [] { exit_and_resource(7, false); });
    group("SIGTERM, status and rusage", [] { exit_and_resource(0, true); });
    group("live WNOHANG, wrong pid, invalid output ranges", nonblocking_and_faults);
    group("null output combinations", null_outputs);
    group("known rusage conversion", known_rusage_conversion);
    group("notification after park and genuinely idle", [] { notification_liveness(false); });
    group("notification before park and duplicate wake", [] { notification_liveness(true); });
    CHECK(::waitpid(-1, nullptr, WNOHANG) == -1 && errno == ECHILD);
    CHECK(descriptor_count() == initial_fds);
    std::printf("PASS %u groups; %u checks\n", groups, checks);
    return 0;
  } catch (const std::exception& e) {
    std::fprintf(stderr, "FAIL after %u groups/%u checks: %s\n", groups, checks, e.what());
    return 1;
  }
}
