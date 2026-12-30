// SPDX-License-Identifier: GPL-3.0-or-later
#include "execution_profile.h"
#include "mapping.h"

#include <Zydis/Zydis.h>

#include <signal.h>
#include <limits.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

namespace cider::unrosetta2::profile {

void Body::record(const uint8_t* begin, const uint8_t* end, bool access) {
  if (begin == end) return;
  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  for (auto p = begin; p < end;) {
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, p, end - p, &ins, ops))) {
      invalid = true;
      return;
    }
    ++host;
    memory += access;
    for (unsigned i = 0; i < ins.operand_count_visible; ++i) {
      const auto& op = ops[i];
      if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.mem.type != ZYDIS_MEMOP_TYPE_MEM) continue;
      if (op.mem.base == ZYDIS_REGISTER_R15) {
        loads += (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0;
        stores += (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0;
      }
      tables += op.mem.base == ZYDIS_REGISTER_R14;
    }
    p += ins.length;
  }
}

Body* Counts::select(uint64_t pc, uint64_t guest) {
  for (auto& span : spans)
    if (pc >= span.lo && pc < span.hi)
      return &span.bodies.emplace_back(Body{pc, guest});
  return nullptr;
}

namespace {
constexpr uint64_t span_period_us = 250'000;

// Desktop children share stderr. Unbuffered fprintf can split even a
// 190-byte total into multiple writes, with another process in between.
// Frame each counter row on both sides in a single pipe-sized write so a
// preceding fragment from an unrelated logger cannot hide its marker.
[[gnu::format(printf, 1, 2)]] void count_line(const char* format, ...) {
  const int saved = errno;
  char line[768];
  static_assert(sizeof(line) <= PIPE_BUF);
  line[0] = '\n';
  va_list args;
  va_start(args, format);
  const int n = std::vsnprintf(line + 1, sizeof(line) - 1, format, args);
  va_end(args);
  if (n > 0 && static_cast<size_t>(n) < sizeof(line) - 1) {
    ssize_t written;
    do {
      written = write(STDERR_FILENO, line, static_cast<size_t>(n) + 1);
    } while (written < 0 && errno == EINTR);
  }
  errno = saved;
}

uint64_t monotonic_us() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return uint64_t(ts.tv_sec) * 1'000'000 + ts.tv_nsec / 1'000;
}

// Independent of the signal sampler. Only the thread issuing SwapEnd
// takes clocks and only after the first explicit timeline snapshot.
struct FrameClock {
  bool enabled = false, failed = false;
  unsigned depth = 0;
  int64_t start = 0, cpu = 0, compiling = 0;
  std::array<int64_t, 7> totals{};
  int (*peers)() noexcept = nullptr;
  int ready_peers = -1;

  int64_t read(clockid_t which = CLOCK_MONOTONIC) {
    timespec ts{};
    if (clock_gettime(which, &ts)) {
      failed = true;
      return 0;
    }
    return int64_t(ts.tv_sec) * 1'000'000'000 + ts.tv_nsec;
  }
};
thread_local FrameClock frame;

struct Range {
  uintptr_t entry;
  size_t size;
  uint64_t pc;
};

struct TableSite {
  uintptr_t first, access;
  uint64_t pc;
  unsigned reg, width;
  bool write;
};

// Xbyak GPR order. Keep snapshots private to span mode. The signal handler
// must never search mutable JIT metadata or walk guest mappings.
using Registers = std::array<uint64_t, 16>;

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
  bool want_counts = false, in_quantum = false;
  std::shared_ptr<Counts> counts;
  std::string selection;
  uint64_t previous_report = 0;
  uint64_t next_report = 0;
  std::vector<Range> ranges;
  timer_t timer{};
  bool armed = false;
  struct sigaction previous{};
  // A single producer interrupts the consumer on the same host thread.
  // Publish complete slots before returning from the signal handler.
  std::array<Sample, 4096> ring;
  std::unique_ptr<Registers[]> registers;
  std::vector<TableSite> sites;
  std::atomic<uint32_t> head{0}, tail{0}, lost{0}, port{0};
  std::atomic<Phase> phase{Phase::Outside};

  void drain(const Guest* guest = nullptr, uint64_t sp = 0);
  void memory(const Sample&, const Registers&, const Guest&, uint64_t sp);
  void reset();
  void start_counts();
  void report(const char* reason);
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
      const auto& g = static_cast<ucontext_t*>(context)->uc_mcontext.gregs;
      const auto ip = g[REG_RIP];
      if (r->registers) {
        constexpr int order[]{REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI,
                              REG_RDI, REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13,
                              REG_R14, REG_R15};
        auto& out = r->registers[n % r->ring.size()];
        for (unsigned i = 0; i < out.size(); ++i) out[i] = g[order[i]];
      }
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

void Recorder::memory(const Sample& sample, const Registers& regs, const Guest& guest, uint64_t sp) {
  auto it = std::lower_bound(sites.begin(), sites.end(), sample.ip,
                             [](const TableSite& s, uintptr_t ip) { return s.access < ip; });
  if (it == sites.end() || sample.ip < it->first) return;
  const uint64_t va = regs[it->reg];
  const auto [kind, m] = target(guest, va, it->width, it->write ? Write : Read);
  // Only log the guest page, never raw register values or host addresses.
  count_line("ur2m1 site %d %s %lu %u %lx %c %u %s %s %s %lx %lx %lu %u %lx\n",
             pid, name.c_str(), sample.time, sample.port, it->pc, it->write ? 'w' : 'r',
             it->width, it->access == sample.ip ? "access" : "lookup", kind.data(),
             m ? region(guest, *m, sp) : "none", m ? m->begin : 0, m ? m->end : 0,
             m ? m->epoch : 0, m ? m->protection : 0, m ? va & ~(kPageSize - uint64_t{1}) : 0);
}

void Recorder::drain(const Guest* guest, uint64_t sp) {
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
          if (guest && registers) memory(sample, registers[(i - 1) % ring.size()], *guest, sp);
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
  sites.clear();
  std::fprintf(stderr, "ur2p1 reset %d %s %lu\n", pid, name.c_str(), monotonic_us());
}

void Recorder::start_counts() {
  // Announce only once a private split-table engine actually binds.
  // A full cache clear starts a new table in the same recording.
  const auto now = monotonic_us();
  if (!counts->spans.empty()) {
    previous_report = now;
    next_report = now + span_period_us;
    return;
  }
  if (!next_report)
    count_line("ur2c1 begin %d %s %lu %s\n", pid, name.c_str(), now, blocks ? "all" : "top128");
  next_report = now + 5'000'000;
}

// Each interval starts with no predecessor. Keep the same first two
// successor identities across reports, even if neither ran this time.
// Only the child of fork must also forget its parent's target choices.
void clear_counts(Counts& c, bool child) {
  for (auto& span : c.spans)
    for (auto& b : span.bodies) b.entries = b.slow_reads = b.slow_writes = 0;
  c.previous = nullptr;
  c.exit_requested = false;
  c.reads = c.slow_reads = c.writes = c.slow_writes = c.probes = c.hits = 0;
  if (c.objc) {
    for (auto* table : {&c.objc->caller, &c.objc->caller_selector}) {
      table->outcomes = {};
      if (child) table->slots.fill({});
    }
  }
  for (auto& b : c.blocks) {
    if (!child && !b.entries) continue;
    b.entries = b.edges[0] = b.edges[1] = b.other = 0;
    if (child) b.target[0] = b.target[1] = nullptr;
  }
}

void Recorder::report(const char* reason) {
  auto& c = *counts;
  const auto now = monotonic_us();
  if (!c.spans.empty()) {
    for (auto& span : c.spans) {
      uint64_t calls = 0, blocks_seen = 0, guest = 0, host = 0, loads = 0, stores = 0;
      uint64_t memory = 0, tables = 0, reads = 0, slow_reads = 0, writes = 0, slow_writes = 0, bad = 0;
      for (auto& b : span.bodies) {
        const auto n = b.entries;
        if (!n) continue;
        if (b.pc == span.lo) calls += n;
        blocks_seen += n;
        guest += n * b.guest;
        host += n * b.host;
        loads += n * b.loads;
        stores += n * b.stores;
        memory += n * b.memory;
        tables += n * b.tables;
        reads += n * b.reads;
        writes += n * b.writes;
        slow_reads += b.slow_reads;
        slow_writes += b.slow_writes;
        if (b.invalid) bad += n;
        b.entries = b.slow_reads = b.slow_writes = 0;
      }
      count_line("ur2b1 span %d %s %lu %lu %lx %lx %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu\n",
                 pid, name.c_str(), previous_report, now, span.lo, span.hi, calls, blocks_seen, guest,
                 host, loads, stores, memory, tables, reads, slow_reads, writes, slow_writes, bad);
    }
    c.previous = nullptr;
    c.exit_requested = false;
    previous_report = now;
    next_report = now + span_period_us;
    return;
  }
  next_report = now + 5'000'000;
  // Bound default log volume for long-lived desktop processes. Summaries
  // include ALL translations. PROFILE_BLOCKS requests every active row.
  std::array<const BlockCounts*, 128> hot;
  size_t used = 0, active_blocks = 0;
  uint64_t entries = 0, first = 0, second = 0, other = 0;
  const auto hotter = [](const auto* a, const auto* b) {
    return a->entries > b->entries;
  };
  const auto emit = [&](const BlockCounts& b) {
    const auto* t0 = b.target[0];
    const auto* t1 = b.target[1];
    count_line("ur2c1 block %d %s %lu %lx %x %lu %lx %x %lu %lx %x %lu %lu\n",
               pid, name.c_str(), now, b.pc, b.fpcr, b.entries,
               t0 ? t0->pc : 0, t0 ? t0->fpcr : 0, b.edges[0],
               t1 ? t1->pc : 0, t1 ? t1->fpcr : 0, b.edges[1], b.other);
  };
  for (const auto& b : c.blocks) {
    if (!b.entries) continue;
    ++active_blocks;
    entries += b.entries;
    first += b.edges[0];
    second += b.edges[1];
    other += b.other;
    if (blocks) {
      emit(b);
    } else if (used < hot.size() || hotter(&b, hot.front())) {
      if (used == hot.size()) {
        std::pop_heap(hot.begin(), hot.end(), hotter);
        --used;
      }
      hot[used++] = &b;
      std::push_heap(hot.begin(), hot.begin() + used, hotter);
    }
  }
  if (!active_blocks) return;  // Already flushed at the exit SVC.
  for (size_t i = 0; i < used; ++i) emit(*hot[i]);
  // Keep the summary atomic with the rest of the batch totals. Never log
  // individual selectors, classes, return addresses or method pointers.
  char sites[256]{};
  if (c.objc) {
    const auto& o = c.objc->caller.outcomes;
    const auto& s = c.objc->caller_selector.outcomes;
    std::snprintf(sites, sizeof(sites), " %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu",
                  o.cold, o.collision, o.selector, o.cls, o.changed, o.same,
                  s.cold, s.collision, s.selector, s.cls, s.changed, s.same);
  }
  count_line("ur2c1 total %d %s %lu %s %zu %zu %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu%s\n",
             pid, name.c_str(), now, reason, active_blocks, blocks ? active_blocks : used,
             entries, first, second, other, c.reads, c.slow_reads, c.writes, c.slow_writes,
             c.probes, c.hits, sites);
  clear_counts(c, false);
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
  if (r->pid == getpid()) {
    r->drain();
    if (r->counts && r->armed) r->report("stop");
  }
}

}  // namespace

Session::Session(std::string_view path, std::string_view cache_uuid) {
  replace(path, cache_uuid);
}

Session::~Session() {
  frame = {};
  stop();
}

void Session::replace(std::string_view path, std::string_view cache_uuid) {
  frame = {};
  stop();
  const auto name = path.substr(path.rfind('/') + 1);
  if (!selected(name)) return;
  auto r = std::make_unique<Recorder>();
  r->name = name;
  const char* detail = std::getenv("UNROSETTA2_PROFILE_BLOCKS");
  r->blocks = detail && std::string_view(detail) == "1";
  const char* counts = std::getenv("UNROSETTA2_PROFILE_COUNTS");
  r->want_counts = counts && std::string_view(counts) == "1";
  if (counts && std::string_view(counts).starts_with("span=")) {
    r->want_counts = true;
    r->selection = counts;
    r->registers = std::make_unique<Registers[]>(r->ring.size());
  }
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
  frame = {};
  auto* r = active.load();
  if (!r) return;
  // Private JIT pages are inherited. POSIX timers and pending samples
  // belong to the parent, so do not delete or emit them in the child.
  const auto parent = r->pid;
  r->pid = getpid();
  r->armed = false;
  r->tail.store(r->head.load());
  r->lost.store(0);
  r->next_report = 0;
  if (r->counts) clear_counts(*r->counts, true);
  std::fprintf(stderr, "ur2p1 fork %d %s %lu %d\n", r->pid, r->name.c_str(), monotonic_us(), parent);
  if (!r->arm()) {
    std::fprintf(stderr, "ur2p1 error %d %s timer-unavailable\n", r->pid, r->name.c_str());
    stop();
  } else if (r->counts) {
    r->start_counts();
  }
}

void frame_counters(std::array<int64_t, 7>& totals, int (*peers)() noexcept) noexcept {
  frame.enabled = true;
  frame.peers = peers;
  if (frame.failed || frame.start) totals.fill(-1);
  else totals = frame.totals;
}

void Session::enter(uint32_t port) {
  if (auto* r = active.load(std::memory_order_relaxed)) {
    r->in_quantum = true;
    if (r->counts) r->counts->previous = nullptr;
    r->port.store(port, std::memory_order_relaxed);
    r->phase.store(Phase::Engine, std::memory_order_relaxed);
  }
  if (frame.enabled) {
    // Snapshot before taking either clock. Guest scheduling is serialized
    // throughout this run. Do not poll waiters or count the current thread.
    frame.ready_peers = frame.peers ? frame.peers() : -1;
    frame.cpu = frame.read(CLOCK_THREAD_CPUTIME_ID);
    frame.start = frame.read();
  }
}

void Session::leave(const Guest* guest, uint64_t sp) {
  if (frame.start) {
    const int64_t elapsed = frame.read() - frame.start;
    frame.totals[0] += elapsed;
    frame.totals[1] += frame.read(CLOCK_THREAD_CPUTIME_ID) - frame.cpu;
    ++frame.totals[3];
    if (frame.ready_peers >= 0 && !frame.failed) {
      frame.totals[4] += elapsed;
      if (frame.ready_peers) {
        frame.totals[5] += elapsed;
        frame.totals[6] += elapsed * frame.ready_peers;
      }
    }
    frame.start = 0;
  }
  if (auto* r = active.load(std::memory_order_relaxed)) {
    r->phase.store(Phase::Outside, std::memory_order_relaxed);
    r->in_quantum = false;
    if (r->head.load(std::memory_order_relaxed) != r->tail.load(std::memory_order_relaxed))
      r->drain(guest, sp);
    if (r->counts) {
      if (r->counts->exit_requested)
        r->report("exit");
      else if (monotonic_us() >= r->next_report)
        r->report("period");
    }
  }
}

std::shared_ptr<Counts> acquire_counts() {
  auto* r = active.load(std::memory_order_relaxed);
  // An exec candidate can be constructed while the old image is still
  // selected. Only bind during execution of the committed engine.
  if (!r || !r->want_counts || !r->in_quantum || r->counts) return {};
  r->counts = std::make_shared<Counts>();
  if (!r->selection.empty()) {
    const char* p = r->selection.data() + 5;
    const char* end = r->selection.data() + r->selection.size();
    for (;;) {
      uint64_t lo = 0, hi = 0;
      const auto a = std::from_chars(p, end, lo, 16);
      if (a.ec != std::errc{} || a.ptr == end || *a.ptr != '-') break;
      const auto b = std::from_chars(a.ptr + 1, end, hi, 16);
      auto& spans = r->counts->spans;
      if (b.ec != std::errc{} || lo >= hi || (lo | hi) % 4 || hi - lo > (1u << 20) ||
          spans.size() >= 8 || (!spans.empty() && lo < spans.back().hi)) break;
      spans.push_back({lo, hi, {}});
      if (b.ptr == end) {
        r->start_counts();
        return r->counts;
      }
      if (*b.ptr != ',') break;
      p = b.ptr + 1;
    }
    count_line("ur2b1 error %d %s invalid-span\n", r->pid, r->name.c_str());
    r->want_counts = false;
    r->counts.reset();
    return {};
  }
  r->start_counts();
  return r->counts;
}

void retire_counts(std::shared_ptr<Counts>& counts) {
  if (auto* r = active.load(std::memory_order_relaxed); r && counts && r->counts == counts) {
    r->report("clear");
    r->counts.reset();
  }
  counts.reset();
}

Scope::Scope(Phase phase) : previous_(Phase::Outside) {
  // Link resolution can recursively enter the compiler. Count only the
  // outer interval and exclude all pretranslation outside an engine call.
  if (phase == Phase::Compile && frame.start) {
    timed_compile_ = true;
    if (!frame.depth++) frame.compiling = frame.read();
  }
  if (auto* r = active.load(std::memory_order_relaxed)) {
    previous_ = r->phase.load(std::memory_order_relaxed);
    r->phase.store(phase, std::memory_order_relaxed);
  }
}

Scope::~Scope() {
  if (timed_compile_ && !--frame.depth)
    frame.totals[2] += frame.read() - frame.compiling;
  if (auto* r = active.load(std::memory_order_relaxed))
    r->phase.store(previous_, std::memory_order_relaxed);
}

void table_site(const void* first, const void* access, uint64_t pc, unsigned reg,
                unsigned width, bool write) {
  auto* r = active.load(std::memory_order_relaxed);
  if (!r || !r->registers || reg >= 16 || uintptr_t(first) > uintptr_t(access)) return;
  if (!r->sites.empty() && r->sites.back().access >= uintptr_t(first)) r->reset();
  r->sites.push_back({uintptr_t(first), uintptr_t(access), pc, reg, width, write});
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
