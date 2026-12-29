// SPDX-License-Identifier: GPL-3.0-or-later
#include "loop_runtime.h"

#include "arch/arm64/threads/thread_scheduler.h"

#include <algorithm>
#include <bit>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <unistd.h>

namespace cider::unrosetta2::native {

std::unique_ptr<LoopRuntime> LoopRuntime::create(const Guest& guest) {
  const char* mode = std::getenv("CIDER_NATIVE_LOOPS");
  const char* stats = std::getenv("CIDER_NATIVE_LOOP_STATS");
  const bool trace = stats && !std::strcmp(stats, "1");
  // The desktop probe correlates guest service names with /proc CPU
  // samples even in the control run, without clocks around every JIT call.
  auto identify = [&](const char* path) {
    if (trace || (stats && !std::strcmp(stats, "identity")))
      std::fprintf(stderr, "[native-engine] host=%d pid=%" PRIu64 " path=%s\n",
                   getpid(), guest.pid, path);
  };
  if (!mode || (std::strcmp(mode, "libc") && std::strcmp(mode, "intel"))) {
    identify("off");
    return {};
  }
  ArmLoopRegistry registry;
  if (!registry.bind_cache(guest)) {
    identify("off");
    return {};
  }
  const auto path = !std::strcmp(mode, "intel") ? LoopPath::intel : LoopPath::libc;
  std::shared_ptr<const IntelImage> image;
  if (path == LoopPath::intel) {
    const char* file = std::getenv("CIDER_NATIVE_INTEL_DSC");
    std::string error;
    if (file && *file) image = IntelImage::load(file, error);
    if (!image) {
      identify("off");
      if (trace) std::fprintf(stderr, "[native-loop] Intel disabled: %s\n",
                              error.empty() ? "missing CIDER_NATIVE_INTEL_DSC" : error.c_str());
      return {};
    }
  }
  identify(mode);
  return std::unique_ptr<LoopRuntime>(new LoopRuntime(registry, std::move(image), path, trace));
}

LoopRuntime::LoopRuntime(ArmLoopRegistry registry, std::shared_ptr<const IntelImage> image,
                         LoopPath path, bool trace)
    : registry_(registry), bridge_(std::move(image)), policy_{path}, trace_(trace) {
  // With lazy read translations, RO and RW reach similar steady-state
  // throughput. Use the same threshold in the guard and executor, measured
  // on the residual X2 after the original prologue, not the ABI size.
  policy_.move_ro = policy_.move_rw = path == LoopPath::intel ? 6144 : 3072;
  policy_.fill = path == LoopPath::intel ? 12288 : 7680;
  const char* shared = std::getenv("CIDER_NATIVE_SHARED_MOVES");
  policy_.shared_moves = path == LoopPath::libc && shared && !std::strcmp(shared, "1");
  const auto entries = registry_.entries();
  for (size_t i = 0; i < entries.size(); ++i) {
    const bool move = entries[i].kind == LoopKind::move;
    const auto minimum = move ? std::min(policy_.move_rw, policy_.move_ro) : policy_.fill;
    guards[i] = {entries[i].pc, 0, static_cast<uint32_t>(minimum), move ? 32u : 64u};
  }
}

LoopRuntime::~LoopRuntime() {
  // A child may exec before ever hitting a guard in its inherited JIT.
  if (trace_ && stats_.jit_calls && stats_.host == getpid()) report();
}

uint64_t LoopRuntime::thread_ns() {
  timespec now{};
  clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now);
  return uint64_t(now.tv_sec) * 1000000000 + now.tv_nsec;
}

void LoopRuntime::check_process(const Guest& guest) {
  const auto host = getpid();
  if (stats_.pid != guest.pid || stats_.host != host) {
    stats_ = {};
    stats_.host = host;
    stats_.pid = guest.pid;
  }
}

void LoopRuntime::record_jit(const Guest& guest, uint64_t elapsed) {
  check_process(guest);
  stats_.jit_ns += elapsed;
  if (++stats_.jit_calls % 16384 == 0) report();
}

LoopResult LoopRuntime::run(Guest& guest, thread::CpuContext& cpu, uint64_t budget) {
  auto guard = std::find_if(guards.begin(), guards.end(),
                            [&](const Guard& g) { return g.pc == cpu.pc; });
  if (guard == guards.end()) return {Status::invalid_return, Skip::site};
  const auto size = cpu.x[2];
  const auto start = trace_ ? thread_ns() : 0;
  const auto result = bridge_.run_loop(registry_, guest, cpu, budget, policy_);
  // The guard consumes this hint once on resume. Only a direct self-link
  // may return to the original loop body without another entry check.
  guard->bypass = cpu.x[2];
  if (trace_) {
    const auto elapsed = thread_ns() - start;
    check_process(guest);
    stats_.bridge_ns += elapsed;
    const size_t bin = size < 8192 ? 0 : size < 16384 ? 1 : size < 65536 ? 2 : 3;
    ++stats_.sizes[guard->stride == 64][bin];
    ++stats_.requests;
    ++stats_.outcomes[static_cast<size_t>(result.skip)];
    if (result.status == Status::completed) ++stats_.hits[guard - guards.begin()];
    stats_.bytes += result.bytes;
    if (result.shared_move) {
      ++stats_.shared_moves;
      stats_.shared_bytes += result.bytes;
    }
    stats_.ticks += result.ticks;
    if (std::has_single_bit(stats_.requests)) report();
  }
  return result;
}

void LoopRuntime::report() const {
  const auto& s = stats_;
  const auto& o = s.outcomes;
  std::fprintf(stderr, "[native-loop] host=%d pid=%" PRIu64 " path=%s requests=%" PRIu64
               " hits=%" PRIu64 " bytes=%" PRIu64 " ticks=%" PRIu64
               " move=%" PRIu64 " fill=%" PRIu64 " site=%" PRIu64 " budget=%" PRIu64
               " pattern=%" PRIu64 " mapping=%" PRIu64 " overlap=%" PRIu64
               " threshold=%" PRIu64 " backend=%" PRIu64
               " jit_ns=%" PRIu64 " bridge_ns=%" PRIu64
               " m0=%" PRIu64 " m1=%" PRIu64 " m2=%" PRIu64 " m3=%" PRIu64
               " f0=%" PRIu64 " f1=%" PRIu64 " f2=%" PRIu64 " f3=%" PRIu64
               " shared_moves=%" PRIu64 " shared_bytes=%" PRIu64 "\n",
               s.host, s.pid, policy_.path == LoopPath::intel ? "intel" : "libc",
               s.requests, o[0], s.bytes, s.ticks, s.hits[0] + s.hits[1],
               s.hits[2] + s.hits[3], o[1], o[2], o[3], o[4], o[5], o[6], o[7],
               s.jit_ns, s.bridge_ns,
               s.sizes[0][0], s.sizes[0][1], s.sizes[0][2], s.sizes[0][3],
               s.sizes[1][0], s.sizes[1][1], s.sizes[1][2], s.sizes[1][3],
               s.shared_moves, s.shared_bytes);
}

}  // namespace cider::unrosetta2::native
