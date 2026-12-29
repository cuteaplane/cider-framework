// SPDX-License-Identifier: GPL-3.0-or-later
#include "loop_runtime.h"

#include "arch/arm64/threads/thread_scheduler.h"

#include <bit>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <unistd.h>

namespace cider::unrosetta2::native {

struct LoopRuntime::Stats {
  struct Rule {
    uint64_t requests = 0, bytes = 0, ticks = 0;
    uint64_t shared_moves = 0, shared_bytes = 0;
    uint64_t hit_ns = 0, decline_ns = 0, invalid_ns = 0, invalid = 0;
    std::array<uint64_t, 4> sizes{};
    std::array<uint64_t, static_cast<size_t>(Skip::backend) + 1> outcomes{};

    uint64_t count(Skip reason) const { return outcomes[static_cast<size_t>(reason)]; }
  };
  int host = 0;
  uint64_t pid = 0, requests = 0, jit_calls = 0, jit_ns = 0;
  std::array<Rule, kRules.size() + 1> rules{};
};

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
  auto runtime = std::unique_ptr<LoopRuntime>(new LoopRuntime(registry, std::move(image), path, trace));
  // bind_cache already verified the main header UUID and the mapped range
  // through the following bulk page. Missing comparison code leaves bulk
  // acceleration enabled.
  static_assert(CompareRule::page_offset + kPageSize == NativeRule::page_offset);
  const auto page = guest.cache_base + CompareRule::page_offset;
  const char* compare = std::getenv("CIDER_NATIVE_COMPARE");
  if (compare && !std::strcmp(compare, "1") &&
      runtime->compare_.bind(guest, page, NativeRule::uuid)) {
    runtime->storage_.back() = {page + CompareRule::prologue, 0, CompareRule::minimum};
    runtime->guards = runtime->storage_;
  }
  return runtime;
}

LoopRuntime::LoopRuntime(ArmLoopRegistry registry, std::shared_ptr<const IntelImage> image,
                         LoopPath path, bool trace)
    : registry_(registry), bridge_(std::move(image)), policy_(LoopPolicy::automatic(path)) {
  if (trace) stats_ = std::make_unique<Stats>();
  const char* shared = std::getenv("CIDER_NATIVE_SHARED_MOVES");
  policy_.shared_moves = shared && !std::strcmp(shared, "1");
  for (size_t i = 0; i < kRules.size(); ++i)
    guards[i] = {registry_.pc(i), 0, policy_.guard_minimum(kRules[i].kind)};
}

LoopRuntime::~LoopRuntime() {
  // A child may exec before ever hitting a guard in its inherited JIT.
  if (stats_ && stats_->jit_calls && stats_->host == getpid()) report();
}

uint64_t LoopRuntime::thread_ns() {
  timespec now{};
  clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now);
  return uint64_t(now.tv_sec) * 1000000000 + now.tv_nsec;
}

void LoopRuntime::check_process(const Guest& guest) {
  const auto host = getpid();
  if (stats_->pid != guest.pid || stats_->host != host) {
    *stats_ = {};
    stats_->host = host;
    stats_->pid = guest.pid;
  }
}

void LoopRuntime::record_jit(const Guest& guest, uint64_t elapsed) {
  check_process(guest);
  stats_->jit_ns += elapsed;
  if (++stats_->jit_calls % 16384 == 0) report();
}

LoopResult LoopRuntime::run(Guest& guest, thread::CpuContext& cpu, uint64_t budget) {
  const auto size = cpu.x[BulkRegisters::count];
  const auto start = stats_ ? thread_ns() : 0;
  const auto match = registry_.match(guest, cpu.pc);
  LoopResult result;
  if (match.slot < kRules.size()) {
    result = execute_match(bridge_, match, guest, cpu, budget, policy_);
    // Only a bulk entry needs a one-shot bypass on resumption.
    guards[match.slot].bypass = cpu.x[BulkRegisters::count];
  } else if (compare_.at_first_equal(cpu.pc)) {
    result = compare_.after_first_equal(guest, cpu, budget);
  } else {
    return {Status::invalid_return, Skip::site};
  }
  if (stats_) {
    const auto elapsed = thread_ns() - start;
    check_process(guest);
    auto& r = stats_->rules[match.slot];
    ++r.requests;
    ++r.sizes[size < 8192 ? 0 : size < 16384 ? 1 : size < 65536 ? 2 : 3];
    ++r.outcomes[static_cast<size_t>(result.skip)];
    switch (result.status) {
      case Status::completed:
        r.hit_ns += elapsed;
        r.bytes += result.bytes;
        r.ticks += result.ticks;
        if (result.shared_move) {
          ++r.shared_moves;
          r.shared_bytes += result.bytes;
        }
        break;
      case Status::declined:
        r.decline_ns += elapsed;
        break;
      case Status::invalid_return:
        ++r.invalid;
        r.invalid_ns += elapsed;
        break;
    }
    if (std::has_single_bit(++stats_->requests)) report();
  }
  return result;
}

void LoopRuntime::report() const {
  const auto& s = *stats_;
  const char* path = policy_.path == LoopPath::intel ? "intel" : "libc";
  Stats::Rule total;
  uint64_t moves = 0, fills = 0, bridge_ns = 0;
  std::array<uint64_t, 4> move_sizes{}, fill_sizes{};
  for (size_t i = 0; i < guards.size(); ++i) {
    const auto& r = s.rules[i];
    if (!r.requests) continue;
    const char* name = i == kRules.size() ? "memcmp" : kRules[i].name;
    std::fprintf(stderr, "[native-rule] host=%d pid=%" PRIu64 " path=%s rule=%s"
                 " requests=%" PRIu64 " hits=%" PRIu64 " bytes=%" PRIu64 " ticks=%" PRIu64
                 " hit_ns=%" PRIu64 " decline_ns=%" PRIu64 " invalid_ns=%" PRIu64
                 " invalid=%" PRIu64 " site=%" PRIu64 " budget=%" PRIu64 " pattern=%" PRIu64
                 " mapping=%" PRIu64 " overlap=%" PRIu64 " threshold=%" PRIu64 " backend=%" PRIu64
                 " n0=%" PRIu64 " n1=%" PRIu64 " n2=%" PRIu64 " n3=%" PRIu64
                 " shared_moves=%" PRIu64 " shared_bytes=%" PRIu64 " snapshot=%" PRIu64 "\n",
                 s.host, s.pid, path, name, r.requests, r.count(Skip::none), r.bytes, r.ticks,
                 r.hit_ns, r.decline_ns, r.invalid_ns, r.invalid, r.count(Skip::site),
                 r.count(Skip::budget_or_tail), r.count(Skip::pattern), r.count(Skip::mapping),
                 r.count(Skip::overlap), r.count(Skip::threshold), r.count(Skip::backend),
                 r.sizes[0], r.sizes[1], r.sizes[2], r.sizes[3],
                 r.shared_moves, r.shared_bytes, s.requests);

    // Keep the original move/fill histograms specific to bulk operations.
    if (i < kRules.size()) {
      const bool move = kRules[i].kind == LoopKind::move;
      (move ? moves : fills) += r.count(Skip::none);
      auto& sizes = move ? move_sizes : fill_sizes;
      for (size_t j = 0; j < sizes.size(); ++j) sizes[j] += r.sizes[j];
    }
    for (size_t j = 0; j < r.outcomes.size(); ++j) total.outcomes[j] += r.outcomes[j];
    total.bytes += r.bytes;
    total.ticks += r.ticks;
    total.shared_moves += r.shared_moves;
    total.shared_bytes += r.shared_bytes;
    bridge_ns += r.hit_ns + r.decline_ns + r.invalid_ns;
  }
  std::fprintf(stderr, "[native-loop] host=%d pid=%" PRIu64 " path=%s requests=%" PRIu64
               " hits=%" PRIu64 " bytes=%" PRIu64 " ticks=%" PRIu64
               " move=%" PRIu64 " fill=%" PRIu64 " site=%" PRIu64 " budget=%" PRIu64
               " pattern=%" PRIu64 " mapping=%" PRIu64 " overlap=%" PRIu64
               " threshold=%" PRIu64 " backend=%" PRIu64
               " jit_ns=%" PRIu64 " bridge_ns=%" PRIu64
               " m0=%" PRIu64 " m1=%" PRIu64 " m2=%" PRIu64 " m3=%" PRIu64
               " f0=%" PRIu64 " f1=%" PRIu64 " f2=%" PRIu64 " f3=%" PRIu64
               " shared_moves=%" PRIu64 " shared_bytes=%" PRIu64 "\n",
               s.host, s.pid, path, s.requests, total.count(Skip::none), total.bytes, total.ticks,
               moves, fills, total.count(Skip::site),
               total.count(Skip::budget_or_tail), total.count(Skip::pattern), total.count(Skip::mapping),
               total.count(Skip::overlap), total.count(Skip::threshold), total.count(Skip::backend),
               s.jit_ns, bridge_ns,
               move_sizes[0], move_sizes[1], move_sizes[2], move_sizes[3],
               fill_sizes[0], fill_sizes[1], fill_sizes[2], fill_sizes[3],
               total.shared_moves, total.shared_bytes);
}

}  // namespace cider::unrosetta2::native
