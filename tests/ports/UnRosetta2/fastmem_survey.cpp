// SPDX-License-Identifier: GPL-3.0-or-later
// Link ONLY into a dedicated CLI with --wrap on create_engine(Guest&).
#include "arch/arm64/fastmem/coverage.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <algorithm>
#include <charconv>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <random>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace cider::unrosetta2 {
namespace {
using namespace fastmem;

// Stopped Guest only. Keep the actual mapping, even if Window::eligible
// rejects it. Never dereference host storage or normalize a tagged address.
using Target = std::pair<std::string_view, const Mapping*>;

Target target(const Guest& guest, uint64_t va) {
  constexpr auto limit = arch::arm64::kGuestAddressLimit;
  if (!guest.memory_consistent()) return {"inconsistent", nullptr};
  if (va >> 56) return {"tagged", nullptr};
  if (va > limit - 8) return {"outside", nullptr};
  const auto& maps = guest.mappings;
  const auto m = std::lower_bound(maps.begin(), maps.end(), va,
      [](const Mapping& item, uint64_t address) { return item.end <= address; });
  if (m == maps.end() || m->begin > va) return {"gap", nullptr};
  if (m->end - va < 8) return {"split", nullptr};
  if (!m->host || !m->epoch || m->end > limit || (m->begin | m->end) % kPageSize)
    return {"invalid", nullptr};
  if (!(m->protection & Read)) return {"denied", nullptr};
  if (m->local_alias) return {m->external ? "external-alias" : "alias", &*m};
  if (m->shared) return {m->external ? "external-shared" : "shared", &*m};
  if (m->object_id != m->epoch) return {"other-id", &*m};
  return {m->external ? "direct" : "anon", &*m};
}

// Cache is an address envelope, not proof of a particular file or image.
const char* region(const Guest& guest, const Mapping& m, uint64_t sp) {
  if (m.begin <= sp && sp < m.end) return "sp";
  constexpr auto limit = arch::arm64::kGuestAddressLimit;
  if (guest.cache_base && guest.cache_base < limit && guest.cache_size &&
      guest.cache_size <= limit - guest.cache_base) {
    const auto end = guest.cache_base + guest.cache_size;
    if (m.begin >= guest.cache_base && m.end <= end) return "cache";
    if (m.begin < end && m.end > guest.cache_base) return "partial";
  }
  return "other";
}

const char* permissions(uint32_t bits) {
  static constexpr const char* names[]{"---", "r--", "-w-", "rw-", "--x", "r-x", "-wx", "rwx"};
  return bits < 8 ? names[bits] : "???";
}

struct Interval {
  size_t reads = 0, same = 0;
  std::vector<uint64_t> addresses;

  // All addresses already fit in this one mapping. A window starting at
  // the page of its lowest read reaches furthest right, clipped at m.end.
  size_t best() {
    std::sort(addresses.begin(), addresses.end());
    size_t result = 0, right = 0;
    for (size_t left = 0; left < addresses.size(); ++left) {
      const auto begin = addresses[left] & ~(kPageSize - 1);
      while (right < addresses.size() && addresses[right] <= begin + Window::capacity - 8)
        ++right;
      result = std::max(result, right - left);
    }
    return result;
  }
};

struct Ranges {
  std::map<Target, Interval> intervals;
  const Mapping* prior = nullptr;

  void add(Target t, uint64_t va) {
    auto& row = intervals[t];
    ++row.reads;
    if (t.second) {
      row.same += prior == t.second;
      row.addresses.push_back(va);
    }
    prior = t.second;
  }

  void print(const Guest& guest, uint64_t sp, uint64_t quantum, uint64_t pc) {
    for (auto& [key, row] : intervals) {
      const auto& [kind, m] = key;
      std::fprintf(stderr, "p11map %d %" PRIu64 " %" PRIx64 " %zu %zu %zu %" PRIx64
                   " %" PRIx64 " %" PRIu64 " %s %s %s %s\n", getpid(), quantum, pc,
                   row.reads, row.same, row.best(), m ? m->begin : 0, m ? m->end : 0,
                   m ? m->epoch : 0, permissions(m ? m->protection : 0),
                   permissions(m ? m->maximum : 0), kind.data(), m ? region(guest, *m, sp) : "none");
    }
  }
};

class Sampled final : public Engine {
 public:
  Sampled(unsigned rate, bool control, bool ranges) : rate_(rate), ranges_(ranges) {
    sink_.control = control;
  }
  Survey sink_;
  std::unique_ptr<Engine> engine_;  // destroy private code before its sink

  const char* prepare_context(const thread::CpuContext& cpu) override {
    return engine_->prepare_context(cpu);
  }

  api::ExecutionQuantumResult run(Guest& guest, thread::CpuContext& cpu, size_t budget) override {
    ++quantum_;
    const bool active = std::uniform_int_distribution<unsigned>(1, rate_)(rng_) == 1;
    Survey::Bind scope(sink_);
    // A prospective choice, known before the first instruction executes.
    const Window::Ticket sp{cpu.sp, active ? guest.wait_identity(cpu.sp, 8, Read) : 0};
    sink_.start(active);
    const auto result = engine_->run(guest, cpu, budget);
    const auto events = sink_.stop();
    if (!active) return result;
    if (events.size() == Survey::capacity || result.stop == api::ExecutionStop::Fault) {
      std::fprintf(stderr, "p11drop %d %" PRIu64 " %s\n", getpid(), quantum_,
                   events.size() == Survey::capacity ? "capacity" : "fault");
      return result;
    }
    const auto q = measure(guest, events, previous_, sp);
    if (q.total.best) previous_ = q.total.ticket;
    Ranges total;
    std::map<uint64_t, Ranges> sites;
    if (ranges_) {
      for (auto it = events.rbegin(); it != events.rend(); ++it) {
        const auto t = target(guest, it->va);
        total.add(t, it->va);
        sites[it->pc].add(t, it->va);
      }
    }
    print("p11q", 0, q.total);
    if (ranges_) total.print(guest, sp.address, quantum_, 0);
    for (const auto& [pc, s] : q.sites) {
      print("p11pc", pc, s);
      if (ranges_) sites.at(pc).print(guest, sp.address, quantum_, pc);
    }
    return result;
  }

 private:
  unsigned rate_;
  bool ranges_;
  uint64_t quantum_ = 0;
  std::minstd_rand rng_{20261229};
  Window::Ticket previous_{};

  void print(const char* kind, uint64_t pc, const Coverage& c) const {
    std::fprintf(stderr, "%s %d %" PRIu64 " %" PRIx64 " %zu %zu %zu %zu %zu %zu %" PRIx64
                 " %" PRIx64 " %" PRIu64 " %zu %" PRIx64 " %zu\n", kind, getpid(), quantum_, pc, c.reads, c.eligible,
                 c.best, c.first, c.common, c.reuse, c.optimal.begin, c.optimal.end, c.ticket.epoch, c.locality, c.raw_begin, c.stack);
  }
};
}  // namespace

std::unique_ptr<Engine> real_factory(Guest&) asm("__real__ZN5cider10unrosetta213create_engineERNS0_5GuestE");
std::unique_ptr<Engine> survey_factory(Guest&) asm("__wrap__ZN5cider10unrosetta213create_engineERNS0_5GuestE");

std::unique_ptr<Engine> survey_factory(Guest& guest) {
  const char* env = std::getenv("CIDER_P11_SAMPLE");
  if (!env) return real_factory(guest);
  const std::string_view arg(env);
  unsigned rate = 0;
  const auto [end, error] = std::from_chars(env, env + arg.size(), rate);
  if (error != std::errc{} || end != env + arg.size() || !rate) return real_factory(guest);
  const char* mode = std::getenv("CIDER_P11_CONTROL");
  const bool control = mode && std::string_view(mode) == "1";
  const char* detail = std::getenv("CIDER_P11_RANGES");
  const bool ranges = detail && std::string_view(detail) == "1";
  auto proxy = std::make_unique<Sampled>(rate, control, ranges);
  Survey::Bind scope(proxy->sink_);
  proxy->engine_ = real_factory(guest);
  if (!proxy->engine_) return {};
  std::fprintf(stderr, "p11start %d %u %s%s\n", getpid(), rate, control ? "control" : "dependent",
               ranges ? " ranges" : "");
  return proxy;
}
}  // namespace cider::unrosetta2
