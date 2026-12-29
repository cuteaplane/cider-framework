// SPDX-License-Identifier: GPL-3.0-or-later
// Link ONLY into a dedicated CLI with --wrap on create_engine(Guest&).
#include "arch/arm64/fastmem/coverage.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <charconv>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string_view>
#include <unistd.h>

namespace cider::unrosetta2 {
namespace {
using namespace fastmem;

class Sampled final : public Engine {
 public:
  Sampled(unsigned rate, bool control) : rate_(rate) { sink_.control = control; }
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
    print("p11q", 0, q.total);
    for (const auto& [pc, s] : q.sites) print("p11pc", pc, s);
    return result;
  }

 private:
  unsigned rate_;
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
  auto proxy = std::make_unique<Sampled>(rate, control);
  Survey::Bind scope(proxy->sink_);
  proxy->engine_ = real_factory(guest);
  if (!proxy->engine_) return {};
  std::fprintf(stderr, "p11start %d %u %s\n", getpid(), rate, control ? "control" : "dependent");
  return proxy;
}
}  // namespace cider::unrosetta2
