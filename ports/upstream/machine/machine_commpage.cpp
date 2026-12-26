// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel integration: idroid::commpage on x86_64.
//
// Replaces upstream kernel/commpage.cpp (ARM commpages, CNTVCT_EL0 timebase and
// HWCAP capability probing) with B3's x86_64 Commpage at 0x00007FFFFFE00000 and
// its calibrated nanosecond clock. Shared kernel units retain their internal
// 1 GHz nanosecond ABI; translated guests select a different ns source and
// convert the guest-visible counter/deadline at their own ABI boundary.

#include "commpage.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <ctime>

#include "arch/x86_64/machine/commpage.h"
#include "log.h"
#include "quiescent.h"
#include "threads.h"
#include "upstream/machine/machine_abi.h"
#include "upstream/machine/machine_diag.h"
#include "upstream/machine/platform_clock.h"

namespace idroid::commpage {
namespace {

std::atomic<uint64_t> g_quiescent_counter{0};
quiescent::Pace g_quiescent_pace{0};
std::atomic<bool> g_installed{false};

constexpr cider::upstream::platform_clock::Provider native_provider{
    cider::api::kX86Clock, &cider::arch::x86_64::machine::clock_now_ns};

uint64_t now_ns() {
  return cider::upstream::platform_clock::current_or_bind(native_provider).read_internal_ns();
}

}  // namespace

// Keep all directly compiled ikernel time conversions and quiescent pace
// coherent; this is internal frequency, not the translated guest ABI.
static_assert(machine::kFrequency == cider::api::kInternalFrequencyHz);
uint64_t frequency() { return cider::api::kInternalFrequencyHz; }

uint64_t absolute_time() { return now_ns(); }

uint64_t wait_until(uint64_t deadline) {
  const uint64_t now = absolute_time();
  if (deadline <= now) return 0;
  const uint64_t ns = deadline - now;
  const timespec ts = {static_cast<time_t>(ns / 1000000000ull),
                       static_cast<long>(ns % 1000000000ull)};
  threads::BlockingGuard bg;
  if (::nanosleep(&ts, nullptr) < 0 && errno == EINTR) return 14;  // KERN_ABORTED
  return 0;
}

void update_fast_time(bool /*allow*/) {
  // x86_64 guests enter through the Cider dispatcher; there is no ARM fast-SVC
  // entry path reading the fast-time globals.
}

uint64_t host_frequency() { return machine::kFrequency; }

uint64_t reported_frequency() { return machine::kFrequency; }

void quiescent_tick() {
  // B3's Commpage page is read-only after install; keep the CPU quiescent pace
  // and counter in kernel state.  The counter advances at most once per
  // quiescent::kStepHz interval and is safe across threads.
  quiescent::Claim step;
  if (quiescent::claim(g_quiescent_counter, g_quiescent_pace, now_ns(),
                       machine::kFrequency, &step)) {
    quiescent::publish(g_quiescent_counter, g_quiescent_pace, step, now_ns);
  }
}

uint64_t quiescent_counter() noexcept {
  return g_quiescent_counter.load(std::memory_order_acquire);
}

void install() {
  using namespace cider::arch::x86_64::machine;
  if (!cider::upstream::platform_clock::bind(native_provider))
    fatal("native commpage install requested in a different guest clock domain");
  CommpageError error{};
  const CommpageStatus status = install_commpage(&error);
  if (status != CommpageStatus::ok) {
    fatal("commpage map failed (status %d, errno %d)",
          static_cast<int>(status), error.host_errno);
  }
  g_quiescent_pace.store(now_ns() & ~1ull, std::memory_order_relaxed);
  g_installed.store(true, std::memory_order_release);

  const MachineInfo& info = machine_info();
  ILOG(kLoad,
       "commpage x86_64 caps %#llx ncpu %u mem %llu timebase %llu/%llu, "
       "clock %llu Hz (TSC %llu Hz, %s)",
       static_cast<unsigned long long>(info.commpage_capabilities),
       static_cast<unsigned>(info.logical_cpus),
       static_cast<unsigned long long>(info.memory_size),
       static_cast<unsigned long long>(kTimebaseNumer),
       static_cast<unsigned long long>(kTimebaseDenom),
       static_cast<unsigned long long>(machine::kFrequency),
       static_cast<unsigned long long>(info.clock.tsc_hz),
       info.clock.tsc_reliable ? "TSC" : "MONOTONIC_RAW");
}

}  // namespace idroid::commpage
