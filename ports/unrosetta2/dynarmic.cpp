// SPDX-License-Identifier: GPL-3.0-or-later
// Design reference: teamCreating/wsm, crates/wsm-dynarmic-sys (A64 callbacks,
// single-CPU exclusive monitor and 24 MHz guest counter). No Win64/Rust bridge.

#include "backend.h"

#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <optional>

namespace cider::unrosetta2 {
namespace {

namespace a64 = Dynarmic::A64;
using Dynarmic::HaltReason;
using a64::Vector;
using AtomicResult = a64::AtomicCompareExchangeResult;
constexpr uint32_t kCounterHz = 24'000'000;
constexpr auto kSvc = HaltReason::UserDefined1;

class Callbacks final : public a64::UserCallbacks {
 public:
  explicit Callbacks(const Guest& guest) : guest_(guest) {}

  a64::Jit* jit = nullptr;
  const char* fault = nullptr;
  uint64_t ticks = kInstructionLimit;

  std::optional<uint32_t> MemoryReadCode(uint64_t address) override {
    // Translation may look ahead across an unmapped boundary. Report a fault
    // only if the guest actually reaches that instruction (NoExecuteFault).
    const auto* p = guest_.translate(address, sizeof(uint32_t), Execute);
    if (!p) return std::nullopt;
    uint32_t instruction;
    std::memcpy(&instruction, p, sizeof instruction);
    return instruction;
  }

  uint8_t MemoryRead8(uint64_t a) override { return load<uint8_t>(a); }
  uint16_t MemoryRead16(uint64_t a) override { return load<uint16_t>(a); }
  uint32_t MemoryRead32(uint64_t a) override { return load<uint32_t>(a); }
  uint64_t MemoryRead64(uint64_t a) override { return load<uint64_t>(a); }
  Vector MemoryRead128(uint64_t a) override { return load<Vector>(a); }

  void MemoryWrite8(uint64_t a, uint8_t v) override { store(a, v); }
  void MemoryWrite16(uint64_t a, uint16_t v) override { store(a, v); }
  void MemoryWrite32(uint64_t a, uint32_t v) override { store(a, v); }
  void MemoryWrite64(uint64_t a, uint64_t v) override { store(a, v); }
  void MemoryWrite128(uint64_t a, Vector v) override { store(a, v); }

  bool MemoryWriteExclusive8(uint64_t a, uint8_t v, uint8_t e) override { return exclusive(a, v, e); }
  bool MemoryWriteExclusive16(uint64_t a, uint16_t v, uint16_t e) override { return exclusive(a, v, e); }
  bool MemoryWriteExclusive32(uint64_t a, uint32_t v, uint32_t e) override { return exclusive(a, v, e); }
  bool MemoryWriteExclusive64(uint64_t a, uint64_t v, uint64_t e) override { return exclusive(a, v, e); }
  bool MemoryWriteExclusive128(uint64_t a, Vector v, Vector e) override { return exclusive(a, v, e); }

  AtomicResult MemoryAtomicCompareExchange(uint64_t address, size_t size, void* expected,
                                           const void* desired) override {
    // This static runner has one guest CPU and no concurrent memory users.
    auto* p = access(address, size, Read | Write);
    if (!p) return AtomicResult::Abort;
    if (std::memcmp(p, expected, size) != 0) {
      std::memcpy(expected, p, size);
      return AtomicResult::Mismatch;
    }
    std::memcpy(p, desired, size);
    return AtomicResult::Exchanged;
  }

  void CallSVC(uint32_t immediate) override {
    if (immediate != 0x80) fault = "unexpected ARM64 SVC";
    jit->HaltExecution(kSvc);
  }

  void ExceptionRaised(uint64_t, a64::Exception exception) override {
    fault = exception == a64::Exception::NoExecuteFault ? "instruction fetch fault" : "ARM64 exception";
    jit->HaltExecution(HaltReason::UserDefined2);
  }

  void InterpreterFallback(uint64_t, size_t) override {
    fault = "instruction not supported by Dynarmic";
    jit->HaltExecution(HaltReason::UserDefined2);
  }

  void InstructionCacheOperationRaised(a64::InstructionCacheOperation op, uint64_t address) override {
    if (op == a64::InstructionCacheOperation::InvalidateByVAToPoU)
      jit->InvalidateCacheRange(address & ~uint64_t{63}, 64);
    else
      jit->ClearCache();
  }

  void AddTicks(uint64_t elapsed) override { ticks -= std::min(ticks, elapsed); }
  uint64_t GetTicksRemaining() override { return ticks; }
  uint64_t GetCNTPCT() override {
    using Counter = std::chrono::duration<uint64_t, std::ratio<1, kCounterHz>>;
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<Counter>(now).count();
  }

 private:
  const Guest& guest_;

  uint8_t* access(uint64_t address, size_t size, uint32_t mode) {
    auto* p = guest_.translate(address, size, mode);
    if (!p) {
      fault = (mode & Write) ? "guest write fault" : "guest read fault";
      jit->HaltExecution(HaltReason::MemoryAbort);
    }
    return p;
  }

  template <class T> T load(uint64_t address) {
    T value{};
    if (const auto* p = access(address, sizeof(T), Read)) std::memcpy(&value, p, sizeof(T));
    return value;
  }

  template <class T> void store(uint64_t address, T value) {
    if (auto* p = access(address, sizeof(T), Write)) std::memcpy(p, &value, sizeof(T));
  }

  template <class T> bool exclusive(uint64_t address, T value, T expected) {
    return MemoryAtomicCompareExchange(address, sizeof(T), &expected, &value) == AtomicResult::Exchanged;
  }
};

}  // namespace

int execute(const Guest& guest) {
  Callbacks callbacks(guest);
  Dynarmic::ExclusiveMonitor monitor(1);
  uint64_t tpidr = 0, tpidrro = 0;
  a64::UserConfig config{};
  config.callbacks = &callbacks;
  config.global_monitor = &monitor;
  config.tpidr_el0 = &tpidr;
  config.tpidrro_el0 = &tpidrro;
  config.cntfrq_el0 = kCounterHz;
  config.wall_clock_cntpct = true;
  config.check_halt_on_memory_access = true;
  config.enable_cycle_counting = true;
  config.code_cache_size = 64 * 1024 * 1024;

  a64::Jit jit(config);
  callbacks.jit = &jit;
  jit.SetSP(guest.sp);
  jit.SetPC(guest.pc);
  while (callbacks.ticks) {
    const auto reason = jit.Run();
    if (callbacks.fault) return execution_error(callbacks.fault, jit.GetPC());
    if (Dynarmic::Has(reason, kSvc)) {
      Trap trap{jit.GetRegister(16), {jit.GetRegister(0), jit.GetRegister(1),
                                    jit.GetRegister(2), jit.GetRegister(3)}, jit.GetPstate()};
      dispatch(guest, trap);
      jit.SetRegister(0, trap.x[0]);
      jit.SetRegister(1, trap.x[1]);
      jit.SetPstate(trap.nzcv);
    } else if (!!reason && !Dynarmic::Has(reason, HaltReason::CacheInvalidation)) {
      return execution_error("unexpected Dynarmic halt", jit.GetPC());
    }
  }
  return execution_error("instruction budget exhausted without exit", jit.GetPC());
}

}  // namespace cider::unrosetta2
