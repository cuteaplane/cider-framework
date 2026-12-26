// SPDX-License-Identifier: GPL-3.0-or-later
// Design reference: teamCreating/wsm (x86sim/dynarmic A64 callbacks, 24 MHz
// counter, single-CPU exclusive monitor and an inline page table for writable
// guest pages). WSM's Rust bridge is replaced by direct C++ callbacks.

#include "backend.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <sys/mman.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <optional>

namespace cider::unrosetta2 {
namespace {

namespace a64 = Dynarmic::A64;
using Dynarmic::HaltReason;
using a64::Vector;
using AtomicResult = a64::AtomicCompareExchangeResult;

constexpr unsigned kFastPageShift = 12;  // Dynarmic x86sim page table granularity
constexpr unsigned kFastAddressBits = 35;
constexpr size_t kFastEntries = size_t{1} << (kFastAddressBits - kFastPageShift);
constexpr auto kSvc = HaltReason::UserDefined1;
constexpr uint64_t kTopByteMask = 0x00ffffffffffffffULL;

class Callbacks final : public a64::UserCallbacks {
 public:
  explicit Callbacks(Guest& guest) : guest_(guest) {}

  a64::Jit* jit = nullptr;
  const char* fault = nullptr;
  char fault_storage[128]{};
  uint64_t fault_pc = 0;
  uint64_t ticks = kInstructionLimit;

  std::optional<uint32_t> MemoryReadCode(uint64_t address) override {
    const auto* p = guest_.translate(address & kTopByteMask, sizeof(uint32_t), Execute);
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
    uint8_t* p = guest_.translate(address & kTopByteMask, size, Read | Write);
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

  void ExceptionRaised(uint64_t address, a64::Exception exception) override {
    fault_pc = address;
    switch (exception) {
      case a64::Exception::UnallocatedEncoding:
        fault = "ARM64 unallocated instruction";
        break;
      case a64::Exception::ReservedValue:
        fault = "ARM64 reserved instruction value";
        break;
      case a64::Exception::UnpredictableInstruction:
        fault = "ARM64 unpredictable instruction";
        break;
      case a64::Exception::Breakpoint:
        fault = "ARM64 breakpoint (BRK)";
        break;
      case a64::Exception::NoExecuteFault:
        fault = "instruction fetch fault";
        break;
      default:
        fault = "ARM64 exception/hint";
        break;
    }
    jit->HaltExecution(HaltReason::UserDefined2);
  }

  void InterpreterFallback(uint64_t address, size_t) override {
    fault_pc = address;
    fault = "instruction not supported by Dynarmic";
    jit->HaltExecution(HaltReason::UserDefined2);
  }

  void InstructionCacheOperationRaised(a64::InstructionCacheOperation op,
                                       uint64_t address) override {
    if (op == a64::InstructionCacheOperation::InvalidateByVAToPoU)
      jit->InvalidateCacheRange(address & ~uint64_t{63}, 64);
    else
      jit->ClearCache();
  }

  void AddTicks(uint64_t elapsed) override { ticks -= std::min(ticks, elapsed); }
  uint64_t GetTicksRemaining() override { return ticks; }
  uint64_t GetCNTPCT() override { return counter_ticks(); }

 private:
  Guest& guest_;

  uint8_t* access(uint64_t address, size_t size, uint32_t mode) {
    auto* p = guest_.translate(address & kTopByteMask, size, mode);
    if (!p) {
      std::snprintf(fault_storage, sizeof fault_storage, "%s at %#llx (size %zu)",
                    (mode & Write) ? "guest write fault" : "guest read fault",
                    static_cast<unsigned long long>(address), size);
      fault = fault_storage;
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
    return MemoryAtomicCompareExchange(address, sizeof(T), &expected, &value) ==
           AtomicResult::Exchanged;
  }
};

// Only fully writable pages enter Dynarmic's unchecked 4 KiB translation table.
// Read-only/execute pages and permission faults fall back to checked callbacks.
class FastTable final : public MemoryObserver {
 public:
  FastTable(Guest& guest, void** table) : guest_(guest), table_(table) {}
  ~FastTable() override {
    if (table_) munmap(table_, kFastEntries * sizeof(void*));
  }

  void set_jit(a64::Jit* jit) { jit_ = jit; }

  void populate() {
    for (const Mapping& m : guest_.mappings) {
      if ((m.protection & (Read | Write)) == (Read | Write))
        write_range(m.begin, m.end, m.protection, m.host);
    }
  }

  bool map(const Mapping& m) override {
    write_range(m.begin, m.end, m.protection, m.host);
    invalidate(m.begin, m.end - m.begin);
    return true;
  }

  bool protect(uint64_t address, uint64_t size, uint32_t protection) override {
    const Mapping* m = find(address);
    if (m) write_range(address, address + size, protection, m->host + (address - m->begin));
    invalidate(address, size);
    return true;
  }

  bool unmap(uint64_t address, uint64_t size) override {
    clear_range(address, address + size);
    invalidate(address, size);
    return true;
  }

 private:
  Guest& guest_;
  void** table_;
  a64::Jit* jit_ = nullptr;

  const Mapping* find(uint64_t address) const {
    for (const Mapping& m : guest_.mappings)
      if (address >= m.begin && address < m.end) return &m;
    return nullptr;
  }

  void write_range(uint64_t begin, uint64_t end, uint32_t protection, uint8_t* host) {
    if (!table_ || begin >= end) return;
    const bool direct = (protection & (Read | Write)) == (Read | Write);
    for (uint64_t address = begin; address < end; address += size_t{1} << kFastPageShift) {
      const uint64_t index = address >> kFastPageShift;
      if (index >= kFastEntries) break;
      table_[index] = direct ? static_cast<void*>(host + (address - begin)) : nullptr;
    }
  }

  void clear_range(uint64_t begin, uint64_t end) {
    if (!table_ || begin >= end) return;
    const uint64_t first = begin >> kFastPageShift;
    const uint64_t last = (end + ((uint64_t{1} << kFastPageShift) - 1)) >> kFastPageShift;
    for (uint64_t i = first; i < std::min<uint64_t>(last, kFastEntries); ++i) table_[i] = nullptr;
  }

  void invalidate(uint64_t address, uint64_t size) {
    if (jit_ && size) jit_->InvalidateCacheRange(address, size);
  }
};

}  // namespace

void* allocate_page_table() {
  void* table = mmap(nullptr, kFastEntries * sizeof(void*), PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  return table == MAP_FAILED ? nullptr : table;
}

class DynarmicEngine final : public Engine {
 public:
  explicit DynarmicEngine(Guest& guest)
      : guest_(guest),
        page_table_(static_cast<void**>(allocate_page_table())),
        callbacks_(guest),
        fast_table_(guest, page_table_),
        monitor_(1) {
    a64::UserConfig config{};
    config.callbacks = &callbacks_;
    config.global_monitor = &monitor_;
    config.processor_id = 0;
    config.tpidr_el0 = &tpidr_el0_;
    config.tpidrro_el0 = &tpidrro_el0_;
    config.cntfrq_el0 = kCounterHz;
    config.ctr_el0 = 0x8444C004;
    config.dczid_el0 = 4;
    config.wall_clock_cntpct = true;
    config.check_halt_on_memory_access = true;
    config.enable_cycle_counting = true;
    config.define_unpredictable_behaviour = true;
    config.ptrauth_address_keys_disabled = true;
    config.ptrauth_address_layout = a64::PAuthAddressLayout{47, false, true};
    // Shared-cache libplatform uses PACGA for non-address generic hashes.
    // A fixed process-independent QARMA5 key keeps producer and verifier
    // consistent without Apple hardware keys.
    config.ptrauth_generic_key =
        std::array<std::uint64_t, 2>{0x9e3779b97f4a7c15ULL, 0xbf58476d1ce4e5b9ULL};
    config.code_cache_size = 64 * 1024 * 1024;
    if (page_table_) {
      config.page_table = page_table_;
      config.page_table_address_space_bits = kFastAddressBits;
      config.silently_mirror_page_table = false;
      config.page_table_pointer_mask_bits = 0;
      config.detect_misaligned_access_via_page_table = 16 | 32 | 64 | 128;
      config.only_detect_misalignment_via_page_table_on_page_boundary = true;
    }
    jit_ = std::make_unique<a64::Jit>(config);
    callbacks_.jit = jit_.get();
    fast_table_.set_jit(jit_.get());
    fast_table_.populate();
    guest_.observer = &fast_table_;
  }

  ~DynarmicEngine() override {
    if (guest_.observer == &fast_table_) guest_.observer = nullptr;
  }

  const char* prepare_context(const thread::CpuContext& context) override {
    if (!guest_.memory_consistent()) return "guest VM backend rollback failed";
    if (!jit_) return "Dynarmic initialization failed";
    load(context);
    return nullptr;
  }

  api::ExecutionQuantumResult run(Guest& guest, thread::CpuContext& context, size_t budget) override {
    if (&guest != &guest_) {
      return {api::ExecutionStop::Fault, "execution engine bound to a different guest", context.pc};
    }
    if (!guest.memory_consistent())
      return {api::ExecutionStop::Fault, "guest VM backend rollback failed", context.pc};
    load(context);
    callbacks_.fault = nullptr;
    callbacks_.fault_pc = 0;
    callbacks_.fault_storage[0] = '\0';
    callbacks_.ticks = budget;
    while (callbacks_.ticks > 0) {
      const auto reason = jit_->Run();
      if (callbacks_.fault) {
        save(context);
        return {api::ExecutionStop::Fault, callbacks_.fault,
                callbacks_.fault_pc ? callbacks_.fault_pc : jit_->GetPC()};
      }
      if (Dynarmic::Has(reason, kSvc)) {
        save(context);
        return {api::ExecutionStop::Syscall, nullptr, context.pc};
      }
      if (!!reason && !Dynarmic::Has(reason, HaltReason::CacheInvalidation)) {
        save(context);
        return {api::ExecutionStop::Fault, "unexpected Dynarmic halt", jit_->GetPC()};
      }
      if (callbacks_.ticks == 0) break;
    }
    save(context);
    return {api::ExecutionStop::Budget, nullptr, context.pc};
  }

 private:
  void load(const thread::CpuContext& context) {
    jit_->SetRegisters(context.x);
    jit_->SetVectors(context.q);
    jit_->SetSP(context.sp);
    jit_->SetPC(context.pc);
    jit_->SetPstate(context.nzcv);
    jit_->SetFpcr(context.fpcr);
    jit_->SetFpsr(context.fpsr);
    tpidr_el0_ = context.tpidr_el0;
    tpidrro_el0_ = context.tpidrro_el0;
  }

  void save(thread::CpuContext& context) {
    context.x = jit_->GetRegisters();
    context.q = jit_->GetVectors();
    context.sp = jit_->GetSP();
    context.pc = jit_->GetPC();
    context.nzcv = jit_->GetPstate();
    context.fpcr = jit_->GetFpcr();
    context.fpsr = jit_->GetFpsr();
    context.tpidr_el0 = tpidr_el0_;
    context.tpidrro_el0 = tpidrro_el0_;
    context.tsd = tpidrro_el0_;
  }

  Guest& guest_;
  void** page_table_;
  Callbacks callbacks_;
  FastTable fast_table_;
  Dynarmic::ExclusiveMonitor monitor_;
  uint64_t tpidr_el0_ = 0, tpidrro_el0_ = 0;
  std::unique_ptr<a64::Jit> jit_;
};

std::unique_ptr<Engine> create_engine(Guest& guest) {
  return std::make_unique<DynarmicEngine>(guest);
}

}  // namespace cider::unrosetta2
