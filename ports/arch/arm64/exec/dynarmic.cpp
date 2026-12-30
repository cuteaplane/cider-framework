// SPDX-License-Identifier: GPL-3.0-or-later
// Design reference: teamCreating/wsm (x86sim/dynarmic A64 callbacks, 24 MHz
// counter, exclusive monitor and an inline page table for writable
// guest pages). WSM's Rust bridge is replaced by direct C++ callbacks.

#include "dynarmic_pair.h"
#ifdef CIDER_DYNARMIC_OBJC_WINDOW
#include "arch/arm64/objc/class_window.h"
#endif
#ifdef CIDER_DYNARMIC_COUNTED_PATHS
#include "arch/arm64/translation/counted_paths.h"
#endif
#include "arch/arm64/threads/thread_scheduler.h"
#ifdef CIDER_UNROSETTA2_AOT
#include "arch/arm64/aot/pretranslate.h"
#endif
#ifdef CIDER_UNROSETTA2_PROFILE
#include "arch/arm64/profile/execution_profile.h"
#endif
#ifdef CIDER_DYNARMIC_NATIVE_LOOPS
#include "arch/arm64/native_bridge/loop_runtime.h"
#endif

#include <dynarmic/common/fp/fpcr.h>
#include <dynarmic/common/fp/fpsr.h>
#include <dynarmic/common/fp/op/FPMulAdd.h>
#include <dynarmic/common/fp/unpacked.h>
#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <sys/mman.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <optional>

namespace cider::unrosetta2 {
namespace {

namespace a64 = Dynarmic::A64;
using Dynarmic::HaltReason;
using a64::Vector;
using AtomicResult = a64::AtomicCompareExchangeResult;

#ifdef CIDER_DYNARMIC_SPLIT_TABLES
// One bias per ARM64 VM page, with independent read and write permissions.
constexpr unsigned kFastPageShift = 14;
static_assert(kPageSize == (1u << kFastPageShift));
#else
constexpr unsigned kFastPageShift = 12;
#endif
// The desktop also allocates writable data near 0x7480000000. Cover the
// 39-bit guest range with sparse tables on Linux x64. Leave
// higher and tagged addresses to the checked callbacks (no mirroring).
#if defined(__linux__) && defined(__x86_64__)
constexpr unsigned kFastAddressBits = 39;
static_assert(arch::arm64::kGuestAddressLimit == (uint64_t{1} << kFastAddressBits));
constexpr bool kUsePageBias = true;
#else
constexpr unsigned kFastAddressBits = 35;
constexpr bool kUsePageBias = false;
#endif
constexpr size_t kFastEntries = size_t{1} << (kFastAddressBits - kFastPageShift);
#ifdef CIDER_DYNARMIC_SPLIT_TABLES
constexpr size_t kWriteOffset = kFastEntries;
static_assert(kWriteOffset * sizeof(void*) <= INT32_MAX && kUsePageBias);
#else
constexpr size_t kWriteOffset = 0;
#endif
constexpr size_t kTableBytes = (kFastEntries + kWriteOffset) * sizeof(void*);
constexpr auto kSvc = HaltReason::UserDefined1;
constexpr auto kInterpreted = HaltReason::UserDefined3;
constexpr uint64_t kTopByteMask = 0x00ffffffffffffffULL;

#if defined(__x86_64__)
// Like iBolo64's GuestCpu::exchange, synchronize with native operations
// on the backing bytes. A process-local lock cannot serialize against a
// peer's inlined LSE or a different host mapping of the same shared page.
template <class T>
AtomicResult locked_exchange(uint8_t* host, void* expected, const void* desired) {
  T old, next;
  std::memcpy(&old, expected, sizeof(T));
  std::memcpy(&next, desired, sizeof(T));
  bool swapped;
  if constexpr (sizeof(T) == 16) {
    // Use the same instruction as Dynarmic's x64 fastmem CASP. In
    // particular, do not let libatomic substitute a private lock.
    asm volatile("lock cmpxchg16b (%[p])"
                 : "=@ccz"(swapped), "+a"(old[0]), "+d"(old[1])
                 : [p] "r"(host), "b"(next[0]), "c"(next[1]) : "memory");
  } else {
    // The callback can receive an unaligned scalar. Keep it byte-addressed
    // rather than forming an incorrectly aligned T*.
    asm volatile("lock cmpxchg %[next], (%[p])"
                 : "=@ccz"(swapped), "+a"(old)
                 : [p] "r"(host), [next] "q"(next) : "memory");
  }
  if (swapped) return AtomicResult::Exchanged;
  std::memcpy(expected, &old, sizeof(T));
  return AtomicResult::Mismatch;
}
#endif

using Halves = std::array<uint16_t, 8>;

// Dynarmic reports scalar SCVTF/UCVTF Hd,Wn|Xn as unallocated rather
// than using InterpreterFallback. Its exception exit already advances
// the guest PC and accounts for the instruction.
bool integer_to_half(a64::Jit& jit, uint32_t insn) {
  if ((insn & 0x7ffefc00u) != 0x1ee20000u) return false;
  const unsigned rn = (insn >> 5) & 31;
  const bool wide = insn & (1u << 31);
  const bool is_signed = !(insn & (1u << 16));
  uint64_t raw = rn == 31 ? 0 : jit.GetRegister(rn);
  if (!wide) raw = static_cast<uint32_t>(raw);
  const bool negative = is_signed && (raw >> (wide ? 63 : 31));
  if (negative) raw = wide ? -raw : static_cast<uint32_t>(-raw);

  const uint32_t control = jit.GetFpcr();
  Dynarmic::FP::FPCR fpcr(control & ~0x9f00u);
  Dynarmic::FP::FPSR raised(0);
  uint16_t result = 0;
  if (raw) {
    // Every magnitude >= 2^16 overflows binary16 in all rounding modes.
    // Bound the input before normalization (its binary point is bit 62).
    const auto exact = Dynarmic::FP::ToNormalized(negative, 0, std::min<uint64_t>(raw, 65536));
    result = Dynarmic::FP::FPRound<uint16_t>(exact, fpcr, raised);
  }
  if (raised.Value() & (control >> 8) & 0x9f) return false;
  if (raised.Value()) jit.SetFpsr(jit.GetFpsr() | raised.Value());
  jit.SetVector(insn & 31, Vector{result, 0});
  return true;
}

// Use Dynarmic's software binary16 rounding and exception handling for
// scalar forms absent from the decoder. Do not widen and round twice.
bool scalar_half(a64::Jit& jit, uint32_t insn) {
  const bool multiply = (insn & 0xffc0f400u) == 0x5f009000u;  // FMUL Hd,Hn,Vm.H[index]
  const bool add_pair = (insn & 0xfffffc00u) == 0x5e30d800u;  // FADDP Hd,Vn.2H
  if (!multiply && !add_pair) return false;

  const auto src = std::bit_cast<Halves>(jit.GetVector((insn >> 5) & 31));
  constexpr uint32_t kTrapEnables = 0x9f00;
  const uint32_t control = jit.GetFpcr();
  Dynarmic::FP::FPCR fpcr(control & ~kTrapEnables);
  fpcr.AHP(false);  // alternate format applies to conversions, not arithmetic
  Dynarmic::FP::FPSR raised(0);
  uint16_t value;
  if (multiply) {
    const unsigned index = ((insn >> 9) & 4) | ((insn >> 20) & 3);  // H:L:M
    const auto rhs = std::bit_cast<Halves>(jit.GetVector((insn >> 16) & 15))[index];
    // A zero addend of the product's sign preserves negative zero.
    const uint16_t zero = (src[0] ^ rhs) & 0x8000;
    value = Dynarmic::FP::FPMulAdd(zero, src[0], rhs, fpcr, raised);
  } else {
    value = Dynarmic::FP::FPMulAdd<uint16_t>(src[0], src[1], 0x3c00, fpcr, raised);
  }
  if (raised.Value() & (control >> 8) & 0x9f) return false;
  if (raised.Value()) jit.SetFpsr(jit.GetFpsr() | raised.Value());
  jit.SetVector(insn & 31, Vector{value, 0});
  return true;
}

// Binary16 magnitude bits sort numerically, including infinity; opposite
// signs compare correctly once both signed zeroes are folded to 0.
bool compare_half(a64::Jit& jit, uint32_t insn) {
  constexpr uint32_t kQ = 1u << 30;
  constexpr uint32_t kScalar = 1u << 28;
  constexpr uint32_t kStrict = 1u << 23;
  constexpr uint32_t kAbsolute = 1u << 11;
  constexpr uint32_t kOperands = (31u << 16) | (31u << 5) | 31u;
  if ((insn & kScalar) && !(insn & kQ)) return false;
  bool strict, absolute = false, reverse = false;
  Halves rhs{};
  if ((insn & ~(kQ | kScalar | kStrict | kAbsolute | kOperands)) == 0x2e402400) {
    rhs = std::bit_cast<Halves>(jit.GetVector((insn >> 16) & 31));
    strict = insn & kStrict;
    absolute = insn & kAbsolute;
  } else {
    switch (insn & ~(kQ | kScalar | 0x3ffu)) {
      case 0x0ef8c800: strict = true; break;                    // FCMGT #0
      case 0x2ef8c800: strict = false; break;                   // FCMGE #0
      case 0x0ef8e800: strict = true; reverse = true; break;    // FCMLT #0
      case 0x2ef8d800: strict = false; reverse = true; break;   // FCMLE #0
      default: return false;
    }
  }
  const auto lhs = std::bit_cast<Halves>(jit.GetVector((insn >> 5) & 31));
  const unsigned lanes = insn & kScalar ? 1 : insn & kQ ? 8 : 4;
  const uint32_t fpcr = jit.GetFpcr();
  const auto ordered = [=](uint16_t bits) {
    const int magnitude = bits & 0x7fff;
    if ((fpcr & (1u << 19)) && magnitude < 0x400) return 0;  // FZ16
    return !absolute && (bits & 0x8000) ? -magnitude : magnitude;
  };
  Halves result{};
  bool invalid = false;
  for (unsigned i = 0; i < lanes; ++i) {
    // FCMGT/FCMGE and FACGT/FACGE signal invalid even for a quiet NaN.
    if ((lhs[i] & 0x7fff) > 0x7c00 || (rhs[i] & 0x7fff) > 0x7c00) {
      invalid = true;
      continue;
    }
    const int a = ordered(lhs[i]), b = ordered(rhs[i]);
    if ((reverse ? a < b : a > b) || (!strict && a == b)) result[i] = 0xffff;
  }
  if (invalid) {
    if (fpcr & (1u << 8)) return false;  // do not mask an enabled invalid trap
    jit.SetFpsr(jit.GetFpsr() | 1u);
  }
  jit.SetVector(insn & 31, std::bit_cast<Vector>(result));
  return true;
}

// A CAS alone cannot tell an unchanged word from an intervening store
// followed by restoration. Quiesce only the other CPU of this VM before
// LDXR, outside Dynarmic's monitor lock. A second upgrader must stop
// counting as a reader before waiting. Never hold the mutex in guest code.
class PairGate {
 public:
  void enter(a64::Jit* cpu) {
    std::unique_lock lock(mutex_);
    ready_.wait(lock, [&] { return !writer_ && !waiting_; });
    // Resume a budget-split LDXR only if no peer entered since it stopped.
    if (reservation_ == cpu) {
      writer_ = cpu;
    } else {
      cpu->ClearExclusiveState();
      reservation_ = nullptr;
    }
    ++active_;
  }

  void reserve(a64::Jit* cpu) {
    std::unique_lock lock(mutex_);
    if (writer_ == cpu) return;
    --active_;
    ++waiting_;
    ready_.wait(lock, [&] { return !active_; });
    --waiting_;
    ++active_;
    writer_ = cpu;
  }

  void leave(a64::Jit* cpu, bool retain) {
    std::lock_guard lock(mutex_);
    --active_;
    if (writer_ == cpu) {
      writer_ = nullptr;
      reservation_ = retain ? cpu : nullptr;
    }
    ready_.notify_all();
  }

  struct Lease {
    PairGate& gate;
    a64::Jit* cpu;
    bool retain = false;
    Lease(PairGate& gate, a64::Jit* cpu) : gate(gate), cpu(cpu) { gate.enter(cpu); }
    ~Lease() { gate.leave(cpu, retain); }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
  };

 private:
  std::mutex mutex_;
  std::condition_variable ready_;
  unsigned active_ = 0;
  unsigned waiting_ = 0;
  a64::Jit* writer_ = nullptr;
  a64::Jit* reservation_ = nullptr;
};

using Jits = std::array<a64::Jit*, 2>;

class Callbacks final : public a64::UserCallbacks
#ifdef CIDER_DYNARMIC_OBJC_WINDOW
                      , public objc::ClassWindow
#endif
{
 public:
  Callbacks(Guest& guest, void** table, const Jits& cpus)
      : guest_(guest), table_(table), cpus_(cpus) {}

  // No guest mapping changes while a quantum executes. A fresh tag
  // invalidates every previous host pointer at the next entry.
  void begin_quantum() {
    read_generation_ += kGenerationStep;
    if (!read_generation_) {
      reads_.fill({});
      read_generation_ = kGenerationStep;
    }
  }

  a64::Jit* jit = nullptr;
  PairGate* gate = nullptr;
  bool reserved = false;

#ifdef CIDER_DYNARMIC_SPLIT_TABLES
  void BeforeExclusiveRead() override {
    if (gate) {
      gate->reserve(jit);
      reserved = true;
    }
  }
#endif
  const char* fault = nullptr;
  char fault_storage[128]{};
  std::optional<uint64_t> fault_pc;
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
    const uint64_t va = address & kTopByteMask;
    uint8_t* p = nullptr;
#if defined(__x86_64__)
    // The writable table contains only complete RW pages. Reuse it for
    // retrying RMW operations, exclusive stores and top-byte callbacks.
    const auto index = va >> kFastPageShift;
    constexpr uint64_t fast_page = uint64_t{1} << kFastPageShift;
    if (table_ && index < kFastEntries && size <= fast_page - va % fast_page) {
      if (auto* entry = table_[kWriteOffset + index]) {
        p = reinterpret_cast<uint8_t*>(reinterpret_cast<uintptr_t>(entry) +
                                       (kUsePageBias ? va : va % fast_page));
      }
    }
#endif
    if (!p) p = guest_.translate(va, size, Read | Write);
    if (!p) {
      // Abort ends the CAS retry loop. The JIT also needs MemoryAbort
      // to stop before writing the result or executing the next instruction.
      memory_fault(address, size, Write);
      return AtomicResult::Abort;
    }
#if defined(__x86_64__)
    // Do not issue a split lock (potential host SIGBUS) or an unaligned
    // CMPXCHG16B. Report the original tagged VA before any store.
    if ((reinterpret_cast<uintptr_t>(p) & 63) + size <= 64) {
      switch (size) {
        case 1: return locked_exchange<uint8_t>(p, expected, desired);
        case 2: return locked_exchange<uint16_t>(p, expected, desired);
        case 4: return locked_exchange<uint32_t>(p, expected, desired);
        case 8: return locked_exchange<uint64_t>(p, expected, desired);
        case 16:
          if (!(reinterpret_cast<uintptr_t>(p) & 15))
            return locked_exchange<Vector>(p, expected, desired);
      }
    }
    memory_fault(address, size, Write);
    return AtomicResult::Abort;
#else
    if (std::memcmp(p, expected, size) != 0) {
      std::memcpy(expected, p, size);
      return AtomicResult::Mismatch;
    }
    std::memcpy(p, desired, size);
    return AtomicResult::Exchanged;
#endif
  }

  void CallSVC(uint32_t immediate) override {
    if (immediate != 0x80) fault = "unexpected ARM64 SVC";
    jit->HaltExecution(kSvc);
  }

  void ExceptionRaised(uint64_t address, a64::Exception exception) override {
    switch (exception) {
      case a64::Exception::UnallocatedEncoding:
        if (const auto insn = MemoryReadCode(address);
            !fault && insn && integer_to_half(*jit, *insn)) {
          jit->HaltExecution(kInterpreted);
          return;
        }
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
    fault_pc = address;
    jit->HaltExecution(HaltReason::UserDefined2);
  }

  void InterpreterFallback(uint64_t address, size_t count) override {
    for (size_t i = 0; i < count; ++i, address += 4) {
      const auto insn = MemoryReadCode(address);
      if (!insn || !(compare_half(*jit, *insn) || scalar_half(*jit, *insn))) {
        jit->SetPC(address);
        fault_pc = address;
        fault = insn ? "instruction not supported by Dynarmic" : "instruction fetch fault";
        jit->HaltExecution(HaltReason::UserDefined2);
        return;
      }
    }
    jit->SetPC(address);
    // Return with host MXCSR still active. Otherwise the dispatcher's cold
    // block lookup runs under guest MXCSR and can spuriously set FPSR.IXC.
    jit->HaltExecution(kInterpreted);
  }

  void InstructionCacheOperationRaised(a64::InstructionCacheOperation op,
                                       uint64_t address) override {
    // Invalidation requests are synchronized by each JIT. Do not touch
    // the other CPU's registers here. It can still be executing.
    for (auto* cpu : cpus_) {
      if (!cpu) continue;
      if (op == a64::InstructionCacheOperation::InvalidateByVAToPoU)
        cpu->InvalidateCacheRange(address & ~uint64_t{63}, 64);
      else
        cpu->ClearCache();
    }
  }

  void AddTicks(uint64_t elapsed) override { ticks -= std::min(ticks, elapsed); }
  uint64_t GetTicksRemaining() override { return ticks; }
  uint64_t GetCNTPCT() override { return counter_ticks(); }

 private:
  Guest& guest_;
  void** table_;
  const Jits& cpus_;

  struct ReadPage {
    uint64_t tag;
    uint8_t* host;
  };
  // The low tag bits hold the whole untagged page number. The remaining
  // high bits distinguish quanta. Clear all entries before reusing a tag.
  static constexpr uint64_t kGenerationStep = kTopByteMask / kPageSize + 1;
  uint64_t read_generation_ = 0;
  std::array<ReadPage, 256> reads_{};

  // A normal A64 load/store may straddle two separately backed guest
  // mappings. All mappings are guest-page aligned, and an access is at
  // most 16 bytes. Resolve both pieces before changing either one.
  template <uint32_t Mode, class T>
  void access(uint64_t address, T& value) {
    constexpr size_t size = sizeof(T);
    static_assert(size <= 16);
    auto* data = reinterpret_cast<uint8_t*>(&value);
    const uint64_t va = address & kTopByteMask;
    auto transfer = [](uint8_t* host, void* bytes, size_t count) {
      if constexpr (Mode == Read) std::memcpy(bytes, host, count);
      else std::memcpy(host, bytes, count);
    };
    // Cache only whole readable pages. Never feed a read hint into the
    // writable JIT table, the instruction fetcher or an exclusive access.
    if constexpr (Mode == Read) {
      const uint64_t page = va / kPageSize;
      const size_t offset = va % kPageSize;
      if (offset <= kPageSize - size) {
        auto& slot = reads_[(page ^ (page >> 8)) & (reads_.size() - 1)];
        if (slot.tag == (page | read_generation_)) {
          transfer(slot.host + offset, data, size);
          return;
        }
        if (auto* base = guest_.translate(va - offset, kPageSize, Read)) {
          slot = {page | read_generation_, base};
          // Fault in read translations lazily. Each process touches only a
          // fraction of the shared cache. The observer clears the affected
          // slots on replacement, unmap and protection changes.
          if constexpr (kWriteOffset != 0) {
            const uint64_t first = (va - offset) >> kFastPageShift;
            constexpr size_t count = kPageSize >> kFastPageShift;
            static_assert(count && kPageSize == (count << kFastPageShift));
            if (table_ && first <= kFastEntries - count) {
              const uintptr_t bias = reinterpret_cast<uintptr_t>(base) - (va - offset);
              // Two CPUs may fault in the same read slot. The x64 emitter
              // reads one aligned pointer. The mapping is fixed until both
              // CPUs stop, so concurrent fills always publish the same bias.
              static_assert(std::atomic_ref<void*>::is_always_lock_free);
              for (size_t i = 0; i < count; ++i)
                std::atomic_ref<void*>(table_[first + i]).store(
                    reinterpret_cast<void*>(bias), std::memory_order_relaxed);
            }
          }
          transfer(base + offset, data, size);
          return;
        }
      }
    }
    if (auto* p = guest_.translate(va, size, Mode)) {
      transfer(p, data, size);
      return;
    }
    const size_t first = kPageSize - va % kPageSize;
    if (first < size) {
      auto* left = guest_.translate(va, first, Mode);
      auto* right = guest_.translate(va + first, size - first, Mode);
      if (left && right) {
        transfer(left, data, first);
        transfer(right, data + first, size - first);
        return;
      }
    }
    memory_fault(address, size, Mode);
  }

  void memory_fault(uint64_t address, size_t size, uint32_t mode) {
    std::snprintf(fault_storage, sizeof fault_storage, "%s at %#llx (size %zu)",
                  mode == Write ? "guest write fault" : "guest read fault",
                  static_cast<unsigned long long>(address), size);
    fault = fault_storage;
    jit->HaltExecution(HaltReason::MemoryAbort);
  }

  template <class T> T load(uint64_t address) {
    T value{};
    access<Read>(address, value);
    return value;
  }

  template <class T> void store(uint64_t address, T value) {
    access<Write>(address, value);
  }

  template <class T> bool exclusive(uint64_t address, T value, T expected) {
    reserved = false;
    return MemoryAtomicCompareExchange(address, sizeof(T), &expected, &value) ==
           AtomicResult::Exchanged;
  }
};

void** allocate_page_table() {
  void* table = mmap(nullptr, kTableBytes, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  return table == MAP_FAILED ? nullptr : static_cast<void**>(table);
}

// Only fully readable and writable pages enter the store table. Without
// separate tables, this same restriction applies to loads.
class FastTable final : public MemoryObserver {
 public:
  FastTable(Guest& guest, size_t count)
      : monitor(count), guest_(guest), table_(allocate_page_table()) {
    for (const Mapping& m : guest_.mappings) {
      if ((m.protection & (Read | Write)) == (Read | Write))
        write_range(m.begin, m.end, m.protection, m.host);
    }
  }

  ~FastTable() override {
    if (guest_.observer == this) guest_.observer = nullptr;
    if (table_) munmap(table_, kTableBytes);
  }

  void** entries() const { return table_; }
  Dynarmic::ExclusiveMonitor monitor;
  Jits cpus{};
  std::unique_ptr<PairGate> gate;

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

  const Mapping* find(uint64_t address) const {
    for (const Mapping& m : guest_.mappings)
      if (address >= m.begin && address < m.end) return &m;
    return nullptr;
  }

  void write_range(uint64_t begin, uint64_t end, uint32_t protection, uint8_t* host) {
    if (!table_ || begin >= end) return;
    if ((protection & (Read | Write)) != (Read | Write) ||
        ((begin | end) & ((uint64_t{1} << kFastPageShift) - 1))) {
      clear_range(begin, end);
      return;
    }
    // In absolute-offset mode the JIT adds the entire guest address.
    // Compute the bias in unsigned arithmetic. A zero bias simply sends
    // identity mappings through the normal callback.
    const uintptr_t bias = reinterpret_cast<uintptr_t>(host) - begin;
    for (uint64_t address = begin; address < end; address += size_t{1} << kFastPageShift) {
      const uint64_t index = address >> kFastPageShift;
      if (index >= kFastEntries) break;
      auto* entry = reinterpret_cast<void*>(kUsePageBias ? bias : bias + address);
      table_[index] = entry;
      if constexpr (kWriteOffset != 0) table_[kWriteOffset + index] = entry;
    }
  }

  static void clear_entries(void** entries, size_t first, size_t last) {
#if defined(__linux__) && defined(__x86_64__)
    // A 24 GiB reservation spans 12 MiB of each 16 KiB-indexed table.
    // Drop whole 4 KiB host pages of the private anonymous table only.
    // Keep short invalidations in userspace and preserve adjacent entries.
    constexpr size_t slots = 4096 / sizeof(void*);
    constexpr size_t min_entries = (32u << 20) >> kFastPageShift;
    if (last - first >= min_entries) {
      const size_t lo = (first + slots - 1) & ~(slots - 1);
      const size_t hi = last & ~(slots - 1);
      if (madvise(entries + lo, (hi - lo) * sizeof(void*), MADV_DONTNEED) == 0) {
        std::fill(entries + first, entries + lo, nullptr);
        std::fill(entries + hi, entries + last, nullptr);
        return;
      }
    }
#endif
    std::fill(entries + first, entries + last, nullptr);
  }

  void clear_range(uint64_t begin, uint64_t end) {
    if (!table_ || begin >= end) return;
    const uint64_t first = begin >> kFastPageShift;
    const uint64_t last = (end + ((uint64_t{1} << kFastPageShift) - 1)) >> kFastPageShift;
    const auto limit = std::min<uint64_t>(last, kFastEntries);
    if (first >= limit) return;
    clear_entries(table_, first, limit);
    if constexpr (kWriteOffset != 0) clear_entries(table_ + kWriteOffset, first, limit);
  }

  void invalidate(uint64_t address, uint64_t size) {
    if (!size) return;
    for (auto* cpu : cpus) {
      if (!cpu) continue;
      // The same VA and bytes may now designate a different backing.
      cpu->ClearExclusiveState();
      cpu->InvalidateCacheRange(address, size);
    }
  }
};

}  // namespace

class DynarmicEngine final : public Engine {
 public:
  DynarmicEngine(Guest& guest, std::shared_ptr<FastTable> vm, size_t id)
      : guest_(guest), vm_(std::move(vm)), id_(id),
        callbacks_(guest, vm_->entries(), vm_->cpus) {
    a64::UserConfig config{};
    config.callbacks = &callbacks_;
    config.global_monitor = &vm_->monitor;
    config.processor_id = id_;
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
    // On x64 Dynarmic evicts the entire private JIT cache when it fills.
    // ARM64e 26B131 emitted 281 MiB for Finder and 300 MiB for Spotlight
    // during login and the first window open. Leave room for both working
    // sets. Linux faults code pages in on demand for smaller services.
    config.code_cache_size = 64 * 1024 * 1024;
#if defined(__linux__) && defined(__x86_64__)
    // Keep a secondary CPU on the smaller cache budget.
    if (guest.cache_size && id_ == 0) config.code_cache_size = 384 * 1024 * 1024;
#endif
    if (vm_->entries()) {
      config.page_table = vm_->entries();
#ifdef CIDER_DYNARMIC_SPLIT_TABLES
      config.page_table_16k = true;
      config.writable_page_table_offset = kWriteOffset * sizeof(void*);
#endif
      config.absolute_offset_page_table = kUsePageBias;
      config.page_table_address_space_bits = kFastAddressBits;
      config.silently_mirror_page_table = false;
      config.page_table_pointer_mask_bits = 0;
      config.detect_misaligned_access_via_page_table = 16 | 32 | 64 | 128;
      config.only_detect_misalignment_via_page_table_on_page_boundary = true;
#ifdef CIDER_DYNARMIC_COUNTED_PATHS
      // The AOT verifier and the original-block profiler require the
      // original translation boundaries. Give them precedence.
      const char* paths = std::getenv("CIDER_COUNTED_PATHS");
      if (paths && !std::getenv("CIDER_AOT_HOTLIST") &&
          !std::getenv("UNROSETTA2_PROFILE") && !std::getenv("X86SIM_A64_BLOCKCOUNT")) {
        config.counted_paths = translation::parse_paths(paths);
        if (config.counted_paths) config.max_side_exits = 1;
      }
#endif
    }
#ifdef CIDER_DYNARMIC_NATIVE_LOOPS
    // Native and AOT helpers currently assume one running CPU per VM.
    if (!vm_->gate) loops_ = native::LoopRuntime::create(guest);
    if (loops_) {
      for (size_t i = 0; i < loops_->guards.size(); ++i) {
        auto& guard = loops_->guards[i];
        config.bulk_loops[i] = {guard.pc, &guard.bypass, guard.minimum};
      }
    }
#endif
    jit_ = std::make_unique<a64::Jit>(config);
#ifdef CIDER_UNROSETTA2_AOT
    // A compiler failure can replace this JIT. Publish only the final one.
    if (!vm_->gate) aot::pretranslate_from_env(guest_, jit_, config);
#endif
    callbacks_.jit = jit_.get();
    callbacks_.gate = vm_->gate.get();
    vm_->cpus[id_] = jit_.get();
    guest_.observer = vm_.get();
  }

  ~DynarmicEngine() override {
    vm_->cpus[id_] = nullptr;
  }

  const char* prepare_context(const thread::CpuContext& context) override {
    if (!guest_.memory_consistent()) return "guest VM backend rollback failed";
    if (!jit_) return "Dynarmic initialization failed";
    load(context);
    return nullptr;
  }

  void clear_exclusive() override {
    // Dynarmic tests the local flag before consulting the global monitor.
    // The next LDXR replaces this slot's address and saved bytes.
    jit_->ClearExclusiveState();
    callbacks_.reserved = false;
  }

  size_t trim_idle_cache() override {
#ifdef CIDER_DYNARMIC_SPLIT_TABLES
    // Skip tiny caches and large working sets that are expensive to warm.
    constexpr size_t mib = 1024 * 1024;
    return jit_->TrimPrivateCache(8 * mib, 64 * mib);
#else
    return 0;
#endif
  }

  api::ExecutionQuantumResult run(Guest& guest, thread::CpuContext& context, size_t budget) override {
    if (&guest != &guest_) {
      return {api::ExecutionStop::Fault, "execution engine bound to a different guest", context.pc};
    }
    if (!guest.memory_consistent())
      return {api::ExecutionStop::Fault, "guest VM backend rollback failed", context.pc};
    load(context);
    callbacks_.fault = nullptr;
    callbacks_.fault_pc.reset();
    callbacks_.fault_storage[0] = '\0';
    callbacks_.begin_quantum();
    callbacks_.ticks = budget;
#ifdef CIDER_DYNARMIC_NATIVE_LOOPS
    if (loops_)
      for (auto& guard : loops_->guards) guard.bypass = 0;
#endif
    while (callbacks_.ticks > 0) {
      const auto reason = run_jit();
      if (callbacks_.fault) {
        clear_exclusive();
        save(context);
        // A failed instruction fetch may leave the JIT PC one word past
        // the reported address. Retrying the saved context must not skip it.
        context.pc = callbacks_.fault_pc.value_or(context.pc);
        return {api::ExecutionStop::Fault, callbacks_.fault, context.pc};
      }
      if (Dynarmic::Has(reason, kSvc)) {
        clear_exclusive();
        save(context);
        return {api::ExecutionStop::Syscall, nullptr, context.pc};
      }
      if (reason == kInterpreted) continue;
#ifdef CIDER_DYNARMIC_NATIVE_LOOPS
      if (loops_ && reason == HaltReason::UserDefined4) {
#ifdef CIDER_UNROSETTA2_PROFILE
        profile::Scope bridge(profile::Phase::Bridge);
#endif
        // Run() already charged all preceding blocks. This internal exit
        // neither consumes a syscall nor hands control to the scheduler.
        save(context);
        const auto batch = loops_->run(guest, context, callbacks_.ticks);
        if (batch.status == native::Status::invalid_return || batch.ticks > callbacks_.ticks)
          return {api::ExecutionStop::Fault, "invalid native loop return", context.pc};
        if (batch.status == native::Status::completed) {
          callbacks_.ticks -= batch.ticks;
          load(context);
        }
        continue;
      }
#endif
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
  HaltReason run_jit() {
#ifdef CIDER_DYNARMIC_OBJC_WINDOW
    const objc::ClassWindow::Lease lease(callbacks_, guest_);
#endif
    if (callbacks_.gate) {
      PairGate::Lease run(*callbacks_.gate, jit_.get());
      const auto reason = jit_->Run();
      run.retain = callbacks_.reserved && !callbacks_.fault && !Dynarmic::Has(reason, kSvc);
      return reason;
    }
#ifdef CIDER_DYNARMIC_NATIVE_LOOPS
    if (loops_ && loops_->tracing()) {
      const auto start = native::LoopRuntime::thread_ns();
      const auto reason = jit_->Run();
      loops_->record_jit(guest_, native::LoopRuntime::thread_ns() - start);
      return reason;
    }
#endif
    return jit_->Run();
  }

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
  std::shared_ptr<FastTable> vm_;
  size_t id_;
  Callbacks callbacks_;
  uint64_t tpidr_el0_ = 0, tpidrro_el0_ = 0;
#ifdef CIDER_DYNARMIC_NATIVE_LOOPS
  std::unique_ptr<native::LoopRuntime> loops_;
#endif
  std::unique_ptr<a64::Jit> jit_;
};

static void configure_dispatch() {
#ifdef CIDER_DYNARMIC_SPLIT_TABLES
  // Dynarmic takes the size from a process-wide setting when it creates
  // each emitter. Set it once before any engine can construct its JIT.
  // A live emitter embeds its mask and must keep the matching storage.
  static std::once_flag dispatch_size;
  std::call_once(dispatch_size, [] {
    const char* compact = std::getenv("CIDER_COMPACT_DISPATCH");
    if (compact && std::strcmp(compact, "1") == 0)
      a64::Jit::SetFastDispatchEntries(32 * 1024);
  });
#endif
}

std::unique_ptr<Engine> create_engine(Guest& guest) {
  if (guest.observer) return {};
  configure_dispatch();
  return std::make_unique<DynarmicEngine>(guest, std::make_shared<FastTable>(guest, 1), 0);
}

std::array<std::unique_ptr<Engine>, 2> create_engine_pair(Guest& guest) {
#ifdef CIDER_DYNARMIC_SPLIT_TABLES
  // Process-wide instrumentation uses single-writer counters. Refuse to
  // start a second writer or to replace another backend's registrations.
  if (guest.observer || !guest.memory_consistent() || std::getenv("UNROSETTA2_PROFILE") ||
      std::getenv("X86SIM_A64_BLOCKCOUNT") || std::getenv("X86SIM_A64_PROFILE"))
    return {};
  configure_dispatch();
  auto vm = std::make_shared<FastTable>(guest, 2);
  vm->gate = std::make_unique<PairGate>();
  return {std::make_unique<DynarmicEngine>(guest, vm, 0),
          std::make_unique<DynarmicEngine>(guest, vm, 1)};
#else
  return {};
#endif
}

}  // namespace cider::unrosetta2
