// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/image/image.h"
#include "api/exec_quantum.h"
#include "api/vm.h"
#include "arch/arm64/vm/layout.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace idroid { struct ThreadHost; }
namespace cider::api { class HostOwnedSharedBuffer; struct SharedAlias; }

namespace cider::unrosetta2 {
namespace thread { struct CpuContext; }

inline constexpr uint32_t kCounterHz = static_cast<uint32_t>(api::kArm64Clock.frequency_hz);
static_assert(kPageSize == arch::arm64::kPageSize);
inline constexpr size_t kInstructionLimit = 1'000'000;
enum Access : uint32_t {
  Read = static_cast<uint32_t>(api::MemoryProtection::read),
  Write = static_cast<uint32_t>(api::MemoryProtection::write),
  Execute = static_cast<uint32_t>(api::MemoryProtection::execute),
};

struct Mapping {
  uint64_t begin, end;
  uint32_t protection, maximum;
  uint8_t* host;
  uint64_t epoch = 0;  // opaque backing lifetime; split keeps this value
  uint64_t object_offset = 0;
  uint64_t object_id = epoch;  // aliases share identity but not allocation receipts
  bool shared = false;
  bool external = false;
  // Only zero-fill allocations opt in. File/image snapshots and remap
  // copies can also have private anonymous host storage.
  bool anonymous_allocation = false;
  // No-copy views share one host VMA with per-VA guest protection.
  // Private until exported to an external memory-entry backing.
  std::shared_ptr<uint8_t> local_alias{};
};

// Dynarmic updates its inline translation table, Unicorn updates its memory API.
struct MemoryObserver {
  virtual ~MemoryObserver() = default;
  // Called only while guest execution is stopped. A rejected operation must
  // leave that operation's registrations unchanged; the VM rolls back any
  // preceding successful operations, or fails the guest if restoration fails.
  virtual bool map(const Mapping&) = 0;
  virtual bool protect(uint64_t address, uint64_t size, uint32_t prot) = 0;
  virtual bool unmap(uint64_t address, uint64_t size) = 0;
};

struct Guest {
  std::vector<Mapping> mappings;
  uint64_t pc = 0, sp = 0, cache_base = 0, cache_size = 0, tsd = 0, pid = 100;
  size_t budget = kInstructionLimit;
  idroid::ThreadHost* thread = nullptr;
  MemoryObserver* observer = nullptr;

  Guest() = default;
  Guest(const Guest&) = delete;
  ~Guest();
  bool install(std::vector<Segment>& segments, std::string& error);
  uint8_t* translate(uint64_t address, uint64_t length, uint32_t access) const;
  // Read-only, stopped-guest lifetime lookup. The nonempty range must lie
  // in one current mapping with the requested permissions. Zero is invalid.
  uint64_t wait_identity(uint64_t address, uint64_t length, uint32_t access) const noexcept;
  int allocate(uint64_t slot, uint64_t size, uint64_t mask, uint32_t flags, uint32_t protection);
  int map_anonymous(uint64_t address, uint64_t size, uint32_t protection, bool fixed,
                    uint64_t* out, bool shared = false);
  // mach_vm_remap within this translated address space. Alias the source
  // unless copy requests a private snapshot. Optionally replace a fixed
  // destination. Returns a Darwin kern_return_t and emits
  // the source's actual protections through cur/max.
  int remap(uint64_t* addr, uint64_t size, uint64_t mask, uint32_t flags, uint64_t src,
            bool copy, int* cur, int* max, bool prot_inout = false);
  // Explicit BSD MAP_FIXED replacement; unlike exact no-replace allocation,
  // stage a zero-filled backing before replacing any old mapped interval.
  // Returns 0 or a positive Darwin errno, retaining the old mappings on
  // preparation/observer failure. A failed observer restoration makes the
  // guest unusable rather than continuing with a desynchronized backend.
  int map_anonymous_fixed_replace(uint64_t address, uint64_t size, uint32_t protection,
                                  uint64_t* out, bool shared = false);
  // Optional synthetic shared backing, created only by the trusted host
  // factory. Exact placement is no-replace. Mapped maximum is exactly the
  // requested nonexecutable permissions, not the anonymous-allocation max.
  api::VmStatus map_host_shared(const api::HostOwnedSharedBuffer& backing, uint64_t hint,
                                api::MemoryProtection protection, bool fixed_no_replace,
                                uint64_t& address, api::VmError& error);
  api::VmStatus promote_local_aliases(const api::HostOwnedSharedBuffer& backing, uint64_t address,
                                      std::vector<api::SharedAlias>& aliases, api::VmError& error);
  bool memory_consistent() const noexcept { return vm_consistent_; }
  // Called once in the desktop runner before launchd forks. The optional
  // pool is inherited across guest exec and dies with the host session.
  static bool enable_file_snapshot_pool() noexcept;
  // Private file snapshot. host_fd is a borrowed read-only regular-file
  // descriptor obtained through the VFS; it is never retained. Returns
  // 0 or a positive Darwin errno. A fixed mapping replaces overlapping pages.
  int map_file(uint64_t address, uint64_t size, uint32_t protection, bool fixed,
               int host_fd, uint64_t file_size, uint64_t offset, uint64_t* out);
  int protect(uint64_t address, uint64_t size, uint32_t protection, bool maximum = false);
  int deallocate(uint64_t address, uint64_t size);
  // Strict provider deallocation: full page-aligned coverage and optional
  // backing-lifetime receipt. No old mapping is released before observer
  // publication completes; restore failures render this VM inconsistent.
  api::VmStatus deallocate_checked(api::GuestRange range, api::VmError& error,
                                   uint64_t expected_epoch = 0);

 private:
  int publish_mappings(std::span<const Mapping> candidates, bool replace);
  bool vm_consistent_ = true;
  void split(uint64_t address);
};

struct Trap {
  // Direct calls use x[0..7]; indirect calls shift to x[1..8].
  uint64_t x[9]{};
  uint64_t x18 = 0;
  uint64_t number = 0;
  uint32_t nzcv = 0;
};
void dispatch(Guest& guest, Trap& trap);
uint64_t counter_ticks();

// Source compatibility aliases, not duplicate execution result contracts.
using RunStop = api::ExecutionStop;
using RunResult = api::ExecutionQuantumResult;

// Execution engine bound to one Guest address space. The runtime saves and
// restores a complete CpuContext across syscalls and thread switches.
class Engine {
 public:
  virtual ~Engine() = default;
  // Prepare an already validated initial frame without executing any guest
  // instructions. A concrete error leaves the caller free to retire this
  // isolated backend and preserve the running image.
  virtual const char* prepare_context(const thread::CpuContext& context) = 0;
  // A reservation belongs to one running guest thread, not its CPU slot.
  // Preserve it on a plain budget stop that resumes the same thread.
  virtual void clear_exclusive() {}
  // Called outside run() when all guest threads are parked.
  virtual size_t trim_idle_cache() { return 0; }
  virtual api::ExecutionQuantumResult run(Guest& guest, thread::CpuContext& context, size_t budget) = 0;
};
static_assert(api::ExecutionQuantum<Engine, Guest, thread::CpuContext>);
std::unique_ptr<Engine> create_engine(Guest& guest);

int execution_error(const char* reason, uint64_t pc);

}  // namespace cider::unrosetta2
