// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <string_view>

namespace cider::unrosetta2 { struct Guest; }

namespace cider::unrosetta2::profile {

// One host execution lane serves many virtual threads. Only a committed
// image owns a recording. A failed exec leaves the previous recording live.
class Session final {
 public:
  Session(std::string_view path, std::string_view cache_uuid);
  ~Session();
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;
  void replace(std::string_view path, std::string_view cache_uuid);
  void enter(uint32_t port);
  void leave(const Guest* guest = nullptr, uint64_t sp = 0);
};

void after_fork();
// Opt in on the display executor's first swap. Cumulative wall time, thread
// CPU time, compilation wall time (inside run), completed engine calls,
// runs with known readiness (ns), runs with peers (ns), peer-thread ns.
void frame_counters(std::array<int64_t, 7>& totals, int (*peers)() noexcept) noexcept;
void reset_cache();
// From the first lookup instruction through the IP of the final MOV, inclusive.
// The allocator holds the unmodified guest VA in the same GPR throughout.
void table_site(const void* first, const void* access, uint64_t pc, unsigned reg,
                unsigned width, bool write);
void block(uint64_t pc, uint32_t fpcr, const void* entry, size_t size,
           uint64_t end_ns, uint64_t elapsed_ns);

// Private x64 code embeds these addresses. Append only, even on partial
// invalidation. A successor is a translation, not just an address that
// may have been remapped. No timer callback accesses the counters.
struct BlockCounts {
  uint64_t pc;
  uint32_t fpcr;
  uint64_t entries = 0;
  BlockCounts* target[2]{};
  uint64_t edges[2]{};
  uint64_t other = 0;
};

// Shadow only. An O1 hit has already read the guest's class, selector and
// IMP before the emitter observes them. No slot is ever used for dispatch.
struct ObjcSites {
  struct Slot {
    uint64_t lr, cls, selector, imp;
  };
  struct Outcomes {
    uint64_t cold, collision, selector, cls, changed, same;
  };
  static constexpr size_t capacity = 4096;
  struct Table {
    std::array<Slot, capacity> slots{};
    Outcomes outcomes{};
  };
  Table caller, caller_selector;
};

// The diagnostic stores the emitted shape once and weights it at block
// entry. These are static x86 body instructions, not PMU retirements.
struct Body {
  uint64_t pc, guest;
  uint64_t entries = 0, slow_reads = 0, slow_writes = 0;
  uint32_t host = 0, loads = 0, stores = 0, memory = 0, tables = 0;
  uint32_t reads = 0, writes = 0;
  bool invalid = false;
  void record(const uint8_t* begin, const uint8_t* end, bool access);
};

struct Span {
  uint64_t lo, hi;
  std::deque<Body> bodies;
};

struct Counts {
  std::deque<Span> spans;
  Body* select(uint64_t pc, uint64_t guest);
  std::deque<BlockCounts> blocks;
  BlockCounts* previous = nullptr;
  uint64_t reads = 0, slow_reads = 0, writes = 0, slow_writes = 0;
  uint64_t probes = 0, hits = 0;
  std::unique_ptr<ObjcSites> objc;
  bool exit_requested = false;
};

// The emitter keeps its own reference for as long as its code can run,
// including after fork if the child's sampling timer cannot be rearmed.
std::shared_ptr<Counts> acquire_counts();
void retire_counts(std::shared_ptr<Counts>& counts);

enum class Phase : uint32_t { Outside, Engine, Compile, Bridge };

class Scope final {
 public:
  explicit Scope(Phase phase);
  ~Scope();
  Scope(const Scope&) = delete;
  Scope& operator=(const Scope&) = delete;

 private:
  Phase previous_;
  bool timed_compile_ = false;
};

}  // namespace cider::unrosetta2::profile
