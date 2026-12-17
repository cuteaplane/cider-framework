// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D4: minimal own-task Mach port name space.
//
// The port table models the user-visible right counts for one task: receive
// rights, send/send-once urefs, port sets and dead names, plus the few pinned
// special ports the kernel owns (task/host/thread self). It is intentionally
// small but tracks counts faithfully so direct kernel RPC traps and MIG
// requests observe XNU-compatible lifecycle errors.

#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <unordered_map>

#include "bridge/darwin/mach_startup/mach_types.h"

namespace cider::bridge::darwin::mach_startup {

enum class PortKind : uint8_t {
  normal = 0,
  task_self = 1,
  host_self = 2,
  thread_self = 3,
  reply = 4,
  host_priv = 5,
};

struct PortRecord {
  uint32_t name = 0;
  PortKind kind = PortKind::normal;
  uint32_t send_rights = 0;
  uint32_t send_once = 0;
  uint32_t dead_names = 0;
  bool receive = false;
  bool port_set = false;
  uint64_t context = 0;
};

class PortTable {
 public:
  explicit PortTable(uint32_t first_name = 0x100) noexcept;

  void reset() noexcept;
  void set_first_name(uint32_t first_name) noexcept;

  // Installs a kernel-owned special port name. Returns false for names 0 or
  // MACH_PORT_DEAD, or if the name already exists.
  bool install_special(uint32_t name, PortKind kind,
                       uint32_t send_rights = 1) noexcept;

  // Creates a normal receive right at a fixed name (test/integration helper).
  bool install_receive(uint32_t name, uint64_t context = 0) noexcept;

  // Direct port traps / MIG operations. All return a kern_return_t.
  uint32_t allocate(uint32_t right) noexcept;  // returns 0 on failure
  uint64_t destroy(uint32_t name) noexcept;
  uint64_t deallocate(uint32_t name) noexcept;
  uint64_t mod_refs(uint32_t name, uint32_t right, int32_t delta) noexcept;
  uint64_t insert_right(uint32_t name, uint32_t poly,
                        uint32_t disposition) noexcept;
  uint64_t construct(uint32_t options_flags, uint64_t context,
                     uint32_t& out_name) noexcept;
  uint64_t destruct(uint32_t name, int32_t srdelta, uint64_t guard) noexcept;
  uint64_t get_refs(uint32_t name, uint32_t right,
                    uint32_t& out_refs) const noexcept;

  // Queries.
  bool find(uint32_t name, PortRecord& out) const noexcept;
  bool contains(uint32_t name) const noexcept;
  bool is_self_task(uint32_t name) const noexcept;
  bool is_self_host(uint32_t name) const noexcept;
  bool is_self_thread(uint32_t name) const noexcept;
  bool is_reply_port(uint32_t name) const noexcept;
  bool is_kernel_object_port(uint32_t name) const noexcept;
  bool has_send_right(uint32_t name) const noexcept;
  bool can_receive(uint32_t name) const noexcept;
  PortKind kind_of(uint32_t name) const noexcept;
  std::size_t size() const noexcept;

 private:
  bool allocate_name_locked(uint32_t& out) noexcept;
  void erase_if_empty_locked(uint32_t name) noexcept;
  static bool is_pinned_kind(PortKind kind) noexcept {
    return kind == PortKind::task_self || kind == PortKind::host_self ||
           kind == PortKind::host_priv;
  }

  mutable std::mutex mutex_;
  std::unordered_map<uint32_t, PortRecord> ports_;
  uint32_t first_name_ = 0x100;
  uint32_t next_name_ = 0x100;
};

}  // namespace cider::bridge::darwin::mach_startup
