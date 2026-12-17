// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D4: Mach VM, port and message startup services.
//
// MachStartup handles the x86_64 Mach traps needed during dyld/libSystem
// startup (VM allocate/deallocate/protect/map, port lifecycle, minimal
// mach_msg/mach_msg_overwrite/mach_msg2 with kernel-object MIG requests).
// All results are delivered through TrapResult::ok(value) with carry=0: Mach
// traps never use the BSD CF errno convention.

#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "api/trap.h"
#include "api/vm.h"
#include "bridge/darwin/darwin_bridge.h"
#include "bridge/darwin/guest_memory_view.h"
#include "bridge/darwin/mach_startup/mach_ports.h"
#include "bridge/darwin/mach_startup/mach_types.h"

namespace cider::bridge::darwin::mach_startup {

struct MachStartupConfig {
  // Special kernel-object port names in the guest task's name space. Zero
  // leaves the corresponding trap target unregistered.
  uint32_t task_self_port = 0;
  uint32_t host_self_port = 0;
  uint32_t host_priv_port = 0;
  uint32_t thread_self_port = 0;
  uint32_t reply_port = 0;

  // Guest virtual address space bounds for anonymous VM placement.
  uint64_t guest_address_space_end = uint64_t{1} << 47;
  uint64_t mmap_min_address = 0x1000;
  uint64_t mmap_hint = 0x200000000ull;  // 8 GiB

  // Host identity reported by MIG host_info/task_info. Zero selects sysconf/getpid.
  uint32_t ncpu = 0;
  uint64_t memsize = 0;
  int32_t pid = 0;
};

class MachStartup {
 public:
  explicit MachStartup(GuestMemoryView memory,
                       MachStartupConfig config = {}) noexcept;

  MachStartup(const MachStartup&) = delete;
  MachStartup& operator=(const MachStartup&) = delete;

  bool valid() const noexcept { return memory_.valid(); }
  const MachStartupConfig& config() const noexcept { return config_; }
  const GuestMemoryView& memory() const noexcept { return memory_; }

  static bool is_handled_call(uint32_t call_number) noexcept;
  bool handles(uint32_t call_number) const noexcept {
    return is_handled_call(call_number);
  }

  BridgeDispatchResult dispatch(const api::TrapRequest& request) noexcept;

  PortTable& ports() noexcept { return ports_; }
  const PortTable& ports() const noexcept { return ports_; }

  void set_task_self_port(uint32_t name) noexcept;
  void set_host_self_port(uint32_t name) noexcept;
  void set_thread_self_port(uint32_t name) noexcept;
  void set_reply_port(uint32_t name) noexcept;
  void set_mmap_hint(uint64_t hint) noexcept { next_vm_hint_ = hint; }
  uint64_t mmap_hint() const noexcept { return next_vm_hint_; }

  // Direct VM helpers shared by traps and MIG routines.
  uint64_t vm_allocate(uint64_t in_addr, uint64_t size, uint64_t mask,
                       uint64_t flags, uint64_t prot_raw,
                       uint64_t& out_addr) noexcept;
  uint64_t vm_deallocate(uint64_t addr, uint64_t size) noexcept;
  uint64_t vm_protect(uint64_t addr, uint64_t size, bool set_maximum,
                      uint64_t prot_raw) noexcept;
  uint64_t vm_map(uint64_t in_addr, uint64_t size, uint64_t mask,
                  uint64_t flags, uint64_t offset, bool copy,
                  uint64_t cur_prot_raw, uint64_t max_prot_raw,
                  uint64_t inheritance, uint64_t& out_addr) noexcept;

 private:
  struct MachMsgHeader {
    uint32_t bits = 0;
    uint32_t size = 0;
    uint32_t remote = 0;
    uint32_t local = 0;
    uint32_t voucher = 0;
    int32_t id = 0;
  };

  struct ParsedMessage {
    MachMsgHeader hdr{};
    std::array<uint32_t, 8> port_names{};
    uint32_t port_count = 0;
    const uint8_t* data = nullptr;
    uint32_t data_size = 0;
  };

  struct MsgCall {
    uint64_t msg_ptr = 0;
    uint64_t rcv_ptr = 0;
    uint64_t options = 0;
    uint32_t send_size = 0;
    uint32_t rcv_size = 0;
    uint32_t rcv_name = 0;
    uint32_t timeout_ms = 0;
    uint32_t notify = 0;
    uint32_t desc_count = 0;
    bool explicit_header = false;
    bool vector_msg = false;
    MachMsgHeader header{};
  };

  BridgeDispatchResult mach_ok(uint64_t value, uint64_t detail = 0) const noexcept;
  BridgeDispatchResult trap_vm_allocate(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_vm_deallocate(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_vm_protect(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_vm_map(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_vm_purgable(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_port_allocate(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_port_deallocate(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_port_mod_refs(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_port_insert_right(
      const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_port_construct(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_port_destruct(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_mach_msg(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_mach_msg_overwrite(
      const api::TrapRequest& request) noexcept;
  BridgeDispatchResult trap_mach_msg2(const api::TrapRequest& request) noexcept;

  uint64_t handle_msg_call(const MsgCall& call) noexcept;
  uint64_t handle_kernel_mig(PortKind kind, const ParsedMessage& msg,
                             uint64_t rcv_options,
                             std::vector<uint8_t>& reply_out,
                             uint32_t& reply_msg_size) noexcept;
  uint64_t build_mig_reply(const MachMsgHeader& req, int32_t ret,
                           const void* payload, uint32_t payload_len,
                           uint64_t options, std::vector<uint8_t>& out,
                           uint32_t& out_msg_size) noexcept;

  uint64_t read_address_ptr(uint64_t addr_ptr, uint64_t& out_addr) noexcept;
  uint64_t write_address_ptr(uint64_t addr_ptr, uint64_t addr) noexcept;

  PortTable ports_{};
  GuestMemoryView memory_{};
  MachStartupConfig config_{};
  uint32_t ncpu_ = 1;
  uint64_t memsize_ = 0;
  int32_t pid_ = 0;
  uint64_t next_vm_hint_ = 0x200000000ull;

  std::mutex queue_mutex_;
  std::unordered_map<uint32_t, std::deque<std::vector<uint8_t>>> queues_;
};

}  // namespace cider::bridge::darwin::mach_startup
