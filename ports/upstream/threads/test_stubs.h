// SPDX-License-Identifier: GPL-3.0-or-later
//
// K6 standalone test stubs: controllable replacements for the K3 vm, IPC
// kernel-object, kevent workqueue and Darwin errno symbols that the real
// mounted build supplies from the upstream kernel objects.

#pragma once

#include <atomic>
#include <cstdint>

namespace cider::k6_test {

struct StubState {
  std::atomic<int> kobject_port_calls{0};
  std::atomic<uint32_t> next_port{0x100};
  std::atomic<uint32_t> last_port{0};
  std::atomic<int> kobject_destroy_calls{0};
  std::atomic<int> port_deallocate_calls{0};
  std::atomic<int> semaphore_signal_calls{0};
  std::atomic<uint32_t> last_semaphore{0};
  std::atomic<uint32_t> worker_voucher{0};

  std::atomic<bool> fail_map_anon{false};
  std::atomic<int> map_anon_calls{0};
  std::atomic<int> protect_calls{0};
  std::atomic<int> deallocate_calls{0};

  std::atomic<int> wq_collect_calls{0};
  std::atomic<int> wq_collect_events{0};
  std::atomic<bool> wq_collect_pending{false};
  std::atomic<int> wq_collect_manager_calls{0};
  std::atomic<int> wq_apply_calls{0};
  std::atomic<int> wq_pending_result{0};

  std::atomic<int> wl_collect_calls{0};
  std::atomic<int> wl_collect_events{0};
  std::atomic<int> rebind_calls{0};
};

StubState& stubs();
void reset_stubs();

}  // namespace cider::k6_test
