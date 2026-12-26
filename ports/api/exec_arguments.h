// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "guest_memory.h"

#include <utility>

namespace cider::api {

enum class ExecArgsStatus { ok, fault, too_large };

// Snapshot the Darwin 64-bit little-endian argv/envp vectors while the guest
// is stopped. Both vectors share the same budget, charged for each pointer
// (including each terminating NULL) and each string (including its NUL).
// Publish both snapshots together; no guest pointers survive this call.
// std::bad_alloc is left for the syscall boundary to translate into ENOMEM.
inline ExecArgsStatus copy_exec_arguments64(
    const GuestMemoryView& memory, uint64_t argv_addr, uint64_t envp_addr, size_t budget,
    std::vector<std::string>& argv_out, std::vector<std::string>& envp_out) {
  if (!argv_addr) return ExecArgsStatus::fault;
  auto read_vector = [&](uint64_t slot, std::vector<std::string>& strings) {
    for (;;) {
      if (budget < 8) return ExecArgsStatus::too_large;
      budget -= 8;
      uint64_t address = 0;
      // A null envp is an empty vector; it still needs a NULL on the stack.
      if (!slot) return ExecArgsStatus::ok;
      for (size_t done = 0; done < 8;) {
        auto span = checked_guest_span(memory, slot, 8 - done, MemoryProtection::read);
        if (!span.size) return ExecArgsStatus::fault;
        for (size_t i = 0; i < span.size; ++i)
          address |= uint64_t(span.data[i]) << (8 * (done + i));
        done += span.size;
        slot += span.size;  // checked_guest_span excludes wrapping end addresses
      }
      if (!address) return ExecArgsStatus::ok;
      std::string arg;
      switch (copy_guest_string(memory, address, budget, arg)) {
        case GuestStringStatus::fault: return ExecArgsStatus::fault;
        case GuestStringStatus::too_long: return ExecArgsStatus::too_large;
        case GuestStringStatus::ok: break;
      }
      budget -= arg.size() + 1;
      strings.push_back(std::move(arg));
    }
  };

  std::vector<std::string> argv, envp;
  if (auto e = read_vector(argv_addr, argv); e != ExecArgsStatus::ok) return e;
  if (auto e = read_vector(envp_addr, envp); e != ExecArgsStatus::ok) return e;
  argv_out.swap(argv);
  envp_out.swap(envp);
  return ExecArgsStatus::ok;
}

}  // namespace cider::api
