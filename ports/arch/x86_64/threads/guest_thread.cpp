// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework K6 (threads): x86_64 guest thread entry state helpers.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "arch/x86_64/threads/guest_thread.h"

#include <cstddef>
#include <cstdint>

#include "api/exec.h"
#include "arch/x86_64/entry/state.h"
#include "arch/x86_64/tsd/guest_tsd.h"

namespace cider::arch::x86_64::threads {
namespace {

constexpr uint64_t kDefaultGuestRflags = 0x202;  // reserved bit 1 + IF

}  // namespace

bool apply_entry_to_ucontext(ucontext_t& uc, const GuestThreadEntry& entry) noexcept {
  greg_t* const g = uc.uc_mcontext.gregs;
  g[REG_RIP] = static_cast<greg_t>(entry.rip);
  g[REG_RSP] = static_cast<greg_t>(entry.rsp);
  g[REG_RDI] = static_cast<greg_t>(entry.rdi);
  g[REG_RSI] = static_cast<greg_t>(entry.rsi);
  g[REG_RDX] = static_cast<greg_t>(entry.rdx);
  g[REG_RCX] = static_cast<greg_t>(entry.rcx);
  g[REG_R8] = static_cast<greg_t>(entry.r8);
  g[REG_R9] = static_cast<greg_t>(entry.r9);
  g[REG_R10] = static_cast<greg_t>(entry.rcx);  // Darwin x86_64 r10 aliases arg3
  g[REG_R11] = 0;
  g[REG_RAX] = 0;
  g[REG_EFL] = static_cast<greg_t>(entry.rflags ? entry.rflags : kDefaultGuestRflags);
  return true;
}

bool entry_from_ucontext(const ucontext_t& uc, GuestThreadEntry& out) noexcept {
  const greg_t* const g = uc.uc_mcontext.gregs;
  GuestThreadEntry entry{};
  entry.rdi = static_cast<uint64_t>(g[REG_RDI]);
  entry.rsi = static_cast<uint64_t>(g[REG_RSI]);
  entry.rdx = static_cast<uint64_t>(g[REG_RDX]);
  entry.rcx = static_cast<uint64_t>(g[REG_RCX]);
  entry.r8 = static_cast<uint64_t>(g[REG_R8]);
  entry.r9 = static_cast<uint64_t>(g[REG_R9]);
  entry.rsp = static_cast<uint64_t>(g[REG_RSP]);
  entry.rip = static_cast<uint64_t>(g[REG_RIP]);
  entry.rflags = static_cast<uint64_t>(g[REG_EFL]);
  entry.gs_base = 0;  // %gs base is host-thread state, not in Linux gregs
  out = entry;
  return true;
}

bool enter_guest_thread(const GuestThreadEntry& entry, uint64_t* saved_host_gs,
                        int* host_errno) noexcept {
  if (saved_host_gs != nullptr) *saved_host_gs = 0;
  if (host_errno != nullptr) *host_errno = 0;

  uint64_t saved_gs = 0;
  int err = 0;
  if (!tsd::read_gs_base(saved_gs, &err)) {
    if (host_errno != nullptr) *host_errno = err;
    return false;
  }
  if (entry.gs_base != 0 && !tsd::write_gs_base(entry.gs_base, &err)) {
    if (host_errno != nullptr) *host_errno = err;
    return false;
  }

  api::EnterRequest req{};
  req.contract_version = api::kExecContractVersion;
  req.arch_slice = api::ArchSlice::x86_64;
  req.flags = api::kEnterFlagNone;
  req.entry_rip = entry.rip;
  req.stack_pointer = entry.rsp;
  req.status_flags = entry.rflags ? entry.rflags : kDefaultGuestRflags;
  req.tsd_base = entry.gs_base;
  req.args[0] = entry.rdi;
  req.args[1] = entry.rsi;
  req.args[2] = entry.rdx;
  req.args[3] = entry.rcx;
  req.args[4] = entry.r8;
  req.args[5] = entry.r9;

  entry::GuestExit exit{};
  api::ExecError error{};
  const api::ExecStatus st =
      entry::enter_guest(req, exit, error, entry::EntryMode::thread_entry);
  if (saved_host_gs != nullptr) *saved_host_gs = saved_gs;
  if (st != api::ExecStatus::ok) {
    if (host_errno != nullptr) *host_errno = error.host_errno;
    (void)tsd::write_gs_base(saved_gs, nullptr);
    return false;
  }
  return true;
}

}  // namespace cider::arch::x86_64::threads
