// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_abi.h"

#include "arch/x86_64/entry/state.h"

#include <sys/mman.h>
#include <unistd.h>

namespace cider::unrosetta2::native {
namespace {
constexpr size_t guard = 4096;
constexpr size_t stack = 64 * 1024;
constexpr size_t total = stack + 2 * guard;
}  // namespace

NativeStack::NativeStack() {
  if (sysconf(_SC_PAGESIZE) != guard) return;
  auto* p = static_cast<uint8_t*>(mmap(nullptr, total, PROT_NONE,
                                      MAP_ANONYMOUS | MAP_PRIVATE, -1, 0));
  if (p == MAP_FAILED) return;
  if (mprotect(p + guard, stack, PROT_READ | PROT_WRITE) != 0) {
    munmap(p, total);
    return;
  }
  mapping_ = p;
}

NativeStack::~NativeStack() {
  if (mapping_) munmap(mapping_, total);
}

NativeStack::Result NativeStack::call(uintptr_t entry,
                                      const std::array<uint64_t, 8>& args) noexcept {
  namespace xe = arch::x86_64::entry;
  if (!valid() || !entry || active_.test_and_set(std::memory_order_acquire)) return {};
  api::EnterRequest request{};
  request.arch_slice = api::ArchSlice::x86_64;
  request.entry_rip = entry;
  request.stack_pointer = reinterpret_cast<uintptr_t>(mapping_ + guard + stack);
  request.args = args;
  xe::GuestExit out{};
  api::ExecError error{};
  auto status = xe::enter_guest(request, out, error, xe::EntryMode::call_frame);
  active_.clear(std::memory_order_release);
  if (status != api::ExecStatus::ok) return {};  // A1 rejects only before entering.
  if (out.guest_rsp != request.stack_pointer - xe::kGuestFrameReserve + sizeof(uint64_t))
    return {Status::invalid_return};
  return {Status::returned, out.v0, out.v1};
}

}  // namespace cider::unrosetta2::native
