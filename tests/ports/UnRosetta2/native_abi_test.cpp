// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/native_bridge/native_abi.h"
#include "arch/x86_64/entry/state.h"

#include <cassert>
#include <xmmintrin.h>

using cider::unrosetta2::native::NativeStack;
namespace xe = cider::arch::x86_64::entry;

// An original SysV probe. Deliberately change MXCSR and callee-saved
// registers so the caller exercises the A1 restoration path.
extern "C" void native_abi_probe();
extern "C" void native_bad_return();
asm(R"(
.text
.p2align 4
native_abi_probe:
  movq %rdi, %rax
  shlq $8, %rax
  addq %rsi, %rax
  shlq $8, %rax
  addq %rdx, %rax
  shlq $8, %rax
  addq %rcx, %rax
  shlq $8, %rax
  addq %r8, %rax
  shlq $8, %rax
  addq %r9, %rax
  shlq $8, %rax
  addq 8(%rsp), %rax
  shlq $8, %rax
  addq 16(%rsp), %rax
  movq %rsp, %rdx
  movl $0x3f80, -128(%rsp)
  ldmxcsr -128(%rsp)
  xor %rbx, %rbx
  xor %r12, %r12
  xor %r13, %r13
  xor %r14, %r14
  xor %r15, %r15
  ret
native_bad_return:
  ret $8
)");

static uint64_t reenter(NativeStack* stack) {
  auto r = stack->call(reinterpret_cast<uintptr_t>(native_abi_probe), {});
  return r.status == NativeStack::Status::declined;
}

int main() {
  NativeStack stack;
  assert(stack.valid());
  assert(stack.call(0, {}).status == NativeStack::Status::declined);
  const auto before = _mm_getcsr();
  xe::EntryCallState outer{};
  assert(!xe::cider_entry_active_state);
  xe::cider_entry_active_state = &outer;
  for (unsigned i = 0; i < 128; ++i) {
    auto r = stack.call(reinterpret_cast<uintptr_t>(native_abi_probe),
                        {i, 2, 4, 8, 16, 32, 64, 128});
    assert(r.status == NativeStack::Status::returned);
    assert(r.rax == ((uint64_t(i) << 56) | 0x02040810204080ULL));
    const auto host = reinterpret_cast<uintptr_t>(&outer);
    assert(r.rdx % 16 == 8 && (r.rdx > host ? r.rdx - host : host - r.rdx) > 65536);
    assert(_mm_getcsr() == before && xe::cider_entry_active_state == &outer);
  }
  assert(stack.call(reinterpret_cast<uintptr_t>(native_bad_return), {}).status ==
         NativeStack::Status::invalid_return);
  auto nested = stack.call(reinterpret_cast<uintptr_t>(reenter),
                           {reinterpret_cast<uintptr_t>(&stack)});
  assert(nested.status == NativeStack::Status::returned && nested.rax == 1);
  assert(xe::cider_entry_active_state == &outer);
  xe::cider_entry_active_state = nullptr;
}
