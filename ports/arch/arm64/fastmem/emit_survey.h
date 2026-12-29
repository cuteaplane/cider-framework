// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/fastmem/survey.h"
#include "dynarmic/ir/basic_block.h"
#include "dynarmic/ir/opcodes.h"
#include <xbyak/xbyak.h>

namespace cider::unrosetta2::fastmem {

// Post-optimization SSA def-use proof, local to a block. The address of
// THIS load must depend on the result of a previous load. Do not infer
// a dependence merely from repeated PCs or equal register numbers.
inline bool load_dependent(Dynarmic::IR::Value value, unsigned depth = 3) {
  using Op = Dynarmic::IR::Opcode;
  if (value.IsImmediate()) return false;
  const auto* inst = value.GetInstRecursive();
  switch (inst->GetOpcode()) {
  case Op::A64ReadMemory64:
    return true;
  case Op::Add64:
  case Op::And64:
    return depth && (load_dependent(inst->GetArg(0), depth - 1) ||
                     load_dependent(inst->GetArg(1), depth - 1));
  default:
    return false;
  }
}

inline void emit_survey(Xbyak::CodeGenerator& code, Dynarmic::IR::Value address,
                        uint64_t pc, Xbyak::Reg64 va) {
  using namespace Xbyak::util;
  auto* sink = Survey::emitting;
  if (!sink || load_dependent(address) == sink->control) return;
  const auto tmp = va == rax ? rdx : rax;
  Xbyak::Label done;
  code.push(rcx);
  code.push(tmp);
  code.mov(tmp, reinterpret_cast<uintptr_t>(sink));
  code.mov(rcx, qword[tmp]);
  code.jrcxz(done);
  code.lea(rcx, ptr[rcx - sizeof(Survey::Event)]);
  code.mov(qword[tmp], rcx);
  code.lea(tmp, ptr[tmp + rcx + offsetof(Survey, events)]);
  if (va == rcx) code.mov(rcx, qword[rsp + 8]);
  code.mov(qword[tmp + 8], va);
  code.mov(rcx, pc);
  code.mov(qword[tmp], rcx);
  code.L(done);
  code.pop(tmp);
  code.pop(rcx);
}

}  // namespace cider::unrosetta2::fastmem
