// SPDX-License-Identifier: GPL-3.0-or-later

#include "backend.h"

#include <memory>
#include <unicorn/unicorn.h>

static_assert(UC_API_MAJOR >= 2, "UnRosetta2 requires Unicorn 2 with ARM64 support");

namespace cider::unrosetta2 {
namespace {

struct Context {
  const Guest& guest;
  const char* fault = nullptr;
};

void interrupt(uc_engine* cpu, uint32_t exception, void* opaque) {
  auto& ctx = *static_cast<Context*>(opaque);
  auto stop = [&](const char* reason) {
    ctx.fault = reason;
    uc_emu_stop(cpu);
  };
  // The ARM64 software interrupt hook sees PC *after* the 4-byte SVC.
  constexpr uint32_t kSoftwareInterrupt = 2;
  constexpr uint32_t kDarwinSvc = 0xd4001001;  // svc #0x80
  uint64_t pc;
  uint32_t instruction;
  if (exception != kSoftwareInterrupt || uc_reg_read(cpu, UC_ARM64_REG_PC, &pc) != UC_ERR_OK ||
      pc < 4 || uc_mem_read(cpu, pc - 4, &instruction, sizeof instruction) != UC_ERR_OK ||
      instruction != kDarwinSvc) {
    return stop("unexpected ARM64 exception or SVC");
  }

  Trap trap;
  int ids[] = {UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_NZCV,
               UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X16};
  void* values[] = {&trap.x[0], &trap.x[1], &trap.nzcv, &trap.x[2], &trap.x[3], &trap.number};
  if (uc_reg_read_batch(cpu, ids, values, std::size(ids)) != UC_ERR_OK)
    return stop("cannot read ARM64 trap registers");
  dispatch(ctx.guest, trap);
  if (uc_reg_write_batch(cpu, ids, values, 3) != UC_ERR_OK)
    stop("cannot restore ARM64 trap registers");
}

}  // namespace

int execute(const Guest& guest) {
  Context ctx{guest};
  uc_engine* raw = nullptr;
  uc_err err = uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &raw);
  if (err != UC_ERR_OK) return execution_error(uc_strerror(err), guest.pc);
  std::unique_ptr<uc_engine, decltype(&uc_close)> cpu(raw, uc_close);
  for (const auto& m : guest.mappings) {
    err = uc_mem_map_ptr(raw, m.begin, m.end - m.begin, m.protection, m.host);
    if (err != UC_ERR_OK) return execution_error(uc_strerror(err), guest.pc);
  }
  err = uc_reg_write(raw, UC_ARM64_REG_SP, &guest.sp);
  if (err != UC_ERR_OK) return execution_error(uc_strerror(err), guest.pc);
  uc_hook hook;
  err = uc_hook_add(raw, &hook, UC_HOOK_INTR, reinterpret_cast<void*>(interrupt), &ctx, 1, 0);
  if (err != UC_ERR_OK) return execution_error(uc_strerror(err), guest.pc);

  err = uc_emu_start(raw, guest.pc, UINT64_MAX, 0, kInstructionLimit);
  uint64_t pc = 0;
  uc_reg_read(raw, UC_ARM64_REG_PC, &pc);
  if (ctx.fault) return execution_error(ctx.fault, pc);
  return execution_error(err == UC_ERR_OK ? "instruction budget exhausted without exit" : uc_strerror(err), pc);
}

}  // namespace cider::unrosetta2
