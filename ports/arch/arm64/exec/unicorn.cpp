// SPDX-License-Identifier: GPL-3.0-or-later

#include "backend.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <unicorn/unicorn.h>

#include <memory>

static_assert(UC_API_MAJOR >= 2, "UnRosetta2 requires Unicorn 2 with ARM64 support");

namespace cider::unrosetta2 {
namespace {

// Unicorn uses separate enum values for FP/LR; only X0 through X28 are contiguous.
static_assert(UC_ARM64_REG_X28 - UC_ARM64_REG_X0 == 28);
constexpr int unicorn_gpr_id(int index) noexcept {
  if (index == 29) return UC_ARM64_REG_X29;
  if (index == 30) return UC_ARM64_REG_X30;
  return UC_ARM64_REG_X0 + index;
}

class UnicornMemory final : public MemoryObserver {
 public:
  explicit UnicornMemory(uc_engine* cpu) : cpu_(cpu) {}

  bool map(const Mapping& m) override {
    return uc_mem_map_ptr(cpu_, m.begin, m.end - m.begin, m.protection, m.host) == UC_ERR_OK;
  }
  bool protect(uint64_t address, uint64_t size, uint32_t protection) override {
    return uc_mem_protect(cpu_, address, size, protection) == UC_ERR_OK;
  }
  bool unmap(uint64_t address, uint64_t size) override {
    return uc_mem_unmap(cpu_, address, size) == UC_ERR_OK;
  }

 private:
  uc_engine* cpu_;
};

struct Context {
  Guest& guest;
  const char* fault = nullptr;
  bool syscall_stop = false;
};

// Unicorn 2.1.4 only models ARMv8.0-A cores, so the ARMv8.3 pointer
// authentication hints and authenticated returns are reported as invalid
// instructions. Treat the hints as architectural NOPs and authenticate
// returns as plain RET, matching Dynarmic's ptrauth_address_keys_disabled mode.
bool invalid_instruction(uc_engine* cpu, void* opaque) {
  auto& ctx = *static_cast<Context*>(opaque);
  uint64_t pc = 0;
  uint32_t instruction = 0;
  if (uc_reg_read(cpu, UC_ARM64_REG_PC, &pc) != UC_ERR_OK ||
      uc_mem_read(cpu, pc, &instruction, sizeof instruction) != UC_ERR_OK) {
    ctx.fault = "cannot decode ARM64 invalid instruction";
    return false;
  }
  if ((instruction & 0xFFFFF01Fu) == 0xD503201Fu) {
    pc += 4;
    if (uc_reg_write(cpu, UC_ARM64_REG_PC, &pc) != UC_ERR_OK) {
      ctx.fault = "cannot advance ARM64 hint";
      return false;
    }
    return true;
  }
  if ((instruction & 0xFFFFFBFFu) == 0xD65F0BFFu) {
    uint64_t lr = 0;
    if (uc_reg_read(cpu, UC_ARM64_REG_LR, &lr) != UC_ERR_OK ||
        uc_reg_write(cpu, UC_ARM64_REG_PC, &lr) != UC_ERR_OK) {
      ctx.fault = "cannot authenticate ARM64 return";
      return false;
    }
    return true;
  }
  ctx.fault = "ARM64 instruction not supported by Unicorn";
  return false;
}

void interrupt(uc_engine* cpu, uint32_t exception, void* opaque) {
  auto& ctx = *static_cast<Context*>(opaque);
  auto stop = [&](const char* reason) {
    ctx.fault = reason;
    uc_emu_stop(cpu);
  };
  constexpr uint32_t kSoftwareInterrupt = 2;
  constexpr uint32_t kDarwinSvc = 0xd4001001;  // svc #0x80
  if (exception == 1) {
    if (invalid_instruction(cpu, opaque)) return;
    uc_emu_stop(cpu);
    return;
  }
  uint64_t pc = 0;
  uint32_t instruction = 0;
  if (exception != kSoftwareInterrupt ||
      uc_reg_read(cpu, UC_ARM64_REG_PC, &pc) != UC_ERR_OK || pc < 4 ||
      uc_mem_read(cpu, pc - 4, &instruction, sizeof instruction) != UC_ERR_OK ||
      instruction != kDarwinSvc) {
    return stop("unexpected ARM64 exception or SVC");
  }
  // Stop at the syscall boundary with PC already past the 4-byte SVC. The
  // runtime dispatches and writes the returned register state before resuming.
  ctx.guest.pc = pc;
  ctx.syscall_stop = true;
  uc_emu_stop(cpu);
}

class UnicornEngine final : public Engine {
 public:
  explicit UnicornEngine(Guest& guest) : guest_(guest), ctx_{guest} {
    uc_engine* raw = nullptr;
    uc_err err = uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &raw);
    if (err != UC_ERR_OK) {
      init_error_ = uc_strerror(err);
      return;
    }
    cpu_ = raw;
    try {
      memory_ = std::make_unique<UnicornMemory>(raw);
    } catch (const std::bad_alloc&) {
      uc_close(cpu_);
      cpu_ = nullptr;
      throw;
    }
    for (const Mapping& m : guest_.mappings) {
      if (!memory_->map(m)) {
        init_error_ = "cannot map guest memory in Unicorn";
        return;
      }
    }
    guest_.observer = memory_.get();
    uc_hook hook{};
    err = uc_hook_add(cpu_, &hook, UC_HOOK_INTR, reinterpret_cast<void*>(interrupt), &ctx_, 1, 0);
    if (err != UC_ERR_OK) {
      init_error_ = uc_strerror(err);
      return;
    }
    uc_hook invalid_hook{};
    err = uc_hook_add(cpu_, &invalid_hook, UC_HOOK_INSN_INVALID,
                      reinterpret_cast<void*>(invalid_instruction), &ctx_, 1, 0);
    if (err != UC_ERR_OK) {
      init_error_ = uc_strerror(err);
      return;
    }
    init_error_ = nullptr;
  }

  ~UnicornEngine() override {
    if (guest_.observer == memory_.get()) guest_.observer = nullptr;
    if (cpu_) uc_close(cpu_);
  }

  const char* prepare_context(const thread::CpuContext& context) override {
    if (!guest_.memory_consistent()) return "guest VM backend rollback failed";
    if (init_error_) return init_error_;
    if (!cpu_) return "Unicorn initialization failed";
    return load(context) ? nullptr : "cannot initialize ARM64 registers";
  }

  api::ExecutionQuantumResult run(Guest& guest, thread::CpuContext& context, size_t budget) override {
    if (&guest != &guest_) return {api::ExecutionStop::Fault, "execution engine bound to a different guest", context.pc};
    if (const char* error = prepare_context(context)) return {api::ExecutionStop::Fault, error, context.pc};
    ctx_.fault = nullptr;
    ctx_.syscall_stop = false;
    const uc_err err = uc_emu_start(cpu_, context.pc, UINT64_MAX, 0, budget);
    if (!save(context)) return {api::ExecutionStop::Fault, "cannot save ARM64 registers", context.pc};
    if (ctx_.syscall_stop) return {api::ExecutionStop::Syscall, nullptr, context.pc};
    if (ctx_.fault) return {api::ExecutionStop::Fault, ctx_.fault, context.pc};
    if (err != UC_ERR_OK) return {api::ExecutionStop::Fault, uc_strerror(err), context.pc};
    return {api::ExecutionStop::Budget, nullptr, context.pc};
  }

 private:
  bool load(const thread::CpuContext& context) {
    int ids[31];
    void* values[31];
    for (int i = 0; i < 31; ++i) {
      ids[i] = unicorn_gpr_id(i);
      values[i] = const_cast<uint64_t*>(&context.x[i]);
    }
    if (uc_reg_write_batch(cpu_, ids, values, 31) != UC_ERR_OK) return false;
    for (int i = 0; i < 32; ++i) {
      if (uc_reg_write(cpu_, static_cast<uc_arm64_reg>(UC_ARM64_REG_Q0 + i),
                       context.q[i].data()) != UC_ERR_OK)
        return false;
    }
    uint64_t sp = context.sp, pc = context.pc;
    uint64_t tpidr = context.tpidr_el0, tpidrro = context.tpidrro_el0;
    uint32_t nzcv = context.nzcv, fpcr = context.fpcr, fpsr = context.fpsr;
    return uc_reg_write(cpu_, UC_ARM64_REG_SP, &sp) == UC_ERR_OK &&
           uc_reg_write(cpu_, UC_ARM64_REG_PC, &pc) == UC_ERR_OK &&
           uc_reg_write(cpu_, UC_ARM64_REG_NZCV, &nzcv) == UC_ERR_OK &&
           uc_reg_write(cpu_, UC_ARM64_REG_FPCR, &fpcr) == UC_ERR_OK &&
           uc_reg_write(cpu_, UC_ARM64_REG_FPSR, &fpsr) == UC_ERR_OK &&
           uc_reg_write(cpu_, UC_ARM64_REG_TPIDR_EL0, &tpidr) == UC_ERR_OK &&
           uc_reg_write(cpu_, UC_ARM64_REG_TPIDRRO_EL0, &tpidrro) == UC_ERR_OK;
  }

  bool save(thread::CpuContext& context) {
    int ids[31];
    void* values[31];
    for (int i = 0; i < 31; ++i) {
      ids[i] = unicorn_gpr_id(i);
      values[i] = &context.x[i];
    }
    if (uc_reg_read_batch(cpu_, ids, values, 31) != UC_ERR_OK) return false;
    for (int i = 0; i < 32; ++i) {
      if (uc_reg_read(cpu_, static_cast<uc_arm64_reg>(UC_ARM64_REG_Q0 + i),
                      context.q[i].data()) != UC_ERR_OK)
        return false;
    }
    uint64_t sp = 0, pc = 0, tpidr = 0, tpidrro = 0;
    uint32_t nzcv = 0, fpcr = 0, fpsr = 0;
    if (uc_reg_read(cpu_, UC_ARM64_REG_SP, &sp) != UC_ERR_OK ||
        uc_reg_read(cpu_, UC_ARM64_REG_PC, &pc) != UC_ERR_OK ||
        uc_reg_read(cpu_, UC_ARM64_REG_NZCV, &nzcv) != UC_ERR_OK ||
        uc_reg_read(cpu_, UC_ARM64_REG_FPCR, &fpcr) != UC_ERR_OK ||
        uc_reg_read(cpu_, UC_ARM64_REG_FPSR, &fpsr) != UC_ERR_OK ||
        uc_reg_read(cpu_, UC_ARM64_REG_TPIDR_EL0, &tpidr) != UC_ERR_OK ||
        uc_reg_read(cpu_, UC_ARM64_REG_TPIDRRO_EL0, &tpidrro) != UC_ERR_OK)
      return false;
    context.sp = sp;
    context.pc = pc;
    context.nzcv = nzcv;
    context.fpcr = fpcr;
    context.fpsr = fpsr;
    context.tpidr_el0 = tpidr;
    context.tpidrro_el0 = tpidrro;
    context.tsd = tpidrro;
    return true;
  }

  Guest& guest_;
  uc_engine* cpu_ = nullptr;
  std::unique_ptr<UnicornMemory> memory_;
  Context ctx_;
  const char* init_error_ = "Unicorn initialization failed";
};

}  // namespace

std::unique_ptr<Engine> create_engine(Guest& guest) {
  return std::make_unique<UnicornEngine>(guest);
}

}  // namespace cider::unrosetta2
