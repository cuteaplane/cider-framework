// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B4 (threads):
// Linux ucontext_t <-> Darwin x86_64 mcontext64 / signal-frame translation.
//
// Linux x86_64 signal ucontext_t stores registers in gregset_t (named enum
// order differs from Darwin's struct layout) and points fpregs at the 512-byte
// FXSAVE/FXSAVE64 image. Darwin x86_64 stores GPRs in x86_thread_state64_t and
// embeds the same 512-byte FXSAVE image at offset 8 of x86_float_state64_t
// (immediately after fpu_reserved[2]). Translation preserves all GPRs, RFLAGS
// under the Darwin user mask, RIP/RSP, exception fields, and XMM0-15/x87/MXCSR.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "arch/x86_64/threads/darwin_state.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <ucontext.h>

static_assert(sizeof(struct _libc_fpstate) == 512,
              "Linux x86_64 signal fpstate must be the 512-byte FXSAVE image");

namespace cider::arch::x86_64::threads {

namespace {

constexpr uint32_t kFxsaveStOffset = 32;
constexpr uint32_t kFxsaveXmmOffset = 160;
constexpr uint32_t kFxsaveRsrv4Offset = 416;

void set_error(SignalFrameError* error, SignalFrameErrorCode code,
               uint64_t detail = 0) noexcept {
  if (error != nullptr) {
    error->contract_version = kThreadsContractVersion;
    error->code = code;
    error->detail = detail;
  }
}

void clear_error(SignalFrameError* error) noexcept {
  if (error != nullptr) {
    error->contract_version = kThreadsContractVersion;
    error->code = SignalFrameErrorCode::ok;
    error->detail = 0;
  }
}

uint16_t load_u16(const uint8_t* p) noexcept {
  uint16_t value = 0;
  std::memcpy(&value, p, sizeof(value));
  return value;
}

uint32_t load_u32(const uint8_t* p) noexcept {
  uint32_t value = 0;
  std::memcpy(&value, p, sizeof(value));
  return value;
}

void store_u16(uint8_t* p, uint16_t value) noexcept {
  std::memcpy(p, &value, sizeof(value));
}

void store_u32(uint8_t* p, uint32_t value) noexcept {
  std::memcpy(p, &value, sizeof(value));
}

// Translate the Linux 512-byte FXSAVE image into Darwin x86_float_state64_t.
// The mapping is byte-for-byte identical to the 512-byte FXSAVE area shifted
// by offsetof(x86_float_state64_t, fpu_fcw) == 8.
void fxsave_to_darwin_float(const uint8_t* fxsave,
                            x86_float_state64_t& out) noexcept {
  std::memset(&out, 0, sizeof(out));
  out.fpu_fcw = load_u16(fxsave + 0);
  out.fpu_fsw = load_u16(fxsave + 2);
  out.fpu_ftw = fxsave[4];
  out.fpu_rsrv1 = fxsave[5];
  out.fpu_fop = load_u16(fxsave + 6);
  // In FXSAVE64 the 8-byte FIP/FDP fields split across Darwin's
  // ip/cs/rsrv2 and dp/ds/rsrv3 fields, preserving all 64 bits.
  out.fpu_ip = load_u32(fxsave + 8);
  out.fpu_cs = load_u16(fxsave + 12);
  out.fpu_rsrv2 = load_u16(fxsave + 14);
  out.fpu_dp = load_u32(fxsave + 16);
  out.fpu_ds = load_u16(fxsave + 20);
  out.fpu_rsrv3 = load_u16(fxsave + 22);
  out.fpu_mxcsr = load_u32(fxsave + 24);
  out.fpu_mxcsrmask = load_u32(fxsave + 28);
  std::memcpy(&out.fpu_stmm0, fxsave + kFxsaveStOffset, 8 * 16);
  std::memcpy(&out.fpu_xmm0, fxsave + kFxsaveXmmOffset, 16 * 16);
  std::memcpy(out.fpu_rsrv4, fxsave + kFxsaveRsrv4Offset, 6 * 16);
  out.fpu_reserved[0] = 0;
  out.fpu_reserved[1] = 0;
  out.fpu_reserved1 = 0;
}

void darwin_float_to_fxsave(const x86_float_state64_t& in,
                            uint8_t* fxsave) noexcept {
  store_u16(fxsave + 0, in.fpu_fcw);
  store_u16(fxsave + 2, in.fpu_fsw);
  fxsave[4] = in.fpu_ftw;
  fxsave[5] = in.fpu_rsrv1;
  store_u16(fxsave + 6, in.fpu_fop);
  store_u32(fxsave + 8, in.fpu_ip);
  store_u16(fxsave + 12, in.fpu_cs);
  store_u16(fxsave + 14, in.fpu_rsrv2);
  store_u32(fxsave + 16, in.fpu_dp);
  store_u16(fxsave + 20, in.fpu_ds);
  store_u16(fxsave + 22, in.fpu_rsrv3);
  store_u32(fxsave + 24, in.fpu_mxcsr);
  store_u32(fxsave + 28, in.fpu_mxcsrmask);
  std::memcpy(fxsave + kFxsaveStOffset, &in.fpu_stmm0, 8 * 16);
  std::memcpy(fxsave + kFxsaveXmmOffset, &in.fpu_xmm0, 16 * 16);
  std::memcpy(fxsave + kFxsaveRsrv4Offset, in.fpu_rsrv4, 6 * 16);
}

uint64_t align_down_16(uint64_t value) noexcept { return value & ~0xFULL; }

SignalFrameErrorCode valid_altstack_placement(const SignalFrameBuildOptions& opts,
                                              uint64_t& frame_address) noexcept {
  if (opts.altstack_sp == 0 || opts.altstack_size < sizeof(DarwinSigFrame)) {
    return SignalFrameErrorCode::stack_overflow;
  }
  if (opts.altstack_sp > std::numeric_limits<uint64_t>::max() - opts.altstack_size) {
    return SignalFrameErrorCode::stack_overflow;
  }
  const uint64_t top = opts.altstack_sp + opts.altstack_size;
  const uint64_t base =
      align_down_16(top - static_cast<uint64_t>(sizeof(DarwinSigFrame)));
  if (base < opts.altstack_sp || base > top ||
      top - base < sizeof(DarwinSigFrame)) {
    return SignalFrameErrorCode::stack_overflow;
  }
  frame_address = base;
  return SignalFrameErrorCode::ok;
}

}  // namespace

bool linux_ucontext_to_darwin_mcontext(const ucontext_t& host_uc,
                                       DarwinMContext64& out_mcontext,
                                       SignalFrameError* error) noexcept {
  clear_error(error);
  out_mcontext = DarwinMContext64{};

  if (host_uc.uc_mcontext.fpregs == nullptr) {
    set_error(error, SignalFrameErrorCode::missing_fpstate);
    return false;
  }

  const gregset_t& gregs = host_uc.uc_mcontext.gregs;

  // Exception state: trapno/cpu/err/faultvaddr.
  out_mcontext.es.trapno =
      static_cast<uint16_t>(static_cast<uint64_t>(gregs[REG_TRAPNO]) & 0xFFFFull);
  out_mcontext.es.cpu = 0;
  out_mcontext.es.err =
      static_cast<uint32_t>(static_cast<uint64_t>(gregs[REG_ERR]) & 0xFFFFFFFFull);
  out_mcontext.es.faultvaddr = static_cast<uint64_t>(gregs[REG_CR2]);

  // General-purpose register and ABI state.
  out_mcontext.ss.rax = static_cast<uint64_t>(gregs[REG_RAX]);
  out_mcontext.ss.rbx = static_cast<uint64_t>(gregs[REG_RBX]);
  out_mcontext.ss.rcx = static_cast<uint64_t>(gregs[REG_RCX]);
  out_mcontext.ss.rdx = static_cast<uint64_t>(gregs[REG_RDX]);
  out_mcontext.ss.rdi = static_cast<uint64_t>(gregs[REG_RDI]);
  out_mcontext.ss.rsi = static_cast<uint64_t>(gregs[REG_RSI]);
  out_mcontext.ss.rbp = static_cast<uint64_t>(gregs[REG_RBP]);
  out_mcontext.ss.rsp = static_cast<uint64_t>(gregs[REG_RSP]);
  out_mcontext.ss.r8 = static_cast<uint64_t>(gregs[REG_R8]);
  out_mcontext.ss.r9 = static_cast<uint64_t>(gregs[REG_R9]);
  out_mcontext.ss.r10 = static_cast<uint64_t>(gregs[REG_R10]);
  out_mcontext.ss.r11 = static_cast<uint64_t>(gregs[REG_R11]);
  out_mcontext.ss.r12 = static_cast<uint64_t>(gregs[REG_R12]);
  out_mcontext.ss.r13 = static_cast<uint64_t>(gregs[REG_R13]);
  out_mcontext.ss.r14 = static_cast<uint64_t>(gregs[REG_R14]);
  out_mcontext.ss.r15 = static_cast<uint64_t>(gregs[REG_R15]);
  out_mcontext.ss.rip = static_cast<uint64_t>(gregs[REG_RIP]);
  out_mcontext.ss.rflags =
      sanitize_darwin_user_rflags(static_cast<uint64_t>(gregs[REG_EFL]));
  out_mcontext.ss.cs = kDarwinUserCs64;
  out_mcontext.ss.fs = 0;
  out_mcontext.ss.gs = 0;

  // Complete FXSAVE/XMM0-15 floating-point state.
  const uint8_t* fxsave =
      reinterpret_cast<const uint8_t*>(host_uc.uc_mcontext.fpregs);
  fxsave_to_darwin_float(fxsave, out_mcontext.fs);
  return true;
}

bool darwin_mcontext_to_linux_ucontext(const DarwinMContext64& darwin_mcontext,
                                       ucontext_t& host_uc,
                                       SignalFrameError* error) noexcept {
  clear_error(error);
  if (host_uc.uc_mcontext.fpregs == nullptr) {
    set_error(error, SignalFrameErrorCode::missing_fpstate);
    return false;
  }

  gregset_t& gregs = host_uc.uc_mcontext.gregs;
  const x86_thread_state64_t& ss = darwin_mcontext.ss;

  gregs[REG_RAX] = static_cast<greg_t>(ss.rax);
  gregs[REG_RBX] = static_cast<greg_t>(ss.rbx);
  gregs[REG_RCX] = static_cast<greg_t>(ss.rcx);
  gregs[REG_RDX] = static_cast<greg_t>(ss.rdx);
  gregs[REG_RDI] = static_cast<greg_t>(ss.rdi);
  gregs[REG_RSI] = static_cast<greg_t>(ss.rsi);
  gregs[REG_RBP] = static_cast<greg_t>(ss.rbp);
  gregs[REG_RSP] = static_cast<greg_t>(ss.rsp);
  gregs[REG_R8] = static_cast<greg_t>(ss.r8);
  gregs[REG_R9] = static_cast<greg_t>(ss.r9);
  gregs[REG_R10] = static_cast<greg_t>(ss.r10);
  gregs[REG_R11] = static_cast<greg_t>(ss.r11);
  gregs[REG_R12] = static_cast<greg_t>(ss.r12);
  gregs[REG_R13] = static_cast<greg_t>(ss.r13);
  gregs[REG_R14] = static_cast<greg_t>(ss.r14);
  gregs[REG_R15] = static_cast<greg_t>(ss.r15);
  gregs[REG_RIP] = static_cast<greg_t>(ss.rip);
  gregs[REG_EFL] = static_cast<greg_t>(sanitize_darwin_user_rflags(ss.rflags));

  // Restore exception metadata; host CS/GS/FS selector word stays intact.
  gregs[REG_TRAPNO] = static_cast<greg_t>(darwin_mcontext.es.trapno);
  gregs[REG_ERR] = static_cast<greg_t>(darwin_mcontext.es.err);
  gregs[REG_CR2] = static_cast<greg_t>(darwin_mcontext.es.faultvaddr);

  uint8_t* fxsave = reinterpret_cast<uint8_t*>(host_uc.uc_mcontext.fpregs);
  darwin_float_to_fxsave(darwin_mcontext.fs, fxsave);
  return true;
}

bool build_guest_signal_frame(ucontext_t& host_uc,
                              const DarwinSigInfo& siginfo,
                              const SignalFrameBuildOptions& options,
                              DarwinSigFrame* frame_memory,
                              SignalFrameBuildResult& result,
                              SignalFrameError* error) noexcept {
  clear_error(error);

  // Translate the register/fp state first so errors leave host_uc untouched.
  DarwinMContext64 mc{};
  if (!linux_ucontext_to_darwin_mcontext(host_uc, mc, error)) {
    return false;
  }

  if (options.rewrite_host_context &&
      (options.handler_rip == 0 ||
       (options.trampoline_rip != 0 && options.handler_rip == 0))) {
    set_error(error, SignalFrameErrorCode::invalid_argument);
    return false;
  }

  uint64_t frame_address = 0;
  if (options.guest_frame_address != 0) {
    if ((options.guest_frame_address & 0xFULL) != 0) {
      set_error(error, SignalFrameErrorCode::alignment_error,
                options.guest_frame_address);
      return false;
    }
    frame_address = options.guest_frame_address;
    if (frame_memory != nullptr &&
        (reinterpret_cast<uintptr_t>(frame_memory) & 0xF) != 0) {
      set_error(error, SignalFrameErrorCode::alignment_error,
                reinterpret_cast<uint64_t>(frame_memory));
      return false;
    }
  } else if (frame_memory != nullptr) {
    frame_address = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(frame_memory));
    if ((frame_address & 0xFULL) != 0) {
      set_error(error, SignalFrameErrorCode::alignment_error, frame_address);
      return false;
    }
  } else if (options.use_altstack) {
    const SignalFrameErrorCode status = valid_altstack_placement(options, frame_address);
    if (status != SignalFrameErrorCode::ok) {
      set_error(error, status, options.altstack_size);
      return false;
    }
  } else {
    const uint64_t host_rsp = static_cast<uint64_t>(host_uc.uc_mcontext.gregs[REG_RSP]);
    if (host_rsp < kDarwinRedZoneBytes ||
        host_rsp - kDarwinRedZoneBytes < sizeof(DarwinSigFrame)) {
      set_error(error, SignalFrameErrorCode::stack_overflow, host_rsp);
      return false;
    }
    const uint64_t top = host_rsp - kDarwinRedZoneBytes;
    frame_address =
        align_down_16(top - static_cast<uint64_t>(sizeof(DarwinSigFrame)));
    if (frame_address + sizeof(DarwinSigFrame) > top) {
      set_error(error, SignalFrameErrorCode::stack_overflow, host_rsp);
      return false;
    }
  }

  uint64_t handler_rsp = options.handler_sp;
  if (handler_rsp == 0) {
    if (frame_address < sizeof(uint64_t)) {
      set_error(error, SignalFrameErrorCode::stack_overflow, frame_address);
      return false;
    }
    // Darwin/System V requires rsp % 16 == 8 at handler entry.
    handler_rsp = frame_address - sizeof(uint64_t);
  }

  const bool on_altstack = options.use_altstack;
  int32_t stack_flags = options.altstack_flags;
  if (on_altstack) {
    stack_flags |= kDarwinSsOnstack;
  } else if (options.altstack_sp == 0 && options.altstack_size == 0 &&
             options.altstack_flags == 0) {
    stack_flags = kDarwinSsDisable;
  }

  DarwinUContext64 uc{};
  uc.uc_onstack = on_altstack ? 1 : 0;
  uc.uc_sigmask = options.saved_sigmask;
  uc.uc_stack.ss_sp = options.altstack_sp;
  uc.uc_stack.ss_size = options.altstack_size;
  uc.uc_stack.ss_flags = stack_flags;
  uc.uc_stack._pad = 0;
  uc.uc_link = 0;
  uc.uc_mcsize = sizeof(DarwinMContext64);
  uc.uc_mcontext =
      frame_address + static_cast<uint64_t>(offsetof(DarwinSigFrame, mc));

  DarwinSigFrame frame{};
  frame.si = siginfo;
  frame.uc = uc;
  frame.mc = mc;

  const uint64_t siginfo_address =
      frame_address + static_cast<uint64_t>(offsetof(DarwinSigFrame, si));
  const uint64_t ucontext_address =
      frame_address + static_cast<uint64_t>(offsetof(DarwinSigFrame, uc));
  const uint64_t mcontext_address = uc.uc_mcontext;

  uint64_t target_rip =
      options.trampoline_rip != 0 ? options.trampoline_rip : options.handler_rip;

  result.frame_address = frame_address;
  result.siginfo_address = siginfo_address;
  result.ucontext_address = ucontext_address;
  result.mcontext_address = mcontext_address;
  result.handler_rip = target_rip;
  result.handler_rsp = handler_rsp;
  result.frame = frame;
  result.mcontext = mc;

  if (frame_memory != nullptr) {
    std::memcpy(frame_memory, &frame, sizeof(DarwinSigFrame));
  }

  if (options.rewrite_host_context) {
    gregset_t& gregs = host_uc.uc_mcontext.gregs;
    const uint64_t signo_u64 =
        static_cast<uint64_t>(static_cast<uint32_t>(siginfo.signo));
    if (options.trampoline_rip != 0) {
      // XNU x86_64 sendsig trampoline calling convention.
      gregs[REG_RDI] = static_cast<greg_t>(options.handler_rip);
      gregs[REG_RSI] = static_cast<greg_t>(options.infostyle);
      gregs[REG_RDX] = static_cast<greg_t>(signo_u64);
      gregs[REG_RCX] = static_cast<greg_t>(siginfo_address);
      gregs[REG_R8] = static_cast<greg_t>(ucontext_address);
      gregs[REG_R9] = static_cast<greg_t>(options.sigreturn_token);
    } else {
      // Direct handler entry: rdi=signo, rsi=siginfo, rdx=ucontext.
      gregs[REG_RDI] = static_cast<greg_t>(signo_u64);
      gregs[REG_RSI] = static_cast<greg_t>(siginfo_address);
      gregs[REG_RDX] = static_cast<greg_t>(ucontext_address);
    }
    gregs[REG_RIP] = static_cast<greg_t>(target_rip);
    gregs[REG_RSP] = static_cast<greg_t>(handler_rsp);
    gregs[REG_EFL] = static_cast<greg_t>(
        sanitize_darwin_user_rflags(static_cast<uint64_t>(gregs[REG_EFL])));
  }

  return true;
}

bool build_guest_signal_frame(const ucontext_t& host_uc,
                              DarwinMContext64& out_mcontext,
                              SignalFrameError* error) noexcept {
  return linux_ucontext_to_darwin_mcontext(host_uc, out_mcontext, error);
}

bool restore_guest_sigreturn(const DarwinUContext64& darwin_uc,
                             const DarwinMContext64& darwin_mcontext,
                             ucontext_t& host_uc,
                             SignalReturnResult* result,
                             SignalFrameError* error) noexcept {
  clear_error(error);
  if (darwin_uc.uc_mcsize != sizeof(DarwinMContext64)) {
    set_error(error, SignalFrameErrorCode::invalid_ucontext64,
              darwin_uc.uc_mcsize);
    return false;
  }
  if (darwin_mcontext.ss.rip == 0 || darwin_mcontext.ss.rsp == 0) {
    set_error(error, SignalFrameErrorCode::invalid_rip_rsp,
              darwin_mcontext.ss.rip);
    return false;
  }
  if (!darwin_mcontext_to_linux_ucontext(darwin_mcontext, host_uc, error)) {
    return false;
  }
  if (result != nullptr) {
    result->rip = darwin_mcontext.ss.rip;
    result->rsp = darwin_mcontext.ss.rsp;
    result->rflags = sanitize_darwin_user_rflags(darwin_mcontext.ss.rflags);
    result->uc_sigmask = darwin_uc.uc_sigmask;
    result->uc_onstack = darwin_uc.uc_onstack;
  }
  return true;
}

bool restore_guest_sigreturn(const DarwinSigFrame& frame,
                             ucontext_t& host_uc,
                             SignalReturnResult* result,
                             SignalFrameError* error) noexcept {
  return restore_guest_sigreturn(frame.uc, frame.mc, host_uc, result, error);
}

bool restore_guest_sigreturn(const DarwinMContext64& darwin_mcontext,
                             ucontext_t& host_uc,
                             SignalFrameError* error) noexcept {
  clear_error(error);
  if (darwin_mcontext.ss.rip == 0 || darwin_mcontext.ss.rsp == 0) {
    set_error(error, SignalFrameErrorCode::invalid_rip_rsp,
              darwin_mcontext.ss.rip);
    return false;
  }
  return darwin_mcontext_to_linux_ucontext(darwin_mcontext, host_uc, error);
}

}  // namespace cider::arch::x86_64::threads
