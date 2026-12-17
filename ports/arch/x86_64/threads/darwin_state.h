// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B4 (threads):
// Darwin x86_64 public thread / signal-frame ABI structures and translation
// between Linux ucontext_t and Darwin mcontext64.
//
// Layouts mirror XNU's public x86_64 ABI (osfmk/mach/i386/thread_status.h,
// osfmk/mach/i386/_structs.h, bsd/sys/signal.h, bsd/sys/_types/_ucontext.h,
// bsd/i386/_mcontext.h):
//   x86_thread_state64_t   : 168 bytes (x86_THREAD_STATE64_COUNT == 42)
//   x86_float_state64_t    : 524 bytes (x86_FLOAT_STATE64_COUNT == 131)
//   x86_exception_state64_t:  16 bytes (x86_EXCEPTION_STATE64_COUNT == 4)
//   DarwinMContext64       : 712 bytes (es + ss + fs, 8-byte aligned)
//   DarwinUContext64       :  56 bytes
//   DarwinSigInfo          : 104 bytes
//
// Ownership: all structures are plain fixed-width value types and own no
// resources. No heap allocation occurs in the translation helpers.

#pragma once

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cstddef>
#include <cstdint>
#include <ucontext.h>

namespace cider::arch::x86_64::threads {

inline constexpr uint32_t kThreadsContractVersion = 1;

// ---------------------------------------------------------------------------
// Public Darwin x86_64 ABI constants.
// ---------------------------------------------------------------------------

inline constexpr uint16_t kDarwinUserCs64 = 0x002b;

inline constexpr uint32_t kDarwinUcTrad = 1;    // UC_TRAD (signal(int))
inline constexpr uint32_t kDarwinUcFlavor = 30; // UC_FLAVOR (siginfo + ucontext)

inline constexpr int32_t kDarwinSsOnstack = 0x0001; // SS_ONSTACK
inline constexpr int32_t kDarwinSsDisable = 0x0004; // SS_DISABLE

inline constexpr uint64_t kDarwinRedZoneBytes = 128;
inline constexpr uint64_t kDarwinSigFrameSize = 896;

inline constexpr uint32_t kDarwinThreadState64Count = 42;
inline constexpr uint32_t kDarwinFloatState64Count = 131;
inline constexpr uint32_t kDarwinExceptionState64Count = 4;

// RFLAGS bits preserved across Linux ucontext_t <-> Darwin mcontext64.
// Covers user-visible arithmetic/control flags: CF, fixed bit 1, PF, AF, ZF,
// SF, TF, IF, DF, OF, AC, ID. Privileged/system bits (IOPL, NT, RF, VM, VIF,
// VIP, and reserved bits) are masked out. Bit 1 and IF are always set for a
// sanitized user RFLAGS, matching XNU's RFC / EFL_USER_CLEAR/EFL_USER_SET
// sanitization behavior.
inline constexpr uint64_t kDarwinUserRflagsMask = 0x00240FD7ull; // CF|1|PF|AF|ZF|SF|TF|IF|DF|OF|AC|ID
inline constexpr uint64_t kDarwinUserRflagsFixed = 0x00000202ull; // bit 1 + IF
inline constexpr uint64_t kDarwinUserRflagsArithmeticMask = 0x000008D7ull;

constexpr uint64_t sanitize_darwin_user_rflags(uint64_t raw_rflags) noexcept {
  return (raw_rflags & kDarwinUserRflagsMask) | kDarwinUserRflagsFixed;
}

// ---------------------------------------------------------------------------
// Public Darwin x86_64 ABI structures.
// ---------------------------------------------------------------------------

// bsd/sys/_types/_sigaltstack.h: struct __darwin_sigaltstack (24 bytes).
struct DarwinSigAltStack {
  uint64_t ss_sp;    // offset 0
  uint64_t ss_size;  // offset 8
  int32_t ss_flags;  // offset 16
  int32_t _pad;      // offset 20
};
static_assert(sizeof(DarwinSigAltStack) == 24, "DarwinSigAltStack must be 24 bytes");
static_assert(alignof(DarwinSigAltStack) == 8);
static_assert(offsetof(DarwinSigAltStack, ss_sp) == 0);
static_assert(offsetof(DarwinSigAltStack, ss_size) == 8);
static_assert(offsetof(DarwinSigAltStack, ss_flags) == 16);
static_assert(offsetof(DarwinSigAltStack, _pad) == 20);

// bsd/sys/signal.h: struct __siginfo / siginfo_t (104 bytes).
struct DarwinSigInfo {
  int32_t signo;     // offset 0
  int32_t err;       // offset 4
  int32_t code;      // offset 8
  int32_t pid;       // offset 12
  uint32_t uid;      // offset 16
  int32_t status;    // offset 20
  uint64_t addr;     // offset 24
  uint64_t value;    // offset 32
  int64_t band;      // offset 40
  uint64_t pad[7];   // offset 48..103
};
static_assert(sizeof(DarwinSigInfo) == 104, "DarwinSigInfo must be 104 bytes");
static_assert(alignof(DarwinSigInfo) == 8);
static_assert(offsetof(DarwinSigInfo, signo) == 0);
static_assert(offsetof(DarwinSigInfo, err) == 4);
static_assert(offsetof(DarwinSigInfo, code) == 8);
static_assert(offsetof(DarwinSigInfo, pid) == 12);
static_assert(offsetof(DarwinSigInfo, uid) == 16);
static_assert(offsetof(DarwinSigInfo, status) == 20);
static_assert(offsetof(DarwinSigInfo, addr) == 24);
static_assert(offsetof(DarwinSigInfo, value) == 32);
static_assert(offsetof(DarwinSigInfo, band) == 40);
static_assert(offsetof(DarwinSigInfo, pad) == 48);

// osfmk/mach/i386/_structs.h: _STRUCT_X86_EXCEPTION_STATE64 (16 bytes).
struct x86_exception_state64_t {
  uint16_t trapno;      // offset 0
  uint16_t cpu;         // offset 2
  uint32_t err;         // offset 4
  uint64_t faultvaddr;  // offset 8
};
static_assert(sizeof(x86_exception_state64_t) == 16,
              "x86_exception_state64_t must be 16 bytes");
static_assert(alignof(x86_exception_state64_t) == 8);
static_assert(offsetof(x86_exception_state64_t, trapno) == 0);
static_assert(offsetof(x86_exception_state64_t, cpu) == 2);
static_assert(offsetof(x86_exception_state64_t, err) == 4);
static_assert(offsetof(x86_exception_state64_t, faultvaddr) == 8);

// osfmk/mach/i386/_structs.h: _STRUCT_X86_THREAD_STATE64 (168 bytes).
struct x86_thread_state64_t {
  uint64_t rax;     // offset 0
  uint64_t rbx;     // offset 8
  uint64_t rcx;     // offset 16
  uint64_t rdx;     // offset 24
  uint64_t rdi;     // offset 32
  uint64_t rsi;     // offset 40
  uint64_t rbp;     // offset 48
  uint64_t rsp;     // offset 56
  uint64_t r8;      // offset 64
  uint64_t r9;      // offset 72
  uint64_t r10;     // offset 80
  uint64_t r11;     // offset 88
  uint64_t r12;     // offset 96
  uint64_t r13;     // offset 104
  uint64_t r14;     // offset 112
  uint64_t r15;     // offset 120
  uint64_t rip;     // offset 128
  uint64_t rflags;  // offset 136
  uint64_t cs;      // offset 144
  uint64_t fs;      // offset 152
  uint64_t gs;      // offset 160
};
static_assert(sizeof(x86_thread_state64_t) == 168,
              "x86_thread_state64_t must be 168 bytes");
static_assert(alignof(x86_thread_state64_t) == 8);
static_assert(offsetof(x86_thread_state64_t, rax) == 0);
static_assert(offsetof(x86_thread_state64_t, rbx) == 8);
static_assert(offsetof(x86_thread_state64_t, rcx) == 16);
static_assert(offsetof(x86_thread_state64_t, rdx) == 24);
static_assert(offsetof(x86_thread_state64_t, rdi) == 32);
static_assert(offsetof(x86_thread_state64_t, rsi) == 40);
static_assert(offsetof(x86_thread_state64_t, rbp) == 48);
static_assert(offsetof(x86_thread_state64_t, rsp) == 56);
static_assert(offsetof(x86_thread_state64_t, r8) == 64);
static_assert(offsetof(x86_thread_state64_t, r9) == 72);
static_assert(offsetof(x86_thread_state64_t, r10) == 80);
static_assert(offsetof(x86_thread_state64_t, r11) == 88);
static_assert(offsetof(x86_thread_state64_t, r12) == 96);
static_assert(offsetof(x86_thread_state64_t, r13) == 104);
static_assert(offsetof(x86_thread_state64_t, r14) == 112);
static_assert(offsetof(x86_thread_state64_t, r15) == 120);
static_assert(offsetof(x86_thread_state64_t, rip) == 128);
static_assert(offsetof(x86_thread_state64_t, rflags) == 136);
static_assert(offsetof(x86_thread_state64_t, cs) == 144);
static_assert(offsetof(x86_thread_state64_t, fs) == 152);
static_assert(offsetof(x86_thread_state64_t, gs) == 160);

// x87/MMX 80-bit register slot (10-byte significand + 6-byte reserved).
struct DarwinMmstReg {
  char mmst_reg[10];
  char mmst_rsrv[6];
};
static_assert(sizeof(DarwinMmstReg) == 16);
static_assert(alignof(DarwinMmstReg) == 1);

// 128-bit XMM register slot.
struct DarwinXmmReg {
  char xmm_reg[16];
};
static_assert(sizeof(DarwinXmmReg) == 16);
static_assert(alignof(DarwinXmmReg) == 1);

// osfmk/mach/i386/_structs.h: _STRUCT_X86_FLOAT_STATE64 (524 bytes).
// Byte offsets 8..519 are the exact 512-byte FXSAVE/FXSAVE64 image, shifted by
// the leading 8-byte fpu_reserved[2] header.
struct x86_float_state64_t {
  int32_t fpu_reserved[2];   // offset 0 (8 bytes)
  uint16_t fpu_fcw;          // offset 8  (FXSAVE 0x00)
  uint16_t fpu_fsw;          // offset 10 (FXSAVE 0x02)
  uint8_t fpu_ftw;           // offset 12 (FXSAVE 0x04)
  uint8_t fpu_rsrv1;         // offset 13 (FXSAVE 0x05)
  uint16_t fpu_fop;          // offset 14 (FXSAVE 0x06)
  uint32_t fpu_ip;           // offset 16 (FXSAVE 0x08..0x0B)
  uint16_t fpu_cs;           // offset 20 (FXSAVE 0x0C..0x0D)
  uint16_t fpu_rsrv2;        // offset 22 (FXSAVE 0x0E..0x0F)
  uint32_t fpu_dp;           // offset 24 (FXSAVE 0x10..0x13)
  uint16_t fpu_ds;           // offset 28 (FXSAVE 0x14..0x15)
  uint16_t fpu_rsrv3;        // offset 30 (FXSAVE 0x16..0x17)
  uint32_t fpu_mxcsr;        // offset 32 (FXSAVE 0x18..0x1B)
  uint32_t fpu_mxcsrmask;    // offset 36 (FXSAVE 0x1C..0x1F)
  DarwinMmstReg fpu_stmm0;   // offset 40  (FXSAVE 0x20)
  DarwinMmstReg fpu_stmm1;   // offset 56
  DarwinMmstReg fpu_stmm2;   // offset 72
  DarwinMmstReg fpu_stmm3;   // offset 88
  DarwinMmstReg fpu_stmm4;   // offset 104
  DarwinMmstReg fpu_stmm5;   // offset 120
  DarwinMmstReg fpu_stmm6;   // offset 136
  DarwinMmstReg fpu_stmm7;   // offset 152 (FXSAVE 0x98)
  DarwinXmmReg fpu_xmm0;     // offset 168 (FXSAVE 0xA0)
  DarwinXmmReg fpu_xmm1;     // offset 184
  DarwinXmmReg fpu_xmm2;     // offset 200
  DarwinXmmReg fpu_xmm3;     // offset 216
  DarwinXmmReg fpu_xmm4;     // offset 232
  DarwinXmmReg fpu_xmm5;     // offset 248
  DarwinXmmReg fpu_xmm6;     // offset 264
  DarwinXmmReg fpu_xmm7;     // offset 280
  DarwinXmmReg fpu_xmm8;     // offset 296
  DarwinXmmReg fpu_xmm9;     // offset 312
  DarwinXmmReg fpu_xmm10;    // offset 328
  DarwinXmmReg fpu_xmm11;    // offset 344
  DarwinXmmReg fpu_xmm12;    // offset 360
  DarwinXmmReg fpu_xmm13;    // offset 376
  DarwinXmmReg fpu_xmm14;    // offset 392
  DarwinXmmReg fpu_xmm15;    // offset 408 (FXSAVE 0x190)
  char fpu_rsrv4[6 * 16];    // offset 424 (FXSAVE 0x1A0..0x1FF)
  int32_t fpu_reserved1;     // offset 520
};
static_assert(sizeof(x86_float_state64_t) == 524,
              "x86_float_state64_t must be 524 bytes");
static_assert(alignof(x86_float_state64_t) == 4);
static_assert(offsetof(x86_float_state64_t, fpu_reserved) == 0);
static_assert(offsetof(x86_float_state64_t, fpu_fcw) == 8);
static_assert(offsetof(x86_float_state64_t, fpu_fsw) == 10);
static_assert(offsetof(x86_float_state64_t, fpu_ftw) == 12);
static_assert(offsetof(x86_float_state64_t, fpu_rsrv1) == 13);
static_assert(offsetof(x86_float_state64_t, fpu_fop) == 14);
static_assert(offsetof(x86_float_state64_t, fpu_ip) == 16);
static_assert(offsetof(x86_float_state64_t, fpu_cs) == 20);
static_assert(offsetof(x86_float_state64_t, fpu_rsrv2) == 22);
static_assert(offsetof(x86_float_state64_t, fpu_dp) == 24);
static_assert(offsetof(x86_float_state64_t, fpu_ds) == 28);
static_assert(offsetof(x86_float_state64_t, fpu_rsrv3) == 30);
static_assert(offsetof(x86_float_state64_t, fpu_mxcsr) == 32);
static_assert(offsetof(x86_float_state64_t, fpu_mxcsrmask) == 36);
static_assert(offsetof(x86_float_state64_t, fpu_stmm0) == 40);
static_assert(offsetof(x86_float_state64_t, fpu_stmm7) == 152);
static_assert(offsetof(x86_float_state64_t, fpu_xmm0) == 168);
static_assert(offsetof(x86_float_state64_t, fpu_xmm15) == 408);
static_assert(offsetof(x86_float_state64_t, fpu_rsrv4) == 424);
static_assert(offsetof(x86_float_state64_t, fpu_reserved1) == 520);
static_assert(sizeof(x86_float_state64_t) -
                  offsetof(x86_float_state64_t, fpu_fcw) -
                  sizeof(int32_t) ==
              512,
              "Darwin float state must embed the 512-byte FXSAVE image");

// Helper accessors over the 8 contiguous ST/MM slots and 16 XMM slots.
inline const uint8_t* darwin_stmm_register(const x86_float_state64_t& fs,
                                           uint32_t index) noexcept {
  return index < 8 ? reinterpret_cast<const uint8_t*>(&fs.fpu_stmm0) +
                         static_cast<std::size_t>(index) * 16
                   : nullptr;
}
inline uint8_t* darwin_stmm_register(x86_float_state64_t& fs, uint32_t index) noexcept {
  return index < 8 ? reinterpret_cast<uint8_t*>(&fs.fpu_stmm0) +
                         static_cast<std::size_t>(index) * 16
                   : nullptr;
}
inline const uint8_t* darwin_xmm_register(const x86_float_state64_t& fs,
                                          uint32_t index) noexcept {
  return index < 16 ? reinterpret_cast<const uint8_t*>(&fs.fpu_xmm0) +
                          static_cast<std::size_t>(index) * 16
                    : nullptr;
}
inline uint8_t* darwin_xmm_register(x86_float_state64_t& fs, uint32_t index) noexcept {
  return index < 16 ? reinterpret_cast<uint8_t*>(&fs.fpu_xmm0) +
                          static_cast<std::size_t>(index) * 16
                    : nullptr;
}
static_assert(offsetof(x86_float_state64_t, fpu_xmm0) + 16 * 15 + 16 ==
                  offsetof(x86_float_state64_t, fpu_rsrv4),
              "fpu_xmm0..15 must be contiguous");
static_assert(offsetof(x86_float_state64_t, fpu_stmm0) + 16 * 7 + 16 ==
                  offsetof(x86_float_state64_t, fpu_xmm0),
              "fpu_stmm0..7 must be contiguous");

// bsd/i386/_mcontext.h: struct __darwin_mcontext64 (712 bytes).
struct DarwinMContext64 {
  x86_exception_state64_t es;  // offset 0   (16 bytes)
  x86_thread_state64_t ss;     // offset 16  (168 bytes)
  x86_float_state64_t fs;      // offset 184 (524 bytes, struct padded to 712)
};
static_assert(sizeof(DarwinMContext64) == 712,
              "DarwinMContext64 must be 712 bytes");
static_assert(alignof(DarwinMContext64) == 8);
static_assert(offsetof(DarwinMContext64, es) == 0);
static_assert(offsetof(DarwinMContext64, ss) == 16);
static_assert(offsetof(DarwinMContext64, fs) == 184);

// bsd/sys/_types/_ucontext.h: struct __darwin_ucontext (56 bytes).
struct DarwinUContext64 {
  int32_t uc_onstack;             // offset 0
  uint32_t uc_sigmask;            // offset 4
  DarwinSigAltStack uc_stack;     // offset 8  (24 bytes)
  uint64_t uc_link;               // offset 32
  uint64_t uc_mcsize;             // offset 40
  uint64_t uc_mcontext;           // offset 48 (guest address of DarwinMContext64)
};
static_assert(sizeof(DarwinUContext64) == 56,
              "DarwinUContext64 must be 56 bytes");
static_assert(alignof(DarwinUContext64) == 8);
static_assert(offsetof(DarwinUContext64, uc_onstack) == 0);
static_assert(offsetof(DarwinUContext64, uc_sigmask) == 4);
static_assert(offsetof(DarwinUContext64, uc_stack) == 8);
static_assert(offsetof(DarwinUContext64, uc_link) == 32);
static_assert(offsetof(DarwinUContext64, uc_mcsize) == 40);
static_assert(offsetof(DarwinUContext64, uc_mcontext) == 48);

// On-stack Darwin x86_64 signal frame combining siginfo + ucontext64 +
// mcontext64 with 16-byte alignment (mirrors upstream ikernel signal frames).
struct alignas(16) DarwinSigFrame {
  DarwinSigInfo si;           // offset 0   (104 bytes)
  uint8_t _pad0[8];           // offset 104
  DarwinUContext64 uc;        // offset 112 (56 bytes)
  uint8_t _pad1[8];           // offset 168
  DarwinMContext64 mc;        // offset 176 (712 bytes)
};
static_assert(sizeof(DarwinSigFrame) == kDarwinSigFrameSize);
static_assert(alignof(DarwinSigFrame) == 16);
static_assert(offsetof(DarwinSigFrame, si) == 0);
static_assert(offsetof(DarwinSigFrame, uc) == 112);
static_assert(offsetof(DarwinSigFrame, mc) == 176);
static_assert((sizeof(DarwinSigFrame) & 15) == 0);

// ---------------------------------------------------------------------------
// Signal-frame translation API (implemented in signal_frame.cpp).
// ---------------------------------------------------------------------------

enum class SignalFrameErrorCode : int32_t {
  ok = 0,
  invalid_argument = 1,
  missing_fpstate = 2,
  invalid_context = 3,
  invalid_mcontext = 4,
  invalid_ucontext64 = 5,
  invalid_rip_rsp = 6,
  alignment_error = 7,
  stack_overflow = 8,
};

struct SignalFrameError {
  uint32_t contract_version = kThreadsContractVersion;
  SignalFrameErrorCode code = SignalFrameErrorCode::ok;
  uint64_t detail = 0;
};

// Convert Linux x86_64 ucontext_t -> Darwin mcontext64.
// Preserves all GPRs, RFLAGS (sanitized with kDarwinUserRflagsMask/Fixed),
// RIP, RSP, exception state and the complete 512-byte FXSAVE/XMM0-15 state.
// Returns false and sets error if host_uc.uc_mcontext.fpregs is null.
bool linux_ucontext_to_darwin_mcontext(const ucontext_t& host_uc,
                                       DarwinMContext64& out_mcontext,
                                       SignalFrameError* error = nullptr) noexcept;

// Convert Darwin mcontext64 -> Linux x86_64 ucontext_t.
// Restores all GPRs, RIP, RSP, sanitized RFLAGS, exception state and the
// complete FXSAVE/XMM0-15 area into host_uc.uc_mcontext.fpregs (which must be
// non-null). Host CS/GS/FS selector fields are preserved.
bool darwin_mcontext_to_linux_ucontext(const DarwinMContext64& darwin_mcontext,
                                       ucontext_t& host_uc,
                                       SignalFrameError* error = nullptr) noexcept;

struct SignalFrameBuildOptions {
  // Guest handler/trampoline entry. If trampoline_rip is nonzero, the XNU
  // sendsig trampoline ABI is used (rdi=handler, rsi=infostyle, rdx=signo,
  // rcx=siginfo, r8=ucontext, r9=token, rip=trampoline). Otherwise direct
  // handler entry is used (rdi=signo, rsi=siginfo, rdx=ucontext, rip=handler).
  uint64_t handler_rip = 0;
  uint64_t trampoline_rip = 0;
  uint64_t sigreturn_token = 0;

  // Optional guest frame address when frame_memory is a host mirror, or for
  // pure in-memory frame construction when frame_memory is null. If zero and
  // frame_memory is non-null, the host pointer value is used as the frame
  // address. If both are unset, the frame is placed on the altstack or below
  // host RSP minus the 128-byte Darwin red zone.
  uint64_t guest_frame_address = 0;
  uint64_t handler_sp = 0;  // 0 => frame_address - 8 (SysV rsp%16 == 8)

  // Darwin ucontext64 metadata / altstack description.
  uint64_t altstack_sp = 0;
  uint64_t altstack_size = 0;
  int32_t altstack_flags = 0;
  uint32_t saved_sigmask = 0;
  uint32_t infostyle = kDarwinUcFlavor;
  bool use_altstack = false;

  // If true, rewrite host_uc (RIP/RSP/argument registers) to enter the guest
  // handler or trampoline. Requires handler_rip != 0.
  bool rewrite_host_context = false;
};

struct SignalFrameBuildResult {
  uint64_t frame_address = 0;
  uint64_t siginfo_address = 0;
  uint64_t ucontext_address = 0;
  uint64_t mcontext_address = 0;
  uint64_t handler_rip = 0;
  uint64_t handler_rsp = 0;
  DarwinSigFrame frame{};
  DarwinMContext64 mcontext{};
};

// Build a full Darwin x86_64 signal frame (DarwinSigInfo + DarwinUContext64 +
// DarwinMContext64) from a Linux ucontext_t. Translates GPR/RFLAGS/RIP/RSP and
// the FXSAVE/XMM0-15 state. If frame_memory is non-null, the frame is also
// serialized there (must be 16-byte aligned). Optionally rewrites host_uc to
// enter the Darwin handler/trampoline.
bool build_guest_signal_frame(ucontext_t& host_uc,
                              const DarwinSigInfo& siginfo,
                              const SignalFrameBuildOptions& options,
                              DarwinSigFrame* frame_memory,
                              SignalFrameBuildResult& result,
                              SignalFrameError* error = nullptr) noexcept;

// Convenience overload for pure Linux ucontext_t -> Darwin mcontext64.
bool build_guest_signal_frame(const ucontext_t& host_uc,
                              DarwinMContext64& out_mcontext,
                              SignalFrameError* error = nullptr) noexcept;

struct SignalReturnResult {
  uint64_t rip = 0;
  uint64_t rsp = 0;
  uint64_t rflags = 0;
  uint32_t uc_sigmask = 0;
  int32_t uc_onstack = 0;
};

// Restore Linux host ucontext_t from Darwin ucontext64 + mcontext64 (the state
// written by build_guest_signal_frame, possibly modified by the guest signal
// handler/sigreturn trampoline). Validates uc_mcsize and non-zero RIP/RSP.
bool restore_guest_sigreturn(const DarwinUContext64& darwin_uc,
                             const DarwinMContext64& darwin_mcontext,
                             ucontext_t& host_uc,
                             SignalReturnResult* result = nullptr,
                             SignalFrameError* error = nullptr) noexcept;

bool restore_guest_sigreturn(const DarwinSigFrame& frame,
                             ucontext_t& host_uc,
                             SignalReturnResult* result = nullptr,
                             SignalFrameError* error = nullptr) noexcept;

bool restore_guest_sigreturn(const DarwinMContext64& darwin_mcontext,
                             ucontext_t& host_uc,
                             SignalFrameError* error = nullptr) noexcept;

}  // namespace cider::arch::x86_64::threads
