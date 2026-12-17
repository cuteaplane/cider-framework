// SPDX-License-Identifier: GPL-3.0-or-later
//
// K6 (threads) guest-side thread-entry trampolines.
//
// These mirror the real Darwin thread entry stubs `_thread_start` and
// `_start_wqthread`, which begin `push 0; push rbp; mov rbp,rsp; sub $0x10;
// call ...`. That prologue supplies the missing return-address slot itself, so
// the kernel enters it with rsp % 16 == 0. The K6 observers (test_thread_start /
// test_wqthread) are ordinary C functions that assume the System V ABI (entry
// rsp % 16 == 8), so registering them directly as the thread entry only worked
// because the A1 call_frame path happened to enter at rsp % 16 == 8 -- the exact
// bug that faults the real workqueue worker's `movaps %xmm0,-0x60(%rbp)`.
//
// Each trampoline here is entered through A1 thread_entry (rsp % 16 == 0),
// verifies that alignment, performs a 16-byte `movaps` stack spill (which #GPs /
// SIGSEGVs if the entry stack were misaligned by 8), then `call`s the C observer
// so the observer itself still sees a correct rsp % 16 == 8, and finally unwinds
// to the A1 global return stub.

.text

// void k6_thread_start_entry(self, port, func, arg, stack, flags)
// void k6_wqthread_entry(self, port, stack_bottom, list, flags, nevents)
.macro K6_THREAD_ENTRY_PROBE name, target
.p2align 4
.globl \name
.type \name, @function
\name:
    // Entry: rsp % 16 must be 0 (Darwin bsdthread_create/workqueue ABI).
    movq %rsp, k6_probe_entry_rsp(%rip)
    movq %rsp, %rax
    andl $15, %eax
    movq %rax, k6_probe_rsp_mod16(%rip)

    // 16-byte aligned `movaps` spill + reload: faults #GP (SIGSEGV) if rsp were
    // misaligned by 8 (the call_frame convention), proving the ABI alignment.
    subq $16, %rsp
    movdqa k6_probe_pattern(%rip), %xmm0
    movaps %xmm0, (%rsp)
    movaps (%rsp), %xmm1
    movdqa %xmm1, k6_probe_movaps_out(%rip)
    addq $16, %rsp
    movq $1, k6_probe_movaps_ok(%rip)

    // Call the C observer with the standard SysV ABI: rsp % 16 == 0 here, so the
    // `call` pushes an 8-byte return address and the callee sees rsp % 16 == 8.
    // rdi..r9 (the six thread arguments) are passed through untouched.
    call \target

    // Unwind to the A1 return stub. Step below the 128-byte red zone so the
    // stub's pushfq/popq never writes into [rsp-128, rsp).
    subq $136, %rsp
    jmp cider_x86_64_guest_return_stub
.size \name, .-\name
.endm

K6_THREAD_ENTRY_PROBE k6_thread_start_entry, test_thread_start
K6_THREAD_ENTRY_PROBE k6_wqthread_entry, test_wqthread

.section .rodata
.p2align 4
k6_probe_pattern:
    .quad 0x0123456789abcdef
    .quad 0xfedcba9876543210

.bss
.p2align 4
.globl k6_probe_entry_rsp
.type k6_probe_entry_rsp, @object
k6_probe_entry_rsp:
    .zero 8
.size k6_probe_entry_rsp, 8

.globl k6_probe_rsp_mod16
.type k6_probe_rsp_mod16, @object
k6_probe_rsp_mod16:
    .zero 8
.size k6_probe_rsp_mod16, 8

.globl k6_probe_movaps_ok
.type k6_probe_movaps_ok, @object
k6_probe_movaps_ok:
    .zero 8
.size k6_probe_movaps_ok, 8

.p2align 4
.globl k6_probe_movaps_out
.type k6_probe_movaps_out, @object
k6_probe_movaps_out:
    .zero 16
.size k6_probe_movaps_out, 16

.section .note.GNU-stack,"",@progbits
