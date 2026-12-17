// SPDX-License-Identifier: GPL-3.0-or-later
//
// Pure-computation x86_64 guest sample for Cider A1 entry tests.
// Uses integer + SSE arithmetic, reads stack arguments and exercises touchy
// FP/SIMD/x87 state so the host restore path can be verified.

.text
.p2align 4
.globl cider_test_guest_compute
.type cider_test_guest_compute, @function
cider_test_guest_compute:
    // Record guest entry RSP for alignment/frame verification.
    movq %rsp, cider_test_guest_rsp(%rip)

    // g = [rsp+8], h = [rsp+16]
    movq 8(%rsp), %r14
    movq 16(%rsp), %r15

    // v1 partial: entry CF ? 0x1000 : 0 (use MOV so entry CF is not altered)
    movq $0, %r13
    jnc .Lguest_no_entry_cf
    movq $0x1000, %r13
.Lguest_no_entry_cf:

    // v1 += ((2a + h) ^ (f + g))
    movq %rdi, %rax
    leaq (%rax,%rax), %rax
    addq %r15, %rax
    movq %r9, %rbx
    addq %r14, %rbx
    xorq %rbx, %rax
    addq %rax, %r13

    // v0 = 3a + 5b + 7c + 11d + 13e + 17f + 19g + 23h
    imulq $3, %rdi, %r12
    imulq $5, %rsi, %rax
    addq %rax, %r12
    imulq $7, %rdx, %rax
    addq %rax, %r12
    imulq $11, %rcx, %rax
    addq %rax, %r12
    imulq $13, %r8, %rax
    addq %rax, %r12
    imulq $17, %r9, %rax
    addq %rax, %r12
    imulq $19, %r14, %rax
    addq %rax, %r12
    imulq $23, %r15, %rax
    addq %rax, %r12

    // SSE computation: v1 += (double)g + (double)h converted back to int.
    cvtsi2sdq %r14, %xmm0
    cvtsi2sdq %r15, %xmm1
    addsd %xmm1, %xmm0
    cvttsd2siq %xmm0, %rax
    addq %rax, %r13

    // Final guest return registers.
    movq %r12, %rax
    movq %r13, %rdx

    // Deliberately clobber all XMM registers, MXCSR and x87 state; the host
    // restore path must not let any of this leak back.
    pcmpeqd %xmm0, %xmm0
    pcmpeqd %xmm1, %xmm1
    pcmpeqd %xmm2, %xmm2
    pcmpeqd %xmm3, %xmm3
    pcmpeqd %xmm4, %xmm4
    pcmpeqd %xmm5, %xmm5
    pcmpeqd %xmm6, %xmm6
    pcmpeqd %xmm7, %xmm7
    pcmpeqd %xmm8, %xmm8
    pcmpeqd %xmm9, %xmm9
    pcmpeqd %xmm10, %xmm10
    pcmpeqd %xmm11, %xmm11
    pcmpeqd %xmm12, %xmm12
    pcmpeqd %xmm13, %xmm13
    pcmpeqd %xmm14, %xmm14
    pcmpeqd %xmm15, %xmm15
    ldmxcsr cider_test_guest_mxcsr(%rip)
    fninit

    // Return carry = h & 1.
    btq $0, %r15

    // Deliberately clobber callee-saved GPRs with junk (mov leaves flags).
    movl $0xDEADBEEF, %ebx
    movl $0xBAADF00D, %ebp
    movl $0x12345678, %r12d
    movl $0x9ABCDEF0, %r13d
    movl $0x0F1E2D3C, %r14d
    movl $0x4B5A6978, %r15d
    ret
.size cider_test_guest_compute, .-cider_test_guest_compute

// Darwin process-start ABI sample: entered with rsp == initial_rsp (16-byte
// aligned), [rsp] == argc, [rsp+8] == argv[0]. Records the observed values and
// unwinds through the A1 global return stub.
.p2align 4
.globl cider_test_guest_process_start
.type cider_test_guest_process_start, @function
cider_test_guest_process_start:
    movq %rsp, cider_test_guest_process_rsp(%rip)
    movq (%rsp), %rax
    movq %rax, cider_test_guest_process_argc(%rip)
    movq 8(%rsp), %rax
    movq %rax, cider_test_guest_process_argv0(%rip)

    movabsq $0x1122334455667788, %rax
    movabsq $0x99AABBCCDDEEFF00, %rdx

    // Step below the 128-byte guest red zone before jumping to the return
    // stub so its pushfq/popq never touches [entry_rsp-128, entry_rsp).
    subq $136, %rsp
    jmp cider_x86_64_guest_return_stub
.size cider_test_guest_process_start, .-cider_test_guest_process_start

// Darwin thread-entry ABI sample: entered with rsp % 16 == 0 (EntryMode::
// thread_entry). Records the observed stack pointer, proves the first
// instruction sees a 16-byte-aligned rsp, performs a 16-byte `movaps` spill onto
// the entry stack (which #GPs if rsp were only 8-aligned), then returns through
// the A1-installed return stub.
.p2align 4
.globl cider_test_guest_thread_entry
.type cider_test_guest_thread_entry, @function
cider_test_guest_thread_entry:
    movq %rsp, cider_test_guest_thread_rsp(%rip)
    movq %rsp, %rax
    andl $15, %eax
    movq %rax, cider_test_guest_thread_rsp_mod16(%rip)

    subq $16, %rsp
    movdqa cider_test_guest_pattern(%rip), %xmm0
    movaps %xmm0, (%rsp)
    movaps (%rsp), %xmm1
    movdqa %xmm1, cider_test_guest_movaps_out(%rip)
    addq $16, %rsp
    movq $1, cider_test_guest_movaps_ok(%rip)

    // Return to the A1 return stub that thread_entry installed at [entry_rsp].
    ret
.size cider_test_guest_thread_entry, .-cider_test_guest_thread_entry

.bss
.align 8
.globl cider_test_guest_rsp
.type cider_test_guest_rsp, @object
cider_test_guest_rsp:
    .zero 8
.size cider_test_guest_rsp, 8

.align 8
.globl cider_test_guest_process_rsp
.type cider_test_guest_process_rsp, @object
cider_test_guest_process_rsp:
    .zero 8
.size cider_test_guest_process_rsp, 8

.align 8
.globl cider_test_guest_process_argc
.type cider_test_guest_process_argc, @object
cider_test_guest_process_argc:
    .zero 8
.size cider_test_guest_process_argc, 8

.align 8
.globl cider_test_guest_process_argv0
.type cider_test_guest_process_argv0, @object
cider_test_guest_process_argv0:
    .zero 8
.size cider_test_guest_process_argv0, 8

.align 8
.globl cider_test_guest_thread_rsp
.type cider_test_guest_thread_rsp, @object
cider_test_guest_thread_rsp:
    .zero 8
.size cider_test_guest_thread_rsp, 8

.align 8
.globl cider_test_guest_thread_rsp_mod16
.type cider_test_guest_thread_rsp_mod16, @object
cider_test_guest_thread_rsp_mod16:
    .zero 8
.size cider_test_guest_thread_rsp_mod16, 8

.align 8
.globl cider_test_guest_movaps_ok
.type cider_test_guest_movaps_ok, @object
cider_test_guest_movaps_ok:
    .zero 8
.size cider_test_guest_movaps_ok, 8

.align 16
.globl cider_test_guest_movaps_out
.type cider_test_guest_movaps_out, @object
cider_test_guest_movaps_out:
    .zero 16
.size cider_test_guest_movaps_out, 16

.section .rodata
.align 4
cider_test_guest_mxcsr:
    .long 0x1F80

.align 16
cider_test_guest_pattern:
    .quad 0x0123456789abcdef
    .quad 0xfedcba9876543210

.section .note.GNU-stack,"",@progbits
