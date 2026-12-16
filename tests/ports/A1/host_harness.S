// SPDX-License-Identifier: GPL-3.0-or-later
//
// Host sentinel harness for Cider A1 entry tests.  Loads distinguishable
// sentinel values into host callee-saved GPRs, all XMM registers, MXCSR, x87
// FCW and the host red-zone memory, calls cider_x86_64_enter_asm directly, and
// captures the post-return state into HostSentinelReport.
//
// Report layout (verified by static_asserts in entry_test.cpp):
//   0..47   rbx, rbp, r12, r13, r14, r15
//   48      rflags
//   64..319 xmm0..xmm15 (16 bytes each)
//   320     mxcsr (u32)
//   324     fcw (u16), 326 pad
//   328..455 redzone[16] (16 x u64 copied from [H-136, H-8))

.text
.p2align 4
.globl run_with_host_sentinels
.type run_with_host_sentinels, @function
run_with_host_sentinels:
    // rdi = EntryCallState*, rsi = HostSentinelReport*
    subq $136, %rsp            // entry rsp%16==8 -> rsp%16==0
    movq %rsi, 0(%rsp)         // report pointer
    movq %rbx, 8(%rsp)
    movq %rbp, 16(%rsp)
    movq %r12, 24(%rsp)
    movq %r13, 32(%rsp)
    movq %r14, 40(%rsp)
    movq %r15, 48(%rsp)
    stmxcsr 56(%rsp)
    fnstcw 60(%rsp)

    // Install host sentinel MXCSR (round-toward-zero 0x7F80) and x87 FCW.
    ldmxcsr host_mxcsr_sentinel(%rip)
    fldcw host_fcw_sentinel(%rip)

    // Install XMM0..XMM15 sentinels.
    movdqu xmm_sentinels+0(%rip), %xmm0
    movdqu xmm_sentinels+16(%rip), %xmm1
    movdqu xmm_sentinels+32(%rip), %xmm2
    movdqu xmm_sentinels+48(%rip), %xmm3
    movdqu xmm_sentinels+64(%rip), %xmm4
    movdqu xmm_sentinels+80(%rip), %xmm5
    movdqu xmm_sentinels+96(%rip), %xmm6
    movdqu xmm_sentinels+112(%rip), %xmm7
    movdqu xmm_sentinels+128(%rip), %xmm8
    movdqu xmm_sentinels+144(%rip), %xmm9
    movdqu xmm_sentinels+160(%rip), %xmm10
    movdqu xmm_sentinels+176(%rip), %xmm11
    movdqu xmm_sentinels+192(%rip), %xmm12
    movdqu xmm_sentinels+208(%rip), %xmm13
    movdqu xmm_sentinels+224(%rip), %xmm14
    movdqu xmm_sentinels+240(%rip), %xmm15

    // Fill 128 bytes below H with red-zone canaries [H-136, H-8).
    // The call pushes its return address at H-8, so those 128 bytes are
    // exactly the callee's protected red-zone range [R-128, R), R = H-8.
    movabsq $0x5245445A4F4E4531, %rax
    movq %rax, -136(%rsp)
    movq %rax, -128(%rsp)
    movq %rax, -120(%rsp)
    movq %rax, -112(%rsp)
    movq %rax, -104(%rsp)
    movq %rax, -96(%rsp)
    movq %rax, -88(%rsp)
    movq %rax, -80(%rsp)
    movq %rax, -72(%rsp)
    movq %rax, -64(%rsp)
    movq %rax, -56(%rsp)
    movq %rax, -48(%rsp)
    movq %rax, -40(%rsp)
    movq %rax, -32(%rsp)
    movq %rax, -24(%rsp)
    movq %rax, -16(%rsp)

    // Install callee-saved GPR sentinels.
    movabsq $0x1111111122222222, %rbx
    movabsq $0x3333333344444444, %rbp
    movabsq $0x5555555566666666, %r12
    movabsq $0x7777777788888888, %r13
    movabsq $0x99999999AAAAAAAA, %r14
    movabsq $0xBBBBBBBBCCCCCCCC, %r15

    // Host RFLAGS sentinel: xorl sets ZF/PF, stc sets CF => masked 0x47.
    xorl %eax, %eax
    stc
    call cider_x86_64_enter_asm

    // Capture restored host RFLAGS (pushfq writes only H-8, outside canary).
    pushfq
    popq %rax
    movq 0(%rsp), %r11         // report pointer
    movq %rax, 48(%r11)
    movq %rbx, 0(%r11)
    movq %rbp, 8(%r11)
    movq %r12, 16(%r11)
    movq %r13, 24(%r11)
    movq %r14, 32(%r11)
    movq %r15, 40(%r11)
    movdqu %xmm0, 64+0(%r11)
    movdqu %xmm1, 64+16(%r11)
    movdqu %xmm2, 64+32(%r11)
    movdqu %xmm3, 64+48(%r11)
    movdqu %xmm4, 64+64(%r11)
    movdqu %xmm5, 64+80(%r11)
    movdqu %xmm6, 64+96(%r11)
    movdqu %xmm7, 64+112(%r11)
    movdqu %xmm8, 64+128(%r11)
    movdqu %xmm9, 64+144(%r11)
    movdqu %xmm10, 64+160(%r11)
    movdqu %xmm11, 64+176(%r11)
    movdqu %xmm12, 64+192(%r11)
    movdqu %xmm13, 64+208(%r11)
    movdqu %xmm14, 64+224(%r11)
    movdqu %xmm15, 64+240(%r11)
    stmxcsr 320(%r11)
    fnstcw 324(%r11)

    // Copy the 16 red-zone canary qwords into the report.
    movq -136(%rsp), %rax
    movq %rax, 328+0(%r11)
    movq -128(%rsp), %rax
    movq %rax, 328+8(%r11)
    movq -120(%rsp), %rax
    movq %rax, 328+16(%r11)
    movq -112(%rsp), %rax
    movq %rax, 328+24(%r11)
    movq -104(%rsp), %rax
    movq %rax, 328+32(%r11)
    movq -96(%rsp), %rax
    movq %rax, 328+40(%r11)
    movq -88(%rsp), %rax
    movq %rax, 328+48(%r11)
    movq -80(%rsp), %rax
    movq %rax, 328+56(%r11)
    movq -72(%rsp), %rax
    movq %rax, 328+64(%r11)
    movq -64(%rsp), %rax
    movq %rax, 328+72(%r11)
    movq -56(%rsp), %rax
    movq %rax, 328+80(%r11)
    movq -48(%rsp), %rax
    movq %rax, 328+88(%r11)
    movq -40(%rsp), %rax
    movq %rax, 328+96(%r11)
    movq -32(%rsp), %rax
    movq %rax, 328+104(%r11)
    movq -24(%rsp), %rax
    movq %rax, 328+112(%r11)
    movq -16(%rsp), %rax
    movq %rax, 328+120(%r11)

    // Restore caller state required by the SysV ABI.
    ldmxcsr 56(%rsp)
    fldcw 60(%rsp)
    movq 8(%rsp), %rbx
    movq 16(%rsp), %rbp
    movq 24(%rsp), %r12
    movq 32(%rsp), %r13
    movq 40(%rsp), %r14
    movq 48(%rsp), %r15
    addq $136, %rsp
    xorl %eax, %eax
    ret
.size run_with_host_sentinels, .-run_with_host_sentinels

.section .rodata
.align 4
host_mxcsr_sentinel:
    .long 0x7F80
.align 2
host_fcw_sentinel:
    .word 0x027F

.align 16
xmm_sentinels:
    .quad 0xDEADBEEF00000000, 0xCAFEBABE00000000
    .quad 0xDEADBEEF00000001, 0xCAFEBABE00000001
    .quad 0xDEADBEEF00000002, 0xCAFEBABE00000002
    .quad 0xDEADBEEF00000003, 0xCAFEBABE00000003
    .quad 0xDEADBEEF00000004, 0xCAFEBABE00000004
    .quad 0xDEADBEEF00000005, 0xCAFEBABE00000005
    .quad 0xDEADBEEF00000006, 0xCAFEBABE00000006
    .quad 0xDEADBEEF00000007, 0xCAFEBABE00000007
    .quad 0xDEADBEEF00000008, 0xCAFEBABE00000008
    .quad 0xDEADBEEF00000009, 0xCAFEBABE00000009
    .quad 0xDEADBEEF0000000A, 0xCAFEBABE0000000A
    .quad 0xDEADBEEF0000000B, 0xCAFEBABE0000000B
    .quad 0xDEADBEEF0000000C, 0xCAFEBABE0000000C
    .quad 0xDEADBEEF0000000D, 0xCAFEBABE0000000D
    .quad 0xDEADBEEF0000000E, 0xCAFEBABE0000000E
    .quad 0xDEADBEEF0000000F, 0xCAFEBABE0000000F

.section .note.GNU-stack,"",@progbits
