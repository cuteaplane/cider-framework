/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * B4 live FXSAVE/FXRSTOR test helpers.
 *
 * b4_capture_xmm_sentinels(fxsave_out, xmm_sentinels):
 *   Saves the caller's FPU state, initializes x87/SSE control state to
 *   deterministic defaults, loads XMM0-15 from xmm_sentinels (256 bytes),
 *   captures a real FXSAVE64 image into fxsave_out (512 bytes, 16-byte
 *   aligned), and restores the caller's original FPU state before returning.
 *
 * b4_load_fxsave_and_read_xmm(fxsave_in, xmm_out):
 *   Saves the caller's FPU state, restores the provided 512-byte FXSAVE64
 *   image via FXRSTOR64, stores XMM0-15 into xmm_out (256 bytes), and
 *   restores the caller's original FPU state before returning.
 */
    .section .rodata
    .balign 4
b4_default_mxcsr:
    .long 0x00001f80

    .text
    .globl b4_capture_xmm_sentinels
    .type b4_capture_xmm_sentinels, @function
b4_capture_xmm_sentinels:
    subq $520, %rsp
    fxsave64 (%rsp)
    fninit
    ldmxcsr b4_default_mxcsr(%rip)
    movdqu 0(%rsi), %xmm0
    movdqu 16(%rsi), %xmm1
    movdqu 32(%rsi), %xmm2
    movdqu 48(%rsi), %xmm3
    movdqu 64(%rsi), %xmm4
    movdqu 80(%rsi), %xmm5
    movdqu 96(%rsi), %xmm6
    movdqu 112(%rsi), %xmm7
    movdqu 128(%rsi), %xmm8
    movdqu 144(%rsi), %xmm9
    movdqu 160(%rsi), %xmm10
    movdqu 176(%rsi), %xmm11
    movdqu 192(%rsi), %xmm12
    movdqu 208(%rsi), %xmm13
    movdqu 224(%rsi), %xmm14
    movdqu 240(%rsi), %xmm15
    fxsave64 (%rdi)
    fxrstor64 (%rsp)
    addq $520, %rsp
    ret
    .size b4_capture_xmm_sentinels, .-b4_capture_xmm_sentinels

    .globl b4_load_fxsave_and_read_xmm
    .type b4_load_fxsave_and_read_xmm, @function
b4_load_fxsave_and_read_xmm:
    subq $520, %rsp
    fxsave64 (%rsp)
    fxrstor64 (%rdi)
    movdqu %xmm0, 0(%rsi)
    movdqu %xmm1, 16(%rsi)
    movdqu %xmm2, 32(%rsi)
    movdqu %xmm3, 48(%rsi)
    movdqu %xmm4, 64(%rsi)
    movdqu %xmm5, 80(%rsi)
    movdqu %xmm6, 96(%rsi)
    movdqu %xmm7, 112(%rsi)
    movdqu %xmm8, 128(%rsi)
    movdqu %xmm9, 144(%rsi)
    movdqu %xmm10, 160(%rsi)
    movdqu %xmm11, 176(%rsi)
    movdqu %xmm12, 192(%rsi)
    movdqu %xmm13, 208(%rsi)
    movdqu %xmm14, 224(%rsi)
    movdqu %xmm15, 240(%rsi)
    fxrstor64 (%rsp)
    addq $520, %rsp
    ret
    .size b4_load_fxsave_and_read_xmm, .-b4_load_fxsave_and_read_xmm

    .section .note.GNU-stack, "", @progbits
