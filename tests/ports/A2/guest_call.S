/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * A2 SUD test helper: raw guest syscall stub living in ordinary .text, outside
 * the SUD-allowed page. Emulates a guest Darwin x86_64 raw syscall.
 *
 * long a2_guest_syscall(unsigned long nr, unsigned long a1, unsigned long a2,
 *                       unsigned long a3, unsigned long a4,
 *                       unsigned long *out_flags)
 * SysV: rdi=nr, rsi=a1, rdx=a2, rcx=a3, r8=a4, r9=out_flags
 * Linux syscall ABI: rax=nr, rdi=a1, rsi=a2, rdx=a3, r10=a4.
 * Returns syscall RAX in RAX and stores post-return RFLAGS at *out_flags.
 */
    .text
    .globl a2_guest_syscall
    .type a2_guest_syscall, @function
a2_guest_syscall:
    push %rbx
    mov %r9, %rbx          /* save out_flags pointer */
    mov %rdi, %rax         /* rax = syscall number */
    mov %rsi, %rdi         /* rdi = a1 */
    mov %rdx, %rsi         /* rsi = a2 */
    mov %rcx, %rdx         /* rdx = a3 */
    mov %r8, %r10          /* r10 = a4 */
    syscall
    pushfq
    pop %r11
    mov %r11, (%rbx)
    pop %rbx
    ret
    .size a2_guest_syscall, .-a2_guest_syscall

    .section .note.GNU-stack, "", @progbits
