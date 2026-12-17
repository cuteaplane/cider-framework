/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * B4 SUD lifecycle test helper: raw syscall stub in ordinary .text (outside
 * the SUD-allowed page), so executing `syscall` is intercepted when the
 * calling thread's selector is BLOCK.
 *
 * long b4_guest_syscall(unsigned long nr, unsigned long a1, unsigned long a2,
 *                       unsigned long a3, unsigned long a4,
 *                       unsigned long* out_flags)
 * SysV: rdi=nr, rsi=a1, rdx=a2, rcx=a3, r8=a4, r9=out_flags.
 * Linux syscall ABI: rax=nr, rdi=a1, rsi=a2, rdx=a3, r10=a4.
 */
    .text
    .globl b4_guest_syscall
    .type b4_guest_syscall, @function
b4_guest_syscall:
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
    .size b4_guest_syscall, .-b4_guest_syscall

    .section .note.GNU-stack, "", @progbits
