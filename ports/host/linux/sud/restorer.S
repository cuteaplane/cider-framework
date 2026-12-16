/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Cider Framework Phase 1A: SUD-allowed page (.cider_sud_allowed).
 *
 * The entire page is passed to PR_SET_SYSCALL_USER_DISPATCH as the exempted
 * address range. It must stay exactly one page, page-aligned, and contain:
 *   - cider_sud_sigreturn_restorer: the kernel-ABI rt_sigreturn trampoline
 *     used as sa_restorer for SIGSYS. It runs while selector == BLOCK and
 *     must execute from this page to avoid a recursive SIGSYS on return.
 *   - cider_sud_allowed_getpid / cider_sud_allowed_syscall: explicit host
 *     syscall bridges that remain usable while selector == BLOCK.
 */

    .section .cider_sud_allowed, "ax", @progbits
    .balign 4096

    .globl cider_sud_allowed_start
    .type cider_sud_allowed_start, @object
cider_sud_allowed_start:

    .globl cider_sud_allowed_getpid
    .type cider_sud_allowed_getpid, @function
cider_sud_allowed_getpid:
    mov $39, %eax               /* __NR_getpid on x86_64 Linux */
    syscall
    ret
    .size cider_sud_allowed_getpid, .-cider_sud_allowed_getpid

/*
 * long cider_sud_allowed_syscall(long nr, long a1, long a2, long a3,
 *                                long a4, long a5, long a6)
 * SysV: rdi=nr, rsi=a1, rdx=a2, rcx=a3, r8=a4, r9=a5, 8(%rsp)=a6.
 * Linux x86_64 syscall ABI: rax=nr, rdi, rsi, rdx, r10, r8, r9, syscall.
 */
    .globl cider_sud_allowed_syscall
    .type cider_sud_allowed_syscall, @function
cider_sud_allowed_syscall:
    mov %rdi, %rax
    mov %rsi, %rdi
    mov %rdx, %rsi
    mov %rcx, %rdx
    mov %r8, %r10
    mov %r9, %r8
    mov 8(%rsp), %r9
    syscall
    ret
    .size cider_sud_allowed_syscall, .-cider_sud_allowed_syscall

/*
 * void cider_sud_sigreturn_restorer(void)
 * Custom sa_restorer for SIGSYS; never use glibc's __restore_rt, which lives
 * outside the allowed page and would re-enter SUD on rt_sigreturn.
 */
    .globl cider_sud_sigreturn_restorer
    .type cider_sud_sigreturn_restorer, @function
cider_sud_sigreturn_restorer:
    mov $15, %eax               /* __NR_rt_sigreturn on x86_64 Linux */
    syscall
    ud2                         /* unreachable: rt_sigreturn never returns here */
    .size cider_sud_sigreturn_restorer, .-cider_sud_sigreturn_restorer

    /* Pad the allowed section to exactly one 4096-byte page. */
    .skip 4096 - (. - cider_sud_allowed_start), 0xcc
    .size cider_sud_allowed_start, . - cider_sud_allowed_start

    .globl cider_sud_allowed_end
    .type cider_sud_allowed_end, @object
cider_sud_allowed_end:
    .balign 4096

    .section .note.GNU-stack, "", @progbits
