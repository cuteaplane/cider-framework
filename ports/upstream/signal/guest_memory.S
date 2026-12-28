/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Cider Framework upstream-kernel x86_64 signal/fault-contained access helpers.
 *
 * Fault-contained acquire loads, 32-bit guest word store and atomic compare-exchange.
 * Any faulting instruction lives in [idroid_guest_word_fault_lo,
 * idroid_guest_word_fault_hi); the SIGSEGV/SIGBUS handler installed by
 * ports/upstream/signal/signal.cpp redirects RIP to
 * idroid_guest_word_recover, which returns -1. Faults outside that range are
 * never consumed.
 *
 *   int idroid_guest_store32(void* addr, uint32_t value)
 *     -> 0 on success, -1 on SIGSEGV/SIGBUS
 *
 *   int idroid_guest_cas32(uint32_t* addr, uint32_t* expected, uint32_t desired)
 *     -> 1 on swap, 0 on mismatch (*expected updated), -1 on SIGSEGV/SIGBUS
 */

    .text
    .p2align 4

    .globl idroid_guest_word_fault_lo
    .globl idroid_guest_load_acq
    .type idroid_guest_load_acq, @function
idroid_guest_word_fault_lo:
idroid_guest_load_acq:
    /* x86 TSO gives ordinary loads acquire ordering. Only publish to *out
     * after the entire guest word has been read, even across a page edge. */
    cmpl $4, %edx
    jne .Lload_other
    movl (%rdi), %eax
.Lload_done:
    movq %rax, (%rsi)
    xorl %eax, %eax
    ret
.Lload_other:
    cmpl $8, %edx
    jne .Lload_short
    movq (%rdi), %rax
    jmp .Lload_done
.Lload_short:
    cmpl $2, %edx
    jne .Lload_byte
    movzwl (%rdi), %eax
    jmp .Lload_done
.Lload_byte:
    cmpl $1, %edx
    jne idroid_guest_word_recover
    movzbl (%rdi), %eax
    jmp .Lload_done
    .size idroid_guest_load_acq, .-idroid_guest_load_acq

    .p2align 4
    .globl idroid_guest_store32
    .type idroid_guest_store32, @function
idroid_guest_store32:
    movl %esi, (%rdi)
    xorl %eax, %eax
    ret
    .size idroid_guest_store32, .-idroid_guest_store32

    .p2align 4
    .globl idroid_guest_cas32
    .type idroid_guest_cas32, @function
idroid_guest_cas32:
    movl (%rsi), %eax
    lock cmpxchgl %edx, (%rdi)
    jne .Lcas32_mismatch
    movl $1, %eax
    ret
.Lcas32_mismatch:
    movl %eax, (%rsi)
    .globl idroid_guest_word_fault_hi
idroid_guest_word_fault_hi:
    xorl %eax, %eax
    ret
    .globl idroid_guest_word_recover
idroid_guest_word_recover:
    movl $-1, %eax
    ret
    .size idroid_guest_cas32, .-idroid_guest_cas32

/* SysV (flags, nr, a0..a5) -> Linux syscall ABI. A cancellation arriving
 * after the flag load but before syscall redirects the saved RIP to -EINTR.
 * The post-syscall RIP is outside the interval: never discard a real result. */
    .p2align 4
    .globl idroid_cancel_syscall
    .type idroid_cancel_syscall, @function
idroid_cancel_syscall:
    movq %rdi, %r11
    movq %rsi, %rax
    movq %rdx, %rdi
    movq %rcx, %rsi
    movq %r8, %rdx
    movq %r9, %r10
    movq 8(%rsp), %r8
    movq 16(%rsp), %r9
    .globl idroid_cancel_syscall_lo
idroid_cancel_syscall_lo:
    movl (%r11), %r11d
    andl $0x3c, %r11d
    cmpl $0x08, %r11d
    je idroid_cancel_syscall_eintr
    syscall
    .globl idroid_cancel_syscall_hi
idroid_cancel_syscall_hi:
    ret
    .globl idroid_cancel_syscall_eintr
idroid_cancel_syscall_eintr:
    movq $-4, %rax
    ret
    .size idroid_cancel_syscall, .-idroid_cancel_syscall

/* ARM-only fast-svc trampoline: not used on x86_64, present only so the
 * shared declaration resolves if referenced. */
    .p2align 4
    .globl idroid_fast_svc_entry
    .type idroid_fast_svc_entry, @function
idroid_fast_svc_entry:
    ud2
    .size idroid_fast_svc_entry, .-idroid_fast_svc_entry

    .section .note.GNU-stack,"",@progbits
