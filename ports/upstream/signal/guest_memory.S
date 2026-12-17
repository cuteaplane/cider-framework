/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Cider Framework upstream-kernel x86_64 signal/fault-contained access helpers.
 *
 * Fault-contained 32-bit guest word store and atomic compare-exchange.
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
    .globl idroid_guest_store32
    .type idroid_guest_store32, @function
idroid_guest_word_fault_lo:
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

/* ARM-only fast-svc trampoline: not used on x86_64, present only so the
 * shared declaration resolves if referenced. */
    .p2align 4
    .globl idroid_fast_svc_entry
    .type idroid_fast_svc_entry, @function
idroid_fast_svc_entry:
    ud2
    .size idroid_fast_svc_entry, .-idroid_fast_svc_entry

    .section .note.GNU-stack,"",@progbits
