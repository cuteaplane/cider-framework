# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A A7 fixture: minimal static Darwin x86_64 Mach-O guest.
#
# Uses only Darwin x86_64 BSD syscalls:
#   write(1, "Hello, Cider\n", 13)  -> rax = 0x2000004 (BSD class 0x02, call 4)
#   exit(0)                         -> rax = 0x2000001 (BSD class 0x02, call 1)
#
# Assembled by host GNU as (`as --64`) into an ELF64 relocatable object;
# make_macho.py extracts the raw machine code and wraps it into a static,
# dependency-free Mach-O 64 executable. GNU as resolves the local RIP-relative
# reference to `msg` at assembly time, so no relocation is emitted.

    .text
    .globl _start
    .type _start, @function
_start:
    # write(1, msg, 13)
    movq    $0x2000004, %rax
    movq    $1, %rdi
    leaq    msg(%rip), %rsi
    movq    $13, %rdx
    syscall

    # exit(0)
    movq    $0x2000001, %rax
    xorl    %edi, %edi
    syscall

msg:
    .ascii "Hello, Cider\n"
