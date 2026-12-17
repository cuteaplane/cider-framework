# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework D1 negative main fixture: if the runner wrongly entered the
# main image's LC_MAIN instead of the disk MH_DYLINKER entry, this prints a
# distinctive marker and exits 77.

    .text
    .globl _start
    .type _start, @function
_start:
    movq    $0x2000004, %rax
    movq    $1, %rdi
    leaq    .Ls_main_bad(%rip), %rsi
    movq    $.Ls_main_bad_len, %rdx
    syscall
    movq    $0x2000001, %rax
    movq    $77, %rdi
    syscall
    jmp     .Lhang
.Lhang:
    jmp     .Lhang

.Ls_main_bad:
    .ascii "D1-MAIN-ENTRY-SHOULD-NOT-RUN\n"
.Ls_main_bad_end:
    .set .Ls_main_bad_len, .Ls_main_bad_end - .Ls_main_bad
