# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1A A7 fixture: Darwin process-start stack ABI.
# Entered with rsp == initial_rsp (16-byte aligned), [rsp] == argc,
# [rsp+8] == argv[0]. Outputs "argc=<digit>\nargv0=<argv0 string>\n" through
# BSD write(1, ...) and exits 0 through BSD exit(0).

    .text
    .globl _start
    .type _start, @function
_start:
    # Read argc from [rsp] and store its ASCII digit (0..9) at [rsp-8].
    movq    (%rsp), %rax
    addq    $0x30, %rax
    movb    %al, -8(%rsp)

    # write(1, "argc=", 5)
    movq    $0x2000004, %rax
    movq    $1, %rdi
    leaq    process_start_const+0(%rip), %rsi
    movq    $5, %rdx
    syscall

    # write(1, &argc_digit, 1)
    movq    $0x2000004, %rax
    movq    $1, %rdi
    leaq    -8(%rsp), %rsi
    movq    $1, %rdx
    syscall

    # write(1, "\nargv0=", 7)
    movq    $0x2000004, %rax
    movq    $1, %rdi
    leaq    process_start_const+5(%rip), %rsi
    movq    $7, %rdx
    syscall

    # strlen(argv[0]) by walking the pointer at [rsp+8].
    movq    8(%rsp), %r12
    xorl    %r13d, %r13d
.Lstrlen_loop:
    movzbl  (%r12), %eax
    testl   %eax, %eax
    je      .Lstrlen_done
    addq    $1, %r12
    addq    $1, %r13
    jmp     .Lstrlen_loop
.Lstrlen_done:
    # write(1, argv[0], len)
    movq    $0x2000004, %rax
    movq    $1, %rdi
    movq    8(%rsp), %rsi
    movq    %r13, %rdx
    syscall

    # write(1, "\n", 1)
    movq    $0x2000004, %rax
    movq    $1, %rdi
    leaq    process_start_const+12(%rip), %rsi
    movq    $1, %rdx
    syscall

    # exit(0)
    movq    $0x2000001, %rax
    xorl    %edi, %edi
    syscall
.size _start, .-_start

process_start_const:
    .ascii "argc=\nargv0=\n"
