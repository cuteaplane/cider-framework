# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework D1 synthetic MH_DYLINKER guest.
#
# Entered by the runner with rsp == KernelArgs table:
#   rsp+0x00 main_mh
#   rsp+0x08 argc
#   rsp+0x10 argv[0..argc-1], NULL
#   ...      envp[0..], NULL
#   ...      apple[0..], NULL
#
# Verifies main_mh == 0x100000000, argc == 3, argv = {"/usr/bin/d1-main",
# "alpha", "-m"}, empty envp, and the ten apple[] entries (executable_path,
# ptr_munge, main_stack, executable_file, dyld_file, executable_cdhash,
# executable_boothash, th_port, stack_guard, malloc_entropy) followed by NULL.
# Prints "D1-DYLINKER-MARKER main_mh=0x100000000 argc=3\n" and exits 42.
# Any failed check prints "D1-CHECK-FAIL\n" and exits 43.

    .text
    .globl _start
    .type _start, @function
_start:
    testq   $15, %rsp
    jnz     .Lfail

    # [rsp] == main_mh
    movq    (%rsp), %rax
    movabsq $0x100000000, %rbx
    cmpq    %rbx, %rax
    jne     .Lfail

    # [rsp+8] == argc == 3
    movq    8(%rsp), %rax
    cmpq    $3, %rax
    jne     .Lfail

    # argv[0..2]
    movq    16(%rsp), %rdi
    leaq    .Ls_argv0(%rip), %rsi
    call    .Lstr_eq
    testl   %eax, %eax
    je      .Lfail

    movq    24(%rsp), %rdi
    leaq    .Ls_arg1(%rip), %rsi
    call    .Lstr_eq
    testl   %eax, %eax
    je      .Lfail

    movq    32(%rsp), %rdi
    leaq    .Ls_arg2(%rip), %rsi
    call    .Lstr_eq
    testl   %eax, %eax
    je      .Lfail

    # argv NULL terminator
    movq    40(%rsp), %rax
    testq   %rax, %rax
    jnz     .Lfail

    # envp[0] NULL (host environment not inherited)
    movq    48(%rsp), %rax
    testq   %rax, %rax
    jnz     .Lfail

    # apple[0] executable_path=
    movq    56(%rsp), %rdi
    leaq    .Ls_apple_exec(%rip), %rsi
    call    .Lstr_eq
    testl   %eax, %eax
    je      .Lfail

    # apple[1] ptr_munge=
    movq    64(%rsp), %rdi
    leaq    .Ls_ptr_munge(%rip), %rsi
    call    .Lstr_starts
    testl   %eax, %eax
    je      .Lfail

    # apple[2] main_stack=
    movq    72(%rsp), %rdi
    leaq    .Ls_main_stack(%rip), %rsi
    call    .Lstr_starts
    testl   %eax, %eax
    je      .Lfail

    # apple[3] executable_file=
    movq    80(%rsp), %rdi
    leaq    .Ls_exec_file(%rip), %rsi
    call    .Lstr_starts
    testl   %eax, %eax
    je      .Lfail

    # apple[4] dyld_file=
    movq    88(%rsp), %rdi
    leaq    .Ls_dyld_file(%rip), %rsi
    call    .Lstr_starts
    testl   %eax, %eax
    je      .Lfail

    # apple[5] executable_cdhash=
    movq    96(%rsp), %rdi
    leaq    .Ls_cdhash(%rip), %rsi
    call    .Lstr_starts
    testl   %eax, %eax
    je      .Lfail

    # apple[6] executable_boothash=
    movq    104(%rsp), %rdi
    leaq    .Ls_boothash(%rip), %rsi
    call    .Lstr_starts
    testl   %eax, %eax
    je      .Lfail

    # apple[7] th_port=0x100
    movq    112(%rsp), %rdi
    leaq    .Ls_th_port(%rip), %rsi
    call    .Lstr_eq
    testl   %eax, %eax
    je      .Lfail

    # apple[8] stack_guard=
    movq    120(%rsp), %rdi
    leaq    .Ls_stack_guard(%rip), %rsi
    call    .Lstr_starts
    testl   %eax, %eax
    je      .Lfail

    # apple[9] malloc_entropy=
    movq    128(%rsp), %rdi
    leaq    .Ls_malloc_entropy(%rip), %rsi
    call    .Lstr_starts
    testl   %eax, %eax
    je      .Lfail

    # apple[10] NULL terminator
    movq    136(%rsp), %rax
    testq   %rax, %rax
    jnz     .Lfail

    # Success: write marker and exit 42.
    movq    $0x2000004, %rax
    movq    $1, %rdi
    leaq    .Ls_success(%rip), %rsi
    movq    $.Ls_success_len, %rdx
    syscall
    jc      .Lfail
    movq    $0x2000001, %rax
    movq    $42, %rdi
    syscall
    jmp     .Lhang

.Lfail:
    movq    $0x2000004, %rax
    movq    $1, %rdi
    leaq    .Ls_fail(%rip), %rsi
    movq    $.Ls_fail_len, %rdx
    syscall
    movq    $0x2000001, %rax
    movq    $43, %rdi
    syscall
.Lhang:
    jmp     .Lhang

# str_eq(rdi=guest string, rsi=expected): eax=1 if equal including NUL.
.Lstr_eq:
    xorl    %eax, %eax
.Lcmp_loop:
    movzbl  (%rdi), %ecx
    movzbl  (%rsi), %r8d
    cmpl    %r8d, %ecx
    jne     .Lcmp_done
    testl   %ecx, %ecx
    je      .Lcmp_equal
    incq    %rdi
    incq    %rsi
    jmp     .Lcmp_loop
.Lcmp_equal:
    movl    $1, %eax
.Lcmp_done:
    ret

# str_starts(rdi=guest string, rsi=prefix): eax=1 if prefix matches.
.Lstr_starts:
    xorl    %eax, %eax
.Lps_loop:
    movzbl  (%rsi), %ecx
    testl   %ecx, %ecx
    je      .Lps_match
    movzbl  (%rdi), %r8d
    cmpl    %ecx, %r8d
    jne     .Lps_done
    incq    %rdi
    incq    %rsi
    jmp     .Lps_loop
.Lps_match:
    movl    $1, %eax
.Lps_done:
    ret

.Ls_argv0:
    .asciz "/usr/bin/d1-main"
.Ls_arg1:
    .asciz "alpha"
.Ls_arg2:
    .asciz "-m"
.Ls_apple_exec:
    .asciz "executable_path=/usr/bin/d1-main"
.Ls_ptr_munge:
    .asciz "ptr_munge=0x"
.Ls_main_stack:
    .asciz "main_stack=0x"
.Ls_exec_file:
    .asciz "executable_file=0x"
.Ls_dyld_file:
    .asciz "dyld_file=0x"
.Ls_cdhash:
    .asciz "executable_cdhash="
.Ls_boothash:
    .asciz "executable_boothash="
.Ls_th_port:
    .asciz "th_port=0x100"
.Ls_stack_guard:
    .asciz "stack_guard=0x"
.Ls_malloc_entropy:
    .asciz "malloc_entropy=0x"
.Ls_success:
    .ascii "D1-DYLINKER-MARKER main_mh=0x100000000 argc=3\n"
.Ls_success_end:
    .set .Ls_success_len, .Ls_success_end - .Ls_success
.Ls_fail:
    .ascii "D1-CHECK-FAIL\n"
.Ls_fail_end:
    .set .Ls_fail_len, .Ls_fail_end - .Ls_fail
