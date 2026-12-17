# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework Phase 1B end-to-end guest fixture (x86_64 Darwin syscalls).
#
# In one run this guest:
#   1. reads the 15-byte Commpage signature from 0x7FFFFFE00000 ("commpage 64-bit");
#   2. calls BSD sysctl({CTL_HW=6, HW_MACHINE=1}) and verifies "x86_64\0";
#   3. calls machdep thread_fast_set_cthread_self (0x3000003) with the address of
#      .Ltsd_marker, then reads back %gs:0 and verifies the marker qword;
#   4. open/read/fstat64/close("/payload.txt") inside the --root virtual rootfs
#      and verifies st_size == bytes read;
#   5. writes the assembled result to stdout with BSD write(1, ...) and exit(0).
#
# The guest is assembled with host GNU as (--64) and wrapped by make_guest.py
# into a dynamic Mach-O (LC_SEGMENT_64 __PAGEZERO/__TEXT/__DATA, LC_MAIN,
# LC_LOAD_DYLINKER, LC_LOAD_DYLIB), optionally inside a FAT universal container.
#
# __DATA is mapped at 0x100001000 (RW, zero filled):
#   0x000..0x1ff  output buffer
#   0x200..0x27f  sysctl result buffer
#   0x280         sysctl oldlenp (uint64)
#   0x300..0x3ff  read() buffer
#   0x500..0x58f  DarwinStat64 (size at offset 96)

    .text
    .globl _start
    .type _start, @function
_start:
    # r12 = output cursor in __DATA.
    movabsq $0x100001000, %r12

    # ---------------------------------------------------------------- 1) cp
    leaq    .Lcp_prefix(%rip), %rsi
    movq    %r12, %rdi
    movq    $3, %rcx
    rep movsb
    addq    $3, %r12

    movabsq $0x7fffffe00000, %rsi
    movq    %r12, %rdi
    movq    $15, %rcx
    rep movsb
    addq    $15, %r12
    movb    $10, (%r12)
    incq    %r12

    # ------------------------------------------------------------ 2) sysctl
    leaq    .Lsysctl_prefix(%rip), %rsi
    movq    %r12, %rdi
    movq    $7, %rcx
    rep movsb
    addq    $7, %r12

    movabsq $0x100001280, %rax
    movq    $64, (%rax)
    movq    $0x20000ca, %rax            # BSD sysctl (202)
    leaq    .Lmib_hw_machine(%rip), %rdi
    movq    $2, %rsi
    movabsq $0x100001200, %rdx          # oldp
    movabsq $0x100001280, %r10          # oldlenp
    syscall
    jc      .Lfail_sysctl

    movabsq $0x100001200, %rbx
    movq    (%rbx), %rax
    movabsq $0x000034365f363878, %rcx   # "x86_64\0\0" little-endian
    cmpq    %rcx, %rax
    jne     .Lfail_sysctl

    movq    %rbx, %rsi
    movq    %r12, %rdi
    movq    $6, %rcx
    rep movsb
    addq    $6, %r12
    movb    $10, (%r12)
    incq    %r12

    # --------------------------------------------------------------- 3) TSD
    leaq    .Ltsd_marker(%rip), %rdi
    movq    $0x3000003, %rax            # machdep thread_fast_set_cthread_self
    syscall
    testq   %rax, %rax
    jnz     .Lfail_tsd
    movq    %gs:0, %rax
    movabsq $0x1122334455667788, %rbx
    cmpq    %rbx, %rax
    jne     .Lfail_tsd
    leaq    .Ltsd_ok(%rip), %rsi
    movq    %r12, %rdi
    movq    $7, %rcx
    rep movsb
    addq    $7, %r12

    # -------------------------------------------------------------- 4) file
    leaq    .Lfile_prefix(%rip), %rsi
    movq    %r12, %rdi
    movq    $5, %rcx
    rep movsb
    addq    $5, %r12

    movq    $0x2000005, %rax            # BSD open (5)
    leaq    .Lrootfs_path(%rip), %rdi
    xorl    %esi, %esi                  # O_RDONLY
    xorl    %edx, %edx                  # mode
    syscall
    jc      .Lfail_open
    movq    %rax, %r13                  # fd

    movq    $0x2000003, %rax            # BSD read (3)
    movq    %r13, %rdi
    movabsq $0x100001300, %rsi
    movq    $256, %rdx
    syscall
    jc      .Lfail_read
    movq    %rax, %r14                  # bytes read

    movq    $0x2000153, %rax            # BSD fstat64 (339)
    movq    %r13, %rdi
    movabsq $0x100001500, %rsi
    syscall
    jc      .Lfail_fstat
    movabsq $0x100001500, %rax
    movq    96(%rax), %rbx              # DarwinStat64.st_size
    cmpq    %r14, %rbx
    jne     .Lfail_fstat

    movq    $0x2000006, %rax            # BSD close (6)
    movq    %r13, %rdi
    syscall
    jc      .Lfail_close

    movabsq $0x100001300, %rsi
    movq    %r12, %rdi
    movq    %r14, %rcx
    rep movsb
    addq    %r14, %r12
    movb    $10, (%r12)
    incq    %r12

    # ------------------------------------------------------- 5) write + exit
    movabsq $0x100001000, %rcx
    movq    %r12, %rdx
    subq    %rcx, %rdx
    movq    $0x2000004, %rax            # BSD write (4)
    movq    $1, %rdi
    movq    %rcx, %rsi
    syscall
    jc      .Lfail_write

    movq    $0x2000001, %rax            # BSD exit (1)
    xorl    %edi, %edi
    syscall
    jmp     .Lhang

.Lfail_sysctl:
    movq    $101, %rdi
    jmp     .Lfail_exit
.Lfail_tsd:
    movq    $102, %rdi
    jmp     .Lfail_exit
.Lfail_open:
    movq    $103, %rdi
    jmp     .Lfail_exit
.Lfail_read:
    movq    $104, %rdi
    jmp     .Lfail_exit
.Lfail_fstat:
    movq    $105, %rdi
    jmp     .Lfail_exit
.Lfail_close:
    movq    $106, %rdi
    jmp     .Lfail_exit
.Lfail_write:
    movq    $107, %rdi
.Lfail_exit:
    movq    $0x2000001, %rax
    syscall
.Lhang:
    jmp     .Lhang

# Read-only constants kept in .text (same section => self-contained, no relocs).
.Lcp_prefix:
    .ascii "cp:"
.Lsysctl_prefix:
    .ascii "sysctl:"
.Ltsd_ok:
    .ascii "tsd:OK\n"
.Lfile_prefix:
    .ascii "file:"
.Lrootfs_path:
    .asciz "/payload.txt"
    .balign 8
.Ltsd_marker:
    .quad 0x1122334455667788
    .balign 4
.Lmib_hw_machine:
    .long 6, 1
