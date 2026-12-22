# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework x86_64 production-runner benchmark core (dyld Mach-O object).
# Assembled by host clang targeting x86_64-apple-macos and linked into a
# dynamic, ad-hoc-signed executable that the upstream production runner loads
# through /usr/lib/dyld. The bench_compute/bench_rdtsc instruction sequences are
# kept byte-identical to tests/perf/cpu_bench.S so both runners and the
# host-native baseline execute the same machine code.

    .text

# uint64_t bench_compute(uint64_t iterations)
.p2align 4
.globl _bench_compute
_bench_compute:
    endbr64
    movabsq $0x0123456789abcdef, %r8
    movabsq $0xfedcba9876543210, %r9
    movabsq $0x1111222233334444, %r10
    movabsq $0x5555666677778888, %r11
    testq   %rdi, %rdi
    # clang's Mach-O assembler uses rel32 for forward branches; emit the
    # legacy fixture's 2-byte jz encoding explicitly so the two fixtures and
    # the host baseline execute byte-identical compute code.
    .byte   0x74, 0x35
    movabsq $0x5851f42d4c957f2d, %rsi
    movabsq $0x14057b7ef767814f, %rdx
.Lcompute_loop:
    imulq   %rsi, %r8
    addq    %rdx, %r8
    imulq   %rsi, %r9
    addq    %rdx, %r9
    imulq   %rsi, %r10
    addq    %rdx, %r10
    imulq   %rsi, %r11
    addq    %rdx, %r11
    decq    %rdi
    jnz     .Lcompute_loop
.Lcompute_combine:
    movq    %r8, %rax
    xorq    %r9, %rax
    addq    %r10, %rax
    xorq    %r11, %rax
    ret
.globl _bench_compute_end
_bench_compute_end:

# uint64_t bench_rdtsc(void)
.p2align 4
.globl _bench_rdtsc
_bench_rdtsc:
    endbr64
    lfence
    rdtsc
    shlq    $32, %rdx
    orq     %rdx, %rax
    ret

# uint64_t bench_syscall_loop(uint64_t iterations, uint64_t expected_pid)
# Returns 0 on success, 1 on CF=1, 2 on PID mismatch.
.p2align 4
.globl _bench_syscall_loop
_bench_syscall_loop:
    endbr64
    testq   %rdi, %rdi
    jz      .Lsys_ok
    movq    %rdi, %r10
    movl    $0x2000014, %r9d
.Lsys_loop:
    movq    %r9, %rax
    syscall
    jc      .Lsys_cf_error
    cmpq    %rsi, %rax
    jne     .Lsys_mismatch
    decq    %r10
    jnz     .Lsys_loop
.Lsys_ok:
    xorl    %eax, %eax
    ret
.Lsys_cf_error:
    movl    $1, %eax
    ret
.Lsys_mismatch:
    movl    $2, %eax
    ret

# uint64_t bench_first_pid(void)
# Calls Darwin BSD getpid(20) once; returns the positive PID, or 0 on CF/<=0.
.p2align 4
.globl _bench_first_pid
_bench_first_pid:
    endbr64
    movl    $0x2000014, %eax
    syscall
    jc      .Lfirst_pid_bad
    testq   %rax, %rax
    jle     .Lfirst_pid_bad
    ret
.Lfirst_pid_bad:
    xorl    %eax, %eax
    ret

# long bench_write_stdout(const void *buf, unsigned long len)
# Raw Darwin write(1, buf, len); returns bytes written or -1 on CF.
.p2align 4
.globl _bench_write_stdout
_bench_write_stdout:
    endbr64
    movq    %rsi, %rdx
    movq    %rdi, %rsi
    movl    $1, %edi
    movl    $0x2000004, %eax
    syscall
    jc      .Lwrite_bad
    ret
.Lwrite_bad:
    movq    $-1, %rax
    ret
