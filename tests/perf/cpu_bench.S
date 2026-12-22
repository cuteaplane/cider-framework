# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cider Framework x86_64 CPU microbenchmark guest.
#
# The fixture is a static, dependency-free x86_64 Mach-O (wrapped by
# tests/ports/A7/make_macho.py) using only Darwin BSD write/getpid/exit.
# It times, inside the guest with RDTSC, two loops that never include runner
# startup/teardown or the final output write:
#
#   * bench_compute(): four independent 64-bit LCG chains (pure CPU work,
#     position-independent, no memory references). The exact same code bytes
#     are executed natively on the host by the Python harness as a same-machine
#     baseline.
#   * getpid (BSD syscall 20, raw 0x2000014) loop: each result is checked for
#     CF=0 and equality with the first PID, so an unsupported or broken syscall
#     path fails instead of being timed as "overhead".
#
# Results are written to stdout as one fixed little-endian binary blob:
#   64-byte header + samples * 24 bytes:
#     header: magic[8]="CIDERCPU", version u32, samples u32,
#             compute_iters u64, syscall_iters u64, first_pid u64,
#             status u32, reserved u32, reserved[2] u64
#     sample: compute_tsc u64, compute_result u64, syscall_tsc u64
#
# Optional assembler defines (via as --defsym):
#   BENCH_COMPUTE_ITERS, BENCH_SYSCALL_ITERS, BENCH_SAMPLES,
#   BENCH_COMPUTE_WARMUP, BENCH_SYSCALL_WARMUP

.ifndef BENCH_COMPUTE_ITERS
.set BENCH_COMPUTE_ITERS, 2000000
.endif
.ifndef BENCH_SYSCALL_ITERS
.set BENCH_SYSCALL_ITERS, 5000
.endif
.ifndef BENCH_SAMPLES
.set BENCH_SAMPLES, 5
.endif
.ifndef BENCH_COMPUTE_WARMUP
.set BENCH_COMPUTE_WARMUP, 200000
.endif
.ifndef BENCH_SYSCALL_WARMUP
.set BENCH_SYSCALL_WARMUP, 32
.endif

.set BENCH_VERSION, 1
.set BENCH_MAGIC_LO, 0x45444943          # "CIDE"
.set BENCH_MAGIC_HI, 0x55504352          # "RCPU" -> little-endian "CIDERCPU"
.set BENCH_RESULT_BYTES, 64 + BENCH_SAMPLES * 24
.set BENCH_STACK_BYTES, ((BENCH_RESULT_BYTES + 15) / 16) * 16

# x86_64 Darwin syscall numbers (class in bits 24..31).
.set DARWIN_BSD_EXIT, 0x2000001
.set DARWIN_BSD_WRITE, 0x2000004
.set DARWIN_BSD_GETPID, 0x2000014

.macro BENCH_RDTSC out
    lfence
    rdtsc
    shlq    $32, %rdx
    orq     %rdx, %rax
    movq    %rax, \out
.endm

    .text

# Entry must be the first bytes of __TEXT,__text because the A7 Mach-O wrapper
# points LC_UNIXTHREAD rip at the section start.
.p2align 4
.globl _start
.type _start, @function
_start:
    endbr64
    subq    $BENCH_STACK_BYTES, %rsp

    # Header (zero status/reserved fields, fill identifiers/iteration counts).
    movl    $BENCH_MAGIC_LO, %eax
    movl    %eax, 0(%rsp)
    movl    $BENCH_MAGIC_HI, %eax
    movl    %eax, 4(%rsp)
    movl    $BENCH_VERSION, 8(%rsp)
    movl    $BENCH_SAMPLES, 12(%rsp)
    movabsq $BENCH_COMPUTE_ITERS, %rax
    movq    %rax, 16(%rsp)
    movabsq $BENCH_SYSCALL_ITERS, %rax
    movq    %rax, 24(%rsp)
    movq    $0, 32(%rsp)
    movq    $0, 40(%rsp)
    movq    $0, 48(%rsp)
    movq    $0, 56(%rsp)

    # First getpid: establish the expected PID and force one cold trap before
    # warmup/timing. Require CF=0 and a positive PID.
    movl    $DARWIN_BSD_GETPID, %eax
    syscall
    jc      .Lfirst_pid_fail
    testq   %rax, %rax
    jle     .Lfirst_pid_fail
    movq    %rax, 32(%rsp)

    # Warmup both paths before any timed sample; results are discarded.
    movabsq $BENCH_COMPUTE_WARMUP, %rdi
    call    bench_compute
    movabsq $BENCH_SYSCALL_WARMUP, %rdi
    movq    32(%rsp), %rsi
    call    bench_syscall_loop
    testq   %rax, %rax
    jnz     .Lsys_fail

    # Timed samples: only inner loops plus call/validation overhead are inside
    # the RDTSC brackets; output write below is not timed.
    leaq    64(%rsp), %r14
    movl    $BENCH_SAMPLES, %r12d
.Lsample_loop:
    BENCH_RDTSC %r15
    movabsq $BENCH_COMPUTE_ITERS, %rdi
    call    bench_compute
    movq    %rax, %rbx
    BENCH_RDTSC %rax
    subq    %r15, %rax
    movq    %rax, 0(%r14)
    movq    %rbx, 8(%r14)

    BENCH_RDTSC %r15
    movabsq $BENCH_SYSCALL_ITERS, %rdi
    movq    32(%rsp), %rsi
    call    bench_syscall_loop
    testq   %rax, %rax
    jnz     .Lsys_fail
    BENCH_RDTSC %rax
    subq    %r15, %rax
    movq    %rax, 16(%r14)

    addq    $24, %r14
    decq    %r12
    jnz     .Lsample_loop

    # One write(1, buf, bytes) after all timing is complete.
    movl    $DARWIN_BSD_WRITE, %eax
    movl    $1, %edi
    movq    %rsp, %rsi
    movl    $BENCH_RESULT_BYTES, %edx
    syscall
    jc      .Lwrite_fail
    cmpq    $BENCH_RESULT_BYTES, %rax
    jne     .Lwrite_fail

    movl    $DARWIN_BSD_EXIT, %eax
    xorl    %edi, %edi
    syscall
    ud2

.Lfirst_pid_fail:
    movl    $70, %edi
    jmp     .Lexit_fail
.Lsys_fail:
    movl    $71, %edi
    jmp     .Lexit_fail
.Lwrite_fail:
    movl    $72, %edi
.Lexit_fail:
    movl    $DARWIN_BSD_EXIT, %eax
    syscall
    ud2
.size _start, .-_start

# uint64_t bench_compute(uint64_t iterations)
# Four independent LCG chains:
#   x = (x * 0x5851f42d4c957f2d + 0x14057b7ef767814f) mod 2^64
# Returns ((x0 ^ x1) + x2) ^ x3. Leaf, position-independent, no memory operands,
# System V AMD64 ABI (uses only caller-saved registers).
.p2align 4
.type bench_compute, @function
bench_compute:
    endbr64
    movabsq $0x0123456789abcdef, %r8
    movabsq $0xfedcba9876543210, %r9
    movabsq $0x1111222233334444, %r10
    movabsq $0x5555666677778888, %r11
    testq   %rdi, %rdi
    jz      .Lcompute_combine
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
.size bench_compute, .-bench_compute

# uint64_t bench_rdtsc(void)
# Host baseline/calibration helper; not called by the guest. Leaf, no memory.
.p2align 4
.type bench_rdtsc, @function
bench_rdtsc:
    endbr64
    lfence
    rdtsc
    shlq    $32, %rdx
    orq     %rdx, %rax
    ret
.size bench_rdtsc, .-bench_rdtsc

# uint64_t bench_syscall_loop(uint64_t iterations, uint64_t expected_pid)
# Calls Darwin BSD getpid(20) repeatedly. Returns 0 on success, 1 if CF is set,
# 2 if the returned PID differs from expected_pid. Uses only caller-saved
# registers that the syscall path preserves (syscall itself clobbers RCX/R11;
# Cider also returns RDX as a result slot).
.p2align 4
.type bench_syscall_loop, @function
bench_syscall_loop:
    endbr64
    testq   %rdi, %rdi
    jz      .Lsys_ok
    movq    %rdi, %r10
    movl    $DARWIN_BSD_GETPID, %r9d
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
.size bench_syscall_loop, .-bench_syscall_loop

# End-of-code symbol used by the A7 ELF extractor (expected const is empty).
bench_code_end:
