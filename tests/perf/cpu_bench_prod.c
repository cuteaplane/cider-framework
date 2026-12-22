// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework x86_64 production-runner benchmark driver.
// Linked into a dynamic, ad-hoc-signed x86_64 Mach-O and loaded through dyld
// by the upstream production runner. Uses only raw Darwin BSD syscalls
// (getpid/write) and the asm core in cpu_bench_prod_core.S; output layout is
// the same fixed little-endian blob consumed by tests/perf/cpu_bench.py.

#include <stddef.h>
#include <stdint.h>

#ifndef BENCH_COMPUTE_ITERS
#define BENCH_COMPUTE_ITERS 2000000ULL
#endif
#ifndef BENCH_SYSCALL_ITERS
#define BENCH_SYSCALL_ITERS 5000ULL
#endif
#ifndef BENCH_SAMPLES
#define BENCH_SAMPLES 5
#endif
#ifndef BENCH_COMPUTE_WARMUP
#define BENCH_COMPUTE_WARMUP 200000ULL
#endif
#ifndef BENCH_SYSCALL_WARMUP
#define BENCH_SYSCALL_WARMUP 32ULL
#endif

extern uint64_t bench_compute(uint64_t iterations);
extern uint64_t bench_rdtsc(void);
extern uint64_t bench_syscall_loop(uint64_t iterations, uint64_t expected_pid);
extern uint64_t bench_first_pid(void);
extern long bench_write_stdout(const void *buf, unsigned long len);

struct __attribute__((packed)) Header {
    uint8_t magic[8];
    uint32_t version;
    uint32_t samples;
    uint64_t compute_iters;
    uint64_t syscall_iters;
    uint64_t first_pid;
    uint32_t status;
    uint32_t reserved;
    uint64_t reserved2;
    uint64_t reserved3;
};

struct __attribute__((packed)) Sample {
    uint64_t compute_tsc;
    uint64_t compute_result;
    uint64_t syscall_tsc;
};

struct __attribute__((packed)) Result {
    struct Header header;
    struct Sample samples[BENCH_SAMPLES];
};

_Static_assert(sizeof(struct Header) == 64, "header layout");
_Static_assert(sizeof(struct Sample) == 24, "sample layout");
_Static_assert(sizeof(struct Result) == 64 + BENCH_SAMPLES * 24, "result layout");

int main(void) {
    struct Result result = {{0}};
    static const char magic[8] = {'C', 'I', 'D', 'E', 'R', 'C', 'P', 'U'};
    for (int i = 0; i < 8; ++i) result.header.magic[i] = (uint8_t)magic[i];
    result.header.version = 1;
    result.header.samples = BENCH_SAMPLES;
    result.header.compute_iters = BENCH_COMPUTE_ITERS;
    result.header.syscall_iters = BENCH_SYSCALL_ITERS;

    uint64_t pid = bench_first_pid();
    if (pid == 0) return 70;
    result.header.first_pid = pid;

    (void)bench_compute(BENCH_COMPUTE_WARMUP);
    if (bench_syscall_loop(BENCH_SYSCALL_WARMUP, pid) != 0) return 71;

    for (int i = 0; i < BENCH_SAMPLES; ++i) {
        uint64_t start = bench_rdtsc();
        uint64_t computed = bench_compute(BENCH_COMPUTE_ITERS);
        uint64_t stop = bench_rdtsc();
        result.samples[i].compute_tsc = stop - start;
        result.samples[i].compute_result = computed;

        start = bench_rdtsc();
        uint64_t status = bench_syscall_loop(BENCH_SYSCALL_ITERS, pid);
        stop = bench_rdtsc();
        if (status != 0) return 71;
        result.samples[i].syscall_tsc = stop - start;
    }

    if (bench_write_stdout(&result, sizeof(result)) != (long)sizeof(result)) return 72;
    return 0;
}
