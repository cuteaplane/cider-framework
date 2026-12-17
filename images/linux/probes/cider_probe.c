// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task G: lightweight in-guest Linux runtime probes.
//
// One small static binary with four independent probes, each invoked by the
// guest test driver in its own unprivileged child process:
//   cider_probe sud         PR_SET_SYSCALL_USER_DISPATCH + SIGSYS handler on
//                           an alternate stack, allowed-page restorer, RAX
//                           rewrite through ucontext, disable round-trip.
//   cider_probe pagesize    4 KiB page size (sysconf + auxv) and a real
//                           guard-page SIGSEGV at exactly 4096 bytes.
//   cider_probe sigaltstack sigaltstack() delivery with SA_ONSTACK,
//                           SS_ONSTACK flag and nested signal on the altstack.
//   cider_probe fork        fork() + pipe + waitpid() exit-status collection.
//
// Output is a single machine-friendly line:
//   PROBE:<name>:OK:<k=v;k=v...>
//   PROBE:<name>:FAIL:<stage=...;errno=...;...>
// Exit status is 0 on success, 1 on failure. No spaces appear in the line so
// the driver can embed it verbatim in its structured serial result lines.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#endif
#ifndef PR_SYS_DISPATCH_OFF
#define PR_SYS_DISPATCH_OFF 0
#endif
#ifndef PR_SYS_DISPATCH_ON
#define PR_SYS_DISPATCH_ON 1
#endif
#ifndef SYSCALL_DISPATCH_FILTER_ALLOW
#define SYSCALL_DISPATCH_FILTER_ALLOW 0
#endif
#ifndef SYSCALL_DISPATCH_FILTER_BLOCK
#define SYSCALL_DISPATCH_FILTER_BLOCK 1
#endif
#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif
#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000
#endif

/* ------------------------------------------------------------------------- */
/* SUD probe: allowed page containing a raw getpid trampoline and a
 * rt_sigreturn restorer, mirroring ports/host/linux/sud/restorer.S. */
/* ------------------------------------------------------------------------- */
__asm__(
    ".section .probe_allowed,\"ax\",@progbits\n"
    ".balign 4096\n"
    ".globl probe_allowed_start\n"
    "probe_allowed_start:\n"
    ".globl probe_allowed_getpid\n"
    "probe_allowed_getpid:\n"
    "  mov $39, %eax\n"
    "  syscall\n"
    "  ret\n"
    ".globl probe_allowed_restorer\n"
    "probe_allowed_restorer:\n"
    "  mov $15, %eax\n"
    "  syscall\n"
    "  ud2\n"
    ".skip 4096 - (. - probe_allowed_start), 0xcc\n"
    ".globl probe_allowed_end\n"
    "probe_allowed_end:\n"
    ".balign 4096\n"
    ".previous\n");

extern char probe_allowed_start[];
extern char probe_allowed_end[];
extern long probe_allowed_getpid(void);
extern void probe_allowed_restorer(void);

struct kernel_sigaction {
  void (*handler)(int, siginfo_t*, void*);
  unsigned long flags;
  void (*restorer)(void);
  unsigned long mask;
};

static volatile uint8_t g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
static void* g_sud_alt_base = NULL;
static uint64_t g_sud_alt_size = 0;
static volatile uint64_t g_sud_hits = 0;
static volatile uint64_t g_sud_bad_info = 0;
static volatile uint64_t g_sud_bad_syscall = 0;
static volatile uint64_t g_sud_bad_alt = 0;

static long raw_getpid_syscall(void) {
  long ret = 0;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"((long)SYS_getpid)
                   : "rcx", "r11", "memory");
  return ret;
}

static long raw_prctl_syscall(long option, unsigned long arg2,
                              unsigned long arg3, unsigned long arg4,
                              unsigned long arg5) {
  long ret = 0;
  register unsigned long r10 __asm__("r10") = arg4;
  register unsigned long r8 __asm__("r8") = arg5;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"((long)SYS_prctl), "D"(option), "S"(arg2), "d"(arg3),
                     "r"(r10), "r"(r8)
                   : "rcx", "r11", "memory");
  return ret;
}

static long raw_sigaltstack_syscall(const stack_t* ss, stack_t* old_ss) {
  long ret = 0;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"((long)SYS_sigaltstack), "D"((long)(uintptr_t)ss),
                     "S"((long)(uintptr_t)old_ss)
                   : "rcx", "r11", "memory");
  return ret;
}

static void sud_probe_handler(int signo, siginfo_t* info, void* uctx_raw) {
  /* Allow host syscalls immediately on handler entry, like Cider's handler. */
  g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
  __asm__ volatile("" ::: "memory");

  uintptr_t sp = (uintptr_t)&signo;
  if (signo != SIGSYS) {
    ++g_sud_bad_info;
  }
  if (info == NULL || info->si_code != SYS_USER_DISPATCH) {
    ++g_sud_bad_info;
  } else if (info->si_syscall != SYS_getpid) {
    ++g_sud_bad_syscall;
  }
  if (sp < (uintptr_t)g_sud_alt_base ||
      sp >= (uintptr_t)g_sud_alt_base + g_sud_alt_size) {
    ++g_sud_bad_alt;
  }

  uint64_t n = g_sud_hits;
  ucontext_t* uc = (ucontext_t*)uctx_raw;
  if (uc != NULL) {
    /* Emulate a syscall return value via the saved ucontext. */
    uc->uc_mcontext.gregs[REG_RAX] = (greg_t)(0x5A5A00000000ULL | (n & 0xffffULL));
  }
  ++g_sud_hits;

  /* Restore BLOCK before returning: the custom restorer lives on the
   * SUD-allowed page, so rt_sigreturn does not recurse into SIGSYS. */
  __asm__ volatile("" ::: "memory");
  g_sud_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
  __asm__ volatile("" ::: "memory");
}

static int probe_sud(void) {
  const uintptr_t base = (uintptr_t)probe_allowed_start;
  const uintptr_t end = (uintptr_t)probe_allowed_end;
  const size_t len = (size_t)(end - base);
  if (len != 4096 || (base & 0xfffU) != 0) {
    printf("PROBE:sud:FAIL:stage=layout;errno=0;len=%zu\n", len);
    return 1;
  }

  const size_t alt_size = 64 * 1024;
  void* alt = mmap(NULL, alt_size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (alt == MAP_FAILED) {
    printf("PROBE:sud:FAIL:stage=altstack_mmap;errno=%d\n", errno);
    return 1;
  }
  g_sud_alt_base = alt;
  g_sud_alt_size = alt_size;
  stack_t ss;
  memset(&ss, 0, sizeof(ss));
  ss.ss_sp = alt;
  ss.ss_size = alt_size;
  ss.ss_flags = 0;
  if (raw_sigaltstack_syscall(&ss, NULL) != 0) {
    printf("PROBE:sud:FAIL:stage=altstack;errno=%d\n", errno);
    return 1;
  }

  struct kernel_sigaction act;
  memset(&act, 0, sizeof(act));
  act.handler = &sud_probe_handler;
  act.flags = (unsigned long)(SA_SIGINFO | SA_ONSTACK | SA_RESTORER | SA_NODEFER);
  act.restorer = &probe_allowed_restorer;
  act.mask = 0;
  long rc = syscall(SYS_rt_sigaction, SIGSYS, &act, NULL, (long)8);
  if (rc != 0) {
    printf("PROBE:sud:FAIL:stage=rt_sigaction;errno=%d\n", errno);
    return 1;
  }

  g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
  __asm__ volatile("" ::: "memory");
  rc = raw_prctl_syscall(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON,
                         (unsigned long)base, (unsigned long)len,
                         (unsigned long)(uintptr_t)&g_sud_selector);
  if (rc != 0) {
    int err = errno;
    printf("PROBE:sud:FAIL:stage=prctl_enable;errno=%d\n", err);
    return 1;
  }

  /* Trap 1: SELECTOR=BLOCK, raw getpid must arrive at the SIGSYS handler. */
  g_sud_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
  __asm__ volatile("" ::: "memory");
  long r1 = raw_getpid_syscall();
  if (r1 != (long)0x5A5A00000000ULL || g_sud_hits != 1) {
    printf("PROBE:sud:FAIL:stage=trap1;errno=0;ret=0x%llx;hits=%llu\n",
           (unsigned long long)r1, (unsigned long long)g_sud_hits);
    return 1;
  }

  /* Syscall executed from the allowed page must bypass interception. */
  long pid_allowed = probe_allowed_getpid();
  if (pid_allowed <= 0 || g_sud_hits != 1) {
    printf("PROBE:sud:FAIL:stage=allowed_page;errno=%d;ret=%ld;hits=%llu\n",
           errno, pid_allowed, (unsigned long long)g_sud_hits);
    return 1;
  }

  /* Trap 2: return from the handler restored SELECTOR=BLOCK. */
  g_sud_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
  __asm__ volatile("" ::: "memory");
  long r2 = raw_getpid_syscall();
  if (r2 != (long)0x5A5A00000001ULL || g_sud_hits != 2) {
    printf("PROBE:sud:FAIL:stage=trap2;errno=0;ret=0x%llx;hits=%llu\n",
           (unsigned long long)r2, (unsigned long long)g_sud_hits);
    return 1;
  }

  /* Disable SUD and verify normal syscalls work again with no new traps. */
  g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
  __asm__ volatile("" ::: "memory");
  rc = raw_prctl_syscall(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
  if (rc != 0) {
    printf("PROBE:sud:FAIL:stage=prctl_disable;errno=%d\n", errno);
    return 1;
  }
  long pid_after = raw_getpid_syscall();
  if (pid_after != (long)getpid() || g_sud_hits != 2) {
    printf("PROBE:sud:FAIL:stage=disabled;errno=0;pid=%ld;real=%ld;hits=%llu\n",
           pid_after, (long)getpid(), (unsigned long long)g_sud_hits);
    return 1;
  }

  if (g_sud_bad_info != 0 || g_sud_bad_syscall != 0 || g_sud_bad_alt != 0) {
    printf("PROBE:sud:FAIL:stage=frame;errno=0;bad_info=%llu;bad_syscall=%llu;bad_alt=%llu\n",
           (unsigned long long)g_sud_bad_info,
           (unsigned long long)g_sud_bad_syscall,
           (unsigned long long)g_sud_bad_alt);
    return 1;
  }

  printf("PROBE:sud:OK:errno=0;hits=2;bad_info=0;bad_syscall=0;bad_alt=0;"
         "allowed_pid_ok=1;disabled_ok=1;altstack=1\n");
  return 0;
}

/* ------------------------------------------------------------------------- */
/* 4 KiB page probe. */
/* ------------------------------------------------------------------------- */
static sigjmp_buf g_page_jmp;
static volatile uintptr_t g_page_fault_addr = 0;
static volatile int g_page_fault_sig = 0;

static void page_fault_handler(int sig, siginfo_t* info, void* uctx) {
  (void)uctx;
  g_page_fault_sig = sig;
  g_page_fault_addr = (uintptr_t)(info != NULL ? info->si_addr : NULL);
  siglongjmp(g_page_jmp, 1);
}

static int probe_pagesize(void) {
  long ps = sysconf(_SC_PAGESIZE);
  unsigned long aux_ps = getauxval(AT_PAGESZ);
  if (ps != 4096 || aux_ps != 4096) {
    printf("PROBE:pagesize:FAIL:stage=reported;errno=0;sysconf=%ld;auxv=%lu\n",
           ps, aux_ps);
    return 1;
  }

  void* mem = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) {
    printf("PROBE:pagesize:FAIL:stage=mmap;errno=%d\n", errno);
    return 1;
  }
  if (((uintptr_t)mem & 4095U) != 0) {
    printf("PROBE:pagesize:FAIL:stage=alignment;errno=0;addr=0x%llx\n",
           (unsigned long long)(uintptr_t)mem);
    munmap(mem, 8192);
    return 1;
  }
  ((volatile unsigned char*)mem)[0] = 0xAA;
  ((volatile unsigned char*)mem)[4095] = 0x55;

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = page_fault_handler;
  sa.sa_flags = SA_SIGINFO | SA_NODEFER;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGSEGV, &sa, NULL) != 0) {
    printf("PROBE:pagesize:FAIL:stage=sigaction;errno=%d\n", errno);
    munmap(mem, 8192);
    return 1;
  }

  if (mprotect((char*)mem + 4096, 4096, PROT_NONE) != 0) {
    printf("PROBE:pagesize:FAIL:stage=mprotect;errno=%d\n", errno);
    munmap(mem, 8192);
    return 1;
  }

  g_page_fault_addr = 0;
  g_page_fault_sig = 0;
  if (sigsetjmp(g_page_jmp, 1) == 0) {
    /* Must fault at exactly one page (4096 bytes) past the first page. */
    volatile unsigned char x = ((volatile unsigned char*)mem)[4096];
    (void)x;
    printf("PROBE:pagesize:FAIL:stage=guard_no_fault;errno=0\n");
    munmap(mem, 8192);
    return 1;
  }

  const uintptr_t expected = (uintptr_t)((char*)mem + 4096);
  if (g_page_fault_sig != SIGSEGV || g_page_fault_addr != expected) {
    printf("PROBE:pagesize:FAIL:stage=guard_addr;errno=0;sig=%d;addr=0x%llx;expected=0x%llx\n",
           g_page_fault_sig, (unsigned long long)g_page_fault_addr,
           (unsigned long long)expected);
    munmap(mem, 8192);
    return 1;
  }

  /* Restore access and verify the same second page is readable again. */
  if (mprotect((char*)mem + 4096, 4096, PROT_READ) != 0) {
    printf("PROBE:pagesize:FAIL:stage=restore;errno=%d\n", errno);
    munmap(mem, 8192);
    return 1;
  }
  volatile unsigned char y = ((volatile unsigned char*)mem)[4096];
  (void)y;
  munmap(mem, 8192);

  printf("PROBE:pagesize:OK:errno=0;pagesize=4096;aux_pagesz=4096;"
         "fault_offset=4096;restore_ok=1\n");
  return 0;
}

/* ------------------------------------------------------------------------- */
/* Signal-stack probe. */
/* ------------------------------------------------------------------------- */
static void* g_sig_alt_base = NULL;
static uint64_t g_sig_alt_size = 0;
static volatile int g_sig1_hits = 0;
static volatile int g_sig2_hits = 0;
static volatile int g_sig1_in_alt = 0;
static volatile int g_sig2_in_alt = 0;
static volatile int g_sig1_onstack = 0;
static volatile int g_sig2_onstack = 0;
static volatile int g_sig1_signo = 0;
static volatile int g_sig2_signo = 0;
static volatile int g_sig2_nested = 0;

static void sig2_handler(int sig, siginfo_t* info, void* uctx) {
  (void)uctx;
  uintptr_t sp = (uintptr_t)&sig;
  stack_t cur;
  memset(&cur, 0, sizeof(cur));
  if (sigaltstack(NULL, &cur) == 0 && (cur.ss_flags & SS_ONSTACK) != 0) {
    g_sig2_onstack = 1;
  }
  if (sp >= (uintptr_t)g_sig_alt_base &&
      sp < (uintptr_t)g_sig_alt_base + g_sig_alt_size) {
    g_sig2_in_alt = 1;
  }
  g_sig2_signo = (info != NULL) ? info->si_signo : sig;
  g_sig2_hits++;
}

static void sig1_handler(int sig, siginfo_t* info, void* uctx) {
  (void)uctx;
  uintptr_t sp = (uintptr_t)&sig;
  stack_t cur;
  memset(&cur, 0, sizeof(cur));
  if (sigaltstack(NULL, &cur) == 0 && (cur.ss_flags & SS_ONSTACK) != 0) {
    g_sig1_onstack = 1;
  }
  if (sp >= (uintptr_t)g_sig_alt_base &&
      sp < (uintptr_t)g_sig_alt_base + g_sig_alt_size) {
    g_sig1_in_alt = 1;
  }
  g_sig1_signo = (info != NULL) ? info->si_signo : sig;
  g_sig1_hits++;
  /* Deliver a second signal while already running on the altstack. */
  if (kill(getpid(), SIGUSR2) == 0) {
    g_sig2_nested = 1;
  }
}

static int probe_sigaltstack(void) {
  const size_t alt_size = 64 * 1024;
  void* alt = mmap(NULL, alt_size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (alt == MAP_FAILED) {
    printf("PROBE:sigaltstack:FAIL:stage=mmap;errno=%d\n", errno);
    return 1;
  }
  g_sig_alt_base = alt;
  g_sig_alt_size = alt_size;

  stack_t ss;
  memset(&ss, 0, sizeof(ss));
  ss.ss_sp = alt;
  ss.ss_size = alt_size;
  ss.ss_flags = 0;
  if (sigaltstack(&ss, NULL) != 0) {
    printf("PROBE:sigaltstack:FAIL:stage=sigaltstack;errno=%d\n", errno);
    return 1;
  }
  stack_t cur;
  memset(&cur, 0, sizeof(cur));
  if (sigaltstack(NULL, &cur) != 0 || cur.ss_sp != alt ||
      cur.ss_size != alt_size) {
    printf("PROBE:sigaltstack:FAIL:stage=sigaltstack_query;errno=%d\n", errno);
    return 1;
  }

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = sig1_handler;
  sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGUSR1, &sa, NULL) != 0) {
    printf("PROBE:sigaltstack:FAIL:stage=sigaction_usr1;errno=%d\n", errno);
    return 1;
  }
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = sig2_handler;
  sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGUSR2, &sa, NULL) != 0) {
    printf("PROBE:sigaltstack:FAIL:stage=sigaction_usr2;errno=%d\n", errno);
    return 1;
  }

  if (kill(getpid(), SIGUSR1) != 0) {
    printf("PROBE:sigaltstack:FAIL:stage=kill;errno=%d\n", errno);
    return 1;
  }

  int ok = (g_sig1_hits == 1 && g_sig2_hits == 1 && g_sig1_in_alt == 1 &&
            g_sig2_in_alt == 1 && g_sig1_onstack == 1 && g_sig2_onstack == 1 &&
            g_sig1_signo == SIGUSR1 && g_sig2_signo == SIGUSR2 &&
            g_sig2_nested == 1);
  if (!ok) {
    printf("PROBE:sigaltstack:FAIL:stage=delivery;errno=0;hits1=%d;hits2=%d;"
           "in_alt1=%d;in_alt2=%d;onstack1=%d;onstack2=%d;nested=%d\n",
           g_sig1_hits, g_sig2_hits, g_sig1_in_alt, g_sig2_in_alt,
           g_sig1_onstack, g_sig2_onstack, g_sig2_nested);
    return 1;
  }
  printf("PROBE:sigaltstack:OK:errno=0;hits=1;nested=1;onstack=1;in_alt=1;"
         "alt_size=%zu\n", alt_size);
  return 0;
}

/* ------------------------------------------------------------------------- */
/* fork probe. */
/* ------------------------------------------------------------------------- */
static int probe_fork(void) {
  int pipefd[2];
  if (pipe(pipefd) != 0) {
    printf("PROBE:fork:FAIL:stage=pipe;errno=%d\n", errno);
    return 1;
  }
  pid_t parent = getpid();
  pid_t pid = fork();
  if (pid < 0) {
    printf("PROBE:fork:FAIL:stage=fork;errno=%d\n", errno);
    return 1;
  }
  if (pid == 0) {
    close(pipefd[0]);
    char c = 'K';
    ssize_t w = write(pipefd[1], &c, 1);
    close(pipefd[1]);
    _exit(w == 1 ? 42 : 99);
  }

  close(pipefd[1]);
  char c = 0;
  ssize_t n = read(pipefd[0], &c, 1);
  close(pipefd[0]);
  int status = 0;
  pid_t waited = -1;
  do {
    waited = waitpid(pid, &status, 0);
  } while (waited < 0 && errno == EINTR);

  if (n != 1 || c != 'K') {
    printf("PROBE:fork:FAIL:stage=pipe_read;errno=%d;n=%zd;byte=%d;waited=%ld\n",
           errno, n, (int)c, (long)waited);
    return 1;
  }
  if (waited != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 42) {
    printf("PROBE:fork:FAIL:stage=waitpid;errno=%d;waited=%ld;child=%ld;"
           "exit=%d;signaled=%d\n", errno, (long)waited, (long)pid,
           WIFEXITED(status) ? WEXITSTATUS(status) : -1,
           WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    return 1;
  }
  if (pid == parent) {
    printf("PROBE:fork:FAIL:stage=pid;errno=0\n");
    return 1;
  }
  printf("PROBE:fork:OK:errno=0;child_exit=42;pipe_ok=1;reaped=1\n");
  return 0;
}

int main(int argc, char** argv) {
  if (argc != 2) {
    printf("PROBE:usage:FAIL:errno=0;need=sud|pagesize|sigaltstack|fork\n");
    return 2;
  }
  if (strcmp(argv[1], "sud") == 0) return probe_sud();
  if (strcmp(argv[1], "pagesize") == 0) return probe_pagesize();
  if (strcmp(argv[1], "sigaltstack") == 0) return probe_sigaltstack();
  if (strcmp(argv[1], "fork") == 0) return probe_fork();
  printf("PROBE:usage:FAIL:errno=0;unknown=%s\n", argv[1]);
  return 2;
}
