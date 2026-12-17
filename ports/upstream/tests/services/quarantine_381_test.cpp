// SPDX-License-Identifier: GPL-3.0-or-later
//
// M2 Quarantine 381 responsible-process tests (ports/upstream/tests/services).
//
// Drives the REAL upstream kernel object library (kernel/proc.cpp + kernel/bsd.cpp, the
// same cider_upstream_kernel_objs the G3 and Mach bootstrap tests link), zero old-bridge
// stubs. kernel/bsd.cpp is the source under test for the __mac_syscall 381 "Quarantine"
// handler, and kernel/proc.cpp for the shared responsibility table. Nothing is copied or
// stubbed here; a defect is reproduced, not worked around.
//
// Behaviour under test (phase2_to_desktop_plan.md §4.1, the responsibility-process row):
//   * 0xb5 set        — two 64-bit slots {target pid, responsible pid}; validates caller
//                       authority, that both processes are live, and closes no cycle.
//   * 0xb4 get        — five slots {pid in, responsible pid out, unique id out, path len
//                       in/out, path buf}; consistent snapshot, unique id NOT the pid.
//   * 0xb6 token get  — ten slots {pid, pidversion, audit_token*, path len, path buf, ...};
//                       validates (pid, pidversion) then returns the responsible object's
//                       credentials/session/pid/version/path.
//   * fork inheritance, exec continuation, exit rejecting stale identifiers, PID reuse
//     not relinking, forbidden cross-user set, short buffer and bad-pointer negatives.
//
// The guest memory model: on this x86_64 host the guest range is [4 GiB, 128 TiB), which
// contains ordinary host stack/heap addresses, so trap::copy_in/copy_out (process_vm_*
// on getpid()) operate on the test's own buffers exactly as they would on a guest's. A
// pointer below 4 GiB (e.g. 0x10) is out of the guest range and must EFAULT.

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <ucontext.h>
#include <unistd.h>

#include "commpage.h"
#include "cpu_topo.h"
#include "darwin.h"
#include "fileport.h"
#include "gen/trap_names.inc"
#include "identity.h"
#include "iokit.h"
#include "iosurface.h"
#include "ipc.h"
#include "kevent.h"
#include "log.h"
#include "memobj.h"
#include "path.h"
#include "proc.h"
#include "shm.h"
#include "threads.h"
#include "trap.h"

namespace {

int g_failures = 0;
int g_checks = 0;

void check(bool ok, const char* what) {
  ++g_checks;
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

namespace d = idroid::darwin;

// __mac_syscall("Quarantine", call, argv): mirrors how libquarantine reaches the policy.
idroid::trap::Sys quarantine(idroid::trap::Ctx& ctx, uint32_t call, void* argv) {
  uint64_t a[8] = {};
  a[0] = reinterpret_cast<uint64_t>("Quarantine");
  a[1] = call;
  a[2] = reinterpret_cast<uint64_t>(argv);
  return idroid::trap::bsd(ctx, idroid::gen::B___mac_syscall, a);
}

// The root caller in these tests is guest pid 100 (init_first). Everything else is built
// with test_emplace_process from the real shared process table.
constexpr int32_t kRoot = 100;

void reset_caller() { idroid::proc::test_become_process(kRoot); }

// ---------------------------------------------------------------------------
// 1. set (0xb5) then read back (0xb4 / 0xb6) across processes
// ---------------------------------------------------------------------------
void test_set_and_query(idroid::trap::Ctx& ctx) {
  reset_caller();
  const int32_t R = idroid::proc::test_emplace_process(1000, kRoot, 0, 0, "/usr/libexec/xpcproxy");
  const int32_t T = idroid::proc::test_emplace_process(1001, 1000, 0, 0, "/Applications/Foo.app/Foo");
  check(R == 1000 && T == 1001, "setup: responsible object R=1000 and target T=1001 created");
  const uint32_t rgen = idroid::proc::generation_of_pid(R);
  check(rgen != 0, "R has a stable generation id");

  int64_t setargs[2] = {T, R};
  idroid::trap::Sys r = quarantine(ctx, 0xb5, setargs);
  check(r.err == 0, "0xb5(set): T -> R succeeds");
  check(idroid::proc::responsible_of(T) == R, "0xb5(set): responsible_of(T) == R");

  // 0xb4 get: pid in, responsible pid out, unique id out, path len in/out, path buf.
  uint64_t pidout = 0, uidout = 0, lenin = 64;
  char pathbuf[64] = {};
  uint64_t getargs[5] = {static_cast<uint64_t>(T), reinterpret_cast<uint64_t>(&pidout),
                         reinterpret_cast<uint64_t>(&uidout), reinterpret_cast<uint64_t>(&lenin),
                         reinterpret_cast<uint64_t>(pathbuf)};
  r = quarantine(ctx, 0xb4, getargs);
  check(r.err == 0, "0xb4(get): succeeds");
  check(pidout == static_cast<uint64_t>(R), "0xb4(get): responsible pid out == R");
  check(uidout == static_cast<uint64_t>(rgen), "0xb4(get): unique id out == R generation (not pid)");
  check(uidout != static_cast<uint64_t>(T) && uidout != static_cast<uint64_t>(R),
        "0xb4(get): unique id is not the recyclable pid");
  const size_t rpath_len = std::strlen("/usr/libexec/xpcproxy") + 1;
  check(lenin == rpath_len, "0xb4(get): path length in/out == R path length");
  check(std::strcmp(pathbuf, "/usr/libexec/xpcproxy") == 0, "0xb4(get): path == R executable");

  // 0xb6 token get: validate (pid, pidversion) then describe the responsible object.
  int32_t tok[8] = {};
  uint64_t tlen = 64;
  char tpath[64] = {};
  const uint32_t tgen = idroid::proc::generation_of_pid(T);
  uint64_t targs[10] = {static_cast<uint64_t>(T),          static_cast<uint64_t>(tgen),
                        reinterpret_cast<uint64_t>(tok),    reinterpret_cast<uint64_t>(&tlen),
                        reinterpret_cast<uint64_t>(tpath),  0, 0, 0, 0, 0};
  r = quarantine(ctx, 0xb6, targs);
  check(r.err == 0, "0xb6(token): succeeds with the target's real pidversion");
  check(tok[5] == R, "0xb6(token): token pid == responsible R");
  check(tok[7] == static_cast<int32_t>(rgen), "0xb6(token): token pidversion == R generation (actual)");
  check(tok[1] == 0 && tok[2] == 0, "0xb6(token): euid/egid == 0 (root responsible object)");
  check(tok[6] == 100000, "0xb6(token): audit session id == default 100000");
  check(std::strcmp(tpath, "/usr/libexec/xpcproxy") == 0, "0xb6(token): path == responsible executable");

  // The historical fixed pidversion 1 (and 0) is accepted for compatibility.
  uint64_t targs_legacy[10] = {static_cast<uint64_t>(T), 1, 0, 0, 0, 0, 0, 0, 0, 0};
  r = quarantine(ctx, 0xb6, targs_legacy);
  check(r.err == 0, "0xb6(token): accepts historical pidversion == 1");
  uint64_t targs_zero[10] = {static_cast<uint64_t>(T), 0, 0, 0, 0, 0, 0, 0, 0, 0};
  r = quarantine(ctx, 0xb6, targs_zero);
  check(r.err == 0, "0xb6(token): accepts pidversion == 0");
  // A stale/other version must be rejected.
  uint64_t targs_bad[10] = {static_cast<uint64_t>(T), static_cast<uint64_t>(tgen) + 7, 0, 0,
                            0, 0, 0, 0, 0, 0};
  r = quarantine(ctx, 0xb6, targs_bad);
  check(r.err == d::ESRCH_, "0xb6(token): a wrong pidversion is ESRCH");

  // A process that is its own responsible process reports itself.
  int64_t selfargs[2] = {R, R};
  r = quarantine(ctx, 0xb5, selfargs);
  check(r.err == 0, "0xb5(set): clearing R to itself succeeds");
  check(idroid::proc::responsible_of(R) == R, "R is its own responsible process after clear");
}

// ---------------------------------------------------------------------------
// 2. fork inheritance and exec continuation
// ---------------------------------------------------------------------------
void test_fork_exec(idroid::trap::Ctx& ctx) {
  reset_caller();
  const int32_t R = idroid::proc::test_emplace_process(1010, kRoot, 0, 0, "/usr/libexec/resp2");
  const int32_t T = idroid::proc::test_emplace_process(1011, kRoot, 0, 0, "/bin/parent");
  int64_t setargs[2] = {T, R};
  check(quarantine(ctx, 0xb5, setargs).err == 0, "fork/exec: T -> R set");

  // fork: the child inherits the parent's responsible relation.
  const int32_t C = idroid::proc::test_emplace_process(1012, T, 0, 0, "/bin/child");
  check(C == 1012, "fork: child created");
  check(idroid::proc::responsible_of(C) == R, "fork: child inherits responsible R");
  uint64_t cpid = 0;
  uint64_t cargs[5] = {static_cast<uint64_t>(C), reinterpret_cast<uint64_t>(&cpid), 0, 0, 0};
  idroid::trap::Sys r = quarantine(ctx, 0xb4, cargs);
  check(r.err == 0 && cpid == static_cast<uint64_t>(R), "fork: 0xb4(child) reads back R");

  // exec: the same process keeps its generation and its responsible relation.
  const uint32_t gen_before = idroid::proc::generation_of_pid(T);
  idroid::proc::test_exec_process(T, "/bin/parent.execd");
  check(idroid::proc::generation_of_pid(T) == gen_before, "exec: generation preserved across exec");
  check(idroid::proc::responsible_of(T) == R, "exec: responsible relation preserved");
  uint64_t tpid = 0;
  uint64_t targs[5] = {static_cast<uint64_t>(T), reinterpret_cast<uint64_t>(&tpid), 0, 0, 0};
  r = quarantine(ctx, 0xb4, targs);
  check(r.err == 0 && tpid == static_cast<uint64_t>(R), "exec: 0xb4 after exec still reads R");
}

// ---------------------------------------------------------------------------
// 3. exit rejects old identifiers
// ---------------------------------------------------------------------------
void test_exit_rejects(idroid::trap::Ctx& ctx) {
  reset_caller();
  const int32_t E = idroid::proc::test_emplace_process(1020, kRoot, 0, 0, "/bin/doomed");
  const uint32_t egen = idroid::proc::generation_of_pid(E);
  check(egen != 0, "exit: E live before exit");

  idroid::proc::test_exit_process(E);
  check(idroid::proc::generation_of_pid(E) == 0, "exit: generation_of_pid(E) == 0 once exited");

  uint64_t dummy = 0;
  uint64_t gargs[5] = {static_cast<uint64_t>(E), reinterpret_cast<uint64_t>(&dummy), 0, 0, 0};
  check(quarantine(ctx, 0xb4, gargs).err == d::ESRCH_, "exit: 0xb4(exited pid) -> ESRCH");

  int32_t tok[8] = {};
  uint64_t targs[10] = {static_cast<uint64_t>(E), static_cast<uint64_t>(egen),
                        reinterpret_cast<uint64_t>(tok), 0, 0, 0, 0, 0, 0, 0};
  check(quarantine(ctx, 0xb6, targs).err == d::ESRCH_, "exit: 0xb6(exited pid, old version) -> ESRCH");

  // A dead process can no longer be named as a responsible process.
  const int32_t Z = idroid::proc::test_emplace_process(1021, kRoot, 0, 0, "/bin/live");
  int64_t sd[2] = {Z, E};
  check(quarantine(ctx, 0xb5, sd).err == d::ESRCH_, "exit: naming a dead responsible process -> ESRCH");
}

// ---------------------------------------------------------------------------
// 4. PID reuse does not relink
// ---------------------------------------------------------------------------
void test_pid_reuse(idroid::trap::Ctx& ctx) {
  reset_caller();
  const int32_t A = idroid::proc::test_emplace_process(1030, kRoot, 0, 0, "/bin/A");
  const int32_t B = idroid::proc::test_emplace_process(1031, kRoot, 0, 0, "/bin/B");
  const uint32_t agen = idroid::proc::generation_of_pid(A);
  int64_t sb[2] = {B, A};
  check(quarantine(ctx, 0xb5, sb).err == 0, "reuse: B -> A set");
  check(idroid::proc::responsible_of(B) == A, "reuse: B responsible A before reuse");

  // A exits and is reaped; a fresh process reuses its pid with a new generation.
  idroid::proc::test_exit_process(A);
  idroid::proc::test_reap_process(A);
  const int32_t A2 = idroid::proc::test_emplace_process(1030, kRoot, 0, 0, "/bin/A2");
  const uint32_t a2gen = idroid::proc::generation_of_pid(A2);
  check(A2 == 1030 && a2gen != 0 && a2gen != agen, "reuse: pid 1030 reused with a new generation");

  // B's recorded relation pointed at A's generation, so it must fall back to B, never A2.
  check(idroid::proc::responsible_of(B) == B, "reuse: B does NOT relink to the reused pid");
  uint64_t bpid = 0, buid = 0;
  uint64_t gb[5] = {static_cast<uint64_t>(B), reinterpret_cast<uint64_t>(&bpid),
                    reinterpret_cast<uint64_t>(&buid), 0, 0};
  idroid::trap::Sys r = quarantine(ctx, 0xb4, gb);
  check(r.err == 0 && bpid == static_cast<uint64_t>(B), "reuse: 0xb4(B) responsible falls back to B");
  check(buid == static_cast<uint64_t>(idroid::proc::generation_of_pid(B)),
        "reuse: 0xb4(B) unique id is B's own generation");

  // A stale audit-token handle to the old incarnation is rejected after reuse...
  int32_t tok[8] = {};
  uint64_t ta[10] = {static_cast<uint64_t>(1030), static_cast<uint64_t>(agen),
                     reinterpret_cast<uint64_t>(tok), 0, 0, 0, 0, 0, 0, 0};
  check(quarantine(ctx, 0xb6, ta).err == d::ESRCH_, "reuse: 0xb6 stale pidversion -> ESRCH");
  // ...while the current incarnation is accepted.
  uint64_t ta2[10] = {static_cast<uint64_t>(1030), static_cast<uint64_t>(a2gen),
                      reinterpret_cast<uint64_t>(tok), 0, 0, 0, 0, 0, 0, 0};
  check(quarantine(ctx, 0xb6, ta2).err == 0, "reuse: 0xb6 current pidversion accepted");
}

// ---------------------------------------------------------------------------
// 5. authority: no cross-user set; own/uid-local allowed
// ---------------------------------------------------------------------------
void test_authority(idroid::trap::Ctx& ctx) {
  const int32_t caller = idroid::proc::test_emplace_process(1040, kRoot, 501, 20, "/bin/caller");
  const int32_t other = idroid::proc::test_emplace_process(1041, kRoot, 502, 20, "/bin/other");
  check(idroid::proc::test_become_process(caller), "auth: caller 501 becomes self");

  int64_t cross[2] = {other, 0};
  check(quarantine(ctx, 0xb5, cross).err == d::EPERM_,
        "auth: non-root cross-user responsibility set -> EPERM");

  int64_t own[2] = {caller, caller};
  check(quarantine(ctx, 0xb5, own).err == 0, "auth: non-root may set its own responsibility");

  // A non-root caller may not claim a different-user process as its responsible either.
  const int32_t caller2 = idroid::proc::test_emplace_process(1042, kRoot, 501, 20, "/bin/caller2");
  const int32_t resp_other = idroid::proc::test_emplace_process(1043, kRoot, 502, 20, "/bin/ro");
  check(idroid::proc::test_become_process(caller2), "auth: caller2 becomes self");
  int64_t claim[2] = {caller2, resp_other};
  check(quarantine(ctx, 0xb5, claim).err == d::EPERM_,
        "auth: non-root claiming a cross-user responsible process -> EPERM");

  reset_caller();
}

// ---------------------------------------------------------------------------
// 6. cycle rejection
// ---------------------------------------------------------------------------
void test_cycle(idroid::trap::Ctx& ctx) {
  reset_caller();
  const int32_t X = idroid::proc::test_emplace_process(1050, kRoot, 0, 0, "/bin/X");
  const int32_t Y = idroid::proc::test_emplace_process(1051, kRoot, 0, 0, "/bin/Y");
  int64_t s1[2] = {X, Y};
  check(quarantine(ctx, 0xb5, s1).err == 0, "cycle: X -> Y set");
  int64_t s2[2] = {Y, X};
  check(quarantine(ctx, 0xb5, s2).err == d::EINVAL_, "cycle: Y -> X would loop, rejected");
}

// ---------------------------------------------------------------------------
// 7. 0xb4 negatives: null optionals, size query, short buffer, bad pointers, unknown pid
// ---------------------------------------------------------------------------
void test_b4_negatives(idroid::trap::Ctx& ctx) {
  reset_caller();
  const int32_t R = idroid::proc::test_emplace_process(1060, kRoot, 0, 0, "/usr/libexec/abcdefghijklmnop");
  const int32_t T = idroid::proc::test_emplace_process(1061, kRoot, 0, 0, "/bin/T2");
  int64_t setargs[2] = {T, R};
  check(quarantine(ctx, 0xb5, setargs).err == 0, "0xb4neg: T -> R set");

  // All optional outputs null: still succeeds.
  uint64_t allnull[5] = {static_cast<uint64_t>(T), 0, 0, 0, 0};
  check(quarantine(ctx, 0xb4, allnull).err == 0, "0xb4neg: all-optional-null succeeds");

  // Size query: path length buffer set, path buffer null -> reports needed length only.
  uint64_t qlen = 0;
  uint64_t query[5] = {static_cast<uint64_t>(T), 0, 0, reinterpret_cast<uint64_t>(&qlen), 0};
  idroid::trap::Sys r = quarantine(ctx, 0xb4, query);
  const size_t need = std::strlen("/usr/libexec/abcdefghijklmnop") + 1;
  check(r.err == 0 && qlen == need, "0xb4neg: length-only query returns the needed size");

  // Short buffer: capacity smaller than needed -> ERANGE.
  uint64_t spid = 0, suid = 0, slen = 4;
  char sbuf[64] = {};
  uint64_t shortbuf[5] = {static_cast<uint64_t>(T), reinterpret_cast<uint64_t>(&spid),
                          reinterpret_cast<uint64_t>(&suid), reinterpret_cast<uint64_t>(&slen),
                          reinterpret_cast<uint64_t>(sbuf)};
  check(quarantine(ctx, 0xb4, shortbuf).err == d::ERANGE_, "0xb4neg: short path buffer -> ERANGE");

  // Bad output pointer (below the guest range) -> EFAULT.
  uint64_t badptr[5] = {static_cast<uint64_t>(T), 0x10, 0, 0, 0};
  check(quarantine(ctx, 0xb4, badptr).err == d::EFAULT_, "0xb4neg: bad output pointer -> EFAULT");

  // Bad path-length pointer -> EFAULT.
  uint64_t badlen[5] = {static_cast<uint64_t>(T), 0, 0, 0x10, 0};
  check(quarantine(ctx, 0xb4, badlen).err == d::EFAULT_, "0xb4neg: bad path-length pointer -> EFAULT");

  // Unknown pid -> ESRCH.
  uint64_t unknown[5] = {999999, 0, 0, 0, 0};
  check(quarantine(ctx, 0xb4, unknown).err == d::ESRCH_, "0xb4neg: unknown pid -> ESRCH");

  // A bad args-block pointer for 0xb5 -> EFAULT.
  uint64_t a[8] = {};
  a[0] = reinterpret_cast<uint64_t>("Quarantine");
  a[1] = 0xb5;
  a[2] = 0x10;
  check(idroid::trap::bsd(ctx, idroid::gen::B___mac_syscall, a).err == d::EFAULT_,
        "0xb5: bad args pointer -> EFAULT");

  // A bad token pointer for 0xb6 -> EFAULT (valid pid/version).
  uint64_t tgen = idroid::proc::generation_of_pid(T);
  uint64_t badtok[10] = {static_cast<uint64_t>(T), tgen, 0x10, 0, 0, 0, 0, 0, 0, 0};
  check(quarantine(ctx, 0xb6, badtok).err == d::EFAULT_, "0xb6: bad token pointer -> EFAULT");
}

}  // namespace

int main() {
  char dir_tmpl[] = "/tmp/cider-qtn381-XXXXXX";
  char* tmpdir = mkdtemp(dir_tmpl);
  if (tmpdir == nullptr) {
    std::perror("mkdtemp");
    return 1;
  }
  idroid::path::set_shm_parent(tmpdir);
  idroid::path::set_root(tmpdir);
  idroid::darwin::g_macos_ssv = true;
  idroid::log_init();

  idroid::shm::init();
  idroid::cpu_topo::init();
  idroid::threads::qos_nice_init();
  idroid::trap::init_status_lock();
  idroid::trap::init_ino_cache();
  idroid::iokit::init_panel_power();
  idroid::iokit::init();

  constexpr int32_t first_pid = kRoot;
  idroid::ipc::init(first_pid);
  idroid::proc::init_first(first_pid);
  idroid::fileport::init();
  idroid::memobj::init();
  idroid::iosurface::init();
  idroid::iokit::init_input();

  ucontext_t uc{};
  idroid::trap::Ctx ctx{&uc, nullptr};

  test_set_and_query(ctx);
  test_fork_exec(ctx);
  test_exit_rejects(ctx);
  test_pid_reuse(ctx);
  test_authority(ctx);
  test_cycle(ctx);
  test_b4_negatives(ctx);

  if (g_failures != 0) {
    std::fprintf(stderr, "quarantine_381_test: %d/%d checks failed\n", g_failures, g_checks);
    return 1;
  }
  std::printf("quarantine_381_test: all %d checks passed\n", g_checks);
  return 0;
}
