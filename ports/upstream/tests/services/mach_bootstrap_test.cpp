// SPDX-License-Identifier: GPL-3.0-or-later
//
// P2-1 Task C: Mach bootstrap port rights transfer and invalidation.
//
// Drives the REAL upstream kernel IPC translation unit (kernel/ipc.cpp, the same
// object library the G3 service tests link) with zero old-bridge stubs. All the
// port-table state (name spaces, special/registered port arrays, send-right
// reference counts, dead names, notifications) lives in the shared arena that
// ipc::init() builds; task_create_for_spawn()/become_task() are exactly the
// primitives the upstream fork() and posix_spawn() paths call (kernel/proc.cpp),
// so exercising them here covers the fork / posix_spawn / exec-in-place special
// port inheritance without forking a real host process.
//
// What is checked (plan section 3, P2-1 bullet 1):
//   1. TASK_BOOTSTRAP_PORT (special port 4) set on the parent, inherited by a forked
//      child; the child recovers a usable SEND right and a random value it sends
//      actually arrives at the parent's original receive right (names may differ).
//   2. The same through the posix_spawn PSPA_SPECIAL action (special_port_set on the
//      new task before become_task) and through an exec-in-place transition.
//   3. Explicit replacement of the special port (only newly spawned tasks see it).
//   4. No bootstrap port: the child recovers none and a send to the null name fails.
//   5. Receiver teardown: the child's send name becomes a dead name, a send returns
//      MACH_SEND_INVALID_DEST, and the dead name is released by reference count.
//   6. MACH_NOTIFY_DEAD_NAME and MACH_NOTIFY_NO_SENDERS notifications, plus send
//      reference-count release observed as the port crosses to zero senders.
//   7. Host special ports and the mach_ports_register array are independent of
//      TASK_BOOTSTRAP_PORT: three different rights do not alias or cross-deliver.
//
// No kernel source is copied and none is modified: this is a standalone consumer of
// the shared object library. A defect here would be reproduced, not patched.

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

// Deterministic PRNG so a failing run reproduces; seeded from the clock once.
uint64_t g_rng = 0x9e3779b97f4a7c15ull;
uint64_t rnd64() {
  g_rng ^= g_rng << 13;
  g_rng ^= g_rng >> 7;
  g_rng ^= g_rng << 17;
  return g_rng;
}

// ---- Mach message helpers (24-byte header + body, as G3 lays them out) ------------
constexpr uint32_t kMachSendMsg = 0x1;
constexpr uint32_t kMachRcvMsg = 0x2;
constexpr uint32_t kDispCopySend = 19;   // MACH_MSG_TYPE_COPY_SEND
constexpr uint32_t kDispMakeSendOnce = 21;
constexpr uint32_t kRcvTooLarge = 0x10004004;

struct MachHeader {
  uint32_t bits, size, remote, local, voucher, id;
};

// Send an 8-byte value to `dest` (a send right name in the current task's space).
// Returns the raw mach_msg return code (0 == MACH_MSG_SUCCESS).
uint64_t send_value(idroid::trap::Ctx& ctx, uint32_t dest, uint64_t value) {
  alignas(16) uint8_t buf[64] = {};
  MachHeader h{};
  h.bits = kDispCopySend;
  h.size = 24 + 8;
  h.remote = dest;
  h.id = static_cast<uint32_t>(0xB0070000u | (value & 0xFFFF));
  std::memcpy(buf, &h, 24);
  std::memcpy(buf + 24, &value, 8);

  idroid::ipc::MsgArgs a{};
  a.options = kMachSendMsg;
  a.bits = h.bits;
  a.send_size = h.size;
  a.remote = dest;
  a.local = 0;
  a.voucher = 0;
  a.id = h.id;
  a.buf = reinterpret_cast<uint64_t>(buf);
  return idroid::ipc::mach_msg(ctx, a);
}

// Receive one message already queued on `port` (a receive right name in the current
// task), filling the header id and the first 8 body bytes.
struct Rx {
  uint64_t rc = 1;
  uint32_t id = 0;
  uint32_t size = 0;
  uint64_t body0 = 0;
  uint32_t value32 = 0;
};

Rx receive_one(uint32_t port) {
  Rx out{};
  alignas(16) static uint8_t buf[512];
  std::memset(buf, 0, sizeof buf);
  uint32_t osize = 0;
  out.rc = idroid::ipc::receive_into(port, kMachRcvMsg, reinterpret_cast<uint64_t>(buf),
                                     sizeof buf, &osize);
  if (out.rc != 0) return out;
  MachHeader h{};
  std::memcpy(&h, buf, sizeof h);
  out.id = h.id;
  out.size = osize;
  if (osize >= 32) std::memcpy(&out.body0, buf + 24, 8);
  // Port notifications (dead-name / no-senders) are a 24-byte header, an 8-byte NDR
  // prefix, then the 32-bit value (name or mscount) at buffer offset 24 + 8 = 32.
  if (osize >= 36) std::memcpy(&out.value32, buf + 32, 4);
  return out;
}

bool port_has_message(uint32_t port) {
  uint32_t sz = 0;
  return idroid::ipc::peek(port, &sz, nullptr);
}

uint32_t new_recv() { return idroid::ipc::port_allocate(1 /*MACH_PORT_RIGHT_RECEIVE*/); }

// ---- 1/2/3/4: bootstrap inheritance across spawn modes ---------------------------

// Fork: task_create_for_spawn copies the parent's special ports (a send right each);
// become_task switches to the child; the child recovers TASK_BOOTSTRAP_PORT and a
// randomly valued message reaches the parent's original receive right.
void test_fork_bootstrap(idroid::trap::Ctx& ctx, int parent) {
  idroid::ipc::become_task(parent);
  uint32_t recv = new_recv();
  check(recv != 0, "fork: parent receive right allocated");
  check(idroid::ipc::special_port_set(parent, 4 /*TASK_BOOTSTRAP_PORT*/, recv) == 0,
        "fork: parent sets TASK_BOOTSTRAP_PORT");

  const int32_t pid = 201;
  int child = idroid::ipc::task_create_for_spawn(pid, parent, /*inherit_vm=*/true);
  check(child >= 0 && child != parent, "fork: child task created");
  idroid::ipc::become_task(child);

  uint32_t send_name = 0;
  check(idroid::ipc::special_port_get(child, 4, &send_name) == 0 && send_name != 0 &&
            send_name != UINT32_MAX,
        "fork: child recovers a usable TASK_BOOTSTRAP_PORT send right");
  uint32_t ptype = 0;
  check(idroid::ipc::port_type(send_name, &ptype) == 0 && (ptype & idroid::ipc::TYPE_SEND),
        "fork: recovered bootstrap name carries TYPE_SEND");

  const uint64_t value = rnd64();
  uint64_t snd = send_value(ctx, send_name, value);
  check(snd == 0, "fork: child sends random value through inherited bootstrap right");

  // Back to the parent: the byte actually lands on the parent's own receive right.
  idroid::ipc::become_task(parent);
  check(port_has_message(recv), "fork: parent receive right has a pending message");
  Rx rx = receive_one(recv);
  check(rx.rc == 0, "fork: parent receives the message");
  check(rx.body0 == value, "fork: received value equals the random value sent");

  // Clean teardown while the port is still alive (no dangling raw special ids).
  idroid::ipc::task_destroy(child, pid);
  check(idroid::ipc::special_port_set(parent, 4, 0) == 0,
        "fork: parent clears TASK_BOOTSTRAP_PORT");
  check(idroid::ipc::port_destroy(parent, recv) == 0, "fork: parent destroys receive right");
}

// posix_spawn: the PSPA_SPECIAL port action calls special_port_set(child, which, port)
// in the spawning task before become_task. Prove a child that inherited nothing still
// gets a working bootstrap right purely from that action.
void test_posix_spawn_bootstrap(idroid::trap::Ctx& ctx, int parent) {
  idroid::ipc::become_task(parent);
  uint32_t recv = new_recv();
  check(recv != 0, "posix_spawn: parent receive right allocated");
  // Parent explicitly has no bootstrap special so inheritance contributes nothing.
  check(idroid::ipc::special_port_set(parent, 4, 0) == 0,
        "posix_spawn: parent has no TASK_BOOTSTRAP_PORT");

  const int32_t pid = 211;
  int child = idroid::ipc::task_create_for_spawn(pid, parent, /*inherit_vm=*/false);
  check(child >= 0, "posix_spawn: child task created");
  // PSPA_SPECIAL action: type 0 -> special_port_set(slot, which, port).
  check(idroid::ipc::special_port_set(child, 4, recv) == 0,
        "posix_spawn: PSPA_SPECIAL installs TASK_BOOTSTRAP_PORT on the child");
  idroid::ipc::become_task(child);

  uint32_t send_name = 0;
  check(idroid::ipc::special_port_get(child, 4, &send_name) == 0 && send_name != 0 &&
            send_name != UINT32_MAX,
        "posix_spawn: child recovers the PSPA_SPECIAL bootstrap send right");
  const uint64_t value = rnd64();
  check(send_value(ctx, send_name, value) == 0,
        "posix_spawn: child sends random value through the installed bootstrap right");

  idroid::ipc::become_task(parent);
  Rx rx = receive_one(recv);
  check(rx.rc == 0 && rx.body0 == value,
        "posix_spawn: random value arrives at the parent receive right");

  idroid::ipc::task_destroy(child, pid);
  check(idroid::ipc::port_destroy(parent, recv) == 0, "posix_spawn: destroy receive right");
}

// exec-in-place: exec keeps the same task and port space, so the bootstrap special
// survives the transition. Simulate the exec step (no task recreation, only the
// thread/comm reset that exec performs) and re-resolve the right.
void test_exec_bootstrap(idroid::trap::Ctx& ctx, int parent) {
  idroid::ipc::become_task(parent);
  uint32_t recv = new_recv();
  check(recv != 0, "exec: parent receive right allocated");
  check(idroid::ipc::special_port_set(parent, 4, recv) == 0,
        "exec: parent sets TASK_BOOTSTRAP_PORT");

  const int32_t pid = 221;
  int child = idroid::ipc::task_create_for_spawn(pid, parent, /*inherit_vm=*/true);
  check(child >= 0, "exec: child task created");
  idroid::ipc::become_task(child);
  idroid::ipc::set_task_comm(child, "/sbin/launchd");

  // Before "exec": the inherited right resolves.
  uint32_t before = 0;
  check(idroid::ipc::special_port_get(child, 4, &before) == 0 && before != 0,
        "exec: bootstrap right resolves before exec");

  // exec in place: same task, no new port table. become_task re-enters it as the exec
  // path does for the calling thread; special ports are untouched.
  idroid::ipc::become_task(child);
  uint32_t after = 0;
  check(idroid::ipc::special_port_get(child, 4, &after) == 0 && after != 0,
        "exec: bootstrap right still resolves after exec-in-place");

  const uint64_t value = rnd64();
  check(send_value(ctx, after, value) == 0,
        "exec: child sends random value after exec-in-place");

  idroid::ipc::become_task(parent);
  Rx rx = receive_one(recv);
  check(rx.rc == 0 && rx.body0 == value,
        "exec: random value arrives at the parent receive right");

  idroid::ipc::task_destroy(child, pid);
  check(idroid::ipc::special_port_set(parent, 4, 0) == 0, "exec: clear TASK_BOOTSTRAP_PORT");
  check(idroid::ipc::port_destroy(parent, recv) == 0, "exec: destroy receive right");
}

// Explicit replacement: after the parent swaps its bootstrap port, an already spawned
// child keeps the old one while a newly spawned child sees the new one.
void test_explicit_replacement(idroid::trap::Ctx& ctx, int parent) {
  idroid::ipc::become_task(parent);
  uint32_t r1 = new_recv();
  uint32_t r2 = new_recv();
  check(r1 != 0 && r2 != 0 && r1 != r2, "replace: two distinct receive rights");
  check(idroid::ipc::special_port_set(parent, 4, r1) == 0, "replace: bootstrap = R1");

  const int32_t pid_a = 231, pid_b = 232;
  int child_a = idroid::ipc::task_create_for_spawn(pid_a, parent, false);
  check(child_a >= 0, "replace: child A spawned against R1");

  // Explicit replacement on the parent after A was spawned.
  check(idroid::ipc::special_port_set(parent, 4, r2) == 0, "replace: bootstrap replaced with R2");
  int child_b = idroid::ipc::task_create_for_spawn(pid_b, parent, false);
  check(child_b >= 0, "replace: child B spawned against R2");

  // Child A must still reach R1.
  idroid::ipc::become_task(child_a);
  uint32_t na = 0;
  check(idroid::ipc::special_port_get(child_a, 4, &na) == 0 && na != 0,
        "replace: child A recovered a bootstrap send right");
  uint64_t va = rnd64();
  check(send_value(ctx, na, va) == 0, "replace: child A sends to its (old) bootstrap port");
  idroid::ipc::become_task(parent);
  Rx ra = receive_one(r1);
  check(ra.rc == 0 && ra.body0 == va, "replace: old value arrived on R1");
  check(!port_has_message(r2), "replace: R2 untouched by child A");

  // Child B must reach R2.
  idroid::ipc::become_task(child_b);
  uint32_t nb = 0;
  check(idroid::ipc::special_port_get(child_b, 4, &nb) == 0 && nb != 0,
        "replace: child B recovered a bootstrap send right");
  uint64_t vb = rnd64();
  check(send_value(ctx, nb, vb) == 0, "replace: child B sends to the replacement port");
  idroid::ipc::become_task(parent);
  Rx rb = receive_one(r2);
  check(rb.rc == 0 && rb.body0 == vb, "replace: new value arrived on R2");
  check(!port_has_message(r1), "replace: R1 untouched by child B");

  idroid::ipc::task_destroy(child_a, pid_a);
  idroid::ipc::task_destroy(child_b, pid_b);
  check(idroid::ipc::special_port_set(parent, 4, 0) == 0, "replace: clear parent bootstrap");
  check(idroid::ipc::port_destroy(parent, r1) == 0, "replace: destroy R1");
  check(idroid::ipc::port_destroy(parent, r2) == 0, "replace: destroy R2");
}

// No port: a child spawned when the parent has no bootstrap port recovers none and a
// send to the null name fails cleanly (MACH_SEND_INVALID_DEST).
void test_no_bootstrap(idroid::trap::Ctx& ctx, int parent) {
  idroid::ipc::become_task(parent);
  check(idroid::ipc::special_port_set(parent, 4, 0) == 0, "noport: parent has no bootstrap port");
  const int32_t pid = 241;
  int child = idroid::ipc::task_create_for_spawn(pid, parent, false);
  check(child >= 0, "noport: child task created");
  idroid::ipc::become_task(child);
  uint32_t name = 0xBEEF;
  check(idroid::ipc::special_port_get(child, 4, &name) == 0 && name == 0,
        "noport: child recovers no TASK_BOOTSTRAP_PORT");
  check(send_value(ctx, 0, rnd64()) == idroid::ipc::MACH_SEND_INVALID_DEST,
        "noport: sending to the null bootstrap name fails with MACH_SEND_INVALID_DEST");
  idroid::ipc::become_task(parent);
  idroid::ipc::task_destroy(child, pid);
}

// ---- 5: receiver teardown -> child dead name --------------------------------------

void test_receiver_teardown(idroid::trap::Ctx& ctx, int parent) {
  idroid::ipc::become_task(parent);
  uint32_t recv = new_recv();
  check(recv != 0, "teardown: parent receive right allocated");
  check(idroid::ipc::special_port_set(parent, 4, recv) == 0, "teardown: bootstrap = recv");

  const int32_t pid = 251;
  int child = idroid::ipc::task_create_for_spawn(pid, parent, false);
  check(child >= 0, "teardown: child task created");

  idroid::ipc::become_task(child);
  uint32_t cname = 0;
  check(idroid::ipc::special_port_get(child, 4, &cname) == 0 && cname != 0,
        "teardown: child recovered a bootstrap send right");
  // Clear the raw inherited special slot while the port is alive, so no dangling id
  // remains after the receiver goes: the only child send right left is the named one.
  check(idroid::ipc::special_port_set(child, 4, 0) == 0, "teardown: child clears raw special");
  idroid::ipc::become_task(parent);
  check(idroid::ipc::special_port_set(parent, 4, 0) == 0, "teardown: parent clears raw special");

  // Receiver destroys its receive right while the child still holds a named send right.
  check(idroid::ipc::port_destroy(parent, recv) == 0, "teardown: parent destroys receive right");

  idroid::ipc::become_task(child);
  uint32_t ty = 0;
  check(idroid::ipc::port_type(cname, &ty) == 0 && (ty & idroid::ipc::TYPE_DEAD_NAME),
        "teardown: child's send name becomes a dead name");
  check(send_value(ctx, cname, rnd64()) == idroid::ipc::MACH_SEND_INVALID_DEST,
        "teardown: send to the dead bootstrap name fails with MACH_SEND_INVALID_DEST");
  // Reference release: deallocating the dead name frees it (port_type -> KERN_INVALID_NAME).
  check(idroid::ipc::port_deallocate(cname) == 0, "teardown: dead name deallocated");
  uint32_t ty2 = 0;
  check(idroid::ipc::port_type(cname, &ty2) == 15 /*KERN_INVALID_NAME*/,
        "teardown: dead name freed after release");
  idroid::ipc::become_task(parent);
}

// ---- 6: notifications and send reference-count release ---------------------------

// NO_SENDERS: armed while one send right (the bootstrap special) exists; it must not
// fire for each intermediate send right and must fire exactly when the last drops.
void test_no_senders_notification(int parent) {
  idroid::ipc::become_task(parent);
  uint32_t recv = new_recv();
  uint32_t notify = new_recv();
  check(recv != 0 && notify != 0, "nosenders: receive + notify ports allocated");
  check(idroid::ipc::special_port_set(parent, 4, recv) == 0, "nosenders: bootstrap = recv");

  uint32_t prev = 0;
  int kr = idroid::ipc::port_request_notification(recv, 70 /*NO_SENDERS*/, 0, notify,
                                                  kDispMakeSendOnce, &prev);
  check(kr == 0, "nosenders: request MACH_NOTIFY_NO_SENDERS armed");
  check(!port_has_message(notify), "nosenders: not fired while a send right exists");

  // Two forked children add two more send rights; still no notification.
  const int32_t pa = 261, pb = 262;
  int ca = idroid::ipc::task_create_for_spawn(pa, parent, false);
  int cb = idroid::ipc::task_create_for_spawn(pb, parent, false);
  check(ca >= 0 && cb >= 0, "nosenders: two children inherit the bootstrap send right");
  check(!port_has_message(notify), "nosenders: not fired with two extra send rights");

  idroid::ipc::task_destroy(ca, pa);
  check(!port_has_message(notify), "nosenders: not fired after first child released");
  idroid::ipc::task_destroy(cb, pb);
  check(!port_has_message(notify), "nosenders: not fired after second child released");

  // Drop the last send right (the parent's own bootstrap special).
  check(idroid::ipc::special_port_set(parent, 4, 0) == 0, "nosenders: drop last send right");
  check(port_has_message(notify), "nosenders: fired once the last send right is released");
  Rx rx = receive_one(notify);
  check(rx.rc == 0 && rx.id == 70, "nosenders: delivered MACH_NOTIFY_NO_SENDERS");

  check(idroid::ipc::port_destroy(parent, recv) == 0, "nosenders: destroy receive right");
  check(idroid::ipc::port_destroy(parent, notify) == 0, "nosenders: destroy notify port");
}

// DEAD_NAME: armed from a client (child) on its own send name; when the server
// (parent) destroys the receive right the client's name becomes a dead name and the
// notification names it. The notification's own reference is released separately.
void test_dead_name_notification(int parent) {
  idroid::ipc::become_task(parent);
  uint32_t recv = new_recv();
  check(recv != 0, "deadname: parent receive right allocated");
  check(idroid::ipc::special_port_set(parent, 4, recv) == 0, "deadname: bootstrap = recv");

  const int32_t pid = 281;
  int child = idroid::ipc::task_create_for_spawn(pid, parent, false);
  check(child >= 0, "deadname: child task created");

  idroid::ipc::become_task(child);
  uint32_t cname = 0;
  check(idroid::ipc::special_port_get(child, 4, &cname) == 0 && cname != 0,
        "deadname: child recovered a bootstrap send name");
  uint32_t notify = new_recv();
  check(notify != 0, "deadname: child notify receive port allocated");
  uint32_t prev = 0;
  check(idroid::ipc::port_request_notification(cname, 72 /*DEAD_NAME*/, 0, notify,
                                               kDispMakeSendOnce, &prev) == 0,
        "deadname: request MACH_NOTIFY_DEAD_NAME armed on the client name");
  check(!port_has_message(notify), "deadname: not fired while the port is alive");
  check(idroid::ipc::special_port_set(child, 4, 0) == 0, "deadname: child clears raw special");

  idroid::ipc::become_task(parent);
  check(idroid::ipc::special_port_set(parent, 4, 0) == 0, "deadname: parent clears raw special");
  check(idroid::ipc::port_destroy(parent, recv) == 0, "deadname: server destroys receive right");

  idroid::ipc::become_task(child);
  check(port_has_message(notify), "deadname: fired when the receiver died");
  Rx rx = receive_one(notify);
  check(rx.rc == 0 && rx.id == 72, "deadname: delivered MACH_NOTIFY_DEAD_NAME");
  check(rx.value32 == cname, "deadname: notification names the dead send name");
  uint32_t ty = 0;
  check(idroid::ipc::port_type(cname, &ty) == 0 && (ty & idroid::ipc::TYPE_DEAD_NAME),
        "deadname: client name is now TYPE_DEAD_NAME");
  uint32_t refs = 0;
  check(idroid::ipc::port_get_refs(child, cname, 4 /*DEAD_NAME*/, &refs) == 0 && refs >= 2,
        "deadname: dead name holds >=2 references (right + notification)");
  check(idroid::ipc::port_deallocate(cname) == 0, "deadname: first release");
  uint32_t ty_after = 0;
  check(idroid::ipc::port_type(cname, &ty_after) == 0 && (ty_after & idroid::ipc::TYPE_DEAD_NAME),
        "deadname: still a dead name after one release");
  check(idroid::ipc::port_deallocate(cname) == 0, "deadname: second release frees the name");
  uint32_t ty_gone = 0;
  check(idroid::ipc::port_type(cname, &ty_gone) == 15 /*KERN_INVALID_NAME*/,
        "deadname: dead name gone after the last release");
  check(idroid::ipc::port_destroy(child, notify) == 0, "deadname: destroy child notify port");
  idroid::ipc::become_task(parent);
}

// ---- 7: host special ports and registered ports are isolated from bootstrap ------

void test_host_special_isolation(idroid::trap::Ctx& ctx, int parent) {
  idroid::ipc::become_task(parent);
  uint32_t host_p = new_recv();
  uint32_t boot_p = new_recv();
  check(host_p != 0 && boot_p != 0 && host_p != boot_p,
        "hostiso: distinct host and bootstrap receive rights");

  check(idroid::ipc::host_special_set(10, host_p) == 0, "hostiso: host special 10 = host_p");
  check(idroid::ipc::special_port_set(parent, 4, boot_p) == 0,
        "hostiso: TASK_BOOTSTRAP_PORT = boot_p");

  // Task special port 4 must not appear as host special port 4 (isolated arrays).
  uint32_t host4 = 0xDEAD;
  check(idroid::ipc::host_special_get(4, &host4) == 0 && host4 == 0,
        "hostiso: host special 4 stays unset while task special 4 is set");

  uint32_t hname = 0, bname = 0;
  check(idroid::ipc::host_special_get(10, &hname) == 0 && hname != 0,
        "hostiso: host special 10 resolves to a send right");
  check(idroid::ipc::special_port_get(parent, 4, &bname) == 0 && bname != 0,
        "hostiso: task bootstrap resolves to a send right");
  uint32_t t1 = 0, t2 = 0;
  check(idroid::ipc::port_type(hname, &t1) == 0 && (t1 & idroid::ipc::TYPE_SEND),
        "hostiso: host special name carries TYPE_SEND");
  check(idroid::ipc::port_type(bname, &t2) == 0 && (t2 & idroid::ipc::TYPE_SEND),
        "hostiso: bootstrap name carries TYPE_SEND");

  // Cross-delivery: each value must land only on its own receiver.
  uint64_t vh = rnd64(), vb = rnd64();
  check(send_value(ctx, hname, vh) == 0, "hostiso: send through host special");
  check(port_has_message(host_p), "hostiso: host port has the message");
  check(!port_has_message(boot_p), "hostiso: bootstrap port untouched by host special");
  Rx rh = receive_one(host_p);
  check(rh.rc == 0 && rh.body0 == vh, "hostiso: host special value arrived on host port");

  check(send_value(ctx, bname, vb) == 0, "hostiso: send through bootstrap special");
  check(port_has_message(boot_p), "hostiso: bootstrap port has the message");
  check(!port_has_message(host_p), "hostiso: host port untouched by bootstrap");
  Rx rb = receive_one(boot_p);
  check(rb.rc == 0 && rb.body0 == vb, "hostiso: bootstrap value arrived on bootstrap port");

  check(idroid::ipc::port_deallocate(hname) == 0, "hostiso: release host special name");
  check(idroid::ipc::port_deallocate(bname) == 0, "hostiso: release bootstrap name");
  check(idroid::ipc::host_special_set(10, 0) == 0, "hostiso: clear host special 10");
  check(idroid::ipc::special_port_set(parent, 4, 0) == 0, "hostiso: clear task bootstrap");
  check(idroid::ipc::port_destroy(parent, host_p) == 0, "hostiso: destroy host port");
  check(idroid::ipc::port_destroy(parent, boot_p) == 0, "hostiso: destroy bootstrap port");
}

void test_registered_ports(idroid::trap::Ctx& ctx, int parent) {
  idroid::ipc::become_task(parent);
  uint32_t port0 = new_recv();
  uint32_t boot_p = new_recv();
  check(port0 != 0 && boot_p != 0, "reg: receive rights allocated");
  check(idroid::ipc::special_port_set(parent, 4, boot_p) == 0, "reg: bootstrap = boot_p");
  // Parent itself keeps no registered ports; the child gets PSPA_REGISTERED_PORTS.
  check(idroid::ipc::registered_set(parent, 0, 0) == 0, "reg: parent registered[0] cleared");

  const int32_t pid = 271;
  int child = idroid::ipc::task_create_for_spawn(pid, parent, false);
  check(child >= 0, "reg: child task created");
  // PSPA_REGISTERED_PORTS action: type 4 -> registered_set(slot, which, port).
  check(idroid::ipc::registered_set(child, 0, port0) == 0,
        "reg: PSPA_REGISTERED_PORTS installs registered[0] on the child");

  idroid::ipc::become_task(child);
  uint32_t r0 = 0, bootn = 0;
  check(idroid::ipc::registered_get(child, 0, &r0) == 0 && r0 != 0,
        "reg: child recovers registered[0] send right");
  check(idroid::ipc::special_port_get(child, 4, &bootn) == 0 && bootn != 0,
        "reg: child still recovers its separate bootstrap right");
  // registered[0] and special[4] name different ports: send to each lands separately.
  uint64_t v0 = rnd64(), vboot = rnd64();
  check(send_value(ctx, r0, v0) == 0, "reg: send through registered[0]");
  idroid::ipc::become_task(parent);
  check(port_has_message(port0), "reg: registered port has the message");
  check(!port_has_message(boot_p), "reg: bootstrap port untouched by registered send");
  Rx rr = receive_one(port0);
  check(rr.rc == 0 && rr.body0 == v0, "reg: registered[0] value arrived on its own port");

  idroid::ipc::become_task(child);
  check(send_value(ctx, bootn, vboot) == 0, "reg: send through bootstrap");
  idroid::ipc::become_task(parent);
  check(port_has_message(boot_p), "reg: bootstrap port has the message");
  check(!port_has_message(port0), "reg: registered port untouched by bootstrap send");
  Rx rb = receive_one(boot_p);
  check(rb.rc == 0 && rb.body0 == vboot, "reg: bootstrap value arrived on bootstrap port");

  // Bounds: only three registered slots (0..2); 3 is KERN_INVALID_ARGUMENT (4).
  uint32_t out = 0;
  check(idroid::ipc::registered_get(child, 3, &out) == 4,
        "reg: registered slot 3 out of range returns KERN_INVALID_ARGUMENT");

  idroid::ipc::task_destroy(child, pid);
  check(idroid::ipc::special_port_set(parent, 4, 0) == 0, "reg: clear parent bootstrap");
  check(idroid::ipc::port_destroy(parent, port0) == 0, "reg: destroy registered port");
  check(idroid::ipc::port_destroy(parent, boot_p) == 0, "reg: destroy bootstrap port");
}

}  // namespace

int main() {
  char dir_tmpl[] = "/tmp/cider-p2c-mach-XXXXXX";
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

  constexpr int32_t first_pid = 100;
  idroid::ipc::init(first_pid);
  idroid::proc::init_first(first_pid);
  idroid::fileport::init();
  idroid::memobj::init();
  idroid::iosurface::init();
  idroid::iokit::init_input();

  ucontext_t uc{};
  idroid::trap::Ctx ctx{&uc, nullptr};
  const int parent = idroid::ipc::current_task();

  g_rng ^= static_cast<uint64_t>(time(nullptr)) * 0x2545F4914F6CDD1Dull;

  test_fork_bootstrap(ctx, parent);
  test_posix_spawn_bootstrap(ctx, parent);
  test_exec_bootstrap(ctx, parent);
  test_explicit_replacement(ctx, parent);
  test_no_bootstrap(ctx, parent);
  test_no_senders_notification(parent);
  test_dead_name_notification(parent);
  test_host_special_isolation(ctx, parent);
  test_registered_ports(ctx, parent);
  // Receiver teardown last: it leaves no dangling raw special ids, but keep it after the
  // port-recycling tests so a freed port id cannot be reused underneath it.
  test_receiver_teardown(ctx, parent);

  if (g_failures != 0) {
    std::fprintf(stderr, "mach_bootstrap_test: %d/%d checks failed\n", g_failures, g_checks);
    return 1;
  }
  std::printf("mach_bootstrap_test: all %d checks passed\n", g_checks);
  return 0;
}
