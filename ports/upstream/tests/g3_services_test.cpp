// SPDX-License-Identifier: GPL-3.0-or-later
//
// K8 G3 independent service tests: drive the real upstream kernel service
// paths in an ordinary host context.
//
//   1. idroid::trap::bsd: getpid, invalid fd -> Darwin EBADF, sysctl length
//      probe and short-buffer ENOMEM (hw.pagesize / hw.machine via B3).
//   2. ipc::mach_msg -> mig::serve: MIG 202 host_page_size == 4096 and
//      MIG 206 host_get_clock_service returns a real clock port send right.
//   3. ipc::mach_msg -> mig::serve -> iokit::serve: MIG 205 host_get_io_main,
//      then 2827 io_registry_get_root_entry and 2810
//      io_registry_entry_get_name (root is "Root" with no device tree),
//      verifying port rights and release.
//   4. kevent: kqueue_create + pipe, EVFILT_READ reports readable data.

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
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
#include "mig.h"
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

// ---------------------------------------------------------------------------
// Mach message helpers (24-byte mach_msg_header_t followed by body).
// ---------------------------------------------------------------------------

struct MachHeader {
  uint32_t bits;
  uint32_t size;
  uint32_t remote;
  uint32_t local;
  uint32_t voucher;
  uint32_t id;
};

struct RpcResult {
  uint64_t send_rc = 0;
  uint64_t recv_rc = 0;
  uint8_t reply[1024] = {};
  uint32_t reply_size = 0;
};

constexpr uint32_t kMachSendMsg = 0x1;
constexpr uint32_t kMachRcvMsg = 0x2;
constexpr uint32_t kBitsComplex = 0x80000000u;
constexpr uint32_t kDispMoveSend = 17;
constexpr uint32_t kDispMakeSendOnce = 21;

// Sends a simple (no descriptors) message to a kernel-object port and receives
// the reply from reply_port.
RpcResult mach_rpc(idroid::trap::Ctx& ctx, uint32_t dest, uint32_t reply_port,
                   uint32_t id) {
  RpcResult res{};
  alignas(16) uint8_t buf[512] = {};
  MachHeader h{};
  h.bits = (kDispMakeSendOnce << 8) | kDispMoveSend;
  h.size = sizeof(MachHeader);
  h.remote = dest;
  h.local = reply_port;
  h.voucher = 0;
  h.id = id;
  std::memcpy(buf, &h, sizeof h);

  idroid::ipc::MsgArgs send{};
  send.options = kMachSendMsg;
  send.bits = h.bits;
  send.send_size = h.size;
  send.remote = dest;
  send.local = reply_port;
  send.voucher = 0;
  send.id = id;
  send.buf = reinterpret_cast<uint64_t>(buf);
  res.send_rc = idroid::ipc::mach_msg(ctx, send);
  if (res.send_rc != idroid::ipc::MACH_MSG_SUCCESS) return res;

  idroid::ipc::MsgArgs recv{};
  recv.options = kMachRcvMsg;
  recv.buf = reinterpret_cast<uint64_t>(res.reply);
  recv.rcv_size = sizeof res.reply;
  recv.rcv_name = reply_port;
  res.recv_rc = idroid::ipc::mach_msg(ctx, recv);
  if (res.recv_rc == idroid::ipc::MACH_MSG_SUCCESS) {
    MachHeader rh{};
    std::memcpy(&rh, res.reply, sizeof rh);
    res.reply_size = rh.size;
  }
  return res;
}

MachHeader reply_header(const RpcResult& r) {
  MachHeader h{};
  std::memcpy(&h, r.reply, sizeof h);
  return h;
}

// ---------------------------------------------------------------------------
// 1. BSD syscalls through idroid::trap::bsd.
// ---------------------------------------------------------------------------

void test_bsd(idroid::trap::Ctx& ctx) {
  // getpid -> upstream proc table, first_pid = 100.
  uint64_t a[8] = {};
  idroid::trap::Sys r = idroid::trap::bsd(ctx, idroid::gen::B_getpid, a);
  check(r.err == 0 && r.v0 == 100, "bsd getpid returns first_pid 100");

  // read(2) on an invalid fd -> Darwin EBADF (9).
  int bad_fd = 9001;
  if (fcntl(bad_fd, F_GETFD) != -1) {
    bad_fd = 65000;
  }
  char tiny[16] = {};
  uint64_t ra[8] = {static_cast<uint64_t>(bad_fd),
                    reinterpret_cast<uint64_t>(tiny), sizeof tiny};
  idroid::trap::Sys rr = idroid::trap::bsd(ctx, idroid::gen::B_read, ra);
  check(rr.err == idroid::darwin::EBADF_,
        "bsd read(invalid fd) returns Darwin EBADF");

  // sysctl(2) hw.pagesize: length probe, short buffer ENOMEM, full read 4096.
  int mib_ps[2] = {6 /*CTL_HW*/, 7 /*HW_PAGESIZE*/};
  uint64_t len = 0;
  uint64_t sa[8] = {reinterpret_cast<uint64_t>(mib_ps), 2, 0,
                    reinterpret_cast<uint64_t>(&len), 0, 0};
  idroid::trap::Sys sp = idroid::trap::bsd(ctx, idroid::gen::B_sysctl, sa);
  check(sp.err == 0 && (len == 4 || len == 8),
        "bsd sysctl hw.pagesize length probe succeeds");

  uint8_t small[8] = {};
  uint64_t cap = 1;
  uint64_t sa_short[8] = {reinterpret_cast<uint64_t>(mib_ps), 2,
                          reinterpret_cast<uint64_t>(small),
                          reinterpret_cast<uint64_t>(&cap), 0, 0};
  idroid::trap::Sys ss = idroid::trap::bsd(ctx, idroid::gen::B_sysctl, sa_short);
  check(ss.err == idroid::darwin::ENOMEM_,
        "bsd sysctl hw.pagesize short buffer returns Darwin ENOMEM");

  uint8_t out[32] = {};
  uint64_t cap_full = sizeof out;
  uint64_t sa_full[8] = {reinterpret_cast<uint64_t>(mib_ps), 2,
                         reinterpret_cast<uint64_t>(out),
                         reinterpret_cast<uint64_t>(&cap_full), 0, 0};
  idroid::trap::Sys sf = idroid::trap::bsd(ctx, idroid::gen::B_sysctl, sa_full);
  int32_t page_size = 0;
  std::memcpy(&page_size, out, sizeof page_size);
  check(sf.err == 0 && page_size == 4096,
        "bsd sysctl hw.pagesize full read is 4096");

  // sysctl(2) hw.machine: length probe, short buffer ENOMEM, full read "x86_64".
  int mib_mach[2] = {6 /*CTL_HW*/, 1 /*HW_MACHINE*/};
  uint64_t mlen = 0;
  uint64_t ma[8] = {reinterpret_cast<uint64_t>(mib_mach), 2, 0,
                    reinterpret_cast<uint64_t>(&mlen), 0, 0};
  idroid::trap::Sys mp = idroid::trap::bsd(ctx, idroid::gen::B_sysctl, ma);
  check(mp.err == 0 && mlen == 7, "bsd sysctl hw.machine length probe == 7");

  uint8_t msmall[8] = {};
  uint64_t mcap = 3;
  uint64_t ma_short[8] = {reinterpret_cast<uint64_t>(mib_mach), 2,
                          reinterpret_cast<uint64_t>(msmall),
                          reinterpret_cast<uint64_t>(&mcap), 0, 0};
  idroid::trap::Sys ms = idroid::trap::bsd(ctx, idroid::gen::B_sysctl, ma_short);
  check(ms.err == idroid::darwin::ENOMEM_,
        "bsd sysctl hw.machine short buffer returns Darwin ENOMEM");

  char mout[32] = {};
  uint64_t mcap_full = sizeof mout;
  uint64_t ma_full[8] = {reinterpret_cast<uint64_t>(mib_mach), 2,
                         reinterpret_cast<uint64_t>(mout),
                         reinterpret_cast<uint64_t>(&mcap_full), 0, 0};
  idroid::trap::Sys mf = idroid::trap::bsd(ctx, idroid::gen::B_sysctl, ma_full);
  check(mf.err == 0 && std::strcmp(mout, "x86_64") == 0,
        "bsd sysctl hw.machine full read is x86_64");
}

// ---------------------------------------------------------------------------
// 1b. sysctl KERN_PROC: kern.proc.all / .pid / .pgrp / .uid / .ruid.
//
// The Darwin `ps` reads the process table this way: `ps aux` and `ps -ef` walk
// kern.proc.all, one 648-byte x86_64 kinfo_proc per live process. These checks
// drive the real sysctl(2) path (idroid::trap::bsd -> idroid::trap::sysctl) over
// the shared process table, using the in-process test hooks to stand up a named
// process with known credentials.
// ---------------------------------------------------------------------------

void test_kern_proc(idroid::trap::Ctx& ctx, int32_t self_pid) {
  const int32_t kPid = 1234, kUid = 501, kGid = 20;
  const char* kPath = "/usr/sbin/foo";
  const int32_t placed =
      idroid::proc::test_emplace_process(kPid, self_pid, kUid, kGid, kPath);
  check(placed == kPid, "kern.proc: test process emplaced in the process table");

  constexpr int CTL_KERN = 1, KERN_PROC = 14;
  constexpr uint64_t kSize = 648;  // sizeof(struct kinfo_proc), LP64 x86_64

  auto capacity = [&](int* mib, unsigned n, uint64_t* out_len) {
    uint64_t a[8] = {reinterpret_cast<uint64_t>(mib), n, 0,
                     reinterpret_cast<uint64_t>(out_len), 0, 0};
    return idroid::trap::bsd(ctx, idroid::gen::B_sysctl, a);
  };
  auto read_into = [&](int* mib, unsigned n, void* buf, uint64_t* cap) {
    uint64_t a[8] = {reinterpret_cast<uint64_t>(mib), n,
                     reinterpret_cast<uint64_t>(buf),
                     reinterpret_cast<uint64_t>(cap), 0, 0};
    return idroid::trap::bsd(ctx, idroid::gen::B_sysctl, a);
  };

  // --- KERN_PROC_PID: capacity probe, full record, and the key field offsets ---
  {
    int mib[4] = {CTL_KERN, KERN_PROC, 1 /*KERN_PROC_PID*/, kPid};
    uint64_t len = 0;
    idroid::trap::Sys r = capacity(mib, 4, &len);
    check(r.err == 0 && len == kSize, "kern.proc.pid length probe == 648");

    uint8_t rec[kSize] = {};
    uint64_t cap = kSize;
    r = read_into(mib, 4, rec, &cap);
    int32_t p_pid = 0, e_ppid = 0;
    uint32_t e_uid = 0;
    std::memcpy(&p_pid, rec + 40, 4);    // extern_proc.p_pid
    std::memcpy(&e_ppid, rec + 560, 4);  // eproc.e_ppid
    std::memcpy(&e_uid, rec + 420, 4);   // eproc.e_ucred.cr_uid
    check(r.err == 0 && cap == kSize, "kern.proc.pid full read returns 648 bytes");
    check(p_pid == kPid, "kinfo_proc p_pid at offset 40");
    check(e_ppid == self_pid, "kinfo_proc e_ppid at offset 560");
    check(e_uid == static_cast<uint32_t>(kUid),
          "kinfo_proc e_ucred.cr_uid at offset 420");
    check(std::strcmp(reinterpret_cast<char*>(rec + 243), "foo") == 0,
          "kinfo_proc p_comm at offset 243 == executable name");
    check(rec[36] == 2, "kinfo_proc p_stat at offset 36 == SRUN");

    // A pid not in the table reads as no process: length 0.
    int mib_missing[4] = {CTL_KERN, KERN_PROC, 1, 999999};
    uint64_t mlen = 123;
    r = capacity(mib_missing, 4, &mlen);
    check(r.err == 0 && mlen == 0, "kern.proc.pid unknown pid -> length 0");
  }

  // --- KERN_PROC_ALL: capacity probe (whole records), full read, short buffer ENOMEM ---
  {
    int mib[3] = {CTL_KERN, KERN_PROC, 0 /*KERN_PROC_ALL*/};
    uint64_t len = 0;
    idroid::trap::Sys r = capacity(mib, 3, &len);
    check(r.err == 0 && len > 0 && len % kSize == 0,
          "kern.proc.all capacity probe is a whole number of 648-byte records");

    uint8_t buf[64 * 648] = {};
    uint64_t cap = sizeof buf;
    r = read_into(mib, 3, buf, &cap);
    int32_t first_pid = 0;
    std::memcpy(&first_pid, buf + 40, 4);
    check(r.err == 0 && cap >= kSize && cap % kSize == 0,
          "kern.proc.all full read returns whole records");
    check(first_pid == self_pid,
          "kern.proc.all lists at least the live self process");

    uint8_t tiny[600] = {};
    uint64_t small_cap = sizeof tiny;
    r = read_into(mib, 3, tiny, &small_cap);
    check(r.err == idroid::darwin::ENOMEM_,
          "kern.proc.all short buffer returns Darwin ENOMEM");

    // The classic BSD `ps` calls KERN_PROC_ALL with a trailing 0 in the MIB
    // ({CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0}, namelen 4): it must behave the
    // same as the 3-element form.
    int mib4[4] = {CTL_KERN, KERN_PROC, 0, 0};
    uint64_t len4 = 0;
    r = capacity(mib4, 4, &len4);
    check(r.err == 0 && len4 > 0 && len4 % kSize == 0,
          "kern.proc.all (namelen 4, classic ps form) capacity probe succeeds");
    uint64_t cap4 = sizeof buf;
    r = read_into(mib4, 4, buf, &cap4);
    int32_t first_pid4 = 0;
    std::memcpy(&first_pid4, buf + 40, 4);
    check(r.err == 0 && cap4 >= kSize && first_pid4 == self_pid,
          "kern.proc.all (namelen 4) lists the live self process");
  }

  // --- KERN_PROC_UID / RUID: self is uid 0 (root); an unused uid selects nothing ---
  {
    uint8_t buf[64 * 648] = {};
    int32_t p_pid = 0;

    int mib_uid[4] = {CTL_KERN, KERN_PROC, 5 /*KERN_PROC_UID*/, 0};
    uint64_t cap = sizeof buf;
    idroid::trap::Sys r = read_into(mib_uid, 4, buf, &cap);
    std::memcpy(&p_pid, buf + 40, 4);
    check(r.err == 0 && cap == kSize && p_pid == self_pid,
          "kern.proc.uid(0) selects the root self process");

    int mib_uid_none[4] = {CTL_KERN, KERN_PROC, 5, 4242};
    uint64_t ncap = sizeof buf;
    r = read_into(mib_uid_none, 4, buf, &ncap);
    check(r.err == 0 && ncap == 0, "kern.proc.uid(4242) selects nothing");

    int mib_ruid[4] = {CTL_KERN, KERN_PROC, 6 /*KERN_PROC_RUID*/, 0};
    uint64_t rcap = sizeof buf;
    r = read_into(mib_ruid, 4, buf, &rcap);
    std::memcpy(&p_pid, buf + 40, 4);
    check(r.err == 0 && rcap == kSize && p_pid == self_pid,
          "kern.proc.ruid(0) selects the root self process");
  }

  // --- KERN_PROC_PGRP: the self process's own group, then a group nobody is in ---
  {
    uint8_t buf[64 * 648] = {};
    int32_t p_pid = 0;

    int mib_pgrp[4] = {CTL_KERN, KERN_PROC, 2 /*KERN_PROC_PGRP*/, self_pid};
    uint64_t cap = sizeof buf;
    idroid::trap::Sys r = read_into(mib_pgrp, 4, buf, &cap);
    std::memcpy(&p_pid, buf + 40, 4);
    check(r.err == 0 && cap == kSize && p_pid == self_pid,
          "kern.proc.pgrp(self) selects the self process");

    int mib_pgrp_none[4] = {CTL_KERN, KERN_PROC, 2, 9999};
    uint64_t ncap = sizeof buf;
    r = read_into(mib_pgrp_none, 4, buf, &ncap);
    check(r.err == 0 && ncap == 0, "kern.proc.pgrp(9999) selects nothing");
  }

  // ikernel models untracked sessions and unknown selectors as empty
  // selections. The size probe still includes KERN_PROCSLOP. Supply space
  // for real records so an accidental unfiltered table cannot pass.
  for (int selector : {3 /* KERN_PROC_SESSION */, 99}) {
    int mib[4] = {CTL_KERN, KERN_PROC, selector, 0};
    uint64_t len = 777;
    const auto probe = capacity(mib, 4, &len);
    check(probe.err == 0 && len == 5 * kSize,
          "kern.proc empty selection estimates only five spare records");
    uint8_t buf[4 * kSize];
    std::memset(buf, 0xa5, sizeof buf);
    uint64_t cap = sizeof buf;
    const auto reply = read_into(mib, 4, buf, &cap);
    bool untouched = true;
    for (uint8_t byte : buf) untouched &= byte == 0xa5;
    check(reply.err == 0 && cap == 0 && untouched,
          "kern.proc empty selection never copies the process table");
  }
}

// ---------------------------------------------------------------------------
// 2/3. Mach IPC -> MIG -> IOKit.
// ---------------------------------------------------------------------------

void test_mig(idroid::trap::Ctx& ctx) {
  uint32_t host_port = 0;
  check(idroid::ipc::host_special_get(1 /*HOST_PORT*/, &host_port) == 0 &&
            host_port != 0,
        "host_special_get(HOST_PORT) returns a send right");

  uint32_t reply_port = idroid::ipc::port_allocate(1 /*RECEIVE*/);
  check(reply_port != 0, "reply port receive right allocated");

  // MIG 202 host_page_size -> 4096.
  {
    RpcResult r = mach_rpc(ctx, host_port, reply_port, 202);
    check(r.send_rc == 0 && r.recv_rc == 0, "MIG 202 mach_msg round trip");
    MachHeader h = reply_header(r);
    uint64_t ps = 0;
    if (r.reply_size >= 44) std::memcpy(&ps, r.reply + 36, sizeof ps);
    check(h.id == 302, "MIG 202 reply id == request id + 100");
    check(r.reply_size == 44 && ps == 4096,
          "MIG 202 host_page_size reply payload == 4096");
  }

  // MIG 206 host_get_clock_service -> real clock port send right.
  {
    RpcResult r = mach_rpc(ctx, host_port, reply_port, 206);
    check(r.send_rc == 0 && r.recv_rc == 0, "MIG 206 mach_msg round trip");
    MachHeader h = reply_header(r);
    uint32_t clock_name = 0;
    if (r.reply_size >= 40) std::memcpy(&clock_name, r.reply + 28, 4);
    check(h.id == 306 && (h.bits & kBitsComplex),
          "MIG 206 reply is complex with id 306");
    uint64_t data = 0;
    check(clock_name != 0 &&
              idroid::ipc::kobject_of(clock_name, &data) ==
                  idroid::mig::Kobj::kClock,
          "MIG 206 returns a real clock port send right");
    uint32_t ptype = 0;
    check(idroid::ipc::port_type(clock_name, &ptype) == 0 &&
              (ptype & idroid::ipc::TYPE_SEND),
          "MIG 206 clock port name carries TYPE_SEND");
    check(idroid::ipc::port_deallocate(clock_name) == 0,
          "MIG 206 clock port deallocate returns 0");
  }

  // MIG 205 host_get_io_main -> HOST_IO_MAIN_PORT send right.
  uint32_t io_main = 0;
  {
    RpcResult r = mach_rpc(ctx, host_port, reply_port, 205);
    check(r.send_rc == 0 && r.recv_rc == 0, "MIG 205 mach_msg round trip");
    if (r.reply_size >= 40) std::memcpy(&io_main, r.reply + 28, 4);
    check(io_main != 0 &&
              idroid::ipc::kobject_of(io_main) == idroid::mig::Kobj::kIoMain,
          "MIG 205 returns the HOST_IO_MAIN_PORT send right");
  }

  // MIG 2827 io_registry_get_root_entry -> IOKit Registry root object port.
  uint32_t root_entry = 0;
  {
    RpcResult r = mach_rpc(ctx, io_main, reply_port, 2827);
    check(r.send_rc == 0 && r.recv_rc == 0, "MIG 2827 mach_msg round trip");
    MachHeader h = reply_header(r);
    if (r.reply_size >= 40) std::memcpy(&root_entry, r.reply + 28, 4);
    check(h.id == 2927 && (h.bits & kBitsComplex),
          "MIG 2827 reply is complex with id 2927");
    uint64_t data = ~0ull;
    check(root_entry != 0 &&
              idroid::ipc::kobject_of(root_entry, &data) ==
                  idroid::mig::Kobj::kIoObject &&
              data == 0,
          "MIG 2827 returns the Registry root entry object port");
    uint32_t ptype = 0;
    check(idroid::ipc::port_type(root_entry, &ptype) == 0 &&
              (ptype & idroid::ipc::TYPE_SEND),
          "MIG 2827 root entry port carries TYPE_SEND");
  }

  // MIG 2810 io_registry_entry_get_name -> "Root" with no device tree.
  {
    RpcResult r = mach_rpc(ctx, root_entry, reply_port, 2810);
    check(r.send_rc == 0 && r.recv_rc == 0, "MIG 2810 mach_msg round trip");
    MachHeader h = reply_header(r);
    uint32_t str_len = 0;
    char name[32] = {};
    if (r.reply_size >= 48) {
      std::memcpy(&str_len, r.reply + 40, 4);
      uint32_t n = str_len < sizeof name ? str_len : sizeof name - 1;
      std::memcpy(name, r.reply + 44, n);
    }
    check(h.id == 2910 && std::strcmp(name, "Root") == 0 && str_len == 5,
          "MIG 2810 root entry name is Root");
  }

  // Release the root entry and main port send rights.
  check(idroid::ipc::port_deallocate(root_entry) == 0,
        "MIG 2827 root entry port deallocate returns 0");
  uint32_t ptype_after = 0;
  check(idroid::ipc::kobject_of(root_entry) == idroid::mig::Kobj::kNone ||
            idroid::ipc::port_type(root_entry, &ptype_after) != 0,
        "MIG 2827 root entry port right released");
  check(idroid::ipc::port_deallocate(io_main) == 0,
        "HOST_IO_MAIN_PORT deallocate returns 0");
  check(idroid::ipc::port_destroy(idroid::ipc::current_task(), reply_port) == 0,
        "reply port receive right destroyed");
}

// ---------------------------------------------------------------------------
// 4. kevent: kqueue + pipe readability.
// ---------------------------------------------------------------------------

struct Kevent32 {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
};
static_assert(sizeof(Kevent32) == 32, "Darwin struct kevent is 32 bytes");

void test_kevent(idroid::trap::Ctx& ctx) {
  idroid::trap::Sys kq = idroid::kevent::kqueue_create();
  check(kq.err == 0 && kq.v0 > 0, "kevent kqueue_create returns an fd");
  if (kq.err != 0) return;

  int pipefd[2] = {-1, -1};
  check(pipe(pipefd) == 0, "host pipe created");

  constexpr int16_t kEvfiltRead = -1;
  constexpr uint16_t kEvAdd = 0x1;
  Kevent32 change{};
  change.ident = static_cast<uint64_t>(pipefd[0]);
  change.filter = kEvfiltRead;
  change.flags = kEvAdd;
  uint64_t ka[6] = {kq.v0, reinterpret_cast<uint64_t>(&change), 1, 0, 0, 0};
  idroid::trap::Sys reg = idroid::kevent::kevent(ctx, 363, ka);
  check(reg.err == 0, "kevent EV_ADD EVFILT_READ succeeds");

  char byte = 'x';
  check(write(pipefd[1], &byte, 1) == 1, "pipe write one byte");

  Kevent32 events[4] = {};
  struct timespec timeout{2, 0};
  uint64_t kw[6] = {kq.v0, 0, 0, reinterpret_cast<uint64_t>(events), 4,
                    reinterpret_cast<uint64_t>(&timeout)};
  idroid::trap::Sys wait = idroid::kevent::kevent(ctx, 363, kw);
  check(wait.err == 0 && wait.v0 == 1, "kevent reports one readable event");
  check(events[0].ident == static_cast<uint64_t>(pipefd[0]) &&
            events[0].filter == kEvfiltRead && events[0].data >= 1,
        "kevent event identifies pipe read fd with data available");

  close(pipefd[0]);
  close(pipefd[1]);
}

}  // namespace

int main() {
  // Isolated writable host dirs: empty guest root (no IOKit registry.bin ->
  // "Root") and shm parent.
  char dir_tmpl[] = "/tmp/cider-g3-XXXXXX";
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

  test_bsd(ctx);
  test_kern_proc(ctx, first_pid);
  test_mig(ctx);
  test_kevent(ctx);

  if (g_failures != 0) {
    std::fprintf(stderr, "g3_services_test: %d/%d checks failed\n", g_failures,
                 g_checks);
    return 1;
  }
  std::printf("g3_services_test: all %d checks passed\n", g_checks);
  return 0;
}
