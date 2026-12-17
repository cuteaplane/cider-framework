// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B5(bridge) unit tests.
// Covers Darwin errno conversion, DarwinStat64 layout, rootfs escape
// prevention, virtual rootfs open/read/write/pread/writev/lseek/fstat64/
// stat64/lstat64/openat/close/fcntl/ioctl round-trips, mmap/mprotect/munmap,
// Machdep 0x3000003 TSD callback, Mach port/timebase traps, sysctl, csops,
// bsdthread_register and out-of-bounds EFAULT handling.

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

#include "api/trap.h"
#include "api/vm.h"
#include "bridge/darwin/darwin_abi.h"
#include "bridge/darwin/darwin_bridge.h"
#include "bridge/darwin/guest_memory_view.h"
#include "bridge/darwin/host_services.h"
#include "bridge/darwin/rootfs.h"
#include "host/linux/vm/layout.h"

namespace {

using cider::api::GuestRange;
using cider::api::MemoryProtection;
using cider::api::Reservation;
using cider::api::ReserveRequest;
using cider::api::SparseRegion;
using cider::api::TrapAction;
using cider::api::TrapClass;
using cider::api::TrapRequest;
using cider::api::TrapResult;
using cider::api::VmError;
using cider::api::VmStatus;
using cider::bridge::darwin::BridgeConfig;
using cider::bridge::darwin::BridgeDispatchResult;
using cider::bridge::darwin::BridgeDispatchStatus;
using cider::bridge::darwin::ClockCallbacks;
using cider::bridge::darwin::DarwinBridge;
using cider::bridge::darwin::DarwinIovec;
using cider::bridge::darwin::DarwinStat64;
using cider::bridge::darwin::DarwinTimespec;
using cider::bridge::darwin::FileCallbacks;
using cider::bridge::darwin::HostStat;
using cider::bridge::darwin::MachCallbacks;
using cider::bridge::darwin::PosixHostCallbacks;
using cider::bridge::darwin::ProcessCallbacks;
using cider::bridge::darwin::Rootfs;
using cider::bridge::darwin::SysctlCallbacks;
using cider::bridge::darwin::ThreadCallbacks;
using cider::host::linuxvm::GuestMemory;

int g_failures = 0;
int g_checks = 0;

#define CHECK(cond)                                                        \
  do {                                                                     \
    ++g_checks;                                                            \
    if (!(cond)) {                                                         \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      ++g_failures;                                                        \
    }                                                                      \
  } while (0)

#define CHECK_EQ(actual, expected)                                           \
  do {                                                                       \
    ++g_checks;                                                              \
    const auto _a = (actual);                                                \
    const auto _e = (expected);                                              \
    if (!(_a == _e)) {                                                       \
      std::fprintf(stderr, "FAIL %s:%d: %s == %s (got %lld, want %lld)\n",   \
                   __FILE__, __LINE__, #actual, #expected,                   \
                   static_cast<long long>(_a), static_cast<long long>(_e));  \
      ++g_failures;                                                          \
    }                                                                        \
  } while (0)

static_assert(cider::api::GuestMemory<GuestMemory>);
static_assert(sizeof(DarwinStat64) == 144);
static_assert(offsetof(DarwinStat64, ino) == 8);
static_assert(offsetof(DarwinStat64, size) == 96);
static_assert(offsetof(DarwinStat64, qspare) == 128);

struct TempTree {
  std::filesystem::path base;
  std::filesystem::path root;

  bool init() {
    char tmpl[] = "/tmp/cider-b5-XXXXXX";
    char* created = ::mkdtemp(tmpl);
    if (created == nullptr) {
      return false;
    }
    base = created;
    root = base / "root";
    std::error_code ec;
    std::filesystem::create_directory(root, ec);
    return !ec;
  }

  ~TempTree() {
    if (!base.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(base, ec);
    }
  }
};

bool write_host_file(const std::filesystem::path& path,
                     const std::string& content) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out) {
    return false;
  }
  out.write(content.data(), static_cast<std::streamsize>(content.size()));
  return out.good();
}

std::string read_host_file(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return {};
  }
  return std::string((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
}

struct TestMemory {
  static constexpr uint64_t kScratch = 0x100000000ull;  // 4 GiB
  static constexpr uint64_t kPages = 4;
  static constexpr uint64_t kSize = kPages * 4096ull;

  GuestMemory memory;
  uint64_t base = kScratch;

  bool init(uint64_t scratch_base = kScratch) {
    base = scratch_base;
    ReserveRequest request{};
    request.contract_version = cider::api::kVmContractVersion;
    request.flags = cider::api::kReserveFlagFixedNoreplace |
                    cider::api::kReserveFlagAnonymous |
                    cider::api::kReserveFlagZeroFill;
    request.protection = MemoryProtection::read | MemoryProtection::write |
                         MemoryProtection::execute;
    request.alignment = 4096;
    request.range = GuestRange{base, base + kSize};
    Reservation reservation{};
    VmError error{};
    return memory.reserve_exact(request, reservation, error) == VmStatus::ok;
  }

  uint64_t addr(uint64_t offset = 0) const { return base + offset; }
};

bool guest_write(GuestMemory& memory, uint64_t address, const void* data,
                 size_t length) {
  VmError error{};
  return memory.copy_out(address, data, length, error) == VmStatus::ok;
}

bool guest_write_str(GuestMemory& memory, uint64_t address,
                     const char* text) {
  return guest_write(memory, address, text, std::strlen(text) + 1);
}

std::vector<uint8_t> guest_read(GuestMemory& memory, uint64_t address,
                                size_t length) {
  std::vector<uint8_t> out(length, 0);
  VmError error{};
  if (memory.copy_in(out.data(), address, length, error) != VmStatus::ok) {
    return out;  // zero-filled; callers also verify VmStatus separately
  }
  return out;
}

bool guest_read_u32(GuestMemory& memory, uint64_t address, uint32_t& out) {
  VmError error{};
  return memory.copy_in(&out, address, sizeof(out), error) == VmStatus::ok;
}

bool guest_write_u64(GuestMemory& memory, uint64_t address, uint64_t value) {
  VmError error{};
  return memory.copy_out(address, &value, sizeof(value), error) == VmStatus::ok;
}

bool guest_read_u64(GuestMemory& memory, uint64_t address, uint64_t& out) {
  VmError error{};
  return memory.copy_in(&out, address, sizeof(out), error) == VmStatus::ok;
}

TrapRequest make_bsd(uint32_t call_number,
                     std::initializer_list<uint64_t> args = {},
                     uint8_t mask = 0x3f) {
  TrapRequest request{};
  request.contract_version = cider::api::kTrapContractVersion;
  request.trap_class = TrapClass::bsd;
  request.raw_call_number =
      cider::bridge::darwin::darwin_syscall(cider::bridge::darwin::kSyscallClassBsd,
                                            call_number);
  request.call_number = call_number;
  request.valid_arg_mask = mask;
  size_t index = 0;
  for (uint64_t value : args) {
    if (index < request.args.size()) {
      request.args[index++] = value;
    }
  }
  return request;
}

TrapRequest make_mach(uint32_t call_number,
                      std::initializer_list<uint64_t> args = {},
                      uint8_t mask = 0x3f) {
  TrapRequest request{};
  request.contract_version = cider::api::kTrapContractVersion;
  request.trap_class = TrapClass::mach;
  request.raw_call_number =
      cider::bridge::darwin::darwin_syscall(cider::bridge::darwin::kSyscallClassMach,
                                            call_number);
  request.call_number = call_number;
  request.valid_arg_mask = mask;
  size_t index = 0;
  for (uint64_t value : args) {
    if (index < request.args.size()) {
      request.args[index++] = value;
    }
  }
  return request;
}

TrapRequest make_machdep(uint32_t raw_number, uint32_t call_number,
                         std::initializer_list<uint64_t> args = {},
                         uint8_t mask = 0x3f) {
  TrapRequest request{};
  request.contract_version = cider::api::kTrapContractVersion;
  request.trap_class = TrapClass::machdep;
  request.raw_call_number = raw_number;
  request.call_number = call_number;
  request.valid_arg_mask = mask;
  size_t index = 0;
  for (uint64_t value : args) {
    if (index < request.args.size()) {
      request.args[index++] = value;
    }
  }
  return request;
}

bool is_bsd_ok(const BridgeDispatchResult& result) {
  return result.status == BridgeDispatchStatus::ok &&
         result.trap.contract_version == cider::api::kTrapContractVersion &&
         result.trap.action == TrapAction::Return && result.trap.carry == 0;
}

bool is_bsd_fail(const BridgeDispatchResult& result, int32_t err) {
  return result.status == BridgeDispatchStatus::ok &&
         result.trap.contract_version == cider::api::kTrapContractVersion &&
         result.trap.action == TrapAction::Return && result.trap.carry == 1 &&
         (result.trap.flags & cider::api::kTrapResultFlagErrnoValid) != 0 &&
         result.trap.errno_value == err;
}

BridgeConfig posix_config(const char* root, const char* cwd = "/") {
  BridgeConfig config{};
  config.host_root = root;
  config.guest_cwd = cwd;
  config.process = PosixHostCallbacks::process();
  config.file = PosixHostCallbacks::file();
  config.clock = PosixHostCallbacks::clock();
  return config;
}

// ---------------------------------------------------------------------------
// 1. ABI, errno conversion and DarwinStat64 layout/fields.
// ---------------------------------------------------------------------------
void test_abi_and_errno() {
  using namespace cider::bridge::darwin;

  CHECK_EQ(sizeof(DarwinTimespec), 16);
  CHECK_EQ(sizeof(DarwinStat64), 144);
  CHECK_EQ(sizeof(DarwinIovec), 16);
  CHECK_EQ(offsetof(DarwinStat64, dev), 0u);
  CHECK_EQ(offsetof(DarwinStat64, mode), 4u);
  CHECK_EQ(offsetof(DarwinStat64, nlink), 6u);
  CHECK_EQ(offsetof(DarwinStat64, ino), 8u);
  CHECK_EQ(offsetof(DarwinStat64, uid), 16u);
  CHECK_EQ(offsetof(DarwinStat64, gid), 20u);
  CHECK_EQ(offsetof(DarwinStat64, rdev), 24u);
  CHECK_EQ(offsetof(DarwinStat64, atime), 32u);
  CHECK_EQ(offsetof(DarwinStat64, mtime), 48u);
  CHECK_EQ(offsetof(DarwinStat64, ctime), 64u);
  CHECK_EQ(offsetof(DarwinStat64, birthtime), 80u);
  CHECK_EQ(offsetof(DarwinStat64, size), 96u);
  CHECK_EQ(offsetof(DarwinStat64, blocks), 104u);
  CHECK_EQ(offsetof(DarwinStat64, blksize), 112u);
  CHECK_EQ(offsetof(DarwinStat64, flags), 116u);
  CHECK_EQ(offsetof(DarwinStat64, gen), 120u);
  CHECK_EQ(offsetof(DarwinStat64, lspare), 124u);
  CHECK_EQ(offsetof(DarwinStat64, qspare), 128u);

  // Exact Darwin errno values called out by the contract and upstream table.
  CHECK_EQ(darwin_errno_from_linux(0), 0);
  CHECK_EQ(darwin_errno_from_linux(EPERM), 1);
  CHECK_EQ(darwin_errno_from_linux(ENOENT), 2);
  CHECK_EQ(darwin_errno_from_linux(EBADF), 9);
  CHECK_EQ(darwin_errno_from_linux(ENOMEM), 12);
  CHECK_EQ(darwin_errno_from_linux(EACCES), 13);
  CHECK_EQ(darwin_errno_from_linux(EFAULT), 14);
  CHECK_EQ(darwin_errno_from_linux(EEXIST), 17);
  CHECK_EQ(darwin_errno_from_linux(ENOTDIR), 20);
  CHECK_EQ(darwin_errno_from_linux(EINVAL), 22);
  CHECK_EQ(darwin_errno_from_linux(ENOTTY), 25);
  CHECK_EQ(darwin_errno_from_linux(ENOSPC), 28);
  CHECK_EQ(darwin_errno_from_linux(EPIPE), 32);
  CHECK_EQ(darwin_errno_from_linux(ERANGE), 34);
  CHECK_EQ(darwin_errno_from_linux(EAGAIN), 35);
  CHECK_EQ(darwin_errno_from_linux(EDEADLK), 11);
  CHECK_EQ(darwin_errno_from_linux(ENAMETOOLONG), 63);
  CHECK_EQ(darwin_errno_from_linux(ENOTEMPTY), 66);
  CHECK_EQ(darwin_errno_from_linux(ELOOP), 62);
  CHECK_EQ(darwin_errno_from_linux(ENOSYS), 78);
  CHECK_EQ(darwin_errno_from_linux(EOVERFLOW), 84);
  CHECK_EQ(darwin_errno_from_linux(EILSEQ), 92);
  CHECK_EQ(darwin_errno_from_linux(ENODATA), 93);
  CHECK_EQ(darwin_errno_from_linux(ETIME), 101);
  CHECK_EQ(darwin_errno_from_linux(999999), 5);

  // The Linux EAGAIN/EDEADLK numbers 11/35 swap against Darwin.
  CHECK_EQ(darwin_errno_from_linux(11), 35);
  CHECK_EQ(darwin_errno_from_linux(35), 11);
  CHECK_EQ(linux_errno_from_darwin(35), static_cast<int32_t>(EAGAIN));
  CHECK_EQ(linux_errno_from_darwin(11), static_cast<int32_t>(EDEADLK));

  struct ErrPair {
    int linux_errno;
    int32_t darwin_errno;
  };
  const ErrPair pairs[] = {
      {EPERM, 1},        {ENOENT, 2},       {EINTR, 4},
      {EIO, 5},          {EBADF, 9},        {ECHILD, 10},
      {ENOMEM, 12},      {EACCES, 13},      {EFAULT, 14},
      {EBUSY, 16},       {EEXIST, 17},      {ENOTDIR, 20},
      {EISDIR, 21},      {EINVAL, 22},      {ENOTTY, 25},
      {ESPIPE, 29},      {EROFS, 30},       {EPIPE, 32},
      {ERANGE, 34},      {EAGAIN, 35},      {EDEADLK, 11},
      {ENAMETOOLONG, 63},{ELOOP, 62},       {ENOTEMPTY, 66},
      {ENOSYS, 78},      {EOVERFLOW, 84},   {ECANCELED, 89},
      {EILSEQ, 92},      {ENODATA, 93},     {EBADMSG, 94},
      {EPROTO, 100},     {ETIME, 101},      {EOWNERDEAD, 105},
  };
  for (const ErrPair& pair : pairs) {
    CHECK_EQ(darwin_errno_from_linux(pair.linux_errno), pair.darwin_errno);
    CHECK_EQ(linux_errno_from_darwin(pair.darwin_errno), pair.linux_errno);
  }
  CHECK_EQ(linux_errno_from_darwin(0), 0);
  CHECK_EQ(linux_errno_from_darwin(999999), static_cast<int32_t>(EIO));

  // dev_t major/minor encoding.
  CHECK_EQ(dev_from_linux((8ull << 8) | 1ull), static_cast<int32_t>((8 << 24) | 1));
  CHECK_EQ(dev_from_linux((0x34ull << 8) | 0x5aull),
           static_cast<int32_t>((0x34 << 24) | 0x5a));
  CHECK_EQ(dev_from_linux(0x301245ull),
           static_cast<int32_t>((0x12 << 24) | 0x345));

  // stat translation.
  HostStat hs{};
  hs.dev = (8ull << 8) | 1ull;
  hs.ino = 0x1122334455667788ull;
  hs.mode = 0100644;
  hs.nlink = 3;
  hs.uid = 1000;
  hs.gid = 1001;
  hs.rdev = (8ull << 8) | 1ull;
  hs.size = 12345;
  hs.blocks = 24;
  hs.blksize = 4096;
  hs.atime_sec = 111;
  hs.atime_nsec = 112;
  hs.mtime_sec = 221;
  hs.mtime_nsec = 222;
  hs.ctime_sec = 331;
  hs.ctime_nsec = 332;
  hs.flags = 0x80;
  DarwinStat64 ds{};
  darwin_stat64_from_host(hs, ds);
  CHECK_EQ(ds.dev, dev_from_linux(hs.dev));
  CHECK_EQ(ds.dev, static_cast<int32_t>((8 << 24) | 1));
  CHECK_EQ(ds.mode, 0100644);
  CHECK_EQ(ds.nlink, 3);
  CHECK_EQ(ds.ino, 0x1122334455667788ull);
  CHECK_EQ(ds.uid, 1000u);
  CHECK_EQ(ds.gid, 1001u);
  CHECK_EQ(ds.rdev, dev_from_linux(hs.rdev));
  CHECK_EQ(ds.atime.sec, 111);
  CHECK_EQ(ds.atime.nsec, 112);
  CHECK_EQ(ds.mtime.sec, 221);
  CHECK_EQ(ds.mtime.nsec, 222);
  CHECK_EQ(ds.ctime.sec, 331);
  CHECK_EQ(ds.ctime.nsec, 332);
  CHECK_EQ(ds.birthtime.sec, 331);
  CHECK_EQ(ds.birthtime.nsec, 332);
  CHECK_EQ(ds.size, 12345);
  CHECK_EQ(ds.blocks, 24);
  CHECK_EQ(ds.blksize, 4096);
  CHECK_EQ(ds.flags, 0x80u);
  CHECK_EQ(ds.gen, 0u);
  CHECK_EQ(ds.lspare, 0);
  CHECK_EQ(ds.qspare[0], 0);
  CHECK_EQ(ds.qspare[1], 0);

  hs.has_birthtime = true;
  hs.birthtime_sec = 441;
  hs.birthtime_nsec = 442;
  DarwinStat64 ds2{};
  darwin_stat64_from_host(hs, ds2);
  CHECK_EQ(ds2.birthtime.sec, 441);
  CHECK_EQ(ds2.birthtime.nsec, 442);

  // open flag translation round-trips.
  const int32_t darwin_flags = kDarwinO_RDWR | kDarwinO_CREAT | kDarwinO_TRUNC |
                               kDarwinO_APPEND | kDarwinO_NONBLOCK |
                               kDarwinO_CLOEXEC;
  const int32_t linux_flags = darwin_open_flags_to_linux(darwin_flags);
  CHECK_EQ(linux_flags & O_ACCMODE, O_RDWR);
  CHECK((linux_flags & O_CREAT) != 0);
  CHECK((linux_flags & O_TRUNC) != 0);
  CHECK((linux_flags & O_APPEND) != 0);
  CHECK((linux_flags & O_NONBLOCK) != 0);
  CHECK((linux_flags & O_CLOEXEC) != 0);
  CHECK_EQ(darwin_open_flags_from_linux(linux_flags),
           kDarwinO_RDWR | kDarwinO_APPEND | kDarwinO_NONBLOCK |
               kDarwinO_CLOEXEC);
  CHECK_EQ(darwin_syscall(kSyscallClassBsd, kBsdWrite), 0x02000004u);
  CHECK_EQ(darwin_syscall(kSyscallClassMach, kMachReplyPort), 0x0100001Au);
  CHECK_EQ(kRawMachdepThreadFastSetCthreadSelf, 0x3000003u);
}

// ---------------------------------------------------------------------------
// 2. Rootfs path normalization and escape prevention.
// ---------------------------------------------------------------------------
void test_rootfs_paths() {
  using namespace cider::bridge::darwin;

  TempTree tree;
  CHECK(tree.init());
  const std::string root = tree.root.string();

  Rootfs rootfs;
  CHECK(rootfs.init((root + "/").c_str()));
  CHECK(std::strcmp(rootfs.host_root(), root.c_str()) == 0);

  Rootfs bad;
  CHECK(!bad.init("relative/path"));

  char out[kDarwinPathMax] = {};
  CHECK_EQ(Rootfs::normalize_guest_path("/", "/", out, sizeof(out)), 0);
  CHECK_EQ(std::strcmp(out, "/"), 0);
  CHECK_EQ(Rootfs::normalize_guest_path("/", "/sub/../file", out,
                                        sizeof(out)), 0);
  CHECK_EQ(std::strcmp(out, "/file"), 0);
  CHECK_EQ(Rootfs::normalize_guest_path("/", "/a/b/../../c", out,
                                        sizeof(out)), 0);
  CHECK_EQ(std::strcmp(out, "/c"), 0);
  CHECK_EQ(Rootfs::normalize_guest_path("/sub", "nested.txt", out,
                                        sizeof(out)), 0);
  CHECK_EQ(std::strcmp(out, "/sub/nested.txt"), 0);
  CHECK_EQ(Rootfs::normalize_guest_path("/sub", "../x", out, sizeof(out)), 0);
  CHECK_EQ(std::strcmp(out, "/x"), 0);
  CHECK_EQ(Rootfs::normalize_guest_path("/", "../outside", out, sizeof(out)),
           kDarwinEACCES);
  CHECK_EQ(Rootfs::normalize_guest_path("/", "/../../etc/passwd", out,
                                        sizeof(out)), kDarwinEACCES);
  CHECK_EQ(Rootfs::normalize_guest_path("/sub", "../../x", out,
                                        sizeof(out)), kDarwinEACCES);
  CHECK_EQ(Rootfs::normalize_guest_path("/", "", out, sizeof(out)),
           kDarwinENOENT);
  CHECK_EQ(Rootfs::normalize_guest_path("/", nullptr, out, sizeof(out)),
           kDarwinEFAULT);

  std::string long_path(1024, 'a');
  CHECK_EQ(Rootfs::normalize_guest_path("/", long_path.c_str(), out,
                                        sizeof(out)), kDarwinENAMETOOLONG);

  char host[kDarwinHostPathMax] = {};
  CHECK_EQ(rootfs.resolve_host_path("/", "/hello.txt", host, sizeof(host)), 0);
  CHECK_EQ(std::strcmp(host, (root + "/hello.txt").c_str()), 0);
  CHECK_EQ(rootfs.resolve_host_path("/", "/", host, sizeof(host)), 0);
  CHECK_EQ(std::strcmp(host, root.c_str()), 0);
  CHECK_EQ(rootfs.resolve_host_path("/", "sub/../hello.txt", host,
                                    sizeof(host)), 0);
  CHECK_EQ(std::strcmp(host, (root + "/hello.txt").c_str()), 0);
  CHECK(rootfs.resolve_host_path("/", "/../outside", host, sizeof(host)) ==
        kDarwinEACCES);

  char guest[kDarwinPathMax] = {};
  CHECK_EQ(rootfs.guest_path_from_host((root + "/a/b").c_str(), guest,
                                       sizeof(guest)), 0);
  CHECK_EQ(std::strcmp(guest, "/a/b"), 0);
  CHECK_EQ(rootfs.guest_path_from_host(root.c_str(), guest, sizeof(guest)), 0);
  CHECK_EQ(std::strcmp(guest, "/"), 0);
  CHECK(rootfs.guest_path_from_host((root + "2/a").c_str(), guest,
                                    sizeof(guest)) == kDarwinEACCES);
  CHECK(rootfs.guest_path_from_host("/etc/passwd", guest, sizeof(guest)) ==
        kDarwinEACCES);
}

// ---------------------------------------------------------------------------
// 3. Process/credential callbacks.
// ---------------------------------------------------------------------------
struct ProcessTestCtx {
  int total_calls = 0;
};

int32_t proc_pid_cb(void* ctx) {
  static_cast<ProcessTestCtx*>(ctx)->total_calls++;
  return 4242;
}
int32_t proc_ppid_cb(void* ctx) {
  static_cast<ProcessTestCtx*>(ctx)->total_calls++;
  return 17;
}
uint32_t proc_uid_cb(void* ctx) {
  static_cast<ProcessTestCtx*>(ctx)->total_calls++;
  return 1000;
}
uint32_t proc_euid_cb(void* ctx) {
  static_cast<ProcessTestCtx*>(ctx)->total_calls++;
  return 501;
}
uint32_t proc_gid_cb(void* ctx) {
  static_cast<ProcessTestCtx*>(ctx)->total_calls++;
  return 20;
}
uint32_t proc_egid_cb(void* ctx) {
  static_cast<ProcessTestCtx*>(ctx)->total_calls++;
  return 21;
}
int proc_issetugid_cb(void* ctx) {
  static_cast<ProcessTestCtx*>(ctx)->total_calls++;
  return 1;
}

void test_process_callbacks() {
  using namespace cider::bridge::darwin;
  TestMemory tm;
  CHECK(tm.init());

  ProcessTestCtx pctx{};
  ProcessCallbacks pc{};
  pc.context = &pctx;
  pc.getpid = &proc_pid_cb;
  pc.getppid = &proc_ppid_cb;
  pc.getuid = &proc_uid_cb;
  pc.geteuid = &proc_euid_cb;
  pc.getgid = &proc_gid_cb;
  pc.getegid = &proc_egid_cb;
  pc.issetugid = &proc_issetugid_cb;

  BridgeConfig cfg{};
  cfg.host_root = "/";
  cfg.process = pc;
  DarwinBridge bridge(make_guest_memory_view(tm.memory), cfg);

  struct Call {
    uint32_t number;
    uint64_t expected;
  };
  const Call calls[] = {
      {kBsdGetpid, 4242}, {kBsdGetppid, 17}, {kBsdGetuid, 1000},
      {kBsdGeteuid, 501}, {kBsdGetgid, 20}, {kBsdGetegid, 21},
      {kBsdIssetugid, 1},
  };
  for (const Call& call : calls) {
    const BridgeDispatchResult r = bridge.dispatch(make_bsd(call.number));
    CHECK(is_bsd_ok(r));
    CHECK_EQ(r.trap.v0, call.expected);
  }
  CHECK_EQ(pctx.total_calls, 7);
}

// ---------------------------------------------------------------------------
// 4. Virtual rootfs file round-trip.
// ---------------------------------------------------------------------------
void test_file_roundtrip() {
  using namespace cider::bridge::darwin;

  TempTree tree;
  CHECK(tree.init());
  const std::string content = "Hello, Cider CLI!\n";
  CHECK(write_host_file(tree.root / "hello.txt", content));
  CHECK(write_host_file(tree.base / "outside.txt", "SECRET"));
  std::error_code ec;
  std::filesystem::create_directory(tree.root / "sub", ec);
  CHECK(!ec);
  CHECK(::symlink("hello.txt", (tree.root / "link.txt").c_str()) == 0);
  const std::string outside_abs = (tree.base / "outside.txt").string();
  CHECK(::symlink(outside_abs.c_str(), (tree.root / "escape_abs").c_str()) == 0);
  CHECK(::symlink("../outside.txt", (tree.root / "escape_rel").c_str()) == 0);
  const std::string outside_created_abs =
      (tree.base / "OUTSIDE_CREATED").string();
  CHECK(::symlink(outside_created_abs.c_str(),
                  (tree.root / "dangling_abs").c_str()) == 0);
  CHECK(::symlink("../OUTSIDE_REL_CREATED",
                  (tree.root / "dangling_rel").c_str()) == 0);
  CHECK(::symlink("inside_missing_target",
                  (tree.root / "dangling_inside").c_str()) == 0);

  TestMemory tm;
  CHECK(tm.init());
  GuestMemory& mem = tm.memory;
  BridgeConfig cfg = posix_config(tree.root.c_str(), "/");
  DarwinBridge bridge(make_guest_memory_view(mem), cfg);

  const uint64_t p_hello = tm.addr(0x000);
  const uint64_t p_missing = tm.addr(0x100);
  const uint64_t p_escape = tm.addr(0x200);
  const uint64_t p_sub = tm.addr(0x300);
  const uint64_t p_nested = tm.addr(0x400);
  const uint64_t p_parent = tm.addr(0x500);
  const uint64_t p_escape2 = tm.addr(0x600);
  const uint64_t p_link = tm.addr(0x800);
  const uint64_t p_escape_abs = tm.addr(0x820);
  const uint64_t p_escape_rel = tm.addr(0x840);
  const uint64_t p_dangling_abs = tm.addr(0x860);
  const uint64_t p_dangling_rel = tm.addr(0x890);
  const uint64_t p_dangling_inside = tm.addr(0x8c0);
  const uint64_t buf_a = tm.addr(0x1000);
  const uint64_t buf_b = tm.addr(0x1500);
  const uint64_t stat_a = tm.addr(0x3000);
  const uint64_t misc = tm.addr(0x3400);
  CHECK(guest_write_str(mem, p_hello, "/hello.txt"));
  CHECK(guest_write_str(mem, p_missing, "/missing"));
  CHECK(guest_write_str(mem, p_escape, "/../outside.txt"));
  CHECK(guest_write_str(mem, p_sub, "/sub"));
  CHECK(guest_write_str(mem, p_nested, "nested.txt"));
  CHECK(guest_write_str(mem, p_parent, "../hello.txt"));
  CHECK(guest_write_str(mem, p_escape2, "../../outside.txt"));
  CHECK(guest_write_str(mem, p_link, "/link.txt"));
  CHECK(guest_write_str(mem, p_escape_abs, "/escape_abs"));
  CHECK(guest_write_str(mem, p_escape_rel, "/escape_rel"));
  CHECK(guest_write_str(mem, p_dangling_abs, "/dangling_abs"));
  CHECK(guest_write_str(mem, p_dangling_rel, "/dangling_rel"));
  CHECK(guest_write_str(mem, p_dangling_inside, "/dangling_inside"));

  // open /hello.txt O_RDWR
  BridgeDispatchResult r =
      bridge.dispatch(make_bsd(kBsdOpen, {p_hello, kDarwinO_RDWR, 0}));
  CHECK(is_bsd_ok(r));
  const int fd = static_cast<int>(r.trap.v0);
  CHECK(fd >= 0);

  // fstat64
  r = bridge.dispatch(make_bsd(kBsdFstat64, {static_cast<uint64_t>(fd), stat_a}));
  CHECK(is_bsd_ok(r));
  DarwinStat64 ds{};
  {
    VmError err{};
    CHECK(mem.copy_in(&ds, stat_a, sizeof(ds), err) == VmStatus::ok);
  }
  CHECK_EQ(ds.size, static_cast<int64_t>(content.size()));
  CHECK(S_ISREG(ds.mode));
  CHECK(ds.ino != 0);
  CHECK(ds.blksize > 0);
  CHECK(ds.nlink >= 1);

  // lseek
  r = bridge.dispatch(make_bsd(kBsdLseek, {static_cast<uint64_t>(fd), 5,
                                           kDarwinSeekSet}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 5u);
  r = bridge.dispatch(make_bsd(kBsdLseek, {static_cast<uint64_t>(fd), 0,
                                           kDarwinSeekEnd}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, content.size());
  r = bridge.dispatch(make_bsd(kBsdLseek, {static_cast<uint64_t>(fd), 0,
                                           kDarwinSeekSet}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 0u);

  // read
  r = bridge.dispatch(make_bsd(
      kBsdRead, {static_cast<uint64_t>(fd), buf_a, content.size()}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, content.size());
  {
    const std::vector<uint8_t> bytes = guest_read(mem, buf_a, content.size());
    CHECK(bytes.size() == content.size());
    CHECK(std::memcmp(bytes.data(), content.data(), content.size()) == 0);
  }

  // pread does not change the file offset.
  r = bridge.dispatch(make_bsd(kBsdLseek, {static_cast<uint64_t>(fd), 3,
                                           kDarwinSeekSet}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 3u);
  r = bridge.dispatch(
      make_bsd(kBsdPread, {static_cast<uint64_t>(fd), buf_b, 5, 2}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 5u);
  {
    const std::vector<uint8_t> bytes = guest_read(mem, buf_b, 5);
    CHECK(std::memcmp(bytes.data(), content.data() + 2, 5) == 0);
  }
  r = bridge.dispatch(make_bsd(kBsdLseek, {static_cast<uint64_t>(fd), 0,
                                           kDarwinSeekCur}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 3u);

  // ioctl: unknown request -> ENOTTY; FIONBIO toggles O_NONBLOCK.
  r = bridge.dispatch(make_bsd(kBsdIoctl, {static_cast<uint64_t>(fd),
                                           0x12345678u, misc}));
  CHECK(is_bsd_fail(r, kDarwinENOTTY));
  {
    const uint32_t on = 1;
    CHECK(guest_write(mem, misc, &on, sizeof(on)));
  }
  r = bridge.dispatch(make_bsd(kBsdIoctl, {static_cast<uint64_t>(fd),
                                           kDarwinIoctlFionbio, misc}));
  CHECK(is_bsd_ok(r));
  r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(fd),
                                           kDarwinF_GETFL, 0}));
  CHECK(is_bsd_ok(r));
  CHECK((r.trap.v0 & kDarwinO_NONBLOCK) != 0);
  {
    const uint32_t off = 0;
    CHECK(guest_write(mem, misc, &off, sizeof(off)));
  }
  r = bridge.dispatch(make_bsd(kBsdIoctl, {static_cast<uint64_t>(fd),
                                           kDarwinIoctlFionbio, misc}));
  CHECK(is_bsd_ok(r));
  r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(fd),
                                           kDarwinF_GETFL, 0}));
  CHECK(is_bsd_ok(r));
  CHECK((r.trap.v0 & kDarwinO_NONBLOCK) == 0);

  // fcntl F_GETPATH on open fd writes the guest path.
  {
    const uint64_t path_out = tm.addr(0x3480);
    r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(fd),
                                             kDarwinF_GETPATH, path_out}));
    CHECK(is_bsd_ok(r));
    const std::vector<uint8_t> bytes = guest_read(mem, path_out, 16);
    CHECK(std::strcmp(reinterpret_cast<const char*>(bytes.data()),
                      "/hello.txt") == 0);
  }

  // write at EOF, then verify readback.
  r = bridge.dispatch(make_bsd(kBsdLseek, {static_cast<uint64_t>(fd), 0,
                                           kDarwinSeekEnd}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, content.size());
  {
    const char extra[] = "EXTRA";
    CHECK(guest_write(mem, buf_a, extra, sizeof(extra)));
  }
  r = bridge.dispatch(
      make_bsd(kBsdWrite, {static_cast<uint64_t>(fd), buf_a, 5}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 5u);
  r = bridge.dispatch(make_bsd(kBsdLseek, {static_cast<uint64_t>(fd), 0,
                                           kDarwinSeekSet}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 0u);
  const size_t total_size = content.size() + 5;
  r = bridge.dispatch(
      make_bsd(kBsdRead, {static_cast<uint64_t>(fd), buf_b, total_size}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, total_size);
  {
    const std::vector<uint8_t> bytes = guest_read(mem, buf_b, total_size);
    const std::string expected = content + "EXTRA";
    CHECK(std::memcmp(bytes.data(), expected.data(), expected.size()) == 0);
  }

  // close and double close.
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(fd)}));
  CHECK(is_bsd_ok(r));
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(fd)}));
  CHECK(is_bsd_fail(r, kDarwinEBADF));

  // close invalid fd / write invalid fd.
  r = bridge.dispatch(make_bsd(kBsdWrite, {9999, buf_a, 1}));
  CHECK(is_bsd_fail(r, kDarwinEBADF));

  // open missing and traversal escapes.
  r = bridge.dispatch(make_bsd(kBsdOpen, {p_missing, kDarwinO_RDONLY, 0}));
  CHECK(is_bsd_fail(r, kDarwinENOENT));
  r = bridge.dispatch(make_bsd(kBsdOpen, {p_escape, kDarwinO_RDONLY, 0}));
  CHECK(is_bsd_fail(r, kDarwinEACCES));
  // Symlinks pointing outside the rootfs are rejected for open/stat but
  // lstat still reports the link itself without following it.
  r = bridge.dispatch(make_bsd(kBsdOpen, {p_escape_abs, kDarwinO_RDONLY, 0}));
  CHECK(is_bsd_fail(r, kDarwinEACCES));
  r = bridge.dispatch(make_bsd(kBsdOpen, {p_escape_rel, kDarwinO_RDONLY, 0}));
  CHECK(is_bsd_fail(r, kDarwinEACCES));
  r = bridge.dispatch(make_bsd(kBsdStat64, {p_escape_abs, stat_a}));
  CHECK(is_bsd_fail(r, kDarwinEACCES));
  r = bridge.dispatch(make_bsd(kBsdStat64, {p_escape_rel, stat_a}));
  CHECK(is_bsd_fail(r, kDarwinEACCES));
  r = bridge.dispatch(make_bsd(kBsdLstat64, {p_escape_abs, stat_a}));
  CHECK(is_bsd_ok(r));
  {
    VmError err{};
    CHECK(mem.copy_in(&ds, stat_a, sizeof(ds), err) == VmStatus::ok);
  }
  CHECK(S_ISLNK(ds.mode));

  // Dangling symlinks must never reach open(O_CREAT): absolute, relative and
  // even root-internal dangling link targets are rejected with EACCES and no
  // host file is created outside (or inside) the root.
  const int32_t create_flags =
      kDarwinO_WRONLY | kDarwinO_CREAT | kDarwinO_TRUNC;
  r = bridge.dispatch(
      make_bsd(kBsdOpen, {p_dangling_abs, static_cast<uint64_t>(create_flags), 0600}));
  CHECK(is_bsd_fail(r, kDarwinEACCES));
  CHECK(!std::filesystem::exists(tree.base / "OUTSIDE_CREATED"));
  r = bridge.dispatch(
      make_bsd(kBsdOpen, {p_dangling_rel, static_cast<uint64_t>(create_flags), 0600}));
  CHECK(is_bsd_fail(r, kDarwinEACCES));
  CHECK(!std::filesystem::exists(tree.base / "OUTSIDE_REL_CREATED"));
  r = bridge.dispatch(make_bsd(
      kBsdOpen, {p_dangling_inside, static_cast<uint64_t>(create_flags), 0600}));
  CHECK(is_bsd_fail(r, kDarwinEACCES));
  CHECK(!std::filesystem::exists(tree.root / "inside_missing_target"));
  r = bridge.dispatch(make_bsd(kBsdStat64, {p_dangling_abs, stat_a}));
  CHECK(is_bsd_fail(r, kDarwinEACCES));
  r = bridge.dispatch(make_bsd(kBsdLstat64, {p_dangling_abs, stat_a}));
  CHECK(is_bsd_ok(r));
  {
    VmError err{};
    CHECK(mem.copy_in(&ds, stat_a, sizeof(ds), err) == VmStatus::ok);
  }
  CHECK(S_ISLNK(ds.mode));
  CHECK(std::filesystem::exists(tree.base / "outside.txt"));

  // writev to a new file, then read back concatenated bytes.
  const uint64_t p_out = tm.addr(0x340);
  CHECK(guest_write_str(mem, p_out, "/out.bin"));
  r = bridge.dispatch(make_bsd(
      kBsdOpen, {p_out, kDarwinO_RDWR | kDarwinO_CREAT | kDarwinO_TRUNC,
                 0600}));
  CHECK(is_bsd_ok(r));
  const int out_fd = static_cast<int>(r.trap.v0);
  CHECK(out_fd >= 0);
  {
    const uint64_t iov_base = tm.addr(0x2400);
    const uint64_t data1 = tm.addr(0x2500);
    const uint64_t data2 = tm.addr(0x2600);
    const uint64_t data3 = tm.addr(0x2700);
    CHECK(guest_write_str(mem, data1, "AAA"));
    CHECK(guest_write_str(mem, data2, "BBBB"));
    CHECK(guest_write_str(mem, data3, "CC"));
    DarwinIovec iov[3] = {
        {data1, 3},
        {data2, 4},
        {data3, 2},
    };
    CHECK(guest_write(mem, iov_base, iov, sizeof(iov)));
    r = bridge.dispatch(make_bsd(
        kBsdWritev, {static_cast<uint64_t>(out_fd), iov_base, 3}));
    CHECK(is_bsd_ok(r));
    CHECK_EQ(r.trap.v0, 9u);
    r = bridge.dispatch(make_bsd(
        kBsdLseek, {static_cast<uint64_t>(out_fd), 0, kDarwinSeekSet}));
    CHECK(is_bsd_ok(r));
    r = bridge.dispatch(make_bsd(
        kBsdRead, {static_cast<uint64_t>(out_fd), buf_a, 32}));
    CHECK(is_bsd_ok(r));
    CHECK_EQ(r.trap.v0, 9u);
    const std::vector<uint8_t> bytes = guest_read(mem, buf_a, 9);
    CHECK(std::memcmp(bytes.data(), "AAABBBBCC", 9) == 0);
  }
  r = bridge.dispatch(make_bsd(kBsdWritev, {static_cast<uint64_t>(out_fd),
                                             0xdead000ull, 1}));
  CHECK(is_bsd_fail(r, kDarwinEFAULT));
  r = bridge.dispatch(make_bsd(kBsdWritev, {static_cast<uint64_t>(out_fd),
                                             tm.addr(0x2400), 0}));
  CHECK(is_bsd_fail(r, kDarwinEINVAL));
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(out_fd)}));
  CHECK(is_bsd_ok(r));
  CHECK(read_host_file(tree.root / "out.bin") == "AAABBBBCC");

  // openat relative to directory fd and escape rejection.
  r = bridge.dispatch(make_bsd(
      kBsdOpen, {p_sub, kDarwinO_RDONLY | kDarwinO_DIRECTORY, 0}));
  CHECK(is_bsd_ok(r));
  const int dir_fd = static_cast<int>(r.trap.v0);
  CHECK(dir_fd >= 0);
  r = bridge.dispatch(make_bsd(
      kBsdOpenat, {static_cast<uint64_t>(dir_fd), p_nested,
                   kDarwinO_RDWR | kDarwinO_CREAT | kDarwinO_TRUNC, 0600}));
  CHECK(is_bsd_ok(r));
  const int nested_fd = static_cast<int>(r.trap.v0);
  CHECK(nested_fd >= 0);
  {
    const char text[] = "nested-data";
    CHECK(guest_write(mem, buf_a, text, sizeof(text)));
  }
  r = bridge.dispatch(make_bsd(
      kBsdWrite, {static_cast<uint64_t>(nested_fd), buf_a, 11}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 11u);
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(nested_fd)}));
  CHECK(is_bsd_ok(r));
  CHECK(read_host_file(tree.root / "sub" / "nested.txt") ==
        std::string("nested-data"));

  r = bridge.dispatch(make_bsd(
      kBsdOpenat, {static_cast<uint64_t>(dir_fd), p_nested, kDarwinO_RDONLY, 0}));
  CHECK(is_bsd_ok(r));
  const int nested_ro = static_cast<int>(r.trap.v0);
  r = bridge.dispatch(make_bsd(kBsdRead, {static_cast<uint64_t>(nested_ro),
                                          buf_b, 32}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 11u);
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(nested_ro)}));
  CHECK(is_bsd_ok(r));

  r = bridge.dispatch(make_bsd(
      kBsdOpenat, {static_cast<uint64_t>(dir_fd), p_parent, kDarwinO_RDONLY, 0}));
  CHECK(is_bsd_ok(r));
  const int parent_fd = static_cast<int>(r.trap.v0);
  CHECK(parent_fd >= 0);
  r = bridge.dispatch(make_bsd(kBsdFstat64, {static_cast<uint64_t>(parent_fd),
                                             stat_a}));
  CHECK(is_bsd_ok(r));
  {
    VmError err{};
    CHECK(mem.copy_in(&ds, stat_a, sizeof(ds), err) == VmStatus::ok);
  }
  CHECK_EQ(ds.size, static_cast<int64_t>(content.size() + 5));
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(parent_fd)}));
  CHECK(is_bsd_ok(r));

  r = bridge.dispatch(make_bsd(
      kBsdOpenat, {static_cast<uint64_t>(dir_fd), p_escape2, kDarwinO_RDONLY, 0}));
  CHECK(is_bsd_fail(r, kDarwinEACCES));
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(dir_fd)}));
  CHECK(is_bsd_ok(r));

  // stat64 follows a symlink, lstat64 reports the link itself.
  CHECK(guest_write_str(mem, p_hello, "/hello.txt"));
  r = bridge.dispatch(make_bsd(kBsdStat64, {p_hello, stat_a}));
  CHECK(is_bsd_ok(r));
  {
    VmError err{};
    CHECK(mem.copy_in(&ds, stat_a, sizeof(ds), err) == VmStatus::ok);
  }
  CHECK(S_ISREG(ds.mode));
  CHECK_EQ(ds.size, static_cast<int64_t>(content.size() + 5));

  r = bridge.dispatch(make_bsd(kBsdStat64, {p_link, stat_a}));
  CHECK(is_bsd_ok(r));
  {
    VmError err{};
    CHECK(mem.copy_in(&ds, stat_a, sizeof(ds), err) == VmStatus::ok);
  }
  CHECK(S_ISREG(ds.mode));
  CHECK_EQ(ds.size, static_cast<int64_t>(content.size() + 5));

  r = bridge.dispatch(make_bsd(kBsdLstat64, {p_link, stat_a}));
  CHECK(is_bsd_ok(r));
  {
    VmError err{};
    CHECK(mem.copy_in(&ds, stat_a, sizeof(ds), err) == VmStatus::ok);
  }
  CHECK(S_ISLNK(ds.mode));

  // Relative path resolution uses guest_cwd.
  BridgeConfig sub_cfg = posix_config(tree.root.c_str(), "/sub");
  DarwinBridge sub_bridge(make_guest_memory_view(mem), sub_cfg);
  r = sub_bridge.dispatch(make_bsd(kBsdOpen, {p_nested, kDarwinO_RDONLY, 0}));
  CHECK(is_bsd_ok(r));
  const int rel_fd = static_cast<int>(r.trap.v0);
  r = sub_bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(rel_fd)}));
  CHECK(is_bsd_ok(r));

  // Out-of-bounds guest memory returns Darwin EFAULT (never touches host).
  r = bridge.dispatch(make_bsd(kBsdWrite, {1, 0xdead000ull, 16}));
  CHECK(is_bsd_fail(r, kDarwinEFAULT));
  r = bridge.dispatch(make_bsd(kBsdOpen, {0xdead000ull, kDarwinO_RDONLY, 0}));
  CHECK(is_bsd_fail(r, kDarwinEFAULT));
  CHECK(guest_write_str(mem, p_hello, "/hello.txt"));
  r = bridge.dispatch(make_bsd(kBsdStat64, {p_hello, 0xdead000ull}));
  CHECK(is_bsd_fail(r, kDarwinEFAULT));
  r = bridge.dispatch(make_bsd(kBsdOpen, {p_hello, kDarwinO_RDONLY, 0}));
  CHECK(is_bsd_ok(r));
  const int ro_fd = static_cast<int>(r.trap.v0);
  r = bridge.dispatch(make_bsd(kBsdRead, {static_cast<uint64_t>(ro_fd),
                                          0xdead000ull, 8}));
  CHECK(is_bsd_fail(r, kDarwinEFAULT));
  r = bridge.dispatch(make_bsd(kBsdPread, {static_cast<uint64_t>(ro_fd),
                                           0xdead000ull, 8, 0}));
  CHECK(is_bsd_fail(r, kDarwinEFAULT));
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(ro_fd)}));
  CHECK(is_bsd_ok(r));

  // Read into a read-only guest page -> EFAULT.
  r = bridge.dispatch(make_bsd(kBsdOpen, {p_hello, kDarwinO_RDONLY, 0}));
  CHECK(is_bsd_ok(r));
  const int ro_page_fd = static_cast<int>(r.trap.v0);
  {
    VmError err{};
    CHECK(mem.protect(GuestRange{tm.addr(0x3000), tm.addr(0x4000)},
                      MemoryProtection::read, err) == VmStatus::ok);
  }
  r = bridge.dispatch(make_bsd(kBsdRead, {static_cast<uint64_t>(ro_page_fd),
                                          tm.addr(0x3000), 8}));
  CHECK(is_bsd_fail(r, kDarwinEFAULT));
  {
    VmError err{};
    CHECK(mem.protect(GuestRange{tm.addr(0x3000), tm.addr(0x4000)},
                      MemoryProtection::read | MemoryProtection::write |
                          MemoryProtection::execute,
                      err) == VmStatus::ok);
  }
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(ro_page_fd)}));
  CHECK(is_bsd_ok(r));

  // Unterminated path longer than PATH_MAX -> ENAMETOOLONG.
  {
    std::vector<uint8_t> long_name(1024, 'a');
    CHECK(guest_write(mem, tm.addr(0x2000), long_name.data(),
                      long_name.size()));
    r = bridge.dispatch(
        make_bsd(kBsdOpen, {tm.addr(0x2000), kDarwinO_RDONLY, 0}));
    CHECK(is_bsd_fail(r, kDarwinENAMETOOLONG));
  }
}

// ---------------------------------------------------------------------------
// 5. mmap / mprotect / munmap / file mapping.
// ---------------------------------------------------------------------------
void test_mmap_munmap_mprotect() {
  using namespace cider::bridge::darwin;

  TempTree tree;
  CHECK(tree.init());
  const std::string file_data = "FILEDATA-1234567890";
  CHECK(write_host_file(tree.root / "map.txt", file_data));

  GuestMemory mem;
  BridgeConfig cfg = posix_config(tree.root.c_str(), "/");
  cfg.mmap_hint = 0x200000000ull;
  DarwinBridge bridge(make_guest_memory_view(mem), cfg);

  auto do_mmap = [&](uint64_t addr, uint64_t len, uint64_t prot,
                     uint64_t flags, uint64_t fd, uint64_t offset) {
    return bridge.dispatch(make_bsd(
        kBsdMmap, {addr, len, prot, flags, fd, offset}));
  };

  // mmap len=0 / invalid prot / invalid flags.
  BridgeDispatchResult r = do_mmap(0, 0, kDarwinProtRead,
                                   kDarwinMapPrivate | kDarwinMapAnon, -1, 0);
  CHECK(is_bsd_fail(r, kDarwinEINVAL));
  r = do_mmap(0, 4096, 0x8, kDarwinMapPrivate | kDarwinMapAnon, -1, 0);
  CHECK(is_bsd_fail(r, kDarwinEINVAL));
  r = do_mmap(0, 4096, kDarwinProtRead, kDarwinMapAnon, -1, 0);
  CHECK(is_bsd_fail(r, kDarwinEINVAL));

  // Anonymous private 1 page.
  r = do_mmap(0, 4096, kDarwinProtRead | kDarwinProtWrite,
              kDarwinMapPrivate | kDarwinMapAnon, ~uint64_t{0}, 0);
  CHECK(is_bsd_ok(r));
  const uint64_t addr1 = r.trap.v0;
  CHECK(addr1 != 0);
  CHECK((addr1 & 4095) == 0);
  CHECK(addr1 < (uint64_t{1} << 47));
  {
    SparseRegion region{};
    CHECK(mem.find_region(addr1, region));
    CHECK(region.state == cider::api::RegionState::mapped);
    CHECK(cider::api::has_protection(region.protection,
                                     MemoryProtection::read));
    CHECK(cider::api::has_protection(region.protection,
                                     MemoryProtection::write));
    CHECK(!cider::api::has_protection(region.protection,
                                      MemoryProtection::execute));
    CHECK_EQ(region.range.end, addr1 + 4096);
  }
  {
    std::vector<uint8_t> zeros(16, 0xff);
    VmError err{};
    CHECK(mem.copy_in(zeros.data(), addr1, zeros.size(), err) == VmStatus::ok);
    for (uint8_t b : zeros) {
      CHECK_EQ(b, 0);
    }
    const uint8_t pattern[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    CHECK(mem.copy_out(addr1 + 100, pattern, sizeof(pattern), err) ==
          VmStatus::ok);
    uint8_t readback[8] = {};
    CHECK(mem.copy_in(readback, addr1 + 100, sizeof(readback), err) ==
          VmStatus::ok);
    CHECK(std::memcmp(pattern, readback, sizeof(pattern)) == 0);
  }

  // Anonymous private 2 pages.
  r = do_mmap(0, 8192, kDarwinProtRead | kDarwinProtWrite,
              kDarwinMapPrivate | kDarwinMapAnon, ~uint64_t{0}, 0);
  CHECK(is_bsd_ok(r));
  const uint64_t addr2 = r.trap.v0;
  CHECK(addr2 != 0 && addr2 != addr1 && (addr2 & 4095) == 0);
  {
    SparseRegion region{};
    CHECK(mem.find_region(addr2, region));
    CHECK_EQ(region.range.end, addr2 + 8192);
  }

  // Misaligned mprotect addresses are EINVAL and must not round down/up to
  // touch adjacent mapped pages (addr1 and the two pages of addr2 are mapped).
  r = bridge.dispatch(
      make_bsd(kBsdMprotect, {addr1 + 1, 4096, kDarwinProtRead}));
  CHECK(is_bsd_fail(r, kDarwinEINVAL));
  r = bridge.dispatch(
      make_bsd(kBsdMprotect, {addr2 + 1, 4096, kDarwinProtRead}));
  CHECK(is_bsd_fail(r, kDarwinEINVAL));
  {
    SparseRegion r1{};
    SparseRegion r2a{};
    SparseRegion r2b{};
    CHECK(mem.find_region(addr1, r1));
    CHECK(mem.find_region(addr2, r2a));
    CHECK(mem.find_region(addr2 + 4096, r2b));
    const MemoryProtection rw = MemoryProtection::read | MemoryProtection::write;
    CHECK(r1.protection == rw);
    CHECK(r2a.protection == rw);
    CHECK(r2b.protection == rw);
  }

  // MAP_FIXED at a chosen free address.
  const uint64_t fixed_addr = 0x210000000ull;
  r = do_mmap(fixed_addr, 4096, kDarwinProtRead | kDarwinProtWrite,
              kDarwinMapPrivate | kDarwinMapFixed | kDarwinMapAnon, -1, 0);
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, fixed_addr);
  {
    SparseRegion region{};
    CHECK(mem.find_region(fixed_addr, region));
  }

  // MAP_FIXED conflict at the already reserved address.
  r = do_mmap(fixed_addr, 4096, kDarwinProtRead | kDarwinProtWrite,
              kDarwinMapPrivate | kDarwinMapFixed | kDarwinMapAnon, -1, 0);
  CHECK(is_bsd_fail(r, kDarwinENOMEM));
  // MAP_FIXED misaligned address.
  r = do_mmap(fixed_addr + 1, 4096, kDarwinProtRead,
              kDarwinMapPrivate | kDarwinMapFixed | kDarwinMapAnon, -1, 0);
  CHECK(is_bsd_fail(r, kDarwinEINVAL));

  // mprotect read-only / restore / invalid.
  r = bridge.dispatch(make_bsd(kBsdMprotect, {addr1, 4096, 0x8}));
  CHECK(is_bsd_fail(r, kDarwinEINVAL));
  r = bridge.dispatch(
      make_bsd(kBsdMprotect, {addr1, 4096, kDarwinProtRead}));
  CHECK(is_bsd_ok(r));
  {
    SparseRegion region{};
    CHECK(mem.find_region(addr1, region));
    CHECK(region.protection == MemoryProtection::read);
    uint8_t byte = 0;
    VmError err{};
    CHECK(mem.copy_in(&byte, addr1, 1, err) == VmStatus::ok);
    CHECK(mem.copy_out(addr1, &byte, 1, err) == VmStatus::permission_denied);
  }
  r = bridge.dispatch(make_bsd(
      kBsdMprotect, {addr1, 4096, kDarwinProtRead | kDarwinProtWrite}));
  CHECK(is_bsd_ok(r));
  {
    uint8_t byte = 0x5a;
    VmError err{};
    CHECK(mem.copy_out(addr1, &byte, 1, err) == VmStatus::ok);
  }
  // mprotect unmapped range -> ENOMEM.
  r = bridge.dispatch(
      make_bsd(kBsdMprotect, {0x220000000ull, 4096, kDarwinProtRead}));
  CHECK(is_bsd_fail(r, kDarwinENOMEM));

  // Partial mprotect on the second page of addr2 splits the region.
  r = bridge.dispatch(
      make_bsd(kBsdMprotect, {addr2 + 4096, 4096, kDarwinProtRead}));
  CHECK(is_bsd_ok(r));
  {
    SparseRegion first{};
    SparseRegion second{};
    CHECK(mem.find_region(addr2, first));
    CHECK(mem.find_region(addr2 + 4096, second));
    CHECK(first.protection ==
          (MemoryProtection::read | MemoryProtection::write));
    CHECK(second.protection == MemoryProtection::read);
  }

  // munmap validation and success.
  r = bridge.dispatch(make_bsd(kBsdMunmap, {addr1 + 1, 4096}));
  CHECK(is_bsd_fail(r, kDarwinEINVAL));
  r = bridge.dispatch(make_bsd(kBsdMunmap, {addr1, 0}));
  CHECK(is_bsd_fail(r, kDarwinEINVAL));
  r = bridge.dispatch(make_bsd(kBsdMunmap, {addr1, 4096}));
  CHECK(is_bsd_ok(r));
  {
    SparseRegion region{};
    CHECK(!mem.find_region(addr1, region));
    CHECK(mem.find_region(addr2, region));
    CHECK(mem.find_region(fixed_addr, region));
  }
  r = bridge.dispatch(make_bsd(kBsdMunmap, {addr1, 4096}));
  CHECK(is_bsd_fail(r, kDarwinEINVAL));
  r = bridge.dispatch(make_bsd(kBsdMunmap, {addr2, 8192}));
  CHECK(is_bsd_ok(r));
  r = bridge.dispatch(make_bsd(kBsdMunmap, {fixed_addr, 4096}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(mem.region_count(), 0u);

  // File-backed private mapping fills zero pages from the file and is RO.
  {
    TestMemory tm;
    CHECK(tm.init());
    DarwinBridge file_bridge(make_guest_memory_view(tm.memory),
                             posix_config(tree.root.c_str(), "/"));
    const uint64_t p_map = tm.addr(0);
    CHECK(guest_write_str(tm.memory, p_map, "/map.txt"));
    r = file_bridge.dispatch(
        make_bsd(kBsdOpen, {p_map, kDarwinO_RDONLY, 0}));
    CHECK(is_bsd_ok(r));
    const int fd = static_cast<int>(r.trap.v0);
    CHECK(fd >= 0);
    r = file_bridge.dispatch(make_bsd(
        kBsdMmap, {0, 4096, kDarwinProtRead, kDarwinMapPrivate,
                   static_cast<uint64_t>(static_cast<int64_t>(fd)), 0}));
    CHECK(is_bsd_ok(r));
    const uint64_t mapped = r.trap.v0;
    CHECK(mapped != 0 && (mapped & 4095) == 0);
    {
      const std::vector<uint8_t> bytes =
          guest_read(tm.memory, mapped, file_data.size());
      CHECK(bytes.size() == file_data.size());
      CHECK(std::memcmp(bytes.data(), file_data.data(), file_data.size()) == 0);
    }
    {
      uint8_t tail[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
      VmError err{};
      CHECK(tm.memory.copy_in(tail, mapped + file_data.size(), sizeof(tail),
                              err) == VmStatus::ok);
      for (uint8_t b : tail) {
        CHECK_EQ(b, 0);
      }
    }
    {
      uint8_t byte = 0;
      VmError err{};
      CHECK(tm.memory.copy_out(mapped, &byte, 1, err) ==
            VmStatus::permission_denied);
    }
    r = file_bridge.dispatch(make_bsd(kBsdMunmap, {mapped, 4096}));
    CHECK(is_bsd_ok(r));
    r = file_bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(fd)}));
    CHECK(is_bsd_ok(r));
  }
}

// ---------------------------------------------------------------------------
// 5b. host_root itself is a symlink: F_GETPATH and openat(dirfd) still work.
// ---------------------------------------------------------------------------
void test_symlinked_host_root() {
  using namespace cider::bridge::darwin;

  TempTree tree;
  CHECK(tree.init());
  std::error_code ec;
  std::filesystem::create_directory(tree.base / "realroot", ec);
  CHECK(!ec);
  CHECK(write_host_file(tree.base / "realroot" / "f.txt", "real-file"));
  CHECK(::symlink("realroot", (tree.base / "rootlink").c_str()) == 0);
  const std::string sym_root = (tree.base / "rootlink").string();

  TestMemory tm;
  CHECK(tm.init(0x110000000ull));
  GuestMemory& mem = tm.memory;
  BridgeConfig cfg = posix_config(sym_root.c_str(), "/");
  DarwinBridge bridge(make_guest_memory_view(mem), cfg);
  CHECK(std::string(bridge.rootfs().host_root()) ==
        std::filesystem::canonical(tree.base / "realroot").string());

  const uint64_t p_f = tm.addr(0x000);
  const uint64_t p_root = tm.addr(0x100);
  const uint64_t p_g = tm.addr(0x140);
  const uint64_t data = tm.addr(0x200);
  const uint64_t path_out = tm.addr(0x300);
  CHECK(guest_write_str(mem, p_f, "/f.txt"));
  CHECK(guest_write_str(mem, p_root, "/"));
  CHECK(guest_write_str(mem, p_g, "g.txt"));

  BridgeDispatchResult r =
      bridge.dispatch(make_bsd(kBsdOpen, {p_f, kDarwinO_RDONLY, 0}));
  CHECK(is_bsd_ok(r));
  const int f_fd = static_cast<int>(r.trap.v0);
  CHECK(f_fd >= 0);
  r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(f_fd),
                                           kDarwinF_GETPATH, path_out}));
  CHECK(is_bsd_ok(r));
  {
    const std::vector<uint8_t> bytes = guest_read(mem, path_out, 16);
    CHECK(std::strcmp(reinterpret_cast<const char*>(bytes.data()),
                      "/f.txt") == 0);
  }
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(f_fd)}));
  CHECK(is_bsd_ok(r));

  r = bridge.dispatch(make_bsd(kBsdOpen, {p_root,
                                          kDarwinO_RDONLY | kDarwinO_DIRECTORY,
                                          0}));
  CHECK(is_bsd_ok(r));
  const int dir_fd = static_cast<int>(r.trap.v0);
  CHECK(dir_fd >= 0);
  r = bridge.dispatch(make_bsd(kBsdOpenat,
                               {static_cast<uint64_t>(dir_fd), p_g,
                                kDarwinO_RDWR | kDarwinO_CREAT |
                                    kDarwinO_TRUNC,
                                0600}));
  CHECK(is_bsd_ok(r));
  const int g_fd = static_cast<int>(r.trap.v0);
  CHECK(g_fd >= 0);
  {
    const char text[] = "g-data";
    CHECK(guest_write(mem, data, text, sizeof(text)));
  }
  r = bridge.dispatch(make_bsd(kBsdWrite,
                               {static_cast<uint64_t>(g_fd), data, 6}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 6u);
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(g_fd)}));
  CHECK(is_bsd_ok(r));
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(dir_fd)}));
  CHECK(is_bsd_ok(r));
  CHECK(read_host_file(tree.base / "realroot" / "g.txt") == "g-data");
}

// ---------------------------------------------------------------------------
// 6. Machdep 0x3000003 TSD callback and minimal Mach traps.
// ---------------------------------------------------------------------------
struct TsdTestCtx {
  uint64_t last = 0;
  int calls = 0;
  bool accept = true;
};

bool tsd_set_cb(void* ctx, uint64_t base) {
  TsdTestCtx* state = static_cast<TsdTestCtx*>(ctx);
  state->calls++;
  state->last = base;
  return state->accept;
}

struct MachTestCtx {
  int reply_calls = 0;
  int thread_calls = 0;
  int task_calls = 0;
  int host_calls = 0;
  uint32_t next_reply = 0x500;
};

uint32_t mach_reply_cb(void* ctx) {
  MachTestCtx* state = static_cast<MachTestCtx*>(ctx);
  state->reply_calls++;
  return state->next_reply++;
}
uint32_t mach_thread_cb(void* ctx) {
  static_cast<MachTestCtx*>(ctx)->thread_calls++;
  return 0x7001;
}
uint32_t mach_task_cb(void* ctx) {
  static_cast<MachTestCtx*>(ctx)->task_calls++;
  return 0x7002;
}
uint32_t mach_host_cb(void* ctx) {
  static_cast<MachTestCtx*>(ctx)->host_calls++;
  return 0x7003;
}

struct ClockTestCtx {
  uint64_t ticks = 0x123456789ull;
  uint64_t ns = 0;
  int ns_calls = 0;
};

uint64_t clock_ticks_cb(void* ctx) {
  return static_cast<ClockTestCtx*>(ctx)->ticks;
}
uint64_t clock_ns_cb(void* ctx) {
  ClockTestCtx* state = static_cast<ClockTestCtx*>(ctx);
  state->ns_calls++;
  return state->ns;
}

void test_machdep_and_mach() {
  using namespace cider::bridge::darwin;

  TempTree tree;
  CHECK(tree.init());
  TestMemory tm;
  CHECK(tm.init());
  GuestMemory& mem = tm.memory;

  TsdTestCtx tsd{};
  ThreadCallbacks tc{};
  tc.context = &tsd;
  tc.set_tsd = &tsd_set_cb;

  MachTestCtx mctx{};
  MachCallbacks mc{};
  mc.context = &mctx;
  mc.reply_port = &mach_reply_cb;
  mc.thread_self_port = &mach_thread_cb;
  mc.task_self_port = &mach_task_cb;
  mc.host_self_port = &mach_host_cb;

  ClockTestCtx cctx{};
  ClockCallbacks cc{};
  cc.context = &cctx;
  cc.absolute_time_ticks = &clock_ticks_cb;
  cc.monotonic_ns = &clock_ns_cb;
  cc.timebase_numer = 125;
  cc.timebase_denom = 3;

  BridgeConfig cfg = posix_config(tree.root.c_str(), "/");
  cfg.thread = tc;
  cfg.mach = mc;
  cfg.clock = cc;
  DarwinBridge bridge(make_guest_memory_view(mem), cfg);

  // Machdep thread_fast_set_cthread_self (0x3000003).
  BridgeDispatchResult r = bridge.dispatch(make_machdep(
      kRawMachdepThreadFastSetCthreadSelf,
      kMachdepThreadFastSetCthreadSelf, {0x600000000ull}));
  CHECK(is_bsd_ok(r));
  CHECK(r.trap.action == TrapAction::Return);
  CHECK_EQ(r.trap.v0, 0u);
  CHECK_EQ(tsd.calls, 1);
  CHECK_EQ(tsd.last, 0x600000000ull);

  r = bridge.dispatch(make_machdep(
      kRawMachdepThreadFastSetCthreadSelf,
      kMachdepThreadFastSetCthreadSelf, {0x600001000ull}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 0u);
  CHECK_EQ(tsd.calls, 2);
  CHECK_EQ(tsd.last, 0x600001000ull);

  tsd.accept = false;
  r = bridge.dispatch(make_machdep(
      kRawMachdepThreadFastSetCthreadSelf,
      kMachdepThreadFastSetCthreadSelf, {0x600002000ull}));
  CHECK(r.status == BridgeDispatchStatus::ok);
  CHECK_EQ(r.trap.carry, 0);
  CHECK_EQ(r.trap.v0, static_cast<uint64_t>(kDarwinEINVAL));
  CHECK_EQ(tsd.calls, 3);
  tsd.accept = true;

  // Without a TSD callback the bridge reports ENOSYS in v0 (no CF).
  {
    TestMemory tm2;
    CHECK(tm2.init(0x110000000ull));
    DarwinBridge no_tsd(make_guest_memory_view(tm2.memory),
                        posix_config(tree.root.c_str(), "/"));
    r = no_tsd.dispatch(make_machdep(
        kRawMachdepThreadFastSetCthreadSelf,
        kMachdepThreadFastSetCthreadSelf, {0x600000000ull}));
    CHECK(r.status == BridgeDispatchStatus::ok);
    CHECK_EQ(r.trap.carry, 0);
    CHECK_EQ(r.trap.v0, static_cast<uint64_t>(kDarwinENOSYS));
  }

  // Mach reply/thread/task/host port traps use callbacks.
  r = bridge.dispatch(make_mach(kMachReplyPort));
  CHECK_EQ(r.trap.carry, 0);
  CHECK_EQ(r.trap.v0, 0x500u);
  r = bridge.dispatch(make_mach(kMachReplyPort));
  CHECK_EQ(r.trap.v0, 0x501u);
  CHECK_EQ(mctx.reply_calls, 2);

  r = bridge.dispatch(make_mach(kMachThreadSelfTrap));
  CHECK_EQ(r.trap.carry, 0);
  CHECK_EQ(r.trap.v0, 0x7001u);
  r = bridge.dispatch(make_mach(kMachTaskSelfTrap));
  CHECK_EQ(r.trap.v0, 0x7002u);
  r = bridge.dispatch(make_mach(kMachHostSelfTrap));
  CHECK_EQ(r.trap.v0, 0x7003u);
  CHECK_EQ(mctx.thread_calls, 1);
  CHECK_EQ(mctx.task_calls, 1);
  CHECK_EQ(mctx.host_calls, 1);

  // mach_timebase_info writes {numer, denom} to a0.
  const uint64_t tb_buf = tm.addr(0x100);
  r = bridge.dispatch(make_mach(kMachTimebaseInfoTrap, {tb_buf}));
  CHECK_EQ(r.trap.carry, 0);
  CHECK_EQ(r.trap.v0, kKernSuccess);
  {
    uint32_t tb[2] = {};
    VmError err{};
    CHECK(mem.copy_in(tb, tb_buf, sizeof(tb), err) == VmStatus::ok);
    CHECK_EQ(tb[0], 125u);
    CHECK_EQ(tb[1], 3u);
  }
  r = bridge.dispatch(make_mach(kMachTimebaseInfoTrap, {0xdead000ull}));
  CHECK_EQ(r.trap.carry, 0);
  CHECK_EQ(r.trap.v0, kKernInvalidAddress);
  r = bridge.dispatch(make_mach(kMachTimebaseInfoTrap, {0}, 0));
  CHECK_EQ(r.trap.carry, 0);
  CHECK_EQ(r.trap.v0, kKernInvalidArgument);

  // mach_absolute_time / mach_continuous_time stubs.
  CHECK_EQ(bridge.timebase_numer(), 125u);
  CHECK_EQ(bridge.timebase_denom(), 3u);
  CHECK_EQ(bridge.mach_absolute_time(), 0x123456789ull);
  r = bridge.dispatch(make_mach(kMachAbsoluteTimeTrap));
  CHECK_EQ(r.trap.carry, 0);
  CHECK_EQ(r.trap.v0, 0x123456789ull);
  r = bridge.dispatch(make_mach(kMachContinuousTimeTrap));
  CHECK_EQ(r.trap.v0, 0x123456789ull);
  CHECK_EQ(r.trap.carry, 0);

  // Monotonic conversion path: ticks = ns * denom / numer.
  {
    ClockTestCtx mono{};
    mono.ns = 250;
    ClockCallbacks mono_cb{};
    mono_cb.context = &mono;
    mono_cb.monotonic_ns = &clock_ns_cb;
    mono_cb.timebase_numer = 125;
    mono_cb.timebase_denom = 3;
    BridgeConfig cfg2 = posix_config(tree.root.c_str(), "/");
    cfg2.clock = mono_cb;
    TestMemory tm3;
    CHECK(tm3.init(0x120000000ull));
    DarwinBridge mono_bridge(make_guest_memory_view(tm3.memory), cfg2);
    CHECK_EQ(mono_bridge.mach_absolute_time(), 6u);
    CHECK_EQ(mono.ns_calls, 1);
  }

  // Unknown Mach trap returns KERN_NOT_SUPPORTED without CF.
  r = bridge.dispatch(make_mach(200));
  CHECK_EQ(r.trap.carry, 0);
  CHECK_EQ(r.trap.action, TrapAction::Return);
  CHECK_EQ(r.trap.v0, kKernNotSupported);

  // Default internal port allocator (no Mach callbacks).
  {
    TestMemory tm4;
    CHECK(tm4.init(0x130000000ull));
    DarwinBridge ib(make_guest_memory_view(tm4.memory),
                    posix_config(tree.root.c_str(), "/"));
    const BridgeDispatchResult p1 = ib.dispatch(make_mach(kMachReplyPort));
    const BridgeDispatchResult p2 = ib.dispatch(make_mach(kMachReplyPort));
    CHECK_EQ(p1.trap.carry, 0);
    CHECK(p1.trap.v0 != 0);
    CHECK(p2.trap.v0 != 0);
    CHECK(p1.trap.v0 != p2.trap.v0);
    const BridgeDispatchResult ts = ib.dispatch(make_mach(kMachThreadSelfTrap));
    const BridgeDispatchResult ts2 = ib.dispatch(make_mach(kMachThreadSelfTrap));
    CHECK(ts.trap.v0 != 0);
    CHECK_EQ(ts.trap.v0, ts2.trap.v0);
    const BridgeDispatchResult task = ib.dispatch(make_mach(kMachTaskSelfTrap));
    const BridgeDispatchResult host = ib.dispatch(make_mach(kMachHostSelfTrap));
    CHECK(task.trap.v0 != 0 && host.trap.v0 != 0);
    CHECK(task.trap.v0 != host.trap.v0);
  }

  // bsdthread_register updates the registration block and returns features.
  const uint64_t block_addr = tm.addr(0x800);
  {
    uint8_t block[64] = {};
    const uint64_t dispatch_off = 0x5555;
    const uint32_t tsd_off = 0x12345678u;
    const uint32_t mach_off = 0x87654321u;
    std::memcpy(block + 8, &dispatch_off, sizeof(dispatch_off));
    std::memcpy(block + 24, &tsd_off, sizeof(tsd_off));
    std::memcpy(block + 32, &mach_off, sizeof(mach_off));
    CHECK(guest_write(mem, block_addr, block, sizeof(block)));
  }
  r = bridge.dispatch(make_bsd(kBsdBsdthreadRegister,
                               {0x1111, 0x2222, 0x3333, block_addr, 64, 0x4444}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 0x400000DFull);
  CHECK_EQ(bridge.bsdthread_thread_start(), 0x1111u);
  CHECK_EQ(bridge.bsdthread_wqthread(), 0x2222u);
  CHECK_EQ(bridge.bsdthread_pthread_size(), 0x3333u);
  CHECK_EQ(bridge.bsdthread_dispatchqueue_offset(), 0x5555u);
  CHECK_EQ(bridge.bsdthread_tsd_offset(), 0x12345678u);
  CHECK_EQ(bridge.bsdthread_mach_thread_self_offset(), 0x87654321u);
  {
    const std::vector<uint8_t> block = guest_read(mem, block_addr, 64);
    uint64_t main_qos = 0;
    uint64_t hint = 0;
    uint32_t policy = 0;
    uint32_t tsd_in = 0;
    uint32_t mach_in = 0;
    std::memcpy(&main_qos, block.data() + 16, 8);
    std::memcpy(&hint, block.data() + 40, 8);
    std::memcpy(&policy, block.data() + 48, 4);
    std::memcpy(&tsd_in, block.data() + 24, 4);
    std::memcpy(&mach_in, block.data() + 32, 4);
    CHECK_EQ(main_qos, 0x8ffull);
    CHECK_EQ(hint, 0x16f000000ull);
    CHECK_EQ(policy, 0x100u);
    CHECK_EQ(tsd_in, 0x12345678u);
    CHECK_EQ(mach_in, 0x87654321u);
  }
  // Invalid data pointer does not fault the bridge.
  r = bridge.dispatch(make_bsd(kBsdBsdthreadRegister,
                               {0x1, 0x2, 0x3, 0xdead000ull, 64, 0}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 0x400000DFull);
}

// ---------------------------------------------------------------------------
// 7. sysctl, csops and fcntl extras.
// ---------------------------------------------------------------------------
struct SysctlTestCtx {
  int calls = 0;
};

int sysctl_custom_cb(void* ctx, const int32_t* mib, uint32_t mib_len,
                     void* out, uint64_t cap, uint64_t* out_size) {
  SysctlTestCtx* state = static_cast<SysctlTestCtx*>(ctx);
  state->calls++;
  if (mib_len == 2 && mib[0] == 9 && mib[1] == 1) {
    const char text[] = "custom";
    if (cap < sizeof(text)) {
      *out_size = sizeof(text);
      return -static_cast<int>(cider::bridge::darwin::kDarwinENOMEM);
    }
    std::memcpy(out, text, sizeof(text));
    *out_size = sizeof(text);
    return 0;
  }
  if (mib_len == 2 && mib[0] == 9 && mib[1] == 2) {
    return 1;  // not handled: fall through to builtin -> ENOENT
  }
  return 1;
}

void test_sysctl_csops_fcntl() {
  using namespace cider::bridge::darwin;

  TempTree tree;
  CHECK(tree.init());
  TestMemory tm;
  CHECK(tm.init());
  GuestMemory& mem = tm.memory;
  BridgeConfig cfg = posix_config(tree.root.c_str(), "/");
  DarwinBridge bridge(make_guest_memory_view(mem), cfg);

  const uint64_t mib_addr = tm.addr(0x100);
  const uint64_t oldlen_addr = tm.addr(0x200);
  const uint64_t buf_addr = tm.addr(0x300);
  const uint64_t path_addr = tm.addr(0x600);
  const uint64_t path_out = tm.addr(0x700);
  const uint64_t scratch_u32 = tm.addr(0x800);

  auto call_sysctl = [&](DarwinBridge& b,
                         std::initializer_list<int32_t> mib_values,
                         uint64_t oldp, uint64_t oldlen,
                         uint64_t newp = 0) {
    int32_t mib[4] = {};
    size_t count = 0;
    for (int32_t value : mib_values) {
      if (count < 4) {
        mib[count++] = value;
      }
    }
    CHECK(guest_write(mem, mib_addr, mib, sizeof(mib)));
    return b.dispatch(make_bsd(
        kBsdSysctl, {mib_addr, count, oldp, oldlen, newp, 0}));
  };

  // kern.ostype -> "Darwin\0" (7 bytes)
  CHECK(guest_write_u64(mem, oldlen_addr, 64));
  BridgeDispatchResult r =
      call_sysctl(bridge, {1, 1}, buf_addr, oldlen_addr);
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 0u);
  {
    uint64_t len = 0;
    CHECK(guest_read_u64(mem, oldlen_addr, len));
    CHECK_EQ(len, 7u);
    const std::vector<uint8_t> bytes = guest_read(mem, buf_addr, 7);
    CHECK(std::memcmp(bytes.data(), "Darwin\0", 7) == 0);
  }

  // Size query with oldp == 0.
  CHECK(guest_write_u64(mem, oldlen_addr, 0));
  r = call_sysctl(bridge, {1, 1}, 0, oldlen_addr);
  CHECK(is_bsd_ok(r));
  {
    uint64_t len = 0;
    CHECK(guest_read_u64(mem, oldlen_addr, len));
    CHECK_EQ(len, 7u);
  }

  // hw.pagesize (4096), hw.machine, hw.ncpu.
  CHECK(guest_write_u64(mem, oldlen_addr, 8));
  r = call_sysctl(bridge, {6, 7}, buf_addr, oldlen_addr);
  CHECK(is_bsd_ok(r));
  {
    uint64_t value = 0;
    CHECK(guest_read_u64(mem, buf_addr, value));
    CHECK_EQ(value, 4096u);
  }
  CHECK(guest_write_u64(mem, oldlen_addr, 32));
  r = call_sysctl(bridge, {6, 1}, buf_addr, oldlen_addr);
  CHECK(is_bsd_ok(r));
  {
    const std::vector<uint8_t> bytes = guest_read(mem, buf_addr, 7);
    CHECK(std::memcmp(bytes.data(), "x86_64\0", 7) == 0);
  }
  CHECK(guest_write_u64(mem, oldlen_addr, 4));
  r = call_sysctl(bridge, {6, 3}, buf_addr, oldlen_addr);
  CHECK(is_bsd_ok(r));
  {
    uint32_t cpus = 0;
    CHECK(guest_read_u32(mem, buf_addr, cpus));
    CHECK(cpus > 0);
  }

  // Too small buffer -> ENOMEM.
  CHECK(guest_write_u64(mem, oldlen_addr, 4));
  r = call_sysctl(bridge, {1, 1}, buf_addr, oldlen_addr);
  CHECK(is_bsd_fail(r, kDarwinENOMEM));

  // Unknown MIB -> ENOENT; invalid oldlenp -> EFAULT.
  CHECK(guest_write_u64(mem, oldlen_addr, 0));
  r = call_sysctl(bridge, {99, 99}, 0, oldlen_addr);
  CHECK(is_bsd_fail(r, kDarwinENOENT));
  r = call_sysctl(bridge, {1, 1}, buf_addr, 0xdead000ull);
  CHECK(is_bsd_fail(r, kDarwinEFAULT));
  r = call_sysctl(bridge, {1, 1}, buf_addr, 0);
  CHECK(is_bsd_fail(r, kDarwinEFAULT));

  // SysctlCallbacks::lookup extension.
  {
    SysctlTestCtx sctx{};
    BridgeConfig cfg_custom = cfg;
    cfg_custom.sysctl.context = &sctx;
    cfg_custom.sysctl.lookup = &sysctl_custom_cb;
    TestMemory tm2;
    CHECK(tm2.init(0x110000000ull));
    DarwinBridge custom(make_guest_memory_view(tm2.memory), cfg_custom);
    GuestMemory& mem2 = tm2.memory;
    const uint64_t mib_addr2 = tm2.addr(0x100);
    const uint64_t oldlen_addr2 = tm2.addr(0x200);
    const uint64_t buf_addr2 = tm2.addr(0x300);
    auto call_custom = [&](std::initializer_list<int32_t> mib_values) {
      int32_t mib[4] = {};
      size_t count = 0;
      for (int32_t value : mib_values) {
        if (count < 4) mib[count++] = value;
      }
      CHECK(guest_write(mem2, mib_addr2, mib, sizeof(mib)));
      CHECK(guest_write_u64(mem2, oldlen_addr2, 32));
      return custom.dispatch(make_bsd(kBsdSysctl,
                                      {mib_addr2, count, buf_addr2,
                                       oldlen_addr2, 0, 0}));
    };
    r = call_custom({9, 1});
    CHECK(is_bsd_ok(r));
    CHECK_EQ(sctx.calls, 1);
    {
      const std::vector<uint8_t> bytes = guest_read(mem2, buf_addr2, 7);
      CHECK(std::memcmp(bytes.data(), "custom\0", 7) == 0);
    }
    r = call_custom({9, 2});
    CHECK(is_bsd_fail(r, kDarwinENOENT));
    CHECK_EQ(sctx.calls, 2);
  }

  // csops(pid, ops, uaddr, usize).
  {
    const uint64_t out = scratch_u32;
    r = bridge.dispatch(make_bsd(kBsdCsops, {0, 0, out, 4}));
    CHECK(is_bsd_ok(r));
    uint32_t status_flags = 0;
    CHECK(guest_read_u32(mem, out, status_flags));
    CHECK((status_flags & 0x1u) != 0);
    CHECK((status_flags & 0x20000000u) != 0);

    r = bridge.dispatch(make_bsd(kBsdCsops, {999999, 0, out, 4}));
    CHECK(is_bsd_fail(r, kDarwinESRCH));
    r = bridge.dispatch(make_bsd(kBsdCsops, {0, 0, 0xdead000ull, 4}));
    CHECK(is_bsd_fail(r, kDarwinEFAULT));

    r = bridge.dispatch(make_bsd(kBsdCsops, {0, 5, out, 20}));
    CHECK(is_bsd_ok(r));
    {
      const std::vector<uint8_t> zeros = guest_read(mem, out, 20);
      bool all_zero = true;
      for (uint8_t b : zeros) {
        all_zero = all_zero && (b == 0);
      }
      CHECK(all_zero);
    }
    r = bridge.dispatch(make_bsd(kBsdCsops, {0, 5, out, 10}));
    CHECK(is_bsd_fail(r, kDarwinERANGE));
    r = bridge.dispatch(make_bsd(kBsdCsops, {0, 6, out, 8}));
    CHECK(is_bsd_ok(r));
    uint64_t off = 1;
    CHECK(guest_read_u64(mem, out, off));
    CHECK_EQ(off, 0u);
    r = bridge.dispatch(make_bsd(kBsdCsops, {0, 6, out, 4}));
    CHECK(is_bsd_fail(r, kDarwinERANGE));
    r = bridge.dispatch(make_bsd(kBsdCsops, {0, 10, out, 16}));
    CHECK(is_bsd_fail(r, kDarwinENOENT));
    r = bridge.dispatch(make_bsd(kBsdCsops, {0, 17, out, 4}));
    CHECK(is_bsd_ok(r));
    uint32_t category = 0;
    CHECK(guest_read_u32(mem, out, category));
    CHECK_EQ(category, 1u);
    r = bridge.dispatch(make_bsd(kBsdCsops, {0, 1, out, 0}));
    CHECK(is_bsd_ok(r));
    r = bridge.dispatch(make_bsd(kBsdCsops, {0, 999, out, 4}));
    CHECK(is_bsd_fail(r, kDarwinEINVAL));
  }

  // fcntl F_GETFD/SETFD/GETFL/SETFL/DUPFD/GETPATH/unknown.
  CHECK(guest_write_str(mem, path_addr, "/fcntl.txt"));
  r = bridge.dispatch(make_bsd(
      kBsdOpen, {path_addr, kDarwinO_RDWR | kDarwinO_CREAT | kDarwinO_TRUNC,
                 0600}));
  CHECK(is_bsd_ok(r));
  const int fd = static_cast<int>(r.trap.v0);
  CHECK(fd >= 0);

  r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(fd),
                                           kDarwinF_GETFD, 0}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 0u);
  r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(fd),
                                           kDarwinF_SETFD, 1}));
  CHECK(is_bsd_ok(r));
  r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(fd),
                                           kDarwinF_GETFD, 0}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0, 1u);

  r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(fd),
                                           kDarwinF_GETFL, 0}));
  CHECK(is_bsd_ok(r));
  CHECK_EQ(r.trap.v0 & kDarwinO_ACCMODE, static_cast<uint64_t>(kDarwinO_RDWR));
  r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(fd),
                                           kDarwinF_SETFL, kDarwinO_APPEND}));
  CHECK(is_bsd_ok(r));
  r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(fd),
                                           kDarwinF_GETFL, 0}));
  CHECK(is_bsd_ok(r));
  CHECK((r.trap.v0 & kDarwinO_APPEND) != 0);

  r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(fd),
                                           kDarwinF_DUPFD, 0}));
  CHECK(is_bsd_ok(r));
  const int dup_fd = static_cast<int>(r.trap.v0);
  CHECK(dup_fd >= 0 && dup_fd != fd);

  r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(fd),
                                           kDarwinF_GETPATH, path_out}));
  CHECK(is_bsd_ok(r));
  {
    const std::vector<uint8_t> bytes = guest_read(mem, path_out, 32);
    CHECK(std::strcmp(reinterpret_cast<const char*>(bytes.data()),
                      "/fcntl.txt") == 0);
  }
  r = bridge.dispatch(make_bsd(kBsdFcntl, {static_cast<uint64_t>(fd), 12345, 0}));
  CHECK(is_bsd_fail(r, kDarwinEINVAL));

  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(dup_fd)}));
  CHECK(is_bsd_ok(r));
  r = bridge.dispatch(make_bsd(kBsdClose, {static_cast<uint64_t>(fd)}));
  CHECK(is_bsd_ok(r));
}

// ---------------------------------------------------------------------------
// 8. Unknown calls, invalid contract, exit action.
// ---------------------------------------------------------------------------
void test_misc_errors() {
  using namespace cider::bridge::darwin;

  TestMemory tm;
  CHECK(tm.init());
  BridgeConfig cfg = posix_config("/", "/");
  DarwinBridge bridge(make_guest_memory_view(tm.memory), cfg);

  BridgeDispatchResult r = bridge.dispatch(make_bsd(999999));
  CHECK(is_bsd_fail(r, kDarwinENOSYS));

  TrapRequest bad = make_bsd(kBsdGetpid);
  bad.contract_version = 99;
  r = bridge.dispatch(bad);
  CHECK(r.status == BridgeDispatchStatus::invalid_request);
  CHECK(r.trap.carry == 1);
  CHECK_EQ(r.trap.errno_value, kDarwinEINVAL);

  TrapRequest exit_req = make_bsd(kBsdExit, {42});
  r = bridge.dispatch(exit_req);
  CHECK(r.status == BridgeDispatchStatus::ok);
  CHECK(r.trap.action == TrapAction::Exit);
  CHECK((r.trap.flags & cider::api::kTrapResultFlagExitCodeValid) != 0);
  CHECK_EQ(r.trap.exit_code, 42);
  CHECK_EQ(r.trap.carry, 0);

  TrapRequest missing = make_bsd(kBsdWrite, {}, 0);
  r = bridge.dispatch(missing);
  CHECK(r.status == BridgeDispatchStatus::invalid_request);
  CHECK(r.trap.carry == 1);
  CHECK_EQ(r.trap.errno_value, kDarwinEINVAL);

  r = bridge.dispatch(make_machdep(0x3000099u, 99));
  CHECK(r.status == BridgeDispatchStatus::ok);
  CHECK(r.trap.carry == 0);
  CHECK_EQ(r.trap.v0, static_cast<uint64_t>(kDarwinENOSYS));
}

}  // namespace

int main() {
  test_abi_and_errno();
  test_rootfs_paths();
  test_process_callbacks();
  test_file_roundtrip();
  test_mmap_munmap_mprotect();
  test_symlinked_host_root();
  test_machdep_and_mach();
  test_sysctl_csops_fcntl();
  test_misc_errors();

  if (g_failures == 0) {
    std::printf("B5 bridge tests PASS (%d checks)\n", g_checks);
    return 0;
  }
  std::fprintf(stderr, "B5 bridge tests FAIL (%d failures / %d checks)\n",
               g_failures, g_checks);
  return 1;
}

