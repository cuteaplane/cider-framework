// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D3 (bsd-startup + shell) unit tests.
// Covers:
//   shared_region_check_np(294), sysctlbyname(274), *_nocancel forwarding
//   (396-399/406/412/414), proc_info(336), access(33), readlink(58),
//   getattrlist(220), fgetattrlist(228), fsgetpath(427), getentropy(500),
//   csrctl(483), sigaction(46), sigprocmask(48), __pthread_sigmask(329),
//   getpgrp(81), getrlimit(194), chdir(12), rootfs confinement, error paths
//   and host signal/SUD isolation.

#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "api/cpu.h"
#include "api/trap.h"
#include "api/vm.h"
#include "arch/x86_64/machine/sysctl.h"
#include "bridge/darwin/bsd_startup/bsd_startup.h"
#include "bridge/darwin/bsd_startup/startup_abi.h"
#include "bridge/darwin/bsd_startup/startup_common.h"
#include "bridge/darwin/bsd_startup/startup_services.h"
#include "bridge/darwin/darwin_abi.h"
#include "bridge/darwin/darwin_bridge.h"
#include "bridge/darwin/guest_memory_view.h"
#include "bridge/darwin/host_services.h"
#include "bridge/darwin/rootfs.h"
#include "bridge/darwin/shell/shell_support.h"
#include "host/linux/vm/layout.h"

namespace {

using cider::api::GuestRange;
using cider::api::MemoryProtection;
using cider::api::Reservation;
using cider::api::ReserveRequest;
using cider::api::TrapAction;
using cider::api::TrapClass;
using cider::api::TrapRequest;
using cider::api::TrapResult;
using cider::api::VmError;
using cider::api::VmStatus;
using cider::bridge::darwin::BridgeConfig;
using cider::bridge::darwin::BridgeDispatchResult;
using cider::bridge::darwin::BridgeDispatchStatus;
using cider::bridge::darwin::DarwinBridge;
using cider::bridge::darwin::DarwinIovec;
using cider::bridge::darwin::FileCallbacks;
using cider::bridge::darwin::GuestMemoryView;
using cider::bridge::darwin::HostStat;
using cider::bridge::darwin::PosixHostCallbacks;
using cider::bridge::darwin::ProcessCallbacks;
using cider::bridge::darwin::Rootfs;
using cider::bridge::darwin::kDarwinHostPathMax;
using cider::bridge::darwin::kDarwinPathMax;
using cider::bridge::darwin::kDarwinEACCES;
using cider::bridge::darwin::kDarwinEBADF;
using cider::bridge::darwin::kDarwinEINVAL;
using cider::bridge::darwin::kDarwinEIO;
using cider::bridge::darwin::kDarwinENAMETOOLONG;
using cider::bridge::darwin::kDarwinENOENT;
using cider::bridge::darwin::kDarwinENOMEM;
using cider::bridge::darwin::kDarwinENOSPC;
using cider::bridge::darwin::kDarwinENOSYS;
using cider::bridge::darwin::kDarwinENOTDIR;
using cider::bridge::darwin::kDarwinENOTSUP;
using cider::bridge::darwin::kDarwinEPERM;
using cider::bridge::darwin::kDarwinESRCH;
using cider::bridge::darwin::kDarwinEFAULT;
using cider::bridge::darwin::darwin_errno_from_linux;
using cider::bridge::darwin::darwin_syscall;
using cider::bridge::darwin::dev_from_linux;
using cider::bridge::darwin::startup::BsdStartup;
using cider::bridge::darwin::startup::DarwinAttrList;
using cider::bridge::darwin::startup::DarwinRlimit;
using cider::bridge::darwin::startup::DarwinSigActionKernel;
using cider::bridge::darwin::startup::DarwinSigActionUser;
using cider::bridge::darwin::startup::HostStatFs;
using cider::bridge::darwin::startup::StartupDispatchResult;
using cider::bridge::darwin::startup::StartupServices;
using cider::bridge::darwin::shell::ShellServices;
using cider::bridge::darwin::shell::ShellSupport;
using HostGuestMemory = cider::host::linuxvm::GuestMemory;
namespace startup = cider::bridge::darwin::startup;
namespace st = cider::bridge::darwin::startup;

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

#define CHECK_EQ(actual, expected)                                         \
  do {                                                                     \
    ++g_checks;                                                            \
    const auto _a = (actual);                                              \
    const auto _e = (expected);                                            \
    if (!(_a == _e)) {                                                     \
      std::fprintf(stderr, "FAIL %s:%d: %s == %s (got %lld, want %lld)\n", \
                   __FILE__, __LINE__, #actual, #expected,                 \
                   static_cast<long long>(_a), static_cast<long long>(_e));\
      ++g_failures;                                                        \
    }                                                                      \
  } while (0)

static_assert(sizeof(DarwinSigActionKernel) == 24);
static_assert(sizeof(DarwinSigActionUser) == 16);
static_assert(sizeof(DarwinRlimit) == 16);
static_assert(sizeof(DarwinAttrList) == 24);

// Guest scratch offsets (16 pages, 64 KiB).
constexpr uint64_t kPath1 = 0x0000;
constexpr uint64_t kBuf1 = 0x1000;
constexpr uint64_t kBuf2 = 0x5000;
constexpr uint64_t kAlist = 0x9000;
constexpr uint64_t kPtr1 = 0x9100;
constexpr uint64_t kPtr2 = 0x9200;
constexpr uint64_t kSigNew = 0x9400;
constexpr uint64_t kSigOld = 0x9500;
constexpr uint64_t kRlim = 0x9600;
constexpr uint64_t kIov = 0x9700;
constexpr uint64_t kData1 = 0xA000;
constexpr uint64_t kData2 = 0xB000;
constexpr uint64_t kRoPage = 0xF000;  // last page, protected read-only per test

bool guest_write(HostGuestMemory& memory, uint64_t address, const void* data,
                 size_t length) {
  VmError error{};
  return memory.copy_out(address, data, length, error) == VmStatus::ok;
}

bool guest_read(HostGuestMemory& memory, uint64_t address, void* out,
                size_t length) {
  VmError error{};
  return memory.copy_in(out, address, length, error) == VmStatus::ok;
}

std::vector<uint8_t> guest_read_vec(HostGuestMemory& memory, uint64_t address,
                                    size_t length) {
  std::vector<uint8_t> out(length, 0);
  if (!guest_read(memory, address, out.data(), length)) {
    return {};
  }
  return out;
}

bool guest_write_u32(HostGuestMemory& memory, uint64_t address, uint32_t value) {
  return guest_write(memory, address, &value, sizeof(value));
}

bool guest_write_u64(HostGuestMemory& memory, uint64_t address, uint64_t value) {
  return guest_write(memory, address, &value, sizeof(value));
}

uint32_t guest_read_u32(HostGuestMemory& memory, uint64_t address) {
  uint32_t value = 0;
  (void)guest_read(memory, address, &value, sizeof(value));
  return value;
}

uint64_t guest_read_u64(HostGuestMemory& memory, uint64_t address) {
  uint64_t value = 0;
  (void)guest_read(memory, address, &value, sizeof(value));
  return value;
}

uint32_t rd_u32(const std::vector<uint8_t>& b, size_t off) {
  if (off + 4 > b.size()) return 0;
  uint32_t v = 0;
  std::memcpy(&v, b.data() + off, 4);
  return v;
}

uint64_t rd_u64(const std::vector<uint8_t>& b, size_t off) {
  if (off + 8 > b.size()) return 0;
  uint64_t v = 0;
  std::memcpy(&v, b.data() + off, 8);
  return v;
}

bool write_host_file(const std::filesystem::path& path,
                     const std::string& content) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out) return false;
  out.write(content.data(), static_cast<std::streamsize>(content.size()));
  return out.good();
}

struct TempTree {
  std::filesystem::path base;
  std::filesystem::path root;

  bool init() {
    char tmpl[] = "/tmp/cider-d3-XXXXXX";
    char* created = ::mkdtemp(tmpl);
    if (created == nullptr) return false;
    base = created;
    root = base / "root";
    std::error_code ec;
    std::filesystem::create_directories(root / "bin", ec);
    std::filesystem::create_directories(root / "dir" / "sub", ec);
    std::filesystem::create_directories(root / "a" / "b", ec);
    if (!write_host_file(root / "bin" / "hello", "hello world\n")) return false;
    if (!write_host_file(root / "dir" / "file.txt", "cider-data-123"))
      return false;
    if (!write_host_file(root / "dir" / "sub" / "note.txt", "note"))
      return false;
    if (!write_host_file(root / "a" / "b" / "deep.txt", "deep")) return false;
    if (!write_host_file(base / "outside.txt", "secret")) return false;
    std::filesystem::create_symlink("dir/file.txt", root / "rel_link", ec);
    ec.clear();
    std::filesystem::create_symlink("dir", root / "dirlink", ec);
    ec.clear();
    std::filesystem::create_symlink("missing-target", root / "dangling", ec);
    ec.clear();
    std::filesystem::create_symlink("/etc/passwd", root / "escape", ec);
    ec.clear();
    std::filesystem::create_symlink("/etc", root / "escape_dir", ec);
    ec.clear();
    std::filesystem::create_symlink("../outside.txt", root / "escape_rel", ec);
    return true;
  }

  ~TempTree() {
    if (!base.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(base, ec);
    }
  }
};

struct TestId {
  int32_t pid = 4242;
  int32_t ppid = 1;
  uint32_t uid = 501;
  uint32_t euid = 501;
  uint32_t gid = 20;
  uint32_t egid = 20;
  int issetugid = 0;
};

int32_t id_getpid(void* c) { return static_cast<TestId*>(c)->pid; }
int32_t id_getppid(void* c) { return static_cast<TestId*>(c)->ppid; }
uint32_t id_getuid(void* c) { return static_cast<TestId*>(c)->uid; }
uint32_t id_geteuid(void* c) { return static_cast<TestId*>(c)->euid; }
uint32_t id_getgid(void* c) { return static_cast<TestId*>(c)->gid; }
uint32_t id_getegid(void* c) { return static_cast<TestId*>(c)->egid; }
int id_issetugid(void* c) { return static_cast<TestId*>(c)->issetugid; }

struct PathBinding {
  std::string canonical_root;
  Rootfs rootfs;
  FileCallbacks canon;

  bool init(const std::string& root) {
    char resolved[PATH_MAX] = {};
    if (::realpath(root.c_str(), resolved) == nullptr) return false;
    canonical_root = resolved;
    canon = PosixHostCallbacks::file();
    return rootfs.init(canonical_root.c_str(), "/");
  }

  bool inside_root(const std::string& path) const {
    if (canonical_root == "/") return !path.empty() && path[0] == '/';
    if (path.size() < canonical_root.size()) return false;
    if (path.compare(0, canonical_root.size(), canonical_root) != 0)
      return false;
    return path.size() == canonical_root.size() ||
           path[canonical_root.size()] == '/';
  }

  int32_t resolve(const char* base_guest, const char* raw_guest,
                  bool follow_final, char* host_out, size_t host_cap,
                  char* guest_out, size_t guest_cap) const {
    char host[kDarwinHostPathMax] = {};
    char guest[kDarwinPathMax] = {};
    int32_t st = rootfs.resolve_host_path(base_guest ? base_guest : "/",
                                          raw_guest, host, sizeof(host), guest,
                                          sizeof(guest));
    if (st != 0) return st;
    char resolved[kDarwinHostPathMax] = {};
    if (canon.canonicalize != nullptr) {
      errno = 0;
      if (canon.canonicalize(canon.context, host, follow_final, resolved,
                             sizeof(resolved)) != 0) {
        return darwin_errno_from_linux(errno != 0 ? errno : EACCES);
      }
    } else {
      std::strncpy(resolved, host, sizeof(resolved) - 1);
    }
    if (!inside_root(resolved)) return kDarwinEACCES;
    const size_t len = std::strlen(resolved);
    if (len + 1 > host_cap) return kDarwinENAMETOOLONG;
    std::memcpy(host_out, resolved, len + 1);
    if (guest_out != nullptr && guest_cap > 0) {
      const size_t glen = std::strlen(guest);
      if (glen + 1 > guest_cap) return kDarwinENAMETOOLONG;
      std::memcpy(guest_out, guest, glen + 1);
    }
    return 0;
  }

  static int32_t resolve_cb(void* context, const char* base_guest,
                            const char* raw_guest, bool follow_final,
                            char* host_out, size_t host_cap, char* guest_out,
                            size_t guest_cap) {
    return static_cast<const PathBinding*>(context)->resolve(
        base_guest, raw_guest, follow_final, host_out, host_cap, guest_out,
        guest_cap);
  }

  static int32_t guest_from_host_cb(void* context, const char* host_path,
                                    char* guest_out, size_t guest_cap) {
    return static_cast<const PathBinding*>(context)->rootfs.guest_path_from_host(
        host_path, guest_out, guest_cap);
  }
};

struct TestContext {
  TestId id;
  std::string exe_path = "/usr/bin/uname";
  int32_t proc_pgid = 4242;
  int32_t shell_pgid = 777;

  int32_t access_result = 0;
  int32_t access_count = 0;
  int32_t access_mode = -1;
  std::string access_host;

  int32_t entropy_result = 0;
  int32_t entropy_calls = 0;
  int32_t entropy_last_len = 0;
  uint8_t entropy_next = 0x10;

  HostStatFs statfs{};
  int32_t statfs_result = 0;

  int32_t rlimit_result = 0;
  int32_t rlimit_calls = 0;
  int32_t rlimit_last_resource = -1;
  DarwinRlimit rlimit_value{0x1111222233334444ull, 0x5555666677778888ull};

  DarwinBridge* bridge = nullptr;
  int32_t forward_calls = 0;
  uint32_t last_mapped_call = 0;

  std::string cwd_notified;
  int32_t cwd_notify_count = 0;

  int32_t fsgetpath_lookup_result = kDarwinENOENT;
  int32_t fsgetpath_lookup_fsid = 0;
  uint64_t fsgetpath_lookup_objid = 0;
  std::string fsgetpath_lookup_path;
  int32_t fsgetpath_lookup_calls = 0;
};

int32_t ctx_access(void* c, const char* host_path, int32_t mode) {
  auto* ctx = static_cast<TestContext*>(c);
  if (ctx->access_result != 0) {
    return ctx->access_result;
  }
  if (host_path == nullptr || ::access(host_path, F_OK) != 0) {
    return darwin_errno_from_linux(errno != 0 ? errno : ENOENT);
  }
  ++ctx->access_count;
  ctx->access_host = host_path;
  ctx->access_mode = mode;
  return 0;
}

int32_t ctx_statfs(void* c, const char*, HostStatFs* out) {
  auto* ctx = static_cast<TestContext*>(c);
  if (ctx->statfs_result == 0 && out != nullptr) {
    *out = ctx->statfs;
  }
  return ctx->statfs_result;
}

int32_t ctx_fill_entropy(void* c, uint8_t* out, size_t len) {
  auto* ctx = static_cast<TestContext*>(c);
  ++ctx->entropy_calls;
  ctx->entropy_last_len = static_cast<int32_t>(len);
  if (ctx->entropy_result != 0) return ctx->entropy_result;
  for (size_t i = 0; i < len; ++i) {
    out[i] = static_cast<uint8_t>(ctx->entropy_next + i);
  }
  ctx->entropy_next = static_cast<uint8_t>(ctx->entropy_next + len);
  return 0;
}

int32_t ctx_exe_path(void* c, char* out, size_t cap) {
  auto* ctx = static_cast<TestContext*>(c);
  const size_t len = ctx->exe_path.size();
  if (len + 1 > cap) return kDarwinENAMETOOLONG;
  std::memcpy(out, ctx->exe_path.data(), len + 1);
  return 0;
}

int32_t ctx_proc_pgid(void* c) {
  return static_cast<TestContext*>(c)->proc_pgid;
}

int32_t ctx_shell_pgid(void* c) {
  return static_cast<TestContext*>(c)->shell_pgid;
}

int32_t ctx_shell_getrlimit(void* c, int32_t resource, DarwinRlimit* out) {
  auto* ctx = static_cast<TestContext*>(c);
  ++ctx->rlimit_calls;
  ctx->rlimit_last_resource = resource;
  if (ctx->rlimit_result != 0) return ctx->rlimit_result;
  *out = ctx->rlimit_value;
  return 0;
}

bool ctx_forward(void* c, uint32_t mapped_call, const TrapRequest& request,
                 TrapResult& out) {
  auto* ctx = static_cast<TestContext*>(c);
  ++ctx->forward_calls;
  ctx->last_mapped_call = mapped_call;
  if (ctx->bridge == nullptr) return false;
  const BridgeDispatchResult r = ctx->bridge->dispatch(request);
  if (r.status != BridgeDispatchStatus::ok) return false;
  out = r.trap;
  return true;
}

void ctx_cwd_changed(void* c, const char* guest_cwd) {
  auto* ctx = static_cast<TestContext*>(c);
  ++ctx->cwd_notify_count;
  ctx->cwd_notified = guest_cwd != nullptr ? guest_cwd : "";
}

int32_t ctx_fsgetpath_lookup(void* c, int32_t fsid0, uint64_t objid,
                             char* guest_out, size_t cap) {
  auto* ctx = static_cast<TestContext*>(c);
  ++ctx->fsgetpath_lookup_calls;
  if (fsid0 == ctx->fsgetpath_lookup_fsid &&
      objid == ctx->fsgetpath_lookup_objid &&
      !ctx->fsgetpath_lookup_path.empty()) {
    if (ctx->fsgetpath_lookup_path.size() + 1 > cap) {
      return kDarwinENAMETOOLONG;
    }
    std::memcpy(guest_out, ctx->fsgetpath_lookup_path.c_str(),
                ctx->fsgetpath_lookup_path.size() + 1);
    return 0;
  }
  return ctx->fsgetpath_lookup_result;
}

struct TestMemory {
  static constexpr uint64_t kBase = 0x100000000ull;  // 4 GiB
  static constexpr uint64_t kPages = 16;
  static constexpr uint64_t kSize = kPages * 4096;

  HostGuestMemory memory;
  uint64_t base = kBase;

  bool init() {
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
};

struct Env {
  TempTree tree;
  TestMemory mem;
  GuestMemoryView view{};
  PathBinding binding;
  TestContext ctx;
  StartupServices services{};
  std::unique_ptr<DarwinBridge> bridge;
  std::unique_ptr<BsdStartup> startup;
  std::unique_ptr<ShellSupport> shell;
  ShellServices shell_services{};

  bool init() {
    if (!tree.init()) return false;
    if (!binding.init(tree.root.string())) return false;
    if (!mem.init()) return false;
    view = cider::bridge::darwin::make_guest_memory_view(mem.memory);
    ctx.id = TestId{};
    ctx.bridge = nullptr;

    BridgeConfig bc{};
    bc.host_root = binding.canonical_root.c_str();
    bc.guest_cwd = "/";
    bc.file = PosixHostCallbacks::file();
    bc.clock = PosixHostCallbacks::clock();
    bc.process = PosixHostCallbacks::process();
    bc.process.context = &ctx.id;
    bc.process.getpid = &id_getpid;
    bc.process.getppid = &id_getppid;
    bc.process.getuid = &id_getuid;
    bc.process.geteuid = &id_geteuid;
    bc.process.getgid = &id_getgid;
    bc.process.getegid = &id_getegid;
    bc.process.issetugid = &id_issetugid;
    bridge = std::make_unique<DarwinBridge>(view, bc);
    ctx.bridge = bridge.get();

    services.path.context = &binding;
    services.path.resolve_guest_path = &PathBinding::resolve_cb;
    services.path.guest_path_from_host = &PathBinding::guest_from_host_cb;
    services.file = PosixHostCallbacks::file();
    services.process = bc.process;
    services.host_fs = startup::posix_host_fs_callbacks();
    services.host_fs.context = &ctx;
    services.host_fs.access_host = &ctx_access;
    services.host_fs.statfs_host = &ctx_statfs;
    services.host_fs.fill_entropy = &ctx_fill_entropy;
    services.proc.context = &ctx;
    services.proc.executable_path = &ctx_exe_path;
    services.proc.getpgrp = &ctx_proc_pgid;
    services.proc.platform = startup::kProcPlatformMacOS;
    services.proc.virtual_size = 0x200000000ull;
    services.proc.resident_size = 0x04000000ull;
    services.proc.start_time_sec = 1700000000ull;
    services.proc.start_time_usec = 123456ull;
    services.forward.context = &ctx;
    services.forward.forward = &ctx_forward;
    services.fsgetpath.context = &ctx;
    services.fsgetpath.lookup = &ctx_fsgetpath_lookup;
    startup = std::make_unique<BsdStartup>(view, services);

    shell_services.path = services.path;
    shell_services.file = services.file;
    shell_services.process = services.process;
    shell_services.context = &ctx;
    shell_services.getpgrp = &ctx_shell_pgid;
    shell_services.getrlimit = nullptr;  // default POSIX mapping
    shell_services.on_cwd_changed = &ctx_cwd_changed;
    shell = std::make_unique<ShellSupport>(view, shell_services);
    return true;
  }

  uint64_t at(uint64_t offset) const { return mem.base + offset; }

  bool protect_ro(uint64_t offset) {
    VmError error{};
    const uint64_t start = mem.base + offset;
    return mem.memory.protect(GuestRange{start, start + 4096},
                              MemoryProtection::read, error) == VmStatus::ok;
  }
};

TrapRequest make_bsd(uint32_t call_number,
                     std::initializer_list<uint64_t> args = {},
                     uint8_t mask = 0x3f) {
  TrapRequest request{};
  request.contract_version = cider::api::kTrapContractVersion;
  request.trap_class = TrapClass::bsd;
  request.raw_call_number =
      darwin_syscall(cider::bridge::darwin::kSyscallClassBsd, call_number);
  request.call_number = call_number;
  request.valid_arg_mask = mask;
  size_t index = 0;
  for (uint64_t value : args) {
    if (index < request.args.size()) request.args[index++] = value;
  }
  return request;
}

bool is_handled_ok(const StartupDispatchResult& r) {
  return r.handled && r.trap.contract_version == cider::api::kTrapContractVersion &&
         r.trap.action == TrapAction::Return && r.trap.carry == 0;
}

bool is_handled_fail(const StartupDispatchResult& r, int32_t expected_errno) {
  return r.handled && r.trap.contract_version == cider::api::kTrapContractVersion &&
         r.trap.action == TrapAction::Return && r.trap.carry == 1 &&
         (r.trap.flags & cider::api::kTrapResultFlagErrnoValid) != 0 &&
         r.trap.errno_value == expected_errno;
}

bool write_cstring(HostGuestMemory& mem, uint64_t address, const std::string& s) {
  return guest_write(mem, address, s.c_str(), s.size() + 1);
}

void write_attrlist(HostGuestMemory& mem, uint64_t address, uint32_t common,
                    uint32_t dir = 0, uint32_t file = 0, uint32_t vol = 0,
                    uint32_t fork = 0, uint16_t bitmapcount = 5) {
  DarwinAttrList al{};
  al.bitmapcount = bitmapcount;
  al.reserved = 0;
  al.commonattr = common;
  al.volattr = vol;
  al.dirattr = dir;
  al.fileattr = file;
  al.forkattr = fork;
  CHECK(guest_write(mem, address, &al, sizeof(al)));
}

// Read an attrreference_t at fixed buffer offset ref_off and verify the
// NUL-terminated string at ref_off + offset.
bool check_ref_string(const std::vector<uint8_t>& out, size_t ref_off,
                      const std::string& expected) {
  if (ref_off + 8 > out.size()) return false;
  const uint32_t off = rd_u32(out, ref_off);
  const uint32_t len = rd_u32(out, ref_off + 4);
  if (len != expected.size() + 1) return false;
  const size_t data_off = ref_off + off;
  if (data_off + len > out.size()) return false;
  return std::memcmp(out.data() + data_off, expected.c_str(), len) == 0;
}

// ---------------------------------------------------------------------------
// 0. Dispatch ownership and malformed request boundaries.
// ---------------------------------------------------------------------------
void test_dispatch_boundaries() {
  Env env;
  CHECK(env.init());
  CHECK(env.startup != nullptr);
  CHECK(env.shell != nullptr);

  // Unknown BSD call numbers are not handled.
  CHECK(!env.startup->dispatch(make_bsd(9999)).handled);
  CHECK(!env.shell->dispatch(make_bsd(9999)).handled);

  // Non-BSD trap classes are never claimed.
  TrapRequest mach = make_bsd(294, {env.at(kPtr1)});
  mach.trap_class = TrapClass::mach;
  CHECK(!env.startup->dispatch(mach).handled);

  // Wrong contract version is ignored.
  TrapRequest stale = make_bsd(274);
  stale.contract_version = 99;
  CHECK(!env.startup->dispatch(stale).handled);
  CHECK(!env.shell->dispatch(stale).handled);

  // Missing mandatory args produce Darwin errors, never crashes.
  CHECK(is_handled_fail(env.startup->dispatch(make_bsd(startup::kBsdSharedRegionCheckNp, {}, 0x0)),
                        kDarwinEFAULT));
  CHECK(is_handled_fail(env.startup->dispatch(make_bsd(startup::kBsdSysctlbyname, {env.at(kPath1)}, 0x1)),
                        kDarwinEINVAL));
  CHECK(is_handled_fail(env.startup->dispatch(make_bsd(startup::kBsdCsrctl, {}, 0x0)),
                        kDarwinEINVAL));
  CHECK(is_handled_fail(env.shell->dispatch(make_bsd(startup::kBsdSigaction, {}, 0x0)),
                        kDarwinEINVAL));
  CHECK(is_handled_fail(env.shell->dispatch(make_bsd(startup::kBsdGetrlimit, {}, 0x0)),
                        kDarwinEINVAL));
  CHECK(is_handled_fail(env.shell->dispatch(make_bsd(startup::kBsdChdir, {}, 0x0)),
                        kDarwinEINVAL));

  // Query-only sigprocmask with all-null pointers succeeds without args.
  CHECK(is_handled_ok(env.shell->dispatch(make_bsd(startup::kBsdSigprocmask, {0, 0, 0}))));
}

// ---------------------------------------------------------------------------
// 1. shared_region_check_np(294).
// ---------------------------------------------------------------------------
void test_shared_region_check_np() {
  Env env;
  CHECK(env.init());

  const uint64_t ptr = env.at(kPtr1);
  const uint64_t canary = 0xCAFEBABEDEADBEEFull;
  CHECK(guest_write_u64(env.mem.memory, ptr, canary));

  // Cache not ready: must never report success and must leave the output
  // untouched.
  StartupDispatchResult r = env.startup->dispatch(
      make_bsd(startup::kBsdSharedRegionCheckNp, {ptr}));
  CHECK(is_handled_fail(r, kDarwinENOMEM));
  CHECK_EQ(guest_read_u64(env.mem.memory, ptr), canary);

  // -1 (DYLD_VM_END_MWL) completion sentinel succeeds without caching/deref.
  r = env.startup->dispatch(make_bsd(
      startup::kBsdSharedRegionCheckNp, {~uint64_t{0}}));
  CHECK(is_handled_ok(r));
  r = env.startup->dispatch(
      make_bsd(startup::kBsdSharedRegionCheckNp, {~uint64_t{0}}, 0x1));
  CHECK(is_handled_ok(r));

  // Ready with zero base is not a usable shared region.
  env.startup->configure_shared_region(true, 0);
  r = env.startup->dispatch(
      make_bsd(startup::kBsdSharedRegionCheckNp, {ptr}));
  CHECK(is_handled_fail(r, kDarwinENOMEM));
  CHECK_EQ(guest_read_u64(env.mem.memory, ptr), canary);

  // Ready with an actual base writes it into guest memory.
  const uint64_t cache_base = 0x7FF800000000ull;
  env.startup->configure_shared_region(true, cache_base);
  CHECK(env.startup->shared_region_ready());
  CHECK_EQ(env.startup->shared_region_base(), cache_base);
  r = env.startup->dispatch(make_bsd(
      startup::kBsdSharedRegionCheckNp, {ptr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(guest_read_u64(env.mem.memory, ptr), cache_base);

  // Bad pointers (NULL, unmapped, read-only) return EFAULT.
  r = env.startup->dispatch(
      make_bsd(startup::kBsdSharedRegionCheckNp, {0}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(startup::kBsdSharedRegionCheckNp,
                                     {env.mem.base + 0x200000ull}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));

  const uint64_t ro = env.at(kRoPage);
  const uint64_t ro_canary = 0x1122334455667788ull;
  CHECK(guest_write_u64(env.mem.memory, ro, ro_canary));
  CHECK(env.protect_ro(kRoPage));
  r = env.startup->dispatch(
      make_bsd(startup::kBsdSharedRegionCheckNp, {ro}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  CHECK_EQ(guest_read_u64(env.mem.memory, ro), ro_canary);

  // Ready -> not ready transitions must fail again.
  env.startup->set_shared_region_ready(false);
  CHECK(guest_write_u64(env.mem.memory, ptr, canary));
  r = env.startup->dispatch(
      make_bsd(startup::kBsdSharedRegionCheckNp, {ptr}));
  CHECK(is_handled_fail(r, kDarwinENOMEM));
  CHECK_EQ(guest_read_u64(env.mem.memory, ptr), canary);

  // set_shared_region_base + ready toggles.
  env.startup->configure_shared_region(false, 0);
  env.startup->set_shared_region_base(cache_base);
  CHECK(!env.startup->shared_region_ready());
  env.startup->set_shared_region_ready(true);
  CHECK(env.startup->shared_region_ready());
  r = env.startup->dispatch(
      make_bsd(startup::kBsdSharedRegionCheckNp, {ptr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(guest_read_u64(env.mem.memory, ptr), cache_base);
}

// ---------------------------------------------------------------------------
// 2. sysctlbyname(274) reusing the B3 machine table.
// ---------------------------------------------------------------------------
void test_sysctlbyname() {
  Env env;
  CHECK(env.init());

  auto query_sysctl = [&](const std::string& name, bool include_nul,
                          uint64_t oldp, uint64_t oldlen_addr,
                          uint64_t newp = 0, uint64_t newlen = 0) {
    CHECK(write_cstring(env.mem.memory, env.at(kPath1), name));
    const uint64_t namelen = include_nul ? name.size() + 1 : name.size();
    return env.startup->dispatch(make_bsd(
        startup::kBsdSysctlbyname,
        {env.at(kPath1), namelen, oldp, oldlen_addr, newp, newlen}));
  };

  const char* names[] = {"hw.machine", "kern.ostype", "kern.osrelease",
                         "kern.hostname", "kern.version"};
  for (const char* raw_name : names) {
    const std::string name = raw_name;
    cider::arch::x86_64::machine::SysctlValue b3{};
    CHECK(cider::arch::x86_64::machine::sysctlbyname(name, b3));
    CHECK(b3.type == cider::arch::x86_64::machine::SysctlType::string);
    const std::string expected = b3.as_string() != nullptr ? b3.as_string() : "";
    const uint64_t required = expected.size() + 1;

    // Length probe: oldp == NULL, *oldlenp receives the full size.
    CHECK(guest_write_u64(env.mem.memory, env.at(kPtr1), 0));
    StartupDispatchResult r =
        query_sysctl(name, false, 0, env.at(kPtr1));
    CHECK(is_handled_ok(r));
    CHECK_EQ(guest_read_u64(env.mem.memory, env.at(kPtr1)), required);

    // Also accept namelen including the trailing NUL.
    r = query_sysctl(name, true, 0, env.at(kPtr1));
    CHECK(is_handled_ok(r));
    CHECK_EQ(guest_read_u64(env.mem.memory, env.at(kPtr1)), required);

    // Short buffer: ENOMEM, *oldlenp updated to required, buffer untouched.
    CHECK(guest_write(env.mem.memory, env.at(kBuf1), "\xAA\xAA\xAA\xAA", 4));
    CHECK(guest_write_u64(env.mem.memory, env.at(kPtr1), 3));
    r = query_sysctl(name, false, env.at(kBuf1), env.at(kPtr1));
    CHECK(is_handled_fail(r, kDarwinENOMEM));
    CHECK_EQ(guest_read_u64(env.mem.memory, env.at(kPtr1)), required);
    CHECK_EQ(guest_read_u32(env.mem.memory, env.at(kBuf1)), 0xAAAAAAAAu);

    // Exact buffer copy.
    CHECK(guest_write_u64(env.mem.memory, env.at(kPtr1), required + 7));
    r = query_sysctl(name, false, env.at(kBuf1), env.at(kPtr1));
    CHECK(is_handled_ok(r));
    CHECK_EQ(guest_read_u64(env.mem.memory, env.at(kPtr1)), required);
    const auto got = guest_read_vec(env.mem.memory, env.at(kBuf1), required);
    CHECK(got.size() == required);
    CHECK(std::memcmp(got.data(), expected.c_str(), required) == 0);
  }

  // Numeric entries match B3 as well.
  {
    cider::arch::x86_64::machine::SysctlValue b3{};
    CHECK(cider::arch::x86_64::machine::sysctlbyname("hw.pagesize", b3));
    CHECK(guest_write_u64(env.mem.memory, env.at(kPtr1), 8));
    StartupDispatchResult r =
        query_sysctl("hw.pagesize", false, env.at(kBuf1), env.at(kPtr1));
    CHECK(is_handled_ok(r));
    CHECK_EQ(guest_read_u64(env.mem.memory, env.at(kPtr1)), 4);
    CHECK_EQ(guest_read_u32(env.mem.memory, env.at(kBuf1)),
             static_cast<uint32_t>(b3.as_i32()));
    CHECK_EQ(guest_read_u32(env.mem.memory, env.at(kBuf1)), 4096u);
  }
  {
    cider::arch::x86_64::machine::SysctlValue b3{};
    CHECK(cider::arch::x86_64::machine::sysctlbyname("hw.memsize", b3));
    CHECK(guest_write_u64(env.mem.memory, env.at(kPtr1), 8));
    StartupDispatchResult r =
        query_sysctl("hw.memsize", false, env.at(kBuf1), env.at(kPtr1));
    CHECK(is_handled_ok(r));
    CHECK_EQ(guest_read_u64(env.mem.memory, env.at(kPtr1)), 8);
    CHECK_EQ(static_cast<int64_t>(guest_read_u64(env.mem.memory, env.at(kBuf1))),
             b3.as_i64());
  }
  {
    // Small int64 values may be requested with a 4-byte buffer.
    cider::arch::x86_64::machine::SysctlValue b3{};
    CHECK(cider::arch::x86_64::machine::sysctlbyname("hw.cachelinesize", b3));
    CHECK(guest_write_u64(env.mem.memory, env.at(kPtr1), 4));
    StartupDispatchResult r =
        query_sysctl("hw.cachelinesize", false, env.at(kBuf1), env.at(kPtr1));
    if (b3.as_i64() >= INT32_MIN && b3.as_i64() <= INT32_MAX) {
      CHECK(is_handled_ok(r));
      CHECK_EQ(guest_read_u64(env.mem.memory, env.at(kPtr1)), 4);
      CHECK_EQ(guest_read_u32(env.mem.memory, env.at(kBuf1)),
               static_cast<uint32_t>(b3.as_i32()));
    } else {
      CHECK(is_handled_fail(r, kDarwinENOMEM));
      CHECK_EQ(guest_read_u64(env.mem.memory, env.at(kPtr1)), 8);
    }
    // Length probe for the same int64 entry still reports the full 8 bytes.
    CHECK(guest_write_u64(env.mem.memory, env.at(kPtr1), 0));
    r = query_sysctl("hw.cachelinesize", false, 0, env.at(kPtr1));
    CHECK(is_handled_ok(r));
    CHECK_EQ(guest_read_u64(env.mem.memory, env.at(kPtr1)), 8);
  }

  // Unknown name -> ENOENT.
  CHECK(guest_write_u64(env.mem.memory, env.at(kPtr1), 0x55));
  {
    StartupDispatchResult r =
        query_sysctl("hw.no_such_key", false, env.at(kBuf1), env.at(kPtr1));
    CHECK(is_handled_fail(r, kDarwinENOENT));
    CHECK_EQ(guest_read_u64(env.mem.memory, env.at(kPtr1)), 0x55ull);
  }
  // Empty namelen -> ENOENT; overlong namelen -> ENAMETOOLONG.
  {
    CHECK(write_cstring(env.mem.memory, env.at(kPath1), "hw.machine"));
    StartupDispatchResult r = env.startup->dispatch(make_bsd(
        startup::kBsdSysctlbyname,
        {env.at(kPath1), 0, 0, env.at(kPtr1)}));
    CHECK(is_handled_fail(r, kDarwinENOENT));
    r = env.startup->dispatch(make_bsd(
        startup::kBsdSysctlbyname,
        {env.at(kPath1), 300, 0, env.at(kPtr1)}));
    CHECK(is_handled_fail(r, kDarwinENAMETOOLONG));
  }

  // Pointer validation.
  {
    CHECK(guest_write_u64(env.mem.memory, env.at(kPtr1), 16));
    StartupDispatchResult r = env.startup->dispatch(make_bsd(
        startup::kBsdSysctlbyname,
        {env.mem.base + 0x200000ull, 10, env.at(kBuf1), env.at(kPtr1)}));
    CHECK(is_handled_fail(r, kDarwinEFAULT));

    CHECK(write_cstring(env.mem.memory, env.at(kPath1), "hw.machine"));
    r = env.startup->dispatch(make_bsd(
        startup::kBsdSysctlbyname,
        {env.at(kPath1), 10, env.at(kBuf1), env.mem.base + 0x200000ull}));
    CHECK(is_handled_fail(r, kDarwinEFAULT));

    r = env.startup->dispatch(make_bsd(
        startup::kBsdSysctlbyname,
        {env.at(kPath1), 10, env.mem.base + 0x200000ull, env.at(kPtr1)}));
    CHECK(is_handled_fail(r, kDarwinEFAULT));

    // oldlenp == NULL with oldp != NULL is EFAULT; both NULL is ok.
    r = env.startup->dispatch(make_bsd(
        startup::kBsdSysctlbyname,
        {env.at(kPath1), 10, env.at(kBuf1), 0}));
    CHECK(is_handled_fail(r, kDarwinEFAULT));
    r = env.startup->dispatch(make_bsd(
        startup::kBsdSysctlbyname, {env.at(kPath1), 10, 0, 0}));
    CHECK(is_handled_ok(r));
  }

  // Write path (newp != NULL) accepted and ignored for known keys.
  {
    CHECK(write_cstring(env.mem.memory, env.at(kPath1), "hw.machine"));
    const uint64_t newp = env.at(kData1);
    CHECK(guest_write(env.mem.memory, newp, "myhost", 6));
    StartupDispatchResult r = env.startup->dispatch(make_bsd(
        startup::kBsdSysctlbyname,
        {env.at(kPath1), 10, 0, 0, newp, 6}));
    CHECK(is_handled_ok(r));
    CHECK(write_cstring(env.mem.memory, env.at(kPath1), "hw.no_such_key"));
    r = env.startup->dispatch(make_bsd(
        startup::kBsdSysctlbyname,
        {env.at(kPath1), 14, 0, 0, newp, 6}));
    CHECK(is_handled_fail(r, kDarwinENOENT));
  }
}

// ---------------------------------------------------------------------------
// 3. *_nocancel forwarding through B5 (396-399, 406, 412, 414).
// ---------------------------------------------------------------------------
void test_nocancel_forwarding() {
  Env env;
  CHECK(env.init());

  const uint64_t path_addr = env.at(kPath1);
  const uint64_t data1 = env.at(kData1);
  const uint64_t data2 = env.at(kData2);
  const uint64_t buf1 = env.at(kBuf1);
  const uint64_t iov_addr = env.at(kIov);

  // open_nocancel -> mapped to B5 open(5).
  CHECK(write_cstring(env.mem.memory, path_addr, "/dir/file.txt"));
  StartupDispatchResult r = env.startup->dispatch(make_bsd(
      startup::kBsdOpenNocancel,
      {path_addr, static_cast<uint64_t>(0), 0}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(env.ctx.last_mapped_call, 5u);
  const int fd = static_cast<int>(r.trap.v0);
  CHECK(fd >= 0);

  // read_nocancel -> mapped to B5 read(3).
  const uint64_t content_len = 14;  // "cider-data-123"
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadNocancel, {static_cast<uint64_t>(fd), buf1, content_len}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, content_len);
  CHECK_EQ(env.ctx.last_mapped_call, 3u);
  {
    const auto got = guest_read_vec(env.mem.memory, buf1, content_len);
    CHECK(std::memcmp(got.data(), "cider-data-123", content_len) == 0);
  }

  // pread_nocancel -> mapped to B5 pread(153).
  r = env.startup->dispatch(make_bsd(
      startup::kBsdPreadNocancel,
      {static_cast<uint64_t>(fd), buf1, 5, 6}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 5ull);
  CHECK_EQ(env.ctx.last_mapped_call, 153u);
  {
    const auto got = guest_read_vec(env.mem.memory, buf1, 5);
    CHECK(std::memcmp(got.data(), "data-", 5) == 0);
  }

  // fcntl_nocancel -> mapped to B5 fcntl(92). F_GETFD == 1.
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFcntlNocancel,
      {static_cast<uint64_t>(fd), static_cast<uint64_t>(1), 0}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(env.ctx.last_mapped_call, 92u);

  // close_nocancel -> mapped to B5 close(6).
  r = env.startup->dispatch(make_bsd(
      startup::kBsdCloseNocancel, {static_cast<uint64_t>(fd)}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(env.ctx.last_mapped_call, 6u);

  // Closing again propagates EBADF from B5.
  r = env.startup->dispatch(make_bsd(
      startup::kBsdCloseNocancel, {static_cast<uint64_t>(fd)}));
  CHECK(is_handled_fail(r, kDarwinEBADF));

  // open_nocancel rootfs escapes are rejected by B5 path confinement.
  CHECK(write_cstring(env.mem.memory, path_addr, "/../etc/passwd"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdOpenNocancel, {path_addr, 0, 0}));
  CHECK(is_handled_fail(r, kDarwinEACCES));
  CHECK(write_cstring(env.mem.memory, path_addr, "/escape"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdOpenNocancel, {path_addr, 0, 0}));
  CHECK(is_handled_fail(r, kDarwinEACCES));

  // Create, write_nocancel, writev_nocancel and read back.
  CHECK(write_cstring(env.mem.memory, path_addr, "/dir/nocancel.txt"));
  const int32_t o_wronly = 1;
  const int32_t o_creat = 0x200;
  const int32_t o_trunc = 0x400;
  const uint64_t create_flags = static_cast<uint64_t>(
      static_cast<uint32_t>(o_wronly | o_creat | o_trunc));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdOpenNocancel, {path_addr, create_flags, 0644}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(env.ctx.last_mapped_call, 5u);
  const int out_fd = static_cast<int>(r.trap.v0);

  CHECK(guest_write(env.mem.memory, data1, "abcdef", 6));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdWriteNocancel,
      {static_cast<uint64_t>(out_fd), data1, 6}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 6ull);
  CHECK_EQ(env.ctx.last_mapped_call, 4u);

  CHECK(guest_write(env.mem.memory, data1, "12", 2));
  CHECK(guest_write(env.mem.memory, data2, "3456", 4));
  DarwinIovec iov[2] = {};
  iov[0].iov_base = data1;
  iov[0].iov_len = 2;
  iov[1].iov_base = data2;
  iov[1].iov_len = 4;
  CHECK(guest_write(env.mem.memory, iov_addr, iov, sizeof(iov)));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdWritevNocancel,
      {static_cast<uint64_t>(out_fd), iov_addr, 2}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 6ull);
  CHECK_EQ(env.ctx.last_mapped_call, 121u);
  r = env.startup->dispatch(make_bsd(
      startup::kBsdCloseNocancel, {static_cast<uint64_t>(out_fd)}));
  CHECK(is_handled_ok(r));

  // Verify the written bytes.
  r = env.startup->dispatch(make_bsd(
      startup::kBsdOpenNocancel, {path_addr, 0, 0}));
  CHECK(is_handled_ok(r));
  const int in_fd = static_cast<int>(r.trap.v0);
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadNocancel, {static_cast<uint64_t>(in_fd), buf1, 64}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 12ull);
  {
    const auto got = guest_read_vec(env.mem.memory, buf1, 12);
    CHECK(std::memcmp(got.data(), "abcdef123456", 12) == 0);
  }
  r = env.startup->dispatch(make_bsd(
      startup::kBsdCloseNocancel, {static_cast<uint64_t>(in_fd)}));
  CHECK(is_handled_ok(r));

  // B5 bad-pointer / bad-fd semantics preserved through forwarding.
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadNocancel,
      {static_cast<uint64_t>(in_fd), buf1, 8}));
  CHECK(is_handled_fail(r, kDarwinEBADF));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdOpenNocancel, {path_addr, 0, 0}));
  CHECK(is_handled_ok(r));
  const int tmp_fd = static_cast<int>(r.trap.v0);
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadNocancel,
      {static_cast<uint64_t>(tmp_fd), env.mem.base + 0x200000ull, 4}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdWritevNocancel,
      {static_cast<uint64_t>(tmp_fd), env.mem.base + 0x200000ull, 2}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdCloseNocancel, {static_cast<uint64_t>(tmp_fd)}));
  CHECK(is_handled_ok(r));

  // Missing forward callback yields ENOSYS rather than bypassing B5.
  StartupServices no_forward = env.services;
  no_forward.forward.forward = nullptr;
  BsdStartup isolated(env.view, no_forward);
  r = isolated.dispatch(make_bsd(
      startup::kBsdOpenNocancel, {path_addr, 0, 0}));
  CHECK(is_handled_fail(r, kDarwinENOSYS));
}

// ---------------------------------------------------------------------------
// 4. proc_info(336) self-process basic flavors.
// ---------------------------------------------------------------------------
void test_proc_info() {
  Env env;
  CHECK(env.init());

  const uint64_t buf = env.at(kBuf1);
  auto proc_req = [&](int32_t call, int32_t pid, int32_t flavor,
                      uint64_t buffer, uint64_t cap) {
    return env.startup->dispatch(make_bsd(
        startup::kBsdProcInfo,
        {static_cast<uint64_t>(static_cast<uint32_t>(call)),
         static_cast<uint64_t>(static_cast<uint32_t>(pid)),
         static_cast<uint64_t>(static_cast<uint32_t>(flavor)), 0, buffer, cap}));
  };

  // PIDTBSDINFO (flavor 3, 136 bytes).
  StartupDispatchResult r = proc_req(2, 0, 3, buf, 136);
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 136ull);
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 136);
    CHECK_EQ(rd_u32(b, 0), 0x10u);
    CHECK_EQ(rd_u32(b, 4), 2u);
    CHECK_EQ(rd_u32(b, 12), 4242u);
    CHECK_EQ(rd_u32(b, 16), 1u);
    CHECK_EQ(rd_u32(b, 20), 501u);
    CHECK_EQ(rd_u32(b, 24), 20u);
    CHECK_EQ(rd_u32(b, 28), 501u);
    CHECK_EQ(rd_u32(b, 32), 20u);
    CHECK_EQ(rd_u32(b, 36), 501u);
    CHECK_EQ(rd_u32(b, 40), 20u);
    CHECK(std::strcmp(reinterpret_cast<const char*>(b.data() + 48), "uname") == 0);
    CHECK(std::strcmp(reinterpret_cast<const char*>(b.data() + 64), "uname") == 0);
    CHECK_EQ(rd_u32(b, 100), 4242u);
    CHECK_EQ(rd_u64(b, 120), 1700000000ull);
    CHECK_EQ(rd_u64(b, 128), 123456ull);
  }

  // PIDTASKINFO (flavor 4, 96 bytes).
  r = proc_req(2, 4242, 4, buf, 96);
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 96ull);
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 96);
    CHECK_EQ(rd_u64(b, 0), 0x200000000ull);
    CHECK_EQ(rd_u64(b, 8), 0x04000000ull);
    CHECK_EQ(rd_u32(b, 84), 1u);
    CHECK_EQ(rd_u32(b, 88), 1u);
  }

  // PIDTASKALLINFO (flavor 2, 232 bytes) is bsdinfo + taskinfo.
  r = proc_req(2, 0, 2, buf, 232);
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 232ull);
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 232);
    CHECK_EQ(rd_u32(b, 12), 4242u);
    CHECK_EQ(rd_u64(b, 136 + 0), 0x200000000ull);
    CHECK_EQ(rd_u32(b, 136 + 84), 1u);
  }

  // PIDPATHINFO (flavor 11): copies NUL-terminated path, returns 0.
  r = proc_req(2, 0, 11, buf, 64);
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 0ull);
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 16);
    CHECK(std::memcmp(b.data(), "/usr/bin/uname", 15) == 0);
  }
  CHECK(is_handled_fail(proc_req(2, 0, 11, buf, 4), kDarwinENOMEM));
  CHECK(is_handled_fail(
      proc_req(2, 0, 11, env.mem.base + 0x200000ull, 64), kDarwinEFAULT));

  // PROCT_SHORTBSDINFO (13, 64 bytes).
  r = proc_req(2, 0, 13, buf, 64);
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 64);
    CHECK_EQ(rd_u32(b, 0), 4242u);
    CHECK_EQ(rd_u32(b, 4), 1u);
    CHECK_EQ(rd_u32(b, 8), 4242u);
    CHECK_EQ(rd_u32(b, 12), 2u);
    CHECK(std::strcmp(reinterpret_cast<const char*>(b.data() + 16), "uname") == 0);
    CHECK_EQ(rd_u32(b, 32), 0x10u);
    CHECK_EQ(rd_u32(b, 36), 501u);
    CHECK_EQ(rd_u32(b, 40), 20u);
  }

  // PROC_PIDUNIQIDENTIFIERINFO (17, 56 bytes).
  r = proc_req(2, 0, 17, buf, 56);
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 56);
    CHECK_EQ(rd_u64(b, 16), 4242ull);
    CHECK_EQ(rd_u64(b, 24), 1ull);
    CHECK_EQ(rd_u32(b, 32), 1u);
  }

  // PROC_PIDT_BSDINFOWITHUNIQID (18, 192 bytes).
  r = proc_req(2, 0, 18, buf, 192);
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 192);
    CHECK_EQ(rd_u32(b, 12), 4242u);
    CHECK_EQ(rd_u64(b, 136 + 16), 4242ull);
    CHECK_EQ(rd_u64(b, 136 + 24), 1ull);
    CHECK_EQ(rd_u32(b, 136 + 32), 1u);
  }

  // Platform and coalition info.
  r = proc_req(2, 0, 30, buf, 4);
  CHECK(is_handled_ok(r));
  CHECK_EQ(guest_read_u32(env.mem.memory, buf), 1u);
  r = proc_req(2, 0, 20, buf, 40);
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 40);
    CHECK_EQ(rd_u64(b, 0), 1ull);
    CHECK_EQ(rd_u64(b, 8), 2ull);
  }

  // Bad PID, unsupported call/flavor and buffer errors.
  CHECK(is_handled_fail(proc_req(2, 1234, 3, buf, 136), kDarwinESRCH));
  CHECK(is_handled_fail(proc_req(9, 0, 3, buf, 136), kDarwinENOTSUP));
  CHECK(is_handled_fail(proc_req(2, 0, 999, buf, 136), kDarwinENOTSUP));
  CHECK(is_handled_fail(proc_req(2, 0, 3, buf, 20), kDarwinENOMEM));
  CHECK(is_handled_fail(
      proc_req(2, 0, 3, env.mem.base + 0x200000ull, 136), kDarwinEFAULT));
}

// ---------------------------------------------------------------------------
// 5. access(33) and readlink(58) with B5 rootfs confinement.
// ---------------------------------------------------------------------------
void test_access_and_readlink() {
  Env env;
  CHECK(env.init());
  const uint64_t path_addr = env.at(kPath1);
  const uint64_t buf_addr = env.at(kBuf1);

  // access() success records the confined host path and masked mode.
  CHECK(write_cstring(env.mem.memory, path_addr, "/dir/file.txt"));
  env.ctx.access_count = 0;
  env.ctx.access_result = 0;
  StartupDispatchResult r = env.startup->dispatch(make_bsd(
      startup::kBsdAccess, {path_addr, startup::kDarwinROk}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(env.ctx.access_count, 1);
  CHECK_EQ(env.ctx.access_mode, 4);
  CHECK(env.ctx.access_host.rfind(env.binding.canonical_root, 0) == 0);
  CHECK(env.ctx.access_host.size() >= 13 &&
        env.ctx.access_host.substr(env.ctx.access_host.size() - 13) ==
            "/dir/file.txt");

  // Mode is masked to R/W/X bits (high bits ignored).
  r = env.startup->dispatch(make_bsd(
      startup::kBsdAccess, {path_addr, 0x1000ull | 0x5u}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(env.ctx.access_mode, 5);

  // Relative path uses BsdStartup's current guest cwd.
  CHECK(env.startup->set_guest_cwd("/dir"));
  CHECK(std::strcmp(env.startup->guest_cwd(), "/dir") == 0);
  CHECK(write_cstring(env.mem.memory, path_addr, "file.txt"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdAccess, {path_addr, startup::kDarwinROk}));
  CHECK(is_handled_ok(r));
  CHECK(env.ctx.access_host.size() >= 13 &&
        env.ctx.access_host.substr(env.ctx.access_host.size() - 13) ==
            "/dir/file.txt");
  CHECK(env.startup->set_guest_cwd("/"));

  // Sandbox escape attempts are rejected before the host callback runs.
  env.ctx.access_count = 0;
  CHECK(write_cstring(env.mem.memory, path_addr, "/../etc/passwd"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdAccess, {path_addr, startup::kDarwinROk}));
  CHECK(is_handled_fail(r, kDarwinEACCES));
  CHECK_EQ(env.ctx.access_count, 0);

  CHECK(write_cstring(env.mem.memory, path_addr, "/escape"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdAccess, {path_addr, startup::kDarwinROk}));
  CHECK(is_handled_fail(r, kDarwinEACCES));
  CHECK(write_cstring(env.mem.memory, path_addr, "/escape_rel"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdAccess, {path_addr, startup::kDarwinROk}));
  CHECK(is_handled_fail(r, kDarwinEACCES));
  CHECK(write_cstring(env.mem.memory, path_addr, "/escape_dir"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdAccess, {path_addr, startup::kDarwinXOk}));
  CHECK(is_handled_fail(r, kDarwinEACCES));
  CHECK(write_cstring(env.mem.memory, path_addr, "/dangling"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdAccess, {path_addr, startup::kDarwinROk}));
  CHECK(is_handled_fail(r, kDarwinEACCES));

  CHECK(write_cstring(env.mem.memory, path_addr, "/nope"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdAccess, {path_addr, startup::kDarwinROk}));
  CHECK(is_handled_fail(r, kDarwinENOENT));

  // Callback failure is propagated.
  env.ctx.access_result = kDarwinEACCES;
  CHECK(write_cstring(env.mem.memory, path_addr, "/dir/file.txt"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdAccess, {path_addr, startup::kDarwinROk}));
  CHECK(is_handled_fail(r, kDarwinEACCES));
  env.ctx.access_result = 0;

  // Bad path pointers and overlong path strings.
  r = env.startup->dispatch(make_bsd(startup::kBsdAccess, {0, 4}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdAccess, {env.mem.base + 0x200000ull, 4}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  {
    std::vector<uint8_t> long_path(1024, 'a');
    CHECK(guest_write(env.mem.memory, path_addr, long_path.data(), long_path.size()));
    r = env.startup->dispatch(make_bsd(
        startup::kBsdAccess, {path_addr, startup::kDarwinROk}));
    CHECK(is_handled_fail(r, kDarwinENAMETOOLONG));
  }

  // readlink() returns the symlink target without following it.
  CHECK(write_cstring(env.mem.memory, path_addr, "/rel_link"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadlink, {path_addr, buf_addr, 64}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 12ull);
  {
    const auto got = guest_read_vec(env.mem.memory, buf_addr, 12);
    CHECK(std::memcmp(got.data(), "dir/file.txt", 12) == 0);
  }

  // Reading the link itself is allowed even if its target escapes the root.
  CHECK(write_cstring(env.mem.memory, path_addr, "/escape"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadlink, {path_addr, buf_addr, 64}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 11ull);
  {
    const auto got = guest_read_vec(env.mem.memory, buf_addr, 11);
    CHECK(std::memcmp(got.data(), "/etc/passwd", 11) == 0);
  }

  CHECK(write_cstring(env.mem.memory, path_addr, "/dangling"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadlink, {path_addr, buf_addr, 64}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 14ull);
  {
    const auto got = guest_read_vec(env.mem.memory, buf_addr, 14);
    CHECK(std::memcmp(got.data(), "missing-target", 14) == 0);
  }

  // Truncation to caller buffer size (readlink semantics).
  CHECK(write_cstring(env.mem.memory, path_addr, "/rel_link"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadlink, {path_addr, buf_addr, 4}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 4ull);
  {
    const auto got = guest_read_vec(env.mem.memory, buf_addr, 4);
    CHECK(std::memcmp(got.data(), "dir/", 4) == 0);
  }

  // Non-symlink -> EINVAL; missing -> ENOENT; escape path -> EACCES.
  CHECK(write_cstring(env.mem.memory, path_addr, "/bin/hello"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadlink, {path_addr, buf_addr, 64}));
  CHECK(is_handled_fail(r, kDarwinEINVAL));
  CHECK(write_cstring(env.mem.memory, path_addr, "/nope"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadlink, {path_addr, buf_addr, 64}));
  CHECK(is_handled_fail(r, kDarwinENOENT));
  CHECK(write_cstring(env.mem.memory, path_addr, "/../etc/passwd"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadlink, {path_addr, buf_addr, 64}));
  CHECK(is_handled_fail(r, kDarwinEACCES));

  // Error paths: zero size, NULL/unmapped buffers, bad path pointer.
  CHECK(write_cstring(env.mem.memory, path_addr, "/rel_link"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadlink, {path_addr, buf_addr, 0}));
  CHECK(is_handled_fail(r, kDarwinEINVAL));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadlink, {path_addr, 0, 64}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadlink,
      {path_addr, env.mem.base + 0x200000ull, 64}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdReadlink, {env.mem.base + 0x200000ull, buf_addr, 64}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  {
    std::vector<uint8_t> long_path(1024, 'b');
    CHECK(guest_write(env.mem.memory, path_addr, long_path.data(), long_path.size()));
    r = env.startup->dispatch(make_bsd(
        startup::kBsdReadlink, {path_addr, buf_addr, 64}));
    CHECK(is_handled_fail(r, kDarwinENAMETOOLONG));
  }
}

// ---------------------------------------------------------------------------
// 6. getentropy(500) and csrctl(483).
// ---------------------------------------------------------------------------
void test_getentropy_and_csrctl() {
  Env env;
  CHECK(env.init());
  const uint64_t buf = env.at(kBuf1);

  // Deterministic entropy callback; verifies copy and callback arguments.
  env.ctx.entropy_calls = 0;
  env.ctx.entropy_result = 0;
  env.ctx.entropy_next = 0x10;
  StartupDispatchResult r = env.startup->dispatch(make_bsd(
      startup::kBsdGetentropy, {buf, 16}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(env.ctx.entropy_calls, 1);
  CHECK_EQ(env.ctx.entropy_last_len, 16);
  {
    const auto got = guest_read_vec(env.mem.memory, buf, 16);
    for (size_t i = 0; i < 16; ++i) {
      CHECK_EQ(got[i], static_cast<uint8_t>(0x10 + i));
    }
  }

  // len == 0 succeeds without calling the backend.
  r = env.startup->dispatch(make_bsd(startup::kBsdGetentropy, {0, 0}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(env.ctx.entropy_calls, 1);

  // Max length 256 works.
  r = env.startup->dispatch(make_bsd(startup::kBsdGetentropy, {buf, 256}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(env.ctx.entropy_calls, 2);
  CHECK_EQ(env.ctx.entropy_last_len, 256);

  // > 256 bytes is EIO and must not invoke the backend.
  r = env.startup->dispatch(make_bsd(startup::kBsdGetentropy, {buf, 257}));
  CHECK(is_handled_fail(r, kDarwinEIO));
  CHECK_EQ(env.ctx.entropy_calls, 2);

  // Bad buffer pointers are EFAULT without invoking the backend.
  r = env.startup->dispatch(make_bsd(startup::kBsdGetentropy, {0, 16}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdGetentropy, {env.mem.base + 0x200000ull, 16}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  CHECK_EQ(env.ctx.entropy_calls, 2);

  // Read-only guest page is rejected and left untouched.
  const uint64_t ro = env.at(kRoPage);
  CHECK(guest_write(env.mem.memory, ro, "RO-CANARY-123456", 15));
  CHECK(env.protect_ro(kRoPage));
  r = env.startup->dispatch(make_bsd(startup::kBsdGetentropy, {ro, 16}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  {
    const auto got = guest_read_vec(env.mem.memory, ro, 15);
    CHECK(std::memcmp(got.data(), "RO-CANARY-123456", 15) == 0);
  }

  // Backend failure propagates (mapped to EIO).
  env.ctx.entropy_result = kDarwinEIO;
  r = env.startup->dispatch(make_bsd(startup::kBsdGetentropy, {buf, 8}));
  CHECK(is_handled_fail(r, kDarwinEIO));
  env.ctx.entropy_result = 0;

  // csrctl: GET_ACTIVE_CONFIG (1) writes config=0 with SIP-like protections.
  const uint64_t cfg = env.at(kPtr1);
  CHECK(guest_write_u32(env.mem.memory, cfg, 0xDEADBEEFu));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdCsrctl, {1, cfg, 4}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(guest_read_u32(env.mem.memory, cfg), 0u);

  // CHECK (0) and unknown ops return EPERM.
  r = env.startup->dispatch(make_bsd(startup::kBsdCsrctl, {0, cfg, 4}));
  CHECK(is_handled_fail(r, kDarwinEPERM));
  r = env.startup->dispatch(make_bsd(startup::kBsdCsrctl, {2, cfg, 4}));
  CHECK(is_handled_fail(r, kDarwinEPERM));

  // Invalid config pointer / short length fall into EPERM (upstream).
  r = env.startup->dispatch(make_bsd(startup::kBsdCsrctl, {1, 0, 4}));
  CHECK(is_handled_fail(r, kDarwinEPERM));
  r = env.startup->dispatch(make_bsd(startup::kBsdCsrctl, {1, cfg, 3}));
  CHECK(is_handled_fail(r, kDarwinEPERM));

  // Bad writable pointer with valid length is EFAULT.
  r = env.startup->dispatch(make_bsd(
      startup::kBsdCsrctl, {1, env.mem.base + 0x200000ull, 4}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
}

// ---------------------------------------------------------------------------
// 7. getattrlist(220) / fgetattrlist(228).
// ---------------------------------------------------------------------------
void test_getattrlist_fgetattrlist() {
  Env env;
  CHECK(env.init());

  const uint64_t buf = env.at(kBuf1);
  const uint64_t alist = env.at(kAlist);
  const std::string file_host = (env.tree.root / "dir" / "file.txt").string();
  const std::string dir_host = (env.tree.root / "dir").string();

  struct ::stat host_st {};
  CHECK(::stat(file_host.c_str(), &host_st) == 0);
  struct ::stat host_dir_st {};
  CHECK(::stat(dir_host.c_str(), &host_dir_st) == 0);

  auto call_getattr = [&](const std::string& path, uint32_t common,
                          uint32_t dirattr, uint32_t fileattr,
                          uint64_t size, uint32_t options) {
    CHECK(write_cstring(env.mem.memory, env.at(kPath1), path));
    write_attrlist(env.mem.memory, alist, common, dirattr, fileattr);
    return env.startup->dispatch(make_bsd(
        startup::kBsdGetattrlist,
        {env.at(kPath1), alist, buf, size, options}));
  };

  // Full common + file attribute query on a regular file.
  const uint32_t common_full =
      st::kAttrCmnReturnedAttrs | st::kAttrCmnName | st::kAttrCmnDevId |
      st::kAttrCmnFsId | st::kAttrCmnObjType | st::kAttrCmnObjTag |
      st::kAttrCmnCrTime | st::kAttrCmnModTime | st::kAttrCmnAccTime |
      st::kAttrCmnOwnerId | st::kAttrCmnGrpId | st::kAttrCmnAccessMask |
      st::kAttrCmnFlags | st::kAttrCmnUserAccess | st::kAttrCmnFileId |
      st::kAttrCmnParentId | st::kAttrCmnFullPath |
      st::kAttrCmnDataProtectFlags;
  const uint32_t file_attrs =
      st::kAttrFileLinkCount | st::kAttrFileDataLength |
      st::kAttrFileAllocSize | st::kAttrFileIosize | st::kAttrFileDevType |
      st::kAttrFileDevId | st::kAttrFileRdev | st::kAttrFileSparse |
      st::kAttrFileTpk;
  StartupDispatchResult r =
      call_getattr("/dir/file.txt", common_full, 0, file_attrs, 2048, 0);
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 2048);
    CHECK_EQ(rd_u32(b, 0), 228u);
    CHECK_EQ(rd_u32(b, 4), common_full);
    CHECK_EQ(rd_u32(b, 8), 0u);
    CHECK_EQ(rd_u32(b, 12), 0u);
    CHECK_EQ(rd_u32(b, 16), file_attrs);
    CHECK_EQ(rd_u32(b, 20), 0u);

    CHECK(check_ref_string(b, 24, "file.txt"));
    const uint32_t expected_dev =
        static_cast<uint32_t>(dev_from_linux(host_st.st_dev));
    CHECK_EQ(rd_u32(b, 32), expected_dev);  // DEVID
    CHECK_EQ(rd_u32(b, 36), expected_dev);  // FSID.val[0]
    CHECK_EQ(rd_u32(b, 40), 0x1au);          // FSID.val[1]
    CHECK_EQ(rd_u32(b, 44), 1u);             // OBJTYPE regular
    CHECK_EQ(rd_u32(b, 48), 29u);            // OBJTYPESUB
    CHECK_EQ(static_cast<int64_t>(rd_u64(b, 52)), host_st.st_ctim.tv_sec);
    CHECK_EQ(static_cast<int64_t>(rd_u64(b, 60)), host_st.st_ctim.tv_nsec);
    CHECK_EQ(static_cast<int64_t>(rd_u64(b, 68)), host_st.st_mtim.tv_sec);
    CHECK_EQ(static_cast<int64_t>(rd_u64(b, 76)), host_st.st_mtim.tv_nsec);
    CHECK_EQ(static_cast<int64_t>(rd_u64(b, 84)), host_st.st_atim.tv_sec);
    CHECK_EQ(static_cast<int64_t>(rd_u64(b, 92)), host_st.st_atim.tv_nsec);
    CHECK_EQ(rd_u32(b, 100), host_st.st_uid);
    CHECK_EQ(rd_u32(b, 104), host_st.st_gid);
    CHECK_EQ(rd_u32(b, 108), host_st.st_mode & 0177777u);
    CHECK_EQ(rd_u32(b, 112), 0u);
    CHECK_EQ(rd_u32(b, 116), 7u);  // USERACCESS R|W|X
    CHECK_EQ(rd_u64(b, 120), host_st.st_ino);
    CHECK_EQ(rd_u64(b, 128), host_dir_st.st_ino);
    CHECK(check_ref_string(b, 136, "/dir/file.txt"));
    CHECK_EQ(rd_u32(b, 144), 4u);  // DATA_PROTECT_FLAGS
    CHECK_EQ(rd_u32(b, 148), host_st.st_nlink);
    CHECK_EQ(static_cast<int64_t>(rd_u64(b, 152)), host_st.st_size);
    CHECK_EQ(rd_u64(b, 160),
             static_cast<uint64_t>(host_st.st_blocks) * 512ull);
    CHECK_EQ(rd_u32(b, 168), 4096u);
    CHECK_EQ(rd_u32(b, 172),
             static_cast<uint32_t>(dev_from_linux(host_st.st_rdev)));
    CHECK_EQ(rd_u32(b, 176), 0u);
    CHECK_EQ(rd_u32(b, 180), 1u);
    CHECK_EQ(rd_u64(b, 184), 0ull);
    CHECK_EQ(rd_u64(b, 192), 0ull);
  }

  // Directory attributes on /dir.
  const uint32_t dir_attrs = st::kAttrDirLinkCount | st::kAttrDirEntryCount |
                             st::kAttrDirMountStatus | st::kAttrDirAllocSize |
                             st::kAttrDirIosize | st::kAttrDirDataLength;
  r = call_getattr("/dir", st::kAttrCmnName | st::kAttrCmnObjType |
                               st::kAttrCmnFileId,
                    dir_attrs, 0, 2048, 0);
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 2048);
    CHECK_EQ(rd_u32(b, 0), 60u);
    CHECK(check_ref_string(b, 4, "dir"));
    CHECK_EQ(rd_u32(b, 12), 2u);  // OBJTYPE directory
    CHECK_EQ(rd_u64(b, 16), host_dir_st.st_ino);
    CHECK_EQ(rd_u32(b, 24), host_dir_st.st_nlink);
    CHECK_EQ(rd_u32(b, 28), 2u);  // file.txt + sub
    CHECK_EQ(rd_u32(b, 32), 0u);
    CHECK_EQ(rd_u64(b, 36),
             static_cast<uint64_t>(host_dir_st.st_blocks) * 512ull);
    CHECK_EQ(rd_u32(b, 44), 4096u);
    CHECK_EQ(static_cast<int64_t>(rd_u64(b, 48)), host_dir_st.st_size);
  }

  // Symlink handling: default follows, FSOPT_NOFOLLOW returns VLNK.
  r = call_getattr("/rel_link",
                   st::kAttrCmnReturnedAttrs | st::kAttrCmnName |
                       st::kAttrCmnObjType,
                   0, 0, 128, 0);
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 128);
    CHECK_EQ(rd_u32(b, 4), st::kAttrCmnReturnedAttrs | st::kAttrCmnName |
                               st::kAttrCmnObjType);
    CHECK(check_ref_string(b, 24, "rel_link"));
    CHECK_EQ(rd_u32(b, 32), 1u);  // follows to regular file
  }
  r = call_getattr("/rel_link",
                   st::kAttrCmnReturnedAttrs | st::kAttrCmnName |
                       st::kAttrCmnObjType,
                   0, 0, 128, st::kDarwinFsOptionNoFollow);
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 128);
    CHECK(check_ref_string(b, 24, "rel_link"));
    CHECK_EQ(rd_u32(b, 32), 5u);  // VLNK
  }

  // Nofollow on dangling symlink succeeds (lstat only).
  r = call_getattr("/dangling", st::kAttrCmnObjType, 0, 0, 64,
                   st::kDarwinFsOptionNoFollow);
  CHECK(is_handled_ok(r));
  CHECK_EQ(guest_read_u32(env.mem.memory, buf + 4), 5u);

  // ATTR_CMN_ERROR packing semantics mirror upstream XNU packing.
  r = call_getattr("/dir/file.txt",
                   st::kAttrCmnReturnedAttrs | st::kAttrCmnError,
                   0, 0, 64, 0);
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 64);
    CHECK_EQ(rd_u32(b, 0), 28u);
    CHECK_EQ(rd_u32(b, 4), st::kAttrCmnReturnedAttrs);
    CHECK_EQ(rd_u32(b, 24), 0u);
  }
  r = call_getattr("/dir/file.txt",
                   st::kAttrCmnReturnedAttrs | st::kAttrCmnError,
                   0, 0, 64, st::kDarwinFsOptionPackInvalAttrs);
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 64);
    CHECK_EQ(rd_u32(b, 4),
             st::kAttrCmnReturnedAttrs | st::kAttrCmnError);
    CHECK_EQ(rd_u32(b, 24), 0u);
  }

  // Unknown attrs: EINVAL unless RETURNED_ATTRS lets the kernel filter them.
  r = call_getattr("/dir/file.txt", st::kAttrCmnObjType, 0, 0x800, 64, 0);
  CHECK(is_handled_fail(r, kDarwinEINVAL));
  r = call_getattr("/dir/file.txt",
                   st::kAttrCmnReturnedAttrs | st::kAttrCmnObjType, 0, 0x800,
                   64, 0);
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 64);
    CHECK_EQ(rd_u32(b, 16), 0u);  // unsupported file bit filtered out
    CHECK_EQ(rd_u32(b, 24), 1u);
  }

  // Invalid bitmapcount / forkattr.
  write_attrlist(env.mem.memory, alist, st::kAttrCmnObjType,
                 0, 0, 0, 0, 4);
  CHECK(write_cstring(env.mem.memory, env.at(kPath1), "/dir/file.txt"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdGetattrlist,
      {env.at(kPath1), alist, buf, 64, 0}));
  CHECK(is_handled_fail(r, kDarwinEINVAL));
  write_attrlist(env.mem.memory, alist, st::kAttrCmnObjType,
                 0, 0, 0, 1);
  r = env.startup->dispatch(make_bsd(
      startup::kBsdGetattrlist,
      {env.at(kPath1), alist, buf, 64, 0}));
  CHECK(is_handled_fail(r, kDarwinEINVAL));

  // Short buffer (no REPORT_FULLSIZE -> total clipped to size) and
  // FSOPT_REPORT_FULLSIZE (total is required size).
  CHECK(guest_write(env.mem.memory, buf, "\xCC\xCC\xCC\xCC\xCC\xCC\xCC\xCC", 8));
  r = call_getattr("/dir/file.txt",
                   st::kAttrCmnReturnedAttrs | st::kAttrCmnName |
                       st::kAttrCmnFullPath,
                   0, 0, 4, 0);
  CHECK(is_handled_ok(r));
  CHECK_EQ(guest_read_u32(env.mem.memory, buf), 4u);
  CHECK_EQ(guest_read_u32(env.mem.memory, buf + 4), 0xCCCCCCCCu);
  r = call_getattr("/dir/file.txt",
                   st::kAttrCmnReturnedAttrs | st::kAttrCmnName |
                       st::kAttrCmnFullPath,
                   0, 0, 4, st::kDarwinFsOptionReportFullSize);
  CHECK(is_handled_ok(r));
  CHECK_EQ(guest_read_u32(env.mem.memory, buf), 68u);
  CHECK_EQ(guest_read_u32(env.mem.memory, buf + 4), 0xCCCCCCCCu);

  // size == 0 with NULL buffer succeeds without touching memory.
  r = call_getattr("/dir/file.txt", st::kAttrCmnObjType, 0, 0, 0, 0);
  CHECK(is_handled_ok(r));

  // Pointer validation.
  CHECK(write_cstring(env.mem.memory, env.at(kPath1), "/dir/file.txt"));
  write_attrlist(env.mem.memory, alist, st::kAttrCmnObjType);
  r = env.startup->dispatch(make_bsd(
      startup::kBsdGetattrlist,
      {env.at(kPath1), 0, buf, 64, 0}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdGetattrlist,
      {env.at(kPath1), env.mem.base + 0x200000ull, buf, 64, 0}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdGetattrlist,
      {env.at(kPath1), alist, 0, 64, 0}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdGetattrlist,
      {env.at(kPath1), alist, env.mem.base + 0x200000ull, 64, 0}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdGetattrlist, {env.at(kPath1), alist, buf}, 0x7));
  CHECK(is_handled_fail(r, kDarwinEINVAL));

  // Sandbox confinement.
  r = call_getattr("/escape", st::kAttrCmnObjType, 0, 0, 64, 0);
  CHECK(is_handled_fail(r, kDarwinEACCES));
  r = call_getattr("/../etc/passwd", st::kAttrCmnObjType, 0, 0, 64, 0);
  CHECK(is_handled_fail(r, kDarwinEACCES));
  r = call_getattr("/dangling", st::kAttrCmnObjType, 0, 0, 64, 0);
  CHECK(is_handled_fail(r, kDarwinEACCES));

  // fgetattrlist: FULLPATH + FILEID from an open descriptor.
  const int fd = ::open(file_host.c_str(), O_RDONLY);
  CHECK(fd >= 0);
  write_attrlist(env.mem.memory, alist,
                 st::kAttrCmnReturnedAttrs | st::kAttrCmnFullPath);
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFgetattrlist,
      {static_cast<uint64_t>(fd), alist, buf, 512, 0}));
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 512);
    CHECK_EQ(rd_u32(b, 0), 48u);
    CHECK_EQ(rd_u32(b, 4),
             st::kAttrCmnReturnedAttrs | st::kAttrCmnFullPath);
    CHECK(check_ref_string(b, 24, "/dir/file.txt"));
  }

  // fgetattrlist FILEID only.
  write_attrlist(env.mem.memory, alist, st::kAttrCmnDevId | st::kAttrCmnFileId);
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFgetattrlist,
      {static_cast<uint64_t>(fd), alist, buf, 128, 0}));
  CHECK(is_handled_ok(r));
  {
    const auto b = guest_read_vec(env.mem.memory, buf, 128);
    CHECK_EQ(rd_u32(b, 0), 16u);
    CHECK_EQ(rd_u32(b, 4),
             static_cast<uint32_t>(dev_from_linux(host_st.st_dev)));
    CHECK_EQ(rd_u64(b, 8), host_st.st_ino);
  }

  // fgetattrlist error paths.
  write_attrlist(env.mem.memory, alist, st::kAttrCmnObjType);
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFgetattrlist,
      {99999, alist, buf, 64, 0}));
  CHECK(is_handled_fail(r, kDarwinEBADF));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFgetattrlist,
      {static_cast<uint64_t>(fd), 0, buf, 64, 0}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFgetattrlist,
      {static_cast<uint64_t>(fd), alist, 0, 64, 0}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  CHECK(::close(fd) == 0);
}

// ---------------------------------------------------------------------------
// 8. fsgetpath(427).
// ---------------------------------------------------------------------------
void test_fsgetpath() {
  Env env;
  CHECK(env.init());

  const uint64_t buf = env.at(kBuf2);
  const uint64_t alist = env.at(kAlist);
  const uint64_t fsid_addr = env.at(kPtr1);

  // Populate the inode cache by querying DEVID + FILEID.
  write_attrlist(env.mem.memory, alist, st::kAttrCmnDevId | st::kAttrCmnFileId);
  CHECK(write_cstring(env.mem.memory, env.at(kPath1), "/dir/file.txt"));
  StartupDispatchResult r = env.startup->dispatch(make_bsd(
      startup::kBsdGetattrlist,
      {env.at(kPath1), alist, env.at(kBuf1), 128, 0}));
  CHECK(is_handled_ok(r));
  const uint32_t fsid0 = guest_read_u32(env.mem.memory, env.at(kBuf1) + 4);
  const uint64_t objid = guest_read_u64(env.mem.memory, env.at(kBuf1) + 8);
  CHECK(fsid0 != 0);
  CHECK(objid != 0);

  const int32_t fsid[2] = {static_cast<int32_t>(fsid0), 0x1a};
  CHECK(guest_write(env.mem.memory, fsid_addr, fsid, sizeof(fsid)));

  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath,
      {buf, 256, fsid_addr, objid}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 14ull);
  {
    const auto got = guest_read_vec(env.mem.memory, buf, 14);
    CHECK(std::memcmp(got.data(), "/dir/file.txt", 14) == 0);
  }

  // Short buffer -> ENOSPC.
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath, {buf, 5, fsid_addr, objid}));
  CHECK(is_handled_fail(r, kDarwinENOSPC));
  // Bad pointers.
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath, {0, 256, fsid_addr, objid}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath,
      {env.mem.base + 0x200000ull, 256, fsid_addr, objid}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath, {buf, 256, 0, objid}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath,
      {buf, 256, env.mem.base + 0x200000ull, objid}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));

  // Unknown inode / fsid -> ENOENT.
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath, {buf, 256, fsid_addr, 0x123456789ull}));
  CHECK(is_handled_fail(r, kDarwinENOENT));
  const int32_t bad_fsid[2] = {0x12345, 0x1a};
  CHECK(guest_write(env.mem.memory, fsid_addr, bad_fsid, sizeof(bad_fsid)));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath, {buf, 256, fsid_addr, objid}));
  CHECK(is_handled_fail(r, kDarwinENOENT));

  // Inode path recorded through fgetattrlist is also resolvable.
  env.startup->clear_inode_paths();
  const int fd = ::open((env.tree.root / "dir" / "file.txt").c_str(), O_RDONLY);
  CHECK(fd >= 0);
  write_attrlist(env.mem.memory, alist, st::kAttrCmnDevId | st::kAttrCmnFileId);
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFgetattrlist,
      {static_cast<uint64_t>(fd), alist, env.at(kBuf1), 128, 0}));
  CHECK(is_handled_ok(r));
  CHECK(::close(fd) == 0);
  const int32_t fsid_ok[2] = {
      static_cast<int32_t>(guest_read_u32(env.mem.memory, env.at(kBuf1) + 4)),
      0x1a};
  const uint64_t objid_ok = guest_read_u64(env.mem.memory, env.at(kBuf1) + 8);
  CHECK(guest_write(env.mem.memory, fsid_addr, fsid_ok, sizeof(fsid_ok)));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath, {buf, 256, fsid_addr, objid_ok}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 14ull);

  // A deleted file no longer resolves (live verification).
  const std::string temp_host = (env.tree.root / "dir" / "temp.txt").string();
  CHECK(write_host_file(temp_host, "temp"));
  write_attrlist(env.mem.memory, alist, st::kAttrCmnDevId | st::kAttrCmnFileId);
  CHECK(write_cstring(env.mem.memory, env.at(kPath1), "/dir/temp.txt"));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdGetattrlist,
      {env.at(kPath1), alist, env.at(kBuf1), 128, 0}));
  CHECK(is_handled_ok(r));
  const int32_t temp_fsid[2] = {
      static_cast<int32_t>(guest_read_u32(env.mem.memory, env.at(kBuf1) + 4)),
      0x1a};
  const uint64_t temp_objid =
      guest_read_u64(env.mem.memory, env.at(kBuf1) + 8);
  CHECK(guest_write(env.mem.memory, fsid_addr, temp_fsid,
                    sizeof(temp_fsid)));
  CHECK(::unlink(temp_host.c_str()) == 0);
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath, {buf, 256, fsid_addr, temp_objid}));
  CHECK(is_handled_fail(r, kDarwinENOENT));

  // Integration callback lookup and error propagation.
  env.ctx.fsgetpath_lookup_fsid = 0x777;
  env.ctx.fsgetpath_lookup_objid = 0x1234;
  env.ctx.fsgetpath_lookup_path = "/bin/hello";
  env.ctx.fsgetpath_lookup_calls = 0;
  env.ctx.fsgetpath_lookup_result = kDarwinENOENT;
  const int32_t lookup_fsid[2] = {0x777, 0x1a};
  CHECK(guest_write(env.mem.memory, fsid_addr, lookup_fsid,
                    sizeof(lookup_fsid)));
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath, {buf, 256, fsid_addr, 0x1234}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 11ull);
  {
    const auto got = guest_read_vec(env.mem.memory, buf, 11);
    CHECK(std::memcmp(got.data(), "/bin/hello", 11) == 0);
  }
  CHECK_EQ(env.ctx.fsgetpath_lookup_calls, 1);

  env.ctx.fsgetpath_lookup_result = kDarwinEACCES;
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath, {buf, 256, fsid_addr, 0x9999}));
  CHECK(is_handled_fail(r, kDarwinEACCES));

  env.ctx.fsgetpath_lookup_result = kDarwinENOENT;
  r = env.startup->dispatch(make_bsd(
      startup::kBsdFsgetpath, {buf, 256, fsid_addr, 0x9999}));
  CHECK(is_handled_fail(r, kDarwinENOENT));
}

// ---------------------------------------------------------------------------
// 9. Shell signal syscalls and host SUD/altstack independence.
// ---------------------------------------------------------------------------
volatile sig_atomic_t g_host_sigint_count = 0;
void host_sigint_handler(int) {
  const int current = g_host_sigint_count;
  g_host_sigint_count = current + 1;
}

struct HostSignalSnapshot {
  bool mask_ok = false;
  sigset_t mask{};
  bool act_int_ok = false;
  bool act_30_ok = false;
  bool act_sigsys_ok = false;
  struct sigaction act_int{};
  struct sigaction act_30{};
  struct sigaction act_sigsys{};
  bool alt_ok = false;
  stack_t alt{};
};

HostSignalSnapshot capture_host_signals() {
  HostSignalSnapshot s{};
  sigemptyset(&s.mask);
  s.mask_ok = pthread_sigmask(SIG_SETMASK, nullptr, &s.mask) == 0;
  s.act_int_ok = sigaction(SIGINT, nullptr, &s.act_int) == 0;
  s.act_30_ok = sigaction(30, nullptr, &s.act_30) == 0;
  s.act_sigsys_ok = sigaction(SIGSYS, nullptr, &s.act_sigsys) == 0;
  std::memset(&s.alt, 0, sizeof(s.alt));
  s.alt_ok = sigaltstack(nullptr, &s.alt) == 0;
  return s;
}

bool same_sigaction_state(const struct sigaction& a,
                          const struct sigaction& b) {
  if (a.sa_handler != b.sa_handler || a.sa_flags != b.sa_flags) return false;
  for (int sig = 1; sig <= 64; ++sig) {
    if (sigismember(&a.sa_mask, sig) != sigismember(&b.sa_mask, sig)) {
      return false;
    }
  }
  return true;
}

bool same_host_signals(const HostSignalSnapshot& a,
                       const HostSignalSnapshot& b) {
  if (a.mask_ok != b.mask_ok || a.act_int_ok != b.act_int_ok ||
      a.act_30_ok != b.act_30_ok || a.act_sigsys_ok != b.act_sigsys_ok ||
      a.alt_ok != b.alt_ok) {
    return false;
  }
  if (a.mask_ok) {
    for (int sig = 1; sig <= 64; ++sig) {
      if (sigismember(&a.mask, sig) != sigismember(&b.mask, sig)) return false;
    }
  }
  if (a.act_int_ok && !same_sigaction_state(a.act_int, b.act_int)) return false;
  if (a.act_30_ok && !same_sigaction_state(a.act_30, b.act_30)) return false;
  if (a.act_sigsys_ok && !same_sigaction_state(a.act_sigsys, b.act_sigsys)) {
    return false;
  }
  if (a.alt_ok &&
      (a.alt.ss_sp != b.alt.ss_sp || a.alt.ss_size != b.alt.ss_size ||
       a.alt.ss_flags != b.alt.ss_flags)) {
    return false;
  }
  return true;
}

void test_shell_signals() {
  Env env;
  CHECK(env.init());

  // Install a host SIGINT handler and snapshot host signal state so we can
  // prove the guest table is fully separate from host sigaction/mask/altstack.
  struct sigaction old_host_sa{};
  CHECK(sigaction(SIGINT, nullptr, &old_host_sa) == 0);
  struct sigaction host_sa{};
  host_sa.sa_handler = &host_sigint_handler;
  sigemptyset(&host_sa.sa_mask);
  host_sa.sa_flags = 0;
  CHECK(sigaction(SIGINT, &host_sa, nullptr) == 0);
  const HostSignalSnapshot host_before = capture_host_signals();

  const uint64_t nsa = env.at(kSigNew);
  const uint64_t osa = env.at(kSigOld);
  const uint64_t mask_addr = env.at(kPtr1);
  const uint64_t set_addr = env.at(kPtr2);

  auto write_sigaction_new = [&](uint64_t handler, uint64_t tramp,
                                 uint32_t mask, int32_t flags) {
    DarwinSigActionKernel act{};
    act.handler = handler;
    act.tramp = tramp;
    act.mask = mask;
    act.flags = flags;
    CHECK(guest_write(env.mem.memory, nsa, &act, sizeof(act)));
  };
  auto read_sigaction_old = [&]() {
    DarwinSigActionUser act{};
    CHECK(guest_read(env.mem.memory, osa, &act, sizeof(act)));
    return act;
  };
  auto read_u32_at = [&](uint64_t off) {
    return guest_read_u32(env.mem.memory, env.at(off));
  };

  // Initial query returns SIG_DFL (handler 0, mask 0, flags 0).
  CHECK(guest_write_u32(env.mem.memory, osa, 0xAAAAAAAAu));
  CHECK(guest_write_u32(env.mem.memory, osa + 4, 0xBBBBBBBBu));
  StartupDispatchResult r = env.shell->dispatch(make_bsd(
      startup::kBsdSigaction, {2, 0, osa}));
  CHECK(is_handled_ok(r));
  {
    const DarwinSigActionUser old = read_sigaction_old();
    CHECK_EQ(old.handler, 0ull);
    CHECK_EQ(old.mask, 0u);
    CHECK_EQ(old.flags, 0);
  }

  // Set SIGINT action (Darwin 24-byte kernel struct, uncatchable bits masked).
  write_sigaction_new(0x1122334455667788ull, 0x8877665544332211ull,
                      0xFFFFFFFFu, 0x42 /* SA_SIGINFO|SA_RESTART */);
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigaction, {2, nsa, osa}));
  CHECK(is_handled_ok(r));
  {
    const DarwinSigActionUser old = read_sigaction_old();
    CHECK_EQ(old.handler, 0ull);
    CHECK_EQ(old.mask, 0u);
    CHECK_EQ(old.flags, 0);
  }
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigaction, {2, 0, osa}));
  CHECK(is_handled_ok(r));
  {
    const DarwinSigActionUser cur = read_sigaction_old();
    CHECK_EQ(cur.handler, 0x1122334455667788ull);
    CHECK_EQ(cur.mask, 0xFFFFFFFFu & ~0x00010100u);
    CHECK_EQ(cur.flags, 0x42);
  }

  // Replacing returns the previous action.
  write_sigaction_new(0xAAAAAAAAAAAAAAAAull, 0xBBBBBBBBBBBBBBBBull,
                      0x4u, 0x10 /* SA_NODEFER */);
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigaction, {2, nsa, osa}));
  CHECK(is_handled_ok(r));
  {
    const DarwinSigActionUser old = read_sigaction_old();
    CHECK_EQ(old.handler, 0x1122334455667788ull);
    CHECK_EQ(old.mask, 0xFFFFFFFFu & ~0x00010100u);
    CHECK_EQ(old.flags, 0x42);
  }
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigaction, {2, 0, osa}));
  CHECK(is_handled_ok(r));
  {
    const DarwinSigActionUser cur = read_sigaction_old();
    CHECK_EQ(cur.handler, 0xAAAAAAAAAAAAAAAAull);
    CHECK_EQ(cur.mask, 0x4u);
    CHECK_EQ(cur.flags, 0x10);
  }

  // A different Darwin signal (30 = SIGUSR1 on Darwin) is independent.
  write_sigaction_new(0x12345678ull, 0x87654321ull, 1u << (15 - 1),
                      startup::kDarwinSaSiginfo);
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigaction, {30, nsa, osa}));
  CHECK(is_handled_ok(r));
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigaction, {30, 0, osa}));
  CHECK(is_handled_ok(r));
  {
    const DarwinSigActionUser cur = read_sigaction_old();
    CHECK_EQ(cur.handler, 0x12345678ull);
    CHECK_EQ(cur.mask, 1u << (15 - 1));
    CHECK_EQ(cur.flags, startup::kDarwinSaSiginfo);
  }

  // Guest signal 31 / 12 must not touch the host SIGSYS (SUD) disposition.
  write_sigaction_new(0x7777777777777777ull, 0x8888888888888888ull, 0x2u, 0x4);
  CHECK(is_handled_ok(env.shell->dispatch(make_bsd(
      startup::kBsdSigaction, {31, nsa, osa}))));
  write_sigaction_new(0x6666666666666666ull, 0x5555555555555555ull, 0x8u, 0x2);
  CHECK(is_handled_ok(env.shell->dispatch(make_bsd(
      startup::kBsdSigaction, {12, nsa, osa}))));

  // KILL/STOP cannot be caught; invalid signal numbers are EINVAL.
  write_sigaction_new(0x9999ull, 0, 0, 0);
  CHECK(is_handled_fail(
      env.shell->dispatch(make_bsd(startup::kBsdSigaction, {9, nsa, osa})),
      kDarwinEINVAL));
  CHECK(is_handled_fail(
      env.shell->dispatch(make_bsd(startup::kBsdSigaction, {17, nsa, osa})),
      kDarwinEINVAL));
  // Querying KILL/STOP is allowed.
  CHECK(is_handled_ok(
      env.shell->dispatch(make_bsd(startup::kBsdSigaction, {9, 0, osa}))));
  CHECK(is_handled_fail(
      env.shell->dispatch(make_bsd(startup::kBsdSigaction, {0, 0, osa})),
      kDarwinEINVAL));
  CHECK(is_handled_fail(
      env.shell->dispatch(make_bsd(startup::kBsdSigaction, {32, 0, osa})),
      kDarwinEINVAL));
  CHECK(is_handled_fail(
      env.shell->dispatch(make_bsd(startup::kBsdSigaction, {~0ull & 0xFFFFFFFFull, 0, osa})),
      kDarwinEINVAL));

  // Pointer validation with no partial side effects.
  const uint64_t unmapped = env.mem.base + 0x200000ull;
  write_sigaction_new(0x5555555555555555ull, 0, 0, 0);
  CHECK(is_handled_fail(
      env.shell->dispatch(make_bsd(
          startup::kBsdSigaction, {2, unmapped, osa})),
      kDarwinEFAULT));
  // Action unchanged after bad nsa.
  CHECK(is_handled_ok(
      env.shell->dispatch(make_bsd(startup::kBsdSigaction, {2, 0, osa}))));
  CHECK_EQ(read_sigaction_old().handler, 0xAAAAAAAAAAAAAAAAull);

  // Bad osa pointer: action must stay unchanged.
  CHECK(is_handled_fail(
      env.shell->dispatch(make_bsd(
          startup::kBsdSigaction, {2, nsa, unmapped})),
      kDarwinEFAULT));
  CHECK(is_handled_ok(
      env.shell->dispatch(make_bsd(startup::kBsdSigaction, {2, 0, osa}))));
  CHECK_EQ(read_sigaction_old().handler, 0xAAAAAAAAAAAAAAAAull);

  // Read-only osa -> EFAULT, action unchanged.
  const uint64_t ro = env.at(kRoPage);
  CHECK(guest_write_u32(env.mem.memory, ro, 0x13572468u));
  CHECK(env.protect_ro(kRoPage));
  CHECK(is_handled_fail(
      env.shell->dispatch(make_bsd(startup::kBsdSigaction, {2, nsa, ro})),
      kDarwinEFAULT));
  CHECK_EQ(guest_read_u32(env.mem.memory, ro), 0x13572468u);
  CHECK(is_handled_ok(
      env.shell->dispatch(make_bsd(startup::kBsdSigaction, {2, 0, osa}))));
  CHECK_EQ(read_sigaction_old().handler, 0xAAAAAAAAAAAAAAAAull);

  // --- sigprocmask(48) / __pthread_sigmask(329) ---
  CHECK_EQ(env.shell->guest_sigmask(), 0u);
  // Query with set == NULL.
  CHECK(guest_write_u32(env.mem.memory, mask_addr, 0xAAAAAAAAu));
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigprocmask, {0, 0, mask_addr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(read_u32_at(kPtr1), 0u);

  // Block SIGINT + uncatchable bits.
  const uint32_t block_set =
      (1u << (2 - 1)) | (1u << (startup::kDarwinSigKill - 1)) |
      (1u << (startup::kDarwinSigStop - 1));
  CHECK(guest_write_u32(env.mem.memory, set_addr, block_set));
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigprocmask,
      {startup::kDarwinSigBlock, set_addr, mask_addr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(read_u32_at(kPtr1), 0u);  // old mask
  CHECK_EQ(env.shell->guest_sigmask(), 1u << (2 - 1));  // KILL/STOP stripped
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigprocmask, {0, 0, mask_addr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(read_u32_at(kPtr1), 1u << (2 - 1));

  // Unblock.
  CHECK(guest_write_u32(env.mem.memory, set_addr, 1u << (2 - 1)));
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigprocmask,
      {startup::kDarwinSigUnblock, set_addr, mask_addr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(read_u32_at(kPtr1), 1u << (2 - 1));
  CHECK_EQ(env.shell->guest_sigmask(), 0u);

  // SETMASK with SIGINT|SIGUSR1|SIGKILL|SIGSTOP.
  const uint32_t wanted_mask =
      (1u << (2 - 1)) | (1u << (30 - 1)) | (1u << (9 - 1)) |
      (1u << (17 - 1));
  CHECK(guest_write_u32(env.mem.memory, set_addr, wanted_mask));
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigprocmask,
      {startup::kDarwinSigSetmask, set_addr, mask_addr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(read_u32_at(kPtr1), 0u);
  const uint32_t expected_mask = (1u << (2 - 1)) | (1u << (30 - 1));
  CHECK_EQ(env.shell->guest_sigmask(), expected_mask);

  // __pthread_sigmask shares the guest mask state.
  const uint32_t pthread_mask = 1u << (31 - 1);  // SIGUSR2
  CHECK(guest_write_u32(env.mem.memory, set_addr, pthread_mask));
  r = env.shell->dispatch(make_bsd(
      startup::kBsdPthreadSigmask,
      {startup::kDarwinSigSetmask, set_addr, mask_addr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(read_u32_at(kPtr1), expected_mask);
  CHECK_EQ(env.shell->guest_sigmask(), pthread_mask);
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigprocmask, {0, 0, mask_addr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(read_u32_at(kPtr1), pthread_mask);

  // Invalid how with a non-null set is EINVAL and changes nothing; oset is
  // left untouched.
  const uint32_t before_mask = env.shell->guest_sigmask();
  CHECK(guest_write_u32(env.mem.memory, mask_addr, 0xDEADBEEFu));
  CHECK(guest_write_u32(env.mem.memory, set_addr, 0x2u));
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigprocmask, {99, set_addr, mask_addr}));
  CHECK(is_handled_fail(r, kDarwinEINVAL));
  CHECK_EQ(env.shell->guest_sigmask(), before_mask);
  CHECK_EQ(read_u32_at(kPtr1), 0xDEADBEEFu);
  // Invalid how with set == NULL is a pure query and succeeds.
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigprocmask, {99, 0, mask_addr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(read_u32_at(kPtr1), before_mask);

  // Bad set/oset pointers.
  CHECK(is_handled_fail(
      env.shell->dispatch(make_bsd(
          startup::kBsdSigprocmask,
          {startup::kDarwinSigBlock, unmapped, mask_addr})),
      kDarwinEFAULT));
  CHECK(is_handled_fail(
      env.shell->dispatch(make_bsd(
          startup::kBsdSigprocmask,
          {startup::kDarwinSigBlock, set_addr, unmapped})),
      kDarwinEFAULT));
  CHECK(is_handled_fail(
      env.shell->dispatch(make_bsd(
          startup::kBsdSigprocmask,
          {startup::kDarwinSigBlock, set_addr, ro})),
      kDarwinEFAULT));
  CHECK_EQ(env.shell->guest_sigmask(), before_mask);

  // Setmask(0) clears the guest mask.
  CHECK(guest_write_u32(env.mem.memory, set_addr, 0u));
  r = env.shell->dispatch(make_bsd(
      startup::kBsdPthreadSigmask,
      {startup::kDarwinSigSetmask, set_addr, mask_addr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(env.shell->guest_sigmask(), 0u);

  // Host mask changes must not leak into the guest mask state, and the guest
  // syscalls must not mutate ANY host signal state.
  sigset_t host_block{};
  sigemptyset(&host_block);
  sigaddset(&host_block, SIGUSR2);
  CHECK(pthread_sigmask(SIG_BLOCK, &host_block, nullptr) == 0);
  // Even though the host blocks SIGUSR2, the guest mask remains empty.
  r = env.shell->dispatch(make_bsd(
      startup::kBsdSigprocmask, {0, 0, mask_addr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(read_u32_at(kPtr1), 0u);
  // Restore host mask exactly from the pre-test snapshot.
  CHECK(pthread_sigmask(SIG_SETMASK, &host_before.mask, nullptr) == 0);

  const HostSignalSnapshot host_after = capture_host_signals();
  CHECK(same_host_signals(host_before, host_after));
  // The installed host SIGINT handler is still in place.
  struct sigaction host_now{};
  CHECK(sigaction(SIGINT, nullptr, &host_now) == 0);
  CHECK(host_now.sa_handler == &host_sigint_handler);

  CHECK(sigaction(SIGINT, &old_host_sa, nullptr) == 0);
}

// ---------------------------------------------------------------------------
// 10. getpgrp(81) and getrlimit(194).
// ---------------------------------------------------------------------------
int linux_rlimit_for_test(int32_t resource) {
  switch (resource) {
    case startup::kDarwinRlimitCpu: return RLIMIT_CPU;
    case startup::kDarwinRlimitFsize: return RLIMIT_FSIZE;
    case startup::kDarwinRlimitData: return RLIMIT_DATA;
    case startup::kDarwinRlimitStack: return RLIMIT_STACK;
    case startup::kDarwinRlimitCore: return RLIMIT_CORE;
    case startup::kDarwinRlimitAs: return RLIMIT_AS;
    case startup::kDarwinRlimitMemlock: return RLIMIT_MEMLOCK;
    case startup::kDarwinRlimitNproc: return RLIMIT_NPROC;
    case startup::kDarwinRlimitNofile: return RLIMIT_NOFILE;
    default: return -1;
  }
}

void test_getpgrp_and_getrlimit() {
  Env env;
  CHECK(env.init());

  // getpgrp uses the narrow callback.
  StartupDispatchResult r =
      env.shell->dispatch(make_bsd(startup::kBsdGetpgrp, {}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 777ull);

  // Without the callback it falls back to the process PID.
  ShellServices no_pgid = env.shell_services;
  no_pgid.getpgrp = nullptr;
  ShellSupport fallback_shell(env.view, no_pgid);
  r = fallback_shell.dispatch(make_bsd(startup::kBsdGetpgrp, {}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(r.trap.v0, 4242ull);

  // getrlimit default POSIX mapping for every Darwin resource 0..8.
  const uint64_t rlim_addr = env.at(kRlim);
  for (int32_t resource = 0; resource <= startup::kDarwinRlimitMax;
       ++resource) {
    r = env.shell->dispatch(make_bsd(
        startup::kBsdGetrlimit,
        {static_cast<uint64_t>(static_cast<uint32_t>(resource)), rlim_addr}));
    CHECK(is_handled_ok(r));
    DarwinRlimit got{};
    CHECK(guest_read(env.mem.memory, rlim_addr, &got, sizeof(got)));
    struct rlimit host_rl{};
    CHECK(::getrlimit(linux_rlimit_for_test(resource), &host_rl) == 0);
    CHECK_EQ(got.cur, static_cast<uint64_t>(host_rl.rlim_cur));
    CHECK_EQ(got.max, static_cast<uint64_t>(host_rl.rlim_max));
  }

  // Resource numbers are masked with 0xFFF (upstream behavior).
  r = env.shell->dispatch(make_bsd(
      startup::kBsdGetrlimit,
      {0x1000ull | startup::kDarwinRlimitStack, rlim_addr}));
  CHECK(is_handled_ok(r));
  {
    DarwinRlimit got{};
    CHECK(guest_read(env.mem.memory, rlim_addr, &got, sizeof(got)));
    struct rlimit host_rl{};
    CHECK(::getrlimit(RLIMIT_STACK, &host_rl) == 0);
    CHECK_EQ(got.cur, static_cast<uint64_t>(host_rl.rlim_cur));
  }

  // Custom getrlimit callback and error propagation.
  ShellServices with_cb = env.shell_services;
  with_cb.context = &env.ctx;
  with_cb.getrlimit = &ctx_shell_getrlimit;
  ShellSupport cb_shell(env.view, with_cb);
  env.ctx.rlimit_calls = 0;
  env.ctx.rlimit_result = 0;
  r = cb_shell.dispatch(make_bsd(
      startup::kBsdGetrlimit, {5, rlim_addr}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(env.ctx.rlimit_calls, 1);
  CHECK_EQ(env.ctx.rlimit_last_resource, 5);
  {
    DarwinRlimit got{};
    CHECK(guest_read(env.mem.memory, rlim_addr, &got, sizeof(got)));
    CHECK_EQ(got.cur, env.ctx.rlimit_value.cur);
    CHECK_EQ(got.max, env.ctx.rlimit_value.max);
  }
  CHECK(guest_write_u32(env.mem.memory, rlim_addr, 0xCAFEBABEu));
  env.ctx.rlimit_result = kDarwinEPERM;
  r = cb_shell.dispatch(make_bsd(
      startup::kBsdGetrlimit, {3, rlim_addr}));
  CHECK(is_handled_fail(r, kDarwinEPERM));
  CHECK_EQ(guest_read_u32(env.mem.memory, rlim_addr), 0xCAFEBABEu);
  env.ctx.rlimit_result = 0;

  // Invalid resources -> EINVAL, callback not invoked.
  const int32_t calls_before = env.ctx.rlimit_calls;
  r = cb_shell.dispatch(make_bsd(
      startup::kBsdGetrlimit, {9, rlim_addr}));
  CHECK(is_handled_fail(r, kDarwinEINVAL));
  r = cb_shell.dispatch(make_bsd(
      startup::kBsdGetrlimit, {~uint64_t{0}, rlim_addr}));
  CHECK(is_handled_fail(r, kDarwinEINVAL));
  CHECK_EQ(env.ctx.rlimit_calls, calls_before);

  // Bad rlim buffers.
  const uint64_t unmapped = env.mem.base + 0x200000ull;
  r = env.shell->dispatch(make_bsd(
      startup::kBsdGetrlimit, {3, 0}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.shell->dispatch(make_bsd(
      startup::kBsdGetrlimit, {3, unmapped}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  const uint64_t ro = env.at(kRoPage);
  CHECK(guest_write_u32(env.mem.memory, ro, 0x0BADF00Du));
  CHECK(env.protect_ro(kRoPage));
  r = env.shell->dispatch(make_bsd(
      startup::kBsdGetrlimit, {3, ro}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  CHECK_EQ(guest_read_u32(env.mem.memory, ro), 0x0BADF00Du);
}

// ---------------------------------------------------------------------------
// 11. chdir(12), rootfs confinement and cwd synchronization.
// ---------------------------------------------------------------------------
void test_chdir() {
  Env env;
  CHECK(env.init());

  const uint64_t path_addr = env.at(kPath1);
  env.ctx.cwd_notify_count = 0;
  env.ctx.cwd_notified.clear();

  auto do_chdir = [&](const std::string& path) {
    CHECK(write_cstring(env.mem.memory, path_addr, path));
    return env.shell->dispatch(make_bsd(
        startup::kBsdChdir, {path_addr}));
  };

  StartupDispatchResult r = do_chdir("/a");
  CHECK(is_handled_ok(r));
  CHECK(std::strcmp(env.shell->guest_cwd(), "/a") == 0);
  CHECK_EQ(env.ctx.cwd_notify_count, 1);
  CHECK(env.ctx.cwd_notified == "/a");

  r = do_chdir("b");
  CHECK(is_handled_ok(r));
  CHECK(std::strcmp(env.shell->guest_cwd(), "/a/b") == 0);
  CHECK(env.ctx.cwd_notified == "/a/b");

  r = do_chdir("..");
  CHECK(is_handled_ok(r));
  CHECK(std::strcmp(env.shell->guest_cwd(), "/a") == 0);

  // Escaping above guest root must fail and leave cwd unchanged.
  const int32_t notify_before = env.ctx.cwd_notify_count;
  r = do_chdir("../..");
  CHECK(is_handled_fail(r, kDarwinEACCES));
  CHECK(std::strcmp(env.shell->guest_cwd(), "/a") == 0);
  CHECK_EQ(env.ctx.cwd_notify_count, notify_before);

  r = do_chdir("/");
  CHECK(is_handled_ok(r));
  CHECK(std::strcmp(env.shell->guest_cwd(), "/") == 0);
  r = do_chdir("/..");
  CHECK(is_handled_fail(r, kDarwinEACCES));
  CHECK(std::strcmp(env.shell->guest_cwd(), "/") == 0);

  // Not a directory / missing / sandbox escapes.
  r = do_chdir("/dir/file.txt");
  CHECK(is_handled_fail(r, kDarwinENOTDIR));
  r = do_chdir("/nope");
  CHECK(is_handled_fail(r, kDarwinENOENT));
  r = do_chdir("/escape");
  CHECK(is_handled_fail(r, kDarwinEACCES));
  r = do_chdir("/escape_dir");
  CHECK(is_handled_fail(r, kDarwinEACCES));
  r = do_chdir("/escape_rel");
  CHECK(is_handled_fail(r, kDarwinEACCES));
  r = do_chdir("/dangling");
  CHECK(is_handled_fail(r, kDarwinEACCES));

  // Symlink to a directory inside the root is followed by stat.
  r = do_chdir("/dirlink");
  CHECK(is_handled_ok(r));
  CHECK(std::strcmp(env.shell->guest_cwd(), "/dirlink") == 0);

  // Relative subdirectory from an absolute chdir path.
  r = do_chdir("/dir");
  CHECK(is_handled_ok(r));
  r = do_chdir("sub");
  CHECK(is_handled_ok(r));
  CHECK(std::strcmp(env.shell->guest_cwd(), "/dir/sub") == 0);
  r = do_chdir("..");
  CHECK(is_handled_ok(r));
  CHECK(std::strcmp(env.shell->guest_cwd(), "/dir") == 0);

  // Bad path pointers and overlong strings.
  r = env.shell->dispatch(make_bsd(startup::kBsdChdir, {0}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  r = env.shell->dispatch(make_bsd(
      startup::kBsdChdir, {env.mem.base + 0x200000ull}));
  CHECK(is_handled_fail(r, kDarwinEFAULT));
  {
    std::vector<uint8_t> long_path(1024, 'c');
    CHECK(guest_write(env.mem.memory, path_addr, long_path.data(),
                      long_path.size()));
    r = env.shell->dispatch(make_bsd(
        startup::kBsdChdir, {path_addr}));
    CHECK(is_handled_fail(r, kDarwinENAMETOOLONG));
  }

  // set_guest_cwd validation and its effect on startup relative paths.
  CHECK(!env.startup->set_guest_cwd("relative"));
  CHECK(!env.shell->set_guest_cwd("relative"));
  CHECK(env.startup->set_guest_cwd("/dir"));
  CHECK(write_cstring(env.mem.memory, path_addr, "file.txt"));
  env.ctx.access_count = 0;
  r = env.startup->dispatch(make_bsd(
      startup::kBsdAccess, {path_addr, startup::kDarwinROk}));
  CHECK(is_handled_ok(r));
  CHECK_EQ(env.ctx.access_count, 1);
  CHECK(env.ctx.access_host.size() >= 13 &&
        env.ctx.access_host.substr(env.ctx.access_host.size() - 13) ==
            "/dir/file.txt");
}

}  // namespace

int main() {
  test_dispatch_boundaries();
  test_shared_region_check_np();
  test_sysctlbyname();
  test_nocancel_forwarding();
  test_proc_info();
  test_access_and_readlink();
  test_getentropy_and_csrctl();
  test_getattrlist_fgetattrlist();
  test_fsgetpath();
  test_shell_signals();
  test_getpgrp_and_getrlimit();
  test_chdir();
  if (g_failures == 0) {
    std::printf("d3_bsd_shell_test: all %d checks passed\n", g_checks);
    return 0;
  }
  std::fprintf(stderr, "d3_bsd_shell_test: %d of %d checks failed\n",
               g_failures, g_checks);
  return 1;
}
