// SPDX-License-Identifier: GPL-3.0-or-later

#include "gpu.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <initializer_list>
#include <map>
#include <mutex>
#include <new>
#include <string_view>

#include "commpage.h"
#include "fileport.h"
#include "gpu_link.h"
#include "hostlink.h"
#include "iosurface.h"
#include "ipc.h"
#include "log.h"
#include "memobj.h"
#include "path.h"
#include "pidfd.h"
#include "shm.h"
#include "signals.h"
#include "vm.h"

namespace idroid { extern char g_exe_path[1024]; }

namespace idroid::gpu {
namespace {

constexpr int32_t kIOReturnBadArgument = static_cast<int32_t>(0xE00002C2);
constexpr int32_t kIOReturnUnsupported = static_cast<int32_t>(0xE00002C7);
constexpr int32_t kIOReturnNoMemory = static_cast<int32_t>(0xE00002BD);
constexpr int32_t kIOReturnNoResources = static_cast<int32_t>(0xE00002BE);
constexpr int32_t kIOReturnNotOpen = static_cast<int32_t>(0xE00002CD);
constexpr int32_t kIOReturnExclusiveAccess = static_cast<int32_t>(0xE00002C5);
constexpr int32_t kIOReturnBusy = static_cast<int32_t>(0xE00002D5);
constexpr int32_t kIOReturnTimeout = static_cast<int32_t>(0xE00002D6);
constexpr int32_t kIOReturnNotReady = static_cast<int32_t>(0xE00002D8);
constexpr int32_t kIOReturnNotAttached = static_cast<int32_t>(0xE00002D9);
constexpr int32_t kIOReturnNoSpace = static_cast<int32_t>(0xE00002DB);
constexpr int32_t kIOReturnAborted = static_cast<int32_t>(0xE00002EB);

// ---- the two interfaces, as their clients speak them ---------------------------------------------
//
// Apple's IOGPU device client (IOGPUDeviceCreateWithOptions in IOGPU.framework, iOS 27.2.1):
// opened with type 1 | options << 16; selector 2 is the device's info (0x218 bytes out),
// selector 0 its configuration (0x40 bytes out), each with no input and at its exact size,
// or there is no device; selector 4 (0x20 bytes out) may fail.
constexpr uint32_t kIOGPUDeviceClient = 1;
constexpr uint32_t kIOGPUSelConfig = 0, kIOGPUSelDeviceInfo = 2;
constexpr uint32_t kIOGPUConfigSize = 0x40, kIOGPUDeviceInfoSize = 0x218;
constexpr uint32_t kIOGPUConfigDedicatedMemory = 0x10;  // u64: dedicatedMemorySize (0 when unified)
constexpr uint32_t kIOGPUConfigSharedMemory = 0x20;  // u64: the shared memory's size
// IOGPU.framework trap 13 (IOConnectTrap1 from supportsBackgroundAppRole): returns 0 when
// the process is permitted to submit GPU work, which RenderBox uses to seed its initial
// background-inhibited flag before any UIApplicationWillEnterForeground notification fires.
constexpr uint32_t kIOGPUTrapBackgroundAppRole = 13;

// reims-vgpu's own client (its guest/kext/src/RgfxUserClientABI.hpp, selector map 1, and the
// wire's version 3 in crates/reims-vgpu-graphics/include/reims_graphics_wire.h).
constexpr uint32_t kRgfxClient = 0x52474658;  // 'RGFX'
constexpr uint32_t kRgfxSelectorMap = 1;
constexpr uint32_t kRgfxSelSurfaceBlockRelease = 8;
constexpr uint32_t kRgfxSelFeatures = 3;
constexpr uint32_t kRgfxSelOpenContext = 0x100;
constexpr uint32_t kRgfxSelFree = 0x102;
constexpr uint32_t kRgfxSelWaitCompletions = 0x107;
constexpr uint32_t kRgfxSelSurfaceBlock = 0x109;
constexpr uint32_t kRgfxSelDeviceInfo = 0x10b;
constexpr uint32_t kRgfxWireVersion = 3;
constexpr uint64_t kRgfxAllocationsOffset = 4ull << 20;
constexpr uint32_t kRgfxContextObjIdShift = 40;
constexpr uint64_t kRgfxContextVaBase = 1ull << 46;
constexpr uint64_t kRgfxContextVaSpan = 1ull << 41;
// The feature bits the host acts on as it offers them; from bit 3 a bit holds only where
// the guest's driver took it, and this one takes none.
constexpr uint64_t kRgfxFeaturesUnasked = 7;
// Contexts whose bundle takes no span from the kext hold kRgfxContextVaSpan each of the
// guest's GPU addresses, [1 << 46, 1 << 47): 32 of them.
constexpr uint32_t kContexts = 32;

// ---- the recorded device -------------------------------------------------------------------------

struct Record {
  uint32_t magic;  // "IGDV"
  uint32_t wire_version;
  uint64_t region_size;
  uint64_t features;  // as the host offers them
  uint64_t taken;     // as it read back from a driver that took none
  uint32_t features_ext;
  uint32_t device_info_size;
  uint32_t video_caps_size;
  uint32_t reserved;
};
static_assert(sizeof(Record) == 48);
constexpr uint32_t kRecordMagic = 0x56444749;

// Set before the first fork, and so the same in every process.
bool g_present = false;
// The programs that find no accelerator (--gpu-not), set before the first fork.
constexpr int kMaxKept = 16;
char g_kept[kMaxKept][64];
int g_nkept = 0;
const char* g_allowed[kMaxKept];
int g_nallowed = 0;
Record g_record;
std::vector<uint8_t> g_info;  // the device info, then the video caps

// IOSurface's own alignment of the bytes per row it works out, and the most a host may ask
// for: a page (reims-vgpu's guest/kext/src/RgfxSurfaceRows.hpp).
constexpr uint32_t kSurfaceRowsLeast = 64;
constexpr uint32_t kSurfaceRowsMost = 4096;
// RgfxDeviceInfo (reims_graphics_wire.h, device info version 3): its `version` word at 0, and its
// `linear_row_alignment` word at 0x454, which the host writes where it offers the surfaces'
// pages to every guest, else 0.
constexpr uint32_t kDeviceInfoVersion = 3;
constexpr size_t kDeviceInfoArchNameLenAt = 8;
constexpr size_t kDeviceInfoRowAlignmentAt = 0x454;
constexpr size_t kDeviceInfoArchNameAt = 0x458 + 256;  // after name[RGFX_DEVICE_NAME_LEN]
constexpr size_t kDeviceInfoArchNameMax = 64;
// RgfxDeviceInfo 中的显存字段偏移（reims_graphics_wire.h）：
// sizes[0] = recommended_max_working_set_size（0x138），identity_flags[3] = has_unified_memory（0x439+3）。
constexpr size_t kDeviceInfoSizesAt = 0x138;
constexpr size_t kDeviceInfoIdentityFlagsAt = 0x439;
constexpr size_t kDeviceInfoHasUnifiedMemoryIdx = 3;
// From the device info, at adopt (before the first fork).
uint32_t g_surface_rows = kSurfaceRowsLeast;
uint32_t g_vendor_id = 0, g_device_id = 0;
uint64_t g_working_set = 0;
bool g_unified = false;

bool parse_hex_u32(std::string_view s, uint32_t* out) {
  if (s.empty() || s.size() > 8) return false;
  uint32_t v = 0;
  for (char c : s) {
    uint32_t d;
    if (c >= '0' && c <= '9') d = static_cast<uint32_t>(c - '0');
    else if (c >= 'a' && c <= 'f') d = static_cast<uint32_t>(c - 'a' + 10);
    else if (c >= 'A' && c <= 'F') d = static_cast<uint32_t>(c - 'A' + 10);
    else return false;
    v = (v << 4) | d;
  }
  *out = v;
  return true;
}

// Parses "vulkan_<vendor>_<device>[_...]" from RgfxDeviceInfo::architecture_name.
bool parse_pci_ids(const std::vector<uint8_t>& info, uint32_t info_size,
                   uint32_t* vendor_out, uint32_t* device_out) {
  *vendor_out = 0;
  *device_out = 0;
  if (info_size < kDeviceInfoArchNameAt + kDeviceInfoArchNameMax || info.size() < info_size)
    return false;
  uint32_t version = 0, len = 0;
  memcpy(&version, info.data(), sizeof version);
  memcpy(&len, info.data() + kDeviceInfoArchNameLenAt, sizeof len);
  if (version != kDeviceInfoVersion || len <= 7 || len > kDeviceInfoArchNameMax) return false;
  std::string_view arch(reinterpret_cast<const char*>(info.data() + kDeviceInfoArchNameAt), len);
  if (!arch.starts_with("vulkan_")) return false;
  arch.remove_prefix(7);
  size_t sep = arch.find('_');
  if (sep == std::string_view::npos) return false;
  uint32_t vendor = 0, device = 0;
  if (!parse_hex_u32(arch.substr(0, sep), &vendor) || vendor == 0) return false;
  arch.remove_prefix(sep + 1);
  size_t end = arch.find('_');
  if (!parse_hex_u32(end == std::string_view::npos ? arch : arch.substr(0, end), &device))
    return false;
  *vendor_out = vendor;
  *device_out = device;
  return true;
}

// The alignment the device info asks IOSurface for, as the guest kext reads it.
uint32_t row_alignment_of(const std::vector<uint8_t>& info, uint32_t info_size) {
  uint32_t version = 0, host = 0;
  if (info_size < kDeviceInfoRowAlignmentAt + sizeof host || info.size() < info_size) return kSurfaceRowsLeast;
  memcpy(&version, info.data(), sizeof version);
  memcpy(&host, info.data() + kDeviceInfoRowAlignmentAt, sizeof host);
  const bool power = host != 0 && (host & (host - 1)) == 0;
  if (version != kDeviceInfoVersion || !power || host <= kSurfaceRowsLeast || host > kSurfaceRowsMost)
    return kSurfaceRowsLeast;
  return host;
}

// ---- contexts ------------------------------------------------------------------------------------

// Who holds each context, by host pid (0: free), in the arena: a number and a range of
// GPU addresses are one process's among all of them.
struct Table {
  shm::Lock lock;
  int32_t holder[kContexts];
};
Table* g_table = nullptr;

// This process's context: slot + 1 is its number.
std::mutex g_lock;
int g_slot = -1;
uint64_t g_window = 0;
// Bumped at the context's close, which lets its waiters go.
std::atomic<uint32_t> g_closes{0};

void give_back() {
  if (g_slot < 0) return;
  shm::Hold hold(g_table->lock);
  if (g_table->holder[g_slot] == getpid()) g_table->holder[g_slot] = 0;
  g_slot = -1;
}

// Takes the device of a record's bytes. `from` names where they came from, for the log.
bool adopt(const char* from, const std::vector<uint8_t>& bytes) {
  Record r{};
  bool ok = bytes.size() >= sizeof r;
  if (ok) {
    memcpy(&r, bytes.data(), sizeof r);
    ok = r.magic == kRecordMagic && r.device_info_size != 0 && r.device_info_size <= (1u << 20) &&
         r.video_caps_size <= (1u << 20) &&
         bytes.size() == sizeof r + r.device_info_size + r.video_caps_size;
  }
  if (!ok) {
    logf("ikernel: %s: not a device record", from);
    return false;
  }
  if (r.wire_version != kRgfxWireVersion) {
    logf("ikernel: %s: the device speaks wire version %u, this kernel %u", from, r.wire_version,
         kRgfxWireVersion);
    return false;
  }
  if (r.region_size < kRgfxAllocationsOffset || (r.region_size & (r.region_size - 1)) != 0 ||
      r.region_size > (4ull << 30)) {
    logf("ikernel: %s: a region of %llu bytes", from, (unsigned long long)r.region_size);
    return false;
  }
  g_record = r;
  g_info.assign(bytes.begin() + sizeof r, bytes.end());
  g_present = true;
  g_surface_rows = row_alignment_of(g_info, r.device_info_size);
  parse_pci_ids(g_info, r.device_info_size, &g_vendor_id, &g_device_id);
  g_working_set = 0;
  g_unified = false;
  if (r.device_info_size >= kDeviceInfoSizesAt + sizeof(uint64_t) &&
      r.device_info_size >= kDeviceInfoIdentityFlagsAt + kDeviceInfoHasUnifiedMemoryIdx + 1) {
    uint32_t version = 0;
    memcpy(&version, g_info.data(), sizeof version);
    if (version == kDeviceInfoVersion) {
      memcpy(&g_working_set, g_info.data() + kDeviceInfoSizesAt, sizeof g_working_set);
      g_unified = g_info[kDeviceInfoIdentityFlagsAt + kDeviceInfoHasUnifiedMemoryIdx] != 0;
    }
  }
  // 若旧 host 未填 recommendedMaxWorkingSetSize，回退到真实分配的 GPU region 大小（非硬编码）。
  if (g_working_set == 0) g_working_set = r.region_size;
  if (g_surface_rows > kSurfaceRowsLeast)
    logf("ikernel: IOSurface aligns the bytes per row and plane offsets it works out to %u, as the "
         "GPU's host takes linear images in place", g_surface_rows);
  return true;
}

// ---- the host (--gpu SOCKET) ---------------------------------------------------------------------
//
// With a host, this process's client lives there (kernel/gpu_link.h): its calls go as they
// are, each on a connection of its own while it is in flight, and what is done here is the
// client's window, the range of this process where the blocks it is given lie, each mapped
// out of the region's file at its region offset.

// The host's socket, "" for none. Set before the first fork.
std::string g_host;
// The handshake peer is shared by this boot's clients, including forked children.
int g_host_pidfd = -1;
pid_t g_host_pid = -1;

// Connections of no client's, for surface and shared event calls from any thread: one a call
// or batch in flight, kept for the next. A fork's child has none of its parent's.
std::mutex g_plain_lock;
std::vector<int> g_plain;      // idle
std::vector<int> g_plain_all;  // includes sockets being connected or waiting for a reply

// The surface RAM's file here: -1 before the first ask, -2 where the host has none.
std::mutex g_ram_lock;
int g_ram_fd = -1;
uint64_t g_ram_size = 0;
bool g_ram_polling = false;  // protected by g_ram_lock, negotiated with the RAM fd
dev_t g_ram_dev;
ino_t g_ram_ino;

// When RLIMIT_NOFILE leaves no private slots, SETEXEC file actions can
// close and reuse the cached number without going through fork reset.
bool owns_low_ram_fd() {
  struct stat st;
  return g_ram_fd >= 0 && !fstat(g_ram_fd, &st) && st.st_dev == g_ram_dev && st.st_ino == g_ram_ino;
}

// This process's client at the host (g_lock).
uint64_t g_client = 0, g_key = 0;
int g_region_fd = -1;
std::vector<int> g_idle, g_busy;  // its connections
// Connections whose handshake is in flight: not g_busy yet, but the client's close shuts
// them down too (the handshake holds no lock that close needs).
std::vector<int> g_connecting;
// One connection made at a time (the client's first open must not race another's), but
// never held across the client's close, which takes g_lock alone.
std::mutex g_connect_lock;
uint32_t g_generation = 0;        // bumped at the client's end: a connection of before is stale
// A mapped region block: its bytes and, for a surface block, how many times this process holds it
// (the host counts one hold per surface_block call, released one per selector 8).
struct MappedBlock {
  uint64_t size = 0;
  uint32_t surface_holds = 0;
  uint64_t map_id = 0;  // identifies this block's stay at the offset across offset reuse
  uint64_t serial = 0;  // the host's serial for a surface block (0 for other blocks)
};
std::map<uint64_t, MappedBlock> g_blocks;  // region offset -> mapping in the window
uint64_t g_next_map_id = 1;
int g_opens = 0;  // the 'RGFX' connections this process holds

// The display's connection to the host (swap, DisplayPipe present and shared-event waits
// share it). g_display_lock serializes each request/reply exchange; the connection is reset
// across fork/exec because the fd is not the new process's (or was closed by CLOEXEC).
std::mutex g_display_lock;
int g_display_fd = -1;
int g_display_pid = 0;

// --log frames: this process's calls to the host. The completion thread's sleep is
// left out. Keep the lock off the log write, and out of a fork's child.
struct CallStats {
  uint64_t since_us = 0, calls = 0, calls_us = 0, submits = 0, submits_us = 0, longest_us = 0, failed = 0;
  uint32_t longest_selector = 0;
};
std::mutex g_calls_lock;
CallStats g_calls;

void note_call(uint32_t selector, int32_t result, uint64_t now_us, uint64_t us) {
  CallStats report;
  {
    std::lock_guard<std::mutex> hold(g_calls_lock);
    auto& s = g_calls;
    if (!s.since_us) s.since_us = now_us;
    ++s.calls;
    s.calls_us += us;
    if (result != 0) ++s.failed;
    if (selector == 0x105) ++s.submits, s.submits_us += us;  // object creates and destroys
    if (s.calls == 1 || us > s.longest_us) {
      s.longest_us = us;
      s.longest_selector = selector;
    }
    // Threads sample the clock before taking this lock, so an older call can arrive late.
    // 乱序样本也要计数，先比较时间再做无符号减法。
    if (now_us < s.since_us || now_us - s.since_us < 1000000) return;
    report = s;
    s = {};
    s.since_us = now_us;
  }
  logf("gpu calls: %llu in %llu ms took %.1f ms (longest %.1f); of them %llu creates and destroys, %.1f ms; "
       "host pid %d, longest selector %#x, %llu failed",
       (unsigned long long)report.calls, (unsigned long long)((now_us - report.since_us) / 1000),
       report.calls_us / 1e3, report.longest_us / 1e3, (unsigned long long)report.submits,
       report.submits_us / 1e3, getpid(), report.longest_selector, (unsigned long long)report.failed);
}

bool connect_host(int fd) {
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  const size_t len = g_host.size();
  memcpy(addr.sun_path, g_host.data(), len);
  if (g_host[0] == '@') addr.sun_path[0] = 0;  // the abstract namespace
  return connect(fd, reinterpret_cast<sockaddr*>(&addr),
                 static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + len)) == 0;
}

int dial() {
  int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  if (fd >= 0 && !connect_host(fd)) {
    ::close(fd);
    return -1;
  }
  return fd;
}

// One request and its reply. The reply's bytes past its header land in `bytes`, a file it
// carries in *passed.
bool exchange(int fd, const gpulink::Request& rq, const void* struct_in, gpulink::Reply& rp,
              std::vector<uint8_t>& bytes, int* passed = nullptr, bool* submitted = nullptr) {
  iovec out[2] = {{const_cast<gpulink::Request*>(&rq), sizeof rq},
                  {const_cast<void*>(struct_in), rq.struct_in_size}};
  msghdr msg{};
  msg.msg_iov = out;
  msg.msg_iovlen = rq.struct_in_size ? 2 : 1;
  ssize_t n;
  do n = sendmsg(fd, &msg, MSG_NOSIGNAL);
  while (n < 0 && errno == EINTR && !thread_ending());
  if (n != static_cast<ssize_t>(sizeof rq + rq.struct_in_size)) return false;
  if (submitted) *submitted = true;
  const bool small_reply = rq.op != gpulink::kHello && rq.struct_out_max <= 256;
  alignas(gpulink::Reply) uint8_t small_buf[sizeof rp + 256];
  uint8_t* recv_buf = small_buf;
  size_t recv_cap = sizeof small_buf;
  if (!small_reply) {
    static thread_local std::vector<uint8_t> tls_large_buf;
    constexpr size_t want = sizeof rp + gpulink::kStructMax;
    if (tls_large_buf.size() < want) tls_large_buf.resize(want);
    recv_buf = tls_large_buf.data();
    recv_cap = want;
  }
  iovec in = {recv_buf, recv_cap};
  alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))];
  msghdr reply{};
  reply.msg_iov = &in;
  reply.msg_iovlen = 1;
  reply.msg_control = control;
  reply.msg_controllen = sizeof control;
  // WaitCompletions can sleep indefinitely when exec has stopped the
  // submitting threads. Discard the connection along with its pending reply.
  do n = recvmsg(fd, &reply, MSG_CMSG_CLOEXEC);
  while (n < 0 && errno == EINTR && !thread_ending());
  if (n < 0) return false;  // No control message was received.
  int got = -1;
  for (cmsghdr* cm = CMSG_FIRSTHDR(&reply); cm; cm = CMSG_NXTHDR(&reply, cm))
    if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) memcpy(&got, CMSG_DATA(cm), sizeof got);
  bool ok = n >= static_cast<ssize_t>(sizeof rp) && (reply.msg_flags & MSG_TRUNC) == 0;
  if (ok) {
    memcpy(&rp, recv_buf, sizeof rp);
    ok = sizeof rp + rp.struct_out_size == static_cast<size_t>(n) && rp.scalars_out <= gpulink::kScalars;
  }
  if (ok) {
    if (rp.struct_out_size) bytes.assign(recv_buf + sizeof rp, recv_buf + n);
    else bytes.clear();
  }
  if (ok && passed) *passed = got;
  else if (got >= 0) ::close(got);
  return ok;
}

// A connection of this process's client for one call, the client opened at the first.
// When require_open is true, returns -2 if the shared client has no open contexts (g_opens == 0).
int take_connection(uint32_t* generation, uint64_t* owner, bool require_open) {
  {
    std::lock_guard<std::mutex> hold(g_lock);
    if (require_open && g_opens == 0) return -2;
    *generation = g_generation;
    if (!g_idle.empty()) {
      int fd = g_idle.back();
      g_idle.pop_back();
      g_busy.push_back(fd);
      *owner = g_client;
      return fd;
    }
  }
  // The handshake below waits for the host's reply, so it holds no lock that the
  // client's close needs: that close is what shuts it down (g_connecting).
  std::lock_guard<std::mutex> making(g_connect_lock);
  uint64_t client = 0, key = 0;
  {
    std::lock_guard<std::mutex> hold(g_lock);
    if (*generation != g_generation) return -2;
    if (!g_idle.empty()) {
      int fd = g_idle.back();
      g_idle.pop_back();
      g_busy.push_back(fd);
      *owner = g_client;
      return fd;
    }
    client = g_client;
    key = g_key;
  }
  const int fd = dial();
  if (fd < 0) {
    logf("ikernel: the GPU's host at %s is gone (errno %d)", g_host.c_str(), errno);
    return -1;
  }
  {
    std::lock_guard<std::mutex> hold(g_lock);
    if (*generation != g_generation) {
      ::close(fd);
      return -2;
    }
    g_connecting.push_back(fd);
  }
  gpulink::Request rq{};
  rq.magic = gpulink::kMagic;
  rq.op = client ? gpulink::kAttach : gpulink::kOpen;
  rq.client = client;
  rq.key = key;
  gpulink::Reply rp{};
  std::vector<uint8_t> bytes;
  int region = -1;
  const bool answered = exchange(fd, rq, nullptr, rp, bytes, &region);
  std::lock_guard<std::mutex> hold(g_lock);
  auto it = std::find(g_connecting.begin(), g_connecting.end(), fd);
  if (it != g_connecting.end()) g_connecting.erase(it);
  if (!answered || rp.result != 0 || (!client && (region < 0 || !rp.client))) {
    if (region >= 0) ::close(region);
    ::close(fd);
    return -1;
  }
  if (*generation != g_generation) {
    // The client ended under the handshake: this connection is of no one's.
    if (region >= 0) ::close(region);
    ::close(fd);
    return -2;
  }
  if (!g_client) {
    g_client = rp.client;
    g_key = rp.key;
    g_region_fd = region;
  } else if (region >= 0) {
    ::close(region);
  }
  g_busy.push_back(fd);
  *owner = g_client;
  return fd;
}

void give_connection(int fd, uint32_t generation, bool good) {
  std::lock_guard<std::mutex> hold(g_lock);
  auto it = std::find(g_busy.begin(), g_busy.end(), fd);
  if (it != g_busy.end()) {
    *it = g_busy.back();
    g_busy.pop_back();
  }
  // One of a client that has ended since, or that failed, is not used again. A failed one
  // ends the client at the host, as any of its connections' ends does, so live attached sockets
  // stay pooled in g_idle rather than closing overflow ones.
  if (good && generation == g_generation) g_idle.push_back(fd);
  else ::close(fd);
}

// The client's end here (g_lock held): its connections closed, which is its close at the
// host, the calls in flight on them let go. The window's range is the caller's to drop.
void end_client() {
  for (int fd : g_idle) ::close(fd);
  g_idle.clear();
  // A call in flight holds its connection, and closes it as it returns. A handshake in
  // flight is shut down the same way: its owner sees the end and gives the connection up.
  for (int fd : g_busy) shutdown(fd, SHUT_RDWR);
  for (int fd : g_connecting) shutdown(fd, SHUT_RDWR);
  g_connecting.clear();
  if (g_region_fd >= 0) ::close(g_region_fd);
  g_region_fd = -1;
  g_client = g_key = 0;
  g_blocks.clear();
  g_generation++;
}

// The shared events' ports no process holds any more, which the host has yet to hear of
// (in the arena: the process that let go of the last right may be one that is ending).
struct GonePorts {
  shm::Lock lock;
  uint32_t count;
  uint64_t names[512];
};
GonePorts* g_gone = nullptr;

// A request of no client's, on `fd`: the reply's result, kIOReturnNotReady where the host is
// gone.
int32_t plain_call(int fd, gpulink::Op op, std::initializer_list<uint64_t> in, uint64_t* out0 = nullptr) {
  gpulink::Request rq{};
  rq.magic = gpulink::kMagic;
  rq.op = op;
  for (uint64_t v : in) rq.in[rq.scalars_in++] = v;
  if (op == gpulink::kSurfaceClientGone) rq.scalars_out = 1;
  gpulink::Reply rp{};
  std::vector<uint8_t> bytes;
  if (!exchange(fd, rq, nullptr, rp, bytes)) return kIOReturnNotReady;
  if (op == gpulink::kSurfaceClientGone && (rp.scalars_out != 1 || rp.struct_out_size))
    return kIOReturnNotReady;
  if (out0) *out0 = rp.out[0];
  return rp.result;
}

void close_plain() {
  for (int fd : g_plain_all) ::close(fd);
  g_plain_all.clear();
  g_plain.clear();
}

// Each idle clientless socket holds a gpu-client-* thread in gpu-host, so keep at most one warm
// socket per guest process and close burst overflow sockets on return.
constexpr size_t kMaxIdlePlain = 1;

void give_plain(int fd, bool good) {
  std::lock_guard<std::mutex> hold(g_plain_lock);
  if (good && fd >= fileport::kPrivate && g_plain.size() < kMaxIdlePlain) {
    g_plain.push_back(fd);
    return;
  }
  std::erase(g_plain_all, fd);
  ::close(fd);
}

// spawn's CLOEXEC_DEFAULT closes the low descriptors, and a shell can reuse
// their numbers for unrelated files before its first GPU call.
int prefer_private(int fd) {
  if (fd >= fileport::kPrivate) return fd;
  const int high = fcntl(fd, F_DUPFD_CLOEXEC, fileport::kPrivate);
  if (high < 0) return fd;
  ::close(fd);
  return high;
}

int take_plain() {
  int fd;
  {
    std::lock_guard<std::mutex> hold(g_plain_lock);
    if (!g_plain.empty()) {
      fd = g_plain.back();
      g_plain.pop_back();
      return fd;
    }
    // fork 必须看到所有已创建的连接，包括正在连接或等回复的。收发期间不持锁。
    fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    // A low fd can serve this call but cannot be cached across spawn's CLOEXEC_DEFAULT.
    fd = prefer_private(fd);
    g_plain_all.push_back(fd);
  }
  if (connect_host(fd)) return fd;
  give_plain(fd, false);
  return -1;
}

int32_t any_call(gpulink::Op op, std::initializer_list<uint64_t> in, uint64_t* out0 = nullptr) {
  if (g_host.empty()) return kIOReturnUnsupported;
  const int fd = take_plain();
  if (fd < 0) return kIOReturnNotReady;
  const int32_t r = plain_call(fd, op, in, out0);
  // 断链时主机可能已经分配了事件名，不可重发同一请求。
  give_plain(fd, r != kIOReturnNotReady);
  return r;
}

// Tells the host of the ports that went since the last call.
void tell_gone_ports() {
  if (!g_gone) return;
  std::vector<uint64_t> names;
  {
    shm::Hold hold(g_gone->lock);
    if (!g_gone->count) return;
    names.assign(g_gone->names, g_gone->names + g_gone->count);
    g_gone->count = 0;
  }
  // Keep one connection for the batch. On a broken link, resume with the next name.
  int fd = -1;
  for (uint64_t name : names) {
    if (fd < 0) fd = take_plain();
    if (fd < 0) return;
    if (plain_call(fd, gpulink::kEventUnname, {name}) == kIOReturnNotReady) {
      give_plain(fd, false);
      fd = -1;
    }
  }
  if (fd >= 0) give_plain(fd, true);
}

// g_lock held: the block leaves this process's window before its range can be reused.
void drop_block_locked(uint64_t offset) {
  auto it = g_blocks.find(offset);
  if (it == g_blocks.end()) return;
  if (g_window) {
    mmap(reinterpret_cast<void*>(g_window + it->first), it->second.size, PROT_NONE,
         MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
    memobj::bump_maps_gen();
  }
  g_blocks.erase(it);
}

int32_t host_method(uint32_t selector, std::span<const uint64_t> in, const std::string& struct_in,
                    uint64_t struct_out_max, std::span<uint64_t> out,
                    std::vector<uint8_t>& struct_out, gpulink::Op op = gpulink::kMethod,
                    bool require_open = false, uint64_t* unconfirmed = nullptr) {
  const bool bad_args = in.size() > gpulink::kScalars || out.size() > gpulink::kScalars ||
                        struct_in.size() > gpulink::kStructMax;
  const bool need_surface_prep =
      !bad_args && selector == kRgfxSelSurfaceBlock && in.size() == 6 && op == gpulink::kMethod;
  if (require_open && (bad_args || need_surface_prep)) {
    std::lock_guard<std::mutex> hold(g_lock);
    if (g_opens == 0) return kIOReturnNotOpen;
  }
  if (bad_args) return kIOReturnBadArgument;
  if (need_surface_prep) {
    // A surface's block in place (base, length, size, 1, IOSurfaceID, cacheable): the host
    // hears where the surface's pixels lie in the surface RAM. One that lies in none is copied.
    shm::QuiesceGuard quiesce;
    uint64_t at = 0, length = 0;
    if (!iosurface::pages_for_gpu(static_cast<uint32_t>(in[4]), in[0], in[1], &at, &length))
      return kIOReturnUnsupported;
    const uint64_t more[] = {in[0], in[1], in[2], in[3], in[4], in[5], at, length};
    uint64_t client = 0;
    const int32_t result = host_method(selector, more, struct_in, struct_out_max, out, struct_out,
                                       op, require_open, &client);
    iosurface::registration_done(static_cast<uint32_t>(in[4]), client);
    return result;
  }
  if (selector == kRgfxSelFree && in.size() == 1) {
    // The block leaves the process before the host learns of its release.
    std::lock_guard<std::mutex> hold(g_lock);
    if (require_open && g_opens == 0) return kIOReturnNotOpen;
    drop_block_locked(in[0]);
  }
  // A surface release belongs to the block mapped at this offset when the call begins. A later
  // block that reuses the offset gets a new map_id, so this release's reply must not unmap it.
  uint64_t release_map_id = 0;
  if (selector == kRgfxSelSurfaceBlockRelease && in.size() == 1) {
    std::lock_guard<std::mutex> hold(g_lock);
    auto it = g_blocks.find(in[0]);
    if (it != g_blocks.end()) release_map_id = it->second.map_id;
  }
  uint32_t generation = 0;
  uint64_t owner = 0;
  int fd = take_connection(&generation, &owner, require_open);
  if (fd == -2) return kIOReturnNotOpen;
  if (fd < 0) return kIOReturnNotReady;
  gpulink::Request rq{};
  rq.magic = gpulink::kMagic;
  rq.op = op;
  rq.selector = selector;
  rq.scalars_in = static_cast<uint32_t>(in.size());
  rq.scalars_out = static_cast<uint32_t>(out.size());
  rq.struct_in_size = static_cast<uint32_t>(struct_in.size());
  rq.struct_out_max = struct_out_max;
  for (size_t i = 0; i < in.size(); ++i) rq.in[i] = in[i];
  gpulink::Reply rp{};
  bool submitted = false;
  const bool answered = exchange(fd, rq, struct_in.data(), rp, struct_out, nullptr, &submitted);
  // Closing the accelerator shuts down the socket even if the host has
  // not yet entered surface_block. Remember this connection's client id,
  // not the possibly reopened client. A failed send cannot have queued a packet.
  if (unconfirmed && submitted && (!answered || rp.result == kIOReturnAborted))
    *unconfirmed = owner;
  give_connection(fd, generation, answered);
  if (!answered) {
    // The client ended under the call (its close here, or the host's end).
    struct_out.clear();
    return selector == kRgfxSelWaitCompletions ? kIOReturnNotOpen : kIOReturnAborted;
  }
  for (size_t i = 0; i < out.size(); ++i) out[i] = rp.out[i];
  if (struct_out.size() > struct_out_max) struct_out.resize(struct_out_max);
  if (rp.result != 0) return rp.result;
  if (selector == kRgfxSelSurfaceBlockRelease && in.size() == 1) {
    // The host accepted this let-go of the surface block. Ignore it where the offset has since
    // been reused by another block. Otherwise keep the mapping while another ask in this process
    // still holds the same block, and drop it on the last release.
    std::lock_guard<std::mutex> hold(g_lock);
    if (generation == g_generation && release_map_id != 0) {
      auto it = g_blocks.find(in[0]);
      if (it != g_blocks.end() && it->second.map_id == release_map_id &&
          it->second.surface_holds > 0 && --it->second.surface_holds == 0)
        drop_block_locked(in[0]);
    }
    return 0;
  }
  if (selector != kRgfxSelOpenContext && rp.map_size == 0) return 0;
  std::lock_guard<std::mutex> hold(g_lock);
  if (generation != g_generation) return kIOReturnNotOpen;
  if (selector == kRgfxSelOpenContext) {
    // The window: the region's size of this process's addresses, nothing of it mapped yet.
    if (!g_window) g_window = vm::allocate(g_record.region_size);
    if (!g_window) return kIOReturnNoMemory;
    if (out.size() > 4) {
      out[3] = g_window;
      out[4] = g_record.region_size;
    }
  }
  if (rp.map_size != 0) {
    if (!g_window || rp.map_offset > g_record.region_size ||
        rp.map_size > g_record.region_size - rp.map_offset) {
      logf("ikernel: no mapping of the GPU region's block at %#llx (%llu bytes, errno %d)",
           (unsigned long long)rp.map_offset, (unsigned long long)rp.map_size, errno);
      return kIOReturnNoMemory;
    }
    // A cached surface block is answered with the same map span on every ask. Only map it
    // once: repeated MAP_FIXED over a live mapping forces a TLB shootdown and serializes
    // every guest thread behind g_lock for no change in what the window sees.
    auto mapped = g_blocks.find(rp.map_offset);
    if (mapped == g_blocks.end() || mapped->second.size != rp.map_size) {
      const uint64_t old_size = mapped != g_blocks.end() ? mapped->second.size : 0;
      if (mmap(reinterpret_cast<void*>(g_window + rp.map_offset), rp.map_size, PROT_READ | PROT_WRITE,
               MAP_SHARED | MAP_FIXED, g_region_fd, static_cast<off_t>(rp.map_offset)) == MAP_FAILED) {
        logf("ikernel: no mapping of the GPU region's block at %#llx (%llu bytes, errno %d)",
             (unsigned long long)rp.map_offset, (unsigned long long)rp.map_size, errno);
        return kIOReturnNoMemory;
      }
      if (old_size > rp.map_size) {
        mmap(reinterpret_cast<void*>(g_window + rp.map_offset + rp.map_size), old_size - rp.map_size,
             PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
      }
      g_blocks[rp.map_offset].size = rp.map_size;
      memobj::bump_maps_gen();
    }
    MappedBlock& block = g_blocks[rp.map_offset];
    if (selector == kRgfxSelSurfaceBlock) {
      const uint64_t serial = rp.out[2];
      // Repeated asks of one cached block carry the host's same serial and share its mapping
      // identity. A different serial (or a block that had no surface holds) is a new stay.
      if (block.map_id != 0 && block.surface_holds > 0 &&
          (serial == 0 || block.serial == 0 || block.serial == serial)) {
        ++block.surface_holds;
        if (serial) block.serial = serial;
      } else {
        block.map_id = g_next_map_id++;
        if (!block.map_id) block.map_id = g_next_map_id++;
        block.serial = serial;
        block.surface_holds = 1;
      }
    } else {
      // The host only gives a non-surface block this offset after releasing the surface block
      // that held it. Give the new block its own identity so a late surface release reply for
      // the old block cannot unmap it.
      if (block.map_id == 0 || block.surface_holds > 0 || block.serial != 0) {
        block.map_id = g_next_map_id++;
        if (!block.map_id) block.map_id = g_next_map_id++;
      }
      block.serial = 0;
      block.surface_holds = 0;
    }
  }
  return 0;
}

// Intel IOGraphicsFamily IOAccelSurface 用户客户端（connect type 0 / 0x20）。
// 每个 IOAccelSurface 持有独立连接，因此按连接索引记录 SetShape/SetIDMode 下发的
// 像素基址、行跨距、宽高与 surface 标志；锁定时返回 IOAccelSurfaceInformation。
struct AccelSurfaceState {
  uint32_t surf_id = 0;
  uint32_t flags = 0;
  uint32_t mode_bits = 0;
  uint64_t pixel_base = 0;
  uint32_t row_bytes = 0;
  uint64_t total_bytes = 0;
  uint16_t width = 0;
  uint16_t height = 0;
  uint16_t shape_x = 0;
  uint16_t shape_y = 0;
  uint16_t shape_w = 0;
  uint16_t shape_h = 0;
  uint32_t pixel_format = 0;
  bool has_shape = false;
  bool bound = false;
};
std::mutex g_accel_lock;
std::map<uint64_t, AccelSurfaceState> g_accel_surfaces;
std::mutex g_surface_backing_lock;
uint64_t g_surface_backing_base = 0;
uint32_t g_surface_backing_row_bytes = 0;
uint32_t g_surface_backing_width = 0;
uint32_t g_surface_backing_height = 0;

void fill_surface_info(const AccelSurfaceState& st, std::vector<uint8_t>& struct_out) {
  struct_out.assign(0x58, 0);
  uint64_t addr[4] = {st.pixel_base, 0, 0, 0};
  memcpy(struct_out.data() + 0x00, addr, sizeof addr);
  memcpy(struct_out.data() + 0x20, &st.row_bytes, 4);
  uint32_t w = st.width, h = st.height;
  memcpy(struct_out.data() + 0x24, &w, 4);
  memcpy(struct_out.data() + 0x28, &h, 4);
  memcpy(struct_out.data() + 0x2c, &st.pixel_format, 4);
  uint32_t flags = 0;
  memcpy(struct_out.data() + 0x30, &flags, 4);
}

void parse_shape(const std::string& struct_in, uint16_t* x, uint16_t* y, uint16_t* w, uint16_t* h) {
  *x = *y = *w = *h = 0;
  if (struct_in.size() >= 0xc) {
    std::memcpy(x, struct_in.data() + 4, 2);
    std::memcpy(y, struct_in.data() + 6, 2);
    std::memcpy(w, struct_in.data() + 8, 2);
    std::memcpy(h, struct_in.data() + 10, 2);
  }
}

int32_t io_accel_method(uint64_t conn, uint32_t type, uint32_t selector,
                        std::span<const uint64_t> in, const std::string& struct_in,
                        uint64_t struct_out_max, std::span<uint64_t> out,
                        std::vector<uint8_t>& struct_out) {
  (void)type;
  std::lock_guard<std::mutex> hold(g_accel_lock);
  AccelSurfaceState& st = g_accel_surfaces[conn];
  st.bound = true;
  switch (selector) {
    case 7: {  // kIOAccelSurfaceSetIDMode（IOAccelCreateSurface 下发 surf_id/flags）
      if (in.size() < 2) return kIOReturnBadArgument;
      st.surf_id = static_cast<uint32_t>(in[0]);
      st.flags = static_cast<uint32_t>(in[1]);
      st.mode_bits = static_cast<uint32_t>(in[1]);
      st.pixel_format = st.mode_bits & 0xffu;
      return 0;
    }
    case 9: {  // kIOAccelSurfaceSetShape：2 个 scalar + 本帧更新区域 shape
      uint16_t sx = 0, sy = 0, w = 0, h = 0;
      parse_shape(struct_in, &sx, &sy, &w, &h);
      st.shape_x = sx;
      st.shape_y = sy;
      st.shape_w = w;
      st.shape_h = h;
      st.has_shape = true;
      return 0;
    }
    case 17: {  // kIOAccelSurfaceSetShapeBackingAndLength：5 个 scalar + surface shape/backing
      if (in.size() >= 5) {
        uint16_t sx = 0, sy = 0, w = 0, h = 0;
        parse_shape(struct_in, &sx, &sy, &w, &h);
        st.shape_x = sx;
        st.shape_y = sy;
        st.shape_w = w;
        st.shape_h = h;
        st.has_shape = true;
        st.pixel_base = in[2];
        st.row_bytes = static_cast<uint32_t>(in[3]);
        st.total_bytes = in[4];
        if (w && h) {
          st.width = w;
          st.height = h;
        }
      }
      return 0;
    }
    case 0:   // kIOAccelSurfaceReadLockOptions
    case 3:   // kIOAccelSurfaceWriteLockOptions
    case 12:  // kIOAccelSurfaceReadLock
    case 14: {  // kIOAccelSurfaceWriteLock
      AccelSurfaceState info = st;
      if (struct_out_max > 0) {
        const uint16_t sw = st.shape_w ? st.shape_w : st.width;
        const uint16_t sh = st.shape_h ? st.shape_h : st.height;
        if (info.pixel_base == 0) {
          std::lock_guard<std::mutex> bh(g_surface_backing_lock);
          const uint64_t base = g_surface_backing_base;
          const uint32_t full_w = g_surface_backing_width;
          const uint32_t full_h = g_surface_backing_height;
          const uint32_t row = g_surface_backing_row_bytes ? g_surface_backing_row_bytes
                                                           : full_w * 4u;
          const uint32_t w = sw ? sw : static_cast<uint16_t>(full_w);
          const uint32_t h = sh ? sh : static_cast<uint16_t>(full_h);
          const uint64_t off = static_cast<uint64_t>(st.shape_y) * row +
                               static_cast<uint64_t>(st.shape_x) * 4ull;
          info.pixel_base = base ? base + off : 0;
          info.row_bytes = row;
          info.width = static_cast<uint16_t>(w);
          info.height = static_cast<uint16_t>(h);
          if (info.pixel_format == 0) info.pixel_format = st.mode_bits & 0xffu;
        } else {
          if (info.row_bytes == 0 && sw != 0) info.row_bytes = static_cast<uint32_t>(sw) * 4;
          info.width = sw;
          info.height = sh;
          if (info.pixel_format == 0) info.pixel_format = st.mode_bits & 0xffu;
        }
        fill_surface_info(info, struct_out);
        if (struct_out.size() > struct_out_max) struct_out.resize(struct_out_max);
      }
      return 0;
    }
    case 1:   // kIOAccelSurfaceReadUnlockOptions
    case 4:   // kIOAccelSurfaceWriteUnlockOptions
    case 13:  // kIOAccelSurfaceReadUnlock
    case 15:  // kIOAccelSurfaceWriteUnlock
      return 0;
    case 10:  // kIOAccelSurfaceFlush
      return 0;
    case 16: {  // kIOAccelSurfaceControl：2 scalar in, 1 scalar out
      if (!out.empty()) out[0] = 0;
      return 0;
    }
    default:
      return kIOReturnUnsupported;
  }
}

// ---- RgfxDisplayPipeUserClient (type 4) ---------------------------------------------------------
//
// WindowServer/CoreDisplay 通过 IOAccelDisplayPipeCreate 打开 RgfxAccelerator 的 type 4 连接：
//  - selector 0 associate：绑定 display 0，返回 accelerator id
//  - selector 2 capabilities：返回含 DisplayPipeSupported / TransactionsSupported 的 XML plist
//  - selector 3 async notify：注册 VBL（kind=0）或事务完成（kind=1）唤醒端口与 reference
//  - selector 4 begin / selector 8 submit / selector 9 wait：事务状态机
//  - selector 8 的 plane0 IOSurface 通过 PipePresenter 回调桥接到 kernel/iokit.cpp 的呈现路径
// 通知格式与 macOS IOUserClient::_sendAsyncResult64 一致（OSNotificationHeader64 + result + args）。

constexpr uint32_t kPipeAcceleratorId = 1;
constexpr uint32_t kPipeMaxVblRequests = 4;
constexpr uint32_t kPipeTransactionBytes = 0x118;
constexpr uint32_t kPipeTransactionBytesShort = 0x108;
constexpr uint32_t kPipeCompletionWordsMax = 11;
constexpr uint32_t kOSNotificationMessageID = 53;
constexpr uint32_t kIOAsyncCompletionNotificationType = 150;
constexpr uint64_t kIOUCAsync64Flag = 1;
constexpr uint32_t kPipeNotifyKindVbl = 0;
constexpr uint32_t kPipeNotifyKindTransaction = 1;

struct PipeAsyncRef {
  uint32_t wake_port = 0;
  uint64_t wake_key = 0;  // ipc::io_interest_create(wake_port, 0) 的存活守护 key
  uint64_t refs[8] = {};
};

struct PipeVblRequest {
  PipeAsyncRef wake;
  uint64_t callback = 0;
  uint64_t refcon = 0;
};

struct PipeConnState {
  uint64_t conn = 0;
  bool associated = false;
  uint32_t next_transaction = 0;
  uint32_t begun = 0;
  uint32_t completed = 0;
  uint32_t completion_words = 0;
  uint32_t outstanding = 0;  // transactions submitted by this client and not yet completed
  bool registered = false;
  PipeAsyncRef txn_wake;
  std::vector<PipeVblRequest> vbl_requests;
};

// 与上游 RgfxDisplayPipeUserClient::kMaxOutstanding 一致：每个连接最多 2 个未完成事务，
// 第三个提交最多等 5 秒，超时返回 kIOReturnTimeout 且不发送。
constexpr uint32_t kPipeMaxOutstanding = 2;
constexpr uint32_t kPipeRoomWaitMs = 5000;

struct PipeSubmitJob {
  uint64_t conn = 0;
  uint32_t id = 0;
  uint32_t surface = 0;
  uint32_t swap_id = 0;
  bool needs_present = false;
  bool notify = false;
  PipeAsyncRef txn_wake{};
  uint32_t completion_words = 0;
  uint64_t cookie = 0;
  uint64_t queued_ns = 0;  // CLOCK_MONOTONIC when sSubmit accepted it
};

struct PipePerfStats {
  uint64_t window_start_ns = 0;
  uint64_t last_submit_ns = 0;
  uint64_t submits = 0;
  uint64_t interval_sum_ns = 0;
  uint64_t interval_count = 0;
  uint64_t backpressure_ns = 0;
  uint64_t backpressure_waits = 0;
  uint64_t presents = 0;
  uint64_t present_sum_ns = 0;
  uint64_t present_max_ns = 0;
};

std::mutex g_pipe_lock;
std::condition_variable g_pipe_cv;
std::condition_variable g_pipe_present_cv;
std::map<uint64_t, PipeConnState> g_pipes;
std::deque<PipeSubmitJob> g_pipe_submit_queue;
size_t g_pipe_present_inflight = 0;
PipePerfStats g_pipe_perf;
std::atomic<bool> g_pipe_thread_started{false};
std::atomic<bool> g_pipe_present_thread_started{false};
std::atomic<PipePresenter> g_pipe_presenter{nullptr};
std::atomic<uint32_t> g_pipe_swap_counter{0};

uint64_t monotonic_now_ns() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
}

uint32_t rd_le32(const std::string& s, size_t off) {
  uint32_t v = 0;
  if (off + sizeof v <= s.size()) std::memcpy(&v, s.data() + off, sizeof v);
  return v;
}

uint64_t rd_le64(const std::string& s, size_t off) {
  uint64_t v = 0;
  if (off + sizeof v <= s.size()) std::memcpy(&v, s.data() + off, sizeof v);
  return v;
}

bool send_pipe_async_reply(const PipeAsyncRef& wake, int32_t result, const uint64_t* args, uint32_t num_args) {
  if (!wake.wake_port || !wake.wake_key || !args || num_args > 16) return false;
  if (!ipc::io_interest_alive(wake.wake_key)) return false;
  // mach_msg_header_t (24) + OSNotificationHeader64 (72) + IOAsyncCompletionContent (4) + packed args
  uint8_t buf[24 + 72 + 4 + 16 * 8] = {};
  const uint32_t total = 24 + 72 + 4 + num_args * 8;
  const uint32_t bits = 19;  // MACH_MSG_TYPE_COPY_SEND（kernel_send 清除 disposition 位）
  const uint32_t remote = wake.wake_port;
  const uint32_t local = 0, voucher = 0;
  const int32_t msg_id = static_cast<int32_t>(kOSNotificationMessageID);
  const uint32_t content_size = 4 + num_args * 8;
  const uint32_t notify_type = kIOAsyncCompletionNotificationType;
  memcpy(buf + 0, &bits, 4);
  memcpy(buf + 4, &total, 4);
  memcpy(buf + 8, &remote, 4);
  memcpy(buf + 12, &local, 4);
  memcpy(buf + 16, &voucher, 4);
  memcpy(buf + 20, &msg_id, 4);
  memcpy(buf + 24, &content_size, 4);
  memcpy(buf + 28, &notify_type, 4);
  memcpy(buf + 32, wake.refs, sizeof wake.refs);
  memcpy(buf + 96, &result, 4);
  if (num_args) memcpy(buf + 100, args, num_args * 8);
  uint64_t kr = ipc::kernel_send(wake.wake_port, 19, buf, total);
  if (kr != 0) kr = ipc::kernel_send(wake.wake_port, 20, buf, total);
  if (kr != 0) {
    static std::atomic<uint32_t> errors{0};
    if (errors.fetch_add(1, std::memory_order_relaxed) < 8 && log_on(Log::kMissing))
      logf("ikernel: DisplayPipe async reply (id %d, %u words) -> port %#x failed: %#llx",
           msg_id, num_args, wake.wake_port, (unsigned long long)kr);
  }
  return kr == 0;
}

bool make_pipe_wake(uint32_t wake_port, uint32_t ref_count, const uint64_t* refs, PipeAsyncRef* out) {
  if (!wake_port || ref_count < 3 || !refs) return false;
  const uint64_t key = ipc::io_interest_create(wake_port, 0);
  if (!key) return false;
  out->wake_port = wake_port;
  out->wake_key = key;
  // 内核在 is_io_connect_async_method 中把 reference[0] 设为 wake_port | kIOUCAsync64Flag，
  // 其余 reference[1..] 原样返回给用户态异步回调派发器。
  out->refs[0] = static_cast<uint64_t>(wake_port) | kIOUCAsync64Flag;
  for (uint32_t i = 1; i < 8; ++i) out->refs[i] = (i < ref_count) ? refs[i] : 0;
  return true;
}

bool pipe_has_vbl_locked() {
  for (const auto& kv : g_pipes)
    if (!kv.second.vbl_requests.empty()) return true;
  return false;
}

void* pipe_vbl_loop(void*) {
  using Clock = std::chrono::steady_clock;
  Clock::time_point next_tick{};  // 保留 VBL 相位锚点，空闲期间不重置
  bool waiting = false;           // 有请求正在等待 next_tick 这一拍
  for (;;) {
    if (thread_ending()) return nullptr;
    const uint64_t hz_val = (hostlink::g_refresh_hz > 0) ? static_cast<uint64_t>(hostlink::g_refresh_hz) : 60ull;
    const auto period = std::chrono::nanoseconds(1000000000ull / hz_val);
    std::vector<PipeVblRequest> due;
    {
      std::unique_lock<std::mutex> lock(g_pipe_lock);
      for (;;) {
        if (thread_ending()) return nullptr;
        if (!pipe_has_vbl_locked()) {
          // 空闲时停睡，不清 next_tick，保留相位锚点
          waiting = false;
          g_pipe_cv.wait(lock, [] { return thread_ending() || pipe_has_vbl_locked(); });
          continue;
        }
        const auto now = Clock::now();
        if (next_tick == Clock::time_point{}) {
          next_tick = now + period;
          waiting = true;
        } else if (now >= next_tick) {
          if (waiting) {
            // 已等待的请求越过了这一拍：按相位锚点补发本拍，并跳到下一个严格未来的拍。
            const auto missed = (now - next_tick) / period;
            next_tick += period * (missed + 1);
            for (auto& kv : g_pipes) {
              for (const auto& r : kv.second.vbl_requests) due.push_back(r);
              kv.second.vbl_requests.clear();
            }
            break;
          }
          // 空闲后重新有请求：不把已经过去的相位锚点当成刚到的一拍立即回包，
          // 只把锚点推进到下一个未来拍并等待它，保持 VBL 周期不被打断。
          const auto missed = (now - next_tick) / period;
          next_tick += period * (missed + 1);
          waiting = true;
        }
        waiting = true;
        if (g_pipe_cv.wait_until(lock, next_tick) == std::cv_status::timeout) {
          const auto tick = Clock::now();
          for (auto& kv : g_pipes) {
            for (const auto& r : kv.second.vbl_requests) due.push_back(r);
            kv.second.vbl_requests.clear();
          }
          // 按相位锚点推进到下一个严格未来的拍，避免唤醒/延迟造成累积漂移。
          // 不依据 presenter 返回时刻做相位微调：该时刻由本 VBL 触发的提交因果决定，
          // 会形成把周期拉长 L/9 的反馈环（60Hz 掉到约 57Hz，120Hz 掉到约 114Hz）。
          const auto missed = (tick > next_tick) ? ((tick - next_tick) / period) : 0;
          next_tick += period * (missed + 1);
          break;
        }
      }
    }
    if (due.empty()) continue;
    const uint64_t time = commpage::absolute_time();
    const uint64_t next = time + commpage::kFrequency / hz_val;
    for (const auto& r : due) {
      uint64_t words[6];
      words[0] = r.callback;
      words[1] = r.refcon;
      words[2] = time & 0xffffffffull;
      words[3] = time >> 32;
      words[4] = next & 0xffffffffull;
      words[5] = next >> 32;
      send_pipe_async_reply(r.wake, 0, words, 6);
      // 一次性 VBL 请求出队后无论发送成败都必须释放 interest 与 wake 端口引用，
      // 否则 60Hz 持续泄漏 kIoInterest 端口直至耗尽全局端口表。
      ipc::io_interest_cancel(r.wake.wake_key);
    }
  }
}

void pipe_perf_maybe_log_locked(uint64_t now_ns) {
  if (!log_on(Log::kFrames)) return;
  if (!g_pipe_perf.window_start_ns) {
    g_pipe_perf.window_start_ns = now_ns;
    return;
  }
  const uint64_t elapsed_ns = now_ns - g_pipe_perf.window_start_ns;
  if (elapsed_ns < 1000000000ull || g_pipe_perf.submits == 0) return;
  const double avg_interval_ms =
      g_pipe_perf.interval_count ? (static_cast<double>(g_pipe_perf.interval_sum_ns) / 1e6 / g_pipe_perf.interval_count) : 0.0;
  const double avg_present_ms =
      g_pipe_perf.presents ? (static_cast<double>(g_pipe_perf.present_sum_ns) / 1e6 / g_pipe_perf.presents) : 0.0;
  logf("DisplayPipe: %llu submits in %.0f ms (avg interval %.2f ms, backpressure %llu/%.2f ms, async present %llu avg %.2f ms max %.2f ms)",
       (unsigned long long)g_pipe_perf.submits, static_cast<double>(elapsed_ns) / 1e6, avg_interval_ms,
       (unsigned long long)g_pipe_perf.backpressure_waits, static_cast<double>(g_pipe_perf.backpressure_ns) / 1e6,
       (unsigned long long)g_pipe_perf.presents, avg_present_ms, static_cast<double>(g_pipe_perf.present_max_ns) / 1e6);
  g_pipe_perf = {};
  g_pipe_perf.window_start_ns = now_ns;
}

void* pipe_present_loop(void*) {
  using Clock = std::chrono::steady_clock;
  for (;;) {
    PipeSubmitJob job{};
    {
      std::unique_lock<std::mutex> lock(g_pipe_lock);
      g_pipe_present_cv.wait(lock, [] { return thread_ending() || !g_pipe_submit_queue.empty(); });
      if (thread_ending()) return nullptr;
      job = g_pipe_submit_queue.front();
      g_pipe_submit_queue.pop_front();
      ++g_pipe_present_inflight;
    }

    // 后台串行调用 presenter，不持有 g_pipe_lock，允许 WindowServer 并发准备下一帧。
    PipePresentStatus status = PipePresentStatus::kSkipped;
    uint64_t present_dur_ns = 0;
    if (job.needs_present) {
      PipePresenter presenter = g_pipe_presenter.load(std::memory_order_acquire);
      if (presenter) {
        const auto t0 = Clock::now();
        status = presenter(job.surface, job.swap_id, job.queued_ns, 0);
        const auto t1 = Clock::now();
        present_dur_ns = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
      }
      if (status == PipePresentStatus::kFailed) {
        static std::atomic<uint32_t> failed{0};
        if (failed.fetch_add(1, std::memory_order_relaxed) < 8 && log_on(Log::kMissing))
          logf("DisplayPipe: transaction %u surface %u was not presented", job.id, job.surface);
      }
    }

    bool should_notify = false;
    {
      std::lock_guard<std::mutex> hold(g_pipe_lock);
      if (g_pipe_present_inflight > 0) --g_pipe_present_inflight;
      if (job.needs_present && log_on(Log::kFrames)) {
        ++g_pipe_perf.presents;
        g_pipe_perf.present_sum_ns += present_dur_ns;
        if (present_dur_ns > g_pipe_perf.present_max_ns) g_pipe_perf.present_max_ns = present_dur_ns;
      }
      auto it = g_pipes.find(job.conn);
      if (it != g_pipes.end()) {
        if (it->second.outstanding > 0) --it->second.outstanding;
        if (job.id > it->second.completed) it->second.completed = job.id;
        should_notify = job.notify;
      }
      g_pipe_cv.notify_all();
      g_pipe_present_cv.notify_all();
    }

    if (should_notify) {
      uint64_t words[kPipeCompletionWordsMax] = {};
      words[0] = job.cookie;
      words[1] = static_cast<uint64_t>(job.id) << 32;
      words[3] = commpage::absolute_time();
      if (job.completion_words > 8) words[8] = 1;
      send_pipe_async_reply(job.txn_wake, 0, words, job.completion_words);
    }
  }
}

bool ensure_pipe_present_thread() {
  if (g_pipe_present_thread_started.load(std::memory_order_acquire)) return true;
  bool expected = false;
  if (!g_pipe_present_thread_started.compare_exchange_strong(expected, true)) return true;
  pthread_t thread;
  if (create_host_thread(&thread, nullptr, pipe_present_loop, nullptr) != 0) {
    g_pipe_present_thread_started.store(false, std::memory_order_release);
    return false;
  }
  pthread_setname_np(thread, "pipe-present");
  pthread_detach(thread);
  return true;
}

bool ensure_pipe_vbl_thread() {
  if (g_pipe_thread_started.load(std::memory_order_acquire)) return true;
  bool expected = false;
  if (!g_pipe_thread_started.compare_exchange_strong(expected, true)) return true;
  pthread_t thread;
  if (create_host_thread(&thread, nullptr, pipe_vbl_loop, nullptr) != 0) {
    g_pipe_thread_started.store(false, std::memory_order_release);
    return false;
  }
  pthread_setname_np(thread, "pipe-vbl");
  pthread_detach(thread);
  return true;
}

void close_all_pipes() {
  std::vector<uint64_t> keys;
  {
    std::lock_guard<std::mutex> hold(g_pipe_lock);
    for (auto& kv : g_pipes) {
      PipeConnState& st = kv.second;
      if (st.txn_wake.wake_key) keys.push_back(st.txn_wake.wake_key);
      for (const auto& r : st.vbl_requests) if (r.wake.wake_key) keys.push_back(r.wake.wake_key);
    }
    g_pipes.clear();
    g_pipe_submit_queue.clear();
    g_pipe_cv.notify_all();
    g_pipe_present_cv.notify_all();
  }
  for (uint64_t key : keys) ipc::io_interest_cancel(key);
}

int32_t display_pipe_method(uint64_t conn, uint32_t selector, std::span<const uint64_t> in,
                            const std::string& struct_in, uint64_t struct_out_max,
                            std::span<uint64_t> out, std::vector<uint8_t>& struct_out,
                            uint32_t async_wake_port, uint32_t async_ref_count,
                            const uint64_t* async_refs) {
  switch (selector) {
    case 0: {  // sAssociate
      if (in.empty()) return kIOReturnBadArgument;
      const uint32_t index = static_cast<uint32_t>(in[0]);
      if (index != 0xffffffffu && index != 0) return kIOReturnBadArgument;
      {
        std::lock_guard<std::mutex> hold(g_pipe_lock);
        PipeConnState& st = g_pipes[conn];
        st.conn = conn;
        st.associated = true;
      }
      if (!out.empty()) out[0] = kPipeAcceleratorId;
      return 0;
    }
    case 1:  // sModeScaler
      return kIOReturnUnsupported;
    case 2: {  // sCapabilities（XML plist，含终止 NUL，与 OSUnserializeXML 一致）
      static constexpr char kCaps[] =
          "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
          "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
          "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
          "<plist version=\"1.0\">\n"
          "<dict>\n"
          "\t<key>DisplayPipeSupported</key>\n"
          "\t<true/>\n"
          "\t<key>TransactionsSupported</key>\n"
          "\t<true/>\n"
          "</dict>\n"
          "</plist>\n";
      constexpr size_t kCapsSize = sizeof(kCaps);
      if (struct_out_max < kCapsSize) return kIOReturnNoSpace;
      struct_out.assign(kCaps, kCaps + kCapsSize);
      return 0;
    }
    case 3: {  // sRequestNotify（异步通知注册：kind=0 VBL / kind=1 事务完成）
      if (struct_in.size() < 24) return kIOReturnBadArgument;
      const uint32_t kind = rd_le32(struct_in, 0x10);
      if (kind > kPipeNotifyKindTransaction) return kIOReturnBadArgument;
      PipeAsyncRef wake{};
      if (!make_pipe_wake(async_wake_port, async_ref_count, async_refs, &wake))
        return kIOReturnBadArgument;
      if (kind == kPipeNotifyKindVbl) {
        const uint64_t callback = rd_le64(struct_in, 0x0);
        const uint64_t refcon = rd_le64(struct_in, 0x8);
        if (!ensure_pipe_vbl_thread()) {
          ipc::io_interest_cancel(wake.wake_key);
          return kIOReturnNoResources;
        }
        int32_t err = 0;
        {
          std::lock_guard<std::mutex> hold(g_pipe_lock);
          auto it = g_pipes.find(conn);
          if (it == g_pipes.end() || !it->second.associated) {
            err = kIOReturnNotAttached;
          } else if (it->second.vbl_requests.size() >= kPipeMaxVblRequests) {
            err = kIOReturnNoResources;
          } else {
            it->second.vbl_requests.push_back(PipeVblRequest{wake, callback, refcon});
          }
        }
        if (err) {
          ipc::io_interest_cancel(wake.wake_key);
          return err;
        }
        g_pipe_cv.notify_all();
        return 0;
      }
      bool attached = true, busy = false;
      {
        std::lock_guard<std::mutex> hold(g_pipe_lock);
        auto it = g_pipes.find(conn);
        if (it == g_pipes.end() || !it->second.associated) {
          attached = false;
        } else if (it->second.registered) {
          busy = true;
        } else {
          it->second.txn_wake = wake;
          it->second.registered = true;
        }
      }
      if (!attached || busy) {
        ipc::io_interest_cancel(wake.wake_key);
        return !attached ? kIOReturnNotAttached : kIOReturnBusy;
      }
      return 0;
    }
    case 4: {  // sBegin
      std::lock_guard<std::mutex> hold(g_pipe_lock);
      auto it = g_pipes.find(conn);
      if (it == g_pipes.end() || !it->second.associated) return kIOReturnNotAttached;
      PipeConnState& st = it->second;
      if (++st.next_transaction == 0) st.next_transaction = 1;
      st.begun = st.next_transaction;
      if (!out.empty()) out[0] = st.begun;
      return 0;
    }
    case 5:
    case 6:
      return kIOReturnUnsupported;
    case 7: {  // sSeven
      std::lock_guard<std::mutex> hold(g_pipe_lock);
      auto it = g_pipes.find(conn);
      if (it == g_pipes.end() || !it->second.associated) return kIOReturnNotAttached;
      return 0;
    }
    case 8: {  // sSubmit
      if (struct_in.size() != kPipeTransactionBytes && struct_in.size() != kPipeTransactionBytesShort)
        return kIOReturnBadArgument;
      const uint32_t id = rd_le32(struct_in, 0x10);
      const uint32_t plane_type = rd_le32(struct_in, 0x18);
      const uint32_t surface = rd_le32(struct_in, 0x20);
      const uint64_t cookie = rd_le64(struct_in, 0x100);
      const bool needs_present = (plane_type == 1 && surface != 0);
      if (needs_present && !g_pipe_presenter.load(std::memory_order_acquire))
        return kIOReturnNotAttached;
      if (!ensure_pipe_present_thread()) return kIOReturnNoResources;

      PipeSubmitJob job{};
      job.conn = conn;
      job.id = id;
      job.surface = surface;
      job.needs_present = needs_present;
      job.cookie = cookie;
      job.queued_ns = monotonic_now_ns();

      {
        using Clock = std::chrono::steady_clock;
        std::unique_lock<std::mutex> lock(g_pipe_lock);
        auto it = g_pipes.find(conn);
        if (it == g_pipes.end() || !it->second.associated) return kIOReturnNotAttached;
        PipeConnState& st = it->second;
        if (id == 0 || st.next_transaction == 0 || id > st.next_transaction)
          return kIOReturnBadArgument;
        if (!st.completion_words) {
          st.completion_words = (struct_in.size() == kPipeTransactionBytesShort) ? 8 : 11;
        }
        if (st.begun == id) st.begun = 0;
        if (cookie != 0 && st.registered && st.completion_words > 0) {
          job.notify = true;
          job.txn_wake = st.txn_wake;
          job.completion_words = st.completion_words;
        }

        // 与上游 RgfxDisplayPipeUserClient::submit() 对齐：每个连接最多 2 个未完成事务，
        // 第三个提交最多等 5 秒，超时返回 kIOReturnTimeout 且不发送。
        if (st.outstanding >= kPipeMaxOutstanding) {
          const auto wait_t0 = log_on(Log::kFrames) ? Clock::now() : Clock::time_point{};
          const auto deadline = Clock::now() + std::chrono::milliseconds(kPipeRoomWaitMs);
          const bool room = g_pipe_present_cv.wait_until(lock, deadline, [&] {
            if (thread_ending()) return true;
            auto cur = g_pipes.find(conn);
            return cur == g_pipes.end() || cur->second.outstanding < kPipeMaxOutstanding;
          });
          if (log_on(Log::kFrames)) {
            const auto wait_dt = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - wait_t0).count();
            ++g_pipe_perf.backpressure_waits;
            g_pipe_perf.backpressure_ns += static_cast<uint64_t>(wait_dt);
          }
          if (thread_ending()) return kIOReturnNotAttached;
          auto cur = g_pipes.find(conn);
          if (cur == g_pipes.end() || !cur->second.associated) return kIOReturnNotAttached;
          if (!room || cur->second.outstanding >= kPipeMaxOutstanding) return kIOReturnTimeout;
        }
        if (needs_present) {
          uint32_t swap_id = g_pipe_swap_counter.fetch_add(1, std::memory_order_relaxed) + 1;
          if (swap_id == 0) swap_id = g_pipe_swap_counter.fetch_add(1, std::memory_order_relaxed) + 1;
          job.swap_id = swap_id;
        }
        ++st.outstanding;

        if (log_on(Log::kFrames)) {
          const uint64_t now_ns = static_cast<uint64_t>(
              std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
          if (g_pipe_perf.last_submit_ns && now_ns > g_pipe_perf.last_submit_ns) {
            g_pipe_perf.interval_sum_ns += (now_ns - g_pipe_perf.last_submit_ns);
            ++g_pipe_perf.interval_count;
          }
          g_pipe_perf.last_submit_ns = now_ns;
          ++g_pipe_perf.submits;
          pipe_perf_maybe_log_locked(now_ns);
        }

        g_pipe_submit_queue.push_back(job);
      }
      g_pipe_present_cv.notify_one();
      return 0;
    }
    case 9: {  // sWait
      if (struct_in.size() < 12) return kIOReturnBadArgument;
      const uint32_t id = rd_le32(struct_in, 0);
      const uint32_t ms = rd_le32(struct_in, 8);
      int32_t wait_ret = 0;
      {
        std::unique_lock<std::mutex> lock(g_pipe_lock);
        auto it = g_pipes.find(conn);
        if (it == g_pipes.end() || !it->second.associated) {
          wait_ret = kIOReturnNotAttached;
        } else {
          PipeConnState& st = it->second;
          if (id == 0 || id > st.next_transaction) {
            wait_ret = kIOReturnBadArgument;
          } else if (id == st.begun) {
            wait_ret = kIOReturnNotReady;
          } else if (id <= st.completed) {
            wait_ret = 0;
          } else if (ms == 0) {
            wait_ret = kIOReturnTimeout;
          } else {
            const bool done = g_pipe_cv.wait_for(lock, std::chrono::milliseconds(ms), [&] {
              auto cur = g_pipes.find(conn);
              return cur == g_pipes.end() || cur->second.completed >= id || thread_ending();
            });
            auto cur = g_pipes.find(conn);
            if (!done || cur == g_pipes.end() || cur->second.completed < id) wait_ret = kIOReturnTimeout;
          }
        }
      }
      return wait_ret;
    }
    default:
      return kIOReturnUnsupported;
  }
}

}  // namespace

bool use_record(const char* host_path) {
  int fd = ::open(host_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    logf("ikernel: --gpu-record %s: errno %d", host_path, errno);
    return false;
  }
  std::vector<uint8_t> bytes((2u << 20) + sizeof(Record) + 1);
  ssize_t n = read(fd, bytes.data(), bytes.size());
  ::close(fd);
  bytes.resize(n > 0 ? static_cast<size_t>(n) : 0);
  if (!adopt(host_path, bytes)) return false;
  g_table = shm::make<Table>();
  return true;
}

bool use_host(const char* socket_path) {
  g_host = socket_path;
  if (g_host.empty() || g_host.size() >= sizeof(sockaddr_un{}.sun_path)) {
    logf("ikernel: --gpu %s: not a socket's name", socket_path);
    g_host.clear();
    return false;
  }
  int fd = dial();
  if (fd < 0) {
    logf("ikernel: --gpu %s: no host there (errno %d)", socket_path, errno);
    g_host.clear();
    return false;
  }
  gpulink::Request rq{};
  rq.magic = gpulink::kMagic;
  rq.op = gpulink::kHello;
  gpulink::Reply rp{};
  std::vector<uint8_t> bytes;
  const bool ok = exchange(fd, rq, nullptr, rp, bytes) && rp.result == 0 && adopt(socket_path, bytes);
  ucred peer{};
  socklen_t len = sizeof peer;
  if (ok && getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) == 0 && peer.pid > 0) {
    g_host_pid = peer.pid;
    // Guest CLOEXEC_DEFAULT cleanup closes unnamed low descriptors on spawn.
    const int pfd = pidfd::open(peer.pid);
    if (pfd >= fileport::kPrivate) {
      g_host_pidfd = pfd;
    } else if (pfd >= 0) {
      g_host_pidfd = fcntl(pfd, F_DUPFD_CLOEXEC, fileport::kPrivate);
      ::close(pfd);  // On failure has_host() uses the handshake PID.
    }
  }
  ::close(fd);
  if (!ok) {
    logf("ikernel: --gpu %s: the host gave no device", socket_path);
    g_host.clear();
  }
  if (ok) g_gone = shm::make<GonePorts>();
  return ok;
}

bool present() { return g_present; }
bool memory_size(uint64_t* working_set_bytes, bool* unified) {
  if (!g_present || !g_working_set) return false;
  if (working_set_bytes) *working_set_bytes = g_working_set;
  if (unified) *unified = g_unified;
  return true;
}
bool pci_ids(uint32_t* vendor_id, uint32_t* device_id) {
  if (!g_present || g_vendor_id == 0) return false;
  if (vendor_id) *vendor_id = g_vendor_id;
  if (device_id) *device_id = g_device_id;
  return true;
}
bool is_host_pidfd(int fd) { return fd >= 0 && fd == g_host_pidfd; }
bool has_host() {
  if (!g_present || g_host.empty() || g_host_pid <= 0) return false;
  if (g_host_pidfd < 0) return kill(g_host_pid, 0) == 0 || errno == EPERM;
  pollfd peer{g_host_pidfd, POLLIN, 0};
  int n;
  do {
    n = poll(&peer, 1, 0);
  } while (n < 0 && errno == EINTR);
  return n == 0;
}

uint32_t surface_row_alignment() { return g_surface_rows; }

void write_corevideo_alignment() {
  const char* root = path::root();
  if (!root || !*root) return;
  char dir[path::kMax], file[path::kMax + 64], fresh[path::kMax + 80];
  snprintf(dir, sizeof dir, "%s/private/var/preferences", root);
  snprintf(file, sizeof file, "%s/com.apple.corevideo.plist", dir);
  snprintf(fresh, sizeof fresh, "%s.new", file);
  char plist[512];
  const int n = snprintf(plist, sizeof plist,
                         "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                         "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                         "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                         "<plist version=\"1.0\">\n<dict>\n"
                         "\t<key>corevideo_minimum_alignment</key>\n\t<integer>%u</integer>\n"
                         "</dict>\n</plist>\n",
                         g_surface_rows);
  // The same file already there: nothing to write.
  if (int fd = ::open(file, O_RDONLY | O_CLOEXEC); fd >= 0) {
    char have[sizeof plist];
    const ssize_t got = read(fd, have, sizeof have);
    ::close(fd);
    if (got == n && memcmp(have, plist, n) == 0) return;
  }
  mkdir(dir, 0755);
  int fd = ::open(fresh, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  bool ok = fd >= 0 && write(fd, plist, n) == n;
  if (fd >= 0) ok = ::close(fd) == 0 && ok;
  if (ok) ok = rename(fresh, file) == 0;
  if (!ok) {
    logf("ikernel: cannot write %s (errno %d)", file, errno);
    unlink(fresh);
    return;
  }
  logf("ikernel: CoreVideo aligns its buffers' rows to %u bytes (corevideo_minimum_alignment)",
       g_surface_rows);
}

void keep_from(const char* program) {
  if (g_nkept < kMaxKept) snprintf(g_kept[g_nkept++], sizeof g_kept[0], "%s", program);
}

void allow_only(const char* program) {
  if (g_nallowed < kMaxKept) g_allowed[g_nallowed++] = program;
}

bool restricted() { return g_nallowed != 0; }

bool kept_from(const char* program) {
  for (int i = 0; i < g_nkept; ++i)
    if (strcmp(g_kept[i], program) == 0) return true;
  for (int i = 0; i < g_nallowed; ++i)
    if (strcmp(g_allowed[i], program) == 0) return false;
  return restricted();
}

bool kept_from_here() {
  const char* base = strrchr(g_exe_path, '/');
  return kept_from(base ? base + 1 : g_exe_path);
}

int32_t open(uint32_t type) {
  if (!g_present) return kIOReturnUnsupported;
  if (type == kDisplayPipeClient) return 0;
  if (type == kRgfxClient) {
    std::lock_guard<std::mutex> hold(g_lock);
    g_opens++;
    return 0;
  }
  // 与上游 RgfxAccelerator 一致：不提供 Intel type 0 旧 IOAccelSurface 客户端
  // （避免 WindowServer 停留在 CPU 写 VRAM 路径），仅保留 GL surface（type 0x20）。
  if (type == 0x20) return 0;
  if ((type & 0xffff) == kIOGPUDeviceClient || (type & 0xffff) == 5) return 0;
  return kIOReturnUnsupported;
}

void bind_connection(uint64_t conn, uint32_t type) {
  if (type == kDisplayPipeClient) {
    std::lock_guard<std::mutex> hold(g_pipe_lock);
    PipeConnState& st = g_pipes[conn];
    st.conn = conn;
    return;
  }
  if (type != 0x20) return;
  std::lock_guard<std::mutex> hold(g_accel_lock);
  AccelSurfaceState& st = g_accel_surfaces[conn];
  st.bound = true;
}

void set_surface_backing(uint64_t addr, uint32_t row_bytes, uint32_t width, uint32_t height) {
  std::lock_guard<std::mutex> hold(g_surface_backing_lock);
  g_surface_backing_base = addr;
  g_surface_backing_row_bytes = row_bytes;
  g_surface_backing_width = width;
  g_surface_backing_height = height;
}

void set_pipe_presenter(PipePresenter presenter) {
  g_pipe_presenter.store(presenter, std::memory_order_release);
}

void close(uint32_t type, uint64_t conn) {
  if (type == kDisplayPipeClient) {
    std::vector<uint64_t> keys;
    {
      std::lock_guard<std::mutex> hold(g_pipe_lock);
      auto it = g_pipes.find(conn);
      if (it != g_pipes.end()) {
        if (it->second.txn_wake.wake_key) keys.push_back(it->second.txn_wake.wake_key);
        for (const auto& r : it->second.vbl_requests)
          if (r.wake.wake_key) keys.push_back(r.wake.wake_key);
        g_pipes.erase(it);
      }
      // 清理队列中属于已关闭连接的待呈现任务，避免释放后继续调用 presenter 或悬挂回调。
      g_pipe_submit_queue.erase(
          std::remove_if(g_pipe_submit_queue.begin(), g_pipe_submit_queue.end(),
                         [conn](const PipeSubmitJob& job) { return job.conn == conn; }),
          g_pipe_submit_queue.end());
      g_pipe_cv.notify_all();
      g_pipe_present_cv.notify_all();
    }
    for (uint64_t key : keys) ipc::io_interest_cancel(key);
    return;
  }
  if (type == 0x20) {
    std::lock_guard<std::mutex> hold(g_accel_lock);
    g_accel_surfaces.erase(conn);
    return;
  }
  if (type != kRgfxClient) return;
  std::lock_guard<std::mutex> hold(g_lock);
  if (g_opens > 0) g_opens--;
  if (!g_host.empty()) {
    // The process's connections share its one client at the host, which the last ends.
    if (g_opens > 0) return;
    end_client();
    if (g_window) vm::release(g_window, g_record.region_size);
    g_window = 0;
    return;
  }
  if (g_slot < 0) return;
  give_back();
  if (g_window) vm::release(g_window, g_record.region_size);
  g_window = 0;
  g_closes.fetch_add(1);
  shm::wake_all(&g_closes);
}

void reset() {
  close_all_pipes();
  {
    std::lock_guard<std::mutex> hold(g_calls_lock);
    g_calls = {};
  }
  {
    std::lock_guard<std::mutex> hold(g_accel_lock);
    g_accel_surfaces.clear();
  }
  // Exec keeps only the calling thread; a sibling killed while inside display_call can
  // leave g_display_lock held, so reset the connection without taking it.
  if (g_display_fd >= 0) ::close(g_display_fd);
  g_display_fd = -1;
  g_display_pid = getpid();
  new (&g_display_lock) std::mutex();
  std::lock_guard<std::mutex> hold(g_lock);
  g_opens = 0;
  g_window = 0;  // vm::reset dropped it
  if (!g_host.empty()) {
    end_client();
    return;
  }
  give_back();
}

void before_fork() {
  g_plain_lock.lock();
  // Keep recvmsg, relocation and cache publication on one side of fork.
  g_ram_lock.lock();
  g_pipe_lock.lock();
}

void after_fork(bool child) {
  g_pipe_lock.unlock();
  g_ram_lock.unlock();
  if (child) close_plain();
  g_plain_lock.unlock();
}

void reset_after_fork() {
  // The parent's client is the parent's: its connections are only closed here, which ends
  // nothing while the parent holds them, and its window's range is free again.
  new (&g_lock) std::mutex();
  new (&g_connect_lock) std::mutex();
  new (&g_plain_lock) std::mutex();
  new (&g_accel_lock) std::mutex();
  new (&g_pipe_lock) std::mutex();
  new (&g_pipe_cv) std::condition_variable();
  new (&g_pipe_present_cv) std::condition_variable();
  new (&g_display_lock) std::mutex();
  g_accel_surfaces.clear();
  g_pipes.clear();  // 不清父进程的 IPC notifier key，子进程仅丢弃本地映射
  g_pipe_submit_queue.clear();
  g_pipe_present_inflight = 0;
  g_pipe_perf = {};
  g_pipe_thread_started.store(false, std::memory_order_relaxed);
  g_pipe_present_thread_started.store(false, std::memory_order_relaxed);
  if (g_display_fd >= 0) ::close(g_display_fd);
  g_display_fd = -1;
  g_display_pid = getpid();
  close_plain();  // also called on execve without a fork
  new (&g_ram_lock) std::mutex();
  // Exec can also reach here without before_fork. Drop low slots before
  // file actions, closing only a descriptor that still names our backing.
  if (g_ram_fd < fileport::kPrivate) {
    if (owns_low_ram_fd()) ::close(g_ram_fd);
    g_ram_fd = -1;
    g_ram_size = 0;
  }
  new (&g_calls_lock) std::mutex();
  g_calls = {};
  if (g_host.empty()) {
    // Exec retains the PID and must release its record slot. A fork child
    // only forgets its local reference (give_back checks the holder PID).
    give_back();
  } else {
    for (int fd : g_idle) ::close(fd);
    for (int fd : g_busy) ::close(fd);
    for (int fd : g_connecting) ::close(fd);
    g_idle.clear();
    g_busy.clear();
    g_connecting.clear();
    if (g_region_fd >= 0) ::close(g_region_fd);
    g_region_fd = -1;
    g_client = g_key = 0;
    g_blocks.clear();
  }
  if (g_window) vm::release(g_window, g_record.region_size);
  g_window = 0;
  g_opens = 0;
}

int32_t method(uint32_t type, uint32_t selector, std::span<const uint64_t> in,
               const std::string& struct_in, uint64_t struct_out_max, std::span<uint64_t> out,
               std::vector<uint8_t>& struct_out, uint64_t conn,
               uint32_t async_wake_port, uint32_t async_ref_count, const uint64_t* async_refs) {
  struct_out.clear();
  if (!g_present) return kIOReturnUnsupported;

  if (type == kDisplayPipeClient) {
    return display_pipe_method(conn, selector, in, struct_in, struct_out_max, out, struct_out,
                               async_wake_port, async_ref_count, async_refs);
  }

  if (type == 0x20) {
    // IOAccelSurface 用户客户端方法分发（intel IOGraphicsFamily ABI）。
    return io_accel_method(conn, type, selector, in, struct_in, struct_out_max, out, struct_out);
  }

  if (type != kRgfxClient) {
    // The IOGPU base's device client.
    if (!in.empty() || !out.empty() || !struct_in.empty()) return kIOReturnUnsupported;
    if (selector == kIOGPUSelDeviceInfo && struct_out_max == kIOGPUDeviceInfoSize) {
      // All zero: its u32 at 0x14 counts a table the base reads, and this device has none.
      struct_out.assign(kIOGPUDeviceInfoSize, 0);
      return 0;
    }
    if (selector == kIOGPUSelConfig && struct_out_max == kIOGPUConfigSize) {
      struct_out.assign(kIOGPUConfigSize, 0);
      if (!g_unified && g_working_set) {
        memcpy(struct_out.data() + kIOGPUConfigDedicatedMemory, &g_working_set, 8);
      }
      memcpy(struct_out.data() + kIOGPUConfigSharedMemory, &g_record.region_size, 8);
      return 0;
    }
    return kIOReturnUnsupported;
  }

  if (!g_host.empty()) {
    if (!log_on(Log::kFrames) || selector == kRgfxSelWaitCompletions)
      return host_method(selector, in, struct_in, struct_out_max, out, struct_out, gpulink::kMethod,
                         true);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    const int32_t r =
        host_method(selector, in, struct_in, struct_out_max, out, struct_out, gpulink::kMethod, true);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    const uint64_t us = static_cast<uint64_t>((t1.tv_sec - t0.tv_sec) * 1000000ll + (t1.tv_nsec - t0.tv_nsec) / 1000);
    const uint64_t now_us = static_cast<uint64_t>(t1.tv_sec) * 1000000ull + static_cast<uint64_t>(t1.tv_nsec) / 1000;
    note_call(selector, r, now_us, us);
    return r;
  }

  switch (selector) {
    case kRgfxSelFeatures:
      // The device's feature word, the kext's own (none of its optional calls are here),
      // and the selector map these numbers are of.
      if (!in.empty() || out.size() != 3) return kIOReturnBadArgument;
      out[0] = (g_record.features & kRgfxFeaturesUnasked) | (g_record.taken & ~kRgfxFeaturesUnasked);
      out[1] = 0;
      out[2] = kRgfxSelectorMap;
      return 0;
    case kRgfxSelDeviceInfo:
      // The device info alone, or with the video caps after it, at its exact size.
      if (!in.empty() || !struct_in.empty()) return kIOReturnBadArgument;
      if (struct_out_max != g_record.device_info_size && struct_out_max != g_info.size())
        return kIOReturnBadArgument;
      struct_out.assign(g_info.begin(), g_info.begin() + static_cast<ptrdiff_t>(struct_out_max));
      return 0;
    case kRgfxSelOpenContext: {
      // The context's number, its object-id and GPU-address bases, and its window: the
      // range of this process where its parts of the region lie, nothing of it mapped yet.
      // Five outputs: a client that asks for the span or a doorbell page reads a kext
      // feature this one does not offer.
      if (!in.empty() || out.size() != 5) return kIOReturnBadArgument;
      std::lock_guard<std::mutex> hold(g_lock);
      if (g_slot >= 0) return kIOReturnExclusiveAccess;
      int slot = -1;
      {
        shm::Hold table(g_table->lock);
        for (uint32_t i = 0; i < kContexts && slot < 0; ++i) {
          int32_t pid = g_table->holder[i];
          // A holder that is gone (killed, or ended without a close) left its slot.
          if (pid == 0 || (kill(pid, 0) != 0 && errno == ESRCH)) slot = static_cast<int>(i);
        }
        if (slot >= 0) g_table->holder[slot] = getpid();
      }
      if (slot < 0) return kIOReturnNoResources;
      g_slot = slot;
      g_window = vm::allocate(g_record.region_size);
      if (!g_window) {
        give_back();
        return kIOReturnNoMemory;
      }
      const uint64_t number = static_cast<uint64_t>(slot) + 1;
      out[0] = number;
      out[1] = number << kRgfxContextObjIdShift;
      out[2] = kRgfxContextVaBase + static_cast<uint64_t>(slot) * kRgfxContextVaSpan;
      out[3] = g_window;
      out[4] = g_record.region_size;
      return 0;
    }
    case kRgfxSelWaitCompletions: {
      // Returns when the count of completions is no longer the one given. With no host
      // nothing completes, so only the context's close ends the wait.
      if (in.empty() || out.size() != 1) return kIOReturnBadArgument;
      uint32_t closes;
      {
        std::lock_guard<std::mutex> hold(g_lock);
        if (g_slot < 0) return kIOReturnNotOpen;
        closes = g_closes.load();
      }
      while (g_closes.load() == closes) shm::wait(&g_closes, closes, -1);
      return kIOReturnNotOpen;
    }
    default:
      return kIOReturnUnsupported;
  }
}

int32_t trap(uint32_t type, uint32_t index, const uint64_t*) {
  if (!g_present) return kIOReturnUnsupported;
  if ((type & 0xffff) == kIOGPUDeviceClient && index == kIOGPUTrapBackgroundAppRole) return 0;
  return kIOReturnUnsupported;
}

// ---- shared events' ports ------------------------------------------------------------------------

uint64_t event_port_open() {
  if (g_host.empty()) return 0;
  tell_gone_ports();
  uint64_t name = 0;
  return any_call(gpulink::kEventPort, {}, &name) == 0 ? name : 0;
}

int32_t event_method(uint64_t name, uint32_t selector, std::span<const uint64_t> in,
                     std::span<uint64_t> out) {
  // reims-vgpu's kRgfxSharedEventMethodExport and kRgfxSharedEventMethodImport: the context,
  // the event's id and its listen queue's in; the device's status out, and the value for an
  // import.
  constexpr uint32_t kExport = 10, kImport = 11;
  if (g_host.empty()) return kIOReturnUnsupported;
  const bool exporting = selector == kExport;
  if ((!exporting && selector != kImport) || in.size() != 3 || out.size() != (exporting ? 1u : 2u))
    return kIOReturnUnsupported;
  {
    // The caller's context is its client's, which it has open.
    std::lock_guard<std::mutex> hold(g_lock);
    if (g_opens == 0) return kIOReturnBadArgument;
  }
  tell_gone_ports();
  std::vector<uint8_t> none;
  const uint64_t args[] = {name, in[0], in[1], in[2]};
  return host_method(0, args, std::string(), 0, out, none,
                     exporting ? gpulink::kEventExport : gpulink::kEventImport);
}

void event_port_gone(uint64_t name) {
  if (!g_gone) return;
  shm::Hold hold(g_gone->lock);
  if (g_gone->count < sizeof g_gone->names / sizeof g_gone->names[0]) g_gone->names[g_gone->count++] = name;
}

namespace {
int32_t display_call(gpulink::Op op, std::initializer_list<uint64_t> in, uint64_t* out0 = nullptr) {
  if (g_host.empty()) return kIOReturnUnsupported;
  std::lock_guard<std::mutex> hold(g_display_lock);
  if (g_display_pid != getpid()) {  // a fork's child: the parent's connection is not its own
    if (g_display_fd >= 0) ::close(g_display_fd);
    g_display_fd = -1;
    g_display_pid = getpid();
  }
  if (g_display_fd < 0) g_display_fd = dial();
  if (g_display_fd < 0) return kIOReturnNotReady;
  const int32_t r = plain_call(g_display_fd, op, in, out0);
  if (r == kIOReturnNotReady) {  // no answer, or the port names no event
    ::close(g_display_fd);
    g_display_fd = -1;
  }
  return r;
}
}  // namespace

bool event_wait(uint64_t name, uint64_t value, uint32_t timeout_ms) {
  return display_call(gpulink::kEventWait, {name, value, timeout_ms}) == 0;
}

void event_signal(uint64_t name, uint64_t value) { display_call(gpulink::kEventSignal, {name, value}); }

gpulink::SwapResult swap_surface(uint32_t surface, uint64_t since_ns, uint64_t period_ns,
                                 uint64_t wait_name, uint64_t wait_value, uint32_t timeout_ms,
                                 uint64_t signal_name, uint64_t signal_value, uint32_t swap,
                                 uint64_t not_before_ns) {
  // A host from before the swap's id and time takes the request without them (gpu_link.h's
  // ask_swap): its swaps are then shown as they were before, with no times told of them.
  static std::atomic<bool> g_plain_swaps{false};
  uint64_t out = 0;
  bool plain = g_plain_swaps.load(std::memory_order_relaxed);
  const int32_t result = gpulink::ask_swap(
      [&](bool whole) {
        out = 0;
        if (whole)
          return display_call(gpulink::kSwap, {surface, since_ns, period_ns, wait_name, wait_value, timeout_ms,
                                               signal_name, signal_value, swap, not_before_ns},
                              &out);
        return display_call(gpulink::kSwap, {surface, since_ns, period_ns, wait_name, wait_value, timeout_ms,
                                             signal_name, signal_value},
                            &out);
      },
      kIOReturnBadArgument, &plain);
  if (plain && !g_plain_swaps.exchange(true, std::memory_order_relaxed))
    logf("ikernel: the GPU's host takes a swap without its id and time: an older one, which tells no swap's time");
  if (result == kIOReturnUnsupported) return gpulink::SwapResult::Separate;
  // A lost reply may follow a completed present. Do not replay it.
  // The caller must retire its registered front before any recovery RPC.
  return gpulink::swap_reply(result == 0, out);
}

void frame_thread(bool compositor) {
  if (g_host.empty()) return;
  // A connection of its own: the display's is the swap thread's alone, and this is asked once
  // a thread.
  const int fd = dial();
  if (fd < 0) return;
  plain_call(fd, gpulink::kFrameThread, {static_cast<uint64_t>(syscall(SYS_gettid)), compositor ? 1ull : 0ull});
  ::close(fd);
}

bool present_surface(uint32_t surface, bool* copied, uint64_t since_ns, uint64_t period_ns, uint32_t swap,
                     uint64_t not_before_ns) {
  uint64_t out = 0;
  const bool shown =
      display_call(gpulink::kPresent, {surface, since_ns, period_ns, swap, not_before_ns}, &out) == 0;
  if (copied) *copied = shown && out == 1;
  return shown;
}

int shown(int* link, Shown* out, int max, uint32_t timeout_ms, unsigned feedback) {
  if (g_host.empty()) return -1;
  if (*link < 0) *link = dial();
  if (*link < 0) return -1;
  gpulink::Request rq{};
  rq.magic = gpulink::kMagic;
  rq.op = gpulink::kShown;
  rq.in[rq.scalars_in++] = timeout_ms;
  if (feedback) rq.in[rq.scalars_in++] = feedback;
  gpulink::Reply rp{};
  std::vector<uint8_t> bytes;
  if (!exchange(*link, rq, nullptr, rp, bytes)) return -1;
  if (rp.result != 0) return -2;
  return gpulink::read_shown(rp, out, max);
}

bool surface_ram(int* fd, uint64_t* size, bool* polling) {
  if (g_host.empty()) return false;
  std::lock_guard<std::mutex> hold(g_ram_lock);
  if (g_ram_fd >= 0 && g_ram_fd < fileport::kPrivate && !owns_low_ram_fd()) {
    g_ram_fd = -1;
    g_ram_size = 0;
  }
  if (g_ram_fd == -1) {
    g_ram_fd = -2;
    const int link = dial();
    if (link >= 0) {
      gpulink::Request rq{};
      rq.magic = gpulink::kMagic;
      rq.op = gpulink::kSurfaceRam;
      gpulink::Reply rp{};
      std::vector<uint8_t> bytes;
      int file = -1;
      if (exchange(link, rq, nullptr, rp, bytes, &file) && rp.result == 0 && file >= 0 && rp.out[0] != 0) {
        int backing = prefer_private(file);
        if (backing < fileport::kPrivate) {
          struct stat st;
          if (fstat(backing, &st) < 0) {
            ::close(backing);
            ::close(link);
            g_ram_fd = -1;
            return false;
          }
          g_ram_dev = st.st_dev;
          g_ram_ino = st.st_ino;
        }
        g_ram_size = rp.out[0];
        g_ram_polling = rp.scalars_out >= 2 && (rp.out[1] & gpulink::kSurfacePolling);
        g_ram_fd = backing;
      } else if (file >= 0) {
        ::close(file);
      }
      ::close(link);
    }
  }
  if (g_ram_fd < 0) return false;
  *fd = g_ram_fd;
  *size = g_ram_size;
  if (polling) *polling = g_ram_polling;
  return true;
}

void surface_lock(uint32_t id, bool read_only) { any_call(gpulink::kSurfaceLock, {id, read_only ? 1u : 0u}); }

bool surface_gone(uint32_t id) { return any_call(gpulink::kSurfaceGone, {id}) == 0; }

bool surface_client_gone(uint64_t client) {
  uint64_t echoed = 0;
  return client && any_call(gpulink::kSurfaceClientGone, {client}, &echoed) == 0 && echoed == client;
}

uint32_t released_surfaces(std::span<const uint32_t> ids) {
  if (g_host.empty() || ids.empty() || ids.size() > gpulink::kScalars) return 0;
  const int fd = take_plain();
  if (fd < 0) return 0;
  gpulink::Request rq{};
  rq.magic = gpulink::kMagic;
  rq.op = gpulink::kSurfacePoll;
  rq.scalars_in = static_cast<uint32_t>(ids.size());
  rq.scalars_out = 1;
  std::copy(ids.begin(), ids.end(), rq.in);
  gpulink::Reply rp{};
  std::vector<uint8_t> bytes;
  const bool ok = exchange(fd, rq, nullptr, rp, bytes);
  give_plain(fd, ok);
  if (!ok || rp.result || rp.scalars_out != 1 || rp.struct_out_size ||
      (rp.out[0] >> ids.size())) return 0;
  return static_cast<uint32_t>(rp.out[0]);
}

}  // namespace idroid::gpu
