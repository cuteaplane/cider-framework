// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of the GPU client's lock around a connection handshake (kernel/gpu.cpp): a
// call that has to make a connection waits for the host's reply, and the client's close
// must not wait behind it, nor leave that connection unseen: the close is what shuts it
// down. Against an in-process AF_UNIX SOCK_SEQPACKET mock gpu-host whose open reply is
// held, a close from another thread returns at once and the waiting call ends.
//   scripts/test-host.sh
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "../../kernel/gpu.h"
#include "../../kernel/gpu_link.h"
#include "../../kernel/shm.h"
#include "../../kernel/vm.h"

namespace idroid {
std::atomic<bool> g_test_stop{false};
std::atomic<int> g_host_threads{0};
bool thread_ending() { return g_test_stop.load(std::memory_order_acquire); }
int create_host_thread(pthread_t* t, const pthread_attr_t* attr, void* (*main)(void*), void* arg) {
  struct Start {
    void* (*main)(void*);
    void* arg;
  };
  static void* (*const entry)(void*) = [](void* p) -> void* {
    auto* start = static_cast<Start*>(p);
    void* (*body)(void*) = start->main;
    void* arg = start->arg;
    delete start;
    void* r = body(arg);
    g_host_threads.fetch_sub(1, std::memory_order_acq_rel);
    return r;
  };
  g_host_threads.fetch_add(1, std::memory_order_acq_rel);
  auto* start = new Start{main, arg};
  const int rc = pthread_create(t, attr, entry, start);
  if (rc != 0) {
    delete start;
    g_host_threads.fetch_sub(1, std::memory_order_acq_rel);
  }
  return rc;
}
char g_exe_path[1024] = "gpulocktest";
uint32_t g_log_mask = 0;
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc(10, stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc(10, stderr);
  abort();
}
namespace path {
const char* root() { return ""; }
const char* shm_dir() { return "/tmp"; }
}  // namespace path
namespace vm {
uint64_t allocate(uint64_t len, uint64_t, uint64_t, bool) {
  void* p = mmap(nullptr, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  return p == MAP_FAILED ? 0 : reinterpret_cast<uint64_t>(p);
}
void release(uint64_t addr, uint64_t len) { munmap(reinterpret_cast<void*>(addr), len); }
}  // namespace vm
namespace iosurface {
std::atomic<uint64_t> unconfirmed{0};
bool pages_for_gpu(uint32_t id, uint64_t, uint64_t length, uint64_t* at, uint64_t* bytes) {
  if (id != 11 && id != 12) return false;
  *at = 16384;
  *bytes = id == 12 ? length : 16384;
  return true;
}
void registration_done(uint32_t id, uint64_t client) {
  if (id == 11) unconfirmed = client;
}
}  // namespace iosurface
namespace shm {
void* alloc(size_t n) { return calloc(1, n); }
void* alloc_raw(size_t n) { return calloc(1, n); }
void free(void*) {}
void zero(void*, size_t) {}
void Lock::lock() {
  while (s_.exchange(1, std::memory_order_acquire) != 0) {
  }
}
void Lock::unlock() { s_.store(0, std::memory_order_release); }
void wake_all(std::atomic<uint32_t>* word) { word->fetch_add(1, std::memory_order_release); }
void futex_wake_one(std::atomic<uint32_t>*) {}
void futex_wake_all(std::atomic<uint32_t>*) {}
bool wait(std::atomic<uint32_t>*, uint32_t, int64_t, bool*) { return true; }
void quiesce_others() {}
void reset_after_fork() {}
QuiesceGuard::QuiesceGuard() {}
QuiesceGuard::~QuiesceGuard() {}
}  // namespace shm
namespace commpage {
uint64_t absolute_time() {
  using namespace std::chrono;
  return static_cast<uint64_t>(
      duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count());
}
}  // namespace commpage
namespace hostlink {
int g_refresh_hz = 60;
}  // namespace hostlink
namespace ipc {
// Async notifications the DisplayPipe sends (OSNotificationHeader64 + result + args).
struct Note {
  uint32_t port;
  uint32_t disposition;
  std::vector<uint8_t> bytes;
};
std::mutex g_note_lock;
std::condition_variable g_note_cv;
std::vector<Note> g_notes;
std::mutex g_interest_lock;
std::set<uint64_t> g_alive;
uint64_t g_next_interest = 1;
uint64_t kernel_send(uint32_t dest_name, uint32_t dest_disposition, const uint8_t* msg, uint32_t size,
                     uint64_t) {
  {
    std::lock_guard<std::mutex> hold(g_note_lock);
    g_notes.push_back({dest_name, dest_disposition, std::vector<uint8_t>(msg, msg + size)});
  }
  g_note_cv.notify_all();
  return 0;
}
uint64_t io_interest_create(uint32_t, uint64_t) {
  std::lock_guard<std::mutex> hold(g_interest_lock);
  const uint64_t key = g_next_interest++;
  g_alive.insert(key);
  return key;
}
void io_interest_cancel(uint64_t key) {
  std::lock_guard<std::mutex> hold(g_interest_lock);
  g_alive.erase(key);
}
bool io_interest_alive(uint64_t key) {
  std::lock_guard<std::mutex> hold(g_interest_lock);
  return g_alive.count(key) != 0;
}
size_t interests_alive() {
  std::lock_guard<std::mutex> hold(g_interest_lock);
  return g_alive.size();
}
std::vector<Note> notes_for(uint32_t port) {
  std::lock_guard<std::mutex> hold(g_note_lock);
  std::vector<Note> out;
  for (const auto& n : g_notes)
    if (n.port == port) out.push_back(n);
  return out;
}
}  // namespace ipc
}  // namespace idroid

using namespace idroid;

namespace {

int failures;
void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

int64_t now_ms() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

bool send_reply(int fd, const gpulink::Reply& rp, const void* extra, size_t extra_len, int pass_fd = -1) {
  iovec iov[2] = {{const_cast<gpulink::Reply*>(&rp), sizeof rp}, {const_cast<void*>(extra), extra_len}};
  msghdr msg{};
  msg.msg_iov = iov;
  msg.msg_iovlen = extra_len ? 2 : 1;
  alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))];
  if (pass_fd >= 0) {
    memset(cbuf, 0, sizeof cbuf);
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof cbuf;
    cmsghdr* cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &pass_fd, sizeof pass_fd);
  }
  ssize_t n;
  do n = sendmsg(fd, &msg, MSG_NOSIGNAL);
  while (n < 0 && errno == EINTR);
  return n == static_cast<ssize_t>(sizeof rp + extra_len);
}

// The device record (kernel/gpu.cpp's Record), then device info version 3 with the GPU
// host's row alignment, and no video caps.
struct Record {
  uint32_t magic, wire_version;
  uint64_t region_size, features, taken;
  uint32_t features_ext, device_info_size, video_caps_size, reserved;
};
static_assert(sizeof(Record) == 48);

struct MockHost {
  int listen_fd = -1;
  int region_fd = -1;
  std::string name;
  std::atomic<bool> open_seen{false};
  std::atomic<bool> registering{false}, complete{false}, drained{false};
  std::atomic<bool> stop{false};
  std::atomic<bool> map_surface_blocks{false}, reject_surface_release{false};
  std::atomic<bool> delay_surface_release{false}, surface_release_seen{false}, surface_release_go{false};
  std::atomic<uint64_t> reuse_block_offset{0}, reuse_block_size{0};
  std::atomic<bool> hold_next_display{false}, display_release{false}, display_arrived{false};
  std::atomic<bool> display_early{false}, drop_next_display{false};
  std::atomic<int> display_connects{0};
  std::mutex display_ops_lock;
  std::vector<uint32_t> display_ops;
  std::thread thread;
  std::vector<std::thread> workers;

  void serve() {
    while (!stop.load()) {
      pollfd ready{listen_fd, POLLIN, 0};
      if (poll(&ready, 1, 50) <= 0) continue;
      int fd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
      if (fd < 0) continue;
      workers.emplace_back([this, fd] { connection(fd); });
    }
  }

  void connection(int fd) {
    std::vector<uint8_t> buf(sizeof(gpulink::Request) + gpulink::kStructMax);
    bool display_conn = false;
    while (true) {
      ssize_t n;
      do n = recv(fd, buf.data(), buf.size(), 0);
      while (n < 0 && errno == EINTR);
      if (n < static_cast<ssize_t>(sizeof(gpulink::Request))) break;
      gpulink::Request rq{};
      memcpy(&rq, buf.data(), sizeof rq);
      gpulink::Reply rp{};
      std::vector<uint8_t> payload;
      int pass_fd = -1;
      switch (rq.op) {
        case gpulink::kHello: {
          Record r{};
          r.magic = 0x56444749;  // IGDV
          r.wire_version = 3;
          r.region_size = 4ull << 20;
          r.device_info_size = 0x598;  // covers architecture_name[64] at 0x558..0x598
          payload.assign(sizeof r + r.device_info_size, 0);
          memcpy(payload.data(), &r, sizeof r);
          const char* arch = "vulkan_5143_44050a31_deadbeef";
          uint32_t version = 3, arch_len = static_cast<uint32_t>(strlen(arch)), rows = 64;
          memcpy(payload.data() + sizeof r, &version, sizeof version);
          memcpy(payload.data() + sizeof r + 8, &arch_len, sizeof arch_len);
          memcpy(payload.data() + sizeof r + 0x454, &rows, sizeof rows);
          memcpy(payload.data() + sizeof r + 0x558, arch, arch_len);
          rp.struct_out_size = static_cast<uint32_t>(payload.size());
          break;
        }
        case gpulink::kSurfaceRam:
          rp.scalars_out = 2;
          rp.out[0] = 4ull << 20;
          rp.out[1] = gpulink::kSurfacePolling;
          pass_fd = region_fd;
          break;
        case gpulink::kSurfacePoll:
          rp.scalars_out = 1;
          rp.out[0] = 5;  // invalid for a one-surface call
          if (rq.scalars_in == 3 && rq.in[1] != 17) rp.result = -1;
          if (rq.in[0] == 99) rp.scalars_out = 0;
          break;
        case gpulink::kMethod:
          if (rq.selector == 0x109 && rq.scalars_in == 8 && rq.in[4] == 11) {
            registering = true;
            const auto deadline = now_ms() + 3000;
            while (!complete && !stop && now_ms() < deadline) usleep(1000);
            drained = true;
          } else if (rq.selector == 0x109 && rq.scalars_in == 8 && rq.in[4] == 12 &&
                     map_surface_blocks.load()) {
            rp.map_offset = rq.in[6];
            rp.map_size = rq.in[7];
          } else if (rq.selector == 0x101 && reuse_block_offset.load() != 0) {
            rp.map_offset = reuse_block_offset.load();
            rp.map_size = reuse_block_size.load();
          } else if (rq.selector == 8 && rq.scalars_in == 1) {
            if (delay_surface_release.load()) {
              surface_release_seen.store(true, std::memory_order_release);
              // Bound failures if the ordered lane stalls behind our reply.
              const auto deadline = now_ms() + 3000;
              while (!surface_release_go.load(std::memory_order_acquire) && !stop.load() &&
                     now_ms() < deadline) usleep(500);
              if (!surface_release_go.load()) rp.result = -1;
            }
            if (reject_surface_release.load()) rp.result = -1;
          }
          break;
        case gpulink::kPresent:
        case gpulink::kEventWait:
        case gpulink::kSwap: {
          if (!display_conn) {
            display_conn = true;
            display_connects.fetch_add(1, std::memory_order_relaxed);
          }
          {
            std::lock_guard<std::mutex> hold(display_ops_lock);
            display_ops.push_back(rq.op);
          }
          if (drop_next_display.exchange(false)) {
            close(fd);
            return;
          }
          if (hold_next_display.exchange(false)) {
            display_arrived.store(true, std::memory_order_release);
            const auto deadline = now_ms() + 8000;
            while (!display_release.load(std::memory_order_acquire) && !stop.load() &&
                   now_ms() < deadline) {
              // A client that serializes the display socket sends no second request while
              // this reply is held; an unlocked one leaves a datagram queued here.
              pollfd p{fd, POLLIN, 0};
              if (poll(&p, 1, 2) > 0 && (p.revents & POLLIN))
                display_early.store(true, std::memory_order_release);
            }
          }
          break;
        }
        case gpulink::kSurfaceClientGone:
          rp.scalars_out = 1;
          if (rq.in[0] == 1 && drained) rp.out[0] = 1;
          if (rq.in[0] == 3) {
            rp.out[0] = 3;
            rp.scalars_out = 0;
          }
          break;
        case gpulink::kOpen: {
          open_seen.store(true, std::memory_order_release);
          // Held until the test has measured its close: a handshake in flight.
          while (!stop.load() && !release_open.load(std::memory_order_acquire)) usleep(1000);
          rp.client = 1;
          rp.key = 2;
          pass_fd = region_fd;
          break;
        }
        default:
          break;
      }
      if (!send_reply(fd, rp, payload.data(), payload.size(), pass_fd)) break;
    }
    close(fd);
  }

  std::atomic<bool> release_open{false};
};

template <typename Pred>
bool wait_until(Pred pred, int64_t timeout_ms) {
  const int64_t deadline = now_ms() + timeout_ms;
  while (now_ms() < deadline) {
    if (pred()) return true;
    usleep(1000);
  }
  return pred();
}

// DisplayPipe's presenter runs on gpu.cpp's own present thread: it records what it was
// handed and can hold that thread to keep transactions in flight.
std::mutex g_pres_lock;
std::condition_variable g_pres_cv;
bool g_pres_hold = false;
int g_pres_active = 0;
uint32_t g_pres_fail_surface = 0;
std::vector<uint32_t> g_pres_surfaces;
std::vector<uint32_t> g_pres_swaps;
std::vector<uint64_t> g_pres_since;

gpu::PipePresentStatus test_presenter(uint32_t surface_id, uint32_t swap_id, uint64_t since_ns, uint64_t) {
  std::unique_lock<std::mutex> lock(g_pres_lock);
  ++g_pres_active;
  g_pres_cv.notify_all();
  while (g_pres_hold) g_pres_cv.wait(lock);
  g_pres_surfaces.push_back(surface_id);
  g_pres_swaps.push_back(swap_id);
  g_pres_since.push_back(since_ns);
  --g_pres_active;
  g_pres_cv.notify_all();
  return surface_id == g_pres_fail_surface ? gpu::PipePresentStatus::kFailed
                                           : gpu::PipePresentStatus::kHostPresented;
}

struct PresentSnap {
  std::vector<uint32_t> surfaces;
  std::vector<uint32_t> swaps;
  std::vector<uint64_t> since;
};

PresentSnap present_snapshot() {
  std::lock_guard<std::mutex> hold(g_pres_lock);
  return {g_pres_surfaces, g_pres_swaps, g_pres_since};
}

void set_presenter_hold(bool hold) {
  {
    std::lock_guard<std::mutex> lock(g_pres_lock);
    g_pres_hold = hold;
  }
  g_pres_cv.notify_all();
}

bool wait_presenter_active(int want, int64_t timeout_ms) {
  std::unique_lock<std::mutex> lock(g_pres_lock);
  return g_pres_cv.wait_for(lock, std::chrono::milliseconds(timeout_ms),
                            [&] { return g_pres_active >= want; });
}

struct Mapping {
  bool found = false;
  char perms[5] = {};
  bool region = false;
};

Mapping map_of(uint64_t addr) {
  Mapping m;
  FILE* f = fopen("/proc/self/maps", "r");
  if (!f) return m;
  char line[512];
  while (fgets(line, sizeof line, f)) {
    unsigned long long lo = 0, hi = 0;
    char perms[8] = {};
    if (sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) < 3) continue;
    if (addr >= lo && addr < hi) {
      m.found = true;
      memcpy(m.perms, perms, 5);
      m.region = strstr(line, "gpulocktest-region") != nullptr;
      break;
    }
  }
  fclose(f);
  return m;
}

bool is_rw_shared(const Mapping& m) {
  return m.found && m.perms[1] == 'w' && m.perms[2] == '-' && m.perms[3] == 's';
}
bool is_protected(const Mapping& m) { return m.found && m.perms[1] == '-' && m.perms[3] == 'p'; }

}  // namespace

int main() {
  MockHost host;
  host.region_fd = memfd_create("gpulocktest-region", MFD_CLOEXEC);
  if (host.region_fd < 0 || ftruncate(host.region_fd, 4ull << 20) != 0) return 1;
  host.listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  char name[64];
  snprintf(name, sizeof name, "@yd7-gpulocktest-%d", static_cast<int>(getpid()));
  host.name = name;
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, name, strlen(name));
  addr.sun_path[0] = 0;  // the abstract namespace
  const socklen_t len = offsetof(sockaddr_un, sun_path) + strlen(name);
  if (host.listen_fd < 0 || bind(host.listen_fd, reinterpret_cast<sockaddr*>(&addr), len) != 0 ||
      listen(host.listen_fd, 8) != 0)
    return 1;
  host.thread = std::thread([&] { host.serve(); });

  const uint64_t trap_args[6] = {};
  constexpr int32_t kIOReturnUnsupported = static_cast<int32_t>(0xE00002C7);
  check(gpu::trap(1, 13, trap_args) == kIOReturnUnsupported,
        "gpu::trap returns unsupported before a device is adopted");

  check(gpu::use_host(host.name.c_str()), "use_host adopts the mock device");
  check(gpu::trap(1, 13, trap_args) == 0, "IOGPU device client trap 13 succeeds");
  check(gpu::trap(0x00020001u, 13, trap_args) == 0,
        "IOGPU device client with options mask trap 13 succeeds");
  check(gpu::trap(1, 12, trap_args) == kIOReturnUnsupported,
        "IOGPU device client unknown trap index is unsupported");
  check(gpu::trap(gpu::kBundleClient, 13, trap_args) == kIOReturnUnsupported,
        "RGFX bundle client rejects trap 13");
  check(gpu::trap(5, 13, trap_args) == kIOReturnUnsupported,
        "non-device IOGPU client type 5 rejects trap 13");
  uint32_t vendor_id = 0, device_id = 0;
  check(gpu::pci_ids(&vendor_id, &device_id) && vendor_id == 0x5143u && device_id == 0x44050a31u,
        "pci_ids parses vendor and device from architecture_name");
  check(gpu::open(gpu::kBundleClient) == 0, "open of the accelerator client");

  int32_t call_result = 0;
  std::atomic<int64_t> call_done{0};
  std::thread call([&] {
    std::vector<uint64_t> out;
    std::vector<uint8_t> struct_out;
    const uint64_t in[] = {0};
    call_result = gpu::method(gpu::kBundleClient, 0x102 /* free */, in, "", 0, out, struct_out);
    call_done = now_ms();
  });
  // Lets the held handshake finish if the checks below cannot: a failure is a wrong
  // answer, not a test that hangs.
  std::atomic<bool> done{false};
  std::thread watchdog([&] {
    for (int i = 0; i < 2000 && !done.load(std::memory_order_acquire); ++i) usleep(1000);
    if (!done.load(std::memory_order_acquire)) host.release_open.store(true, std::memory_order_release);
  });
  const int64_t start = now_ms();
  while (!host.open_seen.load(std::memory_order_acquire) && now_ms() - start < 2000) usleep(1000);
  check(host.open_seen.load(), "the call is in its connection handshake");

  const int64_t before_close = now_ms();
  gpu::close(gpu::kBundleClient);
  const int64_t close_ms = now_ms() - before_close;
  check(close_ms < 500, "close is not held behind the handshake");

  // The close shut the handshake's connection down, so the call ends with it.
  while (!call_done && now_ms() - before_close < 1500) usleep(1000);
  check(call_done != 0 && call_done - before_close < 1200, "the call ends with the client's close");

  done.store(true, std::memory_order_release);
  host.release_open.store(true, std::memory_order_release);
  watchdog.join();
  call.join();
  check(call_result == static_cast<int32_t>(0xE00002D8) /* NotReady */ ||
            call_result == static_cast<int32_t>(0xE00002CD) /* NotOpen */,
        "the call reports the closed client");
  int ram = -1;
  uint64_t size = 0;
  bool polling = false;
  check(gpu::surface_ram(&ram, &size, &polling) && ram >= 0 && polling,
        "the host advertises surface polling with the RAM descriptor");
  const uint32_t ids[] = {11, 17, 21}, bad[] = {99, 17, 21};
  check(gpu::released_surfaces(ids) == 5, "the surface poll preserves the order of the request");
  check(!gpu::released_surfaces({ids, 1}) && !gpu::released_surfaces(bad),
        "an invalid release mask or missing scalar cannot free pixels");
  // Hold the request before the mock worker registers the block. A separate
  // poll can already see it as absent, but the lost reply must retain a pin.
  check(gpu::open(gpu::kBundleClient) == 0, "reopen for delayed registration");
  std::thread registering([&] {
    const uint64_t in[] = {0x4000, 16384, 16384, 1, 11, 1};
    std::vector<uint64_t> out(5);
    std::vector<uint8_t> bytes;
    call_result = gpu::method(gpu::kBundleClient, 0x109, in, "", 0, out, bytes);
  });
  const auto started = now_ms();
  while (!host.registering && now_ms() - started < 2000) usleep(1000);
  check(host.registering, "the host received the surface registration");
  gpu::close(gpu::kBundleClient);
  registering.join();
  check(call_result == static_cast<int32_t>(0xe00002eb) && iosurface::unconfirmed == 1 &&
            (gpu::released_surfaces(ids) & 1) && !gpu::surface_client_gone(1),
        "a close during registration pins the old client despite a premature absence");
  host.complete = true;
  const auto finishing = now_ms();
  while (!host.drained && now_ms() - finishing < 2000) usleep(1000);
  check(gpu::surface_client_gone(1) && !gpu::surface_client_gone(2) && !gpu::surface_client_gone(3),
        "only the drained client releases its registration pin");

  constexpr int32_t kIOReturnTimeout = static_cast<int32_t>(0xE00002D6);
  constexpr int32_t kIOReturnNotAttached = static_cast<int32_t>(0xE00002D9);

  // ---- repeats of one GPU region block and its surface hold count ---------------------
  host.map_surface_blocks.store(true);
  check(gpu::open(gpu::kBundleClient) == 0, "reopen the bundle client for block hold tests");
  uint64_t window = 0;
  {
    std::vector<uint64_t> out(5, 0);
    std::vector<uint8_t> bytes;
    std::vector<uint64_t> in;
    check(gpu::method(gpu::kBundleClient, 0x100, in, "", 0, out, bytes) == 0 && out[3] != 0 &&
              out[4] == (4ull << 20),
          "the accelerator context gives the mapping window");
    window = out[3];
  }
  auto block_req = [&](uint64_t length) {
    const uint64_t in[] = {0x4000, length, length, 1, 12, 1};
    std::vector<uint64_t> out;
    std::vector<uint8_t> bytes;
    return gpu::method(gpu::kBundleClient, 0x109, in, "", 0, out, bytes);
  };
  auto release_req = [&](uint64_t offset) {
    const uint64_t in[] = {offset};
    std::vector<uint64_t> out;
    std::vector<uint8_t> bytes;
    return gpu::method(gpu::kBundleClient, 8, in, "", 0, out, bytes);
  };
  auto free_req = [&](uint64_t offset) {
    const uint64_t in[] = {offset};
    std::vector<uint64_t> out;
    std::vector<uint8_t> bytes;
    return gpu::method(gpu::kBundleClient, 0x102, in, "", 0, out, bytes);
  };
  if (window) {
    const uint64_t block = window + 0x4000;
    check(block_req(0x8000) == 0 && block_req(0x8000) == 0,
          "two surface block asks for the same block succeed");
    Mapping live = map_of(block);
    check(is_rw_shared(live) && live.region,
          "the surface block is mapped shared and writable in the window");
    auto* px = reinterpret_cast<volatile uint8_t*>(block);
    if (is_rw_shared(live)) {
      px[0] = 0xa1;
      px[1] = 0xb2;
      uint8_t got[2] = {};
      check(pread(host.region_fd, got, 2, 0x4000) == 2 && got[0] == 0xa1 && got[1] == 0xb2,
            "window writes reach the GPU region file");
      const uint8_t put[2] = {0x5c, 0x6d};
      check(pwrite(host.region_fd, put, 2, 0x4002) == 2 && px[2] == 0x5c && px[3] == 0x6d,
            "region file writes appear in the window");
    }
    host.reject_surface_release.store(true);
    check(release_req(0x4000) != 0, "a rejected surface block release reports failure");
    Mapping after_reject = map_of(block);
    check(is_rw_shared(after_reject), "a rejected release keeps the surface block mapped");
    host.reject_surface_release.store(false);

    check(release_req(0x4000) == 0, "first release of a twice-held block succeeds");
    Mapping held_once = map_of(block);
    check(is_rw_shared(held_once), "the block stays mapped while one hold remains");
    if (is_rw_shared(held_once)) {
      px[4] = 0x77;
      uint8_t got = 0;
      check(pread(host.region_fd, &got, 1, 0x4004) == 1 && got == 0x77,
            "the remaining hold still shares the block");
    }
    check(release_req(0x4000) == 0, "last release of the held block succeeds");
    Mapping dropped = map_of(block);
    check(is_protected(dropped), "the last release removes the block mapping");
    check(release_req(0x4000) == 0, "a release with no remaining hold is harmless");
    Mapping still_dropped = map_of(block);
    check(is_protected(still_dropped), "a stray release leaves the block unmapped");

    check(block_req(0x8000) == 0, "a block maps before its size changes");
    check(block_req(0x4000) == 0, "a smaller surface block ask remaps the same block");
    Mapping shrunk_head = map_of(block);
    Mapping shrunk_tail = map_of(window + 0x8000);
    check(is_rw_shared(shrunk_head) && is_protected(shrunk_tail),
          "shrinking a block protects the old tail past the new size");
    check(release_req(0x4000) == 0 && is_rw_shared(map_of(block)),
          "the resized block stays mapped while a hold remains");
    check(release_req(0x4000) == 0 && is_protected(map_of(block)),
          "the last release after shrinking drops the block");

    check(block_req(0x8000) == 0 && block_req(0x8000) == 0,
          "a block held twice before a free succeeds");
    check(free_req(0x4000) == 0, "free of a held block succeeds");
    check(is_protected(map_of(block)), "free removes a held block mapping immediately");
    check(release_req(0x4000) == 0 && is_protected(map_of(block)),
          "a release after free is harmless");

    // A surface block release whose reply arrives after the host has reused its offset for a
    // new block must not unmap the new block.
    host.delay_surface_release.store(true);
    host.surface_release_seen.store(false);
    host.surface_release_go.store(false);
    host.reuse_block_offset.store(0x4000);
    host.reuse_block_size.store(0x4000);
    check(block_req(0x4000) == 0, "a surface block maps before a delayed release");
    check(is_rw_shared(map_of(block)), "the surface block is mapped before the delayed release");
    int32_t release_rc = -1;
    std::thread delayed_release([&] { release_rc = release_req(0x4000); });
    check(wait_until([&] { return host.surface_release_seen.load(); }, 1500),
          "the surface block release reaches the host");
    // WindowServer must still be able to submit while writeback is pending.
    const uint64_t bell_in[] = {1};
    std::vector<uint64_t> bell_out;
    std::vector<uint8_t> bell_bytes;
    check(gpu::method(gpu::kBundleClient, 0, bell_in, "", 0, bell_out, bell_bytes) == 0,
          "a doorbell can complete before a held release replies");
    check(is_rw_shared(map_of(block)), "the pending release keeps its mapping");
    const uint64_t reuse_in[] = {0x4000, 0x4000};
    std::vector<uint64_t> reuse_out(1, 0);
    std::vector<uint8_t> reuse_bytes;
    check(gpu::method(gpu::kBundleClient, 0x101, reuse_in, "", 0, reuse_out, reuse_bytes) == 0,
          "a new block takes the released offset before the old release replies");
    check(is_rw_shared(map_of(block)), "the new block is mapped in the reused window span");
    host.surface_release_go.store(true);
    delayed_release.join();
    check(release_rc == 0, "the delayed surface release reports success");
    check(is_rw_shared(map_of(block)),
          "a stale last surface release leaves the reused block mapped");
    host.delay_surface_release.store(false);
    host.reuse_block_offset.store(0);
    check(free_req(0x4000) == 0 && is_protected(map_of(block)),
          "freeing the reused block removes its mapping");
    check(block_req(0x4000) == 0 && release_req(0x4000) == 0 && is_protected(map_of(block)),
          "a later surface block still unmaps on its last release");

    check(block_req(0x8000) == 0, "a block maps before the client close");
    gpu::close(gpu::kBundleClient);
    check(!map_of(block).found, "closing the client releases the mapping window");
  } else {
    gpu::close(gpu::kBundleClient);
  }
  host.map_surface_blocks.store(false);

  // ---- the display's shared socket serializes requests and survives fork -------------
  {
    {
      std::lock_guard<std::mutex> hold(host.display_ops_lock);
      host.display_ops.clear();
    }
    const int connects_before = host.display_connects.load();
    host.display_release.store(false);
    host.display_arrived.store(false);
    host.display_early.store(false);
    host.hold_next_display.store(true);
    std::atomic<bool> p1_done{false};
    bool p1_ok = false;
    std::thread p1([&] {
      p1_ok = gpu::present_surface(21);
      p1_done.store(true);
    });
    check(wait_until([&] { return host.display_arrived.load(); }, 2000),
          "a present reaches the host on the display socket");
    std::atomic<bool> p2_started{false}, p2_done{false};
    bool p2_ok = false;
    std::thread p2([&] {
      p2_started.store(true);
      p2_ok = gpu::event_wait(7, 1, 10);
      p2_done.store(true);
    });
    wait_until([&] { return p2_started.load(); }, 1000);
    usleep(150000);
    check(!p2_done.load(), "a second display call waits behind the first reply");
    check(!host.display_early.load(), "no second display request is sent before the first reply");
    {
      std::lock_guard<std::mutex> hold(host.display_ops_lock);
      check(host.display_ops.size() == 1,
            "the host sees only the first display request while it is held");
    }
    host.display_release.store(true);
    check(wait_until([&] { return p1_done.load() && p2_done.load(); }, 2000),
          "both serialized display calls finish");
    p1.join();
    p2.join();
    check(p1_ok && p2_ok, "serialized present and event wait both succeed");
    {
      std::lock_guard<std::mutex> hold(host.display_ops_lock);
      check(host.display_ops.size() == 2 && host.display_ops[0] == gpulink::kPresent &&
                host.display_ops[1] == gpulink::kEventWait,
            "present and event wait share the display socket in order");
    }
    check(host.display_connects.load() == connects_before + 1,
          "present and event wait share one display connection");

    const int conns_before_drop = host.display_connects.load();
    host.drop_next_display.store(true);
    check(!gpu::present_surface(22), "a present whose display reply is lost fails");
    check(gpu::present_surface(22), "the next present opens a fresh display connection");
    check(host.display_connects.load() == conns_before_drop + 1,
          "a lost display reply redials the display socket once");

    host.display_release.store(false);
    host.display_arrived.store(false);
    host.display_early.store(false);
    host.hold_next_display.store(true);
    std::atomic<bool> pf_done{false};
    bool pf_ok = false;
    std::thread pf([&] {
      pf_ok = gpu::present_surface(23);
      pf_done.store(true);
    });
    check(wait_until([&] { return host.display_arrived.load(); }, 2000),
          "the parent's display call is in flight before fork");
    const int conns_before_fork = host.display_connects.load();
    pid_t pid = fork();
    if (pid == 0) {
      gpu::reset_after_fork();
      const bool ok = gpu::present_surface(24);
      _exit(ok ? 0 : 1);
    }
    int status = 0;
    bool child_done = false;
    if (pid > 0) {
      const int64_t deadline = now_ms() + 2500;
      while (now_ms() < deadline) {
        const pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) {
          child_done = true;
          break;
        }
        usleep(2000);
      }
      if (!child_done) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
      }
    }
    check(pid > 0 && child_done && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "a fork's child takes its own display connection without the held lock");
    check(host.display_connects.load() == conns_before_fork + 1,
          "the child opened its own display connection");
    host.display_release.store(true);
    check(wait_until([&] { return pf_done.load(); }, 2000),
          "the parent's held display call finishes after the fork");
    pf.join();
    check(pf_ok, "the parent's display connection survives the fork");
    check(gpu::present_surface(25), "the parent presents again after the fork");
    check(host.display_connects.load() == conns_before_fork + 1,
          "the parent reuses its display connection after the fork");
  }

  gpu::reset_after_fork();  // close cached idle plain connection
  host.stop.store(true, std::memory_order_release);
  host.thread.join();
  for (auto& worker : host.workers) worker.join();
  close(host.listen_fd);
  close(host.region_fd);
  // Check malformed architecture names leave pci_ids() false without failing use_record().
  auto check_bad_arch = [&](const char* arch, const char* label) {
    pid_t pid = fork();
    if (pid == 0) {
      const char* tmp = getenv("TMPDIR");
      if (!tmp || !tmp[0]) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
      char path[256];
      snprintf(path, sizeof path, "%s/gpulock-rec-XXXXXX", tmp);
      int fd = mkstemp(path);
      if (fd < 0) _exit(2);
      Record r{};
      r.magic = 0x56444749;
      r.wire_version = 3;
      r.region_size = 4ull << 20;
      r.device_info_size = 0x598;
      std::vector<uint8_t> rec(sizeof r + r.device_info_size, 0);
      memcpy(rec.data(), &r, sizeof r);
      uint32_t version = 3, arch_len = static_cast<uint32_t>(strlen(arch));
      memcpy(rec.data() + sizeof r, &version, sizeof version);
      memcpy(rec.data() + sizeof r + 8, &arch_len, sizeof arch_len);
      memcpy(rec.data() + sizeof r + 0x558, arch, arch_len);
      ssize_t wn = write(fd, rec.data(), rec.size());
      close(fd);
      bool ok = wn == static_cast<ssize_t>(rec.size()) && gpu::use_record(path);
      unlink(path);
      uint32_t v = 1, d = 1;
      bool has_ids = gpu::pci_ids(&v, &d);
      _exit(ok && !has_ids ? 0 : 1);
    }
    int status = 0;
    check(pid > 0 && waitpid(pid, &status, 0) == pid && status == 0, label);
  };
  check_bad_arch("metal_apple", "malformed non-vulkan architecture_name yields no pci_ids");
  check_bad_arch("vulkan_0_1234", "zero vendor in architecture_name yields no pci_ids");

  // ---- RgfxDisplayPipeUserClient transaction limits and presentation -----------------
  gpu::set_pipe_presenter(&test_presenter);
  auto reset_pipe_test = [&] {
    std::lock_guard<std::mutex> hold(g_pres_lock);
    g_pres_hold = false;
    g_pres_active = 0;
    g_pres_fail_surface = 0;
    g_pres_surfaces.clear();
    g_pres_swaps.clear();
    g_pres_since.clear();
  };
  auto pipe_assoc = [&](uint64_t conn) {
    std::vector<uint64_t> out(1, 0);
    std::vector<uint8_t> bytes;
    const uint64_t in[] = {0xffffffffu};
    return gpu::method(gpu::kDisplayPipeClient, 0, in, "", 0, out, bytes, conn);
  };
  auto pipe_begin = [&](uint64_t conn, uint32_t* id_out) {
    std::vector<uint64_t> out(1, 0);
    std::vector<uint8_t> bytes;
    std::vector<uint64_t> in;
    const int32_t r = gpu::method(gpu::kDisplayPipeClient, 4, in, "", 0, out, bytes, conn);
    if (r == 0 && id_out) *id_out = static_cast<uint32_t>(out[0]);
    return r;
  };
  auto pipe_submit = [&](uint64_t conn, uint32_t id, uint32_t surface, uint64_t cookie) {
    std::string txn(0x118, '\0');
    memcpy(txn.data() + 0x10, &id, 4);
    const uint32_t plane = 1;
    memcpy(txn.data() + 0x18, &plane, 4);
    memcpy(txn.data() + 0x20, &surface, 4);
    memcpy(txn.data() + 0x100, &cookie, 8);
    std::vector<uint64_t> out;
    std::vector<uint8_t> bytes;
    std::vector<uint64_t> in;
    return gpu::method(gpu::kDisplayPipeClient, 8, in, txn, 0, out, bytes, conn);
  };
  auto pipe_wait = [&](uint64_t conn, uint32_t id, uint32_t ms) {
    std::string st(12, '\0');
    memcpy(st.data(), &id, 4);
    memcpy(st.data() + 8, &ms, 4);
    std::vector<uint64_t> out;
    std::vector<uint8_t> bytes;
    std::vector<uint64_t> in;
    return gpu::method(gpu::kDisplayPipeClient, 9, in, st, 0, out, bytes, conn);
  };
  auto pipe_notify = [&](uint64_t conn, uint32_t port, uint64_t ref1, uint64_t ref2) {
    std::string st(24, '\0');
    const uint32_t kind = 1;
    memcpy(st.data() + 0x10, &kind, 4);
    const uint64_t refs[3] = {0, ref1, ref2};
    std::vector<uint64_t> out;
    std::vector<uint8_t> bytes;
    std::vector<uint64_t> in;
    return gpu::method(gpu::kDisplayPipeClient, 3, in, st, 0, out, bytes, conn, port, 3, refs);
  };

  reset_pipe_test();
  {
    const uint64_t conn = 201;
    check(pipe_assoc(conn) == 0, "a DisplayPipe connection associates");
    check(pipe_notify(conn, 0x5001, 0x61, 0x62) == 0,
          "a DisplayPipe transaction notification registers");
    set_presenter_hold(true);
    uint32_t a1 = 0, a2 = 0, a3 = 0;
    check(pipe_begin(conn, &a1) == 0 && a1 == 1, "the first transaction begins");
    check(pipe_submit(conn, a1, 30, 0x1111) == 0, "the first transaction is accepted");
    check(wait_presenter_active(1, 1500), "the first transaction reaches presentation");
    check(pipe_begin(conn, &a2) == 0 && a2 == 2, "the second transaction begins");
    check(pipe_submit(conn, a2, 31, 0x2222) == 0,
          "a second transaction is in flight with the first");
    check(pipe_begin(conn, &a3) == 0 && a3 == 3, "the third transaction begins");
    std::atomic<bool> third_done{false};
    int32_t third_result = -1;
    std::thread third([&] {
      third_result = pipe_submit(conn, a3, 32, 0x3333);
      third_done.store(true);
    });
    usleep(150000);
    check(!third_done.load(), "a third outstanding transaction waits for a slot");
    set_presenter_hold(false);
    check(wait_until([&] { return third_done.load(); }, 1500),
          "the third transaction is admitted once presentation completes");
    third.join();
    check(third_result == 0, "the third transaction is accepted after the wait");
    check(pipe_wait(conn, a3, 2000) == 0, "all three transactions complete");
    const PresentSnap snap = present_snapshot();
    check(snap.surfaces == std::vector<uint32_t>{30, 31, 32},
          "the two in-flight transactions present in order and then the third");
    const bool swaps_ok =
        snap.swaps.size() == 3 && snap.swaps[0] && snap.swaps[1] && snap.swaps[2] &&
        snap.swaps[0] != snap.swaps[1] && snap.swaps[1] != snap.swaps[2];
    check(swaps_ok, "each presented transaction has its own swap id");
    const bool since_ok = snap.since.size() == 3 && snap.since[0] && snap.since[1] && snap.since[2];
    check(since_ok, "submitted transactions keep their monotonic submit time");
    const auto notes = ipc::notes_for(0x5001);
    check(notes.size() == 3, "each completed transaction sends one async notification");
    bool notes_ok = notes.size() == 3;
    const uint64_t cookies[] = {0x1111, 0x2222, 0x3333};
    for (size_t i = 0; notes_ok && i < notes.size(); ++i) {
      const auto& b = notes[i].bytes;
      if (b.size() != 24 + 72 + 4 + 11 * 8) {
        notes_ok = false;
        break;
      }
      int32_t result = -1;
      uint64_t word0 = 0, word1 = 0, word8 = 0;
      memcpy(&result, b.data() + 96, 4);
      memcpy(&word0, b.data() + 100, 8);
      memcpy(&word1, b.data() + 108, 8);
      memcpy(&word8, b.data() + 100 + 8 * 8, 8);
      if (result != 0 || word0 != cookies[i] || (word1 >> 32) != i + 1 || word8 != 1)
        notes_ok = false;
    }
    check(notes_ok, "completion notifications carry the cookie, transaction id and result");
    check(pipe_wait(conn, a1, 0) == 0, "completed transactions wait immediately");
    const size_t alive_before = ipc::interests_alive();
    gpu::close(gpu::kDisplayPipeClient, conn);
    check(alive_before == 1 && ipc::interests_alive() == 0,
          "closing a DisplayPipe connection cancels its notification interest");
  }

  reset_pipe_test();
  {
    const uint64_t conn_a = 202, conn_b = 203;
    check(pipe_assoc(conn_a) == 0 && pipe_assoc(conn_b) == 0,
          "two DisplayPipe connections associate");
    check(pipe_notify(conn_a, 0x5002, 0x71, 0x72) == 0,
          "the closing connection registers a transaction notification");
    set_presenter_hold(true);
    uint32_t a1 = 0, a2 = 0, a3 = 0;
    check(pipe_begin(conn_a, &a1) == 0 && pipe_submit(conn_a, a1, 40, 0xaaaa) == 0,
          "connection A starts a presented transaction");
    check(wait_presenter_active(1, 1500), "connection A's first transaction is presenting");
    check(pipe_begin(conn_a, &a2) == 0 && pipe_submit(conn_a, a2, 41, 0xbbbb) == 0,
          "connection A fills its second outstanding slot");
    check(pipe_begin(conn_a, &a3) == 0, "connection A begins a third transaction");
    std::atomic<bool> a3_done{false};
    int32_t a3_result = -1;
    std::thread a3_thread([&] {
      a3_result = pipe_submit(conn_a, a3, 42, 0xcccc);
      a3_done.store(true);
    });
    usleep(100000);
    check(!a3_done.load(), "connection A's third transaction waits");
    uint32_t b1_id = 0, b2_id = 0, b3_id = 0;
    check(pipe_begin(conn_b, &b1_id) == 0 && pipe_begin(conn_b, &b2_id) == 0,
          "connection B begins two transactions while A is full");
    const int64_t b_start = now_ms();
    check(pipe_submit(conn_b, b1_id, 50, 0) == 0 && pipe_submit(conn_b, b2_id, 51, 0) == 0,
          "connection B's two transactions do not wait on A's outstanding limit");
    check(now_ms() - b_start < 500, "connection B's submissions return promptly");
    check(pipe_begin(conn_b, &b3_id) == 0, "connection B begins a third transaction");
    std::atomic<bool> b3_done{false};
    int32_t b3_result = -1;
    std::thread b3_thread([&] {
      b3_result = pipe_submit(conn_b, b3_id, 52, 0);
      b3_done.store(true);
    });
    usleep(100000);
    check(!b3_done.load(), "connection B's third transaction waits on its own limit");

    const size_t alive_before_close = ipc::interests_alive();
    gpu::close(gpu::kDisplayPipeClient, conn_a);
    check(ipc::interests_alive() == alive_before_close - 1,
          "closing connection A cancels its notification interest");
    check(wait_until([&] { return a3_done.load(); }, 1000),
          "closing a full connection releases its waiting submit");
    check(a3_result == kIOReturnNotAttached,
          "a submit waiting on a closed connection is not attached");
    usleep(100000);
    check(!b3_done.load(), "closing A does not release B's wait");
    set_presenter_hold(false);
    check(wait_until([&] { return b3_done.load(); }, 2000),
          "connection B's third transaction proceeds after a slot frees");
    a3_thread.join();
    b3_thread.join();
    check(b3_result == 0, "connection B's third transaction is accepted after A closes");
    check(pipe_wait(conn_b, b3_id, 2000) == 0, "connection B's transactions complete");
    const PresentSnap snap = present_snapshot();
    check(snap.surfaces == std::vector<uint32_t>{40, 50, 51, 52},
          "a closed connection drops its queued transaction and keeps B's order");
    check(ipc::notes_for(0x5002).empty(),
          "a transaction completed after its connection close sends no notification");
    gpu::close(gpu::kDisplayPipeClient, conn_b);
  }

  reset_pipe_test();
  {
    const uint64_t conn = 204;
    check(pipe_assoc(conn) == 0, "the failure test connection associates");
    {
      std::lock_guard<std::mutex> hold(g_pres_lock);
      g_pres_fail_surface = 61;
    }
    uint32_t id1 = 0, id2 = 0, id3 = 0;
    check(pipe_begin(conn, &id1) == 0 && pipe_submit(conn, id1, 61, 0) == 0,
          "a transaction with a failing presentation is submitted");
    check(pipe_wait(conn, id1, 1500) == 0,
          "a failed presentation still completes its transaction");
    {
      std::lock_guard<std::mutex> hold(g_pres_lock);
      g_pres_fail_surface = 0;
    }
    set_presenter_hold(true);
    check(pipe_begin(conn, &id2) == 0 && pipe_begin(conn, &id3) == 0,
          "two more transactions begin after the failed one");
    check(pipe_submit(conn, id2, 62, 0) == 0, "a post-failure transaction is accepted");
    std::atomic<bool> id3_done{false};
    int32_t id3_result = -1;
    std::thread id3_thread([&] {
      id3_result = pipe_submit(conn, id3, 63, 0);
      id3_done.store(true);
    });
    usleep(150000);
    const bool id3_admitted = id3_done.load();
    if (!id3_admitted) set_presenter_hold(false);
    id3_thread.join();
    check(id3_admitted && id3_result == 0,
          "a failed presentation frees its outstanding slot");
    set_presenter_hold(false);
    check(pipe_wait(conn, id3, 2000) == 0, "transactions after a failure complete");
    const PresentSnap snap = present_snapshot();
    check(snap.surfaces == std::vector<uint32_t>{61, 62, 63},
          "the failed surface and following surfaces reach presentation in order");
    gpu::close(gpu::kDisplayPipeClient, conn);
  }

  reset_pipe_test();
  {
    const uint64_t conn = 205;
    check(pipe_assoc(conn) == 0, "the timeout test connection associates");
    set_presenter_hold(true);
    uint32_t id1 = 0, id2 = 0, id3 = 0, id4 = 0;
    check(pipe_begin(conn, &id1) == 0 && pipe_submit(conn, id1, 70, 0) == 0,
          "the timeout connection fills its first slot");
    check(wait_presenter_active(1, 1500),
          "the timeout connection's first transaction is presenting");
    check(pipe_begin(conn, &id2) == 0 && pipe_submit(conn, id2, 71, 0) == 0,
          "the timeout connection fills its second slot");
    check(pipe_begin(conn, &id3) == 0, "a third transaction begins before the timeout test");
    std::atomic<bool> third_done{false};
    int32_t third_result = 0;
    const int64_t timer_start = now_ms();
    std::thread third([&] {
      third_result = pipe_submit(conn, id3, 72, 0);
      third_done.store(true);
    });
    const bool returned = wait_until([&] { return third_done.load(); }, 6500);
    const int64_t waited_ms = now_ms() - timer_start;
    if (!returned) set_presenter_hold(false);
    third.join();
    check(returned, "a submit blocked by the 2-in-flight limit returns after the room wait");
    check(third_result == kIOReturnTimeout,
          "the blocked submit reports kIOReturnTimeout without being sent");
    check(waited_ms >= 4800 && waited_ms < 6500, "the room wait is bounded by five seconds");
    set_presenter_hold(false);
    check(pipe_wait(conn, id2, 2000) == 0, "the second transaction completes after the timeout");
    usleep(100000);
    PresentSnap snap = present_snapshot();
    check(snap.surfaces == std::vector<uint32_t>{70, 71},
          "a timed-out transaction is never presented");
    check(pipe_wait(conn, id3, 0) == kIOReturnTimeout, "a timed-out transaction never completes");
    check(pipe_begin(conn, &id4) == 0 && pipe_submit(conn, id4, 73, 0) == 0,
          "the connection still accepts a transaction after a submit timeout");
    check(pipe_wait(conn, id4, 2000) == 0,
          "the transaction after a timeout presents and completes");
    snap = present_snapshot();
    check(snap.surfaces == std::vector<uint32_t>{70, 71, 73},
          "presentation continues in order after a submit timeout");
    // Stop gpu.cpp's detached presentation thread so static destruction does not wait
    // for a condition_variable waiter left behind by this host test.
    g_test_stop.store(true, std::memory_order_release);
    gpu::close(gpu::kDisplayPipeClient, conn);
  }
  wait_until([] { return g_host_threads.load(std::memory_order_acquire) == 0; }, 2000);

  printf("gpulocktest: %s\n", failures ? "FAILED" : "all ok");
  return failures ? 1 : 0;
}
