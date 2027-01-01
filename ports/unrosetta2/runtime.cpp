// SPDX-License-Identifier: GPL-3.0-or-later

#include "runtime.h"
#include "upstream/signal/translated_thread.h"

#include "upstream/machine/platform_clock.h"
#include "upstream/boot/desktop_services.h"
#include "upstream/devices/display/translated_gpu_wait.h"
#include "upstream/devices/display/display_trace.h"
#include "iosurface.h"
#include "arch/arm64/exec/backend.h"
#ifdef CIDER_UNROSETTA2_PROFILE
#include "arch/arm64/profile/execution_profile.h"
#endif
#include "bsd.h"
#include "arch/arm64/vm/bsd_memory.h"
#include "cache.h"
#include "arch/arm64/machine/commpage.h"
#include "arch/arm64/contract/adapter.h"
#include "arch/arm64/contract/guest_memory_provider.h"
#include "arch/arm64/vm/guest_memory_view.h"
#include "api/exec_stack.h"
#include "arch/arm64/machine/darwin_info.h"
 #include "arch/arm64/machine/volume_info.h"
 #include "upstream/bsd/file_abi.h"
 #include "api/host_shared_buffer.h"
#include "arch/arm64/exec/exec_service.h"
#include "arch/arm64/exec/exec_lifecycle.h"
#include "arch/arm64/exec/spawn_actions.h"
#include "arch/arm64/image/image.h"
#include "arch/arm64/image/mapping_plan.h"
#include "input.h"
#include "arch/arm64/dispatch/mach_service.h"
#include "runner/cli.h"
#include "arch/arm64/threads/thread_scheduler.h"
#include "arch/arm64/threads/thread_service.h"
#include "arch/arm64/threads/kevent_guest_scope.h"
#include "upstream/threads/threads_adapter.h"
#include "vfs.h"
#include "wait_lifecycle.h"

#include <fcntl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <poll.h>
#include <cstring>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "darwin.h"
#include "gen/trap_names.inc"
#include "ipc.h"
#include "kcdata.h"
#include "memobj.h"
#include "kevent.h"
#include "log.h"
#include "path.h"
#include "proc.h"
#include "pthread_cancel.h"
#include "sandbox.h"
#include "shm.h"
#include "signals.h"
#include "trap.h"

namespace cider::unrosetta2 {
namespace {

using idroid::trap::Sys;
namespace d = idroid::darwin;
namespace gen = idroid::gen;

constexpr uint64_t kStaticStackTop = 0x16'0000'0000ULL;
constexpr uint64_t kStaticStackSize = 64 * kPageSize;  // 1 MiB
constexpr uint64_t kDynamicStackTop = 0x1'7000'0000ULL;
constexpr uint64_t kDynamicStackSize = 512 * kPageSize;  // 8 MiB
// Dynamic programs run real dyld and libSystem; the static infinite-loop
// guard is far too small for their initialization.
constexpr size_t kDynamicInstructionLimit = 1'000'000'000;

uint64_t random_value() {
  uint64_t value = 0;
  if (getrandom(&value, sizeof value, 0) == static_cast<ssize_t>(sizeof value)) return value;
  static std::atomic<uint64_t> state{0x9e3779b97f4a7c15ULL};
  value = state.fetch_add(0x9e3779b97f4a7c15ULL, std::memory_order_relaxed);
  value ^= value >> 30;
  value *= 0xbf58476d1ce4e5b9ULL;
  value ^= value >> 27;
  value *= 0x94d049bb133111ebULL;
  return value ^ (value >> 31);
}

bool build_stack(Guest& guest, uint64_t base, uint64_t top,
                 std::optional<uint64_t> main_header,
                 const std::vector<const char*>& argv,
                 const std::vector<std::string>& envp,
                 const std::vector<std::string>& apple, uint64_t& initial_sp) {
  if (top <= base || (top - base) < kPageSize) return false;
  const uint64_t stack_bytes = top - base;

  uint64_t total_strings = 0;
  auto account = [&](const char* text) -> bool {
    if (!text) return false;
    const size_t len = std::strlen(text);
    if (len == std::numeric_limits<size_t>::max()) return false;
    const uint64_t bytes = static_cast<uint64_t>(len) + 1;
    if (bytes > stack_bytes - total_strings) return false;
    total_strings += bytes;
    return true;
  };
  for (const char* arg : argv)
    if (!account(arg)) return false;
  for (const std::string& entry : envp)
    if (!account(entry.c_str())) return false;
  for (const std::string& entry : apple)
    if (!account(entry.c_str())) return false;

  api::ExecStack64 plan{};
  if (api::plan_exec_stack64(base, top, main_header.has_value(),
          {argv.size(), envp.size(), apple.size()}, total_strings, 128,
          stack_bytes, plan) != api::ExecStackStatus::ok) return false;
  const uint64_t table_addr = plan.sp, table_bytes = plan.table_bytes;
  contract::MemoryBridge memory(guest);
  api::VmError vm_error{};

  uint64_t cursor = top;
  auto push_string = [&](const char* text, uint64_t& out) -> bool {
    const uint64_t bytes = static_cast<uint64_t>(std::strlen(text)) + 1;
    cursor -= bytes;
    if (cursor < base || memory.copy_out(cursor, text, static_cast<size_t>(bytes), vm_error) !=
                             api::VmStatus::ok)
      return false;
    out = cursor;
    return true;
  };

  std::vector<uint64_t> argv_ptrs;
  argv_ptrs.reserve(argv.size());
  for (const char* arg : argv) {
    uint64_t ptr = 0;
    if (!push_string(arg, ptr)) return false;
    argv_ptrs.push_back(ptr);
  }
  std::vector<uint64_t> envp_ptrs;
  envp_ptrs.reserve(envp.size());
  for (const std::string& entry : envp) {
    uint64_t ptr = 0;
    if (!push_string(entry.c_str(), ptr)) return false;
    envp_ptrs.push_back(ptr);
  }
  std::vector<uint64_t> apple_ptrs;
  apple_ptrs.reserve(apple.size());
  for (const std::string& entry : apple) {
    uint64_t ptr = 0;
    if (!push_string(entry.c_str(), ptr)) return false;
    apple_ptrs.push_back(ptr);
  }

  std::vector<uint64_t> table;
  table.reserve(static_cast<size_t>(table_bytes / sizeof(uint64_t)));
  auto put = [&](uint64_t value) { table.push_back(value); };
  if (main_header) put(*main_header);
  put(static_cast<uint64_t>(argv.size()));
  for (uint64_t ptr : argv_ptrs) put(ptr);
  put(0);  // argv NULL
  for (uint64_t ptr : envp_ptrs) put(ptr);
  put(0);  // envp NULL
  for (uint64_t ptr : apple_ptrs) put(ptr);
  put(0);  // apple NULL
  if (table.size() * sizeof(uint64_t) != table_bytes ||
      memory.copy_out(table_addr, table.data(), static_cast<size_t>(table_bytes), vm_error) !=
          api::VmStatus::ok) return false;
  initial_sp = table_addr;
  return true;
}

bool guest_range_ok(Guest& guest, uint64_t address, uint64_t length,
                    uint32_t access) {
  if (length > SIZE_MAX) return false;
  api::VmError error{};
  return contract::MemoryBridge(guest).check(address, static_cast<size_t>(length),
      static_cast<api::MemoryProtection>(access), error) == api::VmStatus::ok;
}

bool copy_guest_in(Guest& guest, uint64_t address, void* out, size_t length) {
  api::VmError error{};
  return contract::MemoryBridge(guest).copy_in(out, address, length, error) ==
         api::VmStatus::ok;
}

bool copy_guest_out(Guest& guest, uint64_t address, const void* src, size_t length) {
  api::VmError error{};
  return contract::MemoryBridge(guest).copy_out(address, src, length, error) ==
         api::VmStatus::ok;
}

int copy_guest_cstring(const Guest& guest, uint64_t address, std::string& out) {
  constexpr size_t kMax = 1024;
  switch (api::copy_guest_string(guest_memory_view(guest), address, kMax, out)) {
    case api::GuestStringStatus::ok: return 0;
    case api::GuestStringStatus::too_long: return d::ENAMETOOLONG_;
    case api::GuestStringStatus::fault: return d::EFAULT_;
  }
  return d::EFAULT_;
}

struct ProcessContext {
  uint16_t jetsam_flags = 0;
  int32_t jetsam_priority = -1;
  spawn::Attributes::Coalitions coalitions{{{1, 0, 0}, {2, 0, 0}}};
  int root_fd = AT_FDCWD;
  int pid = 0;
  uint32_t main_thread_port = 0;
  exec::ImageTag active_image{};  // process main slice and actual entry slice
  Cache* cache = nullptr;
  std::vector<Segment>* cache_segments = nullptr;
  std::array<std::byte, kPageSize> commpage{};
  exec::Transaction pending_exec;
  bool kernel_exec_images = false;
  std::string pending_path;
  int32_t pending_asid = 0;
  bool pending_spawn_child = false;
  bool pending_start_suspended = false;
  bool preserve_exec_signal_state = false;
  bool main_exited = false;
  bool exit_via_runtime = false;
  bool owned_tmp = false;
  int exit_status = 0;
};

struct OrdinaryQueue {
  // Retire polling if any change would need descriptor or buffer translation
  // beyond the ordinary event array, even when submitted through an alias.
  bool eligible = true;
};
struct OrdinaryQueueSlot {
  std::shared_ptr<OrdinaryQueue> queue{};
  uint64_t generation = 0;
};
struct RuntimeServices {
  bsd::Service* bsd_service = nullptr;
  mach::State* mach_state = nullptr;
  thread::State* thread_state = nullptr;
  ProcessContext* process = nullptr;
  std::optional<thread::DeferredWait> deferred_wait{};
  // The scheduler owns deferred waits across both static and dyld entries.
  bool ordinary_queue_waits() const {
    return thread_state && thread_state->scheduler.deferred_waits_enabled();
  }
  bool forked_child = false;
  std::array<OrdinaryQueueSlot, 512> ordinary_queues{};
  uint64_t ordinary_queue_sequence = 0;
  OrdinaryQueueSlot* queue_slot(int fd) {
    if (!ordinary_queue_waits() || fd < 0 || static_cast<size_t>(fd) >= ordinary_queues.size())
      return nullptr;
    return &ordinary_queues[fd];
  }
  void queue_bind(int fd, std::shared_ptr<OrdinaryQueue> queue) {
    if (auto* slot = queue_slot(fd)) {
      if (queue && ordinary_queue_sequence != UINT64_MAX)
        *slot = {std::move(queue), ++ordinary_queue_sequence};
      else
        *slot = {};
    }
  }
  void queue_dup(int from, int to) {
    if (from == to) return;
    auto* slot = queue_slot(from);
    queue_bind(to, slot ? slot->queue : nullptr);
  }
  void queue_reset() {
    ordinary_queues = {};
  }
};
thread_local RuntimeServices* g_services = nullptr;
thread_local bool trace_selected_image = false;
bool trace_pid_enabled(int pid) {
  if (const char* gate = std::getenv("UNROSETTA2_TRACE_PID_GATE")) {
    if (::access(gate, F_OK) != 0) return false;
  }
  static const std::vector<int> pids = [] {
    std::vector<int> out;
    const char* env = std::getenv("UNROSETTA2_TRACE_PID");
    if (!env) return out;
    const char* p = env;
    while (*p) {
      char* end = nullptr;
      long v = std::strtol(p, &end, 0);
      if (end != p) out.push_back(static_cast<int>(v));
      p = *end ? end + 1 : end;
    }
    return out;
  }();
  return !pids.empty() && std::find(pids.begin(), pids.end(), pid) != pids.end();
}
// Workloop ids observed through kevent_id.  The cooperative scheduler can
// go idle after a worker returns; the idle loop polls these workloops so
// external events (child exit, Mach/kqueue activity) can wake the process.
thread_local std::unordered_set<uint64_t> g_workloop_ids;
struct DispatchWatch {
  uint64_t queue, fd, udata;
  int16_t filter;
  bool operator==(const DispatchWatch&) const = default;
};
thread_local std::vector<DispatchWatch> live_watches, closed_watches;

// Keep workgroup port creation and flags in ikernel. Its CREATE2 and
// GET_FLAGS handlers expect a native 16-byte record, never a translated VA.
bsd::Result work_interval_call(Guest& guest, const uint64_t* a) {
  const auto op = static_cast<uint32_t>(a[0]);
  alignas(8) uint8_t record[16]{};
  const bool params = op == 4 || op == 9;
  if (params) {
    if (!a[2] || a[3] < sizeof record) return {.err = d::EINVAL_};
    if (!guest_range_ok(guest, a[2], sizeof record, Write) ||
        (op == 4 && !copy_guest_in(guest, a[2], record, sizeof record)))
      return {.err = d::EFAULT_};
  }
  uint64_t native[8]{op, a[1], params ? reinterpret_cast<uint64_t>(record) : 0,
                     params ? sizeof record : 0};
  idroid::trap::Ctx ctx{};
  const auto r = idroid::trap::bsd(ctx, gen::B_work_interval_ctl, native);
  if (!r.err && params && !copy_guest_out(guest, a[2], record, sizeof record))
    return {.err = d::EFAULT_};
  return {.err = r.err, .v0 = r.v0};
}

// A pipe's writer may need the same executor. Retry a blocking read only
// when the host pipe is ready. No borrowed guest pointers survive a yield.
bool defer_pipe_read(Guest& guest, bsd::Vfs& vfs, uint64_t number, const uint64_t* args) {
  const int fd = static_cast<int>(args[0]);
  auto* state = g_services->thread_state;
  if (!state || !state->scheduler.deferred_waits_enabled() ||
      (!vfs.is_fsevents_watcher(fd) && !vfs.is_pipe(fd)) ||
      (vfs.control(fd, 3, 0).v0 & d::O_NONBLOCK_))
    return false;
  const auto file = vfs.file_identity(fd);
  const int host = vfs.host_fd_of_guest(fd);
  // guest_service::io has already checked the range and caps a read at 16 MiB.
  struct Segment { uint64_t start, length, epoch; };
  std::vector<Segment> pages;
  for (uint64_t p = args[1], left = std::min<uint64_t>(args[2], 16u << 20); left;) {
    const auto n = std::min(left, kPageSize - p % kPageSize);
    const auto epoch = guest.wait_identity(p, n, Write);
    if (!epoch) return false;
    pages.push_back({p, n, epoch});
    left -= n;
    p += n;
  }
  const std::array<uint64_t, 8> saved{args[0], args[1], args[2]};
  auto wait = std::make_shared<thread::OrdinaryQueuePoll>();
  wait->poll = [service = g_services->bsd_service, &vfs, number, fd, file, host,
                saved, pages = std::move(pages)](Guest& g)
      -> std::optional<upstream::threads::UlockResult> {
    using Completion = upstream::threads::UlockResult;
    if (vfs.file_identity(fd) != file || vfs.host_fd_of_guest(fd) != host)
      return Completion{d::EBADF_, 0};
    pollfd pfd{host, POLLIN, 0};
    const int n = ::poll(&pfd, 1, 0);
    if (!n || (n < 0 && errno == EINTR)) return std::nullopt;
    if (n < 0) return Completion{d::err(errno), 0};
    for (const auto& page : pages)
      if (g.wait_identity(page.start, page.length, Write) != page.epoch)
        return Completion{d::EFAULT_, 0};
    const auto r = service->dispatch(g, number, saved.data(), 0, true);
    if (r.err == d::EAGAIN_) return std::nullopt;
    return Completion{r.err, r.v0};
  };
  g_services->deferred_wait = thread::DeferredWait{
      {state->thread_port, state->tid, thread::kOrdinaryQueueDomain}, 0, {}, wait};
  return true;
}

// Linux reports POLLHUP even on a newly created or bound Unix stream
// before connect/listen. There is nothing to read or accept in that state.
// A peer closing a connected Unix stream also sets POLLIN, including EOF.
bool select_readable(const bsd::Vfs& vfs, int fd, int host, short revents) {
  if (revents & (POLLIN | POLLERR)) return true;
  if (!(revents & POLLHUP)) return false;
  if (!vfs.is_socket(fd)) return true;  // e.g. the last writer of a pipe
  int domain = 0, type = 0;
  socklen_t size = sizeof(domain);
  if (::getsockopt(host, SOL_SOCKET, SO_DOMAIN, &domain, &size) || domain != AF_UNIX)
    return true;
  size = sizeof(type);
  return ::getsockopt(host, SOL_SOCKET, SO_TYPE, &type, &size) || type != SOCK_STREAM;
}

// Darwin fd_sets consist of 32-bit words. Resolve only guest VFS entries,
// and keep the host poll nonblocking while other guest threads run.
bsd::Result select_call(Guest& guest, const uint64_t* a) {
  using Completion = upstream::threads::UlockResult;
  if (!g_services || !g_services->bsd_service || !g_services->thread_state)
    return {.err = d::ENOSYS_};
  auto* vfs = g_services->bsd_service->vfs_for_exec();
  if (!vfs) return {.err = d::ENOSYS_};
  const int nfds = static_cast<int32_t>(a[0]);
  if (nfds < 0 || nfds > 1024) return {.err = d::EINVAL_};
  const size_t bytes = ((nfds + 31) / 32) * 4;
  const std::array<uint64_t, 3> out{a[1], a[2], a[3]};
  using Sets = std::array<std::array<uint32_t, 32>, 3>;
  Sets input{};
  struct Page { uint64_t addr, len, epoch; };
  std::vector<Page> pages;
  for (size_t i = 0; i < out.size(); ++i) {
    if (!out[i] || !bytes) continue;
    if (!copy_guest_in(guest, out[i], input[i].data(), bytes)) return {.err = d::EFAULT_};
    for (uint64_t p = out[i]; p < out[i] + bytes;) {
      const auto len = std::min(out[i] + bytes - p, kPageSize - p % kPageSize);
      const auto epoch = guest.wait_identity(p, len, Write);
      if (!epoch) return {.err = d::EFAULT_};
      pages.push_back({p, len, epoch});
      p += len;
    }
  }
  uint64_t deadline = 0;
  bool immediate = false;
  if (a[4]) {
    struct { int64_t sec; int32_t usec, pad; } tv{};
    if (!copy_guest_in(guest, a[4], &tv, sizeof tv)) return {.err = d::EFAULT_};
    if (tv.sec < 0 || tv.usec < 0 || tv.usec >= 1000000) return {.err = d::EINVAL_};
    const auto end = counter_ticks() + static_cast<__uint128_t>(tv.sec) * kCounterHz +
                     (uint64_t(tv.usec) * kCounterHz + 999999) / 1000000;
    if (end > UINT64_MAX) return {.err = d::EINVAL_};
    deadline = static_cast<uint64_t>(end);
    immediate = !tv.sec && !tv.usec;
  }
  std::vector<pollfd> fds;
  std::vector<std::pair<int, uint64_t>> watched;
  for (int fd = 0; fd < nfds; ++fd) {
    const uint32_t mask = 1u << (fd % 32);
    short events = 0;
    if (input[0][fd / 32] & mask) events |= POLLIN;
    if (input[1][fd / 32] & mask) events |= POLLOUT;
    if (input[2][fd / 32] & mask) events |= POLLPRI;
    if (!events) continue;
    const int host = vfs->host_fd_of_guest(fd);
    if (host < 0) return {.err = d::EBADF_};
    fds.push_back({host, events, 0});
    watched.emplace_back(fd, vfs->file_identity(fd));
  }
  auto check = [vfs, out, bytes, immediate, pages = std::move(pages),
                fds = std::move(fds), watched = std::move(watched)]
      (Guest& g, bool expired) mutable -> std::optional<Completion> {
    for (const auto& page : pages)
      if (g.wait_identity(page.addr, page.len, Write) != page.epoch)
        return Completion{d::EFAULT_, 0};
    for (size_t i = 0; i < fds.size(); ++i)
      if (vfs->host_fd_of_guest(watched[i].first) != fds[i].fd ||
          vfs->file_identity(watched[i].first) != watched[i].second)
        return Completion{d::EBADF_, 0};
    Sets ready{};
    uint64_t count = 0;
    if (!expired) {
      if (::poll(fds.data(), fds.size(), 0) < 0) return Completion{d::err(errno), 0};
      for (size_t i = 0; i < fds.size(); ++i) {
        const auto [host, events, revents] = fds[i];
        if (revents & POLLNVAL) return Completion{d::EBADF_, 0};
        const int fd = watched[i].first;
        auto mark = [&](int set) { ready[set][fd / 32] |= 1u << (fd % 32); ++count; };
        if ((events & POLLIN) && select_readable(*vfs, fd, host, revents)) mark(0);
        if ((events & POLLOUT) && (revents & (POLLOUT | POLLERR))) mark(1);
        if ((events & POLLPRI) && (revents & POLLPRI)) mark(2);
      }
      if (!count && !immediate) return std::nullopt;
    }
    for (size_t i = 0; i < out.size(); ++i)
      if (out[i] && bytes && !copy_guest_out(g, out[i], ready[i].data(), bytes))
        return Completion{d::EFAULT_, 0};
    return Completion{0, count};
  };
  if (auto r = check(guest, false)) return {.err = r->err, .v0 = r->v0};
  auto& state = *g_services->thread_state;
  if (!state.scheduler.deferred_waits_enabled()) return {.err = d::ENOTSUP_};
  auto wait = std::make_shared<thread::OrdinaryQueuePoll>();
  wait->poll = [check](Guest& g) mutable { return check(g, false); };
  wait->on_timeout = [check = std::move(check)](Guest& g) mutable { return *check(g, true); };
  g_services->deferred_wait = thread::DeferredWait{
      {state.thread_port, state.tid, thread::kOrdinaryQueueDomain}, deadline, {}, wait};
  return {};
}

constexpr bool kevent_fd_filter(int16_t filter) {
  return filter == -1 /* EVFILT_READ */ || filter == -2 /* EVFILT_WRITE */ ||
         filter == -4 /* EVFILT_VNODE */ || filter == -13 /* EVFILT_SOCK */ ||
         filter == -15 /* EVFILT_EXCEPT */;
}

size_t kevent_stride(uint64_t number) {
  return number == gen::B_kevent_qos || number == gen::B_kevent_id ? 72 :
         number == gen::B_kevent64 ? 48 : 32;
}

// A descriptor watch can be installed through a dup while a different
// thread is waiting. Both the initial poll and later polls return guest ids.
void restore_event_fd(bsd::Vfs& vfs, uint8_t* slot) {
  uint64_t ident = 0;
  std::memcpy(&ident, slot, sizeof ident);
  const int guest_fd = vfs.guest_fd_of_host(static_cast<int>(ident));
  if (guest_fd >= 0) {
    ident = static_cast<uint64_t>(guest_fd);
    std::memcpy(slot, &ident, sizeof ident);
  }
}

// Cider's direct kernel/kevent.cpp workloop engine reads ext[1] as a host
// address. thread::sync_workloop_mirrors/workloop_mirror_word keep one
// stable host word per guest queue-state address across syscalls.

// Reuse Cider's tested kqueue engine (epoll/timers/Mach/PROC/SIGNAL) while
// converting its raw-pointer ABI to ARM64e Guest buffers and translating
// descriptor numbers between the VFS slots and host fds.
bsd::Result kqueue_call(Guest& guest, uint64_t number,
                        const uint64_t* a) {
  if (!g_services || !g_services->bsd_service)
    return {.err = d::ENOSYS_};
  auto* vfs = g_services->bsd_service->vfs_for_exec();
  if (!vfs) return {.err = d::ENOSYS_};
  if (number == gen::B_kqueue_workloop_ctl) {
    if (a[3] < 16 || !a[2] || a[3] > 4096) return {.err = d::EINVAL_};
    std::vector<uint8_t> params(static_cast<size_t>(a[3]), 0);
    if (!copy_guest_in(guest, a[2], params.data(), params.size()))
      return {.err = d::EFAULT_};
    uint64_t hargs[4] = {a[0], a[1],
                         reinterpret_cast<uint64_t>(params.data()), a[3]};
    const idroid::trap::Sys result = idroid::kevent::workloop_ctl(hargs);
    return {result.err, result.v0, result.v1};
  }
  if (number == gen::B_kqueue || number == gen::B_guarded_kqueue_np) {
    bsd::Vfs::Guard guard{};
    if (number == gen::B_guarded_kqueue_np) {
      guard.attrs = static_cast<uint32_t>(a[1]);
      if (!bsd::Vfs::Guard::valid_attrs(guard.attrs)) return {.err = d::EINVAL_};
      if (!copy_guest_in(guest, a[0], &guard.id, sizeof guard.id)) return {.err = d::EFAULT_};
      if (!guard.id) return {.err = d::EINVAL_};
    }
    const idroid::trap::Sys created = idroid::kevent::kqueue_create();
    if (created.err) return {.err = created.err};
    const int host_fd = static_cast<int>(created.v0);
    const auto installed = vfs->install_kqueue(host_fd, guard);
    if (installed.err) {
      idroid::kevent::fd_closed(host_fd);
      ::close(host_fd);
      return {.err = installed.err};
    }
    if (number == gen::B_kqueue && g_services->ordinary_queue_waits()) {
      try {
        g_services->queue_bind(static_cast<int>(installed.v0), std::make_shared<OrdinaryQueue>());
      } catch (const std::bad_alloc&) {
        vfs->close(static_cast<int>(installed.v0));
        return {.err = d::ENOMEM_};
      }
    }
    return {.v0 = installed.v0};
  }
  if (number != gen::B_kevent && number != gen::B_kevent64 &&
      number != gen::B_kevent_qos && number != gen::B_kevent_id)
    return {.err = d::ENOSYS_};
  const bool kevent_id = number == gen::B_kevent_id;
  const uint32_t kevent_flags =
      (number == gen::B_kevent_qos || kevent_id) ? static_cast<uint32_t>(a[7]) : 0;
  const bool workq = number == gen::B_kevent_qos && (kevent_flags & 0x20u);
  int kq_host = -1;
  if (!workq && !kevent_id) {
    if (!vfs->is_kqueue(static_cast<int>(a[0]))) return {.err = d::EBADF_};
    kq_host = vfs->host_fd_of_guest(static_cast<int>(a[0]));
    if (kq_host < 0) return {.err = d::EBADF_};
  }
  if (a[2] > 65536 || a[4] > 65536) return {.err = d::EINVAL_};
  size_t nchanges = static_cast<size_t>(a[2]);
  std::vector<std::pair<DispatchWatch, bool>> watch_changes;
  const size_t nevents = static_cast<size_t>(a[4]);
  const int which = number == gen::B_kevent ? 363 :
                    number == gen::B_kevent64 ? 369 :
                    kevent_id ? 375 : 374;
  const size_t stride = kevent_stride(number);
  OrdinaryQueueSlot* ordinary = !workq && !kevent_id ?
      g_services->queue_slot(static_cast<int>(a[0])) : nullptr;
  bool retire_poll = false;
  if (nchanges && !a[1]) return {.err = d::EFAULT_};
  if (nevents && !a[3]) return {.err = d::EFAULT_};
  std::vector<uint8_t> changes(nchanges * stride);
  std::vector<uint8_t> events(nevents * stride);
  uint64_t hargs[8] = {a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]};
  hargs[0] = kevent_id ? a[0] : workq ? 0 : static_cast<uint64_t>(kq_host);
  bool workloop_thread_request = false;
  bool has_sync_wait = false;
  uint64_t workloop_request_qos = 0;
  if (nchanges) {
    if (!copy_guest_in(guest, a[1], changes.data(), changes.size()))
      return {.err = d::EFAULT_};
    if (!kevent_id && number == gen::B_kevent_qos &&
        std::getenv("UNROSETTA2_TRACE_SYSCALLS")) {
      for (size_t i = 0; i < nchanges; ++i) {
        const uint8_t* s = changes.data() + i * stride;
        uint64_t ident = 0, udata = 0, ext[4]{};
        int16_t filter = 0;
        uint16_t cflags = 0;
        int32_t qos = 0;
        uint32_t fflags = 0;
        std::memcpy(&ident, s, 8);
        std::memcpy(&filter, s + 8, 2);
        std::memcpy(&cflags, s + 10, 2);
        std::memcpy(&qos, s + 12, 4);
        std::memcpy(&udata, s + 16, 8);
        std::memcpy(&fflags, s + 24, 4);
        std::memcpy(ext, s + 40, 32);
        std::fprintf(stderr,
                     "unrosetta2: kevent_qos fd=%lld flags=%#llx change[%zu] ident=%#llx filter=%d "
                     "cflags=%#x fflags=%#x ext=%#llx/%#llx/%#llx/%#llx\n",
                     static_cast<long long>(a[0]),
                     static_cast<unsigned long long>(kevent_flags), i,
                     static_cast<unsigned long long>(ident), filter, cflags, fflags,
                     static_cast<unsigned long long>(ext[0]),
                     static_cast<unsigned long long>(ext[1]),
                     static_cast<unsigned long long>(ext[2]),
                     static_cast<unsigned long long>(ext[3]));
      }
    }
    if (kevent_id && (trace_selected_image || std::getenv("UNROSETTA2_TRACE_SYSCALLS") ||
                      trace_pid_enabled(guest.pid))) {
      for (size_t i = 0; i < nchanges; ++i) {
        const uint8_t* s = changes.data() + i * stride;
        uint64_t ident = 0, udata = 0, ext[4]{};
        int16_t filter = 0;
        uint16_t cflags = 0;
        int32_t qos = 0;
        uint32_t fflags = 0;
        int64_t data = 0;
        std::memcpy(&ident, s, 8);
        std::memcpy(&filter, s + 8, 2);
        std::memcpy(&cflags, s + 10, 2);
        std::memcpy(&qos, s + 12, 4);
        std::memcpy(&udata, s + 16, 8);
        std::memcpy(&fflags, s + 24, 4);
        std::memcpy(&data, s + 32, 8);
        std::memcpy(ext, s + 40, 32);
        std::fprintf(stderr,
                     "unrosetta2: kevent_id id=%#llx flags=%#llx change[%zu] ident=%#llx filter=%d "
                     "flags=%#x qos=%#x udata=%#llx fflags=%#x data=%#llx ext=%#llx/%#llx/%#llx/%#llx\n",
                     static_cast<unsigned long long>(a[0]),
                     static_cast<unsigned long long>(a[7]), i,
                     static_cast<unsigned long long>(ident), filter, cflags, qos,
                     static_cast<unsigned long long>(udata), fflags,
                     static_cast<unsigned long long>(data),
                     static_cast<unsigned long long>(ext[0]),
                     static_cast<unsigned long long>(ext[1]),
                     static_cast<unsigned long long>(ext[2]),
                     static_cast<unsigned long long>(ext[3]));
      }
    }
    if (kevent_id) {
      if (a[0]) g_workloop_ids.insert(a[0]);
      thread::sync_workloop_mirrors(guest);
      for (size_t i = 0; i < nchanges; ++i) {
        uint8_t* slot = changes.data() + i * stride;
        int16_t filter = 0;
        std::memcpy(&filter, slot + 8, sizeof filter);
        if (filter != -17) continue;  // EVFILT_WORKLOOP
        uint32_t fflags = 0;
        int32_t qos = 0;
        std::memcpy(&qos, slot + 12, sizeof qos);
        std::memcpy(&fflags, slot + 24, sizeof fflags);
        if ((fflags & 0x4u) && !(fflags & 0x200u)) {  // NOTE_WL_SYNC_WAIT
          uint64_t ident;
          std::memcpy(&ident, slot, sizeof ident);
          if (!ident || !a[0] || has_sync_wait) return {.err = d::EINVAL_};
          if (!g_services->thread_state->scheduler.deferred_waits_enabled())
            return {.err = d::ENOTSUP_};
          has_sync_wait = true;
        }
        if ((fflags & 0x1u /* NOTE_WL_THREAD_REQUEST */) && qos) {
          workloop_thread_request = true;
          workloop_request_qos = static_cast<uint32_t>(qos);
        }
        uint64_t ext1 = 0;
        std::memcpy(&ext1, slot + 48, sizeof ext1);
        if (!ext1) continue;
        uint64_t* host = thread::workloop_mirror_word(guest, ext1);
        if (!host) return {.err = d::EFAULT_};
        const uint64_t host_addr = reinterpret_cast<uint64_t>(host);
        std::memcpy(slot + 48, &host_addr, sizeof host_addr);
      }
    }
    for (size_t i = 0; i < nchanges; ++i) {
      uint8_t* slot = changes.data() + i * stride;
      thread::translate_kevent_timer(slot, stride);
      int16_t filter = 0;
      std::memcpy(&filter, slot + 8, sizeof filter);
      if (trace_selected_image && ordinary && ordinary->queue)
        std::fprintf(stderr, "unrosetta2: queue change pid=%lu fd=%d filter=%d\n",
                     static_cast<unsigned long>(guest.pid), static_cast<int>(a[0]), filter);
      if (ordinary && ordinary->queue && !kevent_fd_filter(filter) &&
          filter != -10 /* USER */ && filter != -9 /* FS */ && filter != -7 /* TIMER */)
        retire_poll = true;
      if (!kevent_fd_filter(filter)) continue;
      uint64_t ident = 0;
      std::memcpy(&ident, slot, sizeof ident);
      if (kevent_id && (filter == -1 || filter == -2)) {
        uint16_t flags;
        uint64_t udata;
        std::memcpy(&flags, slot + 10, 2);
        std::memcpy(&udata, slot + 16, 8);
        const DispatchWatch watch{a[0], ident, udata, filter};
        // fd_closed has already removed this EV_DISPATCH2 knote. Acknowledge
        // its delayed delete without touching a newly reused descriptor.
        if ((flags & 0x186) == 0x186 && !(flags & 0x41) &&
            std::erase(closed_watches, watch)) {
          std::memmove(slot, slot + stride, (nchanges - i - 1) * stride);
          hargs[2] = --nchanges;
          --i;
          continue;
        }
        if ((flags & 0x180) == 0x180 && (flags & 3))
          watch_changes.emplace_back(watch, !(flags & 2));
      }
      const int host_fd = vfs->host_fd_of_guest(static_cast<int>(ident));
      if (host_fd < 0) return {.err = d::EBADF_};
      ident = static_cast<uint64_t>(host_fd);
      std::memcpy(slot, &ident, sizeof ident);
    }
    hargs[1] = reinterpret_cast<uint64_t>(changes.data());
  } else {
    hargs[1] = 0;
  }
  hargs[3] = nevents ? reinterpret_cast<uint64_t>(events.data()) : 0;
  uint64_t timeout_host[2]{};
  if (which == 363 && a[5]) {
    if (!copy_guest_in(guest, a[5], timeout_host, sizeof timeout_host))
      return {.err = d::EFAULT_};
    hargs[5] = reinterpret_cast<uint64_t>(timeout_host);
  } else if (which == 369 && a[6]) {
    if (!copy_guest_in(guest, a[6], timeout_host, sizeof timeout_host))
      return {.err = d::EFAULT_};
    hargs[6] = reinterpret_cast<uint64_t>(timeout_host);
  }
  std::vector<uint8_t> data_out;
  uint64_t data_available = 0;
  bool has_data_out = false;
  if (which == 374 && a[5] && a[6]) {
    if (!copy_guest_in(guest, a[6], &data_available, sizeof data_available))
      return {.err = d::EFAULT_};
    if (data_available > (64ULL << 20)) return {.err = d::EINVAL_};
    data_out.resize(static_cast<size_t>(data_available));
    if (data_available &&
        !copy_guest_in(guest, a[5], data_out.data(), data_out.size()))
      return {.err = d::EFAULT_};
    has_data_out = true;
    hargs[5] = data_out.empty() ? 0 : reinterpret_cast<uint64_t>(data_out.data());
    hargs[6] = reinterpret_cast<uint64_t>(&data_available);
  }
  // Ordinary USER/FS/TIMER and fd-based events have self-contained outputs.
  // Do not change shared queue state on an invalid fd or guest copy failure.
  if (retire_poll) ordinary->queue->eligible = false;
  // Apply a changelist exactly once with an immediate poll,
  // then retain a bounded continuation with validated buffer and queue identity.
  std::shared_ptr<thread::OrdinaryQueuePoll> ordinary_poll;
  uint64_t ordinary_deadline = 0, immediate_timeout[2]{};
  const bool ordinary_supported = ordinary && ordinary->queue && ordinary->queue->eligible &&
      g_services->thread_state && g_services->thread_state->scheduler.deferred_waits_enabled() &&
      nevents && (which == 363 || (which == 369 && a[5] == 0));
  if (ordinary_supported) {
    const bool timed = which == 363 ? a[5] != 0 : a[6] != 0;
    if (timed && (timeout_host[0] > static_cast<uint64_t>(INT64_MAX) / 1'000'000'000 ||
                  timeout_host[1] >= 1'000'000'000 ||
                  timeout_host[0] * 1'000'000'000 + timeout_host[1] > static_cast<uint64_t>(INT64_MAX)))
      return {.err = d::EINVAL_};
    if (!timed || timeout_host[0] || timeout_host[1]) {
      const uint64_t now = counter_ticks();
      if (timed) {
        const uint64_t duration = timeout_host[0] * kCounterHz +
            (timeout_host[1] * kCounterHz + 999'999'999) / 1'000'000'000;
        if (duration > UINT64_MAX - now) return {.err = d::EINVAL_};
        ordinary_deadline = now + duration;
      }
      // Shared engine returns at most 64 events. Capture every page backing
      // that output range; a remapped or revoked page cannot claim old results.
      struct OutputPage { uint64_t addr, length, epoch; };
      try {
        const size_t output_size = std::min(nevents, size_t{64}) * stride;
        std::vector<OutputPage> pages;
        if (a[3] > UINT64_MAX - output_size) return {.err = d::EFAULT_};
        for (uint64_t pos = a[3]; pos < a[3] + output_size;) {
          const uint64_t len = std::min(a[3] + output_size - pos,
                                       kPageSize - (pos % kPageSize));
          const uint64_t epoch = guest.wait_identity(pos, len, Write);
          if (!epoch) return {.err = d::EFAULT_};
          pages.push_back({pos, len, epoch});
          pos += len;
        }
        ordinary_poll = std::make_shared<thread::OrdinaryQueuePoll>();
        ordinary_poll->poll = [service = g_services, fd = static_cast<int>(a[0]), kq_host,
            queue = ordinary->queue, generation = ordinary->generation, which, stride,
            out = a[3], pages = std::move(pages),
            bytes = std::vector<uint8_t>(output_size)](Guest& guest) mutable
            -> std::optional<upstream::threads::UlockResult> {
          const auto* slot = service->queue_slot(fd);
          auto* vfs = service->bsd_service->vfs_for_exec();
          if (!slot || slot->queue != queue || slot->generation != generation || !vfs ||
              !vfs->is_kqueue(fd) || vfs->host_fd_of_guest(fd) != kq_host)
            return upstream::threads::UlockResult{d::EBADF_, 0};
          if (!queue->eligible) return upstream::threads::UlockResult{d::ENOTSUP_, 0};
          for (const auto& page : pages)
            if (guest.wait_identity(page.addr, page.length, Write) != page.epoch)
              return upstream::threads::UlockResult{d::EFAULT_, 0};
          const uint64_t timeout[2]{};
          uint64_t args[8]{static_cast<uint64_t>(kq_host), 0, 0,
              reinterpret_cast<uint64_t>(bytes.data()), bytes.size() / stride, 0, 0, 0};
          args[which == 363 ? 5 : 6] = reinterpret_cast<uint64_t>(timeout);
          idroid::trap::Ctx dummy{};
          contract::ArmGuestMemoryProvider arm_memory(guest);
          thread::ScopedKeventGuestReceive kevent_scope(
              arm_memory, reinterpret_cast<uint64_t>(bytes.data()),
              reinterpret_cast<uint64_t>(bytes.data() + bytes.size()));
          const auto result = idroid::kevent::kevent(dummy, which, args);
          if (result.err) return upstream::threads::UlockResult{result.err, 0};
          if (!result.v0) return std::nullopt;
          if (result.v0 > bytes.size() / stride)
            return upstream::threads::UlockResult{d::EFAULT_, 0};
          for (size_t i = 0; i < result.v0; ++i) {
            uint8_t* slot = bytes.data() + i * stride;
            int16_t filter;
            std::memcpy(&filter, slot + 8, sizeof filter);
            if (kevent_fd_filter(filter)) restore_event_fd(*vfs, slot);
          }
          if (!copy_guest_out(guest, out, bytes.data(), result.v0 * stride))
            return upstream::threads::UlockResult{d::EFAULT_, 0};
          return upstream::threads::UlockResult{0, result.v0};
        };
        // The scheduler can first observe timer readiness and the wait
        // deadline on the same tick. Drain once without replaying changes.
        if (timed) {
          ordinary_poll->on_timeout = [poll = ordinary_poll->poll](Guest& g) {
            return poll(g).value_or(upstream::threads::UlockResult{0, 0});
          };
        }
      } catch (const std::bad_alloc&) {
        return {.err = d::ENOMEM_};
      }
      hargs[which == 363 ? 5 : 6] = reinterpret_cast<uint64_t>(immediate_timeout);
    }
  }
  // Register SYNC_WAIT in ikernel before parking the virtual CPU. A later
  // SYNC_WAKE | EV_DELETE must find this exact knote, including on worker return.
  auto sync = thread::workloop_sync(g_services->thread_state->scheduler);
  idroid::trap::Ctx dummy{};
  contract::ArmGuestMemoryProvider arm_memory(guest);
  idroid::ipc::TranslatedKeventReceive kevent_receive{&arm_memory, 0, 0};
  if (has_data_out && !data_out.empty()) {
    kevent_receive.host_data_begin = reinterpret_cast<uint64_t>(data_out.data());
    kevent_receive.host_data_end = kevent_receive.host_data_begin + data_out.size();
  }
  const idroid::ipc::TranslatedKeventReceive* previous_receive =
      idroid::ipc::set_translated_kevent_receive(&kevent_receive);
  const idroid::ScopedTranslatedThread binding(guest.thread);
  const idroid::trap::Sys result =
      idroid::kevent::kevent(dummy, which, hargs, kevent_id ? &sync : nullptr);
  idroid::ipc::set_translated_kevent_receive(previous_receive);
  if (kevent_id && (trace_selected_image || std::getenv("UNROSETTA2_TRACE_SYSCALLS") ||
                    trace_pid_enabled(guest.pid)))
    std::fprintf(stderr, "unrosetta2: kevent_id ret id=%#llx err=%d v0=%llu\n",
                 static_cast<unsigned long long>(a[0]), result.err,
                 static_cast<unsigned long long>(result.v0));
  if (result.err) return {.err = result.err, .v0 = result.v0, .v1 = result.v1};
  if (!result.v0) {
    for (const auto& [watch, add] : watch_changes) {
      std::erase(live_watches, watch);
      std::erase(closed_watches, watch);
      if (add) live_watches.push_back(watch);
    }
  }
  if (workloop_thread_request && g_services && g_services->thread_state) {
    thread::sync_workloop_mirrors(guest);
    constexpr size_t kWqEventListLen = 16;
    constexpr size_t kWqEventSize = 72;
    constexpr size_t kWqDataSize = 32 * 1024;
    // workloop_collect writes the kqueue id at list-8; reserve that prefix.
    std::vector<uint8_t> wl_events(kWqEventListLen * kWqEventSize + 8);
    uint8_t* wl_list = wl_events.data() + 8;
    std::vector<uint8_t> wl_data(kWqDataSize);
    uint64_t wl_left = 0;
    int n = 0;
    {
      contract::ArmGuestMemoryProvider arm_memory(guest);
      thread::ScopedKeventGuestReceive kevent_scope(
          arm_memory, reinterpret_cast<uint64_t>(wl_data.data()),
          reinterpret_cast<uint64_t>(wl_data.data() + wl_data.size()));
      n = idroid::kevent::workloop_collect(
          a[0], 0, 0, reinterpret_cast<uint64_t>(wl_list),
          reinterpret_cast<uint64_t>(wl_data.data()), kWqDataSize, &wl_left, false, 1);
    }
    if (std::getenv("UNROSETTA2_TRACE_WORKLOOP")) {
      std::fprintf(stderr, "unrosetta2: wl-request pid=%d id=%#llx n=%d\n", guest.pid,
                   static_cast<unsigned long long>(a[0]), n);
      for (int ei = 0; ei < n && ei < 4; ++ei) {
        const uint8_t* slot = wl_list + static_cast<size_t>(ei) * 72;
        uint64_t ident = 0, udata = 0;
        int16_t filter = 0;
        uint32_t fflags = 0;
        std::memcpy(&ident, slot, 8);
        std::memcpy(&filter, slot + 8, 2);
        std::memcpy(&udata, slot + 16, 8);
        std::memcpy(&fflags, slot + 24, 4);
        std::fprintf(stderr, "unrosetta2: wl-event pid=%d id=%#llx [%d] ident=%#llx filter=%d fflags=%#x udata=%#llx\n",
                     guest.pid, static_cast<unsigned long long>(a[0]), ei,
                     static_cast<unsigned long long>(ident), filter, fflags,
                     static_cast<unsigned long long>(udata));
      }
    }
    if (n > 0) {
      const thread::Result spawned = thread::spawn_workloop_worker(
          guest, *g_services->thread_state, a[0], workloop_request_qos,
          wl_list, static_cast<size_t>(n), wl_data.data(), kWqDataSize,
          static_cast<size_t>(wl_left), false, 1);
      if (spawned.err)
        std::fprintf(stderr, "unrosetta2: workloop worker spawn failed: errno=%d n=%d\n",
                     spawned.err, n);
      else if (std::getenv("UNROSETTA2_TRACE_WORKLOOP"))
        std::fprintf(stderr, "unrosetta2: wl-spawn pid=%d id=%#llx n=%d\n", guest.pid,
                     static_cast<unsigned long long>(a[0]), n);
    }
  }
  const size_t nout = static_cast<size_t>(result.v0);
  if (nout > 0 && nout <= nevents) {
    if (kevent_id && (trace_selected_image || std::getenv("UNROSETTA2_TRACE_SYSCALLS") ||
                      trace_pid_enabled(guest.pid))) {
      for (size_t i = 0; i < nout && i < 8; ++i) {
        uint8_t* slot = events.data() + i * stride;
        uint64_t ident = 0, udata = 0, ext0 = 0, ext1 = 0;
        int16_t filter = 0;
        uint16_t flags = 0;
        uint32_t fflags = 0;
        int64_t data = 0;
        std::memcpy(&ident, slot, 8);
        std::memcpy(&filter, slot + 8, 2);
        std::memcpy(&flags, slot + 10, 2);
        std::memcpy(&udata, slot + 16, 8);
        std::memcpy(&fflags, slot + 24, 4);
        std::memcpy(&data, slot + 32, 8);
        std::memcpy(&ext0, slot + 40, 8);
        std::memcpy(&ext1, slot + 48, 8);
        std::fprintf(stderr,
                     "unrosetta2: kevent_id out[%zu] ident=%#llx filter=%d flags=%#x udata=%#llx "
                     "fflags=%#x data=%lld ext=%#llx/%#llx\n",
                     i, static_cast<unsigned long long>(ident), filter, flags,
                     static_cast<unsigned long long>(udata), fflags,
                     static_cast<long long>(data), static_cast<unsigned long long>(ext0),
                     static_cast<unsigned long long>(ext1));
      }
    }
    for (size_t i = 0; i < nout; ++i) {
      uint8_t* slot = events.data() + i * stride;
      int16_t filter = 0;
      std::memcpy(&filter, slot + 8, sizeof filter);
      if (!kevent_fd_filter(filter)) {
        // EVFILT_MACHPORT stack-data events report the message location in the
        // host data_out vector. Translate it back to the guest's data buffer.
        if (filter == -8 /* EVFILT_MACHPORT */ && which == 374 && has_data_out &&
            !data_out.empty()) {
          const uint64_t host_begin = reinterpret_cast<uint64_t>(data_out.data());
          const uint64_t host_end = host_begin + data_out.size();
          uint64_t ext0 = 0;
          std::memcpy(&ext0, slot + 40, sizeof ext0);
          if (ext0 >= host_begin && ext0 < host_end) {
            const uint64_t guest_ext0 = a[5] + (ext0 - host_begin);
            std::memcpy(slot + 40, &guest_ext0, sizeof guest_ext0);
          }
        }
        continue;
      }
      restore_event_fd(*vfs, slot);
    }
    if (!copy_guest_out(guest, a[3], events.data(), nout * stride))
      return {.err = d::EFAULT_};
  }
  if (has_data_out) {
    if (!copy_guest_out(guest, a[6], &data_available, sizeof data_available))
      return {.err = d::EFAULT_};
    if (!data_out.empty() && !copy_guest_out(guest, a[5], data_out.data(), data_out.size()))
      return {.err = d::EFAULT_};
  }
  if (ordinary_poll && !result.v0) {
    const auto& state = *g_services->thread_state;
    g_services->deferred_wait = thread::DeferredWait{
        {state.thread_port, state.tid, thread::kOrdinaryQueueDomain},
        ordinary_deadline, {}, std::move(ordinary_poll)};
  }
  if (!result.v0 && sync.wait_ident)
    g_services->deferred_wait = thread::DeferredWait{
        {a[0], sync.wait_ident, thread::kWorkloopSyncDomain}, 0, {}};
  return {.v0 = result.v0, .v1 = result.v1};
}

int copy_guest_string_array(Guest& guest, uint64_t address,
                            std::vector<std::string>& out) {
  out.clear();
  if (!address) return 0;
  constexpr size_t kMaxArgs = 65536;
  constexpr size_t kMaxBytes = 256 * 1024;
  constexpr int kE2Big = 7;  // Darwin E2BIG
  size_t total = 0;
  for (size_t i = 0; i < kMaxArgs; ++i) {
    uint64_t pointer = 0;
    if (i > (UINT64_MAX - address) / sizeof pointer ||
        !copy_guest_in(guest, address + i * sizeof pointer, &pointer, sizeof pointer))
      return d::EFAULT_;
    if (!pointer) return 0;
    std::string value;
    switch (api::copy_guest_string(guest_memory_view(guest), pointer, kMaxBytes, value)) {
      case api::GuestStringStatus::ok: break;
      case api::GuestStringStatus::fault: return d::EFAULT_;
      case api::GuestStringStatus::too_long: return kE2Big;
    }
    total += value.size() + 1;
    if (total > kMaxBytes) return kE2Big;
    out.push_back(std::move(value));
  }
  return kE2Big;
}

// Cider's process layer hosts one guest process per host process and shares
// its kernel tables in shm. A host fork therefore preserves the whole guest
// memory image, including the ARM64e Guest mappings, while Cider sets up the
// child's task and process slots. Rebind the ARM64e runtime's per-process
// bookkeeping when the child resumes at the syscall return.
void rebind_child_after_fork(Guest& guest, int child_pid) {
#ifdef CIDER_UNROSETTA2_PROFILE
  profile::after_fork();
#endif
  // proc::fork switched IPC spaces and allocated a thread right for
  // the bound caller. Never reuse a numeric port from the parent task.
  const int child_task = idroid::proc::task_of_pid(child_pid);
  g_services->forked_child = true;
  if (std::getenv("UNROSETTA2_TRACE_SPECIAL_REPLY")) {
    uint32_t bp = 0;
    const int bkr = child_task >= 0 ? idroid::ipc::special_port_get(child_task, 4, &bp) : -1;
    std::fprintf(stderr, "unrosetta2: child-bootstrap pid=%d task=%d kr=%d name=%#x\n",
                 child_pid, child_task, bkr, bp);
  }
  auto& process = *g_services->process;
  process.pid = child_pid;
  process.main_exited = false;
  process.exit_via_runtime = false;
  process.exit_status = 0;
  guest.pid = static_cast<uint64_t>(child_pid);
  if (idroid::ThreadHost* thread = guest.thread) {
    thread->host_tid = static_cast<int32_t>(::gettid());
    if (!thread->thread_port)
      thread->thread_port = idroid::ipc::kobject_port(idroid::mig::Kobj::kThread, 0);
    thread->thread_port_key =
        idroid::ipc::kobject_key(thread->thread_port, idroid::mig::Kobj::kThread);
    thread->reply_port = 0;
    thread->guest_tid = static_cast<uint64_t>(child_pid);
    thread->tsd = guest.tsd;
    process.main_thread_port = thread->thread_port;
    if (g_services->thread_state) {
      g_services->thread_state->thread_port = thread->thread_port;
      g_services->thread_state->tid = static_cast<uint64_t>(child_pid);
    }
    if (g_services->mach_state) {
      g_services->mach_state->thread_port = thread->thread_port;
      g_services->mach_state->task_port = idroid::ipc::kTaskName;
      g_services->mach_state->host_port = idroid::ipc::kHostName;
    }
  }
  if (g_services->thread_state) g_services->thread_state->pid = child_pid;
  live_watches.clear();
  closed_watches.clear();
  // proc::fork already dropped the child's inherited kevent registrations.
  g_workloop_ids.clear();
  thread::reset_workloop_mirrors();
  g_services->queue_reset();
  if (auto* service = g_services->bsd_service) {
    service->vfs_for_exec()->forget_reset_kqueues();
    service->vfs_for_exec()->close_on_fork();
    service->set_pid(child_pid);
  }
}

// The child must drop inherited surface aliases and GPU window receipts
// against the copied address space, before resuming or installing a new one.
Sys fork_guest(Guest& guest) {
  const idroid::ScopedTranslatedThread binding(guest.thread);
  contract::ArmGuestMemoryProvider memory(guest);
  api::ScopedGuestMemoryProvider scope(memory);
  return idroid::proc::fork();
}

void retire_gpu_client() {
  if (!idroid::gpu::has_host()) return;
  idroid::gpu::reset();  // shuts down in-flight sockets before joining readers
  devices::display::g_gpu_wait.stop();
  idroid::iosurface::reset();
}

bsd::Result fork_call(Guest& guest) {
  if (!g_services || !g_services->process) return {.err = d::ENOSYS_};
  const idroid::trap::Sys fork = fork_guest(guest);
  if (fork.err) return {.err = fork.err};
  if (fork.v1 == 0) return {.v0 = fork.v0};  // parent gets child guest pid
  rebind_child_after_fork(guest, static_cast<int>(fork.v0));
  // XNU arm64 thread_set_child returns (child pid, 1). It is libsystem,
  // not the syscall, that converts the child's return value to zero.
  return {.v0 = fork.v0, .v1 = 1};
}

bsd::Result wait4_call(Guest& guest, const uint64_t* a) {
  if (!g_services || !g_services->process) return {.err = d::ENOSYS_};
  alignas(8) uint8_t rusage_bytes[144]{};
  int32_t status = 0;
  uint64_t hargs[4] = {a[0], 0, a[2], 0};
  if (a[1]) {
    if (!guest_range_ok(guest, a[1], sizeof status, Write))
      return {.err = d::EFAULT_};
    hargs[1] = reinterpret_cast<uint64_t>(&status);
  }
  if (a[3]) {
    if (!guest_range_ok(guest, a[3], sizeof rusage_bytes, Write))
      return {.err = d::EFAULT_};
    hargs[3] = reinterpret_cast<uint64_t>(rusage_bytes);
  }
  ucontext_t host{};
  idroid::trap::Ctx context{&host, guest.thread};
  const idroid::trap::Sys result = idroid::proc::wait4(context, hargs);
  if (result.err) return {.err = result.err};
  // WNOHANG with no collected child returns 0 without writing status/rusage;
  // preserve the caller's buffers exactly as XNU does.
  if (result.v0 > 0) {
    if (a[1] && !copy_guest_out(guest, a[1], &status, sizeof status))
      return {.err = d::EFAULT_};
    if (a[3] && !copy_guest_out(guest, a[3], rusage_bytes, sizeof rusage_bytes))
      return {.err = d::EFAULT_};
  }
  return {.v0 = result.v0, .v1 = result.v1};
}

bsd::Result exec_call(Guest& guest, const uint64_t* args);
bsd::Result posix_spawn_call(Guest& guest, const uint64_t* args);
bool scheduler_requested();
bool poll_idle_workloops(Guest& guest, thread::State& state, bool first_poll) {
  const auto named_pending = idroid::kevent::idle_workloops_pending();
  // Process-wide events are independent of named workloops. At idle no
  // runnable worker can be draining the manager queue.
  for (bool manager : {true, false}) {
    if (!idroid::kevent::workq_pending(manager)) continue;
    std::vector<uint8_t> events(16 * 72), data(32 * 1024);
    uint64_t left = 0;
    int n = 0;
    {
      contract::ArmGuestMemoryProvider arm_memory(guest);
      thread::ScopedKeventGuestReceive kevent_scope(
          arm_memory, reinterpret_cast<uint64_t>(data.data()),
          reinterpret_cast<uint64_t>(data.data() + data.size()));
      n = idroid::kevent::workq_collect(
          0, 0, reinterpret_cast<uint64_t>(events.data()),
          reinterpret_cast<uint64_t>(data.data()), data.size(), &left, manager);
    }
    if (n <= 0) continue;
    const auto worker = thread::spawn_workloop_worker(
        guest, state, 0, manager ? 0x02000000u : 0x800u, events.data(),
        static_cast<size_t>(n), data.data(), data.size(), left, true, 0, false, manager);
    if (!worker.err) return true;
    std::fprintf(stderr, "unrosetta2: workqueue worker failed: errno=%d\n", worker.err);
  }
  // Publish drain locks on entry to idle. The watchdog checks a lock only
  // for a ready queue. Refresh again before every collection, including
  // events that arrived while parked, since the word may be shared.
  if (g_workloop_ids.empty() || (!first_poll && !named_pending)) return false;
  thread::sync_workloop_mirrors(guest);
  if (!named_pending) return false;
  constexpr size_t kWqEventListLen = 16;
  constexpr size_t kWqEventSize = 72;
  constexpr size_t kWqDataSize = 32 * 1024;
  for (const uint64_t id : g_workloop_ids) {
    // Preserve dispatch order. Activations after the snapshot wake the
    // next idle pass through the existing workqueue notification.
    if (!id || !named_pending.may_have_work(id)) continue;
    std::vector<uint8_t> wl_events(kWqEventListLen * kWqEventSize + 8);
    uint8_t* wl_list = wl_events.data() + 8;
    std::vector<uint8_t> wl_data(kWqDataSize);
    uint64_t wl_left = 0;
    int n = 0;
    {
      contract::ArmGuestMemoryProvider arm_memory(guest);
      thread::ScopedKeventGuestReceive kevent_scope(
          arm_memory, reinterpret_cast<uint64_t>(wl_data.data()),
          reinterpret_cast<uint64_t>(wl_data.data() + wl_data.size()));
      n = idroid::kevent::workloop_collect(
          id, 0, 0, reinterpret_cast<uint64_t>(wl_list),
          reinterpret_cast<uint64_t>(wl_data.data()), kWqDataSize, &wl_left, false, 1);
    }
    if (n > 0 && std::getenv("UNROSETTA2_TRACE_WORKLOOP")) {
      std::fprintf(stderr, "unrosetta2: wl-idle-poll pid=%d id=%#llx n=%d left=%llu\n", guest.pid,
                   static_cast<unsigned long long>(id), n,
                   static_cast<unsigned long long>(wl_left));
      for (int ei = 0; ei < n && ei < 4; ++ei) {
        const uint8_t* slot = wl_list + static_cast<size_t>(ei) * 72;
        uint64_t ident = 0, udata = 0, data = 0, ext0 = 0, ext1 = 0;
        int16_t filter = 0;
        uint16_t flags = 0;
        uint32_t fflags = 0;
        std::memcpy(&ident, slot, 8);
        std::memcpy(&filter, slot + 8, 2);
        std::memcpy(&flags, slot + 10, 2);
        std::memcpy(&udata, slot + 16, 8);
        std::memcpy(&fflags, slot + 24, 4);
        std::memcpy(&data, slot + 32, 8);
        std::memcpy(&ext0, slot + 40, 8);
        std::memcpy(&ext1, slot + 48, 8);
        std::fprintf(stderr,
                     "unrosetta2: wl-idle-event pid=%d id=%#llx [%d] ident=%#llx filter=%d flags=%#x "
                     "fflags=%#x udata=%#llx data=%#llx ext=%#llx/%#llx\n",
                     guest.pid, static_cast<unsigned long long>(id), ei,
                     static_cast<unsigned long long>(ident), filter, flags, fflags,
                     static_cast<unsigned long long>(udata), static_cast<unsigned long long>(data),
                     static_cast<unsigned long long>(ext0), static_cast<unsigned long long>(ext1));
      }
    }
    if (n <= 0) {
      if (guest.pid == 53 && std::getenv("UNROSETTA2_TRACE_WLSTATE")) {
        uint32_t owner = 0, servicer = 0; int servicing = 0, requested = 0; uint16_t ah = 0;
        idroid::kevent::debug_workloop_state(id, &owner, &servicer, &servicing, &requested, &ah);
        if (owner) {
          int st = -1, dom = -1; uint64_t tid = 0, wa = 0, we = 0;
          state.scheduler.debug_thread(owner, &st, &dom, &tid, &wa, &we);
          std::fprintf(stderr, "wlowner pid=53 id=%#llx owner=%#x st=%d dom=%d wa=%#llx we=%#llx ah=%u\n",
                       (unsigned long long)id, owner, st, dom,
                       (unsigned long long)wa, (unsigned long long)we, ah);
        }
      }
      continue;
    }
    const thread::Result spawned = thread::spawn_workloop_worker(
        guest, state, id, 0, wl_list, static_cast<size_t>(n), wl_data.data(),
        kWqDataSize, static_cast<size_t>(wl_left), true, 1);
    if (!spawned.err) {
      if (std::getenv("UNROSETTA2_TRACE_SYSCALLS") || std::getenv("UNROSETTA2_TRACE_WORKLOOP"))
        std::fprintf(stderr, "unrosetta2: idle workloop wake id=%#llx n=%d\n",
                     static_cast<unsigned long long>(id), n);
      return true;
    }
  }
  return false;
}

int pack_root_volume_attrs(const bsd::AttrList& attrs, uint64_t options,
                           uint8_t* out, size_t cap, size_t* written) {
  static constexpr volume::Uuid kUuid{{
      0x6b, 0x1e, 0x0c, 0x2a, 0x3d, 0x4f, 0x8f, 0x5b,
      0x8c, 0x6d, 0x7e, 0x8f, 0x9a, 0x0b, 0x1c, 0x2d}};
  static constexpr volume::Geometry kGeometry{
      8ull << 30, 4ull << 30, 4ull << 30, 4096, 4096, 4096};
  static constexpr char kName[] = "Cider";
  volume::RootVolumeSnapshot snapshot;
   snapshot.uuid = volume::VirtualVolumeUuid{kUuid};
   snapshot.geometry = kGeometry;
   snapshot.name = std::string_view(kName, sizeof(kName) - 1);
   snapshot.sealed = true;
  volume::Record record;
  const int err = volume::pack_resolved_root(attrs, options, cap, snapshot, record);
  if (err) return err;
  if (record.written) {
    if (!out || record.written > cap) return d::EFAULT_;
    std::memcpy(out, record.bytes.data(), record.written);
  }
  *written = record.written;
  return 0;
}

int run_machine(std::unique_ptr<Guest> guest, RuntimeServices& services,
                ProcessContext& process, idroid::ThreadHost* main_host,
                bool enable_scheduler);

template <typename Fn>
bsd::Result call_sysctl(Guest& guest, uint64_t oldp_addr, uint64_t oldlenp_addr,
                        uint64_t newp_addr, uint64_t newlen, Fn&& fn, size_t max_reply = SIZE_MAX) {
  size_t oldlen = 0;
  const bool has_oldlen = oldlenp_addr != 0;
  if (oldp_addr && has_oldlen && !copy_guest_in(guest, oldlenp_addr, &oldlen, sizeof oldlen))
    return {.err = d::EFAULT_};
  // Bound process replies by the guest table even for a larger offered range.
  oldlen = std::min(oldlen, max_reply);
  if (oldlen > (1u << 20)) return {.err = d::ENOMEM_};
  uint8_t record[darwin_info::kKinfoProcSize];
  std::unique_ptr<uint8_t[]> large;
  if (oldlen > sizeof record) large = std::make_unique_for_overwrite<uint8_t[]>(oldlen);
  void* oldp_host = oldp_addr ? (large ? large.get() : record) : nullptr;
  if (newp_addr && newlen && !guest_range_ok(guest, newp_addr, newlen, Read))
    return {.err = d::EFAULT_};
  const void* newp_host = newp_addr ? reinterpret_cast<const void*>(1) : nullptr;
  const int err = fn(oldp_host, has_oldlen ? &oldlen : nullptr, newp_host, newlen);
  if (err && err != d::ENOMEM_) return {.err = err};
  if (!err && oldp_addr && oldlen && !copy_guest_out(guest, oldp_addr, oldp_host, oldlen))
    return {.err = d::EFAULT_};
  if (has_oldlen && !copy_guest_out(guest, oldlenp_addr, &oldlen, sizeof oldlen))
    return {.err = d::EFAULT_};
  return {.err = err};
}

// x86Sim 30b7e3bc services/prefetch.rs records mapped files in first-touch
// order. Our private snapshots are anonymous by then, so ask the VFS while
// the guest descriptor still names the source. No guest buffer is inspected.
void record_resource_mapping(const uint64_t* args) {
  static const bool enabled = [] {
    const char* value = std::getenv("CIDER_ARM64_RECORD_RESOURCES");
    return value && !std::strcmp(value, "1");
  }();
  if (!enabled || args[5] || args[2] != Read || !args[1] || args[1] > (1u << 20) ||
      (args[3] & idroid::darwin::MAP_ANON_)) return;
  auto* vfs = g_services && g_services->bsd_service
                  ? g_services->bsd_service->vfs_for_exec() : nullptr;
  const int fd = vfs ? vfs->host_fd_of_guest(static_cast<int>(args[4])) : -1;
  const char* root = std::getenv("CIDER_ARM64E_OVERLAY");
  if (fd < 0 || !root || *root != '/') return;
  struct stat st{};
  if (::fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      uint64_t(st.st_size) > args[1]) return;
  char link[64], path[4096];
  std::snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
  const auto n = ::readlink(link, path, sizeof path);
  if (n <= 0 || n >= ssize_t(sizeof path)) return;
  std::string_view name(path, n);
  if (!name.starts_with(root)) return;
  name.remove_prefix(std::strlen(root));
  if (!name.starts_with("/System/") || name.size() > 1024 ||
      name.find("/Resources/") == std::string_view::npos ||
      std::any_of(name.begin(), name.end(), [](unsigned char c) { return c < 32 || c == 127; }))
    return;
  name.remove_prefix(1);
  std::fprintf(stderr, "resource-v1 %ld %.*s\n", st.st_size, int(name.size()), name.data());
}

bsd::Result shared_file_mmap(Guest& guest, const uint64_t* a) {
  namespace d = idroid::darwin;
  namespace api = cider::api;
  const uint64_t len = a[1];
  const uint32_t protection = static_cast<uint32_t>(a[2]);
  const uint32_t flags = static_cast<uint32_t>(a[3]);
  const int fd = static_cast<int>(a[4]);
  const uint64_t offset = a[5];
  if (!len || (protection & ~uint32_t{7}) || offset > uint64_t(INT64_MAX) ||
      (offset & (kPageSize - 1))) return {.err = d::EINVAL_};
  if (offset || (flags & d::MAP_FIXED_)) return {.err = d::ENOTSUP_};
  if (len > api::HostOwnedSharedBuffer::kMaxReadOnlyFileBytes) return {.err = d::ENOTSUP_};
  const uint64_t map_len = (len + kPageSize - 1) & ~(kPageSize - 1);
  if (map_len > api::HostOwnedSharedBuffer::kMaxReadOnlyFileBytes) return {.err = d::ENOTSUP_};
  auto* vfs = g_services && g_services->bsd_service
                  ? g_services->bsd_service->vfs_for_exec() : nullptr;
  if (!vfs) return {.err = d::ENODEV_};
  const int host = vfs->host_fd_of_guest(fd);
  if (host < 0) return {.err = d::EBADF_};
  struct stat st{};
  if (::fstat(host, &st) != 0) return {.err = errno ? errno : d::EIO_};
  if (!S_ISREG(st.st_mode)) return {.err = d::ENODEV_};
  if (st.st_size <= 0) return {.err = d::ENOTSUP_};
  const uint64_t file_size = static_cast<uint64_t>(st.st_size);
  if (file_size < map_len && map_len - file_size >= kPageSize)
    return {.err = d::ENOTSUP_};
  std::unique_ptr<api::HostOwnedSharedBuffer> backing;
  api::VmError error{};
  auto status = api::HostOwnedSharedBuffer::create_from_file(
      host, static_cast<size_t>(map_len), backing, error);
  if (status != api::VmStatus::ok)
    return {.err = status == api::VmStatus::permission_denied ? d::EACCES_
                       : status == api::VmStatus::out_of_memory ? d::ENOMEM_
                       : status == api::VmStatus::invalid_argument ||
                                 status == api::VmStatus::misaligned
                             ? d::EINVAL_
                             : (error.host_errno ? error.host_errno : d::EIO_)};
  uint64_t address = 0;
  status = guest.map_host_shared(
      *backing, a[0], static_cast<api::MemoryProtection>(protection), false,
      address, error);
  if (status != api::VmStatus::ok)
    return {.err = status == api::VmStatus::permission_denied ? d::EACCES_
                       : status == api::VmStatus::out_of_memory ? d::ENOMEM_
                       : (error.host_errno ? error.host_errno : d::EINVAL_)};
  return {.v0 = address};
}

// macOS 27 libsystem_sandbox uses one 64-bit slot per argument, not a packed
// audit_token_t. sandbox_proc_getprofilename/getcontainer (0x33) put 0/1 in
// slot 0, widen token words 5 and 7, and pass a buffer and a size_t * whose
// value is copied back even on failure. secinitd compares length - 1 bytes:
// the returned count includes the NUL. Call 4 instead passes capacity by value.
bool sandbox_audit_target(uint64_t pid, uint64_t version) {
  if (!pid || pid > INT32_MAX) return false;
  const uint32_t generation = idroid::proc::generation_of_pid(static_cast<int32_t>(pid));
  // TASK_AUDIT_TOKEN and Mach trailers use idversion 1. Tokens returned by
  // responsibility queries may instead carry the process incarnation.
  return generation && (version == 1 || version == generation);
}

void record_sandbox_image(const std::string& path) {
  char canonical[idroid::path::kMax];
  idroid::proc::record_exec_image(path.c_str(), canonical, sizeof canonical);
  idroid::sandbox::on_exec(canonical);
}

bool sandbox_profile_name(int32_t pid, char* name, size_t capacity) {
  // The shared process table records application of a profile, not a name
  // for arbitrary compiled bytecode. Only return an actual named profile;
  // neither the executable's basename nor an app container ID is one.
  char path[idroid::path::kMax];
  if (!idroid::proc::sandboxed(pid) || !idroid::proc::path_of(pid, path, sizeof path) ||
      !path[0]) return false;
  for (const char* key : {"com.apple.private.sandbox.profile", "seatbelt-profiles"}) {
    if (idroid::trap::entitlement_strings(path, key, name, capacity) && name[0]) return true;
  }
  return false;
}

// proc::set_container stores at most 511 bytes plus NUL. Reject a longer
// assignment instead of silently granting access to a truncated path.
constexpr size_t kContainerCapacity = 512;

int sandbox_container_call(Guest& guest, uint32_t call, uint64_t arg) {
  if (call == 0x42) {
    struct { uint64_t pid, version, path; } set;
    if (!copy_guest_in(guest, arg, &set, sizeof set)) return d::EFAULT_;
    if (!idroid::sandbox::caller_may_manage_containers()) return d::EPERM_;
    if (!set.path) return d::EINVAL_;
    std::string path;
    if (int e = copy_guest_cstring(guest, set.path, path)) return e;
    if (path.empty() || path.front() != '/') return d::EINVAL_;
    if (path.size() >= kContainerCapacity) return d::ENAMETOOLONG_;
    if (!sandbox_audit_target(set.pid, set.version) ||
        !idroid::proc::set_container(static_cast<int32_t>(set.pid), path.c_str()))
      return d::ESRCH_;
    return 0;
  }

  uint64_t pid, version, buffer, capacity, size_ptr = 0;
  bool profile = false;
  if (call == 4) {
    struct { uint64_t pid, version, buffer, capacity, audit; } get;
    if (!copy_guest_in(guest, arg, &get, sizeof get)) return d::EFAULT_;
    if (get.audit > 1) return d::EINVAL_;
    pid = get.pid;
    version = get.version;
    buffer = get.buffer;
    capacity = get.capacity;
    if (get.audit) {
      if (!sandbox_audit_target(pid, version)) return d::ESRCH_;
    } else {
      if (!pid) pid = guest.pid;
      if (pid > INT32_MAX || !idroid::proc::generation_of_pid(static_cast<int32_t>(pid)))
        return d::ESRCH_;
    }
  } else {
    struct { uint64_t selector, pid, version, buffer, size_ptr; } get;
    if (!copy_guest_in(guest, arg, &get, sizeof get)) return d::EFAULT_;
    if (get.selector > 1) return d::EINVAL_;
    profile = get.selector == 0;
    pid = get.pid;
    version = get.version;
    if (!sandbox_audit_target(pid, version)) return d::ESRCH_;
    buffer = get.buffer;
    size_ptr = get.size_ptr;
    if (!copy_guest_in(guest, size_ptr, &capacity, sizeof capacity) ||
        !guest_range_ok(guest, size_ptr, sizeof capacity, Write)) return d::EFAULT_;
  }
  if (capacity && !guest_range_ok(guest, buffer, capacity, Write)) return d::EFAULT_;
  const int32_t target = static_cast<int32_t>(pid);
  char value[kContainerCapacity];
  const bool found = profile ? sandbox_profile_name(target, value, sizeof value)
                             : idroid::proc::container_of_pid(target, value, sizeof value);
  if (call == 0x33 && std::getenv("UNROSETTA2_TRACE_SPECIAL_REPLY"))
    std::fprintf(stderr, "sandbox-proc pid=%lu target=%d version=%lu %s=%s capacity=%lu\n",
                 guest.pid, target, version, profile ? "profile" : "container",
                 found ? value : "<none>", capacity);
  if (!found) return profile ? d::ENOENT_ : d::ENOTSUP_;
  const uint64_t need = std::strlen(value) + 1;
  if (size_ptr && !copy_guest_out(guest, size_ptr, &need, sizeof need)) return d::EFAULT_;
  if (capacity < need) return size_ptr ? d::ERANGE_ : d::ENOMEM_;
  return copy_guest_out(guest, buffer, value, need) ? 0 : d::EFAULT_;
}

// App-container privacy registration belongs to the directory, not the open
// descriptor or the process that registered it. Keep it in the boot's shared
// arena: the firmware may be read-only, and a guest-writable xattr would not
// be an authoritative registration. This is distinct from assigning a PID's
// container, which may happen later when it consumes the secinitd extension.
struct ProtectedContainers {
  struct Entry {
    dev_t device;
    ino_t inode;
    Entry* next;
  };
  idroid::shm::Lock lock;
  Entry* head;

  int apply(const struct stat& st, uint32_t call, uint8_t& flags) {
    idroid::shm::Hold hold(lock);
    Entry** link = &head;
    while (*link && ((*link)->device != st.st_dev || (*link)->inode != st.st_ino))
      link = &(*link)->next;
    if (call == 0x4b && !*link) {
      auto* entry = idroid::shm::make<Entry>();
      *entry = {st.st_dev, st.st_ino, nullptr};
      *link = entry;
    } else if (call == 0x4c) {
      auto* entry = *link;
      if (!entry) return d::ENOENT_;
      *link = entry->next;
      idroid::shm::free(entry);
    }
    // _sandbox_check_protected_app_container unpacks bits 0 and 1 from
    // one byte. Report the registration only; no additional protection.
    flags = *link && call != 0x4c ? 1 : 0;
    return 0;
  }
};
ProtectedContainers* protected_containers;

// rootless_mkdir_nounlink uses Sandbox calls 0x105 and 0x108 with the same
// two-word request: a sign-extended fd followed by a pointer to the storage
// class string. The overlay cannot persist APFS's com.apple.rootless xattr,
// so retain the class by vnode identity for the paired set/check operations.
constexpr size_t kStorageClassCapacity = 256;
struct RootlessStorageClasses {
  struct Entry {
    dev_t device;
    ino_t inode;
    char value[kStorageClassCapacity];
    Entry* next;
  };
  idroid::shm::Lock lock;
  Entry* head;

  int set(const struct stat& st, std::string_view value) {
    if (value.size() >= kStorageClassCapacity) return d::ENAMETOOLONG_;
    idroid::shm::Hold hold(lock);
    Entry* entry = head;
    while (entry && (entry->device != st.st_dev || entry->inode != st.st_ino))
      entry = entry->next;
    if (!entry) {
      entry = idroid::shm::make<Entry>();
      if (!entry) return d::ENOMEM_;
      entry->device = st.st_dev;
      entry->inode = st.st_ino;
      entry->next = head;
      head = entry;
    }
    std::memcpy(entry->value, value.data(), value.size());
    entry->value[value.size()] = '\0';
    return 0;
  }

  int check(const struct stat& st, std::string_view value) {
    idroid::shm::Hold hold(lock);
    for (Entry* entry = head; entry; entry = entry->next) {
      if (entry->device != st.st_dev || entry->inode != st.st_ino) continue;
      return std::string_view(entry->value) == value ? 0 : d::EPERM_;
    }
    return d::ENOATTR_;
  }
};
RootlessStorageClasses* rootless_storage_classes;

int sandbox_storage_class_call(Guest& guest, uint32_t call, uint64_t arg) {
  // libsystem_sandbox's rootless_set_storage_class and
  // rootless_mkdir_nounlink both pass { int64_t fd, const char* class }.
  // The wrapper sign-extends the fd before storing it in the request.
  struct { int64_t fd; uint64_t class_ptr; } request{};
  if (!copy_guest_in(guest, arg, &request, sizeof request)) return d::EFAULT_;
  if (!request.class_ptr) return d::EINVAL_;
  if (request.fd < 0 || request.fd > INT32_MAX) return d::EBADF_;
  std::string storage_class;
  if (int e = copy_guest_cstring(guest, request.class_ptr, storage_class)) return e;
  if (storage_class.empty()) return d::EINVAL_;
  if (storage_class.size() >= kStorageClassCapacity) return d::ENAMETOOLONG_;
  auto* vfs = g_services && g_services->bsd_service ?
      g_services->bsd_service->vfs_for_exec() : nullptr;
  if (!vfs) return d::EBADF_;
  struct stat st{};
  if (int e = vfs->fstat(static_cast<int>(request.fd), st)) return e;
  if (!rootless_storage_classes) return d::ENOTSUP_;

  const int fd = static_cast<int>(request.fd);
  const std::string xattr = "com.apple.rootless";
  int result = 0;
  if (call == 261) {
    // The guest root may be a read-only firmware view even though rootless
    // metadata is mutable on the vnode. Persist the xattr when the overlay
    // permits it, but always retain the class in the boot-shared vnode table;
    // that table is authoritative when the host filesystem rejects xattrs.
    const auto written = vfs->fsetxattr(fd, xattr, storage_class.data(),
                                        storage_class.size(), 0);
    (void)written;
    result = rootless_storage_classes->set(st, storage_class);
  } else {
    char stored[kStorageClassCapacity]{};
    const auto read = vfs->fgetxattr(fd, xattr, stored, sizeof stored, 0);
    if (!read.err) {
      if (read.v0 > sizeof stored) {
        result = d::ERANGE_;
      } else {
        result = std::string_view(stored, static_cast<size_t>(read.v0)) == storage_class
                   ? 0 : d::EPERM_;
      }
    } else if (read.err == d::ENOATTR_) {
      // Host filesystems without user-xattr support are represented by the
      // boot-shared vnode table populated by call 261.
      result = rootless_storage_classes->check(st, storage_class);
    } else {
      result = read.err;
    }
  }
  if (std::getenv("UNROSETTA2_TRACE_SECINIT"))
    std::fprintf(stderr, "sandbox-storage pid=%lu call=%#x fd=%d class='%s' result=%d\n",
                 guest.pid, call, fd, storage_class.c_str(), result);
  return result;
}

// getpath returns the resolved guest path of the open file, not the spelling
// supplied to open. macOS registers <id>/Data, including in the root home;
// iOS's Data/Application/<id> directory is itself the data root.
std::string_view app_container_root(const std::string& path) {
  std::string_view dir(path);
  constexpr std::string_view root_home = "/private/var/root/Library/Containers/";
  if (dir.starts_with(root_home)) {
    if (!dir.ends_with("/Data")) return {};
    dir.remove_suffix(5);
    if (dir.size() <= root_home.size() || dir.find('/', root_home.size()) != dir.npos)
      return {};
    return dir;
  }
  char root[idroid::sandbox::kMaxPathLen];
  if (!idroid::sandbox::extract_app_container_root(path.c_str(), root, sizeof root)) return {};
  if (dir.starts_with("/Users/")) {
    if (!dir.ends_with("/Data")) return {};
    dir.remove_suffix(5);
  }
  return dir == root ? dir : std::string_view{};
}

int sandbox_protection_call(Guest& guest, uint32_t call, uint64_t arg) {
  // macOS 27: register/unregister take one sign-extended fd slot. Only
  // check has a second slot, the address of an output byte.
  struct { int64_t fd; uint64_t output; } request{};
  if (!copy_guest_in(guest, arg, &request, call == 0x4d ? sizeof request : sizeof request.fd))
    return d::EFAULT_;
  auto* vfs = g_services && g_services->bsd_service ? g_services->bsd_service->vfs_for_exec() : nullptr;
  if (!vfs || request.fd < 0 || request.fd > INT32_MAX) return d::EBADF_;
  const int fd = static_cast<int>(request.fd);
  struct stat st{};
  if (int e = vfs->fstat(fd, st)) return e;
  if (!S_ISDIR(st.st_mode)) return d::EINVAL_;
  std::string path;
  if (int e = vfs->getpath(fd, path)) return e;
  const auto root = app_container_root(path);
  if (root.empty()) return d::EPERM_;
  if (call != 0x4d && !idroid::sandbox::caller_may_manage_containers()) {
    char self[kContainerCapacity], canonical[idroid::sandbox::kMaxPathLen];
    if (call != 0x4b || !idroid::proc::self_container(self, sizeof self) ||
        !idroid::sandbox::normalize_guest_path(self, canonical, sizeof canonical) ||
        (root != canonical && path != canonical)) return d::EPERM_;
  }
  uint8_t flags;
  if (int e = protected_containers->apply(st, call, flags)) return e;
  if (call == 0x4d && !copy_guest_out(guest, request.output, &flags, sizeof flags))
    return d::EFAULT_;
  if (std::getenv("UNROSETTA2_TRACE_SECINIT"))
    std::fprintf(stderr, "sandbox-protection pid=%lu call=%#x fd=%d path=%s flags=%u\n",
                 guest.pid, call, fd, path.c_str(), flags);
  return 0;
}

int sandbox_extension_call(Guest& guest, uint32_t call, uint64_t arg) {
  namespace sb = idroid::sandbox;
  if (call == 7) {
    int64_t handle;
    if (!copy_guest_in(guest, arg, &handle, sizeof handle)) return d::EFAULT_;
    return sb::release_extension(handle);
  }
  char token[sb::kMaxTokenLen];
  if (call == 5) {
    struct { uint64_t cls, type, subject, flags, output, pid, version; } issue;
    if (!copy_guest_in(guest, arg, &issue, sizeof issue)) return d::EFAULT_;
    // _sandbox_extension_issue_file_to_process sets both flags; the
    // by-pid variant sets only the first and supplies no idversion.
    if ((issue.flags & 0x20000) && !sandbox_audit_target(issue.pid, issue.version))
      return d::ESRCH_;
    if (issue.pid > INT32_MAX || ((issue.flags & 0x10000) && !issue.pid)) return d::ESRCH_;
    const int32_t target = static_cast<int32_t>(issue.pid);
    if (target && !(issue.flags & 0x20000) && !idroid::proc::generation_of_pid(target))
      return d::ESRCH_;
    std::string cls, subject;
    if (issue.cls) {
      if (int e = copy_guest_cstring(guest, issue.cls, cls)) return e;
    } else {
      cls = "com.apple.app-sandbox.read-write";
    }
    if (issue.subject) {
      if (int e = copy_guest_cstring(guest, issue.subject, subject)) return e;
    }
    const bool container = cls == "com.apple.sandbox.container";
    if (container && (subject.empty() || subject.front() != '/')) return d::EINVAL_;
    if (container && subject.size() >= kContainerCapacity) return d::ENAMETOOLONG_;
    if (int e = sb::issue_extension(cls.c_str(), static_cast<uint32_t>(issue.type),
                                    subject.c_str(), issue.flags, target, token, sizeof token))
      return e;
    if (!copy_guest_out(guest, issue.output, token, std::strlen(token) + 1)) return d::EFAULT_;
    if (container) idroid::proc::issue_container(target, subject.c_str());
    return 0;
  }
  struct { uint64_t token, length, handle; } consume;
  if (!copy_guest_in(guest, arg, &consume, sizeof consume)) return d::EFAULT_;
  if (!consume.length || consume.length > sizeof token) return d::EINVAL_;
  if (!copy_guest_in(guest, consume.token, token, consume.length) ||
      (consume.handle && !guest_range_ok(guest, consume.handle, sizeof(int64_t), Write)))
    return d::EFAULT_;
  int64_t handle;
  char path[sb::kMaxSubjectLen];
  if (int e = sb::consume_extension(token, consume.length, &handle, path, sizeof path)) return e;
  if (consume.handle && !copy_guest_out(guest, consume.handle, &handle, sizeof handle)) {
    sb::release_extension(handle);
    return d::EFAULT_;
  }
  if (path[0]) sb::assign_container(handle, path);
  return 0;
}

bsd::Result info_call(Guest& guest, uint64_t number, const uint64_t* a) {
  const auto slice = g_services && g_services->process ?
      g_services->process->active_image.process_slice : api::ArchSlice::unknown;
  if (number == gen::B_sysctl) {
    int mib[64];
    if (a[1] > std::size(mib)) return {.err = d::EINVAL_};
    const auto namelen = static_cast<unsigned>(a[1]);
    if (namelen && !copy_guest_in(guest, a[0], mib, namelen * sizeof(int)))
      return {.err = d::EFAULT_};
    // libc's sysctlbyname(3) first resolves the name through sysctl.name2oid
    // ({CTL_UNSPEC, 3}): newp/newlen hold the name, oldp/oldlenp receive the
    // resulting MIB. It then issues an ordinary sysctl on that MIB.
    if (namelen == 2 && mib[0] == 0 && mib[1] == 3) {
      if (!a[4] || !a[5] || a[5] > 4096) return {.err = d::EINVAL_};
      std::string name(static_cast<size_t>(a[5]), '\0');
      if (!copy_guest_in(guest, a[4], name.data(), name.size())) return {.err = d::EFAULT_};
      while (!name.empty() && name.back() == '\0') name.pop_back();
      int oid[2]{};
      unsigned oidlen = 0;
      if (int e = darwin_info::name_to_oid(name.c_str(), oid, &oidlen)) return {.err = e};
      const size_t required = oidlen * sizeof(int);
      size_t outlen = 0;
      const bool has_oldlen = a[3] != 0;
      if (has_oldlen && !copy_guest_in(guest, a[3], &outlen, sizeof outlen))
        return {.err = d::EFAULT_};
      if (!a[2]) {
        if (has_oldlen && !copy_guest_out(guest, a[3], &required, sizeof required))
          return {.err = d::EFAULT_};
        return {};
      }
      if (has_oldlen && outlen < required) {
        if (!copy_guest_out(guest, a[3], &required, sizeof required))
          return {.err = d::EFAULT_};
        return {.err = d::ENOMEM_};
      }
      if (!copy_guest_out(guest, a[2], oid, required)) return {.err = d::EFAULT_};
      if (has_oldlen && !copy_guest_out(guest, a[3], &required, sizeof required))
        return {.err = d::EFAULT_};
      return {};
    }
    const size_t proc_limit = darwin_info::kern_proc_reply_limit(mib, namelen);
    if (a[4] && a[5] && !proc_limit) {
      // Writes to known static OIDs are accepted and ignored, matching the
      // native adapter; unknown OIDs still report ENOENT.
      size_t required = 0;
      return {.err = darwin_info::sysctl(mib, namelen, nullptr, &required, nullptr, 0, slice)};
    }
    return call_sysctl(guest, a[2], a[3], a[4], a[5],
                       [&](void* oldp, size_t* oldlenp, const void* newp, size_t newlen) {
                         return darwin_info::sysctl(mib, namelen, oldp, oldlenp, newp, newlen, slice);
                       }, proc_limit ? proc_limit : SIZE_MAX);
  }
  if (number == gen::B_sysctlbyname) {
    std::string name;
    if (int e = copy_guest_cstring(guest, a[0], name)) return {.err = e};
    if (a[3] && a[4]) return {};
    return call_sysctl(guest, a[1], a[2], a[3], a[4],
                       [&](void* oldp, size_t* oldlenp, const void* newp, size_t newlen) {
                         return darwin_info::sysctlbyname(name.c_str(), oldp, oldlenp, newp,
                                                          newlen, slice);
                       });
  }
  if (number == gen::B_csops || number == gen::B_csops_audittoken) {
    const uint32_t pid = static_cast<uint32_t>(a[0]);
    if (pid != 0 && pid != static_cast<uint32_t>(guest.pid)) return {.err = d::ESRCH_};
    const uint32_t ops = static_cast<uint32_t>(a[1]);
    const uint64_t addr = a[2];
    const uint64_t len = a[3];
    if (len > 4096) return {.err = d::EINVAL_};
    if (len && !guest_range_ok(guest, addr, len, Write)) return {.err = d::EFAULT_};
    std::vector<uint8_t> buf(len ? static_cast<size_t>(len) : 1);
    size_t written = 0;
    const int err = darwin_info::csops_status(ops, buf.data(), static_cast<size_t>(len), &written);
    if (err) return {.err = err};
    if (written && !copy_guest_out(guest, addr, buf.data(), written))
      return {.err = d::EFAULT_};
    return {};
  }
  if (number == gen::B_record_system_event) {
    std::string event, payload;
    if (int e = copy_guest_cstring(guest, a[2], event)) return {.err = e};
    if (int e = copy_guest_cstring(guest, a[3], payload)) return {.err = e};
    return {};
  }
  if (number == gen::B_mount || number == gen::B_unmount ||
      number == gen::B_fmount || number == gen::B_funmount) {
    // The guest root is a host-backed virtual view; mount/unmount are
    // satisfied by the overlay, matching the x86 Cider bridge's semantics.
    return {};
  }
  if (number == gen::B_proc_rlimit_control || number == gen::B_setlogin ||
      number == gen::B_iopolicysys || number == gen::B_system_override ||
      number == gen::B_process_policy || number == gen::B_proc_uuid_policy ||
      number == gen::B_usrctl || number == gen::B_ledger || number == gen::B_vfs_purge ||
      number == gen::B_sfi_ctl || number == gen::B_sfi_pidctl ||
      number == gen::B_telemetry || number == gen::B_log_data ||
      number == gen::B_debug_syscall_reject ||
      number == gen::B_debug_syscall_reject_config ||
      number == gen::B_coalition_ledger || number == gen::B_objc_bp_assist_cfg_np ||
      number == gen::B_pid_shutdown_sockets || number == gen::B_audit)
    return {};
  if (number == gen::B___mac_syscall) {
    std::string policy;
    if (int e = copy_guest_cstring(guest, a[0], policy)) return {.err = e};
    if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
      std::fprintf(stderr, "unrosetta2: mac_syscall policy='%s' call=%u arg=%#llx\n",
                   policy.c_str(), static_cast<unsigned>(a[1]),
                   static_cast<unsigned long long>(a[2]));
    if (policy == "Sandbox") {
      const uint32_t call = static_cast<uint32_t>(a[1]);
      const uint64_t arg = a[2];
      if (call == 0) {
        // Applying bytecode alone does not authenticate a container. secinitd
        // separately issues a targeted extension that the client must consume.
        idroid::proc::set_sandboxed();
        return {};
      }
      if (call == 4 || call == 0x33 || call == 0x42)
        return {.err = sandbox_container_call(guest, call, arg)};
      if (call >= 5 && call <= 7)
        return {.err = sandbox_extension_call(guest, call, arg)};
      if (call >= 0x4b && call <= 0x4d)
        return {.err = sandbox_protection_call(guest, call, arg)};
      if (call == 261 || call == 264)
        return {.err = sandbox_storage_class_call(guest, call, arg)};
      if (call != 2 || !arg) return {.err = d::EPERM_};
      uint64_t words[8]{};
      if (!copy_guest_in(guest, arg, words, sizeof words)) return {.err = d::EFAULT_};
      const uint64_t result_ptr = words[0];
      const uint64_t op_ptr = words[2];
      const uint64_t selector = words[3];
       const uint64_t path_ptr = words[4];
       const uint64_t storage_ptr = words[7];
       uint64_t trusted = 0;
       if (!op_ptr) {
         const int32_t pid = static_cast<int32_t>(words[1]);
         trusted = idroid::proc::sandboxed(pid ? pid : idroid::proc::self_pid());
       }
       if (selector == 0xf0 && op_ptr) {
         std::string op, path;
         if (int e = copy_guest_cstring(guest, op_ptr, op)) return {.err = e};
         auto* vfs = g_services && g_services->bsd_service
                         ? g_services->bsd_service->vfs_for_exec()
                         : nullptr;
         if (vfs && path_ptr <= static_cast<uint64_t>(INT32_MAX) &&
             vfs->getpath(static_cast<int>(path_ptr), path) == 0) {
           if (cider::upstream::bsd_abi::sealed_system_path(path) ||
               darwin_info::sandbox_rootless_trusted_fd_path(op, path))
             trusted = 1;
         }
         if (result_ptr && !copy_guest_out(guest, result_ptr, &trusted, sizeof trusted))
           return {.err = d::EFAULT_};
         return {};
       }
       if (selector == 1 && op_ptr && path_ptr) {
        std::string op, path, storage;
        if (int e = copy_guest_cstring(guest, op_ptr, op)) return {.err = e};
        if (int e = copy_guest_cstring(guest, path_ptr, path)) return {.err = e};
        if (storage_ptr) {
          if (int e = copy_guest_cstring(guest, storage_ptr, storage))
            return {.err = e};
        }
        if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
          std::fprintf(stderr, "unrosetta2: sandbox check op='%s' path='%s' storage='%s'\n",
                       op.c_str(), path.c_str(), storage.c_str());
        if (int e = darwin_info::sandbox_check_trust(&trusted, op, path, storage))
          return {.err = e};
      }
      if (std::getenv("UNROSETTA2_TRACE_SPECIAL_REPLY")) {
        std::string op_dbg;
        (void)copy_guest_cstring(guest, op_ptr, op_dbg);
        std::fprintf(stderr,
                     "sandbox2 pid=%lu pidarg=%llu op='%s' selector=%llu trusted=%llu result_ptr=%#llx\n",
                     static_cast<unsigned long>(guest.pid),
                     static_cast<unsigned long long>(words[1]), op_dbg.c_str(),
                     static_cast<unsigned long long>(selector),
                     static_cast<unsigned long long>(trusted),
                     static_cast<unsigned long long>(result_ptr));
      }
      if (result_ptr && !copy_guest_out(guest, result_ptr, &trusted, sizeof trusted))
        return {.err = d::EFAULT_};
      return {};
    }
    if (policy == "Quarantine") {
      // No host quarantine xattrs exist in the virtual overlay; clearing or
      // applying a quarantine state is therefore a successful no-op.
      return {};
    }
    if (policy == "EndpointSecurity") {
      // EndpointSecurity uses this policy for authorization downcalls (44:
      // bootstrap check-in, 45: bootstrap lookup). With no ES client attached,
      // XNU's hook allows the operation; an EPERM here would make launchd treat
      // every lookup as denied. There is no ES client backend in Cider, so
      // acknowledge these two authorization hooks and report other ES calls as
      // unsupported rather than as a policy denial.
      const uint32_t call = static_cast<uint32_t>(a[1]);
      if (call == 44 || call == 45) return {};
      return {.err = d::ENOTSUP_};
    }
    if (policy != "AMFI") return {.err = d::EPERM_};
    const uint32_t call = static_cast<uint32_t>(a[1]);
    const uint64_t arg = a[2];
    if (call == 102) {
      // libmis passes an audit token by value and two pointer/uint32 pairs.
      // Padding above each length is unspecified. A completed mismatch is
      // distinct from a failed syscall, which leaves libmis's result untouched.
      struct Args {
        uint32_t token[8];
        uint64_t requirement;
        uint32_t size, pad;
        uint64_t result;
        uint32_t capacity, reserved;
      } input{};
      static_assert(offsetof(Args, result) == 0x30 && offsetof(Args, capacity) == 0x38);
      struct Result { uint32_t code; char message[1024]; } out{};
      static_assert(sizeof out == 0x404);
      if (!copy_guest_in(guest, arg, &input, offsetof(Args, reserved))) return {.err = d::EFAULT_};
      if (input.capacity != sizeof out || !input.size || input.size > 16384)
        return {.err = d::EINVAL_};
      if (!guest_range_ok(guest, input.result, sizeof out, Write)) return {.err = d::EFAULT_};
      std::vector<uint8_t> bytes(input.size);
      if (!copy_guest_in(guest, input.requirement, bytes.data(), bytes.size()))
        return {.err = d::EFAULT_};
      using upstream::bsd::codesign::ConstraintResult;
      auto match = ConstraintResult::Invalid;
      // ikernel emits idversion 1. Do not borrow the caller's signature for
      // a stale token or a different process.
      if (input.token[5] == guest.pid && input.token[7] == 1 &&
          g_services && g_services->bsd_service) {
        if (auto* fs = g_services->bsd_service->vfs_for_exec())
          match = fs->match_main_constraint(bytes);
      }
      out.code = static_cast<uint32_t>(match);
      if (!copy_guest_out(guest, input.result, &out, sizeof out)) return {.err = d::EFAULT_};
      return {};
    }
    if (call == 90) {
      if (!arg) return {.err = d::EFAULT_};
      struct { uint64_t in, out_ptr; } in{};
      if (!copy_guest_in(guest, arg, &in, sizeof in)) return {.err = d::EFAULT_};
      uint64_t out = 0;
      const int err = darwin_info::amfi_check_dyld_policy(in.in, &out);
      if (err) return {.err = err};
      if (in.out_ptr && !copy_guest_out(guest, in.out_ptr, &out, sizeof out))
        return {.err = d::EFAULT_};
      return {};
    }
    if (call == 95) {
      if (!arg) return {.err = d::EFAULT_};
      std::array<uint8_t, 32> data{};
      if (!copy_guest_in(guest, arg, data.data(), data.size()))
        return {.err = d::EFAULT_};
      uint64_t out = 0;
      std::memcpy(data.data() + 0x18, &out, sizeof out);
      if (!copy_guest_out(guest, arg + 0x18, data.data() + 0x18, sizeof out))
        return {.err = d::EFAULT_};
      return {};
    }
    if (call == 96) {
      if (!arg) return {.err = d::EFAULT_};
      uint64_t state = 0;
      if (!copy_guest_in(guest, arg, &state, sizeof state)) return {.err = d::EFAULT_};
      state = 0;
      if (!copy_guest_out(guest, arg, &state, sizeof state)) return {.err = d::EFAULT_};
      return {};
    }
    return {.err = d::EPERM_};
  }
  return {.err = d::ENOSYS_};
}

// secinitd and its container service report registration errors in XPC replies
// rather than on stderr. Never dump the reply's profile data or extensions.
void trace_secinit_reply(Guest& guest, const uint64_t* args) {
  const auto* vfs = g_services->bsd_service ? g_services->bsd_service->vfs_for_exec() : nullptr;
  if (!vfs) return;
  const auto& image = vfs->main_executable();
  const bool mcm = image == "/usr/libexec/containermanagerd" ||
                   image == "/usr/libexec/containermanagerd_system";
  if (!mcm && image != "/usr/libexec/secinitd") return;
  uint64_t address = args[0];
  uint32_t size = static_cast<uint32_t>(args[2] >> 32);
  if (args[1] & 0x100000000ULL) {  // mach_msg2 vector mode
    uint64_t vector[3];
    if (!copy_guest_in(guest, address, vector, sizeof vector)) return;
    address = vector[0];
    size = static_cast<uint32_t>(vector[2]);
  }
  char bytes[4096];
  if (size < 64 || size > sizeof bytes || !copy_guest_in(guest, address, bytes, size)) return;
  const std::string_view body(bytes, size);
  static constexpr std::string_view secinit_keys[] = {
      "SECINITD_REPLY_MESSAGE_FAILURE_REASON", "SECINITD_REPLY_MESSAGE_FAILURE_SIGNATURE",
      "SECINITD_FAILURE_ERROR_DOMAIN", "SECINITD_FAILURE_ERROR_CODE"};
  static constexpr std::string_view mcm_keys[] = {
      "ErrorType", "ErrorCategory", "ErrorPOSIXErrno", "ErrorPath", "ErrorMessage"};
  const std::span<const std::string_view> keys = mcm
      ? std::span<const std::string_view>(mcm_keys) : std::span<const std::string_view>(secinit_keys);
  for (const auto key : keys) {
    const size_t pos = body.find(key);
    if (pos == body.npos || pos + key.size() >= size || body[pos + key.size()] != '\0') continue;
    // libxpc pads dictionary keys to four bytes, then writes a u32 type
    // and either an int64 payload or a u32 length and terminated string.
    const size_t value = (pos + key.size() + 4) & ~size_t{3};
    if (value + 8 > size) continue;
    uint32_t type, length;
    std::memcpy(&type, bytes + value, 4);
    std::memcpy(&length, bytes + value + 4, 4);
    if (type == 0x9000 && length <= size - value - 8)
      std::fprintf(stderr, "secinit-reply pid=%lu id=%#x remote=%#x %.*s=%.*s\n", guest.pid,
                   static_cast<unsigned>(args[4] >> 32), static_cast<unsigned>(args[3]),
                   static_cast<int>(key.size()), key.data(), static_cast<int>(length), bytes + value + 8);
    else if ((type == 0x3000 || type == 0x4000) && value + 12 <= size) {
      int64_t code;
      std::memcpy(&code, bytes + value + 4, sizeof code);
      std::fprintf(stderr, "secinit-reply pid=%lu id=%#x remote=%#x %.*s=%ld\n", guest.pid,
                   static_cast<unsigned>(args[4] >> 32), static_cast<unsigned>(args[3]),
                   static_cast<int>(key.size()), key.data(), code);
    }
  }
}

bsd::Result exit_call(Guest& guest, const uint64_t* args) {
  ucontext_t host{};
  idroid::trap::Ctx context{&host, guest.thread};
  const Sys result = idroid::trap::bsd(context, gen::B_exit, args);
  return {result.err, result.v0, result.v1};
}

bsd::Result shared_region_call(Guest& guest, const uint64_t* args) {
  if (args[0] == ~uint64_t{0}) return {};
  if (!guest.cache_base) return {.err = d::ENOMEM_};
  if (!copy_guest_out(guest, args[0], &guest.cache_base, sizeof guest.cache_base))
    return {.err = d::EFAULT_};
  return {};
}

}  // namespace

uint64_t counter_ticks() {
  static_assert(kCounterHz == api::kArm64Clock.frequency_hz);
  return upstream::platform_clock::guest_ticks(upstream::platform_clock::arm64_provider);
}

void dispatch(Guest& guest, Trap& trap) {
  if (trap.number == 0x80000000ULL) {
    // Darwin platform call: x3 selects set/get cthread.
    const uint32_t code = static_cast<uint32_t>(trap.x[3]);
    if (code == 2) {
      guest.tsd = trap.x[0];
      if (guest.thread) guest.thread->tsd = guest.tsd;
      trap.x18 = guest.tsd;
    } else if (code == 3) {
      trap.x[0] = guest.tsd;
    }
    return;
  }

  const bool trace = trace_selected_image || std::getenv("UNROSETTA2_TRACE_SYSCALLS") != nullptr ||
                     trace_pid_enabled(guest.pid);
  contract::DecodedTrap decoded{};
  const bool normalized =
      contract::decode_trap_arguments(trap, decoded) == api::ExecStatus::ok;
  const int64_t signed_number = static_cast<int64_t>(trap.number);
  if (trace && std::getenv("UNROSETTA2_TRACE_ENTRY"))
    std::fprintf(stderr, "entry pid=%lu port=%#x trap=%ld args=%#lx,%#lx,%#lx,%#lx\n",
                 static_cast<unsigned long>(guest.pid),
                 g_services && g_services->thread_state ? g_services->thread_state->thread_port : 0,
                 signed_number, trap.x[0], trap.x[1], trap.x[2], trap.x[3]);
  if (signed_number < 0) {
    uint64_t result = 46;  // KERN_NOT_SUPPORTED
    idroid::ipc::DeferredReceive receive;
    int magnitude = 0;
    if (g_services && g_services->mach_state &&
        signed_number != std::numeric_limits<int64_t>::min()) {
      const uint64_t raw_magnitude = static_cast<uint64_t>(-signed_number);
      if (raw_magnitude <= static_cast<uint64_t>(std::numeric_limits<int>::max())) {
        magnitude = normalized ? static_cast<int>(decoded.request.call_number)
                               : static_cast<int>(raw_magnitude);
        const uint64_t* args = normalized ? decoded.request.args.data() : trap.x;
        if (magnitude >= 33 && magnitude <= 39 && magnitude != 35 &&
            (magnitude >= 38 || (g_services->thread_state &&
             g_services->thread_state->scheduler.deferred_waits_enabled()))) {
          const uint32_t name = static_cast<uint32_t>(args[0]);
          auto* state = g_services->thread_state;
          const bool cooperative = state && state->scheduler.deferred_waits_enabled();
          if (magnitude <= 34) {
            const bool all = magnitude == 34;
            // A direct handoff consumes the signal. Do not publish a count
            // and try to take it back after another task could consume it.
            if (!all && cooperative && idroid::ipc::semaphore_waiters(name) >= 0 &&
                state->scheduler.wake_semaphore(name, false)) {
              result = 0;
            } else {
              result = idroid::ipc::semaphore_signal(name, all);
              if (all && !result && cooperative) state->scheduler.wake_semaphore(name, true);
            }
          } else {
            const bool timed = magnitude >= 38;
            const bool handoff = magnitude == 37 || magnitude == 39;
            const unsigned index = handoff ? 2 : 1;
            const uint32_t sec = args[index], ns = args[index + 1];
            const std::optional<uint32_t> signal = handoff
                ? std::optional<uint32_t>(args[1]) : std::nullopt;
            if (timed && ns >= 1000000000u) {
              result = 4;
            } else {
              const int64_t timeout = timed ? int64_t(sec) * 1000000000 + ns : -1;
              // Never block the sole host thread while a guest can signal us.
              result = idroid::ipc::semaphore_wait(name, cooperative ? 0 : timeout, signal);
              if (cooperative && signal && (result == 0 || result == 49) &&
                  state->scheduler.wake_semaphore(*signal, false))
                (void)idroid::ipc::semaphore_wait(*signal, 0);
              if (cooperative && result == 49 && timeout != 0) {
                if (signal && *signal == name) result = idroid::ipc::semaphore_wait(name, 0);
                if (result == 49) {
                  const uint64_t deadline = timed ? counter_ticks() + uint64_t(sec) * kCounterHz +
                      (uint64_t(ns) * kCounterHz + 999999999) / 1000000000 : 0;
                  g_services->deferred_wait = thread::DeferredWait{
                      {name, 1, thread::kSemaphoreDomain}, deadline, {}};
                }
              }
            }
          }
        } else if (magnitude == 44 || magnitude == 45) {
          // task_name_for_pid(task, pid, name*) / task_for_pid(task, pid, name*)
          const int32_t pid = static_cast<int32_t>(args[1]);
          const int t = idroid::proc::task_of_pid(pid);
          uint32_t name = 0;
          if (t >= 0) {
            name = magnitude == 44 ? idroid::ipc::task_name_port_name(t, pid)
                                   : idroid::ipc::task_port_name(t, pid);
          }
          if (args[2] && !copy_guest_out(guest, args[2], &name, sizeof name)) {
            result = 4;  // KERN_INVALID_ARGUMENT
          } else {
            result = name ? 0 : 5;  // KERN_SUCCESS / KERN_FAILURE
          }
        } else if (magnitude == 46) {
          // pid_for_task(task, pid*): only the guest's own task name is known here.
          int32_t pid = -1;
          if (static_cast<uint32_t>(args[0]) == idroid::ipc::kTaskName)
            pid = static_cast<int32_t>(guest.pid);
          if (args[1] && !copy_guest_out(guest, args[1], &pid, sizeof pid))
            result = 4;
          else
            result = pid >= 0 ? 0 : 5;
        } else if (magnitude == gen::M_host_create_mach_voucher_trap) {
          // The upstream trap expects native pointers. Translate only the
          // bounded recipe and the output name, never pass guest pointers.
          std::array<uint8_t, 5120> recipe{};
          uint32_t voucher = 0;
          if (args[2] > recipe.size() || !guest.translate(args[3], sizeof voucher, Write) ||
              (args[2] && !copy_guest_in(guest, args[1], recipe.data(), args[2]))) {
            result = 4;
          } else {
            idroid::trap::Ctx context{};
            context.th = guest.thread;
            const uint64_t native[8] = {args[0], reinterpret_cast<uint64_t>(recipe.data()),
                                        args[2], reinterpret_cast<uint64_t>(&voucher)};
            result = idroid::trap::mach(context, magnitude, native);
            if (!result && !copy_guest_out(guest, args[3], &voucher, sizeof voucher)) result = 4;
          }
        } else if (magnitude == 12) {
          // vm_deallocate: the dyld shared cache is a permanent shared-region
          // submap; XNU rejects attempts to remove any part of it.
          bool reject_shared_cache = false;
          const uint64_t address = args[1];
          const uint64_t size = args[2];
          if (args[0] == idroid::ipc::kTaskName && size &&
              address <= UINT64_MAX - size && g_services->process &&
              g_services->process->cache_segments &&
              size <= UINT64_MAX - (kPageSize - 1)) {
            const uint64_t start_page = address & ~uint64_t{kPageSize - 1};
            const uint64_t end_page =
                (address + size + (kPageSize - 1)) & ~uint64_t{kPageSize - 1};
            for (const Segment& seg : *g_services->process->cache_segments) {
              if (!seg.size || seg.size > UINT64_MAX - seg.address) continue;
              if (seg.address < end_page && seg.address + seg.size > start_page) {
                reject_shared_cache = true;
                break;
              }
            }
          }
          result = reject_shared_cache
                       ? 2  // KERN_PROTECTION_FAILURE
                       : mach::dispatch(guest, *g_services->mach_state, magnitude, args);
         } else if (magnitude == 76) {
           // _kernelrpc_mach_port_type_trap(task, name, mach_port_type_t*)
           uint32_t type = 0;
           int kr = idroid::ipc::port_type_task(static_cast<uint32_t>(args[0]),
                                                static_cast<uint32_t>(args[1]), &type);
           if (!kr && args[2] && !copy_guest_out(guest, args[2], &type, sizeof type))
             kr = 4;  // KERN_INVALID_ARGUMENT
           result = static_cast<uint64_t>(static_cast<uint32_t>(kr));
         } else if (magnitude == 77) {
           // _kernelrpc_mach_port_request_notification_trap(
           //     task, name, msgid, sync, notify, notifyPoly, previous*)
           uint32_t previous = 0;
           int kr = idroid::ipc::port_request_notification_task(
               static_cast<uint32_t>(args[0]), static_cast<uint32_t>(args[1]),
               static_cast<int32_t>(args[2]), static_cast<uint32_t>(args[3]),
               static_cast<uint32_t>(args[4]), static_cast<uint32_t>(args[5]),
               &previous);
           if (!kr && args[6] && !copy_guest_out(guest, args[6], &previous, sizeof previous))
             kr = 4;  // KERN_INVALID_ARGUMENT
           result = static_cast<uint64_t>(static_cast<uint32_t>(kr));
        } else if (magnitude == 40) {
          // _kernelrpc_mach_port_get_attributes_trap(task, name, flavor, info*, count*).
          // libsystem falls back to the MIG routine only on specific IPC failures;
          // success here is the normal fast path used by IOKit/libdispatch.
          int kr = 4;  // KERN_INVALID_ARGUMENT
          if (static_cast<uint32_t>(args[0]) == idroid::ipc::kTaskName) {
            uint32_t count = 0;
            if (!args[4] || !copy_guest_in(guest, args[4], &count, sizeof count)) {
              kr = 1;  // KERN_INVALID_ADDRESS
            } else if (count > 17) {
              kr = 4;
            } else if (count && !args[3]) {
              kr = 4;
            } else {
              int32_t info[17] = {};
              kr = idroid::ipc::port_get_attributes(
                  static_cast<uint32_t>(args[1]), static_cast<int32_t>(args[2]),
                  reinterpret_cast<uint64_t>(info), reinterpret_cast<uint64_t>(&count));
              if (!kr && count) {
                const uint32_t words = count > 17 ? 17 : count;
                if (!copy_guest_out(guest, args[3], info, words * sizeof(int32_t)))
                  kr = 1;
                count = words;
              }
              if (!kr && (!args[4] || !copy_guest_out(guest, args[4], &count, sizeof count)))
                kr = 1;
            }
          }
          result = static_cast<uint64_t>(static_cast<uint32_t>(kr));
        } else if (magnitude == 47) {
          if ((args[1] & 1) && (args[4] >> 32) == 0x20000000 &&
              std::getenv("UNROSETTA2_TRACE_SECINIT"))
            trace_secinit_reply(guest, args);
          // A translated IOKit io_service_open_extended call may carry an empty
          // out-of-line descriptor for its optional properties dictionary.
          // The shared kobject path rejects all OOL inputs; an empty descriptor
          // carries no guest address, so drop it and shift the inline body.
          uint8_t hdr[28]{};
          if (copy_guest_in(guest, args[0], hdr, sizeof hdr)) {
            uint32_t bits = 0, size = 0, id = 0;
            std::memcpy(&bits, hdr + 0, 4);
            std::memcpy(&size, hdr + 4, 4);
            std::memcpy(&id, hdr + 20, 4);
            if (id == 2862 && (bits & 0x80000000u) && size >= 28 && size <= 4096) {
              std::vector<uint8_t> raw(size);
              if (copy_guest_in(guest, args[0], raw.data(), raw.size())) {
                uint32_t count = 0;
                std::memcpy(&count, raw.data() + 24, 4);
                size_t p = 28;
                bool removed = false;
                for (uint32_t i = 0; i < count && p + 12 <= raw.size(); ++i) {
                  const uint8_t type = raw[p + 11];
                  const size_t dsz = type == 0 ? 12 : 16;
                  if (p + dsz > raw.size()) break;
                  const bool empty_ool =
                      type >= 1 && type <= 3 &&
                      [&] { uint32_t n = 0; std::memcpy(&n, raw.data() + p + 12, 4); return n == 0; }();
                  if (empty_ool) {
                    std::memmove(raw.data() + p, raw.data() + p + dsz,
                                 raw.size() - (p + dsz));
                    std::memset(raw.data() + raw.size() - dsz, 0, dsz);
                    --count;
                    std::memcpy(raw.data() + 24, &count, 4);
                    removed = true;
                    continue;
                  }
                  p += dsz;
                }
                if (removed) {
                  (void)copy_guest_out(guest, args[0], raw.data(), raw.size());
                  if (trace) std::fprintf(stderr, "unrosetta2: stripped empty OOL from MIG2862\n");
                }
              }
            }
          }
          result = mach::dispatch(guest, *g_services->mach_state, magnitude, args, &receive);
        } else if (magnitude >= 51 && magnitude <= 53) {
          // macx_triggers / backing_store_suspend / backing_store_recovery:
          // there is no host swap or kernel backing-store daemon to drive.
          result = 0;
        } else if (magnitude == gen::M_mach_wait_until_trap) {
          // ARM absolute deadlines are in the guest timebase, not the
          // nanoseconds expected by the host commpage implementation.
          const uint64_t deadline = args[0];
          auto* state = g_services->thread_state;
          result = 0;
          if (deadline > counter_ticks()) {
            if (state && state->scheduler.deferred_waits_enabled()) {
              g_services->deferred_wait = thread::DeferredWait{
                  {state->thread_port, 1, thread::kMachWaitUntilDomain}, deadline, {}};
            } else {
              namespace pc = upstream::platform_clock;
              const uint64_t ns = pc::guest_deadline_ns(deadline, pc::arm64_provider);
              const timespec ts{static_cast<time_t>(ns / 1000000000),
                                static_cast<long>(ns % 1000000000)};
              const int err = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, nullptr);
              if (err) result = err == EINTR ? 14 : 4;  // KERN_ABORTED / KERN_INVALID_ARGUMENT
            }
          }
        } else if (magnitude >= 91 && magnitude <= 95) {
          // mk_timer_create/destroy/arm/cancel/arm_leeway.
          if (magnitude == 91) {
            result = idroid::ipc::mk_timer_create();
          } else if (magnitude == 92) {
            result = static_cast<uint64_t>(static_cast<uint32_t>(
                idroid::ipc::mk_timer_destroy(static_cast<uint32_t>(args[0]))));
          } else if (magnitude == 94) {
            uint64_t when = 0;
            int kr = idroid::ipc::mk_timer_cancel(static_cast<uint32_t>(args[0]), &when);
            if (!kr && args[1]) {
              const auto ticks = api::ns_to_ticks(when, api::kArm64Clock);
              if (!copy_guest_out(guest, args[1], &ticks, sizeof ticks)) kr = 4;
            }
            result = static_cast<uint32_t>(kr);
          } else {
            // The IPC timer queue compares absolute nanoseconds; ARM callers
            // supply 24 MHz ticks. Round up so cancellation recovers the tick.
            const uint64_t ticks = args[magnitude == 93 ? 1 : 2];
            const auto deadline = api::ticks_to_ns_ceil(ticks, api::kArm64Clock);
            result = static_cast<uint32_t>(
                idroid::ipc::mk_timer_arm(static_cast<uint32_t>(args[0]), deadline));
          }
        } else {
          result = mach::dispatch(guest, *g_services->mach_state, magnitude, args, &receive);
        }
      }
    }
    if (std::getenv("UNROSETTA2_TRACE_OD") && guest.pid == 57 &&
        (magnitude == 47 || magnitude == 31 || magnitude == 32)) {
      uint32_t od_id = 0;
      if (magnitude == 47) od_id = static_cast<uint32_t>(trap.x[4] >> 32);
      else (void)copy_guest_in(guest, trap.x[0] + 20, &od_id, sizeof od_id);
      if (od_id == 11601 || od_id == 11602) {
        static std::atomic<int> od_hits{0};
        const int hit = od_hits.fetch_add(1, std::memory_order_relaxed);
        if (hit < 20 || hit % 1000 == 0) {
          std::fprintf(stderr,
                       "od-mach mag=%d pid=57 id=%u hit=%d opts=%#llx bits/size=%#llx remote/local=%#llx -> %#llx\n",
                       magnitude, od_id, hit, static_cast<unsigned long long>(trap.x[1]),
                       static_cast<unsigned long long>(trap.x[2]),
                       static_cast<unsigned long long>(trap.x[3]),
                       static_cast<unsigned long long>(result));
        }
      }
    }
    if (magnitude == 47 && result == 46 && std::getenv("UNROSETTA2_TRACE_WAITS"))
      std::fprintf(stderr, "mach_msg2 unsupported pid=%lu options=%#lx send=%lu receive=%u\n",
                   guest.pid, trap.x[1], trap.x[2] >> 32, static_cast<uint32_t>(trap.x[6]));
    if ((magnitude == 47 || magnitude == 31) && result == idroid::ipc::MACH_RCV_INTERRUPTED &&
        g_services && g_services->mach_state && g_services->thread_state &&
        g_services->thread_state->scheduler.deferred_waits_enabled() &&
        (trap.x[1] & 2u)) {
      const bool has_rcv_timeout = (trap.x[1] & 0x100u) != 0;
      const uint64_t timeout = has_rcv_timeout ? (magnitude == 47 ? trap.x[7] : trap.x[5]) : 0;
      const bool immediate = has_rcv_timeout && timeout == 0;
      if (!immediate) {
        auto poll = std::make_shared<thread::OrdinaryQueuePoll>();
        std::array<uint64_t, 8> saved_args{};
        for (size_t i = 0; i < saved_args.size(); ++i) saved_args[i] = trap.x[i];
        // A send+receive that already sent its message only needs the receive
        // phase retried after parking; never resend it.
        saved_args[1] &= ~1ull;
        auto* mach_state = g_services->mach_state;
        poll->poll = [mach_state, magnitude, saved_args, receive](Guest& polled_guest) mutable
            -> std::optional<upstream::threads::UlockResult> {
          if (receive.unchanged()) return std::nullopt;
          const uint64_t r = mach::dispatch(polled_guest, *mach_state, magnitude,
                                            saved_args.data(), &receive);
          if (std::getenv("UNROSETTA2_TRACE_POLL") &&
              r != idroid::ipc::MACH_RCV_INTERRUPTED) {
            uint32_t hdr[6]{};
            const bool have_hdr = saved_args[0] &&
                copy_guest_in(polled_guest, saved_args[0], hdr, sizeof hdr);
            const bool report = polled_guest.pid == 54 ||
                (polled_guest.pid == 52 && have_hdr &&
                 (hdr[5] == 0x4e39 || (hdr[0] & 0x80000000u)));
            if (report) {
              std::fprintf(stderr,
                           "mach-poll pid=%lu mach=%d r=%#llx rcv=%#x opts=%#llx have=%d hdr=%#x/%u/%#x/%#x/%#x/%u\n",
                           static_cast<unsigned long>(polled_guest.pid),
                           magnitude, static_cast<unsigned long long>(r),
                           static_cast<uint32_t>(saved_args[5] >> 32),
                           static_cast<unsigned long long>(saved_args[1]), have_hdr,
                           hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5]);
              if (r == 0 && have_hdr && hdr[1] >= 24 && hdr[1] <= 4096) {
                std::vector<uint8_t> rb(hdr[1]);
                if (copy_guest_in(polled_guest, saved_args[0], rb.data(), rb.size())) {
                  std::fprintf(stderr, "mach-poll-body pid=%lu len=%u:",
                               static_cast<unsigned long>(polled_guest.pid), hdr[1]);
                  for (uint8_t c : rb) std::fprintf(stderr, " %02x", c);
                  std::fputc('\n', stderr);
                }
              }
            }
          }
          if (std::getenv("UNROSETTA2_TRACE_SPECIAL_REPLY") &&
              polled_guest.pid == 70 && r != idroid::ipc::MACH_RCV_INTERRUPTED) {
            uint32_t hdr[6]{};
            (void)copy_guest_in(polled_guest, saved_args[0], hdr, sizeof hdr);
            std::fprintf(stderr, "mach-poll pid=70 mach=%d rcv=%#x r=%#llx hdr=%#x/%u/%#x/%#x/%#x/%u\n",
                         magnitude, static_cast<uint32_t>(saved_args[5] >> 32),
                         static_cast<unsigned long long>(r),
                         hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5]);
            if (r == 0 && hdr[1] >= 24 && hdr[1] <= 4096) {
              std::vector<uint8_t> rb(hdr[1]);
              if (copy_guest_in(polled_guest, saved_args[0], rb.data(), rb.size())) {
                std::fprintf(stderr, "mach-poll-body pid=70 len=%u:", hdr[1]);
                for (uint8_t c : rb) std::fprintf(stderr, " %02x", c);
                std::fputc('\n', stderr);
              }
            }
          }
          if (r == idroid::ipc::MACH_RCV_INTERRUPTED) return std::nullopt;
          return upstream::threads::UlockResult{
              0, runtime_wait::kMachResultTag | r};
        };
        poll->timeout_result = runtime_wait::kMachResultTag | idroid::ipc::MACH_RCV_TIMED_OUT;
        uint64_t deadline = 0;
        if (timeout && timeout <= UINT64_MAX / kCounterHz * 1000) {
          deadline = counter_ticks() + timeout * kCounterHz / 1000;
        }
        const auto& ts = *g_services->thread_state;
        if (std::getenv("UNROSETTA2_TRACE_SPECIAL_REPLY"))
          std::fprintf(stderr, "unrosetta2: mach-wait pid=%lu port=%#x tid=%llu\n",
                       static_cast<unsigned long>(guest.pid), ts.thread_port,
                       static_cast<unsigned long long>(ts.tid));
        g_services->deferred_wait = thread::DeferredWait{
            {ts.thread_port, ts.tid, thread::kOrdinaryQueueDomain}, deadline, {}, poll};
      }
    }
    if (guest.pid == 57 && result == idroid::ipc::MACH_SEND_INTERRUPTED) {
      static std::atomic<int> odsi{0};
      int k = odsi.fetch_add(1, std::memory_order_relaxed);
      if (k < 8 || k % 1000 == 0)
        std::fprintf(stderr,
                     "od-send-int k=%d mag=%d x1=%#llx x2=%#llx x3=%#llx x5=%#llx def=%d\n",
                     k, magnitude, (unsigned long long)trap.x[1],
                     (unsigned long long)trap.x[2], (unsigned long long)trap.x[3],
                     (unsigned long long)trap.x[5],
                     g_services && g_services->thread_state
                         ? (g_services->thread_state->scheduler.deferred_waits_enabled() ? 1 : 0)
                         : -1);
    }
    if ((magnitude == 47 || magnitude == 31) && result == idroid::ipc::MACH_SEND_INTERRUPTED &&
        g_services && g_services->mach_state && g_services->thread_state &&
        g_services->thread_state->scheduler.deferred_waits_enabled() &&
        (trap.x[1] & 1u)) {
      // A translated thread cannot park inside shared IPC. Re-enter the send
      // through an ordinary deferred poll when the destination queue is full.
      uint32_t bits = 0, remote = 0;
      if (magnitude == 47) {
        bits = static_cast<uint32_t>(trap.x[2]);
        remote = static_cast<uint32_t>(trap.x[3]);
      } else {
        uint32_t hdr[6]{};
        if (copy_guest_in(guest, trap.x[0], hdr, sizeof hdr)) {
          bits = hdr[0];
          remote = hdr[2];
        }
      }
      if (remote && idroid::ipc::port_send_queue_full(idroid::ipc::current_task(), remote, bits)) {
        const bool has_send_timeout = (trap.x[1] & 0x10u) != 0;
        const bool has_rcv_timeout = (trap.x[1] & 0x100u) != 0;
        const uint64_t timeout =
            (has_send_timeout || has_rcv_timeout) ? (magnitude == 47 ? trap.x[7] : trap.x[5]) : 0;
        const bool immediate = has_send_timeout && timeout == 0 && !(trap.x[1] & 2u);
        if (!immediate) {
          auto poll = std::make_shared<thread::OrdinaryQueuePoll>();
          std::array<uint64_t, 8> saved_args{};
          for (size_t i = 0; i < saved_args.size(); ++i) saved_args[i] = trap.x[i];
          auto* mach_state = g_services->mach_state;
          poll->poll = [mach_state, magnitude, saved_args, receive](Guest& polled_guest) mutable
              -> std::optional<upstream::threads::UlockResult> {
            if (receive.unchanged()) return std::nullopt;
            const uint64_t r = mach::dispatch(polled_guest, *mach_state, magnitude,
                                              saved_args.data(), &receive);
            if (r == idroid::ipc::MACH_SEND_INTERRUPTED) return std::nullopt;
            if (r == idroid::ipc::MACH_RCV_INTERRUPTED) {
              // The send phase completed and the receive phase now needs to
              // wait without resending the message.
              saved_args[1] &= ~1ull;
              return std::nullopt;
            }
            return upstream::threads::UlockResult{0, runtime_wait::kMachResultTag | r};
          };
          poll->timeout_result = runtime_wait::kMachResultTag |
              (has_rcv_timeout ? idroid::ipc::MACH_RCV_TIMED_OUT : idroid::ipc::MACH_SEND_TIMED_OUT);
          uint64_t deadline = 0;
          if (timeout && timeout <= UINT64_MAX / kCounterHz * 1000)
            deadline = counter_ticks() + timeout * kCounterHz / 1000;
          const auto& ts = *g_services->thread_state;
          g_services->deferred_wait = thread::DeferredWait{
              {ts.thread_port, ts.tid, thread::kOrdinaryQueueDomain}, deadline, {}, poll};
        }
      }
    }
    if (std::getenv("UNROSETTA2_TRACE_SPECIAL_REPLY") &&
        (magnitude == 50 || (magnitude == 47 && result == 0x10004005))) {
      static int hits = 0;
      if (hits++ < 12) {
        uint32_t ptype = 0;
        const uint32_t rcv = static_cast<uint32_t>(trap.x[5] >> 32);
        const int pkr = idroid::ipc::port_type(rcv, &ptype);
        std::fprintf(stderr,
                     "unrosetta2: special-reply pid=%lu task=%d mach=%d rcv=%#x pkr=%d ptype=%#x args=%#llx/%#llx/%#llx/%#llx/%#llx/%#llx -> %#llx\n",
                     static_cast<unsigned long>(guest.pid), idroid::ipc::current_task(),
                     magnitude, rcv, pkr, ptype,
                     static_cast<unsigned long long>(trap.x[0]),
                     static_cast<unsigned long long>(trap.x[1]),
                     static_cast<unsigned long long>(trap.x[2]),
                     static_cast<unsigned long long>(trap.x[3]),
                     static_cast<unsigned long long>(trap.x[4]),
                    static_cast<unsigned long long>(trap.x[5]),
                    static_cast<unsigned long long>(result));
      }
    }
    if (trace) {
      std::fprintf(stderr,
                   "unrosetta2: mach pid=%lu %d(%#llx, %#llx, %#llx, %#llx, %#llx, %#llx) -> %#llx\n",
                   static_cast<unsigned long>(guest.pid),
                   magnitude, static_cast<unsigned long long>(trap.x[0]),
                   static_cast<unsigned long long>(trap.x[1]),
                   static_cast<unsigned long long>(trap.x[2]),
                   static_cast<unsigned long long>(trap.x[3]),
                   static_cast<unsigned long long>(trap.x[4]),
                   static_cast<unsigned long long>(trap.x[5]),
                   static_cast<unsigned long long>(result));
    }
    if (trace && result == 0 && (magnitude == 10 || magnitude == 15)) {
      uint64_t chosen = 0;
      (void)copy_guest_in(guest, trap.x[1], &chosen, sizeof chosen);
      std::fprintf(stderr, "unrosetta2: mach %d slot -> %#llx\n", magnitude,
                   static_cast<unsigned long long>(chosen));
    }
    if (std::getenv("UNROSETTA2_TRACE_MEM_ENTRY") && magnitude == 47 && result == 0 &&
        (guest.pid == 52 || guest.pid == 62)) {
      const uint32_t req_id = static_cast<uint32_t>(trap.x[4] >> 32);
      if ((req_id == 4811 || req_id == 4817) && (trap.x[1] & 3) == 3) {
        uint8_t rb[128]{};
        if (copy_guest_in(guest, trap.x[0], rb, sizeof rb)) {
          uint32_t rsize = 0, rid = 0;
          std::memcpy(&rsize, rb + 4, 4);
          std::memcpy(&rid, rb + 20, 4);
          std::fprintf(stderr, "mem-entry-reply pid=%lu req=%u len=%u rsize=%u rid=%u:",
                       static_cast<unsigned long>(guest.pid), req_id,
                       static_cast<unsigned>(trap.x[2] >> 32), rsize, rid);
          for (uint8_t c : rb) std::fprintf(stderr, " %02x", c);
          std::fputc('\n', stderr);
        }
      }
    }
    if (std::getenv("UNROSETTA2_TRACE_SPECIAL_REPLY") && guest.pid == 70 &&
        magnitude == 47 && (trap.x[1] & 1) && (trap.x[2] >> 32) >= 24 &&
        (trap.x[2] >> 32) <= 4096) {
      const uint32_t send_len = static_cast<uint32_t>(trap.x[2] >> 32);
      std::vector<uint8_t> sb(send_len);
      if (copy_guest_in(guest, trap.x[0], sb.data(), sb.size())) {
        std::fprintf(stderr, "mach-send-body pid=70 len=%u:", send_len);
        for (uint8_t c : sb) std::fprintf(stderr, " %02x", c);
        std::fputc('\n', stderr);
      }
    }
    if (std::getenv("UNROSETTA2_TRACE_SPECIAL_REPLY") &&
        (guest.pid == 70 || guest.pid == 62) &&
        (magnitude == 50 || magnitude == 47 || magnitude == 25 || magnitude == 18)) {
      std::fprintf(stderr,
                   "special-tid pid=%lu port=%#x tid=%llu mach=%d a1=%#llx a3=%#llx a5=%#llx -> %#llx\n",
                   static_cast<unsigned long>(guest.pid),
                   g_services && g_services->thread_state ? g_services->thread_state->thread_port : 0,
                   static_cast<unsigned long long>(g_services && g_services->thread_state ? g_services->thread_state->tid : 0),
                   magnitude,
                   static_cast<unsigned long long>(trap.x[1]),
                   static_cast<unsigned long long>(trap.x[3]),
                   static_cast<unsigned long long>(trap.x[5]),
                   static_cast<unsigned long long>(result));
    }
    trap.x[0] = result;
    return;
  }

  // The normalized v1 request owns eight actual register arguments. Keep
  // the old raw path only for oversized/nonrepresentable syscall numbers,
  // so unsupported guest calls retain their previous error semantics.
  const bool indirect = normalized ? decoded.indirect : trap.number == 0;
  const uint64_t number = normalized ? decoded.request.call_number :
                          indirect ? trap.x[0] : trap.number;
  const uint64_t* args = normalized ? decoded.request.args.data() :
                         indirect ? &trap.x[1] : trap.x;
  constexpr uint32_t kCarry = 1u << 29;
  const uint64_t original_x1 = trap.x[1];
  if (number == 55 && args[1] && std::getenv("UNROSETTA2_TRACE_WAITS")) {
    std::string reason;
    if (!copy_guest_cstring(guest, args[1], reason))
      std::fprintf(stderr, "reboot request pid=%lu flags=%#lx reason=%.256s\n",
                   guest.pid, args[0], reason.c_str());
  }
  uint64_t trace_args[8]{};
  if (trace) {
    for (size_t i = 0; i < std::size(trace_args); ++i) trace_args[i] = args[i];
    auto trace_string = [&](const char* what, uint64_t address, uint64_t limit) {
      if (!address || !limit || limit > 4096) return;
      std::string text;
      if (api::copy_guest_string(guest_memory_view(guest), address,
                                 static_cast<size_t>(limit), text) ==
          api::GuestStringStatus::ok)
        std::fprintf(stderr, "unrosetta2: %s: %s\n", what, text.c_str());
    };
    if (number == gen::B_openat) trace_string("openat", args[1], 1024);
    // Foundation reports an uncaught exception via writev before libc++abi
    // writes its much shorter termination message. Only trace guest stderr.
    if ((number == gen::B_writev || number == gen::B_writev_nocancel) &&
        args[0] == 2 && args[2] <= 1024 && args[1] <= UINT64_MAX - args[2] * 16) {
      char text[4096];
      size_t used = 0;
      for (uint64_t i = 0; i < args[2] && used < sizeof text; ++i) {
        uint64_t vec[2];
        if (!copy_guest_in(guest, args[1] + i * sizeof vec, vec, sizeof vec)) break;
        const size_t n = std::min<uint64_t>(vec[1], sizeof text - used);
        if (n && !copy_guest_in(guest, vec[0], text + used, n)) break;
        used += n;
      }
      if (used) std::fprintf(stderr, "unrosetta2: writev(2) pid=%lu: %.*s\n",
                             static_cast<unsigned long>(guest.pid), static_cast<int>(used), text);
    }
    if ((number == gen::B_write || number == gen::B_write_nocancel) &&
        (args[0] == 2 || args[0] == 3) && args[2] <= 4096) {
      // Only trace the human-readable stderr path; never dump guest files.
      std::string bytes(static_cast<size_t>(args[2]), '\0');
      if (!bytes.empty() &&
          copy_guest_in(guest, args[1], bytes.data(), bytes.size())) {
        if (args[0] == 2)
          std::fprintf(stderr, "unrosetta2: write(2): %.*s\n",
                       static_cast<int>(bytes.size()), bytes.c_str());
        else if (bytes.find("shutting down") != std::string::npos ||
                 bytes.find("Doing boot task") != std::string::npos ||
                 bytes.find("hello, launchd") != std::string::npos ||
                 bytes.find("domain exec event") != std::string::npos ||
                 bytes.find("SIGTERM") != std::string::npos) {
          const uint32_t tid = g_services && g_services->thread_state
                                   ? static_cast<uint32_t>(g_services->thread_state->tid)
                                   : 0;
          const uint32_t port = g_services && g_services->thread_state
                                    ? g_services->thread_state->thread_port
                                    : 0;
          std::fprintf(stderr, "unrosetta2: write(3) MARK[tid=%#x port=%#x]: %.*s\n",
                       tid, port, static_cast<int>(bytes.size()), bytes.c_str());
        }
      }
    }
    if (number == gen::B_open || number == gen::B_open_nocancel ||
        number == gen::B_guarded_open_np || number == gen::B_guarded_open_dprotected_np)
      trace_string("open", args[0], 1024);
    if (number == gen::B_abort_with_payload ||
        number == gen::B_terminate_with_payload) {
      const bool abort_call = number == gen::B_abort_with_payload;
      const uint64_t payload_addr = args[abort_call ? 2 : 3];
      const uint64_t payload_size = args[abort_call ? 3 : 4];
      const uint64_t message_addr = args[abort_call ? 4 : 5];
      if (payload_addr && payload_size && payload_size <= 4096) {
        std::string bytes(static_cast<size_t>(payload_size), '\0');
        if (copy_guest_in(guest, payload_addr, bytes.data(), bytes.size())) {
          std::fprintf(stderr, "unrosetta2: abort payload (%zu): ", bytes.size());
          for (unsigned char c : bytes)
            std::fputc(c >= 0x20 && c < 0x7f ? c : '.', stderr);
          std::fputc('\n', stderr);
        }
      }
      trace_string("abort reason", message_addr, 1024);
    }
    if (number == gen::B_sysctl && args[0] && args[1] && args[1] <= 16) {
      int mib[16]{};
      if (copy_guest_in(guest, args[0], mib, static_cast<size_t>(args[1]) * sizeof(int))) {
        std::fprintf(stderr, "unrosetta2: sysctl mib[%llu]:",
                     static_cast<unsigned long long>(args[1]));
        for (uint64_t i = 0; i < args[1]; ++i) std::fprintf(stderr, " %d", mib[i]);
        std::fputc('\n', stderr);
      }
      if (args[4] && args[5] && args[5] <= 256)
        trace_string("sysctl arg4", args[4], args[5]);
    }
    if (number == gen::B_sysctlbyname)
      trace_string("sysctlbyname", args[0], 1024);
  }
  const size_t trace_oldlenp_index = number == gen::B_sysctl ? 3 :
      number == gen::B_sysctlbyname ? 3 : 99;
  bsd::Result result;
  if (number == gen::B_exit) {
    // Darwin exit terminates the process, including parked workqueue threads.
    // Static scheduler fixtures use exit as a virtual thread termination.
    if (g_services && g_services->process && g_services->process->cache) {
      g_services->process->exit_via_runtime = true;
      g_services->process->exit_status = static_cast<int>(args[0]) & 0xff;
      result = {};
    } else if (g_services && g_services->thread_state &&
        g_services->thread_state->scheduler.enabled()) {
      const int err =
          g_services->thread_state->scheduler.request_exit(*g_services->thread_state, 0);
      if (g_services->process &&
          g_services->thread_state->thread_port == g_services->process->main_thread_port) {
        g_services->process->main_exited = true;
        g_services->process->exit_status = static_cast<int>(args[0]) & 0xff;
      }
      result = {.err = err};
    } else if (g_services && g_services->process &&
               g_services->process->owned_tmp) {
      g_services->process->main_exited = true;
      g_services->process->exit_via_runtime = true;
      g_services->process->exit_status = static_cast<int>(args[0]) & 0xff;
      result = {};
    } else {
      result = exit_call(guest, args);
    }
  } else if (number == gen::B_shared_region_check_np) {
    result = shared_region_call(guest, args);
  } else if (number == gen::B_execve) {
    result = exec_call(guest, args);
  } else if (number == gen::B_mmap &&
             !(static_cast<uint32_t>(args[3]) & idroid::darwin::MAP_ANON_) &&
             (static_cast<uint32_t>(args[3]) & idroid::darwin::MAP_SHARED_)) {
    result = shared_file_mmap(guest, args);
  } else if (number == gen::B_msync || number == gen::B_msync_nocancel ||
             number == gen::B_mmap || number == gen::B_mprotect ||
             number == gen::B_munmap || number == gen::B_madvise ||
             number == gen::B_mincore) {
    const auto r = bsd_memory::dispatch(
        guest, number, args,
        +[](void* context, int guest_fd, int* host_fd, uint64_t* file_size) -> int {
          if (!context) return d::EBADF_;
          return static_cast<bsd::Service*>(context)->backing_fd(guest_fd, host_fd, file_size);
        },
        g_services ? g_services->bsd_service : nullptr);
    result = {r.err, r.v0, 0};
  } else if (number == gen::B_setaudit_addr || number == gen::B_getaudit_addr ||
             number == gen::B_audit_session_self || number == gen::B_audit_session_port ||
             number == gen::B_audit_session_join || number == gen::B_auditon ||
             number == gen::B_setauid || number == gen::B_getauid || number == gen::B_ptrace ||
             number == gen::B_gethostuuid || number == gen::B_pid_resume ||
             (number == gen::B_kill && args[0] > 1 && args[0] <= INT32_MAX &&
              args[0] != guest.pid && (args[1] == 0 || args[1] == 19 /* Darwin SIGCONT */)) ||
             ((number == gen::B_csops || number == gen::B_csops_audittoken) &&
              g_services && g_services->process && g_services->process->kernel_exec_images)) {
    // Mach audit trailers, session ports and BSD identity queries must all
    // refer to the same ikernel process, including across fork and SETEXEC.
    // gethostuuid likewise uses IOKit's per-installation device identity.
    // Cross-process probes and SIGCONT need the virtual process table,
    // including its permission checks and START_SUSPENDED resume sequence.
    contract::ArmGuestMemoryProvider memory(guest);
    api::ScopedGuestMemoryProvider scope(memory);
    idroid::trap::Ctx context{nullptr, guest.thread};
    const auto r = idroid::trap::bsd(context, static_cast<int>(number), args);
    result = {r.err, r.v0, r.v1};
  } else if (number == gen::B_sysctl || number == gen::B_sysctlbyname ||
             number == gen::B_csops || number == gen::B_csops_audittoken ||
             number == gen::B___mac_syscall || number == gen::B_proc_rlimit_control ||
             number == gen::B_setlogin || number == gen::B_iopolicysys ||
             number == gen::B_system_override ||
             number == gen::B_process_policy || number == gen::B_proc_uuid_policy ||
             number == gen::B_usrctl || number == gen::B_ledger ||
             number == gen::B_vfs_purge || number == gen::B_sfi_ctl ||
             number == gen::B_sfi_pidctl || number == gen::B_telemetry ||
             number == gen::B_log_data || number == gen::B_debug_syscall_reject ||
             number == gen::B_debug_syscall_reject_config ||
             number == gen::B_coalition_ledger ||
             number == gen::B_objc_bp_assist_cfg_np ||
             number == gen::B_pid_shutdown_sockets || number == gen::B_audit ||
             number == gen::B_record_system_event || number == gen::B_mount ||
             number == gen::B_unmount || number == gen::B_fmount ||
             number == gen::B_funmount) {
    result = (indirect && number == gen::B_sysctl) ? bsd::Result{.err = d::EINVAL_}
                                                   : info_call(guest, number, args);
  } else if (number == gen::B_work_interval_ctl) {
    result = work_interval_call(guest, args);
  } else if (number == gen::B_select || number == gen::B_select_nocancel) {
    result = select_call(guest, args);
    if (!result.err && g_services->deferred_wait) return;
  } else if (number == gen::B_kqueue || number == gen::B_guarded_kqueue_np ||
             number == gen::B_kevent || number == gen::B_kevent64 ||
             number == gen::B_kevent_qos || number == gen::B_kevent_id ||
             number == gen::B_kqueue_workloop_ctl) {
    result = kqueue_call(guest, number, args);
    if (!result.err && g_services && g_services->deferred_wait &&
        g_services->deferred_wait->address.domain == thread::kOrdinaryQueueDomain)
      return;  // keep the original BSD error-path registers while parked
  } else if (number == gen::B_fork) {
    result = fork_call(guest);
  } else if (number == gen::B_posix_spawn) {
    result = posix_spawn_call(guest, args);
  } else if (number == gen::B_wait4 || number == gen::B_wait4_nocancel) {
    result = wait4_call(guest, args);
  } else if (number == gen::B_close || number == gen::B_close_nocancel ||
             number == gen::B_guarded_close_np) {
    if (g_services && g_services->bsd_service) {
      result = g_services->bsd_service->dispatch(guest, number, args);
      if (!result.err) {
        g_services->queue_bind(static_cast<int>(args[0]), nullptr);
        std::erase_if(live_watches, [&](const DispatchWatch& w) {
          if (w.fd != args[0]) return false;
          if (closed_watches.size() == 512) closed_watches.erase(closed_watches.begin());
          closed_watches.push_back(w);
          return true;
        });
      }
    } else {
      result = {.err = d::EBADF_};
    }
  } else if (g_services && g_services->thread_state && thread::handles(number)) {
    const auto r = thread::dispatch(guest, *g_services->thread_state, number, args);
    if (r.deferred) {
      if (r.err || g_services->deferred_wait ||
          !g_services->thread_state->scheduler.deferred_waits_enabled()) {
        result = {.err = d::EINVAL_};
      } else {
        g_services->deferred_wait = r.deferred;
        // Leave x0/x1/NZCV intact while the full CPU frame is parked. The
        // completion callback writes the actual resumed syscall result.
        if (trace) std::fprintf(stderr, "unrosetta2: bsd %llu deferred\n",
                                static_cast<unsigned long long>(number));
        return;
      }
    } else {
      result = {r.err, r.v0, r.v1};
    }
  } else if (g_services && g_services->bsd_service) {
    auto* vfs = g_services->bsd_service->vfs_for_exec();
    if (number == gen::B_proc_info && args[0] == 2 && args[2] == 20 &&
               g_services->process &&
               (args[1] == 0 ||
                args[1] == static_cast<uint64_t>(g_services->process->pid))) {
      const auto& groups = g_services->process->coalitions;
      const uint64_t info[5] = {groups[0][0], groups[1][0], 0, 0, 0};
      constexpr uint64_t kInt32Max =
          static_cast<uint64_t>(std::numeric_limits<int32_t>::max());
      if (args[5] > kInt32Max || args[5] < sizeof info)
        result = {d::ENOMEM_, 0, 0};
      else if (!copy_guest_out(guest, args[4], info, sizeof info)) result = {d::EFAULT_, 0, 0};
      else result = {0, sizeof info, 0};
    } else {
      const uint32_t parent = (number == gen::B_getppid || number == gen::B_proc_info ||
                               number == gen::B_proc_info_extended_id) &&
                              g_services->process && g_services->process->pid > 1
          ? static_cast<uint32_t>(idroid::proc::getppid().v0) : 0;
      const bool try_read = (number == gen::B_read || number == gen::B_read_nocancel) &&
                            g_services->ordinary_queue_waits();
      result = g_services->bsd_service->dispatch(guest, number, args, parent, try_read);
      if (try_read && result.err == d::EAGAIN_ && vfs &&
          defer_pipe_read(guest, *vfs, number, args)) return;
    }
    if (!result.err && g_services->ordinary_queue_waits()) {
      const bool fcntl_dup = (number == gen::B_fcntl || number == gen::B_fcntl_nocancel) &&
          (static_cast<int>(args[1]) == 0 || static_cast<int>(args[1]) == 67);
      if (number == gen::B_dup || number == gen::B_dup2 || fcntl_dup)
        g_services->queue_dup(static_cast<int>(args[0]), static_cast<int>(result.v0));
    }
  } else {
    result = {.err = d::ENOSYS_};
  }
  if ((number == gen::B_pid_resume || number == gen::B_kill) &&
      std::getenv("UNROSETTA2_TRACE_SPAWN"))
    std::fprintf(stderr, "unrosetta2: spawn control pid=%lu call=%lu target=%d signal=%d err=%d\n",
                 static_cast<unsigned long>(guest.pid), static_cast<unsigned long>(number),
                 static_cast<int32_t>(args[0]), number == gen::B_kill ? int(args[1]) : 0,
                 result.err);
  if (number == gen::B_mmap && !result.err) record_resource_mapping(args);
  const api::TrapResult completion = result.err ?
      api::TrapResult::fail(result.err) : api::TrapResult::ok(result.v0, result.v1);
  if (contract::encode_bsd_return(trap, completion) != api::ExecStatus::ok) {
    // Preserve the legacy behavior even for an unexpected malformed service
    // errno, rather than silently returning different registers.
    trap.x[0] = result.err ? static_cast<uint64_t>(result.err) : result.v0;
    trap.x[1] = result.err ? original_x1 : result.v1;
    trap.nzcv = result.err ? (trap.nzcv | kCarry) : (trap.nzcv & ~kCarry);
  }
   if (trace) {
    if (number == gen::B_write && args[1] && args[2]) {
      const size_t n = static_cast<size_t>(std::min<uint64_t>(args[2], 256));
      std::vector<uint8_t> wb(n);
      if (copy_guest_in(guest, args[1], wb.data(), n)) {
        std::fprintf(stderr, "writebuf fd=%llu n=%zu:",
                     static_cast<unsigned long long>(args[0]), n);
        for (uint8_t c : wb) {
          if (c >= 0x20 && c < 0x7f) std::fputc(c, stderr);
          else std::fprintf(stderr, "\\x%02x", c);
        }
        std::fputc('\n', stderr);
      }
    }
    if (trace_oldlenp_index < 6 && args[trace_oldlenp_index]) {
      size_t oldlen = 0;
      if (copy_guest_in(guest, args[trace_oldlenp_index], &oldlen, sizeof oldlen))
        std::fprintf(stderr, "unrosetta2: bsd %llu oldlen=%zu pid=%lu\n",
                     static_cast<unsigned long long>(number), oldlen,
                     static_cast<unsigned long>(guest.pid));
    }
    std::fprintf(stderr,
                 "unrosetta2: bsd %llu[port=%#x](%#llx, %#llx, %#llx, %#llx, %#llx, %#llx) -> "
                 "err=%d v0=%#llx\n",
                static_cast<unsigned long long>(number),
                g_services && g_services->thread_state
                    ? g_services->thread_state->thread_port : 0u,
                 static_cast<unsigned long long>(trace_args[0]),
                 static_cast<unsigned long long>(trace_args[1]),
                 static_cast<unsigned long long>(trace_args[2]),
                 static_cast<unsigned long long>(trace_args[3]),
                 static_cast<unsigned long long>(trace_args[4]),
                 static_cast<unsigned long long>(trace_args[5]), result.err,
                 static_cast<unsigned long long>(result.err ? result.err : result.v0));
  }
}

int execution_error(const char* reason, uint64_t pc) {
  std::fprintf(stderr, "unrosetta2: %s (PC=%#llx)\n", reason,
               static_cast<unsigned long long>(pc));
  return runner::kExitExecutionError;
}

namespace {

bool desktop_requested(const runner::CliOptions* cli) {
  return cli && (cli->boot_mode == runner::BootMode::kLaunchd ||
                 cli->has_panel_socket || cli->has_audio_socket ||
                 cli->has_battery_socket || cli->has_gpu_socket ||
                 cli->has_panel_size || cli->has_refresh_hz);
}

// A direct --root desktop run has no prepared session directory. Give the
// shared kernel arena a private writable parent instead of writing into the
// read-only guest source root.
struct PrivateShmParent {
  std::string path;
  pid_t owner = 0;
  bool create(std::string& error) {
    std::string tmpl = "/tmp";
    if (const char* tmpdir = std::getenv("TMPDIR"); tmpdir && tmpdir[0] == '/')
      tmpl = tmpdir;
    while (tmpl.size() > 1 && tmpl.back() == '/') tmpl.pop_back();
    tmpl += "/cider-arm64-shm-XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* dir = ::mkdtemp(buf.data());
    if (!dir) {
      error = std::string("cannot create private shared-memory directory: ") +
              std::strerror(errno);
      return false;
    }
    path = dir;
    const std::string shm = path + "/.ikernel-shm";
    if (::mkdir(shm.c_str(), 0700) != 0 && errno != EEXIST) {
      error = std::string("cannot create private shared-memory directory: ") +
              std::strerror(errno);
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
      path.clear();
      return false;
    }
    owner = ::getpid();
    idroid::path::set_shm_parent(path.c_str());
    return true;
  }
  ~PrivateShmParent() {
    // Guest fork children inherit this stack object; only the host process
    // that created the private directory owns its lifetime.
    if (!path.empty() && ::getpid() == owner) {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
    }
  }
};

bool init_kernel(int pid, const runner::CliOptions* cli,
                 const upstream::boot::DeviceLinks* links, std::string& error) {
  // ikernel services retain internal nanoseconds. ARM user timebase is
  // 24 MHz derived from the same monotonic host clock; no native TSC probe.
  if (!upstream::platform_clock::bind(upstream::platform_clock::arm64_provider)) {
    error = "conflicting process clock provider";
    return false;
  }
  // The shared kevent engine must never spawn Cider's x86 host workqueue
  // workers while an ARM64e guest is executing; ARM64 workers use the
  // translated scheduler instead.
  cider::upstream::threads::set_host_workqueue_suspended(true);
  if (desktop_requested(cli)) {
    if (!links) {
      error = "missing desktop device links";
      return false;
    }
    // Same architecture-neutral service order as x86 upstream_boot.cpp.
    if (!upstream::boot::init_translated_services(pid, *cli, *links, error)) return false;
  } else {
    idroid::log_init();
    idroid::shm::init();
    idroid::sandbox::init();
    idroid::ipc::init(pid);
    idroid::kcdata::init();
    idroid::proc::init_first(pid);
  }
  protected_containers = idroid::shm::make<ProtectedContainers>();
  rootless_storage_classes = idroid::shm::make<RootlessStorageClasses>();
  return true;
}

uint64_t attach_main_thread(Guest& guest, int pid, idroid::ThreadHost& thread) {
  thread.magic = idroid::ThreadHost::kMagic;
  thread.cancel_flags = idroid::pthread_cancel::kInitialFlags;
  thread.guest_tid = static_cast<uint64_t>(pid);
  thread.host_tid = static_cast<int32_t>(::gettid());
  thread.thread_port = idroid::ipc::kobject_port(idroid::mig::Kobj::kThread, 0);
  thread.thread_port_key =
      idroid::ipc::kobject_key(thread.thread_port, idroid::mig::Kobj::kThread);
  thread.tsd = guest.tsd;
  guest.thread = &thread;
  return thread.thread_port;
}

void add_segment(std::vector<Segment>& segments, uint64_t address, uint64_t size,
                 uint32_t protection, uint32_t maximum,
                 std::span<const std::byte> data = {}) {
  Segment segment;
  segment.address = address;
  segment.size = size;
  segment.protection = protection;
  segment.max_protection = maximum;
  segment.data = data;
  segments.push_back(segment);
}

void add_common_segments(std::vector<Segment>& segments, uint64_t stack_top,
                         uint64_t stack_size, std::span<const std::byte> commpage) {
  const uint64_t stack_base = stack_top - stack_size;
  add_segment(segments, stack_base - kPageSize, kPageSize, 0, 0);  // guard
  add_segment(segments, stack_base, stack_size, Read | Write, Read | Write);
  add_segment(segments, kCommpageReadOnlyBase, kPageSize, Read, Read, commpage);
  add_segment(segments, kCommpageReadWriteBase, kPageSize, Read | Write,
              Read | Write, commpage);
}

api::ImageStack stack_contract(uint64_t top, uint64_t size) {
  api::ImageStack stack{};
  stack.base = top - size;
  stack.size = size;
  stack.guard_size = kPageSize;
  stack.initial_rsp = top;  // real argv placement is checked by build_stack
  return stack;
}

// Use the v1 plan for ordinary images. The old loader permits up to 128
// segments while v1 stores only 64; retain that existing valid input class
// without fabricating a partial ImagePlan.
bool prepare_mappings(const Image& image, Role role, const api::ImageStack& stack,
                      std::optional<api::ImagePlan>& plan,
                      std::vector<Segment>& segments, std::string& error) {
  const auto status = contract::prepare_compatible_image(image, role, stack, plan, segments);
  if (status == api::ImageStatus::ok) return true;
  if (status == api::ImageStatus::host_error && image.segments.size() > api::kImageMaxSegments)
    error = "cannot allocate legacy image mapping descriptors";
  else
    error = "image plan rejected (status " + std::to_string(static_cast<int>(status)) + ")";
  return false;
}

api::ArchSlice image_slice(const Image& image) {
  return image.arm64e ? api::ArchSlice::arm64e : api::ArchSlice::arm64;
}

int run_static(int root_fd, std::span<char*> argv) {
  InputFile file;
  std::string error;
  if (!file.open(root_fd, argv[0], error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", error.c_str());
    return runner::kExitImageError;
  }
  Image image;
  if (!parse_image(file, Role::Static, image, error)) {
    std::fprintf(stderr, "unrosetta2: %s: %s\n", argv[0], error.c_str());
    return runner::kExitImageError;
  }

  ProcessContext process;
  process.root_fd = root_fd;
  process.commpage = build_commpage();
  const api::ImageStack stack = stack_contract(kStaticStackTop, kStaticStackSize);
  std::optional<api::ImagePlan> plan;
  std::vector<Segment> segments;
  if (!prepare_mappings(image, Role::Static, stack, plan, segments, error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", error.c_str());
    return runner::kExitImageError;
  }
  const api::ImageStack& layout = plan ? plan->stack : stack;
  const auto slice = plan ? plan->arch_slice : image_slice(image);
  process.active_image = {slice, slice};
  add_common_segments(segments, layout.top(), layout.size, process.commpage);
  auto guest = std::make_unique<Guest>();
  if (!guest->install(segments, error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", error.c_str());
    return runner::kExitImageError;
  }
  guest->pc = plan ? plan->entry_rip : image.entry;
  std::vector<const char*> stack_argv;
  stack_argv.reserve(argv.size());
  for (char* arg : argv) stack_argv.push_back(arg);
  std::vector<std::string> no_env;
  std::vector<std::string> no_apple;
  if (!build_stack(*guest, layout.base, layout.top(), std::nullopt, stack_argv,
                   no_env, no_apple, guest->sp)) {
    std::fprintf(stderr, "unrosetta2: arguments exceed guest stack\n");
    return runner::kExitUsage;
  }
  const int pid = runner::first_guest_pid(runner::BootMode::kCli);
  process.pid = pid;
  guest->pid = static_cast<uint64_t>(pid);
  std::string kernel_error;
  if (!init_kernel(pid, nullptr, nullptr, kernel_error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", kernel_error.c_str());
    return runner::kExitExecutionError;
  }
  const bool want_scheduler = scheduler_requested();
  idroid::ThreadHost main_thread{};
  idroid::ThreadHost* main_host = nullptr;
  if (want_scheduler) {
    process.main_thread_port =
        static_cast<uint32_t>(attach_main_thread(*guest, pid, main_thread));
    main_host = &main_thread;
  }
  bsd::Service bsd_service;
  std::string service_error;
  if (!bsd_service.init(root_fd, pid, service_error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", service_error.c_str());
    return runner::kExitImageError;
  }
  bsd_service.set_main_executable(argv[0]);
  if (!bsd_service.enable_sandbox_profile(service_error)) {
    std::fprintf(stderr, "unrosetta2: sandbox profile: %s\n", service_error.c_str());
    return runner::kExitImageError;
  }
  // The reduced three-job diagnostic view must not replace desktop jobs.
  const char* profile = std::getenv("CIDER_ARM64E_LAUNCHD_PROFILE");
  if (pid == 1 && profile && std::strcmp(profile, "core") == 0 &&
      !bsd_service.enable_launchd_profile(service_error)) {
    std::fprintf(stderr, "unrosetta2: launchd profile: %s\n", service_error.c_str());
    return runner::kExitImageError;
  }
  if (bsd::Vfs* vfs = bsd_service.vfs_for_exec())
    vfs->set_volume_attr_pack(&pack_root_volume_attrs);
  mach::State mach_state;
  mach_state.task_port = idroid::ipc::kTaskName;
  mach_state.host_port = idroid::ipc::kHostName;
  if (main_host) mach_state.thread_port = process.main_thread_port;
  mach_state.guest_slice = process.active_image.process_slice;
  mach_state.allocate_port = []() -> uint32_t { return idroid::ipc::port_allocate(1); };
  thread::State thread_state;
  if (!thread::init(thread_state, pid)) {
    std::fprintf(stderr, "unrosetta2: invalid thread service state\n");
    return runner::kExitImageError;
  }
  if (main_host) {
    thread_state.thread_port = process.main_thread_port;
    thread_state.tid = static_cast<uint64_t>(pid);
  }
  RuntimeServices services{&bsd_service, &mach_state, &thread_state, &process};
  g_services = &services;
  const int status =
      run_machine(std::move(guest), services, process, main_host, want_scheduler);
  g_services = nullptr;
  return status;
}

std::string hex_apple(const char* key, uint64_t value) {
  char text[96];
  std::snprintf(text, sizeof text, "%s=0x%llx", key, static_cast<unsigned long long>(value));
  return text;
}

std::vector<std::string> build_apple(const char* executable_path,
                                     const InputFile& executable,
                                     const InputFile& dyld, int thread_port,
                                     const std::string& cache_uuid) {
  std::vector<std::string> apple;
  apple.reserve(12);
  apple.push_back(std::string("executable_path=") + executable_path);
  apple.push_back(hex_apple("ptr_munge", random_value()));
  char stack[160];
  std::snprintf(stack, sizeof stack,
                "main_stack=0x%llx,0x%llx,0x%llx,0x%llx",
                static_cast<unsigned long long>(kDynamicStackTop),
                static_cast<unsigned long long>(kDynamicStackSize),
                static_cast<unsigned long long>(kDynamicStackTop - kDynamicStackSize),
                0ULL);
  apple.push_back(stack);
  char files[128];
  std::snprintf(files, sizeof files, "executable_file=0x%llx,0x%llx",
                static_cast<unsigned long long>(executable.dev),
                static_cast<unsigned long long>(executable.ino));
  apple.push_back(files);
  std::snprintf(files, sizeof files, "dyld_file=0x%llx,0x%llx",
                static_cast<unsigned long long>(dyld.dev),
                static_cast<unsigned long long>(dyld.ino));
  apple.push_back(files);
  apple.push_back("executable_cdhash=0000000000000000000000000000000000000000");
  apple.push_back("executable_boothash=0000000000000000000000000000000000000000");
  apple.push_back("arm64e_abi=os");
  apple.push_back(hex_apple("th_port", static_cast<uint64_t>(thread_port)));
  apple.push_back(hex_apple("stack_guard", random_value() & ~uint64_t{0xFF}));
  char entropy[128];
  std::snprintf(entropy, sizeof entropy, "malloc_entropy=0x%llx,0x%llx",
                static_cast<unsigned long long>(random_value()),
                static_cast<unsigned long long>(random_value()));
  apple.push_back(entropy);
  if (!cache_uuid.empty()) apple.push_back("dyld_shared_cache_uuid=" + cache_uuid);
  return apple;
}

bool scheduler_requested() {
  const char* value = std::getenv("UNROSETTA2_ENABLE_SCHEDULER");
  return value && *value && std::strcmp(value, "0") != 0;
}

bool writable_tmp_requested() {
  const char* value = std::getenv("UNROSETTA2_WRITABLE_TMP");
  return value && *value && std::strcmp(value, "0") != 0;
}

struct WritableTmpDir {
  std::string path;
  int fd = -1;

  bool create(std::string& error) {
    char template_path[] = "/tmp/unrosetta2-tmp-XXXXXX";
    char* dir = ::mkdtemp(template_path);
    if (!dir) {
      error = std::string("/tmp: ") + std::strerror(errno);
      return false;
    }
    path = dir;
    fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
      error = path + ": " + std::strerror(errno);
      cleanup();
      return false;
    }
    return true;
  }

  void cleanup() {
    if (fd >= 0) {
      ::close(fd);
      fd = -1;
    }
    if (!path.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
      path.clear();
    }
  }

  ~WritableTmpDir() { cleanup(); }
};

void init_thread_host(idroid::ThreadHost& host, uint32_t port, uint64_t tid, uint64_t tsd) {
  host.magic = idroid::ThreadHost::kMagic;
  host.cancel_flags = idroid::pthread_cancel::kInitialFlags;
  host.guest_tid = tid;
  host.host_tid = static_cast<int32_t>(::gettid());
  host.thread_port = port;
  host.thread_port_key =
      idroid::ipc::kobject_key(port, idroid::mig::Kobj::kThread);
  host.tsd = tsd;
}

struct ThreadHosts {
  idroid::ThreadHost* main = nullptr;
  std::unordered_map<uint32_t, std::unique_ptr<idroid::ThreadHost>> children;

  uint32_t allocate() {
    const uint32_t port = idroid::ipc::kobject_port(idroid::mig::Kobj::kThread, 0);
    if (!port) return 0;
    auto host = std::make_unique<idroid::ThreadHost>();
    init_thread_host(*host, port, 0, 0);
    children.emplace(port, std::move(host));
    return port;
  }

  void retire(uint32_t port) {
    idroid::ipc::kobject_destroy(port);
    children.erase(port);
  }

  idroid::ThreadHost* resolve(uint32_t port, const thread::LocalState& local,
                              const thread::CpuContext& cpu) {
    if (main && main->thread_port == port) {
      main->guest_tid = local.tid;
      main->tsd = cpu.tpidrro_el0;
      return main;
    }
    auto it = children.find(port);
    if (it == children.end()) return nullptr;
    it->second->guest_tid = local.tid;
    it->second->tsd = cpu.tpidrro_el0;
    return it->second.get();
  }
};

struct SchedulerGuard {
  thread::State* state = nullptr;
  ~SchedulerGuard() {
    if (state && state->scheduler.enabled()) state->scheduler.shutdown();
  }
};

bsd::Result exec_call(Guest& guest, const uint64_t* args) {
  RuntimeServices* services = g_services;
  if (!services || !services->bsd_service || !services->process)
    return {.err = d::ENOSYS_};
  ProcessContext& process = *services->process;
  if (process.pending_exec.pending()) return {.err = d::EAGAIN_};
  bsd::Vfs* vfs = services->bsd_service->vfs_for_exec();
  if (!vfs) return {.err = d::ENOSYS_};
  std::unique_ptr<exec::Prepared> prepared;
  std::string why;
  int err = exec::prepare(guest, *vfs, args[0], args[1], args[2], prepared, why);
  if (err) return {.err = err};
  std::vector<Segment> support;
  if (prepared->dynamic && process.cache_segments)
    support.insert(support.end(), process.cache_segments->begin(), process.cache_segments->end());
  add_common_segments(support, kDynamicStackTop, kDynamicStackSize, process.commpage);
  std::vector<std::string> apple;
  if (prepared->dynamic) {
    apple = build_apple(prepared->path.c_str(), prepared->main_file, prepared->dyld_file,
                        static_cast<int>(process.main_thread_port),
                        process.cache ? process.cache->uuid : std::string{});
  }
  exec::Layout layout;
  layout.support = std::span<const Segment>(support);
  layout.apple = std::span<const std::string>(apple);
  layout.stack_bottom = kDynamicStackTop - kDynamicStackSize;
  layout.stack_top = kDynamicStackTop;
  layout.cache_base =
      prepared->dynamic && process.cache ? process.cache->base : 0;
  layout.cache_size =
      prepared->dynamic && process.cache ? process.cache->size : 0;
  err = exec::stage(guest, *prepared, layout, process.pending_exec, why);
  if (err) return {.err = err};
  process.pending_path = std::move(prepared->path);
  return {};
}

int stage_prepared_exec(Guest& guest, ProcessContext& process,
                        exec::Prepared& prepared, std::string& why) {
  if (process.pending_exec.pending()) return d::EAGAIN_;
  std::vector<Segment> support;
  if (prepared.dynamic && process.cache_segments)
    support.insert(support.end(), process.cache_segments->begin(),
                   process.cache_segments->end());
  add_common_segments(support, kDynamicStackTop, kDynamicStackSize, process.commpage);
  std::vector<std::string> apple;
  if (prepared.dynamic) {
    apple = build_apple(prepared.path.c_str(), prepared.main_file, prepared.dyld_file,
                        static_cast<int>(process.main_thread_port),
                        process.cache ? process.cache->uuid : std::string{});
  }
  exec::Layout layout;
  layout.support = std::span<const Segment>(support);
  layout.apple = std::span<const std::string>(apple);
  layout.stack_bottom = kDynamicStackTop - kDynamicStackSize;
  layout.stack_top = kDynamicStackTop;
  layout.cache_base = prepared.dynamic && process.cache ? process.cache->base : 0;
  layout.cache_size = prepared.dynamic && process.cache ? process.cache->size : 0;
  const int status = exec::stage(guest, prepared, layout, process.pending_exec, why);
  if (!status) process.pending_path = std::move(prepared.path);
  return status;
}

bsd::Result posix_spawn_call(Guest& guest, const uint64_t* a) {
  RuntimeServices* services = g_services;
  if (!services || !services->bsd_service || !services->process)
    return {.err = d::ENOSYS_};
  bsd::Vfs* vfs = services->bsd_service->vfs_for_exec();
  if (!vfs) return {.err = d::ENOSYS_};
  std::string path;
  if (int e = copy_guest_cstring(guest, a[1], path)) return {.err = e};
  std::vector<std::string> argv, envp;
  if (int e = copy_guest_string_array(guest, a[3], argv)) return {.err = e};
  if (int e = copy_guest_string_array(guest, a[4], envp)) return {.err = e};
  const bool trace_spawn = std::getenv("UNROSETTA2_TRACE_SPAWN") != nullptr;
  if (trace_spawn)
    std::fprintf(stderr, "unrosetta2: spawn req pid=%d path='%s' argv0='%s'\n",
                 services->process->pid, path.c_str(), argv.empty() ? "" : argv[0].c_str());
  if (a[0] && !guest_range_ok(guest, a[0], 4, Write)) return {.err = d::EFAULT_};
  ProcessContext& process = *services->process;
  if (process.pending_exec.pending()) return {.err = d::EAGAIN_};
  spawn::Plan spawn_plan;
  spawn::GuestRead guest_read = [&](uint64_t address, void* out, size_t size) {
    return copy_guest_in(guest, address, out, size);
  };
  if (int e = spawn::parse(guest_read, a[2], spawn_plan)) {
    if (trace_spawn)
      std::fprintf(stderr, "unrosetta2: spawn parse fail path='%s' err=%d\n",
                   path.c_str(), e);
    if (std::getenv("UNROSETTA2_TRACE_SPAWN")) {
      uint64_t desc[18]{};
      if (guest_read(a[2], desc, sizeof desc)) {
        uint32_t fields[64]{}, ports[8]{};
        if (desc[0] <= sizeof fields) guest_read(desc[1], fields, desc[0]);
        if (desc[4] >= sizeof ports) guest_read(desc[5], ports, sizeof ports);
        std::fprintf(stderr, "spawn rejected %s attr=%lu flags=%#x files=%lu ports=%lu "
                             "kind=%u which=%u policy=%lu\n", path.c_str(), desc[0],
                     fields[0] & 0xffffu, desc[2], desc[4], ports[2], ports[7], desc[6]);
        for (size_t pi = 0; pi < 9; ++pi)
          if (desc[2 * pi] || desc[2 * pi + 1])
            std::fprintf(stderr, "  desc[%zu]=size:%llu addr:%#llx\n", pi,
                         static_cast<unsigned long long>(desc[2 * pi]),
                         static_cast<unsigned long long>(desc[2 * pi + 1]));
        if (desc[16] && desc[16] <= 512 && desc[17]) {
          uint8_t pb[512]{};
          if (guest_read(desc[17], pb, static_cast<size_t>(desc[16]))) {
            std::fprintf(stderr, "  desc[8] bytes:");
            for (size_t i = 0; i < desc[16]; ++i)
              std::fprintf(stderr, " %02x", pb[i]);
            std::fputc('\n', stderr);
          }
        }
        uint8_t ab[256]{};
        if (desc[0] && desc[0] <= sizeof ab && guest_read(desc[1], ab, desc[0])) {
          std::fprintf(stderr, "  attr nonzero bytes:");
          for (size_t i = 0; i < desc[0]; ++i)
            if (ab[i]) std::fprintf(stderr, " %zu=%02x", i, ab[i]);
          std::fprintf(stderr, "\n");
        }
        uint8_t fa[8 + 4 * 1040]{};
        if (desc[2] >= 8 && desc[2] <= sizeof fa && guest_read(desc[3], fa, desc[2])) {
          int32_t cnt = 0; std::memcpy(&cnt, fa + 4, 4);
          for (int i = 0; i < cnt && i < 4; ++i) {
            const uint8_t* r = fa + 8 + size_t(i) * 1040;
            uint32_t k = 0, fl = 0; int32_t fd = 0, nfd = 0;
            std::memcpy(&k, r, 4); std::memcpy(&fd, r + 4, 4);
            std::memcpy(&fl, r + 8, 4); std::memcpy(&nfd, r + 8, 4);
            std::fprintf(stderr, "  file[%d] kind=%u fd=%d flags_or_nfd=%#x path=%.80s\n",
                         i, k, fd, fl, reinterpret_cast<const char*>(r + 14));
          }
        }
      }
    }
    if (std::getenv("UNROSETTA2_TRACE_SPAWN"))
      std::fprintf(stderr, "unrosetta2: posix_spawn '%s' descriptor=%#llx parse err=%d\n",
                   path.c_str(), static_cast<unsigned long long>(a[2]), e);
    return {.err = e};
  }
  if (std::getenv("UNROSETTA2_TRACE_PERSONA")) {
    uint64_t pair[2]{};
    uint32_t persona[5]{};
    if (a[2] && guest_read(a[2] + 80, pair, sizeof pair) && pair[0] >= sizeof persona)
      guest_read(pair[1], persona, sizeof persona);
    std::fprintf(stderr,
                 "persona-spawn pid=%d path='%s' size=%llu id=%u flags=%#x uid=%u gid=%u ngroups=%u\n",
                 process.pid, path.c_str(), static_cast<unsigned long long>(pair[0]),
                 persona[0], persona[1], persona[2], persona[3], persona[4]);
  }
  thread::State* spawn_thread_state = services->thread_state;
  std::array<bool, 512> spawn_keep_fds{};
  spawn::ApplyHooks spawn_hooks;
  spawn_hooks.file_action = [vfs, &spawn_keep_fds](const spawn::FileAction& action) -> int {
    switch (action.kind) {
      case spawn::FileActionKind::Open: {
        auto r = vfs->open(d::AT_FDCWD_, action.path, action.flags, action.mode);
        if (r.err) return r.err;
        const int opened = static_cast<int>(r.v0);
        if (opened == action.fd) {
          spawn_keep_fds[action.fd] = true;
          return 0;
        }
        auto placed = vfs->duplicate(opened, action.fd, true);
        (void)vfs->close(opened);
        if (!placed.err) spawn_keep_fds[action.fd] = true;
        return placed.err;
      }
      case spawn::FileActionKind::Close: {
        const int e = vfs->close(action.fd).err;
        if (!e) spawn_keep_fds[action.fd] = false;
        return e;
      }
      case spawn::FileActionKind::Dup2: {
        const int e = vfs->duplicate(action.fd, action.new_fd, true).err;
        if (!e) spawn_keep_fds[action.new_fd] = true;
        return e;
      }
      case spawn::FileActionKind::Inherit: {
        const auto flags = vfs->control(action.fd, 1 /* F_GETFD */, 0);
        if (flags.err) return flags.err;
        const int e = vfs->control(action.fd, 2 /* F_SETFD */, flags.v0 & ~1u).err;
        if (!e) spawn_keep_fds[action.fd] = true;
        return e;
      }
      case spawn::FileActionKind::Chdir:
        return vfs->chdir(d::AT_FDCWD_, action.path);
    }
    return d::EINVAL_;
  };
  spawn_hooks.attributes = [spawn_thread_state, vfs, &spawn_keep_fds, &process](
                               const spawn::Attributes& attrs) -> int {
    if (attrs.jetsam_flags || attrs.coalitions) {
      process.jetsam_flags = attrs.jetsam_flags;
      process.jetsam_priority = attrs.jetsam_priority;
    }
    if (attrs.coalitions) {
      for (size_t i = 0; i < process.coalitions.size(); ++i) {
        const auto& group = (*attrs.coalitions)[i];
        if (group[0]) process.coalitions[i] = group;
      }
      if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
        std::fprintf(stderr, "unrosetta2: child pid=%d coalition resource=%llu jetsam=%llu\n",
                     process.pid, static_cast<unsigned long long>(process.coalitions[0][0]),
                     static_cast<unsigned long long>(process.coalitions[1][0]));
    }
    if (attrs.pgroup) {
      auto r = idroid::proc::setpgid(0, *attrs.pgroup);
      if (r.err) return r.err;
    }
    if (spawn_thread_state) {
      if (attrs.sigmask) spawn_thread_state->signal_mask = *attrs.sigmask;
      if (attrs.sigdefault) {
        for (uint32_t sig = 1; sig < 32; ++sig) {
          if (*attrs.sigdefault & (1u << (sig - 1)))
            spawn_thread_state->actions[sig] = {};
        }
      }
    } else if (attrs.sigmask || attrs.sigdefault) {
      return d::ENOTSUP_;
    }
    if (attrs.cloexec_default) {
      for (int fd = 0; fd < 512; ++fd) {
        if (!spawn_keep_fds[fd]) (void)vfs->close(fd);
      }
    }
    return 0;
  };
  // Check importance-watch rights while still in the parent's IPC space.
  // Upstream does not model importance donation across a spawn.
  spawn_hooks.validate_watch_port = [](uint32_t name) {
    uint32_t type = 0;
    return idroid::ipc::port_type(name, &type) == 0 &&
           (type & (idroid::ipc::TYPE_SEND | idroid::ipc::TYPE_RECEIVE)) ? 0 : int(d::EINVAL_);
  };
  for (uint32_t name : spawn_plan.watch_ports)
    if (int e = spawn_hooks.validate_watch_port(name)) return {.err = e};
  // Resolve the send right in the spawning task before fork. Only the
  // replacement image adopts its session; never change the parent.
  int32_t spawn_asid = 0;
  for (uint32_t name : spawn_plan.audit_ports) {
    uint64_t asid = 0;
    if (idroid::ipc::kobject_of(name, &asid) == idroid::mig::Kobj::kAuditSession && asid)
      spawn_asid = static_cast<int32_t>(asid);
  }
  auto apply_port_actions = [&](int task) -> int {
    if (spawn_plan.special_ports.empty() && spawn_plan.registered_ports.empty())
      return 0;
    if (task < 0) return d::EINVAL_;
    for (const auto& port : spawn_plan.special_ports)
      if (idroid::ipc::special_port_set(task, static_cast<int>(port.which),
                                        port.name) != 0)
        return d::EINVAL_;
    for (size_t i = 0; i < spawn_plan.registered_ports.size(); ++i)
      if (idroid::ipc::registered_set(task, static_cast<int>(i),
                                      spawn_plan.registered_ports[i]) != 0)
        return d::EINVAL_;
    return 0;
  };
  if (int e = spawn::validate_apply(spawn_plan, spawn_hooks)) {
    if (trace_spawn)
      std::fprintf(stderr, "unrosetta2: spawn validate fail path='%s' err=%d actions=%zu\n",
                   path.c_str(), e, spawn_plan.actions.size());
    if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
      std::fprintf(stderr, "unrosetta2: posix_spawn '%s' validate_apply err=%d actions=%zu\n",
                   path.c_str(), e, spawn_plan.actions.size());
    return {.err = e};
  }
  if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
    std::fprintf(stderr, "unrosetta2: posix_spawn prepare '%s' argv0='%s'\n",
                 path.c_str(), argv.empty() ? "" : argv[0].c_str());
  if (std::getenv("UNROSETTA2_DA_DEBUG") &&
      path.find("/diskarbitrationd") != std::string::npos)
    argv.push_back("-d");
  std::unique_ptr<exec::Prepared> prepared;
  std::string why;
  int err = exec::prepare_host(*vfs, path, std::move(argv), std::move(envp),
                               spawn_plan.requested_platform, prepared, why);
  if (err) {
    if (trace_spawn)
      std::fprintf(stderr, "unrosetta2: spawn prepare fail path='%s' err=%d why='%s'\n",
                   path.c_str(), err, why.c_str());
    if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
      std::fprintf(stderr, "unrosetta2: posix_spawn path='%s' failed err=%d why='%s'\n",
                   path.c_str(), err, why.c_str());
    return {.err = err};
  }
  if (spawn_plan.attrs.setexec) {
    if (int e = spawn::apply(spawn_plan, spawn_hooks)) {
      if (trace_spawn)
        std::fprintf(stderr, "unrosetta2: spawn setexec apply fail path='%s' err=%d\n",
                     path.c_str(), e);
      if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
        std::fprintf(stderr, "unrosetta2: setexec '%s' apply err=%d\n", path.c_str(), e);
      return {.err = e};
    }
    if (int e = apply_port_actions(idroid::proc::task_of_pid(process.pid))) {
      if (trace_spawn)
        std::fprintf(stderr, "unrosetta2: spawn setexec ports fail path='%s' err=%d\n",
                     path.c_str(), e);
      if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
        std::fprintf(stderr, "unrosetta2: setexec '%s' ports err=%d\n", path.c_str(), e);
      return {.err = e};
    }
    if (spawn_plan.attrs.sigmask || spawn_plan.attrs.sigdefault)
      process.preserve_exec_signal_state = true;
    if (int e = stage_prepared_exec(guest, process, *prepared, why)) {
      if (trace_spawn)
        std::fprintf(stderr, "unrosetta2: spawn setexec stage fail path='%s' err=%d why='%s'\n",
                     path.c_str(), e, why.c_str());
      if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
        std::fprintf(stderr, "unrosetta2: setexec '%s' stage err=%d why='%s'\n",
                     path.c_str(), e, why.c_str());
      return {.err = e};
    }
    process.pending_asid = spawn_asid;
    process.pending_start_suspended = spawn_plan.attrs.start_suspended;
    if (trace_spawn)
      std::fprintf(stderr, "unrosetta2: spawn setexec ok path='%s' pid=%d host_pid=%d\n",
                   path.c_str(), process.pid, getpid());
    if (std::getenv("UNROSETTA2_TRACE_SYSCALLS") || std::getenv("UNROSETTA2_TRACE_WAITS") ||
        std::getenv("UNROSETTA2_TRACE_XPC"))
      std::fprintf(stderr, "unrosetta2: setexec ok '%s' pid=%d\n", path.c_str(), process.pid);
    if (const auto* image = std::getenv("UNROSETTA2_TRACE_IMAGE")) trace_selected_image = path == image;
    return {.v0 = 0};
  }
  const idroid::trap::Sys forked = fork_guest(guest);
  if (forked.err) return {.err = forked.err};
  if (forked.v1 == 0) {
    const int32_t child_pid = static_cast<int32_t>(forked.v0);
    const int task = idroid::proc::task_of_pid(child_pid);
    if (int e = apply_port_actions(task)) return {.err = e};
    if (a[0] && !copy_guest_out(guest, a[0], &child_pid, sizeof child_pid))
      return {.err = d::EFAULT_};
    return {.v0 = 0};
  }
  rebind_child_after_fork(guest, static_cast<int>(forked.v0));
  if (int e = spawn::apply(spawn_plan, spawn_hooks)) {
    if (trace_spawn)
      std::fprintf(stderr, "unrosetta2: spawn apply fail path='%s' err=%d\n", path.c_str(), e);
    if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
      std::fprintf(stderr, "unrosetta2: posix_spawn '%s' apply failed err=%d\n",
                   path.c_str(), e);
    ::_exit(runner::kExitExecutionError);
  }
  if (spawn_plan.attrs.sigmask || spawn_plan.attrs.sigdefault)
    process.preserve_exec_signal_state = true;
  if (stage_prepared_exec(guest, process, *prepared, why)) {
    std::fprintf(stderr, "unrosetta2: posix_spawn child stage failed: %s\n", why.c_str());
    ::_exit(runner::kExitExecutionError);
  }
  process.pending_asid = spawn_asid;
  process.pending_spawn_child = true;
  if (trace_spawn)
    std::fprintf(stderr, "unrosetta2: spawn ok path='%s' pid=%d host_pid=%d\n",
                 path.c_str(), process.pid, getpid());
  if (std::getenv("UNROSETTA2_TRACE_SYSCALLS") || std::getenv("UNROSETTA2_TRACE_WAITS"))
    std::fprintf(stderr, "unrosetta2: posix_spawn ok '%s' pid=%d\n", path.c_str(), process.pid);
  return {.v0 = 0};
}

int run_machine(std::unique_ptr<Guest> guest, RuntimeServices& services,
                ProcessContext& process, idroid::ThreadHost* main_host,
                bool enable_scheduler) {
  if (devices::display::trace::enabled) {
#ifdef CIDER_UNROSETTA2_PROFILE
    devices::display::trace::engine_counters = profile::frame_counters;
#endif
    // No retained Guest or scheduler pointer across exec, fork or teardown.
    devices::display::trace::runnable_peers = []() noexcept -> int {
      const auto* state = g_services ? g_services->thread_state : nullptr;
      return state ? state->scheduler.trace_runnable_peers() : -1;
    };
  }
  ThreadHosts hosts;
  hosts.main = main_host;
  if (main_host) {
    main_host->guest_tid = static_cast<uint64_t>(process.pid);
    main_host->tsd = guest->tsd;
  }
  guest->thread = main_host;

  auto enter = [&](thread::CpuContext& cpu) -> bool {
    api::EnterRequest request{};
    request.arch_slice = process.active_image.entry_slice;
    request.entry_rip = guest->pc;
    request.stack_pointer = guest->sp;
    request.tsd_base = guest->tsd;
    return contract::enter_context(*guest, request, cpu) == api::ExecStatus::ok;
  };
  thread::CpuContext cpu{};
  if (!enter(cpu)) return execution_error("invalid guest entry context", guest->pc);
#ifdef CIDER_UNROSETTA2_PROFILE
  const auto* vfs = services.bsd_service ? services.bsd_service->vfs_for_exec() : nullptr;
  auto profile_uuid = [&]() -> std::string_view {
    return process.cache && guest->cache_size ? process.cache->uuid : std::string_view{};
  };
  profile::Session recording(vfs ? vfs->main_executable() : std::string_view{}, profile_uuid());
#endif
  std::unique_ptr<Engine> engine = create_engine(*guest);
  if (!engine) return execution_error("cannot initialize guest engine", cpu.pc);
  if (const char* reason = engine->prepare_context(cpu)) return execution_error(reason, cpu.pc);

  thread::PortHooks hooks;
  hooks.allocate_thread = [&hosts]() -> uint32_t { return hosts.allocate(); };
  hooks.retire_thread = [&hosts](uint32_t port) { hosts.retire(port); };
  bool sched = enable_scheduler && main_host && process.main_thread_port != 0;
  if (sched) {
    services.thread_state->thread_port = process.main_thread_port;
    services.thread_state->tid = static_cast<uint64_t>(process.pid);
    if (!services.thread_state->scheduler.enable(
            *guest, *services.thread_state, cpu, static_cast<uint64_t>(process.pid),
            hooks, runtime_wait::complete_wait))
      return execution_error("cannot enable guest thread scheduler", cpu.pc);
    if (services.mach_state)
      services.mach_state->thread_port = services.thread_state->thread_port;
  }
  SchedulerGuard sched_guard{sched ? services.thread_state : nullptr};

  auto sync_thread = [&]() -> bool {
    if (sched) {
      const uint32_t port = services.thread_state->thread_port;
      idroid::ThreadHost* host = hosts.resolve(port, *services.thread_state, cpu);
      if (!host) return false;
      guest->thread = host;
      if (services.mach_state) services.mach_state->thread_port = port;
    }
    // Shared execution view carries continuation PC/SP/TSD; concrete ARM
    // registers and FP state remain in CpuContext, never reconstructed from
    // the lossy ABI projection.
    api::GuestContext view{};
    if (contract::capture_context(cpu, process.active_image.entry_slice, view) != api::ExecStatus::ok)
      return false;
    guest->tsd = view.tsd_base;
    guest->pc = view.rip;
    guest->sp = view.rsp;
    if (guest->thread) guest->thread->tsd = guest->tsd;
    return true;
  };
  if (!sync_thread()) return execution_error("missing main guest thread host", cpu.pc);

  const idroid::ScopedThreadControl thread_control([](uint32_t port, bool suspend) {
    if (!g_services || !g_services->thread_state) return 4;
    return g_services->thread_state->scheduler.change_suspend_count(port, suspend);
  });
  const bool trace_parked = std::getenv("UNROSETTA2_TRACE_PARKED") != nullptr;
  uint64_t next_park_trace = 0;
  constexpr uint64_t idle_window = 60ULL * kCounterHz;
  // A spawned child inherits the parent runner's stack until exec.
  // A new JIT gets its own window only once replacement has succeeded.
  const auto startup_deadline = [&]() -> uint64_t {
    return guest->cache_size ? counter_ticks() + idle_window : 0;
  };
  uint64_t startup_end = startup_deadline();
  uint32_t remote_generation = 0;
  for (;;) {
    {
      contract::ArmGuestMemoryProvider memory(*guest);
      api::ScopedGuestMemoryProvider scope(memory);
      idroid::memobj::sync_remote_maps(remote_generation);
    }
    const size_t budget = sched ? size_t{1'000'000} : guest->budget;
#ifdef CIDER_UNROSETTA2_PROFILE
    recording.enter(services.thread_state ? services.thread_state->thread_port : 0);
#endif
    const api::ExecutionQuantumResult run = engine->run(*guest, cpu, budget);
#ifdef CIDER_UNROSETTA2_PROFILE
    recording.leave(guest.get(), cpu.sp);
#endif
    if (trace_parked && sched && counter_ticks() >= next_park_trace &&
        (trace_selected_image || trace_pid_enabled(process.pid))) {
      auto& state = *services.thread_state;
      state.scheduler.trace_parked(*guest, process.pid);
      char line[512];
      int used = std::snprintf(line, sizeof line, "active pid=%d port=%#x pc=%#lx lr=%#lx",
                               int(process.pid), state.thread_port, cpu.pc, cpu.x[30]);
      uint64_t fp = cpu.x[29];
      for (int i = 0; fp && i < 14 && used > 0 && used < 480; ++i) {
        uint64_t frame[2]{};
        if (!copy_guest_in(*guest, fp, frame, sizeof frame)) break;
        used += std::snprintf(line + used, sizeof line - used, " %#lx", frame[1]);
        if (frame[0] <= fp) break;
        fp = frame[0];
      }
      std::fprintf(stderr, "%s\n", line);
      next_park_trace = counter_ticks() + 3 * kCounterHz;
    }
    if (run.stop == api::ExecutionStop::Fault) {
      std::fprintf(stderr,
                   "unrosetta2: fault pid=%d pc=%#llx lr=%#llx sp=%#llx x0=%#llx x1=%#llx x3=%#llx x8=%#llx\n",
                   process.pid, static_cast<unsigned long long>(run.pc),
                   static_cast<unsigned long long>(cpu.x[30]),
                   static_cast<unsigned long long>(cpu.sp),
                   static_cast<unsigned long long>(cpu.x[0]),
                   static_cast<unsigned long long>(cpu.x[1]),
                   static_cast<unsigned long long>(cpu.x[3]),
                   static_cast<unsigned long long>(cpu.x[8]));
      if (std::getenv("UNROSETTA2_TRACE_WAITS")) {
        std::fprintf(stderr, "unrosetta2: fault regs pid=%d x12=%#lx x13=%#lx x26=%#lx tpidr=%#lx tpidrro=%#lx tsd=%#lx\n",
                     process.pid, cpu.x[12], cpu.x[13], cpu.x[26], cpu.tpidr_el0,
                     cpu.tpidrro_el0, cpu.tsd);
        {
          std::fprintf(stderr, "fault context pid=%d port=%#x x19=%#lx x20=%#lx x21=%#lx x22=%#lx\n",
                       process.pid, services.thread_state ? services.thread_state->thread_port : 0,
                       cpu.x[19], cpu.x[20], cpu.x[21], cpu.x[22]);
          uint64_t fp = cpu.x[29];
          for (unsigned depth = 0; fp && depth < 16; ++depth) {
            uint64_t frame[2]{};
            if (!copy_guest_in(*guest, fp, frame, sizeof frame)) break;
            std::fprintf(stderr, "fault-frame pid=%d depth=%u fp=%#llx lr=%#llx\n",
                         process.pid, depth, (unsigned long long)fp,
                         (unsigned long long)frame[1]);
            if (frame[0] <= fp) break;
            fp = frame[0];
          }
          if (process.pid == 52) {
            uint64_t saved19 = 0;
            if (copy_guest_in(*guest, cpu.sp + 24, &saved19, sizeof saved19) && saved19 >= 0x1000) {
              uint64_t bwords[8]{};
              if (copy_guest_in(*guest, saved19, bwords, sizeof bwords)) {
                std::fprintf(stderr, "configd-saved19=%#llx:", (unsigned long long)saved19);
                for (uint64_t v : bwords) std::fprintf(stderr, " %#llx", (unsigned long long)v);
                std::fputc('\n', stderr);
                const uint64_t fn = bwords[4];
                if (fn >= 0x1000) {
                  uint64_t code[2]{};
                  if (copy_guest_in(*guest, fn, code, sizeof code))
                    std::fprintf(stderr, "configd-prime fn=%#llx low=%#llx code=%#llx/%#llx\n",
                                 (unsigned long long)fn, (unsigned long long)(fn & 0xfff),
                                 (unsigned long long)code[0], (unsigned long long)code[1]);
                }
              }
            }
          }
          uint64_t words[16]{};
          if (copy_guest_in(*guest, cpu.x[20], words, sizeof words))
            for (unsigned i = 0; i < 16; ++i)
              if (words[i]) std::fprintf(stderr, "object pid=%d x20+%#x=%#lx\n",
                                         process.pid, i * 8, words[i]);
        }
        uint64_t sp_words[24]{};
        if (copy_guest_in(*guest, cpu.sp, sp_words, sizeof sp_words)) {
          for (unsigned i = 0; i < 24; ++i)
            if (sp_words[i]) std::fprintf(stderr, "stack pid=%d sp+%#x=%#lx\n",
                                             process.pid, i * 8,
                                             static_cast<unsigned long>(sp_words[i]));
          for (unsigned i = 0; i < 8; ++i) {
            const uint64_t addr = sp_words[i];
            if (addr < 0x1000) continue;
            uint8_t bytes[1024]{};
            if (!copy_guest_in(*guest, addr, bytes, sizeof bytes)) continue;
            size_t run = 0;
            for (size_t k = 0; k <= sizeof bytes; ++k) {
              const bool printable = k < sizeof bytes && bytes[k] >= 32 && bytes[k] < 127;
              if (printable) {
                ++run;
                continue;
              }
              if (run >= 4) {
                std::fprintf(stderr, "stack-str pid=%d sp+%#x=%zu:", process.pid, i * 8, run);
                for (size_t j = k - run; j < k; ++j) std::fputc(bytes[j], stderr);
                std::fputc('\n', stderr);
              }
              run = 0;
            }
          }
        }
        {
          uint8_t state_mem[256]{};
          if (copy_guest_in(*guest, cpu.x[25], state_mem, sizeof state_mem)) {
            std::fprintf(stderr, "fault-x25mem pid=%d x25=%#lx:", process.pid, cpu.x[25]);
            for (uint8_t byte : state_mem) std::fprintf(stderr, " %02x", byte);
            std::fputc('\n', stderr);
          }
          uint8_t bad[96]{};
          if (copy_guest_in(*guest, cpu.x[0], bad, sizeof bad)) {
            std::fprintf(stderr, "fault-mem pid=%d x0=%#lx:", process.pid, cpu.x[0]);
            for (uint8_t byte : bad) std::fprintf(stderr, " %02x", byte);
            std::fputc('\n', stderr);
            std::fprintf(stderr, "fault-mem-ascii pid=%d:", process.pid);
            for (uint8_t byte : bad)
              std::fputc(byte >= 32 && byte < 127 ? byte : '.', stderr);
            std::fputc('\n', stderr);
          }
          for (int r = 19; r <= 28; ++r)
            std::fprintf(stderr, "fault-x%d pid=%d %#lx\n", r, process.pid, cpu.x[r]);
        }
        uint64_t fp = cpu.x[29];
        for (unsigned depth = 0; fp && depth < 12; ++depth) {
          uint64_t frame[2]{};
          if (!copy_guest_in(*guest, fp, frame, sizeof frame)) break;
          std::fprintf(stderr, "frame pid=%d fp=%#lx lr=%#lx\n", process.pid, fp, frame[1]);
          if (depth < 7) {
            uint64_t window[12]{};
            if (copy_guest_in(*guest, fp - 0x40, window, sizeof window)) {
              std::fprintf(stderr, "frame-locals pid=%d fp=%#lx:", process.pid, fp);
              for (unsigned k = 0; k < 12; ++k)
                std::fprintf(stderr, " -%#x=%#lx", 0x40 - k * 8, window[k]);
              std::fputc('\n', stderr);
              for (unsigned k = 0; k < 12; ++k) {
                const uint64_t candidate = window[k];
                if (candidate < 0x1000) continue;
                uint8_t text[1024]{};
                if (!copy_guest_in(*guest, candidate, text, sizeof text)) continue;
                if (text[0] < 32 || text[0] >= 127) continue;
                size_t n = 0;
                while (n < sizeof text && text[n] >= 32 && text[n] < 127) ++n;
                if (n < 4) continue;
                std::fprintf(stderr, "frame-str pid=%d fp=%#lx -%#x=",
                             process.pid, fp, 0x40 - k * 8);
                std::fwrite(text, 1, n, stderr);
                std::fputc('\n', stderr);
              }
            }
          }
          if (frame[0] <= fp) break;
          fp = frame[0];
        }
      }
      // Guest fatal helpers may retain a multi-line diagnostic across calls.
      auto report_reason = [&](uint64_t address, const char* label) {
        if (!address) return;
        std::string message;
        if (copy_guest_cstring(*guest, address, message) || message.empty() ||
            message.size() > 2048) return;
        for (char& c : message) {
          if (c == '\n' || c == '\r' || c == '\t') c = ' ';
          else if (static_cast<unsigned char>(c) < 32 || c == 127) return;
        }
        std::fprintf(stderr, "unrosetta2: fault pid=%d %s=%s\n",
                     process.pid, label, message.c_str());
      };
      report_reason(cpu.x[0], "message");
      report_reason(cpu.x[19], "x19");
      report_reason(cpu.x[20], "x20");
      if (std::getenv("UNROSETTA2_TRACE_WAITS")) {
        uint8_t fault_bytes[16]{};
        if (copy_guest_in(*guest, run.pc, fault_bytes, sizeof fault_bytes)) {
          std::fprintf(stderr, "unrosetta2: fault bytes at %#llx:",
                       static_cast<unsigned long long>(run.pc));
          for (uint8_t byte : fault_bytes) std::fprintf(stderr, " %02x", byte);
          std::fputc('\n', stderr);
        }
      }
      return execution_error(run.error ? run.error : "guest execution fault", run.pc);
    }
    if (run.stop == api::ExecutionStop::Budget && !sched)
      return execution_error("instruction budget exhausted without exit", run.pc);
    const uint64_t original_x1 = cpu.x[1];
    if (run.stop == api::ExecutionStop::Syscall) {
      guest->tsd = cpu.tpidrro_el0;
      Trap trap;
      trap.number = cpu.x[16];
      trap.x18 = cpu.x[18];
      trap.nzcv = cpu.nzcv;
      for (size_t i = 0; i < std::size(trap.x); ++i) trap.x[i] = cpu.x[i];
      const uint64_t before_tsd = guest->tsd;
      if (std::getenv("UNROSETTA2_TRACE_OOL_DEALLOC") &&
          (trap.number == static_cast<uint64_t>(-12) || trap.number == 12) &&
          trap.x[2] > 0 && trap.x[2] <= 0x4000 &&
          trap.x[1] >= 0x300000000ull && trap.x[1] < 0x400000000ull) {
        std::fprintf(stderr, "ool-dealloc pid=%lu pc=%#llx lr=%#llx x0=%#llx addr=%#llx size=%#llx fp=%#llx\n",
                     static_cast<unsigned long>(process.pid),
                     static_cast<unsigned long long>(cpu.pc),
                     static_cast<unsigned long long>(cpu.x[30]),
                     static_cast<unsigned long long>(cpu.x[0]),
                     static_cast<unsigned long long>(trap.x[1]),
                     static_cast<unsigned long long>(trap.x[2]),
                     static_cast<unsigned long long>(cpu.x[29]));
        uint64_t fp = cpu.x[29];
        uint64_t frame[2]{};
        if (fp && copy_guest_in(*guest, fp, frame, sizeof frame)) {
          std::fprintf(stderr, "ool-dealloc-frame fp=%#llx caller_fp=%#llx caller_lr=%#llx\n",
                       static_cast<unsigned long long>(fp),
                       static_cast<unsigned long long>(frame[0]),
                       static_cast<unsigned long long>(frame[1]));
          uint64_t out_addr = 0, obj = 0;
          uint64_t saved[4]{};
          if (copy_guest_in(*guest, fp - 0x20, saved, sizeof saved)) {
            std::fprintf(stderr, "ool-dealloc-saved x22=%#llx x21=%#llx x20=%#llx x19=%#llx\n",
                         static_cast<unsigned long long>(saved[0]),
                         static_cast<unsigned long long>(saved[1]),
                         static_cast<unsigned long long>(saved[2]),
                         static_cast<unsigned long long>(saved[3]));
            uint64_t data_ptr = saved[1], data_size = saved[2];
            if (data_ptr >= 0x1000 && data_size > 0 && data_size <= 256) {
              uint8_t db[256]{};
              size_t n = static_cast<size_t>(data_size);
              if (copy_guest_in(*guest, data_ptr, db, n)) {
                std::fprintf(stderr, "ool-dealloc-data ptr=%#llx size=%zu:",
                             static_cast<unsigned long long>(data_ptr), n);
                for (size_t i = 0; i < n && i < 128; ++i) std::fprintf(stderr, " %02x", db[i]);
                std::fputc('\n', stderr);
              }
            }
          }
          if (copy_guest_in(*guest, fp - 8, &out_addr, sizeof out_addr)) {
            std::fprintf(stderr, "ool-dealloc-caller-x19=%#llx\n",
                         static_cast<unsigned long long>(out_addr));
            if (out_addr && copy_guest_in(*guest, out_addr, &obj, sizeof obj)) {
              std::fprintf(stderr, "ool-dealloc-out=%#llx\n",
                           static_cast<unsigned long long>(obj));
              if (obj >= 0x1000) {
                uint8_t hdr[48]{};
                if (copy_guest_in(*guest, obj, hdr, sizeof hdr)) {
                  std::fprintf(stderr, "ool-dealloc-obj:");
                  for (uint8_t c : hdr) std::fprintf(stderr, " %02x", c);
                  std::fputc('\n', stderr);
                }
              }
            }
          }
        }
      }
      if (std::getenv("UNROSETTA2_TRACE_WAITS") && process.pid == 62 &&
          (trap.number == -12 || trap.number == 12)) {
        uint64_t sample[2]{};
        const bool mapped = copy_guest_in(*guest, trap.x[1], sample, sizeof sample);
        std::fprintf(stderr,
                     "vm-dealloc pid=62 addr=%#llx size=%#llx lr=%#llx mapped=%d data=%#llx/%#llx\n",
                     static_cast<unsigned long long>(trap.x[1]),
                     static_cast<unsigned long long>(trap.x[2]),
                     static_cast<unsigned long long>(cpu.x[30]), mapped,
                     static_cast<unsigned long long>(sample[0]),
                     static_cast<unsigned long long>(sample[1]));
        for (const auto& m : guest->mappings) {
          if (trap.x[1] >= m.begin && trap.x[1] < m.end)
            std::fprintf(stderr, "vm-dealloc-map begin=%#llx end=%#llx prot=%#x host=%p\n",
                         static_cast<unsigned long long>(m.begin),
                         static_cast<unsigned long long>(m.end), m.protection,
                         static_cast<void*>(m.host));
        }
        uint8_t nearby[32]{};
        if (copy_guest_in(*guest, trap.x[1] + 0x1000, nearby, sizeof nearby)) {
          std::fprintf(stderr, "vm-dealloc-near:");
          for (uint8_t c : nearby) std::fprintf(stderr, " %02x", c);
          std::fputc('\n', stderr);
        }
        uint64_t vfp = cpu.x[29];
        for (unsigned depth = 0; vfp && depth < 6; ++depth) {
          uint64_t frame[2]{};
          if (!copy_guest_in(*guest, vfp, frame, sizeof frame)) break;
          std::fprintf(stderr, "vm-dealloc-frame fp=%#llx lr=%#llx\n",
                       static_cast<unsigned long long>(vfp),
                       static_cast<unsigned long long>(frame[1]));
          if (frame[0] <= vfp) break;
          vfp = frame[0];
        }
      }
      // Darwin SIGABRT is 6 (as says kernel/signals.cpp's kDeliverableDarwinSigs);
      // other kill signals are ordinary signal delivery and keep their silence.
      const bool abort_trace =
          (trap.number == gen::B___pthread_kill || trap.number == gen::B_kill) &&
          trap.x[1] == 6;
      if (std::getenv("UNROSETTA2_TRACE_EXIT") &&
          (trap.number == gen::B_exit || abort_trace)) {
        const char* const trace_name = abort_trace ? "abort" : "exit";
        if (abort_trace)
          std::fprintf(stderr,
                       "abort-backtrace pid=%lu trap=%lu sig=%#llx port_or_pid=%#llx lr=%#llx fp=%#llx sp=%#llx\n",
                       static_cast<unsigned long>(process.pid),
                       static_cast<unsigned long>(trap.number),
                       static_cast<unsigned long long>(trap.x[1]),
                       static_cast<unsigned long long>(trap.x[0]),
                       static_cast<unsigned long long>(cpu.x[30]),
                       static_cast<unsigned long long>(cpu.x[29]),
                       static_cast<unsigned long long>(cpu.sp));
        else
          std::fprintf(stderr, "exit-backtrace pid=%lu code=%#llx lr=%#llx fp=%#llx sp=%#llx\n",
                       static_cast<unsigned long>(process.pid),
                       static_cast<unsigned long long>(cpu.x[0]),
                       static_cast<unsigned long long>(cpu.x[30]),
                       static_cast<unsigned long long>(cpu.x[29]),
                       static_cast<unsigned long long>(cpu.sp));
        if (!abort_trace && process.pid == 54) {
          for (int r = 0; r <= 28; ++r)
            std::fprintf(stderr, "exit-reg pid=54 x%d=%#llx\n", r,
                         static_cast<unsigned long long>(cpu.x[r]));
          for (int i = 0; i < 24; ++i) {
            uint64_t v = 0;
            if (!copy_guest_in(*guest, cpu.x[29] - 0x40 + i * 8, &v, sizeof v)) break;
            std::fprintf(stderr, "exit-stack pid=54 off=%d val=%#llx\n", -0x40 + i * 8,
                         static_cast<unsigned long long>(v));
          }
        }
        uint64_t fp = cpu.x[29];
        for (unsigned depth = 0; fp && depth < 8; ++depth) {
          uint64_t frame[2]{};
          if (!copy_guest_in(*guest, fp, frame, sizeof frame)) break;
          std::fprintf(stderr, "%s-frame pid=%lu depth=%u lr=%#llx\n", trace_name,
                       static_cast<unsigned long>(process.pid), depth,
                       static_cast<unsigned long long>(frame[1]));
          if (frame[0] <= fp) break;
          fp = frame[0];
        }
      }
      if (trap.number == gen::B_persona && std::getenv("UNROSETTA2_TRACE_PERSONA")) {
        std::fprintf(stderr, "persona-backtrace pid=%lu pc=%#llx lr=%#llx fp=%#llx\n",
                     static_cast<unsigned long>(process.pid),
                     static_cast<unsigned long long>(cpu.pc),
                     static_cast<unsigned long long>(cpu.x[30]),
                     static_cast<unsigned long long>(cpu.x[29]));
        uint64_t fp = cpu.x[29];
        for (unsigned depth = 0; fp && depth < 8; ++depth) {
          uint64_t frame[2]{};
          if (!copy_guest_in(*guest, fp, frame, sizeof frame)) break;
          std::fprintf(stderr, "persona-frame pid=%lu depth=%u fp=%#llx lr=%#llx\n",
                       static_cast<unsigned long>(process.pid), depth,
                       static_cast<unsigned long long>(fp),
                       static_cast<unsigned long long>(frame[1]));
          if (frame[0] <= fp) break;
          fp = frame[0];
        }
      }
      dispatch(*guest, trap);
      if (std::getenv("UNROSETTA2_TRACE_MACH_BT") &&
          (process.pid == 52 || process.pid == 54) &&
          (trap.number == 47 || trap.number == static_cast<uint64_t>(-47))) {
        std::fprintf(stderr,
                     "machbt pid=%lu result=%#llx lr=%#llx fp=%#llx a=%#llx/%#llx/%#llx/%#llx/%#llx/%#llx/%#llx/%#llx\n",
                     static_cast<unsigned long>(process.pid),
                     static_cast<unsigned long long>(trap.x[0]),
                     static_cast<unsigned long long>(cpu.x[30]),
                     static_cast<unsigned long long>(cpu.x[29]),
                     static_cast<unsigned long long>(cpu.x[0]),
                     static_cast<unsigned long long>(cpu.x[1]),
                     static_cast<unsigned long long>(cpu.x[2]),
                     static_cast<unsigned long long>(cpu.x[3]),
                     static_cast<unsigned long long>(cpu.x[4]),
                     static_cast<unsigned long long>(cpu.x[5]),
                     static_cast<unsigned long long>(cpu.x[6]),
                     static_cast<unsigned long long>(cpu.x[7]));
        if (process.pid == 52 && (trap.x[0] == 0) &&
            (cpu.x[1] & 2u) && !(cpu.x[1] & 1u)) {
          uint32_t hdr[6]{};
          if (copy_guest_in(*guest, cpu.x[0], hdr, sizeof hdr) &&
              (hdr[5] == 0x4e39 || (hdr[0] & 0x80000000u))) {
            std::fprintf(stderr, "machbt-recv pid=52 hdr=%#x/%u/%#x/%#x/%#x/%u:",
                         hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5]);
            uint32_t n = std::min<uint32_t>(hdr[1], 128);
            std::vector<uint8_t> rb(n);
            if (copy_guest_in(*guest, cpu.x[0], rb.data(), rb.size())) {
              for (uint8_t c : rb) std::fprintf(stderr, " %02x", c);
            }
            std::fputc('\n', stderr);
            if (hdr[1] >= 28) {
              uint32_t count = 0;
              uint8_t cnt[4]{};
              if (copy_guest_in(*guest, cpu.x[0] + 24, cnt, 4))
                std::memcpy(&count, cnt, 4);
              for (uint32_t d = 0; d < count && d < 4; ++d) {
                uint8_t desc[16]{};
                if (!copy_guest_in(*guest, cpu.x[0] + 28 + d * 16, desc, 16)) break;
                uint64_t addr = 0;
                uint32_t dsz = 0;
                std::memcpy(&addr, desc, 8);
                std::memcpy(&dsz, desc + 12, 4);
                std::fprintf(stderr, "machbt-recv-desc pid=52 d=%u type=%u addr=%#llx sz=%u\n",
                             d, desc[11], static_cast<unsigned long long>(addr), dsz);
                if (addr && dsz && dsz <= 4096) {
                  std::vector<uint8_t> ob(std::min<uint32_t>(dsz, 96));
                  if (copy_guest_in(*guest, addr, ob.data(), ob.size())) {
                    std::fprintf(stderr, "machbt-recv-ool pid=52 d=%u:", d);
                    for (uint8_t c : ob) std::fprintf(stderr, " %02x", c);
                    std::fputc('\n', stderr);
                  }
                }
              }
            }
          }
        }
        if (process.pid == 54 && (cpu.x[4] >> 32) == 0x4e39) {
          uint32_t size = static_cast<uint32_t>(cpu.x[2] >> 32);
          std::vector<uint8_t> mb(std::min<uint32_t>(size, 256));
          if (copy_guest_in(*guest, cpu.x[0], mb.data(), mb.size())) {
            std::fprintf(stderr, "machbt-request pid=54 size=%u:", size);
            for (uint8_t c : mb) std::fprintf(stderr, " %02x", c);
            std::fputc('\n', stderr);
            if (mb.size() >= 60) {
              for (int d = 0; d < 2; ++d) {
                uint64_t addr = 0;
                uint32_t dsz = 0;
                std::memcpy(&addr, mb.data() + 28 + d * 16, 8);
                std::memcpy(&dsz, mb.data() + 28 + d * 16 + 12, 4);
                std::vector<uint8_t> ob(std::min<uint32_t>(dsz, 96));
                if (addr && dsz && copy_guest_in(*guest, addr, ob.data(), ob.size())) {
                  std::fprintf(stderr, "machbt-ool pid=54 d=%d addr=%#llx sz=%u:",
                               d, static_cast<unsigned long long>(addr), dsz);
                  for (uint8_t c : ob) std::fprintf(stderr, " %02x", c);
                  std::fputc('\n', stderr);
                }
              }
            }
          }
        }
        uint64_t fp = cpu.x[29];
        for (unsigned depth = 0; fp && depth < 5; ++depth) {
          uint64_t frame[2]{};
          if (!copy_guest_in(*guest, fp, frame, sizeof frame)) break;
          std::fprintf(stderr, "machbt-frame pid=%lu depth=%u lr=%#llx\n",
                       static_cast<unsigned long>(process.pid), depth,
                       static_cast<unsigned long long>(frame[1]));
          if (frame[0] <= fp) break;
          fp = frame[0];
        }
      }
      if (std::getenv("UNROSETTA2_TRACE_SPECIAL_REPLY") && process.pid == 70) {
        const int64_t st = static_cast<int64_t>(trap.number);
        if (st == -25 || st == -47 || st == -50 || st == -18) {
          std::fprintf(stderr, "special-lr pid=70 mach=%lld lr=%#llx sp=%#llx\n",
                       static_cast<long long>(-st),
                       static_cast<unsigned long long>(cpu.x[30]),
                       static_cast<unsigned long long>(cpu.sp));
          uint64_t fp = cpu.x[29];
          for (unsigned depth = 0; fp && depth < 6; ++depth) {
            uint64_t frame[2]{};
            if (!copy_guest_in(*guest, fp, frame, sizeof frame)) break;
            std::fprintf(stderr, "special-frame pid=70 fp=%#llx lr=%#llx\n",
                         static_cast<unsigned long long>(fp),
                         static_cast<unsigned long long>(frame[1]));
            if (frame[0] <= fp) break;
            fp = frame[0];
          }
        }
      }
      if (!guest->memory_consistent())
        return execution_error("guest VM backend rollback failed", cpu.pc);
      cpu.x[0] = trap.x[0];
      cpu.x[1] = trap.x[1];
      cpu.x[18] = trap.x18;
      cpu.nzcv = trap.nzcv;
      if (guest->tsd != before_tsd) cpu.tsd = cpu.tpidrro_el0 = guest->tsd;
      if (guest->thread) guest->thread->tsd = guest->tsd;
    }

    if (services.deferred_wait &&
        (!sched || process.exit_via_runtime || process.pending_exec.pending()))
      return execution_error("invalid deferred guest trap state", cpu.pc);
    if (process.exit_via_runtime) return process.exit_status;
    // A worker can fork into a fresh IPC space where the child's thread
    // has the parent's main port number but a different generation key.
    // Refresh the surviving host before discarding the worker directory.
    if (main_host && process.main_thread_port &&
        (services.forked_child || main_host->thread_port != process.main_thread_port)) {
      main_host->thread_port = process.main_thread_port;
      main_host->thread_port_key =
          idroid::ipc::kobject_key(main_host->thread_port, idroid::mig::Kobj::kThread);
      if (services.forked_child) {
        main_host->host_tid = static_cast<int32_t>(::gettid());
        main_host->reply_port = 0;
      }
    }

    // Discard the parent's directory before exec can retire its ports in
    // the child IPC space. A child port may have the same numeric name.
    if (sched && std::exchange(services.forked_child, false)) {
      auto& state = *services.thread_state;
      if (!state.scheduler.rebind_main_thread(*guest, state, cpu, state.thread_port, state.tid))
        return execution_error("cannot rebind child guest scheduler", cpu.pc);
      guest->thread = main_host;
      hosts.children.clear();
      state.workqueue_threads.clear();
      state.bound_workqueue_threads.clear();
      state.workloop_threads.clear();
      state.mutex_grants.clear();
      state.identity_registered = false;
    }
    if (process.pending_exec.pending()) {
      thread::State next_state{};
      const int err = exec::replace_staged(
          process.pending_exec, guest, process.active_image, engine, cpu,
          [](Guest& candidate) { return create_engine(candidate); },
          [&](Guest& candidate, const exec::ImageTag&, const thread::CpuContext& next_cpu) -> int {
            if (!services.bsd_service) return d::EINVAL_;
            if (services.thread_state) {
              if (!thread::init(next_state, process.pid)) return d::EINVAL_;
              next_state.thread_port = process.main_thread_port;
              next_state.tid = static_cast<uint64_t>(process.pid);
              if (process.preserve_exec_signal_state) {
                next_state.signal_mask = services.thread_state->signal_mask;
                next_state.actions = services.thread_state->actions;
              }
            }
            process.preserve_exec_signal_state = false;
            // Construct only the borrowed main thread in the isolated new
            // directory. No old thread ports or state are retired here.
            if (sched) {
              const bool have_state = services.thread_state != nullptr;
              const bool have_host = main_host != nullptr;
              const bool ports_match = have_host && have_state &&
                  main_host->thread_port == process.main_thread_port;
              bool enabled = false;
              if (have_state && have_host && ports_match) {
                enabled = next_state.scheduler.enable(
                    candidate, next_state, next_cpu,
                    static_cast<uint64_t>(process.pid), hooks,
                    runtime_wait::complete_wait);
              }
              if (!have_state || !have_host || !ports_match || !enabled) {
                if (std::getenv("UNROSETTA2_TRACE_SPECIAL_REPLY"))
                  std::fprintf(stderr,
                               "unrosetta2: replace-staged EAGAIN pid=%d state=%d host=%d match=%d host_port=%#x main_port=%#x enable=%d\n",
                               process.pid, have_state, have_host, ports_match,
                               have_host ? main_host->thread_port : 0,
                               process.main_thread_port, enabled);
                return d::EAGAIN_;
              }
            }
            return 0;
          },
          [&](Guest& replacement, const exec::ImageTag& tag,
              const thread::CpuContext& next_cpu) noexcept {
            retire_gpu_client();
            // All checked preparation completed. Moving the scheduler retires
            // old owned child rights and keeps the same borrowed main port.
            static_assert(std::is_nothrow_move_assignable_v<thread::State>);
            if (services.thread_state) *services.thread_state = std::move(next_state);
            if (services.mach_state) {
              services.mach_state->guest_slice = tag.process_slice;
              services.mach_state->thread_port = process.main_thread_port;
            }
            replacement.thread = main_host;
            replacement.tsd = next_cpu.tpidrro_el0;
            if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
              std::fprintf(stderr, "unrosetta2: exec replace pid=%d tsd=%#llx pc=%#llx sp=%#llx\n",
                           process.pid, static_cast<unsigned long long>(replacement.tsd),
                           static_cast<unsigned long long>(next_cpu.pc),
                           static_cast<unsigned long long>(next_cpu.sp));
            replacement.pc = next_cpu.pc;
            replacement.sp = next_cpu.sp;
            if (main_host) {
              main_host->tsd = replacement.tsd;
              main_host->guest_tid = static_cast<uint64_t>(process.pid);
            }
            live_watches.clear();
            closed_watches.clear();
            g_workloop_ids.clear();
            services.queue_reset();
            idroid::kevent::reset_after_exec();
            // Old knotes held pointers into the mirror table until this reset.
            thread::reset_workloop_mirrors();
            services.bsd_service->vfs_for_exec()->forget_reset_kqueues();
            services.bsd_service->close_on_exec();
          });
      const auto asid = std::exchange(process.pending_asid, 0);
      const bool spawn_child = std::exchange(process.pending_spawn_child, false);
      const bool start_suspended = std::exchange(process.pending_start_suspended, false);
      if (!err) {
        if (asid) idroid::proc::set_asid(asid);
        // exec::prepare refuses set-ID images. A successful ordinary exec
        // saves the effective IDs and ends the previous image's set-ID taint.
        auto& cred = idroid::proc::cred();
        cred.svuid = cred.euid;
        cred.svgid = cred.egid;
        cred.sugid = false;
        services.bsd_service->set_main_executable(process.pending_path);
#ifdef CIDER_UNROSETTA2_PROFILE
        recording.replace(process.pending_path, profile_uuid());
#endif
        if (process.kernel_exec_images)
          record_sandbox_image(services.bsd_service->vfs_for_exec()->main_executable());
        // launchd waits for xpcproxy's SETEXEC, not the initial spawn of
        // xpcproxy. Publish only after the new image and credentials are live.
        const auto& info = process.active_image.dyld_info;
        const bool trace_hold = start_suspended && std::getenv("UNROSETTA2_TRACE_SPAWN");
        if (trace_hold) std::fprintf(stderr, "unrosetta2: spawn suspending pid=%d\n", process.pid);
        idroid::proc::publish_dyld(info.address, info.size, !spawn_child, start_suspended);
        if (trace_hold) std::fprintf(stderr, "unrosetta2: spawn resumed pid=%d\n", process.pid);
        process.pending_path.clear();
        startup_end = startup_deadline();
        continue;
      }
      process.pending_path.clear();
      // No replacement was published: continue the original stopped guest
      // with a normal BSD error result and its pre-syscall x1.
      cpu.x[0] = static_cast<uint64_t>(err);
      cpu.x[1] = original_x1;
      cpu.nzcv |= uint32_t{1} << 29;
    }

    if (!sched) continue;
    auto& state = *services.thread_state;
    const auto deferred = std::exchange(services.deferred_wait, std::nullopt);
    const bool park_now = std::exchange(state.park_after_syscall, false);
    if (park_now && std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
      std::fprintf(stderr, "unrosetta2: park_indefinite port=%#x tid=%llu\n",
                   state.thread_port, static_cast<unsigned long long>(state.tid));
    thread::Boundary boundary = deferred ?
        state.scheduler.park_boundary(*guest, state, state.actions, cpu, process.pid, *deferred) :
        park_now ? state.scheduler.park_indefinite(*guest, state, state.actions, cpu,
                                                   process.pid, std::exchange(state.returning_worker, false)) :
        state.scheduler.boundary(*guest, state, state.actions, cpu, process.pid, true);
    if (park_now && std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
      std::fprintf(stderr, "unrosetta2: park_indefinite boundary kind=%d port=%#x\n",
                   static_cast<int>(boundary.kind), state.thread_port);
    // Idle is not guest exit and has no selected CPU or thread host. Never
    // execute or synchronize the old parked continuation until a real wake,
    // timeout, or invalidation publishes a completed frame.
    bool first_poll = true;
    uint64_t trim_at = 0;
    while (boundary.kind == thread::BoundaryKind::Idle) {
      // Bound the host sleep, not the guest timeout. Even a long timed
      // wait must not prevent a Mach or workqueue event from waking its owner.
      const auto now = counter_ticks();
      // Only reclaim startup-only caches. Serving requests beyond the
      // first window predicts reuse even after a long idle spell. Making
      // a whole chain of such services recompile delays the next launch.
      if (startup_end) {
        if (!trim_at && now >= startup_end) {
          startup_end = 0;
        } else if (!trim_at) {
          trim_at = now + idle_window;
        } else if (now >= trim_at) {
          startup_end = 0;
          const size_t released = engine->trim_idle_cache();
          if (released && std::getenv("UNROSETTA2_TRACE_TIMELINE"))
            std::fprintf(stderr, "unrosetta2: idle-cache pid=%d bytes=%zu\n", process.pid, released);
        }
      }
      if (trace_parked && now >= next_park_trace &&
          (trace_selected_image || trace_pid_enabled(process.pid))) {
        state.scheduler.trace_parked(*guest, process.pid);
        next_park_trace = now + 3 * kCounterHz;
      }
      const auto until = state.scheduler.idle_until(now + kCounterHz / 500);
      if (until > now) {
        upstream::threads::WorkqueueWait wake;
        if (!poll_idle_workloops(*guest, state, std::exchange(first_poll, false)) &&
            !runtime_wait::idle_wait_until(until, [&](const timespec& ts) {
              const int err = wake.wait_until(ts);
              return err == 0 || err == ETIMEDOUT;
            }))
          return execution_error("guest scheduler clock wait failed", cpu.pc);
      }
      boundary = state.scheduler.resume_idle(*guest, state, state.actions, cpu, process.pid);
    }
    if (boundary.kind == thread::BoundaryKind::GuestExit)
      return process.main_exited ? process.exit_status : 0;
    if (boundary.kind == thread::BoundaryKind::GuestSignal) {
      if (std::getenv("UNROSETTA2_TRACE_SIGNAL")) {
        std::fprintf(stderr,
                     "unrosetta2: guest-signal pid=%d sig=%u port=%#x pc=%#llx lr=%#llx "
                     "sp=%#llx fp=%#llx x0=%#llx x1=%#llx\n",
                     process.pid, boundary.signal,
                     services.thread_state ? services.thread_state->thread_port : 0u,
                     static_cast<unsigned long long>(cpu.pc),
                     static_cast<unsigned long long>(cpu.x[30]),
                     static_cast<unsigned long long>(cpu.sp),
                     static_cast<unsigned long long>(cpu.x[29]),
                     static_cast<unsigned long long>(cpu.x[0]),
                     static_cast<unsigned long long>(cpu.x[1]));
        uint64_t fp = cpu.x[29];
        std::array<uint64_t, 24> frame_lrs{};
        for (unsigned depth = 0; fp && depth < 24; ++depth) {
          uint64_t frame[2]{};
          if (!copy_guest_in(*guest, fp, frame, sizeof frame)) break;
          frame_lrs[depth] = frame[1];
          std::fprintf(stderr, "unrosetta2: signal-frame pid=%d #%u fp=%#llx lr=%#llx\n",
                       process.pid, depth,
                       static_cast<unsigned long long>(fp),
                       static_cast<unsigned long long>(frame[1]));
          if (frame[0] <= fp) break;
          fp = frame[0];
        }
        if (std::getenv("UNROSETTA2_TRACE_OBJC") && frame_lrs[11] >= 0x4458) {
          const uint64_t base = frame_lrs[11] - 0x4458;
          for (uint64_t off : {uint64_t{0xdcd8}, uint64_t{0xdce0}, uint64_t{0xdcf0},
                               uint64_t{0xd730}, uint64_t{0xd738}, uint64_t{0xd740},
                               uint64_t{0xd750}, uint64_t{0xd758}, uint64_t{0x6318},
                               uint64_t{0x631c}, uint64_t{0x6320}, uint64_t{0x6324},
                               uint64_t{0x6328}, uint64_t{0xd878}}) {
            uint64_t words[4]{};
            if (!copy_guest_in(*guest, base + off, words, sizeof words)) continue;
            std::fprintf(stderr,
                         "unrosetta2: objc-mem pid=%d base=%#llx +%#llx = "
                         "%#llx %#llx %#llx %#llx\n",
                         process.pid, static_cast<unsigned long long>(base),
                         static_cast<unsigned long long>(off),
                         static_cast<unsigned long long>(words[0]),
                         static_cast<unsigned long long>(words[1]),
                         static_cast<unsigned long long>(words[2]),
                         static_cast<unsigned long long>(words[3]));
          }
          uint64_t bits = 0;
          if (copy_guest_in(*guest, base + 0xdcf8, &bits, sizeof bits)) {
            const uint64_t rw = bits & 0x7ffffffffff8ull;
            std::fprintf(stderr, "unrosetta2: objc-bits pid=%d bits=%#llx rw=%#llx\n",
                         process.pid, static_cast<unsigned long long>(bits),
                         static_cast<unsigned long long>(rw));
            for (uint64_t off = 0; off < 0x120; off += 8) {
              uint64_t word = 0;
              if (!copy_guest_in(*guest, rw + off, &word, sizeof word)) break;
              std::fprintf(stderr, "unrosetta2: objc-rw pid=%d +%#llx=%#llx\n",
                           process.pid, static_cast<unsigned long long>(off),
                           static_cast<unsigned long long>(word));
            }
          }
        }
        auto print_string_at = [&](const char* tag, uint64_t address) {
          if (!address) return;
          uint8_t bytes[512]{};
          if (!copy_guest_in(*guest, address, bytes, sizeof bytes)) return;
          size_t n = 0;
          while (n < sizeof bytes && bytes[n] >= 32 && bytes[n] < 127) ++n;
          if (n < 4) return;
          std::fprintf(stderr, "unrosetta2: signal-str pid=%d %s=%#llx:",
                       process.pid, tag, static_cast<unsigned long long>(address));
          std::fwrite(bytes, 1, n, stderr);
          std::fputc('\n', stderr);
        };
        for (int r = 19; r <= 28; ++r)
          print_string_at("reg", cpu.x[r]);
        uint64_t sp_words[96]{};
        if (copy_guest_in(*guest, cpu.sp, sp_words, sizeof sp_words)) {
          for (unsigned i = 0; i < 96; ++i) {
            if (sp_words[i] < 0x1000) continue;
            print_string_at("stack", sp_words[i]);
          }
        }
      }
      return 128 + static_cast<int>(boundary.signal);
    }
    if (boundary.kind == thread::BoundaryKind::Error) {
      std::fprintf(stderr, "unrosetta2: guest scheduler error: errno=%d signal=%u\n",
                   boundary.err, boundary.signal);
      return runner::kExitExecutionError;
    }
    // SVC already cleared the reservation. A budget stop can also lead
    // to a different thread or a signal handler taking over this CPU.
    if (run.stop == api::ExecutionStop::Budget && (boundary.switched || boundary.delivered))
      engine->clear_exclusive();
    if (!sync_thread())
      return execution_error("guest scheduler lost its thread host", cpu.pc);
  }
}

}  // namespace

int run(int root_fd, std::span<char*> argv,
        const runner::SessionMaterial* material,
        const runner::CliOptions* cli) {
  // Both entry modes require a real, validated root; the CLI mode selects
  // static image loading instead of treating an unconfined fd as a mode tag.
  if (root_fd < 0) {
    std::fprintf(stderr, "unrosetta2: execution requires a validated guest root\n");
    return runner::kExitImageError;
  }
  if (cli && !cli->dyld_mode) {
    if (!cli->has_session_dir || cli->has_root || material ||
        argv.empty() || argv[0] == nullptr || argv[0][0] != '/') {
      std::fprintf(stderr, "unrosetta2: static execution requires a private session root and absolute program path\n");
      return runner::kExitUsage;
    }
    if (desktop_requested(cli)) {
      std::fprintf(stderr, "unrosetta2: desktop options require a dynamic guest root\n");
      return runner::kExitUsage;
    }
    return run_static(root_fd, argv);
  }
  if (argv.empty() || argv[0] == nullptr || argv[0][0] != '/') {
    std::fprintf(stderr, "unrosetta2: dynamic guest executable must be absolute\n");
    return runner::kExitUsage;
  }

  InputFile main_file;
  InputFile dyld_file;
  std::string error;
  if (!main_file.open(root_fd, argv[0], error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", error.c_str());
    return runner::kExitImageError;
  }
  Image main_image;
  if (!parse_image(main_file, Role::Main, main_image, error)) {
    std::fprintf(stderr, "unrosetta2: %s: %s\n", argv[0], error.c_str());
    return runner::kExitImageError;
  }
  if (!dyld_file.open(root_fd, "/usr/lib/dyld", error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", error.c_str());
    return runner::kExitImageError;
  }
  Image dyld_image;
  if (!parse_image(dyld_file, Role::Dyld, dyld_image, error)) {
    std::fprintf(stderr, "unrosetta2: /usr/lib/dyld: %s\n", error.c_str());
    return runner::kExitImageError;
  }

  Cache cache;
  std::vector<Segment> cache_segments;
  if (!load_cache(root_fd, cache, cache_segments, error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", error.c_str());
    return runner::kExitImageError;
  }
  if (material) {
    if (material->arch != runner::GuestArch::kArm64e) {
      std::fprintf(stderr, "unrosetta2: session material is not ARM64e\n");
      return runner::kExitImageError;
    }
    if (material->dyld_subtype != (dyld_image.arm64e ? 2u : 0u)) {
      std::fprintf(stderr, "unrosetta2: session material dyld subtype mismatch\n");
      return runner::kExitImageError;
    }
    if (cache.uuid.empty() || cache.uuid != material->cache_uuid) {
      std::fprintf(stderr, "unrosetta2: session material cache UUID mismatch\n");
      return runner::kExitImageError;
    }
  }

  upstream::boot::DeviceLinks links;
  PrivateShmParent private_shm;
  std::string boot_error;
  const bool desktop = desktop_requested(cli);
  if (cli && !upstream::boot::apply_device_links(*cli, links, boot_error)) {
    std::fprintf(stderr, "cider: invalid device link: %s\n", boot_error.c_str());
    return runner::kExitUsage;
  }
  if (desktop && cli && cli->has_root && !cli->has_session_dir) {
    idroid::path::set_root(cli->root_path.c_str());
    if (!private_shm.create(boot_error)) {
      std::fprintf(stderr, "unrosetta2: %s\n", boot_error.c_str());
      return runner::kExitExecutionError;
    }
  }

  const api::ImageStack stack = stack_contract(kDynamicStackTop, kDynamicStackSize);
  std::optional<api::ImagePlan> main_plan, dyld_plan;
  std::vector<Segment> segments, dyld_segments;
  if (!prepare_mappings(main_image, Role::Main, stack, main_plan, segments, error) ||
      !prepare_mappings(dyld_image, Role::Dyld, stack, dyld_plan, dyld_segments, error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", error.c_str());
    return runner::kExitImageError;
  }
  const api::ImageStack& layout = main_plan ? main_plan->stack : stack;
  segments.reserve(segments.size() + dyld_segments.size() + cache_segments.size() + 4);
  segments.insert(segments.end(), dyld_segments.begin(), dyld_segments.end());
  segments.insert(segments.end(), cache_segments.begin(), cache_segments.end());

  const int pid =
      runner::first_guest_pid(cli ? cli->boot_mode : runner::BootMode::kCli);
  ProcessContext process;
  process.root_fd = root_fd;
  process.pid = pid;
  process.cache = &cache;
  process.cache_segments = &cache_segments;
  process.active_image = {main_plan ? main_plan->arch_slice : image_slice(main_image),
                          dyld_plan ? dyld_plan->arch_slice : image_slice(dyld_image),
                          dyld_image.dyld_info};
  process.commpage = build_commpage();
  add_common_segments(segments, layout.top(), layout.size, process.commpage);

  auto guest = std::make_unique<Guest>();
  if (!guest->install(segments, error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", error.c_str());
    return runner::kExitImageError;
  }
  guest->pc = dyld_plan ? dyld_plan->entry_rip : dyld_image.entry;
  guest->budget = kDynamicInstructionLimit;
  guest->cache_base = cache.base;
  guest->cache_size = cache.size;
  guest->pid = static_cast<uint64_t>(pid);
  if (!init_kernel(pid, cli, &links, boot_error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", boot_error.c_str());
    return runner::kExitExecutionError;
  }
  idroid::ThreadHost thread{};
  const uint64_t thread_port = attach_main_thread(*guest, pid, thread);
  process.main_thread_port = static_cast<uint32_t>(thread_port);

  std::vector<const char*> stack_argv;
  stack_argv.reserve(argv.size());
  for (char* arg : argv) stack_argv.push_back(arg);
  const auto apple = build_apple(argv[0], main_file, dyld_file,
                                 static_cast<int>(thread_port), cache.uuid);
  std::vector<std::string> guest_env;
  if (cli && cli->boot_mode == runner::BootMode::kLaunchd) {
    guest_env = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
                 "HOME=/var/root", "TMPDIR=/tmp/"};
  }
  if (!build_stack(*guest, layout.base, layout.top(),
                   main_image.header, stack_argv, guest_env, apple, guest->sp)) {
    std::fprintf(stderr, "unrosetta2: arguments exceed guest stack\n");
    return runner::kExitUsage;
  }
  WritableTmpDir writable_tmp;
  bsd::Service bsd_service;
  std::string service_error;
  if (!bsd_service.init(root_fd, pid, service_error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", service_error.c_str());
    return runner::kExitImageError;
  }
  bsd_service.set_main_executable(argv[0]);
  // The desktop uses the ikernel root bound by prepare_session or set_root
  // above. A standalone CLI need not have an ikernel pathname namespace.
  process.kernel_exec_images = desktop;
  if (process.kernel_exec_images)
    record_sandbox_image(bsd_service.vfs_for_exec()->main_executable());
  idroid::proc::publish_dyld(dyld_image.dyld_info.address, dyld_image.dyld_info.size, false);
  if (!bsd_service.enable_sandbox_profile(service_error)) {
    std::fprintf(stderr, "unrosetta2: sandbox profile: %s\n", service_error.c_str());
    return runner::kExitImageError;
  }
  // The reduced three-job diagnostic view must not replace desktop jobs.
  const char* profile = std::getenv("CIDER_ARM64E_LAUNCHD_PROFILE");
  if (pid == 1 && profile && std::strcmp(profile, "core") == 0 &&
      !bsd_service.enable_launchd_profile(service_error)) {
    std::fprintf(stderr, "unrosetta2: launchd profile: %s\n", service_error.c_str());
    return runner::kExitImageError;
  }
  if (bsd::Vfs* vfs = bsd_service.vfs_for_exec()) {
    vfs->set_volume_attr_pack(&pack_root_volume_attrs);
    // Pin the host-selected driver's verified identity before launchd forks.
    // Never derive this authority from the guest-writable overlay or argv.
    if (pid == 1 && cli && cli->has_gpu_socket) {
      if (const char* driver = std::getenv("CIDER_ARM64E_GPU_DRIVER")) {
        bsd::OwnedFd fd(::open(driver, O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
        if (fd.get() < 0 || !vfs->register_gpu_driver(fd.get())) {
          std::fprintf(stderr, "unrosetta2: cannot verify host GPU driver: %s\n", driver);
          return runner::kExitImageError;
        }
      }
    }
  }
  if (const char* writable = std::getenv("CIDER_ARM64E_WRITABLE_ROOT");
      writable && std::strcmp(writable, "1") == 0 &&
      !bsd_service.enable_writable_root(service_error)) {
    std::fprintf(stderr, "unrosetta2: %s\n", service_error.c_str());
    return runner::kExitImageError;
  }
  if (writable_tmp_requested()) {
    std::string tmp_error;
    if (!writable_tmp.create(tmp_error) ||
        !bsd_service.enable_writable_tmp(writable_tmp.fd, tmp_error)) {
      std::fprintf(stderr, "unrosetta2: %s\n", tmp_error.c_str());
      return runner::kExitImageError;
    }
    process.owned_tmp = true;
  }
  mach::State mach_state;
  mach_state.task_port = idroid::ipc::kTaskName;
  mach_state.host_port = idroid::ipc::kHostName;
  mach_state.thread_port = static_cast<uint32_t>(thread_port);
  mach_state.guest_slice = process.active_image.process_slice;
  mach_state.allocate_port = []() -> uint32_t { return idroid::ipc::port_allocate(1); };
  thread::State thread_state;
  if (!thread::init(thread_state, pid)) {
    std::fprintf(stderr, "unrosetta2: invalid thread service state\n");
    return runner::kExitImageError;
  }
  thread_state.thread_port = static_cast<uint32_t>(thread_port);
  thread_state.tid = static_cast<uint64_t>(pid);
  RuntimeServices services{&bsd_service, &mach_state, &thread_state, &process};
  g_services = &services;
  const bool want_scheduler =
      scheduler_requested() ||
      (cli && cli->boot_mode == runner::BootMode::kLaunchd);
  if (desktop && pid == 1) Guest::enable_file_snapshot_pool();
  const int status =
      run_machine(std::move(guest), services, process, &thread, want_scheduler);
  retire_gpu_client();
  g_services = nullptr;
  return status;
}

}  // namespace cider::unrosetta2
