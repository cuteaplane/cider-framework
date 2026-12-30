// SPDX-License-Identifier: GPL-3.0-or-later

#include "guest_memory_view.h"
#include "layout.h"
#include "api/host_shared_buffer.h"
#include "darwin.h"

#include <fcntl.h>
#include <linux/mount.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>

namespace cider::unrosetta2 {
namespace {

using arch::arm64::kGuestAddressLimit;
using arch::arm64::kMinimumAddress;
constexpr uint64_t kGuestPage = arch::arm64::kPageSize;
constexpr uint64_t kAllocHint = uint64_t{0x2'0000'0000};
enum : uint32_t { kAllocAnywhere = 1, kAllocOverwrite = 0x4000 };

// Process-wide and deliberately not derived from a guest VA, host pointer,
// guest PID or caller-provided value. Candidates prepared for exec also get
// a new identity. Exhaustion never wraps; failed allocations may burn IDs.
uint64_t new_mapping_epoch() noexcept {
  static std::atomic<uint64_t> next{1};
  uint64_t epoch = next.load(std::memory_order_relaxed);
  while (epoch != UINT64_MAX) {
    if (next.compare_exchange_weak(epoch, epoch + 1, std::memory_order_relaxed))
      return epoch;
  }
  return 0;
}

int host_protection(uint32_t p) {
  int r = PROT_NONE;
  if (p & Read) r |= PROT_READ;
  if (p & Write) r |= PROT_WRITE;
  if (p & Execute) r |= PROT_READ | PROT_EXEC;
  return r;
}

uint64_t align_up(uint64_t value, uint64_t page) {
  return (value + page - 1) & ~(page - 1);
}

uint64_t align_candidate(uint64_t value, uint64_t mask) {
  if (!mask) return value;
  if (value > std::numeric_limits<uint64_t>::max() - mask) return 0;
  return (value + mask) & ~mask;
}

bool find_gap(const std::vector<Mapping>& mappings, uint64_t hint, uint64_t size,
              uint64_t mask, uint64_t reserved_start, uint64_t reserved_end,
              uint64_t& base) {
  if (hint >= kGuestAddressLimit && hint) return false;
  base = hint ? std::max(hint, kMinimumAddress) : kAllocHint;
  if (base > kGuestAddressLimit - kGuestPage) return false;
  base = align_up(base, kGuestPage);
  base = align_candidate(base, mask);
  if (!base || base < kMinimumAddress || base > kGuestAddressLimit - size) return false;
  // The ledger is sorted and disjoint. Alignment and the cache exclusion
  // can only move base forward, so no earlier interval can block it again.
  auto next = std::partition_point(mappings.begin(), mappings.end(),
                                   [base](const Mapping& m) { return m.end <= base; });
  for (;;) {
    if (next != mappings.end() && next->begin < base + size) {
      base = align_candidate(next->end, mask);
      ++next;
    } else if (reserved_end > reserved_start && base < reserved_end &&
               reserved_start < base + size) {
      // objc::inSharedCache() also treats unmapped subcache holes as reserved.
      base = align_candidate(reserved_end, mask);
    } else {
      return true;
    }
    if (!base || base > kGuestAddressLimit - size) return false;
    while (next != mappings.end() && next->end <= base) ++next;
  }
}

// Own uncommitted backing independently of the current address-space ledger.
struct PendingBacking {
  void* ptr;
  uint64_t size;
  ~PendingBacking() { if (ptr) munmap(ptr, size); }
  void release() noexcept { ptr = nullptr; }
};

// An O_RDONLY descriptor or a read-only bind mount alone cannot prevent
// truncation through a different mount. Only use session firmware on a
// read-only superblock. Later guest mprotect may request execute access.
bool readonly_firmware(int fd) noexcept {
#if defined(SYS_statmount) && defined(STATMOUNT_BY_FD)
  struct mnt_id_req req{};
  req.size = sizeof(req);
  req.mnt_fd = fd;
  req.param = STATMOUNT_SB_BASIC | STATMOUNT_MNT_BASIC;
  struct statmount info{};
  return !syscall(SYS_statmount, &req, &info, sizeof(info), STATMOUNT_BY_FD) &&
         (info.mask & req.param) == req.param && (info.sb_flags & MS_RDONLY) &&
         !(info.mnt_attr & MOUNT_ATTR_NOEXEC);
#else
  (void)fd;
  return false;
#endif
}

// The guest may reopen all subcaches at once through a writable overlay.
// Its file can differ from the installed image. Only borrow a private view
// if the guest's entire snapshot matches, without touching guest mappings.
void* cache_snapshot(int source, uint64_t size) noexcept {
  const char* directory = std::getenv("CIDER_ARM64E_DSC_DIR");
  if (!directory || *directory != '/') return MAP_FAILED;
  char link[64], path[4096];
  std::snprintf(link, sizeof(link), "/proc/self/fd/%d", source);
  const ssize_t n = readlink(link, path, sizeof(path) - 1);
  if (n <= 0 || size_t(n) >= sizeof(path) - 1) return MAP_FAILED;
  path[n] = 0;
  const char* name = std::strrchr(path, '/');
  constexpr char prefix[] = "/dyld_shared_cache_arm64e";
  if (!name || std::strncmp(name, prefix, sizeof(prefix) - 1)) return MAP_FAILED;
  const int dir = open(directory, O_DIRECTORY | O_CLOEXEC | O_PATH);
  if (dir < 0) return MAP_FAILED;
  const int fd = openat(dir, name + 1, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  close(dir);
  if (fd < 0) return MAP_FAILED;
  struct stat st{};
  void* raw = MAP_FAILED;
  if (!fstat(fd, &st) && S_ISREG(st.st_mode) && uint64_t(st.st_size) == size &&
      readonly_firmware(fd))
    raw = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (raw == MAP_FAILED) return MAP_FAILED;

  PendingBacking view{raw, size};
  constexpr size_t chunk = 512 * 1024;
  std::unique_ptr<uint8_t[]> buffer(new (std::nothrow) uint8_t[chunk]);
  if (!buffer) return MAP_FAILED;
  for (uint64_t pos = 0; pos < size;) {
    const size_t count = std::min<uint64_t>(size - pos, chunk);
    auto* expected = static_cast<uint8_t*>(raw) + pos;
    if (pread(source, buffer.get(), count, pos) != static_cast<ssize_t>(count) ||
        std::memcmp(buffer.get(), expected, count)) return MAP_FAILED;
    // This view is still clean and unpublished. Keep the resident set of
    // the comparison bounded even for multi-gigabyte linkedit subcaches.
    madvise(expected, count, MADV_DONTNEED);
    pos += count;
  }
  view.release();
  return raw;
}

// One bounded, append-only pool inherited by the desktop's host processes.
// The source VFS descriptor is never mapped or retained. File identity is
// only an index: even a matching inode can have new bytes or a new EOF.
struct SnapshotPool {
  static constexpr size_t MiB = 1u << 20;
  static constexpr size_t capacity = 256 * MiB;
  enum State : uint32_t { empty, claiming, seen, filling, ready };
  struct Entry {
    std::atomic<uint32_t> state{empty};
    pid_t first_reader;
    dev_t device;
    ino_t inode;
    uint64_t offset, size, backing;
  };
  struct Directory {
    std::atomic<uint64_t> next{0};
    Entry entries[256];
  };
  static_assert(std::atomic<uint64_t>::is_always_lock_free &&
                std::atomic<uint32_t>::is_always_lock_free);

  Directory* index = nullptr;
  int fd = -1;

  ~SnapshotPool() {
    if (index) munmap(index, sizeof(Directory));
    if (fd >= 0) close(fd);
  }

  bool start() noexcept {
    if (index) return true;
    const int file = memfd_create("cider-snapshot", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (file < 0) return false;
    void* ptr = MAP_FAILED;
    if (!ftruncate(file, capacity) &&
        !fcntl(file, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL))
      ptr = mmap(nullptr, sizeof(Directory), PROT_READ | PROT_WRITE,
                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED) {
      close(file);
      return false;
    }
    fd = file;
    index = new (ptr) Directory{};
    return true;
  }

  // A failed or interrupted publisher burns at most one reservation. Never
  // wait for a sibling, reclaim its extent, or reuse any published bytes.
  bool publish(Entry& e, const PendingBacking& src) const noexcept {
    auto pos = index->next.load(std::memory_order_relaxed);
    do {
      if (src.size > capacity - pos) return false;
    } while (!index->next.compare_exchange_weak(pos, pos + src.size, std::memory_order_relaxed));
    for (size_t n = 0; n < src.size;) {
      const auto count = pwrite(fd, static_cast<const uint8_t*>(src.ptr) + n, src.size - n, pos + n);
      if (count < 0 && errno == EINTR) continue;
      if (count <= 0) return false;
      n += count;
    }
    e.backing = pos;
    e.state.store(ready, std::memory_order_release);
    return true;
  }

  void share(const struct stat& st, uint64_t offset, PendingBacking& src) const noexcept {
    if (!index || src.size < 2 * MiB || src.size > capacity / 2) return;
    for (auto& e : index->entries) {
      auto state = e.state.load(std::memory_order_acquire);
      if (state == empty) {
        if (!e.state.compare_exchange_strong(state, claiming)) return;
        e.first_reader = getpid();
        e.device = st.st_dev;
        e.inode = st.st_ino;
        e.offset = offset;
        e.size = src.size;
        e.state.store(seen, std::memory_order_release);
        return;  // Do not pin one-off files.
      }
      if (state == claiming || e.device != st.st_dev || e.inode != st.st_ino ||
          e.offset != offset || e.size != src.size) continue;
      if (state == filling) return;
      if (state == seen) {
        // Reopening a large file in one daemon does not establish demand
        // from another process. Leave room for genuinely shared views.
        if (e.first_reader == getpid() ||
            !e.state.compare_exchange_strong(state, filling) || !publish(e, src))
          return;
      }
      // Use COW even for read-only views: the guest can grant write access
      // later. Compare the entire snapshot including all zero-filled tails.
      void* view = mmap(nullptr, src.size, PROT_READ, MAP_PRIVATE, fd, e.backing);
      if (view == MAP_FAILED) return;
      if (std::memcmp(view, src.ptr, src.size) == 0) std::swap(view, src.ptr);
      munmap(view, src.size);
      return;
    }
  }
};

SnapshotPool snapshots;

Mapping clipped(const Mapping& m, uint64_t begin, uint64_t end) noexcept {
  Mapping result = m;
  result.begin = begin;
  result.end = end;
  result.host += begin - m.begin;
  result.object_offset += begin - m.begin;
  return result;
}

void release_mapping(const Mapping& m) noexcept {
  // Aliased ranges, including fragments created by protect or unmap, are
  // released as a unit by the last view's shared owner.
  if (m.host && !m.local_alias) munmap(m.host, m.end - m.begin);
}

enum class ObserverChange { ok, rejected, rollback_failed };

// The old ledger and host backing remain live throughout these callbacks.
// Both checked deallocation and fixed replacement use the same restore path.
// Atomic ledger replacement with one or more new mappings. Undo order is
// reverse of publication: registered additions are unmapped before any old
// mapping is restored, so a backend never observes two owners for one page.
ObserverChange notify_mapping_changes(MemoryObserver* observer,
                                      const std::vector<Mapping>& removed,
                                      std::span<const Mapping> added) {
  if (!observer) return ObserverChange::ok;
  auto restore = [&](size_t removed_count, size_t added_count) {
    bool restored = true;
    for (size_t i = added_count; i > 0; --i) {
      const auto& m = added[i - 1];
      if (!observer->unmap(m.begin, m.end - m.begin)) restored = false;
    }
    for (size_t i = 0; i < removed_count; ++i)
      if (!observer->map(removed[i])) restored = false;
    return restored ? ObserverChange::rejected : ObserverChange::rollback_failed;
  };
  for (size_t i = 0; i < removed.size(); ++i) {
    const auto& m = removed[i];
    if (!observer->unmap(m.begin, m.end - m.begin)) return restore(i, 0);
  }
  for (size_t i = 0; i < added.size(); ++i) {
    if (!observer->map(added[i])) return restore(removed.size(), i);
  }
  return ObserverChange::ok;
}

// A shared anonymous VMA owns its backing without a file descriptor. Linux
// keeps the object alive across fork and no-copy remaps until the last unmap.
void* anonymous_backing(uint64_t size, uint32_t protection, bool shared) {
  return mmap(nullptr, size, host_protection(protection),
              MAP_ANONYMOUS | (shared ? MAP_SHARED : MAP_PRIVATE), -1, 0);
}

int insert_mapping(std::vector<Mapping>& mappings, MemoryObserver* observer, uint64_t base,
                   uint64_t size, uint32_t protection, uint32_t maximum, uint64_t epoch,
                   bool shared) {
  if (!epoch) return -1;
  try {
    mappings.reserve(mappings.size() + 1);
  } catch (const std::bad_alloc&) {
    return -1;
  }
  void* raw = anonymous_backing(size, protection, shared);
  if (raw == MAP_FAILED) return -1;
  Mapping mapping{base, base + size, protection, maximum, static_cast<uint8_t*>(raw),
                  epoch, 0, epoch, shared};
  mapping.anonymous_allocation = true;
  auto pos = std::lower_bound(mappings.begin(), mappings.end(), base,
                              [](const Mapping& m, uint64_t a) { return m.begin < a; });
  pos = mappings.insert(pos, mapping);
  if (observer && !observer->map(*pos)) {
    munmap(raw, size);
    mappings.erase(pos);
    return -1;
  }
  return 0;
}

}  // namespace

bool Guest::enable_file_snapshot_pool() noexcept {
  return snapshots.start();
}

Guest::~Guest() {
  for (const auto& m : mappings) release_mapping(m);
}

bool Guest::install(std::vector<Segment>& segments, std::string& error) {
  if (!memory_consistent()) {
    error = "guest VM backend inconsistent";
    return false;
  }
  std::sort(segments.begin(), segments.end(),
            [](const Segment& a, const Segment& b) { return a.address < b.address; });
  for (size_t i = 0; i < segments.size(); ++i) {
    const auto& s = segments[i];
    if (!s.size || (s.address & (kGuestPage - 1)) || (s.size & (kGuestPage - 1)) ||
        s.address + s.size < s.address || s.address + s.size > kGuestAddressLimit) {
      error = "invalid guest VM segment range";
      return false;
    }
    if (s.data.size() > s.size || (s.protection & ~uint32_t{7})) {
      error = "invalid guest VM segment contents or protection";
      return false;
    }
    if (i && segments[i - 1].address + segments[i - 1].size > s.address) {
      error = "overlapping guest VM segments";
      return false;
    }
  }

  for (const auto& s : segments) {
    if (!s.size) continue;
    const uint64_t epoch = new_mapping_epoch();
    if (!epoch) {
      error = "guest VM mapping lifetime exhausted";
      return false;
    }
    const int host_prot = host_protection(s.protection);
    void* raw = MAP_FAILED;
    bool direct = false;
    if (s.fd >= 0 && s.data.size() >= s.size && s.offset % kGuestPage == 0) {
      struct stat st{};
      if (fstat(s.fd, &st) != 0 || s.offset > static_cast<uint64_t>(st.st_size) ||
          s.size > static_cast<uint64_t>(st.st_size) - s.offset) {
        error = "guest VM segment exceeds file bounds";
        return false;
      }
      raw = mmap(nullptr, s.size, host_prot, MAP_PRIVATE, s.fd, static_cast<off_t>(s.offset));
      direct = true;
    }
    if (raw == MAP_FAILED) {
      direct = false;
      // Initial data must be written before read-only/execute guest
      // permissions take effect on the host mapping.
      const int fill_prot = s.data.empty() ? host_prot : (PROT_READ | PROT_WRITE);
      raw = mmap(nullptr, s.size, fill_prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    if (raw == MAP_FAILED) {
      error = std::string("guest VM mapping failed: ") + std::strerror(errno);
      return false;
    }
    auto* host = static_cast<uint8_t*>(raw);
    if (!direct && !s.data.empty()) {
      std::memcpy(host, s.data.data(), s.data.size());
      if (host_prot != (PROT_READ | PROT_WRITE) &&
          mprotect(host, s.size, host_prot) != 0) {
        munmap(host, s.size);
        error = std::string("guest VM protection failed: ") + std::strerror(errno);
        return false;
      }
    }
    const uint32_t maximum = s.max_protection ? s.max_protection : s.protection;
    if (maximum & ~uint32_t{7} || (s.protection & ~maximum)) {
      munmap(host, s.size);
      error = "guest VM protection exceeds maximum";
      return false;
    }
    mappings.push_back({s.address, s.address + s.size, s.protection, maximum, host, epoch,
                        direct ? s.offset : 0, epoch, false, direct});
  }
  return true;
}

uint8_t* Guest::translate(uint64_t address, uint64_t length, uint32_t access) const {
  if (!memory_consistent()) return nullptr;
  if (length > std::numeric_limits<uint64_t>::max() - address) return nullptr;
  const auto* m = vm_detail::find_mapping(mappings, address, access);
  if (!m || !m->host || (m->protection & access) != access || length > m->end - address)
    return nullptr;
  return m->host + (address - m->begin);
}

uint64_t Guest::wait_identity(uint64_t address, uint64_t length,
                              uint32_t access) const noexcept {
  if (!memory_consistent()) return 0;
  // access == none asks only that the range is mapped, ignoring protection
  // (the PROT_NONE reservation's backing identity is still meaningful).
  if (!length || (access & ~uint32_t{7}) || length > UINT64_MAX - address)
    return 0;
  const auto* m = vm_detail::find_mapping(mappings, address, access);
  if (!m || !m->host || (m->protection & access) != access || length > m->end - address)
    return 0;
  return m->epoch;
}

void Guest::split(uint64_t address) {
  if (!address || (address & (kGuestPage - 1))) return;
  auto it = std::lower_bound(mappings.begin(), mappings.end(), address,
                             [](const Mapping& m, uint64_t a) { return m.begin < a; });
  if (it == mappings.begin()) return;
  --it;
  if (address <= it->begin || address >= it->end) return;
  const size_t index = static_cast<size_t>(it - mappings.begin());
  const Mapping tail = clipped(*it, address, it->end);
  // If vector growth fails, leave the original descriptor intact.
  mappings.insert(it + 1, tail);
  mappings[index].end = address;
}

int Guest::protect(uint64_t address, uint64_t size, uint32_t protection, bool maximum) {
  if (!memory_consistent()) return -1;
  if (!size) return 0;
  if (protection & ~uint32_t{7} || address > UINT64_MAX - size) return -1;
  const uint64_t start = address & ~(kGuestPage - 1);
  const uint64_t end = align_up(address + size, kGuestPage);
  if (end < start || end > kGuestAddressLimit || end <= start) return -1;

  uint64_t cursor = start;
  for (const auto& m : mappings) {
    if (m.end <= cursor) continue;
    if (m.begin > cursor) break;
    cursor = std::min(m.end, end);
    if (cursor >= end) break;
  }
  if (cursor < end) return -1;

  // Build new descriptors separately from the live ledger, retaining the
  // original backing and epoch on both sides of every boundary.
  struct Change { Mapping before, after; };
  std::vector<Mapping> future;
  std::vector<Change> changes;
  try {
    future.reserve(mappings.size() + 2);
    changes.reserve(mappings.size());
    for (const auto& m : mappings) {
      if (m.end <= start || m.begin >= end) {
        future.push_back(m);
        continue;
      }
      if (protection & ~m.maximum) return -1;
      if (m.begin < start) future.push_back(clipped(m, m.begin, start));
      const Mapping prior = clipped(m, std::max(m.begin, start), std::min(m.end, end));
      Mapping next = prior;
      next.protection = maximum ? (next.protection & protection) : protection;
      next.maximum = maximum ? protection : next.maximum;
      changes.push_back({prior, next});
      future.push_back(next);
      if (m.end > end) future.push_back(clipped(m, end, m.end));
    }
  } catch (const std::bad_alloc&) {
    return -1;
  }

  auto restore_observer = [&](size_t count) {
    if (!observer) return true;
    bool restored = true;
    for (size_t i = 0; i < count; ++i) {
      const auto& m = changes[i].before;
      if (!observer->protect(m.begin, m.end - m.begin, m.protection)) restored = false;
    }
    return restored;
  };
  // Backends see virtual changes at a stopped boundary. A rejected observer
  // transition publishes nothing, including no partial splitting of the VM.
  if (observer) {
    for (size_t i = 0; i < changes.size(); ++i) {
      const auto& m = changes[i].after;
      if (!observer->protect(m.begin, m.end - m.begin, m.protection)) {
        if (!restore_observer(i)) vm_consistent_ = false;
        return -1;
      }
    }
  }
  for (size_t i = 0; i < changes.size(); ++i) {
    const auto& m = changes[i].after;
    // Local aliases share a non-executable host buffer. Access is checked
    // per guest VA by the ledger and the backend registrations above.
    if (m.local_alias) continue;
    if (mprotect(m.host, m.end - m.begin, host_protection(m.protection)) != 0) {
      bool restored = true;
      // Re-establish even the failing interval, in case a host error
      // resulted in a partial change. An uncertain backend cannot resume.
      for (size_t j = 0; j <= i; ++j) {
        const auto& prior = changes[j].before;
        if (prior.local_alias) continue;
        if (mprotect(prior.host, prior.end - prior.begin, host_protection(prior.protection)) != 0)
          restored = false;
      }
      if (!restore_observer(changes.size())) restored = false;
      if (!restored) vm_consistent_ = false;
      return -1;
    }
  }
  mappings.swap(future);
  return 0;
}

int Guest::deallocate(uint64_t address, uint64_t size) {
  if (!memory_consistent()) return -1;
  if (!size) return 0;
  if (address > std::numeric_limits<uint64_t>::max() - size) return -1;
  const uint64_t start = address & ~(kGuestPage - 1);
  const uint64_t end = align_up(address + size, kGuestPage);
  if (end <= start || end > kGuestAddressLimit) return -1;
  split(start);
  split(end);
  auto it = std::lower_bound(mappings.begin(), mappings.end(), start,
                             [](const Mapping& m, uint64_t a) { return m.begin < a; });
  while (it != mappings.end() && it->begin < end) {
    const auto m = *it;
    if (observer && !observer->unmap(m.begin, m.end - m.begin)) return -1;
    release_mapping(m);
    it = mappings.erase(it);
  }
  return 0;
}

api::VmStatus Guest::deallocate_checked(api::GuestRange range, api::VmError& error,
                                         uint64_t expected_epoch) {
  using S = api::VmStatus;
  const auto fail = [&](S status) {
    error = {};
    error.status = status;
    error.failing_start = range.start;
    error.failing_size = range.size();
    return status;
  };
  if (!memory_consistent()) return fail(S::host_error);
  if (range.start > range.end) return fail(S::overflow);
  if (range.empty() || range.end > kGuestAddressLimit) return fail(S::invalid_argument);
  if (!range.is_aligned(kGuestPage)) return fail(S::misaligned);

  // Receipt release also refuses a range that cuts off any still-mapped
  // fragment of the same backing. The ordinary explicit deallocation
  // operation accepts any fully mapped, aligned subrange.
  uint64_t cursor = range.start;
  for (const auto& m : mappings) {
    const api::GuestRange existing{m.begin, m.end};
    if (expected_epoch && m.epoch == expected_epoch &&
        (m.begin < range.start || m.end > range.end)) return fail(S::not_reserved);
    if (!existing.overlaps(range)) continue;
    if (m.begin > cursor || !m.host) return fail(expected_epoch ? S::not_reserved : S::unmapped);
    if (expected_epoch && m.epoch != expected_epoch) return fail(S::not_reserved);
    cursor = std::min(m.end, range.end);
  }
  if (cursor != range.end) return fail(expected_epoch ? S::not_reserved : S::unmapped);

  std::vector<Mapping> future, removed;
  try {
    future.reserve(mappings.size() + 2);
    removed.reserve(mappings.size());
    for (const auto& m : mappings) {
      if (m.end <= range.start || m.begin >= range.end) {
        future.push_back(m);
        continue;
      }
      if (m.begin < range.start) future.push_back(clipped(m, m.begin, range.start));
      removed.push_back(clipped(m, std::max(m.begin, range.start), std::min(m.end, range.end)));
      if (m.end > range.end) future.push_back(clipped(m, range.end, m.end));
    }
  } catch (const std::bad_alloc&) {
    return fail(S::out_of_memory);
  }
  switch (notify_mapping_changes(observer, removed, {})) {
    case ObserverChange::rejected: return fail(S::host_error);
    case ObserverChange::rollback_failed:
      vm_consistent_ = false;
      return fail(S::rollback_failed);
    case ObserverChange::ok: break;
  }

  mappings.swap(future);
  for (const auto& m : removed) release_mapping(m);
  error = {};
  return S::ok;
}

int Guest::map_anonymous(uint64_t address, uint64_t size, uint32_t protection, bool fixed,
                         uint64_t* out, bool shared) {
  if (!memory_consistent()) return -1;
  if (!out || !size || size > kGuestAddressLimit || (protection & ~uint32_t{7})) return -1;
  const uint64_t map_size = align_up(size, kGuestPage);
  if (map_size < size || map_size > kGuestAddressLimit - kMinimumAddress) return -1;
  uint64_t base = 0;
  if (fixed) {
    if (address < kMinimumAddress || (address & (kGuestPage - 1)) ||
        address > kGuestAddressLimit - map_size)
      return -1;
    base = address;
    const uint64_t end = base + map_size;
    for (const auto& m : mappings)
      if (m.begin < end && base < m.end) return -1;
  } else if (!find_gap(mappings, address, map_size, 0, cache_base,
                       cache_size && cache_base <= kGuestAddressLimit - cache_size
                           ? cache_base + cache_size : 0, base)) {
    return -1;
  }
  // Preserve normal maximum-protection semantics; allocate a fresh backing ID.
  if (insert_mapping(mappings, observer, base, map_size, protection,
                     Read | Write | Execute, new_mapping_epoch(), shared) != 0)
    return -1;
  *out = base;
  return 0;
}

// Build an entirely new ledger from clipped views of the OLD backing. The
// current vector and all host pages remain intact until observer publication
// completes; even a partial overlap cannot fragment the old ledger on error.
int Guest::publish_mappings(std::span<const Mapping> candidates, bool replace) {
  namespace d = idroid::darwin;
  if (!memory_consistent()) return d::EIO_;
  if (candidates.empty()) return 0;
  // A private no-copy remap can also replace source backing. Stage both
  // ranges in one observer transaction, preserving every intervening page.
  for (size_t i = 1; i < candidates.size(); ++i)
    if (candidates[i].begin < candidates[i - 1].end) return d::ENOMEM_;
  std::vector<Mapping> future, removed;
  try {
    future.reserve(mappings.size() + candidates.size() + 2);
    removed.reserve(mappings.size());
    auto next = candidates.begin();
    for (const auto& m : mappings) {
      while (next != candidates.end() && next->end <= m.begin) ++next;
      uint64_t cursor = m.begin;
      for (auto it = next; it != candidates.end() && it->begin < m.end; ++it) {
        if (!replace) return d::ENOMEM_;
        if (cursor < it->begin) future.push_back(clipped(m, cursor, it->begin));
        cursor = std::min(m.end, it->end);
        removed.push_back(clipped(m, std::max(m.begin, it->begin), cursor));
      }
      if (cursor < m.end) future.push_back(clipped(m, cursor, m.end));
    }
    const auto kept = future.size();
    future.insert(future.end(), candidates.begin(), candidates.end());
    std::inplace_merge(future.begin(), future.begin() + kept, future.end(),
                       [](const Mapping& a, const Mapping& b) { return a.begin < b.begin; });
  } catch (const std::bad_alloc&) {
    return d::ENOMEM_;
  }
  switch (notify_mapping_changes(observer, removed, candidates)) {
    case ObserverChange::rejected: return d::ENOMEM_;
    case ObserverChange::rollback_failed:
      vm_consistent_ = false;
      return d::EIO_;
    case ObserverChange::ok: break;
  }
  mappings.swap(future);
  for (const auto& m : removed) release_mapping(m);
  return 0;
}

int Guest::map_anonymous_fixed_replace(uint64_t address, uint64_t size, uint32_t protection,
                                        uint64_t* out, bool shared) {
  namespace d = idroid::darwin;
  if (!memory_consistent()) return d::EIO_;
  if (!out || !size || (protection & ~uint32_t{7}) || (address & (kGuestPage - 1)))
    return d::EINVAL_;
  if (size > kGuestAddressLimit - kMinimumAddress) return d::ENOMEM_;
  const uint64_t map_size = align_up(size, kGuestPage);
  if (map_size < size || address < kMinimumAddress || address > kGuestAddressLimit - map_size)
    return d::ENOMEM_;
  const uint64_t epoch = new_mapping_epoch();
  if (!epoch) return d::ENOMEM_;
  void* raw = anonymous_backing(map_size, protection, shared);
  if (raw == MAP_FAILED) return d::err(errno);
  PendingBacking pending{raw, map_size};
  Mapping candidate{address, address + map_size, protection, Read | Write | Execute,
                    static_cast<uint8_t*>(raw), epoch, 0, epoch, shared};
  candidate.anonymous_allocation = true;
  if (int error = publish_mappings({&candidate, 1}, true)) return error;
  pending.release();
  *out = address;
  return 0;
}

api::VmStatus Guest::map_host_shared(const api::HostOwnedSharedBuffer& backing, uint64_t hint,
                                       api::MemoryProtection protection, bool fixed_no_replace,
                                       uint64_t& address, api::VmError& error) {
  using S = api::VmStatus;
  static_assert(api::HostOwnedSharedBuffer::kAlignment == kGuestPage);
  const uint64_t size = backing.size();
  const auto fail = [&](S status) {
    error = {};
    error.status = status;
    error.failing_start = hint;
    error.failing_size = size;
    return status;
  };
  if (!memory_consistent()) return fail(S::host_error);
  if (!api::is_valid_protection(protection)) return fail(S::invalid_argument);
  if (api::has_protection(protection, api::MemoryProtection::execute))
    return fail(S::permission_denied);
  const size_t limit = backing.device_range()
      ? api::HostOwnedSharedBuffer::kMaxDeviceBytes
      : api::HostOwnedSharedBuffer::kMaxReadOnlyFileBytes;
  if (!size || size > limit || (size & (kGuestPage - 1)))
    return fail(S::invalid_argument);
  if (hint >= kGuestAddressLimit) return fail(S::invalid_argument);
  uint64_t base = 0;
  if (fixed_no_replace) {
    if (hint & (kGuestPage - 1)) return fail(S::misaligned);
    if (hint < kMinimumAddress || hint > kGuestAddressLimit - size)
      return fail(S::invalid_argument);
    base = hint;
    const api::GuestRange desired{base, base + size};
    for (const auto& m : mappings) {
      const api::GuestRange existing{m.begin, m.end};
      if (existing.overlaps(desired)) {
        fail(S::overlap);
        error.conflict_range = existing;
        return S::overlap;
      }
    }
  } else if (!find_gap(mappings, hint, size, 0, cache_base,
                       cache_size && cache_base <= kGuestAddressLimit - cache_size
                           ? cache_base + cache_size : 0, base)) {
    return fail(S::out_of_memory);
  }
  const uint64_t epoch = new_mapping_epoch();
  if (!epoch) return fail(S::out_of_memory);

  // This is a second MAP_SHARED alias produced by the fixed-size, sealed
  // host-owned factory, not a snapshot and not an arbitrary host fd. The
  // RAII view keeps ownership until guest publication has actually succeeded.
  api::HostSharedView view;
  if (auto status = backing.map_guest_view(protection, view, error); status != S::ok) {
    error.failing_start = hint;
    return status;
  }
  if (!view.data() || view.size() != size) return fail(S::host_error);
  const uint32_t permissions = static_cast<uint32_t>(protection);
  const Mapping candidate{base, base + size, permissions, permissions, view.data(), epoch,
                          0, epoch, true, true};
  if (publish_mappings({&candidate, 1}, false) != 0)
    return fail(memory_consistent() ? S::host_error : S::rollback_failed);
  // The guest VM ledger now owns the independent backing alias. Host owner
  // lifetime and guest receipt release remain separate.
  (void)view.release();
  address = base;
  error = {};
  return S::ok;
}

api::VmStatus Guest::promote_local_aliases(const api::HostOwnedSharedBuffer& backing,
                                           uint64_t address, std::vector<api::SharedAlias>& aliases,
                                           api::VmError& error) {
  using S = api::VmStatus;
  using P = api::MemoryProtection;
  const uint64_t size = backing.size();
  auto fail = [&](S status) {
    error = {};
    error.status = status;
    error.failing_start = address;
    error.failing_size = size;
    return status;
  };
  if (!memory_consistent()) return fail(S::host_error);
  if (!size || backing.device_range() || (address & (kGuestPage - 1)))
    return fail(S::invalid_argument);
  const auto* source = vm_detail::find_mapping(mappings, address, Read);
  if (!source || !source->host || size > source->end - address) return fail(S::unmapped);
  if (!(source->protection & Read)) return fail(S::permission_denied);
  if (!source->local_alias) {
    aliases.clear();
    error = {};
    return S::ok;
  }
  // An already exported view must reuse its file. Replacing it here would
  // disconnect existing clients outside this Guest.
  if (source->external) return fail(S::address_conflict);

  api::HostSharedView view;
  if (auto status = backing.map_guest_view(P::read | P::write, view, error); status != S::ok)
    return status;
  const auto object = new_mapping_epoch();
  if (!object) return fail(S::out_of_memory);
  std::vector<Mapping> candidates;
  std::vector<api::SharedAlias> receipts;
  try {
    std::shared_ptr<uint8_t> owner(view.release(), [size](uint8_t* p) { munmap(p, size); });
    // Match the live local owner, then intersect offsets within that owner.
    // A protection split or partial remap can cover only part of the file.
    const uint64_t start = (source->host - source->local_alias.get()) + (address - source->begin);
    for (const auto& m : mappings) {
      if (m.local_alias != source->local_alias) continue;
      const uint64_t offset = m.host - m.local_alias.get();
      const uint64_t lo = std::max(start, offset);
      const uint64_t hi = std::min(start + size, offset + (m.end - m.begin));
      if (lo >= hi) continue;
      if (m.protection & Execute) return fail(S::permission_denied);
      const uint64_t epoch = new_mapping_epoch();
      if (!epoch) return fail(S::out_of_memory);
      const uint64_t begin = m.begin + (lo - offset);
      const uint64_t end = begin + (hi - lo);
      candidates.push_back({begin, end, m.protection, m.maximum & (Read | Write),
                            owner.get() + (lo - start), epoch, lo - start, object,
                            true, true, false, owner});
      receipts.push_back({{{begin, end}, {epoch}}, lo - start, static_cast<P>(m.protection)});
    }
  } catch (const std::bad_alloc&) {
    return fail(S::out_of_memory);
  }
  if (publish_mappings(candidates, true) != 0)
    return fail(memory_consistent() ? S::host_error : S::rollback_failed);
  aliases.swap(receipts);
  error = {};
  return S::ok;
}

int Guest::map_file(uint64_t address, uint64_t size, uint32_t protection, bool fixed,
                    int host_fd, uint64_t file_size, uint64_t offset, uint64_t* out) {
  namespace d = idroid::darwin;
  if (!memory_consistent()) return d::EIO_;
  if (!out || !size || (protection & ~uint32_t{7}) || (offset & (kGuestPage - 1)))
    return d::EINVAL_;
  if (size > kGuestAddressLimit - kMinimumAddress) return d::ENOMEM_;
  const uint64_t map_size = align_up(size, kGuestPage);
  constexpr auto max_offset = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
  if (offset > max_offset) return d::EINVAL_;
  if (map_size > max_offset - offset) return d::EOVERFLOW_;
  uint64_t base = 0;
  if (fixed) {
    if (address & (kGuestPage - 1)) return d::EINVAL_;
    if (address < kMinimumAddress || address > kGuestAddressLimit - map_size)
      return d::ENOMEM_;
    base = address;
  } else {
    const uint64_t reserved_end =
        cache_size && cache_base <= kGuestAddressLimit - cache_size
            ? cache_base + cache_size : 0;
    if (!find_gap(mappings, address, map_size, 0, cache_base, reserved_end, base) &&
        !find_gap(mappings, 0, map_size, 0, cache_base, reserved_end, base))
      return d::ENOMEM_;
  }

  struct stat st{};
  if (fstat(host_fd, &st) < 0) return d::err(errno);
  if (!S_ISREG(st.st_mode)) return d::ENODEV_;
  const int mode = fcntl(host_fd, F_GETFL);
  if (mode < 0) return d::err(errno);
  if ((mode & O_ACCMODE) != O_RDONLY || (mode & O_PATH)) return d::EACCES_;
  if (st.st_size < 0) return d::EIO_;
  file_size = std::min<uint64_t>(file_size, st.st_size);
  const uint64_t epoch = new_mapping_epoch();
  if (!epoch) return d::ENOMEM_;

  void* raw = MAP_FAILED;
  if (snapshots.index && protection == Read && !offset && map_size == file_size &&
      map_size == uint64_t(st.st_size) && map_size >= (16u << 20))
    raw = cache_snapshot(host_fd, map_size);
  const bool backed = raw != MAP_FAILED;
  // Never map a mutable source descriptor: a later truncate can SIGBUS.
  // Anonymous storage also supplies any required zero-filled tail.
  if (!backed)
    raw = mmap(nullptr, map_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (raw == MAP_FAILED) return d::err(errno);
  PendingBacking pending{raw, map_size};
  if (!backed) {
    auto* bytes = static_cast<uint8_t*>(raw);
    const uint64_t available = offset < file_size
        ? std::min(map_size, file_size - offset) : 0;
    uint64_t filled = 0;
    while (filled < available) {
      const size_t count = std::min<uint64_t>(available - filled, 1u << 20);
      const ssize_t n = pread(host_fd, bytes + filled, count, static_cast<off_t>(offset + filled));
      if (n < 0 && errno == EINTR) continue;
      if (n < 0) return d::err(errno);
      if (!n) break;  // file was shortened since fstat; leave the tail zero
      filled += static_cast<uint64_t>(n);
    }
    if (mprotect(raw, map_size, host_protection(protection)) != 0) return d::err(errno);

    if (protection == Read && filled == available && available > map_size - kGuestPage)
      snapshots.share(st, offset, pending);
  }
  const Mapping candidate{base, base + map_size, protection, Read | Write | Execute,
                          static_cast<uint8_t*>(pending.ptr), epoch};
  if (int error = publish_mappings({&candidate, 1}, fixed)) return error;
  pending.release();
  *out = base;
  return 0;
}

// Private no-copy views share one process-private host buffer. Device
// mappings retain their existing shared VMA. Only copy=true takes a snapshot.
int Guest::remap(uint64_t* addr_io, uint64_t size, uint64_t mask, uint32_t flags, uint64_t src,
                 bool copy, int* cur, int* max, bool prot_inout) {
  constexpr int kKernInvalidAddress = 1;
  constexpr int kKernProtectionFailure = 2;
  constexpr int kKernNoSpace = 3;
  constexpr int kKernInvalidArgument = 4;
  if (!memory_consistent()) return kKernNoSpace;
  if (!addr_io || !cur || !max || !size) return kKernInvalidArgument;
  const uint64_t off = src & (kGuestPage - 1);
  if (size > UINT64_MAX - off || size + off > UINT64_MAX - (kGuestPage - 1))
    return kKernInvalidAddress;
  const uint64_t span = size + off;
  const uint64_t len = align_up(span, kGuestPage);
  const uint64_t start = src - off;
  if (len < span || start >= kGuestAddressLimit || len > kGuestAddressLimit - start)
    return kKernInvalidAddress;

  // Gather the source mapping pieces so a range crossing protection
  // boundaries keeps each piece's protection in the destination.
  const uint64_t end = start + len;
  const auto first = std::lower_bound(mappings.begin(), mappings.end(), start,
      [](const Mapping& m, uint64_t address) { return m.end <= address; });
  auto last = first;
  for (uint64_t cursor = start; cursor < end; ++last) {
    if (last == mappings.end() || last->begin > cursor || !last->host)
      return kKernInvalidAddress;
    cursor = last->end;
  }
  const std::span<const Mapping> pieces(first, last);

  uint32_t req_cur = 0;
  if (prot_inout) {
    req_cur = static_cast<uint32_t>(*cur);
    const auto req_max = static_cast<uint32_t>(*max);
    if ((req_cur & ~7) || (req_max & ~7) || (req_cur & ~req_max))
      return kKernInvalidArgument;
    if ((req_max & (Write | Execute)) == (Write | Execute))
      return kKernProtectionFailure;
  }
  for (const auto& piece : pieces) {
    if (copy) {
      if (!(piece.protection & Read)) return kKernProtectionFailure;
    } else if (prot_inout && (piece.protection & req_cur) != req_cur) {
      return kKernProtectionFailure;
    }
  }

  uint64_t hint = *addr_io;
  const bool anywhere = (flags & 1u) != 0;
  const bool overwrite = (flags & 0x4000u) != 0;
  uint64_t base = 0;
  if (anywhere) {
    const uint64_t reserved_end =
        cache_size && cache_base <= kGuestAddressLimit - cache_size
            ? cache_base + cache_size : 0;
    if (!find_gap(mappings, hint, len, mask, cache_base, reserved_end, base))
      return kKernNoSpace;
  } else {
    if ((hint & (kGuestPage - 1)) || (mask && (hint & mask)))
      return kKernInvalidArgument;
    if (hint < kMinimumAddress || hint > kGuestAddressLimit - len)
      return kKernInvalidArgument;
    base = hint;
    for (const auto& m : mappings) {
      if (m.begin < base + len && base < m.end) {
        if (!overwrite) return kKernNoSpace;
        break;
      }
    }
  }

  std::vector<Mapping> candidates;
  try {
    candidates.reserve(2 * pieces.size() + 1);
  } catch (const std::bad_alloc&) {
    return kKernNoSpace;
  }
  auto discard = [&]() {
    for (const auto& c : candidates) release_mapping(c);
    candidates.clear();
  };
  for (const auto& m : pieces) {
    const auto piece = clipped(m, std::max(m.begin, start), std::min(m.end, end));
    const uint64_t dbegin = base + (piece.begin - start);
    const uint64_t dend = base + (piece.end - start);
    const uint64_t plen = dend - dbegin;
    const uint64_t epoch = new_mapping_epoch();
    if (!epoch) {
      discard();
      return kKernNoSpace;
    }
    if (!copy && (!piece.shared || piece.local_alias)) {
      Mapping view = piece;
      if (!view.local_alias) {
        if (!(piece.protection & Read)) {
          discard();
          return kKernProtectionFailure;
        }
        auto* bytes = static_cast<uint8_t*>(anonymous_backing(plen, Read | Write, false));
        if (bytes == MAP_FAILED) {
          discard();
          return kKernNoSpace;
        }
        try {
          view.local_alias.reset(bytes, [plen](uint8_t* p) { munmap(p, plen); });
        } catch (const std::bad_alloc&) {
          // shared_ptr invokes the supplied deleter on allocation failure.
          discard();
          return kKernNoSpace;
        }
        std::memcpy(bytes, piece.host, plen);
        view.host = bytes;
        view.shared = true;
        // Keep the source's receipt and object offset. A fixed overlapping
        // destination supersedes only the intersecting source pages.
        if (view.begin < base)
          candidates.push_back(clipped(view, view.begin, std::min(view.end, base)));
        if (view.end > base + len)
          candidates.push_back(clipped(view, std::max(view.begin, base + len), view.end));
      }
      view.begin = dbegin;
      view.end = dend;
      view.epoch = epoch;
      candidates.push_back(view);
      continue;
    }
    // Linux clones a shareable mapping at a new VA when old_size is zero.
    // In particular an IOSurface alias must keep the same device pages.
    const bool alias = !copy && piece.shared;
    void* raw = alias ? mremap(piece.host, 0, plen, MREMAP_MAYMOVE) : MAP_FAILED;
    if (raw == MAP_FAILED) {
      if (alias) {
        discard();
        return kKernNoSpace;
      }
      if (!(piece.protection & Read)) {
        discard();
        return kKernProtectionFailure;
      }
      raw = mmap(nullptr, plen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (raw == MAP_FAILED) {
        discard();
        return kKernNoSpace;
      }
      std::memcpy(raw, piece.host, plen);
      const int prot = host_protection(piece.protection);
      if (prot != (PROT_READ | PROT_WRITE) && mprotect(raw, plen, prot) != 0) {
        munmap(raw, plen);
        discard();
        return kKernProtectionFailure;
      }
    }
    auto* dst = static_cast<uint8_t*>(raw);
    uint32_t maximum = (piece.maximum ? piece.maximum : piece.protection) & 7u;
    if ((piece.protection & ~maximum) != 0) maximum = piece.protection & 7u;
    candidates.push_back({dbegin, dend, piece.protection & 7u, maximum, dst, epoch,
                          alias ? piece.object_offset : 0, alias ? piece.object_id : epoch,
                          alias, alias && piece.external});
  }
  // Destination conflicts were rejected above unless overwrite was set.
  // Extra candidates replace the old private source ranges atomically.
  const bool promoted = candidates.size() > pieces.size();
  if (promoted)
    std::sort(candidates.begin(), candidates.end(),
              [](const Mapping& a, const Mapping& b) { return a.begin < b.begin; });
  const auto first_view = std::lower_bound(candidates.begin(), candidates.end(), base,
      [](const Mapping& m, uint64_t address) { return m.begin < address; });
  if (publish_mappings(candidates, overwrite || promoted) != 0) {
    discard();
    return kKernNoSpace;
  }
  *cur = static_cast<int>(first_view->protection);
  *max = static_cast<int>(first_view->maximum);
  *addr_io = base + off;
  return 0;
}

int Guest::allocate(uint64_t slot, uint64_t size, uint64_t mask, uint32_t flags,
                    uint32_t protection) {
  if (!memory_consistent()) return -1;
  // XNU accepts VM_FLAGS tags/aliases and advisory allocation hints. Only
  // ANYWHERE and OVERWRITE change our placement semantics; reject unknown bits.
  constexpr uint32_t kAllocKnownFlags =
      kAllocAnywhere | 0x2u /* PURGABLE */ | 0x4u /* 4GB_CHUNK */ |
      0x8u /* RANDOM_ADDR */ | 0x10u /* NO_CACHE */ |
      0x20u /* RESILIENT_CODESIGN */ | 0x40u /* RESILIENT_MEDIA */ |
      0x80u /* PERMANENT */ | 0x1000u /* TPRO */ | kAllocOverwrite |
      0x70000u /* SUPERPAGE_MASK */ | 0x100000u /* RETURN_DATA_ADDR */ |
      0x800000u /* RETURN_4K_DATA_ADDR */ | 0xFF000000u /* ALIAS_MASK */;
  if (!size || size > kGuestAddressLimit || (protection & ~uint32_t{7}) ||
      (flags & ~kAllocKnownFlags)) return -1;
  const uint64_t map_size = align_up(std::max<uint64_t>(size, kGuestPage), kGuestPage);
  if (map_size < size || map_size > kGuestAddressLimit - kMinimumAddress) return -1;
  auto* hint_ptr = translate(slot, 8, Read | Write);
  if (!hint_ptr) return -1;
  uint64_t hint = 0;
  std::memcpy(&hint, hint_ptr, 8);
  // Acquire before any potential overwrite so exhaustion cannot remove old
  // mappings. A failed placement simply consumes this identity.
  const uint64_t epoch = new_mapping_epoch();
  if (!epoch) return -1;

  uint64_t base = 0;
  if (flags & kAllocAnywhere) {
    const uint64_t reserved_end =
        cache_size && cache_base <= kGuestAddressLimit - cache_size
            ? cache_base + cache_size : 0;
    if (!find_gap(mappings, hint, map_size, mask, cache_base, reserved_end, base))
      return -1;
  } else {
    if (hint < kMinimumAddress || (hint & (kGuestPage - 1)) ||
        hint > kGuestAddressLimit - map_size)
      return -1;
    base = hint;
    const uint64_t end = base + map_size;
    if (flags & kAllocOverwrite) {
      if (deallocate(base, map_size) != 0) return -1;
    } else {
      for (const auto& m : mappings)
        if (m.begin < end && base < m.end) return -1;
    }
  }

  // Preserve Mach anonymous allocations' existing maximum-protection semantics.
  if (insert_mapping(mappings, observer, base, map_size, protection,
                     Read | Write | Execute, epoch, false) != 0)
    return -1;
  if (auto* out = translate(slot, 8, Write)) std::memcpy(out, &base, 8);
  return 0;
}

}  // namespace cider::unrosetta2
