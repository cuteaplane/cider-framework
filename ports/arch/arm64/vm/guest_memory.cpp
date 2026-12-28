// SPDX-License-Identifier: GPL-3.0-or-later

#include "arch/arm64/exec/backend.h"
#include "layout.h"
#include "api/host_shared_buffer.h"
#include "darwin.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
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
  while (true) {
    bool moved = false;
    for (const auto& m : mappings) {
      if (m.end <= base) continue;
      if (m.begin >= base + size) break;
      base = align_candidate(m.end, mask);
      if (!base || base > kGuestAddressLimit - size) return false;
      moved = true;
      break;
    }
    // The dyld shared cache owns its entire declared region, including
    // unmapped holes/subcache gaps. objc::inSharedCache() uses this range to
    // choose relative-selector decoding, so no anonymous allocation may land
    // inside it.
    if (!moved && reserved_end > reserved_start &&
        base < reserved_end && reserved_start < base + size) {
      base = align_candidate(reserved_end, mask);
      if (!base || base > kGuestAddressLimit - size) return false;
      moved = true;
    }
    if (!moved) break;
  }
  return true;
}

// Own uncommitted backing independently of the current address-space ledger.
struct PendingBacking {
  void* ptr;
  uint64_t size;
  ~PendingBacking() { if (ptr) munmap(ptr, size); }
  void release() noexcept { ptr = nullptr; }
};

Mapping clipped(const Mapping& m, uint64_t begin, uint64_t end) noexcept {
  Mapping result = m;
  result.begin = begin;
  result.end = end;
  result.host += begin - m.begin;
  return result;
}

// Readers may share a stopped Guest. Keep hints local to the host thread,
// never cache a backing pointer or epoch, and validate even a matching page:
// a split, exec or another Guest can put a different record at the same index.
const Mapping* find_mapping(const std::vector<Mapping>& mappings, uint64_t address,
                            uint32_t access) noexcept {
  struct Hint { uint64_t page; size_t index; };
  static thread_local Hint hints[2][16]{};
  const uint64_t page = address / kGuestPage;
  auto& hint = hints[(access & Execute) != 0][(page ^ (page >> 4) ^ (page >> 8)) & 15];
  if (hint.page == page && hint.index < mappings.size()) {
    const auto& m = mappings[hint.index];
    if (m.begin <= address && address < m.end) return &m;
  }
  const auto it = std::lower_bound(mappings.begin(), mappings.end(), address,
      [](const Mapping& m, uint64_t a) { return m.end <= a; });
  if (it == mappings.end() || it->begin > address) return nullptr;
  hint = {page, static_cast<size_t>(it - mappings.begin())};
  return &*it;
}

enum class ObserverChange { ok, rejected, rollback_failed };

// The old ledger and host backing remain live throughout these callbacks.
// Both checked deallocation and fixed replacement use the same restore path.
ObserverChange notify_mapping_change(MemoryObserver* observer,
                                     const std::vector<Mapping>& removed,
                                     const Mapping* added) {
  if (!observer) return ObserverChange::ok;
  auto restore = [&](size_t count) {
    bool restored = true;
    for (size_t i = 0; i < count; ++i)
      if (!observer->map(removed[i])) restored = false;
    return restored ? ObserverChange::rejected : ObserverChange::rollback_failed;
  };
  for (size_t i = 0; i < removed.size(); ++i) {
    const auto& m = removed[i];
    if (!observer->unmap(m.begin, m.end - m.begin)) return restore(i);
  }
  if (added && !observer->map(*added)) return restore(removed.size());
  return ObserverChange::ok;
}

int insert_mapping(std::vector<Mapping>& mappings, MemoryObserver* observer, uint64_t base,
                   uint64_t size, uint32_t protection, uint32_t maximum, uint64_t epoch) {
  if (!epoch) return -1;
  try {
    mappings.reserve(mappings.size() + 1);
  } catch (const std::bad_alloc&) {
    return -1;
  }
  void* raw = mmap(nullptr, size, host_protection(protection), MAP_PRIVATE | MAP_ANONYMOUS,
                   -1, 0);
  if (raw == MAP_FAILED) return -1;
  Mapping mapping{base, base + size, protection, maximum, static_cast<uint8_t*>(raw), epoch};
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

Guest::~Guest() {
  for (const auto& m : mappings) munmap(m.host, m.end - m.begin);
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
    mappings.push_back({s.address, s.address + s.size, s.protection, maximum, host, epoch});
  }
  return true;
}

uint8_t* Guest::translate(uint64_t address, uint64_t length, uint32_t access) const {
  if (!memory_consistent()) return nullptr;
  if (length > std::numeric_limits<uint64_t>::max() - address) return nullptr;
  const auto* m = find_mapping(mappings, address, access);
  if (!m || !m->host || (m->protection & access) != access || length > m->end - address)
    return nullptr;
  return m->host + (address - m->begin);
}

uint64_t Guest::wait_identity(uint64_t address, uint64_t length,
                              uint32_t access) const noexcept {
  if (!memory_consistent()) return 0;
  if (!length || !access || (access & ~uint32_t{7}) || length > UINT64_MAX - address)
    return 0;
  const auto* m = find_mapping(mappings, address, access);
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
  const Mapping tail{address, it->end, it->protection, it->maximum,
                     it->host + (address - it->begin), it->epoch};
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
    if (mprotect(m.host, m.end - m.begin, host_protection(m.protection)) != 0) {
      bool restored = true;
      // Re-establish even the failing interval, in case a host error
      // resulted in a partial change. An uncertain backend cannot resume.
      for (size_t j = 0; j <= i; ++j) {
        const auto& prior = changes[j].before;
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
    munmap(m.host, m.end - m.begin);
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
  switch (notify_mapping_change(observer, removed, nullptr)) {
    case ObserverChange::rejected: return fail(S::host_error);
    case ObserverChange::rollback_failed:
      vm_consistent_ = false;
      return fail(S::rollback_failed);
    case ObserverChange::ok: break;
  }

  mappings.swap(future);
  for (const auto& m : removed) munmap(m.host, m.end - m.begin);
  error = {};
  return S::ok;
}

int Guest::map_anonymous(uint64_t address, uint64_t size, uint32_t protection, bool fixed,
                         uint64_t* out) {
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
                     Read | Write | Execute, new_mapping_epoch()) != 0)
    return -1;
  *out = base;
  return 0;
}

// Build an entirely new ledger from clipped views of the OLD backing. The
// current vector and all host pages remain intact until observer publication
// completes; even a partial overlap cannot fragment the old ledger on error.
int Guest::publish_mapping(const Mapping& candidate, bool replace) {
  namespace d = idroid::darwin;
  if (!memory_consistent()) return d::EIO_;
  std::vector<Mapping> future, removed;
  try {
    future.reserve(mappings.size() + 3);
    removed.reserve(mappings.size());
    for (const auto& m : mappings) {
      if (m.end <= candidate.begin || m.begin >= candidate.end) {
        future.push_back(m);
        continue;
      }
      if (!replace) return d::ENOMEM_;
      if (m.begin < candidate.begin)
        future.push_back(clipped(m, m.begin, candidate.begin));
      removed.push_back(clipped(m, std::max(m.begin, candidate.begin),
                                   std::min(m.end, candidate.end)));
      if (m.end > candidate.end)
        future.push_back(clipped(m, candidate.end, m.end));
    }
    const auto where = std::lower_bound(future.begin(), future.end(), candidate.begin,
        [](const Mapping& m, uint64_t address) { return m.begin < address; });
    future.insert(where, candidate);
  } catch (const std::bad_alloc&) {
    return d::ENOMEM_;
  }

  switch (notify_mapping_change(observer, removed, &candidate)) {
    case ObserverChange::rejected: return d::ENOMEM_;
    case ObserverChange::rollback_failed:
      vm_consistent_ = false;
      return d::EIO_;
    case ObserverChange::ok: break;
  }
  // No allocation or fallible observer work remains. Old host fragments are
  // freed only after the sole live ownership ledger refers to the new backing.
  mappings.swap(future);
  for (const auto& m : removed) munmap(m.host, m.end - m.begin);
  return 0;
}

int Guest::map_anonymous_fixed_replace(uint64_t address, uint64_t size, uint32_t protection,
                                        uint64_t* out) {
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
  void* raw = mmap(nullptr, map_size, host_protection(protection),
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (raw == MAP_FAILED) return d::err(errno);
  PendingBacking pending{raw, map_size};
  const Mapping candidate{address, address + map_size, protection, Read | Write | Execute,
                          static_cast<uint8_t*>(raw), epoch};
  if (int error = publish_mapping(candidate, true)) return error;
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
  if (!size || size > api::HostOwnedSharedBuffer::kMaxReadOnlyFileBytes || (size & (kGuestPage - 1)))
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
  const Mapping candidate{base, base + size, permissions, permissions, view.data(), epoch};
  if (publish_mapping(candidate, false) != 0)
    return fail(memory_consistent() ? S::host_error : S::rollback_failed);
  // The guest VM ledger now owns the independent backing alias. Host owner
  // lifetime and guest receipt release remain separate.
  (void)view.release();
  address = base;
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

  // Never expose file-backed host pages to either CPU backend: even an
  // initially in-bounds file mapping may SIGBUS after the file is truncated.
  // Snapshot accessible bytes into a private anonymous mapping instead.
  // Untouched bytes (the final partial page and all subsequent pages) are
  // zero-filled by the host. Guest writes never reach the source file.
  void* raw = mmap(nullptr, map_size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (raw == MAP_FAILED) return d::err(errno);
  PendingBacking pending{raw, map_size};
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

  const Mapping candidate{base, base + map_size, protection, Read | Write | Execute,
                          bytes, epoch};
  if (int error = publish_mapping(candidate, fixed)) return error;
  pending.release();
  *out = base;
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
                     Read | Write | Execute, epoch) != 0)
    return -1;
  if (auto* out = translate(slot, 8, Write)) std::memcpy(out, &base, 8);
  return 0;
}

}  // namespace cider::unrosetta2
