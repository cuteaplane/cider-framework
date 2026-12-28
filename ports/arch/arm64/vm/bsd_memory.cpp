// SPDX-License-Identifier: GPL-3.0-or-later

#include "arch/arm64/vm/bsd_memory.h"
#include "arch/arm64/contract/adapter.h"

#include "darwin.h"
#include "gen/trap_names.inc"
#include "upstream/bsd/guest_vfs.h"
#include <algorithm>
#include <cstring>
#include <limits>
#include <sys/mman.h>

namespace cider::unrosetta2::bsd_memory {
namespace {

namespace d = idroid::darwin;
namespace gen = idroid::gen;

constexpr uint64_t kPageMask = kPageSize - 1;

Result fail(int err) { return Result{err, 0}; }

bool align_up_checked(uint64_t value, uint64_t& out) {
  if (value > std::numeric_limits<uint64_t>::max() - kPageMask) return false;
  out = (value + kPageMask) & ~kPageMask;
  return true;
}

// mmap(addr, len, prot, flags, fd, offset).
Result mmap_call(Guest& guest, const uint64_t* a, BackingFdLookup backing_fd, void* context) {
  const uint64_t address = a[0];
  const uint64_t len = a[1];
  const uint32_t protection = static_cast<uint32_t>(a[2]);
  const uint32_t flags = static_cast<uint32_t>(a[3]);
  const int fd = static_cast<int>(a[4]);

  if (!len || (protection & ~uint32_t{7})) return fail(d::EINVAL_);
  if ((flags & d::MAP_FIXED_) && (address & kPageMask)) return fail(d::EINVAL_);
  constexpr uint32_t kMapUnix03 = 0x40000u;
  const bool shared = (flags & d::MAP_SHARED_) != 0;
  const bool is_private = (flags & d::MAP_PRIVATE_) != 0;
  if ((flags & kMapUnix03) && !shared && !is_private) return fail(d::EINVAL_);
  if (!(flags & d::MAP_ANON_)) {
    // A read-only MAP_SHARED file mapping has no writeback or coherence requirement
    // (CoreFoundation's read-only language-id table uses one). It can share the same
    // snapshot-backed read-only pages as MAP_PRIVATE; writable shared file mappings are
    // not supported. Darwin's dyld maps dylibs from disk with benign advisory flags such
    // as MAP_UNIX03 (0x40000) and the resilient-code/media markers.
    if (shared && is_private) return fail(d::EINVAL_);
    if (shared && (protection & Write)) return fail(d::EACCES_);
    constexpr uint32_t kBenignFileMapFlags =
        d::MAP_NORESERVE_ | 0x400u /*MAP_NOCACHE*/ | 0x2000u /*MAP_RESILIENT_CODESIGN*/ |
        0x4000u /*MAP_RESILIENT_MEDIA*/ | 0x20000u /*MAP_TRANSLATED_ALLOW_EXECUTE*/ |
        kMapUnix03;
    if ((!is_private && !shared) ||
        (flags & ~(d::MAP_FIXED_ | kBenignFileMapFlags | (shared ? d::MAP_SHARED_ : d::MAP_PRIVATE_))))
      return fail(d::ENOTSUP_);
    if ((a[5] & kPageMask) || a[5] > uint64_t(INT64_MAX)) return fail(d::EINVAL_);
    if (!backing_fd) return fail(d::ENODEV_);
    int host = -1;
    uint64_t file_size = 0;
    if (int e = backing_fd(context, fd, &host, &file_size)) return fail(e);
    cider::upstream::bsd::OwnedFd snapshot_fd(host);
    uint64_t base = 0;
    if (int e = guest.map_file(address, len, protection, flags & d::MAP_FIXED_,
                               snapshot_fd.get(), file_size, a[5], &base)) return fail(e);
    return {0, base};
  }
  // XNU kern_mman.c accepts -1 or a VM tag plus a subset of Mach flags,
  // never a file descriptor. As in Guest::allocate, PURGABLE and 4GB_CHUNK
  // do not affect placement; a purgeable object starts nonvolatile.
  if (fd != -1) {
    constexpr uint32_t kSuperpageMask = 0x70000u;
    constexpr uint32_t kAnonFdFlags = 0xff000000u /*ALIAS_MASK*/ | kSuperpageMask |
                                      0x2u /*PURGABLE*/ | 0x4u /*4GB_CHUNK*/;
    const uint32_t vm_flags = static_cast<uint32_t>(fd);
    if (vm_flags & ~kAnonFdFlags) return fail(d::ENODEV_);
    // XNU vm_map_enter supports superpages only on x86_64.
    if (vm_flags & kSuperpageMask) return fail(d::EINVAL_);
  }

  uint64_t rounded_len = 0;
  if (!align_up_checked(len, rounded_len)) return fail(d::ENOMEM_);

  uint64_t base = 0;
  if (flags & d::MAP_FIXED_) {
    // Stage and publish the replacement transactionally; a failed mapping
    // must not discard the old backing or its waiter identity. Preserve the
    // existing anonymous mmap errno policy for underlying VM failures.
    if (guest.map_anonymous_fixed_replace(address, rounded_len, protection, &base, shared) != 0)
      return fail(d::ENOMEM_);
  } else if (guest.map_anonymous(address, rounded_len, protection, false, &base, shared) != 0) {
    return fail(d::ENOMEM_);
  }
  // Anonymous offset is ignored, matching Darwin.
  return Result{0, base};
}

Result mprotect_call(Guest& guest, const uint64_t* a) {
  const uint64_t address = a[0];
  const uint64_t len = a[1];
  const uint32_t protection = static_cast<uint32_t>(a[2]);
  if (protection & ~uint32_t{7}) return fail(d::EINVAL_);
  if (!guest.memory_consistent()) return fail(d::EINVAL_);
  if (!len) return Result{0, 0};
  if (address > std::numeric_limits<uint64_t>::max() - len) return fail(d::EINVAL_);
  const uint64_t start = address & ~kPageMask;
  uint64_t end = 0;
  if (!align_up_checked(address + len, end) || end <= start) return fail(d::EINVAL_);

  // The shared translated VM contract validates complete ownership before
  // maximum permissions; its underlying protection update is unchanged.
  api::VmError error{};
  const auto status = contract::MemoryBridge(guest).protect(
      {start, end}, static_cast<api::MemoryProtection>(protection), error);
  if (status == api::VmStatus::ok) return Result{0, 0};
  return fail(status == api::VmStatus::permission_denied ? d::EACCES_ : d::EINVAL_);
}

Result munmap_call(Guest& guest, const uint64_t* a) {
  const uint64_t address = a[0];
  const uint64_t len = a[1];
  if (!len || address > std::numeric_limits<uint64_t>::max() - len) return fail(d::EINVAL_);
  if (guest.deallocate(address, len) != 0) return fail(d::EINVAL_);
  return Result{0, 0};
}

Result msync_call(Guest& guest, const uint64_t* a) {
  // Match ikernel's BSD flags and validation, using translated backing
  // addresses. A guest interval can cross unrelated host mappings.
  constexpr uint32_t kAsync = 1, kKillPages = 4, kDeactivate = 8, kSync = 0x10;
  const uint64_t start = a[0];
  const auto flags = static_cast<uint32_t>(a[2]);
  uint64_t length;
  if (!guest.memory_consistent() || !a[1] || (start & kPageMask) ||
      !align_up_checked(a[1], length) || length > UINT64_MAX - start ||
      ((flags & kAsync) && (flags & kSync)))
    return fail(d::EINVAL_);
  const uint64_t end = start + length;
  if (end > arch::arm64::kGuestAddressLimit) return fail(d::ENOMEM_);

  // Validate the entire range before flushing even its first segment.
  const auto& maps = guest.mappings;
  auto first = std::lower_bound(maps.begin(), maps.end(), start,
      [](const Mapping& m, uint64_t va) { return m.end <= va; });
  auto last = first;
  for (uint64_t pos = start; pos < end; ++last) {
    if (last == maps.end() || last->begin > pos || !last->host) return fail(d::ENOMEM_);
    pos = last->end;
  }
  const int how = flags & (kAsync | kKillPages | kDeactivate) ? MS_ASYNC : MS_SYNC;
  for (auto it = first; it != last; ++it) {
    const uint64_t lo = std::max(start, it->begin);
    const uint64_t hi = std::min(end, it->end);
    if (::msync(it->host + (lo - it->begin), hi - lo, how) != 0) return fail(d::err(errno));
  }
  return {};
}

Result madvise_call(Guest& guest, const uint64_t* a) {
  const uint64_t address = a[0];
  const uint64_t len = a[1];
  const uint64_t advice = a[2];
  if (address > std::numeric_limits<uint64_t>::max() - len) return fail(d::EINVAL_);
  if (!guest.memory_consistent()) return fail(d::EINVAL_);
  // Darwin MADV_* values accepted by XNU madvise(2). MADV_PAGEOUT is only
  // available in MACH_ASSERT kernels and returns ENOTSUP in release builds.
  if (advice == 10) return fail(d::ENOTSUP_);
  if (advice > 11) return fail(d::EINVAL_);
  // MADV_ZERO with a zero length is a successful no-op (XNU sanitizer
  // SIZE_ZERO_FALLTHROUGH; verified by the ABI baseline). Other advice values
  // are advisory and may conservatively be ignored.
  if (!len || advice != 11) return Result{0, 0};
  if (address > std::numeric_limits<uint64_t>::max() - (kPageSize - 1) - len)
    return fail(d::EINVAL_);
  const uint64_t start = address & ~kPageMask;
  const uint64_t end = (address + len + kPageMask) & ~kPageMask;
  if (end <= start) return fail(d::EINVAL_);
  // XNU vm_map_zero requires every page in the range to belong to a mapped,
  // writable, non-executable entry with no holes. It zeros the valid prefix
  // before reporting the first hole (EINVAL) or protected page (EPERM); this
  // is what libsystem_malloc's calloc relies on after MADV_ZERO.
  for (uint64_t page = start; page < end; page += kPageSize) {
    const Mapping* hit = nullptr;
    for (const auto& mapping : guest.mappings) {
      if (page >= mapping.begin && page < mapping.end) {
        hit = &mapping;
        break;
      }
      if (mapping.begin > page) break;
    }
    if (!hit) return fail(d::EINVAL_);
    if ((hit->protection & Write) == 0 || (hit->protection & Execute) != 0)
      return fail(d::EPERM_);
    std::memset(hit->host + (page - hit->begin), 0, static_cast<size_t>(kPageSize));
  }
  return Result{0, 0};
}

}  // namespace

Result dispatch(Guest& guest, uint64_t number, const uint64_t* args,
                BackingFdLookup backing_fd, void* context) {
  if (!args) return fail(d::EFAULT_);
  switch (number) {
    case gen::B_mmap: return mmap_call(guest, args, backing_fd, context);
    case gen::B_mprotect: return mprotect_call(guest, args);
    case gen::B_munmap: return munmap_call(guest, args);
    case gen::B_msync:
    case gen::B_msync_nocancel: return msync_call(guest, args);
    case gen::B_madvise: return madvise_call(guest, args);
    default: return fail(d::ENOSYS_);
  }
}

}  // namespace cider::unrosetta2::bsd_memory
