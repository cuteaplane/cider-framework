// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A/1B: real file-backed guest mappings with atomic
// batch rollback.
//
// Every segment is mapped with MAP_PRIVATE | MAP_FIXED_NOREPLACE at its exact
// guest address. File bytes are mapped from the real file pages; any tail past
// the file's EOF (partial final page or whole pages) is zero-filled. A failure
// in any segment unmaps every segment already created by the batch and removes
// their sparse region entries without touching pre-existing mappings.

#include "host/linux/vm/layout.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

namespace cider::host::linuxvm {

using api::GuestRange;
using api::MemoryProtection;
using api::RegionState;
using api::RollbackReport;
using api::SparseRegion;
using api::VmError;
using api::VmStatus;

namespace {

constexpr uint64_t kGuestPageSize = api::kGuestPageSize;
constexpr uint64_t kGuestPageMask = kGuestPageSize - 1;

void set_error(VmError& error, VmStatus status, uint64_t start,
               uint64_t size) {
  error.status = status;
  error.failing_start = start;
  error.failing_size = size;
}

// On EEXIST, report the actual host mapping(s) intersecting the failed span by
// reading /proc/self/maps. Falls back to the requested span if unavailable.
bool find_host_conflict_range(const GuestRange& range, GuestRange& conflict) {
  FILE* maps = std::fopen("/proc/self/maps", "re");
  if (maps == nullptr) {
    return false;
  }

  bool found = false;
  uint64_t conflict_start = 0;
  uint64_t conflict_end = 0;
  char line[512];
  while (std::fgets(line, sizeof(line), maps) != nullptr) {
    unsigned long long map_start = 0;
    unsigned long long map_end = 0;
    if (std::sscanf(line, "%llx-%llx", &map_start, &map_end) != 2) {
      continue;
    }
    if (map_end <= range.start || map_start >= range.end) {
      continue;
    }
    const uint64_t lo =
        std::max<uint64_t>(static_cast<uint64_t>(map_start), range.start);
    const uint64_t hi =
        std::min<uint64_t>(static_cast<uint64_t>(map_end), range.end);
    if (lo >= hi) {
      continue;
    }
    if (!found) {
      conflict_start = lo;
      conflict_end = hi;
      found = true;
    } else {
      conflict_start = std::min(conflict_start, lo);
      conflict_end = std::max(conflict_end, hi);
    }
  }
  std::fclose(maps);

  if (found) {
    conflict = GuestRange{conflict_start, conflict_end};
  }
  return found;
}

struct CloseFd {
  int fd = -1;
  ~CloseFd() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
};

}  // namespace

VmStatus GuestMemory::map_file_batch(const FileMapBatchRequest& request,
                                     FileMapBatchResult& result,
                                     VmError& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  result = {};
  result.contract_version = api::kVmContractVersion;
  error = {};

  if (request.contract_version != api::kVmContractVersion) {
    set_error(error, VmStatus::invalid_argument, 0, request.request_count);
    return VmStatus::invalid_argument;
  }
  if (request.request_count == 0 ||
      request.request_count > api::kMaxReserveBatch) {
    set_error(error, VmStatus::invalid_argument, 0, request.request_count);
    return VmStatus::invalid_argument;
  }

  // Validate all requests before touching host or sparse state.
  for (uint32_t i = 0; i < request.request_count; ++i) {
    const FileMapRequest& req = request.requests[i];
    error.failing_start = req.range.start;
    error.failing_size = req.range.size();

    auto fail = [&](VmStatus status) {
      error.status = status;
      return status;
    };

    if (req.contract_version != api::kVmContractVersion) {
      return fail(VmStatus::invalid_argument);
    }
    if (!api::is_valid_protection(req.protection) ||
        !api::is_valid_protection(req.maximum_protection) ||
        (static_cast<uint32_t>(req.protection) &
         ~static_cast<uint32_t>(req.maximum_protection)) != 0) {
      return fail(VmStatus::invalid_argument);
    }
    if (req.range.start > req.range.end) {
      return fail(VmStatus::overflow);
    }
    if (req.range.start == req.range.end) {
      return fail(VmStatus::invalid_argument);
    }
    if (req.range.end > kGuestAddressSpaceEnd) {
      return fail(VmStatus::overflow);
    }
    if ((req.range.start & kGuestPageMask) != 0 ||
        (req.range.end & kGuestPageMask) != 0) {
      return fail(VmStatus::misaligned);
    }
    if ((req.file_offset & kGuestPageMask) != 0) {
      return fail(VmStatus::misaligned);
    }
    if (req.file_offset >
        std::numeric_limits<uint64_t>::max() - req.range.size()) {
      return fail(VmStatus::overflow);
    }
    if (req.path.empty()) {
      return fail(VmStatus::invalid_argument);
    }
  }

  struct Created {
    uint32_t region_id = 0;
    GuestRange range{};
  };
  std::vector<Created> created;
  created.reserve(request.request_count);

  // Roll back every segment created by this batch (in reverse order). Returns
  // the status to propagate, downgrading to rollback_failed if cleanup failed.
  auto rollback_and_fail = [&](VmStatus status, VmError failure) -> VmStatus {
    uint32_t rolled_back = 0;
    uint32_t failed = 0;
    for (std::size_t j = created.size(); j > 0; --j) {
      const Created& c = created[j - 1];
      void* addr =
          reinterpret_cast<void*>(static_cast<uintptr_t>(c.range.start));
      const std::size_t len = static_cast<std::size_t>(c.range.size());
      if (::munmap(addr, len) == 0) {
        erase_region_at_locked(c.range.start);
        ++rolled_back;
      } else {
        ++failed;
      }
    }
    RollbackReport report{};
    report.attempted = static_cast<uint32_t>(created.size());
    report.rolled_back = rolled_back;
    report.failed = failed;
    failure.rollback = report;
    error = failure;
    result.rollback = report;
    result.mapped_count = 0;
    if (failed != 0 || status == VmStatus::rollback_failed) {
      error.status = VmStatus::rollback_failed;
      return VmStatus::rollback_failed;
    }
    error.status = status;
    return status;
  };

  for (uint32_t i = 0; i < request.request_count; ++i) {
    const FileMapRequest& req = request.requests[i];
    VmError req_error{};
    req_error.failing_start = req.range.start;
    req_error.failing_size = req.range.size();

    auto fail_req = [&](VmStatus status) {
      req_error.status = status;
      return rollback_and_fail(status, req_error);
    };

    // Overlap against the sparse guest table is a conflict, never overwrite.
    GuestRange sparse_conflict{};
    if (overlaps_locked(req.range, sparse_conflict)) {
      req_error.status = VmStatus::overlap;
      req_error.conflict_range = sparse_conflict;
      return rollback_and_fail(VmStatus::overlap, req_error);
    }

    CloseFd file;
    file.fd = ::open(req.path.c_str(), O_RDONLY | O_CLOEXEC);
    if (file.fd < 0) {
      req_error.host_errno = errno;
      return fail_req(status_from_errno(req_error.host_errno));
    }

    struct stat st {};
    if (::fstat(file.fd, &st) != 0) {
      req_error.host_errno = errno;
      return fail_req(status_from_errno(req_error.host_errno));
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 0) {
      req_error.host_errno = EINVAL;
      return fail_req(VmStatus::host_error);
    }

    const uint64_t file_size = static_cast<uint64_t>(st.st_size);
    const uint64_t len = req.range.size();
    const int host_prot = host_protection(req.protection);

    auto map_span = [&](uint64_t addr, uint64_t length, int flags, int fd,
                        uint64_t offset) -> VmStatus {
      errno = 0;
      void* desired = reinterpret_cast<void*>(static_cast<uintptr_t>(addr));
      void* mapped =
          ::mmap(desired, static_cast<std::size_t>(length), host_prot, flags,
                 fd, static_cast<off_t>(offset));
      if (mapped == MAP_FAILED) {
        const int saved_errno = errno;
        req_error.host_errno = saved_errno;
        req_error.failing_start = addr;
        req_error.failing_size = length;
        if (saved_errno == EEXIST) {
          req_error.status = VmStatus::address_conflict;
          if (!find_host_conflict_range(GuestRange{addr, addr + length},
                                        req_error.conflict_range)) {
            req_error.conflict_range = GuestRange{addr, addr + length};
          }
          return VmStatus::address_conflict;
        }
        req_error.status = status_from_errno(saved_errno);
        return req_error.status;
      }
      if (mapped != desired) {
        const int unmap_result =
            ::munmap(mapped, static_cast<std::size_t>(length));
        const int cleanup_errno = unmap_result == 0 ? 0 : errno;
        req_error.host_errno = cleanup_errno != 0 ? cleanup_errno : EEXIST;
        req_error.conflict_range = GuestRange{addr, addr + length};
        if (cleanup_errno != 0) {
          req_error.status = VmStatus::rollback_failed;
          return VmStatus::rollback_failed;
        }
        req_error.status = VmStatus::address_conflict;
        return VmStatus::address_conflict;
      }
      return VmStatus::ok;
    };

    // Back the range from real file pages up to (rounded) EOF, then zero-fill
    // any remaining pages with anonymous MAP_PRIVATE pages.
    uint64_t file_part = 0;
    if (req.file_offset < file_size) {
      const uint64_t avail = file_size - req.file_offset;
      const uint64_t remainder = avail & kGuestPageMask;
      uint64_t rounded = avail;
      if (remainder != 0) {
        if (avail >
            std::numeric_limits<uint64_t>::max() -
                (kGuestPageSize - remainder)) {
          rounded = std::numeric_limits<uint64_t>::max();
        } else {
          rounded = avail + (kGuestPageSize - remainder);
        }
      }
      file_part = std::min(len, rounded);
      if (file_part > 0) {
        // The kernel zero-fills bytes beyond EOF within the partial final
        // page covered by this file mapping.
        VmStatus status =
            map_span(req.range.start, file_part,
                     MAP_PRIVATE | MAP_FIXED_NOREPLACE, file.fd,
                     req.file_offset);
        if (status != VmStatus::ok) {
          return rollback_and_fail(status, req_error);
        }
      }
    }

    if (file_part < len) {
      const uint64_t tail_addr = req.range.start + file_part;
      const uint64_t tail_len = len - file_part;
      VmStatus status =
          map_span(tail_addr, tail_len,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      if (status != VmStatus::ok) {
        if (file_part > 0) {
          if (::munmap(reinterpret_cast<void*>(
                           static_cast<uintptr_t>(req.range.start)),
                       static_cast<std::size_t>(file_part)) != 0) {
            req_error.host_errno = errno;
            req_error.status = VmStatus::rollback_failed;
            status = VmStatus::rollback_failed;
          }
        }
        return rollback_and_fail(status, req_error);
      }
    }

    SparseRegion region{};
    region.contract_version = api::kVmContractVersion;
    region.region_id = allocate_region_id_locked();
    region.flags = api::kReserveFlagFixedNoreplace;
    region.state = RegionState::mapped;
    region.range = req.range;
    region.protection = req.protection;
    region.max_protection = req.maximum_protection;
    regions_.emplace(region.range.start, region);
    set_page_bits_locked(region.range.start, region.range.end, true);
    meta_[region.range.start] = MappingMeta{req.path, req.file_offset, false};
    created.push_back(Created{region.region_id, region.range});
  }

  result.mapped_count = request.request_count;
  result.rollback = {};
  error = {};
  return VmStatus::ok;
}

}  // namespace cider::host::linuxvm
