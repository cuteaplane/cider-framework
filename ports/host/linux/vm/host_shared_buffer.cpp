// SPDX-License-Identifier: GPL-3.0-or-later
#include "api/host_shared_buffer.h"

#include <cerrno>
#include <limits>
#include <new>
#include <utility>

#include <fcntl.h>
#include <linux/memfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace cider::api {
namespace {

constexpr int kLengthSeals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
#if defined(MFD_NOEXEC_SEAL) && defined(F_SEAL_EXEC)
constexpr bool kHasNoExecCreation = true;
constexpr unsigned kCreateFlags = MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL;
constexpr int kRequiredSeals = kLengthSeals | F_SEAL_EXEC;
#else
// This capability is optional: do not downgrade to a backing that cannot
// carry the nonexecution seal when building with older Linux headers.
constexpr bool kHasNoExecCreation = false;
constexpr unsigned kCreateFlags = 0;
constexpr int kRequiredSeals = kLengthSeals;
#endif

VmStatus result(VmError& error, VmStatus status, size_t length, int host_errno = 0) noexcept {
  error = {};
  error.status = status;
  error.failing_size = status == VmStatus::ok ? 0 : length;
  error.host_errno = host_errno;
  return status;
}

VmStatus host_failure(VmError& error, size_t length, int err) noexcept {
  return result(error, err == ENOMEM ? VmStatus::out_of_memory : VmStatus::host_error,
                length, err);
}

bool verify_backing(int fd, uint64_t offset, size_t length, bool sealed, bool device) noexcept {
  struct stat st{};
  if (fstat(fd, &st) != 0) return false;
  bool size_ok = false;
  if (st.st_size > 0) {
    const auto file_size = static_cast<uint64_t>(st.st_size);
    if (device) {
      // The GPU region block must be wholly covered by the file.
      size_ok = offset <= file_size && length <= file_size - offset;
    } else if (sealed) {
      size_ok = offset == 0 && file_size == length;
    } else if (offset == 0) {
      // A guest mmap length is rounded up to the guest page size, while the
      // backing file keeps its requested length. The final partial page is
      // zero-filled by the host mapping; a mapping inside a larger file is
      // also valid.
      size_ok = file_size >= length || length - file_size < HostOwnedSharedBuffer::kAlignment;
    }
  }
  if (!S_ISREG(st.st_mode) || (st.st_mode & 0111) || !size_ok) {
    errno = EINVAL;
    return false;
  }
  if (!sealed) return true;
  const int seals = fcntl(fd, F_GET_SEALS);
  if (seals < 0) return false;
  if ((seals & kRequiredSeals) != kRequiredSeals) {
    errno = EINVAL;
    return false;
  }
  return true;
}

// A 16 KiB guest page can contain entire Linux pages past EOF. Accessing
// those pages of a file mmap would raise SIGBUS. Supply zero pages only in
// the tail of this newly acquired mapping, preserving shared file aliases.
void* map_file_view(int fd, uint64_t offset, size_t length, int prot) noexcept {
  struct stat st{};
  if (fstat(fd, &st) != 0) return MAP_FAILED;
  const long page = sysconf(_SC_PAGESIZE);
  if (page <= 0 || st.st_size <= 0 ||
      offset > static_cast<uint64_t>(st.st_size) ||
      offset > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
    errno = EINVAL;
    return MAP_FAILED;
  }
  void* base = mmap(nullptr, length, prot, MAP_SHARED, fd, static_cast<off_t>(offset));
  if (base == MAP_FAILED || !base) return base;
  const uint64_t remaining = static_cast<uint64_t>(st.st_size) - offset;
  if (remaining >= length) return base;
  const size_t tail = (static_cast<size_t>(remaining) + page - 1) / page * page;
  if (tail < length && mmap(static_cast<uint8_t*>(base) + tail, length - tail, prot,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) {
    const int e = errno;
    munmap(base, length);
    errno = e;
    return MAP_FAILED;
  }
  return base;
}

}  // namespace

HostSharedView::~HostSharedView() { reset(); }

HostSharedView::HostSharedView(HostSharedView&& other) noexcept
    : data_(std::exchange(other.data_, nullptr)), size_(std::exchange(other.size_, 0)) {}

HostSharedView& HostSharedView::operator=(HostSharedView&& other) noexcept {
  if (this != &other) {
    reset();
    data_ = std::exchange(other.data_, nullptr);
    size_ = std::exchange(other.size_, 0);
  }
  return *this;
}

void HostSharedView::reset() noexcept {
  if (data_) munmap(data_, size_);
  data_ = nullptr;
  size_ = 0;
}

uint8_t* HostSharedView::release() noexcept {
  size_ = 0;
  return std::exchange(data_, nullptr);
}

HostOwnedSharedBuffer::~HostOwnedSharedBuffer() {
  if (fd_ >= 0) close(fd_);
}

VmStatus HostOwnedSharedBuffer::create(size_t length,
                                       std::unique_ptr<HostOwnedSharedBuffer>& out,
                                       VmError& error) noexcept {
  if (!length || length > kMaxBytes)
    return result(error, VmStatus::invalid_argument, length);
  if (length % kAlignment)
    return result(error, VmStatus::misaligned, length);
  // Always a NEW anonymous nonexecutable file; never accept a caller's
  // existing fd/path or fall back to a less restricted creation mode.
  if (!kHasNoExecCreation) return result(error, VmStatus::host_error, length, ENOTSUP);
  const int fd = static_cast<int>(syscall(SYS_memfd_create, "cider-owned-shared-buffer",
                                          kCreateFlags));
  if (fd < 0) return host_failure(error, length, errno);
  if (ftruncate(fd, static_cast<off_t>(length)) != 0 ||
      fcntl(fd, F_ADD_SEALS, kRequiredSeals) < 0 || !verify_backing(fd, 0, length, true, false)) {
    const int e = errno;
    close(fd);
    return host_failure(error, length, e);
  }
  void* raw = mmap(nullptr, length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (raw == MAP_FAILED || !raw) {
    const int e = raw == MAP_FAILED ? errno : EINVAL;
    if (!raw) munmap(raw, length);
    close(fd);
    return host_failure(error, length, e);
  }
  HostSharedView host(static_cast<uint8_t*>(raw), length);
  auto* owner = new (std::nothrow)
      HostOwnedSharedBuffer(fd, std::move(host), true, true, 0, kMaxBytes, false);
  if (!owner) {
    close(fd);
    return result(error, VmStatus::out_of_memory, length, ENOMEM);
  }
  out.reset(owner);
  return result(error, VmStatus::ok, length);
}

VmStatus HostOwnedSharedBuffer::create_from_file(int fd, size_t length,
                                                 std::unique_ptr<HostOwnedSharedBuffer>& out,
                                                 VmError& error) noexcept {
  if (!length || length > kMaxReadOnlyFileBytes) return result(error, VmStatus::invalid_argument, length);
  if (length % kAlignment) return result(error, VmStatus::misaligned, length);
  if (fd < 0) return result(error, VmStatus::invalid_argument, length);
  if (!verify_backing(fd, 0, length, false, false)) {
    const int e = errno ? errno : EINVAL;
    return host_failure(error, length, e);
  }
  const int dupfd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
  if (dupfd < 0) return host_failure(error, length, errno);
  const int access = fcntl(fd, F_GETFL);
  if (access < 0) {
    const int e = errno;
    close(dupfd);
    return host_failure(error, length, e);
  }
  const bool writable = (access & O_ACCMODE) != O_RDONLY;
  if (writable && length > kMaxBytes) {
    close(dupfd);
    return result(error, VmStatus::invalid_argument, length);
  }
  const int host_prot = PROT_READ | (writable ? PROT_WRITE : 0);
  void* raw = map_file_view(dupfd, 0, length, host_prot);
  if (raw == MAP_FAILED || !raw) {
    const int e = raw == MAP_FAILED ? errno : EINVAL;
    if (!raw) munmap(raw, length);
    close(dupfd);
    return host_failure(error, length, e);
  }
  HostSharedView host(static_cast<uint8_t*>(raw), length);
  auto* owner = new (std::nothrow) HostOwnedSharedBuffer(
      dupfd, std::move(host), false, writable, 0,
      writable ? kMaxBytes : kMaxReadOnlyFileBytes, false);
  if (!owner) {
    close(dupfd);
    return result(error, VmStatus::out_of_memory, length, ENOMEM);
  }
  out.reset(owner);
  return result(error, VmStatus::ok, length);
}

VmStatus HostOwnedSharedBuffer::create_device_range(
    int fd, uint64_t offset, size_t length, std::unique_ptr<HostOwnedSharedBuffer>& out,
    VmError& error) noexcept {
  if (!length || length > kMaxDeviceBytes)
    return result(error, VmStatus::invalid_argument, length);
  if ((length % kAlignment) || (offset % kAlignment))
    return result(error, VmStatus::misaligned, length);
  if (fd < 0) return result(error, VmStatus::invalid_argument, length);
  constexpr uint64_t kMaxOffset = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
  if (offset > kMaxOffset || length > kMaxOffset - offset)
    return result(error, VmStatus::overflow, length);
  const int access = fcntl(fd, F_GETFL);
  if (access < 0) return host_failure(error, length, errno);
  if ((access & O_ACCMODE) != O_RDWR || (access & O_PATH))
    return result(error, VmStatus::permission_denied, length);
  struct stat st{};
  if (fstat(fd, &st) != 0) return host_failure(error, length, errno);
  if (!S_ISREG(st.st_mode) || (st.st_mode & 0111))
    return result(error, VmStatus::permission_denied, length);
  if (st.st_size < 0 || offset > static_cast<uint64_t>(st.st_size) ||
      length > static_cast<uint64_t>(st.st_size) - offset)
    return result(error, VmStatus::invalid_argument, length);
  const int dupfd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
  if (dupfd < 0) return host_failure(error, length, errno);
  void* raw = map_file_view(dupfd, offset, length, PROT_READ | PROT_WRITE);
  if (raw == MAP_FAILED || !raw) {
    const int e = raw == MAP_FAILED ? errno : EINVAL;
    if (!raw) munmap(raw, length);
    close(dupfd);
    return host_failure(error, length, e);
  }
  HostSharedView host(static_cast<uint8_t*>(raw), length);
  auto* owner = new (std::nothrow) HostOwnedSharedBuffer(
      dupfd, std::move(host), false, true, offset, kMaxDeviceBytes, true);
  if (!owner) {
    close(dupfd);
    return result(error, VmStatus::out_of_memory, length, ENOMEM);
  }
  out.reset(owner);
  return result(error, VmStatus::ok, length);
}

VmStatus HostOwnedSharedBuffer::map_guest_view(MemoryProtection protection, HostSharedView& out,
                                               VmError& error) const noexcept {
  const size_t length = size();
  if (!is_valid_protection(protection) ||
      has_protection(protection, MemoryProtection::execute) ||
      (has_protection(protection, MemoryProtection::write) && !writable_))
    return result(error, VmStatus::permission_denied, length);
  if (fd_ < 0 || !length || length > limit_ || length % kAlignment)
    return result(error, VmStatus::invalid_argument, length);
  if (!verify_backing(fd_, offset_, length, sealed_, device_))
    return host_failure(error, length, errno);
  int prot = PROT_NONE;
  if (has_protection(protection, MemoryProtection::read)) prot |= PROT_READ;
  if (has_protection(protection, MemoryProtection::write)) prot |= PROT_WRITE;
  void* raw = map_file_view(fd_, offset_, length, prot);
  if (raw == MAP_FAILED || !raw) {
    const int e = raw == MAP_FAILED ? errno : EINVAL;
    if (!raw) munmap(raw, length);
    return host_failure(error, length, e);
  }
  out = HostSharedView(static_cast<uint8_t*>(raw), length);
  return result(error, VmStatus::ok, length);
}

}  // namespace cider::api
