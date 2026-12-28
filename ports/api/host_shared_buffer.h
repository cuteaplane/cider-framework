// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "guest_memory_provider.h"

#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace cider::api {

// Host-only mmap owner for a second alias of internally owned shared bytes.
// Only a guest backend may transfer this host mapping to its own VM ledger;
// the pointer is NEVER a guest VA, wire value or externally supplied handle.
class HostSharedView {
 public:
  HostSharedView() = default;
  ~HostSharedView();
  HostSharedView(const HostSharedView&) = delete;
  HostSharedView& operator=(const HostSharedView&) = delete;
  HostSharedView(HostSharedView&& other) noexcept;
  HostSharedView& operator=(HostSharedView&& other) noexcept;

  uint8_t* data() noexcept { return data_; }
  const uint8_t* data() const noexcept { return data_; }
  size_t size() const noexcept { return size_; }

  // Transfer the exact mapping to a backend that will unmap it. Callers
  // must capture size() before release and preserve the owner on failure.
  [[nodiscard]] uint8_t* release() noexcept;

 private:
  friend class HostOwnedSharedBuffer;
  HostSharedView(uint8_t* data, size_t size) noexcept : data_(data), size_(size) {}
  void reset() noexcept;
  uint8_t* data_ = nullptr;
  size_t size_ = 0;
};

// Fixed-size, host-created storage for a deliberately bounded synthetic
// shared-memory capability. Ordinary owners are anonymous; the trusted
// kernel-only factories accept an existing ikernel memory-entry file or, for
// the GPU window, a bounded regular non-executable O_RDWR device-region range.
// There is no import from a path, arbitrary host pointer, or guest handle.
// Host mappings remain separate from guest mappings, and length can never
// change underneath either. Not executable, not an OS-image backing API.
class HostOwnedSharedBuffer {
 public:
  static constexpr size_t kAlignment = 16384;
  static constexpr size_t kMaxBytes = 16 * 1024 * 1024;

  // Read-only data files can exceed the synthetic/writable buffer bound.
  static constexpr size_t kMaxReadOnlyFileBytes = 64 * 1024 * 1024;

  // A GPU device range is bounded to one state page plus the largest 512 MiB
  // surface; ordinary anonymous/read-only owners keep the smaller limits above.
  static constexpr size_t kMaxDeviceBytes = (size_t{512} << 20) + kAlignment;

  // On failure, out retains its original owner.
  [[nodiscard]]   static VmStatus create(size_t aligned_size,
                         std::unique_ptr<HostOwnedSharedBuffer>& out,
                         VmError& error) noexcept;
  // Trusted kernel-only owner for an existing regular, non-executable memory-entry
  // backing file created by ikernel. The file descriptor is duplicated; aligned_size
  // is the page-rounded mapping length and the file must cover it, or differ only in
  // the final partial page (which the mapping zero-fills). This is not an import
  // capability for guest or caller-supplied files, and the file remains length-fixed
  // for the lifetime of this owner.
  [[nodiscard]] static VmStatus create_from_file(int fd, size_t aligned_size,
                                                 std::unique_ptr<HostOwnedSharedBuffer>& out,
                                                 VmError& error) noexcept;
  // Trusted kernel-only owner for an aligned, file-covered range of the GPU's
  // region file. The descriptor must be an existing regular, non-executable,
  // O_RDWR file; offset and aligned_size are 16 KiB aligned and the file must
  // cover [offset, offset+aligned_size). Both host_bytes() and map_guest_view()
  // map that same file offset, so the region offset relation is preserved.
  // This is not an import path for guest or caller-supplied files.
  [[nodiscard]] static VmStatus create_device_range(int fd, uint64_t offset, size_t aligned_size,
                                                    std::unique_ptr<HostOwnedSharedBuffer>& out,
                                                    VmError& error) noexcept;
  ~HostOwnedSharedBuffer();
  HostOwnedSharedBuffer(const HostOwnedSharedBuffer&) = delete;
  HostOwnedSharedBuffer& operator=(const HostOwnedSharedBuffer&) = delete;

  size_t size() const noexcept { return host_.size(); }
  bool device_range() const noexcept { return device_; }
  // For the trusted host owner only. Synchronization is the owner's
  // responsibility; tests use stopped guest boundaries, not live workers.
  std::span<uint8_t> host_bytes() noexcept { return {host_.data(), host_.size()}; }
  std::span<const uint8_t> host_bytes() const noexcept { return {host_.data(), host_.size()}; }

  // Maps a second alias of the SAME backing, not a private snapshot.
  // Only none/read/write guest protections are allowed, never execute.
  // Failure leaves out unchanged. The new mapping holds the backing alive
  // independently if the original owner later releases its fd/host view.
  [[nodiscard]] VmStatus map_guest_view(MemoryProtection protection, HostSharedView& out,
                                         VmError& error) const noexcept;

 private:
  HostOwnedSharedBuffer(int fd, HostSharedView&& host, bool sealed, bool writable,
                        uint64_t offset, size_t limit, bool device) noexcept
      : fd_(fd), host_(std::move(host)), sealed_(sealed), writable_(writable),
        offset_(offset), limit_(limit), device_(device) {}
  int fd_ = -1;
  HostSharedView host_;
  bool sealed_ = true;
  bool writable_ = true;
  uint64_t offset_ = 0;
  size_t limit_ = kMaxBytes;
  bool device_ = false;
};

// An existing no-copy view moved onto a memory-entry file during export.
struct SharedAlias {
  GuestAllocation allocation;
  uint64_t offset;
  MemoryProtection protection;
};

// Optional capability: no change to GuestMemoryProvider's ordinary private
// mapping interface. Explicit acquisition by a trusted host owner only.
// Implementations map all bytes into the current Guest ledger with a new
// lifetime receipt, enforce requested maximum permissions (never execute),
// and publish neither mapping nor receipt on failure. Fixed means exact
// no-replace. No TLS provider, host pointer, or backing handle crosses into
// guest ABI or asynchronous device workers.
class GuestHostSharedMappingProvider {
 public:
  virtual ~GuestHostSharedMappingProvider() = default;
  virtual VmStatus map_host_shared(const HostOwnedSharedBuffer& backing, uint64_t hint,
                                   MemoryProtection protection, bool fixed_no_replace,
                                   GuestAllocation& allocation, VmError& error) = 0;
  // The caller has copied the source bytes to backing at a stopped boundary.
  // Move all intersecting local aliases together, or publish none. An empty
  // result means the ordinary single-mapping export path still applies.
  virtual VmStatus promote_local_aliases(const HostOwnedSharedBuffer&, uint64_t,
                                         std::vector<SharedAlias>& aliases, VmError&) {
    aliases.clear();
    return VmStatus::ok;
  }
};

}  // namespace cider::api
