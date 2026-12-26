// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/guest_memory_provider.h"
#include "upstream/bsd/file_abi.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace cider::unrosetta2::volume {
using AttrList=cider::upstream::bsd_abi::AttrList;
using Uuid=std::array<uint8_t,16>;

// Darwin attr.h values. This intentionally supports normal, non-bulk
// attributes of an already-authorized *virtual guest root* only.
inline constexpr uint32_t kInfo=0x80000000u, kUuid=0x00040000u;
inline constexpr uint32_t kSize=0x4, kSpaceFree=0x8, kSpaceAvail=0x10;
inline constexpr uint32_t kMinAllocation=0x20, kAllocationClump=0x40, kIoBlockSize=0x80;
inline constexpr uint32_t kFstype=0x1, kMountPoint=0x1000, kName=0x2000;
inline constexpr uint32_t kMountFlags=0x4000, kMountedDevice=0x8000, kEncodingsUsed=0x10000u;
inline constexpr uint32_t kCapabilities=0x00020000u, kAttributes=0x40000000u;
inline constexpr uint32_t kMountExtFlags=0x80000, kFstypename=0x100000, kFssubtype=0x200000;
inline constexpr uint32_t kOwner=0x400000, kSpaceUsed=0x00800000u;
inline constexpr uint32_t kCommonName=1, kCommonFsid=0x4, kReturned=0x80000000u;
inline constexpr uint32_t kSupportedVolume=kInfo|kUuid|kSize|kSpaceFree|kSpaceAvail|
    kMinAllocation|kAllocationClump|kIoBlockSize|kMountPoint|kName|kSpaceUsed|
    kFstype|kMountFlags|kMountedDevice|kEncodingsUsed|kCapabilities|kMountExtFlags|
    kFstypename|kFssubtype|kOwner|kAttributes;
inline constexpr uint64_t kReportFullSize=4, kPackInvalid=8;
inline constexpr size_t kMaxRecord=8192, kMaxName=1023;

// An ordinary volume label, not an Apple volume identifier, cryptographic
// identity, proof of system integrity, or host device identity. A trusted
// guest-session configuration must allocate its own distinct virtual UUIDv8
// once and persist it with that guest volume. No default UUID, host lookup,
// Apple identifier, or guest-request-controlled seed is used here.
struct VirtualVolumeUuid {
  Uuid bytes{};
  bool valid() const noexcept;
};
// Guest-visible geometry supplied by the actual virtual volume/quota model;
// never fabricate host disk capacity or filesystem protection information.
struct Geometry {
  uint64_t total_bytes=0, free_bytes=0, available_bytes=0;
  uint64_t minimum_allocation=0, allocation_clump=0;
  uint32_t io_block_size=0;
  bool valid() const noexcept;
};
struct RootVolumeSnapshot {
  std::optional<VirtualVolumeUuid> uuid;
  std::optional<Geometry> geometry;
  std::optional<std::string_view> name;  // owned by trusted session, guest-only label
  // A read-only system-volume snapshot reports VOL_CAP_FMT_SEALED. Writable
  // sessions leave this false; files on writable data paths are additionally
  // marked synthetic by the attrlist encoder.
  bool sealed = false;
};
struct Record {
  std::array<uint8_t,kMaxRecord> bytes{};
  size_t needed=0;  // full untruncated byte count, incl. first uint32_t
  size_t written=0; // actual bytes to copy to user
};

// Caller must already have resolved and authorized the guest root using the
// existing VFS/path policy. No pathname, fd, host UUID or protection override
// enters this encoder. Pass only packing options (REPORT_FULLSIZE and
// PACK_INVAL_ATTRS); resolve other path options before selecting this helper.
// Positive Darwin errno, with `out` untouched on failure. Missing requested
// metadata returns ENOTSUP rather than fabricating values (even with returned
// attributes/pack-invalid). ATTR_VOL_INFO never contributes a data field.
int pack_resolved_root(const AttrList&,uint64_t packing_options,uint64_t capacity,
                       const RootVolumeSnapshot&,Record& out) noexcept;

// For a stopped guest when the caller has already authorized the same root:
// read the complete 24-byte attrlist and atomically copy the packed prefix.
// A failed operation does not modify any guest output bytes. Use the normal
// VFS entry for pathname resolution; never route arbitrary paths directly here.
int copy_resolved_root(api::GuestAccess&,uint64_t attrlist_addr,uint64_t buffer_addr,
                       uint64_t capacity,uint64_t packing_options,const RootVolumeSnapshot&);
}  // namespace cider::unrosetta2::volume
