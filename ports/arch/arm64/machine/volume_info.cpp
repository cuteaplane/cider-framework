// SPDX-License-Identifier: GPL-3.0-or-later
#include "volume_info.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <new>

namespace cider::unrosetta2::volume {
namespace d=idroid::darwin;
namespace {
constexpr uint32_t kKnownVolume=0xf0ffffffu;
constexpr uint32_t kGeometry=kSize|kSpaceFree|kSpaceAvail|kSpaceUsed|kMinAllocation|kAllocationClump|kIoBlockSize;
constexpr uint64_t kPackingOptions=kReportFullSize|kPackInvalid;
constexpr uint64_t kKnownOptions=1|2|4|8|0x20|0x40|0x200|0x800|0x1000;

bool valid_label(std::string_view label) noexcept {
  // A label must not smuggle a host path or a second embedded string into the
  // virtual guest record. The integration supplies guest-specific text only.
  return !label.empty() && label.size()<=kMaxName &&
      label.find('\0')==std::string_view::npos && label.find('/')==std::string_view::npos;
}
void u32_at(Record& r,size_t offset,uint32_t value) noexcept {
  for(unsigned shift=0;shift<32;shift+=8) r.bytes[offset+shift/8]=static_cast<uint8_t>(value>>shift);
}
struct Builder {
  Record record{};
  size_t cursor=4;
  struct Ref { size_t offset; std::string_view text; };
  std::array<Ref,8> refs{};
  size_t count=0;
  bool ok=true;
  bool space(size_t n) const noexcept { return cursor<=record.bytes.size() && n<=record.bytes.size()-cursor; }
  void u32(uint32_t value) noexcept {
    if(!space(4)) {ok=false; return;}
    u32_at(record,cursor,value); cursor+=4;
  }
  void u64(uint64_t value) noexcept {
    u32(static_cast<uint32_t>(value)); u32(static_cast<uint32_t>(value>>32));
  }
  void uuid(const Uuid& value) noexcept {
    if(!space(value.size())) {ok=false; return;}
    std::copy(value.begin(),value.end(),record.bytes.begin()+cursor); cursor+=value.size();
  }
  void reference(std::string_view text) noexcept {
    if(count>=refs.size() || !space(8)) {ok=false; return;}
    refs[count++]={cursor,text}; cursor+=8;
  }
  void finish_references() noexcept {
    for(size_t i=0;i<count;++i) {
      const auto& ref=refs[i];
      // Name validation limits text to 1023 bytes. Include the trailing NUL;
      // pad only the variable field, not the returned length. All fixed fields
      // and string starts are four-byte aligned in the non-bulk volume ABI.
      if(ref.text.size()>kMaxName) {ok=false; return;}
      const size_t n=ref.text.size()+1, padded=(n+3)&~size_t{3};
      if(!space(padded) || cursor<ref.offset || cursor-ref.offset>INT32_MAX) {ok=false; return;}
      u32_at(record,ref.offset,static_cast<uint32_t>(cursor-ref.offset));
      u32_at(record,ref.offset+4,static_cast<uint32_t>(n));
      std::memcpy(record.bytes.data()+cursor,ref.text.data(),ref.text.size());
      cursor+=padded;  // The initialized zero bytes supply NUL and padding.
    }
  }
};
int validate(const AttrList& attrs,uint64_t options,uint64_t capacity,const RootVolumeSnapshot& snapshot) noexcept {
  if(capacity<4) return d::ERANGE_;
  if(capacity>INT64_MAX || attrs.bitmapcount!=5 || attrs.reserved || !attrs.vol || attrs.dir || attrs.file || attrs.fork)
    return d::EINVAL_;
  if((attrs.vol&~kKnownVolume) || (options&~kKnownOptions)) return d::EINVAL_;
  if((options&kPackInvalid) && !(attrs.common&kReturned)) return d::EINVAL_;
  if((options&~kPackingOptions) || (attrs.common&~(kCommonName|kCommonFsid|kReturned)) || (attrs.vol&~kSupportedVolume))
    return d::ENOTSUP_;
  if(attrs.vol&kUuid) {
    if(!snapshot.uuid) return d::ENOTSUP_;
    if(!snapshot.uuid->valid()) return d::EINVAL_;
  }
  if(attrs.vol&kGeometry) {
    if(!snapshot.geometry) return d::ENOTSUP_;
    if(!snapshot.geometry->valid()) return d::EINVAL_;
  }
  if((attrs.vol&kName) && !snapshot.name) return d::ENOTSUP_;
  if((attrs.vol&kName || attrs.common&kCommonName) && snapshot.name && !valid_label(*snapshot.name)) return d::EINVAL_;
  return 0;
}
}  // namespace

bool VirtualVolumeUuid::valid() const noexcept {
  // UUIDv8 has a custom-format version and the RFC variant. These bits do
  // not prove provenance: only the trusted guest allocator supplies an ID.
  // The encoder never generates one from a real volume or host identifier.
  return (bytes[6]&0xf0)==0x80 && (bytes[8]&0xc0)==0x80 &&
      std::any_of(bytes.begin(),bytes.end(),[](uint8_t b){return b!=0;});
}
bool Geometry::valid() const noexcept {
  constexpr auto max=static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
  return total_bytes<=max && free_bytes<=total_bytes && available_bytes<=free_bytes &&
      minimum_allocation>0 && minimum_allocation<=max && allocation_clump>=minimum_allocation &&
      allocation_clump<=max && io_block_size>0;
}
int pack_resolved_root(const AttrList& attrs,uint64_t options,uint64_t capacity,
                       const RootVolumeSnapshot& snapshot,Record& out) noexcept {
  if(const int error=validate(attrs,options,capacity,snapshot)) return error;
  Builder b;
  // ATTR_CMN_RETURNED_ATTRS precedes other fields. ATTR_VOL_INFO is not
  // a returned value (XNU tracks actual volume fields, excluding the marker).
  if(attrs.common&kReturned) {
    b.u32(attrs.common); b.u32(attrs.vol&~kInfo); b.u32(0); b.u32(0); b.u32(0);
  }
  if(attrs.common&kCommonName) b.reference(snapshot.name.value_or("/"));
  if(attrs.common&kCommonFsid) { b.u32(upstream::bsd_abi::kRootFsid); b.u32(0x1a); }  // fsid_t, same as statfs
  const auto v=attrs.vol;
  if(v&kFstype) b.u32(0x1a);  // APFS, consistent with getfsstat/statfs
  if(v&kGeometry) {
    const auto& g=*snapshot.geometry;
    // XNU getvolattrlist packs SPACEUSED after SPACEAVAIL (not numeric bit order).
    if(v&kSize) b.u64(g.total_bytes);
    if(v&kSpaceFree) b.u64(g.free_bytes);
    if(v&kSpaceAvail) b.u64(g.available_bytes);
    if(v&kSpaceUsed) b.u64(g.total_bytes-g.free_bytes);
    if(v&kMinAllocation) b.u64(g.minimum_allocation);
    if(v&kAllocationClump) b.u64(g.allocation_clump);
    if(v&kIoBlockSize) b.u32(g.io_block_size);
  }
  if(v&kMountPoint) b.reference("/");
  if(v&kName) b.reference(*snapshot.name);
  if(v&kMountFlags) b.u32(0x5001);  // MNT_RDONLY | MNT_LOCAL | MNT_ROOTFS
  if(v&kMountedDevice) b.reference("/dev/disk0");
  if(v&kEncodingsUsed) b.u64(0);
  if(v&kCapabilities) {
    // vol_capabilities_attr_t: capabilities[4] followed by valid[4].
    // VOL_CAP_FMT_SEALED tells libsystem_sandbox that non-synthetic files on
    // this read-only system-volume snapshot are rootless-trusted.
    const uint32_t fmt = snapshot.sealed ? 0x02000000u : 0u;
    b.u32(fmt);
    for (unsigned i=1;i<4;++i) b.u32(0);
    b.u32(fmt);
    for (unsigned i=1;i<4;++i) b.u32(0);
  }
  if(v&kUuid) b.uuid(snapshot.uuid->bytes);
  if(v&kMountExtFlags) b.u32(0);
  // XNU packs ATTRIBUTES before FSTYPENAME, OWNER and FSSUBTYPE.
  // Both validattr and nativeattr are complete five-word attribute_set_t
  // records. A volume mask alone would be read as the common mask.
  if(v&kAttributes) {
    namespace abi = upstream::bsd_abi;
    for (unsigned i=0; i<2; ++i) {
      b.u32(abi::kAttrCmnKnown);
      b.u32(kSupportedVolume & ~kInfo);
      b.u32(abi::kAttrDirKnown);
      b.u32(abi::kAttrFileKnown);
      b.u32(0);  // no legacy fork attributes
    }
  }
  if(v&kFstypename) b.reference("apfs");
  if(v&kOwner) b.u32(0);
  if(v&kFssubtype) b.u32(0);
  b.finish_references();
  if(!b.ok) return d::EOVERFLOW_;
  b.record.needed=b.cursor;
  b.record.written=static_cast<size_t>(std::min<uint64_t>(capacity,b.cursor));
  u32_at(b.record,0,static_cast<uint32_t>(options&kReportFullSize?b.record.needed:b.record.written));
  out=b.record;
  return 0;
}
int copy_resolved_root(api::GuestAccess& memory,uint64_t attrlist_addr,uint64_t buffer_addr,
                       uint64_t capacity,uint64_t options,const RootVolumeSnapshot& snapshot) {
  if(!attrlist_addr || attrlist_addr>UINT64_MAX-sizeof(AttrList)) return d::EFAULT_;
  api::VmError error{};
  AttrList attrs{};
  try {
    if(memory.copy_in(&attrs,attrlist_addr,sizeof(attrs),error)!=api::VmStatus::ok) return d::EFAULT_;
    Record record{};
    if(const int status=pack_resolved_root(attrs,options,capacity,snapshot,record)) return status;
    if(!buffer_addr || buffer_addr>UINT64_MAX-record.written) return d::EFAULT_;
    if(memory.accessible(buffer_addr,record.written,api::MemoryProtection::write,error)!=api::VmStatus::ok)
      return d::EFAULT_;
    // Copy exactly the prefix the caller's capacity permits, with full-range
    // preflight and the provider's atomic copy_out contract. No partial writes
    // on guest-memory errors; ordinary Darwin truncation is an explicit success.
    return memory.copy_out(buffer_addr,record.bytes.data(),record.written,error)==api::VmStatus::ok?0:d::EFAULT_;
  } catch(const std::bad_alloc&) { return d::ENOMEM_; }
    catch(...) { return d::EFAULT_; }
}
}  // namespace cider::unrosetta2::volume
