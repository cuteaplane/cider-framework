// SPDX-License-Identifier: GPL-3.0-or-later
// Ordinary synthetic root-volume attribute records; no host filesystem UUID,
// Apple image, BootCache execution or system-security state is consulted.
#include "arch/arm64/machine/volume_info.h"
#include "upstream/tests/services/synthetic_guest_memory.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>

namespace v=cider::unrosetta2::volume;
namespace d=idroid::darwin;
namespace a=cider::api;
using Memory=cider::tests::SyntheticGuestMemory;
using P=a::MemoryProtection;
using S=a::VmStatus;
constexpr P RW=P::read|P::write;

// A made-up *guest-only* UUIDv8 chosen for this fixture, not a real disk ID.
constexpr v::VirtualVolumeUuid ID{{0x10,0x20,0x30,0x40,0x50,0x60,0x81,0x20,
                                   0x91,0xa0,0xb0,0xc0,0xd0,0xe0,0xf0,0x15}};
constexpr v::Geometry Geometry{1000000,200000,150000,4096,8192,16384};
const v::RootVolumeSnapshot Snapshot{ID,Geometry,"guest"};

v::AttrList attrs(uint32_t volume,uint32_t common=0) { return {5,0,common,volume,0,0,0}; }
uint32_t u32(const v::Record& r,size_t at) {
  assert(at+4<=r.needed);
  return uint32_t(r.bytes[at])|(uint32_t(r.bytes[at+1])<<8)|
         (uint32_t(r.bytes[at+2])<<16)|(uint32_t(r.bytes[at+3])<<24);
}
uint64_t u64(const v::Record& r,size_t at) { return uint64_t(u32(r,at))|(uint64_t(u32(r,at+4))<<32); }
void verify_ref(const v::Record& r,size_t ref,size_t target,std::string_view name) {
  assert(ref%4==0 && target%4==0 && target>=ref+8);
  assert(u32(r,ref)==target-ref && u32(r,ref+4)==name.size()+1);
  const size_t end=target+name.size()+1;
  assert(end<=r.needed && std::memcmp(r.bytes.data()+target,name.data(),name.size())==0);
  for(size_t i=end-1;i<((end+3)&~size_t{3});++i) assert(r.bytes[i]==0);
}
void uuid_and_truncation() {
  v::Record full{};
  const auto request=attrs(v::kInfo|v::kUuid);
  assert(v::pack_resolved_root(request,0,80,Snapshot,full)==0);
  assert(full.needed==20 && full.written==20 && u32(full,0)==20);
  assert(std::equal(ID.bytes.begin(),ID.bytes.end(),full.bytes.begin()+4));
  assert(ID.valid());
  // No marker payload, and the optional marker is not required by XNU's
  // non-bulk volume selection (any nonzero vol bits select the volume path).
  v::Record other{};
  assert(v::pack_resolved_root(attrs(v::kInfo),0,20,{},other)==0);
  assert(other.needed==4 && other.written==4 && u32(other,0)==4);
  assert(v::pack_resolved_root(attrs(v::kUuid),0,20,Snapshot,other)==0);
  assert(other.bytes==full.bytes);
  // Reloading the same explicit config is stable across repeated encodes;
  // another configured virtual guest volume returns its own distinct ID.
  auto second_id=ID; second_id.bytes[15]^=0x01;
  const v::RootVolumeSnapshot second{second_id,Geometry,"guest"};
  assert(v::pack_resolved_root(request,0,20,second,other)==0 && other.bytes!=full.bytes);
  assert(std::equal(second_id.bytes.begin(),second_id.bytes.end(),other.bytes.begin()+4));
  for(int i=0;i<100;++i) {
    assert(v::pack_resolved_root(request,0,20,Snapshot,other)==0 && other.bytes==full.bytes);
  }
  // Fixed-field UUID example at every short size. The leading uint32_t
  // reports bytes copied unless REPORT_FULLSIZE asks for the whole length.
  for(uint64_t cap=0;cap<=25;++cap) {
    for(uint64_t options:{uint64_t{0},v::kReportFullSize}) {
      v::Record result{}; result.bytes.fill(0x96); result.needed=73; result.written=17;
      const int rc=v::pack_resolved_root(request,options,cap,Snapshot,result);
      if(cap<4) { assert(rc==d::ERANGE_ && result.needed==73 && result.written==17 && result.bytes[0]==0x96); continue; }
      const auto n=std::min<size_t>(cap,full.needed);
      assert(rc==0 && result.needed==20 && result.written==n);
      assert(u32(result,0)==(options?full.needed:n));
      assert(std::equal(full.bytes.begin()+4,full.bytes.begin()+n,result.bytes.begin()+4));
    }
  }
  assert(v::pack_resolved_root(attrs(v::kInfo|v::kUuid,v::kReturned),0,40,Snapshot,other)==0);
  assert(other.needed==40 && u32(other,4)==v::kReturned && u32(other,8)==v::kUuid);
  assert(u32(other,12)==0 && u32(other,16)==0 && u32(other,20)==0);
  assert(std::equal(ID.bytes.begin(),ID.bytes.end(),other.bytes.begin()+24));
}
void geometry_references() {
  const auto request=attrs(v::kSupportedVolume,v::kReturned|v::kCommonName);
  v::Record record{};
  assert(v::pack_resolved_root(request,0,8192,Snapshot,record)==0);
  assert(record.needed==272 && record.written==272 && u32(record,0)==272);
  assert(u32(record,4)==(v::kReturned|v::kCommonName) && u32(record,8)==(v::kSupportedVolume&~v::kInfo));
  assert(u32(record,12)==0 && u32(record,16)==0 && u32(record,20)==0);
  assert(u32(record,32)==0x1a);
  assert(u64(record,36)==1000000 && u64(record,44)==200000 && u64(record,52)==150000);
  assert(u64(record,60)==800000 && u64(record,68)==4096 && u64(record,76)==8192 && u32(record,84)==16384);
  assert(u32(record,104)==0x5001 && u64(record,116)==0);
  for(size_t off=124;off<156;off+=4) assert(u32(record,off)==0);
  assert(std::equal(ID.bytes.begin(),ID.bytes.end(),record.bytes.begin()+156));
  assert(u32(record,172)==0 && u32(record,224)==0 && u32(record,228)==0);
  for (size_t offset : {176,196}) {
    assert(u32(record,offset)==0x7fffffff && u32(record,offset+4)==(v::kSupportedVolume&~v::kInfo));
    assert(u32(record,offset+8)==0x3f && u32(record,offset+12)==0x37ff && u32(record,offset+16)==0);
  }
  verify_ref(record,24,232,"guest"); verify_ref(record,88,240,"/"); verify_ref(record,96,244,"guest");
  verify_ref(record,108,252,"/dev/disk0"); verify_ref(record,216,264,"apfs");
  v::Record masks{};
  assert(v::pack_resolved_root(attrs(v::kInfo|v::kAttributes),0,44,Snapshot,masks)==0);
  assert(masks.written==44 && u32(masks,0)==44);
  assert(std::equal(record.bytes.begin()+176,record.bytes.begin()+216,masks.bytes.begin()+4));
  for(size_t cap=4;cap<=record.needed+2;++cap) {
    v::Record clipped{};
    assert(v::pack_resolved_root(request,v::kReportFullSize,cap,Snapshot,clipped)==0);
    assert(clipped.needed==record.needed && clipped.written==std::min(cap,record.needed));
    assert(u32(clipped,0)==record.needed);
    assert(std::equal(record.bytes.begin(),record.bytes.begin()+clipped.written,clipped.bytes.begin()));
  }
  v::Record max{};
  std::string label(v::kMaxName,'g');
  const v::RootVolumeSnapshot big{ID,Geometry,label};
  assert(v::pack_resolved_root(request,v::kPackInvalid,8192,big,max)==0);
  assert(max.needed==232+1024+4+1024+12+8);
  verify_ref(max,24,232,label); verify_ref(max,88,1256,"/"); verify_ref(max,96,1260,label);
  verify_ref(max,108,2284,"/dev/disk0"); verify_ref(max,216,2296,"apfs");
  assert(v::pack_resolved_root(attrs(v::kInfo|v::kMountPoint,v::kCommonName),0,8192,{},max)==0);
  assert(max.needed==28);
  verify_ref(max,4,20,"/"); verify_ref(max,12,24,"/");
}
void invalid_requests() {
  v::Record sentinel{}; sentinel.bytes.fill(0x5a); sentinel.needed=123; sentinel.written=100;
  auto check=[&](v::AttrList request,int expected,const v::RootVolumeSnapshot& snapshot=Snapshot,
                 uint64_t capacity=8192,uint64_t options=0) {
    auto result=sentinel;
    assert(v::pack_resolved_root(request,options,capacity,snapshot,result)==expected);
    assert(result.bytes==sentinel.bytes && result.needed==sentinel.needed && result.written==sentinel.written);
  };
  auto request=attrs(v::kInfo|v::kUuid);
  check(request,d::ENOTSUP_,{});
  auto malformed=request; malformed.bitmapcount=4; check(malformed,d::EINVAL_);
  malformed=request; malformed.reserved=1; check(malformed,d::EINVAL_);
  malformed=request; malformed.dir=1; check(malformed,d::EINVAL_);
  malformed=request; malformed.file=1; check(malformed,d::EINVAL_);
  malformed=request; malformed.fork=1; check(malformed,d::EINVAL_);
  check(attrs(0),d::EINVAL_);
  check(attrs(v::kInfo|0x01000000u),d::EINVAL_); // not a public volume bit
  for(uint32_t bit:{0x2u,0x100u,0x200u,0x400u,0x800u})
    check(attrs(v::kInfo|bit),d::ENOTSUP_);
  // Never invent protection flags, mount capabilities, common UID/UUID etc.
  for(uint32_t bit:{0x40000000u,0x00800000u,0x00000002u,0x00400000u})
    check(attrs(v::kInfo|v::kUuid,bit),d::ENOTSUP_);
  check(request,d::EINVAL_,Snapshot,8192,v::kPackInvalid);
  check(request,d::EINVAL_,Snapshot,8192,UINT64_C(1)<<63);
  check(request,d::ENOTSUP_,Snapshot,8192,0x1000); // resolution belongs to VFS
  check(request,d::EINVAL_,Snapshot,UINT64_MAX);
  check(request,d::EINVAL_,{v::VirtualVolumeUuid{},Geometry,"guest"});
  auto wrong_version=ID; wrong_version.bytes[6]=0x40;
  check(request,d::EINVAL_,{wrong_version,Geometry,"guest"});
  auto wrong_variant=ID; wrong_variant.bytes[8]=0x00;
  check(request,d::EINVAL_,{wrong_variant,Geometry,"guest"});
  check(attrs(v::kInfo|v::kSize),d::ENOTSUP_,{ID,std::nullopt,"guest"});
  const v::Geometry too_large{static_cast<uint64_t>(INT64_MAX)+1,0,0,4096,4096,4096};
  check(attrs(v::kInfo|v::kSize),d::EINVAL_,{ID,too_large,"guest"});
  auto bad_geometry=Geometry; bad_geometry.available_bytes=Geometry.free_bytes+1;
  check(attrs(v::kInfo|v::kSpaceAvail),d::EINVAL_,{ID,bad_geometry,"guest"});
  bad_geometry=Geometry; bad_geometry.minimum_allocation=0;
  check(attrs(v::kInfo|v::kMinAllocation),d::EINVAL_,{ID,bad_geometry,"guest"});
  check(attrs(v::kInfo|v::kName),d::ENOTSUP_,{ID,Geometry,std::nullopt});
  check(attrs(v::kInfo|v::kName),d::EINVAL_,{ID,Geometry,"/host/path"});
  check(attrs(v::kInfo|v::kName),d::EINVAL_,{ID,Geometry,std::string_view("a\0b",3)});
  const std::string oversized(v::kMaxName+1,'g');
  check(attrs(v::kInfo|v::kName),d::EINVAL_,{ID,Geometry,oversized});
}
void guest_boundary() {
  // The request and output cross distinctly backed synthetic guest mappings.
  // A caller of copy_resolved_root has already authorized its own virtual root.
  constexpr uint64_t page=Memory::kPage, base=Memory::kBase;
  constexpr uint64_t request_at=base+page-12, output_at=base+3*page-12;
  Memory memory;
  a::VmError error{};
  std::array<a::GuestAllocation,4> maps{};
  for(size_t i=0;i<maps.size();++i)
    assert(memory.allocate_anonymous(base+i*page,page,RW,true,maps[i],error)==S::ok);
  const auto request=attrs(v::kInfo|v::kUuid);
  assert(memory.copy_out(request_at,&request,sizeof(request),error)==S::ok);
  std::array<uint8_t,64> guard{}; guard.fill(0x35);
  auto reset=[&]{assert(memory.copy_out(output_at,guard.data(),guard.size(),error)==S::ok);};
  auto read=[&]{std::array<uint8_t,64> data{}; assert(memory.copy_in(data.data(),output_at,data.size(),error)==S::ok); return data;};
  reset();
  assert(v::copy_resolved_root(memory,request_at,output_at,20,0,Snapshot)==0);
  auto data=read(); assert(data[0]==20 && data[1]==0 && data[2]==0 && data[3]==0);
  assert(std::equal(ID.bytes.begin(),ID.bytes.end(),data.begin()+4));
  assert(std::all_of(data.begin()+20,data.end(),[](auto b){return b==0x35;}));
  for(uint64_t n=0;n<=20;++n) {
    reset();
    const int rc=v::copy_resolved_root(memory,request_at,output_at,n,v::kReportFullSize,Snapshot);
    if(n<4) {assert(rc==d::ERANGE_ && read()==guard); continue;}
    assert(rc==0); data=read();
    assert(data[0]==20 && data[1]==0 && data[2]==0 && data[3]==0);
    assert(std::equal(ID.bytes.begin(),ID.bytes.begin()+(n-4),data.begin()+4));
    assert(std::equal(data.begin()+n,data.end(),guard.begin()+n));
  }
  reset();
  assert(memory.protect(maps[3].range,P::read,error)==S::ok);
  assert(v::copy_resolved_root(memory,request_at,output_at,20,0,Snapshot)==d::EFAULT_ && read()==guard);
  assert(memory.protect(maps[3].range,RW,error)==S::ok);
  memory.fail_next_copyout=true;
  assert(v::copy_resolved_root(memory,request_at,output_at,20,0,Snapshot)==d::EFAULT_ && read()==guard);
  for(uint64_t ptr:{uint64_t{0},base+4*page-8,base+4*page,UINT64_MAX})
    assert(v::copy_resolved_root(memory,ptr,output_at,20,0,Snapshot)==d::EFAULT_ && read()==guard);
  for(uint64_t ptr:{uint64_t{0},base+4*page-8,base+4*page,UINT64_MAX})
    assert(v::copy_resolved_root(memory,request_at,ptr,20,0,Snapshot)==d::EFAULT_);
  assert(memory.protect(maps[1].range,P::none,error)==S::ok);
  assert(v::copy_resolved_root(memory,request_at,output_at,20,0,Snapshot)==d::EFAULT_ && read()==guard);
  assert(memory.protect(maps[1].range,RW,error)==S::ok);
  auto malformed=request; malformed.bitmapcount=6;
  assert(memory.copy_out(request_at,&malformed,sizeof(malformed),error)==S::ok);
  assert(v::copy_resolved_root(memory,request_at,output_at,20,0,Snapshot)==d::EINVAL_ && read()==guard);
  for(const auto& map:maps) assert(memory.release(map,error)==S::ok);
  assert(memory.owned_pages()==0);
}
int main() {
  uuid_and_truncation(); geometry_references(); invalid_requests(); guest_boundary();
  std::puts("PASS virtual root volume attrs: configured stable UUID, geometry, references, Darwin truncation, malformed requests, atomic guest copies");
}
