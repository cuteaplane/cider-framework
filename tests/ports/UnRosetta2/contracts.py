#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native synthetic clock/v1 ARM contract tests; no macOS or ARM backend.

Run from any directory: python3 -B tests/ports/UnRosetta2/contracts.py --cxx clang++-21
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from darwin_info_build import darwin_info_inputs

ROOT = Path(__file__).resolve().parents[3]
UNIT = r"""
#include "arch/arm64/contract/adapter.h"
#include "arch/arm64/contract/guest_memory_provider.h"
#include "arch/arm64/exec/exec_lifecycle.h"
#include "arch/arm64/image/mapping_plan.h"
#include "unrosetta2/wait_lifecycle.h"
#include "arch/arm64/machine/darwin_info.h"
#include "api/guest_machine.h"
#include "api/exec_stack.h"
#include "arch/arm64/machine/commpage.h"
#include "api/platform_clock.h"
#include "upstream/machine/platform_clock.h"
#include "arch/x86_64/machine/commpage.h"
#include "commpage.h"
#include "darwin.h"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <limits>
#include <map>
#include <string_view>
#include <vector>
#include <fcntl.h>
#include <unistd.h>

using namespace cider;
using namespace cider::unrosetta2;
namespace c = cider::unrosetta2::contract;
namespace pc = cider::upstream::platform_clock;
namespace native = cider::arch::x86_64::machine;
#define CHECK(x) do { if (!(x)) { std::cerr << "line " << __LINE__ << ": " << #x << '\n'; std::exit(1); } } while (false)
using VS=api::VmStatus;
using ES=api::ExecStatus;
constexpr uint64_t base=0x100000000ULL, P=kPageSize;

void clock_test(bool arm) {
  CHECK(api::guest_clock_profile(api::ArchSlice::arm64e).frequency_hz==24'000'000);
  CHECK(api::guest_clock_profile(api::ArchSlice::x86_64h).frequency_hz==1'000'000'000);
  CHECK(!api::guest_clock_profile(api::ArchSlice::unknown).valid());
  CHECK(api::ns_to_ticks(1000,api::kArm64Clock)==24);
  CHECK(api::ticks_to_ns(1,api::kArm64Clock)==41);
  CHECK(api::ticks_to_ns_ceil(1,api::kArm64Clock)==42);
  CHECK(api::ticks_to_ns(UINT64_MAX,api::kArm64Clock)==UINT64_MAX);
  CHECK(api::ticks_to_ns_ceil(UINT64_MAX,api::kArm64Clock)==UINT64_MAX);
  CHECK(api::ticks_to_ns_ceil(UINT64_MAX,api::kX86Clock)==UINT64_MAX);
  if (arm) {
    CHECK(pc::bind(pc::arm64_provider) && pc::bind(pc::arm64_provider));
    CHECK(pc::current()==&pc::arm64_provider);
    uint64_t before=host::linux_clock::monotonic_ns();
    uint64_t internal=idroid::commpage::absolute_time();
    uint64_t after=host::linux_clock::monotonic_ns();
    CHECK(before && before<=internal && internal<=after);
    const auto t=pc::guest_ticks(pc::arm64_provider);
    CHECK(t>=api::ns_to_ticks(after,api::kArm64Clock));
    CHECK(idroid::commpage::wait_until(pc::guest_deadline_ns(t+24'000,pc::arm64_provider))==0);
    CHECK(pc::guest_ticks(pc::arm64_provider)>=t+24'000);
    const auto page=build_commpage();
    CHECK(std::to_integer<unsigned>(page[0x090])==1);
    CHECK(std::to_integer<unsigned>(page[0x091])==0);
    CHECK(std::to_integer<unsigned>(page[0x0c8])==0);
    uint64_t approx=1,boot=0;
    std::memcpy(&approx,page.data()+0x0c0,8);
    std::memcpy(&boot,page.data()+0x0a0,8);
    CHECK(approx==0 && boot>0);
  } else {
    // K4 must select the native calibrated clock on first use, without
    // switching an already bound provider or forwarding ARM guest units.
    const uint64_t begin=native::clock_now_ns();
    const uint64_t now=idroid::commpage::absolute_time();
    const uint64_t end=native::clock_now_ns();
    CHECK(begin && begin<now && now<end);
    CHECK(pc::current() && pc::current()->guest.arch_slice==api::ArchSlice::x86_64);
    CHECK(!pc::bind(pc::arm64_provider));
    CHECK(idroid::commpage::wait_until(now+2'000'000)==0);
    CHECK(idroid::commpage::absolute_time()>=now+2'000'000);
  }
  CHECK(idroid::commpage::frequency()==api::kInternalFrequencyHz);
  CHECK(idroid::commpage::host_frequency()==api::kInternalFrequencyHz);
  CHECK(idroid::commpage::reported_frequency()==api::kInternalFrequencyHz);
  std::cout << "PASS " << (arm?"ARM guest 24MHz + kernel ns":"native calibrated ns") << " clock and deadline\n";
}

struct Observer : MemoryObserver {
  std::vector<uint64_t> maps,unmaps,protects;
  uint64_t fail_map=0,fail_unmap=0;
  bool map(const Mapping& m) override {
    if(m.begin==fail_map)return false;
    maps.push_back(m.begin);return true;
  }
  bool unmap(uint64_t a,uint64_t) override {
    if(a==fail_unmap)return false;
    unmaps.push_back(a);return true;
  }
  bool protect(uint64_t a,uint64_t,uint32_t) override {
    protects.push_back(a);return true;
  }
};
api::ReserveRequest request(uint64_t a,uint64_t n,
    api::MemoryProtection perm=api::MemoryProtection::read|api::MemoryProtection::write) {
  api::ReserveRequest r{};
  r.range={a,a+n};r.alignment=P;r.protection=perm;
  r.flags=api::kReserveFlagFixedNoreplace|api::kReserveFlagAnonymous|api::kReserveFlagZeroFill;
  return r;
}
void vm_test() {
  Guest g;Observer observer;g.observer=&observer;
  c::MemoryBridge bridge(g);
  api::VmError e{};api::Reservation r{};api::SparseRegion region{};
  CHECK(bridge.reserve_exact(request(base,P),r,e)==VS::ok && r.range.start==base);
  CHECK(bridge.find_region(base,region) && region.region_id==r.region_id && region.range.size()==P);
  auto bad_alignment=request(base+P,P);bad_alignment.alignment=4096;
  CHECK(bridge.reserve_exact(bad_alignment,r,e)==VS::misaligned);
  CHECK(bridge.reserve_exact(request(base,P),r,e)==VS::overlap && e.conflict_range.start==base);
  CHECK(bridge.reserve_exact(request(base+P,P),r,e)==VS::ok);
  uint64_t marker=0x0123456789abcdefULL, observed=0;
  CHECK(bridge.copy_out(base+P-4,&marker,8,e)==VS::ok);
  CHECK(bridge.copy_in(&observed,base+P-4,8,e)==VS::ok && observed==marker);
  CHECK(bridge.protect({base+P,base+2*P},api::MemoryProtection::read,e)==VS::ok);
  uint64_t other=0x55555555;
  CHECK(bridge.copy_out(base+P-4,&other,8,e)==VS::permission_denied);
  CHECK(e.status==VS::permission_denied && e.failing_start==base+P-4 && e.failing_size==8);
  CHECK(bridge.copy_in(&observed,base+P-4,8,e)==VS::ok && observed==marker);
  CHECK(e.status==VS::ok && !e.failing_start && !e.failing_size);
  CHECK(bridge.copy_in(&observed,UINT64_MAX-3,8,e)==VS::overflow);
  CHECK(e.failing_start==UINT64_MAX-3 && e.failing_size==3 && observed==marker);
  CHECK(bridge.unmap({base+P+4096,base+2*P},e)==VS::misaligned);
  CHECK(bridge.copy_in(&observed,base+2*P-4,8,e)==VS::unmapped && observed==marker);
  CHECK(e.failing_start==base+2*P-4 && e.failing_size==8);
  CHECK(bridge.copy_out(base+2*P-4,&other,8,e)==VS::permission_denied);
  auto guard=request(base+2*P,P);guard.flags|=api::kReserveFlagNoAccess;
  CHECK(bridge.reserve_exact(guard,r,e)==VS::ok && r.protection==api::MemoryProtection::none);
  CHECK(bridge.copy_in(&observed,base+2*P,8,e)==VS::permission_denied);
  api::ReserveBatchRequest batch{};api::ReserveBatchResult batch_result{};
  batch.request_count=2;batch.requests[0]=request(base+4*P,P);
  batch.requests[1]=request(base+5*P,P);
  observer.fail_map=base+5*P;
  CHECK(bridge.reserve_batch(batch,batch_result,e)==VS::host_error);
  CHECK(e.rollback.attempted==1 && e.rollback.rolled_back==1 && !e.rollback.failed);
  CHECK(!bridge.find_region(base+4*P,region) && bridge.find_region(base,region));
  CHECK(bridge.copy_in(&observed,base+P-4,8,e)==VS::ok && observed==marker);
  observer.fail_map=0;
  batch.requests[1]=request(base+4*P,P);
  size_t prior=observer.maps.size();
  CHECK(bridge.reserve_batch(batch,batch_result,e)==VS::overlap && observer.maps.size()==prior);
  CHECK(bridge.unmap({base,base+3*P},e)==VS::ok && g.mappings.empty());
  CHECK(observer.protects.size()==1 && !observer.unmaps.empty());
  std::cout<<"PASS ARM 16KiB no-overwrite, permission and observer rollback\n";
}

// Runtime's previous copy helpers, retained only as a differential reference.
bool old_copy(Guest& guest,uint64_t addr,void* data,size_t len,bool write) {
  if (!len) return true;
  if (len>std::numeric_limits<uint64_t>::max()-addr) return false;
  auto mapping=[&](uint64_t a)->const Mapping* {
    auto it=std::lower_bound(guest.mappings.begin(),guest.mappings.end(),a,
      [](const Mapping&m,uint64_t b){return m.end<=b;});
    return it==guest.mappings.end()||a<it->begin?nullptr:&*it;
  };
  uint64_t a=addr,n=len;
  uint32_t access=write?Write:Read;
  while(n){
    const auto* m=mapping(a);
    if(!m||(m->protection&access)!=access)return false;
    auto take=std::min(n,m->end-a);a+=take;n-=take;
  }
  a=addr;n=len;auto* bytes=static_cast<uint8_t*>(data);
  while(n){
    const auto*m=mapping(a);auto take=std::min(n,m->end-a);
    auto*p=guest.translate(a,take,access);if(!p)return false;
    if(write)std::memcpy(p,bytes,take);else std::memcpy(bytes,p,take);
    a+=take;n-=take;bytes+=take;
  }
  return true;
}
void copy_differential() {
  Guest old,newer;c::MemoryBridge b(newer);api::VmError e{};
  for(Guest* g:{&old,&newer}){
    uint64_t placed=0;
    CHECK(g->map_anonymous(base,P,Read|Write,true,&placed)==0);
    CHECK(g->map_anonymous(base+P,P,Read|Write,true,&placed)==0);
    CHECK(g->map_anonymous(base+2*P,P,Read|Write,true,&placed)==0);
    CHECK(g->protect(base+2*P,P,Read)==0);
  }
  for(auto a:{base-1,base,base+P-4,base+P,base+2*P-4,base+2*P,base+3*P-4,base+3*P,UINT64_MAX}){
    for(size_t len:{size_t{0},size_t{1},size_t{8},size_t{32}}){
      for(bool write:{false,true}){
        std::array<uint8_t,32> input{},output{};input.fill(0xa5);output=input;
        bool old_ok=old_copy(old,a,input.data(),len,write);
        auto new_status=write?b.copy_out(a,output.data(),len,e):b.copy_in(output.data(),a,len,e);
        CHECK(old_ok==(new_status==VS::ok));
        CHECK(input==output);
        for(size_t i=0;i<old.mappings.size();++i)
          CHECK(!std::memcmp(old.mappings[i].host,newer.mappings[i].host,P));
      }
    }
  }
  std::cout<<"PASS 72 old/new runtime copy cases with byte-level side-effect comparison\n";
}


struct EpochObserver : MemoryObserver {
  bool fail_once=false;
  bool map(const Mapping& m) override {
    CHECK(m.epoch != 0);
    if(fail_once){fail_once=false;return false;}
    return true;
  }
  bool unmap(uint64_t,uint64_t) override { return true; }
  bool protect(uint64_t,uint64_t,uint32_t) override { return true; }
};
void mapping_lifetime_test() {
  namespace d=idroid::darwin;
  Guest g,other;
  EpochObserver observer;
  g.observer=&observer;
  uint64_t where=0;
  CHECK(g.map_anonymous(base,3*P,Read|Write,true,&where)==0);
  uint64_t first=g.wait_identity(base,4,Read);
  CHECK(first&&g.wait_identity(base+P,4,Read)==first);
  c::MemoryBridge bridge(g);
  CHECK(bridge.mapping_lifetime(base,4,api::MemoryProtection::read).epoch==first);
  CHECK(!g.wait_identity(base,0,Read)&&!g.wait_identity(base,4,8));
  CHECK(g.wait_identity(base,4,0)==first);
  CHECK(!g.wait_identity(UINT64_MAX-2,4,Read)&&!g.wait_identity(base-4,4,Read));
  // Splitting the backing preserves identity; checked access respects the
  // current descriptor and never interprets an epoch as an address.
  CHECK(g.protect(base+P,P,Read)==0);
  CHECK(g.wait_identity(base+P,4,Read)==first&&!g.wait_identity(base+P,4,Write));
  CHECK(g.wait_identity(base+2*P,4,Read|Write)==first);
  CHECK(!g.wait_identity(base+P-2,4,Read));
  CHECK(g.protect(base+P,P,0)==0&&!g.wait_identity(base+P,4,Read));
  // No access requested: even a PROT_NONE reservation has an identity.
  CHECK(bridge.mapping_lifetime(base+P,4,api::MemoryProtection::none).epoch==first);
  CHECK(g.protect(base+P,P,Read)==0&&g.wait_identity(base+P,4,Read)==first);
  CHECK(g.deallocate(base+P,P)==0&&!g.wait_identity(base+P,4,Read));
  CHECK(!g.wait_identity(base+P,4,0));
  CHECK(g.wait_identity(base,4,Read)==first&&g.wait_identity(base+2*P,4,Read)==first);
  CHECK(g.map_anonymous(base+P,P,Read|Write,true,&where)==0);
  auto replacement=g.wait_identity(base+P,4,Read);
  CHECK(replacement&&replacement!=first);
  CHECK(other.map_anonymous(base,P,Read|Write,true,&where)==0);
  CHECK(other.wait_identity(base,4,Read)&&other.wait_identity(base,4,Read)!=first);
  // A candidate image install also allocates a distinct lifetime, even at
  // the exact guest VA. A synthetic read-only source exercises fixed mmap.
  std::vector<Segment> image{{base,P,Read,{}}};std::string why;
  Guest installed;CHECK(installed.install(image,why));
  CHECK(installed.wait_identity(base,4,Read)!=first &&
        installed.wait_identity(base,4,Read)!=other.wait_identity(base,4,Read));
  char path[]="/tmp/cider-synthetic-map-XXXXXX";
  int writer=mkstemp(path);CHECK(writer>=0);
  const uint32_t marker=0x12345678;
  CHECK(write(writer,&marker,4)==4&&close(writer)==0);
  int fd=open(path,O_RDONLY|O_CLOEXEC);CHECK(fd>=0&&unlink(path)==0);
  // Observer refuses the fresh mapping once, then allows rollback of the
  // old mapping. Old backing and wait identity remain unchanged.
  observer.fail_once=true;
  CHECK(g.map_file(base+P,P,Read,true,fd,4,0,&where)==d::ENOMEM_);
  CHECK(g.wait_identity(base+P,4,Read)==replacement&&g.wait_identity(base+P,4,Write)==replacement);
  CHECK(g.map_file(base+P,P,Read,true,fd,4,0,&where)==0);
  const auto file=g.wait_identity(base+P,4,Read);
  CHECK(file&&file!=replacement&&file!=first&&!g.wait_identity(base+P,4,Write));
  CHECK(!std::memcmp(g.translate(base+P,4,Read),&marker,4));
  CHECK(g.wait_identity(base,4,Read)==first&&g.wait_identity(base+2*P,4,Read)==first);
  // Mach overwrite at a synthetic slot also replaces lifetime.
  const uint64_t slot=base+2*P,target=base+P;
  std::memcpy(g.translate(slot,8,Write),&target,8);
  CHECK(g.allocate(slot,P,0,0x4000,Read|Write)==0);
  auto mach=g.wait_identity(base+P,4,Read);
  CHECK(mach&&mach!=file&&mach!=replacement&&mach!=first);
  CHECK(close(fd)==0);
  std::cout<<"PASS mapping lifetime split/permissions/unmap/remap/install/rollback/cross-Guest/overwrite\n";
}


struct ReplacementObserver : MemoryObserver {
  std::map<uint64_t,uint64_t> pages;
  unsigned unmap_calls=0, fail_unmap_at=0, fail_maps=0;
  bool map(const Mapping& m) override {
    CHECK(m.epoch&&m.end>m.begin);
    if(fail_maps){--fail_maps;return false;}
    for(uint64_t addr=m.begin;addr<m.end;addr+=P) if(pages.contains(addr)) return false;
    for(uint64_t addr=m.begin;addr<m.end;addr+=P) pages.emplace(addr,m.epoch);
    return true;
  }
  bool unmap(uint64_t addr,uint64_t size) override {
    if(++unmap_calls==fail_unmap_at)return false;
    for(uint64_t a=addr;a<addr+size;a+=P)if(!pages.contains(a))return false;
    for(uint64_t a=addr;a<addr+size;a+=P)pages.erase(a);
    return true;
  }
  bool protect(uint64_t,uint64_t,uint32_t) override { return true; }
};
bool same_mapping(const Mapping& a,const Mapping& b) {
  return a.begin==b.begin&&a.end==b.end&&a.protection==b.protection&&
         a.maximum==b.maximum&&a.host==b.host&&a.epoch==b.epoch;
}
void fixed_mapping_transaction_test() {
  namespace d=idroid::darwin;
  ReplacementObserver observer;Guest g;g.observer=&observer;
  uint64_t where=0;
  CHECK(g.map_anonymous(base,3*P,Read|Write,true,&where)==0);
  CHECK(g.mappings.size()==1);
  const Mapping original=g.mappings[0];const auto original_observer=observer.pages;
  const std::array<uint64_t,3> words{0x1111222233334444ULL,0x2233445566778899ULL,0xaaaa0000bbbb1111ULL};
  for(size_t i=0;i<words.size();++i)std::memcpy(g.translate(base+i*P,8,Write),&words[i],8);
  auto verify_original=[&](){
    CHECK(g.memory_consistent()&&g.mappings.size()==1&&same_mapping(g.mappings[0],original));
    CHECK(observer.pages==original_observer);
    for(size_t i=0;i<words.size();++i){
      CHECK(g.wait_identity(base+i*P,8,Read|Write)==original.epoch);
      CHECK(!std::memcmp(g.translate(base+i*P,8,Read),&words[i],8));
    }
  };
  where=0x123456;
  // Candidate allocation/observer failure cannot split the original ledger,
  // change its backing bytes/permissions/identity or change the output slot.
  CHECK(g.map_anonymous_fixed_replace(base+1,P,Read,&where)==d::EINVAL_);
  CHECK(g.map_anonymous_fixed_replace(base+P,0,Read,&where)==d::EINVAL_);
  CHECK(where==0x123456);verify_original();
  observer.fail_maps=1;
  CHECK(g.map_anonymous_fixed_replace(base+P,P,Read,&where)==d::ENOMEM_);
  CHECK(where==0x123456);verify_original();
  // The file snapshot producer consumes the exact same publication path.
  char path[]="/tmp/cider-synthetic-replace-XXXXXX";
  int writer=mkstemp(path);CHECK(writer>=0);
  CHECK(write(writer,&words[0],8)==8&&close(writer)==0);
  int fd=open(path,O_RDONLY|O_CLOEXEC);CHECK(fd>=0&&unlink(path)==0);
  observer.fail_maps=1;
  CHECK(g.map_file(base+P,P,Read,true,fd,8,0,&where)==d::ENOMEM_);
  CHECK(where==0x123456);verify_original();
  CHECK(close(fd)==0);
  // Successful partial replacement changes ONLY the middle backing.
  CHECK(g.map_anonymous_fixed_replace(base+P,P,Read,&where)==0&&where==base+P);
  const uint64_t fresh=g.wait_identity(base+P,8,Read);
  CHECK(fresh&&fresh!=original.epoch&&g.mappings.size()==3);
  CHECK(g.memory_consistent()&&!g.wait_identity(base+P,8,Write)&&!g.translate(base+P,8,Write));
  CHECK(g.wait_identity(base,8,Read|Write)==original.epoch&&g.wait_identity(base+2*P,8,Read|Write)==original.epoch);
  CHECK(observer.pages.at(base)==original.epoch&&observer.pages.at(base+P)==fresh&&observer.pages.at(base+2*P)==original.epoch);
  CHECK(g.mappings[0].host==original.host&&g.mappings[2].host==original.host+2*P);
  CHECK(!std::memcmp(g.translate(base,8,Read),&words[0],8)&&
        !std::memcmp(g.translate(base+2*P,8,Read),&words[2],8));
  std::array<std::byte,P> zero{};
  CHECK(!std::memcmp(g.translate(base+P,P,Read),zero.data(),P));
  // When unmapping multiple old extents an earlier observer change also
  // has to be restored if a later unmap is rejected.
  ReplacementObserver second;Guest two;two.observer=&second;
  CHECK(two.map_anonymous(base,P,Read|Write,true,&where)==0);
  CHECK(two.map_anonymous(base+P,P,Read|Write,true,&where)==0);
  const auto two_original=two.mappings;const auto two_observer=second.pages;
  second.fail_unmap_at=second.unmap_calls+2;
  CHECK(two.map_anonymous_fixed_replace(base,2*P,Read,&where)==d::ENOMEM_);
  CHECK(two.memory_consistent()&&two.mappings.size()==2&&second.pages==two_observer);
  CHECK(same_mapping(two.mappings[0],two_original[0])&&same_mapping(two.mappings[1],two_original[1]));
  // Distinguish genuinely failed restoration from an ordinary rolled-back
  // operation. Backend and VM may disagree then; never resume or report a
  // healthy mapping lifetime, even though host-owned old ledger survives.
  ReplacementObserver broken;Guest poisoned;poisoned.observer=&broken;
  CHECK(poisoned.map_anonymous(base,P,Read|Write,true,&where)==0);
  const Mapping saved=poisoned.mappings[0];
  std::memcpy(poisoned.translate(base,8,Write),&words[0],8);
  where=0xabcdef;broken.fail_maps=2;
  CHECK(poisoned.map_anonymous_fixed_replace(base,P,Read,&where)==d::EIO_&&where==0xabcdef);
  CHECK(!poisoned.memory_consistent()&&poisoned.mappings.size()==1&&same_mapping(poisoned.mappings[0],saved));
  CHECK(!std::memcmp(saved.host,&words[0],8));
  CHECK(!poisoned.translate(base,8,Read)&&!poisoned.wait_identity(base,8,Read));
  c::MemoryBridge bridge(poisoned);api::VmError error{};api::SparseRegion region{};
  CHECK(bridge.check(base,8,api::MemoryProtection::read,error)==VS::host_error);
  // Empty copies normally need no spans. They must still reject a VM whose
  // mapping rollback failed, even when a previous access warmed the hint.
  CHECK(bridge.copy_in(nullptr,base,0,error)==VS::host_error);
  CHECK(bridge.copy_out(base,nullptr,0,error)==VS::host_error);
  CHECK(bridge.copy_out(base,&words[1],8,error)==VS::host_error);
  CHECK(!std::memcmp(saved.host,&words[0],8));
  CHECK(!bridge.find_region(base,region)&&!bridge.mapping_lifetime(base,8,api::MemoryProtection::read));
  CHECK(poisoned.map_anonymous_fixed_replace(base,P,Read,&where)==d::EIO_);
  CHECK(poisoned.deallocate(base,P)!=0&&poisoned.protect(base,P,Read)!=0);
  std::cout<<"PASS anonymous/file fixed transaction preserves exact old ledger/backing/epoch on failure; secondary restore failure refuses execution\n";
}


void protection_contract_differential() {
  namespace d=idroid::darwin;
  constexpr uint64_t low=0x400000;
  struct Case { uint64_t start,end;uint32_t perm;int err; };
  const std::array<Case,7> cases{{
    {low,low+P,Read|Write,0},                 // valid prior image VA and maximum
    {low+P,low+2*P,Write,d::EACCES_},         // existing max excludes write
    {low+P,low+3*P,Write,d::EINVAL_},         // hole before maximum failure
    {low,low+3*P,Read,d::EINVAL_},            // full coverage required
    {low+P,low+2*P,Read,0},                   // no-op permission
    {low+3*P,low+4*P,0,0},                    // valid no-access protection
    {low+2*P,low+3*P,Read,d::EINVAL_},         // entirely unmapped
  }};
  for(const auto& tc:cases) {
    std::vector<Segment> left{{low,P,Read,{},-1,0,Read|Write},
       {low+P,P,Read,{},-1,0,Read},{low+3*P,P,Read|Write,{},-1,0,Read|Write}};
    auto right=left;Guest old,next;std::string why;
    CHECK(old.install(left,why)&&next.install(right,why));
    const auto before=next.mappings;
    // Legacy Guest::protect plus previous BSD mprotect_failure classifier:
    // test complete coverage first, then the maximum permissions.
    int old_errno=0;
    if(old.protect(tc.start,tc.end-tc.start,tc.perm)!=0){
      uint64_t cursor=tc.start;
      for(const auto& m:old.mappings){
        if(m.end<=cursor)continue;
        if(m.begin>cursor)break;
        cursor=std::min(m.end,tc.end);
        if(cursor>=tc.end)break;
      }
      old_errno=d::EINVAL_;
      if(cursor>=tc.end){
        for(const auto& m:old.mappings){
          if(m.end<=tc.start)continue;
          if(m.begin>=tc.end)break;
          if(tc.perm&~m.maximum){old_errno=d::EACCES_;break;}
        }
      }
    }
    c::MemoryBridge bridge(next);api::VmError error{};
    auto status=bridge.protect({tc.start,tc.end},static_cast<api::MemoryProtection>(tc.perm),error);
    const int new_errno=status==VS::ok?0:status==VS::permission_denied?d::EACCES_:d::EINVAL_;
    CHECK(old_errno==tc.err&&new_errno==tc.err);
    for(uint64_t addr:{low,low+P,low+2*P,low+3*P}){
      for(uint32_t access:{uint32_t(Read),uint32_t(Write),uint32_t(Execute),uint32_t(0)})
        CHECK(bool(old.translate(addr,1,access))==bool(next.translate(addr,1,access)));
    }
    if(new_errno){
      CHECK(next.mappings.size()==before.size());
      for(size_t i=0;i<before.size();++i)CHECK(same_mapping(before[i],next.mappings[i]));
    }
    // Permission changes to existing low image regions did not expand the
    // anonymous address-space placement floor.
    api::Reservation reservation{};
    CHECK(bridge.reserve_exact(request(low+2*P,P),reservation,error)==VS::invalid_argument);
  }
  struct RejectProtect : MemoryObserver {
    std::map<uint64_t,uint32_t> current;unsigned attempts=0;
    bool map(const Mapping& m) override {current[m.begin]=m.protection;return true;}
    bool unmap(uint64_t addr,uint64_t) override {current.erase(addr);return true;}
    bool protect(uint64_t addr,uint64_t,uint32_t perm) override {
      if(++attempts==2)return false;
      current[addr]=perm;
      return true;
    }
  } observer;
  Guest g;g.observer=&observer;uint64_t where=0;
  CHECK(g.map_anonymous(base,P,Read|Write,true,&where)==0);
  CHECK(g.map_anonymous(base+P,P,Read|Write,true,&where)==0);
  const auto before=g.mappings;const auto previous=observer.current;
  c::MemoryBridge bridge(g);api::VmError error{};
  CHECK(bridge.protect({base,base+2*P},api::MemoryProtection::read,error)==VS::host_error);
  CHECK(observer.current==previous&&g.mappings.size()==before.size());
  for(size_t i=0;i<before.size();++i){
    CHECK(same_mapping(before[i],g.mappings[i])&&g.translate(before[i].begin,8,Read|Write));
  }
  std::cout<<"PASS BSD-equivalent mprotect coverage/max priority, low mapped VA, unchanged allocation floor and refused observer rollback\n";
}


void guest_provider_test() {
  using MP=api::MemoryProtection;
  Guest g,other;c::ArmGuestMemoryProvider p(g),q(other);
  api::VmError error{};api::GuestAllocation one{},two{},again{},no_access{};
  CHECK(p.page_size()==P&&q.page_size()==P);
  CHECK(!api::current_guest_memory_provider()&&!api::current_guest_access());
  CHECK(&api::guest_access_or(q)==&q);
  {
    api::ScopedGuestMemoryProvider scope(p);
    CHECK(api::current_guest_memory_provider()==&p&&api::current_guest_access()==&p);
    CHECK(&api::guest_memory_provider_or(q)==&p);
    {
      api::ScopedGuestMemoryProvider nested(q);
      CHECK(api::current_guest_memory_provider()==&q);
      uint64_t unknown=0;
      CHECK(api::guest_access_or(p).copy_in(&unknown,base,8,error)==VS::unmapped);
    }
    CHECK(api::current_guest_memory_provider()==&p);
  }
  CHECK(!api::current_guest_memory_provider());
  CHECK(p.allocate_anonymous(base,P-1,MP::read|MP::write,true,one,error)==VS::ok);
  CHECK(one.range.start==base&&one.range.size()==P&&one.lifetime);
  CHECK(p.allocate_anonymous(base+P,P,MP::read|MP::write,true,two,error)==VS::ok);
  CHECK(two.lifetime&&two.lifetime!=one.lifetime);
  api::GuestAllocation unchanged=one;
  CHECK(p.allocate_anonymous(base+P,P,MP::read,true,unchanged,error)==VS::overlap);
  CHECK(unchanged.range.start==one.range.start&&unchanged.lifetime==one.lifetime);
  CHECK(p.allocate_anonymous(base+1,P,MP::read,true,unchanged,error)==VS::misaligned);
  CHECK(p.allocate_anonymous(0,0,MP::read,false,unchanged,error)==VS::invalid_argument);
  CHECK(p.allocate_anonymous(base,SIZE_MAX,MP::read,true,unchanged,error)==VS::overflow);
  uint64_t marker=0xfeedddcc03020100ULL,got=0;
  CHECK(p.copy_out(base+P-4,&marker,8,error)==VS::ok);
  CHECK(p.copy_in(&got,base+P-4,8,error)==VS::ok&&got==marker);
  CHECK(p.accessible(base+P-4,8,MP::read|MP::write,error)==VS::ok);
  CHECK(p.accessible(base,4,MP::execute,error)==VS::permission_denied);
  CHECK(p.copy_in(&got,UINT64_MAX-2,8,error)==VS::overflow);
  CHECK(p.protect(two.range,MP::read,error)==VS::ok);
  uint64_t changed=0x4566789ULL;
  CHECK(p.copy_out(base+P-4,&changed,8,error)==VS::permission_denied);
  CHECK(p.copy_in(&got,base+P-4,8,error)==VS::ok&&got==marker);
  CHECK(p.mapping_lifetime(base,4,MP::read)==one.lifetime);
  CHECK(p.mapping_lifetime(base+P,4,MP::read)==two.lifetime);
  CHECK(!p.mapping_lifetime(base+P,4,MP::write));
  // An absent provider alone permits the explicitly supplied fallback;
  // active q is a different empty address space, never p's backing.
  {
    api::ScopedGuestMemoryProvider selected(q);
    got=0;
    CHECK(api::guest_access_or(p).copy_in(&got,base,8,error)==VS::unmapped&&got==0);
  }
  CHECK(q.allocate_anonymous(base,P,MP::read|MP::write,true,again,error)==VS::ok);
  CHECK(again.lifetime!=one.lifetime&&q.release(one,error)==VS::not_reserved);
  CHECK(q.mapping_lifetime(base,4,MP::read)==again.lifetime);
  CHECK(q.release(again,error)==VS::ok);

  CHECK(p.release(one,error)==VS::ok);
  CHECK(p.allocate_anonymous(base,P,MP::read|MP::write,true,again,error)==VS::ok);
  CHECK(again.lifetime!=one.lifetime&&p.release(one,error)==VS::not_reserved);
  CHECK(p.mapping_lifetime(base,4,MP::read)==again.lifetime);
  CHECK(p.release(two,error)==VS::ok);
  CHECK(p.deallocate({base,base+2*P},error)==VS::unmapped);
  CHECK(p.mapping_lifetime(base,4,MP::read)==again.lifetime);
  CHECK(p.release(again,error)==VS::ok&&g.mappings.empty());

  // Even no-access backing has a host-only receipt. Protection splits
  // preserve that receipt, and an aligned partial/stale receipt is rejected.
  CHECK(p.allocate_anonymous(0,3*P,MP::none,false,no_access,error)==VS::ok);
  CHECK(no_access.lifetime&&!p.mapping_lifetime(no_access.range.start,4,MP::read));
  CHECK(p.protect({no_access.range.start+P,no_access.range.start+2*P},MP::read,error)==VS::ok);
  api::GuestAllocation partial=no_access;partial.range.end-=P;
  CHECK(p.release(partial,error)==VS::not_reserved);
  CHECK(p.release(no_access,error)==VS::ok&&g.mappings.empty());

  // Synthetic authorized private file descriptor; exact snapshot placement
  // is no-replace, and guest writes cannot change the original file bytes.
  char path[]="/tmp/cider-provider-test-XXXXXX";
  int writer=mkstemp(path);CHECK(writer>=0);
  CHECK(write(writer,&marker,8)==8&&close(writer)==0);
  int fd=open(path,O_RDONLY|O_CLOEXEC);CHECK(fd>=0&&unlink(path)==0);
  api::GuestAllocation file{};
  CHECK(p.map_file(base,8,MP::read|MP::write,fd,8,0,true,file,error)==VS::ok);
  CHECK(file.range.size()==P&&file.lifetime);
  CHECK(p.copy_in(&got,base,8,error)==VS::ok&&got==marker);
  CHECK(p.map_file(base,8,MP::read,fd,8,0,true,unchanged,error)==VS::overlap);
  CHECK(p.copy_out(base,&changed,8,error)==VS::ok);
  CHECK(pread(fd,&got,8,0)==8&&got==marker);
  CHECK(p.release(file,error)==VS::ok&&close(fd)==0);
  CHECK(g.mappings.empty());
  std::cout<<"PASS actual scoped ARM memory provider: complete copy, no-replace, rounded receipt, native absence-only fallback, stale release and private file snapshot\n";
}

void provider_rollback_test() {
  using MP=api::MemoryProtection;
  // Primary observer unmap rejection must restore previously removed
  // registrations and leave exact old descriptor/backing ownership unchanged.
  ReplacementObserver obs;Guest g;g.observer=&obs;c::ArmGuestMemoryProvider p(g);
  api::VmError error{};api::GuestAllocation a{},b{};
  CHECK(p.allocate_anonymous(base,P,MP::read|MP::write,true,a,error)==VS::ok);
  CHECK(p.allocate_anonymous(base+P,P,MP::read|MP::write,true,b,error)==VS::ok);
  const auto old=g.mappings;const auto pages=obs.pages;
  const uint64_t marker=0x12345678ULL;uint64_t got=0;
  CHECK(p.copy_out(base,&marker,8,error)==VS::ok);
  obs.fail_unmap_at=obs.unmap_calls+2;
  CHECK(p.deallocate({base,base+2*P},error)==VS::host_error);
  CHECK(g.memory_consistent()&&obs.pages==pages&&g.mappings.size()==2);
  CHECK(same_mapping(g.mappings[0],old[0])&&same_mapping(g.mappings[1],old[1]));
  CHECK(p.copy_in(&got,base,8,error)==VS::ok&&got==marker);
  // Force a genuinely failed restoration. The guest must be stopped and
  // cannot expose stale translated copies/addresses on later operations.
  obs.fail_unmap_at=obs.unmap_calls+2;obs.fail_maps=1;
  CHECK(p.deallocate({base,base+2*P},error)==VS::rollback_failed);
  CHECK(!g.memory_consistent()&&g.mappings.size()==2);
  CHECK(same_mapping(g.mappings[0],old[0])&&same_mapping(g.mappings[1],old[1]));
  CHECK(!std::memcmp(old[0].host,&marker,8));
  CHECK(p.accessible(base,8,MP::read,error)==VS::host_error);
  got=0;
  CHECK(p.copy_in(&got,base,8,error)==VS::host_error&&got==0);
  CHECK(p.release(a,error)==VS::host_error);

  struct ProtectObserver : MemoryObserver {
    std::map<uint64_t,uint32_t> prot;
    unsigned calls=0,fail1=0,fail2=0;
    bool map(const Mapping& m) override {
      for(uint64_t x=m.begin;x<m.end;x+=P)prot[x]=m.protection;
      return true;
    }
    bool unmap(uint64_t addr,uint64_t size) override {
      for(uint64_t x=addr;x<addr+size;x+=P)prot.erase(x);
      return true;
    }
    bool protect(uint64_t addr,uint64_t size,uint32_t p) override {
      ++calls;if(calls==fail1||calls==fail2)return false;
      for(uint64_t x=addr;x<addr+size;x+=P)prot[x]=p;
      return true;
    }
  } protect_obs;
  Guest protected_guest;protected_guest.observer=&protect_obs;
  c::ArmGuestMemoryProvider provider(protected_guest);
  CHECK(provider.allocate_anonymous(base,3*P,MP::read|MP::write,true,a,error)==VS::ok);
  CHECK(provider.allocate_anonymous(base+3*P,P,MP::read|MP::write,true,b,error)==VS::ok);
  const auto original=protected_guest.mappings;
  const auto old_permissions=protect_obs.prot;
  protect_obs.fail1=2;
  CHECK(provider.protect({base+P,base+4*P},MP::read,error)==VS::host_error);
  CHECK(protected_guest.memory_consistent()&&protected_guest.mappings.size()==original.size()&&protect_obs.prot==old_permissions);
  for(size_t i=0;i<original.size();++i){
    CHECK(same_mapping(original[i],protected_guest.mappings[i]));
    CHECK(provider.mapping_lifetime(original[i].begin,4,MP::write).epoch==original[i].epoch);
  }
  protect_obs.fail1=protect_obs.calls+2;protect_obs.fail2=protect_obs.calls+3;
  CHECK(provider.protect({base+P,base+4*P},MP::read,error)==VS::rollback_failed);
  CHECK(!protected_guest.memory_consistent()&&protected_guest.mappings.size()==original.size());
  for(size_t i=0;i<original.size();++i)CHECK(same_mapping(original[i],protected_guest.mappings[i]));
  CHECK(provider.accessible(base,8,MP::read,error)==VS::host_error);
  std::cout<<"PASS provider checked deallocation and protection observer rollback retain descriptor/epoch/data; genuine secondary failure stops guest access\n";
}

void initial_stack_differential() {
  unsigned tested=0;
  for (bool main:{false,true}) for (uint64_t argc:{0,1,16,8192})
    for (uint64_t apple:{0,1,16}) for (uint64_t strings:std::array<uint64_t,7>{0,1,17,P-128,P-64,P,P+1}) {
      uint64_t words=(main?5:4)+argc+apple;
      uint64_t table=words*8, expected=0;
      bool ok=false;
      if(strings<=P&&table<=P-strings) {
        expected=(base+P-strings-table)&~uint64_t{15};
        ok=expected>=base+128;
      }
      api::ExecStack64 plan{0x1234,0x5678,0x9abc};
      auto status=api::plan_exec_stack64(base,base+P,main,{argc,0,apple},strings,128,P,plan);
      CHECK((status==api::ExecStackStatus::ok)==ok);
      if(ok) CHECK(plan.sp==expected&&plan.table_bytes==table&&plan.strings_begin==base+P-strings);
      else CHECK(plan.sp==0x1234&&plan.table_bytes==0x5678&&plan.strings_begin==0x9abc);
      ++tested;
    }
  std::cout<<"PASS "<<tested<<" initial stack geometry old/new cases\n";
}

void image_mapping_differential() {
  std::array<std::byte,16> text{},data{};
  for(unsigned i=0;i<16;i++){text[i]=std::byte(i);data[i]=std::byte(31-i);}
  Image image{};image.arm64e=true;image.entry=base+4;
  image.segments={{base,P,Read|Execute,text,-1,0,Read|Execute},
                  {base+P,P,Read|Write,data,-1,0,Read|Write}};
  api::ImageStack stack{};stack.base=base+4*P;stack.guard_size=P;stack.size=P;
  stack.initial_rsp=stack.top();
  api::ImagePlan plan{};std::vector<Segment> mapped;
  CHECK(c::prepare_image(image,Role::Main,stack,plan,mapped)==api::ImageStatus::ok);
  CHECK(mapped.size()==image.segments.size()&&plan.entry_rip==image.entry);
  for(size_t i=0;i<mapped.size();++i) {
    const auto& old=image.segments[i];const auto& now=mapped[i];
    CHECK(old.address==now.address&&old.size==now.size&&old.offset==now.offset&&old.fd==now.fd);
    CHECK(old.data.data()==now.data.data()&&old.data.size()==now.data.size());
    CHECK(old.protection==now.protection&&old.max_protection==now.max_protection);
  }
  Guest old,next;std::string why;
  CHECK(old.install(image.segments,why)&&next.install(mapped,why));
  CHECK(old.mappings.size()==next.mappings.size());
  for(size_t i=0;i<old.mappings.size();++i) {
    const auto& a=old.mappings[i];const auto& b=next.mappings[i];
    CHECK(a.begin==b.begin&&a.end==b.end&&a.protection==b.protection&&a.maximum==b.maximum);
    CHECK(!std::memcmp(a.host,b.host,a.end-a.begin));
  }
  Image many=image;
  while(many.segments.size()<=api::kImageMaxSegments) {
    Segment extra=image.segments[1];
    extra.address=base+(8+many.segments.size())*P;
    many.segments.push_back(extra);
  }
  const auto before=plan.entry_rip;const auto previous_size=mapped.size();
  CHECK(c::prepare_image(many,Role::Main,stack,plan,mapped)==api::ImageStatus::too_many_segments);
  CHECK(plan.entry_rip==before&&mapped.size()==previous_size);
  // Both initial and replacement load now use this capacity-only bridge.
  std::optional<api::ImagePlan> compatible;
  std::vector<Segment> legacy;
  CHECK(c::prepare_compatible_image(image,Role::Main,stack,compatible,legacy)==api::ImageStatus::ok);
  CHECK(compatible&&compatible->segment_count==2&&legacy.size()==2);
  Image invalid=image;invalid.segments.push_back(image.segments[0]);
  CHECK(c::prepare_compatible_image(invalid,Role::Main,stack,compatible,legacy)==api::ImageStatus::segment_overlap);
  CHECK(compatible&&compatible->entry_rip==image.entry&&legacy.size()==2);
  CHECK(c::prepare_compatible_image(many,Role::Main,stack,compatible,legacy)==api::ImageStatus::ok);
  CHECK(!compatible&&legacy.size()==many.segments.size());
  Guest fallback;CHECK(fallback.install(legacy,why)&&fallback.mappings.size()==many.segments.size());
  std::cout<<"PASS actual ImagePlan-backed mapping bytes/protections and capacity fallback\n";
}

void machine_profile_test() {
  using A=api::ArchSlice;
  namespace d=cider::unrosetta2::darwin_info;
  namespace de=idroid::darwin;
  CHECK(!api::guest_machine_profile(A::unknown).valid());
  CHECK(api::guest_machine_profile(A::x86_64h).darwin_cpu_type==0x01000007);
  CHECK(api::guest_machine_profile(A::x86_64h).page_size==4096);
  for(auto slice:{A::arm64,A::arm64e}) {
    auto p=api::guest_machine_profile(slice);
    int32_t cpu=0,subtype=-1; int64_t page=0,hz=0;char machine[32]{};
    size_t n=sizeof cpu;
    CHECK(d::sysctlbyname("hw.cputype",&cpu,&n,nullptr,0,slice)==0&&cpu==int32_t(p.darwin_cpu_type));
    n=sizeof subtype;
    CHECK(d::sysctlbyname("hw.cpusubtype",&subtype,&n,nullptr,0,slice)==0&&subtype==int32_t(p.darwin_cpu_subtype));
    int oid[2]={6,7};n=sizeof page;
    CHECK(d::sysctl(oid,2,&page,&n,nullptr,0,slice)==0&&page==16384);
    n=sizeof hz;
    CHECK(d::sysctlbyname("hw.tbfrequency",&hz,&n,nullptr,0,slice)==0&&hz==24'000'000);
    n=sizeof machine;
    CHECK(d::sysctlbyname("hw.machine_arch",machine,&n,nullptr,0,slice)==0&&!std::strcmp(machine,p.arch_name));
  }
  int32_t result=42;size_t n=sizeof result;
  CHECK(d::sysctlbyname("hw.cputype",&result,&n,nullptr,0,A::unknown)==de::ENOTSUP_ && result==42);
  struct {int64_t sec;int32_t usec,pad;} boot{};
  n=sizeof boot;CHECK(d::sysctlbyname("kern.boottime",&boot,&n,nullptr,0)==0 && n==16);
  uint64_t sampled=0;CHECK(host::linux_clock::boot_epoch_usec(sampled));
  const uint64_t reported=boot.sec*1'000'000+boot.usec;
  CHECK(boot.sec>0&&boot.usec>=0&&boot.usec<1'000'000&&boot.pad==0);
  CHECK((sampled>reported?sampled-reported:reported-sampled)<100'000);
  uint64_t before=0,after=0;int64_t rtc=0;n=sizeof rtc;
  CHECK(host::linux_clock::read_ns(CLOCK_REALTIME,before));
  CHECK(d::sysctlbyname("kern.monotonicclock_usecs",&rtc,&n,nullptr,0)==0);
  CHECK(host::linux_clock::read_ns(CLOCK_REALTIME,after));
  CHECK(rtc>=int64_t(before/1000)&&rtc<=int64_t(after/1000));
  std::cout<<"PASS actual main slice CPU/page/timebase metadata and sampled timestamps\n";
}

struct FakeEngine final : Engine {
  Guest& owner;bool fails;int& preparations;int& destroyed;
  FakeEngine(Guest& g,bool f,int& p,int& d):owner(g),fails(f),preparations(p),destroyed(d){}
  ~FakeEngine() override { CHECK(!owner.mappings.empty()); ++destroyed; }
  const char* prepare_context(const thread::CpuContext&) override {
    ++preparations;return fails?"injected engine preparation failure":nullptr;
  }
  RunResult run(Guest&,thread::CpuContext&,size_t) override { std::abort(); }
};
std::unique_ptr<Guest> exec_fixture(bool invalid=false) {
  auto g=std::make_unique<Guest>();uint64_t where=0;
  CHECK(g->map_anonymous(base,P,Read|Execute,true,&where)==0);
  CHECK(g->map_anonymous(base+P,P,Read|Write,true,&where)==0);
  g->pc=invalid?base+1:base+4;g->sp=base+2*P-16;
  return g;
}
void replacement_differential() {
  namespace de=idroid::darwin;
  using A=api::ArchSlice;
  // This is the real production replace_staged template, with isolated
  // synthetic engine and scheduler callbacks. No instruction execution.
  for(int scenario:{0,1,2,3,4,5}) {
    auto active=exec_fixture();Guest* old=active.get();
    auto candidate=exec_fixture(scenario==0);Guest* next=candidate.get();
    exec::ImageTag tag{A::arm64,A::arm64};exec::Transaction tx;
    CHECK(tx.publish(*active,candidate,{A::arm64,A::arm64e}));
    int prepar=0,destroyed=0,state_checks=0,published=0;
    std::unique_ptr<Engine> engine=std::make_unique<FakeEngine>(*old,false,prepar,destroyed);
    Engine* old_engine=engine.get();thread::CpuContext cpu{};
    cpu.pc=base+64;cpu.sp=old->sp;cpu.x[1]=42;
    int fd[2];CHECK(pipe(fd)==0);
    int result=exec::replace_staged(tx,active,tag,engine,cpu,
      [&](Guest& g)->std::unique_ptr<Engine>{
        if(scenario==1)return nullptr;
        if(scenario==2)throw std::bad_alloc();
        return std::make_unique<FakeEngine>(g,scenario==3,prepar,destroyed);
      },
      [&](Guest&,const exec::ImageTag&,const thread::CpuContext& frame){
        ++state_checks;CHECK(frame.pc==base+4);
        return scenario==4?de::EAGAIN_:0;
      },
      [&](Guest& g,const exec::ImageTag& t,const thread::CpuContext& frame) noexcept {
        CHECK(&g==next&&t.entry_slice==A::arm64e&&t.process_slice==A::arm64);
        CHECK(frame.pc==base+4&&frame.sp==g.sp&&destroyed==1);
        CHECK(fcntl(fd[1],F_GETFD)>=0);CHECK(close(fd[1])==0);++published;
      });
    CHECK(!tx.pending()&&!tx.candidate()&&!tx.candidate_tag());
    if(scenario<5) {
      CHECK(result==(scenario==0?de::EINVAL_:scenario==1||scenario==3?de::EIO_:
                     scenario==2?de::ENOMEM_:de::EAGAIN_));
      CHECK(active.get()==old&&engine.get()==old_engine&&tag.entry_slice==A::arm64);
      CHECK(cpu.pc==base+64&&cpu.x[1]==42&&!published&&fcntl(fd[1],F_GETFD)>=0);
      CHECK(close(fd[1])==0);
    } else {
      CHECK(!result&&active.get()==next&&tag.entry_slice==A::arm64e&&published==1);
      CHECK(fcntl(fd[1],F_GETFD)<0&&errno==EBADF);
    }
    CHECK(close(fd[0])==0);
  }
  std::cout<<"PASS five isolated exec preparation failures retain old CPU/image and FD; success publishes once\n";
}

void wait_lifecycle_test() {
  namespace t=upstream::threads;namespace d=idroid::darwin;
  thread::CpuContext cpu{};cpu.x[1]=1234;cpu.x[18]=99;cpu.pc=base+4;
  cpu.nzcv=0x90000000;cpu.q[0]={1,2};
  CHECK(runtime_wait::complete_wait(cpu,t::ulock_result(1,d::ETIMEDOUT_)));
  CHECK(cpu.x[0]==d::ETIMEDOUT_&&cpu.x[1]==1234&&cpu.nzcv==0xb0000000);
  CHECK(cpu.x[18]==99&&cpu.pc==base+4&&(cpu.q[0]==std::array<uint64_t,2>{1,2}));
  cpu.x[1]=1234;
  CHECK(runtime_wait::complete_wait(cpu,t::ulock_result(1|t::kUlockNoErrno,d::EFAULT_)));
  CHECK(cpu.x[0]==uint64_t(-int64_t(d::EFAULT_))&&cpu.x[1]==0&&cpu.nzcv==0x90000000);
  CHECK(runtime_wait::complete_wait(cpu,t::ulock_result(1,0))&&cpu.x[0]==0&&cpu.x[1]==0);
  const uint64_t now=pc::guest_ticks(pc::arm64_provider);
  CHECK(now>0);
  CHECK(!runtime_wait::idle_wait_until(0)&&!runtime_wait::idle_wait_until(UINT64_MAX));
  CHECK(!runtime_wait::idle_wait_until(now+2*api::kArm64Clock.frequency_hz));
  CHECK(runtime_wait::idle_wait_until(now+24'000));
  CHECK(pc::guest_ticks(pc::arm64_provider)>=now+24'000);
  std::cout<<"PASS deferred ordinary BSD completion and finite 24MHz idle deadline\n";
}

void cpu_image_trap_test() {
  auto p=c::cpu_profile(api::ArchSlice::arm64e);
  CHECK(p.page_size==16384&&p.arch_slice==api::ArchSlice::arm64e&&p.tsc_hz==0);
  CHECK(p.commpage_base==kCommpageReadWriteBase&&p.commpage_data_base==kCommpageReadOnlyBase);
  std::array<std::byte,16> bytes{};
  Image image{};
  image.arm64e=true;image.entry=base+4;
  image.segments.push_back({base,P,Read|Execute,bytes,-1,0,Read|Execute});
  api::ImageStack stack{};stack.base=base+4*P;stack.guard_size=P;stack.size=P;
  stack.initial_rsp=stack.top();
  api::ImagePlan plan{};
  CHECK(c::image_plan(image,Role::Main,stack,plan)==api::ImageStatus::ok);
  CHECK(plan.segment_count==1&&plan.entry_rip==image.entry&&plan.arch_slice==p.arch_slice);
  CHECK(plan.segments[0].file_size==bytes.size()&&
        (plan.segments[0].flags&api::kSegmentFlagZeroFill));
  image.segments.push_back(image.segments[0]);
  CHECK(c::image_plan(image,Role::Main,stack,plan)==api::ImageStatus::segment_overlap);
  image.segments.pop_back();
  CHECK(c::image_plan(image,Role::Static,stack,plan)==api::ImageStatus::unsupported_slice);
  Guest g;uint64_t where=0;
  CHECK(g.map_anonymous(base,P,Read|Execute,true,&where)==0);
  CHECK(g.map_anonymous(stack.base,stack.size,Read|Write,true,&where)==0);
  thread::CpuContext cpu{};
  api::EnterRequest enter{};enter.arch_slice=p.arch_slice;
  enter.entry_rip=image.entry;enter.stack_pointer=stack.initial_rsp;enter.tsd_base=stack.base;
  thread::CpuContext initial{};
  api::EnterRequest initial_enter=enter;initial_enter.tsd_base=0;
  CHECK(c::enter_context(g,initial_enter,initial)==ES::ok);
  CHECK(initial.pc==image.entry&&initial.sp==stack.top()&&initial.tsd==0&&initial.tpidr_el0==0&&initial.tpidrro_el0==0);
  CHECK(std::all_of(initial.x.begin(),initial.x.end(),[](auto value){return value==0;}));
  CHECK(std::all_of(initial.q.begin(),initial.q.end(),[](auto value){return value[0]==0&&value[1]==0;}));
  enter.args[0]=42;
  CHECK(c::enter_context(g,enter,cpu)==ES::ok);
  CHECK(cpu.x[0]==42&&cpu.x[18]==stack.base&&cpu.tpidrro_el0==stack.base);
  cpu.q[12]={0xfeed,0xbeef};cpu.x[16]=123;cpu.x[29]=0xacab;
  cpu.nzcv=0xf0000000;cpu.x[1]=88;
  api::GuestContext view{};cpu.tsd=0xdeadbeef;
  CHECK(c::capture_context(cpu,p.arch_slice,view)==ES::ok);
  CHECK(view.rip==cpu.pc&&view.rsp==cpu.sp&&view.carry&&view.tsd_base==cpu.tpidrro_el0);
  cpu.tsd=cpu.tpidrro_el0;
  Trap trap{};trap.number=0;for(size_t i=0;i<9;++i)trap.x[i]=i+10;
  c::DecodedTrap decoded{};
  // Production runtime calls argument-only decode and this return encoder.
  for(uint64_t number:{uint64_t{4},uint64_t{0},uint64_t{0}-89}){
    trap.number=number;
    CHECK(c::decode_trap_arguments(trap,decoded)==ES::ok);
    const size_t shift=number==0?1:0;
    CHECK(decoded.request.call_number==(number==0?trap.x[0]:number==uint64_t{0}-89?89:4));
    CHECK(std::equal(decoded.request.args.begin(),decoded.request.args.end(),trap.x+shift));
    CHECK(!decoded.request.resume_rip&&!decoded.request.resume_rsp);
  }
  for(int err:{0,9,14,78}){
    Trap old=trap,next=trap;
    old.nzcv=next.nzcv=0xb0000000;old.x18=next.x18=0x1234;
    old.x[0]=err?err:42;old.x[1]=err?old.x[1]:5;
    old.nzcv=err?old.nzcv|(1u<<29):old.nzcv&~(1u<<29);
    auto result=err?api::TrapResult::fail(err):api::TrapResult::ok(42,5);
    CHECK(c::encode_bsd_return(next,result)==ES::ok);
    CHECK(std::equal(std::begin(old.x),std::end(old.x),std::begin(next.x)) &&
          old.nzcv==next.nzcv && old.x18==next.x18);
  }
  trap.number=0;
  CHECK(c::decode_trap(trap,cpu,decoded)==ES::ok);
  CHECK(decoded.indirect&&decoded.arm_number==0&&decoded.request.call_number==10&&
        decoded.request.args[0]==11&&decoded.request.args[7]==18);
  CHECK(c::apply_trap_result(g,decoded,api::TrapResult::fail(14),cpu)==ES::ok);
  CHECK(cpu.x[0]==14&&cpu.x[1]==88&&(cpu.nzcv&(1u<<29)));
  CHECK(c::apply_trap_result(g,decoded,api::TrapResult::ok(4,5),cpu)==ES::ok);
  CHECK(cpu.x[0]==4&&cpu.x[1]==5&&!(cpu.nzcv&(1u<<29)));
  CHECK((cpu.q[12]==std::array<uint64_t,2>{0xfeed,0xbeef})&&cpu.x[29]==0xacab);
  trap.number=uint64_t{0}-89;
  CHECK(c::decode_trap(trap,cpu,decoded)==ES::ok&&decoded.request.trap_class==api::TrapClass::mach&&
        decoded.request.call_number==89);
  auto before=cpu;
  CHECK(c::apply_trap_result(g,decoded,api::TrapResult::ok(0),cpu)==ES::ok);
  CHECK(cpu.x[1]==before.x[1]&&cpu.nzcv==before.nzcv);
  CHECK(c::apply_trap_result(g,decoded,api::TrapResult::restore(base),cpu)==ES::invalid_state);
  trap.number=0x80000000;trap.x[3]=2;trap.x[0]=stack.base+16;
  CHECK(c::decode_trap(trap,cpu,decoded)==ES::ok&&decoded.request.trap_class==api::TrapClass::machdep);
  CHECK(c::apply_trap_result(g,decoded,api::TrapResult::ok(),cpu)==ES::ok);
  CHECK(cpu.tsd==stack.base+16&&cpu.tpidrro_el0==cpu.tsd&&cpu.tpidr_el0==0&&cpu.x[18]==cpu.tsd);
  trap.x[3]=3;
  CHECK(c::decode_trap(trap,cpu,decoded)==ES::ok);
  CHECK(c::apply_trap_result(g,decoded,api::TrapResult::ok(),cpu)==ES::ok&&cpu.x[0]==cpu.tsd);
  trap.number=1ull<<63;
  CHECK(c::decode_trap(trap,cpu,decoded)==ES::invalid_argument);
  std::cout<<"PASS CPU/Image/Trap v1 bridge; full concrete frame preserved\n";
}
int main(int argc,char**argv){
  CHECK(argc==2);bool arm=std::string_view(argv[1])=="arm";
  clock_test(arm);
  if(arm){vm_test();copy_differential();initial_stack_differential();
    image_mapping_differential();machine_profile_test();replacement_differential();mapping_lifetime_test();fixed_mapping_transaction_test();protection_contract_differential();guest_provider_test();provider_rollback_test();wait_lifecycle_test();
    cpu_image_trap_test();}
}
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cxx", default=os.environ.get("CXX", "clang++"))
    args = parser.parse_args()
    ports = ROOT / "ports"
    sources = [
        ports / "arch/arm64/contract/adapter.cpp",
        ports / "arch/arm64/contract/guest_memory_provider.cpp",
        ports / "host/linux/vm/host_shared_buffer.cpp",
        ports / "arch/arm64/vm/guest_memory.cpp",
        ports / "arch/arm64/machine/commpage.cpp",
        ports / "arch/x86_64/machine/commpage.cpp",
        ports / "upstream/machine/machine_commpage.cpp",
    ]
    with tempfile.TemporaryDirectory(prefix="unrosetta2-contracts-") as tmp:
        unit = Path(tmp) / "unit.cpp"
        binary = Path(tmp) / "unit"
        unit.write_text(UNIT, encoding="utf-8")
        try:
            subprocess.run(
                [args.cxx, "-std=c++20", "-O1", "-Wall", "-Wextra", "-Wpedantic",
                 "-Werror", "-pthread", "-I", str(ports), "-I", str(ROOT / "kernel"),
                 unit, *sources, *darwin_info_inputs([args.cxx], tmp), "-o", binary],
                check=True, timeout=120,
            )
            for profile in ("native", "arm"):
                subprocess.run([str(binary), profile], check=True, timeout=20)
        except (OSError, subprocess.SubprocessError) as exc:
            print(exc, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
