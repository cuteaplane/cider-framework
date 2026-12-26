// SPDX-License-Identifier: GPL-3.0-or-later
// Isolated bootstrap model tests: no real Mach port, process, or OS image.
#include "arch/arm64/dispatch/bootstrap_service.h"
#include "upstream/tests/services/synthetic_guest_memory.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <barrier>
#include <cstdio>
#include <string_view>
#include <thread>

namespace b=cider::unrosetta2::bootstrap;
namespace a=cider::api;
using Code=b::Code;
using Op=b::Operation;
using Kind=b::RightKind;
using Memory=cider::tests::SyntheticGuestMemory;
using P=a::MemoryProtection;
using S=a::VmStatus;
constexpr b::Authority Owner{10,1}, Client{10,2}, Rival{10,3}, Other{20,1};
constexpr P RW=P::read|P::write;
constexpr uint64_t Base=Memory::kBase, Page=Memory::kPage;
constexpr uint64_t Name=Base+Page-8, Output=Base+2*Page-4;
constexpr uint32_t Sentinel=0xabcdef21;

struct GuestFixture {
  Memory memory;
  a::GuestAllocation first{},second{};
  a::VmError error{};
  GuestFixture() {
    assert(memory.allocate_anonymous(Base,Page,RW,true,first,error)==S::ok);
    assert(memory.allocate_anonymous(Base+Page,Page,RW,true,second,error)==S::ok);
  }
  ~GuestFixture() {
    assert(memory.release(first,error)==S::ok);
    assert(memory.release(second,error)==S::ok);
    assert(memory.owned_pages()==0);
  }
  void put_name(std::string_view name,uint64_t address=Name) {
    assert(memory.copy_out(address,name.data(),name.size(),error)==S::ok);
    uint8_t zero=0; assert(memory.copy_out(address+name.size(),&zero,1,error)==S::ok);
  }
  void reset_output() { assert(memory.copy_out(Output,&Sentinel,4,error)==S::ok); }
  uint32_t output() {
    std::array<uint8_t,4> bytes{};
    assert(memory.copy_in(bytes.data(),Output,4,error)==S::ok);
    return uint32_t(bytes[0])|(uint32_t(bytes[1])<<8)|(uint32_t(bytes[2])<<16)|(uint32_t(bytes[3])<<24);
  }
  Code call(b::Registry& registry,const b::Authority& who,Op operation,
            std::string_view name,uint32_t port=0,uint64_t flags=0,int32_t pid=0) {
    put_name(name); reset_output();
    return registry.dispatch(who,memory,{operation,Name,port,Output,flags,pid});
  }
};

// Independent fixed-capacity mock, with explicit per-owner publication grants
// for synthetic names and local port numbers. No ambient/cross-task fallback.
struct Mock final : b::Hooks {
  struct Local { b::Authority owner; uint32_t name; std::string_view allowed; };
  // The same numeric Mach name in two tasks does not identify the same right.
  static constexpr std::array<Local,9> local{{
    {Owner,7,"test.dynamic"},{Owner,8,"test.dead"},{Owner,9,"test.race"},
    {Owner,10,"test.bound"},{Owner,11,"test.allocation"},
    {Other,7,"test.dynamic"},{Rival,9,"test.race"},{Rival,12,"test.rival"},
    {Owner,13,"test.other"}}};
  struct Lease {
    b::Binding binding{}; b::Authority owner{}; bool declared=false;
    bool alive=true, receive_reserved=false; uint64_t external_sends=0;
  };
  struct Staged { b::PendingRight pending{}; b::Authority owner{}; b::Binding binding{}; Kind kind=Kind::send; };
  struct Published { b::Authority owner{}; uint32_t name=0; b::Binding binding{}; Kind kind=Kind::send; };
  std::array<Lease,32> leases{};
  std::array<Staged,32> staged{};
  std::array<Published,64> published{};
  unsigned acquires=0,releases=0,prepares=0,commits=0,cancels=0;
  uint64_t next_lease=1,next_token=100;
  uint32_t next_name=1000;
  bool fail_admit=false,fail_acquire=false,fail_prepare=false,fail_inspect=false;
  bool fail_late_acquire=false,fail_late_prepare=false;
  bool dead_owner=false;
  b::Binding last_binding{};

  bool valid(const b::Authority& c) const noexcept {
    return (c==Owner && !dead_owner)||c==Client||c==Rival||c==Other;
  }
  bool authorize(const b::Authority& c,Op op,std::string_view name) noexcept override {
    assert(op!=Op::register2 && op!=Op::check_in2 && op!=Op::look_up2);
    if(!valid(c) || !name.starts_with("test.")) return false;
    if(op==Op::look_up || op==Op::status) return name!="test.hidden";
    if(op==Op::check_in || op==Op::unregister_service) return true;
    // In this fixture registration grants are explicit. Reserve declarations
    // only for Owner's configured job names; two owners intentionally share
    // the test.race publication grant to exercise duplicate serialization.
    if(op==Op::declare_service) return c==Owner &&
      (name=="test.declared"||name=="test.null"||name=="test.retry"||name=="test.declaration"||name.size()==127);
    if(op==Op::register_service) {
      if(c==Client) return false;
      return std::any_of(local.begin(),local.end(),[&](const Local& l){return l.owner==c && l.allowed==name;})
          || (c==Owner && name=="test.null");
    }
    return false;
  }
  Code admit_entry(const b::Authority&,std::string_view) noexcept override {
    if(fail_admit) { fail_admit=false; return Code::no_memory; } return Code::success;
  }
  Code create(const b::Authority& c,bool declared,b::Binding& result) noexcept {
    if(fail_acquire) { fail_acquire=false; return Code::resource_shortage; }
    for(auto& l:leases) if(!l.binding.lease) {
      last_binding={next_lease++}; l={last_binding,c,declared,true,declared,0};
      result=l.binding; ++acquires;
      if(fail_late_acquire) { fail_late_acquire=false; return Code::resource_shortage; }
      return Code::success;
    }
    return Code::no_memory;
  }
  Code retain_send(const b::Authority& c,std::string_view name,uint32_t port,b::Binding& result) noexcept override {
    const auto found=std::find_if(local.begin(),local.end(),[&](const Local& l){return l.owner==c&&l.name==port&&l.allowed==name;});
    if(found==local.end()) return Code::invalid_right;
    return create(c,false,result);
  }
  Code reserve_declared(const b::Authority& c,std::string_view,b::Binding& result) noexcept override {
    return create(c,true,result);
  }
  Lease* find(b::Binding binding) noexcept {
    for(auto& l:leases) if(l.binding.lease && l.binding==binding) return &l;
    return nullptr;
  }
  void release_binding(b::Binding binding) noexcept override {
    auto* l=find(binding); assert(l); *l={}; ++releases;
  }
  Code inspect(b::Binding binding,b::PortLife& life) noexcept override {
    if(fail_inspect) { fail_inspect=false; return Code::failure; }
    auto* l=find(binding); if(!l) return Code::invalid_right;
    life={l->alive,l->external_sends}; return Code::success;
  }
  Code prepare_right(const b::Authority& c,b::Binding binding,Kind kind,b::PendingRight& out) noexcept override {
    if(fail_prepare) { fail_prepare=false; return Code::resource_shortage; }
    auto* l=find(binding);
    if(!valid(c)||!l||!l->alive||l->owner.namespace_id!=c.namespace_id) return Code::not_privileged;
    if(kind==Kind::receive && (!l->declared||!l->receive_reserved||l->owner!=c)) return Code::invalid_right;
    if(std::none_of(published.begin(),published.end(),[](const Published& p){return !p.name;}))
      return Code::no_memory;
    for(auto& st:staged) if(!st.pending.token) {
      st={{next_token++,next_name++},c,binding,kind}; out=st.pending; ++prepares;
      if(fail_late_prepare) { fail_late_prepare=false; return Code::resource_shortage; }
      return Code::success;
    }
    return Code::no_memory;
  }
  Staged* stage(b::PendingRight p) noexcept {
    for(auto& s:staged) if(s.pending.token==p.token && s.pending.name==p.name && p.token) return &s;
    return nullptr;
  }
  void cancel_right(b::PendingRight p) noexcept override {
    auto* s=stage(p); assert(s); *s={}; ++cancels;
  }
  void commit_right(b::PendingRight p) noexcept override {
    auto* s=stage(p); assert(s);
    auto* l=find(s->binding); assert(l&&l->alive);
    if(s->kind==Kind::receive) { assert(l->receive_reserved); l->receive_reserved=false; }
    else ++l->external_sends;
    for(auto& item:published) if(!item.name) {
      item={s->owner,s->pending.name,s->binding,s->kind}; *s={}; ++commits; return;
    }
    assert(false);  // fixed capacity chosen large enough for this fixture
  }
  bool holds(const b::Authority& who,uint32_t name,b::Binding binding,Kind kind) const noexcept {
    return std::any_of(published.begin(),published.end(),[&](const Published& p){return p.owner==who&&p.name==name&&p.binding==binding&&p.kind==kind;});
  }
  void drop(const b::Authority& who,uint32_t name) noexcept {
    for(auto& p:published) if(p.name==name&&p.owner==who) {
      if(p.kind==Kind::send) if(auto* l=find(p.binding)) { assert(l->external_sends); --l->external_sends; }
      p={}; return;
    }
    assert(false);
  }
  void balanced() const {
    assert(acquires==releases && prepares==commits+cancels);
    for(const auto& l:leases) assert(!l.binding.lease);
    for(const auto& s:staged) assert(!s.pending.token);
    for(const auto& p:published) assert(!p.name);
  }
};

void normal_and_ownership() {
  Mock hooks;
  GuestFixture server,client,other;
  {
    b::Registry registry(hooks);
    assert(server.call(registry,Owner,Op::register_service,"test.dynamic",7)==Code::success);
    const auto active=hooks.last_binding;
    assert(server.call(registry,Owner,Op::register2,"test.dynamic",7)==Code::name_in_use);
    assert(client.call(registry,Client,Op::register2,"test.dynamic",7)==Code::not_privileged);
    assert(client.call(registry,Client,Op::look_up2,"test.dynamic")==Code::success);
    const auto send=client.output(); assert(hooks.holds(Client,send,active,Kind::send));
    assert(!hooks.holds(Owner,send,active,Kind::send));
    assert(client.call(registry,Client,Op::status,"test.dynamic")==Code::success && client.output()==1);
    assert(server.call(registry,Owner,Op::check_in,"test.dynamic")==Code::service_active && server.output()==Sentinel);
    assert(client.call(registry,Client,Op::check_in,"test.dynamic")==Code::not_privileged);
    assert(registry.unregister(Client,"test.dynamic")==Code::not_privileged);
    assert(other.call(registry,Other,Op::look_up,"test.dynamic")==Code::unknown_service && other.output()==Sentinel);
    assert(other.call(registry,Other,Op::register2,"test.dynamic",7)==Code::success);
    const auto other_binding=hooks.last_binding; assert(other_binding!=active);
    assert(other.call(registry,Other,Op::look_up,"test.dynamic")==Code::success);
    const auto other_send=other.output(); assert(hooks.holds(Other,other_send,other_binding,Kind::send));
    // Dynamic registration does not itself transfer receive rights.
    assert(server.call(registry,Owner,Op::register2,"test.dynamic",0)==Code::name_in_use);
    assert(registry.unregister(Owner,"test.dynamic")==Code::success);
    assert(hooks.holds(Client,send,active,Kind::send));  // client's own right is independent
    hooks.drop(Client,send);
    assert(client.call(registry,Client,Op::look_up,"test.dynamic")==Code::unknown_service);
    assert(registry.size()==1 && hooks.find(other_binding));
    hooks.drop(Other,other_send);

    assert(registry.declare(Owner,"test.declared")==Code::success);
    const auto declared=hooks.last_binding;
    assert(client.call(registry,Client,Op::status,"test.declared")==Code::success && client.output()==0);
    assert(client.call(registry,Client,Op::look_up,"test.declared")==Code::success);
    const uint32_t before=client.output(); assert(hooks.holds(Client,before,declared,Kind::send));
    assert(client.call(registry,Client,Op::check_in2,"test.declared")==Code::not_privileged);
    assert(server.call(registry,Owner,Op::check_in2,"test.declared")==Code::success);
    const uint32_t receive=server.output(); assert(hooks.holds(Owner,receive,declared,Kind::receive));
    assert(server.call(registry,Owner,Op::check_in,"test.declared")==Code::service_active);
    assert(client.call(registry,Client,Op::status,"test.declared")==Code::success && client.output()==1);
    assert(registry.unregister(Owner,"test.declared")==Code::success);
    hooks.drop(Client,before); hooks.drop(Owner,receive);

    assert(registry.declare(Owner,"test.null")==Code::success);
    assert(server.call(registry,Owner,Op::register2,"test.null",0)==Code::success);
    assert(server.call(registry,Owner,Op::look_up,"test.null")==Code::unknown_service);
    assert(client.call(registry,Client,Op::look_up,"test.hidden")==Code::not_privileged);
    assert(server.call(registry,Owner,Op::register2,"test.bound",7)==Code::invalid_right); // wrong publication pair
    assert(server.call(registry,Owner,Op::register2,"test.bound",12)==Code::invalid_right); // another task's name
    assert(registry.size()==1);
    assert(server.call(registry,Owner,Op::register2,"test.other",13)==Code::success);
    hooks.dead_owner=true; registry.owner_exit(Owner);
    assert(registry.size()==1 && hooks.find(other_binding));
    assert(server.call(registry,Owner,Op::register2,"test.other",13)==Code::not_privileged);
    registry.owner_exit(Other); assert(registry.size()==0);
  }
  hooks.balanced();
}

void rollback_and_validation() {
  Mock hooks;
  GuestFixture g;
  {
    b::Registry registry(hooks,2);
    hooks.fail_admit=true;
    assert(g.call(registry,Owner,Op::register_service,"test.allocation",11)==Code::no_memory);
    assert(!registry.size() && !hooks.acquires);
    hooks.fail_acquire=true;
    assert(g.call(registry,Owner,Op::register_service,"test.allocation",11)==Code::resource_shortage);
    assert(!registry.size() && !hooks.acquires);
    hooks.fail_late_acquire=true;
    assert(g.call(registry,Owner,Op::register_service,"test.allocation",11)==Code::resource_shortage);
    assert(!registry.size() && hooks.acquires==1 && hooks.releases==1);
    assert(g.call(registry,Owner,Op::register_service,"test.allocation",11)==Code::success);
    const auto active=hooks.last_binding;
    hooks.fail_prepare=true;
    assert(g.call(registry,Owner,Op::look_up,"test.allocation")==Code::resource_shortage && g.output()==Sentinel);
    assert(!hooks.prepares && hooks.find(active)->external_sends==0);
    hooks.fail_late_prepare=true;
    assert(g.call(registry,Owner,Op::look_up,"test.allocation")==Code::resource_shortage && g.output()==Sentinel);
    assert(hooks.prepares==1 && hooks.cancels==1 && hooks.find(active)->external_sends==0);
    hooks.fail_inspect=true;
    assert(g.call(registry,Owner,Op::look_up,"test.allocation")==Code::failure && g.output()==Sentinel);
    g.put_name("test.allocation"); g.reset_output(); g.memory.fail_next_copyout=true;
    assert(registry.dispatch(Owner,g.memory,{Op::look_up,Name,0,Output})==Code::failure);
    assert(g.output()==Sentinel && hooks.prepares==2 && hooks.cancels==2 && hooks.commits==0);
    assert(hooks.find(active)->external_sends==0 && registry.size()==1);
    assert(g.call(registry,Owner,Op::look_up,"test.allocation")==Code::success);
    hooks.drop(Owner,g.output());

    assert(registry.declare(Owner,"test.retry")==Code::success);
    const auto reserved=hooks.last_binding;
    assert(registry.declare(Owner,"test.declaration")==Code::no_memory && registry.size()==2);
    g.put_name("test.retry"); g.reset_output(); g.memory.fail_next_copyout=true;
    assert(registry.dispatch(Owner,g.memory,{Op::check_in,Name,0,Output})==Code::failure);
    assert(g.output()==Sentinel && hooks.find(reserved)->receive_reserved);
    assert(g.call(registry,Owner,Op::status,"test.retry")==Code::success && g.output()==0);
    assert(g.call(registry,Owner,Op::check_in,"test.retry")==Code::success);
    hooks.drop(Owner,g.output()); assert(!hooks.find(reserved)->receive_reserved);

    // Complete preflight: invalid, misaligned, unmapped or readonly output
    // must not stage a right or alter output; names are checked through NUL.
    g.put_name("test.allocation"); g.reset_output();
    const unsigned before=hooks.prepares;
    for(uint64_t out:{uint64_t{0},Base+2*Page,UINT64_MAX})
      assert(registry.dispatch(Owner,g.memory,{Op::look_up,Name,0,out})==Code::invalid_address);
    assert(registry.dispatch(Owner,g.memory,{Op::look_up,Name,0,Output-1})==Code::invalid_argument);
    assert(g.memory.protect(g.second.range,P::read,g.error)==S::ok);
    assert(registry.dispatch(Owner,g.memory,{Op::look_up,Name,0,Output})==Code::protection_failure);
    assert(g.output()==Sentinel && hooks.prepares==before);
    assert(g.memory.protect(g.second.range,RW,g.error)==S::ok);
    for(uint64_t name:{uint64_t{0},Base+2*Page,UINT64_MAX})
      assert(registry.dispatch(Owner,g.memory,{Op::look_up,name,0,Output})==Code::invalid_address);
    g.put_name(""); assert(registry.dispatch(Owner,g.memory,{Op::look_up,Name,0,Output})==Code::invalid_argument);
    std::array<char,b::kMaxName> unterminated{}; unterminated.fill('x');
    assert(g.memory.copy_out(Name,unterminated.data(),unterminated.size(),g.error)==S::ok);
    assert(registry.dispatch(Owner,g.memory,{Op::look_up,Name,0,Output})==Code::invalid_argument);
    const auto end=Base+2*Page-2;
    assert(g.memory.copy_out(end,"xx",2,g.error)==S::ok);
    assert(registry.dispatch(Owner,g.memory,{Op::look_up,end,0,Output})==Code::invalid_address);
    g.put_name("x",end);  // NUL exactly at last readable byte, not a 128-byte read
    assert(registry.dispatch(Owner,g.memory,{Op::look_up,end,0,Output})==Code::not_privileged);
    assert(registry.unregister(Owner,"test.allocation")==Code::success);
    std::array<char,127> max_name{}; max_name.fill('x');
    std::copy_n("test.",5,max_name.begin());
    const std::string_view admissible(max_name.data(),max_name.size());
    assert(registry.declare(Owner,admissible)==Code::success);
    assert(g.call(registry,Owner,Op::status,admissible)==Code::success && g.output()==0);
    assert(registry.declare(Owner,{unterminated.data(),unterminated.size()})==Code::invalid_argument);
    assert(registry.declare(Owner,std::string_view("test.a\0b",8))==Code::invalid_argument);
    assert(g.call(registry,Owner,Op::look_up2,"test.retry",0,1)==Code::not_supported);
    assert(g.call(registry,Owner,Op::look_up2,"test.retry",0,0,9)==Code::not_supported);
    assert(g.call(registry,Owner,Op::info,"test.retry")==Code::not_supported);
    assert(g.call(registry,Owner,Op::declare_service,"test.declaration")==Code::not_supported);
    assert(g.call(registry,Owner,Op::unregister_service,"test.retry")==Code::not_supported);
    assert(registry.size()==2);
  }
  hooks.balanced();
}

void lifecycle_and_race() {
  Mock hooks;
  GuestFixture a_guest,b_guest;
  {
    b::Registry registry(hooks);
    assert(a_guest.call(registry,Owner,Op::register_service,"test.dead",8)==Code::success);
    const auto dying=hooks.last_binding;
    assert(registry.notify(Rival,dying,b::Notice::dead_name)==Code::unknown_service);
    assert(registry.notify(Owner,dying,b::Notice::dead_name)==Code::invalid_argument);
    assert(a_guest.call(registry,Owner,Op::look_up,"test.dead")==Code::success);
    assert(registry.notify(Owner,dying,b::Notice::no_senders)==Code::invalid_argument);
    hooks.drop(Owner,a_guest.output());
    assert(registry.notify(Owner,dying,b::Notice::no_senders)==Code::success && registry.size()==1);
    hooks.find(dying)->alive=false;
    assert(a_guest.call(registry,Owner,Op::look_up,"test.dead")==Code::unknown_service);
    assert(registry.notify(Owner,dying,b::Notice::dead_name)==Code::success && !registry.size());
    assert(a_guest.call(registry,Owner,Op::register_service,"test.dead",8)==Code::success);
    assert(hooks.last_binding!=dying);
    assert(registry.notify(Owner,dying,b::Notice::dead_name)==Code::unknown_service && registry.size()==1);
    assert(registry.unregister(Owner,"test.dead")==Code::success);

    const unsigned acquired_before=hooks.acquires;
    std::barrier start(2);
    Code result_a{},result_b{};
    std::thread first([&]{start.arrive_and_wait(); result_a=a_guest.call(registry,Owner,Op::register_service,"test.race",9);});
    std::thread second([&]{start.arrive_and_wait(); result_b=b_guest.call(registry,Rival,Op::register2,"test.race",9);});
    first.join(); second.join();
    assert((result_a==Code::success&&result_b==Code::name_in_use)||
           (result_b==Code::success&&result_a==Code::name_in_use));
    assert(registry.size()==1 && hooks.acquires==acquired_before+1);
    const auto winner=result_a==Code::success?Owner:Rival;
    const auto loser=result_a==Code::success?Rival:Owner;
    assert(registry.unregister(loser,"test.race")==Code::not_privileged);
    assert(registry.unregister(winner,"test.race")==Code::success);
  }
  hooks.balanced();
}

int main() {
  normal_and_ownership(); rollback_and_validation(); lifecycle_and_race();
  std::puts("PASS bootstrap registry: explicit namespace/owner grants, send/receive rights, atomic publication and rollback, lifecycle, names, concurrent duplicate admission");
}
