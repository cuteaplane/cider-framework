// SPDX-License-Identifier: GPL-3.0-or-later
#include "bootstrap_service.h"

#include <algorithm>
#include <new>

namespace cider::unrosetta2::bootstrap {
namespace {
using P=api::MemoryProtection;
using S=api::VmStatus;

Code memory_error(S status) noexcept {
  if(status==S::ok) return Code::success;
  if(status==S::permission_denied) return Code::protection_failure;
  if(status==S::out_of_memory) return Code::no_memory;
  if(status==S::host_error) return Code::failure;
  if(status==S::invalid_argument || status==S::misaligned) return Code::invalid_argument;
  return Code::invalid_address;
}
Code check_output(api::GuestAccess& memory,uint64_t address) {
  if(!address || address>UINT64_MAX-3) return Code::invalid_address;
  if(address%alignof(uint32_t)) return Code::invalid_argument;
  api::VmError error{};
  try { return memory_error(memory.accessible(address,4,P::write,error)); }
  catch(const std::bad_alloc&) { return Code::no_memory; }
  catch(...) { return Code::failure; }
}
Code write_u32(api::GuestAccess& memory,uint64_t address,uint32_t value) {
  const std::array<uint8_t,4> bytes{
    static_cast<uint8_t>(value),static_cast<uint8_t>(value>>8),
    static_cast<uint8_t>(value>>16),static_cast<uint8_t>(value>>24)};
  api::VmError error{};
  try { return memory_error(memory.copy_out(address,bytes.data(),bytes.size(),error)); }
  catch(const std::bad_alloc&) { return Code::no_memory; }
  catch(...) { return Code::failure; }
}
}  // namespace

Registry::Registry(Hooks& hooks,size_t max_entries):hooks_(hooks),max_entries_(max_entries) {}
Registry::~Registry() {
  // No concurrent callers may remain during destruction.
  for(const auto& item:entries_) hooks_.release_binding(item.second.binding);
}
bool Registry::valid(const Authority& caller) noexcept {
  return caller.namespace_id!=0 && caller.owner_id!=0;
}
Code Registry::normalize(std::string_view name,Name& out) noexcept {
  if(name.empty() || name.size()>=kMaxName || name.find('\0')!=std::string_view::npos)
    return Code::invalid_argument;
  out.fill(0);
  std::copy(name.begin(),name.end(),out.begin());
  return Code::success;
}
Code Registry::read_name(api::GuestAccess& memory,uint64_t address,Name& out) {
  if(!address) return Code::invalid_address;
  out.fill(0);
  api::VmError error{};
  try {
    // A C string need not have 128 accessible bytes after its first NUL.
    // Snapshot exactly the bytes used, before consulting or mutating the table.
    for(size_t n=0;n<out.size();++n) {
      if(address>UINT64_MAX-n) return Code::invalid_address;
      if(auto status=memory.copy_in(&out[n],address+n,1,error);status!=S::ok)
        return memory_error(status);
      if(!out[n]) return n?Code::success:Code::invalid_argument;
    }
  } catch(const std::bad_alloc&) { return Code::no_memory; }
    catch(...) { return Code::failure; }
  return Code::invalid_argument;
}
std::string_view Registry::view(const Name& name) noexcept {
  return {name.data(),static_cast<size_t>(std::find(name.begin(),name.end(),'\0')-name.begin())};
}
void Registry::erase(Table::iterator it) noexcept {
  const Binding binding=it->second.binding;
  entries_.erase(it);
  hooks_.release_binding(binding);
}
Code Registry::add(const Authority& caller,const Name& name,PortName port,bool declared) {
  // Authorization already validated under the table lock by the caller.
  const Key key{caller.namespace_id,name};
  if(entries_.contains(key)) return Code::name_in_use;
  if(entries_.size()>=max_entries_) return Code::no_memory;
  if(auto result=hooks_.admit_entry(caller,view(name));result!=Code::success) return result;
  Table::iterator it;
  try {
    // Allocate the table node before asking for any port reference. No other
    // operation can see this temporary entry while the mutex is held.
    auto [added,inserted]=entries_.try_emplace(key,Entry{caller,{},declared?Activity::inactive:Activity::active});
    if(!inserted) return Code::name_in_use;
    it=added;
  } catch(const std::bad_alloc&) { return Code::no_memory; }
  Binding binding{};
  const auto code=declared?hooks_.reserve_declared(caller,view(name),binding)
                          :hooks_.retain_send(caller,view(name),port,binding);
  if(code!=Code::success || !binding.lease) {
    entries_.erase(it);
    // A nonempty receipt on failure is an owned staged reference by contract;
    // make the failure path safe even for a hook reporting late preparation.
    if(binding.lease) hooks_.release_binding(binding);
    return code!=Code::success?code:Code::failure;
  }
  it->second.binding=binding;
  return Code::success;
}
Code Registry::remove(const Authority& caller,const Name& name,bool inactive_only) {
  auto it=entries_.find(Key{caller.namespace_id,name});
  if(it==entries_.end()) return Code::unknown_service;
  if(it->second.owner!=caller) return Code::not_privileged;
  if(inactive_only && it->second.activity!=Activity::inactive) return Code::name_in_use;
  erase(it);
  return Code::success;
}
Code Registry::publish(const Authority& caller,api::GuestAccess& memory,const Name& name,
                       uint64_t output,Operation operation) {
  auto it=entries_.find(Key{caller.namespace_id,name});
  if(it==entries_.end()) return Code::unknown_service;
  const bool checkin=operation==Operation::check_in || operation==Operation::check_in2;
  // Test ownership before revealing whether another owner's endpoint is active.
  if(checkin && it->second.owner!=caller) return Code::not_privileged;
  PortLife life{};
  if(auto rc=hooks_.inspect(it->second.binding,life);rc!=Code::success) return rc;
  if(!life.alive) return Code::unknown_service;
  if(checkin && it->second.activity!=Activity::inactive) return Code::service_active;
  if(auto rc=check_output(memory,output);rc!=Code::success) return rc;
  if(operation==Operation::status)
    return write_u32(memory,output,static_cast<uint32_t>(it->second.activity));

  PendingRight pending{};
  const auto code=hooks_.prepare_right(caller,it->second.binding,
                                     checkin?RightKind::receive:RightKind::send,pending);
  if(code!=Code::success || !pending.token || !pending.name || pending.name==UINT32_MAX) {
    if(pending.token) hooks_.cancel_right(pending);
    return code!=Code::success?code:Code::failure;
  }
  // A preflight may succeed but publication still fail (e.g. provider fault).
  // The guest output copy is atomic; the right and service state are not
  // committed until it succeeds, and the nofail commit cannot be interrupted.
  if(auto rc=write_u32(memory,output,pending.name);rc!=Code::success) {
    hooks_.cancel_right(pending);
    return rc;
  }
  hooks_.commit_right(pending);
  if(checkin) it->second.activity=Activity::active;
  return Code::success;
}
Code Registry::dispatch(const Authority& caller,api::GuestAccess& memory,const Request& request) {
  if(!valid(caller)) return Code::not_privileged;
  if(request.flags || request.target_pid) return Code::not_supported;
  auto operation=request.operation;
  // The zero-flags aliases never select a different authorization policy.
  if(operation==Operation::register2) operation=Operation::register_service;
  if(operation==Operation::check_in2) operation=Operation::check_in;
  if(operation==Operation::look_up2) operation=Operation::look_up;
  switch(operation) {
    case Operation::register_service: case Operation::check_in:
    case Operation::look_up: case Operation::status: break;
    default: return Code::not_supported;
  }
  Name name{};
  if(auto rc=read_name(memory,request.name,name);rc!=Code::success) return rc;
  std::lock_guard lock(mutex_);
  if(!hooks_.authorize(caller,operation,view(name))) return Code::not_privileged;
  if(operation==Operation::register_service) {
    if(request.port==UINT32_MAX) return Code::invalid_right;
    if(request.port==0) {
      // Public historical bootstrap_register(..., MACH_PORT_NULL) can remove
      // a previously declared *inactive* service. Do not let it remove an
      // active or other-owner binding, or masquerade as a new registration.
      if(!hooks_.authorize(caller,Operation::unregister_service,view(name))) return Code::not_privileged;
      return remove(caller,name,true);
    }
    return add(caller,name,request.port,false);
  }
  return publish(caller,memory,name,request.output,operation);
}
Code Registry::declare(const Authority& caller,std::string_view name) {
  if(!valid(caller)) return Code::not_privileged;
  Name normalized{};
  if(auto rc=normalize(name,normalized);rc!=Code::success) return rc;
  std::lock_guard lock(mutex_);
  if(!hooks_.authorize(caller,Operation::declare_service,name)) return Code::not_privileged;
  return add(caller,normalized,0,true);
}
Code Registry::unregister(const Authority& caller,std::string_view name) {
  if(!valid(caller)) return Code::not_privileged;
  Name normalized{};
  if(auto rc=normalize(name,normalized);rc!=Code::success) return rc;
  std::lock_guard lock(mutex_);
  if(!hooks_.authorize(caller,Operation::unregister_service,name)) return Code::not_privileged;
  return remove(caller,normalized,false);
}
void Registry::owner_exit(const Authority& caller) noexcept {
  if(!valid(caller)) return;
  std::lock_guard lock(mutex_);
  for(auto it=entries_.begin();it!=entries_.end();) {
    if(it->second.owner==caller) { auto stale=it++; erase(stale); }
    else ++it;
  }
}
Code Registry::notify(const Authority& caller,Binding binding,Notice notice) {
  if(!valid(caller) || !binding.lease) return Code::invalid_argument;
  std::lock_guard lock(mutex_);
  auto it=std::find_if(entries_.begin(),entries_.end(),[&](const auto& item) {
    return item.second.owner==caller && item.second.binding==binding;
  });
  if(it==entries_.end()) return Code::unknown_service;
  PortLife life{};
  if(auto rc=hooks_.inspect(binding,life);rc!=Code::success) return rc;
  switch(notice) {
    case Notice::dead_name:
      if(life.alive) return Code::invalid_argument;
      erase(it); return Code::success;
    case Notice::no_senders:
      // Zero external senders does not imply destruction of a receive right.
      // No restart/activation/demand policy is modeled.
      return life.alive && !life.external_send_refs?Code::success:Code::invalid_argument;
  }
  return Code::not_supported;
}
size_t Registry::size() const {
  std::lock_guard lock(mutex_);
  return entries_.size();
}
}  // namespace cider::unrosetta2::bootstrap
