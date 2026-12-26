// SPDX-License-Identifier: GPL-3.0-or-later
// Public scoped guest-memory ABI with a test-only independent page model.
#include "services/synthetic_guest_memory.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <thread>

namespace a = cider::api;
using M = cider::tests::SyntheticGuestMemory;
using P = a::MemoryProtection;
using S = a::VmStatus;
constexpr uint64_t Base = M::kBase, Page = M::kPage;
constexpr P RW = P::read | P::write;

void checked_copy_and_receipts() {
  M memory;
  a::VmError error{};
  a::GuestAllocation allocation{}, adjacent{};
  assert(memory.allocate_anonymous(Base,Page,RW,true,allocation,error)==S::ok);
  assert(memory.allocate_anonymous(Base+Page,Page,RW,true,adjacent,error)==S::ok);
  assert(allocation.range.start==Base && allocation.range.size()==Page && allocation.lifetime);
  assert(adjacent.lifetime != allocation.lifetime && memory.owned_pages()==2);
  // Across two independent allocations/copy pages, bytes are staged at
  // unrelated host backing addresses, not at the chosen guest address.
  const std::array<uint8_t,8> values{1,2,3,4,5,6,7,8};
  std::array<uint8_t,8> output{};
  const uint64_t across = Base+Page-4;
  auto operations = memory.copy_operations();
  assert(operations.copy_out(across,values.data(),values.size(),error)==S::ok);
  assert(operations.copy_in(output.data(),across,output.size(),error)==S::ok && output==values);
  assert(!memory.mapping_lifetime(across,values.size(),P::read));
  assert(memory.protect(adjacent.range,P::read,error)==S::ok);
  const std::array<uint8_t,8> replacement{9,9,9,9,9,9,9,9};
  assert(memory.copy_out(across,replacement.data(),replacement.size(),error)==S::permission_denied);
  assert(error.status==S::permission_denied);
  assert(memory.copy_in(output.data(),across,output.size(),error)==S::ok && output==values);
  assert(memory.protect(adjacent.range,RW,error)==S::ok);
  assert(memory.protect(adjacent.range,P::execute,error)==S::permission_denied);
  assert(memory.copy_in(output.data(),UINT64_MAX-3,8,error)==S::overflow);
  assert(output==values);
  assert(memory.copy_in(output.data(),Base+2*Page-4,8,error)==S::unmapped && output==values);
  assert(memory.copy_out(Base+2*Page-4,replacement.data(),8,error)==S::unmapped);
  memory.fail_next_copyout = true;
  assert(memory.copy_out(across,replacement.data(),8,error)==S::host_error);
  assert(memory.copy_in(output.data(),across,8,error)==S::ok && output==values);
  // Allocation failure/overlap never publishes a receipt or changes existing data.
  a::GuestAllocation receipt=allocation;
  assert(memory.allocate_anonymous(Base,Page,RW,true,receipt,error)!=S::ok);
  assert(receipt.range.start==allocation.range.start && receipt.lifetime==allocation.lifetime);
  memory.fail_next_allocate = true;
  assert(memory.allocate_anonymous(Base+2*Page,Page,RW,true,receipt,error)==S::out_of_memory);
  assert(receipt.range.start==allocation.range.start && receipt.lifetime==allocation.lifetime && memory.owned_pages()==2);
  // Whole-range removal refused on a hole, not prefix removal.
  assert(memory.deallocate({Base,Base+3*Page},error)!=S::ok && memory.owned_pages()==2);
  assert(memory.release(allocation,error)==S::ok);
  a::GuestAllocation fresh{};
  assert(memory.allocate_anonymous(Base,Page,RW,true,fresh,error)==S::ok);
  assert(fresh.range.start==allocation.range.start && fresh.lifetime!=allocation.lifetime);
  assert(memory.release(allocation,error)!=S::ok && memory.owned_pages()==2);
  assert(memory.copy_out(Base,values.data(),8,error)==S::ok);
  assert(memory.copy_in(output.data(),Base,8,error)==S::ok && output==values);
  assert(memory.release(fresh,error)==S::ok && memory.release(adjacent,error)==S::ok);
  assert(memory.owned_pages()==0 && memory.release(adjacent,error)!=S::ok);
}

void scope_isolation() {
  M fallback, first, inner;
  a::VmError error{};
  a::GuestAllocation f{}, x{}, y{};
  assert(fallback.allocate_anonymous(Base,Page,RW,true,f,error)==S::ok);
  assert(first.allocate_anonymous(Base,Page,P::read,true,x,error)==S::ok);
  assert(inner.allocate_anonymous(Base,Page,RW,true,y,error)==S::ok);
  assert(f.lifetime != x.lifetime && x.lifetime != y.lifetime);
  // A host-owned receipt from a different fixture cannot release this
  // address space, even when its virtual address is numerically identical.
  assert(first.release(f,error)!=S::ok && first.owned_pages()==1);
  assert(inner.release(x,error)!=S::ok && inner.owned_pages()==1);
  uint8_t unchanged=17, changed=31, output=0;
  assert(a::current_guest_memory_provider()==nullptr && a::current_guest_access()==nullptr);
  assert(&a::guest_memory_provider_or(fallback)==&fallback);
  assert(a::guest_access_or(fallback).copy_out(Base,&unchanged,1,error)==S::ok);
  {
    a::ScopedGuestMemoryProvider outer(first);
    assert(a::current_guest_memory_provider()==&first && a::current_guest_access()==&first);
    assert(&a::guest_access_or(fallback)==&first);
    // An active provider's refusal must never try the fallback with an
    // identically numbered, writable guest range.
    assert(a::guest_access_or(fallback).copy_out(Base,&changed,1,error)==S::permission_denied);
    assert(fallback.copy_in(&output,Base,1,error)==S::ok && output==unchanged);
    {
      a::ScopedGuestMemoryProvider nested(inner);
      assert(&a::guest_memory_provider_or(fallback)==&inner);
      assert(a::guest_access_or(fallback).copy_out(Base,&changed,1,error)==S::ok);
      std::thread independent([&] {
        assert(a::current_guest_memory_provider()==nullptr);
        M local;
        { a::ScopedGuestMemoryProvider own(local); assert(a::current_guest_access()==&local); }
        assert(a::current_guest_access()==nullptr);
      });
      independent.join();
      assert(a::current_guest_access()==&inner);
      assert(inner.copy_in(&output,Base,1,error)==S::ok && output==changed);
    }
    assert(a::current_guest_access()==&first);
    assert(first.copy_in(&output,Base,1,error)==S::ok && output==0);
  }
  assert(a::current_guest_access()==nullptr);
  assert(a::guest_access_or(fallback).copy_in(&output,Base,1,error)==S::ok && output==unchanged);
  assert(fallback.release(f,error)==S::ok && first.release(x,error)==S::ok && inner.release(y,error)==S::ok);
}
int main() {
  checked_copy_and_receipts();
  scope_isolation();
  std::puts("PASS guest provider contract: independent backing, whole-range copies, stale receipts, nested/thread-local scope, no fallback on denial");
}
