// SPDX-License-Identifier: GPL-3.0-or-later
// Real ARM Guest memory provider, without CPU engine or system images.
#include "arch/arm64/contract/guest_memory_provider.h"
#include "arch/arm64/vm/bsd_memory.h"
#include "gen/trap_names.inc"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

namespace a = cider::api;
namespace r = cider::unrosetta2;
using Provider = r::contract::ArmGuestMemoryProvider;
using P = a::MemoryProtection;
using S = a::VmStatus;
constexpr P RW = P::read | P::write;
constexpr uint64_t Base=0x1'8000'0000ULL, Page=r::kPageSize;

struct Observer final : r::MemoryObserver {
  struct Entry { uint8_t* host; uint32_t protection; uint64_t epoch;
    bool operator==(const Entry&) const = default;
  };
  std::map<uint64_t,Entry> entries;
  bool fail_map = false;
  unsigned fail_unmap_after = 0;
  bool map(const r::Mapping& m) override {
    if (fail_map) { fail_map=false; return false; }
    for (uint64_t a=m.begin;a<m.end;a+=Page) assert(!entries.contains(a));
    for (uint64_t a=m.begin;a<m.end;a+=Page)
      entries.emplace(a,Entry{m.host+(a-m.begin),m.protection,m.epoch});
    return true;
  }
  bool protect(uint64_t addr,uint64_t n,uint32_t prot) override {
    for (uint64_t a=addr;a<addr+n;a+=Page) assert(entries.contains(a));
    for (uint64_t a=addr;a<addr+n;a+=Page) entries.at(a).protection=prot;
    return true;
  }
  bool unmap(uint64_t addr,uint64_t n) override {
    if (fail_unmap_after && --fail_unmap_after == 0) return false;
    for (uint64_t a=addr;a<addr+n;a+=Page) assert(entries.contains(a));
    for (uint64_t a=addr;a<addr+n;a+=Page) entries.erase(a);
    return true;
  }
};

void anonymous_copy() {
  Observer observer;
  r::Guest guest;
  guest.observer=&observer;
  Provider provider(guest);
  a::VmError error{};
  assert(provider.page_size()==Page);
  a::GuestAllocation first{}, second{}, exec_only{};
  assert(provider.allocate_anonymous(Base,Page+3,RW,true,first,error)==S::ok);
  assert(first.range.start==Base && first.range.size()==2*Page && first.lifetime);
  assert(provider.allocate_anonymous(Base+2*Page,Page,RW,true,second,error)==S::ok);
  assert(second.lifetime && second.lifetime!=first.lifetime);
  assert(guest.mappings.size()==2 && observer.entries.size()==3);
  const std::array<uint8_t,8> values{1,2,3,4,5,6,7,8};
  const std::array<uint8_t,8> replacement{9,9,9,9,9,9,9,9};
  std::array<uint8_t,8> output{};
  const uint64_t across=Base+2*Page-4;
  assert(provider.copy_out(across,values.data(),8,error)==S::ok);
  assert(provider.copy_in(output.data(),across,8,error)==S::ok && output==values);
  assert(provider.protect(second.range,P::read,error)==S::ok);
  assert(provider.copy_out(across,replacement.data(),8,error)==S::permission_denied);
  assert(provider.copy_in(output.data(),across,8,error)==S::ok && output==values);
  assert(provider.protect(second.range,RW,error)==S::ok);
  assert(provider.copy_in(output.data(),UINT64_MAX-3,8,error)!=S::ok && output==values);
  assert(provider.copy_in(output.data(),Base+3*Page-4,8,error)!=S::ok && output==values);
  assert(provider.copy_out(Base+3*Page-4,replacement.data(),8,error)!=S::ok);
  assert(provider.allocate_anonymous(Base+4*Page,Page,P::execute,true,exec_only,error)==S::ok);
  assert(provider.accessible(exec_only.range.start,1,P::execute,error)==S::ok);
  assert(provider.copy_in(output.data(),exec_only.range.start,1,error)==S::permission_denied);
  assert(provider.copy_out(exec_only.range.start,values.data(),1,error)==S::permission_denied);
  assert(provider.release(exec_only,error)==S::ok);

  a::GuestAllocation receipt=first;
  const auto prior=observer.entries;
  assert(provider.allocate_anonymous(Base,Page,RW,true,receipt,error)!=S::ok);
  assert(receipt.range.start==first.range.start && receipt.lifetime==first.lifetime && observer.entries==prior);
  observer.fail_map=true;
  assert(provider.allocate_anonymous(Base+3*Page,Page,RW,true,receipt,error)!=S::ok);
  assert(receipt.range.start==first.range.start && receipt.lifetime==first.lifetime && observer.entries==prior);
  assert(guest.memory_consistent());
  // Whole-range deallocate with a hole must leave all existing mappings; a
  // later observer failure during a valid deallocate rolls its prefix back.
  assert(provider.deallocate({Base,Base+4*Page},error)!=S::ok && observer.entries==prior);
  observer.fail_unmap_after=2;
  assert(provider.deallocate({Base,Base+3*Page},error)!=S::ok && observer.entries==prior);
  assert(guest.memory_consistent() && provider.copy_in(output.data(),across,8,error)==S::ok && output==values);

  // Change protection on part of a two-page allocation: release must accept
  // its still-owned opaque epoch even after splitting the range metadata.
  assert(provider.protect({Base,Base+Page},P::read,error)==S::ok);
  assert(provider.mapping_lifetime(Base,1,P::read)==first.lifetime);
  assert(provider.mapping_lifetime(Base+Page,1,P::read)==first.lifetime);
  assert(provider.release(first,error)==S::ok && observer.entries.size()==1);
  a::GuestAllocation fresh{};
  assert(provider.allocate_anonymous(Base,Page,RW,true,fresh,error)==S::ok);
  assert(fresh.lifetime!=first.lifetime);
  assert(provider.copy_out(Base,values.data(),8,error)==S::ok);
  assert(provider.release(first,error)!=S::ok);
  assert(provider.copy_in(output.data(),Base,8,error)==S::ok && output==values);
  assert(provider.release(fresh,error)==S::ok && provider.release(second,error)==S::ok);
  assert(guest.mappings.empty() && observer.entries.empty());
}

void separate_guests() {
  r::Guest first, second;
  Provider a_provider(first), b_provider(second);
  a::GuestAllocation x{}, y{};
  a::VmError error{};
  assert(a_provider.allocate_anonymous(Base,Page,RW,true,x,error)==S::ok);
  assert(b_provider.allocate_anonymous(Base,Page,RW,true,y,error)==S::ok);
  assert(x.range.start==y.range.start && x.lifetime!=y.lifetime);
  uint8_t x_byte=17, y_byte=31, out=0;
  assert(a_provider.copy_out(Base,&x_byte,1,error)==S::ok);
  assert(b_provider.copy_out(Base,&y_byte,1,error)==S::ok);
  assert(b_provider.release(x,error)!=S::ok && second.mappings.size()==1);
  assert(a_provider.release(y,error)!=S::ok && first.mappings.size()==1);
  assert(a::current_guest_memory_provider()==nullptr);
  {
    a::ScopedGuestMemoryProvider outer(a_provider);
    assert(a::guest_access_or(b_provider).copy_in(&out,Base,1,error)==S::ok && out==x_byte);
    {
      a::ScopedGuestMemoryProvider nested(b_provider);
      assert(a::guest_access_or(a_provider).copy_in(&out,Base,1,error)==S::ok && out==y_byte);
    }
    assert(a::current_guest_memory_provider()==&a_provider);
    assert(a_provider.protect(x.range,P::read,error)==S::ok);
    assert(a::guest_access_or(b_provider).copy_out(Base,&y_byte,1,error)==S::permission_denied);
  }
  assert(a::current_guest_memory_provider()==nullptr);
  assert(a_provider.copy_in(&out,Base,1,error)==S::ok && out==x_byte);
  assert(b_provider.copy_in(&out,Base,1,error)==S::ok && out==y_byte);
  assert(a_provider.release(x,error)==S::ok && b_provider.release(y,error)==S::ok);
}

void synthetic_file_snapshot() {
  // Only an explicit synthetic regular file created by this test; no Apple
  // material, OS path lookup, device mapping, or permanent backing alias.
  char path[]="/tmp/cider-provider-file-XXXXXX";
  const int writable=::mkstemp(path);
  assert(writable>=0);
  const std::array<uint8_t,8> data{11,12,13,14,15,16,17,18};
  assert(::write(writable,data.data(),data.size())==static_cast<ssize_t>(data.size()));
  const int readonly=::open(path,O_RDONLY|O_CLOEXEC);
  assert(readonly>=0 && ::unlink(path)==0);
  r::Guest guest;
  Provider provider(guest);
  a::VmError error{};
  a::GuestAllocation receipt{};
  assert(provider.map_file(Base,Page,P::read,writable,data.size(),0,true,receipt,error)!=S::ok);
  assert(guest.mappings.empty() && !receipt.lifetime);
  assert(provider.map_file(Base,Page,P::read,readonly,data.size(),0,true,receipt,error)==S::ok);
  assert(receipt.range.start==Base && receipt.range.size()==Page && receipt.lifetime);
  std::array<uint8_t,8> output{};
  assert(provider.copy_in(output.data(),Base,8,error)==S::ok && output==data);
  output.fill(0xff);
  assert((provider.copy_in(output.data(),Base+8,8,error)==S::ok && output==std::array<uint8_t,8>{}));
  assert(provider.copy_out(Base,data.data(),8,error)==S::permission_denied);
  const auto original=receipt;
  assert(provider.map_file(Base,Page,P::read,readonly,data.size(),0,true,receipt,error)!=S::ok);
  assert(receipt.lifetime==original.lifetime && receipt.range.start==original.range.start);
  assert(provider.copy_in(output.data(),Base,8,error)==S::ok && output==data);
  // The file snapshot looks like private anonymous memory to Linux even
  // after becoming writable. Neither FREE hint may discard its contents.
  assert(!guest.protect(Base,Page,r::Read | r::Write));
  for (unsigned advice : {5, 7}) {
    const uint64_t args[] = {Base,Page,advice};
    assert(!r::bsd_memory::dispatch(guest,idroid::gen::B_madvise,args).err);
    assert(provider.copy_in(output.data(),Base,8,error)==S::ok && output==data);
  }
  assert(provider.release(receipt,error)==S::ok && guest.mappings.empty());
  output.fill(0);
  assert(::pread(readonly,output.data(),8,0)==8 && output==data);
  assert(::close(readonly)==0 && ::close(writable)==0);
}
// A private snapshot can acquire write permission, outlive the source,
// or coexist with a different version of the same inode after guest exec.
void repeated_snapshots() {
  assert(r::Guest::enable_file_snapshot_pool());
  constexpr uint64_t size = 2u << 20;
  char path[] = "/tmp/cider-repeated-map-XXXXXX";
  const int writer = mkstemp(path);
  assert(writer >= 0 && ftruncate(writer, size - 1) == 0);
  const int reader = open(path, O_RDONLY | O_CLOEXEC);
  assert(reader >= 0 && !unlink(path));
  assert(pwrite(writer, "x", 1, size - 2) == 1);
  auto snapshot = [&](r::Guest& guest) {
    uint64_t addr;
    assert(!guest.map_file(Base, size, r::Read, true, reader, size, 0, &addr));
    auto* p = guest.translate(Base, size, r::Read);
    assert(addr == Base && p && !p[size - 1] && !guest.translate(Base, size, r::Write));
    return p;
  };
  auto pooled = [](uint8_t* p) {
    FILE* maps = fopen("/proc/self/maps", "r");
    assert(maps);
    bool found = false;
    char line[512];
    while (fgets(line, sizeof(line), maps)) {
      unsigned long lo, hi;
      if (sscanf(line, "%lx-%lx", &lo, &hi) == 2 &&
          lo <= uintptr_t(p) && uintptr_t(p) < hi) {
        found = strstr(line, "/memfd:cider-snapshot") != nullptr;
        break;
      }
    }
    fclose(maps);
    return found;
  };
  r::Guest first, next, changed;
  auto* old = snapshot(first);
  assert(!pooled(old));
  {
    r::Guest reopened;
    assert(!pooled(snapshot(reopened)));
  }
  const auto child = fork();
  assert(child >= 0);
  if (!child) {
    r::Guest other;
    auto* p = snapshot(other);
    assert(pooled(p) && p[size - 2] == 'x');
    assert(!other.protect(Base, size, r::Read | r::Write));
    p[size - 2] = 'z';
    _exit(0);
  }
  int status = 0;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
  auto* copy = snapshot(next);
  assert(pooled(copy) && copy[size - 2] == 'x');
  assert(pwrite(writer, "y", 1, size - 2) == 1);
  auto* fresh = snapshot(changed);
  assert(!pooled(fresh) && fresh[size - 2] == 'y');
  assert(!ftruncate(writer, 0) && !close(writer) && !close(reader));
  assert(old[size - 2] == 'x' && copy[size - 2] == 'x' && fresh[size - 2] == 'y');
}

// A read-only descriptor and a matching cache name, size and contents
// cannot make a writable filesystem safe to map. Truncation after a false
// hit would SIGBUS in the CPU engine on its very next load.
void mutable_cache_snapshot() {
  assert(r::Guest::enable_file_snapshot_pool());
  char dir[] = "/tmp/cider-cache-snapshot-XXXXXX";
  assert(mkdtemp(dir));
  const auto path = std::string(dir) + "/dyld_shared_cache_arm64e.01";
  const int writer = open(path.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
  constexpr uint64_t size = 16u << 20;
  assert(writer >= 0 && ftruncate(writer, size) == 0);
  assert(pwrite(writer, "x", 1, size - 1) == 1);
  const int reader = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  assert(reader >= 0 && !setenv("CIDER_ARM64E_DSC_DIR", dir, 1));
  r::Guest guest;
  uint64_t addr;
  assert(!guest.map_file(Base, size, r::Read, true, reader, size, 0, &addr));
  auto* p = guest.translate(Base, size, r::Read);
  assert(addr == Base && p && !guest.translate(Base, size, r::Write));
  assert(!unsetenv("CIDER_ARM64E_DSC_DIR") && !ftruncate(writer, 0));
  assert(!close(reader) && !close(writer) && !unlink(path.c_str()) && !rmdir(dir));
  assert(p[size - 1] == 'x');
  assert(!guest.protect(Base + size - Page, Page, r::Read | r::Write));
  p[size - 1] = 'y';
  assert(*guest.translate(Base + size - 1, 1, r::Read) == 'y');
}

void translated_remap() {
  Observer observer;
  r::Guest guest;
  guest.observer = &observer;
  Provider provider(guest);
  a::VmError error{};
  constexpr P RX = P::read | P::execute;
  constexpr uint32_t kFixedOverwrite = 0x4000u;
  const uint64_t Src = Base, Dst = Base + 4 * Page;
  a::GuestAllocation src{}, dst{}, none_src{}, rollback_dst{};
  assert(provider.allocate_anonymous(Src, Page, RW, true, src, error) == S::ok);
  const std::array<uint8_t, 16> pattern{0xaa, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                         0x88, 0x99, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0x01};
  assert(provider.copy_out(Src + Page / 2, pattern.data(), pattern.size(), error) == S::ok);
  assert(provider.protect(src.range, RX, error) == S::ok);
  assert(provider.allocate_anonymous(Dst, 3 * Page, RW, true, dst, error) == S::ok);
  const std::array<uint8_t, 8> sentinel{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4};
  assert(provider.copy_out(Dst + Page, sentinel.data(), sentinel.size(), error) == S::ok);

  {
    a::ScopedGuestMemoryProvider scope(provider);
    assert(idroid::vm::translated_remap_provider(&provider) == &provider);
    uint64_t addr = Dst + Page;
    int cur = 0, max = 0;
    assert(provider.remap(&addr, Page, 0, kFixedOverwrite, Src, true, &cur, &max, false) == 0);
    assert(addr == Dst + Page);
    assert(cur == static_cast<int>(RX) && max == static_cast<int>(P::read | P::write | P::execute));
    std::array<uint8_t, 16> out{};
    assert(provider.copy_in(out.data(), Dst + Page + Page / 2, pattern.size(), error) == S::ok &&
           out == pattern);
    assert(provider.accessible(Dst + Page, Page, P::execute, error) == S::ok);
    assert(provider.copy_out(Dst + Page, pattern.data(), pattern.size(), error) ==
           S::permission_denied);
    assert(provider.accessible(Dst, Page, RW, error) == S::ok);
    assert(provider.accessible(Dst + 2 * Page, Page, RW, error) == S::ok);
    assert(observer.entries.size() == 4);
    assert(observer.entries.at(Dst + Page).protection == static_cast<uint32_t>(RX));
  }

  // Fixed remap without OVERWRITE refuses the occupied destination.
  {
    uint64_t addr = Dst;
    int cur = 0, max = 0;
    assert(provider.remap(&addr, Page, 0, 0, Src, true, &cur, &max, false) != 0 &&
           addr == Dst);
  }
  // Missing source page and unreadable copy source fail before changing VM state.
  {
    uint64_t addr = Dst;
    int cur = 0, max = 0;
    assert(provider.remap(&addr, Page, 0, 1 /*ANYWHERE*/, Base + 30 * Page, true, &cur, &max,
                          false) == 1);
    assert(provider.allocate_anonymous(Base + 8 * Page, Page, RW, true, none_src, error) ==
           S::ok);
    assert(provider.protect(none_src.range, P::none, error) == S::ok);
    addr = Dst + 2 * Page;
    assert(provider.remap(&addr, Page, 0, kFixedOverwrite, Base + 8 * Page, true, &cur, &max,
                          false) == 2);
    assert(provider.accessible(Dst + 2 * Page, Page, RW, error) == S::ok);
    cur = 1;
    max = 7;
    assert(provider.remap(&addr, Page, 0, 1, Src, true, &cur, &max, true) == 2);
  }
  // A backend rejecting the new mapping restores the replaced destination.
  assert(provider.allocate_anonymous(Base + 10 * Page, Page, RW, true, rollback_dst, error) ==
         S::ok);
  std::array<uint8_t, 8> rollback_bytes{};
  assert(provider.copy_out(Base + 10 * Page, sentinel.data(), sentinel.size(), error) == S::ok);
  const auto entries_before = observer.entries;
  observer.fail_map = true;
  {
    uint64_t addr = Base + 10 * Page;
    int cur = 0, max = 0;
    assert(provider.remap(&addr, Page, 0, kFixedOverwrite, Src, true, &cur, &max, false) != 0);
  }
  assert(guest.memory_consistent());
  assert(observer.entries == entries_before);
  assert(provider.copy_in(rollback_bytes.data(), Base + 10 * Page, rollback_bytes.size(), error) ==
         S::ok && rollback_bytes == sentinel);
}

void export_aliases() {
  Observer observer;
  r::Guest guest;
  guest.observer = &observer;
  Provider provider(guest);
  a::VmError error{};
  a::GuestAllocation writer{};
  assert(provider.allocate_anonymous(Base, 4 * Page, RW, true, writer, error) == S::ok);
  uint64_t view = Base + 6 * Page;
  int cur = 0, maximum = 0;
  assert(provider.remap(&view, 4 * Page, 0, 0, Base, false, &cur, &maximum, false) == 0);
  const auto start = view + Page;
  assert(provider.protect({start, start + 2 * Page}, P::read, error) == S::ok);
  uint64_t tail = Base + 12 * Page;
  assert(provider.remap(&tail, Page, 0, 0, Base + 2 * Page, false, &cur, &maximum, false) == 0);
  std::unique_ptr<a::HostOwnedSharedBuffer> file;
  assert(a::HostOwnedSharedBuffer::create(2 * Page, file, error) == S::ok);
  const auto prior = observer.entries;
  std::vector<a::SharedAlias> aliases;
  observer.fail_unmap_after = 2;
  assert(provider.promote_local_aliases(*file, start, aliases, error) == S::host_error);
  assert(aliases.empty() && observer.entries == prior && guest.memory_consistent());
  observer.fail_map = true;
  assert(provider.promote_local_aliases(*file, start, aliases, error) == S::host_error);
  assert(aliases.empty() && observer.entries == prior && guest.memory_consistent());
  assert(provider.promote_local_aliases(*file, start, aliases, error) == S::ok);
  assert(aliases.size() == 3 && aliases.back().offset == Page);
  assert(provider.release(writer, error) != S::ok);
  assert(observer.entries.at(Base) == prior.at(Base));
  assert(observer.entries.at(view + 3 * Page) == prior.at(view + 3 * Page));
  uint8_t value = 71, read = 0;
  assert(provider.copy_out(tail, &value, 1, error) == S::ok);
  assert(file->host_bytes()[Page] == value);
  assert(provider.copy_out(start + Page, &value, 1, error) == S::permission_denied);
  assert(provider.copy_in(&read, start + Page, 1, error) == S::ok && read == value);
  file.reset();
  assert(provider.copy_in(&read, Base + 2 * Page, 1, error) == S::ok && read == value);
  assert(provider.copy_out(Base, &value, 1, error) == S::ok);
  assert(provider.copy_in(&read, view, 1, error) == S::ok && read == value);
}

int main() {
  export_aliases();
  anonymous_copy();
  separate_guests();
  synthetic_file_snapshot();
  repeated_snapshots();
  mutable_cache_snapshot();
  translated_remap();
  std::puts("PASS ARM guest memory provider: actual VM copies, readonly snapshot, no-replace, receipt lifetime and transactional release");
}
