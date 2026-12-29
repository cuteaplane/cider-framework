#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-side ABI regression. No guest execution, macOS files, or CPU backend.

Run: python3 -B tests/ports/UnRosetta2/exec_service.py [--cxx clang++-21]
"""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

import dynamic
import guest

REPO = Path(__file__).resolve().parents[3]
HARNESS = r'''
#include "arch/arm64/exec/exec_service.h"
#include "arch/arm64/exec/backend.h"
#include "vfs.h"
#include "arch/arm64/vm/guest_memory_view.h"
#include "arch/arm64/image/mapping_plan.h"
#include "api/exec_arguments.h"
#include "api/exec_stack.h"

#include <array>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
using namespace cider::unrosetta2;
#define CHECK(p) do { if (!(p)) { std::fprintf(stderr,"line %d: %s\n", __LINE__,#p); return 1; } } while (0)

// Reference pre-ImagePlan staging for otherwise valid synthetic inputs.
// Both paths share the existing VM owner and already-differentially-tested
// write_stack; compare every observable guest address, permission and byte.
bool same_legacy_stage(const Guest& old, const exec::Prepared& req,
                       const exec::Layout& layout, std::string& why) {
  Guest legacy;
  std::vector<Segment> raw=req.main.segments;
  if (req.dynamic) raw.insert(raw.end(),req.dyld.segments.begin(),req.dyld.segments.end());
  raw.insert(raw.end(),layout.support.begin(),layout.support.end());
  if (!legacy.install(raw,why)) return false;
  legacy.pc=req.dynamic?req.dyld.entry:req.main.entry;
  legacy.pid=old.pid; legacy.budget=old.budget;
  legacy.cache_base=req.dynamic?layout.cache_base:0;
  if (exec::write_stack(legacy,req,layout.stack_bottom,layout.stack_top,layout.apple)) return false;
  std::unique_ptr<Guest> candidate;
  if (exec::stage(old,req,layout,candidate,why)) return false;
  const Guest& next=*candidate;
  if (next.pc!=legacy.pc || next.sp!=legacy.sp || next.pid!=legacy.pid ||
      next.budget!=legacy.budget || next.cache_base!=legacy.cache_base ||
      next.mappings.size()!=legacy.mappings.size()) return false;
  for (size_t i=0;i<legacy.mappings.size();++i) {
    const auto& a=legacy.mappings[i]; const auto& b=next.mappings[i];
    if (a.begin!=b.begin || a.end!=b.end || a.protection!=b.protection || a.maximum!=b.maximum)
      return false;
    if ((a.protection&Read) && std::memcmp(a.host,b.host,a.end-a.begin)) return false;
  }
  return true;
}

int main(int argc, char** argv) {
  CHECK(argc == 2);
  bsd::OwnedFd root(::open(argv[1],O_PATH|O_DIRECTORY|O_CLOEXEC));
  CHECK(root.get() >= 0);
  bsd::Vfs v; std::string why;
  CHECK(v.init(root.get(),why));
  Guest g;
  constexpr uint64_t B=0x400000, P=kPageSize;
  std::vector<Segment> maps;
  for (unsigned i=0; i<20; ++i)
    maps.push_back({B+i*P,P,Read|Write,{},-1,0,Read|Write});
  CHECK(g.install(maps,why));
  auto bytes = [&](uint64_t at, const void* value, size_t n) {
    for (size_t i=0; i<n; ++i) *g.translate(at+i,1,Write)=static_cast<const uint8_t*>(value)[i];
  };
  auto str = [&](uint64_t at, const char* s){bytes(at,s,std::strlen(s)+1);};
  auto word = [&](uint64_t at, uint64_t n) {bytes(at,&n,8);};
  const uint64_t path=B+P-2, arg=B+2*P-2, ptr=B+3*P-3, env=B+4*P, val=B+5*P-2;
  str(path,"/bin/tool"); str(arg,"my argv0"); str(val,"LANG=C");
  word(ptr,arg); word(ptr+8,0); word(env,val); word(env+8,0);
  // Both halves must fit the single budget, with a charged NULL even for
  // a missing envp. A late failure must not publish a partial argv snapshot.
  using A = cider::api::ExecArgsStatus;
  std::vector<std::string> av{"old arg"}, ev{"old env"};
  auto args = [&](uint64_t e, size_t n) {
    return cider::api::copy_exec_arguments64(guest_memory_view(g), ptr, e, n, av, ev);
  };
  CHECK(args(env, 47) == A::too_large && av.front()=="old arg" && ev.front()=="old env");
  CHECK(args(env, 48) == A::ok && av.front()=="my argv0" && ev.front()=="LANG=C");
  CHECK(args(B+20*P-1, 48) == A::fault && ev.front()=="LANG=C");
  CHECK(args(0, 32) == A::too_large && ev.front()=="LANG=C");
  CHECK(args(0, 33) == A::ok && ev.empty());

  // Pure geometry: a frame may end above 4 GiB, and must never underflow
  // an unaligned lower bound or change its last good plan on a failure.
  using S = cider::api::ExecStackStatus;
  cider::api::ExecStack64 shape{};
  constexpr uint64_t hi=UINT64_MAX-15;
  auto plan = [&](uint64_t lo, uint64_t top, bool mh, std::array<uint64_t,3> counts,
                  uint64_t bytes, uint64_t red, uint64_t max) {
    return cider::api::plan_exec_stack64(lo,top,mh,counts,bytes,red,max,shape);
  };
  CHECK(plan(hi-0x1000,hi,true,{1,1,1},16,128,80)==S::ok);
  CHECK(shape.sp==hi-80 && shape.table_bytes==64 && shape.strings_begin==hi-16);
  uint64_t saved_sp=shape.sp;
  CHECK(plan(1,33,false,{0,0,0},0,0,32)==S::alignment_does_not_fit);
  CHECK(plan(0,159,false,{0,0,0},0,128,32)==S::insufficient_headroom);
  CHECK(plan(0,160,false,{0,0,0},0,128,31)==S::payload_limit);
  CHECK(plan(1,9,false,{0,0,0},8,0,40)==S::table_does_not_fit);
  CHECK(plan(1,9,false,{0,0,0},9,0,41)==S::strings_do_not_fit);
  CHECK(plan(0,hi,true,{0,UINT64_MAX/8,3},0,0,hi)==S::count_overflow);
  CHECK(shape.sp==saved_sp);
  CHECK(plan(0,160,false,{0,0,0},0,128,32)==S::ok && shape.sp==128);
  std::unique_ptr<exec::Prepared> req;
  auto prep=[&]{return exec::prepare(g,v,path,ptr,env,req,why);};
  CHECK(prep()==0 && req && req->dynamic && req->path=="/bin/tool");
  CHECK(req->argv==std::vector<std::string>{"my argv0"});
  CHECK(req->envp==std::vector<std::string>{"LANG=C"});
  CHECK(!req->main.segments.empty() && !req->dyld.segments.empty());
  CHECK(req->main_file.fd == -1 && req->dyld_file.fd == -1);
  auto* saved=req.get();
  auto spawn=[&](const char* name, uint32_t platform, int expected) {
    std::unique_ptr<exec::Prepared> staged;
    if (expected) staged=std::make_unique<exec::Prepared>();
    auto* before=staged.get();
    int error=exec::prepare_host(v,name,{name},{},platform,staged,why);
    return error==expected && (error ? staged.get()==before : staged && staged->dynamic);
  };
  CHECK(spawn("/bin/tool",0,0) && spawn("/bin/tool",1,8));
  CHECK(spawn("/bin/static",6,8));
  CHECK(spawn("/bin/mac",1,0) && spawn("/bin/mac",6,8));
  CHECK(spawn("/bin/catalyst",6,0) && spawn("/bin/catalyst",1,8));
  CHECK(spawn("/bin/fat",1,8) && spawn("/bin/fat",6,0));
  CHECK(spawn("/bin/zippered",1,0) && spawn("/bin/zippered",6,0));
  CHECK(spawn("/bin/badtools",1,8) && spawn("/bin/short",1,8));
  CHECK(spawn("/bin/protected",1,13));
  auto bad=[&](const char* name, int expect){str(path,name); return prep()==expect && req.get()==saved;};
  CHECK(bad("/bin/noexec",13)); CHECK(bad("/bin/setid",45));
  CHECK(bad("/bin/missing",2)); CHECK(bad("/bin/format",8));
  CHECK(bad("/bin/protected",13)); CHECK(bad("/bin/escape",2));
  CHECK(bad("/dev/null",13)); CHECK(bad("/bin",13));
  str(path,"/bin/tool");
  word(ptr, B+21*P); CHECK(prep()==14 && req.get()==saved); word(ptr,arg);
  CHECK(exec::prepare(g,v,path,UINT64_MAX,env,req,why)==14);
  CHECK(exec::prepare(g,v,0,ptr,env,req,why)==14);
  CHECK(exec::prepare(g,v,path,0,env,req,why)==14);
  CHECK(exec::prepare(g,v,path,ptr,B+20*P-2,req,why)==14);
  auto* raw=g.translate(B+7*P,P,Write);
  std::memset(raw,'A',1024);
  CHECK(exec::prepare(g,v,B+7*P,ptr,env,req,why)==63 && req.get()==saved);
  str(B+8*P,"");
  // Many aliases of one string are still charged each time.
  std::memset(raw,'A',4095); raw[4095]=0;
  for (int i=0; i<65; ++i) word(B+9*P+i*8,B+7*P);
  word(B+9*P+65*8,0);
  CHECK(exec::prepare(g,v,path,B+9*P,env,req,why)==7 && req.get()==saved);
  CHECK(g.protect(B+5*P,P,Write)==0); CHECK(prep()==14 && req.get()==saved);
  CHECK(g.protect(B+5*P,P,Read|Write)==0);

  g.pid=137; g.pc=1337; g.sp=991; g.budget=1234;
  constexpr uint64_t top=0x180000000, low=top-2*P;
  std::vector<Segment> support{{low-P,P,0,{},-1,0,0},
      {low,P,Read|Write,{},-1,0,Read|Write},{low+P,P,Read|Write,{},-1,0,Read|Write}};
  const std::vector<std::string> apple{"executable_path=/bin/tool"};
  exec::Layout lay{support,apple,low,top,0x1800};
  std::unique_ptr<Guest> next;
  CHECK(exec::stage(g,*req,lay,next,why)==0);
  CHECK(next->pc==req->dyld.entry && next->pid==137 && next->budget==1234 && next->cache_base==0x1800);
  CHECK(next->thread==nullptr && next->observer==nullptr && next->tsd==0 && next->sp%16==0);
  CHECK(g.pc==1337 && g.sp==991);
  CHECK(same_legacy_stage(g,*req,lay,why));
  // Exercise actual shared ImagePlan mapping at v1 capacity and the old
  // parsed-image compatibility path beyond it. All extra mappings are
  // disjoint zero-filled synthetic pages, never executable.
  const auto original_main=req->main.segments;
  cider::api::ImageStack description{};
  description.base=low; description.size=top-low; description.guard_size=P;
  description.initial_rsp=top;
  std::optional<cider::api::ImagePlan> image_plan;
  std::vector<Segment> planned;
  for (size_t count : {64u,65u,128u}) {
    req->main.segments=original_main;
    while (req->main.segments.size()<count) {
      const auto index=req->main.segments.size();
      req->main.segments.push_back({0x2000000000ull+index*P,P,Read|Write,{},-1,0,Read|Write});
    }
    CHECK(contract::prepare_compatible_image(req->main,Role::Main,description,image_plan,planned)
          ==cider::api::ImageStatus::ok);
    CHECK(planned.size()==count && image_plan.has_value()==(count==64));
    if (image_plan) CHECK(image_plan->segment_count==64 && image_plan->entry_rip==req->main.entry);
    CHECK(same_legacy_stage(g,*req,lay,why));
  }
  // Over-capacity must still run the legacy VM bounds/protection/overlap
  // checks. A failed candidate cannot consume the prior successful one.
  auto* retained=next.get(); const auto previous_pc=next->pc, previous_sp=next->sp;
  req->main.segments.back().address+=1;
  CHECK(exec::stage(g,*req,lay,next,why)==8 && next.get()==retained &&
        next->pc==previous_pc && next->sp==previous_sp);
  req->main.segments=original_main;
  // Normal v1 image rejection must never fallback. A previous descriptor
  // and mapping vector survive a failed preparation untouched.
  CHECK(contract::prepare_compatible_image(req->main,Role::Main,description,image_plan,planned)
        ==cider::api::ImageStatus::ok && image_plan);
  const auto old_count=image_plan->segment_count;
  req->main.segments[0].address+=1;
  CHECK(contract::prepare_compatible_image(req->main,Role::Main,description,image_plan,planned)
        ==cider::api::ImageStatus::misaligned_segment && image_plan->segment_count==old_count &&
        planned.front().address==original_main.front().address);
  CHECK(exec::stage(g,*req,lay,next,why)==8 && next.get()==retained);
  req->main.segments=original_main;
  CHECK(exec::stage(g,*req,{support,apple,top,top,0},next,why)==22 && next.get()==retained);
  CHECK(g.pc==1337 && g.sp==991);
  auto stackword=[&](unsigned i){uint64_t n; std::memcpy(&n,next->translate(next->sp+8*i,8,Read),8); return n;};
  auto equal=[&](uint64_t a,const char* s){auto* p=next->translate(a,std::strlen(s)+1,Read);return p && !std::strcmp((char*)p,s);};
  CHECK(stackword(0)==req->main.header && stackword(1)==1);
  CHECK(equal(stackword(2),"my argv0") && !stackword(3));
  CHECK(equal(stackword(4),"LANG=C") && !stackword(5));
  CHECK(equal(stackword(6),"executable_path=/bin/tool") && !stackword(7));
  Guest* candidate=next.get(); const uint64_t sp=next->sp;
  exec::Layout hole{std::span(support).first(2),apple,low,top,0x1800};
  CHECK(exec::stage(g,*req,hole,next,why)==14 && next.get()==candidate && next->sp==sp);
  CHECK(exec::stage(*next,*req,lay,next,why)==22 && next.get()==candidate);
  std::vector<Segment> clash=support; clash.push_back(req->main.segments[0]);
  CHECK(exec::stage(g,*req,{clash,apple,low,top,0},next,why)==8 && next.get()==candidate);
  CHECK(exec::write_stack(*next,*req,top-16,top,apple)==7 && next->sp==sp);

  CHECK(v.chdir(-2,"/bin")==0); str(path,"alias");
  CHECK(exec::prepare(g,v,path,ptr,0,req,why)==0 && req->path=="/bin/tool" && req->envp.empty());
  CHECK(::renameat(root.get(),"usr/lib/dyld",root.get(),"usr/lib/hold")==0);
  saved=req.get(); CHECK(prep()==2 && req.get()==saved);
  CHECK(::renameat(root.get(),"usr/lib/hold",root.get(),"usr/lib/dyld")==0);
  str(path,"static");
  CHECK(prep()==0 && !req->dynamic && req->main.entry && req->dyld.segments.empty());
  // Changing the fixture after prepare cannot change staged bytes or SIGBUS.
  { bsd::OwnedFd fd(::openat(root.get(),"bin/static",O_WRONLY|O_CLOEXEC)); CHECK(fd.get()>=0 && ::ftruncate(fd.get(),0)==0); }
  CHECK(exec::stage(g,*req,{support,{},low,top,0},next,why)==0);
  CHECK(next->pc==req->main.entry && stackword(0)==1 && equal(stackword(1),"my argv0"));
  CHECK(same_legacy_stage(g,*req,{support,{},low,top,0},why));
  auto opened=v.open(-2,"tool",0); CHECK(!opened.err && opened.v0==3); CHECK(!v.close(3).err);
  // Runtime alone chooses the commit point. A failed replacement must
  // preserve both the open file and the guard on the original descriptor.
  auto tagged=v.open(-2,"tool",0x1000000), ordinary=v.open(-2,"tool",0);
  auto guarded=v.open_guarded("tool",0x1000000,0,{0x123456789ULL,3});
  CHECK(!tagged.err && !ordinary.err && !guarded.err);
  struct stat state{};
  str(path,"tool"); CHECK(prep()==0);
  CHECK(!v.fstat(tagged.v0,state) && !v.fstat(ordinary.v0,state));
  // A failed stage/publish cannot disturb the active image, committed tag,
  // prior pending replacement, or descriptor table. Owner policy closes the
  // CLOEXEC slot on commit; neither the generic transaction nor stage does.
  str(path,"generic"); CHECK(prep()==0 && req->dynamic && !req->main.arm64e && req->dyld.arm64e);
  auto active=std::make_unique<Guest>();
  std::vector<Segment> scratch{{B,P,Read|Write,{},-1,0,Read|Write}};
  CHECK(active->install(scratch,why));
  *active->translate(B,1,Write)=42;
  active->pid=137; active->pc=1337; active->sp=991; active->budget=1234;
  const Guest* active_addr=active.get();
  const auto active_unchanged = [&] {
    return active.get()==active_addr && active->pc==1337 && active->sp==991 &&
           *active->translate(B,1,Read)==42;
  };
  using Slice=cider::api::ArchSlice;
  exec::Transaction tx;
  exec::ImageTag tag{Slice::x86_64,Slice::x86_64h};
  std::unique_ptr<Guest> retired;
  CHECK(!tx.commit(active,tag,retired) && active_unchanged());
  CHECK(exec::stage(*active,*req,hole,tx,why)==14 && !tx.pending() && active_unchanged());
  const uint64_t entry=req->dyld.entry;
  req->dyld.entry=entry+1;
  CHECK(exec::stage(*active,*req,lay,tx,why)==8 && !tx.pending() && active_unchanged());
  req->dyld.entry=entry;
  CHECK(!v.fstat(tagged.v0,state) && !v.fstat(ordinary.v0,state));
  CHECK(v.close(guarded.v0).err==idroid::darwin::EPERM_);
  CHECK(exec::stage(*active,*req,lay,tx,why)==0 && tx.pending() && tx.matches(*active));
  const Guest* staged=tx.candidate();
  CHECK(staged && staged!=active_addr && !staged->thread && !staged->observer);
  // Owner preflight may populate candidate-only metadata; this does not
  // expose the active image or replace its tag.
  CHECK(tx.candidate_tag() && tx.candidate_tag()->process_slice==Slice::arm64 &&
        tx.candidate_tag()->entry_slice==Slice::arm64e);
  CHECK(tx.candidate_tag()->dyld_info.address==0x104004100ULL &&
        tx.candidate_tag()->dyld_info.size==0x170 && !tag.dyld_info.address);
  CHECK(std::as_const(tx).candidate()==staged && std::as_const(tx).candidate_tag());
  tx.candidate()->cache_base=0x1801;
  CHECK(tx.candidate()->cache_base==0x1801 && active_unchanged());
  CHECK(exec::stage(*active,*req,lay,tx,why)==35 && tx.candidate()==staged);
  CHECK(!tx.commit(next,tag,retired) && next && !retired && active_unchanged());
  CHECK(!tx.commit(active,tag,active) && active_unchanged());
  retired=std::make_unique<Guest>();
  CHECK(!tx.commit(active,tag,retired) && tx.candidate()==staged && active_unchanged());
  retired.reset();
  CHECK(tag.process_slice==Slice::x86_64 && tag.entry_slice==Slice::x86_64h);
  tx.cancel();
  CHECK(!tx.pending() && !tx.candidate() && !tx.candidate_tag() && active_unchanged());
  CHECK(v.duplicate(guarded.v0,0,false).err==idroid::darwin::EPERM_);
  CHECK(exec::stage(*active,*req,lay,tx,why)==0 && active_unchanged());
  staged=tx.candidate();
  CHECK(tx.commit(active,tag,retired) && active.get()==staged && retired.get()==active_addr);
  CHECK(tag.process_slice==Slice::arm64 && tag.entry_slice==Slice::arm64e);
  CHECK(tag.dyld_info.address==0x104004100ULL && tag.dyld_info.size==0x170);
  CHECK(!tx.pending() && !tx.candidate() && !tx.candidate_tag() && !tx.matches(*active));
  CHECK(retired->pc==1337 && *retired->translate(B,1,Read)==42);
  CHECK(active->pid==137 && active->budget==1234 && active->pc==req->dyld.entry);
  CHECK(!tx.commit(active,tag,retired));
  CHECK(!v.fstat(tagged.v0,state) && !v.fstat(ordinary.v0,state));
  retired.reset();
  v.close_on_exec();
  CHECK(v.fstat(tagged.v0,state)==9 && !v.fstat(ordinary.v0,state));
  CHECK(v.fstat(guarded.v0,state)==idroid::darwin::EBADF_);
  return 0;
}
'''

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cxx", default="clang++-21")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="unrosetta-exec-") as directory:
        tmp = Path(directory)
        root = tmp / "root"
        (root / "bin").mkdir(parents=True)
        (root / "usr/lib").mkdir(parents=True)
        sample = dynamic.build_main_macho(b"ok", 1)
        data = bytearray(dynamic._lc_segment("__DATA_DIRTY", 0x4000, 0x4000, 0, 0, 3, 3))
        # Ignore an out-of-range section, then slide the valid one with dyld.
        for addr in (0x7ff8, 0x4100):
            data += struct.pack("<16s16sQQ32x", b"__all_image_info", b"__DATA_DIRTY", addr, 0x170)
        struct.pack_into("<I", data, 4, len(data))
        struct.pack_into("<I", data, 64, 2)
        dyld = dynamic.build_macho_image(
            dynamic.build_dyld_code(("/bin/tool",)),
            [dynamic._lc_unixthread(dynamic.CODE_OFF), dynamic._lc_dylinker(dynamic.LC_ID_DYLINKER), data],
            filetype=dynamic.MH_DYLINKER, base=0, subtype=dynamic.CPU_SUBTYPE_ARM64E)
        mac = struct.pack("<6I", 0x32, 24, 1, 0, 0, 0)
        catalyst = struct.pack("<8I", 0x32, 32, 6, 0, 0, 1, 3, 0)
        def platform_image(*commands, subtype=dynamic.CPU_SUBTYPE_ARM64E):
            return dynamic.build_main_macho(b"ok", 1, subtype=subtype, extra_commands=commands)
        fixtures = {"bin/tool": sample, "bin/noexec": sample, "bin/setid": sample,
                    "bin/mac": platform_image(mac),
                    "bin/catalyst": platform_image(catalyst),
                    "bin/zippered": platform_image(mac, catalyst),
                    "bin/badtools": platform_image(mac, struct.pack("<6I", 0x32, 24, 1, 0, 0, 1)),
                    "bin/short": platform_image(struct.pack("<4I", 0x32, 16, 1, 0)),
                    "bin/fat": dynamic.build_fat([
                        (dynamic.CPU_TYPE_ARM64, dynamic.CPU_SUBTYPE_ARM64_ALL,
                         platform_image(mac, subtype=dynamic.CPU_SUBTYPE_ARM64_ALL)),
                        (dynamic.CPU_TYPE_ARM64, dynamic.CPU_SUBTYPE_ARM64E, platform_image(catalyst))]),
                    "bin/format": b"not an executable",
                    "bin/generic": dynamic.build_main_macho(
                        b"ok", 1, subtype=dynamic.CPU_SUBTYPE_ARM64_ALL),
                    "bin/static": guest.build_hello(),
                    "bin/protected": dynamic.build_main_macho(
                        b"protected", 1, extra_commands=(struct.pack("<IIIIII", 0x2c, 24, 0, 0, 1, 0),)),
                    "usr/lib/dyld": dyld}
        for name, data in fixtures.items():
            dst = root / name
            dst.write_bytes(data)
            dst.chmod({"bin/noexec": 0o644, "bin/setid": 0o4755}.get(name, 0o755))
        (root / "bin/alias").symlink_to("tool")
        outside = tmp / "outside"
        outside.write_bytes(sample)
        outside.chmod(0o755)
        (root / "bin/escape").symlink_to(outside)
        src = tmp / "harness.cpp"
        src.write_text(HARNESS)
        local = REPO / "ports/unrosetta2"
        build = [args.cxx, "-std=c++20", "-O1", "-g", "-ffunction-sections", "-fdata-sections",
                 "-Wl,--gc-sections", "-I"+str(local), "-I"+str(REPO/"kernel"), "-I"+str(REPO/"ports"),
                 str(src), str(REPO/"ports/host/linux/image/guest_input.cpp"),
                 str(REPO/"ports/arch/arm64/exec/exec_service.cpp"),
                 str(REPO/"ports/arch/arm64/image/image.cpp"),
                 str(REPO/"ports/arch/arm64/contract/adapter.cpp"),
                 str(REPO/"ports/arch/arm64/vm/guest_memory.cpp"),
                 str(REPO/"ports/upstream/bsd/guest_vfs.cpp"),
                 str(REPO/"kernel/darwin.cpp"), str(REPO/"kernel/path.cpp"),
                 "-o", str(tmp/"test")]
        subprocess.run(build, check=True)
        subprocess.run([str(tmp/"test"), str(root)], check=True)
    print("exec_service: synthetic prepare/stage/error/rollback checks passed (no backend executed)")

if __name__ == "__main__":
    main()
