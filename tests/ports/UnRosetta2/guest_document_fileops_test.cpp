// SPDX-License-Identifier: GPL-3.0-or-later
// Ordinary document lifecycle in a newly created private guest root. No
// system files, external path, real guest OS, or permission-bypass probes.
#include "upstream/bsd/guest_service.h"
#include "upstream/bsd/guest_vfs.h"
#include "gen/trap_names.inc"
#include "darwin.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace a=cider::api;
namespace b=cider::upstream::bsd;
namespace d=idroid::darwin;
using namespace idroid::gen;
using P=a::MemoryProtection;
constexpr size_t MiB=1u<<20, Block=MiB, Guard=32;
constexpr uint64_t Base=0x66000000, Path=Base+128, OtherPath=Base+256, Data=Base+Block-37;
constexpr uint8_t Sentinel=0x65;
unsigned assertions=0, compat_checks=0, compat_diffs=0;
struct Failure:std::exception{};
void require(bool ok,const char* label,int line){++assertions;if(!ok){std::fprintf(stderr,"FAIL line %d: %s\n",line,label);throw Failure{};}}
#define CHECK(x) require((x),#x,__LINE__)
void expect(b::Result r,int expected,uint64_t value,const char* label,int line){++assertions;
  if(r.err!=expected||r.v0!=value||r.v1){std::fprintf(stderr,"FAIL line %d: %s (errno=%d expected=%d, value=%llu expected=%llu)\n",line,label,r.err,expected,
    static_cast<unsigned long long>(r.v0),static_cast<unsigned long long>(value));throw Failure{};}}
#define OK(expr,v) expect((expr),0,(v),#expr,__LINE__)
#define ERR(expr,e) expect((expr),(e),0,#expr,__LINE__)
void compatibility(b::Result actual,const char* label){++compat_checks;const bool pass=!actual.err&&!actual.v0&&!actual.v1;
  std::printf("%s ordinary compatibility: %s (errno=%d)\n",pass?"PASS":"DIFF",label,actual.err);if(!pass)++compat_diffs;}
using Bytes=std::span<const uint8_t>;
Bytes bytes(std::string_view text){return {reinterpret_cast<const uint8_t*>(text.data()),text.size()};}

struct Memory {
  std::array<std::vector<uint8_t>,3> blocks;
  Memory(){for(auto& b:blocks)b.resize(Block);}
  static a::GuestSpan resolve(const void* opaque,uint64_t addr,size_t size,P access){
    const auto* self=static_cast<const Memory*>(opaque);
    if(addr<Base||addr-Base>=3*Block||(access!=P::read&&access!=P::write))return {};
    const size_t off=addr-Base;return {const_cast<uint8_t*>(self->blocks[off/Block].data())+off%Block,std::min(size,Block-off%Block)};
  }
  a::GuestMemoryView view()const{return {this,resolve};}
  // Only test-owned memory inspected to validate normal successful operations.
  template<class F>void chunks(uint64_t addr,size_t size,F f){CHECK(addr>=Base&&addr-Base<=3*Block&&size<=3*Block-(addr-Base));
    size_t pos=addr-Base,done=0;while(done<size){const size_t n=std::min(size-done,Block-pos%Block);f(blocks[pos/Block].data()+pos%Block,n,done);pos+=n;done+=n;}}
  void put(uint64_t addr,Bytes value){chunks(addr,value.size(),[&](uint8_t* p,size_t n,size_t off){std::memcpy(p,value.data()+off,n);});}
  void text(uint64_t addr,std::string_view value){put(addr,bytes(value));const uint8_t nul=0;put(addr+value.size(),{&nul,1});}
  void fill(uint64_t addr,size_t n,uint8_t value=Sentinel){chunks(addr,n,[&](uint8_t* p,size_t size,size_t){std::fill_n(p,size,value);});}
  bool matches(uint64_t addr,Bytes value){bool same=true;chunks(addr,value.size(),[&](uint8_t* p,size_t n,size_t off){same&=std::memcmp(p,value.data()+off,n)==0;});return same;}
  bool filled(uint64_t addr,size_t n,uint8_t value=Sentinel){bool same=true;chunks(addr,n,[&](uint8_t* p,size_t size,size_t){same&=std::all_of(p,p+size,[&](uint8_t x){return x==value;});});return same;}
  template<class T>T get(uint64_t addr){T result{};chunks(addr,sizeof(result),[&](uint8_t* p,size_t n,size_t off){std::memcpy(reinterpret_cast<uint8_t*>(&result)+off,p,n);});return result;}
  void prepare(size_t size){fill(Data-Guard,size+Guard*2);}
  void guards(size_t size){CHECK(filled(Data-Guard,Guard)&&filled(Data+size,Guard));}
};
struct Root {
  std::string path;
  b::OwnedFd fd;
  Root(){char temp[]="/tmp/cider-document-ops-XXXXXX";const char* p=::mkdtemp(temp);CHECK(p);path=p;
    try{CHECK(::mkdir((path+"/root").c_str(),0700)==0);fd.reset(::open((path+"/root").c_str(),O_PATH|O_DIRECTORY|O_CLOEXEC));CHECK(fd.get()>=0);}
    catch(...){cleanup();throw;}}
  void cleanup()noexcept{
    // Restore only the fixture's own read-only directory for removal, if used.
    if(fd.get()>=0 && ::fchmodat(fd.get(),"sealed-alcove",0700,0)<0 && errno!=ENOENT)
      std::fprintf(stderr,"Fixture mode restoration failed\n");
    fd.reset();std::error_code error;std::filesystem::remove_all(path,error);
    if(error)std::fprintf(stderr,"Fixture cleanup failed\n");
  }
  ~Root(){cleanup();}
  struct stat stat(std::string_view rel,int flags=AT_SYMLINK_NOFOLLOW)const{struct stat st{};
    CHECK(::fstatat(fd.get(),std::string(rel).c_str(),&st,flags)==0);return st;}
  bool absent(std::string_view rel)const{struct stat st{};return ::fstatat(fd.get(),std::string(rel).c_str(),&st,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT;}
  void verify(std::string_view rel,Bytes expected)const{
    // Only open ordinary regular files created in this fixture; no link/path
    // discovery or host filesystem identification takes place.
    b::OwnedFd f(::openat(fd.get(),std::string(rel).c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW));CHECK(f.get()>=0);
    struct stat st{};CHECK(::fstat(f.get(),&st)==0&&S_ISREG(st.st_mode)&&st.st_size>=0&&static_cast<uint64_t>(st.st_size)==expected.size());
    std::array<uint8_t,8192> buffer{};size_t pos=0;
    while(pos<expected.size()){
      const size_t n=std::min(buffer.size(),expected.size()-pos);const auto got=::pread(f.get(),buffer.data(),n,static_cast<off_t>(pos));
      CHECK(got>0&&static_cast<size_t>(got)<=n);CHECK(std::memcmp(buffer.data(),expected.data()+pos,static_cast<size_t>(got))==0);pos+=static_cast<size_t>(got);
    }
  }
};
struct Service {
  Memory memory;
  b::GuestService core;
  explicit Service(Root& root){std::string error;CHECK(core.init(root.fd.get(),123,error));CHECK(core.enable_writable_root(error));}
  b::Result call(uint64_t op,std::initializer_list<uint64_t> input){std::array<uint64_t,8> args{};CHECK(input.size()<=args.size());std::copy(input.begin(),input.end(),args.begin());
    b::GuestBsdContext context{};context.memory=memory.view();return core.dispatch(context,op,args.data());}
  uint64_t fd(b::Result r){CHECK(!r.err&&r.v0>=3&&!r.v1);return r.v0;}
  uint64_t open(std::string_view path,uint32_t flags,uint32_t mode=0){memory.text(Path,path);return fd(call(B_open,{Path,flags,mode}));}
  uint64_t openat(uint64_t at,std::string_view name,uint32_t flags,uint32_t mode=0){memory.text(Path,name);return fd(call(B_openat,{at,Path,flags,mode}));}
  void close(uint64_t fd_value){OK(call(B_close,{fd_value}),0);}
  void seek(uint64_t fd_value,uint64_t n){OK(call(B_lseek,{fd_value,n,SEEK_SET}),n);}
  void position(uint64_t fd_value,uint64_t n){OK(call(B_lseek,{fd_value,0,SEEK_CUR}),n);}
  void mkdir(std::string_view path){memory.text(Path,path);OK(call(B_mkdir,{Path,0700}),0);}
  void unlink(std::string_view path){memory.text(Path,path);OK(call(B_unlink,{Path}),0);}
  void renameat(uint64_t from,std::string_view name,uint64_t to,std::string_view new_name){memory.text(Path,name);memory.text(OtherPath,new_name);OK(call(B_renameat,{from,Path,to,OtherPath}),0);}
  d::stat64_ stat_fd(uint64_t fd_value){memory.prepare(sizeof(d::stat64_));OK(call(B_fstat64,{fd_value,Data}),0);memory.guards(sizeof(d::stat64_));return memory.get<d::stat64_>(Data);}
  d::stat64_ stat(std::string_view path,bool follow=true){memory.text(Path,path);memory.prepare(sizeof(d::stat64_));
    OK(call(follow?B_stat64:B_lstat64,{Path,Data}),0);memory.guards(sizeof(d::stat64_));return memory.get<d::stat64_>(Data);}
  void write(uint64_t fd_value,Bytes text){memory.prepare(text.size());memory.put(Data,text);OK(call(B_write,{fd_value,Data,text.size()}),text.size());CHECK(memory.matches(Data,text));memory.guards(text.size());}
  void pwrite(uint64_t fd_value,Bytes text,uint64_t offset){memory.prepare(text.size());memory.put(Data,text);OK(call(B_pwrite,{fd_value,Data,text.size(),offset}),text.size());memory.guards(text.size());}
  void read(uint64_t fd_value,size_t size,Bytes expected){CHECK(expected.size()<=size);memory.prepare(size);OK(call(B_read,{fd_value,Data,size}),expected.size());
    CHECK(memory.matches(Data,expected)&&memory.filled(Data+expected.size(),size-expected.size()));memory.guards(size);}
  void pread(uint64_t fd_value,size_t size,uint64_t offset,Bytes expected){CHECK(expected.size()<=size);memory.prepare(size);OK(call(B_pread,{fd_value,Data,size,offset}),expected.size());
    CHECK(memory.matches(Data,expected)&&memory.filled(Data+expected.size(),size-expected.size()));memory.guards(size);}
};
void same_stat(const d::stat64_& guest,const struct stat& host){CHECK(guest.ino==host.st_ino&&guest.size==host.st_size&&guest.nlink==host.st_nlink&&guest.mode==(host.st_mode&0177777));
  CHECK(guest.mtime.sec==host.st_mtim.tv_sec&&guest.mtime.nsec==host.st_mtim.tv_nsec);}

void normal_document(Service& s,Root& root){
  const auto fd=s.open("/drafts/illustration.note",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_,0640);
  std::vector<uint8_t> content(MiB);
  for(size_t i=0;i<content.size();++i)content[i]=static_cast<uint8_t>((i*31u)^(i>>9));
  s.write(fd,content);s.position(fd,MiB);
  same_stat(s.stat_fd(fd),root.stat("drafts/illustration.note"));
  CHECK((s.stat_fd(fd).mode&0777)==0640);
  OK(s.call(B_fsync,{fd}),0);
  // Ordinary real fdatasync call, with a valid owned descriptor. Explicitly
  // report an unsupported syscall as an ABI difference, not a pretend flush.
  compatibility(s.call(B_fdatasync,{fd}),"fdatasync on own regular document");
  s.seek(fd,0);s.read(fd,MiB,content);s.position(fd,MiB);
  s.read(fd,32,{});s.position(fd,MiB);
  s.pread(fd,64,MiB-7,Bytes(content).last(7));s.position(fd,MiB);
  root.verify("drafts/illustration.note",content);
  s.memory.text(Path,"/drafts/illustration.note");
  ERR(s.call(B_open,{Path,d::O_RDWR_|d::O_CREAT_|d::O_EXCL_,0600}),d::EEXIST_);
  root.verify("drafts/illustration.note",content);s.close(fd);
  auto append=s.open("/drafts/illustration.note",d::O_RDWR_|d::O_APPEND_|d::O_NONBLOCK_);
  auto flags=s.call(B_fcntl,{append,3,0});CHECK(!flags.err&&(flags.v0&d::O_APPEND_)&&(flags.v0&d::O_NONBLOCK_));
  s.seek(append,0);const auto trailer=bytes("\nend of drawing\n");s.write(append,trailer);
  content.insert(content.end(),trailer.begin(),trailer.end());s.position(append,content.size());
  OK(s.call(B_fsync_nocancel,{append}),0);s.close(append);root.verify("drafts/illustration.note",content);
  const auto reopened=s.open("/drafts/illustration.note",d::O_RDONLY_);
  same_stat(s.stat_fd(reopened),root.stat("drafts/illustration.note"));
  s.pread(reopened,trailer.size(),MiB,trailer);s.position(reopened,0);
  ERR(s.call(B_write,{reopened,Data,1}),d::EBADF_);s.close(reopened);root.verify("drafts/illustration.note",content);
}
void sparse_resize(Service& s,Root& root){
  constexpr size_t Large=MiB+4096;
  const auto hdr=bytes("fictional sparse drawing header\n");const auto marker=bytes("blue pigment");
  auto fd=s.open("/drafts/sparse.note",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_,0600);s.write(fd,hdr);
  const auto original=s.stat_fd(fd);CHECK(original.size==static_cast<int64_t>(hdr.size())&&original.nlink==1);
  s.seek(fd,128);OK(s.call(B_ftruncate,{fd,Large}),0);s.position(fd,128);
  auto grown=s.stat_fd(fd);CHECK(grown.size==Large&&grown.ino==original.ino&&grown.mode==original.mode&&grown.nlink==1);
  same_stat(grown,root.stat("drafts/sparse.note"));
  std::vector<uint8_t> expected(Large);std::copy(hdr.begin(),hdr.end(),expected.begin());
  const std::array<uint8_t,4096> zeros{};s.pread(fd,zeros.size(),8192,zeros);s.position(fd,128);
  s.pwrite(fd,marker,MiB+17);s.position(fd,128);std::copy(marker.begin(),marker.end(),expected.begin()+MiB+17);
  s.pread(fd,64,MiB,Bytes(expected).subspan(MiB,64));root.verify("drafts/sparse.note",expected);
  OK(s.call(B_fsync,{fd}),0);
  const size_t short_size=16;OK(s.call(B_ftruncate,{fd,short_size}),0);s.position(fd,128);
  auto shrunken=s.stat_fd(fd);CHECK(shrunken.size==short_size&&shrunken.ino==original.ino&&shrunken.nlink==1);
  s.read(fd,32,{});expected.resize(short_size);root.verify("drafts/sparse.note",expected);s.close(fd);
  fd=s.open("/drafts/sparse.note",d::O_RDWR_);s.read(fd,64,expected);s.position(fd,short_size);
  OK(s.call(B_ftruncate,{fd,4096}),0);s.position(fd,short_size);expected.resize(4096,0);
  s.pread(fd,64,short_size,Bytes(expected).subspan(short_size,64));root.verify("drafts/sparse.note",expected);
  s.close(fd);
  s.memory.text(Path,"/drafts/sparse.note");OK(s.call(B_truncate,{Path,8}),0);expected.resize(8);
  root.verify("drafts/sparse.note",expected);
  fd=s.open("/drafts/sparse.note",d::O_WRONLY_|d::O_TRUNC_);CHECK(s.stat_fd(fd).size==0);s.position(fd,0);s.close(fd);
  root.verify("drafts/sparse.note",{});
}
void rename_links(Service& s,Root& root){
  auto draft=s.open("/drafts",d::O_RDONLY_|d::O_DIRECTORY_), archive=s.open("/archive",d::O_RDONLY_|d::O_DIRECTORY_);
  const auto src=bytes("watercolour draft\n");const auto prior=bytes("older illustration\n");
  auto original=s.openat(draft,"new.note",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_,0600);s.write(original,src);
  const auto before=s.stat_fd(original);CHECK(before.nlink==1&&before.size==static_cast<int64_t>(src.size()));
  OK(s.call(B_fsync,{original}),0);
  s.renameat(draft,"new.note",archive,"moving.note");
  CHECK(root.absent("drafts/new.note"));root.verify("archive/moving.note",src);
  auto moved=s.stat("/archive/moving.note");CHECK(moved.ino==before.ino&&moved.mode==before.mode&&moved.nlink==1);
  same_stat(moved,root.stat("archive/moving.note"));s.position(original,src.size());s.pread(original,64,0,src);
  auto old=s.openat(archive,"final.note",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_,0640);s.write(old,prior);
  const auto old_info=s.stat_fd(old);CHECK(old_info.ino!=before.ino);
  s.renameat(archive,"moving.note",archive,"final.note");CHECK(root.absent("archive/moving.note"));
  auto final=s.stat("/archive/final.note");CHECK(final.ino==before.ino&&final.nlink==1&&final.mode==before.mode);
  root.verify("archive/final.note",src);same_stat(s.stat_fd(original),root.stat("archive/final.note"));
  // POSIX rename-over preserves an already opened old document until the
  // final reference is closed. Both inode lifetimes here are fixture-owned.
  const auto old_after=s.stat_fd(old);CHECK(old_after.ino==old_info.ino&&old_after.nlink==0);
  s.pread(old,64,0,prior);s.close(old);s.close(original);
  OK(s.call(B_fsync,{draft}),0);OK(s.call(B_fsync,{archive}),0);

  s.memory.text(Path,"/archive/final.note");s.memory.text(OtherPath,"/archive/copy.note");
  OK(s.call(B_link,{Path,OtherPath}),0);
  auto one=s.stat("/archive/final.note"),two=s.stat("/archive/copy.note");
  CHECK(one.ino==two.ino&&one.ino==before.ino&&one.nlink==2&&two.nlink==2);
  same_stat(one,root.stat("archive/final.note"));same_stat(two,root.stat("archive/copy.note"));
  s.memory.text(Path,"final.note");OK(s.call(B_unlinkat,{archive,Path,0}),0);
  CHECK(root.absent("archive/final.note"));auto remaining=s.stat("/archive/copy.note");
  CHECK(remaining.ino==before.ino&&remaining.nlink==1&&remaining.mode==before.mode);root.verify("archive/copy.note",src);
  auto reopened=s.openat(archive,"copy.note",d::O_RDONLY_);same_stat(s.stat_fd(reopened),root.stat("archive/copy.note"));s.read(reopened,64,src);s.close(reopened);

  // Relative target in the same owned directory, not a path escape case.
  s.memory.text(Path,"copy.note");s.memory.text(OtherPath,"/archive/alias.note");OK(s.call(B_symlink,{Path,OtherPath}),0);
  auto link=s.stat("/archive/alias.note",false),follow=s.stat("/archive/alias.note",true);
  CHECK(S_ISLNK(link.mode)&&link.size==static_cast<int64_t>(std::string_view("copy.note").size())&&follow.ino==remaining.ino);
  same_stat(link,root.stat("archive/alias.note"));same_stat(follow,root.stat("archive/copy.note"));
  s.memory.text(Path,"/archive/alias.note");s.memory.prepare(64);OK(s.call(B_readlink,{Path,Data,64}),std::string_view("copy.note").size());
  CHECK(s.memory.matches(Data,bytes("copy.note"))&&s.memory.filled(Data+9,64-9));s.memory.guards(64);
  auto via_link=s.openat(archive,"alias.note",d::O_RDONLY_);s.read(via_link,64,src);s.close(via_link);
  s.unlink("/archive/alias.note");CHECK(root.absent("archive/alias.note"));root.verify("archive/copy.note",src);
  s.unlink("/archive/copy.note");CHECK(root.absent("archive/copy.note"));
  const auto newer=bytes("a recreated label\n");auto replacement=s.openat(archive,"copy.note",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_,0600);
  s.write(replacement,newer);same_stat(s.stat_fd(replacement),root.stat("archive/copy.note"));OK(s.call(B_fsync,{replacement}),0);s.close(replacement);
  root.verify("archive/copy.note",newer);OK(s.call(B_fsync,{archive}),0);s.close(draft);s.close(archive);
}
void ordinary_refusal(Service& s,Root& root){
  if(::geteuid()==0){std::puts("SKIP host ordinary permissions fixture under uid 0");return;}
  auto fd=s.open("/locked.note",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_,0600);const auto value=bytes("readonly label");s.write(fd,value);s.close(fd);
  // Simple host-mode restriction on a self-owned document; no symlinks or
  // alternate resolution, no privilege changes or attempts to override it.
  CHECK(::fchmodat(root.fd.get(),"locked.note",0444,0)==0);
  s.memory.text(Path,"/locked.note");ERR(s.call(B_open,{Path,d::O_WRONLY_,0}),d::EACCES_);root.verify("locked.note",value);
  fd=s.open("/locked.note",d::O_RDONLY_);s.read(fd,32,value);s.close(fd);
  s.mkdir("/sealed-alcove");CHECK(::fchmodat(root.fd.get(),"sealed-alcove",0500,0)==0);
  s.memory.text(Path,"/sealed-alcove/new.note");ERR(s.call(B_open,{Path,d::O_RDWR_|d::O_CREAT_|d::O_EXCL_,0600}),d::EACCES_);
  CHECK(root.absent("sealed-alcove/new.note"));
  // Restore this fixture directory's mode for normal removal/teardown only.
  CHECK(::fchmodat(root.fd.get(),"sealed-alcove",0700,0)==0);s.memory.text(Path,"/sealed-alcove");OK(s.call(B_rmdir,{Path}),0);
  std::puts("Ordinary owned nonroot read-only mode checks passed");
}
int main(){
  try{{Root root;Service service(root);service.mkdir("/drafts");service.mkdir("/archive");
    normal_document(service,root);sparse_resize(service,root);rename_links(service,root);ordinary_refusal(service,root);}
    std::printf("Operational PASS %u ordinary checks, compatibility comparisons=%u differences=%u\n",assertions,compat_checks,compat_diffs);
    return compat_diffs?2:0;
  }catch(const Failure&){std::fprintf(stderr,"Ordinary document acceptance failed after %u checks\n",assertions);return 1;}
}
