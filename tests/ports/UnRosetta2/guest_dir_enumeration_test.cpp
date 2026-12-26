// SPDX-License-Identifier: GPL-3.0-or-later
// Ordinary enumeration of a self-created fictional exhibit collection. No
// host/Apple system files, service definitions, real guest execution, path
// escape, or deliberately malformed/unauthorized requests are involved.
#include "upstream/bsd/guest_service.h"
#include "upstream/bsd/guest_vfs.h"
#include "upstream/bsd/file_abi.h"
#include "gen/trap_names.inc"
#include "darwin.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <map>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace a=cider::api;
namespace b=cider::upstream::bsd;
namespace abi=cider::upstream::bsd_abi;
namespace d=idroid::darwin;
using namespace idroid::gen;
using P=a::MemoryProtection;
constexpr uint64_t Base=0x54000000, Block=4096;
constexpr uint64_t Path=Base+128, Attr=Base+Block-12, Position=Base+64, Output=Base+2*Block-37;
constexpr size_t Cap=8192, Guard=24, Documents=1020, Total=1024;
constexpr uint8_t Sentinel=0x63;
constexpr uint32_t Common=abi::kReturned|abi::kAttrName|0x8u|0x400u|0x20000u|0x2000000u;
constexpr uint32_t FileSize=2;
constexpr b::AttrList Request{5,0,Common,0,0,FileSize,0};
unsigned checks=0;
struct Failure:std::exception{};
void check(bool ok,const char* what,int line){++checks;if(!ok){std::fprintf(stderr,"FAIL line %d: %s\n",line,what);throw Failure{};}}
#define CHECK(x) check((x),#x,__LINE__)
void expect(b::Result r,uint64_t value,const char* what,int line){++checks;if(r.err||r.v0!=value||r.v1){
  std::fprintf(stderr,"FAIL line %d: %s ordinary result errno=%d value=%llu expected=%llu\n",line,what,r.err,
    static_cast<unsigned long long>(r.v0),static_cast<unsigned long long>(value));throw Failure{};}}
#define OK(x,v) expect((x),(v),#x,__LINE__)

struct Memory {
  std::array<std::array<uint8_t,Block>,6> blocks{};
  static a::GuestSpan resolve(const void* opaque,uint64_t addr,size_t n,P access){
    const auto* self=static_cast<const Memory*>(opaque);
    if(addr<Base||addr-Base>=6*Block||(access!=P::read&&access!=P::write))return {};
    size_t off=static_cast<size_t>(addr-Base);
    return {const_cast<uint8_t*>(self->blocks[off/Block].data())+off%Block,std::min(n,Block-off%Block)};
  }
  a::GuestMemoryView view()const{return {this,resolve};}
  template<class Fn> void chunks(uint64_t addr,size_t n,Fn f){
    CHECK(addr>=Base&&addr-Base<=6*Block&&n<=6*Block-(addr-Base));
    size_t off=addr-Base,done=0;
    while(done<n){size_t take=std::min(n-done,Block-off%Block);f(blocks[off/Block].data()+off%Block,take,done);off+=take;done+=take;}
  }
  void put(uint64_t addr,const void* data,size_t n){chunks(addr,n,[&](auto* p,size_t size,size_t off){std::memcpy(p,static_cast<const uint8_t*>(data)+off,size);});}
  template<class T> void put(uint64_t addr,const T& value){put(addr,&value,sizeof(value));}
  void text(std::string_view s){put(Path,s.data(),s.size());const char nul=0;put(Path+s.size(),nul);}
  void fill(uint64_t addr,size_t n,uint8_t value=Sentinel){chunks(addr,n,[&](auto* p,size_t size,size_t){std::fill_n(p,size,value);});}
  bool untouched(uint64_t addr,size_t n){bool ok=true;chunks(addr,n,[&](auto* p,size_t size,size_t){ok&=std::all_of(p,p+size,[](uint8_t x){return x==Sentinel;});});return ok;}
  template<class T> T get(uint64_t addr){T value{};chunks(addr,sizeof(value),[&](auto* p,size_t n,size_t off){std::memcpy(reinterpret_cast<uint8_t*>(&value)+off,p,n);});return value;}
  std::array<uint8_t,Cap> output(){std::array<uint8_t,Cap> out{};chunks(Output,Cap,[&](auto* p,size_t n,size_t off){std::memcpy(out.data()+off,p,n);});return out;}
  void clear_output(){fill(Output-Guard,Cap+2*Guard);}
  void check_output(size_t written){CHECK(written<=Cap&&untouched(Output-Guard,Guard)&&untouched(Output+written,Cap-written+Guard));}
};
struct Meta {uint64_t ino;uint32_t mode;int64_t size,mtime_sec,mtime_ns;};
Meta metadata(const struct stat& st){return {st.st_ino,static_cast<uint32_t>(st.st_mode)&0177777,st.st_size,st.st_mtim.tv_sec,st.st_mtim.tv_nsec};}
using Expected=std::map<std::string,Meta>;
std::string docname(size_t i){char name[32];std::snprintf(name,sizeof(name),"exhibit-%04zu.note",i);return name;}
uint8_t dtype(const Meta& m){if(S_ISDIR(m.mode))return DT_DIR;if(S_ISLNK(m.mode))return DT_LNK;CHECK(S_ISREG(m.mode));return DT_REG;}
uint32_t vtype(const Meta& m){if(S_ISDIR(m.mode))return 2;if(S_ISLNK(m.mode))return 5;CHECK(S_ISREG(m.mode));return 1;}

struct Root {
  std::string top;
  b::OwnedFd root,collection;
  std::set<std::string> names;
  Root(){char dname[]="/tmp/cider-collection-enum-XXXXXX";const char* p=::mkdtemp(dname);CHECK(p);top=p;
    try {
      CHECK(::mkdir((top+"/root").c_str(),0700)==0);
      root.reset(::open((top+"/root").c_str(),O_PATH|O_DIRECTORY|O_CLOEXEC));CHECK(root.get()>=0);
      CHECK(::mkdirat(root.get(),"collection",0700)==0);
      collection.reset(::openat(root.get(),"collection",O_RDONLY|O_DIRECTORY|O_CLOEXEC));CHECK(collection.get()>=0);
      for(size_t i=0;i<Documents;++i)create(docname(i),i);
      for(const char* n:{"alcove-one","alcove-two","alcove-six"}){CHECK(::mkdirat(collection.get(),n,0700)==0);names.insert(n);}
      const auto target=docname(0);CHECK(::symlinkat(target.c_str(),collection.get(),"mirror-one")==0);names.insert("mirror-one");
      CHECK(names.size()==Total);
    }catch(...){cleanup();throw;}
  }
  void cleanup()noexcept{collection.reset();root.reset();std::error_code err;std::filesystem::remove_all(top,err);if(err)std::fprintf(stderr,"Fixture cleanup failed\n");}
  ~Root(){cleanup();}
  void create(const std::string& name,size_t variant) {
    b::OwnedFd file(::openat(collection.get(),name.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600));CHECK(file.get()>=0);
    const std::string content="Fictional gallery label "+std::to_string(variant)+"\n"+std::string(variant%50,'x');
    size_t done=0;while(done<content.size()){const auto n=::write(file.get(),content.data()+done,content.size()-done);CHECK(n>0);done+=static_cast<size_t>(n);}
    CHECK(::fchmod(file.get(),variant%2?0640:0600)==0);
    const timespec times[2]={{1700000000+static_cast<time_t>(variant),123456789},{1700000000+static_cast<time_t>(variant),234567890}};
    CHECK(::futimens(file.get(),times)==0);CHECK(names.insert(name).second);
  }
  void remove(const std::string& name){CHECK(names.contains(name));CHECK(::unlinkat(collection.get(),name.c_str(),0)==0);CHECK(names.erase(name)==1);}
  Expected snapshot()const {
    Expected result;
    for(const auto& name:names){struct stat st{};CHECK(::fstatat(collection.get(),name.c_str(),&st,AT_SYMLINK_NOFOLLOW)==0);
      result.emplace(name,metadata(st));}
    return result;
  }
  Meta directory(int fd)const{struct stat st{};CHECK(::fstat(fd,&st)==0&&S_ISDIR(st.st_mode));return metadata(st);}
};
struct Service {
  Memory memory;
  b::GuestService core;
  explicit Service(Root& root){std::string error;CHECK(core.init(root.root.get(),123,error));}
  b::Result call(uint64_t number,std::initializer_list<uint64_t> input) {
    std::array<uint64_t,8> args{};CHECK(input.size()<=args.size());std::copy(input.begin(),input.end(),args.begin());
    b::GuestBsdContext ctx{};ctx.memory=memory.view();return core.dispatch(ctx,number,args.data());
  }
  uint64_t fd(b::Result r){CHECK(!r.err&&r.v0>=3&&!r.v1);return r.v0;}
  uint64_t open(std::string_view name,uint32_t flags){memory.text(name);return fd(call(B_open,{Path,flags}));}
  uint64_t openat(uint64_t dir,std::string_view name,uint32_t flags){memory.text(name);return fd(call(B_openat,{dir,Path,flags,0}));}
  void close(uint64_t fd_value){OK(call(B_close,{fd_value}),0);}
  d::stat64_ stat_path(std::string_view name,bool follow){memory.text(name);memory.clear_output();
    OK(call(follow?B_stat64:B_lstat64,{Path,Output}),0);memory.check_output(sizeof(d::stat64_));return memory.get<d::stat64_>(Output);}
  d::stat64_ stat_at(uint64_t dir,std::string_view name,bool follow){memory.text(name);memory.clear_output();
    OK(call(B_fstatat64,{dir,Path,Output,follow?0u:static_cast<uint32_t>(d::AT_SYMLINK_NOFOLLOW_)}),0);
    memory.check_output(sizeof(d::stat64_));return memory.get<d::stat64_>(Output);}
  d::stat64_ stat_fd(uint64_t fd_value){memory.clear_output();OK(call(B_fstat64,{fd_value,Output}),0);
    memory.check_output(sizeof(d::stat64_));return memory.get<d::stat64_>(Output);}
};
using Bytes=std::span<const uint8_t>;
template<class T>T field(Bytes bytes,size_t off){CHECK(off<=bytes.size()&&sizeof(T)<=bytes.size()-off);T value{};std::memcpy(&value,bytes.data()+off,sizeof(T));return value;}
std::string text_ref(Bytes bytes,size_t off,size_t minimum){
  const int32_t delta=field<int32_t>(bytes,off);const uint32_t n=field<uint32_t>(bytes,off+4);
  CHECK(delta>=8&&static_cast<size_t>(delta)<=bytes.size()-off);
  const size_t target=off+static_cast<size_t>(delta);
  CHECK(target>=minimum&&target%4==0&&n>=2&&n<=bytes.size()-target&&bytes[target+n-1]==0);
  const auto* p=reinterpret_cast<const char*>(bytes.data()+target);
  CHECK(std::memchr(p,0,n-1)==nullptr);
  return std::string(p,n-1);
}
void same_stat(const d::stat64_& st,const Meta& expected){
  CHECK(st.ino==expected.ino&&st.mode==expected.mode&&st.size==expected.size);
  CHECK(st.mtime.sec==expected.mtime_sec&&st.mtime.nsec==expected.mtime_ns);
}
struct AttrEntry {std::string name;uint32_t type,mode;uint64_t ino;int64_t sec,ns;std::optional<uint64_t> size;};
AttrEntry parse_attr(Bytes record){
  CHECK(record.size()>=64&&field<uint32_t>(record,0)==record.size());
  CHECK(field<uint32_t>(record,4)==Common&&field<uint32_t>(record,8)==0&&field<uint32_t>(record,12)==0&&field<uint32_t>(record,20)==0);
  const uint32_t file=field<uint32_t>(record,16), type=field<uint32_t>(record,32);
  CHECK(file==(type==2?0u:FileSize));
  AttrEntry entry{text_ref(record,24,type==2?64:72),type,field<uint32_t>(record,52),field<uint64_t>(record,56),
                  field<int64_t>(record,36),field<int64_t>(record,44),std::nullopt};
  if(file)entry.size=field<uint64_t>(record,64);
  return entry;
}
void same_attr(const AttrEntry& actual,const Meta& expected){
  CHECK(actual.type==vtype(expected)&&actual.ino==expected.ino&&actual.mode==expected.mode);
  CHECK(actual.sec==expected.mtime_sec&&actual.ns==expected.mtime_ns);
  if(S_ISDIR(expected.mode)) CHECK(!actual.size);
  else CHECK(actual.size&&*actual.size==static_cast<uint64_t>(expected.size));
}
void known_names(const std::set<std::string>& seen,const Expected& expected){
  CHECK(seen.size()==expected.size());for(const auto& item:expected)CHECK(seen.contains(item.first));
}

struct ScanResult {size_t entries=0,batches=0;};
ScanResult scan_direntries(Service& s,uint64_t base_fd,std::string_view path,const Expected& expected,const Meta& self,const Meta& parent){
  const auto fd=s.openat(base_fd,path,d::O_RDONLY_|d::O_DIRECTORY_);
  std::set<std::string> names;
  bool dot=false,dotdot=false;ScanResult result{};
  for(;;){
    s.memory.clear_output();s.memory.put(Position,int64_t{-1});
    auto r=s.call(B_getdirentries64,{fd,Output,Cap,Position});CHECK(!r.err&&!r.v1&&r.v0<=Cap);
    const size_t written=static_cast<size_t>(r.v0);s.memory.check_output(written);
    CHECK(s.memory.get<int64_t>(Position)>=0);
    if(!written)break;
    CHECK(++result.batches<=Total+2);
    const auto data=s.memory.output();Bytes bytes(data.data(),written);
    size_t at=0;
    while(at<written){
      CHECK(written-at>=21);
      const auto ino=field<uint64_t>(bytes,at);
      const size_t reclen=field<uint16_t>(bytes,at+16),namelen=field<uint16_t>(bytes,at+18);
      CHECK(reclen>=24&&reclen%8==0&&reclen<=written-at&&namelen>0&&namelen+22<=reclen);
      CHECK(bytes[at+21+namelen]==0&&std::memchr(bytes.data()+at+21,0,namelen)==nullptr);
      const std::string name(reinterpret_cast<const char*>(bytes.data()+at+21),namelen);
      const auto type=bytes[at+20];
      if(name=="."){CHECK(!dot&&ino==self.ino&&type==DT_DIR);dot=true;}
      else if(name==".."){CHECK(!dotdot&&ino==parent.ino&&type==DT_DIR);dotdot=true;}
      else {auto it=expected.find(name);CHECK(it!=expected.end());CHECK(names.insert(name).second);
        CHECK(ino==it->second.ino&&type==dtype(it->second));++result.entries;}
      at+=reclen;
    }
    CHECK(at==written);
  }
  s.memory.clear_output();OK(s.call(B_getdirentries64,{fd,Output,Cap,Position}),0);s.memory.check_output(0);
  s.close(fd);CHECK(dot&&dotdot);known_names(names,expected);CHECK(result.entries==expected.size());return result;
}
ScanResult scan_bulk(Service& s,uint64_t base_fd,std::string_view path,const Expected& expected){
  const auto fd=s.openat(base_fd,path,d::O_RDONLY_|d::O_DIRECTORY_);
  std::set<std::string> names;ScanResult result{};
  s.memory.put(Attr,Request);
  for(;;){s.memory.clear_output();auto r=s.call(B_getattrlistbulk,{fd,Attr,Output,Cap,0});
    CHECK(!r.err&&!r.v1&&r.v0<=expected.size());
    if(!r.v0){s.memory.check_output(0);break;}
    CHECK(++result.batches<=Total+1);
    const auto data=s.memory.output();Bytes bytes(data);size_t at=0;
    for(uint64_t i=0;i<r.v0;++i){const size_t length=field<uint32_t>(bytes,at);
      CHECK(length>=64&&length%8==0&&length<=bytes.size()-at);
      auto actual=parse_attr(bytes.subspan(at,length));
      // Ordinary basename is one of our fixture labels, not an arbitrary path.
      auto it=expected.find(actual.name);CHECK(it!=expected.end()&&actual.name!="."&&actual.name!="..");
      CHECK(names.insert(actual.name).second);same_attr(actual,it->second);at+=length;++result.entries;}
    s.memory.check_output(at);
    CHECK(result.entries<=expected.size());
  }
  s.memory.clear_output();OK(s.call(B_getattrlistbulk,{fd,Attr,Output,Cap,0}),0);s.memory.check_output(0);
  s.close(fd);known_names(names,expected);CHECK(result.entries==expected.size());return result;
}
AttrEntry one_attr(Service& s,uint64_t code,std::initializer_list<uint64_t> args){
  s.memory.put(Attr,Request);s.memory.clear_output();OK(s.call(code,args),0);
  auto data=s.memory.output();Bytes bytes(data);const auto length=field<uint32_t>(bytes,0);
  CHECK(length<=Cap&&length>=64);s.memory.check_output(length);return parse_attr(bytes.first(length));
}
void stat_and_attr(Service& s,uint64_t root_fd,const Expected& expected){
  const auto col=s.openat(root_fd,"collection",d::O_RDONLY_|d::O_DIRECTORY_);
  // Cross-check every enumerated entry against its actual independent statat64.
  for(const auto& p:expected) same_stat(s.stat_at(col,p.first,false),p.second);
  for(size_t i:{size_t{0},size_t{17},size_t{511},size_t{1019}}){
    const auto name=docname(i),absolute="/collection/"+name;const auto& meta=expected.at(name);
    same_stat(s.stat_path(absolute,true),meta);same_stat(s.stat_path(absolute,false),meta);
    const auto file=s.openat(col,name,d::O_RDONLY_);same_stat(s.stat_fd(file),meta);
    auto fd_record=one_attr(s,B_fgetattrlist,{file,Attr,Output,Cap,0});CHECK(fd_record.name==name);same_attr(fd_record,meta);
    s.close(file);
    s.memory.text(absolute);auto path_record=one_attr(s,B_getattrlist,{Path,Attr,Output,Cap,0});
    CHECK(path_record.name==name);same_attr(path_record,meta);
    s.memory.text(name);auto at_record=one_attr(s,B_getattrlistat,{col,Path,Attr,Output,Cap,0});
    CHECK(at_record.name==name);same_attr(at_record,meta);
  }
  const std::string link="/collection/mirror-one";const auto& link_meta=expected.at("mirror-one");
  const auto& target=expected.at(docname(0));CHECK(S_ISLNK(link_meta.mode)&&S_ISREG(target.mode));
  same_stat(s.stat_path(link,false),link_meta);same_stat(s.stat_path(link,true),target);
  same_stat(s.stat_at(col,"mirror-one",false),link_meta);same_stat(s.stat_at(col,"mirror-one",true),target);
  s.memory.text(link);auto attr_link=one_attr(s,B_getattrlist,{Path,Attr,Output,Cap,1});
  CHECK(attr_link.name=="mirror-one");same_attr(attr_link,link_meta);
  s.memory.text(link);s.memory.clear_output();const auto name=docname(0);
  OK(s.call(B_readlink,{Path,Output,Cap}),name.size());
  auto data=s.memory.output();CHECK(std::memcmp(data.data(),name.data(),name.size())==0);s.memory.check_output(name.size());
  s.close(col);
}
void perf(Service& s,uint64_t root_fd,const Expected& expected,const Meta& self,const Meta& parent){
  // One warmup per normal path, then five complete valid scans. Includes
  // ordinary open/close, staging and fixture decode/checking. No fsync.
  scan_direntries(s,root_fd,"collection",expected,self,parent);scan_bulk(s,root_fd,"collection",expected);
  using Clock=std::chrono::steady_clock;std::array<double,5> readdir{},bulk{};
  for(size_t i=0;i<readdir.size();++i){
    auto start=Clock::now();auto result=scan_direntries(s,root_fd,"collection",expected,self,parent);
    readdir[i]=std::chrono::duration<double,std::milli>(Clock::now()-start).count();
    start=Clock::now();auto bresult=scan_bulk(s,root_fd,"collection",expected);
    bulk[i]=std::chrono::duration<double,std::milli>(Clock::now()-start).count();
    CHECK(result.entries==Total&&bresult.entries==Total&&result.batches>1&&bresult.batches>1);
    std::printf("scan %zu: getdirentries64 %zu records in %zu batches %.3f ms; bulk %zu records in %zu batches %.3f ms\n",
      i+1,result.entries,result.batches,readdir[i],bresult.entries,bresult.batches,bulk[i]);
  }
  std::sort(readdir.begin(),readdir.end());std::sort(bulk.begin(),bulk.end());
  std::printf("cached medians (5x): getdirentries64 %.3f ms; getattrlistbulk %.3f ms\n",readdir[2],bulk[2]);
}
int main(){
  try {
    {Root root;Service service(root);const auto root_fd=service.open("/",d::O_RDONLY_|d::O_DIRECTORY_);
     const auto expected=root.snapshot();const auto parent=root.directory(root.root.get());
     CHECK(expected.size()==Total);perf(service,root_fd,expected,root.directory(root.collection.get()),parent);
     stat_and_attr(service,root_fd,expected);
     const Expected empty;
     scan_direntries(service,root_fd,"collection/alcove-one",empty,expected.at("alcove-one"),root.directory(root.collection.get()));
     scan_bulk(service,root_fd,"collection/alcove-one",empty);
     // Between scans the fixture itself removes/recreates its own exhibit;
     // reopen each directory and compare fresh host fixture metadata, not an
     // assumption that inode numbers cannot be reused by the filesystem.
     const auto removed=docname(10),replacement=docname(Documents);
     root.remove(removed);root.create(replacement,4000);
     auto changed=root.snapshot();CHECK(changed.size()==Total&&!changed.contains(removed)&&changed.contains(replacement));
     scan_direntries(service,root_fd,"collection",changed,root.directory(root.collection.get()),parent);scan_bulk(service,root_fd,"collection",changed);
     root.remove(replacement);root.create(removed,5001);
     changed=root.snapshot();CHECK(changed.size()==Total&&changed.contains(removed)&&!changed.contains(replacement));
     CHECK(changed.at(removed).mtime_sec!=expected.at(removed).mtime_sec);
     scan_direntries(service,root_fd,"collection",changed,root.directory(root.collection.get()),parent);scan_bulk(service,root_fd,"collection",changed);
     const auto col=service.openat(root_fd,"collection",d::O_RDONLY_|d::O_DIRECTORY_);
     same_stat(service.stat_at(col,removed,false),changed.at(removed));service.close(col);service.close(root_fd);}
    std::printf("PASS %u ordinary checks: 1024 fictional entries exactly once, metadata, dots/empty, owned deletion/recreation and cached scans\n",checks);
    return 0;
  }catch(const Failure&){std::fprintf(stderr,"Ordinary directory acceptance failed after %u checks\n",checks);return 1;}
}
