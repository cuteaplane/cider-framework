// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/exec/spawn_actions.h"
#include "darwin.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <limits>
#include <map>
#include <string_view>

using namespace cider::unrosetta2::spawn;
namespace d = idroid::darwin;

#define CHECK(expr) do { if (!(expr)) { \
  std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return false; \
} } while (false)

namespace {
constexpr uint64_t Base = 0x1'0000'0000ull, Page = 16384;
constexpr uint64_t Desc = Base + Page - 80, Attr = Base + 2*Page - 120;
constexpr uint64_t Files = Base + 3*Page - 500;
constexpr size_t DescSize = 144, AttrSize = 248, Record = 1040, Header = 8;

struct Memory {
  std::vector<uint8_t> bytes = std::vector<uint8_t>(5 * Page);
  std::vector<bool> readable = std::vector<bool>(5 * Page, true);
  size_t reads = 0;

  GuestRead reader() {
    return [this](uint64_t addr, void* dst, size_t n) {
      ++reads;
      if (addr < Base || addr - Base > bytes.size() ||
          n > bytes.size() - (addr - Base)) return false;
      const size_t off = static_cast<size_t>(addr - Base);
      for (size_t i = 0; i < n; ++i)
        if (!readable[off + i]) return false;
      std::memcpy(dst, bytes.data() + off, n);
      return true;
    };
  }

  void put(uint64_t addr, uint64_t value, size_t n) {
    for (size_t i = 0; i < n; ++i) bytes.at(addr - Base + i) = (value >> (8*i)) & 0xff;
  }
  void pair(size_t index, uint64_t size, uint64_t address) {
    put(Desc + index*16, size, 8);
    put(Desc + index*16 + 8, address, 8);
  }
  void fill(uint64_t addr, size_t n, uint8_t value) {
    std::fill_n(bytes.begin() + (addr - Base), n, value);
  }
  void path(uint64_t addr, std::string_view value) {
    fill(addr, 1024, 0);
    std::copy(value.begin(), value.end(), bytes.begin() + (addr - Base));
  }
  void deny(uint64_t addr) { readable.at(addr - Base) = false; }
  uint64_t action(size_t i) { return Files + Header + i*Record; }
  void file_count(int32_t alloc, int32_t count) {
    put(Files, static_cast<uint32_t>(alloc), 4);
    put(Files+4, static_cast<uint32_t>(count), 4);
  }
  void default_attr() {
    pair(0, AttrSize, Attr);
    // Known libsyscall defaults rather than assuming an all-zero handle.
    put(Attr+56, 1, 8);
    for (size_t offset : {68u,72u,76u,112u,116u,120u,124u})
      put(Attr + offset, UINT32_MAX, 4);
    // Padding is not a meaningful setting. It may be nonzero.
    put(Attr+107, 0x83, 1);
  }

  static Memory valid() {
    Memory m;
    m.default_attr();
    m.pair(1, Header + 5*Record, Files);
    m.file_count(8, 5);  // allocated capacity may exceed used count
    m.put(Attr, 0x2 | 0x4 | 0x8, 2);
    m.put(Attr+12, 77, 4);
    m.put(Attr+4, 1u << 14, 4);
    m.put(Attr+8, (1u << 8) | (1u << 16) | (1u << 2), 4);

    m.put(m.action(0), 5, 4);
    m.path(m.action(0)+8, "/work");
    m.put(m.action(1), 0, 4);
    m.put(m.action(1)+4, 5, 4);
    m.put(m.action(1)+8, d::O_WRONLY_ | d::O_CREAT_ | d::O_TRUNC_, 4);
    m.put(m.action(1)+12, 0640, 2);
    m.path(m.action(1)+14, "out.txt");
    m.put(m.action(2), 2, 4);
    m.put(m.action(2)+4, 5, 4);
    m.put(m.action(2)+8, 1, 4);
    m.put(m.action(3), 1, 4);
    m.put(m.action(3)+4, 5, 4);
    m.put(m.action(4), 3, 4);
    m.put(m.action(4)+4, 1, 4);
    return m;
  }
};

bool same(const Plan& a, const Plan& b) {
  if (a.requested_platform != b.requested_platform) return false;
  if (a.attrs.pgroup != b.attrs.pgroup || a.attrs.sigdefault != b.attrs.sigdefault ||
      a.attrs.sigmask != b.attrs.sigmask || a.attrs.cloexec_default != b.attrs.cloexec_default ||
      a.actions.size() != b.actions.size()) return false;
  for (size_t i=0; i<a.actions.size(); ++i) {
    const auto& x=a.actions[i]; const auto& y=b.actions[i];
    if (x.kind!=y.kind || x.fd!=y.fd || x.new_fd!=y.new_fd || x.flags!=y.flags ||
        x.mode!=y.mode || x.path!=y.path) return false;
  }
  return true;
}
Plan sentinel() {
  Plan p;
  p.requested_platform = 6;
  p.attrs.pgroup = 13;
  FileAction a;
  a.kind=FileActionKind::Inherit;
  a.fd=7;
  p.actions.push_back(a);
  return p;
}
bool rejects(Memory& m, int expected, uint64_t address=Desc) {
  Plan p=sentinel();
  const auto original=p;
  const auto before=m.bytes;
  const int error=parse(m.reader(), address, p);
  if (error!=expected) {
    std::fprintf(stderr,"expected errno %d, got %d\n",expected,error);
    return false;
  }
  CHECK(same(p,original) && m.bytes==before);
  return true;
}

bool descriptors() {
  {
    Memory m;
    Plan plan;
    m.pair(0, 256, Attr);
    m.pair(2, 32, Files);
    m.put(Attr + 200, Files, 8);
    m.put(Files + 4, 1, 4);
    m.put(Files + 8, 3, 4);
    m.put(Files + 16, 0x6403, 4);
    CHECK(parse(m.reader(), Desc, plan) == 0);
    CHECK(plan.watch_ports == std::vector<uint32_t>{0x6403});
    CHECK(validate_apply(plan, {}) == d::ENOTSUP_);
    m.put(Files + 4, 2, 4);
    CHECK(parse(m.reader(), Desc, plan) == d::EINVAL_);
    m.put(Files + 4, 1, 4);
    m.put(Files + 8, 0, 4);  // PSPA_SPECIAL with no valid selector
    CHECK(parse(m.reader(), Desc, plan) == d::EINVAL_);
    CHECK(plan.watch_ports == std::vector<uint32_t>{0x6403});
    m.put(Files + 28, 4, 4);  // TASK_BOOTSTRAP_PORT
    CHECK(parse(m.reader(), Desc, plan) == 0);
    CHECK(plan.watch_ports.empty() && plan.special_ports.size() == 1);
    CHECK(plan.special_ports[0].which == 4 && plan.special_ports[0].name == 0x6403);
    m.pair(2, 56, Files);  // only one action for two records
    CHECK(parse(m.reader(), Desc, plan) == d::EINVAL_);
    CHECK(plan.special_ports.size() == 1 && plan.special_ports[0].name == 0x6403);
  }
  {
    Memory m;
    Plan plan;
    m.pair(2, 8 + 3 * 24, Files);
    m.put(Files, 4, 4);
    m.put(Files + 4, 3, 4);
    for (size_t i = 0; i < 4; ++i) {
      m.put(Files + 8 + i * 24, 4, 4);  // PSPA_REGISTERED_PORTS
      m.put(Files + 16 + i * 24, 0x6403 + i, 4);
    }
    CHECK(parse(m.reader(), Desc, plan) == 0);
    const std::vector<uint32_t> ports{0x6403, 0x6404, 0x6405};
    CHECK(plan.registered_ports == ports);
    m.pair(2, 8 + 4 * 24, Files);
    m.put(Files + 4, 4, 4);
    CHECK(parse(m.reader(), Desc, plan) == d::EINVAL_);
    CHECK(plan.registered_ports == ports);
  }
  {
    Memory m;
    Plan plan;
    m.pair(0, 256, Attr);
    m.pair(4, 48, Files);
    m.put(Attr + 216, Files, 8);
    m.put(Attr + 64, 0x8001, 2);
    m.put(Attr + 68, 210, 4);
    m.put(Files, 100, 8);
    m.put(Files + 24, 101, 8);
    CHECK(parse(m.reader(), Desc, plan) == 0);
    CHECK(plan.attrs.jetsam_flags == 0x8001 && plan.attrs.jetsam_priority == 210);
    CHECK(plan.attrs.coalitions && (*plan.attrs.coalitions)[1][0] == 101);
    m.put(Attr + 216, Files + 8, 8);
    CHECK(parse(m.reader(), Desc, plan) == d::EINVAL_);
    m.put(Attr + 216, Files, 8);
    m.put(Attr + 64, 0xffff, 2);
    CHECK(parse(m.reader(), Desc, plan) == d::ENOTSUP_);
  }
  {
    Memory m;
    Plan plan;
    m.pair(4, 48, Attr);
    m.put(Attr, 0x100000001ULL, 8);
    m.put(Attr + 24, 123, 8);
    m.put(Attr + 40, 7, 8);
    CHECK(parse(m.reader(), Desc, plan) == 0);
    CHECK(plan.attrs.coalitions && !plan.attrs.empty());
    CHECK(validate_apply(plan, {}) == d::ENOTSUP_);
    m.fill(Attr, 48, 0);
    CHECK((*plan.attrs.coalitions)[0][0] == 0x100000001ULL);
    CHECK((*plan.attrs.coalitions)[1][0] == 123 && (*plan.attrs.coalitions)[1][2] == 7);
    m.pair(4, 47, Attr);
    CHECK(parse(m.reader(), Desc, plan) == d::ENOTSUP_);
    m.pair(4, 48, Attr);
    m.deny(Attr + 47);
    CHECK(parse(m.reader(), Desc, plan) == d::EFAULT_);
    CHECK((*plan.attrs.coalitions)[1][0] == 123);
  }
  for (size_t size : {248u, 256u}) {
    Memory m;
    Plan plan;
    m.pair(0, size, Attr);
    m.pair(8, 128, Files);
    m.put(Attr + size - 8, Files, 8);  // psa_conclave_id
    m.path(Files, "com.apple.backboardd.conclave");
    CHECK(parse(m.reader(), Desc, plan) == 0);
    CHECK(plan.conclave == "com.apple.backboardd.conclave");
    m.put(Attr + size - 8, Files + 8, 8);
    CHECK(parse(m.reader(), Desc, plan) == d::EINVAL_);
    CHECK(plan.conclave == "com.apple.backboardd.conclave");
  }
  auto m=Memory::valid();
  Plan p=sentinel();
  const auto before=m.bytes;
  CHECK(parse(m.reader(),Desc,p)==0);
  CHECK(m.reads==3 && m.bytes==before);
  CHECK(p.actions.size()==5 && p.attrs.pgroup==77 &&
        p.attrs.sigdefault==(1u<<14) && p.attrs.sigmask==(1u<<2));
  CHECK(p.actions[0].kind==FileActionKind::Chdir && p.actions[0].path=="/work");
  CHECK(p.actions[1].kind==FileActionKind::Open && p.actions[1].fd==5 &&
        p.actions[1].mode==0640 && p.actions[1].path=="out.txt");
  CHECK(p.actions[2].kind==FileActionKind::Dup2 && p.actions[2].fd==5 &&
        p.actions[2].new_fd==1);
  CHECK(p.actions[3].kind==FileActionKind::Close && p.actions[3].fd==5);
  CHECK(p.actions[4].kind==FileActionKind::Inherit && p.actions[4].fd==1);
  // Snapshot ownership: subsequent guest storage changes cannot change plan.
  m.fill(Files, Header + 5*Record, 0);
  CHECK(p.actions[1].path=="out.txt" && p.actions[2].new_fd==1);
  CHECK(parse({},0,p)==0 && p.actions.empty() && p.attrs.empty());
  Memory empty;
  CHECK(parse(empty.reader(),Desc,p)==0 && p.actions.empty() && p.attrs.empty());
  empty.default_attr();
  CHECK(parse(empty.reader(),Desc,p)==0 && p.attrs.empty());
  return true;
}

bool launchd_setexec() {
  // macOS 27 xpcproxy: smd/securityd, logd and idroid-dns differ in
  // throttle timeout and QoS clamp. Relocate the two extension mirrors.
  constexpr uint64_t ports = Base + 0x1000, mac = Base + 0x2000;
  Memory m;
  m.default_attr();
  m.pair(0, 256, Attr);
  m.put(Attr, 0x4040, 2);
  m.put(Attr + 40, 0xfe, 8);
  m.put(Attr + 64, 0x8000, 2);
  m.put(Attr + 68, 30, 4);
  m.put(Attr + 107, 0, 1);
  m.put(Attr + 168, 1, 1);
  m.put(Attr + 200, ports, 8);
  m.put(Attr + 208, mac, 8);
  m.pair(1, Header + 3 * Record, Files);
  m.file_count(4, 3);
  for (int fd = 0; fd < 3; ++fd) {
    m.put(m.action(fd) + 4, fd, 4);
    m.put(m.action(fd) + 8, fd ? 0x20002 : 0x20000, 4);
    m.path(m.action(fd) + 14, "/dev/null");
  }
  m.pair(2, 32, ports);
  m.put(ports, 2, 4);
  m.put(ports + 4, 1, 4);
  m.put(ports + 16, 0x6403, 4);
  m.put(ports + 28, 4, 4);  // PSPA_SPECIAL, TASK_BOOTSTRAP_PORT
  m.pair(3, 152, mac);
  m.put(mac, 2, 4);
  m.put(mac + 4, 1, 4);
  std::copy_n("Sandbox", 8, m.bytes.begin() + (mac - Base + 8));

  struct Policy { uint32_t timeout; uint64_t clamp; };
  for (const Policy policy : {Policy{10, 0}, Policy{1, 0}, Policy{10, 1}}) {
    m.put(Attr + 80, policy.clamp, 8);
    m.put(Attr + 184, policy.timeout, 4);
    Plan plan;
    CHECK(parse(m.reader(), Desc, plan) == 0);
    CHECK(plan.attrs.setexec && plan.attrs.cloexec_default);
    CHECK(!plan.attrs.coalitions && plan.attrs.jetsam_flags == 0x8000 &&
          plan.attrs.jetsam_priority == 30);
    CHECK(plan.special_ports.size() == 1 && plan.special_ports[0].which == 4 &&
          plan.special_ports[0].name == 0x6403 && plan.sandbox_requested);
    CHECK(plan.actions.size() == 3);
    for (int fd = 0; fd < 3; ++fd) {
      const auto& action = plan.actions[fd];
      CHECK(action.kind == FileActionKind::Open && action.fd == fd &&
            action.flags == (fd ? 0x20002u : 0x20000u) && action.path == "/dev/null");
    }
  }
  for (uint32_t platform : {1u, 6u, 0u}) {
    m.put(Attr + 108, platform, 4);
    Plan plan = sentinel();
    CHECK(parse(m.reader(), Desc, plan) == 0);
    CHECK(plan.requested_platform == platform && plan.attrs.setexec);
  }
  for (uint32_t platform : {2u, 0x101u, 0x10006u, 0x80000000u, 0xffffffffu}) {
    m.put(Attr + 108, platform, 4);
    CHECK(rejects(m, d::ENOTSUP_));
  }
  m.put(Attr + 108, 0, 4);
  m.put(Attr + 208, mac + 8, 8);
  CHECK(rejects(m, d::EINVAL_));
  return true;
}

bool memory_faults() {
  auto m=Memory::valid();
  CHECK(rejects(m,d::EFAULT_,Base-1));
  CHECK(rejects(m,d::EFAULT_,UINT64_MAX-20));
  CHECK(rejects(m,d::EFAULT_,Base+5*Page-100));
  Plan empty;
  CHECK(parse({},0,empty)==0); // null descriptor needs no read callback
  // Invalid trailing byte matters even if that field would otherwise be zero.
  m.deny(Desc+DescSize-1);
  CHECK(rejects(m,d::EFAULT_));
  m=Memory::valid(); m.deny(Attr+AttrSize-1);
  CHECK(rejects(m,d::EFAULT_));
  m=Memory::valid(); m.deny(Files+Header+5*Record-1);
  CHECK(rejects(m,d::EFAULT_));
  m=Memory::valid(); m.pair(1,Header+5*Record,UINT64_MAX-10);
  CHECK(rejects(m,d::EFAULT_));
  m=Memory::valid(); m.pair(1,Header+5*Record,0);
  CHECK(rejects(m,d::EFAULT_));
  m=Memory::valid(); m.pair(0,AttrSize,0);
  CHECK(rejects(m,d::EFAULT_));
  m=Memory::valid(); m.pair(0,0,Attr);
  CHECK(rejects(m,d::EINVAL_));
  m=Memory::valid(); m.pair(1,0,Files);
  CHECK(rejects(m,d::EINVAL_));
  return true;
}

bool action_validation() {
  auto m=Memory::valid();
  m.file_count(4, 5); CHECK(rejects(m,d::EINVAL_));
  m=Memory::valid(); m.file_count(8, -1); CHECK(rejects(m,d::EINVAL_));
  m=Memory::valid(); m.file_count(8, 4); CHECK(rejects(m,d::EINVAL_));
  m=Memory::valid(); m.file_count(-1, 5); CHECK(rejects(m,d::EINVAL_));
  m=Memory::valid(); m.pair(1,Header+5*Record-1,Files); CHECK(rejects(m,d::EINVAL_));
  m=Memory::valid(); m.pair(1,Header+257*Record,Files); CHECK(rejects(m,d::EINVAL_));
  m=Memory::valid(); m.pair(1,Header-1,Files); CHECK(rejects(m,d::EINVAL_));
  // Known unsupported actions vs unknown/malformed opcode.
  for (uint32_t opcode : {4u,6u,7u,UINT32_MAX}) {
    m=Memory::valid(); m.put(m.action(4),opcode,4);
    CHECK(rejects(m,opcode==4||opcode==6 ? d::ENOTSUP_ : d::EINVAL_));
  }
  m=Memory::valid(); m.put(m.action(1)+4,UINT32_MAX,4); CHECK(rejects(m,d::EBADF_));
  m=Memory::valid(); m.put(m.action(2)+8,512,4); CHECK(rejects(m,d::EBADF_));
  m=Memory::valid(); m.put(m.action(3)+4,512,4); CHECK(rejects(m,d::EBADF_));
  m=Memory::valid(); m.put(m.action(1)+8,3,4); CHECK(rejects(m,d::EINVAL_));
  m=Memory::valid(); m.put(m.action(1)+8,d::O_ASYNC_,4); CHECK(rejects(m,d::ENOTSUP_));
  for (uint32_t lock : {d::O_SHLOCK_, d::O_EXLOCK_}) {
    m=Memory::valid(); m.put(m.action(1)+8,d::O_WRONLY_|d::O_CREAT_|lock,4);
    Plan locked;
    CHECK(parse(m.reader(),Desc,locked)==0);
    CHECK(locked.actions[1].flags==(d::O_WRONLY_|d::O_CREAT_|lock));
  }
  m=Memory::valid(); m.put(m.action(1)+12,04640,2); CHECK(rejects(m,d::ENOTSUP_));
  m=Memory::valid(); m.fill(m.action(1)+14,1024,'x'); CHECK(rejects(m,d::ENAMETOOLONG_));
  m=Memory::valid(); m.fill(m.action(0)+8,1024,'x'); CHECK(rejects(m,d::ENAMETOOLONG_));
  m=Memory::valid(); m.path(m.action(1)+14,""); CHECK(rejects(m,d::ENOENT_));
  m=Memory::valid(); m.path(m.action(0)+8,""); CHECK(rejects(m,d::ENOENT_));
  m=Memory::valid(); m.path(m.action(1)+14,std::string(1023,'a'));
  Plan p;
  CHECK(parse(m.reader(),Desc,p)==0 && p.actions[1].path.size()==1023);
  return true;
}

bool attr_validation() {
  auto m=Memory::valid();
  m.pair(0,16,Attr); CHECK(rejects(m,d::ENOTSUP_));
  m=Memory::valid(); m.pair(0,15,Attr); CHECK(rejects(m,d::EINVAL_));
  m=Memory::valid(); m.pair(0,256,Attr);
  { Plan p; CHECK(parse(m.reader(),Desc,p)==0); }
  for (uint16_t flags : {0x1,0x80,0x400,0x8000}) {
    m=Memory::valid(); m.put(Attr,flags,2);
    CHECK(rejects(m,d::ENOTSUP_));
  }
  m=Memory::valid(); m.put(Attr,0x40,2);
  { Plan p; CHECK(parse(m.reader(),Desc,p)==0 && p.attrs.setexec && !p.attrs.empty()); }
  m=Memory::valid(); m.put(Attr,0x4000,2);
  { Plan p; CHECK(parse(m.reader(),Desc,p)==0 && p.attrs.cloexec_default); }
  m=Memory::valid(); m.put(Attr+12,UINT32_MAX,4); CHECK(rejects(m,d::EINVAL_));
  // Short port, MAC policy, persona and conclave blocks have known shapes.
  constexpr int short_errors[] = {d::EINVAL_, d::EINVAL_, d::ENOTSUP_, d::ERANGE_,
                                  d::ENOTSUP_, d::ENOTSUP_, d::EINVAL_};
  for (size_t i=2;i<9;++i) {
    m=Memory::valid(); m.pair(i,8,Files);
    CHECK(rejects(m,short_errors[i-2]));
  }
  // Unsupported fields are rejected even if the prefix flags are supported.
  for (size_t offset : {16u,32u,40u,64u,96u,104u,108u,128u,
                        132u,170u,180u,188u,240u}) {
    m=Memory::valid(); m.put(Attr+offset,1,1); CHECK(rejects(m,d::ENOTSUP_));
  }
  m=Memory::valid(); m.put(Attr+36,0x800,4); CHECK(rejects(m,d::ENOTSUP_));
  m=Memory::valid(); m.put(Attr+148,0x10,4); CHECK(rejects(m,d::ENOTSUP_));
  m=Memory::valid(); m.put(Attr+168,2,1); CHECK(rejects(m,d::ENOTSUP_));
  m=Memory::valid(); m.pair(0,256,Attr); m.put(Attr+248,1,1);
  CHECK(rejects(m,d::ENOTSUP_));
  m=Memory::valid(); m.put(Attr+36,0x400,4);
  { Plan p; CHECK(parse(m.reader(),Desc,p)==0); }
  m=Memory::valid(); m.put(Attr+148,3,4);
  { Plan p; CHECK(parse(m.reader(),Desc,p)==0); }
  m=Memory::valid(); m.put(Attr+168,1,1);
  { Plan p; CHECK(parse(m.reader(),Desc,p)==0); }
  m=Memory::valid(); m.put(Attr,0,2);
  Plan p;
  CHECK(parse(m.reader(),Desc,p)==0 && p.attrs.empty()); // inactive fields ignored
  m=Memory::valid(); m.put(Attr+12,0,4);
  CHECK(parse(m.reader(),Desc,p)==0 && p.attrs.pgroup && *p.attrs.pgroup==0);
  return true;
}

struct Child {
  std::string cwd="/";
  std::map<int32_t,std::string> fds{{0,"stdin"},{1,"stdout"},{2,"stderr"}};
  std::vector<std::string> steps;
  Attributes attrs;
  int execute(const FileAction& a) {
    switch (a.kind) {
      case FileActionKind::Chdir:
        steps.push_back("chdir:" + a.path); cwd=a.path; break;
      case FileActionKind::Open:
        steps.push_back("open:" + cwd + "/" + a.path);
        if (a.flags!=(d::O_WRONLY_|d::O_CREAT_|d::O_TRUNC_) || a.mode!=0640)
          return d::EINVAL_;
        fds[a.fd]=cwd+"/"+a.path; break;
      case FileActionKind::Dup2:
        steps.push_back("dup2"); if (!fds.count(a.fd)) return d::EBADF_;
        fds[a.new_fd]=fds.at(a.fd); break;
      case FileActionKind::Close:
        steps.push_back("close"); if (!fds.erase(a.fd)) return d::EBADF_; break;
      case FileActionKind::Inherit:
        steps.push_back("inherit"); if (!fds.count(a.fd)) return d::EBADF_; break;
    }
    return 0;
  }
};

bool application() {
  auto m=Memory::valid();
  Plan p;
  CHECK(parse(m.reader(),Desc,p)==0);
  const Child parent;
  Child child=parent;
  ApplyHooks hooks;
  hooks.file_action=[&](const FileAction& a){ return child.execute(a); };
  CHECK(validate_apply(p,hooks)==d::ENOTSUP_ && apply(p,hooks)==d::ENOTSUP_);
  CHECK(child.steps.empty()); // missing attr callback cannot partially execute
  hooks.attributes=[&](const Attributes& a){ child.steps.push_back("attrs"); child.attrs=a; return 0; };
  CHECK(validate_apply(p,hooks)==0 && child.steps.empty());
  auto invalid=p; invalid.actions.back().fd=-1;
  CHECK(apply(invalid,hooks)==d::EBADF_ && child.steps.empty());
  CHECK(apply(p,hooks)==0);
  const std::vector<std::string> expected{"chdir:/work","open:/work/out.txt","dup2","close","inherit","attrs"};
  CHECK(child.steps==expected && child.fds.at(1)=="/work/out.txt" &&
        !child.fds.count(5) && child.attrs.pgroup==77);
  CHECK(parent.fds.at(1)=="stdout" && parent.cwd=="/" && parent.steps.empty());
  child=parent;
  hooks.file_action=[&](const FileAction& a) {
    if (a.kind==FileActionKind::Open) {
      child.steps.push_back("denied open"); return (int)d::EROFS_;
    }
    return child.execute(a);
  };
  CHECK(apply(p,hooks)==d::EROFS_);
  CHECK(child.steps.size()==2 && child.steps[1]=="denied open" && child.attrs.empty());
  CHECK(parent.fds.at(1)=="stdout" && parent.cwd=="/");
  // Caller discards this failed, unpublished child; applying cannot undo
  // an authorized private-overlay write made by another callback.
  child=parent;
  CHECK(apply(Plan{},ApplyHooks{})==0);
  return true;
}
}  // namespace

int main() {
  if (!descriptors() || !launchd_setexec() || !memory_faults() ||
      !action_validation() || !attr_validation() || !application()) return 1;
  std::puts("posix_spawn_actions: 6 groups PASS (wire snapshots, launchd setexec, faults, action/attribute validation, ordered isolated apply)");
}
