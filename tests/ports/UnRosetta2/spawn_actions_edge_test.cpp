// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/exec/spawn_actions.h"
#include "darwin.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <map>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace cider::unrosetta2::spawn;
namespace d = idroid::darwin;

namespace {
constexpr uint64_t Base = 0x1'0000'0000ull;
constexpr size_t Page = 16384;
constexpr size_t MemorySize = 20 * Page;  // covers descriptor, attrs, and 256 file actions
constexpr uint64_t Desc = Base + 0x100;
constexpr uint64_t Attr = Base + 0x1000;
constexpr uint64_t Files = Base + 0x3000;
constexpr uint64_t End = Base + MemorySize;
constexpr size_t DescSize = 144, AttrSize = 248, AttrSize27 = 256;
constexpr size_t Header = 8, Record = 1040, PathMax = 1024;
constexpr size_t MaxActions = 256;
constexpr uint16_t SetPgroup = 0x2, SetSigDefault = 0x4, SetSigMask = 0x8;
constexpr uint16_t SetExec = 0x40, CloexecDefault = 0x4000;
constexpr int FdLimit = 512;

int g_checks = 0;
int g_failures = 0;

void expect_int(int line, int got, int expected, const char* what) {
  ++g_checks;
  if (got != expected) {
    ++g_failures;
    std::fprintf(stderr, "line %d: %s: expected errno %d, got %d\n", line, what, expected, got);
  }
}

#define CHECK(expr) do { ++g_checks; if (!(expr)) { \
  ++g_failures; std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr); \
} } while (false)

struct Memory {
  std::vector<uint8_t> bytes = std::vector<uint8_t>(MemorySize, 0);
  std::vector<bool> readable = std::vector<bool>(MemorySize, true);
  size_t reads = 0;
  size_t bytes_read = 0;

  GuestRead reader() {
    return [this](uint64_t address, void* out, size_t size) {
      ++reads;
      if (address < Base) return false;
      const uint64_t rel = address - Base;
      if (rel > bytes.size() || size > bytes.size() - static_cast<size_t>(rel)) return false;
      const size_t offset = static_cast<size_t>(rel);
      for (size_t i = 0; i < size; ++i)
        if (!readable[offset + i]) return false;
      std::memcpy(out, bytes.data() + offset, size);
      bytes_read += size;
      return true;
    };
  }

  void put(uint64_t address, uint64_t value, size_t n) {
    for (size_t i = 0; i < n; ++i)
      bytes.at(static_cast<size_t>(address - Base) + i) =
          static_cast<uint8_t>((value >> (8 * i)) & 0xffu);
  }
  void put16(uint64_t address, uint16_t value) { put(address, value, 2); }
  void put32(uint64_t address, uint32_t value) { put(address, value, 4); }
  void put64(uint64_t address, uint64_t value) { put(address, value, 8); }

  void pair(size_t index, uint64_t size, uint64_t address, uint64_t desc = Desc) {
    put(desc + index * 16, size, 8);
    put(desc + index * 16 + 8, address, 8);
  }
  void fill(uint64_t address, size_t n, uint8_t value) {
    std::fill_n(bytes.begin() + static_cast<ptrdiff_t>(address - Base), n, value);
  }
  void path(uint64_t address, std::string_view value) {
    fill(address, PathMax, 0);
    std::copy(value.begin(), value.end(),
              bytes.begin() + static_cast<ptrdiff_t>(address - Base));
  }
  void deny(uint64_t address) { readable.at(static_cast<size_t>(address - Base)) = false; }

  uint64_t action(size_t index, uint64_t files = Files) const {
    return files + Header + index * Record;
  }
  void file_count(int32_t alloc, int32_t count, uint64_t files = Files) {
    put(files, static_cast<uint32_t>(alloc), 4);
    put(files + 4, static_cast<uint32_t>(count), 4);
  }

  void default_attr(uint64_t attr = Attr, size_t attr_size = AttrSize) {
    pair(0, attr_size, attr);
    // Launchd/libsyscall inert defaults accepted by the planner.
    put64(attr + 56, 1);
    for (size_t offset : {size_t(68), size_t(72), size_t(76), size_t(112),
                          size_t(116), size_t(120), size_t(124)})
      put32(attr + offset, 0xffffffffu);
    // Alignment byte common to both layouts before psa_platform.
    put(attr + 107, 0x83, 1);
  }

  static Memory valid() {
    Memory m;
    m.default_attr();
    m.pair(1, Header + 5 * Record, Files);
    m.file_count(8, 5);
    m.put16(Attr, static_cast<uint16_t>(SetPgroup | SetSigDefault | SetSigMask));
    m.put32(Attr + 12, 77);
    m.put32(Attr + 4, 1u << 14);
    m.put32(Attr + 8, (1u << 8) | (1u << 16) | (1u << 2));

    m.put(m.action(0), static_cast<uint32_t>(FileActionKind::Chdir), 4);
    m.path(m.action(0) + 8, "/work");
    m.put(m.action(1), static_cast<uint32_t>(FileActionKind::Open), 4);
    m.put(m.action(1) + 4, 5, 4);
    m.put(m.action(1) + 8,
          static_cast<uint32_t>(d::O_WRONLY_ | d::O_CREAT_ | d::O_TRUNC_), 4);
    m.put(m.action(1) + 12, 0640, 2);
    m.path(m.action(1) + 14, "out.txt");
    m.put(m.action(2), static_cast<uint32_t>(FileActionKind::Dup2), 4);
    m.put(m.action(2) + 4, 5, 4);
    m.put(m.action(2) + 8, 1, 4);
    m.put(m.action(3), static_cast<uint32_t>(FileActionKind::Close), 4);
    m.put(m.action(3) + 4, 5, 4);
    m.put(m.action(4), static_cast<uint32_t>(FileActionKind::Inherit), 4);
    m.put(m.action(4) + 4, 1, 4);
    return m;
  }
};

FileAction make_action(FileActionKind kind, int fd = -1, int new_fd = -1,
                       uint32_t flags = 0, uint16_t mode = 0, std::string path = {}) {
  FileAction action;
  action.kind = kind;
  action.fd = fd;
  action.new_fd = new_fd;
  action.flags = flags;
  action.mode = mode;
  action.path = std::move(path);
  return action;
}

void write_action(Memory& m, size_t index, const FileAction& action) {
  const uint64_t at = m.action(index);
  m.fill(at, Record, 0);
  m.put(at, static_cast<uint32_t>(action.kind), 4);
  switch (action.kind) {
    case FileActionKind::Open:
      m.put(at + 4, static_cast<uint32_t>(action.fd), 4);
      m.put32(at + 8, action.flags);
      m.put16(at + 12, action.mode);
      m.path(at + 14, action.path);
      break;
    case FileActionKind::Close:
      m.put(at + 4, static_cast<uint32_t>(action.fd), 4);
      break;
    case FileActionKind::Dup2:
      m.put(at + 4, static_cast<uint32_t>(action.fd), 4);
      m.put(at + 8, static_cast<uint32_t>(action.new_fd), 4);
      break;
    case FileActionKind::Inherit:
      m.put(at + 4, static_cast<uint32_t>(action.fd), 4);
      break;
    case FileActionKind::Chdir:
      m.path(at + 8, action.path);
      break;
    default:
      break;
  }
}

Memory make_wire(const std::vector<FileAction>& actions) {
  Memory m;
  m.default_attr();
  m.pair(1, Header + actions.size() * Record, Files);
  m.file_count(static_cast<int32_t>(actions.size()), static_cast<int32_t>(actions.size()));
  for (size_t i = 0; i < actions.size(); ++i) write_action(m, i, actions[i]);
  return m;
}

bool same(const Plan& a, const Plan& b) {
  if (a.attrs.pgroup != b.attrs.pgroup || a.attrs.sigdefault != b.attrs.sigdefault ||
      a.attrs.start_suspended != b.attrs.start_suspended || a.attrs.setexec != b.attrs.setexec ||
      a.attrs.sigmask != b.attrs.sigmask ||
      a.attrs.cloexec_default != b.attrs.cloexec_default ||
      a.actions.size() != b.actions.size())
    return false;
  for (size_t i = 0; i < a.actions.size(); ++i) {
    const auto& x = a.actions[i];
    const auto& y = b.actions[i];
    if (x.kind != y.kind || x.fd != y.fd || x.new_fd != y.new_fd ||
        x.flags != y.flags || x.mode != y.mode || x.path != y.path)
      return false;
  }
  return true;
}

Plan sentinel() {
  Plan p;
  p.attrs.pgroup = 13;
  p.actions.push_back(make_action(FileActionKind::Inherit, 7));
  return p;
}

bool parses_at(int line, Memory& m, Plan& p, uint64_t address = Desc) {
  const int err = parse(m.reader(), address, p);
  expect_int(line, err, 0, "parse");
  return err == 0;
}
#define PARSES(m, p) parses_at(__LINE__, (m), (p))
#define PARSES_AT(m, p, addr) parses_at(__LINE__, (m), (p), (addr))

void rejects_image(int line, Memory& m, int expected, uint64_t address = Desc) {
  Plan p = sentinel();
  const Plan original = p;
  const auto bytes_before = m.bytes;
  const int err = parse(m.reader(), address, p);
  expect_int(line, err, expected, "parse rejection");
  ++g_checks;
  if (!same(p, original) || m.bytes != bytes_before) {
    ++g_failures;
    std::fprintf(stderr, "line %d: rejected parse changed plan or guest bytes\n", line);
  }
}
#define REJECTS(m, expected) rejects_image(__LINE__, (m), (expected))
#define REJECTS_AT(m, expected, addr) rejects_image(__LINE__, (m), (expected), (addr))

std::string join_path(const std::string& cwd, const std::string& path) {
  if (!path.empty() && path.front() == '/') return path;
  if (cwd == "/") return "/" + path;
  if (!cwd.empty() && cwd.back() == '/') return cwd + path;
  return cwd + "/" + path;
}

struct Child {
  struct Slot {
    std::string name;
    bool cloexec = false;
  };
  std::string cwd = "/";
  std::map<int, Slot> fds;
  std::map<int, bool> keep;
  std::vector<std::string> steps;
  std::vector<std::map<int, bool>> history;
  Attributes attrs;
  bool attrs_called = false;

  static Child standard() {
    Child c;
    c.fds[0] = Slot{"stdin", false};
    c.fds[1] = Slot{"stdout", false};
    c.fds[2] = Slot{"stderr", false};
    return c;
  }

  std::map<int, bool> snapshot() const {
    std::map<int, bool> state;
    for (const auto& [fd, slot] : fds) state[fd] = slot.cloexec;
    return state;
  }

  int execute(const FileAction& action) {
    switch (action.kind) {
      case FileActionKind::Chdir:
        steps.push_back("chdir:" + action.path);
        cwd = action.path;
        break;
      case FileActionKind::Open:
        steps.push_back("open:" + std::to_string(action.fd) + ":" +
                        join_path(cwd, action.path));
        if (action.fd < 0 || action.fd >= FdLimit) return d::EBADF_;
        fds[action.fd] = Slot{join_path(cwd, action.path),
                              (action.flags & static_cast<uint32_t>(d::O_CLOEXEC_)) != 0};
        keep[action.fd] = true;
        break;
      case FileActionKind::Close:
        steps.push_back("close:" + std::to_string(action.fd));
        if (fds.erase(action.fd) == 0) return d::EBADF_;
        keep[action.fd] = false;
        break;
      case FileActionKind::Dup2: {
        steps.push_back("dup2:" + std::to_string(action.fd) + "->" +
                        std::to_string(action.new_fd));
        if (action.fd < 0 || action.fd >= FdLimit || action.new_fd < 0 ||
            action.new_fd >= FdLimit)
          return d::EBADF_;
        auto it = fds.find(action.fd);
        if (it == fds.end()) return d::EBADF_;
        if (action.fd != action.new_fd) {
          Slot copy = it->second;
          copy.cloexec = false;  // dup2 placement into a new fd is inheritable
          fds[action.new_fd] = std::move(copy);
        }
        keep[action.new_fd] = true;
        break;
      }
      case FileActionKind::Inherit: {
        steps.push_back("inherit:" + std::to_string(action.fd));
        auto it = fds.find(action.fd);
        if (it == fds.end()) return d::EBADF_;
        it->second.cloexec = false;
        keep[action.fd] = true;
        break;
      }
      default:
        steps.push_back("invalid");
        return d::EINVAL_;
    }
    history.push_back(snapshot());
    return 0;
  }
};

ApplyHooks child_hooks(Child& child) {
  ApplyHooks hooks;
  hooks.file_action = [&child](const FileAction& action) { return child.execute(action); };
  hooks.attributes = [&child](const Attributes& attrs) {
    child.steps.push_back("attrs");
    child.attrs_called = true;
    child.attrs = attrs;
    if (attrs.cloexec_default) {
      for (auto it = child.fds.begin(); it != child.fds.end();) {
        const auto kept = child.keep.find(it->first);
        const bool keep = kept != child.keep.end() && kept->second;
        if (keep)
          ++it;
        else
          it = child.fds.erase(it);
      }
    }
    child.history.push_back(child.snapshot());
    return 0;
  };
  return hooks;
}

bool attrs_256() {
  const int failed_before = g_failures;
  {
    auto m = Memory::valid();
    m.pair(0, AttrSize27, Attr);
    Plan p = sentinel();
    if (PARSES(m, p)) {
      CHECK(p.actions.size() == 5);
      CHECK(p.attrs.pgroup && *p.attrs.pgroup == 77);
      CHECK(p.attrs.sigdefault && *p.attrs.sigdefault == (1u << 14));
      CHECK(p.attrs.sigmask && *p.attrs.sigmask == (1u << 2));
      CHECK(!p.attrs.cloexec_default);
      CHECK(m.reads == 3);
      CHECK(m.bytes_read == DescSize + AttrSize27 + Header + 5 * Record);
    }
  }
  for (size_t offset = AttrSize; offset < AttrSize27; ++offset) {
    auto m = Memory::valid();
    m.pair(0, AttrSize27, Attr);
    m.put(Attr + offset, 0x5a, 1);
    REJECTS(m, d::ENOTSUP_);
  }
  {
    auto m = Memory::valid();
    m.pair(0, AttrSize27, Attr);
    m.put(Attr + 248, 0xffffffffffffffffull, 8);
    REJECTS(m, d::ENOTSUP_);
  }
  {
    // A 248-byte snapshot does not read or validate the 8-byte macOS 27 tail.
    auto m = Memory::valid();
    m.pair(0, AttrSize, Attr);
    m.put(Attr + AttrSize, 0xffffffffffffffffull, 8);
    m.deny(Attr + AttrSize);
    m.deny(Attr + AttrSize27 - 1);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.actions.size() == 5);
      CHECK(p.attrs.pgroup && *p.attrs.pgroup == 77);
    }
  }
  for (size_t offset : {size_t(248), size_t(255), size_t(247)}) {
    auto m = Memory::valid();
    m.pair(0, AttrSize27, Attr);
    m.deny(Attr + offset);
    REJECTS(m, d::EFAULT_);
  }
  {
    // Exact end-of-readable-memory boundary succeeds for 256 bytes.
    Memory m;
    m.pair(0, AttrSize27, End - AttrSize27);
    Plan p = sentinel();
    if (PARSES(m, p)) {
      CHECK(p.actions.empty());
      CHECK(p.attrs.empty());
      CHECK(m.reads == 2);
      CHECK(m.bytes_read == DescSize + AttrSize27);
    }
  }
  {
    // One byte short at the boundary fails with EFAULT.
    Memory m;
    m.pair(0, AttrSize27, End - (AttrSize27 - 1));
    REJECTS(m, d::EFAULT_);
  }
  return g_failures == failed_before;
}

bool cloexec_default() {
  const int failed_before = g_failures;
  {
    auto m = Memory::valid();
    m.put16(Attr, CloexecDefault);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.attrs.cloexec_default);
      CHECK(!p.attrs.pgroup && !p.attrs.sigdefault && !p.attrs.sigmask);
      CHECK(!p.attrs.empty());
      CHECK(p.actions.size() == 5);
    }
  }
  {
    auto m = Memory::valid();
    m.pair(0, AttrSize27, Attr);
    m.put16(Attr, CloexecDefault);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.attrs.cloexec_default);
      CHECK(p.actions.size() == 5);
    }
  }
  {
    auto m = Memory::valid();
    m.put16(Attr, static_cast<uint16_t>(SetPgroup | SetSigDefault | SetSigMask |
                                        CloexecDefault));
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.attrs.cloexec_default);
      CHECK(p.attrs.pgroup && *p.attrs.pgroup == 77);
      CHECK(p.attrs.sigdefault && *p.attrs.sigdefault == (1u << 14));
      CHECK(p.attrs.sigmask && *p.attrs.sigmask == (1u << 2));
    }
  }
  for (uint16_t flags : {SetExec, uint16_t(SetExec | CloexecDefault)}) {
    auto m = Memory::valid();
    m.put16(Attr, flags);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.attrs.setexec && !p.attrs.empty());
      CHECK(p.attrs.cloexec_default == bool(flags & CloexecDefault));
    }
  }
  for (uint16_t flags : {uint16_t(0x1), uint16_t(0x10), uint16_t(0x20),
                         uint16_t(0x80), uint16_t(0x100), uint16_t(0x200), uint16_t(0x400),
                         uint16_t(0x800), uint16_t(0x1000), uint16_t(0x2000),
                         uint16_t(0x8000), uint16_t(0x4001), uint16_t(0x4041),
                         uint16_t(0xc000), uint16_t(0xffff)}) {
    auto m = Memory::valid();
    m.put16(Attr, flags);
    REJECTS(m, d::ENOTSUP_);
  }

  CHECK(Attributes{}.empty());
  {
    Attributes attrs;
    attrs.pgroup = 0;
    CHECK(!attrs.empty());
  }
  {
    Attributes attrs;
    attrs.sigdefault = 0;
    CHECK(!attrs.empty());
  }
  {
    Attributes attrs;
    attrs.sigmask = 0;
    CHECK(!attrs.empty());
  }
  {
    Attributes attrs;
    attrs.cloexec_default = true;
    CHECK(!attrs.empty());
  }

  const Plan cloexec_only = [] {
    Plan p;
    p.attrs.cloexec_default = true;
    return p;
  }();
  {
    ApplyHooks none;
    expect_int(__LINE__, validate_apply(cloexec_only, none), d::ENOTSUP_, "validate_apply");
    expect_int(__LINE__, apply(cloexec_only, none), d::ENOTSUP_, "apply");
  }
  {
    int file_calls = 0;
    ApplyHooks file_only;
    file_only.file_action = [&](const FileAction&) {
      ++file_calls;
      return 0;
    };
    expect_int(__LINE__, validate_apply(cloexec_only, file_only), d::ENOTSUP_,
               "validate_apply");
    expect_int(__LINE__, apply(cloexec_only, file_only), d::ENOTSUP_, "apply");
    CHECK(file_calls == 0);
  }
  {
    Attributes seen;
    int attr_calls = 0;
    ApplyHooks attr_only;
    attr_only.attributes = [&](const Attributes& attrs) {
      seen = attrs;
      ++attr_calls;
      return 0;
    };
    expect_int(__LINE__, validate_apply(cloexec_only, attr_only), 0, "validate_apply");
    CHECK(attr_calls == 0);
    expect_int(__LINE__, apply(cloexec_only, attr_only), 0, "apply");
    CHECK(attr_calls == 1);
    CHECK(seen.cloexec_default && !seen.pgroup && !seen.sigdefault && !seen.sigmask);
  }
  {
    Plan combo;
    combo.attrs.cloexec_default = true;
    combo.actions.push_back(make_action(FileActionKind::Close, 2));
    std::vector<std::string> order;
    ApplyHooks hooks;
    hooks.file_action = [&](const FileAction&) {
      order.push_back("file");
      return 0;
    };
    hooks.attributes = [&](const Attributes&) {
      if (order.empty()) order.push_back("attrs-first");
      else order.push_back("attrs-last");
      return 0;
    };
    expect_int(__LINE__, validate_apply(combo, hooks), 0, "validate_apply");
    expect_int(__LINE__, apply(combo, hooks), 0, "apply");
    CHECK(order.size() == 2 && order[0] == "file" && order[1] == "attrs-last");
  }
  {
    int file_calls = 0;
    int attr_calls = 0;
    Plan actions_only;
    actions_only.actions.push_back(make_action(FileActionKind::Close, 2));
    ApplyHooks attr_only;
    attr_only.attributes = [&](const Attributes&) {
      ++attr_calls;
      return 0;
    };
    expect_int(__LINE__, validate_apply(actions_only, attr_only), d::ENOTSUP_,
               "validate_apply");
    expect_int(__LINE__, apply(actions_only, attr_only), d::ENOTSUP_, "apply");
    CHECK(file_calls == 0 && attr_calls == 0);
  }
  {
    Plan empty;
    empty.attrs.cloexec_default = false;
    CHECK(empty.attrs.empty());
    expect_int(__LINE__, validate_apply(empty, ApplyHooks{}), 0, "validate_apply");
    expect_int(__LINE__, apply(empty, ApplyHooks{}), 0, "apply");
  }
  return g_failures == failed_before;
}

bool field_ranges() {
  const int failed_before = g_failures;
  for (uint32_t value : {0u, 1u, 0x100u, 0x200u, 0x300u, 0x400u, 0x500u, 0x600u, 0x700u}) {
    auto m = Memory::valid();
    m.put32(Attr + 36, value);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.actions.size() == 5);
      CHECK(p.attrs.pgroup && *p.attrs.pgroup == 77);
    }
  }
  for (uint32_t value : {0x701u, 0x800u, 0xfffu, 0x1000u, 0x10000000u,
                         0x80000000u, 0xffffffffu}) {
    auto m = Memory::valid();
    m.put32(Attr + 36, value);
    REJECTS(m, d::ENOTSUP_);
  }
  {
    // apptype range is checked even when no active attr flags request it.
    auto m = Memory::valid();
    m.put16(Attr, 0);
    m.put32(Attr + 36, 0x800u);
    REJECTS(m, d::ENOTSUP_);
  }
  for (uint8_t value : {uint8_t(0), uint8_t(1)}) {
    auto m = Memory::valid();
    m.put(Attr + 168, value, 1);
    Plan p;
    PARSES(m, p);
  }
  for (uint8_t value : {uint8_t(2), uint8_t(3), uint8_t(0x80), uint8_t(0xfe), uint8_t(0xff)}) {
    auto m = Memory::valid();
    m.put(Attr + 168, value, 1);
    REJECTS(m, d::ENOTSUP_);
  }
  {
    // Byte 169 is alignment padding next to uint8 launch_type.
    auto m = Memory::valid();
    m.put16(Attr + 168, 0xff00);
    Plan p;
    PARSES(m, p);
  }
  {
    auto m = Memory::valid();
    m.put16(Attr + 168, 0xff01);
    Plan p;
    PARSES(m, p);
  }
  for (uint32_t value : {0u, 1u, 0xeu, 0xfu}) {
    auto m = Memory::valid();
    m.put32(Attr + 148, value);
    Plan p;
    PARSES(m, p);
  }
  for (uint32_t value : {0x10u, 0x11u, 0x80000000u, 0xffffffffu}) {
    auto m = Memory::valid();
    m.put32(Attr + 148, value);
    REJECTS(m, d::ENOTSUP_);
  }
  for (uint64_t clamp : {0ull, 1ull, 2ull, 3ull}) {
    auto m = Memory::valid();
    m.put64(Attr + 80, clamp);
    m.put32(Attr + 148, 1);
    m.put64(Attr + 160, 1000000);  // crash deadline
    m.put32(Attr + 172, 1);  // recent crash count
    m.put32(Attr + 176, 10);  // throttle timeout
    Plan p;
    if (PARSES(m, p)) CHECK(p.attrs.pgroup == 77 && p.actions.size() == 5);
  }
  for (size_t size : {AttrSize, AttrSize27}) {
    Memory m;
    m.default_attr(Attr, size);
    const size_t crash_count = size == AttrSize ? 172 : 180;
    m.put32(Attr + crash_count, 2);
    m.put32(Attr + crash_count + 4, 10);
    m.put64(Attr + 40, 0xfe);
    Plan p;
    if (PARSES(m, p)) CHECK(p.attrs.empty());
    m.put64(Attr + 48, 1);
    REJECTS(m, d::ENOTSUP_);
    m.put64(Attr + 48, 0);
    for (uint64_t percent : {1ull, 0xffull, 0x1000000feull}) {
      m.put64(Attr + 40, percent);
      REJECTS(m, d::ENOTSUP_);
    }
    m.put64(Attr + 40, 0);
    for (uint16_t jetsam : {0x8000, 0x8001}) {
      m.put16(Attr + 64, jetsam);
      for (int32_t priority : {-2, -1, 0, 30, 210}) {
        m.put32(Attr + 68, static_cast<uint32_t>(priority));
        if (!PARSES(m, p)) continue;
        CHECK(!p.attrs.empty() && !p.attrs.coalitions);
        CHECK(apply(p, {}) == d::ENOTSUP_);
        Attributes applied;
        ApplyHooks hooks;
        hooks.attributes = [&](const Attributes& attrs) { applied = attrs; return 0; };
        CHECK(apply(p, hooks) == 0);
        CHECK(applied.jetsam_flags == jetsam && applied.jetsam_priority == priority);
      }
      for (int32_t priority : {-3, 211, INT32_MAX}) {
        m.put32(Attr + 68, static_cast<uint32_t>(priority));
        REJECTS(m, d::EINVAL_);
      }
    }
    m.put32(Attr + 68, 30);
    for (uint16_t jetsam : {0x1, 0x8002, 0x8004, 0x8008, 0xffff}) {
      m.put16(Attr + 64, jetsam);
      REJECTS(m, d::ENOTSUP_);
    }
    m.put16(Attr + 64, 0x8000);
    for (size_t offset : {72u, 76u}) {
      m.put32(Attr + offset, 64);
      REJECTS(m, d::ENOTSUP_);
      m.put32(Attr + offset, UINT32_MAX);
    }
  }
  for (uint64_t clamp : {4ull, 0x100000000ull, ~0ull}) {
    auto m = Memory::valid();
    m.put64(Attr + 80, clamp);
    REJECTS(m, d::ENOTSUP_);
  }
  // 26B131 xpcproxy -> desktop application. No executable name is needed
  // to select the ABI. Keep validation of the adjacent limits and mirrors.
  {
    constexpr auto ports = Attr + 0x200, policy = Attr + 0x300;
    Memory m;
    m.default_attr(Attr, AttrSize27);
    m.put16(Attr, 0x40c2);
    m.put64(Attr + 40, 0xfe);
    m.put16(Attr + 64, 0x8000);
    m.put32(Attr + 68, 30);
    m.put32(Attr + 88, 2);
    m.put32(Attr + 108, 1);
    m.put32(Attr + 128, 5);
    m.put32(Attr + 152, 6);
    m.put(Attr + 168, 3, 1);
    m.put32(Attr + 184, 0x7fffffff);
    m.put64(Attr + 200, ports);
    m.put64(Attr + 208, policy);
    m.pair(1, Header + 3 * Record, Files);
    m.file_count(4, 3);
    for (int fd = 0; fd < 3; ++fd)
      write_action(m, fd, make_action(FileActionKind::Open, fd, -1,
                                      fd ? 0x20002 : 0x20000, 0, "/dev/null"));
    m.pair(2, 56, ports);
    m.put32(ports, 2);
    m.put32(ports + 4, 2);
    m.put32(ports + 8, 2);
    m.put32(ports + 16, 0x6403);
    m.put32(ports + 32, 3);
    m.put32(ports + 40, 0x6503);
    m.pair(3, 296, policy);
    m.put32(policy, 2);
    m.put32(policy + 4, 2);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.attrs.start_suspended && p.attrs.setexec && p.attrs.cloexec_default);
      CHECK(p.attrs.pgroup == 0 && p.requested_platform == 1 && p.actions.size() == 3);
      CHECK(p.attrs.jetsam_priority == 30 && p.audit_ports.size() == 1 && p.watch_ports.size() == 1);
    }
    for (size_t offset : {128u, 132u, 136u, 140u, 144u, 152u, 168u, 172u, 176u}) {
      auto bad = m;
      bad.put(Attr + offset, 0xff, 1);
      REJECTS(bad, d::ENOTSUP_);
    }
    m.put32(Attr + 128, 1);
    REJECTS(m, d::ENOTSUP_);
    m.put32(Attr + 152, 0);
    m.put16(Attr, 0x40);
    if (PARSES(m, p)) CHECK(!p.attrs.start_suspended);
    m.put16(Attr, 0x80);
    REJECTS(m, d::ENOTSUP_);
  }
  // launchd -> xpcproxy for UI processes: PRIO_DARWIN_ROLE_UI is a
  // scheduling hint adjacent to, but independent of, the thread limit.
  {
    constexpr uint64_t ports = Attr + 0x200, coalition = Attr + 0x300;
    Memory m;
    m.default_attr(Attr, AttrSize27);
    m.put16(Attr, CloexecDefault | SetSigDefault | SetSigMask);
    m.put32(Attr + 4, UINT32_MAX);
    m.put32(Attr + 36, 0x100);
    m.put16(Attr + 64, 0x8001);
    m.put32(Attr + 68, 210);
    m.put32(Attr + 88, 2);
    m.put(Attr + 168, 1, 1);
    m.put64(Attr + 200, ports);
    m.put64(Attr + 216, coalition);
    m.pair(1, Header + 3 * Record, Files);
    m.file_count(4, 3);
    for (int fd = 0; fd < 3; ++fd)
      write_action(m, fd, make_action(FileActionKind::Open, fd, -1, fd, 0, "/dev/console"));
    m.pair(4, 48, coalition);
    m.put64(coalition, 100);
    m.put64(coalition + 24, 101);
    m.put32(ports, 4);
    for (uint32_t count : {1u, 3u}) {
      m.pair(2, 8 + 24 * count, ports);
      m.put32(ports + 4, count);
      for (uint32_t i = 0; i < count; ++i) {
        m.put32(ports + 8 + i * 24, 3);  // PSPA_IMP_WATCHPORTS
        m.put32(ports + 16 + i * 24, 0x6403 + i);
      }
      Plan p;
      if (PARSES(m, p)) {
        CHECK(p.attrs.sigdefault == UINT32_MAX && p.attrs.sigmask == 0);
        CHECK(p.attrs.cloexec_default && !p.attrs.setexec && p.actions.size() == 3);
        CHECK(p.attrs.coalitions && (*p.attrs.coalitions)[1][0] == 101);
        CHECK(p.attrs.jetsam_flags == 0x8001 && p.attrs.jetsam_priority == 210);
        CHECK(p.watch_ports.size() == count && p.watch_ports.back() == 0x6402 + count);
      }
    }
    m.put32(Attr + 92, 1);
    REJECTS(m, d::ENOTSUP_);
  }
  for (uint32_t role : {0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u}) {
    auto m = Memory::valid();
    m.put32(Attr + 88, role);
    Plan p;
    PARSES(m, p);
  }
  for (uint32_t role : {8u, 0x100u, 0x80000000u, UINT32_MAX}) {
    auto m = Memory::valid();
    m.put32(Attr + 88, role);
    REJECTS(m, d::ENOTSUP_);
  }
  for (uint64_t value : {0ull, 1ull}) {
    auto m = Memory::valid();
    m.put64(Attr + 56, value);
    Plan p;
    PARSES(m, p);
  }
  for (uint64_t value : {2ull, 0x100000000ull, ~0ull}) {
    auto m = Memory::valid();
    m.put64(Attr + 56, value);
    REJECTS(m, d::ENOTSUP_);
  }
  {
    auto m = Memory::valid();
    m.put32(Attr + 32, 0);
    Plan p;
    PARSES(m, p);
  }
  for (uint32_t value : {1u, 0x80000000u, 0xffffffffu}) {
    auto m = Memory::valid();
    m.put32(Attr + 32, value);
    REJECTS(m, d::ENOTSUP_);
  }
  for (size_t offset : {size_t(68), size_t(72), size_t(76), size_t(112),
                        size_t(116), size_t(120), size_t(124)}) {
    for (uint32_t value : {0u, 0xffffffffu}) {
      auto m = Memory::valid();
      m.put32(Attr + offset, value);
      Plan p;
      PARSES(m, p);
    }
    for (uint32_t value : {1u, 0x80000000u, 0x7fffffffu}) {
      auto m = Memory::valid();
      m.put32(Attr + offset, value);
      REJECTS(m, d::ENOTSUP_);
    }
  }
  for (uint32_t value : {0u, 1u, 0x7fffffffu}) {
    auto m = Memory::valid();
    m.put16(Attr, SetPgroup);
    m.put32(Attr + 12, value);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.attrs.pgroup && static_cast<uint32_t>(*p.attrs.pgroup) == value);
    }
  }
  for (uint32_t value : {0xffffffffu, 0x80000000u}) {
    auto m = Memory::valid();
    m.put16(Attr, SetPgroup);
    m.put32(Attr + 12, value);
    REJECTS(m, d::EINVAL_);
  }
  {
    // Inactive pgroup bytes are not interpreted.
    auto m = Memory::valid();
    m.put16(Attr, 0);
    m.put32(Attr + 12, 0xffffffffu);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.attrs.empty());
      CHECK(p.actions.size() == 5);
    }
  }
  {
    auto m = Memory::valid();
    m.put16(Attr, SetSigMask);
    m.put32(Attr + 8, (1u << 8) | (1u << 16));
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.attrs.sigmask && *p.attrs.sigmask == 0);
      CHECK(!p.attrs.empty());
      CHECK(!p.attrs.pgroup && !p.attrs.sigdefault);
    }
  }
  {
    auto m = Memory::valid();
    m.put16(Attr, SetSigMask);
    m.put32(Attr + 8, 0);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.attrs.sigmask && *p.attrs.sigmask == 0);
      CHECK(!p.attrs.empty());
    }
  }
  {
    auto m = Memory::valid();
    m.put16(Attr, SetSigDefault);
    m.put32(Attr + 4, 0);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.attrs.sigdefault && *p.attrs.sigdefault == 0);
      CHECK(!p.attrs.empty());
    }
  }
  return g_failures == failed_before;
}

bool alignment_padding() {
  const int failed_before = g_failures;
  // +106 is padding only on the 248-byte ABI. On macOS 27 it controls CSM.
  {
    auto m = Memory::valid();
    m.put16(Attr + 106, 0x8371);
    Plan p;
    PARSES(m, p);
  }
  // macOS 27: alignment before task security (+172) and crash count (+180).
  for (size_t offset : {2u, 3u, 66u, 67u, 107u, 156u, 157u, 158u, 159u,
                        169u, 170u, 171u, 177u, 178u, 179u}) {
    auto m = Memory::valid();
    m.pair(0, AttrSize27, Attr);
    m.put(Attr + offset, 0xec, 1);
    Plan p;
    const int err = parse(m.reader(), Desc, p);
    ++g_checks;
    if (err != 0) {
      ++g_failures;
      std::fprintf(stderr,
                   "line %d: nonzero alignment padding attr+%zu rejected (errno %d)\n",
                   __LINE__, offset, err);
    } else {
      CHECK(p.actions.size() == 5);
      CHECK(p.attrs.pgroup && *p.attrs.pgroup == 77);
    }
  }
  {
    auto m = Memory::valid();
    m.pair(0, AttrSize27, Attr);
    for (size_t offset : {2u, 3u, 107u, 169u, 170u, 171u, 177u, 178u, 179u}) {
      m.put(Attr + offset, 0xec, 1);
    }
    for (size_t offset : {size_t(66), size_t(67), size_t(156), size_t(157),
                          size_t(158), size_t(159)}) {
      m.put(Attr + offset, 0xb7, 1);
    }
    Plan p;
    const int err = parse(m.reader(), Desc, p);
    ++g_checks;
    if (err != 0) {
      ++g_failures;
      std::fprintf(stderr,
                   "line %d: combined nonzero alignment padding rejected (errno %d)\n",
                   __LINE__, err);
    } else {
      CHECK(p.attrs.pgroup && *p.attrs.pgroup == 77);
      CHECK(p.actions.size() == 5);
    }
  }
  // Struct-tail padding of _psfa_action records is inert.
  {
    auto m = Memory::valid();
    m.fill(m.action(1) + 1038, 2, 0xaa);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.actions[1].kind == FileActionKind::Open);
      CHECK(p.actions[1].path == "out.txt");
      CHECK(p.actions[1].mode == 0640);
    }
  }
  {
    auto m = Memory::valid();
    m.fill(m.action(0) + 1032, 8, 0xaa);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.actions[0].kind == FileActionKind::Chdir);
      CHECK(p.actions[0].path == "/work");
    }
  }
  {
    auto m = Memory::valid();
    m.fill(m.action(3) + 8, Record - 8, 0xff);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.actions[3].kind == FileActionKind::Close);
      CHECK(p.actions[3].fd == 5);
    }
  }
  {
    auto m = Memory::valid();
    m.fill(m.action(2) + 12, Record - 12, 0xff);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.actions[2].kind == FileActionKind::Dup2);
      CHECK(p.actions[2].fd == 5 && p.actions[2].new_fd == 1);
    }
  }
  {
    auto m = Memory::valid();
    m.fill(m.action(4) + 8, Record - 8, 0xff);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.actions[4].kind == FileActionKind::Inherit);
      CHECK(p.actions[4].fd == 1);
    }
  }
  // Meaningful unsupported fields and reserved regions must still be zero.
  // Offsets 66..67 and 156..159 are padding, so they are intentionally absent.
  const std::array<std::pair<size_t, size_t>, 13> zero_regions{{
      {16, 16}, {32, 4}, {40, 16}, {64, 2}, {92, 4}, {96, 8},
      {104, 2}, {108, 4}, {128, 20}, {152, 4}, {170, 2}, {180, 12},
      {192, 56},
  }};
  for (const auto& [start, length] : zero_regions) {
    for (size_t offset = start; offset < start + length; ++offset) {
      auto m = Memory::valid();
      m.put(Attr + offset, 1, 1);
      REJECTS(m, d::ENOTSUP_);
    }
  }
  // CSM, task security, sanitizers, resource limits and all seven unmatched
  // extension mirrors must still be rejected in the larger layout.
  for (size_t offset : {106u, 172u, 173u, 174u, 175u, 176u}) {
    auto m = Memory::valid();
    m.pair(0, AttrSize27, Attr);
    m.put(Attr + offset, 1, 1);
    REJECTS(m, d::ENOTSUP_);
  }
  for (size_t offset = 188; offset < AttrSize27; ++offset) {
    auto m = Memory::valid();
    m.pair(0, AttrSize27, Attr);
    m.put(Attr + offset, 1, 1);
    REJECTS(m, d::ENOTSUP_);
  }
  return g_failures == failed_before;
}

bool descriptor_lengths_and_faults() {
  const int failed_before = g_failures;
  for (uint64_t length = 1; length < 16; ++length) {
    auto m = Memory::valid();
    m.pair(0, length, Attr);
    REJECTS(m, d::EINVAL_);
  }
  for (uint64_t length = 16; length < AttrSize; ++length) {
    auto m = Memory::valid();
    m.pair(0, length, Attr);
    REJECTS(m, d::ENOTSUP_);
  }
  for (uint64_t length = AttrSize + 1; length < AttrSize27; ++length) {
    auto m = Memory::valid();
    m.pair(0, length, Attr);
    REJECTS(m, d::ENOTSUP_);
  }
  for (uint64_t length : {uint64_t(257), uint64_t(258), uint64_t(272), uint64_t(512),
                          uint64_t(1024)}) {
    auto m = Memory::valid();
    m.pair(0, length, Attr);
    REJECTS(m, d::ENOTSUP_);
  }
  {
    auto m = Memory::valid();
    m.pair(0, AttrSize, Attr);
    Plan p;
    PARSES(m, p);
  }
  {
    auto m = Memory::valid();
    m.pair(0, AttrSize27, Attr);
    Plan p;
    PARSES(m, p);
  }
  {
    auto m = Memory::valid();
    m.pair(0, 0, Attr);
    REJECTS(m, d::EINVAL_);
  }
  {
    auto m = Memory::valid();
    m.pair(0, 0, 0);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.actions.size() == 5);
      CHECK(p.attrs.empty());
    }
  }
  {
    auto m = Memory::valid();
    m.pair(0, std::numeric_limits<uint64_t>::max() - 1, 1);
    REJECTS(m, d::ENOTSUP_);
  }
  {
    auto m = Memory::valid();
    m.pair(0, std::numeric_limits<uint64_t>::max(), 1);
    REJECTS(m, d::EFAULT_);
  }
  {
    auto m = Memory::valid();
    Plan p;
    if (PARSES_AT(m, p, 0)) {
      CHECK(m.reads == 0);
      CHECK(p.actions.empty() && p.attrs.empty());
    }
  }
  {
    Plan p;
    expect_int(__LINE__, parse({}, 0, p), 0, "null descriptor");
    CHECK(p.actions.empty() && p.attrs.empty());
    expect_int(__LINE__, parse({}, Desc, p), d::EFAULT_, "missing callback");
  }
  for (uint64_t address : {uint64_t(Base - 1), uint64_t(1), uint64_t(End - 143),
                           uint64_t(End - 142),
                           uint64_t(std::numeric_limits<uint64_t>::max() - 143),
                           std::numeric_limits<uint64_t>::max()}) {
    auto m = Memory::valid();
    REJECTS_AT(m, d::EFAULT_, address);
  }
  {
    Memory m;
    Plan p;
    if (PARSES_AT(m, p, End - DescSize)) {
      CHECK(m.reads == 1);
      CHECK(p.actions.empty() && p.attrs.empty());
    }
  }
  {
    auto m = Memory::valid();
    m.deny(Desc);
    REJECTS(m, d::EFAULT_);
  }
  {
    auto m = Memory::valid();
    m.deny(Desc + DescSize - 1);
    REJECTS(m, d::EFAULT_);
  }
  {
    auto m = Memory::valid();
    m.deny(Attr + AttrSize - 1);
    REJECTS(m, d::EFAULT_);
  }
  {
    auto m = Memory::valid();
    m.deny(Files + Header + 5 * Record - 1);
    REJECTS(m, d::EFAULT_);
  }
  for (size_t index = 0; index < 9; ++index) {
    auto m = Memory::valid();
    m.pair(index, 1, std::numeric_limits<uint64_t>::max());
    REJECTS(m, d::EFAULT_);
  }
  for (size_t index = 0; index < 9; ++index) {
    auto m = Memory::valid();
    m.pair(index, 0, 1);
    REJECTS(m, d::EINVAL_);
  }
  // Known malformed extension sizes are distinct from unsupported ones.
  constexpr int short_errors[] = {d::EINVAL_, d::EINVAL_, d::ENOTSUP_, d::ERANGE_,
                                  d::ENOTSUP_, d::ENOTSUP_, d::EINVAL_};
  for (size_t index = 2; index < 9; ++index) {
    auto m = Memory::valid();
    m.pair(index, 8, Files);
    REJECTS(m, short_errors[index - 2]);
  }
  {
    Memory m;
    m.pair(5, 88, Files);
    m.deny(Files + 87);
    REJECTS(m, d::EFAULT_);
  }
  for (size_t index = 2; index < 9; ++index) {
    auto m = Memory::valid();
    m.pair(index, 1, 0);
    REJECTS(m, d::EFAULT_);
  }
  return g_failures == failed_before;
}

bool malformed_file_blocks() {
  const int failed_before = g_failures;
  for (uint64_t size = 1; size < Header; ++size) {
    auto m = Memory::valid();
    m.pair(1, size, Files);
    REJECTS(m, d::EINVAL_);
  }
  {
    auto m = Memory::valid();
    m.pair(1, Header, Files);
    m.file_count(0, 0);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.actions.empty());
      CHECK(p.attrs.pgroup && *p.attrs.pgroup == 77);
    }
  }
  {
    auto m = Memory::valid();
    m.pair(1, Header, Files);
    m.file_count(std::numeric_limits<int32_t>::max(), 0);
    Plan p;
    if (PARSES(m, p)) CHECK(p.actions.empty());
  }
  for (int32_t alloc : {int32_t(-1), std::numeric_limits<int32_t>::min()}) {
    auto m = Memory::valid();
    m.pair(1, Header, Files);
    m.file_count(alloc, 0);
    REJECTS(m, d::EINVAL_);
  }
  {
    auto m = Memory::valid();
    m.pair(1, Header, Files);
    m.file_count(0, 1);
    REJECTS(m, d::EINVAL_);
  }
  {
    auto m = Memory::valid();
    m.pair(1, Header, Files);
    m.file_count(1, 1);
    REJECTS(m, d::EINVAL_);
  }
  {
    auto m = Memory::valid();
    m.pair(1, Header, Files);
    m.file_count(-1, -1);
    REJECTS(m, d::EINVAL_);
  }
  {
    auto m = Memory::valid();
    m.pair(1, Header, Files);
    m.file_count(std::numeric_limits<int32_t>::max(),
                 std::numeric_limits<int32_t>::max());
    REJECTS(m, d::EINVAL_);
  }
  for (uint64_t size : {uint64_t(Header + Record - 1), uint64_t(Header + Record + 1),
                        uint64_t(Header + 5 * Record - 1),
                        uint64_t(Header + 5 * Record + 1),
                        uint64_t(Header + MaxActions * Record - 1),
                        uint64_t(Header + MaxActions * Record + 1)}) {
    auto m = Memory::valid();
    m.pair(1, size, Files);
    REJECTS(m, d::EINVAL_);
  }
  {
    auto m = Memory::valid();
    m.pair(1, std::numeric_limits<uint64_t>::max() - 1, 1);
    REJECTS(m, d::EINVAL_);
  }
  {
    auto m = Memory::valid();
    m.pair(1, std::numeric_limits<uint64_t>::max(), 1);
    REJECTS(m, d::EFAULT_);
  }
  {
    Memory m = Memory::valid();
    const uint64_t size = Header + MaxActions * Record;
    m.pair(1, size, Files);
    m.file_count(static_cast<int32_t>(MaxActions), static_cast<int32_t>(MaxActions));
    for (size_t i = 0; i < MaxActions; ++i) {
      const uint64_t at = m.action(i);
      m.fill(at, Record, 0);
      m.put(at, static_cast<uint32_t>(FileActionKind::Close), 4);
      m.put(at + 4, static_cast<uint32_t>(i % static_cast<size_t>(FdLimit)), 4);
    }
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.actions.size() == MaxActions);
      CHECK(p.actions.front().kind == FileActionKind::Close && p.actions.front().fd == 0);
      CHECK(p.actions.back().kind == FileActionKind::Close &&
            p.actions.back().fd == static_cast<int>(MaxActions - 1));
    }
    // alloc may exceed used count, but never be smaller.
    m = Memory::valid();
    m.pair(1, size, Files);
    m.file_count(static_cast<int32_t>(MaxActions - 1), static_cast<int32_t>(MaxActions));
    REJECTS(m, d::EINVAL_);
    m = Memory::valid();
    m.pair(1, size, Files);
    m.file_count(static_cast<int32_t>(MaxActions), static_cast<int32_t>(MaxActions - 1));
    REJECTS(m, d::EINVAL_);
    m = Memory::valid();
    m.pair(1, size, Files);
    m.file_count(static_cast<int32_t>(MaxActions), 0);
    REJECTS(m, d::EINVAL_);
  }
  {
    // Block extends one byte beyond readable guest memory.
    auto m = Memory::valid();
    const uint64_t size = Header + 5 * Record;
    m.pair(1, size, End - size + 1);
    REJECTS(m, d::EFAULT_);
  }
  return g_failures == failed_before;
}

bool malformed_actions() {
  const int failed_before = g_failures;
  for (uint32_t opcode : {4u, 6u}) {
    auto m = Memory::valid();
    m.put(m.action(4), opcode, 4);
    REJECTS(m, d::ENOTSUP_);
  }
  for (uint32_t opcode : {7u, 8u, 0x100u, 0xffffffffu}) {
    auto m = Memory::valid();
    m.put(m.action(4), opcode, 4);
    REJECTS(m, d::EINVAL_);
  }
  {
    auto m = Memory::valid();
    m.put(m.action(1) + 8, 3u, 4);
    REJECTS(m, d::EINVAL_);
  }
  {
    auto m = Memory::valid();
    m.put(m.action(1) + 8, 0xffffffffu, 4);
    REJECTS(m, d::EINVAL_);
  }
  {
    auto m = Memory::valid();
    m.put(m.action(1) + 8, static_cast<uint32_t>(d::O_ASYNC_), 4);
    REJECTS(m, d::ENOTSUP_);
  }
  {
    auto m = Memory::valid();
    m.put(m.action(1) + 8, 0x80000000u, 4);
    REJECTS(m, d::ENOTSUP_);
  }
  for (uint32_t flags : {0u, 0x1000u, 0x102100u, static_cast<uint32_t>(d::O_WRONLY_),
                         static_cast<uint32_t>(d::O_RDWR_)}) {
    auto m = Memory::valid();
    m.put(m.action(1) + 8, flags, 4);
    Plan p;
    PARSES(m, p);
  }
  {
    auto m = Memory::valid();
    m.put(m.action(1) + 8, static_cast<uint32_t>(d::O_WRONLY_ | d::O_CREAT_), 4);
    m.put(m.action(1) + 12, 0, 2);
    Plan p;
    PARSES(m, p);
  }
  {
    auto m = Memory::valid();
    m.put(m.action(1) + 8, static_cast<uint32_t>(d::O_WRONLY_ | d::O_CREAT_), 4);
    m.put(m.action(1) + 12, 0777, 2);
    Plan p;
    PARSES(m, p);
  }
  for (uint16_t mode : {uint16_t(01000), uint16_t(02000), uint16_t(04000), uint16_t(0xffff)}) {
    auto m = Memory::valid();
    m.put(m.action(1) + 8, static_cast<uint32_t>(d::O_WRONLY_ | d::O_CREAT_), 4);
    m.put(m.action(1) + 12, mode, 2);
    REJECTS(m, d::ENOTSUP_);
  }
  {
    // Mode bits are irrelevant without O_CREAT.
    auto m = Memory::valid();
    m.put(m.action(1) + 8, static_cast<uint32_t>(d::O_WRONLY_ | d::O_TRUNC_), 4);
    m.put(m.action(1) + 12, 01000, 2);
    Plan p;
    PARSES(m, p);
  }
  {
    auto m = Memory::valid();
    m.path(m.action(1) + 14, "");
    REJECTS(m, d::ENOENT_);
  }
  {
    auto m = Memory::valid();
    m.fill(m.action(1) + 14, PathMax, 'x');
    REJECTS(m, d::ENAMETOOLONG_);
  }
  {
    auto m = Memory::valid();
    m.path(m.action(1) + 14, std::string(1023, 'a'));
    Plan p;
    if (PARSES(m, p)) CHECK(p.actions[1].path.size() == 1023);
  }
  {
    auto m = Memory::valid();
    m.fill(m.action(1) + 14, PathMax, 'z');
    m.put(m.action(1) + 14, 'a', 1);
    m.put(m.action(1) + 15, 0, 1);
    Plan p;
    if (PARSES(m, p)) CHECK(p.actions[1].path == "a");
  }
  {
    auto m = Memory::valid();
    m.path(m.action(0) + 8, "");
    REJECTS(m, d::ENOENT_);
  }
  {
    auto m = Memory::valid();
    m.fill(m.action(0) + 8, PathMax, 'x');
    REJECTS(m, d::ENAMETOOLONG_);
  }
  {
    auto m = Memory::valid();
    m.fill(m.action(0) + 8, PathMax, 'z');
    m.put(m.action(0) + 8, 'a', 1);
    m.put(m.action(0) + 9, 0, 1);
    Plan p;
    if (PARSES(m, p)) CHECK(p.actions[0].path == "a");
  }
  {
    auto m = Memory::valid();
    m.path(m.action(0) + 8, std::string(1023, 'a'));
    Plan p;
    if (PARSES(m, p)) CHECK(p.actions[0].path.size() == 1023);
  }
  {
    // Invalid path and invalid fd: Open path is decoded before fd validation.
    auto m = Memory::valid();
    m.fill(m.action(1) + 14, PathMax, 'x');
    m.put(m.action(1) + 4, 0xffffffffu, 4);
    REJECTS(m, d::ENAMETOOLONG_);
  }
  return g_failures == failed_before;
}

bool duplicate_fd_actions() {
  const int failed_before = g_failures;
  const std::vector<FileAction> actions{
      make_action(FileActionKind::Open, 3, -1,
                  static_cast<uint32_t>(d::O_WRONLY_ | d::O_CREAT_ | d::O_TRUNC_ |
                                        d::O_CLOEXEC_),
                  0644, "first"),
      make_action(FileActionKind::Open, 3, -1,
                  static_cast<uint32_t>(d::O_WRONLY_ | d::O_APPEND_), 0600, "second"),
      make_action(FileActionKind::Dup2, 3, 3),
      make_action(FileActionKind::Inherit, 3),
      make_action(FileActionKind::Close, 3),
      make_action(FileActionKind::Open, 3, -1, static_cast<uint32_t>(d::O_RDONLY_), 0,
                  "third"),
      make_action(FileActionKind::Dup2, 3, 4),
      make_action(FileActionKind::Close, 3),
      make_action(FileActionKind::Inherit, 4),
      make_action(FileActionKind::Close, 4),
      make_action(FileActionKind::Close, 4),
  };
  Memory m = make_wire(actions);
  Plan p;
  if (PARSES(m, p)) {
    CHECK(p.actions.size() == actions.size());
    for (size_t i = 0; i < actions.size(); ++i) {
      const auto& got = p.actions[i];
      const auto& want = actions[i];
      CHECK(got.kind == want.kind && got.fd == want.fd && got.new_fd == want.new_fd &&
            got.flags == want.flags && got.mode == want.mode && got.path == want.path);
    }
    Plan first_ten = p;
    first_ten.actions.pop_back();
    {
      Child child = Child::standard();
      child.fds[3] = Child::Slot{"old", true};
      ApplyHooks hooks = child_hooks(child);
      expect_int(__LINE__, validate_apply(first_ten, hooks), 0, "validate_apply");
      expect_int(__LINE__, apply(first_ten, hooks), 0, "apply");
      const std::vector<std::string> expected{
          "open:3:/first", "open:3:/second", "dup2:3->3", "inherit:3",
          "close:3",      "open:3:/third",   "dup2:3->4", "close:3",
          "inherit:4",    "close:4"};
      CHECK(child.steps == expected);
      CHECK(child.history.size() == 10);
      CHECK(child.history[0].at(3));
      CHECK(child.history[1].at(3) == false);
      CHECK(child.history[2].at(3) == false);
      CHECK(child.history[3].at(3) == false);
      CHECK(child.history[4].count(3) == 0);
      CHECK(child.history[5].at(3) == false);
      CHECK(child.history[6].at(4) == false);
      CHECK(child.history[9].count(3) == 0 && child.history[9].count(4) == 0);
      CHECK(!child.fds.count(3) && !child.fds.count(4));
    }
    {
      Child child = Child::standard();
      child.fds[3] = Child::Slot{"old", true};
      ApplyHooks hooks = child_hooks(child);
      expect_int(__LINE__, apply(p, hooks), d::EBADF_, "apply duplicate close");
      CHECK(child.steps.size() == 11);
      CHECK(child.steps.back() == "close:4");
      CHECK(child.history.size() == 10);
      CHECK(!child.attrs_called);
      CHECK(!child.fds.count(3) && !child.fds.count(4));
    }
  }
  {
    // A repeated close stops at the first failure and later actions never run.
    const std::vector<FileAction> repeated_close{
        make_action(FileActionKind::Close, 3),
        make_action(FileActionKind::Close, 3),
        make_action(FileActionKind::Open, 3, -1, static_cast<uint32_t>(d::O_RDONLY_), 0,
                    "never"),
    };
    Memory m = make_wire(repeated_close);
    Plan p;
    if (PARSES(m, p)) {
      Child child = Child::standard();
      child.fds[3] = Child::Slot{"old", false};
      ApplyHooks hooks = child_hooks(child);
      expect_int(__LINE__, apply(p, hooks), d::EBADF_, "apply repeated close");
      CHECK(child.steps.size() == 2);
      CHECK(child.steps[0] == "close:3" && child.steps[1] == "close:3");
      CHECK(child.history.size() == 1);
      CHECK(!child.fds.count(3));
      CHECK(!child.attrs_called);
    }
  }
  {
    const std::vector<FileAction> repeated_inherit{
        make_action(FileActionKind::Inherit, 3),
        make_action(FileActionKind::Inherit, 3),
    };
    Memory m = make_wire(repeated_inherit);
    Plan p;
    if (PARSES(m, p)) {
      Child child = Child::standard();
      child.fds[3] = Child::Slot{"old", true};
      ApplyHooks hooks = child_hooks(child);
      expect_int(__LINE__, apply(p, hooks), 0, "apply repeated inherit");
      CHECK(child.steps.size() == 2);
      CHECK(child.history.size() == 2);
      CHECK(child.history[0].at(3) == false && child.history[1].at(3) == false);
      CHECK(child.fds.at(3).cloexec == false);
    }
  }
  return g_failures == failed_before;
}

bool inherit_close_ordering() {
  const int failed_before = g_failures;
  {
    const std::vector<FileAction> actions{
        make_action(FileActionKind::Open, 3, -1,
                    static_cast<uint32_t>(d::O_WRONLY_ | d::O_CREAT_ | d::O_CLOEXEC_),
                    0644, "f"),
        make_action(FileActionKind::Inherit, 3),
        make_action(FileActionKind::Close, 3),
    };
    Memory m = make_wire(actions);
    Plan p;
    if (PARSES(m, p)) {
      Child child = Child::standard();
      ApplyHooks hooks = child_hooks(child);
      expect_int(__LINE__, apply(p, hooks), 0, "apply inherit then close");
      CHECK(child.steps.size() == 3);
      CHECK(child.steps[0] == "open:3:/f");
      CHECK(child.steps[1] == "inherit:3");
      CHECK(child.steps[2] == "close:3");
      CHECK(child.history.size() == 3);
      CHECK(child.history[0].at(3) == true);
      CHECK(child.history[1].at(3) == false);
      CHECK(child.history[2].count(3) == 0);
      CHECK(!child.fds.count(3));
    }
  }
  {
    // Close before Inherit makes Inherit fail; later Open and attrs do not run.
    const std::vector<FileAction> actions{
        make_action(FileActionKind::Open, 3, -1,
                    static_cast<uint32_t>(d::O_WRONLY_ | d::O_CLOEXEC_), 0644, "f"),
        make_action(FileActionKind::Close, 3),
        make_action(FileActionKind::Inherit, 3),
        make_action(FileActionKind::Open, 4, -1, static_cast<uint32_t>(d::O_RDONLY_), 0,
                    "never"),
    };
    Memory m = make_wire(actions);
    m.put16(Attr, SetPgroup);
    m.put32(Attr + 12, 55);
    Plan p;
    if (PARSES(m, p)) {
      CHECK(p.attrs.pgroup && *p.attrs.pgroup == 55);
      Child child = Child::standard();
      ApplyHooks hooks = child_hooks(child);
      expect_int(__LINE__, apply(p, hooks), d::EBADF_, "apply close then inherit");
      CHECK(child.steps.size() == 3);
      CHECK(child.steps[2] == "inherit:3");
      CHECK(child.history.size() == 2);
      CHECK(!child.fds.count(3) && !child.fds.count(4));
      CHECK(!child.attrs_called);
    }
  }
  {
    const std::vector<FileAction> actions{
        make_action(FileActionKind::Close, 3),
        make_action(FileActionKind::Open, 3, -1,
                    static_cast<uint32_t>(d::O_WRONLY_ | d::O_CLOEXEC_), 0644, "reborn"),
        make_action(FileActionKind::Inherit, 3),
    };
    Memory m = make_wire(actions);
    Plan p;
    if (PARSES(m, p)) {
      Child child = Child::standard();
      child.fds[3] = Child::Slot{"old", false};
      ApplyHooks hooks = child_hooks(child);
      expect_int(__LINE__, apply(p, hooks), 0, "apply close reopen inherit");
      CHECK(child.steps.size() == 3);
      CHECK(child.steps[0] == "close:3");
      CHECK(child.steps[1] == "open:3:/reborn");
      CHECK(child.steps[2] == "inherit:3");
      CHECK(child.history.size() == 3);
      CHECK(child.history[0].count(3) == 0);
      CHECK(child.history[1].at(3) == true);
      CHECK(child.history[2].at(3) == false);
      CHECK(child.fds.at(3).name == "/reborn" && !child.fds.at(3).cloexec);
    }
  }
  {
    const std::vector<FileAction> actions{make_action(FileActionKind::Inherit, 7)};
    Memory m = make_wire(actions);
    m.put16(Attr, SetPgroup);
    m.put32(Attr + 12, 5);
    Plan p;
    if (PARSES(m, p)) {
      Child child = Child::standard();
      ApplyHooks hooks = child_hooks(child);
      expect_int(__LINE__, apply(p, hooks), d::EBADF_, "apply missing inherit");
      CHECK(child.steps.size() == 1 && child.steps[0] == "inherit:7");
      CHECK(child.history.empty());
      CHECK(!child.fds.count(7));
      CHECK(!child.attrs_called);
    }
  }
  {
    // Self-dup retains CLOEXEC; dup2 to a new fd and INHERIT clear it;
    // repeated opens replace the same slot in order.
    const std::vector<FileAction> actions{
        make_action(FileActionKind::Open, 5, -1,
                    static_cast<uint32_t>(d::O_WRONLY_ | d::O_CLOEXEC_), 0, "a"),
        make_action(FileActionKind::Dup2, 5, 5),
        make_action(FileActionKind::Dup2, 5, 6),
        make_action(FileActionKind::Inherit, 5),
        make_action(FileActionKind::Open, 5, -1,
                    static_cast<uint32_t>(d::O_WRONLY_ | d::O_CLOEXEC_), 0, "b"),
        make_action(FileActionKind::Dup2, 5, 7),
        make_action(FileActionKind::Close, 6),
        make_action(FileActionKind::Close, 7),
        make_action(FileActionKind::Close, 5),
    };
    Memory m = make_wire(actions);
    Plan p;
    if (PARSES(m, p)) {
      Child child = Child::standard();
      ApplyHooks hooks = child_hooks(child);
      expect_int(__LINE__, apply(p, hooks), 0, "apply dup2/inherit sequence");
      CHECK(child.steps.size() == 9);
      CHECK(child.history.size() == 9);
      CHECK(child.history[0].at(5) == true);
      CHECK(child.history[1].at(5) == true);
      CHECK(child.history[2].at(5) == true && child.history[2].at(6) == false);
      CHECK(child.history[3].at(5) == false);
      CHECK(child.history[4].at(5) == true);
      CHECK(child.history[5].at(5) == true && child.history[5].at(7) == false);
      CHECK(child.history[6].count(6) == 0);
      CHECK(child.history[7].count(7) == 0);
      CHECK(child.history[8].count(5) == 0);
      CHECK(!child.fds.count(5) && !child.fds.count(6) && !child.fds.count(7));
    }
  }
  {
    // Attributes run after every action, and CLOEXEC_DEFAULT then closes
    // inherited slots that no action explicitly mentioned/kept.
    const std::vector<FileAction> actions{
        make_action(FileActionKind::Close, 2),
        make_action(FileActionKind::Open, 5, -1,
                    static_cast<uint32_t>(d::O_WRONLY_ | d::O_CLOEXEC_), 0, "keep"),
        make_action(FileActionKind::Inherit, 3),
    };
    Memory m = make_wire(actions);
    m.put16(Attr, static_cast<uint16_t>(SetPgroup | CloexecDefault));
    m.put32(Attr + 12, 9);
    Plan p;
    if (PARSES(m, p)) {
      Child child = Child::standard();
      child.fds[3] = Child::Slot{"old", true};
      child.fds[4] = Child::Slot{"extra", false};
      ApplyHooks hooks = child_hooks(child);
      expect_int(__LINE__, validate_apply(p, hooks), 0, "validate_apply");
      expect_int(__LINE__, apply(p, hooks), 0, "apply cloexec default");
      const std::vector<std::string> expected{"close:2", "open:5:/keep", "inherit:3",
                                              "attrs"};
      CHECK(child.steps == expected);
      CHECK(child.attrs_called);
      CHECK(child.attrs.cloexec_default);
      CHECK(child.attrs.pgroup && *child.attrs.pgroup == 9);
      CHECK(child.fds.count(3) && child.fds.count(5));
      CHECK(!child.fds.count(0) && !child.fds.count(1) && !child.fds.count(2) &&
            !child.fds.count(4));
      CHECK(child.fds.at(3).cloexec == false);
    }
  }
  return g_failures == failed_before;
}

bool fd_and_overflow() {
  const int failed_before = g_failures;
  const std::array<int32_t, 6> bad_fds{
      -1, -2, std::numeric_limits<int32_t>::min(), FdLimit, FdLimit + 1,
      std::numeric_limits<int32_t>::max()};
  for (int32_t fd : bad_fds) {
    auto m = Memory::valid();
    m.put(m.action(1) + 4, static_cast<uint32_t>(fd), 4);
    REJECTS(m, d::EBADF_);
  }
  for (int32_t fd : {0, 1, FdLimit - 1}) {
    auto m = Memory::valid();
    m.put(m.action(1) + 4, static_cast<uint32_t>(fd), 4);
    Plan p;
    if (PARSES(m, p)) CHECK(p.actions[1].fd == fd);
  }
  for (int32_t fd : bad_fds) {
    auto m = Memory::valid();
    m.put(m.action(3) + 4, static_cast<uint32_t>(fd), 4);
    REJECTS(m, d::EBADF_);
  }
  for (int32_t fd : {0, FdLimit - 1}) {
    auto m = Memory::valid();
    m.put(m.action(3) + 4, static_cast<uint32_t>(fd), 4);
    Plan p;
    if (PARSES(m, p)) CHECK(p.actions[3].fd == fd);
  }
  for (int32_t fd : bad_fds) {
    auto m = Memory::valid();
    m.put(m.action(4) + 4, static_cast<uint32_t>(fd), 4);
    REJECTS(m, d::EBADF_);
  }
  for (int32_t fd : {0, FdLimit - 1}) {
    auto m = Memory::valid();
    m.put(m.action(4) + 4, static_cast<uint32_t>(fd), 4);
    Plan p;
    if (PARSES(m, p)) CHECK(p.actions[4].fd == fd);
  }
  for (int32_t fd : bad_fds) {
    auto m = Memory::valid();
    m.put(m.action(2) + 4, static_cast<uint32_t>(fd), 4);
    REJECTS(m, d::EBADF_);
    m = Memory::valid();
    m.put(m.action(2) + 8, static_cast<uint32_t>(fd), 4);
    REJECTS(m, d::EBADF_);
  }
  {
    auto m = Memory::valid();
    m.put(m.action(2) + 4, 0xffffffffu, 4);
    m.put(m.action(2) + 8, static_cast<uint32_t>(FdLimit), 4);
    REJECTS(m, d::EBADF_);
  }
  for (auto [fd, new_fd] : {std::pair<int32_t, int32_t>{0, FdLimit - 1},
                            std::pair<int32_t, int32_t>{FdLimit - 1, 0},
                            std::pair<int32_t, int32_t>{0, 0}}) {
    auto m = Memory::valid();
    m.put(m.action(2) + 4, static_cast<uint32_t>(fd), 4);
    m.put(m.action(2) + 8, static_cast<uint32_t>(new_fd), 4);
    Plan p;
    if (PARSES(m, p)) CHECK(p.actions[2].fd == fd && p.actions[2].new_fd == new_fd);
  }

  ApplyHooks hooks;
  hooks.file_action = [](const FileAction&) { return 0; };
  hooks.attributes = [](const Attributes&) { return 0; };
  {
    Plan p;
    p.actions.push_back(make_action(FileActionKind::Open, FdLimit - 1, -1, 0, 0, "/x"));
    p.actions.push_back(make_action(FileActionKind::Close, 0));
    p.actions.push_back(make_action(FileActionKind::Inherit, FdLimit - 1));
    p.actions.push_back(make_action(FileActionKind::Dup2, FdLimit - 1, 0));
    p.actions.push_back(make_action(FileActionKind::Dup2, 0, 0));
    p.actions.push_back(make_action(FileActionKind::Chdir, -1, -1, 0, 0, "/"));
    expect_int(__LINE__, validate_apply(p, hooks), 0, "validate boundary plan");
  }
  for (int32_t fd : bad_fds) {
    Plan p;
    p.actions.push_back(make_action(FileActionKind::Open, fd, -1, 0, 0, "/x"));
    expect_int(__LINE__, validate_apply(p, hooks), d::EBADF_, "validate open fd");
    p.actions.clear();
    p.actions.push_back(make_action(FileActionKind::Close, fd));
    expect_int(__LINE__, validate_apply(p, hooks), d::EBADF_, "validate close fd");
    p.actions.clear();
    p.actions.push_back(make_action(FileActionKind::Inherit, fd));
    expect_int(__LINE__, validate_apply(p, hooks), d::EBADF_, "validate inherit fd");
    p.actions.clear();
    p.actions.push_back(make_action(FileActionKind::Dup2, fd, 1));
    expect_int(__LINE__, validate_apply(p, hooks), d::EBADF_, "validate dup2 src");
    p.actions.clear();
    p.actions.push_back(make_action(FileActionKind::Dup2, 1, fd));
    expect_int(__LINE__, validate_apply(p, hooks), d::EBADF_, "validate dup2 dst");
  }
  for (int raw : {4, 6, 7, 99, -1}) {
    Plan p;
    p.actions.push_back(make_action(static_cast<FileActionKind>(raw)));
    expect_int(__LINE__, validate_apply(p, hooks), d::EINVAL_, "validate bad kind");
  }
  {
    Plan p;
    for (size_t i = 0; i < MaxActions; ++i)
      p.actions.push_back(make_action(FileActionKind::Close, 0));
    int calls = 0;
    ApplyHooks counting;
    counting.file_action = [&](const FileAction&) {
      ++calls;
      return 0;
    };
    counting.attributes = [](const Attributes&) { return 0; };
    expect_int(__LINE__, validate_apply(p, hooks), 0, "validate 256 actions");
    expect_int(__LINE__, apply(p, counting), 0, "apply 256 actions");
    CHECK(calls == static_cast<int>(MaxActions));
    p.actions.push_back(make_action(FileActionKind::Close, 0));
    calls = 0;
    expect_int(__LINE__, validate_apply(p, hooks), d::EINVAL_, "validate 257 actions");
    expect_int(__LINE__, apply(p, counting), d::EINVAL_, "apply 257 actions");
    CHECK(calls == 0);
  }
  for (int32_t pgroup : {int32_t(-1), std::numeric_limits<int32_t>::min()}) {
    Plan p;
    p.attrs.pgroup = pgroup;
    int calls = 0;
    ApplyHooks attr_hook;
    attr_hook.attributes = [&](const Attributes&) {
      ++calls;
      return 0;
    };
    expect_int(__LINE__, validate_apply(p, hooks), d::EINVAL_, "validate pgroup");
    expect_int(__LINE__, apply(p, attr_hook), d::EINVAL_, "apply pgroup");
    CHECK(calls == 0);
  }
  for (int32_t pgroup : {0, 1, std::numeric_limits<int32_t>::max()}) {
    Plan p;
    p.attrs.pgroup = pgroup;
    expect_int(__LINE__, validate_apply(p, hooks), 0, "validate pgroup");
    expect_int(__LINE__, apply(p, hooks), 0, "apply pgroup");
  }
  for (FileActionKind kind : {FileActionKind::Open, FileActionKind::Chdir}) {
    Plan p;
    p.actions.push_back(make_action(kind, 3, -1, 0, 0, ""));
    expect_int(__LINE__, validate_apply(p, hooks), d::ENOENT_, "validate empty path");
    p.actions[0].path = std::string(1024, 'x');
    expect_int(__LINE__, validate_apply(p, hooks), d::ENAMETOOLONG_, "validate long path");
    p.actions[0].path = std::string("a\0b", 3);
    expect_int(__LINE__, validate_apply(p, hooks), d::EINVAL_, "validate NUL path");
    p.actions[0].path = std::string(1023, 'x');
    expect_int(__LINE__, validate_apply(p, hooks), 0, "validate max path");
  }
  {
    Plan p;
    p.actions.push_back(make_action(FileActionKind::Open, 3, -1, 0, 0, "/x"));
    auto& action = p.actions.back();
    action.flags = static_cast<uint32_t>(d::O_ACCMODE_);
    expect_int(__LINE__, validate_apply(p, hooks), d::EINVAL_, "validate accmode 3");
    action.flags = 0xffffffffu;
    expect_int(__LINE__, validate_apply(p, hooks), d::EINVAL_, "validate all flags");
    action.flags = static_cast<uint32_t>(d::O_ASYNC_);
    expect_int(__LINE__, validate_apply(p, hooks), d::ENOTSUP_, "validate async");
    for (uint32_t lock : {d::O_SHLOCK_, d::O_EXLOCK_}) {
      action.flags = d::O_WRONLY_ | d::O_CREAT_ | lock;
      expect_int(__LINE__, validate_apply(p, hooks), 0, "validate locked open");
    }
    action.flags = 0x80000000u;
    expect_int(__LINE__, validate_apply(p, hooks), d::ENOTSUP_, "validate high flag");
    action.flags = static_cast<uint32_t>(d::O_WRONLY_ | d::O_CREAT_);
    action.mode = 0777;
    expect_int(__LINE__, validate_apply(p, hooks), 0, "validate max mode");
    action.mode = 01000;
    expect_int(__LINE__, validate_apply(p, hooks), d::ENOTSUP_, "validate sticky mode");
    action.mode = 0xffff;
    expect_int(__LINE__, validate_apply(p, hooks), d::ENOTSUP_, "validate high mode");
    action.flags = static_cast<uint32_t>(d::O_WRONLY_ | d::O_TRUNC_);
    action.mode = 01000;
    expect_int(__LINE__, validate_apply(p, hooks), 0, "validate ignored mode");
  }
  return g_failures == failed_before;
}

bool callback_errors() {
  const int failed_before = g_failures;
  Plan p;
  p.actions.push_back(make_action(FileActionKind::Close, 0));
  p.actions.push_back(make_action(FileActionKind::Close, 1));
  p.attrs.pgroup = 5;
  {
    int file_calls = 0;
    int attr_calls = 0;
    ApplyHooks hooks;
    hooks.file_action = [&](const FileAction&) {
      ++file_calls;
      return -7;
    };
    hooks.attributes = [&](const Attributes&) {
      ++attr_calls;
      return 0;
    };
    expect_int(__LINE__, validate_apply(p, hooks), 0, "validate callbacks");
    CHECK(file_calls == 0 && attr_calls == 0);
    expect_int(__LINE__, apply(p, hooks), d::EIO_, "negative callback error");
    CHECK(file_calls == 1 && attr_calls == 0);
  }
  {
    int file_calls = 0;
    int attr_calls = 0;
    ApplyHooks hooks;
    hooks.file_action = [&](const FileAction& action) {
      ++file_calls;
      return action.fd == 0 ? 0 : static_cast<int>(d::EROFS_);
    };
    hooks.attributes = [&](const Attributes&) {
      ++attr_calls;
      return 0;
    };
    expect_int(__LINE__, apply(p, hooks), d::EROFS_, "positive callback error");
    CHECK(file_calls == 2 && attr_calls == 0);
  }
  {
    int attr_calls = 0;
    ApplyHooks hooks;
    hooks.file_action = [](const FileAction&) { return 0; };
    hooks.attributes = [&](const Attributes&) {
      ++attr_calls;
      return -9;
    };
    expect_int(__LINE__, apply(p, hooks), d::EIO_, "negative attrs error");
    CHECK(attr_calls == 1);
  }
  {
    int file_calls = 0;
    int attr_calls = 0;
    ApplyHooks hooks;
    hooks.file_action = [&](const FileAction&) {
      ++file_calls;
      return 0;
    };
    hooks.attributes = [&](const Attributes&) {
      ++attr_calls;
      return static_cast<int>(d::EACCES_);
    };
    expect_int(__LINE__, apply(p, hooks), d::EACCES_, "positive attrs error");
    CHECK(file_calls == 2 && attr_calls == 1);
  }
  {
    int attr_calls = 0;
    ApplyHooks hooks;
    hooks.file_action = [](const FileAction&) -> int { throw std::bad_alloc(); };
    hooks.attributes = [&](const Attributes&) {
      ++attr_calls;
      return 0;
    };
    expect_int(__LINE__, apply(p, hooks), d::ENOMEM_, "file bad_alloc");
    CHECK(attr_calls == 0);
  }
  {
    int file_calls = 0;
    ApplyHooks hooks;
    hooks.file_action = [&](const FileAction&) {
      ++file_calls;
      return 0;
    };
    hooks.attributes = [](const Attributes&) -> int { throw std::bad_alloc(); };
    expect_int(__LINE__, apply(p, hooks), d::ENOMEM_, "attr bad_alloc");
    CHECK(file_calls == 2);
  }
  return g_failures == failed_before;
}

struct Group {
  const char* name;
  bool (*run)();
};

}  // namespace

int main() {
  const Group groups[] = {
      {"attrs_256", attrs_256},
      {"cloexec_default", cloexec_default},
      {"field_ranges", field_ranges},
      {"alignment_padding", alignment_padding},
      {"descriptor_lengths_and_faults", descriptor_lengths_and_faults},
      {"malformed_file_blocks", malformed_file_blocks},
      {"malformed_actions", malformed_actions},
      {"duplicate_fd_actions", duplicate_fd_actions},
      {"inherit_close_ordering", inherit_close_ordering},
      {"fd_and_overflow", fd_and_overflow},
      {"callback_errors", callback_errors},
  };
  int groups_passed = 0;
  for (const Group& group : groups) {
    const int checks_before = g_checks;
    const int failures_before = g_failures;
    const bool ok = group.run();
    if (ok && g_failures == failures_before) {
      ++groups_passed;
      std::printf("PASS %s (%d checks)\n", group.name, g_checks - checks_before);
    } else {
      std::printf("FAIL %s (%d checks, %d failures)\n", group.name,
                  g_checks - checks_before, g_failures - failures_before);
    }
  }
  std::printf("spawn_actions_edge: %d/%d groups PASS, %d/%d checks PASS\n",
              groups_passed, static_cast<int>(sizeof(groups) / sizeof(groups[0])),
              g_checks - g_failures, g_checks);
  return g_failures == 0 ? 0 : 1;
}
