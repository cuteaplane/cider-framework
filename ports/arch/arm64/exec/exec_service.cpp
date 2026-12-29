// SPDX-License-Identifier: GPL-3.0-or-later
#include "exec_service.h"

#include "backend.h"
#include "api/exec_stack.h"
#include "api/exec_arguments.h"
#include "arch/arm64/vm/guest_memory_view.h"
#include "arch/arm64/image/mapping_plan.h"
#include "darwin.h"
#include "upstream/bsd/guest_vfs.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <new>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace cider::unrosetta2::exec {
namespace d = idroid::darwin;
namespace {
constexpr size_t kPathMax = 1024, kArgMax = 256 * 1024;
constexpr uint64_t kFileMax = 256ull * 1024 * 1024;
constexpr int kTooBig = 7, kBadImage = 8, kFileTooLarge = 27;

struct TempSlot {
  bsd::Vfs& vfs;
  int fd;
  ~TempSlot() { vfs.close(fd); }
};

// Resolve through guest cwd/root, check execution permission on the very
// inode opened, and read it without leaving a truncate-sensitive file mmap.
int snapshot(bsd::Vfs& vfs, const std::string& name, InputFile& image, std::string* canonical) {
  auto opened = vfs.open(d::AT_FDCWD_, name, d::O_RDONLY_ | d::O_CLOEXEC_);
  if (opened.err) return opened.err;
  TempSlot slot{vfs, static_cast<int>(opened.v0)};
  struct stat node{};
  if (int e = vfs.fstat(slot.fd, node)) return e;
  if (!S_ISREG(node.st_mode)) return d::EACCES_;
  int fd = -1;
  uint64_t size = 0;
  if (int e = vfs.backing_fd(slot.fd, &fd, &size)) return e;
  cider::upstream::bsd::OwnedFd keep(fd);
  struct stat before{}, after{};
  if (::fstat(fd, &before)) return d::err(errno);
  if (!S_ISREG(before.st_mode)) return d::EACCES_;
  if (before.st_mode & (S_ISUID | S_ISGID)) return d::ENOTSUP_;
  if (::syscall(SYS_faccessat2, fd, "", X_OK, AT_EMPTY_PATH | AT_EACCESS)) return d::err(errno);
  if (!size) return kBadImage;
  if (size > kFileMax) return kFileTooLarge;
  if (canonical) {
    if (int e = vfs.getpath(slot.fd, *canonical)) return e;
  }
  auto* raw = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (raw == MAP_FAILED) return d::err(errno);
  image.bytes = {static_cast<const std::byte*>(raw), static_cast<size_t>(size)};
  size_t done = 0;
  while (done < size) {
    ssize_t n = ::pread(fd, static_cast<char*>(raw) + done, size - done, done);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) return d::err(errno);
    if (!n) return d::EIO_;
    done += static_cast<size_t>(n);
  }
  if (::fstat(fd, &after)) return d::err(errno);
  if (after.st_size != before.st_size || before.st_size != static_cast<off_t>(size) ||
      before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
      before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) return d::EAGAIN_;
  if (::mprotect(raw, size, PROT_READ)) return d::err(errno);
  image.dev = before.st_dev;
  image.ino = before.st_ino;
  return 0;
}

uint32_t word(const std::byte* p) {
  uint32_t v = 0;
  for (unsigned i = 0; i < 4; ++i) v |= uint32_t(std::to_integer<uint8_t>(p[i])) << (i * 8);
  return v;
}

// parse_image also understands FAT files; inspect the selected header, not a
// different slice. Do not stage protected segments or active encryption.
int check_image(const Image& image, uint32_t requested_platform = 0) {
  bool matched = !requested_platform;
  auto it = std::find_if(image.segments.begin(), image.segments.end(),
                         [&](const Segment& s) { return s.address == image.header; });
  if (it == image.segments.end() || it->data.size() < 32) return d::EACCES_;
  const auto data = it->data;
  const size_t size = word(data.data() + 20);
  if (size > data.size() - 32) return d::EACCES_;
  auto cmds = data.subspan(32, size);
  while (!cmds.empty()) {
    if (cmds.size() < 8) return d::EACCES_;
    const uint32_t type = word(cmds.data()), length = word(cmds.data() + 4);
    if (length < 8 || length > cmds.size()) return d::EACCES_;
    if ((type == 0x21 || type == 0x2c) && (length < 20 || word(cmds.data() + 16))) return d::EACCES_;
    if (type == 0x19 && (length < 72 || (word(cmds.data() + 68) & 8))) return d::EACCES_;
    if (requested_platform && type == 0x32) {  // LC_BUILD_VERSION
      // Each build_tool_version is eight bytes. A zippered image may
      // declare multiple platforms, any one of which may match.
      if (length < 24 || (length - 24) % 8 || word(cmds.data() + 20) != (length - 24) / 8)
        return kBadImage;
      if (word(cmds.data() + 8) == requested_platform) matched = true;
    }
    cmds = cmds.subspan(length);
  }
  return matched ? 0 : kBadImage;
}

int prepare_images(bsd::Vfs& vfs, const std::string& name, Prepared& req,
                   uint32_t requested_platform, std::string& why) {
  if (int e = snapshot(vfs, name, req.main_file, &req.path)) return e;
  req.dynamic = parse_image(req.main_file, Role::Main, req.main, why);
  if (!req.dynamic) {
    std::string static_error;
    if (!parse_image(req.main_file, Role::Static, req.main, static_error)) return kBadImage;
  }
  if (int e = check_image(req.main, requested_platform)) {
    if (e == kBadImage) why = "missing, invalid or mismatched LC_BUILD_VERSION";
    return e;
  }
  if (!req.dynamic) return 0;
  if (int e = snapshot(vfs, "/usr/lib/dyld", req.dyld_file, nullptr)) return e;
  if (!parse_image(req.dyld_file, Role::Dyld, req.dyld, why)) return kBadImage;
  return check_image(req.dyld);
}
}  // namespace

int prepare(const Guest& old, bsd::Vfs& vfs, uint64_t path, uint64_t argv,
            uint64_t envp, std::unique_ptr<Prepared>& out, std::string& why) {
  try {
    why.clear();
    auto req = std::make_unique<Prepared>();
    std::string name;
    const auto memory = guest_memory_view(old);
    if (!path) return d::EFAULT_;
    switch (api::copy_guest_string(memory, path, kPathMax, name)) {
      case api::GuestStringStatus::fault: return d::EFAULT_;
      case api::GuestStringStatus::too_long: return d::ENAMETOOLONG_;
      case api::GuestStringStatus::ok: break;
    }
    switch (api::copy_exec_arguments64(memory, argv, envp, kArgMax, req->argv, req->envp)) {
      case api::ExecArgsStatus::fault: return d::EFAULT_;
      case api::ExecArgsStatus::too_large: return kTooBig;
      case api::ExecArgsStatus::ok: break;
    }
    if (int e = prepare_images(vfs, name, *req, 0, why)) return e;
    why.clear();
    out.swap(req);
    return 0;
  } catch (const std::bad_alloc&) {
    return d::ENOMEM_;
  }
}

int prepare_host(bsd::Vfs& vfs, const std::string& name,
                 std::vector<std::string> argv, std::vector<std::string> envp,
                 uint32_t requested_platform, std::unique_ptr<Prepared>& out,
                 std::string& why) {
  try {
    why.clear();
    if (name.empty()) return d::ENOENT_;
    if (name.size() >= kPathMax) return d::ENAMETOOLONG_;
    if (argv.size() > 65536 || envp.size() > 65536) return kTooBig;
    size_t total = 0;
    for (const auto& list : {&argv, &envp}) {
      for (const auto& s : *list) {
        if (s.size() + 1 > kArgMax - total) return kTooBig;
        total += s.size() + 1;
      }
    }
    auto req = std::make_unique<Prepared>();
    req->argv = std::move(argv);
    req->envp = std::move(envp);
    if (int e = prepare_images(vfs, name, *req, requested_platform, why)) return e;
    why.clear();
    out.swap(req);
    return 0;
  } catch (const std::bad_alloc&) {
    return d::ENOMEM_;
  }
}

int write_stack(Guest& next, const Prepared& req, uint64_t bottom, uint64_t top,
                std::span<const std::string> apple) {
  try {
    if (top <= bottom) return d::EINVAL_;
    // argv/envp already obey NCARGS; leave a separate bounded allowance for
    // the runtime's apple vector, the argc/main header, and 16-byte alignment.
    constexpr size_t limit = kArgMax + 64 * 1024;
    size_t strings = 0;
    for (std::span<const std::string> list :
         {std::span<const std::string>(req.argv), std::span<const std::string>(req.envp), apple}) {
      for (const auto& s : list) {
        if (s.size() >= limit - strings) return kTooBig;
        strings += s.size() + 1;
      }
    }
    api::ExecStack64 geometry;
    if (api::plan_exec_stack64(bottom, top, req.dynamic,
                               {req.argv.size(), req.envp.size(), apple.size()},
                               strings, 128, limit, geometry) != api::ExecStackStatus::ok)
      return kTooBig;
    const uint64_t sp = geometry.sp;
    std::vector<uint8_t> frame(top - sp);
    size_t off = 0, string_pos = geometry.strings_begin - sp;
    auto put = [&](uint64_t value) {
      for (unsigned i = 0; i < 8; ++i) frame[off++] = (value >> (i * 8)) & 255;
    };
    if (req.dynamic) put(req.main.header);
    put(req.argv.size());
    for (std::span<const std::string> list :
         {std::span<const std::string>(req.argv), std::span<const std::string>(req.envp), apple}) {
      for (const auto& s : list) {
        put(sp + string_pos);
        std::memcpy(frame.data() + string_pos, s.c_str(), s.size() + 1);
        string_pos += s.size() + 1;
      }
      put(0);
    }
    // Prepare at the stopped-guest boundary before writing a single byte.
    api::GuestCopyRange output;
    if (!output.prepare(guest_memory_view(next), sp, frame.size(), api::MemoryProtection::write)
        || !output.copy_out(frame.data(), frame.size()))
      return d::EFAULT_;
    next.sp = sp;
    return 0;
  } catch (const std::bad_alloc&) {
    return d::ENOMEM_;
  }
}
int stage(const Guest& old, const Prepared& req, const Layout& layout,
          std::unique_ptr<Guest>& out, std::string& why) {
  try {
    why.clear();
    if (out.get() == &old) return d::EINVAL_; // the active image is never a staging slot
    if (req.main.segments.empty() || (req.dynamic && req.dyld.segments.empty()))
      return kBadImage;
    // The initial-loader contract uses a one-guest-page guard and a
    // provisional SP at stack top. The real argv frame is still checked
    // and written after all support mappings have been installed.
    if (layout.stack_top <= layout.stack_bottom) return d::EINVAL_;
    api::ImageStack stack{};
    stack.base = layout.stack_bottom;
    stack.size = layout.stack_top - layout.stack_bottom;
    stack.guard_size = kPageSize;
    stack.initial_rsp = layout.stack_top;

    auto next = std::make_unique<Guest>();
    std::optional<api::ImagePlan> main_plan, dyld_plan;
    std::vector<Segment> segments, interpreter;
    auto plan_image = [&](const Image& image, Role role, std::optional<api::ImagePlan>& plan,
                          std::vector<Segment>& mapped) {
      const auto st = contract::prepare_compatible_image(image, role, stack, plan, mapped);
      if (st == api::ImageStatus::ok) return 0;
      why = "image plan rejected (status " + std::to_string(static_cast<int>(st)) + ")";
      return st == api::ImageStatus::host_error ? d::ENOMEM_ : kBadImage;
    };
    if (int e = plan_image(req.main, req.dynamic ? Role::Main : Role::Static,
                           main_plan, segments)) return e;
    if (req.dynamic) {
      if (int e = plan_image(req.dyld, Role::Dyld, dyld_plan, interpreter)) return e;
      segments.insert(segments.end(), interpreter.begin(), interpreter.end());
    }
    segments.insert(segments.end(), layout.support.begin(), layout.support.end());
    next->mappings.reserve(segments.size());
    if (!next->install(segments, why))
      return why.starts_with("guest VM mapping failed") ||
             why.starts_with("guest VM protection failed") ? d::ENOMEM_ : kBadImage;
    const auto& entry_plan = req.dynamic ? dyld_plan : main_plan;
    next->pc = entry_plan ? entry_plan->entry_rip : (req.dynamic ? req.dyld.entry : req.main.entry);
    // Match the ARM entry contract before publishing a replacement, not
    // after discarding the old process image (PC=0 is never an entry).
    if (!next->pc || (next->pc & 3) || !next->translate(next->pc, 4, Execute))
      return kBadImage;
    next->pid = old.pid;
    next->budget = old.budget;  // do not replenish a process execution quota across exec
    next->cache_base = req.dynamic ? layout.cache_base : 0;
    next->cache_size = req.dynamic ? layout.cache_size : 0;
    const api::ImageStack& stack_layout = main_plan ? main_plan->stack : stack;
    if (int e = write_stack(*next, req, stack_layout.base, stack_layout.top(), layout.apple))
      return e;
    out.swap(next);
    return 0;
  } catch (const std::bad_alloc&) {
    return d::ENOMEM_;
  }
}

int stage(const Guest& old, const Prepared& req, const Layout& layout,
          Transaction& transaction, std::string& why) {
  if (transaction.pending()) return d::EAGAIN_;
  std::unique_ptr<Guest> next;
  if (int e = stage(old, req, layout, next, why)) return e;
  const auto& entry_image = req.dynamic ? req.dyld : req.main;
  const auto slice = [](const Image& image) {
    return image.arm64e ? api::ArchSlice::arm64e : api::ArchSlice::arm64;
  };
  const ImageTag tag{slice(req.main), slice(entry_image), entry_image.dyld_info};
  return transaction.publish(old, next, tag) ? 0 : d::EINVAL_;
}
}  // namespace cider::unrosetta2::exec
