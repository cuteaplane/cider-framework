// SPDX-License-Identifier: GPL-3.0-or-later
#include "spawn_actions.h"
#include "arch/arm64/vm/layout.h"

#include "darwin.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <bit>
#include <limits>
#include <new>
#include <span>
#include <utility>

namespace cider::unrosetta2::spawn {
namespace d = idroid::darwin;
namespace {

// ABI evidence, independently decoded as little-endian LP64 wire data (no
// imported SDK implementation):
// Apple OSS XNU bsd/sys/spawn_internal.h, _posix_spawn_args_desc,
// _posix_spawnattr, _psfa_action_t, _posix_spawn_file_actions;
// bsd/sys/spawn.h, and libsyscall/wrappers/spawn/posix_spawn.c.
// https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/spawn_internal.h
// https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/spawn/posix_spawn.c
// The 9-pair descriptor also appears in xnu-11417.101.15. The seven
// extension pointers are last in both the 248-byte and macOS 27 layouts.
// kernel/proc.cpp independently confirms file-action offsets/stride.
constexpr size_t kDescriptorSize = 144, kAttrSize = 248, kAttrSize27 = 256;
constexpr size_t kFileHeader = 8, kFileRecord = 1040, kPathMax = 1024;
constexpr size_t kMaxActions = 256;
constexpr int32_t kFdLimit = 512;  // current guest VFS slot capacity
constexpr uint16_t kSetPgroup = 0x2, kSetSigDefault = 0x4, kSetSigMask = 0x8;
constexpr uint16_t kSetExec = 0x40, kStartSuspended = 0x80, kCloexecDefault = 0x4000;
constexpr uint32_t kPluginHost = 1, kDatalessPolicy = 4;
constexpr uint64_t kCpuMonitorDefaults = 0xfe;  // PROC_POLICY_CPUMON_DEFAULTS
constexpr uint32_t kDarwinRoleUserInit = 7;  // last PRIO_DARWIN_ROLE in sys/resource_private.h
constexpr uint16_t kJetsamSet = 0x8000, kJetsamUseEffectivePriority = 0x1;
// bsd/sys/kern_memorystatus.h: IDLE_HEAD and DEFAULT aliases, then bands 0..210.
constexpr int32_t kJetsamIdleHead = -2, kJetsamMax = 210;
// Restrict this to flags actually understood by the current guest VFS.
constexpr uint32_t kOpenFlags = d::O_ACCMODE_ | d::O_NOFOLLOW_ | d::O_DIRECTORY_ |
    d::O_CLOEXEC_ | d::O_CLOFORK_ | d::O_NONBLOCK_ | d::O_NOCTTY_ | d::O_NOFOLLOW_ANY_ |
    d::O_SYMLINK_ | d::O_APPEND_ | d::O_EXCL_ | d::O_CREAT_ | d::O_TRUNC_ |
    d::O_SHLOCK_ | d::O_EXLOCK_ | 0x1000u /* O_RESOLVE_BENEATH */ | 0x2000u /* O_UNIQUE */;

template <class T>
T le(std::span<const uint8_t> bytes, size_t offset) {
  // Every caller uses a validated fixed-size record and a known field offset.
  T value = 0;
  for (size_t i = 0; i < sizeof(T); ++i)
    value |= static_cast<T>(static_cast<T>(bytes[offset + i]) << (8 * i));
  return value;
}
int32_t i32(std::span<const uint8_t> bytes, size_t offset) {
  return std::bit_cast<int32_t>(le<uint32_t>(bytes, offset));
}
bool range(uint64_t address, uint64_t size) {
  return address != 0 && size <= std::numeric_limits<uint64_t>::max() - address &&
         size <= std::numeric_limits<size_t>::max();
}
bool copy(const GuestRead& read, uint64_t address, std::span<uint8_t> bytes) {
  return range(address, bytes.size()) && read && read(address, bytes.data(), bytes.size());
}
bool all(std::span<const uint8_t> bytes, size_t offset, size_t size, uint8_t value = 0) {
  auto field = bytes.subspan(offset, size);
  return std::all_of(field.begin(), field.end(), [=](uint8_t b){ return b == value; });
}

bool fd_ok(int32_t fd) { return fd >= 0 && fd < kFdLimit; }
int validate_path(const std::string& path) {
  if (path.empty()) return d::ENOENT_;
  if (path.size() >= kPathMax) return d::ENAMETOOLONG_;
  if (path.find('\0') != std::string::npos) return d::EINVAL_;
  return 0;
}
int validate_action(const FileAction& action) {
  switch (action.kind) {
    case FileActionKind::Open:
      if (!fd_ok(action.fd)) return d::EBADF_;
      if ((action.flags & d::O_ACCMODE_) == d::O_ACCMODE_) return d::EINVAL_;
      if (action.flags & ~kOpenFlags) return d::ENOTSUP_;
      // This planner never requests special mode bits. The existing VFS
      // enforces guest permissions, umask and private writable view policy.
      if ((action.flags & d::O_CREAT_) && (action.mode & ~0777u))
        return d::ENOTSUP_;
      return validate_path(action.path);
    case FileActionKind::Close:
    case FileActionKind::Inherit:
      return fd_ok(action.fd) ? 0 : d::EBADF_;
    case FileActionKind::Dup2:
      return fd_ok(action.fd) && fd_ok(action.new_fd) ? 0 : d::EBADF_;
    case FileActionKind::Chdir:
      return validate_path(action.path);
  }
  return d::EINVAL_;
}

int record_path(std::span<const uint8_t> record, size_t offset, std::string& path) {
  const auto bytes = record.subspan(offset, kPathMax);
  auto end = std::find(bytes.begin(), bytes.end(), 0);
  if (end == bytes.end()) return d::ENAMETOOLONG_;
  if (end == bytes.begin()) return d::ENOENT_;
  path.assign(reinterpret_cast<const char*>(bytes.data()),
              static_cast<size_t>(end - bytes.begin()));
  return 0;
}

int file_actions(const GuestRead& read, uint64_t address, uint64_t size, Plan& plan) {
  if (!size) return 0;
  if (size < kFileHeader || size > kFileHeader + kMaxActions * kFileRecord ||
      (size - kFileHeader) % kFileRecord) return d::EINVAL_;
  // Libsyscall supplies the used count, not capacity. Copy the bounded block
  // once so the count and all records belong to the same guest snapshot.
  std::vector<uint8_t> bytes(static_cast<size_t>(size));
  if (!copy(read, address, bytes)) return d::EFAULT_;
  const int32_t alloc = i32(bytes, 0), count = i32(bytes, 4);
  if (alloc < 0 || count < 0 || alloc < count ||
      static_cast<uint64_t>(count) != (size - kFileHeader) / kFileRecord)
    return d::EINVAL_;
  plan.actions.reserve(static_cast<size_t>(count));
  for (int32_t i = 0; i < count; ++i) {
    auto record = std::span<const uint8_t>(bytes).subspan(
        kFileHeader + static_cast<size_t>(i) * kFileRecord, kFileRecord);
    FileAction action;
    switch (le<uint32_t>(record, 0)) {
      case 0:
        action.kind = FileActionKind::Open;
        action.fd = i32(record, 4);
        action.flags = le<uint32_t>(record, 8);
        action.mode = le<uint16_t>(record, 12);
        if (int e = record_path(record, 14, action.path)) return e;
        break;
      case 1:
        action.kind = FileActionKind::Close;
        action.fd = i32(record, 4);
        break;
      case 2:
        action.kind = FileActionKind::Dup2;
        action.fd = i32(record, 4);
        action.new_fd = i32(record, 8);
        break;
      case 3:
        action.kind = FileActionKind::Inherit;
        action.fd = i32(record, 4);
        break;
      case 5:
        action.kind = FileActionKind::Chdir;
        if (int e = record_path(record, 8, action.path)) return e;
        break;
      case 4:  // Mach fileport duplication needs its own verified rights path.
      case 6:  // Descriptor-based cwd changes not part of this initial subset.
        return d::ENOTSUP_;
      default:
        return d::EINVAL_;
    }
    if (int e = validate_action(action)) return e;
    plan.actions.push_back(std::move(action));
  }
  return 0;
}

int attributes(const GuestRead& read, std::span<const uint8_t> descriptor, Plan& plan) {
  auto& out = plan.attrs;
  const uint64_t size = le<uint64_t>(descriptor, 0);
  const uint64_t address = le<uint64_t>(descriptor, 8);
  if (!size) return 0;
  if (size != kAttrSize && size != kAttrSize27)
    return size < 16 ? d::EINVAL_ : d::ENOTSUP_;
  std::array<uint8_t, kAttrSize27> bytes{};
  if (!copy(read, address, std::span<uint8_t>(bytes).first(static_cast<size_t>(size))))
    return d::EFAULT_;
  const uint16_t flags = le<uint16_t>(bytes, 0);
  if (flags & ~(kSetPgroup | kSetSigDefault | kSetSigMask | kSetExec |
                kStartSuspended | kCloexecDefault))
    return d::ENOTSUP_;
  // The SETEXEC publication point can install the hold before NOTE_EXEC.
  // A creating spawn would also need a parent/child publication handshake.
  const bool replace27 = size == kAttrSize27 && (flags & kSetExec);
  if ((flags & kStartSuspended) && !replace27) return d::ENOTSUP_;
  out.start_suspended = flags & kStartSuspended;

  // libsyscall mirrors descriptor pairs 2..8 in the attr tail. Only the
  // descriptor supplies addresses to follow. Never trust an extra pointer
  // here, including the conclave ID at +240 (248) or +248 (256).
  constexpr size_t first_extension = 32;
  constexpr size_t pointer_bytes = (kDescriptorSize - first_extension) / 2;
  const size_t pointers = size - pointer_bytes;
  for (size_t i = 0; i < pointer_bytes; i += 8) {
    const uint64_t mirror = le<uint64_t>(bytes, pointers + i);
    if (!mirror) continue;
    const uint64_t target = le<uint64_t>(descriptor, first_extension + 2 * i + 8);
    if (!target) return d::ENOTSUP_;
    if (mirror != target) return d::EINVAL_;
  }

  // libsyscall's setcpumonitor_default requests the system defaults as
  // (PROC_POLICY_CPUMON_DEFAULTS, 0), not a custom percentage or interval.
  const uint64_t percent = le<uint64_t>(bytes, 40);
  if ((percent && percent != kCpuMonitorDefaults) || le<uint64_t>(bytes, 48))
    return d::ENOTSUP_;

  // libsyscall initializes the obsolete coalition ID to 1 and unset limits/
  // subtypes to -1. A zero-initialized descriptor is also valid.
  if (!all(bytes, 16, 20) || le<uint64_t>(bytes, 56) > 1 ||
      !all(bytes, 92, 14) || !all(bytes, 132, 16))
    return d::ENOTSUP_;
  // 26B131 xpcproxy passes psa_options and psa_dataless_iopolicy when
  // starting an app. The plugin-host hint already matches the translated
  // CPU configuration. The local VFS has no dataless file provider.
  // Preserve the existing CPU policy and reject unknown option bits.
  const uint32_t options = le<uint32_t>(bytes, 128);
  const uint32_t dataless = le<uint32_t>(bytes, 152);
  if ((!replace27 && options) || (options & ~(kPluginHost | kDatalessPolicy)) ||
      dataless != ((options & kDatalessPolicy) ? 6u : 0u))
    return d::ENOTSUP_;
  // macOS 27 libsystem_kernel setters use +106 for CSM, +172 (u32) for
  // task security and +176 (u8) for sanitizers. The 248-byte ABI instead
  // has a u16 security word at +170. Do not interpret padding as policy.
  if (size == kAttrSize27) {
    if (bytes[106] || !all(bytes, 172, 5)) return d::ENOTSUP_;
    // 26B131 posix_spawnattr_set_platform_np stores a u32 at +108.
    // Only macOS and Mac Catalyst are supported on this desktop.
    plan.requested_platform = le<uint32_t>(bytes, 108);
    if (plan.requested_platform && plan.requested_platform != 1 && plan.requested_platform != 6)
      return d::ENOTSUP_;
  } else if (le<uint32_t>(bytes, 108) || le<uint16_t>(bytes, 170)) {
    return d::ENOTSUP_;
  }
  // set_crash_count_np writes two advisory u32s (count, throttle timeout)
  // at +172/+176 or +180/+184 on macOS 27. The following kqworkloop and
  // conclave limits are always the last three words before the mirrors.
  if (!all(bytes, pointers - 12, 12)) return d::ENOTSUP_;
  // App type, QoS clamp, Darwin role and crash/launch policy are advisory
  // in the guest. +88 encodes PRIO_DARWIN_ROLE, not a Mach task_role_t.
  if (le<uint32_t>(bytes, 36) > 0x700 || le<uint64_t>(bytes, 80) > 3 ||
      le<uint32_t>(bytes, 88) > kDarwinRoleUserInit ||
      le<uint32_t>(bytes, 148) > 0xf ||
      (bytes[168] > 1 && !(replace27 && bytes[168] == 3)))
    return d::ENOTSUP_;

  const uint16_t jetsam = le<uint16_t>(bytes, 64);
  if (jetsam) {
    // setjetsam_ext sets priority independently of coalition membership.
    // Memory limits and fatal/other policy bits remain unsupported.
    if (jetsam != kJetsamSet && jetsam != (kJetsamSet | kJetsamUseEffectivePriority))
      return d::ENOTSUP_;
    const int32_t priority = i32(bytes, 68);
    if (priority < kJetsamIdleHead || priority > kJetsamMax) return d::EINVAL_;
    out.jetsam_flags = jetsam;
    out.jetsam_priority = priority;
  }
  for (size_t offset : {68u, 72u, 76u, 112u, 116u, 120u, 124u}) {
    if (offset == 68 && jetsam) continue;
    const int32_t value = i32(bytes, offset);
    if (value != 0 && value != -1) return d::ENOTSUP_;
  }
  if (flags & kSetExec) out.setexec = true;
  if (flags & kSetPgroup) {
    const int32_t pg = i32(bytes, 12);
    if (pg < 0) return d::EINVAL_;
    out.pgroup = pg;
  }
  if (flags & kSetSigDefault) out.sigdefault = le<uint32_t>(bytes, 4);
  if (flags & kSetSigMask) {
    // Darwin SIGKILL=9 and SIGSTOP=17 cannot be blocked. The XNU spawn
    // activation path masks these out; never ask a callback to block either.
    constexpr uint32_t unmaskable = (1u << 8) | (1u << 16);
    out.sigmask = le<uint32_t>(bytes, 8) & ~unmaskable;
  }
  out.cloexec_default = (flags & kCloexecDefault) != 0;
  return 0;
}

int callback_error(int error) { return error < 0 ? d::EIO_ : error; }
}  // namespace

int parse(const GuestRead& read, uint64_t desc, Plan& out) {
  try {
    Plan staged;
    if (desc) {
      std::array<uint8_t, kDescriptorSize> descriptor{};
      if (!copy(read, desc, descriptor)) return d::EFAULT_;
      // Require coherent size/address pairs. Reject every unsupported
      // extension without interpreting its contents as host state.
      for (size_t index = 0; index < kDescriptorSize; index += 16) {
        const auto size = le<uint64_t>(descriptor, index);
        const auto address = le<uint64_t>(descriptor, index + 8);
        if (size && !range(address, size)) return d::EFAULT_;
        if (!size && address) return d::EINVAL_;
        if (index == 48 && size) {
          // _posix_spawn_mac_policy_extensions: {alloc, count, entries...};
          // Sandbox is applied by user-space secinitd after exec on Darwin.
          if (size < 8 + 0x90 || size > 8 + 64 * 0x90) return d::EINVAL_;
          std::vector<uint8_t> block(size);
          if (!copy(read, address, block)) return d::EFAULT_;
          const uint32_t count = le<uint32_t>(block, 4);
          if (count > 64 || 8 + count * 0x90 > size) return d::EINVAL_;
          for (uint32_t i = 0; i < count; ++i) {
            const char* name = reinterpret_cast<const char*>(
                block.data() + 8 + static_cast<size_t>(i) * 0x90);
            if (std::strncmp(name, "Sandbox", 128) == 0)
              staged.sandbox_requested = true;
          }
          continue;
        }
        if (index == 80 && size) {
          // XNU expects the complete _posix_spawn_persona_info: five
          // 32-bit fields, NGROUPS (16) gids and the membership uid.
          std::array<uint8_t, 88> persona{};
          if (size != persona.size()) return d::ERANGE_;
          if (!copy(read, address, persona)) return d::EFAULT_;
          continue;
        }
        if (index == 64 && size) {
          // LP64 _posix_spawn_coalition_info, see kernel/proc.cpp.
          std::array<uint8_t, 48> bytes{};
          if (size != bytes.size()) return d::ENOTSUP_;
          if (!copy(read, address, bytes)) return d::EFAULT_;
          auto& groups = staged.attrs.coalitions.emplace();
          for (size_t i = 0; i < groups.size(); ++i)
            for (size_t j = 0; j < groups[i].size(); ++j)
              groups[i][j] = le<uint64_t>(bytes, 24 * i + 8 * j);
          continue;
        }
        if (index == 128 && size) {
          // _posix_spawnattr_set_conclave_id_np: fixed 128-byte label.
          std::array<uint8_t, 128> block{};
          if (size != block.size()) return d::EINVAL_;
          if (!copy(read, address, block)) return d::EFAULT_;
          const auto end = std::find(block.begin(), block.end(), 0);
          if (end == block.end()) return d::EINVAL_;
          staged.conclave.assign(reinterpret_cast<const char*>(block.data()),
                                 static_cast<size_t>(end - block.begin()));
          continue;
        }
        if (index == 32 && size) {
          // XNU requires at least one port action, an exact count and no
          // more than one 16 KiB guest page of port actions.
          if (size < 8 + 24 || size > arch::arm64::kPageSize || (size - 8) % 24)
            return d::EINVAL_;
          std::vector<uint8_t> block(size);
          if (!copy(read, address, block)) return d::EFAULT_;
          const uint32_t count = le<uint32_t>(block, 4);
          if (count != (size - 8) / 24) return d::EINVAL_;
          for (uint32_t i = 0; i < count; ++i) {
            const size_t off = 8 + 24 * i;
            const uint32_t kind = le<uint32_t>(block, off);
            const uint32_t name = le<uint32_t>(block, off + 8);
            const uint32_t which = le<uint32_t>(block, off + 20);
            switch (kind) {
              case 0:  // PSPA_SPECIAL: bootstrap, access, debug control, resource notify
                if (which != 4 && which != 9 && which != 10 && which != 11)
                  return d::EINVAL_;
                staged.special_ports.push_back({which, name});
                break;
              case 1: case 5: staged.validate_ports.push_back(name); break;
              case 2: staged.audit_ports.push_back(name); break;
              case 3: staged.watch_ports.push_back(name); break;
              case 4:
                if (staged.registered_ports.size() == 3) return d::EINVAL_;
                staged.registered_ports.push_back(name);
                break;
              default: return d::EINVAL_;
            }
          }
          continue;
        }
        if (index >= 32 && size) {
          if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
            std::fprintf(stderr, "unrosetta2: unsupported spawn extension offset=%zu size=%llu\n",
                         index, static_cast<unsigned long long>(size));
          return d::ENOTSUP_;
        }
      }
      if (int e = attributes(read, descriptor, staged)) return e;
      if (int e = file_actions(read, le<uint64_t>(descriptor, 24),
                               le<uint64_t>(descriptor, 16), staged))
        return e;
    }
    out = std::move(staged);
    return 0;
  } catch (const std::bad_alloc&) {
    return d::ENOMEM_;
  }
}

int validate_apply(const Plan& plan, const ApplyHooks& hooks) {
  if (!plan.watch_ports.empty() && !hooks.validate_watch_port) return d::ENOTSUP_;
  if (plan.actions.size() > kMaxActions) return d::EINVAL_;
  if (plan.attrs.pgroup && *plan.attrs.pgroup < 0) return d::EINVAL_;
  for (const auto& action : plan.actions)
    if (int e = validate_action(action)) return e;
  if ((!plan.actions.empty() && !hooks.file_action) ||
      (!plan.attrs.empty() && !hooks.attributes)) return d::ENOTSUP_;
  return 0;
}

int apply(const Plan& plan, const ApplyHooks& hooks) {
  if (int e = validate_apply(plan, hooks)) return e;
  try {
    for (const auto& action : plan.actions)
      if (int e = callback_error(hooks.file_action(action))) return e;
    return plan.attrs.empty() ? 0 : callback_error(hooks.attributes(plan.attrs));
  } catch (const std::bad_alloc&) {
    return d::ENOMEM_;
  }
}

}  // namespace cider::unrosetta2::spawn
