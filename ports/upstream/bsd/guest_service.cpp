// SPDX-License-Identifier: GPL-3.0-or-later
#include "guest_service.h"
#include "guest_vfs.h"
#include "darwin.h"
#include "gen/trap_names.inc"
#include "fileport.h"
#include "ipc.h"
#include "path.h"
#include "proc.h"
#include "readahead.h"
#include "sem.h"
#include "shm.h"
#include "signals.h"
#include "trap.h"
#include "wall_clock.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <limits.h>
#include <memory>
#include <new>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>
#include <fcntl.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace cider::upstream::bsd {
namespace {
namespace d = idroid::darwin;
using namespace idroid::gen;
constexpr size_t kPathMax = 1024;
// Like a host short read/write, a large valid request can make partial progress.
// Always validate the *entire* guest range before issuing any I/O.
constexpr size_t kIoChunk = 16u << 20;  // match WSM read/write staging cap
constexpr uint32_t kGetWinsize = 0x40087468;  // Darwin _IOR('t',104,struct winsize)
constexpr uint32_t kSetWinsize = 0x80087467;  // Darwin _IOW('t',103,struct winsize)
constexpr uint32_t kGetPgrp = 0x40047477;     // Darwin _IOR('t',119,pid_t)
constexpr uint32_t kSetPgrp = 0x80047476;     // Darwin _IOW('t',118,pid_t)
// Mirrors guest_vfs.cpp's maximum non-bulk attrlist record size.
constexpr size_t kAttrStaging = 16u << 10;
// Darwin XATTR_SIZE_MAX: larger setxattr values fail with E2BIG.
constexpr uint64_t kXattrSizeMax = 65536;
// dyld page-in linking ABI (mach/dyld_pager.h): at most five mwl_region
// entries and a fixed mwl_info_hdr v7 header at the start of the info blob.
constexpr uint32_t kMwlMaxRegions = 5;
constexpr uint32_t kMwlInfoHeaderSize = 40;
constexpr size_t kPersonaInfoV1Size = 344;
constexpr size_t kPersonaInfoSize = 348;  // V2 appends persona_uid

struct PersonaTable {
  idroid::shm::Lock lock;
  uint32_t next_id;
  int n;
  uint8_t info[64][kPersonaInfoSize];
};
static_assert(sizeof(PersonaTable) <= 32 * 1024);

void persona_fill(uint8_t* info, uint32_t id, int32_t type, uint32_t uid,
                  const char* name) {
  std::memset(info, 0, kPersonaInfoSize);
  const uint32_t version = 2;  // PERSONA_INFO_V2
  std::memcpy(info + 0, &version, 4);
  std::memcpy(info + 4, &id, 4);
  std::memcpy(info + 8, &type, 4);
  std::memcpy(info + 12, &uid, 4);
  std::memcpy(info + 84, &uid, 4);
  std::snprintf(reinterpret_cast<char*>(info + 88), 256, "%s", name);
  std::memcpy(info + 344, &uid, 4);
}

PersonaTable* persona_table() {
  auto* table = static_cast<PersonaTable*>(
      idroid::proc::shared_slot("personas", sizeof(PersonaTable)));
  if (!table) return nullptr;
  idroid::shm::Hold hold(table->lock);
  if (table->n == 0) {
    persona_fill(table->info[0], 1000, 5 /*PERSONA_DEFAULT*/, 501,
                 "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5");
    persona_fill(table->info[1], 1001, 6 /*PERSONA_SYSTEM_PROXY*/, 0,
                 "systemproxy");
    table->n = 2;
    table->next_id = 2;
  }
  return table;
}

// Darwin sys/fcntl.h code-signature attachment commands.
constexpr int kDarwinF_ADDFILESIGS = 61;
constexpr int kDarwinF_ADDFILESIGS_FOR_DYLD_SIM = 83;
constexpr int kDarwinF_ADDFILESIGS_RETURN = 97;
constexpr int kDarwinF_ADDFILESIGS_INFO = 103;
constexpr int kDarwinF_CHECK_LV = 98;
// 64-bit fsignatures_t fields before the F_ADDFILESIGS_INFO output area.
constexpr size_t kFsignaturesInputSize = 32;
constexpr size_t kFsignaturesCompatInputSize = 24;
constexpr size_t kFsignaturesInfoOutputSize = 56;

using CopyRange = api::GuestCopyRange;
constexpr auto Read = api::MemoryProtection::read;
constexpr auto Write = api::MemoryProtection::write;
Result copy_out(const api::GuestMemoryView& g, uint64_t addr, const void* src, size_t n) {
  api::SpanGuestCopy backend(g);
  api::VmError error{};
  const auto copy = api::bind_guest_copy_operations(backend);
  return {.err = copy.copy_out(addr, src, n, error) == api::VmStatus::ok ? 0 : d::EFAULT_};
}
Result read_guest_bytes(const api::GuestMemoryView& g, uint64_t address,
                        void* out, size_t size) {
  CopyRange range;
  if (!range.prepare(g, address, size, Read) || !range.copy_in(out, size))
    return {.err = d::EFAULT_};
  return {};
}
// XNU kpersona_populate / kpersona_copyout: the caller supplies the version,
// not a capacity. Never expose the unused group fields from an ALLOC record.
Result persona_copyout(const api::GuestMemoryView& g, uint64_t addr, const uint8_t* record) {
  uint32_t version;
  if (Result r = read_guest_bytes(g, addr, &version, sizeof version); r.err) return r;
  if (version != 1 && version != 2) return {.err = d::EINVAL_};
  uint8_t out[kPersonaInfoSize]{};
  std::memcpy(out, &version, sizeof version);
  std::memcpy(out + 4, record + 4, 8);  // persona_id, persona_type
  const char* name = reinterpret_cast<const char*>(record + 88);
  std::memcpy(out + 88, name, strnlen(name, 255));
  if (version == 2) std::memcpy(out + kPersonaInfoV1Size, record + kPersonaInfoV1Size, 4);
  return copy_out(g, addr, out, version == 1 ? kPersonaInfoV1Size : kPersonaInfoSize);
}
Result persona_call(const api::GuestMemoryView& g, const uint64_t* a) {
  const uint32_t op = static_cast<uint32_t>(a[0]);
  const int32_t self = idroid::proc::self_pid();
  int32_t about = self;
  if (op == 6) {
    // PIDINFO takes a pid_t pointer, not an optional self selector. XNU
    // checks permission before looking up the pid and ignores the flags.
    if (Result r = read_guest_bytes(g, a[3], &about, sizeof about); r.err) return r;
    if (about != self && idroid::proc::cred().euid != 0) return {.err = d::EPERM_};
  } else if (op == 10) {
    uint32_t token[8];
    if (Result r = read_guest_bytes(g, a[3], token, sizeof token); r.err) return r;
    about = static_cast<int32_t>(token[5]);
  }
  const uint32_t current = idroid::proc::persona_of_pid(about);
  if (std::getenv("UNROSETTA2_TRACE_PERSONA"))
    std::fprintf(stderr,
                 "unrosetta2-persona self=%d op=%u about=%d info=0x%llx idp=0x%llx current=%u flags=%#x\n",
                 self, op, about, static_cast<unsigned long long>(a[2]),
                 static_cast<unsigned long long>(a[3]), current, static_cast<uint32_t>(a[1]));
  if ((op == 4 || op == 6 || op == 10) && current == idroid::proc::kNoPersona)
    return {.err = d::ESRCH_};
  PersonaTable* table = persona_table();
  if (!table) return {.err = d::ENOMEM_};
  idroid::shm::Hold hold(table->lock);
  auto id_of = [&](int i) {
    uint32_t v = 0;
    std::memcpy(&v, table->info[i] + 4, 4);
    return v;
  };
  auto type_of = [&](int i) {
    int32_t v = 0;
    std::memcpy(&v, table->info[i] + 8, 4);
    return v;
  };
  switch (op) {
    case 1: case 2: {  // ALLOC, PALLOC
      if (!a[2] || table->n >= 64) return {.err = d::EINVAL_};
      uint8_t info[kPersonaInfoSize];
      if (Result r = read_guest_bytes(g, a[2], info, sizeof info); r.err) return r;
      uint32_t id = 0;
      std::memcpy(&id, info + 4, 4);
      if (id == 0 || id == 0xffffffffu) id = 1000 + table->next_id++;
      std::memcpy(info + 4, &id, 4);
      std::memcpy(table->info[table->n++], info, sizeof info);
      if (a[3]) {
        if (Result r = copy_out(g, a[3], &id, sizeof id); r.err) return r;
      }
      return {};
    }
    case 3: {  // DEALLOC (id*)
      uint32_t id = 0;
      if (a[3]) {
        if (Result r = read_guest_bytes(g, a[3], &id, sizeof id); r.err) return r;
      }
      for (int i = 0; i < table->n; ++i) {
        if (id_of(i) != id) continue;
        std::memmove(table->info[i], table->info[i + 1],
                     kPersonaInfoSize * (table->n - i - 1));
        --table->n;
        return {};
      }
      return {.err = d::ESRCH_};
    }
    case 4: case 5: case 6: case 10: {  // GET, INFO, PIDINFO, PIDINFO by audit token
      uint32_t id = current;
      if (op == 5) {
        if (Result r = read_guest_bytes(g, a[3], &id, sizeof id); r.err) return r;
        if (!id) id = current;
      }
      for (int i = 0; i < table->n; ++i) {
        if (id_of(i) != id) continue;
        if (op == 4) return copy_out(g, a[3], &id, sizeof id);
        return persona_copyout(g, a[2], table->info[i]);
      }
      return {.err = d::ESRCH_};
    }
    case 7: case 9: {  // FIND, FIND_BY_TYPE
      int32_t want_type = -1;
      if (op == 9 && a[2]) {
        uint8_t info[kPersonaInfoSize];
        if (Result r = read_guest_bytes(g, a[2], info, sizeof info); r.err) return r;
        std::memcpy(&want_type, info + 8, 4);
      }
      uint64_t cap = 0;
      if (a[4]) {
        if (Result r = read_guest_bytes(g, a[4], &cap, sizeof cap); r.err) return r;
      }
      uint64_t found = 0;
      for (int i = 0; i < table->n; ++i) {
        if (op == 9 && type_of(i) != want_type) continue;
        if (a[3] && found < cap) {
          const uint32_t id = id_of(i);
          if (Result r = copy_out(g, a[3] + 4 * found, &id, sizeof id); r.err) return r;
        }
        ++found;
      }
      if (a[4]) {
        if (Result r = copy_out(g, a[4], &found, sizeof found); r.err) return r;
      }
      return {};
    }
    default:
      return {.err = d::ENOSYS_};
  }
}
int copy_in_string(const api::GuestMemoryView& g, uint64_t addr, std::string& path) {
  switch (api::copy_guest_string(g, addr, kPathMax, path)) {
    case api::GuestStringStatus::ok: return 0;
    case api::GuestStringStatus::fault: return d::EFAULT_;
    case api::GuestStringStatus::too_long: return d::ENAMETOOLONG_;
  }
  return d::EFAULT_;
}

uint32_t guest_euid() {
  // Standalone VFS clients don't have the boot kernel's process table.
  return idroid::proc::guest_pid_of_signal_safe(::getpid()) > 0 ? idroid::proc::cred().euid : 0;
}

Result copy_stat(const api::GuestMemoryView& g, uint64_t dst, const struct stat& st,
                 uint32_t flags, bool legacy) {
  d::stat64_ s{};
  d::stat_from_linux(st, &s);
  s.flags = flags;
  if (!legacy) return copy_out(g, dst, &s, sizeof(s));
  const auto old = cider::upstream::bsd_abi::stat_inode32(s);
  return copy_out(g, dst, &old, sizeof(old));
}

Result io(Vfs& fs, const api::GuestMemoryView& g, const uint64_t* a, bool writing,
          bool positional, const uint64_t* guard_id = nullptr, bool try_pipe = false) {
  const int fd = static_cast<int>(a[0]);
  if (int e = fs.check_io(fd, writing, guard_id)) return {.err = e};
  if (a[2] == 0) return {};
  if (a[2] > INT64_MAX) return {.err = d::EINVAL_};
  CopyRange range;
  if (!range.prepare(g, a[1], a[2], writing ? Read : Write)) return {.err = d::EFAULT_};
  // Only transfer the prefix supplied by read(2) or staged from the guest.
  // Clearing the entire request here would dirty up to 16 MiB even at EOF.
  const auto chunk = std::min<uint64_t>(kIoChunk, a[2]);
  auto buf = std::make_unique_for_overwrite<uint8_t[]>(chunk);
  const int64_t off = positional ? static_cast<int64_t>(a[3]) : 0;
  if (writing) {
    if (!range.copy_in(buf.get(), chunk)) return {.err = d::EFAULT_};
    return fs.write(fd, buf.get(), chunk, positional ? &off : nullptr, guard_id);
  }
  auto r = fs.read(fd, buf.get(), chunk, positional ? &off : nullptr, try_pipe);
  if (!r.err) range.copy_out(buf.get(), r.v0);
  return r;
}
Result vectored_io(Vfs& fs, const api::GuestMemoryView& g, const uint64_t* a,
                   bool writing, const uint64_t* guard_id = nullptr) {
  struct DarwinIoVec {
    uint64_t base;
    uint64_t len;
  };
  static_assert(sizeof(DarwinIoVec) == 16);
  const int fd = static_cast<int>(a[0]);
  if (int e = fs.check_io(fd, writing, guard_id)) return {.err = e};
  const int64_t count = static_cast<int32_t>(a[2]);
  if (count < 0 || count > 1024) return {.err = d::EINVAL_};
  if (count == 0) return {};
  CopyRange table;
  const size_t table_bytes = static_cast<size_t>(count) * sizeof(DarwinIoVec);
  if (!table.prepare(g, a[1], table_bytes, Read)) return {.err = d::EFAULT_};
  std::vector<DarwinIoVec> vecs(static_cast<size_t>(count));
  table.copy_in(vecs.data(), table_bytes);
  std::vector<CopyRange> ranges(static_cast<size_t>(count));
  uint64_t total = 0;
  for (size_t i = 0; i < vecs.size(); ++i) {
    if (vecs[i].len > UINT64_MAX - total) return {.err = d::EINVAL_};
    total += vecs[i].len;
    if (!vecs[i].len) continue;
    if (!ranges[i].prepare(g, vecs[i].base, vecs[i].len, writing ? Read : Write))
      return {.err = d::EFAULT_};
  }
  if (!total) return {};
  const size_t chunk = static_cast<size_t>(std::min<uint64_t>(total, kIoChunk));
  auto flat = std::make_unique_for_overwrite<uint8_t[]>(chunk);
  if (!writing) {
    auto r = fs.read(fd, flat.get(), chunk, nullptr);
    if (r.err) return r;
    uint64_t left = r.v0;
    size_t off = 0;
    for (size_t i = 0; i < vecs.size() && left; ++i) {
      const size_t n = static_cast<size_t>(std::min<uint64_t>(vecs[i].len, left));
      if (n) ranges[i].copy_out(flat.get() + off, n);
      off += n;
      left -= n;
    }
    return r;
  }
  uint64_t written = 0;
  size_t vi = 0;
  uint64_t voff = 0;
  while (written < total) {
    size_t filled = 0;
    while (filled < chunk && vi < vecs.size()) {
      if (voff >= vecs[vi].len) {
        ++vi;
        voff = 0;
        continue;
      }
      const size_t n = static_cast<size_t>(
          std::min<uint64_t>(vecs[vi].len - voff, chunk - filled));
      if (n) {
        CopyRange part;
        // The vector was validated above; read the slice at its current offset.
        if (!part.prepare(g, vecs[vi].base + voff, n, Read)) return {.err = d::EFAULT_};
        if (!part.copy_in(flat.get() + filled, n)) return {.err = d::EFAULT_};
      }
      filled += n;
      voff += n;
    }
    if (!filled) break;
    auto r = fs.write(fd, flat.get(), filled, nullptr, guard_id);
    if (r.err) {
      if (written) return {.v0 = written};
      return r;
    }
    written += r.v0;
    if (r.v0 < filled) break;
  }
  return {.v0 = written};
 }
Result time_of_day(const GuestBsdContext& context, const uint64_t* a) {
  if (!context.absolute_ticks) return {.err = d::ENOSYS_};
  const auto& g = context.memory;
  using Time = cider::upstream::bsd_abi::WallTimeval;
  struct Zone { int32_t minutes_west, dst; };
  CopyRange tv, tz, ticks;
  if ((a[0] && !tv.prepare(g, a[0], sizeof(Time), Write)) ||
      (a[1] && !tz.prepare(g, a[1], sizeof(Zone), Write)) ||
      (a[2] && !ticks.prepare(g, a[2], sizeof(uint64_t), Write)))
    return {.err = d::EFAULT_};
  Time val{};
  const auto status = cider::upstream::bsd_abi::sample_wall_time(val);
  if (status.host_status < 0) return {.err = d::err(status.host_errno)};
  Zone zone{};
  uint64_t absolute = context.absolute_ticks(context.execution_context);
  if (a[0]) tv.copy_out(&val, sizeof(val));
  if (a[1]) tz.copy_out(&zone, sizeof(zone));
  if (a[2]) ticks.copy_out(&absolute, sizeof(absolute));
  return {};
}
Result entropy(const api::GuestMemoryView& g, uint64_t dst, uint64_t n) {
  std::array<uint8_t, 256> bytes;
  if (n > bytes.size()) return {.err = d::EINVAL_};
  CopyRange range;
  if (!range.prepare(g, dst, n, Write)) return {.err = d::EFAULT_};
  size_t filled = 0;
  while (filled != n) {
    ssize_t got = ::getrandom(bytes.data() + filled, n - filled, 0);
    if (got < 0 && errno == EINTR) continue;
    if (got <= 0) return {.err = got ? d::err(errno) : d::EIO_};
    filled += size_t(got);
  }
  range.copy_out(bytes.data(), n);
  return {};
}
void store_u32(uint8_t* dst, size_t offset, uint32_t value) {
  std::memcpy(dst + offset, &value, sizeof(value));
}
void store_u64(uint8_t* dst, size_t offset, uint64_t value) {
  std::memcpy(dst + offset, &value, sizeof(value));
}
// Minimal proc_info for the isolated guest profile. Layouts follow XNU's
// bsd/sys/proc_info.h and proc_info_private.h as used by launchd's PIDINFO,
// SETCONTROL, and SET_DYLD_IMAGES probes and by secinitd's cross-PID code
// identity checks. No host process data or guest pointer is ever exposed:
// cross-PID answers come only from the host-owned GuestBsdContext lookup,
// and an isolated profile without one still reports ESRCH for every other PID.
Result proc_info(const api::GuestMemoryView& g, const GuestBsdContext& context, int pid,
                 int64_t start_sec, int32_t start_usec, std::string_view executable,
                 const uint64_t* a) {
  const int32_t call = static_cast<int32_t>(a[0]);
  const int32_t req_pid = static_cast<int32_t>(a[1]);
  const uint64_t buf = a[4];
  const uint64_t cap = a[5];

  auto copy_result = [&](const void* data, size_t len) -> Result {
    if (cap > static_cast<uint64_t>(INT32_MAX) || cap < len) return {.err = d::ENOMEM_};
    Result copied = copy_out(g, buf, data, len);
    if (copied.err) return copied;
    return {.v0 = static_cast<uint64_t>(len)};
  };
  if (call != 2) {  // PROC_INFO_CALL_PIDINFO
    switch (call) {
      case 5:   // SETCONTROL
      case 8:   // DIRTYCONTROL
        return {};
      case 14:  // UDATA_INFO
        return {};
      case 15:  // SET_DYLD_IMAGES: XNU records only the calling process's range
        if (req_pid != pid) return {.err = d::EINVAL_};
        return {};
      default:
        return {.err = d::ENOTSUP_};
    }
  }

  const bool self_target = req_pid == 0 || req_pid == pid;
  if (!self_target && req_pid < 0) return {.err = d::ESRCH_};
  GuestProcessInfo remote{};
  if (!self_target &&
      (!context.lookup_process ||
       !context.lookup_process(context.process_context, req_pid, remote)))
    return {.err = d::ESRCH_};

  const int target = self_target ? pid : req_pid;
  const int32_t target_ppid =
      self_target ? static_cast<int32_t>(context.parent_pid) : remote.ppid;
  const std::string_view target_executable =
      self_target ? executable
                  : std::string_view(remote.executable,
                                     strnlen(remote.executable, sizeof remote.executable));
  auto can_inspect_target = [&]() -> bool {
    if (self_target) return true;
    GuestProcessInfo caller{};
    if (!context.lookup_process ||
        !context.lookup_process(context.process_context, pid, caller))
      return false;
    return caller.euid == 0 || caller.euid == remote.euid;
  };
  auto fill_bsdinfo = [&](uint8_t* b) {
    std::memset(b, 0, 136);
    store_u32(b, 0, 0x10);  // pbi_flags: PROC_FLAG_LP64
    store_u32(b, 4, 2);     // pbi_status: SRUN
    store_u32(b, 12, static_cast<uint32_t>(target));
    store_u32(b, 16, static_cast<uint32_t>(target_ppid));  // pbi_ppid
    if (!self_target) {
      store_u32(b, 20, remote.euid);   // pbi_uid
      store_u32(b, 24, remote.egid);   // pbi_gid
      store_u32(b, 28, remote.ruid);   // pbi_ruid
      store_u32(b, 32, remote.rgid);   // pbi_rgid
      store_u32(b, 36, remote.svuid);  // pbi_svuid
      store_u32(b, 40, remote.svgid);  // pbi_svgid
    }
    // Self PIDINFO keeps the single-process profile's zeroed credential view.
    store_u32(b, 100, static_cast<uint32_t>(target));  // pbi_pgid
    const int64_t tv_sec = self_target ? start_sec : remote.start_sec;
    const int32_t tv_usec = self_target ? start_usec : remote.start_usec;
    store_u64(b, 120, static_cast<uint64_t>(tv_sec > 0 ? tv_sec : 0));
    store_u64(b, 128, static_cast<uint64_t>(tv_usec >= 0 ? tv_usec : 0));
  };
  auto fill_taskinfo = [](uint8_t* b) {
    std::memset(b, 0, 96);
    store_u64(b, 0, 1ULL << 32);   // pti_virtual_size: no host mapping accounting
    store_u64(b, 8, 64ULL << 20);  // pti_resident_size
    store_u32(b, 84, 1);           // pti_threadnum
    store_u32(b, 88, 1);           // pti_numrunning
  };
  auto fill_uniq = [&](uint8_t* b) {
    std::memset(b, 0, 56);
    store_u64(b, 16, static_cast<uint64_t>(static_cast<uint32_t>(target)));  // p_uniqueid
    store_u64(b, 24, static_cast<uint64_t>(target_ppid > 0 ? target_ppid : 0));  // p_puniqueid
    store_u32(b, 32, 1);  // p_idversion
  };

  switch (static_cast<int32_t>(a[2])) {
    case 2: {  // PROC_PIDTASKALLINFO: proc_bsdinfo + proc_taskinfo
      if (!can_inspect_target()) return {.err = d::EPERM_};
      std::array<uint8_t, 136 + 96> b{};
      fill_bsdinfo(b.data());
      fill_taskinfo(b.data() + 136);
      return copy_result(b.data(), b.size());
    }
    case 3: {  // PROC_PIDTBSDINFO
      std::array<uint8_t, 136> b{};
      fill_bsdinfo(b.data());
      return copy_result(b.data(), b.size());
    }
    case 4: {  // PROC_PIDTASKINFO
      if (!can_inspect_target()) return {.err = d::EPERM_};
      std::array<uint8_t, 96> b{};
      fill_taskinfo(b.data());
      return copy_result(b.data(), b.size());
    }
    case 11: {  // PROC_PIDPATHINFO: libproc computes strlen; raw retval is zero.
      constexpr size_t kMax = 4 * kPathMax;
      if (cap > kMax) return {.err = d::EOVERFLOW_};
      if (cap < kPathMax) return {.err = d::ENOMEM_};
      if (target_executable.empty()) return {.err = d::ESRCH_};
      if (target_executable.size() >= cap) return {.err = d::ENOSPC_};
      char path[kMax];
      std::memcpy(path, target_executable.data(), target_executable.size());
      std::memset(path + target_executable.size(), 0, cap - target_executable.size());
      return copy_out(g, buf, path, cap);
    }
    case 13: {  // PROC_PIDT_SHORTBSDINFO
      std::array<uint8_t, 64> b{};
      store_u32(b.data(), 0, static_cast<uint32_t>(target));  // pbsi_pid
      store_u32(b.data(), 4, static_cast<uint32_t>(target_ppid));  // pbsi_ppid
      store_u32(b.data(), 8, static_cast<uint32_t>(target));  // pbsi_pgid
      store_u32(b.data(), 12, 2);                              // pbsi_status: SRUN
      // pbsi_comm is empty: GuestBsdContext supplies no executable name.
      store_u32(b.data(), 32, 0x10);                           // pbsi_flags: LP64
      return copy_result(b.data(), b.size());
    }
    case 17: {  // PROC_PIDUNIQIDENTIFIERINFO
      std::array<uint8_t, 56> b{};
      fill_uniq(b.data());
      return copy_result(b.data(), b.size());
    }
    case 18: {  // PROC_PIDT_BSDINFOWITHUNIQID
      std::array<uint8_t, 192> b{};
      fill_bsdinfo(b.data());
      fill_uniq(b.data() + 136);
      return copy_result(b.data(), b.size());
    }
    case 20: {  // PROC_PIDCOALITIONINFO: guest coalition ids
      uint64_t resource = 1, jetsam = 2;
      if (!self_target) {
        resource = remote.coalition_resource ? remote.coalition_resource : 1;
        jetsam = remote.coalition_jetsam ? remote.coalition_jetsam : 2;
      }
      const std::array<uint64_t, 5> ids{resource, jetsam, 0, 0, 0};
      return copy_result(ids.data(), sizeof(ids));
    }
    case 24: {  // PROC_PIDEXITREASONINFO: guest has no recorded exit reason
      std::array<uint8_t, 32> b{};
      return copy_result(b.data(), b.size());
    }
    case 25: {  // PROC_PIDEXITREASONBASICINFO: no recorded exit reason
      std::array<uint8_t, 24> b{};
      return copy_result(b.data(), b.size());
    }
    case 30: {  // PROC_PIDPLATFORMINFO: PLATFORM_MACOS
      const uint32_t platform = 1;
      return copy_result(&platform, sizeof(platform));
    }
    default:
      return {.err = d::ENOTSUP_};
  }
}
// The standalone CLI has no boot directory. Keep its named objects private
// to this service, with the same unlink/last-close lifetime as boot files.
using PrivateObjects = std::unordered_map<std::string, OwnedFd>;

Result private_object_open(Vfs& fs, PrivateObjects& objects, std::string& name,
                           uint32_t flags, mode_t mode, const uint32_t* sem_value) {
  auto it = objects.find(name);
  const bool creating = it == objects.end();
  OwnedFd created;
  if (creating) {
    if (!(flags & d::O_CREAT_)) return {.err = d::ENOENT_};
    created.reset(static_cast<int>(::syscall(SYS_memfd_create, "cider-guest-ipc", MFD_CLOEXEC)));
    if (created.get() < 0 || ::fchmod(created.get(), 0600)) return {.err = d::err(errno)};
    if (sem_value) {
      const ssize_t n = ::pwrite(created.get(), sem_value, sizeof(*sem_value), 0);
      if (n != sizeof(*sem_value)) return {.err = n < 0 ? d::err(errno) : d::EIO_};
    }
  } else if ((flags & (d::O_CREAT_ | d::O_EXCL_)) == (d::O_CREAT_ | d::O_EXCL_)) {
    return {.err = d::EEXIST_};
  }
  const int master = creating ? created.get() : it->second.get();
  OwnedFd fd;
  if (sem_value) {
    fd.reset(::fcntl(master, F_DUPFD_CLOEXEC, 3));
  } else {
    const int host_flags = d::open_flags_to_linux(flags & (d::O_ACCMODE_ | d::O_NONBLOCK_ |
                                                            d::O_APPEND_ | d::O_TRUNC_));
    const std::string path = "/proc/self/fd/" + std::to_string(master);
    fd.reset(::open(path.c_str(), host_flags | O_CLOEXEC));
  }
  if (fd.get() < 0) return {.err = d::err(errno)};
  if (creating) {
    if (::fchmod(master, mode)) return {.err = d::err(errno)};
    it = objects.try_emplace(std::move(name)).first;
    it->second.reset(created.release());
  }
  const Result installed = sem_value ? fs.install_semaphore(fd.get())
                                     : fs.install_file(fd.get(), flags | d::O_CLOEXEC_);
  if (!installed.err) fd.release();
  else if (creating) objects.erase(it);
  return installed;
}

Result named_object(Vfs& fs, const api::GuestMemoryView& g, uint64_t n, const uint64_t* a,
                    PrivateObjects& objects) {
  std::string name;
  if (int e = copy_in_string(g, a[0], name)) return {.err = e};
  if (name.empty()) return {.err = d::EINVAL_};
  const bool sem = n == B_sem_open || n == B_sem_unlink;
  const bool remove = n == B_shm_unlink || n == B_sem_unlink;
  // XNU's PSEMNAMLEN includes the terminator. Boot filenames also need
  // room for the kernel object prefix, independently of the parent path.
  if ((sem && name.size() >= 31) || name.size() > NAME_MAX - 4) return {.err = d::ENAMETOOLONG_};
  const char* dir = idroid::path::shm_dir();
  if (remove && !*dir) return {.err = objects.erase(name) ? 0 : d::ENOENT_};
  const uint32_t flags = remove ? 0 : static_cast<uint32_t>(a[1]);
  const mode_t mode = flags & d::O_CREAT_ ? fs.shm_create_mode(a[2]) : 0;
  if (sem) {
    if (remove) return {.err = idroid::trap::named_sem_unlink(name.c_str()).err};
    // a[2] is the creation mode, not the count. The kernel's boot helper
    // owns its internal file permissions: even a 0400 semaphore needs an
    // O_RDWR backing for atomic waits/posts. No mode/value without O_CREAT.
    const uint32_t value = (flags & d::O_CREAT_) ? static_cast<uint32_t>(a[3]) : 0;
    if (value > 32767 /* Darwin SEM_VALUE_MAX */) return {.err = d::EINVAL_};
    if (!*dir) return private_object_open(fs, objects, name, flags, mode, &value);
    const auto opened = idroid::trap::named_sem_open(name.c_str(), flags, value);
    if (opened.err) return {.err = opened.err};
    OwnedFd fd(static_cast<int>(opened.v0));
    const Result installed = fs.install_semaphore(fd.get());
    if (!installed.err) fd.release();
    return installed;
  }
  if ((flags & d::O_ACCMODE_) == d::O_ACCMODE_) return {.err = d::EINVAL_};
  if (!*dir) return private_object_open(fs, objects, name, flags, mode, nullptr);

  std::replace(name.begin(), name.end(), '/', '_');
  const std::string path = std::string(dir) + "/shm-" + name;
  if (remove) return {.err = ::unlink(path.c_str()) ? d::err(errno) : 0};
  if (::mkdir(dir, 0700) != 0 && errno != EEXIST) return {.err = d::err(errno)};
  const int host_flags = d::open_flags_to_linux(flags & (d::O_ACCMODE_ | d::O_CREAT_ | d::O_EXCL_ |
                                                         d::O_TRUNC_ | d::O_NONBLOCK_ | d::O_APPEND_));
  OwnedFd fd(::open(path.c_str(), host_flags | O_NOFOLLOW | O_CLOEXEC, mode));
  if (fd.get() < 0) return {.err = d::err(errno)};
  const Result installed = fs.install_file(fd.get(), flags | d::O_CLOEXEC_);
  if (!installed.err) fd.release();
  return installed;
}

Result semaphore_op(Vfs& fs, uint64_t n, int fd) {
  const int host = fs.semaphore_fd(fd);
  if (host < 0) return {.err = d::EBADF_};
  if (n == B_sem_close) return fs.close(fd);
  using Counter = std::atomic<uint32_t>;
  static_assert(sizeof(Counter) == 4 && Counter::is_always_lock_free);
  void* mapping = ::mmap(nullptr, sizeof(Counter), PROT_READ | PROT_WRITE, MAP_SHARED, host, 0);
  if (mapping == MAP_FAILED) return {.err = d::err(errno)};
  auto* word = static_cast<Counter*>(mapping);
  int err = 0;
  if (n == B_sem_post) {
    idroid::sem::post(word);
  } else {
    // A shared futex also handles a racing post between trywait and sleep.
    // Return EINTR rather than re-entering the wait after a signal.
    while ((err = idroid::sem::trywait(word)) == d::EAGAIN_ && n != B_sem_trywait) {
      bool interrupted = idroid::thread_ending();
      if (!interrupted) idroid::shm::wait(word, 0, -1, &interrupted);
      if (interrupted) { err = d::EINTR_; break; }
    }
  }
  ::munmap(mapping, sizeof(Counter));
  return {.err = err};
}
}  // namespace


constexpr int kDarwinEPROTOTYPE = 41;  // Darwin EPROTOTYPE
constexpr size_t kDarwinUnixSockaddrMax = 106;
constexpr size_t kDarwinUnnamedSockaddrLen = 16;  // sizeof(struct sockaddr)

std::string unix_abstract_name(const uint8_t* path, size_t len) {
  uint64_t h = 1469598103934665603ull;
  for (size_t i = 0; i < len; ++i) {
    h ^= path[i];
    h *= 1099511628211ull;
  }
  char buf[40];
  std::snprintf(buf, sizeof buf, "%016llx", static_cast<unsigned long long>(h));
  return std::string("\0cider-", 7) + buf;
}

// XNU's unnamed AF_UNIX address is its 16-byte `struct sockaddr sun_noname`,
// with sa_len=16 and sa_family=AF_UNIX and zero address bytes.
std::vector<uint8_t> unnamed_unix_address() {
  std::vector<uint8_t> raw(kDarwinUnnamedSockaddrLen, 0);
  raw[0] = static_cast<uint8_t>(kDarwinUnnamedSockaddrLen);
  raw[1] = 1;  // AF_UNIX
  return raw;
}

std::vector<uint8_t> named_unix_address(std::string_view guest) {
  if (guest.empty() || guest.front() != '/' || guest.size() >= 104)
    return unnamed_unix_address();
  std::vector<uint8_t> raw(2 + guest.size() + 1, 0);
  raw[0] = static_cast<uint8_t>(raw.size());
  raw[1] = 1;
  std::memcpy(raw.data() + 2, guest.data(), guest.size());
  return raw;
}

std::vector<uint8_t> guest_unix_address_from_host(Vfs& fs, const sockaddr_un& sun,
                                                  socklen_t len) {
  const size_t off = offsetof(sockaddr_un, sun_path);
  if (sun.sun_family != AF_UNIX || len <= off) return unnamed_unix_address();
  const size_t have = std::min<size_t>(sizeof sun.sun_path, len - off);
  const size_t n = ::strnlen(sun.sun_path, have);
  if (n == 0 || sun.sun_path[0] != '/') return unnamed_unix_address();
  std::string host(sun.sun_path, n);
  std::vector<uint8_t> raw;
  if (fs.bound_socket_for_host(host, raw)) return raw;
  std::string guest;
  if (fs.guest_path_from_host(host, guest) == 0)
    return named_unix_address(guest);
  return unnamed_unix_address();
}

int guest_unix_addr(Vfs& fs, const api::GuestMemoryView& g, uint64_t addr, uint64_t len,
                    std::vector<uint8_t>& raw, std::string& host_name,
                    sockaddr_un& out, socklen_t& outlen, bool& named) {
  named = false;
  if (!addr || len < 2 || len > 255) return d::EINVAL_;
  raw.resize(static_cast<size_t>(len));
  CopyRange r;
  if (!r.prepare(g, addr, len, Read) || !r.copy_in(raw.data(), raw.size()))
    return d::EFAULT_;
  if (raw[1] != 1 /* AF_UNIX */) return d::EAFNOSUPPORT_;
  size_t pathlen = raw.size() > 2 ? raw.size() - 2 : 0;
  while (pathlen && raw[2 + pathlen - 1] == 0) --pathlen;
  std::memset(&out, 0, sizeof out);
  out.sun_family = AF_UNIX;
  if (pathlen && raw[2] != 0) {
    named = true;
    std::string guest_path(reinterpret_cast<const char*>(raw.data() + 2), pathlen);
    if (int e = fs.socket_host_path(guest_path, host_name)) return e;
    if (host_name.size() >= sizeof out.sun_path) return d::ENAMETOOLONG_;
    std::memcpy(out.sun_path, host_name.data(), host_name.size());
    outlen = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + host_name.size() + 1);
  } else {
    host_name = unix_abstract_name(raw.data() + 2, pathlen);
    const size_t n = std::min<size_t>(host_name.size(), sizeof out.sun_path);
    std::memcpy(out.sun_path, host_name.data(), n);
    outlen = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + n);
  }
  return 0;
}

int socket_host_fd(Vfs& fs, int guest_fd, int& host_fd) {
  if (!fs.has_fd(guest_fd)) return d::EBADF_;
  if (!fs.is_socket(guest_fd)) return d::ENOTSOCK_;
  host_fd = fs.host_fd_of_guest(guest_fd);
  return host_fd >= 0 ? 0 : d::EBADF_;
}

Result socket_bind_connect(Vfs& fs, const api::GuestMemoryView& g, const uint64_t* a,
                           bool connect) {
  const int guest_fd = static_cast<int>(a[0]);
  int host_fd = -1;
  if (int e = socket_host_fd(fs, guest_fd, host_fd)) return {.err = e};
  std::vector<uint8_t> raw;
  std::string name;
  sockaddr_un sun{};
  socklen_t sunlen = 0;
  bool named = false;
  if (int e = guest_unix_addr(fs, g, a[1], a[2], raw, name, sun, sunlen, named))
    return {.err = e};
  const int rc = connect ? ::connect(host_fd, reinterpret_cast<sockaddr*>(&sun), sunlen)
                         : ::bind(host_fd, reinterpret_cast<sockaddr*>(&sun), sunlen);
  if (rc != 0) return {.err = d::err(errno)};
  if (!connect) fs.set_socket_address(guest_fd, raw, named ? name : std::string{});
  return {};
}

Result socket_name(Vfs& fs, const api::GuestMemoryView& g, const uint64_t* a,
                   bool peer) {
  const int guest_fd = static_cast<int>(a[0]);
  int host_fd = -1;
  if (int e = socket_host_fd(fs, guest_fd, host_fd)) return {.err = e};
  if (!a[2]) return {.err = d::EFAULT_};
  uint32_t cap = 0;
  {
    CopyRange lenrange;
    if (!lenrange.prepare(g, a[2], sizeof cap, Read) ||
        !lenrange.copy_in(&cap, sizeof cap))
      return {.err = d::EFAULT_};
  }
  std::vector<uint8_t> raw;
  if (!peer) {
    if (!fs.socket_address(guest_fd, raw)) raw = unnamed_unix_address();
  } else {
    sockaddr_un peer_addr{};
    socklen_t peerlen = sizeof peer_addr;
    if (::getpeername(host_fd, reinterpret_cast<sockaddr*>(&peer_addr), &peerlen) != 0)
      return {.err = d::err(errno)};
    raw = guest_unix_address_from_host(fs, peer_addr, peerlen);
  }
  if (raw.empty()) raw = unnamed_unix_address();
  if (cap > 0 && !a[1]) return {.err = d::EFAULT_};
  const size_t n = static_cast<size_t>(std::min<uint64_t>(cap, raw.size()));
  if (n) {
    Result r = copy_out(g, a[1], raw.data(), n);
    if (r.err) return r;
  }
  const uint32_t outlen = static_cast<uint32_t>(raw.size());
  return copy_out(g, a[2], &outlen, sizeof outlen);
}

struct GuestService::Impl {
  Vfs fs;
  int pid = 0;
  int64_t start_sec = 0;
  int32_t start_usec = 0;
  PrivateObjects shm, semaphores;

  Result call(const GuestBsdContext& context, uint64_t n, const uint64_t* a) {
    const auto& g = context.memory;
    std::string path;
    switch (n) {
       case B_read: case B_read_nocancel:
         return io(fs, g, a, false, false, nullptr, context.try_pipe_read);
       case B_readv: case B_readv_nocancel: return vectored_io(fs, g, a, false);
       case B_pread: case B_pread_nocancel: return io(fs, g, a, false, true);
       case B_write: case B_write_nocancel: return io(fs, g, a, true, false);
       case B_writev: case B_writev_nocancel: return vectored_io(fs, g, a, true);
       case B_pwrite: case B_pwrite_nocancel: return io(fs, g, a, true, true);
      case B_guarded_open_np: case B_guarded_open_dprotected_np: {
        Vfs::Guard guard{0, static_cast<uint32_t>(a[2])};
        if (!(a[3] & d::O_CLOEXEC_) || !Vfs::Guard::valid_attrs(guard.attrs))
          return {.err = d::EINVAL_};
        if (auto r = read_guest_bytes(g, a[1], &guard.id, sizeof guard.id); r.err) return r;
        if (!guard.id) return {.err = d::EINVAL_};
        if (int e = copy_in_string(g, a[0], path)) return {.err = e};
        return fs.open_guarded(path, a[3], a[n == B_guarded_open_np ? 4 : 6], guard);
      }
      case B_guarded_close_np:
      case B_guarded_write_np: case B_guarded_pwrite_np: case B_guarded_writev_np: {
        uint64_t id;
        if (auto r = read_guest_bytes(g, a[1], &id, sizeof id); r.err) return r;
        if (n == B_guarded_close_np) return fs.close(a[0], &id);
        const bool positional = n == B_guarded_pwrite_np;
        const uint64_t args[] = {a[0], a[2], a[3], positional ? a[4] : 0};
        if (n == B_guarded_writev_np) return vectored_io(fs, g, args, true, &id);
        return io(fs, g, args, true, positional, &id);
      }
      case B_change_fdguard_np: {
        uint64_t old_id, new_id;
        int32_t flags = 0;
        if (a[1]) {
          if (auto r = read_guest_bytes(g, a[1], &old_id, sizeof old_id); r.err) return r;
        }
        if (a[3]) {
          if (auto r = read_guest_bytes(g, a[3], &new_id, sizeof new_id); r.err) return r;
        }
        if (a[5]) {
          // XNU exchanges fd flags before checking the old guard. Copy all
          // inputs first: an aliased or unwritable result must not change it.
          if (auto r = read_guest_bytes(g, a[5], &flags, sizeof flags); r.err) return r;
          auto previous = fs.control(a[0], 1 /* F_GETFD */, 0);
          if (previous.err) return previous;
          const int32_t out = static_cast<int32_t>(previous.v0);
          if (auto r = copy_out(g, a[5], &out, sizeof out); r.err) return r;
        }
        return fs.change_guard(a[0], a[1] ? &old_id : nullptr, a[2],
                               a[3] ? &new_id : nullptr, a[4], flags);
      }
      case B_open: case B_open_nocancel: case B_openat: case B_openat_nocancel:
      case B_open_dprotected_np: case B_openat_dprotected_np: {
        const bool at = n == B_openat || n == B_openat_nocancel || n == B_openat_dprotected_np;
        const bool protected_open = n == B_open_dprotected_np || n == B_openat_dprotected_np;
        // ([dirfd,] path, flags, [class, dpflags,] mode). The guest has no
        // data protection classes; the ordinary open policy still applies.
        const uint64_t* args = a + at;
        if (int e = copy_in_string(g, args[0], path)) return {.err = e};
        return fs.open(at ? static_cast<int>(a[0]) : d::AT_FDCWD_, path,
                       static_cast<uint32_t>(args[1]), static_cast<uint32_t>(args[protected_open ? 4 : 2]));
      }
      case B_close: case B_close_nocancel: return fs.close(a[0]);
      // Match ikernel and x86sim/iDroid ddf792f2 kernel/bsd_fs.cpp.
      // The guest owns no host filesystem. Linux sync() would block the
      // whole guest executor on unrelated host writeback. Descriptor-based
      // fsync and fdatasync still go through the guest VFS below.
      case B_sync: return {};
      case B_coalition: {
        // WSM-style guest coalition creation for PID 1; no host policy is
        // changed. Non-create/readback probes remain explicit unsupported.
        if (a[0] != 1 || pid != 1) return {.err = d::EPERM_};
        static uint64_t next_coalition = 100;
        const uint64_t id = next_coalition++;
        return copy_out(g, a[1], &id, sizeof id);
      }
      case B_lseek: return fs.seek(a[0], static_cast<int64_t>(a[1]), a[2]);
      case B_dup: return fs.duplicate(a[0], 0, false);
      case B_dup2: return fs.duplicate(a[0], a[1], true);
      // Darwin arm64 pipe returns the descriptor pair in x0/x1; pipe2 carries
      // its flags in a[1] (a[0] is libsystem's user-space output pointer).
      case B_pipe: return fs.pipe(0);
      case B_pipe2: return fs.pipe(static_cast<uint32_t>(a[1]));
      case B_fcntl: case B_fcntl_nocancel: {
        const int fd = static_cast<int>(a[0]);
        const int op = static_cast<int>(a[1]);
        // Darwin libc getcwd uses open(".") + fstat + F_GETPATH + stat.
        if (op == 50 || op == 102) {
          if (int e = fs.getpath(fd, path)) return {.err = e};
          return copy_out(g, a[2], path.c_str(), path.size() + 1);
        }
        // dyld validates/attaches embedded Mach-O code signatures before
        // mapping executable slices or bundles. XNU validates the CodeDirectory
        // and returns the signed range end in the first field of fsignatures_t.
        if (op == kDarwinF_ADDFILESIGS || op == kDarwinF_ADDFILESIGS_FOR_DYLD_SIM ||
            op == kDarwinF_ADDFILESIGS_RETURN || op == kDarwinF_ADDFILESIGS_INFO) {
          if (!a[2]) return {.err = d::EFAULT_};
          struct DarwinFsignatures {
            int64_t file_start;
            uint64_t blob_start;
            uint64_t blob_size;
            uint64_t fsignatures_size;
          };
          static_assert(sizeof(DarwinFsignatures) == 32);
          const size_t input_size =
              op == kDarwinF_ADDFILESIGS_INFO ? kFsignaturesInputSize
                                              : kFsignaturesCompatInputSize;
          CopyRange src;
          if (!src.prepare(g, a[2], input_size, Read)) return {.err = d::EFAULT_};
          DarwinFsignatures fsig{};
          if (!src.copy_in(&fsig, input_size)) return {.err = d::EFAULT_};
          if (fsig.file_start < 0) return {.err = d::EINVAL_};
          codesign::AttachedSignature attached;
          const int sig_err = fs.attach_file_signature(
              fd, static_cast<uint64_t>(fsig.file_start), fsig.blob_start,
              fsig.blob_size, attached);
          if (sig_err) return {.err = sig_err};
          if (op != kDarwinF_ADDFILESIGS) {
            const int64_t end_offset = static_cast<int64_t>(attached.end_offset);
            if (Result copied = copy_out(g, a[2], &end_offset, sizeof end_offset);
                copied.err)
              return copied;
          }
          if (op == kDarwinF_ADDFILESIGS_INFO &&
              fsig.fsignatures_size >= kFsignaturesInfoOutputSize) {
            if (Result copied = copy_out(g, a[2] + 32, attached.cdhash, sizeof attached.cdhash);
                copied.err)
              return copied;
            const int32_t hash_type = attached.hash_type;
            if (Result copied = copy_out(g, a[2] + 52, &hash_type, sizeof hash_type);
                copied.err)
              return copied;
          }
          return {};
        }
        // dyld preflights every mapped image with F_CHECK_LV. The VFS checks
        // the caller's real main-image signature against the target image
        // signature; a denial fills the caller-provided message buffer.
        if (op == kDarwinF_CHECK_LV) {
          if (!a[2]) return {.err = d::EFAULT_};
          struct DarwinFchecklv {
            int64_t file_start;
            uint64_t error_message_size;
            uint64_t error_message;
          };
          static_assert(sizeof(DarwinFchecklv) == 24);
          CopyRange src;
          if (!src.prepare(g, a[2], sizeof(DarwinFchecklv), Read))
            return {.err = d::EFAULT_};
          DarwinFchecklv check{};
          if (!src.copy_in(&check, sizeof check)) return {.err = d::EFAULT_};
          if (check.file_start < 0) return {.err = d::EINVAL_};
          std::string message;
          const int lv_err =
              fs.check_library_validation(fd, check.file_start, message);
          if (lv_err) {
            if (check.error_message && check.error_message_size) {
              const size_t capacity = static_cast<size_t>(
                  std::min<uint64_t>(check.error_message_size, kPathMax));
              std::vector<uint8_t> text(capacity, 0);
              if (capacity) {
                const size_t copy_len =
                    std::min(message.size(), capacity - 1);
                if (copy_len) std::memcpy(text.data(), message.data(), copy_len);
                (void)copy_out(g, check.error_message, text.data(), text.size());
              }
            }
            return {.err = lv_err};
          }
          return {};
        }
        if (op == 44 || op == 101) {  // F_RDADVISE / F_SPECULATIVE_READ
          // XNU validates the descriptor before touching the user pointer;
          // this also preserves EBADF for pipes and sockets.
          if (Result checked = fs.control(fd, op, 0); checked.err) return checked;
          const int host = fs.host_fd_of_guest(fd);
          struct stat st{};
          if (::fstat(host, &st)) return {.err = d::err(errno)};
          if (S_ISDIR(st.st_mode)) return {.err = d::EINVAL_};
          int64_t offset, count;
          if (op == 44) {
            struct { int64_t offset; int32_t count, reserved; } ra{};
            static_assert(sizeof ra == 16);
            if (auto r = read_guest_bytes(g, a[2], &ra, sizeof ra); r.err) return r;
            offset = ra.offset;
            count = ra.count;
          } else {
            struct { uint32_t flags, reserved; int64_t offset, length; } sr{};
            static_assert(sizeof sr == 24);
            if (auto r = read_guest_bytes(g, a[2], &sr, sizeof sr); r.err) return r;
            offset = sr.offset;
            count = sr.length;
          }
          if (offset < 0 || count < 0) return {.err = d::EINVAL_};
          // x86Sim/iDroid ddf792f2 bsd.cpp. Keep the Cider guest copy checks
          // above and never use a guest descriptor as a Linux descriptor.
          const auto flags = fs.control(fd, 3 /* F_GETFL */, 0);
          if (S_ISREG(st.st_mode) && offset < st.st_size && count &&
              !flags.err && !(flags.v0 & d::O_SEARCH_) &&
              (flags.v0 & d::O_ACCMODE_) != d::O_WRONLY_) {
            // Subtract before clipping: offset + count need not fit off_t.
            uint64_t accepted = 0;
            idroid::readahead::advise_willneed_chunked(
                offset, std::min<int64_t>(count, st.st_size - offset),
                idroid::readahead::kMaxGuestMadvWillneed,
                [&](uint64_t off, uint64_t n) {
                  if (!::posix_fadvise(host, off, n, POSIX_FADV_WILLNEED)) accepted += n;
                });
            if (std::getenv("UNROSETTA2_TRACE_MAP"))
              std::fprintf(stderr, "file-advice: host=%d op=%d requested=%ld accepted=%lu\n",
                           getpid(), op, count, accepted);
          }
          return {};
        }
        return fs.control(fd, op, a[2]);
      }
      case B_ioctl: {
        if (a[1] == 0x8004667eu) {  // FIONBIO
          if (!a[2]) return {.err = d::EFAULT_};
          const Result cur = fs.control(static_cast<int>(a[0]), 3 /* F_GETFL */, 0);
          if (cur.err) return cur;
          int32_t on = 0;
          if (CopyRange src; !src.prepare(g, a[2], sizeof on, Read) ||
              !src.copy_in(&on, sizeof on))
            return {.err = d::EFAULT_};
          const uint32_t next = on ? (static_cast<uint32_t>(cur.v0) | d::O_NONBLOCK_)
                                   : (static_cast<uint32_t>(cur.v0) & ~d::O_NONBLOCK_);
          return fs.control(static_cast<int>(a[0]), 4 /* F_SETFL */, next);
        }
        if (a[1] == 0x40046501u) {  // SIOCGKEVID: the id of the last kernel event
          if (!a[2]) return {.err = d::EFAULT_};
          const uint32_t id = 0;
          return copy_out(g, a[2], &id, sizeof id);
        }
        if (a[1] == 0x800c6502u) {  // SIOCSKEVFILT: the kernel event socket's filter
          if (!a[2]) return {.err = d::EFAULT_};
          CopyRange filter;
          if (!filter.prepare(g, a[2], 12, Read)) return {.err = d::EFAULT_};
          return {};
        }
        if (a[1] == 0x4004667fu) {  // FIONREAD
          if (!a[2]) return {.err = d::EFAULT_};
          int host_fd = -1;
          if (int e = socket_host_fd(fs, static_cast<int>(a[0]), host_fd)) return {.err = e};
          int bytes = 0;
          if (::ioctl(host_fd, FIONREAD, &bytes) < 0) return {.err = d::err(errno)};
          const int32_t out = bytes;
          return copy_out(g, a[2], &out, sizeof out);
        }
        if (a[1] == 0x80187301u) {  // FSEVENTS_CLONE: victim fd -> event watcher fd
          if (!a[2]) return {.err = d::EFAULT_};
          CopyRange args_range;
          if (!args_range.prepare(g, a[2], 24, Read)) return {.err = d::EFAULT_};
          uint8_t raw[24];
          args_range.copy_in(raw, sizeof raw);
          uint64_t event_list = 0, out_fd_ptr = 0;
          int32_t num_events = 0, queue_depth = 0;
          std::memcpy(&event_list, raw, 8);
          std::memcpy(&num_events, raw + 8, 4);
          std::memcpy(&queue_depth, raw + 12, 4);
          std::memcpy(&out_fd_ptr, raw + 16, 8);
          if (num_events <= 0 || num_events > 4096 || !out_fd_ptr)
            return {.err = d::EINVAL_};
          if (!fs.is_fsevents_device(static_cast<int>(a[0])))
            return {.err = fs.has_fd(static_cast<int>(a[0])) ? d::ENOTTY_ : d::EBADF_};
          CopyRange list_range, out_range;
          if (!list_range.prepare(g, event_list, static_cast<size_t>(num_events), Read) ||
              !out_range.prepare(g, out_fd_ptr, sizeof(int32_t), Write))
            return {.err = d::EFAULT_};
          (void)queue_depth;  // XNU clamps invalid depths to kfs_event_max
          Result cloned = fs.fsevents_clone(static_cast<int>(a[0]));
          if (cloned.err) return cloned;
          const int32_t guest_fd = static_cast<int32_t>(cloned.v0);
          if (Result copied = copy_out(g, out_fd_ptr, &guest_fd, sizeof guest_fd);
              copied.err) {
            (void)fs.close(guest_fd);
            return copied;
          }
          return {};
        }
        if (a[1] == 0x40087367u) {  // FSEVENTS_GET_CURRENT_ID
          if (!fs.is_fsevents_watcher(static_cast<int>(a[0])))
            return {.err = fs.has_fd(static_cast<int>(a[0])) ? d::ENOTTY_ : d::EBADF_};
          const uint64_t id = 0;
          return copy_out(g, a[2], &id, sizeof id);
        }
        if (a[1] == 0x20007365u || a[1] == 0x20007366u) {
          // FSEVENTS_WANT_COMPACT_EVENTS / FSEVENTS_WANT_EXTENDED_INFO.
          if (!fs.is_fsevents_watcher(static_cast<int>(a[0])))
            return {.err = fs.has_fd(static_cast<int>(a[0])) ? d::ENOTTY_ : d::EBADF_};
          return {};
        }
        if (a[1] == kGetWinsize) {
          struct winsize ws{};
          static_assert(sizeof(ws) == 8);
          if (int e = fs.winsize(a[0], &ws)) return {.err = e};
          return copy_out(g, a[2], &ws, sizeof(ws));
        }
        // Single guest process group on a terminal: the only pgrp is pid.
        if (a[1] == kSetWinsize || a[1] == kGetPgrp || a[1] == kSetPgrp) {
          struct winsize ws{};
          static_assert(sizeof(ws) == 8);
          if (int e = fs.winsize(a[0], &ws)) return {.err = e};
          if (a[1] == kSetWinsize) {
            CopyRange src;
            if (!src.prepare(g, a[2], sizeof(ws), Read)) return {.err = d::EFAULT_};
            src.copy_in(&ws, sizeof(ws));
            return {};
          }
          if (a[1] == kGetPgrp) {
            const int32_t pgrp = pid;
            return copy_out(g, a[2], &pgrp, sizeof(pgrp));
          }
          CopyRange src;
          if (!src.prepare(g, a[2], sizeof(int32_t), Read)) return {.err = d::EFAULT_};
          int32_t pgrp = 0;
          src.copy_in(&pgrp, sizeof(pgrp));
          if (pgrp <= 0) return {.err = d::EINVAL_};
          if (pgrp != pid) return {.err = d::EPERM_};
          return {};
        }
        struct stat st{};
        return {.err = fs.fstat(a[0], st) == d::EBADF_ ? d::EBADF_ : d::ENOTTY_};
      }
      case B_fsgetpath:
      case B_fsgetpath_ext: {
        // Reverse lookup stays inside this VFS, including its recent listings.
        CopyRange fsid;
        if (!fsid.prepare(g, a[2], 8, Read)) return {.err = d::EFAULT_};
        uint8_t raw[8];
        fsid.copy_in(raw, sizeof(raw));
        uint32_t dev = 0;
        std::memcpy(&dev, raw, sizeof(dev));
        if (!a[3]) return {.err = d::ENOENT_};
        if (int e = fs.inode_path(dev, a[3], path)) return {.err = e};
        if (path.size() + 1 > a[1]) return {.err = d::ENOSPC_};
        Result copied = copy_out(g, a[0], path.c_str(), path.size() + 1);
        if (copied.err) return copied;
        return {.v0 = static_cast<uint64_t>(path.size() + 1)};
      }
      case B_map_with_linking_np: {
        // dyld asks the kernel to install page-in fixup mappings. The guest
        // service has no VM/file-mapping authority, but dyld handles any
        // nonzero result by applying the chained fixups in-process (see dyld's
        // Loader.cpp setUpPageInLinkingRegions and SharedCacheRuntime).
        // Validate scalar bounds only; guest arrays are never dereferenced.
        const uint32_t regions = static_cast<uint32_t>(a[1]);
        const uint32_t info_size = static_cast<uint32_t>(a[3]);
        if (!a[0] || !regions || regions > kMwlMaxRegions || !a[2] ||
            info_size < kMwlInfoHeaderSize)
          return {.err = d::EINVAL_};
        return {.err = d::ENOTSUP_};
      }
      case B_shm_open: case B_shm_unlink: return named_object(fs, g, n, a, shm);
      case B_sem_open: case B_sem_unlink: return named_object(fs, g, n, a, semaphores);
      case B_sem_close: case B_sem_wait: case B_sem_wait_nocancel:
      case B_sem_trywait: case B_sem_post: return semaphore_op(fs, n, static_cast<int>(a[0]));
      case B_persona: return persona_call(g, a);
      case B_fileport_makeport: {
        int host_fd;
        if (int e = fs.fileport_fd(static_cast<int>(a[0]), host_fd)) return {.err = e};
        const uint64_t key = idroid::fileport::keep(host_fd);
        if (!key) return {.err = d::err(errno)};
        const uint32_t name =
            idroid::ipc::kobject_port(idroid::mig::Kobj::kFileport, key);
        if (!name) {
          idroid::fileport::port_gone(key);
          return {.err = d::ENOMEM_};
        }
        const Result copied = copy_out(g, a[1], &name, sizeof name);
        if (copied.err) {
          idroid::ipc::port_deallocate(name);
          return copied;
        }
        return {};
      }
      case B_fileport_makefd: {
        uint64_t key = 0;
        if (idroid::ipc::kobject_of(static_cast<uint32_t>(a[0]), &key) !=
            idroid::mig::Kobj::kFileport)
          return {.err = d::EINVAL_};
        const int host_fd = idroid::fileport::copy(key);
        if (host_fd < 0) return {.err = d::err(errno)};
        struct stat st{};
        if (::fstat(host_fd, &st) != 0) {
          const int e = d::err(errno);
          ::close(host_fd);
          return {.err = e};
        }
        int host_flags = ::fcntl(host_fd, F_GETFL);
        uint32_t guest_flags = d::O_RDWR_;
        if (host_flags >= 0) {
          if ((host_flags & O_PATH) && S_ISDIR(st.st_mode)) guest_flags = d::O_SEARCH_;
          else if ((host_flags & O_ACCMODE) == O_RDONLY) guest_flags = d::O_RDONLY_;
          else if ((host_flags & O_ACCMODE) == O_WRONLY) guest_flags = d::O_WRONLY_;
          if (host_flags & O_NONBLOCK) guest_flags |= d::O_NONBLOCK_;
          if (host_flags & O_APPEND) guest_flags |= d::O_APPEND_;
        }
        const bool is_socket = S_ISSOCK(st.st_mode);
        const Result installed =
            is_socket ? fs.install_socket(host_fd, guest_flags)
                      : fs.install_file(host_fd, guest_flags);
        if (installed.err) ::close(host_fd);
        return installed;
      }
      case B_chdir:
        if (int e = copy_in_string(g, a[0], path)) return {.err = e};
        return {.err = fs.chdir(d::AT_FDCWD_, path)};
      case B_fchdir: return {.err = fs.fchdir(a[0])};
      case B_fstat: case B_fstat64: {
        struct stat st{};
        uint32_t flags;
        if (int e = fs.fstat(a[0], st, &flags)) return {.err = e};
        return copy_stat(g, a[1], st, flags, n == B_fstat);
      }
      case B_stat: case B_lstat: case B_stat64: case B_lstat64:
      case B_fstatat: case B_fstatat64: {
        bool at = n == B_fstatat || n == B_fstatat64;
        const uint32_t flags = at ? static_cast<uint32_t>(a[3]) :
            (n == B_lstat || n == B_lstat64 ? d::AT_SYMLINK_NOFOLLOW_ : 0);
        if (flags & ~d::AT_STAT_FLAGS_) return {.err = d::EINVAL_};
        if (int e = copy_in_string(g, a[at], path)) return {.err = e};
        struct stat st{};
        uint32_t file_flags;
        if (int e = fs.statat(at ? static_cast<int>(a[0]) : d::AT_FDCWD_, path, flags,
                              st, &file_flags)) return {.err = e};
        return copy_stat(g, a[at + 1], st, file_flags, n == B_stat || n == B_lstat || n == B_fstatat);
      }
      case B_access: case B_faccessat: {
        const bool at = n == B_faccessat;
        const uint32_t flags = at ? static_cast<uint32_t>(a[3]) : 0;
        if (flags & ~Vfs::kAccessFlags) return {.err = d::EINVAL_};
        if (int e = copy_in_string(g, a[at], path)) return {.err = e};
        return {.err = fs.access(at ? static_cast<int>(a[0]) : d::AT_FDCWD_, path,
                                 a[at + 1], flags)};
      }
      case B_readlink: case B_readlinkat: {
        bool at = n == B_readlinkat;
        if (int e = copy_in_string(g, a[at], path)) return {.err = e};
        uint64_t nbytes = a[at + 2];
        if (!nbytes || nbytes > INT64_MAX) return {.err = d::EINVAL_};
        CopyRange dest;
        if (!dest.prepare(g, a[at + 1], nbytes, Write)) return {.err = d::EFAULT_};
        std::array<char, 4096> buf;
        auto r = fs.readlink(at ? static_cast<int>(a[0]) : d::AT_FDCWD_, path, buf.data(),
                             std::min<uint64_t>(nbytes, buf.size()));
        if (!r.err) dest.copy_out(buf.data(), r.v0);
        return r;
      }
      case B_getattrlistbulk: {
        AttrList attrs{};
        CopyRange request, dest;
        if (!request.prepare(g, a[1], sizeof(attrs), Read))
          return {.err = d::EFAULT_};
        request.copy_in(&attrs, sizeof(attrs));
        if (a[3] > INT64_MAX) return {.err = d::EINVAL_};
        if (a[3] && !dest.prepare(g, a[2], a[3], Write))
          return {.err = d::EFAULT_};
        // A bounded staging buffer guarantees no partial records or guest
        // writes on failure, even when the result spans several mappings.
        std::vector<uint8_t> out(std::max<uint64_t>(1, std::min<uint64_t>(a[3], kIoChunk)));
        size_t written = 0;
        auto r = fs.getattrlistbulk(a[0], attrs, a[4], out.data(),
                                    std::min<uint64_t>(a[3], kIoChunk), &written);
        if (!r.err) dest.copy_out(out.data(), written);
        return r;
      }
      case B_getattrlist: case B_getattrlistat: case B_fgetattrlist: {
        const bool isat = n == B_getattrlistat;
        const bool by_fd = n == B_fgetattrlist;
        const uint64_t alist_addr = by_fd ? a[1] : (isat ? a[2] : a[1]);
        const uint64_t buf_addr = by_fd ? a[2] : (isat ? a[3] : a[2]);
        const uint64_t size = by_fd ? a[3] : (isat ? a[4] : a[3]);
        const uint64_t options = by_fd ? a[4] : (isat ? a[5] : a[4]);
        AttrList attrs{};
        CopyRange request;
        if (!request.prepare(g, alist_addr, sizeof(attrs), Read))
          return {.err = d::EFAULT_};
        request.copy_in(&attrs, sizeof(attrs));
        if (size > INT64_MAX) return {.err = d::EINVAL_};
        std::string path;
        if (!by_fd) {
          if (int e = copy_in_string(g, a[isat ? 1 : 0], path)) return {.err = e};
        }
        const size_t cap = static_cast<size_t>(std::min<uint64_t>(size, kAttrStaging));
        std::vector<uint8_t> out(std::max<size_t>(cap, 1));
        size_t written = 0;
        Result r;
        if (by_fd) {
          r = fs.fgetattrlist(static_cast<int>(a[0]), attrs, options, out.data(), cap,
                              &written);
        } else {
          r = fs.getattrlist(isat ? static_cast<int>(a[0]) : d::AT_FDCWD_, path, attrs,
                             options, out.data(), cap, &written);
        }
        if (r.err) return r;
        if (written > size || written > out.size()) return {.err = d::EINVAL_};
        if (written) {
          CopyRange dest;
          if (!dest.prepare(g, buf_addr, written, Write))
            return {.err = d::EFAULT_};
          dest.copy_out(out.data(), written);
        }
        return {};
      }
      case B_getdirentries64: {
        if (!a[2] || a[2] > INT64_MAX) return {.err = d::EINVAL_};
        CopyRange entries, base;
        if (!entries.prepare(g, a[1], a[2], Write) ||
            (a[3] && !base.prepare(g, a[3], sizeof(int64_t), Write))) return {.err = d::EFAULT_};
        std::vector<uint8_t> out(std::min<uint64_t>(a[2], kIoChunk));
        int64_t pos = 0;
        auto r = fs.direntries(a[0], out.data(), out.size(), &pos);
        if (!r.err) {
          entries.copy_out(out.data(), r.v0);
          if (a[3]) base.copy_out(&pos, sizeof(pos));
        }
        return r;
      }
      case B_socket: {
        const int type = static_cast<int>(a[1]);
        const bool cloexec = (type & 0x10000000) != 0;
        const bool nonblock = (type & 0x20000000) != 0;
        // Darwin PF_SYSTEM / SYSPROTO_EVENT: a kernel event notification socket. configd's
        // KernelEventMonitor opens one at startup; with no kernel events it behaves as an
        // idle event descriptor. Keep that descriptor real (eventfd) so its fd/options work.
        if (a[0] == 32 && a[2] == 1) {
          int host_fd = ::eventfd(0, EFD_CLOEXEC | (nonblock ? EFD_NONBLOCK : 0));
          if (host_fd < 0) return {.err = d::err(errno)};
          const uint32_t flags = d::O_RDWR_ | (cloexec ? d::O_CLOEXEC_ : 0) |
                                 (nonblock ? d::O_NONBLOCK_ : 0);
          const Result installed = fs.install_socket(host_fd, flags);
          if (installed.err) { ::close(host_fd); return installed; }
          return installed;
        }
        if (a[0] != 1 /* AF_UNIX */) return {.err = d::EAFNOSUPPORT_};
        const int base = type & 0xf;
        if (base != SOCK_STREAM && base != SOCK_DGRAM && base != SOCK_SEQPACKET)
          return {.err = kDarwinEPROTOTYPE};
        int host_type = base;
        if (cloexec) host_type |= SOCK_CLOEXEC;
        if (nonblock) host_type |= SOCK_NONBLOCK;
        const int host_fd = ::socket(AF_UNIX, host_type, static_cast<int>(a[2]));
        if (host_fd < 0) return {.err = d::err(errno)};
        const uint32_t flags = d::O_RDWR_ | (cloexec ? d::O_CLOEXEC_ : 0) |
                               (nonblock ? d::O_NONBLOCK_ : 0);
        const Result installed = fs.install_socket(host_fd, flags);
        if (installed.err) { ::close(host_fd); return installed; }
        return installed;
      }
      case B_socketpair: {
        if (a[0] != 1 /* AF_UNIX */) return {.err = d::EAFNOSUPPORT_};
        const int type = static_cast<int>(a[1]);
        const int base = type & 0xf;
        if (base != SOCK_STREAM && base != SOCK_DGRAM && base != SOCK_SEQPACKET)
          return {.err = kDarwinEPROTOTYPE};
        CopyRange out;
        if (!out.prepare(g, a[3], sizeof(uint32_t) * 2, Write))
          return {.err = d::EFAULT_};
        int host_type = base;
        const bool cloexec = (type & 0x10000000) != 0;
        const bool nonblock = (type & 0x20000000) != 0;
        if (cloexec) host_type |= SOCK_CLOEXEC;
        if (nonblock) host_type |= SOCK_NONBLOCK;
        int sv[2] = {-1, -1};
        if (::socketpair(AF_UNIX, host_type, static_cast<int>(a[2]), sv) != 0)
          return {.err = d::err(errno)};
        const uint32_t flags = d::O_RDWR_ | (cloexec ? d::O_CLOEXEC_ : 0) |
                               (nonblock ? d::O_NONBLOCK_ : 0);
        const Result left = fs.install_socket(sv[0], flags);
        if (left.err) { ::close(sv[0]); ::close(sv[1]); return left; }
        const Result right = fs.install_socket(sv[1], flags);
        if (right.err) { ::close(sv[1]); (void)fs.close(static_cast<int>(left.v0)); return right; }
        const uint32_t pair[2] = {static_cast<uint32_t>(left.v0),
                                  static_cast<uint32_t>(right.v0)};
        if (!out.copy_out(pair, sizeof pair)) {
          (void)fs.close(static_cast<int>(left.v0));
          (void)fs.close(static_cast<int>(right.v0));
          return {.err = d::EFAULT_};
        }
        return {};
      }
      case B_bind: return socket_bind_connect(fs, g, a, false);
      case B_connect: case B_connect_nocancel:
        return socket_bind_connect(fs, g, a, true);
      case B_listen: {
        int host_fd = -1;
        if (int e = socket_host_fd(fs, static_cast<int>(a[0]), host_fd))
          return {.err = e};
        return ::listen(host_fd, static_cast<int>(a[1])) == 0 ? Result{}
                                                             : Result{.err = d::err(errno)};
      }
      case B_accept: case B_accept_nocancel: {
        const int guest_fd = static_cast<int>(a[0]);
        int host_fd = -1;
        if (int e = socket_host_fd(fs, guest_fd, host_fd)) return {.err = e};
        CopyRange addr_out, len_out;
        uint32_t cap = 0;
        const bool report = a[1] != 0;
        if (report) {
          if (!a[2]) return {.err = d::EFAULT_};
          CopyRange len_read;
          if (!len_read.prepare(g, a[2], sizeof cap, Read) ||
              !len_read.copy_in(&cap, sizeof cap))
            return {.err = d::EFAULT_};
          const size_t pre = static_cast<size_t>(
              std::min<uint64_t>(cap, kDarwinUnixSockaddrMax));
          if (!addr_out.prepare(g, a[1], pre, Write)) return {.err = d::EFAULT_};
          if (!len_out.prepare(g, a[2], sizeof cap, Write)) return {.err = d::EFAULT_};
        }
        sockaddr_un peer{};
        socklen_t peerlen = sizeof peer;
        const int accepted = ::accept(host_fd, reinterpret_cast<sockaddr*>(&peer), &peerlen);
        if (accepted < 0) return {.err = d::err(errno)};
        const Result lflags = fs.control(guest_fd, 3 /* F_GETFL */, 0);
        const uint32_t inherited = lflags.err ? 0 : static_cast<uint32_t>(lflags.v0);
        const uint32_t flags = d::O_RDWR_ |
                               (inherited & (d::O_NONBLOCK_ | d::O_APPEND_));
        if (flags & d::O_NONBLOCK_) {
          int fl = ::fcntl(accepted, F_GETFL);
          if (fl >= 0) (void)::fcntl(accepted, F_SETFL, fl | O_NONBLOCK);
        }
        const Result installed = fs.install_socket(accepted, flags);
        if (installed.err) { ::close(accepted); return installed; }
        std::vector<uint8_t> local;
        if (fs.socket_address(guest_fd, local) && !local.empty())
          fs.set_socket_address(static_cast<int>(installed.v0), local);
        if (report) {
          const auto raw = guest_unix_address_from_host(fs, peer, peerlen);
          const size_t n = static_cast<size_t>(std::min<uint64_t>(cap, raw.size()));
          if (n && !addr_out.copy_out(raw.data(), n)) {
            (void)fs.close(static_cast<int>(installed.v0));
            return {.err = d::EFAULT_};
          }
          const uint32_t outlen = static_cast<uint32_t>(raw.size());
          if (!len_out.copy_out(&outlen, sizeof outlen)) {
            (void)fs.close(static_cast<int>(installed.v0));
            return {.err = d::EFAULT_};
          }
        }
        return installed;
      }
      case B_getsockname:
        return socket_name(fs, g, a, false);
      case B_getpeername:
        return socket_name(fs, g, a, true);
      case B_shutdown: {
        int host_fd = -1;
        if (int e = socket_host_fd(fs, static_cast<int>(a[0]), host_fd))
          return {.err = e};
        if (a[1] > 2) return {.err = d::EINVAL_};
        const int how = a[1] == 0 ? SHUT_RD : a[1] == 1 ? SHUT_WR : SHUT_RDWR;
        return ::shutdown(host_fd, how) == 0 ? Result{} : Result{.err = d::err(errno)};
      }
      case B_setsockopt: case B_getsockopt:
        // Keep the common Darwin SOL_SOCKET options benign until a service
        // depends on their exact semantics.
        return {};
      case B_sendto: case B_sendto_nocancel: {
        int host_fd = -1;
        if (int e = socket_host_fd(fs, static_cast<int>(a[0]), host_fd))
          return {.err = e};
        if (a[2] > (64u << 20)) return {.err = d::EINVAL_};
        std::vector<uint8_t> buf(static_cast<size_t>(a[2]));
        if (!buf.empty()) {
          CopyRange r;
          if (!r.prepare(g, a[1], buf.size(), Read) || !r.copy_in(buf.data(), buf.size()))
            return {.err = d::EFAULT_};
        }
        sockaddr_un sun{};
        socklen_t sunlen = 0;
        const bool has_dest = a[4] != 0;
        if (has_dest) {
          std::vector<uint8_t> raw;
          std::string name;
          bool named = false;
          if (int e = guest_unix_addr(fs, g, a[4], a[5], raw, name, sun, sunlen, named))
            return {.err = e};
        }
        const ssize_t n = ::sendto(host_fd, buf.data(), buf.size(), 0,
                                   has_dest ? reinterpret_cast<sockaddr*>(&sun) : nullptr,
                                   has_dest ? sunlen : 0);
        return n < 0 ? Result{.err = d::err(errno)} : Result{.v0 = static_cast<uint64_t>(n)};
      }
      case B_recvfrom: case B_recvfrom_nocancel: {
        int host_fd = -1;
        if (int e = socket_host_fd(fs, static_cast<int>(a[0]), host_fd))
          return {.err = e};
        if (a[2] > (64u << 20)) return {.err = d::EINVAL_};
        CopyRange addr_out, len_out;
        uint32_t cap = 0;
        const bool want_src = a[4] != 0;
        if (want_src) {
          if (!a[5]) return {.err = d::EFAULT_};
          CopyRange len_read;
          if (!len_read.prepare(g, a[5], sizeof cap, Read) ||
              !len_read.copy_in(&cap, sizeof cap))
            return {.err = d::EFAULT_};
          const size_t pre = static_cast<size_t>(
              std::min<uint64_t>(cap, kDarwinUnixSockaddrMax));
          if (!addr_out.prepare(g, a[4], pre, Write)) return {.err = d::EFAULT_};
          if (!len_out.prepare(g, a[5], sizeof cap, Write)) return {.err = d::EFAULT_};
        }
        std::vector<uint8_t> buf(static_cast<size_t>(a[2]));
        sockaddr_un src{};
        socklen_t srclen = sizeof src;
        const ssize_t n = ::recvfrom(
            host_fd, buf.data(), buf.size(), 0,
            want_src ? reinterpret_cast<sockaddr*>(&src) : nullptr,
            want_src ? &srclen : nullptr);
        if (n < 0) return {.err = d::err(errno)};
        if (n) {
          Result r = copy_out(g, a[1], buf.data(), static_cast<size_t>(n));
          if (r.err) return r;
        }
        if (want_src) {
          const auto raw = guest_unix_address_from_host(fs, src, srclen);
          const size_t m = static_cast<size_t>(std::min<uint64_t>(cap, raw.size()));
          if (m && !addr_out.copy_out(raw.data(), m)) return {.err = d::EFAULT_};
          const uint32_t outlen = static_cast<uint32_t>(raw.size());
          if (!len_out.copy_out(&outlen, sizeof outlen)) return {.err = d::EFAULT_};
        }
        return {.v0 = static_cast<uint64_t>(n)};
      }
      case B_getpid: return {.v0 = static_cast<uint64_t>(pid)};
      // Single guest process group/session. Never expose host process groups.
      case B_getpgrp: case B_getpgid: case B_setsid: case B_getsid:
        return {.v0 = static_cast<uint64_t>(pid)};
      case B_setpgid: {
        if (a[0] > 1 && a[0] != static_cast<uint64_t>(pid)) return {.err = d::ESRCH_};
        if (a[1] > 1 && a[1] != static_cast<uint64_t>(pid)) return {.err = d::EPERM_};
        return {};
      }
      // Initial CLI process: the upstream first process has no guest parent
      // and starts with zeroed credentials. Never return the runner's host IDs.
      case B_getppid: return {.v0 = context.parent_pid};
      case B_getuid: return {.v0 = idroid::proc::cred().ruid};
      case B_geteuid: return {.v0 = idroid::proc::cred().euid};
      case B_getgid: return {.v0 = idroid::proc::cred().rgid};
      case B_getegid: return {.v0 = idroid::proc::cred().egid};
      case B_issetugid: return {.v0 = idroid::proc::cred().sugid ? 1u : 0u};
      case B_setuid: case B_seteuid: case B_setgid: case B_setegid:
      case B_setreuid: case B_setregid: {
        const bool gid = n == B_setgid || n == B_setegid || n == B_setregid;
        idroid::cred::Which which = idroid::cred::kSet;
        if (n == B_seteuid || n == B_setegid) which = idroid::cred::kSetEffective;
        else if (n == B_setreuid || n == B_setregid) which = idroid::cred::kSetBoth;
        idroid::proc::Cred cr{};
        if (!idroid::proc::set_ids(gid, which, static_cast<uint32_t>(a[0]),
                           static_cast<uint32_t>(a[1]), &cr))
          return {.err = d::EPERM_};
        return {};
      }
      case B_gettid: return {.err = d::ESRCH_};  // WSM: no per-thread identity
      case B_setgroups: case B_initgroups: {
        const uint32_t count = static_cast<uint32_t>(a[0]);
        if (count > 16) return {.err = d::EINVAL_};
        uint32_t gids[16]{};
        if (count) {
          Result r = read_guest_bytes(g, a[1], gids, count * 4);
          if (r.err) return r;
        }
        if (idroid::proc::cred().euid == 0) (void)idroid::proc::set_groups(gids, count);
        return {};
      }
      case B_getgroups: {
        uint32_t gids[16]{};
        const uint32_t count = idroid::proc::group_list(idroid::proc::cred(), gids);
        if (a[0] == 0) return {.v0 = count};
        if (a[0] < count) return {.err = d::EINVAL_};
        if (count && a[1]) {
          Result r = copy_out(g, a[1], gids, count * 4);
          if (r.err) return r;
        }
        return {.v0 = count};
      }
      case B_setlogin: return {};
      case B_proc_info:
        return proc_info(g, context, pid, start_sec, start_usec, fs.main_executable(), a);
      case B_proc_info_extended_id: {
        // Match the idversion and unique id reported by PIDUNIQIDENTIFIERINFO.
        const uint32_t flags = static_cast<uint32_t>(a[3]);
        if ((flags & 3) == 3) return {.err = d::EINVAL_};
        if (static_cast<int32_t>(a[0]) == 2) {
          const int32_t requested = static_cast<int32_t>(a[1]);
          const int32_t target = requested ? requested : pid;
          if (((flags & 1) && a[4] != 1) ||
              ((flags & 2) && a[4] != static_cast<uint64_t>(target)))
            return {.err = d::ESRCH_};
        }
        const uint64_t args[] = {a[0], a[1], a[2], a[5], a[6], a[7]};
        return proc_info(g, context, pid, start_sec, start_usec, fs.main_executable(), args);
      }
      case B_thread_selfid: {
        if (!context.thread_id) return {.err = d::ENOSYS_};
        uint64_t tid = 0;
        return {.v0 = context.thread_id(context.execution_context, tid) ? tid : uint64_t(pid)};
      }
      case B_getrlimit: {
        uint64_t limit = (static_cast<uint32_t>(a[0]) == 8 ||
                          static_cast<uint32_t>(a[0]) == 9)
                             ? 256
                             : 0x7fffffffffffffffULL;
        if (static_cast<uint32_t>(a[0]) == 3) limit = 8ULL << 20;
        const uint64_t values[2] = {limit, limit};
        return copy_out(g, a[1], values, sizeof values);
      }
      case B_gettimeofday: return time_of_day(context, a);
      case B_getentropy: return entropy(g, a[0], a[1]);
      case B_umask: return fs.umask(a[0]);
      case B_proc_rlimit_control: case B_iopolicysys: return {};
      case B_mkdir: case B_mkdirat: {
        bool at = n == B_mkdirat;
        if (int e = copy_in_string(g, a[at], path)) return {.err = e};
        return fs.mkdir(at ? static_cast<int>(a[0]) : d::AT_FDCWD_, path, a[at + 1]);
      }
      case B_unlink: case B_rmdir: case B_unlinkat: {
        bool at = n == B_unlinkat;
        const uint32_t flags = at ? static_cast<uint32_t>(a[2]) : 0;
        if (flags & ~(d::AT_REMOVEDIR_ | d::AT_SYMLINK_NOFOLLOW_ | d::AT_SYMLINK_NOFOLLOW_ANY_))
          return {.err = d::EINVAL_};
        if (int e = copy_in_string(g, a[at], path)) return {.err = e};
        // unlink always addresses the final component itself. NOFOLLOW_ANY
        // additionally prohibits traversing a symlink to reach its parent.
        return fs.unlink(at ? static_cast<int>(a[0]) : d::AT_FDCWD_, path,
                         n == B_rmdir || (flags & d::AT_REMOVEDIR_),
                         flags & d::AT_SYMLINK_NOFOLLOW_ANY_);
      }
      case B_rename: case B_renameat: {
        bool at = n == B_renameat;
        std::string to;
        if (int e = copy_in_string(g, a[at], path)) return {.err = e};
        if (int e = copy_in_string(g, a[at ? 3 : 1], to)) return {.err = e};
        return fs.rename(at ? static_cast<int>(a[0]) : d::AT_FDCWD_, path,
                         at ? static_cast<int>(a[2]) : d::AT_FDCWD_, to);
      }
      case B_renameatx_np: {
        std::string to;
        if (int e = copy_in_string(g, a[1], path)) return {.err = e};
        if (int e = copy_in_string(g, a[3], to)) return {.err = e};
        return fs.renameatx(static_cast<int>(a[0]), path, static_cast<int>(a[2]), to,
                            static_cast<uint32_t>(a[4]));
      }
      case B_truncate:
        if (int e = copy_in_string(g, a[0], path)) return {.err = e};
        return fs.truncate(path, a[1]);
      case B_ftruncate: return fs.ftruncate(a[0], a[1]);
      case B_fsync: case B_fsync_nocancel: return fs.fsync(a[0]);
      case B_fdatasync: return fs.fdatasync(a[0]);
      case B_statfs: case B_statfs64: {
        if (int e = copy_in_string(g, a[0], path)) return {.err = e};
        alignas(8) uint8_t out[2168]{};
        if (auto r = fs.statfs(d::AT_FDCWD_, path, out, sizeof out); r.err) return r;
        return copy_out(g, a[1], out, sizeof out);
      }
      case B_fstatfs: case B_fstatfs64: {
        alignas(8) uint8_t out[2168]{};
        if (auto r = fs.fstatfs(static_cast<int>(a[0]), out, sizeof out); r.err) return r;
        return copy_out(g, a[1], out, sizeof out);
      }
      case B_getfsstat: case B_getfsstat64: {
        if (!a[0]) {
          auto count = fs.getfsstat(nullptr, 0);
          if (count.err) return count;
          return {.v0 = count.v0};
        }
        if (a[1] < 2168) return {.err = d::ENOMEM_};
        const size_t entries = static_cast<size_t>(a[1] / 2168);
        std::vector<uint8_t> out(entries * 2168, 0);
        auto r = fs.getfsstat(out.data(), out.size());
        if (r.err) return r;
        const size_t written = static_cast<size_t>(r.v0) * 2168;
        if (written && copy_out(g, a[0], out.data(), written).err)
          return {.err = d::EFAULT_};
        return {.v0 = r.v0};
      }
      case B_pathconf: {
        if (int e = copy_in_string(g, a[0], path)) return {.err = e};
        return fs.pathconf(d::AT_FDCWD_, path, static_cast<int>(a[1]));
      }
      case B_symlink: case B_symlinkat: {
        bool at = n == B_symlinkat;
        std::string target;
        if (int e = copy_in_string(g, a[0], target)) return {.err = e};
        if (int e = copy_in_string(g, a[at ? 2 : 1], path)) return {.err = e};
        return fs.symlink(at ? static_cast<int>(a[1]) : d::AT_FDCWD_, target, path);
      }
      case B_link: case B_linkat: {
        bool at = n == B_linkat;
        std::string to;
        if (int e = copy_in_string(g, a[at ? 1 : 0], path)) return {.err = e};
        if (int e = copy_in_string(g, a[at ? 3 : 1], to)) return {.err = e};
        return fs.link(at ? static_cast<int>(a[0]) : d::AT_FDCWD_, path,
                       at ? static_cast<int>(a[2]) : d::AT_FDCWD_, to);
      }
      case B_chmod: case B_fchmodat: {
        bool at = n == B_fchmodat;
        if (int e = copy_in_string(g, a[at ? 1 : 0], path)) return {.err = e};
        return fs.chmod(at ? static_cast<int>(a[0]) : d::AT_FDCWD_, path,
                        static_cast<uint32_t>(a[at ? 2 : 1]),
                        !at || !(a[at + 2] & d::AT_SYMLINK_NOFOLLOW_));
      }
      case B_fchmod: return fs.fchmod(static_cast<int>(a[0]), a[1]);
      case B_chown: case B_lchown: case B_fchownat: {
        bool at = n == B_fchownat;
        if (int e = copy_in_string(g, a[at ? 1 : 0], path)) return {.err = e};
        return fs.chown(at ? static_cast<int>(a[0]) : d::AT_FDCWD_, path,
                        n != B_lchown && !(at && (a[at + 4] & d::AT_SYMLINK_NOFOLLOW_)));
      }
      case B_fchown: return fs.fchown(static_cast<int>(a[0]));
      case B_utimes: case B_futimes:
        if (n == B_utimes) {
          if (int e = copy_in_string(g, a[0], path)) return {.err = e};
          return fs.utimes(d::AT_FDCWD_, path, true);
        }
        return fs.futimes(static_cast<int>(a[0]));
      case B_getxattr: case B_fgetxattr: {
        const bool by_fd = n == B_fgetxattr;
        std::string attr, path;
        if (int e = copy_in_string(g, a[1], attr)) return {.err = e};
        if (!by_fd) {
          if (int e = copy_in_string(g, a[0], path)) return {.err = e};
        }
        if (a[3] > INT64_MAX) return {.err = d::EINVAL_};
        const uint64_t size = a[3];
        auto get = [&](void* dst, size_t cap) {
          return by_fd ? fs.fgetxattr(static_cast<int>(a[0]), attr, dst, cap, a[5])
                       : fs.getxattr(d::AT_FDCWD_, path, attr, dst, cap, a[5]);
        };
        if (size == 0) return get(nullptr, 0);
        const auto need = get(nullptr, 0);
        if (need.err) return need;
        if (need.v0 > size) return {.err = d::ERANGE_};
        if (need.v0 == 0) return {};
        std::vector<uint8_t> value(static_cast<size_t>(need.v0));
        const auto got = get(value.data(), value.size());
        if (got.err) return got;
        if (got.v0 > value.size() || got.v0 > size) return {.err = d::ERANGE_};
        if (got.v0) {
          CopyRange dest;
          if (!dest.prepare(g, a[2], got.v0, Write)) return {.err = d::EFAULT_};
          dest.copy_out(value.data(), got.v0);
        }
        return {.v0 = got.v0};
      }
      case B_setxattr: case B_fsetxattr: {
        const bool by_fd = n == B_fsetxattr;
        std::string attr, path;
        if (int e = copy_in_string(g, a[1], attr)) return {.err = e};
        if (!by_fd) {
          if (int e = copy_in_string(g, a[0], path)) return {.err = e};
        }
        if (a[3] > INT64_MAX) return {.err = d::EINVAL_};
        if (a[3] > kXattrSizeMax) return {.err = d::err(E2BIG)};
        std::vector<uint8_t> value;
        if (a[3]) {
          CopyRange src;
          if (!src.prepare(g, a[2], a[3], Read)) return {.err = d::EFAULT_};
          value.resize(static_cast<size_t>(a[3]));
          src.copy_in(value.data(), value.size());
        }
        const void* data = value.empty() ? nullptr : value.data();
        if (by_fd)
          return fs.fsetxattr(static_cast<int>(a[0]), attr, data, value.size(), a[5]);
        return fs.setxattr(d::AT_FDCWD_, path, attr, data, value.size(), a[5]);
      }
      case B_removexattr: case B_fremovexattr: {
        const bool by_fd = n == B_fremovexattr;
        std::string attr, path;
        if (int e = copy_in_string(g, a[1], attr)) return {.err = e};
        if (!by_fd) {
          if (int e = copy_in_string(g, a[0], path)) return {.err = e};
        }
        if (by_fd) return fs.fremovexattr(static_cast<int>(a[0]), attr, a[2]);
        return fs.removexattr(d::AT_FDCWD_, path, attr, a[2]);
      }
      case B_listxattr: case B_flistxattr: {
        const bool by_fd = n == B_flistxattr;
        std::string path, names;
        if (!by_fd) {
          if (int e = copy_in_string(g, a[0], path)) return {.err = e};
        }
        const auto r = by_fd ? fs.flistxattr(static_cast<int>(a[0]), names, a[3])
                             : fs.listxattr(d::AT_FDCWD_, path, names, a[3]);
        if (r.err) return r;
        const uint64_t used = names.size();
        const uint64_t size = a[2];
        if (!a[1] || !size) return {.v0 = used};
        if (used > size) return {.err = d::ERANGE_};
        if (used) {
          CopyRange dest;
          if (!dest.prepare(g, a[1], used, Write)) return {.err = d::EFAULT_};
          dest.copy_out(names.data(), used);
        }
        return {.v0 = used};
      }
      case B_csrctl: {
        // GET_ACTIVE_CONFIG (1): report config=0 (all protections active).
        if (a[0] == 1 && a[1] && a[2] >= 4) {
          const uint32_t config = 0;
          return copy_out(g, a[1], &config, sizeof(config));
        }
        return {.err = d::EPERM_};
      }
      case B_fsctl: {
        if (int e = copy_in_string(g, a[0], path)) return {.err = e};
        struct stat st{};
        if (int e = fs.stat(d::AT_FDCWD_, path, true, st)) return {.err = e};
        // dyld _configuration_init queries root device status (fsctl("/",
        // _IOR('J', 0x6a, uint64_t), &status, 0)); a healthy root reports 0.
        // Unknown private filesystem requests stay explicitly unsupported:
        // permission/trust-sensitive APFS controls must not be faked as success.
        if (static_cast<uint32_t>(a[1]) == 0x40084a6aU) {
          const uint64_t status = 0;
          return copy_out(g, a[2], &status, sizeof(status));
        }
        // BootCacheControl probes APFS omap recording and treats ENOTTY as an
        // optional unsupported feature; do not pretend the control succeeded.
        if (static_cast<uint32_t>(a[1]) == 0x80044a26U) return {.err = d::ENOTTY_};
        return {.err = d::ENOTSUP_};
      }
      case B_chflags:
        if (int e = copy_in_string(g, a[0], path)) return {.err = e};
        return fs.chflags(d::AT_FDCWD_, path, a[1], guest_euid());
      case B_fchflags: return fs.fchflags(static_cast<int>(a[0]), a[1], guest_euid());
      case B_mknod: case B_mkfifo:
        return {.err = d::EROFS_};
      case B_setattrlist: case B_setattrlistat: case B_fsetattrlist: {
        const bool by_fd = n == B_fsetattrlist;
        const bool at = n == B_setattrlistat;
        if (!by_fd) {
          if (int e = copy_in_string(g, a[at ? 1 : 0], path)) return {.err = e};
        }
        const uint64_t al_addr = a[by_fd ? 1 : (at ? 2 : 1)];
        const uint64_t ab_addr = a[by_fd ? 2 : (at ? 3 : 2)];
        const uint64_t ab_size = a[by_fd ? 3 : (at ? 4 : 3)];
        CopyRange al_range;
        if (!al_range.prepare(g, al_addr, 24, Read)) return {.err = d::EFAULT_};
        std::array<uint8_t, 24> al{};
        al_range.copy_in(al.data(), al.size());
        uint16_t bitmapcount = 0, reserved = 0;
        uint32_t common = 0, vol = 0, dir = 0, file = 0, fork = 0;
        std::memcpy(&bitmapcount, al.data(), 2);
        std::memcpy(&reserved, al.data() + 2, 2);
        std::memcpy(&common, al.data() + 4, 4);
        std::memcpy(&vol, al.data() + 8, 4);
        std::memcpy(&dir, al.data() + 12, 4);
        std::memcpy(&file, al.data() + 16, 4);
        std::memcpy(&fork, al.data() + 20, 4);
        if (bitmapcount != 5 || reserved || vol || dir || file || fork)
          return {.err = d::ENOTSUP_};
        if (common == 0x40000u && ab_size == 4) { // ATTR_CMN_FLAGS
          uint32_t flags;
          if (auto r = read_guest_bytes(g, ab_addr, &flags, sizeof flags); r.err) return r;
          if (by_fd) return fs.fchflags(static_cast<int>(a[0]), flags, guest_euid());
          return fs.chflags(at ? static_cast<int>(a[0]) : d::AT_FDCWD_, path, flags,
                            guest_euid(), a[at ? 5 : 4]);
        }
        return {.err = d::ENOTSUP_};
      }
      default: return {.err = d::ENOSYS_};
    }
  }
};

GuestService::GuestService() = default;
GuestService::~GuestService() = default;

bool GuestService::init(int root_fd, int guest_pid, std::string& error) {
  if (guest_pid <= 0) { error = "invalid guest PID"; return false; }
  auto next = std::make_unique<Impl>();
  if (!next->fs.init(root_fd, error)) return false;
  next->pid = guest_pid;
  cider::upstream::bsd_abi::WallTimeval now{};
  if (cider::upstream::bsd_abi::sample_wall_time(now).host_status == 0) {
    next->start_sec = now.sec;
    next->start_usec = now.usec;
  }
  impl_ = std::move(next);
  error.clear();
  return true;
}
int GuestService::backing_fd(int guest_fd, int* host_fd_out, uint64_t* file_size_out) const {
  if (!impl_) return d::EBADF_;
  return impl_->fs.backing_fd(guest_fd, host_fd_out, file_size_out);
}

bool GuestService::enable_writable_tmp(int private_dir, std::string& error) {
  if (!impl_) { error = "BSD service is not initialized"; return false; }
  return impl_->fs.enable_writable_tmp(private_dir, error);
}
bool GuestService::enable_writable_root(std::string& error) {
  if (!impl_) { error = "BSD service is not initialized"; return false; }
  return impl_->fs.enable_writable_root(error);
}
bool GuestService::enable_launchd_profile(std::string& error) {
  if (!impl_) { error = "BSD service is not initialized"; return false; }
  return impl_->fs.enable_launchd_profile(error);
}
bool GuestService::enable_sandbox_profile(std::string& error) {
  if (!impl_) { error = "BSD service is not initialized"; return false; }
  return impl_->fs.enable_sandbox_profile(error);
}
Vfs* GuestService::vfs_for_exec() { return impl_ ? &impl_->fs : nullptr; }
void GuestService::close_on_exec() { if (impl_) impl_->fs.close_on_exec(); }
void GuestService::set_pid(int guest_pid) { if (impl_) impl_->pid = guest_pid; }
void GuestService::set_main_executable(const std::string& path) {
  if (impl_) impl_->fs.set_main_executable(path);
}

Result GuestService::dispatch(const GuestBsdContext& context, uint64_t number, const uint64_t* args) {
  if (!impl_) return {.err = d::ENOSYS_};
  if (!args) return {.err = d::EFAULT_};
  try {
    return impl_->call(context, number, args);
  } catch (const std::bad_alloc&) {
    return {.err = d::ENOMEM_};
  }
}
}  // namespace cider::upstream::bsd
