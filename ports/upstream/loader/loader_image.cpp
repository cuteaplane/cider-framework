// SPDX-License-Identifier: GPL-3.0-or-later
//
// K5 (loader): x86_64 executable / MH_DYLINKER mapping and KernelArgs stack
// construction for idroid::loader.
//
// Reuses the verified A5/B2/D1 helpers:
//   - cider::image::parse_dynamic_macho() (B2) selects the x86_64/x86_64h slice
//     and validates segments/LC_MAIN/LC_LOAD_DYLINKER;
//   - cider::image::parse_dyld_linker(), place_dyld_linker() and
//     make_dyld_image_plan() (B2/D1) parse and slide the on-disk MH_DYLINKER;
//   - cider::image::build_kernel_args_stack() (D1) builds the Darwin
//     KernelArgs stack with the [main_mh][argc] prefix dyld expects.
//
// Images are mapped 1:1 at their guest virtual addresses and recorded in the
// idroid::vm ledger; the per-exec dyld mapping is cached so a later
// map_dylinker() call is idempotent.

#include "loader_internal.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "arch/x86_64/image/dyld_bootstrap.h"
#include "arch/x86_64/image/dyld_load.h"
#include "darwin.h"
#include "dsmos/dsmos.h"
#include "loader.h"
#include "log.h"
#include "memobj.h"
#include "path.h"
#include "vm.h"

namespace idroid {
char g_exe_path[1024];
bool g_carplay = false;
}

namespace idroid::trap {
int32_t volume_dev(const char* host_path, bool* at_root = nullptr);
}

namespace idroid::loader {

namespace {

constexpr uint64_t kPage = 4096;
constexpr uint64_t kGuestLo = 0x100000000ull;
constexpr uint64_t kGuestLimit = 1ull << 47;
constexpr uint64_t kMainStackSize = 8ull << 20;
constexpr uint64_t kMainStackTop = 0x170000000ull;
constexpr uint64_t kMaxImageBytes = 1ull << 31;

inline uint64_t page_up(uint64_t v) { return (v + kPage - 1) & ~(kPage - 1); }
inline bool guest_range_ok(uint64_t addr, uint64_t len) {
  return addr >= kGuestLo && addr <= kGuestLimit && len <= kGuestLimit - addr;
}

bool parse_hex_osk(const char* hex, uint8_t out[cider::dsmos::kOskTotalBytes]) {
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < cider::dsmos::kOskTotalBytes; ++i) {
    const int hi = nibble(hex[2 * i]);
    const int lo = nibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

// Returns the initialized DSMOS transform, or nullptr if the AppleSMC OSK
// digest (or an explicit CIDER_DSMOS_OSK override) is unusable.
cider::dsmos::Transform* dsmos_transform() {
  static cider::dsmos::Transform transform;
  static bool attempted = false;
  static bool ready = false;
  if (!attempted) {
    attempted = true;
    const char* env = std::getenv("CIDER_DSMOS_OSK");
    if (env && env[0]) {
      const size_t n = std::strlen(env);
      uint8_t key[cider::dsmos::kOskTotalBytes];
      bool parsed = false;
      if (n == cider::dsmos::kOskTotalBytes) {
        std::memcpy(key, env, sizeof key);
        parsed = true;
      } else if (n == cider::dsmos::kOskTotalBytes * 2) {
        parsed = parse_hex_osk(env, key);
      }
      if (parsed) {
        ready = transform.init(key, /*verify_digest=*/false) == cider::dsmos::Status::ok;
      }
      if (!ready) {
        ILOG(kLoad, "dsmos: invalid CIDER_DSMOS_OSK (want 64 ASCII or 128 hex chars)");
      }
    } else {
      ready = transform.init_apple_smc() == cider::dsmos::Status::ok;
      if (!ready) ILOG(kLoad, "dsmos: AppleSMC OSK digest mismatch");
    }
  }
  return ready ? &transform : nullptr;
}

// Decrypts the SG_PROTECTED_VERSION_1 pages of a mapped segment in place.
// XNU's APPLE_UNPROTECTED_HEADER_SIZE is the first 3 pages of the slice
// (slice-relative, so segment file_offset 0 keeps its first 0x3000 bytes
// plaintext). Every 4 KiB page beyond that is an independent Blowfish-CBC
// stream with a zero IV (XNU crypt_ops 0x2e69cf40).
int decrypt_protected_segment(const cider::api::ImageSegment& seg, uint64_t vmaddr,
                              uint64_t file_mapped) {
  cider::dsmos::Transform* dsmos = dsmos_transform();
  if (dsmos == nullptr) return 8;
  uint64_t off = std::max<uint64_t>(seg.file_offset, cider::dsmos::kUnprotectedHeaderBytes);
  off = page_up(off);
  const uint64_t end = seg.file_offset + file_mapped;
  uint32_t pages = 0;
  for (; off < end; off += kPage) {
    uint8_t* page = reinterpret_cast<uint8_t*>(vmaddr + (off - seg.file_offset));
    if (!dsmos->transform_page(page, off, cider::dsmos::kOpsBlowfish)) return 8;
    ++pages;
  }
  ILOG(kLoad, "dsmos: decrypted %u page(s) of protected segment at %#llx", pages,
       static_cast<unsigned long long>(vmaddr));
  return 0;
}

int to_host_prot(uint32_t prot) {
  int r = 0;
  if (prot & 1u) r |= PROT_READ;
  if (prot & 2u) r |= PROT_WRITE;
  if (prot & 4u) r |= PROT_EXEC;
  return r;
}

struct FdGuard {
  int fd = -1;
  ~FdGuard() {
    if (fd >= 0) close(fd);
  }
};

struct ExecState {
  bool dyld_valid = false;
  char dyld_guest[path::kMax] = {};
  Image dyld_image{};
};

ExecState g_exec;

int read_all(int fd, uint64_t size, std::vector<uint8_t>& out) {
  if (size == 0 || size > kMaxImageBytes) return 8;
  out.resize(static_cast<size_t>(size));
  size_t done = 0;
  while (done < out.size()) {
    ssize_t n = pread(fd, out.data() + done, out.size() - done, static_cast<off_t>(done));
    if (n < 0) {
      if (errno == EINTR) continue;
      return darwin::err(errno);
    }
    if (n == 0) return 8;
    done += static_cast<size_t>(n);
  }
  return 0;
}

void read_image_metadata(const uint8_t* slice, uint64_t size, Image& image) {
  if (!slice || size < 32) return;
  uint32_t magic = 0, ncmds = 0, sizeofcmds = 0;
  std::memcpy(&magic, slice, 4);
  std::memcpy(&ncmds, slice + 16, 4);
  std::memcpy(&sizeofcmds, slice + 20, 4);
  if (magic != 0xFEEDFACFu || sizeofcmds > size - 32) return;
  const uint8_t* cmds = slice + 32;
  uint64_t off = 0;
  for (uint32_t i = 0; i < ncmds && off + 8 <= sizeofcmds; ++i) {
    uint32_t cmd = 0, cmdsize = 0;
    std::memcpy(&cmd, cmds + off, 4);
    std::memcpy(&cmdsize, cmds + off + 4, 4);
    if (cmdsize < 8 || cmdsize > sizeofcmds - off) break;
    if (cmd == 0x32u && cmdsize >= 12) {  // LC_BUILD_VERSION
      uint32_t platform = 0;
      std::memcpy(&platform, cmds + off + 8, 4);
      if (platform != 0) image.platform = platform;
    } else if (cmd == 0x1bu && cmdsize >= 24) {  // LC_UUID
      std::memcpy(image.uuid, cmds + off + 8, sizeof image.uuid);
    }
    off += cmdsize;
  }
}

struct MappedRange {
  uint64_t addr = 0;
  uint64_t len = 0;
};

void unmap_ranges(std::vector<MappedRange>& ranges) {
  for (auto it = ranges.rbegin(); it != ranges.rend(); ++it) {
    munmap(reinterpret_cast<void*>(it->addr), it->len);
    vm::mark(it->addr, it->len, false);
  }
  if (!ranges.empty()) memobj::bump_maps_gen();
  ranges.clear();
}

int map_segments(int fd, uint64_t slice_offset, const cider::api::ImageSegment* segs,
                 uint32_t count, uint64_t* out_mh, std::vector<MappedRange>& mapped) {
  uint64_t mh = 0;
  for (uint32_t i = 0; i < count; ++i) {
    const cider::api::ImageSegment& seg = segs[i];
    if (seg.vmsize == 0) continue;
    const uint64_t vmaddr = seg.vm_addr;
    const uint64_t vmsize = seg.vmsize;
    if (vmaddr < kGuestLo) continue;  // __PAGEZERO stays PROT_NONE
    if ((vmaddr & (kPage - 1)) != 0 || (vmsize & (kPage - 1)) != 0 ||
        !guest_range_ok(vmaddr, vmsize) || seg.file_size > vmsize) {
      unmap_ranges(mapped);
      return 8;
    }
    const uint32_t initprot = static_cast<uint32_t>(seg.initial_protection);
    int prot = to_host_prot(initprot);
    if (initprot != 0) prot |= PROT_READ;
    uint64_t file_mapped = 0;
    if (seg.file_size > 0) {
      if ((slice_offset & (kPage - 1)) != 0 || (seg.file_offset & (kPage - 1)) != 0 ||
          seg.file_offset > UINT64_MAX - slice_offset) {
        unmap_ranges(mapped);
        return 8;
      }
      const uint64_t fileoff = slice_offset + seg.file_offset;
      file_mapped = page_up(seg.file_size);
      if (file_mapped > vmsize) file_mapped = vmsize;
      void* r = mmap(reinterpret_cast<void*>(vmaddr), file_mapped, prot | PROT_WRITE,
                     MAP_PRIVATE | MAP_FIXED, fd, static_cast<off_t>(fileoff));
      if (r == MAP_FAILED) {
        const int e = darwin::err(errno);
        unmap_ranges(mapped);
        return e;
      }
      mapped.push_back(MappedRange{vmaddr, file_mapped});
      if ((seg.flags & cider::api::kSegmentFlagProtected) != 0) {
        const int pe = decrypt_protected_segment(seg, vmaddr, file_mapped);
        if (pe != 0) {
          unmap_ranges(mapped);
          return pe;
        }
      }
      if (file_mapped > seg.file_size) {
        std::memset(reinterpret_cast<void*>(vmaddr + seg.file_size), 0,
                    static_cast<size_t>(file_mapped - seg.file_size));
      }
      if (mprotect(r, file_mapped, prot) != 0) {
        const int e = darwin::err(errno);
        unmap_ranges(mapped);
        return e;
      }
      if (seg.file_offset == 0) mh = vmaddr;
    }
    if (vmsize > file_mapped) {
      void* r = mmap(reinterpret_cast<void*>(vmaddr + file_mapped), vmsize - file_mapped,
                     to_host_prot(initprot), MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
      if (r == MAP_FAILED) {
        const int e = darwin::err(errno);
        unmap_ranges(mapped);
        return e;
      }
      mapped.push_back(MappedRange{vmaddr + file_mapped, vmsize - file_mapped});
    }
    vm::mark(vmaddr, vmsize, true);
    memobj::bump_maps_gen();
    ILOG(kLoad, "image seg %#llx+%#llx prot %u", static_cast<unsigned long long>(vmaddr),
         static_cast<unsigned long long>(vmsize), initprot);
  }
  if (out_mh) *out_mh = mh;
  return 0;
}

bool segname_is(const uint8_t* p, const char* name) {
  const size_t n = std::strlen(name);
  return std::memcmp(p, name, n) == 0 && p[n] == 0;
}

void find_dyld_info(uint64_t mh, uint64_t slide, uint64_t* out_addr, uint64_t* out_size) {
  *out_addr = 0;
  *out_size = 0;
  if (!guest_range_ok(mh, 32)) return;
  const uint8_t* h = reinterpret_cast<const uint8_t*>(mh);
  uint32_t magic = 0, ncmds = 0, sizeofcmds = 0;
  std::memcpy(&magic, h, 4);
  std::memcpy(&ncmds, h + 16, 4);
  std::memcpy(&sizeofcmds, h + 20, 4);
  if (magic != 0xFEEDFACFu || sizeofcmds > (1u << 20) ||
      !guest_range_ok(mh, 32ull + sizeofcmds)) {
    return;
  }
  const uint8_t* cmds = h + 32;
  uint64_t off = 0;
  for (uint32_t k = 0; k < ncmds && off + 8 <= sizeofcmds; ++k) {
    uint32_t cmd = 0, len = 0;
    std::memcpy(&cmd, cmds + off, 4);
    std::memcpy(&len, cmds + off + 4, 4);
    if (len < 8 || len > sizeofcmds - off) break;
    if (cmd == 0x19u && len >= 72) {  // LC_SEGMENT_64
      const uint8_t* c = cmds + off;
      if (segname_is(c + 8, "__DATA") || segname_is(c + 8, "__DATA_DIRTY")) {
        uint32_t nsects = 0;
        std::memcpy(&nsects, c + 64, 4);
        if (nsects <= (len - 72) / 80) {
          uint64_t base = 0, span = 0;
          std::memcpy(&base, c + 24, 8);
          std::memcpy(&span, c + 32, 8);
          for (uint32_t i = 0; i < nsects; ++i) {
            const uint8_t* sect = c + 72 + static_cast<uint64_t>(i) * 80;
            if (std::memcmp(sect, "__all_image_info", 16) != 0) continue;
            if (std::memcmp(sect + 16, c + 8, 16) != 0) continue;
            uint64_t addr = 0, size = 0;
            std::memcpy(&addr, sect + 32, 8);
            std::memcpy(&size, sect + 40, 8);
            if (size == 0 || size > span || addr < base || addr - base > span - size) continue;
            *out_addr = base + slide + (addr - base);
            *out_size = size;
            return;
          }
        }
      }
    }
    off += len;
  }
}

}  // namespace

cider::api::CpuProfile host_cpu_profile() {
  cider::api::CpuProfile p{};
  p.contract_version = cider::api::kCpuContractVersion;
  p.arch_slice = cider::api::ArchSlice::x86_64;
  p.page_size = 4096;
  __builtin_cpu_init();
  cider::api::CpuCapability caps = cider::api::CpuCapability::none;
  if (__builtin_cpu_supports("sse2")) caps = caps | cider::api::CpuCapability::sse2;
  if (__builtin_cpu_supports("avx2")) caps = caps | cider::api::CpuCapability::avx2;
  p.capabilities = caps;
  p.host_capabilities = caps;
  return p;
}

void reset_exec_state() { g_exec = ExecState{}; }

int map_executable(const char* guest_path, Image* out) {
  if (!out) return 22;
  *out = Image{};
  if (!guest_path || !guest_path[0]) return 22;
  char host[path::kMax], canonical[path::kMax];
  int e = path::resolve(guest_path, true, host, canonical);
  if (e != 0) return e;
  FdGuard fd;
  fd.fd = open(host, O_RDONLY | O_CLOEXEC);
  if (fd.fd < 0) return darwin::err(errno);
  struct stat st;
  if (fstat(fd.fd, &st) != 0) return darwin::err(errno);
  std::vector<uint8_t> bytes;
  if (st.st_size <= 0) return 8;
  e = read_all(fd.fd, static_cast<uint64_t>(st.st_size), bytes);
  if (e != 0) return e;

  const cider::api::CpuProfile cpu = host_cpu_profile();
  cider::image::DynamicLoadPlan plan{};
  cider::image::DynamicLoadError derr{};
  const cider::api::ImageStatus status = cider::image::parse_dynamic_macho(
      bytes.data(), bytes.size(), cpu, canonical, plan, &derr);
  if (status != cider::api::ImageStatus::ok) {
    ILOG(kLoad, "executable %s rejected by B2: status=%d cmd=%#x detail=%#llx", guest_path,
         static_cast<int>(status), derr.command, static_cast<unsigned long long>(derr.detail));
    return 8;
  }
  if (plan.slice_offset > bytes.size() ||
      plan.slice_size > bytes.size() - plan.slice_offset) {
    return 8;
  }
  std::vector<MappedRange> mapped;
  uint64_t mh = 0;
  e = map_segments(fd.fd, plan.slice_offset, plan.segments.data(), plan.segment_count, &mh,
                   mapped);
  if (e != 0) return e;
  if (mh == 0) {
    unmap_ranges(mapped);
    return 8;
  }
  const uint32_t dev = static_cast<uint32_t>(trap::volume_dev(host));
  const uint64_t ino = static_cast<uint64_t>(st.st_ino);
  register_file(dev, ino, canonical);
  out->mh = mh;
  out->entry = plan.entry_rip;
  out->all_image_info_addr = 0;
  out->all_image_info_size = 0;
  out->dev = dev;
  out->ino = ino;
  read_image_metadata(bytes.data() + plan.slice_offset, plan.slice_size, *out);
  g_platform = out->platform;
  ILOG(kLoad, "executable %s mh %#llx entry %#llx platform %u", canonical,
       static_cast<unsigned long long>(mh), static_cast<unsigned long long>(plan.entry_rip),
       out->platform);
  return 0;
}

int map_dylinker(const char* guest_path, Image* out) {
  if (!out) return 22;
  if (g_exec.dyld_valid) {
    *out = g_exec.dyld_image;
    return 0;
  }
  *out = Image{};
  if (!guest_path || !guest_path[0]) return 22;
  char host[path::kMax], canonical[path::kMax];
  int e = path::resolve(guest_path, true, host, canonical);
  if (e != 0) return e;
  FdGuard fd;
  fd.fd = open(host, O_RDONLY | O_CLOEXEC);
  if (fd.fd < 0) return darwin::err(errno);
  struct stat st;
  if (fstat(fd.fd, &st) != 0) return darwin::err(errno);
  std::vector<uint8_t> bytes;
  if (st.st_size <= 0) return 8;
  e = read_all(fd.fd, static_cast<uint64_t>(st.st_size), bytes);
  if (e != 0) return e;

  const cider::api::CpuProfile cpu = host_cpu_profile();
  cider::image::DyldLinkerPlan linker{};
  cider::image::DynamicLoadError derr{};
  cider::api::ImageStatus status =
      cider::image::parse_dyld_linker(bytes.data(), bytes.size(), cpu, linker, &derr);
  if (status != cider::api::ImageStatus::ok) {
    ILOG(kLoad, "dylinker %s rejected by B2: status=%d cmd=%#x detail=%#llx", guest_path,
         static_cast<int>(status), derr.command, static_cast<unsigned long long>(derr.detail));
    return 8;
  }
  if (linker.slice_offset > bytes.size() ||
      linker.slice_size > bytes.size() - linker.slice_offset) {
    return 8;
  }
  cider::image::DyldSlideInfo slide_info{};
  status = cider::image::place_dyld_linker(linker, &slide_info, &derr);
  if (status != cider::api::ImageStatus::ok) return 8;
  cider::api::ImagePlan image_plan{};
  status = cider::image::make_dyld_image_plan(linker, image_plan, &derr);
  if (status != cider::api::ImageStatus::ok) return 8;

  std::vector<MappedRange> mapped;
  uint64_t mh = 0;
  e = map_segments(fd.fd, linker.slice_offset, image_plan.segments.data(),
                   image_plan.segment_count, &mh, mapped);
  if (e != 0) return e;
  if (mh == 0) {
    unmap_ranges(mapped);
    return 8;
  }
  uint64_t all_info_addr = 0, all_info_size = 0;
  find_dyld_info(linker.mach_header_addr, linker.slide, &all_info_addr, &all_info_size);

  const uint32_t dev = static_cast<uint32_t>(trap::volume_dev(host));
  const uint64_t ino = static_cast<uint64_t>(st.st_ino);
  register_file(dev, ino, canonical);
  Image img{};
  img.mh = linker.mach_header_addr;
  img.entry = linker.entry_rip;
  img.all_image_info_addr = all_info_addr;
  img.all_image_info_size = all_info_size;
  img.dev = dev;
  img.ino = ino;
  read_image_metadata(bytes.data() + linker.slice_offset, linker.slice_size, img);
  g_exec.dyld_valid = true;
  g_exec.dyld_image = img;
  std::snprintf(g_exec.dyld_guest, sizeof g_exec.dyld_guest, "%s", guest_path);
  *out = img;
  ILOG(kLoad, "dylinker %s mh %#llx entry %#llx all_image_info %#llx+%#llx", canonical,
       static_cast<unsigned long long>(img.mh), static_cast<unsigned long long>(img.entry),
       static_cast<unsigned long long>(all_info_addr),
       static_cast<unsigned long long>(all_info_size));
  return 0;
}

uint64_t build_stack(const Image& exe, const char* guest_path, int argc,
                     const char* const* argv, const char* const* envp, uint64_t* stack_lo,
                     uint64_t* stack_hi, uint32_t main_thread_port) {
  const uint64_t lo = kMainStackTop - kMainStackSize;
  const uint64_t guard = lo - kPage;
  if (!vm::is_free(guard, kMainStackSize + kPage)) fatal("stack range taken");
  void* mem = mmap(reinterpret_cast<void*>(lo), kMainStackSize, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  if (mem == MAP_FAILED) fatal("stack: %s", std::strerror(errno));
  // Mark after the mapping exists so K3's ledger records the stack pages as
  // mapped RW and the guard page below as reserved PROT_NONE.
  vm::mark(guard, kMainStackSize + kPage, true);
  memobj::bump_maps_gen();
  if (stack_lo) *stack_lo = lo;
  if (stack_hi) *stack_hi = kMainStackTop;

  uint64_t rnd[6] = {};
  const ssize_t got = getrandom(rnd, sizeof rnd, 0);
  if (got != static_cast<ssize_t>(sizeof rnd)) std::memset(rnd, 0, sizeof rnd);

  char host[path::kMax], canonical[path::kMax];
  const char* exe_path =
      path::resolve(guest_path, true, host, canonical) == 0 ? canonical : guest_path;
  int envc = 0;
  while (envp && envp[envc]) ++envc;

  cider::image::KernelArgsSpec spec{};
  spec.stack_base = lo;
  spec.stack_size = kMainStackSize;
  spec.guard_size = kPage;
  spec.main_mh = exe.mh;
  spec.executable_path = exe_path;
  spec.argc = argc > 0 ? static_cast<uint32_t>(argc) : 0;
  spec.envc = static_cast<uint32_t>(envc);
  spec.argv = argv;
  spec.envp = envp;
  spec.ptr_munge = rnd[0];
  spec.stack_guard = rnd[1] & ~0xFFull;
  spec.malloc_entropy_0 = rnd[2];
  spec.malloc_entropy_1 = rnd[3];
  spec.executable_file_dev = exe.dev;
  spec.executable_file_ino = exe.ino;
  spec.dyld_file_dev = g_cache.dev;
  spec.dyld_file_ino = g_cache.ino;
  spec.main_thread_port = main_thread_port;
  spec.stack_backing = static_cast<uint8_t*>(mem);
  spec.stack_backing_size = kMainStackSize;
  // This exec just created a fresh private anonymous mapping. Leave unused
  // pages demand-zero instead of faulting in the entire 8 MiB stack.
  spec.stack_already_zeroed = true;

  cider::api::ImageStack stack{};
  cider::image::KernelArgsLayout layout{};
  cider::image::DynamicLoadError derr{};
  const cider::api::ImageStatus status =
      cider::image::build_kernel_args_stack(spec, stack, &layout, &derr);
  if (status != cider::api::ImageStatus::ok) {
    fatal("cannot build stack: status=%d detail=%llu", static_cast<int>(status),
          static_cast<unsigned long long>(derr.detail));
  }
  ILOG(kLoad, "stack %#llx..%#llx sp %#llx argc %u env %u", static_cast<unsigned long long>(lo),
       static_cast<unsigned long long>(kMainStackTop),
       static_cast<unsigned long long>(layout.initial_rsp), spec.argc, spec.envc);
  return layout.initial_rsp;
}

}  // namespace idroid::loader
