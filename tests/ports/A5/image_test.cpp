// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A A5 (image) tests.
//
// Self-contained in-memory Mach-O images cover valid static parsing,
// LC_SEGMENT_64 / LC_UNIXTHREAD extraction, zero-fill validation, truncation,
// out-of-bounds offsets and segment overflow, wrong architecture, malformed
// commands, non-executable entry rejection, ImagePlan validation and Darwin
// x86_64 initial stack construction (argc/argv/envp/apple + 16-byte alignment +
// SysV red zone).

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "api/image.h"

namespace cider::image {

struct ImageError {
  cider::api::ImageStatus status = cider::api::ImageStatus::ok;
  uint32_t command = 0;
  int32_t reserved = 0;
  uint64_t detail = 0;
};
static_assert(sizeof(ImageError) == 24, "ImageError layout changed");

struct StackSpec {
  uint64_t base = 0;
  uint64_t size = 0;
  uint64_t guard_size = 4096;
  uint32_t argc = 0;
  uint32_t envc = 0;
  uint32_t apple_count = 0;
  uint32_t reserved = 0;
  const char* const* argv = nullptr;
  const char* const* envp = nullptr;
  const char* const* apple = nullptr;
};
static_assert(sizeof(StackSpec) == 64, "StackSpec layout changed");

struct BuildOptions {
  StackSpec stack{};
  uint8_t* stack_backing = nullptr;
  uint64_t stack_backing_size = 0;
};
static_assert(sizeof(BuildOptions) == 80, "BuildOptions layout changed");

cider::api::ImageStatus parse_macho(const uint8_t* bytes, std::size_t size,
                                    cider::api::ImagePlan& out,
                                    ImageError* error = nullptr);
cider::api::ImageStatus validate_image_plan(cider::api::ImagePlan& plan,
                                            ImageError* error = nullptr);
cider::api::ImageStatus build_initial_stack(const StackSpec& spec, uint8_t* backing,
                                            std::size_t backing_size,
                                            cider::api::ImageStack& out,
                                            ImageError* error = nullptr);
cider::api::ImageStatus build_image_plan(const uint8_t* bytes, std::size_t size,
                                         const BuildOptions& options,
                                         cider::api::ImagePlan& out,
                                         ImageError* error = nullptr);

}  // namespace cider::image

namespace {

using cider::api::ArchSlice;
using cider::api::ImagePlan;
using cider::api::ImageSegment;
using cider::api::ImageStack;
using cider::api::ImageStatus;
using cider::api::MemoryProtection;
using cider::image::BuildOptions;
using cider::image::ImageError;
using cider::image::StackSpec;

// Pull the module API into scope explicitly.
using cider::image::build_image_plan;
using cider::image::build_initial_stack;
using cider::image::parse_macho;
using cider::image::validate_image_plan;

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                           \
  do {                                                                        \
    ++g_checks;                                                               \
    if (!(cond)) {                                                            \
      ++g_failures;                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
    }                                                                         \
  } while (0)

#define CHECK_STATUS(expr, expected)                                          \
  do {                                                                        \
    ++g_checks;                                                               \
    const ImageStatus _st = (expr);                                           \
    if (_st != (expected)) {                                                  \
      ++g_failures;                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s status=%d expected=%d\n",          \
                   __FILE__, __LINE__, #expr, static_cast<int>(_st),          \
                   static_cast<int>(expected));                               \
    }                                                                         \
  } while (0)

constexpr uint32_t kMachMagic64 = 0xfeedfacfu;
constexpr uint32_t kMachCigam64 = 0xcffaedfeu;
constexpr uint32_t kFatMagicLe = 0xbebafecau;
constexpr uint32_t kFatCigamLe = 0xcafebabeu;
constexpr uint32_t kCpuTypeX86_64 = 0x01000007u;
constexpr uint32_t kCpuTypeArm64 = 0x0100000cu;
constexpr uint32_t kCpuSubtypeAll = 3u;
constexpr uint32_t kCpuSubtypeH = 8u;
constexpr uint32_t kMhExecute = 2u;
constexpr uint32_t kMhPie = 0x00200000u;
constexpr uint32_t kLcSegment64 = 0x19u;
constexpr uint32_t kLcUnixThread = 0x05u;
constexpr uint32_t kLcLoadDylinker = 0x0eu;
constexpr uint32_t kLcLoadDylib = 0x0cu;
constexpr uint32_t kProtRead = 1u;
constexpr uint32_t kProtWrite = 2u;
constexpr uint32_t kProtExec = 4u;
constexpr uint32_t kProtRx = kProtRead | kProtExec;
constexpr uint32_t kProtRw = kProtRead | kProtWrite;

void put_u32(std::vector<uint8_t>& buf, std::size_t off, uint32_t value) {
  buf[off + 0] = static_cast<uint8_t>(value);
  buf[off + 1] = static_cast<uint8_t>(value >> 8);
  buf[off + 2] = static_cast<uint8_t>(value >> 16);
  buf[off + 3] = static_cast<uint8_t>(value >> 24);
}

void put_u64(std::vector<uint8_t>& buf, std::size_t off, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) {
    buf[off + i] = static_cast<uint8_t>(value >> (8u * i));
  }
}

void patch_u32(std::vector<uint8_t>& buf, std::size_t off, uint32_t value) {
  put_u32(buf, off, value);
}

uint64_t load_word(const std::vector<uint8_t>& buf, uint64_t base, uint64_t addr) {
  const std::size_t off = static_cast<std::size_t>(addr - base);
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) {
    value |= static_cast<uint64_t>(buf.at(off + i)) << (8u * i);
  }
  return value;
}

bool read_cstr(const std::vector<uint8_t>& buf, uint64_t base, uint64_t addr,
               std::string& out) {
  if (addr < base) {
    return false;
  }
  const uint64_t off = addr - base;
  if (off >= static_cast<uint64_t>(buf.size())) {
    return false;
  }
  std::string s;
  for (std::size_t i = static_cast<std::size_t>(off); i < buf.size(); ++i) {
    const char c = static_cast<char>(buf[i]);
    if (c == '\0') {
      out = s;
      return true;
    }
    s.push_back(c);
    if (s.size() > 4096) {
      return false;
    }
  }
  return false;
}

bool all_zero(const std::vector<uint8_t>& buf, uint64_t base, uint64_t addr,
              uint64_t len) {
  if (addr < base || len > static_cast<uint64_t>(buf.size())) {
    return false;
  }
  const uint64_t off = addr - base;
  if (off > static_cast<uint64_t>(buf.size()) - len) {
    return false;
  }
  for (uint64_t i = 0; i < len; ++i) {
    if (buf[static_cast<std::size_t>(off + i)] != 0) {
      return false;
    }
  }
  return true;
}

struct SegSpec {
  std::string name;
  uint64_t vmaddr = 0;
  uint64_t vmsize = 0;
  uint64_t fileoff = 0;
  uint64_t filesize = 0;
  uint32_t maxprot = 0;
  uint32_t initprot = 0;
  uint32_t nsects = 0;
};

struct MachOSpec {
  uint32_t magic = kMachMagic64;
  uint32_t cputype = kCpuTypeX86_64;
  uint32_t cpusubtype = kCpuSubtypeAll;
  uint32_t filetype = kMhExecute;
  uint32_t hdr_flags = 0;
  uint32_t reserved = 0;
  std::vector<SegSpec> segs;
  bool unixthread = true;
  uint32_t unixthread_copies = 1;
  uint32_t thread_flavor = 4;
  uint32_t thread_count = 42;
  uint64_t rip = 0x100000f00ull;
  bool dylinker = false;
  bool dylib = false;
  uint64_t backing_size = 0x6000;
};

MachOSpec valid_exec_spec() {
  MachOSpec s;
  s.segs = {
      {"__PAGEZERO", 0, 0x100000000ull, 0, 0, 0, 0, 0},
      {"__TEXT", 0x100000000ull, 0x4000, 0, 0x1000, kProtRx, kProtRx, 0},
      {"__DATA", 0x100004000ull, 0x4000, 0x4000, 0x2000, kProtRw, kProtRw, 0},
  };
  s.rip = 0x100000f00ull;
  s.backing_size = 0x6000;
  return s;
}

MachOSpec no_zero_fill_spec() {
  MachOSpec s;
  s.segs = {
      {"__TEXT", 0x100000000ull, 0x4000, 0, 0x4000, kProtRx, kProtRx, 0},
  };
  s.rip = 0x100000100ull;
  s.backing_size = 0x4000;
  return s;
}

std::vector<uint8_t> build_macho(const MachOSpec& spec) {
  std::vector<uint8_t> cmds;

  for (const SegSpec& seg : spec.segs) {
    const std::size_t start = cmds.size();
    const std::size_t size =
        72u + static_cast<std::size_t>(seg.nsects) * 80u;
    cmds.resize(start + size, 0);
    put_u32(cmds, start + 0, kLcSegment64);
    put_u32(cmds, start + 4, static_cast<uint32_t>(size));
    const std::size_t n = std::min<std::size_t>(seg.name.size(), 15);
    std::memcpy(&cmds[start + 8], seg.name.data(), n);
    put_u64(cmds, start + 24, seg.vmaddr);
    put_u64(cmds, start + 32, seg.vmsize);
    put_u64(cmds, start + 40, seg.fileoff);
    put_u64(cmds, start + 48, seg.filesize);
    put_u32(cmds, start + 56, seg.maxprot);
    put_u32(cmds, start + 60, seg.initprot);
    put_u32(cmds, start + 64, seg.nsects);
    put_u32(cmds, start + 68, 0);
  }

  uint32_t ncmds = static_cast<uint32_t>(spec.segs.size());
  if (spec.unixthread) {
    for (uint32_t copy = 0; copy < spec.unixthread_copies; ++copy) {
      const std::size_t start = cmds.size();
      cmds.resize(start + 184, 0);
      put_u32(cmds, start + 0, kLcUnixThread);
      put_u32(cmds, start + 4, 184);
      put_u32(cmds, start + 8, spec.thread_flavor);
      put_u32(cmds, start + 12, spec.thread_count);
      for (uint32_t w = 0; w < 21; ++w) {
        put_u64(cmds, start + 16 + w * 8,
                0x1000000000000000ull + static_cast<uint64_t>(w));
      }
      put_u64(cmds, start + 16 + 16 * 8, spec.rip);
      ++ncmds;
    }
  }
  if (spec.dylinker) {
    const std::size_t start = cmds.size();
    cmds.resize(start + 32, 0);
    put_u32(cmds, start + 0, kLcLoadDylinker);
    put_u32(cmds, start + 4, 32);
    put_u32(cmds, start + 8, 12);
    const char* name = "/usr/lib/dyld";
    std::memcpy(&cmds[start + 12], name, std::strlen(name));
    ++ncmds;
  }
  if (spec.dylib) {
    const std::size_t start = cmds.size();
    cmds.resize(start + 40, 0);
    put_u32(cmds, start + 0, kLcLoadDylib);
    put_u32(cmds, start + 4, 40);
    put_u32(cmds, start + 8, 24);
    const char* name = "libx.dylib";
    std::memcpy(&cmds[start + 24], name, std::strlen(name));
    ++ncmds;
  }

  std::size_t size = static_cast<std::size_t>(spec.backing_size);
  if (size < 32 + cmds.size()) {
    size = 32 + cmds.size();
  }
  std::vector<uint8_t> out(size, 0x90);
  put_u32(out, 0, spec.magic);
  put_u32(out, 4, spec.cputype);
  put_u32(out, 8, spec.cpusubtype);
  put_u32(out, 12, spec.filetype);
  put_u32(out, 16, ncmds);
  put_u32(out, 20, static_cast<uint32_t>(cmds.size()));
  put_u32(out, 24, spec.hdr_flags);
  put_u32(out, 28, spec.reserved);
  std::memcpy(&out[32], cmds.data(), cmds.size());
  return out;
}

ImagePlan make_minimal_plan() {
  ImagePlan p{};
  p.contract_version = cider::api::kImageContractVersion;
  p.arch_slice = ArchSlice::x86_64;
  p.flags = cider::api::kImagePlanFlagStatic | cider::api::kImagePlanFlagHasZeroFill;
  p.segment_count = 1;
  ImageSegment& s = p.segments[0];
  s.contract_version = cider::api::kImageContractVersion;
  s.flags = cider::api::kSegmentFlagZeroFill | cider::api::kSegmentFlagReadOnly |
            cider::api::kSegmentFlagExecutable;
  s.initial_protection = MemoryProtection::read | MemoryProtection::execute;
  s.maximum_protection = MemoryProtection::read | MemoryProtection::execute;
  s.segment_index = 0;
  s.vm_addr = 0x100000000ull;
  s.vmsize = 0x4000ull;
  s.file_offset = 0;
  s.file_size = 0x1000ull;
  p.entry_rip = 0x100000f00ull;
  return p;
}

ImageStack make_valid_stack_fields() {
  ImageStack st{};
  st.contract_version = cider::api::kImageContractVersion;
  st.flags = cider::api::kStackFlagGuardBelow | cider::api::kStackFlagZeroFill;
  st.base = 0x7fff00000000ull;
  st.size = 0x400000ull;
  st.guard_size = 0x1000ull;
  st.initial_rsp = st.base + st.size - 0x1000ull;
  return st;
}

StackSpec valid_stack_spec() {
  StackSpec s;
  s.base = 0x7fff00000000ull;
  s.size = 0x100000ull;
  s.guard_size = 0x1000ull;
  return s;
}

// ---------------------------------------------------------------------------

void test_valid_static_parse() {
  auto spec = valid_exec_spec();
  auto bytes = build_macho(spec);
  ImagePlan plan{};
  ImageError err{};
  CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err), ImageStatus::ok);
  CHECK(err.status == ImageStatus::ok);
  CHECK(plan.contract_version == cider::api::kImageContractVersion);
  CHECK(plan.arch_slice == ArchSlice::x86_64);
  CHECK(plan.flags ==
        (cider::api::kImagePlanFlagStatic | cider::api::kImagePlanFlagHasZeroFill));
  CHECK(plan.segment_count == 3);
  CHECK(plan.cache_dependency_count == 0);
  CHECK(plan.entry_rip == spec.rip);

  const ImageSegment& s0 = plan.segments[0];
  CHECK(s0.contract_version == cider::api::kImageContractVersion);
  CHECK(s0.segment_index == 0);
  CHECK(s0.vm_addr == 0);
  CHECK(s0.vmsize == 0x100000000ull);
  CHECK(s0.file_offset == 0);
  CHECK(s0.file_size == 0);
  CHECK(s0.initial_protection == MemoryProtection::none);
  CHECK(s0.maximum_protection == MemoryProtection::none);
  CHECK(s0.flags == cider::api::kSegmentFlagZeroFill);

  const ImageSegment& s1 = plan.segments[1];
  CHECK(s1.segment_index == 1);
  CHECK(s1.vm_addr == 0x100000000ull);
  CHECK(s1.vmsize == 0x4000ull);
  CHECK(s1.file_offset == 0);
  CHECK(s1.file_size == 0x1000ull);
  CHECK(s1.initial_protection == (MemoryProtection::read | MemoryProtection::execute));
  CHECK(s1.maximum_protection == (MemoryProtection::read | MemoryProtection::execute));
  CHECK(s1.flags == (cider::api::kSegmentFlagZeroFill |
                     cider::api::kSegmentFlagReadOnly |
                     cider::api::kSegmentFlagExecutable));

  const ImageSegment& s2 = plan.segments[2];
  CHECK(s2.segment_index == 2);
  CHECK(s2.vm_addr == 0x100004000ull);
  CHECK(s2.vmsize == 0x4000ull);
  CHECK(s2.file_offset == 0x4000ull);
  CHECK(s2.file_size == 0x2000ull);
  CHECK(s2.initial_protection == (MemoryProtection::read | MemoryProtection::write));
  CHECK(s2.maximum_protection == (MemoryProtection::read | MemoryProtection::write));
  CHECK(s2.flags == cider::api::kSegmentFlagZeroFill);

  CHECK_STATUS(validate_image_plan(plan, &err), ImageStatus::ok);
  CHECK(err.status == ImageStatus::ok);

  // PIE header flag maps to kImagePlanFlagPie.
  MachOSpec pie = valid_exec_spec();
  pie.hdr_flags = kMhPie;
  auto pie_bytes = build_macho(pie);
  ImagePlan pie_plan{};
  CHECK_STATUS(parse_macho(pie_bytes.data(), pie_bytes.size(), pie_plan, &err),
               ImageStatus::ok);
  CHECK((pie_plan.flags & cider::api::kImagePlanFlagPie) != 0);

  // x86_64h slice selection and capability bits in cpusubtype.
  MachOSpec h = valid_exec_spec();
  h.cpusubtype = 0x80000008u;  // CPU_SUBTYPE_X86_64_H | capability bits
  auto h_bytes = build_macho(h);
  ImagePlan h_plan{};
  CHECK_STATUS(parse_macho(h_bytes.data(), h_bytes.size(), h_plan, &err),
               ImageStatus::ok);
  CHECK(h_plan.arch_slice == ArchSlice::x86_64h);

  MachOSpec all_cap = valid_exec_spec();
  all_cap.cpusubtype = 0x80000003u;
  auto ac_bytes = build_macho(all_cap);
  ImagePlan ac_plan{};
  CHECK_STATUS(parse_macho(ac_bytes.data(), ac_bytes.size(), ac_plan, &err),
               ImageStatus::ok);
  CHECK(ac_plan.arch_slice == ArchSlice::x86_64);

  // LC_UNIXTHREAD rip offset is the 17th uint64 register slot.
  MachOSpec rip_spec = valid_exec_spec();
  rip_spec.rip = 0x100000abcull;
  auto rip_bytes = build_macho(rip_spec);
  ImagePlan rip_plan{};
  CHECK_STATUS(parse_macho(rip_bytes.data(), rip_bytes.size(), rip_plan, &err),
               ImageStatus::ok);
  CHECK(rip_plan.entry_rip == 0x100000abcull);
}

void test_build_image_plan_and_stack() {
  auto spec = valid_exec_spec();
  auto bytes = build_macho(spec);
  const uint64_t base = 0x7fff00000000ull;
  const uint64_t size = 0x400000ull;
  std::vector<uint8_t> stack_buf(static_cast<std::size_t>(size), 0xAA);
  const char* argv[] = {"hello", "alpha", "beta gamma"};
  const char* envp[] = {"PATH=/bin", "LANG=C"};
  const char* apple[] = {"executable_path=/bin/hello", "ptr_munge=0x1234",
                         "main_stack=0x1,0x2,0x3,0x4"};

  StackSpec stack_spec;
  stack_spec.base = base;
  stack_spec.size = size;
  stack_spec.guard_size = 0x1000;
  stack_spec.argc = 3;
  stack_spec.argv = argv;
  stack_spec.envc = 2;
  stack_spec.envp = envp;
  stack_spec.apple_count = 3;
  stack_spec.apple = apple;

  BuildOptions options;
  options.stack = stack_spec;
  options.stack_backing = stack_buf.data();
  options.stack_backing_size = stack_buf.size();

  ImagePlan plan{};
  ImageError err{};
  CHECK_STATUS(build_image_plan(bytes.data(), bytes.size(), options, plan, &err),
               ImageStatus::ok);
  CHECK(err.status == ImageStatus::ok);
  CHECK(plan.stack.contract_version == cider::api::kImageContractVersion);
  CHECK(plan.stack.flags ==
        (cider::api::kStackFlagGuardBelow | cider::api::kStackFlagZeroFill));
  CHECK(plan.stack.base == base);
  CHECK(plan.stack.size == size);
  CHECK(plan.stack.guard_size == 0x1000);
  CHECK(plan.stack.reserved0 == 0);
  const uint64_t rsp = plan.stack.initial_rsp;
  CHECK((rsp & 15ull) == 0);
  CHECK(rsp >= base + 128);
  CHECK(rsp < base + size);

  const uint64_t words = 1 + 3 + 1 + 2 + 1 + 3 + 1;
  CHECK(rsp + words * 8 <= base + size);
  uint64_t slot = rsp;
  CHECK(load_word(stack_buf, base, slot) == 3);
  slot += 8;
  std::string text;
  for (const char* expected : argv) {
    const uint64_t p = load_word(stack_buf, base, slot);
    CHECK(p >= base && p < base + size);
    CHECK(read_cstr(stack_buf, base, p, text));
    CHECK(text == expected);
    slot += 8;
  }
  CHECK(load_word(stack_buf, base, slot) == 0);
  slot += 8;
  for (const char* expected : envp) {
    const uint64_t p = load_word(stack_buf, base, slot);
    CHECK(p >= base && p < base + size);
    CHECK(read_cstr(stack_buf, base, p, text));
    CHECK(text == expected);
    slot += 8;
  }
  CHECK(load_word(stack_buf, base, slot) == 0);
  slot += 8;
  for (const char* expected : apple) {
    const uint64_t p = load_word(stack_buf, base, slot);
    CHECK(p >= base && p < base + size);
    CHECK(read_cstr(stack_buf, base, p, text));
    CHECK(text == expected);
    slot += 8;
  }
  CHECK(load_word(stack_buf, base, slot) == 0);
  slot += 8;

  // Red zone below rsp and the entire region below the pointer table are zero
  // (the prefilled 0xAA pattern must have been cleared).
  CHECK(all_zero(stack_buf, base, rsp - 128, 128));
  CHECK(all_zero(stack_buf, base, base, rsp - base));
  CHECK_STATUS(validate_image_plan(plan, &err), ImageStatus::ok);
}

void test_zero_count_stack_and_alignment() {
  const uint64_t base = 0x100000000ull;
  const uint64_t size = 0x10000ull;
  std::vector<uint8_t> buf(static_cast<std::size_t>(size), 0x33);
  StackSpec spec;
  spec.base = base;
  spec.size = size;
  spec.guard_size = 0x1000;
  ImageStack st{};
  ImageError err{};
  CHECK_STATUS(build_initial_stack(spec, buf.data(), buf.size(), st, &err),
               ImageStatus::ok);
  CHECK(err.status == ImageStatus::ok);
  CHECK(st.contract_version == cider::api::kImageContractVersion);
  CHECK(st.flags == (cider::api::kStackFlagGuardBelow | cider::api::kStackFlagZeroFill));
  CHECK(st.base == base);
  CHECK(st.size == size);
  CHECK(st.guard_size == 0x1000);
  CHECK(st.reserved0 == 0);
  CHECK((st.initial_rsp & 15ull) == 0);
  CHECK(st.initial_rsp >= base + 128);
  CHECK(st.initial_rsp < base + size);
  CHECK(load_word(buf, base, st.initial_rsp) == 0);
  CHECK(load_word(buf, base, st.initial_rsp + 8) == 0);
  CHECK(load_word(buf, base, st.initial_rsp + 16) == 0);
  CHECK(load_word(buf, base, st.initial_rsp + 24) == 0);
  CHECK(st.initial_rsp + 32 <= base + size);
  // Zero counts produce an all-zero stack image.
  bool all_bytes_zero = true;
  for (uint8_t b : buf) {
    if (b != 0) {
      all_bytes_zero = false;
      break;
    }
  }
  CHECK(all_bytes_zero);

  // Vary argument counts and string lengths; initial_rsp stays 16-byte aligned
  // and the full argc/argv/envp/apple layout stays consistent.
  for (int argc = 0; argc <= 5; ++argc) {
    std::vector<std::string> owned_args;
    for (int i = 0; i < argc; ++i) {
      owned_args.push_back(std::string(static_cast<std::size_t>(i + 1), 'a' + i));
    }
    std::vector<const char*> arg_ptrs;
    arg_ptrs.reserve(owned_args.size());
    for (const std::string& arg : owned_args) {
      arg_ptrs.push_back(arg.c_str());
    }
    const char* env[] = {"E=1", "LONG_ENVIRONMENT_VARIABLE=xyzzy"};
    const char* apple[] = {"executable_path=/x"};
    std::vector<uint8_t> b2(static_cast<std::size_t>(size), 0x77);
    StackSpec s2;
    s2.base = base;
    s2.size = size;
    s2.guard_size = 0x1000;
    s2.argc = static_cast<uint32_t>(argc);
    s2.argv = arg_ptrs.empty() ? nullptr : arg_ptrs.data();
    s2.envc = 2;
    s2.envp = env;
    s2.apple_count = 1;
    s2.apple = apple;
    ImageStack st2{};
    CHECK_STATUS(build_initial_stack(s2, b2.data(), b2.size(), st2, &err),
                 ImageStatus::ok);
    CHECK((st2.initial_rsp & 15ull) == 0);
    CHECK(st2.initial_rsp >= base + 128);
    CHECK(load_word(b2, base, st2.initial_rsp) == static_cast<uint64_t>(argc));
    std::string text;
    for (int i = 0; i < argc; ++i) {
      const uint64_t p = load_word(b2, base, st2.initial_rsp + 8 + i * 8);
      CHECK(read_cstr(b2, base, p, text));
      CHECK(text == owned_args[static_cast<std::size_t>(i)]);
    }
    CHECK(load_word(b2, base, st2.initial_rsp + 8 + argc * 8) == 0);
    CHECK(all_zero(b2, base, st2.initial_rsp - 128, 128));
  }
}

void test_truncated_inputs() {
  auto spec = valid_exec_spec();
  auto bytes = build_macho(spec);
  ImagePlan plan{};
  ImageError err{};

  CHECK_STATUS(parse_macho(nullptr, 0, plan, &err), ImageStatus::invalid_argument);
  CHECK_STATUS(parse_macho(nullptr, bytes.size(), plan, &err),
               ImageStatus::invalid_argument);
  CHECK_STATUS(parse_macho(bytes.data(), 0, plan, &err), ImageStatus::truncated);
  CHECK_STATUS(parse_macho(bytes.data(), 3, plan, &err), ImageStatus::truncated);

  auto short_header = bytes;
  short_header.resize(20);
  CHECK_STATUS(parse_macho(short_header.data(), short_header.size(), plan, &err),
               ImageStatus::truncated);
  auto short_header2 = bytes;
  short_header2.resize(31);
  CHECK_STATUS(parse_macho(short_header2.data(), short_header2.size(), plan, &err),
               ImageStatus::truncated);

  // Header commands table extends beyond the buffer.
  auto short_cmds = bytes;
  short_cmds.resize(64);
  CHECK_STATUS(parse_macho(short_cmds.data(), short_cmds.size(), plan, &err),
               ImageStatus::truncated);

  // sizeofcmds claims to cover nearly 4 GiB.
  auto huge_sizeofcmds = bytes;
  patch_u32(huge_sizeofcmds, 20, 0xffffffffu);
  CHECK_STATUS(parse_macho(huge_sizeofcmds.data(), huge_sizeofcmds.size(), plan, &err),
               ImageStatus::truncated);

  // ncmds inconsistent with sizeofcmds.
  auto huge_ncmds = bytes;
  patch_u32(huge_ncmds, 16, 1000u);
  CHECK_STATUS(parse_macho(huge_ncmds.data(), huge_ncmds.size(), plan, &err),
               ImageStatus::invalid_argument);

  // First command cmdsize malformed.
  auto bad_cmdsize0 = bytes;
  patch_u32(bad_cmdsize0, 32 + 4, 0u);
  CHECK_STATUS(parse_macho(bad_cmdsize0.data(), bad_cmdsize0.size(), plan, &err),
               ImageStatus::invalid_argument);

  auto bad_cmdsize_unaligned = bytes;
  patch_u32(bad_cmdsize_unaligned, 32 + 4, 12u);
  CHECK_STATUS(parse_macho(bad_cmdsize_unaligned.data(), bad_cmdsize_unaligned.size(),
                           plan, &err),
               ImageStatus::invalid_argument);

  auto bad_cmdsize_small = bytes;
  patch_u32(bad_cmdsize_small, 32 + 4, 8u);
  CHECK_STATUS(parse_macho(bad_cmdsize_small.data(), bad_cmdsize_small.size(), plan,
                           &err),
               ImageStatus::invalid_argument);

  auto bounding_cmdsize = bytes;
  patch_u32(bounding_cmdsize, 32 + 4, 0x1000u);
  CHECK_STATUS(parse_macho(bounding_cmdsize.data(), bounding_cmdsize.size(), plan,
                           &err),
               ImageStatus::truncated);

  // Segment nsects larger than cmdsize permits.
  auto bad_nsects = bytes;
  patch_u32(bad_nsects, 32 + 64, 1000u);
  CHECK_STATUS(parse_macho(bad_nsects.data(), bad_nsects.size(), plan, &err),
               ImageStatus::invalid_argument);

  // LC_UNIXTHREAD command truncated below x86_THREAD_STATE64 size.
  // Default commands: 3 * 72 = 216; unixthread starts at 32 + 216 = 248.
  auto short_thread = bytes;
  patch_u32(short_thread, 248 + 4, 176u);
  CHECK_STATUS(parse_macho(short_thread.data(), short_thread.size(), plan, &err),
               ImageStatus::invalid_argument);

  auto tiny_thread = bytes;
  patch_u32(tiny_thread, 248 + 4, 16u);
  CHECK_STATUS(parse_macho(tiny_thread.data(), tiny_thread.size(), plan, &err),
               ImageStatus::invalid_argument);

  // Segment __DATA file range extends past an actually truncated file.
  auto short_file = bytes;
  short_file.resize(0x5000);
  CHECK_STATUS(parse_macho(short_file.data(), short_file.size(), plan, &err),
               ImageStatus::bounds_violation);
}

void test_bounds_overflow_and_limits() {
  ImagePlan plan{};
  ImageError err{};

  // fileoff beyond buffer.
  {
    auto spec = valid_exec_spec();
    spec.segs[1].fileoff = 0x7000;
    auto bytes = build_macho(spec);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::bounds_violation);
  }
  // fileoff + filesize overflow / wrap.
  {
    auto spec = valid_exec_spec();
    spec.segs[1].fileoff = 0xfffffffffffff000ull;
    spec.segs[1].filesize = 0x2000;
    auto bytes = build_macho(spec);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::bounds_violation);
  }
  // filesize enormous.
  {
    auto spec = valid_exec_spec();
    spec.segs[1].fileoff = 0;
    spec.segs[1].filesize = 0xffffffffffffffffull;
    auto bytes = build_macho(spec);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::bounds_violation);
  }
  // vmaddr + vmsize overflow.
  {
    auto spec = valid_exec_spec();
    spec.segs[0].vmaddr = 0xffffffffffff0000ull;
    spec.segs[0].vmsize = 0x20000;
    auto bytes = build_macho(spec);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::bounds_violation);
  }
  // Segment count limit: 64 accepted, 65 rejected.
  {
    MachOSpec s;
    s.rip = 0x100000000ull;
    for (int i = 0; i < 64; ++i) {
      s.segs.push_back({"S" + std::to_string(i), 0x100000000ull + i * 0x1000ull,
                        0x1000, 0, 0, kProtRx, kProtRx, 0});
    }
    s.backing_size = 0x8000;
    auto bytes = build_macho(s);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::ok);
    CHECK(plan.segment_count == 64);
    CHECK_STATUS(validate_image_plan(plan, &err), ImageStatus::ok);

    s.segs.push_back({"S64", 0x100000000ull + 64 * 0x1000ull, 0x1000, 0, 0,
                      kProtRx, kProtRx, 0});
    auto bytes65 = build_macho(s);
    CHECK_STATUS(parse_macho(bytes65.data(), bytes65.size(), plan, &err),
                 ImageStatus::too_many_segments);
  }
}

void test_zero_fill_validation() {
  ImageError err{};

  // A no-zero-fill image (file_size == vmsize on every segment).
  {
    auto spec = no_zero_fill_spec();
    CHECK(spec.segs[0].filesize == spec.segs[0].vmsize);
    auto bytes = build_macho(spec);
    ImagePlan plan{};
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::ok);
    CHECK(plan.flags == cider::api::kImagePlanFlagStatic);
    CHECK(plan.flags == (cider::api::kImagePlanFlagStatic &
                         ~cider::api::kImagePlanFlagHasZeroFill));
    CHECK(plan.segments[0].flags ==
          (cider::api::kSegmentFlagReadOnly | cider::api::kSegmentFlagExecutable));
    CHECK_STATUS(validate_image_plan(plan, &err), ImageStatus::ok);
  }

  // filesize > vmsize is invalid zero-fill geometry.
  {
    auto spec = no_zero_fill_spec();
    spec.segs[0].vmsize = 0x1000;
    spec.segs[0].filesize = 0x2000;
    spec.rip = 0x100000100ull;
    spec.backing_size = 0x3000;
    auto bytes = build_macho(spec);
    ImagePlan plan{};
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::ok);
    CHECK_STATUS(validate_image_plan(plan, &err), ImageStatus::invalid_zero_fill);

    StackSpec ss = valid_stack_spec();
    std::vector<uint8_t> buf(static_cast<std::size_t>(ss.size), 0);
    BuildOptions opts;
    opts.stack = ss;
    opts.stack_backing = buf.data();
    opts.stack_backing_size = buf.size();
    ImagePlan built{};
    CHECK_STATUS(build_image_plan(bytes.data(), bytes.size(), opts, built, &err),
                 ImageStatus::invalid_zero_fill);
  }

  // Segment zero-fill bit must accurately reflect vmsize > filesize.
  {
    auto spec = valid_exec_spec();
    auto bytes = build_macho(spec);
    ImagePlan plan{};
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::ok);
    plan.segments[1].flags &= ~cider::api::kSegmentFlagZeroFill;
    CHECK_STATUS(validate_image_plan(plan, &err), ImageStatus::invalid_zero_fill);

    ImagePlan plan2{};
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan2, &err),
                 ImageStatus::ok);
    plan2.segments[1].file_size = plan2.segments[1].vmsize;
    // Now the tail is gone but the parsed zero-fill flag remains set.
    CHECK_STATUS(validate_image_plan(plan2, &err), ImageStatus::invalid_zero_fill);
  }
  {
    auto spec = no_zero_fill_spec();
    auto bytes = build_macho(spec);
    ImagePlan plan{};
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::ok);
    plan.segments[0].flags |= cider::api::kSegmentFlagZeroFill;
    CHECK_STATUS(validate_image_plan(plan, &err), ImageStatus::invalid_zero_fill);
  }

  // Derived plan-level zero-fill flag is canonicalized from segments.
  {
    auto spec = valid_exec_spec();
    auto bytes = build_macho(spec);
    ImagePlan plan{};
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::ok);
    plan.flags &= ~cider::api::kImagePlanFlagHasZeroFill;
    CHECK_STATUS(validate_image_plan(plan, &err), ImageStatus::ok);
    CHECK((plan.flags & cider::api::kImagePlanFlagHasZeroFill) != 0);

    auto spec2 = no_zero_fill_spec();
    auto bytes2 = build_macho(spec2);
    ImagePlan plan2{};
    CHECK_STATUS(parse_macho(bytes2.data(), bytes2.size(), plan2, &err),
                 ImageStatus::ok);
    plan2.flags |= cider::api::kImagePlanFlagHasZeroFill;
    CHECK_STATUS(validate_image_plan(plan2, &err), ImageStatus::ok);
    CHECK((plan2.flags & cider::api::kImagePlanFlagHasZeroFill) == 0);
  }
}

void test_wrong_arch_and_format() {
  ImagePlan plan{};
  ImageError err{};

  auto expect_parse = [&](const MachOSpec& spec, ImageStatus expected) {
    auto bytes = build_macho(spec);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err), expected);
    CHECK(err.status == expected);
  };

  {
    MachOSpec s = valid_exec_spec();
    s.cputype = kCpuTypeArm64;
    expect_parse(s, ImageStatus::unsupported_arch);
  }
  {
    MachOSpec s = valid_exec_spec();
    s.cputype = 7;  // CPU_TYPE_I386
    expect_parse(s, ImageStatus::unsupported_arch);
  }
  {
    MachOSpec s = valid_exec_spec();
    s.cpusubtype = 0x123u;
    expect_parse(s, ImageStatus::unsupported_arch);
  }
  {
    MachOSpec s = valid_exec_spec();
    s.magic = 0x12345678u;
    expect_parse(s, ImageStatus::unsupported_arch);
  }
  {
    MachOSpec s = valid_exec_spec();
    s.magic = kMachCigam64;
    expect_parse(s, ImageStatus::unsupported_arch);
  }
  {
    MachOSpec s = valid_exec_spec();
    s.magic = kFatMagicLe;
    expect_parse(s, ImageStatus::unsupported_slice);
  }
  {
    MachOSpec s = valid_exec_spec();
    s.magic = kFatCigamLe;
    expect_parse(s, ImageStatus::unsupported_slice);
  }
  {
    MachOSpec s = valid_exec_spec();
    s.filetype = 6;  // MH_DYLIB
    expect_parse(s, ImageStatus::unsupported_slice);
  }
  {
    MachOSpec s = valid_exec_spec();
    s.filetype = 1;  // MH_OBJECT
    expect_parse(s, ImageStatus::unsupported_slice);
  }
  {
    MachOSpec s = valid_exec_spec();
    s.dylinker = true;
    expect_parse(s, ImageStatus::unsupported_interpreter);
    CHECK(err.command == kLcLoadDylinker);
  }
  {
    MachOSpec s = valid_exec_spec();
    s.dylib = true;
    expect_parse(s, ImageStatus::unsupported_interpreter);
    CHECK(err.command == kLcLoadDylib);
  }
}

void test_entry_validation() {
  ImagePlan plan{};
  ImageError err{};

  auto check_rip = [&](uint64_t rip, ImageStatus expected) {
    auto s = valid_exec_spec();
    s.rip = rip;
    auto bytes = build_macho(s);
    ImageStatus st = parse_macho(bytes.data(), bytes.size(), plan, &err);
    if (st == ImageStatus::ok) {
      st = validate_image_plan(plan, &err);
    }
    CHECK_STATUS(st, expected);
  };

  // Valid entry positions in executable __TEXT [0x100000000, 0x100004000).
  check_rip(0x100000000ull, ImageStatus::ok);
  check_rip(0x100000f00ull, ImageStatus::ok);
  check_rip(0x100003fffull, ImageStatus::ok);

  // Non-executable entry positions: __PAGEZERO, __DATA, outside, boundaries.
  check_rip(0x100ull, ImageStatus::non_executable_entry);
  check_rip(0x100004000ull, ImageStatus::non_executable_entry);
  check_rip(0x100007fffull, ImageStatus::non_executable_entry);
  check_rip(0x100008000ull, ImageStatus::non_executable_entry);
  check_rip(0x200000000ull, ImageStatus::non_executable_entry);
  // Last byte of __TEXT is executable, one past it enters __DATA (non-exec).
  check_rip(0x100004000ull, ImageStatus::non_executable_entry);
  // rip == 0 with LC_UNIXTHREAD present: no valid entry.
  check_rip(0ull, ImageStatus::no_entry);

  // Missing LC_UNIXTHREAD.
  {
    auto s = valid_exec_spec();
    s.unixthread = false;
    auto bytes = build_macho(s);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::no_entry);
  }
  // Wrong thread state flavor / count.
  {
    auto s = valid_exec_spec();
    s.thread_flavor = 6;
    auto bytes = build_macho(s);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    auto s = valid_exec_spec();
    s.thread_flavor = 0;
    auto bytes = build_macho(s);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    auto s = valid_exec_spec();
    s.thread_count = 41;
    auto bytes = build_macho(s);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    auto s = valid_exec_spec();
    s.thread_count = 43;
    auto bytes = build_macho(s);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::invalid_argument);
  }
  // Duplicate LC_UNIXTHREAD.
  {
    auto s = valid_exec_spec();
    s.unixthread_copies = 2;
    auto bytes = build_macho(s);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::invalid_argument);
  }
  // Segment maxprot executable but initprot not executable: entry rejected.
  {
    auto s = valid_exec_spec();
    s.segs[1].maxprot = kProtRx;
    s.segs[1].initprot = kProtRead;
    auto bytes = build_macho(s);
    CHECK_STATUS(parse_macho(bytes.data(), bytes.size(), plan, &err),
                 ImageStatus::ok);
    CHECK_STATUS(validate_image_plan(plan, &err), ImageStatus::non_executable_entry);
  }
  // Missing entry through build_image_plan too.
  {
    auto s = valid_exec_spec();
    s.rip = 0x100004100ull;  // __DATA
    auto bytes = build_macho(s);
    StackSpec ss = valid_stack_spec();
    std::vector<uint8_t> buf(static_cast<std::size_t>(ss.size), 0);
    BuildOptions opts;
    opts.stack = ss;
    opts.stack_backing = buf.data();
    opts.stack_backing_size = buf.size();
    ImagePlan built{};
    CHECK_STATUS(build_image_plan(bytes.data(), bytes.size(), opts, built, &err),
                 ImageStatus::non_executable_entry);
  }
}

void test_plan_validation_direct() {
  ImageError err{};

  {
    ImagePlan p = make_minimal_plan();
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::ok);
  }
  // Derived executable/readonly bits and segment index canonicalized.
  {
    ImagePlan p = make_minimal_plan();
    p.segments[0].flags = cider::api::kSegmentFlagZeroFill;
    p.segments[0].segment_index = 7;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::ok);
    CHECK((p.segments[0].flags & cider::api::kSegmentFlagExecutable) != 0);
    CHECK((p.segments[0].flags & cider::api::kSegmentFlagReadOnly) != 0);
    CHECK(p.segments[0].segment_index == 0);
  }
  // Overlapping segments rejected; adjacent half-open segments accepted.
  {
    ImagePlan p = make_minimal_plan();
    p.segment_count = 2;
    ImageSegment& s1 = p.segments[1];
    s1.contract_version = cider::api::kImageContractVersion;
    s1.vm_addr = 0x100003000ull;
    s1.vmsize = 0x4000ull;
    s1.file_offset = 0;
    s1.file_size = 0;
    s1.initial_protection = MemoryProtection::read | MemoryProtection::write;
    s1.maximum_protection = MemoryProtection::read | MemoryProtection::write;
    s1.flags = cider::api::kSegmentFlagZeroFill;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::segment_overlap);

    p.segments[1].vm_addr = 0x100004000ull;  // starts exactly at __TEXT end
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::ok);
  }
  // Misaligned segment address / size / file offset.
  {
    ImagePlan p = make_minimal_plan();
    p.segments[0].vm_addr = 0x100000001ull;
    p.entry_rip = 0x100000f00ull;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::misaligned_segment);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.segments[0].vmsize = 0x4001ull;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::misaligned_segment);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.segments[0].file_offset = 0x123ull;
    p.segments[0].file_size = 0x100ull;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::misaligned_segment);
  }
  {
    // Zero file_size does not require page-aligned file_offset.
    ImagePlan p = make_minimal_plan();
    p.segments[0].file_offset = 0x123ull;
    p.segments[0].file_size = 0;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::ok);
  }
  // vm address + size overflow.
  {
    ImagePlan p = make_minimal_plan();
    p.segments[0].vm_addr = 0xffffffffffff0000ull;
    p.segments[0].vmsize = 0x20000ull;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::bounds_violation);
  }
  // Protection validation.
  {
    ImagePlan p = make_minimal_plan();
    p.segments[0].initial_protection = static_cast<MemoryProtection>(8);
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::invalid_argument);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.segments[0].initial_protection =
        static_cast<MemoryProtection>(kProtRead | kProtWrite);
    p.segments[0].maximum_protection = MemoryProtection::read;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::invalid_argument);
  }
  // Contract/arch/count/version rejection.
  {
    ImagePlan p = make_minimal_plan();
    p.contract_version = 99;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::invalid_argument);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.arch_slice = ArchSlice::arm64;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::unsupported_arch);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.arch_slice = ArchSlice::unknown;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::unsupported_arch);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.arch_slice = ArchSlice::x86_64h;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::ok);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.segment_count = 65;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::too_many_segments);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.cache_dependency_count = 33;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::invalid_argument);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.segments[0].contract_version = 2;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::invalid_argument);
  }
  // Entry checks.
  {
    ImagePlan p = make_minimal_plan();
    p.entry_rip = 0;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::no_entry);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.entry_rip = 0x100004000ull;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::non_executable_entry);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.segments[0].initial_protection = MemoryProtection::read;
    p.segments[0].maximum_protection = MemoryProtection::read;
    p.segments[0].flags = cider::api::kSegmentFlagZeroFill |
                          cider::api::kSegmentFlagReadOnly;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::non_executable_entry);
  }

  // Stack validation through ImagePlan.
  {
    ImagePlan p = make_minimal_plan();
    p.stack = make_valid_stack_fields();
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::ok);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.stack = make_valid_stack_fields();
    p.stack.initial_rsp += 8;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::stack_invalid);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.stack = make_valid_stack_fields();
    p.stack.initial_rsp = p.stack.base + 64;  // <128 bytes for red zone
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::stack_invalid);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.stack = make_valid_stack_fields();
    p.stack.initial_rsp = p.stack.top();
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::stack_invalid);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.stack = make_valid_stack_fields();
    p.stack.initial_rsp = p.stack.top() + 16;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::stack_invalid);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.stack = make_valid_stack_fields();
    p.stack.base += 8;
    p.stack.initial_rsp += 8;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::stack_invalid);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.stack = make_valid_stack_fields();
    p.stack.size += 16;
    p.stack.initial_rsp += 16;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::stack_invalid);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.stack = make_valid_stack_fields();
    p.stack.guard_size = 0x123;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::stack_invalid);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.stack = make_valid_stack_fields();
    p.stack.base = 0x1000;
    p.stack.guard_size = 0x2000;
    p.stack.initial_rsp = p.stack.base + p.stack.size - 0x1000;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::stack_invalid);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.stack = make_valid_stack_fields();
    p.stack.base = 0xfffffffffffff000ull;
    p.stack.size = 0x2000;
    p.stack.initial_rsp = p.stack.base;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::stack_invalid);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.stack = make_valid_stack_fields();
    p.stack.contract_version = 2;
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::stack_invalid);
  }
  {
    ImagePlan p = make_minimal_plan();
    p.stack = make_valid_stack_fields();
    p.stack.flags = cider::api::kStackFlagZeroFill;  // guard flag cleared
    p.stack.guard_size = 0x1000;                     // but guard size nonzero
    CHECK_STATUS(validate_image_plan(p, &err), ImageStatus::stack_invalid);
  }
}

void test_stack_builder_edges() {
  ImageError err{};
  StackSpec spec = valid_stack_spec();
  std::vector<uint8_t> buf(static_cast<std::size_t>(spec.size), 0x55);
  ImageStack st{};

  // Null backing / short backing.
  CHECK_STATUS(build_initial_stack(spec, nullptr, buf.size(), st, &err),
               ImageStatus::stack_invalid);
  CHECK(err.status == ImageStatus::stack_invalid);
  CHECK_STATUS(build_initial_stack(spec, buf.data(), buf.size() - 1, st, &err),
               ImageStatus::stack_invalid);

  // Geometry validation.
  {
    StackSpec s = spec;
    s.base += 0x100;
    CHECK_STATUS(build_initial_stack(s, buf.data(), buf.size(), st, &err),
                 ImageStatus::stack_invalid);
  }
  {
    StackSpec s = spec;
    s.base = 0;
    CHECK_STATUS(build_initial_stack(s, buf.data(), buf.size(), st, &err),
                 ImageStatus::stack_invalid);
  }
  {
    StackSpec s = spec;
    s.size = 0;
    CHECK_STATUS(build_initial_stack(s, buf.data(), buf.size(), st, &err),
                 ImageStatus::stack_invalid);
  }
  {
    StackSpec s = spec;
    s.size = 0x1234;
    CHECK_STATUS(build_initial_stack(s, buf.data(), buf.size(), st, &err),
                 ImageStatus::stack_invalid);
  }
  {
    StackSpec s = spec;
    s.guard_size = 0x1234;
    CHECK_STATUS(build_initial_stack(s, buf.data(), buf.size(), st, &err),
                 ImageStatus::stack_invalid);
  }
  {
    StackSpec s = spec;
    s.base = 0x1000;
    s.guard_size = 0x2000;
    s.size = 0x2000;
    std::vector<uint8_t> small(0x2000);
    CHECK_STATUS(build_initial_stack(s, small.data(), small.size(), st, &err),
                 ImageStatus::stack_invalid);
  }
  {
    StackSpec s = spec;
    s.base = 0xfffffffffffff000ull;
    s.size = 0x2000;
    std::vector<uint8_t> ov(0x2000);
    CHECK_STATUS(build_initial_stack(s, ov.data(), ov.size(), st, &err),
                 ImageStatus::stack_invalid);
  }

  // Invalid string tables.
  {
    StackSpec s = spec;
    s.argc = 1;
    s.argv = nullptr;
    CHECK_STATUS(build_initial_stack(s, buf.data(), buf.size(), st, &err),
                 ImageStatus::stack_invalid);
  }
  {
    const char* bad_argv[] = {nullptr};
    StackSpec s = spec;
    s.argc = 1;
    s.argv = bad_argv;
    CHECK_STATUS(build_initial_stack(s, buf.data(), buf.size(), st, &err),
                 ImageStatus::stack_invalid);
  }
  {
    StackSpec s = spec;
    s.envc = 1;
    s.envp = nullptr;
    CHECK_STATUS(build_initial_stack(s, buf.data(), buf.size(), st, &err),
                 ImageStatus::stack_invalid);
  }
  {
    const char* bad_envp[] = {nullptr};
    StackSpec s = spec;
    s.envc = 1;
    s.envp = bad_envp;
    CHECK_STATUS(build_initial_stack(s, buf.data(), buf.size(), st, &err),
                 ImageStatus::stack_invalid);
  }
  {
    StackSpec s = spec;
    s.apple_count = 1;
    s.apple = nullptr;
    CHECK_STATUS(build_initial_stack(s, buf.data(), buf.size(), st, &err),
                 ImageStatus::stack_invalid);
  }
  {
    const char* bad_apple[] = {nullptr};
    StackSpec s = spec;
    s.apple_count = 1;
    s.apple = bad_apple;
    CHECK_STATUS(build_initial_stack(s, buf.data(), buf.size(), st, &err),
                 ImageStatus::stack_invalid);
  }

  // Tiny stack: cannot fit string + table + 128-byte red zone.
  {
    StackSpec s;
    s.base = 0x100000;
    s.size = 0x1000;
    s.guard_size = 0x1000;
    std::vector<uint8_t> tiny(0x1000, 0);
    std::string huge(5000, 'x');
    const char* argv[] = {huge.c_str()};
    s.argc = 1;
    s.argv = argv;
    CHECK_STATUS(build_initial_stack(s, tiny.data(), tiny.size(), st, &err),
                 ImageStatus::stack_invalid);

    // 3961 bytes of strings + 32-byte table leave only 96 bytes below the
    // pointer table, violating the red-zone requirement.
    std::string almost(3960, 'y');
    const char* argv2[] = {almost.c_str()};
    s.argv = argv2;
    CHECK_STATUS(build_initial_stack(s, tiny.data(), tiny.size(), st, &err),
                 ImageStatus::stack_invalid);
  }

  // Exact small stack that does fit zero arguments.
  {
    StackSpec s;
    s.base = 0x100000;
    s.size = 0x1000;
    s.guard_size = 0x1000;
    std::vector<uint8_t> tiny(0x1000, 0);
    ImageStack small_st{};
    CHECK_STATUS(build_initial_stack(s, tiny.data(), tiny.size(), small_st, &err),
                 ImageStatus::ok);
    CHECK((small_st.initial_rsp & 15ull) == 0);
    CHECK(small_st.initial_rsp >= s.base + 128);
    CHECK(small_st.initial_rsp + 32 <= s.base + s.size);
  }

  // build_image_plan propagates Mach-O and stack errors distinctly.
  {
    auto bad_macho_spec = valid_exec_spec();
    bad_macho_spec.cputype = kCpuTypeArm64;
    auto bad_macho = build_macho(bad_macho_spec);
    StackSpec s = valid_stack_spec();
    std::vector<uint8_t> stack_buf(static_cast<std::size_t>(s.size), 0);
    BuildOptions opts;
    opts.stack = s;
    opts.stack_backing = stack_buf.data();
    opts.stack_backing_size = stack_buf.size();
    ImagePlan p{};
    CHECK_STATUS(build_image_plan(bad_macho.data(), bad_macho.size(), opts, p, &err),
                 ImageStatus::unsupported_arch);

    auto good_spec = valid_exec_spec();
    auto good_macho = build_macho(good_spec);
    opts.stack.argv = nullptr;
    opts.stack.argc = 1;
    CHECK_STATUS(build_image_plan(good_macho.data(), good_macho.size(), opts, p, &err),
                 ImageStatus::stack_invalid);
  }
}

struct TestCase {
  const char* name;
  void (*fn)();
};

}  // namespace

int main() {
  const TestCase tests[] = {
      {"valid_static_parse", test_valid_static_parse},
      {"build_image_plan_and_stack", test_build_image_plan_and_stack},
      {"zero_count_stack_and_alignment", test_zero_count_stack_and_alignment},
      {"truncated_inputs", test_truncated_inputs},
      {"bounds_overflow_and_limits", test_bounds_overflow_and_limits},
      {"zero_fill_validation", test_zero_fill_validation},
      {"wrong_arch_and_format", test_wrong_arch_and_format},
      {"entry_validation", test_entry_validation},
      {"plan_validation_direct", test_plan_validation_direct},
      {"stack_builder_edges", test_stack_builder_edges},
  };

  for (const TestCase& test : tests) {
    const int before = g_failures;
    test.fn();
    if (g_failures == before) {
      std::printf("PASS %s\n", test.name);
    } else {
      std::printf("FAIL %s\n", test.name);
    }
  }
  std::printf("a5_image_test: %d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
