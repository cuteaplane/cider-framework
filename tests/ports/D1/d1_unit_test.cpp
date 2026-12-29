// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework D1 unit tests:
//   - MH_DYLINKER parsing (LC_UNIXTHREAD x86_64, LC_ID_DYLINKER, slide)
//   - main dynamic Mach-O parsing and interpreter identity mismatch detection
//   - XNU load_dylinker KernelArgs stack layout (main_mh/argc/argv/apple[])
//   - LaunchFacts contract + DarwinBridge extension dispatch hook

#include <sys/types.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "api/cpu.h"
#include "api/image.h"
#include "api/trap.h"
#include "arch/x86_64/image/dyld_bootstrap.h"
#include "arch/x86_64/image/dyld_load.h"
#include "bridge/darwin/darwin_bridge.h"
#include "bridge/darwin/guest_memory_view.h"
#include "bridge/darwin/launch_facts.h"
#include "host/linux/vm/layout.h"

#ifndef D1_FIXTURE_DIR
#error "D1_FIXTURE_DIR must be defined by CMake"
#endif

namespace {

using cider::api::CpuProfile;
using cider::api::ImagePlan;
using cider::api::ImageStack;
using cider::api::ImageStatus;
using cider::api::TrapClass;
using cider::api::TrapRequest;
using cider::api::TrapResult;
using cider::bridge::darwin::BridgeConfig;
using cider::bridge::darwin::BridgeDispatchStatus;
using cider::bridge::darwin::DarwinBridge;
using cider::bridge::darwin::LaunchFacts;
using cider::bridge::darwin::LaunchImage;
using cider::host::linuxvm::GuestMemory;

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                          \
  do {                                                                       \
    ++g_checks;                                                              \
    if (!(cond)) {                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
      ++g_failures;                                                          \
    }                                                                        \
  } while (0)

#define CHECK_EQ(actual, expected)                                         \
  do {                                                                     \
    ++g_checks;                                                            \
    const auto _a = (actual);                                              \
    const auto _e = (expected);                                            \
    if (!(_a == _e)) {                                                     \
      std::fprintf(stderr, "FAIL %s:%d: %s == %s (got 0x%llx, want 0x%llx)\n", \
                   __FILE__, __LINE__, #actual, #expected,                 \
                   static_cast<unsigned long long>(_a),                    \
                   static_cast<unsigned long long>(_e));                   \
      ++g_failures;                                                        \
    }                                                                      \
  } while (0)

#define CHECK_STR_EQ(actual, expected)                                     \
  do {                                                                     \
    ++g_checks;                                                            \
    const std::string _a = (actual);                                       \
    const std::string _e = (expected);                                     \
    if (_a != _e) {                                                        \
      std::fprintf(stderr, "FAIL %s:%d: %s == %s (got %s, want %s)\n",     \
                   __FILE__, __LINE__, #actual, #expected, _a.c_str(),     \
                   _e.c_str());                                            \
      ++g_failures;                                                        \
    }                                                                      \
  } while (0)

bool read_file(const std::string& path, std::vector<uint8_t>& out) {
  std::ifstream f(path, std::ios::binary | std::ios::ate);
  if (!f.is_open()) {
    return false;
  }
  const std::streamoff end = f.tellg();
  if (end < 0) {
    return false;
  }
  out.resize(static_cast<std::size_t>(end));
  f.seekg(0, std::ios::beg);
  if (!out.empty()) {
    f.read(reinterpret_cast<char*>(out.data()),
           static_cast<std::streamsize>(out.size()));
  }
  return static_cast<bool>(f);
}

uint64_t read_u64(const std::vector<uint8_t>& buf, uint64_t off) {
  uint64_t v = 0;
  if (off + 8 <= buf.size()) {
    std::memcpy(&v, buf.data() + off, 8);
  }
  return v;
}

std::string read_cstr(const std::vector<uint8_t>& buf, uint64_t addr,
                      uint64_t base) {
  std::string s;
  if (addr < base) {
    return s;
  }
  uint64_t off = addr - base;
  while (off < buf.size()) {
    char c = static_cast<char>(buf[static_cast<std::size_t>(off)]);
    if (c == '\0') {
      break;
    }
    s.push_back(c);
    ++off;
  }
  return s;
}

CpuProfile test_cpu() {
  CpuProfile cpu{};
  cpu.arch_slice = cider::api::ArchSlice::x86_64;
  cpu.page_size = 4096;
  return cpu;
}

void test_parse_dyld_and_slide() {
  const std::string dir = D1_FIXTURE_DIR;
  std::vector<uint8_t> dyld_bytes;
  CHECK(read_file(dir + "/dyld_thin.macho", dyld_bytes));
  CHECK(read_file(dir + "/dyld_bad_id.macho", dyld_bytes));  // sanity
  CHECK(read_file(dir + "/dyld_thin.macho", dyld_bytes));
  std::vector<uint8_t> main_bytes;
  CHECK(read_file(dir + "/main_bad.macho", main_bytes));

  const CpuProfile cpu = test_cpu();
  cider::image::DyldLinkerPlan plan{};
  cider::image::DynamicLoadError err{};
  CHECK(cider::image::parse_dyld_linker(dyld_bytes.data(), dyld_bytes.size(),
                                        cpu, plan, &err) == ImageStatus::ok);
  CHECK(plan.arch_slice == cider::api::ArchSlice::x86_64);
  CHECK_EQ(plan.segment_count, 2u);
  CHECK_EQ(plan.mach_header_addr, 0u);
  CHECK_EQ(plan.entry_rip, 0x400u);
  CHECK_EQ(plan.thread_flavor, 4u);
  CHECK_EQ(plan.thread_count, 42u);
  CHECK((plan.flags & cider::image::kDyldLinkerFlagHasId) != 0);
  CHECK(std::strcmp(plan.id_path, "/usr/lib/dyld") == 0);
  CHECK_EQ(plan.segments[0].vm_addr, 0u);
  CHECK_EQ(plan.segments[1].vm_addr, 0x1000u);
  CHECK_EQ(plan.segments[0].file_size, 0x1000u);
  CHECK_EQ(plan.segments[1].file_size, 0x1000u);

  // A main MH_EXECUTE is not a valid MH_DYLINKER.
  cider::image::DyldLinkerPlan bad{};
  CHECK(cider::image::parse_dyld_linker(main_bytes.data(), main_bytes.size(),
                                        cpu, bad, &err) != ImageStatus::ok);

  // Wrong LC_ID_DYLINKER is still parsed but carries the mismatched path.
  std::vector<uint8_t> bad_id_bytes;
  CHECK(read_file(dir + "/dyld_bad_id.macho", bad_id_bytes));
  cider::image::DyldLinkerPlan bad_id{};
  CHECK(cider::image::parse_dyld_linker(bad_id_bytes.data(), bad_id_bytes.size(),
                                        cpu, bad_id, &err) == ImageStatus::ok);
  CHECK(std::strcmp(bad_id.id_path, "/usr/lib/other") == 0);

  // Place at the high window when linked at 0.
  cider::image::DyldSlideInfo info{};
  CHECK(cider::image::place_dyld_linker(plan, &info, &err) == ImageStatus::ok);
  CHECK_EQ(plan.slide, 0x700000000000ull);
  CHECK_EQ(plan.mach_header_addr, 0x700000000000ull);
  CHECK_EQ(plan.entry_rip, 0x700000000400ull);
  CHECK_EQ(plan.segments[0].vm_addr, 0x700000000000ull);
  CHECK_EQ(plan.segments[1].vm_addr, 0x700000001000ull);
  CHECK_EQ(info.slide, 0x700000000000ull);
  CHECK_EQ(info.placed_mach_header, 0x700000000000ull);
  CHECK_EQ(info.placed_entry_rip, 0x700000000400ull);
  CHECK(info.slid);

  ImagePlan image_plan{};
  CHECK(cider::image::make_dyld_image_plan(plan, image_plan, &err) ==
        ImageStatus::ok);
  CHECK_EQ(image_plan.segment_count, 2u);
  CHECK_EQ(image_plan.entry_rip, 0x700000000400ull);
  CHECK(image_plan.arch_slice == cider::api::ArchSlice::x86_64);

  // Slide application is monotonic and validates overflow.
  cider::image::DyldLinkerPlan fresh{};
  CHECK(cider::image::parse_dyld_linker(dyld_bytes.data(), dyld_bytes.size(),
                                        cpu, fresh, &err) == ImageStatus::ok);
  CHECK(cider::image::apply_dyld_slide(fresh, 0x10000000ull, &err) ==
        ImageStatus::ok);
  CHECK_EQ(fresh.entry_rip, 0x10000400ull);
  CHECK(cider::image::apply_dyld_slide(fresh, 0x1000ull, &err) !=
        ImageStatus::ok);
  CHECK(cider::image::apply_dyld_slide(fresh, UINT64_MAX - 0x10, &err) !=
        ImageStatus::ok);

  // Main executable dynamic parse facts.
  cider::image::DynamicLoadPlan main_plan{};
  CHECK(cider::image::parse_dynamic_macho(
            main_bytes.data(), main_bytes.size(), cpu, "/usr/bin/d1-main",
            main_plan, &err) == ImageStatus::ok);
  CHECK_EQ(main_plan.mach_header_addr, 0x100000000ull);
  CHECK_EQ(main_plan.entry_rip, 0x100000400ull);
  CHECK(std::strcmp(main_plan.dylinker_path, "/usr/lib/dyld") == 0);
  CHECK((main_plan.flags & cider::image::kDynamicFlagHasMain) != 0);
  CHECK((main_plan.flags & cider::image::kDynamicFlagHasDylinker) != 0);
}

void test_kernel_args_stack() {
  constexpr uint64_t kBase = 0x7ff000000000ull;
  constexpr uint64_t kSize = 0x2000ull;
  std::vector<uint8_t> stack(kSize, 0xa5);
  const char* argv[] = {"/usr/bin/d1-main", "alpha", "-m"};

  cider::image::KernelArgsSpec spec{};
  spec.stack_base = kBase;
  spec.stack_size = kSize;
  spec.guard_size = 0x1000;
  spec.main_mh = 0x100000000ull;
  spec.executable_path = "/usr/bin/d1-main";
  spec.argc = 3;
  spec.argv = argv;
  spec.envc = 0;
  spec.envp = nullptr;
  spec.ptr_munge = 0x1122334455667788ull;
  spec.stack_guard = 0xabcdef01234567ffull;
  spec.malloc_entropy_0 = 0x0102030405060708ull;
  spec.malloc_entropy_1 = 0x1112131415161718ull;
  spec.executable_file_dev = 0x1001ull;
  spec.executable_file_ino = 0x2002ull;
  spec.dyld_file_dev = 0x3003ull;
  spec.dyld_file_ino = 0x4004ull;
  spec.main_thread_port = 0x100;
  spec.stack_backing = stack.data();
  spec.stack_backing_size = stack.size();

  ImageStack out{};
  cider::image::KernelArgsLayout layout{};
  cider::image::DynamicLoadError err{};
  CHECK(cider::image::build_kernel_args_stack(spec, out, &layout, &err) ==
        ImageStatus::ok);
  CHECK_EQ(out.base, kBase);
  CHECK_EQ(out.size, kSize);
  CHECK_EQ(out.guard_size, 0x1000u);
  CHECK_EQ(out.initial_rsp, layout.initial_rsp);
  CHECK_EQ((layout.initial_rsp & 15u), 0u);
  CHECK(layout.initial_rsp >= kBase + 128);
  CHECK_EQ(layout.main_mh_slot, layout.initial_rsp);
  CHECK_EQ(layout.argc_slot, layout.initial_rsp + 8);
  CHECK_EQ(layout.argv_slot, layout.initial_rsp + 16);

  CHECK_EQ(read_u64(stack, layout.initial_rsp - kBase), 0x100000000ull);
  CHECK_EQ(read_u64(stack, layout.argc_slot - kBase), 3u);
  CHECK(read_u64(stack, layout.argv_slot - kBase) >= kBase);
  CHECK_STR_EQ(read_cstr(stack, read_u64(stack, layout.argv_slot - kBase), kBase),
               std::string("/usr/bin/d1-main"));
  CHECK_STR_EQ(read_cstr(stack, read_u64(stack, layout.argv_slot + 8 - kBase), kBase),
               std::string("alpha"));
  CHECK_STR_EQ(read_cstr(stack, read_u64(stack, layout.argv_slot + 16 - kBase), kBase),
               std::string("-m"));
  CHECK_EQ(read_u64(stack, layout.argv_slot + 24 - kBase), 0u);
  CHECK_EQ(read_u64(stack, layout.envp_slot - kBase), 0u);
  CHECK_EQ(layout.argv_slot + 32, layout.envp_slot);
  CHECK_EQ(layout.envp_slot + 8, layout.apple_slot);
  CHECK_EQ(layout.apple_count, 10u);

  std::vector<std::string> apples;
  uint64_t slot = layout.apple_slot;
  for (uint32_t i = 0; i < 12; ++i) {
    const uint64_t ptr = read_u64(stack, slot - kBase);
    if (ptr == 0) {
      break;
    }
    apples.push_back(read_cstr(stack, ptr, kBase));
    slot += 8;
  }
  CHECK_EQ(apples.size(), 10u);
  if (apples.size() == 10) {
    CHECK_STR_EQ(apples[0], std::string("executable_path=/usr/bin/d1-main"));
    CHECK_STR_EQ(apples[1], std::string("ptr_munge=0x1122334455667788"));
    CHECK_STR_EQ(apples[2], std::string(
        "main_stack=0x7ff000002000,0x2000,0x7ff000000000,0x0"));
    CHECK_STR_EQ(apples[3], std::string("executable_file=0x1001,0x2002"));
    CHECK_STR_EQ(apples[4], std::string("dyld_file=0x3003,0x4004"));
    CHECK_STR_EQ(apples[5], std::string("executable_cdhash=") + std::string(40, '0'));
    CHECK_STR_EQ(apples[6], std::string("executable_boothash=") + std::string(40, '0'));
    CHECK_STR_EQ(apples[7], std::string("th_port=0x100"));
    CHECK_STR_EQ(apples[8], std::string("stack_guard=0xabcdef0123456700"));
    CHECK_STR_EQ(apples[9], std::string(
        "malloc_entropy=0x102030405060708,0x1112131415161718"));
  }
  CHECK_EQ(read_u64(stack, slot - kBase), 0u);

  // Full-buffer comparison includes unused pages, alignment gaps and red zone.
  std::vector<uint8_t> fresh(kSize, 0);
  auto zeroed = spec;
  zeroed.stack_backing = fresh.data();
  zeroed.stack_already_zeroed = true;
  ImageStack fresh_out{};
  CHECK(cider::image::build_kernel_args_stack(zeroed, fresh_out) == ImageStatus::ok);
  CHECK_EQ(fresh_out.initial_rsp, out.initial_rsp);
  CHECK(fresh == stack);

  // Negative inputs.
  cider::image::KernelArgsSpec bad = spec;
  bad.argc = 0;
  CHECK(cider::image::build_kernel_args_stack(bad, out, nullptr, &err) !=
        ImageStatus::ok);
  bad = spec;
  bad.stack_base = kBase + 1;
  CHECK(cider::image::build_kernel_args_stack(bad, out, nullptr, &err) !=
        ImageStatus::ok);
  bad = spec;
  bad.executable_path = "usr/bin/d1-main";
  CHECK(cider::image::build_kernel_args_stack(bad, out, nullptr, &err) !=
        ImageStatus::ok);
  bad = spec;
  bad.stack_size = 0x100;
  bad.stack_backing_size = stack.size();
  CHECK(cider::image::build_kernel_args_stack(bad, out, nullptr, &err) !=
        ImageStatus::ok);
}

struct HookContext {
  int calls = 0;
  uint64_t seen_dyld_mh = 0;
};

bool test_hook(void* context, const TrapRequest& request, TrapResult& result,
               const LaunchFacts& facts) noexcept {
  auto* ctx = static_cast<HookContext*>(context);
  ctx->calls++;
  ctx->seen_dyld_mh = facts.dyld_mh;
  if (request.trap_class == TrapClass::bsd && request.call_number == 0x00ABCD) {
    result = TrapResult::ok(0x12345678ull);
    return true;
  }
  return false;
}

void test_launch_facts_and_bridge_hook() {
  LaunchFacts facts{};
  facts.flags = cider::bridge::darwin::kLaunchFactDiskDyld |
                cider::bridge::darwin::kLaunchFactCacheReady;
  CHECK(cider::bridge::darwin::set_launch_guest_path(facts, "/usr/bin/d1-main"));
  CHECK(cider::bridge::darwin::set_launch_guest_path(facts, "/usr/lib/dyld", true));
  CHECK(cider::bridge::darwin::set_launch_host_root(facts, "/tmp"));
  facts.main_mh = 0x100000000ull;
  facts.main_range_start = 0x100000000ull;
  facts.main_range_end = 0x100001000ull;
  facts.dyld_mh = 0x700000000000ull;
  facts.dyld_entry_rip = 0x700000000400ull;
  facts.dyld_range_start = 0x700000000000ull;
  facts.dyld_range_end = 0x700000002000ull;
  facts.cache_base = 0x7ff800000000ull;
  facts.cache_size = 0x200000000ull;
  facts.main_thread_port = cider::bridge::darwin::kLaunchDefaultMainThreadPort;

  uint64_t rel = 0;
  CHECK(facts.classify(facts.dyld_entry_rip, rel) == LaunchImage::dyld);
  CHECK_EQ(rel, 0x400u);
  CHECK(facts.first_rip_is_dyld());
  CHECK(facts.classify(0x100000123ull, rel) == LaunchImage::main);
  CHECK_EQ(rel, 0x123u);
  CHECK(facts.classify(0x7ff800001000ull, rel) == LaunchImage::shared_cache);
  CHECK_EQ(rel, 0x1000u);
  CHECK(facts.classify(0x1234ull, rel) == LaunchImage::other);
  CHECK_EQ(rel, 0u);
  CHECK(facts.cache_ready());
  CHECK(facts.has_disk_dyld());

  LaunchFacts too_long{};
  std::string huge(cider::bridge::darwin::kLaunchGuestPathMax + 4, 'a');
  CHECK(!cider::bridge::darwin::set_launch_guest_path(too_long, huge.c_str()));

  // DarwinBridge extension hook: claimed call returns hook result, unclaimed
  // calls fall through to builtin B5 dispatch.
  GuestMemory memory;
  BridgeConfig config{};
  config.host_root = "/";
  config.launch_facts = facts;
  HookContext hook_ctx{};
  config.extension_hooks[0].context = &hook_ctx;
  config.extension_hooks[0].dispatch = &test_hook;
  config.extension_hook_count = 1;
  DarwinBridge bridge(cider::bridge::darwin::make_guest_memory_view(memory),
                      config);
  CHECK_EQ(bridge.launch_facts().dyld_mh, facts.dyld_mh);
  CHECK_EQ(bridge.main_thread_port(),
           cider::bridge::darwin::kLaunchDefaultMainThreadPort);

  TrapRequest custom{};
  custom.trap_class = TrapClass::bsd;
  custom.call_number = 0x00ABCD;
  custom.raw_call_number = 0x0200ABCDu;
  custom.valid_arg_mask = 0x3f;
  const auto r1 = bridge.dispatch(custom);
  CHECK(r1.status == BridgeDispatchStatus::ok);
  CHECK(r1.trap.action == cider::api::TrapAction::Return);
  CHECK_EQ(r1.trap.v0, 0x12345678ull);
  CHECK_EQ(hook_ctx.calls, 1);
  CHECK_EQ(hook_ctx.seen_dyld_mh, facts.dyld_mh);

  TrapRequest getpid_req{};
  getpid_req.trap_class = TrapClass::bsd;
  getpid_req.call_number = cider::bridge::darwin::kBsdGetpid;
  getpid_req.raw_call_number = cider::bridge::darwin::kRawBsdGetpid;
  getpid_req.valid_arg_mask = 0x3f;
  const auto r2 = bridge.dispatch(getpid_req);
  CHECK(r2.status == BridgeDispatchStatus::ok);
  CHECK_EQ(r2.trap.v0, static_cast<uint64_t>(::getpid()));
  CHECK_EQ(hook_ctx.calls, 2);
}

}  // namespace

int main() {
  test_parse_dyld_and_slide();
  test_kernel_args_stack();
  test_launch_facts_and_bridge_hook();
  std::printf("D1 unit tests: %d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
