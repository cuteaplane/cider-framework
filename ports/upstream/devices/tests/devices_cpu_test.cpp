// SPDX-License-Identifier: GPL-3.0-or-later
//
// CPU-only / headless unit tests for kernel/iosurface.cpp and kernel/gpu.cpp.
// The objects are compiled with -ffunction-sections -fdata-sections and linked
// with --gc-sections so only the pure CPU paths are pulled in, without a
// display, GPU host socket, or shared-memory arena.

#include <pthread.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "commpage.h"
#include "gpu.h"
#include "hostlink.h"
#include "ipc.h"
#include "iosurface.h"
#include "path.h"
#include "shm.h"
#include "signals.h"
#include "vm.h"

namespace idroid {
char g_exe_path[1024] = "/usr/bin/k7-probe";

// Sibling-kernel symbols pulled in by the CPU sections linked here (gpu.cpp's pipe helpers
// and iosurface.cpp's retire path). They stay inert: no GPU host or shared arena is used.
namespace shm {
void* alloc(size_t size) { return std::calloc(1, size); }
void free(void* p) { std::free(p); }
QuiesceGuard::QuiesceGuard() {}
QuiesceGuard::~QuiesceGuard() {}
}  // namespace shm

namespace path {
const char* shm_dir() { return "/tmp"; }
}  // namespace path

namespace vm {
uint64_t allocate(uint64_t, uint64_t, uint64_t, bool) { return 0; }
}  // namespace vm

bool thread_ending() { return false; }

int create_host_thread(pthread_t* t, const pthread_attr_t* attr, void* (*main)(void*), void* arg) {
  return pthread_create(t, attr, main, arg);
}

namespace commpage {
uint64_t absolute_time() { return 0; }
}  // namespace commpage

namespace hostlink {
int g_refresh_hz = 60;
}  // namespace hostlink

namespace ipc {
uint64_t kernel_send(uint32_t, uint32_t, const uint8_t*, uint32_t, uint64_t) { return 1; }
uint64_t io_interest_create(uint32_t, uint64_t) { return 0; }
void io_interest_cancel(uint64_t) {}
bool io_interest_alive(uint64_t) { return false; }
}  // namespace ipc
}  // namespace idroid

namespace {

int checks = 0;
int failures = 0;

void check(bool ok, const char* what) {
  ++checks;
  if (!ok) {
    ++failures;
    std::printf("FAIL: %s\n", what);
  }
}

void test_iosurface_layout() {
  // Basic BGRA8 layout: 16x8 pixels, 4 bytes/pixel, 64-byte aligned rows.
  {
    idroid::iosurface::Props p{};
    p.width = 16;
    p.height = 8;
    p.pixel_format = 0x42475241u;  // 'BGRA'
    check(idroid::iosurface::layout(p), "BGRA layout succeeds");
    check(p.bytes_per_element == 4, "BGRA bytes_per_element is 4");
    check(p.bytes_per_row == 64, "BGRA 16px row stride is 64");
    check(p.alloc_size == idroid::vm::round_up(64ull * 8), "BGRA alloc_size rounded to page");
  }

  // Rows are aligned up to 64 bytes; 17 BGRA pixels need 68 -> 128 bytes/row.
  {
    idroid::iosurface::Props p{};
    p.width = 17;
    p.height = 3;
    p.pixel_format = 0x42475241u;
    check(idroid::iosurface::layout(p), "BGRA 17x3 layout succeeds");
    check(p.bytes_per_row == 128, "BGRA 17px row stride rounds to 128");
    check(p.alloc_size == idroid::vm::round_up(128ull * 3), "BGRA 17x3 alloc_size rounded to page");
  }

  // A creator stride shorter than a full row is rejected.
  {
    idroid::iosurface::Props p{};
    p.width = 16;
    p.height = 8;
    p.pixel_format = 0x42475241u;
    p.bytes_per_row = 32;
    check(!idroid::iosurface::layout(p), "short explicit stride is rejected");
  }

  // A creator size that covers the last row's elements but stops short of the
  // row's stride padding is extended to cover full rows, then page-rounded.
  {
    idroid::iosurface::Props p{};
    p.width = 1;
    p.height = 1;
    p.pixel_format = 0x42475241u;
    p.bytes_per_row = 64;
    p.alloc_size = 4;
    check(idroid::iosurface::layout(p), "size covering last row elements succeeds");
    check(p.alloc_size == idroid::vm::round_up(64), "short row padding expands to full stride");
  }

  // A creator size smaller than the last row's elements is rejected.
  {
    idroid::iosurface::Props p{};
    p.width = 16;
    p.height = 8;
    p.pixel_format = 0x42475241u;
    p.bytes_per_row = 64;
    p.alloc_size = 100;
    check(!idroid::iosurface::layout(p), "alloc_size below full row elements is rejected");
  }

  // Planar layout: second plane offset is aligned after the first plane.
  {
    idroid::iosurface::Props p{};
    p.width = 16;
    p.height = 8;
    p.plane_count = 2;
    p.planes[0].width = 16;
    p.planes[0].height = 8;
    p.planes[0].bytes_per_element = 1;
    p.planes[1].width = 8;
    p.planes[1].height = 4;
    p.planes[1].bytes_per_element = 2;
    check(idroid::iosurface::layout(p), "two-plane layout succeeds");
    check(p.planes[0].bytes_per_row == 64 && p.planes[0].size == 512, "plane 0 geometry");
    check(p.planes[1].offset == 512, "plane 1 offset follows plane 0");
    check(p.planes[1].bytes_per_row == 64 && p.planes[1].size == 256, "plane 1 geometry");
    check(p.alloc_size == idroid::vm::round_up(768), "two-plane alloc_size rounded to page");
  }

  // Biplanar video format derives its two planes when none are supplied.
  {
    idroid::iosurface::Props p{};
    p.width = 16;
    p.height = 8;
    p.pixel_format = 0x34323076u;  // '420v'
    check(idroid::iosurface::layout(p), "420v derived layout succeeds");
    check(p.plane_count == 2, "420v derives two planes");
    check(p.planes[0].bytes_per_row == 64 && p.planes[0].size == 512, "420v plane 0 geometry");
    check(p.planes[1].offset == 512 && p.planes[1].bytes_per_row == 64 && p.planes[1].size == 256,
          "420v plane 1 geometry");
    check(p.alloc_size == idroid::vm::round_up(768), "420v alloc_size rounded to page");
  }

  // Empty props fall back to BGRA with a one-page minimum allocation.
  {
    idroid::iosurface::Props p{};
    check(idroid::iosurface::layout(p), "empty props layout succeeds");
    check(p.pixel_format == 0x42475241u, "empty props default to BGRA");
    check(p.bytes_per_element == 4, "empty props bytes_per_element is 4");
    check(p.alloc_size == idroid::vm::round_up(idroid::vm::kPage), "empty props gets one page");
  }
}

void test_iosurface_3k_layout() {
  // 3K BGRA8 at 3072x1920: 12288-byte rows already 64-byte aligned.
  {
    idroid::iosurface::Props p{};
    p.width = 3072;
    p.height = 1920;
    p.pixel_format = 0x42475241u;  // 'BGRA'
    check(idroid::iosurface::layout(p), "3K 3072x1920 BGRA layout succeeds");
    check(p.bytes_per_row == 12288, "3K row stride is 12288");
    check(p.alloc_size == idroid::vm::round_up(12288ull * 1920),
          "3K alloc_size covers every row rounded to a page");
  }

  // 2880x1800 (3K60 desktop default): alloc_size rounds up to the next page.
  {
    idroid::iosurface::Props p{};
    p.width = 2880;
    p.height = 1800;
    p.pixel_format = 0x42475241u;
    check(idroid::iosurface::layout(p), "3K 2880x1800 BGRA layout succeeds");
    check(p.bytes_per_row == 11520, "2880px row stride is 11520");
    check(p.alloc_size == idroid::vm::round_up(11520ull * 1800),
          "2880x1800 alloc_size is page-rounded");
  }

  // 3K with a stride shorter than one row is an error, not a clamped row.
  {
    idroid::iosurface::Props p{};
    p.width = 3072;
    p.height = 1920;
    p.pixel_format = 0x42475241u;
    p.bytes_per_row = 12284;
    check(!idroid::iosurface::layout(p), "3K stride below width*4 is rejected");
  }

  // 3K with a size stopping before the last row's pixels is an error.
  {
    idroid::iosurface::Props p{};
    p.width = 3072;
    p.height = 1920;
    p.pixel_format = 0x42475241u;
    p.bytes_per_row = 12288;
    p.alloc_size = 12288ull * 1919;
    check(!idroid::iosurface::layout(p), "3K alloc_size short of the last row is rejected");
  }

  // 3K RGhA (half-float) uses 8 bytes per pixel and must still fit.
  {
    idroid::iosurface::Props p{};
    p.width = 3072;
    p.height = 1920;
    p.pixel_format = 0x52476841u;  // 'RGhA'
    check(idroid::iosurface::layout(p), "3K 3072x1920 RGhA layout succeeds");
    check(p.bytes_per_element == 8 && p.bytes_per_row == 24576,
          "3K RGhA row stride is 24576");
  }
}

void test_bulk_attachments() {
  uint8_t at[132];
  uint8_t from[132];
  std::memset(at, 0x11, sizeof at);
  std::memset(from, 0xaa, sizeof from);
  // Bit 0 covers bytes [0, 32); bit 2 covers bytes [48, 56).
  idroid::iosurface::set_bulk_attachments(at, from, sizeof from, (1u << 0) | (1u << 2));
  check(at[0] == 0xaa && at[31] == 0xaa, "bit 0 copies 32 bytes");
  check(at[32] == 0x11, "unselected field is untouched");
  check(at[48] == 0xaa && at[55] == 0xaa, "bit 2 copies 8 bytes");
  check(at[56] == 0x11, "byte after bit 2 field is untouched");

  // A short `have` skips fields that extend past the available bytes.
  std::memset(at, 0x11, sizeof at);
  idroid::iosurface::set_bulk_attachments(at, from, 50, (1u << 0) | (1u << 2));
  check(at[0] == 0xaa, "bit 0 still applies with have=50");
  check(at[48] == 0x11, "bit 2 is skipped when have=50");

  // Null `from` clears only the selected fields.
  std::memset(at, 0x77, sizeof at);
  idroid::iosurface::set_bulk_attachments(at, nullptr, sizeof at, (1u << 0));
  check(at[0] == 0 && at[31] == 0, "null from clears selected field");
  check(at[32] == 0x77, "null from leaves unselected bytes");
}

void test_gpu_headless() {
  check(!idroid::gpu::present(), "no GPU device is present by default");
  check(idroid::gpu::surface_row_alignment() == 64, "default IOSurface row alignment is 64");
  check(!idroid::gpu::restricted(), "no allow_only restriction by default");
  check(!idroid::gpu::kept_from("anything"), "no program is kept from the GPU by default");

  constexpr int32_t kUnsupported = static_cast<int32_t>(0xE00002C7);
  check(idroid::gpu::open(idroid::gpu::kBundleClient) == kUnsupported,
        "bundle open is unsupported without a GPU device");
  check(idroid::gpu::open(1) == kUnsupported, "IOGPU base open is unsupported without a device");

  std::vector<uint64_t> in, out;
  std::vector<uint8_t> struct_in, struct_out;
  check(idroid::gpu::method(idroid::gpu::kBundleClient, 1, in, std::string(), 0, out, struct_out) ==
            kUnsupported,
        "GPU method is unsupported without a device");
  check(struct_out.empty(), "unsupported GPU method produces no struct output");

  idroid::gpu::close(idroid::gpu::kBundleClient);
  idroid::gpu::reset();
  idroid::gpu::before_fork();
  idroid::gpu::after_fork(false);
  idroid::gpu::reset_after_fork();
  check(!idroid::gpu::present(), "GPU stays absent after headless reset/fork helpers");

  idroid::gpu::keep_from("k7-probe");
  check(idroid::gpu::kept_from("k7-probe"), "keep_from hides the GPU from a program");
  check(idroid::gpu::kept_from_here(), "kept_from_here matches g_exe_path basename");
  check(!idroid::gpu::kept_from("other"), "unlisted program still sees the GPU");

  idroid::gpu::allow_only("only-this");
  check(idroid::gpu::restricted(), "allow_only enables restriction");
  check(!idroid::gpu::kept_from("only-this"), "allow_only permits listed program");
  check(idroid::gpu::kept_from("another"), "allow_only hides GPU from other programs");
}

}  // namespace

int main() {
  test_iosurface_layout();
  test_iosurface_3k_layout();
  test_bulk_attachments();
  test_gpu_headless();
  std::printf("devices_cpu_test: checks=%d failures=%d\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
