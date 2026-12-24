// SPDX-License-Identifier: GPL-3.0-or-later

#include "runtime.h"
#include "backend.h"
#include "image.h"
#include "runner/cli.h"
#include "runner/image_api.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <memory>

#include "darwin.h"
#include "gen/trap_names.inc"
#include "ipc.h"
#include "log.h"
#include "proc.h"
#include "shm.h"
#include "trap.h"

namespace cider::unrosetta2 {
namespace {

constexpr uint64_t kStackTop = 0x16'0000'0000;
constexpr uint64_t kStackSize = 64 * kPageSize;
constexpr uint64_t kStackBase = kStackTop - kStackSize;

idroid::trap::Sys bsd(const Guest& guest, uint64_t number, uint64_t* args) {
  using namespace idroid;
  if (number == 0) number = *args++;  // Darwin indirect BSD call
  if (number == gen::B_write) {
    // No guest file table yet. Do not expose the runner's other descriptors.
    const int fd = static_cast<int>(args[0]);
    if (fd != 1 && fd != 2) return trap::Sys::fail(darwin::EBADF_);
    const auto* bytes = guest.translate(args[1], args[2], Read);
    if (!bytes && args[2]) return trap::Sys::fail(darwin::EFAULT_);
    args[1] = reinterpret_cast<uintptr_t>(bytes);
  } else if (number != gen::B_exit) {
    return trap::Sys::fail(darwin::ENOSYS_);
  }

  // Same host-context entry as Cider's G3 service tests. Neither service needs
  // an x86 register frame or SUD. B_exit tears down the task and calls _exit.
  ucontext_t host{};
  trap::Ctx context{&host, nullptr};
  return trap::bsd(context, static_cast<int>(number), args);
}

}  // namespace

// Adjacent guest segments are packed in the same order in one host buffer.
// Validate the entire range, including permissions on each side of a boundary.
uint8_t* Guest::translate(uint64_t address, uint64_t length, uint32_t access) const {
  uint8_t* start = nullptr;
  for (const auto& m : mappings) {
    if (address >= m.end) continue;
    if (address < m.begin || (m.protection & access) != access) break;
    if (!start) start = m.host + (address - m.begin);
    if (length <= m.end - address) return start;
    length -= m.end - address;
    address = m.end;
  }
  return nullptr;
}

void dispatch(const Guest& guest, Trap& trap) {
  constexpr uint32_t kCarry = 1u << 29;
  const uint64_t original_x1 = trap.x[1];
  const auto result = bsd(guest, trap.number, trap.x);
  trap.nzcv = result.err ? trap.nzcv | kCarry : trap.nzcv & ~kCarry;
  trap.x[0] = result.err ? static_cast<uint64_t>(result.err) : result.v0;
  trap.x[1] = result.err ? original_x1 : result.v1;
}

int execution_error(const char* reason, uint64_t pc) {
  std::fprintf(stderr, "unrosetta2: %s (PC=%#llx)\n", reason, static_cast<unsigned long long>(pc));
  return runner::kExitExecutionError;
}

int run(Image& image, std::span<char*> argv) {
  size_t size = kStackSize;
  for (const auto& segment : image.segments) {
    if (segment.address < kStackTop && segment.address + segment.size > kStackBase - kPageSize) {
      std::fprintf(stderr, "unrosetta2: image overlaps stack or guard page\n");
      return runner::kExitImageError;
    }
    size += segment.size;
  }
  image.segments.push_back({kStackBase, kStackSize, Read | Write, {}});
  std::ranges::sort(image.segments, {}, &Segment::address);

  Guest guest{{}, image.entry, 0};
  guest.mappings.reserve(image.segments.size());
  auto memory = std::make_unique_for_overwrite<uint8_t[]>(size);
  uint8_t* host = memory.get();
  for (const auto& segment : image.segments) {
    if (!segment.size) continue;
    if (segment.address == kStackBase) {
      // Static Darwin entry has argc at SP, unlike dyld's extra Mach header.
      image::StackSpec spec{.base = kStackBase, .size = kStackSize, .guard_size = kPageSize,
                            .argc = static_cast<uint32_t>(argv.size()), .argv = argv.data()};
      api::ImageStack stack;
      if (image::build_initial_stack(spec, host, kStackSize, stack) != api::ImageStatus::ok) {
        std::fprintf(stderr, "unrosetta2: arguments exceed guest stack\n");
        return runner::kExitUsage;
      }
      guest.sp = stack.initial_rsp;
    } else {
      if (!segment.data.empty()) std::memcpy(host, segment.data.data(), segment.data.size());
      std::memset(host + segment.data.size(), 0, segment.size - segment.data.size());
    }
    guest.mappings.push_back({segment.address, segment.address + segment.size, segment.protection, host});
    host += segment.size;
  }

  const int pid = runner::first_guest_pid(runner::BootMode::kCli);
  idroid::log_init();
  idroid::shm::init();
  idroid::ipc::init(pid);
  idroid::proc::init_first(pid);
  return execute(guest);
}

}  // namespace cider::unrosetta2
