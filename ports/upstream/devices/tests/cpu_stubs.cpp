// SPDX-License-Identifier: GPL-3.0-or-later
//
// Minimal sibling-kernel stubs for linking the headless/CPU paths of
// kernel/gpu.cpp and kernel/iosurface.cpp in the K7 unit test. Only symbols
// referenced by the kept CPU sections are provided; tests assert that no GPU
// or shared arena is present/used.

#include <atomic>
#include <cstdint>

#include "log.h"
#include "shm.h"
#include "vm.h"

namespace idroid {

uint32_t g_log_mask = 0;

void logf(const char*, ...) {}

namespace shm {

void Lock::lock() {}
void Lock::unlock() {}

void wake_all(std::atomic<uint32_t>*) {}

bool wait(std::atomic<uint32_t>*, uint32_t, int64_t, bool*) { return false; }

}  // namespace shm

namespace vm {

uint64_t allocate(uint64_t, uint64_t, uint64_t) { return 0; }
void release(uint64_t, uint64_t) {}

}  // namespace vm

}  // namespace idroid
