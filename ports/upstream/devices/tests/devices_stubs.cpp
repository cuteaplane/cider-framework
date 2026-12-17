// SPDX-License-Identifier: GPL-3.0-or-later
//
// Minimal host stubs for linking kernel/hostlink.cpp in the K7 headless/CPU
// unit test. Only the symbols hostlink.cpp imports from sibling kernel
// translation units are provided; no kernel behavior is faked.

#include <atomic>
#include <pthread.h>

#include "signals.h"
#include "log.h"
#include "battery.h"
#include "sensors.h"
#include "wifi.h"
#include "torch.h"
#include "shm.h"

namespace idroid {

void logf(const char*, ...) {}

int create_host_thread(pthread_t* t, const pthread_attr_t* attr, void* (*main)(void*), void* arg) {
  return pthread_create(t, attr, main, arg);
}

namespace shm {
bool wait(std::atomic<uint32_t>*, uint32_t, int64_t, bool*) { return false; }
}  // namespace shm

namespace battery {
void report(const Report&) {}
}  // namespace battery

namespace sensors {
void report_location(const Report&) {}
}  // namespace sensors

namespace wifi {
void set_client_connected(bool) {}
void report(const Report&) {}
void report_scans(uint32_t, const ScanEntry*, size_t) {}
std::atomic<uint32_t>* cmd_generation() {
  static std::atomic<uint32_t> generation{0};
  return &generation;
}
uint32_t latest_command_seq() { return 0; }
void wake_cmd_watchers() {}
bool next_command(uint32_t, Command*, uint32_t*) { return false; }
}  // namespace wifi

namespace torch {
bool valid_status(const Status&) { return false; }
void report_status(const Status&) {}
void report_disconnect() {}
void set_bridge_enabled() {}
std::atomic<uint32_t>* cmd_generation() {
  static std::atomic<uint32_t> generation{0};
  return &generation;
}
void wake_cmd_watchers() {}
bool desired(uint32_t*, float*, uint32_t*, int32_t*) { return false; }
void release_process(int) {}
}  // namespace torch

}  // namespace idroid
