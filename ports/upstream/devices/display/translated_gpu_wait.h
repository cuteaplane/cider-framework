// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "gpu.h"
#include "ipc.h"
#include "mig.h"
#include "signals.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <pthread.h>
#include <span>
#include <vector>

namespace cider::devices::display {

// reims-vgpu's completion reader and threads waiting for individual submissions
// can sleep concurrently. They share one translated executor: let each blocking
// host call answer the original parked receive, without retaining a guest VA.
class GpuCompletionWait {
 public:
  static constexpr uint32_t kSelector = 0x107;

  // Only the guest executor starts and retires workers. Reuse sleeping slots
  // and cap them at the translated scheduler's maximum simultaneous readers.
  bool start(uint64_t key, uint32_t reply_id, std::span<const uint64_t> inputs) {
    if (inputs.empty() || inputs.size() > 2) return false;
    for (auto& worker : workers_) {
      if (worker.state.load(std::memory_order_acquire) != Idle) continue;
      if (!worker.started) {
        if (idroid::create_host_thread(&worker.thread, nullptr, run, &worker)) return false;
        worker.started = true;
      }
      worker.key = key;
      worker.reply_id = reply_id;
      worker.count = inputs.size();
      std::memcpy(worker.inputs, inputs.data(), inputs.size_bytes());
      worker.state.store(Running, std::memory_order_release);
      worker.state.notify_one();
      return true;
    }
    return false;
  }

  // The accelerator must have shut down its sockets and released its lock.
  void stop() {
    for (auto& worker : workers_) {
      if (!worker.started) break;
      worker.state.wait(Running, std::memory_order_acquire);
      worker.state.store(Stop, std::memory_order_release);
      worker.state.notify_one();
      pthread_join(worker.thread, nullptr);
      worker.clear();
    }
  }

  void after_fork() {
    for (auto& worker : workers_) {
      if (!worker.started) break;
      worker.clear();  // the parent's threads do not exist in this process
    }
  }

  static void reply(uint64_t key, uint32_t reply_id, int32_t result, uint64_t value) {
    // NDR, IOReturn, and a single-scalar MethodReply on success.
    uint8_t body[12 + 24] = {0, 0, 0, 0, 1, 0, 0, 0};
    std::memcpy(body + 8, &result, sizeof result);
    idroid::mig::MethodReply method{body + 12, 24};
    if (!result) method.write(nullptr, 0, &value, 1, 0);
    idroid::ipc::kernel_reply_once(key, reply_id, body, 12 + method.written);
  }

 private:
  enum : uint32_t { Idle, Running, Stop };
  struct Worker {
    std::atomic<uint32_t> state{Idle};
    bool started = false;
    pthread_t thread{};
    uint64_t key = 0, inputs[2]{};
    uint32_t reply_id = 0, count = 0;

    void clear() {
      started = false;
      state.store(Idle, std::memory_order_relaxed);
    }
  } workers_[64];

  static void* run(void* context) {
    auto& worker = *static_cast<Worker*>(context);
    std::vector<uint8_t> bytes;
    for (;;) {
      worker.state.wait(Idle, std::memory_order_acquire);
      if (worker.state.load(std::memory_order_acquire) == Stop) return nullptr;
      uint64_t value = 0;
      const int32_t result = idroid::gpu::method(
          idroid::gpu::kBundleClient, kSelector, {worker.inputs, worker.count}, {}, 0,
          {&value, 1}, bytes);
      reply(worker.key, worker.reply_id, result, value);
      worker.state.store(Idle, std::memory_order_release);
      worker.state.notify_one();
    }
  }
};

inline GpuCompletionWait g_gpu_wait;

}  // namespace cider::devices::display
