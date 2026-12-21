// SPDX-License-Identifier: GPL-3.0-or-later
//
// 扫描输出（IOFramebuffer VRAM）空闲退避与变化检测器。
//
// 背景：macOS guest 直接向共享 VRAM 写入像素而不发出完成通知。若按 60 Hz
// 无条件唤醒 hostlink::changed()，即使画面完全静止也会每秒空扫 5.18 MB
// （约 311 MB/s）并反复触发 front_lock / kSurfaceLock IPC。
//
// 本检测器采用两阶段策略：
//   1. 活跃期（刚检测到变化后连续 3 次检查）：60 Hz 全量双 64-bit 哈希比对，
//      保持与实时桌面完全一致的低延迟响应；
//   2. 静止退避期：逐级拉长唤醒周期（60 -> 30 -> 15 -> 10 -> 5 Hz），
//      非全扫周期仅读取 ~32 KiB 均匀稀疏采样点以捕获窗口/动画等大区域更新；
//      同时按固定步数执行一次全量兜底扫描（5 Hz 下每 400 ms 一次，稳态平均
//      读带宽由 311 MB/s 降至约 13 MB/s），确保任意单像素变化也能在 400 ms
//      内被检出；
//   3. 一旦任意阶段检测到变化，立即清零退避步数并回落到 60 Hz 活跃态。
#pragma once

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace cider::devices::display {

class ScanoutDetector {
 public:
  struct CheckResult {
    bool changed = false;
    bool full_scan = false;
  };

  // 活跃期 60 Hz 检查步长（微秒）。
  static constexpr uint64_t kActiveIntervalUs = 1000000ULL / 60ULL;
  // 退避分级步长（微秒）：30 Hz / 15 Hz / 10 Hz / 5 Hz。
  static constexpr uint64_t kBackoff30HzUs = 33333ULL;
  static constexpr uint64_t kBackoff15HzUs = 66666ULL;
  static constexpr uint64_t kBackoff10HzUs = 100000ULL;
  static constexpr uint64_t kBackoff5HzUs = 200000ULL;

  // 稀疏采样点数与每点字节数（2048 * 16 B = 32 KiB）。
  static constexpr size_t kSparseSamples = 2048;
  static constexpr size_t kSparseBytes = 16;

  // 连续无变化达到该次数后进入稀疏采样退避。
  static constexpr uint32_t kActiveGraceChecks = 3;
  // 过渡退避期的全扫周期（每 4 次检查做一次全量兜底）；深度退避期为每 2 次（400 ms @ 5 Hz）。
  static constexpr uint32_t kMildFullScanEvery = 4;
  static constexpr uint32_t kDeepFullScanEvery = 2;
  static constexpr uint32_t kDeepIdleThreshold = 16;

  // 检测一帧 VRAM 像素是否发生自上次基线以来的变化。
  CheckResult check(const uint8_t* pixels, uint32_t width, uint32_t height,
                    uint64_t stride) noexcept {
    if (!pixels || width == 0 || height == 0 ||
        stride < static_cast<uint64_t>(width) * kBytesPerPixel) {
      has_baseline_ = false;
      idle_streak_ = 0;
      tick_count_ = 0;
      return {false, false};
    }
    const size_t total = static_cast<size_t>(stride) * height;
    if (!has_baseline_ || width != width_ || height != height_ || stride != stride_ ||
        total != total_) {
      width_ = width;
      height_ = height;
      stride_ = stride;
      total_ = total;
      full_hash_ = hash_full(pixels, total);
      sparse_hash_ = hash_sparse(pixels, total);
      has_baseline_ = true;
      idle_streak_ = 0;
      tick_count_ = 0;
      return {true, true};
    }

    ++tick_count_;
    const bool need_full = idle_streak_ < kActiveGraceChecks || should_full_scan();
    if (need_full) {
      const Hash128 next_full = hash_full(pixels, total);
      if (next_full != full_hash_) {
        full_hash_ = next_full;
        sparse_hash_ = hash_sparse(pixels, total);
        idle_streak_ = 0;
        tick_count_ = 0;
        return {true, true};
      }
      ++idle_streak_;
      return {false, true};
    }

    // 退避期：先做低带宽稀疏采样；命中后再用全量哈希确认，避免误报。
    const Hash128 next_sparse = hash_sparse(pixels, total);
    if (next_sparse != sparse_hash_) {
      const Hash128 next_full = hash_full(pixels, total);
      const bool changed = next_full != full_hash_;
      full_hash_ = next_full;
      sparse_hash_ = next_sparse;
      if (changed) {
        idle_streak_ = 0;
        tick_count_ = 0;
      }
      return {changed, true};
    }
    ++idle_streak_;
    return {false, false};
  }

  // VRAM 暂不可用时推进空闲状态，避免在等待期间维持 60 Hz 唤醒。
  void note_unavailable() noexcept {
    if (idle_streak_ < 0xFFFFu) ++idle_streak_;
  }

  // 下一次检查前应等待的微秒数（随连续无变化次数渐进退避）。
  uint64_t next_delay_us() const noexcept {
    if (idle_streak_ < kActiveGraceChecks) return kActiveIntervalUs;
    if (idle_streak_ < 8u) return kBackoff30HzUs;
    if (idle_streak_ < 16u) return kBackoff15HzUs;
    if (idle_streak_ < 32u) return kBackoff10HzUs;
    return kBackoff5HzUs;
  }

  uint32_t idle_streak() const noexcept { return idle_streak_; }
  uint32_t tick_count() const noexcept { return tick_count_; }
  bool has_baseline() const noexcept { return has_baseline_; }

 private:
  static constexpr uint64_t kBytesPerPixel = 4;
  static constexpr uint64_t kPrime0 = 0x9e3779b185ebca87ULL;
  static constexpr uint64_t kPrime1 = 0xc2b2ae3d27d4eb4fULL;
  static constexpr uint64_t kPrime2 = 0x165667b19e3779f9ULL;
  static constexpr uint64_t kPrime3 = 0x85ebca77c2b2ae63ULL;

  struct Hash128 {
    uint64_t a = 0;
    uint64_t b = 0;
    bool operator==(const Hash128& o) const noexcept { return a == o.a && b == o.b; }
    bool operator!=(const Hash128& o) const noexcept { return !(*this == o); }
  };

  static Hash128 mix_pair(uint64_t h0, uint64_t h1, size_t total) noexcept {
    Hash128 out;
    out.a = h0 ^ std::rotl(h1, 17) ^ (static_cast<uint64_t>(total) * kPrime2);
    out.b = h1 ^ std::rotl(h0, 31) ^ (static_cast<uint64_t>(total) * kPrime3);
    return out;
  }

  static Hash128 hash_full(const uint8_t* p, size_t total) noexcept {
    uint64_t h0 = 0xcbf29ce484222325ULL;
    uint64_t h1 = 0x84222325cbf29ce4ULL;
    size_t off = 0;
    for (; off + 16 <= total; off += 16) {
      uint64_t lo = 0, hi = 0;
      std::memcpy(&lo, p + off, 8);
      std::memcpy(&hi, p + off + 8, 8);
      h0 = (h0 ^ lo) * kPrime0;
      h1 = (h1 ^ hi) * kPrime1;
    }
    if (off < total) {
      uint8_t tail[16] = {};
      std::memcpy(tail, p + off, total - off);
      uint64_t lo = 0, hi = 0;
      std::memcpy(&lo, tail, 8);
      std::memcpy(&hi, tail + 8, 8);
      h0 = (h0 ^ lo) * kPrime0;
      h1 = (h1 ^ hi) * kPrime1;
    }
    return mix_pair(h0, h1, total);
  }

  static Hash128 hash_sparse(const uint8_t* p, size_t total) noexcept {
    // 小尺寸帧稀疏覆盖不足以代表全图，直接全量哈希（极小内存，耗时可忽略）。
    if (total < kSparseSamples * 64) return hash_full(p, total);
    uint64_t h0 = 0x517cc1b727220a95ULL;
    uint64_t h1 = 0x94d049bb133111ebULL;
    const size_t step = std::max<size_t>(64, (total / kSparseSamples) & ~static_cast<size_t>(63));
    for (size_t i = 0; i < kSparseSamples; ++i) {
      const size_t off = i * step;
      uint64_t lo = 0, hi = 0;
      std::memcpy(&lo, p + off, 8);
      std::memcpy(&hi, p + off + 8, 8);
      h0 = (h0 ^ lo) * kPrime0;
      h1 = (h1 ^ hi) * kPrime1;
    }
    // 额外覆盖尾部最后 16 字节（与首点共同覆盖首尾边缘变化）。
    uint64_t tail_lo = 0, tail_hi = 0;
    std::memcpy(&tail_lo, p + total - 16, 8);
    std::memcpy(&tail_hi, p + total - 8, 8);
    h0 = (h0 ^ tail_lo) * kPrime0;
    h1 = (h1 ^ tail_hi) * kPrime1;
    return mix_pair(h0, h1, total);
  }

  bool should_full_scan() const noexcept {
    const uint32_t period = idle_streak_ < kDeepIdleThreshold ? kMildFullScanEvery
                                                              : kDeepFullScanEvery;
    return (tick_count_ % period) == 0u;
  }

  bool has_baseline_ = false;
  uint32_t width_ = 0;
  uint32_t height_ = 0;
  uint64_t stride_ = 0;
  size_t total_ = 0;
  Hash128 full_hash_{};
  Hash128 sparse_hash_{};
  uint32_t idle_streak_ = 0;
  uint32_t tick_count_ = 0;
};

}  // namespace cider::devices::display
