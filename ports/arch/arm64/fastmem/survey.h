// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace cider::unrosetta2::fastmem {

// Private, serial JIT only. The owner must outlive ALL code emitted during
// Bind, including blocks run later with sampling suspended. Each load writes
// backwards, without a call or a change to flags. A full sample is discarded.
struct Survey {
  struct Event { uint64_t pc, va; };
  static constexpr size_t capacity = 131072;
  uint64_t remaining = 0;
  Event events[capacity];
  bool control = false, active = false;

  void start(bool selected) noexcept {
    active = selected;
    remaining = selected ? sizeof(events) : 0;
  }
  std::span<const Event> stop() noexcept {
    if (!std::exchange(active, false)) return {};
    const auto unused = std::exchange(remaining, 0) / sizeof(Event);
    return {events + unused, capacity - unused};
  }

  // Only inspected during code generation. Never set by the normal runner.
  static inline thread_local Survey* emitting = nullptr;
  struct Bind {
    explicit Bind(Survey& owner) : prior(std::exchange(emitting, &owner)) {}
    ~Bind() { emitting = prior; }
    Bind(const Bind&) = delete;
    Survey* prior;
  };
};
static_assert(offsetof(Survey, remaining) == 0 && offsetof(Survey, events) == 8 &&
              sizeof(Survey::Event) == 16);

}  // namespace cider::unrosetta2::fastmem
