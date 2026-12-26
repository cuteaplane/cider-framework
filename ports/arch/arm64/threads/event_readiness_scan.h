// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstddef>
#include <cstdint>
#include <span>

namespace cider::unrosetta2::thread::event_scan {

// Only trusted, already authorized queue registrations and provider identities
// belong here. None of these numbers is a host descriptor, PID, or address.
struct Identity {
  uint64_t space{}, object{}, generation{};
  bool operator==(const Identity&) const = default;
};
enum class Filter { machport, proc, user, timer, read, write };
enum class State { not_ready, ready, stale, unavailable, error };

struct Readiness {
  State state{State::not_ready};
  int64_t data{};
  uint32_t fflags{};
  bool eof{};
  int err{}; // positive Darwin errno for stale/unavailable/error, 0 otherwise
  bool operator==(const Readiness&) const = default;
};
struct User {
  bool triggered{};
  int64_t data{};
  uint32_t fflags{};
};
struct Timer {
  bool armed{};
  uint64_t due_ns{}, interval_ns{}; // monotonic, interval 0 = one shot
};
struct Note {
  Identity registration, source;
  Filter filter{Filter::user};
  bool enabled{true};
  bool source_live{true}; // trusted lifecycle state, not a guest assertion
  uint32_t interest{};
  int64_t threshold{};
  User user;
  Timer timer;
  Readiness local_io; // explicit virtual READ/WRITE readiness, no host I/O
};

struct Query {
  uint64_t scan{};
  Identity registration, source;
  Filter filter{Filter::machport};
  uint32_t interest{};
  int64_t threshold{};
  bool operator==(const Query&) const = default;
};
struct Reply {
  Query query;
  Readiness readiness;
};
struct BatchResult {
  size_t count{}; // ordered prefix, no inferred readiness for missing results
  int err{}; // positive Darwin errno; any batch error invalidates its replies
};
enum class Outcome { complete, stopped, cancelled, error };
struct Observation {
  Identity registration, source;
  Filter filter;
  Readiness readiness;
};
enum class Flow { next, stop, cancel };
struct Summary {
  Outcome outcome{Outcome::complete};
  int err{}; // scan-level error only; per-note errors delivered to the observer
  uint64_t scan{};
  size_t observations{}, ready{}, batches{}, queries{}, skipped{};
};

struct Provider {
  virtual ~Provider() = default;
  // Called lazily for non-local notes only. Must revalidate source identity,
  // namespace and observation authority in its own virtual source directory.
  // Side-effect-free sampling: never dequeue or acknowledge readiness. An
  // answer must echo the complete query (including fresh scan and generation).
  // No host waits, real IPC, or use of guest IDs as host handles. A provider
  // may pin a consistent view for this scan; no cross-scan reuse is permitted.
  virtual BatchResult poll(std::span<const Query>, std::span<Reply>) noexcept = 0;
  // Called exactly once if poll was ever invoked (including error/cancel).
  // Drop any scan-specific provider view; never retain a span into this call.
  virtual void finish(uint64_t, Outcome) noexcept {}
};
struct Observer {
  virtual ~Observer() = default;
  // Cooperative cancellation checked between notes and after provider polling.
  virtual bool cancelled() const noexcept { return false; }
  // Every unique enabled note is visited in input order (including not-ready
  // or unavailable samples). Return stop at capacity; do not deliver stale
  // data as an event. No blocking, yielding, or reentrant queue mutation.
  virtual Flow observe(const Observation&) noexcept = 0;
};

inline constexpr size_t max_poll = 64;
inline constexpr size_t max_notes = 4096;

// One synchronous, bounded scan. Copies the input snapshot before polling and
// forgets all batches on every return. Do not suspend this function across a
// scheduler boundary. A new call after sleep/yield/cancellation obtains a
// fresh nonce and repeats authorization/sampling. This is not a claim that
// samples across separate batches are atomic; the trusted provider supplies
// that guarantee if required. Timers are sampled, never advanced/consumed.
Summary scan(uint64_t space, uint64_t now_ns, std::span<const Note>,
             Provider&, Observer&);

} // namespace cider::unrosetta2::thread::event_scan
