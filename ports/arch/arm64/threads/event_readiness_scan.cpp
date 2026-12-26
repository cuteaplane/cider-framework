// SPDX-License-Identifier: GPL-3.0-or-later
// Design reference: teamCreating/wsm (GPL-3.0), commit
// 697e412f620551f779b6ca6be27ccbb10743f21b src/runtime/events.rs:199-243.
// Independent implementation of bounded, lazy per-scan readiness sampling.
#include "event_readiness_scan.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <limits>
#include <new>
#include <unordered_set>
#include <vector>

namespace cider::unrosetta2::thread::event_scan {
namespace {
constexpr int invalid = 22, no_memory = 12, io_error = 5;
constexpr int stale_error = 70, denied = 13, overflow = 84;

std::atomic<uint64_t> next_scan{1};
uint64_t fresh_scan() noexcept {
  uint64_t n = next_scan.load(std::memory_order_relaxed);
  while (n != std::numeric_limits<uint64_t>::max()) {
    if (next_scan.compare_exchange_weak(n, n + 1, std::memory_order_relaxed)) return n;
  }
  return 0;
}
struct Hash {
  size_t operator()(const Identity& v) const noexcept {
    auto combine = [](size_t h, uint64_t x) noexcept {
      // Equality, not hash equality, determines registration identity.
      return h ^ (static_cast<size_t>(x) + size_t{0x9e3779b9} + (h << 6) + (h >> 2));
    };
    return combine(combine(combine(0, v.space), v.object), v.generation);
  }
};

bool known_filter(Filter f) noexcept {
  switch (f) {
    case Filter::machport: case Filter::proc: case Filter::user:
    case Filter::timer: case Filter::read: case Filter::write: return true;
  }
  return false;
}
bool remote(Filter f) noexcept {
  return f == Filter::machport || f == Filter::proc;
}
Readiness error(int e) noexcept { return {State::error, 0, 0, false, e}; }
Readiness unavailable(int e = io_error) noexcept { return {State::unavailable, 0, 0, false, e}; }
Readiness stale() noexcept { return {State::stale, 0, 0, false, stale_error}; }
bool identity_valid(const Identity& i) noexcept {
  return i.space && i.object && i.generation;
}
int note_error(uint64_t space, const Note& n) noexcept {
  if (!identity_valid(n.registration) || !identity_valid(n.source) || !known_filter(n.filter))
    return invalid;
  if (n.registration.space != space || n.source.space != space) return denied;
  return n.source_live ? 0 : stale_error;
}
bool valid_sample(const Readiness& r) noexcept {
  switch (r.state) {
    case State::ready: return r.err == 0;
    case State::not_ready: return !r.err && !r.data && !r.fflags && !r.eof;
    case State::stale:
      return r.err == stale_error && !r.data && !r.fflags && !r.eof;
    case State::unavailable: case State::error:
      return r.err > 0 && !r.data && !r.fflags && !r.eof;
  }
  return false;
}

Readiness local_readiness(const Note& n, uint64_t now_ns) noexcept {
  switch (n.filter) {
    case Filter::user:
      return n.user.triggered
          ? Readiness{State::ready, n.user.data, n.user.fflags, false, 0} : Readiness{};
    case Filter::timer: {
      if (!n.timer.armed || now_ns < n.timer.due_ns) return {};
      const uint64_t elapsed = now_ns - n.timer.due_ns;
      const uint64_t additional = n.timer.interval_ns ? elapsed / n.timer.interval_ns : 0;
      constexpr auto cap = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
      return {State::ready, static_cast<int64_t>(additional >= cap - 1 ? cap : additional + 1),
              0, false, 0};
    }
    case Filter::read: case Filter::write:
      return valid_sample(n.local_io) ? n.local_io : error(io_error);
    case Filter::machport: case Filter::proc: break;
  }
  return error(invalid);
}

Query query_for(uint64_t scan, const Note& n) noexcept {
  return {scan, n.registration, n.source, n.filter, n.interest, n.threshold};
}

// Per-call remote traversal. Fixed buffers prevent a provider from asking for
// more storage, and result alignment never depends on an untrusted count.
class Batch {
 public:
  Batch(uint64_t scan, Provider& p) noexcept : scan_(scan), provider_(p) {}
  ~Batch() { if (called_) provider_.finish(scan_, outcome_); }
  void finish(Outcome outcome) noexcept { outcome_ = outcome; }

  Readiness next(std::span<const size_t> remote_indices, std::span<const Note> notes,
                 Summary& summary) noexcept {
    if (cursor_ == count_) {
      count_ = std::min(max_poll, remote_indices.size() - offset_);
      if (!count_) return unavailable(); // internal inconsistency, never fabricate
      cursor_ = 0;
      for (size_t i = 0; i < count_; ++i)
        queries_[i] = query_for(scan_, notes[remote_indices[offset_ + i]]);
      offset_ += count_;
      replies_.fill({});
      samples_.fill(unavailable());
      called_ = true;
      ++summary.batches;
      summary.queries += count_;
      const auto r = provider_.poll(std::span(queries_).first(count_),
                                    std::span(replies_).first(count_));
      if (r.err) {
        samples_.fill(unavailable(r.err > 0 ? r.err : io_error));
      } else if (r.count <= count_) {
        // A malformed or misordered reply makes the batch unreliable. Missing
        // suffix entries remain unavailable; do not shift later replies.
        bool valid = true;
        for (size_t i = 0; i < r.count; ++i)
          if (!(replies_[i].query == queries_[i]) || !valid_sample(replies_[i].readiness)) {
            valid = false;
            break;
          }
        if (valid)
          for (size_t i = 0; i < r.count; ++i) samples_[i] = replies_[i].readiness;
      }
    }
    return samples_[cursor_++];
  }
 private:
  uint64_t scan_;
  Provider& provider_;
  size_t offset_{}, count_{}, cursor_{};
  bool called_{};
  Outcome outcome_{Outcome::error};
  std::array<Query, max_poll> queries_{};
  std::array<Reply, max_poll> replies_{};
  std::array<Readiness, max_poll> samples_{};
};
} // namespace

Summary scan(uint64_t space, uint64_t now_ns, std::span<const Note> input,
             Provider& provider, Observer& observer) {
  Summary summary;
  if (!space || input.size() > max_notes)
    return {Outcome::error, invalid};
  if (!(summary.scan = fresh_scan())) return {Outcome::error, overflow};
  if (observer.cancelled()) {
    summary.outcome = Outcome::cancelled;
    return summary;
  }
  std::vector<Note> notes;
  std::vector<size_t> remote_indices;
  // Copy active registrations before notifying any provider or observer. A
  // bound on input size caps all allocations, including duplicate tracking.
  try {
    notes.reserve(input.size());
    remote_indices.reserve(input.size());
    std::unordered_set<Identity, Hash> seen;
    seen.reserve(input.size());
    for (const auto& n : input) {
      if (!n.enabled || !seen.insert(n.registration).second) {
        ++summary.skipped;
        continue;
      }
      if (!note_error(space, n) && remote(n.filter))
        remote_indices.push_back(notes.size());
      notes.push_back(n);
    }
  } catch (const std::bad_alloc&) {
    summary.outcome = Outcome::error;
    summary.err = no_memory;
    return summary;
  }

  Batch batch(summary.scan, provider);
  for (const auto& n : notes) {
    if (observer.cancelled()) {
      summary.outcome = Outcome::cancelled;
      break;
    }
    Readiness sample;
    if (const int e = note_error(space, n); e)
      sample = e == stale_error ? stale() : error(e);
    else if (remote(n.filter))
      sample = batch.next(remote_indices, notes, summary);
    else
      sample = local_readiness(n, now_ns);
    if (observer.cancelled()) {
      summary.outcome = Outcome::cancelled;
      break;
    }
    ++summary.observations;
    if (sample.state == State::ready) ++summary.ready;
    const Flow flow = observer.observe({n.registration, n.source, n.filter, sample});
    if (flow == Flow::cancel || observer.cancelled()) {
      summary.outcome = Outcome::cancelled;
      break;
    }
    if (flow == Flow::stop) {
      summary.outcome = Outcome::stopped;
      break;
    }
  }
  batch.finish(summary.outcome);
  return summary;
}

} // namespace cider::unrosetta2::thread::event_scan
