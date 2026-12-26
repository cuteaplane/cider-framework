// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/threads/event_readiness_scan.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace es = cider::unrosetta2::thread::event_scan;
namespace {
constexpr uint64_t space = 7;
unsigned checks{}, groups{};
void check(bool ok, const char* expression, int line) {
  ++checks;
  if (!ok) throw std::runtime_error("line " + std::to_string(line) + ": " + expression);
}
#define CHECK(...) check(static_cast<bool>((__VA_ARGS__)), #__VA_ARGS__, __LINE__)

es::Note note(uint64_t id, es::Filter f) {
  es::Note n;
  n.registration = {space, id, 1};
  n.source = {space, id + 10000, 1};
  n.filter = f;
  return n;
}
es::Readiness ready(int64_t value = 1, uint32_t flags = 0, bool eof = false) {
  return {es::State::ready, value, flags, eof, 0};
}
es::Readiness stale() { return {es::State::stale, 0, 0, false, 70}; }

enum class Mode { normal, short_batch, empty, failed, negative_error, over_count,
                  wrong_query, malformed, stale_epoch, stale_source };

struct Poller final : es::Provider {
  Mode first_mode{Mode::normal}, later_mode{Mode::normal};
  std::vector<es::Query> sent;
  std::vector<size_t> lengths;
  std::vector<uint64_t> finished;
  std::vector<es::Outcome> outcomes;
  unsigned scan_batches{};
  int64_t value{17};
  uint64_t old_epoch{};
  bool* cancel_on_poll{};
  bool malformed_request{};
  Poller() {
    // No allocations from these noexcept callbacks. Bound tests to a few scans.
    sent.reserve(es::max_notes * 8);
    lengths.reserve(es::max_notes);
    finished.reserve(32);
    outcomes.reserve(32);
  }
  es::BatchResult poll(std::span<const es::Query> in, std::span<es::Reply> out) noexcept override {
    if (in.empty() || in.size() > es::max_poll || in.size() != out.size() ||
        sent.capacity() - sent.size() < in.size() || lengths.size() == lengths.capacity()) {
      malformed_request = true;
      return {0, 5};
    }
    for (size_t i = 0; i < in.size(); ++i) {
      if (!in[i].scan || (in[i].filter != es::Filter::machport && in[i].filter != es::Filter::proc) ||
          in[i].registration.space != space || in[i].source.space != space)
        malformed_request = true;
      sent.push_back(in[i]);
      out[i] = {in[i], ready(value)};
    }
    lengths.push_back(in.size());
    if (cancel_on_poll) *cancel_on_poll = true;
    const Mode mode = scan_batches++ == 0 ? first_mode : later_mode;
    switch (mode) {
      case Mode::normal: return {in.size(), 0};
      case Mode::short_batch: return {std::min(size_t{2}, in.size()), 0};
      case Mode::empty: return {0, 0};
      case Mode::failed: return {in.size(), 12}; // misleading payload must be ignored
      case Mode::negative_error: return {in.size(), -1};
      case Mode::over_count: return {in.size() + 1, 0};
      case Mode::wrong_query: ++out[in.size() - 1].query.source.generation; return {in.size(), 0};
      case Mode::malformed: out[0].readiness.err = 5; return {in.size(), 0};
      case Mode::stale_epoch: out[0].query.scan = old_epoch; return {in.size(), 0};
      case Mode::stale_source: out[0].readiness = stale(); return {in.size(), 0};
    }
    return {0, 5};
  }
  void finish(uint64_t epoch, es::Outcome outcome) noexcept override {
    if (finished.size() == finished.capacity()) { malformed_request = true; return; }
    finished.push_back(epoch);
    outcomes.push_back(outcome);
    scan_batches = 0;
  }
};

struct Recorder final : es::Observer {
  std::vector<es::Observation> log;
  size_t stop_at{}, cancel_at{}, stop_ready{};
  size_t delivered{};
  bool stop_requested{};
  Recorder() { log.reserve(es::max_notes); }
  bool cancelled() const noexcept override { return stop_requested; }
  es::Flow observe(const es::Observation& o) noexcept override {
    if (log.size() == log.capacity()) return es::Flow::cancel;
    log.push_back(o);
    if (o.readiness.state == es::State::ready) ++delivered;
    if (cancel_at && log.size() >= cancel_at) return es::Flow::cancel;
    if ((stop_at && log.size() >= stop_at) || (stop_ready && delivered >= stop_ready))
      return es::Flow::stop;
    return es::Flow::next;
  }
};

void check_finished(const Poller& p, const es::Summary& s, size_t finishes) {
  CHECK(!p.malformed_request);
  CHECK(p.finished.size() == finishes && p.outcomes.size() == finishes);
  if (finishes) CHECK(p.finished.back() == s.scan && p.outcomes.back() == s.outcome);
}
void expect_state(const Recorder& r, size_t i, es::State state, int error = 0) {
  CHECK(i < r.log.size());
  const auto& sample = r.log[i].readiness;
  CHECK(sample.state == state && sample.err == error);
  if (state != es::State::ready)
    CHECK(sample.data == 0 && sample.fflags == 0 && !sample.eof);
}

void lazy_and_local() {
  auto user = note(1, es::Filter::user);
  user.user = {true, 42, 0x12};
  const std::array input{user, note(2, es::Filter::machport), note(3, es::Filter::proc)};
  Poller p;
  Recorder early;
  early.stop_ready = 1;
  auto stop = es::scan(space, 0, input, p, early);
  CHECK(stop.outcome == es::Outcome::stopped && stop.observations == 1 && stop.ready == 1);
  CHECK(stop.batches == 0 && stop.queries == 0 && p.sent.empty() && p.finished.empty());
  CHECK(early.log[0].readiness == ready(42, 0x12));

  Recorder full;
  const auto all = es::scan(space, 0, input, p, full);
  CHECK(all.outcome == es::Outcome::complete && all.observations == 3 && all.ready == 3);
  CHECK(all.scan != stop.scan && all.batches == 1 && all.queries == 2);
  CHECK(p.sent.size() == 2 && p.sent[0].registration == input[1].registration &&
        p.sent[1].registration == input[2].registration);
  CHECK(full.log[0].readiness == ready(42, 0x12));
  CHECK(full.log[1].readiness == ready(17) && full.log[2].readiness == ready(17));
  check_finished(p, all, 1);
}

void user_timers_io() {
  std::vector<es::Note> notes;
  notes.reserve(12);
  auto u = note(1, es::Filter::user);
  u.user = {false, 33, 7};
  notes.push_back(u);
  u.registration.object = 2;
  u.user.triggered = true;
  notes.push_back(u);
  auto timer = note(3, es::Filter::timer);
  timer.timer = {true, 101, 5};
  notes.push_back(timer); // future
  timer.registration.object = 4;
  timer.timer = {true, 100, 0};
  notes.push_back(timer); // due one-shot
  timer.registration.object = 5;
  timer.timer = {true, 81, 5};
  notes.push_back(timer); // expirations: 81,86,91,96
  timer.registration.object = 6;
  timer.timer.armed = false;
  notes.push_back(timer);
  auto read = note(7, es::Filter::read);
  read.local_io = ready(42, 3, true);
  notes.push_back(read);
  auto write = note(8, es::Filter::write);
  notes.push_back(write);
  write.registration.object = 9;
  write.local_io = {es::State::error, 0, 0, false, 9};
  notes.push_back(write);
  read.registration.object = 10;
  read.source_live = false;
  notes.push_back(read);
  write.registration.object = 11;
  write.local_io = {es::State::not_ready, 123, 0, false, 0}; // contradictory sample
  notes.push_back(write);
  Poller p;
  Recorder r;
  const auto s = es::scan(space, 100, notes, p, r);
  CHECK(s.outcome == es::Outcome::complete && s.observations == notes.size() && s.ready == 4);
  CHECK(s.batches == 0 && s.queries == 0 && p.sent.empty());
  expect_state(r, 0, es::State::not_ready);
  CHECK(r.log[1].readiness == ready(33, 7));
  expect_state(r, 2, es::State::not_ready);
  CHECK(r.log[3].readiness == ready(1));
  CHECK(r.log[4].readiness == ready(4));
  expect_state(r, 5, es::State::not_ready);
  CHECK(r.log[6].readiness == ready(42, 3, true));
  expect_state(r, 7, es::State::not_ready);
  expect_state(r, 8, es::State::error, 9);
  expect_state(r, 9, es::State::stale, 70);
  expect_state(r, 10, es::State::error, 5);
  check_finished(p, s, 0);
  for (size_t i = 0; i < notes.size(); ++i) CHECK(r.log[i].registration == notes[i].registration);

  auto over = note(20, es::Filter::timer);
  over.timer = {true, 0, 1};
  Recorder max;
  CHECK(es::scan(space, std::numeric_limits<uint64_t>::max(), std::span(&over, 1), p, max).ready == 1);
  CHECK(max.log[0].readiness == ready(std::numeric_limits<int64_t>::max()));
}

void bounded_and_ordered() {
  std::vector<es::Note> notes;
  notes.reserve(es::max_notes + 1);
  for (size_t i = 0; i < es::max_notes; ++i)
    notes.push_back(note(i + 1, i % 2 ? es::Filter::proc : es::Filter::machport));
  Poller p;
  Recorder r;
  const auto s = es::scan(space, 0, notes, p, r);
  CHECK(s.outcome == es::Outcome::complete && s.observations == es::max_notes);
  CHECK(s.ready == es::max_notes && s.queries == es::max_notes);
  CHECK(s.batches == es::max_notes / es::max_poll && p.lengths.size() == s.batches);
  CHECK(p.sent.size() == notes.size() && r.log.size() == notes.size());
  for (size_t i = 0; i < p.lengths.size(); ++i) CHECK(p.lengths[i] == es::max_poll);
  for (size_t i = 0; i < notes.size(); ++i) {
    CHECK(p.sent[i].registration == notes[i].registration && p.sent[i].source == notes[i].source);
    CHECK(p.sent[i].filter == notes[i].filter && p.sent[i].scan == s.scan);
    CHECK(r.log[i].registration == notes[i].registration && r.log[i].readiness == ready(17));
  }
  check_finished(p, s, 1);

  notes.push_back(note(99999, es::Filter::proc));
  Recorder too_large;
  const auto rejected = es::scan(space, 0, notes, p, too_large);
  CHECK(rejected.outcome == es::Outcome::error && rejected.err == 22);
  CHECK(!rejected.batches && !rejected.observations && p.sent.size() == es::max_notes);
  Recorder bad_space;
  CHECK(es::scan(0, 0, std::span<const es::Note>{}, p, bad_space).err == 22);
  Recorder empty;
  const auto no_notes = es::scan(space, 0, std::span<const es::Note>{}, p, empty);
  CHECK(no_notes.outcome == es::Outcome::complete && no_notes.scan && !no_notes.batches);
  CHECK(p.finished.size() == 1);
}

void duplicates_stale_and_interest() {
  auto first = note(1, es::Filter::machport);
  first.enabled = false;
  auto valid = first;
  valid.enabled = true;
  valid.interest = 0x17;
  valid.threshold = 8;
  auto same_source = note(2, es::Filter::machport);
  same_source.source = valid.source; // distinct registration, not duplicate
  same_source.threshold = 9;
  auto old = note(3, es::Filter::proc);
  old.source_live = false;
  auto wrong_space = note(4, es::Filter::proc);
  wrong_space.source.space = space + 1;
  auto bad_id = note(5, es::Filter::proc);
  bad_id.source.generation = 0;
  auto disabled = note(6, es::Filter::proc);
  disabled.enabled = false;
  auto local = note(7, es::Filter::user);
  const std::array input{first, valid, valid, same_source, old, wrong_space, bad_id, disabled, local};
  Poller p;
  p.first_mode = Mode::stale_source;
  Recorder r;
  const auto s = es::scan(space, 0, input, p, r);
  CHECK(s.observations == 6 && s.skipped == 3 && s.queries == 2 && s.ready == 1);
  CHECK(p.sent.size() == 2);
  CHECK(p.sent[0].registration == valid.registration && p.sent[0].interest == 0x17 &&
        p.sent[0].threshold == 8 && p.sent[1].threshold == 9);
  expect_state(r, 0, es::State::stale, 70);
  CHECK(r.log[1].readiness == ready(17));
  expect_state(r, 2, es::State::stale, 70);
  expect_state(r, 3, es::State::error, 13);
  expect_state(r, 4, es::State::error, 22);
  expect_state(r, 5, es::State::not_ready);
  check_finished(p, s, 1);
}

void partial_and_error_batches() {
  std::vector<es::Note> input;
  for (size_t i = 0; i < es::max_poll + 3; ++i) {
    input.push_back(note(2 * i + 1, es::Filter::proc));
    input.push_back(note(2 * i + 2, es::Filter::user)); // local interleaving
  }
  for (const auto mode : {Mode::short_batch, Mode::empty, Mode::failed, Mode::negative_error,
                          Mode::over_count, Mode::wrong_query, Mode::malformed}) {
    Poller p;
    p.first_mode = mode;
    Recorder r;
    const auto s = es::scan(space, 0, input, p, r);
    CHECK(s.outcome == es::Outcome::complete && s.observations == input.size());
    CHECK(s.batches == 2 && s.queries == es::max_poll + 3);
    CHECK(p.lengths == std::vector<size_t>{es::max_poll, 3});
    const size_t prefix = mode == Mode::short_batch ? 2 : 0;
    CHECK(s.ready == prefix + 3);
    for (size_t i = 0; i < es::max_poll + 3; ++i) {
      const size_t idx = 2 * i;
      CHECK(r.log[idx].registration == input[idx].registration);
      if (i < prefix || i >= es::max_poll) CHECK(r.log[idx].readiness == ready(17));
      else expect_state(r, idx, es::State::unavailable, mode == Mode::failed ? 12 : 5);
      expect_state(r, idx + 1, es::State::not_ready);
      CHECK(p.sent[i].registration == input[idx].registration);
    }
    check_finished(p, s, 1);
  }
}

void freshness_and_cancellation() {
  const std::array input{note(1, es::Filter::proc), note(2, es::Filter::machport)};
  Poller p;
  Recorder r;
  auto first = es::scan(space, 0, input, p, r);
  CHECK(first.ready == 2 && r.log[0].readiness == ready(17));
  check_finished(p, first, 1);

  // Simulate a sleep/yield by ending the pass and providing a new readiness sample.
  p.value = 21;
  Recorder changed;
  auto second = es::scan(space, 1, input, p, changed);
  CHECK(second.scan != first.scan && changed.log[0].readiness == ready(21));
  CHECK(p.sent.size() == 4 && p.sent[2].scan == second.scan);
  check_finished(p, second, 2);

  // A delayed response from the earlier scan has the wrong nonce, even if the
  // source object number and generation are otherwise the same.
  p.first_mode = Mode::stale_epoch;
  p.old_epoch = first.scan;
  Recorder late;
  auto rejected = es::scan(space, 2, input, p, late);
  CHECK(rejected.scan != second.scan && rejected.ready == 0);
  expect_state(late, 0, es::State::unavailable, 5);
  expect_state(late, 1, es::State::unavailable, 5);
  check_finished(p, rejected, 3);

  p.first_mode = Mode::normal;
  Recorder already_cancelled;
  already_cancelled.stop_requested = true;
  auto early = es::scan(space, 3, input, p, already_cancelled);
  CHECK(early.outcome == es::Outcome::cancelled && !early.batches && !early.observations);
  CHECK(p.finished.size() == 3);

  Recorder cancelled_on_poll;
  p.cancel_on_poll = &cancelled_on_poll.stop_requested;
  auto polled = es::scan(space, 4, input, p, cancelled_on_poll);
  CHECK(polled.outcome == es::Outcome::cancelled && polled.batches == 1 && !polled.observations);
  CHECK(cancelled_on_poll.log.empty());
  check_finished(p, polled, 4);
  p.cancel_on_poll = nullptr;

  Recorder cancelled_after_one;
  cancelled_after_one.cancel_at = 1;
  auto cancelled = es::scan(space, 5, input, p, cancelled_after_one);
  CHECK(cancelled.outcome == es::Outcome::cancelled && cancelled.observations == 1 &&
        cancelled.batches == 1 && cancelled.queries == 2);
  check_finished(p, cancelled, 5);

  Recorder resumed;
  p.value = 99;
  auto final = es::scan(space, 6, input, p, resumed);
  CHECK(final.outcome == es::Outcome::complete && final.ready == 2 &&
        final.scan != cancelled.scan && final.batches == 1);
  CHECK(resumed.log[0].registration == input[0].registration &&
        resumed.log[1].registration == input[1].registration);
  CHECK(resumed.log[0].readiness == ready(99) && resumed.log[1].readiness == ready(99));
  check_finished(p, final, 6);
}

void stop_after_first_batch() {
  std::vector<es::Note> input;
  for (size_t i = 0; i < es::max_poll * 2 + 1; ++i) input.push_back(note(i + 1, es::Filter::proc));
  Poller p;
  Recorder stop;
  stop.stop_ready = 1;
  const auto early = es::scan(space, 0, input, p, stop);
  CHECK(early.outcome == es::Outcome::stopped && early.observations == 1);
  CHECK(early.batches == 1 && early.queries == es::max_poll && p.sent.size() == es::max_poll);
  check_finished(p, early, 1);
  Recorder again;
  p.value = 19;
  const auto next = es::scan(space, 1, input, p, again);
  CHECK(next.batches == 3 && next.queries == input.size() && next.observations == input.size());
  CHECK(next.scan != early.scan && p.sent[es::max_poll].registration == input.front().registration);
  CHECK(again.log[0].readiness == ready(19) && again.log.back().readiness == ready(19));
  check_finished(p, next, 2);
}
template<class F> void group(const char* name, F f) {
  const unsigned before = checks;
  f();
  ++groups;
  std::printf("PASS %s (%u checks)\n", name, checks - before);
}
} // namespace

int main() {
  try {
    group("lazy remote polling / output limit", lazy_and_local);
    group("local user, timers, read/write", user_timers_io);
    group("bounded 4096 notes and order", bounded_and_ordered);
    group("duplicates, stale objects and interests", duplicates_stale_and_interest);
    group("short, empty, failed and malformed batches", partial_and_error_batches);
    group("freshness, cancellation, reset", freshness_and_cancellation);
    group("stop after bounded batch", stop_after_first_batch);
    std::printf("PASS %u groups; %u checks\n", groups, checks);
    return 0;
  } catch (const std::exception& e) {
    std::fprintf(stderr, "FAIL after %u groups/%u checks: %s\n", groups, checks, e.what());
    return 1;
  }
}
