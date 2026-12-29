// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/fastmem/survey.h"
#include "arch/arm64/fastmem/window.h"

#include <map>

namespace cider::unrosetta2::fastmem {

struct Coverage {
  size_t reads = 0, eligible = 0, best = 0, first = 0, common = 0, reuse = 0;
  size_t locality = 0, stack = 0;
  uint64_t raw_begin = 0;
  Window::Range optimal{}, initial{};
  Window::Ticket ticket{};
};

struct Quantum {
  Coverage total;
  std::map<uint64_t, Coverage> sites;
};

// Events are in reverse execution order. Every PC has its own optimistic
// bound, but only total.optimal can be active for all PCs at the same time.
inline Quantum measure(const Guest& guest, std::span<const Survey::Event> events,
                       Window::Ticket prior = {}, Window::Ticket sp = {}) {
  Quantum q;
  const auto resolve = [&](Window::Ticket t) {
    const auto* m = t.epoch ? Window::eligible(guest, t.address) : nullptr;
    return m && m->epoch == t.epoch ? Window::range(*m, t.address) : Window::Range{};
  };
  const auto last = resolve(prior), stack = resolve(sp);
  struct ReadSite { uint64_t va; const Mapping* mapping; Coverage* site; };
  std::vector<ReadSite> reads;
  reads.reserve(events.size());
  for (auto it = events.rbegin(); it != events.rend(); ++it) {
    auto& site = q.sites[it->pc];
    const auto* m = Window::eligible(guest, it->va);
    for (auto* stats : {&q.total, &site}) {
      ++stats->reads;
      if (!m) continue;
      if (!stats->eligible) stats->initial = Window::range(*m, it->va);
      ++stats->eligible;
      stats->first += stats->initial.covers(it->va);
      stats->reuse += last.covers(it->va);
      stats->stack += stack.covers(it->va);
    }
    reads.push_back({it->va, m, &site});
  }

  // For each possible leftmost read, choose the latest page-aligned start
  // that still covers it. Near the mapping end anchor the ticket on the
  // last page instead. That clipped lease still reaches the end. Moving
  // the left edge forward never moves the right edge backward.
  const auto scan = [](auto begin, auto end, Coverage& stats) {
    auto right = begin, raw = begin;
    for (auto left = begin; left != end; ++left) {
      // Pure address locality ignores mapping boundaries and permissions.
      // Tagged/out-of-range VAs stay in the denominator, never in a hit.
      if (left->va > arch::arm64::kGuestAddressLimit - 8) break;
      const auto page = left->va & ~(kPageSize - 1);
      const auto base = std::min(page, arch::arm64::kGuestAddressLimit - Window::capacity);
      while (raw != end && raw->va <= base + Window::capacity - 8) ++raw;
      if (size_t(raw - left) > stats.locality) {
        stats.locality = raw - left;
        stats.raw_begin = base;
      }
      if (!left->mapping) continue;
      right = std::max(right, left);
      const auto& m = *left->mapping;
      const auto anchor = std::min((left->va & ~(kPageSize - 1)) + Window::capacity / 2,
                                   m.end - kPageSize);
      const auto span = Window::range(m, anchor);
      while (right != end && span.covers(right->va)) ++right;
      if (size_t(right - left) > stats.best) {
        stats.best = right - left;
        stats.optimal = span;
        stats.ticket = {anchor, m.epoch};
      }
    }
  };
  std::sort(reads.begin(), reads.end(), [](auto a, auto b) { return a.va < b.va; });
  scan(reads.begin(), reads.end(), q.total);
  for (const auto& r : reads)
    r.site->common += q.total.optimal.covers(r.va);
  q.total.common = q.total.best;
  std::sort(reads.begin(), reads.end(), [](auto a, auto b) {
    return a.site == b.site ? a.va < b.va : std::less<Coverage*>{}(a.site, b.site);
  });
  for (auto first = reads.begin(); first != reads.end();) {
    auto end = first + 1;
    while (end != reads.end() && end->site == first->site) ++end;
    scan(first, end, *first->site);
    first = end;
  }
  return q;
}

}  // namespace cider::unrosetta2::fastmem
