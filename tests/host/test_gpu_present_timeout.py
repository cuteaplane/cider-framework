#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise gpu-host's present wait, timeout and late copy/completion reporting.

The production present(), present_none(), present_copied(), mark_shown_locked() and
present_answered() methods are compiled with a small device/DisplayOut fixture, plus
a gated check of the real post_present() wire message against the pinned reims
headers. A present whose caller timed out must still report its swap to DisplayOut
once when the device later schedules or answers its copy.
"""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / 'gpu/host/gpu-host.cpp').read_text()
CXX = os.environ.get('CXX', 'c++')


def function(source, signature):
    start = source.index(signature)
    brace = source.index('{', start)
    depth, end = 1, brace + 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]


def struct_body(source, signature):
    start = source.index(signature)
    end = source.index('};', start) + 2
    return source[start:end]


def enum_decl(source, signature):
    start = source.index(signature)
    end = source.index(';', start) + 1
    return source[start:end]


PREAMBLE = r'''
#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include "gpu/host/frame_trace.hpp"
#include "kernel/display_link.h"

constexpr int32_t kIOReturnSuccess = 0;
constexpr int32_t kIOReturnUnsupported = static_cast<int32_t>(0xE00002C7);
constexpr uint32_t RGFX_STATUS_OK = 0;
constexpr uint32_t RGFX_STATUS_INVALID_ARGUMENT = 1;
constexpr int kHiddenPresentWaitMs = 500;

struct RgfxPresentSurfaceWait {
  uint64_t event_obj_id;
  uint64_t value;
  uint32_t timeout_ms;
  uint32_t flags;
};

bool g_frame_hint = true;

static uint64_t record_now_ns() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return uint64_t(ts.tv_sec) * 1000000000ull + uint64_t(ts.tv_nsec);
}

template <class... Args>
static void say(const char*, Args...) {}

#define VERBOSE(...) ((void)0)

struct DisplayOut {
  bool visible = true;
  int hides = 0, forgets = 0, presented = 0;
  uint32_t present_swap = 0, forget_swap = 0;
  uint64_t present_target = 0;
  std::vector<uint32_t> drawn;

  void hide() { ++hides; visible = false; }
  bool showing() { return visible; }
  bool wait_until_showing(std::chrono::milliseconds) { return visible; }
  uint64_t display_period_ns() const { return 0; }
  void note_presented(uint32_t swap, uint64_t target) {
    ++presented; present_swap = swap; present_target = target;
  }
  void forget_presented(uint32_t swap) { ++forgets; forget_swap = swap; }
  void note_drawn(uint32_t swap) { drawn.push_back(swap); }
};

struct Perf {
  bool refresh_due(int64_t) { return false; }
};
struct Hint {
  void report(int64_t, int64_t, bool, bool) {}
};

struct Host {
  DisplayOut out;
  DisplayOut* display_out_ = &out;
  std::mutex present_lock_;
  std::condition_variable copy_changed_;
  std::atomic<uint64_t> hide_epoch_{0};
__COPY_STATE__
  std::map<uint64_t, CopyState> copies_;
__PRESENTED__
  std::map<uint64_t, Presented> presents_;
  uint32_t refused_surface_ = 0;
  uint32_t shown_surface_ = 0;
  uint64_t shown_seqno_ = 0;
  uint64_t shown_block_ = 0;
  uint32_t present_ids_ = 0;
  uint32_t presents_refused_ = 0;
  std::atomic<uint64_t> presents_not_drawn_{0};
  int present_drawn_ms_ = 30;
  Perf perf_;
  Hint frame_hint_;
  int placement_fd_ = -1;

  void apply_placement() {}

  // The device fixture: posts record the present and replicate post_present's
  // presents_/shown_ bookkeeping without a control ring.
  struct Posted {
    uint64_t seqno = 0;
    uint32_t surface = 0;
    bool signal = false;
    uint64_t event = 0, value = 0;
    uint32_t timeout = 0, flags = 0;
  };
  std::mutex posted_mu;
  std::condition_variable posted_cv;
  std::vector<Posted> posted;
  uint64_t posted_seqno = 0;

  uint64_t post_present(uint32_t surface, const RgfxPresentSurfaceWait* signal = nullptr,
                        uint32_t swap = 0, FrameTrace* = nullptr) {
    std::lock_guard<std::mutex> hold(posted_mu);
    const uint64_t seqno = ++posted_seqno;
    Posted p;
    p.seqno = seqno;
    p.surface = surface;
    if (signal) {
      p.signal = true;
      p.event = signal->event_obj_id;
      p.value = signal->value;
      p.timeout = signal->timeout_ms;
      p.flags = signal->flags;
    }
    posted.push_back(p);
    presents_[seqno] = Presented{surface, swap};
    shown_surface_ = surface;
    shown_seqno_ = seqno;
    shown_block_ = surface ? 0x5000 : 0;
    posted_cv.notify_all();
    return seqno;
  }

  bool wait_posted(size_t n) {
    std::unique_lock<std::mutex> hold(posted_mu);
    return posted_cv.wait_for(hold, std::chrono::seconds(5),
                              [&] { return posted.size() >= n; });
  }
  Posted post_at(size_t i) {
    std::lock_guard<std::mutex> hold(posted_mu);
    return posted.at(i);
  }
  // The service loop marks copies_ under present_lock_, then notifies after releasing it.
  bool service_copied(uint64_t seqno) {
    const bool wake = present_copied(seqno);
    if (wake) copy_changed_.notify_all();
    return wake;
  }
'''

TESTS = r'''
};

static double elapsed_ms(std::chrono::steady_clock::time_point t0) {
  return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
}

static void check(bool ok, const char* why) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", why);
    std::abort();
  }
}

// An early copy notice wakes the waiting present; its later COMPLETE answer must not
// report the same swap to DisplayOut a second time.
void early() {
  Host h;
  h.present_drawn_ms_ = 2000;
  uint64_t copied = 0;
  int32_t rc = -999;
  std::thread caller([&] {
    rc = h.present(7, &copied, 111, 8333333, 0, 42, 555);
  });
  check(h.wait_posted(1), "present must post");
  const Host::Posted p = h.post_at(0);
  check(p.surface == 7 && !p.signal, "present posts the surface");
  check(h.shown_surface_ == 7 && h.presents_.at(p.seqno).surface == 7 &&
            h.presents_.at(p.seqno).swap == 42 && !h.presents_.at(p.seqno).reported,
        "present bookkeeping");
  check(h.out.presented == 1 && h.out.present_swap == 42 && h.out.present_target == 555,
        "note_presented before posting");
  auto t0 = std::chrono::steady_clock::now();
  check(h.service_copied(p.seqno), "a waiting present tracks the copy");
  caller.join();
  check(elapsed_ms(t0) < 500, "early notice must wake before the wait");
  check(rc == kIOReturnSuccess && copied == 1, "early notice copies");
  check(h.out.drawn.size() == 1 && h.out.drawn[0] == 42, "swap reported once");
  check(h.copies_.empty(), "copy waiter released");
  check(h.present_answered(p.seqno, RGFX_STATUS_OK), "late COMPLETE still belongs to the present");
  check(h.out.drawn.size() == 1, "COMPLETE after early notice must not report again");
  check(!h.present_answered(p.seqno, RGFX_STATUS_OK), "present answer is consumed once");
}

// A present that timed out before its device completion still reports its swap when
// the COMPLETE arrives, and not again if the copy notice shows up later.
void late_complete() {
  Host h;
  h.present_drawn_ms_ = 25;
  uint64_t copied = 0;
  auto t0 = std::chrono::steady_clock::now();
  const int32_t rc = h.present(7, &copied, 0, 0, 0, 42, 0);
  check(elapsed_ms(t0) >= 20, "present waits for its picture");
  check(rc == kIOReturnSuccess && copied == 0, "timed out present is held, not failed");
  check(h.out.drawn.empty() && h.copies_.empty(), "no draw reported on timeout");
  check(h.presents_.size() == 1, "present stays pending for its answer");
  check(h.present_answered(1, RGFX_STATUS_OK), "COMPLETE answers the pending present");
  check(h.out.drawn.size() == 1 && h.out.drawn[0] == 42, "late COMPLETE reports the swap once");
  check(h.presents_.empty(), "answer consumes the present");
  check(!h.service_copied(1), "a late copy notice has no present left");
  check(h.out.drawn.size() == 1, "no duplicate shown report");
}

// A present that timed out before its early copy notice still reports its swap when
// the notice arrives; the later COMPLETE must not duplicate it.
void late_copy() {
  Host h;
  h.present_drawn_ms_ = 25;
  uint64_t copied = 0;
  check(h.present(7, &copied, 0, 0, 0, 42, 0) == kIOReturnSuccess && copied == 0,
        "timed out present is held");
  check(!h.service_copied(1), "no waiter tracks the late copy");
  check(h.out.drawn.size() == 1 && h.out.drawn[0] == 42, "late copy notice reports the swap");
  check(!h.service_copied(1), "duplicate copy notice is ignored");
  check(h.present_answered(1, RGFX_STATUS_OK), "COMPLETE still consumed");
  check(h.out.drawn.size() == 1, "COMPLETE after late copy must not report again");
  check(h.presents_.empty(), "present consumed");
}

// A refused present wakes its waiter as refused, forgets the presented swap, and a
// later answer for the same timed-out present reports nothing.
void refused() {
  Host h;
  h.present_drawn_ms_ = 2000;
  uint64_t copied = 99;
  int32_t rc = -999;
  std::thread caller([&] {
    rc = h.present(7, &copied, 0, 0, 0, 42, 0);
  });
  check(h.wait_posted(1), "present must post");
  const uint64_t first = h.post_at(0).seqno;
  check(h.present_answered(first, RGFX_STATUS_INVALID_ARGUMENT), "refusal answers the present");
  caller.join();
  check(rc == kIOReturnUnsupported && copied == 0, "refusal returns unsupported");
  check(h.out.forgets == 1 && h.out.forget_swap == 42 && h.out.drawn.empty(),
        "refused present is forgotten and not shown");
  check(h.refused_surface_ == 7, "refused surface remembered");
  // The same surface is not posted again until another surface shows.
  check(h.present(7, &copied, 0, 0, 0, 43, 0) == kIOReturnUnsupported, "refused surface not retried");
  check(h.posted.size() == 1, "no post for refused surface");
  // A different surface answers OK and clears the refusal memory.
  std::thread caller2([&] {
    rc = h.present(8, &copied, 0, 0, 0, 44, 0);
  });
  check(h.wait_posted(2), "other surface posts");
  const uint64_t second = h.post_at(1).seqno;
  check(h.service_copied(second), "copy notice wakes the waiting present");
  caller2.join();
  check(rc == kIOReturnSuccess && copied == 1, "other surface copied");
  check(h.out.drawn.size() == 1 && h.out.drawn[0] == 44, "other swap reported");
  check(h.present_answered(second, RGFX_STATUS_OK), "COMPLETE consumed after the copy notice");
  check(h.refused_surface_ == 0, "OK clears refused surface");
  check(h.out.drawn.size() == 1, "COMPLETE after copy notice does not report again");

  // A present that timed out and is later refused must not report a shown swap.
  Host late;
  late.present_drawn_ms_ = 20;
  check(late.present(7, &copied, 0, 0, 0, 42, 0) == kIOReturnSuccess && copied == 0,
        "second host times out");
  check(late.present_answered(1, RGFX_STATUS_INVALID_ARGUMENT), "late refusal answers");
  check(late.out.drawn.empty() && late.refused_surface_ == 7, "late refusal is not shown");
}

// COMPLETE is the frame shown at a refresh, not a copy notice: it wakes a waiting
// present promptly as Held (copied=0) and reports the swap shown once; a later copy
// notice finds no present left and cannot duplicate it.
void complete_held() {
  Host h;
  h.present_drawn_ms_ = 2000;
  uint64_t copied = 99;
  int32_t rc = -999;
  std::thread caller([&] { rc = h.present(7, &copied, 0, 0, 0, 42, 0); });
  check(h.wait_posted(1), "present must post");
  const uint64_t seqno = h.post_at(0).seqno;
  auto t0 = std::chrono::steady_clock::now();
  check(h.present_answered(seqno, RGFX_STATUS_OK), "COMPLETE answers the present");
  caller.join();
  check(elapsed_ms(t0) < 500, "COMPLETE wakes before the wait");
  check(rc == kIOReturnSuccess && copied == 0, "COMPLETE holds the source, not a copy");
  check(h.out.drawn.size() == 1 && h.out.drawn[0] == 42, "COMPLETE reports the swap shown once");
  check(h.presents_.empty(), "COMPLETE consumes the present");
  check(!h.service_copied(seqno), "late copy notice has no present left");
  check(h.out.drawn.size() == 1, "no duplicate shown report");
}

// A swap without a render wait has no render allowance: render_ms does not extend
// the copy wait, so an unanswered present returns Held after present_drawn_ms alone.
void no_render_wait() {
  Host h;
  h.present_drawn_ms_ = 25;
  uint64_t copied = 9;
  auto t0 = std::chrono::steady_clock::now();
  const int32_t rc = h.present(7, &copied, 0, 0, 0, 42, 0, nullptr, 1000, nullptr);
  const double ms = elapsed_ms(t0);
  check(rc == kIOReturnSuccess && copied == 0, "unanswered present is held");
  check(ms >= 20 && ms < 500, "no render allowance without a wait signal");
  check(h.present_answered(1, RGFX_STATUS_OK), "late COMPLETE reports the held swap");
  check(h.out.drawn.size() == 1 && h.out.drawn[0] == 42, "held swap reported shown once");
}

// Surface 0 hides and advances the epoch; stale presents do not post, and hide's
// completion never reports a swap.
void hide() {
  Host h;
  h.present_drawn_ms_ = 2000;
  uint64_t copied = 0;
  std::thread first([&] { h.present(7, &copied, 0, 0, 0, 42, 0); });
  check(h.wait_posted(1), "surface present posts");
  const uint64_t first_seq = h.post_at(0).seqno;
  h.service_copied(first_seq);
  first.join();
  check(h.out.drawn.size() == 1 && h.out.drawn[0] == 42, "first present drawn");
  const uint64_t old_epoch = h.hide_epoch_.load();

  const int32_t hide_rc = h.present(0, &copied, 0, 0, old_epoch, 0, 0);
  check(hide_rc == kIOReturnSuccess, "hide succeeds");
  check(h.hide_epoch_.load() == old_epoch + 1 && h.out.hides == 1, "hide advances epoch");
  check(h.posted.size() == 2 && h.post_at(1).surface == 0, "hide posts surface 0");
  const uint64_t hide_seq = h.post_at(1).seqno;
  check(h.present(9, &copied, 0, 0, old_epoch, 43, 0) == kIOReturnUnsupported,
        "stale epoch rejected after hide");
  check(h.posted.size() == 2, "stale present does not post");
  check(h.present_answered(hide_seq, RGFX_STATUS_OK), "hide completes");
  check(h.out.drawn.size() == 1, "hide completion reports no swap");
  // A hide with nothing shown posts nothing.
  Host empty;
  check(empty.present(0, &copied, 0, 0, 0, 0, 0) == kIOReturnSuccess, "empty hide succeeds");
  check(empty.out.hides == 1 && empty.posted.empty(), "empty hide posts nothing");
  // An old present that already posted remains answerable after a hide.
  h.present_answered(first_seq, RGFX_STATUS_OK);
}

// The wait releases present_lock_, so a hide/replace can post while a slow present
// waits for its copy.
void concurrent_hide() {
  Host h;
  h.present_drawn_ms_ = 1500;
  uint64_t copied = 0;
  int32_t rc = -999;
  std::thread caller([&] { rc = h.present(7, &copied, 0, 0, 0, 42, 0); });
  check(h.wait_posted(1), "slow present posted");
  const uint64_t first_seq = h.post_at(0).seqno;
  auto t0 = std::chrono::steady_clock::now();
  uint64_t hide_copied = 0;
  check(h.present(0, &hide_copied, 0, 0, 0, 0, 0) == kIOReturnSuccess, "hide during wait");
  check(elapsed_ms(t0) < 500, "hide is not serialized behind the copy wait");
  check(h.posted.size() == 2 && h.post_at(1).surface == 0, "hide posted during wait");
  h.service_copied(first_seq);
  caller.join();
  check(rc == kIOReturnSuccess && copied == 1, "slow present still completes");
  check(h.out.drawn.size() == 1 && h.out.drawn[0] == 42, "slow present reports its swap");
}

// present_none posts the clear only when a surface is shown and the releasing block
// is not excluded by a different shown block.
void none() {
  Host h;
  std::thread first([&] {
    uint64_t copied = 0;
    h.present_drawn_ms_ = 2000;
    h.present(7, &copied, 0, 0, 0, 42, 0);
  });
  check(h.wait_posted(1), "present posted");
  h.service_copied(1);
  first.join();
  check(h.shown_block_ == 0x5000, "shown block recorded");
  check(!h.present_none("other release", 0x6000), "unrelated block release keeps frame");
  check(h.posted.size() == 1, "unrelated release posts nothing");
  check(h.present_none("shown release", 0x5000), "shown block release clears");
  check(h.posted.size() == 2 && h.post_at(1).surface == 0 && h.shown_surface_ == 0,
        "present_none posted clear");
  check(!h.present_none("again", 0), "nothing shown means no clear");
}

// A host with no direct display, or one that stops showing, falls back with
// kIOReturnUnsupported and never posts a present.
void fallback() {
  Host none;
  none.display_out_ = nullptr;
  uint64_t copied = 9;
  check(none.present(7, &copied, 0, 0, 0, 42, 0) == kIOReturnUnsupported && copied == 0,
        "no display returns unsupported");
  check(none.posted.empty() && none.out.drawn.empty(), "no display posts nothing");

  Host hidden;
  hidden.out.visible = false;
  copied = 9;
  check(hidden.present(7, &copied, 0, 0, 0, 42, 0) == kIOReturnUnsupported && copied == 0,
        "hidden display returns unsupported");
  check(hidden.posted.empty() && hidden.out.drawn.empty() && hidden.out.hides == 0,
        "hidden display posts nothing");
}

// The frame render wait descriptor is passed through to the present message.
void signal() {
  Host h;
  h.present_drawn_ms_ = 2000;
  RgfxPresentSurfaceWait wait = {0x1234, 77, 1000, 0};
  uint64_t copied = 0;
  int32_t rc = -999;
  std::thread caller([&] {
    rc = h.present(7, &copied, 0, 0, 0, 42, 9, nullptr, 1000, &wait);
  });
  check(h.wait_posted(1), "signalled present posted");
  const Host::Posted p = h.post_at(0);
  check(p.signal && p.event == 0x1234 && p.value == 77 && p.timeout == 1000 && p.flags == 0,
        "signal forwarded to post_present");
  h.service_copied(p.seqno);
  caller.join();
  check(rc == kIOReturnSuccess && copied == 1, "signalled present completes");
}

int main(int argc, char** argv) {
  const std::string mode = argc > 1 ? argv[1] : "all";
  if (mode == "early") early();
  else if (mode == "late_complete") late_complete();
  else if (mode == "late_copy") late_copy();
  else if (mode == "refused") refused();
  else if (mode == "complete_held") complete_held();
  else if (mode == "no_render_wait") no_render_wait();
  else if (mode == "hide") hide();
  else if (mode == "concurrent_hide") concurrent_hide();
  else if (mode == "none") none();
  else if (mode == "fallback") fallback();
  else if (mode == "signal") signal();
  else if (mode == "all") {
    early(); late_complete(); late_copy(); refused(); complete_held();
    no_render_wait(); hide(); concurrent_hide(); none(); fallback(); signal();
  } else {
    std::fprintf(stderr, "unknown mode %s\n", mode.c_str());
    return 2;
  }
  std::printf("present lifecycle %s: ok\n", mode.c_str());
  return 0;
}
'''

WIRE_PREAMBLE = r'''
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <mutex>
#include <vector>

#include "reims_graphics_wire.h"
#include "gpu/host/gpu_host_linux_compat.h"
#include "gpu/host/frame_trace.hpp"
#include <cstdarg>

struct ControlMessage {
  const uint8_t* data;
  size_t size;
};

#define VERBOSE(...) ((void)0)
template <class... Args>
static void say(const char*, Args...) {}

struct WireHost {
  struct Block {
    uint64_t offset = 0;
    bool making = false;
    bool releasing = false;
    uint64_t cpu_gen = 0;
    uint64_t serial = 0;
    FrameTrace::Writer trace_writer;
  };
  std::mutex surface_lock_;
  std::map<uint32_t, Block> surfaces_;
  uint64_t shown_block_ = 0;
  uint32_t shown_surface_ = 0;
  uint64_t shown_seqno_ = 0;
  uint32_t present_ids_ = 0;
__PRESENTED__
  std::map<uint64_t, Presented> presents_;
  std::vector<uint8_t> last;
  uint64_t posted_seq = 0;

  template <class Gone>
  void post(ControlMessage message, uint32_t reply_type, std::vector<uint8_t>* = nullptr,
            uint64_t* out_seqno = nullptr, Gone = {}) {
    (void)reply_type;
    last.assign(message.data, message.data + message.size);
    ++posted_seq;
    if (out_seqno) *out_seqno = posted_seq;
  }
'''

WIRE_TESTS = r'''
};

static char line[512];
static void capture(const char* format, ...) {
  va_list args;
  va_start(args, format);
  std::vsnprintf(line, sizeof line, format, args);
  va_end(args);
}
static uint64_t now() { return 123; }

static void check(bool ok, const char* why) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", why);
    std::abort();
  }
}

int main() {
  WireHost h;
  // An uncached surface without a wait: the short RgfxPresentSurface only.
  FrameTrace uncached(capture, now, "present", 7, 0);
  uint64_t seq = h.post_present(7, nullptr, 0, &uncached);
  uncached.seqno = seq;
  uncached.finish(0);
  check(std::strncmp(line, "frame: ", 7) == 0, "uncached surface has no invented generation");
  check(seq == 1 && h.last.size() == sizeof(RgfxPresentSurface), "uncached present size");
  RgfxPresentSurface show{};
  std::memcpy(&show, h.last.data(), sizeof show);
  check(show.header.type == RGFX_CMD_PRESENT_SURFACE && show.display == 0 &&
            show.iosurface_id == 7 && show.transaction_id == 1 && show.flags == 0,
        "uncached present fields");
  check(h.shown_surface_ == 7 && h.shown_seqno_ == seq && h.shown_block_ == 0 &&
            h.presents_.at(seq).surface == 7 && h.presents_.at(seq).swap == 0,
        "uncached present bookkeeping");

  // A cached surface in place carries its CPU generation.
  h.surfaces_[7].offset = 0x5000;
  h.surfaces_[7].cpu_gen = 3;
  h.surfaces_[7].serial = 42;
  h.surfaces_[7].trace_writer.record(11, 12, 13);
  FrameTrace cached(capture, now, "present", 7, 0);
  seq = h.post_present(7, nullptr, 0, &cached);
  cached.seqno = seq;
  h.surfaces_[7].trace_writer.record(21, 22, 23);
  cached.finish(0);
  check(std::strcmp(line, "frame-source: seq=2 serial=42 cpu_gen=3 registrations=1 "
                          "writer_queue=11 writer_seq=12 registered_ns=13") == 0,
        "source snapshot excludes registrations after the post");
  check(h.last.size() == RGFX_PRESENT_SURFACE_GEN_OFFSET + sizeof(RgfxPresentSurfaceGen),
        "cached present carries the generation");
  RgfxPresentSurfaceGen gen{};
  std::memcpy(&gen, h.last.data() + RGFX_PRESENT_SURFACE_GEN_OFFSET, sizeof gen);
  check(gen.cpu_gen == 3 && h.shown_block_ == 0x5000, "cached generation and block");
  check(h.presents_.at(seq).surface == 7, "cached present tracked");

  // A cached surface with a render wait keeps its generation and appends the wait.
  RgfxPresentSurfaceWait wait{};
  wait.event_obj_id = 0x1234;
  wait.value = 77;
  wait.timeout_ms = 1000;
  wait.flags = 0;
  seq = h.post_present(7, &wait);
  check(h.last.size() == RGFX_PRESENT_SURFACE_WAIT_OFFSET + sizeof(RgfxPresentSurfaceWait),
        "signalled cached present carries the wait");
  check(RGFX_PRESENT_SURFACE_WAIT_OFFSET == 40 && sizeof(RgfxPresentSurfaceWait) == 24,
        "wait offsets are wire ABI");
  std::memcpy(&gen, h.last.data() + RGFX_PRESENT_SURFACE_GEN_OFFSET, sizeof gen);
  RgfxPresentSurfaceWait got{};
  std::memcpy(&got, h.last.data() + RGFX_PRESENT_SURFACE_WAIT_OFFSET, sizeof got);
  check(gen.cpu_gen == 3, "cached generation kept before wait");
  check(got.event_obj_id == 0x1234 && got.value == 77 && got.timeout_ms == 1000 &&
            (got.flags & RGFX_PRESENT_WAIT_NO_GEN) == 0,
        "cached wait flags");
  RgfxPresentSurface gen_show{};
  std::memcpy(&gen_show, h.last.data(), sizeof gen_show);
  check(gen_show.transaction_id == 3, "transaction ids advance");

  // An uncached surface with a wait still appends it and says the message carries no gen.
  seq = h.post_present(8, &wait);
  check(h.last.size() == RGFX_PRESENT_SURFACE_WAIT_OFFSET + sizeof(RgfxPresentSurfaceWait),
        "signalled uncached present carries the wait");
  std::memcpy(&show, h.last.data(), sizeof show);
  got = {};
  std::memcpy(&got, h.last.data() + RGFX_PRESENT_SURFACE_WAIT_OFFSET, sizeof got);
  check(show.iosurface_id == 8 && (got.flags & RGFX_PRESENT_WAIT_NO_GEN) != 0,
        "uncached signalled present asks for no generation");
  check(h.shown_block_ == 0, "uncached present has no block");

  // Hidden/cleared present: surface 0, no generation even if block table has entries.
  seq = h.post_present(0, nullptr);
  check(h.last.size() == sizeof(RgfxPresentSurface), "clear is the short present");
  std::memcpy(&show, h.last.data(), sizeof show);
  check(show.iosurface_id == 0 && h.shown_surface_ == 0 && h.shown_block_ == 0 &&
            h.presents_.at(seq).surface == 0,
        "clear bookkeeping");
  std::printf("present wire message: ok\n");
  return 0;
}
'''


def rvg_root():
    for name in ('GPU_HOST_RVG', 'DISPLAY_SIGNAL_RVG'):
        value = os.environ.get(name)
        if value and (Path(value) / 'crates/reims-vgpu-graphics/include/reims_graphics_wire.h').is_file():
            return Path(value)
    default = ROOT / 'work/src/reims-vgpu'
    if (default / 'crates/reims-vgpu-graphics/include/reims_graphics_wire.h').is_file():
        return default
    return None


def present_harness(source):
    methods = '\n'.join(function(source, signature) for signature in (
        '  int32_t present(uint32_t surface,',
        '  bool present_none(',
        '  bool present_copied(',
        '  void mark_shown_locked(',
        '  bool present_answered('))
    presented = struct_body(source, '  struct Presented {')
    copy_state = enum_decl(source, '  enum class CopyState :')
    host = (PREAMBLE.replace('__PRESENTED__', presented)
            .replace('__COPY_STATE__', copy_state) + methods + TESTS)
    return host


def wire_harness(source):
    presented = struct_body(source, '  struct Presented {')
    return (WIRE_PREAMBLE.replace('__PRESENTED__', presented)
            + function(source, '  uint64_t post_present(') + WIRE_TESTS)


@unittest.skipUnless(shutil.which(os.environ.get('CXX', 'c++')),
                     'requires a C++ compiler')
class PresentTimeoutTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.binary = cls.dir / 'present-lifecycle'
        cpp = cls.dir / 'present-lifecycle.cpp'
        cpp.write_text(present_harness(SOURCE))
        subprocess.run([CXX, '-std=c++17', '-O1', '-g', '-pthread', '-fsanitize=address,undefined',
                        '-fno-omit-frame-pointer', '-Wall', '-Wextra', '-Werror', '-Wno-unused-result',
                        '-I', str(ROOT), str(cpp), '-o', str(cls.binary)],
                       check=True, timeout=90)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_mode(self, mode):
        result = subprocess.run([str(self.binary), mode], text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_early_copy_wakes_and_complete_does_not_duplicate(self):
        self.run_mode('early')

    def test_late_complete_reports_timed_out_swap_once(self):
        self.run_mode('late_complete')

    def test_late_copy_notice_reports_timed_out_swap_once(self):
        self.run_mode('late_copy')

    def test_refusals_wake_and_are_not_shown(self):
        self.run_mode('refused')

    def test_complete_is_held_not_a_copy_ack(self):
        self.run_mode('complete_held')

    def test_no_render_allowance_without_signal(self):
        self.run_mode('no_render_wait')

    def test_hide_epoch_and_clear_completion(self):
        self.run_mode('hide')

    def test_copy_wait_does_not_serialize_hide(self):
        self.run_mode('concurrent_hide')

    def test_present_none_clear_rules(self):
        self.run_mode('none')

    def test_fallback_without_display_or_when_hidden(self):
        self.run_mode('fallback')

    def test_signal_forwarded(self):
        self.run_mode('signal')

    def test_pinned_wire_present_message(self):
        rvg = rvg_root()
        if rvg is None:
            self.skipTest('requires pinned reims headers (set GPU_HOST_RVG or prepare work/src/reims-vgpu)')
        cpp = self.dir / 'present-wire.cpp'
        binary = self.dir / 'present-wire'
        cpp.write_text(wire_harness(SOURCE))
        subprocess.run([CXX, '-std=c++17', '-O1', '-g', '-pthread', '-fsanitize=address,undefined',
                        '-fno-omit-frame-pointer', '-Wall', '-Wextra', '-Werror',
                        '-I', str(ROOT),
                        '-I', str(rvg / 'crates/reims-vgpu-graphics/include'),
                        '-I', str(rvg / 'crates/reims-vgpu-c/include'),
                        str(cpp), '-o', str(binary)],
                       check=True, timeout=90)
        result = subprocess.run([str(binary)], text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == '__main__':
    unittest.main()
