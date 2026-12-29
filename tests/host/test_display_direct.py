#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise gpu-host's Linux --gpu-direct DisplayOut path and its host compilation.

Compiles the real gpu/host/display_out.hpp Linux branch against the pinned
reims_vgpu.h and runs the shown-swap queue, input bridge (IDNP/IDPT/IDCR/IDKY),
reconnect, bounded input ring and shutdown paths. Also syntax-checks gpu-host.cpp
against the pinned reims headers. Skipped when the prepared headers are absent.
"""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CXX = os.environ.get('CXX', 'c++')

HARNESS = r'''
#include <signal.h>
#include <poll.h>
// Intercept at the call site. Fortified glibc can redirect ppoll to
// __ppoll_chk, leaving a linker wrapper for ppoll unused.
static int timer_ppoll(pollfd*, nfds_t, const timespec*, const sigset_t*);
#define ppoll timer_ppoll
#include "display_out.hpp"
#undef ppoll
#include <cassert>
#include <cstdio>
#include <cstring>
#include <chrono>
#include <future>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

static void say(const char* fmt, ...) { (void)fmt; }

// Only intercept the producer's eventfd writes while the consumer is
// parked in delay_after_motion. Interrupt the sole wake of a new burst.
static thread_local bool watch_wake, interrupt_wake;
static thread_local unsigned wakes;
extern "C" ssize_t __real_write(int, const void*, size_t);
extern "C" ssize_t __wrap_write(int fd, const void* p, size_t n) {
  if (watch_wake && n == sizeof(uint64_t)) {
    if (interrupt_wake) {
      interrupt_wake = false;
      errno = EINTR;
      return -1;
    }
    ++wakes;
  }
  return __real_write(fd, p, n);
}

static void check(bool ok, const char* why) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", why);
    std::abort();
  }
}

// Drive the real input loop through delayed ppoll timeouts without
// depending on the host scheduler. Enabled only after the panel connects.
static std::atomic<int64_t> fake_ns{0};
static std::atomic<unsigned> drag_waits{0};
extern "C" int __real_clock_gettime(clockid_t, timespec*);
extern "C" int __wrap_clock_gettime(clockid_t id, timespec* ts) {
  const auto now = fake_ns.load();
  if (id != CLOCK_MONOTONIC || !now) return __real_clock_gettime(id, ts);
  *ts = {now / 1000000000, now % 1000000000};
  return 0;
}
static int timer_ppoll(pollfd* fds, nfds_t n, const timespec* ts, const sigset_t* mask) {
  if (!fake_ns || !ts) return ppoll(fds, n, ts, mask);
  const int64_t wait = ts->tv_sec * 1000000000LL + ts->tv_nsec;
  const unsigned i = drag_waits++;
  // At 20 Hz, absorb a 2 ms overrun but restart after missing a full period.
  check(wait == (i == 1 ? 48000000 : 50000000), "drag deadline drift or catch-up");
  fake_ns += wait + (i == 0 ? 2000000 : 60000000);
  return 0;
}

static uint32_t le32(const uint8_t* p) {
  return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
static float lef32(const uint8_t* p) {
  uint32_t b = le32(p);
  float f;
  std::memcpy(&f, &b, 4);
  return f;
}
static double ms_since(std::chrono::steady_clock::time_point t0) {
  return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
}

static int listen_at(const char* path) {
  unlink(path);
  int srv = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (srv < 0) return -1;
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (std::strlen(path) >= sizeof addr.sun_path) { close(srv); return -1; }
  std::strncpy(addr.sun_path, path, sizeof addr.sun_path - 1);
  if (bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || listen(srv, 4) != 0) {
    close(srv);
    return -1;
  }
  return srv;
}

static int accept_timeout(int srv, int timeout_ms) {
  pollfd p{srv, POLLIN, 0};
  if (poll(&p, 1, timeout_ms) <= 0) return -1;
  return accept4(srv, nullptr, nullptr, SOCK_CLOEXEC);
}

static bool read_full(int fd, void* buf, size_t n, int timeout_ms) {
  uint8_t* p = static_cast<uint8_t*>(buf);
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (n) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - std::chrono::steady_clock::now()).count();
    if (left <= 0) return false;
    pollfd q{fd, POLLIN, 0};
    const int pr = poll(&q, 1, static_cast<int>(left));
    if (pr <= 0) return false;
    const ssize_t r = recv(fd, p, n, 0);
    if (r <= 0) return false;
    p += r;
    n -= static_cast<size_t>(r);
  }
  return true;
}

static bool no_data(int fd, int wait_ms) {
  pollfd p{fd, POLLIN, 0};
  return poll(&p, 1, wait_ms) <= 0;
}

void shown_and_spec() {
  DisplayOut out(say);
  check(!out.start(640, 360, "relay-command"), "non-direct spec is refused");
  check(!out.showing() && out.window() == nullptr && out.width() == 640 && out.height() == 360,
        "refused spec does not open a direct window");
  check(!out.wait_until_showing(std::chrono::milliseconds(1)), "refused spec does not show");
  check(out.start(640, 360, "direct"), "direct spec starts");
  check(out.showing() && out.wait_until_showing(std::chrono::milliseconds(0)),
        "direct window shows at once");
  check(out.window() == nullptr && out.width() == 640 && out.height() == 360 &&
            out.display_period_ns() == 0,
        "direct geometry and period");
  const RvgWindowCallbacks* cbs = out.callbacks();
  check(cbs && cbs->ctx == &out && cbs->struct_size == sizeof(*cbs) &&
            cbs->pointer && cbs->wheel && cbs->scroll && cbs->key && cbs->close,
        "direct window callbacks");

  using Shown = DisplayOut::Shown;
  Shown shown[8];
  auto t0 = std::chrono::steady_clock::now();
  check(out.take_shown(shown, 8, 40, 0) == 0, "empty shown queue times out");
  const double waited = ms_since(t0);
  check(waited >= 30 && waited < 1000, "take_shown waits its timeout");
  out.note_drawn(0);
  check(out.take_shown(shown, 8, 5, 0) == 0, "swap 0 is not reported");
  out.note_drawn(11);
  out.note_drawn(12);
  check(out.take_shown(shown, 8, 50, 0) == 2, "queued swaps drained");
  check(shown[0].swap == 11 && shown[1].swap == 12 && shown[0].glass_ns > 0 &&
            shown[0].glass_ns <= shown[1].glass_ns,
        "showed swaps in order");
  check(shown[0].lead_ns == 0 && shown[0].budget == 0 && shown[0].delivery == 0 &&
            shown[1].lead_ns == 0,
        "no fabricated timing extras");
  for (int i = 0; i < 100; ++i) out.note_drawn(static_cast<uint32_t>(100 + i));
  check(out.take_shown(shown, 8, 50, 0) == 8, "newest swaps after queue cap");
  check(shown[0].swap == 136 && shown[7].swap == 143, "queue keeps newest swaps oldest first");
  int drained = 0;
  for (;;) {
    const int k = out.take_shown(shown, 8, 0, 0);
    if (k <= 0) break;
    for (int i = 0; i < k; ++i) check(shown[i].swap == static_cast<uint32_t>(144 + drained + i), "drain order");
    drained += k;
  }
  check(drained == 56, "queue cap keeps 64 swaps");

  uint32_t got_swap = 0;
  double wait_ms = 0;
  std::thread waiter([&] {
    Shown one[4];
    auto s = std::chrono::steady_clock::now();
    const int k = out.take_shown(one, 4, 3000, 0);
    wait_ms = ms_since(s);
    check(k == 1, "waiter receives one swap");
    got_swap = one[0].swap;
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  out.note_drawn(77);
  waiter.join();
  check(got_swap == 77 && wait_ms < 1500, "note_drawn wakes take_shown early");
  out.note_presented(77, 123456);
  out.forget_presented(77);
  out.hide();
  check(out.start(320, 200, "direct"), "restart direct keeps working");
  check(out.width() == 320 && out.height() == 200, "restart geometry");
}

void input_bridge(const char* path) {
  int srv = listen_at(path);
  check(srv >= 0, "listen panel socket");
  DisplayOut out(say);
  check(out.start(640, 360, std::string("direct:") + path), "start direct with panel input");
  int c = accept_timeout(srv, 2000);
  check(c >= 0, "input bridge connects");
  uint8_t rec[20];
  check(read_full(c, rec, 20, 1000), "IDNP arrives");
  check(le32(rec) == DisplayOut::kMagicNoPictures && le32(rec + 4) == 1, "IDNP opt-out=1");

  const RvgWindowCallbacks* cb = out.callbacks();
  cb->pointer(cb->ctx, 320, 180, 640, 360, 5);
  cb->pointer(cb->ctx, 700, 400, 640, 360, 2);
  cb->pointer(cb->ctx, 0, 0, 0, 0, 1);  // zero dimensions: ignored
  cb->wheel(cb->ctx, 1, -2);
  RvgWindowScroll scroll{};
  scroll.struct_size = sizeof scroll;
  scroll.dy = 1280;
  scroll.dx = -2560;
  cb->scroll(cb->ctx, &scroll);
  RvgWindowScroll notched{};
  notched.struct_size = sizeof notched;
  notched.notches_dy = 2;
  notched.notches_dx = -3;
  cb->scroll(cb->ctx, &notched);
  RvgWindowScroll zero{};
  zero.struct_size = sizeof zero;
  cb->scroll(cb->ctx, &zero);
  cb->scroll(cb->ctx, nullptr);
  cb->key(cb->ctx, 0x28, true);
  cb->key(cb->ctx, 0x28, false);

  uint8_t all[7 * 20];
  check(read_full(c, all, sizeof all, 1000), "input records arrive");
  // pointer: normalized 0.5, 0.5 with buttons
  check(le32(all) == DisplayOut::kMagicPointer && le32(all + 4) == 5 && le32(all + 8) == 1,
        "pointer record header");
  check(lef32(all + 12) == 0.5f && lef32(all + 16) == 0.5f, "pointer normalized");
  // pointer clamped at the far edge
  check(le32(all + 20) == DisplayOut::kMagicPointer && le32(all + 24) == 2 &&
            le32(all + 28) == 1 && lef32(all + 32) == 1.0f && lef32(all + 36) == 1.0f,
        "pointer clamps to [0,1]");
  check(le32(all + 40) == DisplayOut::kMagicWheel && lef32(all + 44) == 1.0f &&
            lef32(all + 48) == -2.0f,
        "wheel notches");
  check(le32(all + 60) == DisplayOut::kMagicWheel &&
            lef32(all + 64) == 1280.0f / 2560.0f && lef32(all + 68) == -1.0f,
        "smooth scroll converted to notches");
  check(le32(all + 80) == DisplayOut::kMagicWheel && lef32(all + 84) == 2.0f &&
            lef32(all + 88) == -3.0f,
        "scroll prefers explicit notches");
  check(le32(all + 100) == DisplayOut::kMagicKey && le32(all + 104) == 0x07 &&
            le32(all + 108) == 0x28 && le32(all + 112) == 1,
        "key down");
  check(le32(all + 120) == DisplayOut::kMagicKey && le32(all + 124) == 0x07 &&
            le32(all + 128) == 0x28 && le32(all + 132) == 0,
        "key up");
  check(no_data(c, 60), "ignored inputs emit nothing");

  // Peer disconnect: the bridge reconnects and re-sends its IDNP opt-in.
  close(c);
  c = accept_timeout(srv, 3000);
  check(c >= 0, "input bridge reconnects");
  check(read_full(c, rec, 20, 1000), "reconnect IDNP");
  check(le32(rec) == DisplayOut::kMagicNoPictures && le32(rec + 4) == 1, "reconnect opt-out=1");
  cb->key(cb->ctx, 0x29, true);
  check(read_full(c, rec, 20, 1000) && le32(rec) == DisplayOut::kMagicKey &&
            le32(rec + 8) == 0x29 && le32(rec + 12) == 1,
        "input after reconnect");
  // Huge ring overflow drops the oldest inputs without blocking the caller.
  auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < 50000; ++i) cb->key(cb->ctx, static_cast<uint16_t>(i), true);
  check(ms_since(t0) < 1000, "enqueue is non-blocking under backlog");
  close(c);
  close(srv);
  unlink(path);
}

// The trace callback runs on the input thread, outside its ring lock. Hold
// it just after the first displacement arms the timer so the next drain
// sees several moves together and a deadline that has already passed.
static std::promise<void> first_motion, resume_input;
static void delay_after_motion(const char* fmt, ...) {
  static int points = 0;
  if (std::strncmp(fmt, "frame-pointer:", 14) != 0 || ++points != 2) return;
  first_motion.set_value();
  resume_input.get_future().wait();
}

void drag_motion(const char* path, const char* setting, bool paced, bool late = false) {
  if (setting) setenv("CIDER_GPU_DRAG_HZ", setting, 1);
  else unsetenv("CIDER_GPU_DRAG_HZ");
  int srv = listen_at(path);
  check(srv >= 0, "listen for drag test");
  DisplayOut out(late ? delay_after_motion : say);
  check(out.start(256, 256, std::string("direct:") + path), "start drag bridge");
  int c = accept_timeout(srv, 2000);
  uint8_t rec[20];
  auto expect = [&](uint32_t magic) {
    check(c >= 0 && read_full(c, rec, sizeof rec, 2000) && le32(rec) == magic, "drag record type");
  };
  expect(DisplayOut::kMagicNoPictures);
  const auto* cb = out.callbacks();
  auto move = [&](int x, int buttons) { cb->pointer(cb->ctx, x, 0, 256, 256, buttons); };
  auto point = [&](int x, uint32_t buttons) {
    expect(DisplayOut::kMagicPointer);
    if (le32(rec + 4) != buttons || lef32(rec + 12) != x / 256.f) {
      std::fprintf(stderr, "expected %d mask %u, got %g mask %u\n", x, buttons,
                   256 * lef32(rec + 12), le32(rec + 4));
      check(false, "drag position and buttons");
    }
  };
  if (setting && std::strcmp(setting, "20") == 0 && !late) {
    fake_ns = 1000000000;
    for (int i = 0; i < 5; ++i) {
      move(i, 1);
      point(i, 1);
    }
    fake_ns = 0;
    check(drag_waits == 3, "expected three paced movements");
    move(5, 0);
    point(5, 0);
    close(c);
    close(srv);
    unlink(path);
    return;
  }
  move(0, 1);
  move(1, 1);
  if (late) {
    check(first_motion.get_future().wait_for(std::chrono::seconds(2)) == std::future_status::ready,
          "input thread reached first motion");
    watch_wake = interrupt_wake = true;
  }
  for (int i = 2; i < 5; ++i) move(i, 1);
  if (late) {
    watch_wake = false;
    check(!interrupt_wake && wakes == 1, "retry interrupted wake once and batch the rest");
    std::this_thread::sleep_for(std::chrono::milliseconds(60));  // past the 20 Hz deadline
    resume_input.set_value();
  }
  point(0, 1);  // Press and first displacement are immediate.
  point(1, 1);
  if (!paced) { point(2, 1); point(3, 1); }
  else if (!late) check(no_data(c, 40), "motion waits for deadline");
  point(4, 1);  // Even a late wake must send the latest position, not point 2.
  if (late) {
    move(5, 0);
    point(5, 0);
  } else if (paced) {
    move(5, 1);
    move(6, 1);
    move(7, 0);
    point(6, 1);
    point(7, 0);
    move(8, 0);
    move(9, 0);
    point(8, 0);
    point(9, 0);
    for (int i = 10; i <= 13; ++i) move(i, 1);
    cb->key(cb->ctx, 0x29, true);
    point(10, 1);
    point(11, 1);
    point(13, 1);
    expect(DisplayOut::kMagicKey);
    for (int i = 14; i <= 16; ++i) move(i, 1);
    cb->wheel(cb->ctx, 1, 0);
    point(14, 1);
    point(16, 1);
    expect(DisplayOut::kMagicWheel);
    for (int i = 17; i <= 19; ++i) move(i, 1);
    move(20, 3);
    move(21, 3);
    point(17, 1);
    point(19, 1);
    point(20, 3);
    point(21, 3);
    for (int i = 22; i <= 24; ++i) move(i, 1);
    point(22, 1);
    point(23, 1);
    check(no_data(c, 30), "pending motion before disconnect");
    close(c);
    c = accept_timeout(srv, 3000);
    expect(DisplayOut::kMagicNoPictures);
    check(no_data(c, 550), "old drag does not leak into new connection");
  }
  close(c);
  close(srv);
  unlink(path);
}

void overflow_and_shutdown(const char* path) {
  DisplayOut out(say);
  check(out.start(640, 360, std::string("direct:") + path), "start overflow direct");
  for (int i = 0; i < 1050; ++i) out.callbacks()->key(out.callbacks()->ctx, static_cast<uint16_t>(i), true);
  int srv = listen_at(path);
  check(srv >= 0, "late listener");
  int c = accept_timeout(srv, 3000);
  check(c >= 0, "input thread retries until listener exists");
  uint8_t idnp[20];
  check(read_full(c, idnp, 20, 1000) && le32(idnp) == DisplayOut::kMagicNoPictures, "overflow IDNP");
  std::vector<uint8_t> got(1024 * 20);
  check(read_full(c, got.data(), got.size(), 2000), "bounded ring delivers 1024 records");
  for (int i = 0; i < 1024; ++i) {
    const uint8_t* r = got.data() + 20 * i;
    check(le32(r) == DisplayOut::kMagicKey && le32(r + 8) == static_cast<uint32_t>(1050 - 1024 + i),
          "ring drops oldest and preserves newest order");
  }
  check(no_data(c, 60), "ring holds at most 1024 records");
  close(c);
  close(srv);

  // Shutdown while the bridge has a write backlog must not wait on the socket.
  DisplayOut* heap = new DisplayOut(say);
  check(heap->start(640, 360, std::string("direct:") + path), "start backlog direct");
  srv = listen_at(path);
  c = accept_timeout(srv, 3000);
  check(c >= 0, "accept backlog bridge");
  check(read_full(c, idnp, 20, 1000), "backlog IDNP");
  int small = 1024;
  setsockopt(c, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
  for (int i = 0; i < 50000; ++i)
    heap->callbacks()->key(heap->callbacks()->ctx, static_cast<uint16_t>(i), true);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  auto t0 = std::chrono::steady_clock::now();
  delete heap;
  check(ms_since(t0) < 500, "shutdown does not block on a full input socket");
  close(c);
  close(srv);
  unlink(path);

  // Shutdown while retrying a missing listener is also prompt.
  auto t1 = std::chrono::steady_clock::now();
  {
    DisplayOut missing(say);
    check(missing.start(640, 360, "direct:/nonexistent/idroid-panel-sock"), "start missing listener");
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
  }
  check(ms_since(t1) < 700, "shutdown wakes a reconnecting input thread");
}

void close_requests_sigterm() {
  // gpu-host blocks SIGTERM and waits for it on its sigwait thread (exit_on_sigterm);
  // the window's close callback must deliver a process-wide SIGTERM that wakes it.
  pid_t pid = fork();
  check(pid >= 0, "fork close probe");
  if (pid == 0) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &set, nullptr);
    std::thread waiter([&] {
      int sig = 0;
      if (sigwait(&set, &sig) == 0 && sig == SIGTERM) _exit(0);
      _exit(5);
    });
    waiter.detach();
    DisplayOut out(say);
    if (!out.start(320, 200, "direct")) _exit(6);
    out.callbacks()->close(out.callbacks()->ctx);
    std::this_thread::sleep_for(std::chrono::seconds(2));
    _exit(4);
  }
  int status = 0;
  check(waitpid(pid, &status, 0) == pid, "wait close probe");
  check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "close callback wakes sigwait with SIGTERM");
}

int main(int argc, char** argv) {
  if (argc != 3) return 2;
  shown_and_spec();
  input_bridge(argv[1]);
  drag_motion(argv[1], "2", true);
  drag_motion(argv[1], "20", true);
  drag_motion(argv[1], "6x", false);
  drag_motion(argv[1], "0", false);
  drag_motion(argv[1], "241", false);
  drag_motion(argv[1], nullptr, false);
  overflow_and_shutdown(argv[2]);
  close_requests_sigterm();
  setenv("UNROSETTA2_TRACE_TIMELINE", "1", 1);
  drag_motion(argv[1], "20", true, true);
  std::printf("display direct: ok\n");
  return 0;
}
'''


def rvg_root():
    for name in ('GPU_HOST_RVG', 'DISPLAY_SIGNAL_RVG'):
        value = os.environ.get(name)
        if value and (Path(value) / 'crates/reims-vgpu-c/include/reims_vgpu.h').is_file():
            return Path(value)
    default = ROOT / 'work/src/reims-vgpu'
    if (default / 'crates/reims-vgpu-c/include/reims_vgpu.h').is_file():
        return default
    return None


@unittest.skipUnless(shutil.which(CXX), 'requires a C++ compiler')
class DisplayDirectTest(unittest.TestCase):
    def headers(self):
        rvg = rvg_root()
        if rvg is None:
            self.skipTest('requires pinned reims headers (set GPU_HOST_RVG or prepare work/src/reims-vgpu)')
        return rvg

    def test_display_out_linux_shown_and_input(self):
        rvg = self.headers()
        with tempfile.TemporaryDirectory() as temporary:
            d = Path(temporary)
            cpp, binary = d / 'direct.cpp', d / 'direct'
            cpp.write_text(HARNESS)
            subprocess.run([CXX, '-std=c++17', '-O1', '-g', '-pthread', '-fsanitize=address,undefined',
                            '-fno-omit-frame-pointer', '-Wall', '-Wextra', '-Werror',
                            '-I', str(ROOT / 'gpu/host'), '-I', str(ROOT / 'kernel'),
                            '-I', str(rvg / 'crates/reims-vgpu-c/include'),
                            str(cpp), '-Wl,--wrap=write,--wrap=clock_gettime', '-o', str(binary)],
                           check=True, timeout=90)
            result = subprocess.run([str(binary), str(d / 'panel.sock'), str(d / 'queue.sock')],
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=40)
            self.assertEqual(result.returncode, 0, result.stdout)

    def test_gpu_host_linux_translation_unit_compiles(self):
        rvg = self.headers()
        subprocess.run([CXX, '-std=c++17', '-O1', '-fsyntax-only',
                        '-Wall', '-Wextra', '-Wno-unused-parameter', '-Wno-unused-result',
                        '-I', str(rvg / 'crates/reims-vgpu-graphics/include'),
                        '-I', str(rvg / 'crates/reims-vgpu-c/include'),
                        '-I', str(rvg / 'guest/kext/src'),
                        '-I', str(ROOT / 'kernel'),
                        str(ROOT / 'gpu/host/gpu-host.cpp')],
                       check=True, timeout=120)


if __name__ == '__main__':
    unittest.main()
