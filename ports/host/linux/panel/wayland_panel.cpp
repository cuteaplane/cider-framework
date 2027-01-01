// SPDX-License-Identifier: GPL-3.0-or-later
//
// cider-panel-wayland: the Phase 2 Linux window client for kernel/hostlink.h.
//
// It connects to the panel's Unix socket (with a bounded retry loop), decodes
// IDFB/IDPW/IDSR, presents frames in an xdg-shell window through wl_shm
// XRGB8888 buffers (2-3 slots, wl_buffer.release + wl_surface.frame paced),
// and sends IDKY/IDPT/IDCR only while this window has keyboard focus.  Losing
// focus releases every held key and pointer button.
//
// A missing Wayland compositor or an unavailable panel socket is reported as
// exit code 77 (BLOCKED), matching the Phase 2 audit convention.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "hostlink_protocol.h"
#include "input_write_queue.h"
#include "xdg-shell-client-protocol.h"

#include <fcntl.h>
#include <linux/input-event-codes.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <wayland-client.h>
#include <xkbcommon/xkbcommon.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

// Never block presentation on a slow sysfs/logind write. Only the desktop
// launcher that opted in to host backlight control supplies this endpoint.
void send_brightness(uint32_t slider_plus_one) {
  const char* path = std::getenv("CIDER_BACKLIGHT_SOCKET");
  if (!path || !slider_plus_one || slider_plus_one > 65537) return;
  sockaddr_un target{};
  target.sun_family = AF_UNIX;
  if (std::strlen(path) >= sizeof(target.sun_path)) return;
  std::strcpy(target.sun_path, path);
  const int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) return;
  sendto(fd, &slider_plus_one, sizeof(slider_plus_one), MSG_NOSIGNAL,
         reinterpret_cast<const sockaddr*>(&target), sizeof(target));
  close(fd);
}

using cider::panel::ContentRect;
using cider::panel::FrameDecoder;
using cider::panel::FrameDescriptor;
using cider::panel::FrameLimits;
using cider::panel::InputEncoder;
using cider::panel::InputWriteQueue;
using cider::panel::PointerAxisAccumulator;
using cider::panel::WaylandAxis;

// Newest wl_seat version whose wl_pointer events these headers declare.
#if defined(WL_POINTER_AXIS_RELATIVE_DIRECTION_SINCE_VERSION)
constexpr uint32_t kWlSeatVersionCap = 9;
#elif defined(WL_POINTER_AXIS_VALUE120_SINCE_VERSION)
constexpr uint32_t kWlSeatVersionCap = 8;
#elif defined(WL_POINTER_FRAME_SINCE_VERSION)
constexpr uint32_t kWlSeatVersionCap = 7;
#elif defined(WL_POINTER_AXIS_SOURCE_WHEEL_TILT_SINCE_VERSION)
constexpr uint32_t kWlSeatVersionCap = 6;
#elif defined(WL_SEAT_RELEASE_SINCE_VERSION)
constexpr uint32_t kWlSeatVersionCap = 5;
#else
constexpr uint32_t kWlSeatVersionCap = 2;
#endif

uint64_t now_ms() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000ull + static_cast<uint64_t>(ts.tv_nsec) / 1'000'000ull;
}

struct Options {
  std::string socket_path;
  std::string title = "Cider Panel";
  int width = 1440;
  int height = 900;
  int buffer_count = 3;
  uint32_t max_width = 4096;
  uint32_t max_height = 2160;
  int connect_retries = 600;   // 60 s at the default 100 ms
  int retry_delay_ms = 100;
};

void usage(const char* program) {
  std::fprintf(stderr,
               "usage: %s --socket PATH [options]\n"
               "\n"
               "  --socket PATH          panel Unix stream socket (required)\n"
               "  --panel-socket PATH    alias for --socket\n"
               "  --width N              initial client width (default 1440)\n"
               "  --height N             initial client height (default 900)\n"
               "  --buffers N            wl_shm slots, 2..3 (default 3)\n"
               "  --max-width N          reject IDFB wider than N (default 4096)\n"
               "  --max-height N         reject IDFB taller than N (default 2160)\n"
               "  --connect-retries N    bounded connect attempts (default 600)\n"
               "  --retry-delay-ms N     delay between attempts (default 100)\n"
               "  --title TEXT           window title\n"
               "  --help                 show this help\n"
               "\n"
               "Exit codes: 0 closed normally, 1 runtime error, 2 bad arguments,\n"
               "            77 BLOCKED (no Wayland compositor or panel socket).\n",
               program);
}

bool parse_int(const char* text, int minimum, int maximum, int* out) {
  if (text == nullptr || *text == '\0') return false;
  char* end = nullptr;
  errno = 0;
  const long value = std::strtol(text, &end, 10);
  if (errno != 0 || end == text || *end != '\0' || value < minimum || value > maximum) {
    return false;
  }
  *out = static_cast<int>(value);
  return true;
}

bool parse_options(int argc, char** argv, Options* options, bool* show_help) {
  *show_help = false;
  for (int i = 1; i < argc; ++i) {
    const char* arg = argv[i];
    const auto take_value = [&](const char** value) {
      if (i + 1 >= argc) return false;
      *value = argv[++i];
      return true;
    };
    const char* value = nullptr;
    if (std::strcmp(arg, "--help") == 0 || std::strcmp(arg, "-h") == 0) {
      *show_help = true;
      return true;
    } else if (std::strcmp(arg, "--socket") == 0 || std::strcmp(arg, "--panel-socket") == 0) {
      if (!take_value(&value)) return false;
      options->socket_path = value;
    } else if (std::strcmp(arg, "--title") == 0) {
      if (!take_value(&value)) return false;
      options->title = value;
    } else if (std::strcmp(arg, "--width") == 0) {
      if (!take_value(&value) || !parse_int(value, 64, 16384, &options->width)) return false;
    } else if (std::strcmp(arg, "--height") == 0) {
      if (!take_value(&value) || !parse_int(value, 64, 16384, &options->height)) return false;
    } else if (std::strcmp(arg, "--buffers") == 0) {
      if (!take_value(&value) || !parse_int(value, 2, 3, &options->buffer_count)) return false;
    } else if (std::strcmp(arg, "--max-width") == 0) {
      int parsed = 0;
      if (!take_value(&value) || !parse_int(value, 1, 16384, &parsed)) return false;
      options->max_width = static_cast<uint32_t>(parsed);
    } else if (std::strcmp(arg, "--max-height") == 0) {
      int parsed = 0;
      if (!take_value(&value) || !parse_int(value, 1, 16384, &parsed)) return false;
      options->max_height = static_cast<uint32_t>(parsed);
    } else if (std::strcmp(arg, "--connect-retries") == 0) {
      if (!take_value(&value) || !parse_int(value, 1, 1'000'000, &options->connect_retries)) {
        return false;
      }
    } else if (std::strcmp(arg, "--retry-delay-ms") == 0) {
      if (!take_value(&value) || !parse_int(value, 0, 60'000, &options->retry_delay_ms)) return false;
    } else {
      std::fprintf(stderr, "unknown argument: %s\n", arg);
      return false;
    }
  }
  return true;
}

int create_shm_file(size_t size) {
  int fd = memfd_create("cider-panel-shm", MFD_CLOEXEC);
  if (fd < 0) {
    char name[64];
    std::snprintf(name, sizeof name, "/cider-panel-%ld-%llu", static_cast<long>(getpid()),
                  static_cast<unsigned long long>(now_ms()));
    fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd >= 0) shm_unlink(name);
  }
  if (fd < 0) return -1;
  if (ftruncate(fd, static_cast<off_t>(size)) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

class PanelWindow;

// There is exactly one window in this executable.  wl_buffer.release gives a
// Slot pointer (not the window), so this is the trampoline back to pump().
PanelWindow* g_window = nullptr;

class PanelWindow {
 public:
  explicit PanelWindow(Options options)
      : options_(std::move(options)), decoder_(FrameLimits{options_.max_width, options_.max_height}) {
    g_window = this;
    const char* stats = std::getenv("CIDER_PANEL_STATS");
    stats_enabled_ = stats != nullptr && std::strcmp(stats, "1") == 0;
    input_ = std::make_unique<InputEncoder>(
        [this](const uint8_t* record, size_t size) { send_input(record, size); });
    sink_ = std::make_unique<SinkImpl>(*this);
  }

  ~PanelWindow() { cleanup(); }

  int run() {
    if (!init_wayland()) return 77;
    next_connect_ms_ = now_ms();
    if (stats_enabled_) stats_start_ms_ = next_connect_ms_;

    int exit_code = 0;
    while (!quit_) {
      const uint64_t now = now_ms();
      if (stats_enabled_) report_stats(now);
      if (panel_fd_ < 0 && now >= next_connect_ms_) {
        if (!try_connect_panel()) {
          if (blocked_) {
            exit_code = 77;
            break;
          }
        }
      }

      if (wl_display_dispatch_pending(display_) < 0) {
        std::fprintf(stderr, "wayland: dispatch failed\n");
        exit_code = 1;
        break;
      }
      if (wl_display_flush(display_) < 0 && errno != EAGAIN) {
        std::fprintf(stderr, "wayland: flush failed\n");
        exit_code = 1;
        break;
      }

      int timeout_ms = 1000;
      if (panel_fd_ < 0) {
        const uint64_t now2 = now_ms();
        timeout_ms = next_connect_ms_ > now2
                         ? static_cast<int>(std::min<uint64_t>(next_connect_ms_ - now2, 1000))
                         : 0;
      }

      if (stats_enabled_) {
        const uint64_t current = now_ms();
        const uint64_t deadline = stats_start_ms_ + 2000;
        timeout_ms = std::min(timeout_ms, deadline > current
            ? static_cast<int>(deadline - current) : 0);
      }

      // 实时标题栏 FPS 计数器：有非零活跃帧率时每 500ms 刷新一次以便空闲归零。
      {
        const uint64_t current = now_ms();
        maybe_update_fps_title(current);
        if (fps_frames_ > 0 || last_title_fps_tenths_ > 0) {
          const uint64_t deadline = fps_window_start_ms_ + 500;
          const int rem = deadline > current ? static_cast<int>(deadline - current) : 1;
          timeout_ms = std::min(timeout_ms, std::max(rem, 1));
        }
      }

      pollfd fds[2]{};
      fds[0].fd = wl_display_get_fd(display_);
      fds[0].events = POLLIN;
      nfds_t count = 1;
      if (panel_fd_ >= 0) {
        fds[1].fd = panel_fd_;
        fds[1].events = POLLIN;
        if (!input_queue_.empty()) fds[1].events |= POLLOUT;
        count = 2;
      }

      while (wl_display_prepare_read(display_) != 0) {
        if (wl_display_dispatch_pending(display_) < 0) {
          std::fprintf(stderr, "wayland: dispatch failed while preparing read\n");
          exit_code = 1;
          quit_ = true;
          break;
        }
      }
      if (quit_) break;

      const int ready = poll(fds, count, timeout_ms);
      if (ready < 0 && errno != EINTR) {
        wl_display_cancel_read(display_);
        std::fprintf(stderr, "poll failed: %s\n", std::strerror(errno));
        exit_code = 1;
        break;
      }
      if (ready > 0 && (fds[0].revents & POLLIN)) {
        if (wl_display_read_events(display_) < 0) {
          std::fprintf(stderr, "wayland: read_events failed\n");
          exit_code = 1;
          break;
        }
      } else {
        wl_display_cancel_read(display_);
      }
      if (ready > 0 && count > 1 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
        on_panel_readable();
      }
      if (ready > 0 && count > 1 && panel_fd_ >= 0 && (fds[1].revents & POLLOUT)) {
        flush_input();
      }
      if (wl_display_dispatch_pending(display_) < 0) {
        std::fprintf(stderr, "wayland: dispatch failed\n");
        exit_code = 1;
        break;
      }
    }

    cleanup();
    return exit_code;
  }

 private:
  // 每 500ms 按真实上屏提交次数更新 Wayland 标题栏实时 FPS（空闲归零为 0.0 fps）。
  void maybe_update_fps_title(uint64_t now) {
    if (fps_window_start_ms_ == 0) {
      fps_window_start_ms_ = now;
      return;
    }
    const uint64_t elapsed = now >= fps_window_start_ms_ ? (now - fps_window_start_ms_) : 0;
    if (elapsed < 500) return;
    const int tenths = static_cast<int>((static_cast<uint64_t>(fps_frames_) * 10000ULL + elapsed / 2) / elapsed);
    fps_frames_ = 0;
    fps_window_start_ms_ = now;
    if (tenths != last_title_fps_tenths_ && toplevel_ != nullptr) {
      last_title_fps_tenths_ = tenths;
      char suffix[32];
      std::snprintf(suffix, sizeof(suffix), " | %d.%d fps", tenths / 10, tenths % 10);
      const std::string title = options_.title + suffix;
      xdg_toplevel_set_title(toplevel_, title.c_str());
    }
  }

  // 统计实际提交到 surface 的 damage，不读取或复制像素。
  void record_present(uint32_t width, uint32_t height, uint32_t full_width, uint32_t full_height) {
    const uint64_t now = now_ms();
    ++fps_frames_;
    maybe_update_fps_title(now);
    if (!stats_enabled_) return;
    if (stats_last_frame_ms_ != 0) {
      const uint64_t interval = now - stats_last_frame_ms_;
      stats_interval_sum_ms_ += interval;
      stats_interval_max_ms_ = std::max(stats_interval_max_ms_, interval);
      ++stats_intervals_;
    }
    stats_last_frame_ms_ = now;
    ++stats_frames_;
    const uint64_t pixels = static_cast<uint64_t>(width) * height;
    const uint64_t full_pixels = static_cast<uint64_t>(full_width) * full_height;
    stats_dirty_pixels_ += pixels;
    stats_dirty_width_ += width;
    stats_dirty_height_ += height;
    stats_full_pixels_ += full_pixels;
    if (pixels == full_pixels) ++stats_full_frames_;
  }

  void report_stats(uint64_t now) {
    const uint64_t elapsed = now - stats_start_ms_;
    if (elapsed < 2000) return;
    std::fprintf(stderr,
        "panel-stats: fps=%.2f frames=%llu interval_avg_ms=%.2f interval_max_ms=%llu "
        "damage_rects=%llu avg_dirty=%.2fx%.2f damage_pixels=%llu damage_percent=%.2f full_frames=%llu\n",
        1000.0 * static_cast<double>(stats_frames_) / static_cast<double>(elapsed),
        static_cast<unsigned long long>(stats_frames_),
        stats_intervals_ ? static_cast<double>(stats_interval_sum_ms_) / stats_intervals_ : 0.0,
        static_cast<unsigned long long>(stats_interval_max_ms_),
        static_cast<unsigned long long>(stats_frames_),
        stats_frames_ ? static_cast<double>(stats_dirty_width_) / stats_frames_ : 0.0,
        stats_frames_ ? static_cast<double>(stats_dirty_height_) / stats_frames_ : 0.0,
        static_cast<unsigned long long>(stats_dirty_pixels_),
        stats_full_pixels_ ? 100.0 * static_cast<double>(stats_dirty_pixels_) / stats_full_pixels_ : 0.0,
        static_cast<unsigned long long>(stats_full_frames_));
    stats_start_ms_ = now;
    stats_frames_ = stats_intervals_ = stats_interval_sum_ms_ = stats_interval_max_ms_ = 0;
    stats_dirty_pixels_ = stats_dirty_width_ = stats_dirty_height_ = 0;
    stats_full_pixels_ = stats_full_frames_ = 0;
  }

  struct Slot {
    wl_buffer* buffer = nullptr;
    uint8_t* pixels = nullptr;
    size_t size = 0;
    int fd = -1;
    bool busy = false;
  };

  struct SinkImpl final : FrameDecoder::Sink {
    explicit SinkImpl(PanelWindow& owner) : window(owner) {}
    void on_frame(const FrameDescriptor& frame) override { window.on_frame(frame); }
    void on_power(const cider::panel::PowerMessage& power) override {
      if (power.brightness_slider_plus1 != last_brightness_) {
        last_brightness_ = power.brightness_slider_plus1;
        send_brightness(last_brightness_);
      }
      window.screen_on_ = power.on;
      window.shm_force_full_ = true;
      window.dirty_ = true;
      window.pump();
    }
    void on_sensor_rate(const cider::panel::SensorRateMessage& rate) override { (void)rate; }
    void on_shm_init(const cider::panel::ShmInitMessage& init) override {
      window.on_shm_init(init);
    }
    void on_shm_frame(const cider::panel::ShmFrameMessage& frame) override {
      window.on_shm_frame(frame);
    }
    uint32_t last_brightness_ = 0;
    PanelWindow& window;
  };

  // ---- Wayland callbacks (thin static trampolines) ----

  static void registry_global(void* data, wl_registry* registry, uint32_t name,
                              const char* interface, uint32_t version) {
    static_cast<PanelWindow*>(data)->handle_global(registry, name, interface, version);
  }
  static void registry_global_remove(void* data, wl_registry* registry, uint32_t name) {
    (void)registry;
    static_cast<PanelWindow*>(data)->handle_global_remove(name);
  }
  static void wm_base_ping(void* data, xdg_wm_base* wm_base, uint32_t serial) {
    (void)data;
    xdg_wm_base_pong(wm_base, serial);
  }
  static void xdg_surface_configure(void* data, xdg_surface* surface, uint32_t serial) {
    static_cast<PanelWindow*>(data)->handle_xdg_surface_configure(surface, serial);
  }
  static void toplevel_configure(void* data, xdg_toplevel* toplevel, int32_t width, int32_t height,
                                 wl_array* states) {
    (void)toplevel;
    (void)states;
    static_cast<PanelWindow*>(data)->handle_toplevel_configure(width, height);
  }
  static void toplevel_close(void* data, xdg_toplevel* toplevel) {
    (void)toplevel;
    static_cast<PanelWindow*>(data)->quit_ = true;
  }
  static void seat_capabilities(void* data, wl_seat* seat, uint32_t capabilities) {
    static_cast<PanelWindow*>(data)->handle_seat_capabilities(seat, capabilities);
  }
#ifdef WL_SEAT_NAME_SINCE_VERSION
  static void seat_name(void* data, wl_seat* seat, const char* name) {
    (void)data;
    (void)seat;
    (void)name;
  }
#endif
  static void keyboard_keymap(void* data, wl_keyboard* keyboard, uint32_t format, int32_t fd,
                              uint32_t size) {
    (void)keyboard;
    static_cast<PanelWindow*>(data)->handle_keymap(format, fd, size);
  }
  static void keyboard_enter(void* data, wl_keyboard* keyboard, uint32_t serial,
                             wl_surface* surface, wl_array* keys) {
    (void)keyboard;
    (void)serial;
    (void)keys;
    static_cast<PanelWindow*>(data)->handle_keyboard_enter(surface);
  }
  static void keyboard_leave(void* data, wl_keyboard* keyboard, uint32_t serial,
                             wl_surface* surface) {
    (void)keyboard;
    (void)serial;
    static_cast<PanelWindow*>(data)->handle_keyboard_leave(surface);
  }
  static void keyboard_key(void* data, wl_keyboard* keyboard, uint32_t serial, uint32_t time,
                           uint32_t key, uint32_t state) {
    (void)keyboard;
    (void)serial;
    (void)time;
    // Version 10 added a "repeated" state (value 2); treating anything that is
    // not an explicit release as down keeps a composite pass-through harmless
    // if a compositor ever sends it (the encoder de-dupes repeats).
    static_cast<PanelWindow*>(data)->input_->key_event(static_cast<int>(key),
                                                       state != WL_KEYBOARD_KEY_STATE_RELEASED);
  }
  static void keyboard_modifiers(void* data, wl_keyboard* keyboard, uint32_t serial,
                                 uint32_t mods_depressed, uint32_t mods_latched,
                                 uint32_t mods_locked, uint32_t group) {
    (void)keyboard;
    (void)serial;
    static_cast<PanelWindow*>(data)->input_->set_xkb_modifiers(mods_depressed, mods_latched,
                                                               mods_locked, group);
  }
#ifdef WL_KEYBOARD_REPEAT_INFO_SINCE_VERSION
  static void keyboard_repeat_info(void* data, wl_keyboard* keyboard, int32_t rate, int32_t delay) {
    (void)data;
    (void)keyboard;
    (void)rate;
    (void)delay;
  }
#endif
  static void pointer_enter(void* data, wl_pointer* pointer, uint32_t serial, wl_surface* surface,
                            wl_fixed_t sx, wl_fixed_t sy) {
    // 隐藏宿主机 Wayland 鼠标光标，避免与 guest macOS 渲染的光标叠成双光标。
    wl_pointer_set_cursor(pointer, serial, nullptr, 0, 0);
    static_cast<PanelWindow*>(data)->handle_pointer_enter(surface, sx, sy);
  }
  static void pointer_leave(void* data, wl_pointer* pointer, uint32_t serial, wl_surface* surface) {
    (void)pointer;
    (void)serial;
    (void)surface;
    static_cast<PanelWindow*>(data)->pointer_inside_ = false;
    static_cast<PanelWindow*>(data)->input_->pointer_leave();
  }
  static void pointer_motion(void* data, wl_pointer* pointer, uint32_t time, wl_fixed_t sx,
                             wl_fixed_t sy) {
    (void)pointer;
    (void)time;
    auto* window = static_cast<PanelWindow*>(data);
    if (!window->pointer_inside_) return;
    window->input_->pointer_motion(wl_fixed_to_double(sx), wl_fixed_to_double(sy));
  }
  static void pointer_button(void* data, wl_pointer* pointer, uint32_t serial, uint32_t time,
                             uint32_t button, uint32_t state) {
    (void)pointer;
    (void)serial;
    (void)time;
    static_cast<PanelWindow*>(data)->input_->pointer_button_event(
        static_cast<int>(button), state == WL_POINTER_BUTTON_STATE_PRESSED);
  }
  static WaylandAxis wayland_axis(uint32_t axis) {
    return axis == WL_POINTER_AXIS_VERTICAL_SCROLL ? WaylandAxis::kVertical
                                                   : WaylandAxis::kHorizontal;
  }
  static void pointer_axis(void* data, wl_pointer* pointer, uint32_t time, uint32_t axis,
                           wl_fixed_t value) {
    (void)pointer;
    (void)time;
    auto* window = static_cast<PanelWindow*>(data);
    window->axis_accumulator_.add_axis(wayland_axis(axis), wl_fixed_to_double(value));
    // wl_pointer.frame arrived in version 5; older compositors need the scroll
    // flushed per event because no frame event will follow.
    if (window->pointer_version_ < 5) {
      window->flush_pointer_axis();
    }
  }
#ifdef WL_POINTER_FRAME_SINCE_VERSION
  static void pointer_frame(void* data, wl_pointer* pointer) {
    (void)pointer;
    static_cast<PanelWindow*>(data)->flush_pointer_axis();
  }
  static void pointer_axis_source(void* data, wl_pointer* pointer, uint32_t source) {
    (void)data;
    (void)pointer;
    (void)source;
  }
  static void pointer_axis_stop(void* data, wl_pointer* pointer, uint32_t time, uint32_t axis) {
    (void)data;
    (void)pointer;
    (void)time;
    (void)axis;
  }
  static void pointer_axis_discrete(void* data, wl_pointer* pointer, uint32_t axis,
                                    int32_t discrete) {
    (void)pointer;
    // Version 5-7 clients get axis_discrete alongside the continuous axis
    // event.  Keep it as a fallback for compositors that send a zero axis
    // value with a nonzero discrete step.
    static_cast<PanelWindow*>(data)->axis_accumulator_.add_discrete(wayland_axis(axis),
                                                                    discrete);
  }
#endif
#ifdef WL_POINTER_AXIS_VALUE120_SINCE_VERSION
  static void pointer_axis_value120(void* data, wl_pointer* pointer, uint32_t axis,
                                    int32_t value120) {
    (void)pointer;
    // Version 8+ replaces axis_discrete with the exact 1/120-detent value.
    static_cast<PanelWindow*>(data)->axis_accumulator_.add_value120(wayland_axis(axis),
                                                                    value120);
  }
#endif
#ifdef WL_POINTER_AXIS_RELATIVE_DIRECTION_SINCE_VERSION
  static void pointer_axis_relative_direction(void* data, wl_pointer* pointer, uint32_t axis,
                                              uint32_t direction) {
    (void)pointer;
    // A v9 compositor says when the host's natural-scrolling setting reversed
    // the axis from the device's direction; remove that flip so the guest's
    // own setting applies (matching the --gpu-direct window path).
    static_cast<PanelWindow*>(data)->axis_accumulator_.set_relative_direction(
        wayland_axis(axis), direction == WL_POINTER_AXIS_RELATIVE_DIRECTION_INVERTED);
  }
#endif
  static void buffer_release(void* data, wl_buffer* buffer) {
    (void)buffer;
    static_cast<Slot*>(data)->busy = false;
    if (g_window != nullptr) g_window->pump();
  }
   static void frame_done(void* data, wl_callback* callback, uint32_t callback_data) {
     (void)callback_data;
     auto* window = static_cast<PanelWindow*>(data);
     if (window->frame_cb_ == callback) window->frame_cb_ = nullptr;
     wl_callback_destroy(callback);
     window->frame_ready_ = true;
     window->pump();
   }
   static void output_geometry(void* data, wl_output* output, int32_t x, int32_t y,
                               int32_t physical_width, int32_t physical_height, int32_t subpixel,
                               const char* make, const char* model, int32_t transform) {
     (void)data; (void)output; (void)x; (void)y; (void)physical_width; (void)physical_height;
     (void)subpixel; (void)make; (void)model; (void)transform;
   }
   static void output_mode(void* data, wl_output* output, uint32_t flags, int32_t width,
                           int32_t height, int32_t refresh) {
     (void)data; (void)output; (void)flags; (void)width; (void)height; (void)refresh;
   }
   static void output_done(void* data, wl_output* output) { (void)data; (void)output; }
   static void output_scale(void* data, wl_output* output, int32_t factor) {
     (void)output;
     static_cast<PanelWindow*>(data)->handle_output_scale(factor);
   }

  // ---- Global / surface setup ----

  void handle_global(wl_registry* registry, uint32_t name, const char* interface,
                     uint32_t version) {
    if (std::strcmp(interface, wl_compositor_interface.name) == 0) {
      compositor_version_ = std::min(version, 4u);
      compositor_ = static_cast<wl_compositor*>(
          wl_registry_bind(registry, name, &wl_compositor_interface, compositor_version_));
    } else if (std::strcmp(interface, wl_output_interface.name) == 0 && output_ == nullptr) {
      output_version_ = std::min(version, 2u);
      output_name_ = name;
      output_ = static_cast<wl_output*>(
          wl_registry_bind(registry, name, &wl_output_interface, output_version_));
      wl_output_add_listener(output_, &s_output_listener, this);
    } else if (std::strcmp(interface, wl_shm_interface.name) == 0) {
      shm_ = static_cast<wl_shm*>(wl_registry_bind(registry, name, &wl_shm_interface, 1));
    } else if (std::strcmp(interface, xdg_wm_base_interface.name) == 0) {
      wm_base_ = static_cast<xdg_wm_base*>(
          wl_registry_bind(registry, name, &xdg_wm_base_interface, std::min(version, 1u)));
      xdg_wm_base_add_listener(wm_base_, &s_wm_base_listener, this);
    } else if (std::strcmp(interface, wl_seat_interface.name) == 0) {
      // Version 9 adds axis_relative_direction (host natural-scrolling
      // inversion) without the unrelated version 10 key "repeated" state.
      // Cap at the newest wl_pointer event this build's headers understand so
      // an older wayland-client never receives an event it cannot decode.
      seat_version_ = std::min(version, kWlSeatVersionCap);
      seat_name_ = name;
      seat_ = static_cast<wl_seat*>(
          wl_registry_bind(registry, name, &wl_seat_interface, seat_version_));
      wl_seat_add_listener(seat_, &s_seat_listener, this);
    }
  }

   void handle_global_remove(uint32_t name) {
     if (seat_ != nullptr && name == seat_name_) handle_seat_removed();
     if (output_ != nullptr && name == output_name_) destroy_output();
   }

   void destroy_output() {
     if (output_ == nullptr) return;
     if (output_version_ >= 3) {
       wl_output_release(output_);
     } else {
       wl_output_destroy(output_);
     }
     output_ = nullptr;
     output_name_ = 0;
     output_version_ = 0;
   }

   // The output scale is the buffer scale the compositor expects for this
   // surface.  A HiDPI output advertises scale 2, so the client renders
   // window_width*2 x window_height*2 buffers and attaches them with
   // wl_surface_set_buffer_scale(2); the compositor maps them back to the
   // logical surface size.  Without this, a crisp 2880x1800 panel buffer is
   // stretched and blurred on a 2x host desktop.
   void handle_output_scale(int32_t factor) {
     if (factor < 1) factor = 1;
     if (factor > 8) factor = 8;
     if (factor == buffer_scale_) return;
     buffer_scale_ = factor;
     if (surface_ != nullptr && compositor_version_ >= 3) {
       wl_surface_set_buffer_scale(surface_, buffer_scale_);
     }
     if (surface_ == nullptr) return;
     if (has_busy_slot()) {
       slots_dirty_ = true;
     } else {
       destroy_slots();
     }
     shm_force_full_ = true;
     dirty_ = have_latest_ || shm_have_frame_;
     pump();
   }

  void handle_seat_removed() {
    if (seat_ == nullptr) return;
    // The seat vanished without a guaranteed capabilities(0): release all held
    // keys and buttons now, then destroy the focused devices before the seat.
    input_->set_focus(false);
    input_->pointer_leave();  // clears any stale buttons without emitting again
    pointer_inside_ = false;
    axis_accumulator_.clear();
    destroy_pointer();
    destroy_keyboard();
    destroy_seat();
    seat_name_ = 0;
  }

  void destroy_pointer() {
    if (pointer_ == nullptr) return;
#ifdef WL_POINTER_RELEASE_SINCE_VERSION
    if (seat_version_ >= WL_POINTER_RELEASE_SINCE_VERSION) {
      wl_pointer_release(pointer_);
    } else
#endif
    {
      wl_pointer_destroy(pointer_);
    }
    pointer_ = nullptr;
    pointer_version_ = 0;
  }

  void destroy_keyboard() {
    if (keyboard_ == nullptr) return;
#ifdef WL_KEYBOARD_RELEASE_SINCE_VERSION
    if (seat_version_ >= WL_KEYBOARD_RELEASE_SINCE_VERSION) {
      wl_keyboard_release(keyboard_);
    } else
#endif
    {
      wl_keyboard_destroy(keyboard_);
    }
    keyboard_ = nullptr;
  }

  void destroy_seat() {
    if (seat_ == nullptr) return;
#ifdef WL_SEAT_RELEASE_SINCE_VERSION
    if (seat_version_ >= WL_SEAT_RELEASE_SINCE_VERSION) {
      wl_seat_release(seat_);
    } else
#endif
    {
      wl_seat_destroy(seat_);
    }
    seat_ = nullptr;
    seat_version_ = 0;
  }

  bool init_wayland() {
    display_ = wl_display_connect(nullptr);
    if (display_ == nullptr) {
      std::fprintf(stderr,
                   "77 BLOCKED: Wayland compositor unavailable (WAYLAND_DISPLAY=%s)\n",
                   std::getenv("WAYLAND_DISPLAY") ? std::getenv("WAYLAND_DISPLAY") : "(unset)");
      return false;
    }
    registry_ = wl_display_get_registry(display_);
    wl_registry_add_listener(registry_, &s_registry_listener, this);
    if (wl_display_roundtrip(display_) < 0) {
      std::fprintf(stderr, "77 BLOCKED: Wayland registry roundtrip failed\n");
      return false;
    }
    if (compositor_ == nullptr || shm_ == nullptr || wm_base_ == nullptr) {
      std::fprintf(stderr,
                   "77 BLOCKED: Wayland server lacks wl_compositor, wl_shm or xdg_wm_base\n");
      return false;
    }
    create_surface();
    if (wl_display_roundtrip(display_) < 0) {
      std::fprintf(stderr, "77 BLOCKED: Wayland seat roundtrip failed\n");
      return false;
    }
    return true;
  }

  void create_surface() {
    surface_ = wl_compositor_create_surface(compositor_);
    if (compositor_version_ >= 3) wl_surface_set_buffer_scale(surface_, buffer_scale_);
    xdg_surface_ = xdg_wm_base_get_xdg_surface(wm_base_, surface_);
    xdg_surface_add_listener(xdg_surface_, &s_xdg_surface_listener, this);
    toplevel_ = xdg_surface_get_toplevel(xdg_surface_);
    xdg_toplevel_add_listener(toplevel_, &s_toplevel_listener, this);
    xdg_toplevel_set_title(toplevel_, options_.title.c_str());
    xdg_toplevel_set_app_id(toplevel_, "cider-panel");
    input_->set_surface_size(static_cast<uint32_t>(options_.width),
                             static_cast<uint32_t>(options_.height));
    window_width_ = options_.width;
    window_height_ = options_.height;
    // Initial commit with no buffer asks the compositor for the first configure.
    wl_surface_commit(surface_);
  }

  void handle_xdg_surface_configure(xdg_surface* surface, uint32_t serial) {
    xdg_surface_ack_configure(surface, serial);
    if (!configured_) configured_ = true;
    if (pending_width_ > 0 && pending_height_ > 0) {
      set_window_size(pending_width_, pending_height_);
      pending_width_ = 0;
      pending_height_ = 0;
    }
    pump();
  }

  void handle_toplevel_configure(int32_t width, int32_t height) {
    if (width > 0 && height > 0) {
      pending_width_ = width;
      pending_height_ = height;
    }
  }

  void handle_seat_capabilities(wl_seat* seat, uint32_t capabilities) {
    if ((capabilities & WL_SEAT_CAPABILITY_KEYBOARD) != 0 && keyboard_ == nullptr) {
      keyboard_ = wl_seat_get_keyboard(seat);
      wl_keyboard_add_listener(keyboard_, &s_keyboard_listener, this);
      input_->load_default_keymap();
    }
    if ((capabilities & WL_SEAT_CAPABILITY_KEYBOARD) == 0 && keyboard_ != nullptr) {
      input_->set_focus(false);
      destroy_keyboard();
    }
    if ((capabilities & WL_SEAT_CAPABILITY_POINTER) != 0 && pointer_ == nullptr) {
      pointer_ = wl_seat_get_pointer(seat);
      pointer_version_ = seat_version_;
      wl_pointer_add_listener(pointer_, &s_pointer_listener, this);
    }
    if ((capabilities & WL_SEAT_CAPABILITY_POINTER) == 0 && pointer_ != nullptr) {
      // A pointer capability can disappear while a button is held (seat
      // hot-unplug/switch); release it before dropping the proxy, otherwise
      // the guest keeps the button down with no way to see the release.
      input_->pointer_leave();
      pointer_inside_ = false;
      axis_accumulator_.clear();
      destroy_pointer();
    }
  }

  void flush_pointer_axis() {
    double vertical = 0.0;
    double horizontal = 0.0;
    const bool has_vertical = axis_accumulator_.take(WaylandAxis::kVertical, &vertical);
    const bool has_horizontal =
        axis_accumulator_.take(WaylandAxis::kHorizontal, &horizontal);
    if (has_vertical || has_horizontal) {
      input_->pointer_axis_frame(vertical, horizontal);
    }
  }

  void handle_keymap(uint32_t format, int32_t fd, uint32_t size) {
    if (format == WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1) {
      input_->load_keymap_from_fd(fd, size);
    }
    if (fd >= 0) close(fd);
  }

  void handle_keyboard_enter(wl_surface* surface) {
    if (surface == surface_) input_->set_focus(true);
  }

  void handle_keyboard_leave(wl_surface* surface) {
    if (surface == surface_) input_->set_focus(false);
  }

  void handle_pointer_enter(wl_surface* surface, wl_fixed_t sx, wl_fixed_t sy) {
    if (surface != surface_) return;
    pointer_inside_ = true;
    input_->pointer_enter(wl_fixed_to_double(sx), wl_fixed_to_double(sy));
  }

   // ---- Buffer slots / rendering ----

   uint32_t buffer_width() const {
     return static_cast<uint32_t>(window_width_) * static_cast<uint32_t>(buffer_scale_);
   }

   uint32_t buffer_height() const {
     return static_cast<uint32_t>(window_height_) * static_cast<uint32_t>(buffer_scale_);
   }

   // Damage is reported in buffer pixels (wl_surface.damage_buffer); older
   // compositors take surface-local coordinates, which divide the buffer by
   // the buffer scale.
   void damage_surface(int32_t x, int32_t y, int32_t width, int32_t height) {
     if (compositor_version_ >= 4) {
       wl_surface_damage_buffer(surface_, x, y, width, height);
       return;
     }
     const int32_t scale = std::max<int32_t>(1, buffer_scale_);
     const int32_t x0 = x / scale;
     const int32_t y0 = y / scale;
     const int32_t x1 = (x + width + scale - 1) / scale;
     const int32_t y1 = (y + height + scale - 1) / scale;
     wl_surface_damage(surface_, x0, y0, std::max<int32_t>(1, x1 - x0),
                       std::max<int32_t>(1, y1 - y0));
   }

   void set_window_size(int width, int height) {
    if (width <= 0 || height <= 0) return;
    if (width == window_width_ && height == window_height_) return;
    window_width_ = width;
    window_height_ = height;
    input_->set_surface_size(static_cast<uint32_t>(width), static_cast<uint32_t>(height));
    if (has_busy_slot()) {
      slots_dirty_ = true;
    } else {
      destroy_slots();
    }
    shm_force_full_ = true;
    dirty_ = have_latest_ || shm_have_frame_;
    pump();
  }

  struct ShmRingClient {
    int fd = -1;
    uint8_t* base = nullptr;
    size_t total_size = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t stride = 0;
    uint32_t slots = 0;
    std::vector<wl_buffer*> buffers;

    bool valid() const noexcept {
      return fd >= 0 && base != nullptr && !buffers.empty() && width > 0 && height > 0;
    }

    void destroy() {
      for (wl_buffer* buf : buffers) {
        if (buf != nullptr) wl_buffer_destroy(buf);
      }
      buffers.clear();
      if (base != nullptr) munmap(base, total_size);
      base = nullptr;
      total_size = 0;
      if (fd >= 0) close(fd);
      fd = -1;
      width = height = stride = slots = 0;
    }
  };

  void clear_pending_shm_fds() {
    while (!pending_shm_fds_.empty()) {
      close(pending_shm_fds_.front());
      pending_shm_fds_.pop_front();
    }
  }

  bool has_busy_slot() const {
    for (const Slot& slot : slots_) {
      if (slot.busy) return true;
    }
    return false;
  }

  void destroy_slots() {
    for (Slot& slot : slots_) {
      if (slot.buffer != nullptr) wl_buffer_destroy(slot.buffer);
      if (slot.pixels != nullptr) munmap(slot.pixels, slot.size);
      if (slot.fd >= 0) close(slot.fd);
      slot = Slot{};
    }
    slots_.clear();
    slots_width_ = 0;
    slots_height_ = 0;
    slots_dirty_ = false;
  }

  bool ensure_slots() {
    if (!slots_.empty() && slots_width_ == buffer_width() && slots_height_ == buffer_height()) {
      return true;
    }
    if (has_busy_slot()) return false;
    destroy_slots();
    const uint32_t width = buffer_width();
    const uint32_t height = buffer_height();
    const size_t stride = static_cast<size_t>(width) * 4;
    const size_t size = stride * height;
    slots_.reserve(static_cast<size_t>(options_.buffer_count));
    for (int i = 0; i < options_.buffer_count; ++i) {
      Slot slot;
      slot.fd = create_shm_file(size);
      if (slot.fd < 0) {
        destroy_slots();
        return false;
      }
      slot.pixels = static_cast<uint8_t*>(
          mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, slot.fd, 0));
      if (slot.pixels == MAP_FAILED) {
        slot.pixels = nullptr;
        close(slot.fd);
        slot.fd = -1;
        destroy_slots();
        return false;
      }
      slot.size = size;
      wl_shm_pool* pool = wl_shm_create_pool(shm_, slot.fd, static_cast<int32_t>(size));
      slot.buffer = wl_shm_pool_create_buffer(pool, 0, static_cast<int32_t>(width),
                                              static_cast<int32_t>(height),
                                              static_cast<int32_t>(stride),
                                              WL_SHM_FORMAT_XRGB8888);
      wl_shm_pool_destroy(pool);
      if (slot.buffer == nullptr) {
        munmap(slot.pixels, slot.size);
        close(slot.fd);
        destroy_slots();
        return false;
      }
      slots_.push_back(slot);
      wl_buffer_add_listener(slots_.back().buffer, &s_buffer_listener, &slots_.back());
    }
    slots_width_ = width;
    slots_height_ = height;
    slots_dirty_ = false;
    return true;
  }

  void request_frame_callback() {
    if (frame_cb_ != nullptr) return;
    frame_cb_ = wl_surface_frame(surface_);
    wl_callback_add_listener(frame_cb_, &s_frame_listener, this);
  }

  bool render_latest(Slot* slot) {
    if (!have_latest_ && !shm_have_frame_) return false;
    const uint32_t dst_width = buffer_width();
    const uint32_t dst_height = buffer_height();
    const uint32_t stride = dst_width * 4;
    if (!screen_on_) {
      // A dark panel: fill the whole client area with opaque black.
      for (uint32_t y = 0; y < dst_height; ++y) {
        uint8_t* row = slot->pixels + static_cast<size_t>(y) * stride;
        for (uint32_t x = 0; x < dst_width; ++x) {
          uint8_t* p = row + static_cast<size_t>(x) * 4;
          p[0] = 0;
          p[1] = 0;
          p[2] = 0;
          p[3] = 0xFF;
        }
      }
      return true;
    }
    if (shm_have_frame_ && shm_ring_.valid() && shm_latest_slot_ < shm_ring_.slots) {
      const size_t slot_bytes = static_cast<size_t>(shm_ring_.stride) * shm_ring_.height;
      const uint8_t* src = shm_ring_.base + static_cast<size_t>(shm_latest_slot_) * slot_bytes;
      return cider::panel::render_xrgb_letterbox_xrgb(
          src, shm_ring_.width, shm_ring_.height, shm_ring_.stride, slot->pixels, slot->size,
          dst_width, dst_height, stride);
    }
    if (!have_latest_) return false;
    return cider::panel::render_rgba_letterbox_xrgb(
        latest_.data(), latest_width_, latest_height_, latest_width_ * 4, slot->pixels,
        slot->size, dst_width, dst_height, stride);
  }

  void pump() {
    if (!configured_ || (!have_latest_ && !shm_have_frame_) || !dirty_ || !frame_ready_) return;
    if (window_width_ <= 0 || window_height_ <= 0) return;

    // 1:1 零拷贝直通路径：直接将共享 memfd 对应槽位的 wl_buffer 挂到 surface，
    // 并仅上报精确脏矩形 damage，彻底消除像素拷贝与格式转换。
    if (screen_on_ && shm_have_frame_ && shm_ring_.valid() &&
        shm_latest_slot_ < shm_ring_.buffers.size() &&
        buffer_width() == shm_ring_.width &&
        buffer_height() == shm_ring_.height) {
      int32_t dx = 0, dy = 0, dw = static_cast<int32_t>(buffer_width()),
              dh = static_cast<int32_t>(buffer_height());
      if (!shm_force_full_ && shm_dirty_valid_ && shm_dirty_x1_ > shm_dirty_x0_ &&
          shm_dirty_y1_ > shm_dirty_y0_) {
        dx = static_cast<int32_t>(shm_dirty_x0_);
        dy = static_cast<int32_t>(shm_dirty_y0_);
        dw = static_cast<int32_t>(shm_dirty_x1_ - shm_dirty_x0_);
        dh = static_cast<int32_t>(shm_dirty_y1_ - shm_dirty_y0_);
      }
      wl_surface_attach(surface_, shm_ring_.buffers[shm_latest_slot_], 0, 0);
      damage_surface(dx, dy, dw, dh);
      request_frame_callback();
      wl_surface_commit(surface_);
      record_present(static_cast<uint32_t>(dw), static_cast<uint32_t>(dh),
                     buffer_width(), buffer_height());
      dirty_ = false;
      frame_ready_ = false;
      shm_force_full_ = false;
      shm_dirty_valid_ = false;
      return;
    }

    if (slots_dirty_ && has_busy_slot()) return;
    if (!ensure_slots()) return;
    Slot* free_slot = nullptr;
    for (Slot& slot : slots_) {
      if (!slot.busy) {
        free_slot = &slot;
        break;
      }
    }
    if (free_slot == nullptr) return;  // all slots busy: keep only latest_ (already overwritten)
    if (!render_latest(free_slot)) return;
    free_slot->busy = true;
    wl_surface_attach(surface_, free_slot->buffer, 0, 0);
    damage_surface(0, 0, static_cast<int32_t>(buffer_width()),
                   static_cast<int32_t>(buffer_height()));
    request_frame_callback();
    wl_surface_commit(surface_);
    record_present(buffer_width(), buffer_height(), buffer_width(), buffer_height());
    dirty_ = false;
    frame_ready_ = false;
    shm_force_full_ = false;
    shm_dirty_valid_ = false;
  }

  void on_shm_init(const cider::panel::ShmInitMessage& init) {
    shm_ring_.destroy();
    shm_have_frame_ = false;
    shm_dirty_valid_ = false;
    shm_force_full_ = true;
    if (pending_shm_fds_.empty()) {
      std::fprintf(stderr, "panel: IDSM received without attached memfd\n");
      return;
    }
    const int fd = pending_shm_fds_.front();
    pending_shm_fds_.pop_front();
    const size_t slot_bytes = static_cast<size_t>(init.stride) * init.height;
    const size_t total = slot_bytes * init.slots;
    void* mem = mmap(nullptr, total, PROT_READ, MAP_SHARED, fd, 0);
    if (mem == MAP_FAILED) {
      std::fprintf(stderr, "panel: mmap shared memfd failed: %s\n", std::strerror(errno));
      close(fd);
      return;
    }
    wl_shm_pool* pool = wl_shm_create_pool(shm_, fd, static_cast<int32_t>(total));
    if (pool == nullptr) {
      munmap(mem, total);
      close(fd);
      return;
    }
    shm_ring_.fd = fd;
    shm_ring_.base = static_cast<uint8_t*>(mem);
    shm_ring_.total_size = total;
    shm_ring_.width = init.width;
    shm_ring_.height = init.height;
    shm_ring_.stride = init.stride;
    shm_ring_.slots = init.slots;
    shm_ring_.buffers.reserve(init.slots);
    for (uint32_t i = 0; i < init.slots; ++i) {
      wl_buffer* buf = wl_shm_pool_create_buffer(
          pool, static_cast<int32_t>(i * slot_bytes), static_cast<int32_t>(init.width),
          static_cast<int32_t>(init.height), static_cast<int32_t>(init.stride),
          WL_SHM_FORMAT_XRGB8888);
      if (buf == nullptr) {
        wl_shm_pool_destroy(pool);
        shm_ring_.destroy();
        return;
      }
      shm_ring_.buffers.push_back(buf);
    }
    wl_shm_pool_destroy(pool);
    std::fprintf(stderr, "panel: zero-copy memfd active (%ux%u x %u slots)\n",
                 init.width, init.height, init.slots);
  }

  void on_shm_frame(const cider::panel::ShmFrameMessage& frame) {
    if (!shm_ring_.valid() || frame.slot >= shm_ring_.slots) return;
    shm_latest_slot_ = frame.slot;
    shm_have_frame_ = true;
    const uint32_t x0 = std::min(frame.dirty_x, shm_ring_.width);
    const uint32_t y0 = std::min(frame.dirty_y, shm_ring_.height);
    const uint32_t x1 = std::min(shm_ring_.width, x0 + frame.dirty_w);
    const uint32_t y1 = std::min(shm_ring_.height, y0 + frame.dirty_h);
    if (!shm_dirty_valid_) {
      shm_dirty_x0_ = x0;
      shm_dirty_y0_ = y0;
      shm_dirty_x1_ = x1;
      shm_dirty_y1_ = y1;
      shm_dirty_valid_ = true;
    } else {
      shm_dirty_x0_ = std::min(shm_dirty_x0_, x0);
      shm_dirty_y0_ = std::min(shm_dirty_y0_, y0);
      shm_dirty_x1_ = std::max(shm_dirty_x1_, x1);
      shm_dirty_y1_ = std::max(shm_dirty_y1_, y1);
    }
    dirty_ = true;
    input_->set_panel_size(shm_ring_.width, shm_ring_.height);
    input_->set_surface_size(static_cast<uint32_t>(window_width_),
                             static_cast<uint32_t>(window_height_));
    pump();
  }

  void on_frame(const FrameDescriptor& frame) {
    shm_have_frame_ = false;
    latest_.assign(frame.pixels, frame.pixels + frame.pixel_bytes);
    latest_width_ = frame.width;
    latest_height_ = frame.height;
    have_latest_ = true;
    dirty_ = true;
    input_->set_panel_size(frame.width, frame.height);
    input_->set_surface_size(static_cast<uint32_t>(window_width_),
                             static_cast<uint32_t>(window_height_));
    pump();
  }

  // ---- Panel socket ----

  bool try_connect_panel() {
    if (options_.socket_path.empty()) {
      std::fprintf(stderr, "77 BLOCKED: no --socket PATH was supplied\n");
      blocked_ = true;
      return false;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (options_.socket_path.size() >= sizeof address.sun_path) {
      std::fprintf(stderr, "77 BLOCKED: panel socket path is too long\n");
      blocked_ = true;
      return false;
    }
    std::memcpy(address.sun_path, options_.socket_path.c_str(), options_.socket_path.size() + 1);

    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
      std::fprintf(stderr, "socket: %s\n", std::strerror(errno));
      blocked_ = true;
      return false;
    }
    int result = connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof address);
    if (result != 0 && errno == EINPROGRESS) {
      pollfd pfd{fd, POLLOUT, 0};
      const int polled = poll(&pfd, 1, 200);
      if (polled > 0) {
        int so_error = 0;
        socklen_t len = sizeof so_error;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &len) != 0) so_error = errno;
        result = so_error == 0 ? 0 : -1;
      } else {
        result = -1;
      }
    }
    if (result != 0) {
      close(fd);
      ++connect_attempts_;
      if (connect_attempts_ >= options_.connect_retries) {
        std::fprintf(stderr,
                     "77 BLOCKED: panel socket %s unavailable after %d attempts\n",
                     options_.socket_path.c_str(), connect_attempts_);
        blocked_ = true;
        return false;
      }
      next_connect_ms_ = now_ms() + static_cast<uint64_t>(std::max(0, options_.retry_delay_ms));
      return false;
    }

    panel_fd_ = fd;
    const int rcvbuf = 8 * 1024 * 1024;
    (void)setsockopt(panel_fd_, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
    connect_attempts_ = 0;
    decoder_.reset();
    shm_ring_.destroy();
    shm_have_frame_ = false;
    clear_pending_shm_fds();
    axis_accumulator_.clear();
    // 主动声明不接收 GPU host 直出的画面（'IDNP' 1），避免硬件直出时 hostlink
    // 每帧回头扫描同一 surface 诱发 kSurfaceLock / SURFACE_DOWNLOAD；同时协商
    // 三缓冲 memfd 零拷贝 + 脏区通知（'IDHS' 1）。
    const auto np_opt = cider::panel::encode_no_pictures_opt_in(true);
    send_input(np_opt.data(), np_opt.size());
    const auto shm_opt = cider::panel::encode_shm_opt_in(true);
    send_input(shm_opt.data(), shm_opt.size());
    std::fprintf(stderr, "panel: connected to %s\n", options_.socket_path.c_str());
    return true;
  }

  void disconnect_panel() {
    if (panel_fd_ >= 0) {
      close(panel_fd_);
      panel_fd_ = -1;
    }
    if (frame_cb_ != nullptr) {
      wl_callback_destroy(frame_cb_);
      frame_cb_ = nullptr;
    }
    frame_ready_ = true;
    decoder_.reset();
    shm_ring_.destroy();
    shm_have_frame_ = false;
    shm_dirty_valid_ = false;
    shm_force_full_ = true;
    clear_pending_shm_fds();
    input_queue_.clear();
    // The guest hostlink releases every key and pointer button of a source
    // when that source's socket reaches EOF (kernel/iokit.cpp kDisconnected).
    // Mirror that locally: drop the encoder's held state without emitting, so
    // a reconnected socket cannot re-assert a stale button on the next motion
    // or lose the next press because the old key was still marked down.
    input_->reset_held_state();
    axis_accumulator_.clear();
    next_connect_ms_ = now_ms() + static_cast<uint64_t>(std::max(0, options_.retry_delay_ms));
  }

  void on_panel_readable() {
    uint8_t buffer[256 * 1024];
    alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(int) * 8)];
    size_t read_total = 0;
    constexpr size_t kMaxBytesPerTurn = 8 * 1024 * 1024;
    for (;;) {
      iovec iov{buffer, sizeof buffer};
      msghdr msg{};
      msg.msg_iov = &iov;
      msg.msg_iovlen = 1;
      msg.msg_control = cbuf;
      msg.msg_controllen = sizeof cbuf;
      const ssize_t n = recvmsg(panel_fd_, &msg, MSG_CMSG_CLOEXEC);
      if (n > 0) {
        for (cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr;
             cmsg = CMSG_NXTHDR(&msg, cmsg)) {
          if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            const size_t fd_bytes = cmsg->cmsg_len - CMSG_LEN(0);
            const size_t count = fd_bytes / sizeof(int);
            const auto* fds = reinterpret_cast<const int*>(CMSG_DATA(cmsg));
            for (size_t i = 0; i < count; ++i) {
              if (fds[i] >= 0) pending_shm_fds_.push_back(fds[i]);
            }
          }
        }
        read_total += static_cast<size_t>(n);
        const auto error = decoder_.feed(buffer, static_cast<size_t>(n), *sink_);
        if (error != cider::panel::DecodeError::kNone) {
          std::fprintf(stderr, "panel: protocol error: %s\n",
                       cider::panel::decode_error_name(error));
          disconnect_panel();
          return;
        }
        // 单次事件循环读取上限 8 MiB 后让出，防止连续高帧率帧流饿死 Wayland 鼠标/键盘事件。
        if (read_total >= kMaxBytesPerTurn) return;
      } else if (n == 0) {
        std::fprintf(stderr, "panel: peer closed the connection\n");
        disconnect_panel();
        return;
      } else if (errno == EINTR) {
        continue;
      } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return;
      } else {
        std::fprintf(stderr, "panel: recv failed: %s\n", std::strerror(errno));
        disconnect_panel();
        return;
      }
    }
  }

  void flush_input() {
    if (input_queue_.flush(panel_fd_) == InputWriteQueue::Result::kError) {
      disconnect_panel();
    }
  }

  void send_input(const uint8_t* record, size_t size) {
    if (panel_fd_ < 0) return;
    if (!input_queue_.push(record, size)) {
      // Do not drop individual key releases or carry half a record into
      // a different connection when the peer stops reading.
      std::fprintf(stderr, "panel: input queue full or invalid record size\n");
      disconnect_panel();
      return;
    }
    flush_input();
  }

  void cleanup() {
    shm_ring_.destroy();
    clear_pending_shm_fds();
    destroy_slots();
    if (frame_cb_ != nullptr) {
      wl_callback_destroy(frame_cb_);
      frame_cb_ = nullptr;
    }
    destroy_pointer();
    destroy_keyboard();
    if (toplevel_ != nullptr) {
      xdg_toplevel_destroy(toplevel_);
      toplevel_ = nullptr;
    }
    if (xdg_surface_ != nullptr) {
      xdg_surface_destroy(xdg_surface_);
      xdg_surface_ = nullptr;
    }
    if (surface_ != nullptr) {
      wl_surface_destroy(surface_);
      surface_ = nullptr;
    }
    destroy_seat();
    if (wm_base_ != nullptr) {
      xdg_wm_base_destroy(wm_base_);
      wm_base_ = nullptr;
    }
    if (shm_ != nullptr) {
      wl_shm_destroy(shm_);
      shm_ = nullptr;
    }
    if (compositor_ != nullptr) {
      wl_compositor_destroy(compositor_);
      compositor_ = nullptr;
    }
    destroy_output();
    if (registry_ != nullptr) {
      wl_registry_destroy(registry_);
      registry_ = nullptr;
    }
    if (display_ != nullptr) {
      wl_display_disconnect(display_);
      display_ = nullptr;
    }
    if (panel_fd_ >= 0) {
      close(panel_fd_);
      panel_fd_ = -1;
    }
  }

  static constexpr wl_registry_listener s_registry_listener = {
      registry_global, registry_global_remove};
  static constexpr xdg_wm_base_listener s_wm_base_listener = {wm_base_ping};
  static constexpr xdg_surface_listener s_xdg_surface_listener = {xdg_surface_configure};
  static constexpr xdg_toplevel_listener s_toplevel_listener = {
      toplevel_configure, toplevel_close,
#ifdef XDG_TOPLEVEL_CONFIGURE_BOUNDS_SINCE_VERSION
      nullptr,
#endif
#ifdef XDG_TOPLEVEL_WM_CAPABILITIES_SINCE_VERSION
      nullptr,
#endif
  };
  static constexpr wl_seat_listener s_seat_listener = {
      seat_capabilities,
#ifdef WL_SEAT_NAME_SINCE_VERSION
      seat_name,
#endif
  };
  static constexpr wl_keyboard_listener s_keyboard_listener = {
      keyboard_keymap, keyboard_enter, keyboard_leave, keyboard_key,
      keyboard_modifiers,
#ifdef WL_KEYBOARD_REPEAT_INFO_SINCE_VERSION
      keyboard_repeat_info,
#endif
  };
  static constexpr wl_pointer_listener s_pointer_listener = {
      pointer_enter, pointer_leave, pointer_motion, pointer_button, pointer_axis,
#ifdef WL_POINTER_FRAME_SINCE_VERSION
      pointer_frame, pointer_axis_source, pointer_axis_stop, pointer_axis_discrete,
#endif
#ifdef WL_POINTER_AXIS_VALUE120_SINCE_VERSION
      pointer_axis_value120,
#endif
#ifdef WL_POINTER_AXIS_RELATIVE_DIRECTION_SINCE_VERSION
      pointer_axis_relative_direction,
#endif
  };
  static constexpr wl_buffer_listener s_buffer_listener = {buffer_release};
  static constexpr wl_callback_listener s_frame_listener = {frame_done};
  static constexpr wl_output_listener s_output_listener = {
      output_geometry, output_mode, output_done, output_scale,
#if defined(WL_OUTPUT_NAME_SINCE_VERSION)
      nullptr,
#endif
#if defined(WL_OUTPUT_DESCRIPTION_SINCE_VERSION)
      nullptr,
#endif
  };

  bool stats_enabled_ = false;
  uint64_t fps_window_start_ms_ = 0;
  uint32_t fps_frames_ = 0;
  int last_title_fps_tenths_ = -1;
  uint64_t stats_start_ms_ = 0;
  uint64_t stats_last_frame_ms_ = 0;
  uint64_t stats_frames_ = 0;
  uint64_t stats_intervals_ = 0;
  uint64_t stats_interval_sum_ms_ = 0;
  uint64_t stats_interval_max_ms_ = 0;
  uint64_t stats_dirty_pixels_ = 0;
  uint64_t stats_dirty_width_ = 0;
  uint64_t stats_dirty_height_ = 0;
  uint64_t stats_full_pixels_ = 0;
  uint64_t stats_full_frames_ = 0;
  Options options_;
  FrameDecoder decoder_;
  std::unique_ptr<InputEncoder> input_;
  std::unique_ptr<SinkImpl> sink_;
  wl_display* display_ = nullptr;
  wl_registry* registry_ = nullptr;
  wl_compositor* compositor_ = nullptr;
  uint32_t compositor_version_ = 0;
  wl_shm* shm_ = nullptr;
  xdg_wm_base* wm_base_ = nullptr;
  wl_seat* seat_ = nullptr;
  wl_output* output_ = nullptr;
  uint32_t output_name_ = 0;
  uint32_t output_version_ = 0;
  int buffer_scale_ = 1;
  uint32_t seat_version_ = 0;
  uint32_t seat_name_ = 0;
  uint32_t pointer_version_ = 0;
  PointerAxisAccumulator axis_accumulator_;
  wl_surface* surface_ = nullptr;
  xdg_surface* xdg_surface_ = nullptr;
  xdg_toplevel* toplevel_ = nullptr;
  wl_keyboard* keyboard_ = nullptr;
  wl_pointer* pointer_ = nullptr;
  wl_callback* frame_cb_ = nullptr;
  std::vector<Slot> slots_;
  uint32_t slots_width_ = 0;
  uint32_t slots_height_ = 0;
  bool slots_dirty_ = false;
  bool configured_ = false;
  bool frame_ready_ = true;
  bool quit_ = false;
  bool blocked_ = false;
  bool pointer_inside_ = false;
  bool screen_on_ = true;
  int window_width_ = 1440;
  int window_height_ = 900;
  int pending_width_ = 0;
  int pending_height_ = 0;
  int panel_fd_ = -1;
  InputWriteQueue input_queue_;
  int connect_attempts_ = 0;
  uint64_t next_connect_ms_ = 0;
  std::vector<uint8_t> latest_;
  uint32_t latest_width_ = 0;
  uint32_t latest_height_ = 0;
  bool have_latest_ = false;
  bool dirty_ = false;
  ShmRingClient shm_ring_;
  std::deque<int> pending_shm_fds_;
  uint32_t shm_latest_slot_ = 0;
  bool shm_have_frame_ = false;
  bool shm_dirty_valid_ = false;
  bool shm_force_full_ = true;
  uint32_t shm_dirty_x0_ = 0;
  uint32_t shm_dirty_y0_ = 0;
  uint32_t shm_dirty_x1_ = 0;
  uint32_t shm_dirty_y1_ = 0;
};

}  // namespace

int main(int argc, char** argv) {
  Options options;
  bool show_help = false;
  if (!parse_options(argc, argv, &options, &show_help)) {
    usage(argv[0]);
    return 2;
  }
  if (show_help) {
    usage(argv[0]);
    return 0;
  }
  if (options.socket_path.empty()) {
    std::fprintf(stderr, "cider-panel-wayland: --socket PATH is required\n");
    usage(argv[0]);
    return 2;
  }

  // The static callbacks need a stable object; there is exactly one window.
  PanelWindow window(options);
  return window.run();
}
