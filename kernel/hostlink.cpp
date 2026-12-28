// SPDX-License-Identifier: GPL-3.0-or-later

#include "signals.h"
#include "hostlink.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#ifdef __aarch64__
#include <arm_neon.h>
#elif defined(__SSE2__)
#include <emmintrin.h>
#endif
#include <ctime>
#include <vector>

#include "battery.h"
#include "cellular.h"
#include "identity.h"
#include "sensors.h"
#include "log.h"
#include "panel_reader.h"
#include "pointer_pacer.h"
#include "pidfd.h"
#include "proc.h"
#include "shm.h"
#include "swap_warm.h"
#include "torch.h"
#include "wifi.h"

namespace idroid::hostlink {

static pid_t g_audio_owner = 0;  // the process that opened the speaker (audiomxd)
int g_port = kDefaultPort;
const char* g_panel_socket = nullptr;
const char* g_audio_socket = nullptr;
DeviceInfo boot_keyboards[kKeyboards], boot_mice[kMice], boot_gamepads[kGamepads];
int g_refresh_hz = 60;

void ensure_brightness_watch();

namespace {

// Whether there is a panel link at all: a TCP port or a Unix socket.
bool served() { return g_port > 0 || g_panel_socket; }

// A Unix socket's client is one of the app's processes: its user is ikernel's. Only those
// can reach the socket in the app's private directory; this says so of each connection.
bool peer_is_self(int fd) {
  ucred peer{};
  socklen_t len = sizeof peer;
  return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) == 0 && peer.uid == getuid();
}

int listen_unix(const char* path, const char* name, int backlog = 1);

constexpr uint32_t kFrameMagic = 0x42464449;  // 'IDFB'
constexpr uint32_t kPowerMagic = 0x57504449;  // 'IDPW'
constexpr uint32_t kCursorImageMagic = 0x42434449;  // 'IDCB'
constexpr uint32_t kCursorPosMagic = 0x50434449;  // 'IDCP'
constexpr uint32_t kTouchMagic = 0x43544449;  // 'IDTC'
constexpr uint32_t kTrackpadMagic = 0x50544449;  // 'IDTP'
constexpr uint32_t kPointerMagic = 0x54504449;  // 'IDPT'
constexpr uint32_t kKeyMagic = 0x594b4449;    // 'IDKY'
constexpr uint32_t kKeyboardKeyMagic = 0x4b4b4449;  // 'IDKK'
constexpr uint32_t kKeyboardLedMagic = 0x4c4b4449;  // 'IDKL'
struct KeyboardOutput {
  int owner = -1;
  uint32_t mask = 0;
  bool pending = false;
};
KeyboardOutput g_keyboard_leds[kKeyboards];
constexpr uint32_t kWheelMagic = 0x52434449;  // 'IDCR'
constexpr uint32_t kTimeMagic = 0x4d544449;   // 'IDTM'
constexpr uint32_t kTimeSampleMagic = 0x53544449;  // 'IDTS'
constexpr uint32_t kNoPicturesMagic = 0x504e4449;  // 'IDNP'
constexpr uint32_t kCursorOptInMagic = 0x55434449;  // 'IDCU'
constexpr uint32_t kShmOptInMagic = 0x53484449;     // 'IDHS'
constexpr uint32_t kShmInitMagic = 0x4d534449;      // 'IDSM'
constexpr uint32_t kShmFrameMagic = 0x46534449;     // 'IDSF'
constexpr uint32_t kColorMatrixMagic = 0x58434449;  // 'IDCX': then 9 floats, row-major, linear light
constexpr uint32_t kColorOptInMagic = 0x4f434449;   // 'IDCO'
constexpr uint32_t kSensorRateMagic = 0x52534449;  // 'IDSR'
constexpr uint32_t kSensorMagic = 0x4e534449;      // 'IDSN'
constexpr uint32_t kStylusAttrMagic = 0x41504449;    // 'IDPA'
constexpr uint32_t kStylusMagic = 0x4e504449;        // 'IDPN'
constexpr uint32_t kGamepadLightsMagic = 0x4c474449; // 'IDGL'
constexpr uint32_t kGamepadMotorMagic = 0x56474449;  // 'IDGV'
constexpr uint32_t kPadSensorMagic = 0x53474449;     // 'IDGS'
constexpr uint32_t kPadColorMagic = 0x43474449;      // 'IDGC'
constexpr uint32_t kPadEnableMagic = 0x45474449;     // 'IDGE'
// Only the panel that supplied a controller can consume its feedback. Keep a
// transient separate from sustained levels so a subsequent level cannot erase it.
struct PadOutput {
  int owner = -1;
  uint32_t generation = 0;
  uint32_t lights = 0, motors = 0, sent = 0;
  uint8_t pulses[4] = {}, peaks[4] = {};
  bool send_lights = false, send_motors = false;
  int color = -1, motion = -1;  // pending settings; black and disabled are both valid
} g_outputs[kGamepads];

pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
uint32_t g_changes = 0;  // changed() calls (under g_lock)
uint32_t g_host_changes = 0;  // those of pictures the GPU's host shows itself (under g_lock)
// 订阅宿主直出画面的软面板客户端数量（未发 'IDNP' 1 的连接），用于在 --gpu-direct 模式下跳过冗余唤醒。
std::atomic<uint32_t> g_host_shown_clients{0};
// 最近一次 changed() 标记的画面是否由 GPU host 直出。无客户端时的 changed(true)
// 会在下面的优化中提前返回，但新连接仍须以此判定首帧是否属于 IDNP 1 过滤范围。
std::atomic<bool> g_front_shown_by_host{false};
pthread_mutex_t g_scanout_cb_lock = PTHREAD_MUTEX_INITIALIZER;
struct ScanoutCallbacks {
  bool (*lock)(Picture*) = nullptr;
  void (*unlock)() = nullptr;
};
ScanoutCallbacks g_scanout_cbs{};
std::atomic<bool (*)(Picture*)> g_scanout_lock_fast{nullptr};
std::atomic<void (*)()> g_scanout_unlock_fast{nullptr};

ScanoutCallbacks load_scanout_cbs() {
  pthread_mutex_lock(&g_scanout_cb_lock);
  const ScanoutCallbacks cbs = g_scanout_cbs;
  pthread_mutex_unlock(&g_scanout_cb_lock);
  return cbs;
}
bool g_power = true;
uint32_t g_brightness = 0;  // slider + 1, zero until CoreBrightness publishes a position (this process)
// Guest set_properties runs in children. The framebuffer-owning guest often serves the
// panel; shm lets brightness() from any guest wake that process's IDPW path.
struct BrightnessShared {
  std::atomic<uint32_t> value{0};       // slider + 1; 0 = none yet
  std::atomic<uint32_t> generation{0};  // bumps on every distinct publish
};
BrightnessShared* g_brightness_shm = nullptr;
// The panel listener (serve_client) often runs in a guest that called start(), not in the
// first process where init_brightness() ran. Each process that serves IDPW needs its own
// watcher to copy shm into that process's g_brightness and wake its g_cond.
std::atomic<bool> g_brightness_watch_started{false};
uint32_t g_sensor_us[kSensors + 1] = {};  // fallback when init() was not called (unit tests)
uint32_t g_sensor_set_mask = 0;
struct SharedSensorRates {
  std::atomic<uint32_t> us[kSensors + 1];
  std::atomic<uint32_t> set_mask{0};
  std::atomic<uint32_t> gen{0};
};
SharedSensorRates* g_shared_sensors = nullptr;

uint32_t desired_sensor_us(int s) {
  if (g_shared_sensors) return g_shared_sensors->us[s].load(std::memory_order_acquire);
  return g_sensor_us[s];
}

void* sensor_watch_main(void*) {
  if (!g_shared_sensors) return nullptr;
  uint32_t seen = g_shared_sensors->gen.load(std::memory_order_acquire);
  pthread_mutex_lock(&g_lock);
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
  for (;;) {
    shm::wait(&g_shared_sensors->gen, seen, -1);
    seen = g_shared_sensors->gen.load(std::memory_order_acquire);
    pthread_mutex_lock(&g_lock);
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);
  }
  return nullptr;
}
uint32_t g_cursor_img_seq = 0;  // under g_lock
uint32_t g_cursor_w = 0, g_cursor_h = 0;  // under g_lock
std::vector<uint8_t> g_cursor_rgba;  // under g_lock
uint32_t g_cursor_pos_seq = 0;  // under g_lock
std::atomic<uint64_t> g_cursor_tick{0};  // last visible cursor update, monotonic microseconds
uint32_t g_cursor_pos_hdr[3] = {};  // under g_lock
uint32_t g_color_seq = 0;  // under g_lock; 0 until the display is given a colour matrix
float g_color_matrix[9] = {};  // under g_lock
// A client of the panel link: the app that shows the panel, a tool beside it (tools/panel.py).
struct PanelClient {
  int fd;
  bool is_unix = false;
  bool gone = false;  // its connection ended (under g_lock)
  bool sample_clock = false;  // a client on another clock asked for a time sample
  bool host_shown = true;  // it takes the pictures the GPU's host shows itself too (under g_lock)
  bool wants_cursor = false;  // opted into 'IDCB'/'IDCP' via 'IDCU' (under g_lock)
  bool wants_shm = false;     // opted into 'IDSM'/'IDSF' memfd zero-copy via 'IDHS' (under g_lock)
  bool wants_color = false;  // opted into 'IDCX' via 'IDCO' (under g_lock)
  bool counted_visible = false;  // persistent display panel registered via IDCU/IDCO (under g_lock)
};
std::atomic<InputSink> g_sink{nullptr};
std::atomic<bool> g_started{false};
bool panel_client_enter_locked();
void start_panel_resume_warm();

bool write_all(int fd, const void* p, size_t n) {
  const uint8_t* b = static_cast<const uint8_t*>(p);
  while (n) {
    ssize_t w = send(fd, b, n, MSG_NOSIGNAL);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return false;
    b += w;
    n -= static_cast<size_t>(w);
  }
  return true;
}

// 发送 16 字节控制头并随附 1 个 SCM_RIGHTS 文件描述符（用于 'IDSM' memfd 握手）。
bool send_header_with_fd(int sock_fd, const uint32_t hdr[4], int attached_fd) {
  iovec iov{};
  iov.iov_base = const_cast<uint32_t*>(hdr);
  iov.iov_len = 16;
  alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
  msghdr msg{};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf;
  msg.msg_controllen = sizeof(cbuf);
  cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(cmsg), &attached_fd, sizeof(int));
  for (;;) {
    const ssize_t sent = sendmsg(sock_fd, &msg, MSG_NOSIGNAL);
    if (sent < 0 && errno == EINTR) continue;
    if (sent <= 0) return false;
    if (static_cast<size_t>(sent) == 16) return true;
    return write_all(sock_fd, reinterpret_cast<const uint8_t*>(hdr) + sent, 16 - static_cast<size_t>(sent));
  }
}

uint64_t now_us();

// Reads the client's input until it closes the connection.
void* touch_main(void* arg) {
  pthread_setname_np(pthread_self(), "panel-touch");
  setpriority(PRIO_PROCESS, 0, -8);
  PanelClient* client = static_cast<PanelClient*>(arg);
  const int fd = client->fd;
  PanelReader reader;
  // Keep the shared pointer state and delivery to the sink ordered across
  // readers. The sink may call back into the panel, so don't use g_lock.
  static std::mutex input_lock;
  static PointerPacer pointer(g_refresh_hz);
  PointerPacer::Source source;
  const bool mac = identity::mac();
  auto emit = [](const Input& event) {
    if (InputSink sink = g_sink.load()) sink(event);
  };
  auto receive = [&](uint8_t* p, size_t n) -> ssize_t {
    // No extra system call for input at or below the refresh rate. When a
    // fast mouse stops, deliver the last sample even if no more bytes arrive.
    uint64_t deadline = 0;
    if (mac) {
      std::lock_guard hold(input_lock);
      deadline = pointer.deadline(fd);
    }
    if (deadline) {
      const uint64_t now = now_us();
      if (now < deadline) {
        timespec wait{0, static_cast<long>((deadline - now) * 1000)};
        pollfd input{fd, POLLIN, 0};
        int ready = ppoll(&input, 1, &wait, nullptr);
        if (ready < 0) return -1;
        if (ready > 0) return recv(fd, p, n, 0);
      }
      std::lock_guard hold(input_lock);
      if (pointer.deadline(fd)) pointer.flush(emit);
    }
    return recv(fd, p, n, 0);
  };
  uint64_t at = 0;  // when the client's touches happened, as it last said
  float pen_pressure = 0.f, pen_altitude = 0.f, pen_azimuth = 0.f;
  bool skipped = false;  // an unknown record was passed over
  while (const uint8_t* pkt = reader.next(receive)) {
    uint32_t magic, w[4];
    memcpy(&magic, pkt, 4);
    memcpy(w, pkt + 4, 16);
    DeviceInfo device;
    Input in{};
    in.source = fd;
    if (magic == kTouchMagic || magic == kTrackpadMagic) {
      in.kind = magic == kTouchMagic ? Input::kTouch : Input::kTrackpad;
      in.a = w[0];
      in.b = w[1];
      memcpy(&in.x, &w[2], 4);
      memcpy(&in.y, &w[3], 4);
      in.time_ns = at;
    } else if (magic == kTimeSampleMagic) {
      pthread_mutex_lock(&g_lock);
      client->sample_clock = true;
      pthread_cond_broadcast(&g_cond);
      pthread_mutex_unlock(&g_lock);
      continue;
    } else if (magic == kPointerMagic) {
      in.kind = Input::kPointer;
      in.a = w[0];
      in.b = w[1];
      memcpy(&in.x, &w[2], 4);
      memcpy(&in.y, &w[3], 4);
      in.time_ns = at;
    } else if (magic == kTimeMagic) {
      memcpy(&at, &w[0], 8);
      continue;
    } else if (magic == kSensorMagic) {
      in.kind = Input::kSensor;
      in.a = w[0];
      memcpy(&in.x, &w[1], 4);
      memcpy(&in.y, &w[2], 4);
      memcpy(&in.z, &w[3], 4);
      in.time_ns = at;
    } else if (magic == kDeviceMotionMagic) {
      in.kind = Input::kDeviceMotion;
      memcpy(in.motion, pkt + 4, 40);  // 48-byte record: magic + 10 floats + padding
      in.time_ns = at;
    } else if (magic == kCompassMotionMagic) {
      in.kind = Input::kCompassMotion;
      memcpy(in.motion, pkt + 4, 72);  // 80-byte record: magic + 18 floats + cal_flags
      memcpy(&in.b, pkt + 76, 4);
      in.time_ns = at;
    } else if (magic == kMouseMagic) {  // 32-byte record: slot, buttons, 4 floats
      if (w[0] >= kMice || w[1] > 255) break;
      in.kind = Input::kMouse;
      in.time_ns = at;
      in.slot = w[0];
      in.a = w[1];
      memcpy(in.motion, pkt + 12, 16);
    } else if (magic == kGamepadMagic) {  // 32-byte record: slot and buttons, 6 floats
      in.slot = w[0] >> 24;
      if (in.slot >= kGamepads) break;
      in.kind = Input::kGamepad;
      in.time_ns = at;
      in.a = w[0] & 0xffffff;
      memcpy(in.motion, pkt + 8, 24);
    } else if (magic == kPadSensorMagic || magic == kPadTouchMagic) {  // 20 or 24 bytes
      in.slot = w[0] >> 24;
      if (in.slot >= kGamepads) break;
      in.kind = magic == kPadTouchMagic ? Input::kPadTouch : Input::kPadSensor;
      in.time_ns = at;
      in.a = w[0] & 0xffffff;
      memcpy(in.motion, pkt + 8, magic == kPadTouchMagic ? 16 : 12);
    } else if (magic == kKeyboardMagic || magic == kMouseDeviceMagic || magic == kGamepadDeviceMagic) {
      if (magic == kGamepadDeviceMagic) {
        in.a = w[0] >> 8;
        w[0] &= 0xff;
      }
      if (w[0] >= (magic == kKeyboardMagic ? kKeyboards : magic == kMouseDeviceMagic ? kMice : kGamepads)) break;
      device.vendor = w[1];
      device.product = w[2];
      device.flags = w[3];
      static_assert(kDeviceRecordSize == 20 + sizeof device.uuid + sizeof device.name);
      memcpy(device.uuid, pkt + 20, sizeof device.uuid);
      memcpy(device.name, pkt + 20 + sizeof device.uuid, sizeof device.name);
      device.uuid[sizeof device.uuid - 1] = device.name[sizeof device.name - 1] = 0;
      in.kind = magic == kKeyboardMagic ? Input::kKeyboard :
                magic == kMouseDeviceMagic ? Input::kMouseDevice : Input::kGamepadDevice;
      in.slot = w[0];
      in.device = &device;
    } else if (magic == kKeyboardKeyMagic) {
      if (w[0] >= kKeyboards || w[1] > 0xffff || w[2] > 0xffff || w[3] > 1) break;
      in.kind = Input::kKeyboardKey;
      in.slot = w[0];
      in.a = w[1] << 16 | w[2];
      in.b = w[3];
      in.time_ns = at;
    } else if (magic == kKeyMagic) {
      in.kind = Input::kKey;
      in.a = w[0] << 16 | (w[1] & 0xffff);
      in.b = w[2];
    } else if (magic == kStylusAttrMagic) {
      memcpy(&pen_pressure, &w[0], 4);
      memcpy(&pen_altitude, &w[1], 4);
      memcpy(&pen_azimuth, &w[2], 4);
      continue;
    } else if (magic == kStylusMagic) {
      in.kind = Input::kStylus;
      in.a = w[0];
      in.b = w[1];
      memcpy(&in.x, &w[2], 4);
      memcpy(&in.y, &w[3], 4);
      in.pressure = pen_pressure;
      in.altitude = pen_altitude;
      in.azimuth = pen_azimuth;
      in.time_ns = at;
    } else if (magic == kWheelMagic) {
      in.kind = Input::kWheel;
      memcpy(&in.y, &w[0], 4);
      memcpy(&in.x, &w[1], 4);
    } else if (magic == kNoPicturesMagic) {
      pthread_mutex_lock(&g_lock);
      const bool next_host_shown = (w[0] == 0);
      if (client->host_shown != next_host_shown) {
        client->host_shown = next_host_shown;
        if (next_host_shown) {
          g_host_shown_clients.fetch_add(1, std::memory_order_release);
        } else {
          g_host_shown_clients.fetch_sub(1, std::memory_order_release);
        }
        // 唤醒可能在等待首帧或待发画面的 writer，让它立即按新过滤状态重新判断。
        pthread_cond_broadcast(&g_cond);
      }
      pthread_mutex_unlock(&g_lock);
      continue;
    } else if (magic == kCursorOptInMagic) {
      bool should_warm = false;
      pthread_mutex_lock(&g_lock);
      client->wants_cursor = w[0] != 0;
      if (w[0] != 0 && !client->counted_visible) {
        client->counted_visible = true;
        should_warm = panel_client_enter_locked();
      }
      pthread_cond_broadcast(&g_cond);
      pthread_mutex_unlock(&g_lock);
      if (should_warm) start_panel_resume_warm();
      continue;
    } else if (magic == kShmOptInMagic) {
      pthread_mutex_lock(&g_lock);
      client->wants_shm = client->is_unix && (w[0] != 0);
      pthread_cond_broadcast(&g_cond);
      pthread_mutex_unlock(&g_lock);
      continue;
    } else if (magic == kColorOptInMagic) {
      bool should_warm = false;
      pthread_mutex_lock(&g_lock);
      client->wants_color = w[0] != 0;
      if (w[0] != 0 && !client->counted_visible) {
        client->counted_visible = true;
        should_warm = panel_client_enter_locked();
      }
      pthread_cond_broadcast(&g_cond);
      pthread_mutex_unlock(&g_lock);
      if (should_warm) start_panel_resume_warm();
      continue;
    } else if (link_magic(magic)) {
      // A record of a newer client's. Said once a connection: a client that sends one sends many.
      if (!skipped) logf("ikernel: panel link: skipping records this ikernel does not know (%.4s)",
                         reinterpret_cast<const char*>(pkt));
      skipped = true;
      continue;
    } else {
      break;
    }
    if (!mac) {
      emit(in);
      continue;
    }
    const bool motion = in.kind == Input::kPointer || in.kind == Input::kTrackpad;
    std::lock_guard hold(input_lock);
    const uint64_t tick = in.kind == Input::kPointer ? g_cursor_tick.load(std::memory_order_relaxed) : 0;
    pointer.submit(source, in, motion ? now_us() : 0, emit, tick);
  }
  Input ended{};
  ended.kind = Input::kDisconnected;
  ended.source = fd;
  if (mac) {
    std::lock_guard hold(input_lock);
    pointer.submit(source, ended, 0, emit);
  } else {
    emit(ended);
  }
  pthread_mutex_lock(&g_lock);
  client->gone = true;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
  return nullptr;
}

uint64_t now_us() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL + static_cast<uint64_t>(ts.tv_nsec) / 1000ULL;
}

#if defined(__aarch64__)
using Half = __fp16;
#else
using Half = _Float16;
#endif
static_assert(sizeof(Half) == 2, "half-precision type must be 16 bits");
static_assert(std::bit_cast<uint16_t>(static_cast<Half>(1.0f)) == 0x3c00,
              "half-precision type must use IEEE 754 binary16 encoding");
uint64_t now_ms() { return now_us() / 1000ULL; }

// Reads the picture into `out` as RGBA. Returns a hash of it, or 0 if there is none.
uint64_t scan(std::vector<uint8_t>* out, uint32_t* width, uint32_t* height) {
  const ScanoutCallbacks cbs = load_scanout_cbs();
  auto lock = cbs.lock;
  auto unlock = cbs.unlock;
  Picture p;
  if (!lock || !unlock || !lock(&p)) return 0;
  out->resize(static_cast<size_t>(p.width) * p.height * 4);
  uint8_t* d = out->data();
  constexpr uint64_t kPrime = 0x100000001b3ull;
  uint64_t h0 = 0xcbf29ce484222325ull ^ (static_cast<uint64_t>(p.width) << 32 | p.height);
  uint64_t h1 = 0x9e3779b97f4a7c15ull ^ h0;
  uint64_t h2 = 0xbf58476d1ce4e5b9ull ^ h1;
  uint64_t h3 = 0x94d049bb133111ebull ^ h2;
#ifdef __aarch64__
  const uint8x16_t kSwiz = {2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15};
  const uint8x16_t kAlpha = {0, 0, 0, 0xff, 0, 0, 0, 0xff, 0, 0, 0, 0xff, 0, 0, 0, 0xff};
#elif defined(__SSE2__)
  const __m128i kMaskB = _mm_set1_epi32(0x000000ff);
  const __m128i kMaskG = _mm_set1_epi32(0x0000ff00);
  const __m128i kMaskR = _mm_set1_epi32(0x00ff0000);
  const __m128i kMaskA = _mm_set1_epi32(static_cast<int>(0xff000000u));
  auto bgrx_to_rgba = [&](__m128i v) -> __m128i {
    const __m128i r = _mm_srli_epi32(_mm_and_si128(v, kMaskR), 16);
    const __m128i g = _mm_and_si128(v, kMaskG);
    const __m128i b = _mm_slli_epi32(_mm_and_si128(v, kMaskB), 16);
    return _mm_or_si128(_mm_or_si128(r, g), _mm_or_si128(b, kMaskA));
  };
#endif
  for (uint32_t y = 0; y < p.height; ++y) {
    const uint8_t* s = p.pixels + y * p.bytes_per_row;
    if (p.bgr10xr) {
      // Extended range: 384 is 0 and 894 is 1 (Metal's BGR10_XR), in the sRGB curve already.
      static const auto kXr = [] {
        std::array<uint8_t, 1024> t{};
        for (int v = 0; v < 1024; ++v) t[v] = v <= 384 ? 0 : v >= 894 ? 255 : static_cast<uint8_t>(((v - 384) * 255 + 255) / 510);
        return t;
      }();
      for (uint32_t x = 0; x < p.width; ++x, s += 4, d += 4) {
        uint32_t px;
        memcpy(&px, s, 4);
        d[0] = kXr[(px >> 20) & 0x3ff];
        d[1] = kXr[(px >> 10) & 0x3ff];
        d[2] = kXr[px & 0x3ff];
        d[3] = 0xff;
        h0 = (h0 ^ px) * kPrime;
      }
      continue;
    }
    if (p.rgba16f) {
      for (uint32_t x = 0; x < p.width; ++x, s += 8, d += 4) {
        Half ch[4];
        memcpy(ch, s, sizeof ch);
        for (int c = 0; c < 3; ++c) {
          float v = ch[c];
          d[c] = v > 0 ? (v >= 1 ? 255 : static_cast<uint8_t>(v * 255 + 0.5f)) : 0;
        }
        d[3] = 0xff;
        uint32_t px;
        memcpy(&px, d, 4);
        h0 = (h0 ^ px) * kPrime;
      }
      continue;
    }
    uint32_t x = 0;
#ifdef __aarch64__
    for (; x + 16 <= p.width; x += 16, s += 64, d += 64) {
      uint8x16_t v0 = vld1q_u8(s);
      uint8x16_t v1 = vld1q_u8(s + 16);
      uint8x16_t v2 = vld1q_u8(s + 32);
      uint8x16_t v3 = vld1q_u8(s + 48);
      vst1q_u8(d, vorrq_u8(vqtbl1q_u8(v0, kSwiz), kAlpha));
      vst1q_u8(d + 16, vorrq_u8(vqtbl1q_u8(v1, kSwiz), kAlpha));
      vst1q_u8(d + 32, vorrq_u8(vqtbl1q_u8(v2, kSwiz), kAlpha));
      vst1q_u8(d + 48, vorrq_u8(vqtbl1q_u8(v3, kSwiz), kAlpha));
      // Weight one block before adding so swapping two blocks (or pixels) cannot leave
      // the hash unchanged the way a commutative XOR of block pairs would.
      const uint64x2_t w0 = vreinterpretq_u64_u8(v0), w2 = vreinterpretq_u64_u8(v2);
      const uint64x2_t w1 = vreinterpretq_u64_u8(v1), w3 = vreinterpretq_u64_u8(v3);
      uint64x2_t q0 = vaddq_u64(w0, vaddq_u64(w2, w2));
      uint64x2_t q1 = vaddq_u64(w1, vaddq_u64(w3, w3));
      h0 = (h0 ^ vgetq_lane_u64(q0, 0)) * kPrime;
      h1 = (h1 ^ vgetq_lane_u64(q0, 1)) * kPrime;
      h2 = (h2 ^ vgetq_lane_u64(q1, 0)) * kPrime;
      h3 = (h3 ^ vgetq_lane_u64(q1, 1)) * kPrime;
    }
#elif defined(__SSE2__)
    for (; x + 16 <= p.width; x += 16, s += 64, d += 64) {
      const __m128i v0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s));
      const __m128i v1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s + 16));
      const __m128i v2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s + 32));
      const __m128i v3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s + 48));
      _mm_storeu_si128(reinterpret_cast<__m128i*>(d), bgrx_to_rgba(v0));
      _mm_storeu_si128(reinterpret_cast<__m128i*>(d + 16), bgrx_to_rgba(v1));
      _mm_storeu_si128(reinterpret_cast<__m128i*>(d + 32), bgrx_to_rgba(v2));
      _mm_storeu_si128(reinterpret_cast<__m128i*>(d + 48), bgrx_to_rgba(v3));
      // A plain v0 ^ v2 hashes two block pairs commutatively: swapping pixels at
      // x and x+8 within a 16-pixel group (or the two 4-pixel blocks) leaves the
      // hash unchanged and scan() would skip the changed picture. Weight v2 by
      // two before adding so that swap changes the value.
      const __m128i q0 = _mm_add_epi64(v0, _mm_add_epi64(v2, v2));
      const __m128i q1 = _mm_add_epi64(v1, _mm_add_epi64(v3, v3));
      uint64_t lane[4];
      _mm_storeu_si128(reinterpret_cast<__m128i*>(&lane[0]), q0);
      _mm_storeu_si128(reinterpret_cast<__m128i*>(&lane[2]), q1);
      h0 = (h0 ^ lane[0]) * kPrime;
      h1 = (h1 ^ lane[1]) * kPrime;
      h2 = (h2 ^ lane[2]) * kPrime;
      h3 = (h3 ^ lane[3]) * kPrime;
    }
#endif
    for (; x < p.width; ++x, s += 4, d += 4) {
      uint32_t px;
      memcpy(&px, s, 4);
      h0 = (h0 ^ px) * kPrime;
      d[0] = s[2];
      d[1] = s[1];
      d[2] = s[0];
      d[3] = 0xff;
    }
  }
  unlock();
  *width = p.width;
  *height = p.height;
  uint64_t hash = h0 ^ (h1 * 0x9e3779b97f4a7c15ull) ^ (h2 * 0xbf58476d1ce4e5b9ull) ^ (h3 * 0x94d049bb133111ebull);
  return hash ? hash : 1;
}

// 三缓冲 memfd 零拷贝共享帧环：与 Wayland WL_SHM_FORMAT_XRGB8888 及 macOS BGRX VRAM 同布局，
// 通过单遍 SSE2 逐行比对检测脏矩形，仅将脏行写入共享槽位。
struct ShmRing {
  static constexpr uint32_t kSlots = 3;
  int fd = -1;
  uint8_t* base = nullptr;
  size_t total_bytes = 0;
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t stride = 0;
  uint32_t next_slot = 0;
  std::vector<uint8_t> shadow;
  std::vector<uint8_t> slot_dirty[kSlots];

  ~ShmRing() { reset(); }

  void reset() {
    if (base && base != MAP_FAILED) munmap(base, total_bytes);
    base = nullptr;
    total_bytes = 0;
    if (fd >= 0) close(fd);
    fd = -1;
    width = height = stride = 0;
    next_slot = 0;
    shadow.clear();
    for (auto& d : slot_dirty) d.clear();
  }

  bool ensure(uint32_t w, uint32_t h, bool* recreated) {
    *recreated = false;
    if (w == 0 || h == 0 || w > 4096 || h > 2160) return false;
    if (fd >= 0 && width == w && height == h) return true;
    reset();
    const uint32_t s = w * 4u;
    const size_t slot_sz = static_cast<size_t>(s) * h;
    const size_t total = slot_sz * kSlots;
    int mfd = memfd_create("cider-panel-shm", MFD_CLOEXEC);
    if (mfd < 0) return false;
    if (ftruncate(mfd, static_cast<off_t>(total)) != 0) {
      close(mfd);
      return false;
    }
    void* mem = mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (mem == MAP_FAILED) {
      close(mfd);
      return false;
    }
    fd = mfd;
    base = static_cast<uint8_t*>(mem);
    total_bytes = total;
    width = w;
    height = h;
    stride = s;
    next_slot = 0;
    shadow.assign(slot_sz, 0);
    for (auto& d : slot_dirty) d.assign(h, 1);
    *recreated = true;
    return true;
  }

  // 逐行比对并更新 shadow，计算本帧脏矩形；仅将目标槽位的脏行同步至 memfd。
  // 返回 true 表示存在新画面需要通知客户端；false 表示画面无变化或无 scanout。
  bool scan_and_present(uint32_t* out_slot, uint32_t* out_dx, uint32_t* out_dy,
                        uint32_t* out_dw, uint32_t* out_dh, bool* out_init) {
    *out_init = false;
    const ScanoutCallbacks cbs = load_scanout_cbs();
    auto lock = cbs.lock;
    auto unlock = cbs.unlock;
    Picture p;
    if (!lock || !unlock || !lock(&p)) return false;

    bool recreated = false;
    if (!ensure(p.width, p.height, &recreated)) {
      unlock();
      return false;
    }

    uint32_t min_x = width, min_y = height, max_x = 0, max_y = 0;
    bool any_change = recreated;
    const size_t row_bytes = stride;

    for (uint32_t y = 0; y < height; ++y) {
      const uint8_t* src = p.pixels + static_cast<size_t>(y) * p.bytes_per_row;
      uint8_t* sh = shadow.data() + static_cast<size_t>(y) * row_bytes;
      if (p.rgba16f) {
        bool row_changed = recreated;
        for (uint32_t x = 0; x < width; ++x, src += 8, sh += 4) {
          Half ch[4];
          memcpy(ch, src, sizeof ch);
          uint8_t px[4];
          for (int c = 0; c < 3; ++c) {
            float v = ch[2 - c];
            px[c] = v > 0 ? (v >= 1 ? 255 : static_cast<uint8_t>(v * 255 + 0.5f)) : 0;
          }
          px[3] = 0xff;
          if (memcmp(sh, px, 4) != 0) {
            memcpy(sh, px, 4);
            row_changed = true;
            if (x < min_x) min_x = x;
            if (x + 1 > max_x) max_x = x + 1;
          }
        }
        if (row_changed) {
          any_change = true;
          if (y < min_y) min_y = y;
          if (y + 1 > max_y) max_y = y + 1;
          for (uint32_t s = 0; s < kSlots; ++s) slot_dirty[s][y] = 1;
        }
        continue;
      }

      if (!recreated) {
        // 快速行级比对：未变化行直接跳过，零写入。
        if (memcmp(src, sh, row_bytes) == 0) continue;
      }

      // 仅对变化行定位精确水平脏区间 [rx0, rx1)，再拷贝到 shadow。
      uint32_t rx0 = 0, rx1 = width;
      if (!recreated) {
        uint32_t x = 0;
#ifdef __SSE2__
        for (; x + 4 <= width; x += 4) {
          const __m128i a = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + x * 4));
          const __m128i b = _mm_loadu_si128(reinterpret_cast<const __m128i*>(sh + x * 4));
          if (_mm_movemask_epi8(_mm_cmpeq_epi8(a, b)) != 0xFFFF) break;
        }
#endif
        while (x < width && memcmp(src + x * 4, sh + x * 4, 4) == 0) ++x;
        rx0 = x;
        uint32_t xe = width;
#ifdef __SSE2__
        while (xe >= rx0 + 4) {
          const __m128i a = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + (xe - 4) * 4));
          const __m128i b = _mm_loadu_si128(reinterpret_cast<const __m128i*>(sh + (xe - 4) * 4));
          if (_mm_movemask_epi8(_mm_cmpeq_epi8(a, b)) != 0xFFFF) break;
          xe -= 4;
        }
#endif
        while (xe > rx0 && memcmp(src + (xe - 1) * 4, sh + (xe - 1) * 4, 4) == 0) --xe;
        rx1 = xe;
      }
      if (rx0 < rx1) {
        memcpy(sh + rx0 * 4, src + rx0 * 4, static_cast<size_t>(rx1 - rx0) * 4);
        any_change = true;
        if (rx0 < min_x) min_x = rx0;
        if (rx1 > max_x) max_x = rx1;
        if (y < min_y) min_y = y;
        if (y + 1 > max_y) max_y = y + 1;
        for (uint32_t s = 0; s < kSlots; ++s) slot_dirty[s][y] = 1;
      }
    }
    unlock();

    if (!any_change) return false;

    const uint32_t slot = next_slot;
    next_slot = (next_slot + 1) % kSlots;
    uint8_t* dst_slot = base + static_cast<size_t>(slot) * (static_cast<size_t>(stride) * height);
    auto& dirty = slot_dirty[slot];
    for (uint32_t y = 0; y < height; ++y) {
      if (!dirty[y]) continue;
      memcpy(dst_slot + static_cast<size_t>(y) * row_bytes,
             shadow.data() + static_cast<size_t>(y) * row_bytes, row_bytes);
      dirty[y] = 0;
    }

    *out_slot = slot;
    if (recreated || min_x >= max_x || min_y >= max_y) {
      *out_dx = 0;
      *out_dy = 0;
      *out_dw = width;
      *out_dh = height;
    } else {
      *out_dx = min_x;
      *out_dy = min_y;
      *out_dw = max_x - min_x;
      *out_dh = max_y - min_y;
    }
    *out_init = recreated;
    return true;
  }
};

struct ClientLaunch {
  int fd;
  bool is_unix;
};

// Warm backboardd's swapped-out pages when the panel reconnects after being away in the
// background (>= 3 s), cancelling immediately if the panel disconnects again.
uint32_t g_panel_clients = 0;
uint64_t g_panel_idle_since_us = 0;
uint64_t g_panel_last_warm_us = 0;
std::atomic<bool> g_panel_warm_running{false};
std::atomic<bool> g_panel_warm_cancel{false};

void* panel_resume_warm_main(void*) {
  (void)setpriority(PRIO_PROCESS, 0, 2);
  const auto t0 = now_us();
  idroid::swap_warm::Config cfg;
  cfg.max_warm_bytes = 128ULL << 20;
  const auto st = idroid::swap_warm::warm_swapped_pages(cfg, &g_panel_warm_cancel);
  const bool cancelled = st.cancelled || g_panel_warm_cancel.load(std::memory_order_relaxed);
  if (!cancelled) {
    pthread_mutex_lock(&g_lock);
    g_panel_last_warm_us = now_us();
    pthread_mutex_unlock(&g_lock);
  }
  if (st.bytes_advised > 0) {
    const uint64_t ms = (now_us() - t0) / 1000;
    logf("ikernel: panel resume warm%s: %.1f MiB swap populated in %llu ms",
         cancelled ? " (cancelled)" : "",
         static_cast<double>(st.bytes_advised) / (1024.0 * 1024.0),
         static_cast<unsigned long long>(ms));
  }
  g_panel_warm_running.store(false, std::memory_order_release);
  return nullptr;
}

void start_panel_resume_warm() {
  proc::notify_panel_resume(getpid());
  pthread_t warm_t;
  if (create_host_thread(&warm_t, nullptr, panel_resume_warm_main, nullptr) == 0) {
    pthread_detach(warm_t);
  } else {
    g_panel_warm_running.store(false, std::memory_order_release);
  }
}

bool panel_client_enter_locked() {
  constexpr uint64_t kMinHiddenUs = 3000000ULL;
  constexpr uint64_t kCooldownUs = 10000000ULL;
  const uint64_t now = now_us();
  const bool was_zero = (g_panel_clients == 0);
  if (was_zero) proc::set_panel_visible(true);
  if (g_panel_clients++ == 0 && g_panel_idle_since_us != 0 &&
      now >= g_panel_idle_since_us && (now - g_panel_idle_since_us) >= kMinHiddenUs &&
      (g_panel_last_warm_us == 0 || (now >= g_panel_last_warm_us && (now - g_panel_last_warm_us) >= kCooldownUs))) {
    if (!g_panel_warm_running.exchange(true, std::memory_order_acq_rel)) {
      g_panel_warm_cancel.store(false, std::memory_order_relaxed);
      return true;
    }
  }
  return false;
}

void panel_client_leave() {
  if (g_panel_clients > 0 && --g_panel_clients == 0) {
    g_panel_idle_since_us = now_us();
    g_panel_warm_cancel.store(true, std::memory_order_relaxed);
    proc::set_panel_visible(false);
  }
}

// One client, on a thread of its own: it gets the picture as it is now, then every change of
// it. Each client's input goes to the one sink.
void* serve_client(void* arg) {
  auto* launch = static_cast<ClientLaunch*>(arg);
  PanelClient client{launch->fd, launch->is_unix};
  delete launch;
  const int fd = client.fd;
  pthread_mutex_lock(&g_lock);
  g_host_shown_clients.fetch_add(1, std::memory_order_release);
  uint32_t seen = g_changes - 1;  // the picture as it is counts as a change
  // Count the synthetic initial change as host-shown when the current picture is, so an
  // IDNP=1 client that sends its opt-in before the first send skips that host-shown frame.
  uint32_t seen_host =
      g_host_changes - (g_front_shown_by_host.load(std::memory_order_acquire) ? 1u : 0u);
  auto changed_pad = [&]() {
    for (unsigned i = 0; i < kGamepads; ++i) {
      const auto& p = g_outputs[i];
      if (p.owner == fd && (p.send_lights || p.send_motors || p.color >= 0 || p.motion >= 0)) return i;
    }
    return kGamepads;
  };
  pthread_mutex_unlock(&g_lock);
  pthread_t reader;
  const int err = create_host_thread(&reader, nullptr, touch_main, &client);
  if (err != 0) {
    // 只有输入线程会报告对端断开。创建失败后不能等待它或 join 未初始化的句柄。
    pthread_mutex_lock(&g_lock);
    if (client.host_shown) {
      client.host_shown = false;
      g_host_shown_clients.fetch_sub(1, std::memory_order_release);
    }
    pthread_mutex_unlock(&g_lock);
    logf("ikernel: panel link: cannot start input reader: errno %d", err);
    close(fd);
    return nullptr;
  }
  std::vector<uint8_t> out;
  ShmRing shm_ring;
  bool was_shm = false;
  uint64_t sent_hash = 0;
  ScanPacer pacer;
  int sent_power = -1;
  uint32_t sent_brightness = 0;
  auto changed_led = [&]() {
    for (unsigned i = 0; i < kKeyboards; ++i)
      if (g_keyboard_leds[i].owner == fd && g_keyboard_leds[i].pending) return i;
    return kKeyboards;
  };
  uint32_t sent_sensor_us[kSensors + 1] = {};  // a new client samples nothing
  uint32_t sent_cursor_img = 0;
  uint32_t sent_cursor_pos = 0;
  uint32_t sent_color = 0;
  auto sensor_changed = [&]() {
    for (int s = 1; s <= kSensors; ++s)
      if (sent_sensor_us[s] != desired_sensor_us(s)) return s;
    return 0;
  };
  auto skips_host_picture = [&]() {
    pthread_mutex_lock(&g_lock);
    const bool skip = !client.host_shown && g_front_shown_by_host.load(std::memory_order_acquire);
    pthread_mutex_unlock(&g_lock);
    return skip;
  };
  while (true) {
    uint32_t hdr[4] = {};
    std::vector<uint8_t> cursor_copy;
    bool gone = false;
    bool power_changed = false;
    bool skip_picture = false;
    int sensor = 0;
    bool cursor_img = false;
    bool cursor_pos_changed = false;
    bool use_shm = false;
    bool color_changed = false;
    float color[9];
    int scan_cap_fps = kMaxFps;

    pthread_mutex_lock(&g_lock);
    while (true) {
      gone = client.gone;
      use_shm = client.wants_shm;
      power_changed = !gone && (sent_power != g_power || sent_brightness != g_brightness);
      sensor = (gone || power_changed) ? 0 : sensor_changed();
      cursor_img = !gone && !power_changed && !sensor && client.wants_cursor &&
                   g_cursor_img_seq != 0 && sent_cursor_img != g_cursor_img_seq;
      cursor_pos_changed = !gone && !power_changed && !sensor && !cursor_img &&
                           client.wants_cursor && sent_cursor_pos != g_cursor_pos_seq;
      color_changed = client.wants_color && sent_color != g_color_seq;
      if (gone || power_changed || client.sample_clock || sensor || cursor_img || cursor_pos_changed ||
          color_changed || changed_pad() != kGamepads || changed_led() != kKeyboards) break;

      if (use_shm != was_shm) {
        // 客户端切换共享内存模式时立即触发一次首帧同步；IDNP 1 客户端跳过宿主直出画面，
        // 但仍在本轮应用传输模式切换，避免反复触发同步。
        seen = g_changes;
        seen_host = g_host_changes;
        skip_picture = !client.host_shown &&
                       g_front_shown_by_host.load(std::memory_order_acquire);
        break;
      }

      if (g_changes == seen) {
        pthread_cond_wait(&g_cond, &g_lock);
        continue;
      }
      if (!client.host_shown &&
          (g_changes - seen == g_host_changes - seen_host ||
           g_front_shown_by_host.load(std::memory_order_acquire))) {
        seen = g_changes;
        seen_host = g_host_changes;
        continue;
      }
      const uint64_t now = now_us();
      const int cap_fps = g_refresh_hz > 0 && g_refresh_hz < kMaxFps ? g_refresh_hz : kMaxFps;
      const uint64_t rem_us = pacer.wait_us(now, cap_fps);
      if (rem_us > 0) {
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        const uint64_t rem_ns = rem_us * 1000ULL;
        until.tv_sec += static_cast<time_t>((until.tv_nsec + rem_ns) / 1000000000ULL);
        until.tv_nsec = static_cast<long>((until.tv_nsec + rem_ns) % 1000000000ULL);
        pthread_cond_timedwait(&g_cond, &g_lock, &until);
        continue;
      }
      scan_cap_fps = cap_fps;
      seen = g_changes;
      seen_host = g_host_changes;
      break;
    }
    if (power_changed) {
      sent_power = g_power;
      hdr[0] = kPowerMagic;
      hdr[1] = g_power;
      hdr[2] = static_cast<uint32_t>(g_refresh_hz);
      hdr[3] = sent_brightness = g_brightness;
    } else if (client.sample_clock) {
      client.sample_clock = false;
      timespec ts;
      clock_gettime(CLOCK_MONOTONIC, &ts);
      uint64_t ns = ts.tv_sec * 1000000000ull + ts.tv_nsec;
      hdr[0] = kTimeSampleMagic;
      memcpy(hdr + 1, &ns, sizeof ns);
    } else if (sensor) {
      const uint32_t target_us = desired_sensor_us(sensor);
      sent_sensor_us[sensor] = target_us;
      hdr[0] = kSensorRateMagic;
      hdr[1] = static_cast<uint32_t>(sensor);
      hdr[2] = target_us;
    } else if (cursor_img) {
      sent_cursor_img = g_cursor_img_seq;
      hdr[0] = kCursorImageMagic;
      hdr[1] = g_cursor_w;
      hdr[2] = g_cursor_h;
      hdr[3] = sent_cursor_img;
      cursor_copy = g_cursor_rgba;
    } else if (cursor_pos_changed) {
      sent_cursor_pos = g_cursor_pos_seq;
      hdr[0] = kCursorPosMagic;
      hdr[1] = g_cursor_pos_hdr[0];
      hdr[2] = g_cursor_pos_hdr[1];
      hdr[3] = g_cursor_pos_hdr[2];
    } else if (color_changed) {
      sent_color = g_color_seq;
      hdr[0] = kColorMatrixMagic;
      hdr[1] = sent_color;
      memcpy(color, g_color_matrix, sizeof color);
    } else if (unsigned slot = changed_led(); slot < kKeyboards) {
      hdr[0] = kKeyboardLedMagic;
      hdr[1] = slot;
      hdr[2] = g_keyboard_leds[slot].mask;
      g_keyboard_leds[slot].pending = false;
    } else if (unsigned pad = changed_pad(); pad < kGamepads) {
      auto& p = g_outputs[pad];
      hdr[3] = p.generation << 8 | pad;
      if (p.motion >= 0) {
        hdr[0] = kPadEnableMagic;
        hdr[1] = p.motion;
        p.motion = -1;
      } else if (p.color >= 0) {
        hdr[0] = kPadColorMagic;
        hdr[1] = p.color;
        p.color = -1;
      } else if (p.send_motors) {
        hdr[0] = kGamepadMotorMagic;
        hdr[1] = p.motors;
        // A level can rise and fall while the socket is writing a frame.
        // Preserve those taps and simultaneous transients in separate IDGVs.
        p.send_motors = false;
        for (unsigned i = 0; i < 4; ++i) {
          if (!((p.sent | p.motors) & (255u << (i * 8)))) p.pulses[i] = std::max(p.pulses[i], p.peaks[i]);
          p.peaks[i] = 0;
          if (!p.pulses[i]) continue;
          if (hdr[2]) p.send_motors = true;
          else {
            hdr[2] = p.pulses[i] | i << 8;
            p.pulses[i] = 0;
          }
        }
        p.sent = p.motors;
      } else {
        hdr[0] = kGamepadLightsMagic;
        hdr[1] = p.lights;
        p.send_lights = false;
      }
    }
    pthread_mutex_unlock(&g_lock);
    if (gone) break;
    if (skip_picture) {
      if (use_shm) {
        if (!was_shm) {
          shm_ring.reset();
          was_shm = true;
        }
      } else if (was_shm) {
        shm_ring.reset();
        was_shm = false;
        sent_hash = 0;
      }
      continue;
    }
    if (hdr[0] && hdr[0] != kCursorImageMagic) {
      if (!write_all(fd, hdr, sizeof hdr)) break;
      if (hdr[0] == kColorMatrixMagic && !write_all(fd, color, sizeof color)) break;
      continue;
    }
    if (cursor_img) {
      if (!write_all(fd, hdr, sizeof hdr) ||
          (!cursor_copy.empty() && !write_all(fd, cursor_copy.data(), cursor_copy.size())))
        break;
      continue;
    }
    if (use_shm) {
      // IDNP 1 may have arrived after the wait loop released g_lock; skip before mutating
      // the shared ring so a later non-host picture still initialises it correctly.
      if (skips_host_picture()) {
        if (!was_shm) {
          shm_ring.reset();
          was_shm = true;
        }
        continue;
      }
      pacer.note_scan(now_us(), scan_cap_fps);
      if (!was_shm) {
        shm_ring.reset();
        was_shm = true;
      }
      uint32_t slot = 0, dx = 0, dy = 0, dw = 0, dh = 0;
      bool need_init = false;
      if (shm_ring.scan_and_present(&slot, &dx, &dy, &dw, &dh, &need_init)) {
        if (need_init) {
          uint32_t init_hdr[4] = {
              kShmInitMagic,
              shm_ring.width,
              shm_ring.height,
              (ShmRing::kSlots << 24) | (shm_ring.stride & 0x00FFFFFFu),
          };
          if (!send_header_with_fd(fd, init_hdr, shm_ring.fd)) break;
        }
        hdr[0] = kShmFrameMagic;
        hdr[1] = (slot & 0xFFu) | (seen << 8);
        hdr[2] = ((dx & 0xFFFFu) << 16) | (dy & 0xFFFFu);
        hdr[3] = ((dw & 0xFFFFu) << 16) | (dh & 0xFFFFu);
        if (!write_all(fd, hdr, sizeof hdr)) break;
      }
      continue;
    }
    if (was_shm) {
      shm_ring.reset();
      was_shm = false;
      sent_hash = 0;
    }
    uint32_t w = 0, h = 0;
    pacer.note_scan(now_us(), scan_cap_fps);
    uint64_t hash = scan(&out, &w, &h);
    if (!hash || hash == sent_hash) continue;  // nothing to show, or the same picture again
    // An IDNP=1 opt-in may have been received while scan() waited on the framebuffer.
    // The frame is not on the wire yet, so drop it rather than blocking controls behind it.
    if (skips_host_picture()) continue;
    sent_hash = hash;
    hdr[0] = kFrameMagic;
    hdr[1] = w;
    hdr[2] = h;
    hdr[3] = seen;
    if (!write_all(fd, hdr, sizeof hdr) || !write_all(fd, out.data(), out.size())) break;
  }
  shutdown(fd, SHUT_RDWR);
  pthread_join(reader, nullptr);
  pthread_mutex_lock(&g_lock);
  if (client.host_shown) {
    client.host_shown = false;
    g_host_shown_clients.fetch_sub(1, std::memory_order_release);
  }
  if (client.counted_visible) {
    client.counted_visible = false;
    panel_client_leave();
  }
  pthread_mutex_unlock(&g_lock);
  close(fd);
  return nullptr;
}

in_addr_t panel_bind_addr(const char** label) {
  const char* env = getenv("IDROID_PANEL_BIND");
  if (env && *env) {
    in_addr a{};
    if (inet_pton(AF_INET, env, &a) == 1) {
      if (label) *label = env;
      return a.s_addr;
    }
  }
  if (label) *label = "127.0.0.1";
  return htonl(INADDR_LOOPBACK);
}

// The TCP listener on --panel-port (or, + 1, the speaker's), or -1.
int listen_tcp(int port, int backlog, const char* name, bool retry = false) {
  const char* bind_label = "127.0.0.1";
  sockaddr_in sa{};
  sa.sin_family = AF_INET;
  sa.sin_port = htons(static_cast<uint16_t>(port));
  sa.sin_addr.s_addr = panel_bind_addr(&bind_label);
  int ls = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  int one = 1;
  if (ls >= 0) setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  if (ls < 0 || bind(ls, reinterpret_cast<sockaddr*>(&sa), sizeof sa) != 0 || listen(ls, backlog) != 0) {
    // Another process has the port (a second framebuffer client), or no network.
    const int error = errno;
    if (!retry || error != EADDRINUSE)
      logf("ikernel: %s link: cannot listen on %s:%d: errno %d", name, bind_label, port, error);
    if (ls >= 0) close(ls);
    errno = error;
    return -1;
  }
  logf("ikernel: %s link on %s:%d", name, bind_label, port);
  return ls;
}

// A connection to one of a link's listeners: a TCP client's has no delay, and a Unix
// socket's must be the app's (peer_is_self). -1: none, or not one to serve.
int accept_link(int ls, bool unix_socket) {
  int fd = accept4(ls, nullptr, nullptr, SOCK_CLOEXEC);
  if (fd < 0) return -1;
  if (unix_socket) {
    if (!peer_is_self(fd)) {
      close(fd);
      errno = EPERM;
      return -1;
    }
    const int sndbuf = 8 * 1024 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf);
  } else {
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  }
  return fd;
}

void* listen_main(void*) {
  const int ls_unix = g_panel_socket ? listen_unix(g_panel_socket, "panel", 4) : -1;
  if (ls_unix >= 0) logf("ikernel: panel link on %s", g_panel_socket);
  const int ls_tcp = g_port > 0 ? listen_tcp(g_port, 4, "panel") : -1;
  if (ls_unix < 0 && ls_tcp < 0) {
    g_started = false;
    return nullptr;
  }
  if (g_shared_sensors) {
    pthread_t watcher;
    if (create_host_thread(&watcher, nullptr, sensor_watch_main, nullptr) == 0)
      pthread_detach(watcher);
  }
  while (true) {
    // Watcher startup is independent of g_started: a failed create must retry even
    // after the listener is up, or IDPW never carries a live brightness.
    ensure_brightness_watch();
    pollfd fds[2] = {{ls_unix, POLLIN, 0}, {ls_tcp, POLLIN, 0}};
    const int timeout = g_brightness_watch_started.load(std::memory_order_acquire) ? -1 : 1000;
    if (poll(fds, 2, timeout) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < 2; ++i) {
      if (!(fds[i].revents & POLLIN)) continue;
      int fd = accept_link(fds[i].fd, i == 0);
      if (fd < 0) {
        // Out of descriptors or memory: the connection waits rather than the loop spinning.
        if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) usleep(100000);
        continue;
      }
      ensure_brightness_watch();
      pthread_t thread;
      auto* launch = new ClientLaunch{fd, i == 0};
      const int err = create_host_thread(&thread, nullptr, serve_client, launch);
      if (err != 0) {
        delete launch;
        logf("ikernel: panel link: cannot start client thread: errno %d", err);
        close(fd);
        continue;
      }
      pthread_detach(thread);
    }
  }
  if (ls_unix >= 0) close(ls_unix);
  if (ls_tcp >= 0) close(ls_tcp);
  return nullptr;
}

// ---- the battery (and location reports on the same link) ----

constexpr uint32_t kBatteryMagic = 0x54424449;   // 'IDBT'
constexpr uint32_t kLocationMagic = 0x434c4449;  // 'IDLC' (kernel/sensors.h)
std::mutex g_battery_fds_lock;
int g_battery_listener = -1;
int g_battery_client = -1;

bool valid_battery_report(const battery::Report& r) {
  return r.percent >= 0 && r.percent <= 100 &&
         r.status >= 1 && r.status <= battery::kStatusFull &&
         r.plugged >= 0 && (r.present == 0 || r.present == 1) &&
         r.temperature >= -2731 && r.temperature <= 2000 &&
         r.voltage >= 0 && r.voltage <= 100000 &&
         r.current >= -100000 && r.current <= 100000 &&
         r.charge >= -1 && r.cycles >= -1;
}

// The fuel gauge's readings, from one client at a time, for as long as the system runs.
void* battery_main(void*) {
  const int ls = g_battery_listener;
  const uid_t uid = getuid();
  while (true) {
    pollfd ready{ls, POLLIN, 0};
    if (poll(&ready, 1, -1) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    int fd;
    {
      // The listener is nonblocking so fork only waits for the descriptor
      // to be recorded, never for a client to connect.
      std::lock_guard<std::mutex> hold(g_battery_fds_lock);
      fd = accept4(ls, nullptr, nullptr, SOCK_CLOEXEC);
      if (fd < 0) {
        if (errno == EINTR || errno == EAGAIN) continue;
        break;
      }
      g_battery_client = fd;
    }
    ucred peer{};
    socklen_t len = sizeof peer;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) == 0 && peer.uid == uid) {
      // Each record is its magic, then a body whose size the magic gives.
      static_assert(sizeof(cellular::Report) >= sizeof(sensors::Report));
      static_assert(sizeof(cellular::Report) >= sizeof(battery::Report));
      uint8_t record[4 + sizeof(cellular::Report)];
      size_t have = 0, need = 4;
      while (true) {
        ssize_t r = recv(fd, record + have, need - have, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        have += static_cast<size_t>(r);
        if (have < need) continue;
        uint32_t magic;
        memcpy(&magic, record, 4);
        if (need == 4) {
          if (magic == kBatteryMagic) need += sizeof(battery::Report);
          else if (magic == kLocationMagic) need += sizeof(sensors::Report);
          else if (magic == cellular::kMagic) need += sizeof(cellular::Report);
          else break;
          continue;
        }
        have = 0;
        need = 4;
        if (magic == kBatteryMagic) {
          battery::Report reading;
          memcpy(&reading, record + 4, sizeof reading);
          if (valid_battery_report(reading)) battery::report(reading);
        } else if (magic == kLocationMagic) {
          sensors::Report report;
          memcpy(&report, record + 4, sizeof report);
          sensors::report_location(report);
        } else {
          cellular::Report report;
          memcpy(&report, record + 4, sizeof report);
          cellular::report(report);
        }
      }
    }
    std::lock_guard<std::mutex> hold(g_battery_fds_lock);
    close(fd);
    g_battery_client = -1;
  }
  std::lock_guard<std::mutex> hold(g_battery_fds_lock);
  close(ls);
  g_battery_listener = -1;
  return nullptr;
}

// ---- Wi-Fi ----

std::mutex g_wifi_fds_lock;
int g_wifi_listener = -1;
int g_wifi_client = -1;
int g_wifi_wake = -1;
pthread_t g_wifi_watcher{};
bool g_wifi_watcher_valid = false;
std::atomic<bool> g_wifi_stop{false};

bool valid_wifi_report(const wifi::Report& r) {
  return (r.powered == 0 || r.powered == 1) &&
         (r.associated == 0 || r.associated == 1) &&
         r.ssid_len <= 32 &&
         r.security <= wifi::kSecEap;
}

bool valid_wifi_scan_entry(const wifi::ScanEntry& e) {
  return e.ssid_len <= 32 &&
         e.security <= wifi::kSecEap &&
         e.ie_len <= wifi::kMaxScanIeBytes;
}

struct WifiCmdWatchCtx {
  int wake_fd;
  uint32_t start_seq;
  std::atomic<bool>* stop_flag;
};

void* wifi_cmd_watch(void* arg) {
  auto* ctx = static_cast<WifiCmdWatchCtx*>(arg);
  const int wake = ctx->wake_fd;
  uint32_t seen = ctx->start_seq;
  std::atomic<bool>* stop = ctx->stop_flag;
  delete ctx;

  auto* gen = wifi::cmd_generation();
  if (!gen) return nullptr;
  while (!stop->load(std::memory_order_acquire)) {
    const uint32_t now = gen->load(std::memory_order_acquire);
    if (now != seen) {
      seen = now;
      const uint64_t one = 1;
      ssize_t w = write(wake, &one, sizeof one);
      if (w < 0 && errno == EBADF) break;
      continue;
    }
    shm::wait(gen, seen, -1);
  }
  return nullptr;
}

void run_wifi_client_session(int fd, int wake, uint32_t* cmd_cursor) {
  wifi::set_client_connected(true);
  timeval tv{2, 0};
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

  auto flush_commands = [&]() -> bool {
    wifi::Command cmd{};
    uint32_t next_seq = *cmd_cursor;
    while (wifi::next_command(*cmd_cursor, &cmd, &next_seq)) {
      *cmd_cursor = next_seq;
      if (!write_all(fd, &cmd, sizeof cmd)) return false;
    }
    return true;
  };

  enum class RxPhase { kMagic, kReport, kScanHdr, kScanBody };
  RxPhase phase = RxPhase::kMagic;
  std::vector<uint8_t> buf(4);
  size_t have = 0;
  size_t need = 4;
  uint32_t scan_seq = 0;
  uint32_t scan_count = 0;

  if (!flush_commands()) {
    wifi::set_client_connected(false);
    return;
  }

  while (true) {
    pollfd fds[2] = {{fd, POLLIN, 0}, {wake, POLLIN, 0}};
    int nready = poll(fds, wake >= 0 ? 2 : 1, -1);
    if (nready < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (wake >= 0 && (fds[1].revents & POLLIN)) {
      uint64_t val = 0;
      while (read(wake, &val, sizeof val) > 0) {}
      if (!flush_commands()) break;
    }
    if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
      bool closed = false;
      while (true) {
        ssize_t r = recv(fd, buf.data() + have, need - have, MSG_DONTWAIT);
        if (r == 0) {
          closed = true;
          break;
        }
        if (r < 0) {
          if (errno == EINTR) continue;
          if (errno == EAGAIN || errno == EWOULDBLOCK) break;
          closed = true;
          break;
        }
        have += static_cast<size_t>(r);
        if (have < need) continue;
        have = 0;

        if (phase == RxPhase::kMagic) {
          uint32_t magic = 0;
          memcpy(&magic, buf.data(), 4);
          if (magic == wifi::kReportMagic) {
            phase = RxPhase::kReport;
            need = sizeof(wifi::Report);
            buf.resize(need);
          } else if (magic == wifi::kScanMagic) {
            phase = RxPhase::kScanHdr;
            need = 8;
            buf.resize(need);
          } else {
            closed = true;
            break;
          }
        } else if (phase == RxPhase::kReport) {
          wifi::Report reading{};
          memcpy(&reading, buf.data(), sizeof reading);
          if (valid_wifi_report(reading)) wifi::report(reading);
          phase = RxPhase::kMagic;
          need = 4;
          buf.resize(4);
        } else if (phase == RxPhase::kScanHdr) {
          memcpy(&scan_seq, buf.data(), 4);
          memcpy(&scan_count, buf.data() + 4, 4);
          if (scan_count > wifi::kMaxScanResults) {
            closed = true;
            break;
          }
          if (scan_count == 0) {
            wifi::report_scans(scan_seq, nullptr, 0);
            phase = RxPhase::kMagic;
            need = 4;
            buf.resize(4);
          } else {
            phase = RxPhase::kScanBody;
            need = static_cast<size_t>(scan_count) * sizeof(wifi::ScanEntry);
            buf.resize(need);
          }
        } else if (phase == RxPhase::kScanBody) {
          const auto* raw = reinterpret_cast<const wifi::ScanEntry*>(buf.data());
          std::vector<wifi::ScanEntry> clean;
          clean.reserve(scan_count);
          for (uint32_t i = 0; i < scan_count; ++i) {
            if (valid_wifi_scan_entry(raw[i])) clean.push_back(raw[i]);
          }
          wifi::report_scans(scan_seq, clean.data(), clean.size());
          phase = RxPhase::kMagic;
          need = 4;
          buf.resize(4);
        }
      }
      if (closed) break;
    }
  }
  wifi::set_client_connected(false);
}

void* wifi_main(void*) {
  const int ls = g_wifi_listener;
  const int wake = g_wifi_wake;
  const uid_t uid = getuid();
  uint32_t cmd_cursor = wifi::latest_command_seq();
  while (true) {
    pollfd fds[2] = {{ls, POLLIN, 0}, {wake, POLLIN, 0}};
    if (poll(fds, wake >= 0 ? 2 : 1, -1) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (wake >= 0 && (fds[1].revents & POLLIN)) {
      uint64_t val = 0;
      while (read(wake, &val, sizeof val) > 0) {}
    }
    if (!(fds[0].revents & POLLIN)) continue;
    int fd;
    {
      std::lock_guard<std::mutex> hold(g_wifi_fds_lock);
      fd = accept4(ls, nullptr, nullptr, SOCK_CLOEXEC);
      if (fd < 0) {
        if (errno == EINTR || errno == EAGAIN) continue;
        break;
      }
      g_wifi_client = fd;
    }
    ucred peer{};
    socklen_t len = sizeof peer;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) == 0 && peer.uid == uid)
      run_wifi_client_session(fd, wake, &cmd_cursor);
    std::lock_guard<std::mutex> hold(g_wifi_fds_lock);
    close(fd);
    g_wifi_client = -1;
  }
  g_wifi_stop.store(true, std::memory_order_release);
  wifi::wake_cmd_watchers();
  // Join the watcher before closing wake so it can never write to a reused descriptor.
  if (g_wifi_watcher_valid) {
    g_wifi_watcher_valid = false;
    pthread_join(g_wifi_watcher, nullptr);
  }
  std::lock_guard<std::mutex> hold(g_wifi_fds_lock);
  if (ls >= 0) close(ls);
  if (wake >= 0) close(wake);
  g_wifi_listener = g_wifi_wake = -1;
  return nullptr;
}

// ---- the torch ----

std::mutex g_torch_fds_lock;
int g_torch_listener = -1;
int g_torch_client = -1;
int g_torch_wake = -1;
int g_torch_owner_pidfd = -1;
pthread_t g_torch_watcher{};
bool g_torch_watcher_valid = false;
uint32_t g_torch_watch_start_gen = 0;
std::atomic<bool> g_torch_stop{false};

// Wakes torch_main whenever any guest process writes a new request to /dev/idroid-torch.
void* torch_cmd_watch(void* arg) {
  const int wake = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  auto* gen = torch::cmd_generation();
  uint32_t seen = g_torch_watch_start_gen;
  if (!g_torch_stop.load(std::memory_order_acquire) && torch::desired(nullptr, nullptr, nullptr)) {
    const uint64_t one = 1;
    if (write(wake, &one, sizeof one) < 0 && errno == EBADF) return nullptr;
  }
  while (!g_torch_stop.load(std::memory_order_acquire)) {
    const uint32_t now = gen->load(std::memory_order_acquire);
    if (now != seen) {
      seen = now;
      const uint64_t one = 1;
      ssize_t w = write(wake, &one, sizeof one);
      if (w < 0 && errno == EBADF) break;
      continue;
    }
    shm::wait(gen, seen, -1);
  }
  return nullptr;
}

void* torch_main(void*) {
  TorchSession s;
  s.ls = g_torch_listener;
  s.wake = g_torch_wake;
  s.uid = static_cast<uint32_t>(getuid());
  s.self_host_pid = static_cast<int32_t>(getpid());
  s.send_desired();

  while (true) {
    const int polled_client = s.client;
    const int polled_owner_pidfd = s.owner_pidfd;
    const int32_t polled_owner_pid = s.watched_pid;
    pollfd fds[4] = {{s.ls, POLLIN, 0},
                     {s.wake, POLLIN, 0},
                     {polled_client, POLLIN, 0},
                     {polled_owner_pidfd, POLLIN, 0}};
    if (poll(fds, 4, -1) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (!s.handle_poll(fds[0].revents, fds[1].revents, fds[2].revents, fds[3].revents,
                       polled_client, polled_owner_pidfd, polled_owner_pid)) {
      break;
    }
  }
  s.shutdown();
  g_torch_stop.store(true, std::memory_order_release);
  torch::wake_cmd_watchers();
  // Join the watcher before closing wake so it can never write to a reused descriptor.
  if (g_torch_watcher_valid) {
    g_torch_watcher_valid = false;
    pthread_join(g_torch_watcher, nullptr);
  }
  std::lock_guard<std::mutex> hold(g_torch_fds_lock);
  close(s.ls);
  close(s.wake);
  g_torch_listener = g_torch_wake = -1;
  return nullptr;
}

// Binds and listens on a Unix stream socket in the app's private directory, cleaning up
// any stale socket left by a dead ikernel under an advisory lock.
int listen_unix(const char* path, const char* name, int backlog) {
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof addr.sun_path) {
    logf("ikernel: %s link: socket path is too long", name);
    return -1;
  }
  strcpy(addr.sun_path, path);
  auto bound = [&](int fd) { return bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0; };
  // A socket left by an ikernel that is gone is in the way; anything else at the path (a
  // file, a socket that answers) stays. The app kills the last system just before it boots
  // this one, so a socket that answers gets a second to stop.
  struct stat st;
  auto stale = [&]() {
    if (lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode)) return false;
    // Nonblocking: a listener whose backlog is full answers EAGAIN, and is not stale.
    for (int tries = 0; tries < 20; ++tries) {
      int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
      if (probe < 0) return false;
      const int r = connect(probe, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
      const int err = errno;
      close(probe);
      if (r != 0 && err != EAGAIN && err != EINPROGRESS) return err == ECONNREFUSED;
      usleep(50000);
    }
    return false;
  };
  // The socket it found stale is the one it removes: same device and inode.
  auto still_there = [&]() {
    struct stat now;
    return lstat(path, &now) == 0 && now.st_dev == st.st_dev && now.st_ino == st.st_ino;
  };
  // Two ikernels starting on the same path take turns from the stale check to listen(), so
  // neither removes the socket the other has just made. The lock file stays beside it.
  char lock_path[sizeof addr.sun_path + 8];
  int llen = snprintf(lock_path, sizeof lock_path, "%s.lock", path);
  if (llen < 0 || static_cast<size_t>(llen) >= sizeof lock_path) {
    logf("ikernel: %s link: lock path is too long", name);
    return -1;
  }
  const int lock = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (lock < 0 || flock(lock, LOCK_EX) != 0) {
    logf("ikernel: %s link: cannot lock %s: errno %d", name, lock_path, errno);
    if (lock >= 0) close(lock);
    return -1;
  }
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  bool ok = fd >= 0 && bound(fd);
  if (fd >= 0 && !ok && errno == EADDRINUSE && stale() && still_there() && unlink(path) == 0) ok = bound(fd);
  ok = ok && listen(fd, backlog) == 0;
  const int listen_errno = errno;
  close(lock);  // closing it unlocks
  if (!ok) {
    logf("ikernel: %s link: cannot listen on %s: errno %d", name, path, listen_errno);
    if (fd >= 0) close(fd);
    return -1;
  }
  return fd;
}

// ---- the speaker ----

constexpr uint32_t kAudioMagic = 0x55414449;  // 'IDAU'

// What the guest's driver writes to `in` (one record per write), out to the socket's
// client. Ends when the guest has closed the device.
void* audio_main(void* arg) {
  pthread_setname_np(pthread_self(), "audio-link");
  setpriority(PRIO_PROCESS, 0, -8);
  const int in = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  const int ls_unix = g_audio_socket ? listen_unix(g_audio_socket, "audio") : -1;
  if (ls_unix >= 0) logf("ikernel: audio link on %s", g_audio_socket);
  // A previous speaker may still own the optional TCP port when its replacement opens.
  int ls_tcp = -1;
  uint64_t retry_at = 0;
  auto start_tcp = [&] {
    ls_tcp = listen_tcp(g_port + 1, 1, "audio", retry_at != 0);
    retry_at = ls_tcp < 0 && errno == EADDRINUSE ? now_ms() + 500 : 0;
  };
  if (g_port > 0) start_tcp();
  uint32_t format[4] = {};      // the driver's first record; format[0] == 0: not seen yet
  size_t may_lag = 0;           // bytes a client may be behind before it loses cycles (200 ms)
  int client = -1;
  std::vector<uint8_t> out;     // what the client's socket has not taken yet
  std::vector<uint8_t> record(1 << 16);
  auto drop_client = [&] {
    if (client >= 0) close(client);
    client = -1;
    out.clear();
  };
  // Queue the header as soon as both sides are ready. accept and a short
  // sound's only PCM record can arrive in the same poll result.
  auto queue_format = [&] {
    if (client < 0 || !format[0]) return;
    const uint8_t* f = reinterpret_cast<const uint8_t*>(format);
    out.insert(out.end(), f, f + sizeof format);
  };
  while (true) {
    while (client >= 0 && !out.empty()) {
      ssize_t w = send(client, out.data(), out.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
      if (w > 0) {
        out.erase(out.begin(), out.begin() + w);
      } else if (w < 0 && errno == EINTR) {
        continue;
      } else {
        if (!(w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) drop_client();
        break;
      }
    }
    // Keep serving the private socket and consuming guest records and EOF while busy.
    int timeout = -1;
    if (retry_at) {
      const uint64_t now = now_ms();
      if (now >= retry_at) {
        start_tcp();
        continue;
      }
      timeout = static_cast<int>(retry_at - now);
    }
    pollfd fds[4] = {{in, POLLIN, 0},
                     {ls_unix, POLLIN, 0},
                     {ls_tcp, POLLIN, 0},
                     {client, static_cast<short>(POLLIN | (out.empty() ? 0 : POLLOUT)), 0}};
    if (poll(fds, 4, timeout) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (fds[3].revents & (POLLIN | POLLHUP | POLLERR)) {
      // A client sends nothing: this is its end of the connection closing.
      uint8_t byte;
      ssize_t r = recv(client, &byte, 1, MSG_DONTWAIT);
      if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) drop_client();
    }
    for (int i = 1; i <= 2; ++i) {
      if (!(fds[i].revents & POLLIN)) continue;
      int fd = accept_link(fds[i].fd, i == 1);
      if (fd >= 0) {  // the newcomer is the client
        drop_client();
        client = fd;
        queue_format();
      }
    }
    if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
      ssize_t r = recv(in, record.data(), record.size(), MSG_DONTWAIT);
      if (r == 0) break;  // closed by the guest
      if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
        break;
      }
      if (!format[0]) {
        uint32_t f[4] = {};
        if (r == sizeof f) memcpy(f, record.data(), sizeof f);
        if (f[0] != kAudioMagic || !f[1] || !f[2] || !f[3]) {
          logf("ikernel: audio link: the device's first write is not a format");
          break;
        }
        memcpy(format, f, sizeof f);
        queue_format();
        may_lag = static_cast<size_t>(f[1]) * f[2] * (f[3] / 8) / 5;
        logf("ikernel: speaker: %u Hz, %u channels, %u bits", f[1], f[2], f[3]);
      } else if (client >= 0 && out.size() <= may_lag) {
        out.insert(out.end(), record.data(), record.data() + r);
      }
    }
  }
  drop_client();
  if (ls_unix >= 0) close(ls_unix);
  if (ls_tcp >= 0) close(ls_tcp);
  close(in);
  return nullptr;
}

}  // namespace

int audio_open(bool cloexec) {
  g_audio_owner = getpid();  // the speaker's server: it, and no other, reports the volume
  // Records, so that a write is taken whole or not at all.
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) return -1;
  fcntl(pair[1], F_SETFL, fcntl(pair[1], F_GETFL) | O_NONBLOCK);
  if (!cloexec) fcntl(pair[1], F_SETFD, 0);
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  int e = create_host_thread(&t, &attr, audio_main, reinterpret_cast<void*>(static_cast<intptr_t>(pair[0])));
  pthread_attr_destroy(&attr);
  if (e != 0) {
    close(pair[0]);
    close(pair[1]);
    errno = e;
    return -1;
  }
  return pair[1];
}

// ---- the speaker's volume ----

const char* g_volume_socket = nullptr;  // beside the root: the app connects there

std::mutex g_volume_fds_lock;
int g_volume_listener = -1;     // the link's listener, closed in forked children
bool g_volume_opening = false;  // the check and the bind are apart

void volume_before_fork() { g_volume_fds_lock.lock(); }

void volume_after_fork(bool child) {
  if (child && g_volume_listener >= 0) {
    close(g_volume_listener);
    g_volume_listener = -1;
  }
  g_volume_fds_lock.unlock();
}

// The guest's records, to the app that plays the sound: nothing comes back.
void* volume_main(void* arg) {
  const int in = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  int ls = -1;
  if (g_volume_socket && strlen(g_volume_socket) < sizeof(sockaddr_un{}.sun_path)) {
    ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (ls >= 0) {
      std::lock_guard<std::mutex> hold(g_volume_fds_lock);
      g_volume_listener = ls;
    }
    sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", g_volume_socket);
    // A socket an earlier boot left is replaced only if nothing answers at it.
    auto bind_here = [&]() {
      if (bind(ls, reinterpret_cast<sockaddr*>(&sa), sizeof sa) == 0) return listen(ls, 1) == 0;
      if (errno != EADDRINUSE) return false;
      // One process at a time: the check and the unlink would race otherwise.
      std::string lock_path = std::string(g_volume_socket) + ".lock";
      int lf = open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
      if (lf >= 0) flock(lf, LOCK_EX);
      bool taken = bind(ls, reinterpret_cast<sockaddr*>(&sa), sizeof sa) == 0;
      if (!taken && errno == EADDRINUSE) {
        struct stat st{};
        if (lstat(g_volume_socket, &st) == 0 && S_ISSOCK(st.st_mode)) {
          int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
          bool alive = probe >= 0 && connect(probe, reinterpret_cast<sockaddr*>(&sa), sizeof sa) == 0;
          if (probe >= 0) close(probe);
          if (!alive) {  // a leftover, not a listener that serves the app
            unlink(g_volume_socket);
            taken = bind(ls, reinterpret_cast<sockaddr*>(&sa), sizeof sa) == 0;
          }
        }
      }
      if (taken) taken = listen(ls, 1) == 0;  // under the lock: another process waits for it
      if (lf >= 0) {
        flock(lf, LOCK_UN);
        close(lf);
      }
      return taken;
    };
    if (ls < 0 || !bind_here()) {
      logf("ikernel: volume link: cannot listen on %s: errno %d", g_volume_socket, errno);
      std::lock_guard<std::mutex> hold(g_volume_fds_lock);
      if (g_volume_listener == ls) g_volume_listener = -1;
      if (ls >= 0) close(ls);
      ls = -1;
    } else {
      std::lock_guard<std::mutex> hold(g_volume_fds_lock);
      g_volume_opening = false;
      logf("ikernel: volume link on %s", g_volume_socket);
    }
  }
  if (ls < 0) {
    std::lock_guard<std::mutex> hold(g_volume_fds_lock);
    g_volume_opening = false;  // no socket at all: the name is free again
  }
  int client = -1;
  int polled_client = -1;
  uint8_t record[8];
  uint8_t last[8];  // the guest's latest, for a client that comes
  bool have_last = false;
  uint8_t pending[8];  // what the app's socket could not take yet
  bool have_pending = false;
  uint8_t inrec[8];    // from the app, kept while it is partial
  int have_in = 0;
  while (true) {
    polled_client = client;
    pollfd fds[3] = {{in, POLLIN, 0}, {ls, POLLIN, 0},
                     {client, static_cast<short>(POLLIN | POLLHUP | POLLERR | (have_pending ? POLLOUT : 0)), 0}};
    if (poll(fds, 3, -1) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (ls >= 0 && (fds[1].revents & POLLIN)) {
      int fd = accept4(ls, nullptr, nullptr, SOCK_CLOEXEC);
      if (fd >= 0) {
        ucred peer{};
        socklen_t len = sizeof peer;
        // The app's user and no other: the socket is in the app's own directory.
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) != 0 || peer.uid != getuid()) {
          close(fd);
        } else {
          if (client >= 0) close(client);
          client = fd;
          have_pending = false;  // what the last client could not take is not this one's
          have_in = 0;
          fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
          // What iOS has now: a link that comes back must not wait for a change. Marked as
          // the replay, for the app to drop it if the phone's volume is the newer one.
          if (have_last) {
            uint8_t replay[8];
            memcpy(replay, &kVolumeReplayMagic, sizeof kVolumeReplayMagic);
            memcpy(replay + sizeof kVolumeReplayMagic, last + sizeof kVolumeReplayMagic,
                   sizeof replay - sizeof kVolumeReplayMagic);
            send(client, replay, sizeof replay, MSG_DONTWAIT | MSG_NOSIGNAL);
          }
        }
      }
    }
    if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
      ssize_t n = read(in, record, sizeof record);
      if (n == 0) break;  // the driver closed the device: nothing left to relay
      if (n < 0 && errno != EAGAIN && errno != EINTR) continue;
      if (n == static_cast<ssize_t>(sizeof record)) {
        uint32_t magic;
        memcpy(&magic, record, 4);
        if (magic == kVolumeMagic) {
          memcpy(last, record, sizeof last);
          have_last = true;
        }
        // Never wait on the app: a record it cannot take now is the app's to miss, not the
        // driver's to stall on.
        if (magic == kVolumeMagic) {
          if (send(client, record, sizeof record, MSG_DONTWAIT | MSG_NOSIGNAL) < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
              memcpy(pending, record, sizeof pending);  // sent when the socket takes it
              have_pending = true;
            } else {
              close(client);
              client = -1;
            }
          } else {
            have_pending = false;  // this one is newer than what waited
          }
        }
      }
    }
    if (client >= 0 && client == polled_client && (fds[2].revents & POLLIN)) {
      ssize_t n = recv(client, inrec + have_in, sizeof inrec - have_in, MSG_DONTWAIT);
      if (n > 0) {
        have_in += static_cast<int>(n);
        if (have_in == static_cast<int>(sizeof inrec)) {
          uint32_t magic;
          memcpy(&magic, inrec, 4);
          // A volume the phone set goes to the guest, which applies it to iOS's own.
          if (magic == kVolumeMagic) {
            send(in, inrec, sizeof inrec, MSG_DONTWAIT | MSG_NOSIGNAL);
            // The guest applies it: what a link that comes back is told is this, not the
            // level from before the phone set its own.
            memcpy(last, inrec, sizeof last);
            have_last = true;
          }
          have_in = 0;
        }
      } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
        close(client);
        client = -1;
        have_in = 0;
      }
    }
    if (client >= 0 && client == polled_client && have_pending && (fds[2].revents & POLLOUT)) {
      if (send(client, pending, sizeof pending, MSG_DONTWAIT | MSG_NOSIGNAL) >= 0) have_pending = false;
    }
    if (client >= 0 && client == polled_client && (fds[2].revents & (POLLHUP | POLLERR))) {
      close(client);  // the client the poll looked at, not one taken since
      client = -1;
    }
  }
  if (client >= 0) close(client);
  {
    std::lock_guard<std::mutex> hold(g_volume_fds_lock);
    if (g_volume_listener == ls) g_volume_listener = -1;
    if (ls >= 0) close(ls);
  }
  close(in);
  return nullptr;
}

int volume_open(bool cloexec) {
  // The volume is the speaker's, and only the process that serves the speaker reports it: an
  // identity by what a process holds, not by a path a guest could put a file at.
  if (g_audio_owner == 0 || getpid() != g_audio_owner) {
    errno = EPERM;
    return -1;
  }
  {
    std::lock_guard<std::mutex> hold(g_volume_fds_lock);
    if (g_volume_listener >= 0 || g_volume_opening) {  // a second open would take the socket
      errno = EBUSY;
      return -1;
    }
    g_volume_opening = true;
  }
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) {
    std::lock_guard<std::mutex> hold(g_volume_fds_lock);
    g_volume_opening = false;
    return -1;
  }
  fcntl(pair[1], F_SETFL, fcntl(pair[1], F_GETFL) | O_NONBLOCK);
  if (!cloexec) fcntl(pair[1], F_SETFD, 0);
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  int e = create_host_thread(&t, &attr, volume_main, reinterpret_cast<void*>(static_cast<intptr_t>(pair[0])));
  pthread_attr_destroy(&attr);
  if (e != 0) {
    close(pair[0]);
    close(pair[1]);
    {
      std::lock_guard<std::mutex> hold(g_volume_fds_lock);
      g_volume_opening = false;
    }
    errno = e;
    return -1;
  }
  return pair[1];
}

void start() {
  if (!served() || g_started.exchange(true)) return;
  // changed() 每帧都可能调用。仅获得启动权的线程读写重试时间，避免失败时逐帧创建线程和刷日志。
  static uint64_t retry_at = 0;
  if (retry_at && now_ms() < retry_at) {
    g_started = false;
    return;
  }
  // Same process as serve_client: copy guest shm publishes into this process's g_brightness.
  ensure_brightness_watch();
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  const int err = create_host_thread(&t, &attr, listen_main, nullptr);
  pthread_attr_destroy(&attr);
  if (err != 0) {
    retry_at = now_ms() + 1000;
    g_started = false;
    logf("ikernel: panel link: cannot start listener: errno %d", err);
  }
}

bool serve_battery(const char* path) {
  int fd = listen_unix(path, "battery");
  if (fd < 0) return false;
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  g_battery_listener = fd;
  int err = create_host_thread(&t, &attr, battery_main, nullptr);
  pthread_attr_destroy(&attr);
  if (err != 0) {
    logf("ikernel: battery link: cannot start listener: errno %d", err);
    close(fd);
    g_battery_listener = -1;
    unlink(path);
    return false;
  }
  return true;
}

void battery_before_fork() { g_battery_fds_lock.lock(); }

void battery_after_fork(bool child) {
  if (child) {
    if (g_battery_client >= 0) close(g_battery_client);
    if (g_battery_listener >= 0) close(g_battery_listener);
    g_battery_client = g_battery_listener = -1;
  }
  g_battery_fds_lock.unlock();
}

void serve_wifi_client(int fd) {
  int wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  std::atomic<bool> local_stop{false};
  uint32_t cursor = wifi::latest_command_seq();
  uint32_t start_gen = wifi::cmd_generation()
                           ? wifi::cmd_generation()->load(std::memory_order_acquire)
                           : 0;
  pthread_t wt{};
  bool have_wt = false;
  if (wake >= 0 && wifi::cmd_generation()) {
    auto* ctx = new WifiCmdWatchCtx{wake, start_gen, &local_stop};
    if (create_host_thread(&wt, nullptr, wifi_cmd_watch, ctx) == 0) have_wt = true;
    else delete ctx;
  }
  run_wifi_client_session(fd, wake, &cursor);
  local_stop.store(true, std::memory_order_release);
  wifi::wake_cmd_watchers();
  if (have_wt) pthread_join(wt, nullptr);
  if (wake >= 0) close(wake);
}

bool serve_wifi(const char* path) {
  int fd = listen_unix(path, "wifi");
  if (fd < 0) return false;
  int wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  if (wake < 0) {
    logf("ikernel: wifi link: cannot create eventfd: errno %d", errno);
    close(fd);
    unlink(path);
    return false;
  }
  wifi::set_bind_socket_path(path);
  g_wifi_stop.store(false, std::memory_order_release);
  uint32_t start_seq = wifi::cmd_generation()
                           ? wifi::cmd_generation()->load(std::memory_order_acquire)
                           : 0;
  g_wifi_listener = fd;
  g_wifi_wake = wake;

  pthread_t wt{};
  auto* ctx = new WifiCmdWatchCtx{wake, start_seq, &g_wifi_stop};
  int err = create_host_thread(&wt, nullptr, wifi_cmd_watch, ctx);
  if (err != 0) {
    delete ctx;
    logf("ikernel: wifi link: cannot start command watcher: errno %d", err);
    close(wake);
    close(fd);
    g_wifi_listener = g_wifi_wake = -1;
    unlink(path);
    return false;
  }

  g_wifi_watcher = wt;
  g_wifi_watcher_valid = true;

  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  err = create_host_thread(&t, &attr, wifi_main, nullptr);
  pthread_attr_destroy(&attr);
  if (err != 0) {
    logf("ikernel: wifi link: cannot start listener: errno %d", err);
    g_wifi_stop.store(true, std::memory_order_release);
    wifi::wake_cmd_watchers();
    g_wifi_watcher_valid = false;
    pthread_join(wt, nullptr);
    close(wake);
    close(fd);
    g_wifi_listener = g_wifi_wake = -1;
    unlink(path);
    return false;
  }
  return true;
}

void wifi_before_fork() { g_wifi_fds_lock.lock(); }

void wifi_after_fork(bool child) {
  if (child) {
    if (g_wifi_client >= 0) close(g_wifi_client);
    if (g_wifi_listener >= 0) close(g_wifi_listener);
    if (g_wifi_wake >= 0) close(g_wifi_wake);
    g_wifi_client = g_wifi_listener = g_wifi_wake = -1;
    g_wifi_watcher_valid = false;
  }
  g_wifi_fds_lock.unlock();
}

bool serve_torch(const char* path) {
  int fd = listen_unix(path, "torch");
  if (fd < 0) return false;
  int wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  if (wake < 0) {
    logf("ikernel: torch link: cannot create eventfd: errno %d", errno);
    close(fd);
    unlink(path);
    return false;
  }
  g_torch_stop.store(false, std::memory_order_release);
  g_torch_watch_start_gen = torch::cmd_generation()->load(std::memory_order_acquire);
  g_torch_listener = fd;
  g_torch_wake = wake;
  pthread_t wt;
  int err = create_host_thread(&wt, nullptr, torch_cmd_watch, reinterpret_cast<void*>(static_cast<intptr_t>(wake)));
  if (err != 0) {
    logf("ikernel: torch link: cannot start watcher: errno %d", err);
    close(wake);
    close(fd);
    g_torch_listener = g_torch_wake = -1;
    unlink(path);
    return false;
  }
  g_torch_watcher = wt;
  g_torch_watcher_valid = true;
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  err = create_host_thread(&t, &attr, torch_main, nullptr);
  pthread_attr_destroy(&attr);
  if (err != 0) {
    logf("ikernel: torch link: cannot start listener: errno %d", err);
    g_torch_stop.store(true, std::memory_order_release);
    torch::wake_cmd_watchers();
    g_torch_watcher_valid = false;
    pthread_join(wt, nullptr);
    close(wake);
    close(fd);
    g_torch_listener = g_torch_wake = -1;
    unlink(path);
    return false;
  }
  torch::set_bridge_enabled();
  return true;
}

void TorchSession::clear_owner_watch() {
  if (owner_pidfd >= 0) {
    std::lock_guard<std::mutex> hold(g_torch_fds_lock);
    close(owner_pidfd);
    if (g_torch_owner_pidfd == owner_pidfd) g_torch_owner_pidfd = -1;
    owner_pidfd = -1;
  }
  watched_pid = 0;
}

// Tracks the owning guest process via pidfd so SIGKILL turns the LED off even before the
// parent reaps the child. Returns false if the owner has already died and been released.
bool TorchSession::sync_owner_watch(uint32_t op, int32_t owner_pid) {
  if (op != torch::kRequestOn || owner_pid <= 0 || owner_pid == self_host_pid) {
    clear_owner_watch();
    return true;
  }
  if (owner_pid == watched_pid && owner_pidfd >= 0) return true;
  clear_owner_watch();
  if (allow_pidfd) {
    std::lock_guard<std::mutex> hold(g_torch_fds_lock);
    int pfd = pidfd::open(owner_pid);
    if (pfd >= 0) {
      owner_pidfd = pfd;
      if (ls >= 0 && ls == g_torch_listener) g_torch_owner_pidfd = pfd;
      watched_pid = owner_pid;
      return true;
    }
    if (errno == ENOSYS) allow_pidfd = false;
  }
  // Without pidfds, the regular reaper releases the owner. Also catch an
  // already reaped owner when resyncing the link.
  if (kill(owner_pid, 0) < 0 && errno == ESRCH) {
    torch::release_process(owner_pid);
    return false;
  }
  return true;
}

void TorchSession::drop_client() {
  if (client < 0) return;
  {
    std::lock_guard<std::mutex> hold(g_torch_fds_lock);
    close(client);
    if (g_torch_client == client) g_torch_client = -1;
    client = -1;
  }
  have = 0;
  torch::report_disconnect();
}

// Forwards only undelivered guest command generations (gen != sent_cmd_gen) so a
// reconnect never replays an already-applied OFF or ON over later Android torch changes.
void TorchSession::send_desired() {
  for (int tries = 0; tries < 4; ++tries) {
    uint32_t op = torch::kRequestOff;
    float level = 0.0f;
    uint32_t gen = 0;
    int32_t owner_pid = 0;
    if (!torch::desired(&op, &level, &gen, &owner_pid)) {
      clear_owner_watch();
      return;
    }
    if (!sync_owner_watch(op, owner_pid)) continue;
    if (client < 0 || gen == sent_cmd_gen) return;
    torch::Request req{torch::kRequestMagic, op, op == torch::kRequestOn ? level : 0.0f};
    if (!write_all(client, &req, sizeof req)) {
      drop_client();
      return;
    }
    sent_cmd_gen = gen;
    return;
  }
}

bool TorchSession::handle_poll(short ls_revents, short wake_revents, short client_revents,
                               short owner_revents, int polled_client, int polled_owner_pidfd,
                               int32_t polled_owner_pid) {
  static_assert(sizeof(rec) == sizeof(torch::Status));
  // Handle owner death first using the PID captured for this poll() call, before any
  // command wake or accept event can call send_desired() and replace watched_pid.
  if (polled_owner_pidfd >= 0 && (owner_revents & (POLLIN | POLLHUP | POLLERR))) {
    clear_owner_watch();
    torch::release_process(polled_owner_pid);
    send_desired();
  }
  if (ls >= 0 && (ls_revents & POLLIN)) {
    int fd = -1;
    {
      std::lock_guard<std::mutex> hold(g_torch_fds_lock);
      fd = accept4(ls, nullptr, nullptr, SOCK_CLOEXEC);
      if (fd < 0) {
        if (errno != EINTR && errno != EAGAIN) return false;
      } else {
        ucred peer{};
        socklen_t len = sizeof peer;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) == 0 && peer.uid == uid) {
          timeval tv{2, 0};
          setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
          if (client >= 0) close(client);
          client = fd;
          if (ls == g_torch_listener) g_torch_client = fd;
          have = 0;
        } else {
          close(fd);
          fd = -1;
        }
      }
    }
    if (fd >= 0) send_desired();
  }
  if (wake >= 0 && (wake_revents & POLLIN)) {
    uint64_t val = 0;
    while (read(wake, &val, sizeof val) > 0) {}
    send_desired();
  }
  if (polled_client >= 0 && client == polled_client &&
      (client_revents & (POLLIN | POLLHUP | POLLERR))) {
    while (client >= 0) {
      ssize_t r = recv(client, rec + have, sizeof rec - have, MSG_DONTWAIT);
      if (r == 0) {
        drop_client();
        break;
      }
      if (r < 0) {
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        drop_client();
        break;
      }
      have += static_cast<size_t>(r);
      if (have < sizeof rec) continue;
      have = 0;
      torch::Status st{};
      memcpy(&st, rec, sizeof st);
      if (!torch::valid_status(st)) {
        drop_client();
        break;
      }
      torch::report_status(st);
    }
  }
  return true;
}

void TorchSession::shutdown() {
  clear_owner_watch();
  drop_client();
}

void torch_before_fork() { g_torch_fds_lock.lock(); }

void torch_after_fork(bool child) {
  if (child) {
    if (g_torch_client >= 0) close(g_torch_client);
    if (g_torch_listener >= 0) close(g_torch_listener);
    if (g_torch_wake >= 0) close(g_torch_wake);
    if (g_torch_owner_pidfd >= 0) close(g_torch_owner_pidfd);
    g_torch_client = g_torch_listener = g_torch_wake = g_torch_owner_pidfd = -1;
    g_torch_watcher_valid = false;
  }
  g_torch_fds_lock.unlock();
}

void set_input_sink(InputSink sink) { g_sink.store(sink); }

// Framebuffer-owning guest: shm publishes → copy under g_lock → wake panel clients (IDPW).
void* brightness_watch(void*) {
  BrightnessShared* s = g_brightness_shm;
  if (!s) return nullptr;
  uint32_t seen = 0;
  while (true) {
    const uint32_t now = s->generation.load(std::memory_order_acquire);
    if (now == seen) {
      shm::wait(&s->generation, seen, -1);
      continue;
    }
    seen = now;
    const uint32_t value = s->value.load(std::memory_order_acquire);
    pthread_mutex_lock(&g_lock);
    if (g_brightness != value) {
      g_brightness = value;
      pthread_cond_broadcast(&g_cond);
      static int logged;
      if ((logged++ % 20) == 0)
        logf("ikernel: brightness: panel %.3f",
             value ? (value - 1) / 65536.f : -1.f);
    }
    pthread_mutex_unlock(&g_lock);
  }
}

void ensure_brightness_watch() {
  if (!g_brightness_shm || g_brightness_watch_started.load(std::memory_order_acquire)) return;
  static uint64_t retry_at = 0;
  if (retry_at && now_ms() < retry_at) return;
  if (g_brightness_watch_started.exchange(true)) return;
  pthread_t wt;
  const int err = create_host_thread(&wt, nullptr, brightness_watch, nullptr);
  if (err != 0) {
    retry_at = now_ms() + 1000;
    g_brightness_watch_started.store(false, std::memory_order_release);
    logf("ikernel: brightness: cannot start watcher: errno %d", err);
    return;
  }
  pthread_detach(wt);
}

void init_brightness() {
  if (g_brightness_shm) return;
  g_brightness_shm = new (shm::alloc(sizeof(BrightnessShared))) BrightnessShared();
  // Watcher starts with the panel listener (start): that is often a guest process.
}

void brightness(uint32_t slider) {
  const uint32_t value = slider + 1;
  BrightnessShared* s = g_brightness_shm;
  if (!s) {
    // Before init_brightness (should not happen on a normal boot path).
    pthread_mutex_lock(&g_lock);
    if (g_brightness != value) {
      g_brightness = value;
      pthread_cond_broadcast(&g_cond);
    }
    pthread_mutex_unlock(&g_lock);
    return;
  }
  const uint32_t prev = s->value.exchange(value, std::memory_order_acq_rel);
  if (prev == value) return;
  s->generation.fetch_add(1, std::memory_order_release);
  shm::futex_wake_all(&s->generation);
}

void power(bool on) {
  pthread_mutex_lock(&g_lock);
  g_power = on;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
}

void keyboard_leds(unsigned slot, int source, uint32_t mask) {
  pthread_mutex_lock(&g_lock);
  auto& output = g_keyboard_leds[slot];
  if (output.owner != source || output.mask != mask) {
    bool pending = source >= 0 && (output.owner == source || mask != 0);
    output = {source, mask, pending};
    if (pending) pthread_cond_broadcast(&g_cond);
  }
  pthread_mutex_unlock(&g_lock);
}

void gamepad_owner(unsigned slot, int source, uint32_t generation) {
  pthread_mutex_lock(&g_lock);
  auto& p = g_outputs[slot];
  // The first panel inherits the player number assigned during boot, never a pulse.
  uint32_t lights = source < 0 ? 0 : p.lights;
  p = {source, generation, lights};
  if (lights) {
    p.send_lights = true;
    pthread_cond_broadcast(&g_cond);
  }
  pthread_mutex_unlock(&g_lock);
}

void gamepad_color(unsigned slot, uint32_t rgb) {
  pthread_mutex_lock(&g_lock);
  g_outputs[slot].color = rgb & 0xffffff;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
}

void gamepad_motion(unsigned slot, bool enabled) {
  pthread_mutex_lock(&g_lock);
  g_outputs[slot].motion = enabled;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
}

void gamepad_motor(unsigned slot, uint32_t report) {
  unsigned index = (report >> 8) & 255, amplitude = report & 255;
  if (index != 255 && index >= 4) return;
  pthread_mutex_lock(&g_lock);
  auto& p = g_outputs[slot];
  if (index == 255) {
    p.motors = 0;
    std::fill_n(p.pulses, 4, 0);
    std::fill_n(p.peaks, 4, 0);
  } else if (report & 0x10000) {
    p.pulses[index] = std::max<unsigned>(p.pulses[index], amplitude);
  } else {
    p.peaks[index] = std::max<unsigned>(p.peaks[index], amplitude);
    p.motors = (p.motors & ~(255u << index * 8)) | amplitude << index * 8;
  }
  p.send_motors = true;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
}

void player_light(unsigned slot, uint32_t mask, uint32_t value) {
  pthread_mutex_lock(&g_lock);
  auto& p = g_outputs[slot];
  uint32_t lights = (p.lights & ~mask) | (value & mask);
  if (lights != p.lights) {
    p.lights = lights;
    p.send_lights = true;
    pthread_cond_broadcast(&g_cond);
  }
  pthread_mutex_unlock(&g_lock);
}

void init() {
  if (!g_shared_sensors) {
    g_shared_sensors = new (shm::alloc(sizeof(SharedSensorRates))) SharedSensorRates();
  }
}

void sensor_interval(Sensor sensor, uint32_t us) {
  if (sensor < 1 || sensor > kSensors) return;
  const uint32_t bit = 1u << sensor;
  if (g_shared_sensors) {
    uint32_t prev = g_shared_sensors->us[sensor].exchange(us, std::memory_order_acq_rel);
    g_shared_sensors->set_mask.fetch_or(bit, std::memory_order_release);
    if (prev != us) {
      g_shared_sensors->gen.fetch_add(1, std::memory_order_release);
      shm::futex_wake_all(&g_shared_sensors->gen);
      pthread_mutex_lock(&g_lock);
      pthread_cond_broadcast(&g_cond);
      pthread_mutex_unlock(&g_lock);
    }
    return;
  }
  pthread_mutex_lock(&g_lock);
  g_sensor_us[sensor] = us;
  g_sensor_set_mask |= bit;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
}

bool sensor_interval_of(Sensor sensor, uint32_t* out_us) {
  if (sensor < 1 || sensor > kSensors) return false;
  const uint32_t bit = 1u << sensor;
  if (g_shared_sensors) {
    if (!(g_shared_sensors->set_mask.load(std::memory_order_acquire) & bit)) return false;
    if (out_us) *out_us = g_shared_sensors->us[sensor].load(std::memory_order_acquire);
    return true;
  }
  pthread_mutex_lock(&g_lock);
  bool set = (g_sensor_set_mask & bit) != 0;
  if (set && out_us) *out_us = g_sensor_us[sensor];
  pthread_mutex_unlock(&g_lock);
  return set;
}

void set_scanout(bool (*lock)(Picture*), void (*unlock)()) {
  // 热路径快速跳过：当扫描输出回调未变化时避免每帧加锁。
  if (g_scanout_lock_fast.load(std::memory_order_acquire) == lock &&
      g_scanout_unlock_fast.load(std::memory_order_acquire) == unlock) {
    return;
  }
  pthread_mutex_lock(&g_scanout_cb_lock);
  g_scanout_cbs.lock = lock;
  g_scanout_cbs.unlock = unlock;
  g_scanout_lock_fast.store(lock, std::memory_order_release);
  g_scanout_unlock_fast.store(unlock, std::memory_order_release);
  pthread_mutex_unlock(&g_scanout_cb_lock);
}

bool is_scanout(bool (*lock)(Picture*)) {
  return g_scanout_lock_fast.load(std::memory_order_acquire) == lock;
}

void changed(bool shown_by_host) {
  // 记录当前画面归属，即使没有订阅宿主直出画面的客户端（或尚无监听）也要更新：
  // 新连接的首帧需要据此决定是否属于 'IDNP' 1 的过滤范围。
  g_front_shown_by_host.store(shown_by_host, std::memory_order_release);
  if (!served()) return;
  start();
  // --gpu-direct 模式下唯一 panel.sock 客户端通常发了 'IDNP' 1（仅输入桥），
  // 无软面板客户端时跳过每帧加锁与条件变量广播。
  if (shown_by_host && g_host_shown_clients.load(std::memory_order_acquire) == 0) return;
  pthread_mutex_lock(&g_lock);
  g_front_shown_by_host.store(shown_by_host, std::memory_order_release);
  ++g_changes;
  if (shown_by_host) ++g_host_changes;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
}

void cursor_image(uint32_t width, uint32_t height, const uint8_t* rgba) {
  if (!served() || !width || !height || width > 1024 || height > 1024 || !rgba) return;
  start();
  const size_t bytes = static_cast<size_t>(width) * height * 4;
  pthread_mutex_lock(&g_lock);
  g_cursor_w = width;
  g_cursor_h = height;
  g_cursor_rgba.assign(rgba, rgba + bytes);
  ++g_cursor_img_seq;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
}

void color_matrix(const float m[9]) {
  if (!served()) return;
  start();
  pthread_mutex_lock(&g_lock);
  if (g_color_seq == 0 || memcmp(g_color_matrix, m, sizeof g_color_matrix) != 0) {
    memcpy(g_color_matrix, m, sizeof g_color_matrix);
    if (++g_color_seq == 0) g_color_seq = 1;
    pthread_cond_broadcast(&g_cond);
  }
  pthread_mutex_unlock(&g_lock);
}

void cursor_pos(int32_t x, int32_t y, uint32_t w, uint32_t h, uint32_t panel_w, uint32_t panel_h,
                bool visible) {
  if (!served()) return;
  start();
  auto clamp_i16 = [](int32_t v) -> uint32_t {
    if (v < -32768) v = -32768;
    if (v > 32767) v = 32767;
    return static_cast<uint16_t>(static_cast<int16_t>(v));
  };
  const uint32_t h0 = clamp_i16(x) | (clamp_i16(y) << 16);
  const uint32_t h1 = visible ? ((w & 0xFFFFu) | ((h & 0xFFFFu) << 16)) : 0u;
  const uint32_t h2 = (visible ? 0x80000000u : 0u) | (panel_w & 0xFFFFu) | ((panel_h & 0x7FFFu) << 16);
  pthread_mutex_lock(&g_lock);
  const bool same = g_cursor_pos_seq != 0 &&
                    g_cursor_pos_hdr[0] == h0 && g_cursor_pos_hdr[1] == h1 && g_cursor_pos_hdr[2] == h2;
  if (!same) {
    g_cursor_pos_hdr[0] = h0;
    g_cursor_pos_hdr[1] = h1;
    g_cursor_pos_hdr[2] = h2;
    ++g_cursor_pos_seq;
    g_cursor_tick.store(visible ? now_us() : 0, std::memory_order_relaxed);
    pthread_cond_broadcast(&g_cond);
  }
  pthread_mutex_unlock(&g_lock);
}

bool is_internal_fd(int fd) {
  if (fd < 0) return false;
  {
    std::lock_guard<std::mutex> hold(g_battery_fds_lock);
    if (fd == g_battery_listener || fd == g_battery_client) return true;
  }
  {
    std::lock_guard<std::mutex> hold(g_wifi_fds_lock);
    if (fd == g_wifi_listener || fd == g_wifi_client || fd == g_wifi_wake) return true;
  }
  {
    std::lock_guard<std::mutex> hold(g_torch_fds_lock);
    if (fd == g_torch_listener || fd == g_torch_client || fd == g_torch_wake ||
        fd == g_torch_owner_pidfd)
      return true;
  }
  {
    std::lock_guard<std::mutex> hold(g_volume_fds_lock);
    if (fd == g_volume_listener) return true;
  }
  return false;
}

}  // namespace idroid::hostlink
