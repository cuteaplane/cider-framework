// SPDX-License-Identifier: GPL-3.0-or-later
// The retiring speaker listener can still own the port when audiomxd opens
// its replacement. Use real record and loopback sockets, no guest or audio device.
// Build with kernel/hostlink.cpp and -ffunction-sections -fdata-sections -Wl,--gc-sections.
#include <arpa/inet.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "../../kernel/hostlink.h"

namespace idroid {
namespace identity { bool mac() { return false; } }
void logf(const char*, ...) {}

// Join the link thread in the test instead of detaching it.
pthread_t link_thread;
int create_host_thread(pthread_t* t, const pthread_attr_t*, void* (*fn)(void*), void* arg) {
  int err = pthread_create(t, nullptr, fn, arg);
  if (!err) link_thread = *t;
  return err;
}
}  // namespace idroid

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL: %s\n", what);
    exit(1);
  }
}

static constexpr uint32_t format[] = {0x55414449, 48000, 2, 16};

static int open_speaker() {
  int speaker = idroid::hostlink::audio_open(true);
  check(speaker >= 0 && write(speaker, format, sizeof format) == sizeof format, "speaker format");
  // Wait until the server has consumed the format, hence tried its first bind.
  int queued;
  do {
    check(ioctl(speaker, TIOCOUTQ, &queued) == 0, "speaker queue");
    if (queued) usleep(1000);
  } while (queued);
  return speaker;
}

static void close_speaker(int speaker) {
  close(speaker);
  check(pthread_join(idroid::link_thread, nullptr) == 0, "speaker shutdown");
}

static void check_format(int client) {
  uint32_t header[4];
  check(recv(client, header, sizeof header, MSG_WAITALL) == sizeof header && !memcmp(header, format, sizeof format),
        "format on connect");
}

static void check_record(int speaker, int client, uint32_t tag) {
  uint32_t samples[1024] = {tag}, received[1024];
  check(write(speaker, samples, sizeof samples) == sizeof samples, "guest write");
  check(recv(client, received, sizeof received, MSG_WAITALL) == sizeof received &&
            !memcmp(received, samples, sizeof samples), "PCM");
}

// The app's private connection must stay usable across TCP retries.
static void check_private_connection() {
  using namespace idroid::hostlink;
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  std::string dir = tmp;
  dir += "/audiolink-XXXXXX";
  check(mkdtemp(dir.data()) != nullptr, "private directory");
  const std::string path = dir + "/audio.sock";
  sockaddr_un un{};
  un.sun_family = AF_UNIX;
  check(path.size() < sizeof un.sun_path, "private socket path");
  strcpy(un.sun_path, path.c_str());
  // Android can allow shell to create files here but deny pathname sockets.
  // Probe independently so a failure in the actual listener still fails the test.
  int probe = socket(AF_UNIX, SOCK_STREAM, 0);
  check(probe >= 0, "private probe socket");
  if (bind(probe, reinterpret_cast<sockaddr*>(&un), sizeof un) != 0) {
    check(errno == EACCES || errno == EPERM, "private probe bind");
    close(probe);
    check(rmdir(dir.c_str()) == 0, "probe cleanup");
    puts("skip private audio: pathname sockets denied in test directory");
    return;
  }
  close(probe);
  check(unlink(path.c_str()) == 0, "remove probe socket");
  g_audio_socket = path.c_str();
  int speaker = open_speaker();
  int local = socket(AF_UNIX, SOCK_STREAM, 0);
  check(local >= 0 && connect(local, reinterpret_cast<sockaddr*>(&un), sizeof un) == 0, "private connect");
  check_format(local);
  check_record(speaker, local, 1);
  usleep(600000);  // Keep the old port occupied through one more attempt.
  check_record(speaker, local, 2);
  close(local);
  close_speaker(speaker);
  g_audio_socket = nullptr;
  check(unlink(path.c_str()) == 0 && unlink((path + ".lock").c_str()) == 0 && rmdir(dir.c_str()) == 0, "cleanup");

  puts("private audio across TCP retries: ok");
}

// The speaker's opener allowlist is exact-path only: adding the non-helper
// macOS 15 XPC must not weaken the iOS/macOS checks or accept lookalikes.
static void check_audio_acl() {
  using idroid::hostlink::audio_device_opener_allowed;
  const char* kService =
      "/System/Library/Frameworks/CoreAudio.framework/Versions/A/XPCServices/"
      "com.apple.audio.Core-Audio-Driver-Service.xpc/Contents/MacOS/"
      "com.apple.audio.Core-Audio-Driver-Service";
  const char* kHelper =
      "/System/Library/Frameworks/CoreAudio.framework/Versions/A/XPCServices/"
      "com.apple.audio.Core-Audio-Driver-Service.helper.xpc/Contents/MacOS/"
      "com.apple.audio.Core-Audio-Driver-Service.helper";
  check(audio_device_opener_allowed("/usr/sbin/coreaudiod", true), "mac coreaudiod allowed");
  check(audio_device_opener_allowed(kService, true), "mac driver service XPC allowed");
  check(audio_device_opener_allowed(kHelper, true), "mac driver helper XPC allowed");
  check(audio_device_opener_allowed("/usr/libexec/audiomxd", false), "ios audiomxd allowed");
  check(!audio_device_opener_allowed("/usr/libexec/audiomxd", true), "ios audiomxd denied on mac");
  check(!audio_device_opener_allowed("/usr/sbin/coreaudiod", false),
        "mac coreaudiod denied on ios");
  check(!audio_device_opener_allowed(kService, false), "mac driver service denied on ios");
  check(!audio_device_opener_allowed(nullptr, true), "null path denied");
  check(!audio_device_opener_allowed("", true), "empty path denied");
  check(!audio_device_opener_allowed("/usr/sbin/coreaudiod2", true), "suffixed coreaudiod denied");
  check(!audio_device_opener_allowed("/tmp/coreaudiod", true), "other coreaudiod path denied");
  check(!audio_device_opener_allowed(
            "/System/Library/Frameworks/CoreAudio.framework/Versions/A/XPCServices/"
            "com.apple.audio.Core-Audio-Driver-Service.helper.xpc/Contents/MacOS/"
            "com.apple.audio.Core-Audio-Driver-Service",
            true),
        "mismatched helper bundle/executable denied");
  check(!audio_device_opener_allowed(
            "/System/Library/Frameworks/CoreAudio.framework/Versions/A/XPCServices/"
            "com.apple.audio.Core-Audio-Driver-Service.xpc/Contents/MacOS/"
            "com.apple.audio.Core-Audio-Driver-Service.helper",
            true),
        "mismatched service bundle/executable denied");
  check(!audio_device_opener_allowed(
            "/tmp/System/Library/Frameworks/CoreAudio.framework/Versions/A/XPCServices/"
            "com.apple.audio.Core-Audio-Driver-Service.xpc/Contents/MacOS/"
            "com.apple.audio.Core-Audio-Driver-Service",
            true),
        "prefixed driver service path denied");
  puts("audio device opener allowlist: ok");
}

int main() {
  using namespace idroid::hostlink;
  alarm(8);
  check_audio_acl();
  unsetenv("IDROID_PANEL_BIND");
  sockaddr_in sa{};
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  auto* addr = reinterpret_cast<sockaddr*>(&sa);
  socklen_t len = sizeof sa;
  int old = socket(AF_INET, SOCK_STREAM, 0);
  check(old >= 0 && bind(old, addr, len) == 0 && listen(old, 1) == 0 && getsockname(old, addr, &len) == 0,
        "old listener");
  g_port = 0;
  close_speaker(open_speaker());
  g_port = ntohs(sa.sin_port) - 1;
  close_speaker(open_speaker());  // EOF during a pending retry must still end the link.
  check_private_connection();

  int speaker = open_speaker();
  close(old);

  for (int round = 0; round < 2; ++round) {
    int client = -1;
    for (int i = 0; i < 150; ++i) {
      client = socket(AF_INET, SOCK_STREAM, 0);
      check(client >= 0, "client socket");
      if (connect(client, addr, len) == 0) break;
      check(errno == ECONNREFUSED, "connect");
      close(client);
      client = -1;
      usleep(10000);
    }
    check(client >= 0, "speaker did not recover after the old listener closed");
    check_format(client);
    check_record(speaker, client, round + 3);
    close(client);
  }
  close_speaker(speaker);
  puts("speaker handoff and reconnect: ok");
}
