// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <string>

namespace cider::upstream::intel_hardware {

// Synchronous native setters require a positive acknowledgement. Only the launcher
// selects the endpoint. The guest supplies neither the path nor the command text.
inline bool apply(const std::string& command) {
  const char* dir = std::getenv("CIDER_INTEL_HARDWARE");
  if (!dir || !*dir) return false;
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::string path = std::string(dir) + "/control.sock";
  if (path.size() >= sizeof(addr.sun_path)) return false;
  memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
  std::string line = "apply " + command + "\n";
  pollfd event{fd, POLLIN, 0};
  char reply[5]{};
  bool ok = connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
            send(fd, line.data(), line.size(), MSG_NOSIGNAL) == ssize_t(line.size()) &&
            poll(&event, 1, 3500) > 0 && recv(fd, reply, sizeof(reply), 0) == sizeof(reply) &&
            !memcmp(reply, "true\n", sizeof(reply));
  close(fd);
  return ok;
}

}  // namespace cider::upstream::intel_hardware
