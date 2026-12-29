// SPDX-License-Identifier: GPL-3.0-or-later

#include "upstream/boot/desktop_services.h"

#include <dirent.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "battery.h"
#include "cpu_topo.h"
#include "darwin.h"
#include "device_id.h"
#include "fileport.h"
#include "gpu.h"
#include "hostlink.h"
#include "identity.h"
#include "iokit.h"
#include "ipc.h"
#include "iosurface.h"
#include "loader.h"
#include "log.h"
#include "kcdata.h"
#include "memobj.h"
#include "path.h"
#include "proc.h"
#include "runner/cli.h"
#include "sandbox.h"
#include "sensors.h"
#include "session/path_safety.h"
#include "shm.h"
#include "sysv_sem.h"
#include "sysv_shm.h"
#include "fsevents.h"
#include "cellular.h"
#include "tcp_endpoints.h"
#include "threads.h"
#include "torch.h"
#include "trap.h"
#include "wifi.h"

namespace idroid {
extern char g_exe_path[1024];
}

namespace cider::upstream::boot {
namespace {

void clear_shm_dir() {
  const char* shm = idroid::path::shm_dir();
  if (shm == nullptr || !*shm) return;
  DIR* dir = opendir(shm);
  if (dir == nullptr) return;
  while (dirent* entry = readdir(dir)) {
    if (entry->d_name[0] == '.') continue;
    char file[idroid::path::kMax + 300];
    std::snprintf(file, sizeof file, "%s/%s", shm, entry->d_name);
    unlink(file);
  }
  closedir(dir);
}

}  // namespace

bool apply_device_links(const runner::CliOptions& options, DeviceLinks& links,
                        std::string& error) {
  idroid::hostlink::g_port = 0;
  idroid::hostlink::g_panel_socket = nullptr;
  idroid::hostlink::g_audio_socket = nullptr;
  if (options.has_refresh_hz && options.refresh_hz > 0)
    idroid::hostlink::g_refresh_hz = options.refresh_hz;
  if (options.has_panel_size && options.panel_width > 0 && options.panel_height > 0) {
    idroid::iokit::g_panel_width = options.panel_width;
    idroid::iokit::g_panel_height = options.panel_height;
    if (options.has_panel_ppi && options.panel_ppi >= 120 && options.panel_ppi <= 1000)
      idroid::iokit::g_panel_ppi = options.panel_ppi;
  }
  if (options.has_panel_socket) {
    if (!options.has_session_dir ||
        !cider::session::validate_socket_path(options.session_dir,
                                              options.panel_socket, error))
      return false;
    links.panel_socket = options.panel_socket;
    idroid::hostlink::g_panel_socket = links.panel_socket.c_str();
  }
  if (options.has_audio_socket) {
    if (!options.has_session_dir ||
        !cider::session::validate_socket_path(options.session_dir,
                                              options.audio_socket, error))
      return false;
    links.audio_socket = options.audio_socket;
    idroid::hostlink::g_audio_socket = links.audio_socket.c_str();
  }
  if (options.has_battery_socket) {
    if (!options.has_session_dir ||
        !cider::session::validate_socket_path(options.session_dir,
                                              options.battery_socket, error))
      return false;
    links.battery_socket = options.battery_socket;
  }
  if (options.has_gpu_socket) links.gpu_socket = options.gpu_socket;
  return true;
}

bool init_translated_services(int first_pid, const runner::CliOptions& options,
                              const DeviceLinks& links, std::string& error) {
  // Match native boot before log_init and the first fork. A shell's usual
  // 1024 soft limit leaves no private descriptors for fileports or FSEvents.
  rlimit was{}, files{};
  if (!idroid::fileport::raise_open_files(was, files)) {
    error = "cannot read RLIMIT_NOFILE for translated desktop";
    return false;
  }
  if (files.rlim_cur <= idroid::fileport::kPrivate) {
    error = "RLIMIT_NOFILE " + std::to_string(files.rlim_cur) +
            " leaves no private fileport descriptors for the translated desktop"
            " (recommended limit " + std::to_string(idroid::fileport::kOpenFiles) + ")";
    return false;
  }
  idroid::log_init();
  if (options.has_log && !options.log.empty()) {
    idroid::g_log_mask |= [&] {
      uint32_t mask = 0;
      using idroid::Log;
      struct NameMask { const char* name; Log log; };
      const NameMask names[] = {
          {"trap", Log::kTrap}, {"missing", Log::kMissing}, {"load", Log::kLoad},
          {"vm", Log::kVm}, {"path", Log::kPath}, {"enter", Log::kEnter},
          {"caller", Log::kCaller}, {"frames", Log::kFrames}};
      std::string text = options.log;
      for (std::size_t pos = 0; pos <= text.size();) {
        const std::size_t comma = text.find(',', pos);
        const std::string part = text.substr(
            pos, comma == std::string::npos ? std::string::npos : comma - pos);
        for (const auto& item : names)
          if (part == item.name) mask |= static_cast<uint32_t>(item.log);
        if (comma == std::string::npos) break;
        pos = comma + 1;
      }
      return mask;
    }();
  }

  const bool is_mac = idroid::identity::mac();
  idroid::darwin::g_macos_ssv = is_mac;
  idroid::loader::g_platform = 1;  // PLATFORM_MACOS
  if (!options.guest_path.empty())
    std::snprintf(idroid::g_exe_path, sizeof idroid::g_exe_path, "%s",
                  options.guest_path.c_str());
  idroid::threads::qos_nice_init();
  clear_shm_dir();

  idroid::device_id::init();
  idroid::cpu_topo::init();
  idroid::shm::init();
  idroid::sandbox::init();
  idroid::hostlink::init_brightness();
  idroid::hostlink::init();
  if (!links.gpu_socket.empty()) {
    if (!idroid::gpu::use_host(links.gpu_socket.c_str())) {
      error = "failed to connect to --gpu host socket: " + links.gpu_socket;
      return false;
    }
  }
  idroid::trap::init_status_lock();
  idroid::trap::init_ino_cache();
  idroid::trap::init_boot_session();
  idroid::iokit::init_panel_power();
  idroid::battery::init();
  idroid::cellular::init();
  idroid::sensors::init();
  idroid::wifi::init();
  if (!links.battery_socket.empty()) {
    if (!idroid::hostlink::serve_battery(links.battery_socket.c_str())) {
      error = "failed to serve --battery socket: " + links.battery_socket;
      return false;
    }
    idroid::battery::enable();
  }
  idroid::iokit::init();
  idroid::torch::init();

  idroid::ipc::init(first_pid);
  idroid::proc::init_first(first_pid);
  idroid::sysv_sem::init();
  idroid::sysv_shm::init();
  idroid::fileport::init();
  idroid::fsevents::init();
  if (idroid::darwin::g_macos_ssv) idroid::tcp_endpoints::init();
  idroid::memobj::init();
  idroid::kcdata::init();
  if (first_pid == 1) idroid::memobj::start_collector();
  idroid::iosurface::init();
  idroid::iokit::init_input();
  // Match upstream kernel/main.cpp: CoreVideo must know IOSurface's row
  // alignment before cfprefsd starts in a launchd boot.
  if (first_pid == 1) idroid::gpu::write_corevideo_alignment();
  return true;
}

}  // namespace cider::upstream::boot
