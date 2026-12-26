// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>

namespace cider::runner {
struct CliOptions;
}

namespace cider::upstream::boot {

// Storage for socket names and paths referenced by ikernel globals. It must
// outlive kernel initialization and the guest session.
struct DeviceLinks {
  std::string panel_socket;
  std::string audio_socket;
  std::string battery_socket;
  std::string gpu_socket;
};

// Validate panel/audio/battery socket paths against the prepared session and
// publish panel geometry, refresh rate and socket names to ikernel globals.
// Mirrors x86 upstream_boot.cpp's apply_device_links.
bool apply_device_links(const runner::CliOptions& options, DeviceLinks& links,
                        std::string& error);

// Initialize the architecture-neutral Cider kernel services in the same order
// as x86 upstream_boot.cpp, without x86 VM/commpage/SUD setup. The caller must
// already have bound the host clock and configured idroid::path for the guest
// root and writable shared-memory parent.
bool init_translated_services(int first_pid, const runner::CliOptions& options,
                              const DeviceLinks& links, std::string& error);

}  // namespace cider::upstream::boot
