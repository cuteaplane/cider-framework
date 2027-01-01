// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "hardware_control.h"
#include "../memory/device_guest_access.h"
#include "../../../kernel/darwin.h"
#include "../../../kernel/identity.h"
#include "../../../kernel/trap.h"
#include "../../../kernel/wifi.h"

namespace cider::upstream::intel_hardware {

// Handle only an explicitly shared Intel radio. The standard IDWF report remains
// authoritative so switching the radio back on from Linux also updates en0.
inline bool set_wifi_power(uint32_t cmd, uint64_t arg, idroid::trap::Sys* result) {
  using idroid::trap::Sys;
  namespace d = idroid::darwin;
  if (cmd != 0x802869c8u || device_memory::translated() || !idroid::identity::mac() ||
      !idroid::wifi::enabled() || !std::getenv("CIDER_INTEL_WIFI_CONTROL")) return false;
  struct Request {
    char name[16];
    int32_t type, value;
    uint32_t length;
    uint64_t payload;
  } req{};
  static_assert(sizeof(Request) == 40);
  if (!idroid::trap::copy_in(&req, arg, sizeof(req)) || req.type != 19 ||
      memcmp(req.name, "en0", 4)) return false;
  uint32_t on = req.value;
  if (req.length || req.payload) {
    if (req.length < 12 || !req.payload || req.payload > UINT64_MAX - 12) {
      *result = Sys::fail(d::EINVAL_);
      return true;
    }
    if (!idroid::trap::copy_in(&on, req.payload + 8, sizeof(on))) {
      *result = Sys::fail(d::EFAULT_);
      return true;
    }
  }
  *result = apply(on ? "wifi power on" : "wifi power off") ? Sys::ok() : Sys::fail(d::EIO_);
  return true;
}

}  // namespace cider::upstream::intel_hardware
