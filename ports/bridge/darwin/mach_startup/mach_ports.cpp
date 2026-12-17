// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D4: minimal own-task Mach port name space.

#include "bridge/darwin/mach_startup/mach_ports.h"

#include <limits>
#include <utility>

namespace cider::bridge::darwin::mach_startup {

namespace {

bool valid_name(uint32_t name) noexcept {
  return name != kMachPortNull && name != kMachPortDead;
}

bool valid_remove_overflow(int64_t current, int32_t delta, uint32_t& out) noexcept {
  const int64_t next = current + static_cast<int64_t>(delta);
  if (next < 0 || next > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
    return false;
  }
  out = static_cast<uint32_t>(next);
  return true;
}

}  // namespace

PortTable::PortTable(uint32_t first_name) noexcept
    : first_name_(first_name == 0 || first_name == kMachPortDead ? 0x100u
                                                                 : first_name),
      next_name_(first_name_) {}

void PortTable::reset() noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  ports_.clear();
  next_name_ = first_name_;
}

void PortTable::set_first_name(uint32_t first_name) noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  first_name_ = first_name == 0 || first_name == kMachPortDead ? 0x100u : first_name;
  next_name_ = first_name_;
}

bool PortTable::install_special(uint32_t name, PortKind kind,
                                uint32_t send_rights) noexcept {
  if (!valid_name(name) || kind == PortKind::normal) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  if (ports_.find(name) != ports_.end()) {
    return false;
  }
  PortRecord rec{};
  rec.name = name;
  rec.kind = kind;
  rec.send_rights = send_rights;
  if (kind == PortKind::reply) {
    rec.receive = true;
  }
  ports_.emplace(name, rec);
  return true;
}

bool PortTable::install_receive(uint32_t name, uint64_t context) noexcept {
  if (!valid_name(name)) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  if (ports_.find(name) != ports_.end()) {
    return false;
  }
  PortRecord rec{};
  rec.name = name;
  rec.kind = PortKind::normal;
  rec.receive = true;
  rec.context = context;
  ports_.emplace(name, rec);
  return true;
}

bool PortTable::allocate_name_locked(uint32_t& out) noexcept {
  constexpr uint32_t kMaxAttempts = 1u << 20;
  for (uint32_t attempt = 0; attempt < kMaxAttempts; ++attempt) {
    uint32_t candidate = next_name_;
    ++next_name_;
    if (next_name_ == 0 || next_name_ == kMachPortDead) {
      next_name_ = first_name_;
    }
    if (!valid_name(candidate)) {
      continue;
    }
    if (ports_.find(candidate) == ports_.end()) {
      out = candidate;
      return true;
    }
  }
  return false;
}

void PortTable::erase_if_empty_locked(uint32_t name) noexcept {
  auto it = ports_.find(name);
  if (it == ports_.end()) {
    return;
  }
  const PortRecord& rec = it->second;
  if (!is_pinned_kind(rec.kind) && rec.send_rights == 0 && rec.send_once == 0 &&
      rec.dead_names == 0 && !rec.receive && !rec.port_set) {
    ports_.erase(it);
  }
}

uint32_t PortTable::allocate(uint32_t right) noexcept {
  if (right != kMachPortRightReceive && right != kMachPortRightPortSet &&
      right != kMachPortRightDeadName) {
    return 0;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  uint32_t name = 0;
  if (!allocate_name_locked(name)) {
    return 0;
  }
  PortRecord rec{};
  rec.name = name;
  if (right == kMachPortRightReceive) {
    rec.receive = true;
  } else if (right == kMachPortRightPortSet) {
    rec.port_set = true;
  } else {
    rec.dead_names = 1;
  }
  ports_.emplace(name, rec);
  return name;
}

uint64_t PortTable::destroy(uint32_t name) noexcept {
  if (!valid_name(name)) {
    return kKernSuccess;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  if (it == ports_.end()) {
    return kKernInvalidName;
  }
  const PortKind kind = it->second.kind;
  if (kind == PortKind::task_self) {
    return kKernInvalidCapability;
  }
  if (kind == PortKind::host_self || kind == PortKind::host_priv) {
    if (it->second.send_rights > 1) {
      it->second.send_rights = 1;
    }
    return kKernSuccess;
  }
  ports_.erase(it);
  return kKernSuccess;
}

uint64_t PortTable::deallocate(uint32_t name) noexcept {
  if (!valid_name(name)) {
    return kKernSuccess;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  if (it == ports_.end()) {
    return kKernInvalidName;
  }
  PortRecord& rec = it->second;
  if (is_pinned_kind(rec.kind)) {
    if (rec.send_rights > 1) {
      --rec.send_rights;
    }
    return kKernSuccess;
  }
  if (rec.send_rights > 0) {
    --rec.send_rights;
    erase_if_empty_locked(name);
    return kKernSuccess;
  }
  if (rec.send_once > 0) {
    --rec.send_once;
    erase_if_empty_locked(name);
    return kKernSuccess;
  }
  if (rec.dead_names > 0) {
    --rec.dead_names;
    erase_if_empty_locked(name);
    return kKernSuccess;
  }
  return kKernInvalidRight;
}

uint64_t PortTable::mod_refs(uint32_t name, uint32_t right,
                             int32_t delta) noexcept {
  if (right > kMachPortRightDeadName) {
    return kKernInvalidValue;
  }
  if (!valid_name(name)) {
    if (right == kMachPortRightSend || right == kMachPortRightSendOnce) {
      return kKernSuccess;
    }
    return kKernInvalidName;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  if (it == ports_.end()) {
    return kKernInvalidName;
  }
  PortRecord& rec = it->second;
  if (is_pinned_kind(rec.kind) && right == kMachPortRightSend) {
    const int64_t next = static_cast<int64_t>(rec.send_rights) + delta;
    if (next < 1) {
      rec.send_rights = 1;
    } else if (next > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
      return kKernUrefsOverflow;
    } else {
      rec.send_rights = static_cast<uint32_t>(next);
    }
    return kKernSuccess;
  }

  switch (right) {
    case kMachPortRightSend: {
      if (rec.dead_names > 0 && rec.send_rights == 0) {
        uint32_t next = 0;
        if (!valid_remove_overflow(rec.dead_names, delta, next)) {
          return kKernInvalidValue;
        }
        rec.dead_names = next;
        erase_if_empty_locked(name);
        return kKernSuccess;
      }
      if (delta < 0) {
        const uint64_t drop =
            static_cast<uint64_t>(-static_cast<int64_t>(delta));
        if (drop > rec.send_rights) {
          return kKernInvalidValue;
        }
        rec.send_rights -= static_cast<uint32_t>(drop);
      } else if (delta > 0) {
        const uint64_t sum = static_cast<uint64_t>(rec.send_rights) +
                             static_cast<uint64_t>(delta);
        if (sum > std::numeric_limits<uint32_t>::max()) {
          return kKernUrefsOverflow;
        }
        rec.send_rights = static_cast<uint32_t>(sum);
      }
      erase_if_empty_locked(name);
      return kKernSuccess;
    }
    case kMachPortRightReceive: {
      if (delta < 0) {
        if (!rec.receive) {
          return kKernInvalidRight;
        }
        rec.receive = false;
        erase_if_empty_locked(name);
      }
      return kKernSuccess;
    }
    case kMachPortRightSendOnce: {
      if (delta < 0) {
        const uint64_t drop =
            static_cast<uint64_t>(-static_cast<int64_t>(delta));
        if (rec.send_once == 0) {
          return kKernInvalidRight;
        }
        if (drop > rec.send_once) {
          return kKernInvalidValue;
        }
        rec.send_once -= static_cast<uint32_t>(drop);
      } else if (delta > 0) {
        const uint64_t sum =
            static_cast<uint64_t>(rec.send_once) +
            static_cast<uint64_t>(delta);
        if (sum > std::numeric_limits<uint32_t>::max()) {
          return kKernUrefsOverflow;
        }
        rec.send_once = static_cast<uint32_t>(sum);
      }
      erase_if_empty_locked(name);
      return kKernSuccess;
    }
    case kMachPortRightPortSet: {
      if (delta < 0) {
        if (!rec.port_set) {
          return kKernInvalidRight;
        }
        rec.port_set = false;
        erase_if_empty_locked(name);
      }
      return kKernSuccess;
    }
    case kMachPortRightDeadName: {
      uint32_t next = 0;
      if (!valid_remove_overflow(rec.dead_names, delta, next)) {
        return kKernInvalidValue;
      }
      if (rec.dead_names == 0 && delta < 0) {
        return kKernInvalidValue;
      }
      rec.dead_names = next;
      erase_if_empty_locked(name);
      return kKernSuccess;
    }
    default:
      return kKernInvalidValue;
  }
}

uint64_t PortTable::insert_right(uint32_t name, uint32_t poly,
                                 uint32_t disposition) noexcept {
  if (!valid_name(name) || !valid_name(poly)) {
    return kKernInvalidName;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  auto pit = ports_.find(poly);
  if (it == ports_.end() || pit == ports_.end()) {
    return kKernInvalidName;
  }
  if (name != poly) {
    // The minimal port space has no shared port-object aliasing; XNU's direct
    // fast path (and our model) requires name == poly for MAKE/COPY/MOVE_SEND.
    return kKernInvalidArgument;
  }
  PortRecord& rec = it->second;
  switch (disposition) {
    case kMachMsgTypeMoveSend:
      if (!rec.receive && rec.send_rights == 0) {
        return kKernInvalidRight;
      }
      return kKernSuccess;
    case kMachMsgTypeCopySend:
      if (rec.send_rights == 0) {
        return kKernInvalidRight;
      }
      if (rec.send_rights == std::numeric_limits<uint32_t>::max()) {
        return kKernUrefsOverflow;
      }
      ++rec.send_rights;
      return kKernSuccess;
    case kMachMsgTypeMakeSend:
      if (!rec.receive && rec.send_rights == 0) {
        return kKernInvalidRight;
      }
      if (rec.send_rights == std::numeric_limits<uint32_t>::max()) {
        return kKernUrefsOverflow;
      }
      ++rec.send_rights;
      return kKernSuccess;
    case kMachMsgTypeMoveReceive:
      if (!rec.receive) {
        return kKernInvalidRight;
      }
      return kKernSuccess;
    case kMachMsgTypeMoveSendOnce:
      if (rec.send_once == 0) {
        return kKernInvalidRight;
      }
      return kKernSuccess;
    case kMachMsgTypeMakeSendOnce:
      if (!rec.receive) {
        return kKernInvalidRight;
      }
      if (rec.send_once == std::numeric_limits<uint32_t>::max()) {
        return kKernUrefsOverflow;
      }
      ++rec.send_once;
      return kKernSuccess;
    default:
      return kKernInvalidArgument;
  }
}

uint64_t PortTable::construct(uint32_t options_flags, uint64_t context,
                              uint32_t& out_name) noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  uint32_t name = 0;
  if (!allocate_name_locked(name)) {
    return kKernNoSpace;
  }
  PortRecord rec{};
  rec.name = name;
  rec.kind = PortKind::normal;
  rec.receive = true;
  rec.context = context;
  if ((options_flags & kMpoInsertSendRight) != 0) {
    rec.send_rights = 1;
  }
  if ((options_flags & kMpoReplyPort) != 0) {
    rec.kind = PortKind::reply;
  }
  ports_.emplace(name, rec);
  out_name = name;
  return kKernSuccess;
}

uint64_t PortTable::destruct(uint32_t name, int32_t srdelta,
                             uint64_t guard) noexcept {
  (void)guard;
  if (!valid_name(name)) {
    return kKernInvalidName;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  if (it == ports_.end()) {
    return kKernInvalidName;
  }
  PortRecord& rec = it->second;
  if (!rec.receive) {
    return kKernInvalidRight;
  }
  if (srdelta < 0) {
    const uint64_t drop = static_cast<uint64_t>(-static_cast<int64_t>(srdelta));
    if (drop > rec.send_rights) {
      return kKernInvalidValue;
    }
    rec.send_rights -= static_cast<uint32_t>(drop);
  } else if (srdelta > 0) {
    if (!valid_remove_overflow(rec.send_rights, srdelta, rec.send_rights)) {
      return kKernUrefsOverflow;
    }
  }
  rec.receive = false;
  rec.port_set = false;
  erase_if_empty_locked(name);
  return kKernSuccess;
}

uint64_t PortTable::get_refs(uint32_t name, uint32_t right,
                             uint32_t& out_refs) const noexcept {
  if (right > kMachPortRightDeadName) {
    return kKernInvalidValue;
  }
  if (!valid_name(name)) {
    if (right == kMachPortRightSend || right == kMachPortRightSendOnce) {
      out_refs = 1;
      return kKernSuccess;
    }
    return kKernInvalidName;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  if (it == ports_.end()) {
    return kKernInvalidName;
  }
  const PortRecord& rec = it->second;
  switch (right) {
    case kMachPortRightSend:
      out_refs = rec.send_rights;
      break;
    case kMachPortRightReceive:
      out_refs = rec.receive ? 1u : 0u;
      break;
    case kMachPortRightSendOnce:
      out_refs = rec.send_once;
      break;
    case kMachPortRightPortSet:
      out_refs = rec.port_set ? 1u : 0u;
      break;
    case kMachPortRightDeadName:
      out_refs = rec.dead_names;
      break;
    default:
      return kKernInvalidValue;
  }
  return kKernSuccess;
}

bool PortTable::find(uint32_t name, PortRecord& out) const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  if (it == ports_.end()) {
    return false;
  }
  out = it->second;
  return true;
}

bool PortTable::contains(uint32_t name) const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return ports_.find(name) != ports_.end();
}

bool PortTable::is_self_task(uint32_t name) const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  return it != ports_.end() && it->second.kind == PortKind::task_self;
}

bool PortTable::is_self_host(uint32_t name) const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  return it != ports_.end() &&
         (it->second.kind == PortKind::host_self ||
          it->second.kind == PortKind::host_priv);
}

bool PortTable::is_self_thread(uint32_t name) const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  return it != ports_.end() && it->second.kind == PortKind::thread_self;
}

bool PortTable::is_reply_port(uint32_t name) const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  return it != ports_.end() && it->second.kind == PortKind::reply;
}

bool PortTable::is_kernel_object_port(uint32_t name) const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  if (it == ports_.end()) {
    return false;
  }
  switch (it->second.kind) {
    case PortKind::task_self:
    case PortKind::host_self:
    case PortKind::host_priv:
    case PortKind::thread_self:
      return true;
    default:
      return false;
  }
}

bool PortTable::has_send_right(uint32_t name) const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  if (it == ports_.end()) {
    return false;
  }
  return it->second.send_rights > 0 || it->second.send_once > 0 ||
         it->second.kind != PortKind::normal;
}

bool PortTable::can_receive(uint32_t name) const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  if (it == ports_.end()) {
    return false;
  }
  return it->second.receive || it->second.port_set ||
         it->second.kind == PortKind::reply;
}

PortKind PortTable::kind_of(uint32_t name) const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = ports_.find(name);
  return it == ports_.end() ? PortKind::normal : it->second.kind;
}

std::size_t PortTable::size() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return ports_.size();
}

}  // namespace cider::bridge::darwin::mach_startup
