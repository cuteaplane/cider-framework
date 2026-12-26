// SPDX-License-Identifier: GPL-3.0-or-later
#include "mach_port_compat.h"

#include <new>

namespace cider::unrosetta2::mach_port_compat {
namespace {

constexpr bool valid_name(uint32_t name) { return name != kNull && name != kDead; }

constexpr bool word_range(uint64_t address, size_t words) {
  return address != 0 && (address & 3) == 0 && words > 0 &&
         words <= kStatusWords && words * 4 <= UINT64_MAX - address;
}

constexpr bool overlap(uint64_t a, size_t an, uint64_t b, size_t bn) {
  // Only called with validated, nonwrapping word ranges.
  return a < b + bn * 4 && b < a + an * 4;
}

KernReturn publish(Memory& memory, uint64_t address, uint32_t value) noexcept {
  const Write write{address, std::span<const uint32_t>(&value, 1)};
  return memory.write_atomic(std::span<const Write>(&write, 1));
}

KernReturn preflight(Memory& memory, uint64_t address, size_t n) noexcept {
  if (!word_range(address, n)) return kInvalidAddress;
  return memory.check_writable(address, n);
}

KernReturn validate_notification(const NotificationRequest& request) {
  if (!valid_name(request.name)) return kInvalidArgument;
  switch (request.msgid) {
    case kPortDestroyed:
      // This compatibility subset uses the task's requested INVALID_ARGUMENT
      // mapping (XNU's lower-level routine uses INVALID_VALUE here).
      if (request.sync != 0) return kInvalidArgument;
      break;
    case kNoSenders:     // sync is a make-send count, NOT a boolean
    case kDeadNameNotify:  // zero/nonzero have distinct semantics
    case kSendPossible:
      break;
    default:
      return kInvalidArgument;
  }
  if (request.notify == kDead) return kInvalidCapability;
  // Even cancellation (MACH_PORT_NULL) has a send-once wire disposition.
  if (request.disposition != kMoveSendOnce &&
      request.disposition != kMakeSendOnce) return kInvalidRight;
  return kSuccess;
}

}  // namespace

KernReturn ViewMemory::read_word(uint64_t address, uint32_t& out) noexcept {
  if (!word_range(address, 1)) return kInvalidAddress;
  try {
    api::GuestCopyRange range;
    std::array<uint8_t, 4> bytes{};
    if (!range.prepare(view_, address, bytes.size(), api::MemoryProtection::read) ||
        !range.copy_in(bytes.data(), bytes.size())) return kInvalidAddress;
    uint32_t value = 0;
    for (unsigned i = 0; i < bytes.size(); ++i)
      value |= static_cast<uint32_t>(bytes[i]) << (8 * i);
    out = value;
    return kSuccess;
  } catch (const std::bad_alloc&) {
    return kResourceShortage;
  } catch (...) {
    return kFailure;
  }
}

KernReturn ViewMemory::check_writable(uint64_t address, size_t words) noexcept {
  if (!word_range(address, words)) return kInvalidAddress;
  try {
    api::GuestCopyRange range;
    return range.prepare(view_, address, words * 4, api::MemoryProtection::write)
               ? kSuccess : kInvalidAddress;
  } catch (const std::bad_alloc&) {
    return kResourceShortage;
  } catch (...) {
    return kFailure;
  }
}

KernReturn ViewMemory::write_atomic(std::span<const Write> writes) noexcept {
  // This module emits either one scalar or one info/count pair.
  if (writes.empty() || writes.size() > 2) return kInvalidArgument;
  std::array<api::GuestCopyRange, 2> ranges;
  std::array<std::array<uint8_t, kStatusWords * 4>, 2> bytes{};
  try {
    for (size_t i = 0; i < writes.size(); ++i) {
      const auto& write = writes[i];
      if (!word_range(write.address, write.words.size())) return kInvalidAddress;
      for (size_t j = 0; j < i; ++j)
        if (overlap(write.address, write.words.size(),
                    writes[j].address, writes[j].words.size())) return kInvalidArgument;
      if (!ranges[i].prepare(view_, write.address, write.words.size() * 4,
                             api::MemoryProtection::write)) return kInvalidAddress;
      for (size_t w = 0; w < write.words.size(); ++w)
        for (unsigned b = 0; b < 4; ++b)
          bytes[i][w * 4 + b] = static_cast<uint8_t>(write.words[w] >> (8 * b));
    }
  } catch (const std::bad_alloc&) {
    return kResourceShortage;
  } catch (...) {
    return kFailure;
  }
  // No allocation, resolution, or fallible callback after this point.
  // GuestCopyRange::copy_out with its prepared write range, nonnull buffer
  // and original length cannot fail. Backings remain stable by contract.
  for (size_t i = 0; i < writes.size(); ++i)
    (void)ranges[i].copy_out(bytes[i].data(), writes[i].words.size() * 4);
  return kSuccess;
}

bool valid_port_type(uint32_t type) noexcept {
  constexpr uint32_t base_mask = kSend | kReceive | kSendOnce | kPortSet | kDeadName;
  constexpr uint32_t request_mask = kDnRequest | kSpRequest | kSpRequestDelayed;
  if (type & ~(base_mask | request_mask)) return false;
  const uint32_t base = type & base_mask;
  if (base != kSend && base != kReceive && base != (kSend | kReceive) &&
      base != kSendOnce && base != kPortSet && base != kDeadName) return false;
  if ((type & request_mask) && (base == kPortSet || base == kDeadName)) return false;
  // XNU ipc_port_request_type reports DNREQUEST for every live request;
  // SPREQUEST and its delayed bit are refinements, not independent rights.
  if ((type & kSpRequest) && !(type & kDnRequest)) return false;
  if ((type & kSpRequestDelayed) && !(type & kSpRequest)) return false;
  return true;
}

bool handles(int trap) noexcept {
  return trap == 20 || trap == 22 || trap == 23 ||
         trap == 40 || trap == 76 || trap == 77;
}

KernReturn dispatch(Memory& memory, Hooks& hooks, uint32_t self_task, int trap,
                    std::span<const uint64_t> args) noexcept {
  if (!handles(trap)) return kNotSupported;
  const size_t argc = trap == 77 ? 7 : trap == 40 ? 5 : 3;
  if (args.size() < argc) return kInvalidArgument;
  // These scalars are 32-bit Mach ABI fields in 64-bit argument registers.
  const auto word = [&](size_t i) { return static_cast<uint32_t>(args[i]); };
  const uint32_t task = word(0), name = word(1);
  if (!valid_name(self_task) || task != self_task) return kInvalidTask;
  if (const auto kr = hooks.authorize_self_task(task)) return kr;

  switch (trap) {
    case 76: {
      if (name == kNull) return kInvalidName;
      if (const auto kr = preflight(memory, args[2], 1)) return kr;
      uint32_t type = 0;
      if (const auto kr = hooks.port_type(task, name, type)) return kr;
      if (!valid_port_type(type) || (name == kDead && type != kDeadName)) return kFailure;
      return publish(memory, args[2], type);
    }
    case 40: {
      const uint32_t flavor = word(2);
      const uint64_t info = args[3], count_ptr = args[4];
      uint32_t count = 0;
      if (!word_range(count_ptr, 1)) return kInvalidAddress;
      if (const auto kr = memory.read_word(count_ptr, count)) return kr;
      const uint32_t required = flavor == kLimitsInfo ? 1 :
                                flavor == kReceiveStatus ? kStatusWords : 0;
      if (!required) return kInvalidArgument;
      if (count < required) return kFailure;
      // This module serves ordinary named receive rights only. Do not answer
      // a sentinel (XNU LIMITS_INFO has a separate count=0 sentinel case).
      if (!valid_name(name)) return flavor == kLimitsInfo ? kInvalidName : kInvalidRight;
      if (!word_range(info, required)) return kInvalidAddress;
      if (overlap(info, required, count_ptr, 1)) return kInvalidArgument;
      if (const auto kr = preflight(memory, info, required)) return kr;
      if (const auto kr = preflight(memory, count_ptr, 1)) return kr;
      AttributeSnapshot snapshot;
      // Must acquire actual receive metadata and verify the caller's right
      // together, not query a name type and then use a stale snapshot.
      if (const auto kr = hooks.receive_attributes(task, name, flavor, snapshot)) return kr;
      if (snapshot.count != required) return kFailure;
      if (flavor == kReceiveStatus &&
          (snapshot.words[6] > 1 || snapshot.words[7] > 1 || snapshot.words[8] > 1))
        return kFailure;
      const Write writes[] = {{info, std::span(snapshot.words).first(required)},
                              {count_ptr, std::span<const uint32_t>(&required, 1)}};
      return memory.write_atomic(writes);
    }
    case 77: {
      const NotificationRequest request{task, name, word(2), word(3), word(4), word(5)};
      if (const auto kr = validate_notification(request)) return kr;
      if (const auto kr = preflight(memory, args[6], 1)) return kr;
      std::unique_ptr<PreparedNotification> prepared;
      if (const auto kr = hooks.prepare_notification(request, prepared)) return kr;
      if (!prepared) return kNotSupported;
      const uint32_t previous = prepared->previous();
      // No returned dead sentinel: the backend must hold a reservation for
      // an actual previous send-once name, or return MACH_PORT_NULL.
      if (previous == kDead) return kFailure;
      if (const auto kr = publish(memory, args[6], previous)) return kr;
      // The guest is stopped, and the backend must commit without any
      // fallible operation after publication. Never re-enter the hook.
      prepared->commit();
      return kSuccess;
    }
    case 20:
    case 22:
    case 23: {
      const auto op = trap == 20 ? MemberOperation::move :
                      trap == 22 ? MemberOperation::insert : MemberOperation::extract;
      const uint32_t set = word(2);
      if (!valid_name(name) ||
          (!valid_name(set) && !(op == MemberOperation::move && set == kNull)))
        return kInvalidName;
      return hooks.member(op, task, name, set);
    }
    default:
      return kNotSupported;
  }
}

}  // namespace cider::unrosetta2::mach_port_compat
