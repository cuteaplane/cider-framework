// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/guest_memory.h"

#include <array>
#include <cstdint>
#include <memory>
#include <span>

namespace cider::unrosetta2::mach_port_compat {

// Public Darwin wire constants: XNU osfmk/mach/{kern_return,port,notify,message}.h.
// Keep identifiers distinct from the SDK macros so this also compiles without a SDK.
using KernReturn = uint32_t;
inline constexpr KernReturn kSuccess = 0, kInvalidAddress = 1, kProtectionFailure = 2,
    kNoSpace = 3, kInvalidArgument = 4, kFailure = 5, kResourceShortage = 6,
    kAlreadyInSet = 11, kNotInSet = 12, kInvalidName = 15, kInvalidTask = 16,
    kInvalidRight = 17, kInvalidCapability = 20, kNotSupported = 46;

inline constexpr uint32_t kNull = 0, kDead = UINT32_MAX;
inline constexpr uint32_t kSend = 1u << 16, kReceive = 1u << 17,
    kSendOnce = 1u << 18, kPortSet = 1u << 19, kDeadName = 1u << 20,
    kDnRequest = 0x80000000u, kSpRequest = 0x40000000u,
    kSpRequestDelayed = 0x20000000u;
inline constexpr uint32_t kMoveSendOnce = 18, kMakeSendOnce = 21;
inline constexpr uint32_t kSendPossible = 66, kPortDestroyed = 69,
    kNoSenders = 70, kDeadNameNotify = 72;
inline constexpr uint32_t kLimitsInfo = 1, kReceiveStatus = 2;
inline constexpr size_t kStatusWords = 10;

struct Write {
  uint64_t address;
  std::span<const uint32_t> words;  // host staging; encode as guest little-endian words
};

// Borrowed memory capability for a single stopped guest, never retained.
// write_atomic is failure-atomic across ALL supplied ranges, not two separate
// copy_out calls. No byte may be modified on an error; validate actual write
// permissions and lifetime again before publishing. The caller must prevent
// guest execution/remapping during the synchronous dispatch.
class Memory {
 public:
  virtual ~Memory() = default;
  virtual KernReturn read_word(uint64_t address, uint32_t& out) noexcept = 0;
  virtual KernReturn check_writable(uint64_t address, size_t words) noexcept = 0;
  virtual KernReturn write_atomic(std::span<const Write> writes) noexcept = 0;
};

// Adapter for the existing stable-span GuestMemoryView (e.g.
// guest_memory_view(guest)). Prepare every range before copying any bytes.
// It may NOT be used across a guest resume, VM mutation, or async operation.
class ViewMemory final : public Memory {
 public:
  explicit ViewMemory(api::GuestMemoryView view) : view_(view) {}
  KernReturn read_word(uint64_t, uint32_t&) noexcept override;
  KernReturn check_writable(uint64_t, size_t) noexcept override;
  KernReturn write_atomic(std::span<const Write>) noexcept override;

 private:
  api::GuestMemoryView view_;
};

struct AttributeSnapshot {
  uint32_t count = 0;
  // Flavor 1: qlimit. Flavor 2: the ten 32-bit words of mach_port_status_t.
  std::array<uint32_t, kStatusWords> words{};
};

struct NotificationRequest {
  uint32_t task;
  uint32_t name;
  uint32_t msgid;
  uint32_t sync;
  uint32_t notify;
  uint32_t disposition;
};

// Backend-owned, unpublished notification transaction. The prepare hook must
// check all real rights/policy, reserve a previous-name slot (if any), and
// stage the replacement/cancellation, including any immediate delivery.
// Neither a moved right nor a notification may be consumed/delivered before
// commit. Destruction prior to commit MUST discard the reservation with no
// observable change. After a successful guest write commit must be infallible,
// including releasing the reservation; keep the IPC state locked or otherwise
// reserved until that point. A hook incapable of these semantics must refuse.
//
// The old port_request_notification_task mutates rights before some failures;
// it is NOT a conforming prepare hook. Do not call it as a substitute.
class PreparedNotification {
 public:
  virtual ~PreparedNotification() = default;
  virtual uint32_t previous() const noexcept = 0;
  virtual void commit() noexcept = 0;
};

enum class MemberOperation { move, insert, extract };

// These callbacks operate exclusively on the *actual* current guest namespace.
// A numeric equality with a cached self name is not authorization: callers
// must validate that name against the live IPC task. Every operation must
// enforce the existing rights checks under the lock which owns the IPC state,
// including revalidation if it can change after authorize_self_task.
// Read-only callbacks return real snapshots, never synthetic privilege bits.
// All unsupported hooks fail closed; do not delegate to a less checked path.
class Hooks {
 public:
  virtual ~Hooks() = default;
  virtual KernReturn authorize_self_task(uint32_t) noexcept = 0;
  virtual KernReturn port_type(uint32_t, uint32_t, uint32_t&) noexcept { return kNotSupported; }
  virtual KernReturn receive_attributes(uint32_t, uint32_t, uint32_t,
                                        AttributeSnapshot&) noexcept { return kNotSupported; }
  virtual KernReturn prepare_notification(const NotificationRequest&,
      std::unique_ptr<PreparedNotification>&) noexcept { return kNotSupported; }
  // Own-space membership operation: enforce receive/port-set rights and
  // preserve membership on error. Zero set is permitted solely for move.
  virtual KernReturn member(MemberOperation, uint32_t, uint32_t, uint32_t) noexcept {
    return kNotSupported;
  }
};

// Positive trap magnitudes (kernel/gen/trap_names.inc). Supply the trusted
// self task port from this live guest's context, not from args[0].
bool handles(int trap) noexcept;
bool valid_port_type(uint32_t type) noexcept;
KernReturn dispatch(Memory&, Hooks&, uint32_t self_task, int trap,
                    std::span<const uint64_t> args) noexcept;

}  // namespace cider::unrosetta2::mach_port_compat
