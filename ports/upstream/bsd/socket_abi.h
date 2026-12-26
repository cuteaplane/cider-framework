// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/guest_memory.h"

#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <sys/uio.h>
#include <vector>

namespace cider::upstream::bsd_abi::socket {

// Darwin LP64 AF_UNIX wire ABI only. This module does not own sockets,
// descriptors, path authorization, signal delivery, or any host resource.
// All results are positive Darwin errno (zero = successfully translated).
inline constexpr uint32_t kAfUnix = 1, kSolSocket = 0xffff, kSolLocal = 0;
inline constexpr uint32_t kReuseAddr = 4, kReusePort = 0x0200,
    kSoError = 0x1007, kSoType = 0x1008, kNoSigPipe = 0x1022;
inline constexpr uint32_t kLocalPeerCred = 1;
inline constexpr uint32_t kScmRights = 1, kScmTimestamp = 2, kScmCreds = 3;
inline constexpr uint32_t kMsgEor = 8, kMsgTrunc = 0x10, kMsgCTrunc = 0x20,
    kMsgPeek = 2, kMsgWaitAll = 0x40, kMsgDontWait = 0x80, kMsgNoSignal = 0x80000;
inline constexpr size_t kHeaderSize = 48, kIovecSize = 16, kMaxIovecs = 1024,
    kMaxPayload = 64u << 20, kMaxControl = 64u << 10, kUnixAddressSize = 106;
inline constexpr int kMessageSize = 40;  // Darwin EMSGSIZE

enum class AddressUse { destination, reported };
struct UnixAddress {
  std::array<uint8_t, kUnixAddressSize> bytes{};
  uint32_t length = 0;  // actual guest sockaddr length including its 2-byte header
  uint32_t path_length = 0;
  std::span<const uint8_t> wire() const {
    return length <= bytes.size() ? std::span(bytes).first(length) : std::span<const uint8_t>{};
  }
  std::string_view path() const {
    if (length < 2 || length > bytes.size() || path_length > length-2) return {};
    return {reinterpret_cast<const char*>(bytes.data()+2), path_length};
  }
};
// The syscall's supplied length is authoritative, including for sun_len=0.
// No Linux abstract namespace. The two-byte unnamed form is output-only.
// Never convert a guest pathname into a host path here: caller owns VFS policy.
int decode_unix_address(std::span<const uint8_t>, AddressUse, UnixAddress&) noexcept;
int read_unix_address(const api::GuestMemoryView&, uint64_t pointer, uint32_t length,
                      AddressUse, UnixAddress&) noexcept;
// Receives guest-domain address bytes only (NOT Linux sockaddr_un). Output
// length is actual, untruncated length; copy only min(capacity, actual).
int write_unix_address(const api::GuestMemoryView&, uint64_t pointer,
                       uint64_t length_pointer, std::span<const uint8_t> address) noexcept;

enum class Direction { send, receive };
// Only flag-number translation. A real integration must separately isolate
// host SIGPIPE (never let guest sends terminate the runtime) and deliver
// the appropriate guest signal when guest suppression is disabled.
int translate_message_flags(Direction, uint32_t guest_flags, bool guest_nosigpipe,
                            int& host_flags) noexcept;
int receive_flags(int host_flags, uint32_t& guest_flags) noexcept;

// Receive-only, resource-free SCM_TIMESTAMP conversion. No fd or credential
// conversion is available. Empty ancillary data is supported; well-formed but
// unsupported records return ENOTSUP. Never pass real SCM_RIGHTS ownership
// here: the integration must not request/deliver host resources and must own
// any resource cleanup before calling this pure byte converter.
struct ControlOutput {
  std::vector<uint8_t> bytes;
  bool truncated = false;
};
int validate_send_control(std::span<const uint8_t> darwin_control) noexcept;
int translate_receive_control(std::span<const uint8_t> linux_control,
                              uint32_t capacity, ControlOutput&) noexcept;

struct GuestIovec { uint64_t address = 0, length = 0; };
class PreparedMessage {
 public:
  PreparedMessage() = default;
  PreparedMessage(const PreparedMessage&) = delete;
  PreparedMessage& operator=(const PreparedMessage&) = delete;
  PreparedMessage(PreparedMessage&&) noexcept;
  PreparedMessage& operator=(PreparedMessage&&) noexcept;

  std::span<const GuestIovec> guest_iovecs() const { return iovs_; }
  std::span<uint8_t> payload() { return data_; }
  std::span<const uint8_t> payload() const { return data_; }
  const UnixAddress& destination() const { return destination_; }
  bool wants_name() const { return name_ != 0; }
  uint32_t name_capacity() const { return name_capacity_; }
  uint32_t control_capacity() const { return control_capacity_; }
  Direction direction() const { return direction_; }

  // Descriptors point at owned staging, never directly at guest/host VA.
  // Borrow only while this object/storage remains alive and unchanged.
  int host_iovecs(std::vector<::iovec>&) noexcept;

 private:
  friend int prepare_message(const api::GuestMemoryView&, uint64_t, Direction,
                             PreparedMessage&) noexcept;
  friend int finish_receive(const api::GuestMemoryView&, const PreparedMessage&,
      size_t, std::span<const uint8_t>, std::span<const uint8_t>, int) noexcept;
  bool valid_ = false;
  api::GuestMemoryView view_{};  // same borrowed address space, synchronous dispatch only
  Direction direction_ = Direction::send;
  uint64_t header_ = 0, name_ = 0, control_ = 0;
  uint32_t name_capacity_ = 0, control_capacity_ = 0;
  UnixAddress destination_;
  std::vector<GuestIovec> iovs_;
  std::vector<uint8_t> data_;
};
// The stopped guest/address space must stay stable across the call and any
// subsequent synchronous I/O. No retained backing pointers; all guest reads
// and write preflight checks use the supplied checked memory view.
int prepare_message(const api::GuestMemoryView&, uint64_t header, Direction,
                    PreparedMessage&) noexcept;
// Publish exactly received bytes, source guest-domain address and ordinary
// control metadata, plus the three result fields in msghdr. All writable
// regions are checked before ANY copy; on failure guest bytes are unchanged.
// No replay of underlying I/O; caller owns actual receive/descriptor lifetime.
int finish_receive(const api::GuestMemoryView&, const PreparedMessage&, size_t received,
                   std::span<const uint8_t> guest_source,
                   std::span<const uint8_t> linux_control, int host_flags) noexcept;

enum class OptionKind { host_boolean, host_error, host_type, guest_nosigpipe };
struct OptionPlan {
  OptionKind kind = OptionKind::host_boolean;
  int host_level = 0, host_option = 0;  // zero for the guest-state case
  bool setter = false;
};
// No host call is made. SO_NOSIGPIPE is explicitly guest socket-description
// state (shared by aliases), not a Linux sockopt. Map it only when the
// integration can actually preserve that state and virtual SIGPIPE behavior.
int plan_option(uint32_t level, uint32_t option, bool setter, OptionPlan&) noexcept;
int read_set_option(const api::GuestMemoryView&, const OptionPlan&, uint64_t value,
                    uint32_t length, int32_t& normalized) noexcept;
struct GetOption {
  OptionPlan plan;
  uint64_t value = 0, length_pointer = 0;
  uint32_t capacity = 0;
  api::GuestMemoryView view{};
};
// Preflight BEFORE querying an option (SO_ERROR consumes pending error).
int prepare_get_option(const api::GuestMemoryView&, const OptionPlan&,
                       uint64_t value, uint64_t length_pointer, GetOption&) noexcept;
using ErrnoMapper = int (*)(int);  // caller supplies canonical Linux -> Darwin mapper
// value: trusted result of a successful authorized query, or real guest
// no-sigpipe state. Unlike sockaddr length, optlen reports bytes COPIED.
int finish_get_option(const api::GuestMemoryView&, const GetOption&, int32_t value,
                      ErrnoMapper mapper = nullptr) noexcept;

}  // namespace cider::upstream::bsd_abi::socket
