// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "socket_abi.h"

namespace cider::upstream::bsd_abi::socket_io {

// Restricted host capability for local socketpairs created and owned here.
// No descriptor import, native fd getter, path/abstract socket, external
// connection, descriptor passing or credential operations are available.
enum class Kind { stream, datagram };

struct Result {
  int err = 0;                  // positive Darwin errno, zero on success
  size_t bytes = 0;             // guest-visible successful byte count
  size_t transport_bytes = 0;   // actual host I/O count, even if publication fails
  bool transport_completed = false;    // host sendmsg/recvmsg returned >= 0
  bool receive_may_have_consumed = false; // non-peek data/datagram received
  bool guest_sigpipe = false;    // caller must deliver in guest, never host
};

struct Pair;
class Endpoint {
 public:
  Endpoint() noexcept = default;
  ~Endpoint();
  Endpoint(const Endpoint&) = delete;
  Endpoint& operator=(const Endpoint&) = delete;
  Endpoint(Endpoint&&) noexcept;
  Endpoint& operator=(Endpoint&&) noexcept;

  bool valid() const noexcept { return fd_ >= 0; }
  void close() noexcept;

  // One attempt, no hidden retries. The prepared object is host-owned
  // staging from task 11; it cannot carry a destination or ancillary data.
  // Requires a trusted caller that owns this endpoint and the guest request.
  Result send_prepared(socket::PreparedMessage&, uint32_t guest_flags,
                       bool guest_nosigpipe = false) noexcept;
  Result send_message(const api::GuestMemoryView&, uint64_t header,
                      uint32_t guest_flags, bool guest_nosigpipe = false) noexcept;

  // Create the receive preparation internally before consuming any data.
  // The caller must keep one stopped guest with stable mappings during the
  // whole synchronous call. No implicit recv retry after failed publication.
  // MSG_WAITALL cannot cause this single-vCPU-facing adapter to block.
  Result receive_message(const api::GuestMemoryView&, uint64_t header,
                         uint32_t guest_flags) noexcept;

 private:
  friend int open_pair(Kind, socket::ErrnoMapper, Pair&, uint32_t) noexcept;
  Endpoint(int fd, Kind kind, socket::ErrnoMapper mapper) noexcept
      : fd_(fd), kind_(kind), mapper_(mapper) {}
  int fd_ = -1;
  Kind kind_ = Kind::stream;
  socket::ErrnoMapper mapper_ = nullptr;
};

struct Pair {
  Endpoint left, right;
};

// On success, replace out atomically with two privately owned AF_UNIX
// endpoints. On failure, leave out unchanged. The optional bounded send
// buffer hint configures only these new sockets for backpressure tests.
// Real integration supplies the repository's canonical Linux->Darwin errno
// mapper. No ownership transfer/adoption of arbitrary host fds is exposed.
int open_pair(Kind, socket::ErrnoMapper, Pair& out,
              uint32_t send_buffer_hint = 0) noexcept;

} // namespace cider::upstream::bsd_abi::socket_io
