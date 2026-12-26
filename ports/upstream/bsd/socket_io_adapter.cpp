// SPDX-License-Identifier: GPL-3.0-or-later
#include "socket_io_adapter.h"

#include "darwin.h"

#include <cerrno>
#include <new>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>

namespace cider::upstream::bsd_abi::socket_io {
namespace d = idroid::darwin;
namespace {

int host_error(int err, socket::ErrnoMapper mapper) noexcept {
  // errno was captured immediately after the one host syscall. Mappers
  // must return positive Darwin errno; a missing/bad mapper isn't success.
  if (!mapper || err<=0) return d::EIO_;
  try {
    const int mapped=mapper(err);
    return mapped>0 ? mapped : static_cast<int>(d::EIO_);
  } catch (...) { return d::EIO_; }
}

} // namespace

Endpoint::~Endpoint() { close(); }
Endpoint::Endpoint(Endpoint&& other) noexcept
    : fd_(std::exchange(other.fd_,-1)),kind_(other.kind_),mapper_(other.mapper_) {
  other.mapper_=nullptr;
}
Endpoint& Endpoint::operator=(Endpoint&& other) noexcept {
  if (this==&other) return *this;
  close();
  fd_=std::exchange(other.fd_,-1);
  kind_=other.kind_;
  mapper_=other.mapper_;
  other.mapper_=nullptr;
  return *this;
}
void Endpoint::close() noexcept {
  const int fd=std::exchange(fd_,-1);
  mapper_=nullptr;
  // On Linux the descriptor is released even if close reports EINTR.
  // Retrying could close a reused fd; this ownership is relinquished once.
  if (fd>=0) (void)::close(fd);
}

int open_pair(Kind kind,socket::ErrnoMapper mapper,Pair& out,uint32_t hint) noexcept {
  if (!mapper || hint>(64u<<10)) return d::EINVAL_;
  const int type=kind==Kind::stream?SOCK_STREAM:kind==Kind::datagram?SOCK_DGRAM:0;
  if (!type) return d::ENOTSUP_;
  int fd[2]={-1,-1};
  if (::socketpair(AF_UNIX,type|SOCK_CLOEXEC|SOCK_NONBLOCK,0,fd)<0) {
    const int e=errno;
    return host_error(e,mapper);
  }
  Pair candidate;
  candidate.left=Endpoint(fd[0],kind,mapper);
  candidate.right=Endpoint(fd[1],kind,mapper);
  if (hint) {
    const int buffer=static_cast<int>(hint);
    for (int f:fd) {
      if (::setsockopt(f,SOL_SOCKET,SO_SNDBUF,&buffer,sizeof buffer)<0) {
        const int e=errno;
        return host_error(e,mapper); // candidate owns and closes both
      }
    }
  }
  out=std::move(candidate);
  return 0;
}

Result Endpoint::send_prepared(socket::PreparedMessage& prepared,uint32_t guest_flags,
                               bool guest_nosigpipe) noexcept {
  if (!valid()) return {.err=d::EBADF_};
  if (prepared.direction()!=socket::Direction::send) return {.err=d::EINVAL_};
  // A connected private socketpair has no external destination. Do not
  // resolve or translate a guest pathname, even if its wire format is valid.
  if (prepared.destination().length || prepared.control_capacity())
    return {.err=d::ENOTSUP_};
  int flags=0;
  if (const int e=socket::translate_message_flags(socket::Direction::send,guest_flags,
                                                  guest_nosigpipe,flags)) return {.err=e};
  std::vector<::iovec> iovs;
  if (const int e=prepared.host_iovecs(iovs)) return {.err=e};
  ::msghdr msg{};
  msg.msg_iov=iovs.data();
  msg.msg_iovlen=iovs.size();
  // Kernel safety is independent of guest flag policy. Host SIGPIPE must
  // never terminate the guest runtime; report guest signal intent separately.
  const ssize_t n=::sendmsg(fd_,&msg,flags|MSG_DONTWAIT|MSG_NOSIGNAL);
  if (n<0) {
    const int e=errno;
    return {.err=host_error(e,mapper_),
            .guest_sigpipe=e==EPIPE && !guest_nosigpipe && !(guest_flags&socket::kMsgNoSignal)};
  }
  const size_t transferred=static_cast<size_t>(n);
  if (transferred>prepared.payload().size())
    return {.err=d::EIO_,.transport_bytes=transferred,.transport_completed=true};
  return {.bytes=transferred,.transport_bytes=transferred,.transport_completed=true};
}

Result Endpoint::send_message(const api::GuestMemoryView& memory,uint64_t header,
                              uint32_t guest_flags,bool guest_nosigpipe) noexcept {
  if (!valid()) return {.err=d::EBADF_};
  socket::PreparedMessage prepared;
  const int e=socket::prepare_message(memory,header,socket::Direction::send,prepared);
  if (e) return {.err=e};
  return send_prepared(prepared,guest_flags,guest_nosigpipe);
}

Result Endpoint::receive_message(const api::GuestMemoryView& memory,uint64_t header,
                                 uint32_t guest_flags) noexcept {
  if (!valid()) return {.err=d::EBADF_};
  int flags=0;
  if (const int e=socket::translate_message_flags(socket::Direction::receive,guest_flags,
                                                  false,flags)) return {.err=e};
  socket::PreparedMessage prepared;
  if (const int e=socket::prepare_message(memory,header,socket::Direction::receive,prepared))
    return {.err=e};
  std::vector<::iovec> iovs;
  if (const int e=prepared.host_iovecs(iovs)) return {.err=e};
  ::msghdr msg{};
  msg.msg_iov=iovs.data();
  msg.msg_iovlen=iovs.size();
  // No name buffer or ancillary buffer; no host identity or fd resource can
  // enter the guest via this adapter. Linux discards ancillary resources
  // with no buffer and indicates CTRUNC. Own-pair sends never supply these.
  const ssize_t n=::recvmsg(fd_,&msg,flags|MSG_DONTWAIT);
  if (n<0) {
    const int e=errno;
    return {.err=host_error(e,mapper_)};
  }
  const size_t transferred=static_cast<size_t>(n);
  Result result{.transport_bytes=transferred,.transport_completed=true,
                .receive_may_have_consumed=!(guest_flags&socket::kMsgPeek) &&
                    (transferred!=0 || kind_==Kind::datagram)};
  if ((msg.msg_flags&MSG_CTRUNC) || msg.msg_controllen || msg.msg_namelen) {
    // No resource was imported. Do not pretend to deliver unsupported control.
    result.err=d::ENOTSUP_;
    return result;
  }
  if (transferred>prepared.payload().size()) {
    result.err=d::EIO_;
    return result;
  }
  // There is no peer pathname (unnamed connected socketpair). MSG_TRUNC is
  // output only; the kernel returns the bytes actually copied into staging.
  result.err=socket::finish_receive(memory,prepared,transferred,{}, {},msg.msg_flags);
  if (!result.err) result.bytes=transferred;
  // In particular, do NOT call receive again after a publication failure.
  return result;
}

} // namespace cider::upstream::bsd_abi::socket_io
