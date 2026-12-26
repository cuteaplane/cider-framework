// SPDX-License-Identifier: GPL-3.0-or-later
#include "socket_abi.h"

#include "darwin.h"

#include <algorithm>
#include <bit>
#include <climits>
#include <limits>
#include <new>
#include <sys/socket.h>

namespace cider::upstream::bsd_abi::socket {
namespace d = idroid::darwin;
namespace {
using Bytes = std::span<const uint8_t>;
constexpr auto Read = api::MemoryProtection::read;
constexpr auto Write = api::MemoryProtection::write;
constexpr size_t kGuestCmsg = 12, kHostCmsg = 16;
static_assert(sizeof(::cmsghdr) == kHostCmsg && alignof(::cmsghdr) == 8);
static_assert(sizeof(::iovec) == kIovecSize);

uint32_t u32(const uint8_t* p) {
  uint32_t v = 0;
  for (unsigned i=0;i<4;++i) v |= uint32_t(p[i]) << (8*i);
  return v;
}
uint64_t u64(const uint8_t* p) {
  uint64_t v = 0;
  for (unsigned i=0;i<8;++i) v |= uint64_t(p[i]) << (8*i);
  return v;
}
void put32(uint8_t* p, uint32_t v) {
  for (unsigned i=0;i<4;++i) p[i] = static_cast<uint8_t>(v >> (8*i));
}
void put64(uint8_t* p, uint64_t v) {
  for (unsigned i=0;i<8;++i) p[i] = static_cast<uint8_t>(v >> (8*i));
}

bool range(uint64_t pos, uint64_t len) {
  return len == 0 || (pos != 0 && len <= UINT64_MAX-pos && len <= SIZE_MAX);
}
int checked(const api::GuestMemoryView& g, uint64_t addr, size_t size,
            api::MemoryProtection mode) {
  if (!range(addr,size)) return d::EFAULT_;
  // No allocation based on an untrusted mapping count in this preflight.
  while (size) {
    const auto span = api::checked_guest_span(g,addr,size,mode);
    if (!span.size) return d::EFAULT_;
    addr += span.size;
    size -= span.size;
  }
  return 0;
}
int copy_in(const api::GuestMemoryView& g, uint64_t addr, std::span<uint8_t> out) {
  if (!range(addr,out.size())) return d::EFAULT_;
  api::GuestCopyRange src;
  return src.prepare(g,addr,out.size(),Read) && src.copy_in(out.data(),out.size())
      ? 0 : d::EFAULT_;
}

struct Output { uint64_t address; Bytes bytes; };
// Failure-atomic copy on a stopped/stable GuestMemoryView. Preflight complete
// ranges, then copy without a fallible callback. Overlapping user iovecs are
// copied in defined order; the later header/length result fields come last.
int publish(const api::GuestMemoryView& g, std::span<const Output> outputs) {
  std::vector<api::GuestCopyRange> dst(outputs.size());
  for (size_t i=0;i<outputs.size();++i) {
    const auto& item=outputs[i];
    if (!range(item.address,item.bytes.size()) ||
        !dst[i].prepare(g,item.address,item.bytes.size(),Write)) return d::EFAULT_;
  }
  for (size_t i=0;i<outputs.size();++i)
    (void)dst[i].copy_out(outputs[i].bytes.data(),outputs[i].bytes.size());
  return 0;
}
template<size_t N>
std::span<const uint8_t> prefix(const std::array<uint8_t,N>& a, size_t n) {
  return std::span(a).first(n);
}

template<class F>
int walk_control(Bytes bytes, bool host, F&& callback) {
  if (bytes.size()>kMaxControl) return kMessageSize;
  const size_t header=host?kHostCmsg:kGuestCmsg, alignment=host?8:4;
  while (!bytes.empty()) {
    if (bytes.size()<header) return d::EINVAL_;
    const uint64_t len=host?u64(bytes.data()):u32(bytes.data());
    if (len<header || len>bytes.size()) return d::EINVAL_;
    const size_t n=static_cast<size_t>(len);
    const size_t padded=(n+alignment-1)&~(alignment-1);
    const auto payload=bytes.subspan(header,n-header);
    const uint32_t level=u32(bytes.data()+(host?8:4));
    const uint32_t type=u32(bytes.data()+(host?12:8));
    if (int e=callback(level,type,payload)) return e;
    // CMSG_LEN is legal for the final record: final alignment padding is
    // optional, but after a full padded record no partial header is accepted.
    if (bytes.size()<=padded) break;
    bytes=bytes.subspan(padded);
  }
  return 0;
}

bool valid_direction(Direction dir) { return dir==Direction::send || dir==Direction::receive; }

bool valid_option_plan(const OptionPlan& plan) {
  switch (plan.kind) {
    case OptionKind::host_boolean:
      return plan.host_level==SOL_SOCKET &&
        (plan.host_option==SO_REUSEADDR || plan.host_option==SO_REUSEPORT);
    case OptionKind::host_error:
      return !plan.setter && plan.host_level==SOL_SOCKET && plan.host_option==SO_ERROR;
    case OptionKind::host_type:
      return !plan.setter && plan.host_level==SOL_SOCKET && plan.host_option==SO_TYPE;
    case OptionKind::guest_nosigpipe:
      return plan.host_level==0 && plan.host_option==0;
  }
  return false;
}
}  // namespace

int decode_unix_address(Bytes bytes, AddressUse use, UnixAddress& out) noexcept {
  if (bytes.size()<2) return d::EINVAL_;
  if (bytes.size()>kUnixAddressSize) return d::ENAMETOOLONG_;
  if (bytes[1]!=kAfUnix) return d::EAFNOSUPPORT_;
  if (use!=AddressUse::destination && use!=AddressUse::reported) return d::EINVAL_;
  const auto path=bytes.subspan(2);
  if (path.empty() && use==AddressUse::destination) return d::EINVAL_;
  // An initial NUL is not a Darwin pathname. In particular, do not synthesize
  // a host abstract address from it, even if the rest happens to be empty.
  if (!path.empty() && !path[0]) return d::ENOTSUP_;
  const auto nul=std::find(path.begin(),path.end(),uint8_t{0});
  // Do not allow ambiguous names (nonzero bytes behind the first terminator).
  if (std::any_of(nul,path.end(),[](uint8_t b){return b!=0;})) return d::EINVAL_;
  UnixAddress result;
  result.length=static_cast<uint32_t>(bytes.size());
  result.path_length=static_cast<uint32_t>(nul-path.begin());
  std::copy(bytes.begin(),bytes.end(),result.bytes.begin());
  // XNU getsockaddr sets sa_len from the actual syscall length.
  result.bytes[0]=static_cast<uint8_t>(bytes.size());
  out=result;
  return 0;
}

int read_unix_address(const api::GuestMemoryView& g,uint64_t pointer,uint32_t length,
                      AddressUse use,UnixAddress& out) noexcept {
  if (length<2) return d::EINVAL_;
  if (length>kUnixAddressSize) return d::ENAMETOOLONG_;
  try {
    std::array<uint8_t,kUnixAddressSize> bytes{};
    if (int e=copy_in(g,pointer,std::span(bytes).first(length))) return e;
    return decode_unix_address(prefix(bytes,length),use,out);
  } catch (const std::bad_alloc&) { return d::ENOMEM_; }
  catch (...) { return d::EIO_; }
}

int write_unix_address(const api::GuestMemoryView& g,uint64_t pointer,
                       uint64_t length_pointer,Bytes address) noexcept {
  try {
    UnixAddress decoded;
    if (!address.empty()) {
      if (int e=decode_unix_address(address,AddressUse::reported,decoded)) return e;
    }
    std::array<uint8_t,4> cap{}, actual{};
    if (int e=copy_in(g,length_pointer,cap)) return e;
    const size_t n=std::min<uint32_t>(u32(cap.data()),decoded.length);
    put32(actual.data(),decoded.length);
    const Output outputs[]={{pointer,decoded.wire().first(n)},{length_pointer,actual}};
    return publish(g,outputs);
  } catch (const std::bad_alloc&) { return d::ENOMEM_; }
  catch (...) { return d::EIO_; }
}

int translate_message_flags(Direction dir,uint32_t flags,bool guest_nosigpipe,int& out) noexcept {
  if (!valid_direction(dir)) return d::EINVAL_;
  uint32_t allowed=kMsgDontWait;
  if (dir==Direction::send) allowed|=kMsgEor|kMsgNoSignal;
  else allowed|=kMsgPeek|kMsgWaitAll;
  if (flags&~allowed) return d::ENOTSUP_;
  int native=0;
  if (flags&kMsgDontWait) native|=MSG_DONTWAIT;
  if (dir==Direction::send) {
    if (flags&kMsgEor) native|=MSG_EOR;
    // This is a translation of supplied guest suppression state, not a
    // claim that SIGPIPE is otherwise delivered correctly by the runtime.
    if ((flags&kMsgNoSignal)||guest_nosigpipe) native|=MSG_NOSIGNAL;
  } else {
    if (flags&kMsgPeek) native|=MSG_PEEK;
    if (flags&kMsgWaitAll) native|=MSG_WAITALL;
  }
  out=native;
  return 0;
}

int receive_flags(int flags,uint32_t& guest) noexcept {
  if (flags&~(MSG_EOR|MSG_TRUNC|MSG_CTRUNC)) return d::ENOTSUP_;
  uint32_t result=0;
  if (flags&MSG_EOR) result|=kMsgEor;
  if (flags&MSG_TRUNC) result|=kMsgTrunc;
  if (flags&MSG_CTRUNC) result|=kMsgCTrunc;
  guest=result;
  return 0;
}

int validate_send_control(Bytes bytes) noexcept {
  if (bytes.empty()) return 0;
  // Inspect complete structure before declaring ancillary unsupported. No
  // fd number or credential payload is ever extracted/converted.
  const int e=walk_control(bytes,false,[](uint32_t level,uint32_t type,Bytes record) -> int {
    if (level==kSolSocket && type==kScmRights &&
        (record.empty() || record.size()%4)) return d::EINVAL_;
    return 0;
  });
  return e?e:static_cast<int>(d::ENOTSUP_);
}

int translate_receive_control(Bytes bytes,uint32_t cap,ControlOutput& out) noexcept {
  try {
    if (cap>kMaxControl) return kMessageSize;
    ControlOutput result;
    bool unsupported=false;
    const int e=walk_control(bytes,true,[&](uint32_t level,uint32_t type,Bytes payload) {
      if (level!=SOL_SOCKET || type!=SCM_TIMESTAMP) {
        unsupported=true;
        return 0;  // still validate every record boundary
      }
      // Linux LP64 timeval is two i64; Darwin LP64 is i64 sec, i32 usec
      // plus zero padding. No host credential/resource is represented.
      if (payload.size()!=16) return static_cast<int>(d::EINVAL_);
      const uint64_t usec=u64(payload.data()+8);
      if (usec>=1000000) return static_cast<int>(d::EINVAL_);
      constexpr size_t n=kGuestCmsg+16;
      std::array<uint8_t,n> record{};
      put32(record.data(),n); put32(record.data()+4,kSolSocket);
      put32(record.data()+8,kScmTimestamp);
      put64(record.data()+12,u64(payload.data()));
      put32(record.data()+20,static_cast<uint32_t>(usec));
      // XNU copies a truncated prefix for resource-free timestamps.
      const size_t copied=std::min<size_t>(n,cap-result.bytes.size());
      if (copied<n) result.truncated=true;
      result.bytes.insert(result.bytes.end(),record.begin(),record.begin()+copied);
      return 0;
    });
    if (e) return e;
    if (unsupported) return d::ENOTSUP_;
    out=std::move(result);
    return 0;
  } catch (const std::bad_alloc&) { return d::ENOMEM_; }
  catch (...) { return d::EIO_; }
}

PreparedMessage::PreparedMessage(PreparedMessage&& other) noexcept {
  *this=std::move(other);
}
PreparedMessage& PreparedMessage::operator=(PreparedMessage&& other) noexcept {
  if (this==&other) return *this;
  valid_=other.valid_; other.valid_=false;
  view_=other.view_; other.view_={};
  direction_=other.direction_; header_=other.header_;
  name_=other.name_; control_=other.control_;
  name_capacity_=other.name_capacity_; control_capacity_=other.control_capacity_;
  destination_=other.destination_;
  iovs_=std::move(other.iovs_); data_=std::move(other.data_);
  return *this;
}

int PreparedMessage::host_iovecs(std::vector<::iovec>& out) noexcept {
  if (!valid_) return d::EINVAL_;
  try {
    std::vector<::iovec> result;
    result.reserve(iovs_.size());
    size_t off=0;
    for (const auto& i:iovs_) {
      if (off>data_.size() || i.length>data_.size()-off) return d::EINVAL_;
      // Zero-size iovecs need not address guest or host storage.
      result.push_back({i.length?data_.data()+off:nullptr,static_cast<size_t>(i.length)});
      off+=static_cast<size_t>(i.length);
    }
    if (off!=data_.size()) return d::EINVAL_;
    out.swap(result);
    return 0;
  } catch (const std::bad_alloc&) { return d::ENOMEM_; }
  catch (...) { return d::EIO_; }
}

int prepare_message(const api::GuestMemoryView& g,uint64_t hdr,Direction dir,
                    PreparedMessage& out) noexcept {
  if (!valid_direction(dir)) return d::EINVAL_;
  try {
    std::array<uint8_t,kHeaderSize> h{};
    if (int e=copy_in(g,hdr,h)) return e;
    PreparedMessage result;
    result.header_=hdr; result.direction_=dir; result.view_=g;
    result.name_=u64(h.data()); result.name_capacity_=u32(h.data()+8);
    const uint64_t iovaddr=u64(h.data()+16);
    const uint32_t count=u32(h.data()+24); // signed on Darwin; negative also > max
    result.control_=u64(h.data()+32); result.control_capacity_=u32(h.data()+40);
    if (count==0 || count>kMaxIovecs) return kMessageSize;
    if (result.control_capacity_>kMaxControl) return kMessageSize;
    if (!range(result.name_,result.name_capacity_) ||
        !range(result.control_,result.control_capacity_)) return d::EFAULT_;

    if (dir==Direction::send) {
      if (result.name_) {
        if (int e=read_unix_address(g,result.name_,result.name_capacity_,
                                   AddressUse::destination,result.destination_)) return e;
      }
      if (result.control_capacity_ || result.control_) {
        if (result.control_capacity_<kGuestCmsg) return d::EINVAL_;
        std::vector<uint8_t> control(result.control_capacity_);
        if (int e=copy_in(g,result.control_,control)) return e;
        if (int e=validate_send_control(control)) return e;
      }
    } else {
      // Preflight only bytes the module could ever write, not arbitrary
      // oversized name capacity. A zero capacity permits a length-only reply.
      if (int e=checked(g,result.name_,std::min<size_t>(result.name_capacity_,kUnixAddressSize),Write)) return e;
      if (int e=checked(g,result.control_,result.control_capacity_,Write)) return e;
      if (int e=checked(g,hdr+8,4,Write)) return e;
      if (int e=checked(g,hdr+40,8,Write)) return e;
    }

    std::vector<uint8_t> table(static_cast<size_t>(count)*kIovecSize);
    if (int e=copy_in(g,iovaddr,table)) return e;
    size_t total=0;
    result.iovs_.reserve(count);
    for (size_t i=0;i<count;++i) {
      GuestIovec item{u64(table.data()+i*kIovecSize),u64(table.data()+i*kIovecSize+8)};
      if (item.length>kMaxPayload-total) return kMessageSize;
      if (!range(item.address,item.length)) return d::EFAULT_;
      total+=static_cast<size_t>(item.length);
      result.iovs_.push_back(item);
    }
    const auto mode=dir==Direction::send?Read:Write;
    for (const auto& item:result.iovs_)
      if (int e=checked(g,item.address,static_cast<size_t>(item.length),mode)) return e;
    // No host payload allocation before all guest ranges are checked.
    result.data_.resize(total,0);
    if (dir==Direction::send) {
      size_t off=0;
      for (const auto& item:result.iovs_) {
        const size_t n=static_cast<size_t>(item.length);
        if (n) {
          if (int e=copy_in(g,item.address,std::span(result.data_).subspan(off,n))) return e;
        }
        off+=n;
      }
    }
    result.valid_=true;
    out=std::move(result);
    return 0;
  } catch (const std::bad_alloc&) { return d::ENOMEM_; }
  catch (...) { return d::EIO_; }
}

int finish_receive(const api::GuestMemoryView& g,const PreparedMessage& msg,
                   size_t received,Bytes guest_source,Bytes linux_control,int flags) noexcept {
  if (!msg.valid_ || msg.direction_!=Direction::receive || received>msg.data_.size())
    return d::EINVAL_;
  if (g.context!=msg.view_.context || g.resolve!=msg.view_.resolve) return d::EFAULT_;
  try {
    uint32_t guest_flags=0;
    if (int e=receive_flags(flags,guest_flags)) return e;
    UnixAddress source;
    if (!guest_source.empty()) {
      if (int e=decode_unix_address(guest_source,AddressUse::reported,source)) return e;
    }
    ControlOutput control;
    if (int e=translate_receive_control(linux_control,msg.control_capacity_,control)) return e;
    if (control.truncated) guest_flags|=kMsgCTrunc;
    std::array<uint8_t,4> name_length{};
    std::array<uint8_t,8> tail{};
    // recvit/copyout_sa treats a zero name capacity as no returned name;
    // getsockname/getpeername above have distinct actual-length semantics.
    put32(name_length.data(),msg.name_ && msg.name_capacity_ ? source.length : 0);
    put32(tail.data(),static_cast<uint32_t>(control.bytes.size()));
    put32(tail.data()+4,guest_flags);
    std::vector<Output> writes;
    writes.reserve(msg.iovs_.size()+4);
    size_t off=0;
    for (const auto& i:msg.iovs_) {
      if (off>=received) break;
      const size_t n=std::min<uint64_t>(received-off,i.length);
      if (n) writes.push_back({i.address,std::span(msg.data_).subspan(off,n)});
      off+=n;
    }
    if (off!=received) return d::EINVAL_;
    if (msg.name_) writes.push_back({msg.name_,source.wire().first(
      std::min<uint32_t>(source.length,msg.name_capacity_))});
    if (!control.bytes.empty()) writes.push_back({msg.control_,control.bytes});
    writes.push_back({msg.header_+8,name_length});
    writes.push_back({msg.header_+40,tail});
    return publish(g,writes);
  } catch (const std::bad_alloc&) { return d::ENOMEM_; }
  catch (...) { return d::EIO_; }
}

int plan_option(uint32_t level,uint32_t option,bool setter,OptionPlan& out) noexcept {
  // Darwin's peer credentials live at SOL_LOCAL, NOT Linux SO_PEERCRED.
  // Do not substitute a Linux option even if the raw numbers coincide.
  if (level!=kSolSocket) return d::ENOTSUP_;
  OptionPlan result{OptionKind::host_boolean,SOL_SOCKET,0,setter};
  switch (option) {
    case kReuseAddr: result.host_option=SO_REUSEADDR; break;
    case kReusePort: result.host_option=SO_REUSEPORT; break;
    case kNoSigPipe: result.kind=OptionKind::guest_nosigpipe;
                     result.host_level=result.host_option=0; break;
    case kSoError:
      if (setter) return d::ENOTSUP_;
      result.kind=OptionKind::host_error; result.host_option=SO_ERROR; break;
    case kSoType:
      if (setter) return d::ENOTSUP_;
      result.kind=OptionKind::host_type; result.host_option=SO_TYPE; break;
    default: return d::ENOTSUP_;
  }
  out=result;
  return 0;
}

int read_set_option(const api::GuestMemoryView& g,const OptionPlan& plan,uint64_t ptr,
                    uint32_t len,int32_t& value) noexcept {
  if (!valid_option_plan(plan) || !plan.setter || (plan.kind!=OptionKind::host_boolean &&
                       plan.kind!=OptionKind::guest_nosigpipe)) return d::ENOTSUP_;
  if (len<4) return d::EINVAL_;
  try {
    std::array<uint8_t,4> bytes{};
    if (int e=copy_in(g,ptr,bytes)) return e;
    // XNU sooptcopyin consumes 4 bytes, ignores extra input.
    value=u32(bytes.data())?1:0;
    return 0;
  } catch (const std::bad_alloc&) { return d::ENOMEM_; }
  catch (...) { return d::EIO_; }
}

int prepare_get_option(const api::GuestMemoryView& g,const OptionPlan& plan,uint64_t ptr,
                       uint64_t lenptr,GetOption& out) noexcept {
  if (!valid_option_plan(plan)) return d::ENOTSUP_;
  if (plan.setter) return d::EINVAL_;
  try {
    std::array<uint8_t,4> cap{};
    // XNU treats null optval as zero capacity; optlen output still mandatory.
    if (ptr) {
      if (int e=copy_in(g,lenptr,cap)) return e;
    }
    const uint32_t n=std::min<uint32_t>(u32(cap.data()),4);
    if (int e=checked(g,lenptr,4,Write)) return e;
    if (int e=checked(g,ptr,n,Write)) return e;
    out={plan,ptr,lenptr,n,g};
    return 0;
  } catch (const std::bad_alloc&) { return d::ENOMEM_; }
  catch (...) { return d::EIO_; }
}

int finish_get_option(const api::GuestMemoryView& g,const GetOption& request,int32_t value,
                      ErrnoMapper mapper) noexcept {
  if (!valid_option_plan(request.plan)) return d::ENOTSUP_;
  if (request.plan.setter || request.capacity>4) return d::EINVAL_;
  if (g.context!=request.view.context || g.resolve!=request.view.resolve) return d::EFAULT_;
  try {
    int32_t result=0;
    switch (request.plan.kind) {
      case OptionKind::host_boolean:
      case OptionKind::guest_nosigpipe: result=value?1:0; break;
      case OptionKind::host_error:
        if (value<0) return d::EINVAL_;
        if (value) {
          if (!mapper) return d::ENOTSUP_;
          result=mapper(value);
          if (result<=0) return d::EINVAL_;
        }
        break;
      case OptionKind::host_type:
        switch (value) {
          case SOCK_STREAM: result=1; break;
          case SOCK_DGRAM: result=2; break;
          case SOCK_SEQPACKET: result=5; break;
          default: return d::ENOTSUP_;
        }
        break;
      default: return d::ENOTSUP_;
    }
    std::array<uint8_t,4> scalar{}, length{};
    put32(scalar.data(),static_cast<uint32_t>(result));
    put32(length.data(),request.capacity);
    const Output writes[]={{request.value,prefix(scalar,request.capacity)},
                           {request.length_pointer,length}};
    return publish(g,writes);
  } catch (const std::bad_alloc&) { return d::ENOMEM_; }
  catch (...) { return d::EIO_; }
}

}  // namespace cider::upstream::bsd_abi::socket
