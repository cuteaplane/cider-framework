// SPDX-License-Identifier: GPL-3.0-or-later
// Basic AF_UNIX integration through the real GuestService/GuestBsdContext over
// synthetic guest memory and a private temporary writable root. No real guest,
// host user socket, network namespace or external process is involved.
#include "upstream/bsd/guest_service.h"
#include "upstream/bsd/guest_vfs.h"
#include "gen/trap_names.inc"
#include "darwin.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <limits>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

namespace a = cider::api;
namespace b = cider::upstream::bsd;
namespace d = idroid::darwin;
using namespace idroid::gen;
using P = a::MemoryProtection;

namespace {

constexpr uint64_t Base = 0x400000;
constexpr uint64_t Block = 1024;
constexpr uint64_t PathMem = Base;
constexpr uint64_t AddrMem = Base + Block;
constexpr uint64_t DataMem = Base + Block * 2;
constexpr uint64_t OutAddrMem = DataMem + 256;
constexpr uint64_t LenMem = DataMem + 512;
constexpr uint64_t OutDataMem = DataMem + 640;

constexpr int kSockStream = 1;
constexpr int kSockDgram = 2;
constexpr int kSockSeqpacket = 5;
constexpr uint64_t kSockCloexec = 0x10000000;
constexpr uint64_t kSockNonblock = 0x20000000;
constexpr uint64_t kHostNonblock = 0x4;
constexpr int kDarwinEPROTOTYPE = 41;
constexpr int kDarwinEADDRINUSE = 48;
constexpr uint64_t kUnmapped = 0x1000;

unsigned g_checks = 0;
unsigned g_failures = 0;

void report(bool ok, const char* expression, int line) {
  ++g_checks;
  if (!ok) {
    ++g_failures;
    std::fprintf(stderr, "FAIL line %d: %s\n", line, expression);
  }
}

void report_result(const char* what, b::Result r, int want_err, uint64_t want_v0,
                   int line) {
  ++g_checks;
  if (r.err != want_err || r.v0 != want_v0 || r.v1 != 0) {
    ++g_failures;
    std::fprintf(stderr,
                 "FAIL line %d: %s (err=%d v0=%llu v1=%llu, want err=%d v0=%llu)\n",
                 line, what, r.err, static_cast<unsigned long long>(r.v0),
                 static_cast<unsigned long long>(r.v1), want_err,
                 static_cast<unsigned long long>(want_v0));
  }
}

void defect(bool ok, const char* what, int line) {
  ++g_checks;
  if (!ok) {
    ++g_failures;
    std::fprintf(stderr, "DEFECT line %d: %s\n", line, what);
  }
}

void defect_result(const char* what, b::Result r, int want_err, int line) {
  ++g_checks;
  if (r.err != want_err) {
    ++g_failures;
    std::fprintf(stderr, "DEFECT line %d: %s (want err=%d, got err=%d v0=%llu)\n",
                 line, what, want_err, r.err,
                 static_cast<unsigned long long>(r.v0));
  }
}

#define CHECK(expr) report((expr), #expr, __LINE__)
#define EXPECT_OK(what, expr) report_result((what), (expr), 0, 0, __LINE__)
#define EXPECT_V0(what, expr, v) report_result((what), (expr), 0, (v), __LINE__)
#define EXPECT_ERR(what, expr, e) report_result((what), (expr), (e), 0, __LINE__)
#define DEFECT(what, expr) defect((expr), (what), __LINE__)
#define DEFECT_ERR(what, expr, e) defect_result((what), (expr), (e), __LINE__)

int expect_fd(const char* what, b::Result r, int line) {
  ++g_checks;
  if (r.err != 0 || r.v0 < 3 || r.v1 != 0) {
    ++g_failures;
    std::fprintf(stderr,
                 "FAIL line %d: %s expected guest fd >=3 (err=%d v0=%llu v1=%llu)\n",
                 line, what, r.err, static_cast<unsigned long long>(r.v0),
                 static_cast<unsigned long long>(r.v1));
    return -1;
  }
  return static_cast<int>(r.v0);
}
#define EXPECT_FD(what, expr) expect_fd((what), (expr), __LINE__)

uint64_t fd_arg(int fd) { return static_cast<uint64_t>(static_cast<int64_t>(fd)); }

struct Memory {
  struct Region {
    uint64_t begin;
    uint8_t* bytes;
    size_t size;
    P prot;
  };
  std::array<uint8_t, Block> first{};
  std::array<uint8_t, Block> second{};
  std::array<uint8_t, Block> third{};
  std::array<Region, 3> regions{{
      {Base, first.data(), first.size(), P::read | P::write},
      {Base + Block, second.data(), second.size(), P::read | P::write},
      {Base + Block * 2, third.data(), third.size(), P::read | P::write},
  }};

  static a::GuestSpan resolve(const void* opaque, uint64_t addr, size_t size, P access) {
    const auto& memory = *static_cast<const Memory*>(opaque);
    for (const auto& region : memory.regions) {
      if (addr < region.begin || addr - region.begin >= region.size) continue;
      if (!a::has_protection(region.prot, access)) return {};
      const auto offset = addr - region.begin;
      return {region.bytes + offset, std::min<uint64_t>(size, region.size - offset)};
    }
    return {};
  }
  a::GuestMemoryView view() const { return {this, resolve}; }

  // Trusted fixture access, deliberately independent of guest protections so a
  // failed guest copy can be checked without writing through the failing view.
  uint8_t& ref(uint64_t addr) {
    const auto offset = addr - Base;
    return regions[offset / Block].bytes[offset % Block];
  }
  uint8_t byte(uint64_t addr) const {
    const auto offset = addr - Base;
    return regions[offset / Block].bytes[offset % Block];
  }
  void put(uint64_t addr, const void* data, size_t size) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < size; ++i) ref(addr + i) = bytes[i];
  }
  void put_bytes(uint64_t addr, std::string_view bytes) {
    for (size_t i = 0; i < bytes.size(); ++i) {
      ref(addr + i) = static_cast<uint8_t>(bytes[i]);
    }
  }
  void str(uint64_t addr, const char* text) {
    put(addr, text, std::strlen(text) + 1);
  }
  void fill(uint64_t addr, size_t size, uint8_t value) {
    for (size_t i = 0; i < size; ++i) ref(addr + i) = value;
  }
  bool all_equal(uint64_t addr, size_t size, uint8_t value) const {
    for (size_t i = 0; i < size; ++i) {
      if (byte(addr + i) != value) return false;
    }
    return true;
  }
  bool matches(uint64_t addr, std::string_view text) const {
    for (size_t i = 0; i < text.size(); ++i) {
      if (byte(addr + i) != static_cast<uint8_t>(text[i])) return false;
    }
    return true;
  }
  void put_u32(uint64_t addr, uint32_t value) {
    for (size_t i = 0; i < 4; ++i) ref(addr + i) = static_cast<uint8_t>(value >> (8 * i));
  }
  uint32_t u32(uint64_t addr) const {
    uint32_t value = 0;
    for (size_t i = 0; i < 4; ++i) value |= static_cast<uint32_t>(byte(addr + i)) << (8 * i);
    return value;
  }
  int32_t i32(uint64_t addr) const { return static_cast<int32_t>(u32(addr)); }
  void set_prot(size_t region, P prot) { regions[region].prot = prot; }
};

struct Root {
  std::string top;
  b::OwnedFd root;

  Root() {
    char templ[] = "/tmp/cider-guest-socket-XXXXXX";
    char* dir = ::mkdtemp(templ);
    if (!dir) {
      std::fprintf(stderr, "mkdtemp failed: %s\n", std::strerror(errno));
      std::abort();
    }
    top = dir;
    const std::string root_path = top + "/root";
    if (::mkdir(root_path.c_str(), 0700) != 0) {
      std::fprintf(stderr, "mkdir failed: %s\n", std::strerror(errno));
      std::abort();
    }
    root.reset(::open(root_path.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
    if (root.get() < 0) {
      std::fprintf(stderr, "open root failed: %s\n", std::strerror(errno));
      std::abort();
    }
  }
  ~Root() {
    root.reset();
    std::error_code ignored;
    std::filesystem::remove_all(top, ignored);
  }
  Root(const Root&) = delete;
  Root& operator=(const Root&) = delete;
};

struct Service {
  Root& root;
  Memory memory;
  b::GuestService core;
  b::GuestBsdContext context{};
  bool ready = false;

  Service(Root& temp_root, bool writable) : root(temp_root) {
    std::string error;
    if (!core.init(root.root.get(), 777, error)) {
      std::fprintf(stderr, "GuestService init failed: %s\n", error.c_str());
      return;
    }
    if (writable && !core.enable_writable_root(error)) {
      std::fprintf(stderr, "enable_writable_root failed: %s\n", error.c_str());
      return;
    }
    context.memory = memory.view();
    ready = true;
  }
  b::Result call(uint64_t number, std::initializer_list<uint64_t> args = {}) {
    std::array<uint64_t, 8> values{};
    if (args.size() > values.size()) std::abort();
    size_t i = 0;
    for (uint64_t value : args) values[i++] = value;
    return core.dispatch(context, number, values.data());
  }
};

struct UnixAddress {
  std::array<uint8_t, 256> bytes{};
  size_t length = 0;
};

UnixAddress unix_path(std::string_view path, bool nul_terminated = true,
                      uint8_t family = 1) {
  UnixAddress out;
  out.length = 2 + path.size() + (nul_terminated ? 1 : 0);
  out.bytes[0] = static_cast<uint8_t>(out.length);
  out.bytes[1] = family;
  if (!path.empty()) std::memcpy(out.bytes.data() + 2, path.data(), path.size());
  return out;
}

void put_unix(Memory& memory, uint64_t addr, const UnixAddress& address) {
  memory.put(addr, address.bytes.data(), address.length);
}

bool address_matches(const Memory& memory, uint64_t addr,
                     const UnixAddress& expected) {
  if (memory.u32(LenMem) != expected.length) return false;
  for (size_t i = 0; i < expected.length; ++i) {
    if (memory.byte(addr + i) != expected.bytes[i]) return false;
  }
  return true;
}

bool unnamed_name_matches(const Memory& memory, uint64_t addr, uint32_t length) {
  return length == 16 && memory.byte(addr) == 16 && memory.byte(addr + 1) == 1 &&
         memory.all_equal(addr + 2, 14, 0);
}

bool host_exists(const std::string& path) {
  struct stat st {};
  return ::lstat(path.c_str(), &st) == 0;
}

bool host_is_socket(const std::string& path) {
  struct stat st {};
  return ::lstat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode);
}

b::Result get_name(Service& service, int fd, uint64_t addr, uint32_t capacity) {
  service.memory.fill(addr, 256, 0xEE);
  service.memory.put_u32(LenMem, capacity);
  return service.call(B_getsockname, {fd_arg(fd), addr, LenMem});
}

void socket_creation() {
  Root root;
  Service service(root, true);
  CHECK(service.ready);
  if (!service.ready) return;

  const int stream = EXPECT_FD("socket SOCK_STREAM", service.call(B_socket, {1, kSockStream, 0}));
  const int dgram = EXPECT_FD("socket SOCK_DGRAM", service.call(B_socket, {1, kSockDgram, 0}));
  const int seq = EXPECT_FD("socket SOCK_SEQPACKET",
                            service.call(B_socket, {1, kSockSeqpacket, 0}));
  CHECK(stream >= 3 && dgram >= 3 && seq >= 3);
  CHECK(stream != dgram && stream != seq && dgram != seq);

  EXPECT_ERR("socket AF_INET unsupported", service.call(B_socket, {2, kSockStream, 0}),
             d::EAFNOSUPPORT_);
  EXPECT_ERR("socket AF_INET6 unsupported",
             service.call(B_socket, {30, kSockStream, 0}), d::EAFNOSUPPORT_);

  const int cloexec =
      EXPECT_FD("socket SOCK_CLOEXEC",
                service.call(B_socket, {1, 1 | kSockCloexec, 0}));
  const int nonblock =
      EXPECT_FD("socket SOCK_NONBLOCK",
                service.call(B_socket, {1, 1 | kSockNonblock, 0}));

  service.core.close_on_exec();
  EXPECT_ERR("CLOEXEC socket closed by close_on_exec",
             service.call(B_close, {fd_arg(cloexec)}), d::EBADF_);
  service.memory.put_u32(LenMem, 106);
  EXPECT_OK("nonblock socket survives close_on_exec",
            service.call(B_getsockname, {fd_arg(nonblock), OutAddrMem, LenMem}));
  CHECK(unnamed_name_matches(service.memory, OutAddrMem, service.memory.u32(LenMem)));
  EXPECT_OK("close nonblock socket", service.call(B_close, {fd_arg(nonblock)}));

  for (int fd : {stream, dgram, seq}) {
    service.memory.put_u32(LenMem, 106);
    EXPECT_OK("plain socket survives close_on_exec",
              service.call(B_getsockname, {fd_arg(fd), OutAddrMem, LenMem}));
    CHECK(unnamed_name_matches(service.memory, OutAddrMem, service.memory.u32(LenMem)));
    EXPECT_OK("close plain socket", service.call(B_close, {fd_arg(fd)}));
  }
  EXPECT_ERR("double close socket", service.call(B_close, {fd_arg(stream)}), d::EBADF_);
}

void socketpair_io() {
  Root root;
  Service service(root, true);
  CHECK(service.ready);
  if (!service.ready) return;

  for (int type : {kSockStream, kSockDgram, kSockSeqpacket}) {
    service.memory.fill(DataMem, 8, 0xEE);
    EXPECT_OK("socketpair create", service.call(B_socketpair, {1, static_cast<uint64_t>(type), 0, DataMem}));
    const int left = service.memory.i32(DataMem);
    const int right = service.memory.i32(DataMem + 4);
    CHECK(left >= 3 && right >= 3 && left != right);
    if (left < 3 || right < 3) continue;

    service.memory.put_bytes(DataMem + 64, "hello");
    EXPECT_V0("socketpair send left to right",
              service.call(B_sendto, {fd_arg(left), DataMem + 64, 5, 0, 0, 0}), 5);
    service.memory.fill(OutDataMem, 8, 0);
    EXPECT_V0("socketpair receive right from left",
              service.call(B_recvfrom, {fd_arg(right), OutDataMem, 8, 0, 0, 0}), 5);
    CHECK(service.memory.matches(OutDataMem, "hello"));

    service.memory.put_bytes(DataMem + 64, "pong!");
    EXPECT_V0("socketpair send right to left",
              service.call(B_sendto, {fd_arg(right), DataMem + 64, 5, 0, 0, 0}), 5);
    service.memory.fill(OutDataMem, 8, 0);
    EXPECT_V0("socketpair receive left from right",
              service.call(B_recvfrom, {fd_arg(left), OutDataMem, 8, 0, 0, 0}), 5);
    CHECK(service.memory.matches(OutDataMem, "pong!"));

    if (type == kSockDgram || type == kSockSeqpacket) {
      service.memory.put_bytes(DataMem + 64, "ab");
      EXPECT_V0("socketpair message boundary send 1",
                service.call(B_sendto, {fd_arg(left), DataMem + 64, 2, 0, 0, 0}), 2);
      service.memory.put_bytes(DataMem + 64, "xyz");
      EXPECT_V0("socketpair message boundary send 2",
                service.call(B_sendto, {fd_arg(left), DataMem + 64, 3, 0, 0, 0}), 3);
      service.memory.fill(OutDataMem, 16, 0);
      EXPECT_V0("socketpair message boundary receive 1",
                service.call(B_recvfrom, {fd_arg(right), OutDataMem, 16, 0, 0, 0}), 2);
      CHECK(service.memory.matches(OutDataMem, "ab"));
      service.memory.fill(OutDataMem, 16, 0);
      EXPECT_V0("socketpair message boundary receive 2",
                service.call(B_recvfrom, {fd_arg(right), OutDataMem, 16, 0, 0, 0}), 3);
      CHECK(service.memory.matches(OutDataMem, "xyz"));
    } else {
      service.memory.put_bytes(DataMem + 64, "ab");
      EXPECT_V0("socketpair stream send 1",
                service.call(B_sendto, {fd_arg(left), DataMem + 64, 2, 0, 0, 0}), 2);
      service.memory.put_bytes(DataMem + 64, "xyz");
      EXPECT_V0("socketpair stream send 2",
                service.call(B_sendto, {fd_arg(left), DataMem + 64, 3, 0, 0, 0}), 3);
      service.memory.fill(OutDataMem, 16, 0);
      EXPECT_V0("socketpair stream receive coalesced",
                service.call(B_recvfrom, {fd_arg(right), OutDataMem, 16, 0, 0, 0}), 5);
      CHECK(service.memory.matches(OutDataMem, "abxyz"));
    }

    EXPECT_OK("close socketpair left", service.call(B_close, {fd_arg(left)}));
    EXPECT_OK("close socketpair right", service.call(B_close, {fd_arg(right)}));
    EXPECT_ERR("socketpair send after close",
               service.call(B_sendto, {fd_arg(left), DataMem + 64, 1, 0, 0, 0}),
               d::EBADF_);
    EXPECT_ERR("socketpair receive after close",
               service.call(B_recvfrom, {fd_arg(right), OutDataMem, 8, 0, 0, 0}),
               d::EBADF_);
  }

  EXPECT_ERR("socketpair AF_INET unsupported",
             service.call(B_socketpair, {2, kSockDgram, 0, DataMem}), d::EAFNOSUPPORT_);
  EXPECT_ERR("socketpair null output",
             service.call(B_socketpair, {1, kSockDgram, 0, 0}), d::EFAULT_);
  EXPECT_ERR("socketpair unmapped output",
             service.call(B_socketpair, {1, kSockDgram, 0, kUnmapped}), d::EFAULT_);
}

// Path-based setup of a launchd listener must find the bound inode even
// when the session directory pushes the host path past sun_path.
void rooted_listener() {
  Root root;
  Service service(root, true);
  CHECK(service.ready);
  if (!service.ready) return;

  const std::string name = "/run/" + std::string(62, 'a') + "/service.sock";
  const std::string host = root.top + "/root" + name;
  CHECK(host.size() >= 108);
  const auto addr = unix_path(name);
  service.memory.str(PathMem, name.c_str());
  put_unix(service.memory, AddrMem, addr);
  const int server = EXPECT_FD("rooted listener",
                               service.call(B_socket, {1, kSockStream | kSockNonblock, 0}));
  if (server < 0) return;
  EXPECT_OK("bind rooted listener", service.call(B_bind, {fd_arg(server), AddrMem, addr.length}));
  EXPECT_OK("chmod bound socket", service.call(B_chmod, {PathMem, 0640}));
  struct stat st{};
  CHECK(::lstat(host.c_str(), &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 0777) == 0640);
  EXPECT_OK("listen rooted socket", service.call(B_listen, {fd_arg(server), 1}));
  const int client = EXPECT_FD("rooted client", service.call(B_socket, {1, kSockStream, 0}));
  if (client < 0) return;
  EXPECT_OK("connect rooted socket", service.call(B_connect, {fd_arg(client), AddrMem, addr.length}));
  EXPECT_FD("accept rooted client", service.call(B_accept, {fd_arg(server), 0, 0}));
  EXPECT_OK("unlink rooted listener", service.call(B_unlink, {PathMem}));
  CHECK(!host_exists(host));
  const int next = EXPECT_FD("replacement", service.call(B_socket, {1, kSockStream, 0}));
  if (next < 0) return;
  EXPECT_OK("rebind rooted listener", service.call(B_bind, {fd_arg(next), AddrMem, addr.length}));
}

void stream_pathname() {
  Root root;
  Service service(root, true);
  CHECK(service.ready);
  if (!service.ready) return;

  const UnixAddress server_addr = unix_path("/sock/cider-stream.sock");
  put_unix(service.memory, AddrMem, server_addr);
  const std::string host_sock = root.top + "/root/sock/cider-stream.sock";
  CHECK(!host_exists(host_sock));

  const int server =
      EXPECT_FD("stream server socket",
                service.call(B_socket, {1, kSockStream | kSockNonblock, 0}));
  if (server < 0) return;
  EXPECT_OK("bind stream server",
            service.call(B_bind, {fd_arg(server), AddrMem, server_addr.length}));
  CHECK(host_is_socket(host_sock));

  const int duplicate = EXPECT_FD("duplicate stream socket",
                                  service.call(B_socket, {1, kSockStream, 0}));
  if (duplicate >= 0) {
    EXPECT_ERR("bind duplicate path should fail EADDRINUSE",
               service.call(B_bind, {fd_arg(duplicate), AddrMem, server_addr.length}),
               kDarwinEADDRINUSE);
    EXPECT_OK("close duplicate socket", service.call(B_close, {fd_arg(duplicate)}));
  }

  EXPECT_OK("listen stream server", service.call(B_listen, {fd_arg(server), 4}));
  service.memory.fill(OutAddrMem, 106, 0xEE);
  service.memory.put_u32(LenMem, 106);
  EXPECT_ERR("nonblocking accept before connect should EAGAIN",
             service.call(B_accept, {fd_arg(server), OutAddrMem, LenMem}), d::EAGAIN_);
  CHECK(service.memory.u32(LenMem) == 106);
  CHECK(service.memory.all_equal(OutAddrMem, 106, 0xEE));

  EXPECT_OK("getsockname stream server",
            get_name(service, server, OutAddrMem, 106));
  CHECK(address_matches(service.memory, OutAddrMem, server_addr));
  CHECK(service.memory.all_equal(OutAddrMem + server_addr.length,
                                 106 - server_addr.length, 0xEE));

  const int client = EXPECT_FD("stream client socket",
                               service.call(B_socket, {1, kSockStream, 0}));
  if (client < 0) return;
  EXPECT_OK("getsockname unbound stream client",
            get_name(service, client, OutAddrMem, 106));
  CHECK(unnamed_name_matches(service.memory, OutAddrMem, service.memory.u32(LenMem)));

  EXPECT_OK("connect stream client",
            service.call(B_connect, {fd_arg(client), AddrMem, server_addr.length}));
  service.memory.fill(OutAddrMem, 106, 0xEE);
  service.memory.put_u32(LenMem, 106);
  const auto accept_result =
      service.call(B_accept, {fd_arg(server), OutAddrMem, LenMem});
  const int accepted = EXPECT_FD("accept stream client", accept_result);
  if (accepted >= 0) {
    CHECK(unnamed_name_matches(service.memory, OutAddrMem,
                               service.memory.u32(LenMem)));
    CHECK(service.memory.byte(OutAddrMem + 1) == 1);

    service.memory.put_bytes(DataMem, "hello");
    EXPECT_V0("stream send client to server",
              service.call(B_sendto, {fd_arg(client), DataMem, 5, 0, 0, 0}), 5);
    service.memory.fill(OutDataMem, 16, 0);
    EXPECT_V0("stream receive server from client",
              service.call(B_recvfrom, {fd_arg(accepted), OutDataMem, 16, 0, 0, 0}), 5);
    CHECK(service.memory.matches(OutDataMem, "hello"));

    service.memory.put_bytes(DataMem, "world");
    EXPECT_V0("stream send server to client",
              service.call(B_sendto, {fd_arg(accepted), DataMem, 5, 0, 0, 0}), 5);
    service.memory.fill(OutDataMem, 16, 0);
    EXPECT_V0("stream receive client from server",
              service.call(B_recvfrom, {fd_arg(client), OutDataMem, 16, 0, 0, 0}), 5);
    CHECK(service.memory.matches(OutDataMem, "world"));

    service.memory.put_bytes(DataMem, "0123456789abcdef");
    EXPECT_V0("stream send 16 bytes",
              service.call(B_sendto, {fd_arg(client), DataMem, 16, 0, 0, 0}), 16);
    service.memory.fill(OutDataMem, 16, 0);
    EXPECT_V0("stream receive partial 5 bytes",
              service.call(B_recvfrom, {fd_arg(accepted), OutDataMem, 5, 0, 0, 0}), 5);
    CHECK(service.memory.matches(OutDataMem, "01234"));
    service.memory.fill(OutDataMem, 16, 0);
    EXPECT_V0("stream receive remaining 11 bytes",
              service.call(B_recvfrom, {fd_arg(accepted), OutDataMem, 16, 0, 0, 0}), 11);
    CHECK(service.memory.matches(OutDataMem, "56789abcdef"));

    EXPECT_OK("close accepted stream", service.call(B_close, {fd_arg(accepted)}));
  }
  EXPECT_OK("close stream client", service.call(B_close, {fd_arg(client)}));
  EXPECT_OK("close stream server", service.call(B_close, {fd_arg(server)}));

  // A pathname without a trailing NUL uses the supplied sockaddr length.
  const UnixAddress nonul = unix_path("/sock/nonul.sock", false);
  put_unix(service.memory, AddrMem, nonul);
  const int nonul_server = EXPECT_FD("non-NUL server socket",
                                     service.call(B_socket, {1, kSockStream, 0}));
  if (nonul_server < 0) return;
  EXPECT_OK("bind non-NUL path",
            service.call(B_bind, {fd_arg(nonul_server), AddrMem, nonul.length}));
  CHECK(host_is_socket(root.top + "/root/sock/nonul.sock"));
  EXPECT_OK("listen non-NUL server",
            service.call(B_listen, {fd_arg(nonul_server), 1}));
  const int nonul_client = EXPECT_FD("non-NUL client socket",
                                     service.call(B_socket, {1, kSockStream, 0}));
  if (nonul_client < 0) return;
  EXPECT_OK("connect non-NUL path",
            service.call(B_connect, {fd_arg(nonul_client), AddrMem, nonul.length}));
  service.memory.fill(OutAddrMem, 106, 0xEE);
  service.memory.put_u32(LenMem, 106);
  const int nonul_accepted =
      EXPECT_FD("accept non-NUL client",
                service.call(B_accept, {fd_arg(nonul_server), OutAddrMem, LenMem}));
  if (nonul_accepted >= 0) {
    service.memory.put_bytes(DataMem, "x");
    EXPECT_V0("non-NUL send",
              service.call(B_sendto, {fd_arg(nonul_client), DataMem, 1, 0, 0, 0}), 1);
    service.memory.fill(OutDataMem, 4, 0);
    EXPECT_V0("non-NUL receive",
              service.call(B_recvfrom, {fd_arg(nonul_accepted), OutDataMem, 4, 0, 0, 0}), 1);
    CHECK(service.memory.matches(OutDataMem, "x"));
    EXPECT_OK("close non-NUL accepted", service.call(B_close, {fd_arg(nonul_accepted)}));
  }
  EXPECT_OK("close non-NUL client", service.call(B_close, {fd_arg(nonul_client)}));
  EXPECT_OK("close non-NUL server", service.call(B_close, {fd_arg(nonul_server)}));
}

void datagram_pathname() {
  Root root;
  Service service(root, true);
  CHECK(service.ready);
  if (!service.ready) return;

  const UnixAddress server_addr = unix_path("/dgram/server.sock");
  const UnixAddress client_addr = unix_path("/dgram/client.sock");

  put_unix(service.memory, AddrMem, server_addr);
  const int server =
      EXPECT_FD("dgram server socket", service.call(B_socket, {1, kSockDgram, 0}));
  if (server < 0) return;
  EXPECT_OK("bind dgram server",
            service.call(B_bind, {fd_arg(server), AddrMem, server_addr.length}));
  CHECK(host_is_socket(root.top + "/root/dgram/server.sock"));
  EXPECT_OK("getsockname dgram server", get_name(service, server, OutAddrMem, 106));
  CHECK(address_matches(service.memory, OutAddrMem, server_addr));

  put_unix(service.memory, AddrMem, client_addr);
  const int client =
      EXPECT_FD("dgram client socket", service.call(B_socket, {1, kSockDgram, 0}));
  if (client < 0) return;
  EXPECT_OK("bind dgram client",
            service.call(B_bind, {fd_arg(client), AddrMem, client_addr.length}));
  CHECK(host_is_socket(root.top + "/root/dgram/client.sock"));
  EXPECT_OK("getsockname dgram client", get_name(service, client, OutAddrMem, 106));
  CHECK(address_matches(service.memory, OutAddrMem, client_addr));

  put_unix(service.memory, AddrMem, server_addr);
  service.memory.put_bytes(DataMem, "ping");
  EXPECT_V0("sendto bound dgram client to server",
            service.call(B_sendto, {fd_arg(client), DataMem, 4, 0, AddrMem,
                                    server_addr.length}), 4);
  service.memory.fill(OutDataMem, 16, 0);
  service.memory.fill(OutAddrMem, 106, 0xEE);
  service.memory.put_u32(LenMem, 106);
  const auto received = service.call(
      B_recvfrom, {fd_arg(server), OutDataMem, 16, 0, OutAddrMem, LenMem});
  EXPECT_V0("recvfrom dgram server", received, 4);
  CHECK(service.memory.matches(OutDataMem, "ping"));
  if (received.err == 0) {
    CHECK(address_matches(service.memory, OutAddrMem, client_addr));
  }

  put_unix(service.memory, AddrMem, client_addr);
  service.memory.put_bytes(DataMem, "pong");
  EXPECT_V0("sendto bound dgram server to client",
            service.call(B_sendto, {fd_arg(server), DataMem, 4, 0, AddrMem,
                                    client_addr.length}), 4);
  service.memory.fill(OutDataMem, 16, 0);
  EXPECT_V0("recvfrom dgram client",
            service.call(B_recvfrom, {fd_arg(client), OutDataMem, 16, 0, 0, 0}), 4);
  CHECK(service.memory.matches(OutDataMem, "pong"));

  put_unix(service.memory, AddrMem, server_addr);
  const int unbound =
      EXPECT_FD("unbound dgram socket", service.call(B_socket, {1, kSockDgram, 0}));
  if (unbound < 0) return;
  service.memory.put_bytes(DataMem, "any");
  EXPECT_V0("sendto unbound dgram socket",
            service.call(B_sendto, {fd_arg(unbound), DataMem, 3, 0, AddrMem,
                                    server_addr.length}), 3);
  service.memory.fill(OutDataMem, 16, 0);
  EXPECT_V0("recvfrom server from unbound socket",
            service.call(B_recvfrom, {fd_arg(server), OutDataMem, 16, 0, 0, 0}), 3);
  CHECK(service.memory.matches(OutDataMem, "any"));

  const int connected =
      EXPECT_FD("connected dgram socket", service.call(B_socket, {1, kSockDgram, 0}));
  if (connected < 0) return;
  EXPECT_OK("connect dgram to server path",
            service.call(B_connect, {fd_arg(connected), AddrMem, server_addr.length}));
  service.memory.put_bytes(DataMem, "con");
  EXPECT_V0("sendto connected dgram without destination",
            service.call(B_sendto, {fd_arg(connected), DataMem, 3, 0, 0, 0}), 3);
  service.memory.fill(OutDataMem, 16, 0);
  EXPECT_V0("recvfrom server from connected dgram",
            service.call(B_recvfrom, {fd_arg(server), OutDataMem, 16, 0, 0, 0}), 3);
  CHECK(service.memory.matches(OutDataMem, "con"));
  EXPECT_OK("getsockname connected unbound dgram",
            get_name(service, connected, OutAddrMem, 106));
  CHECK(unnamed_name_matches(service.memory, OutAddrMem, service.memory.u32(LenMem)));

  const int nonblock =
      EXPECT_FD("nonblocking dgram socket",
                service.call(B_socket, {1, kSockDgram | kSockNonblock, 0}));
  if (nonblock >= 0) {
    service.memory.fill(OutDataMem, 8, 0);
    EXPECT_ERR("nonblocking recvfrom empty should EAGAIN",
               service.call(B_recvfrom, {fd_arg(nonblock), OutDataMem, 8, 0, 0, 0}),
               d::EAGAIN_);
  }

  put_unix(service.memory, AddrMem, server_addr);
  service.memory.put_bytes(DataMem, "xx");
  EXPECT_ERR("sendto address length 1 should EINVAL",
             service.call(B_sendto, {fd_arg(unbound), DataMem, 2, 0, AddrMem, 1}),
             d::EINVAL_);
  EXPECT_ERR("sendto address length 256 should EINVAL",
             service.call(B_sendto, {fd_arg(unbound), DataMem, 2, 0, AddrMem, 256}),
             d::EINVAL_);
  EXPECT_ERR("sendto payload over 64MiB should EINVAL",
             service.call(B_sendto, {fd_arg(unbound), DataMem, (64u << 20) + 1,
                                     0, 0, 0}),
             d::EINVAL_);
  EXPECT_ERR("recvfrom capacity over 64MiB should EINVAL",
             service.call(B_recvfrom, {fd_arg(server), OutDataMem,
                                       (64u << 20) + 1, 0, 0, 0}),
             d::EINVAL_);
  EXPECT_ERR("sendto unreadable payload should EFAULT",
             service.call(B_sendto, {fd_arg(unbound), kUnmapped, 4, 0, 0, 0}),
             d::EFAULT_);

  for (int fd : {server, client, unbound, connected, nonblock}) {
    EXPECT_OK("close dgram socket", service.call(B_close, {fd_arg(fd)}));
  }
  EXPECT_ERR("close already closed dgram", service.call(B_close, {fd_arg(server)}),
             d::EBADF_);
}

void getsockname_queries() {
  Root root;
  Service service(root, true);
  CHECK(service.ready);
  if (!service.ready) return;

  const int fd = EXPECT_FD("getsockname stream socket",
                           service.call(B_socket, {1, kSockStream, 0}));
  if (fd < 0) return;

  EXPECT_OK("getsockname unnamed full capacity", get_name(service, fd, OutAddrMem, 106));
  CHECK(unnamed_name_matches(service.memory, OutAddrMem, service.memory.u32(LenMem)));
  CHECK(service.memory.all_equal(OutAddrMem + 16, 106 - 16, 0xEE));

  EXPECT_OK("getsockname unnamed zero capacity", get_name(service, fd, OutAddrMem, 0));
  CHECK(service.memory.u32(LenMem) == 16);
  CHECK(service.memory.all_equal(OutAddrMem, 256, 0xEE));

  EXPECT_OK("getsockname unnamed capacity 1", get_name(service, fd, OutAddrMem, 1));
  CHECK(service.memory.u32(LenMem) == 16);
  CHECK(service.memory.byte(OutAddrMem) == 16);
  CHECK(service.memory.all_equal(OutAddrMem + 1, 255, 0xEE));

  service.memory.fill(OutAddrMem, 106, 0xEE);
  EXPECT_ERR("getsockname null length pointer",
             service.call(B_getsockname, {fd_arg(fd), OutAddrMem, 0}), d::EFAULT_);
  CHECK(service.memory.all_equal(OutAddrMem, 106, 0xEE));

  service.memory.fill(OutAddrMem, 106, 0xEE);
  EXPECT_ERR("getsockname unmapped length pointer",
             service.call(B_getsockname, {fd_arg(fd), OutAddrMem, kUnmapped}),
             d::EFAULT_);
  CHECK(service.memory.all_equal(OutAddrMem, 106, 0xEE));

  service.memory.fill(OutAddrMem, 106, 0xEE);
  service.memory.put_u32(LenMem, 106);
  EXPECT_ERR("getsockname invalid descriptor",
             service.call(B_getsockname, {500, OutAddrMem, LenMem}), d::EBADF_);
  CHECK(service.memory.u32(LenMem) == 106);
  CHECK(service.memory.all_equal(OutAddrMem, 106, 0xEE));

  const UnixAddress bound_addr = unix_path("/getsockname.sock");
  put_unix(service.memory, AddrMem, bound_addr);
  const int bound =
      EXPECT_FD("bound getsockname socket", service.call(B_socket, {1, kSockDgram, 0}));
  if (bound < 0) return;
  EXPECT_OK("bind getsockname socket",
            service.call(B_bind, {fd_arg(bound), AddrMem, bound_addr.length}));
  EXPECT_OK("getsockname bound full capacity",
            get_name(service, bound, OutAddrMem, 106));
  CHECK(address_matches(service.memory, OutAddrMem, bound_addr));
  CHECK(service.memory.all_equal(OutAddrMem + bound_addr.length,
                                 106 - bound_addr.length, 0xEE));

  service.memory.fill(OutAddrMem, 256, 0xEE);
  service.memory.put_u32(LenMem, 6);
  EXPECT_OK("getsockname bound truncated",
            service.call(B_getsockname, {fd_arg(bound), OutAddrMem, LenMem}));
  CHECK(service.memory.u32(LenMem) == bound_addr.length);
  CHECK(bound_addr.length > 6);
  for (size_t i = 0; i < 6; ++i) {
    CHECK(service.memory.byte(OutAddrMem + i) == bound_addr.bytes[i]);
  }
  CHECK(service.memory.byte(OutAddrMem + 6) == 0xEE);

  service.memory.fill(OutAddrMem, 256, 0xEE);
  service.memory.put_u32(LenMem, 106);
  service.memory.set_prot(2, P::read);
  const auto fault = service.call(B_getsockname, {fd_arg(bound), OutAddrMem, LenMem});
  service.memory.set_prot(2, P::read | P::write);
  EXPECT_ERR("getsockname unreadable output range", fault, d::EFAULT_);
  CHECK(service.memory.u32(LenMem) == 106);
  CHECK(service.memory.all_equal(OutAddrMem, 256, 0xEE));

  EXPECT_OK("close getsockname stream", service.call(B_close, {fd_arg(fd)}));
  EXPECT_OK("close getsockname bound", service.call(B_close, {fd_arg(bound)}));
  EXPECT_ERR("getsockname closed descriptor",
             service.call(B_getsockname, {fd_arg(bound), OutAddrMem, LenMem}),
             d::EBADF_);
}

void close_and_ebadf() {
  Root root;
  Service service(root, true);
  CHECK(service.ready);
  if (!service.ready) return;

  const UnixAddress addr = unix_path("/closed.sock");
  put_unix(service.memory, AddrMem, addr);
  service.memory.put_bytes(DataMem, "test");

  const int fd = EXPECT_FD("closing socket", service.call(B_socket, {1, kSockDgram, 0}));
  if (fd < 0) return;
  EXPECT_OK("close live socket", service.call(B_close, {fd_arg(fd)}));
  EXPECT_ERR("double close live socket", service.call(B_close, {fd_arg(fd)}),
             d::EBADF_);
  EXPECT_ERR("close -1", service.call(B_close,
                                      {std::numeric_limits<uint64_t>::max()}),
             d::EBADF_);
  EXPECT_ERR("close INT32_MAX",
             service.call(B_close,
                          {static_cast<uint64_t>(std::numeric_limits<int32_t>::max())}),
             d::EBADF_);
  EXPECT_ERR("close 512 out of table", service.call(B_close, {512}), d::EBADF_);

  auto expect_bad = [&](int guest_fd) {
    EXPECT_ERR("bad fd bind",
               service.call(B_bind, {fd_arg(guest_fd), AddrMem, addr.length}),
               d::EBADF_);
    EXPECT_ERR("bad fd connect",
               service.call(B_connect, {fd_arg(guest_fd), AddrMem, addr.length}),
               d::EBADF_);
    EXPECT_ERR("bad fd listen", service.call(B_listen, {fd_arg(guest_fd), 1}),
               d::EBADF_);
    EXPECT_ERR("bad fd accept",
               service.call(B_accept, {fd_arg(guest_fd), OutAddrMem, LenMem}),
               d::EBADF_);
    EXPECT_ERR("bad fd sendto",
               service.call(B_sendto, {fd_arg(guest_fd), DataMem, 4, 0, 0, 0}),
               d::EBADF_);
    EXPECT_ERR("bad fd sendto with destination",
               service.call(B_sendto, {fd_arg(guest_fd), DataMem, 4, 0, AddrMem,
                                       addr.length}),
               d::EBADF_);
    EXPECT_ERR("bad fd recvfrom",
               service.call(B_recvfrom, {fd_arg(guest_fd), OutDataMem, 4, 0, 0, 0}),
               d::EBADF_);
    EXPECT_ERR("bad fd getsockname",
               service.call(B_getsockname, {fd_arg(guest_fd), OutAddrMem, LenMem}),
               d::EBADF_);
    EXPECT_ERR("bad fd shutdown",
               service.call(B_shutdown, {fd_arg(guest_fd), 0}), d::EBADF_);
  };
  service.memory.fill(OutAddrMem, 106, 0xEE);
  service.memory.put_u32(LenMem, 106);
  expect_bad(fd);
  CHECK(service.memory.u32(LenMem) == 106);
  CHECK(service.memory.all_equal(OutAddrMem, 106, 0xEE));
  expect_bad(500);

  EXPECT_OK("socketpair for endpoint close",
            service.call(B_socketpair, {1, kSockStream, 0, DataMem}));
  const int left = service.memory.i32(DataMem);
  const int right = service.memory.i32(DataMem + 4);
  CHECK(left >= 3 && right >= 3 && left != right);
  EXPECT_OK("close socketpair left endpoint", service.call(B_close, {fd_arg(left)}));
  EXPECT_ERR("socketpair send after endpoint close",
             service.call(B_sendto, {fd_arg(left), DataMem, 1, 0, 0, 0}),
             d::EBADF_);
  EXPECT_ERR("socketpair double close endpoint",
             service.call(B_close, {fd_arg(left)}), d::EBADF_);
  EXPECT_OK("close socketpair right endpoint", service.call(B_close, {fd_arg(right)}));
  EXPECT_ERR("socketpair recv after endpoint close",
             service.call(B_recvfrom, {fd_arg(right), OutDataMem, 4, 0, 0, 0}),
             d::EBADF_);

  const int cloexec_fd =
      EXPECT_FD("CLOEXEC socket for close_on_exec",
                service.call(B_socket, {1, kSockStream | kSockCloexec, 0}));
  service.memory.fill(DataMem, 8, 0);
  EXPECT_OK("CLOEXEC socketpair for close_on_exec",
            service.call(B_socketpair, {1, kSockDgram | kSockCloexec, 0, DataMem}));
  const int pair_left = service.memory.i32(DataMem);
  const int pair_right = service.memory.i32(DataMem + 4);
  CHECK(pair_left >= 3 && pair_right >= 3);
  const int plain =
      EXPECT_FD("plain socket for close_on_exec",
                service.call(B_socket, {1, kSockStream, 0}));
  service.core.close_on_exec();
  EXPECT_ERR("CLOEXEC socket closed after close_on_exec",
             service.call(B_getsockname, {fd_arg(cloexec_fd), OutAddrMem, LenMem}),
             d::EBADF_);
  EXPECT_ERR("CLOEXEC pair left closed after close_on_exec",
             service.call(B_getsockname, {fd_arg(pair_left), OutAddrMem, LenMem}),
             d::EBADF_);
  EXPECT_ERR("CLOEXEC pair right closed after close_on_exec",
             service.call(B_getsockname, {fd_arg(pair_right), OutAddrMem, LenMem}),
             d::EBADF_);
  EXPECT_OK("plain socket survives close_on_exec",
            get_name(service, plain, OutAddrMem, 106));
  CHECK(unnamed_name_matches(service.memory, OutAddrMem, service.memory.u32(LenMem)));
  EXPECT_OK("close plain socket after close_on_exec",
            service.call(B_close, {fd_arg(plain)}));
}

void invalid_addresses() {
  Root root;
  Service service(root, true);
  CHECK(service.ready);
  if (!service.ready) return;

  service.memory.fill(AddrMem, 256, 0);
  service.memory.put_bytes(DataMem, "a");
  const int fd =
      EXPECT_FD("invalid address test socket", service.call(B_socket, {1, kSockDgram, 0}));
  if (fd < 0) return;

  EXPECT_ERR("bind address length 0", service.call(B_bind, {fd_arg(fd), AddrMem, 0}),
             d::EINVAL_);
  EXPECT_ERR("bind address length 1", service.call(B_bind, {fd_arg(fd), AddrMem, 1}),
             d::EINVAL_);
  EXPECT_ERR("bind address length 256",
             service.call(B_bind, {fd_arg(fd), AddrMem, 256}), d::EINVAL_);
  EXPECT_ERR("connect address length 1",
             service.call(B_connect, {fd_arg(fd), AddrMem, 1}), d::EINVAL_);
  EXPECT_ERR("connect address length 256",
             service.call(B_connect, {fd_arg(fd), AddrMem, 256}), d::EINVAL_);

  for (std::string_view path : {std::string_view("/"), std::string_view("/.."),
                                std::string_view("/./x"), std::string_view("/a/../b"),
                                std::string_view("relative.sock")}) {
    const UnixAddress bad = unix_path(path);
    put_unix(service.memory, AddrMem, bad);
    EXPECT_ERR("bind invalid path", service.call(B_bind, {fd_arg(fd), AddrMem, bad.length}),
               d::EINVAL_);
    EXPECT_ERR("connect invalid path",
               service.call(B_connect, {fd_arg(fd), AddrMem, bad.length}), d::EINVAL_);
    EXPECT_ERR("sendto invalid path",
               service.call(B_sendto, {fd_arg(fd), DataMem, 1, 0, AddrMem, bad.length}),
               d::EINVAL_);
  }

  const UnixAddress missing = unix_path("/missing-socket.sock");
  put_unix(service.memory, AddrMem, missing);
  EXPECT_ERR("connect missing socket path",
             service.call(B_connect, {fd_arg(fd), AddrMem, missing.length}), d::ENOENT_);
  EXPECT_ERR("sendto missing socket path",
             service.call(B_sendto, {fd_arg(fd), DataMem, 1, 0, AddrMem,
                                     missing.length}),
             d::ENOENT_);
  EXPECT_OK("close invalid address socket", service.call(B_close, {fd_arg(fd)}));
}

void production_defects() {
  // 1. Darwin return values for an unsupported AF_UNIX socket type.
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      DEFECT_ERR("socket invalid type should return Darwin EPROTOTYPE",
                 service.call(B_socket, {1, 3, 0}), kDarwinEPROTOTYPE);
    }
  }

  // 2. Address range faults are reported as EINVAL by guest_unix_addr().
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      const int fd = EXPECT_FD("fault address socket",
                               service.call(B_socket, {1, kSockDgram, 0}));
      if (fd >= 0) {
        service.memory.put_bytes(DataMem, "dat");
        DEFECT_ERR("bind with unmapped sockaddr should return EFAULT",
                   service.call(B_bind, {fd_arg(fd), kUnmapped, 16}), d::EFAULT_);
        DEFECT_ERR("sendto with unmapped destination should return EFAULT",
                   service.call(B_sendto, {fd_arg(fd), DataMem, 3, 0, kUnmapped, 16}),
                   d::EFAULT_);
        const UnixAddress wrong_family = unix_path("/x.sock", true, 200);
        put_unix(service.memory, AddrMem, wrong_family);
        DEFECT_ERR("unsupported address family should return EAFNOSUPPORT",
                   service.call(B_bind, {fd_arg(fd), AddrMem, wrong_family.length}),
                   d::EAFNOSUPPORT_);
      }
    }
  }

  // 3. A read-only root rejects socket paths with EROFS in Vfs, but the
  //    dispatcher collapses it to EINVAL.
  {
    Root root;
    Service service(root, false);
    CHECK(service.ready);
    if (service.ready) {
      const UnixAddress path = unix_path("/readonly.sock");
      put_unix(service.memory, AddrMem, path);
      const int fd = EXPECT_FD("readonly root socket",
                               service.call(B_socket, {1, kSockDgram, 0}));
      if (fd >= 0) {
        DEFECT_ERR("bind on read-only root should return EROFS",
                   service.call(B_bind, {fd_arg(fd), AddrMem, path.length}), d::EROFS_);
      }
    }
  }

  // 4. getsockname on a regular file descriptor bypasses the socket check.
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      const std::string file = root.top + "/root/regular";
      const int host = ::open(file.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
      CHECK(host >= 0);
      if (host >= 0) ::close(host);
      service.memory.str(PathMem, "/regular");
      const int regular = EXPECT_FD("open regular file for getsockname defect",
                                    service.call(B_open, {PathMem, d::O_RDONLY_, 0}));
      if (regular >= 0) {
        service.memory.fill(OutAddrMem, 106, 0xEE);
        service.memory.put_u32(LenMem, 106);
        DEFECT_ERR("getsockname on regular file should return ENOTSOCK",
                   service.call(B_getsockname, {fd_arg(regular), OutAddrMem, LenMem}),
                   d::ENOTSOCK_);
        EXPECT_OK("close regular file", service.call(B_close, {fd_arg(regular)}));
      }
    }
  }

  // 5. Socket address bookkeeping is keyed by guest descriptor and never
  //    follows dup, close or slot reuse.
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      const UnixAddress path = unix_path("/dup.sock");
      put_unix(service.memory, AddrMem, path);
      const int fd = EXPECT_FD("dup bound socket",
                               service.call(B_socket, {1, kSockDgram, 0}));
      if (fd >= 0) {
        EXPECT_OK("bind socket for dup", service.call(B_bind, {fd_arg(fd), AddrMem, path.length}));
        const int dup = EXPECT_FD("dup bound socket",
                                  service.call(B_dup, {fd_arg(fd)}));
        if (dup >= 0) {
          service.memory.fill(OutAddrMem, 106, 0xEE);
          service.memory.put_u32(LenMem, 106);
          EXPECT_OK("getsockname duplicated bound socket",
                    service.call(B_getsockname, {fd_arg(dup), OutAddrMem, LenMem}));
          DEFECT("getsockname on dup should report bound address",
                 address_matches(service.memory, OutAddrMem, path));
          EXPECT_OK("close dup socket", service.call(B_close, {fd_arg(dup)}));
        }
        EXPECT_OK("close bound socket", service.call(B_close, {fd_arg(fd)}));
      }
    }
  }
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      const UnixAddress path = unix_path("/stale.sock");
      put_unix(service.memory, AddrMem, path);
      const auto first = service.call(B_socket, {1, kSockDgram, 0});
      const int fd = EXPECT_FD("stale bound socket", first);
      if (fd >= 0) {
        EXPECT_OK("bind stale socket", service.call(B_bind, {fd_arg(fd), AddrMem, path.length}));
        EXPECT_OK("close stale socket", service.call(B_close, {fd_arg(fd)}));
        const int reused = EXPECT_FD("reused socket", service.call(B_socket, {1, kSockDgram, 0}));
        if (reused >= 0) {
          CHECK(reused == fd);
          service.memory.fill(OutAddrMem, 106, 0xEE);
          service.memory.put_u32(LenMem, 106);
          EXPECT_OK("getsockname reused socket",
                    service.call(B_getsockname, {fd_arg(reused), OutAddrMem, LenMem}));
          DEFECT("getsockname on reused descriptor should be unnamed",
                 unnamed_name_matches(service.memory, OutAddrMem, service.memory.u32(LenMem)));
        }
      }
    }
  }

  // 6. Peer/source names are synthesized unnamed instead of reported.
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      const UnixAddress server_addr = unix_path("/peer-server.sock");
      const UnixAddress client_addr = unix_path("/peer-client.sock");
      put_unix(service.memory, AddrMem, server_addr);
      const int server = EXPECT_FD("peer server socket",
                                   service.call(B_socket, {1, kSockStream, 0}));
      if (server >= 0) {
        EXPECT_OK("bind peer server", service.call(B_bind, {fd_arg(server), AddrMem, server_addr.length}));
        EXPECT_OK("listen peer server", service.call(B_listen, {fd_arg(server), 1}));
        put_unix(service.memory, AddrMem, client_addr);
        const int client = EXPECT_FD("peer client socket",
                                     service.call(B_socket, {1, kSockStream, 0}));
        if (client >= 0) {
          EXPECT_OK("bind peer client", service.call(B_bind, {fd_arg(client), AddrMem, client_addr.length}));
          put_unix(service.memory, AddrMem, server_addr);
          EXPECT_OK("connect peer client", service.call(B_connect, {fd_arg(client), AddrMem, server_addr.length}));
          service.memory.fill(OutAddrMem, 106, 0xEE);
          service.memory.put_u32(LenMem, 106);
          const int accepted =
              EXPECT_FD("accept peer client",
                        service.call(B_accept, {fd_arg(server), OutAddrMem, LenMem}));
          if (accepted >= 0) {
            DEFECT("accept peer address should be bound client path",
                   address_matches(service.memory, OutAddrMem, client_addr));
            EXPECT_OK("close peer accepted", service.call(B_close, {fd_arg(accepted)}));
          }
          EXPECT_OK("close peer client", service.call(B_close, {fd_arg(client)}));
        }
        EXPECT_OK("close peer server", service.call(B_close, {fd_arg(server)}));
      }
    }
  }
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      const UnixAddress server_addr = unix_path("/src-server.sock");
      const UnixAddress client_addr = unix_path("/src-client.sock");
      put_unix(service.memory, AddrMem, server_addr);
      const int server = EXPECT_FD("source server socket",
                                   service.call(B_socket, {1, kSockDgram, 0}));
      if (server >= 0) {
        EXPECT_OK("bind source server", service.call(B_bind, {fd_arg(server), AddrMem, server_addr.length}));
        put_unix(service.memory, AddrMem, client_addr);
        const int client = EXPECT_FD("source client socket",
                                     service.call(B_socket, {1, kSockDgram, 0}));
        if (client >= 0) {
          EXPECT_OK("bind source client", service.call(B_bind, {fd_arg(client), AddrMem, client_addr.length}));
          put_unix(service.memory, AddrMem, server_addr);
          service.memory.put_bytes(DataMem, "src");
          EXPECT_V0("source send", service.call(B_sendto, {fd_arg(client), DataMem, 3, 0, AddrMem, server_addr.length}), 3);
          service.memory.fill(OutDataMem, 16, 0);
          service.memory.fill(OutAddrMem, 106, 0xEE);
          service.memory.put_u32(LenMem, 106);
          EXPECT_V0("source recv",
                    service.call(B_recvfrom, {fd_arg(server), OutDataMem, 16, 0, OutAddrMem, LenMem}), 3);
          DEFECT("recvfrom source address should be bound client path",
                 address_matches(service.memory, OutAddrMem, client_addr));
          EXPECT_OK("close source client", service.call(B_close, {fd_arg(client)}));
        }
        EXPECT_OK("close source server", service.call(B_close, {fd_arg(server)}));
      }
    }
  }
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      EXPECT_OK("socketpair sun_len setup",
                service.call(B_socketpair, {1, kSockDgram, 0, DataMem}));
      const int left = service.memory.i32(DataMem);
      const int right = service.memory.i32(DataMem + 4);
      service.memory.put_bytes(DataMem + 64, "ok");
      EXPECT_V0("sun_len send", service.call(B_sendto, {fd_arg(left), DataMem + 64, 2, 0, 0, 0}), 2);
      service.memory.fill(OutDataMem, 8, 0);
      service.memory.fill(OutAddrMem, 106, 0xEE);
      service.memory.put_u32(LenMem, 106);
      EXPECT_V0("sun_len recvfrom",
                service.call(B_recvfrom, {fd_arg(right), OutDataMem, 8, 0, OutAddrMem, LenMem}), 2);
      DEFECT("recvfrom unnamed source sockaddr sun_len should be 16 (XNU sun_noname)",
             unnamed_name_matches(service.memory, OutAddrMem,
                                  service.memory.u32(LenMem)));
      EXPECT_OK("close pair left", service.call(B_close, {fd_arg(left)}));
      EXPECT_OK("close pair right", service.call(B_close, {fd_arg(right)}));
    }
  }

  // 7. shutdown maps every unknown how value to SHUT_RDWR.
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      EXPECT_OK("shutdown pair setup",
                service.call(B_socketpair, {1, kSockStream, 0, DataMem}));
      const int left = service.memory.i32(DataMem);
      DEFECT_ERR("shutdown invalid how should return EINVAL",
                 service.call(B_shutdown, {fd_arg(left), 3}), d::EINVAL_);
    }
  }

  // 8. socketpair EFAULT leaks installed guest descriptors.
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      DEFECT_ERR("socketpair unmapped output should return EFAULT",
                 service.call(B_socketpair, {1, kSockDgram, 0, kUnmapped}), d::EFAULT_);
      const int next = static_cast<int>(service.call(B_socket, {1, kSockDgram, 0}).v0);
      DEFECT("socketpair EFAULT should not consume guest fd slots", next == 3);
    }
  }

  // 9. getsockname with null address but nonzero requested capacity.
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      const int fd = EXPECT_FD("null address getsockname socket",
                               service.call(B_socket, {1, kSockDgram, 0}));
      if (fd >= 0) {
        service.memory.put_u32(LenMem, 106);
        DEFECT_ERR("getsockname with null address and capacity 106 should return EFAULT",
                   service.call(B_getsockname, {fd_arg(fd), 0, LenMem}), d::EFAULT_);
      }
    }
  }

  // 10. Accept should inherit the listener's O_NONBLOCK on Darwin.
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      const UnixAddress addr = unix_path("/inherit.sock");
      put_unix(service.memory, AddrMem, addr);
      const int server = EXPECT_FD("inherit server socket",
                                   service.call(B_socket, {1, kSockStream | kSockNonblock, 0}));
      if (server >= 0) {
        EXPECT_OK("bind inherit server", service.call(B_bind, {fd_arg(server), AddrMem, addr.length}));
        EXPECT_OK("listen inherit server", service.call(B_listen, {fd_arg(server), 1}));
        const int client = EXPECT_FD("inherit client socket",
                                     service.call(B_socket, {1, kSockStream, 0}));
        if (client >= 0) {
          EXPECT_OK("connect inherit client", service.call(B_connect, {fd_arg(client), AddrMem, addr.length}));
          service.memory.put_u32(LenMem, 106);
          const int accepted = EXPECT_FD("accept inherit client",
                                         service.call(B_accept, {fd_arg(server), OutAddrMem, LenMem}));
          if (accepted >= 0) {
            const auto flags = service.call(B_fcntl, {fd_arg(accepted), 3, 0});
            DEFECT("accepted socket should inherit listener O_NONBLOCK",
                   flags.err == 0 && (flags.v0 & kHostNonblock) != 0);
            EXPECT_OK("close inherit accepted", service.call(B_close, {fd_arg(accepted)}));
          }
          EXPECT_OK("close inherit client", service.call(B_close, {fd_arg(client)}));
        }
        EXPECT_OK("close inherit server", service.call(B_close, {fd_arg(server)}));
      }
    }
  }

  // 11. Valid guest pathname near the 104-byte Darwin limit becomes longer
  //     than host sun_path after rooting and is rejected.
  {
    Root root;
    Service service(root, true);
    CHECK(service.ready);
    if (service.ready) {
      const std::string long_path = "/" + std::string(100, 'p');
      const UnixAddress path = unix_path(long_path);
      put_unix(service.memory, AddrMem, path);
      const int fd = EXPECT_FD("long path socket",
                               service.call(B_socket, {1, kSockDgram, 0}));
      if (fd >= 0) {
        DEFECT_ERR("valid 100-byte guest unix path should bind in writable root",
                   service.call(B_bind, {fd_arg(fd), AddrMem, path.length}), 0);
      }
    }
  }
}

using GroupFn = void (*)();
void run_group(const char* name, GroupFn fn) {
  const unsigned before_checks = g_checks;
  const unsigned before_failures = g_failures;
  fn();
  std::printf("%s %s (%u checks)\n", g_failures == before_failures ? "PASS" : "FAIL",
              name, g_checks - before_checks);
  std::fflush(stdout);
}

}  // namespace

int main() {
  run_group("socket_creation", socket_creation);
  run_group("socketpair_io", socketpair_io);
  run_group("stream_pathname", stream_pathname);
  run_group("rooted_listener", rooted_listener);
  run_group("datagram_pathname", datagram_pathname);
  run_group("getsockname_queries", getsockname_queries);
  run_group("close_and_ebadf", close_and_ebadf);
  run_group("invalid_addresses", invalid_addresses);
  run_group("production_defects", production_defects);
  std::printf("guest_service_socket_basic: %u/%u checks passed%s\n", g_checks - g_failures,
              g_checks, g_failures ? " (production defects listed above)" : "");
  return g_failures ? 1 : 0;
}
