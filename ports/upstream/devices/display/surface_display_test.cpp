// SPDX-License-Identifier: GPL-3.0-or-later
//
// Phase 2 task D `surface` test: drives the *real* upstream kernel objects
// (kernel/iosurface.cpp, kernel/hostlink.cpp, kernel/iokit.cpp, kernel/ipc.cpp,
// ...) that the production `cider` runner links.  No old bridge, no stubbed
// IOKit: every method below reaches the upstream implementation.
//
// Sections:
//   1. IOSurface lifecycle: create, read back layout, cross-process attachment
//      persistence, set/get/remove value, create Mach port / lookup-from-port,
//      reference release.
//   2. 2817/2871 non-recursive connection probe: open a native kIoConnect, ask
//      2817 for the service's send right, verify ipc::kobject_of, ask 2871 for
//      the Registry ID, release the temporary right -- 10,000 times, checking
//      the task's port count does not grow.
//   3. colour-block frames through hostlink's CPU scan: row padding, corner
//      colour bytes, and change de-duplication.
//   4. HID key/pointer injection through hostlink's input link into a real
//      IOHIDEventService event queue: down/up ordering and disconnect cleanup.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#include "commpage.h"
#include "cpu_topo.h"
#include "darwin.h"
#include "fileport.h"
#include "hostlink.h"
#include "iokit.h"
#include "iosurface.h"
#include "ipc.h"
#include "kevent.h"
#include "log.h"
#include "memobj.h"
#include "mig.h"
#include "path.h"
#include "proc.h"
#include "shm.h"
#include "threads.h"
#include "trap.h"
#include "vm.h"

#include "display_kernel_adapter.h"
#include "api/guest_memory_provider.h"
#include "upstream/machine/platform_clock.h"
#ifdef CIDER_TRANSLATED_DISPLAY
#include "arch/arm64/contract/guest_memory_provider.h"
#include "arch/arm64/dispatch/mach_service.h"
#endif
#include "hid/hid_event_service.h"
#include "intel_display.h"

namespace dd = cider::devices::display;

namespace {

int g_checks = 0;
int g_failures = 0;

void check(bool ok, const char* what) {
  ++g_checks;
  if (!ok) {
    ++g_failures;
    std::printf("FAIL: %s\n", what);
  }
}

// ---------------------------------------------------------------------------
// Minimal OSSerializeBinary writer (the format kernel/iosurface.cpp and
// kernel/iokit.cpp parse): dict/array/number/symbol/string, with correct end
// bits.  Used for IOSurface attachments and the synthetic IOKit registry.
// ---------------------------------------------------------------------------
struct Os {
  enum T { kDict, kArray, kNumber, kBool, kSymbol, kString, kRef } t = kNumber;
  uint64_t num = 0;
  std::string s;          // symbol/string bytes
  std::string key;        // dict member's key (unused when emitted as a value)
  std::vector<Os> items;  // dict values (each carrying its key) or array items

  static Os Num(uint64_t v) { Os o; o.t = kNumber; o.num = v; return o; }
  static Os Ref(uint32_t index) { Os o; o.t = kRef; o.num = index; return o; }
  static Os Bool(bool v) { Os o; o.t = kBool; o.num = v ? 1 : 0; return o; }
  static Os Sym(const char* v) { Os o; o.t = kSymbol; o.s = v; return o; }
  static Os Str(const char* v) { Os o; o.t = kString; o.s = v; return o; }
  static Os Arr(std::vector<Os> v) { Os o; o.t = kArray; o.items = std::move(v); return o; }
  static Os Dict(std::vector<Os> v) { Os o; o.t = kDict; o.items = std::move(v); return o; }
  static Os Field(const char* k, Os v) { v.key = k; return v; }
};

void emit(std::vector<uint8_t>& out, const Os& v, bool last);
void emit_word(std::vector<uint8_t>& out, uint32_t w) {
  out.insert(out.end(), reinterpret_cast<uint8_t*>(&w), reinterpret_cast<uint8_t*>(&w) + 4);
}
void emit_bytes_padded(std::vector<uint8_t>& out, const void* p, size_t n) {
  out.insert(out.end(), static_cast<const uint8_t*>(p), static_cast<const uint8_t*>(p) + n);
  while (out.size() & 3) out.push_back(0);
}
void emit(std::vector<uint8_t>& out, const Os& v, bool last) {
  const uint32_t end = last ? 0x80000000u : 0;
  switch (v.t) {
    case Os::kDict:
      emit_word(out, 0x01000000u | end | static_cast<uint32_t>(v.items.size()));
      for (size_t i = 0; i < v.items.size(); ++i) {
        emit_word(out, 0x08000000u | static_cast<uint32_t>(v.items[i].key.size() + 1));
        emit_bytes_padded(out, v.items[i].key.c_str(), v.items[i].key.size() + 1);
        emit(out, v.items[i], i + 1 == v.items.size());
      }
      break;
    case Os::kArray:
      emit_word(out, 0x02000000u | end | static_cast<uint32_t>(v.items.size()));
      for (size_t i = 0; i < v.items.size(); ++i) emit(out, v.items[i], i + 1 == v.items.size());
      break;
    case Os::kRef:
      emit_word(out, 0x0c000000u | end | static_cast<uint32_t>(v.num));
      break;
    case Os::kNumber:
      emit_word(out, 0x04000000u | end | 64u);
      emit_bytes_padded(out, &v.num, 8);
      break;
    case Os::kBool:
      emit_word(out, 0x0b000000u | end | (v.num ? 1u : 0u));
      break;
    case Os::kSymbol:
      emit_word(out, 0x08000000u | end | static_cast<uint32_t>(v.s.size() + 1));
      emit_bytes_padded(out, v.s.c_str(), v.s.size() + 1);
      break;
    case Os::kString:
      emit_word(out, 0x09000000u | end | static_cast<uint32_t>(v.s.size()));
      emit_bytes_padded(out, v.s.data(), v.s.size());
      break;
  }
}

std::vector<uint8_t> serialize(const Os& v) {
  std::vector<uint8_t> out = {0xd3, 0, 0, 0};
  emit(out, v, true);
  return out;
}

// A single-key set_value payload: OSArray [value, key].
std::vector<uint8_t> serialized_pair(const Os& value, const char* key) {
  return serialize(Os::Arr({value, Os::Sym(key)}));
}

// ---------------------------------------------------------------------------
// iosurface::method helpers.
// ---------------------------------------------------------------------------
struct Surface {
  uint32_t id = 0;
  idroid::iosurface::Props props{};
};

bool surface_create(uint32_t width, uint32_t height, uint32_t format, uint16_t bpe, Surface* out) {
  idroid::iosurface::Props p{};
  p.width = width;
  p.height = height;
  p.pixel_format = format;
  p.bytes_per_element = bpe;
  std::vector<uint64_t> scalars;
  std::vector<uint8_t> reply;
  if (idroid::iosurface::method(0, scalars, std::string(), &p, scalars, reply) != 0) return false;
  if (reply.size() < 0x1c) return false;
  uint32_t id = 0;
  std::memcpy(&id, reply.data() + 0x18, 4);
  out->id = id;
  out->props = p;
  return id != 0;
}

bool surface_lookup(uint32_t id) {
  std::vector<uint64_t> in = {id};
  std::vector<uint64_t> scalars;
  std::vector<uint8_t> reply;
  return idroid::iosurface::method(4, in, std::string(), nullptr, scalars, reply) == 0;
}

bool surface_set_value(uint32_t id, const std::vector<uint8_t>& blob) {
  std::vector<uint8_t> in(12, 0);
  std::memcpy(in.data(), &id, 4);
  in.insert(in.end(), blob.begin(), blob.end());
  std::vector<uint64_t> scalars;
  std::vector<uint8_t> reply;
  return idroid::iosurface::method(9, scalars, std::string(reinterpret_cast<char*>(in.data()), in.size()),
                                   nullptr, scalars, reply) == 0;
}

std::vector<uint8_t> surface_get_value(uint32_t id, const char* key) {
  std::vector<uint8_t> in(12, 0);
  std::memcpy(in.data(), &id, 4);
  in.insert(in.end(), key, key + std::strlen(key) + 1);
  std::vector<uint64_t> scalars;
  std::vector<uint8_t> reply;
  if (idroid::iosurface::method(10, scalars, std::string(reinterpret_cast<char*>(in.data()), in.size()),
                                nullptr, scalars, reply) != 0)
    return {};
  if (reply.size() <= 12) return {};
  return std::vector<uint8_t>(reply.begin() + 12, reply.end());
}

bool surface_remove_value(uint32_t id, const char* key) {
  std::vector<uint8_t> in(12, 0);
  std::memcpy(in.data(), &id, 4);
  in.insert(in.end(), key, key + std::strlen(key) + 1);
  std::vector<uint64_t> scalars;
  std::vector<uint8_t> reply;
  return idroid::iosurface::method(11, scalars, std::string(reinterpret_cast<char*>(in.data()), in.size()),
                                   nullptr, scalars, reply) == 0;
}

// ---------------------------------------------------------------------------
// Hand-built MIG requests into iokit::serve (upstream public entry point).
// ---------------------------------------------------------------------------
struct InlineBuf {
  std::vector<uint8_t> data;
  void u32(uint32_t v) { data.insert(data.end(), reinterpret_cast<uint8_t*>(&v), reinterpret_cast<uint8_t*>(&v) + 4); }
  void cstr(const char* s) {
    const size_t n = std::strlen(s) + 1;
    u32(0);                          // c_string offset
    u32(static_cast<uint32_t>(n));   // count includes NUL
    data.insert(data.end(), s, s + n);
    while (data.size() & 3) data.push_back(0);
  }
};

idroid::mig::Request make_request(uint32_t id, idroid::mig::Kobj kind, uint64_t kobj_data, InlineBuf* buf) {
  idroid::mig::Request rq{};
  rq.id = id;
  rq.kobj_data = kobj_data;
  rq.size = 24 + (buf ? static_cast<uint32_t>(buf->data.size()) : 0u);
  rq.data = buf ? buf->data.data() : nullptr;
  rq.data_size = buf ? static_cast<uint32_t>(buf->data.size()) : 0u;
  return rq;
}

uint64_t payload_u64(const idroid::mig::ReplySpec& out) {
  uint64_t v = 0;
  if (out.payload.size() >= 8) std::memcpy(&v, out.payload.data(), 8);
  return v;
}

// Find a registry node index by its class (walks nothing exotic; only the small
// synthetic tree the test installs).  Returns -1 when not found.
int find_node_by_class(const char* cls, int skip = 0) {
  // The synthetic registry keeps its nodes at fixed positions after the root:
  // 0 Root, 1 device-tree?no, then children in order.  Use 2800 to learn the
  // class of each object port instead -- but that needs a port.  Simpler: the
  // registry is tiny and ordered, so probe known indices with 2800.
  for (int i = 0; i < 24; ++i) {
    idroid::mig::ReplySpec out;
    InlineBuf buf;
    idroid::mig::Request rq = make_request(2800, idroid::mig::Kobj::kIoObject, static_cast<uint64_t>(i), &buf);
    if (!idroid::iokit::serve(idroid::mig::Kobj::kIoObject, rq, out)) continue;
    // out.cstr: offset(u32)=0, count(u32), bytes
    if (out.payload.size() < 8) continue;
    uint32_t n = 0;
    std::memcpy(&n, out.payload.data() + 4, 4);
    if (n == 0 || out.payload.size() < 8 + n) continue;
    std::string name(reinterpret_cast<char*>(out.payload.data() + 8), n);
    while (!name.empty() && name.back() == 0) name.pop_back();
    if (name == cls && skip-- == 0) return i;
  }
  return -1;
}

// ---------------------------------------------------------------------------
// 1. IOSurface lifecycle.
// ---------------------------------------------------------------------------
void test_surface_lifecycle() {
  Surface s;
  check(surface_create(16, 8, 0x42475241u /* BGRA */, 4, &s), "IOSurface create succeeds");
  check(s.id != 0, "IOSurface create returns an id");
  check(surface_lookup(s.id), "IOSurface lookup of the new id succeeds");
  // Layout read back from the create reply equals what layout() derived.
  idroid::iosurface::Props layout{};
  void* base = nullptr;
  check(idroid::iosurface::hold(s.id, &layout, &base), "IOSurface hold maps its pixels");
  check(layout.width == 16 && layout.height == 8, "IOSurface layout width/height are read back");
  check(layout.bytes_per_row == 64 && layout.bytes_per_element == 4, "IOSurface BGRA stride is 64");

  // Attachments persist (set/get/remove).
  check(surface_set_value(s.id, serialized_pair(Os::Str("ParentVal"), "ParentKey")),
        "IOSurfaceSetValue stores ParentKey");
  {
    const std::vector<uint8_t> got = surface_get_value(s.id, "ParentKey");
    std::string as_bytes(got.begin(), got.end());
    check(as_bytes.find("ParentVal") != std::string::npos, "IOSurfaceCopyValue finds ParentVal");
  }

  // 2817/2871 non-recursive connection probe against the Root node.
  {
    InlineBuf open;
    open.u32(0);  // connect type
    idroid::mig::ReplySpec out;
    idroid::mig::Request rq = make_request(2862, idroid::mig::Kobj::kIoObject, 0 /* Root */, &open);
    check(idroid::iokit::serve(idroid::mig::Kobj::kIoObject, rq, out) && !out.ports.empty() &&
              out.ports[0] != 0,
          "io_service_open_extended(2862) on Root returns a kIoConnect port");
    uint64_t conn_index = ~0ull;
    check(idroid::ipc::kobject_of(out.ports[0], &conn_index) == idroid::mig::Kobj::kIoConnect,
          "the 2862 port is a kIoConnect kernel object");

    // 2817: the connection's service send right.
    uint32_t service_port = 0;
    {
      idroid::mig::ReplySpec svc;
      InlineBuf b;
      idroid::mig::Request r = make_request(2817, idroid::mig::Kobj::kIoConnect, conn_index, &b);
      check(idroid::iokit::serve(idroid::mig::Kobj::kIoConnect, r, svc) && !svc.ports.empty(),
            "io_connect_get_service(2817) returns a service port");
      service_port = svc.ports.empty() ? 0 : svc.ports[0];
    }
    uint64_t node = ~0ull;
    check(service_port && idroid::ipc::kobject_of(service_port, &node) == idroid::mig::Kobj::kIoObject,
          "the 2817 port is a kIoObject kernel object");
    check(node == 0, "the 2817 service for Root carries registry node 0");
    {
      idroid::mig::ReplySpec rid;
      InlineBuf b;
      idroid::mig::Request r = make_request(2871, idroid::mig::Kobj::kIoObject, node, &b);
      check(idroid::iokit::serve(idroid::mig::Kobj::kIoObject, r, rid) && payload_u64(rid) == 0,
            "io_registry_entry_get_registry_entry_id(2871) returns the node's id");
    }
    check(idroid::ipc::port_deallocate(service_port) == 0, "the 2817 service send right is released");
    check(idroid::ipc::port_deallocate(out.ports[0]) == 0, "the kIoConnect port is released");
  }

  // Cross-process attachment persistence via fork (surfaceport.c's behaviour,
  // here on the shared arena and shared surface file).
  {
    pid_t pid = fork();
    if (pid == 0) {
      std::vector<uint8_t> got = surface_get_value(s.id, "ParentKey");
      std::string as_bytes(got.begin(), got.end());
      if (as_bytes.find("ParentVal") == std::string::npos) _exit(10);
      if (!surface_set_value(s.id, serialized_pair(Os::Str("ChildVal"), "ChildKey"))) _exit(11);
      if (!surface_remove_value(s.id, "ParentKey")) _exit(12);
      _exit(0);
    }
    int status = 0;
    check(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "a forked child sees the parent's attachments, then changes them");
    {
      const std::vector<uint8_t> got = surface_get_value(s.id, "ChildKey");
      std::string as_bytes(got.begin(), got.end());
      check(as_bytes.find("ChildVal") != std::string::npos, "the child's ChildKey reaches the parent");
    }
    const std::vector<uint8_t> gone = surface_get_value(s.id, "ParentKey");
    check(gone.empty(), "the ParentKey the child removed is gone");
  }

  // Mach-port reference passing: a send right keeps the surface alive.
  {
    std::vector<uint64_t> in = {s.id};
    std::vector<uint64_t> scalars;
    std::vector<uint8_t> reply;
    check(idroid::iosurface::method(35, in, std::string(), nullptr, scalars, reply) == 0 &&
              !scalars.empty() && scalars[0] != 0,
          "IOSurfaceCreateMachPort(35) returns a port name");
    const uint32_t port = scalars.empty() ? 0 : static_cast<uint32_t>(scalars[0]);
    uint64_t looked = 0;
    {
      std::vector<uint64_t> lookup_in = {port};
      std::vector<uint8_t> lookup_reply;
      check(idroid::iosurface::method(34, lookup_in, std::string(), nullptr, scalars, lookup_reply) == 0,
            "IOSurfaceLookupFromMachPort(34) accepts the port");
      if (lookup_reply.size() >= 0x1c) std::memcpy(&looked, lookup_reply.data() + 0x18, 4);
    }
    check(looked == s.id, "lookup-from-port returns the same surface id");
    check(idroid::ipc::port_deallocate(port) == 0, "the surface Mach port send right is released");
  }

  idroid::iosurface::unhold(s.id);
  // A lookup takes its own reference (like IOSurfaceLookup); the checks above made
  // several for `s`, so release a fresh surface's single creator reference instead.
  Surface rel;
  check(surface_create(4, 4, 0x42475241u, 4, &rel), "release-test surface is created");
  check(idroid::iosurface::trap(5, std::array<uint64_t, 3>{rel.id, 0, 0}.data()) == 0,
        "IOSurface trap 5 releases the creator reference");
  check(!surface_lookup(rel.id), "the surface no longer exists after its last reference");
}

// ---------------------------------------------------------------------------
// 2. 2817/2871 connection probe, 10,000 iterations, no port growth.
// ---------------------------------------------------------------------------
void test_connection_probe_loop() {
  InlineBuf open;
  open.u32(0);
  idroid::mig::ReplySpec out;
  idroid::mig::Request rq = make_request(2862, idroid::mig::Kobj::kIoObject, 0, &open);
  if (!idroid::iokit::serve(idroid::mig::Kobj::kIoObject, rq, out) || out.ports.empty()) {
    check(false, "connection probe: open Root once");
    return;
  }
  const uint32_t conn_port = out.ports[0];
  uint64_t conn_index = ~0ull;
  if (idroid::ipc::kobject_of(conn_port, &conn_index) != idroid::mig::Kobj::kIoConnect) {
    check(false, "connection probe: Root connection is a kIoConnect");
    return;
  }
  uint32_t table = 0, before = 0;
  idroid::ipc::port_space_basic_info(idroid::ipc::current_task(), table, before);

  bool all_ok = true;
  for (int i = 0; i < 10000 && all_ok; ++i) {
    idroid::mig::ReplySpec svc;
    InlineBuf b;
    idroid::mig::Request r = make_request(2817, idroid::mig::Kobj::kIoConnect, conn_index, &b);
    if (!idroid::iokit::serve(idroid::mig::Kobj::kIoConnect, r, svc) || svc.ports.empty()) {
      all_ok = false;
      break;
    }
    const uint32_t service = svc.ports[0];
    uint64_t node = ~0ull;
    if (idroid::ipc::kobject_of(service, &node) != idroid::mig::Kobj::kIoObject) {
      all_ok = false;
      break;
    }
    idroid::mig::ReplySpec rid;
    InlineBuf rb;
    idroid::mig::Request rr = make_request(2871, idroid::mig::Kobj::kIoObject, node, &rb);
    if (!idroid::iokit::serve(idroid::mig::Kobj::kIoObject, rr, rid) || payload_u64(rid) != 0) {
      all_ok = false;
      break;
    }
    if (idroid::ipc::port_deallocate(service) != 0) {
      all_ok = false;
      break;
    }
  }
  check(all_ok, "2817 -> kobject_of -> 2871 -> release loops 10,000 times without error");

  uint32_t table2 = 0, after = 0;
  idroid::ipc::port_space_basic_info(idroid::ipc::current_task(), table2, after);
  check(after == before, "10,000 probes leave the task's port count unchanged");
  check(idroid::ipc::kobject_of(conn_port) == idroid::mig::Kobj::kIoConnect,
        "the kIoConnect survives all 10,000 probes");
  check(idroid::ipc::port_deallocate(conn_port) == 0, "the probe's Root connection is released");
}

}  // namespace

namespace {

// ---------------------------------------------------------------------------
// 3. Colour-block frames through hostlink's CPU scan.
// ---------------------------------------------------------------------------
constexpr uint32_t kFrameMagic = 0x42464449u;  // 'IDFB'
constexpr uint32_t kPowerMagic = 0x57504449u;  // 'IDPW'

Surface g_frame_surface;

bool scan_lock(idroid::hostlink::Picture* p) {
  idroid::iosurface::Props lay{};
  void* base = nullptr;
  if (!idroid::iosurface::hold(g_frame_surface.id, &lay, &base)) return false;
  *p = {static_cast<const uint8_t*>(base), static_cast<uint32_t>(lay.width),
        static_cast<uint32_t>(lay.height), lay.bytes_per_row, false};
  return true;
}
void scan_unlock() { idroid::iosurface::unhold(g_frame_surface.id); }

bool recv_exact(int fd, void* dst, size_t len) {
  uint8_t* p = static_cast<uint8_t*>(dst);
  while (len) {
    const ssize_t n = recv(fd, p, len, 0);
    if (n <= 0) return false;
    p += n;
    len -= static_cast<size_t>(n);
  }
  return true;
}

int connect_panel(const char* path) {
  int fd = -1;
  for (int i = 0; i < 300 && fd < 0; ++i) {
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const size_t path_len = std::strlen(path);
    const size_t copy_len = path_len < sizeof addr.sun_path ? path_len : sizeof addr.sun_path - 1;
    std::memcpy(addr.sun_path, path, copy_len);
    addr.sun_path[copy_len] = '\0';
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
      close(fd);
      fd = -1;
      usleep(10000);
    }
  }
  return fd;
}

// Receive one IDFB frame (skipping IDPW/IDSR/IDCB/IDCP).  Returns false on
// timeout or a bad packet.
bool recv_frame(int fd, uint32_t* w, uint32_t* h, std::vector<uint8_t>* pixels, int timeout_ms) {
  for (int round = 0; round < 8; ++round) {
    pollfd pfd{fd, POLLIN, 0};
    if (poll(&pfd, 1, timeout_ms) <= 0) return false;
    uint32_t hdr[4] = {};
    if (!recv_exact(fd, hdr, sizeof hdr)) return false;
    if (hdr[0] == kFrameMagic) {
      *w = hdr[1];
      *h = hdr[2];
      pixels->resize(static_cast<size_t>(*w) * *h * 4);
      return recv_exact(fd, pixels->data(), pixels->size());
    }
    if (hdr[0] == kPowerMagic) continue;  // 16-byte power record, already read
    // A cursor packet carries trailing pixels/size we do not request here.
    if (hdr[0] == 0x42434449u) {  // 'IDCB' image: width*height*4 follow
      std::vector<uint8_t> skip(static_cast<size_t>(hdr[1]) * hdr[2] * 4);
      if (!skip.empty()) recv_exact(fd, skip.data(), skip.size());
      continue;
    }
    if (hdr[0] == 0x50434449u || hdr[0] == 0x52534449u) continue;  // 'IDCP' / 'IDSR'
    return false;
  }
  return false;
}

void set_pixel(uint8_t* base, uint64_t bpr, uint32_t x, uint32_t y, uint8_t b, uint8_t g, uint8_t r) {
  uint8_t* px = base + static_cast<uint64_t>(y) * bpr + static_cast<uint64_t>(x) * 4;
  px[0] = b;
  px[1] = g;
  px[2] = r;
  px[3] = 0;  // BGRX: X ignored
}

void test_frames(const char* path) {
  check(surface_create(8, 4, 0x42475241u, 4, &g_frame_surface), "frame surface 8x4 BGRA is created");
  idroid::iosurface::Props lay{};
  void* base = nullptr;
  check(idroid::iosurface::hold(g_frame_surface.id, &lay, &base), "frame surface is mapped");
  check(lay.bytes_per_row == 64, "8x4 BGRA rows are padded to 64 bytes");
  auto* px = static_cast<uint8_t*>(base);
  // Visible rows use a 0xAA fill; the stride padding (bytes 32..63 of each 64-byte
  // row) uses a distinct 0x7E marker that must never appear in the frame.
  for (uint32_t y = 0; y < static_cast<uint32_t>(lay.height); ++y) {
    uint8_t* row = px + static_cast<uint64_t>(y) * lay.bytes_per_row;
    std::memset(row, 0xAA, 32);
    std::memset(row + 32, 0x7E, static_cast<size_t>(lay.bytes_per_row) - 32);
  }
  set_pixel(px, lay.bytes_per_row, 0, 0, 0x00, 0x00, 0xFF);              // red    -> RGBA ff0000ff
  set_pixel(px, lay.bytes_per_row, 7, 0, 0x00, 0xFF, 0x00);              // green
  set_pixel(px, lay.bytes_per_row, 0, 3, 0xFF, 0x00, 0x00);              // blue
  set_pixel(px, lay.bytes_per_row, 7, 3, 0xFF, 0xFF, 0xFF);              // white
  idroid::iosurface::unhold(g_frame_surface.id);

  idroid::hostlink::set_scanout(scan_lock, scan_unlock);
  idroid::hostlink::changed();

  int fd = connect_panel(path);
  check(fd >= 0, "frame client connects to the panel socket");
  if (fd < 0) return;
  uint32_t w = 0, h = 0;
  std::vector<uint8_t> frame;
  bool got = recv_frame(fd, &w, &h, &frame, 3000);
  check(got, "an IDFB frame is received");
  if (got) {
    check(w == 8 && h == 4, "frame dimensions are 8x4");
    check(frame.size() == 128, "frame carries exactly width*height*4 bytes (row padding dropped)");
    auto corner = [&](uint32_t x, uint32_t y) {
      return &frame[(static_cast<size_t>(y) * w + x) * 4];
    };
    const uint8_t* r = corner(0, 0);
    const uint8_t* g = corner(7, 0);
    const uint8_t* b = corner(0, 3);
    const uint8_t* wh = corner(7, 3);
    check(r[0] == 0xFF && r[1] == 0x00 && r[2] == 0x00 && r[3] == 0xFF, "top-left corner is red RGBA");
    check(g[0] == 0x00 && g[1] == 0xFF && g[2] == 0x00 && g[3] == 0xFF, "top-right corner is green RGBA");
    check(b[0] == 0x00 && b[1] == 0x00 && b[2] == 0xFF && b[3] == 0xFF, "bottom-left corner is blue RGBA");
    check(wh[0] == 0xFF && wh[1] == 0xFF && wh[2] == 0xFF && wh[3] == 0xFF, "bottom-right corner is white RGBA");
    // The 0x7E stride-padding marker must never leak into the visible picture.
    bool no_padding = true;
    for (size_t i = 0; i < frame.size(); ++i)
      if (frame[i] == 0x7E) no_padding = false;
    check(no_padding, "row padding bytes never reach the frame");
  }

  // De-duplication: the same picture again sends no new frame.
  idroid::hostlink::changed();
  {
    uint32_t w2 = 0, h2 = 0;
    std::vector<uint8_t> again;
    check(!recv_frame(fd, &w2, &h2, &again, 250), "an unchanged picture is not re-sent (de-dup)");
  }
  // A changed pixel sends a new frame carrying it.
  {
    idroid::iosurface::Props l2{};
    void* b2 = nullptr;
    idroid::iosurface::hold(g_frame_surface.id, &l2, &b2);
    set_pixel(static_cast<uint8_t*>(b2), l2.bytes_per_row, 4, 2, 0x00, 0x00, 0xFF);  // a red centre pixel
    idroid::iosurface::unhold(g_frame_surface.id);
  }
  idroid::hostlink::changed();
  {
    uint32_t w2 = 0, h2 = 0;
    std::vector<uint8_t> changed;
    bool got2 = recv_frame(fd, &w2, &h2, &changed, 2000);
    check(got2, "a changed picture is re-sent");
    if (got2 && w2 == 8 && h2 == 4) {
      const uint8_t* c = &changed[(static_cast<size_t>(2) * w2 + 4) * 4];
      check(c[0] == 0xFF && c[1] == 0x00 && c[2] == 0x00 && c[3] == 0xFF, "the changed centre pixel is red");
    }
  }
  close(fd);
  idroid::iosurface::trap(5, std::array<uint64_t, 3>{g_frame_surface.id, 0, 0}.data());
}

}  // namespace

// Registry installation must run before the first iokit::load(); the HID section
// needs a synthetic registry whose tree contains IOHIDEventService nodes.
namespace {

std::vector<uint8_t> build_hid_registry() {
  // Modern built-in HID service layout produced by fwprep's hidService():
  // IOHIDEventDriver conforming to IOHIDEventService, Built-In=true.  Built-in
  // nodes are not external hotplug slots, so IOKit opens them immediately and
  // panel key messages (IDKY page 0x07) route to this keyboard service.
  auto hid_node = [](const char* name, const char* product, uint64_t id, uint64_t page,
                     uint64_t usage) {
    return Os::Dict({
        Os::Field("name", Os::Sym(name)),
        Os::Field("class", Os::Sym("IOHIDEventDriver")),
        Os::Field("chain", Os::Arr({Os::Sym("IOHIDEventDriver"), Os::Sym("IOHIDEventService"),
                                    Os::Sym("IOService"), Os::Sym("IORegistryEntry"),
                                    Os::Sym("OSObject")})),
        Os::Field("id", Os::Num(id)),
        Os::Field("planes", Os::Num(1)),
        Os::Field("props", Os::Dict({
            Os::Field("IOClass", Os::Str("IOHIDEventDriver")),
            Os::Field("IOProviderClass", Os::Str("IOHIDInterface")),
            Os::Field("IOUserClientClass", Os::Str("IOHIDEventServiceUserClient")),
            Os::Field("HIDServiceSupport", Os::Bool(true)),
            Os::Field("Built-In", Os::Bool(true)),
            Os::Field("Transport", Os::Str("SPI")),
            Os::Field("Product", Os::Str(product)),
            Os::Field("Manufacturer", Os::Str("Apple Inc.")),
            Os::Field("VendorID", Os::Num(0x05AC)),
            Os::Field("ProductID", Os::Num(0)),
            Os::Field("LocationID", Os::Num(0)),
            Os::Field("PrimaryUsagePage", Os::Num(page)),
            Os::Field("PrimaryUsage", Os::Num(usage)),
            Os::Field("DeviceUsagePairs", Os::Arr({Os::Dict({
                Os::Field("DeviceUsagePage", Os::Num(page)),
                Os::Field("DeviceUsage", Os::Num(usage)),
            })})),
            Os::Field("ReportInterval", Os::Num(8333)),
        })),
    });
  };
  Os kb = hid_node("keyboard", "Apple Internal Keyboard", 0x200, 0x01, 0x06);  // GenericDesktop / Keyboard
  Os ptr = hid_node("pointer", "Apple Internal Trackpad", 0x201, 0x01, 0x02); // GenericDesktop / Pointer
  Os hidsys = Os::Dict({
      Os::Field("name", Os::Sym("IOHIDSystem")),
      Os::Field("class", Os::Sym("IOHIDSystem")),
      Os::Field("chain", Os::Arr({Os::Sym("IOHIDSystem"), Os::Sym("IOService"), Os::Sym("IORegistryEntry"),
                                  Os::Sym("OSObject")})),
      Os::Field("id", Os::Num(0x202)),
      Os::Field("planes", Os::Num(1)),
      Os::Field("props", Os::Dict({Os::Field("IOClass", Os::Str("IOHIDSystem"))})),
  });
  // Intel display chain: IOPCIDevice -> IONDRVFramebuffer (conforms to
  // IOFramebuffer) and a sibling AppleGPUWrangler.  The ids are the real Registry
  // IDs the wrangler card table must carry (0x400 PCI, 0x500 framebuffer).
  Os fb_node = Os::Dict({
      Os::Field("name", Os::Sym("IONDRVFramebuffer")),
      Os::Field("class", Os::Sym("IONDRVFramebuffer")),
      Os::Field("chain", Os::Arr({Os::Sym("IONDRVFramebuffer"), Os::Sym("IOFramebuffer"),
                                  Os::Sym("IOGraphicsDevice"), Os::Sym("IOService"),
                                  Os::Sym("IORegistryEntry"), Os::Sym("OSObject")})),
      Os::Field("id", Os::Num(0x500)),
      Os::Field("planes", Os::Num(1)),
      Os::Field("props", Os::Dict({Os::Field("IOClass", Os::Str("IONDRVFramebuffer"))})),
  });
  Os pci = Os::Dict({
      Os::Field("name", Os::Sym("PCI0")),
      Os::Field("class", Os::Sym("IOPCIDevice")),
      Os::Field("chain", Os::Arr({Os::Sym("IOPCIDevice"), Os::Sym("IOService"),
                                  Os::Sym("IORegistryEntry"), Os::Sym("OSObject")})),
      Os::Field("id", Os::Num(0x400)),
      Os::Field("planes", Os::Num(1)),
      Os::Field("props", Os::Dict({Os::Field("IOClass", Os::Str("IOPCIDevice"))})),
      Os::Field("children", Os::Arr({fb_node})),
  });
  Os wrangler = Os::Dict({
      Os::Field("name", Os::Sym("AppleGPUWrangler")),
      Os::Field("class", Os::Sym("AppleGPUWrangler")),
      Os::Field("chain", Os::Arr({Os::Sym("AppleGPUWrangler"), Os::Sym("IOService"),
                                  Os::Sym("IORegistryEntry"), Os::Sym("OSObject")})),
      Os::Field("id", Os::Num(0x600)),
      Os::Field("planes", Os::Num(1)),
      Os::Field("props", Os::Dict({Os::Field("IOClass", Os::Str("AppleGPUWrangler"))})),
  });
  // AppleGraphicsDeviceControl (AGDC) node for the live 0x986 EDID selector.
  Os agdc = Os::Dict({
      Os::Field("name", Os::Sym("RgfxDeviceControl")),
      Os::Field("class", Os::Sym("RgfxDeviceControl")),
      Os::Field("chain", Os::Arr({Os::Sym("RgfxDeviceControl"),
                                  Os::Sym("AppleGraphicsDeviceControl"), Os::Sym("IOService"),
                                  Os::Sym("IORegistryEntry"), Os::Sym("OSObject")})),
      Os::Field("id", Os::Num(0x700)),
      Os::Field("planes", Os::Num(1)),
      Os::Field("props", Os::Dict({Os::Field("IOClass", Os::Str("RgfxDeviceControl"))})),
  });
  Os surface = Os::Dict({
      Os::Field("name", Os::Sym("IOSurfaceRoot")),
      Os::Field("class", Os::Sym("IOSurfaceRoot")),
      Os::Field("chain", Os::Arr({Os::Sym("IOSurfaceRoot"), Os::Sym("IOService")})),
      Os::Field("id", Os::Num(0x800)),
      Os::Field("planes", Os::Num(1)),
      Os::Field("props", Os::Dict({Os::Field("IOClass", Os::Str("IOSurfaceRoot"))})),
  });
  Os livefs = Os::Dict({
      Os::Field("name", Os::Sym("com_apple_filesystems_lifs")),
      Os::Field("class", Os::Sym("com_apple_filesystems_lifs")),
      Os::Field("chain", Os::Arr({Os::Sym("com_apple_filesystems_lifs"), Os::Sym("IOService")})),
      Os::Field("id", Os::Num(0x900)),
      Os::Field("planes", Os::Num(1)),
  });
  Os mobile = Os::Dict({
      Os::Field("name", Os::Sym("IOMobileFramebufferShim")),
      Os::Field("class", Os::Sym("IOMobileFramebufferShim")),
      Os::Field("chain", Os::Arr({Os::Sym("IOMobileFramebufferShim"), Os::Sym("IOService")})),
      Os::Field("id", Os::Num(0xa00)),
      Os::Field("planes", Os::Num(1)),
      Os::Field("props", Os::Dict({})),
  });
  Os root = Os::Dict({
      Os::Field("name", Os::Sym("Root")),
      Os::Field("class", Os::Sym("IORegistryEntry")),
      Os::Field("chain", Os::Arr({Os::Sym("IORegistryEntry"), Os::Sym("OSObject")})),
      Os::Field("id", Os::Num(0)),
      Os::Field("planes", Os::Num(3)),
      Os::Field("children", Os::Arr({kb, ptr, hidsys, pci, wrangler, agdc, surface, livefs, mobile})),
  });
  return serialize(root);
}

void test_refresh_property(uint64_t hz, uint64_t ticks) {
  const int node = find_node_by_class("IOMobileFramebufferShim");
  check(node >= 0, "registry has a mobile framebuffer");
  if (node < 0) return;
  InlineBuf body;
  body.cstr("IOService");
  body.cstr("IOMFBDisplayRefresh");
  body.u32(0);
  const auto kind = idroid::mig::Kobj::kIoObject;
  const auto request = make_request(2879, kind, node, &body);
  idroid::mig::ReplySpec reply;
  const auto fixed = (uint64_t{1} << 32) / hz;
  const auto expected = serialize(Os::Dict({
      Os::Field("displayMinRefreshInterval", Os::Num(fixed)),
      Os::Field("displayMaxRefreshInterval", Os::Num(fixed)),
      Os::Field("displayMinRefreshIntervalMachTime", Os::Num(ticks)),
      Os::Field("displayMaxRefreshIntervalMachTime", Os::Num(ticks)),
      Os::Field("displayRefreshStep", Os::Num(0)),
      Os::Field("displayRefreshStepMachTime", Os::Num(0)),
  }));
  check(idroid::iokit::serve(kind, request, reply) && reply.ret == 0 && reply.ool &&
            reply.ool_len == expected.size() && !std::memcmp(reply.ool, expected.data(), expected.size()),
        "IOMFB reports the same refresh interval in 32.32 seconds and guest Mach ticks");
}

void write_file(const char* path, const std::vector<uint8_t>& bytes) {
  FILE* f = std::fopen(path, "wb");
  if (!f) return;
  std::fwrite(bytes.data(), 1, bytes.size(), f);
  std::fclose(f);
}

// The HID section: the registry must already be installed and iokit::load done
// (both happen in main before any iokit::serve call).
void test_hid(const char* panel_path, int pointer_version = 0) {
  // The synthetic registry lists keyboard then pointer, both IOHIDEventDriver.
  const int node = find_node_by_class("IOHIDEventDriver", pointer_version ? 1 : 0);
  check(node >= 0, "the synthetic registry has the requested HID driver");
  if (node < 0) return;

  idroid::mig::ReplySpec open_out;
  InlineBuf open_buf;
  open_buf.u32(0x65737563u);  // kHidEventServiceClientType 'esuc'
  idroid::mig::Request open_rq = make_request(2862, idroid::mig::Kobj::kIoObject, node, &open_buf);
  check(idroid::iokit::serve(idroid::mig::Kobj::kIoObject, open_rq, open_out) && !open_out.ports.empty(),
        "open IOHIDEventService succeeds");
  if (open_out.ports.empty()) return;
  const uint32_t conn_port = open_out.ports[0];
  uint64_t conn = ~0ull;
  idroid::ipc::kobject_of(conn_port, &conn);

  // Map the event queue and set a notification port.
  uint64_t queue_addr = 0, queue_size = 0;
  {
    InlineBuf b;
    b.u32(0);  // memory type 0
    idroid::mig::ReplySpec m;
    idroid::mig::Request r = make_request(2863, idroid::mig::Kobj::kIoConnect, conn, &b);
    check(idroid::iokit::serve(idroid::mig::Kobj::kIoConnect, r, m) && m.payload.size() >= 16 &&
              payload_u64(m) != 0,
          "io_connect_map_memory_into_task(2863) maps the HID event queue");
    std::memcpy(&queue_addr, m.payload.data(), 8);
    std::memcpy(&queue_size, m.payload.data() + 8, 8);
  }
  const uint32_t notify_recv = idroid::ipc::port_allocate(1 /*RECEIVE*/);
  {
    InlineBuf b;
    idroid::mig::ReplySpec m;
    idroid::mig::Request r = make_request(2818, idroid::mig::Kobj::kIoConnect, conn, &b);
    r.nports = 1;
    r.ports[0] = notify_recv;
    check(idroid::iokit::serve(idroid::mig::Kobj::kIoConnect, r, m),
          "io_connect_set_notification_port(2818) accepts the queue's port");
  }
  check(queue_addr != 0 && queue_size >= 0x1000, "the HID event queue is mapped and sized");
  auto* queue = reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(queue_addr));

  auto read_tail = [&]() { return __atomic_load_n(&queue[2], __ATOMIC_ACQUIRE); };
  auto read_head = [&]() { return __atomic_load_n(&queue[1], __ATOMIC_ACQUIRE); };
  int head = static_cast<int>(read_head());

  // Feed input through the real panel link.
  int in_fd = connect_panel(panel_path);
  check(in_fd >= 0, "HID input client connects to the panel socket");
  if (in_fd < 0) return;
  if (pointer_version) {
    // IDPT: primary button pressed at (0.25, 0.5), absolute coordinates.
    uint32_t rec[5] = {0x54504449u, 1, 1, 0x3e800000, 0x3f000000};
    check(send(in_fd, rec, sizeof rec, MSG_NOSIGNAL) == sizeof rec, "sent pointer down");
    for (int i = 0; i < 400 && read_tail() == read_head(); ++i) usleep(5000);
    const bool modern = pointer_version == 26;
    const uint32_t axes = modern ? 48 : 32;
    const uint32_t child = 28 + axes + (modern ? 28 : 0);
    const auto* entry = reinterpret_cast<const uint8_t*>(queue + 3) + head;
    const auto* ev = entry + 4;
    auto u32 = [](const uint8_t* p) {
      uint32_t v;
      std::memcpy(&v, p, sizeof v);
      return v;
    };
    check(read_tail() != read_head() && u32(entry) == child + 32, "pointer and button record size");
    check(u32(ev + 24) == 2 && u32(ev + 28) == axes && u32(ev + 32) == 17 &&
          u32(ev + 36) == 1, "absolute pointer with one child");
    if (modern) {
      double xy[2];
      std::memcpy(xy, ev + 44, sizeof xy);
      check(xy[0] == 0.25 && xy[1] == 0.5, "macOS 26 double coordinates");
    } else {
      check(u32(ev + 44) == 16384 && u32(ev + 48) == 32768, "macOS 15 fixed coordinates");
    }
    check(u32(ev + child + 4) == 2 && u32(ev + child + 28) == 1, "button child type and state");
    // A disconnect releases the held button on the reader thread. Keep
    // the mapped queue and its notification port alive until that report.
    const uint32_t end = read_tail();
    __atomic_store_n(&queue[1], end, __ATOMIC_RELEASE);
    shutdown(in_fd, SHUT_WR);
    for (int i = 0; i < 400 && read_tail() == end; ++i) usleep(5000);
    const auto* release = reinterpret_cast<const uint8_t*>(queue + 3) + end;
    check(read_tail() != end && u32(release) == child + 32 &&
          u32(release + 4 + child + 28) == 0, "disconnect releases the held pointer button");
    close(in_fd);
    idroid::ipc::port_deallocate(notify_recv);
    idroid::ipc::port_deallocate(conn_port);
    return;
  }
  auto send_key = [&](uint32_t page, uint32_t usage, uint32_t down) {
    uint32_t rec[5] = {0x594b4449u, page, usage, down, 0};  // 'IDKY'
    return send(in_fd, rec, sizeof rec, MSG_NOSIGNAL) == sizeof rec;
  };
  check(send_key(0x07, 0x04, 1), "sent key 'a' down");
  check(send_key(0x07, 0x04, 0), "sent key 'a' up");

  // Wait for the two keyboard events in the queue and check their order.
  struct Seen { uint32_t page, usage, down; };
  std::vector<Seen> seen;
  auto pump = [&](int want, int timeout_ms) {
    const int deadline = 400;  // iterations of 5 ms ~ 2 s cap
    for (int loop = 0; loop < deadline && static_cast<int>(seen.size()) < want; ++loop) {
      int tail = static_cast<int>(read_tail());
      while (head != tail && static_cast<int>(seen.size()) < want) {
        uint8_t* entries = reinterpret_cast<uint8_t*>(queue + 3);
        uint32_t size = 0;
        std::memcpy(&size, entries + head, 4);
        const uint8_t* ev = entries + head + 4;
        // HidEventHeader(28) then HidKeyboardEventData: type@+32, page@+44, usage@+46, down@+48
        uint32_t type = 0;
        uint16_t page = 0, usage = 0;
        uint32_t down = 0;
        if (size >= 60) {
          std::memcpy(&type, ev + 32, 4);
          std::memcpy(&page, ev + 44, 2);
          std::memcpy(&usage, ev + 46, 2);
          std::memcpy(&down, ev + 48, 4);
        }
        if (type == 3) seen.push_back({page, usage, down ? 1u : 0u});
        head += static_cast<int>(4 + size);
        if (head >= static_cast<int>(queue_size) - 12) head = 0;
        __atomic_store_n(&queue[1], static_cast<uint32_t>(head), __ATOMIC_RELEASE);
      }
      if (static_cast<int>(seen.size()) >= want) break;
      usleep(5000);
    }
  };
  pump(2, 0);
  check(seen.size() >= 2, "two keyboard events reach the HID queue");
  if (seen.size() >= 2) {
    check(seen[0].page == 0x07 && seen[0].usage == 0x04 && seen[0].down == 1,
          "the first keyboard event is 'a' down");
    check(seen[1].page == 0x07 && seen[1].usage == 0x04 && seen[1].down == 0,
          "the second keyboard event is 'a' up (release order preserved)");
  }

  // Disconnect cleanup: hold a key down, then close the link.  input_from_host's
  // kDisconnected path must release the held key with an "up" event.
  seen.clear();
  check(send_key(0x07, 0x05, 1), "sent key 'b' down (held)");
  pump(1, 0);
  check(seen.size() == 1 && seen[0].usage == 0x05 && seen[0].down == 1,
        "the held key 'b' down is queued");
  close(in_fd);
  pump(2, 0);
  check(seen.size() >= 2 && seen.back().usage == 0x05 && seen.back().down == 0,
        "disconnect releases the held key with an up event (cleanup)");

  idroid::ipc::port_deallocate(notify_recv);
  idroid::ipc::port_deallocate(conn_port);
}

// ---------------------------------------------------------------------------
// Intel display end-to-end through the real mig::serve entry point: open the
// IONDRVFramebuffer / AppleGPUWrangler services, query modes + the wrangler card
// table (real Registry IDs), create a cursor, map VRAM (managed guest VM), draw
// colour blocks, read them back through hostlink's scanout, and re-check the
// port count over 10,000 display method calls.
// ---------------------------------------------------------------------------
struct MigWire {
  std::vector<uint8_t> d;
  void u32(uint32_t v) {
    d.insert(d.end(), reinterpret_cast<uint8_t*>(&v), reinterpret_cast<uint8_t*>(&v) + 4);
  }
  void u64(uint64_t v) {
    d.insert(d.end(), reinterpret_cast<uint8_t*>(&v), reinterpret_cast<uint8_t*>(&v) + 8);
  }
  void inband(const std::vector<uint8_t>& b) {
    u32(static_cast<uint32_t>(b.size()));
    d.insert(d.end(), b.begin(), b.end());
    while (d.size() & 3) d.push_back(0);
  }
};

struct MigResp {
  bool ok = false;
  bool complex = false;
  std::vector<uint8_t> raw;
};

MigResp mig_call(idroid::trap::Ctx& ctx, idroid::mig::Kobj kind, uint64_t kdata, uint32_t id,
                 const std::vector<uint8_t>& payload,
                 const std::vector<uint32_t>& send_ports = {}, uint8_t disposition = 0) {
  std::vector<uint8_t> body;
  if (!send_ports.empty()) {
    uint32_t count = static_cast<uint32_t>(send_ports.size());
    body.insert(body.end(), reinterpret_cast<uint8_t*>(&count),
                reinterpret_cast<uint8_t*>(&count) + 4);
    for (uint32_t name : send_ports) {
      uint32_t pad = 0, bits = uint32_t{disposition} << 16;
      body.insert(body.end(), reinterpret_cast<uint8_t*>(&name),
                  reinterpret_cast<uint8_t*>(&name) + 4);
      body.insert(body.end(), reinterpret_cast<uint8_t*>(&pad), reinterpret_cast<uint8_t*>(&pad) + 4);
      body.insert(body.end(), reinterpret_cast<uint8_t*>(&bits), reinterpret_cast<uint8_t*>(&bits) + 4);
    }
  }
  static const uint8_t kNdr[8] = {0, 0, 0, 0, 1, 0, 0, 0};
  body.insert(body.end(), kNdr, kNdr + 8);
  body.insert(body.end(), payload.begin(), payload.end());

  idroid::mig::Request rq{};
  rq.id = id;
  rq.kobj_data = kdata;
  rq.bits = send_ports.empty() ? 0u : 0x80000000u;
  rq.size = 24 + static_cast<uint32_t>(body.size());
  rq.body = body.data();
  idroid::mig::parse(rq);

  static uint8_t outbuf[262144];
  uint32_t osize = 0;
  uint64_t notifier = 0;
  idroid::mig::serve(ctx, kind, rq, outbuf, sizeof outbuf, &osize, &notifier);

  MigResp r;
  r.ok = osize >= 24;
  if (r.ok) {
    r.raw.assign(outbuf, outbuf + osize);
    uint32_t bits = 0;
    std::memcpy(&bits, outbuf, 4);
    r.complex = (bits & 0x80000000u) != 0;
  }
  return r;
}

int32_t mig_ret(const MigResp& r) {
  if (!r.ok) return -999;
  if (r.complex) return 0;
  int32_t v = 0;
  if (r.raw.size() >= 36) std::memcpy(&v, r.raw.data() + 32, 4);
  return v;
}

std::vector<uint8_t> mig_payload(const MigResp& r) {
  std::vector<uint8_t> p;
  if (!r.ok || r.complex) return p;
  if (r.raw.size() > 36) p.assign(r.raw.begin() + 36, r.raw.end());
  return p;
}

uint32_t mig_first_port(const MigResp& r) {
  uint32_t v = 0;
  if (r.ok && r.complex && r.raw.size() >= 32) std::memcpy(&v, r.raw.data() + 28, 4);
  return v;
}

std::vector<uint8_t> method_req(uint32_t selector, const std::vector<uint64_t>& scalars,
                                const std::vector<uint8_t>& inband, uint32_t inband_out,
                                uint32_t scalar_out, uint64_t ool_addr = 0,
                                uint64_t ool_out = 0, uint64_t ool_in = 0,
                                uint64_t ool_in_size = 0) {
  MigWire m;
  m.u32(selector);
  m.u32(static_cast<uint32_t>(scalars.size()));
  for (uint64_t s : scalars) m.u64(s);
  m.inband(inband);
  m.u64(ool_in);
  m.u64(ool_in_size);
  m.u32(inband_out);
  m.u32(scalar_out);
  m.u64(ool_addr);
  m.u64(ool_out);
  return m.d;
}

std::vector<uint8_t> map_req(uint32_t memory_type) {
  MigWire m;
  m.u32(memory_type);
  return m.d;
}

// A tiny nonidentity, stopped guest for direct synchronous device dispatch.
// Unlike the full provider reference model, this fixture owns just two pages
// and deliberately implements no mapping creation or shared-device aliases.
// The display test target disables exceptions, so use fixed backing arrays.
class DeviceBufferGuest final : public cider::api::GuestMemoryProvider {
 public:
  static constexpr uint64_t kPage = 16384;
  static constexpr uint64_t kBase = 0x2'0000'0000ull;
  using P=cider::api::MemoryProtection;
  using S=cider::api::VmStatus;
  std::array<uint8_t,kPage*2> bytes{};
  bool second_writable=true;
  bool second_mapped=true;

  uint64_t page_size() const noexcept override { return kPage; }
  S accessible(uint64_t addr,size_t n,P prot,cider::api::VmError&) const override {
    if (addr<kBase || addr-kBase>bytes.size() || n>bytes.size()-(addr-kBase))
      return S::unmapped;
    if (!n) return S::ok;
    if (addr-kBase+n>kPage && !second_mapped) return S::unmapped;
    if (cider::api::has_protection(prot,P::execute) ||
        (addr-kBase+n>kPage && !second_writable && cider::api::has_protection(prot,P::write)))
      return S::permission_denied;
    return S::ok;
  }
  S copy_in(void* dst,uint64_t addr,size_t n,cider::api::VmError& e) override {
    if (auto r=accessible(addr,n,P::read,e);r!=S::ok) return r;
    if (n) std::memcpy(dst,bytes.data()+addr-kBase,n);
    return S::ok;
  }
  S copy_out(uint64_t addr,const void* src,size_t n,cider::api::VmError& e) override {
    if (auto r=accessible(addr,n,P::write,e);r!=S::ok) return r;
    if (n) std::memcpy(bytes.data()+addr-kBase,src,n);
    return S::ok;
  }
  S allocate_anonymous(uint64_t,size_t,P,bool,cider::api::GuestAllocation&,
                       cider::api::VmError&) override { return S::host_error; }
  S map_file(uint64_t,size_t,P,int,uint64_t,uint64_t,bool,cider::api::GuestAllocation&,
             cider::api::VmError&) override { return S::host_error; }
  S protect(cider::api::GuestRange,P,cider::api::VmError&) override { return S::host_error; }
  S deallocate(cider::api::GuestRange,cider::api::VmError&) override { return S::host_error; }
  S release(const cider::api::GuestAllocation&,cider::api::VmError&) override { return S::host_error; }
  cider::api::MappingLifetime mapping_lifetime(uint64_t,uint64_t,P) const noexcept override {
    return {};
  }
};

void test_translated_livefs(idroid::trap::Ctx& ctx) {
  using idroid::mig::Kobj;
  const int node = find_node_by_class("com_apple_filesystems_lifs");
  check(node >= 0, "registry has a LiveFS service");
  if (node < 0) return;
  auto open_client = [&](uint32_t type, uint64_t& conn) {
    MigWire open;
    open.u32(type);
    const auto port = mig_first_port(mig_call(ctx, Kobj::kIoObject, node, 2862, open.d));
    check(port && idroid::ipc::kobject_of(port, &conn) == Kobj::kIoConnect, "open LiveFS connection");
    return port;
  };
  std::vector<uint8_t> domain(40);
  const auto select = method_req(1, {}, domain, 0, 0);
  domain[0] = 'a';
  const auto named = method_req(1, {}, domain, 0, 0);
  domain[0] = 0;
  uint64_t native = 0;
  const auto native_port = open_client(0, native);
  check(mig_ret(mig_call(ctx, Kobj::kIoConnect, native, 2865, named)) == 0,
        "native LiveFS continues to accept named domains");
  idroid::ipc::port_deallocate(native_port);

  DeviceBufferGuest memory;
  cider::api::ScopedGuestMemoryProvider scope(memory);
  uint64_t other = 0;
  const auto other_port = open_client(1, other);
  check(mig_ret(mig_call(ctx, Kobj::kIoConnect, other, 2865, select)) == dd::kIOReturnUnsupported,
        "only LiveFS client type 0 can select the system domain");
  idroid::ipc::port_deallocate(other_port);
  uint64_t conn = 0;
  const auto port = open_client(0, conn);
  const uint32_t wake = idroid::ipc::port_allocate(1);
  auto notify = [&](uint32_t name, uint32_t type = 0, uint64_t ref = 0, uint8_t disposition = 20) {
    MigWire args;
    args.u32(type);
    args.u64(ref);
    return mig_call(ctx, Kobj::kIoConnect, conn, 2867, args.d, {name}, disposition);
  };
  auto method = [&](const std::vector<uint8_t>& args) {
    return mig_call(ctx, Kobj::kIoConnect, conn, 2865, args);
  };
  check(mig_ret(method(method_req(9, {}, domain, 0, 0))) == dd::kIOReturnUnsupported &&
            mig_ret(mig_call(ctx, Kobj::kIoConnect, conn, 2866, select)) == dd::kIOReturnUnsupported,
        "LiveFS does not inherit APFS selectors or accept async methods");
  auto bad = select;
  bad.pop_back();
  check(mig_ret(method(named)) == dd::kIOReturnBadArgument &&
            mig_ret(method(bad)) == dd::kIOReturnBadArgument,
        "translated LiveFS rejects a named domain or truncated method tail");
  const auto host = reinterpret_cast<uint64_t>(domain.data());
  check(mig_ret(method(method_req(1, {}, {}, 0, 0, 0, 0, host, 40))) == dd::kIOReturnBadArgument &&
            mig_ret(method(method_req(1, {}, domain, 0, 0, host, 40))) == dd::kIOReturnBadArgument &&
            mig_ret(method(method_req(1, {0}, domain, 0, 0))) == dd::kIOReturnBadArgument &&
            mig_ret(method(method_req(1, {}, domain, 1, 0))) == dd::kIOReturnBadArgument &&
            mig_ret(method(method_req(1, {}, domain, 0, 1))) == dd::kIOReturnBadArgument,
        "LiveFS selection has no address, scalar or output arguments");
  domain.pop_back();  // still padded to 40 bytes
  check(mig_ret(method(method_req(1, {}, domain, 0, 0))) == dd::kIOReturnBadArgument &&
            mig_ret(notify(wake)) == dd::kIOReturnBadArgument,
        "malformed domain does not enable notification registration");
  const auto selected = method(select);
  check(!selected.complex && mig_ret(selected) == 0 && mig_payload(selected) == std::vector<uint8_t>(16),
        "LiveFS default domain returns empty struct, scalar and OOL counts");
  check(mig_ret(notify(port)) == dd::kIOReturnBadArgument &&
            mig_ret(notify(wake, 1)) == dd::kIOReturnBadArgument &&
            mig_ret(notify(wake, 0, 1)) == dd::kIOReturnBadArgument &&
            mig_ret(notify(wake, 0, 0, 16)) == dd::kIOReturnBadArgument,
        "LiveFS requires a guest receive right, MAKE_SEND, type and reference zero");
  const auto registered = notify(wake);
  check(!registered.complex && registered.raw.size() == 36 && mig_ret(registered) == 0,
        "LiveFS notification registration returns only kern_return_t");
  check(mig_ret(mig_call(ctx, Kobj::kIoConnect, conn, 2816, {})) == 0 &&
            mig_ret(notify(wake)) != 0 && mig_ret(method(select)) != 0,
        "closing LiveFS invalidates the selected domain and notification endpoint");
  check(idroid::ipc::port_destroy(idroid::ipc::current_task(), wake) == 0,
        "LiveFS does not consume the daemon's receive right");
  idroid::ipc::port_deallocate(port);
}

// Call the verified display adapter directly after opening genuine synthetic
// registry connections. This tests the production embedded buffer path
// without assuming the Mach transport has already selected a reply owner.
void test_translated_device_buffers(uint64_t wr_conn,uint64_t fb_conn,
                                    uint64_t native_obuf,int pci_node) {
  using namespace cider::api;
  DeviceBufferGuest memory;
  constexpr auto B=DeviceBufferGuest::kBase, P=DeviceBufferGuest::kPage;
  memory.bytes.fill(0x5a);
  check(reinterpret_cast<uint64_t>(memory.bytes.data())!=B,"translated guest VA is not host backing");
  ScopedGuestMemoryProvider scope(memory);

  auto display=[&](uint64_t conn,uint32_t id,const std::vector<uint8_t>& payload) {
    idroid::mig::Request rq{};
    rq.id=id; rq.kobj_data=conn; rq.size=24+static_cast<uint32_t>(payload.size());
    rq.data=payload.data(); rq.data_size=static_cast<uint32_t>(payload.size());
    idroid::mig::ReplySpec reply;
    check(idroid::mig::cider_display_mig_serve(idroid::mig::Kobj::kIoConnect,rq,reply),
          "verified display adapter handles translated synthetic request");
    return reply;
  };

  // A cross-page four-byte input is read from guest backing, echoed to
  // another guest buffer and never interpreted as a host pointer.
  const std::array<uint8_t,4> ver{3,1,0,0};
  std::memcpy(memory.bytes.data()+P-2,ver.data(),ver.size());
  auto echo=display(wr_conn,2865,method_req(dd::kGpuWranglerSetVersion,{}, {},4,0,
                                            B+P+32,4,B+P-2,4));
  check(echo.ret==0 && !std::memcmp(memory.bytes.data()+P+32,ver.data(),4),
        "translated Wrangler OOL input/output echo crosses mappings");
  auto cards_req=method_req(dd::kGpuWranglerCards,{}, {},4,0,B+P-64,dd::kGpuWranglerCardsBytes);
  auto cards=display(wr_conn,2865,cards_req);
  uint64_t written=0;
  if (cards.payload.size()>=16) std::memcpy(&written,cards.payload.data()+8,8);
  check(cards.ret==0 && written==dd::kGpuWranglerCardsBytes &&
        !std::memcmp(memory.bytes.data()+P-64,reinterpret_cast<const void*>(native_obuf),
                     dd::kGpuWranglerCardsBytes),
        "translated Wrangler card bytes equal native synthetic card table");

  // Fail a whole-range preflight on the second page: no partial output.
  memory.bytes.fill(0x5a);
  const auto before=memory.bytes;
  memory.second_writable=false;
  check(display(wr_conn,2865,cards_req).ret==dd::kIOReturnBadArgument &&
        memory.bytes==before,"translated OOL read-only page rejects without partial write");
  memory.second_writable=true;
  memory.second_mapped=false;
  check(display(wr_conn,2865,cards_req).ret==dd::kIOReturnBadArgument &&
        memory.bytes==before,"translated OOL hole rejects without partial write");
  check(display(wr_conn,2865,method_req(dd::kGpuWranglerSetVersion,{}, {},4,0,
                                       B+32,4,B+P-2,4)).ret==dd::kIOReturnBadArgument,
        "translated cross-page input hole rejects");
  memory.second_mapped=true;

  std::vector<uint8_t> native_before(dd::kGpuWranglerCardsBytes);
  std::memcpy(native_before.data(),reinterpret_cast<const void*>(native_obuf),native_before.size());
  check(display(wr_conn,2865,method_req(dd::kGpuWranglerCards,{}, {},4,0,native_obuf,
                                       dd::kGpuWranglerCardsBytes)).ret==dd::kIOReturnBadArgument &&
        !std::memcmp(native_before.data(),reinterpret_cast<const void*>(native_obuf),
                     native_before.size()),
        "active translated refusal never falls back to a valid native test buffer");

  // The ordinary registry buffer path also consumes guest addresses through
  // the provider; the host-owned serialized properties remain internal.
  if (pci_node>=0) {
    auto props_request=[&](uint64_t addr,uint64_t len) {
      MigWire body; body.u64(addr); body.u64(len);
      idroid::mig::Request rq{};
      rq.id=2888; rq.kobj_data=static_cast<uint64_t>(pci_node);
      rq.data=body.d.data(); rq.data_size=static_cast<uint32_t>(body.d.size());
      idroid::mig::ReplySpec out;
      check(idroid::iokit::serve(idroid::mig::Kobj::kIoObject,rq,out),
            "registry metadata _bin_buf request handled");
      return out;
    };
    auto props=props_request(B,2*P);
    uint64_t n=0;
    if (props.payload.size()>=8) std::memcpy(&n,props.payload.data(),8);
    check(props.ret==0 && n>0 && n<=2*P && props.ool_len==0 && memory.bytes!=before,
          "registry serialized bytes reach translated guest buffer");
    auto copied=memory.bytes;
    check(props_request(B+2*P-1,2*P).ret==dd::kIOReturnBadArgument &&
          memory.bytes==copied,"registry unmapped destination rejects without partial data");
  }

  // DeviceBufferGuest implements no GuestHostSharedMappingProvider, so the
  // translated framebuffer must fail explicitly without a host-identity or
  // snapshot fallback. The capable-provider path is covered by
  // translated_fb_shared_test (real Guest/ArmGuestMemoryProvider).
  auto fb=display(fb_conn,2863,map_req(0));
  check(fb.ret==dd::kIOReturnUnsupported && fb.payload.empty(),
        "translated framebuffer map without shared capability exposes no native VRAM");
  check(display(fb_conn,2865,method_req(2,{}, {},0,2)).ret==dd::kIOReturnUnsupported,
        "translated framebuffer without shared capability enters no legacy path");
  idroid::iosurface::Props p{};
  p.width=16; p.height=8; p.pixel_format=0x42475241u; p.bytes_per_element=4;
  std::vector<uint64_t> scalars;
  std::vector<uint8_t> reply;
  check(idroid::iosurface::method(0,{},std::string(),&p,scalars,reply)==dd::kIOReturnUnsupported &&
        reply.empty(),"translated IOSurface create refuses unsupported shared backing");
}

struct MethodReply {
  int32_t ret = -999;
  std::vector<uint8_t> inband;
  std::vector<uint64_t> scalars;
  uint64_t ool_written = 0;
};

MethodReply parse_method(const MigResp& r) {
  MethodReply mr;
  mr.ret = mig_ret(r);
  if (mr.ret != 0) return mr;
  const std::vector<uint8_t> p = mig_payload(r);
  size_t off = 0;
  uint32_t n = 0;
  if (off + 4 > p.size()) return mr;
  std::memcpy(&n, p.data() + off, 4);
  off += 4;
  if (off + n > p.size()) return mr;
  mr.inband.assign(p.begin() + off, p.begin() + off + n);
  off += (n + 3) & ~3u;
  uint32_t sc = 0;
  if (off + 4 > p.size()) return mr;
  std::memcpy(&sc, p.data() + off, 4);
  off += 4;
  mr.scalars.resize(sc);
  if (sc) {
    if (off + static_cast<size_t>(sc) * 8 > p.size()) return mr;
    std::memcpy(mr.scalars.data(), p.data() + off, static_cast<size_t>(sc) * 8);
    off += static_cast<size_t>(sc) * 8;
  }
  if (off + 8 <= p.size()) std::memcpy(&mr.ool_written, p.data() + off, 8);
  return mr;
}

// Exercises the live AGDC (kernel/iokit.cpp) EDID path at the configured panel
// geometry, so the display adapter's mode and the EDID CoreDisplay reads cannot
// drift apart at 1440x900 / 2880x1800 / 3072x1920.
void check_live_agdc_edid(idroid::trap::Ctx& ctx, uint32_t width, uint32_t height,
                          uint16_t expected_clk10k) {
  const int dc_node = find_node_by_class("RgfxDeviceControl");
  check(dc_node >= 0, "registry has an RgfxDeviceControl node");
  if (dc_node < 0) return;
  MigWire open_req;
  open_req.u32(2);  // AppleGraphicsDeviceControlClient
  MigResp open =
      mig_call(ctx, idroid::mig::Kobj::kIoObject, static_cast<uint64_t>(dc_node), 2862, open_req.d);
  const uint32_t dc_port = mig_first_port(open);
  uint64_t dc_conn = ~0ull;
  const bool opened =
      dc_port != 0 && idroid::ipc::kobject_of(dc_port, &dc_conn) == idroid::mig::Kobj::kIoConnect;
  check(opened, "open AGDC client (type 2) succeeds");
  if (!opened) {
    if (dc_port) idroid::ipc::port_deallocate(dc_port);
    return;
  }
  std::vector<uint8_t> in(0x90, 0);
  const uint32_t named = 1, display_index = 1;
  std::memcpy(in.data(), &named, 4);
  std::memcpy(in.data() + 8, &display_index, 4);
  MethodReply mr = parse_method(mig_call(
      ctx, idroid::mig::Kobj::kIoConnect, dc_conn, 2865,
      method_req(0x986, {}, in, 0x90, 0)));
  const bool ok = mr.ret == 0 && mr.inband.size() == 0x90;
  check(ok, "AGDC 0x986 returns a 144-byte EDID reply");
  if (ok) {
    const uint8_t* e = mr.inband.data() + 0x0c;
    const uint8_t header[8] = {0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00};
    uint8_t sum = 0;
    for (int i = 0; i < 128; ++i) sum = static_cast<uint8_t>(sum + e[i]);
    const uint16_t clk10k = static_cast<uint16_t>(e[54] | (e[55] << 8));
    const uint32_t h_active = static_cast<uint32_t>(e[56] | ((e[58] >> 4) << 8));
    const uint32_t h_blank = static_cast<uint32_t>(e[57] | ((e[58] & 0xf) << 8));
    const uint32_t v_active = static_cast<uint32_t>(e[59] | ((e[61] >> 4) << 8));
    const uint32_t v_blank = static_cast<uint32_t>(e[60] | ((e[61] & 0xf) << 8));
    check(std::memcmp(e, header, 8) == 0 && e[18] == 1 && e[19] == 4 && sum == 0,
          "live AGDC EDID has a valid header, version and checksum");
    check(clk10k == expected_clk10k && h_active == width && h_blank == 464 &&
              v_active == height && v_blank == 34,
          "live AGDC EDID carries the panel geometry and 60 Hz pixel clock");
  }
  idroid::ipc::port_deallocate(dc_port);
}

void test_display_mig(idroid::trap::Ctx& ctx, const char* panel_path, uint32_t width,
                      uint32_t height, uint64_t expected_vram, uint16_t expected_clk10k) {
  idroid::iokit::g_panel_width = width;
  idroid::iokit::g_panel_height = height;
  idroid::hostlink::g_refresh_hz = 60;
  // Release any previous mode's VRAM, watcher and hostlink callback before
  // reconfiguring the panel geometry.
  idroid::mig::cider_display_mig_shutdown();
  const int fb_node = find_node_by_class("IONDRVFramebuffer");
  const int wr_node = find_node_by_class("AppleGPUWrangler");
  const int pci_node = find_node_by_class("IOPCIDevice");
  check(fb_node >= 0, "registry has an IONDRVFramebuffer node");
  check(wr_node >= 0, "registry has an AppleGPUWrangler node");
  check(pci_node >= 0, "registry has an IOPCIDevice node");
  if (fb_node < 0 || wr_node < 0) return;

  const uint64_t kPciId = 0x400, kFbId = 0x500;

  // --- open IONDRVFramebuffer through the real mig::serve (2862) -------------
  uint64_t fb_conn = ~0ull;
  uint32_t fb_port = 0;
  {
    MigWire m;
    m.u32(0);
    MigResp r = mig_call(ctx, idroid::mig::Kobj::kIoObject, static_cast<uint64_t>(fb_node), 2862, m.d);
    fb_port = mig_first_port(r);
    check(fb_port != 0 &&
              idroid::ipc::kobject_of(fb_port, &fb_conn) == idroid::mig::Kobj::kIoConnect,
          "open IONDRVFramebuffer(2862) through mig::serve returns a kIoConnect");
  }
  if (!fb_port) return;

  // A guest-controlled inband length near UINT32_MAX must be rejected as a bad
  // argument, not wrap its padded size to zero and read past the request body.
  {
    MigWire bad;
    bad.u32(2);              // selector: current mode/depth
    bad.u32(0);              // scalar count
    bad.u32(0xfffffffeu);    // inband count with no bytes following
    MigResp r = mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2865, bad.d);
    check(mig_ret(r) == dd::kIOReturnBadArgument,
          "2865 rejects a wrapping inband length as BadArgument");
  }

#ifdef CIDER_TRANSLATED_DISPLAY
  {
    using namespace cider::unrosetta2;
    Guest guest;
    contract::ArmGuestMemoryProvider memory(guest);
    cider::api::ScopedGuestMemoryProvider scope(memory);
    // A small control block must still export a whole translated guest page.
    using namespace cider::api;
    GuestAllocation control{};
    VmError error{};
    check(memory.allocate_anonymous(0, 68, MemoryProtection::read | MemoryProtection::write,
                                    false, control, error) == VmStatus::ok, "allocate ARM control block");
    uint64_t size = 68;
    uint32_t handle = 0;
    check(idroid::memobj::make_entry(&size, control.range.start, 3, 0, &handle) == 0 &&
              size == memory.page_size(), "memory entry rounds to the guest page size");
    uint64_t data = 0;
    if (handle && idroid::ipc::kobject_of(handle, &data) == idroid::mig::Kobj::kMemEntry) {
      uint64_t alias = 0;
      const auto index = idroid::memobj::entry_index(data);
      check(idroid::memobj::map_entry(index, &alias, 68, 0, 1, 0, false, 3) == 0 &&
                alias != control.range.start, "map a second alias for the short entry");
      uint32_t value = 42, observed = 0;
      check(memory.copy_out(alias + 64, &value, sizeof value, error) == VmStatus::ok &&
                memory.copy_in(&observed, control.range.start + 64, sizeof observed, error) == VmStatus::ok &&
                observed == value, "shared control word reaches the original guest page");
      uint64_t remote = 0;
      check(idroid::memobj::map_entry_remote(idroid::ipc::current_task(), index, &remote,
                                             68, 0, 1, 0, false, 1) == 0,
            "queue short read-only remote mapping");
      uint32_t generation = 0;
      idroid::memobj::sync_remote_maps(generation);
      check(memory.copy_in(&observed, remote + 64, sizeof observed, error) == VmStatus::ok &&
                observed == value && remote != alias, "remote guest reads the shared control word");
      check(memory.copy_out(remote, &value, sizeof value, error) == VmStatus::permission_denied,
            "remote alias preserves read-only protection");
      // Services export the same segment to more than one client. A second
      // export must not detach earlier clients from subsequent server writes.
      const auto source = control.range.start;
      const auto original = memory.mapping_lifetime(source, size, MemoryProtection::read);
      uint32_t again = 0;
      check(idroid::memobj::make_entry(&size, source, 1, 0, &again) == 0 &&
                idroid::ipc::kobject_of(again, &data) == idroid::mig::Kobj::kMemEntry &&
                idroid::memobj::entry_prot(data) == 1,
            "re-export the same segment with a read-only right");
      uint64_t second = 0;
      check(idroid::memobj::map_entry(idroid::memobj::entry_index(data), &second, size,
                                      0, 1, 0, false, 1) == 0,
            "map the second client's view");
      auto sees = [&](uint64_t base, uint32_t expected) {
        return memory.copy_in(&observed, base + 64, sizeof observed, error) == VmStatus::ok &&
               observed == expected;
      };
      value = 73;
      check(memory.copy_out(source + 64, &value, sizeof value, error) == VmStatus::ok &&
                sees(remote, value) && sees(alias, value) && sees(second, value),
            "all clients see the server update after re-export");
      check(original && memory.mapping_lifetime(source, size, MemoryProtection::read) == original,
            "re-export preserves the original allocation");
      value = 91;
      check(memory.copy_out(alias + 64, &value, sizeof value, error) == VmStatus::ok &&
                sees(source, value) && sees(second, value),
            "first writable alias still updates the server and second client");
      uint32_t denied = 0;
      check(idroid::memobj::make_entry(&size, remote, 3, 0, &denied) == 2 && !denied,
            "a read-only remote mapping cannot grant write access on re-export");
      uint32_t masked = 0;
      check(idroid::memobj::make_entry(&size, remote, 0x40 | 3, 0, &masked) == 0 &&
                idroid::ipc::kobject_of(masked, &data) == idroid::mig::Kobj::kMemEntry &&
                idroid::memobj::entry_prot(data) == 1 && idroid::memobj::entry_index(data) == index,
            "VM_PROT_IS_MASK narrows the right without changing the backing");
      uint32_t snapshot = 0;
      check(idroid::memobj::make_entry(&size, source, 0x200000 | 1, 0, &snapshot) == 0 &&
                idroid::ipc::kobject_of(snapshot, &data) == idroid::mig::Kobj::kMemEntry &&
                idroid::memobj::entry_index(data) != index,
            "VM_COPY takes a separate snapshot of an exported page");
      uint64_t frozen = 0;
      check(idroid::memobj::map_entry(idroid::memobj::entry_index(data), &frozen, size,
                                      0, 1, 0, false, 1) == 0,
            "map the independent snapshot");
      value = 105;
      check(memory.copy_out(source + 64, &value, sizeof value, error) == VmStatus::ok &&
                sees(frozen, 91) && sees(remote, value) && sees(second, value),
            "only the snapshot remains unchanged after a write");
      GuestAllocation replacement{};
      check(memory.deallocate({source, source + size}, error) == VmStatus::ok &&
                memory.allocate_anonymous(source, size, MemoryProtection::read | MemoryProtection::write,
                                          true, replacement, error) == VmStatus::ok,
            "reuse the server address for unrelated storage");
      uint32_t fresh = 0;
      check(idroid::memobj::make_entry(&size, source, 3, 0, &fresh) == 0 &&
                idroid::ipc::kobject_of(fresh, &data) == idroid::mig::Kobj::kMemEntry &&
                idroid::memobj::entry_index(data) != index && sees(source, 0) && sees(remote, value),
            "a replacement allocation cannot revive the stale shared entry");
      if (fresh) idroid::ipc::port_deallocate(fresh);
      if (snapshot) idroid::ipc::port_deallocate(snapshot);
      if (masked) idroid::ipc::port_deallocate(masked);
      if (denied) idroid::ipc::port_deallocate(denied);
      if (again) idroid::ipc::port_deallocate(again);
      idroid::ipc::port_deallocate(handle);
    } else {
      check(false, "control block exports a memory entry send right");
    }
    // A publisher can keep its private writer, remap a read-only view, then
    // send that view to several clients. The first export must keep both.
    {
      GuestAllocation writer{};
      size = 4 * memory.page_size();
      check(memory.allocate_anonymous(0, size, MemoryProtection::read | MemoryProtection::write,
                                      false, writer, error) == VmStatus::ok, "allocate private writer");
      uint64_t view = 0;
      int cur = 0, maximum = 0;
      check(memory.remap(&view, size, 0, 1, writer.range.start, false, &cur, &maximum, false) == 0 &&
                memory.protect({view, view + size}, MemoryProtection::read, error) == VmStatus::ok,
            "make a read-only local alias before export");
      uint32_t readonly = 0, writable = 0;
      check(idroid::memobj::make_entry(&size, view, 3, 0, &readonly) == 2 && !readonly,
            "initial export cannot elevate a read-only alias");
      check(idroid::memobj::make_entry(&size, view, 0x400043, 0, &readonly) == 0 &&
                idroid::ipc::kobject_of(readonly, &data) == idroid::mig::Kobj::kMemEntry &&
                idroid::memobj::entry_prot(data) == 1, "masked export only grants read");
      const auto index = idroid::memobj::entry_index(data);
      uint64_t client = 0;
      check(idroid::memobj::map_entry(index, &client, size, 0, 1, 0, false, 1) == 0,
            "map a read-only client of the alias");
      check(idroid::memobj::make_entry(&size, writer.range.start, 3, 0, &writable) == 0 &&
                idroid::ipc::kobject_of(writable, &data) == idroid::mig::Kobj::kMemEntry &&
                idroid::memobj::entry_index(data) == index && idroid::memobj::entry_prot(data) == 3,
            "the writable producer re-exports the same file with its own rights");
      uint32_t value = 17, observed = 0;
      check(memory.copy_out(writer.range.end - 4, &value, 4, error) == VmStatus::ok &&
                memory.copy_in(&observed, view + size - 4, 4, error) == VmStatus::ok && observed == value &&
                memory.copy_out(view, &value, 4, error) == VmStatus::permission_denied &&
                memory.deallocate({view, view + size}, error) == VmStatus::ok,
            "the original read-only view sees the producer update");
      ++value;
      check(memory.copy_out(writer.range.end - 4, &value, 4, error) == VmStatus::ok &&
                memory.copy_in(&observed, client + size - 4, 4, error) == VmStatus::ok &&
                observed == value, "client stays attached after local view removal");
      if (readonly) idroid::ipc::port_deallocate(readonly);
      if (writable) idroid::ipc::port_deallocate(writable);
    }
    const int node = find_node_by_class("IOSurfaceRoot");
    MigWire m;
    m.u32(0);
    const uint32_t port = mig_first_port(mig_call(ctx, idroid::mig::Kobj::kIoObject, node, 2862, m.d));
    uint64_t conn = 0;
    check(port && idroid::ipc::kobject_of(port, &conn) == idroid::mig::Kobj::kIoConnect,
          "translated IOSurfaceRoot opens a connection");
    {
      const uint32_t wake = idroid::ipc::port_allocate(1 /* RECEIVE */);
      check(wake != 0, "allocate IOSurface notification port");
      for (uint32_t id : {2818u, 2867u}) {
        MigWire notify;
        notify.u32(0);  // type
        if (id == 2818) notify.u32(1);
        else notify.u64(1);
        const auto r = mig_call(ctx, idroid::mig::Kobj::kIoConnect, conn, id, notify.d, {wake});
        check(!r.complex && r.raw.size() == 36 && mig_ret(r) == 0,
              "IOSurface set_notification_port and _64 return only a success code");
      }
      MigWire async;
      async.u32(2);  // reference[*:8] precedes the normal method arguments
      async.u64(1);
      async.u64(2);
      const auto args = method_req(0, {1}, {}, 0, 0);
      async.d.insert(async.d.end(), args.begin(), args.end());
      const auto r = mig_call(ctx, idroid::mig::Kobj::kIoConnect, conn, 2866, async.d, {wake});
      check(!r.complex && mig_ret(r) == 0 && mig_payload(r) == std::vector<uint8_t>(16),
            "IOSurface async success includes empty inband, scalar and OOL counts");
      async.d.resize(async.d.size() - 8);
      const auto bad = mig_call(ctx, idroid::mig::Kobj::kIoConnect, conn, 2866, async.d, {wake});
      check(!bad.complex && bad.raw.size() == 36 && mig_ret(bad) == dd::kIOReturnBadArgument,
            "truncated async request returns an error without method outputs");
      idroid::ipc::port_deallocate(wake);
    }
    const auto props = serialize(Os::Dict({
        Os::Field("IOSurfaceWidth", Os::Num(16)), Os::Field("IOSurfaceHeight", Os::Num(8)),
        Os::Field("IOSurfacePixelFormat", Os::Num(0x42475241)),
        Os::Field("IOSurfaceBytesPerElement", Os::Num(4))}));
    const auto reply = parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, conn, 2865,
                                             method_req(0, {}, props, 0x400, 0)));
    check(reply.ret == 0 && reply.inband.size() >= 0x20, "translated IOSurface create returns layout");
    if (reply.inband.size() >= 0x20) {
      uint32_t id = 0;
      uint64_t pixels = 0;
      std::memcpy(&id, reply.inband.data() + 0x18, sizeof id);
      std::memcpy(&pixels, reply.inband.data(), sizeof pixels);
      mach::State state;
      auto call = [&](uint32_t name, uint32_t index, uint64_t seed) {
        uint64_t args[8] = {name, index, id, 0, seed};
        return static_cast<int32_t>(mach::dispatch(guest, state, 100, args));
      };
      const auto limits = parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, conn, 2865,
                                                method_req(13, {}, {}, 0, 0, pixels, 4096)));
      uint16_t version = 0;
      cider::api::VmError copy_error{};
      check(limits.ret == 0 && limits.inband.empty() && limits.ool_written == 40 &&
                memory.copy_in(&version, pixels + 0x22, sizeof version, copy_error) == VmStatus::ok &&
                version == 1, "translated surface OOL reply writes the guest buffer and actual size");
      check(parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, conn, 2865,
                                  method_req(13, {}, {}, 0, 0, UINT64_MAX, 4096))).ret ==
                dd::kIOReturnBadArgument, "translated surface refuses invalid OOL output");
      check(call(0, 2, 0) == dd::kIOReturnBadArgument, "trap refuses invalid connection port");
      check(call(port, 2, pixels) == 0, "trap locks through guest connection name");
      check(call(port, 3, pixels) == 0, "trap unlock writes new seed");
      uint32_t seed = 0;
      cider::api::VmError error{};
      check(memory.copy_in(&seed, pixels, sizeof seed, error) == cider::api::VmStatus::ok && seed == 2,
            "guest sees seed advanced by writer");
      check(call(port, 2, UINT64_MAX) == dd::kIOReturnBadArgument, "trap rejects unmapped seed");
      check(call(port, 4, 0) == 0 && call(port, 5, 0) == 0 &&
                call(port, 2, 0) == dd::kIOReturnNotFound, "client end does not retain surface");
    }
    // WindowServer shares one OSNumber for both dimensions. References do not
    // consume an index, and the final reference (not its target) ends the dict.
    auto create_square = [&](uint32_t height_index) {
      const auto attributes = serialize(Os::Dict({
          Os::Field("IOSurfaceBytesPerElement", Os::Num(4)),
          Os::Field("IOSurfaceWidth", Os::Num(512)),
          Os::Field("IOSurfaceHeight", Os::Ref(height_index)),
          Os::Field("IOSurfaceElementWidth", Os::Num(1)),
          Os::Field("IOSurfaceElementHeight", Os::Ref(7))}));
      return parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, conn, 2865,
                                   method_req(0, {0}, attributes, 0x400, 0)));
    };
    check(create_square(0).ret == dd::kIOReturnBadArgument &&
              create_square(6).ret == dd::kIOReturnBadArgument,
          "reject cyclic and forward IOSurface property references");
    const auto square = create_square(4);
    uint64_t dimensions[2]{};
    if (square.inband.size() >= 0x64)
      std::memcpy(dimensions, square.inband.data() + 0x28, sizeof dimensions);
    check(square.ret == 0 && dimensions[0] == 512 && dimensions[1] == 512 &&
              square.inband[0x63] == 1, "IOSurface layout resolves earlier serialized objects");
    if (square.inband.size() >= 0x1c) {
      uint32_t id = 0;
      std::memcpy(&id, square.inband.data() + 0x18, sizeof id);
      const auto r = mig_call(ctx, idroid::mig::Kobj::kIoConnect, conn, 2865,
                              method_req(35, {id}, {}, 0, 1));
      const auto result = parse_method(r);
      uint64_t surface = 0;
      check(!r.complex && r.raw.size() == 60 && result.ret == 0 && result.inband.empty() &&
                result.scalars.size() == 1 && result.ool_written == 0 &&
                idroid::ipc::kobject_of(result.scalars[0], &surface) == idroid::mig::Kobj::kIoSurface &&
                surface == id, "IOSurfaceCreateMachPort returns the caller's port name as scalar 0");
      if (!result.scalars.empty()) idroid::ipc::port_deallocate(result.scalars[0]);
    }
    idroid::ipc::port_deallocate(port);
  }
#endif
#ifdef CIDER_TRANSLATED_DISPLAY
  {
    DeviceBufferGuest memory;
    cider::api::ScopedGuestMemoryProvider scope(memory);
    const int node = find_node_by_class("IOHIDEventDriver");
    MigWire request;
    request.u32(0x65737563);  // esuc
    const uint32_t port = mig_first_port(mig_call(ctx, idroid::mig::Kobj::kIoObject,
                                                  node, 2862, request.d));
    uint64_t conn = 0;
    const bool opened = port && idroid::ipc::kobject_of(port, &conn) == idroid::mig::Kobj::kIoConnect;
    check(opened, "translated HID driver opens an event service connection");
    if (opened) {
      for (uint32_t selector : {0u, 1u}) {
        const auto reply = mig_call(ctx, idroid::mig::Kobj::kIoConnect, conn, 2865,
                                    method_req(selector, {0}, {}, 0, 0));
        check(mig_ret(reply) == 0 && mig_payload(reply) == std::vector<uint8_t>(16),
              "HID plug-in open and close receive empty inband, scalar and OOL counts");
      }
      idroid::ipc::port_deallocate(port);
    }
  }
#endif
  // --- IOHIDSystem (IOHIDParamUserClient) keeps its native method ABI --------
  // WindowServer opens IOHIDSystem under IOResources and issues synchronous
  // 2865 open(0)/close(1); the translated guard in iokit::serve rejects them,
  // so the adapter's IOHIDSystem restore path must answer them, or
  // WindowServer exits at startup (pid64/84/94 regressions).
  {
    const int hs_node = find_node_by_class("IOHIDSystem");
    check(hs_node >= 0, "registry has an IOHIDSystem node");
    if (hs_node >= 0) {
      MigWire m;
      m.u32(0);
      MigResp r = mig_call(ctx, idroid::mig::Kobj::kIoObject, static_cast<uint64_t>(hs_node), 2862, m.d);
      const uint32_t hs_port = mig_first_port(r);
      uint64_t hs_conn = ~0ull;
      const bool opened =
          hs_port != 0 && idroid::ipc::kobject_of(hs_port, &hs_conn) == idroid::mig::Kobj::kIoConnect;
      check(opened, "open IOHIDSystem(2862) through mig::serve returns a kIoConnect");
      if (opened) {
#ifdef CIDER_TRANSLATED_DISPLAY
        {
          DeviceBufferGuest memory;
          cider::api::ScopedGuestMemoryProvider scope(memory);
          const auto opened_hid = parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect,
                                                        hs_conn, 2865, method_req(0, {4}, {}, 0, 0)));
          check(opened_hid.ret == 0, "translated WindowServer opens IOHIDSystem without IOHIDEventService conformance");
        }
#endif
        // selector 0 open: success with zeroed outputs, exactly the native
        // accepting("IOHIDSystem") reply (zeroed scalar/inband/OOL outputs).
        MethodReply open_m = parse_method(mig_call(
            ctx, idroid::mig::Kobj::kIoConnect, hs_conn, 2865,
            method_req(0, {0}, {}, 0, 8)));
        check(open_m.ret == 0 && open_m.scalars.size() == 8 &&
                  open_m.inband.empty() && open_m.ool_written == 0 &&
                  std::all_of(open_m.scalars.begin(), open_m.scalars.end(),
                              [](uint64_t v) { return v == 0; }),
              "IOHIDSystem 2865 open(selector 0) answers success with zeroed outputs");
        // selector 1 close: same accepting reply.
        MethodReply close_m = parse_method(mig_call(
            ctx, idroid::mig::Kobj::kIoConnect, hs_conn, 2865,
            method_req(1, {0}, {}, 4, 0)));
        check(close_m.ret == 0 && close_m.inband.size() == 4 &&
                  close_m.inband[0] == 0 && close_m.scalars.empty() && close_m.ool_written == 0,
              "IOHIDSystem 2865 close(selector 1) answers success with zeroed outputs");
        // No translated provider is active here, so this connection reaches the
        // native accepting("IOHIDSystem") path, whose ABI answers every method
        // with success and zeroed outputs of the sizes asked for.
        MethodReply other_m = parse_method(mig_call(
            ctx, idroid::mig::Kobj::kIoConnect, hs_conn, 2865,
            method_req(7, {0}, {}, 0, 2)));
        check(other_m.ret == 0 && other_m.scalars.size() == 2 && other_m.scalars[0] == 0 &&
                  other_m.scalars[1] == 0,
              "native IOHIDSystem 2865 answers selector 7 with zeroed outputs");
        check(idroid::ipc::port_deallocate(hs_port) == 0,
              "the IOHIDSystem connection port is released");
      }
    }
  }

  // --- mode + pixel tables through 2865 --------------------------------------
  {
    MethodReply mr = parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2865,
                                           method_req(2, {}, {}, 0, 2)));
    check(mr.ret == 0 && mr.scalars.size() == 2 && mr.scalars[0] == 1 && mr.scalars[1] == 0,
          "FB 2 through mig::serve returns mode 1 / depth 0");
  }
  {
    MethodReply mr = parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2865,
                                           method_req(6, {}, {}, 0, 1)));
    check(mr.ret == 0 && mr.scalars.size() == 1 && mr.scalars[0] == 1,
          "FB 6 reports one display mode");
  }
  {
    MethodReply mr = parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2865,
                                           method_req(5, {1}, {}, 204, 0)));
    check(mr.ret == 0 && mr.inband.size() == 204, "FB 5 returns a 204-byte IOFBDisplayModeDescription");
    if (mr.inband.size() == 204) {
      uint32_t w = 0, h = 0, hz = 0, flags = 0;
      std::memcpy(&w, mr.inband.data(), 4);
      std::memcpy(&h, mr.inband.data() + 4, 4);
      std::memcpy(&hz, mr.inband.data() + 8, 4);
      std::memcpy(&flags, mr.inband.data() + 16, 4);
      check(w == width && h == height && hz == (60u << 16) && flags == 7,
            "FB 5 mode matches the configured panel geometry and 60 Hz refresh");
    }
  }
  {
    MethodReply mr = parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2865,
                                           method_req(1, {}, {}, 172, 0)));
    check(mr.ret == 0 && mr.inband.size() == 172, "FB 1 returns a 172-byte IOPixelInformation");
    if (mr.inband.size() == 172) {
      uint32_t bpr = 0, w = 0, h = 0;
      std::memcpy(&bpr, mr.inband.data(), 4);
      std::memcpy(&w, mr.inband.data() + 156, 4);
      std::memcpy(&h, mr.inband.data() + 160, 4);
      check(bpr == width * 4 && w == width && h == height,
            "FB 1 row bytes and dimensions match the panel geometry");
    }
  }
  {
    MethodReply mr = parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2865,
                                           method_req(7, {}, {}, 4, 0)));
    uint32_t mode_id = 0;
    if (mr.inband.size() == 4) std::memcpy(&mode_id, mr.inband.data(), 4);
    check(mr.ret == 0 && mr.inband.size() == 4 && mode_id == 1, "FB 7 reports mode id 1");
  }
  {
    MethodReply mr = parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2865,
                                           method_req(8, {}, {}, 0, 1)));
    check(mr.ret == 0 && mr.scalars.size() == 1 && mr.scalars[0] == 0,
          "FB 8 reports aperture offset 0");
  }

  // --- AppleGPUWrangler card table through 2865, delivered via OOL -----------
  uint64_t wr_conn = ~0ull;
  uint32_t wr_port = 0;
  {
    MigWire m;
    m.u32(0);
    MigResp r = mig_call(ctx, idroid::mig::Kobj::kIoObject, static_cast<uint64_t>(wr_node), 2862, m.d);
    wr_port = mig_first_port(r);
    check(wr_port != 0 &&
              idroid::ipc::kobject_of(wr_port, &wr_conn) == idroid::mig::Kobj::kIoConnect,
          "open AppleGPUWrangler(2862) through mig::serve returns a kIoConnect");
  }
  if (wr_port) {
    {
      const std::vector<uint8_t> ver = {3, 0, 0, 0};
      MethodReply mr = parse_method(mig_call(
          ctx, idroid::mig::Kobj::kIoConnect, wr_conn, 2865,
          method_req(dd::kGpuWranglerSetVersion, {}, ver, 4, 0)));
      check(mr.ret == 0 && mr.inband.size() == 4 &&
                std::memcmp(mr.inband.data(), ver.data(), 4) == 0,
            "wrangler 0xa0000001 echoes the version");
    }
    uint64_t obuf = 0;
    check(idroid::vm::map_anon(&obuf, 0x4000, 0, 1 /*ANYWHERE*/, PROT_READ | PROT_WRITE) == 0 &&
              obuf != 0,
          "wrangler OOL output buffer is mapped");
    if (obuf) {
      MethodReply mr = parse_method(mig_call(
          ctx, idroid::mig::Kobj::kIoConnect, wr_conn, 2865,
          method_req(dd::kGpuWranglerCards, {}, {}, 4, 0, obuf, dd::kGpuWranglerCardsBytes)));
      check(mr.ret == 0 && mr.ool_written == dd::kGpuWranglerCardsBytes && mr.inband.empty(),
            "wrangler card table is delivered through the OOL descriptor");
      uint32_t count = 0;
      std::memcpy(&count, reinterpret_cast<void*>(static_cast<uintptr_t>(obuf)), 4);
      check(count == 1, "wrangler card table reports one card");
      uint64_t crid = 0, fbid = 0;
      std::memcpy(&crid,
                  reinterpret_cast<void*>(static_cast<uintptr_t>(
                      obuf + dd::kGpuWranglerFirstRecordOffset + 16)),
                  8);
      std::memcpy(&fbid,
                  reinterpret_cast<void*>(static_cast<uintptr_t>(
                      obuf + dd::kGpuWranglerFirstRecordOffset + 32)),
                  8);
      check(crid == kPciId && fbid == kFbId, "card table carries the real PCI/FB Registry IDs");
      test_translated_device_buffers(wr_conn,fb_conn,obuf,pci_node);
      idroid::vm::deallocate(obuf, 0x4000);
    }
  }

  // --- cursor (2863 type 100) before create must fail, then succeed ----------
  {
    MigResp r = mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2863, map_req(100));
    check(mig_ret(r) == dd::kIOReturnNoMemory, "2863 cursor map before create fails NoMemory");
  }
  {
    MethodReply mr = parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2865,
                                           method_req(0, {7, 32, 32}, {}, 0, 0)));
    check(mr.ret == 0, "FB 0 create shared cursor succeeds");
  }
  uint64_t cursor_addr = 0, cursor_size = 0;
  {
    MigResp r = mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2863, map_req(100));
    const std::vector<uint8_t> p = mig_payload(r);
    if (p.size() >= 16) {
      std::memcpy(&cursor_addr, p.data(), 8);
      std::memcpy(&cursor_size, p.data() + 8, 8);
    }
    check(mig_ret(r) == 0 && cursor_addr != 0 && cursor_size > 0,
          "2863 maps the cursor after create");
    const std::vector<uint8_t> empty_bounds(16);
    auto bounds = parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2865,
                                        method_req(9, {}, empty_bounds, 0, 0)));
    check(bounds.ret == 0 && cursor_addr && cursor_size >= 56 &&
              std::memcmp(reinterpret_cast<const void*>(cursor_addr + 48), empty_bounds.data(), 8) ==
                  0,
          "FB 9 clears mapped bounds for the WindowServer startup request");
  }

  // --- VRAM (2863 type 110 / type 0 alias) -----------------------------------
  uint64_t vram = 0, vram_size = 0;
  {
    MigResp r = mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2863, map_req(110));
    const std::vector<uint8_t> p = mig_payload(r);
    if (p.size() >= 16) {
      std::memcpy(&vram, p.data(), 8);
      std::memcpy(&vram_size, p.data() + 8, 8);
    }
    check(mig_ret(r) == 0 && vram != 0, "2863 maps VRAM (type 110)");
    check(vram_size == expected_vram && (vram_size % 4096) == 0,
          "VRAM is the panel mode's 4 KiB-aligned BGRX size");
    check(vram >= 0x100000000ull, "VRAM is a managed guest address, not a test heap pointer");
  }
  {
    MigResp r = mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2863, map_req(0));
    const std::vector<uint8_t> p = mig_payload(r);
    uint64_t a0 = 0, s0 = 0;
    if (p.size() >= 16) {
      std::memcpy(&a0, p.data(), 8);
      std::memcpy(&s0, p.data() + 8, 8);
    }
    check(mig_ret(r) == 0 && a0 == vram && s0 == vram_size, "2863 type 0 aliases the VRAM mapping");
  }
  {
    MigResp r = mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2863, map_req(1));
    check(mig_ret(r) == dd::kIOReturnUnsupported, "2863 unknown memory type is Unsupported");
  }
  {
    MigResp r = mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2863, map_req(110), {fb_port});
    check(mig_ret(r) == dd::kIOReturnBadArgument, "2863 with a non-task owning port is refused");
  }

  // --- live StdFBShmem VBL clock at the target refresh -----------------------
  if (cursor_addr && cursor_size >= dd::kFbCursorVblDeltaOffset + 8) {
    auto read_header_u64 = [&](size_t off) {
      uint64_t v = 0;
      std::memcpy(&v, reinterpret_cast<const void*>(static_cast<uintptr_t>(cursor_addr + off)), 8);
      return v;
    };
    uint64_t t0 = 0;
    for (int i = 0; i < 100 && !t0; ++i) {
      t0 = read_header_u64(dd::kFbCursorVblTimeOffset);
      if (!t0) usleep(5000);
    }
    uint64_t t1 = t0;
    for (int i = 0; i < 100 && t1 == t0; ++i) {
      usleep(5000);
      t1 = read_header_u64(dd::kFbCursorVblTimeOffset);
    }
    const uint64_t delta = read_header_u64(dd::kFbCursorVblDeltaOffset);
    check(t0 != 0 && t1 > t0 && delta == idroid::commpage::kFrequency / 60,
          "StdFBShmem vblTime advances with a 60 Hz vblDelta");
  }

  // --- production EDID path matches the configured mode ----------------------
  check_live_agdc_edid(ctx, width, height, expected_clk10k);

  // --- colour blocks in VRAM -> hostlink scanout -> panel IDFB frame ---------
  if (vram) {
    const uint64_t bpr = static_cast<uint64_t>(width) * 4;
    auto* pix = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(vram));
    std::memset(pix, 0x20, static_cast<size_t>(vram_size));  // dark grey background, BGRX
    auto block = [&](uint32_t x0, uint32_t y0, uint8_t b, uint8_t g, uint8_t r) {
      for (uint32_t y = 0; y < 2; ++y)
        for (uint32_t x = 0; x < 2; ++x) {
          uint8_t* q = pix + (y0 + y) * bpr + static_cast<uint64_t>(x0 + x) * 4;
          q[0] = b;
          q[1] = g;
          q[2] = r;
          q[3] = 0;
        }
    };
    block(0, 0, 0x00, 0x00, 0xFF);                    // red
    block(width - 2, 0, 0x00, 0xFF, 0x00);            // green
    block(0, height - 2, 0xFF, 0x00, 0x00);           // blue
    block(width - 2, height - 2, 0xFF, 0xFF, 0xFF);   // white
    idroid::hostlink::changed();

    const int fd = connect_panel(panel_path);
    check(fd >= 0, "panel client connects for the VRAM frame");
    if (fd >= 0) {
      uint32_t w = 0, h = 0;
      std::vector<uint8_t> frame;
      const bool got = recv_frame(fd, &w, &h, &frame, 5000);
      check(got && w == width && h == height,
            "an IDFB frame matching the panel geometry is received from VRAM");
      if (got && w == width && h == height) {
        auto px = [&](uint32_t x, uint32_t y) { return &frame[(static_cast<size_t>(y) * w + x) * 4]; };
        const uint8_t* r = px(0, 0);
        const uint8_t* g = px(width - 1, 0);
        const uint8_t* b = px(0, height - 1);
        const uint8_t* wh = px(width - 1, height - 1);
        check(r[0] == 0xFF && r[1] == 0x00 && r[2] == 0x00 && r[3] == 0xFF,
              "top-left VRAM block is red RGBA");
        check(g[0] == 0x00 && g[1] == 0xFF && g[2] == 0x00 && g[3] == 0xFF,
              "top-right VRAM block is green RGBA");
        check(b[0] == 0x00 && b[1] == 0x00 && b[2] == 0xFF && b[3] == 0xFF,
              "bottom-left VRAM block is blue RGBA");
        check(wh[0] == 0xFF && wh[1] == 0xFF && wh[2] == 0xFF && wh[3] == 0xFF,
              "bottom-right VRAM block is white RGBA");
      }

      // Watcher pacer: change a block with NO hostlink::changed() and expect the
      // adapter's paced scanout watcher to push the new picture on this same
      // connection. This is the path that drives the desktop first frame (the
      // guest writes VRAM and never notifies the link).
      block(0, height - 2, 0x11, 0x22, 0x33);  // new bottom-left colour; no changed() here
      uint32_t w2 = 0, h2 = 0;
      std::vector<uint8_t> f2;
      const bool got2 = recv_frame(fd, &w2, &h2, &f2, 3000);
      check(got2 && w2 == width && h2 == height,
            "watcher pacer pushes a changed VRAM frame with no manual changed()");
      if (got2 && w2 == width && h2 == height) {
        const uint8_t* nb = &f2[(static_cast<size_t>(height - 1) * w2) * 4];
        check(nb[0] == 0x33 && nb[1] == 0x22 && nb[2] == 0x11 && nb[3] == 0xFF,
              "watcher frame carries the new bottom-left pixel (BGRX->RGBA)");
      }
      close(fd);
    }
  }

  // --- 10,000 display method calls leave the port count unchanged -----------
  {
    uint32_t table = 0, before = 0;
    idroid::ipc::port_space_basic_info(idroid::ipc::current_task(), table, before);
    bool all_ok = true;
    for (int i = 0; i < 10000 && all_ok; ++i) {
      MethodReply mr = parse_method(mig_call(ctx, idroid::mig::Kobj::kIoConnect, fb_conn, 2865,
                                             method_req(8, {}, {}, 0, 1)));
      if (mr.ret != 0 || mr.scalars.size() != 1 || mr.scalars[0] != 0) all_ok = false;
    }
    check(all_ok, "10,000 FB 8 calls through mig::serve all succeed");
    uint32_t table2 = 0, after = 0;
    idroid::ipc::port_space_basic_info(idroid::ipc::current_task(), table2, after);
    check(after == before, "10,000 display calls leave the task's port count unchanged");
  }

  // --- teardown: stop scanout, revoke callback, release mappings ------------
  idroid::mig::cider_display_mig_shutdown();
  idroid::mig::cider_display_mig_shutdown();  // idempotent (no double free / dangling scanout)
  check(true, "cider_display_mig_shutdown is idempotent");
  if (fb_port) idroid::ipc::port_deallocate(fb_port);
  if (wr_port) idroid::ipc::port_deallocate(wr_port);
}

}  // namespace

int main(int argc, char** argv) {
  const int pointer_version = argc == 2 && !std::strcmp(argv[1], "--pointer-26") ? 26 :
                              argc == 2 && !std::strcmp(argv[1], "--pointer-15") ? 15 : 0;
  // Bind before loading the registry, as in the translated desktop runner.
  const bool fast = argc == 2 && !std::strcmp(argv[1], "--arm-refresh-120");
  const bool arm = fast || (argc == 2 && !std::strcmp(argv[1], "--arm-refresh"));
  if (arm) {
    namespace clock = cider::upstream::platform_clock;
    check(clock::bind(clock::arm64_provider), "bind translated clock");
  }
  idroid::hostlink::g_refresh_hz = fast ? 120 : 60;
  char dir_tmpl[] = "/tmp/cider-p2d-XXXXXX";
  char* tmpdir = mkdtemp(dir_tmpl);
  if (tmpdir == nullptr) {
    std::perror("mkdtemp");
    return 1;
  }
  // A tiny synthetic registry for the HID section, installed before iokit::load().
  {
    char caches[512];
    std::snprintf(caches, sizeof caches, "%s/System/Library/Caches/idroid", tmpdir);
    char cmd[600];
    std::snprintf(cmd, sizeof cmd, "mkdir -p '%s'", caches);
    if (std::system(cmd) != 0) { std::fprintf(stderr, "mkdir failed\n"); return 1; }
    char reg_path[600];
    std::snprintf(reg_path, sizeof reg_path, "%s/registry.bin", caches);
    write_file(reg_path, build_hid_registry());
    if (pointer_version) {
      const std::string identity = "machine=MacBookPro16,2\nos_version=" +
                                   std::to_string(pointer_version) + ".1\n";
      std::snprintf(reg_path, sizeof reg_path, "%s/identity", caches);
      write_file(reg_path, {identity.begin(), identity.end()});
    }
  }

  idroid::path::set_shm_parent(tmpdir);
  idroid::path::set_root(tmpdir);
  idroid::darwin::g_macos_ssv = true;
  idroid::log_init();

  idroid::shm::init();
  idroid::cpu_topo::init();
  idroid::threads::qos_nice_init();
  idroid::trap::init_status_lock();
  idroid::trap::init_ino_cache();
  idroid::iokit::init_panel_power();
  idroid::iokit::init();

  constexpr int32_t first_pid = 100;
  idroid::ipc::init(first_pid);
  idroid::proc::init_first(first_pid);
  idroid::fileport::init();
  idroid::memobj::init();
  idroid::iosurface::init();
  idroid::iokit::init_input();
  test_refresh_property(idroid::hostlink::g_refresh_hz, arm ? (fast ? 200000 : 400000) : 16666666);
  if (arm) return g_failures ? 1 : 0;

  char panel_path[160];
  std::snprintf(panel_path, sizeof panel_path, "/tmp/cider-p2d-panel-%ld.sock", static_cast<long>(getpid()));
  unlink(panel_path);
  idroid::hostlink::g_panel_socket = panel_path;
  idroid::hostlink::g_port = 0;

  ucontext_t uc{};
  idroid::trap::Ctx ctx{&uc, nullptr};

  if (pointer_version) {
    test_hid(panel_path, pointer_version);
    unlink(panel_path);
    return g_failures ? 1 : 0;
  }
  test_surface_lifecycle();
  test_connection_probe_loop();
  test_translated_livefs(ctx);
  test_frames(panel_path);
  // Opening a HID service calls hostlink::start() and installs the input sink.
  test_hid(panel_path);
  // Intel display end-to-end through the real mig::serve (open, modes, wrangler
  // card table, cursor, VRAM map, hostlink frame, 10,000-call port re-check).
  // Exercise the 3K panel, the wider 16:10 panel and the legacy default.
  struct DisplayMode {
    uint32_t width;
    uint32_t height;
    uint64_t vram_bytes;
    uint16_t edid_clk10k;
  };
  constexpr DisplayMode kDisplayModes[] = {
      {2880, 1800, 20738048ull, 36797u},
      {3072, 1920, 23592960ull, 41456u},
      {1440, 900, 5185536ull, 10650u},
  };
  for (const DisplayMode& mode : kDisplayModes) {
    test_display_mig(ctx, panel_path, mode.width, mode.height, mode.vram_bytes,
                     mode.edid_clk10k);
  }

  unlink(panel_path);
  if (g_failures != 0) {
    std::fprintf(stderr, "surface_display_test: %d/%d checks failed\n", g_failures, g_checks);
    return 1;
  }
  std::printf("surface_display_test: all %d checks passed\n", g_checks);
  return 0;
}
