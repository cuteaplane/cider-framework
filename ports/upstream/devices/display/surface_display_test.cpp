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

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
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
  enum T { kDict, kArray, kNumber, kSymbol, kString } t = kNumber;
  uint64_t num = 0;
  std::string s;          // symbol/string bytes
  std::string key;        // dict member's key (unused when emitted as a value)
  std::vector<Os> items;  // dict values (each carrying its key) or array items

  static Os Num(uint64_t v) { Os o; o.t = kNumber; o.num = v; return o; }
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
    case Os::kNumber:
      emit_word(out, 0x04000000u | end | 64u);
      emit_bytes_padded(out, &v.num, 8);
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
int find_node_by_class(const char* cls) {
  // The synthetic registry keeps its nodes at fixed positions after the root:
  // 0 Root, 1 device-tree?no, then children in order.  Use 2800 to learn the
  // class of each object port instead -- but that needs a port.  Simpler: the
  // registry is tiny and ordered, so probe known indices with 2800.
  for (int i = 0; i < 8; ++i) {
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
    if (name == cls) return i;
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
  auto hid_node = [](const char* name, uint64_t id, uint64_t page, uint64_t usage) {
    return Os::Dict({
        Os::Field("name", Os::Sym(name)),
        Os::Field("class", Os::Sym("IOHIDEventService")),
        Os::Field("chain", Os::Arr({Os::Sym("IOHIDEventService"), Os::Sym("IOService"),
                                    Os::Sym("IORegistryEntry"), Os::Sym("OSObject")})),
        Os::Field("id", Os::Num(id)),
        Os::Field("planes", Os::Num(1)),
        Os::Field("props", Os::Dict({Os::Field("IOClass", Os::Str("IOHIDEventService")),
                                     Os::Field("PrimaryUsagePage", Os::Num(page)),
                                     Os::Field("PrimaryUsage", Os::Num(usage))})),
    });
  };
  Os kb = hid_node("keyboard", 0x200, 0x01, 0x06);   // GenericDesktop / Keyboard
  Os ptr = hid_node("pointer", 0x201, 0x01, 0x02);   // GenericDesktop / Pointer
  Os hidsys = Os::Dict({
      Os::Field("name", Os::Sym("IOHIDSystem")),
      Os::Field("class", Os::Sym("IOHIDSystem")),
      Os::Field("chain", Os::Arr({Os::Sym("IOHIDSystem"), Os::Sym("IOService"), Os::Sym("IORegistryEntry"),
                                  Os::Sym("OSObject")})),
      Os::Field("id", Os::Num(0x202)),
      Os::Field("planes", Os::Num(1)),
      Os::Field("props", Os::Dict({Os::Field("IOClass", Os::Str("IOHIDSystem"))})),
  });
  Os root = Os::Dict({
      Os::Field("name", Os::Sym("Root")),
      Os::Field("class", Os::Sym("IORegistryEntry")),
      Os::Field("chain", Os::Arr({Os::Sym("IORegistryEntry"), Os::Sym("OSObject")})),
      Os::Field("id", Os::Num(0)),
      Os::Field("planes", Os::Num(3)),
      Os::Field("children", Os::Arr({kb, ptr, hidsys})),
  });
  return serialize(root);
}

void write_file(const char* path, const std::vector<uint8_t>& bytes) {
  FILE* f = std::fopen(path, "wb");
  if (!f) return;
  std::fwrite(bytes.data(), 1, bytes.size(), f);
  std::fclose(f);
}

// The HID section: the registry must already be installed and iokit::load done
// (both happen in main before any iokit::serve call).
void test_hid(const char* panel_path) {
  int kb_node = find_node_by_class("IOHIDEventService");  // first match: keyboard (usage 0x01/0x06)
  check(kb_node >= 0, "the synthetic registry has an IOHIDEventService keyboard");
  if (kb_node < 0) return;

  // Open the keyboard service ('esuc').
  idroid::mig::ReplySpec open_out;
  InlineBuf open_buf;
  open_buf.u32(0x65737563u);  // kHidEventServiceClientType 'esuc'
  idroid::mig::Request open_rq = make_request(2862, idroid::mig::Kobj::kIoObject, kb_node, &open_buf);
  check(idroid::iokit::serve(idroid::mig::Kobj::kIoObject, open_rq, open_out) && !open_out.ports.empty(),
        "open IOHIDEventService keyboard succeeds");
  if (open_out.ports.empty()) return;
  const uint32_t kb_conn_port = open_out.ports[0];
  uint64_t kb_conn = ~0ull;
  idroid::ipc::kobject_of(kb_conn_port, &kb_conn);

  // Map the event queue and set a notification port.
  uint64_t queue_addr = 0, queue_size = 0;
  {
    InlineBuf b;
    b.u32(0);  // memory type 0
    idroid::mig::ReplySpec m;
    idroid::mig::Request r = make_request(2863, idroid::mig::Kobj::kIoConnect, kb_conn, &b);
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
    idroid::mig::Request r = make_request(2818, idroid::mig::Kobj::kIoConnect, kb_conn, &b);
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

  // Feed input through the real panel link: a key down then up.
  int in_fd = connect_panel(panel_path);
  check(in_fd >= 0, "HID input client connects to the panel socket");
  if (in_fd < 0) return;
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
  idroid::ipc::port_deallocate(kb_conn_port);
}

}  // namespace

int main() {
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

  char panel_path[160];
  std::snprintf(panel_path, sizeof panel_path, "/tmp/cider-p2d-panel-%ld.sock", static_cast<long>(getpid()));
  unlink(panel_path);
  idroid::hostlink::g_panel_socket = panel_path;
  idroid::hostlink::g_port = 0;
  idroid::hostlink::g_refresh_hz = 60;

  test_surface_lifecycle();
  test_connection_probe_loop();
  test_frames(panel_path);
  // Opening a HID service calls hostlink::start() and installs the input sink.
  test_hid(panel_path);

  unlink(panel_path);
  if (g_failures != 0) {
    std::fprintf(stderr, "surface_display_test: %d/%d checks failed\n", g_failures, g_checks);
    return 1;
  }
  std::printf("surface_display_test: all %d checks passed\n", g_checks);
  return 0;
}
