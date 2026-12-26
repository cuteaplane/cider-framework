// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace cider::unrosetta2::surface {
constexpr uint32_t fourcc(char a,char b,char c,char d){
  return uint32_t(uint8_t(a))<<24|uint32_t(uint8_t(b))<<16|uint32_t(uint8_t(c))<<8|uint8_t(d);
}
inline constexpr uint32_t bgra=fourcc('B','G','R','A'),rgba=fourcc('R','G','B','A'),
    nv12_video=fourcc('4','2','0','v'),nv12_full=fourcc('4','2','0','f');
inline constexpr uint64_t auto_offset=UINT64_MAX;
struct Plane {
  uint64_t width{},height{},row_bytes{},offset{},size{};
  uint32_t bytes_per_element{};
};
struct Geometry {
  uint32_t format{};
  uint64_t width{},height{},row_bytes{},alloc_size{};
  uint32_t plane_count{}; // zero = nonplanar (effective plane zero)
  std::array<Plane,2> planes{};
};
struct Limits {
  // Cider model defaults, not Apple's device-specific alignment guarantees.
  uint64_t row_alignment=64,plane_alignment=16384,allocation_alignment=16384;
  uint64_t max_dimension=16384,max_surface_bytes=512ull<<20,max_total_bytes=2ull<<30;
  uint32_t max_surfaces=256,max_references=4096;
};
// Fill derived fields (zero stride/size/dimension in a used plane; offset is
// derived only when auto_offset). Strict linear packed RGB and even-size
// bi-planar Y + interleaved chroma; no compression or border pixels.
int layout(const Geometry&,const Limits&,Geometry&) noexcept;

// Versioned *Cider internal* wire, not an Apple trap or IOSurface private ABI.
// v1 LE header: version[0], format[4], width[8], height[16], row[24],
// alloc[32], plane_count[40], reserved[44]. At 48 and 96: width, height,
// row, offset, size (u64), bytes_per_element (u32), reserved (u32).
inline constexpr size_t geometry_wire_size=144;
int decode_geometry(std::span<const std::byte>,Geometry&) noexcept;
int encode_geometry(const Geometry&,std::span<std::byte>) noexcept;

struct Timing {
  uint32_t hfront{},hsync{},hback{},vfront{},vsync{},vback{};
};
struct PanelMode {
  uint64_t width{},height{},refresh_millihz{};
  uint32_t format{bgra};
  Timing timing{};
  uint64_t pixel_clock_hz{}; // zero derive; no timing => clock remains unknown
};
struct PanelGeometry {
  uint64_t width{},height{},refresh_millihz{},htotal{},vtotal{},pixel_clock_hz{};
  Geometry framebuffer;
};
// Pure progressive model. Timings optional; no timings = virtual mode only,
// no physical clock invented. If supplied, clock must equal rounded
// htotal*vtotal*refresh_millihz/1000. No hardware support asserted.
int panel_layout(const PanelMode&,const Limits&,PanelGeometry&) noexcept;

struct Identity {
  uint64_t space{},object{},generation{};
  bool operator==(const Identity&)const=default;
};
struct Caller {
  Identity process;
  uint64_t thread{}; // trusted generation-qualified guest thread
  bool operator==(const Caller&)const=default;
};
struct Handle {
  uint32_t id{};
  uint64_t generation{};
  bool operator==(const Handle&)const=default;
};
struct Status {
  Handle surface;
  Geometry geometry;
  uint32_t seed{},read_locks{},write_locks{},use_count{};
  bool dirty{},presented{};
  Identity display{}; // virtual attachment only; no device object
};
inline constexpr uint32_t next_seed(uint32_t s){return s+uint32_t{1};}
// Status v1 LE: version[0], id[4], generation[8], seed[16], read_locks[20],
// write_locks[24], use_count[28], state flags[32]: dirty=1,presented=2,
// attached=4; reserved[36], display.object[40], display.generation[48],
// geometry at [56]. Never exposes a backing pointer/fd or another process.
inline constexpr size_t status_wire_size=56+geometry_wire_size;
int encode_status(const Status&,std::span<std::byte>) noexcept;

enum class Lock { read_only,read_write };
enum class Action { allocate,release,lock_read,lock_write,unlock_read,unlock_write,
                    retain,release_use,attach,present,detach,query };
struct Effect {
  Action action;
  Caller actor;
  Status before,after;
  Handle previous_presented{}; // presentation swap, same owned display
  uint32_t count{1}; // bulk cleanup on trusted teardown
};
struct GuestOut { uint64_t address{},capacity{}; }; // both zero = omit status copyout
struct Result {int err{};Status status;};

struct Hooks {
  virtual ~Hooks()=default;
  virtual Caller caller()const noexcept=0;
  // All ACL checks use actual guest identity, not guest-supplied flags.
  virtual int authorize(const Caller&,Action,Handle) noexcept=0;
  // Must prove attachment/present rights for this exact virtual generation.
  virtual int authorize_display(const Caller&,Action,const Identity&) noexcept=0;
  virtual int read(uint64_t,std::span<std::byte>) noexcept=0;
  virtual int validate_write(uint64_t,size_t) noexcept=0;
  // For allocate, reserve a zero-initialized guest-owned backing; never reuse
  // another owner's pixel contents.
  // Reserve & stage_write are transactions: validate/pin ALL guest mappings,
  // copy staged bytes, keep allocations/release/lock/present effects private.
  // publish is infallible, abort reverses all reservations (incl. failed hook).
  virtual int reserve(const Effect&) noexcept=0;
  virtual int stage_write(uint64_t,std::span<const std::byte>) noexcept=0;
  virtual void publish() noexcept=0;
  virtual void abort() noexcept=0;
};

// Single trusted virtual process owns this registry; no cross-process lookup,
// import or sharing. Serialized, nonreentrant guest scheduler boundary.
class Registry {
 public:
  Registry(Identity owner,Limits,Hooks&);
  ~Registry(); // caller must complete shutdown() before destroying live state
  Registry(const Registry&)=delete;
  Registry& operator=(const Registry&)=delete;
  Result allocate(const Geometry&,GuestOut={});
  Result allocate_from_guest(uint64_t address,uint64_t size,GuestOut={});
  Result query(Handle,GuestOut={});
  Result release(Handle);
  Result lock(Handle,Lock,GuestOut={});
  Result unlock(Handle,Lock,GuestOut={});
  Result retain(Handle,GuestOut={});
  Result release_use(Handle,GuestOut={});
  Result attach(Handle,const Identity& display,GuestOut={});
  Result present(Handle,const Identity& display,GuestOut={});
  Result detach(Handle,const Identity& display,GuestOut={});
  // Trusted scheduler/display lifecycle only, not guest-dispatch entrypoints.
  // Drop the exact dead thread's locks/holds or exact dead display generation;
  // surfaces remain alive for the owning task.
  int retire_thread(const Caller&);
  int retire_display(const Identity&);
  // Trusted virtual process teardown (not callable by a guest syscall), stages
  // outstanding unlock/release_use/detach/release as one abortable transaction.
  int shutdown();
  size_t live()const noexcept;
  uint64_t allocated_bytes()const noexcept;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
} // namespace cider::unrosetta2::surface
