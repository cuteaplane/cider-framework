// SPDX-License-Identifier: GPL-3.0-or-later
//
// Translated IOSurfaceRoot store: the MobileSurfaceSource for the ARM64e
// translated display adapter. Creates and resolves guest IOSurfaces backed by
// real HostOwnedSharedBuffer storage shared into the current Guest through the
// provider's GuestHostSharedMappingProvider capability.
//
// Rules carried over from kernel/iosurface.cpp's layout and reply ABI:
//   * one 16 KiB shared state page precedes the pixels, then the pixels at
//     their derived layout (64-byte row alignment, 16 KiB backing alignment);
//   * a create/lookup reply is the 0x88 + n*0x98 lock-result block with
//     guest state-page addresses at 0x00/0x08/0x10 and the geometry fields;
//   * id allocation continues the upstream numbering and never returns 0.
//
// Rules carried over from api/host_shared_buffer.h and device_shared_buffer.h:
//   * the guest receives only a provider range start (a guest VA). Host bytes
//     are a separate capability of the same sealed backing; a host pointer is
//     never cast from or into a guest address and never serialized anywhere;
//   * every mapping receipt is revalidated against the provider that owns it
//     (mapping_lifetime) before its guest address is handed out or its
//     backing is released; a stale receipt is inert, never guessed at;
//   * no snapshot: the backing is created once per surface and every view --
//     host or guest -- aliases those exact bytes;
//   * any failed step rolls back completely (no id, no mapping, no state);
//     failure outputs are unchanged.
//
// This store is called only around a stopped-guest dispatch boundary on the
// display connection thread. It pins MobilePicture views (hold/release) so
// MobileDisplay's swap path can present them; pins are counted and the bytes
// stay valid until the matching release or store teardown.
#pragma once

#include "api/guest_memory_provider.h"
#include "api/host_shared_buffer.h"
#include "mobile_display.h"

#include <memory>
#include <mutex>
#include <vector>

namespace cider::devices::display::mobile {

// Same derived layout as idroid::iosurface::Props (kernel/iosurface.h), copied
// as a value type so display code never includes kernel headers.
struct TranslatedSurfaceProps {
  uint64_t width = 0, height = 0, bytes_per_row = 0, alloc_size = 0;
  uint32_t pixel_format = 0, plane_count = 0, cache_mode = 0;
  uint16_t bytes_per_element = 0;
  uint8_t element_width = 0, element_height = 0;
  uint64_t offset = 0;  // byte offset of visible pixel (0,0); nonplanar only
  struct Plane {
    uint64_t width = 0, height = 0, offset = 0, bytes_per_row = 0, size = 0;
    uint16_t bytes_per_element = 0;
    uint8_t element_width = 0, element_height = 0;
    uint64_t base = 0;
    bool has_base = false, has_offset = false;
    uint32_t ext_left = 0, ext_right = 0, ext_top = 0, ext_bottom = 0;
  };
  Plane planes[4];
};

// Derives missing stride/size fields and validates the explicit ones exactly
// like kernel/iosurface.cpp (compress_normalize for the recognized compressed
// formats, bipe/planar layouts, 64-byte row alignment, 2 GiB bounds, overlap
// checks). True with `p` rewritten to the effective layout.
bool surface_layout(TranslatedSurfaceProps& p) noexcept;

// One live surface: the sealed backing, its guest mapping receipt and the
// serialized state page (kernel/iosurface.cpp's create/lookup reply ABI).
struct TranslatedSurface {
  uint32_t id = 0;
  TranslatedSurfaceProps props{};
  std::unique_ptr<api::HostOwnedSharedBuffer> backing;
  api::GuestAllocation mapped{};
  uint64_t state_guest = 0, pixels_guest = 0;
  uint32_t seed = 1;
  uint32_t client_refs = 0;  // create/lookup references
  uint32_t pins = 0;         // MobileSurfaceSource hold depth
};

// The translated IOSurface owner. One instance per translated Guest display
// connection. Methods return kIOReturn* codes; error outputs are unchanged.
class TranslatedSurfaceStore final : public MobileSurfaceSource {
 public:
  static constexpr uint64_t kStatePage = 0x4000;       // shared state before pixels
  static constexpr uint64_t kState2 = 0x2000;          // second shared block
  static constexpr uint64_t kRowAlign = 64;            // layout row alignment
  static constexpr uint64_t kStRegistryId = 0x0, kStSeed = 0xc, kStUseCount = 0x18,
                            kStAttachSeed = 0x20, kStAttachSize = 0x28,
                            kStDisplayable = 0x2d, kStBulkMac = 0x30, kStBulkIos = 0x34;
  static constexpr uint32_t kMaxSurfaces = 4096;
  static constexpr uint64_t kMaxSurfaceBytes = 512ull << 20;  // store-level cap

  // Unknown surface id. mobile_display.h stops at NoSpace; upstream's
  // intel_display.h carries NotFound for the display half of the same
  // namespace tree, so the same code is reused here.
  static constexpr int32_t kIOReturnNotFound = static_cast<int32_t>(0xe00002f0);

  // The store holds no provider pointer: every method resolves the current
  // translated Guest's provider/mapper capability at its own stopped-guest
  // dispatch boundary, exactly like DeviceSharedFramebuffer does. This keeps
  // a stale or torn-down Guest from being touched through a remembered
  // pointer; a surface created under one Guest has its guest address
  // revalidated (mapping_lifetime) before it is handed out again.
  TranslatedSurfaceStore() = default;
  ~TranslatedSurfaceStore() override;
  TranslatedSurfaceStore(const TranslatedSurfaceStore&) = delete;
  TranslatedSurfaceStore& operator=(const TranslatedSurfaceStore&) = delete;

  // ---- IOSurfaceRoot user-client methods (kernel/iosurface.cpp selectors) --
  // Selector 0. Validates and lays out props, allocates the state page +
  // pixels backing, maps it into the current Guest, zeroes the state page,
  // and returns the create/lookup lock-result block. Returns the new id in
  // *out_id. The guest addresses in the reply are provider range starts.
  // No compressed ('&'-format) surface is ever created: the caller retries
  // with a linear one exactly like kernel/iosurface.cpp teaches WebKit to.
  int32_t create(const TranslatedSurfaceProps& props, uint32_t* out_id,
                 std::vector<uint8_t>* struct_out);

  // Selector 4 / 34. Same reply block as create for an existing id.
  int32_t lookup(uint32_t id, std::vector<uint8_t>* struct_out);

  // Selector 13 (limits). masks[2], then u64 16384*16 / 16384 / 16384,
  // u16 version 1 at 0x22 -- byte-identical to upstream's reply.
  int32_t limits(std::vector<uint8_t>* struct_out);

  // Trap 5 (client release of one create/lookup reference). The surface dies
  // when its last reference goes; display pins keep the backing alive until
  // released, and a surface with pins outlives its client refs (the front
  // buffer is presented while the client may be gone).
  int32_t release_client(uint32_t id);

  // Traps 2/3 (lock/unlock). Bumps the seed on a write unlock and reports the
  // seed like upstream. Unknown id: kIOReturnNotFound.
  int32_t lock(uint32_t id, bool read_only);
  int32_t unlock(uint32_t id, bool read_only);

  // Current seed of an id (kernel/iosurface.cpp kStSeed).  The lock/unlock
  // trap ABI reports it through the caller's seed* output pointer; NotFound
  // leaves *out unchanged.
  int32_t seed(uint32_t id, uint32_t* out) const;

  // Traps 0/1 (use count). Honest NotFound, saturating add.
  int32_t use_count_add(uint32_t id);
  int32_t use_count_sub(uint32_t id);

  // Selector 35 (create a mach port for an id): one client reference until
  // the port's last send right goes (the adapter pairs it with
  // release_client). kIOReturnNotFound for an unknown id.
  int32_t retain_for_port(uint32_t id);

  // ---- MobileSurfaceSource (MobileDisplay's SwapEnd path) ------------------
  // hold() pins the surface and fills a host-owned picture of its pixels; the
  // view stays valid until release(id) drops this module's pin. Unknown id or
  // a layout the picture cannot express: false, out unchanged.
  bool hold(uint32_t id, MobilePicture& out) override;
  void release(uint32_t id) override;

  // ---- lifecycle -----------------------------------------------------------
  // Drops host ownership of every surface and forgets all records. Guest
  // mappings belong to the Guest ledger; this never claims their release.
  void reset();

  size_t live_surfaces() const;
  // True when `id` is live and its guest mapping is still owned by the
  // current provider at the requested protection (stopped-guest boundary).
  bool guest_address(uint32_t id, uint64_t* out) const;

 private:
  struct Entry {
    TranslatedSurface surface;
    bool used = false;
  };

  TranslatedSurface* find(uint32_t id);
  const TranslatedSurface* find(uint32_t id) const;

  mutable std::mutex mu_;
  Entry slots_[kMaxSurfaces] = {};
  // The next id a create would take; ids are dense and skip 0 (upstream's
  // counter behaviour) but placement always goes to the first free slot.
  uint32_t next_id_ = 1;
  uint32_t live_ = 0;
};

}  // namespace cider::devices::display::mobile
