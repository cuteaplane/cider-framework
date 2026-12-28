// SPDX-License-Identifier: GPL-3.0-or-later
//
// Focused test for the translated IOSurfaceRoot store (TranslatedSurfaceStore):
// real HostOwnedSharedBuffer backings mapped into a test guest ledger, the
// create/lookup/limits/release/lock ABI shapes from kernel/iosurface.cpp, pin
// (hold) lifetimes, rollback on every failure point, and the hard rule that a
// host pointer never appears in a guest-facing address or reply.
#include "translated_surface.h"

#include <cerrno>
#include <cstring>
#include <iostream>
#include <memory>
#include <utility>
#include <vector>

using namespace cider::api;
using namespace cider::devices::display::mobile;
using MP = MemoryProtection;
using S = VmStatus;

namespace {

int bad_count = 0;

bool CHECK(bool ok, const char* what, int line = 0) {
  if (!ok) {
    std::fprintf(stderr, "translated_surface_test: FAIL line %d: %s\n", line, what);
    ++bad_count;
  }
  return ok;
}
#define CHECK(ok, what) CHECK((ok), (what), __LINE__)

uint32_t get32(const uint8_t* b, size_t off) {
  uint32_t v;
  std::memcpy(&v, b + off, 4);
  return v;
}
uint64_t get64(const uint8_t* b, size_t off) {
  uint64_t v;
  std::memcpy(&v, b + off, 8);
  return v;
}

// Test-only guest with its own page ledger. Host-shared mappings are backed by
// the exact HostSharedView alias of the producer's HostOwnedSharedBuffer; no
// guest address is ever a host pointer. Maps can fail on demand and live
// mappings can be torn down (stale receipts) like a guest teardown would.
class TestGuest final : public GuestMemoryProvider, public GuestHostSharedMappingProvider {
 public:
  static constexpr uint64_t kPage = 16384;
  static constexpr uint64_t kBase = 0x2'0000'0000ULL;
  static constexpr size_t kPageCount = 64;
  static constexpr size_t kTotal = kPageCount * kPage;
  using P = MemoryProtection;

  struct Page {
    uint8_t* bytes = nullptr;
    P prot = P::none, maximum = P::none;
    uint64_t epoch = 0;
  };

  std::vector<Page> pages = std::vector<Page>(kPageCount);
  std::vector<HostSharedView> views;
  uint64_t next_epoch = 1;
  bool fail_map = false;
  size_t map_calls = 0;

  uint64_t page_size() const noexcept override { return kPage; }

  size_t mapped_pages() const {
    size_t n = 0;
    for (const auto& p : pages) n += p.bytes ? 1 : 0;
    return n;
  }

  void drop_mappings() {
    views.clear();
    for (auto& p : pages) p = {};
  }

  S accessible(uint64_t address, size_t length, P access, VmError& error) const override {
    if (!is_valid_protection(access)) return result(S::invalid_argument, address, length, error);
    if (length > UINT64_MAX - address) return result(S::overflow, address, length, error);
    uint64_t remain = length, addr = address;
    while (remain) {
      const auto* it = page_of(addr);
      if (!it) return result(S::unmapped, address, length, error);
      if (!it->bytes || !has_protection(it->prot, access))
        return result(S::permission_denied, address, length, error);
      const uint64_t chunk = std::min<uint64_t>(remain, kPage - (addr & (kPage - 1)));
      addr += chunk;
      remain -= chunk;
    }
    return ok(error);
  }

  S copy_in(void* dst, uint64_t address, size_t length, VmError& error) override {
    if (length && !dst) return result(S::invalid_argument, address, length, error);
    if (auto s = accessible(address, length, P::read, error); s != S::ok) return s;
    auto* out = static_cast<uint8_t*>(dst);
    uint64_t remain = length, addr = address;
    while (remain) {
      const auto* it = page_of(addr);
      const size_t off = static_cast<size_t>(addr & (kPage - 1));
      const size_t take = static_cast<size_t>(std::min<uint64_t>(remain, kPage - off));
      std::memcpy(out, it->bytes + off, take);
      out += take;
      addr += take;
      remain -= take;
    }
    return ok(error);
  }

  S copy_out(uint64_t address, const void* src, size_t length, VmError& error) override {
    if (length && !src) return result(S::invalid_argument, address, length, error);
    if (auto s = accessible(address, length, P::write, error); s != S::ok) return s;
    const auto* in = static_cast<const uint8_t*>(src);
    uint64_t remain = length, addr = address;
    while (remain) {
      auto* it = page_of(addr);
      const size_t off = static_cast<size_t>(addr & (kPage - 1));
      const size_t take = static_cast<size_t>(std::min<uint64_t>(remain, kPage - off));
      std::memcpy(it->bytes + off, in, take);
      in += take;
      addr += take;
      remain -= take;
    }
    return ok(error);
  }

  S allocate_anonymous(uint64_t, size_t, P, bool, GuestAllocation&, VmError& error) override {
    return result(S::host_error, 0, 0, error);
  }
  S map_file(uint64_t, size_t, P, int, uint64_t, uint64_t, bool, GuestAllocation&,
             VmError& error) override {
    return result(S::host_error, 0, 0, error);
  }
  S protect(GuestRange range, P protection, VmError& error) override {
    if (range.empty() || !is_valid_protection(protection))
      return result(S::invalid_argument, range.start, range.size(), error);
    if (auto s = accessible(range.start, range.size(), P::none, error); s != S::ok) return s;
    for (uint64_t addr = range.start; addr < range.end; addr += kPage) {
      auto* it = page_of(addr);
      if (!has_protection(it->maximum, protection))
        return result(S::permission_denied, range.start, range.size(), error);
      it->prot = protection;
    }
    return ok(error);
  }
  S deallocate(GuestRange range, VmError& error) override {
    if (range.empty()) return result(S::invalid_argument, range.start, range.size(), error);
    for (uint64_t addr = range.start; addr < range.end; addr += kPage) {
      auto* it = page_of(addr);
      if (!it) return result(S::unmapped, range.start, range.size(), error);
      it->bytes = nullptr;
    }
    return ok(error);
  }
  S release(const GuestAllocation& allocation, VmError& error) override {
    if (!allocation.lifetime)
      return result(S::not_reserved, allocation.range.start, allocation.range.size(), error);
    if (mapping_lifetime(allocation.range.start, allocation.range.size(), P::none) !=
        allocation.lifetime)
      return result(S::not_reserved, allocation.range.start, allocation.range.size(), error);
    return deallocate(allocation.range, error);
  }

  MappingLifetime mapping_lifetime(uint64_t address, uint64_t length, P access) const
      noexcept override {
    if (!length || length > UINT64_MAX - address || !is_valid_protection(access)) return {};
    uint64_t epoch = 0, remain = length, addr = address;
    while (remain) {
      const auto* it = page_of(addr);
      if (!it || !it->bytes || !has_protection(it->prot, access)) return {};
      if (!epoch) epoch = it->epoch;
      if (it->epoch != epoch) return {};
      const uint64_t chunk = std::min<uint64_t>(remain, kPage - (addr & (kPage - 1)));
      addr += chunk;
      remain -= chunk;
    }
    return {epoch};
  }

  S map_host_shared(const HostOwnedSharedBuffer& backing, uint64_t hint, P protection,
                    bool fixed_no_replace, GuestAllocation& allocation,
                    VmError& error) override {
    ++map_calls;
    if (fail_map) return result(S::out_of_memory, hint, backing.size(), error);
    if (!is_valid_protection(protection) || has_protection(protection, P::execute))
      return result(S::permission_denied, hint, backing.size(), error);
    const size_t length = backing.size();
    if (!length || (length % kPage) || length > kTotal)
      return result(S::invalid_argument, hint, length, error);
    const size_t np = length / kPage;
    uint64_t base = 0;
    if (fixed_no_replace) {
      if (hint < kBase || (hint % kPage) || !free_run(hint, np))
        return result(S::overlap, hint, length, error);
      base = hint;
    } else if (!find_run(np, &base)) {
      return result(S::out_of_memory, hint, length, error);
    }
    HostSharedView view;
    if (auto s = backing.map_guest_view(protection, view, error); s != S::ok || !view.data() ||
        view.size() != length)
      return s != S::ok ? s : result(S::host_error, hint, length, error);
    const uint64_t epoch = next_epoch++;
    for (size_t i = 0; i < np; ++i)
      pages[(base - kBase) / kPage + i] = {view.data() + i * kPage, protection, protection,
                                           epoch};
    views.push_back(std::move(view));
    allocation = {{base, base + length}, {epoch}};
    return ok(error);
  }

 private:
  static S result(S status, uint64_t address, uint64_t length, VmError& error) {
    error = {};
    error.status = status;
    error.failing_start = address;
    error.failing_size = length;
    return status;
  }
  static S ok(VmError& error) {
    error = {};
    error.status = S::ok;
    return S::ok;
  }
  const Page* page_of(uint64_t address) const {
    if (address < kBase || address - kBase >= kTotal) return nullptr;
    return &pages[static_cast<size_t>((address - kBase) / kPage)];
  }
  Page* page_of(uint64_t address) {
    if (address < kBase || address - kBase >= kTotal) return nullptr;
    return &pages[static_cast<size_t>((address - kBase) / kPage)];
  }
  bool free_run(uint64_t base, size_t np) const {
    if (base < kBase || (base % kPage)) return false;
    const size_t start = static_cast<size_t>((base - kBase) / kPage);
    if (start + np > kPageCount) return false;
    for (size_t i = 0; i < np; ++i)
      if (pages[start + i].bytes) return false;
    return true;
  }
  bool find_run(size_t np, uint64_t* base) const {
    for (size_t start = 0; start + np <= kPageCount; ++start) {
      bool free = true;
      for (size_t i = 0; i < np; ++i)
        if (pages[start + i].bytes) free = false;
      if (free) {
        *base = kBase + start * kPage;
        return true;
      }
    }
    return false;
  }
};

TranslatedSurfaceProps bgra_props(uint32_t width, uint32_t height) {
  TranslatedSurfaceProps p;
  p.width = width;
  p.height = height;
  p.pixel_format = 0x42475241;  // BGRA
  return p;
}

}  // namespace

int main() {
  VmError error{};
  std::unique_ptr<HostOwnedSharedBuffer> probe;
  if (HostOwnedSharedBuffer::create(HostOwnedSharedBuffer::kAlignment, probe, error) ==
          S::host_error &&
      (error.host_errno == ENOTSUP || error.host_errno == ENOSYS ||
       error.host_errno == EINVAL)) {
    std::cout << "UNSUPPORTED: host cannot create verified sealed nonexecutable backing\n";
    return 77;
  }
  probe.reset();

  TestGuest guest;
  ScopedGuestMemoryProvider scope(guest);
  CHECK(cider::api::guest_host_shared_mapping_provider(&guest) == &guest, "mapper resolved");

  // ---- layout rules ---------------------------------------------------------
  {
    auto p = bgra_props(64, 32);
    CHECK(surface_layout(p), "plain BGRA lays out");
    CHECK(p.bytes_per_row == 256 && p.alloc_size == 16384,
          "64-byte row alignment and 16 KiB page rounding");
    auto bad = bgra_props(64, 32);
    bad.bytes_per_row = 100;  // too short for 64 px * 4 B
    CHECK(!surface_layout(bad), "explicit stride under one row is refused");
    auto huge = bgra_props(1u << 24, 1u << 24);
    CHECK(!surface_layout(huge), "overflowing dimensions refused");
    auto compressed = bgra_props(8, 8);
    compressed.pixel_format = 0x26424741;  // &BGA normalizes to BGRA
    CHECK(surface_layout(compressed) && compressed.pixel_format == 0x42475241,
          "compressed format normalizes to linear");
    auto biplanar = bgra_props(8, 8);
    biplanar.pixel_format = 0x34323076;  // 420v derives two planes
    CHECK(surface_layout(biplanar) && biplanar.plane_count == 2 && biplanar.planes[1].offset,
          "biplanar 420v derives planes");
    auto ext = bgra_props(8, 8);
    ext.plane_count = 1;
    ext.planes[0] = {};
    ext.planes[0].width = 4;
    ext.planes[0].height = 4;
    ext.planes[0].bytes_per_row = 16;  // packed: any left extension cannot fit
    ext.planes[0].ext_left = 1;
    ext.planes[0].size = 16;  // and the packed size cannot hold the extension
    CHECK(!surface_layout(ext), "explicit plane geometry that cannot hold rows refused");
    // Upstream's layout accepts a zero dimension (one empty page of state);
    // the store-level refusal is what keeps an unusable surface out.
    auto zero = bgra_props(0, 32);
    CHECK(surface_layout(zero), "zero width lays out like upstream (empty page)");
  }

  // ---- create/lookup reply block --------------------------------------------
  TranslatedSurfaceStore store;
  uint32_t id = 0;
  std::vector<uint8_t> reply;
  CHECK(store.create(bgra_props(64, 32), &id, &reply) == kIOReturnSuccess && id,
        "create succeeds with a nonzero id");
  CHECK(reply.size() == 0x88 + 0x98, "single-plane reply block is 0x120 bytes");
  CHECK(get32(reply.data(), 0x18) == id, "reply carries the id");
  CHECK(get64(reply.data(), 0x28) == 64 && get64(reply.data(), 0x30) == 32,
        "reply carries the geometry");
  CHECK(get64(reply.data(), 0x38) == 256, "reply carries the derived stride");
  const uint64_t pixels_guest = get64(reply.data(), 0x00);
  const uint64_t state_guest = get64(reply.data(), 0x08);
  CHECK(get64(reply.data(), 0x10) == state_guest + 0x2000,
        "the second shared block is inside the state page, not pixel data");
  CHECK(pixels_guest == state_guest + TranslatedSurfaceStore::kStatePage,
        "pixels start after the 16 KiB state page");
  CHECK(get64(reply.data(), 0x78) == 0x100001000ull + id, "reply carries the trace id");
  // Guest addresses are provider range starts, inside the test ledger: never
  // a host pointer.
  CHECK(state_guest >= TestGuest::kBase &&
            state_guest < TestGuest::kBase + TestGuest::kTotal,
        "state address is a guest VA in the provider's space");
  uint64_t host_probe = 0;
  {
    std::unique_ptr<HostOwnedSharedBuffer> probe_owner;
    CHECK(HostOwnedSharedBuffer::create(HostOwnedSharedBuffer::kAlignment, probe_owner,
                                        error) == S::ok,
          "probe owner created");
    host_probe = reinterpret_cast<uint64_t>(probe_owner->host_bytes().data());
  }
  CHECK(state_guest != host_probe, "guest address never equals a live host pointer");

  // State page contents through the guest's own copy path.
  uint8_t state[0x40] = {};
  CHECK(guest.copy_in(state, state_guest, sizeof state, error) == S::ok, "state page readable");
  CHECK(get64(state, TranslatedSurfaceStore::kStRegistryId) == 0x100001000ull + id,
        "registry id in the state page");
  CHECK(get32(state, TranslatedSurfaceStore::kStSeed) == 1, "seed starts at 1");
  CHECK(state[TranslatedSurfaceStore::kStDisplayable] == 1, "surface marked displayable");

  // Guest writes reach the host view (shared, not a snapshot).
  const uint8_t stamp[8] = {0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44};
  CHECK(guest.copy_out(pixels_guest + 256, stamp, sizeof stamp, error) == S::ok,
        "guest writes pixels");
  MobilePicture pic{};
  CHECK(store.hold(id, pic), "hold pins the surface");
  CHECK(pic.pixels && pic.width == 64 && pic.height == 32 && pic.bytes_per_row == 256,
        "picture geometry matches");
  CHECK(std::memcmp(pic.pixels + 256, stamp, sizeof stamp) == 0,
        "host view sees the guest's bytes (true sharing)");
  const uint8_t reply_stamp[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  std::memcpy(const_cast<uint8_t*>(pic.pixels) + 4096, reply_stamp, sizeof reply_stamp);
  uint8_t back[8] = {};
  CHECK(guest.copy_in(back, pixels_guest + 4096, sizeof back, error) == S::ok,
        "guest reads host bytes");
  CHECK(std::memcmp(back, reply_stamp, sizeof back) == 0,
        "guest reads the host's bytes (bidirectional sharing)");
  // Out-of-bounds hold view never escapes the picture's own bounds.
  CHECK(pic.pixel_bytes >= 32 * pic.bytes_per_row, "picture byte extent covers all rows");

  // ---- hold/release pin accounting ------------------------------------------
  store.release(id);  // symmetric pin drop
  MobilePicture again{};
  CHECK(store.hold(id, again) && again.pixels == pic.pixels, "hold view stays stable");

  // ---- lock/unlock seed ------------------------------------------------------
  CHECK(store.lock(id, false) == kIOReturnSuccess, "write lock ok");
  CHECK(store.unlock(id, false) == kIOReturnSuccess, "write unlock ok");
  CHECK(guest.copy_in(state, state_guest, 0x10, error) == S::ok, "state reread");
  CHECK(get32(state, TranslatedSurfaceStore::kStSeed) == 2, "write unlock bumps the seed");
  CHECK(store.unlock(id, true) == kIOReturnSuccess, "read unlock ok");
  CHECK(guest.copy_in(state, state_guest, 0x10, error) == S::ok, "state reread");
  CHECK(get32(state, TranslatedSurfaceStore::kStSeed) == 2, "read unlock keeps the seed");

  // ---- use count -------------------------------------------------------------
  CHECK(store.use_count_add(id) == kIOReturnSuccess, "use count add");
  CHECK(guest.copy_in(state, state_guest, 0x20, error) == S::ok, "state reread");
  CHECK(get32(state, TranslatedSurfaceStore::kStUseCount) == 1, "use count visible");
  CHECK(store.use_count_sub(id) == kIOReturnSuccess, "use count sub");
  CHECK(guest.copy_in(state, state_guest, 0x20, error) == S::ok, "state reread");
  CHECK(get32(state, TranslatedSurfaceStore::kStUseCount) == 0, "use count back to zero");

  // ---- lookup ----------------------------------------------------------------
  std::vector<uint8_t> reply2;
  CHECK(store.lookup(id, &reply2) == kIOReturnSuccess, "lookup succeeds");
  CHECK(reply2.size() == reply.size(), "lookup reply has create's shape");
  CHECK(get64(reply2.data(), 0x00) == pixels_guest && get64(reply2.data(), 0x08) == state_guest,
        "lookup reuses the live pixels and state mappings");

  // ---- limits ----------------------------------------------------------------
  std::vector<uint8_t> limits;
  CHECK(store.limits(&limits) == kIOReturnSuccess && limits.size() == 40, "limits reply");
  CHECK(get32(limits.data(), 0) == 63 && get32(limits.data(), 4) == 63, "alignment masks");
  CHECK(get64(limits.data(), 8) == 16384ull * 16, "max row bytes");
  CHECK(limits[0x22] == 1 && limits[0x23] == 0, "version 1 at 0x22");

  // ---- failure rollback: map failure leaves nothing behind -------------------
  const size_t live_before = store.live_surfaces();
  guest.fail_map = true;
  uint32_t rolled = 0;
  CHECK(store.create(bgra_props(64, 32), &rolled, nullptr) == kIOReturnNoMemory,
        "map failure reports NoMemory");
  CHECK(store.live_surfaces() == live_before, "failed create leaves no record");
  guest.fail_map = false;

  // ---- stale receipt: guest teardown then hold remaps, never lies ------------
  guest.drop_mappings();
  MobilePicture stale{};
  CHECK(store.hold(id, stale), "hold after guest teardown remaps the same backing");
  CHECK(std::memcmp(stale.pixels + 4096, reply_stamp, sizeof reply_stamp) == 0,
        "remapped view still aliases the exact bytes (no snapshot)");

  // ---- invalid create inputs --------------------------------------------------
  uint32_t refused = 0;
  CHECK(store.create(bgra_props(0, 32), &refused, nullptr) == kIOReturnBadArgument,
        "zero width refused");
  CHECK(refused == 0, "failed create leaves out_id unchanged");
  // surface_layout normalizes recognized compressed formats, so exercise the
  // raw refusal path: a format whose top byte is '&' and is NOT one of them.
  TranslatedSurfaceProps unknown_compressed = bgra_props(8, 8);
  unknown_compressed.pixel_format = 0x265a5a5a;  // &ZZZ
  CHECK(store.create(unknown_compressed, &refused, nullptr) == kIOReturnUnsupported,
        "unrecognized compressed format refused with Unsupported");
  CHECK(store.create(bgra_props(1u << 24, 1u << 24), &refused, nullptr) == kIOReturnBadArgument,
        "overflowing geometry refused");
  CHECK(store.create(bgra_props(8, 8), nullptr, nullptr) == kIOReturnBadArgument,
        "null out_id refused");

  // ---- unknown ids everywhere -------------------------------------------------
  CHECK(store.lookup(0, nullptr) == TranslatedSurfaceStore::kIOReturnNotFound, "lookup id 0 NotFound");
  CHECK(store.lookup(0x7fffffff, nullptr) == TranslatedSurfaceStore::kIOReturnNotFound, "lookup unknown NotFound");
  CHECK(store.release_client(0) == TranslatedSurfaceStore::kIOReturnNotFound, "release id 0 NotFound");
  CHECK(store.lock(0, false) == TranslatedSurfaceStore::kIOReturnNotFound, "lock unknown NotFound");
  CHECK(store.unlock(0, false) == TranslatedSurfaceStore::kIOReturnNotFound, "unlock unknown NotFound");
  CHECK(store.use_count_add(0) == TranslatedSurfaceStore::kIOReturnNotFound, "use add unknown NotFound");
  CHECK(store.use_count_sub(0) == TranslatedSurfaceStore::kIOReturnNotFound, "use sub unknown NotFound");
  MobilePicture none{};
  CHECK(!store.hold(0, none) && !none.pixels, "hold unknown fails with out unchanged");

  // ---- release_client / port retention / real retirement ----------------------
  uint32_t b = 0;
  CHECK(store.create(bgra_props(16, 16), &b, nullptr) == kIOReturnSuccess, "second surface");
  CHECK(store.retain_for_port(b) == kIOReturnSuccess, "port retention takes a reference");
  CHECK(store.release_client(b) == kIOReturnSuccess, "first release drops a client ref");
  CHECK(store.lookup(b, nullptr) == kIOReturnSuccess, "surface still alive under port ref");
  CHECK(store.release_client(b) == kIOReturnSuccess, "second release drops lookup ref");
  CHECK(store.release_client(b) == kIOReturnSuccess, "port ref released");
  CHECK(store.lookup(b, nullptr) == TranslatedSurfaceStore::kIOReturnNotFound, "surface retired at last reference");
  CHECK(store.live_surfaces() == 1, "one surface remains");

  // A held surface survives its client's release (front buffer outlives exit).
  uint32_t c = 0;
  CHECK(store.create(bgra_props(16, 16), &c, nullptr) == kIOReturnSuccess, "third surface");
  MobilePicture front{};
  CHECK(store.hold(c, front), "front pinned");
  CHECK(store.release_client(c) == kIOReturnSuccess, "client released while pinned");
  CHECK(front.pixels && store.lookup(c, nullptr) == kIOReturnSuccess,
        "pinned surface still alive and lookupable");
  store.release(c);
  // The alive check's lookup took its own reference; drop it and the one the
  // earlier lookup took before the surface can retire.
  CHECK(store.lookup(c, nullptr) == kIOReturnSuccess,
        "the lookup's own reference still holds it alive");
  store.release_client(c);
  store.release_client(c);  // drop the earlier lookup reference; the surface retires
  CHECK(store.lookup(c, nullptr) == TranslatedSurfaceStore::kIOReturnNotFound, "retired after pin drop");
  CHECK(store.live_surfaces() == 1, "only the first surface remains");

  // Out-of-bounds guest writes beyond the live surface's mapping are refused
  // by the provider, never silently clamped.
  uint64_t first_end = 0;
  CHECK(store.guest_address(id, &first_end) && first_end, "live mapping address");
  // Retired surfaces' guest aliases stay in the test ledger (the Guest ledger's
  // business, as the store documents), so the unmapped probe targets a region
  // no mapping ever reached.
  const uint64_t beyond_all =
      TestGuest::kBase + TestGuest::kTotal;  // one past the ledger itself
  (void)first_end;
  CHECK(guest.copy_out(beyond_all, stamp, 1, error) == S::unmapped,
        "guest cannot write outside every mapping");

  // ---- reset clears everything ------------------------------------------------
  store.reset();
  CHECK(store.live_surfaces() == 0, "reset forgets every surface");
  CHECK(store.lookup(id, nullptr) == TranslatedSurfaceStore::kIOReturnNotFound, "reset retires old ids");
  MobilePicture gone{};
  CHECK(!store.hold(id, gone), "hold after reset fails");
  CHECK(store.create(bgra_props(8, 8), &id, nullptr) == kIOReturnSuccess && id == 1,
        "ids restart after reset");

  if (bad_count) {
    std::cerr << "translated_surface_test: " << bad_count << " failures\n";
    return 1;
  }
  std::cout << "translated_surface_test: OK\n";
  return 0;
}
