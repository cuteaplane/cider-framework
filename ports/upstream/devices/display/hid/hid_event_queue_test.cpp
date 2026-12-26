// SPDX-License-Identifier: GPL-3.0-or-later
//
// Focused boundary test for the translated IOHIDEventService queue module:
// host-owned shared backing mapped into a guest provider (never a host
// pointer), circular queue/notification semantics, WindowServer's exact 2865
// argument layout, and the HID event byte encoders.

#include "hid_event_queue.h"

#include <array>
#include <cstdio>
#include <cstring>
#include <memory>
#include <utility>
#include <vector>

using namespace cider::api;
using namespace cider::devices::display::hid;

namespace {

int bad_count = 0;

bool check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "hid_event_queue_test: FAIL %s\n", what);
    ++bad_count;
  }
  return ok;
}

uint32_t le32(const uint8_t* p) {
  uint32_t v = 0;
  std::memcpy(&v, p, 4);
  return v;
}

void put32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
  std::memcpy(b.data() + off, &v, 4);
}

uint64_t le64(const uint8_t* p) {
  uint64_t v = 0;
  std::memcpy(&v, p, 8);
  return v;
}

// Test-only guest with its own page ledger.  Host-shared mappings are backed
// by the exact HostSharedView alias of the producer's HostOwnedSharedBuffer;
// no guest address is ever a host pointer.
class TestGuest final : public GuestMemoryProvider, public GuestHostSharedMappingProvider {
 public:
  static constexpr uint64_t kPage = 16384;
  static constexpr uint64_t kBase = 0x2'0000'0000ULL;
  static constexpr size_t kPageCount = 16;
  static constexpr size_t kTotal = kPageCount * kPage;
  using P = MemoryProtection;
  using S = VmStatus;

  struct Page {
    uint8_t* bytes = nullptr;
    P prot = P::none, maximum = P::none;
    uint64_t epoch = 0;
  };

  std::array<Page, kPageCount> pages{};
  std::vector<HostSharedView> views;
  uint64_t next_epoch = 1;
  bool fail_map = false;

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
      const auto it = page_of(addr);
      if (!it) return result(S::unmapped, address, length, error);
      if (!it->bytes || !has_protection(it->prot, access))
        return result(S::permission_denied, address, length, error);
      const uint64_t chunk = std::min(remain, kPage - (addr & (kPage - 1)));
      addr += chunk;
      remain -= chunk;
    }
    error = {};
    error.status = S::ok;
    return S::ok;
  }

  S copy_in(void* dst, uint64_t address, size_t length, VmError& error) override {
    if (length && !dst) return result(S::invalid_argument, address, length, error);
    if (auto s = accessible(address, length, P::read, error); s != S::ok) return s;
    auto* out = static_cast<uint8_t*>(dst);
    uint64_t remain = length, addr = address;
    while (remain) {
      const auto it = page_of(addr);
      const size_t off = static_cast<size_t>(addr & (kPage - 1));
      const size_t take = static_cast<size_t>(std::min<uint64_t>(remain, kPage - off));
      std::memcpy(out, it->bytes + off, take);
      out += take;
      addr += take;
      remain -= take;
    }
    error = {};
    error.status = S::ok;
    return S::ok;
  }

  S copy_out(uint64_t address, const void* src, size_t length, VmError& error) override {
    if (length && !src) return result(S::invalid_argument, address, length, error);
    if (auto s = accessible(address, length, P::write, error); s != S::ok) return s;
    const auto* in = static_cast<const uint8_t*>(src);
    uint64_t remain = length, addr = address;
    while (remain) {
      const auto it = page_of(addr);
      const size_t off = static_cast<size_t>(addr & (kPage - 1));
      const size_t take = static_cast<size_t>(std::min<uint64_t>(remain, kPage - off));
      std::memcpy(it->bytes + off, in, take);
      in += take;
      addr += take;
      remain -= take;
    }
    error = {};
    error.status = S::ok;
    return S::ok;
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
    uint64_t addr = range.start;
    while (addr < range.end) {
      auto* it = page_of(addr);
      if (!it || !has_protection(it->maximum, protection))
        return result(S::permission_denied, range.start, range.size(), error);
      it->prot = protection;
      addr += kPage;
    }
    error = {};
    error.status = S::ok;
    return S::ok;
  }
  S deallocate(GuestRange range, VmError& error) override {
    if (range.empty()) return result(S::invalid_argument, range.start, range.size(), error);
    uint64_t addr = range.start;
    while (addr < range.end) {
      auto* it = page_of(addr);
      if (!it) return result(S::unmapped, range.start, range.size(), error);
      it->bytes = nullptr;
      addr += kPage;
    }
    error = {};
    error.status = S::ok;
    return S::ok;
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
      const auto it = page_of(addr);
      if (!it || !it->bytes || !has_protection(it->prot, access)) return {};
      if (!epoch) epoch = it->epoch;
      if (it->epoch != epoch) return {};
      const uint64_t chunk = std::min(remain, kPage - (addr & (kPage - 1)));
      addr += chunk;
      remain -= chunk;
    }
    return {epoch};
  }

  S map_host_shared(const HostOwnedSharedBuffer& backing, uint64_t hint, P protection,
                    bool fixed_no_replace, GuestAllocation& allocation,
                    VmError& error) override {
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
    for (size_t i = 0; i < np; ++i) {
      pages[(base - kBase) / kPage + i] = {view.data() + i * kPage, protection, protection, epoch};
    }
    views.push_back(std::move(view));
    allocation = {{base, base + length}, {epoch}};
    error = {};
    error.status = S::ok;
    return S::ok;
  }

 private:
  static S result(S status, uint64_t address, uint64_t length, VmError& error) {
    error = {};
    error.status = status;
    error.failing_start = address;
    error.failing_size = length;
    return status;
  }
  const Page* page_of(uint64_t address) const {
    if (address < kBase || address - kBase >= kTotal) return nullptr;
    return &pages[(address - kBase) / kPage];
  }
  Page* page_of(uint64_t address) {
    if (address < kBase || address - kBase >= kTotal) return nullptr;
    return &pages[(address - kBase) / kPage];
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
        if (pages[start + i].bytes) {
          free = false;
          break;
        }
      if (free) {
        *base = kBase + start * kPage;
        return true;
      }
    }
    return false;
  }
};

struct WakeLog {
  int count = 0;
  uint32_t last = 0;
};
void record_wake(void* ctx, uint32_t port) {
  auto* log = static_cast<WakeLog*>(ctx);
  ++log->count;
  log->last = port;
}

bool guest_u32(TestGuest& g, uint64_t addr, uint32_t* out) {
  VmError e{};
  return g.copy_in(out, addr, 4, e) == TestGuest::S::ok;
}
bool guest_write_u32(TestGuest& g, uint64_t addr, uint32_t v) {
  VmError e{};
  return g.copy_out(addr, &v, 4, e) == TestGuest::S::ok;
}

std::vector<uint8_t> entry_at(TestGuest& g, uint64_t base, uint32_t head) {
  std::vector<uint8_t> out;
  uint32_t size = 0;
  if (!guest_u32(g, base + kHidQueueHeaderBytes + head, &size)) return out;
  out.resize(size);
  if (size) {
    VmError e{};
    if (g.copy_in(out.data(), base + kHidQueueHeaderBytes + head + 4, size, e) !=
        TestGuest::S::ok)
      out.clear();
  }
  return out;
}

void test_mapping_and_notification() {
  VmError error{};
  TestGuest guest;
  EventQueue q;
  check(!q.open(), "a queue is not open before create()");
  check(!q.enqueue_key(0x200, 0x07, 0x04, true, 1), "no entries without backing or port");
  check(!q.mapped_for_guest(guest, nullptr, nullptr, error), "mapping needs outputs");

  uint64_t addr = 0, size = 0;
  check(!q.mapped_for_guest(guest, &addr, &size, error), "mapping before create fails");
  check(q.create(), "host-owned queue creation succeeds");
  check(q.open() && q.size() == kHidQueueBytes, "queue is open at kHidQueueBytes");
  {
    ScopedGuestMemoryProvider scope(guest);
    check(guest_host_shared_mapping_provider(&guest) == &guest,
          "test provider exposes host-shared mapping");
    check(q.mapped_for_guest(guest, &addr, &size, error),
          "queue maps through the guest host-shared provider");
    check(addr >= TestGuest::kBase && addr + size <= TestGuest::kBase + TestGuest::kTotal &&
              (addr % TestGuest::kPage) == 0,
          "returned address is a guest VA in the provider's ledger");
    check(size == kHidQueueBytes, "mapping size is the whole queue");
    check(guest.mapped_pages() == kHidQueueBytes / TestGuest::kPage,
          "guest ledger owns exactly the four queue pages");
    uint32_t header[3] = {};
    VmError e{};
    check(guest.copy_in(header, addr, sizeof header, e) == TestGuest::S::ok,
          "guest reads queue header");
    check(header[0] == kHidQueueSize && header[1] == 0 && header[2] == 0,
          "header carries queueSize and empty head/tail");

    uint64_t addr2 = 0, size2 = 0;
    check(q.mapped_for_guest(guest, &addr2, &size2, error) && addr2 == addr && size2 == size,
          "repeated mapping reuses the live guest address");
    check(guest.mapped_pages() == kHidQueueBytes / TestGuest::kPage,
          "repeated mapping does not allocate another guest range");
  }

  TestGuest guest2;
  uint64_t addr2 = 0, size2 = 0;
  {
    ScopedGuestMemoryProvider scope(guest2);
    check(q.mapped_for_guest(guest2, &addr2, &size2, error) && size2 == kHidQueueBytes,
          "a second guest ledger maps the same backing");
    check(guest2.mapped_pages() == kHidQueueBytes / TestGuest::kPage,
          "second guest owns its own four queue pages");
  }

  WakeLog log;
  q.set_notifier(&record_wake, &log);
  check(!q.enqueue_key(0x200, 0x07, 0x04, true, 10),
        "events are not queued before a notification port");
  q.set_wake_port(0x1234);
  check(q.enqueue_key(0x200, 0x07, 0x04, true, 10), "first key event enqueues");
  check(log.count == 1 && log.last == 0x1234,
        "empty-to-nonempty queues the registered notification port");
  uint32_t head = 0, tail = 0;
  check(guest_u32(guest, addr + 4, &head) && guest_u32(guest, addr + 8, &tail),
        "guest reads head/tail after first enqueue");
  check(head == 0 && tail == 4 + 60, "tail advances by size + entry header, head stays");
  {
    uint32_t t2 = 0;
    check(guest_u32(guest2, addr2 + 8, &t2) && t2 == tail,
          "shared backing exposes tail to the second guest");
    auto bytes2 = entry_at(guest2, addr2, 0);
    check(bytes2.size() == 60, "second guest reads the same entry");
  }
  auto ev = entry_at(guest, addr, 0);
  check(ev.size() == 60, "first key event serializes to 60 bytes");
  if (ev.size() == 60) {
    check(le64(ev.data()) == 10 && le64(ev.data() + 8) == 0x200,
          "key header timestamp and sender");
    check(le32(ev.data() + 16) == kHidOptAbsolute && le32(ev.data() + 20) == 0 &&
              le32(ev.data() + 24) == 1,
          "key header options/attribute_length/event_count");
    check(le32(ev.data() + 28) == 32 && le32(ev.data() + 32) == 3 &&
              le32(ev.data() + 36) == kHidOptAbsolute,
          "keyboard data size/type/options");
    uint16_t page = 0, usage = 0;
    std::memcpy(&page, ev.data() + 44, 2);
    std::memcpy(&usage, ev.data() + 46, 2);
    check(page == 0x07 && usage == 0x04 && le32(ev.data() + 48) == 1 &&
              le32(ev.data() + 52) == 0 && le32(ev.data() + 56) == 1,
          "keyboard page/usage/down/flags/press_count");
  }

  check(q.enqueue_key(0x200, 0x07, 0x04, false, 11), "second key event enqueues while nonempty");
  check(log.count == 1, "nonempty queue does not notify again");
  check(guest_write_u32(guest, addr + 4, 60 + 4), "guest advances head past first entry");
  check(q.enqueue_key(0x200, 0x07, 0x05, true, 12), "third event enqueues while one remains");
  check(log.count == 1, "one remaining entry suppresses notification");
  check(guest_u32(guest, addr + 8, &tail), "read tail");
  check(guest_write_u32(guest, addr + 4, tail), "guest drains queue to empty");
  check(q.enqueue_key(0x200, 0x07, 0x05, false, 13), "event enqueues after drain");
  check(log.count == 2, "empty-to-nonempty notifies after a drain");

  check(guest_u32(guest, addr + 8, &tail), "read tail before fill");
  check(guest_write_u32(guest, addr + 4, tail), "empty queue before fill");
  int accepted = 0, notified_before = log.count;
  for (int i = 0; i < 2000; ++i) {
    if (!q.enqueue_key(0x200, 0x07, 0x04, true, 20 + i)) break;
    ++accepted;
  }
  check(accepted > 900 && accepted < 1200, "queue holds roughly one thousand key events");
  check(log.count == notified_before + 1, "filling a drained queue notifies only on first entry");
  uint32_t full_tail = 0;
  check(guest_u32(guest, addr + 8, &full_tail) && full_tail <= kHidQueueSize,
        "tail never exceeds queue capacity");
  check(!q.enqueue_key(0x200, 0x07, 0x04, true, 9999), "full queue rejects the event");

  EventQueue qfail;
  check(qfail.create(), "second queue creates its host backing");
  qfail.set_wake_port(0x77);
  guest.fail_map = true;
  const size_t before_pages = guest.mapped_pages();
  uint64_t bad_addr = 0xdeadbeef, bad_size = 0xbeefdead;
  check(!qfail.mapped_for_guest(guest, &bad_addr, &bad_size, error),
        "provider mapping failure fails the map");
  check(guest.mapped_pages() == before_pages, "failed map adds no guest pages");
  check(bad_addr == 0xdeadbeef && bad_size == 0xbeefdead,
        "failed map does not publish an address or size");
  guest.fail_map = false;
  check(qfail.mapped_for_guest(guest, &bad_addr, &bad_size, error) &&
            bad_addr != 0 && bad_size == kHidQueueBytes,
        "mapping succeeds once the provider accepts it");
  const size_t mappings_before = qfail.notifying_mappings_for_test();
  guest.drop_mappings();
  uint64_t fresh_addr = 0, fresh_size = 0;
  check(qfail.mapped_for_guest(guest, &fresh_addr, &fresh_size, error) &&
            fresh_size == kHidQueueBytes,
        "a new guest lifetime gets a fresh mapping");
  check(qfail.notifying_mappings_for_test() == mappings_before + 1,
        "a new guest lifetime records a new mapping rather than reusing an old one");
}

void test_pointer_scroll_touch() {
  VmError error{};
  TestGuest guest;
  EventQueue q;
  q.create();
  uint64_t addr = 0, size = 0;
  ScopedGuestMemoryProvider scope(guest);
  check(q.mapped_for_guest(guest, &addr, &size, error), "event queue maps");
  WakeLog log;
  q.set_notifier(&record_wake, &log);
  q.set_wake_port(0x5555);

  check(q.enqueue_pointer(0x200, 0, 1, 0.25, 0.5, true, 200),
        "absolute pointer event enqueues");
  auto p = entry_at(guest, addr, 0);
#if defined(__x86_64__)
  check(p.size() == 28 + 32 + 32, "x86_64 pointer entry is 28+32+32 with one child");
  if (p.size() == 28 + 32 + 32) {
    check(le32(p.data() + 16) == kHidOptAbsolute && le32(p.data() + 24) == 2,
          "pointer header options and event_count includes child");
    check(le32(p.data() + 28) == 32 && le32(p.data() + 32) == 17 &&
              le32(p.data() + 36) == kHidOptAbsolute,
          "pointer fixed data size/type/options");
    check(static_cast<int32_t>(le32(p.data() + 44)) == 16384 &&
              static_cast<int32_t>(le32(p.data() + 48)) == 32768,
          "pointer fixed-point coordinates");
    check(le32(p.data() + 56) == 1, "pointer button mask");
    check(le32(p.data() + 60) == 32 && le32(p.data() + 64) == 2 &&
              le32(p.data() + 68) == kHidOptAbsolute && le32(p.data() + 72) == 1,
          "pointer button child size/type/options/depth");
    check(le32(p.data() + 76) == 1 && le32(p.data() + 80) == 0x10000 &&
              p.data()[84] == 1 && p.data()[85] == 1 && le32(p.data() + 88) == 1,
          "pointer child mask/pressure/number/clicks/state");
  }
#else
  check(p.size() == 28 + 48 + 60, "arm64 pointer entry is 28+48+60 with one child");
  if (p.size() == 28 + 48 + 60) {
    check(le32(p.data() + 16) == kHidOptAbsolute && le32(p.data() + 24) == 2,
          "pointer header options and event_count includes child");
    check(le32(p.data() + 28) == 48 && le32(p.data() + 32) == 17 &&
              le32(p.data() + 36) == kHidOptAbsolute,
          "pointer double data size/type/options");
    double x = 0, y = 0;
    std::memcpy(&x, p.data() + 44, 8);
    std::memcpy(&y, p.data() + 52, 8);
    check(x == 0.25 && y == 0.5, "pointer double coordinates");
    check(le32(p.data() + 68) == 1, "pointer button mask");
    const uint8_t* c = p.data() + 76;
    check(le64(c) == 200 && le64(c + 8) == 0x200, "pointer child repeats header timestamp/sender");
    check(le32(c + 28) == 32 && le32(c + 32) == 2 && le32(c + 72) == 1,
          "pointer child size/type/mask");
  }
#endif
  uint32_t tail = 0;
  check(guest_u32(guest, addr + 8, &tail), "read tail after pointer");
  check(q.enqueue_pointer(0x200, 1, 1, 0.1, 0.0, true, 201), "unchanged-button pointer enqueues");
  auto p2 = entry_at(guest, addr, tail);
#if defined(__x86_64__)
  check(p2.size() == 28 + 32, "x86_64 pointer without button change has no child");
  if (p2.size() == 28 + 32) {
    check(le32(p2.data() + 24) == 1, "pointer without child has event_count 1");
    check(static_cast<int32_t>(le32(p2.data() + 44)) == 6554, "second pointer x updated");
  }
#else
  check(p2.size() == 28 + 48, "arm64 pointer without button change has no child");
  check(le32(p2.data() + 24) == 1, "pointer without child has event_count 1");
#endif

  uint32_t stail = 0;
  guest_u32(guest, addr + 8, &stail);
  check(!q.enqueue_scroll(0x200, 40000.f, 0.f, 210), "out-of-range scroll is rejected");
  check(q.enqueue_scroll(0x200, 1.25f, -2.5f, 211), "scroll enqueues");
  auto s = entry_at(guest, addr, stail);
  check(s.size() == 56, "scroll entry is 28+28 bytes");
  if (s.size() == 56) {
    check(le32(s.data() + 28) == 28 && le32(s.data() + 32) == 6, "scroll data size/type");
    check(static_cast<int32_t>(le32(s.data() + 44)) == 81920 &&
              static_cast<int32_t>(le32(s.data() + 48)) == -163840,
          "scroll 16.16 fixed coordinates");
  }

  TouchGeometry geom;
  geom.rim_x = 0.05f;
  geom.rim_y = 0.05f;
  geom.mac = true;
  uint32_t ttail = 0;
  guest_u32(guest, addr + 8, &ttail);
  check(q.touch_event(0x300, 7, 0, 0, 0.1f, 0.1f, 300, geom), "touch down enqueues");
  auto t = entry_at(guest, addr, ttail);
  check(t.size() == 2 * 188, "touch hand collection has parent and one finger");
  if (t.size() == 2 * 188) {
    check(le32(t.data() + 24) == 2, "touch event_count is 2");
    check(le32(t.data() + 16) ==
              (kHidOptAbsolute | (1u << 16) | (1u << 17)),
          "touch parent header options: absolute, range, touch");
    check(le32(t.data() + 36) ==
              (kHidOptAbsolute | (1u << 16) | (1u << 17) | (1u << 19) | (1u << 1)),
          "touch hand options: absolute, range, touch, display-integrated, collection");
    check(le32(t.data() + 28) == 160 && le32(t.data() + 32) == 11 &&
              t.data()[40] == 0,
          "touch hand size/type/depth digitizer");
    double px = 0, py = 0;
    std::memcpy(&px, t.data() + 44, 8);
    std::memcpy(&py, t.data() + 52, 8);
    check(px == static_cast<double>(0.1f) && py == static_cast<double>(0.1f),
          "touch hand coordinates preserve reduced float precision");
    check(le32(t.data() + 72) == 3 && le32(t.data() + 80) == 3 && le32(t.data() + 84) == 3,
          "hand/finger masks: parent range|touch, hand changed mask, child_event_mask");
    const uint8_t* c = t.data() + 188;
    check(le32(c + 28) == 160 && le32(c + 32) == 11 && le32(c + 40) == 1,
          "finger child size/type/depth");
    check(le32(c + 68) == 1 && le32(c + 72) == 2 && le32(c + 76) == 2 &&
              le32(c + 80) == 3,
          "finger child transducer index/type/identity/event_mask");
    check(le32(c + 16) == (kHidOptAbsolute | (1u << 16) | (1u << 17)),
          "finger child options exclude hand collection/display bits");
    check(le32(t.data() + 88) == 0, "hand button mask stays zero");
  }

  uint32_t before = 0, after = 0;
  guest_u32(guest, addr + 8, &before);
  check(!q.touch_event(0x300, 8, 0, 1, 0.2f, 0.2f, 301, geom),
        "touch move from another source is ignored");
  guest_u32(guest, addr + 8, &after);
  check(after == before, "ignored touch leaves the queue unchanged");
  check(q.touch_event(0x300, 7, 0, 1, 0.2f, 0.2f, 302, geom), "touch move enqueues");
  auto m = entry_at(guest, addr, before);
  check(m.size() == 2 * 188 && le32(m.data() + 24) == 2, "move still carries hand + finger");
  if (m.size() == 2 * 188) {
    check(le32(m.data() + 80) == 4 && le32(m.data() + 84) == 4 &&
              le32(m.data() + 188 + 80) == 4,
          "move event_mask is position");
    double px = 0, py = 0;
    std::memcpy(&px, m.data() + 44, 8);
    std::memcpy(&py, m.data() + 52, 8);
    check(px == static_cast<double>(0.2f) && py == static_cast<double>(0.2f),
          "move hand position averages the active finger");
  }
  check(q.touch_event(0x300, 7, 0, 2, 0.2f, 0.2f, 303, geom), "touch up enqueues");
  guest_u32(guest, addr + 8, &before);
  check(q.touch_event(0x300, 7, 0, 0, 0.3f, 0.3f, 304, geom), "new touch down enqueues");
  guest_u32(guest, addr + 8, &before);
  check(q.touch_event(0x300, 8, 0, 0, 0.4f, 0.4f, 305, geom),
        "down from a new source cancels old then enqueues");
  guest_u32(guest, addr + 8, &after);
  check(after - before == 2 * (4 + 2 * 188),
        "new source emits cancel entry and new down entry");
  guest_u32(guest, addr + 8, &before);
  q.touch_disconnected(0x300, 8, 306, geom);
  guest_u32(guest, addr + 8, &after);
  check(after - before == 4 + 2 * 188, "disconnect cancels the owned finger");
  guest_u32(guest, addr + 8, &before);
  q.touch_disconnected(0x300, 8, 307, geom);
  guest_u32(guest, addr + 8, &after);
  check(after == before, "disconnect with no active finger emits nothing");
}

std::vector<uint8_t> windowserver_open_payload(uint32_t selector) {
  // Exact decoded WindowServer 2865 payload: selector, scalar count 1,
  // scalar 0, empty inband, zero OOL, zero output caps (60 bytes).
  std::vector<uint8_t> body(60, 0);
  put32(body, 0, selector);
  put32(body, 4, 1);
  return body;
}

void test_windowserver_arguments() {
  MethodArguments a;
  auto body = windowserver_open_payload(0);
  check(parse_method_arguments(body.data(), static_cast<uint32_t>(body.size()), &a),
        "WindowServer 2865 selector 0 open payload parses");
  check(a.selector == 0 && a.scalar_count == 1 && a.scalars.size() == 1 &&
            a.scalars[0] == 0 && a.inband_length == 0 && a.ool_in_size == 0 &&
            a.inband_out == 0 && a.scalar_out == 0,
        "open payload fields decoded exactly");

  body = windowserver_open_payload(1);
  check(parse_method_arguments(body.data(), static_cast<uint32_t>(body.size()), &a) &&
            a.selector == 1,
        "WindowServer 2865 selector 1 close payload parses");
  body = windowserver_open_payload(0);

  const uint64_t bad_ool = 0xdeadbeefdeadbeefull;
  std::memcpy(body.data() + 44, &bad_ool, 8);
  std::memcpy(body.data() + 52, &bad_ool, 8);
  check(parse_method_arguments(body.data(), static_cast<uint32_t>(body.size()), &a) &&
            a.ool_addr == bad_ool && a.ool_out == bad_ool,
        "OOL addresses are carried verbatim and never dereferenced");
  std::memset(body.data() + 44, 0, 16);

  {
    auto bad = body;
    put32(bad, 4, 17);
    check(!parse_method_arguments(bad.data(), static_cast<uint32_t>(bad.size()), &a),
          "scalar count above 16 is rejected");
    bad = body;
    put32(bad, 4, 0xffffffffu);
    put32(bad, 8, 0xffffffffu);
    check(!parse_method_arguments(bad.data(), static_cast<uint32_t>(bad.size()), &a),
          "huge scalar count is rejected without wrap");
    bad = body;
    put32(bad, 16, 0xFFFFFFFBu);
    check(!parse_method_arguments(bad.data(), static_cast<uint32_t>(bad.size()), &a),
          "inband length wrapping to zero is rejected");
    bad = body;
    put32(bad, 16, 8);
    check(!parse_method_arguments(bad.data(), static_cast<uint32_t>(bad.size()), &a),
          "truncated inband is rejected");
    bad = body;
    put32(bad, 36, (64u << 20) + 1u);
    check(!parse_method_arguments(bad.data(), static_cast<uint32_t>(bad.size()), &a),
          "inband_out above 64 MiB is rejected");
    bad = body;
    put32(bad, 40, 17);
    check(!parse_method_arguments(bad.data(), static_cast<uint32_t>(bad.size()), &a),
          "scalar_out above 16 is rejected");
    check(!parse_method_arguments(body.data(), 12, &a), "truncated method request is rejected");
    check(!parse_method_arguments(nullptr, 0, &a), "null method request is rejected");
  }

  // Padded inband bytes advance to the trailing output caps.
  std::vector<uint8_t> valid(4 + 4 + 8 + 4 + 4 + 8 + 8 + 4 + 4 + 8 + 8, 0);
  put32(valid, 0, 1);   // selector 1
  put32(valid, 4, 1);   // one scalar
  put32(valid, 16, 4);  // inband length 4
  valid[20] = 0xaa;
  put32(valid, 44, 7);  // scalar_out after the inband
  check(parse_method_arguments(valid.data(), static_cast<uint32_t>(valid.size()), &a) &&
            a.selector == 1 && a.inband_length == 4 && a.scalar_out == 7,
        "padded inband advances to the trailing output caps");
}

}  // namespace

int main() {
  test_mapping_and_notification();
  test_pointer_scroll_touch();
  test_windowserver_arguments();
  if (bad_count) {
    std::fprintf(stderr, "hid_event_queue_test: %d failures\n", bad_count);
    return 1;
  }
  std::puts("PASS hid_event_queue: safe guest mapping, circular queue/notification, WindowServer 2865 layout, HID event bytes");
  return 0;
}
