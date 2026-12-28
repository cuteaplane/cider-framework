// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/native_bridge/native_memory.h"

#include <cassert>

using namespace cider::unrosetta2;
using native::borrow;

int main() {
  Guest guest;
  constexpr uint64_t va = 0x210000000, page = kPageSize, tag = 0xab00000000000000;
  uint64_t addr;
  assert(!guest.map_anonymous(va, 2 * page, Read | Write, true, &addr));
  assert(addr == va);
  auto a = borrow(guest, tag | va, page, Write);
  assert(a.host == guest.translate(va, page, Write) && a.host);
  assert(a.overlaps(borrow(guest, va + 1, page, Read)));
  assert(!a.overlaps(borrow(guest, va + page, page, Read)));
  assert(!borrow(guest, va, UINT64_MAX, Read).host);
  assert(!borrow(guest, va, 0, Read).host);
  assert(!borrow(guest, va + 2 * page - 1, 2, Read).host);
  assert(!borrow(guest, va, 1, Execute).host);
  assert(!borrow(guest, va - 1, 1, Read).host);
  auto& record = guest.mappings.front();
  record.external = true;
  assert(!borrow(guest, va, page, Read).host);
  record.external = false;
  const auto epoch = record.epoch;
  record.epoch = 0;
  assert(!borrow(guest, va, page, Write).host);
  record.epoch = epoch;
  const auto old_object = a.object;
  assert(!guest.protect(va, page, Read));
  assert(!borrow(guest, va, 1, Write).host);
  assert(!borrow(guest, va + page - 1, 2, Read).host);
  assert(borrow(guest, va, 1, Read).host);
  assert(!guest.map_anonymous_fixed_replace(va, page, Read | Write, &addr));
  auto fresh = borrow(guest, va, page, Write);
  assert(fresh.host && fresh.object != old_object);
  assert(!guest.deallocate(va, page));
  assert(!borrow(guest, va, 1, Read).host);
  assert(!guest.map_anonymous(va, page, Read | Write, true, &addr, true));
  assert(!borrow(guest, va, 1, Write).host);
  assert(!guest.protect(va + page, page, Read | Execute));
  assert(!borrow(guest, va + page, 1, Read).host);

  uint8_t bytes[8]{};
  native::Borrow left{bytes, 1, 10, 2};
  assert(left.overlaps({bytes + 4, 1, 11, 2}));  // Separate VAs, same object.
  assert(left.overlaps({bytes + 1, 2, 0, 2}));   // Same host bytes.
  assert(!left.overlaps({bytes + 4, 2, 10, 2}));
}
