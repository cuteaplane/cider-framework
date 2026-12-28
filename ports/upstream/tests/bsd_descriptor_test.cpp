// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic descriptor resources: no host fd, root path or guest backend.
#include "../bsd/descriptor_table.h"
#include <cassert>
#include <cstdio>

namespace b = cider::upstream::bsd_abi;
namespace d = idroid::darwin;
struct Slot : b::DescriptorState {
  int resource = -1;
  bool writable_view = false;
  unsigned clear_count = 0;
  bool occupied() const { return resource >= 0; }
  void clear() {
    resource = -1; writable_view = false; flags = 0; setfd(0);
    ++clear_count;
  }
};
int main() {
  b::DescriptorTable<Slot, 4> table;
  assert(!table.lookup(-1) && !table.lookup(4) && !table.lookup(0));
  assert(table.free_from(-1) == -1 && table.free_from(4) == -1);
  assert(table.free_from(0) == 0 && table.free_from(2) == 2);
  auto& a = table[0]; a.resource = 100;
  a.opened(d::O_RDONLY_ | d::O_CLOEXEC_ | d::O_NONBLOCK_ | d::O_CREAT_);
  assert(a.flags == d::O_NONBLOCK_ && a.getfd() == 1);
  a.setfd(2); assert(a.getfd() == 2);
  a.setfd(3); assert(a.getfd() == 3);
  auto& c = table[2]; c.resource = 200; c.writable_view = true;
  c.opened(d::O_RDWR_ | d::O_APPEND_ | d::O_EXCL_ | d::O_CLOEXEC_);
  assert(c.flags == (d::O_RDWR_ | d::O_APPEND_) && c.getfd() == 1);

  int target = -9;
  assert(table.duplicate_target(1, 0, false, target) == d::EBADF_ && target == -9);
  assert(table.duplicate_target(0, -1, false, target) == d::EINVAL_ && target == -9);
  assert(table.duplicate_target(0, 4, true, target) == d::EBADF_ && target == -9);
  assert(!table.duplicate_target(0, 0, true, target) && target == 0 && a.cloexec);
  assert(!table.duplicate_target(0, 0, false, target) && target == 1);
  assert(!table.duplicate_target(0, 2, false, target) && target == 3);
  assert(!table.duplicate_target(0, 2, true, target) && target == 2);
  // Selection is side-effect free, preserving an occupied target if the
  // resource adapter cannot duplicate its source.
  assert(c.resource == 200 && c.cloexec && c.writable_view && c.clear_count == 0);
  auto& duplicate = table[1]; duplicate.resource = 101;
  duplicate.duplicated_from(a);
  assert(duplicate.flags == a.flags && duplicate.getfd() == 0 && a.getfd() == 3);
  table[3].resource = 301;
  table[3].opened(d::O_RDWR_);
  assert(table.duplicate_target(0, 0, false, target) == d::EMFILE_);

  table.close_on_fork();
  assert(!table.lookup(0) && table.lookup(2) && table.lookup(1) && table.lookup(3));
  table.close_on_exec();
  assert(!table.lookup(0) && !table.lookup(2) && table.lookup(1) && table.lookup(3));
  assert(a.clear_count == 1 && c.clear_count == 1 && !c.writable_view);
  assert(table.free_from(0) == 0 && table.free_from(1) == 2);
  table.close_on_exec();
  assert(a.clear_count == 1 && c.clear_count == 1 && duplicate.clear_count == 0);
  assert(!table.close(-1) && !table.close(2) && !table.close(4));
  assert(table.close(1) && !table.close(1) && duplicate.clear_count == 1);
  assert(table.lookup(3));
  std::puts("PASS: guest fd allocation, dup destination, CLOEXEC metadata/close lifecycle");
}
