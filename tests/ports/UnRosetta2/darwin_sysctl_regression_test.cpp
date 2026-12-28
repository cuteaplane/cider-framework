// SPDX-License-Identifier: GPL-3.0-or-later
// Deterministic regression tests for Darwin sysctl/name2oid metadata.
#include "arch/arm64/machine/darwin_info.h"

#include "darwin.h"
#include "ipc.h"
#include "proc.h"
#include "shm.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <unistd.h>

namespace {

using cider::unrosetta2::darwin_info::csops_status;
using cider::unrosetta2::darwin_info::name_to_oid;
using cider::unrosetta2::darwin_info::sysctl;
using cider::unrosetta2::darwin_info::sysctlbyname;
namespace d = idroid::darwin;

unsigned checks = 0;
unsigned failures = 0;

void check(bool ok, const char* expr, int line) {
  ++checks;
  if (!ok) {
    ++failures;
    std::fprintf(stderr, "%s:%d: %s\n", __FILE__, line, expr);
  }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

void name_to_oid_cases() {
  int oid[2] = {77, 88};
  unsigned len = 99;
  CHECK(name_to_oid("kern.ostype", oid, &len) == 0);
  CHECK(len == 2 && oid[0] == 1 && oid[1] == 1);

  oid[0] = 77;
  oid[1] = 88;
  len = 99;
  CHECK(name_to_oid("kern.maxvnodes", oid, &len) == 0);
  CHECK(len == 2 && oid[0] == 1 && oid[1] == 5);

  // OID_AUTO entries get a one-element synthetic MIB starting at 0x1000.
  oid[0] = 77;
  oid[1] = 88;
  len = 0;
  CHECK(name_to_oid("kern.BootCache", oid, &len) == 0);
  CHECK(len == 1 && oid[0] >= 0x1000 && oid[1] == 88);
  const int boot_oid = oid[0];

  int again[2] = {0, 0};
  len = 0;
  CHECK(name_to_oid("kern.BootCache", again, &len) == 0);
  CHECK(len == 1 && again[0] == boot_oid);

  int ios_oid[2] = {0, 0};
  len = 0;
  CHECK(name_to_oid("kern.iossupportversion", ios_oid, &len) == 0);
  CHECK(len == 1 && ios_oid[0] >= 0x1000 && ios_oid[0] != boot_oid);

  int mem_oid[2] = {0, 0};
  len = 0;
  CHECK(name_to_oid("hw.mempath", mem_oid, &len) == 0);
  CHECK(len == 1 && mem_oid[0] >= 0x1000 && mem_oid[0] != boot_oid &&
        mem_oid[0] != ios_oid[0]);

  const char* unknown[] = {"",          "kern.",          "kern.bootcache",
                           "Kern.BootCache", "kern.BootCache.", "hw.mempath2",
                           "kern.unknown"};
  for (const char* name : unknown) {
    oid[0] = 77;
    oid[1] = 88;
    len = 99;
    CHECK(name_to_oid(name, oid, &len) == d::ENOENT_);
    CHECK(oid[0] == 77 && oid[1] == 88 && len == 99);
  }

  // Null names fail lookup like any other missing table entry.
  oid[0] = 77;
  oid[1] = 88;
  len = 99;
  CHECK(name_to_oid(nullptr, oid, &len) == d::ENOENT_);
  CHECK(oid[0] == 77 && oid[1] == 88 && len == 99);

  // Output pointers are validated for known names and left untouched.
  oid[0] = 77;
  oid[1] = 88;
  len = 99;
  CHECK(name_to_oid("kern.BootCache", nullptr, &len) == d::EINVAL_);
  CHECK(len == 99);
  oid[0] = 77;
  oid[1] = 88;
  len = 99;
  CHECK(name_to_oid("kern.BootCache", oid, nullptr) == d::EINVAL_);
  CHECK(oid[0] == 77 && oid[1] == 88);
  CHECK(name_to_oid("kern.BootCache", nullptr, nullptr) == d::EINVAL_);
}

void sysctlbyname_cases() {
  std::array<char, 64> buf{};
  size_t len = 0;

  buf.fill('Z');
  len = 12345;
  CHECK(sysctlbyname("kern.ostype", nullptr, &len, nullptr, 0) == 0);
  CHECK(len == 7 && buf[0] == 'Z');

  buf.fill('Z');
  len = 7;
  CHECK(sysctlbyname("kern.ostype", buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == 7 && std::memcmp(buf.data(), "Darwin", 7) == 0 && buf[7] == 'Z');

  buf.fill('Z');
  len = 6;
  CHECK(sysctlbyname("kern.ostype", buf.data(), &len, nullptr, 0) == d::ENOMEM_);
  CHECK(len == 7 && buf[0] == 'Z');

  buf.fill('Z');
  len = 0;
  CHECK(sysctlbyname("kern.ostype", buf.data(), &len, nullptr, 0) == d::ENOMEM_);
  CHECK(len == 7 && buf[0] == 'Z');

  CHECK(sysctlbyname("kern.ostype", nullptr, nullptr, nullptr, 0) == d::EINVAL_);
  buf.fill('Z');
  CHECK(sysctlbyname("kern.ostype", buf.data(), nullptr, nullptr, 0) == d::EINVAL_);
  CHECK(buf[0] == 'Z');

  buf.fill('Z');
  len = 12345;
  CHECK(sysctlbyname("kern.iossupportversion", nullptr, &len, nullptr, 0) == 0);
  CHECK(len == 5 && buf[0] == 'Z');

  buf.fill('Z');
  len = 5;
  CHECK(sysctlbyname("kern.iossupportversion", buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == 5 && std::memcmp(buf.data(), "27.0", 5) == 0 && buf[5] == 'Z');

  buf.fill('Z');
  len = 4;
  CHECK(sysctlbyname("kern.iossupportversion", buf.data(), &len, nullptr, 0) ==
        d::ENOMEM_);
  CHECK(len == 5 && buf[0] == 'Z');

  const uint64_t ignored_write = 0x1122334455667788ULL;
  CHECK(sysctlbyname("kern.iossupportversion", nullptr, nullptr, &ignored_write,
                     sizeof ignored_write) == 0);
  buf.fill('Z');
  len = 5;
  CHECK(sysctlbyname("kern.iossupportversion", buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == 5 && std::memcmp(buf.data(), "27.0", 5) == 0);

  int64_t value = -1;
  len = sizeof value;
  CHECK(sysctlbyname("kern.BootCache", &value, &len, nullptr, 0) == 0);
  CHECK(len == sizeof value && value == 0);

  buf.fill('Z');
  len = 7;
  CHECK(sysctlbyname("kern.BootCache", buf.data(), &len, nullptr, 0) == d::ENOMEM_);
  CHECK(len == 8 && buf[0] == 'Z');

  len = 0;
  CHECK(sysctlbyname("kern.BootCache", nullptr, &len, nullptr, 0) == 0);
  CHECK(len == 8);

  const uint64_t boot_write = 0xdeadbeefcafef00dULL;
  CHECK(sysctlbyname("kern.BootCache", nullptr, nullptr, &boot_write,
                     sizeof boot_write) == 0);
  value = -1;
  len = sizeof value;
  CHECK(sysctlbyname("kern.BootCache", &value, &len, nullptr, 0) == 0);
  CHECK(len == sizeof value && value == 0);

  // Unknown names fail before validating output pointers or touching buffers.
  buf.fill('Z');
  len = 12345;
  CHECK(sysctlbyname("kern.no_such_key", nullptr, &len, nullptr, 0) == d::ENOENT_);
  CHECK(len == 12345);

  buf.fill('Z');
  CHECK(sysctlbyname("kern.no_such_key", buf.data(), &len, nullptr, 0) ==
        d::ENOENT_);
  CHECK(len == 12345 && buf[0] == 'Z');
  CHECK(sysctlbyname("kern.no_such_key", buf.data(), nullptr, nullptr, 0) ==
        d::ENOENT_);
  CHECK(sysctlbyname("kern.no_such_key", nullptr, nullptr, &boot_write,
                     sizeof boot_write) == d::ENOENT_);

  len = 12345;
  CHECK(sysctlbyname(nullptr, nullptr, &len, nullptr, 0) == d::ENOENT_);
  CHECK(len == 12345);
}

void sysctl_cases() {
  const int kern_ostype[2] = {1, 1};
  std::array<char, 64> buf{};
  size_t len = 0;

  // Classic two-int Darwin MIB.
  buf.fill('Z');
  len = 12345;
  CHECK(sysctl(kern_ostype, 2u, nullptr, &len, nullptr, 0) == 0);
  CHECK(len == 7 && buf[0] == 'Z');

  buf.fill('Z');
  len = 7;
  CHECK(sysctl(kern_ostype, 2u, buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == 7 && std::memcmp(buf.data(), "Darwin", 7) == 0 && buf[7] == 'Z');

  buf.fill('Z');
  len = 6;
  CHECK(sysctl(kern_ostype, 2u, buf.data(), &len, nullptr, 0) == d::ENOMEM_);
  CHECK(len == 7 && buf[0] == 'Z');

  CHECK(sysctl(kern_ostype, 2u, nullptr, nullptr, nullptr, 0) == d::EINVAL_);
  buf.fill('Z');
  CHECK(sysctl(kern_ostype, 2u, buf.data(), nullptr, nullptr, 0) == d::EINVAL_);
  CHECK(buf[0] == 'Z');

  // Unknown two-element MIBs, malformed lengths, and null MIBs are ENOENT.
  const int unknown_oids[][2] = {{1, 9999}, {2, 1}, {6, 9999}, {1, -1}};
  std::array<unsigned char, 16> raw{};
  for (const auto& mib : unknown_oids) {
    raw.fill(0x5a);
    len = 777;
    CHECK(sysctl(mib, 2u, raw.data(), &len, nullptr, 0) == d::ENOENT_);
    CHECK(len == 777 && raw[0] == 0x5a);
  }

  const int classic_one[1] = {1};
  const int synthetic_zero[1] = {0};
  const int synthetic_low[1] = {0x0fff};
  const int synthetic_high[1] = {0x7fffffff};
  for (const int* mib : {classic_one, synthetic_zero, synthetic_low, synthetic_high}) {
    raw.fill(0x5a);
    len = 777;
    CHECK(sysctl(mib, 1u, raw.data(), &len, nullptr, 0) == d::ENOENT_);
    CHECK(len == 777 && raw[0] == 0x5a);
  }

  const int too_long[3] = {1, 1, 1};
  raw.fill(0x5a);
  len = 777;
  CHECK(sysctl(too_long, 3u, raw.data(), &len, nullptr, 0) == d::ENOENT_);
  CHECK(len == 777 && raw[0] == 0x5a);
  len = 777;
  CHECK(sysctl(kern_ostype, 0u, raw.data(), &len, nullptr, 0) == d::ENOENT_);
  CHECK(len == 777 && raw[0] == 0x5a);
  CHECK(sysctl(nullptr, 2u, raw.data(), &len, nullptr, 0) == d::ENOENT_);
  CHECK(sysctl(nullptr, 0u, raw.data(), &len, nullptr, 0) == d::ENOENT_);

  const int unknown_oid[2] = {1, 9999};
  CHECK(sysctl(unknown_oid, 2u, raw.data(), nullptr, nullptr, 0) == d::ENOENT_);

  // A synthetic one-element MIB from name_to_oid reads and writes BootCache.
  int boot_oid[2] = {0, 0};
  unsigned boot_oid_len = 0;
  CHECK(name_to_oid("kern.BootCache", boot_oid, &boot_oid_len) == 0);
  CHECK(boot_oid_len == 1 && boot_oid[0] >= 0x1000);

  int64_t value = -1;
  len = sizeof value;
  CHECK(sysctl(boot_oid, boot_oid_len, &value, &len, nullptr, 0) == 0);
  CHECK(len == sizeof value && value == 0);

  const uint64_t boot_write = 0x0102030405060708ULL;
  CHECK(sysctl(boot_oid, boot_oid_len, nullptr, nullptr, &boot_write,
               sizeof boot_write) == 0);
  value = -1;
  len = sizeof value;
  CHECK(sysctl(boot_oid, boot_oid_len, &value, &len, nullptr, 0) == 0);
  CHECK(len == sizeof value && value == 0);

  // sysctl_io_number narrows a representable QUAD only for an int-sized read.
  raw.fill(0x5a);
  len = sizeof(int32_t);
  CHECK(sysctl(boot_oid, boot_oid_len, raw.data(), &len, nullptr, 0) == 0);
  CHECK(len == 4 && raw[0] == 0 && raw[1] == 0 && raw[2] == 0 && raw[3] == 0 &&
        raw[4] == 0x5a);

  raw.fill(0x5a);
  len = sizeof(int32_t) - 1;
  CHECK(sysctl(boot_oid, boot_oid_len, raw.data(), &len, nullptr, 0) ==
        d::ENOMEM_);
  CHECK(len == 8 && raw[0] == 0x5a);

  const int hw_memsize[2] = {6, 24};
  len = sizeof(int32_t);
  CHECK(sysctl(hw_memsize, 2u, raw.data(), &len, nullptr, 0) == d::ENOMEM_);
  CHECK(len == 8 && raw[0] == 0x5a);
}

template <typename T>
T field(const uint8_t* record, size_t offset) {
  T value;
  std::memcpy(&value, record + offset, sizeof value);
  return value;
}

void kern_proc_pid_cases() {
  namespace proc = idroid::proc;
  constexpr int self = 120, child = 121;
  constexpr size_t size = 648;
  idroid::shm::init();
  idroid::ipc::init(self);
  proc::init_first(self);
  proc::test_exec_process(self, "/usr/sbin/systemsoundserverd");
  proc::cred() = {501, 502, 503, 20, 21, 22};
  CHECK(proc::test_emplace_process(child, self, 0, 80, "/System/Library/CoreServices/loginwindow") == child);

  int mib[] = {1, 14, 1, self, 0};
  std::array<uint8_t, size + 2> storage;
  storage.fill(0x5a);
  auto* record = storage.data() + 1;  // unaligned, with a canary on each side
  size_t len = 0;
  CHECK(sysctl(mib, 4, nullptr, &len, nullptr, 0) == 0 && len == size);
  CHECK(sysctl(mib, 4, record, &len, nullptr, 0) == 0 && len == size);
  CHECK(storage.front() == 0x5a && storage.back() == 0x5a);
  int64_t start_sec = 0;
  int32_t start_usec = 0;
  CHECK(proc::start_time_of(self, &start_sec, &start_usec));
  const int64_t sec = field<int64_t>(record, 0);
  CHECK(sec > 0 && sec >= start_sec - 1 && sec <= start_sec + 1);
  CHECK(field<uint32_t>(record, 8) < 1'000'000);
  CHECK(field<uint64_t>(record, 16) == 0);  // no kernel address
  CHECK(field<uint32_t>(record, 32) == 4 && record[36] == 2);
  CHECK(field<int32_t>(record, 40) == self && field<int32_t>(record, 560) == 0);
  CHECK(field<int32_t>(record, 564) == self);
  CHECK(std::memcmp(record + 243, "systemsoundserve", 17) == 0);
  CHECK(field<uint32_t>(record, 392) == 501 && field<uint32_t>(record, 396) == 503);
  CHECK(field<uint32_t>(record, 400) == 20 && field<uint32_t>(record, 404) == 22);
  CHECK(field<uint32_t>(record, 420) == 502 && field<uint16_t>(record, 424) == 1);
  CHECK(field<uint32_t>(record, 428) == 21);

  // A non-root guest may query another uid's process, but may not set it.
  mib[3] = child;
  len = size + 1;
  CHECK(sysctl(mib, 4, record, &len, nullptr, 0) == 0 && len == size);
  CHECK(field<int32_t>(record, 40) == child && field<int32_t>(record, 560) == self);
  CHECK(field<uint32_t>(record, 420) == 0 && field<uint32_t>(record, 428) == 80);
  CHECK(std::memcmp(record + 243, "loginwindow", sizeof "loginwindow") == 0);
  CHECK(storage.back() == 0x5a);
  proc::test_exit_process(child);
  CHECK(sysctl(mib, 4, record, &len, nullptr, 0) == 0 && len == size && record[36] == 5);

  storage.fill(0x5a);
  const auto original = storage;
  for (size_t capacity : {size_t{0}, size - 1}) {
    len = capacity;
    CHECK(sysctl(mib, 4, record, &len, nullptr, 0) == d::ENOMEM_ && len == 0);
    CHECK(storage == original);
  }
  CHECK(sysctl(mib, 4, record, nullptr, nullptr, 0) == d::EFAULT_);
  CHECK(sysctl(mib, 4, nullptr, nullptr, nullptr, 0) == 0);
  len = size;
  CHECK(sysctl(mib, 4, record, &len, &child, sizeof child) == d::EPERM_);
  CHECK(sysctl(mib, 3, record, &len, nullptr, 0) == d::ENOENT_);
  CHECK(sysctl(mib, 5, record, &len, nullptr, 0) == d::ENOENT_);
  CHECK(len == size && storage == original);

  proc::test_reap_process(child);
  for (int absent : {child, 0, -1, 999999}) {
    mib[3] = absent;
    len = size;
    CHECK(sysctl(mib, 4, record, &len, nullptr, 0) == 0 && len == 0);
    CHECK(storage == original);
    len = size;
    CHECK(sysctl(mib, 4, nullptr, &len, nullptr, 0) == 0 && len == 0);
  }
}

void kern_proc_list_cases() {
  namespace proc = idroid::proc;
  constexpr size_t size = 648;
  const int self = proc::self_pid();
  // procs_matching excludes unstarted table slots. Use a real guest fork so
  // that the list includes the child, even if it has already become a zombie.
  proc::cred() = {501, 502, 503, 20, 21, 22};
  const auto forked = proc::fork();
  CHECK(!forked.err);
  if (forked.err) return;
  if (forked.v1) _exit(0);
  const int child = static_cast<int>(forked.v0);
  const int all[] = {1, 14, 0, 0, 0};
  std::array<uint8_t, 2 * size + 2> storage;
  storage.fill(0xa5);
  auto* records = storage.data() + 1;
  size_t len = 0;
  // The fixture's default iOS identity restricts non-root lists to self.
  CHECK(sysctl(all, 3, nullptr, &len, nullptr, 0) == 0 && len == 6 * size);
  len = size;
  CHECK(sysctl(all, 3, records, &len, nullptr, 0) == 0 && len == size);
  CHECK(field<int32_t>(records, 40) == self);

  proc::cred() = {};
  for (unsigned n : {3u, 4u}) {
    len = 0;
    CHECK(sysctl(all, n, nullptr, &len, nullptr, 0) == 0 && len == 7 * size);
    len = 2 * size;
    CHECK(sysctl(all, n, records, &len, nullptr, 0) == 0 && len == 2 * size);
    CHECK(storage.front() == 0xa5 && storage.back() == 0xa5);
    const auto* first = field<int32_t>(records, 40) == self ? records : records + size;
    const auto* second = first == records ? records + size : records;
    CHECK(field<int32_t>(first, 40) == self && field<uint32_t>(first, 420) == 0);
    CHECK(field<int32_t>(second, 40) == child && field<int32_t>(second, 560) == self);
    CHECK(field<uint32_t>(second, 420) == 502 && field<uint32_t>(second, 392) == 501);
    CHECK(field<int32_t>(second, 564) == self && field<uint64_t>(second, 16) == 0);
  }
  storage.fill(0xa5);
  const auto original = storage;
  for (size_t capacity : {size_t{0}, size, 2 * size - 1}) {
    len = capacity;
    CHECK(sysctl(all, 3, records, &len, nullptr, 0) == d::ENOMEM_ && len == 0);
    CHECK(storage == original);
  }
  len = 2 * size;
  CHECK(sysctl(all, 3, records, nullptr, nullptr, 0) == d::EFAULT_);
  CHECK(sysctl(all, 3, nullptr, nullptr, nullptr, 0) == d::EFAULT_);
  CHECK(sysctl(all, 3, records, &len, &child, sizeof child) == d::EPERM_);
  CHECK(sysctl(all, 5, records, &len, nullptr, 0) == d::ENOENT_);
  CHECK(len == 2 * size && storage == original);

  auto selected = [&](int selector, int arg, size_t matches, int only_pid = 0) {
    const int mib[] = {1, 14, selector, arg};
    size_t n = 0;
    CHECK(sysctl(mib, 4, nullptr, &n, nullptr, 0) == 0 && n == (matches + 5) * size);
    n = 2 * size;
    storage.fill(0xa5);
    CHECK(sysctl(mib, 4, records, &n, nullptr, 0) == 0 && n == matches * size);
    if (only_pid) CHECK(field<int32_t>(records, 40) == only_pid);
    if (!matches) CHECK(storage == original);
  };
  selected(2, self, 2);  // PGRP
  selected(2, child, 0);
  selected(3, self, 0);  // no SESSION or TTY in the kernel selection API
  selected(4, 0, 0);
  selected(5, 502, 1, child);  // UID
  selected(5, 501, 0);
  selected(6, 501, 1, child);  // RUID
  selected(6, 502, 0);
  selected(5, 0, 1, self);
  const int unknown[] = {1, 14, 99, 0};
  CHECK(sysctl(unknown, 4, records, &len, nullptr, 0) == d::ENOENT_);

  idroid::trap::Ctx ctx{};
  const uint64_t args[] = {forked.v0, 0, 0, 0};
  const auto waited = proc::wait4(ctx, args);
  CHECK(!waited.err && waited.v0 == forked.v0);
  selected(0, 0, 1, self);
  selected(5, 502, 0);
}

void mempath_cases() {
  int oid[2] = {0, 0};
  unsigned oid_len = 0;
  CHECK(name_to_oid("hw.mempath", oid, &oid_len) == 0);
  CHECK(oid_len == 1 && oid[0] >= 0x1000);

  std::array<char, 128> buf{};
  size_t len = 0;

  // Initial AUTO table value is the empty C string.
  buf.fill('Z');
  len = 999;
  CHECK(sysctlbyname("hw.mempath", nullptr, &len, nullptr, 0) == 0);
  CHECK(len == 1 && buf[0] == 'Z');

  len = 1;
  CHECK(sysctlbyname("hw.mempath", buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == 1 && buf[0] == '\0' && buf[1] == 'Z');

  buf.fill('Z');
  len = 0;
  CHECK(sysctlbyname("hw.mempath", buf.data(), &len, nullptr, 0) == d::ENOMEM_);
  CHECK(len == 1 && buf[0] == 'Z');

  // Write a full path through sysctlbyname and read through both APIs.
  const char path[] = "/System/Volumes/Data/Library/GPUBundles";
  const size_t path_size = sizeof path;
  CHECK(sysctlbyname("hw.mempath", nullptr, nullptr, path, sizeof path) == 0);

  buf.fill('Z');
  len = sizeof buf;
  CHECK(sysctlbyname("hw.mempath", buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == path_size && std::memcmp(buf.data(), path, path_size) == 0 &&
        buf[path_size] == 'Z');

  buf.fill('Z');
  len = sizeof buf;
  CHECK(sysctl(oid, oid_len, buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == path_size && std::memcmp(buf.data(), path, path_size) == 0);

  buf.fill('Z');
  len = path_size;
  CHECK(sysctlbyname("hw.mempath", buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == path_size && std::memcmp(buf.data(), path, path_size) == 0 &&
        buf[path_size] == 'Z');

  buf.fill('Z');
  len = path_size - 1;
  CHECK(sysctlbyname("hw.mempath", buf.data(), &len, nullptr, 0) == d::ENOMEM_);
  CHECK(len == path_size && buf[0] == 'Z');

  // strnlen semantics: stop at an embedded NUL inside newlen.
  const char embedded[] = {'a', 'b', 'c', '\0', 'd', 'e'};
  CHECK(sysctlbyname("hw.mempath", nullptr, nullptr, embedded,
                     sizeof embedded) == 0);
  buf.fill('Z');
  len = sizeof buf;
  CHECK(sysctlbyname("hw.mempath", buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == 4 && std::memcmp(buf.data(), "abc", 4) == 0 && buf[4] == 'Z');

  // Without a NUL, newlen truncates the written string.
  const char long_name[] = "abcdefghi";
  CHECK(sysctlbyname("hw.mempath", nullptr, nullptr, long_name, 4) == 0);
  buf.fill('Z');
  len = sizeof buf;
  CHECK(sysctlbyname("hw.mempath", buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == 5 && std::memcmp(buf.data(), "abcd", 5) == 0 && buf[5] == 'Z');

  // Write through the synthetic MIB, then read through sysctlbyname.
  const char other[] = "/var/db/mock";
  CHECK(sysctl(oid, oid_len, nullptr, nullptr, other, sizeof other) == 0);
  buf.fill('Z');
  len = sizeof buf;
  CHECK(sysctlbyname("hw.mempath", buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == sizeof other && std::memcmp(buf.data(), other, sizeof other) == 0 &&
        buf[sizeof other] == 'Z');

  // Write a shorter string through sysctlbyname, read through sysctl.
  const char shorter[] = "x";
  CHECK(sysctlbyname("hw.mempath", nullptr, nullptr, shorter,
                     sizeof shorter) == 0);
  buf.fill('Z');
  len = sizeof buf;
  CHECK(sysctl(oid, oid_len, buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == 2 && buf[0] == 'x' && buf[1] == '\0' && buf[2] == 'Z');

  // Empty string restores the initial state; exact length is one byte.
  const char empty[] = "";
  CHECK(sysctl(oid, oid_len, nullptr, nullptr, empty, sizeof empty) == 0);
  buf.fill('Z');
  len = sizeof buf;
  CHECK(sysctlbyname("hw.mempath", buf.data(), &len, nullptr, 0) == 0);
  CHECK(len == 1 && buf[0] == '\0' && buf[1] == 'Z');

  buf.fill('Z');
  len = 999;
  CHECK(sysctl(oid, oid_len, nullptr, &len, nullptr, 0) == 0);
  CHECK(len == 1 && buf[0] == 'Z');

  // Null output pointer queries size; null oldlenp is EINVAL.
  len = 999;
  CHECK(sysctlbyname("hw.mempath", nullptr, &len, nullptr, 0) == 0);
  CHECK(len == 1);
  CHECK(sysctlbyname("hw.mempath", nullptr, nullptr, nullptr, 0) == d::EINVAL_);
  CHECK(sysctl(oid, oid_len, nullptr, nullptr, nullptr, 0) == d::EINVAL_);
  buf.fill('Z');
  CHECK(sysctlbyname("hw.mempath", buf.data(), nullptr, nullptr, 0) == d::EINVAL_);
  CHECK(buf[0] == 'Z');

  len = 555;
  CHECK(sysctlbyname("hw.mempath.unknown", nullptr, &len, nullptr, 0) ==
        d::ENOENT_);
  CHECK(len == 555);
}

void name2oid_round_trip() {
  // sysctl.name2oid is MIB {CTL_UNSPEC, 3}; runtime.cpp dispatches that MIB to
  // name_to_oid, then issues an ordinary sysctl on the returned MIB.
  constexpr int kName2oidMib[2] = {0, 3};
  CHECK(kName2oidMib[0] == 0 && kName2oidMib[1] == 3);

  const char* names[] = {"kern.ostype", "kern.BootCache",
                         "kern.iossupportversion", "hw.mempath"};
  for (const char* name : names) {
    int oid[2] = {-1, -1};
    unsigned oid_len = 0;
    CHECK(name_to_oid(name, oid, &oid_len) == 0);
    CHECK(oid_len == 1 || oid_len == 2);

    size_t by_name_len = 0;
    size_t by_oid_len = 0;
    CHECK(sysctlbyname(name, nullptr, &by_name_len, nullptr, 0) == 0);
    CHECK(sysctl(oid, oid_len, nullptr, &by_oid_len, nullptr, 0) == 0);
    CHECK(by_name_len == by_oid_len && by_name_len > 0 && by_name_len < 256);

    std::array<unsigned char, 256> by_name{};
    std::array<unsigned char, 256> by_oid{};
    by_name.fill(0x5a);
    by_oid.fill(0x5a);
    size_t name_read = by_name_len;
    size_t oid_read = by_oid_len;
    CHECK(sysctlbyname(name, by_name.data(), &name_read, nullptr, 0) == 0);
    CHECK(sysctl(oid, oid_len, by_oid.data(), &oid_read, nullptr, 0) == 0);
    CHECK(name_read == by_name_len && oid_read == by_name_len);
    CHECK(std::memcmp(by_name.data(), by_oid.data(), by_name_len) == 0);
    CHECK(by_name[by_name_len] == 0x5a && by_oid[by_name_len] == 0x5a);

    if (name == names[0]) {
      CHECK(oid_len == 2 && oid[0] == 1 && oid[1] == 1);
    } else {
      CHECK(oid_len == 1 && oid[0] >= 0x1000);
    }
  }

  // A translated synthetic MIB can be passed straight to sysctl.
  int boot_oid[2] = {0, 0};
  unsigned boot_oid_len = 0;
  CHECK(name_to_oid("kern.BootCache", boot_oid, &boot_oid_len) == 0);
  CHECK(boot_oid_len == 1);
  int64_t value = -1;
  size_t value_len = sizeof value;
  CHECK(sysctl(boot_oid, boot_oid_len, &value, &value_len, nullptr, 0) == 0);
  CHECK(value_len == sizeof value && value == 0);

  // {0,3} itself is not a table entry in darwin_info::sysctl; this is the
  // adapter-level translation contract exercised above through name_to_oid.
  size_t probe_len = 0;
  const int probe_mib[2] = {kName2oidMib[0], kName2oidMib[1]};
  CHECK(sysctl(probe_mib, 2u, nullptr, &probe_len, "kern.ostype", 11) ==
        d::ENOENT_);
}

void status_erange_efault_cases() {
  // sysctl short buffers use ENOMEM; csops_status uses ERANGE and EFAULT for
  // its fixed-size status record.
  uint32_t status = 0x55555555u;
  size_t written = 999;
  CHECK(csops_status(0, nullptr, sizeof status, &written) == d::EFAULT_);
  CHECK(written == 0);

  written = 999;
  CHECK(csops_status(0, &status, sizeof status - 1, &written) == d::ERANGE_);
  CHECK(status == 0x55555555u && written == 0);

  written = 999;
  CHECK(csops_status(0, &status, sizeof status, &written) == 0);
  CHECK(status == 0x26007B01u && written == sizeof status);

  status = 0x55555555u;
  CHECK(csops_status(99, &status, sizeof status) == d::EINVAL_);
  CHECK(status == 0x55555555u);
}

}  // namespace

int main() {
  struct Section {
    const char* name;
    void (*fn)();
  };
  const Section sections[] = {
      {"name_to_oid", name_to_oid_cases},
      {"sysctlbyname", sysctlbyname_cases},
      {"sysctl", sysctl_cases},
      {"kern.proc.pid", kern_proc_pid_cases},
      {"kern.proc.list", kern_proc_list_cases},
      {"mempath state", mempath_cases},
      {"name2oid round-trip", name2oid_round_trip},
      {"status ERANGE/EFAULT", status_erange_efault_cases},
  };
  for (const Section& section : sections) {
    const unsigned before = checks;
    const unsigned failed_before = failures;
    section.fn();
    std::printf("%-22s %3u checks, %u failed\n", section.name, checks - before,
                failures - failed_before);
  }
  std::printf("TOTAL %u checks, %u failed\n", checks, failures);
  if (failures != 0) return 1;
  std::puts("PASS: Darwin sysctl/name2oid regression");
  return 0;
}
