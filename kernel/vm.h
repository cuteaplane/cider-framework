// SPDX-License-Identifier: GPL-3.0-or-later

// The guest's address space: the iOS user range, reserved in the host process at start,
// at the addresses the guest knows. Guest pages are 16 KiB (iOS); the host may use 4 KiB.
#pragma once
#include <cstddef>
#include <cstdint>

namespace idroid::vm {

#if defined(__aarch64__)

inline constexpr uint64_t kPage = 0x4000;
inline constexpr uint64_t kGuestLo = 0x100000000ull;    // 4 GiB: end of __PAGEZERO
// WebKit needs a contiguous 32 GiB mmap for Gigacage on iOS, and a 128 GiB mmap
// (trimmed to a 64 GiB-aligned 64 GiB region) on macOS. The fixed 34–50 GiB
// reservation splits the address space below the commpages.
inline constexpr uint64_t kGuestHiDefault = 0x1800000000ull;  // 96 GiB (iOS/watchOS/iPadOS)
inline constexpr uint64_t kGuestHiMac = 0x3000000000ull;      // 192 GiB (macOS: 128 GiB above commpages)
inline constexpr uint64_t kGuestHiMax = kGuestHiMac;
inline uint64_t g_guest_hi = kGuestHiDefault;
inline uint64_t guest_hi() { return g_guest_hi; }
inline constexpr uint64_t kSharedRegionBase = 0x180000000ull;
inline constexpr uint64_t kCommpage = 0xFFFFFC000ull;
inline constexpr uint64_t kCommpageRo = 0xFFFFF4000ull;
inline constexpr uint64_t kNestingStart = 0xFC0000000ull;
inline constexpr uint64_t kNestingEnd = 0x1000000000ull;
// iOS user ranges (CONFIG_MAP_RANGES): allocations tagged with a heap VM tag
// (malloc's small/large/tiny/..., IOSurface, CoreGraphics, ...) go to the heap range;
// everything else to the default range. vm.malloc_ranges reports the holes.
inline constexpr uint64_t kDefaultRangeEnd = 0x400000000ull;  // ~ARM64_MAX_OFFSET_DEVICE_LARGE
inline constexpr uint64_t kHeapRangeLo = 0x500000000ull;   // 10 GiB data range, as XNU carves it
inline constexpr uint64_t kHeapRangeHi = 0x780000000ull;
inline constexpr uint64_t kAllocHint = 0x310000000ull;     // default range, above the cache
bool is_heap_tag(uint32_t tag);

inline uint64_t round_up(uint64_t v) { return (v + kPage - 1) & ~(kPage - 1); }
inline uint64_t round_down(uint64_t v) { return v & ~(kPage - 1); }
inline bool in_guest(uint64_t a) { return a >= kGuestLo && a < guest_hi(); }
inline bool range_in_guest(uint64_t a, uint64_t len) {
  uint64_t hi = guest_hi();
  return a >= kGuestLo && a <= hi && len <= hi - a;
}

// Reserves the whole range PROT_NONE. Called once, before anything else maps.
void reserve_all();

// Drops every guest mapping and starts over (exec).
void reset();
void before_fork();
void after_fork();

struct Range { uint64_t lo, hi; };  // page-aligned [lo, hi)
// Drops every guest mapping except the sorted, non-overlapping `kept` ranges (inherited
// read-only shared cache segments) and starts over.
void reset_keeping(const Range* kept, int nkept);
// Registers the immutable read-only shared cache ranges so any subsequent write/unmap
// overlapping them forces a full remap on the next exec.
void set_ro_cache_ranges(const Range* ranges, int nranges);
void note_ro_cache_write(uint64_t addr, uint64_t len);
bool ro_cache_dirty();
void clear_ro_cache_dirty();

// Marks [addr, addr+len) used or free in the allocator (no host mapping change).
void mark(uint64_t addr, uint64_t len, bool used);
bool is_free(uint64_t addr, uint64_t len);
// Guest virtual bytes currently mapped (excluding the unused PROT_NONE reservation).
uint64_t mapped_bytes();

// Finds a free, page-aligned range of len bytes at or above hint (first fit), marks it
// used and returns it; 0 if none. align is a power of two >= kPage.
uint64_t allocate(uint64_t len, uint64_t hint = kAllocHint, uint64_t align = kPage);

// Returns a range to PROT_NONE reservation and marks it free.
void release(uint64_t addr, uint64_t len);

// mach_vm_allocate / mach_vm_map of anonymous memory. *addr in/out; flags are VM_FLAGS_*
// (ANYWHERE 0x1, OVERWRITE 0x4000); mask is the alignment mask. Returns a kern_return_t.
int map_anon(uint64_t* addr, uint64_t size, uint64_t mask, uint32_t flags, int prot);
int protect(uint64_t addr, uint64_t size, int prot);
int deallocate(uint64_t addr, uint64_t size);

// Per-process deferred reclamation ring buffer (mach_vm_deferred_reclamation_buffer_* and
// mach_vm_reclaim_update_kernel_accounting_trap). Returns a kern_return_t / mach_error_t.
int reclaim_allocate(uint32_t len, uint32_t max_len, uint64_t* addr_out,
                     uint64_t* timestamp_out);
int reclaim_flush(uint32_t max_entries, uint64_t* bytes_reclaimed_out,
                  uint64_t* timestamp_out);
int reclaim_resize(uint32_t new_len, uint64_t* bytes_reclaimed_out,
                   uint64_t* timestamp_out);
int reclaim_query(uint64_t* addr_out, uint64_t* size_out);
int reclaim_update_accounting(uint64_t* bytes_reclaimed_out, uint64_t* timestamp_out);
void reset_reclaim_lock_after_fork();

// Writes n bytes over executable guest code and leaves the pages readable and executable.
// In place where the host lets a mapping be writable and executable at once; else the
// pages become memory of the process's own with the same bytes, put there in one step
// (other threads may be running in them). False if neither can be done. A write the
// shared cache keeps across exec (cache_kept: the next program may run the bytes as they
// are) does not count as one that makes the cache's kept pages dirty.
bool write_code(uint64_t addr, const void* bytes, size_t n, bool cache_kept = false);

// Makes the private anonymous memory [addr, addr + len) memory that can be mapped a second
// time (share_at): its bytes go into a memory file, which takes their place at the same
// addresses with protection `prot`. Threads that write there meanwhile wait (their write
// faults are held: write_held), so no write is lost. False if the host refuses.
bool make_shareable(uint64_t addr, uint64_t len, int prot);
// Maps the shared memory at [src, src + len) (one host mapping) again at dst, over what is
// there: the same pages at both. False if src is not shared memory.
bool share_at(uint64_t src, uint64_t len, uint64_t dst);
// In the fault handler: whether a write fault at `addr` is one make_shareable caused. It
// returns once the memory is writable again, and the instruction is to be run again.
bool write_held(uint64_t addr);

#else  // __x86_64__ Linux host

// x86_64 guest: 4 KiB pages and a 47-bit address ceiling matching the A4
// GuestMemory sparse ledger ([0, 2^47)). kGuestLo remains the end of
// __PAGEZERO so addresses below it are never allocated or treated as the
// guest's memory; holes inside the range are legal addresses, not mappings.
inline constexpr uint64_t kPage = 0x1000;
inline constexpr uint64_t kGuestLo = 0x100000000ull;    // 4 GiB: end of __PAGEZERO
inline constexpr uint64_t kGuestHiDefault = 1ull << 47;
inline constexpr uint64_t kGuestHiMac = 1ull << 47;
inline constexpr uint64_t kGuestHiMax = kGuestHiMac;
inline uint64_t g_guest_hi = kGuestHiDefault;
inline uint64_t guest_hi() { return g_guest_hi; }
inline constexpr uint64_t kSharedRegionBase = 0x180000000ull;
inline constexpr uint64_t kCommpage = 0x7fffffe00000ull;
inline constexpr uint64_t kCommpageRo = 0x7fffffc00000ull;
inline constexpr uint64_t kNestingStart = 0;
inline constexpr uint64_t kNestingEnd = 0;
inline constexpr uint64_t kDefaultRangeEnd = 0x400000000ull;
inline constexpr uint64_t kHeapRangeLo = 0x500000000ull;
inline constexpr uint64_t kHeapRangeHi = 0x780000000ull;
inline constexpr uint64_t kAllocHint = 0x310000000ull;
bool is_heap_tag(uint32_t tag);

inline uint64_t round_up(uint64_t v) { return (v + kPage - 1) & ~(kPage - 1); }
inline uint64_t round_down(uint64_t v) { return v & ~(kPage - 1); }
inline bool in_guest(uint64_t a) { return a >= kGuestLo && a < guest_hi(); }
inline bool range_in_guest(uint64_t a, uint64_t len) {
  uint64_t hi = guest_hi();
  return a >= kGuestLo && a <= hi && len <= hi - a;
}

void reserve_all();
void reset();
void before_fork();
void after_fork();

struct Range { uint64_t lo, hi; };  // page-aligned [lo, hi)
void reset_keeping(const Range* kept, int nkept);
void set_ro_cache_ranges(const Range* ranges, int nranges);
void note_ro_cache_write(uint64_t addr, uint64_t len);
bool ro_cache_dirty();
void clear_ro_cache_dirty();

void mark(uint64_t addr, uint64_t len, bool used);
bool is_free(uint64_t addr, uint64_t len);
uint64_t mapped_bytes();

uint64_t allocate(uint64_t len, uint64_t hint = kAllocHint, uint64_t align = kPage);
void release(uint64_t addr, uint64_t len);

int map_anon(uint64_t* addr, uint64_t size, uint64_t mask, uint32_t flags, int prot);
int protect(uint64_t addr, uint64_t size, int prot);
int deallocate(uint64_t addr, uint64_t size);

int reclaim_allocate(uint32_t len, uint32_t max_len, uint64_t* addr_out,
                     uint64_t* timestamp_out);
int reclaim_flush(uint32_t max_entries, uint64_t* bytes_reclaimed_out,
                  uint64_t* timestamp_out);
int reclaim_resize(uint32_t new_len, uint64_t* bytes_reclaimed_out,
                   uint64_t* timestamp_out);
int reclaim_query(uint64_t* addr_out, uint64_t* size_out);
int reclaim_update_accounting(uint64_t* bytes_reclaimed_out, uint64_t* timestamp_out);
void reset_reclaim_lock_after_fork();

bool write_code(uint64_t addr, const void* bytes, size_t n, bool cache_kept = false);
bool make_shareable(uint64_t addr, uint64_t len, int prot);
bool share_at(uint64_t src, uint64_t len, uint64_t dst);
bool write_held(uint64_t addr);

// 进程内 VM 操作可在同一线程嵌套。先获取此锁，再获取 memobj 本地映射锁。
struct ApiGuard {
  ApiGuard();
  ~ApiGuard();
  ApiGuard(const ApiGuard&) = delete;
  ApiGuard& operator=(const ApiGuard&) = delete;
};

// Managed mapping hooks used by x86_64 kernel/memobj.cpp so the A4 sparse
// ledger stays authoritative for direct MAP_FIXED/mprotect/mremap paths.
// `host_map_at` accepts Linux MAP_* flags (including MAP_FIXED) and replaces
// only ledger-owned ranges (or an empty hole with no host mapping); it returns
// MAP_FAILED and sets errno when ownership cannot be proven.
struct GuestMapRecord {
  uint64_t lo;
  uint64_t hi;
  uint64_t offset;
  int prot;
  bool shared;
  char path[512];
};
// Visitor returns false to stop.
using GuestMapVisitor = bool (*)(void* ctx, const GuestMapRecord& record);
bool guest_visit_maps(uint64_t from, GuestMapVisitor visitor, void* ctx);
int guest_maps_for_host_pid(int32_t host_pid, GuestMapVisitor visitor, void* ctx);

void* host_map_at(uint64_t addr, uint64_t len, int prot, int host_flags, int fd,
                  uint64_t file_offset);
bool host_protect_at(uint64_t addr, uint64_t len, int prot);
void* host_move_at(uint64_t dst, uint64_t src_staging, uint64_t len, int prot);

#endif  // architecture

}  // namespace idroid::vm
