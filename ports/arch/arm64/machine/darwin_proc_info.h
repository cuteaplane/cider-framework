// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace cider::unrosetta2::procinfo {

// Darwin LP64 PIDINFO ABI (XNU 8796.121.2 bsd/sys/proc_info.h).
// Unrelated flavors must never be aliases for these.
enum Flavor : uint32_t {
  list_fds=1, task_all=2, bsd_info=3, task_info=4, list_threads=6,
  vnode_paths=9, path_info=11, workqueue_info=12, list_thread_ids=28,
};
inline constexpr size_t bsd_size=136, task_size=96, task_all_size=232,
    fd_size=8, thread_size=8, vnode_stat_size=136, vnode_size=152,
    path_size=1024, path_max=4096, vnode_path_size=1176,
    vnode_paths_size=2352, workqueue_size=16, max_entries=65536;

// Trusted, virtual, generation-qualified identities, never Linux credentials.
struct Identity {
  uint64_t space{};
  int32_t pid{};
  uint64_t generation{};
  bool operator==(const Identity&) const = default;
};
struct BsdSnapshot {
  uint32_t flags{}, status{}, exit_status{}, ppid{};
  uint32_t uid{}, gid{}, ruid{}, rgid{}, svuid{}, svgid{};
  std::string comm, name;
  uint32_t fd_table_slots{}, pgid{}, jobc{}, tty_dev{}, tty_pgid{};
  int32_t nice{};
  uint64_t start_sec{}, start_usec{};
};
struct TaskSnapshot {
  uint64_t virtual_size{}, resident_size{}, total_user{}, total_system{};
  uint64_t threads_user{}, threads_system{};
  int32_t policy{}, faults{}, pageins{}, cow_faults{}, messages_sent{},
      messages_received{}, syscalls_mach{}, syscalls_unix{}, context_switches{},
      thread_count{}, running_threads{}, priority{};
};
struct FdSnapshot { int32_t fd{}; uint32_t type{}; };
// Mach/host thread handles are NOT the ABI for these two lists.
struct ThreadSnapshot { uint64_t guest_cthread_self{}, guest_thread_id{}; };
struct Time { int64_t sec{}, nsec{}; };
struct VnodeSnapshot {
  uint32_t dev{};
  uint16_t mode{}, nlink{};
  uint64_t ino{};
  uint32_t uid{}, gid{};
  Time access{}, modified{}, changed{}, birth{};
  int64_t size{}, blocks{};
  int32_t block_size{};
  uint32_t flags{}, generation{}, rdev{};
  int32_t type{}, fsid0{}, fsid1{};
  // Absolute path in the guest VFS. Never a host backing-file path.
  std::string path;
};
struct VnodePathsSnapshot {
  // Absent individual directory means absent vnode, not unknown metadata.
  std::optional<VnodeSnapshot> cwd, root;
};
struct WorkqueueSnapshot { uint32_t threads{}, running{}, blocked{}, state{}; };
struct ProcessSnapshot {
  Identity identity;
  bool zombie{};
  // Missing fields represent unavailable data, not zero-filled fake results.
  std::optional<BsdSnapshot> bsd;
  std::optional<TaskSnapshot> task;
  std::optional<uint32_t> fd_table_slots;
  std::optional<std::vector<FdSnapshot>> fds;
  std::optional<std::vector<ThreadSnapshot>> threads;
  std::optional<VnodePathsSnapshot> vnodes;
  std::optional<std::string> executable;
  std::optional<WorkqueueSnapshot> workqueue;
};

// All callbacks belong to a single guest process namespace and operate on a
// serialized, consistent virtual process table. They return positive Darwin
// errno, not Linux errno. They may allocate/throw bad_alloc.
// authorize() must enforce the real *guest* caller's per-flavor inspection
// policy (including self, MAC and cross-UID constraints); no implicit root or
// same-user grants here. It issues a pinned target identity only when allowed.
// snapshot() must obtain only permitted data for that identity, reject stale
// identity or revoked policy, and never read any host pid/fd/path/credentials.
// copyout_atomic() must validate/pin ALL writable guest pages and either write
// the entire span once or publish no bytes. Byte copyout needn't be aligned.
struct Hooks {
  virtual ~Hooks()=default;
  virtual Identity caller() const noexcept=0;
  virtual int authorize(const Identity&, int32_t pid, Flavor, bool include_zombie,
                        Identity& target)=0;
  virtual int snapshot(const Identity&, const Identity& target, Flavor,
                       bool include_zombie, ProcessSnapshot&)=0;
  virtual int copyout_atomic(uint64_t guest_address,std::span<const std::byte>) noexcept=0;
};
struct Result {
  int err{};
  uint64_t v0{};        // syscall return: byte count, or 0 for PROC_PIDPATHINFO
  size_t copied{};      // actual bytes copied (not an ABI return register)
};

// Only PROC_INFO_CALL_PIDINFO (2). Other proc_info calls, extended-id/audit
// tokens, task ports and live host access are deliberately not implemented.
Result pidinfo(Hooks&, int32_t pid, uint32_t flavor, uint64_t arg,
               uint64_t buffer, uint64_t capacity);
}  // namespace cider::unrosetta2::procinfo
