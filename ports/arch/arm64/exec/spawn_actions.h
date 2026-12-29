// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace cider::unrosetta2::spawn {

// Copy an entire readable guest range into trusted host storage. The caller
// supplies a checked provider (including cross-mapping reads). No direct guest
// pointer dereferences occur here; keep the guest stopped during parsing.
using GuestRead = std::function<bool(uint64_t, void*, size_t)>;

enum class FileActionKind { Open = 0, Close = 1, Dup2 = 2, Inherit = 3, Chdir = 5 };
struct FileAction {
  FileActionKind kind = FileActionKind::Open;
  int32_t fd = -1, new_fd = -1;  // virtual guest descriptor numbers only
  uint32_t flags = 0;           // Darwin open flags, NOT host flags
  uint16_t mode = 0;
  std::string path;             // guest path; resolve in child cwd at execution
};

struct Attributes {
  std::optional<int32_t> pgroup;
  std::optional<uint32_t> sigdefault, sigmask;  // Darwin signal sets
  bool cloexec_default = false;
  bool setexec = false;
  bool start_suspended = false;
  // Resource and jetsam entries, each containing an ID and two ABI words.
  using Coalitions = std::array<std::array<uint64_t, 3>, 2>;
  std::optional<Coalitions> coalitions;
  uint16_t jetsam_flags = 0;
  int32_t jetsam_priority = -1;
  bool empty() const noexcept {
    return !pgroup && !sigdefault && !sigmask && !cloexec_default && !setexec && !start_suspended &&
           !coalitions && !jetsam_flags;
  }
};

struct SpecialPort {
  uint32_t which = 0;
  uint32_t name = 0;
};

struct Plan {
  // PSPA_IMP_WATCHPORT: validate in the parent's IPC space before fork.
  std::vector<FileAction> actions;
  Attributes attrs;
  std::vector<uint32_t> watch_ports{};
  std::vector<SpecialPort> special_ports{};
  std::vector<uint32_t> registered_ports{};
  std::vector<uint32_t> audit_ports{};
  std::vector<uint32_t> validate_ports{};
  // Match the selected main executable slice before applying child actions.
  uint32_t requested_platform = 0;
  bool sandbox_requested = false;
  // macOS 27 posix_spawnattr_set_conclave_id_np label. Cider reports
  // kern.exclaves_status=NOT_SUPPORTED, so retain the validated label without
  // pretending an Exclaves/Conclave isolation boundary exists.
  std::string conclave;
};

// Darwin LP64 syscall descriptor (a[2], not the public opaque attr handle).
// A null descriptor is an empty plan. All supported blocks are snapshotted
// and validated before publication; on failure out is unchanged. Returns
// positive Darwin errno, not Linux errno. No syscalls or effects on VFS.
int parse(const GuestRead& read, uint64_t desc, Plan& out);

struct ApplyHooks {
  // Each callback must really perform the requested operation in an isolated,
  // unpublished CHILD virtual VFS/process, or return positive Darwin errno.
  // OPEN includes placement into fd (open/dup2/close if needed); DUP2(fd,fd)
  // retains CLOEXEC, INHERIT explicitly clears it. CHDIR affects later actions
  // and executable lookup. Never interpret a guest fd as a host fd.
  std::function<int(const FileAction&)> file_action;
  // Apply ordinary process-group/signal settings to the child only, with
  // their actual virtual-kernel constraints. The caller must preserve these
  // across exec activation and before any child instruction runs. Unknown or
  // unimplemented effects must be rejected, not queued and silently dropped.
  std::function<int(const Attributes&)> attributes;
  std::function<int(uint32_t)> validate_watch_port{};
};

// Validate plan and hook presence before fork/staging. No callbacks executed.
int validate_apply(const Plan& plan, const ApplyHooks& hooks);

// Execute file actions in original order and then optional attributes. Stop
// at the first error. A missing required hook causes ENOTSUP before any
// mutation. Zero means every requested callback actually returned success.
// The caller owns its child staging transaction: on any error discard
// unpublished child state and propagate the errno to the parent. This helper
// cannot undo regular filesystem effects already authorized by the CHILD
// VFS (e.g. in a private writable overlay); it must never touch the parent's
// live descriptor table or a raw host path/descriptor.
int apply(const Plan& plan, const ApplyHooks& hooks);

}  // namespace cider::unrosetta2::spawn
