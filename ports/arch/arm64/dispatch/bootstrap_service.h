// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/guest_memory_provider.h"

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <string_view>

namespace cider::unrosetta2::bootstrap {

// Public Darwin interface facts, not an XPC or MIG wire decoder. See Apple
// OSS launchd/liblaunch/{bootstrap.h,bootstrap_priv.h,libbootstrap.c}
// and xnu/osfmk/mach/kern_return.h. Only the namespace-local subset below
// is modeled; no implicit parent, per-user, per-PID, or privileged lookup.
inline constexpr size_t kMaxName = 128;  // includes trailing NUL
using PortName = uint32_t;
enum class Code : int32_t {
  success=0, invalid_address=1, protection_failure=2, invalid_argument=4,
  failure=5, resource_shortage=6, invalid_name=15, invalid_right=17,
  not_supported=46, not_privileged=1100, name_in_use=1101,
  unknown_service=1102, service_active=1103, bad_count=1104,
  no_memory=1105, no_children=1106,
};
enum class Activity : int32_t { inactive=0, active=1, on_demand=2 };
enum class Operation {
  register_service, register2, check_in, check_in2, look_up, look_up2,
  status, info, declare_service, unregister_service,
};
enum class RightKind { send, receive };
enum class Notice { no_senders, dead_name };

// Host-issued identities, NEVER values decoded from a guest request. The
// owner is a non-reused task-lifetime ID, not a bare PID. The dispatcher must
// authenticate the bootstrap capability and pin this caller and GuestAccess
// to the same task for the entire synchronous transaction. Namespace IDs
// likewise identify a specific authorized context without ancestor fallback.
struct Authority {
  uint64_t namespace_id=0;
  uint64_t owner_id=0;
  bool operator==(const Authority&) const = default;
};

// A decoded *semantic* request, not a claimed Darwin C/MIG structure layout.
// Guest buffers follow the supplied GuestAccess; port is a caller-local name.
struct Request {
  Operation operation=Operation::info;
  uint64_t name=0;
  PortName port=0;
  uint64_t output=0;
  uint64_t flags=0;
  int32_t target_pid=0;
};

// Opaque host-only lease for exactly one registry-owned reference to an
// authorized Mach port. A new binding always gets a fresh nonzero lease even
// if the same object is registered under different names. Never serialize it
// or use a guest integer/name as a lease. A notification refers to this lease.
struct Binding {
  uint64_t lease=0;
  bool operator==(const Binding&) const = default;
};
// One prepared outbound right, privately staged in the caller's namespace.
// Only name is published to guest memory. token is not a Mach name.
struct PendingRight { uint64_t token=0; PortName name=0; };
struct PortLife { bool alive=false; uint64_t external_send_refs=0; };

class Hooks {
 public:
  virtual ~Hooks() = default;
  // Mandatory fail-closed policy for the exact caller, canonical operation and name.
  // Validate live task identity, namespace capability, explicit registration
  // permissions, and service visibility. In particular a valid local send
  // right by itself does NOT permit registration of any arbitrary name.
  virtual bool authorize(const Authority&,Operation,std::string_view) noexcept=0;
  // Testable resource admission, before allocating a table node or a right.
  virtual Code admit_entry(const Authority&,std::string_view) noexcept { return Code::success; }
  // Retain a genuine send right from the authenticated caller's IPC space:
  // verify type, liveness, provenance and permission to publish this exact
  // service name/port pair; never consume the caller's right.
  // For declaration, reserve the receive right plus registry lookup reference
  // from the already-authorized host job configuration, never an arbitrary
  // guest request. On success return a fresh, nonzero lease. A nonzero
  // lease returned on failure still denotes exactly one acquired reference
  // to be released; an empty output means nothing was acquired.
  virtual Code retain_send(const Authority&,std::string_view,PortName,Binding&) noexcept=0;
  virtual Code reserve_declared(const Authority&,std::string_view,Binding&) noexcept=0;
  // Release exactly the registry-owned reference/reservation, not client
  // rights. Must not fail or reenter Registry.
  virtual void release_binding(Binding) noexcept=0;
  virtual Code inspect(Binding,PortLife&) noexcept=0;
  // Stage a real send-copy or receive transfer of the exact live binding into
  // the specified task, without making it usable until commit. For receive,
  // only the authorized owner of the previously reserved service qualifies.
  // An empty token on failure means nothing staged; a nonzero token on
  // failure is still a valid cancellation receipt. commit/cancel are
  // NOFAIL, mutually exclusive and
  // must not reenter Registry; cancel restores the original receive holder or
  // releases the staged send reference. An integration that cannot provide
  // that transaction must reject the request rather than partially publish.
  virtual Code prepare_right(const Authority&,Binding,RightKind,PendingRight&) noexcept=0;
  virtual void commit_right(PendingRight) noexcept=0;
  virtual void cancel_right(PendingRight) noexcept=0;
};

// Hooks must outlive Registry. Calls are serialized against one another and
// owner exit/notifications; all callbacks execute synchronously under the
// registry lock and must not reenter it. GuestAccess must satisfy its full
// range validation and atomic copy-out contract; the guest is stopped and its
// lifetime pinned through commit/cancel. No asynchronous guest access.
class Registry {
 public:
  explicit Registry(Hooks&,size_t max_entries=4096);
  ~Registry();
  Registry(const Registry&)=delete;
  Registry& operator=(const Registry&)=delete;

  // Only register/register2, check_in/check_in2, look_up/look_up2 and status
  // are modeled (flags=0, target_pid=0). Other requests return not_supported.
  Code dispatch(const Authority&,api::GuestAccess&,const Request&);

  // Host control plane. Declare a known job-owned receive endpoint; this is
  // deliberately not a bootstrap_create_service emulation or guest syscall.
  Code declare(const Authority&,std::string_view name);
  Code unregister(const Authority&,std::string_view name);
  // The dispatcher must invalidate the task capability before owner_exit so
  // stale requests cannot re-register. Only the exact owner/context is swept.
  void owner_exit(const Authority&) noexcept;
  // Trusted host notification only; verify the lease's current state before
  // removing a dead binding. No-senders is advisory, not equivalent to death.
  Code notify(const Authority&,Binding,Notice);
  size_t size() const;

 private:
  using Name=std::array<char,kMaxName>;
  struct Key {
    uint64_t namespace_id;
    Name name;
    auto operator<=>(const Key&) const = default;
  };
  struct Entry { Authority owner; Binding binding; Activity activity; };
  using Table=std::map<Key,Entry>;

  static bool valid(const Authority&) noexcept;
  static Code normalize(std::string_view,Name&) noexcept;
  static Code read_name(api::GuestAccess&,uint64_t,Name&);
  static std::string_view view(const Name&) noexcept;
  Code add(const Authority&,const Name&,PortName,bool declared);
  Code remove(const Authority&,const Name&,bool inactive_only);
  Code publish(const Authority&,api::GuestAccess&,const Name&,uint64_t,Operation);
  void erase(Table::iterator) noexcept;
  Hooks& hooks_;
  const size_t max_entries_;
  mutable std::mutex mutex_;
  Table entries_;
};

}  // namespace cider::unrosetta2::bootstrap
